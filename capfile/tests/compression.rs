//! Compressed capture files: gzip (RFC 1952, with stored DEFLATE blocks from
//! RFC 1951), Zstandard (RFC 8878) and LZ4 (the LZ4 frame format). The
//! hand-built files use only the parts of each format that carry the data
//! uncompressed, so the bytes in them can be checked against the documents
//! by eye; the round trips use the encoders.

mod vectors;

use std::io::Write;

use capfile::{CompressedWriter, Compression, Error, Reader, Record, Writer};
use vectors::{pcap, pcapng_mixed, Order};

fn small_pcap() -> Vec<u8> {
    pcap(
        Order::Little,
        false,
        65535,
        &[(1, 2, b"abc", 3), (4, 5, &[7; 40], 40)],
    )
}

fn read_open(bytes: &[u8]) -> Result<(Compression, Vec<Record>), Error> {
    let reader = Reader::open(bytes)?;
    let compression = reader.compression();
    Ok((compression, reader.collect::<Result<_, _>>()?))
}

fn joined(records: &[Record]) -> Vec<u8> {
    records.iter().flat_map(|r| r.bytes().to_vec()).collect()
}

/// CRC-32 as RFC 1952 section 8 gives it.
fn crc32(data: &[u8]) -> u32 {
    let mut c = 0xFFFF_FFFFu32;
    for &b in data {
        c ^= u32::from(b);
        for _ in 0..8 {
            c = if c & 1 != 0 {
                0xEDB8_8320 ^ (c >> 1)
            } else {
                c >> 1
            };
        }
    }
    c ^ 0xFFFF_FFFF
}

/// One gzip member (RFC 1952 section 2.3) holding `data` in one stored
/// DEFLATE block (RFC 1951 section 3.2.4).
fn gzip_member(data: &[u8]) -> Vec<u8> {
    let mut v = vec![0x1f, 0x8b, 8, 0, 0, 0, 0, 0, 0, 0xff];
    v.push(1);
    let len = data.len() as u16;
    v.extend(len.to_le_bytes());
    v.extend((!len).to_le_bytes());
    v.extend_from_slice(data);
    v.extend(crc32(data).to_le_bytes());
    v.extend((data.len() as u32).to_le_bytes());
    v
}

/// One Zstandard frame (RFC 8878 section 3.1.1): single segment, a one-byte
/// content size, one raw block, no checksum.
fn zstd_frame(data: &[u8]) -> Vec<u8> {
    assert!(data.len() < 256);
    let mut v = vec![0x28, 0xb5, 0x2f, 0xfd, 0x20, data.len() as u8];
    let header = 1u32 | ((data.len() as u32) << 3);
    v.extend(&header.to_le_bytes()[..3]);
    v.extend_from_slice(data);
    v
}

/// A skippable frame (RFC 8878 section 3.1.2; the LZ4 frame format has
/// the same one).
fn zstd_skippable(user: &[u8]) -> Vec<u8> {
    let mut v = 0x184D_2A53u32.to_le_bytes().to_vec();
    v.extend((user.len() as u32).to_le_bytes());
    v.extend_from_slice(user);
    v
}

/// xxHash32 of fewer than 16 bytes, seed 0, as the xxHash specification
/// gives it; the LZ4 frame header check byte is its second byte.
fn xxh32_short(input: &[u8]) -> u32 {
    const P1: u32 = 2_654_435_761;
    const P2: u32 = 2_246_822_519;
    const P3: u32 = 3_266_489_917;
    const P4: u32 = 668_265_263;
    const P5: u32 = 374_761_393;
    assert!(input.len() < 16);
    let mut acc = P5.wrapping_add(input.len() as u32);
    let (lanes, rest) = input.as_chunks::<4>();
    for lane in lanes {
        let lane = u32::from_le_bytes(*lane);
        acc = acc
            .wrapping_add(lane.wrapping_mul(P3))
            .rotate_left(17)
            .wrapping_mul(P4);
    }
    for &b in rest {
        acc = acc
            .wrapping_add(u32::from(b).wrapping_mul(P5))
            .rotate_left(11)
            .wrapping_mul(P1);
    }
    acc ^= acc >> 15;
    acc = acc.wrapping_mul(P2);
    acc ^= acc >> 13;
    acc = acc.wrapping_mul(P3);
    acc ^ (acc >> 16)
}

/// One LZ4 frame: version 01, independent blocks, 64 KB blocks, one block
/// stored uncompressed (its size word has the high bit set), the end mark.
fn lz4_frame(data: &[u8]) -> Vec<u8> {
    let descriptor = [0x60u8, 0x40];
    let mut v = vec![0x04, 0x22, 0x4d, 0x18];
    v.extend(descriptor);
    v.push((xxh32_short(&descriptor) >> 8) as u8);
    v.extend((0x8000_0000u32 | data.len() as u32).to_le_bytes());
    v.extend_from_slice(data);
    v.extend(0u32.to_le_bytes());
    v
}

#[test]
fn the_check_functions_match_their_published_values() {
    // RFC 1952 CRC-32 of "123456789", and xxHash32 of the empty input.
    assert_eq!(crc32(b"123456789"), 0xCBF4_3926);
    assert_eq!(xxh32_short(b""), 0x02CC_5D05);
}

#[test]
fn a_plain_file_opens_uncompressed() {
    let file = small_pcap();
    let (c, records) = read_open(&file).expect("reads");
    assert_eq!(c, Compression::None);
    assert_eq!(joined(&records), file);
}

#[test]
fn a_gzip_file_of_two_members_reads_as_one_file() {
    let file = small_pcap();
    let (a, b) = file.split_at(30);
    let mut gz = gzip_member(a);
    gz.extend(gzip_member(b));
    let (c, records) = read_open(&gz).expect("reads");
    assert_eq!(c, Compression::Gzip);
    assert_eq!(joined(&records), file);
}

#[test]
fn a_zstandard_file_of_two_frames_and_a_skippable_frame_reads_as_one_file() {
    let file = small_pcap();
    let (a, b) = file.split_at(30);
    let mut z = zstd_frame(a);
    z.extend(zstd_skippable(b"ignored"));
    z.extend(zstd_frame(b));
    let (c, records) = read_open(&z).expect("reads");
    assert_eq!(c, Compression::Zstd);
    assert_eq!(joined(&records), file);
}

#[test]
fn an_lz4_file_of_two_frames_and_a_skippable_frame_reads_as_one_file() {
    let file = small_pcap();
    let (a, b) = file.split_at(30);
    let mut l = lz4_frame(a);
    l.extend(zstd_skippable(b"ignored"));
    l.extend(lz4_frame(b));
    let (c, records) = read_open(&l).expect("reads");
    assert_eq!(c, Compression::Lz4);
    assert_eq!(joined(&records), file);
}

#[test]
fn each_compression_round_trips_through_the_writer() {
    // Long enough to fill more than one Zstandard frame of the writer.
    let mut file = pcap(Order::Big, true, 65535, &[]);
    let big = vec![0x5a; 60_000];
    for i in 0..40u32 {
        file.extend(pcap(Order::Big, true, 65535, &[(i, i, &big, 60_000)])[24..].to_vec());
    }
    for input in [file, pcapng_mixed()] {
        let records = Reader::new(&input[..])
            .expect("reader")
            .collect::<Result<Vec<_>, _>>()
            .expect("reads");
        for compression in [
            Compression::None,
            Compression::Gzip,
            Compression::Zstd,
            Compression::Lz4,
        ] {
            let mut w = Writer::new(CompressedWriter::new(Vec::new(), compression));
            for r in &records {
                w.write(r).expect("writes");
            }
            let out = w.into_inner().finish().expect("finishes");
            if compression != Compression::None {
                assert_ne!(out, input, "{compression:?} compresses");
            }
            let (c, again) = read_open(&out).expect("reads back");
            assert_eq!(c, compression);
            assert_eq!(joined(&again), input, "{compression:?}");
        }
    }
}

#[test]
fn a_compressed_file_that_holds_no_capture_is_refused() {
    let gz = gzip_member(b"GIF89a, not a capture");
    assert!(matches!(read_open(&gz), Err(Error::NotACaptureFile)));
}

#[test]
fn a_compressed_file_is_not_read_without_open() {
    assert!(matches!(
        Reader::new(&gzip_member(&small_pcap())[..]),
        Err(Error::NotACaptureFile)
    ));
}

#[test]
fn a_cut_compressed_file_is_an_error() {
    for whole in [
        gzip_member(&small_pcap()),
        zstd_frame(&small_pcap()),
        lz4_frame(&small_pcap()),
    ] {
        let cut = &whole[..whole.len() - 20];
        assert!(
            matches!(read_open(cut), Err(Error::Io(_) | Error::Truncated { .. })),
            "{:02x?}",
            &whole[..4]
        );
    }
}

#[test]
fn a_zstandard_frame_asking_for_a_window_over_the_limit_is_refused() {
    // Window descriptor 0xF8: exponent 31, a 2 TiB window (RFC 8878 3.1.1.1.2).
    let z = [0x28, 0xb5, 0x2f, 0xfd, 0x00, 0xf8, 0x01, 0x00, 0x00];
    assert!(matches!(read_open(&z), Err(Error::Io(_))));
}

#[test]
fn an_empty_compressed_writer_finishes() {
    for compression in [
        Compression::None,
        Compression::Gzip,
        Compression::Zstd,
        Compression::Lz4,
    ] {
        let mut w = CompressedWriter::new(Vec::new(), compression);
        w.flush().expect("flushes");
        w.finish().expect("finishes");
    }
}

fn zstd_with_checksum(data: &[u8]) -> Vec<u8> {
    let mut w = CompressedWriter::new(Vec::new(), Compression::Zstd);
    w.write_all(data).expect("compresses");
    let z = w.finish().expect("finishes");
    // Content_Checksum_flag, bit 2 of the frame header descriptor (RFC 8878
    // section 3.1.1.1.1).
    assert_eq!(z[4] & 4, 4, "the encoder writes a content checksum");
    z
}

#[test]
fn a_zstandard_frame_with_a_wrong_content_checksum_is_an_error() {
    let file = small_pcap();
    let z = zstd_with_checksum(&file);
    assert_eq!(joined(&read_open(&z).expect("reads").1), file);
    for i in z.len() - 4..z.len() {
        let mut bad = z.clone();
        bad[i] ^= 1;
        let e = read_open(&bad).expect_err("the checksum does not match");
        assert!(e.to_string().contains("checksum"), "{e}");
    }
    // In the first of two frames as well.
    let mut two = z.clone();
    *two.last_mut().unwrap() ^= 1;
    two.extend_from_slice(&z);
    assert!(read_open(&two).is_err());
}

#[test]
fn a_changed_bit_in_a_zstandard_file_never_reads_as_other_data() {
    let file = small_pcap();
    let z = zstd_with_checksum(&file);
    for i in 4..z.len() {
        for bit in 0..8 {
            let mut bad = z.clone();
            bad[i] ^= 1 << bit;
            if let Ok((_, records)) = read_open(&bad) {
                assert_eq!(joined(&records), file, "byte {i}, bit {bit}");
            }
        }
    }
}
