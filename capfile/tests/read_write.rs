mod vectors;

use capfile::{Error, Format, Limits, Reader, Record, View, Writer};
use pcap_file::pcapng::Block;
use vectors::{block, epb, idb, pcap, pcapng_mixed, shb, Order, END_OF_OPTIONS};

fn read_all(bytes: &[u8]) -> Result<Vec<Record>, Error> {
    Reader::new(bytes)?.collect()
}

fn copy(bytes: &[u8]) -> Vec<u8> {
    let mut w = Writer::new(Vec::new());
    for r in read_all(bytes).expect("the file reads") {
        w.write(&r).expect("the record writes");
    }
    w.into_inner()
}

fn first_error(bytes: &[u8], limits: Limits) -> Error {
    match Reader::with_limits(bytes, limits) {
        Err(e) => e,
        Ok(r) => r
            .filter_map(Result::err)
            .next()
            .expect("the file is refused"),
    }
}

#[test]
fn a_pcapng_file_with_unknown_options_and_blocks_copies_byte_for_byte() {
    let file = pcapng_mixed();
    let records = read_all(&file).expect("the file reads");
    assert_eq!(
        Reader::new(&file[..]).expect("reader").format(),
        Format::PcapNg
    );
    assert_eq!(records.len(), 6);

    assert!(matches!(
        records[0].view(),
        View::Block(Block::SectionHeader(_))
    ));
    assert!(matches!(
        records[1].view(),
        View::Block(Block::InterfaceDescription(_))
    ));
    match records[2].view() {
        View::Block(Block::EnhancedPacket(p)) => {
            assert_eq!(&p.data[..], &[0xde, 0xad, 0xbe, 0xef, 0x01]);
            assert_eq!(p.original_len, 60);
        }
        other => panic!("expected an enhanced packet, got {other:?}"),
    }
    // Block type 0x0A is carried as opaque bytes and never read.
    assert!(matches!(records[3].view(), View::Block(Block::Unknown(u)) if u.type_ == 0x0A));
    assert!(matches!(records[4].view(), View::Block(Block::Unknown(u)) if u.type_ == 0x0BAD_BEEF));
    assert!(matches!(
        records[5].view(),
        View::Block(Block::CustomCopiable(_))
    ));

    let offsets: Vec<u64> = records.iter().map(Record::offset).collect();
    let mut expected = vec![0u64];
    for r in &records[..5] {
        expected.push(expected.last().copied().unwrap_or(0) + r.bytes().len() as u64);
    }
    assert_eq!(offsets, expected);

    assert_eq!(copy(&file), file);
}

#[test]
fn a_little_endian_microsecond_pcap_reads_and_copies() {
    let file = pcap(
        Order::Little,
        false,
        65535,
        &[(1, 999_999, b"abc", 3), (2, 0, b"", 0)],
    );
    let records = read_all(&file).expect("the file reads");
    assert_eq!(
        Reader::new(&file[..]).expect("reader").format(),
        Format::Pcap
    );
    assert_eq!(records.len(), 3);
    match records[0].view() {
        View::PcapHeader(h) => {
            assert_eq!(h.snaplen, 65535);
            assert_eq!(
                h.ts_resolution,
                pcap_file::pcap::PcapTsResolution::MicroSecond
            );
            assert_eq!(h.endianness, pcap_file::Endianness::Little);
        }
        other => panic!("expected the pcap header, got {other:?}"),
    }
    match records[1].view() {
        View::PcapPacket(p) => {
            assert_eq!(
                (p.ts_sec, p.ts_frac, p.incl_len, p.orig_len),
                (1, 999_999, 3, 3)
            );
            assert_eq!(&p.data[..], b"abc");
        }
        other => panic!("expected a packet, got {other:?}"),
    }
    assert_eq!(records[2].offset(), 24 + 16 + 3);
    assert_eq!(copy(&file), file);
}

#[test]
fn a_big_endian_nanosecond_pcap_reads_and_copies() {
    let file = pcap(Order::Big, true, 1500, &[(7, 999_999_999, &[9; 20], 1400)]);
    let records = read_all(&file).expect("the file reads");
    match records[0].view() {
        View::PcapHeader(h) => {
            assert_eq!(
                h.ts_resolution,
                pcap_file::pcap::PcapTsResolution::NanoSecond
            );
            assert_eq!(h.endianness, pcap_file::Endianness::Big);
        }
        other => panic!("expected the pcap header, got {other:?}"),
    }
    match records[1].view() {
        View::PcapPacket(p) => assert_eq!(
            (p.ts_sec, p.ts_frac, p.incl_len, p.orig_len),
            (7, 999_999_999, 20, 1400)
        ),
        other => panic!("expected a packet, got {other:?}"),
    }
    assert_eq!(copy(&file), file);
}

#[test]
fn a_pcap_packet_whose_fields_pcap_rules_refuse_still_copies() {
    // incl_len above the snaplen and a microsecond fraction of a whole second:
    // framing is sound, so the record is kept as it is.
    let file = pcap(Order::Little, false, 4, &[(1, 1_000_000, b"too long", 2)]);
    assert_eq!(copy(&file), file);
}

#[test]
fn a_second_section_in_the_other_byte_order_reads_and_copies() {
    let mut file = Vec::new();
    file.extend(shb(Order::Little, &[]));
    file.extend(idb(Order::Little, 65535, &[]));
    file.extend(epb(Order::Little, 0, 1, b"first", 5, &[]));
    file.extend(shb(Order::Big, &[(1, &b"second"[..]), END_OF_OPTIONS]));
    file.extend(idb(Order::Big, 65535, &[]));
    file.extend(epb(Order::Big, 0, 2, b"second packet", 13, &[]));

    let records = read_all(&file).expect("the file reads");
    assert_eq!(records.len(), 6);
    match records[5].view() {
        View::Block(Block::EnhancedPacket(p)) => assert_eq!(&p.data[..], b"second packet"),
        other => panic!("expected an enhanced packet, got {other:?}"),
    }
    assert_eq!(copy(&file), file);
}

#[test]
fn a_block_pcap_file_cannot_parse_is_kept_unparsed_and_copies() {
    // An enhanced packet naming interface 3 when the section has one interface.
    let mut file = Vec::new();
    file.extend(shb(Order::Little, &[]));
    file.extend(idb(Order::Little, 65535, &[]));
    file.extend(epb(Order::Little, 3, 1, b"x", 1, &[]));
    let records = read_all(&file).expect("the file reads");
    assert!(
        matches!(records[2].view(), View::Unparsed { block_type: 6, .. }),
        "{:?}",
        records[2].view()
    );
    assert_eq!(copy(&file), file);
}

#[test]
fn a_block_longer_than_the_limit_is_refused_before_its_body_is_read() {
    // The length says 2 GiB; the file holds 16 bytes of it. Refusing on the
    // length, not on the missing bytes, shows nothing was allocated or read.
    let mut file = shb(Order::Little, &[]);
    let at = file.len() as u64;
    file.extend(6u32.to_le_bytes());
    file.extend(0x8000_0000u32.to_le_bytes());
    file.extend([0; 8]);
    let limits = Limits {
        max_record: 1 << 20,
    };
    match first_error(&file, limits) {
        Error::TooLarge { offset, len, max } => {
            assert_eq!((offset, len, max), (at, 0x8000_0000, 1 << 20))
        }
        other => panic!("expected TooLarge, got {other:?}"),
    }
}

#[test]
fn a_pcap_packet_longer_than_the_limit_is_refused_before_its_data_is_read() {
    let mut file = pcap(Order::Little, false, 65535, &[]);
    file.extend(1u32.to_le_bytes());
    file.extend(0u32.to_le_bytes());
    file.extend(0xFFFF_FFF0u32.to_le_bytes());
    file.extend(0xFFFF_FFF0u32.to_le_bytes());
    match first_error(&file, Limits::default()) {
        Error::TooLarge { offset, len, max } => {
            assert_eq!((offset, len), (24, 16 + 0xFFFF_FFF0));
            assert_eq!(max, Limits::default().max_record);
        }
        other => panic!("expected TooLarge, got {other:?}"),
    }
}

#[test]
fn the_default_limit_is_16_mib() {
    assert_eq!(Limits::default().max_record, 16 * 1024 * 1024);
}

#[test]
fn a_file_cut_inside_a_block_is_truncated_at_that_block() {
    let mut file = pcapng_mixed();
    let whole = file.len();
    file.truncate(whole - 3);
    let records_before_last = {
        let all = read_all(&pcapng_mixed()).expect("whole file reads");
        all[5].offset()
    };
    match first_error(&file, Limits::default()) {
        Error::Truncated { offset } => assert_eq!(offset, records_before_last),
        other => panic!("expected Truncated, got {other:?}"),
    }
}

#[test]
fn a_file_cut_inside_a_pcap_record_header_is_truncated() {
    let mut file = pcap(Order::Little, false, 65535, &[(1, 0, b"abc", 3)]);
    file.extend([1, 2, 3]);
    match first_error(&file, Limits::default()) {
        Error::Truncated { offset } => assert_eq!(offset, 24 + 16 + 3),
        other => panic!("expected Truncated, got {other:?}"),
    }
}

#[test]
fn a_block_whose_trailing_length_differs_is_malformed() {
    let mut file = shb(Order::Little, &[]);
    let at = file.len() as u64;
    let mut bad = block(Order::Little, 0x0BAD_BEEF, &[0; 4]);
    let n = bad.len();
    bad[n - 4..].copy_from_slice(&20u32.to_le_bytes());
    file.extend(bad);
    match first_error(&file, Limits::default()) {
        Error::Malformed { offset, .. } => assert_eq!(offset, at),
        other => panic!("expected Malformed, got {other:?}"),
    }
}

#[test]
fn a_block_length_that_is_not_a_multiple_of_four_or_under_twelve_is_malformed() {
    for len in [13u32, 8] {
        let mut file = shb(Order::Little, &[]);
        file.extend(0x0BAD_BEEFu32.to_le_bytes());
        file.extend(len.to_le_bytes());
        file.extend([0; 16]);
        assert!(
            matches!(
                first_error(&file, Limits::default()),
                Error::Malformed { .. }
            ),
            "length {len}"
        );
    }
}

#[test]
fn a_file_that_is_neither_format_is_refused() {
    for bytes in [&b""[..], &b"GIF89a"[..], &b"\x0a\x0d\x0d"[..]] {
        assert!(
            matches!(Reader::new(bytes), Err(Error::NotACaptureFile)),
            "{bytes:?}"
        );
    }
}

#[test]
fn a_pcapng_file_must_start_with_a_section_header() {
    // A bad byte-order magic in the first section header.
    let mut file = shb(Order::Little, &[]);
    file[8..12].copy_from_slice(&[1, 2, 3, 4]);
    assert!(matches!(
        first_error(&file, Limits::default()),
        Error::Malformed { offset: 0, .. }
    ));
}

#[test]
fn the_reader_stops_after_an_error() {
    let mut file = pcap(Order::Little, false, 65535, &[(1, 0, b"abc", 3)]);
    file.extend([1, 2, 3]);
    let mut r = Reader::new(&file[..]).expect("reader");
    assert!(r.next().expect("header").is_ok());
    assert!(r.next().expect("packet").is_ok());
    assert!(r.next().expect("error").is_err());
    assert!(r.next().is_none());
}

#[test]
fn the_writer_refuses_records_out_of_order_or_of_the_other_format() {
    let ng = read_all(&pcapng_mixed()).expect("pcapng reads");
    let p = read_all(&pcap(Order::Little, false, 65535, &[(1, 0, b"abc", 3)])).expect("pcap reads");

    let mut w = Writer::new(Vec::new());
    assert!(matches!(w.write(&ng[2]), Err(Error::NoHeader)));
    assert!(matches!(w.write(&p[1]), Err(Error::NoHeader)));

    w.write(&ng[0]).expect("section header first");
    assert!(matches!(w.write(&p[1]), Err(Error::OtherFormat)));
    assert!(matches!(w.write(&p[0]), Err(Error::OtherFormat)));

    let mut w = Writer::new(Vec::new());
    w.write(&p[0]).expect("pcap header first");
    assert!(matches!(w.write(&p[0]), Err(Error::SecondPcapHeader)));
    assert!(matches!(w.write(&ng[0]), Err(Error::OtherFormat)));
}
