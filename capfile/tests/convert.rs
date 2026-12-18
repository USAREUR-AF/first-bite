//! Capture files converted between pcap and pcapng, against files built from
//! the field layouts of draft-ietf-opsawg-pcap section 4 and
//! draft-ietf-opsawg-pcapng sections 4.1 to 4.4.

mod vectors;

use capfile::pcap_file::pcap::PcapTsResolution::{self, MicroSecond, NanoSecond};
use capfile::{Error, Reader, ToPcap, ToPcapNg, Writer};
use vectors::*;

fn to_pcapng(file: &[u8]) -> Result<Vec<u8>, Error> {
    let mut convert = ToPcapNg::default();
    let mut w = Writer::new(Vec::new());
    for r in Reader::new(file)? {
        for out in convert.add(&r?)? {
            w.write(&out)?;
        }
    }
    Ok(w.into_inner())
}

fn to_pcap(file: &[u8], resolution: PcapTsResolution) -> Result<Vec<u8>, Error> {
    let mut convert = ToPcap::new(resolution);
    let mut w = Writer::new(Vec::new());
    for r in Reader::new(file)? {
        for out in convert.add(&r?)? {
            w.write(&out)?;
        }
    }
    if let Some(h) = convert.header()? {
        w.write(&h)?;
    }
    Ok(w.into_inner())
}

/// The pcap file with another LinkType and additional information field.
fn with_link_field(o: Order, mut pcap: Vec<u8>, field: u32) -> Vec<u8> {
    pcap[20..24].copy_from_slice(&o.u32(field));
    pcap
}

#[test]
fn a_pcap_file_becomes_one_section_with_one_interface() {
    for o in [Order::Little, Order::Big] {
        let file = pcap(
            o,
            false,
            65535,
            &[(7, 5, b"abcde", 60), (8, 999_999, b"", 0)],
        );
        let expected = [
            shb(o, &[]),
            idb(o, 65535, &[]),
            epb(o, 0, 7_000_005, b"abcde", 60, &[]),
            epb(o, 0, 8_999_999, b"", 0, &[]),
        ]
        .concat();
        assert_eq!(to_pcapng(&file).unwrap(), expected);
    }
}

#[test]
fn nanosecond_pcap_times_keep_their_units() {
    let o = Order::Little;
    let file = pcap(o, true, 96, &[(u32::MAX, 999_999_999, b"ab", 2)]);
    let ts = u64::from(u32::MAX) * 1_000_000_000 + 999_999_999;
    let expected = [
        shb(o, &[]),
        idb(o, 96, &[(9, &[9][..]), END_OF_OPTIONS]),
        epb(o, 0, ts, b"ab", 2, &[]),
    ]
    .concat();
    assert_eq!(to_pcapng(&file).unwrap(), expected);
}

#[test]
fn the_fcs_length_moves_between_16_bit_words_and_bits() {
    let o = Order::Big;
    // FCS len 2, the P bit, link type 1.
    let file = with_link_field(o, pcap(o, false, 100, &[(1, 0, b"x", 1)]), 0x2400_0001);
    let ng = [
        shb(o, &[]),
        idb(o, 100, &[(13, &[32][..]), END_OF_OPTIONS]),
        epb(o, 0, 1_000_000, b"x", 1, &[]),
    ]
    .concat();
    assert_eq!(to_pcapng(&file).unwrap(), ng);
    assert_eq!(to_pcap(&ng, MicroSecond).unwrap(), file);
}

#[test]
fn reserved_bits_in_the_link_type_field_are_an_error() {
    let o = Order::Little;
    for field in [0x0800_0001, 0x0001_0001] {
        let file = with_link_field(o, pcap(o, false, 100, &[]), field);
        assert!(matches!(to_pcapng(&file), Err(Error::Unencodable(_))));
    }
}

#[test]
fn a_pcap_file_converted_and_converted_back_is_identical() {
    for o in [Order::Little, Order::Big] {
        for (nano, resolution) in [(false, MicroSecond), (true, NanoSecond)] {
            let file = pcap(
                o,
                nano,
                2048,
                &[(7, 5, b"abcde", 60), (9, 6, b"abcdefgh", 8)],
            );
            let back = to_pcap(&to_pcapng(&file).unwrap(), resolution).unwrap();
            assert_eq!(back, file);
        }
    }
}

#[test]
fn a_pcapng_file_becomes_pcap_without_what_pcap_cannot_hold() {
    let o = Order::Little;
    let file = to_pcap(&pcapng_mixed(), MicroSecond).unwrap();
    let ts = 0x1_0000_0002u64;
    let expected = pcap(
        o,
        false,
        65535,
        &[(
            (ts / 1_000_000) as u32,
            (ts % 1_000_000) as u32,
            &[0xde, 0xad, 0xbe, 0xef, 0x01],
            60,
        )],
    );
    assert_eq!(file, expected);
}

#[test]
fn times_are_cut_to_the_units_of_the_pcap_file() {
    let o = Order::Little;
    let (code, nanos) = if_tsresol(9);
    let file = [
        shb(o, &[]),
        idb(o, 100, &[(code, &nanos[..]), END_OF_OPTIONS]),
        epb(o, 0, 5_123_456_789, b"x", 1, &[]),
    ]
    .concat();
    assert_eq!(
        to_pcap(&file, NanoSecond).unwrap(),
        pcap(o, true, 100, &[(5, 123_456_789, b"x", 1)])
    );
    assert_eq!(
        to_pcap(&file, MicroSecond).unwrap(),
        pcap(o, false, 100, &[(5, 123_456, b"x", 1)])
    );
}

#[test]
fn a_pcap_file_changes_its_time_units() {
    let o = Order::Big;
    let micro = pcap(o, false, 100, &[(5, 123_456, b"x", 1)]);
    let nano = pcap(o, true, 100, &[(5, 123_456_000, b"x", 1)]);
    assert_eq!(to_pcap(&micro, NanoSecond).unwrap(), nano);
    assert_eq!(to_pcap(&nano, MicroSecond).unwrap(), micro);
    assert_eq!(to_pcap(&micro, MicroSecond).unwrap(), micro);
}

#[test]
fn sections_in_the_other_byte_order_join_the_one_pcap_file() {
    let (l, b) = (Order::Little, Order::Big);
    let file = [
        shb(b, &[]),
        idb(b, 100, &[]),
        epb(b, 0, 1_000_000, b"a", 1, &[]),
        shb(l, &[]),
        idb(l, 100, &[]),
        epb(l, 0, 2_000_000, b"b", 1, &[]),
    ]
    .concat();
    assert_eq!(
        to_pcap(&file, MicroSecond).unwrap(),
        pcap(b, false, 100, &[(1, 0, b"a", 1), (2, 0, b"b", 1)])
    );
}

#[test]
fn a_packet_of_a_second_link_type_is_refused() {
    let o = Order::Little;
    let mut raw = idb(o, 100, &[]);
    raw[8..10].copy_from_slice(&o.u16(101));
    let first = epb(o, 0, 1, b"a", 1, &[]);
    let second = epb(o, 1, 2, b"b", 1, &[]);
    let file = [shb(o, &[]), idb(o, 100, &[]), raw, first].concat();
    // An interface without packets does not matter.
    assert_eq!(
        to_pcap(&file, MicroSecond).unwrap(),
        pcap(o, false, 100, &[(0, 1, b"a", 1)])
    );
    let error = to_pcap(&[file, second].concat(), MicroSecond).unwrap_err();
    assert!(error.to_string().contains("link type 101"), "{error}");
}

#[test]
fn a_simple_packet_is_refused_because_it_has_no_time() {
    let o = Order::Little;
    let simple = block(o, 3, &[&o.u32(4)[..], b"abcd"].concat());
    let file = [shb(o, &[]), idb(o, 100, &[]), simple].concat();
    let error = to_pcap(&file, MicroSecond).unwrap_err();
    assert!(error.to_string().contains("no time"), "{error}");
}

#[test]
fn the_pcap_snaplen_is_never_zero_and_never_under_a_packet() {
    let o = Order::Little;
    let unlimited = [shb(o, &[]), idb(o, 0, &[]), epb(o, 0, 1, b"a", 1, &[])].concat();
    assert_eq!(
        to_pcap(&unlimited, MicroSecond).unwrap(),
        pcap(o, false, 262_144, &[(0, 1, b"a", 1)])
    );
    let head = [shb(o, &[]), idb(o, 2, &[])].concat();
    let long_first = [&head[..], &epb(o, 0, 1, b"abcd", 4, &[])].concat();
    assert_eq!(
        to_pcap(&long_first, MicroSecond).unwrap(),
        pcap(o, false, 4, &[(0, 1, b"abcd", 4)])
    );
    let long_later = [long_first, epb(o, 0, 2, b"abcdef", 6, &[])].concat();
    let error = to_pcap(&long_later, MicroSecond).unwrap_err();
    assert!(error.to_string().contains("snaplen"), "{error}");
}

#[test]
fn a_time_past_2106_is_refused() {
    let o = Order::Little;
    let ts = (u64::from(u32::MAX) + 1) * 1_000_000;
    let file = [shb(o, &[]), idb(o, 9, &[]), epb(o, 0, ts, b"a", 1, &[])].concat();
    assert!(matches!(
        to_pcap(&file, MicroSecond),
        Err(Error::Unencodable(_))
    ));
}

#[test]
fn a_file_without_packets_keeps_its_interface_in_the_header() {
    let o = Order::Big;
    let empty = [shb(o, &[]), idb(o, 77, &[])].concat();
    assert_eq!(
        to_pcap(&empty, MicroSecond).unwrap(),
        pcap(o, false, 77, &[])
    );
    // No interface names a link type, so there is no header to write.
    let error = to_pcap(&shb(o, &[]), MicroSecond).unwrap_err();
    assert!(error.to_string().contains("interface"), "{error}");
}

#[test]
fn after_a_restart_the_next_packet_brings_a_header() {
    let o = Order::Little;
    let file = [
        shb(o, &[]),
        idb(o, 100, &[]),
        epb(o, 0, 1, b"a", 1, &[]),
        epb(o, 0, 2, b"b", 1, &[]),
    ]
    .concat();
    let mut convert = ToPcap::new(MicroSecond);
    let mut counts = Vec::new();
    for r in Reader::new(&file[..]).unwrap() {
        counts.push(convert.add(&r.unwrap()).unwrap().len());
        convert.restart();
    }
    assert_eq!(counts, [0, 0, 2, 2]);
}
