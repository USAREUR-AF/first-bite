//! What a capture file holds, summed over its records: the facts the
//! capinfos manual page describes for a capture file.

mod vectors;

use std::time::Duration;

use capfile::{CompressedWriter, Compression, Format, InterfaceSummary, Reader, Summary, Writer};
use vectors::{block, epb, idb, name_value, nrb, pcap, shb, Order, END_OF_OPTIONS};

fn summary(bytes: &[u8]) -> Summary {
    Summary::read(Reader::open(bytes).expect("opens")).expect("reads")
}

#[test]
fn a_pcap_file_is_summed() {
    let file = pcap(
        Order::Little,
        false,
        65535,
        &[
            (10, 500_000, &[1; 60], 60),
            (12, 0, &[2; 3], 60),
            (11, 0, &[3; 40], 40),
        ],
    );
    let s = summary(&file);
    assert_eq!(s.format, Some(Format::Pcap));
    assert_eq!(s.compression, Compression::None);
    assert_eq!(s.packets, 3);
    assert_eq!(s.data_bytes, 160);
    assert_eq!(s.captured_bytes, 103);
    assert_eq!(s.truncated_packets, 1);
    assert_eq!(s.earliest, Some(Duration::new(10, 500_000_000)));
    assert_eq!(s.latest, Some(Duration::new(12, 0)));
    assert_eq!(s.duration(), Some(Duration::from_millis(1500)));
    assert!(
        !s.in_time_order,
        "the third packet is earlier than the second"
    );
    assert_eq!(s.snaplen, Some(65535));
    assert_eq!(s.link_types, [1]);
    assert_eq!(s.sections, 1);
    assert_eq!(
        s.interfaces,
        [InterfaceSummary {
            section: 0,
            link_type: 1,
            snaplen: 65535,
            name: None,
            description: None,
            packets: 3,
        }]
    );
    let rate = s.data_bytes_per_second().expect("a duration");
    assert!((rate - 160.0 / 1.5).abs() < 1e-9);
    assert!((s.packets_per_second().expect("a duration") - 2.0).abs() < 1e-9);
    assert!((s.average_packet_size().expect("packets") - 160.0 / 3.0).abs() < 1e-9);
}

#[test]
fn a_nanosecond_pcap_keeps_its_nanoseconds() {
    let file = pcap(
        Order::Big,
        true,
        0,
        &[(1, 999_999_999, b"x", 1), (2, 1, b"y", 1)],
    );
    let s = summary(&file);
    assert_eq!(s.earliest, Some(Duration::new(1, 999_999_999)));
    assert_eq!(s.latest, Some(Duration::new(2, 1)));
    assert!(s.in_time_order);
    // A snaplen of 0 is no snaplen.
    assert_eq!(s.snaplen, None);
}

#[test]
fn a_pcapng_file_of_two_sections_is_summed_per_interface() {
    let l = Order::Little;
    let b = Order::Big;
    let mut file = shb(l, &[(1, &b"first"[..]), END_OF_OPTIONS]);
    file.extend(idb(
        l,
        1500,
        &[(2, &b"eth0"[..]), (3, &b"tap A"[..]), END_OF_OPTIONS],
    ));
    let mut raw_ip = Vec::new();
    raw_ip.extend(l.u16(101));
    raw_ip.extend(l.u16(0));
    raw_ip.extend(l.u32(0));
    file.extend(block(l, 1, &raw_ip));
    file.extend(epb(
        l,
        0,
        1_000_000,
        &[1; 20],
        20,
        &[(1, &b"c1"[..]), END_OF_OPTIONS],
    ));
    file.extend(epb(l, 1, 2_000_000, &[2; 10], 1500, &[]));
    let v4 = name_value(&[192, 0, 2, 1], &["a"]);
    let v6a = name_value(
        &[0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1],
        &["b"],
    );
    let v6b = name_value(
        &[0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 2],
        &["c"],
    );
    file.extend(nrb(l, &[(1, &v4[..]), (2, &v6a[..]), (2, &v6b[..])], &[]));
    file.extend(shb(b, &[]));
    file.extend(idb(b, 9000, &[]));
    file.extend(epb(
        b,
        0,
        3_000_000,
        &[3; 30],
        30,
        &[(1, &b"c3"[..]), END_OF_OPTIONS],
    ));

    let s = summary(&file);
    assert_eq!(s.format, Some(Format::PcapNg));
    assert_eq!(s.sections, 2);
    assert_eq!(s.packets, 3);
    assert_eq!(s.data_bytes, 1550);
    assert_eq!(s.truncated_packets, 1);
    assert_eq!(s.earliest, Some(Duration::from_secs(1)));
    assert_eq!(s.latest, Some(Duration::from_secs(3)));
    assert!(s.in_time_order);
    assert_eq!(s.link_types, [1, 101]);
    assert_eq!(s.snaplen, Some(9000));
    assert_eq!(s.capture_comments, ["first"]);
    assert_eq!(
        s.packet_comments,
        [(1, "c1".to_string()), (3, "c3".to_string())]
    );
    assert_eq!((s.resolved_ipv4, s.resolved_ipv6), (1, 2));
    let iface = |section, link_type, snaplen, name: Option<&str>, description: Option<&str>| {
        InterfaceSummary {
            section,
            link_type,
            snaplen,
            name: name.map(str::to_string),
            description: description.map(str::to_string),
            packets: 1,
        }
    };
    assert_eq!(
        s.interfaces,
        [
            iface(0, 1, 1500, Some("eth0"), Some("tap A")),
            iface(0, 101, 0, None, None),
            iface(1, 1, 9000, None, None),
        ]
    );
}

#[test]
fn packets_without_a_time_are_counted_without_one() {
    let o = Order::Little;
    let mut file = shb(o, &[]);
    file.extend(idb(o, 65535, &[]));
    // A simple packet block: original length, then the data, padded. What
    // it captures is the lesser of that length and the snaplen (draft
    // section 4.4), here the whole of it.
    let mut spb = o.u32(6).to_vec();
    spb.extend_from_slice(&[9; 6]);
    spb.extend([0, 0]);
    file.extend(block(o, 3, &spb));
    // An enhanced packet naming an interface the section lacks.
    file.extend(epb(o, 4, 5, &[8; 4], 4, &[]));
    let s = summary(&file);
    assert_eq!(s.packets, 2);
    assert_eq!(s.data_bytes, 10);
    assert_eq!(s.earliest, None);
    assert_eq!(s.duration(), None);
    assert_eq!(s.data_bytes_per_second(), None);
    assert_eq!(
        s.interfaces[0].packets, 1,
        "the simple packet belongs to the first interface"
    );
}

#[test]
fn an_empty_capture_has_no_times_or_rates() {
    let s = summary(&pcap(Order::Little, false, 65535, &[]));
    assert_eq!(s.packets, 0);
    assert_eq!((s.earliest, s.latest, s.duration()), (None, None, None));
    assert!(s.in_time_order);
    assert_eq!(s.average_packet_size(), None);
    assert_eq!(s.packets_per_second(), None);
}

#[test]
fn a_compressed_file_reports_its_compression() {
    let file = pcap(Order::Little, false, 65535, &[(1, 0, b"abc", 3)]);
    let records: Vec<_> = Reader::new(&file[..])
        .expect("reader")
        .collect::<Result<_, _>>()
        .expect("reads");
    let mut w = Writer::new(CompressedWriter::new(Vec::new(), Compression::Zstd));
    for r in &records {
        w.write(r).expect("writes");
    }
    let z = w.into_inner().finish().expect("finishes");
    let s = summary(&z);
    assert_eq!(s.compression, Compression::Zstd);
    assert_eq!(s.packets, 1);
}
