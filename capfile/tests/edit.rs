//! Packets numbered, timed and rewritten: cut to a snaplen, given a new
//! time, their original length adjusted. Every other byte of the record is
//! kept, options included.

mod vectors;

use std::time::Duration;

use capfile::{Error, Packet, PacketEdit, Reader, Record, Tracker, View};
use pcap_file::pcapng::Block;
use vectors::{block, epb, idb, if_tsoffset, if_tsresol, pcap, shb, Order, END_OF_OPTIONS};

fn read_all(bytes: &[u8]) -> Vec<Record> {
    Reader::new(bytes)
        .expect("reader")
        .collect::<Result<_, _>>()
        .expect("the file reads")
}

/// Every record through a tracker, with the packets it reports.
fn track(records: &[Record]) -> (Tracker, Vec<Option<Packet>>) {
    let mut t = Tracker::default();
    let packets = records.iter().map(|r| t.add(r)).collect();
    (t, packets)
}

fn nano_section(o: Order, offset: i64, packets: &[Vec<u8>]) -> Vec<u8> {
    let (r, rv) = if_tsresol(9);
    let (f, fv) = if_tsoffset(o, offset);
    let mut file = shb(o, &[]);
    file.extend(idb(o, 65535, &[(r, &rv[..]), (f, &fv[..]), END_OF_OPTIONS]));
    for p in packets {
        file.extend_from_slice(p);
    }
    file
}

#[test]
fn packets_are_numbered_and_timed_in_each_format() {
    let p = read_all(&pcap(
        Order::Little,
        false,
        65535,
        &[(1, 5, b"ab", 2), (2, 0, b"cd", 9)],
    ));
    let (_, got) = track(&p);
    assert_eq!(got[0], None);
    assert_eq!(
        got[1],
        Some(Packet {
            number: 1,
            time: Some(Duration::new(1, 5_000)),
            captured: 2,
            original: 2
        })
    );
    assert_eq!(
        got[2].as_ref().map(|p| (p.number, p.original)),
        Some((2, 9))
    );

    for o in [Order::Little, Order::Big] {
        let file = nano_section(o, 100, &[epb(o, 0, 7, b"xyz", 3, &[])]);
        let (_, got) = track(&read_all(&file));
        assert_eq!(
            got[2],
            Some(Packet {
                number: 1,
                time: Some(Duration::new(100, 7)),
                captured: 3,
                original: 3
            })
        );
    }
}

#[test]
fn a_pcap_packet_is_cut_and_retimed_in_its_file_resolution() {
    for nano in [false, true] {
        let file = pcap(Order::Big, nano, 65535, &[(1, 0, b"abcd", 4)]);
        let records = read_all(&file);
        let (t, _) = track(&records);
        let edit = PacketEdit {
            snaplen: Some(2),
            time: Some(Duration::new(3, 123_456_789)),
            ..PacketEdit::default()
        };
        let out = t.rewrite(&records[1], &edit).expect("rewrites");
        let frac = if nano { 123_456_789 } else { 123_456 };
        let expected = pcap(Order::Big, nano, 65535, &[(3, frac, b"ab", 4)]);
        assert_eq!(out.bytes(), &expected[24..]);
        match out.view() {
            View::PcapPacket(p) => assert_eq!(
                (p.ts_sec, p.ts_frac, p.incl_len, p.orig_len),
                (3, frac, 2, 4)
            ),
            other => panic!("expected a packet, got {other:?}"),
        }

        let adjusted = t
            .rewrite(
                &records[1],
                &PacketEdit {
                    snaplen: Some(2),
                    adjust_original: true,
                    time: None,
                    ..PacketEdit::default()
                },
            )
            .expect("rewrites");
        assert_eq!(
            adjusted.bytes(),
            &pcap(Order::Big, nano, 65535, &[(1, 0, b"ab", 2)])[24..]
        );
    }
}

#[test]
fn an_enhanced_packet_is_cut_and_retimed_and_keeps_its_options() {
    for o in [Order::Little, Order::Big] {
        let opts = [(1, &b"keep"[..]), (0x6666, &b"me too"[..]), END_OF_OPTIONS];
        let file = nano_section(o, 100, &[epb(o, 0, 7, b"abcdef", 60, &opts)]);
        let records = read_all(&file);
        let (t, _) = track(&records);
        let edit = PacketEdit {
            snaplen: Some(4),
            time: Some(Duration::new(150, 9)),
            ..PacketEdit::default()
        };
        let out = t.rewrite(&records[2], &edit).expect("rewrites");
        // 50 s and 9 ns after the interface's offset of 100 s, in nanoseconds.
        assert_eq!(
            out.bytes(),
            &epb(o, 0, 50_000_000_009, b"abcd", 60, &opts)[..]
        );
        match out.view() {
            View::Block(Block::EnhancedPacket(p)) => {
                assert_eq!(p.timestamp, Duration::new(150, 9));
                assert_eq!((&p.data[..], p.original_len), (&b"abcd"[..], 60));
            }
            other => panic!("expected an enhanced packet, got {other:?}"),
        }
        assert_eq!(out.comments().expect("options read"), ["keep"]);

        let mut again = records[..2]
            .iter()
            .flat_map(|r| r.bytes().to_vec())
            .collect::<Vec<_>>();
        again.extend_from_slice(out.bytes());
        let (_, got) = track(&read_all(&again));
        assert_eq!(
            got[2].as_ref().and_then(|p| p.time),
            Some(Duration::new(150, 9))
        );
    }
}

#[test]
fn a_snaplen_above_what_was_captured_changes_nothing() {
    let file = nano_section(
        Order::Little,
        0,
        &[epb(Order::Little, 0, 1, b"abc", 3, &[])],
    );
    let records = read_all(&file);
    let (t, _) = track(&records);
    let out = t
        .rewrite(
            &records[2],
            &PacketEdit {
                snaplen: Some(1500),
                adjust_original: true,
                time: None,
                ..PacketEdit::default()
            },
        )
        .expect("rewrites");
    assert_eq!(out.bytes(), records[2].bytes());
}

#[test]
fn a_time_the_file_cannot_hold_is_refused() {
    let p = read_all(&pcap(Order::Little, false, 65535, &[(1, 0, b"a", 1)]));
    let (t, _) = track(&p);
    let past_2106 = PacketEdit {
        snaplen: None,
        adjust_original: false,
        time: Some(Duration::from_secs(1 << 32)),
        ..PacketEdit::default()
    };
    assert!(matches!(
        t.rewrite(&p[1], &past_2106),
        Err(Error::Unencodable(_))
    ));

    let n = read_all(&nano_section(
        Order::Little,
        100,
        &[epb(Order::Little, 0, 1, b"a", 1, &[])],
    ));
    let (t, _) = track(&n);
    let before_offset = PacketEdit {
        snaplen: None,
        adjust_original: false,
        time: Some(Duration::from_secs(99)),
        ..PacketEdit::default()
    };
    assert!(matches!(
        t.rewrite(&n[2], &before_offset),
        Err(Error::Unencodable(_))
    ));
}

#[test]
fn a_simple_packet_block_cannot_be_rewritten() {
    let o = Order::Little;
    let mut file = shb(o, &[]);
    file.extend(idb(o, 65535, &[]));
    let mut spb = o.u32(4).to_vec();
    spb.extend_from_slice(b"abcd");
    file.extend(block(o, 3, &spb));
    let records = read_all(&file);
    let (t, got) = track(&records);
    assert_eq!(got[2].as_ref().map(|p| (p.number, p.time)), Some((1, None)));
    let cut = PacketEdit {
        snaplen: Some(2),
        adjust_original: false,
        time: None,
        ..PacketEdit::default()
    };
    assert!(matches!(
        t.rewrite(&records[2], &cut),
        Err(Error::Unencodable(_))
    ));
}

#[test]
fn the_headers_are_those_of_the_current_section() {
    let o = Order::Little;
    let mut file = shb(o, &[(1, &b"one"[..]), END_OF_OPTIONS]);
    file.extend(idb(o, 65535, &[]));
    file.extend(epb(o, 0, 1, b"a", 1, &[]));
    file.extend(shb(o, &[(1, &b"two"[..]), END_OF_OPTIONS]));
    file.extend(idb(o, 1500, &[]));
    file.extend(idb(o, 9000, &[]));
    file.extend(epb(o, 1, 2, b"b", 1, &[]));
    let records = read_all(&file);
    let (t, _) = track(&records);
    let headers: Vec<&[u8]> = t.headers().iter().map(Record::bytes).collect();
    assert_eq!(
        headers,
        [records[3].bytes(), records[4].bytes(), records[5].bytes()]
    );

    let p = read_all(&pcap(Order::Little, false, 65535, &[(1, 0, b"a", 1)]));
    let (t, _) = track(&p);
    assert_eq!(t.headers().len(), 1);
    assert_eq!(t.headers()[0].bytes(), p[0].bytes());
}

/// Chop from the start, chop from the end, snaplen, adjust the original
/// length; then the data and original length expected.
type Case<'a> = (
    Option<(usize, usize)>,
    Option<(usize, usize)>,
    Option<usize>,
    bool,
    &'a [u8],
    u32,
);

#[test]
fn bytes_are_chopped_from_the_start_and_the_end_before_the_snaplen() {
    let file = pcap(Order::Little, false, 65535, &[(1, 0, b"0123456789", 10)]);
    let records = read_all(&file);
    let (t, _) = track(&records);
    let cases: [Case; 6] = [
        // Two bytes from the start; two from 3 on; one from the end; two
        // ending one byte before the end; both; then a snaplen of 3.
        (Some((0, 2)), None, None, false, b"23456789", 10),
        (Some((3, 2)), None, None, true, b"01256789", 8),
        (None, Some((0, 1)), None, true, b"012345678", 9),
        (None, Some((1, 2)), None, false, b"01234569", 10),
        (Some((0, 1)), Some((0, 1)), None, true, b"12345678", 8),
        (Some((0, 1)), Some((0, 1)), Some(3), true, b"123", 3),
    ];
    for (start, end, snaplen, adjust, data, original) in cases {
        let edit = PacketEdit {
            chop_start: start,
            chop_end: end,
            snaplen,
            adjust_original: adjust,
            time: None,
        };
        let out = t.rewrite(&records[1], &edit).expect("rewrites");
        match out.view() {
            View::PcapPacket(p) => assert_eq!(
                (&p.data[..], p.orig_len),
                (data, original),
                "{start:?} {end:?}"
            ),
            other => panic!("expected a packet, got {other:?}"),
        }
    }
    // A chop past the end of the packet removes what there is.
    let all = PacketEdit {
        chop_start: Some((8, 100)),
        ..PacketEdit::default()
    };
    match t.rewrite(&records[1], &all).expect("rewrites").view() {
        View::PcapPacket(p) => assert_eq!(&p.data[..], b"01234567"),
        other => panic!("expected a packet, got {other:?}"),
    }
}

#[test]
fn an_enhanced_packet_is_chopped_and_keeps_its_options() {
    let o = Order::Big;
    let opts = [(1, &b"c"[..]), END_OF_OPTIONS];
    let file = nano_section(o, 0, &[epb(o, 0, 5, b"abcdefgh", 8, &opts)]);
    let records = read_all(&file);
    let (t, _) = track(&records);
    let edit = PacketEdit {
        chop_start: Some((0, 3)),
        adjust_original: true,
        ..PacketEdit::default()
    };
    let out = t.rewrite(&records[2], &edit).expect("rewrites");
    assert_eq!(out.bytes(), &epb(o, 0, 5, b"defgh", 5, &opts)[..]);
}

#[test]
fn the_link_type_of_a_pcap_header_or_an_interface_is_replaced() {
    let p = read_all(&pcap(Order::Big, true, 65535, &[(1, 0, b"a", 1)]));
    let h = p[0].with_link_type(101).expect("a pcap header takes one");
    assert_eq!(
        h.bytes(),
        &pcap(Order::Big, true, 65535, &[])[..20]
            .iter()
            .copied()
            .chain(101u32.to_be_bytes())
            .collect::<Vec<_>>()[..]
    );
    match h.view() {
        View::PcapHeader(v) => assert_eq!(u32::from(v.datalink), 101),
        other => panic!("expected the header, got {other:?}"),
    }

    let o = Order::Little;
    let file = nano_section(o, 0, &[]);
    let n = read_all(&file);
    let i = n[1].with_link_type(228).expect("an interface takes one");
    assert_eq!(&i.bytes()[8..10], &228u16.to_le_bytes());
    assert_eq!(&i.bytes()[10..], &n[1].bytes()[10..]);
    match i.view() {
        View::Block(Block::InterfaceDescription(v)) => assert_eq!(u32::from(v.linktype), 228),
        other => panic!("expected an interface, got {other:?}"),
    }
    assert!(
        matches!(n[1].with_link_type(70_000), Err(Error::Unencodable(_))),
        "16 bits in pcapng"
    );
    assert!(
        matches!(n[0].with_link_type(1), Err(Error::Unencodable(_))),
        "a section header has none"
    );
}

#[test]
fn a_section_header_can_be_written_without_its_length() {
    for o in [Order::Little, Order::Big] {
        let mut stated = shb(o, &[]);
        let unstated = stated.clone();
        stated[16..24].copy_from_slice(&match o {
            Order::Little => 1234i64.to_le_bytes(),
            Order::Big => 1234i64.to_be_bytes(),
        });
        let r = read_all(&stated).remove(0).without_section_length();
        assert_eq!(r.bytes(), unstated);
        assert!(
            matches!(r.view(), View::Block(Block::SectionHeader(s)) if s.section_length == -1),
            "{r:?}"
        );
        let interface = read_all(&[stated, idb(o, 65535, &[])].concat()).remove(1);
        let bytes = interface.bytes().to_vec();
        assert_eq!(interface.without_section_length().bytes(), bytes);
    }
}
