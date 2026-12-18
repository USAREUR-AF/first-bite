//! Comments (draft-ietf-opsawg-pcapng section 3.5), the process and thread
//! option of the enhanced packet block (4.3) and the name resolution block
//! (4.5).

mod vectors;

use capfile::{Address, Error, NameRecord, ProcessThread, Reader, Record, Writer};
use pcap_file::Endianness;
use vectors::{block, epb, idb, name_value, nrb, pcap, pcapng_mixed, shb, Order, END_OF_OPTIONS};

fn read_all(bytes: &[u8]) -> Vec<Record> {
    Reader::new(bytes)
        .expect("reader")
        .collect::<Result<_, _>>()
        .expect("the file reads")
}

fn write_all<'a>(records: impl IntoIterator<Item = &'a Record>) -> Vec<u8> {
    let mut w = Writer::new(Vec::new());
    for r in records {
        w.write(r).expect("the record writes");
    }
    w.into_inner()
}

fn section(o: Order, rest: &[Vec<u8>]) -> Vec<u8> {
    let mut file = shb(o, &[]);
    file.extend(idb(o, 65535, &[]));
    for b in rest {
        file.extend_from_slice(b);
    }
    file
}

#[test]
fn comments_are_read_from_each_block_that_has_options() {
    let records = read_all(&pcapng_mixed());
    let comments: Vec<Vec<String>> = records
        .iter()
        .map(|r| r.comments().expect("options read"))
        .collect();
    assert_eq!(comments[0], ["a comment"]);
    assert!(comments[1].is_empty());
    assert_eq!(comments[2], ["note"]);
    // The opaque block, the unknown block and the custom block have no
    // options this crate reads.
    assert!(comments[3..].iter().all(Vec::is_empty));
}

#[test]
fn a_comment_ends_at_a_zero_octet() {
    let file = section(
        Order::Little,
        &[epb(
            Order::Little,
            0,
            1,
            b"x",
            1,
            &[(1, &b"ab\0cd"[..]), END_OF_OPTIONS],
        )],
    );
    assert_eq!(read_all(&file)[2].comments().expect("options read"), ["ab"]);
}

#[test]
fn an_option_list_without_an_end_of_options_reads_to_the_end_of_the_block() {
    let file = section(
        Order::Big,
        &[epb(Order::Big, 0, 1, b"x", 1, &[(1, &b"last"[..])])],
    );
    assert_eq!(
        read_all(&file)[2].comments().expect("options read"),
        ["last"]
    );
}

#[test]
fn an_option_longer_than_its_block_is_malformed() {
    let o = Order::Little;
    let mut body = Vec::new();
    for x in [0u32, 0, 1, 1, 1] {
        body.extend(o.u32(x));
    }
    body.extend_from_slice(&[b'x', 0, 0, 0]);
    body.extend(o.u16(1));
    body.extend(o.u16(200));
    body.extend_from_slice(b"shrt");
    let file = section(o, &[block(o, 6, &body)]);
    let records = read_all(&file);
    assert!(matches!(
        records[2].comments(),
        Err(Error::Malformed { .. })
    ));
}

#[test]
fn replacing_comments_keeps_every_other_option_and_record_as_it_was() {
    for o in [Order::Little, Order::Big] {
        let file = section(
            o,
            &[
                epb(
                    o,
                    0,
                    1,
                    b"abc",
                    3,
                    &[
                        (1, &b"old"[..]),
                        (0x6666, &b"keep me"[..]),
                        (1, &b"older"[..]),
                        END_OF_OPTIONS,
                    ],
                ),
                epb(o, 0, 2, b"defg", 4, &[]),
            ],
        );
        let records = read_all(&file);
        let edited = records[2]
            .with_comments(&["new one", "and two"])
            .expect("the packet takes comments");

        assert_eq!(
            edited.comments().expect("options read"),
            ["new one", "and two"]
        );
        assert_eq!(
            edited.bytes(),
            &epb(
                o,
                0,
                1,
                b"abc",
                3,
                &[
                    (0x6666, &b"keep me"[..]),
                    (1, &b"new one"[..]),
                    (1, &b"and two"[..]),
                    END_OF_OPTIONS
                ]
            )[..]
        );

        let out = write_all([&records[0], &records[1], &edited, &records[3]]);
        let again = read_all(&out);
        assert_eq!(
            again[2].comments().expect("options read"),
            ["new one", "and two"]
        );
        assert_eq!(again[3].bytes(), records[3].bytes());
        match again[2].view() {
            capfile::View::Block(pcap_file::pcapng::Block::EnhancedPacket(p)) => {
                assert_eq!(&p.data[..], b"abc")
            }
            other => panic!("expected an enhanced packet, got {other:?}"),
        }
    }
}

#[test]
fn comments_are_added_to_blocks_that_had_no_options_and_removed_from_ones_that_did() {
    let file = pcapng_mixed();
    let records = read_all(&file);

    let idb = records[1]
        .with_comments(&["link to the sensor"])
        .expect("interfaces take comments");
    assert_eq!(
        idb.comments().expect("options read"),
        ["link to the sensor"]
    );

    let bare = section(Order::Little, &[]);
    let bare_idb = &read_all(&bare)[1];
    let commented = bare_idb
        .with_comments(&["first"])
        .expect("an interface with no options takes one");
    assert_eq!(
        commented.bytes(),
        &idb_bytes(Order::Little, &[(1, &b"first"[..]), END_OF_OPTIONS])[..]
    );

    let cleared = records[0]
        .with_comments(&[])
        .expect("the section header takes comments");
    assert!(cleared.comments().expect("options read").is_empty());
    let mut out = cleared.bytes().to_vec();
    for r in &records[1..] {
        out.extend_from_slice(r.bytes());
    }
    assert_eq!(
        read_all(&out)[0].comments().expect("options read"),
        Vec::<String>::new()
    );
}

fn idb_bytes(o: Order, opts: &[(u16, &[u8])]) -> Vec<u8> {
    idb(o, 65535, opts)
}

#[test]
fn a_record_with_no_options_takes_no_comments() {
    let records = read_all(&pcapng_mixed());
    for r in &records[3..] {
        assert!(
            matches!(r.with_comments(&["x"]), Err(Error::NoOptions)),
            "{:?}",
            r.view()
        );
    }
    let p = read_all(&pcap(Order::Little, false, 65535, &[(1, 0, b"abc", 3)]));
    assert!(p[1].comments().expect("a pcap packet has none").is_empty());
    assert!(matches!(p[1].with_comments(&["x"]), Err(Error::NoOptions)));
}

#[test]
fn the_process_and_thread_of_a_packet_are_read_in_the_section_byte_order() {
    for o in [Order::Little, Order::Big] {
        let mut a = o.u32(1234).to_vec();
        a.extend(o.u32(0));
        let mut b = o.u32(5).to_vec();
        b.extend(o.u32(6));
        let file = section(
            o,
            &[epb(
                o,
                0,
                1,
                b"x",
                1,
                &[(8, &a[..]), (8, &b[..]), END_OF_OPTIONS],
            )],
        );
        let records = read_all(&file);
        assert_eq!(
            records[2].process_threads().expect("options read"),
            [
                ProcessThread {
                    process: 1234,
                    thread: 0
                },
                ProcessThread {
                    process: 5,
                    thread: 6
                }
            ]
        );
    }
}

#[test]
fn a_process_and_thread_option_of_the_wrong_length_is_malformed() {
    let o = Order::Little;
    let file = section(
        o,
        &[epb(
            o,
            0,
            1,
            b"x",
            1,
            &[(8, &[1u8, 2, 3, 4][..]), END_OF_OPTIONS],
        )],
    );
    assert!(matches!(
        read_all(&file)[2].process_threads(),
        Err(Error::Malformed { .. })
    ));
}

fn names_file(o: Order) -> (Vec<u8>, Vec<NameRecord>) {
    let ipv4 = name_value(&[192, 0, 2, 1], &["sensor-1.example.org", "sensor-1"]);
    let ipv6 = name_value(
        &[
            0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0x12, 0x34, 0x56, 0x78,
        ],
        &["somehost"],
    );
    let eui48 = name_value(
        &[0x02, 0xca, 0xff, 0xee, 0xf0, 0x0d],
        &["teapot under test"],
    );
    let eui64 = name_value(&[0x02, 0, 0, 0xff, 0xfe, 0, 0, 1], &["radio"]);
    let unknown = name_value(&[9, 9], &["skipped"]);
    let block = nrb(
        o,
        &[
            (1, &ipv4[..]),
            (2, &ipv6[..]),
            (9, &unknown[..]),
            (3, &eui48[..]),
            (4, &eui64[..]),
        ],
        &[
            (2, &b"our_nameserver"[..]),
            (3, &[192u8, 0, 2, 53][..]),
            END_OF_OPTIONS,
        ],
    );
    let expected = vec![
        NameRecord {
            address: Address::Ipv4([192, 0, 2, 1]),
            names: vec!["sensor-1.example.org".into(), "sensor-1".into()],
        },
        NameRecord {
            address: Address::Ipv6([
                0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0x12, 0x34, 0x56, 0x78,
            ]),
            names: vec!["somehost".into()],
        },
        NameRecord {
            address: Address::Eui48([0x02, 0xca, 0xff, 0xee, 0xf0, 0x0d]),
            names: vec!["teapot under test".into()],
        },
        NameRecord {
            address: Address::Eui64([0x02, 0, 0, 0xff, 0xfe, 0, 0, 1]),
            names: vec!["radio".into()],
        },
    ];
    (section(o, &[block]), expected)
}

#[test]
fn name_records_are_read_and_unknown_record_types_skipped() {
    for o in [Order::Little, Order::Big] {
        let (file, expected) = names_file(o);
        let records = read_all(&file);
        assert_eq!(records[2].name_records().expect("records read"), expected);
        assert!(records[1]
            .name_records()
            .expect("not a name block")
            .is_empty());
        assert_eq!(write_all(&records), file);
    }
}

#[test]
fn a_name_record_without_its_terminating_zero_octet_is_malformed() {
    let o = Order::Little;
    let file = section(o, &[nrb(o, &[(1, &[192u8, 0, 2, 1, b'a'][..])], &[])]);
    assert!(matches!(
        read_all(&file)[2].name_records(),
        Err(Error::Malformed { .. })
    ));
}

#[test]
fn a_name_resolution_block_built_from_records_reads_back_the_same() {
    for (o, e) in [
        (Order::Little, Endianness::Little),
        (Order::Big, Endianness::Big),
    ] {
        let (_, expected) = names_file(o);
        let built = Record::name_resolution(e, &expected).expect("the records encode");
        assert_eq!(built.name_records().expect("records read"), expected);
        assert!(matches!(
            built.view(),
            capfile::View::Block(pcap_file::pcapng::Block::NameResolution(_))
        ));

        let base = read_all(&section(o, &[]));
        let out = write_all([&base[0], &base[1], &built]);
        let again = read_all(&out);
        assert_eq!(again[2].name_records().expect("records read"), expected);
        assert_eq!(again[2].bytes(), built.bytes());
    }
}

#[test]
fn a_name_that_holds_a_zero_octet_is_refused() {
    let bad = [NameRecord {
        address: Address::Ipv4([192, 0, 2, 1]),
        names: vec!["a\0b".into()],
    }];
    assert!(matches!(
        Record::name_resolution(Endianness::Little, &bad),
        Err(Error::Unencodable(_))
    ));
    let none = [NameRecord {
        address: Address::Ipv4([192, 0, 2, 1]),
        names: vec![],
    }];
    assert!(matches!(
        Record::name_resolution(Endianness::Little, &none),
        Err(Error::Unencodable(_))
    ));
}

#[test]
fn the_writer_refuses_a_block_in_the_other_byte_order_from_its_section() {
    let (_, expected) = names_file(Order::Little);
    let big = Record::name_resolution(Endianness::Big, &expected).expect("the records encode");
    let little = read_all(&section(Order::Little, &[]));
    let mut w = Writer::new(Vec::new());
    w.write(&little[0]).expect("section header");
    assert!(matches!(w.write(&big), Err(Error::OtherByteOrder)));
}
