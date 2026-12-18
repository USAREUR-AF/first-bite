//! A file built from packets, compared with the same blocks built by hand.

mod vectors;

use std::time::Duration;

use capfile::{Direction, NewCapture, NewInterface, NewPacket, Writer};
use vectors::{epb, idb, shb, Order, END_OF_OPTIONS};

const O: Order = Order::Little;

fn interface(link_type: u32, snaplen: u32, name: Option<&str>) -> NewInterface<'_> {
    NewInterface {
        link_type,
        snaplen,
        name,
        ..Default::default()
    }
}

#[test]
fn a_built_file_has_the_draft_layout() {
    let (mut new, head) = NewCapture::new(&interface(1, 100, Some("sensor"))).expect("builds");
    let mut w = Writer::new(Vec::new());
    for r in &head {
        w.write(r).expect("writes");
    }
    let t = Duration::new(5, 7);
    for (data, direction, id) in [
        (&b"abc"[..], None, None),
        (b"", Some(Direction::Inbound), None),
        (b"abcd", Some(Direction::Outbound), Some(0x0102)),
        (b"a", None, Some(0)),
    ] {
        let packet = NewPacket {
            time: t,
            data,
            direction,
            id,
            ..Default::default()
        };
        w.write(&new.packet(&packet).expect("builds"))
            .expect("writes");
    }
    let ts = 5_000_000_007;
    let expected = [
        shb(O, &[]),
        idb(O, 100, &[(2, b"sensor"), (9, &[9]), END_OF_OPTIONS]),
        epb(O, 0, ts, b"abc", 3, &[]),
        epb(O, 0, ts, b"", 0, &[(2, &[1, 0, 0, 0]), END_OF_OPTIONS]),
        epb(
            O,
            0,
            ts,
            b"abcd",
            4,
            &[
                (2, &[2, 0, 0, 0]),
                (5, &[2, 1, 0, 0, 0, 0, 0, 0]),
                END_OF_OPTIONS,
            ],
        ),
        epb(O, 0, ts, b"a", 1, &[(5, &[0; 8]), END_OF_OPTIONS]),
    ]
    .concat();
    assert_eq!(w.into_inner(), expected);
}

#[test]
fn what_the_fields_cannot_hold_is_refused() {
    assert!(NewCapture::new(&interface(65536, 0, None)).is_err());
    assert!(NewCapture::new(&interface(1, 0, Some(&"n".repeat(65536)))).is_err());
    let (mut new, _) = NewCapture::new(&interface(1, 0, None)).expect("builds");
    let late = NewPacket {
        time: Duration::from_secs(1 << 40),
        ..Default::default()
    };
    assert!(new.packet(&late).is_err());
    let elsewhere = NewPacket {
        interface: 1,
        ..Default::default()
    };
    assert!(new.packet(&elsewhere).is_err());
    let shorter = NewPacket {
        data: b"abcd",
        original_len: Some(3),
        ..Default::default()
    };
    assert!(new.packet(&shorter).is_err());
}

#[test]
fn a_section_holds_packets_of_several_interfaces() {
    let (mut new, head) = NewCapture::new(&interface(1, 0, Some("a"))).expect("builds");
    let mut w = Writer::new(Vec::new());
    for r in &head {
        w.write(r).expect("writes");
    }
    let second = NewInterface {
        description: Some("uplink"),
        filter: Some("udp"),
        ..interface(1, 9, Some("b"))
    };
    let (number, record) = new.interface(&second).expect("builds");
    assert_eq!(number, 1);
    w.write(&record).expect("writes");
    for interface in [1, 0] {
        let packet = NewPacket {
            interface,
            data: b"abcd",
            ..Default::default()
        };
        w.write(&new.packet(&packet).expect("builds"))
            .expect("writes");
    }
    let expected = [
        shb(O, &[]),
        idb(O, 0, &[(2, b"a"), (9, &[9]), END_OF_OPTIONS]),
        idb(
            O,
            9,
            &[
                (2, b"b"),
                (3, b"uplink"),
                (9, &[9]),
                (11, b"\0udp"),
                END_OF_OPTIONS,
            ],
        ),
        epb(O, 1, 0, b"abcd", 4, &[]),
        epb(O, 0, 0, b"abcd", 4, &[]),
    ]
    .concat();
    assert_eq!(w.into_inner(), expected);
}

#[test]
fn a_cut_packet_keeps_its_original_length() {
    let (mut new, _) = NewCapture::new(&interface(1, 4, None)).expect("builds");
    let packet = NewPacket {
        data: b"abcd",
        original_len: Some(1500),
        ..Default::default()
    };
    let record = new.packet(&packet).expect("builds");
    assert_eq!(record.bytes(), epb(O, 0, 0, b"abcd", 1500, &[]));
}
