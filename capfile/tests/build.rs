//! A file built from packets, compared with the same blocks built by hand.

mod vectors;

use std::time::Duration;

use capfile::{Direction, NewCapture, Writer};
use vectors::{epb, idb, shb, Order, END_OF_OPTIONS};

const O: Order = Order::Little;

#[test]
fn a_built_file_has_the_draft_layout() {
    let (mut new, head) = NewCapture::new(1, 100, Some("sensor")).expect("builds");
    let mut w = Writer::new(Vec::new());
    for r in &head {
        w.write(r).expect("writes");
    }
    let t = Duration::new(5, 7);
    for (data, direction) in [
        (&b"abc"[..], None),
        (b"", Some(Direction::Inbound)),
        (b"abcd", Some(Direction::Outbound)),
    ] {
        w.write(&new.packet(t, data, direction).expect("builds"))
            .expect("writes");
    }
    let ts = 5_000_000_007;
    let expected = [
        shb(O, &[]),
        idb(O, 100, &[(2, b"sensor"), (9, &[9]), END_OF_OPTIONS]),
        epb(O, 0, ts, b"abc", 3, &[]),
        epb(O, 0, ts, b"", 0, &[(2, &[1, 0, 0, 0]), END_OF_OPTIONS]),
        epb(O, 0, ts, b"abcd", 4, &[(2, &[2, 0, 0, 0]), END_OF_OPTIONS]),
    ]
    .concat();
    assert_eq!(w.into_inner(), expected);
}

#[test]
fn what_the_fields_cannot_hold_is_refused() {
    assert!(NewCapture::new(65536, 0, None).is_err());
    assert!(NewCapture::new(1, 0, Some(&"n".repeat(65536))).is_err());
    let (mut new, _) = NewCapture::new(1, 0, None).expect("builds");
    assert!(new.packet(Duration::from_secs(1 << 40), b"", None).is_err());
}
