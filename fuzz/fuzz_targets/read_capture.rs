//! Read an arbitrary file as a capture file, then copy it.
//!
//! Input: the file. Every record read starts where the one before it ended,
//! its view can be printed, and it writes back in the order read; what is
//! written equals the input up to the end of the last record read. Each
//! record's comments, processes and name records are read; a record that
//! takes a new comment reads it back, and name records that encode again
//! read back the same. Every packet goes through a `capfile::Tracker`: an
//! edit that changes nothing gives back its bytes, and chops and a cut to
//! 3 bytes leave no more than 3.
#![no_main]

use capfile::{Limits, PacketEdit, Reader, Record, Tracker, View, Writer};
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    // A low limit, so the refusal of a long record is reached often.
    let limits = Limits { max_record: 1 << 16 };
    let Ok(reader) = Reader::with_limits(data, limits) else {
        return;
    };
    let mut writer = Writer::new(Vec::new());
    let mut tracker = Tracker::default();
    let mut end = 0u64;
    for record in reader {
        let Ok(record) = record else {
            break;
        };
        assert_eq!(record.offset(), end);
        end += record.bytes().len() as u64;
        let _ = format!("{:?}", record.view());
        let _ = record.comments();
        let _ = record.process_threads();
        if tracker.add(&record).is_some() {
            if let Ok(same) = tracker.rewrite(&record, &PacketEdit::default()) {
                assert_eq!(same.bytes(), record.bytes());
            }
            let cut = PacketEdit {
                chop_start: Some((1, 2)),
                chop_end: Some((0, 1)),
                snaplen: Some(3),
                adjust_original: true,
                time: None,
            };
            if let Ok(cut) = tracker.rewrite(&record, &cut) {
                let captured = match cut.view() {
                    View::PcapPacket(p) => p.data.len(),
                    View::Block(capfile::pcap_file::pcapng::Block::EnhancedPacket(p)) => p.data.len(),
                    other => panic!("a rewrite gave {other:?}"),
                };
                assert!(captured <= 3);
            }
        }
        if let Ok(edited) = record.with_comments(&["fuzz"]) {
            assert_eq!(edited.comments().expect("the edited options read"), ["fuzz"]);
        }
        if let Ok(names) = record.name_records() {
            if let Ok(built) = Record::name_resolution(record.endianness(), &names) {
                assert_eq!(built.name_records().expect("built records read"), names);
            }
        }
        writer.write(&record).expect("records write in the order they were read");
    }
    assert_eq!(writer.into_inner(), &data[..end as usize]);
});
