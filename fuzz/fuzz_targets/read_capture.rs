//! Read an arbitrary file as a capture file, then copy it.
//!
//! Input: the file. Every record read starts where the one before it ended,
//! its view can be printed, and it writes back in the order read; what is
//! written equals the input up to the end of the last record read. Each
//! record's comments, processes and name records are read; a record that
//! takes a new comment reads it back, and name records that encode again
//! read back the same. Every packet goes through a `capfile::Tracker`: an
//! edit that changes nothing gives back its bytes, and chops and a cut to
//! 3 bytes leave no more than 3. Every record is converted to pcapng and to
//! pcap; what the converters give is written and reads back, with as many
//! packets as went in. The file is merged with itself and put in time order;
//! both results read back with the packets they should have, the second one
//! in order.
#![no_main]

use capfile::pcap_file::pcap::PcapTsResolution;
use capfile::{
    reorder, Limits, Merge, MergeOptions, PacketEdit, Reader, Record, ToPcap, ToPcapNg, Tracker,
    View, Writer,
};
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
    let mut packets = 0;
    let mut to_pcapng = Some(ToPcapNg::default());
    let mut pcapng = (Writer::new(Vec::new()), 0);
    let mut to_pcap = ToPcap::new(PcapTsResolution::NanoSecond);
    let mut pcap = (Writer::new(Vec::new()), 0);
    for record in reader {
        let Ok(record) = record else {
            break;
        };
        assert_eq!(record.offset(), end);
        end += record.bytes().len() as u64;
        let _ = format!("{:?}", record.view());
        let _ = record.comments();
        let _ = record.process_threads();
        let is_packet = tracker.add(&record).is_some();
        packets += usize::from(is_packet);
        // A header that does not convert leaves nothing to put packets in.
        match to_pcapng.as_mut().map(|c| c.add(&record)) {
            Some(Ok(records)) => {
                for r in &records {
                    pcapng.0.write(r).expect("a converted record writes");
                }
                pcapng.1 += usize::from(is_packet);
            }
            Some(Err(_)) => to_pcapng = None,
            None => {}
        }
        // A packet pcap cannot hold is left out; the ones after it still fit.
        if let Ok(records) = to_pcap.add(&record) {
            for r in &records {
                pcap.0.write(r).expect("a converted record writes");
            }
            pcap.1 += usize::from(!records.is_empty());
        }
        if is_packet {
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
    for (writer, expected) in [pcapng, pcap] {
        let file = writer.into_inner();
        if file.is_empty() {
            continue;
        }
        let mut tracker = Tracker::default();
        let read = Reader::new(&file[..])
            .expect("a converted file opens")
            .filter(|r| tracker.add(r.as_ref().expect("a converted record reads")).is_some())
            .count();
        assert_eq!(read, expected);
    }

    let file = &data[..end as usize];
    if file.is_empty() {
        return;
    }
    let open = || Reader::with_limits(file, limits).expect("the file opened before");
    if let Ok(merge) = Merge::new(vec![open(), open()], &MergeOptions::default()) {
        if let Ok(records) = merge.collect::<Result<Vec<_>, _>>() {
            assert_eq!(packets_read_back(&records), 2 * packets);
        }
    }
    let records = open().collect::<Result<Vec<_>, _>>().expect("the file read before");
    if let Ok(sorted) = reorder(records) {
        assert_eq!(packets_read_back(&sorted.records), packets);
        assert!(reorder(sorted.records).expect("sorts again").was_in_order);
    }
});

/// Writes the records as a file, reads it and counts its packets.
fn packets_read_back(records: &[Record]) -> usize {
    let mut writer = Writer::new(Vec::new());
    for r in records {
        writer.write(r).expect("the records make a file");
    }
    let file = writer.into_inner();
    let mut tracker = Tracker::default();
    Reader::new(&file[..])
        .expect("the file opens")
        .filter(|r| tracker.add(r.as_ref().expect("the record reads")).is_some())
        .count()
}
