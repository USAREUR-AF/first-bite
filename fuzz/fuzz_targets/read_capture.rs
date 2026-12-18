//! Read an arbitrary file as a capture file, then copy it.
//!
//! Input: the file. Every record read starts where the one before it ended,
//! its view can be printed, and it writes back in the order read; what is
//! written equals the input up to the end of the last record read.
#![no_main]

use capfile::{Limits, Reader, Writer};
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    // A low limit, so the refusal of a long record is reached often.
    let limits = Limits { max_record: 1 << 16 };
    let Ok(reader) = Reader::with_limits(data, limits) else {
        return;
    };
    let mut writer = Writer::new(Vec::new());
    let mut end = 0u64;
    for record in reader {
        let Ok(record) = record else {
            break;
        };
        assert_eq!(record.offset(), end);
        end += record.bytes().len() as u64;
        let _ = format!("{:?}", record.view());
        writer.write(&record).expect("records write in the order they were read");
    }
    assert_eq!(writer.into_inner(), &data[..end as usize]);
});
