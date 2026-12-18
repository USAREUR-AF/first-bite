//! Read an arbitrary file as a capture file that may be compressed.
//!
//! Input: the file. Its compression is recognised by its first bytes and it
//! is decompressed as it is read: gzip, Zstandard or LZ4. At most 1 MiB of
//! decompressed bytes is read, so an input that expands without bound ends
//! the run instead of filling memory. Every record read is added to a
//! `capfile::Summary`, whose rates are then asked for.
#![no_main]

use std::io::Read;

use capfile::{decompress, Limits, Reader, Summary};
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    let Ok((_, stream)) = decompress(data) else {
        return;
    };
    let limits = Limits { max_record: 1 << 16 };
    let Ok(reader) = Reader::with_limits(stream.take(1 << 20), limits) else {
        return;
    };
    let mut summary = Summary::default();
    for record in reader {
        let Ok(record) = record else {
            break;
        };
        let _ = format!("{:?}", record.view());
        let _ = summary.add(&record);
    }
    let _ = (summary.duration(), summary.data_bytes_per_second(), summary.packets_per_second());
    let _ = summary.average_packet_size();
});
