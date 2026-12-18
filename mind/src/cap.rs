//! `mind cap`: work with capture files through `capfile`.
//!
//! `mind cap info` reports what the capinfos manual page describes for a
//! capture file, as a long report for a person or as JSON.

use std::fs::File;
use std::io::{BufReader, Read};
use std::path::Path;
use std::process::ExitCode;
use std::time::Duration;

use capfile::{Compression, Format, Reader, Summary};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};

use crate::cli::{CapAction, CapInfoOpt, CapOpt};

pub fn run(opt: &CapOpt) -> ExitCode {
    match &opt.action {
        CapAction::Info(info) => run_info(info),
    }
}

fn run_info(opt: &CapInfoOpt) -> ExitCode {
    let mut failed = false;
    let mut reports = Vec::new();
    let mut printed = false;
    for path in &opt.files {
        match FileInfo::read(path) {
            Ok(info) if opt.json => reports.push(info.json()),
            Ok(info) => {
                if printed {
                    println!();
                }
                print!("{}", info.long());
                printed = true;
            }
            Err(e) => {
                eprintln!("mind cap info: {}: {e}", path.display());
                failed = true;
            }
        }
    }
    if opt.json {
        println!("{}", Value::Array(reports));
    }
    if failed {
        ExitCode::from(1)
    } else {
        ExitCode::SUCCESS
    }
}

/// One file's report: its summary and what is known of the file itself.
pub struct FileInfo {
    pub path: String,
    pub size: u64,
    pub sha256: String,
    pub summary: Summary,
}

impl FileInfo {
    pub fn read(path: &Path) -> Result<FileInfo, String> {
        let file = File::open(path).map_err(|e| e.to_string())?;
        let size = file.metadata().map_err(|e| e.to_string())?.len();
        let reader = Reader::open(BufReader::new(file)).map_err(|e| e.to_string())?;
        let summary = Summary::read(reader).map_err(|e| e.to_string())?;

        let mut hasher = Sha256::new();
        let mut file = File::open(path).map_err(|e| e.to_string())?;
        let mut buf = vec![0u8; 1 << 16];
        loop {
            let n = file.read(&mut buf).map_err(|e| e.to_string())?;
            if n == 0 {
                break;
            }
            hasher.update(&buf[..n]);
        }
        let sha256 = hasher
            .finalize()
            .iter()
            .map(|b| format!("{b:02x}"))
            .collect();

        Ok(FileInfo {
            path: path.display().to_string(),
            size,
            sha256,
            summary,
        })
    }

    pub fn json(&self) -> Value {
        let s = &self.summary;
        json!({
            "file": self.path,
            "format": format_name(s.format),
            "compression": compression_name(s.compression),
            "file_size": self.size,
            "sha256": self.sha256,
            "packets": s.packets,
            "data_bytes": s.data_bytes,
            "captured_bytes": s.captured_bytes,
            "truncated_packets": s.truncated_packets,
            "snaplen": s.snaplen,
            "link_types": s.link_types.iter().map(|&t| json!({"value": t, "name": link_type_name(t)})).collect::<Vec<_>>(),
            "earliest": s.earliest.map(utc),
            "latest": s.latest.map(utc),
            "earliest_unix_ns": s.earliest.map(|t| t.as_nanos() as u64),
            "latest_unix_ns": s.latest.map(|t| t.as_nanos() as u64),
            "duration_seconds": s.duration().map(|d| d.as_secs_f64()),
            "data_bytes_per_second": s.data_bytes_per_second(),
            "data_bits_per_second": s.data_bytes_per_second().map(|r| r * 8.0),
            "average_packet_size": s.average_packet_size(),
            "packets_per_second": s.packets_per_second(),
            "in_time_order": s.in_time_order,
            "sections": s.sections,
            "interfaces": s.interfaces.iter().map(|i| json!({
                "section": i.section,
                "link_type": i.link_type,
                "link_type_name": link_type_name(i.link_type),
                "snaplen": i.snaplen,
                "name": i.name,
                "description": i.description,
                "packets": i.packets,
            })).collect::<Vec<_>>(),
            "capture_comments": s.capture_comments,
            "packet_comments": s.packet_comments.iter().map(|(n, c)| json!({"packet": n, "comment": c})).collect::<Vec<_>>(),
            "resolved_ipv4": s.resolved_ipv4,
            "resolved_ipv6": s.resolved_ipv6,
        })
    }

    pub fn long(&self) -> String {
        let s = &self.summary;
        let mut out = String::new();
        let mut line = |label: &str, value: String| {
            out.push_str(&format!("{:<22}{value}\n", format!("{label}:")));
        };
        line("File name", printable(&self.path));
        line(
            "File type",
            match s.compression {
                Compression::None => format_name(s.format).to_string(),
                c => format!("{}, {}", format_name(s.format), compression_name(c)),
            },
        );
        line(
            "Encapsulation",
            s.link_types
                .iter()
                .map(|&t| match link_type_name(t) {
                    Some(name) => format!("{name} ({t})"),
                    None => t.to_string(),
                })
                .collect::<Vec<_>>()
                .join(", "),
        );
        line(
            "Snaplen",
            s.snaplen.map_or("none".into(), |n| format!("{n} bytes")),
        );
        line("Packets", s.packets.to_string());
        line("Truncated packets", s.truncated_packets.to_string());
        line("File size", format!("{} bytes", self.size));
        line("Data size", format!("{} bytes", s.data_bytes));
        line("Captured size", format!("{} bytes", s.captured_bytes));
        line("Earliest packet", s.earliest.map_or("n/a".into(), utc));
        line("Latest packet", s.latest.map_or("n/a".into(), utc));
        line(
            "Duration",
            s.duration().map_or("n/a".into(), |d| {
                format!("{}.{:09} s", d.as_secs(), d.subsec_nanos())
            }),
        );
        line("Data byte rate", rate(s.data_bytes_per_second(), "bytes/s"));
        line(
            "Data bit rate",
            rate(s.data_bytes_per_second().map(|r| r * 8.0), "bits/s"),
        );
        line(
            "Average packet size",
            rate(s.average_packet_size(), "bytes"),
        );
        line(
            "Average packet rate",
            rate(s.packets_per_second(), "packets/s"),
        );
        line(
            "Strict time order",
            if s.in_time_order { "yes" } else { "no" }.into(),
        );
        line("SHA-256", self.sha256.clone());
        line("Sections", s.sections.to_string());
        line(
            "Resolved addresses",
            format!("{} IPv4, {} IPv6", s.resolved_ipv4, s.resolved_ipv6),
        );
        for c in &s.capture_comments {
            line("Capture comment", printable(c));
        }
        line("Interfaces", s.interfaces.len().to_string());
        for (n, i) in s.interfaces.iter().enumerate() {
            let link = match link_type_name(i.link_type) {
                Some(name) => format!("{name} ({})", i.link_type),
                None => i.link_type.to_string(),
            };
            let mut text = format!(
                "  {n}: section {}, {link}, snaplen {}",
                i.section, i.snaplen
            );
            if let Some(name) = &i.name {
                text.push_str(&format!(", name {}", printable(name)));
            }
            if let Some(d) = &i.description {
                text.push_str(&format!(", description {}", printable(d)));
            }
            text.push_str(&format!(", {} packets\n", i.packets));
            out.push_str(&text);
        }
        if !s.packet_comments.is_empty() {
            out.push_str("Packet comments:\n");
            for (n, c) in &s.packet_comments {
                out.push_str(&format!("  packet {n}: {}\n", printable(c)));
            }
        }
        out
    }
}

fn rate(value: Option<f64>, unit: &str) -> String {
    value.map_or("n/a".into(), |v| format!("{v:.3} {unit}"))
}

/// Text from the file with its control characters escaped, so a comment
/// cannot break the report's lines.
fn printable(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    for c in text.chars() {
        match c {
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if c.is_control() => out.push_str(&format!("\\u{{{:x}}}", c as u32)),
            c => out.push(c),
        }
    }
    out
}

fn format_name(format: Option<Format>) -> &'static str {
    match format {
        Some(Format::Pcap) => "pcap",
        Some(Format::PcapNg) => "pcapng",
        None => "none",
    }
}

fn compression_name(c: Compression) -> &'static str {
    match c {
        Compression::None => "none",
        Compression::Gzip => "gzip",
        Compression::Zstd => "zstd",
        Compression::Lz4 => "lz4",
    }
}

/// Names from the tcpdump.org LINKTYPE registry, for the values a sensor
/// capture is likely to hold; others are shown as their number.
fn link_type_name(value: u32) -> Option<&'static str> {
    const USER: [&str; 16] = [
        "USER0", "USER1", "USER2", "USER3", "USER4", "USER5", "USER6", "USER7", "USER8", "USER9",
        "USER10", "USER11", "USER12", "USER13", "USER14", "USER15",
    ];
    Some(match value {
        0 => "NULL",
        1 => "ETHERNET",
        9 => "PPP",
        101 => "RAW",
        105 => "IEEE802_11",
        108 => "LOOP",
        113 => "LINUX_SLL",
        127 => "IEEE802_11_RADIOTAP",
        147..=162 => USER[(value - 147) as usize],
        228 => "IPV4",
        229 => "IPV6",
        276 => "LINUX_SLL2",
        _ => return None,
    })
}

/// A time since 1970-01-01 UTC as RFC 3339 with nanoseconds.
fn utc(t: Duration) -> String {
    let secs = t.as_secs();
    let (days, rest) = (secs / 86_400, secs % 86_400);
    let (y, m, d) = civil_from_days(days as i64);
    format!(
        "{y:04}-{m:02}-{d:02}T{:02}:{:02}:{:02}.{:09}Z",
        rest / 3600,
        rest % 3600 / 60,
        rest % 60,
        t.subsec_nanos()
    )
}

/// The proleptic Gregorian date of a count of days since 1970-01-01, by
/// Howard Hinnant's days-to-civil algorithm.
fn civil_from_days(z: i64) -> (i64, u32, u32) {
    let z = z + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z.rem_euclid(146_097);
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = (doy - (153 * mp + 2) / 5 + 1) as u32;
    let m = if mp < 10 { mp + 3 } else { mp - 9 } as u32;
    let y = yoe + era * 400 + i64::from(m <= 2);
    (y, m, d)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn times_are_written_in_utc_with_nanoseconds() {
        assert_eq!(utc(Duration::ZERO), "1970-01-01T00:00:00.000000000Z");
        assert_eq!(
            utc(Duration::new(951_782_400, 1)),
            "2000-02-29T00:00:00.000000001Z"
        );
        assert_eq!(
            utc(Duration::new(4_107_542_399, 999_999_999)),
            "2100-02-28T23:59:59.999999999Z"
        );
        assert_eq!(
            utc(Duration::new(1_772_625_600, 0)),
            "2026-03-04T12:00:00.000000000Z"
        );
    }

    #[test]
    fn control_characters_in_file_text_are_escaped() {
        assert_eq!(printable("a\nb\tc\u{1b}"), "a\\nb\\tc\\u{1b}");
    }
}
