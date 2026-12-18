//! `mind cap info` on capture files built in the test.

use serde_json::Value;
use std::fs;
use std::path::PathBuf;
use std::process::Command;

fn le16(v: &mut Vec<u8>, x: u16) {
    v.extend_from_slice(&x.to_le_bytes());
}

fn le32(v: &mut Vec<u8>, x: u32) {
    v.extend_from_slice(&x.to_le_bytes());
}

/// A pcapng block (draft-ietf-opsawg-pcapng section 3.1), little-endian.
fn block(block_type: u32, body: &[u8]) -> Vec<u8> {
    let len = 12 + body.len() as u32;
    let mut v = Vec::new();
    le32(&mut v, block_type);
    le32(&mut v, len);
    v.extend_from_slice(body);
    le32(&mut v, len);
    v
}

fn option(code: u16, value: &[u8]) -> Vec<u8> {
    let mut v = Vec::new();
    le16(&mut v, code);
    le16(&mut v, value.len() as u16);
    v.extend_from_slice(value);
    v.resize(v.len().div_ceil(4) * 4, 0);
    v
}

/// One section, one Ethernet interface named eth0, three packets one second
/// apart from 2026-03-04T12:00:00Z, the second cut to 10 of its 100 octets
/// and carrying a comment.
fn pcapng() -> Vec<u8> {
    let mut shb = Vec::new();
    le32(&mut shb, 0x1A2B_3C4D);
    le16(&mut shb, 1);
    le16(&mut shb, 0);
    shb.extend_from_slice(&(-1i64).to_le_bytes());
    shb.extend(option(1, b"tap on the sensor link"));
    shb.extend(option(0, b""));

    let mut idb = Vec::new();
    le16(&mut idb, 1);
    le16(&mut idb, 0);
    le32(&mut idb, 1500);
    idb.extend(option(2, b"eth0"));
    idb.extend(option(0, b""));

    let mut file = block(0x0A0D_0D0A, &shb);
    file.extend(block(1, &idb));
    let start = 1_772_625_600u64 * 1_000_000;
    for (i, (captured, original, comment)) in [
        (60u32, 60u32, None),
        (10, 100, Some(&b"look here"[..])),
        (60, 60, None),
    ]
    .into_iter()
    .enumerate()
    {
        let ts = start + i as u64 * 1_000_000;
        let mut epb = Vec::new();
        le32(&mut epb, 0);
        le32(&mut epb, (ts >> 32) as u32);
        le32(&mut epb, ts as u32);
        le32(&mut epb, captured);
        le32(&mut epb, original);
        epb.extend(vec![0xab; captured as usize]);
        epb.resize(epb.len().div_ceil(4) * 4, 0);
        if let Some(c) = comment {
            epb.extend(option(1, c));
            epb.extend(option(0, b""));
        }
        file.extend(block(6, &epb));
    }
    file
}

fn temp(name: &str, bytes: &[u8]) -> PathBuf {
    let path = std::env::temp_dir().join(format!("mind-cap-info-{}-{name}", std::process::id()));
    fs::write(&path, bytes).unwrap();
    path
}

fn cap_info(args: &[&str]) -> (Option<i32>, String, String) {
    let output = Command::new(env!("CARGO_BIN_EXE_mind"))
        .args(["cap", "info"])
        .args(args)
        .output()
        .unwrap();
    (
        output.status.code(),
        String::from_utf8(output.stdout).unwrap(),
        String::from_utf8(output.stderr).unwrap(),
    )
}

#[test]
fn the_json_report_gives_the_facts_of_the_file() {
    let bytes = pcapng();
    let path = temp("a.pcapng", &bytes);
    let (code, out, err) = cap_info(&["--json", path.to_str().unwrap()]);
    fs::remove_file(&path).unwrap();
    assert_eq!(code, Some(0), "{err}");
    let report: Value = serde_json::from_str(&out).unwrap();
    let file = &report[0];
    assert_eq!(file["file"], path.to_str().unwrap());
    assert_eq!(file["format"], "pcapng");
    assert_eq!(file["compression"], "none");
    assert_eq!(file["file_size"], bytes.len());
    assert_eq!(file["packets"], 3);
    assert_eq!(file["data_bytes"], 220);
    assert_eq!(file["captured_bytes"], 130);
    assert_eq!(file["truncated_packets"], 1);
    assert_eq!(file["snaplen"], 1500);
    assert_eq!(
        file["link_types"],
        serde_json::json!([{"value": 1, "name": "ETHERNET"}])
    );
    assert_eq!(file["earliest"], "2026-03-04T12:00:00.000000000Z");
    assert_eq!(file["latest"], "2026-03-04T12:00:02.000000000Z");
    assert_eq!(file["earliest_unix_ns"], 1_772_625_600_000_000_000u64);
    assert_eq!(file["duration_seconds"], 2.0);
    assert_eq!(file["data_bytes_per_second"], 110.0);
    assert_eq!(file["data_bits_per_second"], 880.0);
    assert_eq!(file["packets_per_second"], 1.5);
    assert_eq!(file["in_time_order"], true);
    assert_eq!(
        file["capture_comments"],
        serde_json::json!(["tap on the sensor link"])
    );
    assert_eq!(
        file["packet_comments"],
        serde_json::json!([{"packet": 2, "comment": "look here"}])
    );
    assert_eq!(file["interfaces"][0]["name"], "eth0");
    assert_eq!(file["interfaces"][0]["packets"], 3);
    assert_eq!(file["sha256"].as_str().unwrap().len(), 64);
}

#[test]
fn the_long_report_is_for_a_person() {
    let path = temp("b.pcapng", &pcapng());
    let (code, out, _) = cap_info(&[path.to_str().unwrap()]);
    fs::remove_file(&path).unwrap();
    assert_eq!(code, Some(0));
    for line in [
        "File type:            pcapng",
        "Encapsulation:        ETHERNET (1)",
        "Packets:              3",
        "Truncated packets:    1",
        "Earliest packet:      2026-03-04T12:00:00.000000000Z",
        "Duration:             2.000000000 s",
        "Strict time order:    yes",
        "Capture comment:      tap on the sensor link",
        "  packet 2: look here",
    ] {
        assert!(out.contains(line), "missing {line:?} in\n{out}");
    }
}

#[test]
fn a_file_that_cannot_be_read_is_reported_and_the_others_still_are() {
    let good = temp("c.pcapng", &pcapng());
    let bad = temp("d.txt", b"not a capture");
    let (code, out, err) = cap_info(&["--json", bad.to_str().unwrap(), good.to_str().unwrap()]);
    fs::remove_file(&good).unwrap();
    fs::remove_file(&bad).unwrap();
    assert_eq!(code, Some(1));
    assert!(
        err.contains(bad.to_str().unwrap()) && err.contains("not a pcap or pcapng file"),
        "{err}"
    );
    let report: Value = serde_json::from_str(&out).unwrap();
    assert_eq!(report.as_array().unwrap().len(), 1);
    assert_eq!(report[0]["packets"], 3);
}
