//! `mind cap edit` on capture files built in the test, checked with
//! `mind cap info --json` and byte for byte.

use serde_json::Value;
use std::fs;
use std::path::PathBuf;
use std::process::Command;

/// 2026-03-04T12:00:00Z.
const START: u64 = 1_772_625_600;

fn le16(v: &mut Vec<u8>, x: u16) {
    v.extend_from_slice(&x.to_le_bytes());
}

fn le32(v: &mut Vec<u8>, x: u32) {
    v.extend_from_slice(&x.to_le_bytes());
}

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

fn shb() -> Vec<u8> {
    let mut body = Vec::new();
    le32(&mut body, 0x1A2B_3C4D);
    le16(&mut body, 1);
    le16(&mut body, 0);
    body.extend_from_slice(&(-1i64).to_le_bytes());
    block(0x0A0D_0D0A, &body)
}

fn idb() -> Vec<u8> {
    let mut body = Vec::new();
    le16(&mut body, 1);
    le16(&mut body, 0);
    le32(&mut body, 65535);
    block(1, &body)
}

/// An enhanced packet of 40 bytes of `fill`, at START + `seconds` in
/// microseconds, with an optional comment.
fn epb(seconds: u64, fill: u8, comment: Option<&[u8]>) -> Vec<u8> {
    let ts = (START + seconds) * 1_000_000;
    let mut body = Vec::new();
    le32(&mut body, 0);
    le32(&mut body, (ts >> 32) as u32);
    le32(&mut body, ts as u32);
    le32(&mut body, 40);
    le32(&mut body, 40);
    body.extend(vec![fill; 40]);
    if let Some(c) = comment {
        body.extend(option(1, c));
        body.extend(option(0, b""));
    }
    block(6, &body)
}

/// Five packets one second apart; the third has a comment.
fn five() -> (Vec<u8>, Vec<Vec<u8>>) {
    let packets: Vec<Vec<u8>> = (0..5)
        .map(|i| epb(i, i as u8 + 1, (i == 2).then_some(&b"old"[..])))
        .collect();
    let mut file = shb();
    file.extend(idb());
    for p in &packets {
        file.extend_from_slice(p);
    }
    (file, packets)
}

struct Dir(PathBuf);

impl Dir {
    fn new(name: &str) -> Dir {
        let d = std::env::temp_dir().join(format!("mind-cap-edit-{}-{name}", std::process::id()));
        let _ = fs::remove_dir_all(&d);
        fs::create_dir_all(&d).unwrap();
        Dir(d)
    }

    fn file(&self, name: &str, bytes: &[u8]) -> String {
        let p = self.0.join(name);
        fs::write(&p, bytes).unwrap();
        p.to_str().unwrap().to_string()
    }

    fn path(&self, name: &str) -> String {
        self.0.join(name).to_str().unwrap().to_string()
    }
}

impl Drop for Dir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn mind(args: &[&str]) -> (Option<i32>, String, String) {
    let output = Command::new(env!("CARGO_BIN_EXE_mind"))
        .args(args)
        .output()
        .unwrap();
    (
        output.status.code(),
        String::from_utf8(output.stdout).unwrap(),
        String::from_utf8(output.stderr).unwrap(),
    )
}

fn edit(args: &[&str]) {
    let mut all = vec!["cap", "edit"];
    all.extend_from_slice(args);
    let (code, _, err) = mind(&all);
    assert_eq!(code, Some(0), "mind {all:?}: {err}");
}

fn info(path: &str) -> Value {
    let (code, out, err) = mind(&["cap", "info", "--json", path]);
    assert_eq!(code, Some(0), "{err}");
    serde_json::from_str::<Value>(&out).unwrap()[0].clone()
}

fn packets_of(path: &str) -> u64 {
    info(path)["packets"].as_u64().unwrap()
}

#[test]
fn listed_packets_are_dropped_and_the_rest_copied_byte_for_byte() {
    let d = Dir::new("drop");
    let (file, packets) = five();
    let input = d.file("in.pcapng", &file);
    let out = d.path("out.pcapng");
    edit(&[&input, &out, "2", "4-5"]);
    let mut expected = shb();
    expected.extend(idb());
    expected.extend_from_slice(&packets[0]);
    expected.extend_from_slice(&packets[2]);
    assert_eq!(fs::read(&out).unwrap(), expected);
}

#[test]
fn with_keep_only_the_listed_packets_are_written() {
    let d = Dir::new("keep");
    let (file, packets) = five();
    let input = d.file("in.pcapng", &file);
    let out = d.path("out.pcapng");
    edit(&[&input, &out, "--keep", "2-3"]);
    let bytes = fs::read(&out).unwrap();
    assert!(bytes.ends_with(&[packets[1].clone(), packets[2].clone()].concat()));
    assert_eq!(packets_of(&out), 2);
}

#[test]
fn a_time_window_keeps_packets_on_or_after_its_start_and_before_its_end() {
    let d = Dir::new("window");
    let input = d.file("in.pcapng", &five().0);
    for (from, before, expected) in [
        ("2026-03-04T12:00:01Z", "2026-03-04T12:00:03Z", 2),
        (
            "2026-03-04 13:00:01+01:00",
            "2026-03-04T12:00:03.000000001Z",
            3,
        ),
        ("1772625601.5", "1772625700", 3),
        ("1772625601,000000000", "1772625602", 1),
    ] {
        let out = d.path("out.pcapng");
        edit(&[&input, &out, "--from", from, "--before", before]);
        assert_eq!(packets_of(&out), expected, "{from} to {before}");
    }
}

#[test]
fn a_time_without_a_zone_is_refused() {
    let d = Dir::new("zone");
    let input = d.file("in.pcapng", &five().0);
    let (code, _, err) = mind(&[
        "cap",
        "edit",
        &input,
        &d.path("out.pcapng"),
        "--from",
        "2026-03-04T12:00:00",
    ]);
    assert_eq!(code, Some(2), "{err}");
    assert!(err.contains("Z or an offset"), "{err}");
}

#[test]
fn packets_are_cut_to_the_snaplen_and_their_original_length_adjusted_on_request() {
    let d = Dir::new("snap");
    let input = d.file("in.pcapng", &five().0);
    let out = d.path("out.pcapng");
    edit(&[&input, &out, "--snaplen", "10"]);
    let i = info(&out);
    assert_eq!(
        (i["captured_bytes"].as_u64(), i["data_bytes"].as_u64()),
        (Some(50), Some(200))
    );
    assert_eq!(
        i["packet_comments"][0]["comment"], "old",
        "options survive the cut"
    );
    edit(&[&input, &out, "--snaplen", "10", "--adjust-original"]);
    let i = info(&out);
    assert_eq!(
        (i["captured_bytes"].as_u64(), i["data_bytes"].as_u64()),
        (Some(50), Some(50))
    );
}

#[test]
fn times_are_shifted_by_a_signed_number_of_seconds() {
    let d = Dir::new("shift");
    let input = d.file("in.pcapng", &five().0);
    let out = d.path("out.pcapng");
    edit(&[&input, &out, "--time-shift", "-0.5"]);
    assert_eq!(info(&out)["earliest"], "2026-03-04T11:59:59.500000000Z");
    edit(&[&input, &out, "--time-shift", "3600"]);
    assert_eq!(info(&out)["latest"], "2026-03-04T13:00:04.000000000Z");
}

#[test]
fn comments_replace_a_packets_comments_or_are_added_to_them() {
    let d = Dir::new("comment");
    let input = d.file("in.pcapng", &five().0);
    let out = d.path("out.pcapng");
    edit(&[
        &input,
        &out,
        "--comment",
        "3:new",
        "--comment",
        "1:first one",
    ]);
    let comments = info(&out)["packet_comments"].clone();
    assert_eq!(
        comments,
        serde_json::json!([{"packet": 1, "comment": "first one"}, {"packet": 3, "comment": "new"}])
    );
    edit(&[&input, &out, "--comment", "3:new", "--keep-comments"]);
    let comments = info(&out)["packet_comments"].clone();
    assert_eq!(
        comments,
        serde_json::json!([{"packet": 3, "comment": "old"}, {"packet": 3, "comment": "new"}])
    );
}

#[test]
fn a_pcap_file_takes_no_comments() {
    let d = Dir::new("pcapcomment");
    let mut pcap = Vec::new();
    le32(&mut pcap, 0xA1B2_C3D4);
    le16(&mut pcap, 2);
    le16(&mut pcap, 4);
    pcap.extend([0; 8]);
    le32(&mut pcap, 65535);
    le32(&mut pcap, 1);
    let input = d.file("in.pcap", &pcap);
    let (code, _, err) = mind(&[
        "cap",
        "edit",
        &input,
        &d.path("out.pcap"),
        "--comment",
        "1:x",
    ]);
    assert_eq!(code, Some(1));
    assert!(err.contains("pcap"), "{err}");
}

fn split_files(d: &Dir) -> Vec<String> {
    let mut names: Vec<String> = fs::read_dir(&d.0)
        .unwrap()
        .map(|e| e.unwrap().file_name().into_string().unwrap())
        .filter(|n| n.starts_with("out_"))
        .collect();
    names.sort();
    names
}

#[test]
fn split_by_packets_names_each_file_by_its_number_and_first_packet_time() {
    let d = Dir::new("splitn");
    let input = d.file("in.pcapng", &five().0);
    edit(&[&input, &d.path("out.pcapng"), "--split-packets", "2"]);
    let names = split_files(&d);
    assert_eq!(
        names,
        [
            "out_00000_20260304120000.pcapng",
            "out_00001_20260304120002.pcapng",
            "out_00002_20260304120004.pcapng"
        ]
    );
    let counts: Vec<u64> = names.iter().map(|n| packets_of(&d.path(n))).collect();
    assert_eq!(counts, [2, 2, 1]);
}

#[test]
fn split_by_seconds_starts_a_file_each_interval() {
    let d = Dir::new("splits");
    let input = d.file("in.pcapng", &five().0);
    edit(&[&input, &d.path("out.pcapng"), "--split-seconds", "1.5"]);
    let names = split_files(&d);
    let counts: Vec<u64> = names.iter().map(|n| packets_of(&d.path(n))).collect();
    // Intervals from 12:00:00: [0, 1.5) [1.5, 3) [3, 4.5).
    assert_eq!(counts, [2, 1, 2]);
    assert_eq!(names[1], "out_00001_20260304120002.pcapng");
}

#[test]
fn the_output_is_compressed_on_request() {
    let d = Dir::new("compress");
    let input = d.file("in.pcapng", &five().0);
    for kind in ["gzip", "zstd", "lz4"] {
        let out = d.path(&format!("out.{kind}"));
        edit(&[&input, &out, "--compress", kind]);
        let i = info(&out);
        assert_eq!(i["compression"], kind);
        assert_eq!(i["packets"], 5);
    }
}

/// An enhanced packet at START plus `micros`, holding `data`.
fn epb_at(micros: u64, data: &[u8]) -> Vec<u8> {
    let ts = START * 1_000_000 + micros;
    let mut body = Vec::new();
    le32(&mut body, 0);
    le32(&mut body, (ts >> 32) as u32);
    le32(&mut body, ts as u32);
    le32(&mut body, data.len() as u32);
    le32(&mut body, data.len() as u32);
    body.extend_from_slice(data);
    body.resize(body.len().div_ceil(4) * 4, 0);
    block(6, &body)
}

fn file_of(packets: &[Vec<u8>]) -> Vec<u8> {
    let mut file = shb();
    file.extend(idb());
    for p in packets {
        file.extend_from_slice(p);
    }
    file
}

#[test]
fn duplicates_within_the_window_of_packets_are_dropped() {
    let d = Dir::new("dedup");
    // Fills 1 2 1 3 4 5 6 1, one second apart.
    let fills = [1u8, 2, 1, 3, 4, 5, 6, 1];
    let packets: Vec<Vec<u8>> = fills
        .iter()
        .enumerate()
        .map(|(i, f)| epb_at(i as u64 * 1_000_000, &[*f; 40]))
        .collect();
    let input = d.file("in.pcapng", &file_of(&packets));
    let out = d.path("out.pcapng");
    // The third packet repeats the first, within the four before it; the
    // last repeats it too, but four others came between.
    edit(&[&input, &out, "--dedup"]);
    assert_eq!(packets_of(&out), 7);
    let mut expected = shb();
    expected.extend(idb());
    for (i, p) in packets.iter().enumerate() {
        if i != 2 {
            expected.extend_from_slice(p);
        }
    }
    assert_eq!(fs::read(&out).unwrap(), expected);
    // A window of 2 compares with the one packet before only.
    edit(&[&input, &out, "--dedup-window", "2"]);
    assert_eq!(packets_of(&out), 8);
}

#[test]
fn duplicates_within_a_time_window_are_dropped() {
    let d = Dir::new("dedupw");
    let packets = vec![
        epb_at(0, b"same"),
        epb_at(1_000_000, b"else"),
        epb_at(1_400_000, b"same"),
        epb_at(3_000_000, b"same"),
    ];
    let input = d.file("in.pcapng", &file_of(&packets));
    let out = d.path("out.pcapng");
    // The third is 1.4 s after the first: within 1.5 s, dropped. The fourth
    // is 1.6 s after the third, which was dropped, and 3 s after the first.
    edit(&[&input, &out, "--dedup-seconds", "1.5"]);
    assert_eq!(packets_of(&out), 3);
}

#[test]
fn leading_bytes_can_be_left_out_of_the_comparison() {
    let d = Dir::new("dedupi");
    let packets = vec![epb_at(0, b"AAxyz"), epb_at(1, b"BBxyz"), epb_at(2, b"Bz")];
    let input = d.file("in.pcapng", &file_of(&packets));
    let out = d.path("out.pcapng");
    edit(&[&input, &out, "--dedup", "--dedup-ignore", "2"]);
    assert_eq!(
        packets_of(&out),
        2,
        "the second differs only in its first 2 bytes"
    );
}

#[test]
fn bytes_are_chopped_from_the_start_and_the_end() {
    let d = Dir::new("chop");
    let input = d.file("in.pcapng", &file_of(&[epb_at(0, b"0123456789")]));
    let out = d.path("out.pcapng");
    for (args, captured, original) in [
        (vec!["--chop", "4"], 6, 10),
        (vec!["--chop", "-4"], 6, 10),
        (
            vec!["--chop", "2:3", "--chop", "-1", "--adjust-original"],
            6,
            6,
        ),
        (vec!["--chop", "-1:-2", "--snaplen", "5"], 5, 10),
    ] {
        let mut all = vec![input.as_str(), out.as_str()];
        all.extend(args.iter().copied());
        edit(&all);
        let i = info(&out);
        assert_eq!(
            (i["captured_bytes"].as_u64(), i["data_bytes"].as_u64()),
            (Some(captured), Some(original)),
            "{args:?}"
        );
    }
    let (code, _, err) = mind(&["cap", "edit", &input, &out, "--chop", "1", "--chop", "2"]);
    assert_eq!(code, Some(1));
    assert!(err.contains("one --chop from the start"), "{err}");
}

#[test]
fn times_are_put_in_order_by_the_strict_adjustment() {
    let d = Dir::new("strict");
    let packets = vec![
        epb_at(0, b"a"),
        epb_at(2_000_000, b"b"),
        epb_at(1_000_000, b"c"),
        epb_at(3_000_000, b"d"),
    ];
    let input = d.file("in.pcapng", &file_of(&packets));
    let out = d.path("out.pcapng");
    assert_eq!(info(&input)["in_time_order"], false);
    // 0 moves only the packet that is early, to the time before it.
    edit(&[&input, &out, "--strict-order", "0"]);
    let i = info(&out);
    assert_eq!(
        (i["in_time_order"].as_bool(), i["latest"].as_str()),
        (Some(true), Some("2026-03-04T12:00:03.000000000Z"))
    );
    // A negative value spaces every packet that far after the one before.
    edit(&[&input, &out, "--strict-order", "-0.5"]);
    assert_eq!(info(&out)["latest"], "2026-03-04T12:00:01.500000000Z");
}

#[test]
fn one_packets_time_is_set() {
    let d = Dir::new("settime");
    let input = d.file("in.pcapng", &five().0);
    let out = d.path("out.pcapng");
    edit(&[&input, &out, "--set-time", "2:2026-03-04T13:00:00Z"]);
    let i = info(&out);
    assert_eq!(
        (i["latest"].as_str(), i["in_time_order"].as_bool()),
        (Some("2026-03-04T13:00:00.000000000Z"), Some(false))
    );
}

#[test]
fn the_link_type_is_replaced_by_number_or_name() {
    let d = Dir::new("linktype");
    let input = d.file("in.pcapng", &five().0);
    let out = d.path("out.pcapng");
    for value in ["101", "RAW", "raw"] {
        edit(&[&input, &out, "--link-type", value]);
        assert_eq!(
            info(&out)["link_types"],
            serde_json::json!([{"value": 101, "name": "RAW"}]),
            "{value}"
        );
    }
    let (code, _, err) = mind(&["cap", "edit", &input, &out, "--link-type", "NOSUCH"]);
    assert_eq!(code, Some(2));
    assert!(err.contains("LINKTYPE"), "{err}");
}

/// Two sections, each with a section header that states the true length of
/// what follows it, an interface and five packets.
fn two_stated_sections() -> Vec<u8> {
    let (file, _) = five();
    let mut section = file;
    let length = section.len() as i64 - 28;
    section[16..24].copy_from_slice(&length.to_le_bytes());
    let mut two = section.clone();
    two.extend(section);
    two
}

/// For each section of a pcapng file, the length its header states and the
/// length it has.
fn section_lengths(file: &[u8]) -> Vec<(i64, i64)> {
    let mut sections: Vec<(i64, i64)> = Vec::new();
    let mut at = 0;
    while at < file.len() {
        let word = |i: usize| u32::from_le_bytes(file[i..i + 4].try_into().unwrap());
        let len = word(at + 4) as usize;
        if word(at) == 0x0A0D_0D0A {
            let stated = i64::from_le_bytes(file[at + 16..at + 24].try_into().unwrap());
            sections.push((stated, 0));
        } else {
            sections.last_mut().unwrap().1 += len as i64;
        }
        at += len;
    }
    sections
}

#[test]
fn a_changed_section_does_not_state_its_old_length() {
    let d = Dir::new("section-length");
    let file = two_stated_sections();
    for (stated, actual) in section_lengths(&file) {
        assert_eq!(stated, actual, "the input is right");
    }
    let input = d.file("in.pcapng", &file);
    let out = d.path("out.pcapng");

    edit(&[&input, &out]);
    assert_eq!(fs::read(&out).unwrap(), file, "a plain copy keeps it");

    for options in [
        &["1-3"][..],
        &["1-3", "--keep"],
        &["--from", "1772625601"],
        &["--before", "1772625602"],
        &["--snaplen", "10"],
        &["--comment", "1:hi"],
        &["--chop", "2"],
        &["--dedup"],
        &["--dedup-window", "3"],
        &["--dedup-seconds", "1"],
    ] {
        let mut args = vec![input.as_str(), out.as_str()];
        args.extend(options);
        edit(&args);
        let sections = section_lengths(&fs::read(&out).unwrap());
        assert_eq!(sections.len(), 2, "{options:?}");
        assert!(
            sections.iter().all(|s| s.0 == -1),
            "{options:?}: {sections:?}"
        );
    }

    edit(&[&input, &d.path("s.pcapng"), "--split-packets", "3"]);
    let names: Vec<String> = fs::read_dir(&d.0)
        .unwrap()
        .map(|e| e.unwrap().file_name().into_string().unwrap())
        .filter(|n| n.starts_with("s_"))
        .collect();
    assert_eq!(names.len(), 4);
    for name in names {
        let sections = section_lengths(&fs::read(d.path(&name)).unwrap());
        assert!(sections.iter().all(|s| s.0 == -1), "{name}: {sections:?}");
    }
}

#[test]
fn the_input_is_never_written_over() {
    let d = Dir::new("same-file");
    let (file, _) = five();
    let input = d.file("in.pcapng", &file);
    let mut same = vec![
        input.clone(),
        d.path("../").to_string() + &same_dir(&d) + "/in.pcapng",
    ];
    #[cfg(unix)]
    {
        std::os::unix::fs::symlink(&input, d.path("link.pcapng")).unwrap();
        same.push(d.path("link.pcapng"));
    }
    fs::hard_link(&input, d.path("hard.pcapng")).unwrap();
    if cfg!(unix) {
        same.push(d.path("hard.pcapng"));
    }
    for output in &same {
        let (code, _, err) = mind(&["cap", "edit", &input, output, "1"]);
        assert_eq!(code, Some(1), "{output}");
        assert!(err.contains("is the input file"), "{output}: {err}");
        assert_eq!(fs::read(&input).unwrap(), file, "{output}");
    }

    // A split output whose second name is the input's.
    let input = d.file("s_00001_20260304120002.pcapng", &file);
    let (code, _, err) = mind(&[
        "cap",
        "edit",
        &input,
        &d.path("s.pcapng"),
        "--split-packets",
        "2",
    ]);
    assert_eq!(code, Some(1));
    assert!(err.contains("is the input file"), "{err}");
    assert_eq!(fs::read(&input).unwrap(), file);
}

fn same_dir(d: &Dir) -> String {
    d.0.file_name().unwrap().to_str().unwrap().to_string()
}

#[test]
fn a_time_with_other_characters_is_refused() {
    for time in ["2026-03-04T12:00:0é", "2026-03-04T12:00:00+é1:00", "é"] {
        let (code, _, err) = mind(&["cap", "edit", "in", "out", "--from", time]);
        assert_eq!(code, Some(2), "{err}");
        assert!(err.contains("not a date and time"), "{err}");
    }
}

#[test]
fn split_seconds_counts_from_the_first_packet_that_has_a_time() {
    let d = Dir::new("split-untimed-first");
    // A simple packet block (type 3) has no time.
    let mut simple = Vec::new();
    le32(&mut simple, 4);
    simple.extend([9; 4]);
    let mut file = shb();
    file.extend(idb());
    file.extend(block(3, &simple));
    for i in 0..4 {
        file.extend(epb(i, 1, None));
    }
    let input = d.file("in.pcapng", &file);
    edit(&[&input, &d.path("s.pcapng"), "--split-seconds", "2"]);
    let mut counts: Vec<(String, u64)> = fs::read_dir(&d.0)
        .unwrap()
        .map(|e| e.unwrap().file_name().into_string().unwrap())
        .filter(|n| n.starts_with("s_"))
        .map(|n| (n.clone(), packets_of(&d.path(&n))))
        .collect();
    counts.sort();
    assert_eq!(
        counts,
        [
            ("s_00000.pcapng".to_string(), 3),
            ("s_00001_20260304120002.pcapng".to_string(), 2)
        ]
    );
}

/// A little-endian pcap file of Ethernet packets: (seconds, fraction, data).
fn pcap(nano: bool, packets: &[(u64, u32, &[u8])]) -> Vec<u8> {
    let mut v = Vec::new();
    le32(&mut v, if nano { 0xA1B2_3C4D } else { 0xA1B2_C3D4 });
    le16(&mut v, 2);
    le16(&mut v, 4);
    le32(&mut v, 0);
    le32(&mut v, 0);
    le32(&mut v, 65535);
    le32(&mut v, 1);
    for (seconds, frac, data) in packets {
        le32(&mut v, *seconds as u32);
        le32(&mut v, *frac);
        le32(&mut v, data.len() as u32);
        le32(&mut v, data.len() as u32);
        v.extend_from_slice(data);
    }
    v
}

#[test]
fn format_pcap_writes_the_chosen_packets_of_a_pcapng_file() {
    let d = Dir::new("to-pcap");
    let (file, _) = five();
    let input = d.file("in.pcapng", &file);
    let out = d.path("out.pcap");
    edit(&[&input, &out, "--keep", "2-3", "--format", "pcap"]);
    let expected = [(START + 1, 0, &[2u8; 40][..]), (START + 2, 0, &[3u8; 40])];
    assert_eq!(fs::read(&out).unwrap(), pcap(false, &expected));

    edit(&[
        &input,
        &out,
        "--keep",
        "2",
        "--time-shift",
        "0.000000001",
        "--format",
        "pcap-nano",
    ]);
    // The input interface counts microseconds, and the shift is applied to
    // the packet before it is converted.
    assert_eq!(
        fs::read(&out).unwrap(),
        pcap(true, &[(START + 1, 1, &[2u8; 40])])
    );
}

#[test]
fn format_pcapng_gives_a_pcap_file_comments() {
    let d = Dir::new("to-pcapng");
    let packets = [(START, 0, &[1u8; 40][..]), (START + 1, 0, &[2u8; 40])];
    let input = d.file("in.pcap", &pcap(false, &packets));
    let out = d.path("out.pcapng");
    edit(&[&input, &out, "--format", "pcapng", "--comment", "2:new"]);
    let expected = [shb(), idb(), epb(0, 1, None), epb(1, 2, Some(b"new"))].concat();
    assert_eq!(fs::read(&out).unwrap(), expected);
}

#[test]
fn format_of_the_input_copies_it_byte_for_byte() {
    let d = Dir::new("same-format");
    let (ng, _) = five();
    let nano = pcap(true, &[(START, 999_999_999, b"abc")]);
    for (bytes, format) in [(&ng, "pcapng"), (&nano, "pcap-nano")] {
        let input = d.file("in", bytes);
        let out = d.path("out");
        edit(&[&input, &out, "--format", format]);
        assert_eq!(&fs::read(&out).unwrap(), bytes, "{format}");
    }
}

#[test]
fn format_pcap_gives_every_split_file_a_header() {
    let d = Dir::new("split-pcap");
    let (file, _) = five();
    let input = d.file("in.pcapng", &file);
    edit(&[
        &input,
        &d.path("out.pcap"),
        "--format",
        "pcap",
        "--split-packets",
        "4",
    ]);
    let packets: Vec<[u8; 40]> = (1..=5).map(|i| [i; 40]).collect();
    let packets: Vec<(u64, u32, &[u8])> = (START..)
        .zip(&packets)
        .map(|(s, p)| (s, 0, &p[..]))
        .collect();
    for (name, held) in [
        ("out_00000_20260304120000.pcap", &packets[..4]),
        ("out_00001_20260304120004.pcap", &packets[4..]),
    ] {
        assert_eq!(fs::read(d.path(name)).unwrap(), pcap(false, held), "{name}");
    }
}

#[test]
fn format_pcap_without_packets_writes_a_header_with_the_new_link_type() {
    let d = Dir::new("empty-pcap");
    let (file, _) = five();
    let input = d.file("in.pcapng", &file);
    let out = d.path("out.pcap");
    edit(&[
        &input,
        &out,
        "1-5",
        "--format",
        "pcap",
        "--link-type",
        "101",
    ]);
    let mut expected = pcap(false, &[]);
    expected[20] = 101;
    assert_eq!(fs::read(&out).unwrap(), expected);
}

#[test]
fn format_pcap_refuses_comments_and_names_the_packet_it_cannot_hold() {
    let d = Dir::new("pcap-refusals");
    let (mut file, _) = five();
    let input = d.file("in.pcapng", &file);
    let out = d.path("out.pcap");
    let (code, _, err) = mind(&[
        "cap",
        "edit",
        &input,
        &out,
        "--format",
        "pcap",
        "--comment",
        "1:x",
    ]);
    assert_eq!(code, Some(1));
    assert!(err.contains("holds no comments"), "{err}");

    let mut simple = Vec::new();
    le32(&mut simple, 4);
    simple.extend_from_slice(b"abcd");
    file.extend(block(3, &simple));
    let input = d.file("simple.pcapng", &file);
    let (code, _, err) = mind(&["cap", "edit", &input, &out, "--format", "pcap"]);
    assert_eq!(code, Some(1));
    assert!(err.contains("packet 6") && err.contains("no time"), "{err}");
    // A packet that is not written does not matter.
    edit(&[&input, &out, "6", "--format", "pcap"]);
}

#[test]
fn the_link_type_is_replaced_in_every_split_file() {
    let d = Dir::new("linktype-split");
    let packets: [(u64, u32, &[u8]); 5] = [(1, 0, &[1; 8]); 5];
    let raw = serde_json::json!([{"value": 101, "name": "RAW"}]);
    for (name, file) in [("in.pcapng", five().0), ("in.pcap", pcap(false, &packets))] {
        let input = d.file(name, &file);
        for split in [["--split-packets", "2"], ["--split-seconds", "60"]] {
            let output = d.path(&format!("out{}", &name[2..]));
            edit(&[&input, &output, "--link-type", "RAW", split[0], split[1]]);
            let names = split_files(&d);
            let count = if split[0] == "--split-packets" { 3 } else { 1 };
            assert_eq!(names.len(), count, "{name} {split:?}");
            let mut packets = 0;
            for n in names {
                let report = info(&d.path(&n));
                assert_eq!(report["link_types"], raw, "{n}");
                assert_eq!(report["interfaces"].as_array().unwrap().len(), 1, "{n}");
                packets += packets_of(&d.path(&n));
                fs::remove_file(d.path(&n)).unwrap();
            }
            assert_eq!(packets, 5, "{name} {split:?}");
        }
    }
}
