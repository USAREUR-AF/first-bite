//! `mind cap merge` and `mind cap reorder` on capture files built in the
//! test, checked with `mind cap info --json` and byte for byte.

use serde_json::Value;
use std::fs;
use std::path::PathBuf;
use std::process::Command;

/// A little-endian pcap file: for each packet its second and its bytes.
fn pcap(link_type: u32, packets: &[(u32, &[u8])]) -> Vec<u8> {
    let mut v = Vec::new();
    for word in [0xA1B2_C3D4, 0x0004_0002, 0, 0, 65535, link_type] {
        v.extend_from_slice(&u32::to_le_bytes(word));
    }
    for (seconds, data) in packets {
        for word in [*seconds, 0, data.len() as u32, data.len() as u32] {
            v.extend_from_slice(&word.to_le_bytes());
        }
        v.extend_from_slice(data);
    }
    v
}

struct Dir(PathBuf);

impl Dir {
    fn new(name: &str) -> Dir {
        let d = std::env::temp_dir().join(format!("mind-cap-merge-{}-{name}", std::process::id()));
        let _ = fs::remove_dir_all(&d);
        fs::create_dir_all(&d).unwrap();
        Dir(d)
    }

    fn file(&self, name: &str, bytes: &[u8]) -> String {
        let p = self.path(name);
        fs::write(&p, bytes).unwrap();
        p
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
    let out = Command::new(env!("CARGO_BIN_EXE_mind"))
        .args(args)
        .output()
        .unwrap();
    (
        out.status.code(),
        String::from_utf8(out.stdout).unwrap(),
        String::from_utf8(out.stderr).unwrap(),
    )
}

fn cap(args: &[&str]) -> String {
    let (code, out, err) = mind(&[&["cap"], args].concat());
    assert_eq!(code, Some(0), "{args:?}: {err}");
    out
}

fn refused(args: &[&str]) -> String {
    let (code, _, err) = mind(&[&["cap"], args].concat());
    assert_eq!(code, Some(1), "{args:?}: {err}");
    err
}

fn info(path: &str) -> Value {
    serde_json::from_str::<Value>(&cap(&["info", "--json", path])).unwrap()[0].clone()
}

#[test]
fn merge_writes_pcapng_with_a_comment_that_lists_the_files() {
    let d = Dir::new("pcapng");
    let a = d.file("a.pcap", &pcap(1, &[(1, b"a1"), (4, b"a4")]));
    let b = d.file("b.pcap", &pcap(1, &[(2, b"b2")]));
    let out = d.path("out.pcapng");
    cap(&["merge", "-w", &out, &a, &b, "--compress", "gzip"]);
    let report = info(&out);
    assert_eq!(report["format"], "pcapng");
    assert_eq!(report["compression"], "gzip");
    assert_eq!(report["packets"], 3);
    assert_eq!(report["in_time_order"], true);
    assert_eq!(report["interfaces"].as_array().unwrap().len(), 1);
    assert_eq!(
        report["capture_comments"],
        serde_json::json!([format!("File created by merging:\n{a}\n{b}")])
    );

    cap(&[
        "merge",
        "-w",
        &out,
        &a,
        &b,
        "--no-merging-comment",
        "--interfaces",
        "none",
    ]);
    let report = info(&out);
    assert_eq!(report["capture_comments"], serde_json::json!([]));
    assert_eq!(report["interfaces"].as_array().unwrap().len(), 2);
}

#[test]
fn merge_writes_pcap_by_time_or_appended() {
    let d = Dir::new("pcap");
    let a = d.file("a.pcap", &pcap(1, &[(1, b"a1"), (4, b"a4")]));
    let b = d.file("b.pcap", &pcap(1, &[(2, b"b2")]));
    let out = d.path("out.pcap");
    cap(&["merge", "-w", &out, &a, &b, "--format", "pcap"]);
    assert_eq!(
        fs::read(&out).unwrap(),
        pcap(1, &[(1, b"a1"), (2, b"b2"), (4, b"a4")])
    );
    cap(&[
        "merge",
        "-a",
        "-w",
        &out,
        &a,
        &b,
        "--format",
        "pcap",
        "--snaplen",
        "1",
    ]);
    let appended = info(&out);
    assert_eq!(appended["in_time_order"], false);
    assert_eq!(appended["captured_bytes"], 3);

    let empty = d.file("empty.pcap", &pcap(1, &[]));
    cap(&["merge", "-w", &out, &empty, "--format", "pcap"]);
    assert_eq!(fs::read(&out).unwrap(), pcap(1, &[]));
}

#[test]
fn merge_names_the_file_it_cannot_use_and_never_writes_over_one() {
    let d = Dir::new("refused");
    let bytes = pcap(1, &[(1, b"a1")]);
    let a = d.file("a.pcap", &bytes);
    let raw = d.file("raw.pcap", &pcap(101, &[(2, b"r2")]));
    let out = d.path("out");

    let err = refused(&["merge", "-w", &raw, &a, &raw]);
    assert!(err.contains("is the input file"), "{err}");
    assert_eq!(fs::read(&raw).unwrap(), pcap(101, &[(2, b"r2")]));

    // Two link types fit pcapng and not pcap.
    cap(&["merge", "-w", &out, &a, &raw]);
    assert_eq!(info(&out)["link_types"].as_array().unwrap().len(), 2);
    let err = refused(&["merge", "-w", &out, &a, &raw, "--format", "pcap"]);
    assert!(err.contains("link type"), "{err}");

    let cut = d.file("cut.pcap", &bytes[..bytes.len() - 1]);
    let err = refused(&["merge", "-w", &out, &a, &cut]);
    assert!(err.contains("cut.pcap"), "{err}");
    let err = refused(&["merge", "-w", &out, &a, &d.path("none.pcap")]);
    assert!(err.contains("none.pcap"), "{err}");
}

#[test]
fn reorder_sorts_by_time_and_can_leave_an_ordered_file_alone() {
    let d = Dir::new("reorder");
    let sorted = pcap(1, &[(1, b"a"), (2, b"b"), (3, b"c")]);
    let input = d.file("in.pcap", &pcap(1, &[(2, b"b"), (3, b"c"), (1, b"a")]));
    let out = d.path("out.pcap");
    cap(&["reorder", "-n", &input, &out]);
    assert_eq!(fs::read(&out).unwrap(), sorted);

    let again = d.path("again.pcap");
    let said = cap(&["reorder", "-n", &out, &again]);
    assert!(said.contains("already in time order"), "{said}");
    assert!(!PathBuf::from(&again).exists());
    cap(&["reorder", &out, &again]);
    assert_eq!(fs::read(&again).unwrap(), sorted);

    let err = refused(&["reorder", &input, &input]);
    assert!(err.contains("is the input file"), "{err}");
    assert_eq!(info(&input)["packets"], 3);
}
