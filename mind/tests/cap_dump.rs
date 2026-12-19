//! `mind cap dump` on a capture that `mind cap import` writes.

use std::fs;
use std::io::Write;
use std::path::PathBuf;
use std::process::{Command, Stdio};

struct Dir(PathBuf);

impl Dir {
    fn new(name: &str) -> Dir {
        let d = std::env::temp_dir().join(format!("mind-cap-dump-{}-{name}", std::process::id()));
        let _ = fs::remove_dir_all(&d);
        fs::create_dir_all(&d).unwrap();
        Dir(d)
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

fn cap(args: &[&str], input: &str) -> (Option<i32>, String, String) {
    let mut child = Command::new(env!("CARGO_BIN_EXE_mind"))
        .arg("cap")
        .args(args)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    let _ = child.stdin.take().unwrap().write_all(input.as_bytes());
    let out = child.wait_with_output().unwrap();
    (
        out.status.code(),
        String::from_utf8(out.stdout).unwrap(),
        String::from_utf8(out.stderr).unwrap(),
    )
}

/// "Höhe 12 µm", and then bytes whose text looks like hex.
const PAYLOADS: &str = "2026-03-04T12:00:00.5Z\n\
    0000 48 c3 b6 68 65 20 31 32 20 c2 b5 6d 0a\n\
    2026-03-04T12:00:01.000000007Z\n\
    0000 31 32 33 34 35 36 37 38 39 61 62 63 64 65 66 30 20 31 32\n";

fn udp(dir: &Dir) -> String {
    let path = dir.path("in.pcapng");
    let args = ["import", "-", &path, "-t", "ISO", "-u", "4001,10110"];
    let (code, _, err) = cap(&args, PAYLOADS);
    assert_eq!(code, Some(0), "{err}");
    path
}

#[test]
fn the_payload_is_shown_with_its_text() {
    let dir = Dir::new("payload");
    let path = udp(&dir);
    let (code, out, err) = cap(&["dump", &path, "--payload", "1"], "");
    assert_eq!((code, err.as_str()), (Some(0), ""));
    assert_eq!(
        out,
        "# packet 1: 192.0.2.1:4001 > 192.0.2.2:10110, 13 bytes of payload\n\
         2026-03-04T12:00:00.500000000Z\n\
         00000000  48 c3 b6 68 65 20 31 32  20 c2 b5 6d 0a           |H\u{f6}he 12 \u{b5}m.|\n"
    );
    let (_, out, _) = cap(&["dump", &path, "-p", "-a", "1"], "");
    assert!(out.contains("|H..he 12 ..m.|"), "{out}");
}

#[test]
fn import_reads_a_dump_back() {
    let dir = Dir::new("back");
    let path = udp(&dir);
    let (_, whole, _) = cap(&["dump", &path], "");
    assert_eq!(whole.matches("# packet").count(), 2, "{whole}");
    let copy = dir.path("copy.pcapng");
    let (code, _, err) = cap(&["import", "-", &copy, "-t", "ISO"], &whole);
    assert_eq!(code, Some(0), "{err}");
    assert_eq!(cap(&["dump", &copy], "").1, whole);

    // The payloads alone, with the headers made again.
    let (_, payloads, _) = cap(&["dump", &path, "-p"], "");
    let args = ["import", "-", &copy, "-t", "ISO", "-u", "4001,10110"];
    assert_eq!(cap(&args, &payloads).0, Some(0));
    assert_eq!(cap(&["dump", &copy], "").1, whole);
}

#[test]
fn packets_without_a_payload_are_counted() {
    let dir = Dir::new("other");
    let path = dir.path("in.pcap");
    let args = ["import", "-", &path, "--format", "pcap", "-l", "USER0"];
    assert_eq!(cap(&args, "0000 01 02 03\n").0, Some(0));
    let (code, out, err) = cap(&["dump", &path, "-p"], "");
    assert_eq!((code, out.as_str()), (Some(0), ""));
    assert!(err.contains("without a UDP or TCP payload: 1"), "{err}");

    // A packet cut to nothing is an offset alone.
    let cut = dir.path("cut.pcap");
    assert_eq!(cap(&["edit", &path, &cut, "--snaplen", "0"], "").0, Some(0));
    let (_, out, _) = cap(&["dump", &cut], "");
    assert!(out.starts_with("# packet 1: 0 of 3 bytes\n"), "{out}");
    assert!(out.ends_with("Z\n00000000\n"), "{out}");
}
