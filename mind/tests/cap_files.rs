//! `mind cap files` on small pcap files written here.

use std::fs;
use std::path::PathBuf;
use std::process::Command;

struct Dir(PathBuf);

impl Dir {
    fn new(name: &str) -> Dir {
        let d = std::env::temp_dir().join(format!("mind-cap-files-{}-{name}", std::process::id()));
        let _ = fs::remove_dir_all(&d);
        fs::create_dir_all(&d).unwrap();
        Dir(d)
    }

    /// A pcap file with an empty packet at each of these seconds after
    /// 2026-03-04T12:00:00Z.
    fn capture(&self, name: &str, seconds: &[u32]) {
        let mut v = Vec::new();
        for word in [0xA1B2_C3D4u32, 0x0004_0002, 0, 0, 65_535, 1] {
            v.extend(word.to_le_bytes());
        }
        for s in seconds {
            for word in [1_772_625_600 + s, 0, 0, 0] {
                v.extend(word.to_le_bytes());
            }
        }
        fs::write(self.0.join(name), v).unwrap();
    }

    fn files(&self, path: &str, args: &[&str]) -> (Option<i32>, String, String) {
        let out = Command::new(env!("CARGO_BIN_EXE_mind"))
            .current_dir(&self.0)
            .args(["cap", "files", path])
            .args(args)
            .output()
            .unwrap();
        (
            out.status.code(),
            String::from_utf8(out.stdout).unwrap(),
            String::from_utf8(out.stderr).unwrap(),
        )
    }

    fn paths(&self, path: &str, args: &[&str]) -> Vec<String> {
        let (code, out, err) = self.files(path, &[&["--paths"], args].concat());
        assert_eq!(code, Some(0), "{err}");
        out.lines().map(String::from).collect()
    }
}

impl Drop for Dir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

// The second run's numbers start again at 1.
const A1: &str = "tap-20260304T120000Z-000001.pcap";
const A2: &str = "tap-20260304T120100Z-000002.pcap";
const A3: &str = "tap-20260304T120500Z-000001.pcap";
const B1: &str = "ring_00001_20260304120000.pcap";

fn two_sets(name: &str) -> Dir {
    let d = Dir::new(name);
    d.capture(A3, &[300, 310]);
    d.capture(A1, &[0, 59]);
    d.capture(A2, &[60, 119, 61]);
    d.capture(B1, &[0]);
    fs::write(d.0.join("notes.pcap"), b"not of a ring").unwrap();
    fs::write(d.0.join(format!("{A3}.part")), b"being written").unwrap();
    d
}

#[test]
fn the_sets_of_a_directory_are_listed_in_order() {
    let d = two_sets("order");
    let (code, out, err) = d.files(".", &[]);
    assert_eq!(code, Some(0), "{err}");
    let lines: Vec<Vec<&str>> = out
        .lines()
        .map(|l| l.split_whitespace().collect())
        .collect();
    assert_eq!(
        out.lines().next(),
        Some("ring: 1 files, 1 packets, 40 bytes")
    );
    assert_eq!(
        out.lines().nth(3),
        Some("tap: 3 files, 7 packets, 184 bytes")
    );
    let time = |t: &str| format!("2026-03-04T12:{t}.000000000Z");
    assert_eq!(lines[4], [&time("00:00"), &time("00:59"), "2", "56", A1]);
    assert_eq!(lines[5], [&time("01:00"), &time("01:59"), "3", "72", A2]);
    assert_eq!(lines[6], [&time("05:00"), &time("05:10"), "2", "56", A3]);
    assert_eq!(lines.len(), 7);
}

#[test]
fn one_file_names_its_set() {
    let d = two_sets("set");
    let (code, out, err) = d.files(A2, &["--json"]);
    assert_eq!(code, Some(0), "{err}");
    let sets: serde_json::Value = serde_json::from_str(&out).unwrap();
    assert_eq!(sets.as_array().unwrap().len(), 1);
    assert_eq!(sets[0]["set"], "tap");
    assert_eq!(sets[0]["files"].as_array().unwrap().len(), 3);
    assert_eq!(sets[0]["files"][1]["packets"], 3);
    assert!(sets[0]["files"][1]["file"].as_str().unwrap().ends_with(A2));
}

#[test]
fn a_time_span_chooses_the_files_that_hold_it() {
    let d = two_sets("span");
    let span = |from: &str, to: &str| {
        let time = |t: &str| format!("2026-03-04T12:{t}Z");
        d.paths(A1, &["--from", &time(from), "--to", &time(to)])
            .iter()
            .map(|p| p.rsplit('/').next().unwrap().to_string())
            .collect::<Vec<_>>()
    };
    assert_eq!(span("00:59", "01:00"), [A1]);
    assert_eq!(span("00:59", "01:01"), [A1, A2]);
    assert_eq!(span("01:30", "05:00"), [A2]);
    assert!(span("02:00", "05:00").is_empty());
    assert_eq!(d.paths(A1, &["--from", "2026-03-04T12:05:10Z"]).len(), 1);
}

#[test]
fn what_cannot_be_listed_is_reported() {
    let d = two_sets("bad");
    let bad = "tap-20260304T120300Z-000003.pcap";
    fs::write(d.0.join(bad), b"no capture").unwrap();
    let (code, out, err) = d.files(A1, &["--paths"]);
    assert_eq!(code, Some(1));
    assert_eq!(out.lines().count(), 3);
    assert!(err.contains(bad), "{err}");
    let (code, _, err) = d.files("notes.pcap", &[]);
    assert_eq!(code, Some(1));
    assert!(err.contains("not that of a file of a ring"), "{err}");
    assert_eq!(d.files("missing", &[]).0, Some(1));
    let empty = Dir::new("empty");
    assert!(empty.files(".", &[]).2.contains("no files of a ring"));
}
