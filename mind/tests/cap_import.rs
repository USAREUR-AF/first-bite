//! `mind cap import` on hex dumps written here, checked with `mind cap info
//! --json` and byte for byte.

use serde_json::Value;
use std::fs;
use std::io::Write;
use std::path::PathBuf;
use std::process::{Command, Stdio};

struct Dir(PathBuf);

impl Dir {
    fn new(name: &str) -> Dir {
        let d = std::env::temp_dir().join(format!("mind-cap-import-{}-{name}", std::process::id()));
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

/// A pcap file of link type 101 (RAW): for each packet its second, its
/// microsecond and its bytes.
fn pcap(packets: &[(u32, u32, &[u8])]) -> Vec<u8> {
    let mut v = Vec::new();
    for word in [0xA1B2_C3D4, 0x0004_0002, 0, 0, 262_144, 101] {
        v.extend_from_slice(&u32::to_le_bytes(word));
    }
    for (seconds, micros, data) in packets {
        for word in [*seconds, *micros, data.len() as u32, data.len() as u32] {
            v.extend_from_slice(&word.to_le_bytes());
        }
        v.extend_from_slice(data);
    }
    v
}

const DUMP: &str = "\
Two packets, and a third without a time.
I 2026-03-04T12:00:00.5Z
0000 45 00 00 02  E...
0004 ff           .
0005
O 2026-03-04 13:00:01+01:00
0000 45 01
0000 45 02
";

#[test]
fn a_dump_becomes_pcap_with_the_times_it_gives() {
    let d = Dir::new("pcap");
    let input = d.file("dump.txt", DUMP.as_bytes());
    let out = d.path("out.pcap");
    let options = ["-D", "-t", "ISO", "-l", "RAW", "--format", "pcap"];
    let (code, _, err) = mind(&[&["cap", "import", &input, &out], &options[..]].concat());
    assert_eq!(code, Some(0), "{err}");
    assert!(err.contains("before 1 of the packets"), "{err}");
    let start = 1_772_625_600;
    assert_eq!(
        fs::read(&out).unwrap(),
        pcap(&[
            (start, 500_000, &[0x45, 0, 0, 2, 0xff]),
            (start + 1, 0, &[0x45, 1]),
            (start + 1, 1, &[0x45, 2]),
        ])
    );
}

#[test]
fn pcapng_is_written_by_default_with_the_interface_named() {
    let d = Dir::new("pcapng");
    let input = d.file("dump.txt", DUMP.as_bytes());
    let out = d.path("out.pcapng");
    cap(&["import", &input, &out, "-N", "sensor", "--compress", "zstd"]);
    let report = info(&out);
    assert_eq!(report["format"], "pcapng");
    assert_eq!(report["compression"], "zstd");
    assert_eq!(report["packets"], 3);
    assert_eq!(report["captured_bytes"], 9);
    assert_eq!(report["interfaces"][0]["name"], "sensor");
    assert_eq!(report["link_types"][0]["name"], "ETHERNET");
    // Without times the packets are a microsecond apart.
    assert_eq!(report["duration_seconds"], 2e-6);
}

#[test]
fn a_dump_is_read_from_standard_input() {
    let d = Dir::new("stdin");
    let out = d.path("out.pcapng");
    let mut child = Command::new(env!("CARGO_BIN_EXE_mind"))
        .args(["cap", "import", "-", &out, "-o", "none", "-m", "2"])
        .stdin(Stdio::piped())
        .spawn()
        .unwrap();
    let mut stdin = child.stdin.take().unwrap();
    stdin.write_all(b"01 02 03\n04 05\n").unwrap();
    drop(stdin);
    assert!(child.wait().unwrap().success());
    assert_eq!(info(&out)["packets"], 3);
    assert_eq!(info(&out)["captured_bytes"], 5);
}

#[test]
fn a_broken_packet_is_named_and_the_rest_is_written() {
    let d = Dir::new("broken");
    let input = d.file("dump.txt", b"0000 01 02\n0003 04\n0000 05\n");
    let out = d.path("out.pcapng");
    let err = refused(&["import", &input, &out]);
    assert!(err.contains("line 2: the offset is 3"), "{err}");
    assert!(err.contains("has 2 bytes"), "{err}");
    assert_eq!(info(&out)["packets"], 1);
}

#[test]
fn what_cannot_be_used_is_refused() {
    let d = Dir::new("refused");
    let input = d.file("dump.txt", b"0000 01\n");
    let out = d.path("out");
    let err = refused(&["import", &input, &out, "-t", "%Q"]);
    assert!(err.contains("%Q is not one of"), "{err}");
    let err = refused(&["import", &input, &input]);
    assert!(err.contains("is the input file"), "{err}");
    assert_eq!(fs::read(&input).unwrap(), b"0000 01\n");
    let err = refused(&["import", &input, &out, "-l", "70000"]);
    assert!(err.contains("16 bits"), "{err}");
}

#[test]
fn bytes_that_are_in_no_packet_fail_the_import() {
    let d = Dir::new("stray");
    let out = d.path("out.pcapng");
    let input = d.file("dump.txt", b"0010 01 02 03 04\n0014 05 06\n");
    let err = refused(&["import", &input, &out]);
    assert!(err.contains("line 1: bytes at offset 16"), "{err}");
    assert_eq!(err.matches(" bytes at offset ").count(), 1, "{err}");

    let timed = b"120000 0000 01 02 03\n0003 04 05\n120001 0000 06 07\n";
    let input = d.file("timed.txt", timed);
    cap(&["import", &input, &out, "-t", "%H%M%S"]);
    assert_eq!(info(&out)["packets"], 2);
    assert_eq!(info(&out)["captured_bytes"], 7);
    assert_eq!(info(&out)["duration_seconds"], 1.0);
}
