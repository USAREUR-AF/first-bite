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

const THREE: &[u8] = b"O\n0000 01 02 03\nI\n0000 04 05\nO\n0000 06\n";

/// The packets of `THREE` in a pcap file of `link_type`, imported with
/// `options`.
fn with_headers(d: &Dir, link_type: &str, options: &[&str]) -> Vec<String> {
    let input = d.file("three.txt", THREE);
    let out = d.path("out.pcap");
    let args = [
        "import", &input, &out, "-D", "--format", "pcap", "-l", link_type,
    ];
    cap(&[&args[..], options].concat());
    let file = fs::read(&out).unwrap();
    let mut rest = &file[24..];
    let mut packets = Vec::new();
    while !rest.is_empty() {
        let len = u32::from_le_bytes(rest[8..12].try_into().unwrap()) as usize;
        assert_eq!(rest[8..12], rest[12..16]);
        packets.push(hex::encode(&rest[16..16 + len]));
        rest = &rest[16 + len..];
    }
    packets
}

// The expected packets were calculated by a separate program from RFC 791,
// 8200, 768, 9293 and 9260. The second packet is inbound, so its source and
// destination are exchanged.

#[test]
fn ethernet_headers_go_before_the_packets() {
    let d = Dir::new("ethertype");
    assert_eq!(
        with_headers(&d, "ETHERNET", &["-e", "0x88b5"]),
        [
            "02000000000202000000000188b5010203",
            "02000000000102000000000288b50405",
            "02000000000202000000000188b506",
        ]
    );
    assert_eq!(
        with_headers(&d, "ETHERNET", &["-i", "46"]),
        [
            "02000000000202000000000108004500001700004000402eb6b5c0000201c0000202010203",
            "02000000000102000000000208004500001600004000402eb6b6c0000202c00002010405",
            "02000000000202000000000108004500001500004000402eb6b7c0000201c000020206",
        ]
    );
}

#[test]
fn udp_headers_go_before_the_packets() {
    let d = Dir::new("udp");
    assert_eq!(
        with_headers(&d, "ETHERNET", &["-u", "1000,69"]),
        [
            "02000000000202000000000108004500001f000040004011b6cac0000201c000020203e80045000b73a5010203",
            "02000000000102000000000208004500001e000040004011b6cbc0000202c0000201004503e8000a73a40405",
            "02000000000202000000000108004500001d000040004011b6ccc0000201c000020203e80045000971ab06",
        ]
    );
    let v6 = [
        "60000000000b114020010db800000000000000000000000120010db800000000000000000000000203e80045000b9c34010203",
        "60000000000a114020010db800000000000000000000000220010db8000000000000000000000001004503e8000a9c330405",
        "600000000009114020010db800000000000000000000000120010db800000000000000000000000203e8004500099a3a06",
    ];
    assert_eq!(with_headers(&d, "IPV6", &["-u", "1000,69"]), v6);
    let addresses = ["-u", "1000,69", "-6", "2001:db8::1,2001:db8::2"];
    assert_eq!(with_headers(&d, "RAW", &addresses), v6);
}

#[test]
fn tcp_headers_number_each_direction() {
    let d = Dir::new("tcp");
    assert_eq!(
        with_headers(&d, "RAW", &["-T", "1000,80", "-4", "192.0.2.1,192.0.2.2"]),
        [
            "4500002b000040004006b6c9c0000201c000020203e8005000000000000000005010ffff23940000010203",
            "4500002a000040004006b6cac0000202c0000201005003e800000000000000035010ffff238f00000405",
            "45000029000040004006b6cbc0000201c000020203e8005000000003000000025010ffff2193000006",
        ]
    );
    assert_eq!(
        with_headers(&d, "IPV6", &["-T", "1000,80"]),
        [
            "600000000017064020010db800000000000000000000000120010db800000000000000000000000203e8005000000000000000005010ffff4c230000010203",
            "600000000016064020010db800000000000000000000000220010db8000000000000000000000001005003e800000000000000035010ffff4c1e00000405",
            "600000000015064020010db800000000000000000000000120010db800000000000000000000000203e8005000000003000000025010ffff4a22000006",
        ]
    );
}

#[test]
fn sctp_headers_go_before_the_packets() {
    let d = Dir::new("sctp");
    assert_eq!(
        with_headers(&d, "IPV4", &["-s", "2905,2906,7"]),
        [
            "45000023000040004084b653c0000201c00002020b590b5a0000000734b65501010203",
            "45000022000040004084b654c0000202c00002010b5a0b5900000007ece00d620405",
            "45000021000040004084b655c0000201c00002020b590b5a000000078cfa457906",
        ]
    );
    assert_eq!(
        with_headers(&d, "RAW", &["-S", "2905,2906,3"]),
        [
            "45000034000040004084b642c0000201c00002020b590b5a00000000a09744d10003001300000000000000000000000301020300",
            "45000034000040004084b642c0000202c00002010b5a0b59000000004d96b9fc0003001200000000000000000000000304050000",
            "45000034000040004084b642c0000201c00002020b590b5a000000006d83e9c80003001100000001000000010000000306000000",
        ]
    );
}

#[test]
fn the_snaplen_leaves_room_for_the_headers() {
    let d = Dir::new("snaplen");
    let input = d.file("dump.txt", b"0000 01 02 03\n");
    let out = d.path("out.pcapng");
    cap(&["import", &input, &out, "-u", "1,2", "-m", "2"]);
    let report = info(&out);
    assert_eq!(report["packets"], 2);
    assert_eq!(report["captured_bytes"], 2 * 42 + 3);
    assert_eq!(report["interfaces"][0]["snaplen"], 2 + 42);
}

#[test]
fn a_packet_too_long_for_its_headers_is_named_and_left_out() {
    let d = Dir::new("too-long");
    let long = format!("0000 01\n0000{}\n0000 02\n", " 00".repeat(65_508));
    let input = d.file("dump.txt", long.as_bytes());
    let out = d.path("out.pcapng");
    let err = refused(&["import", &input, &out, "-u", "1,2"]);
    assert!(err.contains("packet 2: its 65508 bytes"), "{err}");
    assert_eq!(info(&out)["packets"], 2);
    cap(&["import", &input, &out, "-u", "1,2", "-m", "65507"]);
    assert_eq!(info(&out)["packets"], 4);
}

#[test]
fn headers_that_do_not_fit_together_are_refused() {
    let d = Dir::new("headers-refused");
    let input = d.file("dump.txt", b"0000 01\n");
    let out = d.path("out.pcapng");
    for (options, why) in [
        (&["-e", "800", "-l", "RAW"][..], "link type 101 has none"),
        (&["-u", "1,2", "-l", "105"], "not 105"),
        (
            &["-u", "1,2", "-l", "IPV6", "-4", "192.0.2.1,192.0.2.2"],
            "IP version",
        ),
        (&["-u", "1,2", "-l", "IPV4", "-6", "::1,::2"], "IP version"),
    ] {
        let err = refused(&[&["import", &input, &out], options].concat());
        assert!(err.contains(why), "{options:?}: {err}");
        assert!(fs::metadata(&out).is_err(), "{options:?}");
    }
    for options in [
        &["-u", "1,2", "-T", "1,2"][..],
        &["-e", "800", "-i", "46"],
        &["-4", "192.0.2.1,192.0.2.2"],
        &["-e", "800", "-6", "::1,::2"],
        &["-u", "1,2", "-4", "192.0.2.1,192.0.2.2", "-6", "::1,::2"],
        &["-i", "256"],
    ] {
        let (code, _, err) = mind(&[&["cap", "import", &input, &out], options].concat());
        assert_eq!(code, Some(2), "{options:?}: {err}");
    }
}

const LOG: &str = "\
sensor log
7 > 12:00:00.25 AQID
8 < 12:00:01 BA==
9 < 12:00:02 B*==
";
const LOG_REGEX: &str = r"^(?<seqno>\d+) (?<dir>[<>]) (?<time>\S+) (?<data>\S+)$";

#[test]
fn each_match_of_a_regular_expression_is_a_packet() {
    let d = Dir::new("regex");
    let input = d.file("log.txt", LOG.as_bytes());
    let out = d.path("out.pcapng");
    let options = ["-r", LOG_REGEX, "-b", "64", "-t", "%H:%M:%S.%f"];
    let err = refused(&[&["import", &input, &out], &options[..]].concat());
    assert!(err.contains("line 4: the match is left out"), "{err}");
    assert!(err.contains("1 lines with text hold no match"), "{err}");
    let report = info(&out);
    assert_eq!(report["packets"], 2);
    assert_eq!(report["captured_bytes"], 4);
    // epb_flags outbound and epb_packetid 7, then the end of the options.
    let options = [
        2, 0, 4, 0, 2, 0, 0, 0, 5, 0, 8, 0, 7, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
    ];
    let file = fs::read(&out).unwrap();
    assert!(file.windows(options.len()).any(|w| w == options));
}

#[test]
fn a_regular_expression_works_with_headers_and_standard_options() {
    let d = Dir::new("regex-headers");
    let input = d.file("log.txt", b"< 0405\r\n");
    let out = d.path("out.pcap");
    let regex = r"^(?<dir>.) (?<data>[0-9a-f]+)$";
    let args = ["import", &input, &out, "--format", "pcap", "-r", regex];
    cap(&[&args[..], &["-e", "88b5"]].concat());
    assert_eq!(
        hex::encode(&fs::read(&out).unwrap()[40..]),
        "02000000000102000000000288b50405"
    );
}

#[test]
fn a_regular_expression_that_gives_no_packets_fails() {
    let d = Dir::new("regex-refused");
    let input = d.file("log.txt", b"0000 01\n");
    let out = d.path("out.pcapng");
    let err = refused(&["import", &input, &out, "-r", "x(?<data>.)"]);
    assert!(err.contains("matches nothing"), "{err}");
    for options in [
        &["-r", "(?<data>.)", "-D"][..],
        &["-r", "(?<data>.)", "-o", "hex"],
        &["-r", "(?<data>.)", "-a"],
        &["-b", "64"],
    ] {
        let (code, _, err) = mind(&[&["cap", "import", &input, &out], options].concat());
        assert_eq!(code, Some(2), "{options:?}: {err}");
    }
}

#[test]
fn a_dump_without_a_packet_fails() {
    let d = Dir::new("nothing");
    let out = d.path("out.pcapng");
    for text in ["", "no dump\n", "000102030405060708090a0b\n"] {
        let input = d.file("dump.txt", text.as_bytes());
        let err = refused(&["import", &input, &out]);
        assert!(err.contains("no packet found"), "{text}: {err}");
    }
    let input = d.file("dump.txt", b"000102030405060708090a0b\n");
    cap(&["import", &input, &out, "-o", "none"]);
    assert_eq!(info(&out)["captured_bytes"], 12);
}
