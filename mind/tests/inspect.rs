//! The listings `mind` prints without capturing.

use std::process::Command;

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

#[test]
fn a_filter_is_printed_for_the_link_type_it_is_compiled_for() {
    let ethernet = "\
(000) ldh      [12]
(001) jeq      #0x800           jt 2\tjf 3
(002) ret      #65535
(003) ret      #0
";
    let (code, out, err) = mind(&["--filter", "ip", "--print-filter"]);
    assert_eq!((code, out.as_str()), (Some(0), ethernet), "{err}");

    // Raw IP has no EtherType: the version is in the first byte.
    let raw = ["--filter", "ip", "-d", "-y", "RAW"];
    let (code, out, err) = mind(&raw);
    assert_eq!(code, Some(0), "{err}");
    assert!(out.starts_with("(000) ldb      [0]\n"), "{out}");
}

#[test]
fn what_cannot_be_listed_is_refused() {
    let (code, _, err) = mind(&["--filter", "no such thing", "-d"]);
    assert_eq!(code, Some(1));
    assert!(err.contains("--filter: "), "{err}");
    let (code, _, err) = mind(&["no-such-interface", "-L"]);
    assert_eq!(code, Some(1));
    assert!(err.contains("no-such-interface: "), "{err}");
    for args in [
        &["-d"][..],
        &["-L"],
        &["-y", "NOSUCH", "-D"],
        &["-s", "0", "-D"],
        &["-s", "96", "--pcap-file", "x.pcap"],
    ] {
        assert_eq!(mind(args).0, Some(2), "{args:?}");
    }
}

#[test]
fn the_interfaces_are_listed() {
    let (code, _, err) = mind(&["--list-interfaces"]);
    assert_eq!(code, Some(0), "{err}");
}
