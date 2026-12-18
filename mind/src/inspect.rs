//! What `mind` prints and exits: the interfaces it can capture on, their link
//! types, and the program a capture filter compiles to.

use std::fmt::Write;
use std::process::ExitCode;

use pcap::{Capture, Device, Linktype};

use crate::cli::Opt;
use crate::source::link_type;

/// Runs the listing `opt` asks for; `None` if it asks for none.
pub fn run(opt: &Opt) -> Option<ExitCode> {
    let listing = if opt.list_interfaces {
        interfaces()
    } else if opt.list_link_types {
        link_types(&opt.device_name)
    } else if opt.print_filter {
        filter_program(opt)
    } else {
        return None;
    };
    Some(match listing {
        Ok(text) => {
            print!("{text}");
            ExitCode::SUCCESS
        }
        Err(e) => {
            eprintln!("mind: {e}");
            ExitCode::FAILURE
        }
    })
}

/// One interface a line: name, state, addresses and description.
fn interfaces() -> Result<String, String> {
    let devices = Device::list().map_err(|e| format!("cannot list the interfaces: {e}"))?;
    let mut text = String::new();
    for d in devices {
        let mut facts = vec![if d.flags.is_up() { "up" } else { "down" }.to_string()];
        if d.flags.is_loopback() {
            facts.push("loopback".to_string());
        }
        facts.extend(d.addresses.iter().map(|a| a.addr.to_string()));
        facts.extend(d.desc);
        let _ = writeln!(text, "{}: {}", d.name, facts.join(", "));
    }
    Ok(text)
}

/// The link types each device can capture with. Opens the device, which needs
/// the same privilege as a capture.
fn link_types(devices: &[String]) -> Result<String, String> {
    let mut text = String::new();
    for device in devices {
        let failed = |e| format!("{device}: {e}");
        let capture = Capture::from_device(device.as_str())
            .and_then(Capture::open)
            .map_err(failed)?;
        for link in capture.list_datalinks().map_err(failed)? {
            let name = link.get_name().unwrap_or_else(|_| link.0.to_string());
            let about = link.get_description().unwrap_or_default();
            let read = match link_type(link) {
                Ok(_) => "",
                Err(_) => " (not read by mind)",
            };
            let _ = writeln!(text, "{device}: {name}: {about}{read}");
        }
    }
    Ok(text)
}

/// The program `--filter` compiles to, for the link type of the file or the
/// interface, or else of `--link-type`, or else Ethernet.
fn filter_program(opt: &Opt) -> Result<String, String> {
    let filter = opt.filter.as_deref().unwrap_or_default();
    let link = match (&opt.pcap_file, opt.device_name.first()) {
        (Some(path), _) => Capture::from_file(path)
            .map_err(|e| format!("{}: {e}", path.display()))?
            .get_datalink(),
        (None, Some(device)) if opt.link_type.is_none() => Capture::from_device(device.as_str())
            .and_then(Capture::open)
            .map_err(|e| format!("{device}: {e}"))?
            .get_datalink(),
        _ => opt.link_type.unwrap_or(Linktype::ETHERNET),
    };
    let program = Capture::dead(link)
        .and_then(|dead| dead.compile(filter, true))
        .map_err(|e| format!("--filter: {e}"))?;
    let mut text = String::new();
    for (n, instruction) in program.get_instructions().iter().enumerate() {
        // The crate gives an instruction's four numbers as text only.
        let numbers = instruction.to_string();
        let fields: Vec<u32> = numbers.split(' ').filter_map(|f| f.parse().ok()).collect();
        let [code, jt, jf, k] = fields[..] else {
            return Err(format!("instruction {n} is not four numbers: {numbers}"));
        };
        let _ = writeln!(
            text,
            "({n:03}) {}",
            instruction_text(n as u32, code, jt, jf, k)
        );
    }
    Ok(text)
}

/// A classic BPF instruction in the notation of the bpf(4) manual page; jump
/// targets are instruction numbers.
fn instruction_text(n: u32, code: u32, jt: u32, jf: u32, k: u32) -> String {
    let unknown = || format!("code {code:#x} jt {jt} jf {jf} k {k:#x}");
    // Linux gives packet facts such as the VLAN tag at negative offsets.
    let offset = k as i32;
    let index = code & 0x08 != 0;
    let operand = if index {
        "x".into()
    } else {
        format!("#{k:#x}")
    };
    let size = match code & 0x18 {
        0x00 => "",
        0x08 => "h",
        0x10 => "b",
        _ if code & 0x07 == 0 => return unknown(),
        _ => "",
    };
    let (name, operand) = match (code & 0x07, code & 0xe0) {
        (0, 0x00) if size.is_empty() => ("ld".into(), format!("#{k:#x}")),
        (0, 0x20) => (format!("ld{size}"), format!("[{offset}]")),
        (0, 0x40) => (format!("ld{size}"), format!("[x + {offset}]")),
        (0, 0x60) => ("ld".into(), format!("M[{k}]")),
        (0, 0x80) => ("ld".into(), "#pktlen".into()),
        (1, 0x00) => ("ldx".into(), format!("#{k:#x}")),
        (1, 0x60) => ("ldx".into(), format!("M[{k}]")),
        (1, 0x80) => ("ldx".into(), "#pktlen".into()),
        (1, 0xa0) => ("ldxb".into(), format!("4*([{offset}]&0xf)")),
        (2, _) => ("st".into(), format!("M[{k}]")),
        (3, _) => ("stx".into(), format!("M[{k}]")),
        (4, _) => {
            let name = match code & 0xf0 {
                0x00 => "add",
                0x10 => "sub",
                0x20 => "mul",
                0x30 => "div",
                0x40 => "or",
                0x50 => "and",
                0x60 => "lsh",
                0x70 => "rsh",
                0x80 => "neg",
                0x90 => "mod",
                0xa0 => "xor",
                _ => return unknown(),
            };
            let operand = match name {
                "neg" => String::new(),
                // Amounts read better in decimal than masks do.
                "add" | "sub" | "mul" | "div" | "mod" | "lsh" | "rsh" if !index => {
                    format!("#{k}")
                }
                _ => operand,
            };
            (name.into(), operand)
        }
        (5, _) => {
            let name = match code & 0xf0 {
                0x00 => {
                    let to = u64::from(n) + 1 + u64::from(k);
                    return columns("ja", &to.to_string());
                }
                0x10 => "jeq",
                0x20 => "jgt",
                0x30 => "jge",
                0x40 => "jset",
                _ => return unknown(),
            };
            let (yes, no) = (n + 1 + jt, n + 1 + jf);
            return format!("{name:<8} {operand:<16} jt {yes}\tjf {no}");
        }
        (6, _) => (
            "ret".into(),
            match code & 0x18 {
                0x00 => format!("#{k}"),
                0x10 => "a".into(),
                _ => return unknown(),
            },
        ),
        (7, _) => match code & 0xf8 {
            0x00 => ("tax".into(), String::new()),
            0x80 => ("txa".into(), String::new()),
            _ => return unknown(),
        },
        _ => return unknown(),
    };
    columns(&name, &operand)
}

fn columns(name: &str, operand: &str) -> String {
    format!("{name:<8} {operand}").trim_end().to_string()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn instructions_are_written_in_bpf_notation() {
        for (n, [code, jt, jf, k], expected) in [
            (0, [0x28, 0, 0, 12], "ldh      [12]"),
            (
                1,
                [0x15, 0, 6, 0x86dd],
                "jeq      #0x86dd          jt 2\tjf 8",
            ),
            (2, [0x1d, 1, 0, 0], "jeq      x                jt 4\tjf 3"),
            (13, [0xb1, 0, 0, 14], "ldxb     4*([14]&0xf)"),
            (14, [0x48, 0, 0, 14], "ldh      [x + 14]"),
            (0, [0x30, 0, 0, 0xffff_f030], "ldb      [-4048]"),
            (0, [0x80, 0, 0, 0], "ld       #pktlen"),
            (0, [0x54, 0, 0, 0xf], "and      #0xf"),
            (0, [0x74, 0, 0, 2], "rsh      #2"),
            (0, [0x0c, 0, 0, 0], "add      x"),
            (0, [0x1c, 0, 0, 0], "sub      x"),
            (0, [0x84, 0, 0, 0], "neg"),
            (4, [0x05, 0, 0, 3], "ja       8"),
            (0, [0x06, 0, 0, 65535], "ret      #65535"),
            (0, [0x16, 0, 0, 0], "ret      a"),
            (0, [0x07, 0, 0, 0], "tax"),
            (0, [0x18, 0, 0, 1], "code 0x18 jt 0 jf 0 k 0x1"),
        ] {
            assert_eq!(instruction_text(n, code, jt, jf, k), expected);
        }
    }
}
