//! `mind cap dump`: packets as a hex dump with their text, which `mind cap
//! import` reads back.

use std::fs::File;
use std::io::{self, BufReader, BufWriter, ErrorKind, Write};

use capfile::{Reader, Tracker};

use super::packet_data;
use super::time::utc;
use crate::cli::CapDumpOpt;
use crate::pipeline::{Decapsulation, Pipeline};
use crate::source::LinkType;

const WIDTH: usize = 16;

pub fn run(opt: &CapDumpOpt) -> Result<(), String> {
    let name = opt.input.display();
    let input = File::open(&opt.input).map_err(|e| format!("{name}: {e}"))?;
    let reader = Reader::open(BufReader::new(input)).map_err(|e| format!("{name}: {e}"))?;
    let pipeline = Pipeline::new(None).with_decapsulation(Decapsulation {
        keep_gre: false,
        vxlan_ports: opt.vxlan_port.clone(),
        geneve_ports: opt.geneve_port.clone(),
    });
    let last = opt.packets.iter().map(|&(_, last)| last).max();
    let mut out = BufWriter::new(io::stdout().lock());
    let mut tracker = Tracker::default();
    let (mut shown, mut without, mut unread) = (0u64, 0u64, 0u64);
    for record in reader {
        let record = match record {
            Ok(r) => r,
            Err(e) => {
                // What was read before the damage is still shown.
                written(out.flush())?;
                return Err(format!("{name}: {e}"));
            }
        };
        let Some(packet) = tracker.add(&record) else {
            continue;
        };
        let n = packet.number;
        if last.is_some_and(|last| n > last) {
            break;
        }
        if !opt.packets.is_empty() && !opt.packets.iter().any(|&(a, b)| (a..=b).contains(&n)) {
            continue;
        }
        let Some(data) = packet_data(&record) else {
            eprintln!("mind cap dump: packet {n}: its block cannot be read");
            unread += 1;
            continue;
        };
        let (about, data) = if opt.payload {
            let found = tracker
                .link_type(&record)
                .and_then(link)
                .and_then(|link| pipeline.payload(link, data));
            let Some((from, to, payload)) = found else {
                without += 1;
                continue;
            };
            let about = format!("{from} > {to}, {} bytes of payload", payload.len());
            (about, payload)
        } else if data.len() as u64 == u64::from(packet.original) {
            (format!("{} bytes", data.len()), data)
        } else {
            let about = format!("{} of {} bytes", data.len(), packet.original);
            (about, data)
        };
        let mut text = String::new();
        if shown > 0 {
            text.push('\n');
        }
        text.push_str(&format!("# packet {n}: {about}\n"));
        if let Some(time) = packet.time {
            text.push_str(&format!("{}\n", utc(time)));
        }
        text.push_str(&dump(data, opt.ascii));
        match out.write_all(text.as_bytes()) {
            // The reader, such as head, has seen enough.
            Err(e) if e.kind() == ErrorKind::BrokenPipe => return Ok(()),
            result => written(result)?,
        }
        shown += 1;
    }
    written(out.flush())?;
    if without > 0 {
        eprintln!("mind cap dump: left out, without a UDP or TCP payload: {without}");
    }
    match unread {
        0 => Ok(()),
        n => Err(format!("{name}: {n} packets could not be read")),
    }
}

fn written(result: io::Result<()>) -> Result<(), String> {
    match result {
        Err(e) if e.kind() != ErrorKind::BrokenPipe => Err(format!("standard output: {e}")),
        _ => Ok(()),
    }
}

/// The LINKTYPE values whose headers `mind` reads.
fn link(value: u32) -> Option<LinkType> {
    match value {
        1 => Some(LinkType::Ethernet),
        101 | 228 | 229 => Some(LinkType::RawIp),
        113 => Some(LinkType::LinuxSll),
        276 => Some(LinkType::LinuxSll2),
        _ => None,
    }
}

/// Lines of an offset, 16 bytes and their text between bars. The bar keeps
/// the text from being read as bytes. A packet without bytes is one offset.
fn dump(data: &[u8], ascii: bool) -> String {
    if data.is_empty() {
        return "00000000\n".to_string();
    }
    let text = characters(data, ascii);
    let mut out = String::new();
    for (n, line) in data.chunks(WIDTH).enumerate() {
        let start = n * WIDTH;
        let mut hex = String::new();
        for (i, b) in line.iter().enumerate() {
            hex.push_str(if i == WIDTH / 2 { "  " } else { " " });
            hex.push_str(&format!("{b:02x}"));
        }
        let shown: String = text[start..start + line.len()].iter().flatten().collect();
        out.push_str(&format!("{start:08x} {hex:<49}  |{shown}|\n"));
    }
    out
}

/// For each byte, the character that starts there; `None` inside one. A byte
/// that is not UTF-8, and a character that does not print by itself, is a dot,
/// so that a packet cannot steer the terminal.
fn characters(data: &[u8], ascii: bool) -> Vec<Option<char>> {
    let dot = |prints: bool, c: char| Some(if prints { c } else { '.' });
    if ascii {
        let shown = |&b: &u8| dot(matches!(b, b' '..=b'~'), char::from(b));
        return data.iter().map(shown).collect();
    }
    let mut text = Vec::with_capacity(data.len());
    for chunk in data.utf8_chunks() {
        for c in chunk.valid().chars() {
            let prints = matches!(c, ' '..='~') || c.escape_debug().len() == 1;
            text.push(dot(prints, c));
            text.extend(std::iter::repeat_n(None, c.len_utf8() - 1));
        }
        text.extend(chunk.invalid().iter().map(|_| Some('.')));
    }
    text
}

#[cfg(test)]
mod tests {
    use super::*;

    fn shown(data: &[u8], ascii: bool) -> String {
        characters(data, ascii).into_iter().flatten().collect()
    }

    #[test]
    fn text_is_utf8_and_cannot_steer_the_terminal() {
        assert_eq!(
            shown("Höhe 12 µm \"a\\b\"".as_bytes(), false),
            "Höhe 12 µm \"a\\b\""
        );
        assert_eq!(shown("Höhe".as_bytes(), true), "H..he");
        assert_eq!(shown(b"a\x1b[2J\r\n\x7f\xff\xc3", false), "a.[2J.....");
        // A C1 control, a right-to-left override, a zero-width space.
        assert_eq!(
            shown("\u{9b}x\u{202e}y\u{200b}z".as_bytes(), false),
            ".x.y.z"
        );
    }

    #[test]
    fn a_character_is_on_the_line_where_it_starts() {
        let text = dump("0123456789abcde\u{20ac}!".as_bytes(), false);
        assert_eq!(
            text,
            "00000000  30 31 32 33 34 35 36 37  38 39 61 62 63 64 65 e2  |0123456789abcde\u{20ac}|\n\
             00000010  82 ac 21                                          |!|\n"
        );
    }
}
