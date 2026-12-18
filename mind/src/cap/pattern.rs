//! Packets found in text by a regular expression, by the rules of the
//! text2pcap manual page's regex mode.
//!
//! Each match is one packet. The named group `data` holds its bytes; `time`,
//! `dir` and `seqno` are optional. The expressions are those of the `regex`
//! crate, which have no look-around and no back-references, and match in time
//! linear in the length of the text.

use base64::alphabet::STANDARD;
use base64::engine::general_purpose::{GeneralPurpose, GeneralPurposeConfig};
use base64::engine::DecodePaddingMode;
use base64::Engine;
use capfile::Direction;
use regex::bytes::{Regex, RegexBuilder};

use super::hexdump::{Found, HexPacket};
use super::time_format::TimeFormat;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Encoding {
    Binary,
    Octal,
    Hex,
    Base64,
}

pub struct Pattern {
    regex: Regex,
    encoding: Encoding,
    time: Option<TimeFormat>,
    /// A longer packet is cut into packets of this many bytes.
    max_packet: usize,
}

/// What the matches did not use.
#[derive(Debug, Default, PartialEq, Eq)]
pub struct Unused {
    /// Lines with text and no part of a match.
    pub lines: u64,
    /// Packets whose `seqno` is no number from 0 to 2^64-1.
    pub numbers: u64,
}

impl Pattern {
    pub fn new(
        regex: &str,
        encoding: Encoding,
        time: Option<TimeFormat>,
        max_packet: usize,
    ) -> Result<Self, String> {
        let regex = RegexBuilder::new(regex)
            .multi_line(true)
            .crlf(true)
            .build()
            .map_err(|e| format!("--regex: {e}"))?;
        let has = |name| regex.capture_names().flatten().any(|n| n == name);
        if let Some(other) = regex
            .capture_names()
            .flatten()
            .find(|n| !["data", "time", "dir", "seqno"].contains(n))
        {
            return Err(format!(
                "--regex: the group {other:?} is not one of data, time, dir and seqno"
            ));
        }
        if !has("data") {
            return Err("--regex: no group (?<data>...) for the packet's bytes".into());
        }
        match (has("time"), &time) {
            (true, None) => {
                return Err("--regex has a group time; give its format with --time-format".into())
            }
            (false, Some(_)) => {
                return Err("--time-format needs a group (?<time>...) in --regex".into())
            }
            _ => {}
        }
        Ok(Pattern {
            regex,
            encoding,
            time,
            max_packet,
        })
    }

    /// Gives `each` what every match holds, in order.
    pub fn packets<E>(
        &self,
        text: &[u8],
        mut each: impl FnMut(Found) -> Result<(), E>,
    ) -> Result<Unused, E> {
        let mut unused = Unused::default();
        // The end of the last match, and the number of the line it is on.
        let (mut end, mut line) = (0, 1);
        for found in self.regex.captures_iter(text) {
            let Some(whole) = found.get(0).filter(|m| !m.is_empty()) else {
                continue;
            };
            let gap = &text[end..whole.start()];
            unused.lines += unused_lines(text, end, whole.start());
            line += newlines(gap);
            let at = line;
            line += newlines(whole.as_bytes());
            end = whole.end();

            let data = match found
                .name("data")
                .map(|m| self.encoding.decode(m.as_bytes()))
            {
                Some(Ok(data)) if !data.is_empty() => data,
                Some(Err(why)) => {
                    each(Found::Unreadable { line: at, why })?;
                    continue;
                }
                _ => {
                    let why = "it has no data";
                    each(Found::Unreadable { line: at, why })?;
                    continue;
                }
            };
            let text_of = |name| {
                let group = found.name(name)?;
                std::str::from_utf8(group.as_bytes()).ok().map(str::trim)
            };
            let mut time = self.time.as_ref().and_then(|format| {
                let (time, rest) = format.read(text_of("time")?)?;
                rest.trim().is_empty().then_some(time)
            });
            let direction = text_of("dir").and_then(|d| match d.chars().next()? {
                'i' | 'I' | '<' => Some(Direction::Inbound),
                'o' | 'O' | '>' => Some(Direction::Outbound),
                _ => None,
            });
            let mut id = None;
            if found.name("seqno").is_some() {
                id = text_of("seqno").and_then(|n| n.parse().ok());
                unused.numbers += u64::from(id.is_none());
            }
            // The first piece of a packet that is cut has its time and number.
            for piece in data.chunks(self.max_packet) {
                each(Found::Packet(HexPacket {
                    data: piece.to_vec(),
                    direction,
                    time: time.take(),
                    id: id.take(),
                }))?;
            }
        }
        unused.lines += unused_lines(text, end, text.len());
        Ok(unused)
    }
}

fn newlines(text: &[u8]) -> u64 {
    text.iter().filter(|&&b| b == b'\n').count() as u64
}

/// The lines with text that lie whole between two matches, the first ending
/// at `from` and the second starting at `to`.
fn unused_lines(text: &[u8], from: usize, to: usize) -> u64 {
    let mut lines: Vec<&[u8]> = text[from..to].split(|&b| b == b'\n').collect();
    if to < text.len() {
        lines.pop(); // the next match's line
    }
    let starts_inside_a_line = from > 0 && text[from - 1] != b'\n';
    lines
        .iter()
        .skip(usize::from(starts_inside_a_line))
        .filter(|l| !l.trim_ascii().is_empty())
        .count() as u64
}

impl Encoding {
    /// The bytes `text` stands for; white space between its digits is
    /// ignored.
    fn decode(self, text: &[u8]) -> Result<Vec<u8>, &'static str> {
        let digits: Vec<u8> = text
            .iter()
            .copied()
            .filter(|b| !b.is_ascii_whitespace())
            .collect();
        let (radix, width, why) = match self {
            Encoding::Binary => (2, 8, "its data is not binary bytes of 8 digits"),
            Encoding::Octal => (8, 3, "its data is not octal bytes of 3 digits, up to 377"),
            Encoding::Hex => (16, 2, "its data is not hex bytes of 2 digits"),
            Encoding::Base64 => {
                let padding = GeneralPurposeConfig::new()
                    .with_decode_padding_mode(DecodePaddingMode::Indifferent);
                return GeneralPurpose::new(&STANDARD, padding)
                    .decode(digits)
                    .map_err(|_| "its data is not base64");
            }
        };
        if !digits.len().is_multiple_of(width) {
            return Err(why);
        }
        digits
            .chunks(width)
            .map(|byte| {
                let value = byte.iter().try_fold(0, |value, &digit| {
                    Some(value * radix + char::from(digit).to_digit(radix)?)
                });
                value.and_then(|v| u8::try_from(v).ok()).ok_or(why)
            })
            .collect()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::Duration;

    fn all(regex: &str, encoding: Encoding, max: usize, text: &str) -> (Vec<Found>, Unused) {
        let time = regex
            .contains("<time>")
            .then(|| TimeFormat::new("%s", Duration::ZERO).unwrap());
        let pattern = Pattern::new(regex, encoding, time, max).unwrap();
        let mut found = Vec::new();
        let unused = pattern
            .packets(text.as_bytes(), |f| {
                found.push(f);
                Ok::<(), ()>(())
            })
            .unwrap();
        (found, unused)
    }

    fn packet(data: &[u8]) -> HexPacket {
        HexPacket {
            data: data.to_vec(),
            direction: None,
            time: None,
            id: None,
        }
    }

    #[test]
    fn each_encoding_is_read_with_space_between_its_digits() {
        for (encoding, text) in [
            (Encoding::Binary, "00000001 1111 1111"),
            (Encoding::Octal, "001 377"),
            (Encoding::Hex, "01 fF"),
            (Encoding::Hex, "0 1F\tf"),
            (Encoding::Base64, "Af8="),
            (Encoding::Base64, "A f\n8"),
        ] {
            assert_eq!(encoding.decode(text.as_bytes()), Ok(vec![1, 255]), "{text}");
        }
        for (encoding, text) in [
            (Encoding::Binary, "0000000"),
            (Encoding::Binary, "00000002"),
            (Encoding::Octal, "400"),
            (Encoding::Octal, "01"),
            (Encoding::Hex, "012"),
            (Encoding::Hex, "0x01"),
            (Encoding::Hex, "+1"),
            (Encoding::Base64, "Af8-"),
            (Encoding::Base64, "A"),
        ] {
            assert!(encoding.decode(text.as_bytes()).is_err(), "{text}");
        }
    }

    #[test]
    fn the_groups_give_the_packet_its_fields() {
        let regex = r"^(?<dir>.)(?<seqno>\S+) (?<time>\S+) (?<data>\S+)$";
        let (found, unused) = all(
            regex,
            Encoding::Hex,
            2,
            "<7 5 010203\r\n>x 6 04\n?18446744073709551615 x 05\n",
        );
        let time = |s| Some(Duration::from_secs(s));
        let expected = [
            HexPacket {
                direction: Some(Direction::Inbound),
                time: time(5),
                id: Some(7),
                ..packet(&[1, 2])
            },
            HexPacket {
                direction: Some(Direction::Inbound),
                ..packet(&[3])
            },
            HexPacket {
                direction: Some(Direction::Outbound),
                time: time(6),
                ..packet(&[4])
            },
            HexPacket {
                id: Some(u64::MAX),
                ..packet(&[5])
            },
        ];
        assert_eq!(found, expected.map(Found::Packet));
        assert_eq!((unused.lines, unused.numbers), (0, 1));
    }

    #[test]
    fn what_is_left_out_is_counted_by_line() {
        let (found, unused) = all(
            r"p(?<data>[^;]*);",
            Encoding::Hex,
            9,
            "title\n\np01; p0\n2; rest\nloose\nand p;\npzz; more\nend",
        );
        let unreadable = |line, why| Found::Unreadable { line, why };
        assert_eq!(
            found,
            [
                Found::Packet(packet(&[1])),
                Found::Packet(packet(&[2])),
                unreadable(6, "it has no data"),
                unreadable(7, "its data is not hex bytes of 2 digits"),
            ]
        );
        assert_eq!(unused.lines, 3); // title, loose, end

        // A match that takes its line's end, and text with no match.
        let (found, unused) = all(r"^(?<data>\d\d)\n", Encoding::Hex, 9, "01\nx\n02\ny\n");
        assert_eq!((found.len(), unused.lines), (2, 2));
        let (found, unused) = all(r"^(?<data>\d*)$", Encoding::Hex, 9, "x\n\ny\n");
        assert_eq!((found.len(), unused.lines), (0, 2));
    }

    #[test]
    fn an_expression_that_cannot_give_packets_is_refused() {
        let time = || Some(TimeFormat::new("%s", Duration::ZERO).unwrap());
        for (regex, time, why) in [
            ("(", None, "--regex: "),
            ("(?<dir>.)", None, "no group (?<data>"),
            ("(?<data>.)(?<tine>.)", None, "\"tine\""),
            ("(?<data>.)(?<time>.)", None, "--time-format"),
            ("(?<data>.)", time(), "(?<time>"),
        ] {
            let err = Pattern::new(regex, Encoding::Hex, time, 9).err().unwrap();
            assert!(err.contains(why), "{regex}: {err}");
        }
    }
}
