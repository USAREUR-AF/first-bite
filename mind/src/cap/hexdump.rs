//! Packets read from a hex dump, by the rules of the text2pcap manual page.
//!
//! A line of a dump is an offset, then bytes: `000010 45 00 00 28`. Offset
//! zero starts a packet, and each later offset must be the number of bytes
//! the packet has so far. Text before the offset and after the bytes is
//! ignored, as are lines that start with `#`. The lines between two packets
//! may hold the next packet's direction, `I` or `O`, and time.

use std::time::Duration;

use capfile::Direction;

use super::time_format::TimeFormat;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Offsets {
    Hex,
    Octal,
    Decimal,
    /// The lines hold only bytes, all of one packet.
    None,
}

pub struct Rules {
    pub offsets: Offsets,
    /// Find where the line's ASCII text starts by comparing it with the
    /// bytes, so that text that looks like hex is not taken for bytes.
    pub ascii: bool,
    pub little_endian: bool,
    /// A longer packet is cut into packets of this many bytes.
    pub max_packet: usize,
    pub direction: bool,
    pub time: Option<TimeFormat>,
}

#[derive(Debug, PartialEq, Eq)]
pub struct HexPacket {
    pub data: Vec<u8>,
    pub direction: Option<Direction>,
    pub time: Option<Duration>,
}

#[derive(Debug, PartialEq, Eq)]
pub enum Found {
    Packet(HexPacket),
    /// The line where a packet broke off: what has been read of it since the
    /// last [`Found::Packet`] is dropped, up to the next offset zero.
    Broken {
        line: u64,
        offset: u64,
        expected: u64,
    },
}

type Before = (Option<Direction>, Option<Duration>);

pub struct HexDump {
    rules: Rules,
    line: u64,
    /// The first direction and time in the text since the last packet.
    before: Before,
    current: Option<Current>,
}

struct Current {
    data: Vec<u8>,
    /// How many of its bytes were given out already, in packets of the
    /// longest length.
    given: u64,
    direction: Option<Direction>,
    time: Option<Duration>,
}

impl HexDump {
    pub fn new(rules: Rules) -> Self {
        HexDump {
            rules,
            line: 0,
            before: (None, None),
            current: None,
        }
    }

    /// Takes the next line of the dump.
    pub fn line(&mut self, text: &str, found: &mut Vec<Found>) {
        self.line += 1;
        let text = text.trim_end_matches(['\n', '\r']);
        if text.trim_start().starts_with('#') {
            return;
        }
        if self.rules.offsets == Offsets::None {
            let bytes = self.bytes(text);
            if !bytes.is_empty() {
                if self.current.is_none() {
                    self.start();
                }
                self.extend(&bytes, found);
            } else if self.current.is_none() {
                self.other(text);
            }
            return;
        }

        let expected = self.current.as_ref().map(Current::len);
        let Some((before, offset, after)) = self.offset(text) else {
            return self.other(text);
        };
        let bytes = self.bytes(after);
        match expected {
            Some(e) if e == offset && offset > 0 => self.extend(&bytes, found),
            // An offset alone is the end of a packet if it fits, and
            // otherwise some number in the text.
            _ if bytes.is_empty() => self.other(text),
            _ if offset == 0 => {
                self.end(found);
                self.other(before);
                self.start();
                self.extend(&bytes, found);
            }
            // A line of text with a time in it can look like a wrong offset.
            _ if self.is_preamble(text) => self.other(text),
            Some(expected) => {
                found.push(Found::Broken {
                    line: self.line,
                    offset,
                    expected,
                });
                self.current = None;
                self.before = (None, None);
            }
            None => self.other(text),
        }
    }

    /// Gives out the last packet.
    pub fn finish(&mut self, found: &mut Vec<Found>) {
        self.end(found);
    }

    fn other(&mut self, text: &str) {
        if self.before == (None, None) {
            self.before = self.direction_and_time(text);
        }
    }

    fn is_preamble(&self, text: &str) -> bool {
        self.direction_and_time(text) != (None, None)
    }

    /// The direction and time a line starts with, where the rules say there
    /// may be one.
    fn direction_and_time(&self, text: &str) -> Before {
        let mut text = text.trim_start_matches(|c: char| c == '>' || c.is_whitespace());
        let mut direction = None;
        if self.rules.direction {
            let (first, rest) = text.split_once(char::is_whitespace).unwrap_or((text, ""));
            direction = match first {
                "I" => Some(Direction::Inbound),
                "O" => Some(Direction::Outbound),
                _ => None,
            };
            if direction.is_some() {
                text = rest.trim_start();
            }
        }
        let time = self.rules.time.as_ref().and_then(|f| f.read(text));
        (direction, time)
    }

    fn start(&mut self) {
        let (direction, time) = std::mem::take(&mut self.before);
        self.current = Some(Current {
            data: Vec::new(),
            given: 0,
            direction,
            time,
        });
    }

    fn extend(&mut self, bytes: &[u8], found: &mut Vec<Found>) {
        let max = self.rules.max_packet;
        let Some(c) = &mut self.current else {
            return;
        };
        c.data.extend_from_slice(bytes);
        while c.data.len() > max {
            let rest = c.data.split_off(max);
            let data = std::mem::replace(&mut c.data, rest);
            c.given += max as u64;
            found.push(c.packet(data));
        }
    }

    fn end(&mut self, found: &mut Vec<Found>) {
        if let Some(mut c) = self.current.take() {
            let data = std::mem::take(&mut c.data);
            found.push(c.packet(data));
        }
    }

    /// The first word of the line that is an offset: the text before it, its
    /// value and the text after it.
    fn offset<'a>(&self, text: &'a str) -> Option<(&'a str, u64, &'a str)> {
        words(text).find_map(|(at, word)| {
            let digits = word.strip_suffix(':').unwrap_or(word);
            let (radix, digits) = match self.rules.offsets {
                Offsets::Hex => (
                    16,
                    digits
                        .strip_prefix("0x")
                        .or_else(|| digits.strip_prefix("0X"))
                        .unwrap_or(digits),
                ),
                Offsets::Octal => (8, digits),
                Offsets::Decimal | Offsets::None => (10, digits),
            };
            let fits = (3..=8).contains(&digits.len()) && digits.chars().all(|c| c.is_digit(radix));
            let value = u64::from_str_radix(digits, radix).ok().filter(|_| fits)?;
            Some((&text[..at], value, &text[at + word.len()..]))
        })
    }

    /// The bytes at the start of `text`: groups of one to four bytes.
    fn bytes(&self, text: &str) -> Vec<u8> {
        let mut bytes = Vec::new();
        // After each group, where it ends and how many bytes there are.
        let mut ends = Vec::new();
        for (at, word) in words(text) {
            if !matches!(word.len(), 2 | 4 | 6 | 8) || !word.bytes().all(|b| b.is_ascii_hexdigit())
            {
                break;
            }
            let mut group: Vec<u8> = (0..word.len())
                .step_by(2)
                .filter_map(|i| u8::from_str_radix(&word[i..i + 2], 16).ok())
                .collect();
            if self.rules.little_endian {
                group.reverse();
            }
            bytes.extend(group);
            ends.push((at + word.len(), bytes.len()));
        }
        if self.rules.ascii {
            let shown = |&(end, n): &(usize, usize)| {
                let text = text[end..].chars().filter(|c| !c.is_whitespace());
                let ascii = bytes[..n].iter().map(|&b| match b {
                    0x21..=0x7e => char::from(b),
                    b' ' => ' ',
                    _ => '.',
                });
                text.eq(ascii.filter(|c| *c != ' '))
            };
            if let Some(&(_, n)) = ends.iter().rev().find(|end| shown(end)) {
                bytes.truncate(n);
            }
        }
        bytes
    }
}

impl Current {
    fn len(&self) -> u64 {
        self.given + self.data.len() as u64
    }

    /// A packet with the direction and, if it is the first one, the time.
    fn packet(&mut self, data: Vec<u8>) -> Found {
        Found::Packet(HexPacket {
            data,
            direction: self.direction,
            time: self.time.take(),
        })
    }
}

/// The words of a line and where each starts.
fn words(text: &str) -> impl Iterator<Item = (usize, &str)> {
    text.split_whitespace()
        .map(|w| (w.as_ptr() as usize - text.as_ptr() as usize, w))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn rules() -> Rules {
        Rules {
            offsets: Offsets::Hex,
            ascii: false,
            little_endian: false,
            max_packet: 1000,
            direction: false,
            time: None,
        }
    }

    fn read(rules: Rules, text: &str) -> Vec<Found> {
        let mut dump = HexDump::new(rules);
        let mut found = Vec::new();
        for l in text.lines() {
            dump.line(l, &mut found);
        }
        dump.finish(&mut found);
        found
    }

    fn data(rules: Rules, text: &str) -> Vec<Vec<u8>> {
        read(rules, text)
            .into_iter()
            .map(|f| match f {
                Found::Packet(p) => p.data,
                broken => panic!("{broken:?}"),
            })
            .collect()
    }

    #[test]
    fn offset_zero_starts_a_packet_and_other_text_is_ignored() {
        let text = "a dump\n# 0000 ff\n0000 01 02  ..\n0002 03\n0003\n\n> 0x000: 0A 0b zz 0c\n";
        assert_eq!(data(rules(), text), [vec![1, 2, 3], vec![10, 11]]);
        // Lines of bytes without an offset are not read.
        assert!(data(rules(), "01 02 03\n").is_empty());
    }

    #[test]
    fn offsets_are_read_in_the_radix_named() {
        let line = "00 ".repeat(16);
        for (offsets, second) in [
            (Offsets::Hex, "0010"),
            (Offsets::Octal, "0020"),
            (Offsets::Decimal, "0016"),
        ] {
            let r = Rules { offsets, ..rules() };
            let text = format!("0000 {line}\n{second} 01\n");
            assert_eq!(data(r, &text)[0].len(), 17, "{offsets:?}");
        }
        let r = Rules {
            offsets: Offsets::None,
            ..rules()
        };
        assert_eq!(data(r, "some text\n01 02\n0304 xy\n"), [[1, 2, 3, 4]]);
    }

    #[test]
    fn groups_of_bytes_are_read_in_either_order() {
        let text = "000 0102 030405 06070809 0a\n";
        assert_eq!(data(rules(), text), [[1, 2, 3, 4, 5, 6, 7, 8, 9, 10]]);
        let r = Rules {
            little_endian: true,
            ..rules()
        };
        assert_eq!(data(r, text), [[2, 1, 5, 4, 3, 9, 8, 7, 6, 10]]);
    }

    #[test]
    fn a_wrong_offset_drops_the_packet_until_the_next_one() {
        let text = "0000 01 02\n0004 03\n0005 04\n0000 05\n";
        assert_eq!(
            read(rules(), text),
            [
                Found::Broken {
                    line: 2,
                    offset: 4,
                    expected: 2
                },
                Found::Packet(HexPacket {
                    data: vec![5],
                    direction: None,
                    time: None
                })
            ]
        );
    }

    #[test]
    fn ascii_text_that_looks_like_bytes_is_left_out_on_request() {
        // The bytes spell "be ef": as text, two groups more.
        let text = "0000 62 65 20 65 66  be ef\n0005 01 02  ..\n";
        let with = Rules {
            ascii: true,
            ..rules()
        };
        assert_eq!(data(with, text), [b"be ef\x01\x02"]);
        assert!(matches!(
            read(rules(), text)[0],
            Found::Broken {
                line: 2,
                expected: 7,
                ..
            }
        ));
    }

    #[test]
    fn a_long_packet_is_cut_into_packets() {
        let r = Rules {
            max_packet: 2,
            ..rules()
        };
        assert_eq!(
            data(r, "0000 01 02 03\n0003 04 05\n"),
            [vec![1, 2], vec![3, 4], vec![5]]
        );
    }

    #[test]
    fn the_text_before_a_packet_gives_its_direction_and_time() {
        let r = Rules {
            direction: true,
            time: Some(TimeFormat::new("%s.%f", Duration::ZERO).unwrap()),
            ..rules()
        };
        let text = "Frames:\nI 10.5\n0000 01\n0001\nO 20.25 0000 02\n30.0\n000 03\n000 04\n";
        let got: Vec<_> = read(r, text)
            .into_iter()
            .map(|f| match f {
                Found::Packet(p) => (p.data[0], p.direction, p.time.map(|t| t.as_millis())),
                broken => panic!("{broken:?}"),
            })
            .collect();
        assert_eq!(
            got,
            [
                (1, Some(Direction::Inbound), Some(10_500)),
                (2, Some(Direction::Outbound), Some(20_250)),
                (3, None, Some(30_000)),
                (4, None, None),
            ]
        );
    }

    #[test]
    fn a_time_that_looks_like_an_offset_does_not_break_the_packet() {
        let now = Duration::from_secs(1_772_625_600);
        let r = Rules {
            time: Some(TimeFormat::new("%Y %m %d", now).unwrap()),
            ..rules()
        };
        let found = read(r, "2026 03 04\n0000 01\n2026 03 05\n0000 02\n");
        assert_eq!(found.len(), 2);
        assert!(matches!(&found[1], Found::Packet(p) if p.data == [2] && p.time.is_some()));
    }
}
