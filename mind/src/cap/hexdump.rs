//! Packets read from a hex dump, by the rules of the text2pcap manual page.
//!
//! A line of a dump is an offset, then bytes: `000010 45 00 00 28`. Offset
//! zero starts a packet, and each later offset must be the number of bytes
//! the packet has so far. Text before the offset and after the bytes is
//! ignored, as are lines that start with `#`. The lines between two packets
//! may hold the next packet's direction, `I` or `O`, and time, and so may the
//! text before its offset. Bytes that belong to no packet are reported.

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
    /// The number the text gives the packet; a hex dump gives none.
    pub id: Option<u64>,
}

#[derive(Debug, PartialEq, Eq)]
pub enum Found {
    Packet(HexPacket),
    /// A match of the regular expression that gives no packet.
    Unreadable {
        line: u64,
        why: &'static str,
    },
    /// The line where a packet broke off: what has been read of it since the
    /// last [`Found::Packet`] is dropped, up to the next offset zero.
    Broken {
        line: u64,
        offset: u64,
        expected: u64,
    },
    /// A line of bytes at an offset other than zero where no packet is open.
    /// Given once, until the next offset zero.
    Stray {
        line: u64,
        offset: u64,
    },
}

type Before = (Option<Direction>, Option<Duration>);

pub struct HexDump {
    rules: Rules,
    line: u64,
    /// The first direction and the first time in the text since the last packet.
    before: Before,
    current: Option<Current>,
    /// Bytes left out have been reported, up to the next offset zero.
    reported: bool,
    /// The last line that is not blank, if it is one offset alone.
    number: Option<(u64, u64)>,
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
            reported: false,
            number: None,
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

        let last_number = self.number.take();
        if text.trim().is_empty() {
            self.number = last_number;
            return;
        }
        let expected = self.current.as_ref().map(Current::len);
        let plain = self.offset(text);
        let bytes = plain.map_or_else(Vec::new, |(_, _, after)| self.bytes(after));
        if plain.is_some_and(|(_, offset, _)| offset > 0 && Some(offset) == expected) {
            self.extend(&bytes, found);
            if bytes.is_empty() {
                self.end(found);
            }
            return;
        }

        // A time may be all digits, so it is read before an offset is looked
        // for in the text after it, unless the packet has its time already.
        let (direction, time, rest) = self.direction_and_time(text);
        let found_one = direction.is_some() || time.is_some();
        if found_one && (time.is_none() || self.before.1.is_none()) {
            if let Some((_, offset, after)) = self.offset(rest) {
                let bytes = self.bytes(after);
                if !bytes.is_empty() {
                    if offset == 0 {
                        self.end(found);
                        self.note(direction, time);
                        self.start();
                        self.extend(&bytes, found);
                    } else {
                        self.note(direction, time);
                        self.stray(offset, found);
                    }
                    return;
                }
            }
        }

        match plain {
            Some((before, 0, _)) if !bytes.is_empty() => {
                self.end(found);
                self.other(before);
                self.start();
                self.extend(&bytes, found);
            }
            // Not a line that is only a time, such as 2026 03 04.
            Some((_, offset, _)) if !bytes.is_empty() && !(found_one && rest.trim().is_empty()) => {
                match expected {
                    Some(expected) => {
                        self.broken(self.line, offset, expected, found);
                        self.before = (None, None);
                    }
                    None => self.stray(offset, found),
                }
            }
            _ => {
                if let Some((_, offset, _)) = plain {
                    if !found_one && text.split_whitespace().count() == 1 {
                        self.number = Some((self.line, offset));
                    }
                }
                self.other(text);
            }
        }
    }

    /// Gives out the last packet. The last line of a dump can be the offset
    /// of its end; a packet with fewer bytes than that is broken.
    pub fn finish(&mut self, found: &mut Vec<Found>) {
        match (self.number, self.current.as_ref().map(Current::len)) {
            (Some((line, offset)), Some(len)) if offset > len => {
                self.broken(line, offset, len, found);
            }
            _ => self.end(found),
        }
    }

    fn broken(&mut self, line: u64, offset: u64, expected: u64, found: &mut Vec<Found>) {
        found.push(Found::Broken {
            line,
            offset,
            expected,
        });
        self.current = None;
        self.reported = true;
    }

    fn stray(&mut self, offset: u64, found: &mut Vec<Found>) {
        if !self.reported {
            found.push(Found::Stray {
                line: self.line,
                offset,
            });
            self.reported = true;
        }
    }

    fn other(&mut self, text: &str) {
        let (direction, time, _) = self.direction_and_time(text);
        self.note(direction, time);
    }

    fn note(&mut self, direction: Option<Direction>, time: Option<Duration>) {
        self.before.0 = self.before.0.or(direction);
        self.before.1 = self.before.1.or(time);
    }

    /// The direction and time a line starts with, where the rules say there
    /// may be one, and the text after them.
    fn direction_and_time<'a>(
        &self,
        text: &'a str,
    ) -> (Option<Direction>, Option<Duration>, &'a str) {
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
        match self.rules.time.as_ref().and_then(|f| f.read(text)) {
            Some((time, rest)) => (direction, Some(time), rest),
            None => (direction, None, text),
        }
    }

    fn start(&mut self) {
        let (direction, time) = std::mem::take(&mut self.before);
        self.reported = false;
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

    /// The bytes at the start of `text`, in groups. A group of more than four
    /// bytes counts only if the first one is as long: a longer word after
    /// short groups is the line's text.
    fn bytes(&self, text: &str) -> Vec<u8> {
        let mut bytes = Vec::new();
        let mut first = None;
        // After each group, where it ends and how many bytes there are.
        let mut ends = Vec::new();
        for (at, word) in words(text) {
            let longest = *first.get_or_insert(word.len().max(8));
            let whole = !word.is_empty() && word.len() % 2 == 0 && word.len() <= longest;
            if !whole || !word.bytes().all(|b| b.is_ascii_hexdigit()) {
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
            id: None,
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
    #[test]
    fn groups_may_be_as_long_as_the_first_one() {
        let bytes: Vec<u8> = (0..20).collect();
        // As xxd -g8 and -g16 write 20 bytes.
        let eights = "0000: 0001020304050607 08090a0b0c0d0e0f  ..\n0010: 10111213  ..\n";
        let sixteen = "0000: 000102030405060708090a0b0c0d0e0f  ..\n0010: 10111213  ..\n";
        assert_eq!(data(rules(), eights), [&bytes[..]]);
        assert_eq!(data(rules(), sixteen), [&bytes[..]]);
        // As xxd -p.
        let mut plain = rules();
        plain.offsets = Offsets::None;
        let text = "000102030405060708090a0b0c0d0e0f\n10111213\n";
        assert_eq!(data(plain, text), [bytes]);
        // Text that looks like hex after short groups.
        let text = "0000: 3132 3334 3536 3738 3930  1234567890\n";
        assert_eq!(data(rules(), text), [b"1234567890".to_vec()]);
        let mut little = rules();
        little.little_endian = true;
        let text = "0000: 0706050403020100\n";
        assert_eq!(data(little, text), [(0..8).collect::<Vec<u8>>()]);
    }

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
                    time: None,
                    id: None,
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

    /// Packets as their bytes; a broken or stray line as "line/offset".
    fn brief(rules: Rules, text: &str) -> Vec<Result<Vec<u8>, String>> {
        read(rules, text)
            .into_iter()
            .map(|f| match f {
                Found::Packet(p) => Ok(p.data),
                Found::Broken { line, offset, .. } => Err(format!("broken {line}/{offset}")),
                Found::Stray { line, offset } => Err(format!("stray {line}/{offset}")),
                other => panic!("{other:?}"),
            })
            .collect()
    }

    #[test]
    fn bytes_before_an_offset_zero_are_reported_once() {
        let text = "0010 01 02\n0012 03\n0000 04\n0001\n0005 06\n0000 07\n";
        assert_eq!(
            brief(rules(), text),
            [
                Err("stray 1/16".into()),
                Ok(vec![4]),
                Err("stray 5/5".into()),
                Ok(vec![7])
            ]
        );
    }

    #[test]
    fn text_after_a_finished_packet_does_not_drop_it() {
        let text = "0000 01\n0001\nframe 200 10 bytes\n0000 02\n";
        assert_eq!(
            brief(rules(), text),
            [Ok(vec![1]), Err("stray 3/512".into()), Ok(vec![2])]
        );
    }

    #[test]
    fn a_last_offset_past_the_bytes_breaks_the_packet() {
        assert_eq!(
            brief(rules(), "0000 01 02\n0020\n\n"),
            [Err("broken 2/32".into())]
        );
        // Elsewhere, and where it is smaller, it is a number in the text.
        assert_eq!(
            brief(rules(), "0000 01 02\n0020\nmore\n0000 03 04\n001\n"),
            [Ok(vec![1, 2]), Ok(vec![3, 4])]
        );
    }

    #[test]
    fn a_time_of_digits_on_the_line_of_the_packet_is_not_its_offset() {
        let timed = |format: &str| Rules {
            direction: true,
            time: Some(TimeFormat::new(format, Duration::ZERO).unwrap()),
            ..rules()
        };
        let seconds = |format: &str, text: &str| -> Vec<(Vec<u8>, Option<u64>)> {
            read(timed(format), text)
                .into_iter()
                .map(|f| match f {
                    Found::Packet(p) => (p.data, p.time.map(|t| t.as_secs())),
                    other => panic!("{other:?}"),
                })
                .collect()
        };
        assert_eq!(
            seconds(
                "%H%M%S",
                "000010 0000 01 02 03\n0003 04 05\nI 000011 0000 06\nO\n000012 0000 07\n"
            ),
            [
                (vec![1, 2, 3, 4, 5], Some(10)),
                (vec![6], Some(11)),
                (vec![7], Some(12))
            ]
        );
        assert_eq!(
            seconds("%Y%m%d", "19700102 0000 01 02 03\n"),
            [(vec![1, 2, 3], Some(86_400))]
        );
        // A time on the line before: the offset zero is then no time.
        assert_eq!(
            seconds("%H%M", "0001\n0000 0000 01\n0003 02\n"),
            [(vec![0, 0, 1, 2], Some(60))]
        );
        // Bytes at a wrong offset behind a time are not passed over.
        assert_eq!(
            brief(timed("%H%M%S"), "0000 01\n000010 0020 02 03\n"),
            [Err("stray 2/32".into()), Ok(vec![1])]
        );
    }
}
