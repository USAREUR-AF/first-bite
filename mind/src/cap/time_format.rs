//! Times read by a format such as `%Y-%m-%d %H:%M:%S.%f`, with the
//! conversions of strptime(3) listed at [`TimeFormat::new`].

use std::time::Duration;

use super::time::{civil_from_days, days_from_civil, days_in_month, parse_time};

#[derive(Clone, Debug)]
pub struct TimeFormat {
    format: Format,
    /// Gives the fields the format does not name.
    now: Duration,
}

#[derive(Clone, Debug)]
enum Format {
    Iso,
    Parts(Vec<Part>),
}

#[derive(Clone, Copy, Debug, PartialEq)]
enum Part {
    /// Any white space, or none.
    Space,
    Literal(char),
    Field(char),
}

const MONTHS: [&str; 12] = [
    "january",
    "february",
    "march",
    "april",
    "may",
    "june",
    "july",
    "august",
    "september",
    "october",
    "november",
    "december",
];

impl TimeFormat {
    /// `ISO`, for a date and time with Z or an offset from UTC; or text with
    /// %Y %m %d (%F), %b, %H %M %S (%T, %R), %f for a fraction of up to nine
    /// digits, %s for seconds since 1970, %z for an offset from UTC, and %%.
    /// A date or hour the format leaves out is taken from `now`; smaller
    /// units it leaves out are 0. Times are UTC unless %z says otherwise.
    pub fn new(format: &str, now: Duration) -> Result<Self, String> {
        if format == "ISO" {
            return Ok(TimeFormat {
                format: Format::Iso,
                now,
            });
        }
        let mut parts = Vec::new();
        let mut chars = format.chars();
        while let Some(c) = chars.next() {
            if c.is_whitespace() {
                parts.push(Part::Space);
                continue;
            }
            if c != '%' {
                parts.push(Part::Literal(c));
                continue;
            }
            let long = match chars.next() {
                Some('F') => "Y-m-d",
                Some('T') => "H:M:S",
                Some('R') => "H:M",
                Some('%') => {
                    parts.push(Part::Literal('%'));
                    continue;
                }
                Some(f @ ('Y' | 'm' | 'b' | 'd' | 'H' | 'M' | 'S' | 'f' | 's' | 'z')) => {
                    parts.push(Part::Field(f));
                    continue;
                }
                other => {
                    let other = other.map(String::from).unwrap_or_default();
                    return Err(format!(
                        "{format:?}: %{other} is not one of %Y %m %b %d %F %H %M %S %T %R %f %s %z %%"
                    ));
                }
            };
            parts.extend(long.chars().map(|c| match c {
                '-' | ':' => Part::Literal(c),
                f => Part::Field(f),
            }));
        }
        if !parts.iter().any(|p| matches!(p, Part::Field(_))) {
            return Err(format!(
                "{format:?} names no part of a time; write ISO or a format such as %H:%M:%S.%f"
            ));
        }
        Ok(TimeFormat {
            format: Format::Parts(parts),
            now,
        })
    }

    /// The time `text` starts with, if it starts with one, and the text
    /// after it.
    pub fn read<'a>(&self, text: &'a str) -> Option<(Duration, &'a str)> {
        match &self.format {
            Format::Iso => {
                // The date and time may have a space between them.
                let mut ends = text
                    .char_indices()
                    .filter(|(_, c)| c.is_whitespace())
                    .map(|(i, _)| i)
                    .chain([text.len()])
                    .take(2);
                ends.find_map(|end| {
                    let word = &text[..end];
                    let time = word.contains('-').then(|| parse_time(word).ok())??;
                    Some((time, &text[end..]))
                })
            }
            Format::Parts(parts) => self.parts(parts, text),
        }
    }

    fn parts<'a>(&self, parts: &[Part], mut text: &'a str) -> Option<(Duration, &'a str)> {
        let now = i64::try_from(self.now.as_secs()).ok()?;
        let (mut year, month, day) = civil_from_days(now.div_euclid(86_400));
        let (mut month, mut day) = (i64::from(month), i64::from(day));
        let (mut hour, mut minute, mut second) = (None, None, None);
        let (mut nanos, mut since_1970, mut zone) = (0, None, 0);
        for part in parts {
            match part {
                Part::Space => text = text.trim_start(),
                Part::Literal(c) => text = text.strip_prefix(*c)?,
                Part::Field('f') => {
                    let digits = leading_digits(text, 9);
                    let value: u32 = text[..digits].parse().ok()?;
                    nanos = value * 10u32.pow(9 - digits as u32);
                    text = &text[digits..];
                }
                Part::Field('b') => {
                    let len = text.bytes().take_while(u8::is_ascii_alphabetic).count();
                    let name = text[..len].to_ascii_lowercase();
                    let n = MONTHS.iter().position(|m| name == *m || name == m[..3])?;
                    month = n as i64 + 1;
                    text = &text[len..];
                }
                Part::Field('z') => {
                    (zone, text) = offset_from_utc(text)?;
                }
                Part::Field(f) => {
                    let width = match f {
                        'Y' => 4,
                        's' => 11,
                        _ => 2,
                    };
                    let digits = leading_digits(text, width);
                    let value: i64 = text[..digits].parse().ok()?;
                    match f {
                        'Y' => year = value,
                        'm' => month = value,
                        'd' => day = value,
                        'H' => hour = Some(value),
                        'M' => minute = Some(value),
                        'S' => second = Some(value),
                        _ => since_1970 = Some(value),
                    }
                    text = &text[digits..];
                }
            }
        }
        // What follows must not be more of the same number.
        if text.starts_with(|c: char| c.is_ascii_digit()) {
            return None;
        }
        let seconds = match since_1970 {
            Some(s) => s,
            None => {
                let hour = hour.unwrap_or(now.rem_euclid(86_400) / 3600);
                let (minute, second) = (minute.unwrap_or(0), second.unwrap_or(0));
                if !(1..=12).contains(&month)
                    || !(1..=days_in_month(year, month)).contains(&day)
                    || hour > 23
                    || minute > 59
                    || second > 59
                {
                    return None;
                }
                days_from_civil(year, month, day) * 86_400 + hour * 3600 + minute * 60 + second
                    - zone
            }
        };
        Some((Duration::new(u64::try_from(seconds).ok()?, nanos), text))
    }
}

fn leading_digits(text: &str, most: usize) -> usize {
    text.bytes()
        .take(most)
        .take_while(u8::is_ascii_digit)
        .count()
}

/// `Z`, `+hhmm`, `+hh:mm` or `+hh`, in seconds, and the text after it.
fn offset_from_utc(text: &str) -> Option<(i64, &str)> {
    if let Some(rest) = text.strip_prefix('Z') {
        return Some((0, rest));
    }
    let sign = match text.as_bytes().first()? {
        b'+' => 1,
        b'-' => -1,
        _ => return None,
    };
    let two =
        |t: &str| -> Option<i64> { (leading_digits(t, 2) == 2).then(|| t[..2].parse().ok())? };
    let text = &text[1..];
    let hours = two(text)?;
    let text = &text[2..];
    let after = text.strip_prefix(':').unwrap_or(text);
    let (minutes, rest) = match two(after) {
        Some(m) => (m, &after[2..]),
        None => (0, text),
    };
    (hours < 24 && minutes < 60).then_some((sign * (hours * 3600 + minutes * 60), rest))
}

#[cfg(test)]
mod tests {
    use super::*;

    /// 2026-03-04T12:34:56Z.
    const NOW: Duration = Duration::from_secs(1_772_627_696);

    fn read(format: &str, text: &str) -> Option<(u64, u32)> {
        let (t, _) = TimeFormat::new(format, NOW).expect(format).read(text)?;
        Some((t.as_secs(), t.subsec_nanos()))
    }

    #[test]
    fn a_time_is_read_by_its_format() {
        let noon = 1_772_625_600;
        for (format, text, seconds, nanos) in [
            ("%F %T.%f", "2026-03-04 12:00:00.25 then", noon, 250_000_000),
            ("%d %b %Y %R", "4 Mar 2026 12:00", noon, 0),
            ("%b %d, %Y %T", "March 04, 2026  12:00:00", noon, 0),
            ("%FT%T%z", "2026-03-04T13:30:00+01:30", noon, 0),
            ("%FT%T%z", "2026-03-04T08:00:00-0400", noon, 0),
            ("%FT%T%z", "2026-03-04T12:00:00Z", noon, 0),
            ("%s.%f", "17.000000001", 17, 1),
            ("%H:%M:%S.%f", "12:00:01.5", noon + 1, 500_000_000),
            ("%M:%S", "01:02", noon + 62, 0),
            ("%H%%", "12%", noon, 0),
            ("ISO", "2026-03-04T12:00:00.5Z 0000", noon, 500_000_000),
            ("ISO", "2026-03-04 13:00:00+01:00", noon, 0),
        ] {
            assert_eq!(
                read(format, text),
                Some((seconds, nanos)),
                "{format} {text}"
            );
        }
    }

    #[test]
    fn other_text_is_no_time() {
        for (format, text) in [
            ("%T", "noon"),
            ("%T", ""),
            ("%T", "24:00:00"),
            ("%T", "12:00:000"),
            ("%F", "2026-02-29"),
            ("%F", "1969-12-31"),
            ("%f", "é"),
            ("%b", "Mä"),
            ("%z", "+é1"),
            ("ISO", "2026-03-04T12:00:00"),
            ("ISO", "123 45"),
        ] {
            assert_eq!(read(format, text), None, "{format} {text}");
        }
    }

    #[test]
    fn a_format_must_name_a_time() {
        for format in ["", "now", "%", "%Q", "%Y %é"] {
            assert!(TimeFormat::new(format, NOW).is_err(), "{format}");
        }
    }
}
