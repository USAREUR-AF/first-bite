//! Times and the other values `mind cap` reads from its command line, and
//! times written in UTC.
//!
//! A time names its zone, Z or an offset, or is seconds since 1970: a time
//! in the host's local zone would make the same command select different
//! packets on different hosts.

use std::time::Duration;

/// A signed number of seconds, for --time-shift.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Shift {
    pub negative: bool,
    pub by: Duration,
}

impl Shift {
    /// `t` moved by the shift; `None` before 1970 or past what a Duration
    /// holds.
    pub fn apply(&self, t: Duration) -> Option<Duration> {
        if self.negative {
            t.checked_sub(self.by)
        } else {
            t.checked_add(self.by)
        }
    }
}

/// `[-]seconds[.fraction]`, the fraction up to nine digits.
fn parse_seconds(text: &str) -> Result<(bool, Duration), String> {
    let (negative, digits) = match text.strip_prefix('-') {
        Some(rest) => (true, rest),
        None => (false, text),
    };
    let (whole, fraction) = match digits.split_once(['.', ',']) {
        Some((w, f)) => (w, Some(f)),
        None => (digits, None),
    };
    let bad = || format!("{text:?} is not a number of seconds such as 3600, 0.5 or -1.25");
    if whole.is_empty() || !whole.bytes().all(|b| b.is_ascii_digit()) {
        return Err(bad());
    }
    let secs: u64 = whole.parse().map_err(|_| bad())?;
    let nanos = match fraction {
        None => 0,
        Some(f) if !f.is_empty() && f.len() <= 9 && f.bytes().all(|b| b.is_ascii_digit()) => {
            f.parse::<u32>().map_err(|_| bad())? * 10u32.pow(9 - f.len() as u32)
        }
        Some(_) => return Err(bad()),
    };
    Ok((negative, Duration::new(secs, nanos)))
}

pub fn parse_shift(text: &str) -> Result<Shift, String> {
    let (negative, by) = parse_seconds(text)?;
    Ok(Shift { negative, by })
}

/// A positive number of seconds, for --split-seconds.
pub fn parse_interval(text: &str) -> Result<Duration, String> {
    match parse_seconds(text)? {
        (false, d) if !d.is_zero() => Ok(d),
        _ => Err(format!(
            "{text:?}: the interval must be more than 0 seconds"
        )),
    }
}

/// `N` or `N-M`, packet numbers counted from 1.
pub fn parse_range(text: &str) -> Result<(u64, u64), String> {
    let bad = || format!("{text:?} is not a packet number such as 7 or a range such as 4-9");
    let (a, b) = text.split_once('-').unwrap_or((text, text));
    let a: u64 = a.parse().map_err(|_| bad())?;
    let b: u64 = b.parse().map_err(|_| bad())?;
    if a == 0 || b < a {
        return Err(bad());
    }
    Ok((a, b))
}

/// `N:TEXT`, a packet number counted from 1 and its comment.
pub fn parse_comment(text: &str) -> Result<(u64, String), String> {
    let bad = || {
        format!("{text:?} is not a packet number, a colon and a comment, such as 4:retransmission")
    };
    let (n, comment) = text.split_once(':').ok_or_else(bad)?;
    match n.parse::<u64>() {
        Ok(n) if n > 0 => Ok((n, comment.to_string())),
        _ => Err(bad()),
    }
}

/// `YYYY-MM-DDTHH:MM:SS[.n](Z|+hh:mm|-hh:mm)`, a space allowed for the T, or
/// `seconds[.n]` / `seconds[,n]` since 1970-01-01 UTC.
pub fn parse_time(text: &str) -> Result<Duration, String> {
    if text
        .bytes()
        .all(|b| b.is_ascii_digit() || b == b'.' || b == b',')
    {
        return match parse_seconds(text)? {
            (false, d) => Ok(d),
            (true, _) => unreachable!("no sign was accepted"),
        };
    }
    let bad = |why: &str| {
        format!(
            "{text:?}: {why}; write YYYY-MM-DDTHH:MM:SS[.fraction] with Z or an offset such as +01:00, or seconds since 1970"
        )
    };
    let b = text.as_bytes();
    if !text.is_ascii()
        || b.len() < 19
        || b[4] != b'-'
        || b[7] != b'-'
        || !(b[10] == b'T' || b[10] == b' ')
        || b[13] != b':'
        || b[16] != b':'
    {
        return Err(bad("not a date and time"));
    }
    let num = |range: std::ops::Range<usize>| -> Result<i64, String> {
        let part = &text[range];
        if part.bytes().all(|c| c.is_ascii_digit()) {
            part.parse().map_err(|_| bad("not a date and time"))
        } else {
            Err(bad("not a date and time"))
        }
    };
    let (year, month, day) = (num(0..4)?, num(5..7)?, num(8..10)?);
    let (hour, minute, second) = (num(11..13)?, num(14..16)?, num(17..19)?);
    if !(1..=12).contains(&month)
        || day < 1
        || day > days_in_month(year, month)
        || hour > 23
        || minute > 59
        || second > 59
    {
        return Err(bad("no such date or time"));
    }

    let mut rest = &text[19..];
    let mut nanos = 0u32;
    if let Some(f) = rest.strip_prefix(['.', ',']) {
        let digits = f.bytes().take_while(u8::is_ascii_digit).count();
        if digits == 0 || digits > 9 {
            return Err(bad("the fraction of a second has 1 to 9 digits"));
        }
        nanos = f[..digits]
            .parse::<u32>()
            .map_err(|_| bad("not a date and time"))?
            * 10u32.pow(9 - digits as u32);
        rest = &f[digits..];
    }
    let offset_seconds = match rest {
        "Z" | "z" => 0,
        "" => return Err(bad("the time needs Z or an offset from UTC")),
        _ => {
            let o = rest.as_bytes();
            if o.len() != 6 || !(o[0] == b'+' || o[0] == b'-') || o[3] != b':' {
                return Err(bad("the offset from UTC is +hh:mm or -hh:mm"));
            }
            let h: i64 = rest[1..3]
                .parse()
                .map_err(|_| bad("the offset from UTC is +hh:mm or -hh:mm"))?;
            let m: i64 = rest[4..6]
                .parse()
                .map_err(|_| bad("the offset from UTC is +hh:mm or -hh:mm"))?;
            if h > 23 || m > 59 {
                return Err(bad("the offset from UTC is +hh:mm or -hh:mm"));
            }
            let sign = if o[0] == b'-' { -1 } else { 1 };
            sign * (h * 3600 + m * 60)
        }
    };
    let local = days_from_civil(year, month, day) * 86_400 + hour * 3600 + minute * 60 + second;
    let utc = local - offset_seconds;
    let utc = u64::try_from(utc).map_err(|_| bad("the time is before 1970"))?;
    Ok(Duration::new(utc, nanos))
}

pub(super) fn days_in_month(year: i64, month: i64) -> i64 {
    match month {
        2 if year % 4 == 0 && (year % 100 != 0 || year % 400 == 0) => 29,
        2 => 28,
        4 | 6 | 9 | 11 => 30,
        _ => 31,
    }
}

/// Names from the tcpdump.org LINKTYPE registry, for the values a sensor
/// capture is likely to hold; others are shown as their number.
pub fn link_type_name(value: u32) -> Option<&'static str> {
    const USER: [&str; 16] = [
        "USER0", "USER1", "USER2", "USER3", "USER4", "USER5", "USER6", "USER7", "USER8", "USER9",
        "USER10", "USER11", "USER12", "USER13", "USER14", "USER15",
    ];
    Some(match value {
        0 => "NULL",
        1 => "ETHERNET",
        9 => "PPP",
        101 => "RAW",
        105 => "IEEE802_11",
        108 => "LOOP",
        113 => "LINUX_SLL",
        127 => "IEEE802_11_RADIOTAP",
        147..=162 => USER[(value - 147) as usize],
        228 => "IPV4",
        229 => "IPV6",
        276 => "LINUX_SLL2",
        _ => return None,
    })
}

/// A LINKTYPE number, or a name from the table above, in any case.
pub fn parse_link_type(text: &str) -> Result<u32, String> {
    if let Ok(n) = text.parse::<u32>() {
        return Ok(n);
    }
    let upper = text.to_ascii_uppercase();
    (0..=276)
        .find(|&v| link_type_name(v) == Some(upper.as_str()))
        .ok_or_else(|| format!("{text:?} is not a LINKTYPE number or one of the names this build knows, such as ETHERNET or RAW"))
}

/// What one --chop removes: from the start (`from_end` false), `len` bytes
/// starting `offset` bytes in; or from the end, `len` bytes ending `offset`
/// bytes before it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Chop {
    pub from_end: bool,
    pub offset: usize,
    pub len: usize,
}

/// `[OFFSET:]LEN`: a positive LEN with an offset of 0 or more chops at the
/// start; a negative LEN with an offset of 0 or less, at the end.
pub fn parse_chop(text: &str) -> Result<Chop, String> {
    let bad = || {
        format!("{text:?} is not [OFFSET:]LEN such as 14, -4, 2:3 or -1:-2, with OFFSET and LEN of one sign")
    };
    let (offset, len) = match text.split_once(':') {
        Some((o, l)) => (
            o.parse::<i64>().map_err(|_| bad())?,
            l.parse::<i64>().map_err(|_| bad())?,
        ),
        None => (0, text.parse::<i64>().map_err(|_| bad())?),
    };
    let from_end = len < 0;
    if (from_end && offset > 0) || (!from_end && offset < 0) {
        return Err(bad());
    }
    Ok(Chop {
        from_end,
        offset: offset.unsigned_abs() as usize,
        len: len.unsigned_abs() as usize,
    })
}

/// `N:TIME`, a packet number counted from 1 and a time as for --from.
pub fn parse_set_time(text: &str) -> Result<(u64, Duration), String> {
    let bad = || {
        format!(
            "{text:?} is not a packet number, a colon and a time, such as 4:2026-03-04T12:00:00Z"
        )
    };
    let (n, time) = text.split_once(':').ok_or_else(bad)?;
    match n.parse::<u64>() {
        Ok(n) if n > 0 => Ok((n, parse_time(time)?)),
        _ => Err(bad()),
    }
}

/// A time since 1970-01-01 UTC as RFC 3339 with nanoseconds.
pub fn utc(t: Duration) -> String {
    let (y, m, d, hh, mm, ss) = parts(t);
    format!(
        "{y:04}-{m:02}-{d:02}T{hh:02}:{mm:02}:{ss:02}.{:09}Z",
        t.subsec_nanos()
    )
}

/// A time since 1970-01-01 UTC as YYYYmmddHHMMSS, for file names.
pub fn utc_compact(t: Duration) -> String {
    let (y, m, d, hh, mm, ss) = parts(t);
    format!("{y:04}{m:02}{d:02}{hh:02}{mm:02}{ss:02}")
}

fn parts(t: Duration) -> (i64, u32, u32, u64, u64, u64) {
    let secs = t.as_secs();
    let (days, rest) = (secs / 86_400, secs % 86_400);
    let (y, m, d) = civil_from_days(days as i64);
    (y, m, d, rest / 3600, rest % 3600 / 60, rest % 60)
}

/// The proleptic Gregorian date of a count of days since 1970-01-01, by
/// Howard Hinnant's days-to-civil algorithm.
pub(super) fn civil_from_days(z: i64) -> (i64, u32, u32) {
    let z = z + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z.rem_euclid(146_097);
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = (doy - (153 * mp + 2) / 5 + 1) as u32;
    let m = if mp < 10 { mp + 3 } else { mp - 9 } as u32;
    let y = yoe + era * 400 + i64::from(m <= 2);
    (y, m, d)
}

/// Days since 1970-01-01 of a proleptic Gregorian date, the inverse of
/// [`civil_from_days`] (Howard Hinnant's days-from-civil algorithm).
pub(super) fn days_from_civil(year: i64, month: i64, day: i64) -> i64 {
    let y = if month <= 2 { year - 1 } else { year };
    let era = y.div_euclid(400);
    let yoe = y - era * 400;
    let mp = if month > 2 { month - 3 } else { month + 9 };
    let doy = (153 * mp + 2) / 5 + day - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    era * 146_097 + doe - 719_468
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn times_are_written_in_utc_with_nanoseconds() {
        assert_eq!(utc(Duration::ZERO), "1970-01-01T00:00:00.000000000Z");
        assert_eq!(
            utc(Duration::new(951_782_400, 1)),
            "2000-02-29T00:00:00.000000001Z"
        );
        assert_eq!(
            utc(Duration::new(4_107_542_399, 999_999_999)),
            "2100-02-28T23:59:59.999999999Z"
        );
        assert_eq!(
            utc(Duration::new(1_772_625_600, 0)),
            "2026-03-04T12:00:00.000000000Z"
        );
        assert_eq!(
            utc_compact(Duration::new(1_772_625_659, 9)),
            "20260304120059"
        );
    }

    #[test]
    fn dates_and_days_are_inverses() {
        for days in [-719_468, -1, 0, 10_957, 11_016, 20_516, 47_540] {
            let (y, m, d) = civil_from_days(days);
            assert_eq!(
                days_from_civil(y, i64::from(m), i64::from(d)),
                days,
                "{y}-{m}-{d}"
            );
        }
    }

    #[test]
    fn a_time_is_read_with_its_zone_or_as_seconds_since_1970() {
        let noon = Duration::new(1_772_625_600, 0);
        assert_eq!(parse_time("2026-03-04T12:00:00Z"), Ok(noon));
        assert_eq!(parse_time("2026-03-04 13:30:00+01:30"), Ok(noon));
        assert_eq!(parse_time("2026-03-04T07:00:00-05:00"), Ok(noon));
        assert_eq!(
            parse_time("2026-03-04T12:00:00.25Z"),
            Ok(Duration::new(1_772_625_600, 250_000_000))
        );
        assert_eq!(parse_time("1772625600"), Ok(noon));
        assert_eq!(
            parse_time("1772625600,000000001"),
            Ok(Duration::new(1_772_625_600, 1))
        );
        assert_eq!(
            parse_time("2000-02-29T00:00:00Z"),
            Ok(Duration::from_secs(951_782_400))
        );
    }

    #[test]
    fn a_time_that_is_not_one_is_refused_with_the_reason() {
        for (text, why) in [
            ("2026-03-04T12:00:00", "Z or an offset"),
            ("2026-02-29T12:00:00Z", "no such date"),
            ("2026-03-04T24:00:00Z", "no such date"),
            ("2026-03-04T12:00:00.1234567890Z", "1 to 9 digits"),
            ("2026-03-04T12:00:00+0100", "+hh:mm"),
            ("1969-12-31T23:59:59Z", "before 1970"),
            ("yesterday", "not a date"),
            ("1.2.3", "not a number of seconds"),
        ] {
            let e = parse_time(text).expect_err(text);
            assert!(e.contains(why), "{text}: {e}");
        }
    }

    #[test]
    fn chops_set_times_and_link_types_are_read() {
        assert_eq!(
            parse_chop("4"),
            Ok(Chop {
                from_end: false,
                offset: 0,
                len: 4
            })
        );
        assert_eq!(
            parse_chop("-4"),
            Ok(Chop {
                from_end: true,
                offset: 0,
                len: 4
            })
        );
        assert_eq!(
            parse_chop("2:3"),
            Ok(Chop {
                from_end: false,
                offset: 2,
                len: 3
            })
        );
        assert_eq!(
            parse_chop("-1:-2"),
            Ok(Chop {
                from_end: true,
                offset: 1,
                len: 2
            })
        );
        assert!(
            parse_chop("-1:2").is_err() && parse_chop("1:-2").is_err() && parse_chop("x").is_err()
        );
        assert_eq!(
            parse_set_time("2:2026-03-04T12:00:00Z"),
            Ok((2, Duration::from_secs(1_772_625_600)))
        );
        assert!(parse_set_time("0:1").is_err() && parse_set_time("2:noon").is_err());
        assert_eq!(parse_link_type("228"), Ok(228));
        assert_eq!(parse_link_type("linux_sll2"), Ok(276));
        assert_eq!(parse_link_type("user3"), Ok(150));
        assert!(parse_link_type("NOSUCH").is_err());
    }

    #[test]
    fn shifts_ranges_and_comments_are_read() {
        assert_eq!(
            parse_shift("-0.5"),
            Ok(Shift {
                negative: true,
                by: Duration::from_millis(500)
            })
        );
        assert_eq!(
            parse_shift("3600").map(|s| s.by),
            Ok(Duration::from_secs(3600))
        );
        assert!(parse_interval("0").is_err() && parse_interval("-1").is_err());
        assert_eq!(parse_range("4-9"), Ok((4, 9)));
        assert_eq!(parse_range("7"), Ok((7, 7)));
        assert!(
            parse_range("0").is_err() && parse_range("9-4").is_err() && parse_range("x").is_err()
        );
        assert_eq!(parse_comment("4:a: b"), Ok((4, "a: b".to_string())));
        assert!(parse_comment("0:x").is_err() && parse_comment("x").is_err());
    }
}
