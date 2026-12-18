//! Time text in the two forms the published records carry. Both write a
//! fraction of a second in the fewest whole groups of three digits that
//! hold it exactly: none, 3, 6 or 9.

use time::OffsetDateTime;

/// `2026-03-04T12:00:00.250+00:00`: RFC 3339 with the offset written out,
/// the form of CoT `time`, `start` and `stale` and of the goat health
/// record.
pub fn rfc3339(time: OffsetDateTime) -> String {
    format!("{}+00:00", date_and_time(time))
}

/// `2026-03-04T12:00:00.250Z`: RFC 3339 with `Z`, the form of the message
/// rate log.
pub fn rfc3339_z(time: OffsetDateTime) -> String {
    format!("{}Z", date_and_time(time))
}

fn date_and_time(time: OffsetDateTime) -> String {
    let time = time.to_offset(time::UtcOffset::UTC);
    let nanos = time.nanosecond();
    let fraction = if nanos == 0 {
        String::new()
    } else if nanos.is_multiple_of(1_000_000) {
        format!(".{:03}", nanos / 1_000_000)
    } else if nanos.is_multiple_of(1_000) {
        format!(".{:06}", nanos / 1_000)
    } else {
        format!(".{nanos:09}")
    };
    format!(
        "{:04}-{:02}-{:02}T{:02}:{:02}:{:02}{fraction}",
        time.year(),
        u8::from(time.month()),
        time.day(),
        time.hour(),
        time.minute(),
        time.second(),
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use time::macros::datetime;
    use time::Duration;

    #[test]
    fn both_forms_write_the_same_instant() {
        let noon = datetime!(2026-03-04 12:00:00 UTC);
        assert_eq!(rfc3339(noon), "2026-03-04T12:00:00+00:00");
        assert_eq!(rfc3339_z(noon), "2026-03-04T12:00:00Z");
        let later = noon + Duration::nanoseconds(250_000_000);
        assert_eq!(rfc3339_z(later), "2026-03-04T12:00:00.250Z");
    }

    #[test]
    fn a_time_given_at_another_offset_is_written_in_utc() {
        let paris = datetime!(2026-03-04 13:00:00 +01:00);
        assert_eq!(rfc3339(paris), "2026-03-04T12:00:00+00:00");
    }
}
