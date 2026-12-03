//! [`Timestamp`]: the one UTC instant type used everywhere in Colonia.
//!
//! # Why this exists
//! Timestamps are part of **signed** data. [`crate::scope::ScopeToken`]
//! re-serializes `issued_at` / `expires_at` to JSON on every verification
//! and checks the Ed25519 signature over those exact bytes, so the textual
//! form of a timestamp is a wire-format contract: changing it by a single
//! character would invalidate every token that has ever been issued.
//!
//! This type was introduced to replace `chrono` (RUSTSEC-2026-0543,
//! unmaintained) **without** changing that wire format. It wraps
//! [`time::OffsetDateTime`] and reproduces `chrono`'s output byte for byte:
//!
//! | API | Form | Example |
//! |---|---|---|
//! | `Serialize` | RFC 3339, `Z` suffix, fraction of 0 / 3 / 6 / 9 digits | `2023-11-14T22:13:20.500Z` |
//! | [`Timestamp::to_rfc3339`] | RFC 3339, `+00:00` suffix, same fraction rule | `2023-11-14T22:13:20.500+00:00` |
//! | `Display` | `YYYY-MM-DD HH:MM:SS[.frac] UTC` | `2023-11-14 22:13:20.500 UTC` |
//!
//! The fraction rule is `chrono`'s "auto, SI" rule: no fraction when the
//! sub-second part is zero, otherwise the *shortest* of 3, 6 or 9 digits
//! that represents it exactly. (`.5` is therefore written `.500`, never
//! `.5`; a generic RFC 3339 formatter would get this wrong.) The tests in
//! this module pin the behaviour against vectors captured from the real
//! `chrono` implementation, and `scope.rs` carries tokens signed by the
//! pre-migration code that must still verify.
//!
//! # Supported range
//! Years `0000..=9999` (UTC), so the year is always exactly four digits.
//! Anything outside that range is rejected with
//! [`TimestampError::OutOfRange`] instead of panicking; parsing untrusted
//! input never panics.
//!
//! # Parsing
//! Strict RFC 3339 only. Any UTC offset is accepted and normalized to UTC
//! (so `…T00:13:20+02:00` and `…T22:13:20Z` are the same instant and
//! re-serialize identically). Like `chrono`, a lowercase `t` / `z` and the
//! space separator RFC 3339 allows for readability are accepted and
//! normalized to the canonical form. A leap second is the one place the two
//! libraries differ: `chrono` keeps `23:59:60` as its own instant, while
//! `time` only accepts it at the end of a day and reads it as the last
//! nanosecond of `23:59:59` (anywhere else it is rejected). Colonia never
//! issues a leap-second timestamp, and the signature still has to match the
//! canonical re-serialization, so this cannot be used to forge a token.

use std::fmt;
use std::ops::{Add, Sub};

use serde::de::{self, Visitor};
use serde::{Deserialize, Deserializer, Serialize, Serializer};
use thiserror::Error;
use time::format_description::well_known::Rfc3339;
use time::{OffsetDateTime, UtcOffset};

/// A signed length of time (`hours`, `days`, `whole_seconds`, ...).
/// Re-exported from the `time` crate so dependents need no direct
/// dependency on it.
pub use time::Duration;

/// Everything that can go wrong building a [`Timestamp`].
#[derive(Debug, Error)]
pub enum TimestampError {
    #[error("timestamp is outside the supported range (years 0000 to 9999, UTC)")]
    OutOfRange,
    #[error("not a valid RFC 3339 timestamp: {0}")]
    Parse(#[source] time::error::Parse),
}

/// An instant in time, always UTC, with nanosecond precision.
///
/// See the [module docs](self) for the exact textual forms this type
/// reads and writes, and why they must not change.
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Timestamp(OffsetDateTime);

impl Timestamp {
    /// The current instant.
    pub fn now() -> Self {
        // The system clock is far inside 0000..=9999, so no range check.
        Self(OffsetDateTime::now_utc())
    }

    /// Builds a timestamp from whole seconds since the Unix epoch.
    pub fn from_unix_timestamp(secs: i64) -> Result<Self, TimestampError> {
        let odt =
            OffsetDateTime::from_unix_timestamp(secs).map_err(|_| TimestampError::OutOfRange)?;
        Self::from_offset_date_time(odt)
    }

    /// Whole seconds since the Unix epoch (negative before 1970).
    pub fn unix_timestamp(&self) -> i64 {
        self.0.unix_timestamp()
    }

    /// Parses an RFC 3339 timestamp with any UTC offset, normalizing to
    /// UTC. Never panics.
    pub fn parse_rfc3339(s: &str) -> Result<Self, TimestampError> {
        let odt = OffsetDateTime::parse(s, &Rfc3339).map_err(TimestampError::Parse)?;
        Self::from_offset_date_time(odt)
    }

    /// RFC 3339 with a `+00:00` suffix, e.g. `2023-11-14T22:13:20+00:00`.
    ///
    /// Byte-identical to `chrono`'s `DateTime<Utc>::to_rfc3339()`; used in
    /// human-facing and evidence strings that already exist in this form.
    /// Note that `Serialize` uses the `Z` form instead.
    pub fn to_rfc3339(&self) -> String {
        self.format(Suffix::Offset)
    }

    /// `checked` addition: `None` if the result leaves the supported range.
    pub fn checked_add(self, d: Duration) -> Option<Self> {
        Self::from_offset_date_time(self.0.checked_add(d)?).ok()
    }

    /// `checked` subtraction: `None` if the result leaves the supported
    /// range.
    pub fn checked_sub(self, d: Duration) -> Option<Self> {
        Self::from_offset_date_time(self.0.checked_sub(d)?).ok()
    }

    /// Normalizes to UTC and enforces the supported range without ever
    /// panicking (`to_offset` would, near the extremes).
    fn from_offset_date_time(odt: OffsetDateTime) -> Result<Self, TimestampError> {
        let utc = odt
            .checked_to_offset(UtcOffset::UTC)
            .ok_or(TimestampError::OutOfRange)?;
        if !(0..=9999).contains(&utc.year()) {
            return Err(TimestampError::OutOfRange);
        }
        Ok(Self(utc))
    }

    fn format(&self, suffix: Suffix) -> String {
        let (date, time) = (self.0.date(), self.0.time());
        let sep = match suffix {
            Suffix::Space => ' ',
            _ => 'T',
        };
        let mut out = format!(
            "{:04}-{:02}-{:02}{sep}{:02}:{:02}:{:02}",
            date.year(),
            u8::from(date.month()),
            date.day(),
            time.hour(),
            time.minute(),
            time.second(),
        );
        // chrono's "AutoSi" fraction rule: none if zero, else the shortest
        // exact one of 3, 6 or 9 digits.
        match time.nanosecond() {
            0 => {}
            n if n % 1_000_000 == 0 => out.push_str(&format!(".{:03}", n / 1_000_000)),
            n if n % 1_000 == 0 => out.push_str(&format!(".{:06}", n / 1_000)),
            n => out.push_str(&format!(".{n:09}")),
        }
        out.push_str(match suffix {
            Suffix::Z => "Z",
            Suffix::Offset => "+00:00",
            Suffix::Space => " UTC",
        });
        out
    }
}

/// Which of the three textual forms to produce.
#[derive(Clone, Copy)]
enum Suffix {
    /// `…Z` (wire format).
    Z,
    /// `…+00:00`.
    Offset,
    /// `YYYY-MM-DD HH:MM:SS UTC` (`Display`).
    Space,
}

impl fmt::Display for Timestamp {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.format(Suffix::Space))
    }
}

impl fmt::Debug for Timestamp {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.format(Suffix::Z))
    }
}

impl Serialize for Timestamp {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_str(&self.format(Suffix::Z))
    }
}

impl<'de> Deserialize<'de> for Timestamp {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        struct TimestampVisitor;

        impl Visitor<'_> for TimestampVisitor {
            type Value = Timestamp;

            fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str("an RFC 3339 timestamp string")
            }

            fn visit_str<E: de::Error>(self, v: &str) -> Result<Timestamp, E> {
                Timestamp::parse_rfc3339(v).map_err(E::custom)
            }
        }

        deserializer.deserialize_str(TimestampVisitor)
    }
}

/// Panics if the result leaves the supported range (years 0000 to 9999),
/// like the `chrono` operator this replaces. Use [`Timestamp::checked_add`]
/// for untrusted durations.
impl Add<Duration> for Timestamp {
    type Output = Timestamp;

    fn add(self, rhs: Duration) -> Timestamp {
        self.checked_add(rhs)
            .expect("Timestamp + Duration left the supported range")
    }
}

/// Panics if the result leaves the supported range; see [`Add`].
impl Sub<Duration> for Timestamp {
    type Output = Timestamp;

    fn sub(self, rhs: Duration) -> Timestamp {
        self.checked_sub(rhs)
            .expect("Timestamp - Duration left the supported range")
    }
}

impl Sub for Timestamp {
    type Output = Duration;

    fn sub(self, rhs: Timestamp) -> Duration {
        self.0 - rhs.0
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// `(unix secs, nanos, Serialize, to_rfc3339, Display)` captured from
    /// the real `chrono` `DateTime<Utc>` before it was removed.
    const CHRONO_VECTORS: &[(i64, u32, &str, &str, &str)] = &[
        (
            0,
            0,
            "\"1970-01-01T00:00:00Z\"",
            "1970-01-01T00:00:00+00:00",
            "1970-01-01 00:00:00 UTC",
        ),
        (
            1_700_000_000,
            0,
            "\"2023-11-14T22:13:20Z\"",
            "2023-11-14T22:13:20+00:00",
            "2023-11-14 22:13:20 UTC",
        ),
        (
            1_700_000_000,
            500_000_000,
            "\"2023-11-14T22:13:20.500Z\"",
            "2023-11-14T22:13:20.500+00:00",
            "2023-11-14 22:13:20.500 UTC",
        ),
        (
            1_700_000_000,
            123_000_000,
            "\"2023-11-14T22:13:20.123Z\"",
            "2023-11-14T22:13:20.123+00:00",
            "2023-11-14 22:13:20.123 UTC",
        ),
        (
            1_700_000_000,
            123_456_000,
            "\"2023-11-14T22:13:20.123456Z\"",
            "2023-11-14T22:13:20.123456+00:00",
            "2023-11-14 22:13:20.123456 UTC",
        ),
        (
            1_700_000_000,
            123_456_789,
            "\"2023-11-14T22:13:20.123456789Z\"",
            "2023-11-14T22:13:20.123456789+00:00",
            "2023-11-14 22:13:20.123456789 UTC",
        ),
        (
            1_700_000_000,
            1_000,
            "\"2023-11-14T22:13:20.000001Z\"",
            "2023-11-14T22:13:20.000001+00:00",
            "2023-11-14 22:13:20.000001 UTC",
        ),
        (
            253_402_300_799,
            999_999_999,
            "\"9999-12-31T23:59:59.999999999Z\"",
            "9999-12-31T23:59:59.999999999+00:00",
            "9999-12-31 23:59:59.999999999 UTC",
        ),
        (
            951_782_400,
            0,
            "\"2000-02-29T00:00:00Z\"",
            "2000-02-29T00:00:00+00:00",
            "2000-02-29 00:00:00 UTC",
        ),
    ];

    fn ts(secs: i64, nanos: u32) -> Timestamp {
        Timestamp::from_unix_timestamp(secs).unwrap() + Duration::nanoseconds(i64::from(nanos))
    }

    #[test]
    fn output_is_byte_identical_to_chrono() {
        for &(secs, nanos, wire, rfc3339, display) in CHRONO_VECTORS {
            let t = ts(secs, nanos);
            assert_eq!(
                serde_json::to_string(&t).unwrap(),
                wire,
                "Serialize {secs}.{nanos}"
            );
            assert_eq!(t.to_rfc3339(), rfc3339, "to_rfc3339 {secs}.{nanos}");
            assert_eq!(t.to_string(), display, "Display {secs}.{nanos}");
        }
    }

    #[test]
    fn chrono_wire_format_round_trips_exactly() {
        for &(secs, nanos, wire, ..) in CHRONO_VECTORS {
            let parsed: Timestamp = serde_json::from_str(wire).unwrap();
            assert_eq!(parsed, ts(secs, nanos), "parse {wire}");
            assert_eq!(
                serde_json::to_string(&parsed).unwrap(),
                wire,
                "re-serialize {wire}"
            );
        }
    }

    #[test]
    fn offsets_are_normalized_to_utc() {
        // chrono produced "2023-11-14T20:13:20.500Z" for this input.
        let t: Timestamp = serde_json::from_str("\"2023-11-14T22:13:20.5+02:00\"").unwrap();
        assert_eq!(
            serde_json::to_string(&t).unwrap(),
            "\"2023-11-14T20:13:20.500Z\""
        );
    }

    #[test]
    fn rejects_malformed_and_non_rfc3339_input() {
        for bad in [
            "",
            "garbage",
            "2023-11-14",
            "2023-11-14T22:13:20",    // no zone
            "2023-13-01T00:00:00Z",   // month 13
            "2023-02-30T00:00:00Z",   // Feb 30
            "2023-11-14T24:00:00Z",   // hour 24
            "+10000-01-01T00:00:00Z", // year 10000
            "-0001-12-31T23:59:59Z",  // year -1
        ] {
            assert!(
                Timestamp::parse_rfc3339(bad).is_err(),
                "should reject {bad:?}"
            );
        }
    }

    #[test]
    fn lenient_forms_chrono_accepted_normalize_to_the_canonical_form() {
        for lenient in [
            "2023-11-14t22:13:20z",
            "2023-11-14 22:13:20Z",
            "2023-11-14T22:13:20+00:00",
            "2023-11-14T22:13:20-00:00",
        ] {
            let t = Timestamp::parse_rfc3339(lenient)
                .unwrap_or_else(|e| panic!("should accept {lenient:?}: {e}"));
            assert_eq!(t.to_rfc3339(), "2023-11-14T22:13:20+00:00", "{lenient:?}");
        }
    }

    #[test]
    fn leap_second_is_pinned_so_a_library_upgrade_cannot_change_it_silently() {
        let end_of_day = Timestamp::parse_rfc3339("2016-12-31T23:59:60Z").unwrap();
        assert_eq!(
            end_of_day.to_rfc3339(),
            "2016-12-31T23:59:59.999999999+00:00"
        );
        assert!(Timestamp::parse_rfc3339("2016-06-30T12:00:60Z").is_err());
        assert!(Timestamp::parse_rfc3339("2016-12-31T23:59:61Z").is_err());
    }

    #[test]
    fn range_edges_never_panic() {
        // Offsets that push a valid local time outside 0000..=9999 UTC.
        assert!(matches!(
            Timestamp::parse_rfc3339("9999-12-31T23:59:59-01:00"),
            Err(TimestampError::OutOfRange)
        ));
        assert!(matches!(
            Timestamp::parse_rfc3339("0000-01-01T00:00:00+01:00"),
            Err(TimestampError::OutOfRange)
        ));
        // And the last/first representable instants still work.
        assert!(Timestamp::parse_rfc3339("9999-12-31T23:59:59.999999999Z").is_ok());
        assert!(Timestamp::parse_rfc3339("0000-01-01T00:00:00Z").is_ok());
        assert!(Timestamp::from_unix_timestamp(i64::MAX).is_err());
        assert!(Timestamp::from_unix_timestamp(i64::MIN).is_err());
    }

    #[test]
    fn arithmetic_and_ordering() {
        let t = ts(1_700_000_000, 0);
        let later = t + Duration::hours(1);
        assert!(later > t);
        assert!(t < later);
        assert_eq!(t.cmp(&t), std::cmp::Ordering::Equal);
        assert_eq!((later - t).whole_seconds(), 3600);
        assert_eq!(later - Duration::hours(1), t);
        assert_eq!((t + Duration::days(7) - t).whole_days(), 7);
        let max = Timestamp::parse_rfc3339("9999-12-31T23:59:59Z").unwrap();
        assert!(max.checked_add(Duration::seconds(1)).is_none());
        let min = Timestamp::parse_rfc3339("0000-01-01T00:00:00Z").unwrap();
        assert!(min.checked_sub(Duration::seconds(1)).is_none());
    }

    #[test]
    fn now_is_utc_and_round_trips() {
        let now = Timestamp::now();
        let back: Timestamp = serde_json::from_str(&serde_json::to_string(&now).unwrap()).unwrap();
        assert_eq!(
            now, back,
            "nanosecond precision must survive a JSON round trip"
        );
        assert!(now.to_string().ends_with(" UTC"));
    }
}
