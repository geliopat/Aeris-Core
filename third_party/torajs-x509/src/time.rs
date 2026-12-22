//! Seconds since the Unix epoch, and the two ASN.1 time encodings RFC 5280
//! allows in certificates.

use crate::Error;

/// A moment in time, as whole seconds since 1970-01-01T00:00:00Z, leap
/// seconds not counted. Negative values represent moments before the
/// epoch — REALITY's synthetic handshake certificates are dated
/// 0001-01-01 (Xray writes zero times), and the parser must not refuse
/// them: validity is a caller-side policy, not a parsing rule.
///
/// The crate never reads a clock: callers that check validity periods pass
/// the current time in as a `UnixTime`.
///
/// ```
/// use torajs_x509::UnixTime;
///
/// let t = UnixTime::from_generalized_time(b"20500101000000Z")?;
/// assert_eq!(t, UnixTime::from_secs(2_524_608_000));
/// assert_eq!(t.as_secs(), 2_524_608_000);
/// # Ok::<(), torajs_x509::Error>(())
/// ```
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct UnixTime(i64);

impl UnixTime {
    /// The moment `secs` seconds after the Unix epoch; negative values
    /// name moments before it.
    #[must_use]
    pub const fn from_secs(secs: i64) -> Self {
        UnixTime(secs)
    }

    /// The number of seconds since the Unix epoch, negative before it.
    #[must_use]
    pub const fn as_secs(self) -> i64 {
        self.0
    }

    /// Parses the contents of a UTCTime value in the form RFC 5280
    /// §4.1.2.5.1 requires: `YYMMDDHHMMSSZ`, seconds present, UTC only.
    ///
    /// `YY` of 50 or more is 19YY, below 50 is 20YY.
    ///
    /// # Errors
    ///
    /// [`Error::BadDerTime`] when the value is not exactly in that form
    /// or names an impossible date or time.
    pub fn from_utc_time(value: &[u8]) -> Result<Self, Error> {
        let [y0, y1, rest @ .., b'Z'] = value else {
            return Err(Error::BadDerTime);
        };
        let yy = u64::from(digit(*y0)? * 10 + digit(*y1)?);
        let year = if yy >= 50 { 1900 + yy } else { 2000 + yy };
        from_fields(year, rest)
    }

    /// Parses the contents of a GeneralizedTime value in the form RFC 5280
    /// §4.1.2.5.2 requires: `YYYYMMDDHHMMSSZ`, seconds present, no
    /// fractional seconds, UTC only.
    ///
    /// # Errors
    ///
    /// [`Error::BadDerTime`] when the value is not exactly in that form
    /// or names an impossible date or time.
    pub fn from_generalized_time(value: &[u8]) -> Result<Self, Error> {
        let [y0, y1, y2, y3, rest @ .., b'Z'] = value else {
            return Err(Error::BadDerTime);
        };
        let hi = u64::from(digit(*y0)? * 10 + digit(*y1)?);
        let lo = u64::from(digit(*y2)? * 10 + digit(*y3)?);
        from_fields(hi * 100 + lo, rest)
    }
}

const UNIX_EPOCH_YEAR: u64 = 1970;
const SECS_PER_DAY: i64 = 24 * 60 * 60;

// `fields` is `MMDDHHMMSS`, between the year digits and the closing `Z`
fn from_fields(year: u64, fields: &[u8]) -> Result<UnixTime, Error> {
    let [m0, m1, d0, d1, h0, h1, i0, i1, s0, s1] = *fields else {
        return Err(Error::BadDerTime);
    };
    let month = two_digits(m0, m1, 1, 12)?;
    let day = two_digits(d0, d1, 1, days_in_month(year, month))?;
    let hour = two_digits(h0, h1, 0, 23)?;
    let minute = two_digits(i0, i1, 0, 59)?;
    // a leap second (60) is rejected: the epoch count leaves leap seconds
    // out, so 23:59:60 has no value of its own, and RFC 5280 profiles
    // certificates whose issuers never need one
    let second = two_digits(s0, s1, 0, 59)?;

    // dates before the epoch are represented as negative seconds rather
    // than rejected: REALITY servers (Xray) synthesize certificates
    // dated 0001-01-01, and a parser that refuses them breaks every
    // REALITY client. Validity windows are the caller's decision.
    let days = days_before_year(year) - days_before_year(UNIX_EPOCH_YEAR)
        + days_before_month(year, month)
        + i64::from(day) - 1;
    let secs =
        days * SECS_PER_DAY + i64::from(hour) * 3600 + i64::from(minute) * 60 + i64::from(second);
    Ok(UnixTime(secs))
}

fn digit(b: u8) -> Result<u8, Error> {
    if b.is_ascii_digit() {
        Ok(b - b'0')
    } else {
        Err(Error::BadDerTime)
    }
}

fn two_digits(hi: u8, lo: u8, min: u8, max: u8) -> Result<u8, Error> {
    let v = digit(hi)? * 10 + digit(lo)?;
    if v < min || v > max {
        return Err(Error::BadDerTime);
    }
    Ok(v)
}

fn is_leap_year(year: u64) -> bool {
    year.is_multiple_of(4) && (!year.is_multiple_of(100) || year.is_multiple_of(400))
}

fn days_in_month(year: u64, month: u8) -> u8 {
    match month {
        2 if is_leap_year(year) => 29,
        2 => 28,
        4 | 6 | 9 | 11 => 30,
        _ => 31,
    }
}

// days from 0001-01-01 to the first day of `year`, proleptic Gregorian
fn days_before_year(year: u64) -> i64 {
    let y = year - 1;
    (y * 365 + y / 4 - y / 100 + y / 400) as i64
}

fn days_before_month(year: u64, month: u8) -> i64 {
    (1..month).map(|m| i64::from(days_in_month(year, m))).sum()
}

#[cfg(test)]
mod tests {
    use super::{UnixTime, Error};

    // 0001-01-01T00:00:00Z — дата, с которой Xray маркирует синтетические
    // сертификаты REALITY. До патча форка парсер отвергал её как
    // «до эпохи Unix», что ломало любой REALITY-клиент на torajs-x509.
    // Ожидаемые секунды: -(дней от 0001-01-01 до 1970-01-01) * 86400
    // = -719_162 * 86400 = -62_135_596_800.
    #[test]
    fn pre_epoch_generalized_time_parses_negative() {
        let t = UnixTime::from_generalized_time(b"00010101000000Z").unwrap();
        assert_eq!(t.as_secs(), -62_135_596_800);
    }

    // 1969-12-31T23:59:59Z — ровно одна секунда до эпохи.
    #[test]
    fn pre_epoch_utc_time_parses_negative() {
        let t = UnixTime::from_utc_time(b"691231235959Z").unwrap();
        assert_eq!(t.as_secs(), -1);
    }

    // 1970-01-01T00:00:00Z — сама эпоха, ноль.
    #[test]
    fn epoch_parses_zero() {
        let t = UnixTime::from_generalized_time(b"19700101000000Z").unwrap();
        assert_eq!(t.as_secs(), 0);
        assert_eq!(t, UnixTime::from_secs(0));
    }

    // Отрицательное время меньше нулевого (порядок для окон действия).
    #[test]
    fn ordering_is_total_across_epoch() {
        let before = UnixTime::from_utc_time(b"691231235959Z").unwrap();
        let epoch = UnixTime::from_secs(0);
        let after = UnixTime::from_secs(1);
        assert!(before < epoch && epoch < after);
    }

    // По-прежнему отвергаем: невозможный месяц, високосную секунду, мусор.
    #[test]
    fn impossible_values_still_rejected() {
        assert_eq!(
            UnixTime::from_generalized_time(b"000113000000Z"),
            Err(Error::BadDerTime)
        );
        assert_eq!(
            UnixTime::from_generalized_time(b"00010100000060Z"),
            Err(Error::BadDerTime)
        );
        assert_eq!(
            UnixTime::from_generalized_time(b"00010100000"),
            Err(Error::BadDerTime)
        );
    }
}
