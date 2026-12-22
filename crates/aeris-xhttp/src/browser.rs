//! Browser masquerade headers — D-35 (mandatory for every outbound
//! connection), stage 5 fingerprint slice.
//!
//! Clean-room re-derivation (D-26/D-29) of Xray-core `common/utils/browser.go`
//! baseline `9729c7b`:
//! - `applyMasqueradedHeaders` — per-profile header sets (`chrome`/`edge`/
//!   `firefox`/`safari`/`curl`/`golang`) plus context variants (`nav`/`ws`/
//!   `fetch`; XHTTP uses `fetch`, `splithttp/config.go:74`
//!   `TryDefaultHeadersWith(header, "fetch")`).
//! - `TryDefaultHeadersWith` — profile dispatch by the configured
//!   `User-Agent`: absent → `chrome`; special value → that profile; any other
//!   value (custom UA) → no masquerade headers.
//! - Version anchoring: `twoWeekVersion` (Chrome base 153 @ 2026-09-08,
//!   Firefox base 155 @ 2026-09-01, two-week cadence + late-update curve),
//!   Safari minor map anchored to Sep 23, Curl 8.x cadence from 2023-03-20.
//! - GREASE `Sec-CH-UA`: invalid brand from the NA charset, brand order via
//!   the reference shuffle tables, seeded by the major version.
//!
//! Calendar arithmetic uses Howard Hinnant's `days_from_civil` (public-domain
//! standard algorithm), not reference code.
//!
//! Divergence hardening (documented, reference-parity preserved): Safari minor
//! index is clamped to the table range (the reference can index negative on
//! pathological clocks); Curl minor is clamped to >= 0.

use std::time::{SystemTime, UNIX_EPOCH};

use crate::Result;
use crate::rng::Rng;

/// Reference browser profile set (`browser.go` `applyMasqueradedHeaders`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BrowserProfile {
    Chrome,
    Edge,
    Firefox,
    Safari,
    Curl,
    Golang,
}

/// Request context variant (`browser.go` `applyMasqueradedHeaders` variants).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HeaderVariant {
    Nav,
    Ws,
    Fetch,
}

/// Days since the Unix epoch for a civil date (Hinnant `days_from_civil`,
/// public-domain standard algorithm).
fn days_from_civil(y: i64, m: i64, d: i64) -> i64 {
    let y = y - i64::from(m <= 2);
    let era = if y >= 0 { y } else { y - 399 } / 400;
    let yoe = y - era * 400; // [0, 399]
    let doy = (153 * (m + if m > 2 { -3 } else { 9 }) + 2) / 5 + d - 1; // [0, 365]
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy; // [0, 146096]
    era * 146097 + doe - 719468
}

/// `browser.go` `twoWeekVersion`: base + max(days - 7 - late^2*42, 0) / 16.
fn two_week_version(base: i64, released_unix_days: i64, now_unix_days: i64, late: f64) -> i64 {
    let late_days = (late * late * 42.0) as i64; // Go `int(math.Pow(late,2)*42)` truncates
    let days = now_unix_days - released_unix_days - 7 - late_days;
    base + days.max(0) / 16
}

/// Uniform float in [0, 1) from the injected RNG (reference uses
/// `rand.Rand.Float64()`; we derive from bytes deterministically).
fn rand_f64(rng: &mut impl Rng) -> Result<f64> {
    let mut bytes = [0u8; 8];
    rng.fill_bytes(&mut bytes)?;
    let value = u64::from_le_bytes(bytes);
    Ok(value as f64 / u64::MAX as f64)
}

/// `ChromeVersion()`: base 153, released 2026-09-08.
fn chrome_version(now_unix_secs: i64, rng: &mut impl Rng) -> Result<i64> {
    let released = days_from_civil(2026, 9, 8);
    let now_days = now_unix_secs.div_euclid(86_400);
    let late = rand_f64(rng)?;
    Ok(two_week_version(153, released, now_days, late))
}

/// `FirefoxVersion()`: base 155, released 2026-09-01.
fn firefox_version(now_unix_secs: i64, rng: &mut impl Rng) -> Result<i64> {
    let released = days_from_civil(2026, 9, 1);
    let now_days = now_unix_secs.div_euclid(86_400);
    let late = rand_f64(rng)?;
    Ok(two_week_version(155, released, now_days, late))
}

/// `SafariVersion()`: anchored to Sep 23 of the release year, delayed by
/// floor(rng^3*75) days; if now < split, the year rolls back; minor from the
/// reference map (15-day buckets). Reference uses local clock/year; we use
/// UTC (documented divergence, at most one day at year boundaries).
fn safari_version(now_unix_secs: i64, rng: &mut impl Rng) -> Result<String> {
    const MINOR_MAP: [u32; 25] = [
        0, 0, 0, 1, 1, 1, 2, 2, 2, 2, 3, 3, 3, 4, 4, 4, 5, 5, 5, 5, 5, 6, 6, 6, 6,
    ];
    let now_days = now_unix_secs.div_euclid(86_400);
    let now_year = civil_year(now_unix_secs);
    let delayed_days = (rand_f64(rng)?.powi(3) * 75.0).floor() as i64;
    let mut year = now_year;
    let mut split = days_from_civil(year, 9, 23) + delayed_days;
    if now_days < split {
        year -= 1;
        split = days_from_civil(year, 9, 23) + delayed_days;
    }
    // Go integer division truncates toward zero; the index is non-negative by
    // construction above, clamp only guards pathological clocks.
    let index = ((now_days - split) / 15).max(0);
    let minor = MINOR_MAP[index.min(24) as usize];
    Ok(format!("{}.{minor}", year - 1999))
}

/// Civil year containing the given Unix seconds (UTC).
fn civil_year(unix_secs: i64) -> i64 {
    // Anchor: days_from_civil(year, 3, 1) <= today < days_from_civil(year+1, 3, 1)
    // via binary search over a narrow window around the estimate.
    let approx = 1970 + unix_secs / 31_556_952;
    let mut year = approx;
    while days_from_civil(year + 1, 3, 1) <= unix_secs.div_euclid(86_400) {
        year += 1;
    }
    while days_from_civil(year, 3, 1) > unix_secs.div_euclid(86_400) {
        year -= 1;
    }
    year
}

/// `CurlVersion()`: 8.(x/57).0 anchored to 2023-03-20 minus 60 days minus
/// rng^2*165 days of late-update skew.
fn curl_version(now_unix_secs: i64, rng: &mut impl Rng) -> Result<String> {
    let start = days_from_civil(2023, 3, 20);
    let now_days = now_unix_secs.div_euclid(86_400);
    let skew = (rand_f64(rng)?.powi(2) * 165.0) as i64;
    let diff = now_days - start - 60 - skew;
    let minor = (diff / 57).max(0);
    Ok(format!("8.{minor}.0"))
}

// ---------------------------------------------------------------------------
// GREASE Sec-CH-UA (`browser.go` clientHint* tables).
// ---------------------------------------------------------------------------

const GREASE_NA: [&str; 11] = [" ", "(", ":", "-", ".", "/", ")", ";", "=", "?", "_"];
const GREASE_VERSION_NA: [&str; 3] = ["8", "99", "24"];
// The reference keeps a 24-entry shuffle table for 4 brands, but the current
// brand builder never emits more than 3 (greased-invalid + Chromium + fork),
// so only SHUFFLE3 is reachable; SHUFFLE4 omitted as dead code (documented).
const SHUFFLE3: [[usize; 3]; 6] = [
    [0, 1, 2],
    [0, 2, 1],
    [1, 0, 2],
    [1, 2, 0],
    [2, 0, 1],
    [2, 1, 0],
];

/// `getGreasedChInvalidBrand(seed)` — reference indexes by `seed % len(table)`;
/// lengths are taken from the tables (11 and 3) to avoid drift.
fn greased_invalid_brand(seed: i64) -> String {
    let n = GREASE_NA.len() as i64;
    let a = GREASE_NA[seed.rem_euclid(n) as usize];
    let b = GREASE_NA[(seed + 1).rem_euclid(n) as usize];
    let v = GREASE_VERSION_NA[seed.rem_euclid(GREASE_VERSION_NA.len() as i64) as usize];
    format!("\"Not{a}A{b}Brand\";v=\"{v}\"")
}

/// `getGreasedChUa(majorVersion, forkName)`: ungreased brands placed through
/// the shuffle table, joined with ", ".
pub fn greased_ch_ua(major_version: i64, fork: BrowserProfile) -> String {
    let mut brands = vec![
        greased_invalid_brand(major_version),
        format!("\"Chromium\";v=\"{major_version}\""),
    ];
    match fork {
        BrowserProfile::Chrome => brands.push(format!("\"Google Chrome\";v=\"{major_version}\"")),
        BrowserProfile::Edge => brands.push(format!("\"Microsoft Edge\";v=\"{major_version}\"")),
        _ => {}
    }
    let order = &SHUFFLE3[major_version.rem_euclid(6) as usize];
    // Reference: `shuffledCh[shuffleMap[i]] = ungreasedCh[i]` (3 brands always).
    let mut shuffled: [String; 3] = std::array::from_fn(|_| String::new());
    for (i, brand) in brands.iter().enumerate() {
        shuffled[order[i]] = brand.clone();
    }
    shuffled.join(", ")
}

// ---------------------------------------------------------------------------
// Header application (`applyMasqueradedHeaders` semantics).
// ---------------------------------------------------------------------------

/// Case-insensitive presence check over the prepared header list.
fn has_header(headers: &[(String, String)], name: &str) -> bool {
    headers.iter().any(|(k, _)| k.eq_ignore_ascii_case(name))
}

/// Go `http.Header.Set` equivalent (exact-name replacement, as in
/// `request::set_header`).
fn set_header(headers: &mut Vec<(String, String)>, name: &str, value: &str) {
    headers.retain(|(k, _)| !k.eq_ignore_ascii_case(name));
    headers.push((name.to_owned(), value.to_owned()));
}

/// Sets the header only when absent (Go `if header.Get(X) == ""`).
fn set_header_if_absent(headers: &mut Vec<(String, String)>, name: &str, value: &str) {
    if !has_header(headers, name) {
        headers.push((name.to_owned(), value.to_owned()));
    }
}

/// Applies the per-profile browser headers (reference `applyMasqueradedHeaders`
/// browser-specific block) with the `fetch` context variant (the XHTTP
/// reference path, `splithttp/config.go:74`).
///
/// `now_unix_secs` is injected for deterministic tests; production passes the
/// system clock.
pub fn apply_fetch_masquerade(
    headers: &mut Vec<(String, String)>,
    profile: BrowserProfile,
    now_unix_secs: i64,
    rng: &mut impl Rng,
) -> Result<()> {
    match profile {
        BrowserProfile::Chrome | BrowserProfile::Edge => {
            let major = chrome_version(now_unix_secs, rng)?;
            let ua = format!(
                "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/{major}.0.0.0 Safari/537.36"
            );
            let ua = match profile {
                BrowserProfile::Edge => format!("{ua} Edg/{major}.0.0.0"),
                _ => ua,
            };
            set_header(headers, "Sec-CH-UA", &greased_ch_ua(major, profile));
            set_header(headers, "Sec-CH-UA-Mobile", "?0");
            set_header(headers, "Sec-CH-UA-Platform", "\"Windows\"");
            set_header(headers, "DNT", "1");
            set_header(headers, "User-Agent", &ua);
            set_header(headers, "Accept-Language", "en-US,en;q=0.9");
        }
        BrowserProfile::Firefox => {
            let major = firefox_version(now_unix_secs, rng)?;
            let ua = format!(
                "Mozilla/5.0 (Windows NT 10.0; Win64; x64; rv:{major}.0) Gecko/20100101 Firefox/{major}.0"
            );
            set_header(headers, "User-Agent", &ua);
            set_header(headers, "DNT", "1");
            set_header(headers, "Accept-Language", "en-US,en;q=0.5");
        }
        BrowserProfile::Safari => {
            let version = safari_version(now_unix_secs, rng)?;
            let ua = format!(
                "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/{version} Safari/605.1.15"
            );
            set_header(headers, "User-Agent", &ua);
            set_header(headers, "Accept-Language", "en-US,en;q=0.9");
        }
        BrowserProfile::Curl => {
            let version = curl_version(now_unix_secs, rng)?;
            set_header(headers, "User-Agent", &format!("curl/{version}"));
            // Reference returns immediately after UA for curl/golang.
            return Ok(());
        }
        BrowserProfile::Golang => {
            // Reference deletes the default UA and returns.
            headers.retain(|(k, _)| !k.eq_ignore_ascii_case("user-agent"));
            return Ok(());
        }
    }

    // `fetch` context variant (reference: unconditional Sec-Fetch-* block,
    // conditional Priority/Cache-Control/Pragma/Accept).
    set_header(headers, "Sec-Fetch-Mode", "cors");
    set_header(headers, "Sec-Fetch-Dest", "empty");
    set_header(headers, "Sec-Fetch-Site", "same-origin");
    if !has_header(headers, "Priority") {
        let priority = match profile {
            BrowserProfile::Chrome | BrowserProfile::Edge => Some("u=1, i"),
            BrowserProfile::Firefox => Some("u=4"),
            BrowserProfile::Safari => Some("u=3, i"),
            BrowserProfile::Curl | BrowserProfile::Golang => None,
        };
        if let Some(p) = priority {
            headers.push(("Priority".to_owned(), p.to_owned()));
        }
    }
    set_header_if_absent(headers, "Cache-Control", "no-cache");
    set_header_if_absent(headers, "Pragma", "no-cache");
    set_header_if_absent(headers, "Accept", "*/*");
    Ok(())
}

/// `TryDefaultHeadersWith(header, "fetch")` dispatch: absent UA → chrome;
/// special UA value → that profile; custom UA → unchanged.
pub fn apply_default_masquerade(
    headers: &mut Vec<(String, String)>,
    now_unix_secs: i64,
    rng: &mut impl Rng,
) -> Result<()> {
    let ua = headers
        .iter()
        .find(|(k, _)| k.eq_ignore_ascii_case("user-agent"))
        .map(|(_, v)| v.as_str());
    let profile = match ua {
        None => BrowserProfile::Chrome,
        // Reference switches on the exact header value (no case folding).
        Some(value) => match value {
            "chrome" => BrowserProfile::Chrome,
            "edge" => BrowserProfile::Edge,
            "firefox" => BrowserProfile::Firefox,
            "safari" => BrowserProfile::Safari,
            "curl" => BrowserProfile::Curl,
            "golang" => BrowserProfile::Golang,
            _ => return Ok(()), // custom UA: reference applies no masquerade
        },
    };
    apply_fetch_masquerade(headers, profile, now_unix_secs, rng)
}

/// Current system time in Unix seconds (fail-open to 0 is impossible; the
/// clock is always available on Windows 10/11).
fn now_unix_secs() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0)
}

/// Production entry point: applies the default masquerade for the current
/// time using the injected RNG.
pub fn apply_default_masquerade_now(
    headers: &mut Vec<(String, String)>,
    rng: &mut impl Rng,
) -> Result<()> {
    apply_default_masquerade(headers, now_unix_secs(), rng)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::test_rng::TestRng;

    #[test]
    fn days_from_civil_known_vectors() {
        assert_eq!(days_from_civil(1970, 1, 1), 0);
        assert_eq!(days_from_civil(2026, 9, 8), 20704); // verified against epoch arithmetic
        assert_eq!(days_from_civil(2023, 3, 20), 19436);
    }

    #[test]
    fn two_week_version_before_anchor_is_base() {
        let released = days_from_civil(2026, 9, 8);
        // now = anchor + 0 days: days = -7 - late <= 0 → base
        assert_eq!(two_week_version(153, released, released, 0.0), 153);
        // now = anchor + 100 days, late = 0: days = 93 → +5
        assert_eq!(two_week_version(153, released, released + 100, 0.0), 158);
        // late = 1 (upper bound): late_days = 42 → days = 58 → +3
        assert_eq!(two_week_version(153, released, released + 100, 1.0), 156);
    }

    #[test]
    fn greased_ch_ua_structure_and_shuffle() {
        let chrome = greased_ch_ua(158, BrowserProfile::Chrome);
        let brands: Vec<&str> = chrome.split(", ").collect();
        assert_eq!(brands.len(), 3);
        assert!(chrome.contains("\"Chromium\";v=\"158\""));
        assert!(chrome.contains("\"Google Chrome\";v=\"158\""));
        assert!(
            brands
                .iter()
                .any(|b| b.starts_with("\"Not") && b.ends_with("Brand\";v=\"8\"")
                    || b.ends_with("Brand\";v=\"99\"")
                    || b.ends_with("Brand\";v=\"24\""))
        );
        // Different seeds produce different orders (all 6 permutations used).
        let mut orders: Vec<String> = (0..6)
            .map(|seed| greased_ch_ua(seed, BrowserProfile::Chrome))
            .collect();
        let unique: std::collections::HashSet<String> = orders.drain(..).collect();
        assert_eq!(unique.len(), 6);
        let edge = greased_ch_ua(158, BrowserProfile::Edge);
        assert!(edge.contains("\"Microsoft Edge\";v=\"158\""));
    }

    fn find<'a>(headers: &'a [(String, String)], name: &str) -> Option<&'a str> {
        headers
            .iter()
            .find(|(k, _)| k.eq_ignore_ascii_case(name))
            .map(|(_, v)| v.as_str())
    }

    #[test]
    fn chrome_profile_fetch_headers() {
        let now = days_from_civil(2026, 12, 22) * 86_400;
        let mut headers = Vec::new();
        let mut rng = TestRng::new(42);
        apply_fetch_masquerade(&mut headers, BrowserProfile::Chrome, now, &mut rng).unwrap();
        assert!(find(&headers, "User-Agent").unwrap().contains("Chrome/"));
        assert!(find(&headers, "Sec-CH-UA").is_some());
        assert_eq!(find(&headers, "Sec-CH-UA-Mobile"), Some("?0"));
        assert_eq!(find(&headers, "Sec-CH-UA-Platform"), Some("\"Windows\""));
        assert_eq!(find(&headers, "DNT"), Some("1"));
        assert_eq!(find(&headers, "Accept-Language"), Some("en-US,en;q=0.9"));
        assert_eq!(find(&headers, "Sec-Fetch-Mode"), Some("cors"));
        assert_eq!(find(&headers, "Sec-Fetch-Dest"), Some("empty"));
        assert_eq!(find(&headers, "Sec-Fetch-Site"), Some("same-origin"));
        assert_eq!(find(&headers, "Priority"), Some("u=1, i"));
        assert_eq!(find(&headers, "Cache-Control"), Some("no-cache"));
        assert_eq!(find(&headers, "Pragma"), Some("no-cache"));
        assert_eq!(find(&headers, "Accept"), Some("*/*"));
    }

    #[test]
    fn firefox_and_safari_profiles() {
        let now = days_from_civil(2026, 12, 22) * 86_400;
        let mut headers = Vec::new();
        let mut rng = TestRng::new(7);
        apply_fetch_masquerade(&mut headers, BrowserProfile::Firefox, now, &mut rng).unwrap();
        assert!(find(&headers, "User-Agent").unwrap().contains("Firefox/"));
        assert_eq!(find(&headers, "Priority"), Some("u=4"));

        let mut safari = Vec::new();
        let mut rng2 = TestRng::new(9);
        apply_fetch_masquerade(&mut safari, BrowserProfile::Safari, now, &mut rng2).unwrap();
        assert!(find(&safari, "User-Agent").unwrap().contains("Safari/"));
        assert_eq!(find(&safari, "Priority"), Some("u=3, i"));
        assert!(find(&safari, "Sec-CH-UA").is_none());
    }

    #[test]
    fn existing_headers_take_precedence_when_reference_says_if_absent() {
        let now = days_from_civil(2026, 12, 22) * 86_400;
        let mut headers = vec![("Priority".to_owned(), "u=0, i".to_owned())];
        let mut rng = TestRng::new(11);
        apply_fetch_masquerade(&mut headers, BrowserProfile::Chrome, now, &mut rng).unwrap();
        assert_eq!(find(&headers, "Priority"), Some("u=0, i"));
    }

    #[test]
    fn default_dispatch_by_ua_special_value() {
        let now = days_from_civil(2026, 12, 22) * 86_400;
        // No UA → chrome masquerade.
        let mut headers = Vec::new();
        let mut rng = TestRng::new(3);
        apply_default_masquerade(&mut headers, now, &mut rng).unwrap();
        assert!(find(&headers, "User-Agent").unwrap().contains("Chrome/"));

        // Special value "firefox" → firefox profile.
        let mut headers = vec![("User-Agent".to_owned(), "firefox".to_owned())];
        let mut rng = TestRng::new(5);
        apply_default_masquerade(&mut headers, now, &mut rng).unwrap();
        assert!(find(&headers, "User-Agent").unwrap().contains("Firefox/"));

        // Custom UA → untouched.
        let mut headers = vec![("User-Agent".to_owned(), "MyCorp/1.0".to_owned())];
        let mut rng = TestRng::new(13);
        apply_default_masquerade(&mut headers, now, &mut rng).unwrap();
        assert_eq!(find(&headers, "User-Agent"), Some("MyCorp/1.0"));
        assert!(find(&headers, "Sec-Fetch-Mode").is_none());
    }

    #[test]
    fn version_generators_stay_in_sane_range() {
        let now = days_from_civil(2026, 12, 22) * 86_400;
        let mut rng = TestRng::new(101);
        let chrome = chrome_version(now, &mut rng).unwrap();
        assert!((153..=170).contains(&chrome), "chrome version {chrome}");
        let firefox = firefox_version(now, &mut rng).unwrap();
        assert!((155..=172).contains(&firefox), "firefox version {firefox}");
        let safari = safari_version(now, &mut rng).unwrap();
        // Reference formula: releaseYear - 1999 → 2026 yields "27.x".
        assert!(safari.starts_with("27."), "safari version {safari}");
        let curl = curl_version(now, &mut rng).unwrap();
        assert!(curl.starts_with("8."), "curl version {curl}");
    }
}
