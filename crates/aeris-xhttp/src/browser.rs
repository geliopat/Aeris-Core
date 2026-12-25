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
    // J (D-54 б3): the clamp never fires — after the rollback above, now_days
    // is always >= split (now lies inside `year`, so it is after Sep 23 of
    // `year - 1` plus at most 74 delayed days).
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
    // D (D-54 б3): the increment loop body is unreachable — for any date the
    // estimate `approx` is >= the March-anchored true year (days(Mar 1, Y) is
    // always >= (Y - 1970) * 365.2425), so `year` never starts below the true
    // year. Kept as defensive code (report-only, not removed per D-54 б3).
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
            // J (D-54 б3): unreachable — Curl and Golang return above before
            // the fetch-context block, so this arm never runs here.
            BrowserProfile::Curl | BrowserProfile::Golang => None,
        };
        if let Some(p) = priority {
            headers.push(("Priority".to_owned(), p.to_owned()));
        }
        // J (D-54 б3): the else edge is unreachable — only Chrome/Edge/
        // Firefox/Safari reach the fetch block (Curl/Golang returned
        // above), and each of those maps to Some(priority).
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
    // J (D-54 б3): the `unwrap_or(0)` fallback is unreachable — the system
    // clock is never before the Unix epoch on supported Windows targets.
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

    #[test]
    fn edge_profile_appends_edg_token() {
        let now = days_from_civil(2026, 12, 22) * 86_400;
        let mut headers = Vec::new();
        let mut rng = TestRng::new(51);
        apply_fetch_masquerade(&mut headers, BrowserProfile::Edge, now, &mut rng).unwrap();
        let ua = find(&headers, "User-Agent").expect("UA").to_string();
        assert!(ua.contains("Chrome/"), "ua: {ua}");
        // Edge carries the Edg/ token after the Chrome base UA.
        let edg_pos = ua.find("Edg/").expect("Edg token");
        let chrome_pos = ua.find("Chrome/").expect("Chrome token");
        assert!(edg_pos > chrome_pos, "ua: {ua}");
        assert!(
            find(&headers, "Sec-CH-UA")
                .expect("Sec-CH-UA")
                .contains("Microsoft Edge")
        );
        assert_eq!(find(&headers, "Priority"), Some("u=1, i"));
    }

    #[test]
    fn curl_and_golang_profiles_stop_after_ua() {
        let now = days_from_civil(2026, 12, 22) * 86_400;

        // Curl: UA only, no fetch-context headers.
        let mut headers = Vec::new();
        let mut rng = TestRng::new(61);
        apply_fetch_masquerade(&mut headers, BrowserProfile::Curl, now, &mut rng).unwrap();
        let ua = find(&headers, "User-Agent").expect("UA").to_string();
        assert!(ua.starts_with("curl/8."), "ua: {ua}");
        assert_eq!(
            headers.len(),
            1,
            "curl must not add more headers: {headers:?}"
        );

        // Golang: the default UA is removed and nothing else is added.
        let mut headers = vec![("User-Agent".to_string(), "Go/1.0".to_string())];
        let mut rng = TestRng::new(62);
        apply_fetch_masquerade(&mut headers, BrowserProfile::Golang, now, &mut rng).unwrap();
        assert!(headers.is_empty(), "golang must delete the UA: {headers:?}");
    }

    #[test]
    fn safari_year_rollback_before_release() {
        // civil_year is March-anchored: May 2027 belongs to era 2027, and
        // May is before Sep 23 — the reference rolls the anchor year back to
        // 2026, which formats as "27.x" (releaseYear - 1999). Without the
        // rollback the same date would report "28.x", so the prefix proves
        // the rollback ran. The minor varies with the delayed-days draw.
        let now = days_from_civil(2027, 5, 1) * 86_400;
        let mut rng = TestRng::new(71);
        let version = safari_version(now, &mut rng).unwrap();
        assert!(version.starts_with("27."), "safari version {version}");

        // The day before Sep 23 also rolls back (split includes the delay):
        // era 2027 → anchor 2026 → "27.x".
        let now = days_from_civil(2027, 9, 22) * 86_400;
        let mut rng = TestRng::new(72);
        let version = safari_version(now, &mut rng).unwrap();
        let year: u32 = version
            .split('.')
            .next()
            .expect("major")
            .parse()
            .expect("numeric major");
        assert_eq!(year, 27, "safari version {version}");
    }

    #[test]
    fn curl_version_clamps_at_zero_before_anchor() {
        // Far before the 2023-03-20 anchor the minor clamps to 0.
        let now = days_from_civil(2000, 1, 1) * 86_400;
        let mut rng = TestRng::new(81);
        assert_eq!(curl_version(now, &mut rng).unwrap(), "8.0.0");
        // Two weeks after the anchor minus the 60-day grace: still 0.
        let now = days_from_civil(2023, 4, 1) * 86_400;
        let mut rng = TestRng::new(82);
        assert_eq!(curl_version(now, &mut rng).unwrap(), "8.0.0");
    }

    #[test]
    fn civil_year_sweep_covers_both_search_directions() {
        // Sweep July 1 of every year from 1971 through 2035: the search
        // conditions must land on the exact year everywhere.
        for year in 1971..=2035 {
            let secs = days_from_civil(year, 7, 1) * 86_400;
            assert_eq!(civil_year(secs), year, "year {year}");
        }
        // Jan 1 of a year belongs to the previous March-anchored era, and
        // the 31_556_952s estimate has already drifted past the anchor:
        // the decrement loop runs (approx year is one too high).
        let secs = days_from_civil(2025, 1, 1) * 86_400;
        assert_eq!(civil_year(secs), 2024);
        // Pre-epoch clocks: the decrement loop runs as well.
        assert_eq!(civil_year(-86_400), 1969);
    }

    #[test]
    fn greased_ch_ua_non_chromium_forks_have_no_fork_brand() {
        // Firefox/Safari/etc. never add a third (fork) brand: the shuffle
        // still fills three slots, leaving the fork slot empty — the joined
        // value ends with ", " (reference strings.Join parity).
        let ua = greased_ch_ua(158, BrowserProfile::Firefox);
        let brands: Vec<&str> = ua.split(", ").collect();
        assert_eq!(brands.len(), 3, "ua: {ua}");
        assert_eq!(brands[2], "", "fork slot must stay empty: {ua}");
        assert!(ua.contains("\"Chromium\";v=\"158\""));
        assert!(!ua.contains("Firefox"));
        let safari = greased_ch_ua(158, BrowserProfile::Safari);
        assert!(safari.ends_with(", "), "ua: {safari}");
        assert!(!safari.contains("Safari"));
    }

    #[test]
    fn greased_invalid_brand_charset_is_bounded() {
        // All three NA versions and every charset pair position appear for
        // seeds spanning the tables.
        let mut versions = std::collections::HashSet::new();
        for seed in 0..33 {
            let ua = greased_ch_ua(seed, BrowserProfile::Chrome);
            for token in ["\"8\"", "\"99\"", "\"24\""] {
                if ua.contains(&format!("Brand\";v={token}")) {
                    versions.insert(token);
                }
            }
        }
        assert_eq!(versions.len(), 3, "seen: {versions:?}");
        // Negative seeds stay in range (rem_euclid).
        let ua = greased_ch_ua(-1, BrowserProfile::Chrome);
        assert!(ua.contains("Brand"), "ua: {ua}");
    }

    #[test]
    fn default_dispatch_matrix_every_special_value() {
        let now = days_from_civil(2026, 12, 22) * 86_400;
        // Each special UA value dispatches to its profile.
        for value in ["chrome", "edge", "firefox", "safari", "curl", "golang"] {
            let mut headers = vec![("User-Agent".to_string(), value.to_string())];
            let mut rng = TestRng::new(91);
            apply_default_masquerade(&mut headers, now, &mut rng).unwrap();
            let ua = find(&headers, "User-Agent");
            match value {
                "chrome" => assert!(ua.is_some_and(|v| v.contains("Chrome/")), "{headers:?}"),
                "edge" => assert!(ua.is_some_and(|v| v.contains("Edg/")), "{headers:?}"),
                "firefox" => assert!(ua.is_some_and(|v| v.contains("Firefox/")), "{headers:?}"),
                "safari" => assert!(ua.is_some_and(|v| v.contains("Safari/")), "{headers:?}"),
                "curl" => assert!(ua.is_some_and(|v| v.starts_with("curl/")), "{headers:?}"),
                // Golang deletes the UA entirely.
                "golang" => assert!(ua.is_none(), "{headers:?}"),
                _ => unreachable!(),
            }
        }
        // Case-sensitive matching: "Chrome" (capitalized) is a custom UA.
        let mut headers = vec![("User-Agent".to_string(), "Chrome".to_string())];
        let mut rng = TestRng::new(92);
        apply_default_masquerade(&mut headers, now, &mut rng).unwrap();
        assert_eq!(find(&headers, "User-Agent"), Some("Chrome"));
        assert!(find(&headers, "Sec-Fetch-Mode").is_none());
    }

    #[test]
    fn if_absent_headers_do_not_overwrite_configured_values() {
        let now = days_from_civil(2026, 12, 22) * 86_400;
        let mut headers = vec![
            ("Cache-Control".to_string(), "max-age=60".to_string()),
            ("Pragma".to_string(), "custom".to_string()),
            ("Accept".to_string(), "text/html".to_string()),
        ];
        let mut rng = TestRng::new(93);
        apply_fetch_masquerade(&mut headers, BrowserProfile::Firefox, now, &mut rng).unwrap();
        assert_eq!(find(&headers, "Cache-Control"), Some("max-age=60"));
        assert_eq!(find(&headers, "Pragma"), Some("custom"));
        assert_eq!(find(&headers, "Accept"), Some("text/html"));
        // No duplicates were appended: 3 initial + UA + DNT + Accept-Language
        // + 3 Sec-Fetch-* + Priority = 10.
        assert_eq!(headers.len(), 10, "headers: {headers:?}");
    }

    #[test]
    fn apply_default_masquerade_now_uses_system_clock() {
        // Production entry point: applies masquerade for the real clock.
        let mut headers = Vec::new();
        let mut rng = TestRng::new(94);
        apply_default_masquerade_now(&mut headers, &mut rng).unwrap();
        assert!(find(&headers, "User-Agent").is_some());
        assert!(find(&headers, "Sec-Fetch-Mode").is_some());
    }
}
