//! Browser fingerprint profile registry (D-35, PARITY.md §3).
//!
//! Design goal (owner directive 2026-12-23): fingerprints must be trivially
//! updatable. A profile is a pure data card — ClientHello extension order,
//! cipher order, ALPN list, provenance — looked up by the reference
//! `client-fingerprint` name. Updating the matrix is adding/editing a card
//! here (or loading an externalized resource card of the same shape in a
//! later stage); no consumer code changes.
//!
//! # Provenance discipline (D-26)
//!
//! Every card MUST carry provenance: a wire capture of the real browser
//! (`Provenance::Captured` with date + browser version) or a synthetic
//! derivation from the reference matrix (`Provenance::Synthetic` with the
//! source). Fabricated wire data without provenance is forbidden — the
//! Chromium card is capture-based (2026-12-22/23, see UPSTREAM.md journal).
//!
//! # Capture status (2026-12-29)
//!
//! Wire captures (ground truth per D-26) exist for three families:
//! Chromium/Edge (2026-12-22/23 desktop, confirmed 2026-12-29 by an
//! Android Chrome 159 mobile capture), Firefox (2026-12-23) and Safari
//! (2026-12-29, real Safari 27.x on iPhone — the `safari_26_3` registry
//! key kept for registry stability while the wire data is the Safari 27
//! capture). Remaining cards (safari16/ios/android) stay Synthetic
//! derivations from the uTLS matrix until their own captures land.
//! `none` and empty disable emulation (reference semantics).

use rustls::ExtensionType;

/// Where a profile's wire data came from. Required on every card (D-26).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Provenance {
    /// Byte capture of a real browser ClientHello on the wire.
    Captured {
        /// Capture date (ISO, day precision).
        date: &'static str,
        /// The browser that produced the capture.
        browser: &'static str,
    },
    /// Synthetic derivation from a reference matrix (uTLS/Xray/Mihomo).
    /// Not a wire capture — interop proof required before claiming support.
    Synthetic {
        /// Reference source (crate/file + baseline).
        source: &'static str,
    },
}

/// One browser fingerprint: the complete set of ClientHello parameters
/// applied to a connection. Pure data — see the module docs for the update
/// workflow.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct BrowserProfile {
    /// Canonical profile id (wire family, e.g. `chromium`).
    pub id: &'static str,
    /// ClientHello extension order (fork patch surface:
    /// `rustls::ClientConfig::browser_extension_order`). `None` keeps the
    /// upstream randomized order (not browser-like — only for tests).
    pub extension_order: Option<&'static [ExtensionType]>,
    /// Cipher suite order (u16 wire ids). `None` keeps the provider order.
    pub cipher_order: Option<&'static [u16]>,
    /// ALPN protocols offered in the ClientHello (browser order).
    pub alpn: &'static [&'static [u8]],
    /// Provenance of the wire data (mandatory).
    pub provenance: Provenance,
    /// Mihomo randomized-pool weight (phase C): relative selection frequency
    /// for `randomized*` fingerprint names. `0` = card excluded from the
    /// pool (no reference weight — e.g. synthetic-only shapes without a
    /// Mihomo distribution entry). Source: Mihomo client-fingerprint
    /// distribution chrome6/safari3/firefox1 (PARITY.md §3).
    pub pool_weight: u16,
    /// GREASE placeholders in the ClientHello extension list (phase C slice,
    /// capture 23.12 + Safari capture 29.12): Chromium and Safari carry
    /// leading empty + trailing 1-byte payload GREASE extensions (plus a
    /// GREASE cipher first and a GREASE group first); the Firefox capture
    /// shows none, synthetic uTLS shapes omit GREASE entries — true only
    /// for [`CHROMIUM`] and [`SAFARI_26_3`].
    pub grease: bool,
}

/// Browser ALPN pair observed in every 23.12 capture (Edge/Chrome/Firefox)
/// and in the uTLS browser presets: `h2` first, `http/1.1` second.
pub const ALPN_H2_HTTP11: &[&[u8]] = &[b"h2", b"http/1.1"];

/// The Chromium/Edge wire profile — byte-captured from a real Edge
/// ClientHello (2026-12-22, confirmed 2026-12-23 by the window-return
/// capture). GREASE and non-representable extensions are omitted (documented
/// gap until a raw-bytes fork lands — STATUS 2026-12-23).
///
/// Confirmed 2026-12-29 by a second-source mobile capture (Android Chrome
/// 159.0.8154.112, RedMagic 10 Pro Plus, LAN stand, consensus 20/20):
/// cipher order byte-identical to [`crate::CHROMIUM_CIPHER_ORDER`],
/// extension set identical modulo per-connection randomization (capture
/// fact 1) and the non-representable `fe0d`/`ca34`/`44cd` gap (D-33).
/// No separate `android_chrome` card exists on purpose — it would duplicate
/// this card; the reference name `android` maps to the OkHttp shape
/// ([`ANDROID`]), which is a different wire form.
pub const CHROMIUM: BrowserProfile = BrowserProfile {
    id: "chromium",
    extension_order: Some(crate::CHROMIUM_EXTENSION_ORDER),
    cipher_order: Some(crate::CHROMIUM_CIPHER_ORDER),
    alpn: ALPN_H2_HTTP11,
    provenance: Provenance::Captured {
        date: "2026-12-22",
        browser: "Edge (Chromium)",
    },
    pool_weight: 6,
    grease: true,
};

/// Firefox wire profile — byte-captured 2026-12-23 (headless Firefox 148 on
/// the owner machine, `chcapture` stand, consensus 9/12 after GREASE
/// normalization). Capture facts over uTLS preset `firefox_148`: the capture
/// adds `cca9/cca8/0023/0022/002d`, drops `001b`, and flips the `c013/c014`
/// pair — the wire capture is ground truth (D-26); the preset drift is
/// documented in PARITY.md §3. `fe0d` (ECH), `0022` and `001c` are not
/// representable in the rustls enum and are omitted (documented gap).
/// Firefox does NOT randomize extension order per connection (unlike
/// Chromium), so a fixed order is wire-faithful here.
pub const FIREFOX: BrowserProfile = BrowserProfile {
    id: "firefox",
    extension_order: Some(FIREFOX_EXTENSION_ORDER),
    cipher_order: Some(FIREFOX_CIPHER_ORDER),
    alpn: ALPN_H2_HTTP11,
    provenance: Provenance::Captured {
        date: "2026-12-23",
        browser: "Firefox 148",
    },
    pool_weight: 1,
    grease: false, // capture 23.12: Firefox carries no GREASE placeholders
};

/// Firefox ClientHello extension order, 23.12 wire capture (GREASE and
/// non-representable types omitted).
pub const FIREFOX_EXTENSION_ORDER: &[ExtensionType] = &[
    ExtensionType::ExtendedMasterSecret,  // 0x0017
    ExtensionType::RenegotiationInfo,     // 0xff01
    ExtensionType::EllipticCurves,        // 0x000a
    ExtensionType::ECPointFormats,        // 0x000b
    ExtensionType::SessionTicket,         // 0x0023
    ExtensionType::ALProtocolNegotiation, // 0x0010
    ExtensionType::StatusRequest,         // 0x0005
    ExtensionType::SCT,                   // 0x0012
    ExtensionType::KeyShare,              // 0x0033
    ExtensionType::SupportedVersions,     // 0x002b
    ExtensionType::SignatureAlgorithms,   // 0x000d
    ExtensionType::PSKKeyExchangeModes,   // 0x002d
];

/// Firefox cipher suite order, 23.12 wire capture (TLS 1.3 order differs
/// from Chromium: 1301, 1303, 1302).
pub const FIREFOX_CIPHER_ORDER: &[u16] = &[
    0x1301, 0x1303, 0x1302, // TLS 1.3 (Firefox order)
    0xc02b, 0xc02f, 0xcca9, 0xcca8, // ECDHE GCM/CHACHA20
    0xc02c, 0xc030, // ECDHE CHACHA20 (capture position)
    0xc013, 0xc014, // ECDHE CBC
    0x009c, 0x009d, // RSA GCM
    0x002f, 0x0035, // RSA CBC
];

/// Safari wire profile — Captured 2026-12-29: real Safari 27.x on iPhone
/// 14 Pro Max (iOS 27.2.1), `chcapture` LAN stand, consensus 40/40
/// byte-identical ClientHellos after GREASE normalization. The registry key
/// `safari_26_3` is kept for registry/pool stability (documented decision);
/// the wire data below is the Safari 27 capture, which supersedes the uTLS
/// `HelloSafari_26_3` transcription (D-26: capture is ground truth). Capture
/// facts over the synthetic preset: GREASE present (leading empty + trailing
/// 1-byte extension, GREASE cipher first, GREASE group first — Chromium
/// shape), `c02c/c030` instead of `c02d/c02e`, `c00a` before `c009`, and the
/// tail `c008/c012/000a` added; key share carries MLKEM768 + x25519.
/// Extension order and ALPN from the capture match the preset exactly.
pub const SAFARI_26_3: BrowserProfile = BrowserProfile {
    id: "safari_26_3",
    extension_order: Some(SAFARI_EXTENSION_ORDER),
    cipher_order: Some(SAFARI_26_3_CIPHER_ORDER),
    alpn: ALPN_H2_HTTP11,
    provenance: Provenance::Captured {
        date: "2026-12-29",
        browser: "Safari 27 (iPhone 14 Pro Max, iOS 27.2.1)",
    },
    pool_weight: 3,
    grease: true, // capture 29.12: Safari carries GREASE (Chromium shape)
};

/// Safari 16.0 wire profile — Synthetic, uTLS `HelloSafari_16_0` @ 360383f
/// (legacy-version card; the 29.12 capture covers current Safari only).
/// Differs from [`SAFARI_26_3`] in the TLS 1.3 cipher order and in carrying
/// none of the 29.12 capture facts (GREASE, cipher drift) — it stays a
/// synthetic derivation until its own capture lands.
pub const SAFARI_16_0: BrowserProfile = BrowserProfile {
    id: "safari_16_0",
    extension_order: Some(SAFARI_EXTENSION_ORDER),
    cipher_order: Some(SAFARI_16_0_CIPHER_ORDER),
    alpn: ALPN_H2_HTTP11,
    provenance: Provenance::Synthetic {
        source: "uTLS@360383f u_parrots.go HelloSafari_16_0",
    },
    pool_weight: 0,
    grease: false,
};

/// Safari ClientHello extension order — confirmed byte-stable by the
/// 29.12 capture (consensus 40/40, order identical across all connections);
/// shared shape with the 16_0 preset. GREASE and non-representable types
/// omitted (GREASE is injected at runtime from the `grease` flag).
pub const SAFARI_EXTENSION_ORDER: &[ExtensionType] = &[
    ExtensionType::ExtendedMasterSecret,  // 0x0017
    ExtensionType::RenegotiationInfo,     // 0xff01
    ExtensionType::EllipticCurves,        // 0x000a
    ExtensionType::ECPointFormats,        // 0x000b
    ExtensionType::ALProtocolNegotiation, // 0x0010
    ExtensionType::StatusRequest,         // 0x0005
    ExtensionType::SignatureAlgorithms,   // 0x000d
    ExtensionType::SCT,                   // 0x0012
    ExtensionType::KeyShare,              // 0x0033
    ExtensionType::PSKKeyExchangeModes,   // 0x002d
    ExtensionType::SupportedVersions,     // 0x002b
    ExtensionType::CompressCertificate,   // 0x001b
];

/// Safari cipher order — 29.12 wire capture consensus (GREASE omitted;
/// 20 suites). Drift over the uTLS `HelloSafari_26_3` transcription:
/// `c02c/c030` replace `c02d/c02e`, `c00a` precedes `c009`, tail
/// `c008/c012/000a` added by the capture. Capture is ground truth (D-26).
pub const SAFARI_26_3_CIPHER_ORDER: &[u16] = &[
    0x1302, 0x1303, 0x1301, // TLS 1.3 (Safari order)
    0xc02c, 0xc02b, 0xcca9, // ECDHE ECDSA
    0xc030, 0xc02f, 0xcca8, // ECDHE RSA
    0xc00a, 0xc009, 0xc014, 0xc013, // ECDHE CBC
    0x009d, 0x009c, // RSA GCM
    0x0035, 0x002f, // RSA CBC
    0xc008, 0xc012, 0x000a, // capture tail (ECDHE-RSA AES_128/256_CBC + renego SCSV)
];

/// Safari 16.0 cipher order (Synthetic; TLS 1.3 order 1301, 1302, 1303).
pub const SAFARI_16_0_CIPHER_ORDER: &[u16] = &[
    0x1301, 0x1302, 0x1303, 0xc02d, 0xc02b, 0xcca9, 0xc02e, 0xc02f, 0xcca8, 0xc009, 0xc00a, 0xc014,
    0xc013, 0x009d, 0x009c, 0x0035, 0x002f,
];

/// iOS 13+ wire profile — Synthetic, uTLS `HelloIOS_13` @ 360383f
/// (legacy iOS-shape card). NOTE: the earlier claim that iOS Safari lags
/// Chromium on X25519MLKEM768 is DISPROVED by the 29.12 capture — real
/// Safari 27 carries an MLKEM768 + x25519 key share. This card keeps the
/// synthetic uTLS shape (no iOS-version-specific capture exists yet).
pub const IOS_13: BrowserProfile = BrowserProfile {
    id: "ios_13",
    extension_order: Some(IOS_EXTENSION_ORDER),
    cipher_order: Some(IOS_CIPHER_ORDER),
    alpn: ALPN_H2_HTTP11,
    provenance: Provenance::Synthetic {
        source: "uTLS@360383f u_parrots.go HelloIOS_13",
    },
    pool_weight: 0,
    grease: false,
};

/// iOS 11.1 wire profile — Synthetic, uTLS `HelloIOS_11_1` @ 360383f
/// (legacy iOS: TLS 1.2 max, no TLS 1.3 suites).
pub const IOS_11_1: BrowserProfile = BrowserProfile {
    id: "ios_11_1",
    extension_order: Some(IOS_LEGACY_EXTENSION_ORDER),
    cipher_order: Some(IOS_LEGACY_CIPHER_ORDER),
    alpn: &[
        b"h2",
        b"h2-16",
        b"h2-15",
        b"h2-14",
        b"spdy/3.1",
        b"spdy/3",
        b"http/1.1",
    ],
    provenance: Provenance::Synthetic {
        source: "uTLS@360383f u_parrots.go HelloIOS_11_1",
    },
    pool_weight: 0,
    grease: false,
};

/// iOS 13+ extension order (Synthetic; GREASE/padding omitted).
pub const IOS_EXTENSION_ORDER: &[ExtensionType] = &[
    ExtensionType::RenegotiationInfo,     // 0xff01
    ExtensionType::SignatureAlgorithms,   // 0x000d
    ExtensionType::StatusRequest,         // 0x0005
    ExtensionType::SCT,                   // 0x0012
    ExtensionType::ALProtocolNegotiation, // 0x0010
    ExtensionType::ECPointFormats,        // 0x000b
    ExtensionType::KeyShare,              // 0x0033
    ExtensionType::PSKKeyExchangeModes,   // 0x002d
    ExtensionType::SupportedVersions,     // 0x002b
    ExtensionType::EllipticCurves,        // 0x000a
];

/// iOS 11.1 extension order (Synthetic; TLS 1.2-era shape).
pub const IOS_LEGACY_EXTENSION_ORDER: &[ExtensionType] = &[
    ExtensionType::RenegotiationInfo,     // 0xff01
    ExtensionType::ExtendedMasterSecret,  // 0x0017
    ExtensionType::SignatureAlgorithms,   // 0x000d
    ExtensionType::StatusRequest,         // 0x0005
    ExtensionType::SCT,                   // 0x0012
    ExtensionType::ALProtocolNegotiation, // 0x0010
    ExtensionType::ECPointFormats,        // 0x000b
    ExtensionType::EllipticCurves,        // 0x000a
];

/// iOS cipher order (Synthetic, uTLS HelloIOS_13; GREASE/disabled/3DES
/// omitted — CBC-SHA256 entries skipped pending hex verification).
pub const IOS_CIPHER_ORDER: &[u16] = &[
    0x1301, 0x1302, 0x1303, 0xc02d, 0xc02b, 0xcca9, 0xc02e, 0xc02f, 0xcca8, 0xc009, 0xc00a, 0xc014,
    0xc013, 0x009d, 0x009c, 0x0035, 0x002f,
];

/// iOS 11.1 cipher order (Synthetic; TLS 1.2 only).
pub const IOS_LEGACY_CIPHER_ORDER: &[u16] = &[
    0xc02d, 0xc02b, 0xcca9, 0xc02e, 0xc02f, 0xcca8, 0xc009, 0xc00a, 0x009d, 0x009c, 0x0035, 0x002f,
];

/// Android 11 wire profile — Synthetic, uTLS `HelloAndroid_11_OkHttp` @
/// 360383f (no ALPN extension in the reference spec — kept empty on purpose:
/// fabricating one would deviate from the reference shape).
///
/// The 29.12 Android capture (Chrome 159.0.8154.112, RedMagic 10 Pro Plus,
/// consensus 20/20) confirms the CHROMIUM wire shape on mobile — it does NOT
/// replace this card: the reference name `android` maps to the OkHttp wire
/// form, which is a different shape (TLS 1.2-era ciphers, no TLS 1.3, no
/// GREASE, empty ALPN). Chrome-on-Android resolves through the `chrome`
/// family name to [`CHROMIUM`]; a separate `android_chrome` card would
/// duplicate it.
pub const ANDROID: BrowserProfile = BrowserProfile {
    id: "android",
    extension_order: Some(ANDROID_EXTENSION_ORDER),
    cipher_order: Some(ANDROID_CIPHER_ORDER),
    alpn: &[] as &[&[u8]],
    provenance: Provenance::Synthetic {
        source: "uTLS@360383f u_parrots.go HelloAndroid_11_OkHttp",
    },
    pool_weight: 0,
    grease: false,
};

/// Android 11 extension order (Synthetic; reference spec has no ALPN).
pub const ANDROID_EXTENSION_ORDER: &[ExtensionType] = &[
    ExtensionType::ExtendedMasterSecret, // 0x0017
    ExtensionType::RenegotiationInfo,    // 0xff01
    ExtensionType::EllipticCurves,       // 0x000a
    ExtensionType::ECPointFormats,       // 0x000b
    ExtensionType::StatusRequest,        // 0x0005
    ExtensionType::SignatureAlgorithms,  // 0x000d
];

/// Android 11 cipher order (Synthetic, uTLS source order).
pub const ANDROID_CIPHER_ORDER: &[u16] = &[
    0xc02b, 0xc02d, 0xcca9, 0xc02f, 0xc02e, 0xcca8, 0xc013, 0xc014, 0x009c, 0x009d, 0x002f, 0x0035,
];

/// Resolve a reference `client-fingerprint` name (case-sensitive, as in
/// Xray `GetFingerprint`) to a profile.
///
/// Interim mapping (documented gap): every browser-family name resolves to
/// [`CHROMIUM`] until its own capture lands; `none`/empty/unknown resolve to
/// `None` (no emulation — the caller applies its own D-35 policy; the connect
/// layer fails closed on unknown names at config-validation time).
#[must_use]
pub fn profile_for_fingerprint(name: &str) -> Option<&'static BrowserProfile> {
    match name {
        "" | "none" => None,
        // Deprecated psk/pq family (owner directive 2026-12-23): excluded
        // from resolution — they must NOT resolve (test-pinned).
        | "chrome_psk" | "chrome_psk_shuffle" | "chrome_padding_psk_shuffle"
        | "chrome_pq" | "chrome_pq_psk"
        | "hellochrome_100_psk" | "hellochrome_112_psk_shuf"
        | "hellochrome_114_padding_psk_shuf" | "hellochrome_115_pq"
        | "hellochrome_115_pq_psk" | "hellochrome_120_pq" => None,
        // Firefox family — 23.12 wire capture (ground truth over the uTLS
        // preset, whose order diverges; PARITY.md §3).
        "firefox" | "firefox120" | "hellofirefox_auto" | "hellofirefox_55"
        | "hellofirefox_56" | "hellofirefox_63" | "hellofirefox_65"
        | "hellofirefox_99" | "hellofirefox_102" | "hellofirefox_105"
        | "hellofirefox_120" | "hellofirefox_148" => Some(&FIREFOX),
        // Safari family — the base card is the 29.12 wire capture (Safari 27,
        // registry key kept as `safari_26_3`); 16_0 stays Synthetic.
        "safari" | "hellosafari_auto" | "hellosafari_26_3" => Some(&SAFARI_26_3),
        "safari16" | "hellosafari_16_0" => Some(&SAFARI_16_0),
        // iOS family — Synthetic; legacy versions keep the TLS 1.2 shape.
        "ios" | "helloios_auto" | "helloios_13" | "helloios_14" => Some(&IOS_13),
        "helloios_11_1" | "helloios_12_1" => Some(&IOS_11_1),
        // Android family — Synthetic (reference spec carries no ALPN).
        "android" | "helloandroid_11_okhttp" => Some(&ANDROID),
        // Chromium family — captured Edge 22.12 confirmed by 23.12 Edge +
        // Chrome captures (same cipher/group/ALPN shape; set delta only
        // `ca34`). 360/qq are Chromium-based; randomized pool is phase C
        // (interim: single captured sample); `unsafe` keeps emulation on per
        // D-35 (reference semantics: custom random — interim chromium).
        | "chrome" | "edge" | "360" | "qq" | "random" | "unsafe"
        | "hellochrome_auto" | "hellochrome_58" | "hellochrome_62"
        | "hellochrome_70" | "hellochrome_72" | "hellochrome_83"
        | "hellochrome_87" | "hellochrome_96" | "hellochrome_100"
        | "hellochrome_102" | "hellochrome_106_shuffle" | "hellochrome_120"
        | "hellochrome_131" | "hellochrome_133" | "hellochrome_155"
        | "helloedge_85" | "helloedge_106" | "helloedge_auto"
        | "hello360_auto" | "hello360_7_5" | "hello360_11_0"
        | "helloqq_auto" | "helloqq_11_1" | "chrome120"
        | "hellogolang"
        // Randomized pool is phase C (Mihomo weights chrome6/safari3/firefox1);
        // interim: single captured chromium sample keeps D-35 emulation on.
        | "hellorandomized" | "hellorandomizedalpn" | "hellorandomizednoalpn"
        | "randomized" | "randomizednoalpn" => Some(&CHROMIUM),
        // Unknown names: no profile (the connect layer fails closed at
        // config-validation time; this is defence in depth).
        _ => None,
    }
}

/// Cards participating in the randomized pool (phase C), with Mihomo
/// distribution weights: chrome 6 / safari 3 / firefox 1. Synthetic-only
/// shapes without a reference weight entry (safari16/ios/android) are
/// excluded — fabricating a distribution would deviate from the reference.
pub const POOL: &[&BrowserProfile] = &[&CHROMIUM, &SAFARI_26_3, &FIREFOX];

/// Names carrying randomized-per-connection semantics (reference: Xray
/// `random` / Mihomo `randomized*`). Deterministic spellings (`randomized`
/// included via this set) go through [`resolve_for_connection`].
fn is_randomized_name(name: &str) -> bool {
    matches!(
        name,
        "random"
            | "randomized"
            | "randomizednoalpn"
            | "hellorandomized"
            | "hellorandomizedalpn"
            | "hellorandomizednoalpn"
    )
}

/// Deterministic weighted pool selection (test surface): `roll` must be in
/// `[0, total_weight)`. Returns `None` when every weight is zero.
#[must_use]
pub fn pool_pick_weighted(
    cards: &[&'static BrowserProfile],
    roll: u128,
) -> Option<&'static BrowserProfile> {
    let total: u128 = cards.iter().map(|c| u128::from(c.pool_weight)).sum();
    if total == 0 {
        return None;
    }
    let mut acc: u128 = 0;
    for card in cards {
        acc += u128::from(card.pool_weight);
        if roll < acc {
            return Some(card);
        }
    }
    cards.last().copied()
}

/// Connection-level resolver (phase C). Randomized names pick a card from
/// [`POOL`] by Mihomo weights (aws-lc-rs CSPRNG) and flag per-connection
/// extension-order shuffle when the picked card is Chromium (capture fact
/// 23.12: Chromium randomizes the order per connection; Firefox is stable,
/// so its captured order is emitted as-is). Fixed names resolve
/// deterministically with no shuffle. Random failure falls back to the
/// deterministic card WITHOUT shuffle — D-35 emulation stays on, the shape
/// stays capture-faithful (documented fail-safe).
#[must_use]
pub fn resolve_for_connection(name: &str) -> (Option<&'static BrowserProfile>, bool) {
    let card = profile_for_fingerprint(name);
    if card.is_none() || !is_randomized_name(name) {
        return (card, false);
    }
    let total: u128 = POOL.iter().map(|c| u128::from(c.pool_weight)).sum();
    let mut roll_bytes = [0u8; 8];
    let roll = match aws_lc_rs::rand::fill(&mut roll_bytes) {
        Ok(()) => u64::from_le_bytes(roll_bytes) as u128 % total,
        Err(_) => {
            // CSPRNG unavailable: deterministic fallback, emulation stays on.
            return (card, false);
        }
    };
    let picked = pool_pick_weighted(POOL, roll);
    let shuffle = picked.map(|p| p.id == "chromium").unwrap_or(false);
    (picked, shuffle)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn chromium_family_names_resolve_to_chromium_card() {
        for name in [
            "chrome",
            "edge",
            "360",
            "qq",
            "random",
            "unsafe",
            "randomized",
            "randomizednoalpn",
            "chrome120",
            "hellochrome_auto",
            "hellochrome_131",
            "hellochrome_155",
            "helloedge_106",
            "hello360_11_0",
            "helloqq_11_1",
            "hellorandomized",
        ] {
            let profile = profile_for_fingerprint(name).expect("name resolves");
            assert_eq!(profile.id, "chromium", "{name}");
        }
    }

    #[test]
    fn firefox_names_resolve_to_firefox_card() {
        for name in [
            "firefox",
            "firefox120",
            "hellofirefox_auto",
            "hellofirefox_120",
            "hellofirefox_148",
        ] {
            let profile = profile_for_fingerprint(name).expect("name resolves");
            assert_eq!(profile.id, "firefox", "{name}");
        }
    }

    #[test]
    fn safari_ios_android_names_resolve_to_family_cards() {
        let cases = [
            ("safari", "safari_26_3"),
            ("hellosafari_26_3", "safari_26_3"),
            ("safari16", "safari_16_0"),
            ("hellosafari_16_0", "safari_16_0"),
            ("ios", "ios_13"),
            ("helloios_13", "ios_13"),
            ("helloios_14", "ios_13"),
            ("helloios_11_1", "ios_11_1"),
            ("helloios_12_1", "ios_11_1"),
            ("android", "android"),
            ("helloandroid_11_okhttp", "android"),
        ];
        for (name, id) in cases {
            let profile = profile_for_fingerprint(name).expect("name resolves");
            assert_eq!(profile.id, id, "{name}");
        }
    }

    #[test]
    fn disable_and_unknown_names_do_not_resolve() {
        assert!(profile_for_fingerprint("").is_none());
        assert!(profile_for_fingerprint("none").is_none());
        assert!(profile_for_fingerprint("bogus").is_none());
    }

    #[test]
    fn grease_flag_matches_capture_shape() {
        // Capture 23.12 + 29.12: Chromium carries GREASE placeholders
        // (leading empty + trailing 1-byte) and so does real Safari 27
        // (29.12 capture — same shape); Firefox carries none; synthetic
        // uTLS shapes omit GREASE entries. Any drift fails here.
        const { assert!(CHROMIUM.grease) };
        const { assert!(SAFARI_26_3.grease) };
        for card in [&FIREFOX, &SAFARI_16_0, &IOS_13, &IOS_11_1, &ANDROID] {
            assert!(!card.grease, "{} must not carry GREASE", card.id);
        }
    }

    #[test]
    fn pool_weights_match_mihomo_distribution() {
        // Mihomo client-fingerprint distribution: chrome 6 / safari 3 /
        // firefox 1 (PARITY §3). Total must be exactly 10 for the boundary
        // test below; any drift fails here.
        let total: u32 = POOL.iter().map(|c| u32::from(c.pool_weight)).sum();
        assert_eq!(total, 10);
        assert_eq!(CHROMIUM.pool_weight, 6);
        assert_eq!(SAFARI_26_3.pool_weight, 3);
        assert_eq!(FIREFOX.pool_weight, 1);
        // Synthetic-only shapes without a reference weight stay out.
        for card in [&SAFARI_16_0, &IOS_13, &IOS_11_1, &ANDROID] {
            assert_eq!(card.pool_weight, 0, "{}", card.id);
        }
    }

    #[test]
    fn pool_pick_boundaries_follow_weights() {
        // Total = 10: rolls 0-5 -> chromium, 6-8 -> safari_26_3, 9 -> firefox.
        for roll in 0..6u128 {
            assert_eq!(
                pool_pick_weighted(POOL, roll).unwrap().id,
                "chromium",
                "{roll}"
            );
        }
        for roll in 6..9u128 {
            assert_eq!(
                pool_pick_weighted(POOL, roll).unwrap().id,
                "safari_26_3",
                "{roll}"
            );
        }
        assert_eq!(pool_pick_weighted(POOL, 9).unwrap().id, "firefox");
        // Out-of-range rolls never panic and stay in the pool.
        assert!(pool_pick_weighted(POOL, 1_000).is_some());
    }

    #[test]
    fn randomized_names_pick_from_pool_with_consistent_shuffle_flag() {
        // 200 CSPRNG samples: the picked card must always carry the shuffle
        // flag iff it is the Chromium card (capture fact: Firefox order is
        // stable). Probability of a single-card sample across 200 draws is
        // ~1e-43 — a stable card set failing here means broken wiring.
        let mut seen_chromium = false;
        let mut seen_other = false;
        for _ in 0..200 {
            let (card, shuffle) = resolve_for_connection("randomized");
            let card = card.expect("randomized resolves");
            assert!(POOL.contains(&card), "picked card must be in the pool");
            assert_eq!(shuffle, card.id == "chromium");
            if card.id == "chromium" {
                seen_chromium = true;
            } else {
                seen_other = true;
            }
        }
        assert!(seen_chromium && seen_other, "pool must produce diversity");
    }

    #[test]
    fn fixed_names_resolve_deterministically_without_shuffle() {
        for name in ["firefox", "chrome", "safari", "ios", "android"] {
            let (card, shuffle) = resolve_for_connection(name);
            assert_eq!(
                card.map(|c| c.id),
                profile_for_fingerprint(name).map(|c| c.id)
            );
            assert!(!shuffle, "{name} must not shuffle");
        }
        // `random` carries Xray randomized semantics (pool), not a fixed card.
        let (card, _) = resolve_for_connection("random");
        assert!(POOL.contains(&card.expect("random resolves")));
    }

    #[test]
    fn deprecated_psk_pq_names_do_not_resolve() {
        // Owner directive 2026-12-23: psk/pq family excluded from the
        // registry — every spelling must resolve to `None` (fail-closed at
        // the connect layer).
        for name in [
            "chrome_psk",
            "chrome_psk_shuffle",
            "chrome_padding_psk_shuffle",
            "chrome_pq",
            "chrome_pq_psk",
            "hellochrome_100_psk",
            "hellochrome_112_psk_shuf",
            "hellochrome_114_padding_psk_shuf",
            "hellochrome_115_pq",
            "hellochrome_115_pq_psk",
            "hellochrome_120_pq",
        ] {
            assert!(
                profile_for_fingerprint(name).is_none(),
                "{name} must not resolve"
            );
        }
    }

    #[test]
    fn chromium_card_carries_capture_provenance() {
        match CHROMIUM.provenance {
            Provenance::Captured { date, browser } => {
                assert_eq!(date, "2026-12-22");
                assert!(browser.contains("Edge"));
            }
            Provenance::Synthetic { .. } => panic!("chromium must be capture-based"),
        }
        assert!(CHROMIUM.extension_order.is_some());
        assert!(CHROMIUM.cipher_order.is_some());
        // ALPN gap closed 23.12: the card carries the captured ALPN pair.
        assert_eq!(CHROMIUM.alpn, ALPN_H2_HTTP11);
    }

    #[test]
    fn firefox_card_carries_capture_provenance_and_byte_vector() {
        match FIREFOX.provenance {
            Provenance::Captured { date, browser } => {
                assert_eq!(date, "2026-12-23");
                assert!(browser.contains("Firefox"));
            }
            Provenance::Synthetic { .. } => panic!("firefox must be capture-based"),
        }
        // Byte vector: the 23.12 wire-capture consensus order (GREASE
        // normalized). Pins the card to the capture, not to the uTLS preset
        // (which diverges: cca9/cca8 position, c013/c014 flip, 001b absent).
        assert_eq!(
            FIREFOX_CIPHER_ORDER,
            &[
                0x1301, 0x1303, 0x1302, 0xc02b, 0xc02f, 0xcca9, 0xcca8, 0xc02c, 0xc030, 0xc013,
                0xc014, 0x009c, 0x009d, 0x002f, 0x0035,
            ]
        );
        assert!(FIREFOX.extension_order.is_some());
        assert_eq!(FIREFOX.alpn, ALPN_H2_HTTP11);
    }

    #[test]
    fn safari_card_carries_capture_provenance_and_byte_vector() {
        match SAFARI_26_3.provenance {
            Provenance::Captured { date, browser } => {
                assert_eq!(date, "2026-12-29");
                assert!(browser.contains("Safari 27"), "{browser}");
            }
            Provenance::Synthetic { .. } => panic!("safari must be capture-based"),
        }
        // Byte vector: 29.12 wire-capture consensus (40/40 byte-identical,
        // GREASE normalized). Pins the card to the capture, not to the uTLS
        // preset (drift: c02c/c030 vs c02d/c02e, c00a before c009, tail
        // c008/c012/000a).
        assert_eq!(
            SAFARI_26_3_CIPHER_ORDER,
            &[
                0x1302, 0x1303, 0x1301, 0xc02c, 0xc02b, 0xcca9, 0xc030, 0xc02f, 0xcca8, 0xc00a,
                0xc009, 0xc014, 0xc013, 0x009d, 0x009c, 0x0035, 0x002f, 0xc008, 0xc012, 0x000a,
            ]
        );
        // Extension order: capture consensus matched the preset exactly.
        assert_eq!(
            SAFARI_EXTENSION_ORDER
                .iter()
                .map(|e| u16::from(*e))
                .collect::<Vec<u16>>(),
            vec![
                0x0017, 0xff01, 0x000a, 0x000b, 0x0010, 0x0005, 0x000d, 0x0012, 0x0033, 0x002d,
                0x002b, 0x001b,
            ]
        );
        assert_eq!(SAFARI_26_3.alpn, ALPN_H2_HTTP11);
        const { assert!(SAFARI_26_3.grease, "capture shows Safari GREASE") };
    }

    #[test]
    fn synthetic_cards_byte_vectors_match_utls_transcription() {
        // Transcription check against uTLS@360383f u_parrots.go source order
        // (GREASE/fake/3DES entries omitted): any drift in the constants
        // fails here, keeping the Synthetic provenance honest (D-26).
        assert_eq!(
            SAFARI_16_0_CIPHER_ORDER,
            &[
                0x1301, 0x1302, 0x1303, 0xc02d, 0xc02b, 0xcca9, 0xc02e, 0xc02f, 0xcca8, 0xc009,
                0xc00a, 0xc014, 0xc013, 0x009d, 0x009c, 0x0035, 0x002f,
            ]
        );
        assert_eq!(
            IOS_CIPHER_ORDER,
            &[
                0x1301, 0x1302, 0x1303, 0xc02d, 0xc02b, 0xcca9, 0xc02e, 0xc02f, 0xcca8, 0xc009,
                0xc00a, 0xc014, 0xc013, 0x009d, 0x009c, 0x0035, 0x002f,
            ]
        );
        assert_eq!(
            IOS_LEGACY_CIPHER_ORDER,
            &[
                0xc02d, 0xc02b, 0xcca9, 0xc02e, 0xc02f, 0xcca8, 0xc009, 0xc00a, 0x009d, 0x009c,
                0x0035, 0x002f,
            ]
        );
        assert_eq!(
            ANDROID_CIPHER_ORDER,
            &[
                0xc02b, 0xc02d, 0xcca9, 0xc02f, 0xc02e, 0xcca8, 0xc013, 0xc014, 0x009c, 0x009d,
                0x002f, 0x0035,
            ]
        );
    }

    #[test]
    fn synthetic_cards_carry_source_provenance() {
        for profile in [SAFARI_16_0, IOS_13, IOS_11_1, ANDROID] {
            match profile.provenance {
                Provenance::Synthetic { source } => {
                    assert!(source.contains("uTLS@360383f"), "{source}");
                }
                Provenance::Captured { .. } => {
                    panic!("{} must be synthetic", profile.id)
                }
            }
            assert!(profile.extension_order.is_some(), "{}", profile.id);
            assert!(profile.cipher_order.is_some(), "{}", profile.id);
        }
        // Android reference spec carries no ALPN — the card must stay empty
        // (fabricating one would deviate from the reference shape).
        assert!(ANDROID.alpn.is_empty());
        // iOS 11.1 legacy shape keeps the multi-ALPN list from the preset.
        assert!(IOS_11_1.alpn.len() > 2);
    }
}
