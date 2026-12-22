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
//! # Interim policy (documented gap)
//!
//! Only the Chromium wire profile exists today (byte-captured from a real
//! Edge). Until per-browser captures land (phase B), ALL browser-family
//! `client-fingerprint` names resolve to the Chromium profile — D-35
//! mandates browser emulation for every connection, and one consistent
//! profile is the sanctioned interim decision (STATUS 2026-12-23). `none`
//! and empty disable emulation (reference semantics).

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
}

/// The Chromium/Edge wire profile — byte-captured from a real Edge
/// ClientHello (2026-12-22, confirmed 2026-12-23 by the window-return
/// capture). GREASE and non-representable extensions are omitted (documented
/// gap until a raw-bytes fork lands — STATUS 2026-12-23).
pub const CHROMIUM: BrowserProfile = BrowserProfile {
    id: "chromium",
    extension_order: Some(crate::CHROMIUM_EXTENSION_ORDER),
    cipher_order: Some(crate::CHROMIUM_CIPHER_ORDER),
    alpn: &[] as &[&[u8]],
    provenance: Provenance::Captured {
        date: "2026-12-22",
        browser: "Edge (Chromium)",
    },
};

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
        // Xray PresetFingerprints (browser families).
        | "chrome" | "firefox" | "safari" | "ios" | "android" | "edge"
        | "360" | "qq" | "random" | "randomized" | "randomizednoalpn" | "unsafe"
        // Xray ModernFingerprints (MLKEM random-pool).
        | "hellofirefox_148" | "hellochrome_131" | "hellochrome_133"
        | "hellochrome_155" | "hellosafari_26_3"
        // Xray OtherFingerprints (versioned families).
        | "hellogolang" | "hellorandomized" | "hellorandomizedalpn"
        | "hellorandomizednoalpn"
        | "hellofirefox_auto" | "hellofirefox_55" | "hellofirefox_56"
        | "hellofirefox_63" | "hellofirefox_65" | "hellofirefox_99"
        | "hellofirefox_102" | "hellofirefox_105" | "hellofirefox_120"
        | "hellochrome_auto" | "hellochrome_58" | "hellochrome_62"
        | "hellochrome_70" | "hellochrome_72" | "hellochrome_83"
        | "hellochrome_87" | "hellochrome_96" | "hellochrome_100"
        | "hellochrome_102" | "hellochrome_106_shuffle" | "hellochrome_120"
        | "helloios_auto" | "helloios_11_1" | "helloios_12_1" | "helloios_13"
        | "helloios_14" | "helloandroid_11_okhttp" | "helloedge_85"
        | "helloedge_106" | "helloedge_auto" | "hellosafari_16_0"
        | "hellosafari_auto" | "hello360_auto" | "hello360_7_5"
        | "hello360_11_0" | "helloqq_auto" | "helloqq_11_1"
        // Xray Chrome betas.
        | "hellochrome_100_psk" | "hellochrome_112_psk_shuf"
        | "hellochrome_114_padding_psk_shuf" | "hellochrome_115_pq"
        | "hellochrome_115_pq_psk" | "hellochrome_120_pq"
        // Mihomo short names.
        | "chrome120" | "firefox120" | "safari16" => Some(&CHROMIUM),
        // Unknown names: no profile (the connect layer fails closed at
        // config-validation time; this is defence in depth).
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn browser_names_resolve_to_chromium_interim() {
        for name in [
            "chrome",
            "firefox",
            "edge",
            "safari",
            "ios",
            "android",
            "360",
            "qq",
            "random",
            "randomized",
            "hellofirefox_148",
            "hellochrome_131",
            "hellosafari_26_3",
            "helloios_11_1",
            "helloqq_11_1",
            "hellochrome_100_psk",
            "chrome120",
            "firefox120",
            "safari16",
        ] {
            let profile = profile_for_fingerprint(name).expect("browser name resolves");
            assert_eq!(profile.id, "chromium", "{name}");
        }
    }

    #[test]
    fn disable_and_unknown_names_do_not_resolve() {
        assert!(profile_for_fingerprint("").is_none());
        assert!(profile_for_fingerprint("none").is_none());
        // Deprecated reference names are excluded (owner directive
        // 2026-12-23) — they must NOT resolve.
        assert!(profile_for_fingerprint("chrome_psk").is_none());
        assert!(profile_for_fingerprint("chrome_pq_psk").is_none());
        assert!(profile_for_fingerprint("bogus").is_none());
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
    }
}
