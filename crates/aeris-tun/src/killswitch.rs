//! Kill Switch modes and the WFP plan builder (C.5b slice, TUN-02).
//!
//! Contract fixed 25.12 (ARCHITECTURE §5: «точное значение режимов
//! закрепить в YAML/API до кода»): the YAML key is the top-level
//! `kill-switch.mode` (a lifecycle independent of the TUN device —
//! the persistent mode and the standalone scenarios outlive it;
//! TUN-02/DNS-05 reference the Kill Switch as an independent
//! policy). Value set `off` | `proxy-only` | `strict` |
//! `persistent`, case-insensitive (the house stack/congestion
//! grammar shape); the absent spelling resolves to `proxy-only`
//! (DEFAULTS: «Kill Switch | proxy-only»). Unknown spellings fail
//! closed — they never silently select a weaker mode.
//!
//! Reference basis (clean-room semantics research, pinned
//! revisions; code NOT copied):
//! - sing-tun `28b73db` `tun_windows.go` strict-route block — the
//!   WFP permit ladder shape: app-identity permit (highest), NDP
//!   guard permits, tunnel-interface permit, DNS block, default
//!   block; layers `ALE_AUTH_CONNECT_V4/V6`; `FWPM_SESSION_FLAG_
//!   DYNAMIC` sessions (the persistent mode diverges deliberately —
//!   see below);
//! - Xray `cb0b20e` `wfp_block.go` — the leak-value grammar
//!   (`dns`/`all`/`allexceptlan`/`icmp`/`tcp`/`udp` with ports and
//!   CIDR prefixes). NOT adopted in C.5b: TUN-02 requires the four
//!   modes, not the Xray leak grammar; the grammar is a C.7
//!   candidate (DNS-05 leak policy) — recorded in the journal.
//!
//! Mode semantics (contract):
//! - `off`: no WFP blocking filters are installed;
//! - `proxy-only` (default): all outbound traffic that neither
//!   traverses the tunnel nor belongs to an exclusion is blocked;
//!   the VPN transport app is always permitted (highest weight) so
//!   the client can always reconnect;
//! - `strict`: `proxy-only` + direct DNS leak blocks (remote ports
//!   53/853, v4+v6) + the NDP guard (RS/NS/NA permits toward the
//!   all-routers multicast when the TUN has no IPv6 addresses);
//! - `persistent`: `strict` + persistence — the WFP session is NOT
//!   dynamic (filters survive process exit/crash; the plan is
//!   recorded for re-application at startup). A risk-aware opt-in:
//!   orphaned blocks after a crash are mitigated by start-up
//!   apply/cleanup and the watchdog.
//!
//! «Не ослаблять правило автоматически при недоступном прокси»
//! (ARCHITECTURE §5): the blocking filter set depends only on the
//! mode and the addressing inputs — never on proxy availability.
//!
//! Weight ladder (higher weight evaluates first; parity adaptation
//! of the sing-tun ladder permit 13 > v6-block 12 > tun-permit 11 >
//! dns-block 10):
//! - 13 permit VPN transport (AppId) + exclusion apps (AppId);
//! - 12 permit tunnel-interface traffic (LocalInterfaceIndex) +
//!   NDP guard;
//! - 11 block DNS leaks (IpRemotePort 53/853; strict/persistent OR
//!   the reference strict-route gate — `WfpPlanInput::strict_wfp`,
//!   12-43b V4);
//! - 10 block default outbound (v4+v6; proxy-only and above).
//!
//! No filter match → the layer's Windows default action (untouched).

use crate::error::TunError;

/// The Kill Switch mode (contract fixed 25.12, see the module docs).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum KillSwitchMode {
    /// Kill Switch inactive — no WFP blocking filters.
    Off,
    /// Tunnel/proxy traffic only; everything else blocked while the
    /// policy is active (DEFAULTS default).
    ProxyOnly,
    /// [`KillSwitchMode::ProxyOnly`] + DNS leak blocks + NDP guard.
    Strict,
    /// [`KillSwitchMode::Strict`] + non-dynamic WFP session
    /// (filters persist across restarts).
    Persistent,
}

/// How the raw `kill-switch.mode` spelling resolved (diagnostics
/// material, the house stack/congestion note shape).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum KillSwitchParseNote {
    /// The spelling matched the approved value set exactly.
    Exact,
    /// The key was absent (empty spelling — the builder convention);
    /// resolved to the DEFAULTS default `proxy-only`.
    AbsentResolvedToDefault,
}

impl KillSwitchMode {
    /// Parse the approved value set, case-insensitively (the house
    /// `TunStack::parse` shape); fail-closed on anything else.
    ///
    /// The empty string is the builder convention for an absent key
    /// and resolves to [`KillSwitchMode::ProxyOnly`] (DEFAULTS).
    pub fn parse(value: &str) -> Result<(Self, KillSwitchParseNote), TunError> {
        match value.to_ascii_lowercase().as_str() {
            "off" => Ok((Self::Off, KillSwitchParseNote::Exact)),
            "proxy-only" => Ok((Self::ProxyOnly, KillSwitchParseNote::Exact)),
            "strict" => Ok((Self::Strict, KillSwitchParseNote::Exact)),
            "persistent" => Ok((Self::Persistent, KillSwitchParseNote::Exact)),
            "" => Ok((
                Self::ProxyOnly,
                KillSwitchParseNote::AbsentResolvedToDefault,
            )),
            _ => Err(TunError::UnknownKillSwitchMode(value.to_owned())),
        }
    }

    /// Canonical YAML spelling (round-trip of [`KillSwitchMode::parse`]).
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Off => "off",
            Self::ProxyOnly => "proxy-only",
            Self::Strict => "strict",
            Self::Persistent => "persistent",
        }
    }

    /// Strictness level (0 = off … 3 = persistent) for diagnostics
    /// and ordered comparisons; never used to weaken a policy.
    pub fn level(self) -> u8 {
        match self {
            Self::Off => 0,
            Self::ProxyOnly => 1,
            Self::Strict => 2,
            Self::Persistent => 3,
        }
    }
}

/// Sublayer weight (parity: sing-tun uses `math.MaxUint16` for its
/// strict-route sublayer).
pub const SUBLAYER_WEIGHT: u16 = u16::MAX;

/// The plan sublayer display name (slice 12-4: the single source of
/// truth for BOTH the builder and the orphan-cleanup scan — the
/// startup cleanup matches sublayer objects by this exact name).
pub const SUBLAYER_DISPLAY_NAME: &str = "Aeris Kill Switch";

/// The display-name prefix carried by EVERY plan filter ("Aeris: …")
/// (slice 12-4: the orphan-cleanup scan scope — the Kill Switch
/// namespace the startup cleanup reaps; foreign WFP objects never
/// carry the prefix, so the cleanup cannot touch them).
pub const FILTER_DISPLAY_PREFIX: &str = "Aeris: ";

/// Whether a WFP object display name belongs to the Kill Switch plan
/// (the orphan-cleanup scan predicate, slice 12-4): the plan sublayer
/// (exact match) or a plan filter (the namespace prefix — case-
/// sensitive by construction, the builder spelling is canonical).
/// The startup cleanup (aeris-core `killswitch_startup`) consumes
/// this; the builder names stay inside the scan scope by
/// construction (the builder uses these constants — drift pin:
/// `display_names_stay_inside_the_orphan_scan_namespace`).
#[must_use]
pub fn is_killswitch_display_name(name: &str) -> bool {
    name == SUBLAYER_DISPLAY_NAME || name.starts_with(FILTER_DISPLAY_PREFIX)
}

/// Weight ladder constants (contract, see the module docs).
pub const WEIGHT_PERMIT_APP: u8 = 13;
pub const WEIGHT_PERMIT_TUN: u8 = 12;
pub const WEIGHT_BLOCK_DNS: u8 = 11;
pub const WEIGHT_BLOCK_DEFAULT: u8 = 10;

/// DNS leak ports blocked by the strict/persistent modes.
pub const DNS_LEAK_PORTS: [u16; 2] = [53, 853];

/// `FWPM_FILTER_FLAG_CLEAR_ACTION_RIGHT` (fwpmu.h; parity finding of
/// C.5c, 25.12): a "hard" permit whose action lower-weight sublayers
/// — including Windows Firewall rules — cannot override (only a
/// callout veto can). Both pinned references mark the VPN app's own
/// transport permit hard (sing-tun `tun_windows.go` "protect
/// ipv4/ipv6"; Xray `tun_windows_wfp.go` `selfFlags` on "permit
/// Xray"): without it a firewall block rule could cut the client's
/// reconnection path, breaking the Kill Switch invariant. Exclusion
/// apps stay ordinary permits (the references harden only their own
/// transport; firewall rules keep governing the excluded apps).
pub const FILTER_FLAG_CLEAR_ACTION_RIGHT: u32 = 8;

/// `IPPROTO_ICMPV6` (the NDP guard conditions).
const IPPROTO_ICMPV6: u8 = 58;

/// ICMPv6 NDP type codes guarded by the NDP guard filters.
const NDP_TYPES: [(u16, &str); 3] = [
    (133, "router solicitation"),
    (135, "neighbor solicitation"),
    (136, "neighbor advertisement"),
];

/// The all-routers multicast address `ff02::2` as a 16-byte array
/// (the `FWP_BYTE_ARRAY16_TYPE` condition value).
const ALL_ROUTERS_MCAST_V6: [u8; 16] = [0xff, 0x02, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x02];

/// A WFP callout layer subset used by the plan (the C.5c runtime
/// maps these onto the SDK `FWPM_LAYER_*` GUIDs).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum WfpLayer {
    /// `FWPM_LAYER_ALE_AUTH_CONNECT_V4`.
    AleAuthConnectV4,
    /// `FWPM_LAYER_ALE_AUTH_CONNECT_V6`.
    AleAuthConnectV6,
}

/// A WFP filter action subset used by the plan.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum WfpAction {
    /// `FWP_ACTION_PERMIT`.
    Permit,
    /// `FWP_ACTION_BLOCK`.
    Block,
}

/// A WFP condition field subset used by the plan.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ConditionField {
    /// `FWPM_CONDITION_ALE_APP_ID` (process identity blob).
    AppId,
    /// `FWPM_CONDITION_LOCAL_INTERFACE_INDEX`.
    LocalInterfaceIndex,
    /// `FWPM_CONDITION_IP_REMOTE_PORT`.
    IpRemotePort,
    /// `FWPM_CONDITION_IP_PROTOCOL`.
    IpProtocol,
    /// `FWPM_CONDITION_ICMP_TYPE`.
    IcmpType,
    /// `FWPM_CONDITION_ICMP_CODE`.
    IcmpCode,
    /// `FWPM_CONDITION_IP_REMOTE_ADDRESS`.
    IpRemoteAddress,
}

/// A WFP condition match type subset used by the plan (the plan uses
/// equality everywhere — parity with the reference conditions).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum MatchType {
    /// `FWP_MATCH_EQUAL`.
    Equal,
}

/// A WFP condition value (the SDK value-type union subset).
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ConditionValue {
    /// `FWP_UINT8`.
    Uint8(u8),
    /// `FWP_UINT16`.
    Uint16(u16),
    /// `FWP_UINT32`.
    Uint32(u32),
    /// `FWP_BYTE_ARRAY16_TYPE`.
    ByteArray16([u8; 16]),
    /// `FWP_BYTE_BLOB_TYPE` (AppId blobs; the runtime resolves
    /// image paths via `FwpmGetAppIdFromFileName0`).
    ByteBlob(Vec<u8>),
}

/// One WFP condition.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Condition {
    /// The matched field.
    pub field: ConditionField,
    /// The match type (equality in the approved plan shape).
    pub match_type: MatchType,
    /// The match value.
    pub value: ConditionValue,
}

/// One WFP filter of the plan.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct FilterDescriptor {
    /// Stable diagnostics name (the SDK `FWPM_DISPLAY_DATA0`; every
    /// reference filter carries one).
    pub display_name: String,
    /// The evaluation layer.
    pub layer: WfpLayer,
    /// Permit or block.
    pub action: WfpAction,
    /// Ladder weight (higher evaluates first).
    pub weight: u8,
    /// SDK filter flags (the `FWPM_FILTER0` `flags` field): the
    /// transport permits carry [`FILTER_FLAG_CLEAR_ACTION_RIGHT`],
    /// every other filter carries 0.
    pub flags: u32,
    /// AND-ed conditions (empty = match everything at the layer).
    pub conditions: Vec<Condition>,
}

/// The plan sublayer descriptor.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SublayerDescriptor {
    /// Stable diagnostics name.
    pub display_name: String,
    /// Sublayer weight.
    pub weight: u16,
}

/// The resolved WFP plan — pure data consumed by the C.5c runtime
/// (which marshals it onto the `fwpuclnt` calls) and by tests.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct WfpPlan {
    /// Whether the runtime must use a non-dynamic WFP session
    /// (`persistent` mode; the plan is recorded for start-up
    /// re-application).
    pub persistent: bool,
    /// The sublayer carrying the filters.
    pub sublayer: SublayerDescriptor,
    /// The filter set in deterministic build order (permits first,
    /// then blocks; within a kind: transport, exclusions, tunnel,
    /// NDP guard, DNS leaks, default block).
    pub filters: Vec<FilterDescriptor>,
}

/// External inputs the plan builder needs (the runtime resolves them
/// from the adapter/host; tests set them explicitly — the house
/// injection shape).
#[derive(Clone, Debug)]
pub struct WfpPlanInput<'a> {
    /// The selected mode.
    pub mode: KillSwitchMode,
    /// The TUN interface index (for the tunnel-interface permit).
    pub tun_if_index: u32,
    /// Whether the TUN carries IPv6 addresses (the IPv6 gate; drives
    /// the v6 permits and the NDP guard).
    pub has_v6: bool,
    /// The resolved AppId blob of the VPN transport process (the
    /// invariant permit — always present when the mode is active).
    pub transport_app_id: &'a [u8],
    /// Resolved AppId blobs of the exclusion apps (the independent
    /// TUN/DPI/core exclusion lists of TUN-02).
    pub excluded_app_ids: &'a [Vec<u8>],
    /// The reference strict-route WFP gate (12-43b V4 — `auto-route
    /// && strict-route`, [`RoutePlan::strict_wfp`](crate::routes::
    /// RoutePlan::strict_wfp); sing-tun `tun_windows.go` паритет):
    /// `true` поднимает лестницу до strict-дополнений (NDP guard +
    /// DNS leak blocks) НЕЗАВИСИМО от режима kill-switch.
    /// Взаимодействие с kill-switch — OR, лестница НИКОГДА не
    /// ослабляется (ARCHITECTURE §5): режим `strict`/`persistent`
    /// даёт те же дополнения по своему гейту; явный `off` по-прежнему
    /// гасит ВЕСЬ план (контрактное решение 4 — opt-out владельца).
    pub strict_wfp: bool,
}

impl WfpPlan {
    /// Build the plan for the mode and inputs (deterministic; the
    /// blocking set depends only on the mode and addressing — never
    /// on proxy availability, ARCHITECTURE §5).
    pub fn build(input: &WfpPlanInput) -> Self {
        let sublayer = SublayerDescriptor {
            display_name: SUBLAYER_DISPLAY_NAME.to_owned(),
            weight: SUBLAYER_WEIGHT,
        };
        let mut filters = Vec::new();
        if input.mode == KillSwitchMode::Off {
            return Self {
                persistent: false,
                sublayer,
                filters,
            };
        }

        // Invariant: the VPN transport app is always permitted at
        // the highest weight (both families) — the client can always
        // reconnect.
        for (layer, suffix) in [
            (WfpLayer::AleAuthConnectV4, "v4"),
            (WfpLayer::AleAuthConnectV6, "v6"),
        ] {
            filters.push(FilterDescriptor {
                display_name: format!("{FILTER_DISPLAY_PREFIX}protect transport {suffix}"),
                layer,
                action: WfpAction::Permit,
                weight: WEIGHT_PERMIT_APP,
                // Hard permit (reference parity): a lower sublayer or
                // a Windows Firewall block rule must not cut the
                // reconnect path.
                flags: FILTER_FLAG_CLEAR_ACTION_RIGHT,
                conditions: vec![Condition {
                    field: ConditionField::AppId,
                    match_type: MatchType::Equal,
                    value: ConditionValue::ByteBlob(input.transport_app_id.to_vec()),
                }],
            });
        }

        // Exclusion apps (TUN/DPI/core lists): one permit filter per
        // app per family at the same weight (WFP conditions AND
        // within a filter — OR across apps needs separate filters).
        for (index, app_id) in input.excluded_app_ids.iter().enumerate() {
            for (layer, suffix) in [
                (WfpLayer::AleAuthConnectV4, "v4"),
                (WfpLayer::AleAuthConnectV6, "v6"),
            ] {
                filters.push(FilterDescriptor {
                    display_name: format!(
                        "{FILTER_DISPLAY_PREFIX}allow excluded app {index} {suffix}"
                    ),
                    layer,
                    action: WfpAction::Permit,
                    weight: WEIGHT_PERMIT_APP,
                    // Ordinary permit: firewall rules keep governing
                    // the excluded apps (reference parity hardens
                    // only the VPN transport permit).
                    flags: 0,
                    conditions: vec![Condition {
                        field: ConditionField::AppId,
                        match_type: MatchType::Equal,
                        value: ConditionValue::ByteBlob(app_id.clone()),
                    }],
                });
            }
        }

        // Tunnel-interface permits (v4 always — the derivation
        // guarantees the v4 prefix; v6 under the IPv6 gate).
        filters.push(FilterDescriptor {
            display_name: format!("{FILTER_DISPLAY_PREFIX}allow tunnel interface v4"),
            layer: WfpLayer::AleAuthConnectV4,
            action: WfpAction::Permit,
            weight: WEIGHT_PERMIT_TUN,
            flags: 0,
            conditions: vec![Condition {
                field: ConditionField::LocalInterfaceIndex,
                match_type: MatchType::Equal,
                value: ConditionValue::Uint32(input.tun_if_index),
            }],
        });
        if input.has_v6 {
            filters.push(FilterDescriptor {
                display_name: format!("{FILTER_DISPLAY_PREFIX}allow tunnel interface v6"),
                layer: WfpLayer::AleAuthConnectV6,
                action: WfpAction::Permit,
                weight: WEIGHT_PERMIT_TUN,
                flags: 0,
                conditions: vec![Condition {
                    field: ConditionField::LocalInterfaceIndex,
                    match_type: MatchType::Equal,
                    value: ConditionValue::Uint32(input.tun_if_index),
                }],
            });
        }

        // Strict-and-above additions: the Aeris ladder modes
        // (`strict`/`persistent`) OR the reference strict-route gate
        // (12-43b V4 — `auto-route && strict-route`; sing-tun
        // `tun_windows.go` ставит WFP-подслой именно по этому
        // гейту). OR — лестница никогда не ослабляется.
        if matches!(
            input.mode,
            KillSwitchMode::Strict | KillSwitchMode::Persistent
        ) || input.strict_wfp
        {
            // NDP guard: keep IPv6 neighbor discovery functional
            // toward the all-routers multicast when the TUN carries
            // no IPv6 addresses (sing-tun parity: RS with the remote
            // address condition, NS/NA without it).
            if !input.has_v6 {
                for (icmp_type, name) in NDP_TYPES {
                    let mut conditions = vec![
                        Condition {
                            field: ConditionField::IpProtocol,
                            match_type: MatchType::Equal,
                            value: ConditionValue::Uint8(IPPROTO_ICMPV6),
                        },
                        Condition {
                            field: ConditionField::IcmpType,
                            match_type: MatchType::Equal,
                            value: ConditionValue::Uint16(icmp_type),
                        },
                        Condition {
                            field: ConditionField::IcmpCode,
                            match_type: MatchType::Equal,
                            value: ConditionValue::Uint16(0),
                        },
                    ];
                    if icmp_type == 133 {
                        // Router solicitations target the all-routers
                        // multicast; solicitations/advertisements are
                        // link-scoped and carry no remote condition
                        // (parity with the reference condition sets).
                        conditions.push(Condition {
                            field: ConditionField::IpRemoteAddress,
                            match_type: MatchType::Equal,
                            value: ConditionValue::ByteArray16(ALL_ROUTERS_MCAST_V6),
                        });
                    }
                    filters.push(FilterDescriptor {
                        display_name: format!("{FILTER_DISPLAY_PREFIX}allow ipv6 {name}"),
                        layer: WfpLayer::AleAuthConnectV6,
                        action: WfpAction::Permit,
                        weight: WEIGHT_PERMIT_TUN,
                        flags: 0,
                        conditions,
                    });
                }
            }

            // DNS leak blocks (direct 53/853 attempts that did not
            // match a higher-weight permit).
            for port in DNS_LEAK_PORTS {
                for (layer, suffix) in [
                    (WfpLayer::AleAuthConnectV4, "v4"),
                    (WfpLayer::AleAuthConnectV6, "v6"),
                ] {
                    filters.push(FilterDescriptor {
                        display_name: format!(
                            "{FILTER_DISPLAY_PREFIX}block dns leak {port} {suffix}"
                        ),
                        layer,
                        action: WfpAction::Block,
                        weight: WEIGHT_BLOCK_DNS,
                        flags: 0,
                        conditions: vec![Condition {
                            field: ConditionField::IpRemotePort,
                            match_type: MatchType::Equal,
                            value: ConditionValue::Uint16(port),
                        }],
                    });
                }
            }
        }

        // Default outbound block (proxy-only and above): everything
        // that matched no permit above.
        for (layer, suffix) in [
            (WfpLayer::AleAuthConnectV4, "v4"),
            (WfpLayer::AleAuthConnectV6, "v6"),
        ] {
            filters.push(FilterDescriptor {
                display_name: format!("{FILTER_DISPLAY_PREFIX}block default outbound {suffix}"),
                layer,
                action: WfpAction::Block,
                weight: WEIGHT_BLOCK_DEFAULT,
                flags: 0,
                conditions: Vec::new(),
            });
        }

        Self {
            persistent: input.mode == KillSwitchMode::Persistent,
            sublayer,
            filters,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn app(blob: u8) -> Vec<u8> {
        vec![blob; 8]
    }

    fn input<'a>(mode: KillSwitchMode, has_v6: bool, excluded: &'a [Vec<u8>]) -> WfpPlanInput<'a> {
        // The transport blob is static; the exclusion slice keeps
        // the caller's lifetime. The strict-route gate defaults OFF
        // (12-43b V4): the ladder tests pin the mode-driven shape;
        // the gate-driven shape has its own test below.
        WfpPlanInput {
            mode,
            tun_if_index: 42,
            has_v6,
            transport_app_id: &TRANSPORT_APP,
            excluded_app_ids: excluded,
            strict_wfp: false,
        }
    }

    static TRANSPORT_APP: [u8; 8] = [0xAA; 8];

    // ----- mode grammar -----

    #[test]
    fn mode_grammar_exact_and_case_insensitive() {
        for value in ["off", "proxy-only", "strict", "persistent"] {
            let (mode, note) = KillSwitchMode::parse(value).expect("approved value");
            assert_eq!(note, KillSwitchParseNote::Exact, "{value}");
            assert_eq!(mode.as_str(), value);
        }
        // Case-insensitive (the house stack grammar shape).
        let (mode, note) = KillSwitchMode::parse("PROXY-ONLY").expect("case variant");
        assert_eq!(mode, KillSwitchMode::ProxyOnly);
        assert_eq!(note, KillSwitchParseNote::Exact);
    }

    #[test]
    fn mode_grammar_absent_resolves_to_default() {
        let (mode, note) = KillSwitchMode::parse("").expect("absent spelling");
        assert_eq!(mode, KillSwitchMode::ProxyOnly, "DEFAULTS default");
        assert_eq!(note, KillSwitchParseNote::AbsentResolvedToDefault);
    }

    #[test]
    fn mode_grammar_unknown_fails_closed() {
        let err = KillSwitchMode::parse("permissive").expect_err("unknown rejected");
        assert_eq!(
            err,
            TunError::UnknownKillSwitchMode("permissive".to_owned())
        );
        assert!(KillSwitchMode::parse("strictt").is_err());
        assert!(KillSwitchMode::parse("off ").is_err());
    }

    #[test]
    fn mode_levels_are_ordered() {
        assert_eq!(KillSwitchMode::Off.level(), 0);
        assert_eq!(KillSwitchMode::ProxyOnly.level(), 1);
        assert_eq!(KillSwitchMode::Strict.level(), 2);
        assert_eq!(KillSwitchMode::Persistent.level(), 3);
        // Strictness never regresses across the value set.
        assert!(KillSwitchMode::Off.level() < KillSwitchMode::ProxyOnly.level());
        assert!(KillSwitchMode::ProxyOnly.level() < KillSwitchMode::Strict.level());
        assert!(KillSwitchMode::Strict.level() < KillSwitchMode::Persistent.level());
    }

    // ----- plan builder -----

    #[test]
    fn off_mode_yields_no_filters() {
        let plan = WfpPlan::build(&input(KillSwitchMode::Off, true, &[]));
        assert!(!plan.persistent);
        assert_eq!(plan.sublayer.display_name, "Aeris Kill Switch");
        assert_eq!(plan.sublayer.weight, SUBLAYER_WEIGHT);
        assert!(plan.filters.is_empty());
    }

    #[test]
    fn proxy_only_plan_ladder_v6_present() {
        let plan = WfpPlan::build(&input(KillSwitchMode::ProxyOnly, true, &[]));
        assert!(!plan.persistent);
        let names: Vec<&str> = plan
            .filters
            .iter()
            .map(|f| f.display_name.as_str())
            .collect();
        assert_eq!(
            names,
            vec![
                "Aeris: protect transport v4",
                "Aeris: protect transport v6",
                "Aeris: allow tunnel interface v4",
                "Aeris: allow tunnel interface v6",
                "Aeris: block default outbound v4",
                "Aeris: block default outbound v6",
            ]
        );
        // Weights: permits (13) above tunnel permits (12) above
        // default blocks (10); no DNS blocks in proxy-only.
        let weights: Vec<u8> = plan.filters.iter().map(|f| f.weight).collect();
        assert_eq!(weights, vec![13, 13, 12, 12, 10, 10]);
        // Flags (C.5c parity fix): the transport permits are HARD
        // (CLEAR_ACTION_RIGHT — firewall rules cannot cut the
        // reconnect path); every other filter carries 0.
        let flags: Vec<u32> = plan.filters.iter().map(|f| f.flags).collect();
        assert_eq!(flags, vec![8, 8, 0, 0, 0, 0]);
        // Transport permits carry the AppId condition with the
        // injected blob.
        assert_eq!(
            plan.filters[0].conditions[0].value,
            ConditionValue::ByteBlob(TRANSPORT_APP.to_vec())
        );
        assert_eq!(plan.filters[0].conditions[0].field, ConditionField::AppId);
        // Tunnel permits carry the interface index.
        assert_eq!(
            plan.filters[2].conditions[0].value,
            ConditionValue::Uint32(42)
        );
        // Default blocks: empty conditions, both layers.
        assert!(plan.filters[4].conditions.is_empty());
        assert_eq!(plan.filters[4].layer, WfpLayer::AleAuthConnectV4);
        assert_eq!(plan.filters[5].layer, WfpLayer::AleAuthConnectV6);
        assert_eq!(plan.filters[4].action, WfpAction::Block);
    }

    #[test]
    fn proxy_only_plan_v6_gate_drops_v6_permit() {
        let plan = WfpPlan::build(&input(KillSwitchMode::ProxyOnly, false, &[]));
        let names: Vec<&str> = plan
            .filters
            .iter()
            .map(|f| f.display_name.as_str())
            .collect();
        // No tunnel-interface v6 permit (IPv6 gate), but the v6
        // default block stays (fail-closed: unroutable v6 is blocked).
        assert_eq!(
            names,
            vec![
                "Aeris: protect transport v4",
                "Aeris: protect transport v6",
                "Aeris: allow tunnel interface v4",
                "Aeris: block default outbound v4",
                "Aeris: block default outbound v6",
            ]
        );
    }

    #[test]
    fn exclusion_apps_add_permit_pairs() {
        let excluded = vec![app(0x11), app(0x22)];
        let plan = WfpPlan::build(&input(KillSwitchMode::ProxyOnly, true, &excluded));
        let names: Vec<&str> = plan
            .filters
            .iter()
            .map(|f| f.display_name.as_str())
            .collect();
        assert_eq!(
            names,
            vec![
                "Aeris: protect transport v4",
                "Aeris: protect transport v6",
                "Aeris: allow excluded app 0 v4",
                "Aeris: allow excluded app 0 v6",
                "Aeris: allow excluded app 1 v4",
                "Aeris: allow excluded app 1 v6",
                "Aeris: allow tunnel interface v4",
                "Aeris: allow tunnel interface v6",
                "Aeris: block default outbound v4",
                "Aeris: block default outbound v6",
            ]
        );
        // Exclusion permits sit at the transport weight and carry
        // their own blob; they stay ordinary (flags 0 — the
        // references harden only the VPN transport permit).
        assert_eq!(plan.filters[2].weight, WEIGHT_PERMIT_APP);
        assert_eq!(plan.filters[2].flags, 0);
        assert_eq!(plan.filters[3].flags, 0);
        assert_eq!(
            plan.filters[2].conditions[0].value,
            ConditionValue::ByteBlob(app(0x11))
        );
        assert_eq!(
            plan.filters[5].conditions[0].value,
            ConditionValue::ByteBlob(app(0x22))
        );
    }

    #[test]
    fn strict_plan_adds_ndp_guard_and_dns_blocks() {
        // Without v6 addresses: NDP guard present.
        let plan = WfpPlan::build(&input(KillSwitchMode::Strict, false, &[]));
        let names: Vec<&str> = plan
            .filters
            .iter()
            .map(|f| f.display_name.as_str())
            .collect();
        assert_eq!(
            names,
            vec![
                "Aeris: protect transport v4",
                "Aeris: protect transport v6",
                "Aeris: allow tunnel interface v4",
                "Aeris: allow ipv6 router solicitation",
                "Aeris: allow ipv6 neighbor solicitation",
                "Aeris: allow ipv6 neighbor advertisement",
                "Aeris: block dns leak 53 v4",
                "Aeris: block dns leak 53 v6",
                "Aeris: block dns leak 853 v4",
                "Aeris: block dns leak 853 v6",
                "Aeris: block default outbound v4",
                "Aeris: block default outbound v6",
            ]
        );
        // RS carries the all-routers multicast condition; NS/NA do
        // not (parity with the reference condition sets).
        let rs = &plan.filters[3];
        assert_eq!(rs.conditions.len(), 4);
        assert_eq!(
            rs.conditions[3].value,
            ConditionValue::ByteArray16(ALL_ROUTERS_MCAST_V6)
        );
        assert_eq!(plan.filters[4].conditions.len(), 3);
        assert_eq!(plan.filters[5].conditions.len(), 3);
        // NDP weights sit with the tunnel permits (12).
        assert_eq!(rs.weight, WEIGHT_PERMIT_TUN);
        // NDP guards and DNS blocks are ordinary filters (flags 0 —
        // only the transport permits are hard).
        assert_eq!(rs.flags, 0);
        assert_eq!(plan.filters[6].flags, 0);
        assert_eq!(plan.filters[10].flags, 0);
        // DNS blocks at weight 11, below the permits, above default.
        assert_eq!(plan.filters[6].weight, WEIGHT_BLOCK_DNS);
        assert_eq!(
            plan.filters[6].conditions[0].value,
            ConditionValue::Uint16(53)
        );
        assert_eq!(
            plan.filters[8].conditions[0].value,
            ConditionValue::Uint16(853)
        );
        assert!(!plan.persistent);
    }

    #[test]
    fn strict_plan_with_v6_has_no_ndp_guard() {
        let plan = WfpPlan::build(&input(KillSwitchMode::Strict, true, &[]));
        let names: Vec<&str> = plan
            .filters
            .iter()
            .map(|f| f.display_name.as_str())
            .collect();
        assert!(!names.iter().any(|n| n.contains("router solicitation")));
        assert!(names.contains(&"Aeris: block dns leak 53 v4"));
        assert!(names.contains(&"Aeris: allow tunnel interface v6"));
    }

    // ----- 12-43b V4: the reference strict-route gate (WfpPlanInput::
    // strict_wfp = `auto-route && strict-route`) -----

    /// The gate LIFTS the ladder: proxy-only mode + `strict_wfp: true`
    /// carries the strict additions (DNS leak blocks; the NDP guard
    /// only without v6 addresses) — the sing-tun `tun_windows.go`
    /// parity (the reference installs the WFP sublayer exactly on
    /// this gate).
    #[test]
    fn strict_wfp_gate_lifts_proxy_only_ladder() {
        let mut base = input(KillSwitchMode::ProxyOnly, true, &[]);
        base.strict_wfp = true;
        let plan = WfpPlan::build(&base);
        let names: Vec<&str> = plan
            .filters
            .iter()
            .map(|f| f.display_name.as_str())
            .collect();
        assert_eq!(
            names,
            vec![
                "Aeris: protect transport v4",
                "Aeris: protect transport v6",
                "Aeris: allow tunnel interface v4",
                "Aeris: allow tunnel interface v6",
                "Aeris: block dns leak 53 v4",
                "Aeris: block dns leak 53 v6",
                "Aeris: block dns leak 853 v4",
                "Aeris: block dns leak 853 v6",
                "Aeris: block default outbound v4",
                "Aeris: block default outbound v6",
            ]
        );
        // Without v6 addresses the NDP guard joins (the strict shape).
        let mut no_v6 = input(KillSwitchMode::ProxyOnly, false, &[]);
        no_v6.strict_wfp = true;
        let plan = WfpPlan::build(&no_v6);
        assert!(
            plan.filters
                .iter()
                .any(|f| f.display_name == "Aeris: allow ipv6 router solicitation")
        );
    }

    /// The gate NEVER WEAKENS and never overrides the explicit opt-out
    /// (ARCHITECTURE §5 — «не ослаблять правило»): `off` + gate stays
    /// empty (контрактное решение 4), `strict` + no gate is unchanged,
    /// the persistence flag rides the mode alone.
    #[test]
    fn strict_wfp_gate_never_weakens_or_overrides_off() {
        let mut off = input(KillSwitchMode::Off, true, &[]);
        off.strict_wfp = true;
        assert!(WfpPlan::build(&off).filters.is_empty());

        let strict_no_gate = WfpPlan::build(&input(KillSwitchMode::Strict, true, &[]));
        let strict_with_gate = {
            let mut gated = input(KillSwitchMode::Strict, true, &[]);
            gated.strict_wfp = true;
            WfpPlan::build(&gated)
        };
        assert_eq!(strict_no_gate.filters, strict_with_gate.filters);
        assert!(
            !strict_with_gate.persistent,
            "persistence rides the mode alone"
        );
    }

    #[test]
    fn persistent_plan_matches_strict_plus_flag() {
        let strict = WfpPlan::build(&input(KillSwitchMode::Strict, false, &[]));
        let persistent = WfpPlan::build(&input(KillSwitchMode::Persistent, false, &[]));
        // Identical filter sets; only the persistence flag differs.
        assert_eq!(strict.filters, persistent.filters);
        assert!(!strict.persistent);
        assert!(persistent.persistent);
    }

    #[test]
    fn transport_permit_is_always_highest_and_present() {
        // Invariant (ARCHITECTURE §5 + TUN-02): the VPN transport
        // permit exists whenever the mode is active and carries the
        // highest weight.
        for mode in [
            KillSwitchMode::ProxyOnly,
            KillSwitchMode::Strict,
            KillSwitchMode::Persistent,
        ] {
            let plan = WfpPlan::build(&input(mode, true, &[app(0x33)]));
            let transport = &plan.filters[0];
            assert_eq!(transport.display_name, "Aeris: protect transport v4");
            assert_eq!(transport.action, WfpAction::Permit);
            // Hard permit in every active mode (C.5c parity fix):
            // the reconnect path survives lower-sublayer blocks.
            assert_eq!(transport.flags, FILTER_FLAG_CLEAR_ACTION_RIGHT);
            assert_eq!(plan.filters[1].flags, FILTER_FLAG_CLEAR_ACTION_RIGHT);
            let max_weight = plan
                .filters
                .iter()
                .map(|f| f.weight)
                .max()
                .expect("non-empty");
            assert_eq!(transport.weight, max_weight);
            // Both families carry the transport permit.
            assert_eq!(plan.filters[1].display_name, "Aeris: protect transport v6");
        }
    }

    #[test]
    fn plan_build_order_is_deterministic() {
        // Same inputs → identical plans (no hidden ordering).
        let excluded = vec![app(0x44)];
        let a = WfpPlan::build(&input(KillSwitchMode::Strict, false, &excluded));
        let b = WfpPlan::build(&input(KillSwitchMode::Strict, false, &excluded));
        assert_eq!(a, b);
    }

    // ----- slice 12-4: the orphan-scan namespace pins -----

    #[test]
    fn display_names_stay_inside_the_orphan_scan_namespace() {
        // The startup cleanup scans by SUBLAYER_DISPLAY_NAME /
        // FILTER_DISPLAY_PREFIX — the builder's names must stay
        // inside that scope (drift pin: a renamed filter without the
        // prefix would become an unreapable orphan on the host).
        for mode in [
            KillSwitchMode::Off,
            KillSwitchMode::ProxyOnly,
            KillSwitchMode::Strict,
            KillSwitchMode::Persistent,
        ] {
            let plan = WfpPlan::build(&input(mode, true, &[app(0x55)]));
            assert_eq!(plan.sublayer.display_name, SUBLAYER_DISPLAY_NAME);
            for filter in &plan.filters {
                assert!(
                    is_killswitch_display_name(&filter.display_name),
                    "the `{}` filter (mode `{}`) must match the scan predicate",
                    filter.display_name,
                    mode.as_str()
                );
            }
        }
    }

    #[test]
    fn the_scan_predicate_rejects_foreign_names() {
        // Foreign WFP objects (Windows Firewall per-app rules, third
        // parties, other Aeris subsystem namespaces) never carry the
        // Kill Switch namespace — the cleanup must not touch them.
        assert!(!is_killswitch_display_name(""));
        assert!(!is_killswitch_display_name("AerisProbe"));
        assert!(!is_killswitch_display_name("Aeris Kill Switch: extra"));
        assert!(!is_killswitch_display_name("aeris: lowercase variant"));
        assert!(!is_killswitch_display_name("Windows Defender Firewall"));
    }
}
