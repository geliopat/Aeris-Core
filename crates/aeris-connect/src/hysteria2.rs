//! Hysteria2 node dispatch slice (PROTO-02, P1 slice D remainder).
//!
//! Wires the proven [`aeris_hysteria2`] crate — which owns the full
//! transport stack (QUIC quinn + TLS rustls + auth h3 + obfuscation
//! salamander/gecko + CC brutal/bbr/reno + TCP/UDP sessions) — into the
//! connect layer: `Hysteria2NodeSpec` (fail-closed field parsing from one
//! decoded `proxies[]` JSON value) → DNS resolve → crate `connect`
//! (QUIC handshake + auth, address by address) → typed tunnel.
//!
//! Unlike the Trojan/VMess/ss2022 slices the dispatcher performs NO TLS
//! upgrade itself: the crate owns the whole stack (the UDP socket is
//! created inside the crate and the obfuscation wrapper sits below QUIC).
//! The dispatcher's role is node configuration (Mihomo fields → crate
//! options), DNS resolution, error mapping and session lifecycle.
//!
//! # Transport surface (slice D remainder)
//!
//! Proven and served here:
//!
//! * **QUIC connect + auth** — [`connect_hysteria2`] resolves the node
//!   server and calls the crate `connect` per resolved address.
//!   Transport-class errors ([`aeris_hysteria2::ErrorKind::Io`] — which
//!   includes handshake timeouts, the crate folds them into Io) try the
//!   next address (Happy-Eye-Balls style, `dial_transport` precedent);
//!   protocol-class errors (`AuthFailed`, `Unsupported`, `InvalidConfig`,
//!   …) are authoritative on a reachable address (no cross-family retry,
//!   Trojan precedent).
//! * **TCP tunnel** — [`connect_hysteria2_tcp`] = connect + `dial_tcp`
//!   (request/response `0x401` handshake + raw duplex bytes), wrapped in
//!   [`Hysteria2TcpTunnel`]. The connection owns the QUIC endpoint and
//!   MUST outlive the session — the wrapper enforces that ownership.
//! * **UDP** — server-driven, not config-driven: Mihomo hardcodes
//!   `UDP: true` on hysteria2 cards (`af0c8cd6` `NewHysteria2`), the real
//!   gate is the auth response (`Hysteria-UDP` → `AuthInfo::udp_enabled`).
//!   Access: [`Hysteria2Connection::udp`] → `UdpSessionManager::
//!   new_session` → per-datagram addressing (`UdpSession::send(data,
//!   "host:port")` / `recv() -> UdpRecv`). No dispatcher-level gate —
//!   Mihomo parity.
//!
//! Fail-closed on everything else (Mihomo `Hysteria2Option` @ `af0c8cd6`):
//!
//! * `ports`/`hop-interval` (port hopping) — срез A4.2 (в работе) →
//!   [`ConnectError::Unsupported`] when present with content.
//! * `realm-opts` / `ech-opts` — Mihomo `enable`-keyed gate (`af0c8cd6`:
//!   active ONLY when `enable: true`; `enable: false`/absent = inert);
//!   срезы A4.3/A4.4 (в работе) → [`ConnectError::Unsupported`] when
//!   active.
//! * `tls: false` — QUIC TLS is inherent to the protocol →
//!   [`ConnectError::Unsupported`] (Trojan precedent).
//! * TLS trust/profile fields (`skip-cert-verify`, `fingerprint`,
//!   `certificate`, `private-key`, `name-cert-verify`, `alpn`) — not
//!   consumed: the TLS configuration comes from the caller
//!   (`Arc<ClientConfig>`, Trojan/VMess precedent; the crate forces the
//!   protocol-mandated `h3` ALPN); aeris-config shape-checks them.
//!
//! # Mihomo field mapping (Hysteria2Option, af0c8cd6)
//!
//! * `password` → the auth password (secret — never logged, Debug
//!   redacted).
//! * `server` / `port` → node identity (re-checked here; aeris-config
//!   validated the shape).
//! * `sni` → TLS SNI / certificate name (empty/absent → `server`, Mihomo
//!   semantics).
//! * `obfs` (`""`/absent → none; `salamander`/`gecko`) + `obfs-password`
//!   (required non-empty when obfs is set — Mihomo errors "missing obfs
//!   password") + `obfs-min-packet-size` / `obfs-max-packet-size` (gecko;
//!   0/absent → crate defaults) → [`ObfsConfig`]. The obfuscation PSK is
//!   SEPARATE from the auth password (official config semantics).
//! * `handshake-timeout` (int seconds) → `ConnectOptions::
//!   handshake_timeout`; absent/0 → crate default 10s (Mihomo Go zero
//!   value = default); negative → [`ConnectError::InvalidField`].
//! * `up` / `down` (Mihomo `utils.StringToBps` @ `af0c8cd6`
//!   `common/utils/mbps.go`) → bytes/s: `up` → `CcConfig::max_tx`
//!   (brutal TX; референс `SendBPS`), `down` → `ConnectOptions::
//!   client_rx` (`Hysteria-CC-RX`). Парсер — точный паритет семантики
//!   референса (см. [`string_to_bps`]); невалидная строка → 0 = «не
//!   задано» (семантика референса, не ошибка).
//! * `cwnd` (int; Mihomo 0 → 32 датаграмм, `congestion.go:17-19`) →
//!   `CcConfig::cwnd_packets` (BBR initial window крейта = cwnd × MTU —
//!   та же единица измерения, референс `NewBbrSender`).
//! * `bbr-profile` (string) — валидируется как набор референса
//!   {conservative, standard, aggressive} (пусто = отсутствует); в нашем
//!   стеке ИНЕРТНО: quinn-proto `BbrConfig` не экспонирует профили
//!   (отклонение 4 доки `aeris-hysteria2::cc`; CC — локальное решение
//!   отправителя, на wire не влияет). Неизвестное значение — как у
//!   референса (`configForProfile` default-ветка = standard): принимается.
//! * `udp-mtu` (int; 0/absent → `None` = адаптивный путь крейта) →
//!   `ConnectOptions::udp_mtu` (проактивная фрагментация UDP-сессий).
//! * `initial/max-stream-receive-window`, `initial/max-connection-
//!   receive-window` (int; 0/absent → `None` = дефолт quinn) →
//!   `ConnectOptions::stream_receive_window` / `connection_receive_window`:
//!   quinn — одно значение на окно (нет initial/max-авто тюнинга quic-go);
//!   маппинг: max первым, затем initial (задокументированное приближение).
//!
//! # Async caveat
//!
//! The crate `connect` takes `&mut dyn Rng` (auth padding); the
//! dispatcher supplies [`aeris_hysteria2::OsRng`] internally. The
//! resulting future is `!Send` (the trait object is not declared Send) —
//! await it inline or on a `LocalSet` (slice D harness precedent).
//!
//! # Secret hygiene
//!
//! The auth password and the obfuscation PSK are secret material: they
//! are parsed and used but never logged and never included in error
//! diagnostics (AGENTS §2, SPECIFICATION §7; only field paths appear in
//! errors; the spec `Debug` is redacted).

use std::net::Ipv6Addr;
use std::sync::Arc;
use std::time::Duration;

use aeris_hysteria2::{ConnectOptions, ErrorKind, Hysteria2Connection, ObfsConfig};
use rustls::ClientConfig;

use crate::{ConnectError, TargetSpec};

// ---------------------------------------------------------------------------
// Node spec
// ---------------------------------------------------------------------------

/// A typed description of one Hysteria2 proxy node, sufficient to
/// establish a connection and tunnels. Built from validated config by the
/// caller; this layer does not re-validate the config schema (that is
/// `aeris-config`'s job) but re-checks field shapes fail-closed (defence
/// in depth, `TrojanNodeSpec` precedent).
#[derive(Clone)]
pub struct Hysteria2NodeSpec {
    /// Auth password (secret; never surfaced in diagnostics).
    password: String,
    /// Node server host: an IPv4/IPv6 literal or a domain resolved at connect.
    pub server: String,
    /// Node server port.
    pub port: u16,
    /// TLS SNI / certificate name (Mihomo `sni`). `None` (or empty)
    /// defaults to [`Self::server`] (Mihomo semantics).
    pub server_name: Option<String>,
    /// Wire obfuscation (Mihomo `obfs`/`obfs-password`/gecko sizes). The
    /// crate `Debug` redacts the obfuscation password.
    pub obfs: ObfsConfig,
    /// QUIC handshake + auth timeout override (Mihomo `handshake-timeout`
    /// seconds). `None` → crate default 10s.
    pub handshake_timeout: Option<Duration>,
    /// Client TX limit in bytes/s (Mihomo `up` → референс `SendBPS` →
    /// brutal TX). 0 = «не задано» (семантика [`string_to_bps`]).
    pub up_bps: u64,
    /// Client RX limit in bytes/s (Mihomo `down` → референс `ReceiveBPS`
    /// → `Hysteria-CC-RX`). 0 = «не задано» (серверная детекция).
    pub down_bps: u64,
    /// BBR initial window in datagrams (Mihomo `cwnd`). `None` → crate
    /// default 32 (Mihomo 0 → 32 паритет).
    pub cwnd_packets: Option<u64>,
    /// BBR profile (Mihomo `bbr-profile`): валидированная строка из
    /// {conservative, standard, aggressive} (или иное — как у референса,
    /// default-ветка = standard). ИНЕРТНА в нашем стеке (см. док модуля).
    pub bbr_profile: Option<String>,
    /// UDP session proactive fragmentation threshold (Mihomo `udp-mtu`).
    /// `None` → крейтовый адаптивный путь.
    pub udp_mtu: Option<usize>,
    /// QUIC stream receive window (Mihomo initial/max-stream-receive-
    /// window; max первым). `None` → дефолт quinn.
    pub stream_receive_window: Option<u64>,
    /// QUIC connection receive window (Mihomo initial/max-connection-
    /// receive-window; max первым). `None` → дефолт quinn.
    pub connection_receive_window: Option<u64>,
    /// Destination requested through the proxy.
    pub target: TargetSpec,
}

impl std::fmt::Debug for Hysteria2NodeSpec {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        // Redacted: the auth password is secret material (AGENTS §2);
        // ObfsConfig's Debug redacts the obfuscation password itself.
        f.debug_struct("Hysteria2NodeSpec")
            .field("password", &"<redacted>")
            .field("server", &self.server)
            .field("port", &self.port)
            .field("server_name", &self.server_name)
            .field("obfs", &self.obfs)
            .field("handshake_timeout", &self.handshake_timeout)
            .field("up_bps", &self.up_bps)
            .field("down_bps", &self.down_bps)
            .field("cwnd_packets", &self.cwnd_packets)
            .field("bbr_profile", &self.bbr_profile)
            .field("udp_mtu", &self.udp_mtu)
            .field("stream_receive_window", &self.stream_receive_window)
            .field("connection_receive_window", &self.connection_receive_window)
            .field("target", &self.target)
            .finish()
    }
}

impl Hysteria2NodeSpec {
    /// Build a [`Hysteria2NodeSpec`] from one already-decoded `proxies[]`
    /// JSON value (as exposed by `aeris-config::ConfigDocument::proxies`).
    /// The destination `target` is supplied by the caller — routing is a
    /// separate concern from node identity.
    ///
    /// Fail-closed on this slice's scope (see the module docs): a missing/
    /// empty `password`, an `obfs` type without its password, port hopping
    /// (`ports`/`hop-interval` — срез A4.2), active `realm-opts`/`ech-opts`
    /// (срезы A4.3/A4.4), or `tls: false` are rejected rather than silently
    /// downgraded. Bandwidth (`up`/`down`), BBR tuning (`cwnd`,
    /// `bbr-profile`), `udp-mtu` и QUIC-окна — парсятся (срез A4.1).
    pub fn from_proxy_json(
        value: &serde_json::Value,
        target: TargetSpec,
    ) -> Result<Self, ConnectError> {
        let obj = value
            .as_object()
            .ok_or(ConnectError::MissingField("proxies[]"))?;

        // Password: required non-empty string (the auth credential; the
        // crate surfaces an empty password only as a server-side auth
        // failure — Aeris rejects it at parse time as a misconfiguration
        // signal, Trojan precedent).
        let password = obj
            .get("password")
            .and_then(serde_json::Value::as_str)
            .ok_or(ConnectError::MissingField("proxies[].password"))?;
        if password.is_empty() {
            return Err(ConnectError::InvalidField("proxies[].password"));
        }

        // Server identity (re-checked here; aeris-config validated the shape).
        let server = obj
            .get("server")
            .and_then(serde_json::Value::as_str)
            .ok_or(ConnectError::MissingField("proxies[].server"))?;
        let port = obj
            .get("port")
            .and_then(serde_json::Value::as_u64)
            .and_then(|p| u16::try_from(p).ok())
            .ok_or(ConnectError::InvalidField("proxies[].port"))?;

        // SNI (Mihomo: serverName = sni, fallback server; empty = absent).
        let server_name = crate::optional_nonempty_str(obj, "sni", "proxies[].sni")?;

        // Obfuscation (Mihomo flat fields; the obfuscation PSK is separate
        // from the auth password — official config semantics).
        let obfs = parse_obfs(obj)?;

        // handshake-timeout (int seconds): absent/0 → crate default;
        // negative → fail-closed.
        let handshake_timeout =
            positive_seconds(obj, "handshake-timeout", "proxies[].handshake-timeout")?
                .map(Duration::from_secs);

        // --- A4.1: полосы / BBR-тюнинг / udp-mtu / QUIC-окна (док модуля) ---
        // up/down: точный паритет StringToBps; невалидная строка → 0 =
        // «не задано» (семантика референса — не ошибка).
        let up_bps = optional_rate(obj, "up", "proxies[].up")?;
        let down_bps = optional_rate(obj, "down", "proxies[].down")?;

        // cwnd (Go int; референс 0 → 32 применяет крейт): отрицательное —
        // fail-closed (отрицательное начальное окно ломает референсный
        // sender), 0/absent → None (крейтовый дефолт 32).
        let cwnd_packets = match nonneg_int(obj, "cwnd", "proxies[].cwnd")? {
            0 => None,
            v => Some(v as u64),
        };

        // bbr-profile: любая непустая строка (референс `configForProfile`
        // default-ветка = standard для неизвестных); инертна в нашем стеке
        // (док модуля).
        let bbr_profile =
            crate::optional_nonempty_str(obj, "bbr-profile", "proxies[].bbr-profile")?;

        // udp-mtu: 0/absent → None (крейтовый адаптивный путь).
        let udp_mtu = match nonneg_int(obj, "udp-mtu", "proxies[].udp-mtu")? {
            0 => None,
            v => Some(v),
        };

        // QUIC-окна: quinn — одно значение на окно (нет initial/max-авто
        // тюнинга quic-go); маппинг max первым, затем initial (док модуля).
        let stream_receive_window = window_pair(
            obj,
            "max-stream-receive-window",
            "initial-stream-receive-window",
        )?;
        let connection_receive_window = window_pair(
            obj,
            "max-connection-receive-window",
            "initial-connection-receive-window",
        )?;

        // Feature requests the crate cannot honour (fail-closed, module docs).
        reject_unsupported(obj)?;

        // TLS: QUIC TLS is inherent to the protocol; plaintext is a
        // contradiction (Trojan precedent). Raw-value match: a non-bool
        // `tls` fails closed (no silent type downgrade).
        match obj.get("tls") {
            None | Some(serde_json::Value::Null) | Some(serde_json::Value::Bool(true)) => {}
            Some(serde_json::Value::Bool(false)) => {
                return Err(ConnectError::Unsupported("tls (plaintext)"));
            }
            Some(_) => return Err(ConnectError::InvalidField("proxies[].tls")),
        }

        Ok(Self {
            password: password.to_owned(),
            server: server.to_owned(),
            port,
            server_name,
            obfs,
            handshake_timeout,
            up_bps,
            down_bps,
            cwnd_packets,
            bbr_profile,
            udp_mtu,
            stream_receive_window,
            connection_receive_window,
            target,
        })
    }

    /// The crate connect options (SNI fallback = server, Mihomo semantics;
    /// obfuscation + handshake timeout overrides; A4.1 wiring — bandwidth,
    /// BBR tuning, udp-mtu, QUIC windows).
    pub(crate) fn connect_options(&self) -> ConnectOptions {
        let mut opts = ConnectOptions::new(
            self.server_name
                .clone()
                .unwrap_or_else(|| self.server.clone()),
            self.password.clone(),
        );
        opts = opts.with_obfs(self.obfs.clone());
        if let Some(timeout) = self.handshake_timeout {
            // Pub field (no builder on the crate surface for this one).
            opts.handshake_timeout = timeout;
        }
        // up → brutal TX (референс `SendBPS` → `actualTx = min(serverRx,
        // sendBPS)`); down → `Hysteria-CC-RX` (референс `ReceiveBPS`).
        opts.cc.max_tx = self.up_bps;
        opts.cc.cwnd_packets = self.cwnd_packets;
        opts.client_rx = self.down_bps;
        opts.udp_mtu = self.udp_mtu;
        opts.stream_receive_window = self.stream_receive_window;
        opts.connection_receive_window = self.connection_receive_window;
        opts
    }
}

// ---------------------------------------------------------------------------
// Config-shape helpers (static diagnostic paths — ConnectError discipline)
// ---------------------------------------------------------------------------

/// Non-negative integer field: absent/null/0 → 0 (crate default); positive
/// → the value as `usize`; negative/float/non-integer →
/// [`ConnectError::InvalidField`] at `path`.
fn nonneg_int(
    obj: &serde_json::Map<String, serde_json::Value>,
    key: &str,
    path: &'static str,
) -> Result<usize, ConnectError> {
    match obj.get(key) {
        None | Some(serde_json::Value::Null) => Ok(0),
        Some(serde_json::Value::Number(n)) => n
            .as_u64()
            .and_then(|v| usize::try_from(v).ok())
            .ok_or(ConnectError::InvalidField(path)),
        Some(_) => Err(ConnectError::InvalidField(path)),
    }
}

/// Optional positive integer field (seconds): absent/null/0 → `None`
/// (Mihomo Go zero value = "use default"); positive → the value; negative/
/// float/non-integer → [`ConnectError::InvalidField`] at `path`.
fn positive_seconds(
    obj: &serde_json::Map<String, serde_json::Value>,
    key: &str,
    path: &'static str,
) -> Result<Option<u64>, ConnectError> {
    match obj.get(key) {
        None | Some(serde_json::Value::Null) => Ok(None),
        Some(serde_json::Value::Number(n)) => match n.as_i64() {
            Some(v) if v > 0 => Ok(Some(v as u64)),
            Some(0) => Ok(None),
            Some(_) | None => Err(ConnectError::InvalidField(path)),
        },
        Some(_) => Err(ConnectError::InvalidField(path)),
    }
}

/// Mihomo bandwidth string field (`up`/`down`): absent/null/empty → 0;
/// string → [`string_to_bps`] (невалидная строка → 0 — семантика референса,
/// не ошибка); не-строка (число/bool/массив) → [`ConnectError::
/// InvalidField`] (Go `string`-поле: YAML-число в mihomo — ошибка декода).
fn optional_rate(
    obj: &serde_json::Map<String, serde_json::Value>,
    key: &str,
    path: &'static str,
) -> Result<u64, ConnectError> {
    match obj.get(key) {
        None | Some(serde_json::Value::Null) => Ok(0),
        Some(serde_json::Value::String(s)) if s.is_empty() => Ok(0),
        Some(serde_json::Value::String(s)) => Ok(string_to_bps(s)),
        Some(_) => Err(ConnectError::InvalidField(path)),
    }
}

/// QUIC receive-window pair (Mihomo `*-window` поля): quinn — одно значение
/// на окно (нет initial/max-авто тюнинга quic-go); маппинг: max первым,
/// затем initial; оба 0/absent → `None` (дефолт quinn).
fn window_pair(
    obj: &serde_json::Map<String, serde_json::Value>,
    max_key: &str,
    initial_key: &str,
) -> Result<Option<u64>, ConnectError> {
    let max_path: &'static str = match max_key {
        "max-stream-receive-window" => "proxies[].max-stream-receive-window",
        _ => "proxies[].max-connection-receive-window",
    };
    let initial_path: &'static str = match initial_key {
        "initial-stream-receive-window" => "proxies[].initial-stream-receive-window",
        _ => "proxies[].initial-connection-receive-window",
    };
    let max = nonneg_int(obj, max_key, max_path)?;
    if max != 0 {
        return Ok(Some(max as u64));
    }
    let initial = nonneg_int(obj, initial_key, initial_path)?;
    Ok(if initial != 0 {
        Some(initial as u64)
    } else {
        None
    })
}

// ---------------------------------------------------------------------------
// StringToBps parity (Mihomo `utils.StringToBps` @ af0c8cd6,
// `common/utils/mbps.go`) — срез A4.1
// ---------------------------------------------------------------------------

const MEGA: u64 = 1_000_000;

/// Mihomo `utils.StringToBps` — ТОЧНЫЙ паритет (оракул-векторы — тесты;
/// Go-исходник запиненной ревизии `af0c8cd6`):
///
/// 1. `""` → 0.
/// 2. Голое знаковое целое (семантика Go `strconv.Atoi`: необязательный
///    `+`/`-`, ASCII-цифры, диапазон i64) → трактуется как Mbps →
///    рекурсия с "{v} Mbps". Отрицательное → рекурсивная строка не
///    матчится регуляркой → 0.
/// 3. Регулярка `^(\d+)\s*([KMGT]?)([Bb])ps$` (классы Go regexp: `\d` =
///    ASCII-цифры, `\s` = [\t\n\v\f\r ]): множитель K/M/G/T — каскада
///    ×1000 (10³/10⁶/10⁹/10¹²); цифры → Go `strconv.ParseUint` (при
///    переполнении — клампинг в `u64::MAX`, ошибка на вызывающей стороне
///    игнорируется); строчная `b` → ÷8 (биты → байты), заглавная `B` —
///    уже байты.
/// 4. Не сматчилось / невалидное значение → 0 («не задано»; референс не
///    считает это ошибкой).
///
/// Умножение — wrapping (семантика Go uint64); деление — truncate (как Go).
pub(crate) fn string_to_bps(s: &str) -> u64 {
    if s.is_empty() {
        return 0;
    }
    // Ветка 2 (референс): голое целое → Mbps ("{v} Mbps" → M-каскада 10⁶,
    // строчная 'b' → ÷8).
    if let Some(v) = go_atoi_i64(s) {
        return match u64::try_from(v) {
            Ok(uv) => uv.wrapping_mul(MEGA) / 8,
            // Отрицательное: референсная рекурсия "-N Mbps" не матчится
            // регуляркой (`\d+` не принимает '-') → 0.
            Err(_) => 0,
        };
    }
    // Ветка 3 (референс): регулярка ^(\d+)\s*([KMGT]?)([Bb])ps$
    rate_pattern(s).unwrap_or(0)
}

/// Go `strconv.Atoi` семантика (знаковое i64-целое, диапазон
/// [i64::MIN, i64::MAX]; переполнение → ошибка → вызывающая сторона
/// уходит в регулярку). Whitespace/пустые цифры — ошибка.
fn go_atoi_i64(s: &str) -> Option<i64> {
    let b = s.as_bytes();
    let (sign, digits) = match b.first() {
        Some(b'+') => (1i128, &b[1..]),
        Some(b'-') => (-1i128, &b[1..]),
        _ => (1i128, b),
    };
    if digits.is_empty() || !digits.iter().all(|c| c.is_ascii_digit()) {
        return None;
    }
    // Ранний выход: модуль больше 2⁶³ недостижим для валидного i64
    // (i64::MIN = −2⁶³) — и i128 не переполняется.
    const LIMIT: i128 = 1i128 << 63;
    let mut acc: i128 = 0;
    for &c in digits {
        acc = acc * 10 + i128::from(c - b'0');
        if acc > LIMIT {
            return None;
        }
    }
    let v = acc * sign;
    if v < i64::MIN as i128 || v > i64::MAX as i128 {
        return None;
    }
    Some(v as i64)
}

/// Go `strconv.ParseUint(digits, 10, 64)` семантика: при переполнении —
/// значению `u64::MAX` (клампинг + ErrRange; референс ошибку игнорирует —
/// `v, _ :=`). Leading zeros допустимы.
fn go_parse_uint_clamped(digits: &[u8]) -> u64 {
    let mut acc: u64 = 0;
    for &c in digits {
        let d = u64::from(c - b'0');
        match acc.checked_mul(10).and_then(|x| x.checked_add(d)) {
            Some(v) => acc = v,
            // Дальнейшие цифры только увеличивают — кламп монотонен.
            None => return u64::MAX,
        }
    }
    acc
}

/// Regular-expression branch: `^(\d+)\s*([KMGT]?)([Bb])ps$` с классами Go
/// regexp (`\d` = ASCII-цифры; `\s` = [\t\n\v\f\r ]).
fn rate_pattern(s: &str) -> Option<u64> {
    let b = s.as_bytes();
    let mut i = 0;
    while i < b.len() && b[i].is_ascii_digit() {
        i += 1;
    }
    if i == 0 {
        return None;
    }
    let digits = &b[..i];
    while i < b.len() && matches!(b[i], b'\t' | b'\n' | 0x0B | 0x0C | b'\r' | b' ') {
        i += 1;
    }
    // [KMGT]? — каскада множителей (K=10³, M=10⁶, G=10⁹, T=10¹²).
    let mult = match b.get(i) {
        Some(b'K') => {
            i += 1;
            1_000u64
        }
        Some(b'M') => {
            i += 1;
            MEGA
        }
        Some(b'G') => {
            i += 1;
            1_000_000_000
        }
        Some(b'T') => {
            i += 1;
            1_000_000_000_000
        }
        _ => 1,
    };
    // [Bb]ps — суффикс; строчная 'b' → биты (÷8).
    let bits = match b.get(i) {
        Some(b'b') => true,
        Some(b'B') => false,
        _ => return None,
    };
    if b.get(i + 1..i + 3) != Some(&b"ps"[..]) {
        return None;
    }
    i += 3;
    if i != b.len() {
        return None; // якорь `$`
    }
    let v = go_parse_uint_clamped(digits);
    Some(if bits {
        v.wrapping_mul(mult) / 8
    } else {
        v.wrapping_mul(mult)
    })
}

/// Obfuscation PSK: required non-empty string when obfs is set (Mihomo
/// "missing obfs password"); absent → [`ConnectError::MissingField`],
/// empty → [`ConnectError::InvalidField`].
fn obfs_password(obj: &serde_json::Map<String, serde_json::Value>) -> Result<String, ConnectError> {
    match obj.get("obfs-password") {
        None => Err(ConnectError::MissingField("proxies[].obfs-password")),
        Some(serde_json::Value::String(s)) if !s.is_empty() => Ok(s.clone()),
        Some(_) => Err(ConnectError::InvalidField("proxies[].obfs-password")),
    }
}

/// Mihomo flat obfuscation fields (`obfs` type + `obfs-password` + gecko
/// sizes) → [`ObfsConfig`]. Unknown type strings fail closed (Mihomo
/// errors "unknown obfs type").
fn parse_obfs(
    obj: &serde_json::Map<String, serde_json::Value>,
) -> Result<ObfsConfig, ConnectError> {
    let obfs_type = match obj.get("obfs") {
        None | Some(serde_json::Value::Null) => "",
        Some(serde_json::Value::String(s)) => s.as_str(),
        Some(_) => return Err(ConnectError::InvalidField("proxies[].obfs")),
    };
    match obfs_type {
        "" => Ok(ObfsConfig::None),
        "salamander" => Ok(ObfsConfig::Salamander {
            password: obfs_password(obj)?,
        }),
        "gecko" => Ok(ObfsConfig::Gecko {
            password: obfs_password(obj)?,
            min_packet_size: nonneg_int(
                obj,
                "obfs-min-packet-size",
                "proxies[].obfs-min-packet-size",
            )?,
            max_packet_size: nonneg_int(
                obj,
                "obfs-max-packet-size",
                "proxies[].obfs-max-packet-size",
            )?,
        }),
        _ => Err(ConnectError::InvalidField("proxies[].obfs")),
    }
}

/// Reject feature requests the crate cannot honour (fail-closed, module
/// docs): port hopping (срез A4.2) и активные addon-блоки (A4.3/A4.4).
/// Inert values (absent/null/empty strings/disabled addon blocks) pass.
/// Bands/BBR/udp-mtu/windows — парсятся выше (срез A4.1), здесь не
/// отклоняются.
fn reject_unsupported(
    obj: &serde_json::Map<String, serde_json::Value>,
) -> Result<(), ConnectError> {
    // Non-empty string feature requests (port hopping — A4.2).
    for (key, path) in [
        ("ports", "ports (port hopping)"),
        ("hop-interval", "hop-interval (port hopping)"),
    ] {
        match obj.get(key) {
            None | Some(serde_json::Value::Null) => {}
            Some(serde_json::Value::String(s)) if s.is_empty() => {}
            Some(serde_json::Value::String(_)) => {
                return Err(ConnectError::Unsupported(path));
            }
            Some(_) => return Err(ConnectError::InvalidField(static_path_of(key))),
        }
    }
    // Addon blocks (Mihomo `enable`-keyed gate @ af0c8cd6: `ECHOptions` /
    // `Hysteria2RealmOption` are active only when `enable: true`).
    for (key, path) in [("realm-opts", "realm-opts"), ("ech-opts", "ech-opts")] {
        if crate::enable_gated(obj, key, path)? {
            return Err(ConnectError::Unsupported(path));
        }
    }
    Ok(())
}

/// Diagnostic path for a non-string value on a known Mihomo key (only
/// keys reaching [`reject_unsupported`] — A4.1 поля парсятся выше со
/// своими путями). Static literals keep the `&'static str` ConnectError
/// discipline.
fn static_path_of(key: &str) -> &'static str {
    match key {
        "ports" => "proxies[].ports",
        "hop-interval" => "proxies[].hop-interval",
        _ => "proxies[]",
    }
}

// ---------------------------------------------------------------------------
// Connect paths (the crate owns the transport; dispatch owns config+DNS)
// ---------------------------------------------------------------------------

/// Establish and authenticate a Hysteria2 connection to `spec` using the
/// caller-supplied TLS configuration `tls`.
///
/// Flow: resolve the server → crate `connect` per resolved address (QUIC +
/// TLS + auth h3). Transport-class errors ([`ErrorKind::Io`], including
/// handshake timeouts) try the next address; protocol-class errors are
/// authoritative (module docs). The returned connection owns the QUIC
/// endpoint: it MUST outlive every session derived from it (TCP tunnels via
/// [`connect_hysteria2_tcp`], UDP via [`Hysteria2Connection::udp`]).
///
/// The future is `!Send` (the crate `connect` takes `&mut dyn Rng`) —
/// await inline or on a `LocalSet` (module docs).
pub async fn connect_hysteria2(
    spec: &Hysteria2NodeSpec,
    tls: Arc<ClientConfig>,
) -> Result<Hysteria2Connection, ConnectError> {
    let opts = spec.connect_options();
    let addrs = crate::resolve_server(&spec.server, spec.port).await?;
    let mut last_err: Option<ConnectError> = None;
    for addr in addrs {
        // OsRng: production randomness for the auth padding (the crate
        // injects Rng for testability; dispatch always uses the OS CSPRNG).
        let mut rng = aeris_hysteria2::OsRng;
        match aeris_hysteria2::connect(addr, Arc::clone(&tls), &opts, &mut rng).await {
            Ok(conn) => return Ok(conn),
            Err(err) => {
                if err.kind() != ErrorKind::Io {
                    // Protocol-class (auth/capability/config) — authoritative
                    // on a reachable address (Trojan precedent).
                    return Err(ConnectError::Hysteria2(err));
                }
                last_err = Some(ConnectError::Hysteria2(err));
            }
        }
    }
    Err(last_err.unwrap_or(ConnectError::Resolve(std::io::ErrorKind::NotFound)))
}

/// A Hysteria2 TCP tunnel: connection + session. The connection owns the
/// QUIC endpoint (it MUST outlive the session); the wrapper enforces that
/// ownership — dropping the tunnel tears down both (session close is
/// best-effort FIN/stop, then the connection close).
pub struct Hysteria2TcpTunnel {
    conn: Hysteria2Connection,
    session: aeris_hysteria2::TcpSession,
}

impl Hysteria2TcpTunnel {
    /// The underlying connection (UDP manager via [`Hysteria2Connection::udp`],
    /// auth info, diagnostics).
    #[must_use]
    pub fn conn(&self) -> &Hysteria2Connection {
        &self.conn
    }

    /// The tunnel session: duplex target bytes (`read`/`write`).
    #[must_use]
    pub fn session(&mut self) -> &mut aeris_hysteria2::TcpSession {
        &mut self.session
    }

    /// Gracefully close the session (FIN on send, stop on receive;
    /// idempotent). The connection stays usable for further tunnels.
    pub fn close(&mut self) {
        self.session.close();
    }
}

/// Establish a Hysteria2 TCP tunnel to `spec.target`: connect + `dial_tcp`
/// (request/response `0x401` handshake, then raw duplex bytes).
///
/// A server dial refusal ([`aeris_hysteria2::ErrorKind::DialFailed`], the
/// server's message travels in the error context) is authoritative — the
/// tunnel already rides an established connection.
pub async fn connect_hysteria2_tcp(
    spec: &Hysteria2NodeSpec,
    tls: Arc<ClientConfig>,
) -> Result<Hysteria2TcpTunnel, ConnectError> {
    let conn = connect_hysteria2(spec, tls).await?;
    let addr = hysteria2_target_addr(&spec.target)?;
    let mut rng = aeris_hysteria2::OsRng;
    let session = conn
        .dial_tcp(&addr, &mut rng)
        .await
        .map_err(ConnectError::Hysteria2)?;
    Ok(Hysteria2TcpTunnel { conn, session })
}

/// The target as a hysteria2 wire address string ("host:port"; IPv6
/// literals bracketed — Mihomo `JoinHostPort` semantics). The string is
/// opaque on the wire (the server hands it to its dialer).
fn hysteria2_target_addr(target: &TargetSpec) -> Result<String, ConnectError> {
    if target.host.parse::<Ipv6Addr>().is_ok() {
        return Ok(format!("[{}]:{}", target.host, target.port));
    }
    if target.host.is_empty() {
        return Err(ConnectError::InvalidTarget);
    }
    Ok(format!("{}:{}", target.host, target.port))
}

// ---------------------------------------------------------------------------
// Tests (config-shape validation; no network required)
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn target() -> TargetSpec {
        TargetSpec {
            host: "127.0.0.1".to_owned(),
            port: 80,
        }
    }

    fn hy2_json(extra: serde_json::Value) -> serde_json::Value {
        let mut map = serde_json::Map::new();
        map.insert("password".into(), json!("test-password"));
        map.insert("server".into(), json!("node.example"));
        map.insert("port".into(), json!(443));
        if let serde_json::Value::Object(extra_map) = extra {
            for (k, v) in extra_map {
                map.insert(k, v);
            }
        }
        serde_json::Value::Object(map)
    }

    #[test]
    fn minimal_spec_parses() {
        let spec = Hysteria2NodeSpec::from_proxy_json(&hy2_json(json!({})), target()).expect("ok");
        assert_eq!(spec.server, "node.example");
        assert_eq!(spec.port, 443);
        assert!(spec.server_name.is_none());
        assert_eq!(spec.obfs, ObfsConfig::None);
        assert!(spec.handshake_timeout.is_none());
    }

    #[test]
    fn sni_maps_to_server_name() {
        let spec = Hysteria2NodeSpec::from_proxy_json(
            &hy2_json(json!({ "sni": "cdn.example" })),
            target(),
        )
        .expect("ok");
        assert_eq!(spec.server_name.as_deref(), Some("cdn.example"));
        // Empty sni = absent (Mihomo semantics: fallback to server).
        let spec = Hysteria2NodeSpec::from_proxy_json(&hy2_json(json!({ "sni": "" })), target())
            .expect("ok");
        assert!(spec.server_name.is_none());
    }

    #[test]
    fn password_required_nonempty() {
        let err =
            Hysteria2NodeSpec::from_proxy_json(&json!({ "server": "n", "port": 443 }), target())
                .unwrap_err();
        assert!(matches!(err, ConnectError::MissingField(_)));
        let err =
            Hysteria2NodeSpec::from_proxy_json(&hy2_json(json!({ "password": "" })), target())
                .unwrap_err();
        assert!(matches!(err, ConnectError::InvalidField(_)));
    }

    #[test]
    fn obfs_salamander_mapping() {
        let spec = Hysteria2NodeSpec::from_proxy_json(
            &hy2_json(json!({ "obfs": "salamander", "obfs-password": "obfs-psk" })),
            target(),
        )
        .expect("ok");
        assert_eq!(
            spec.obfs,
            ObfsConfig::Salamander {
                password: "obfs-psk".to_owned()
            }
        );
        // Missing obfs password (Mihomo "missing obfs password").
        let err = Hysteria2NodeSpec::from_proxy_json(
            &hy2_json(json!({ "obfs": "salamander" })),
            target(),
        )
        .unwrap_err();
        assert!(matches!(err, ConnectError::MissingField(_)));
        // Empty obfs password fails closed.
        let err = Hysteria2NodeSpec::from_proxy_json(
            &hy2_json(json!({ "obfs": "salamander", "obfs-password": "" })),
            target(),
        )
        .unwrap_err();
        assert!(matches!(err, ConnectError::InvalidField(_)));
    }

    #[test]
    fn obfs_gecko_mapping() {
        let spec = Hysteria2NodeSpec::from_proxy_json(
            &hy2_json(json!({
                "obfs": "gecko",
                "obfs-password": "obfs-psk",
                "obfs-min-packet-size": 200,
                "obfs-max-packet-size": 1400
            })),
            target(),
        )
        .expect("ok");
        assert_eq!(
            spec.obfs,
            ObfsConfig::Gecko {
                password: "obfs-psk".to_owned(),
                min_packet_size: 200,
                max_packet_size: 1400,
            }
        );
        // Sizes absent/0 → crate defaults (0).
        let spec = Hysteria2NodeSpec::from_proxy_json(
            &hy2_json(json!({ "obfs": "gecko", "obfs-password": "p" })),
            target(),
        )
        .expect("ok");
        assert_eq!(
            spec.obfs,
            ObfsConfig::Gecko {
                password: "p".to_owned(),
                min_packet_size: 0,
                max_packet_size: 0,
            }
        );
        // Negative size fails closed.
        let err = Hysteria2NodeSpec::from_proxy_json(
            &hy2_json(json!({
                "obfs": "gecko", "obfs-password": "p", "obfs-min-packet-size": -1
            })),
            target(),
        )
        .unwrap_err();
        assert!(matches!(err, ConnectError::InvalidField(_)));
    }

    #[test]
    fn obfs_unknown_type_rejected() {
        let err = Hysteria2NodeSpec::from_proxy_json(
            &hy2_json(json!({ "obfs": "xor", "obfs-password": "p" })),
            target(),
        )
        .unwrap_err();
        assert!(matches!(err, ConnectError::InvalidField(_)));
        // Empty obfs type = none, password not required.
        let spec = Hysteria2NodeSpec::from_proxy_json(&hy2_json(json!({ "obfs": "" })), target())
            .expect("ok");
        assert_eq!(spec.obfs, ObfsConfig::None);
    }

    #[test]
    fn handshake_timeout_mapping() {
        let spec = Hysteria2NodeSpec::from_proxy_json(
            &hy2_json(json!({ "handshake-timeout": 15 })),
            target(),
        )
        .expect("ok");
        assert_eq!(spec.handshake_timeout, Some(Duration::from_secs(15)));
        // 0 = Mihomo Go zero value → crate default.
        let spec = Hysteria2NodeSpec::from_proxy_json(
            &hy2_json(json!({ "handshake-timeout": 0 })),
            target(),
        )
        .expect("ok");
        assert!(spec.handshake_timeout.is_none());
        // Negative fails closed.
        let err = Hysteria2NodeSpec::from_proxy_json(
            &hy2_json(json!({ "handshake-timeout": -5 })),
            target(),
        )
        .unwrap_err();
        assert!(matches!(err, ConnectError::InvalidField(_)));
    }

    #[test]
    fn tls_plaintext_rejected() {
        let err = Hysteria2NodeSpec::from_proxy_json(&hy2_json(json!({ "tls": false })), target())
            .unwrap_err();
        assert!(matches!(err, ConnectError::Unsupported(_)));
        // Absent tls is fine (QUIC TLS is inherent).
        Hysteria2NodeSpec::from_proxy_json(&hy2_json(json!({})), target()).expect("ok");
        // Non-bool tls fails closed (no silent type downgrade).
        let err =
            Hysteria2NodeSpec::from_proxy_json(&hy2_json(json!({ "tls": "false" })), target())
                .unwrap_err();
        assert!(matches!(err, ConnectError::InvalidField(_)));
    }

    #[test]
    fn unsupported_features_rejected() {
        // Port hopping (срез A4.2 — в работе).
        for field in ["ports", "hop-interval"] {
            let err = Hysteria2NodeSpec::from_proxy_json(
                &hy2_json(json!({ field: "20000-30000" })),
                target(),
            )
            .unwrap_err();
            assert!(matches!(err, ConnectError::Unsupported(_)), "{field}");
        }
        // A4.1 поля (up/down/cwnd/bbr-profile/udp-mtu/quic-окна) БОЛЬШЕ
        // не отклоняются — парсятся (см. a41_* тесты).
        // Addon blocks (Mihomo `enable`-keyed gate).
        let err = Hysteria2NodeSpec::from_proxy_json(
            &hy2_json(json!({ "realm-opts": { "enable": true } })),
            target(),
        )
        .unwrap_err();
        assert!(matches!(err, ConnectError::Unsupported(_)));
        let err = Hysteria2NodeSpec::from_proxy_json(
            &hy2_json(json!({ "ech-opts": { "enable": true, "config": "abc" } })),
            target(),
        )
        .unwrap_err();
        assert!(matches!(err, ConnectError::Unsupported(_)));
        // Inert addon blocks pass: `enable: false`, empty objects, absent.
        Hysteria2NodeSpec::from_proxy_json(
            &hy2_json(json!({ "realm-opts": { "enable": false }, "ech-opts": {} })),
            target(),
        )
        .expect("inert addons");
        // A null addon block is inert (Mihomo zero-value struct).
        Hysteria2NodeSpec::from_proxy_json(&hy2_json(json!({ "realm-opts": null })), target())
            .expect("null addon");
        // Non-bool `enable` fails closed.
        let err = Hysteria2NodeSpec::from_proxy_json(
            &hy2_json(json!({ "ech-opts": { "enable": "true" } })),
            target(),
        )
        .unwrap_err();
        assert!(matches!(err, ConnectError::InvalidField(_)));
    }

    // --- A4.1: StringToBps parity + парсинг полей ---

    /// Оракул-векторы Go-референса (запиненная ревизия `af0c8cd6`,
    /// `common/utils/mbps.go`; прогон — Temp\opencode\bps_oracle):
    /// точный паритет всех ветвей, включая клампинг ParseUint,
    /// Atoi-ветку, регекс-классы и переполнение с wrapping.
    #[test]
    fn string_to_bps_oracle_vectors() {
        const VECTORS: &[(&str, u64)] = &[
            ("", 0),
            ("0", 0),
            ("1", 125_000),
            ("5", 625_000),
            ("100", 12_500_000),
            ("1000000", 125_000_000_000),
            ("+5", 625_000),
            ("-5", 0),
            (" 5", 0),
            ("5 ", 0),
            ("+0", 0),
            ("-0", 0),
            ("9223372036854775807", 2_305_843_009_213_568_952),
            ("9223372036854775808", 0),
            ("-9223372036854775808", 0),
            ("99999999999999999999", 0),
            ("1 Kbps", 125),
            ("1 kbps", 0),
            ("1KBps", 1000),
            ("1kBps", 0),
            ("1 Mbps", 125_000),
            ("1mbps", 0),
            ("1Mbps", 125_000),
            ("1MBps", 1_000_000),
            ("100 Mbps", 12_500_000),
            ("100  Mbps", 12_500_000),
            ("100\tMbps", 12_500_000),
            ("1 Gbps", 125_000_000),
            ("1gbps", 0),
            ("1GBps", 1_000_000_000),
            ("1 Tbps", 125_000_000_000),
            ("1Tbps", 125_000_000_000),
            ("1TBps", 1_000_000_000_000),
            ("1 bps", 0),
            ("1 Bps", 1),
            ("1bps", 0),
            ("1Bps", 1),
            ("100 bps", 12),
            ("1024 bps", 128),
            ("1025 bps", 128),
            ("12 bps", 1),
            ("100 Bps", 100),
            ("1025 Bps", 1025),
            ("1.5 Mbps", 0),
            ("10e3 Mbps", 0),
            ("1Xbps", 0),
            ("1 Mps", 0),
            ("1 mbps", 0),
            ("mbps", 0),
            ("100 M bps", 0),
            ("100Mbps!", 0),
            ("!100Mbps", 0),
            ("100 MBp s", 0),
            ("1e3", 0),
            ("18446744073709551615 bps", 2_305_843_009_213_693_951),
            ("18446744073709551615 Bps", 18_446_744_073_709_551_615),
            ("18446744073709551615 Kbps", 2_305_843_009_213_693_827),
            ("99999999999999999999 Kbps", 2_305_843_009_213_693_827),
            ("10000000000000000 Kbps", 1_250_000_000_000_000_000),
            ("1000000 Tbps", 125_000_000_000_000_000),
        ];
        for (input, expected) in VECTORS {
            assert_eq!(string_to_bps(input), *expected, "input={input:?}");
        }
    }

    #[test]
    fn a41_bandwidth_fields_parse() {
        let spec = Hysteria2NodeSpec::from_proxy_json(
            &hy2_json(json!({ "up": "100 Mbps", "down": "10 Mbps" })),
            target(),
        )
        .expect("ok");
        assert_eq!(spec.up_bps, 12_500_000);
        assert_eq!(spec.down_bps, 1_250_000);
        // absent/пусто/невалид → 0 («не задано» — семантика референса).
        let spec = Hysteria2NodeSpec::from_proxy_json(
            &hy2_json(json!({ "up": "", "down": "nonsense" })),
            target(),
        )
        .expect("ok");
        assert_eq!(spec.up_bps, 0);
        assert_eq!(spec.down_bps, 0);
        // Число в строковом поле (Go `string` декод mihomo отвергает) —
        // fail-closed.
        let err = Hysteria2NodeSpec::from_proxy_json(&hy2_json(json!({ "up": 100 })), target())
            .unwrap_err();
        assert!(matches!(err, ConnectError::InvalidField(_)));
    }

    #[test]
    fn a41_bbr_tuning_fields_parse() {
        let spec = Hysteria2NodeSpec::from_proxy_json(
            &hy2_json(json!({ "cwnd": 64, "bbr-profile": "aggressive" })),
            target(),
        )
        .expect("ok");
        assert_eq!(spec.cwnd_packets, Some(64));
        assert_eq!(spec.bbr_profile.as_deref(), Some("aggressive"));
        // 0/absent → None (крейтовый дефолт 32 = паритет Mihomo 0→32).
        let spec = Hysteria2NodeSpec::from_proxy_json(&hy2_json(json!({ "cwnd": 0 })), target())
            .expect("ok");
        assert_eq!(spec.cwnd_packets, None);
        // Неизвестный профиль принимается (референс `configForProfile`
        // default-ветка = standard); инертен в нашем стеке (док модуля).
        let spec = Hysteria2NodeSpec::from_proxy_json(
            &hy2_json(json!({ "bbr-profile": "experimental-xyz" })),
            target(),
        )
        .expect("ok");
        assert_eq!(spec.bbr_profile.as_deref(), Some("experimental-xyz"));
        // Отрицательный cwnd / не-строковый профиль — fail-closed.
        let err = Hysteria2NodeSpec::from_proxy_json(&hy2_json(json!({ "cwnd": -1 })), target())
            .unwrap_err();
        assert!(matches!(err, ConnectError::InvalidField(_)));
        let err =
            Hysteria2NodeSpec::from_proxy_json(&hy2_json(json!({ "bbr-profile": 64 })), target())
                .unwrap_err();
        assert!(matches!(err, ConnectError::InvalidField(_)));
    }

    #[test]
    fn a41_udp_mtu_and_windows_parse() {
        let spec = Hysteria2NodeSpec::from_proxy_json(
            &hy2_json(json!({
                "udp-mtu": 1400,
                "initial-stream-receive-window": 1048576,
                "max-stream-receive-window": 8388608,
                "initial-connection-receive-window": 2097152,
                "max-connection-receive-window": 20971520
            })),
            target(),
        )
        .expect("ok");
        assert_eq!(spec.udp_mtu, Some(1400));
        // Маппинг: max первым (quinn — одно значение на окно).
        assert_eq!(spec.stream_receive_window, Some(8_388_608));
        assert_eq!(spec.connection_receive_window, Some(20_971_520));
        // Только initial → он.
        let spec = Hysteria2NodeSpec::from_proxy_json(
            &hy2_json(json!({ "initial-stream-receive-window": 4194304 })),
            target(),
        )
        .expect("ok");
        assert_eq!(spec.stream_receive_window, Some(4_194_304));
        // Все нули/absent → None (дефолт quinn).
        let spec = Hysteria2NodeSpec::from_proxy_json(
            &hy2_json(json!({ "udp-mtu": 0, "max-stream-receive-window": 0 })),
            target(),
        )
        .expect("ok");
        assert_eq!(spec.udp_mtu, None);
        assert_eq!(spec.stream_receive_window, None);
        // Отрицательные / не-числовые — fail-closed.
        let err = Hysteria2NodeSpec::from_proxy_json(&hy2_json(json!({ "udp-mtu": -1 })), target())
            .unwrap_err();
        assert!(matches!(err, ConnectError::InvalidField(_)));
        let err = Hysteria2NodeSpec::from_proxy_json(
            &hy2_json(json!({ "max-stream-receive-window": "8388608" })),
            target(),
        )
        .unwrap_err();
        assert!(matches!(err, ConnectError::InvalidField(_)));
    }

    #[test]
    fn a41_connect_options_wiring() {
        let spec = Hysteria2NodeSpec::from_proxy_json(
            &hy2_json(json!({
                "up": "100 Mbps",
                "down": "50 Mbps",
                "cwnd": 48,
                "bbr-profile": "conservative",
                "udp-mtu": 1197,
                "max-stream-receive-window": 8388608,
                "max-connection-receive-window": 20971520
            })),
            target(),
        )
        .expect("ok");
        let opts = spec.connect_options();
        // up → brutal TX (референс SendBPS); down → Hysteria-CC-RX.
        assert_eq!(opts.cc.max_tx, 12_500_000);
        assert_eq!(opts.client_rx, 6_250_000);
        assert_eq!(opts.cc.cwnd_packets, Some(48));
        assert_eq!(opts.udp_mtu, Some(1197));
        assert_eq!(opts.stream_receive_window, Some(8_388_608));
        assert_eq!(opts.connection_receive_window, Some(20_971_520));
        // Дефолты: 0/absent → нули/None ( крейт применяет свои дефолты).
        let spec = Hysteria2NodeSpec::from_proxy_json(&hy2_json(json!({})), target()).expect("ok");
        let opts = spec.connect_options();
        assert_eq!(opts.cc.max_tx, 0);
        assert_eq!(opts.client_rx, 0);
        assert_eq!(opts.cc.cwnd_packets, None);
        assert_eq!(opts.udp_mtu, None);
        assert_eq!(opts.stream_receive_window, None);
        assert_eq!(opts.connection_receive_window, None);
    }

    #[test]
    fn debug_redacts_secrets() {
        let spec = Hysteria2NodeSpec::from_proxy_json(
            &hy2_json(json!({ "obfs": "salamander", "obfs-password": "obfs-psk-secret" })),
            target(),
        )
        .expect("ok");
        let dbg = format!("{spec:?}");
        assert!(
            !dbg.contains("test-password"),
            "spec debug must redact the auth password: {dbg}"
        );
        assert!(
            !dbg.contains("obfs-psk-secret"),
            "spec debug must redact the obfs password: {dbg}"
        );
    }

    #[test]
    fn target_addr_brackets_ipv6() {
        let v6 = TargetSpec {
            host: "::1".to_owned(),
            port: 443,
        };
        assert_eq!(hysteria2_target_addr(&v6).unwrap(), "[::1]:443");
        let v4 = TargetSpec {
            host: "127.0.0.1".to_owned(),
            port: 80,
        };
        assert_eq!(hysteria2_target_addr(&v4).unwrap(), "127.0.0.1:80");
        let domain = TargetSpec {
            host: "example.com".to_owned(),
            port: 443,
        };
        assert_eq!(hysteria2_target_addr(&domain).unwrap(), "example.com:443");
        let empty = TargetSpec {
            host: String::new(),
            port: 80,
        };
        assert!(matches!(
            hysteria2_target_addr(&empty),
            Err(ConnectError::InvalidTarget)
        ));
    }
}
