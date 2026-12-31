//! AnyTLS node dispatch slice (PROTO-02, P1 slice F remainder).
//!
//! Wires the proven [`aeris_anytls`] crate — which owns the full transport
//! stack (TCP + TLS rustls + framing v1/v2 + sha256 auth + multiplexer +
//! idle session pool + UoT UDP) — into the connect layer:
//! `AnytlsNodeSpec` (fail-closed field parsing from one decoded
//! `proxies[]` JSON value) → DNS resolve → crate `connect` (lazy pool,
//! no network I/O) → typed tunnels (TCP stream / UoT UDP stream).
//!
//! Unlike the Trojan/VMess/ss2022 slices the dispatcher performs NO TLS
//! upgrade itself: the crate owns the whole stack (the TLS session and
//! the auth buffer ride below the dispatcher). The dispatcher's role is
//! node configuration (Mihomo fields → crate options), DNS resolution,
//! error mapping and session lifecycle.
//!
//! # Transport surface (slice F remainder)
//!
//! Proven and served here:
//!
//! * **Connect** — [`connect_anytls`] resolves the node server and calls
//!   the crate `connect` (spawns the pool supervisor; NO network I/O —
//!   TCP+TLS+auth happen at the first stream creation).
//!   Documented deviation from the hy2/tuic slices: the crate client is
//!   bound to ONE `server_addr` for its lifetime (lazy pool), so
//!   cross-address iteration is impossible without a probe dial — the
//!   FIRST resolved address is used (resolver order). Transport errors
//!   surface at the first [`connect_anytls_tcp`] instead (mapped,
//!   authoritative).
//! * **TCP tunnel** — [`connect_anytls_tcp`] = connect + `create_stream`
//!   (SYN/SYN-ACK handshake → multiplexed session from the pool), wrapped
//!   in [`AnytlsTcpTunnel`]. The client owns the pool and MUST outlive
//!   every stream derived from it — the wrapper enforces that ownership.
//! * **UDP (UoT)** — [`connect_anytls_udp`] requires the node's `udp`
//!   flag (unlike hy2/tuic, Mihomo does NOT hardcode `UDP: true` on
//!   anytls cards — `af0c8cd6` `NewAnyTLS` passes `option.UDP`; the gate
//!   mirrors Mihomo `ResolveUDP`). The stream speaks UoT (UDP-over-TCP,
//!   `uot.NewLazyConn` equivalent in-crate): per-datagram addressing,
//!   payload ≤ u16 (mihomo frame ceiling).
//!
//! Fail-closed on everything else (Mihomo `AnyTLSOption` @ `af0c8cd6`):
//!
//! * Mihomo-only add-ons — `shadow-tls-opts`, `restls-opts`, `jls-opts`
//!   (content-keyed gates: active when any field holds a non-empty
//!   string / non-zero int) → [`ConnectError::Unsupported`] when active
//!   (trojan add-on precedent; PARITY §2: JLS/ReTLS/TLS-Mirror —
//!   D-34 monitoring). Mihomo отвергает взаимоисключающие комбинации
//!   этих режимов (`anytls.go:140-152`) — этот факт важен только для
//!   будущей реализации: reject здесь срабатывает ДО взаимоисключения.
//! * `tls: false` — TLS is inherent to the protocol →
//!   [`ConnectError::Unsupported`] (Trojan precedent; Mihomo carries no
//!   `tls` field for anytls — the contradiction is rejected, not ignored).
//! * TLS trust/profile fields (`skip-cert-verify`, `fingerprint`,
//!   `certificate`, `private-key`, `name-cert-verify`,
//!   `client-fingerprint`) — not consumed: the TLS configuration comes
//!   from the caller (`Arc<ClientConfig>`, Trojan/VMess precedent;
//!   `tuic.rs` — тот же подход); aeris-config shape-checks them; прод-
//!   путь [`anytls_client_tls`] принимает браузерный профиль
//!   (маппинг `client-fingerprint` → профиль — забота вызывающей
//!   стороны, прецедент A4.4/A5). BaseOption-поля диалера (tfo/mptcp/
//!   interface/routing-mark/ip-version/dialer-proxy) — уровень ядра
//!   (этапы 8/11), диспетчер не парсит (прецедент tuic).
//!
//! # Mihomo field mapping (AnyTLSOption, af0c8cd6)
//!
//! * `password` → the auth password (sha256 on the wire; secret — never
//!   logged, Debug redacted). Required non-empty (the crate validates;
//!   an empty password is a misconfiguration signal — Trojan precedent).
//! * `server` / `port` → node identity (re-checked here; aeris-config
//!   validated the shape).
//! * `sni` → TLS SNI / certificate name (empty/absent → `server`, Mihomo
//!   semantics: `tlsConfig.Host = sni ?: server`).
//! * `udp` → the UDP gate (strict bool; absent = false — Mihomo yaml
//!   zero value; `ResolveUDP` rejects associations without it).
//! * `client-metadata` → the Settings-frame client metadata (Mihomo
//!   passes the string as-is; empty/absent = crate default "").
//! * `idle-session-check-interval` / `idle-session-timeout` (int SECONDS)
//!   → pool intervals; absent/0 → crate default (30s after the Mihomo
//!   `<= 5s → 30s` normalization, which the crate applies at connect);
//!   small positive values pass through and the crate normalizes them
//!   (Mihomo parity); negative/float → [`ConnectError::InvalidField`].
//! * `min-idle-session` (int) → the pool retention floor (absent → 0;
//!   negative → [`ConnectError::InvalidField`], the crate rejects it).
//! * `disable-reuse` → per-association sessions (strict bool).
//! * `alpn` (string array) → `ConnectOptions::alpn`; absent/null → the
//!   crate default (empty list = no ALPN extension — AnyTLS is plain TLS
//!   over TCP, ALPN optional, unlike TUIC/h3).
//! * `ech-opts` (A6, D-A6-1; mihomo `ECHOpts` — та же структура, что
//!   у hy2/tuic) → [`AnytlsNodeSpec::ech`] через общий
//!   [`crate::ech::parse_ech`] (enable-гейт; base64-декод ПРИ ПАРСИНГЕ;
//!   `query-server-name` — перекрытие имени DNS-вопроса); ECH входит в
//!   TLS-конструкцию ([`anytls_client_tls`], НА БИЛД-ТАЙМЕ — форк
//!   `with_ech`, TLS 1.3-only автоматически). AnyTLS БЕЗ `disable-sni`
//!   (нет такого поля в mihomo `AnyTLSOption` — проще среза tuic).
//!
//! # Secret hygiene
//!
//! The auth password is secret material: it is parsed and used but never
//! logged and never included in error diagnostics (AGENTS §2,
//! SPECIFICATION §7; only field paths appear in errors; the spec `Debug`
//! is redacted).
//!
//! [`connect_anytls_tcp`]: crate::anytls::connect_anytls_tcp

use std::net::Ipv6Addr;
use std::sync::Arc;
use std::time::Duration;

use aeris_anytls::{AnytlsClient, ConnectOptions};
use rustls::ClientConfig;

use crate::ech::EchSpec;
use crate::{ConnectError, TargetSpec};

// ---------------------------------------------------------------------------
// Node spec
// ---------------------------------------------------------------------------

/// A typed description of one AnyTLS proxy node, sufficient to establish
/// a connection and tunnels. Built from validated config by the caller;
/// this layer does not re-validate the config schema (that is
/// `aeris-config`'s job) but re-checks field shapes fail-closed (defence
/// in depth, `TrojanNodeSpec` precedent).
#[derive(Clone)]
pub struct AnytlsNodeSpec {
    /// Auth password (secret; never surfaced in diagnostics).
    password: String,
    /// Node server host: an IPv4/IPv6 literal or a domain resolved at
    /// connect.
    pub server: String,
    /// Node server port.
    pub port: u16,
    /// TLS SNI / certificate name (Mihomo `sni`). `None` (or empty)
    /// defaults to [`Self::server`] (Mihomo semantics).
    pub server_name: Option<String>,
    /// `udp`: the node accepts UoT UDP associations (real Mihomo yaml
    /// flag — unlike hy2/tuic).
    pub udp: bool,
    /// Settings-frame client metadata (Mihomo `client-metadata`). `None`
    /// → the crate default (empty string).
    pub client_metadata: Option<String>,
    /// Pool idle-session check interval (Mihomo `idle-session-check-
    /// interval` seconds). `None` → crate default (30s normalized).
    pub idle_session_check_interval: Option<Duration>,
    /// Pool idle-session lifetime (Mihomo `idle-session-timeout`
    /// seconds). `None` → crate default (30s normalized).
    pub idle_session_timeout: Option<Duration>,
    /// Pool retention floor (Mihomo `min-idle-session`). `None` → 0.
    pub min_idle_session: Option<i64>,
    /// Disable session reuse (Mihomo `disable-reuse`): every association
    /// gets a fresh session.
    pub disable_reuse: bool,
    /// TLS ALPN protocols (Mihomo `alpn`). `None` → the crate default
    /// (empty list = no ALPN extension).
    pub alpn: Option<Vec<String>>,
    /// `ech-opts` (A6, D-A6-1): общий [`crate::ech`] парсер (паритет
    /// A4.4/A5); ECH входит в TLS-конструкцию ([`anytls_client_tls`],
    /// билд-тайм). AnyTLS без `disable-sni` — проще среза tuic.
    pub ech: Option<EchSpec>,
    /// TLS-trust поля верхнего уровня (срез 12-40b, дефект C6 —
    /// паритет mihomo `component/ca`): `skip-cert-verify`/
    /// `fingerprint`/`name-cert-verify`/`certificate`/`private-key`
    /// ([`crate::tls_trust`]). Инертны при отсутствии — исторический
    /// путь ([`anytls_client_tls`]). `Debug` редуцирует mTLS-пару.
    pub trust: crate::tls_trust::TrustFields,
    /// Нодные диал-опции (C7, срез 12-40c): пять ключей `BasicOption`
    /// (mihomo `adapter/outbound/base.go:193-207`) — парсинг слабых форм
    /// эталона; матрица консумпции — в [`crate::basic_dial`] (QUIC-
    /// поверхность: `ip-version` — фильтр резолва; `interface-name` —
    /// документированный разрыв C7).
    pub dial: crate::basic_dial::DialOptions,
    /// Destination requested through the proxy.
    pub target: TargetSpec,
}

impl std::fmt::Debug for AnytlsNodeSpec {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        // Redacted: the auth password is secret material (AGENTS §2).
        f.debug_struct("AnytlsNodeSpec")
            .field("password", &"<redacted>")
            .field("server", &self.server)
            .field("port", &self.port)
            .field("server_name", &self.server_name)
            .field("udp", &self.udp)
            .field("client_metadata", &self.client_metadata)
            .field(
                "idle_session_check_interval",
                &self.idle_session_check_interval,
            )
            .field("idle_session_timeout", &self.idle_session_timeout)
            .field("min_idle_session", &self.min_idle_session)
            .field("disable_reuse", &self.disable_reuse)
            .field("alpn", &self.alpn)
            // EchSpec сам печатает длину ECHConfigList вместо байтов
            // (публичные данные DNS-зоны, объёмные — гигиена §2).
            .field("ech", &self.ech)
            // TrustFields сам печатает наличия (СЕКРЕТ — §2: mTLS-ключ).
            .field("trust", &self.trust)
            .field("dial", &self.dial)
            .field("target", &self.target)
            .finish()
    }
}

impl AnytlsNodeSpec {
    /// Build an [`AnytlsNodeSpec`] from one already-decoded `proxies[]`
    /// JSON value (as exposed by `aeris-config::ConfigDocument::proxies`).
    /// The destination `target` is supplied by the caller — routing is a
    /// separate concern from node identity.
    ///
    /// Fail-closed on this slice's scope (see the module docs): a
    /// missing/empty `password`, an active add-on block the crate cannot
    /// serve (shadow-tls/restls/jls), or `tls: false` are rejected
    /// rather than silently downgraded. (`ech-opts` активный блок НЕ
    /// отклоняется — общий парсер `crate::ech` консумируется в
    /// [`anytls_client_tls`]; прецедент A5 tuic].)
    pub fn from_proxy_json(
        value: &serde_json::Value,
        target: TargetSpec,
    ) -> Result<Self, ConnectError> {
        let obj = value
            .as_object()
            .ok_or(ConnectError::MissingField("proxies[]"))?;

        // Password: required non-empty string (the auth credential; the
        // crate validates it too — reject at parse time as a
        // misconfiguration signal, Trojan precedent).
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

        // SNI (Mihomo: tlsConfig.Host = sni, fallback server; empty = absent).
        let server_name = crate::optional_nonempty_str(obj, "sni", "proxies[].sni")?;

        // UDP gate (real Mihomo flag; strict bool, absent = false).
        let udp = bool_field(obj, "udp", "proxies[].udp")?;

        // Client metadata (Mihomo passes the string as-is).
        let client_metadata =
            crate::optional_nonempty_str(obj, "client-metadata", "proxies[].client-metadata")?;

        // Pool intervals (int seconds): absent/0 → crate default (the
        // crate normalizes <= 5s → 30s at connect — Mihomo parity).
        let idle_session_check_interval = positive_seconds(
            obj,
            "idle-session-check-interval",
            "proxies[].idle-session-check-interval",
        )?
        .map(Duration::from_secs);
        let idle_session_timeout = positive_seconds(
            obj,
            "idle-session-timeout",
            "proxies[].idle-session-timeout",
        )?
        .map(Duration::from_secs);

        // Pool retention floor (int; negative fails closed — the crate
        // rejects it too).
        let min_idle_session = nonneg_i64(obj, "min-idle-session", "proxies[].min-idle-session")?;

        // Reuse toggle (strict bool).
        let disable_reuse = bool_field(obj, "disable-reuse", "proxies[].disable-reuse")?;

        // ALPN (absent → crate default; empty array = present).
        let alpn = crate::optional_str_array(obj, "alpn", "proxies[].alpn")?;

        // ech-opts (A6, D-A6-1): общий парсер (паритет A4.4/A5) —
        // активный блок больше НЕ отклоняется (прецедент A5 tuic).
        let ech = crate::ech::parse_ech(obj)?;

        // C6 (срез 12-40b): TLS-trust поля верхнего уровня (паритет
        // `GetTLSConfig`; шейп/загрузка пары — на разборе, как у
        // референса).
        let trust = crate::tls_trust::TrustFields::parse(obj)?;
        // C7 12-40c: нодный BasicOption (пять ключей диал-опций — слабые
        // формы эталона; матрица консумпции — [`crate::basic_dial`]).
        let dial = crate::basic_dial::DialOptions::from_proxy(obj)?;

        // Feature requests the crate cannot honour (fail-closed, module docs).
        reject_unsupported(obj)?;

        // TLS: inherent to the protocol; plaintext is a contradiction
        // (Trojan precedent). Raw-value match: a non-bool `tls` fails
        // closed (no silent type downgrade).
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
            udp,
            client_metadata,
            idle_session_check_interval,
            idle_session_timeout,
            min_idle_session,
            disable_reuse,
            alpn,
            ech,
            trust,
            dial,
            target,
        })
    }

    /// The crate connect options (SNI fallback = server, Mihomo
    /// semantics). The spec parser already validated the password, so
    /// construction cannot fail in practice; the error path stays mapped
    /// for defence in depth.
    pub(crate) fn connect_options(&self) -> Result<ConnectOptions, ConnectError> {
        let mut opts = ConnectOptions::new(
            self.server_name
                .clone()
                .unwrap_or_else(|| self.server.clone()),
            self.password.clone(),
        )
        .map_err(ConnectError::Anytls)?;
        if let Some(md) = &self.client_metadata {
            opts = opts.with_client_metadata(md.clone());
        }
        if let Some(alpn) = &self.alpn {
            opts = opts.with_alpn(alpn.clone());
        }
        // Pool fields: pointwise — absent keeps the crate default (the
        // crate normalizes <= 5s → 30s inside `connect`, Mihomo parity).
        if let Some(v) = self.idle_session_check_interval {
            opts.idle_session_check_interval = v;
        }
        if let Some(v) = self.idle_session_timeout {
            opts.idle_session_timeout = v;
        }
        if let Some(v) = self.min_idle_session {
            opts.min_idle_session = v;
        }
        if self.disable_reuse {
            opts.disable_reuse = true;
        }
        Ok(opts)
    }

    /// Активны ли TLS-переопределения узла (M-16г — паритет-программа:
    /// публичный гейт для вызывающей стороны, прецедент
    /// [`crate::vmess::VmessNodeSpec::tls_overrides_active`] — решение
    /// владельца 31.12): НЕактивный набор = общий TLS-конфиг
    /// вызывающей стороны — нулевое изменение поведения; активный —
    /// пер-нода конфиг [`anytls_client_tls`]. AnyTLS БЕЗ
    /// shadow-tls-колонки (`shadow-tls-opts` → `Unsupported` на разборе
    /// — строже взаимного отказа mihomo; PARITY §2: D-34 мониторинг).
    /// REALITY у AnyTLS НЕТ — исключение REALITY-композиции
    /// (прецедент C6) неприменимо.
    #[must_use]
    pub fn tls_overrides_active(&self) -> bool {
        self.ech.is_some() || self.trust.is_active()
    }
}

// ---------------------------------------------------------------------------
// Config-shape helpers (static diagnostic paths — ConnectError discipline)
// ---------------------------------------------------------------------------

/// Strict bool field: absent/null → false; present must be a JSON bool
/// (defence in depth over the aeris-config shape check).
fn bool_field(
    obj: &serde_json::Map<String, serde_json::Value>,
    key: &str,
    path: &'static str,
) -> Result<bool, ConnectError> {
    match obj.get(key) {
        None | Some(serde_json::Value::Null) => Ok(false),
        Some(serde_json::Value::Bool(b)) => Ok(*b),
        Some(_) => Err(ConnectError::InvalidField(path)),
    }
}

/// Optional positive integer field (seconds): absent/null/0 → `None`
/// (Mihomo Go zero value = default after normalization); positive → the
/// value; negative/float/non-integer → [`ConnectError::InvalidField`] at
/// `path`.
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

/// Optional non-negative integer field: absent/null → `None` (crate
/// default); non-negative → the value as `i64`; negative/float/overflow
/// → [`ConnectError::InvalidField`] at `path`.
fn nonneg_i64(
    obj: &serde_json::Map<String, serde_json::Value>,
    key: &str,
    path: &'static str,
) -> Result<Option<i64>, ConnectError> {
    match obj.get(key) {
        None | Some(serde_json::Value::Null) => Ok(None),
        Some(serde_json::Value::Number(n)) => match n.as_i64() {
            Some(v) if v >= 0 => Ok(Some(v)),
            Some(_) => Err(ConnectError::InvalidField(path)),
            None => Err(ConnectError::InvalidField(path)),
        },
        Some(_) => Err(ConnectError::InvalidField(path)),
    }
}

/// Reject feature requests the crate cannot honour (fail-closed, module
/// docs). Inert values (absent/null/empty content/disabled addon blocks)
/// pass. Field paths are static literals (`ConnectError` discipline).
///
/// A6 (D-A6-1): `ech-opts` УБРАН из списка — активный блок парсится
/// ([`crate::ech::parse_ech`]) и обслуживается прод-путём
/// [`anytls_client_tls`] (прецедент A5 tuic). `shadow-tls-opts`/
/// `restls-opts`/`jls-opts` остаются `Unsupported` (PARITY §2: D-34
/// мониторинг; прецедент trojan — P2 остаток).
fn reject_unsupported(
    obj: &serde_json::Map<String, serde_json::Value>,
) -> Result<(), ConnectError> {
    // Content-keyed add-on blocks (Mihomo zero-value gates @ af0c8cd6).
    for (key, msg, type_path) in [
        (
            "shadow-tls-opts",
            "shadow-tls-opts",
            "proxies[].shadow-tls-opts",
        ),
        ("restls-opts", "restls-opts", "proxies[].restls-opts"),
        ("jls-opts", "jls-opts", "proxies[].jls-opts"),
    ] {
        if crate::content_gated(obj, key, type_path)? {
            return Err(ConnectError::Unsupported(msg));
        }
    }
    Ok(())
}

// ---------------------------------------------------------------------------
// Connect paths (the crate owns the transport; dispatch owns config+DNS)
// ---------------------------------------------------------------------------

/// Establish an AnyTLS client (session pool) for `spec` using the
/// caller-supplied TLS configuration `tls`.
///
/// The crate `connect` performs NO network I/O (lazy pool: TCP+TLS+auth
/// happen at the first stream creation), so errors here are config-class
/// only. Documented deviation from the hy2/tuic slices: the client is
/// bound to ONE server address — the FIRST resolved address is used
/// (resolver order); cross-address iteration is impossible without a
/// probe dial (module docs).
pub async fn connect_anytls(
    spec: &AnytlsNodeSpec,
    tls: Arc<ClientConfig>,
    node_resolver: Option<&crate::NodeResolver>,
) -> Result<AnytlsClient, ConnectError> {
    let opts = spec.connect_options()?;
    // C7 12-40c: фильтр семейств резолва (`ip-version`); QUIC-привязка
    // интерфейса — документированный разрыв C7. M-16г: шов нодного
    // резолвера (профиль `connect_node` — прецедент `trojan.rs`);
    // клиент привязан к ОДНОМУ адресу: шов влияет на ВЫБОР адреса
    // (первый в порядке резолвера), кросс-адресная итерация —
    // документированное отклонение (модуль-док выше).
    let addrs =
        crate::resolve_server_with(&spec.server, spec.port, spec.dial.ip_version, node_resolver)
            .await?;
    let addr = addrs
        .first()
        .copied()
        .ok_or(ConnectError::Resolve(std::io::ErrorKind::NotFound))?;
    aeris_anytls::connect(addr, tls, &opts)
        .await
        .map_err(ConnectError::Anytls)
}

/// An AnyTLS TCP tunnel: client (pool) + stream. The client owns the pool
/// and the supervisor task (it MUST outlive every stream); the wrapper
/// enforces that ownership — dropping the tunnel tears down both (the
/// stream close is best-effort FIN, the client close stops the pool).
pub struct AnytlsTcpTunnel {
    client: AnytlsClient,
    stream: aeris_anytls::AnytlsStream,
}

impl AnytlsTcpTunnel {
    /// The underlying client (session pool; further streams via
    /// [`aeris_anytls::AnytlsClient::create_stream`]).
    #[must_use]
    pub fn client(&self) -> &AnytlsClient {
        &self.client
    }

    /// The tunnel stream: duplex target bytes (`read`/`write`).
    #[must_use]
    pub fn stream(&mut self) -> &mut aeris_anytls::AnytlsStream {
        &mut self.stream
    }

    /// Gracefully close the stream (FIN + registry removal; idempotent,
    /// async — mihomo `Close` semantics). The client stays usable for
    /// further tunnels.
    pub async fn close(&mut self) {
        // Best-effort: a closed/dead stream close is not an error for the
        // caller (the client close follows on drop anyway).
        let _ = self.stream.close().await;
    }
}

/// Establish an AnyTLS TCP tunnel to `spec.target`: connect +
/// `create_stream` (SYN/SYN-ACK handshake → multiplexed session from the
/// pool). Transport/auth errors surface here (the pool is lazy) — they
/// are authoritative (single bound address, module docs).
pub async fn connect_anytls_tcp(
    spec: &AnytlsNodeSpec,
    tls: Arc<ClientConfig>,
    node_resolver: Option<&crate::NodeResolver>,
) -> Result<AnytlsTcpTunnel, ConnectError> {
    let client = connect_anytls(spec, tls, node_resolver).await?;
    let dest = anytls_target_address(&spec.target)?;
    let stream = client
        .create_stream(&dest)
        .await
        .map_err(ConnectError::Anytls)?;
    Ok(AnytlsTcpTunnel { client, stream })
}

/// An AnyTLS UoT UDP tunnel: client (pool) + UDP stream. The client owns
/// the pool and MUST outlive the stream — the wrapper enforces that
/// ownership.
pub struct AnytlsUdpTunnel {
    client: AnytlsClient,
    stream: aeris_anytls::UdpStream,
}

impl AnytlsUdpTunnel {
    /// The underlying client (session pool).
    #[must_use]
    pub fn client(&self) -> &AnytlsClient {
        &self.client
    }

    /// The tunnel stream: per-datagram addressing
    /// (`send(&Address, payload)` / `recv() -> (Address, Vec<u8>)`); the
    /// payload ceiling is u16 (mihomo frame limit).
    #[must_use]
    pub fn stream(&mut self) -> &mut aeris_anytls::UdpStream {
        &mut self.stream
    }

    /// Gracefully close the stream (idempotent, async). The client stays
    /// usable for further tunnels.
    pub async fn close(&mut self) {
        let _ = self.stream.close().await;
    }
}

/// Establish an AnyTLS UoT UDP tunnel to `spec.target`: requires the
/// node's `udp` flag (Mihomo `ResolveUDP` parity — anytls does NOT
/// hardcode UDP like hy2/tuic). The UoT session rides its own TCP
/// connection to the special UoT destination (in-crate equivalent of
/// mihomo `uot.NewLazyConn`).
pub async fn connect_anytls_udp(
    spec: &AnytlsNodeSpec,
    tls: Arc<ClientConfig>,
    node_resolver: Option<&crate::NodeResolver>,
) -> Result<AnytlsUdpTunnel, ConnectError> {
    if !spec.udp {
        return Err(ConnectError::Unsupported(
            "UDP association requires udp: true",
        ));
    }
    let client = connect_anytls(spec, tls, node_resolver).await?;
    let dest = anytls_target_address(&spec.target)?;
    let stream = client
        .create_udp_stream(&dest)
        .await
        .map_err(ConnectError::Anytls)?;
    Ok(AnytlsUdpTunnel { client, stream })
}

/// The target as an AnyTLS wire [`aeris_anytls::addr::Address`] (domain /
/// IPv4 / bracketed IPv6 + port — the crate parser validates; Mihomo
/// `JoinHostPort` semantics).
///
/// M-16г: публичный — прод-диалер ([`crate::anytls_dialer`]-профиль
/// вызывающей стороны) создаёт стримы пула непосредственно через
/// [`aeris_anytls::AnytlsClient::create_stream`] (пул на ноду живёт
/// владением диалера), поэтому конвертация цели нужна и снаружи
/// connect-функций.
///
/// # Errors
/// [`ConnectError::InvalidTarget`] — пустой host; ошибка парсинга
/// [`aeris_anytls::addr::parse_host_port`] → [`ConnectError::Anytls`].
pub fn anytls_target_address(
    target: &TargetSpec,
) -> Result<aeris_anytls::addr::Address, ConnectError> {
    if target.host.is_empty() {
        return Err(ConnectError::InvalidTarget);
    }
    let joined = if target.host.parse::<Ipv6Addr>().is_ok() {
        format!("[{}]:{}", target.host, target.port)
    } else {
        format!("{}:{}", target.host, target.port)
    };
    aeris_anytls::addr::parse_host_port(&joined).map_err(ConnectError::Anytls)
}

// ---------------------------------------------------------------------------
// TLS construction (A6: прод-путь вызывающей стороны — D-A6-1)
// ---------------------------------------------------------------------------

/// Собрать TLS-конфиг дата-плоскости AnyTLS (прод-путь вызывающей
/// стороны; прецедент [`crate::tuic::tuic_client_tls`] /
/// [`crate::hysteria2::hysteria2_client_tls`]): браузерный профиль
/// (порядки шифров/расширений) + ECH-режим (если `ech-opts` активен —
/// D-A6-1, общий [`crate::ech`]) + системный траст-стек (fail-closed)
/// и TLS-trust поля верхнего уровня (срез 12-40b, C6 — модуль
/// `tls_trust`: пин/имя/skip-верификатор + mTLS-пара — паритет
/// `GetTLSConfig`; инертны при отсутствии).
///
/// AnyTLS БЕЗ `disable-sni` (нет такого поля в mihomo `AnyTLSOption` —
/// проще среза tuic). Профиль `client-fingerprint` → профиль — забота
/// вызывающей стороны (параметр `profile`).
///
/// # Errors
/// Ошибки [`crate::ech::resolve_ech_mode`] (см. там) +
/// [`aeris_tls::Error`] (траст-стоп/сборка) + [`crate::tls_trust`]
/// (траст-механизм) → [`ConnectError::Tls`] (сообщение несёт
/// категорию ошибки сборки, без секретов).
pub async fn anytls_client_tls(
    spec: &AnytlsNodeSpec,
    profile: Option<&aeris_tls::BrowserProfile>,
    shuffle: bool,
) -> Result<Arc<ClientConfig>, ConnectError> {
    // Имя DNS-вопроса динамического пути (D-A4.4-2): query-server-name
    // ?? sni ?? server (паритет mihomo `tlsConfig.Host = sni ?: server`,
    // anytls.go:167-169); то же имя — имя сверки пина
    // ([`crate::tls_trust`]).
    let fallback = spec.server_name.as_deref().unwrap_or(&spec.server);
    let ech_mode = crate::ech::resolve_ech_mode(spec.ech.as_ref(), fallback).await?;
    let trust = crate::tls_trust::build_trust(&spec.trust, fallback)?;
    aeris_tls::system_client_config_with_trust(profile, shuffle, ech_mode, trust)
        .map_err(|e| ConnectError::Tls(std::io::Error::other(e.to_string())))
        .map(Arc::new)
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

    fn anytls_json(extra: serde_json::Value) -> serde_json::Value {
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
        let spec = AnytlsNodeSpec::from_proxy_json(&anytls_json(json!({})), target()).expect("ok");
        assert_eq!(spec.server, "node.example");
        assert_eq!(spec.port, 443);
        assert!(spec.server_name.is_none());
        assert!(!spec.udp);
        assert!(spec.client_metadata.is_none());
        assert!(spec.idle_session_check_interval.is_none());
        assert!(spec.idle_session_timeout.is_none());
        assert!(spec.min_idle_session.is_none());
        assert!(!spec.disable_reuse);
        assert!(spec.alpn.is_none());
        assert!(spec.ech.is_none());
    }

    /// M-16г: гейт `tls_overrides_active` — инертный набор молчит
    /// (нулевое изменение поведения — общий TLS вызывающей стороны);
    /// активный (ECH/trust-поле) — гейт срабатывает (пер-нода конфиг —
    /// гибрид вызывающей стороны; прецедент
    /// [`crate::vmess::VmessNodeSpec`]). AnyTLS БЕЗ shadow-tls-колонки
    /// (`shadow-tls-opts` активный → `Unsupported` на разборе —
    /// гейт до него не доходит).
    #[test]
    fn tls_overrides_gate_detects_active_set() {
        let inert = AnytlsNodeSpec::from_proxy_json(&anytls_json(json!({})), target()).expect("ok");
        assert!(!inert.tls_overrides_active());

        let ech = AnytlsNodeSpec::from_proxy_json(
            &anytls_json(json!({ "ech-opts": { "enable": true } })),
            target(),
        )
        .expect("ech парсится");
        assert!(ech.tls_overrides_active());

        let trust = AnytlsNodeSpec::from_proxy_json(
            &anytls_json(json!({ "skip-cert-verify": true })),
            target(),
        )
        .expect("trust парсится");
        assert!(trust.tls_overrides_active());
    }

    #[test]
    fn password_required_nonempty() {
        let err = AnytlsNodeSpec::from_proxy_json(&json!({ "server": "n", "port": 443 }), target())
            .unwrap_err();
        assert!(matches!(err, ConnectError::MissingField(_)));
        let err =
            AnytlsNodeSpec::from_proxy_json(&anytls_json(json!({ "password": "" })), target())
                .unwrap_err();
        assert!(matches!(err, ConnectError::InvalidField(_)));
    }

    #[test]
    fn sni_udp_metadata_mapping() {
        let spec = AnytlsNodeSpec::from_proxy_json(
            &anytls_json(json!({
                "sni": "cdn.example",
                "udp": true,
                "client-metadata": "Aeris/1.0"
            })),
            target(),
        )
        .expect("ok");
        assert_eq!(spec.server_name.as_deref(), Some("cdn.example"));
        assert!(spec.udp);
        assert_eq!(spec.client_metadata.as_deref(), Some("Aeris/1.0"));
        // Empty sni/metadata = absent (Mihomo semantics).
        let spec = AnytlsNodeSpec::from_proxy_json(
            &anytls_json(json!({ "sni": "", "client-metadata": "" })),
            target(),
        )
        .expect("ok");
        assert!(spec.server_name.is_none());
        assert!(spec.client_metadata.is_none());
    }

    #[test]
    fn udp_strict_bool() {
        // Absent → false.
        let spec = AnytlsNodeSpec::from_proxy_json(&anytls_json(json!({})), target()).expect("ok");
        assert!(!spec.udp);
        // Non-bool fails closed.
        let err = AnytlsNodeSpec::from_proxy_json(&anytls_json(json!({ "udp": "true" })), target())
            .unwrap_err();
        assert!(matches!(err, ConnectError::InvalidField(_)));
        // Null is inert-false (yaml zero value).
        let spec = AnytlsNodeSpec::from_proxy_json(&anytls_json(json!({ "udp": null })), target())
            .expect("ok");
        assert!(!spec.udp);
    }

    #[test]
    fn pool_intervals_mapping() {
        let spec = AnytlsNodeSpec::from_proxy_json(
            &anytls_json(json!({
                "idle-session-check-interval": 60,
                "idle-session-timeout": 90,
                "min-idle-session": 3,
                "disable-reuse": true
            })),
            target(),
        )
        .expect("ok");
        assert_eq!(
            spec.idle_session_check_interval,
            Some(Duration::from_secs(60))
        );
        assert_eq!(spec.idle_session_timeout, Some(Duration::from_secs(90)));
        assert_eq!(spec.min_idle_session, Some(3));
        assert!(spec.disable_reuse);
        // 0 = Mihomo zero value → crate default (absent).
        let spec = AnytlsNodeSpec::from_proxy_json(
            &anytls_json(json!({
                "idle-session-check-interval": 0,
                "min-idle-session": 0
            })),
            target(),
        )
        .expect("ok");
        assert!(spec.idle_session_check_interval.is_none());
        assert_eq!(spec.min_idle_session, Some(0));
        // Negative intervals fail closed.
        for field in ["idle-session-check-interval", "idle-session-timeout"] {
            let err = AnytlsNodeSpec::from_proxy_json(&anytls_json(json!({ field: -1 })), target())
                .unwrap_err();
            assert!(matches!(err, ConnectError::InvalidField(_)), "{field}");
        }
        // Negative min-idle-session fails closed (crate rejects it).
        let err = AnytlsNodeSpec::from_proxy_json(
            &anytls_json(json!({ "min-idle-session": -1 })),
            target(),
        )
        .unwrap_err();
        assert!(matches!(err, ConnectError::InvalidField(_)));
        // Floats fail closed.
        let err = AnytlsNodeSpec::from_proxy_json(
            &anytls_json(json!({ "idle-session-timeout": 1.5 })),
            target(),
        )
        .unwrap_err();
        assert!(matches!(err, ConnectError::InvalidField(_)));
    }

    #[test]
    fn alpn_mapping() {
        let spec = AnytlsNodeSpec::from_proxy_json(&anytls_json(json!({})), target()).expect("ok");
        assert!(spec.alpn.is_none());
        let spec = AnytlsNodeSpec::from_proxy_json(
            &anytls_json(json!({ "alpn": ["h2", "http/1.1"] })),
            target(),
        )
        .expect("ok");
        assert_eq!(
            spec.alpn,
            Some(vec!["h2".to_owned(), "http/1.1".to_owned()])
        );
        let err = AnytlsNodeSpec::from_proxy_json(&anytls_json(json!({ "alpn": "h2" })), target())
            .unwrap_err();
        assert!(matches!(err, ConnectError::InvalidField(_)));
    }

    #[test]
    fn tls_plaintext_rejected() {
        let err = AnytlsNodeSpec::from_proxy_json(&anytls_json(json!({ "tls": false })), target())
            .unwrap_err();
        assert!(matches!(err, ConnectError::Unsupported(_)));
        AnytlsNodeSpec::from_proxy_json(&anytls_json(json!({})), target()).expect("ok");
        // Non-bool tls fails closed (no silent type downgrade).
        let err =
            AnytlsNodeSpec::from_proxy_json(&anytls_json(json!({ "tls": "false" })), target())
                .unwrap_err();
        assert!(matches!(err, ConnectError::InvalidField(_)));
    }

    #[test]
    fn addon_blocks_gated() {
        // Content-keyed blocks (Mihomo zero-value gates): non-empty
        // content rejects, empty content inert.
        for field in ["shadow-tls-opts", "restls-opts", "jls-opts"] {
            let err = AnytlsNodeSpec::from_proxy_json(
                &anytls_json(json!({ field: { "password": "x" } })),
                target(),
            )
            .unwrap_err();
            assert!(matches!(err, ConnectError::Unsupported(_)), "{field}");
            // Empty content is inert (Mihomo Parse() zero-value gate).
            AnytlsNodeSpec::from_proxy_json(
                &anytls_json(json!({ field: { "password": "" } })),
                target(),
            )
            .expect("inert empty content");
            AnytlsNodeSpec::from_proxy_json(&anytls_json(json!({ field: {} })), target())
                .expect("inert empty object");
        }
        // shadow-tls version (int content gate).
        let err = AnytlsNodeSpec::from_proxy_json(
            &anytls_json(json!({ "shadow-tls-opts": { "version": 2 } })),
            target(),
        )
        .unwrap_err();
        assert!(matches!(err, ConnectError::Unsupported(_)));
        // Non-object block fails closed.
        let err =
            AnytlsNodeSpec::from_proxy_json(&anytls_json(json!({ "jls-opts": "x" })), target())
                .unwrap_err();
        assert!(matches!(err, ConnectError::InvalidField(_)));
        // A6 (D-A6-1): `ech-opts` больше НЕ отклоняется — активный блок
        // парсится в EchSpec (проводка — `a6_ech_wiring`), инертные
        // варианты покрыты там же.
    }

    #[test]
    fn debug_redacts_secret() {
        let spec = AnytlsNodeSpec::from_proxy_json(&anytls_json(json!({})), target()).expect("ok");
        let dbg = format!("{spec:?}");
        assert!(
            !dbg.contains("test-password"),
            "spec debug must redact the password: {dbg}"
        );
    }

    #[test]
    fn target_address_forms() {
        let v6 = TargetSpec {
            host: "::1".to_owned(),
            port: 443,
        };
        let addr = anytls_target_address(&v6).expect("ok");
        assert!(matches!(addr, aeris_anytls::addr::Address::Ipv6(_, 443)));
        let v4 = TargetSpec {
            host: "127.0.0.1".to_owned(),
            port: 80,
        };
        let addr = anytls_target_address(&v4).expect("ok");
        assert!(matches!(addr, aeris_anytls::addr::Address::Ipv4(_, 80)));
        let domain = TargetSpec {
            host: "example.com".to_owned(),
            port: 443,
        };
        let addr = anytls_target_address(&domain).expect("ok");
        assert!(matches!(addr, aeris_anytls::addr::Address::Domain { .. }));
        let empty = TargetSpec {
            host: String::new(),
            port: 80,
        };
        assert!(matches!(
            anytls_target_address(&empty),
            Err(ConnectError::InvalidTarget)
        ));
    }

    #[test]
    fn connect_options_built() {
        let spec = AnytlsNodeSpec::from_proxy_json(
            &anytls_json(json!({
                "sni": "cdn.example",
                "udp": true,
                "client-metadata": "Aeris/1.0",
                "idle-session-check-interval": 3,
                "min-idle-session": 2,
                "disable-reuse": true
            })),
            target(),
        )
        .expect("ok");
        let opts = spec.connect_options().expect("options");
        assert_eq!(opts.server_name, "cdn.example");
        assert_eq!(opts.password, "test-password");
        assert_eq!(opts.client_metadata, "Aeris/1.0");
        // 3s passes through raw; the crate normalizes <= 5s → 30s inside
        // connect (Mihomo parity).
        assert_eq!(opts.idle_session_check_interval, Duration::from_secs(3));
        assert_eq!(opts.min_idle_session, 2);
        assert!(opts.disable_reuse);
    }

    /// ech-opts WIRING (A6, D-A6-1): активный блок → [`EchSpec`] (общий
    /// парсер A4.4; юнит-векторы парсинга — в `crate::ech`); инертные
    /// варианты → None.
    #[test]
    fn a6_ech_wiring() {
        // Инертные варианты.
        for extra in [
            json!({}),
            json!({ "ech-opts": null }),
            json!({ "ech-opts": { "enable": false } }),
            json!({ "ech-opts": {} }),
        ] {
            let spec = AnytlsNodeSpec::from_proxy_json(&anytls_json(extra.clone()), target())
                .expect("inert");
            assert!(spec.ech.is_none(), "expected inert for {extra}");
        }
        // Активный блок со статикой (base64 → байты ПРИ ПАРСИНГЕ).
        let spec = AnytlsNodeSpec::from_proxy_json(
            &anytls_json(json!({ "ech-opts": { "enable": true, "config": "YWJjZA==" } })),
            target(),
        )
        .expect("ok");
        let ech = spec.ech.expect("active");
        assert_eq!(ech.config, Some(b"abcd".to_vec()));
        assert!(ech.query_server_name.is_none());
        // Активный блок БЕЗ конфига → динамический DNS-путь (паритет
        // `!= ""`-гейта mihomo).
        let spec = AnytlsNodeSpec::from_proxy_json(
            &anytls_json(json!({ "ech-opts": { "enable": true } })),
            target(),
        )
        .expect("ok");
        let ech = spec.ech.expect("active dns path");
        assert!(ech.config.is_none());
        // Перекрытие имени DNS-вопроса.
        let spec = AnytlsNodeSpec::from_proxy_json(
            &anytls_json(json!({
                "ech-opts": { "enable": true, "query-server-name": "dns.example" }
            })),
            target(),
        )
        .expect("ok");
        let ech = spec.ech.expect("active");
        assert_eq!(ech.query_server_name.as_deref(), Some("dns.example"));
        // Пустой query-server-name = нет перекрытия (паритет mihomo).
        let spec = AnytlsNodeSpec::from_proxy_json(
            &anytls_json(json!({ "ech-opts": { "enable": true, "query-server-name": "" } })),
            target(),
        )
        .expect("ok");
        assert!(spec.ech.expect("active").query_server_name.is_none());
        // Невалидный base64 → InvalidField (ранняя валидация, паритет
        // Go StdEncoding — проверено эмпирически в A4.4).
        for bad in ["!!!!", "abc", "YQ"] {
            let err = AnytlsNodeSpec::from_proxy_json(
                &anytls_json(json!({ "ech-opts": { "enable": true, "config": bad } })),
                target(),
            )
            .unwrap_err();
            assert!(
                matches!(err, ConnectError::InvalidField("proxies[].ech-opts.config")),
                "{bad}"
            );
        }
        // Debug: длина вместо байтов (публичные данные объёмные — §2).
        let spec = AnytlsNodeSpec::from_proxy_json(
            &anytls_json(json!({ "ech-opts": { "enable": true, "config": "YWJjZA==" } })),
            target(),
        )
        .expect("ok");
        let dbg = format!("{spec:?}");
        assert!(dbg.contains("<4 bytes>"), "{dbg}");
        assert!(!dbg.contains("test-password"));
    }

    // --- A6: anytls_client_tls (D-A6-1; прод-путь вызывающей стороны —
    // прецедент a5_tuic_client_tls_* / a44_hysteria2_client_tls_* тестов) ---

    /// Валидный рукоделный EchConfigList — тот же лэйаут, что фикстур
    /// в `crate::ech`/`aeris-tls`/`tuic.rs` (V18 0xFE0D, kem P256
    /// 0x0010, HKDF-SHA256 0x0001, AES-128-GCM 0x0001, public_name
    /// "example.com", без расширений). Дублирование фикстура —
    /// тестовое (не API).
    fn ech_fixture() -> Vec<u8> {
        let mut contents = Vec::new();
        contents.push(0x00); // config_id
        contents.extend_from_slice(&[0x00, 0x10]); // kem: DHKEM_P256_HKDF_SHA256
        contents.extend_from_slice(&[0x00, 0x41]); // public_key length: 65
        contents.push(0x04); // uncompressed P-256 point format
        contents.extend(std::iter::repeat_n(0u8, 64)); // placeholder key bytes
        contents.extend_from_slice(&[0x00, 0x04]); // suites list length: 4
        contents.extend_from_slice(&[0x00, 0x01]); // kdf: HKDF_SHA256
        contents.extend_from_slice(&[0x00, 0x01]); // aead: AES_128_GCM
        contents.push(0x00); // maximum_name_length
        contents.push(0x0B); // public_name length: 11
        contents.extend_from_slice(b"example.com");
        contents.extend_from_slice(&[0x00, 0x00]); // no extensions
        let mut payload = Vec::new();
        payload.extend_from_slice(&[0xFE, 0x0D]); // EchVersion::V18
        payload.extend_from_slice(&(contents.len() as u16).to_be_bytes());
        payload.extend_from_slice(&contents);
        let mut list = Vec::new();
        list.extend_from_slice(&(payload.len() as u16).to_be_bytes());
        list.extend_from_slice(&payload);
        list
    }

    #[tokio::test]
    async fn a6_anytls_client_tls_inert_builds_plain() {
        // Инертный спек → обычный конфиг (браузерный пресет применён);
        // SNI включён (дефолт форка).
        let spec = AnytlsNodeSpec::from_proxy_json(&anytls_json(json!({})), target()).expect("ok");
        let tls = anytls_client_tls(&spec, None, false).await.expect("build");
        assert_eq!(
            tls.browser_extension_order,
            aeris_tls::CHROMIUM_EXTENSION_ORDER
        );
        assert!(!tls.browser_grease);
        assert!(tls.enable_sni);
    }

    #[tokio::test]
    async fn a6_anytls_client_tls_static_ech_builds() {
        // D-A6-1: активный ech-opts со статикой → конфиг собран С ECH
        // (без DNS-пути); TLS 1.3-пин — гарантия форка (with_ech).
        use base64::Engine as _;
        let config_b64 = base64::engine::general_purpose::STANDARD.encode(ech_fixture());
        let spec = AnytlsNodeSpec::from_proxy_json(
            &anytls_json(json!({ "ech-opts": { "enable": true, "config": config_b64 } })),
            target(),
        )
        .expect("parse");
        let tls = anytls_client_tls(&spec, None, false).await.expect("build");
        assert_eq!(
            tls.browser_extension_order,
            aeris_tls::CHROMIUM_EXTENSION_ORDER
        );
    }

    // --- C6 (срез 12-40b): TLS-trust поля верхнего уровня спеки
    // (паритет mihomo `component/ca` — `crate::tls_trust`).

    /// Валидный 32-байтный SHA-256 пин (64 hex-нуля).
    const C6_FP32: &str = "0000000000000000000000000000000000000000000000000000000000000000";

    /// Trust-ключи разобраны через `from_proxy_json` (шейп/загрузка
    /// пары — на разборе конфига; паритет Go `GetTLSConfig`).
    #[test]
    fn c6_trust_fields_parse() {
        // skip-cert-verify: строгий bool.
        let spec = AnytlsNodeSpec::from_proxy_json(
            &anytls_json(json!({ "skip-cert-verify": true })),
            target(),
        )
        .expect("ок");
        assert!(spec.trust.skip_cert_verify);
        let err = AnytlsNodeSpec::from_proxy_json(
            &anytls_json(json!({ "skip-cert-verify": "yes" })),
            target(),
        )
        .unwrap_err();
        assert!(matches!(err, ConnectError::InvalidField(_)));
        // fingerprint: браузерный ключ отклонён на разборе (шейп-гейт
        // `NewFingerprintVerifier`); валидный hex принят.
        let err = AnytlsNodeSpec::from_proxy_json(
            &anytls_json(json!({ "fingerprint": "edge" })),
            target(),
        )
        .unwrap_err();
        assert!(matches!(err, ConnectError::InvalidField(_)));
        let spec = AnytlsNodeSpec::from_proxy_json(
            &anytls_json(json!({ "fingerprint": C6_FP32 })),
            target(),
        )
        .expect("ок");
        assert_eq!(spec.trust.fingerprint, Some([0u8; 32]));
        // name-cert-verify.
        let spec = AnytlsNodeSpec::from_proxy_json(
            &anytls_json(json!({ "name-cert-verify": "cdn.example" })),
            target(),
        )
        .expect("ок");
        assert_eq!(spec.trust.name_cert_verify.as_deref(), Some("cdn.example"));
        // mTLS-пара + несовпадение ключа сертификату (паритет
        // Go `X509KeyPair` — падение на загрузке конфига).
        let certified =
            rcgen::generate_simple_self_signed(vec!["test.example".to_owned()]).expect("rcgen");
        let key_b = rcgen::KeyPair::generate().expect("rcgen key");
        let err = AnytlsNodeSpec::from_proxy_json(
            &anytls_json(json!({
                "certificate": certified.cert.pem(),
                "private-key": key_b.serialize_pem(),
            })),
            target(),
        )
        .unwrap_err();
        assert!(matches!(err, ConnectError::Tls(_)));
    }

    /// TLS-билдер с trust-полями (пин + mTLS-пара) → конфиг собран
    /// (ECH-путь инертен — без `ech-opts` DNS не трогается).
    #[tokio::test]
    async fn c6_anytls_client_tls_builds_with_trust() {
        let certified =
            rcgen::generate_simple_self_signed(vec!["test.example".to_owned()]).expect("rcgen");
        let spec = AnytlsNodeSpec::from_proxy_json(
            &anytls_json(json!({
                "fingerprint": C6_FP32,
                "certificate": certified.cert.pem(),
                "private-key": certified.signing_key.serialize_pem(),
            })),
            target(),
        )
        .expect("parse");
        let tls = anytls_client_tls(&spec, None, false).await.expect("build");
        assert!(tls.enable_sni);
    }
}
