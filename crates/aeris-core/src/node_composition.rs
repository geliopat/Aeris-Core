//! Этап 12 (стадия 4, срез 12-12-iii — P3-E приземление) —
//! `node_composition`: композиция «документ → шаблоны нод» для
//! [`VlessTunDialer`](crate::tun_bridge::VlessTunDialer) (решение
//! владельца 30.12 — сборка в этапе 12).
//!
//! # Shape
//!
//! [`compose_nodes`] — bulk-маппинг `ConfigDocument::proxies()` →
//! `HashMap<String, NodeSpec>` (по-нодовый разбор — УЖЕ существующий
//! [`NodeSpec::from_proxy_json`](aeris_connect::NodeSpec::from_proxy_json);
//! THIS срез — недостающий МАССОВЫЙ слой + честная атрибуция):
//!
//! 1. **поддержанный носитель** — vless-формат (`from_proxy_json`):
//!    запись маппится в [`NodeSpec`]; `target` — честная стартовая
//!    пара (сервер/порт узла): диал-форма ЗАМЕНЯет target на IP
//!    потока (`VlessTunDialer::spec_for` — `tun_bridge.rs:458-469`);
//!    WG-формат (`wireguard`) — шаблон ноги [`WgNodeTemplate`]
//!    (срез 12-17-iv: спецификация сессии + продуктовые поля
//!    `ip`/`mtu`/`allowed-ips`);
//! 2. **отложенные записи** — честная атрибуция по записи
//!    (прецедент `AssemblyWarning`/провайдер-цикл 12-9b):
//!    неподдерживаемый протокол (носители паритет-программы
//!    M-16: vless — `VlessTunDialer`; SS-семейство — M-16а
//!    `SsTunDialer`; VMess — M-16б `VmessTunDialer`; Trojan —
//!    M-16в `TrojanTunDialer`; AnyTLS — M-16г
//!    `AnytlsTunDialer`; Hysteria2 — M-16д
//!    `Hysteria2TunDialer`; TUIC — M-16е
//!    [`TuicTunDialer`](crate::tuic_dialer); прочие протоколы —
//!    носители — следующие под-срезы паритет-программы), встроенные
//!    цели
//!    (DIRECT/REJECT/…), провал разбора (типизированный
//!    `ConnectError` — структурная причина, БЕЗ значений профиля),
//!    отсутствующее имя;
//! 3. **дубликаты имён** — ОТКАЗ композиции (паритет: mihomo
//!    `config.go:910-912` — дубль имени — ошибка конфигурации;
//!    тихий «последний победитель» — скрытая подмена маршрута).
//!
//! # Boundaries (задокументированы, НЕ выдуманы)
//!
//! - **TLS/транспорт/рантайм — вызывающая сторона** (тот же рецепт,
//!   что прод-прецедент `diagnostics.rs:259-282`:
//!   `aeris_tls::system_client_config` — системный траст Windows;
//!   `default_transport()`; `tokio::runtime::Runtime::new()` на
//!   потоке-владельце диалера). Per-node `client-fingerprint` на
//!   ПЛОСКОМ vless-пути `connect_node` — существующая граница
//!   `aeris-connect` (TLS-база вызывающей стороны; SNI/ALPN — по
//!   ноде): НЕ изобретается здесь (честный PARITY-остаток);
//! - **`check()` НЕ предполагается** (дисциплина билдеров —
//!   `vpn_session_builder` :60-63: «never assumes the gate ran»):
//!   отсутствующие поля — отложенная запись, не паника;
//! - **подписки/фильтры** — территория провайдер-цикла
//!   (12-9b/паритет subscription) — НЕ здесь; `dialer-proxy`
//!   vless-записей — ХВАТАЕТСЯ здесь (срез 12-40 C23c — каскад по
//!   образцу WG 12-17-ii-b) и потребляется [`CarrierDialer`] при
//!   диале (исполнение каскада — не здесь).
//!
//! No new external dependencies; no new graph edges (aeris-connect
//! предшествовал).

use std::collections::HashMap;

use aeris_config::ConfigDocument;
use aeris_connect::{NodeSpec, TargetSpec};

/// The deferred-entry reason (честная атрибуция: структурная
/// причина, НИКОГДА значения профиля — дисциплина DIAGNOSTICS).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DeferredReason {
    /// The entry's `type` is absent (не разбирался — имя неизвестно).
    MissingName,
    /// The entry carries no `type` (носитель неизвестен).
    MissingType,
    /// The protocol is outside the vless-shaped node carrier
    /// (`VlessTunDialer` dials vless; другие носители —
    /// отдельная проводка диал-функций `aeris-connect`).
    UnsupportedProtocol,
    /// SS-носитель с `dialer-proxy` (M-16а): каскад SS-ноды НЕ
    /// заведён — carried-варианты `aeris-connect` для SS-семейства
    /// отсутствуют (паритет-фоллоу-аут; честное отложение вместо
    /// тихой потери несущего).
    CarrierUnsupported,
    /// SS-носитель с АКТИВНЫМ `smux`-блоком (M-16а): обёртка
    /// sing-mux поверх SS-сессии не заведена (паритет-фоллоу-аут —
    /// мост SmuxDialer требует stream-фабрику под форму SS-сессии;
    /// честное отложение вместо тихого игнора блока).
    SmuxUnsupported,
    /// A built-in target (DIRECT/REJECT/…) — не диал-нода.
    BuiltinTarget,
    /// The vless-shaped parse refused the entry (типизированный
    /// `ConnectError` — структурная причина: поле/режим).
    ParseRefused,
}

/// A deferred entry (honest attribution: имя — если разобрано,
/// причина — структурная).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DeferredNode {
    /// The entry name (когда разобран — `None` для записей без имени).
    pub name: Option<String>,
    /// The structural reason.
    pub reason: DeferredReason,
}

/// Предупреждение о консумпции диал-опций ноды (C7, срез 12-40c):
/// честная отчётность слоя композиции про отложенное/неподдерживаемое
/// потребление (решение C7 — тихих потерь нет, AGENTS §3).
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum NodeWarning {
    /// `routing-mark` ≠ 0 — нода просит марку исходящих пакетов
    /// (mihomo `adapter/outbound/base.go:205`); в ядре Aeris FFI-
    /// механики марки нет (решение C7 — честное предупреждение, не
    /// тихий no-op).
    RoutingMarkUnsupported {
        /// Имя ноды (идентификатор записи — дисциплина DIAGNOSTICS).
        name: String,
    },
    /// C8 (срез 12-41): `smux.brutal-opts.enabled` при АКТИВном
    /// `smux`-блоке — режим brutal ЗАПРОШЕН, но ОТЛОЖЕН в Aeris
    /// (пул [`aeris_singmux::pool`] его не применяет — паритет
    /// конфига сохранён, режим отложен; док `aeris_connect::smux`).
    /// Честное предупреждение слоя композиции (прецедент C7
    /// `routing-mark` — тихих потерь нет, AGENTS §3).
    SmuxBrutalDeferred {
        /// Имя ноды (идентификатор записи — дисциплина DIAGNOSTICS).
        name: String,
    },
}

/// Шаблон SS-ноды (M-16а — паритет-программа отложенных
/// протоколов): классический Shadowsocks ИЛИ Shadowsocks 2022 —
/// одна запись `proxies[]` (`type: ss`/`ss2022`) диспетчится по
/// методу (дискриминатор — [`is_ss2022_method`]).
#[derive(Clone, Debug)]
pub enum SsNodeTemplate {
    /// Классический SS (реестр T1+T2; TLS-слоя нет — протокол
    /// несёт собственное шифрование).
    Classic(aeris_connect::ShadowsocksNodeSpec),
    /// SS 2022 (SIP022; `tls`/`reality-opts` — композиционный
    /// столбец спеки).
    V2022(aeris_connect::Shadowsocks2022NodeSpec),
}

impl SsNodeTemplate {
    /// Диал-опции ноды (C7 — учёт предупреждений композиции).
    #[must_use]
    pub fn dial(&self) -> &aeris_connect::DialOptions {
        match self {
            Self::Classic(spec) => &spec.dial,
            Self::V2022(spec) => &spec.dial,
        }
    }

    /// Флаг UDP-способности ноды (индекс `udp_support` — (5a0d)).
    #[must_use]
    pub fn udp(&self) -> bool {
        match self {
            Self::Classic(spec) => spec.udp,
            Self::V2022(spec) => spec.udp,
        }
    }
}

/// Дискриминатор SS-семейства (M-16а): метод `2022-blake3-*` →
/// парсер ss2022; иначе — классический парсер. Имена реестра
/// ss2022 фиксированы (`2022-blake3-aes-128-gcm`,
/// `2022-blake3-aes-256-gcm`, `2022-blake3-chacha20-poly1305` —
/// все под префиксом); не-реестровские `2022-*` имена (mihomo-
/// экзоты) уходят в парсер ss2022 и падают там fail-closed
/// (честное отложение записи — дисциплина PARITY-строки 28).
fn is_ss2022_method(entry: &serde_json::Value) -> bool {
    entry
        .get("cipher")
        .and_then(|v| v.as_str())
        .is_some_and(|cipher| cipher.starts_with("2022-blake3-"))
}

/// The composition outcome: the mapped node templates (dialer-ready)
/// plus the deferred entries in document order (детерминизм —
/// дисциплина отчётов дома). (`NodeSpec` — без `PartialEq`: сравнение
/// тестов — по полям/ключам, не по целому.)
#[derive(Clone, Debug, Default)]
pub struct NodeComposition {
    nodes: HashMap<String, NodeSpec>,
    /// WG-ноды (срез 12-17-iv): шаблон ноги — спецификация сессии +
    /// продуктовые поля документа (`ip`/`mtu`/`allowed-ips`).
    wg_nodes: HashMap<String, WgNodeTemplate>,
    /// SS-ноды (M-16а): классический SS ИЛИ ss2022 (дискриминатор —
    /// метод карточки); носитель [`SsTunDialer`](crate::ss_dialer).
    ss_nodes: HashMap<String, SsNodeTemplate>,
    /// VMess-ноды (M-16б — паритет-программа отложенных протоколов):
    /// шаблон ноды — спецификация сессии (TLS/REALITY/transport-
    /// столбцы спеки); носитель [`VmessTunDialer`](crate::vmess_dialer).
    vmess_nodes: HashMap<String, aeris_connect::VmessNodeSpec>,
    /// Trojan-ноды (M-16в — паритет-программа отложенных протоколов):
    /// шаблон ноды — спецификация сессии (TLS/REALITY/транспорт/
    /// SS-слой/shadow-tls/ECH-столбцы спеки); носитель
    /// [`TrojanTunDialer`](crate::trojan_dialer).
    trojan_nodes: HashMap<String, aeris_connect::TrojanNodeSpec>,
    /// AnyTLS-ноды (M-16г — паритет-программа отложенных протоколов):
    /// шаблон ноды — спецификация сессии (TLS/ECH/trust/пул/udp-
    /// столбцы спеки); носитель [`AnytlsTunDialer`](crate::anytls_dialer).
    anytls_nodes: HashMap<String, aeris_connect::AnytlsNodeSpec>,
    /// Hysteria2-ноды (M-16д — паритет-программа отложенных
    /// протоколов): шаблон ноды — спецификация сессии (TLS/ECH/
    /// trust/obfs/hop/realm/CC/окна — столбцы спеки); носитель
    /// [`Hysteria2TunDialer`](crate::hysteria2_dialer).
    hysteria2_nodes: HashMap<String, aeris_connect::Hysteria2NodeSpec>,
    /// TUIC-ноды (M-16е — паритет-программа отложенных
    /// протоколов): шаблон ноды — спецификация сессии (TLS/ECH/
    /// trust/ALPN/heartbeat/UDP-режим/транспорт-тюнинг — столбцы
    /// спеки); носитель [`TuicTunDialer`](crate::tuic_dialer).
    tuic_nodes: HashMap<String, aeris_connect::TuicNodeSpec>,
    /// SOCKS5-ноды (паритет-фоллоу-аут 1а — паритет-программа
    /// отложенных протоколов): шаблон ноды — спецификация (учётные
    /// данные/tls/udp/trust/диал-столбцы); носитель
    /// [`Socks5TunDialer`](crate::socks5_dialer).
    socks5_nodes: HashMap<String, aeris_connect::Socks5NodeSpec>,
    /// HTTP-ноды (паритет-фоллоу-аут 1б — паритет-программа отложенных
    /// протоколов): шаблон ноды — спецификация (учётные данные/tls/
    /// sni/кастомные заголовки/trust/диал-столбцы; UDP-столбца НЕТ —
    /// паритет `HttpOption`); носитель
    /// [`HttpTunDialer`](crate::http_dialer).
    http_nodes: HashMap<String, aeris_connect::HttpNodeSpec>,
    /// vless-ноды с несущим `dialer-proxy` (срез 12-40 C23c —
    /// каскад по образцу WG 12-17-ii-b): имя ноды → имя несущего.
    /// Потребляется [`CarrierDialer`](crate::carrier_dialer) при
    /// диале; у WG-нод несущее живёт в [`WgNodeTemplate`].
    vless_carriers: HashMap<String, String>,
    deferred: Vec<DeferredNode>,
    /// Предупреждения консумпции диал-опций (C7 12-40c — документный
    /// порядок: детерминизм отчётов дома).
    warnings: Vec<NodeWarning>,
}

/// A WG node template (срез 12-17-iv): парсинг сессии
/// ([`WireGuardNodeSpec::from_proxy_json`]) + продуктовые поля
/// документа для [`WgLegOptions`](crate::wg_leg::WgLegOptions) +
/// несущее `dialer-proxy` (подрез 12-17-ii-b). Поля потребляются
/// при ЛЕНИВОЙ сборке ноги (`carrier_dialer`).
#[derive(Clone, Debug)]
pub struct WgNodeTemplate {
    /// Спецификация WG-сессии (ключи/эндпоинт/пир — редация в
    /// типизированном `Debug` `WireGuardProxyConfig`, WG-SEC-1).
    pub spec: aeris_connect::WireGuardNodeSpec,
    /// Поле `ip` (локальный виртуальный IPv4 ноги); `None` — дефолт
    /// ноги (конвенция wg-quick 10.8.0.2).
    pub local_ipv4: Option<std::net::Ipv4Addr>,
    /// Поле `mtu` (нода); `None` — якорь профиля WG 1420.
    pub mtu: Option<u32>,
    /// Поле `allowed-ips` (строка ИЛИ массив — shape-гейт
    /// `aeris-config` protocol.rs:349-352); объявление ноги.
    pub allowed_ips: Vec<String>,
    /// Поле `dialer-proxy` (имя несущего прокси; паритет mihomo —
    /// каскад эндпоинта WG-сервера через другой прокси); `None` —
    /// прямая нога (прод-дефолт). Пустая строка = отсутствие
    /// (гейт непустоты — `aeris-config` lib.rs:1006-1007).
    pub dialer_proxy: Option<String>,
    /// Блок `smux` карточки WG-ноды (срез 12-50C P6): паритет
    /// mihomo `parser.go:234-248` — обёртка sing-mux НЕзависима от
    /// типа адаптера (эталон оборачивает и wireguard-адаптер).
    /// `None` — блок НЕ задан; `Some` с `enabled: false` — инертен.
    /// Консюмпция — `carrier_dialer` (пул WG-ноги; каскадная WG-
    /// нога с `smux` — честный отказ, граница P7-A3 владения
    /// эндпоинтом).
    pub smux: Option<aeris_connect::SmuxOptions>,
}

impl WgNodeTemplate {
    /// Опции ноги (срез 12-17-iv): продуктовые поля документа →
    /// [`WgLegOptions`](crate::wg_leg::WgLegOptions). Дефолты (отсутствующие
    /// поля) — дефолты ноги: `ip` — 10.8.0.2 (конвенция wg-quick),
    /// `mtu` — якорь WG-профиля 1420, `allowed-ips` — 0.0.0.0/0 + ::/0
    /// (паритет mihomo, срез 12-17-ii). Провал разбора `allowed-ips` —
    /// честный io-отказ (значение НЕ рендерится — дисциплина
    /// редации; запись уже прошла shape-гейт `aeris-config`, но
    /// билдер НЕ предполагает гейт).
    ///
    /// # Errors
    ///
    /// Невалидная CIDR-строка `allowed-ips` — `io::Error`
    /// (структурная причина, без значений).
    pub fn leg_options(&self) -> std::io::Result<crate::wg_leg::WgLegOptions> {
        let mut opts = crate::wg_leg::WgLegOptions::default();
        if let Some(ip) = self.local_ipv4 {
            opts.local_ipv4 = ip;
        }
        if let Some(mtu) = self.mtu {
            opts.profile.mtu = mtu;
        }
        if !self.allowed_ips.is_empty() {
            opts.allowed_ips = self
                .allowed_ips
                .iter()
                .map(|text| parse_cidr(text))
                .collect::<std::io::Result<Vec<_>>>()?;
        }
        // 12-47A P7-A3: `refresh-server-ip-interval` — план
        // пере-резолва потока-драйвера (паритет mihomo
        // `updateServerAddr` @ wireguard.go:609-626). КАСКАД
        // (`dialer-proxy`) — `None`: эндпоинт WG-ноги принадлежит
        // транспорту сессии несущего (`WgCarrierBridge` — типизированный
        // отказ `set_endpoint`; граница владения задокументирована в
        // [`crate::wg_leg::EndpointRefresh`]).
        if self.dialer_proxy.is_none()
            && let Some(secs) = self
                .spec
                .refresh_server_ip_interval
                .filter(|secs| *secs > 0)
        {
            // D-73 срез 2б: поля `remote_dns`/`dns` УДАЛЕНЫ — ветка
            // прямого remote-dns резолва пере-резолва отвергнута
            // (иная интерпретация паритета); гейт `remote-dns-resolve`
            // консумируется DNS-привязкой WG-ноги (`wg_dns_binding`,
            // срез 2в) — на план пере-резолва эндпоинта НЕ влияет.
            opts.endpoint_refresh = Some(crate::wg_leg::EndpointRefresh {
                host: self.spec.config.server.clone(),
                port: self.spec.config.port,
                interval: std::time::Duration::from_secs(secs),
            });
        }
        Ok(opts)
    }
}

/// Разбор CIDR-строки (`a.b.c.d/nn` либо `x::y/nn`) в [`IpCidr`]
/// (срез 12-17-iv). Отказ — структурный (семантика адреса НЕ
/// рендерится).
fn parse_cidr(text: &str) -> std::io::Result<aeris_tun::IpCidr> {
    let invalid = || {
        std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            "wg leg: the allowed-ips entry is not a CIDR",
        )
    };
    let (addr, bits) = text.split_once('/').ok_or_else(invalid)?;
    let bits: u8 = bits.parse().map_err(|_| invalid())?;
    if let Ok(v4) = addr.parse::<std::net::Ipv4Addr>() {
        if bits > 32 {
            return Err(invalid());
        }
        return Ok(aeris_tun::IpCidr::V4(aeris_tun::Ipv4Cidr {
            addr: v4,
            bits,
        }));
    }
    if let Ok(v6) = addr.parse::<std::net::Ipv6Addr>() {
        if bits > 128 {
            return Err(invalid());
        }
        return Ok(aeris_tun::IpCidr::V6(aeris_tun::Ipv6Cidr {
            addr: v6,
            bits,
        }));
    }
    Err(invalid())
}

impl NodeComposition {
    /// The mapped node templates (имя → шаблон; `target` — стартовая
    /// пара сервер/порт узла — диал-форма заменяет на IP потока).
    #[must_use]
    pub fn nodes(&self) -> &HashMap<String, NodeSpec> {
        &self.nodes
    }

    /// The WG node templates (срез 12-17-iv; имя → шаблон ноги).
    #[must_use]
    pub fn wg_nodes(&self) -> &HashMap<String, WgNodeTemplate> {
        &self.wg_nodes
    }

    /// SS-ноды (M-16а — паритет-программа отложенных протоколов):
    /// имя → шаблон (классический SS ИЛИ ss2022 — дискриминатор
    /// метод карточки).
    #[must_use]
    pub fn ss_nodes(&self) -> &HashMap<String, SsNodeTemplate> {
        &self.ss_nodes
    }

    /// VMess-ноды (M-16б — паритет-программа отложенных протоколов):
    /// имя → шаблон ноды (спека с сессионными столбцами).
    #[must_use]
    pub fn vmess_nodes(&self) -> &HashMap<String, aeris_connect::VmessNodeSpec> {
        &self.vmess_nodes
    }

    /// Trojan-ноды (M-16в — паритет-программа отложенных протоколов):
    /// имя → шаблон ноды (спека с сессионными столбцами).
    #[must_use]
    pub fn trojan_nodes(&self) -> &HashMap<String, aeris_connect::TrojanNodeSpec> {
        &self.trojan_nodes
    }

    /// AnyTLS-ноды (M-16г — паритет-программа отложенных протоколов):
    /// имя → шаблон ноды (спека с сессионными столбцами).
    #[must_use]
    pub fn anytls_nodes(&self) -> &HashMap<String, aeris_connect::AnytlsNodeSpec> {
        &self.anytls_nodes
    }

    /// Hysteria2-ноды (M-16д — паритет-программа отложенных
    /// протоколов): имя → шаблон ноды (спека с сессионными столбцами).
    #[must_use]
    pub fn hysteria2_nodes(&self) -> &HashMap<String, aeris_connect::Hysteria2NodeSpec> {
        &self.hysteria2_nodes
    }

    /// TUIC-ноды (M-16е — паритет-программа отложенных
    /// протоколов): имя → шаблон ноды (спека с сессионными столбцами).
    #[must_use]
    pub fn tuic_nodes(&self) -> &HashMap<String, aeris_connect::TuicNodeSpec> {
        &self.tuic_nodes
    }

    /// SOCKS5-ноды (паритет-фоллоу-аут 1а): имя → шаблон ноды (спека
    /// с сессионными столбцами).
    #[must_use]
    pub fn socks5_nodes(&self) -> &HashMap<String, aeris_connect::Socks5NodeSpec> {
        &self.socks5_nodes
    }

    /// HTTP-ноды (паритет-фоллоу-аут 1б): имя → шаблон ноды (спека с
    /// сессионными столбцами; UDP-столбца НЕТ — паритет).
    #[must_use]
    pub fn http_nodes(&self) -> &HashMap<String, aeris_connect::HttpNodeSpec> {
        &self.http_nodes
    }

    /// vless-ноды с несущим `dialer-proxy` (срез 12-40 C23c —
    /// каскад `dialer-proxy` для vless-носителя): имя ноды → имя
    /// несущего прокси.
    #[must_use]
    pub fn vless_carriers(&self) -> &HashMap<String, String> {
        &self.vless_carriers
    }

    /// The deferred entries (документный порядок — детерминизм).
    #[must_use]
    pub fn deferred(&self) -> &[DeferredNode] {
        &self.deferred
    }

    /// Предупреждения консумпции диал-опций (C7 12-40c — документный
    /// порядок: детерминизм отчётов).
    #[must_use]
    pub fn warnings(&self) -> &[NodeWarning] {
        &self.warnings
    }
}

/// The composition error: дубликат имени — ОТКАЗ (паритет mihomo
/// `config.go:910-912`); структурная причина, без значений.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct NodeCompositionError {
    /// The duplicated proxy name (имя — идентификатор записи, не
    /// значение профиля: дисциплина DIAGNOSTICS).
    pub duplicate_name: String,
}

impl std::fmt::Display for NodeCompositionError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "duplicate proxy name: {}", self.duplicate_name)
    }
}

impl std::error::Error for NodeCompositionError {}

/// Built-in targets (mihomo `config.go:895-900` — те же строки:
/// встроенные цели не диал-ноды).
fn builtin_target(type_name: &str) -> bool {
    matches!(
        type_name,
        "DIRECT" | "REJECT" | "REJECT-DROP" | "COMPATIBLE" | "PASS" | "PASS-RULE"
    )
}

/// The «документ → шаблоны нод» composition (срез 12-12-iii):
/// `proxies()` → `HashMap<String, NodeSpec>` + честная атрибуция
/// отложенных записей. Присутствие секции НЕ обязательно (отсутствует
/// — пустая композиция: прокси-ноль честно, маршруты решают цепи).
///
/// The caller contract: `check()` НЕ предполагается (дисциплина
/// билдеров) — отсутствующие поля откладывают запись, не паникуют.
pub fn compose_nodes(doc: &ConfigDocument) -> Result<NodeComposition, NodeCompositionError> {
    let mut nodes: HashMap<String, NodeSpec> = HashMap::new();
    let mut wg_nodes: HashMap<String, WgNodeTemplate> = HashMap::new();
    let mut ss_nodes: HashMap<String, SsNodeTemplate> = HashMap::new();
    let mut vmess_nodes: HashMap<String, aeris_connect::VmessNodeSpec> = HashMap::new();
    let mut trojan_nodes: HashMap<String, aeris_connect::TrojanNodeSpec> = HashMap::new();
    let mut anytls_nodes: HashMap<String, aeris_connect::AnytlsNodeSpec> = HashMap::new();
    let mut hysteria2_nodes: HashMap<String, aeris_connect::Hysteria2NodeSpec> = HashMap::new();
    let mut tuic_nodes: HashMap<String, aeris_connect::TuicNodeSpec> = HashMap::new();
    let mut socks5_nodes: HashMap<String, aeris_connect::Socks5NodeSpec> = HashMap::new();
    let mut http_nodes: HashMap<String, aeris_connect::HttpNodeSpec> = HashMap::new();
    let mut vless_carriers: HashMap<String, String> = HashMap::new();
    let mut deferred = Vec::new();
    let mut warnings = Vec::new();
    let Some(entries) = doc.proxies() else {
        return Ok(NodeComposition {
            nodes,
            wg_nodes,
            ss_nodes,
            vmess_nodes,
            trojan_nodes,
            anytls_nodes,
            hysteria2_nodes,
            tuic_nodes,
            socks5_nodes,
            http_nodes,
            vless_carriers,
            deferred,
            warnings,
        });
    };
    for entry in entries {
        // Имя: обязательный идентификатор записи (check-поле —
        // но билдер НЕ предполагает гейт).
        let Some(name) = entry.get("name").and_then(|v| v.as_str()) else {
            deferred.push(DeferredNode {
                name: None,
                reason: DeferredReason::MissingName,
            });
            continue;
        };
        // Дубликаты — ОТКАЗ (паритет: тихий «последний победитель»
        // подменил бы маршрут без ведома владельца). Проверяются ВСЕ
        // носители (vless + WG — срез 12-17-iv; SS — M-16а; VMess —
        // M-16б; Trojan — M-16в; AnyTLS — M-16г; Hysteria2 — M-16д;
        // TUIC — M-16е; SOCKS5 — паритет-фоллоу-аут 1а; HTTP —
        // паритет-фоллоу-аут 1б): одно имя — одна нода.
        if nodes.contains_key(name)
            || wg_nodes.contains_key(name)
            || ss_nodes.contains_key(name)
            || vmess_nodes.contains_key(name)
            || trojan_nodes.contains_key(name)
            || anytls_nodes.contains_key(name)
            || hysteria2_nodes.contains_key(name)
            || tuic_nodes.contains_key(name)
            || socks5_nodes.contains_key(name)
            || http_nodes.contains_key(name)
        {
            return Err(NodeCompositionError {
                duplicate_name: name.to_owned(),
            });
        }
        // Носитель: встроенные цели — не диал-ноды.
        let Some(type_name) = entry.get("type").and_then(|v| v.as_str()) else {
            deferred.push(DeferredNode {
                name: Some(name.to_owned()),
                reason: DeferredReason::MissingType,
            });
            continue;
        };
        if builtin_target(type_name) {
            deferred.push(DeferredNode {
                name: Some(name.to_owned()),
                reason: DeferredReason::BuiltinTarget,
            });
            continue;
        }
        // WG-носитель (срез 12-17-iv): шаблон ноги — спецификация
        // сессии + продуктовые поля; провал разбора — честное
        // отложение (типизированная причина, БЕЗ значений).
        if type_name == "wireguard" {
            match build_wg_template(entry) {
                Ok(template) => {
                    // C7 12-40c: честная отчётность консумпции
                    // диал-опций WG-ноды (документный порядок);
                    // C8/12-50C: `smux`-блок WG-карточки — тот же
                    // учёт предупреждений, что и vless-носителя
                    // (brutal-отложение — единый авторитет форм).
                    push_dial_warnings(
                        &mut warnings,
                        name,
                        &template.spec.dial,
                        template.smux.as_ref(),
                    );
                    wg_nodes.insert(name.to_owned(), template);
                }
                Err(_) => {
                    deferred.push(DeferredNode {
                        name: Some(name.to_owned()),
                        reason: DeferredReason::ParseRefused,
                    });
                }
            }
            continue;
        }
        // SS-носитель (M-16а — паритет-программа отложенных
        // протоколов): классический SS ИЛИ ss2022 (дискриминатор —
        // метод карточки). `dialer-proxy`/активный `smux` — честное
        // отложение (каскад/обёртка SS-семейства не заведены —
        // паритет-фоллоу-ауты, документированы в причинах).
        if type_name == "ss" || type_name == "ss2022" {
            let target = entry_target(entry);
            let carrier = entry
                .get("dialer-proxy")
                .and_then(|v| v.as_str())
                .filter(|text| !text.is_empty());
            if carrier.is_some() {
                deferred.push(DeferredNode {
                    name: Some(name.to_owned()),
                    reason: DeferredReason::CarrierUnsupported,
                });
                continue;
            }
            let parsed = if type_name == "ss2022" || is_ss2022_method(entry) {
                aeris_connect::Shadowsocks2022NodeSpec::from_proxy_json(entry, target)
                    .map(SsNodeTemplate::V2022)
            } else {
                aeris_connect::ShadowsocksNodeSpec::from_proxy_json(entry, target)
                    .map(SsNodeTemplate::Classic)
            };
            match parsed {
                Ok(template) => {
                    // `smux`-блок карточки: SS-спека его НЕ разбирает
                    // (тихий игнор солгал бы о поведении) — активный
                    // блок честное отложение; инертен — проходим.
                    let smux_active = entry
                        .get("smux")
                        .and_then(serde_json::Value::as_object)
                        .and_then(|obj| obj.get("enabled"))
                        .and_then(serde_json::Value::as_bool)
                        .unwrap_or(false);
                    if smux_active {
                        deferred.push(DeferredNode {
                            name: Some(name.to_owned()),
                            reason: DeferredReason::SmuxUnsupported,
                        });
                        continue;
                    }
                    // C7 12-40c: честная отчётность консумпции
                    // диал-опций ноды (тот же порядок, что у
                    // vless/WG-носителей).
                    push_dial_warnings(&mut warnings, name, template.dial(), None);
                    ss_nodes.insert(name.to_owned(), template);
                }
                Err(_) => {
                    // Структурная причина НЕ рендерится в текст
                    // (значения профиля недопустимы) — типизированное
                    // знамя (дисциплина ветвей выше).
                    deferred.push(DeferredNode {
                        name: Some(name.to_owned()),
                        reason: DeferredReason::ParseRefused,
                    });
                }
            }
            continue;
        }
        // VMess-носитель (M-16б — паритет-программа отложенных
        // протоколов): шаблон — спецификация сессии (TLS/REALITY/
        // transport-столбцы). `dialer-proxy`/активный `smux` —
        // честное отложение (каскад/обёртка VMess не заведены —
        // паритет-фоллоу-ауты, документированы в причинах; гейты
        // те же, что и у SS-ветки M-16а).
        if type_name == "vmess" {
            let carrier = entry
                .get("dialer-proxy")
                .and_then(|v| v.as_str())
                .filter(|text| !text.is_empty());
            if carrier.is_some() {
                deferred.push(DeferredNode {
                    name: Some(name.to_owned()),
                    reason: DeferredReason::CarrierUnsupported,
                });
                continue;
            }
            match aeris_connect::VmessNodeSpec::from_proxy_json(entry, entry_target(entry)) {
                Ok(spec) => {
                    // `smux`-блок карточки: VMess-спека его НЕ
                    // разбирает (тихий игнор солгал бы о
                    // поведении) — активный блок честное отложение;
                    // инертен — проходим (дисциплина SS-ветки).
                    let smux_active = entry
                        .get("smux")
                        .and_then(serde_json::Value::as_object)
                        .and_then(|obj| obj.get("enabled"))
                        .and_then(serde_json::Value::as_bool)
                        .unwrap_or(false);
                    if smux_active {
                        deferred.push(DeferredNode {
                            name: Some(name.to_owned()),
                            reason: DeferredReason::SmuxUnsupported,
                        });
                        continue;
                    }
                    // C7 12-40c: честная отчётность консумпции
                    // диал-опций ноды (тот же порядок, что у
                    // vless/WG/SS-носителей).
                    push_dial_warnings(&mut warnings, name, &spec.dial, None);
                    vmess_nodes.insert(name.to_owned(), spec);
                }
                Err(_) => {
                    // Структурная причина НЕ рендерится в текст
                    // (значения профиля недопустимы) — типизированное
                    // знамя (дисциплина ветвей выше).
                    deferred.push(DeferredNode {
                        name: Some(name.to_owned()),
                        reason: DeferredReason::ParseRefused,
                    });
                }
            }
            continue;
        }
        // Trojan-носитель (M-16в — паритет-программа отложенных
        // протоколов): шаблон — спецификация сессии (TLS/REALITY/
        // транспорт/SS-слой/shadow-tls/ECH-столбцы). `dialer-proxy`/
        // активный `smux` — честное отложение (каскад/обёртка
        // Trojan не заведены — паритет-фоллоу-ауты, документированы
        // в причинах; гейты те же, что и у SS/VMess-веток).
        if type_name == "trojan" {
            let carrier = entry
                .get("dialer-proxy")
                .and_then(|v| v.as_str())
                .filter(|text| !text.is_empty());
            if carrier.is_some() {
                deferred.push(DeferredNode {
                    name: Some(name.to_owned()),
                    reason: DeferredReason::CarrierUnsupported,
                });
                continue;
            }
            match aeris_connect::TrojanNodeSpec::from_proxy_json(entry, entry_target(entry)) {
                Ok(spec) => {
                    // `smux`-блок карточки: Trojan-спека его НЕ
                    // разбирает (тихий игнор солгал бы о
                    // поведении) — активный блок честное отложение;
                    // инертен — проходим (дисциплина SS/VMess-веток).
                    let smux_active = entry
                        .get("smux")
                        .and_then(serde_json::Value::as_object)
                        .and_then(|obj| obj.get("enabled"))
                        .and_then(serde_json::Value::as_bool)
                        .unwrap_or(false);
                    if smux_active {
                        deferred.push(DeferredNode {
                            name: Some(name.to_owned()),
                            reason: DeferredReason::SmuxUnsupported,
                        });
                        continue;
                    }
                    // C7 12-40c: честная отчётность консумпции
                    // диал-опций ноды (тот же порядок, что у
                    // vless/WG/SS/VMess-носителей).
                    push_dial_warnings(&mut warnings, name, &spec.dial, None);
                    trojan_nodes.insert(name.to_owned(), spec);
                }
                Err(_) => {
                    // Структурная причина НЕ рендерится в текст
                    // (значения профиля недопустимы) — типизированное
                    // знамя (дисциплина ветвей выше).
                    deferred.push(DeferredNode {
                        name: Some(name.to_owned()),
                        reason: DeferredReason::ParseRefused,
                    });
                }
            }
            continue;
        }
        // AnyTLS-носитель (M-16г — паритет-программа отложенных
        // протоколов): шаблон — спецификация сессии (TLS/ECH/trust/
        // пул/udp-столбцы). `dialer-proxy`/активный `smux` — честное
        // отложение (каскад/обёртка AnyTLS не заведены — паритет-
        // фоллоу-ауты, документированы в причинах; mihomo: smux/
        // `dialer-proxy` НЕзависимы от типа адаптера; гейты те же,
        // что и у SS/VMess/Trojan-веток).
        if type_name == "anytls" {
            let carrier = entry
                .get("dialer-proxy")
                .and_then(|v| v.as_str())
                .filter(|text| !text.is_empty());
            if carrier.is_some() {
                deferred.push(DeferredNode {
                    name: Some(name.to_owned()),
                    reason: DeferredReason::CarrierUnsupported,
                });
                continue;
            }
            match aeris_connect::AnytlsNodeSpec::from_proxy_json(entry, entry_target(entry)) {
                Ok(spec) => {
                    // `smux`-блок карточки: AnyTLS-спека его НЕ
                    // разбирает (тихий игнор солгал бы о
                    // поведении) — активный блок честное отложение;
                    // инертен — проходим (дисциплина SS/VMess/Trojan-веток).
                    let smux_active = entry
                        .get("smux")
                        .and_then(serde_json::Value::as_object)
                        .and_then(|obj| obj.get("enabled"))
                        .and_then(serde_json::Value::as_bool)
                        .unwrap_or(false);
                    if smux_active {
                        deferred.push(DeferredNode {
                            name: Some(name.to_owned()),
                            reason: DeferredReason::SmuxUnsupported,
                        });
                        continue;
                    }
                    // C7 12-40c: честная отчётность консумпции
                    // диал-опций ноды (тот же порядок, что у
                    // vless/WG/SS/VMess/Trojan-носителей).
                    push_dial_warnings(&mut warnings, name, &spec.dial, None);
                    anytls_nodes.insert(name.to_owned(), spec);
                }
                Err(_) => {
                    // Структурная причина НЕ рендерится в текст
                    // (значения профиля недопустимы) — типизированное
                    // знамя (дисциплина ветвей выше).
                    deferred.push(DeferredNode {
                        name: Some(name.to_owned()),
                        reason: DeferredReason::ParseRefused,
                    });
                }
            }
            continue;
        }
        // Hysteria2-носитель (M-16д — паритет-программа отложенных
        // протоколов): шаблон — спецификация сессии (TLS/ECH/trust/
        // obfs/hop/realm/CC/окна). `dialer-proxy`/активный `smux` —
        // честное отложение (каскад/обёртка Hysteria2 не заведены —
        // паритет-фоллоу-ауты, документированы в причинах; mihomo:
        // smux/`dialer-proxy` НЕзависимы от типа адаптера; гейты те
        // же, что и у SS/VMess/Trojan/AnyTLS-веток).
        if type_name == "hysteria2" {
            let carrier = entry
                .get("dialer-proxy")
                .and_then(|v| v.as_str())
                .filter(|text| !text.is_empty());
            if carrier.is_some() {
                deferred.push(DeferredNode {
                    name: Some(name.to_owned()),
                    reason: DeferredReason::CarrierUnsupported,
                });
                continue;
            }
            match aeris_connect::Hysteria2NodeSpec::from_proxy_json(entry, entry_target(entry)) {
                Ok(spec) => {
                    // `smux`-блок карточки: Hysteria2-спека его НЕ
                    // разбирает (тихий игнор солгал бы о
                    // поведении) — активный блок честное отложение;
                    // инертен — проходим (дисциплина SS/VMess/Trojan/
                    // AnyTLS-веток).
                    let smux_active = entry
                        .get("smux")
                        .and_then(serde_json::Value::as_object)
                        .and_then(|obj| obj.get("enabled"))
                        .and_then(serde_json::Value::as_bool)
                        .unwrap_or(false);
                    if smux_active {
                        deferred.push(DeferredNode {
                            name: Some(name.to_owned()),
                            reason: DeferredReason::SmuxUnsupported,
                        });
                        continue;
                    }
                    // C7 12-40c: честная отчётность консумпции
                    // диал-опций ноды (тот же порядок, что у
                    // vless/WG/SS/VMess/Trojan/AnyTLS-носителей).
                    push_dial_warnings(&mut warnings, name, &spec.dial, None);
                    hysteria2_nodes.insert(name.to_owned(), spec);
                }
                Err(_) => {
                    // Структурная причина НЕ рендерится в текст
                    // (значения профиля недопустимы) — типизированное
                    // знамя (дисциплина ветвей выше).
                    deferred.push(DeferredNode {
                        name: Some(name.to_owned()),
                        reason: DeferredReason::ParseRefused,
                    });
                }
            }
            continue;
        }
        // TUIC-носитель (M-16е — паритет-программа отложенных
        // протоколов): шаблон — спецификация сессии (TLS/ECH/trust/
        // ALPN/heartbeat/UDP-режим/транспорт-тюнинг). `dialer-proxy`/
        // активный `smux` — честное отложение (каскад/обёртка TUIC не
        // заведены — паритет-фоллоу-ауты, документированы в причинах;
        // mihomo: smux/`dialer-proxy` НЕзависимы от типа адаптера;
        // гейты те же, что и у SS/VMess/Trojan/AnyTLS/Hysteria2-веток).
        if type_name == "tuic" {
            let carrier = entry
                .get("dialer-proxy")
                .and_then(|v| v.as_str())
                .filter(|text| !text.is_empty());
            if carrier.is_some() {
                deferred.push(DeferredNode {
                    name: Some(name.to_owned()),
                    reason: DeferredReason::CarrierUnsupported,
                });
                continue;
            }
            match aeris_connect::TuicNodeSpec::from_proxy_json(entry, entry_target(entry)) {
                Ok(spec) => {
                    // `smux`-блок карточки: TUIC-спека его НЕ
                    // разбирает (тихий игнор солгал бы о
                    // поведении) — активный блок честное отложение;
                    // инертен — проходим (дисциплина SS/VMess/Trojan/
                    // AnyTLS/Hysteria2-веток).
                    let smux_active = entry
                        .get("smux")
                        .and_then(serde_json::Value::as_object)
                        .and_then(|obj| obj.get("enabled"))
                        .and_then(serde_json::Value::as_bool)
                        .unwrap_or(false);
                    if smux_active {
                        deferred.push(DeferredNode {
                            name: Some(name.to_owned()),
                            reason: DeferredReason::SmuxUnsupported,
                        });
                        continue;
                    }
                    // C7 12-40c: честная отчётность консумпции
                    // диал-опций ноды (тот же порядок, что у
                    // vless/WG/SS/VMess/Trojan/AnyTLS/Hysteria2-носителей).
                    push_dial_warnings(&mut warnings, name, &spec.dial, None);
                    tuic_nodes.insert(name.to_owned(), spec);
                }
                Err(_) => {
                    // Структурная причина НЕ рендерится в текст
                    // (значения профиля недопустимы) — типизированное
                    // знамя (дисциплина ветвей выше).
                    deferred.push(DeferredNode {
                        name: Some(name.to_owned()),
                        reason: DeferredReason::ParseRefused,
                    });
                }
            }
            continue;
        }
        // SOCKS5-носитель (паритет-фоллоу-аут 1а — паритет-программа
        // отложенных протоколов): шаблон — спецификация ноды
        // (учётные данные/tls/udp/trust/диал-столбцы). `dialer-proxy`/
        // активный `smux` — честное отложение (каскад/обёртка SOCKS5
        // не заведены — паритет-фоллоу-ауты, документированы в
        // причинах; mihomo: smux/`dialer-proxy` НЕзависимы от типа
        // адаптера; гейты те же, что и у SS/VMess/Trojan/AnyTLS/
        // Hysteria2/TUIC-веток).
        if type_name == "socks5" {
            let carrier = entry
                .get("dialer-proxy")
                .and_then(|v| v.as_str())
                .filter(|text| !text.is_empty());
            if carrier.is_some() {
                deferred.push(DeferredNode {
                    name: Some(name.to_owned()),
                    reason: DeferredReason::CarrierUnsupported,
                });
                continue;
            }
            match aeris_connect::Socks5NodeSpec::from_proxy_json(entry, entry_target(entry)) {
                Ok(spec) => {
                    // `smux`-блок карточки: SOCKS5-спека его НЕ
                    // разбирает (тихий игнор солгал бы о
                    // поведении) — активный блок честное отложение;
                    // инертен — проходим (дисциплина веток-носителей).
                    let smux_active = entry
                        .get("smux")
                        .and_then(serde_json::Value::as_object)
                        .and_then(|obj| obj.get("enabled"))
                        .and_then(serde_json::Value::as_bool)
                        .unwrap_or(false);
                    if smux_active {
                        deferred.push(DeferredNode {
                            name: Some(name.to_owned()),
                            reason: DeferredReason::SmuxUnsupported,
                        });
                        continue;
                    }
                    // C7 12-40c: честная отчётность консумпции
                    // диал-опций ноды (тот же порядок, что у
                    // vless/WG/SS/VMess/Trojan/AnyTLS/Hysteria2/TUIC).
                    push_dial_warnings(&mut warnings, name, &spec.dial, None);
                    socks5_nodes.insert(name.to_owned(), spec);
                }
                Err(_) => {
                    // Структурная причина НЕ рендерится в текст
                    // (значения профиля недопустимы) — типизированное
                    // знамя (дисциплина ветвей выше).
                    deferred.push(DeferredNode {
                        name: Some(name.to_owned()),
                        reason: DeferredReason::ParseRefused,
                    });
                }
            }
            continue;
        }
        // HTTP-носитель (паритет-фоллоу-аут 1б — паритет-программа
        // отложенных протоколов): шаблон — спецификация ноды
        // (учётные данные/tls/sni/кастомные заголовки/trust/диал-
        // столбцы; UDP-столбца НЕТ — паритет `HttpOption`).
        // `dialer-proxy`/активный `smux` — честное отложение
        // (каскад/обёртка HTTP не заведены — паритет-фоллоу-ауты,
        // документированы в причинах; mihomo: smux/`dialer-proxy`
        // НЕзависимы от типа адаптера; гейты те же, что и у
        // SOCKS5/SS/VMess/Trojan/AnyTLS/Hysteria2/TUIC-веток).
        if type_name == "http" {
            let carrier = entry
                .get("dialer-proxy")
                .and_then(|v| v.as_str())
                .filter(|text| !text.is_empty());
            if carrier.is_some() {
                deferred.push(DeferredNode {
                    name: Some(name.to_owned()),
                    reason: DeferredReason::CarrierUnsupported,
                });
                continue;
            }
            match aeris_connect::HttpNodeSpec::from_proxy_json(entry, entry_target(entry)) {
                Ok(spec) => {
                    // `smux`-блок карточки: HTTP-спека его НЕ
                    // разбирает (тихий игнор солгал бы о
                    // поведении) — активный блок честное отложение;
                    // инертен — проходим (дисциплина веток-носителей).
                    let smux_active = entry
                        .get("smux")
                        .and_then(serde_json::Value::as_object)
                        .and_then(|obj| obj.get("enabled"))
                        .and_then(serde_json::Value::as_bool)
                        .unwrap_or(false);
                    if smux_active {
                        deferred.push(DeferredNode {
                            name: Some(name.to_owned()),
                            reason: DeferredReason::SmuxUnsupported,
                        });
                        continue;
                    }
                    // C7 12-40c: честная отчётность консумпции
                    // диал-опций ноды (тот же порядок, что у
                    // vless/WG/SS/VMess/Trojan/AnyTLS/Hysteria2/
                    // TUIC/SOCKS5).
                    push_dial_warnings(&mut warnings, name, &spec.dial, None);
                    http_nodes.insert(name.to_owned(), spec);
                }
                Err(_) => {
                    // Структурная причина НЕ рендерится в текст
                    // (значения профиля недопустимы) — типизированное
                    // знамя (дисциплина ветвей выше).
                    deferred.push(DeferredNode {
                        name: Some(name.to_owned()),
                        reason: DeferredReason::ParseRefused,
                    });
                }
            }
            continue;
        }
        // Носитель-маппинг: vless-форма (носитель `VlessTunDialer`).
        // Catch-all — ЗАЩИТА В ГЛУБИНУ: после паритет-фоллоу-аута 1б
        // ВСЕ протоколы словаря `PROTOCOLS` (`aeris-config` check-
        // гейт) — носители; ветка откладывает НЕИЗВЕСТНЫЕ строки типа
        // (билдер НЕ предполагает гейт — дисциплина отложения: форма
        // проходит через прямой вызов композера вне `check()`).
        if type_name != "vless" {
            deferred.push(DeferredNode {
                name: Some(name.to_owned()),
                reason: DeferredReason::UnsupportedProtocol,
            });
            continue;
        }
        // Стартовый target — честная пара сервер/порт узла (диал-
        // форма заменяет на IP потока — `spec_for`).
        let target = entry_target(entry);
        match NodeSpec::from_proxy_json(entry, target) {
            Ok(spec) => {
                // `dialer-proxy` (срез 12-40 C23c — каскад по образцу
                // WG 12-17-ii-b): имя несущего — TERRITORY несущего
                // диалера (паритет mihomo base.go:212-215); пустая
                // строка = отсутствие (гейт непустоты — aeris-config;
                // билдер НЕ предполагает гейт — дисциплина отложения).
                let carrier = entry
                    .get("dialer-proxy")
                    .and_then(|v| v.as_str())
                    .filter(|text| !text.is_empty())
                    .map(str::to_owned);
                if let Some(carrier) = carrier {
                    vless_carriers.insert(name.to_owned(), carrier);
                }
                // C7 12-40c: честная отчётность консумпции диал-опций
                // ноды (документный порядок); C8 (срез 12-41):
                // `smux`-блок ноды — отложенный brutal.
                push_dial_warnings(&mut warnings, name, &spec.dial, spec.smux.as_ref());
                nodes.insert(name.to_owned(), spec);
            }
            Err(_) => {
                // Структурная причина НЕ рендерится в текст (значения
                // профиля недопустимы) — типизированное знамя.
                deferred.push(DeferredNode {
                    name: Some(name.to_owned()),
                    reason: DeferredReason::ParseRefused,
                });
            }
        }
    }
    Ok(NodeComposition {
        nodes,
        wg_nodes,
        ss_nodes,
        vmess_nodes,
        trojan_nodes,
        anytls_nodes,
        hysteria2_nodes,
        tuic_nodes,
        socks5_nodes,
        http_nodes,
        vless_carriers,
        deferred,
        warnings,
    })
}

/// Стартовый target записи (сервер/порт узла — честная пара; диал-
/// форма заменяет на IP потока). Отсутствующие/не-целые формы —
/// нулевые (гейт формы — `aeris-config`; билдер НЕ предполагает
/// гейт — дисциплина отложения).
fn entry_target(entry: &serde_json::Value) -> TargetSpec {
    TargetSpec {
        host: entry
            .get("server")
            .and_then(|v| v.as_str())
            .unwrap_or_default()
            .to_owned(),
        port: entry
            .get("port")
            .and_then(|v| v.as_u64())
            .and_then(|p| u16::try_from(p).ok())
            .unwrap_or(0),
    }
}

/// C7 12-40c: предупреждения консумпции диал-опций одной ноды
/// (документный порядок — детерминизм отчётов). `mptcp` — тихий no-op
/// (решение C7), `tfo` консумируется ленивой early-data обёрткой
/// (срез 12-40d), `ip-version`/`interface-name` консумируются диал-
/// сайтами — предупреждений не несут. C8 (срез 12-41): `smux`-блок
/// — предупреждение об отложенном brutal-режиме (После диал-
/// предупреждений — документный порядок).
fn push_dial_warnings(
    warnings: &mut Vec<NodeWarning>,
    name: &str,
    dial: &aeris_connect::DialOptions,
    smux: Option<&aeris_connect::SmuxOptions>,
) {
    if dial.routing_mark != 0 {
        warnings.push(NodeWarning::RoutingMarkUnsupported {
            name: name.to_owned(),
        });
    }
    // C8 (срез 12-41): brutal-режим отложен (пул [`aeris_singmux`]
    // его не применяет) — честное предупреждение; неактивный блок
    // (`enabled: false`) инертен ЦЕЛИКОМ — предупреждения нет.
    if smux.is_some_and(|options| options.enabled && options.brutal.enabled) {
        warnings.push(NodeWarning::SmuxBrutalDeferred {
            name: name.to_owned(),
        });
    }
}

/// Разбор WG-шаблона (срез 12-17-iv): спецификация сессии —
/// [`WireGuardNodeSpec::from_proxy_json`] (единственный
/// семантический авторитет WG-формы; продуктовые поля инертны для
/// connect-слоя — mod.rs:303-307); продуктовые поля документа
/// (`ip`/`mtu`/`allowed-ips`) — для [`WgLegOptions`](crate::wg_leg).
/// Отказ — типизированный (значения профиля НЕ рендерятся).
fn build_wg_template(
    entry: &serde_json::Value,
) -> Result<WgNodeTemplate, aeris_connect::WireGuardConnectError> {
    // `dialer-proxy` — поле несущего `aeris-core`, НЕ ключ WG-коннекта:
    // снимается ДО разбора сессии (`from_proxy_json` fail-closed по
    // неизвестным ключам — защита в глубину, mod.rs:762).
    // `smux` (срез 12-50C P6) — тот же приём: блок карточки НЕ
    // принадлежит WG-спеке сессии (паритет parser.go:234-248 —
    // обёртка уровня АДАПТЕРА, не коннекта); консумпция — шаблон.
    let mut session_entry = entry.clone();
    if let Some(obj) = session_entry.as_object_mut() {
        obj.remove("dialer-proxy");
        obj.remove("smux");
    }
    // `smux`: общий парсер блока (`SmuxOptions::from_proxy` — тот же
    // авторитет форм, что и vless-носителя; гейт `aeris-config`
    // применяет `check_smux_option` ко ВСЕМ карточкам — здесь
    // fail-closed для прямых вызывающих сторон). Парсер читает ключ
    // `smux` ИЗ ПЕРЕДАННОЙ КАРТЫ — разбираем по ОРИГИНАЛЬНОЙ записи
    // (до снятия ключа из сессионной копии).
    let smux = match entry.as_object() {
        Some(obj) => aeris_connect::SmuxOptions::from_proxy(obj)
            .map_err(|_| aeris_connect::WireGuardConnectError::InvalidField("smux"))?,
        None => None,
    };
    let spec = aeris_connect::WireGuardNodeSpec::from_proxy_json(&session_entry)?;
    // `ip`: строго IPv4-строка (нога 12-17-i — IPv4); невалидная —
    // отказ шаблона (честное отложение записи, не тихий дефолт).
    let local_ipv4 = match entry.get("ip").and_then(|v| v.as_str()) {
        None => None,
        Some(text) => Some(
            text.parse::<std::net::Ipv4Addr>()
                .map_err(|_| aeris_connect::WireGuardConnectError::InvalidField("ip"))?,
        ),
    };
    // `mtu`: u32-поле (якорь WG-профиля 1420 — если поле отсутствует);
    // ноль — отказ шаблона (профиль терминации немыслим без MTU).
    let mtu = match entry.get("mtu").and_then(|v| v.as_u64()) {
        None => None,
        Some(0) => {
            return Err(aeris_connect::WireGuardConnectError::InvalidField("mtu"));
        }
        Some(value) => Some(
            u32::try_from(value)
                .map_err(|_| aeris_connect::WireGuardConnectError::InvalidField("mtu"))?,
        ),
    };
    // `allowed-ips`: строка ИЛИ массив (shape-гейт aeris-config
    // protocol.rs:349-352 — обе формы допустимы документом).
    let allowed_ips = match entry.get("allowed-ips") {
        None => Vec::new(),
        Some(serde_json::Value::String(text)) => vec![text.clone()],
        Some(serde_json::Value::Array(items)) => items
            .iter()
            .map(|item| {
                item.as_str().map(str::to_owned).ok_or(
                    aeris_connect::WireGuardConnectError::InvalidField("allowed-ips"),
                )
            })
            .collect::<Result<Vec<String>, _>>()?,
        Some(_) => {
            return Err(aeris_connect::WireGuardConnectError::InvalidField(
                "allowed-ips",
            ));
        }
    };
    // `dialer-proxy`: имя несущего (подрез 12-17-ii-b); пустая
    // строка = отсутствие (гейт непустоты — aeris-config).
    let dialer_proxy = match entry.get("dialer-proxy").and_then(|v| v.as_str()) {
        Some(text) if !text.is_empty() => Some(text.to_owned()),
        _ => None,
    };
    Ok(WgNodeTemplate {
        spec,
        local_ipv4,
        mtu,
        allowed_ips,
        dialer_proxy,
        smux,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The vless-запись-фикстура (минимальная валидная форма
    /// `from_proxy_json`: uuid/server/port/network-дефолт/tls).
    fn vless(name: &str, server: &str) -> serde_json::Value {
        serde_json::json!({
            "name": name,
            "type": "vless",
            "server": server,
            "port": 443,
            "uuid": "11111111-2222-3333-4444-555555555555",
            "tls": true,
        })
    }

    fn document(proxies: serde_json::Value) -> ConfigDocument {
        let source = format!("mode: rule\nproxies: {proxies}\n");
        ConfigDocument::parse(source).expect("parse")
    }

    // ===== тесты =====

    #[test]
    fn vless_entries_map_to_node_templates() {
        let doc = document(serde_json::json!([
            vless("node-a", "a.example"),
            vless("node-b", "b.example"),
        ]));
        let comp = compose_nodes(&doc).expect("compose");
        assert_eq!(comp.nodes().len(), 2, "{:?}", comp.deferred());
        assert!(comp.deferred().is_empty());
        let spec = comp.nodes().get("node-a").expect("node-a");
        assert_eq!(spec.server, "a.example");
        assert_eq!(spec.port, 443);
        // Стартовый target — честная пара сервер/порт (диал-форма
        // заменит — `spec_for`).
        assert_eq!(spec.target.host, "a.example");
        assert_eq!(spec.target.port, 443);
    }

    #[test]
    fn foreign_protocols_are_deferred_honestly() {
        // VMess (M-16б), Trojan (M-16в), AnyTLS (M-16г), Hysteria2
        // (M-16д), TUIC (M-16е), SOCKS5 (паритет-фоллоу-аут 1а) и
        // HTTP (паритет-фоллоу-аут 1б) — УЖЕ носители (см.
        // `vmess_entries_map_to_templates` /
        // `trojan_entries_map_to_templates` /
        // `anytls_entries_map_to_templates` /
        // `hysteria2_entries_map_to_templates` /
        // `tuic_entries_map_to_templates` /
        // `socks5_entries_map_to_templates` /
        // `http_entries_map_to_templates`). Catch-all ветка
        // композера — защита в глубину: после 1б ВСЕ протоколы
        // словаря `PROTOCOLS` — носители; откладываются НЕИЗВЕСТНЫЕ
        // строки типа (форма проходит прямой вызов композера вне
        // check-гейта `aeris-config` — билдер НЕ предполагает гейт).
        let doc = document(serde_json::json!([
            vless("node-a", "a.example"),
            { "name": "x1", "type": "shadowfax", "server": "a.example", "port": 8080 },
            { "name": "built", "type": "DIRECT" },
        ]));
        let comp = compose_nodes(&doc).expect("compose");
        assert_eq!(comp.nodes().len(), 1, "валидная нода выжила");
        // Отложенные — в документном порядке (детерминизм).
        assert_eq!(
            comp.deferred(),
            &[
                DeferredNode {
                    name: Some("x1".to_owned()),
                    reason: DeferredReason::UnsupportedProtocol,
                },
                DeferredNode {
                    name: Some("built".to_owned()),
                    reason: DeferredReason::BuiltinTarget,
                },
            ]
        );
    }

    /// VMess-запись-фикстура (минимальная валидная форма парсера:
    /// uuid/server/port/tls/cipher — гейт `aeris-config` + защита в
    /// глубину `vmess.rs`; `cipher: auto` — обязательное поле
    /// разбора, прецедент `vmess_json` тестов `aeris-connect`).
    fn vmess(name: &str, server: &str) -> serde_json::Value {
        serde_json::json!({
            "name": name,
            "type": "vmess",
            "server": server,
            "port": 8443,
            "uuid": "11111111-2222-3333-4444-555555555555",
            "cipher": "auto",
            "tls": true,
        })
    }

    /// VMess-ноды маппятся в реестр (M-16б): валидная запись живёт,
    /// гейты `dialer-proxy`/активный `smux` — честное отложение,
    /// провал разбора — `ParseRefused` (дисциплина ветвей).
    #[test]
    fn vmess_entries_map_to_templates() {
        let mut with_carrier = vmess("vm-carrier", "c.example");
        with_carrier["dialer-proxy"] = serde_json::json!("node-a");
        let mut with_smux = vmess("vm-smux", "s.example");
        with_smux["smux"] = serde_json::json!({ "enabled": true });
        let mut broken = vmess("vm-bad", "b.example");
        // AUD-T3A-09: `tls: false` БОЛЬШЕ НЕ провал разбора
        // (CONFIGURATION дефолт `false` — plaintext легален);
        // провал моделируется строгой формой порта.
        broken["port"] = serde_json::json!("8443");
        let doc = document(serde_json::json!([
            vmess("vm-good", "g.example"),
            with_carrier,
            with_smux,
            broken,
        ]));
        let comp = compose_nodes(&doc).expect("compose");
        assert!(comp.vmess_nodes().contains_key("vm-good"));
        // Гейты — в документном порядке (детерминизм).
        assert_eq!(
            comp.deferred(),
            &[
                DeferredNode {
                    name: Some("vm-carrier".to_owned()),
                    reason: DeferredReason::CarrierUnsupported,
                },
                DeferredNode {
                    name: Some("vm-smux".to_owned()),
                    reason: DeferredReason::SmuxUnsupported,
                },
                DeferredNode {
                    name: Some("vm-bad".to_owned()),
                    reason: DeferredReason::ParseRefused,
                },
            ]
        );
        // Стартовый target — честная пара сервер/порт узла.
        let spec = comp.vmess_nodes().get("vm-good").expect("vm-good");
        assert_eq!(spec.server, "g.example");
        assert_eq!(spec.port, 8443);
        assert_eq!(spec.target.host, "g.example");
    }

    /// Дубликаты имён проверяются ВСЕМИ носителями (M-16б): имя
    /// VMess-ноды не может пересечься с vless/SS/WG (тихий
    /// «последний победитель» подменил бы маршрут).
    #[test]
    fn vmess_duplicate_names_refuse_the_composition() {
        let doc = document(serde_json::json!([
            vmess("dup", "a.example"),
            vless("dup", "b.example"),
        ]));
        let error = compose_nodes(&doc).expect_err("duplicate refuses");
        assert_eq!(error.duplicate_name, "dup");
    }

    /// Trojan-запись-фикстура (минимальная валидная форма парсера:
    /// password/server/port/tls — гейты `trojan.rs`: password
    /// обязателен непустым, `tls: true` обязателен; дисциплина
    /// фикстур `vmess`).
    fn trojan(name: &str, server: &str) -> serde_json::Value {
        serde_json::json!({
            "name": name,
            "type": "trojan",
            "server": server,
            "port": 443,
            "password": "k9Jx2mQpL7vR4wNs",
            "tls": true,
        })
    }

    /// Trojan-ноды маппятся в реестр (M-16в): валидная запись живёт,
    /// гейты `dialer-proxy`/активный `smux` — честное отложение,
    /// провал разбора — `ParseRefused` (дисциплина ветвей SS/VMess).
    #[test]
    fn trojan_entries_map_to_templates() {
        let mut with_carrier = trojan("tj-carrier", "c.example");
        with_carrier["dialer-proxy"] = serde_json::json!("node-a");
        let mut with_smux = trojan("tj-smux", "s.example");
        with_smux["smux"] = serde_json::json!({ "enabled": true });
        let mut broken = trojan("tj-bad", "b.example");
        broken["tls"] = serde_json::json!(false);
        let doc = document(serde_json::json!([
            trojan("tj-good", "g.example"),
            with_carrier,
            with_smux,
            broken,
        ]));
        let comp = compose_nodes(&doc).expect("compose");
        assert!(comp.trojan_nodes().contains_key("tj-good"));
        // Гейты — в документном порядке (детерминизм).
        assert_eq!(
            comp.deferred(),
            &[
                DeferredNode {
                    name: Some("tj-carrier".to_owned()),
                    reason: DeferredReason::CarrierUnsupported,
                },
                DeferredNode {
                    name: Some("tj-smux".to_owned()),
                    reason: DeferredReason::SmuxUnsupported,
                },
                DeferredNode {
                    name: Some("tj-bad".to_owned()),
                    reason: DeferredReason::ParseRefused,
                },
            ]
        );
        // Стартовый target — честная пара сервер/порт узла.
        let spec = comp.trojan_nodes().get("tj-good").expect("tj-good");
        assert_eq!(spec.server, "g.example");
        assert_eq!(spec.port, 443);
        assert_eq!(spec.target.host, "g.example");
    }

    /// Дубликаты имён — по ВСЕМ носителям (M-16в): имя Trojan-ноды
    /// не может пересечься с vless/SS/VMess/WG.
    #[test]
    fn trojan_duplicate_names_refuse_the_composition() {
        let doc = document(serde_json::json!([
            trojan("dup", "a.example"),
            vless("dup", "b.example"),
        ]));
        let error = compose_nodes(&doc).expect_err("duplicate refuses");
        assert_eq!(error.duplicate_name, "dup");
    }

    /// AnyTLS-запись-фикстура (минимальная валидная форма парсера:
    /// `password` обязателен непустым; `tls` НЕ обязателен —
    /// absent/null/true ок, `tls: false` → отложен; дисциплина
    /// фикстур `vmess`/`trojan`).
    fn anytls(name: &str, server: &str) -> serde_json::Value {
        serde_json::json!({
            "name": name,
            "type": "anytls",
            "server": server,
            "port": 443,
            "password": "k9Jx2mQpL7vR4wNs",
        })
    }

    /// AnyTLS-ноды маппятся в реестр (M-16г): валидная запись живёт,
    /// гейты `dialer-proxy`/активный `smux` — честное отложение,
    /// провал разбора — `ParseRefused` (дисциплина ветвей
    /// SS/VMess/Trojan).
    #[test]
    fn anytls_entries_map_to_templates() {
        let mut with_carrier = anytls("at-carrier", "c.example");
        with_carrier["dialer-proxy"] = serde_json::json!("node-a");
        let mut with_smux = anytls("at-smux", "s.example");
        with_smux["smux"] = serde_json::json!({ "enabled": true });
        let mut broken = anytls("at-bad", "b.example");
        broken["tls"] = serde_json::json!(false);
        let doc = document(serde_json::json!([
            anytls("at-good", "g.example"),
            with_carrier,
            with_smux,
            broken,
        ]));
        let comp = compose_nodes(&doc).expect("compose");
        assert!(comp.anytls_nodes().contains_key("at-good"));
        // Гейты — в документном порядке (детерминизм).
        assert_eq!(
            comp.deferred(),
            &[
                DeferredNode {
                    name: Some("at-carrier".to_owned()),
                    reason: DeferredReason::CarrierUnsupported,
                },
                DeferredNode {
                    name: Some("at-smux".to_owned()),
                    reason: DeferredReason::SmuxUnsupported,
                },
                DeferredNode {
                    name: Some("at-bad".to_owned()),
                    reason: DeferredReason::ParseRefused,
                },
            ]
        );
        // Стартовый target — честная пара сервер/порт узла.
        let spec = comp.anytls_nodes().get("at-good").expect("at-good");
        assert_eq!(spec.server, "g.example");
        assert_eq!(spec.port, 443);
        assert_eq!(spec.target.host, "g.example");
    }

    /// Дубликаты имён — по ВСЕМ носителям (M-16г): имя AnyTLS-ноды
    /// не может пересечься с vless/SS/VMess/Trojan/WG.
    #[test]
    fn anytls_duplicate_names_refuse_the_composition() {
        let doc = document(serde_json::json!([
            anytls("dup", "a.example"),
            vless("dup", "b.example"),
        ]));
        let error = compose_nodes(&doc).expect_err("duplicate refuses");
        assert_eq!(error.duplicate_name, "dup");
    }

    /// Hysteria2-запись-фикстура (минимальная валидная форма парсера:
    /// `password` обязателен непустым; `tls: false` отвергается
    /// парсером — Hysteria2 ВСЕГДА TLS-протокол; дисциплина фикстур
    /// `vmess`/`trojan`/`anytls`).
    fn hysteria2(name: &str, server: &str) -> serde_json::Value {
        serde_json::json!({
            "name": name,
            "type": "hysteria2",
            "server": server,
            "port": 443,
            "password": "k9Jx2mQpL7vR4wNs",
        })
    }

    /// Hysteria2-ноды маппятся в реестр (M-16д): валидная запись
    /// живёт, гейты `dialer-proxy`/активный `smux` — честное
    /// отложение, провал разбора — `ParseRefused` (дисциплина ветвей
    /// SS/VMess/Trojan/AnyTLS).
    #[test]
    fn hysteria2_entries_map_to_templates() {
        let mut with_carrier = hysteria2("hy-carrier", "c.example");
        with_carrier["dialer-proxy"] = serde_json::json!("node-a");
        let mut with_smux = hysteria2("hy-smux", "s.example");
        with_smux["smux"] = serde_json::json!({ "enabled": true });
        let mut broken = hysteria2("hy-bad", "b.example");
        broken["tls"] = serde_json::json!(false);
        let doc = document(serde_json::json!([
            hysteria2("hy-good", "g.example"),
            with_carrier,
            with_smux,
            broken,
        ]));
        let comp = compose_nodes(&doc).expect("compose");
        assert!(comp.hysteria2_nodes().contains_key("hy-good"));
        // Гейты — в документном порядке (детерминизм).
        assert_eq!(
            comp.deferred(),
            &[
                DeferredNode {
                    name: Some("hy-carrier".to_owned()),
                    reason: DeferredReason::CarrierUnsupported,
                },
                DeferredNode {
                    name: Some("hy-smux".to_owned()),
                    reason: DeferredReason::SmuxUnsupported,
                },
                DeferredNode {
                    name: Some("hy-bad".to_owned()),
                    reason: DeferredReason::ParseRefused,
                },
            ]
        );
        // Стартовый target — честная пара сервер/порт узла.
        let spec = comp.hysteria2_nodes().get("hy-good").expect("hy-good");
        assert_eq!(spec.server, "g.example");
        assert_eq!(spec.port, 443);
        assert_eq!(spec.target.host, "g.example");
    }

    /// Дубликаты имён — по ВСЕМ носителям (M-16д): имя Hysteria2-ноды
    /// не может пересечься с vless/SS/VMess/Trojan/AnyTLS/WG.
    #[test]
    fn hysteria2_duplicate_names_refuse_the_composition() {
        let doc = document(serde_json::json!([
            hysteria2("dup", "a.example"),
            vless("dup", "b.example"),
        ]));
        let error = compose_nodes(&doc).expect_err("duplicate refuses");
        assert_eq!(error.duplicate_name, "dup");
    }

    /// TUIC-запись-фикстура (минимальная валидная форма парсера:
    /// `uuid` канонический 8-4-4-4-12 + `password` непустой;
    /// дисциплина фикстур `vmess`/`trojan`/`anytls`/`hysteria2`).
    fn tuic(name: &str, server: &str) -> serde_json::Value {
        serde_json::json!({
            "name": name,
            "type": "tuic",
            "server": server,
            "port": 443,
            "uuid": "00000000-0000-0000-0000-000000000001",
            "password": "k9Jx2mQpL7vR4wNs",
        })
    }

    /// TUIC-ноды маппятся в реестр (M-16е): валидная запись живёт,
    /// гейты `dialer-proxy`/активный `smux` — честное отложение,
    /// провал разбора — `ParseRefused` (дисциплина ветвей
    /// SS/VMess/Trojan/AnyTLS/Hysteria2).
    #[test]
    fn tuic_entries_map_to_templates() {
        let mut with_carrier = tuic("tu-carrier", "c.example");
        with_carrier["dialer-proxy"] = serde_json::json!("node-a");
        let mut with_smux = tuic("tu-smux", "s.example");
        with_smux["smux"] = serde_json::json!({ "enabled": true });
        let mut broken = tuic("tu-bad", "b.example");
        broken["uuid"] = serde_json::json!("не-канонический-uuid");
        let doc = document(serde_json::json!([
            tuic("tu-good", "g.example"),
            with_carrier,
            with_smux,
            broken,
        ]));
        let comp = compose_nodes(&doc).expect("compose");
        assert!(comp.tuic_nodes().contains_key("tu-good"));
        // Гейты — в документном порядке (детерминизм).
        assert_eq!(
            comp.deferred(),
            &[
                DeferredNode {
                    name: Some("tu-carrier".to_owned()),
                    reason: DeferredReason::CarrierUnsupported,
                },
                DeferredNode {
                    name: Some("tu-smux".to_owned()),
                    reason: DeferredReason::SmuxUnsupported,
                },
                DeferredNode {
                    name: Some("tu-bad".to_owned()),
                    reason: DeferredReason::ParseRefused,
                },
            ]
        );
        // Стартовый target — честная пара сервер/порт узла.
        let spec = comp.tuic_nodes().get("tu-good").expect("tu-good");
        assert_eq!(spec.server, "g.example");
        assert_eq!(spec.port, 443);
        assert_eq!(spec.target.host, "g.example");
    }

    /// Дубликаты имён — по ВСЕМ носителям (M-16е): имя TUIC-ноды не
    /// может пересечься с vless/SS/VMess/Trojan/AnyTLS/Hysteria2/WG.
    #[test]
    fn tuic_duplicate_names_refuse_the_composition() {
        let doc = document(serde_json::json!([
            tuic("dup", "a.example"),
            vless("dup", "b.example"),
        ]));
        let error = compose_nodes(&doc).expect_err("duplicate refuses");
        assert_eq!(error.duplicate_name, "dup");
    }

    /// SOCKS5-запись-фикстура (минимальная валидная форма парсера:
    /// server/port; учётные данные/tls/udp ОПЦИОНАЛЬНЫ — plaintext
    /// SOCKS5 легален, паритет `omitempty` mihomo `Socks5Option`;
    /// дисциплина фикстур `vmess`/`trojan`).
    fn socks5(name: &str, server: &str) -> serde_json::Value {
        serde_json::json!({
            "name": name,
            "type": "socks5",
            "server": server,
            "port": 1080,
        })
    }

    /// SOCKS5-ноды маппятся в реестр (паритет-фоллоу-аут 1а):
    /// валидная запись живёт, гейты `dialer-proxy`/активный `smux` —
    /// честное отложение, провал разбора — `ParseRefused`
    /// (дисциплина ветвей-носителей).
    #[test]
    fn socks5_entries_map_to_templates() {
        let mut with_carrier = socks5("s5-carrier", "c.example");
        with_carrier["dialer-proxy"] = serde_json::json!("node-a");
        let mut with_smux = socks5("s5-smux", "s.example");
        with_smux["smux"] = serde_json::json!({ "enabled": true });
        let mut broken = socks5("s5-bad", "b.example");
        // Не-строковый username — отказ спеки (`aeris-connect`).
        broken["username"] = serde_json::json!(42);
        let doc = document(serde_json::json!([
            socks5("s5-good", "g.example"),
            with_carrier,
            with_smux,
            broken,
        ]));
        let comp = compose_nodes(&doc).expect("compose");
        assert!(comp.socks5_nodes().contains_key("s5-good"));
        // Гейты — в документном порядке (детерминизм).
        assert_eq!(
            comp.deferred(),
            &[
                DeferredNode {
                    name: Some("s5-carrier".to_owned()),
                    reason: DeferredReason::CarrierUnsupported,
                },
                DeferredNode {
                    name: Some("s5-smux".to_owned()),
                    reason: DeferredReason::SmuxUnsupported,
                },
                DeferredNode {
                    name: Some("s5-bad".to_owned()),
                    reason: DeferredReason::ParseRefused,
                },
            ]
        );
        // Стартовый target — честная пара сервер/порт узла.
        let spec = comp.socks5_nodes().get("s5-good").expect("s5-good");
        assert_eq!(spec.server, "g.example");
        assert_eq!(spec.port, 1080);
        assert_eq!(spec.target.host, "g.example");
    }

    /// Дубликаты имён — по ВСЕМ носителям (паритет-фоллоу-аут 1а):
    /// имя SOCKS5-ноды не может пересечься с
    /// vless/SS/VMess/Trojan/AnyTLS/Hysteria2/TUIC/WG.
    #[test]
    fn socks5_duplicate_names_refuse_the_composition() {
        let doc = document(serde_json::json!([
            socks5("dup", "a.example"),
            vless("dup", "b.example"),
        ]));
        let error = compose_nodes(&doc).expect_err("duplicate refuses");
        assert_eq!(error.duplicate_name, "dup");
    }

    /// HTTP-запись-фикстура (минимальная валидная форма парсера:
    /// server/port; учётные данные/tls/sni/headers ОПЦИОНАЛЬНЫ —
    /// plaintext HTTP-прокси легален, паритет `omitempty` mihomo
    /// `HttpOption`; дисциплина фикстур `vmess`/`trojan`/`socks5`).
    fn http(name: &str, server: &str) -> serde_json::Value {
        serde_json::json!({
            "name": name,
            "type": "http",
            "server": server,
            "port": 8080,
        })
    }

    /// HTTP-ноды маппятся в реестр (паритет-фоллоу-аут 1б): валидная
    /// запись живёт, гейты `dialer-proxy`/активный `smux` — честное
    /// отложение, провал разбора — `ParseRefused` (дисциплина
    /// ветвей-носителей).
    #[test]
    fn http_entries_map_to_templates() {
        let mut with_carrier = http("h-carrier", "c.example");
        with_carrier["dialer-proxy"] = serde_json::json!("node-a");
        let mut with_smux = http("h-smux", "s.example");
        with_smux["smux"] = serde_json::json!({ "enabled": true });
        let mut broken = http("h-bad", "b.example");
        // Не-строковый username — отказ спеки (`aeris-connect`).
        broken["username"] = serde_json::json!(42);
        let doc = document(serde_json::json!([
            http("h-good", "g.example"),
            with_carrier,
            with_smux,
            broken,
        ]));
        let comp = compose_nodes(&doc).expect("compose");
        assert!(comp.http_nodes().contains_key("h-good"));
        // Гейты — в документном порядке (детерминизм).
        assert_eq!(
            comp.deferred(),
            &[
                DeferredNode {
                    name: Some("h-carrier".to_owned()),
                    reason: DeferredReason::CarrierUnsupported,
                },
                DeferredNode {
                    name: Some("h-smux".to_owned()),
                    reason: DeferredReason::SmuxUnsupported,
                },
                DeferredNode {
                    name: Some("h-bad".to_owned()),
                    reason: DeferredReason::ParseRefused,
                },
            ]
        );
        // Стартовый target — честная пара сервер/порт узла.
        let spec = comp.http_nodes().get("h-good").expect("h-good");
        assert_eq!(spec.server, "g.example");
        assert_eq!(spec.port, 8080);
        assert_eq!(spec.target.host, "g.example");
    }

    /// Дубликаты имён — по ВСЕМ носителям (паритет-фоллоу-аут 1б):
    /// имя HTTP-ноды не может пересечься с
    /// vless/SS/VMess/Trojan/AnyTLS/Hysteria2/TUIC/SOCKS5/WG.
    #[test]
    fn http_duplicate_names_refuse_the_composition() {
        let doc = document(serde_json::json!([
            http("dup", "a.example"),
            vless("dup", "b.example"),
        ]));
        let error = compose_nodes(&doc).expect_err("duplicate refuses");
        assert_eq!(error.duplicate_name, "dup");
    }

    #[test]
    fn a_refused_entry_defers_and_the_siblings_survive() {
        // AUD-T3A-09: `tls: false` БОЛЬШЕ НЕ провал разбора
        // (CONFIGURATION дефолт `false` — plaintext легален);
        // отложение моделируется строгой формой порта — валидные
        // соседи живут.
        let mut broken = vless("bad", "b.example");
        broken["port"] = serde_json::json!("443");
        let doc = document(serde_json::json!([broken, vless("good", "g.example")]));
        let comp = compose_nodes(&doc).expect("compose");
        assert_eq!(comp.nodes().len(), 1);
        assert!(comp.nodes().contains_key("good"));
        assert_eq!(
            comp.deferred(),
            &[DeferredNode {
                name: Some("bad".to_owned()),
                reason: DeferredReason::ParseRefused,
            }]
        );
    }

    #[test]
    fn duplicate_names_refuse_the_composition() {
        // Паритет mihomo config.go:910-912: дубль имени — ошибка
        // конфигурации (НЕ тихий «последний победитель»).
        let doc = document(serde_json::json!([
            vless("dup", "a.example"),
            vless("dup", "b.example"),
        ]));
        let error = compose_nodes(&doc).expect_err("duplicate refuses");
        assert_eq!(error.duplicate_name, "dup");
    }

    #[test]
    fn an_absent_section_composes_empty() {
        // Секция отсутствует — пустая композиция (честно: прокси-
        // ноль; маршруты решают цепи).
        let doc = ConfigDocument::parse("mode: rule\n".to_owned()).expect("parse");
        let comp = compose_nodes(&doc).expect("compose");
        assert!(comp.nodes().is_empty());
        assert!(comp.deferred().is_empty());
    }

    #[test]
    fn unnamed_and_typeless_entries_defer() {
        // Имя отсутствует — запись не разбиралась (имени нет);
        // тип отсутствует — носитель неизвестен.
        let doc = document(serde_json::json!([
            { "server": "x.example", "port": 443, "type": "vless",
              "uuid": "11111111-2222-3333-4444-555555555555", "tls": true },
            { "name": "no-type", "server": "y.example", "port": 443 },
        ]));
        let comp = compose_nodes(&doc).expect("compose");
        assert!(comp.nodes().is_empty());
        assert_eq!(
            comp.deferred(),
            &[
                DeferredNode {
                    name: None,
                    reason: DeferredReason::MissingName,
                },
                DeferredNode {
                    name: Some("no-type".to_owned()),
                    reason: DeferredReason::MissingType,
                },
            ]
        );
    }

    // ===== WG-носитель (срез 12-17-iv) =====

    /// Тестовая пара WG-ключей (base64-32 байта — форма
    /// `WireGuardProxyConfig::new`).
    fn wg_keys() -> (String, String) {
        use base64::Engine as _;
        let enc = base64::engine::general_purpose::STANDARD;
        (enc.encode([0xAAu8; 32]), enc.encode([0xBBu8; 32]))
    }

    /// WG-запись-фикстура (минимальная валидная форма
    /// `from_proxy_json` + продуктовые поля документа).
    fn wg_entry(name: &str, with_product_fields: bool) -> serde_json::Value {
        let (priv_key, pub_key) = wg_keys();
        let mut entry = serde_json::json!({
            "name": name,
            "type": "wireguard",
            "server": "wg.example",
            "port": 51820,
            "private-key": priv_key,
            "public-key": pub_key,
        });
        if with_product_fields {
            entry["ip"] = serde_json::json!("10.8.0.7");
            entry["mtu"] = serde_json::json!(1380);
            entry["allowed-ips"] = serde_json::json!(["0.0.0.0/0", "::/0"]);
        }
        entry
    }

    #[test]
    fn wg_entries_map_to_leg_templates_with_product_fields() {
        let doc = document(serde_json::json!([
            wg_entry("wg-a", true),
            vless("node-a", "a.example"),
        ]));
        let comp = compose_nodes(&doc).expect("compose");
        assert!(comp.deferred().is_empty(), "{:?}", comp.deferred());
        assert_eq!(comp.nodes().len(), 1, "vless-нода выжила");
        let template = comp.wg_nodes().get("wg-a").expect("wg-a");
        // Продуктовые поля закартированы (инертны до сборки ноги).
        assert_eq!(
            template.local_ipv4,
            Some(std::net::Ipv4Addr::new(10, 8, 0, 7))
        );
        assert_eq!(template.mtu, Some(1380));
        assert_eq!(template.allowed_ips, vec!["0.0.0.0/0", "::/0"]);
        // Эндпоинт сессии — из записи.
        assert_eq!(template.spec.config.server, "wg.example");
        assert_eq!(template.spec.config.port, 51820);
    }

    #[test]
    fn wg_entry_without_product_fields_keeps_defaults() {
        // `ip`/`mtu`/`allowed-ips` отсутствуют — шаблон с `None`/
        // пустым списком (дефолты живёт в `WgLegOptions`).
        let doc = document(serde_json::json!([wg_entry("wg-b", false)]));
        let comp = compose_nodes(&doc).expect("compose");
        let template = comp.wg_nodes().get("wg-b").expect("wg-b");
        assert_eq!(template.local_ipv4, None);
        assert_eq!(template.mtu, None);
        assert!(template.allowed_ips.is_empty());
        // 12-50C: `smux` НЕ задан — `None` (нулевая форма D-66 п.1).
        assert!(template.smux.is_none());
    }

    /// 12-50C P6: `smux`-блок WG-карточки — паритет mihomo
    /// `parser.go:234-248` (обёртка НЕзависима от типа адаптера):
    /// блок консумируется шаблоном (ключ снят ДО сессионного разбора
    /// — `from_proxy_json` fail-closed по неизвестным ключам);
    /// активный блок + brutal → предупреждение отложения (единый
    /// авторитет форм с vless-носителем).
    #[test]
    fn wg_entry_smux_block_is_consumed_by_the_template() {
        let mut entry = wg_entry("wg-s", false);
        entry["smux"] = serde_json::json!({
            "enabled": true,
            "protocol": "smux",
            "max-connections": 4,
        });
        let doc = document(serde_json::json!([entry]));
        let comp = compose_nodes(&doc).expect("compose");
        assert!(comp.deferred().is_empty(), "{:?}", comp.deferred());
        let template = comp.wg_nodes().get("wg-s").expect("wg-s");
        let smux = template.smux.as_ref().expect("smux-блок разобран");
        assert!(smux.enabled);
        assert_eq!(
            smux.protocol,
            aeris_connect::SmuxProtocol::Smux,
            "протокол из карточки"
        );
        assert_eq!(smux.max_connections, 4);
        // Сессионная спецификация НЕ видала ключ `smux` (снят до
        // разбора — сессия живая, запись не отложена).
    }

    /// 12-50C P6: неактивный блок (`enabled: false`) — инертен;
    /// предупреждения о brutal НЕ будет (неактивный блок инертен
    /// ЦЕЛИКОМ — дисциплина C8).
    #[test]
    fn wg_entry_inactive_smux_block_stays_inert() {
        let mut entry = wg_entry("wg-i", false);
        entry["smux"] = serde_json::json!({
            "enabled": false,
            "brutal-opts": {"enabled": true, "up": "10 Mbps", "down": "5 Mbps"},
        });
        let doc = document(serde_json::json!([entry]));
        let comp = compose_nodes(&doc).expect("compose");
        let template = comp.wg_nodes().get("wg-i").expect("wg-i");
        let smux = template.smux.as_ref().expect("блок разобран");
        assert!(!smux.enabled);
        // Brutal-отложение НЕ заявлено (блок инертен).
        assert!(
            !comp
                .warnings()
                .iter()
                .any(|w| matches!(w, NodeWarning::SmuxBrutalDeferred { .. })),
            "неактивный блок инертен целиком"
        );
    }

    /// 12-50C P6: активный блок + brutal → честное предупреждение
    /// отложения (тот же авторитет, что и vless-носителя).
    #[test]
    fn wg_entry_active_smux_brutal_warns() {
        let mut entry = wg_entry("wg-w", false);
        entry["smux"] = serde_json::json!({
            "enabled": true,
            "brutal-opts": {"enabled": true, "up": "10 Mbps", "down": "5 Mbps"},
        });
        let doc = document(serde_json::json!([entry]));
        let comp = compose_nodes(&doc).expect("compose");
        assert!(
            comp.warnings()
                .iter()
                .any(|w| matches!(w, NodeWarning::SmuxBrutalDeferred { name } if name == "wg-w")),
            "brutal-отложение заявлено: {:?}",
            comp.warnings()
        );
    }

    /// 12-47A P7-A3; D-73 срез 2б: `refresh-server-ip-interval` — план
    /// пере-резолва в опциях ноги (прямая нога); каскад
    /// (`dialer-proxy`) — `None` (граница владения эндпоинта — докем
    /// `EndpointRefresh`). Гейт `remote-dns-resolve` + `dns` на план
    /// НЕ влияют (поля `remote_dns`/`dns` удалены — ветка прямого
    /// remote-dns резолва отвергнута; консумент гейта — DNS-привязка
    /// `wg_dns_binding`, срез 2в).
    #[test]
    fn wg_leg_options_carry_endpoint_refresh() {
        // Прямая нога: план ставится (интервал + A2-материал); гейт ON
        // в записи — план ОТ ТОГО ЖЕ (гейт на план не влияет).
        let mut entry = wg_entry("wg-r", false);
        entry["refresh-server-ip-interval"] = serde_json::json!(1800);
        entry["remote-dns-resolve"] = serde_json::json!(true);
        entry["dns"] = serde_json::json!(["9.9.9.9"]);
        let doc = document(serde_json::json!([entry]));
        let comp = compose_nodes(&doc).expect("compose");
        let template = comp.wg_nodes().get("wg-r").expect("wg-r");
        let opts = template.leg_options().expect("опции");
        let plan = opts.endpoint_refresh.expect("план пере-резолва");
        assert_eq!(plan.host, "wg.example");
        assert_eq!(plan.port, 51820);
        assert_eq!(plan.interval, std::time::Duration::from_secs(1800));
        // Каскад: эндпоинт принадлежит несущему — плана НЕТ.
        let mut cascaded = wg_entry("wg-c", false);
        cascaded["refresh-server-ip-interval"] = serde_json::json!(1800);
        cascaded["dialer-proxy"] = serde_json::json!("node-a");
        let doc = document(serde_json::json!([cascaded]));
        let comp = compose_nodes(&doc).expect("compose");
        let template = comp.wg_nodes().get("wg-c").expect("wg-c");
        let opts = template.leg_options().expect("опции");
        assert!(opts.endpoint_refresh.is_none());
        // Интервал 0 / отсутствие — выключено.
        let doc = document(serde_json::json!([wg_entry("wg-z", false)]));
        let comp = compose_nodes(&doc).expect("compose");
        let template = comp.wg_nodes().get("wg-z").expect("wg-z");
        assert!(
            template
                .leg_options()
                .expect("опции")
                .endpoint_refresh
                .is_none()
        );
    }

    #[test]
    fn wg_string_allowed_ips_form_maps() {
        // `allowed-ips` строкой (shape-гейт допускает обе формы).
        let mut entry = wg_entry("wg-c", false);
        entry["allowed-ips"] = serde_json::json!("10.9.0.0/24");
        let doc = document(serde_json::json!([entry]));
        let comp = compose_nodes(&doc).expect("compose");
        let template = comp.wg_nodes().get("wg-c").expect("wg-c");
        assert_eq!(template.allowed_ips, vec!["10.9.0.0/24"]);
    }

    #[test]
    fn broken_wg_entry_defers_without_values() {
        // Провал WG-разбора (ключ не base64-32) — честное отложение
        // (значения профиля не рендерятся); соседи живут.
        let mut broken = wg_entry("wg-bad", false);
        broken["private-key"] = serde_json::json!("not-base64!");
        let doc = document(serde_json::json!([broken, wg_entry("wg-ok", false)]));
        let comp = compose_nodes(&doc).expect("compose");
        assert_eq!(comp.wg_nodes().len(), 1);
        assert!(comp.wg_nodes().contains_key("wg-ok"));
        assert_eq!(
            comp.deferred(),
            &[DeferredNode {
                name: Some("wg-bad".to_owned()),
                reason: DeferredReason::ParseRefused,
            }]
        );
    }

    #[test]
    fn wg_dialer_proxy_maps_to_the_template() {
        // `dialer-proxy` (подрез 12-17-ii-b): имя несущего в шаблоне;
        // пустая строка = отсутствие (гейт непустоты — aeris-config).
        let mut entry = wg_entry("wg-c", false);
        entry["dialer-proxy"] = serde_json::json!("carrier-a");
        let mut empty = wg_entry("wg-d", false);
        empty["dialer-proxy"] = serde_json::json!("");
        let doc = document(serde_json::json!([entry, empty]));
        let comp = compose_nodes(&doc).expect("композиция");
        assert_eq!(
            comp.wg_nodes()
                .get("wg-c")
                .expect("wg-c")
                .dialer_proxy
                .as_deref(),
            Some("carrier-a")
        );
        assert_eq!(
            comp.wg_nodes().get("wg-d").expect("wg-d").dialer_proxy,
            None
        );
    }

    #[test]
    fn vless_dialer_proxy_maps_to_carrier_map() {
        // `dialer-proxy` (срез 12-40 C23c — каскад по образцу
        // WG 12-17-ii-b): имя несущего — в карте vless_carriers;
        // пустая строка = отсутствие (гейт непустоты — aeris-config).
        let mut entry = vless("vx", "x.example");
        entry["dialer-proxy"] = serde_json::json!("carrier-a");
        let mut empty = vless("vy", "y.example");
        empty["dialer-proxy"] = serde_json::json!("");
        let doc = document(serde_json::json!([entry, empty]));
        let comp = compose_nodes(&doc).expect("композиция");
        assert_eq!(
            comp.vless_carriers().get("vx").map(String::as_str),
            Some("carrier-a")
        );
        assert!(
            comp.vless_carriers().get("vy").is_none(),
            "пустая строка = отсутствие несущего"
        );
    }

    #[test]
    fn duplicates_across_carriers_refuse() {
        // Дубль имени МЕЖДУ носителями (vless + WG) — ОТКАЗ
        // (паритет mihomo: одно имя — одна нода).
        let doc = document(serde_json::json!([
            vless("dup", "a.example"),
            wg_entry("dup", false),
        ]));
        let error = compose_nodes(&doc).expect_err("duplicate refuses");
        assert_eq!(error.duplicate_name, "dup");
    }

    // ===== C7 12-40c: предупреждения консумпции диал-опций =====

    #[test]
    fn dial_option_warnings_report_routing_mark() {
        // `routing-mark` ≠ 0 — честное предупреждение (решение C7:
        // тихих потерь нет); `tfo` консумируется ленивой обёрткой
        // (срез 12-40d), `mptcp`/`ip-version`/`interface-name`
        // предупреждений не несут.
        let mut marked = vless("marked", "m.example");
        marked["routing-mark"] = serde_json::json!(7);
        let mut tfo = vless("tfo-node", "t.example");
        tfo["tfo"] = serde_json::json!(true);
        let mut quiet = vless("quiet", "q.example");
        quiet["mptcp"] = serde_json::json!(true);
        quiet["ip-version"] = serde_json::json!("ipv4");
        quiet["interface-name"] = serde_json::json!("Ethernet");
        let doc = document(serde_json::json!([marked, tfo, quiet]));
        let comp = compose_nodes(&doc).expect("compose");
        assert_eq!(
            comp.warnings(),
            &[NodeWarning::RoutingMarkUnsupported {
                name: "marked".to_owned(),
            }],
            "документный порядок — детерминизм отчётов"
        );
    }

    #[test]
    fn wg_node_dial_options_warn_too() {
        // WG-нода — тот же REPORT (консумпция симметрична носителям).
        let mut entry = wg_entry("wg-mark", false);
        entry["routing-mark"] = serde_json::json!(3);
        let doc = document(serde_json::json!([entry]));
        let comp = compose_nodes(&doc).expect("compose");
        assert_eq!(
            comp.warnings(),
            &[NodeWarning::RoutingMarkUnsupported {
                name: "wg-mark".to_owned(),
            }]
        );
    }

    #[test]
    fn inert_dial_options_produce_no_warnings() {
        // Ключи не заданы — пустой список предупреждений.
        let doc = document(serde_json::json!([vless("plain", "p.example")]));
        let comp = compose_nodes(&doc).expect("compose");
        assert!(comp.warnings().is_empty());
    }

    // ===== C8 12-41: `smux`-блок (отложенный brutal) =====

    #[test]
    fn smux_brutal_enabled_warns_about_the_deferred_mode() {
        // C8 (срез 12-41): АКТИВный `smux`-блок + `brutal-opts.
        // enabled` — честное предупреждение об отложенном режиме
        // (пул [`aeris_singmux`] его не применяет — паритет конфига
        // сохранён); неактивный блок (`enabled: false`) инертен
        // ЦЕЛИКОМ — предупреждения нет.
        let mut brutal = vless("brutal", "b.example");
        brutal["smux"] = serde_json::json!({
            "enabled": true,
            "brutal-opts": { "enabled": true, "up": "10 Mbps", "down": "20 Mbps" },
        });
        let mut quiet = vless("quiet", "q.example");
        quiet["smux"] = serde_json::json!({
            "enabled": false,
            "brutal-opts": { "enabled": true },
        });
        let doc = document(serde_json::json!([brutal, quiet]));
        let comp = compose_nodes(&doc).expect("compose");
        assert_eq!(
            comp.warnings(),
            &[NodeWarning::SmuxBrutalDeferred {
                name: "brutal".to_owned(),
            }],
            "документный порядок — детерминизм отчётов"
        );
    }
}
