//! C8 (срез 12-41d): нодный `smux` — обёртка мультиплексора над
//! исходящим диалом ноды.
//!
//! # Parity target
//!
//! mihomo `adapter/parser.go:234-248` @ `af0c8cd6` (обёртка
//! `SingMux` при `smux.enabled`) + `adapter/outbound/singmux.go`
//! (`SingMuxOption`, `DialContext`/`ListenPacketContext`,
//! `NewSingMux`) + `metacubex/sing-mux@v0.3.12` (`client_conn.go` —
//! `clientConn`/`clientPacketConn`: `StreamRequest` ПЕРВОЙ записью
//! стрима, `StreamResponse` ПЕРВЫМ чтением, UDP-фрейминг u16 BE).
//!
//! # Топология (эталон)
//!
//! underlying-соединение ноды (протокол ноды — VLESS) ведётся на
//! PLACEHOLDER-адрес `sp.mux.sing-box.arpa:444`
//! (`sing-mux/protocol.go:27-30`); РЕАЛЬНАЯ цель каждого запроса едет
//! внутри `StreamRequest` мультиплекс-стрима (`client_conn.go:49-70`).
//! Пир должен понимать sing-mux (серверы sing-box ≥ 1.3-beta9 /
//! mihomo); против обычного пира поведение как у эталона (запрос
//! placeholder-адреса).
//!
//! # Механика underlying-моста (дом-реализация)
//!
//! [`VlessByteStream`] — мостовой адаптер VLESS-сессии в
//! `AsyncRead + AsyncWrite` пула (AUD-T3A-02: та же форма —
//! [`CarriedStream`](crate::CarriedStream) — консумируется
//! каскадным фетч-путём `aeris_core::fetch_dialer`): сессия
//! Split-ится на половины, две мостовые задачи гоняют байты через
//! ограниченные duplex-каналы ([`tokio::io::duplex`]). Why-мост: опрос VLESS-половин
//! (`VlessSession::read`/`write`) — многошаговые будущие (ленивый
//! заголовок ответа — серия `read_exact`; Vision-запись — `write_all`
//! кадра), а `poll_*`-дисциплина пула допустимо дропает Future на
//! `Pending` — прямое делегирование теряло бы прогресс midway (дубли
//! байт / порча заголовка). Мостовые задачи каждый `read`/`write`
//! ДОЖИМАЮТ до конца — потеря прогресса исключена конструктивно.
//!
//! Wire-порядок сессии (паритет ленивой дисциплины Aeris/Xray
//! `responseReader`): VLESS-заголовок ответа консумируется ПЕРВЫМ
//! чтением мостовой задачей (до кадров мультиплексора) — сервер
//! шлёт его сразу после запроса; маршрут special-FQDN в
//! sing-mux-сервис — после рукопожатия (`listener/sing/sing.go:94-124`
//! @ `af0c8cd6`). Interop-фейк воспроизводит грамматику крейта;
//! реальный пир проверяется прогоном паритета (матрица 12-42).
//!
//! # Матрица консумпции ключей блока (решение C8)
//!
//! - `enabled` — обёртка активна; `false` → блок ИНЕРТЕН (нода
//!   диалится без мультиплексора — паритет `parser.go:234-248`);
//! - `protocol` — `""`/`h2mux` → h2mux (дефолт), `smux`, `yamux`;
//!   неизвестное имя отклоняется гейтом `aeris-config` (отказ-время
//!   `mux.NewClient`);
//! - `max-connections`/`min-streams`/`max-streams` — строгая целая
//!   дом-форма (прецедент D12); отрицательные → отказ домовой
//!   границы (дегенеративная ветка эталона: отрицательный лимит в
//!   `usize`-домене пула непредставим);
//! - `padding` — паддинг переговорного заголовка + первых 16 кадров;
//! - `statistic` — ИНЕРТЕН (счётчики ведёт транспорт ноды —
//!   задокументировано в CONFIGURATION §3); валидируется, но не
//!   консумируется;
//! - `only-tcp` — UDP мимо мультиплексора (паритет `singmux.go:49-52`
//!   — `ListenPacketContext` при `onlyTcp` уходит в адаптер ноды;
//!   решение — слой композиции: [`SmuxDialer::only_tcp`]);
//! - `brutal-opts` — грамматика `utils.StringToBps`
//!   (`common/utils/mbps.go:9-46`): провал парсинга → 0 БЕЗ отказа
//!   (паритет эталона); РЕЖИМ отложен (пул `aeris-singmux` —
//!   `brutal_deferred()`), слой выдаёт ЧЕСТНОЕ предупреждение ноды
//!   (прецедент C7 `routing-mark` — тихая инертность недопустима,
//!   AEONS; предупреждение — дом слоя композиции `node_composition`).
//!
//! # House-ужесточения (задокументированы)
//!
//! - нулевая датаграмма UDP (приём/отправка) — ОТКАЗ: дисциплина
//!   UDP-половин [`aeris_vless`] (мост пайплайна не различает
//!   `Ok(0)`-датаграмму и «пусто сейчас»);
//! - сообщение `StreamResponse` ограничено диагностическим щитом
//!   4096 байт (эталон не ограничивает — ужесточение против
//!   аллокационного DoS; текст пир-а — в ошибку как есть,
//!   не-UTF8 лоссируется);
//! - фабрика пула — `'static`-ссылка на замыкание ([`Box::leak`]):
//!   дом пула `aeris-singmux` (`ConnFactory<'static>`); утечка —
//!   ОДНА замыкание-копия на smux-ноду (ограничена числом нод;
//!   перезапуск профиля — на перезапуск диалера).
//!
//! # Консумпция (P6, срез 12-50A)
//!
//! Эталон оборачивает адаптер ПОСЛЕ разбора (`parser.go:234-248`) —
//! обёртка протокол-НЕзависима: `NewSingMux(option, proxy)` принимает
//! ЛЮБОЙ адаптер. В Aeris пул также протокол-независим на уровне
//! фабрики (`ConnFactory` — любой underlying-байтовый поток);
//! production-инстанциация underlying — диал VLESS-ноды
//! ([`SmuxDialer::new`]: единственный протокол, проведённый в
//! пайплайн; прочие отложены слоем композиции — `node_composition`).
//!
//! Консюмеры (пер-генерационная пересборка — ReCreate):
//! - `aeris_core::tun_bridge::VlessTunDialer` — прямые TCP/UDP-пути
//!   (C8, 12-41d); каскад (`dialer-proxy`) — КОНСУМИРУЕТСЯ (12-50B,
//!   границы ниже);
//! - `aeris_core::fetch_dialer::CompositionFetchDialer` — фетч
//!   провайдеров (12-50A): REAL-цель = координаты URL в
//!   `StreamRequest`.
//!
//! XMUX-пул ноды (паритет-фоллоу-аут 5б — решения владельца 01.01
//! узлы 5/6): underlying-диалы фабрик едут пулом НОДЫ — пул
//! ПАРАМЕТРОМ конструкторов (aeris-connect пул-агностичен — владение
//! реестром у вызывающих: `aeris_core::node_pools::NodePoolRegistry`,
//! ОДИН пул на ноду-идентичность для всех потребителей генерации —
//! TUN-мост + underlying-фабрика + carrier + фетч + диагностика;
//! approximation 12-50A «реестр у каждого консюмера свой» СНЯТА).
//!
//! # Каскадные пути (срез 12-50B — консумпция)
//!
//! `dialer-proxy`-каскад (C23c) + `smux.enabled` на ВНЕШНЕЙ vless-
//! ноде — КОНСУМИРУЕТСЯ ([`SmuxDialer::new_cascade`]): пул, чья
//! underlying-фабрика порождает НОВУЮ цепочку на каждую сессию
//! (паритет: пул оборачивает адаптер `parser.go:234-248`, а нижний
//! `net.Conn` адаптера диалится через цепочку `base.go:212-215` —
//! каждая mux-сессия = новый диал через цепочку).
//!
//! Границы (ЧЕСТНЫЙ отказ слоем диалера, AEONS — тихая инертность
//! недопустима; снятие — отдельные подсрезы):
//! - несущее — WG-нога: каскадный стрим WG-ноги — очереди
//!   (`WgLegCarrierStream`), асинхронный мост WG-ноги в фабрику пула
//!   — отдельная архитектура;
//! - несущее СОБСТВЕННЫМ `smux` активно: вложенные пулы (эталон
//!   оборачивает ОБА адаптера) — механика композируется, но риск/
//!   объём отдельного среза; до него — отказ по имени.

use std::io;
use std::net::{Ipv4Addr, Ipv6Addr};
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll};
use std::time::Duration;

use serde_json::{Map, Value};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadBuf};

use aeris_singmux::protocol::{Address, STATUS_ERROR, StreamRequest, StreamResponse};
use aeris_singmux::session::{BoxedStream, Stream as MuxStream};
use aeris_singmux::{Client, ClientOptions};
use aeris_vless::client::{VlessRequestConfig, VlessSession, VlessTarget, connect_over};

use crate::TransportStream;
use crate::{
    ConnectError, NodeResolver, NodeSpec, TargetSpec, XhttpPool, apply_node_encryption, basic_dial,
    connect_node, connect_node_carried, dial_node_stream, parse_account_id, target_address,
};

/// ёмкость мостовых duplex-каналов underlying-адаптера (пары
/// «задача-задаче» на ОДНО underlying-соединение — ограничена
/// `max-connections` пула): 64 KiB — дисциплина мостовых буферов
/// пайплайна ([`aeris_core::tun_bridge`] `TCP_DOWNLINK_BUF`).
const BRIDGE_BUFFER: usize = 64 * 1024;

/// Diagnostic-щит сообщения `StreamResponse` (док модуля).
const RESPONSE_MESSAGE_GUARD: u64 = 4096;

/// PLACEHOLDER-цель underlying-диала (паритет `protocol.go:27-30`;
/// константы экспонирует `aeris_singmux::protocol`).
#[must_use]
pub fn placeholder_target() -> TargetSpec {
    TargetSpec {
        host: aeris_singmux::protocol::SESSION_PLACEHOLDER_DOMAIN.to_owned(),
        port: aeris_singmux::protocol::SESSION_PLACEHOLDER_PORT,
    }
}

/// Протокол сессии sing-mux (паритет `mux.NewClient` — док модуля).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum SmuxProtocol {
    /// h2mux (`""` и `h2mux` — дефолт эталона).
    #[default]
    H2Mux,
    /// smux v1.
    Smux,
    /// yamux (форк metacubex).
    Yamux,
}

impl SmuxProtocol {
    fn from_json(value: Option<&Value>) -> Result<Self, ConnectError> {
        match value {
            None | Some(Value::Null) => Ok(Self::H2Mux),
            Some(Value::String(text)) => match text.as_str() {
                "" | "h2mux" => Ok(Self::H2Mux),
                "smux" => Ok(Self::Smux),
                "yamux" => Ok(Self::Yamux),
                // гейт `aeris-config` отклонил неизвестное имя раньше —
                // здесь fail-closed для прямых вызывающих сторон.
                _ => Err(ConnectError::InvalidField("proxies[].smux.protocol")),
            },
            Some(_) => Err(ConnectError::InvalidField("proxies[].smux.protocol")),
        }
    }

    fn to_protocol(self) -> aeris_singmux::Protocol {
        match self {
            Self::H2Mux => aeris_singmux::Protocol::H2Mux,
            Self::Smux => aeris_singmux::Protocol::Smux,
            Self::Yamux => aeris_singmux::Protocol::Yamux,
        }
    }
}

/// Brutal-опции ноды (паритет `BrutalOption`; режим отложен — док
/// модуля).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct BrutalOpts {
    /// Режим запрошен (режим отложен — предупреждение слоя).
    pub enabled: bool,
    /// Исходящая полоса — единицы выхода `StringToBps` (байты/с
    /// после конверсии бит-форм; грамматика — док модуля).
    pub up: u64,
    /// Входящая полоса (те же единицы).
    pub down: u64,
}

/// Типизированные опции нодного `smux`-блока (парсинг — слабый
/// дом-профиль гейта `aeris-config::check_smux_option`; нулл = НЕ
/// задано — D-66 п.1).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct SmuxOptions {
    /// Обёртка активна (`false` → блок инертен).
    pub enabled: bool,
    /// Протокол сессии.
    pub protocol: SmuxProtocol,
    /// Maximum соединений (0 — не ограничен).
    pub max_connections: usize,
    /// Порог стримов для новой сессии.
    pub min_streams: usize,
    /// Maximum стримов на сессию (0 — не ограничен).
    pub max_streams: usize,
    /// Паддинг переговорного заголовка + первых 16 кадров.
    pub padding: bool,
    /// `statistic` — инертен в Aeris (счётчики ведёт транспорт
    /// ноды — CONFIGURATION §3); валидируется, но не консумируется.
    pub statistic: bool,
    /// UDP мимо мультиплексора (паритет `singmux.go:49-52`).
    pub only_tcp: bool,
    /// Brutal-опции (режим отложен — док модуля).
    pub brutal: BrutalOpts,
}

impl SmuxOptions {
    /// Парсинг блока `smux` из прокси-JSON. `None` — блок НЕ задан
    /// (отсутствует/нулевая форма D-66 п.1); `Some` — блок разобран
    /// (при `enabled == false` блок инертен — решение вызывающей
    /// стороны).
    ///
    /// # Errors
    /// Мусорные формы (гейт `aeris-config` отклоняет их раньше —
    /// здесь fail-closed для прямых вызывающих сторон): не-карта
    /// блока, неизвестные ключи, мусорные слабые формы, неизвестное
    /// имя протокола, отрицательные лимиты.
    pub fn from_proxy(proxy: &Map<String, Value>) -> Result<Option<Self>, ConnectError> {
        let value = match proxy.get("smux") {
            None | Some(Value::Null) => return Ok(None),
            Some(value) => value,
        };
        let obj = value
            .as_object()
            .ok_or(ConnectError::InvalidField("proxies[].smux"))?;
        const FIELDS: &[&str] = &[
            "enabled",
            "protocol",
            "max-connections",
            "min-streams",
            "max-streams",
            "padding",
            "statistic",
            "only-tcp",
            "brutal-opts",
        ];
        for key in obj.keys() {
            if !FIELDS.contains(&key.as_str()) {
                return Err(ConnectError::InvalidField("proxies[].smux"));
            }
        }
        let enabled = basic_dial::weak_bool(obj, "enabled", "proxies[].smux.enabled")?;
        let protocol = SmuxProtocol::from_json(obj.get("protocol"))?;
        let max_connections =
            basic_dial::strict_u64(obj, "max-connections", "proxies[].smux.max-connections")?;
        let min_streams = basic_dial::strict_u64(obj, "min-streams", "proxies[].smux.min-streams")?;
        let max_streams = basic_dial::strict_u64(obj, "max-streams", "proxies[].smux.max-streams")?;
        let padding = basic_dial::weak_bool(obj, "padding", "proxies[].smux.padding")?;
        // `statistic` валидируется слабой булевой формой, но консумпции
        // не имеет (инертен — CONFIGURATION §3).
        let statistic = basic_dial::weak_bool(obj, "statistic", "proxies[].smux.statistic")?;
        let only_tcp = basic_dial::weak_bool(obj, "only-tcp", "proxies[].smux.only-tcp")?;
        let brutal = match obj.get("brutal-opts") {
            None | Some(Value::Null) => BrutalOpts::default(),
            Some(value) => {
                let brutal_obj = value
                    .as_object()
                    .ok_or(ConnectError::InvalidField("proxies[].smux.brutal-opts"))?;
                for key in brutal_obj.keys() {
                    if key != "enabled" && key != "up" && key != "down" {
                        return Err(ConnectError::InvalidField("proxies[].smux.brutal-opts"));
                    }
                }
                let up = basic_dial::optional_weak_string(
                    brutal_obj,
                    "up",
                    "proxies[].smux.brutal-opts.up",
                )?;
                let down = basic_dial::optional_weak_string(
                    brutal_obj,
                    "down",
                    "proxies[].smux.brutal-opts.down",
                )?;
                // Провал парсинга скорости → 0 БЕЗ отказа (паритет
                // эталона: `StringToBps` возвращает 0 на мусоре —
                // `mbps.go:22-23`; грамматика — [`string_to_bps`]).
                BrutalOpts {
                    enabled: basic_dial::weak_bool(
                        brutal_obj,
                        "enabled",
                        "proxies[].smux.brutal-opts.enabled",
                    )?,
                    up: up.as_deref().map(string_to_bps).unwrap_or(0),
                    down: down.as_deref().map(string_to_bps).unwrap_or(0),
                }
            }
        };
        Ok(Some(Self {
            enabled,
            protocol,
            max_connections,
            min_streams,
            max_streams,
            padding,
            statistic,
            only_tcp,
            brutal,
        }))
    }

    /// Опции пула `aeris-singmux` (паритет `NewSingMux` —
    /// `TCPTimeout` хардкод эталона `C.DefaultTCPTimeout`: ключа в
    /// блоке нет, пул применяет свой дефолт 5s).
    fn client_options(&self) -> ClientOptions {
        ClientOptions {
            protocol: self.protocol.to_protocol(),
            max_connections: self.max_connections,
            min_streams: self.min_streams,
            max_streams: self.max_streams,
            padding: self.padding,
            // 0 → дефолт пула (5s — паритет `client.go:68-70`).
            tcp_timeout: Duration::ZERO,
            brutal: aeris_singmux::BrutalOptions {
                enabled: self.brutal.enabled,
                send_bps: self.brutal.up,
                receive_bps: self.brutal.down,
            },
        }
    }
}

/// Грамматика скорости эталона (`common/utils/mbps.go:9-46`):
/// `^(\d+)\s*([KMGT]?)([Bb])ps$`; голое целое → рекурсия эталона
/// `"%d Mbps"` (`:16-19`) — НИЖНЯЯ `b` → деление на 8 (итог N×10^6/8,
/// т.е. голое число = Mbps в байтах); провал → 0 (молчаливое
/// обнуление эталона — паритет). Единицы выхода — байты/с (нижняя
/// `b`-форма битовая → `/8`, `:41-44`).
fn string_to_bps(text: &str) -> u64 {
    if text.is_empty() {
        return 0;
    }
    // Голое целое (Atoi-семантика: необязательный знак) → рекурсия
    // эталона `StringToBps("N Mbps")` (`:16-19`): множитель M = 10^6,
    // НИЖНЯЯ `b` в «Mbps» → деление на 8 (биты → байты). Отрицательное:
    // подстановка «-N Mbps» — regex `^\d+` не матчит → 0. Go-умножение
    // wraps — паритет переполнения; деление усечённое (Go uint64).
    if let Ok(signed) = text.parse::<i64>() {
        if signed < 0 {
            return 0;
        }
        return (signed as u64).wrapping_mul(1_000_000) / 8;
    }
    // Ручной разбор regex: цифры, \s*, [KMGT]?, [Bb], "ps", конец.
    let digits_end = text
        .find(|c: char| !c.is_ascii_digit())
        .unwrap_or(text.len());
    if digits_end == 0 {
        return 0;
    }
    let Ok(value) = text[..digits_end].parse::<u64>() else {
        // ParseUint-провал эталона обнуляет значение (`mbps.go:39`).
        return 0;
    };
    let rest = &text[digits_end..];
    // `\s*` — пробельные разделители между числом и единицей
    // (Go `\s` = ASCII-пробелы — паритет предиката).
    let rest = rest.trim_start_matches(|c: char| c.is_ascii_whitespace());
    let Some(body) = rest.strip_suffix("ps") else {
        return 0;
    };
    let (letter, byte_case) = match body.len() {
        1 => (None, body.as_bytes()[0]),
        2 => {
            let letter = body.as_bytes()[0];
            // `[KMGT]?` — ТОЛЬКО верхний регистр (эталон); нижняя
            // буква не матчит группу → отказ (паритет).
            if !matches!(letter, b'K' | b'M' | b'G' | b'T') {
                return 0;
            }
            (Some(letter), body.as_bytes()[1])
        }
        _ => return 0,
    };
    if !matches!(byte_case, b'B' | b'b') {
        return 0;
    }
    // Кумулятивные множители эталона (fallthrough-ветки `:25-38`).
    let multiplier: u64 = match letter {
        None => 1,
        Some(b'K') => 1_000,
        Some(b'M') => 1_000_000,
        Some(b'G') => 1_000_000_000,
        Some(b'T') => 1_000_000_000_000,
        Some(_) => return 0,
    };
    let total = value.wrapping_mul(multiplier);
    if byte_case == b'b' { total / 8 } else { total }
}

/// Адресная кодировка цели `StreamRequest` (паритет
/// `M.ParseSocksaddrHostPort` + `SocksaddrSerializer`: IP-литералы →
/// семейство 0x01/0x04, иначе домен 0x03; лимиты — в
/// [`aeris_singmux::protocol::encode_address`]).
fn to_mux_address(host: &str) -> io::Result<Address> {
    if let Ok(v4) = host.parse::<Ipv4Addr>() {
        return Ok(Address::V4(v4));
    }
    if let Ok(v6) = host.parse::<Ipv6Addr>() {
        return Ok(Address::V6(v6));
    }
    if host.is_empty() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "the sing-mux target host is empty",
        ));
    }
    Ok(Address::Domain(host.to_owned()))
}

// ---------------------------------------------------------------------------
// underlying-мост VLESS-сессии → Stream пула (механика — док модуля).
// ---------------------------------------------------------------------------

/// VLESS-сессия как байтовый поток пула (`aeris_singmux::session::
/// Stream`): мост через ограниченные duplex-каналы — мостовые задачи
/// дожимают каждый `read`/`write` VLESS-половины до конца (устойчивость
/// к `Pending`-дропу пула — док модуля).
///
/// AUD-T3A-02: форма ПОКРЫВАЕТ и [`CarriedStream`](crate::CarriedStream)
/// blanket-импл (`AsyncRead + AsyncWrite + Unpin + Send + 'static`) —
/// тот же мост консумируется каскадным фетч-путём
/// (`aeris_core::fetch_dialer`: сессия несущего `dialer-proxy` как
/// стрим для [`connect_node_carried`](crate::connect_node_carried) —
/// одна механика, два потребителя; дублирование моста отклонено).
pub struct VlessByteStream {
    /// Приём: потребитель ЧИТАЕТ отсюда (мост-задача пишет данные
    /// сессии).
    read_end: tokio::io::DuplexStream,
    /// Отправка: потребитель ПИШЕТ сюда (мост-задача гонит в сессию).
    write_end: tokio::io::DuplexStream,
}

impl AsyncRead for VlessByteStream {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        Pin::new(&mut self.get_mut().read_end).poll_read(cx, buf)
    }
}

impl AsyncWrite for VlessByteStream {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.get_mut().write_end).poll_write(cx, buf)
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.get_mut().write_end).poll_flush(cx)
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.get_mut().write_end).poll_shutdown(cx)
    }
}

/// Собрать мостовой адаптер установленной VLESS-сессии: split → две
/// мостовые задачи (приём: сессия → потребитель; отправка:
/// потребитель → сессия).
///
/// AUD-T3A-02: потребитель — пул sing-mux (underlying-сессии) ИЛИ
/// каскадный фетч-путь (`aeris_core::fetch_dialer` — сессия несущего
/// `dialer-proxy` под [`connect_node_carried`](crate::connect_node_carried)).
///
/// Задачи отцепляются: вытеснение — дроп адаптера (концы пула падают →
/// мостовые записи/чтения получают EOF/ошибку → задачи выходят).
pub fn bridge_vless_session(session: VlessSession<TransportStream>) -> VlessByteStream {
    let (mut read_half, mut write_half) = session.split();
    let (pool_read, mut bridge_write) = tokio::io::duplex(BRIDGE_BUFFER);
    let (mut bridge_read, pool_write) = tokio::io::duplex(BRIDGE_BUFFER);
    // Мост приёма: данные сессии (первое чтение консумирует VLESS-
    // заголовок ответа — ленивая дисциплина, док модуля) → пул.
    tokio::spawn(async move {
        let mut buf = vec![0u8; BRIDGE_BUFFER];
        loop {
            match read_half.read(&mut buf).await {
                Ok(0) | Err(_) => break,
                Ok(read) => {
                    if bridge_write.write_all(&buf[..read]).await.is_err() {
                        break;
                    }
                }
            }
        }
        let _ = bridge_write.shutdown().await;
    });
    // Мост отправки: пул → запись сессии (Vision-фрейминг — внутри
    // половины; частичная-дисциплина `VlessWriteHalf::write` — луп
    // дожимает хвост БЕЗ внутренней копии остатка — урок контракта
    // AsyncWrite).
    tokio::spawn(async move {
        let mut buf = vec![0u8; BRIDGE_BUFFER];
        loop {
            match bridge_read.read(&mut buf).await {
                Ok(0) | Err(_) => break,
                Ok(read) => {
                    let mut offset = 0;
                    let mut stalled = false;
                    while offset < read {
                        match write_half.write(&buf[offset..read]).await {
                            Ok(0) => {
                                stalled = true;
                                break;
                            }
                            Ok(n) => offset += n,
                            Err(_) => {
                                stalled = true;
                                break;
                            }
                        }
                    }
                    if stalled {
                        break;
                    }
                }
            }
        }
    });
    VlessByteStream {
        read_end: pool_read,
        write_end: pool_write,
    }
}

// ---------------------------------------------------------------------------
// нодный диалер (паритет `SingMux` + `NewSingMux`).
// ---------------------------------------------------------------------------

/// Нодная sing-mux обёртка: пул underlying-сессий + опции блока.
pub struct SmuxDialer {
    client: Client,
    only_tcp: bool,
}

impl SmuxDialer {
    /// Production-конструктор: underlying — VLESS-диал ноды на
    /// PLACEHOLDER-цель (паритет `NewSingMux` —
    /// `proxydialer.NewSingDialer(proxy)`); дедлайн `TCPTimeout` пула
    /// применяется к диалу + VLESS-рукопожатию (паритет
    /// `offerNew:193-195`).
    ///
    /// `pool` — XMUX-пул ноды (паритет-фоллоу-аут 5б — решения
    /// владельца 01.01 узлы 5/6): underlying-диалы фабрики едут
    /// пулом ноды (`dial_node_stream` — консумпция XHTTP-сетью);
    /// `None` — пул не запрошен (ноги сессий — свежие исполнители).
    /// Владение — вызывающая сторона (aeris-connect пул-агностичен:
    /// реестр `aeris_core::node_pools` — на стороне потребителя).
    ///
    /// # Errors
    /// [`ConnectError::InvalidUuid`] — не-канонический uuid ноды;
    /// [`ConnectError::Smux`] — отказ сборки пула (неизвестный
    /// протокол — уже отсечён гейтом/парсингом).
    pub fn new(
        spec: &NodeSpec,
        transport: &aeris_transport::Transport,
        tls: &Arc<rustls::ClientConfig>,
        options: &SmuxOptions,
        node_resolver: Option<&NodeResolver>,
        pool: Option<Arc<XhttpPool>>,
    ) -> Result<Self, ConnectError> {
        let account_id = parse_account_id(&spec.uuid)?;
        // PLACEHOLDER-цель VLESS-запроса underlying-сессии (константа —
        // валидна заранее; диал-фабрика замыкается на ней).
        let placeholder = target_address(aeris_singmux::protocol::SESSION_PLACEHOLDER_DOMAIN)?;
        let factory_spec = spec.clone();
        let factory_transport = transport.clone();
        let factory_tls = Arc::clone(tls);
        // M-15б-2б: шов нодного резолвера — КЛОН в `'static`-фабрику
        // (пул зовёт фабрику многократно; паритет `ProxyServerHostResolver`).
        let factory_resolver = node_resolver.cloned();
        // 5б: XMUX-пул ноды — КЛОН в `'static`-фабрику (underlying-
        // диалы едут пулом ноды; дисциплина владения — вызывающая
        // сторона: реестр `aeris_core::node_pools`).
        let factory_pool = pool;
        let factory =
            move |deadline: Duration| -> aeris_singmux::session::BoxStreamFuture<'static> {
                let spec = factory_spec.clone();
                let transport = factory_transport.clone();
                let tls = Arc::clone(&factory_tls);
                let resolver = factory_resolver.clone();
                let pool = factory_pool.clone();
                // Копия цели ДО `async move` — иначе блок выносил бы
                // `placeholder` из окружения замыкания (делал бы его
                // FnOnce вместо Fn).
                let target = placeholder.clone();
                Box::pin(async move {
                    // Дедлайн паритета TCPTimeout на весь диал
                    // underlying-сессии (транспорт + VLESS-заголовок).
                    let session = tokio::time::timeout(deadline, async {
                        // 5б: XMUX-пул ноды в underlying-фабрику
                        // smux протакивается (решение владельца 01.01
                        // узлы 5/6 — полный паритет: underlying-диалы
                        // едут пулом ноды-хоста).
                        let stream =
                            dial_node_stream(&spec, &transport, &tls, resolver.as_ref(), pool)
                                .await
                                .map_err(|err| io::Error::other(err.to_string()))?;
                        // 12-49C P5: шифрование ПОВЕРХ результата
                        // транспорта (порядок паритета — до VLESS-
                        // обмена; underlying-диал ноды).
                        let stream = apply_node_encryption(&spec, stream)
                            .await
                            .map_err(|err| io::Error::other(err.to_string()))?;
                        connect_over(
                            stream,
                            VlessRequestConfig {
                                account_id,
                                target: VlessTarget {
                                    address: target,
                                    port: aeris_singmux::protocol::SESSION_PLACEHOLDER_PORT,
                                },
                                vision: spec.vision,
                            },
                        )
                        .await
                        .map_err(|err| io::Error::other(err.to_string()))
                    })
                    .await
                    .map_err(|_| {
                        io::Error::new(
                            io::ErrorKind::TimedOut,
                            "the sing-mux underlying dial timed out",
                        )
                    })??;
                    Ok::<Box<dyn MuxStream>, io::Error>(Box::new(bridge_vless_session(session)))
                })
            };
        // `'static`-ссылка фабрики (дом пула `aeris-singmux` —
        // `ConnFactory<'static>`): утечка ОДНА копия замыкания на
        // smux-ноду (док модуля — house-ужесточения).
        let factory: aeris_singmux::pool::ConnFactory<'static> = Box::leak(Box::new(factory));
        let client = Client::new(factory, options.client_options()).map_err(ConnectError::Smux)?;
        Ok(Self {
            client,
            only_tcp: options.only_tcp,
        })
    }

    /// Тестовый конструктор: инжектированная underlying-фабрика
    /// (интероп с фейк-сервером sing-mux в процессе — без реального
    /// стенда). Production-путь — [`Self::new`].
    pub fn with_factory(
        factory: impl Fn(Duration) -> aeris_singmux::session::BoxStreamFuture<'static>
        + Send
        + Sync
        + 'static,
        options: &SmuxOptions,
    ) -> Result<Self, ConnectError> {
        let factory: aeris_singmux::pool::ConnFactory<'static> = Box::leak(Box::new(factory));
        let client = Client::new(factory, options.client_options()).map_err(ConnectError::Smux)?;
        Ok(Self {
            client,
            only_tcp: options.only_tcp,
        })
    }

    /// Каскадный конструктор (срез 12-50B P6): ВНЕШНЯЯ нода с
    /// активным `smux` поверх несущего `dialer-proxy` — пул, чья
    /// underlying-фабрика порождает НОВУЮ ЦЕПОЧКУ на каждую сессию
    /// (паритет: `parser.go:234-248` — пул оборачивает адаптер, а
    /// `base.go:212-215` — `DialerProxy != ""` ⇒ нижний `net.Conn`
    /// из цепочки; каждая mux-сессия = новый диал через цепочку):
    ///
    /// 1. несущий диалится PLAIN-стеком ноды-несущего
    ///    ([`connect_node`]; таргет сессии несущего = ЭНДПОИНТ
    ///    ВНЕШНЕЙ ноды — паритет: нижний `net.Conn` диалится на
    ///    эндпоинт внешней ноды);
    /// 2. сессия несущего — [`VlessByteStream`] (покрывает
    ///    `CarriedStream` blanket-impl: `AsyncRead + AsyncWrite +
    ///    Unpin + Send`);
    /// 3. стек ВНЕШНЕЙ ноды ложится на несущий
    ///    ([`connect_node_carried`]; таргет = PLACEHOLDER — REAL-цель
    ///    едет в `StreamRequest`, топология док-модуля);
    /// 4. сессия внешней ноды — underlying пула
    ///    ([`bridge_vless_session`]).
    ///
    /// Дедлайн (`TCPTimeout`-паритет `offerNew:193-195`) покрывает
    /// ВЕСЬ цепочный диал (несущий + рукопожатие внешней ноды).
    /// Шифрование — пер-нода (несущее — [`connect_node`], внешнее —
    /// [`connect_node_carried`]: шов P5 не меняется).
    ///
    /// `pool_carrier` — XMUX-пул НОДЫ-НЕСУЩЕГО (паритет-фоллоу-аут
    /// 5б — решения владельца 01.01 узлы 5/6): PLAIN-диал несущего
    /// едет пулом ноды-несущего (реестр вызывающей стороны —
    /// `aeris_core::node_pools`; ключ идентичности — имя ноды-
    /// несущего). `None` — пул не запрошен. ВНЕШНЯЯ нода каскада
    /// пул НЕ консумируется: её стек ложится на несущий поток
    /// (`connect_node_carried` — туннель не диалится; граница
    /// док-модуля).
    ///
    /// # Errors
    /// [`ConnectError::InvalidUuid`] — не-канонический uuid ВНЕШНЕЙ
    /// или ноды-несущего (fail-fast сборки); [`ConnectError::Smux`] —
    /// отказ сборки пула.
    // 8 аргументов: две ноды каскада (спеки + TLS-пары — внешняя/
    // несущее) + транспорт + опции + шов резолвера + пул ноды-
    // несущего (5б) — структурная свёртка отложена (параметры
    // зеркалят форму эталона `NewSingMux` + цепочные поля);
    // прецедент `#[allow]` — aeris-connect/lib (dial_transport).
    #[allow(clippy::too_many_arguments)]
    pub fn new_cascade(
        outer_spec: &NodeSpec,
        carrier_spec: &NodeSpec,
        transport: &aeris_transport::Transport,
        tls_outer: &Arc<rustls::ClientConfig>,
        tls_carrier: &Arc<rustls::ClientConfig>,
        options: &SmuxOptions,
        node_resolver: Option<&NodeResolver>,
        pool_carrier: Option<Arc<XhttpPool>>,
    ) -> Result<Self, ConnectError> {
        // Fail-fast валидация uuid обеих нод (зеркало [`Self::new`]:
        // отказ сборки — на конструкторе, не на первом диале).
        parse_account_id(&outer_spec.uuid)?;
        parse_account_id(&carrier_spec.uuid)?;
        // Шаблон внешней ноды с ЗАПЕЧЁННЫМ PLACEHOLDER-таргетом
        // (REAL-цель едет в `StreamRequest` — топология док-модуля).
        let mut factory_outer = outer_spec.clone();
        factory_outer.target = placeholder_target();
        // Шаблон несущего с ЗАПЕЧЁННЫМ эндпоинтом внешней ноды
        // (паритет `base.go:212-215`).
        let mut factory_carrier = carrier_spec.clone();
        factory_carrier.target = TargetSpec {
            host: outer_spec.server.clone(),
            port: outer_spec.port,
        };
        let factory_transport = transport.clone();
        let factory_tls_outer = Arc::clone(tls_outer);
        let factory_tls_carrier = Arc::clone(tls_carrier);
        // M-15б-2б: шов нодного резолвера — для диала НЕСУЩЕГО
        // (внешняя нода едет через `connect_node_carried` — без резолва).
        let factory_resolver = node_resolver.cloned();
        // 5б: XMUX-пул НОДЫ-НЕСУЩЕГО — КЛОН в `'static`-фабрику
        // (PLAIN-диал несущего едет пулом ноды-несущего; внешняя
        // нода пул не консумирует — док конструктора).
        let factory_pool_carrier = pool_carrier;
        let factory =
            move |deadline: Duration| -> aeris_singmux::session::BoxStreamFuture<'static> {
                let outer_spec = factory_outer.clone();
                let carrier_spec = factory_carrier.clone();
                let transport = factory_transport.clone();
                let tls_outer = Arc::clone(&factory_tls_outer);
                let tls_carrier = Arc::clone(&factory_tls_carrier);
                let resolver = factory_resolver.clone();
                let pool_carrier = factory_pool_carrier.clone();
                Box::pin(async move {
                    // Дедлайн паритета TCPTimeout на весь цепочный
                    // диал underlying-сессии.
                    let stream = tokio::time::timeout(deadline, async {
                        // 1. PLAIN-диал несущего (стек ноды-несущего;
                        //    таргет = эндпоинт внешней ноды — запечён).
                        //    5б: XMUX-пул ноды-несущего протакивается
                        //    (решение владельца 01.01 узлы 5/6 —
                        //    «carrier — реестр ноды-несущего»).
                        let carrier_session = connect_node(
                            &carrier_spec,
                            &transport,
                            tls_carrier,
                            resolver.as_ref(),
                            pool_carrier,
                        )
                        .await
                        .map_err(|err| io::Error::other(err.to_string()))?;
                        // 2. Сессия несущего как CarriedStream (мостовой
                        //    адаптер — Why-мост док-модуля: многошаговые
                        //    будущие VLESS-половин).
                        let carrier_stream = bridge_vless_session(carrier_session);
                        // 3. Стек внешней ноды поверх несущего
                        //    (PLACEHOLDER-таргет; шифрование — ноды).
                        let outer_session =
                            connect_node_carried(&outer_spec, carrier_stream, tls_outer)
                                .await
                                .map_err(|err| io::Error::other(err.to_string()))?;
                        // 4. Underlying пула — мостовой адаптер внешней
                        //    сессии.
                        Ok::<Box<dyn MuxStream>, io::Error>(Box::new(bridge_vless_session(
                            outer_session,
                        )))
                    })
                    .await
                    .map_err(|_| {
                        io::Error::new(
                            io::ErrorKind::TimedOut,
                            "the sing-mux cascade underlying dial timed out",
                        )
                    })??;
                    Ok(stream)
                })
            };
        // `'static`-ссылка фабрики — дом пула `aeris-singmux`
        // (`ConnFactory<'static>`); утечка ОДНА копия замыкания на
        // smux-ноду (док модуля — house-ужесточения).
        let factory: aeris_singmux::pool::ConnFactory<'static> = Box::leak(Box::new(factory));
        let client = Client::new(factory, options.client_options()).map_err(ConnectError::Smux)?;
        Ok(Self {
            client,
            only_tcp: options.only_tcp,
        })
    }

    /// UDP мимо мультиплексора при `only-tcp` (паритет
    /// `SingMux::SupportUDP`/`ListenPacketContext` — решение
    /// вызывающей стороны: UDP-диал уходит в адаптер ноды).
    #[must_use]
    pub const fn only_tcp(&self) -> bool {
        self.only_tcp
    }

    /// Brutal-режим запрошен, но отложен (док модуля): слой
    /// композиции выдаёт предупреждение ноды (прецедент C7
    /// `routing-mark`).
    #[must_use]
    pub fn brutal_deferred(&self) -> bool {
        self.client.brutal_deferred()
    }

    /// TCP-диал ноды через пул (паритет `SingMux::DialContext`):
    /// стрим пула + `clientConn`-обёртка (REAL-цель в первом
    /// `StreamRequest`).
    ///
    /// # Errors
    /// Пул отказал (две попытки — паритет `openStream:121-148`) или
    /// цель не кодируется в адрес.
    pub async fn dial_tcp(&self, target: &TargetSpec) -> io::Result<SmuxTcpStream> {
        let stream = self.client.open_stream().await?;
        let address = to_mux_address(&target.host)?;
        Ok(SmuxTcpStream::new(stream, address, target.port))
    }

    /// UDP-диал ноды через пул (паритет `SingMux::ListenPacketContext`
    /// без `onlyTcp`): UDP-стрим + датаграммный фрейминг
    /// `clientPacketConn`.
    ///
    /// # Errors
    /// Пул отказал или цель не кодируется в адрес.
    pub async fn dial_udp(&self, target: &TargetSpec) -> io::Result<SmuxUdpStream> {
        let stream = self.client.open_stream().await?;
        let address = to_mux_address(&target.host)?;
        Ok(SmuxUdpStream::new(stream, address, target.port))
    }

    /// Закрыть все сессии пула (паритет `SingMux::Close` →
    /// `client.Close`).
    pub async fn reset(&self) {
        self.client.reset().await;
    }
}

// ---------------------------------------------------------------------------
// clientConn-parity (TCP): StreamRequest ПЕРВОЙ записью,
// StreamResponse ПЕРВЫМ чтением (паритет `client_conn.go:16-94`).
// ---------------------------------------------------------------------------

/// TCP-стрим sing-mux с REAL-целью (паритет `clientConn`).
pub struct SmuxTcpStream {
    inner: Box<dyn MuxStream>,
    destination: Address,
    port: u16,
}

impl SmuxTcpStream {
    fn new(inner: Box<dyn MuxStream>, destination: Address, port: u16) -> Self {
        Self {
            inner,
            destination,
            port,
        }
    }

    /// Split на независимые половины (дисциплина C.7d4b: мост
    /// пайплайна ведёт оба направления из своей пары задач;
    /// конкурентность «читает ответ / пишет запрос» — как у эталона,
    /// где `clientConn` живёт в двух горутинах пайплайна).
    #[must_use]
    pub fn split(self) -> (SmuxTcpReadHalf, SmuxTcpWriteHalf) {
        let boxed = BoxedStream::new(self.inner);
        let (read, write) = tokio::io::split(boxed);
        (
            SmuxTcpReadHalf {
                read,
                response_read: false,
            },
            SmuxTcpWriteHalf {
                write,
                destination: self.destination.clone(),
                port: self.port,
                request_written: false,
            },
        )
    }
}

/// Read-половина TCP-стрима: консумирует `StreamResponse` перед
/// первыми байтами данных (паритет `clientConn.Read`).
pub struct SmuxTcpReadHalf {
    read: tokio::io::ReadHalf<BoxedStream>,
    response_read: bool,
}

impl SmuxTcpReadHalf {
    /// Прочитать до `buf.len()` байт данных цели.
    ///
    /// # Errors
    /// `StreamResponse` со статусом ошибки (сообщение пир-а — в
    /// текст ошибки) или I/O-сбой стрима.
    pub async fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        if !self.response_read {
            read_stream_response(&mut self.read).await?;
            self.response_read = true;
        }
        self.read.read(buf).await
    }
}

/// Write-половина TCP-стрима: ПЕРВАЯ запись префиксует
/// `StreamRequest` с REAL-целью (паритет `clientConn.Write`:
/// запрос+данные ОДНОЙ записью).
pub struct SmuxTcpWriteHalf {
    write: tokio::io::WriteHalf<BoxedStream>,
    destination: Address,
    port: u16,
    request_written: bool,
}

impl SmuxTcpWriteHalf {
    /// Записать один фрагмент данных цели (полная запись —
    /// `write_all`-семантика на записи; частичная-дисциплина моста
    /// удовлетворяется: `Ok(buf.len())` после полного потребления).
    ///
    /// # Errors
    /// I/O-сбой стрима или не-кодируемая цель.
    pub async fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        if self.request_written {
            return self.write.write(buf).await;
        }
        let request = StreamRequest {
            udp: false,
            address: self.destination.clone(),
            port: Some(self.port),
            packet_addr: false,
        };
        let mut record = request.encode()?;
        record.extend_from_slice(buf);
        self.write.write_all(&record).await?;
        self.request_written = true;
        Ok(buf.len())
    }
}

/// Прочитать `StreamResponse` из стрима (паритет
/// `ReadStreamResponse` + `clientConn.readResponse`: статус ошибки —
/// отказ с сообщением пир-а). VString-сообщение ограничено
/// диагностическим щитом (док модуля — house-ужесточения); не-UTF8
/// лоссируется (эталонный Go-строка — байты без валидации).
async fn read_stream_response<S>(stream: &mut S) -> io::Result<StreamResponse>
where
    S: AsyncRead + Unpin + ?Sized,
{
    let mut status = [0u8; 1];
    stream.read_exact(&mut status).await?;
    let status = status[0];
    let mut message = String::new();
    if status == STATUS_ERROR {
        // VString: LEB128-длина + байты (паритет `rw.ReadVString`;
        // дисциплина переполнения — как `aeris_singmux::protocol::
        // read_vstring`).
        let mut length: u64 = 0;
        let mut shift = 0u32;
        loop {
            let mut byte = [0u8; 1];
            stream.read_exact(&mut byte).await?;
            length |= u64::from(byte[0] & 0x7f) << shift;
            if byte[0] & 0x80 == 0 {
                break;
            }
            shift += 7;
            if shift > 63 {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "the sing-mux stream response message length overflows",
                ));
            }
        }
        if length > RESPONSE_MESSAGE_GUARD {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "the sing-mux stream response message exceeds the diagnostic guard",
            ));
        }
        let mut body = vec![0u8; length as usize];
        stream.read_exact(&mut body).await?;
        message = String::from_utf8_lossy(&body).into_owned();
    }
    Ok(StreamResponse { status, message })
}

// ---------------------------------------------------------------------------
// clientPacketConn-parity (UDP): датаграммы u16 BE + REAL-цель в
// первом `StreamRequest` (паритет `client_conn.go:106-219`).
// ---------------------------------------------------------------------------

/// UDP-стрим sing-mux с REAL-целью (паритет `clientPacketConn`).
pub struct SmuxUdpStream {
    inner: Box<dyn MuxStream>,
    destination: Address,
    port: u16,
}

impl SmuxUdpStream {
    fn new(inner: Box<dyn MuxStream>, destination: Address, port: u16) -> Self {
        Self {
            inner,
            destination,
            port,
        }
    }

    /// Split на независимые половины (дисциплина C.7d4b; атомарность
    /// записи — владение половиной одной задачей, паритет мьютекса
    /// `access` эталона).
    #[must_use]
    pub fn split(self) -> (SmuxUdpReadHalf, SmuxUdpWriteHalf) {
        let boxed = BoxedStream::new(self.inner);
        let (read, write) = tokio::io::split(boxed);
        (
            SmuxUdpReadHalf {
                read,
                response_read: false,
            },
            SmuxUdpWriteHalf {
                write,
                destination: self.destination.clone(),
                port: self.port,
                request_written: false,
            },
        )
    }
}

/// Read-половина UDP-стрима: `StreamResponse` перед первыми
/// датаграммами, затем датаграммы u16 BE-длина+тело (паритет
/// `clientPacketConn.Read`).
pub struct SmuxUdpReadHalf {
    read: tokio::io::ReadHalf<BoxedStream>,
    response_read: bool,
}

impl SmuxUdpReadHalf {
    /// Принять одну датаграмму в `buf` (длина тела).
    ///
    /// # Errors
    /// `StreamResponse` с ошибкой пир-а, обрыв, нулевая датаграмма
    /// (домовый fail-closed — док модуля) или датаграмма больше
    /// `buf` (паритет `io.ErrShortBuffer`).
    pub async fn recv_datagram(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        if !self.response_read {
            read_stream_response(&mut self.read).await?;
            self.response_read = true;
        }
        let mut len_bytes = [0u8; 2];
        self.read.read_exact(&mut len_bytes).await?;
        let len = u16::from_be_bytes(len_bytes) as usize;
        if len == 0 {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "zero-length sing-mux UDP datagram",
            ));
        }
        if len > buf.len() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "the sing-mux UDP datagram exceeds the receive buffer",
            ));
        }
        self.read.read_exact(&mut buf[..len]).await?;
        Ok(len)
    }
}

/// Write-половина UDP-стрима: ПЕРВАЯ запись = `StreamRequest(UDP)` +
/// датаграмма (u16 BE-длина+тело), далее — датаграммы (паритет
/// `clientPacketConn.Write`/`writeRequest`).
pub struct SmuxUdpWriteHalf {
    write: tokio::io::WriteHalf<BoxedStream>,
    destination: Address,
    port: u16,
    request_written: bool,
}

impl SmuxUdpWriteHalf {
    /// Отправить одну датаграмму (атомарная запись — паритет мьютекса
    /// `access` эталона: половина принадлежит одной задаче).
    ///
    /// # Errors
    /// I/O-сбой стрима, не-кодируемая цель или пустая датаграмма
    /// (домовый fail-closed — дисциплина UDP-половин
    /// [`aeris_vless`], док модуля).
    pub async fn send_datagram(&mut self, payload: &[u8]) -> io::Result<()> {
        if payload.is_empty() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "the sing-mux UDP datagram is empty",
            ));
        }
        let mut record = Vec::with_capacity(16 + payload.len());
        if !self.request_written {
            let request = StreamRequest {
                udp: true,
                address: self.destination.clone(),
                port: Some(self.port),
                packet_addr: false,
            };
            record.extend_from_slice(&request.encode()?);
            self.request_written = true;
        }
        record.extend_from_slice(&(payload.len() as u16).to_be_bytes());
        record.extend_from_slice(payload);
        self.write.write_all(&record).await
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn proxy_map(value: Value) -> Map<String, Value> {
        value.as_object().cloned().expect("object")
    }

    /// Матрица слабых форм блока `smux` (зеркало гейта
    /// `aeris-config::smux_block_rides_the_reference_wrapper_shapes`).
    #[test]
    fn smux_options_parse_the_weak_reference_shapes() {
        let proxy = proxy_map(json!({
            "smux": {
                "enabled": 1,
                "protocol": "yamux",
                "max-connections": 4,
                "min-streams": 2,
                "max-streams": 8,
                "padding": true,
                "statistic": false,
                "only-tcp": 0,
                "brutal-opts": {
                    "enabled": true,
                    "up": "10 Mbps",
                    "down": "100KBps",
                },
            }
        }));
        let options = SmuxOptions::from_proxy(&proxy)
            .expect("weak shapes")
            .expect("block present");
        assert!(options.enabled);
        assert_eq!(options.protocol, SmuxProtocol::Yamux);
        assert_eq!(options.max_connections, 4);
        assert_eq!(options.min_streams, 2);
        assert_eq!(options.max_streams, 8);
        assert!(options.padding);
        assert!(!options.statistic);
        assert!(!options.only_tcp);
        assert!(options.brutal.enabled);
        // "10 Mbps": M = 10^6, НИЖНЯЯ `b` в «Mbps» → /8
        // (`mbps.go:41-44`: биты → байты).
        assert_eq!(options.brutal.up, 1_250_000);
        // "100KBps": K = 10^3, верхняя B — уже байты.
        assert_eq!(options.brutal.down, 100_000);

        // Блок отсутствует / нулевая форма — НЕ задано (D-66 п.1).
        assert!(
            SmuxOptions::from_proxy(&proxy_map(json!({})))
                .expect("no block")
                .is_none()
        );
        assert!(
            SmuxOptions::from_proxy(&proxy_map(json!({"smux": null})))
                .expect("null block")
                .is_none()
        );

        // `enabled: false` — блок разобран, но инертен (решение
        // вызывающей стороны).
        let options = SmuxOptions::from_proxy(&proxy_map(json!({"smux": {"enabled": false}})))
            .expect("disabled block")
            .expect("block present");
        assert!(!options.enabled);
        // Протокол по умолчанию — h2mux (паритет "" → h2mux).
        assert_eq!(options.protocol, SmuxProtocol::H2Mux);
    }

    /// Отказы дом-форм (гейт отклоняет раньше — здесь fail-closed
    /// для прямых вызывающих сторон).
    #[test]
    fn smux_options_reject_the_house_shapes() {
        // Не-карта блока.
        assert!(SmuxOptions::from_proxy(&proxy_map(json!({"smux": 5}))).is_err());
        // Неизвестный ключ.
        assert!(
            SmuxOptions::from_proxy(&proxy_map(json!({"smux": {"enabled": true, "nope": 1}})))
                .is_err()
        );
        // Неизвестное имя протокола.
        assert!(
            SmuxOptions::from_proxy(&proxy_map(json!({"smux": {"protocol": "quic"}}))).is_err()
        );
        // Отрицательный лимит — дом-отказ.
        assert!(
            SmuxOptions::from_proxy(&proxy_map(json!({"smux": {"max-connections": -1}}))).is_err()
        );
        // Мусорная слабая булева форма.
        assert!(SmuxOptions::from_proxy(&proxy_map(json!({"smux": {"enabled": 1.5}}))).is_err());
        // Не-карта brutal-opts.
        assert!(
            SmuxOptions::from_proxy(&proxy_map(json!({"smux": {"brutal-opts": "yes"}}))).is_err()
        );
        // Неизвестный ключ brutal-opts.
        assert!(
            SmuxOptions::from_proxy(&proxy_map(json!({"smux": {"brutal-opts": {"burst": 1}}})))
                .is_err()
        );
    }

    /// Грамматика `StringToBps` (паритет `mbps.go:9-46` — таблица
    /// ЕДИНИЦ: нижняя `b` битовая → /8; верхняя `B` — байты; голое
    /// целое → рекурсия эталона «N Mbps» с НИЖНЕЙ `b` → /8).
    #[test]
    fn string_to_bps_matches_the_reference_grammar() {
        assert_eq!(string_to_bps(""), 0);
        // Голое целое → рекурсия «N Mbps» (`mbps.go:16-19`): M = 10^6,
        // НИЖНЯЯ `b` → /8 (голо́е число = Mbps в байтах).
        assert_eq!(string_to_bps("100"), 12_500_000);
        // Единицы: K/M/G/T, регистр B/b.
        assert_eq!(string_to_bps("1 Kbps"), 125); // 1000/8.
        assert_eq!(string_to_bps("1 KBps"), 1_000);
        assert_eq!(string_to_bps("1 Mbps"), 125_000); // 10^6/8.
        assert_eq!(string_to_bps("1 MBps"), 1_000_000);
        assert_eq!(string_to_bps("1 Gbps"), 125_000_000);
        assert_eq!(string_to_bps("1 GBps"), 1_000_000_000);
        assert_eq!(string_to_bps("1 Tbps"), 125_000_000_000);
        assert_eq!(string_to_bps("1 TBps"), 1_000_000_000_000);
        // Без множителя.
        assert_eq!(string_to_bps("8bps"), 1);
        assert_eq!(string_to_bps("8Bps"), 8);
        // Пробелы между числом и единицей (`\s*`).
        assert_eq!(string_to_bps("10   Mbps"), 1_250_000);
        // Мусор → 0 (паритет молчаливого обнуления эталона).
        assert_eq!(string_to_bps("abc"), 0);
        assert_eq!(string_to_bps("-5"), 0);
        assert_eq!(string_to_bps("-5Bps"), 0); // regex `^\d+` не матчит '-'.
        assert_eq!(string_to_bps("10 mbps"), 0); // `[KMGT]?` — верхний регистр.
        assert_eq!(string_to_bps("10Mbpsx"), 0);
        assert_eq!(string_to_bps("10 Kbps 1"), 0);
        assert_eq!(string_to_bps(" 5"), 0); // Atoi без трима — как эталон.
        // "+N" — Atoi-знак принимается → рекурсия «N Mbps» (/8).
        assert_eq!(string_to_bps("+5"), 625_000);
        // Границы ParseUint (битовая форма — без деления): ровно
        // u64::MAX проходит, сверх — обнуление (`mbps.go:39-40`).
        assert_eq!(string_to_bps("18446744073709551615Bps"), u64::MAX);
        assert_eq!(string_to_bps("18446744073709551616Bps"), 0);
        // Голо́е «0» → рекурсия «0 Mbps» → 0.
        assert_eq!(string_to_bps("0"), 0);
    }

    /// Адресная кодировка цели `StreamRequest`.
    #[test]
    fn mux_address_encodes_the_target_families() {
        assert_eq!(
            to_mux_address("127.0.0.1").expect("v4"),
            Address::V4(Ipv4Addr::LOCALHOST)
        );
        assert_eq!(
            to_mux_address("::1").expect("v6"),
            Address::V6(Ipv6Addr::LOCALHOST)
        );
        assert_eq!(
            to_mux_address("example.com").expect("domain"),
            Address::Domain("example.com".to_owned())
        );
        // Пустая цель — отказ (эталон: невалидный адрес).
        assert!(to_mux_address("").is_err());
    }

    /// PLACEHOLDER-цель паритета (константы крейта).
    #[test]
    fn placeholder_target_matches_the_crate_constants() {
        let target = placeholder_target();
        assert_eq!(
            target.host,
            aeris_singmux::protocol::SESSION_PLACEHOLDER_DOMAIN
        );
        assert_eq!(
            target.port,
            aeris_singmux::protocol::SESSION_PLACEHOLDER_PORT
        );
    }

    // -- M-15б-2б: шов нодного резолвера в конструкторах пула ------------

    /// Фикстуры шва (транспорт + инертный TLS + опции блока):
    /// конструкторы пула шов консумируют ЗАХВАТОМ в фабрику (на
    /// диале), на конструкторе — только uuid-гейты.
    fn seam_fixtures() -> (
        aeris_transport::Transport,
        Arc<rustls::ClientConfig>,
        SmuxOptions,
    ) {
        let transport = aeris_transport::Transport::new(aeris_transport::Settings::default())
            .expect("транспорт по умолчанию");
        let tls = Arc::new(
            rustls::ClientConfig::builder_with_provider(Arc::new(
                rustls::crypto::aws_lc_rs::default_provider(),
            ))
            .with_safe_default_protocol_versions()
            .expect("безопасные версии протоколов")
            .with_root_certificates(rustls::RootCertStore::empty())
            .with_no_client_auth(),
        );
        let options = SmuxOptions::from_proxy(&proxy_map(json!({
            "smux": {"enabled": true},
        })))
        .expect("слабые формы")
        .expect("блок присутствует");
        (transport, tls, options)
    }

    /// Извлечение ошибки без требования `Debug` у успеха (дом пула
    /// `SmuxDialer` отладку не имплементит).
    fn expect_dialer_err(result: Result<SmuxDialer, ConnectError>, context: &str) -> ConnectError {
        match result {
            Err(err) => err,
            Ok(_) => panic!("{context}"),
        }
    }

    fn seam_node_spec(uuid: &str) -> NodeSpec {
        NodeSpec::from_proxy_json(
            &json!({
                "uuid": uuid,
                "server": "node.example",
                "port": 443,
                "tls": true,
            }),
            TargetSpec {
                host: "127.0.0.1".to_owned(),
                port: 80,
            },
        )
        .expect("спека ноды")
    }

    /// M-15б-2б: шов НЕ меняет порядок fail-fast сборки — uuid-гейт
    /// ПЕРВЫМ (шов консумируется фабрикой на диале, не конструктором).
    #[test]
    fn smux_new_uuid_gate_precedes_resolver_capture() {
        let (transport, tls, options) = seam_fixtures();
        let resolver: NodeResolver = Arc::new(|_host: &str, _port: u16| Ok(Vec::new()));
        // Мусорный uuid + шов → InvalidUuid (гейт — до захвата шва).
        let bad = seam_node_spec("not-a-uuid");
        let err = expect_dialer_err(
            SmuxDialer::new(&bad, &transport, &tls, &options, Some(&resolver), None),
            "uuid-гейт — первым",
        );
        assert!(matches!(err, ConnectError::InvalidUuid));
        // Валидная нода + шов → пул собирается (фабрика зывается на диале).
        let good = seam_node_spec("11223344-5566-7788-9900-aabbccddeeff");
        SmuxDialer::new(&good, &transport, &tls, &options, Some(&resolver), None)
            .expect("сборка пула с швом");
    }

    /// M-15б-2б: каскадный конструктор — валидация uuid ОБЕИХ нод —
    /// до захвата шва (зеркало [`SmuxDialer::new`]).
    #[test]
    fn smux_new_cascade_uuid_gates_precede_resolver_capture() {
        let (transport, tls, options) = seam_fixtures();
        let resolver: NodeResolver = Arc::new(|_host: &str, _port: u16| Ok(Vec::new()));
        let bad = seam_node_spec("not-a-uuid");
        let good = seam_node_spec("11223344-5566-7788-9900-aabbccddeeff");
        // Мусорная ВНЕШНЯЯ нода — гейт первой.
        let err = expect_dialer_err(
            SmuxDialer::new_cascade(
                &bad,
                &good,
                &transport,
                &tls,
                &tls,
                &options,
                Some(&resolver),
                None,
            ),
            "uuid-гейт внешней — первым",
        );
        assert!(matches!(err, ConnectError::InvalidUuid));
        // Мусорное НЕСУЩЕЕ — второй гейт.
        let err = expect_dialer_err(
            SmuxDialer::new_cascade(
                &good,
                &bad,
                &transport,
                &tls,
                &tls,
                &options,
                Some(&resolver),
                None,
            ),
            "uuid-гейт несущего",
        );
        assert!(matches!(err, ConnectError::InvalidUuid));
        // Обе валидны + шов → каскадный пул собирается.
        SmuxDialer::new_cascade(
            &good,
            &good,
            &transport,
            &tls,
            &tls,
            &options,
            Some(&resolver),
            None,
        )
        .expect("сборка каскадного пула с швом");
    }
}
