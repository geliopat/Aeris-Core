//! XMUX `reuse-settings`: пул ног с персистентными соединениями —
//! паритет-фоллоу-аут 4а+4б (решение владельца 01.01: «A — полный
//! паритет», владение — «владелец-вызывающий», темп — «4а сейчас +
//! 4б позже»; 4б — сохранение туннелей + h2-мультиплексия
//! reality-ноги, решение владельца 01.01: узлы 1/2 — (а)+(а)).
//!
//! ## Семантика эталона (mihomo `af0c8cd6`, `transport/xhttp/reuse.go`)
//!
//! `ReuseManager` — пул **целых исполнителей** (не мультиплексор
//! фреймов): клиент (@ `vless.go:923` — один `xhttp.Client` на
//! outbound) держит upload-менеджер (корневой `reuse-settings`) и
//! опционально download-менеджер (вложенный `download-settings.
//! reuse-settings`; `client.go:278-294`). Каждый диал стрима
//! (@ `client.go:334-341` `getTransport`) берёт транспорт из пула:
//!
//! - `GetTransport` (@ `reuse.go:196-225`): cleanup (закрыть
//!   исчерпанные/просроченные записи) → создать новую запись, если
//!   пул пуст ИЛИ не полон (`max-connections`); ИНАЧЕ — выбрать
//!   наименее загруженную допустимую запись (`pickLocked`: не выше
//!   пер-записевого `max-concurrency`, не выше `c-max-reuse-times`,
//!   не выше `h-max-request-times`, не просрочена по TTL); если
//!   выбрать некого — создать новую (запись) в'LЮБОМ случае;
//! - `release` при закрытии стрима (@ `reuse.go:122-140`): NOT
//!   close — возврат записи; если последний арендатор И лимиты
//!   выбраны — запись закрывается;
//! - счётчики записи: `open_usage` (активные арендаторы),
//!   `left_requests` (остаток бюджета `h-max-request-times`),
//!   `reuse_count` (число повторных аренд), `unreusable_at` (TTL);
//! - значения лимитов — СЛУЧАЙНЫЙ ВЫБОР из диапазона
//!   (`Range.Rand()` @ `config.go:361-399`: дефолт `"0"` =
//!   не ограничен; `ParseRange`: `"v"` → `{v,v}`, `"a-b"` → `{a,b}`,
//!   инверсия/негатив — отказ); менеджерский выбор — ОДИН раз на
//!   менеджер, пер-записевой — НА каждую запись.
//!
//! ## Маппинг на стек Aeris (решение владельца, узел 2)
//!
//! - **Rustls-нога**: пулируемая единица = `HttpClient` (hyper сам
//!   мультиплексит h2-стримы по пулу соединений — механика эталона
//!   на уровне транспорта);
//! - **Reality-нога (4б)**: пулируемая единица =
//!   [`RealityLeg`] — ПЕРСИСТЕНТНЫЙ рекорд-туннель + h2-сессия
//!   поверх (стримы-обмены мультиплексируются по одному
//!   соединению — механика эталона: запись пула = персистентный
//!   транспорт, @ `vless.go:674-724` reality обёрнута на уровне
//!   соединения). Установка туннеля ЛЕНИВАЯ — при первом консументе,
//!   ВНЕ лока пула (`PoolMaker` синхронен — паритет `reuse.go:211`);
//!   сессии БЕЗ `reuse-settings` сохраняют дисциплину 3/4а (свежий
//!   туннель на операцию — строгий паритет: mihomo без пула создаёт
//!   НОВЫЙ транспорт на каждый `Dial*` @ `client.go:334-341`);
//! - **Владение**: пул принадлежит вызывающей стороне (TUN-мост —
//!   пер-нодовый, ключ — имя ноды; решение владельца «владелец-
//!   вызывающий»); сессия берёт аренду на время жизни сессии
//!   (дроп сессии = release).
//!
//! ## Границы (задокументированы честно)
//!
//! - `h-keep-alive-period` — ПРОВОЖЁН (паритет-фоллоу-аут 5а —
//!   решение владельца 01.01, узлы 3/4 — строгий паритет): PING-луп
//!   долгоживущих h2-соединений (персистентные сессии записи пула +
//!   stream-one/fingerprint-ноги сессии; короткий период — первый
//!   PING через полный период). Семантика периода — паритет эталона
//!   (`client.go:197-201`): `<0` — выкл, `0` — дефолт 45s
//!   (`ChromeH2KeepAlivePeriod`), `>0` — значение; сессии БЕЗ
//!   `reuse-settings` — дефолт 45s (эталонный H2-транспорт пингует
//!   ВСЕГДА — [`keepalive_period`]). Граница REPORT: rustls-нога
//!   (hyper-util legacy `Client`) PING-поверхности не имеет — замена
//!   hyper вне скоупа (док `HttpClientConfig::h2_keep_alive`);
//!   H3 (`quinn` без `keep_alive_interval`) — P-queue п.4.
//! - Edge-разрешение эталона: корневой блок ПРИСУТСТВУЕТ, download-
//!   блок есть, вложенного `reuse-settings` НЕТ — эталон
//!   (@ `client.go:288-292`) подставляет `NewReuseManager(nil, …)` →
//!   `(nil, nil)` и берёт метод-значение у nil-менеджера (латентный
//!   паник-шел при первом диале). Наше разрешение — согласованное
//!   НЕпаникующее прочтение: download-сторона едет на UPLOAD-аренде
//!   (`onlyRoundTripper`-семантика `getTransport` @ `client.go:336` —
//!   общий транспорт без права закрытия).
//! - Примитив `aeris-xhttp-transport::xmux::XmuxManager` (иной шов —
//!   Xray-сторона `splithttp/dialer.go`) НЕ консумируется и НЕ
//!   меняется: семантика этого среза — клиентская (mihomo).
//!
//! ## Владение (паритет-фоллоу-ауты 4б+5б)
//!
//! Пул строится [`crate::xhttp_pool_for_node`] (одна функция —
//! материалы клиента не дублируются с конструктором сессии).
//! Владение — вызывающая сторона: ОДИН пул на ноду-идентичность для
//! ВСЕХ потребителей генерации — общий реестр
//! `aeris_core::node_pools::NodePoolRegistry` (5б — решения
//! владельца 01.01 узлы 5/6: TUN-мост + underlying-фабрика/carrier
//! `SmuxDialer` (шов — пул параметром) + фетч + диагностика;
//! aeris-connect пул-агностичен — в эталоне пул разделяется ВСЕМИ
//! потребителями outbound @ `client.go:278/:334-341`).

use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use serde_json::Value;

use aeris_xhttp::range::Range;
use aeris_xhttp::{RequestTarget, SystemRng};
use aeris_xhttp_transport::{H2PersistentSession, HttpClient};

use crate::ConnectError;

// ===================== настройки (разбор) =====================

/// Разобранный блок `reuse-settings` (семантический слой — парсинг
/// на загрузке конфига: «мусор конфига не долбит сервер»; прецедент
/// [`crate::xhttp_download::XHttpDownloadBlock`]).
///
/// Поля — паритет mihomo `ReuseConfig` @ `config.go:62-68` (5
/// Range-полей, дефолт `"0"` = не ограничен — паритет
/// `ParseRange(field, value, "0")` @ `config.go:361-399`) +
/// `h-keep-alive-period` (шейп `aeris-config` `XMUX_INT_FIELDS`;
/// Xray-поле — в mihomo аналога нет).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct XmuxSettings {
    /// `max-concurrency` — пер-записевой лимит одновременных аренд.
    pub max_concurrency: Range,
    /// `max-connections` — размер пула (0 = пул не растёт дальше
    /// первой записи — семантика `shouldCreateLocked`).
    pub max_connections: Range,
    /// `c-max-reuse-times` — лимит повторных аренд записи.
    pub c_max_reuse_times: Range,
    /// `h-max-request-times` — бюджет запросов записи.
    pub h_max_request_times: Range,
    /// `h-max-reusable-secs` — TTL записи (секунды).
    pub h_max_reusable_secs: Range,
    /// `h-keep-alive-period` — h2 keep-alive PING-период соединения
    /// (секунды; паритет-фоллоу-аут 5а — [`keepalive_period`]:
    /// `<0` — выкл, `0` — дефолт 45s, `>0` — значение).
    pub h_keep_alive_period: i64,
}

/// Дефолтный период H2 PING-keep-alive (эталон
/// `ChromeH2KeepAlivePeriod` @ `client.go:32-33` — «consistent with
/// chrome»).
pub(crate) const H2_KEEP_ALIVE_DEFAULT_SECS: i64 = 45;

/// Резолв периода PING-keep-alive соединения (эталон:
/// `client.go:197-201` + `vless.go:633-645`; решение владельца
/// 01.01, узлы 3/4 — строгий паритет):
/// - `v < 0` → `None` (выкл — эталон клампит к 0);
/// - `v == 0` → дефолт 45s (эталонный H2-транспорт пингует ВСЕГДА);
/// - `v > 0` → значение в секундах.
pub(crate) fn keepalive_period_secs(v: i64) -> Option<Duration> {
    if v < 0 {
        None
    } else if v == 0 {
        Some(Duration::from_secs(H2_KEEP_ALIVE_DEFAULT_SECS as u64))
    } else {
        Some(Duration::from_secs(v as u64))
    }
}

/// Период PING-для ног ноды (паритет-фоллоу-аут 5а): нет
/// `reuse-settings` → дефолт 45s (эталонный H2-транспорт пингует
/// ВСЕГДА — решение владельца 01.01, узел 4); иначе — из блока
/// настроек ([`keepalive_period_secs`]). Download-сторона:
/// `ds.reuse` перекрывает родительский блок (паритет
/// `downloadHKeepAlivePeriod` @ `vless.go:816/:827-836`).
pub(crate) fn keepalive_period(reuse: Option<&XmuxSettings>) -> Option<Duration> {
    match reuse {
        Some(s) => keepalive_period_secs(s.h_keep_alive_period),
        None => keepalive_period_secs(0),
    }
}

/// Ключи блока (зеркало `aeris-config` `check_xmux`:
/// `XMUX_STRING_FIELDS` + `XMUX_INT_FIELDS`).
const XMUX_RANGE_KEYS: [&str; 5] = [
    "max-concurrency",
    "max-connections",
    "c-max-reuse-times",
    "h-max-request-times",
    "h-max-reusable-secs",
];
const XMUX_KEEP_ALIVE_KEY: &str = "h-keep-alive-period";

/// Разобрать блок `reuse-settings` (значение — как есть: блок или
/// null). Absent/null блока → `None` (нулевая форма терпима — D-66
/// п.1; вызывающая сторона фильтрует null — прецедент шейп-гейта
/// `aeris-config`). Присутствующий блок → fail-closed: неизвестные
/// ключи отклоняются, типы строгие, диапазоны — паритет `ParseRange`
/// (`"v"`/`"a-b"`/дефолт `"0"`; инверсия/негатив/мусор — отказ).
///
/// # Errors
/// [`ConnectError::InvalidField`] — неизвестный ключ/тип/диапазон
/// (путь — `prefix`, константа); [`ConnectError::XHttp`] — отказ
/// парсера диапазонов ([`aeris_xhttp::Error::InvalidRange`]).
pub(crate) fn parse_xmux_block(
    value: Option<&Value>,
    prefix: &'static str,
) -> Result<Option<XmuxSettings>, ConnectError> {
    let value = match value {
        None | Some(Value::Null) => return Ok(None),
        Some(v) => v,
    };
    let block = value
        .as_object()
        .ok_or(ConnectError::InvalidField(prefix))?;
    for key in block.keys() {
        let name = key.as_str();
        if !XMUX_RANGE_KEYS.contains(&name) && name != XMUX_KEEP_ALIVE_KEY {
            return Err(ConnectError::InvalidField(prefix));
        }
    }
    let mut ranges = [Range { from: 0, to: 0 }; XMUX_RANGE_KEYS.len()];
    for (slot, key) in XMUX_RANGE_KEYS.iter().enumerate() {
        let raw = match block.get(*key) {
            None | Some(Value::Null) => String::new(),
            Some(Value::String(s)) => s.clone(),
            Some(_) => return Err(ConnectError::InvalidField(prefix)),
        };
        ranges[slot] = Range::parse(key, &raw, "0").map_err(ConnectError::XHttp)?;
    }
    let h_keep_alive_period = match block.get(XMUX_KEEP_ALIVE_KEY) {
        None | Some(Value::Null) => 0,
        Some(Value::Number(n)) => n.as_i64().ok_or(ConnectError::InvalidField(prefix))?,
        Some(_) => return Err(ConnectError::InvalidField(prefix)),
    };
    Ok(Some(XmuxSettings {
        max_concurrency: ranges[0],
        max_connections: ranges[1],
        c_max_reuse_times: ranges[2],
        h_max_request_times: ranges[3],
        h_max_reusable_secs: ranges[4],
        h_keep_alive_period,
    }))
}

// ===================== reality-исполнитель (4б) =====================

/// Reality-исполнитель пулируемой записи: ПЕРСИСТЕНТНЫЙ рекорд-
/// туннель + h2-сессия поверх (паритет-фоллоу-аут 4б).
///
/// ## Семантика эталона (mihomo `af0c8cd6`)
///
/// Запись пула `ReuseManager` — персистентный транспорт
/// (`http.RoundTripper`): сессии шарят транспорт записи
/// (@ `client.go:334-341` `getTransport`), h2-мультиплексия
/// стримов по одному соединению — механика Go-транспорта.
/// REALITY-обёртка (@ `vless.go:674-724` `makeTransport`/`wrapTLS`)
/// живёт на уровне СОЕДИНЕНИЯ → пулируемая запись reality-ноги =
/// reality-обёрнутое персистентное соединение.
///
/// ## Ленивая установка (ограничение 4а)
///
/// `PoolMaker` СИНХРОНЕН и вызывается ПОД `std Mutex`-локом пула
/// (паритет `m.maker()` внутри `mu` @ `reuse.go:211`) — сетевой I/O
/// под локом невозможен. Поэтому запись держит ШАБЛОН (материалы
/// рекорд-конфига — захвачены ОДИН раз на ноду фабрикой), а туннель
///+h2-сессия устанавливаются ЛЕНИВО при первом консументе ВНЕ лока
/// пула (установочный мутекс НА запись: первый консумент платит
/// хендшейк, конкурентные ЖДУТ — окно гонки = длительность
/// хендшейка).
///
/// ## Смерть соединения
///
/// Мёртвая сессия (драйв-задача [`H2PersistentSession`] завершилась:
/// GOAWAY / ошибка рекорда / TCP) НЕ разрушает запись — следующий
/// консумент устанавливает НОВЫЙ туннель (семантика эталона: Go-
/// транспорт переподключается внутренне, бюджет/TTL-счётчики записи
/// продолжают действовать).
pub struct RealityLeg {
    /// Материалы рекорда (захвачены фабрикой ОДИН раз на ноду).
    config: aeris_reality::RealityConfig,
    /// Период PING-лупа keep-alive персистентной сессии
    /// (паритет-фоллоу-аут 5а — `h-keep-alive-period`; захвачен
    /// фабрикой ОДИН раз на ноду — [`keepalive_period`]; `None` —
    /// без PING).
    keepalive: Option<Duration>,
    /// AUD-T3B-06: окно приёма h2-стрима (`SETTINGS_INITIAL_WINDOW_SIZE`;
    /// проводка `max-receive-buffer-per-stream` ноды/download-блока).
    /// `None` — окно отпечатка (дефолт). Захвачено фабрикой ОДИН раз
    /// на ноду.
    stream_window: Option<u32>,
    /// Установленная сессия (`None` — не установлена / мертва и
    /// ждёт переустановки).
    session: Mutex<Option<Arc<H2PersistentSession>>>,
    /// Установочный мутекс НА запись (сетевой I/O — ВНЕ лока пула).
    install_lock: tokio::sync::Mutex<()>,
    /// Таргет установки: первый установившийся консумент фиксирует
    /// таргет туннеля (позднейшие консументы переиспользуют туннель
    /// — пер-операционные таргеты не переставляют соединение;
    /// паритет: пулированный транспорт эталона держит ОДНО адресное
    /// направление диала).
    install_target: Mutex<Option<RequestTarget>>,
}

impl RealityLeg {
    /// Новый исполнитель (материалы — ОДИН раз на ноду).
    ///
    /// `keepalive` — период PING-лупа персистентной сессии (5а —
    /// `h-keep-alive-period`; резолв — [`keepalive_period`]).
    /// `stream_window` — AUD-T3B-06: окно приёма h2-стрима
    /// (`max-receive-buffer-per-stream`; `None` — окно отпечатка).
    pub fn new(
        config: aeris_reality::RealityConfig,
        keepalive: Option<Duration>,
        stream_window: Option<u32>,
    ) -> Self {
        Self {
            config,
            keepalive,
            stream_window,
            session: Mutex::new(None),
            install_lock: tokio::sync::Mutex::new(()),
            install_target: Mutex::new(None),
        }
    }

    /// Консумент ноги: персистентная h2-сессия (установка — ЛЕНИВАЯ,
    /// при первом вызове; конкурентные консументы ждут установку —
    /// один туннель на запись).
    ///
    /// `target` — таргет ПЕРВОЙ установки (позднейшие вызовы
    /// переиспользуют установленный туннель — таргет не меняется);
    /// `handshake_deadline` — дедлайн рекорд-хендшейка (семантика
    /// [`aeris_reality::reality_dial`]: дедлайн ноги = хендшейк).
    ///
    /// # Errors
    /// [`ConnectError::XHttp`] — TCP-фаза / h2-хендшейк;
    /// [`ConnectError::Reality`] — рекорд-хендшейк.
    pub async fn session(
        &self,
        target: &RequestTarget,
        handshake_deadline: Instant,
    ) -> Result<Arc<H2PersistentSession>, ConnectError> {
        if let Some(session) = self.live_session() {
            return Ok(session);
        }
        // Гонка «два первых консумента»: установочный мутекс НА
        // запись — второй ЖДЁТ, затем видит установленную сессию.
        let _install = self.install_lock.lock().await;
        if let Some(session) = self.live_session() {
            return Ok(session);
        }
        // Таргет установки: первый установившийся побеждает.
        let install_target = {
            let mut stored = self
                .install_target
                .lock()
                .unwrap_or_else(|e| e.into_inner());
            stored.get_or_insert_with(|| target.clone()).clone()
        };
        // Установка — ВНЕ лока пула (сетевой I/O): TCP + рекорд-
        // хендшейк + h2-хендшейк. PING-луп сессии (5а —
        // h-keep-alive-period): период захвачен исполнителем.
        let tunnel = dial_reality_tunnel(&install_target, &self.config, handshake_deadline).await?;
        let session = Arc::new(
            H2PersistentSession::open(tunnel, None, self.keepalive, self.stream_window)
                .await
                .map_err(ConnectError::XHttp)?,
        );
        *self.session.lock().unwrap_or_else(|e| e.into_inner()) = Some(Arc::clone(&session));
        Ok(session)
    }

    /// Живая сессия записи (`None` — не установлена или мертва:
    /// мёртвая сессия переустанавливается следующим консументом —
    /// запись живёт).
    fn live_session(&self) -> Option<Arc<H2PersistentSession>> {
        let guard = self.session.lock().unwrap_or_else(|e| e.into_inner());
        let session = guard.as_ref()?;
        if session.is_dead() {
            return None;
        }
        Some(Arc::clone(session))
    }
}

/// ONE reality-нога: TCP к таргету (дисциплина авторити — паритет
/// сессионного пути: "host:port", порт после последнего
/// двоеточия — IPv6-литералы корректно; голый хост → 443) →
/// рекорд-памп ([`aeris_reality::reality_dial`]).
///
/// Единый источник для пулируемого исполнителя ([`RealityLeg`]) и
/// сессионной дисциплины без пула ([`crate::xhttp_session::LegBackend`]
/// — каждая операция — НОВЫЙ туннель).
///
/// # Errors
/// [`ConnectError::XHttp`] — ошибка транспорта на TCP-фазе /
/// невалидный порт; [`ConnectError::Reality`] — отказ рекорд-
/// хендшейка.
pub(crate) async fn dial_reality_tunnel(
    target: &RequestTarget,
    config: &aeris_reality::RealityConfig,
    handshake_deadline: Instant,
) -> Result<aeris_reality::RealityTunnel, ConnectError> {
    let (host, port): (String, u16) = match target.host.rsplit_once(':') {
        Some((h, p)) => (
            h.trim_matches(['[', ']']).to_owned(),
            p.parse()
                .map_err(|_| ConnectError::XHttp(aeris_xhttp::Error::InvalidUrl))?,
        ),
        None => (target.host.trim_matches(['[', ']']).to_owned(), 443),
    };
    let tcp = tokio::net::TcpStream::connect((host.as_str(), port))
        .await
        .map_err(|_| ConnectError::XHttp(aeris_xhttp::Error::Transport))?;
    aeris_reality::reality_dial(tcp, config.clone(), handshake_deadline)
        .await
        .map_err(ConnectError::Reality)
}

// ===================== пул-ядро (семантика `ReuseManager`) =====================

/// Пулируемая нога сессии (исполнитель).
#[derive(Clone)]
pub enum PooledLeg {
    /// Rustls-нога: общий `HttpClient` (hyper-пул соединений +
    /// h2-мультиплексия — механика переиспользования эталона).
    Rustls(Arc<HttpClient>),
    /// Reality-нога (4б): персистентный туннель + h2-мультиплексия —
    /// ленивая установка при первом консументе (ВНЕ лока пула).
    Reality(Arc<RealityLeg>),
}

/// Фабрика записей пула (материалы захвачены вызывающей стороной —
/// материалы клиента строятся ОДИН раз на ноду — [`crate::xhttp_pool_for_node`]).
pub type PoolMaker = Arc<dyn Fn() -> Result<PooledLeg, ConnectError> + Send + Sync>;

/// Запись пула (паритет `reuseEntry` @ `reuse.go:13-23`).
struct PoolEntry {
    id: u64,
    leg: PooledLeg,
    /// Активные арендаторы (паритет `openUsage`).
    open_usage: usize,
    /// Остаток бюджета запросов (паритет `leftRequests`; `<= 0` —
    /// запись не выбирается).
    left_requests: i64,
    /// Число повторных аренд (паритет `reuseCount`).
    reuse_count: usize,
    /// Лимит повторных аренд записи (0 = без лимита; выбор из
    /// диапазона НА запись — паритет `newEntryLocked`).
    max_reuse_times: usize,
    /// Момент неизменяемости (TTL; `None` — без TTL).
    unreusable_at: Option<Instant>,
}

/// Состояние пула (всё под ОДНИМ мьютексом — единый порядок
/// блокировок; пулы малы — размер ограничен `max-connections`).
struct PoolState {
    entries: Vec<PoolEntry>,
    next_id: u64,
}

/// Ядро пула (один `ReuseManager`-экземпляр: upload ИЛИ download —
/// [`XhttpPool`] держит до двух ядер — паритет `client.go:278-294`).
struct PoolCore {
    maker: PoolMaker,
    /// Менеджерский выбор (ОДИН раз — паритет `NewReuseManager`:
    /// `concurrency.Rand()`, `connections.Rand()`).
    max_concurrency: u32,
    max_connections: u32,
    /// Пер-записевые диапазоны (выбор НА каждую запись — паритет
    /// `newEntryLocked`).
    entry_ranges: EntryRanges,
    state: Mutex<PoolState>,
}

/// Пер-записевые диапазоны лимитов.
struct EntryRanges {
    c_max_reuse_times: Range,
    h_max_request_times: Range,
    h_max_reusable_secs: Range,
}

/// Аренда записи пула (паритет `ReuseTransport`: `Close` =
/// `release`, НЕ закрытие транспорта — `reuse.go:45-51`). Дроп
/// гварда = release записи.
pub struct PoolGuard {
    pool: Arc<XhttpPool>,
    download: bool,
    id: u64,
    /// Клон ноги (гвард держит исполнителя живым до своего дропа —
    /// паритет: `CloseTransport` закрывает idle-соединения, активные
    /// запросы живут).
    leg: PooledLeg,
}

impl PoolGuard {
    /// Пулируемая нога аренды.
    #[must_use]
    pub fn leg(&self) -> &PooledLeg {
        &self.leg
    }
}

impl Drop for PoolGuard {
    fn drop(&mut self) {
        self.pool.release(self.download, self.id);
    }
}

impl PoolCore {
    fn new(settings: &XmuxSettings, maker: PoolMaker) -> Result<Self, ConnectError> {
        let mut rng = SystemRng;
        // Менеджерский выбор — ОДИН раз (паритет `NewReuseManager`).
        let max_concurrency = settings
            .max_concurrency
            .rand(&mut rng)
            .map_err(ConnectError::XHttp)?;
        let max_connections = settings
            .max_connections
            .rand(&mut rng)
            .map_err(ConnectError::XHttp)?;
        Ok(Self {
            maker,
            max_concurrency,
            max_connections,
            entry_ranges: EntryRanges {
                c_max_reuse_times: settings.c_max_reuse_times,
                h_max_request_times: settings.h_max_request_times,
                h_max_reusable_secs: settings.h_max_reusable_secs,
            },
            state: Mutex::new(PoolState {
                entries: Vec::new(),
                next_id: 0,
            }),
        })
    }

    /// `GetTransport`-паритет (@ `reuse.go:196-225`).
    fn acquire(&self) -> Result<(u64, PooledLeg), ConnectError> {
        let now = Instant::now();
        let mut state = self.lock_state();
        Self::cleanup(&mut state, now);
        // shouldCreateLocked (@ `reuse.go:167-175`): пул пуст ИЛИ
        // не полон (`max_connections > 0` — иначе НЕ создавать).
        let mut chosen = None;
        let should_create = state.entries.is_empty()
            || (self.max_connections > 0 && state.entries.len() < self.max_connections as usize);
        if !should_create {
            chosen = Self::pick(&mut state, now, self.max_concurrency);
        }
        let reused = chosen.is_some();
        let id = match chosen {
            Some(id) => id,
            None => {
                // Фабрика — под блокировкой (паритет: `m.maker()`
                // внутри `mu` @ `reuse.go:211`); построение клиента —
                // не сетевой I/O.
                let leg = (self.maker)()?;
                self.create_entry(&mut state, leg, now)?
            }
        };
        // Счётчики аренды (паритет :215-222).
        let entry = state
            .entries
            .iter_mut()
            .find(|e| e.id == id)
            .expect("entry id from this scope");
        if reused {
            entry.reuse_count += 1;
        }
        entry.open_usage += 1;
        if entry.left_requests > 0 {
            entry.left_requests -= 1;
        }
        let leg = entry.leg.clone();
        Ok((id, leg))
    }

    /// `release`-паритет (@ `reuse.go:122-140`): возврат записи;
    /// если последний арендатор И лимиты выбраны — закрытие.
    fn release(&self, id: u64) {
        let now = Instant::now();
        let mut state = self.lock_state();
        let Some(pos) = state.entries.iter().position(|e| e.id == id) else {
            return;
        };
        let entry = &mut state.entries[pos];
        entry.open_usage = entry.open_usage.saturating_sub(1);
        if entry.open_usage == 0
            && (entry.left_requests <= 0
                || (entry.max_reuse_times > 0 && entry.reuse_count >= entry.max_reuse_times)
                || entry.unreusable_at.is_some_and(|at| now > at))
        {
            state.entries.remove(pos);
        }
    }

    /// `cleanupLocked`-паритет (@ `reuse.go:103-120`): исчерпанные
    /// (при нуле аренд) и просроченные (при нуле аренд) записи —
    /// закрыть (удалить; дроп ноги = закрытие соединений).
    fn cleanup(state: &mut PoolState, now: Instant) {
        state.entries.retain(|e| {
            if e.open_usage != 0 {
                return true;
            }
            if e.left_requests <= 0 {
                return false;
            }
            !e.unreusable_at.is_some_and(|at| now > at)
        });
    }

    /// `pickLocked`-паритет (@ `reuse.go:142-165`): наименее
    /// загруженная допустимая запись.
    fn pick(state: &mut PoolState, now: Instant, max_concurrency: u32) -> Option<u64> {
        let mut best: Option<(u64, usize)> = None;
        for entry in state.entries.iter_mut() {
            if entry.left_requests <= 0 {
                continue;
            }
            if entry.max_reuse_times > 0 && entry.reuse_count >= entry.max_reuse_times {
                continue;
            }
            if entry.unreusable_at.is_some_and(|at| now > at) {
                continue;
            }
            if max_concurrency > 0 && entry.open_usage >= max_concurrency as usize {
                continue;
            }
            match best {
                Some((_, usage)) if usage <= entry.open_usage => {}
                _ => best = Some((entry.id, entry.open_usage)),
            }
        }
        best.map(|(id, _)| id)
    }

    /// `newEntryLocked`-паритет (@ `reuse.go:177-194`): пер-записевые
    /// выборы диапазонов (дефолты: бюджет `1<<30-1`, без TTL, без
    /// лимита повторных).
    fn create_entry(
        &self,
        state: &mut PoolState,
        leg: PooledLeg,
        now: Instant,
    ) -> Result<u64, ConnectError> {
        let mut rng = SystemRng;
        let left_requests = if self.entry_ranges.h_max_request_times.to > 0 {
            i64::from(
                self.entry_ranges
                    .h_max_request_times
                    .rand(&mut rng)
                    .map_err(ConnectError::XHttp)?,
            )
        } else {
            (1_i64 << 30) - 1
        };
        let unreusable_at = if self.entry_ranges.h_max_reusable_secs.to > 0 {
            let secs = self
                .entry_ranges
                .h_max_reusable_secs
                .rand(&mut rng)
                .map_err(ConnectError::XHttp)?;
            Some(now + Duration::from_secs(u64::from(secs)))
        } else {
            None
        };
        let max_reuse_times = if self.entry_ranges.c_max_reuse_times.to > 0 {
            self.entry_ranges
                .c_max_reuse_times
                .rand(&mut rng)
                .map_err(ConnectError::XHttp)? as usize
        } else {
            0
        };
        let id = state.next_id;
        state.next_id += 1;
        state.entries.push(PoolEntry {
            id,
            leg,
            open_usage: 0,
            left_requests,
            reuse_count: 0,
            max_reuse_times,
            unreusable_at,
        });
        Ok(id)
    }

    fn lock_state(&self) -> std::sync::MutexGuard<'_, PoolState> {
        self.state.lock().unwrap_or_else(|e| e.into_inner())
    }

    /// Размер пула (тесты/диагностика).
    #[cfg(test)]
    fn pool_len(&self) -> usize {
        self.lock_state().entries.len()
    }
}

/// Пул ног ноды: upload-ядро + опциональное download-ядро (паритет
/// `uploadManager`/`downloadManager` @ `client.go:242-243`).
///
/// Владение — вызывающая сторона (решение владельца «владелец-
/// вызывающий»): ОДИН пул на ноду-идентичность для всех потребителей
/// генерации (общий реестр `aeris_core::node_pools::NodePoolRegistry`
/// — паритет-фоллоу-аут 5б); сессия берёт аренду на время жизни.
pub struct XhttpPool {
    upload: PoolCore,
    download: Option<PoolCore>,
}

impl XhttpPool {
    /// Собрать пул ноды (менеджерские выборы — ОДИН раз — паритет
    /// `NewReuseManager`).
    ///
    /// # Errors
    /// [`ConnectError::XHttp`] — отказ CSPRNG/диапазонов.
    pub fn new(
        settings: &XmuxSettings,
        upload_maker: PoolMaker,
        download: Option<(&XmuxSettings, PoolMaker)>,
    ) -> Result<Self, ConnectError> {
        let upload = PoolCore::new(settings, upload_maker)?;
        let download = match download {
            Some((dsettings, dmaker)) => Some(PoolCore::new(dsettings, dmaker)?),
            None => None,
        };
        Ok(Self { upload, download })
    }

    /// Аренда upload-ноги (паритет `client.makeTransport =
    /// uploadManager.GetTransport` @ `client.go:283`).
    ///
    /// # Errors
    /// Ошибки фабрики записей / CSPRNG.
    pub fn acquire_upload(pool: &Arc<Self>) -> Result<PoolGuard, ConnectError> {
        let (id, leg) = pool.upload.acquire()?;
        Ok(PoolGuard {
            pool: Arc::clone(pool),
            download: false,
            id,
            leg,
        })
    }

    /// Аренда download-ноги: `None` — вложенного пула НЕТ (download-
    /// сторона едет на upload-аренде — `onlyRoundTripper`-семантика
    /// `getTransport` @ `client.go:336`; edge-разрешение — док модуля).
    ///
    /// # Errors
    /// Ошибки фабрики записей / CSPRNG.
    pub fn acquire_download(pool: &Arc<Self>) -> Result<Option<PoolGuard>, ConnectError> {
        let Some(core) = pool.download.as_ref() else {
            return Ok(None);
        };
        let (id, leg) = core.acquire()?;
        Ok(Some(PoolGuard {
            pool: Arc::clone(pool),
            download: true,
            id,
            leg,
        }))
    }

    fn release(&self, download: bool, id: u64) {
        // Гвард download-стороны создаётся ТОЛЬКО при наличии ядра
        // (`acquire_download` → `Ok(None)` иначе) — ветка `None`
        // защитная (нечего releases-ить).
        let core: &PoolCore = if download {
            match self.download.as_ref() {
                Some(core) => core,
                None => return,
            }
        } else {
            &self.upload
        };
        core.release(id);
    }
}

impl Drop for XhttpPool {
    fn drop(&mut self) {
        // Close-паритет (`Client.Close` → `manager.Close` → закрытие
        // записей @ `reuse.go:89-101`): дроп записей = закрытие
        // соединений (HttpClient drop).
        self.upload
            .state
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .entries
            .clear();
        if let Some(download) = self.download.as_mut() {
            download
                .state
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .entries
                .clear();
        }
    }
}

// ===================== тесты =====================

#[cfg(test)]
mod tests {
    use super::*;

    fn settings() -> XmuxSettings {
        XmuxSettings {
            max_concurrency: Range { from: 0, to: 0 },
            max_connections: Range { from: 0, to: 0 },
            c_max_reuse_times: Range { from: 0, to: 0 },
            h_max_request_times: Range { from: 0, to: 0 },
            h_max_reusable_secs: Range { from: 0, to: 0 },
            h_keep_alive_period: 0,
        }
    }

    fn fixed(from: u32, to: u32) -> Range {
        Range { from, to }
    }

    /// Фабрика-заглушка (реальность: исполнитель с материалами —
    /// таргет устанавливается консументом при первой аренде).
    /// PING-период (5а) — `None`: тесты пула проверяют бюджет-
    /// семантику, установка сессии (сеть) не выполняется.
    fn reality_maker() -> PoolMaker {
        Arc::new(|| {
            Ok(PooledLeg::Reality(Arc::new(RealityLeg::new(
                aeris_reality::RealityConfig {
                    public_key: [0u8; 32],
                    short_id: [0u8; 8],
                    server_name: "a.test".to_owned(),
                    fingerprint: None,
                    max_time_diff_secs: 60,
                    cipher_suite: None,
                },
                None,
                // AUD-T3B-06: окно приёма стрима (тест — дефолт отпечатка).
                None,
            ))))
        })
    }

    fn pool(settings: &XmuxSettings) -> Arc<XhttpPool> {
        Arc::new(XhttpPool::new(settings, reality_maker(), None).expect("pool"))
    }

    // ---- разбор блока ----

    #[test]
    fn parse_absent_and_null_forms() {
        assert_eq!(
            parse_xmux_block(None, "p").expect("none"),
            None,
            "absent = не задан"
        );
        assert_eq!(
            parse_xmux_block(Some(&Value::Null), "p").expect("null"),
            None,
            "явный null = НЕ задан (D-66 п.1)"
        );
    }

    #[test]
    fn parse_empty_block_all_defaults() {
        let block = serde_json::json!({});
        let parsed = parse_xmux_block(Some(&block), "p")
            .expect("empty block")
            .expect("some");
        assert_eq!(parsed.max_concurrency, fixed(0, 0));
        assert_eq!(parsed.max_connections, fixed(0, 0));
        assert_eq!(parsed.c_max_reuse_times, fixed(0, 0));
        assert_eq!(parsed.h_max_request_times, fixed(0, 0));
        assert_eq!(parsed.h_max_reusable_secs, fixed(0, 0));
        assert_eq!(parsed.h_keep_alive_period, 0);
    }

    #[test]
    fn parse_single_and_range_values() {
        let block = serde_json::json!({
            "max-concurrency": "4",
            "max-connections": "2-8",
            "c-max-reuse-times": "3",
            "h-max-request-times": "0",
            "h-max-reusable-secs": "60",
            "h-keep-alive-period": 30
        });
        let parsed = parse_xmux_block(Some(&block), "p")
            .expect("block")
            .expect("some");
        assert_eq!(parsed.max_concurrency, fixed(4, 4));
        assert_eq!(parsed.max_connections, fixed(2, 8));
        assert_eq!(parsed.c_max_reuse_times, fixed(3, 3));
        assert_eq!(parsed.h_max_request_times, fixed(0, 0));
        assert_eq!(parsed.h_max_reusable_secs, fixed(60, 60));
        assert_eq!(parsed.h_keep_alive_period, 30);
    }

    #[test]
    fn parse_null_fields_are_defaults() {
        let block = serde_json::json!({
            "max-concurrency": null,
            "h-keep-alive-period": null
        });
        let parsed = parse_xmux_block(Some(&block), "p")
            .expect("block")
            .expect("some");
        assert_eq!(parsed.max_concurrency, fixed(0, 0));
        assert_eq!(parsed.h_keep_alive_period, 0);
    }

    // ---- 5а: PING-период (резолв `keepalive_period`) ----

    #[test]
    fn keepalive_period_secs_semantics() {
        // Эталон `client.go:197-201`: `<0` → выкл (клампит к 0);
        // `0` → дефолт 45s (`ChromeH2KeepAlivePeriod`); `>0` → значение.
        assert_eq!(keepalive_period_secs(-1), None, "отрицательное = выкл");
        assert_eq!(
            keepalive_period_secs(i64::MIN),
            None,
            "крайнее отрицательное = выкл"
        );
        assert_eq!(
            keepalive_period_secs(0),
            Some(Duration::from_secs(45)),
            "0 = дефолт 45s (эталонный транспорт пингует всегда)"
        );
        assert_eq!(
            keepalive_period_secs(30),
            Some(Duration::from_secs(30)),
            ">0 = значение в секундах"
        );
    }

    #[test]
    fn keepalive_period_no_reuse_block_is_default() {
        // Решение владельца 01.01 (узел 4): сессии БЕЗ `reuse-settings`
        // — дефолт 45s (эталонный H2-транспорт пингует ВСЕГДА —
        // `client.go:197-198` + `vless.go:633-645`: без блока период
        // остаётся 0 → дефолт в `NewTransport`).
        assert_eq!(
            keepalive_period(None),
            Some(Duration::from_secs(45)),
            "без блока = дефолт 45s"
        );
        // Блок задан — период из него (нулевая форма блока = дефолт).
        assert_eq!(
            keepalive_period(Some(&settings())),
            Some(Duration::from_secs(45)),
            "блок с 0 = дефолт 45s"
        );
        let mut s = settings();
        s.h_keep_alive_period = -5;
        assert_eq!(keepalive_period(Some(&s)), None, "блок с <0 = выкл");
        s.h_keep_alive_period = 12;
        assert_eq!(
            keepalive_period(Some(&s)),
            Some(Duration::from_secs(12)),
            "блок со значением"
        );
    }

    #[test]
    fn reality_leg_stores_keepalive_period() {
        // 5а: исполнитель захватывает период ОДИН раз на ноду
        // (фабрика) — `session()` передаёт его в
        // `H2PersistentSession::open` (проводка — код-ревью;
        // семантика резолва — `keepalive_period_secs_semantics`;
        // энд-ту-энд — интероп `xhttp_reality_pool_interop` (H-1)).
        let leg = RealityLeg::new(
            aeris_reality::RealityConfig {
                public_key: [0u8; 32],
                short_id: [0u8; 8],
                server_name: "a.test".to_owned(),
                fingerprint: None,
                max_time_diff_secs: 60,
                cipher_suite: None,
            },
            Some(Duration::from_secs(30)),
            // AUD-T3B-06: окно приёма стрима (тест — дефолт отпечатка).
            None,
        );
        assert_eq!(leg.keepalive, Some(Duration::from_secs(30)));
        let leg_off = RealityLeg::new(
            aeris_reality::RealityConfig {
                public_key: [0u8; 32],
                short_id: [0u8; 8],
                server_name: "a.test".to_owned(),
                fingerprint: None,
                max_time_diff_secs: 60,
                cipher_suite: None,
            },
            None,
            // AUD-T3B-06: окно приёма стрима (тест — дефолт отпечатка).
            None,
        );
        assert_eq!(leg_off.keepalive, None, "выключенный период");
    }

    #[test]
    fn parse_rejects_unknown_keys_and_types() {
        let unknown = serde_json::json!({ "max-conn": "4" });
        assert!(parse_xmux_block(Some(&unknown), "p").is_err());
        let wrong_type = serde_json::json!({ "max-concurrency": 4 });
        assert!(parse_xmux_block(Some(&wrong_type), "p").is_err());
        let wrong_keep_alive = serde_json::json!({ "h-keep-alive-period": "30" });
        assert!(parse_xmux_block(Some(&wrong_keep_alive), "p").is_err());
        let not_a_block = serde_json::json!("x");
        assert!(parse_xmux_block(Some(&not_a_block), "p").is_err());
    }

    #[test]
    fn parse_rejects_malformed_ranges() {
        for bad in ["1-2-3", "a", "-5", "10-5", "4294967296"] {
            let block = serde_json::json!({ "max-concurrency": bad });
            assert!(
                parse_xmux_block(Some(&block), "p").is_err(),
                "range {bad:?} должен отклоняться (паритет ParseRange)"
            );
        }
    }

    // ---- пул-семантика (зеркало `reuse_test.go`) ----

    #[test]
    fn pool_reuses_entry_when_capacity_allows() {
        // max_connections=0 → shouldCreate: только при пустом пуле;
        // вторая аренда — ПОВТОРНОЕ использование записи (паритет
        // reuse_test.go «same transport to be reused»).
        let p = pool(&settings());
        let g1 = XhttpPool::acquire_upload(&p).expect("acquire 1");
        let id1 = g1.id;
        drop(g1);
        let g2 = XhttpPool::acquire_upload(&p).expect("acquire 2");
        assert_eq!(g2.id, id1, "вторая аренда — та же запись");
        drop(g2);
    }

    #[test]
    fn pool_respects_c_max_reuse_times() {
        // Лимит повторных аренд = 2: записи уходят после 2
        // повторных использований (паритет «new transport after
        // c-max-reuse-times limit»).
        let mut s = settings();
        s.c_max_reuse_times = fixed(2, 2);
        let p = pool(&s);
        let g1 = XhttpPool::acquire_upload(&p).expect("a1");
        let id1 = g1.id;
        drop(g1); // release: reuse_count=0 → запись остаётся
        let g2 = XhttpPool::acquire_upload(&p).expect("a2");
        assert_eq!(g2.id, id1);
        drop(g2); // reuse_count=1 → остаётся (1 < 2)
        let g3 = XhttpPool::acquire_upload(&p).expect("a3");
        assert_eq!(g3.id, id1);
        drop(g3); // reuse_count=2 → лимит выбран → ЗАКРЫТИЕ
        assert_eq!(p.upload.pool_len(), 0, "запись закрыта при release");
        let g4 = XhttpPool::acquire_upload(&p).expect("a4");
        assert_ne!(g4.id, id1, "после лимита — новая запись");
        drop(g4);
    }

    #[test]
    fn pool_respects_h_max_request_times_budget() {
        // Бюджет запросов = 1: после аренды запись исчерпана
        // (left_requests=0) → при release ЗАКРЫТИЕ (последний
        // арендатор + left<=0).
        let mut s = settings();
        s.h_max_request_times = fixed(1, 1);
        let p = pool(&s);
        let g1 = XhttpPool::acquire_upload(&p).expect("a1");
        let id1 = g1.id;
        drop(g1);
        assert_eq!(p.upload.pool_len(), 0, "исчерпанная запись закрыта");
        let g2 = XhttpPool::acquire_upload(&p).expect("a2");
        assert_ne!(g2.id, id1);
        drop(g2);
    }

    #[test]
    fn pool_entry_ttl_expiry() {
        // TTL = 1с: запись просрочена → cleanup закрывает её при
        // нуле аренд.
        let mut s = settings();
        s.h_max_reusable_secs = fixed(1, 1);
        let p = pool(&s);
        let g1 = XhttpPool::acquire_upload(&p).expect("a1");
        let id1 = g1.id;
        drop(g1);
        std::thread::sleep(Duration::from_millis(1100));
        let g2 = XhttpPool::acquire_upload(&p).expect("a2");
        assert_ne!(g2.id, id1, "просроченная запись не выбирается");
        drop(g2);
    }

    #[test]
    fn pool_max_connections_grows_then_reuses() {
        // max_connections=2: первые две аренды — НОВЫЕ записи
        // (shouldCreate: пул не полон); третья — ПОВТОРНОЕ
        // использование (наименее загруженная допустимая).
        let mut s = settings();
        s.max_connections = fixed(2, 2);
        let p = pool(&s);
        let g1 = XhttpPool::acquire_upload(&p).expect("a1");
        let g2 = XhttpPool::acquire_upload(&p).expect("a2");
        assert_ne!(g1.id, g2.id, "пул растёт до max_connections");
        assert_eq!(p.upload.pool_len(), 2);
        let id1 = g1.id;
        drop(g1);
        let g3 = XhttpPool::acquire_upload(&p).expect("a3");
        assert!(
            g3.id == id1 || g3.id == g2.id,
            "третья аренда — переиспользование"
        );
        drop((g2, g3));
    }

    #[test]
    fn pool_per_entry_concurrency_forces_new_entry() {
        // max_concurrency=1: занятая запись не выбирается → новая
        // запись (паритет pickLocked: openUsage >= maxConcurrency
        // → skip).
        let mut s = settings();
        s.max_concurrency = fixed(1, 1);
        let p = pool(&s);
        let g1 = XhttpPool::acquire_upload(&p).expect("a1");
        let g2 = XhttpPool::acquire_upload(&p).expect("a2");
        assert_ne!(g1.id, g2.id, "занятая запись не переиспользуется");
        drop((g1, g2));
    }

    #[test]
    fn pool_guard_outliving_local_handle_is_safe() {
        // Close-паритет (`Client.Close` → `manager.Close` @
        // `reuse.go:89-101`): дроп пула закрывает записи. Гвард
        // держит `Arc<XhttpPool>` — пул жив до дропа гварда;
        // порядок «локальный хендл → гвард» безопасен (записи
        // закрываются последним дропом; гонки блокировок нет).
        let p = pool(&settings());
        let g1 = XhttpPool::acquire_upload(&p).expect("a1");
        assert_eq!(p.upload.pool_len(), 1);
        drop(p); // локальный хендл отпущен — пул жив (гвард)
        drop(g1); // последний Arc — Drop пула закрывает записи
    }

    #[test]
    fn pool_download_core_independent() {
        // Два ядра (upload/download — паритет двух менеджеров):
        // аренды независимы.
        let s = settings();
        let p = Arc::new(
            XhttpPool::new(&s, reality_maker(), Some((&s, reality_maker()))).expect("pool"),
        );
        let up = XhttpPool::acquire_upload(&p).expect("up");
        let down = XhttpPool::acquire_download(&p)
            .expect("down")
            .expect("download core");
        assert_eq!(p.upload.pool_len(), 1);
        assert_eq!(p.download.as_ref().expect("core").pool_len(), 1);
        drop((up, down));
        // Без download-ядра — честный None (onlyRoundTripper-семантика).
        let p2 = pool(&s);
        assert!(XhttpPool::acquire_download(&p2).expect("none").is_none());
    }

    #[test]
    fn pool_pooled_leg_reality_variant() {
        // Reality-нога (4б): исполнитель записи — ленивая установка
        // (туннель — при первом консументе, вне лока пула).
        let p = pool(&settings());
        let g = XhttpPool::acquire_upload(&p).expect("acquire");
        assert!(matches!(g.leg(), PooledLeg::Reality(_)));
        drop(g);
    }

    #[test]
    fn pool_reality_leg_identity_shared() {
        // Одна запись — ОДИН исполнитель: повторные аренды той же
        // записи дают тот же `Arc<RealityLeg>` (паритет: сессии
        // шарят транспорт записи @ `client.go:334-341`).
        let s = settings();
        let p = pool(&s);
        let g1 = XhttpPool::acquire_upload(&p).expect("acquire 1");
        let ptr1 = match g1.leg() {
            PooledLeg::Reality(leg) => Arc::as_ptr(leg),
            PooledLeg::Rustls(_) => panic!("reality leg"),
        };
        drop(g1); // запись живёт (лимиты не выбраны — release не закрывает)
        let g2 = XhttpPool::acquire_upload(&p).expect("acquire 2");
        let ptr2 = match g2.leg() {
            PooledLeg::Reality(leg) => Arc::as_ptr(leg),
            PooledLeg::Rustls(_) => panic!("reality leg"),
        };
        assert_eq!(ptr1, ptr2, "та же запись пула — тот же исполнитель");
        drop(g2);
    }
}
