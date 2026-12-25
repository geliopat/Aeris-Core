//! AnyTLS-клиент: пул сессий + создание стримов (TCP-туннели и UoT-ассоциации).
//!
//! Паритет mihomo `transport/anytls` (`client.go` + `session/client.go` @
//! `af0c8cd6`):
//!
//! * [`AnytlsClient::create_stream`] — `CreateProxy`: сессия из пула (или
//!   новая) → `OpenStream` → первый PSH = адрес цели (Socksaddr-семейство);
//! * пул idle-сессий: ключ скип-листа `u64::MAX - seq` (наименьший ключ =
//!   САМАЯ НОВАЯ сессия — изъятие берёт первый элемент); очистка идёт от
//!   новых к старым, `min_idle_session` самых свежих сохраняются;
//! * сессия возвращается в пул при закрытии ЛЮБОГО стрима (mihomo
//!   `dieHook`), если сессия жива; `disable_reuse` — сессия закрывается;
//! * нормализация интервалов `<= 5s → 30s` (mihomo `session.NewClient`).
//!
//! # Асинхронная структура
//!
//! ```text
//! AnytlsClient
//!   → ClientInner (реестр сессий: active + idle; seq-счётчик; схема)
//!     → supervisor-таск (события сессий/стримов → пул)
//!     → cleanup-таск (интервальная очистка просроченных idle-сессий)
//! ```
//!
//! Сессии создаются лениво (первый `create_stream`); единый канал событий
//! (`ClientEvent`) сериализует мутации пула в супервайзере — гонки
//! «стрим закрылся / сессия умерла» разрешаются порядком событий.
//!
//! Случайность writer-тасков — [`crate::OsRng`] (прод-путь); детерминизм
//! тестов кодека обеспечивается инжекцией Rng на уровне
//! [`crate::padding`] / [`crate::session::writer_task`].

use std::collections::{BTreeMap, HashMap};
use std::net::SocketAddr;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Instant;

use tokio::sync::mpsc;

use crate::Result;
use crate::addr::{Address, FamilyScheme};
use crate::config::ConnectOptions;
use crate::padding::PaddingScheme;
use crate::session::{AnytlsStream, ClientEvent, Session};
use crate::uot::UdpStream;

/// Состояние реестра сессий (один мьютекс — все мутации сериализованы;
/// вложенных блокировок реестра нет).
pub(crate) struct ClientState {
    /// seq → сессия (активные: в работе или в пуле).
    active: HashMap<u64, Arc<Session>>,
    /// ключ `u64::MAX - seq` → seq (BTreeMap: наименьший ключ = самая
    /// новая сессия — изъятие первым элементом, семантика mihomo
    /// `skiplist.IdleSession`).
    idle: BTreeMap<u64, u64>,
}

/// Пустое состояние реестра (конструктор [`ClientInner`]).
pub(crate) fn empty_state() -> ClientState {
    ClientState {
        active: HashMap::new(),
        idle: BTreeMap::new(),
    }
}

/// Разделяемое состояние клиента.
pub(crate) struct ClientInner {
    pub(crate) server_addr: SocketAddr,
    pub(crate) tls: rustls::ClientConfig,
    pub(crate) opts: ConnectOptions,
    /// `sha256(password)` — на wire после TLS-хендшейка (mihomo
    /// `NewClient`: `passwordSha256`). СЕКРЕТ: никогда не логировать.
    pub(crate) password_sha256: [u8; 32],
    /// Общая схема padding (сервер может обновить — mihomo
    /// `atomic.Pointer[PaddingFactory]`; snapshot на каждый `writeConn`).
    pub(crate) scheme: Arc<tokio::sync::RwLock<Arc<PaddingScheme>>>,
    pub(crate) seq_counter: AtomicU64,
    pub(crate) events_tx: mpsc::UnboundedSender<ClientEvent>,
    pub(crate) state: Mutex<ClientState>,
    pub(crate) die: AtomicBool,
}

impl ClientInner {
    /// seq новой сессии (монотонно с 1 — mihomo `sessionCounter`).
    pub(crate) fn next_seq(&self) -> u64 {
        self.seq_counter.fetch_add(1, Ordering::Relaxed) + 1
    }

    /// Зарегистрировать активную сессию.
    pub(crate) fn register_session(&self, session: Arc<Session>) {
        self.state
            .lock()
            .expect("client state")
            .active
            .insert(session.seq(), session);
    }

    /// Изъять idle-кандидата (самая новая сессия) или `None`.
    fn take_idle_candidate(&self) -> Option<Arc<Session>> {
        let mut st = self.state.lock().expect("client state");
        let (&key, &seq) = st.idle.first_key_value()?;
        st.idle.remove(&key);
        st.active.get(&seq).cloned()
    }

    /// Удалить сессию из реестров (супервайзер: `SessionDied`).
    pub(crate) fn forget_session(&self, seq: u64) {
        let mut st = self.state.lock().expect("client state");
        st.active.remove(&seq);
        st.idle.remove(&(u64::MAX - seq));
    }

    /// Обработать `StreamClosed`: пул (сессия жива) или закрытие
    /// (mihomo `dieHook`: `disableReuse` → `session.Close()`).
    pub(crate) fn handle_stream_closed(&self, seq: u64) {
        if self.opts.disable_reuse {
            let session = self
                .state
                .lock()
                .expect("client state")
                .active
                .get(&seq)
                .cloned();
            if let Some(s) = session {
                s.close();
            }
            return;
        }
        let mut st = self.state.lock().expect("client state");
        let alive = st.active.get(&seq).map(|s| !s.is_closed()).unwrap_or(false);
        if alive {
            // J (D-54 б3 с2): ветка None недостижима — `alive` вычислен из
            // ТОГО ЖЕ active.get(&seq) под ТОЙ ЖЕ блокировкой, между
            // проверками мутаций нет (двойной lookup — защитный).
            if let Some(s) = st.active.get(&seq) {
                s.set_idle_since(Instant::now());
            }
            // Вставка при дубле = замена (идемпотентно; mihomo
            // skiplist.Insert с тем же ключом).
            st.idle.insert(u64::MAX - seq, seq);
        }
    }

    /// Интервальная очистка idle-сессий (mihomo `idleCleanupExpTime`:
    /// итерация от новых к старым; просроченные закрываются, кроме
    /// первых `min_idle_session`).
    pub(crate) fn idle_cleanup(&self) {
        let now = Instant::now();
        let exp = now
            .checked_sub(self.opts.idle_session_timeout)
            .unwrap_or(now);
        // Снимок кандидатов (порядок BTreeMap: новые первыми).
        let candidates: Vec<(u64, u64)> = {
            let st = self.state.lock().expect("client state");
            st.idle.iter().map(|(&k, &v)| (k, v)).collect()
        };
        let mut active_count: i64 = 0;
        let mut to_close: Vec<u64> = Vec::new();
        for (_key, seq) in candidates {
            let session = {
                let st = self.state.lock().expect("client state");
                st.active.get(&seq).cloned()
            };
            let Some(session) = session else {
                // Сессия умерла между снимком и проверкой — ключ устареет
                // (очистится супервайзером).
                continue;
            };
            if session.idle_since() >= exp {
                active_count += 1;
                continue;
            }
            if active_count < self.opts.min_idle_session {
                // Сохранить: обновить idleSince (mihomo).
                session.set_idle_since(Instant::now());
                active_count += 1;
                continue;
            }
            to_close.push(seq);
        }
        // Закрытие: удалить ключи + сессии, затем close (вне блокировки
        // реестра; close → SessionDied → дубль-очистка идемпотентна).
        for seq in to_close {
            let session = {
                let mut st = self.state.lock().expect("client state");
                st.idle.remove(&(u64::MAX - seq));
                st.active.remove(&seq)
            };
            // J (D-54 б3 с2): ветка None недостижима — to_close содержит
            // только seq, проверенные в active ЭТИМ ЖЕ синхронным проходом
            // (у idle_cleanup НЕТ точек ожидания; чужие close-события
            // обрабатывает супервайзер-таск — вне синхронного тела).
            if let Some(s) = session {
                s.close();
            }
        }
    }
}

/// AnyTLS-клиент: пул сессий поверх одного TLS-профиля.
///
/// Владеет супервайзер-таском и (при включённом пуле) таском очистки;
/// drop/close останавливают таски и закрывают все сессии.
pub struct AnytlsClient {
    inner: Arc<ClientInner>,
    tasks: Mutex<Vec<tokio::task::AbortHandle>>,
}

impl AnytlsClient {
    pub(crate) fn new(inner: Arc<ClientInner>, tasks: Vec<tokio::task::AbortHandle>) -> Self {
        Self {
            inner,
            tasks: Mutex::new(tasks),
        }
    }

    /// TCP-туннель: стрим + адрес цели (первый PSH — Socksaddr-семейство;
    /// mihomo `CreateProxy`).
    pub async fn create_stream(&self, dest: &Address) -> Result<AnytlsStream> {
        let session = self.acquire_session().await?;
        let stream = session.open_stream()?;
        // Адрес цели — первый PSH (сбрасывает буфер packet 1; mihomo
        // CreateProxy: WriteAddrPort после CreateStream).
        stream
            .write(&dest.to_bytes(FamilyScheme::Socksaddr)?)
            .await?;
        Ok(stream)
    }

    /// UoT v2 UDP-ассоциация: стрим с магическим FQDN-назначением +
    /// ленивый запрос реального назначения при первой отправке (mihomo
    /// `ListenPacketContext`: `CreateProxy(uot.RequestDestination(2))` +
    /// `uot.NewLazyConn`).
    pub async fn create_udp_stream(&self, destination: &Address) -> Result<UdpStream> {
        let stream = self
            .create_stream(&crate::addr::uot_request_destination())
            .await?;
        UdpStream::new(stream, destination, false)
    }

    /// Сессия из пула (самая новая idle) или новая.
    async fn acquire_session(&self) -> Result<Arc<Session>> {
        // 1. Idle: первый элемент = самая новая сессия (mihomo
        //    getIdleSession). Мёртвая — следующий ключ / создать.
        loop {
            match self.inner.take_idle_candidate() {
                Some(s) if !s.is_closed() => return Ok(s),
                Some(_) => continue,
                None => break,
            }
        }
        // 2. Новая сессия (ленивое создание — mihomo createSession).
        let seq = self.inner.next_seq();
        let tls_stream = crate::connect::dial_tls_stream(&self.inner).await?;
        let session = crate::connect::start_session(&self.inner, tls_stream, seq).await?;
        self.inner.register_session(Arc::clone(&session));
        Ok(session)
    }

    /// Активные сессии (в работе + пул) — диагностика.
    #[must_use]
    pub fn session_count(&self) -> usize {
        self.inner.state.lock().expect("client state").active.len()
    }

    /// Idle-сессии в пуле — диагностика.
    #[must_use]
    pub fn idle_session_count(&self) -> usize {
        self.inner.state.lock().expect("client state").idle.len()
    }

    /// Закрыть клиент: все сессии + таски (идемпотентен; drop — то же).
    pub fn close(&self) {
        self.inner.die.store(true, Ordering::Release);
        // Сессии (close синхронен: каналы/атомы/abort).
        let sessions: Vec<Arc<Session>> = {
            let mut st = self.inner.state.lock().expect("client state");
            st.active.drain().map(|(_, v)| v).collect()
        };
        for s in sessions {
            s.close();
        }
        // Таски супервайзера/очистки.
        let tasks: Vec<tokio::task::AbortHandle> =
            std::mem::take(&mut *self.tasks.lock().expect("client tasks"));
        for h in tasks {
            h.abort();
        }
    }
}

impl Drop for AnytlsClient {
    fn drop(&mut self) {
        self.close();
    }
}

impl std::fmt::Debug for AnytlsClient {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("AnytlsClient")
            .field("server", &self.inner.server_addr)
            .field("sessions", &self.session_count())
            .field("idle_sessions", &self.idle_session_count())
            .finish()
    }
}

// ---------------------------------------------------------------------------
// Супервайзер: события сессий → пул
// ---------------------------------------------------------------------------

/// Таск-супервайзер пула: `SessionDied` → удалить из реестров;
/// `StreamClosed` → пул (или закрытие сессии при `disable_reuse`).
pub(crate) async fn supervisor_task(
    inner: Arc<ClientInner>,
    mut rx: mpsc::UnboundedReceiver<ClientEvent>,
) {
    while let Some(ev) = rx.recv().await {
        match ev {
            ClientEvent::SessionDied(seq) => inner.forget_session(seq),
            ClientEvent::StreamClosed(seq) => inner.handle_stream_closed(seq),
        }
    }
}

/// Таск интервальной очистки idle-сессий (mihomo `StartRoutine`).
pub(crate) async fn idle_cleanup_task(inner: Arc<ClientInner>) {
    let mut interval = tokio::time::interval(inner.opts.idle_session_check_interval);
    // Пропущенные тики не копятся (после блокировки — следующий тик).
    interval.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    loop {
        interval.tick().await;
        if inner.die.load(Ordering::Acquire) {
            break;
        }
        inner.idle_cleanup();
    }
}

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::ConnectOptions;
    use crate::session::{ClientEvent, Session, SessionInner};
    use crate::tls_harness::{
        build_client_inner, client_config, dead_addr, server_config, spawn_echo_server, wait_until,
    };
    use std::sync::atomic::Ordering as AtomicOrdering;
    use std::time::Duration;

    const TEST_TIMEOUT: Duration = Duration::from_secs(5);

    /// Тестовая сессия без транспорта (только реестр/атомы/пул-логика).
    fn test_session(seq: u64) -> Arc<Session> {
        let (write_tx, _write_rx) = mpsc::unbounded_channel();
        let (events_tx, _events_rx) = mpsc::unbounded_channel();
        let scheme = Arc::new(tokio::sync::RwLock::new(Arc::new(
            PaddingScheme::default_scheme().unwrap(),
        )));
        let inner = Arc::new(SessionInner::new(
            seq,
            write_tx,
            events_tx,
            scheme,
            Duration::from_secs(5),
        ));
        Arc::new(Session::new(inner))
    }

    fn test_inner(seq_counter: u64, opts: ConnectOptions) -> Arc<ClientInner> {
        let (events_tx, _events_rx) = mpsc::unbounded_channel();
        Arc::new(ClientInner {
            server_addr: dead_addr(),
            tls: (*client_config(true)).clone(),
            opts,
            password_sha256: [0u8; 32],
            scheme: Arc::new(tokio::sync::RwLock::new(Arc::new(
                PaddingScheme::default_scheme().unwrap(),
            ))),
            seq_counter: AtomicU64::new(seq_counter),
            events_tx,
            state: Mutex::new(empty_state()),
            die: AtomicBool::new(false),
        })
    }

    fn default_opts() -> ConnectOptions {
        ConnectOptions::new("localhost", "test-password").unwrap()
    }

    #[test]
    fn next_seq_monotonic_from_one() {
        // mihomo sessionCounter: монотонно с 1.
        let inner = test_inner(0, default_opts());
        assert_eq!(inner.next_seq(), 1);
        assert_eq!(inner.next_seq(), 2);
        assert_eq!(inner.next_seq(), 3);
        // Ненулевой стартовый счётчик — продолжение.
        let inner2 = test_inner(100, default_opts());
        assert_eq!(inner2.next_seq(), 101);
    }

    #[test]
    fn register_session_and_counts() {
        let inner = test_inner(0, default_opts());
        let s1 = test_session(1);
        let s2 = test_session(2);
        inner.register_session(Arc::clone(&s1));
        inner.register_session(Arc::clone(&s2));
        assert_eq!(inner.state.lock().unwrap().active.len(), 2);
        // Дубль seq = замена (идемпотентно).
        inner.register_session(Arc::clone(&s1));
        assert_eq!(inner.state.lock().unwrap().active.len(), 2);
    }

    #[test]
    fn take_idle_candidate_returns_newest() {
        // Скип-лист: ключ `u64::MAX - seq` — наименьший ключ = САМАЯ
        // НОВАЯ сессия (семантика mihomo skiplist.IdleSession).
        let inner = test_inner(0, default_opts());
        let s1 = test_session(1);
        let s5 = test_session(5);
        inner.register_session(Arc::clone(&s1));
        inner.register_session(Arc::clone(&s5));
        inner.handle_stream_closed(1);
        inner.handle_stream_closed(5);
        assert_eq!(inner.state.lock().unwrap().idle.len(), 2);
        let taken = inner.take_idle_candidate().unwrap();
        assert_eq!(taken.seq(), 5, "изъятие — самая новая сессия");
        // Ключ удалён; повторное изъятие — старая.
        assert!(
            !inner
                .state
                .lock()
                .unwrap()
                .idle
                .contains_key(&(u64::MAX - 5))
        );
        assert_eq!(inner.take_idle_candidate().unwrap().seq(), 1);
        assert!(inner.take_idle_candidate().is_none());
    }

    #[test]
    fn forget_session_removes_both_registries() {
        let inner = test_inner(0, default_opts());
        let s = test_session(3);
        inner.register_session(Arc::clone(&s));
        inner.handle_stream_closed(3);
        assert_eq!(inner.state.lock().unwrap().idle.len(), 1);
        inner.forget_session(3);
        let st = inner.state.lock().unwrap();
        assert!(st.active.is_empty());
        assert!(st.idle.is_empty());
        // J (D-54 б3 с2): защитные ветки idle_cleanup — «сессия умерла
        // между снимком и проверкой» (continue) и «сессия удалена из
        // active перед close-петлёй» (None в `if let Some(s)`) — гонки
        // многопоточного рантайма, детерминированно в юнит-тесте
        // не воспроизводимы.
    }

    #[test]
    fn handle_stream_closed_disable_reuse_closes_session() {
        // mihomo dieHook: DisableReuse → сессия закрывается, в пул не
        // попадает.
        let opts =
            default_opts().with_pool(Duration::from_secs(30), Duration::from_secs(30), 0, true);
        let inner = test_inner(0, opts);
        let s = test_session(1);
        inner.register_session(Arc::clone(&s));
        inner.handle_stream_closed(1);
        assert!(s.is_closed());
        assert!(inner.state.lock().unwrap().idle.is_empty());
    }

    #[test]
    fn handle_stream_closed_dead_session_not_pooled() {
        // Сессия мертва — в пул не возвращается (alive-проверка).
        let inner = test_inner(0, default_opts());
        let s = test_session(1);
        inner.register_session(Arc::clone(&s));
        s.close();
        inner.handle_stream_closed(1);
        assert!(inner.state.lock().unwrap().idle.is_empty());
    }

    #[test]
    fn handle_stream_closed_unknown_seq_noop() {
        let inner = test_inner(0, default_opts());
        inner.handle_stream_closed(42); // не зарегистрирована.
        assert!(inner.state.lock().unwrap().idle.is_empty());
    }

    #[test]
    fn idle_cleanup_closes_expired_beyond_min() {
        // Просроченная сессия (min_idle=0) — закрывается + удаляется из
        // обоих реестров.
        let opts =
            default_opts().with_pool(Duration::from_secs(30), Duration::from_secs(1), 0, false);
        let inner = test_inner(0, opts);
        let s = test_session(1);
        inner.register_session(Arc::clone(&s));
        // idleSince — в прошлом (далеко за таймаутом).
        s.set_idle_since(Instant::now() - Duration::from_secs(10));
        inner.state.lock().unwrap().idle.insert(u64::MAX - 1, 1);
        inner.idle_cleanup();
        assert!(s.is_closed());
        let st = inner.state.lock().unwrap();
        assert!(st.active.is_empty());
        assert!(st.idle.is_empty());
    }

    #[test]
    fn idle_cleanup_keeps_min_idle_newest() {
        // Очистка от НОВЫХ к старым: первые `min_idle_session` самых
        // свежих сохраняются (idleSince обновляется), остальные
        // просроченные — закрываются.
        let opts =
            default_opts().with_pool(Duration::from_secs(30), Duration::from_secs(1), 1, false);
        let inner = test_inner(0, opts);
        let old = test_session(1);
        let new = test_session(5);
        inner.register_session(Arc::clone(&old));
        inner.register_session(Arc::clone(&new));
        let past = Instant::now() - Duration::from_secs(10);
        old.set_idle_since(past);
        new.set_idle_since(past);
        {
            let mut st = inner.state.lock().unwrap();
            st.idle.insert(u64::MAX - 1, 1);
            st.idle.insert(u64::MAX - 5, 5);
        }
        inner.idle_cleanup();
        // seq=5 (самая новая) — сохранена (idleSince обновлён, в пуле).
        assert!(!new.is_closed());
        assert!(new.idle_since() > past);
        // seq=1 — закрыта и удалена из обоих реестров.
        assert!(old.is_closed());
        let st = inner.state.lock().unwrap();
        assert!(st.active.contains_key(&5));
        assert!(st.idle.contains_key(&(u64::MAX - 5)));
        assert!(!st.idle.contains_key(&(u64::MAX - 1)));
    }

    #[test]
    fn idle_cleanup_keeps_fresh_sessions() {
        // idleSince >= exp — сессия свежая: сохраняется.
        let opts =
            default_opts().with_pool(Duration::from_secs(30), Duration::from_secs(10), 0, false);
        let inner = test_inner(0, opts);
        let s = test_session(1);
        inner.register_session(Arc::clone(&s));
        s.set_idle_since(Instant::now());
        inner.state.lock().unwrap().idle.insert(u64::MAX - 1, 1);
        inner.idle_cleanup();
        assert!(!s.is_closed());
        assert_eq!(inner.state.lock().unwrap().active.len(), 1);
    }

    #[test]
    fn idle_cleanup_stale_idle_key_without_session() {
        // Ключ пула без сессии в active (умерла между снимком и
        // проверкой) — пропуск без паники.
        let inner = test_inner(0, default_opts());
        inner.state.lock().unwrap().idle.insert(u64::MAX - 999, 999);
        inner.idle_cleanup(); // не паникует.
        // Ключ устарел — очистится супервайзером (SessionDied); здесь
        // просто проверяем отсутствие паники/закрытий.
    }

    #[test]
    fn idle_cleanup_underflow_timeout_max() {
        // checked_sub(now, Duration::MAX) → None → exp = now: ВСЕ
        // кандидаты с idleSince в прошлом — просрочены.
        let opts = default_opts().with_pool(Duration::from_secs(30), Duration::MAX, 0, false);
        let inner = test_inner(0, opts);
        let s = test_session(1);
        inner.register_session(Arc::clone(&s));
        s.set_idle_since(Instant::now() - Duration::from_millis(1));
        inner.state.lock().unwrap().idle.insert(u64::MAX - 1, 1);
        inner.idle_cleanup();
        assert!(s.is_closed(), "exp=now → сессия просрочена");
    }

    #[tokio::test]
    async fn supervisor_task_forgets_and_pools() {
        // События → реестры; закрытие канала (все senders дропнуты) →
        // таск завершается штатно.
        // inner.events_tx — «дымка» (сессии в тесте — test_session со
        // своим каналом); рабочий канал отдельный, закрывается ниже.
        let (dummy_tx, _dummy_rx) = mpsc::unbounded_channel();
        let inner = Arc::new(ClientInner {
            server_addr: dead_addr(),
            tls: (*client_config(true)).clone(),
            opts: default_opts(),
            password_sha256: [0u8; 32],
            scheme: Arc::new(tokio::sync::RwLock::new(Arc::new(
                PaddingScheme::default_scheme().unwrap(),
            ))),
            seq_counter: AtomicU64::new(0),
            events_tx: dummy_tx,
            state: Mutex::new(empty_state()),
            die: AtomicBool::new(false),
        });
        let (events_tx, events_rx) = mpsc::unbounded_channel();
        let task = tokio::spawn(supervisor_task(Arc::clone(&inner), events_rx));
        // SessionDied → forget; StreamClosed (живая сессия) → пул.
        let s1 = test_session(1);
        let s2 = test_session(2);
        inner.register_session(Arc::clone(&s1));
        inner.register_session(Arc::clone(&s2));
        events_tx.send(ClientEvent::SessionDied(1)).unwrap();
        events_tx.send(ClientEvent::StreamClosed(2)).unwrap();
        assert!(
            wait_until(TEST_TIMEOUT, || {
                let st = inner.state.lock().unwrap();
                // Сессия в пуле остаётся в active (idle — вторичный
                // ключ-реестр); просранная — удалена из обоих.
                st.active.len() == 1
                    && st.active.contains_key(&2)
                    && st.idle.len() == 1
                    && st.idle.contains_key(&(u64::MAX - 2))
            })
            .await,
            "супервайзер обработал события"
        );
        // Закрытие канала → таск завершается.
        drop(events_tx);
        tokio::time::timeout(TEST_TIMEOUT, task)
            .await
            .expect("супервайзер завершился")
            .unwrap();
    }

    #[tokio::test]
    async fn idle_cleanup_task_runs_and_stops_on_die() {
        // Интервальная очистка: тик закрывает просроченную сессию; die →
        // следующий тик завершает таск.
        let opts =
            default_opts().with_pool(Duration::from_millis(50), Duration::from_secs(1), 0, false);
        let inner = test_inner(0, opts);
        let s = test_session(1);
        inner.register_session(Arc::clone(&s));
        s.set_idle_since(Instant::now() - Duration::from_secs(10));
        inner.state.lock().unwrap().idle.insert(u64::MAX - 1, 1);
        let task = tokio::spawn(idle_cleanup_task(Arc::clone(&inner)));
        assert!(
            wait_until(TEST_TIMEOUT, || s.is_closed()).await,
            "тик очистки закрыл просроченную сессию"
        );
        inner.die.store(true, Ordering::Release);
        assert!(
            wait_until(TEST_TIMEOUT, || task.is_finished()).await,
            "die остановил таск очистки"
        );
    }

    #[tokio::test]
    async fn create_stream_reuses_pooled_session() {
        // Интеграция: connect → create_stream → roundtrip; после закрытия
        // стрима сессия возвращается в пул и ВТОРАЯ ассоциация
        // переиспользует то же TLS-соединение (одно AUTH-соединение).
        let echo = spawn_echo_server(server_config(&[]), "test-password").await;
        let client =
            crate::connect::connect(echo.server.addr, client_config(true), &default_opts())
                .await
                .unwrap();
        let dest = Address::domain("echo.test", 80).unwrap();
        {
            let mut s1 = client.create_stream(&dest).await.unwrap();
            s1.write(b"ping").await.unwrap();
            let mut buf = [0u8; 16];
            let n = s1.read(&mut buf).await.unwrap();
            assert_eq!(&buf[..n], b"ping");
        } // drop → FIN → пул (супервайзер).
        assert!(
            wait_until(TEST_TIMEOUT, || client.idle_session_count() == 1).await,
            "сессия в пуле после закрытия стрима"
        );
        let mut s2 = client.create_stream(&dest).await.unwrap();
        s2.write(b"pong").await.unwrap();
        let mut buf = [0u8; 16];
        let n = s2.read(&mut buf).await.unwrap();
        assert_eq!(&buf[..n], b"pong");
        assert_eq!(
            echo.authed.load(AtomicOrdering::Relaxed),
            1,
            "сессия переиспользована (одно TLS-соединение)"
        );
        client.close();
    }

    #[tokio::test]
    async fn create_stream_disable_reuse_new_session() {
        // DisableReuse: каждая ассоциация — НОВАЯ сессия (mihomo
        // ListenPacketContext/CreateProxy семантика пула).
        let echo = spawn_echo_server(server_config(&[]), "test-password").await;
        let opts =
            default_opts().with_pool(Duration::from_secs(30), Duration::from_secs(30), 0, true);
        let client = crate::connect::connect(echo.server.addr, client_config(true), &opts)
            .await
            .unwrap();
        let dest = Address::domain("echo.test", 80).unwrap();
        let mut s1 = client.create_stream(&dest).await.unwrap();
        s1.write(b"a").await.unwrap();
        let mut buf = [0u8; 16];
        let n = s1.read(&mut buf).await.unwrap();
        assert_eq!(&buf[..n], b"a");
        drop(s1);
        // Сессия закрыта (не в пуле): реестр пустеет.
        assert!(
            wait_until(TEST_TIMEOUT, || client.session_count() == 0).await,
            "сессия закрыта при disable_reuse"
        );
        let mut s2 = client.create_stream(&dest).await.unwrap();
        s2.write(b"b").await.unwrap();
        let n = s2.read(&mut buf).await.unwrap();
        assert_eq!(&buf[..n], b"b");
        assert_eq!(
            echo.authed.load(AtomicOrdering::Relaxed),
            2,
            "каждая ассоциация — новая сессия"
        );
        client.close();
    }

    #[tokio::test]
    async fn acquire_session_skips_dead_idle_candidate() {
        // Мёртвая сессия в пуле (ключ не очищен — супервайзер не
        // запущен) — изъятие пропускает её и создаёт НОВУЮ сессию.
        let echo = spawn_echo_server(server_config(&[]), "test-password").await;
        let (events_tx, _events_rx) = mpsc::unbounded_channel();
        let inner = build_client_inner(
            echo.server.addr,
            default_opts(),
            client_config(true),
            events_tx,
        );
        let dead = test_session(77);
        inner.register_session(Arc::clone(&dead));
        inner.handle_stream_closed(77); // в пуле.
        dead.close(); // die=true; ключ пула НЕ очищен.
        assert_eq!(inner.state.lock().unwrap().idle.len(), 1);
        let client = AnytlsClient::new(Arc::clone(&inner), Vec::new());
        let dest = Address::domain("echo.test", 80).unwrap();
        let mut s = client.create_stream(&dest).await.unwrap();
        s.write(b"x").await.unwrap();
        let mut buf = [0u8; 16];
        let n = s.read(&mut buf).await.unwrap();
        assert_eq!(&buf[..n], b"x");
        // Мёртвый кандидат пропущен → создана НОВАЯ сессия (AUTH
        // валидирован сервером — эхо доказывает живость соединения).
        assert_eq!(echo.authed.load(AtomicOrdering::Relaxed), 1);
        client.close();
    }

    #[test]
    fn client_close_idempotent_and_debug() {
        let inner = test_inner(0, default_opts());
        let client = AnytlsClient::new(Arc::clone(&inner), Vec::new());
        let dbg = format!("{client:?}");
        assert!(dbg.contains("AnytlsClient"));
        assert!(dbg.contains("sessions: 0"));
        assert!(dbg.contains("idle_sessions: 0"));
        client.close();
        assert!(inner.die.load(Ordering::Relaxed));
        client.close(); // идемпотентен.
        drop(client); // Drop → close (идемпотентен).
    }

    // -----------------------------------------------------------------------
    // D-54 б3 с2 (построчная классификация): достижимые ветки.
    // -----------------------------------------------------------------------

    #[test]
    fn handle_stream_closed_disable_reuse_unknown_seq_noop() {
        // disable_reuse + сессия НЕ зарегистрирована: ложная ветка
        // `if let Some` — close'овать нечего, пул не трогается.
        let opts =
            default_opts().with_pool(Duration::from_secs(30), Duration::from_secs(30), 0, true);
        let inner = test_inner(0, opts);
        inner.handle_stream_closed(42);
        let st = inner.state.lock().unwrap();
        assert!(st.active.is_empty());
        assert!(st.idle.is_empty());
    }

    #[tokio::test]
    async fn create_udp_stream_sends_uot_magic_destination() {
        // create_udp_stream: ПЕРВЫЙ PSH — магическое UoT v2-назначение
        // (uot_request_destination; echo-сервер пропускает его как
        // назначение), стрим обёрнут в UdpStream с РЕАЛЬНЫМ назначением.
        let mut echo = spawn_echo_server(server_config(&[]), "test-password").await;
        let (events_tx, _events_rx) = mpsc::unbounded_channel();
        let inner = build_client_inner(
            echo.server.addr,
            default_opts(),
            client_config(true),
            events_tx,
        );
        let client = AnytlsClient::new(Arc::clone(&inner), Vec::new());
        let dest = Address::domain("udp.test", 53).unwrap();
        let udp = client.create_udp_stream(&dest).await.unwrap();
        assert_eq!(udp.session_seq(), 1);
        assert_eq!(udp.stream_id(), 1);
        // Сервер наблюдал магическое назначение: первый PSH sid=1 —
        // после кадров Settings/Syn сессии (пропускаем до Push).
        let expect = crate::addr::uot_request_destination()
            .to_bytes(FamilyScheme::Socksaddr)
            .unwrap();
        loop {
            let (cmd, sid, data) = tokio::time::timeout(TEST_TIMEOUT, echo.observed_rx.recv())
                .await
                .expect("кадры вовремя")
                .expect("канал жив");
            if cmd == crate::wire::Command::Push {
                assert_eq!(sid, 1);
                assert_eq!(data, expect);
                break;
            }
        }
        client.close();
    }
}
