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
