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

use crate::addr::{Address, FamilyScheme};
use crate::config::ConnectOptions;
use crate::padding::PaddingScheme;
use crate::session::{AnytlsStream, ClientEvent, Session};
use crate::uot::UdpStream;
use crate::{Error, ErrorKind, Result};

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
    /// Предразрешённые адреса сервера в порядке резолвера (AUD-T3A-08:
    /// SERIAL-итерация при каждой попытке сессии — паритет
    /// mihomo `serialDialContext`; непустой — гейт [`crate::connect`]).
    pub(crate) server_addrs: Vec<SocketAddr>,
    pub(crate) tls: rustls::ClientConfig,
    pub(crate) opts: ConnectOptions,
    /// `sha256(password)` — на wire после TLS-хендшейка (mihomo
    /// `NewClient`: `passwordSha256`). СЕКРЕТ: никогда не логировать.
    pub(crate) password_sha256: [u8; 32],
    /// Общая схема padding (сервер может обновить — mihomo
    /// `atomic.Pointer[PaddingFactory]`; snapshot на каждый `writeConn`).
    pub(crate) scheme: Arc<tokio::sync::RwLock<Arc<PaddingScheme>>>,
    pub(crate) seq_counter: AtomicU64,
    pub(crate) events_tx: mpsc::Sender<ClientEvent>,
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
    ///
    /// AUD-T3A-07: паритет mihomo `session/client.go:64-69` —
    /// `CreateStream` ПЕРВЫМ утверждением проверяет `c.die.Done()` →
    /// `io.ErrClosedPipe`; Aeris зеркалит [`ErrorKind::Closed`]
    /// (семантика собственного закрытия — прецедент session.rs:
    /// «IsClosed → ErrClosedPipe»). Без гейта `create_stream` /
    /// `create_udp_stream` после [`AnytlsClient::close`] открывали бы
    /// НОВУЮ сессию без фонового обработчика пула (супервайзер-таск
    /// уже abort'нут): утечка TLS-соединения без супервизии/очистки.
    async fn acquire_session(&self) -> Result<Arc<Session>> {
        // AUD-T3A-07: клиент закрыт → отказ ДО пула/диала (первое
        // утверждение пути — порядок эталона).
        if self.inner.die.load(Ordering::Acquire) {
            return Err(Error::new(ErrorKind::Closed, "client closed"));
        }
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
            .field("server_addrs", &self.inner.server_addrs)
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
pub(crate) async fn supervisor_task(inner: Arc<ClientInner>, mut rx: mpsc::Receiver<ClientEvent>) {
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

#[cfg(test)]
mod tests {
    use super::*;

    /// AUD-T3A-07: test-only верификатор (паттерн зонда
    /// `anytls_stand_probe.rs`) — TLS в тесте НЕДОСТИЖИМ: гейт `die`
    /// есть первое утверждение пути до диала.
    #[derive(Debug)]
    struct AcceptAll;

    impl rustls::client::danger::ServerCertVerifier for AcceptAll {
        fn verify_server_cert(
            &self,
            _end_entity: &rustls::pki_types::CertificateDer<'_>,
            _intermediates: &[rustls::pki_types::CertificateDer<'_>],
            _server_name: &rustls::pki_types::ServerName<'_>,
            _ocsp_response: &[u8],
            _now: rustls::pki_types::UnixTime,
        ) -> std::result::Result<rustls::client::danger::ServerCertVerified, rustls::Error>
        {
            Ok(rustls::client::danger::ServerCertVerified::assertion())
        }

        fn verify_tls12_signature(
            &self,
            _message: &[u8],
            _cert: &rustls::pki_types::CertificateDer<'_>,
            _dss: &rustls::DigitallySignedStruct,
        ) -> std::result::Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error>
        {
            Ok(rustls::client::danger::HandshakeSignatureValid::assertion())
        }

        fn verify_tls13_signature(
            &self,
            _message: &[u8],
            _cert: &rustls::pki_types::CertificateDer<'_>,
            _dss: &rustls::DigitallySignedStruct,
        ) -> std::result::Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error>
        {
            Ok(rustls::client::danger::HandshakeSignatureValid::assertion())
        }

        fn supported_verify_schemes(&self) -> Vec<rustls::SignatureScheme> {
            // Паттерн зонда `anytls_stand_probe.rs`: список широк
            // (верификатор принимает всё — схемы лишь предложения
            // клиенту).
            vec![
                rustls::SignatureScheme::RSA_PSS_SHA256,
                rustls::SignatureScheme::RSA_PSS_SHA384,
                rustls::SignatureScheme::RSA_PSS_SHA512,
                rustls::SignatureScheme::RSA_PKCS1_SHA256,
                rustls::SignatureScheme::RSA_PKCS1_SHA384,
                rustls::SignatureScheme::RSA_PKCS1_SHA512,
                rustls::SignatureScheme::ECDSA_NISTP256_SHA256,
                rustls::SignatureScheme::ECDSA_NISTP384_SHA384,
                rustls::SignatureScheme::ED25519,
            ]
        }
    }

    fn tls_config() -> rustls::ClientConfig {
        rustls::ClientConfig::builder_with_provider(Arc::new(
            rustls::crypto::aws_lc_rs::default_provider(),
        ))
        .with_safe_default_protocol_versions()
        .expect("protocol versions")
        // TEST-ONLY: принятие любой цепочки (см. AcceptAll).
        .dangerous()
        .with_custom_certificate_verifier(Arc::new(AcceptAll))
        .with_no_client_auth()
    }

    /// AUD-T3A-07 регрессия: `create_stream` / `create_udp_stream`
    /// после [`AnytlsClient::close`] отклоняются [`ErrorKind::Closed`]
    /// (паритет mihomo `session/client.go:64-69`: `CreateStream` →
    /// `io.ErrClosedPipe` по `c.die.Done()`), а НЕ открывают новую
    /// сессию без фонового обработчика пула (супервайзер уже
    /// abort'нут — утечка TLS-соединения без супервизии/очистки).
    /// Сервер (127.0.0.1:9 — discard) НЕДОСТИЖИМ: гейт — первое
    /// утверждение [`AnytlsClient::acquire_session`] до диала.
    #[tokio::test]
    async fn create_stream_after_close_is_rejected() {
        let client = crate::connect::connect(
            vec!["127.0.0.1:9".parse().expect("addr")],
            Arc::new(tls_config()),
            &ConnectOptions::new("anytls-test", "test-password").expect("опции"),
        )
        .await
        .expect("клиент (сессии ленивы — диала нет)");
        client.close();
        let dest = Address::ipv4([198, 51, 100, 1], 443);
        // TCP-туннель: отказ ДО пула/диала.
        let err = client.create_stream(&dest).await.unwrap_err();
        assert_eq!(err.kind(), ErrorKind::Closed);
        // UoT-ассоциация: тот же гейт (идёт через `create_stream`).
        let err = client
            .create_udp_stream(&Address::domain("example.com", 53).expect("домен"))
            .await
            .unwrap_err();
        assert_eq!(err.kind(), ErrorKind::Closed);
        // Сессия не создана (реестр пуст) — утечки нет.
        assert_eq!(client.session_count(), 0);
    }
}
