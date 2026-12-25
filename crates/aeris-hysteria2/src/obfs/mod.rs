//! Обфускация wire-уровня (salamander/gecko) — обёртка [`quinn::AsyncUdpSocket`]
//! ниже QUIC (фаза 2a среза D).
//!
//! # Архитектура
//!
//! Обфускация Hysteria2 operates на уровне датаграмм, НИЖЕ QUIC: каждый
//! исходящий пакет QUIC преобразуется (salamander-XOR / gecko-фрагментация),
//! каждый входящий датаграмм — обратно преобразуется прежде, чем попасть в
//! quinn. Точка инъекции quinn — `Endpoint::new_with_abstract_socket`:
//! [`ObfsSocket`] оборачивает UDP-сокет (два дескриптора одного эндпоинта:
//! tokio-дескриптор для приёма через реактор + std-duplicate для сырой
//! отправки — состояние готовности реактора не участвует в отправке) и
//! реализует трейт; `connect()` подставляет его в `Endpoint` вместо
//! дефолтного сокета (путь без обфускации не тронут: `Endpoint::client` +
//! GSO/GRO/ECN).
//!
//! Слои (оффициальный `extras/obfs`): gecko строится ПОВЕРХ salamander —
//! исходящий: `salamander_wrap(gecko_frame(packet))`; входящий:
//! `gecko_parse(salamander_unwrap(datagram))`.
//!
//! # Отклонения от референса (задокументированы, wire-совместимы)
//!
//! * `max_transmit_segments = 1` (дефолт трейта): обфускация несовместима с
//!   GSO-батчингом — salamander добавляет per-datagram salt, gecko дробит
//!   1→2..8 датаграмм. quinn передаёт односегментные `Transmit`.
//! * ECN-биты не передаются: cmsg/sendmsg требует `unsafe` (запрещён в крейте,
//!   D-30/AGENTS §2). ECN — оптимизация сигнализации о перегрузке; на
//!   корректность не влияет (потеря пакетов/тайминги работают как прежде).
//! * `src_ip` (выбор исходного адреса) игнорируется: сокет биндится по
//!   семейству адреса в `connect()` (multi-home вне скоупа среза).
//! * MTUD выключен (`may_fragment = true`, дефолт трейта): сокет не гарантирует
//!   запрет IP-фрагментации, и зонды MTUD могли бы фрагментироваться и
//!   исказить оценку пути. Начальный размер датаграмм (≤ 1472 = дефолтный
//!   `max_udp_payload_size` quinn) проходит по любому реальному MTU.
//! * Буфер приёма 2048 байт (оффициальные `geckoBufferSize`/`udpBufferSize`):
//!   легитимный трафик не превышает — gecko-кадр ≤ 2048 на wire, salamander-
//!   passthrough ≤ 8 + `max_udp_payload_size` пира (пира ограничивает НАШ
//!   анонсенный 1472). Входящие заведомо большие датаграммы (мусор/атака)
//!   дропаются (на Windows — WSAEMSGSIZE), а не роняют endpoint: один мусорный
//!   пакет не должен убивать соединение.
//! * Случайность (salamander-salt, gecko pad/число чанков): обёртка
//!   использует [`OsRng`](crate::OsRng) (aws-lc-rs CSPRNG, D-30); чистые
//!   кодеки (`salamander`, `gecko`) принимают инжектируемый
//!   [`Rng`](crate::Rng) для детерминированных тестов. Референс использует
//!   ещё более слабый `math/rand` — wire-совместимость от источника не
//!   зависит.
//! * `WouldBlock` посередине gecko-фрагментации: отправленные до сбоя
//!   фрагменты остаются на wire; quinn ретраит весь пакет с НОВЫМ msgID и
//!   новыми случайными параметрами — старая неполная группа вычищается
//!   таблицей реассембли по TTL (8s), новая собирается корректно.
//!   Wire-эффект = дополнительная потеря, корректность сохраняется
//!   (QUIC ретрансмиттит на уровне пакетов).
//!
//! # Конкурентность
//!
//! `try_send` может вызываться из нескольких тасков (эндпоинт-драйвер +
//! драйверы соединений); scratch-буферы за `Mutex` (конкурентность мизерная:
//! тасков мало, критические секции коротки). `poll_recv` — единственный
//! потребитель (эндпоинт-драйвер). Отравление `Mutex`: состояние обфускации
//! best-effort (таблица реассембли, scratch), поэтому яд
//! разглашается через `into_inner`, а не роняет соединение.

use std::io::{self, IoSliceMut};
use std::net::SocketAddr;
use std::pin::Pin;
use std::sync::Arc;
use std::sync::Mutex;
use std::sync::atomic::{AtomicU32, Ordering};
use std::task::{Context, Poll};
use std::time::Instant;

use quinn::AsyncUdpSocket;
use quinn::udp::{RecvMeta, Transmit};

use crate::obfs::gecko::Reassembly;
use crate::{Error, ErrorKind, OsRng, Result, Rng};

mod gecko;
mod salamander;

/// Буфер приёма сырых датаграмм (оффициальные `geckoBufferSize` =
/// `udpBufferSize` = 2048; см. модуль-док «Отклонения»).
const RAW_BUF_SIZE: usize = 2048;

/// Windows WSAEMSGSIZE: входящий датаграмм больше буфера приёма (мусор —
/// дроп, не ошибка соединения).
#[cfg(windows)]
const WSAEMSGSIZE: i32 = 10040;

/// Конфигурация обфускации для [`ConnectOptions`](crate::connect::ConnectOptions)
/// (оффициальный конфиг `obfs.type` + `obfs.salamander.password` /
/// `obfs.gecko.password|minPacketSize|maxPacketSize`).
///
/// Paroli обфускации НЕ совпадает с паролем аутентификации (оффициальный
/// конфиг — отдельные поля).
#[derive(Clone, Eq, PartialEq, Default)]
pub enum ObfsConfig {
    /// Без обфускации (дефолт).
    #[default]
    None,
    /// Salamander: per-packet XOR с BLAKE2b-256(password || salt).
    /// Password ≥ 4 байт (оффициальный `smPSKMinLen`, fail-closed).
    Salamander { password: String },
    /// Gecko: shape-обфускация поверх salamander. `min_packet_size` /
    /// `max_packet_size` — диапазон итогового размера датаграммы на wire
    /// (0 → дефолты 512/1200; `max ≤ 2048` — оффициальная валидация).
    Gecko {
        password: String,
        min_packet_size: usize,
        max_packet_size: usize,
    },
}

/// Ручной `Debug`: пароли обфускации — секреты (AGENTS §2), редактируются
/// безусловно.
impl std::fmt::Debug for ObfsConfig {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::None => f.write_str("ObfsConfig::None"),
            Self::Salamander { .. } => {
                f.write_str("ObfsConfig::Salamander { password: <redacted> }")
            }
            Self::Gecko {
                min_packet_size,
                max_packet_size,
                ..
            } => write!(
                f,
                "ObfsConfig::Gecko {{ password: <redacted>, min_packet_size: {min_packet_size}, max_packet_size: {max_packet_size} }}"
            ),
        }
    }
}

/// Внутреннее состояние обфускации сокета.
enum Obfs {
    Salamander {
        password: String,
    },
    Gecko {
        password: String,
        min_packet_size: usize,
        max_packet_size: usize,
        reassembly: Mutex<Reassembly>,
    },
}

impl Obfs {
    fn password(&self) -> &str {
        match self {
            Self::Salamander { password } => password,
            Self::Gecko { password, .. } => password,
        }
    }
}

/// UDP-сокет с обфускацией под QUIC: реализация
/// [`quinn::AsyncUdpSocket`], подставляемая в
/// `Endpoint::new_with_abstract_socket` (см. [`connect`](crate::connect::connect)).
///
/// Два дескриптора одного сокета: `io` (tokio) — приём через реактор;
/// `raw` (std, `try_clone`/`WSADuplicateSocketW` — тот же эндпоинт) —
/// отправка сырым `send_to`: ядро докладывает `WSAEWOULDBLOCK` напрямую,
/// без зависимости от состояния готовности реактора токio (холодный
/// `try_io` вернул бы `WouldBlock` без попытки — см. модуль-док).
pub(crate) struct ObfsSocket {
    io: tokio::net::UdpSocket,
    raw: std::net::UdpSocket,
    obfs: Obfs,
    /// Счётчик msgID gecko (оффициальный `msgID atomic.Uint32`; первое
    /// значение 1, усечение до u8 — как `uint8(counter)` в референсе).
    msg_id: AtomicU32,
    /// Scratch сборки исходящих wire-датаграмм.
    tx_scratch: Mutex<Vec<u8>>,
    /// Буфер приёма сырых датаграмм (единственный потребитель —
    /// эндпоинт-драйвер).
    rx_scratch: Mutex<[u8; RAW_BUF_SIZE]>,
}

impl ObfsSocket {
    /// Констрекция с fail-closed валидацией конфигурации (оффициальная
    /// семантика: PSK salamander ≥ 4 байт; gecko — пароль + min/max).
    /// `raw` — duplicate-дескриптор того же сокета, что и `io`
    /// (`std::net::UdpSocket::try_clone` до передачи в `from_std`).
    pub(crate) fn new(
        io: tokio::net::UdpSocket,
        raw: std::net::UdpSocket,
        config: &ObfsConfig,
    ) -> Result<Self> {
        let obfs = match config {
            ObfsConfig::None => {
                return Err(Error::new(
                    ErrorKind::InvalidConfig,
                    "obfs: socket requires an obfuscation type",
                ));
            }
            ObfsConfig::Salamander { password } => {
                salamander::validate_psk(password.as_bytes())?;
                Obfs::Salamander {
                    password: password.clone(),
                }
            }
            ObfsConfig::Gecko {
                password,
                min_packet_size,
                max_packet_size,
            } => {
                if password.is_empty() {
                    return Err(Error::new(
                        ErrorKind::InvalidConfig,
                        "obfs: gecko password is required",
                    ));
                }
                salamander::validate_psk(password.as_bytes())?;
                let (min, max) = gecko::normalize_sizes(*min_packet_size, *max_packet_size)?;
                Obfs::Gecko {
                    password: password.clone(),
                    min_packet_size: min,
                    max_packet_size: max,
                    reassembly: Mutex::new(Reassembly::new()),
                }
            }
        };
        Ok(Self {
            io,
            raw,
            obfs,
            msg_id: AtomicU32::new(0),
            tx_scratch: Mutex::new(Vec::with_capacity(RAW_BUF_SIZE + 64)),
            rx_scratch: Mutex::new([0u8; RAW_BUF_SIZE]),
        })
    }

    /// Отправка одного сырого wire-датаграммы сырым дескриптором:
    /// недублирующая `send_to` на nonblocking-сокете — ядро напрямую
    /// возвращает `WSAEWOULDBLOCK` (→ `WouldBlock`), без состояния
    /// готовности реактора.
    ///
    /// Толерантность ошибок — паритет quinn-udp (`windows.rs` `send`): всё
    /// кроме `WouldBlock` = потеря пакета (инъекции фильтров / ICMP),
    /// соединение не роняем (иначе quinn убил бы соединение на любом
    /// WSAECONNRESET от предыдущей отправки).
    fn send_wire(&self, wire: &[u8], destination: SocketAddr) -> io::Result<()> {
        match self.raw.send_to(wire, destination) {
            Ok(_) => Ok(()),
            // J (D-54 б3): WouldBlock — переполнение буфера отправки ядра
            // (пиковая нагрузка); недостижимо детерминированно на loopback
            // (объёмы буферов вариативны между ОС/конфигами). Паритет
            // quinn-udp: пробрасываем наверх — quinn повторит отправку.
            Err(e) if e.kind() == io::ErrorKind::WouldBlock => Err(e),
            // J (D-54 б3): толерантность «всё кроме WouldBlock = потеря
            // пакета» недостижима детерминированно — требует инъекции
            // WSAECONNRESET/фильтром на loopback (гонка с ICMP), не UT-сигнал.
            Err(_) => Ok(()),
        }
    }

    /// Отправка одного QUIC-пакета (сегмента): все wire-датаграммы, на которые
    /// он раскладывается (salamander: одна; gecko passthrough: одна;
    /// gecko-фрагментация: 2..8).
    fn send_chunk(
        &self,
        chunk: &[u8],
        destination: SocketAddr,
        scratch: &mut Vec<u8>,
    ) -> io::Result<()> {
        match &self.obfs {
            Obfs::Salamander { password } => {
                let mut rng = OsRng;
                // wrap пишет в СЛАЙС (длина = len Vec): ресайз под payload+salt.
                scratch.clear();
                scratch.resize(chunk.len() + salamander::SALT_LEN, 0);
                // J (D-54 б3): salamander::wrap → None только при сбое Rng
                // (OsRng — в проде практически невозможен) или когда `out`
                // мал (scratch заресайжен ровно под payload+salt). Обе
                // дороги недостижимы из send_chunk — защитная тотальность.
                let wire_len = salamander::wrap(password.as_bytes(), chunk, &mut rng, scratch)
                    .ok_or_else(|| io::Error::other("obfs: salamander wrap failed"))?;
                self.send_wire(&scratch[..wire_len], destination)
            }
            Obfs::Gecko { .. } => {
                if chunk[0] & gecko::FRAGMENT_FLAG == 0 {
                    // Короткий заголовок — насквозь через salamander
                    // (оффициальный WriteTo).
                    let mut rng = OsRng;
                    scratch.clear();
                    scratch.resize(chunk.len() + salamander::SALT_LEN, 0);
                    // J (D-54 б3): та же тотальность, что в Salamander-ветке
                    // выше — wrap недостижим отказ здесь (OsRng не сбоит,
                    // scratch = payload+salt).
                    let wire_len =
                        salamander::wrap(self.obfs.password().as_bytes(), chunk, &mut rng, scratch)
                            .ok_or_else(|| io::Error::other("obfs: salamander wrap failed"))?;
                    self.send_wire(&scratch[..wire_len], destination)
                } else {
                    self.send_gecko_fragmented(chunk, destination, scratch)
                }
            }
        }
    }

    /// Gecko-фрагментация пакета (оффициальный `writeFragmented`):
    /// 2..8 датаграмм, общий msgID на пакет.
    fn send_gecko_fragmented(
        &self,
        chunk: &[u8],
        destination: SocketAddr,
        scratch: &mut Vec<u8>,
    ) -> io::Result<()> {
        let mut rng = OsRng;
        let total =
            gecko::random_chunk_count(&mut rng).map_err(|e| io::Error::other(e.to_string()))?;
        let msg_id = (self.msg_id.fetch_add(1, Ordering::Relaxed) + 1) as u8;
        let chunk_size = chunk.len() / usize::from(total);
        for index in 0..usize::from(total) {
            let start = index * chunk_size;
            let end = if index + 1 == usize::from(total) {
                chunk.len()
            } else {
                start + chunk_size
            };
            // J (D-54 б3): точки отказа encode_gecko_frame недостижимы —
            // random_pad_len/fill валидируют размеры на конструкте (min≤max)
            // и OsRng не сбоит, кадр всегда помещается в scratch (= frame_len).
            // map_err — защитная тотальность.
            let wire_len = self
                .encode_gecko_frame(msg_id, index as u8, total, &chunk[start..end], scratch)
                .map_err(|e| io::Error::other(e.to_string()))?;
            self.send_wire(&scratch[..wire_len], destination)?;
        }
        Ok(())
    }

    /// Сборка одного gecko-кадра + salamander-обёртки в `scratch`:
    /// `[0..8)` = salt(rng), `[8..)` = XOR(кадр, key). Возвращает длину
    /// wire-датаграммы.
    fn encode_gecko_frame(
        &self,
        msg_id: u8,
        chunk_index: u8,
        chunk_total: u8,
        piece: &[u8],
        scratch: &mut Vec<u8>,
    ) -> Result<usize> {
        let (min, max, password) = match &self.obfs {
            Obfs::Gecko {
                password,
                min_packet_size,
                max_packet_size,
                ..
            } => (*min_packet_size, *max_packet_size, password.as_str()),
            _ => {
                return Err(Error::new(
                    ErrorKind::InvalidConfig,
                    "obfs: not a gecko socket",
                ));
            }
        };
        let mut rng = OsRng;
        let pad_len = gecko::random_pad_len(piece.len(), min, max, &mut rng)?;
        let frame_len = gecko::HEADER_LEN + usize::from(pad_len) + piece.len();
        let need = salamander::SALT_LEN + frame_len;
        // resize затирает нулями — все байты кадра перезаписываются ниже.
        scratch.clear();
        scratch.resize(need, 0);
        // 1. Salt salamander-слоя (рандом на каждый пакет).
        rng.fill_random(&mut scratch[..salamander::SALT_LEN])?;
        // 2. Кадр gecko в scratch[8..] (Salt — копия массива, а не
        //    заимствование: мутабельный слайс ниже не конфликтует).
        let salt: [u8; salamander::SALT_LEN] = scratch[..salamander::SALT_LEN]
            .try_into()
            .expect("длина salt проверена константой");
        let written = gecko::write_fragment_frame(
            &mut scratch[salamander::SALT_LEN..],
            msg_id,
            chunk_index,
            chunk_total,
            pad_len,
            piece,
            &mut rng,
        )?;
        debug_assert_eq!(written, frame_len);
        // 3. Salamander-XOR на месте: frame[i] ^= key[i % 32].
        let key = salamander::key(password.as_bytes(), &salt);
        for (index, byte) in scratch[salamander::SALT_LEN..].iter_mut().enumerate() {
            *byte ^= key[index % salamander::KEY_LEN];
        }
        Ok(need)
    }

    /// Доставка деобфусцированного сообщения в слот `index` буфера приёма.
    /// `false` — сообщение не помещается в слот → дроп (fail-safe: QUIC
    /// ретрансмиттит; легитимный трафик помещается — пира ограничивает наш
    /// анонсенный `max_udp_payload_size`).
    fn deliver(
        &self,
        message: &[u8],
        src: SocketAddr,
        bufs: &mut [IoSliceMut<'_>],
        meta: &mut [RecvMeta],
        index: usize,
    ) -> bool {
        // J (D-54 б3): ветка `get_mut(index)` недостижима — `index = filled`
        // гарантированно < bufs.len() (врата цикла в poll_recv, строка выше),
        // срез всегда валиден; `else` — защитная тотальность.
        let Some(dst) = bufs.get_mut(index) else {
            return false;
        };
        // DerefMut-коэрция: &mut IoSliceMut → &mut [u8] (стабильно).
        let dst: &mut [u8] = dst;
        // Длина > слота — ДОКУМЕНТИРОВАННЫЙ fail-safe (док `deliver` выше):
        // пир может прислать датаграмм крупнее анонсенного нами
        // `max_udp_payload_size` (на loopback лимит не enforce'ится) → слот
        // меньше сообщения → тихий дроп (QUIC ретрансмиттит). Ветка
        // достижима и покрыта тестами (маленький буфер приёма):
        // salamander/gecko-passthrough/gecko-fragmented oversized.
        if message.len() > dst.len() {
            return false;
        }
        dst[..message.len()].copy_from_slice(message);
        meta[index] = RecvMeta {
            addr: src,
            len: message.len(),
            // Одна датаграмма на буфер (GRO отключён обфускацией): границы =
            // весь буфер.
            stride: message.len(),
            // ECN не передаётся обёрткой (модуль-док); dst_ip недоступен
            // через tokio recv_from.
            ecn: None,
            dst_ip: None,
        };
        true
    }
}

impl std::fmt::Debug for ObfsSocket {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        // Пароль обфускации — секрет: редактируется (AGENTS §2).
        match &self.obfs {
            Obfs::Salamander { .. } => f
                .debug_struct("ObfsSocket")
                .field("obfs", &"salamander")
                .field("password", &"<redacted>")
                .finish(),
            Obfs::Gecko {
                min_packet_size,
                max_packet_size,
                ..
            } => f
                .debug_struct("ObfsSocket")
                .field("obfs", &"gecko")
                .field("password", &"<redacted>")
                .field("min_packet_size", min_packet_size)
                .field("max_packet_size", max_packet_size)
                .finish(),
        }
    }
}

impl AsyncUdpSocket for ObfsSocket {
    fn create_io_poller(self: Arc<Self>) -> Pin<Box<dyn quinn::UdpPoller>> {
        Box::pin(ObfsIoPoller { socket: self })
    }

    fn try_send(&self, transmit: &Transmit) -> io::Result<()> {
        let contents = transmit.contents;
        if contents.is_empty() {
            // Референс gecko: пустой payload → no-op (WriteTo (0, nil)).
            // quinn пустые датаграммы не отправляет — защитное паритет.
            return Ok(());
        }
        // Обфускация форсит max_transmit_segments = 1, но многосегментные
        // Transmit обрабатываем тотально: каждый сегмент — отдельная
        // датаграмма, обфусцируется независимо.
        let segment_size = transmit.segment_size.unwrap_or(contents.len());
        if segment_size == 0 || segment_size > contents.len() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "obfs: malformed transmit segments",
            ));
        }
        let destination = transmit.destination;
        // Scratch под мьютексом: `try_send` может вызываться параллельно из
        // драйвера соединения и эндпоинт-драйвера. Регистрация готовности к
        // записи — внутри `try_send_to` (синхронная одно-попыточная).
        let mut scratch = self.tx_scratch.lock().unwrap_or_else(|e| e.into_inner());
        for chunk in contents.chunks(segment_size) {
            self.send_chunk(chunk, destination, &mut scratch)?;
        }
        Ok(())
    }

    fn poll_recv(
        &self,
        cx: &mut Context<'_>,
        bufs: &mut [IoSliceMut<'_>],
        meta: &mut [RecvMeta],
    ) -> Poll<io::Result<usize>> {
        let mut filled = 0usize;
        // Деобфусцированный кадр: ≤ RAW_BUF_SIZE - SALT_LEN.
        let mut plain = [0u8; RAW_BUF_SIZE - salamander::SALT_LEN];
        loop {
            if filled == bufs.len() {
                return Poll::Ready(Ok(filled));
            }
            // Одна попытка сырого чтения (poll: при пустом сокете
            // регистрирует waker).
            let mut raw_guard = self.rx_scratch.lock().unwrap_or_else(|e| e.into_inner());
            let mut read_buf = tokio::io::ReadBuf::new(&mut raw_guard[..]);
            let src = match self.io.poll_recv_from(cx, &mut read_buf) {
                Poll::Ready(Ok(addr)) => {
                    if read_buf.filled().is_empty() {
                        // Defensive: датаграмм нулевой длины — пропуск
                        // (оффициальный gecko: n == 0 → continue).
                        continue;
                    }
                    addr
                }
                Poll::Ready(Err(e)) => {
                    // Толерантность ошибок (модуль-док):
                    // - ConnectionReset — не определён в QUIC, может
                    //   инъецироваться (паритет quinn poll_socket);
                    // - WSAEMSGSIZE — входящий датаграмм больше сырого
                    //   буфера (мусор/атака): дроп, endpoint не роняем;
                    // - WouldBlock — гонка готовностей: повторный poll.
                    // J (D-54 б3): ConnectionReset/WouldBlock — гонка
                    // готовностей/инъекция фильтром: недетерминированна на
                    // loopback; WSAEMSGSIZE (ниже) покрыт тестом.
                    if e.kind() == io::ErrorKind::ConnectionReset
                        || e.kind() == io::ErrorKind::WouldBlock
                    {
                        continue;
                    }
                    #[cfg(windows)]
                    if e.raw_os_error() == Some(WSAEMSGSIZE) {
                        continue;
                    }
                    // J (D-54 б3): возврат прочего ошибки приёма (не
                    // ConnectionReset/WouldBlock/WSAEMSGSIZE) — на loopback
                    // недостижим детерминированно (требует сбоя сокета/сети,
                    // не UT-сигнала); паритет quinn: пробрасываем наверх.
                    return Poll::Ready(Err(e));
                }
                Poll::Pending => {
                    return if filled > 0 {
                        Poll::Ready(Ok(filled))
                    } else {
                        Poll::Pending
                    };
                }
            };
            let raw_len = read_buf.filled().len();
            let raw = &read_buf.filled()[..raw_len];

            // Salamander-деобфускация (оба типа обфускации).
            let plain_len =
                match salamander::unwrap(self.obfs.password().as_bytes(), raw, &mut plain) {
                    Some(n) => n,
                    // wire ≤ 8 байт / не помещается — оффициальный дроп.
                    None => continue,
                };
            let plain = &plain[..plain_len];

            // Слой gecko (только для Gecko-типа; Salamander — passthrough).
            match &self.obfs {
                Obfs::Salamander { .. } => {
                    if !self.deliver(plain, src, bufs, meta, filled) {
                        continue;
                    }
                    filled += 1;
                }
                Obfs::Gecko { reassembly, .. } => {
                    if plain[0] & gecko::FRAGMENT_FLAG == 0 {
                        // Короткий заголовок — насквозь (оффициальный
                        // ReadFrom).
                        if !self.deliver(plain, src, bufs, meta, filled) {
                            continue;
                        }
                        filled += 1;
                    } else {
                        // Кадр-фрагмент: разбор + реассембли.
                        let Some((header, payload)) = gecko::decode_frame(plain) else {
                            // Битый кадр — тихий дроп (оффициал).
                            continue;
                        };
                        let mut state = reassembly.lock().unwrap_or_else(|e| e.into_inner());
                        let Some(message) = state.accept_chunk(
                            src,
                            header.msg_id,
                            header.chunk_idx,
                            header.total_chunks,
                            payload,
                            Instant::now(),
                        ) else {
                            // Сообщение не собрано — продолжаем чтение.
                            continue;
                        };
                        if !self.deliver(&message, src, bufs, meta, filled) {
                            continue;
                        }
                        filled += 1;
                    }
                }
            }
        }
    }

    fn local_addr(&self) -> io::Result<SocketAddr> {
        self.io.local_addr()
    }
}

/// Poller готовности к записи для [`ObfsSocket`]: по одному waker на
/// poller (контракт `create_io_poller` quinn). `ObfsIoPoller` — `Unpin`
/// (поле `Arc`), проекция через безопасный `Pin::get_mut`. `Debug` —
/// требуется трейтом `quinn::UdpPoller`; `ObfsSocket` печатает себя с
/// редактированными секретами.
#[derive(Debug)]
struct ObfsIoPoller {
    socket: Arc<ObfsSocket>,
}

impl quinn::UdpPoller for ObfsIoPoller {
    fn poll_writable(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        self.get_mut().socket.io.poll_send_ready(cx)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn obfs_config_debug_redacts_passwords() {
        let cfg = ObfsConfig::Salamander {
            password: "sup3r-s3cret-pw".into(),
        };
        let dbg = format!("{cfg:?}");
        assert!(!dbg.contains("sup3r"), "пароль просочился в Debug: {dbg}");
        let cfg = ObfsConfig::Gecko {
            password: "another-secret".into(),
            min_packet_size: 0,
            max_packet_size: 0,
        };
        let dbg = format!("{cfg:?}");
        assert!(!dbg.contains("another"), "пароль просочился в Debug: {dbg}");
        assert!(
            dbg.contains("512") || dbg.contains("0"),
            "мин/макс видны: {dbg}"
        );
    }

    #[test]
    fn obfs_config_default_is_none() {
        assert_eq!(ObfsConfig::default(), ObfsConfig::None);
    }

    /// Тестовый сокет: std bind (nonblocking) → duplicate-дескриптор для
    /// отправки + tokio-дескриптор для приёма (оба — одного эндпоинта).
    fn bind_test_socket(addr: &str) -> (tokio::net::UdpSocket, std::net::UdpSocket) {
        let std_socket = std::net::UdpSocket::bind(addr).unwrap();
        std_socket.set_nonblocking(true).unwrap();
        let raw = std_socket.try_clone().unwrap();
        let io = tokio::net::UdpSocket::from_std(std_socket).unwrap();
        (io, raw)
    }

    #[tokio::test]
    async fn socket_new_validation_fail_closed() {
        // None — ошибка (обёртка создаётся только для типов обфускации).
        let (io, raw) = bind_test_socket("127.0.0.1:0");
        let err = ObfsSocket::new(io, raw, &ObfsConfig::None).unwrap_err();
        assert_eq!(err.kind(), ErrorKind::InvalidConfig);
        // PSK < 4 байт — ошибка.
        let (io, raw) = bind_test_socket("127.0.0.1:0");
        let err = ObfsSocket::new(
            io,
            raw,
            &ObfsConfig::Salamander {
                password: "abc".into(),
            },
        )
        .unwrap_err();
        assert_eq!(err.kind(), ErrorKind::InvalidConfig);
        // Gecko: пустой пароль — ошибка.
        let (io, raw) = bind_test_socket("127.0.0.1:0");
        let err = ObfsSocket::new(
            io,
            raw,
            &ObfsConfig::Gecko {
                password: String::new(),
                min_packet_size: 0,
                max_packet_size: 0,
            },
        )
        .unwrap_err();
        assert_eq!(err.kind(), ErrorKind::InvalidConfig);
        // Gecko: max > 2048 — ошибка.
        let (io, raw) = bind_test_socket("127.0.0.1:0");
        let err = ObfsSocket::new(
            io,
            raw,
            &ObfsConfig::Gecko {
                password: "valid-password".into(),
                min_packet_size: 0,
                max_packet_size: 2049,
            },
        )
        .unwrap_err();
        assert_eq!(err.kind(), ErrorKind::InvalidConfig);
        // Валидные конфигурации — ок.
        let (io, raw) = bind_test_socket("127.0.0.1:0");
        assert!(
            ObfsSocket::new(
                io,
                raw,
                &ObfsConfig::Salamander {
                    password: "abcd".into()
                }
            )
            .is_ok()
        );
        let (io, raw) = bind_test_socket("127.0.0.1:0");
        assert!(
            ObfsSocket::new(
                io,
                raw,
                &ObfsConfig::Gecko {
                    password: "abcd".into(),
                    min_packet_size: 0,
                    max_packet_size: 0,
                }
            )
            .is_ok()
        );
    }

    #[tokio::test]
    async fn try_send_poll_recv_roundtrip_salamander() {
        // Два обёрнутых сокета на loopback: A → B. Проверяем, что QUIC-пакет
        // (длинный заголовок) проходит через обфускацию и деобфускацию.
        let (io_a, raw_a) = bind_test_socket("127.0.0.1:0");
        let (io_b, raw_b) = bind_test_socket("127.0.0.1:0");
        let addr_a = io_a.local_addr().unwrap();
        let addr_b = io_b.local_addr().unwrap();
        let pw = ObfsConfig::Salamander {
            password: "roundtrip-pw".into(),
        };
        let a = Arc::new(ObfsSocket::new(io_a, raw_a, &pw).unwrap());
        let b = Arc::new(ObfsSocket::new(io_b, raw_b, &pw).unwrap());
        // Long-header пакет (как QUIC Initial): бит 0x80.
        let mut packet: Vec<u8> = (0..200).map(|i| (i % 251) as u8).collect();
        packet[0] |= 0xc0; // длинный заголовок QUIC
        let transmit = Transmit {
            destination: addr_b,
            ecn: None,
            contents: &packet,
            segment_size: None,
            src_ip: None,
        };
        a.try_send(&transmit).unwrap();
        // Читаем на B: данность уже в буфере сокета (loopback, send
        // синхронен) → poll_recv готов без парковки; Waker::noop достаточен.
        let mut buf = vec![0u8; 2048];
        let mut bufs = [std::io::IoSliceMut::new(&mut buf[..])];
        let mut meta = [RecvMeta::default()];
        let mut got = 0;
        for _ in 0..50 {
            let mut cx = Context::from_waker(std::task::Waker::noop());
            match b.poll_recv(&mut cx, &mut bufs, &mut meta) {
                Poll::Ready(Ok(n)) => {
                    got = n;
                    break;
                }
                Poll::Ready(Err(e)) => panic!("poll_recv error: {e}"),
                Poll::Pending => tokio::task::yield_now().await,
            }
        }
        assert_eq!(got, 1, "датаграмм не доставлен");
        // Источник — адрес отправителя A.
        assert_eq!(meta[0].addr, addr_a);
        // Содержимое сверяется с исходным пакетом.
        assert_eq!(&buf[..meta[0].len], &packet[..]);
    }

    #[tokio::test]
    async fn gecko_roundtrip_long_header() {
        // Gecko: длинный заголовок фрагментируется; сборка на приёмнике.
        let (io_a, raw_a) = bind_test_socket("127.0.0.1:0");
        let (io_b, raw_b) = bind_test_socket("127.0.0.1:0");
        let addr_b = io_b.local_addr().unwrap();
        let pw = "gecko-roundtrip-pw";
        let cfg = ObfsConfig::Gecko {
            password: pw.into(),
            min_packet_size: 0,
            max_packet_size: 0,
        };
        let a = Arc::new(ObfsSocket::new(io_a, raw_a, &cfg).unwrap());
        let b = Arc::new(ObfsSocket::new(io_b, raw_b, &cfg).unwrap());
        let mut packet: Vec<u8> = (0..1000u32)
            .map(|i| (i.wrapping_mul(7) ^ 0x33) as u8)
            .collect();
        packet[0] |= 0xc0;
        let transmit = Transmit {
            destination: addr_b,
            ecn: None,
            contents: &packet,
            segment_size: None,
            src_ip: None,
        };
        a.try_send(&transmit).unwrap();
        // 2..8 фрагментов — читаем до сборки (ленивый цикл).
        let mut buf = vec![0u8; 2048];
        let mut bufs = [std::io::IoSliceMut::new(&mut buf[..])];
        let mut meta = [RecvMeta::default()];
        let mut got: Option<usize> = None;
        for _ in 0..200 {
            let mut cx = Context::from_waker(std::task::Waker::noop());
            match b.poll_recv(&mut cx, &mut bufs, &mut meta) {
                Poll::Ready(Ok(n)) if n > 0 => {
                    got = Some(n);
                    break;
                }
                Poll::Ready(Ok(_)) => {}
                Poll::Ready(Err(e)) => panic!("poll_recv error: {e}"),
                Poll::Pending => tokio::task::yield_now().await,
            }
        }
        let n = got.expect("фрагменты не собрались в сообщение");
        // `n` — число доставленных сообщений; длина данных — в meta[0].len.
        assert_eq!(n, 1, "ожидалось одно собранное сообщение");
        assert_eq!(
            &buf[..meta[0].len],
            &packet[..],
            "gecko roundtrip расхождение"
        );
    }

    // --- helpers ---

    /// Опрос `poll_recv` до первого не-Pending результата (bounded; данные
    /// на loopback доставлены синхронно — гонки нет, лимит = защита от
    /// зависания теста).
    async fn poll_recv_once(
        socket: &ObfsSocket,
        buf: &mut [u8],
        meta: &mut [RecvMeta],
    ) -> Poll<io::Result<usize>> {
        let mut bufs = [std::io::IoSliceMut::new(buf)];
        for _ in 0..100 {
            let mut cx = Context::from_waker(std::task::Waker::noop());
            match socket.poll_recv(&mut cx, &mut bufs, meta) {
                Poll::Pending => tokio::task::yield_now().await,
                other => return other,
            }
        }
        Poll::Pending
    }

    /// Plain-сокет-отправитель (без обфускации): шлёт сырые байты в B.
    fn raw_sender() -> std::net::UdpSocket {
        std::net::UdpSocket::bind("127.0.0.1:0").unwrap()
    }

    fn salamander_pair() -> (Arc<ObfsSocket>, Arc<ObfsSocket>, SocketAddr) {
        let (io_a, raw_a) = bind_test_socket("127.0.0.1:0");
        let (io_b, raw_b) = bind_test_socket("127.0.0.1:0");
        let addr_b = io_b.local_addr().unwrap();
        let pw = ObfsConfig::Salamander {
            password: "unit-test-pw".into(),
        };
        (
            Arc::new(ObfsSocket::new(io_a, raw_a, &pw).unwrap()),
            Arc::new(ObfsSocket::new(io_b, raw_b, &pw).unwrap()),
            addr_b,
        )
    }

    // --- try_send: границы и сегментация ---

    #[tokio::test]
    async fn try_send_empty_contents_is_noop() {
        let (a, b, _addr_b) = salamander_pair();
        // Пустой payload → Ok(()) (защитный паритет WriteTo (0, nil)).
        let transmit = Transmit {
            destination: "127.0.0.1:1".parse().unwrap(),
            ecn: None,
            contents: &[],
            segment_size: None,
            src_ip: None,
        };
        assert!(a.try_send(&transmit).is_ok());
        // Ничего не отправлено: B пуст.
        let mut buf = [0u8; 64];
        let mut meta = [RecvMeta::default()];
        assert!(matches!(
            poll_recv_once(&b, &mut buf, &mut meta).await,
            Poll::Pending
        ));
    }

    #[tokio::test]
    async fn try_send_malformed_segment_size_rejected() {
        let (a, _b, addr_b) = salamander_pair();
        let contents = [1u8; 10];
        // segment_size = 0 → InvalidInput.
        let transmit = Transmit {
            destination: addr_b,
            ecn: None,
            contents: &contents,
            segment_size: Some(0),
            src_ip: None,
        };
        let err = a.try_send(&transmit).unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::InvalidInput);
        // segment_size > длины → InvalidInput.
        let transmit = Transmit {
            segment_size: Some(contents.len() + 1),
            ..transmit
        };
        let err = a.try_send(&transmit).unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::InvalidInput);
        // Ровно длина — ок (один сегмент).
        let transmit = Transmit {
            segment_size: Some(contents.len()),
            ..transmit
        };
        assert!(a.try_send(&transmit).is_ok());
    }

    #[tokio::test]
    async fn try_send_multi_segment_each_datagram() {
        // 10 байт с segment_size=4 → 3 датаграммы (4/4/2) — тотальная
        // обработка многосегментных Transmit.
        let (a, b, addr_b) = salamander_pair();
        let contents: Vec<u8> = (0..10u8).collect();
        let transmit = Transmit {
            destination: addr_b,
            ecn: None,
            contents: &contents,
            segment_size: Some(4),
            src_ip: None,
        };
        a.try_send(&transmit).unwrap();
        let mut buf = [0u8; 64];
        let mut meta = [RecvMeta::default(); 4];
        // Ожидаемые сегменты: 4/4/2 байт по порядку.
        let expected: [&[u8]; 3] = [&contents[..4], &contents[4..8], &contents[8..]];
        for (round, want) in expected.iter().enumerate() {
            match poll_recv_once(&b, &mut buf, &mut meta).await {
                Poll::Ready(Ok(1)) => {
                    assert_eq!(
                        &buf[..meta[0].len],
                        *want,
                        "раунд {round}: содержимое сегмента"
                    );
                }
                other => panic!("раунд {round}: {other:?}"),
            }
        }
        // Четвёртого датаграммы нет.
        assert!(matches!(
            poll_recv_once(&b, &mut buf, &mut meta).await,
            Poll::Pending
        ));
    }

    // --- gecko: passthrough, битые кадры, неполная сборка ---

    #[tokio::test]
    async fn gecko_short_header_passthrough_roundtrip() {
        // Короткий заголовок (бит 0x80 сброшен) → насквозь через
        // salamander, БЕЗ фрагментации (оффициальный WriteTo).
        let (io_a, raw_a) = bind_test_socket("127.0.0.1:0");
        let (io_b, raw_b) = bind_test_socket("127.0.0.1:0");
        let addr_b = io_b.local_addr().unwrap();
        let cfg = ObfsConfig::Gecko {
            password: "passthrough-pw".into(),
            min_packet_size: 0,
            max_packet_size: 0,
        };
        let a = Arc::new(ObfsSocket::new(io_a, raw_a, &cfg).unwrap());
        let b = Arc::new(ObfsSocket::new(io_b, raw_b, &cfg).unwrap());
        let mut packet: Vec<u8> = (1..=300u32).map(|i| i as u8).collect();
        packet[0] &= !gecko::FRAGMENT_FLAG; // короткий заголовок
        let transmit = Transmit {
            destination: addr_b,
            ecn: None,
            contents: &packet,
            segment_size: None,
            src_ip: None,
        };
        a.try_send(&transmit).unwrap();
        // Одна датаграмма (не 2..8 фрагментов) → готова сразу.
        let mut buf = [0u8; 2048];
        let mut meta = [RecvMeta::default()];
        match poll_recv_once(&b, &mut buf, &mut meta).await {
            Poll::Ready(Ok(1)) => {}
            other => panic!("passthrough: {other:?}"),
        }
        assert_eq!(&buf[..meta[0].len], &packet[..]);
    }

    /// Собрать salamander-обёрнутый gecko-кадр (для ручных инъекций).
    fn wrap_gecko_frame(password: &str, msg_id: u8, idx: u8, total: u8, chunk: &[u8]) -> Vec<u8> {
        let mut rng = crate::test_harness::LcgRng(7);
        let mut frame = vec![0u8; gecko::HEADER_LEN + chunk.len()];
        gecko::write_fragment_frame(&mut frame, msg_id, idx, total, 0, chunk, &mut rng).unwrap();
        let mut wire = vec![0u8; salamander::SALT_LEN + frame.len()];
        salamander::wrap(password.as_bytes(), &frame, &mut rng, &mut wire).unwrap();
        wire
    }

    #[tokio::test]
    async fn gecko_broken_frame_dropped_socket_survives() {
        // Кадр с FRAGMENT_FLAG, но total=1 (вне [2,8]) → decode_frame None
        // → тихий дроп; сокет жив: следующий валидный пакет доставляется.
        let (io_a, raw_a) = bind_test_socket("127.0.0.1:0");
        let (io_b, raw_b) = bind_test_socket("127.0.0.1:0");
        let addr_b = io_b.local_addr().unwrap();
        let cfg = ObfsConfig::Gecko {
            password: "broken-frame-pw".into(),
            min_packet_size: 0,
            max_packet_size: 0,
        };
        let a = Arc::new(ObfsSocket::new(io_a, raw_a, &cfg).unwrap());
        let b = Arc::new(ObfsSocket::new(io_b, raw_b, &cfg).unwrap());
        let sender = raw_sender();
        // Битый кадр: total=1.
        let broken = wrap_gecko_frame("broken-frame-pw", 3, 0, 1, b"junk");
        sender.send_to(&broken, addr_b).unwrap();
        let mut buf = [0u8; 2048];
        let mut meta = [RecvMeta::default()];
        assert!(matches!(
            poll_recv_once(&b, &mut buf, &mut meta).await,
            Poll::Pending
        ));
        // Валидный короткий заголовок — доставляется (сокет не убит).
        let mut packet = vec![7u8; 100];
        packet[0] &= !gecko::FRAGMENT_FLAG;
        let transmit = Transmit {
            destination: addr_b,
            ecn: None,
            contents: &packet,
            segment_size: None,
            src_ip: None,
        };
        a.try_send(&transmit).unwrap();
        match poll_recv_once(&b, &mut buf, &mut meta).await {
            Poll::Ready(Ok(1)) => {}
            other => panic!("после битого кадра: {other:?}"),
        }
        assert_eq!(&buf[..meta[0].len], &packet[..]);
    }

    #[tokio::test]
    async fn gecko_incomplete_fragment_pending_then_complete() {
        // Чанк 0 из 2 → сообщение не собрано → Pending; чанк 1 → сборка.
        let (io_b, raw_b) = bind_test_socket("127.0.0.1:0");
        let addr_b = io_b.local_addr().unwrap();
        let cfg = ObfsConfig::Gecko {
            password: "incomplete-pw".into(),
            min_packet_size: 0,
            max_packet_size: 0,
        };
        let b = Arc::new(ObfsSocket::new(io_b, raw_b, &cfg).unwrap());
        let sender = raw_sender();
        let frag0 = wrap_gecko_frame("incomplete-pw", 42, 0, 2, b"hello ");
        let frag1 = wrap_gecko_frame("incomplete-pw", 42, 1, 2, b"world");
        sender.send_to(&frag0, addr_b).unwrap();
        let mut buf = [0u8; 2048];
        let mut meta = [RecvMeta::default()];
        // Только чанк 0 → Pending (реассембли ждёт второй).
        assert!(matches!(
            poll_recv_once(&b, &mut buf, &mut meta).await,
            Poll::Pending
        ));
        sender.send_to(&frag1, addr_b).unwrap();
        match poll_recv_once(&b, &mut buf, &mut meta).await {
            Poll::Ready(Ok(1)) => {}
            other => panic!("после второго чанка: {other:?}"),
        }
        assert_eq!(&buf[..meta[0].len], b"hello world");
    }

    #[cfg(windows)]
    #[tokio::test]
    async fn oversized_datagram_dropped_not_fatal() {
        // Датаграмм больше сырого буфера (2048) → WSAEMSGSIZE → дроп,
        // endpoint не роняем (модуль-док «Отклонения»): мусорный пакет не
        // убивает соединение.
        let (a, b, addr_b) = salamander_pair();
        let sender = raw_sender();
        let junk = vec![0x5au8; 4000];
        sender.send_to(&junk, addr_b).unwrap();
        let mut buf = [0u8; 2048];
        let mut meta = [RecvMeta::default()];
        // Дроп → Pending (ошибки нет).
        assert!(matches!(
            poll_recv_once(&b, &mut buf, &mut meta).await,
            Poll::Pending
        ));
        // Валидный пакет после мусора доставляется.
        let packet = vec![9u8; 64];
        let transmit = Transmit {
            destination: addr_b,
            ecn: None,
            contents: &packet,
            segment_size: None,
            src_ip: None,
        };
        a.try_send(&transmit).unwrap();
        match poll_recv_once(&b, &mut buf, &mut meta).await {
            Poll::Ready(Ok(1)) => {}
            other => panic!("после WSAEMSGSIZE: {other:?}"),
        }
    }

    // --- poll_recv: пустые буферы ---

    #[tokio::test]
    async fn poll_recv_empty_bufs_returns_zero() {
        let (_a, b, _addr_b) = salamander_pair();
        let mut bufs: [std::io::IoSliceMut<'_>; 0] = [];
        let mut meta: [RecvMeta; 0] = [];
        let mut cx = Context::from_waker(std::task::Waker::noop());
        match b.poll_recv(&mut cx, &mut bufs, &mut meta) {
            Poll::Ready(Ok(0)) => {}
            other => panic!("пустые буферы: {other:?}"),
        }
    }

    #[tokio::test]
    async fn poll_recv_short_wire_dropped_then_valid_delivered() {
        // Wire ≤ SALT_LEN (8 байт) → unwrap None → дроп; сокет жив.
        let (a, b, addr_b) = salamander_pair();
        let sender = raw_sender();
        sender.send_to(&[1, 2, 3, 4], addr_b).unwrap();
        let mut buf = [0u8; 64];
        let mut meta = [RecvMeta::default()];
        assert!(matches!(
            poll_recv_once(&b, &mut buf, &mut meta).await,
            Poll::Pending
        ));
        // Валидный пакет — доставляется.
        let packet = vec![3u8; 32];
        let transmit = Transmit {
            destination: addr_b,
            ecn: None,
            contents: &packet,
            segment_size: None,
            src_ip: None,
        };
        a.try_send(&transmit).unwrap();
        match poll_recv_once(&b, &mut buf, &mut meta).await {
            Poll::Ready(Ok(1)) => {}
            other => panic!("после короткого wire: {other:?}"),
        }
        assert_eq!(&buf[..meta[0].len], &packet[..]);
    }

    // --- локальные адреса, Debug, poller ---

    #[tokio::test]
    async fn local_addr_and_debug_and_poller() {
        let (io_a, raw_a) = bind_test_socket("127.0.0.1:0");
        let expected = io_a.local_addr().unwrap();
        let socket = Arc::new(
            ObfsSocket::new(
                io_a,
                raw_a,
                &ObfsConfig::Salamander {
                    password: "debug-pw-secret".into(),
                },
            )
            .unwrap(),
        );
        // local_addr делегирует токио-дескриптору.
        assert_eq!(socket.local_addr().unwrap(), expected);
        // Debug: пароль редактируется, тип виден.
        let dbg = format!("{:?}", socket);
        assert!(!dbg.contains("debug-pw-secret"), "пароль в Debug: {dbg}");
        assert!(dbg.contains("salamander"), "{dbg}");
        // Gecko-вариант Debug: секреты скрыты, размеры видны.
        let (io_g, raw_g) = bind_test_socket("127.0.0.1:0");
        let g = ObfsSocket::new(
            io_g,
            raw_g,
            &ObfsConfig::Gecko {
                password: "gecko-secret".into(),
                min_packet_size: 600,
                max_packet_size: 1300,
            },
        )
        .unwrap();
        let dbg = format!("{g:?}");
        assert!(!dbg.contains("gecko-secret"), "пароль в Debug: {dbg}");
        assert!(dbg.contains("600") && dbg.contains("1300"), "{dbg}");
        // create_io_poller + poll_writable: делегирование в
        // `UdpSocket::poll_send_ready`. Готовность записи — состояние
        // реактора токio (у свежезарегистрированного UDP-сокета событий
        // готовности нет → Pending; та же семантика, на которую полагается
        // штатный tokio-адаптер quinn). Контракт: без паники и без ошибки.
        let mut poller = Arc::clone(&socket).create_io_poller();
        let mut cx = Context::from_waker(std::task::Waker::noop());
        match poller.as_mut().poll_writable(&mut cx) {
            Poll::Ready(Ok(())) | Poll::Pending => {}
            Poll::Ready(Err(e)) => panic!("poll_writable error: {e}"),
        }
    }

    // --- encode_gecko_frame: не-gecko сокет ---

    #[tokio::test]
    async fn encode_gecko_frame_rejects_non_gecko_socket() {
        let (io, raw) = bind_test_socket("127.0.0.1:0");
        let socket = ObfsSocket::new(
            io,
            raw,
            &ObfsConfig::Salamander {
                password: "non-gecko".into(),
            },
        )
        .unwrap();
        let mut scratch = Vec::new();
        let err = socket
            .encode_gecko_frame(1, 0, 2, b"chunk", &mut scratch)
            .unwrap_err();
        assert_eq!(err.kind(), ErrorKind::InvalidConfig);
    }

    // --- poll_recv: нулевой датаграмм, частичное заполнение, deliver-дроп ---

    /// obfs/mod.rs (ветка `read_buf.filled().is_empty()`): датаграмм нулевой
    /// длины пропускается (оффициальный gecko: n == 0 → continue), следующий
    /// валидный доставляется.
    #[tokio::test]
    async fn poll_recv_skips_zero_length_datagram() {
        let (io_b, raw_b) = bind_test_socket("127.0.0.1:0");
        let addr_b = io_b.local_addr().unwrap();
        let pw = ObfsConfig::Salamander {
            password: "zero-len-pw".into(),
        };
        let b = Arc::new(ObfsSocket::new(io_b, raw_b, &pw).unwrap());
        let sender = raw_sender();
        // (1) Нулевой датаграмм — должен быть пропущен.
        sender.send_to(&[], addr_b).unwrap();
        // (2) Валидный salamander-кадр — доставляется.
        let payload = b"hello-zero-len";
        let mut rng = crate::test_harness::LcgRng(7);
        let mut wire = vec![0u8; salamander::SALT_LEN + payload.len()];
        salamander::wrap(b"zero-len-pw", payload, &mut rng, &mut wire).unwrap();
        sender.send_to(&wire, addr_b).unwrap();
        let mut buf = [0u8; 2048];
        let mut meta = [RecvMeta::default()];
        match poll_recv_once(&b, &mut buf, &mut meta).await {
            Poll::Ready(Ok(1)) => {}
            other => panic!("валидный после нулевого: {other:?}"),
        }
        assert_eq!(&buf[..meta[0].len], payload);
    }

    /// obfs/mod.rs (ветка `Poll::Pending` при `filled > 0`): два слота приёма,
    /// один датаграмм — после доставки заполняющий слот poll_recv возвращает
    /// `Ready(Ok(1))` (частичный успех), а не `Pending`.
    #[tokio::test]
    async fn poll_recv_returns_partial_when_remaining_slot_empty() {
        let (a, b, addr_b) = salamander_pair();
        let contents = [0x5au8; 20];
        let transmit = Transmit {
            destination: addr_b,
            ecn: None,
            contents: &contents,
            segment_size: None,
            src_ip: None,
        };
        a.try_send(&transmit).unwrap();
        // Два слота: первый заполнится, второй пуст → Ready(Ok(1)).
        let mut buf1 = [0u8; 64];
        let mut buf2 = [0u8; 64];
        let mut bufs = [
            std::io::IoSliceMut::new(&mut buf1),
            std::io::IoSliceMut::new(&mut buf2),
        ];
        let mut meta = [RecvMeta::default(), RecvMeta::default()];
        let mut result = Poll::Pending;
        for _ in 0..100 {
            let mut cx = Context::from_waker(std::task::Waker::noop());
            match b.poll_recv(&mut cx, &mut bufs, &mut meta) {
                Poll::Pending => tokio::task::yield_now().await,
                other => {
                    result = other;
                    break;
                }
            }
        }
        match result {
            Poll::Ready(Ok(1)) => {}
            other => panic!("ожидался частичный Ready(Ok(1)): {other:?}"),
        }
        assert_eq!(&buf1[..meta[0].len], &contents[..]);
    }

    /// obfs/mod.rs (deliver: длина > слота → `false`, ветка `continue` в
    /// salamander-ветке): сообщение крупнее слота приёма дропается
    /// (документированный fail-safe), poll_recv возвращает Pending.
    #[tokio::test]
    async fn deliver_drops_oversized_salamander_message() {
        let (io_b, raw_b) = bind_test_socket("127.0.0.1:0");
        let addr_b = io_b.local_addr().unwrap();
        let pw = ObfsConfig::Salamander {
            password: "oversized-pw".into(),
        };
        let b = Arc::new(ObfsSocket::new(io_b, raw_b, &pw).unwrap());
        let sender = raw_sender();
        // Payload 40 байт > слот 16 байт.
        let payload = vec![0xcd_u8; 40];
        let mut rng = crate::test_harness::LcgRng(7);
        let mut wire = vec![0u8; salamander::SALT_LEN + payload.len()];
        salamander::wrap(b"oversized-pw", &payload, &mut rng, &mut wire).unwrap();
        sender.send_to(&wire, addr_b).unwrap();
        // Маленький слот (16) < сообщение (40) → deliver false → дроп.
        let mut buf = [0u8; 16];
        let mut meta = [RecvMeta::default()];
        assert!(
            matches!(poll_recv_once(&b, &mut buf, &mut meta).await, Poll::Pending),
            "oversized → тихий дроп (Pending)"
        );
    }

    /// obfs/mod.rs (deliver-дроп в gecko passthrough-ветке): кадр с
    /// FRAGMENT_FLAG=0 крупнее слота → `false` → continue ( Pending).
    #[tokio::test]
    async fn deliver_drops_oversized_gecko_passthrough() {
        let (io_b, raw_b) = bind_test_socket("127.0.0.1:0");
        let addr_b = io_b.local_addr().unwrap();
        let pw = ObfsConfig::Gecko {
            password: "gecko-oversized-pw".into(),
            min_packet_size: 0,
            max_packet_size: 0,
        };
        let b = Arc::new(ObfsSocket::new(io_b, raw_b, &pw).unwrap());
        let sender = raw_sender();
        // «Пакет» с коротким заголовком (FRAGMENT_FLAG=0), 40 байт > слот 16.
        let mut packet = vec![0x77_u8; 40];
        packet[0] &= !gecko::FRAGMENT_FLAG;
        let mut rng = crate::test_harness::LcgRng(7);
        let mut wire = vec![0u8; salamander::SALT_LEN + packet.len()];
        salamander::wrap(b"gecko-oversized-pw", &packet, &mut rng, &mut wire).unwrap();
        sender.send_to(&wire, addr_b).unwrap();
        let mut buf = [0u8; 16];
        let mut meta = [RecvMeta::default()];
        assert!(
            matches!(poll_recv_once(&b, &mut buf, &mut meta).await, Poll::Pending),
            "gecko passthrough oversized → дроп"
        );
    }

    /// obfs/mod.rs (deliver-дроп в gecko fragmented-ветке): фрагменты
    /// собираются в сообщение крупнее слота → `false` → continue (Pending).
    #[tokio::test]
    async fn deliver_drops_oversized_gecko_fragmented() {
        let (io_b, raw_b) = bind_test_socket("127.0.0.1:0");
        let addr_b = io_b.local_addr().unwrap();
        let pw = ObfsConfig::Gecko {
            password: "gecko-frag-pw".into(),
            min_packet_size: 0,
            max_packet_size: 0,
        };
        let b = Arc::new(ObfsSocket::new(io_b, raw_b, &pw).unwrap());
        let sender = raw_sender();
        // Два фрагмента (msg_id=5, из 2) → собранное сообщение 40 > слот 16.
        let frag0 = wrap_gecko_frame("gecko-frag-pw", 5, 0, 2, &[0x11_u8; 20]);
        let frag1 = wrap_gecko_frame("gecko-frag-pw", 5, 1, 2, &[0x22_u8; 20]);
        sender.send_to(&frag0, addr_b).unwrap();
        sender.send_to(&frag1, addr_b).unwrap();
        let mut buf = [0u8; 16];
        let mut meta = [RecvMeta::default()];
        assert!(
            matches!(poll_recv_once(&b, &mut buf, &mut meta).await, Poll::Pending),
            "gecko fragmented oversized → дроп"
        );
    }
}
