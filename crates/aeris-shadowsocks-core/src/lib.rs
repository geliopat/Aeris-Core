//! Shadowsocks classic stream layer (A2 — полный объём T1+T2; потребитель
//! A7 `ss-opts` наследует реестр целиком): чистая комната mihomo
//! `transport/shadowsocks` @ `af0c8cd6` (`core/cipher.go` +
//! `shadowaead/{cipher,stream,packet}.go` + `shadowstream/
//! {cipher,stream,chacha20,packet}.go`) и sing-shadowsocks2 v0.2.8
//! (`shadowaead/method.go` + `shadowstream/method.go` +
//! `internal/legacykey` + `internal/shadowio`), Xray `cb0b20e`
//! (`proxy/shadowsocks` + `common/crypto`) — прочитаны полностью
//! построчно 26.12.
//!
//! # Surface (A2: T1+T2 полный)
//!
//! * **KDF** ([`kdf`]): классическая SS-спека (MD5-цепь — паритет
//!   `core.Kdf` / Xray `passwordToCipherKey` / sing-shadowsocks2
//!   `legacykey.Key`).
//! * **Реестр методов** ([`Method`] / [`Cipher::pick`]): UPPER +
//!   алiасы `PickCipher`-паритета. **T1 (5 AEAD — интероп-паритет
//!   Xray)**: `AEAD_AES_{128,192,256}_GCM` (+алiасы `AES-*-GCM`),
//!   `AEAD_CHACHA20_POLY1305` (+алiас `CHACHA20-IETF-POLY1305`),
//!   `AEAD_XCHACHA20_POLY1305` (+алiас `XCHACHA20-IETF-POLY1305`);
//!   **T2 (10 потоков — конф-паритет mihomo)**: `AES-{128,192,256}-CTR`,
//!   `AES-{128,192,256}-CFB` (чистая комната), `RC4-MD5` (чистая
//!   комната), `CHACHA20-IETF`, `CHACHA20` оригинальный 8B,
//!   `XCHACHA20` 24B + **расширение владельца** `RC4` (:5517 — вне
//!   реестров Go-оракулов, D-36 фиксация); `DUMMY` — инертный
//!   passthrough (паритет `PickCipher` "DUMMY").
//! * **Отложенные семейства T3** (17 mihomo-only экзотов — решение
//!   владельца :5519-5522, ЗАДОКУМЕНТИРОВАННОЕ РАСХОЖДЕНИЕ, не
//!   работа): `AEAD_AES_*_CCM` ×3, `AEAD_{,X}CHACHA8_POLY1305`,
//!   `rabbit128-poly1305`, `aes-*-gcm-siv` ×2, `aegis-*`, `aez-384`,
//!   `deoxys-ii-256-128`, `lea-*-gcm` ×3, `ascon*` — fail-closed
//!   [`Error::CipherNotSupported`] (строже mihomo; основание —
//!   AGENTS §2, отсутствие интеропа с Xray, нулевое реальное
//!   использование).
//! * **AEAD-стрим-фрейминг** ([`aead_stream`]): паритет
//!   `shadowaead/stream.go` + Xray `AEADChunkSizeParser` — соль
//!   (свободное направление: `SaltSize = max(KeySize, 16)`;
//!   субключ = HKDF-SHA1(psk, salt, info `ss-subkey`)), чанки ≤
//!   `0x3FFF`, 2-байтный BE-длина префиксуется ОТДЕЛЬНЫМ AEAD-вызовом
//!   (LE-инкремент нонса семейства — 12/24 байта — между вызовами),
//!   пустая запись — snell-совместимый `Seal(0,0)`-чанк, ридер —
//!   [`Error::ZeroChunk`] на size == 0.
//! * **Стрим-фрейминг** ([`stream_cipher`]): паритет
//!   `shadowstream/stream.go` — IV первого write-направления
//!   (случайный, `IVSize`: CTR/CFB/RC4* = 16 / CHACHA20-IETF = 12 /
//!   CHACHA20-orig = 8 / XCHACHA20 = 24), затем чистый XOR-поток.
//! * **Асинхронная обёртка** ([`SsStream`]): ленивая инициализация
//!   направлений (первый write → соль/IV + шифр; первый read →
//!   соль/IV + дешифр), независимые стороны (паритет mihomo `Conn`).
//! * **TCP-сессия** ([`TcpSession`]): addr-прелюдия (SOCKS5-стиль
//!   [`Addr`]) ПЕРВЫМ(write)-направлением внутри шифрованной области
//!   (паритет sing-shadowsocks2 `clientConn.writeRequest` / Xray
//!   `WriteTCPRequest`: `соль/IV ‖ шифр(addr ‖ данные)`); read —
//!   чистый поток БЕЗ addr (паритет `readResponse` /
//!   `ReadTCPResponse`: сервер адрес не эхоирует).
//! * **UDP-датаграммный кодек** ([`UdpSession`]): AEAD —
//!   `соль ‖ Seal(addr ‖ данные, нулевой нонс, без AAD)` (паритет
//!   Xray `EncodePacket` ≡ sing-shadowsocks2 `clientPacketConn` ≡
//!   mihomo `shadowaead.Pack`); потоки — `IV ‖ свежий XOR(addr ‖
//!   данные)` на каждую датаграмму (паритет sing-shadowsocks2
//!   `shadowstream.clientPacketConn` ≡ mihomo `shadowstream.Pack`).
//!
//! # Границы (D-26 / D-36)
//!
//! * HKDF-SHA1 — через `aws-lc-rs` (D-30: в графе; отдельный `sha1`/
//!   `hkdf` узел НЕ добавляется). CFB128/RC4 — чистая комната
//!   (пины `aes`/`md5` в графе; новых узлов зависимостей НОЛЬ —
//!   DEPENDENCY-POLICY).
//! * CSPRNG — инъекция [`Rng`] (прецедент aeris-vmess chunk.rs):
//!   продакшн [`OsRng`], юниты — детерминированный.
//! * Крейт НЕ касается сокетов: TCP — [`tokio::io::AsyncRead`] +
//!   [`tokio::io::AsyncWrite`] поверх [`SsStream`]; UDP —
//!   датаграмм-in/датаграмм-out кодек (сокет wires-ит вызывающая
//!   сторона — прецедент aeris-shadowsocks2022).
//! * Паритет по построению (полный Go-оркл прочитан построчно);
//!   байт-гейты — юниты реестра/KDF/фрейминга + оракул-векторы
//!   (sing-shadowsocks2 + Go stdlib + независимый Python).
//! * Reject-поверхность сессий: `DUMMY` в [`TcpSession`]/[`UdpSession`]
//!   — [`Error::CipherNotSupported`] (DUMMY — внутренний passthrough
//!   без addr-семантики сессий).

#![forbid(unsafe_code)]

mod addr;
mod aead_stream;
mod cfb;
mod hkdf;
mod rc4;
mod session;
mod ss_stream;
mod stream_cipher;
mod udp;

pub use addr::{Addr, AddrPort};
pub use session::TcpSession;
pub use ss_stream::SsStream;
pub use udp::UdpSession;

// ---------------------------------------------------------------------------
// Errors
// ---------------------------------------------------------------------------

/// Ошибки SS-слоя. Сообщения — статические литералы + имена методов
/// (конфиг-поле, не секрет); ключи/соль/IV никогда не surfaced
/// (AGENTS §2).
#[derive(Debug)]
pub enum Error {
    /// Метод не поддержан (неизвестное имя ИЛИ семейство вне
    /// реестра T1+T2 — отложенные семейства T3: модуль-док).
    CipherNotSupported(String),
    /// Длина ключа не паритет семейству (после алiас-маппинга
    /// недостижим из `pick` — defense in depth).
    KeySize { expected: usize, got: usize },
    /// AEAD-ридер: чанк нулевой длины (`ErrZeroChunk` паритет).
    ZeroChunk,
    /// AEAD-дешифровка: тег/данные не аутентифицированы.
    AuthenticationFailed,
    /// Отказ OS CSPRNG (генерация соли/IV).
    Csprng,
    /// UDP-датаграмма слишком коротка (граница соль/тег — паритет
    /// mihomo `ErrShortPacket` / Xray `insufficient data`).
    ShortPacket,
    /// UDP-датаграмма превышает лимит IP/UDP (65535 — wire-контракт;
    /// прецедент aeris-shadowsocks2022 `OversizePacket`).
    OversizePacket,
    /// Addr-кодек: невалидный/обрезанный адрес (статическая
    /// детализация; байт-значение никогда не попадает в диагностику).
    InvalidAddress(&'static str),
    /// Транспортная ошибка внутреннего стрима.
    Io(std::io::Error),
}

impl std::fmt::Display for Error {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::CipherNotSupported(name) => {
                write!(f, "shadowsocks: cipher not supported: {name}")
            }
            Self::KeySize { expected, got } => {
                write!(
                    f,
                    "shadowsocks: key size error: need {expected} bytes, got {got}"
                )
            }
            Self::ZeroChunk => write!(f, "shadowsocks: zero chunk"),
            Self::AuthenticationFailed => {
                write!(f, "shadowsocks: authentication failed")
            }
            Self::Csprng => write!(f, "shadowsocks: csprng failure"),
            Self::ShortPacket => write!(f, "shadowsocks: short packet"),
            Self::OversizePacket => {
                write!(f, "shadowsocks: packet exceeds the UDP datagram limit")
            }
            Self::InvalidAddress(detail) => {
                write!(f, "shadowsocks: invalid address: {detail}")
            }
            Self::Io(e) => write!(f, "shadowsocks: io: {e}"),
        }
    }
}

impl std::error::Error for Error {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Io(e) => Some(e),
            _ => None,
        }
    }
}

impl From<std::io::Error> for Error {
    fn from(e: std::io::Error) -> Self {
        Self::Io(e)
    }
}

// ---------------------------------------------------------------------------
// Rng injection (прецедент aeris-vmess chunk.rs / aeris-shadowsocks2022)
// ---------------------------------------------------------------------------

/// Источник случайности для солей/IV (прецедент aeris-shadowsocks2022
/// lib.rs: инъекция для детерминизма кодек-тестов, OS CSPRNG в
/// продакшн — D-30 backend aws-lc-rs).
pub trait Rng {
    /// Заполнить `buf` криптографически стойкими случайными байтами.
    fn fill_random(&mut self, buf: &mut [u8]) -> Result<(), Error>;
}

/// Продакшн-случайность: OS CSPRNG через aws-lc-rs (D-30: тот же
/// backend, что и остального крипто-стека воркспейса; прецедент
/// aeris-shadowsocks2022 `OsRng`).
#[derive(Debug, Default, Clone, Copy)]
pub struct OsRng;

impl Rng for OsRng {
    fn fill_random(&mut self, buf: &mut [u8]) -> Result<(), Error> {
        aws_lc_rs::rand::fill(buf).map_err(|_| Error::Csprng)
    }
}

// ---------------------------------------------------------------------------
// KDF (классическая SS-спека; паритет core.Kdf @ af0c8cd6)
// ---------------------------------------------------------------------------

/// KDF паритета `core.Kdf`: `b += MD5(prev ‖ password)` (первая
/// итерация: `prev = ""`), `prev = b[-16:]` после каждой итерации,
/// срез `b[..key_len]`. MD5-цепь — SS-спека (не рекомендация;
/// паритет референса).
pub fn kdf(password: &str, key_len: usize) -> Vec<u8> {
    const MD5_SIZE: usize = 16;
    let mut b: Vec<u8> = Vec::with_capacity(key_len + MD5_SIZE);
    let mut prev: Vec<u8> = Vec::new();
    while b.len() < key_len {
        let mut ctx = md5::Context::new();
        ctx.consume(&prev);
        ctx.consume(password.as_bytes());
        let sum = ctx.compute();
        b.extend_from_slice(&sum.0);
        // Паритет Go: prev = b[len(b)-h.Size():] — ПОСЛЕДНИЕ 16 байт
        // накопленного b.
        let start = b.len() - MD5_SIZE;
        prev = b[start..].to_vec();
    }
    b.truncate(key_len);
    b
}

// ---------------------------------------------------------------------------
// Method registry (паритет core.PickCipher @ af0c8cd6)
// ---------------------------------------------------------------------------

/// AEAD-семейство реестра T1 (полный стандарт — интероп-паритет
/// Xray + mihomo-добавление aes-192-gcm).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AeadMethod {
    /// `AEAD_AES_128_GCM` (алiас `AES-128-GCM`).
    Aes128Gcm,
    /// `AEAD_AES_192_GCM` (алiас `AES-192-GCM`).
    Aes192Gcm,
    /// `AEAD_AES_256_GCM` (алiас `AES-256-GCM`).
    Aes256Gcm,
    /// `AEAD_CHACHA20_POLY1305` (алiас `CHACHA20-IETF-POLY1305`).
    ChaCha20Poly1305,
    /// `AEAD_XCHACHA20_POLY1305` (алiас `XCHACHA20-IETF-POLY1305`;
    /// 24-байтный нонс — x/crypto `NewX` паритет).
    XChaCha20Poly1305,
}

/// Стрим-семейство реестра T2 (полный — sing-shadowsocks2
/// shadowstream.MethodList ≡ mihomo streamList + расширение
/// владельца `Rc4`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum StreamMethod {
    /// `AES-128-CTR`.
    Aes128Ctr,
    /// `AES-192-CTR`.
    Aes192Ctr,
    /// `AES-256-CTR`.
    Aes256Ctr,
    /// `AES-128-CFB` (чистая комната CFB128).
    Aes128Cfb,
    /// `AES-192-CFB` (чистая комната CFB128).
    Aes192Cfb,
    /// `AES-256-CFB` (чистая комната CFB128).
    Aes256Cfb,
    /// `RC4-MD5` (чистая комната RC4; ключ = MD5(KDF‖IV)).
    Rc4Md5,
    /// `RC4` — расширение владельца :5517 (вне реестров Go-оракулов;
    /// D-36 фиксация; ключ = KDF-ключ напрямую).
    Rc4,
    /// `CHACHA20-IETF` (стрим, 12-байтный IETF nonce).
    ChaCha20Ietf,
    /// `CHACHA20` оригинальный djb (8-байтный nonce; паритет
    /// < 2^32 блоков — документированное расхождение за границей).
    ChaCha20Legacy,
    /// `XCHACHA20` стрим (24-байтный nonce; HChaCha20 + соль).
    XChaCha20Stream,
}

/// Метод шифра (паритет `PickCipher`-возврата: AEAD / стрим / DUMMY).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Method {
    /// AEAD-семейство.
    Aead(AeadMethod),
    /// Стрим-семейство.
    Stream(StreamMethod),
    /// `DUMMY` — инертный passthrough (паритет `PickCipher` "DUMMY").
    Dummy,
}

impl AeadMethod {
    /// Длина ключа семейства (байт).
    #[must_use]
    pub fn key_size(self) -> usize {
        match self {
            Self::Aes128Gcm => 16,
            Self::Aes192Gcm => 24,
            Self::Aes256Gcm => 32,
            Self::ChaCha20Poly1305 => 32,
            Self::XChaCha20Poly1305 => 32,
        }
    }

    /// Паритет `shadowaead` metaCipher.SaltSize / sing-shadowsocks2
    /// keySaltLength: `max(KeySize, 16)` (AES-128-GCM → 16,
    /// AES-192-GCM → 24, AES-256-GCM / CHACHA20-POLY1305 /
    /// XCHACHA20-POLY1305 → 32).
    #[must_use]
    pub fn salt_size(self) -> usize {
        let ks = self.key_size();
        if ks > 16 { ks } else { 16 }
    }
}

impl StreamMethod {
    /// Длина ключа семейства (байт; паритет mihomo streamList
    /// KeySize / sing-shadowsocks2 keyLength).
    #[must_use]
    pub fn key_size(self) -> usize {
        match self {
            Self::Aes128Ctr | Self::Aes128Cfb | Self::Rc4Md5 | Self::Rc4 => 16,
            Self::Aes192Ctr | Self::Aes192Cfb => 24,
            Self::Aes256Ctr | Self::Aes256Cfb => 32,
            Self::ChaCha20Ietf | Self::ChaCha20Legacy | Self::XChaCha20Stream => 32,
        }
    }

    /// Паритет `shadowstream` Cipher.IVSize / sing-shadowsocks2
    /// saltLength: CTR/CFB = BlockSize = 16, RC4-MD5 = 16,
    /// RC4 = 16 (расширение — паритет фрейминга rc4-md5),
    /// CHACHA20-IETF = 12 (chacha.INonceSize), CHACHA20-orig = 8
    /// (chacha.NonceSize), XCHACHA20 = 24 (chacha.XNonceSize).
    #[must_use]
    pub fn iv_size(self) -> usize {
        match self {
            Self::Aes128Ctr
            | Self::Aes192Ctr
            | Self::Aes256Ctr
            | Self::Aes128Cfb
            | Self::Aes192Cfb
            | Self::Aes256Cfb
            | Self::Rc4Md5
            | Self::Rc4 => 16,
            Self::ChaCha20Ietf => 12,
            Self::ChaCha20Legacy => 8,
            Self::XChaCha20Stream => 24,
        }
    }
}

impl Method {
    /// Длина ключа семейства (байт); `DUMMY` → None.
    #[must_use]
    pub fn key_size(self) -> Option<usize> {
        match self {
            Self::Aead(m) => Some(m.key_size()),
            Self::Stream(m) => Some(m.key_size()),
            Self::Dummy => None,
        }
    }

    /// Длина wire-заголовка направления (паритет Conn.initWriter /
    /// initReader): AEAD — соль, стрим — IV, `DUMMY` — 0 (без
    /// заголовка, passthrough).
    #[must_use]
    pub fn header_size(self) -> usize {
        match self {
            Self::Aead(m) => m.salt_size(),
            Self::Stream(m) => m.iv_size(),
            Self::Dummy => 0,
        }
    }

    /// Паритет `PickCipher` алiас-маппинга + реестра T1+T2. `None` —
    /// семейство вне реестра (отложенные семейства T3 — модуль-док;
    /// вызывающая сторона транслирует в
    /// [`Error::CipherNotSupported`]).
    fn lookup(name_upper: &str) -> Option<Method> {
        // PickCipher switch (алiасы) @ core/cipher.go:95-118.
        let canonical = match name_upper {
            "CHACHA20-IETF-POLY1305" => "AEAD_CHACHA20_POLY1305",
            "XCHACHA20-IETF-POLY1305" => "AEAD_XCHACHA20_POLY1305",
            "AES-128-GCM" => "AEAD_AES_128_GCM",
            "AES-192-GCM" => "AEAD_AES_192_GCM",
            "AES-256-GCM" => "AEAD_AES_256_GCM",
            other => other,
        };
        // AEAD-реестр T1 (полный стандарт).
        let method = match canonical {
            "AEAD_AES_128_GCM" => Method::Aead(AeadMethod::Aes128Gcm),
            "AEAD_AES_192_GCM" => Method::Aead(AeadMethod::Aes192Gcm),
            "AEAD_AES_256_GCM" => Method::Aead(AeadMethod::Aes256Gcm),
            "AEAD_CHACHA20_POLY1305" => Method::Aead(AeadMethod::ChaCha20Poly1305),
            "AEAD_XCHACHA20_POLY1305" => Method::Aead(AeadMethod::XChaCha20Poly1305),
            // Стрим-реестр T2 (полный + расширение RC4).
            "AES-128-CTR" => Method::Stream(StreamMethod::Aes128Ctr),
            "AES-192-CTR" => Method::Stream(StreamMethod::Aes192Ctr),
            "AES-256-CTR" => Method::Stream(StreamMethod::Aes256Ctr),
            "AES-128-CFB" => Method::Stream(StreamMethod::Aes128Cfb),
            "AES-192-CFB" => Method::Stream(StreamMethod::Aes192Cfb),
            "AES-256-CFB" => Method::Stream(StreamMethod::Aes256Cfb),
            "RC4-MD5" => Method::Stream(StreamMethod::Rc4Md5),
            "RC4" => Method::Stream(StreamMethod::Rc4),
            "CHACHA20-IETF" => Method::Stream(StreamMethod::ChaCha20Ietf),
            "CHACHA20" => Method::Stream(StreamMethod::ChaCha20Legacy),
            "XCHACHA20" => Method::Stream(StreamMethod::XChaCha20Stream),
            _ => return None,
        };
        Some(method)
    }
}

/// Выбранный шифр: метод + ключ (KDF-результат — СЕКРЕТ; Debug
/// редуцирует).
#[derive(Clone)]
pub struct Cipher {
    method: Method,
    key: Vec<u8>,
}

impl std::fmt::Debug for Cipher {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Cipher")
            .field("method", &self.method)
            .field("key", &"<redacted>")
            .finish()
    }
}

impl Cipher {
    /// `DUMMY` — инертный шифр (паритет `PickCipher` "DUMMY").
    #[must_use]
    pub fn dummy() -> Self {
        Self {
            method: Method::Dummy,
            key: Vec::new(),
        }
    }

    /// Паритет `core.PickCipher(name, nil, password)`: UPPER + алiасы +
    /// реестр + KDF (аргумент `key` у Go-оркла пуст → всегда KDF от
    /// пароля, паритет trojan-диспетчера `PickCipher(method, nil,
    /// password)`). `DUMMY` — без ключа.
    ///
    /// # Errors
    /// [`Error::CipherNotSupported`] — неизвестное имя ИЛИ семейство
    /// вне реестра T1+T2 (отложенные семейства T3 — модуль-док:
    /// строгее mihomo, D-36).
    pub fn pick(name: &str, password: &str) -> Result<Self, Error> {
        let upper = name.to_ascii_uppercase();
        if upper == "DUMMY" {
            return Ok(Self::dummy());
        }
        let method =
            Method::lookup(&upper).ok_or_else(|| Error::CipherNotSupported(name.to_owned()))?;
        let key_size = method.key_size().expect("реестр без DUMMY");
        let key = kdf(password, key_size);
        debug_assert_eq!(key.len(), key_size);
        Ok(Self { method, key })
    }

    /// Выбранный метод.
    #[must_use]
    pub fn method(&self) -> Method {
        self.method
    }

    /// Длина ключа (байт); `DUMMY` → 0. (Длина — не секрет; сам ключ
    /// редуцирован в Debug.)
    #[must_use]
    pub fn key_len(&self) -> usize {
        self.key.len()
    }

    /// KDF-ключ (СЕКРЕТ — только внутри крейта: HKDF-субключи
    /// направлений; наружу не surface'ится).
    pub(crate) fn key(&self) -> &[u8] {
        &self.key
    }

    /// Асинхронная обёртка потока (продакшн [`OsRng`] для солей/IV).
    pub fn wrap<S>(self, stream: S) -> SsStream<S, OsRng>
    where
        S: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin + Send,
    {
        self.wrap_with(OsRng, stream)
    }

    /// Асинхронная обёртка потока с инъекцией [`Rng`] (юнит-тесты —
    /// прецедент FixedRng aeris-shadowsocks2022).
    pub fn wrap_with<S, R: Rng>(self, rng: R, stream: S) -> SsStream<S, R>
    where
        S: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin + Send,
    {
        SsStream::new(self, rng, stream)
    }
}

// ---------------------------------------------------------------------------
// Tests (реестр + KDF; фрейминг — в модулях)
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;

    /// KDF паритета core.Kdf — векторы НЕЗАВИСИМОГО вычисления
    /// (Python hashlib MD5-цепь, сгенерированы 26.12): b1 = MD5("" ‖
    /// password); prev = b[-16:]; b2 = MD5(prev ‖ password); ...
    #[test]
    fn kdf_md5_chain_vectors() {
        assert_eq!(
            hex(&kdf("password", 16)),
            "5f4dcc3b5aa765d61d8327deb882cf99"
        );
        assert_eq!(
            hex(&kdf("password", 24)),
            "5f4dcc3b5aa765d61d8327deb882cf992b95990a9151374a"
        );
        assert_eq!(
            hex(&kdf("password", 32)),
            "5f4dcc3b5aa765d61d8327deb882cf992b95990a9151374abd8ff8c5a7a0fe08"
        );
        assert_eq!(
            hex(&kdf("test-password", 16)),
            "dfb450efddbb5387197c84460623675b"
        );
        assert_eq!(
            hex(&kdf("test-password", 24)),
            "dfb450efddbb5387197c84460623675b69f2cebcd8ef520a"
        );
        assert_eq!(
            hex(&kdf("test-password", 32)),
            "dfb450efddbb5387197c84460623675b69f2cebcd8ef520a3dfddef7c3d540b2"
        );
        // Пустой пароль (KDF("") — паритет Go при пустом password).
        assert_eq!(hex(&kdf("", 16)), "d41d8cd98f00b204e9800998ecf8427e");
    }

    /// Реестр T1+T2: UPPER + алiасы + все семейства (строчные имена
    /// sing-shadowsocks2 покрываются UPPER-нормализацией `pick`).
    #[test]
    fn registry_aliases_and_families() {
        for (name, expect) in [
            // T1 AEAD (5 стандарт + алiасы mihomo).
            ("aes-128-gcm", Method::Aead(AeadMethod::Aes128Gcm)),
            ("AES-128-GCM", Method::Aead(AeadMethod::Aes128Gcm)),
            ("AEAD_AES_128_GCM", Method::Aead(AeadMethod::Aes128Gcm)),
            ("aes-192-gcm", Method::Aead(AeadMethod::Aes192Gcm)),
            ("AEAD_AES_192_GCM", Method::Aead(AeadMethod::Aes192Gcm)),
            ("aes-256-gcm", Method::Aead(AeadMethod::Aes256Gcm)),
            (
                "chacha20-ietf-poly1305",
                Method::Aead(AeadMethod::ChaCha20Poly1305),
            ),
            (
                "AEAD_CHACHA20_POLY1305",
                Method::Aead(AeadMethod::ChaCha20Poly1305),
            ),
            (
                "CHACHA20-IETF-POLY1305",
                Method::Aead(AeadMethod::ChaCha20Poly1305),
            ),
            (
                "xchacha20-ietf-poly1305",
                Method::Aead(AeadMethod::XChaCha20Poly1305),
            ),
            (
                "AEAD_XCHACHA20_POLY1305",
                Method::Aead(AeadMethod::XChaCha20Poly1305),
            ),
            (
                "XCHACHA20-IETF-POLY1305",
                Method::Aead(AeadMethod::XChaCha20Poly1305),
            ),
            // T2 стримы (10 Go-оракуль + RC4-расширение).
            ("aes-128-ctr", Method::Stream(StreamMethod::Aes128Ctr)),
            ("AES-128-CTR", Method::Stream(StreamMethod::Aes128Ctr)),
            ("aes-192-ctr", Method::Stream(StreamMethod::Aes192Ctr)),
            ("aes-256-ctr", Method::Stream(StreamMethod::Aes256Ctr)),
            ("aes-128-cfb", Method::Stream(StreamMethod::Aes128Cfb)),
            ("AES-128-CFB", Method::Stream(StreamMethod::Aes128Cfb)),
            ("aes-192-cfb", Method::Stream(StreamMethod::Aes192Cfb)),
            ("aes-256-cfb", Method::Stream(StreamMethod::Aes256Cfb)),
            ("rc4-md5", Method::Stream(StreamMethod::Rc4Md5)),
            ("RC4-MD5", Method::Stream(StreamMethod::Rc4Md5)),
            ("rc4", Method::Stream(StreamMethod::Rc4)),
            ("RC4", Method::Stream(StreamMethod::Rc4)),
            ("chacha20-ietf", Method::Stream(StreamMethod::ChaCha20Ietf)),
            ("CHACHA20-IETF", Method::Stream(StreamMethod::ChaCha20Ietf)),
            ("chacha20", Method::Stream(StreamMethod::ChaCha20Legacy)),
            ("CHACHA20", Method::Stream(StreamMethod::ChaCha20Legacy)),
            ("xchacha20", Method::Stream(StreamMethod::XChaCha20Stream)),
            ("XCHACHA20", Method::Stream(StreamMethod::XChaCha20Stream)),
            ("DUMMY", Method::Dummy),
            ("dummy", Method::Dummy),
        ] {
            let c = Cipher::pick(name, "pw").expect("поддерживаемый метод");
            assert_eq!(c.method(), expect, "метод {name}");
        }
        // Ключи: длина = семейству; сам ключ редуцирован в Debug.
        for (name, len) in [
            ("aes-128-gcm", 16usize),
            ("aes-192-gcm", 24),
            ("aes-256-gcm", 32),
            ("chacha20-ietf-poly1305", 32),
            ("xchacha20-ietf-poly1305", 32),
            ("aes-128-ctr", 16),
            ("aes-192-cfb", 24),
            ("aes-256-cfb", 32),
            ("rc4-md5", 16),
            ("rc4", 16),
            ("chacha20-ietf", 32),
            ("chacha20", 32),
            ("xchacha20", 32),
        ] {
            let c = Cipher::pick(name, "pw").expect("ok");
            assert_eq!(c.key_len(), len, "длина ключа {name}");
            assert!(
                format!("{c:?}").contains("<redacted>"),
                "ключ редуцирован {name}"
            );
        }
        let d = Cipher::dummy();
        assert_eq!(d.method(), Method::Dummy);
        assert_eq!(d.key_len(), 0);
    }

    /// Размеры соли/IV/ключа T1 (паритет salt_size формулы
    /// max(KeySize, 16)).
    #[test]
    fn salt_sizes_t1() {
        assert_eq!(AeadMethod::Aes128Gcm.salt_size(), 16);
        assert_eq!(AeadMethod::Aes192Gcm.salt_size(), 24);
        assert_eq!(AeadMethod::Aes256Gcm.salt_size(), 32);
        assert_eq!(AeadMethod::ChaCha20Poly1305.salt_size(), 32);
        assert_eq!(AeadMethod::XChaCha20Poly1305.salt_size(), 32);
    }

    /// Отложенные семейства T3 (решение владельца :5519-5522 —
    /// задокументированное расхождение) — fail-closed (строже
    /// mihomo; D-36 зафиксировано в модуль-доке).
    #[test]
    fn deferred_families_fail_closed() {
        for name in [
            // CCM ×3.
            "aes-128-ccm",
            "AEAD_AES_128_CCM",
            "aes-192-ccm",
            "AEAD_AES_256_CCM",
            // CHACHA8/XCHACHA8.
            "chacha8-ietf-poly1305",
            "AEAD_CHACHA8_POLY1305",
            "xchacha8-ietf-poly1305",
            "AEAD_XCHACHA8_POLY1305",
            // Прочие экзоты.
            "rabbit128-poly1305",
            "aes-128-gcm-siv",
            "aes-256-gcm-siv",
            "aegis-128l",
            "aegis-256",
            "aez-384",
            "deoxys-ii-256-128",
            "lea-128-gcm",
            "lea-192-gcm",
            "lea-256-gcm",
            "ascon128",
            "ascon128a",
            // Неизвестное/пустое.
            "unknown-cipher",
            "",
        ] {
            let err = Cipher::pick(name, "pw").unwrap_err();
            assert!(
                matches!(err, Error::CipherNotSupported(_)),
                "{name} → CipherNotSupported"
            );
        }
    }

    fn hex(bytes: &[u8]) -> String {
        bytes.iter().map(|b| format!("{b:02x}")).collect()
    }
}
