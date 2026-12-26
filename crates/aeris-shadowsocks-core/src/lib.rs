//! Shadowsocks classic stream layer (A7 `ss-opts` ядро; очередь A2 —
//! legacy-протокол): чистая комната mihomo `transport/shadowsocks`
//! @ `af0c8cd6` (`core/cipher.go` + `shadowaead/{cipher,stream}.go` +
//! `shadowstream/{cipher,stream,chacha20}.go`), прочитанных полностью
//! 26.12.
//!
//! # Surface (A7 phase: STREAM-only)
//!
//! * **KDF** ([`kdf`]): классическая SS-спека (MD5-цепь — паритет
//!   `core.Kdf`: `b += MD5(prev ‖ password)`, срез последних
//!   `MD5::output_size` байт на итерацию).
//! * **Реестр методов** ([`Method`] / [`Cipher::pick`]): UPPER +
//!   алiасы `PickCipher`-паритета. Семейства ТЕКУЩЕГО графа
//!   зависимостей (ноль новых узлов — DEPENDENCY-POLICY):
//!   * AEAD: `AEAD_AES_{128,192,256}_GCM` (+алiасы `AES-*-GCM`),
//!     `AEAD_CHACHA20_POLY1305` (+алiас `CHACHA20-IETF-POLY1305`);
//!   * стрим: `AES-{128,192,256}-CTR`, `CHACHA20-IETF` (12-байтный
//!     IETF-nonce);
//!   * `DUMMY` — инертный passthrough (паритет `PickCipher` "DUMMY").
//! * **Отложенные семейства** (очередь A2 + DEPENDENCY-POLICY ревью;
//!   fail-closed [`Error::CipherNotSupported`] — строгее mihomo,
//!   D-36 честная фиксация): `AEAD_AES_*_CCM` ×3 (нет `ccm`),
//!   `AEAD_XCHACHA20_POLY1305` / стрим `XCHACHA20` (нет
//!   `xsalsa20`/`salsa20`), `AEAD_{,X}CHACHA8_POLY1305` (нет
//!   metacubex/chacha-эквивалента), стрим `RC4-MD5` (нет `rc4`;
//!   RC4 — слабое легаси-звено), стрим `AES-*-CFB` ×3 (нет
//!   `cfb-mode`), стрим `CHACHA20` оригинальный 8-байтный nonce
//!   (нет эквивалента 64-битного счётчика).
//! * **AEAD-стрим-фрейминг** ([`aead_stream`]): паритет
//!   `shadowaead/stream.go` — соль (свободный направление:
//!   `SaltSize = max(KeySize, 16)`; subkey = HKDF-SHA1(psk, salt,
//!   info `ss-subkey`)), чанки ≤ `0x3FFF`, 2-байтный BE-длина
//!   префиксуется ОТДЕЛЬНЫМ AEAD-вызовом (LE-инкремент nonce между
//!   вызовами), пустая запись — snell-совместимый `Seal(0,0)`-чанк,
//!   ридер — [`Error::ZeroChunk`] на size == 0.
//! * **Стрим-фрейминг** ([`stream_cipher`]): паритет
//!   `shadowstream/stream.go` — IV первого write-направления
//!   (случайный, `IVSize`: CTR = 16 / CHACHA20-IETF = 12), затем
//!   чистый XOR-поток (буферизация 2048 — не wire-значима).
//! * **Асинхронная обёртка** ([`SsStream`]): ленивая инициализация
//!   направлений (первый write → соль/IV + шифр; первый read →
//!   соль/IV + дешифр), независимые стороны (паритет mihomo `Conn`).
//!
//! # Границы (D-26 / D-36)
//!
//! * PACKET-фрейминг (`shadowaead/packet.go`, `shadowstream/packet.go`)
//!   — очередь A2 (SS legacy), не A7: trojan `ss-opts`
//!   консумирует только `StreamConn` (mihomo `trojan.go:181-183`).
//! * HKDF-SHA1 — через `aws-lc-rs` (D-30: в графе; отдельный `sha1`/
//!   `hkdf` узел НЕ добавляется).
//! * CSPRNG — инъекция [`Rng`] (прецедент aeris-vmess chunk.rs):
//!   продакшн [`SystemRng`], юниты — детерминированный.
//! * Паритет по построению (полный Go-оркл прочитан построчно);
//!   байт-гейты — юниты реестра/KDF/фрейминга (структурные векторы,
//!   ручной трейс Go-семантики).

mod aead_stream;
mod hkdf;
mod ss_stream;
mod stream_cipher;

pub use ss_stream::SsStream;

// ---------------------------------------------------------------------------
// Errors
// ---------------------------------------------------------------------------

/// Ошибки SS-слоя. Сообщения — статические литералы + имена методов
/// (конфиг-поле, не секрет); ключи/соль/IV никогда не surfaced
/// (AGENTS §2).
#[derive(Debug)]
pub enum Error {
    /// Метод не поддержан (неизвестное имя ИЛИ семейство вне
    /// текущего графа — отложенные семейства: модуль-док).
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

/// AEAD-семейство реестра (текущий граф).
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
}

/// Стрим-семейство реестра (текущий граф).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum StreamMethod {
    /// `AES-128-CTR`.
    Aes128Ctr,
    /// `AES-192-CTR`.
    Aes192Ctr,
    /// `AES-256-CTR`.
    Aes256Ctr,
    /// `CHACHA20-IETF` (стрим, 12-байтный IETF nonce).
    ChaCha20Ietf,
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
        }
    }

    /// Паритет `shadowaead` metaCipher.SaltSize: `max(KeySize, 16)`
    /// (AES-128-GCM → 16, AES-192-GCM → 24, AES-256-GCM /
    /// CHACHA20-POLY1305 → 32).
    #[must_use]
    pub fn salt_size(self) -> usize {
        let ks = self.key_size();
        if ks > 16 { ks } else { 16 }
    }
}

impl StreamMethod {
    /// Длина ключа семейства (байт).
    #[must_use]
    pub fn key_size(self) -> usize {
        match self {
            Self::Aes128Ctr => 16,
            Self::Aes192Ctr => 24,
            Self::Aes256Ctr => 32,
            Self::ChaCha20Ietf => 32,
        }
    }

    /// Паритет `shadowstream` Cipher.IVSize: CTR = BlockSize = 16,
    /// CHACHA20-IETF = 12 (chacha.INonceSize).
    #[must_use]
    pub fn iv_size(self) -> usize {
        match self {
            Self::Aes128Ctr | Self::Aes192Ctr | Self::Aes256Ctr => 16,
            Self::ChaCha20Ietf => 12,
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

    /// Паритет `PickCipher` алiас-маппинга + реестра. `None` —
    /// семейство вне текущего графа (отложенные семейства —
    /// модуль-док; вызывающая сторона транслирует в
    /// [`Error::CipherNotSupported`]).
    fn lookup(name_upper: &str) -> Option<Method> {
        // PickCipher switch (алiасы) @ core/cipher.go:95-118.
        let canonical = match name_upper {
            "CHACHA20-IETF-POLY1305" => "AEAD_CHACHA20_POLY1305",
            "AES-128-GCM" => "AEAD_AES_128_GCM",
            "AES-192-GCM" => "AEAD_AES_192_GCM",
            "AES-256-GCM" => "AEAD_AES_256_GCM",
            other => other,
        };
        // AEAD-реестр (текущий граф).
        let method = match canonical {
            "AEAD_AES_128_GCM" => Method::Aead(AeadMethod::Aes128Gcm),
            "AEAD_AES_192_GCM" => Method::Aead(AeadMethod::Aes192Gcm),
            "AEAD_AES_256_GCM" => Method::Aead(AeadMethod::Aes256Gcm),
            "AEAD_CHACHA20_POLY1305" => Method::Aead(AeadMethod::ChaCha20Poly1305),
            // Стрим-реестр (текущий граф).
            "AES-128-CTR" => Method::Stream(StreamMethod::Aes128Ctr),
            "AES-192-CTR" => Method::Stream(StreamMethod::Aes192Ctr),
            "AES-256-CTR" => Method::Stream(StreamMethod::Aes256Ctr),
            "CHACHA20-IETF" => Method::Stream(StreamMethod::ChaCha20Ietf),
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
    /// вне текущего графа (отложенные семейства — модуль-док: строгее
    /// mihomo, D-36).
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

    /// Реестр: UPPER + алiасы + семейства текущего графа.
    #[test]
    fn registry_aliases_and_families() {
        for (name, expect) in [
            ("aes-128-gcm", Method::Aead(AeadMethod::Aes128Gcm)),
            ("AES-128-GCM", Method::Aead(AeadMethod::Aes128Gcm)),
            ("AEAD_AES_128_GCM", Method::Aead(AeadMethod::Aes128Gcm)),
            ("aes-192-gcm", Method::Aead(AeadMethod::Aes192Gcm)),
            ("aes-256-gcm", Method::Aead(AeadMethod::Aes256Gcm)),
            (
                "chacha20-ietf-poly1305",
                Method::Aead(AeadMethod::ChaCha20Poly1305),
            ),
            (
                "AEAD_CHACHA20_POLY1305",
                Method::Aead(AeadMethod::ChaCha20Poly1305),
            ),
            ("aes-128-ctr", Method::Stream(StreamMethod::Aes128Ctr)),
            ("AES-256-CTR", Method::Stream(StreamMethod::Aes256Ctr)),
            ("chacha20-ietf", Method::Stream(StreamMethod::ChaCha20Ietf)),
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
            ("aes-128-ctr", 16),
            ("chacha20-ietf", 32),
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

    /// Отложенные семейства (вне текущего графа) — fail-closed
    /// (строже mihomo; D-36 задокументировано в модуль-доке).
    #[test]
    fn deferred_families_fail_closed() {
        for name in [
            "aes-128-ccm",
            "AEAD_AES_256_CCM",
            "xchacha20-ietf-poly1305",
            "AEAD_XCHACHA20_POLY1305",
            "chacha8-ietf-poly1305",
            "xchacha8-ietf-poly1305",
            "rc4-md5",
            "aes-128-cfb",
            "AES-256-CFB",
            "chacha20",
            "xchacha20",
            "rc4",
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
