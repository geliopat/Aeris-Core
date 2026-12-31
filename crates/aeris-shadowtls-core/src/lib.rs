//! Shadow-tls клиентский протокольный слой (A7-3 `shadow-tls-opts`) —
//! чистая комната mihomo `transport/shadowtls` @ `af0c8cd6`
//! (`protocol.go` + `client.go` + `v2.go` прочитаны полностью; серверная
//! половина `server.go`/`copyUntilHandshakeFinishedV2` — вне клиентского
//! скоупа).
//!
//! # Скоуп (дизайн A7-3)
//!
//! * **v1** — passthrough-рукопожатие: TLS-хендшейк с принудительным
//!   `MaxVersion = TLS 1.2` (оркл `NewShadowTLS` client.go:152,164-166:
//!   `MinVersion = TLS 1.2` + v1 → `MaxVersion = TLS 1.2`). Клиентская
//!   сторона пароль НЕ использует и фрейминга не делает
//!   (`DialContextConn` case 1, client.go:101-106): обёртка — сам TLS-
//!   конфиг, строгая версия строится вызывающей стороной
//!   (`aeris_tls::system_client_config_tls12`). Крейт экспонирует лишь
//!   маркер [`Version::V1`].
//! * **v2** — рукопожатие через [`HashTee`] (TeeReader → HMAC-SHA1
//!   по ВСЕМ прочитанным байтам, паритет `newHashReadConn`
//!   v2.go:25-37; `Sum()[:8]` — префикс первой записи, v2.go:35-37);
//!   после рукопожатия стрим становится [`V2Stream`]: app-data фрейминг
//!   (тип 23, версия 3.3, чанки ≤ 16384 — паритет `shadowConn`
//!   v2.go:81-154) + ПЕРВАЯ запись = 8-байтный HMAC-префикс,
//!   участвующий в чанкинге вместе с(payload) (паритет
//!   `clientConn.Write` v2.go:166-180).
//! * **v3 — ОТЛОЖЕН** (форк-ворк-айтем, та же очередь, что jls):
//!   требуются хук генерации session-id и захват raw ServerHello —
//!   форк (`ClientHelloInput::new`, `third_party/rustls/src/client/
//!   hs.rs:80-140`) хуков не экспонирует (random/session-id —
//!   `provider.secure_random`), клиентская логика (`streamWrapper` /
//!   `verifiedConn`, v3.go ~200 строк) зависит от этих хуков; объём
//!   правки поверхности форка — за эвристикой дизайна A7-3 (≤30 строк)
//!   и за утверждённой границей D-33. `version: 3` — fail-closed
//!   `Unsupported` на разборе (строже mihomo, D-36 честная фиксация).
//!
//! # Паритет и асинхронные адаптации
//!
//! * Go `bufio.Reader(16 KiB)` поверх TeeReader — наш [`HashTee`]
//!   хеширует по кускам `poll_read`: HMAC — поточный хеш, суммарное
//!   значение от фрагментации чанков НЕ зависит (байт-в-байт паритет).
//! * Go синхронный `Write` (каждая запись — полный `WriteTo`) ↔
//!   [`V2Stream`] асинхронная машина состояний: отфреймингованные
//!   байты удерживаются в `out_buf` до полного выталкивания
//!   (бэкпрешин через `Pending`; НОВЫЙ вход фреймингуется только при
//!   пустом `out_buf` — порядок wire-потока сохранён).
//! * EOF-маппинг (прецедент `aeris_shadowsocks_core::SsStream`):
//!   чистый EOF — `Ready(Ok)` с 0 заполненных; обрыв внутри заголовка
//!   записи — `UnexpectedEof` (паритет `io.ReadFull`).
//! * Zero-длина запись при ЧТЕНИИ — пропускается (Go возвращает
//!   `(0, nil)` — у асинхронного вызывающего нет такого сигнала без
//!   фальшивого EOF; пропуск сохраняет поток данных).
//! * Ошибки записи внутреннего стрима: Go возвращает частичный счёт
//!   `(total - len(p), err)`; наш канал — `io::Error` (токio-контракт);
//!   состояние `out_buf` сохраняется (последующая запись продолжает
//!   выталкивание — порядок wire не нарушается).
//!
//! # Зависимости
//!
//! Ноль новых внешних узлов графа: `aws-lc-rs` (HMAC-SHA1 —
//! `HMAC_SHA1_FOR_LEGACY_USE_ONLY`, легаси-исключение ОСОЗНАННО:
//! паритет протокола, не рекомендация) + `tokio` io-поверхность.
//! Новый узел графа — сам крейт (член воркспейса).
//!
//! # Секреты
//!
//! Пароль — ключ HMAC (СЕКРЕТ): [`Spec`]'s Debug редуцирует его
//! (AGENTS §2); ошибки не содержат пароль.

#![forbid(unsafe_code)] // M-06: крейт unsafe-free
mod hash_tee;
mod v2_stream;

pub use hash_tee::HashTee;
pub use v2_stream::V2Stream;

/// Версия протокола (оркл `checkVersion` 1..3, client.go:199-204;
/// скоуп A7-3 — 1..2, v3 отложен с записью — модуль-док).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Version {
    /// v1: passthrough-хендшейк, TLS 1.2 only (пароль не используется).
    V1,
    /// v2: tee-хеш рукопожатия + app-data фрейминг.
    V2,
}

/// Конфигурация узла `shadow-tls-opts` (разбор JSON — на стороне
/// вызывающего: маппинг семантики оркл `ShadowTLSOptions.Parse`,
/// trojan.go @ `af0c8cd6`:313-316 + adapter/outbound/shadowtls.go).
#[derive(Clone)]
pub struct Spec {
    /// Версия протокола.
    pub version: Version,
    /// Ключ HMAC (v2). v1 — не используется (паритет `DialContextConn`
    /// case 1: пароль в клиентском пути v1 отсутствует), но хранится
    /// (форма конфига оркл `Config { Password, Version }`).
    /// СЕКРЕТ — Debug редуцирует.
    password: String,
}

impl Spec {
    /// Новая спецификация.
    pub fn new(version: Version, password: impl Into<String>) -> Self {
        Self {
            version,
            password: password.into(),
        }
    }

    /// Ключ HMAC (v2); v1 — не используется (паритет формы конфига).
    pub fn password(&self) -> &str {
        &self.password
    }
}

impl std::fmt::Debug for Spec {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        // Redacted: пароль — секретный материал (AGENTS §2).
        f.debug_struct("Spec")
            .field("version", &self.version)
            .field("password", &"<redacted>")
            .finish()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Debug-редкция пароля (СЕКРЕТ — AGENTS §2; дисциплина
    /// `aeris_shadowsocks_core::Cipher` прецедент).
    #[test]
    fn spec_debug_redacts_password() {
        let spec = Spec::new(Version::V2, "super-secret-pw");
        let dbg = format!("{spec:?}");
        assert!(dbg.contains("<redacted>"), "{dbg}");
        assert!(!dbg.contains("super-secret-pw"), "{dbg}");
        assert!(dbg.contains("V2"), "{dbg}");
        // Доступ к значению сохраняется (не редуцируется API).
        assert_eq!(spec.password(), "super-secret-pw");
        assert_eq!(spec.version, Version::V2);
    }
}
