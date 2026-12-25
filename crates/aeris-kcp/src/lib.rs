//! mKCP transport — Mihomo `network: mkcp`/`kcp` (PROTO-02, P2 срез K).
//!
//! # Provenance (D-26)
//!
//! Clean-room порт mihomo `transport/mkcp` @ `af0c8cd6` (v1.19.35; GPL-3.0 —
//! код не переносится, только семантика wire-протокола и параметров; AGENTS
//! §2). Формат сегментов KCP идентичен у mihomo / Xray / v2ray (наследие
//! v2ray `transport/internet/kcp`): те же команды, смещения, 18-байтовый
//! data-overhead. Обёртка пакета mihomo: `[header][nonce][sealed]` — каждый
//! сегмент сегается отдельно и уходит в свой UDP-датаграмму
//! (`packet.go writeSegment`).
//!
//! # Wire-контракт (оркл)
//!
//! * **Сегменты** (`segment.go`): общие 4 байта `conv u16 BE | cmd u8 |
//!   option u8`; DATA (cmd=1): `timestamp u32 | number u32 | sendingNext
//!   u32 | payloadLen u16 | payload` (overhead 18); ACK (cmd=0):
//!   `receivingWindow u32 | receivingNext u32 | timestamp u32 | count u8 |
//!   numbers u32×N` (17+4N); CmdOnly (cmd=2 TERMINATE / 3 PING):
//!   `sendingNext u32 | receivingNext u32 | peerRTO u32` (16); option
//!   `segmentOptionClose = 1`.
//! * **Обёртка** (`auth.go`/`config.go`/`header.go`/`packet.go`):
//!   - `seed == ""` → simpleAuth (наследие v2ray): `[fnv1a32 BE над
//!     len+payload][len u16 BE][payload]`, затем XOR-обфускация
//!     `x[i] ^= x[i-4]` вперёд (отправка) / назад (приём) с паддингом до
//!     кратности 4 (на проводе — без паддинга); overhead 6, nonce 0.
//!   - `seed != ""` → AES-128-GCM: ключ = `sha256(seed)[:16]`, 12-байтовый
//!     случайный nonce перед шифротекстом; overhead 16.
//!   - Заголовки (`header`): `none/noop/""` → 0 байт; `srtp` → 4 байта
//!     (`0xb5e8` + инкрементный number); `utp` → 4 байта (connectionID +
//!     версия 1 + extension 0); `wechat-video/wechat` → 13 байт
//!     (`a1 08` + инкрементный sn + константы); `dtls` → 13 байт
//!     (`17 fe fd` + epoch + sequence + length); `wireguard` → 4 байта
//!     (`04 00 00 00`). Неизвестное имя → noop.
//! * **Соединение** (`conn.go`): KCP-машина состояний (Active /
//!   ReadyToClose / PeerClosed / Terminating / PeerTerminating /
//!   Terminated), rto=100 старт, minRtt=TTI, flush-цикл с периодом TTI,
//!   ping каждые 3000 мс, idle-закрытие 30000 мс, терминальные таймауты
//!   8000/4000/15000 мс, окна `up/downlinkCapacity` (формулы
//!   `sendingInFlightSize`/`receivingInFlightSize` — целочисленное
//!   деление Go), `mss = mtu - overhead - 18` (мин 576).
//!
//! # Носители и интеграция
//!
//! mihomo подключает mkcp **только** к vmess-outbound (`adapter/outbound/
//! vmess.go dialContext`: `case "mkcp", "kcp"` → UDP-dial + `mkcp.Dial`;
//! у vless/trojan kcp-ветки нет — vless тихо падает в default TCP).
//! Aeris: носитель vmess; vless/trojan отклоняются на разборе (fail-closed,
//! прецедент среза H: отклонять, а не молча ухудшать). TLS mihomo
//! накладывает **сверх** mkcp-соединения (default-ветка `StreamConnContext`
//! → `streamTLSConn`) — композиция в `aeris-connect`: UDP → KCP → TLS.
//!
//! # Отклонения от оркл (документированы)
//!
//! * Дедлайны (`SetReadDeadline`/`SetWriteDeadline`) не реализуются:
//!   сессионный слой Aeris (tokio AsyncRead/AsyncWrite) дедлайнов не
//!   использует; внутренние таймеры машины состояний сохранены полностью.
//! * `Drop` инициирует close-handshake (идемпотентно, как явный
//!   `close()`); фоновые задачи живут до завершения разрыва
//!   (ограничено таймаутами оркл: худший случай ~53 с) — у оркл
//!   goroutine-и живут до terminate независимо от ссылок вызывающей
//!   стороны; Rust-задачи не могут течь бесконечно после Drop.
//! * CSPRNG (aws-lc-rs) вместо `math/rand` оркл для nonce/seed-значений/
//!   conversation-счётчика: сильнее, wire-семантика идентична (случайные
//!   16-битные начальные значения, инкрементные счётчики).
//! * Валидация конфигурации (слой `aeris-config`/`aeris-connect` +
//!   [`MkcpConfig::validate`]): `tti` 1..=1000 (оркл паникует
//!   делением на 0 при `1000/tti == 0`), `mtu` 21..=65535 (wire: длина
//!   payload — u16; Xray-сервер валидирует `>= 21`), буферы `>= mtu`
//!   (оркл зависает на нулевой ёмкости очереди) — Aeris отклоняет
//!   заведомо ломающие конфиг вместо рантайм-аварии оркл.
//!
//! `#![forbid(unsafe_code)]`; секреты (`seed`) не логируются и не
//! попадают в Debug-вывод диагностика-путей.

#![forbid(unsafe_code)]

pub mod auth;
pub mod config;
pub mod conn;
pub mod header;
pub mod packet;
pub mod segment;

pub use config::MkcpConfig;
pub use conn::MkcpStream;

/// Typed crate errors. Diagnostics carry field paths / static details
/// only — never secret material (`seed`).
#[derive(Debug)]
pub enum Error {
    /// Configuration invariant violated (fail-closed; see
    /// [`MkcpConfig::validate`] — значения, ломающие оркл-семантику).
    InvalidConfig(&'static str),
    /// CSPRNG failure (nonce / header seed / conversation counter).
    Csprng,
    /// Package authentication failure (simpleAuth FNV/length check or
    /// AES-128-GCM tag mismatch). The peer is unauthenticated or the
    /// datagram is corrupt — fail-closed (оркл `packetReader.read`
    /// молча отбрасывает такой датаграмм; Aeris отбрасывает с
    /// счётчиком, соединение не рвёт).
    Auth,
}

impl std::fmt::Display for Error {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::InvalidConfig(path) => write!(f, "mkcp config is invalid: {path}"),
            Self::Csprng => f.write_str("mkcp CSPRNG failure"),
            Self::Auth => f.write_str("mkcp package authentication failed"),
        }
    }
}

impl std::error::Error for Error {}

#[cfg(test)]
mod tests {
    use super::Error;

    #[test]
    fn display_messages_carry_no_secret_material() {
        // Display: путь поля / статический текст — seed никогда не
        // попадает в сообщение (контракт модуля).
        assert_eq!(
            Error::InvalidConfig("mkcp-opts.tti").to_string(),
            "mkcp config is invalid: mkcp-opts.tti"
        );
        assert_eq!(Error::Csprng.to_string(), "mkcp CSPRNG failure");
        assert_eq!(
            Error::Auth.to_string(),
            "mkcp package authentication failed"
        );
    }

    #[test]
    fn error_trait_object() {
        // Error: dyn-объект без паники (типизированные ошибки — AGENTS §4).
        let boxed: Box<dyn std::error::Error> = Box::new(Error::InvalidConfig("mkcp-opts.mtu"));
        assert_eq!(boxed.to_string(), "mkcp config is invalid: mkcp-opts.mtu");
    }
}
