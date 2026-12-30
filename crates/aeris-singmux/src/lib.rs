//! Aeris sing-mux client wrapper (C8, срез 12-41).
//!
//! # Parity target
//!
//! mihomo `adapter/parser.go:234-248` @ `af0c8cd6` (обёртка
//! `SingMux` над исходящим адаптером при `smux.enabled`) +
//! `metacubex/sing-mux@v0.3.12` (клиент: пул сессий, переговоры,
//! протоколы `smux`/`yamux`/`h2mux`, паддинг, brutal-обмен).
//! Clean-room порт ([D-26]): код НЕ копируется; спеки взяты из
//! закреплённых ревизий (см. модули).
//!
//! # Topology (эталон)
//!
//! underlying-соединение ноды (протокол ноды, например VLESS/SS)
//! ведётся на PLACEHOLDER-адрес `sp.mux.sing-box.arpa:444`
//! (`sing-mux/client.go:27-30`); РЕАЛЬНАЯ цель каждого запроса едет
//! внутри мультиплекс-стрима (`StreamRequest` — адрес+порт,
//! `sing-mux/protocol.go:110-158`). Пир должен понимать sing-mux
//! (серверы sing-box ≥ 1.3-beta9 / mihomo — комментарий эталона
//! `docs/config.yaml:495`); против обычного пира поведение как у
//! эталона (запрос placeholder-адреса).
//!
//! # Architecture
//!
//! - [`protocol`]: константы протоколов/версий, грамматика
//!   переговорного заголовка, `StreamRequest`/`StreamResponse`,
//!   адресный кодек (семейства 0x01/0x03/0x04 + u8-длина домена,
//!   VString = LEB128-длина);
//! - [`negotiation`]: префикс переговорного заголовка к ПЕРВОЙ
//!   записи сессии (`protocolConn`-паритет);
//! - [`padding`]: паддинг ПЕРВЫХ 16 кадров (`kFirstPaddings`);
//! - [`session`]: абстракция сессии (открыть/число стримов/закрыть);
//! - [`smux`]: протокол smux v1 (заголовок 8B LE, сессионный бакет
//!   4 MiB, keepalive ОТКЛЮЧЁН — профиль эталона);
//! - [`yamux`]: протокол yamux (12B BE-заголовок, окна 256 KB/16 MB,
//!   FIN-полузакрытие — паритет форка metacubex/yamux);
//! - [`h2mux`]: протокол h2mux (HTTP/2 CONNECT поверх сессии);
//! - [`pool`]: клиент-пул (паритет `Client`/`offer`: выбор сессии,
//!   порог `min_streams`, `max_connections`/`max_streams`,
//!   ретрай ×2, brutal-обмен).
//!
//! # Security notes
//!
//! - `#![forbid(unsafe_code)]`;
//! - значения конфига — ТОЧНО паритет эталона (DefaultConfig
//!   профилей `smuxConfig()`/`yaMuxConfig()`); отклонения — только
//!   задокументированные в модулях;
//! - диагностика без значений профиля (дисциплина DIAGNOSTICS).

#![forbid(unsafe_code)]

pub mod h2mux;
pub mod negotiation;
pub mod padding;
pub mod pool;
pub mod protocol;
pub mod session;
pub mod smux;
pub mod yamux;

#[cfg(test)]
mod tests;

pub use h2mux::H2MuxSession;
pub use negotiation::NegotiatedStream;
pub use padding::PaddedStream;
pub use pool::{BrutalOptions, Client, ClientOptions};
pub use protocol::{
    Address, PROTOCOL_H2MUX, PROTOCOL_SMUX, PROTOCOL_YAMUX, Protocol, Request, StreamRequest,
    StreamResponse, VERSION0, VERSION1,
};
pub use session::{BoxedStream, Session, Stream};
pub use smux::SmuxSession;
pub use yamux::YamuxSession;
