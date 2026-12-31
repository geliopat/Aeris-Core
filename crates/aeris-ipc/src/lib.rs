//! Aeris native IPC/API v1 skeleton (contract D-27, `docs/IPC-CONTRACT.md`).
//!
//! This crate provides the typed contract, the MessagePack codec, the
//! two-lane event backpressure, and the Windows Named Pipe transport used by
//! the server, the client library and the mock client. Real VPN/DNS/DPI
//! modules land in later roadmap stages; methods for unimplemented modules
//! report an honest `ModuleUnavailable` rather than faking behaviour.

#![warn(unsafe_code)] // M-06: граница unsafe — только в boundary-модулях (allow там)
pub mod codec;
pub mod contract;
pub mod dispatch;
pub mod lanes;
pub mod runtime;

#[cfg(windows)]
pub mod client;
#[cfg(windows)]
pub mod core_channel;
#[cfg(windows)]
pub mod server;
#[cfg(windows)]
pub mod winpipe;

pub use contract::{
    CONTRACT_VERSION, Capability, ClientIdentity, ClientKind, ClientMessage, ErrorCode, HelloOk,
    HelloParams, HelloReject, IpcError, RunMode, SUPPORTED_CONTRACT_VERSIONS, ServerIdentity,
    ServerMessage,
};
