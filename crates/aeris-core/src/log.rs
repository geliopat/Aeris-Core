//! The kernel log channel — the minimal OBS-01 subset (C.7e e-2;
//! decisions D-e6/D-e7, journal `plan_p3c.md`).
//!
//! Scope (the minimal core, NO new dependencies):
//! - typed records with the six levels `off/error/warn/info/debug/
//!   trace` (default `warn` — §89);
//! - a bounded in-memory buffer (default 8 MiB — §89) with a dropped
//!   message counter: the push is non-blocking, a full buffer drops
//!   the INCOMING record and counts it (drop-newest; keeping the
//!   oldest is the documented minimal policy — history/export/metrics
//!   are a separate OBS-01 slice);
//! - a redaction hook (AGENTS §2/§89 — secrets never reach the
//!   buffer): the channel applies it to every record BEFORE storage
//!   and sink delivery. M-05 (решение владельца 31.12): в проде хук
//!   установлен ВСЕГДА — [`Channel::new`] стартует со встроенного
//!   [`default_redact`] (маскировка секретных query-параметров URL и
//!   Bearer-токенов); `set_redactor` переопределяет или снимает его
//!   (тесты снимают через `reset`);
//! - an attach point for a future backend (GUI/IPC/file — stage 11):
//!   `set_sink` receives each record OUTSIDE the channel lock (the
//!   sink must serialize itself — the wintun.h:144-146 contract for
//!   concurrent producers applies to every sink consumer).
//!
//! The Wintun bridge (C.5d wiring point) is the single
//! `set_logger(Some(sink))` call in the tun composition:
//! [`install_wintun_bridge`] returns a guard whose `Drop` detaches
//! the callback (the completion discipline — wintun.dll must never
//! outlive the installation with a dangling callback).
//!
//! Determinism note (D-54 boundary): the channel is the CORE
//! RUNTIME, not the domain layer — it stamps records with the system
//! clock; the rips domain stays clock-injected and log-neutral.
//!
//! Backend choice (tracing or another) stays a candidate; the full
//! OBS-01 surface (file/hybrid/history/export/metrics) is a separate
//! slice (D-e6).

use std::collections::VecDeque;
use std::sync::{Arc, Mutex, OnceLock};
use std::time::{SystemTime, UNIX_EPOCH};

use aeris_wintun::{WintunLibrary, WintunLoggerLevel, decode_logger_message};

/// A log level, ordered from most to least severe; [`Level::Off`]
/// disables the channel entirely (§89 levels).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord)]
pub enum Level {
    /// Everything off (no record is stored or delivered).
    Off,
    /// Failures and error states.
    Error,
    /// Warnings (the DEFAULT level — §89).
    #[default]
    Warn,
    /// Informational milestones.
    Info,
    /// Debug detail.
    Debug,
    /// Tracing detail.
    Trace,
}

impl Level {
    /// Whether a record at `message` passes the `self` filter.
    fn enabled(self, message: Level) -> bool {
        self != Self::Off && message <= self
    }
}

/// One buffered log record (post-redaction).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LogRecord {
    /// The record level.
    pub level: Level,
    /// The wall-clock stamp in nanoseconds since the UNIX epoch
    /// (the runtime clock — the domain layer stays injected).
    pub ns: u64,
    /// The redacted message text.
    pub message: String,
}

/// The default buffer bound in bytes (§89: 8 MiB).
const DEFAULT_CAPACITY_BYTES: usize = 8 * 1024 * 1024;

/// The per-record bookkeeping overhead in bytes (the record struct +
/// the level/stamp fields; the message length is counted as-is).
const RECORD_OVERHEAD_BYTES: usize = 64;

/// The redaction hook signature: maps a raw message to the stored
/// form (AGENTS §2/§89 — secrets never reach the buffer).
pub type Redactor = dyn Fn(&str) -> String + Send + Sync;

/// The backend attach-point signature: receives each record outside
/// the channel lock; the sink serializes itself (wintun.h:144-146
/// contract for concurrent producers).
pub type Sink = dyn Fn(&LogRecord) + Send + Sync;

/// The channel state (one global instance; the runtime owns it —
/// D-e7).
struct Channel {
    level: Level,
    capacity: usize,
    used: usize,
    buffer: VecDeque<LogRecord>,
    dropped: u64,
    redact: Option<Box<Redactor>>,
    /// Shared so `log` can deliver OUTSIDE the lock (the clone is
    /// cheap; the sink itself serializes its own consumers).
    sink: Option<Arc<Sink>>,
}

impl Channel {
    fn new() -> Self {
        Self {
            level: Level::default(),
            capacity: DEFAULT_CAPACITY_BYTES,
            used: 0,
            buffer: VecDeque::new(),
            dropped: 0,
            // M-05 (решение владельца 31.12): встроенный редатор —
            // дефолт ПРОДАКШН-пути; продакшн никогда не стартует без
            // хука. Тесты снимают его через `set_redactor(None)`.
            redact: Some(Box::new(default_redact)),
            sink: None,
        }
    }
}

/// Имена query-параметров URL, считающиеся секретными (регистр
/// незначим): значения маскируются встроенным редатором (M-05;
/// AGENTS §2 — «не логировать … полные URL подписок без защиты»).
const SECRET_QUERY_KEYS: &[&str] = &[
    "token",
    "key",
    "password",
    "passwd",
    "secret",
    "auth",
    "api_key",
    "apikey",
    "access_token",
    "uuid",
    "sid",
    "subscription",
    "sub",
];

/// Встроенный редатор продакшн-канала (M-05): детерминированный
/// сканер БЕЗ новых зависимостей —
/// 1. URL с query: значения секретных параметров (
///    [`SECRET_QUERY_KEYS`]) заменяются на `[REDACTED]`;
/// 2. `Bearer <token>`: токен заменяется на `[REDACTED]`.
///
/// Прочий текст не изменяется (детерминизм D-54: один и тот же вход —
/// один и тот же выход; часовая слепота не нарушается).
pub fn default_redact(message: &str) -> String {
    let mut out = String::with_capacity(message.len());
    let bytes = message.as_bytes();
    let mut i = 0usize;
    while i < bytes.len() {
        // Bearer <token> → Bearer [REDACTED]
        if message[i..].starts_with("Bearer ") {
            out.push_str("Bearer [REDACTED]");
            i += "Bearer ".len();
            while i < bytes.len() && bytes[i] != b' ' && bytes[i] != b'\n' && bytes[i] != b'\r' {
                i += 1;
            }
            continue;
        }
        // Начало URL: ищем "://" и обрабатываем query-часть.
        if message[i..].starts_with("://") {
            // AUD-T6-06: конец URL — ПЕРВЫЙ разделитель ВПЕРЁД
            // (пробел/конец/кавычка), а не «до конца сообщения с
            // обратным тримом хвоста»: старый скан брал весь
            // остаток одним URL — второй URL в сообщении попадал в
            // значение query первого (`?token=…` второго читалось
            // как часть значения `?q=…` первого и оставался в
            // строке — секрет не маскировался).
            let start = i;
            let mut end = i + "://".len();
            while end < bytes.len() && !matches!(bytes[end], b' ' | b'\n' | b'\r' | b'"' | b'\'') {
                end += 1;
            }
            // Закрывающие скобки — тот же класс хвостовых
            // разделителей, что и в старом скане.
            while end > start + "://".len() && bytes[end - 1] == b')' {
                end -= 1;
            }
            let url = &message[start..end];
            out.push_str(&redact_url_query(url));
            i = end;
            continue;
        }
        // Копирование вне маскируемых зон: ASCII — байт-в-байт;
        // не-ASCII — ЦЕЛИКОМ UTF-8-символ (скан по байтам не должен
        // фрагментировать многобайтовые последовательности).
        if bytes[i] < 0x80 {
            out.push(bytes[i] as char);
            i += 1;
        } else {
            let start = i;
            let mut end = i + 1;
            while end < bytes.len() && bytes[end] & 0xC0 == 0x80 {
                end += 1;
            }
            out.push_str(&message[start..end]);
            i = end;
        }
    }
    out
}

/// Маскировка секретных query-параметров одного URL.
fn redact_url_query(url: &str) -> String {
    let Some(qpos) = url.find('?') else {
        return url.to_string();
    };
    // base — до '?' НЕ включая; query — после '?' (сам '?' — разделитель).
    let base = &url[..qpos];
    let query = &url[qpos + 1..];
    let mut out = String::with_capacity(url.len());
    out.push_str(base);
    out.push('?');
    for (idx, pair) in query.split('&').enumerate() {
        if idx > 0 {
            out.push('&');
        }
        match pair.split_once('=') {
            Some((key, _value))
                if SECRET_QUERY_KEYS.contains(&key.to_ascii_lowercase().as_str()) =>
            {
                out.push_str(key);
                out.push_str("=[REDACTED]");
            }
            _ => out.push_str(pair),
        }
    }
    out
}

static CHANNEL: OnceLock<Mutex<Channel>> = OnceLock::new();

fn channel() -> &'static Mutex<Channel> {
    CHANNEL.get_or_init(|| Mutex::new(Channel::new()))
}

/// The channel statistics (buffered records, buffered bytes, dropped
/// messages — the overflow counter of the bounded buffer).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Stats {
    /// Records currently buffered.
    pub buffered: usize,
    /// Bytes currently held by the buffer.
    pub used_bytes: usize,
    /// Messages dropped because the buffer was full.
    pub dropped: u64,
}

/// Set the channel level (default [`Level::Warn`]).
pub fn set_level(level: Level) {
    channel().lock().expect("log channel lock").level = level;
}

/// The current channel level.
#[must_use]
pub fn level() -> Level {
    channel().lock().expect("log channel lock").level
}

/// Log one record: filter by level, apply the redaction hook, push
/// into the bounded buffer (drop-newest + counter on overflow), then
/// deliver to the attached sink OUTSIDE the lock.
pub fn log(level: Level, message: &str) {
    // The record and the sink handle are taken under the lock; the
    // sink runs outside it (a sink that logs would deadlock under a
    // held lock).
    let (record, sink) = {
        let mut ch = channel().lock().expect("log channel lock");
        if !ch.level.enabled(level) {
            return;
        }
        let text = match &ch.redact {
            Some(redact) => redact(message),
            None => message.to_string(),
        };
        let size = text.len() + RECORD_OVERHEAD_BYTES;
        if ch.used + size > ch.capacity {
            // Non-blocking try-push on a full buffer: the incoming
            // record drops and counts (the documented minimal policy).
            ch.dropped = ch.dropped.saturating_add(1);
            return;
        }
        let ns = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_nanos() as u64)
            .unwrap_or(0);
        let record = LogRecord {
            level,
            ns,
            message: text,
        };
        ch.used += size;
        ch.buffer.push_back(record.clone());
        (record, ch.sink.clone())
    };
    if let Some(sink) = sink {
        sink(&record);
    }
}

/// The channel statistics.
#[must_use]
pub fn stats() -> Stats {
    let ch = channel().lock().expect("log channel lock");
    Stats {
        buffered: ch.buffer.len(),
        used_bytes: ch.used,
        dropped: ch.dropped,
    }
}

/// Take the buffered records out (the future backend's read point;
/// tests use it to assert the stored form).
#[must_use]
pub fn drain() -> Vec<LogRecord> {
    let mut ch = channel().lock().expect("log channel lock");
    ch.used = 0;
    ch.buffer.drain(..).collect()
}

/// Install (or with `None`, remove) the redaction hook.
pub fn set_redactor(redact: Option<Box<Redactor>>) {
    channel().lock().expect("log channel lock").redact = redact;
}

/// Install (or with `None`, remove) the backend sink.
pub fn set_sink(sink: Option<Box<Sink>>) {
    channel().lock().expect("log channel lock").sink = sink.map(Arc::from);
}

// ==================== the Wintun bridge (C.5d wiring point) ========

/// The bridge callback: routes wintun.dll driver logs into the kernel
/// channel. A plain `extern "system"` fn — wintun.h carries NO context
/// pointer, so the channel global is the only legal sink. The driver
/// timestamp (FILETIME 100 ns intervals) is intentionally ignored: the
/// channel stamps records with its own clock.
extern "system" fn wintun_log_bridge(
    level: WintunLoggerLevel,
    _timestamp_100ns: u64,
    message: *const u16,
) {
    // The decode helper is bounded and null-guarded (the pinned
    // wintun.h contract guarantees the pointer for the callback's
    // duration); the level map is total (wintun.h 0/1/2).
    let text = decode_logger_message(message);
    let mapped = match level {
        WintunLoggerLevel::Info => Level::Info,
        WintunLoggerLevel::Warn => Level::Warn,
        WintunLoggerLevel::Error => Level::Error,
    };
    log(mapped, &text);
}

/// A RAII guard: the callback stays installed for the guard's life;
/// `Drop` detaches it (the completion discipline — the tun composition
/// holds the guard for the whole run, every exit path detaches). The
/// borrow keeps the library alive for the guard's life (declared
/// after it in the composition scope, so the guard drops first).
pub struct WintunLogBridge<'a> {
    library: &'a WintunLibrary,
}

impl Drop for WintunLogBridge<'_> {
    fn drop(&mut self) {
        // Detach BEFORE the library goes away: wintun.dll must never
        // outlive the installation with a live callback.
        self.library.set_logger(None);
    }
}

/// Install the Wintun bridge: the single `set_logger(Some(sink))`
/// call in the tun composition. The returned guard detaches the
/// callback on drop (every exit path of the composition).
pub fn install_wintun_bridge(library: &WintunLibrary) -> WintunLogBridge<'_> {
    library.set_logger(Some(wintun_log_bridge));
    WintunLogBridge { library }
}

/// Test-only serialization guard for the shared channel global:
/// EVERY test that touches the channel (level, emit, drain — in this
/// module OR in consumer modules like `zapret_outbound`) takes this
/// guard, so concurrent tests cannot interleave their records. The
/// lock is shared on purpose: one channel global, one discipline.
///
/// The guard serializes CONCURRENCY only — it does NOT restore state
/// between tests. EVERY test that mutates the channel (level, sink,
/// redactor, capacity) MUST restore the default before returning, or
/// the next SEQUENTIAL consumer inherits the mutation (a leaked
/// re-logging sink would add records to the consumer's count — the
/// 10g-4а gate caught exactly that class).
#[cfg(test)]
pub(crate) fn test_guard() -> std::sync::MutexGuard<'static, ()> {
    static TEST_LOCK: std::sync::Mutex<()> = std::sync::Mutex::new(());
    match TEST_LOCK.lock() {
        Ok(guard) => guard,
        Err(poisoned) => poisoned.into_inner(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn guard() -> std::sync::MutexGuard<'static, ()> {
        super::test_guard()
    }

    fn reset() {
        set_level(Level::default());
        set_redactor(None);
        set_sink(None);
        let _ = drain();
        // Overflow counter: push past a tiny capacity to observe it,
        // then clear (the counter itself only grows — tests assert
        // deltas).
    }

    #[test]
    fn the_default_level_is_warn_and_off_disables() {
        let _g = guard();
        reset();
        assert_eq!(level(), Level::Warn, "§89 default");
        log(Level::Error, "kept");
        log(Level::Info, "filtered");
        log(Level::Debug, "filtered");
        let records = drain();
        assert_eq!(records.len(), 1);
        assert_eq!(records[0].message, "kept");
        // Off disables everything.
        set_level(Level::Off);
        log(Level::Error, "silenced");
        assert!(drain().is_empty());
        // Restore: an Off level must NOT leak into the next consumer
        // (it would silently drop that consumer's records).
        set_level(Level::default());
    }

    #[test]
    fn the_level_filter_orders_the_records() {
        let _g = guard();
        reset();
        set_level(Level::Debug);
        for lvl in [Level::Error, Level::Warn, Level::Info, Level::Debug] {
            log(lvl, "x");
        }
        log(Level::Trace, "x");
        let records = drain();
        assert_eq!(records.len(), 4, "trace stays below debug");
        // Restore: the widened level must NOT leak into the next test.
        set_level(Level::default());
    }

    #[test]
    fn the_bounded_buffer_drops_and_counts() {
        let _g = guard();
        reset();
        // The default bound is 8 MiB (§89); shrink it for the test.
        channel().lock().expect("lock").capacity = 256;
        let before = stats().dropped;
        // Each record: message + 64 overhead; ~3 records fit.
        for _ in 0..10 {
            log(Level::Error, "0123456789");
        }
        let st = stats();
        assert!(st.dropped > before, "the overflow counts");
        assert!(st.used_bytes <= 256, "the bound holds");
        // Restore the default bound.
        channel().lock().expect("lock").capacity = DEFAULT_CAPACITY_BYTES;
        let _ = drain();
    }

    #[test]
    fn the_redaction_hook_maps_the_message_before_storage() {
        let _g = guard();
        reset();
        set_redactor(Some(Box::new(|msg: &str| {
            msg.replace("secret-token", "[REDACTED]")
        })));
        log(Level::Error, "connection failed: secret-token leaked");
        let records = drain();
        assert_eq!(records[0].message, "connection failed: [REDACTED] leaked");
        // Restore: the hook must NOT leak into the next consumer.
        set_redactor(None);
    }

    #[test]
    fn the_sink_receives_records_outside_the_lock() {
        let _g = guard();
        reset();
        // The sink-side record is Info: open the filter so it lands.
        set_level(Level::Info);
        // A sink that logs again must NOT deadlock (the record runs
        // outside the channel lock).
        set_sink(Some(Box::new(|record: &LogRecord| {
            if record.level == Level::Error {
                log(Level::Info, "sink-side note");
            }
        })));
        log(Level::Error, "trigger");
        let records = drain();
        assert_eq!(records.len(), 2, "the trigger + the sink-side record");
        assert_eq!(records[1].message, "sink-side note");
        // Restore: a RE-LOGGING sink must NOT leak into the next
        // consumer — it would add records to that consumer's count
        // (the 10g-4а gate failure: the zapret_outbound channel test
        // saw 3 records instead of its own 2).
        set_sink(None);
        set_level(Level::default());
    }

    #[test]
    fn the_wintun_bridge_maps_levels_and_decodes_the_message() {
        let _g = guard();
        reset();
        set_level(Level::Trace);
        // A NUL-terminated wide string, per the pinned contract.
        let text: Vec<u16> = "driver: adapter opened\0".encode_utf16().collect();
        wintun_log_bridge(WintunLoggerLevel::Warn, 0, text.as_ptr());
        // NULL decodes defensively to the empty string.
        wintun_log_bridge(WintunLoggerLevel::Error, 0, std::ptr::null());
        let records = drain();
        assert_eq!(records.len(), 2);
        assert_eq!(records[0].level, Level::Warn);
        assert_eq!(records[0].message, "driver: adapter opened");
        assert_eq!(records[1].level, Level::Error);
        assert_eq!(records[1].message, "");
        // Restore: the widened level must NOT leak into the next test.
        set_level(Level::default());
    }

    // -- M-05 (решение владельца 31.12): встроенный редатор --------

    #[test]
    fn the_default_redactor_masks_secret_query_params() {
        let redacted = default_redact("https://sub.example.com/download?token=abc123&name=plan");
        assert_eq!(
            redacted,
            "https://sub.example.com/download?token=[REDACTED]&name=plan"
        );
        // Регистр имени параметра не значим; UUID-пароль — тоже.
        let redacted = default_redact("https://x.y/a?UUID=39a2164f&Password=p");
        assert_eq!(
            redacted,
            "https://x.y/a?UUID=[REDACTED]&Password=[REDACTED]"
        );
        // URL без секретных параметров не изменяется.
        let plain = "https://example.com/path?a=1&b=2";
        assert_eq!(default_redact(plain), plain);
    }

    #[test]
    fn the_default_redactor_masks_bearer_tokens() {
        assert_eq!(
            default_redact("Authorization: Bearer eyJhbGciOiJIUzI1NiJ9 payload"),
            "Authorization: Bearer [REDACTED] payload"
        );
    }

    #[test]
    fn the_default_redactor_preserves_utf8_and_plain_text() {
        // Многобайтовый текст ВНЕ зон маскировки копируется целиком.
        let source = "подписка: https://sub.example.com/s?token=секрет&region=EU";
        let redacted = default_redact(source);
        assert_eq!(
            redacted,
            "подписка: https://sub.example.com/s?token=[REDACTED]&region=EU"
        );
        // Обычный текст не изменяется (детерминизм).
        let plain = "обычное сообщение 42";
        assert_eq!(default_redact(plain), plain);
    }

    #[test]
    fn the_default_redactor_masks_every_url_in_one_message() {
        // AUD-T6-06 (OBS-01): два URL в одном сообщении. Старый
        // скан брал остаток после первого `://` ОДНИМ URL:
        // `?token=…` второго попадал в значение параметра `q`
        // первого (несекретного) и оставался в строке.
        let redacted = default_redact("https://one.invalid/?q=1 https://two.invalid/?token=TWO");
        assert_eq!(
            redacted,
            "https://one.invalid/?q=1 https://two.invalid/?token=[REDACTED]"
        );
        // Скобки — хвостовой разделитель того же класса.
        let redacted = default_redact("(https://x.invalid/?token=SEC)");
        assert_eq!(redacted, "(https://x.invalid/?token=[REDACTED])");
        // Секретный параметр + хвостовой текст после URL.
        let redacted = default_redact("link: https://y.invalid/?key=K ok");
        assert_eq!(redacted, "link: https://y.invalid/?key=[REDACTED] ok");
    }
}
