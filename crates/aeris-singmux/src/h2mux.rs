//! Протокол `h2mux` (HTTP/2 CONNECT поверх сессии) — clean-room порт.
//!
//! # Parity target
//!
//! `metacubex/sing-mux@v0.3.12/h2mux.go` (клиент-сессия) +
//! `golang.org/x/net/http2@v0.35.0` (транспорт) + профиль эталона:
//! - ПРЕАМБУЛ сессии — ОДНИМ write при создании сессии (x/net
//!   `transport.go:896-900`, `newClientConn`): h2-префикс
//!   `PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n` (24B) + SETTINGS +
//!   WINDOW_UPDATE(0, 1GiB);
//! - SETTINGS клиента (`transport.go:884-891` + профиль эталона):
//!   ENABLE_PUSH=0, INITIAL_WINDOW_SIZE=4MiB
//!   (`transportDefaultStreamFlow`, `transport.go:48`),
//!   MAX_FRAME_SIZE=32768 (`buf.BufferSize` — `h2mux.go:180`
//!   `MaxReadFrameSize`), MAX_HEADER_LIST_SIZE=10MiB;
//! - WINDOW_UPDATE соединения = 1GiB (`transportDefaultConnFlow`,
//!   `transport.go:43`; `MaxUploadBufferPerConnection`);
//! - CONNECT-запрос КАЖДОГО стрима (`h2mux.go:200-233`, `Open`):
//!   HEADERS c `:authority`=`localhost` + `:method`=`CONNECT`
//!   (`h2mux.go:202-207`; для CONNECT `:scheme`/`:path` не шлются —
//!   RFC 8441), ID стрима — нечётные от 1 (RFC 7540; захват пробника:
//!   `stream=1`), flags END_HEADERS=0x4;
//! - ХЕНДШЕЙК 200: ожидание `:status 200` на каждый `open`
//!   (`h2mux.go:212-231`: RoundTrip + дедлайн `tcpTimeout` через
//!   `time.After`; не-200 — честная ошибка; молчание — отмена
//!   дедлайном);
//! - ДАННЫЕ: тело запроса/ответа — DATA-кадры (x/net); ПЕРВЫЙ DATA
//!   клиента несёт `StreamRequest`, ПЕРВЫЙ DATA сервера — байт
//!   статуса `StreamResponse` (`client_conn.go:49-70` Write,
//!   `:27-47` Read) — обёртка живёт НАД сессией (слой connect ноды —
//!   паритет `clientConn`), сессия — прозрачный транспорт (захват
//!   пробника: DATA = StreamRequest+payload одним кадром);
//! - ПОЛУЗАКРЫТИЕ: h2mux поддерживает CloseWrite → END_STREAM
//!   (`client.go:92-97`; `h2mux_conn.go:72-74`);
//! - ЗАКРЫТИЕ стрима: RST_STREAM (эталонный Close отменяет контекст
//!   запроса — `h2mux_conn.go:64-70`);
//! - СЕССИЯ: `NumStreams`=StreamsActive (`h2mux.go:239-241`),
//!   `IsClosed`=closed||Closed||Closing (`:253-258`),
//!   `CanTakeNewRequest` (`:260-262`), `Close`=clientConn.Close
//!   (`:243-251`);
//! - ТОЧНЫЕ БАЙТЫ пробника (двусторонний захват чистого пробника
//!   `h2cap`): преамбул = префикс + SETTINGS
//!   `000018040000000000000200000000000400400000000500008000000600a00000`
//!   и WINDOW_UPDATE `00000408000000000040000000`; DATA стрима (цель
//!   example.com:80 + `HELLO-WIRE-PROBE`) =
//!   `0000030b6578616d706c652e636f6d005048454c4c4f2d574952452d50524f4245`
//!   — байт-паритет тестов.
//!
//! # Отличия от эталона (задокументировано)
//!
//! 1. HPACK: энкодер — литералы с индексом имени из СТАТИЧЕСКОЙ
//!    таблицы, строки БЕЗ Huffman (валидный HPACK, интероп-
//!    безопасен; эталон строки Huffman-кодирует — байт-расхождение
//!    HEADERS-кадра ОСОЗНАННО, структурный паритет проверяется
//!    round-trip-декодом); декодер — статическая таблица RFC 7541
//!    (кросс-проверена: x/net `hpack/static_table.go` + крейт `h2`
//!    `hpack/decoder.rs:get_static`) + литералы; строки Huffman
//!    ПРОПУСКАЮТСЯ по длине-префиксу (не декодируются) — поле с
//!    Huffman-компонентом в результат не попадает; индексы
//!    динамической таблицы (> 61) — ошибка парсинга (таблица не
//!    ведётся). `:status 200` эталонного сервера — индекс 0x88
//!    (захват пробника) — хендшейк от ограничения не зависит.
//! 2. `user-agent` CONNECT-запроса НЕ шлётся (минимальный набор
//!    `:authority`+`:method` по формулировке задачи; эталонный x/net
//!    добавляет `user-agent: Go-http-client/2.0` — служебная строка
//!    Go-транспорта; HPACK-валидно, пир-сервер sing-mux её не читает).
//! 3. Хендшейк 200 — на каждый `open` (паритет поминутного
//!    RoundTrip `h2mux.go:220-231`); «ленивость» = преамбул сессии
//!    уходит при создании сессии, а CONNECT/200 — только при `open`.
//! 4. Очередь кадров записи — UNBOUNDED (прецедент smux-порта,
//!    отличие 4): `poll_write` принимает всю запись (нарезка по
//!    окнам/кадрам — writer-таск); memory-риск ограничен скоростью
//!    записи приложения.
//! 5. `Session::close` шлёт GOAWAY + EOF стримам, но НЕ обрывает
//!    underlying-соединение принудительно (прецедент smux-порта,
//!    отличие 2): in-flight данные досчитываются пиром.
//! 6. Кредиты приёма (WINDOW_UPDATE) возвращаются по ПОРОГУ (стрим:
//!    INITIAL_WINDOW_SIZE/2 = 2MiB; соединение: 512MiB) + при
//!    закрытии стрима; x/net батчит иначе — wire валиден.
//! 7. PING пира эхо-ится ACK-ом; периодический health-check PING
//!    эталона (`ReadIdleTimeout`=30s, `h2mux.go:179`) НЕ реализован —
//!    живость сессии определяется ошибками ввода-вывода, вытеснение
//!    закрытых сессий — пулом.
//! 8. Нарушение окон приёма (пир игнорирует наши бюджеты) и кадры
//!    больше MAX_FRAME_SIZE — смерть сессии (честно; x/net слал бы
//!    GOAWAY c кодом ошибки — локальный обрыв для клиента
//!    эквивалентен).
//! 9. STREAM-хендл: чтение после удалённого FIN — EOF (досчёт
//!    буфера); чтение после RST — ошибка ConnectionReset; запись
//!    после ЧУЖОГО FIN разрешена (полузакрытие h2 — паритет
//!    yamux-модуля крейта); DROP живого стрима — RST_STREAM
//!    (паритет отмены контекста эталона).

use std::collections::HashMap;
use std::io;
use std::pin::Pin;
use std::sync::atomic::{AtomicBool, AtomicI64, AtomicU32, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::task::{Context, Poll};
use std::time::Duration;

use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadBuf};
use tokio::sync::{Notify, mpsc, oneshot};

use crate::session::{BoxStreamFuture, Session, Stream};

/// h2-префикс клиента (RFC 7540; x/net `clientPreface`).
const PREFACE: &[u8] = b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n";

// Типы кадров (RFC 7540).
/// DATA.
const FRAME_DATA: u8 = 0;
/// HEADERS.
const FRAME_HEADERS: u8 = 1;
/// RST_STREAM.
const FRAME_RST_STREAM: u8 = 3;
/// SETTINGS.
const FRAME_SETTINGS: u8 = 4;
/// PUSH_PROMISE — только для проверки FLAG_PRIORITY (push отключён).
const FRAME_PUSH_PROMISE: u8 = 5;
/// PING.
const FRAME_PING: u8 = 6;
/// GOAWAY.
const FRAME_GOAWAY: u8 = 7;
/// WINDOW_UPDATE.
const FRAME_WINDOW_UPDATE: u8 = 8;
/// CONTINUATION.
const FRAME_CONTINUATION: u8 = 9;

// Флаги кадров (RFC 7540).
/// END_STREAM / ACK (SETTINGS, PING).
const FLAG_END_STREAM: u8 = 0x1;
/// ACK (дубль-имя для читаемости веток PING/SETTINGS).
const FLAG_ACK: u8 = 0x1;
/// END_HEADERS.
const FLAG_END_HEADERS: u8 = 0x4;
/// PADDED.
const FLAG_PADDED: u8 = 0x8;
/// PRIORITY.
const FLAG_PRIORITY: u8 = 0x20;

/// INITIAL_WINDOW_SIZE клиента — паритет `transportDefaultStreamFlow`
/// (`transport.go:48`: 4<<20): наше окно приёма стрима.
const INITIAL_WINDOW_SIZE: i64 = 4 * 1024 * 1024;
/// MAX_FRAME_SIZE, который мы принимаем, — паритет `buf.BufferSize`
/// (32768; `h2mux.go:180` `MaxReadFrameSize`).
const MAX_FRAME_SIZE: usize = 32768;
/// WINDOW_UPDATE соединения при старте — паритет
/// `transportDefaultConnFlow` (`transport.go:43`: 1<<30).
const CONN_FLOW_GRANT: u32 = 1 << 30;
/// Дефолтное окно ПЕРЕДАЧИ стрима до SETTINGS пира (spec default;
/// x/net `transport.go:829` `initialWindowSize: 65535`).
const DEFAULT_STREAM_WINDOW: i64 = 65535;
/// Дефолтное окно ПЕРЕДАЧИ соединения (x/net `transport.go:829`
/// `cc.flow.add(initialWindowSize)`).
const DEFAULT_CONN_WINDOW: i64 = 65535;
/// Дефолтный MAX_FRAME_SIZE пира до его SETTINGS (x/net
/// `transport.go:828`: `maxFrameSize: 16 << 10` — spec default).
const DEFAULT_PEER_MAX_FRAME: usize = 16 * 1024;
/// `:authority` CONNECT-запроса — паритет `h2mux.go:206`
/// (`URL: &url.URL{Scheme: "https", Host: "localhost"}`).
const CONNECT_AUTHORITY: &str = "localhost";
/// Ёмкость очереди входящих сообщений стрима (прецедент smux-порта).
const STREAM_INBOX: usize = 64;
/// Порог возврата кредитов приёма стрима (отличие 6).
const STREAM_ACK_THRESHOLD: i64 = INITIAL_WINDOW_SIZE / 2;
/// Порог возврата кредитов приёма соединения (отличие 6).
const CONN_ACK_THRESHOLD: i64 = (CONN_FLOW_GRANT / 2) as i64;

/// SETTINGS-настройки клиента (паритет захвата пробника; источник —
/// x/net `transport.go:884-891` + `buf.BufferSize`):
/// ENABLE_PUSH=0, INITIAL_WINDOW_SIZE=4194304, MAX_FRAME_SIZE=32768,
/// MAX_HEADER_LIST_SIZE=10485760.
const SETTINGS_PAYLOAD: [u8; 24] = [
    0x00, 0x02, 0x00, 0x00, 0x00, 0x00, // id2  ENABLE_PUSH          = 0
    0x00, 0x04, 0x00, 0x40, 0x00, 0x00, // id4  INITIAL_WINDOW_SIZE  = 4194304
    0x00, 0x05, 0x00, 0x00, 0x80, 0x00, // id5  MAX_FRAME_SIZE       = 32768
    0x00, 0x06, 0x00, 0xa0, 0x00, 0x00, // id6  MAX_HEADER_LIST_SIZE = 10485760
];

/// Заголовок кадра h2 (RFC 7540): длина u24 BE + тип + флаги +
/// stream ID u32 BE (бит R=0 — клиентские кадры).
fn frame_header(len: usize, ftype: u8, flags: u8, sid: u32) -> [u8; 9] {
    let mut header = [0u8; 9];
    header[0] = (len >> 16) as u8;
    header[1] = (len >> 8) as u8;
    header[2] = len as u8;
    header[3] = ftype;
    header[4] = flags;
    header[5..9].copy_from_slice(&sid.to_be_bytes());
    header
}

/// WINDOW_UPDATE-кадр: инкремент окна.
fn encode_window_update(sid: u32, incr: u32) -> Vec<u8> {
    let mut out = Vec::with_capacity(13);
    out.extend_from_slice(&frame_header(4, FRAME_WINDOW_UPDATE, 0, sid));
    out.extend_from_slice(&incr.to_be_bytes());
    out
}

/// RST_STREAM-кадр: код ошибки NO_ERROR.
fn encode_rst_stream(sid: u32) -> Vec<u8> {
    let mut out = Vec::with_capacity(13);
    out.extend_from_slice(&frame_header(4, FRAME_RST_STREAM, 0, sid));
    out.extend_from_slice(&0u32.to_be_bytes());
    out
}

/// GOAWAY-кадр: последний обработанный стрим + код ошибки.
fn encode_goaway(last_stream: u32, error: u32) -> Vec<u8> {
    let mut out = Vec::with_capacity(17);
    out.extend_from_slice(&frame_header(8, FRAME_GOAWAY, 0, 0));
    out.extend_from_slice(&last_stream.to_be_bytes());
    out.extend_from_slice(&error.to_be_bytes());
    out
}

/// SETTINGS ACK: пустой SETTINGS c флагом ACK.
fn encode_settings_ack() -> Vec<u8> {
    frame_header(0, FRAME_SETTINGS, FLAG_ACK, 0).to_vec()
}

/// PING ACK: эхо полезной нагрузки + флаг ACK.
fn encode_ping_ack(payload: &[u8; 8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(17);
    out.extend_from_slice(&frame_header(8, FRAME_PING, FLAG_ACK, 0));
    out.extend_from_slice(payload);
    out
}

/// HEADERS-кадр.
fn encode_headers(sid: u32, flags: u8, block: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(9 + block.len());
    out.extend_from_slice(&frame_header(block.len(), FRAME_HEADERS, flags, sid));
    out.extend_from_slice(block);
    out
}

/// DATA-кадр.
fn encode_data(sid: u32, flags: u8, chunk: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(9 + chunk.len());
    out.extend_from_slice(&frame_header(chunk.len(), FRAME_DATA, flags, sid));
    out.extend_from_slice(chunk);
    out
}

/// HPACK-подмножество (RFC 7541): статическая таблица + литералы.
///
/// Ограничения — док модуля (отличие 1): энкодер без Huffman;
/// декодер пропускает Huffman-строки по длине-префиксу и не ведёт
/// динамическую таблицу.
mod hpack {
    use std::io;

    /// Статическая таблица RFC 7541 (61 запись; кросс-проверена по
    /// x/net `hpack/static_table.go` и крейту `h2`
    /// `hpack/decoder.rs:get_static` — значения 20/21/22 ПУСТЫ).
    static STATIC_TABLE: [(&str, &str); 61] = [
        (":authority", ""),
        (":method", "GET"),
        (":method", "POST"),
        (":path", "/"),
        (":path", "/index.html"),
        (":scheme", "http"),
        (":scheme", "https"),
        (":status", "200"),
        (":status", "204"),
        (":status", "206"),
        (":status", "304"),
        (":status", "400"),
        (":status", "404"),
        (":status", "500"),
        ("accept-charset", ""),
        ("accept-encoding", "gzip, deflate"),
        ("accept-language", ""),
        ("accept-ranges", ""),
        ("accept", ""),
        ("access-control-allow-origin", ""),
        ("age", ""),
        ("allow", ""),
        ("authorization", ""),
        ("cache-control", ""),
        ("content-disposition", ""),
        ("content-encoding", ""),
        ("content-language", ""),
        ("content-length", ""),
        ("content-location", ""),
        ("content-range", ""),
        ("content-type", ""),
        ("cookie", ""),
        ("date", ""),
        ("etag", ""),
        ("expect", ""),
        ("expires", ""),
        ("from", ""),
        ("host", ""),
        ("if-match", ""),
        ("if-modified-since", ""),
        ("if-none-match", ""),
        ("if-range", ""),
        ("if-unmodified-since", ""),
        ("last-modified", ""),
        ("link", ""),
        ("location", ""),
        ("max-forwards", ""),
        ("proxy-authenticate", ""),
        ("proxy-authorization", ""),
        ("range", ""),
        ("referer", ""),
        ("refresh", ""),
        ("retry-after", ""),
        ("server", ""),
        ("set-cookie", ""),
        ("strict-transport-security", ""),
        ("transfer-encoding", ""),
        ("user-agent", ""),
        ("vary", ""),
        ("via", ""),
        ("www-authenticate", ""),
    ];

    /// Запись статической таблицы по индексу (1-based).
    fn static_entry(index: u64) -> Option<(&'static str, &'static str)> {
        if index == 0 {
            return None;
        }
        STATIC_TABLE.get(usize::try_from(index - 1).ok()?).copied()
    }

    fn next(bytes: &mut &[u8]) -> io::Result<u8> {
        let (byte, rest) = bytes
            .split_first()
            .ok_or_else(|| io::Error::new(io::ErrorKind::UnexpectedEof, "the hpack block ended"))?;
        *bytes = rest;
        Ok(*byte)
    }

    fn take<'a>(bytes: &mut &'a [u8], len: usize) -> io::Result<&'a [u8]> {
        if bytes.len() < len {
            return Err(io::Error::new(
                io::ErrorKind::UnexpectedEof,
                "the hpack block ended",
            ));
        }
        let (slice, rest) = bytes.split_at(len);
        *bytes = rest;
        Ok(slice)
    }

    /// Целое с N-битным префиксом + продолжениями (HPACK integer);
    /// значение бит префикса передаётся отдельно — в
    /// индексированных/литеральных представлениях префикс живёт в
    /// том же байте, что и тип представления.
    fn decode_int_with(bytes: &mut &[u8], bits: u8, prefix: u64) -> io::Result<u64> {
        let mask = u64::from((1u8 << bits) - 1);
        let mut value = prefix;
        if value < mask {
            return Ok(value);
        }
        // Продолжения: первый байт продолжения даёт `<< 0`
        // (RFC 7541 §5.1; префикс == маска — все единицы).
        let mut shift = 0;
        loop {
            let byte = next(bytes)?;
            value += u64::from(byte & 0x7f) << shift;
            if byte & 0x80 == 0 {
                break;
            }
            shift += 7;
            if shift > 63 {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "the hpack integer overflows",
                ));
            }
        }
        Ok(value)
    }

    /// Строка (HPACK string literal): H-бит + длина (7 бит +
    /// продолжения) + байты. `Ok(None)` — Huffman-строка: байты
    /// ПРОПУЩЕНЫ по длине (отличие 1 док-модуля).
    fn decode_string(bytes: &mut &[u8]) -> io::Result<Option<Vec<u8>>> {
        let first = next(bytes)?;
        let huffman = first & 0x80 != 0;
        // Длина — то же целое с 7-бит префиксом (§5.1).
        let length = decode_int_with(bytes, 7, u64::from(first & 0x7f))?;
        let length = usize::try_from(length).map_err(|_| {
            io::Error::new(
                io::ErrorKind::InvalidData,
                "the hpack string length is too big",
            )
        })?;
        let raw = take(bytes, length)?;
        if huffman {
            return Ok(None);
        }
        Ok(Some(raw.to_vec()))
    }

    /// Literal-поле: имя (статический индекс или строка) + значение
    /// (строка). Префикс индекса — в том же байте, что и тип
    /// представления. Huffman-компонент — поле пропускается, но
    /// ОБЕ строки потребляются (выравнивание блока — отличие 1).
    fn decode_literal(
        bytes: &mut &[u8],
        first: u8,
        out: &mut Vec<(String, String)>,
    ) -> io::Result<()> {
        let (bits, mask) = if first & 0x40 != 0 {
            (6, 0x3f)
        } else {
            (4, 0x0f)
        };
        let index = decode_int_with(bytes, bits, u64::from(first & mask))?;
        let name = if index == 0 {
            match decode_string(bytes)? {
                Some(raw) => Some(String::from_utf8(raw).map_err(|_| {
                    io::Error::new(io::ErrorKind::InvalidData, "the hpack name is not utf8")
                })?),
                // Huffman-имя: поле не опознаётся.
                None => None,
            }
        } else {
            let (name, _) = static_entry(index).ok_or_else(|| {
                io::Error::new(
                    io::ErrorKind::InvalidData,
                    "the hpack dynamic table index is not supported",
                )
            })?;
            Some(name.to_owned())
        };
        let value = match decode_string(bytes)? {
            Some(raw) => Some(String::from_utf8(raw).map_err(|_| {
                io::Error::new(io::ErrorKind::InvalidData, "the hpack value is not utf8")
            })?),
            // Huffman-значение: поле не опознаётся.
            None => None,
        };
        if let (Some(name), Some(value)) = (name, value) {
            out.push((name, value));
        }
        Ok(())
    }

    /// CONNECT-запрос: `:authority` + `:method` (порядок — паритет
    /// захвата пробника; отличие 2: без `user-agent`).
    pub(super) fn encode_connect(authority: &str) -> Vec<u8> {
        let mut out = Vec::with_capacity(32);
        // 0x41: literal с индексированием, имя = индекс 1
        // (:authority); строка БЕЗ Huffman.
        out.push(0x41);
        encode_string(&mut out, authority);
        // 0x43: literal с индексированием, имя = индекс 3 (:method).
        out.push(0x43);
        encode_string(&mut out, "CONNECT");
        out
    }

    /// Строка БЕЗ Huffman (H=0): длина = 7-бит префикс (значение ≥
    /// 127 — префикс 127 + остаток продолжениями, RFC 7541 §5.1/§5.2)
    /// + байты.
    pub(super) fn encode_string(out: &mut Vec<u8>, value: &str) {
        let bytes = value.as_bytes();
        let length = bytes.len();
        if length < 0x7f {
            out.push(length as u8);
        } else {
            out.push(0x7f);
            let mut rest = length - 0x7f;
            loop {
                let chunk = rest & 0x7f;
                rest >>= 7;
                if rest == 0 {
                    // Последнее продолжение: MSB=0.
                    out.push(chunk as u8);
                    break;
                }
                out.push((chunk as u8) | 0x80);
            }
        }
        out.extend_from_slice(bytes);
    }

    /// Декодер заголовочного блока: список (имя, значение).
    ///
    /// # Errors
    /// [`io::ErrorKind::InvalidData`] — повреждённый блок или индекс
    /// динамической таблицы (таблица не ведётся — отличие 1);
    /// [`io::ErrorKind::UnexpectedEof`] — конец блока.
    pub(super) fn decode_header_block(bytes: &[u8]) -> io::Result<Vec<(String, String)>> {
        let mut rest = bytes;
        let mut out = Vec::new();
        while !rest.is_empty() {
            let first = next(&mut rest)?;
            if first & 0x80 != 0 {
                // Индексированное поле: 7-бит префикс индекса — в
                // байте типа; статическая таблица.
                let index = decode_int_with(&mut rest, 7, u64::from(first & 0x7f))?;
                let (name, value) = static_entry(index).ok_or_else(|| {
                    io::Error::new(
                        io::ErrorKind::InvalidData,
                        "the hpack dynamic table index is not supported",
                    )
                })?;
                out.push((name.to_owned(), value.to_owned()));
            } else if first & 0x40 != 0 {
                // Literal с индексированием: 6-бит префикс индекса.
                decode_literal(&mut rest, first, &mut out)?;
            } else if first & 0x20 != 0 {
                // Изменение размера динамической таблицы —
                // пропускаем (таблица не ведётся): 5-бит префикс.
                decode_int_with(&mut rest, 5, u64::from(first & 0x1f))?;
            } else {
                // Literal без индексирования: 4-бит префикс индекса.
                decode_literal(&mut rest, first, &mut out)?;
            }
        }
        Ok(out)
    }
}

/// Команда записи (очередь writer-таска).
enum WriteCmd {
    /// Готовый кадр (минует контроль потоков — служебные кадры).
    Frame(Vec<u8>),
    /// DATA-чанк стрима (нарезка по окнам/кадрам — writer-таск).
    Data {
        shared: Arc<StreamShared>,
        payload: Vec<u8>,
        end_stream: bool,
    },
}

/// Сообщение входящего стрима.
enum Msg {
    /// Данные DATA-кадра.
    Data(Vec<u8>),
    /// END_STREAM (удалённое закрытие стороны записи).
    Fin,
    /// RST_STREAM (стрим сброшен пиром).
    Reset,
}

/// Общее состояние стрима (реестр сессии → хендл).
struct StreamShared {
    sid: u32,
    /// Окно ПЕРЕДАЧИ стрима (writer вычитает; dispatch добавляет).
    send_window: AtomicI64,
    /// Бюджет приёма стрима (dispatch вычитает; приложение
    /// возвращает кредиты WINDOW_UPDATE).
    recv_budget: AtomicI64,
    /// Прочитано приложением, но ещё не возвращено пиром.
    unacked: AtomicI64,
    tx: mpsc::Sender<Msg>,
    /// Исход хендшейка `:status` (отправляется ОДИН раз).
    handshake: Mutex<Option<oneshot::Sender<io::Result<()>>>>,
    end_stream_sent: AtomicBool,
    remote_fin: AtomicBool,
    remote_rst: AtomicBool,
    reaped: AtomicBool,
}

/// Общее состояние сессии.
struct Inner {
    /// Очередь записи (writer-таск; unbounded — отличие 4).
    frame_tx: mpsc::UnboundedSender<WriteCmd>,
    /// Реестр стримов (критические секции коротки — std::sync::Mutex).
    streams: Mutex<HashMap<u32, Arc<StreamShared>>>,
    /// Aktивные стримы (счётчик `num_streams` без блокировок).
    count: AtomicUsize,
    /// Последний использованный ID (клиент: нечётные от 1).
    next_id: AtomicU32,
    /// Флаг закрытия.
    closed: AtomicBool,
    /// Окно ПЕРЕДАЧИ соединения (writer вычитает; dispatch добавляет).
    conn_send_window: AtomicI64,
    /// Бюджет приёма соединения.
    conn_recv_budget: AtomicI64,
    /// Прочитано приложением (соединение), не возвращено пиром.
    conn_unacked: AtomicI64,
    /// Пробуждение writer-таска при кредитах окон.
    writer_wake: Notify,
    /// MAX_FRAME_SIZE пира (дефолт — spec default до его SETTINGS).
    peer_max_frame: AtomicUsize,
    /// INITIAL_WINDOW_SIZE пира (окно передачи НОВЫХ стримов).
    peer_initial_window: Mutex<i64>,
    /// MAX_CONCURRENT_STREAMS пира.
    max_concurrent: AtomicUsize,
    /// Дедлайн хендшейка 200 на каждый `open` (0 — без дедлайна).
    handshake_deadline: Duration,
}

/// Сессия h2mux над одним underlying-соединением.
pub struct H2MuxSession {
    inner: Arc<Inner>,
}

impl H2MuxSession {
    /// Клиент-сессия h2mux.
    ///
    /// `handshake_deadline` — дедлайн ожидания `:status 200` на
    /// каждый `open` (паритет `Open(tcpTimeout)` →
    /// `time.After(tcpTimeout)` — `h2mux.go:212-219`); ноль = без
    /// дедлайна.
    #[must_use]
    pub fn client<S>(conn: S, handshake_deadline: Duration) -> Self
    where
        S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
    {
        let (frame_tx, frame_rx) = mpsc::unbounded_channel::<WriteCmd>();
        let inner = Arc::new(Inner {
            frame_tx,
            streams: Mutex::new(HashMap::new()),
            count: AtomicUsize::new(0),
            // Клиентские стримы — нечётные от 1 (RFC 7540).
            next_id: AtomicU32::new(1),
            closed: AtomicBool::new(false),
            conn_send_window: AtomicI64::new(DEFAULT_CONN_WINDOW),
            // Бюджет приёма соединения: дефолт + наш стартовый грант
            // 1GiB (x/net `transport.go:899` `inflow.init`).
            conn_recv_budget: AtomicI64::new(DEFAULT_CONN_WINDOW + i64::from(CONN_FLOW_GRANT)),
            conn_unacked: AtomicI64::new(0),
            writer_wake: Notify::new(),
            peer_max_frame: AtomicUsize::new(DEFAULT_PEER_MAX_FRAME),
            peer_initial_window: Mutex::new(DEFAULT_STREAM_WINDOW),
            max_concurrent: AtomicUsize::new(usize::MAX),
            handshake_deadline,
        });
        let (mut reader, mut writer) = tokio::io::split(conn);
        let writer_inner = Arc::clone(&inner);
        tokio::spawn(async move {
            writer_loop(&mut writer, frame_rx, writer_inner).await;
        });
        let dispatcher = Arc::clone(&inner);
        tokio::spawn(async move {
            dispatch_loop(&mut reader, dispatcher).await;
        });
        H2MuxSession { inner }
    }

    /// Открыть стрим: CONNECT-запрос + ожидание `:status 200`
    /// (ленивый хендшейк — отличие 3 док-модуля).
    async fn open_stream(&self) -> io::Result<H2MuxStream> {
        if self.inner.closed.load(Ordering::Relaxed) {
            return Err(io::Error::new(
                io::ErrorKind::NotConnected,
                "the h2mux session is closed",
            ));
        }
        // ID стрима: нечётные от 1 (захват пробника: stream=1).
        let sid = self.inner.next_id.fetch_add(2, Ordering::Relaxed);
        if sid > u32::MAX - 2 {
            return Err(io::Error::other(
                "stream id overflows, should start a new connection",
            ));
        }
        let (tx, rx) = mpsc::channel::<Msg>(STREAM_INBOX);
        let (hs_tx, hs_rx) = oneshot::channel::<io::Result<()>>();
        let peer_initial = *self
            .inner
            .peer_initial_window
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        let shared = Arc::new(StreamShared {
            sid,
            send_window: AtomicI64::new(peer_initial),
            recv_budget: AtomicI64::new(INITIAL_WINDOW_SIZE),
            unacked: AtomicI64::new(0),
            tx,
            handshake: Mutex::new(Some(hs_tx)),
            end_stream_sent: AtomicBool::new(false),
            remote_fin: AtomicBool::new(false),
            remote_rst: AtomicBool::new(false),
            reaped: AtomicBool::new(false),
        });
        {
            let mut streams = self.inner.streams.lock().unwrap_or_else(|e| e.into_inner());
            streams.insert(sid, Arc::clone(&shared));
        }
        self.inner.count.fetch_add(1, Ordering::Relaxed);
        // CONNECT-запрос стрима: HEADERS c END_HEADERS (паритет
        // захвата: flags=0x4, stream=1).
        let block = hpack::encode_connect(CONNECT_AUTHORITY);
        if self
            .inner
            .frame_tx
            .send(WriteCmd::Frame(encode_headers(
                sid,
                FLAG_END_HEADERS,
                &block,
            )))
            .is_err()
        {
            reap(&self.inner, &shared);
            return Err(io::Error::new(
                io::ErrorKind::NotConnected,
                "the h2mux session writer is closed",
            ));
        }
        // Ожидание 200: дедлайн отменяет запрос (паритет
        // h2mux.go:212-219), не-200 — честная ошибка (:225-228).
        let result = if self.inner.handshake_deadline.is_zero() {
            match hs_rx.await {
                Ok(value) => value,
                Err(_) => Err(io::Error::new(
                    io::ErrorKind::NotConnected,
                    "the h2mux session ended before the handshake",
                )),
            }
        } else {
            match tokio::time::timeout(self.inner.handshake_deadline, hs_rx).await {
                Ok(Ok(value)) => value,
                Ok(Err(_)) => Err(io::Error::new(
                    io::ErrorKind::NotConnected,
                    "the h2mux session ended before the handshake",
                )),
                Err(_) => Err(io::Error::new(
                    io::ErrorKind::TimedOut,
                    "the peer did not confirm the stream with :status 200",
                )),
            }
        };
        if let Err(error) = result {
            // Стрим не жив: RST + из реестра.
            let _ = self
                .inner
                .frame_tx
                .send(WriteCmd::Frame(encode_rst_stream(sid)));
            reap(&self.inner, &shared);
            return Err(error);
        }
        Ok(H2MuxStream {
            inner: Arc::clone(&self.inner),
            shared: Arc::clone(&shared),
            sid,
            inbox: rx,
            read_buf: Vec::new(),
            read_pos: 0,
        })
    }
}

impl Session for H2MuxSession {
    fn open(&self) -> BoxStreamFuture<'_> {
        Box::pin(async move {
            let stream = self.open_stream().await?;
            Ok(Box::new(stream) as Box<dyn Stream>)
        })
    }

    fn num_streams(&self) -> usize {
        self.inner.count.load(Ordering::Relaxed)
    }

    fn close(&self) {
        if self.inner.closed.swap(true, Ordering::Relaxed) {
            return;
        }
        // GOAWAY + стримы получают EOF; underlying НЕ обрывается
        // принудительно (отличие 5 — прецедент smux-порта).
        let next = self.inner.next_id.load(Ordering::Relaxed);
        let last_stream = if next >= 3 { next - 2 } else { 0 };
        let _ = self
            .inner
            .frame_tx
            .send(WriteCmd::Frame(encode_goaway(last_stream, 0)));
        let victims: Vec<Arc<StreamShared>> = {
            let mut streams = self.inner.streams.lock().unwrap_or_else(|e| e.into_inner());
            streams.drain().map(|(_, shared)| shared).collect()
        };
        self.inner.count.store(0, Ordering::Relaxed);
        for shared in victims {
            shared.reaped.store(true, Ordering::Relaxed);
            // try_send: синхронный контекст; при полном inbox
            // стрим получит EOF по флагу closed (poll_read).
            let _ = shared.tx.try_send(Msg::Fin);
        }
        // Пробуждение writer-а: запись DATA, ждущая кредитов,
        // должна прерваться (GOAWAY в очереди досылается).
        self.inner.writer_wake.notify_one();
    }

    fn is_closed(&self) -> bool {
        self.inner.closed.load(Ordering::Relaxed)
    }

    fn can_take_new_request(&self) -> bool {
        !self.inner.closed.load(Ordering::Relaxed)
            && self.inner.count.load(Ordering::Relaxed)
                < self.inner.max_concurrent.load(Ordering::Relaxed)
    }
}

/// Удаление стрима из реестра (один раз — CAS по `reaped`).
fn reap(inner: &Inner, shared: &Arc<StreamShared>) {
    if shared
        .reaped
        .compare_exchange(false, true, Ordering::Relaxed, Ordering::Relaxed)
        .is_ok()
    {
        let mut streams = inner.streams.lock().unwrap_or_else(|e| e.into_inner());
        streams.remove(&shared.sid);
        inner.count.fetch_sub(1, Ordering::Relaxed);
    }
}

/// Смерть сессии: флаг закрытия + всем стримам EOF (прецедент
/// smux-порта: диспетчер при выходе шлёт FIN).
async fn session_died(inner: Arc<Inner>) {
    inner.closed.store(true, Ordering::Relaxed);
    let victims: Vec<Arc<StreamShared>> = {
        let mut streams = inner.streams.lock().unwrap_or_else(|e| e.into_inner());
        streams.drain().map(|(_, shared)| shared).collect()
    };
    inner.count.store(0, Ordering::Relaxed);
    for shared in victims {
        shared.reaped.store(true, Ordering::Relaxed);
        let _ = shared.tx.send(Msg::Fin).await;
    }
    inner.writer_wake.notify_one();
}

/// Writer-таск: преамбул сессии + очередь кадров (нарезка DATA по
/// окнам передачи и MAX_FRAME_SIZE пира).
async fn writer_loop<S>(
    writer: &mut S,
    mut frame_rx: mpsc::UnboundedReceiver<WriteCmd>,
    inner: Arc<Inner>,
) where
    S: AsyncWrite + Unpin,
{
    // Преамбул сессии ОДНИМ write (паритет x/net transport.go:896-900:
    // preface + SETTINGS + WINDOW_UPDATE(0, 1GiB) + flush).
    let mut preamble = Vec::with_capacity(70);
    preamble.extend_from_slice(PREFACE);
    preamble.extend_from_slice(&frame_header(SETTINGS_PAYLOAD.len(), FRAME_SETTINGS, 0, 0));
    preamble.extend_from_slice(&SETTINGS_PAYLOAD);
    preamble.extend_from_slice(&encode_window_update(0, CONN_FLOW_GRANT));
    if writer.write_all(&preamble).await.is_err() {
        return;
    }
    while let Some(cmd) = frame_rx.recv().await {
        match cmd {
            WriteCmd::Frame(bytes) => {
                if writer.write_all(&bytes).await.is_err() {
                    break;
                }
            }
            WriteCmd::Data {
                shared,
                payload,
                end_stream,
            } => {
                if write_data_chunk(writer, &inner, &shared, &payload, end_stream)
                    .await
                    .is_err()
                {
                    break;
                }
            }
        }
        // Останов после кадра — флаг закрытия (прецедент smux-порта).
        if inner.closed.load(Ordering::Relaxed) {
            break;
        }
    }
    let _ = writer.shutdown().await;
}

/// DATA стрима: нарезка по окнам передачи + MAX_FRAME_SIZE пира;
/// ожидание кредитов (паттерн Notify: создать → enable → проверка →
/// await; permit-семантика исключает пропуск пробуждения).
async fn write_data_chunk<S>(
    writer: &mut S,
    inner: &Inner,
    shared: &Arc<StreamShared>,
    payload: &[u8],
    end_stream: bool,
) -> io::Result<()>
where
    S: AsyncWrite + Unpin,
{
    if payload.is_empty() {
        // END_STREAM без данных: DATA(0) — нулевая длина окно не
        // расходует, кредиты не нужны.
        if end_stream {
            writer
                .write_all(&encode_data(shared.sid, FLAG_END_STREAM, &[]))
                .await?;
        }
        return Ok(());
    }
    let mut offset = 0usize;
    while offset < payload.len() {
        // Кредиты обоих окон передачи.
        loop {
            let notified = inner.writer_wake.notified();
            tokio::pin!(notified);
            notified.as_mut().enable();
            let conn_credit = inner.conn_send_window.load(Ordering::Relaxed);
            let stream_credit = shared.send_window.load(Ordering::Relaxed);
            if conn_credit > 0 && stream_credit > 0 {
                break;
            }
            // Сессия закрыта/мертва: ожидание кредитов
            // прерывается (queued GOAWAY досылается).
            if inner.closed.load(Ordering::Relaxed) {
                return Err(io::Error::new(
                    io::ErrorKind::BrokenPipe,
                    "the h2mux session is closed",
                ));
            }
            notified.await;
        }
        let conn_credit = inner.conn_send_window.load(Ordering::Relaxed).max(0) as usize;
        let stream_credit = shared.send_window.load(Ordering::Relaxed).max(0) as usize;
        let max_frame = inner.peer_max_frame.load(Ordering::Relaxed);
        let chunk = (payload.len() - offset)
            .min(max_frame)
            .min(conn_credit)
            .min(stream_credit);
        let last = offset + chunk >= payload.len();
        let flags = if end_stream && last {
            FLAG_END_STREAM
        } else {
            0
        };
        writer
            .write_all(&encode_data(
                shared.sid,
                flags,
                &payload[offset..offset + chunk],
            ))
            .await?;
        inner
            .conn_send_window
            .fetch_sub(chunk as i64, Ordering::Relaxed);
        shared
            .send_window
            .fetch_sub(chunk as i64, Ordering::Relaxed);
        offset += chunk;
    }
    Ok(())
}

/// Disпетчер-луп: кадры → маршрутизация (хендшейк, окна, inbox).
async fn dispatch_loop<R>(reader: &mut R, inner: Arc<Inner>)
where
    R: AsyncRead + Unpin,
{
    let mut header = [0u8; 9];
    // Аккумулятор CONTINUATION: sid → накопленный блок.
    let mut continuations: HashMap<u32, Vec<u8>> = HashMap::new();
    loop {
        if reader.read_exact(&mut header).await.is_err() {
            break;
        }
        let len =
            (usize::from(header[0]) << 16) | (usize::from(header[1]) << 8) | usize::from(header[2]);
        let ftype = header[3];
        let flags = header[4];
        let sid = u32::from_be_bytes([header[5], header[6], header[7], header[8]]) & 0x7fff_ffff;
        // Кадры больше MAX_FRAME_SIZE — пир нарушил наш SETTINGS
        // (отличие 8: честно убиваем сессию).
        if len > MAX_FRAME_SIZE {
            break;
        }
        let mut payload = vec![0u8; len];
        if len > 0 && reader.read_exact(&mut payload).await.is_err() {
            break;
        }
        // PADDED: первый байт — длина паддинга.
        if flags & FLAG_PADDED != 0 {
            if payload.is_empty() {
                break;
            }
            let pad = usize::from(payload[0]);
            if pad >= payload.len() {
                break;
            }
            payload.truncate(payload.len() - pad);
        }
        // PRIORITY: 5 байт приоритета у HEADERS/PUSH_PROMISE.
        if flags & FLAG_PRIORITY != 0 && (ftype == FRAME_HEADERS || ftype == FRAME_PUSH_PROMISE) {
            if payload.len() < 5 {
                break;
            }
            payload.drain(..5);
        }
        match ftype {
            FRAME_DATA => {
                // Бюджет приёма соединения (нарушение — смерть
                // сессии, отличие 8).
                let data_len = i64::try_from(payload.len()).unwrap_or(i64::MAX);
                if data_len > 0
                    && inner
                        .conn_recv_budget
                        .fetch_sub(data_len, Ordering::Relaxed)
                        < data_len
                {
                    break;
                }
                let shared = {
                    let streams = inner.streams.lock().unwrap_or_else(|e| e.into_inner());
                    streams.get(&sid).cloned()
                };
                let Some(shared) = shared else {
                    // Неизвестный/мёртвый sid — данные не доставлены;
                    // бюджет обратно.
                    if data_len > 0 {
                        inner
                            .conn_recv_budget
                            .fetch_add(data_len, Ordering::Relaxed);
                    }
                    continue;
                };
                if data_len > 0 {
                    if shared.recv_budget.fetch_sub(data_len, Ordering::Relaxed) < data_len {
                        break;
                    }
                    if shared.tx.send(Msg::Data(payload)).await.is_err() {
                        // Стрим мёртв — бюджет обратно.
                        shared.recv_budget.fetch_add(data_len, Ordering::Relaxed);
                    }
                }
                if flags & FLAG_END_STREAM != 0 {
                    shared.remote_fin.store(true, Ordering::Relaxed);
                    let _ = shared.tx.send(Msg::Fin).await;
                    // Полное закрытие: наша сторона уже закрыта →
                    // из реестра.
                    if shared.end_stream_sent.load(Ordering::Relaxed) {
                        reap(&inner, &shared);
                    }
                }
            }
            FRAME_HEADERS => {
                if flags & FLAG_END_HEADERS != 0 {
                    // Ошибка хендшейка не убивает сессию — стрим
                    // отваливается individually (отличие 8).
                    handle_header_block(&inner, sid, &payload);
                } else {
                    continuations.insert(sid, payload);
                }
            }
            FRAME_CONTINUATION => {
                match continuations.get_mut(&sid) {
                    Some(buffer) => {
                        buffer.extend_from_slice(&payload);
                        if flags & FLAG_END_HEADERS != 0
                            && let Some(block) = continuations.remove(&sid)
                        {
                            handle_header_block(&inner, sid, &block);
                        }
                    }
                    // CONTINUATION без HEADERS — ошибка протокола.
                    None => break,
                }
            }
            FRAME_SETTINGS => {
                if flags & FLAG_ACK != 0 {
                    continue;
                }
                if !apply_settings(&inner, &payload) {
                    break;
                }
                let _ = inner.frame_tx.send(WriteCmd::Frame(encode_settings_ack()));
            }
            FRAME_PING => {
                if flags & FLAG_ACK != 0 {
                    continue;
                }
                if payload.len() != 8 {
                    break;
                }
                let mut ack = [0u8; 8];
                ack.copy_from_slice(&payload);
                let _ = inner.frame_tx.send(WriteCmd::Frame(encode_ping_ack(&ack)));
            }
            FRAME_RST_STREAM => {
                if payload.len() != 4 {
                    break;
                }
                let shared = {
                    let streams = inner.streams.lock().unwrap_or_else(|e| e.into_inner());
                    streams.get(&sid).cloned()
                };
                if let Some(shared) = shared {
                    shared.remote_rst.store(true, Ordering::Relaxed);
                    let _ = shared.tx.send(Msg::Reset).await;
                    // Ожидание хендшейка — честная ошибка.
                    let sender = shared
                        .handshake
                        .lock()
                        .unwrap_or_else(|e| e.into_inner())
                        .take();
                    if let Some(sender) = sender {
                        let _ = sender.send(Err(io::Error::new(
                            io::ErrorKind::ConnectionReset,
                            "the h2mux stream was reset by the peer",
                        )));
                    }
                    reap(&inner, &shared);
                }
            }
            FRAME_GOAWAY => break,
            FRAME_WINDOW_UPDATE => {
                if payload.len() != 4 {
                    break;
                }
                let incr = u32::from_be_bytes([payload[0], payload[1], payload[2], payload[3]]);
                // Инкремент больше 2^31-1 — ошибка протокола.
                if incr > i32::MAX as u32 {
                    break;
                }
                if sid == 0 {
                    inner
                        .conn_send_window
                        .fetch_add(i64::from(incr), Ordering::Relaxed);
                } else if let Some(shared) = {
                    let streams = inner.streams.lock().unwrap_or_else(|e| e.into_inner());
                    streams.get(&sid).cloned()
                } {
                    shared
                        .send_window
                        .fetch_add(i64::from(incr), Ordering::Relaxed);
                }
                inner.writer_wake.notify_one();
            }
            // Неизвестный тип — игнор (RFC 7540).
            _ => {}
        }
    }
    session_died(inner).await;
}

/// Применение SETTINGS пира: невалидные формы — смерть сессии;
/// ACK отправляется вызывающей стороной.
fn apply_settings(inner: &Inner, payload: &[u8]) -> bool {
    let mut chunk = payload;
    while chunk.len() >= 6 {
        let id = u16::from_be_bytes([chunk[0], chunk[1]]);
        let val = u32::from_be_bytes([chunk[2], chunk[3], chunk[4], chunk[5]]);
        chunk = &chunk[6..];
        match id {
            // HEADER_TABLE_SIZE / ENABLE_PUSH / MAX_HEADER_LIST_SIZE —
            // не применяем (отличие 1: таблица не ведётся; лимит —
            // на стороне отправителя).
            1 | 2 | 6 => {}
            3 => {
                inner.max_concurrent.store(val as usize, Ordering::Relaxed);
            }
            4 => {
                // INITIAL_WINDOW_SIZE пира: delta-коррекция окон
                // передачи существующих стримов (RFC 7540).
                let mut guard = inner
                    .peer_initial_window
                    .lock()
                    .unwrap_or_else(|e| e.into_inner());
                let delta = i64::from(val) - *guard;
                *guard = i64::from(val);
                if delta != 0 {
                    let streams = inner.streams.lock().unwrap_or_else(|e| e.into_inner());
                    for shared in streams.values() {
                        shared.send_window.fetch_add(delta, Ordering::Relaxed);
                    }
                }
            }
            5 => {
                // MAX_FRAME_SIZE пира (валидация: 16384..2^24-1).
                if !(16384..=16_777_215).contains(&val) {
                    return false;
                }
                inner.peer_max_frame.store(val as usize, Ordering::Relaxed);
            }
            _ => {}
        }
    }
    chunk.is_empty()
}

/// Заголовочный блок стрима → хендшейк `:status` (один раз).
fn handle_header_block(inner: &Inner, sid: u32, block: &[u8]) {
    let shared = {
        let streams = inner.streams.lock().unwrap_or_else(|e| e.into_inner());
        streams.get(&sid).cloned()
    };
    let Some(shared) = shared else {
        return;
    };
    // Sender забирается ОДИН раз (блок-ответ на стрим единственный).
    let sender = shared
        .handshake
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .take();
    let Some(sender) = sender else {
        return;
    };
    let result = hpack::decode_header_block(block).and_then(|fields| {
        let status = fields
            .iter()
            .find(|(name, _)| name == ":status")
            .map(|(_, value)| value.as_str());
        match status {
            Some("200") => Ok(()),
            Some(other) => Err(io::Error::new(
                io::ErrorKind::InvalidData,
                format!("the peer answered :status {other} instead of 200"),
            )),
            None => Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "the peer header block has no :status",
            )),
        }
    });
    let _ = sender.send(result);
}

/// Хендл стрима h2mux (AsyncRead+AsyncWrite; ID закреплён).
pub struct H2MuxStream {
    inner: Arc<Inner>,
    shared: Arc<StreamShared>,
    sid: u32,
    inbox: mpsc::Receiver<Msg>,
    /// Буфер чтения (позиция `read_pos`, опорожнение — clear).
    read_buf: Vec<u8>,
    read_pos: usize,
}

impl H2MuxStream {
    /// Возврат кредитов приёма за прочитанные байты (пороги —
    /// отличие 6).
    fn ack_consume(&mut self, consumed: usize) {
        if consumed == 0 {
            return;
        }
        let unacked = self
            .shared
            .unacked
            .fetch_add(consumed as i64, Ordering::Relaxed)
            + consumed as i64;
        if unacked >= STREAM_ACK_THRESHOLD {
            self.shared.unacked.fetch_sub(unacked, Ordering::Relaxed);
            let _ = self
                .inner
                .frame_tx
                .send(WriteCmd::Frame(encode_window_update(
                    self.sid,
                    unacked as u32,
                )));
        }
        let conn_unacked = self
            .inner
            .conn_unacked
            .fetch_add(consumed as i64, Ordering::Relaxed)
            + consumed as i64;
        if conn_unacked >= CONN_ACK_THRESHOLD {
            self.inner
                .conn_unacked
                .fetch_sub(conn_unacked, Ordering::Relaxed);
            let _ = self
                .inner
                .frame_tx
                .send(WriteCmd::Frame(encode_window_update(
                    0,
                    conn_unacked as u32,
                )));
        }
    }

    /// Недоставленные кредиты приёма стрима (закрытие стрима).
    fn flush_unacked(&mut self) {
        let unacked = self.shared.unacked.swap(0, Ordering::Relaxed);
        if unacked > 0 && !self.inner.closed.load(Ordering::Relaxed) {
            let _ = self
                .inner
                .frame_tx
                .send(WriteCmd::Frame(encode_window_update(
                    self.sid,
                    unacked as u32,
                )));
        }
    }
}

impl AsyncRead for H2MuxStream {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        loop {
            // 1. Готовые данные.
            if self.read_pos < self.read_buf.len() {
                let available = self.read_buf.len() - self.read_pos;
                let take = available.min(buf.remaining());
                buf.put_slice(&self.read_buf[self.read_pos..self.read_pos + take]);
                self.read_pos += take;
                if self.read_pos == self.read_buf.len() {
                    self.read_buf.clear();
                    self.read_pos = 0;
                }
                self.ack_consume(take);
                return Poll::Ready(Ok(()));
            }
            // 2. Dренаж inbox (порядок доставки сохраняется: данные
            //    до FIN/RESET).
            let mut progressed = false;
            loop {
                match self.inbox.poll_recv(cx) {
                    Poll::Ready(Some(Msg::Data(payload))) => {
                        self.read_buf.extend(payload);
                        progressed = true;
                    }
                    Poll::Ready(Some(Msg::Fin)) => {
                        self.shared.remote_fin.store(true, Ordering::Relaxed);
                    }
                    Poll::Ready(Some(Msg::Reset)) => {
                        self.shared.remote_rst.store(true, Ordering::Relaxed);
                    }
                    Poll::Ready(None) => {
                        // Kanal закрыт без сообщения — сессия мертва.
                        return Poll::Ready(Err(io::Error::new(
                            io::ErrorKind::NotConnected,
                            "the h2mux stream ended",
                        )));
                    }
                    Poll::Pending => break,
                }
            }
            if progressed && self.read_pos < self.read_buf.len() {
                continue;
            }
            // 3. Сброс пира — честная ошибка (отличие 9).
            if self.shared.remote_rst.load(Ordering::Relaxed) {
                return Poll::Ready(Err(io::Error::new(
                    io::ErrorKind::ConnectionReset,
                    "the h2mux stream was reset by the peer",
                )));
            }
            // 4. Удалённый FIN: EOF после досчёта буфера
            //    (полузакрытие — паритет yamux-модуля крейта).
            if self.shared.remote_fin.load(Ordering::Relaxed) {
                return Poll::Ready(Ok(()));
            }
            // 5. Сессия закрыта/мертва: EOF даже если Fin не
            //    доставлен (close() — try_send: inbox мог быть полон).
            if self.inner.closed.load(Ordering::Relaxed) {
                return Poll::Ready(Ok(()));
            }
            return Poll::Pending;
        }
    }
}

impl AsyncWrite for H2MuxStream {
    fn poll_write(
        self: Pin<&mut Self>,
        _cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        if self.inner.closed.load(Ordering::Relaxed) {
            return Poll::Ready(Err(io::Error::new(
                io::ErrorKind::NotConnected,
                "the h2mux session is closed",
            )));
        }
        if self.shared.end_stream_sent.load(Ordering::Relaxed)
            || self.shared.remote_rst.load(Ordering::Relaxed)
        {
            // Запись после END_STREAM/сброса — ошибка. Удалённый FIN
            // НЕ блокирует запись (полузакрытие h2 — отличие 9).
            return Poll::Ready(Err(io::Error::new(
                io::ErrorKind::BrokenPipe,
                "the stream is closed",
            )));
        }
        // Stateless-обход `buf` (прецедент smux-порта): вся запись —
        // одна команда очереди; нарезка по окнам/кадрам — writer-таск.
        // Очередь unbounded (отличие 4): Full невозможен.
        match self.inner.frame_tx.send(WriteCmd::Data {
            shared: Arc::clone(&self.shared),
            payload: buf.to_vec(),
            end_stream: false,
        }) {
            Ok(()) => Poll::Ready(Ok(buf.len())),
            Err(_) => Poll::Ready(Err(io::Error::new(
                io::ErrorKind::NotConnected,
                "the h2mux session writer is closed",
            ))),
        }
    }

    fn poll_flush(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        // Очередь кадров — внутренняя; flush сессии не требуется
        // (прецедент smux-порта).
        Poll::Ready(Ok(()))
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        // END_STREAM — полузакрытие записи (паритет CloseWrite
        // эталона: client.go:92-97 + h2mux_conn.go:72-74).
        if self.shared.remote_rst.load(Ordering::Relaxed)
            || self.inner.closed.load(Ordering::Relaxed)
        {
            return Poll::Ready(Ok(()));
        }
        if self.shared.end_stream_sent.swap(true, Ordering::Relaxed) {
            return Poll::Ready(Ok(()));
        }
        let _ = self.inner.frame_tx.send(WriteCmd::Data {
            shared: Arc::clone(&self.shared),
            payload: Vec::new(),
            end_stream: true,
        });
        // Пир уже закрыл свою сторону → стрим дожинат.
        if self.shared.remote_fin.load(Ordering::Relaxed) {
            reap(&self.inner, &self.shared);
        }
        // Недоставленные кредиты приёма.
        self.flush_unacked();
        Poll::Ready(Ok(()))
    }
}

impl Drop for H2MuxStream {
    fn drop(&mut self) {
        // RST_STREAM, если стрим ещё жив (паритет: эталонный Close
        // отменяет контекст запроса → RST — h2mux_conn.go:64-70).
        // После END_STREAM стрим не сбрасываем: пир может дослать
        // данные, реестр доожмёт по FIN.
        let alive = !self.shared.end_stream_sent.load(Ordering::Relaxed)
            && !self.shared.remote_rst.load(Ordering::Relaxed)
            && !self.inner.closed.load(Ordering::Relaxed);
        if alive {
            let _ = self
                .inner
                .frame_tx
                .send(WriteCmd::Frame(encode_rst_stream(self.sid)));
            reap(&self.inner, &self.shared);
        }
        // Недоставленные кредиты приёма стрима.
        self.flush_unacked();
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::io::duplex;

    /// Ёмкость тестовых duplex-потоков.
    const DUPLEX: usize = 1 << 16;

    #[test]
    fn hpack_connect_round_trip() {
        // Наш энкодер: 0x41 + "localhost" + 0x43 + "CONNECT".
        let block = hpack::encode_connect("localhost");
        assert_eq!(
            block,
            vec![
                0x41, 0x09, b'l', b'o', b'c', b'a', b'l', b'h', b'o', b's', b't', 0x43, 0x07, b'C',
                b'O', b'N', b'N', b'E', b'C', b'T',
            ]
        );
        let fields = hpack::decode_header_block(&block).unwrap();
        assert_eq!(
            fields,
            vec![
                (":authority".to_owned(), "localhost".to_owned()),
                (":method".to_owned(), "CONNECT".to_owned()),
            ]
        );
    }

    #[test]
    fn hpack_status_200_is_the_probe_index() {
        // Захват пробника: серверный :status 200 = индекс 0x88.
        let fields = hpack::decode_header_block(&[0x88]).unwrap();
        assert_eq!(fields, vec![(":status".to_owned(), "200".to_owned())]);
        // :status 404 = индекс 13 (0x8D) — для теста отказа.
        let fields = hpack::decode_header_block(&[0x8D]).unwrap();
        assert_eq!(fields, vec![(":status".to_owned(), "404".to_owned())]);
    }

    #[test]
    fn hpack_literals_and_table_updates() {
        // Literal без индексирования: 0x00 + строка-имя + строка-значение.
        let mut block = vec![0x00, 0x0a];
        block.extend_from_slice(b"custom-key");
        block.push(0x06);
        block.extend_from_slice(b"custom");
        let fields = hpack::decode_header_block(&block).unwrap();
        assert_eq!(fields, vec![("custom-key".to_owned(), "custom".to_owned())]);
        // Literal с индексированием + индекс имени 3 (:method).
        let mut block = vec![0x43, 0x07];
        block.extend_from_slice(b"CONNECT");
        let fields = hpack::decode_header_block(&block).unwrap();
        assert_eq!(fields, vec![(":method".to_owned(), "CONNECT".to_owned())]);
        // Изменение размера динамической таблицы — пропускается.
        let block = vec![0x25, 0x88]; // DTS(5) + :status 200.
        let fields = hpack::decode_header_block(&block).unwrap();
        assert_eq!(fields, vec![(":status".to_owned(), "200".to_owned())]);
    }

    #[test]
    fn hpack_huffman_strings_are_skipped() {
        // Huffman-имя + raw-значение: поле не опознаётся — пропуск.
        let mut block = vec![0x00, 0x83]; // H=1, длина 3.
        block.extend_from_slice(&[0xa0, 0xa0, 0xa0]); // содержимое незначимо.
        block.push(0x02);
        block.extend_from_slice(b"ab");
        let fields = hpack::decode_header_block(&block).unwrap();
        assert!(fields.is_empty());
        // Huffman-значение: поле пропускается целиком.
        let mut block = vec![0x00, 0x02];
        block.extend_from_slice(b"ab");
        block.push(0x82); // H=1, длина 2.
        block.extend_from_slice(&[0x80, 0x80]);
        let fields = hpack::decode_header_block(&block).unwrap();
        assert!(fields.is_empty());
    }

    #[test]
    fn hpack_rejects_dynamic_table_indexes() {
        // Индекс 127+62=189 — динамическая таблица (не ведётся):
        // ошибка.
        let error = hpack::decode_header_block(&[0xff, 0x3e]).unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::InvalidData);
        // Обрезанный блок.
        let error = hpack::decode_header_block(&[0x41, 0x09, b'l']).unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::UnexpectedEof);
    }

    #[test]
    fn hpack_string_length_continuation() {
        // Длина строки >= 127: продолжения длины.
        let value = "x".repeat(200);
        let mut out = Vec::new();
        hpack::encode_string(&mut out, &value);
        // Первый байт: 0x7f (длина 127 в префиксе), продолжение: 73.
        assert_eq!(out[0], 0x7f);
        assert_eq!(out[1], 73);
        let mut block = vec![0x00, 0x04];
        block.extend_from_slice(b"key!");
        block.extend_from_slice(&out);
        let fields = hpack::decode_header_block(&block).unwrap();
        assert_eq!(fields, vec![("key!".to_owned(), value)]);
    }

    #[test]
    fn frame_bytes_match_the_probe() {
        // Точные байты пробника: SETTINGS + WINDOW_UPDATE.
        assert_eq!(
            frame_header(SETTINGS_PAYLOAD.len(), FRAME_SETTINGS, 0, 0),
            [0x00, 0x00, 0x18, 0x04, 0x00, 0x00, 0x00, 0x00, 0x00]
        );
        assert_eq!(
            encode_window_update(0, CONN_FLOW_GRANT),
            vec![
                0x00, 0x00, 0x04, 0x08, 0x00, 0x00, 0x00, 0x00, 0x00, 0x40, 0x00, 0x00, 0x00,
            ]
        );
        // Полный преамбул (70 байт) — паритет захвата.
        let mut preamble = Vec::new();
        preamble.extend_from_slice(PREFACE);
        preamble.extend_from_slice(&frame_header(SETTINGS_PAYLOAD.len(), FRAME_SETTINGS, 0, 0));
        preamble.extend_from_slice(&SETTINGS_PAYLOAD);
        preamble.extend_from_slice(&encode_window_update(0, CONN_FLOW_GRANT));
        assert_eq!(preamble.len(), 70);
        let expected = concat!(
            "505249202a20485454502f322e300d0a0d0a534d0d0a0d0a", // префикс.
            "000018040000000000000200000000000400400000000500008000000600a00000", // SETTINGS.
            "00000408000000000040000000",                       // WINDOW_UPDATE.
        );
        let hex: String = preamble.iter().map(|byte| format!("{byte:02x}")).collect();
        assert_eq!(hex, expected);
    }

    #[tokio::test]
    async fn stream_request_data_matches_the_probe() {
        // DATA стрима: StreamRequest(example.com:80) + payload —
        // ТОЧНЫЕ байты пробника (захват `h2cap`).
        use crate::protocol::{Address, StreamRequest};
        let (client_half, server_half) = duplex(DUPLEX);
        let (done_tx, done_rx) = oneshot::channel::<Vec<u8>>();
        // Фейк: захватывает весь поток клиента; END_STREAM
        // завершает захват (ответ 200 — паритет пробника).
        tokio::spawn(async move {
            let (mut reader, mut writer) = tokio::io::split(server_half);
            let mut buffer = Vec::new();
            // Преамбул.
            let mut preface = [0u8; 24];
            if reader.read_exact(&mut preface).await.is_err() {
                return;
            }
            buffer.extend_from_slice(&preface);
            let mut header = [0u8; 9];
            loop {
                if reader.read_exact(&mut header).await.is_err() {
                    break;
                }
                let len = (usize::from(header[0]) << 16)
                    | (usize::from(header[1]) << 8)
                    | usize::from(header[2]);
                let ftype = header[3];
                let flags = header[4];
                let sid = u32::from_be_bytes([header[5], header[6], header[7], header[8]]);
                let mut payload = vec![0u8; len];
                if len > 0 && reader.read_exact(&mut payload).await.is_err() {
                    break;
                }
                buffer.extend_from_slice(&header);
                buffer.extend_from_slice(&payload);
                match ftype {
                    FRAME_SETTINGS => {
                        if flags & FLAG_ACK == 0 {
                            // Свой SETTINGS: клиент ответит ACK
                            // (игнорируем).
                            let _ = writer
                                .write_all(&frame_header(0, FRAME_SETTINGS, 0, 0))
                                .await;
                        }
                    }
                    FRAME_HEADERS => {
                        // 200 = индекс 0x88 (паритет пробника).
                        let _ = writer
                            .write_all(&encode_headers(sid, FLAG_END_HEADERS, &[0x88]))
                            .await;
                    }
                    // END_STREAM: захват завершён.
                    FRAME_DATA if flags & FLAG_END_STREAM != 0 => break,
                    _ => {}
                }
            }
            let _ = done_tx.send(buffer);
        });
        let session = H2MuxSession::client(client_half, Duration::from_secs(2));
        let mut stream = session.open_stream().await.expect("open");
        let request = StreamRequest {
            udp: false,
            address: Address::Domain("example.com".into()),
            port: Some(80),
            packet_addr: false,
        };
        let mut payload = request.encode().unwrap();
        payload.extend_from_slice(b"HELLO-WIRE-PROBE");
        stream.write_all(&payload).await.expect("write");
        // END_STREAM: фейк завершает захват.
        stream.shutdown().await.expect("shutdown");
        drop(stream);
        let captured = tokio::time::timeout(Duration::from_secs(5), done_rx)
            .await
            .expect("тайм-аут захвата")
            .expect("канал захвата");
        drop(session);
        // Поиск DATA-кадра стрима 1 (после преамбула).
        let mut offset = PREFACE.len();
        let mut data_frame = None;
        while offset + 9 <= captured.len() {
            let len = (usize::from(captured[offset]) << 16)
                | (usize::from(captured[offset + 1]) << 8)
                | usize::from(captured[offset + 2]);
            let ftype = captured[offset + 3];
            let stream_id = u32::from_be_bytes([
                captured[offset + 5],
                captured[offset + 6],
                captured[offset + 7],
                captured[offset + 8],
            ]);
            if ftype == FRAME_DATA && stream_id == 1 && offset + 9 + len <= captured.len() {
                data_frame = Some(captured[offset + 9..offset + 9 + len].to_vec());
                break;
            }
            offset += 9 + len;
        }
        let data = data_frame.expect("DATA-кадр стрима 1 не найден в захвате");
        assert_eq!(
            data,
            vec![
                0x00, 0x00, 0x03, 0x0b, b'e', b'x', b'a', b'm', b'p', b'l', b'e', b'.', b'c', b'o',
                b'm', 0x00, 0x50, b'H', b'E', b'L', b'L', b'O', b'-', b'W', b'I', b'R', b'E', b'-',
                b'P', b'R', b'O', b'B', b'E',
            ]
        );
    }
}
