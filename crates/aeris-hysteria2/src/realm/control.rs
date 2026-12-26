//! Control-клиент Hysteria2 Realms (срез A4.3; чистая комната — эталон
//! `sing-quic/hysteria2/realm/control.go`).
//!
//! Wire-контракт (точный паритет):
//!
//! * URL: `serverURL.TrimRight("/") + "/v1/" + url.PathEscape(realmID) +
//!   subPath`. `PathEscape`-keep-set (оракул Go 1.27, полный ASCII):
//!   `$&+-.0-9:=@A-Z_a-z~` (72 символа); ПРОЧИЕ байты (включая
//!   UTF-8-хвосты) → `%XX` ВЕРХНИЙ регистр.
//! * `doJSON`: `Content-Type: application/json` — ТОЛЬКО при теле;
//!   `Authorization: Bearer <token>` — только при непустом токене;
//!   ответ декодируется как ОДНО JSON-значение (хвост игнорируется —
//!   паритет `json.Decoder.Decode`; пустое тело → ошибка «decode
//!   response»).
//! * `checkStatus`: 2xx → успех; иначе тело ≤ 64KB, `errorResponse
//!   {error, message}` (ошибки декода игнорируются) → `StatusError`
//!   («control {code}/{errorCode}: {message}» / без сообщения).
//! * `decodeWireMetadata`: строгие длины 16 (nonce) / 32 (obfs);
//!   hex — смешанный регистр, нечётная длина / не-hex → ошибка.
//! * AddrPort wire: «ip:port» (v4) / «[ip]:port» (v6); парсинг
//!   строгий (скобки для v6, порт обязателен).
//!
//! Скоуп (верификация эталона, D-47): клиентский realm-поток
//! (`client.go: offerNewRealm`) использует ТОЛЬКО `Connect`;
//! серверные эндпоинты (`Register`/`Deregister`/`Heartbeat`/
//! `ConnectResponse`/`Events`+SSE) принадлежат бинарю realm-сервера
//! (`realm/server.go`) — Aeris клиент, серверная ветвь вне скоупа
//! (AGENTS §3: мёртвые ветви запрещены).
//!
//! Отклонения (задокументированы):
//! * Цепочки причин Go (`E.Cause`) плоские в нашем [`Error`]: detail =
//!   внешняя причина («connect»,…), context = Display внутренней.
//! * Non-2xx маппится в [`ErrorKind::Io`] (ближайший класс; в Go
//!   типизации классов нет) — сообщение `StatusError` полностью в
//!   context.
//! * `netip` зоны («%25zone») не поддерживаются ([`SocketAddr`] их не
//!   имеет); в realm-контексте недостижимы (STUN/punch-адреса —
//!   маршрутизируемые).
//! * Тело ответа собирается целиком с капом 1 MiB (ограничение
//!   памяти, AGENTS §4; эталон стримит декодер — поведение для малых
//!   тел идентично).

use std::net::SocketAddr;

use serde::{Deserialize, Serialize, Serializer};

use crate::realm::punch::{NONCE_LEN, PunchMetadata};
use crate::realm::transport::{ControlReply, HttpControlTransport};
use crate::{Error, ErrorKind, Result};

/// Кап тела ошибки `checkStatus` (эталон `maxErrorBodySize`).
pub(crate) const MAX_ERROR_BODY: usize = 64 * 1024;

// ---------------------------------------------------------------------------
// url.PathEscape паритет
// ---------------------------------------------------------------------------

/// Keep-set `url.PathEscape` (оракул Go 1.27: 72 символа ASCII; всё
/// остальное — `%XX` верхним регистром).
const fn is_path_escape_keep(b: u8) -> bool {
    matches!(
        b,
        b'$' | b'&' | b'+' | b'-' | b'.' | b'0'..=b'9' | b':' | b'=' | b'@' | b'A'..=b'Z'
            | b'_' | b'a'..=b'z' | b'~'
    )
}

/// `url.PathEscape` паритет: байтовый проход (UTF-8 хвосты кодируются
/// посимвольно — паритет Go `shouldEscape` по байтам).
#[must_use]
pub(crate) fn path_escape(s: &str) -> String {
    const HEX: &[u8; 16] = b"0123456789ABCDEF";
    let mut out = String::with_capacity(s.len());
    for &b in s.as_bytes() {
        if is_path_escape_keep(b) {
            // ASCII из keep-set — валидный UTF-8.
            out.push(b as char);
        } else {
            out.push('%');
            out.push(HEX[(b >> 4) as usize] as char);
            out.push(HEX[(b & 0xF) as usize] as char);
        }
    }
    out
}

// ---------------------------------------------------------------------------
// AddrPort wire-кодек
// ---------------------------------------------------------------------------

/// Строковая форма `netip.AddrPort` (оракул): «ip:port» / «[ip]:port».
fn addr_to_wire(addr: SocketAddr) -> String {
    match addr {
        SocketAddr::V4(v4) => format!("{}:{}", v4.ip(), v4.port()),
        SocketAddr::V6(v6) => format!("[{}]:{}", v6.ip(), v6.port()),
    }
}

/// `netip.ParseAddrPort` паритет: строгий разбор (скобки обязательны
/// для v6; порт обязателен; зоны не поддерживаются — см. модуль-док).
fn addr_from_wire(s: &str) -> Result<SocketAddr> {
    s.parse::<SocketAddr>().map_err(|e| {
        Error::with_context(
            ErrorKind::InvalidFrame,
            "parse control address",
            e.to_string(),
        )
    })
}

fn addrs_from_wire(v: Option<Vec<String>>) -> Result<Vec<SocketAddr>> {
    match v {
        // Go: «null» → nil-слайс; вызывающая сторона трактует как пустой.
        None => Ok(Vec::new()),
        Some(items) => items.iter().map(|s| addr_from_wire(s)).collect(),
    }
}

/// Серилизуемый «Option<Vec<String>>» с семантикой Go: `None` →
/// `null` (без `skip_serializing_if`), `Some(vec![])` → `[]`.
struct WireAddrs<'a>(Option<&'a [SocketAddr]>);

impl Serialize for WireAddrs<'_> {
    fn serialize<S: Serializer>(&self, s: S) -> std::result::Result<S::Ok, S::Error> {
        match self.0 {
            None => s.serialize_none(),
            Some(addrs) => {
                let items: Vec<String> = addrs.iter().copied().map(addr_to_wire).collect();
                items.serialize(s)
            }
        }
    }
}

// ---------------------------------------------------------------------------
// PunchMetadata wire
// ---------------------------------------------------------------------------

///_hex_декод с паритетом Go `hex.DecodeString`: смешанный регистр,
/// нечётная длина / не-hex → ошибка.
fn hex_decode_strict(s: &str, what: &'static str) -> Result<Vec<u8>> {
    hex::decode(s).map_err(|e| {
        Error::with_context(
            ErrorKind::InvalidFrame,
            "decode control hex",
            format!("{what}: {e}"),
        )
    })
}

/// `decodeWireMetadata` паритет: строгие длины 16/32.
pub(crate) fn decode_wire_metadata(nonce_hex: &str, obfs_hex: &str) -> Result<PunchMetadata> {
    let nonce = hex_decode_strict(nonce_hex, "nonce")?;
    if nonce.len() != NONCE_LEN {
        return Err(Error::with_context(
            ErrorKind::InvalidFrame,
            "invalid nonce length",
            nonce.len().to_string(),
        ));
    }
    let obfs = hex_decode_strict(obfs_hex, "obfs")?;
    if obfs.len() != 32 {
        return Err(Error::with_context(
            ErrorKind::InvalidFrame,
            "invalid obfs length",
            obfs.len().to_string(),
        ));
    }
    let mut metadata = PunchMetadata {
        nonce: [0u8; NONCE_LEN],
        obfuscation_key: [0u8; 32],
    };
    metadata.nonce.copy_from_slice(&nonce);
    metadata.obfuscation_key.copy_from_slice(&obfs);
    Ok(metadata)
}

/// Wire-форма [`PunchMetadata`] (эталон `punchMetadataWire`).
#[derive(Serialize)]
struct PunchMetadataWire<'a> {
    addresses: WireAddrs<'a>,
    nonce: String,
    obfs: String,
}

/// Wire-ответ с метаданными (эталон `punchMetadataWire` — decode).
#[derive(Deserialize)]
struct PunchMetadataWireOut {
    #[serde(default)]
    addresses: Option<Vec<String>>,
    #[serde(default)]
    nonce: String,
    #[serde(default)]
    obfs: String,
}

// ---------------------------------------------------------------------------
// StatusError
// ---------------------------------------------------------------------------

/// Ошибка статуса control-канала (эталон `StatusError`): формат
/// «control {code}/{errorCode}: {message}» (сообщение — при
/// непустом).
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct StatusError {
    pub(crate) status_code: u16,
    pub(crate) error_code: String,
    pub(crate) message: String,
}

impl std::fmt::Display for StatusError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        if self.message.is_empty() {
            write!(f, "control {}/{}", self.status_code, self.error_code)
        } else {
            write!(
                f,
                "control {}/{}: {}",
                self.status_code, self.error_code, self.message
            )
        }
    }
}

/// `errorResponse` (эталон): поля `error` / `message`; декод-ошибки
/// игнорируются (пустая структура).
#[derive(Deserialize)]
struct ErrorResponseOut {
    #[serde(default)]
    error: String,
    #[serde(default)]
    message: String,
}

/// `checkStatus` паритет: 2xx → Ok; иначе тело ≤ 64KB + декод
/// (ошибки игнорировать) → [`StatusError`].
fn check_status(reply: &ControlReply) -> Result<()> {
    if (200..300).contains(&reply.status) {
        return Ok(());
    }
    Err(status_error(reply.status, &reply.body))
}

/// Сборка ошибки статуса по коду + телу (паритет `checkStatus`:
/// тело ≤ 64KB, декод-ошибки игнорируются).
fn status_error(status: u16, body: &[u8]) -> Error {
    let mut truncated: &[u8] = body;
    if truncated.len() > MAX_ERROR_BODY {
        truncated = &truncated[..MAX_ERROR_BODY];
    }
    // Ошибки декода игнорируются (паритет `_ = json...Decode`).
    let parsed: ErrorResponseOut = serde_json::from_slice(truncated).unwrap_or(ErrorResponseOut {
        error: String::new(),
        message: String::new(),
    });
    Error::with_context(
        ErrorKind::Io,
        "control status",
        StatusError {
            status_code: status,
            error_code: parsed.error,
            message: parsed.message,
        }
        .to_string(),
    )
}

// ---------------------------------------------------------------------------
// ControlClient
// ---------------------------------------------------------------------------

/// Ответ `Connect` (эталон `ConnectResponse`).
#[derive(Clone, Debug)]
pub(crate) struct ConnectResponse {
    pub(crate) addresses: Vec<SocketAddr>,
    pub(crate) punch_metadata: PunchMetadata,
}

/// Control-клиент realm (эталон `ControlClient`): клиентский API —
/// конструктор + [`ControlClient::connect`] (серверные эндпоинты —
/// вне скоупа, см. модуль-док).
pub(crate) struct ControlClient {
    server_url: String,
    token: String,
    transport: HttpControlTransport,
}

impl std::fmt::Debug for ControlClient {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        // Токен — СЕКРЕТ (AGENTS §2): не печатается.
        f.debug_struct("ControlClient")
            .field("server_url", &self.server_url)
            .field("token", &"<redacted>")
            .field("transport", &self.transport)
            .finish()
    }
}

impl ControlClient {
    /// `NewControlClient` паритет: пустой `serverURL` → ошибка;
    /// `TrimRight("/")`.
    pub(crate) fn new(
        server_url: &str,
        token: &str,
        transport: HttpControlTransport,
    ) -> Result<Self> {
        if server_url.is_empty() {
            return Err(Error::new(
                ErrorKind::InvalidConfig,
                "control server URL is required",
            ));
        }
        Ok(Self {
            server_url: server_url.trim_end_matches('/').to_string(),
            token: token.to_string(),
            transport,
        })
    }

    /// `realmURL` паритет: `serverURL + "/v1/" + PathEscape(realmID) +
    /// subPath`.
    #[must_use]
    fn realm_url(&self, realm_id: &str, sub_path: &str) -> String {
        format!(
            "{}/v1/{}{}",
            self.server_url,
            path_escape(realm_id),
            sub_path
        )
    }

    /// Заголовки `doJSON` паритет: Content-Type — только при теле;
    /// Authorization — только при непустом токене.
    fn json_headers(has_body: bool, token: &str) -> Vec<(String, String)> {
        let mut headers = Vec::new();
        if has_body {
            headers.push(("content-type".to_string(), "application/json".to_string()));
        }
        if !token.is_empty() {
            headers.push(("authorization".to_string(), format!("Bearer {token}")));
        }
        headers
    }

    /// `doJSON` паритет: запрос (тело — при наличии), заголовки,
    /// статус, декод ОДНОГО значения (хвост игнорируется).
    async fn do_json(
        &self,
        method: hyper::Method,
        url_path: &str,
        token: &str,
        body: Option<Vec<u8>>,
    ) -> Result<ControlReply> {
        let headers = Self::json_headers(body.is_some(), token);
        let reply = self
            .transport
            .request(method, url_path, headers, body)
            .await?;
        check_status(&reply)?;
        Ok(reply)
    }

    /// Декод ОДНОГО JSON-значения из тела (паритет
    /// `json.NewDecoder(body).Decode`): хвост игнорируется (ленивый
    /// итератор читает РОВНО одно значение); пустое тело / битое
    /// значение → «decode response».
    fn decode_one<T: serde::de::DeserializeOwned>(body: &[u8]) -> Result<T> {
        let mut values = serde_json::Deserializer::from_slice(body).into_iter();
        match values.next() {
            // Пустое тело / одни пробелы → паритет io.EOF эталона.
            None => Err(Error::new(ErrorKind::Io, "decode response")),
            Some(Err(e)) => Err(Error::with_context(
                ErrorKind::Io,
                "decode response",
                e.to_string(),
            )),
            Some(Ok(value)) => Ok(value),
        }
    }

    /// `Connect` (POST /v1/<id>/connect): тело = метаданные punch
    /// (адреса + hex nonce/obfs); ответ — метаданные пира.
    pub(crate) async fn connect(
        &self,
        realm_id: &str,
        addresses: &[SocketAddr],
        metadata: &PunchMetadata,
    ) -> Result<ConnectResponse> {
        let body = serde_json::to_vec(&PunchMetadataWire {
            addresses: WireAddrs(Some(addresses)),
            nonce: hex::encode(metadata.nonce),
            obfs: hex::encode(metadata.obfuscation_key),
        })
        .map_err(|e| Error::with_context(ErrorKind::Io, "marshal request", e.to_string()))?;
        let reply = self
            .do_json(
                hyper::Method::POST,
                &self.realm_url(realm_id, "/connect"),
                &self.token,
                Some(body),
            )
            .await
            .map_err(|e| Self::cause("connect", e))?;
        let raw: PunchMetadataWireOut =
            Self::decode_one(&reply.body).map_err(|e| Self::cause("connect", e))?;
        let addr_list = addrs_from_wire(raw.addresses).map_err(|e| Self::cause("connect", e))?;
        let punch_metadata = decode_wire_metadata(&raw.nonce, &raw.obfs)
            .map_err(|e| Self::cause("decode connect response metadata", e))?;
        Ok(ConnectResponse {
            addresses: addr_list,
            punch_metadata,
        })
    }

    /// Плоская обёртка причины (отклонение: цепочки Go плоские).
    fn cause(what: &'static str, e: Error) -> Error {
        Error::with_context(e.kind(), what, e.to_string())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    // -- path_escape (оракул Go 1.27: полный ASCII-скор) ------------------

    #[test]
    fn path_escape_keep_set_exact() {
        // KEEP(72): "$&+-.0-9:=@A-Z_a-z~" — оракул-вектор.
        let keep = "$&+-.0123456789:=@ABCDEFGHIJKLMNOPQRSTUVWXYZ_abcdefghijklmnopqrstuvwxyz~";
        assert_eq!(path_escape(keep), keep);
        // ESC-символы (выборка оракула).
        assert_eq!(path_escape(" "), "%20");
        assert_eq!(path_escape("%"), "%25");
        assert_eq!(path_escape("!"), "%21");
        assert_eq!(path_escape("'"), "%27");
        assert_eq!(path_escape("("), "%28");
        assert_eq!(path_escape(")"), "%29");
        assert_eq!(path_escape("*"), "%2A");
        assert_eq!(path_escape(","), "%2C");
        assert_eq!(path_escape("/"), "%2F");
        assert_eq!(path_escape(";"), "%3B");
        assert_eq!(path_escape("<"), "%3C");
        assert_eq!(path_escape(">"), "%3E");
        assert_eq!(path_escape("["), "%5B");
        assert_eq!(path_escape("\\"), "%5C");
        assert_eq!(path_escape("]"), "%5D");
        assert_eq!(path_escape("^"), "%5E");
        assert_eq!(path_escape("`"), "%60");
        assert_eq!(path_escape("{"), "%7B");
        assert_eq!(path_escape("|"), "%7C");
        assert_eq!(path_escape("}"), "%7D");
        assert_eq!(path_escape("\t"), "%09");
        assert_eq!(path_escape("\n"), "%0A");
        // Не-ASCII: UTF-8 байты → верхний регистр (оракул "héllo").
        assert_eq!(path_escape("héllo"), "h%C3%A9llo");
    }

    #[test]
    fn path_escape_oracle_vectors() {
        // Векторы оракула (escape.go): составные строки.
        assert_eq!(path_escape("plain-id"), "plain-id");
        assert_eq!(path_escape("a/b"), "a%2Fb");
        assert_eq!(path_escape("a?b"), "a%3Fb");
        assert_eq!(path_escape("a:b"), "a:b");
        assert_eq!(path_escape("a@b"), "a@b");
        assert_eq!(path_escape("a=b"), "a=b");
        assert_eq!(path_escape("a+b"), "a+b");
        assert_eq!(path_escape("a$b"), "a$b");
        assert_eq!(path_escape("a&b"), "a&b");
        assert_eq!(path_escape("a b"), "a%20b");
        assert_eq!(path_escape("%2F"), "%252F");
        assert_eq!(path_escape("100%"), "100%25");
        assert_eq!(path_escape(""), "");
        assert_eq!(path_escape("-_.~"), "-_.~");
    }

    // -- realmURL ----------------------------------------------------------

    #[test]
    fn realm_url_trims_and_escapes() {
        let client = ControlClient::new(
            "http://127.0.0.1:8080/base/",
            "tok",
            crate::realm::transport::HttpControlTransport::for_test(),
        )
        .expect("client");
        // TrimRight("/") + "/v1/" + PathEscape + subPath.
        assert_eq!(
            client.realm_url("realm id/x", "/connect"),
            "http://127.0.0.1:8080/base/v1/realm%20id%2Fx/connect"
        );
        // Множественные '/' срезаются (TrimRight — все).
        let client2 = ControlClient::new(
            "http://h///",
            "",
            crate::realm::transport::HttpControlTransport::for_test(),
        )
        .expect("client2");
        assert_eq!(client2.realm_url("r", ""), "http://h/v1/r");
        // Пустой URL → ошибка.
        assert!(
            ControlClient::new(
                "",
                "",
                crate::realm::transport::HttpControlTransport::for_test()
            )
            .is_err()
        );
    }

    // -- decode_wire_metadata ----------------------------------------------

    #[test]
    fn decode_wire_metadata_exact_lengths() {
        let nonce = "aa".repeat(16);
        let obfs = "bb".repeat(32);
        let meta = decode_wire_metadata(&nonce, &obfs).expect("валидные длины");
        assert!(meta.nonce.iter().all(|&b| b == 0xAA));
        assert!(meta.obfuscation_key.iter().all(|&b| b == 0xBB));
        // Смешанный регистр — паритет Go hex.DecodeString.
        let mixed = format!("{}{}", "A1".repeat(8), "a1".repeat(8));
        assert!(decode_wire_metadata(&mixed, &obfs).is_ok());
        // Нечётная длина / не-hex / короткая длина.
        assert!(decode_wire_metadata("aaa", &obfs).is_err());
        assert!(decode_wire_metadata("zz", &obfs).is_err());
        assert!(decode_wire_metadata(&nonce, "cc").is_err());
        assert!(decode_wire_metadata(&nonce, &format!("{}{}", "bb".repeat(16), "c")).is_err());
    }

    // -- AddrPort wire ------------------------------------------------------

    #[test]
    fn addr_wire_roundtrip() {
        // Оракул-векторы (JSON из escape.go).
        for (input, expected) in [
            ("1.2.3.4:80", "1.2.3.4:80"),
            ("[2001:db8::1]:443", "[2001:db8::1]:443"),
            ("1.2.3.4:0", "1.2.3.4:0"),
            ("[::]:80", "[::]:80"),
        ] {
            let addr = addr_from_wire(input).expect("parse");
            assert_eq!(addr_to_wire(addr), expected);
        }
        // Строгий парсинг: без порта / без скобок у v6 / мусор.
        assert!(addr_from_wire("1.2.3.4").is_err());
        assert!(addr_from_wire("[2001:db8::1]").is_err());
        assert!(addr_from_wire("2001:db8::1:80").is_err());
        assert!(addr_from_wire("").is_err());
        // v4-mapped в скобках → V6 (паритет netip: Is4() == false).
        let mapped = addr_from_wire("[::ffff:1.2.3.4]:80").expect("mapped");
        assert!(matches!(mapped, SocketAddr::V6(_)));
        assert_eq!(addr_to_wire(mapped), "[::ffff:1.2.3.4]:80");
    }

    // -- StatusError / check_status ----------------------------------------

    #[test]
    fn status_error_format_parity() {
        let e = StatusError {
            status_code: 404,
            error_code: "not_found".into(),
            message: "realm not found".into(),
        };
        assert_eq!(e.to_string(), "control 404/not_found: realm not found");
        let e2 = StatusError {
            status_code: 500,
            error_code: String::new(),
            message: String::new(),
        };
        assert_eq!(e2.to_string(), "control 500/");
    }

    #[test]
    fn check_status_accepts_2xx_and_builds_errors() {
        let ok = ControlReply {
            status: 204,
            body: b"{}".to_vec(),
        };
        assert!(check_status(&ok).is_ok());
        let bad = ControlReply {
            status: 403,
            body: br#"{"error":"forbidden","message":"nope"}"#.to_vec(),
        };
        let err = check_status(&bad).expect_err("403");
        assert_eq!(err.kind(), ErrorKind::Io);
        assert_eq!(err.detail(), "control status");
        assert_eq!(err.context(), Some("control 403/forbidden: nope"));
        // Битый JSON в теле → пустые поля (паритет: декод-ошибки игнор).
        let bad2 = ControlReply {
            status: 400,
            body: b"not json".to_vec(),
        };
        let err2 = check_status(&bad2).expect_err("400");
        assert_eq!(err2.context(), Some("control 400/"));
        // Тело > 64KB — обрезка (паритет LimitReader).
        let mut big = br#"{"error":"e","message":""#.to_vec();
        big.extend(std::iter::repeat_n(b'a', MAX_ERROR_BODY));
        let bad3 = ControlReply {
            status: 418,
            body: big,
        };
        let err3 = check_status(&bad3).expect_err("418");
        // Обрезанное тело → декод-ошибка → пустые поля.
        assert_eq!(err3.context(), Some("control 418/"));
    }

    // -- decode_one (паритет json.Decoder) ----------------------------------

    #[derive(Deserialize)]
    struct TtlOut {
        #[serde(default)]
        ttl: i64,
    }

    #[test]
    fn decode_one_ignores_trailing() {
        // Оракул: DECODER trailing => ttl=5 err=<nil>.
        let v: TtlOut =
            ControlClient::decode_one(br#"{"ttl":5} trailing garbage"#).expect("первое значение");
        assert_eq!(v.ttl, 5);
        // Пустое тело → ошибка.
        assert!(ControlClient::decode_one::<TtlOut>(b"").is_err());
        // Unmarshal-строгость (оракул: trailing → ошибка): строгий
        // разбор (from_slice) — отдельная семантика, не decode_one.
        assert!(serde_json::from_slice::<TtlOut>(br#"{"ttl":5} trailing"#).is_err());
    }

    // -- заголовки doJSON ----------------------------------------------------

    #[test]
    fn json_headers_rules() {
        // Тело + токен.
        let h = ControlClient::json_headers(true, "tok");
        assert_eq!(h.len(), 2);
        // Без тела + токен.
        let h = ControlClient::json_headers(false, "tok");
        assert_eq!(h.len(), 1);
        assert_eq!(h[0].0, "authorization");
        // Тело + пустой токен → только Content-Type.
        let h = ControlClient::json_headers(true, "");
        assert_eq!(h.len(), 1);
        assert_eq!(h[0].0, "content-type");
        // Нет тела + пустой токен → пусто.
        assert!(ControlClient::json_headers(false, "").is_empty());
    }
}
