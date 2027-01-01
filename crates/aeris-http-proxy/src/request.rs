//! CONNECT request grammar (паритет mihomo `shakeHandContext` @
//! `af0c8cd6` adapter/outbound/http.go:91-124).

use crate::{Error, ErrorKind, Result};
use base64::Engine as _;

/// Basic credential for `Proxy-Authorization` (parity reference
/// `base64.StdEncoding.EncodeToString(user + ":" + pass)`, http.go:110-111).
/// Secret material — `Debug` redacts it (AGENTS §2).
#[derive(Clone)]
pub struct BasicAuth {
    encoded: String,
}

impl std::fmt::Debug for BasicAuth {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        // Redacted: учётные данные — никогда не рендерятся (§2;
        // прецедент aeris-socks5 Socks5User).
        f.write_str("BasicAuth(<redacted>)")
    }
}

impl BasicAuth {
    /// Build the credential. BOTH parts must be non-empty: the reference
    /// gate is `h.user != "" && h.pass != ""` (http.go:109) — an empty
    /// part means NO credentials are sent (the wiring layer decides that;
    /// this constructor fails closed if asked to encode an empty part).
    ///
    /// # Errors
    ///
    /// [`ErrorKind::InvalidCredential`] — пустая часть учётных данных.
    pub fn new(username: &str, password: &str) -> Result<Self> {
        if username.is_empty() || password.is_empty() {
            return Err(Error::new(
                ErrorKind::InvalidCredential,
                "empty basic credential part",
            ));
        }
        // Parity: standard alphabet, padded (Go `StdEncoding`).
        let encoded =
            base64::engine::general_purpose::STANDARD.encode(format!("{username}:{password}"));
        Ok(Self { encoded })
    }

    /// The base64 payload of the header value (the caller prefixes
    /// `Basic `).
    #[must_use]
    pub fn encoded_value(&self) -> &str {
        &self.encoded
    }
}

/// Format the CONNECT target host:port — parity `net.JoinHostPort`
/// (Go stdlib: a host carrying a colon is bracketed; an IPv6 literal
/// always carries one).
///
/// Fail-closed: the host must be free of control/whitespace bytes (the
/// target rides the request line AND the `Host` header — injection
/// refusal) and an unbracketed colon form is ambiguous.
///
/// # Errors
///
/// [`ErrorKind::InvalidTarget`] — хост с управляющими/пробельными байтами
/// или неоднозначная двоичная форма.
pub fn format_connect_target(host: &str, port: u16) -> Result<String> {
    if host.parse::<std::net::Ipv6Addr>().is_ok() {
        return Ok(format!("[{host}]:{port}"));
    }
    if host.is_empty() || host.contains(':') {
        // Ambiguous form (a bare colon would double-bracket under
        // JoinHostPort semantics; empty host is never a valid target).
        return Err(Error::new(
            ErrorKind::InvalidTarget,
            "ambiguous or empty connect target host",
        ));
    }
    for byte in host.bytes() {
        // C0 control bytes, space, DEL: the reference builds the target
        // from trusted metadata; Aeris refuses injection shapes (the
        // value rides the request line and the Host header).
        if byte <= 0x20 || byte == 0x7f {
            return Err(Error::new(
                ErrorKind::InvalidTarget,
                "connect target host carries control or whitespace bytes",
            ));
        }
    }
    Ok(format!("{host}:{port}"))
}

/// Is the byte an RFC 7230 `tchar` (header-name grammar)?
pub(crate) fn is_token_byte(byte: u8) -> bool {
    matches!(
        byte,
        b'!' | b'#' | b'$' | b'%' | b'&' | b'\'' | b'*' | b'+' | b'-' | b'.' | b'^' | b'_' | b'`'
            | b'|' | b'~' | b'0'..=b'9' | b'a'..=b'z' | b'A'..=b'Z'
    )
}

/// Validate a custom header name (non-empty RFC 7230 token).
///
/// # Errors
///
/// [`ErrorKind::InvalidHeaderName`] — не-токен или пустое имя.
pub fn validate_header_name(name: &str) -> Result<()> {
    if name.is_empty() || !name.bytes().all(is_token_byte) {
        return Err(Error::new(
            ErrorKind::InvalidHeaderName,
            "header name is not an RFC 7230 token",
        ));
    }
    Ok(())
}

/// Validate a custom header value: SP/HTAB + visible ASCII only (parity
/// of the reference read-side grammar `textproto` `validHeaderFieldValue`;
/// CR/LF/control bytes are an injection shape — refusal).
///
/// # Errors
///
/// [`ErrorKind::InvalidHeaderValue`] — управляющие/невидимые байты.
pub fn validate_header_value(value: &str) -> Result<()> {
    for byte in value.bytes() {
        if byte != b' ' && byte != b'\t' && !byte.is_ascii_graphic() {
            return Err(Error::new(
                ErrorKind::InvalidHeaderValue,
                "header value carries control or non-ASCII bytes",
            ));
        }
    }
    Ok(())
}

/// Build the CONNECT request bytes (parity `shakeHandContext`).
///
/// Order (deterministic divergence from the reference map iteration —
/// module doc): request line; defaults `Host`/`User-Agent`/
/// `Proxy-Connection`; custom headers (exact-name override of a default,
/// otherwise append — parity of the reference map assignment); the
/// credential header LAST (it overrides a custom `Proxy-Authorization`,
/// parity of the reference assignment order http.go:109-112).
///
/// # Errors
///
/// [`ErrorKind::InvalidTarget`] / [`ErrorKind::InvalidHeaderName`] /
/// [`ErrorKind::InvalidHeaderValue`] — грамматика выше.
pub fn build_connect_request(
    target: &str,
    auth: Option<&BasicAuth>,
    headers: &[(String, String)],
) -> Result<Vec<u8>> {
    // The target already passed `format_connect_target` (validated);
    // re-check the injected value shape defensively (the codec never
    // trusts its caller).
    for byte in target.bytes() {
        if byte <= 0x20 || byte == 0x7f {
            return Err(Error::new(
                ErrorKind::InvalidTarget,
                "connect target carries control or whitespace bytes",
            ));
        }
    }
    // Defaults (reference http.go:99-103).
    let mut entries: Vec<(String, String)> = vec![
        ("Host".to_owned(), target.to_owned()),
        ("User-Agent".to_owned(), "Go-http-client/1.1".to_owned()),
        ("Proxy-Connection".to_owned(), "Keep-Alive".to_owned()),
    ];
    // Custom headers: exact-name override (Go map keys are case-
    // sensitive: a custom `host` does NOT override the default `Host` —
    // both ride; parity of the map-assignment semantics).
    for (name, value) in headers {
        validate_header_name(name)?;
        validate_header_value(value)?;
        match entries.iter_mut().find(|(existing, _)| existing == name) {
            Some(slot) => slot.1 = value.clone(),
            None => entries.push((name.clone(), value.clone())),
        }
    }
    // Credential header LAST (parity: http.go:109-112 — the reference
    // assigns `Proxy-Authorization` after the custom-header loop).
    if let Some(auth) = auth {
        let value = format!("Basic {}", auth.encoded_value());
        match entries
            .iter_mut()
            .find(|(existing, _)| existing == "Proxy-Authorization")
        {
            Some(slot) => slot.1 = value,
            None => entries.push(("Proxy-Authorization".to_owned(), value)),
        }
    }
    let mut buf = Vec::with_capacity(128);
    buf.extend_from_slice(format!("CONNECT {target} HTTP/1.1\r\n").as_bytes());
    for (name, value) in &entries {
        buf.extend_from_slice(name.as_bytes());
        buf.extend_from_slice(b": ");
        buf.extend_from_slice(value.as_bytes());
        buf.extend_from_slice(b"\r\n");
    }
    buf.extend_from_slice(b"\r\n");
    Ok(buf)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn target_formats_join_host_port_semantics() {
        // Parity net.JoinHostPort: IPv6 literal bracketed.
        assert_eq!(
            format_connect_target("2001:db8::1", 443).expect("v6"),
            "[2001:db8::1]:443"
        );
        assert_eq!(
            format_connect_target("203.0.113.9", 80).expect("v4"),
            "203.0.113.9:80"
        );
        assert_eq!(
            format_connect_target("example.com", 8080).expect("domain"),
            "example.com:8080"
        );
        // Fail-closed shapes.
        assert!(format_connect_target("", 80).is_err());
        assert!(format_connect_target("bad host", 80).is_err());
        assert!(format_connect_target("bad\nhost", 80).is_err());
        assert!(format_connect_target("a:b", 80).is_err());
    }

    #[test]
    fn basic_auth_parity_vector() {
        // Go `base64.StdEncoding("user:pass")` — "user:pass" =
        // "dXNlcjpwYXNz" (стандартный алфавит, с выравниванием).
        let auth = BasicAuth::new("user", "pass").expect("auth");
        assert_eq!(auth.encoded_value(), "dXNlcjpwYXNz");
        // Пустая часть — отказ (гейт BOTH non-empty, http.go:109).
        assert!(BasicAuth::new("", "pass").is_err());
        assert!(BasicAuth::new("user", "").is_err());
        // Debug редуцирует (§2).
        let debug = format!("{auth:?}");
        assert!(!debug.contains("user"));
        assert!(!debug.contains("pass"));
        assert!(!debug.contains("dXNlcjpwYXNz"));
    }

    #[test]
    fn header_validation_gates() {
        validate_header_name("X-Custom").expect("token");
        assert!(validate_header_name("").is_err());
        assert!(validate_header_name("bad name").is_err());
        assert!(validate_header_name("bad\nname").is_err());
        validate_header_value("plain value").expect("graphic");
        validate_header_value("tab\tand space").expect("lws");
        assert!(validate_header_value("crlf\r\ninjected").is_err());
        assert!(validate_header_value("nul\0byte").is_err());
        // Невидимые/не-ASCII — отказ (паритет read-грамматики эталона).
        assert!(validate_header_value("del\x7f").is_err());
    }

    #[test]
    fn request_defaults_and_order() {
        let request = build_connect_request("198.51.100.7:443", None, &[]).expect("request");
        let text = String::from_utf8(request).expect("utf8");
        assert!(text.starts_with("CONNECT 198.51.100.7:443 HTTP/1.1\r\n"));
        assert!(text.contains("Host: 198.51.100.7:443\r\n"));
        assert!(text.contains("User-Agent: Go-http-client/1.1\r\n"));
        assert!(text.contains("Proxy-Connection: Keep-Alive\r\n"));
        // Терминатор — пустая строка.
        assert!(text.ends_with("\r\n\r\n"));
        // Без учётных данных — заголовка авторизации НЕТ.
        assert!(!text.contains("Proxy-Authorization"));
    }

    #[test]
    fn custom_headers_override_and_auth_last() {
        let headers = vec![
            // Точное переопределение дефолта (паритет map-семантики).
            ("Host".to_owned(), "override.example:443".to_owned()),
            // Регистр значим: `host` НЕ переопределяет `Host` (обе едут).
            ("host".to_owned(), "lower.example".to_owned()),
            // Кастомный Proxy-Authorization — ПЕРЕКРЫВАЕТСЯ учётными
            // данными (паритет порядка присвоения http.go:109-112).
            ("Proxy-Authorization".to_owned(), "Basic custom".to_owned()),
        ];
        let auth = BasicAuth::new("alice", "s3cret").expect("auth");
        let request =
            build_connect_request("example.com:443", Some(&auth), &headers).expect("request");
        let text = String::from_utf8(request).expect("utf8");
        // Дефолт Host перекрыт; `host` (строчными) — отдельная строка.
        assert!(text.contains("Host: override.example:443\r\n"));
        assert!(text.contains("host: lower.example\r\n"));
        // Учётные данные ПЕРЕКРЫЛИ кастомный Proxy-Authorization.
        assert!(text.contains(&format!(
            "Proxy-Authorization: Basic {}\r\n",
            auth.encoded_value()
        )));
        assert!(!text.contains("Basic custom"));
        // Учётные данные — ПОСЛЕДНИЙ заголовок перед пустой строкой.
        assert!(text.contains("Proxy-Authorization"));
        let auth_pos = text.find("Proxy-Authorization").expect("auth header");
        let terminator = text.rfind("\r\n\r\n").expect("terminator");
        assert!(auth_pos < terminator);
    }

    #[test]
    fn request_rejects_injection_shapes() {
        // Имя — не токен.
        let headers = vec![("Bad Name".to_owned(), "v".to_owned())];
        assert!(build_connect_request("h:1", None, &headers).is_err());
        // Значение — CRLF-инъекция.
        let headers = vec![("X-Test".to_owned(), "v\r\nInjected: yes".to_owned())];
        assert!(build_connect_request("h:1", None, &headers).is_err());
        // Цель — управляющие байты (защита в глубину).
        assert!(build_connect_request("h\r\n:1", None, &[]).is_err());
    }
}
