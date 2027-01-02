//! SOCKS5 client handshake over a generic stream: greeting, RFC 1929
//! username/password auth sub-negotiation, CONNECT (command `0x01`) and
//! UDP ASSOCIATE (command `0x03`) requests.
//!
//! The handshake consumes the stream ONLY up to the reply frame; after a
//! successful CONNECT the stream is raw bidirectional bytes (no response
//! header - contrast VMess/Trojan). After a successful UDP ASSOCIATE the
//! stream stays alive as the association control channel (RFC 1928 §7:
//! the association terminates when the TCP connection terminates).

use tokio::io::{AsyncReadExt, AsyncWriteExt};

use crate::wire::{Socks5Address, read_exact, write_all};
use crate::{Error, ErrorKind, Result};

/// Protocol version byte (RFC 1928).
const VERSION: u8 = 5;
/// Greeting method: no authentication.
const METHOD_NONE: u8 = 0x00;
/// Greeting method: username/password (RFC 1929).
const METHOD_USERPASS: u8 = 0x02;
/// Request command: CONNECT.
const CMD_CONNECT: u8 = 0x01;
/// Request command: UDP ASSOCIATE.
const CMD_UDP_ASSOCIATE: u8 = 0x03;

/// SOCKS5 credentials (RFC 1929 username/password).
///
/// `Debug` deliberately prints LENGTHS ONLY - credentials never reach
/// logs (aeris-trojan secret discipline).
#[derive(Clone)]
pub struct Socks5User<'a> {
    username: &'a str,
    password: &'a str,
}

impl<'a> Socks5User<'a> {
    /// Validate + construct credentials.
    ///
    /// Fail-closed over the reference: u8 length prefixes cap both fields
    /// at 255 bytes (RFC 1929 `MaxAuthLen`); the reference truncates
    /// silently (wire corruption), Aeris rejects. An empty username is
    /// rejected (the reference adapter treats an empty username as "no
    /// credentials" and never sends them).
    pub fn new(username: &'a str, password: &'a str) -> Result<Self> {
        if username.is_empty() {
            return Err(Error::new(
                ErrorKind::InvalidAddress,
                "empty username (use no credentials instead)",
            ));
        }
        if username.len() > crate::MAX_AUTH_LEN {
            return Err(Error::new(
                ErrorKind::InvalidAddress,
                "username longer than 255 bytes",
            ));
        }
        if password.len() > crate::MAX_AUTH_LEN {
            return Err(Error::new(
                ErrorKind::InvalidAddress,
                "password longer than 255 bytes",
            ));
        }
        Ok(Self { username, password })
    }

    /// Username (caller-owned borrow).
    #[must_use]
    pub fn username(&self) -> &'a str {
        self.username
    }

    /// Password (caller-owned borrow).
    #[must_use]
    pub fn password(&self) -> &'a str {
        self.password
    }
}

impl std::fmt::Debug for Socks5User<'_> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        // Lengths only - never the credential material itself.
        f.debug_struct("Socks5User")
            .field("username_len", &self.username.len())
            .field("password_len", &self.password.len())
            .finish()
    }
}

/// CONNECT handshake (reference `ClientHandshake(CmdConnect)` + adapter
/// `DialContext`): greeting -> optional auth -> request -> reply. Returns
/// the server-bound address from the reply (informational for CONNECT).
pub async fn handshake_connect<S>(
    stream: &mut S,
    target: &Socks5Address,
    user: Option<&Socks5User<'_>>,
) -> Result<Socks5Address>
where
    S: AsyncReadExt + AsyncWriteExt + Unpin,
{
    greet(stream, user).await?;
    request(stream, CMD_CONNECT, Some(target)).await
}

/// UDP ASSOCIATE handshake (reference adapter `ListenPacketContext`):
/// greeting -> optional auth -> ASSOCIATE request with an UNSPECIFIED
/// IPv4 bind (`0.0.0.0:0`, reference `AddrFromStdAddrPort(IPv4Unspecified,
/// 0)`) -> reply. Returns the server-bound UDP address; the caller turns
/// it into a local bind via [`crate::udp::relay_destination`] (назначение)
/// + [`crate::udp::relay_bind_address`] (семейство привязки — AUD-T3A-05).
pub async fn handshake_udp_associate<S>(
    stream: &mut S,
    user: Option<&Socks5User<'_>>,
) -> Result<Socks5Address>
where
    S: AsyncReadExt + AsyncWriteExt + Unpin,
{
    greet(stream, user).await?;
    let unspecified =
        Socks5Address::from_ip(std::net::IpAddr::V4(std::net::Ipv4Addr::UNSPECIFIED), 0);
    request(stream, CMD_UDP_ASSOCIATE, Some(&unspecified)).await
}

/// Greeting + method selection + optional RFC 1929 auth sub-negotiation.
async fn greet<S>(stream: &mut S, user: Option<&Socks5User<'_>>) -> Result<()>
where
    S: AsyncReadExt + AsyncWriteExt + Unpin,
{
    let method = if user.is_some() {
        METHOD_USERPASS
    } else {
        METHOD_NONE
    };
    write_all(stream, &[VERSION, 1, method]).await?;

    let mut selection = [0u8; 2];
    read_exact(stream, &mut selection).await?;
    if selection[0] != VERSION {
        return Err(Error::new(ErrorKind::BadVersion, "greeting version"));
    }
    match selection[1] {
        METHOD_NONE => Ok(()),
        METHOD_USERPASS => match user {
            Some(user) => auth(stream, user).await,
            None => Err(Error::new(
                ErrorKind::AuthFailed,
                "server selected password auth, client has no credentials",
            )),
        },
        _ => Err(Error::new(
            ErrorKind::AuthFailed,
            "server selected an unsupported auth method",
        )),
    }
}

/// RFC 1929 username/password sub-negotiation: `{1, ULEN, USER, PLEN,
/// PASS}` -> server status byte `0x00` = accepted.
async fn auth<S>(stream: &mut S, user: &Socks5User<'_>) -> Result<()>
where
    S: AsyncReadExt + AsyncWriteExt + Unpin,
{
    let username = user.username().as_bytes();
    let password = user.password().as_bytes();

    let mut auth_msg = Vec::with_capacity(2 + username.len() + password.len());
    auth_msg.push(0x01); // auth protocol version (RFC 1929)
    auth_msg.push(username.len() as u8); // lengths validated <= 255 at construction
    auth_msg.extend_from_slice(username);
    auth_msg.push(password.len() as u8);
    auth_msg.extend_from_slice(password);
    write_all(stream, &auth_msg).await?;

    let mut status = [0u8; 2];
    read_exact(stream, &mut status).await?;
    // Mirror of the reference: the status byte is checked; the version
    // byte of the sub-negotiation reply is not (reference parity).
    if status[1] != 0x00 {
        return Err(Error::new(
            ErrorKind::AuthFailed,
            "rejected username/password",
        ));
    }
    Ok(())
}

/// Request frame `{VER, CMD, RSV, ADDR}` + reply frame `{VER, REP, RSV,
/// BND.ADDR}`.
///
/// Divergence (documented, crate docs): the reference does NOT check the
/// reply VER/REP bytes; Aeris validates both (fail-closed superset -
/// compliant servers are unaffected).
async fn request<S>(
    stream: &mut S,
    command: u8,
    target: Option<&Socks5Address>,
) -> Result<Socks5Address>
where
    S: AsyncReadExt + AsyncWriteExt + Unpin,
{
    let header = [VERSION, command, 0x00];
    write_all(stream, &header).await?;
    if let Some(target) = target {
        write_all(stream, &target.encode()).await?;
    }

    let mut reply = [0u8; 3];
    read_exact(stream, &mut reply).await?;
    if reply[0] != VERSION {
        return Err(Error::new(ErrorKind::BadVersion, "reply version"));
    }
    if reply[1] != 0x00 {
        return Err(Error::new(
            ErrorKind::ServerReply(reply[1]),
            reply_message(reply[1]),
        ));
    }

    Socks5Address::decode_async(stream).await
}

/// Static diagnostic message for a RFC 1928 §6 reply code.
fn reply_message(code: u8) -> &'static str {
    match code {
        0x01 => "general SOCKS server failure",
        0x02 => "connection not allowed by ruleset",
        0x03 => "network unreachable",
        0x04 => "host unreachable",
        0x05 => "connection refused",
        0x06 => "TTL expired",
        0x07 => "command not supported",
        0x08 => "address type not supported",
        _ => "server refused the request",
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn user_validation() {
        assert!(Socks5User::new("user", "pass").is_ok());
        assert!(Socks5User::new("", "pass").is_err());
        assert!(Socks5User::new("user", "").is_ok()); // empty password allowed
        assert!(Socks5User::new(&"u".repeat(256), "p").is_err());
        assert!(Socks5User::new("u", &"p".repeat(256)).is_err());
        assert!(Socks5User::new(&"u".repeat(255), &"p".repeat(255)).is_ok());
    }

    #[test]
    fn user_debug_hides_credentials() {
        let user = Socks5User::new("alice", "s3cret").unwrap();
        let debug = format!("{user:?}");
        assert!(!debug.contains("alice"));
        assert!(!debug.contains("s3cret"));
        // "alice" = 5 bytes, "s3cret" = 6 bytes - lengths only.
        assert!(debug.contains("5") && debug.contains("6"));
    }

    #[test]
    fn reply_messages_are_static() {
        assert_eq!(reply_message(0x05), "connection refused");
        assert_eq!(reply_message(0xFF), "server refused the request");
    }
}
