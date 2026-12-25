//! TUIC v5 аутентификация: токен RFC 5705 TLS Exporter (SPEC §Authenticate).
//!
//! Конвенция (кросс-валидирована по ТРЁМ источникам — все совпадают):
//!
//! * SPEC.md `tuic-protocol/tuic` @ `8e118f2`: «the client raw password is
//!   hashed into a 256-bit long token using TLS Keying Material Exporter
//!   (RFC 5705) on current TLS session; `label` = client UUID, `context` =
//!   raw password»;
//! * wind (Itsusinn) клиент `send_auth`: `export_keying_material(&mut token,
//!   uuid.as_bytes(), secret)` — label = СЫРЫЕ 16 БАЙТ UUID (не
//!   дефисная строка!); сервер wind: `export_keying_material(&mut expected,
//!   uuid.as_bytes(), &password_bytes)` — та же конвенция;
//! * Mihomo `GenToken`: `ExportKeyingMaterial(StringFromImmutableBytes(
//!   uuid[:]), ImmutableBytesFromString(password), 32)` — сырые байты UUID
//!   как label (бинарная строка = те же байты).
//!
//! Длина выходного токена — 32 байта (TOKEN[32] в SPEC).

use crate::{Error, ErrorKind, Result};

/// Длина токена аутентификации (SPEC §Authenticate: TOKEN — 32 байта).
pub const TOKEN_LEN: usize = 32;

/// Derive the RFC 5705 authentication token for the live TLS session of
/// `conn`. Вызывать ПОСЛЕ установления QUIC-соединения (handshake) —
/// экспортер использует ключевой материал сессии.
///
/// `uuid` — сырые 16 байт UUID клиента; `password` — сырые байты пароля
/// (секрет — никогда не логируется; в ошибках не участвует).
pub fn export_token(
    conn: &quinn::Connection,
    uuid: &[u8; 16],
    password: &[u8],
) -> Result<[u8; TOKEN_LEN]> {
    let mut token = [0u8; TOKEN_LEN];
    // ExportKeyingMaterialError — unit-структура без Display; контекст
    // статичен (никогда не содержит секретов).
    // J (D-54 б3): ветка ошибки недостижима — для ЗАВЕРШЁННОЙ TLS1.3-
    // сессии (любого живого QUIC-соединения) экспортёр есть HKDF над
    // exporter-секретом и не отклоняет label/context; HandshakeNotComplete
    // невозможен на живом соединении. Маппер сохранён как fail-closed
    // страховка.
    conn.export_keying_material(&mut token, uuid, password)
        .map_err(|_| Error::new(ErrorKind::Io, "tls exporter failed"))?;
    Ok(token)
}

/// Собрать готовый кадр Authenticate (заголовок + UUID + TOKEN) — удобно
/// для тестов/инспекции; транспорт — [`crate::wire::encode_auth`].
#[cfg(test)]
pub(crate) fn build_auth_frame(uuid: &[u8; 16], token: &[u8; TOKEN_LEN]) -> Vec<u8> {
    let mut out = Vec::with_capacity(2 + crate::wire::AUTH_BODY_LEN);
    crate::wire::encode_auth(uuid, token, &mut out).expect("auth frame fits");
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::harness;
    use crate::wire;
    use std::sync::{Arc, Mutex};
    use std::time::Duration;

    #[test]
    fn auth_frame_layout() {
        let uuid = [0xAA; 16];
        let token = [0xBB; TOKEN_LEN];
        let frame = build_auth_frame(&uuid, &token);
        assert_eq!(frame.len(), 50);
        assert_eq!(frame[0], crate::wire::VERSION);
        assert_eq!(frame[1], crate::wire::CommandTag::Auth.as_u8());
        assert_eq!(&frame[2..18], &uuid);
        assert_eq!(&frame[18..50], &token);
    }

    /// RFC 5705-экспорт (label = сырые байты UUID, context = пароль) даёт
    /// ОДИНАКОВЫЙ ключевой материал на обеих сторонах TLS-сессии — именно
    /// так живой TUIC-сервер (wind `export_keying_material(uuid, password)`)
    /// валидирует токен клиента. Паритет проверяется на живом handshake.
    #[tokio::test]
    async fn export_token_matches_peer_export() {
        let captured: Arc<Mutex<Option<[u8; TOKEN_LEN]>>> = Arc::new(Mutex::new(None));
        let cap = captured.clone();
        let server = harness::test_server(None, move |conn| {
            let cap = cap.clone();
            Box::pin(async move {
                let uuid = wire::parse_uuid(harness::TEST_UUID).expect("harness uuid");
                match export_token(&conn, &uuid, harness::TEST_PASSWORD.as_bytes()) {
                    Ok(token) => *cap.lock().unwrap() = Some(token),
                    Err(_) => *cap.lock().unwrap() = Some([0xFF; TOKEN_LEN]),
                }
            })
        });

        let client = harness::raw_client(server.addr).await;
        let token =
            export_token(&client.conn, &[0x11; 16], b"harness-context").expect("client export");
        assert_eq!(token.len(), TOKEN_LEN);

        // Паритет: сервер экспортирует тот же токен при тех же label/context.
        let uuid = wire::parse_uuid(harness::TEST_UUID).expect("harness uuid");
        let peer_token = export_token(&client.conn, &uuid, harness::TEST_PASSWORD.as_bytes())
            .expect("client export with harness creds");
        tokio::time::timeout(Duration::from_secs(5), async {
            while captured.lock().unwrap().is_none() {
                tokio::time::sleep(Duration::from_millis(5)).await;
            }
        })
        .await
        .expect("server export timed out");
        assert_eq!(captured.lock().unwrap().as_ref(), Some(&peer_token));

        // Domain separation: иной context (пароль) — иной токен; иначе и
        // label (UUID) — иначе (конвенция SPEC/wind/mihomo).
        let other_ctx = export_token(&client.conn, &uuid, b"another-password").expect("export");
        assert_ne!(other_ctx, peer_token);
        let other_label =
            export_token(&client.conn, &[0x22; 16], harness::TEST_PASSWORD.as_bytes())
                .expect("export");
        assert_ne!(other_label, peer_token);

        drop(client);
    }
}
