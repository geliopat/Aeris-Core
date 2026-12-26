//! UDP-датаграммный кодек классического Shadowsocks ([`UdpSession`]) —
//! паритет трёх источников (прочитаны полностью построчно 26.12):
//!
//! * **Xray `cb0b20e`** (`proxy/shadowsocks/config.go:165-192`
//!   `AEADCipher.EncodePacket/DecodePacket` + `common/crypto/auth.go`
//!   `GenerateAEADNonceWithSize`): T1-AEAD —
//!   `соль(случайная) ‖ Seal(addr ‖ данные, НУЛЕВОЙ нонс, без AAD)` —
//!   ОДИН AEAD-вызов на датаграмму, БЕЗ чанк-фрейминга; декод:
//!   `len ≤ IVSize` → ошибка («insufficient data»).
//! * **sing-shadowsocks2 `v0.2.8`** (`shadowaead/method.go:300-359` +
//!   `shadowstream/method.go:280-316` `clientPacketConn`): та же
//!   AEAD-схема (`WriteRandom(salt)` → `Kdf` → `Seal(ZeroBytes)`);
//!   T2-потоки — `IV(случайный) ‖ свежий XOR-поток(addr ‖ данные)`
//!   (свежий шифр из IV на КАЖДУЮ датаграмму); `ReadPacket`:
//!   `len < saltLength` → `ErrPacketTooShort`.
//! * **mihomo `af0c8cd6`** (`transport/shadowsocks/shadowaead/
//!   packet.go:21-58` `Pack/Unpack` + `shadowstream/packet.go`
//!   `Pack/Unpack`): та же семантика; `_zerononce` (128-байтный
//!   read-only источник нулевого нонса); `Unpack`: `len(pkt) <
//!   saltSize` ИЛИ `len(pkt) < saltSize+Overhead` → `ErrShortPacket`.
//!
//! # Свойства
//!
//! * Кодек БЕЗСОСТОЯТЕЛЕН на датаграмму (соль/IV — случайные на
//!   каждую; нонс AEAD — нулевой; потоковый шифр — свежий):
//!   параллельные датаграммы не требуют сериализации.
//! * Соединение с сокетом — на вызывающей стороне (прецедент
//!   aeris-shadowsocks2022 `UdpSession`: «the caller wires the
//!   socket»; крейт сокетов не касается).
//! * Лимит датаграммы: [`MAX_DATAGRAM_LEN`] = 65535 (IP/UDP-предел —
//!   wire-контракт; прецедент aeris-shadowsocks2022
//!   `OversizePacket`).
//! * `DUMMY` — [`Error::CipherNotSupported`] (внутренний
//!   passthrough без addr-семантики датаграмм — модуль-док lib.rs).

use crate::addr::{Addr, AddrPort};
use crate::aead_stream::AeadBox;
use crate::hkdf::hkdf_sha1;
use crate::stream_cipher::{Direction, StreamBox};
use crate::{Cipher, Error, Method, Rng};

/// Максимальная датаграмма на wire (IP/UDP-предел).
pub const MAX_DATAGRAM_LEN: usize = 65535;

/// UDP-сессия классического Shadowsocks: датаграммный кодек
/// (`encode`/`decode` на датаграмму; состояние — в каждом пакете).
pub struct UdpSession {
    cipher: Cipher,
}

impl std::fmt::Debug for UdpSession {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        // Ключ редуцирован (секретный материал — §2); метод —
        // константа реестра.
        f.debug_struct("UdpSession")
            .field("method", &self.cipher.method())
            .finish()
    }
}

impl UdpSession {
    /// Новая UDP-сессия.
    ///
    /// # Errors
    /// [`Error::CipherNotSupported`] — `DUMMY` (без addr-семантики).
    pub fn new(cipher: Cipher) -> Result<Self, Error> {
        if matches!(cipher.method(), Method::Dummy) {
            return Err(Error::CipherNotSupported(
                "DUMMY has no datagram addr semantics".to_owned(),
            ));
        }
        Ok(Self { cipher })
    }

    /// Закодировать датаграмму: `dest ‖ payload` → wire-байты
    /// (AEAD: `соль ‖ Seal(addr‖данные, нулевой нонс)`; поток:
    /// `IV ‖ свежий XOR(addr‖данные)`).
    ///
    /// # Errors
    /// [`Error::OversizePacket`] — wire-длина > [`MAX_DATAGRAM_LEN`];
    /// [`Error::InvalidAddress`] — домен цели вне 1..=255;
    /// [`Error::Csprng`] — отказ Rng; прочее — см. [`AeadBox`]/
    /// [`StreamBox`].
    pub fn encode(
        &self,
        dest: &AddrPort,
        payload: &[u8],
        rng: &mut dyn Rng,
    ) -> Result<Vec<u8>, Error> {
        // addr-преамбула (паритет WriteAddrPort: ПЕРВЫЙ байт — семья,
        // порт — последние два).
        let mut plain = Vec::with_capacity(dest.len() + payload.len());
        dest.write_to(&mut plain)?;
        plain.extend_from_slice(payload);

        let wire = match self.cipher.method() {
            Method::Aead(m) => {
                // Соль случайная на КАЖДУЮ датаграмму (паритет
                // WriteRandom/keySaltLength); субключ — HKDF-SHA1.
                let mut salt = vec![0u8; m.salt_size()];
                rng.fill_random(&mut salt)?;
                let subkey = hkdf_sha1(self.cipher.key(), &salt, b"ss-subkey", m.key_size());
                let aead = AeadBox::new(m, &subkey)?;
                // ОДИН Seal: адрес+данные одним вызовом, нулевой
                // нонс, без AAD (паритет Xray EncodePacket ≡
                // clientPacketConn ≡ mihomo Pack).
                let sealed = aead.seal(&aead.zero_nonce(), &plain)?;
                let mut out = Vec::with_capacity(salt.len() + sealed.len());
                out.extend_from_slice(&salt);
                out.extend_from_slice(&sealed);
                out
            }
            Method::Stream(m) => {
                // IV случайный на КАЖДУЮ датаграмму; свежий шифр
                // (паритет clientPacketConn: encryptConstructor(key,
                // IV) → XORKeyStream).
                let mut iv = vec![0u8; m.iv_size()];
                rng.fill_random(&mut iv)?;
                let mut stream = StreamBox::new(m, self.cipher.key(), &iv, Direction::Encrypt)?;
                stream.xor(&mut plain);
                let mut out = Vec::with_capacity(iv.len() + plain.len());
                out.extend_from_slice(&iv);
                out.extend_from_slice(&plain);
                out
            }
            Method::Dummy => {
                // Недостижимо: new() отверг DUMMY (defense in depth).
                return Err(Error::CipherNotSupported(
                    "DUMMY has no datagram addr semantics".to_owned(),
                ));
            }
        };
        if wire.len() > MAX_DATAGRAM_LEN {
            return Err(Error::OversizePacket);
        }
        Ok(wire)
    }

    /// Декодировать датаграмму: wire-байты → `(dest, payload)`.
    ///
    /// Fail-closed: короткий пакет → [`Error::ShortPacket`]
    /// (граница соль+тег — паритет mihomo `Unpack`/Xray
    /// `insufficient data`); провал аутентификации →
    /// [`Error::AuthenticationFailed`]; невалидный адрес →
    /// [`Error::InvalidAddress`]/[`Error::ShortPacket`].
    ///
    /// # Errors
    /// См. выше.
    pub fn decode(&self, packet: &[u8]) -> Result<(AddrPort, Vec<u8>), Error> {
        match self.cipher.method() {
            Method::Aead(m) => {
                let salt_size = m.salt_size();
                // Граница: соль + тег (паритет mihomo Unpack:
                // len < saltSize → ErrShortPacket; len <
                // saltSize+Overhead → ErrShortPacket; Xray:
                // len <= IVSize → ошибка). Строже обоих: соль+тег
                // минимум (адресная часть ≥ 7 байт покрывается
                // парсингом ниже).
                if packet.len() < salt_size + crate::aead_stream::TAG_SIZE {
                    return Err(Error::ShortPacket);
                }
                let salt = &packet[..salt_size];
                let subkey = hkdf_sha1(self.cipher.key(), salt, b"ss-subkey", m.key_size());
                let aead = AeadBox::new(m, &subkey)?;
                let plain = aead.open(&aead.zero_nonce(), &packet[salt_size..])?;
                Self::parse_addr_port(&plain)
            }
            Method::Stream(m) => {
                let iv_size = m.iv_size();
                if packet.len() < iv_size {
                    return Err(Error::ShortPacket);
                }
                let iv = &packet[..iv_size];
                let mut stream = StreamBox::new(m, self.cipher.key(), iv, Direction::Decrypt)?;
                let mut plain = packet[iv_size..].to_vec();
                stream.xor(&mut plain);
                Self::parse_addr_port(&plain)
            }
            Method::Dummy => {
                // Недостижимо: new() отверг DUMMY (defense in depth).
                Err(Error::CipherNotSupported(
                    "DUMMY has no datagram addr semantics".to_owned(),
                ))
            }
        }
    }

    /// Разобрать `(addr ‖ данные)` расшифрованной датаграммы
    /// (паритет `SocksaddrSerializer.ReadAddrPort` + хвост = payload).
    fn parse_addr_port(plain: &[u8]) -> Result<(AddrPort, Vec<u8>), Error> {
        let (addr, port, consumed) = Addr::read_from(plain)?;
        Ok((AddrPort::new(addr, port), plain[consumed..].to_vec()))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::Rng;

    /// Детерминированный Rng (прецедент FixedRng ss_stream).
    struct FixedRng(u8);

    impl Rng for FixedRng {
        fn fill_random(&mut self, buf: &mut [u8]) -> Result<(), Error> {
            for (i, b) in buf.iter_mut().enumerate() {
                *b = self.0.wrapping_add(i as u8);
            }
            Ok(())
        }
    }

    fn session(name: &str) -> UdpSession {
        UdpSession::new(Cipher::pick(name, "udp-pw").expect("метод поддерживается"))
            .expect("сессия")
    }

    fn target() -> AddrPort {
        AddrPort::new(Addr::Ipv4([93, 184, 216, 34]), 443)
    }

    /// Round-trip датаграмм: T1-выборка × семьи цели (IPv4/домен/
    /// IPv6) + T2-выборка.
    #[test]
    fn roundtrip_datagrams() {
        for name in [
            "AEAD_AES_128_GCM",
            "AEAD_XCHACHA20_POLY1305",
            "AES-256-CFB",
            "RC4-MD5",
            "XCHACHA20",
        ] {
            let sess = session(name);
            for dest in [
                AddrPort::new(Addr::Ipv4([10, 0, 0, 1]), 53),
                AddrPort::new(Addr::Domain("dns.example".to_string()), 5353),
                AddrPort::new(
                    Addr::Ipv6([0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1]),
                    80,
                ),
            ] {
                let payload = b"aeris udp datagram parity!!";
                let wire = sess
                    .encode(&dest, payload, &mut FixedRng(3))
                    .expect("encode");
                let (got_dest, got_payload) = sess.decode(&wire).expect("decode");
                assert_eq!(got_dest, dest, "цель {name}");
                assert_eq!(got_payload, payload, "payload {name}");
            }
        }
    }

    /// Пустой payload (только адрес) — round-trip.
    #[test]
    fn empty_payload_roundtrip() {
        let sess = session("AEAD_CHACHA20_POLY1305");
        let wire = sess
            .encode(&target(), &[], &mut FixedRng(0))
            .expect("encode");
        let (dest, payload) = sess.decode(&wire).expect("decode");
        assert_eq!(dest, target());
        assert!(payload.is_empty());
    }

    /// Короткий пакет → ShortPacket (граница соль+тег; паритет
    /// mihomo Unpack ErrShortPacket / Xray insufficient data).
    #[test]
    fn short_packet_fail_closed() {
        let aead_sess = session("AEAD_AES_128_GCM");
        // Пусто и «соль без тега».
        assert!(matches!(aead_sess.decode(&[]), Err(Error::ShortPacket)));
        assert!(matches!(
            aead_sess.decode(&[0u8; 16]),
            Err(Error::ShortPacket)
        ));
        let stream_sess = session("AES-128-CTR");
        assert!(matches!(
            stream_sess.decode(&[0u8; 15]),
            Err(Error::ShortPacket)
        ));
    }

    /// Подмена байта AEAD-датаграммы → AuthenticationFailed
    /// (fail-closed; потоки без тега — там декод даёт другой адрес/
    /// мусор, что ловится парсингом адреса или не используется:
    /// UDP-пир проверяет смысл на прикладном уровне).
    #[test]
    fn tamper_fails_closed() {
        let sess = session("AEAD_AES_256_GCM");
        let mut wire = sess
            .encode(&target(), b"parity", &mut FixedRng(1))
            .expect("encode");
        let last = wire.len() - 1;
        wire[last] ^= 0x01;
        let err = sess.decode(&wire).unwrap_err();
        assert!(
            matches!(err, Error::AuthenticationFailed),
            "подмена тега UDP: {err}"
        );
    }

    /// Лимит датаграммы: payload, выводящий wire за 65535 →
    /// OversizePacket (AEAD-путь: соль+тег добавляются).
    #[test]
    fn oversize_packet_fail_closed() {
        let sess = session("AEAD_AES_128_GCM");
        // 65535 - (соль 16 + тег 16 + адрес 7) = 65496 — максимум;
        // +1 байт — сверх лимита.
        let max_payload = MAX_DATAGRAM_LEN - 16 - 16 - 7;
        let ok = sess
            .encode(&target(), &vec![0u8; max_payload], &mut FixedRng(0))
            .expect("на границе — ок");
        assert_eq!(ok.len(), MAX_DATAGRAM_LEN);
        let err = sess
            .encode(&target(), &vec![0u8; max_payload + 1], &mut FixedRng(0))
            .unwrap_err();
        assert!(matches!(err, Error::OversizePacket), "{err}");
    }

    /// DUMMY → CipherNotSupported (без addr-семантики датаграмм).
    #[test]
    fn dummy_rejected() {
        let err = UdpSession::new(Cipher::dummy()).unwrap_err();
        assert!(matches!(err, Error::CipherNotSupported(_)), "DUMMY: {err}");
    }

    /// Независимый вектор: AEAD-датаграмма (Xray-совместимая форма —
    /// `соль ‖ Seal(addr‖данные, нулевой нонс)`). Ключ/соль
    /// фиксированы; сверяется с Go-оракулом (sing-shadowsocks2
    /// clientPacketConn ≡ Xray EncodePacket — байт-идентичны по
    /// конструкции; журнал A2).
    #[test]
    fn independent_aead_datagram_vector() {
        // Фикс. соль (инъекция: энкодим вручную тем же примитивом —
        // структура + независимый Python-трейс ниже).
        let sess = session("AEAD_AES_128_GCM");
        let dest = AddrPort::new(Addr::Ipv4([127, 0, 0, 1]), 53);
        let wire = sess
            .encode(&dest, b"hello-udp", &mut FixedRng(0))
            .expect("encode");
        // Соль = 00..0f (FixedRng(0), SaltSize=16).
        assert_eq!(&wire[..16], &(0..16u8).collect::<Vec<u8>>()[..]);
        // Декод кругами.
        let (got_dest, got_payload) = sess.decode(&wire).expect("decode");
        assert_eq!(got_dest, dest);
        assert_eq!(got_payload, b"hello-udp");
        // Независимый байт-вектор ВСЕГО wire = соль ‖ sealed
        // (двойной оркл 26.12: Go stdlib HKDF-SHA1+AES-GCM ≡
        // независимый Python hmac/AESGCM — байт-идентичны; журнал
        // A2; КЛЮЧ шифрования = СУБКЛЮЧ HKDF-вывода (паритет Xray
        // config.go:211-212 ≡ mihomo cipher.go:29-30), нулевой
        // нонс, без AAD, тег ПОСЛЕ шифротекста; соль = БАЙТЫ
        // 00..0f — паритет FixedRng(0): buf[i] = 0 + i).
        let expected_wire = format!(
            "{}{}",
            (0..16u8).map(|b| format!("{b:02x}")).collect::<String>(),
            "f2d30a3344cbccd13c6f2e88a15b0ca10d1c667f18999b52a693318314fd996d"
        );
        let actual: String = wire.iter().map(|b| format!("{b:02x}")).collect();
        assert_eq!(actual, expected_wire);
    }
}
