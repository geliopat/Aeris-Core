//! Кодек датаграмм mKCP — чистая комната оркл `transport/mkcp/
//! packet.go` @ `af0c8cd6`.
//!
//! Один KCP-сегмент = одна UDP-датаграмма (`writeSegment` → `Write`
//! на сегмент; Xray `SimpleSegmentWriter` — та же схема, wire-
//! совместимость). Раскладка датаграммы:
//!
//! ```text
//! [header (0/4/13 байт)][nonce (12, только GCM)][sealed payload]
//! ```
//!
//! * simpleAuth (`seed == ""`): sealed = [`crate::auth::simple_seal`]
//!   (включая XOR-обфускацию), overhead 6;
//! * AES-128-GCM (`seed != ""`): случайный 12-байтовый nonce перед
//!   шифротекстом, overhead 16 (оркл `crypto/rand.Read`).
//!
//! Чтение (оркл `packetReader.read`): датаграмм короче `headerSize`
//! (строгое `<=`) или `nonceSize + overhead` (строгое `<=`) —
//! отбрасываются; ошибка аутентификации — отбрасывание (оркл
//! `return nil`); остаток непарсящегося хвоста отбрасывается
//! [`crate::segment::parse_all`].

use crate::Error;
use crate::auth::{self, GCM_NONCE_SIZE, GCM_OVERHEAD, SIMPLE_AUTH_OVERHEAD};
use crate::config::MkcpConfig;
use crate::header::PacketHeader;
use crate::segment::{Segment, parse_all};

/// Режим безопасности пакета (оркл `cipher.AEAD` в `packetReader/
/// packetWriter`).
#[derive(Clone, Debug)]
pub enum Security {
    /// simpleAuth (FNV + длина + XOR), `seed == ""`.
    Simple,
    /// AES-128-GCM, ключ = `sha256(seed)[:16]`.
    Gcm([u8; 16]),
}

impl Security {
    /// Конструкция из конфига (оркл `config.go security()`).
    pub fn from_config(cfg: &MkcpConfig) -> Self {
        if cfg.seed.is_empty() {
            Self::Simple
        } else {
            Self::Gcm(auth::gcm_key(&cfg.seed))
        }
    }

    /// Размер nonce (оркл `NonceSize()`).
    pub fn nonce_size(&self) -> usize {
        match self {
            Self::Simple => 0,
            Self::Gcm(_) => GCM_NONCE_SIZE,
        }
    }

    /// Overhead обёртки (оркл `Overhead()`).
    pub fn overhead(&self) -> usize {
        match self {
            Self::Simple => SIMPLE_AUTH_OVERHEAD,
            Self::Gcm(_) => GCM_OVERHEAD,
        }
    }
}

/// Кодек датаграмм: заголовок-маскировка + безопасность.
///
/// Состояние заголовка (счётчики `number/sn/sequence/length`)
/// мутируется при **записи**; чтение использует только [`PacketHeader::size`].
#[derive(Clone, Debug)]
pub struct PacketCodec {
    header: PacketHeader,
    security: Security,
}

impl PacketCodec {
    /// Конструкция (оркл `Dial`: `cfg.security()` + `cfg.packetHeader()`).
    pub fn new(cfg: &MkcpConfig) -> Result<Self, Error> {
        Ok(Self {
            header: PacketHeader::new(&cfg.header)?,
            security: Security::from_config(cfg),
        })
    }

    /// Security-режим (для тестов/диагностики).
    pub fn security(&self) -> &Security {
        &self.security
    }

    /// Суммарный overhead датаграммы (оркл `packetWriter.overhead()`:
    /// security + header).
    pub fn overhead(&self) -> usize {
        self.security.overhead() + self.header.size()
    }

    /// Упаковать и отправить один сегмент (оркл `writeSegment`:
    /// `payload = serialize(seg)`; `[header][nonce][sealed]` → один
    /// `Write` = одна датаграмма).
    pub async fn write_segment(
        &mut self,
        seg: &Segment,
        socket: &tokio::net::UdpSocket,
        remote: std::net::SocketAddr,
    ) -> Result<(), std::io::Error> {
        let byte_size = seg.byte_size();
        let mut payload = vec![0u8; byte_size];
        seg.serialize(&mut payload);

        let header_size = self.header.size();
        let mut out = Vec::with_capacity(
            header_size + self.security.nonce_size() + payload.len() + self.security.overhead() + 3,
        );
        if header_size > 0 {
            let start = out.len();
            out.resize(start + header_size, 0);
            self.header.serialize(&mut out[start..]);
        }

        match &self.security {
            Security::Simple => {
                out.extend_from_slice(&auth::simple_seal(&payload));
            }
            Security::Gcm(key) => {
                let mut nonce = [0u8; GCM_NONCE_SIZE];
                // J (D-54 б3): сбой системного CSPRNG не инжектируется
                // из теста — защитная ветка (оркл `crypto/rand.Read`
                // паникует аналогично недостижимо).
                aws_lc_rs::rand::fill(&mut nonce)
                    .map_err(|_| std::io::Error::other("mkcp CSPRNG"))?;
                out.extend_from_slice(&nonce);
                let sealed =
                    auth::gcm_seal(key, &nonce, &payload).map_err(std::io::Error::other)?;
                out.extend_from_slice(&sealed);
            }
        }

        socket.send_to(&out, remote).await.map(|_| ())
    }

    /// Распаковать датаграмму в список сегментов (оркл
    /// `packetReader.read`). `None` — датаграмм отброшен (короткий /
    /// ошибка аутентификации); `Some(vec![])` — разобран пустой
    /// остаток.
    pub fn read_datagram(&mut self, buf: &[u8]) -> Result<Vec<Segment>, Error> {
        let mut b = buf;
        let header_size = self.header.size();
        if b.len() <= header_size {
            // Оркл: строгое `<=` (датаграмм == только заголовок
            // отбрасывается).
            return Ok(Vec::new());
        }
        b = &b[header_size..];

        // Оркл: `len(b) <= nonceSize+overhead` → отброс (строгое
        // `<=`; проверка общая для обоих режимов безопасности).
        if b.len() <= self.security.nonce_size() + self.security.overhead() {
            return Ok(Vec::new());
        }

        let opened: Vec<u8> = match &self.security {
            Security::Simple => auth::simple_open(b)?,
            Security::Gcm(key) => {
                let mut nonce = [0u8; GCM_NONCE_SIZE];
                nonce.copy_from_slice(&b[..GCM_NONCE_SIZE]);
                auth::gcm_open(key, &nonce, &b[GCM_NONCE_SIZE..])?
            }
        };

        Ok(parse_all(&opened))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::segment::{COMMAND_DATA, DataSegment};

    fn test_seg() -> Segment {
        Segment::Data(DataSegment {
            conv: 0x0102,
            option: 0,
            timestamp: 0x03040506,
            number: 42,
            sending_next: 7,
            payload: vec![0xde, 0xad, 0xbe, 0xef],
        })
    }

    #[test]
    fn simple_datagram_layout_and_roundtrip() {
        // header "" → noop (оркл-дефолт).
        let cfg = MkcpConfig::default();
        let mut codec = PacketCodec::new(&cfg).unwrap();
        assert_eq!(codec.overhead(), 6);

        let seg = test_seg();
        let sealed = auth::simple_seal(&{
            let mut p = vec![0u8; seg.byte_size()];
            seg.serialize(&mut p);
            p
        });
        // simple-режим: датаграмма = ровно seal(payload), без заголовка.
        let mut buf = Vec::new();
        buf.extend_from_slice(&sealed);
        let segs = codec.read_datagram(&buf).unwrap();
        assert_eq!(segs.len(), 1);
        assert_eq!(segs[0], seg);
    }

    #[test]
    fn header_plus_simple_roundtrip_without_socket() {
        // read_datagram не зависит от сокета: проверяем симметрию
        // упаковки/распаковки вручную (заголовок + simple-обёртка).
        let cfg = MkcpConfig {
            header: "srtp".into(),
            ..Default::default()
        };
        let mut codec = PacketCodec::new(&cfg).unwrap();
        assert_eq!(codec.overhead(), 4 + 6);

        // Ручная упаковка как в write_segment (без сокета).
        let seg = test_seg();
        let mut payload = vec![0u8; seg.byte_size()];
        seg.serialize(&mut payload);
        let mut header = PacketHeader::new("srtp").unwrap();
        let mut buf = vec![0u8; 4];
        header.serialize(&mut buf);
        buf.extend_from_slice(&auth::simple_seal(&payload));

        let segs = codec.read_datagram(&buf).unwrap();
        assert_eq!(segs.len(), 1);
        assert_eq!(segs[0], seg);
    }

    #[test]
    fn short_datagrams_dropped() {
        let cfg = MkcpConfig {
            header: "dtls".into(), // 13 байт
            ..Default::default()
        };
        let mut codec = PacketCodec::new(&cfg).unwrap();
        // <= headerSize → отброс (оркл строгое <=).
        assert!(codec.read_datagram(&[0u8; 13]).unwrap().is_empty());
        assert!(codec.read_datagram(&[0u8; 12]).unwrap().is_empty());
        // > headerSize, но <= overhead simple → парсинг пуст.
        assert!(codec.read_datagram(&[0u8; 13 + 6]).unwrap().is_empty());
    }

    #[test]
    fn auth_failure_drops_datagram() {
        let cfg = MkcpConfig::default();
        let mut codec = PacketCodec::new(&cfg).unwrap();
        // Порт валидного simple-датаграммы → Err(Auth).
        let seg = test_seg();
        let mut payload = vec![0u8; seg.byte_size()];
        seg.serialize(&mut payload);
        let mut buf = auth::simple_seal(&payload);
        buf[0] ^= 0xff;
        assert!(matches!(codec.read_datagram(&buf), Err(Error::Auth)));
    }

    #[tokio::test]
    async fn gcm_datagram_over_socket() {
        // Полный путь через сокет: GCM-режим, запись/чтение датаграмм.
        let a = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let b = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let b_addr = b.local_addr().unwrap();

        let cfg = MkcpConfig {
            seed: "interop-seed".into(),
            header: "utp".into(),
            ..Default::default()
        };
        let mut writer = PacketCodec::new(&cfg).unwrap();
        let mut reader = PacketCodec::new(&cfg).unwrap();
        // Оркл `packetWriter.overhead()`: security.Overhead + header
        // (nonce НЕ входит в overhead — паритет квирка оркл).
        assert_eq!(writer.overhead(), 16 + 4);

        let seg = test_seg();
        writer.write_segment(&seg, &a, b_addr).await.unwrap();

        let mut buf = [0u8; 64 * 1024];
        let (n, _) = b.recv_from(&mut buf).await.unwrap();
        let segs = reader.read_datagram(&buf[..n]).unwrap();
        assert_eq!(segs.len(), 1);
        assert_eq!(segs[0], seg);
        // Датаграмма длиннее полезной нагрузки (обёртка).
        assert_eq!(n, seg.byte_size() + 4 + 12 + 16);
    }

    #[tokio::test]
    async fn write_segment_datagram_is_one_send() {
        // Оркл: 1 сегмент = 1 Write = 1 датаграмма.
        let a = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let b = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let b_addr = b.local_addr().unwrap();
        let cfg = MkcpConfig::default();
        let mut codec = PacketCodec::new(&cfg).unwrap();
        let seg = test_seg();
        codec.write_segment(&seg, &a, b_addr).await.unwrap();
        let mut buf = [0u8; 64 * 1024];
        let (n, _) = b.recv_from(&mut buf).await.unwrap();
        // Ровно одна датаграмма (второй recv — таймаут).
        assert_eq!(n, seg.byte_size() + 6);
        assert!(
            tokio::time::timeout(std::time::Duration::from_millis(50), b.recv_from(&mut buf))
                .await
                .is_err()
        );
    }

    #[test]
    fn gcm_key_matches_config_seed() {
        let cfg_gcm = MkcpConfig {
            seed: "s3cr3t".into(),
            ..Default::default()
        };
        let codec = PacketCodec::new(&cfg_gcm).unwrap();
        match codec.security() {
            // D (D-54 б3): ветка паники мертва — конфиг с seed даёт
            // GCM по контракту `security()`; достижима только при
            // поломке самого теста.
            Security::Gcm(key) => assert_eq!(*key, auth::gcm_key("s3cr3t")),
            _ => panic!("expected GCM"),
        }
        // Пустой seed → simpleAuth (оркл `security()`).
        let cfg_simple = MkcpConfig::default();
        let codec = PacketCodec::new(&cfg_simple).unwrap();
        assert!(matches!(codec.security(), Security::Simple));
        // COMMAND_DATA используется в фикстурах.
        assert_eq!(COMMAND_DATA, 1);
    }
}
