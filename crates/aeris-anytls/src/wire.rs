//! AnyTLS frame codec: заголовок кадра, команды протокола, сериализация
//! settings-кадра (StringMap).
//!
//! Wire-формат (спецификация `anytls/anytls-go` `docs/protocol.md` @
//! `fd6167a` + тайбрейкер mihomo `transport/anytls/session/frame.go` @
//! `af0c8cd6` — байтовая совместимость подтверждена кросс-сверкой):
//!
//! ```text
//! | command (u8) | streamId (BE u32) | data length (BE u16) | data (len байт) |
//! ```
//!
//! Заголовок — 7 байт. `streamId = 0` зарезервирован под контрольные кадры
//! (Settings / Alert / UpdatePaddingScheme); стримы нумеруются с 1.
//!
//! # Команды
//!
//! | # | Имя | Направление | Data |
//! |---|-----|-------------|------|
//! | 0 | Waste | обе | произвольные (дискладываются) |
//! | 1 | SYN | клиент→сервер | нет |
//! | 2 | PSH | обе | данные стрима (фрагментация ≤ 0xFFFF) |
//! | 3 | FIN | обе | нет (EOF стрима) |
//! | 4 | Settings | клиент→сервер | StringMap |
//! | 5 | Alert | сервер→клиент | текст (сессия закрывается) |
//! | 6 | UpdatePaddingScheme | сервер→клиент | raw-схема |
//! | 7 | SYNACK | сервер→клиент | пусто (успех) / текст ошибки |
//! | 8 | HeartRequest | обе (v2) | нет |
//! | 9 | HeartResponse | обе (v2) | нет |
//! | 10 | ServerSettings | сервер→клиент | StringMap |
//!
//! Версии: v1 — команды 0–6; v2 (v0.0.8+, апрель 2025) — 7–10. Клиент
//! всегда заявляет `v=2` в Settings; сервер v2 отвечает `cmdServerSettings`
//! (семантика обеих реализаций + §«Протокол версия 2»).

use crate::{Error, ErrorKind, Result};

/// Размер заголовка кадра: cmd(1) + streamId(4) + dataLen(2).
pub const HEADER_LEN: usize = 1 + 4 + 2;

///Maximum payload одного PSH-кадра (поле длины — u16).
pub const MAX_FRAME_DATA_LEN: usize = 0xFFFF;

/// Зарезервированный streamId контрольных кадров.
pub const CONTROL_SID: u32 = 0;

/// Команда кадра AnyTLS.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum Command {
    /// cmdWaste (0) — выравнивание/padding; данные полностью discard'ятся.
    Waste = 0,
    /// cmdSYN (1) — открытие стрима (клиент→сервер).
    Syn = 1,
    /// cmdPSH (2) — данные стрима.
    Push = 2,
    /// cmdFIN (3) — закрытие стрима (EOF-маркер; сессию НЕ закрывает).
    Fin = 3,
    /// cmdSettings (4) — настройки клиента (StringMap; первой командой сессии).
    Settings = 4,
    /// cmdAlert (5) — оповещение сервера (текст; клиент закрывает сессию).
    Alert = 5,
    /// cmdUpdatePaddingScheme (6) — новая padding-схема от сервера.
    UpdatePaddingScheme = 6,
    /// cmdSYNACK (7, v2) — подтверждение/отказ открытия стрима.
    SynAck = 7,
    /// cmdHeartRequest (8, v2) — heartbeat-запрос.
    HeartRequest = 8,
    /// cmdHeartResponse (9, v2) — heartbeat-ответ.
    HeartResponse = 9,
    /// cmdServerSettings (10, v2) — настройки сервера (StringMap).
    ServerSettings = 10,
}

impl Command {
    /// Парсинг байта команды; неизвестная команда — fail-closed
    /// ([`ErrorKind::InvalidFrame`]).
    ///
    /// Отклонение от mihomo (тайбрейкер): mihomo `recvLoop` неизвестную
    /// команду игнорирует («can't have data») — при появлении команды с
    /// данными это десинхронизирует поток безвозвратно. Мы закрываем
    /// сессию (AGENTS §4: не скрывать ошибки; протокольное множество
    /// команд закрыто спецификацией v1+v2).
    pub fn from_u8(b: u8) -> Result<Self> {
        Ok(match b {
            0 => Self::Waste,
            1 => Self::Syn,
            2 => Self::Push,
            3 => Self::Fin,
            4 => Self::Settings,
            5 => Self::Alert,
            6 => Self::UpdatePaddingScheme,
            7 => Self::SynAck,
            8 => Self::HeartRequest,
            9 => Self::HeartResponse,
            10 => Self::ServerSettings,
            other => {
                return Err(Error::with_context(
                    ErrorKind::InvalidFrame,
                    "unknown frame command",
                    format!("cmd={other}"),
                ));
            }
        })
    }

    /// Байт команды на wire.
    #[must_use]
    pub fn as_u8(self) -> u8 {
        self as u8
    }
}

/// Заголовок кадра (парсинг/печать).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct FrameHeader {
    /// Команда.
    pub cmd: Command,
    /// StreamId (0 — контрольные кадры).
    pub sid: u32,
    /// Длина data (BE u16).
    pub len: u16,
}

impl FrameHeader {
    /// Парсинг 7-байтового заголовка.
    pub fn parse(bytes: &[u8; HEADER_LEN]) -> Result<Self> {
        let cmd = Command::from_u8(bytes[0])?;
        let sid = u32::from_be_bytes([bytes[1], bytes[2], bytes[3], bytes[4]]);
        let len = u16::from_be_bytes([bytes[5], bytes[6]]);
        Ok(Self { cmd, sid, len })
    }

    /// Печать заголовка в `out`.
    pub fn encode(self, out: &mut Vec<u8>) {
        out.push(self.cmd.as_u8());
        out.extend_from_slice(&self.sid.to_be_bytes());
        out.extend_from_slice(&self.len.to_be_bytes());
    }
}

/// Полный кадр (заголовок + данные) — для оркл-векторов и тестов.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Frame {
    /// Команда.
    pub cmd: Command,
    /// StreamId.
    pub sid: u32,
    /// Данные кадра.
    pub data: Vec<u8>,
}

impl Frame {
    /// Новый кадр с пустыми данными.
    #[must_use]
    pub fn new(cmd: Command, sid: u32) -> Self {
        Self {
            cmd,
            sid,
            data: Vec::new(),
        }
    }

    /// Печать кадра (заголовок + данные) в `out`.
    ///
    /// Fail-closed: данные длиннее [`MAX_FRAME_DATA_LEN`] — ошибка
    /// (поле длины — u16). mihomo/anytls-go УСЕКАЮТ длину через `uint16()`
    /// (тихая порча потока) — наше отклонение документировано в доку
    /// модуля.
    pub fn encode(&self, out: &mut Vec<u8>) -> Result<()> {
        let len = u16::try_from(self.data.len()).map_err(|_| {
            Error::with_context(
                ErrorKind::InvalidFrame,
                "frame data exceeds u16 length",
                self.data.len().to_string(),
            )
        })?;
        let header = FrameHeader {
            cmd: self.cmd,
            sid: self.sid,
            len,
        };
        header.encode(out);
        out.extend_from_slice(&self.data);
        Ok(())
    }

    /// Печать кадра в отдельный Vec.
    pub fn to_bytes(&self) -> Result<Vec<u8>> {
        let mut out = Vec::with_capacity(HEADER_LEN + self.data.len());
        self.encode(&mut out)?;
        Ok(out)
    }
}

// ---------------------------------------------------------------------------
// Settings StringMap (спецификация §«cmdSettings»; mihomo
// `transport/anytls/util/string_map.go` @ af0c8cd6)
// ---------------------------------------------------------------------------

/// Сериализация StringMap в байты кадра: строки `key=value`, разделитель
/// `\n`.
///
/// Отклонение (задокументировано): mihomo/anytls-go сериализуют через
/// итерацию Go-карты — ПОРЯДОК КЛЮЧЕЙ НЕДЕТЕРМИНИРОВАН. Сервер парсит
/// `StringMapFromBytes` (порядок-независимый: `SplitN(line, "=", 2)`,
/// строки без `=` игнорируются, `=` внутри значения допустим), поэтому
/// порядок не имеет семантического значения; мы используем
/// детерминированный порядок входного среза для воспроизводимости.
#[must_use]
pub fn encode_settings(entries: &[(&str, &str)]) -> Vec<u8> {
    let mut out = Vec::new();
    for (i, (k, v)) in entries.iter().enumerate() {
        if i > 0 {
            out.push(b'\n');
        }
        out.extend_from_slice(k.as_bytes());
        out.push(b'=');
        out.extend_from_slice(v.as_bytes());
    }
    out
}

/// Парсинг StringMap из байтов кадра: строки `key=value` (первый `=` —
/// разделитель; строки без `=` пропускаются — семантика mihomo
/// `StringMapFromBytes`).
#[must_use]
pub fn decode_settings(bytes: &[u8]) -> Vec<(String, String)> {
    let text = String::from_utf8_lossy(bytes);
    text.split('\n')
        .filter_map(|line| {
            line.split_once('=')
                .map(|(k, v)| (k.to_owned(), v.to_owned()))
        })
        .collect()
}

/// Найти значение ключа в разобранных настройках (первое совпадение —
/// семантика Go-карты при коллизиях ключей игнорируется; дубликаты ключей
/// на wire — аномалия, берём первое).
#[must_use]
pub fn settings_get<'a>(entries: &'a [(String, String)], key: &str) -> Option<&'a str> {
    entries
        .iter()
        .find(|(k, _)| k == key)
        .map(|(_, v)| v.as_str())
}

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn header_layout_big_endian() {
        // SPEC §«Сессия»: command(u8) | streamId(BE u32) | dataLen(BE u16).
        let mut out = Vec::new();
        FrameHeader {
            cmd: Command::Push,
            sid: 0x0102_0304,
            len: 0xAABB,
        }
        .encode(&mut out);
        assert_eq!(out, vec![0x02, 0x01, 0x02, 0x03, 0x04, 0xAA, 0xBB]);
        let parsed = FrameHeader::parse(out.as_slice().try_into().unwrap()).unwrap();
        assert_eq!(parsed.cmd, Command::Push);
        assert_eq!(parsed.sid, 0x0102_0304);
        assert_eq!(parsed.len, 0xAABB);
    }

    #[test]
    fn known_frames_spec_vectors() {
        // Байтовые векторы, выведенные из SPEC §«Сессия» + mihomo
        // frame.go/layout (крест-сверка af0c8cd6 ≡ fd6167a):
        // SYN стрима 1: [01 00000001 0000]
        let syn = Frame::new(Command::Syn, 1).to_bytes().unwrap();
        assert_eq!(syn, vec![0x01, 0, 0, 0, 1, 0, 0]);
        // FIN стрима 7: [03 00000007 0000]
        let fin = Frame::new(Command::Fin, 7).to_bytes().unwrap();
        assert_eq!(fin, vec![0x03, 0, 0, 0, 7, 0, 0]);
        // Heartbeat-запрос (sid=0): [08 00000000 0000]
        let heart = Frame::new(Command::HeartRequest, 0).to_bytes().unwrap();
        assert_eq!(heart, vec![0x08, 0, 0, 0, 0, 0, 0]);
    }

    #[test]
    fn push_frame_with_payload() {
        let mut f = Frame::new(Command::Push, 2);
        f.data = vec![0xDE, 0xAD, 0xBE, 0xEF];
        let bytes = f.to_bytes().unwrap();
        assert_eq!(bytes, vec![0x02, 0, 0, 0, 2, 0, 4, 0xDE, 0xAD, 0xBE, 0xEF]);
    }

    #[test]
    fn oversized_frame_fail_closed() {
        // Отклонение от mihomo/anytls-go (усечение uint16()): данные
        // длиннее 0xFFFF — ошибка, а не повреждённый поток.
        let mut f = Frame::new(Command::Push, 1);
        f.data = vec![0u8; 0x10000];
        assert!(f.to_bytes().is_err());
        f.data = vec![0u8; 0xFFFF];
        assert!(f.to_bytes().is_ok());
    }

    #[test]
    fn settings_roundtrip_deterministic_order() {
        // OUR порядок (детерминированный): v, client, padding-md5.
        let data = encode_settings(&[
            ("v", "2"),
            ("client", "aeris-test"),
            ("padding-md5", "d41d8cd98f00b204e9800998ecf8427e"),
        ]);
        assert_eq!(
            data,
            b"v=2\nclient=aeris-test\npadding-md5=d41d8cd98f00b204e9800998ecf8427e"
        );
        let parsed = decode_settings(&data);
        assert_eq!(parsed.len(), 3);
        assert_eq!(settings_get(&parsed, "v"), Some("2"));
        assert_eq!(
            settings_get(&parsed, "padding-md5"),
            Some("d41d8cd98f00b204e9800998ecf8427e")
        );
    }

    #[test]
    fn settings_parse_tolerates_order_and_value_equals() {
        // mihomo StringMapFromBytes: SplitN("=", 2), строки без '=' — пропуск.
        // Go-порядок ключей случаен — парсер обязан принимать ЛЮБОЙ порядок.
        let data = b"padding-md5=abc\nclient=name=v2\nv=2\nbroken-line";
        let parsed = decode_settings(data);
        assert_eq!(parsed.len(), 3);
        assert_eq!(settings_get(&parsed, "v"), Some("2"));
        assert_eq!(settings_get(&parsed, "client"), Some("name=v2"));
        assert_eq!(settings_get(&parsed, "padding-md5"), Some("abc"));
    }

    #[test]
    fn unknown_command_fail_closed() {
        // Отклонение от mihomo (игнор): неизвестная команда = ошибка.
        assert!(Command::from_u8(11).is_err());
        assert!(Command::from_u8(255).is_err());
        assert_eq!(Command::from_u8(0).unwrap(), Command::Waste);
        assert_eq!(Command::from_u8(10).unwrap(), Command::ServerSettings);
    }

    #[test]
    fn all_commands_roundtrip() {
        for b in 0..=10u8 {
            let cmd = Command::from_u8(b).unwrap();
            assert_eq!(cmd.as_u8(), b);
        }
    }
}
