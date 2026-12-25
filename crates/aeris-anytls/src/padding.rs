//! Padding-схема и машина записей AnyTLS (анти-фингерпринт-слой).
//!
//! Источники (крест-сверка байтовой идентичности кодека): спецификация
//! `anytls/anytls-go` `docs/protocol.md` §«paddingScheme» @ `fd6167a`,
//! mihomo `transport/anytls/padding/padding.go` +
//! `transport/anytls/session/session.go` (`writeConn`) @ `af0c8cd6`.
//!
//! # Схема
//!
//! Multi-line StringMap (`key=value`, разделитель строк `\n`):
//!
//! * `stop=N` — padding применяется к пакетам `0..N-1` (`pkt < Stop`);
//! * `K=правила` — план размеров TLS-записей (PLAINTEXT-байты, без TLS-
//!   оверхеда) для пакета K: элементы через `,`:
//!   * `min-max` — случайный размер `[min, max)` (Go `rand.Int(max-min)+min`;
//!     при `min==max` — фиксированный); min/max меняются местами при
//!     `min>max`; элементы с `min<=0 || max<=0` — пропускаются;
//!   * `c` — CheckMark: если после предыдущего слота данных НЕ осталось —
//!     досрочный выход из обработки пакета; если остались — слот
//!     пропускается;
//!   * нераспознанные элементы — пропускаются.
//! * Пакет без записи — пишется напрямую (без padding).
//!
//! Дефолтная схема (байтовая идентичность в mihomo и anytls-go):
//!
//! ```text
//! stop=8
//! 0=30-30
//! 1=100-400
//! 2=400-500,c,500-1000,c,500-1000,c,500-1000,c,500-1000
//! 3=9-9,500-1000
//! 4=500-1000
//! 5=500-1000
//! 6=500-1000
//! 7=500-1000
//! ```
//!
//! `0=30-30` — длина padding0 в AUTH-записи (34 байта оверхеда: 32 + 2);
//! `1=100-400` — пакет 1 = Settings + SYN + первый PSH(адрес) (спецификация
//! §«padding1 开始»).
//!
//! # Машина writeConn (mihomo `session.go`)
//!
//! Состояние сессии: `buffering` (пакет 1 буферизуется: Settings + SYN +
//! адрес — сброс первым реальным writeConn), `send_padding` (односторонний
//! переход в `false` при `pkt >= Stop`), `pkt_counter` (1-based, инкремент
//! на каждый writeConn). Каждый слот плана = один `conn.Write` = одна TLS-
//! запись (формообразование записей — цель схемы).
//!
//! Отклонения (документированы, fail-closed вместо усечения):
//! * `stop` отрицательный / > u32::MAX — схема невалидна (mihomo:
//!   `uint32(Atoi(stop))` — отрицательное ЗЁВАЕТ в огромное Stop);
//! * длина waste-заполнителя > u16::MAX — ошибка (mihomo: `uint16()`
//!   ТРЕБУЕТ усечение → повреждённый кадр на wire);
//! * счётчик пакетов насыщается на u32::MAX с переходом `send_padding=
//!   false` (практически недостижимо; mihomo инкрементит молча).

use std::collections::HashMap;

use crate::wire::HEADER_LEN;
use crate::{Error, ErrorKind, Result, Rng};

/// CheckMark-элемент схемы (`c`) — семантика mihomo `padding.CheckMark`.
pub const CHECK_MARK: i64 = -1;

/// Дефолтная padding-схема (байтовая идентичность mihomo
/// `padding.DefaultPaddingScheme` ≡ anytls-go `defaultPaddingScheme`).
pub const DEFAULT_SCHEME: &str = concat!(
    "stop=8\n",
    "0=30-30\n",
    "1=100-400\n",
    "2=400-500,c,500-1000,c,500-1000,c,500-1000,c,500-1000\n",
    "3=9-9,500-1000\n",
    "4=500-1000\n",
    "5=500-1000\n",
    "6=500-1000\n",
    "7=500-1000",
);

/// Правило размера записи одного слота.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Rule {
    /// Фиксированный размер (`min==max`).
    Fixed(u64),
    /// Случайный размер `[min, max)` (`min < max`).
    Range { min: u64, max: u64 },
    /// CheckMark (`c`).
    Check,
}

/// Разобранная padding-схема (фабрика: mihomo `PaddingFactory`).
#[derive(Debug, Clone)]
pub struct PaddingScheme {
    raw: Vec<u8>,
    md5_hex: String,
    stop: u32,
    rules: HashMap<u32, Vec<Rule>>,
}

impl PaddingScheme {
    /// Разбор схемы (fail-closed): пустой набор / отсутствующий или
    /// невалидный `stop` — ошибка. Ключи-числа пакетов: нечисловые ключи
    /// игнорируются (генератор их никогда не ищет — семантический
    /// эквивалент mihomo).
    pub fn parse(raw: &[u8]) -> Result<Self> {
        // StringMapFromBytes (mihomo util/string_map.go): строки `k=v`,
        // разделитель — ПЕРВЫЙ '='; строки без '=' пропускаются.
        let text = String::from_utf8_lossy(raw);
        let mut map: HashMap<&str, &str> = HashMap::new();
        for line in text.split('\n') {
            if let Some((k, v)) = line.split_once('=') {
                map.insert(k, v);
            }
        }
        if map.is_empty() {
            return Err(Error::new(
                ErrorKind::InvalidScheme,
                "padding scheme is empty",
            ));
        }
        let stop_str = map
            .get("stop")
            .ok_or_else(|| Error::new(ErrorKind::InvalidScheme, "padding scheme missing stop"))?;
        // Отклонение от mihomo: отрицательный stop / переполнение u32 —
        // невалидная схема (mihomo ЗЁВЫВАЕТ отрицательное в uint32).
        let stop_i: i64 = stop_str.trim().parse().map_err(|_| {
            Error::with_context(
                ErrorKind::InvalidScheme,
                "padding scheme stop not a number",
                stop_str.to_owned(),
            )
        })?;
        if stop_i < 0 || stop_i > i64::from(u32::MAX) {
            return Err(Error::with_context(
                ErrorKind::InvalidScheme,
                "padding scheme stop out of u32 range",
                stop_str.to_owned(),
            ));
        }
        let stop = stop_i as u32;

        let mut rules: HashMap<u32, Vec<Rule>> = HashMap::new();
        for (k, v) in &map {
            if *k == "stop" {
                continue;
            }
            // Нечисловой ключ — никогда не ищется генератором: пропуск
            // (семантический эквивалент mihomo).
            let Ok(pkt) = k.parse::<u32>() else {
                continue;
            };
            let mut slot_rules = Vec::new();
            for elem in v.split(',') {
                if elem == "c" {
                    slot_rules.push(Rule::Check);
                    continue;
                }
                // "min-max": ровно две части, обе — целые (Go ParseInt
                // base 10; отрицательные отсекает проверка min<=0).
                let mut parts = elem.split('-');
                let (Some(a), Some(b)) = (parts.next(), parts.next()) else {
                    continue; // >2 частей (например "1-2-3") или пусто — пропуск.
                };
                if parts.next().is_some() {
                    continue;
                }
                let (Ok(min_i), Ok(max_i)) = (a.trim().parse::<i64>(), b.trim().parse::<i64>())
                else {
                    continue; // нечисловые элементы — пропуск (mihomo).
                };
                let (min, max) = if min_i <= max_i {
                    (min_i, max_i)
                } else {
                    (max_i, min_i) // mihomo: swap при min > max.
                };
                if min <= 0 || max <= 0 {
                    continue; // mihomo: skip при min<=0 || max<=0.
                }
                let (min, max) = (min as u64, max as u64);
                slot_rules.push(if min == max {
                    Rule::Fixed(min)
                } else {
                    Rule::Range { min, max }
                });
            }
            rules.insert(pkt, slot_rules);
        }

        let digest = md5::compute(raw);
        Ok(Self {
            raw: raw.to_vec(),
            md5_hex: hex_lower(&digest[..]),
            stop,
            rules,
        })
    }

    /// Дефолтная схема (константа [`DEFAULT_SCHEME`]); паника исключена —
    /// константа валидна по построению, ошибка невозможна.
    pub fn default_scheme() -> Result<Self> {
        Self::parse(DEFAULT_SCHEME.as_bytes())
    }

    /// Raw-байты схемы (для `cmdUpdatePaddingScheme` / сравнения).
    #[must_use]
    pub fn raw(&self) -> &[u8] {
        &self.raw
    }

    /// MD5 raw-схемы (hex, нижний регистр) — поле `padding-md5` в
    /// Settings-кадре (семантика mihomo `PaddingFactory.Md5`).
    #[must_use]
    pub fn md5_hex(&self) -> &str {
        &self.md5_hex
    }

    /// `stop`: padding применяется к пакетам `pkt < stop`.
    #[must_use]
    pub fn stop(&self) -> u32 {
        self.stop
    }

    /// Размеры записей пакета K (mihomo `GenerateRecordPayloadSizes`):
    /// `CHECK_MARK` для элементов `c`; случайные размеры в `[min, max)`.
    /// Пакет без записи — пустой список (пакет пишется напрямую).
    pub fn record_payload_sizes(&self, pkt: u32, rng: &mut impl Rng) -> Result<Vec<i64>> {
        let Some(slot_rules) = self.rules.get(&pkt) else {
            return Ok(Vec::new());
        };
        let mut out = Vec::with_capacity(slot_rules.len());
        for rule in slot_rules {
            match *rule {
                Rule::Fixed(v) => out.push(v as i64),
                Rule::Range { min, max } => out.push(uniform_below(min, max, rng)? as i64),
                Rule::Check => out.push(CHECK_MARK),
            }
        }
        Ok(out)
    }

    /// Padding0-запись для AUTH (спецификация §«padding0»: пакет 0,
    /// supports only фикс/случайный размер; CheckMark/отсутствие → 0).
    ///
    /// Отклонение от mihomo (документировано): mihomo берёт `pad[0]` и
    /// кладёт в u16 БЕЗ проверки — `0=c` дало бы длину 65535 при
    /// нулевом заполнителе (десинк с сервером). Мы: CheckMark/отсутствие
    /// → 0; значение > u16::MAX → ошибка (fail-closed).
    pub fn padding0_len(&self, rng: &mut impl Rng) -> Result<u16> {
        let sizes = self.record_payload_sizes(0, rng)?;
        let Some(&first) = sizes.first() else {
            return Ok(0);
        };
        if first == CHECK_MARK || first < 0 {
            return Ok(0);
        }
        u16::try_from(first).map_err(|_| {
            Error::with_context(
                ErrorKind::InvalidScheme,
                "padding0 size exceeds u16",
                first.to_string(),
            )
        })
    }
}

/// Равномерное целое в `[min, max)` (min < max) без модульного смещения:
/// маска до степени двойки + rejection (ожидаемо < 2 итераций).
///
/// Go-эквивалент: `rand.Int(rand.Reader, big.NewInt(max-min)) + min`
/// (mihomo `padding.go`): тоже равномерен на `[min, max)`; наша
/// реализация — без модульного смещения (постоянное время отклонения).
fn uniform_below(min: u64, max: u64, rng: &mut impl Rng) -> Result<u64> {
    debug_assert!(min < max);
    let range = max - min;
    if range <= 1 {
        return Ok(min);
    }
    // Маска: единицы до разрядности range.
    let mut mask = 1u64;
    while mask < range {
        mask = (mask << 1) | 1;
    }
    loop {
        let mut buf = [0u8; 8];
        rng.fill_random(&mut buf)?;
        let v = u64::from_be_bytes(buf) & mask;
        if v < range {
            return Ok(min + v);
        }
    }
}

/// Waste-кадр: `[0x00][sid=0 BE u32][len BE u16][len нулевых байт]`
/// (семантика mihomo `writeConn`: данные заполнителя — нули).
fn waste_frame(len: usize) -> Result<Vec<u8>> {
    let len_u16 = u16::try_from(len).map_err(|_| {
        Error::with_context(
            ErrorKind::InvalidScheme,
            "waste frame length exceeds u16",
            len.to_string(),
        )
    })?;
    let mut frame = Vec::with_capacity(HEADER_LEN + len);
    frame.push(0x00); // cmdWaste
    frame.extend_from_slice(&0u32.to_be_bytes()); // sid = 0
    frame.extend_from_slice(&len_u16.to_be_bytes());
    frame.extend(std::iter::repeat_n(0u8, len));
    Ok(frame)
}

/// Состояние машины записей сессии (mihomo `Session`: `buffering`,
/// `buffer`, `sendPadding`, `pktCounter`).
#[derive(Debug)]
pub struct WriteState {
    buffering: bool,
    buffer: Vec<u8>,
    send_padding: bool,
    pkt_counter: u32,
}

impl WriteState {
    /// Novое состояние: buffering=true (пакет 1), padding включён.
    #[must_use]
    pub fn new() -> Self {
        Self {
            buffering: true,
            buffer: Vec::new(),
            send_padding: true,
            pkt_counter: 0,
        }
    }

    /// Буферизация включена (пакет 1 ещё не сброшен).
    #[must_use]
    pub fn buffering(&self) -> bool {
        self.buffering
    }

    /// Переключить буферизацию (mihomo `OpenStream`: `buffering = false`
    /// сразу после SYN-кадра; первый `write_conn` после этого сбрасывает
    /// буфер как packet 1).
    pub fn set_buffering(&mut self, enabled: bool) {
        self.buffering = enabled;
    }

    /// mihomo `Session.writeConn`: планировка одной записи.
    ///
    /// Возврат:
    /// * `Ok(None)` — данные УШЛИ В БУФЕР (buffering), записи не будет;
    /// * `Ok(Some(chunks))` — последовательность записей: каждый элемент =
    ///   один `conn.Write` = одна TLS-запись (порядок и байты — точная
    ///   копия семантики mihomo `writeConn`).
    pub fn write_conn(
        &mut self,
        data: &[u8],
        scheme: &PaddingScheme,
        rng: &mut impl Rng,
    ) -> Result<Option<Vec<Vec<u8>>>> {
        if self.buffering {
            self.buffer.extend_from_slice(data);
            return Ok(None);
        }
        // Сброс буфера: пакет = буфер + данные (слитно — пакет 1).
        let owned_combined;
        let full: &[u8] = if !self.buffer.is_empty() {
            let mut combined = std::mem::take(&mut self.buffer);
            combined.extend_from_slice(data);
            owned_combined = combined;
            &owned_combined
        } else {
            data
        };

        let mut chunks: Vec<Vec<u8>> = Vec::new();
        if self.send_padding {
            // Инкремент с насыщением: u32::MAX недостижим практически;
            // насыщение = отключение padding (см. доку модуля).
            self.pkt_counter = self.pkt_counter.saturating_add(1);
            let pkt = self.pkt_counter;
            if pkt < scheme.stop() {
                let sizes = scheme.record_payload_sizes(pkt, rng)?;
                let mut off = 0usize;
                for &l in &sizes {
                    let remain = full.len() - off;
                    if l == CHECK_MARK {
                        // `c`: данных нет — досрочный выход; есть — пропуск.
                        if remain == 0 {
                            break;
                        }
                        continue;
                    }
                    // l валиден: ≥ 1 (проверка min<=0 при парсинге).
                    let l = l as usize;
                    if remain > l {
                        // Слот — чистый payload.
                        chunks.push(full[off..off + l].to_vec());
                        off += l;
                    } else if remain > 0 {
                        // Слот содержит остаток payload + waste-заполнитель.
                        let mut chunk = full[off..].to_vec();
                        if l > remain + HEADER_LEN {
                            let padding_len = l - remain - HEADER_LEN;
                            chunk.extend_from_slice(&waste_frame(padding_len)?);
                        }
                        chunks.push(chunk);
                        off = full.len();
                    } else {
                        // Слот — чистый waste.
                        chunks.push(waste_frame(l)?);
                    }
                }
                // Остаток после отработки плана — напрямую (без padding).
                if off < full.len() {
                    chunks.push(full[off..].to_vec());
                }
                return Ok(Some(chunks));
            }
            if pkt >= scheme.stop() {
                // Односторонний переход: дальше — прямые записи.
                self.send_padding = false;
                // J (D-54 б3 с2): ложная ветка сравнения недостижима —
                // выше `pkt < scheme.stop()` уже вернула; условие — точная
                // инверсия того же сравнения.
            }
        }
        chunks.push(full.to_vec());
        Ok(Some(chunks))
    }
}

impl Default for WriteState {
    fn default() -> Self {
        Self::new()
    }
}

/// Hex-нижний регистр (без внешней зависимости — по два hex-символа на
/// байт).
fn hex_lower(bytes: &[u8]) -> String {
    const HEX_CHARS: &[u8; 16] = b"0123456789abcdef";
    let mut s = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        s.push(HEX_CHARS[(b >> 4) as usize] as char);
        s.push(HEX_CHARS[(*b & 0xF) as usize] as char);
    }
    s
}

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;

    /// Детерминированный Rng для тестов (конвенция ss2022/hy2: инжекция).
    struct TestRng(u64);

    impl TestRng {
        fn new(seed: u64) -> Self {
            Self(seed)
        }
    }

    impl Rng for TestRng {
        fn fill_random(&mut self, buf: &mut [u8]) -> Result<()> {
            // Простой детерминированный поток (не криптостойкий — только
            // для тестов границ/детерминизма).
            for b in buf.iter_mut() {
                self.0 = self
                    .0
                    .wrapping_mul(6364136223846793005)
                    .wrapping_add(1442695040888963407);
                *b = (self.0 >> 33) as u8;
            }
            Ok(())
        }
    }

    #[test]
    fn default_scheme_parses() {
        let s = PaddingScheme::default_scheme().unwrap();
        assert_eq!(s.stop(), 8);
        assert_eq!(s.md5_hex().len(), 32);
        // md5 совпадает с md5::compute дефолтных байт.
        assert_eq!(
            s.md5_hex(),
            hex_lower(&md5::compute(DEFAULT_SCHEME.as_bytes())[..])
        );
        // pkt 0: фикс 30.
        let mut rng = TestRng::new(1);
        assert_eq!(s.record_payload_sizes(0, &mut rng).unwrap(), vec![30]);
        // pkt 1: диапазон [100, 400).
        for _ in 0..32 {
            let sizes = s.record_payload_sizes(1, &mut rng).unwrap();
            assert_eq!(sizes.len(), 1);
            assert!((100..400).contains(&sizes[0]), "{}", sizes[0]);
        }
        // pkt 2: 400-500,c,500-1000,c,500-1000,c,500-1000,c,500-1000 →
        // 9 элементов: [400-500), c, [500-1000), c, [500-1000), c,
        // [500-1000), c, [500-1000).
        let sizes = s.record_payload_sizes(2, &mut rng).unwrap();
        assert_eq!(sizes.len(), 9);
        assert!((400..500).contains(&sizes[0]));
        assert_eq!(sizes[1], CHECK_MARK);
        assert!((500..1000).contains(&sizes[2]));
        assert_eq!(sizes[3], CHECK_MARK);
        // pkt 3: 9-9 (фикс), 500-1000.
        let sizes = s.record_payload_sizes(3, &mut rng).unwrap();
        assert_eq!(sizes.len(), 2);
        assert_eq!(sizes[0], 9);
        assert!((500..1000).contains(&sizes[1]));
        // pkt 8+ (>= stop): план не генерируется вызывающей стороной;
        // сам генератор для пакета без записи — пуст.
        assert!(s.record_payload_sizes(8, &mut rng).unwrap().is_empty());
        assert!(s.record_payload_sizes(99, &mut rng).unwrap().is_empty());
    }

    #[test]
    fn padding0_len_default() {
        let s = PaddingScheme::default_scheme().unwrap();
        let mut rng = TestRng::new(2);
        // SPEC: «аутентификация...开销为 34 байта» = 32 (sha256) + 2 (u16)
        // + 30 (padding0).
        assert_eq!(s.padding0_len(&mut rng).unwrap(), 30);
    }

    #[test]
    fn invalid_schemes_rejected() {
        assert!(PaddingScheme::parse(b"").is_err());
        assert!(PaddingScheme::parse(b"\n\n").is_err()); // пустой map
        assert!(PaddingScheme::parse(b"0=30-30").is_err()); // нет stop
        assert!(PaddingScheme::parse(b"stop=abc\n0=30-30").is_err());
        // Отклонение от mihomo: отрицательный stop — ошибка (mihomo ЗЁВЫВАЕТ).
        assert!(PaddingScheme::parse(b"stop=-1\n0=30-30").is_err());
        assert!(PaddingScheme::parse(b"stop=99999999999\n0=30-30").is_err());
    }

    #[test]
    fn rule_parsing_edge_cases() {
        // Swap при min>max; skip при min<=0; мусор — пропуск.
        let s = PaddingScheme::parse(b"stop=2\n0=5-3\n1=0-5,abc,-1-2,7-7,c,1-2-3").unwrap();
        let mut rng = TestRng::new(3);
        // 0=5-3 → swap → [3,5).
        let sizes = s.record_payload_sizes(0, &mut rng).unwrap();
        assert_eq!(sizes.len(), 1);
        assert!((3..5).contains(&sizes[0]));
        // 1: 0-5 → skip (min<=0); abc → skip; -1-2 → split даёт 3 части →
        // skip; 7-7 → фикс 7; c → CHECK; 1-2-3 → 3 части → skip.
        let sizes = s.record_payload_sizes(1, &mut rng).unwrap();
        assert_eq!(sizes, vec![7, CHECK_MARK]);
    }

    #[test]
    fn write_conn_buffering_first_packet() {
        let scheme = PaddingScheme::parse(b"stop=3\n0=30-30\n1=10-10\n2=5-5").unwrap();
        let mut st = WriteState::new();
        let mut rng = TestRng::new(4);
        // Пакет 1 буферизуется: Settings + SYN → None.
        assert!(
            st.write_conn(b"SETTINGS", &scheme, &mut rng)
                .unwrap()
                .is_none()
        );
        assert!(st.write_conn(b"SYN", &scheme, &mut rng).unwrap().is_none());
        assert!(st.buffering());
        // mihomo OpenStream: buffering=false СРАЗУ после SYN-кадра.
        st.set_buffering(false);
        // Первый неблокирующий write_conn (адрес) — сброс буфера + данные
        // как ОДИН пакет (pkt=1, план "1=10-10" → фикс 10):
        // буфер "SETTINGS"(8) + "SYN"(3) = 11; + "ADDR"(4) = 15 байт; план:
        // слот 10 → чистый payload [0..10); остаток 5 байт → напрямую.
        let chunks = st.write_conn(b"ADDR", &scheme, &mut rng).unwrap().unwrap();
        assert_eq!(chunks.len(), 2);
        assert_eq!(chunks[0].len(), 10);
        assert_eq!(chunks[1].len(), 5);
        // Склейка: буфер ("SETTINGS"+"SYN") + "ADDR".
        let mut combined = chunks[0].clone();
        combined.extend_from_slice(&chunks[1]);
        assert_eq!(combined, b"SETTINGSSYNADDR");
        // pkt=2: план "2=5-5" → фикс 5: данные "DATA" (4) < 5 →
        // waste-заполнитель: 5 - 4 - 7 < 0 → без заполнителя, чанк = 4 байт.
        let chunks = st.write_conn(b"DATA", &scheme, &mut rng).unwrap().unwrap();
        assert_eq!(chunks.len(), 1);
        assert_eq!(chunks[0], b"DATA");
    }

    #[test]
    fn write_conn_waste_filling() {
        // Слот больше остатка → waste-кадр в хвосте; слот при пустом
        // остатке → чистый waste; CheckMark-семантика.
        let scheme = PaddingScheme::parse(b"stop=4\n0=30-30\n1=20-20,c,10-10\n2=30-30").unwrap();
        let mut st = WriteState::new();
        st.buffering = false; // пропускаем пакет 1 (тестируем машину напрямую)
        let mut rng = TestRng::new(5);
        // pkt=1: план [20, c, 10]; данные 6 байт:
        //  слот 20: remain=6 ≤ 20, >0 → чанк = 6 + waste(20-6-7=7);
        //  слот c: remain=0 → BREAK;
        //  слот 10 — НЕ обработан (досрочный выход).
        let chunks = st
            .write_conn(b"012345", &scheme, &mut rng)
            .unwrap()
            .unwrap();
        assert_eq!(chunks.len(), 1);
        assert_eq!(&chunks[0][..6], b"012345");
        assert_eq!(chunks[0].len(), 6 + 7 + HEADER_LEN);
        assert_eq!(chunks[0][6 + HEADER_LEN], 0x00); // cmdWaste
        assert_eq!(u16::from_be_bytes([chunks[0][6 + 5], chunks[0][6 + 6]]), 7);
        // pkt=2: план [30]; данные 35 байт:
        //  слот 30: remain=35 > 30 → чистый payload 30;
        //  остаток 5 → напрямую (план отработан).
        let chunks = st
            .write_conn(&[0xAAu8; 35], &scheme, &mut rng)
            .unwrap()
            .unwrap();
        assert_eq!(chunks.len(), 2);
        assert_eq!(chunks[0].len(), 30);
        assert_eq!(chunks[1].len(), 5);
    }

    #[test]
    fn write_conn_stop_transitions_one_way() {
        let scheme = PaddingScheme::parse(b"stop=2\n0=30-30\n1=100-100").unwrap();
        let mut st = WriteState::new();
        st.buffering = false;
        let mut rng = TestRng::new(6);
        // pkt=1 < stop=2: план [100] — данные 4 байта < 100 →
        // чанк 4 + waste(100-4-7=89).
        let chunks = st.write_conn(b"DATA", &scheme, &mut rng).unwrap().unwrap();
        assert_eq!(chunks[0].len(), 4 + HEADER_LEN + 89);
        // pkt=2 >= stop: send_padding → false, прямая запись.
        let chunks = st.write_conn(b"MORE", &scheme, &mut rng).unwrap().unwrap();
        assert_eq!(chunks.len(), 1);
        assert_eq!(chunks[0], b"MORE");
        // pkt=3: всё ещё прямая запись (односторонний переход).
        let chunks = st.write_conn(b"EVEN", &scheme, &mut rng).unwrap().unwrap();
        assert_eq!(chunks[0], b"EVEN");
    }

    #[test]
    fn checkmark_with_data_skips_slot() {
        // `c` при остаток > 0 → пропуск слота (данные идут дальше).
        let scheme = PaddingScheme::parse(b"stop=2\n0=30-30\n1=c,6-6").unwrap();
        let mut st = WriteState::new();
        st.buffering = false;
        let mut rng = TestRng::new(7);
        let chunks = st
            .write_conn(b"012345", &scheme, &mut rng)
            .unwrap()
            .unwrap();
        // c → пропуск; 6-6 → фикс 6: remain=6 НЕ > 6 → ветка "остаток +
        // заполнитель": 6 - 6 - 7 < 0 → чанк = 6 байт без waste.
        assert_eq!(chunks.len(), 1);
        assert_eq!(chunks[0], b"012345");
    }

    #[test]
    fn waste_overflow_u16_fail_closed() {
        // Отклонение от mihomo: заполнитель > u16::MAX — ошибка (mihomo
        // УСЕЧЕНИЕ через uint16()).
        let scheme = PaddingScheme::parse(b"stop=2\n0=30-30\n1=70000-70000").unwrap();
        let mut st = WriteState::new();
        st.buffering = false;
        let mut rng = TestRng::new(8);
        //remain=1 → waste = 70000-1-7 = 69992 > 65535 → ошибка.
        let err = st.write_conn(b"A", &scheme, &mut rng);
        assert!(err.is_err());
    }

    #[test]
    fn hex_matches_md5_compute() {
        assert_eq!(hex_lower(&[0x00, 0xFF, 0x10]), "00ff10");
    }

    #[test]
    fn raw_accessor_returns_original_bytes() {
        let raw = b"stop=2\n0=30-30\n1=5-5";
        let s = PaddingScheme::parse(raw).unwrap();
        assert_eq!(s.raw(), raw);
        // md5 — от ПЕРВИЧНЫХ байт (поле `padding-md5` Settings-кадра).
        assert_eq!(s.md5_hex(), hex_lower(&md5::compute(raw)[..]));
    }

    #[test]
    fn non_numeric_and_empty_rule_keys_skipped() {
        // Нечисловой ключ пакета — никогда не ищется генератором: пропуск.
        let s = PaddingScheme::parse(b"stop=3\nabc=10-10\n0=30-30\n1=").unwrap();
        let mut rng = TestRng::new(9);
        // "abc" не создаёт правил; "1=" — пустой план (пакет пишется
        // напрямую, генератор возвращает пустой список).
        assert!(s.record_payload_sizes(1, &mut rng).unwrap().is_empty());
        assert_eq!(s.record_payload_sizes(0, &mut rng).unwrap(), vec![30]);
        // Пакет вне ключей — пустой список.
        assert!(s.record_payload_sizes(2, &mut rng).unwrap().is_empty());
    }

    #[test]
    fn element_forms_skipped_or_trimmed() {
        // "5" (без '-') — пропуск; "1-" (пустая половина) — пропуск;
        // пробелы вокруг чисел — trim (принимается).
        let s = PaddingScheme::parse(b"stop=2\n0= 5 - 5 ,5,1-,9-9").unwrap();
        let mut rng = TestRng::new(10);
        // " 5 - 5 " → фикс 5; "5"/"1-" → пропуск; "9-9" → фикс 9.
        assert_eq!(s.record_payload_sizes(0, &mut rng).unwrap(), vec![5, 9]);
    }

    #[test]
    fn max_zero_swaps_then_skipped() {
        // "5-0": min>max → swap → (0,5) → min<=0 → пропуск (обе половины
        // проверки min<=0 || max<=0).
        let s = PaddingScheme::parse(b"stop=2\n0=5-0\n1=4-4").unwrap();
        let mut rng = TestRng::new(11);
        assert!(s.record_payload_sizes(0, &mut rng).unwrap().is_empty());
        assert_eq!(s.record_payload_sizes(1, &mut rng).unwrap(), vec![4]);
    }

    #[test]
    fn padding0_len_edge_forms() {
        let mut rng = TestRng::new(12);
        // Пакет 0 отсутствует → 0 (спецификация: supports only фикс/рандом).
        let s = PaddingScheme::parse(b"stop=1\n1=10-10").unwrap();
        assert_eq!(s.padding0_len(&mut rng).unwrap(), 0);
        // CheckMark в пакете 0 → 0 (отклонение от mihomo: у него вышло
        // бы 65535 при нулевом заполнителе — десинк).
        let s = PaddingScheme::parse(b"stop=1\n0=c").unwrap();
        assert_eq!(s.padding0_len(&mut rng).unwrap(), 0);
        // > u16::MAX — ошибка (fail-closed вместо десинка).
        let s = PaddingScheme::parse(b"stop=1\n0=65536-65536").unwrap();
        let err = s.padding0_len(&mut rng).unwrap_err();
        assert_eq!(err.kind(), ErrorKind::InvalidScheme);
        // Граница: ровно 65535 — ок.
        let s = PaddingScheme::parse(b"stop=1\n0=65535-65535").unwrap();
        assert_eq!(s.padding0_len(&mut rng).unwrap(), 65535);
    }

    #[test]
    fn uniform_below_range_one_is_fixed() {
        // Range{5,6}: range=1 → ранний выход min (без обращения к Rng).
        struct NoRng;
        impl Rng for NoRng {
            fn fill_random(&mut self, _buf: &mut [u8]) -> Result<()> {
                panic!("Rng не должен вызываться при range<=1");
            }
        }
        let s = PaddingScheme::parse(b"stop=1\n0=5-6").unwrap();
        assert_eq!(s.record_payload_sizes(0, &mut NoRng).unwrap(), vec![5]);
    }

    #[test]
    fn rng_failure_propagates_from_scheme_paths() {
        // Ошибка Rng — fail-closed на всех путях генерации.
        struct FailRng;
        impl Rng for FailRng {
            fn fill_random(&mut self, _buf: &mut [u8]) -> Result<()> {
                Err(Error::new(ErrorKind::CsprngFailure, "test rng failure"))
            }
        }
        let s = PaddingScheme::parse(b"stop=2\n0=30-30\n1=100-400").unwrap();
        // Range-слот требует Rng → ошибка.
        assert!(s.record_payload_sizes(1, &mut FailRng).is_err());
        // padding0 через диапазонный план — ошибка.
        let s2 = PaddingScheme::parse(b"stop=1\n0=10-20").unwrap();
        assert!(s2.padding0_len(&mut FailRng).is_err());
        // write_conn с диапазонным слотом — ошибка.
        let mut st = WriteState::new();
        st.buffering = false;
        assert!(st.write_conn(b"x", &s, &mut FailRng).is_err());
    }

    #[test]
    fn write_conn_pure_waste_slot() {
        // Слот при остаток==0 — чистый waste-кадр (ветка 407-410).
        let scheme = PaddingScheme::parse(b"stop=2\n0=30-30\n1=10-10,5-5").unwrap();
        let mut st = WriteState::new();
        st.buffering = false;
        let mut rng = TestRng::new(13);
        // данные 10 байт: слот 10 → чанк=10 (waste<0); слот 5 → остаток 0
        // → чистый waste(5).
        let chunks = st
            .write_conn(b"0123456789", &scheme, &mut rng)
            .unwrap()
            .unwrap();
        assert_eq!(chunks.len(), 2);
        assert_eq!(chunks[0], b"0123456789");
        // waste-кадр: [00][00000000][0005][5 нулей] = 12 байт.
        assert_eq!(chunks[1].len(), HEADER_LEN + 5);
        assert_eq!(chunks[1][0], 0x00);
        assert_eq!(&chunks[1][1..5], &[0, 0, 0, 0]);
        assert_eq!(u16::from_be_bytes([chunks[1][5], chunks[1][6]]), 5);
        assert!(chunks[1][7..].iter().all(|&b| b == 0));
    }

    #[test]
    fn write_state_default_equals_new() {
        let mut d = WriteState::default();
        assert!(d.buffering());
        // Default == new (буферизация packet 1 включена).
        let scheme = PaddingScheme::default_scheme().unwrap();
        let mut rng = TestRng::new(14);
        assert!(d.write_conn(b"x", &scheme, &mut rng).unwrap().is_none());
    }

    #[test]
    fn stop_boundary_values() {
        // stop=0 — валиден: padding никогда не применяется.
        let s = PaddingScheme::parse(b"stop=0\n0=30-30").unwrap();
        assert_eq!(s.stop(), 0);
        let mut st = WriteState::new();
        st.buffering = false;
        let mut rng = TestRng::new(15);
        let chunks = st.write_conn(b"DATA", &s, &mut rng).unwrap().unwrap();
        assert_eq!(chunks, vec![b"DATA".to_vec()]);
        // stop=u32::MAX — граница (валидно); выше — ошибка.
        assert!(PaddingScheme::parse(b"stop=4294967295").is_ok());
        assert!(PaddingScheme::parse(b"stop=4294967296").is_err());
    }
}
