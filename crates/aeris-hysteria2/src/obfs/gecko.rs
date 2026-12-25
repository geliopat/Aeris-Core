//! Gecko shape-обфускация поверх Salamander (оффициальный
//! `extras/obfs/gecko.go` + `gecko_frame.go`; референс mihomo —
//! `sing-quic/hysteria2/gecko.go`).
//!
//! QUIC-пакеты с длинным заголовком (бит 0x80 — handshake) фрагментируются в
//! 2..8 датаграмм со случайными отступами (pad), чтобы маскировать форму
//! рукопожатия; пакеты с коротким заголовком (данные) проходят насквозь
//! (через salamander-слой).
//!
//! Wire-формат кадра (после деобфускации salamander):
//!
//! ```text
//! byte 0:     0x80 (фрагмент-маркер)
//! byte 1:     msgID
//! byte 2:     chunkIdx:4 | totalChunks:4
//! byte 3-4:   padLen (uint16, big-endian)
//! далее:      padLen случайных байт паддинга, затем чанк payload
//! ```
//!
//! # Отклонения от референса (задокументированы, wire-совместимы)
//!
//! * Число чанков и padLen: оффициал берёт `randIntn` (модульное
//!   распределение со смещением); у нас — безотбрацовая выборка через
//!   инжектируемый [`Rng`] (строго чище, сервер распределение не анализирует).
//! * GC таблицы реассембли: оффициал — фоновый тикер `gcLoop` (TTL/2);
//!   принимаем ленивый sweep в `accept_chunk` (решение фазы 2a: эквивалентен
//!   по семантике, без дополнительного таска — конвенция sing-quic).
//! * Ключ реассембли: оффициал — строка адреса; у нас — `SocketAddr`
//!   (эквивалентно, без аллокаций на кадр).

use std::collections::HashMap;
use std::net::SocketAddr;
use std::time::{Duration, Instant};

use crate::{Error, ErrorKind, Result, Rng};

use super::salamander;

/// Фрагмент-маркер в байте 0 кадра (оффициальный `geckoFlagFragment`).
pub const FRAGMENT_FLAG: u8 = 0x80;
/// Длина заголовка кадра (оффициальный `geckoHeaderSize`).
pub const HEADER_LEN: usize = 5;
/// Минимум/максимум чанков на пакет (оффициальные `geckoMin/MaxFragmentChunks`).
pub const MIN_CHUNKS: u8 = 2;
pub const MAX_CHUNKS: u8 = 8;
/// Потолок размера датаграммы на wire (оффициальный `geckoBufferSize`).
pub const MAX_ON_WIRE_SIZE: usize = 2048;
/// Дефолты min/max размера пакета (оффициальные).
pub const DEFAULT_MIN_PACKET_SIZE: usize = 512;
pub const DEFAULT_MAX_PACKET_SIZE: usize = 1200;
/// TTL недовершённых сообщений реассембли (оффициальный `geckoReassemblyTTL`).
pub const REASSEMBLY_TTL: Duration = Duration::from_secs(8);
/// Глобальный лимит недовершённых сообщений (оффициальный `geckoMaxReassembly`).
pub const MAX_REASSEMBLY: usize = 4096;
/// Лимит недовершённых сообщений на источник (оффициальный `geckoMaxPerSource`).
pub const MAX_PER_SOURCE: usize = 8;

/// Оффициальная валидация `WrapPacketConnGecko`: 0 → дефолт (512/1200);
/// `min > max` или `max > 2048` → ошибка (fail-closed при констрекции).
pub fn normalize_sizes(min_packet_size: usize, max_packet_size: usize) -> Result<(usize, usize)> {
    let min = if min_packet_size == 0 {
        DEFAULT_MIN_PACKET_SIZE
    } else {
        min_packet_size
    };
    let max = if max_packet_size == 0 {
        DEFAULT_MAX_PACKET_SIZE
    } else {
        max_packet_size
    };
    if min > max || max > MAX_ON_WIRE_SIZE {
        return Err(Error::new(
            ErrorKind::InvalidConfig,
            "obfs: gecko invalid min/max packet size",
        ));
    }
    Ok((min, max))
}

/// Число чанков для фрагментации: `[MIN_CHUNKS, MAX_CHUNKS]` включительно
/// (оффициальный `randomFragmentChunks`).
pub fn random_chunk_count(rng: &mut dyn Rng) -> Result<u8> {
    let span = usize::from(MAX_CHUNKS - MIN_CHUNKS) + 1;
    let extra = crate::padding::uniform_below(span, rng)?;
    Ok(MIN_CHUNKS + extra as u8)
}

/// Длина паддинга кадра (оффициальный `randomPadLen`):
/// `base = salt + header + chunkLen`; `lo = max(min, base)`;
/// `lo > max → 0`; иначе `padLen = (lo - base) + rand[0, max - lo]`.
///
/// Инвариант: итоговый датаграмм на wire (salamander + кадр) попадает в
/// `[min, max]`, если `base ≤ max`; иначе (гигантский чанк) — `padLen = 0`.
pub fn random_pad_len(
    chunk_len: usize,
    min_packet_size: usize,
    max_packet_size: usize,
    rng: &mut dyn Rng,
) -> Result<u16> {
    let base = salamander::SALT_LEN + HEADER_LEN + chunk_len;
    let lo = min_packet_size.max(base);
    if lo > max_packet_size {
        return Ok(0);
    }
    let extra = crate::padding::uniform_below(max_packet_size - lo + 1, rng)?;
    // (lo - base) + extra ≤ max - base ≤ MAX_ON_WIRE_SIZE → всегда помещается
    // в u16.
    Ok((lo - base + extra) as u16)
}

/// Запись кадра-фрагмента в `out`: заголовок + случайный паддинг + чанк
/// (оффициальный `encodeFrame`). Возвращает длину кадра; ошибка
/// [`ErrorKind::Truncated`], если `out` мал.
pub fn write_fragment_frame(
    out: &mut [u8],
    msg_id: u8,
    chunk_idx: u8,
    total_chunks: u8,
    pad_len: u16,
    chunk: &[u8],
    rng: &mut dyn Rng,
) -> Result<usize> {
    let pad_len_u16 = pad_len;
    let pad_len = usize::from(pad_len);
    let needed = HEADER_LEN + pad_len + chunk.len();
    if out.len() < needed {
        return Err(Error::new(
            ErrorKind::Truncated,
            "obfs: gecko frame buffer too small",
        ));
    }
    out[0] = FRAGMENT_FLAG;
    out[1] = msg_id;
    out[2] = (chunk_idx << 4) | (total_chunks & 0x0f);
    out[3..5].copy_from_slice(&pad_len_u16.to_be_bytes());
    if pad_len > 0 {
        rng.fill_random(&mut out[HEADER_LEN..HEADER_LEN + pad_len])?;
    }
    out[HEADER_LEN + pad_len..needed].copy_from_slice(chunk);
    Ok(needed)
}

/// Заголовок кадра (оффициальный `frameHeader`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct FrameHeader {
    pub msg_id: u8,
    pub chunk_idx: u8,
    /// `[MIN_CHUNKS, MAX_CHUNKS]`.
    pub total_chunks: u8,
    pub pad_len: u16,
}

/// Разбор кадра (оффициальный `decodeFrame`). `None` — битый/невалидный кадр
/// → дроп (тихо, как в референсе). Payload — подслайс `input` (zero-copy).
pub fn decode_frame(input: &[u8]) -> Option<(FrameHeader, &[u8])> {
    if input.len() < HEADER_LEN {
        return None;
    }
    if input[0] & FRAGMENT_FLAG == 0 {
        return None;
    }
    let header = FrameHeader {
        msg_id: input[1],
        chunk_idx: input[2] >> 4,
        total_chunks: input[2] & 0x0f,
        pad_len: u16::from_be_bytes([input[3], input[4]]),
    };
    if !(MIN_CHUNKS..=MAX_CHUNKS).contains(&header.total_chunks) {
        return None;
    }
    if header.chunk_idx >= header.total_chunks {
        return None;
    }
    let payload_start = HEADER_LEN + usize::from(header.pad_len);
    if payload_start > input.len() {
        return None;
    }
    Some((header, &input[payload_start..]))
}

// ---------------------------------------------------------------------------
// Таблица реассембли (оффициальный acceptChunk + GC)
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
struct ReassemblyKey {
    addr: SocketAddr,
    msg_id: u8,
}

#[derive(Debug)]
struct Entry {
    chunks: Vec<Option<Vec<u8>>>,
    received: usize,
    total: u8,
    deadline: Instant,
}

/// Таблица реассембли: `(источник, msgID) → чанки`. Состояние best-effort:
/// переполнение/просрочка — дроп, никогда не ошибка соединения.
#[derive(Debug)]
pub struct Reassembly {
    entries: HashMap<ReassemblyKey, Entry>,
    per_source: HashMap<SocketAddr, usize>,
    last_sweep: Instant,
}

impl Reassembly {
    pub fn new() -> Self {
        Self {
            entries: HashMap::new(),
            per_source: HashMap::new(),
            last_sweep: Instant::now(),
        }
    }

    /// Оффициальный `acceptChunk`. `now` инжектируется для детерминированных
    /// тестов. Возвращает собранное сообщение, когда received == total.
    pub fn accept_chunk(
        &mut self,
        addr: SocketAddr,
        msg_id: u8,
        chunk_idx: u8,
        total_chunks: u8,
        payload: &[u8],
        now: Instant,
    ) -> Option<Vec<u8>> {
        // Ленивый sweep (решение фазы 2a): эквивалент оффициального gcLoop
        // (тикеры TTL/2), без фонового таска.
        if now.duration_since(self.last_sweep) >= REASSEMBLY_TTL / 2 {
            self.sweep_expired(now);
        }

        let key = ReassemblyKey { addr, msg_id };
        if !self.entries.contains_key(&key) {
            // Лимит на источник (оффициал: только при создании записи).
            if self.per_source.get(&addr).copied().unwrap_or(0) >= MAX_PER_SOURCE {
                return None;
            }
            // Глобальный лимит с вытеснением старейшего дедлайна.
            if self.entries.len() >= MAX_REASSEMBLY {
                self.evict_oldest();
            }
            *self.per_source.entry(addr).or_insert(0) += 1;
        }
        let entry = self.entries.entry(key).or_insert_with(|| Entry {
            chunks: vec![None; usize::from(total_chunks)],
            received: 0,
            total: total_chunks,
            deadline: now + REASSEMBLY_TTL,
        });
        // Несогласованное число чанков / битый индекс / дубликат — дроп.
        if entry.total != total_chunks
            || usize::from(chunk_idx) >= entry.chunks.len()
            || entry.chunks[usize::from(chunk_idx)].is_some()
        {
            return None;
        }
        entry.chunks[usize::from(chunk_idx)] = Some(payload.to_vec());
        entry.received += 1;
        if entry.received < usize::from(entry.total) {
            return None;
        }
        // Сборка: чанки в порядке индексов.
        let mut out = Vec::new();
        for chunk in entry.chunks.iter().flatten() {
            out.extend_from_slice(chunk);
        }
        self.drop_entry(&key);
        Some(out)
    }

    fn drop_entry(&mut self, key: &ReassemblyKey) {
        if self.entries.remove(key).is_none() {
            return;
        }
        if let Some(count) = self.per_source.get_mut(&key.addr) {
            *count = count.saturating_sub(1);
            if *count == 0 {
                self.per_source.remove(&key.addr);
            }
        }
    }

    fn evict_oldest(&mut self) {
        // O(n) по оффициалу (n ≤ MAX_REASSEMBLY), редкий путь.
        let mut oldest: Option<(ReassemblyKey, Instant)> = None;
        for (key, entry) in &self.entries {
            if oldest.is_none_or(|(_, deadline)| entry.deadline < deadline) {
                oldest = Some((*key, entry.deadline));
            }
        }
        if let Some((key, _)) = oldest {
            self.drop_entry(&key);
        }
    }

    fn sweep_expired(&mut self, now: Instant) {
        let expired: Vec<ReassemblyKey> = self
            .entries
            .iter()
            .filter(|(_, entry)| now > entry.deadline)
            .map(|(key, _)| *key)
            .collect();
        for key in expired {
            self.drop_entry(&key);
        }
        self.last_sweep = now;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Детерминированный тестовый Rng (конвенция крейта).
    struct LcgRng(u64);

    impl Rng for LcgRng {
        fn fill_random(&mut self, buf: &mut [u8]) -> Result<()> {
            for b in buf.iter_mut() {
                let mut x = self.0;
                x ^= x >> 12;
                x ^= x << 25;
                x ^= x >> 27;
                self.0 = x;
                *b = x.wrapping_mul(0x2545_F491_4F6C_DD1D) as u8;
            }
            Ok(())
        }
    }

    fn addr(port: u16) -> SocketAddr {
        format!("127.0.0.1:{port}").parse().unwrap()
    }

    #[test]
    fn normalize_sizes_defaults_and_bounds() {
        // 0 → дефолты.
        assert_eq!(normalize_sizes(0, 0).unwrap(), (512, 1200));
        // Явные значения.
        assert_eq!(normalize_sizes(100, 1500).unwrap(), (100, 1500));
        // max > 2048 — ошибка (оффициальный потолок).
        assert!(normalize_sizes(100, 2049).is_err());
        // min > max — ошибка.
        assert!(normalize_sizes(1300, 1200).is_err());
        // min = max — допустимо (оффициал: minPkt > maxPkt → ошибка, равно — нет).
        assert_eq!(normalize_sizes(1200, 1200).unwrap(), (1200, 1200));
        // Граница потолка.
        assert!(normalize_sizes(512, 2048).is_ok());
    }

    #[test]
    fn chunk_count_range() {
        let mut rng = LcgRng(1);
        let mut seen = [false; 9];
        for _ in 0..2000 {
            let n = random_chunk_count(&mut rng).unwrap();
            assert!((MIN_CHUNKS..=MAX_CHUNKS).contains(&n), "чанк {n} вне [2,8]");
            seen[usize::from(n)] = true;
        }
        assert!(
            seen[2..=8].iter().all(|&s| s),
            "не все значения [2,8] покрыты"
        );
    }

    #[test]
    fn pad_len_formula_and_wire_bounds() {
        let mut rng = LcgRng(2);
        let (min, max) = (512, 1200);
        for chunk_len in [1usize, 12, 100, 500, 1187, 1188, 2000] {
            for _ in 0..200 {
                let pad = random_pad_len(chunk_len, min, max, &mut rng).unwrap() as usize;
                let base = salamander::SALT_LEN + HEADER_LEN + chunk_len;
                let wire = salamander::SALT_LEN + HEADER_LEN + pad + chunk_len;
                if base > max {
                    // Гигантский чанк: паддинга нет.
                    assert_eq!(pad, 0, "chunk_len {chunk_len}: ожидался pad 0");
                } else {
                    // Инвариант оффициала: wire ∈ [min, max].
                    assert!(
                        wire >= min && wire <= max,
                        "wire {wire} вне [{min}, {max}] при chunk_len {chunk_len}, pad {pad}"
                    );
                }
            }
        }
    }

    #[test]
    fn frame_encode_decode_roundtrip() {
        let mut rng = LcgRng(3);
        let chunk = b"hello gecko chunk payload";
        let pad_len = random_pad_len(chunk.len(), 512, 1200, &mut rng).unwrap();
        let mut frame = vec![0u8; HEADER_LEN + usize::from(pad_len) + chunk.len()];
        let n = write_fragment_frame(&mut frame, 0x42, 1, 3, pad_len, chunk, &mut rng).unwrap();
        assert_eq!(n, frame.len());
        let (header, payload) = decode_frame(&frame).unwrap();
        assert_eq!(header.msg_id, 0x42);
        assert_eq!(header.chunk_idx, 1);
        assert_eq!(header.total_chunks, 3);
        assert_eq!(header.pad_len, pad_len);
        assert_eq!(payload, chunk);
    }

    #[test]
    fn decode_frame_validation() {
        // Кадр короче заголовка.
        assert!(decode_frame(&[0x80, 1, 0x12]).is_none());
        // Без фрагмент-флага — не кадр.
        let mut frame = [0u8; HEADER_LEN];
        frame[0] = 0x00;
        assert!(decode_frame(&frame).is_none());
        // total вне [2, 8].
        for total in [0u8, 1, 9, 255] {
            let mut frame = [0u8; HEADER_LEN];
            frame[0] = FRAGMENT_FLAG;
            frame[2] = total & 0x0f;
            assert!(
                decode_frame(&frame).is_none(),
                "total {total} должен дропаться"
            );
        }
        // chunk_idx >= total.
        let mut frame = [0u8; HEADER_LEN];
        frame[0] = FRAGMENT_FLAG;
        frame[2] = (5 << 4) | 3; // idx 5 при total 3
        assert!(decode_frame(&frame).is_none());
        // padLen за пределами входа.
        let mut frame = [0u8; HEADER_LEN + 2];
        frame[0] = FRAGMENT_FLAG;
        frame[2] = 2; // idx 0, total 2
        frame[3..5].copy_from_slice(&1000u16.to_be_bytes());
        assert!(decode_frame(&frame).is_none());
        // Валидный кадр с пустым payload (padLen = длина - заголовок).
        let mut frame = vec![0u8; HEADER_LEN + 4];
        frame[0] = FRAGMENT_FLAG;
        frame[2] = (1 << 4) | 4;
        frame[3..5].copy_from_slice(&4u16.to_be_bytes());
        let (header, payload) = decode_frame(&frame).unwrap();
        assert_eq!(header.total_chunks, 4);
        assert!(payload.is_empty());
    }

    #[test]
    fn reassembly_out_of_order_and_duplicates() {
        let mut table = Reassembly::new();
        let now = Instant::now();
        let src = addr(4000);
        // Чанки в перепутанном порядке.
        assert!(table.accept_chunk(src, 7, 2, 3, b"ccc", now).is_none());
        // Дубликат чанка 2 — дроп.
        assert!(table.accept_chunk(src, 7, 2, 3, b"CCC", now).is_none());
        assert!(table.accept_chunk(src, 7, 0, 3, b"aaa", now).is_none());
        // Дубликат чанка 0 — дроп.
        assert!(table.accept_chunk(src, 7, 0, 3, b"AAA", now).is_none());
        // Последний недостающий чанк — полная сборка.
        assert_eq!(
            table.accept_chunk(src, 7, 1, 3, b"bbb", now).unwrap(),
            b"aaabbbccc"
        );
        // После сборки запись удалена: тот же ключ начинается заново.
        assert!(table.accept_chunk(src, 7, 0, 3, b"zzz", now).is_none());
    }

    #[test]
    fn reassembly_total_mismatch_dropped() {
        let mut table = Reassembly::new();
        let now = Instant::now();
        let src = addr(4001);
        assert!(table.accept_chunk(src, 1, 0, 3, b"a", now).is_none());
        // Тот же ключ, но total=4 — несогласованность → дроп.
        assert!(table.accept_chunk(src, 1, 1, 4, b"b", now).is_none());
        // Запись осталась с total=3.
        assert!(table.accept_chunk(src, 1, 1, 3, b"b", now).is_none());
        assert_eq!(table.accept_chunk(src, 1, 2, 3, b"c", now).unwrap(), b"abc");
    }

    #[test]
    fn reassembly_per_source_cap() {
        let mut table = Reassembly::new();
        let now = Instant::now();
        let src = addr(4002);
        // MAX_PER_SOURCE = 8 недовершённых сообщений на источник.
        for msg_id in 0..MAX_PER_SOURCE as u8 {
            // total=2, присылаем только чанк 0 → записи копятся.
            assert!(table.accept_chunk(src, msg_id, 0, 2, b"x", now).is_none());
        }
        // Девятое новое сообщение — дроп (кап).
        assert!(table.accept_chunk(src, 99, 0, 2, b"x", now).is_none());
        // Другой источник — не затронут капом.
        let other = addr(4003);
        assert!(table.accept_chunk(other, 0, 0, 2, b"y", now).is_none());
        // Освободили запись первого сообщения → кап для src снова проходит.
        assert!(table.accept_chunk(src, 0, 1, 2, b"y", now).is_some());
    }

    #[test]
    fn reassembly_ttl_sweep() {
        let mut table = Reassembly::new();
        let t0 = Instant::now();
        let src = addr(4004);
        // Заполняем кап на источник: 8 незавершённых сообщений.
        for msg_id in 0..MAX_PER_SOURCE as u8 {
            assert!(table.accept_chunk(src, msg_id, 0, 2, b"x", t0).is_none());
        }
        // Кап достигнут: без sweep новая запись невозможна.
        assert!(table.accept_chunk(src, 100, 0, 2, b"x", t0).is_none());
        // Продвигаем время за дедлайн всех записей: ленивый sweep (прошло ≥
        // TTL/2) вычистит просроченные записи → кап освобождается.
        let t1 = t0 + REASSEMBLY_TTL + Duration::from_secs(1);
        assert!(table.accept_chunk(src, 100, 0, 2, b"x", t1).is_none());
        // Создание прошло → сообщение доводится до конца.
        assert!(table.accept_chunk(src, 100, 1, 2, b"y", t1).is_some());
    }

    #[test]
    fn reassembly_global_cap_eviction() {
        let mut table = Reassembly::new();
        let now = Instant::now();
        // MAX_REASSEMBLY = 4096, MAX_PER_SOURCE = 8 → нужно ≥ 512 источников.
        for source in 0..513u16 {
            let src = addr(5000 + source);
            // По 8 незавершённых сообщений на источник.
            for msg_id in 0..MAX_PER_SOURCE as u8 {
                assert!(table.accept_chunk(src, msg_id, 0, 2, b"x", now).is_none());
            }
        }
        // 513 * 8 = 4104 > 4096 → при создании 4097-й записи сработало
        // вытеснение старейшего дедлайна. Таблица не должна превысить лимит.
        // Косвенная проверка: создание новой записи после переполнения
        // всё ещё работает (вытеснение не ломает состояние).
        let src = addr(9999);
        assert!(table.accept_chunk(src, 0, 0, 2, b"n", now).is_none());
    }

    // --- write_fragment_frame: границы буфера и Rng ---

    #[test]
    fn write_frame_buffer_bounds() {
        let mut rng = LcgRng(11);
        let chunk = b"abcde";
        // Ровно впритык — ок.
        let mut exact = vec![0u8; HEADER_LEN + chunk.len()];
        let n = write_fragment_frame(&mut exact, 1, 0, 2, 0, chunk, &mut rng).unwrap();
        assert_eq!(n, exact.len());
        // На 1 байт меньше → Truncated (отказ до записи).
        let mut tiny = vec![0u8; HEADER_LEN + chunk.len() - 1];
        assert_eq!(
            write_fragment_frame(&mut tiny, 1, 0, 2, 0, chunk, &mut rng)
                .unwrap_err()
                .kind(),
            ErrorKind::Truncated
        );
        // Пустой чанк при непустом заголовке.
        let mut hdr_only = vec![0u8; HEADER_LEN];
        let n = write_fragment_frame(&mut hdr_only, 2, 1, 2, 0, b"", &mut rng).unwrap();
        assert_eq!(n, HEADER_LEN);
    }

    /// padLen = 0 → Rng НЕ вызывается (паддинга нет); сбойный Rng не мешает.
    #[test]
    fn write_frame_zero_pad_skips_rng() {
        let mut rng = crate::test_harness::FailRng;
        let mut frame = vec![0u8; HEADER_LEN + 4];
        let n = write_fragment_frame(&mut frame, 9, 1, 2, 0, b"tail", &mut rng).unwrap();
        assert_eq!(n, frame.len());
        assert_eq!(frame[0], FRAGMENT_FLAG);
        assert_eq!(frame[1], 9);
        assert_eq!(frame[2], (1 << 4) | 2);
        assert_eq!(&frame[3..5], &[0, 0]);
        assert_eq!(&frame[HEADER_LEN..], b"tail");
    }

    /// padLen > 0 → Rng вызывается; сбойный Rng → ошибка прокидывается.
    #[test]
    fn write_frame_pad_uses_rng() {
        let mut rng = crate::test_harness::FailRng;
        let mut frame = vec![0u8; HEADER_LEN + 3 + 2];
        assert!(write_fragment_frame(&mut frame, 1, 0, 2, 3, b"ab", &mut rng).is_err());
    }

    // --- random_pad_len: граница base == max ---

    #[test]
    fn pad_len_boundary_base_equals_max() {
        // base = SALT_LEN + HEADER_LEN + chunk_len = 8 + 5 + 1187 = 1200 = max
        // → lo = max → extra = 0 → pad = 0, wire == max (не отказ).
        let mut rng = LcgRng(12);
        let (min, max) = (512, 1200);
        let chunk_len = max - (salamander::SALT_LEN + HEADER_LEN);
        for _ in 0..50 {
            let pad = random_pad_len(chunk_len, min, max, &mut rng).unwrap();
            assert_eq!(pad, 0, "при base == max паддинг обязан быть 0");
        }
        // base == min - 1 → lo = min → pad >= min - base = 1.
        let chunk_len = min - (salamander::SALT_LEN + HEADER_LEN) - 1;
        for _ in 0..50 {
            let pad = random_pad_len(chunk_len, min, max, &mut rng).unwrap() as usize;
            assert!(pad >= min - (salamander::SALT_LEN + HEADER_LEN + chunk_len));
        }
    }

    // --- Reassembly: Инспекция internals (тот же модуль) ---

    /// drop_entry: удаление несуществующего ключа — тихий возврат;
    /// переполнение per_source-счётчика до нуля удаляет запись источника.
    #[test]
    fn drop_entry_missing_key_and_source_removal() {
        let mut table = Reassembly::new();
        let now = Instant::now();
        let src = addr(4100);
        // Удаление чужого ключа — no-op (защитная ветка is_none()).
        table.drop_entry(&ReassemblyKey {
            addr: addr(4999),
            msg_id: 0,
        });
        assert!(table.per_source.is_empty());
        // Создание записи → счётчик 1; полная сборка → drop_entry → 0 →
        // запись источника удалена.
        assert!(table.accept_chunk(src, 5, 0, 2, b"x", now).is_none());
        assert_eq!(table.per_source.get(&src), Some(&1));
        assert!(table.accept_chunk(src, 5, 1, 2, b"y", now).is_some());
        assert!(!table.per_source.contains_key(&src));
        assert!(!table.entries.contains_key(&ReassemblyKey {
            addr: src,
            msg_id: 5
        }));
    }

    /// accept_chunk: chunk_idx >= total → дроп (защитная ветка, достижима
    /// при вызове мимо decode_frame); запись остаётся (best-effort).
    #[test]
    fn accept_chunk_index_out_of_range_dropped() {
        let mut table = Reassembly::new();
        let now = Instant::now();
        let src = addr(4101);
        assert!(table.accept_chunk(src, 9, 5, 3, b"x", now).is_none());
        // Запись создана с total=3, индекс 5 вне диапазона → слот не заполнен.
        let entry = table
            .entries
            .get(&ReassemblyKey {
                addr: src,
                msg_id: 9,
            })
            .expect("запись создана");
        assert_eq!(entry.received, 0);
        // Валидные чанки той же записи доводятся до конца.
        assert!(table.accept_chunk(src, 9, 0, 3, b"a", now).is_none());
        assert!(table.accept_chunk(src, 9, 1, 3, b"b", now).is_none());
        assert_eq!(table.accept_chunk(src, 9, 2, 3, b"c", now).unwrap(), b"abc");
    }

    /// evict_oldest: при детерминированно разнесённых дедлайнах вытесняется
    /// запись с САМЫМ ранним дедлайном (не HashMap-порядок).
    #[test]
    fn evict_oldest_deadline_deterministic() {
        let mut table = Reassembly::new();
        let t0 = Instant::now();
        let oldest_src = addr(4200);
        // Самая ранняя запись: дедлайн t0 + TTL.
        assert!(table.accept_chunk(oldest_src, 0, 0, 2, b"x", t0).is_none());
        // Все остальные — на 1 секунду ПОЗЖЕ (дедлайн t0+1s+TTL), чтобы
        // вытеснение было однозначным. Sweep не мешает: 1s < TTL/2.
        let t1 = t0 + Duration::from_secs(1);
        for source in 0..512u16 {
            let src = addr(4300 + source);
            for msg_id in 0..MAX_PER_SOURCE as u8 {
                assert!(table.accept_chunk(src, msg_id, 0, 2, b"x", t1).is_none());
            }
        }
        // Теперь записей 1 + 512*8 = 4097 > MAX_REASSEMBLY: вытеснение уже
        // сработало при создании 4097-й; проверим, что именно самая ранняя.
        assert!(
            !table.entries.contains_key(&ReassemblyKey {
                addr: oldest_src,
                msg_id: 0
            }),
            "должна была вытесниться самая ранняя запись"
        );
        // per_source старого источника очищен (счётчик 1 → 0).
        assert!(!table.per_source.contains_key(&oldest_src));
        // Поздние записи целы.
        assert!(table.entries.contains_key(&ReassemblyKey {
            addr: addr(4300),
            msg_id: 0
        }));
    }

    /// Ленивый sweep: порог ровно TTL/2 (>=), записи с дедлайном < now
    /// вычищаются; last_sweep обновляется только при срабатывании.
    #[test]
    fn sweep_threshold_and_last_sweep_updates() {
        let mut table = Reassembly::new();
        let t0 = Instant::now();
        let src = addr(4250);
        assert!(table.accept_chunk(src, 0, 0, 2, b"x", t0).is_none());
        // Ровно TTL/2 после последнего sweep → sweep запускается, но
        // дедлайн (t0+8s) ещё не наступил → запись цела.
        let t_half = t0 + REASSEMBLY_TTL / 2;
        assert!(table.accept_chunk(src, 1, 0, 2, b"y", t_half).is_none());
        assert_eq!(table.last_sweep, t_half);
        assert_eq!(table.entries.len(), 2);
        // Меньше TTL/2 после обновления → sweep НЕ запускается.
        let t_early = t_half + REASSEMBLY_TTL / 2 - Duration::from_secs(1);
        assert!(table.accept_chunk(src, 2, 0, 2, b"z", t_early).is_none());
        assert_eq!(table.last_sweep, t_half);
        // t_late = t0 + 11s: следующий sweep (>= TTL/2 после t_half)
        // вычищает просрочанные записи. Дедлайны: msg0 = t0+8s (просрочен),
        // msg1 = t0+12s, msg2 = t0+15s (целы).
        let t_late = t_early + REASSEMBLY_TTL / 2;
        assert!(table.accept_chunk(src, 3, 0, 2, b"w", t_late).is_none());
        assert_eq!(table.last_sweep, t_late);
        assert!(
            !table.entries.contains_key(&ReassemblyKey {
                addr: src,
                msg_id: 0
            }),
            "просроченная запись должна быть вычищена"
        );
        assert!(table.entries.contains_key(&ReassemblyKey {
            addr: src,
            msg_id: 1
        }));
        assert!(table.entries.contains_key(&ReassemblyKey {
            addr: src,
            msg_id: 3
        }));
    }
}
