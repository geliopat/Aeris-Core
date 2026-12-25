//! Фрагментация/реассембли UDP-пакетов TUIC v5.
//!
//! # Фрагментация (отправка, native-режим)
//!
//! Семантика wind `udp/send_plan.rs` (формально верифицированная): точный
//! расчёт размеров. Первый фрагмент несёт адрес: `first_header` =
//! заголовок и адрес; последующие — `Address::None`: `later_header` =
//! заголовок + 1 байт тега. `first_len = limit - first_header`,
//! `stride = limit - later_header`; FRAG_TOTAL — u8 (потолок
//! [`MAX_FRAGMENTS`]).
//!
//! Отклонение от Mihomo (tie-breaker — семантика KLIЕНТА зафиксирована за
//! ним, но здесь выбор в пользу точности): mihomo `fragWriteNative`
//! использует ЕДИНЫЙ `fragSize` для всех фрагментов (эвристика:
//! `maxUdpRelayPacketSize` или `tooLarge - PacketOverHead`), из-за чего
//! первый фрагмент может не влезть в датаграмму при длинном адресе; wind-
//! план точен. Wire-совместимо: сервер реассемблирует по FRAG_ID/FRAG_TOTAL
//! (оба формата валидны по SPEC).
//!
//! # Реассембли (приём)
//!
//! Дословная семантика Mihomo `v5/frag.go` `deFragger` (клиентская
//! сторона — tie-breaker): LRU по PKT_ID, TTL 10s (обновление при
//! обращении); `FRAG_TOTAL <= 1` — passthrough; `FRAG_ID >= FRAG_TOTAL` —
//! дроп; при несовпадении `FRAG_TOTAL` с длиной накопленного массива —
//! сброс состояния (новое сообщение); дубликат FRAG_ID — дроп; сборка —
//! конкатенация по порядку, адрес/ASSOC_ID из ПЕРВОГО фрагмента,
//! FRAG_TOTAL=1/FRAG_ID=0 в результате.
//!
//! Отклонение (задокументировано, wire-идентично для добросовестного
//! пира): кап числа незавершённых сообщений ([`DEFRAG_MAX_ENTRIES`],
//! вытеснение по давности обращения) — защита от роста памяти при
//! абузе; у mihomo LRU-кэш без явного капасити.

use std::collections::HashMap;
use std::time::{Duration, Instant};

use crate::wire::Address;

/// Потолок FRAG_TOTAL (u8): 255 фрагментов на UDP-пакет.
pub const MAX_FRAGMENTS: u8 = 255;

/// TTL незавершённого сообщения в дефрагментаторе (mihomo `lru.WithAge(10)`).
pub const DEFRAG_TTL: Duration = Duration::from_secs(10);

/// Кап незавершённых сообщений на сессию (отклонение: защита памяти).
pub const DEFRAG_MAX_ENTRIES: usize = 4096;

/// Ошибка планирования фрагментации.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PlanError {
    /// Заголовок не влезает в лимит датаграммы (лимит меньше заголовка
    /// первого/последующих фрагментов).
    HeaderTooLarge,
    /// Payload не помещается в [`MAX_FRAGMENTS`] фрагментов.
    TooManyFragments,
}

/// План фрагментации датаграмм (результат [`plan_datagrams`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DatagramPlan {
    /// FRAG_TOTAL (число датаграмм).
    pub total: u8,
    /// Длина payload ПЕРВОГО фрагмента.
    pub first_len: usize,
    ///Stride: длина payload последующих фрагментов (кроме последнего).
    pub stride: usize,
}

/// Спланировать фрагментацию payload под лимит датаграммы `limit`.
///
/// * `first_header` — размер заголовка ПЕРВОГО фрагмента (кадр + фикс-поля
///   + адрес);
/// * `later_header` — размер заголовка последующих фрагментов (кадр +
///   фикс-поля + тег `Address::None` = 1 байт).
///
/// Семантика wind `plan_datagrams`: если payload ≤ `limit - first_header` —
/// один датаграмм; иначе точная раскладка (первый фрагмент до упора,
/// последующие — stride), потолок [`MAX_FRAGMENTS`].
pub fn plan_datagrams(
    payload_len: usize,
    limit: usize,
    first_header: usize,
    later_header: usize,
) -> std::result::Result<DatagramPlan, PlanError> {
    if limit < first_header {
        return Err(PlanError::HeaderTooLarge);
    }
    let first_len = limit - first_header;
    if payload_len <= first_len {
        return Ok(DatagramPlan {
            total: 1,
            first_len: payload_len,
            stride: 0,
        });
    }
    if first_len == 0 || limit <= later_header {
        return Err(PlanError::HeaderTooLarge);
    }
    let stride = limit - later_header;
    let rest = payload_len - first_len;
    // ceil(rest / stride) с проверкой потолка (MAX_FRAGMENTS - 1) продолжений.
    let continuations = rest.div_ceil(stride);
    if continuations > (MAX_FRAGMENTS as usize - 1) {
        return Err(PlanError::TooManyFragments);
    }
    Ok(DatagramPlan {
        total: (continuations + 1) as u8,
        first_len,
        stride,
    })
}

/// Смэшить payload по фрагментам: границы `[offset(i), offset(i+1))`.
/// `offset(0) = 0`; `offset(i) = first_len + (i-1)*stride` для
/// `0 < i < total`; `offset(total) = payload_len`. (wind `DatagramPlan::
/// offset`.)
#[must_use]
pub fn fragment_offsets(plan: &DatagramPlan, payload_len: usize) -> Vec<usize> {
    let mut offsets = Vec::with_capacity(plan.total as usize + 1);
    for i in 0..=plan.total {
        let at = if i == 0 {
            0
        } else if i == plan.total {
            payload_len
        } else {
            plan.first_len + (i as usize - 1) * plan.stride
        };
        offsets.push(at);
    }
    offsets
}

// ---------------------------------------------------------------------------
// Дефрагментатор (приём; семантика mihomo deFragger)
// ---------------------------------------------------------------------------

/// Собранный UDP-пакет (результат реассембли или passthrough).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Reassembled {
    /// ASSOC_ID сессии (из первого фрагмента).
    pub assoc_id: u16,
    /// Адрес (из первого фрагмента; у не-первых фрагментов — None).
    pub address: Address,
    /// Полные байты пакета (конкатенация фрагментов по порядку).
    pub data: Vec<u8>,
}

#[derive(Debug)]
struct Entry {
    frags: Vec<Option<Fragment>>,
    count: usize,
    last_used: Instant,
}

#[derive(Debug, Clone)]
struct Fragment {
    assoc_id: u16,
    address: Address,
    data: Vec<u8>,
}

/// Per-session дефрагментатор (mihomo `deFragger` semantics).
#[derive(Debug)]
pub struct DeFrager {
    entries: HashMap<u16, Entry>,
}

impl DeFrager {
    /// New empty defragmenter.
    #[must_use]
    pub fn new() -> Self {
        Self {
            entries: HashMap::new(),
        }
    }

    /// Feed one fragment; returns the COMPLETE packet when the last missing
    /// fragment arrives (или passthrough для не-фрагментированных).
    ///
    /// `frag_total`/`frag_id`/`pkt_id` — поля Packet-кадра; `assoc_id` и
    /// `address` — из ПЕРВОГО фрагмента (mihomo: `p := *bag.frags[0]`).
    pub fn feed(
        &mut self,
        pkt_id: u16,
        frag_total: u8,
        frag_id: u8,
        assoc_id: u16,
        address: &Address,
        data: &[u8],
    ) -> Option<Reassembled> {
        // Passthrough: не фрагментировано.
        if frag_total <= 1 {
            return Some(Reassembled {
                assoc_id,
                address: address.clone(),
                data: data.to_vec(),
            });
        }
        // Невалидный FRAG_ID — дроп (mihomo: "wtf is this?" → nil).
        if frag_id >= frag_total {
            return None;
        }
        self.sweep_expired();

        let total = frag_total as usize;
        // Мутация состояния: борроу `entry` завершается концом блока.
        let completed = {
            let entry = self.entries.entry(pkt_id).or_insert_with(|| Entry {
                frags: Vec::new(),
                count: 0,
                last_used: Instant::now(),
            });
            entry.last_used = Instant::now();

            if entry.frags.len() != total {
                // Новое сообщение (несовпадение FRAG_TOTAL с длиной
                // массива) — сброс состояния (mihomo:
                // `int(m.FRAG_TOTAL) != len(bag.frags)`).
                entry.frags = vec![None; total];
                entry.count = 1;
                entry.frags[frag_id as usize] = Some(Fragment {
                    assoc_id,
                    address: address.clone(),
                    data: data.to_vec(),
                });
                false
            } else if entry.frags[frag_id as usize].is_some() {
                // Дубликат фрагмента — дроп.
                false
            } else {
                entry.frags[frag_id as usize] = Some(Fragment {
                    assoc_id,
                    address: address.clone(),
                    data: data.to_vec(),
                });
                entry.count += 1;
                entry.count == total
            }
        };
        if !completed {
            return None;
        }

        // Все фрагменты получены — сборка (mihomo: конкатенация по порядку,
        // база — ПЕРВЫЙ фрагмент, FRAG_ID=0/FRAG_TOTAL=1, удалить из LRU).
        let entry = self.entries.get(&pkt_id)?;
        let base = entry.frags[0].as_ref()?;
        let mut data = Vec::with_capacity(base.data.len());
        for f in entry.frags.iter().flatten() {
            data.extend_from_slice(&f.data);
        }
        let result = Some(Reassembled {
            assoc_id: base.assoc_id,
            address: base.address.clone(),
            data,
        });
        self.entries.remove(&pkt_id);
        result
    }

    /// Lazy sweep: удалить записи старше [`DEFRAG_TTL`]; при превышении
    /// [`DEFRAG_MAX_ENTRIES`] — вытеснить самые давние (отклонение: кап
    /// памяти).
    fn sweep_expired(&mut self) {
        let now = Instant::now();
        self.entries
            .retain(|_, e| now.duration_since(e.last_used) < DEFRAG_TTL);
        if self.entries.len() > DEFRAG_MAX_ENTRIES {
            // Вытеснение по давности обращения (частичная сортировка не
            // нужна — кап грубый, достаточный для защиты памяти).
            let excess = self.entries.len() - DEFRAG_MAX_ENTRIES;
            for _ in 0..excess {
                // J (D-54 б3): ветка `None` недостижима — цикл
                // исполняется только при len > DEFRAG_MAX_ENTRIES, и на
                // каждой итерации len ≥ DEFRAG_MAX_ENTRIES+1 > 0 (карта
                // непуста, min_by_key всегда Some); `if let` — дефенсив.
                if let Some(oldest) = self
                    .entries
                    .iter()
                    .min_by_key(|(_, e)| e.last_used)
                    .map(|(k, _)| *k)
                {
                    self.entries.remove(&oldest);
                }
            }
        }
    }
}

impl Default for DeFrager {
    fn default() -> Self {
        Self::new()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn addr() -> Address {
        Address::ipv4([127, 0, 0, 1], 61106)
    }

    #[test]
    fn plan_single_datagram() {
        let plan = plan_datagrams(100, 1200, 2 + 8 + 7, 2 + 8 + 1).unwrap();
        assert_eq!(plan.total, 1);
        assert_eq!(plan.first_len, 100);
    }

    #[test]
    fn plan_exact_boundary() {
        // limit - first_header = 1200 - 17 = 1183 → ровно влезает.
        let plan = plan_datagrams(1183, 1200, 17, 11).unwrap();
        assert_eq!(plan.total, 1);
        // 1184 → два фрагмента: первый 1183, второй 1.
        let plan = plan_datagrams(1184, 1200, 17, 11).unwrap();
        assert_eq!(plan.total, 2);
        assert_eq!(plan.first_len, 1183);
        assert_eq!(plan.stride, 1189); // 1200 - 11
    }

    #[test]
    fn plan_offsets_cover_payload() {
        let plan = plan_datagrams(3000, 1200, 17, 11).unwrap();
        assert_eq!(plan.total, 3); // 1183 + 1189 + 628
        let offsets = fragment_offsets(&plan, 3000);
        assert_eq!(offsets, vec![0, 1183, 2372, 3000]);
    }

    #[test]
    fn plan_header_too_large() {
        // Лимит меньше заголовка первого фрагмента.
        assert_eq!(
            plan_datagrams(10, 10, 17, 11).unwrap_err(),
            PlanError::HeaderTooLarge
        );
    }

    #[test]
    fn plan_too_many_fragments() {
        // Потолок 255 фрагментов: payload > first_len + 254*stride.
        let err = plan_datagrams(1183 + 254 * 1189 + 1, 1200, 17, 11).unwrap_err();
        assert_eq!(err, PlanError::TooManyFragments);
        // Ровно потолок — валидно.
        let plan = plan_datagrams(1183 + 254 * 1189, 1200, 17, 11).unwrap();
        assert_eq!(plan.total, 255);
    }

    #[test]
    fn defrag_passthrough_and_basic() {
        let mut df = DeFrager::new();
        // FRAG_TOTAL=1 — passthrough.
        let out = df.feed(1, 1, 0, 7, &addr(), b"hello").unwrap();
        assert_eq!(out.data, b"hello");
        assert_eq!(out.assoc_id, 7);

        // Два фрагмента: порядок, дубликаты, сброс при смене TOTAL.
        assert!(df.feed(2, 2, 0, 7, &addr(), b"aa").is_none());
        // Дубликат — дроп.
        assert!(df.feed(2, 2, 0, 7, &addr(), b"aa").is_none());
        // FRAG_ID >= FRAG_TOTAL — дроп.
        assert!(df.feed(2, 2, 2, 7, &addr(), b"xx").is_none());
        let out = df.feed(2, 2, 1, 7, &addr(), b"bb").unwrap();
        assert_eq!(out.data, b"aabb");
        // После сборки запись удалена: повторный FRAG_ID=0 — новое сообщение.
        assert!(df.feed(2, 2, 0, 7, &addr(), b"cc").is_none());
    }

    #[test]
    fn defrag_total_mismatch_resets() {
        let mut df = DeFrager::new();
        // FRAG_TOTAL=3, затем FRAG_TOTAL=2 при том же PKT_ID — сброс
        // (mihomo-семантика): массив пересоздаётся под новый TOTAL.
        assert!(df.feed(5, 3, 0, 7, &addr(), b"a").is_none());
        assert!(df.feed(5, 2, 1, 7, &addr(), b"b").is_none());
        // Состояние сброшено под TOTAL=2: FRAG_ID=1 уже стоит (b),
        // счётчик сброшен (=1); добавляем FRAG_ID=0 (c) — сборка.
        // Конкатенация по возрастанию FRAG_ID: frags[0]=c + frags[1]=b = "cb".
        let out = df.feed(5, 2, 0, 7, &addr(), b"c").unwrap();
        assert_eq!(out.data, b"cb");
    }

    #[test]
    fn defrag_out_of_order() {
        let mut df = DeFrager::new();
        assert!(df.feed(9, 3, 2, 7, &addr(), b"cccc").is_none());
        assert!(df.feed(9, 3, 0, 7, &addr(), b"aaaa").is_none());
        let out = df.feed(9, 3, 1, 7, &addr(), b"bbbb").unwrap();
        assert_eq!(out.data, b"aaaabbbbcccc");
        // Адрес — из ПЕРВОГО фрагмента.
        assert_eq!(out.address, addr());
    }

    #[test]
    fn plan_multi_fragment_header_guards() {
        // Ветвь 97-98: payload > first_len, но продолжения невозможны.
        // (a) first_len == 0: лимит впритык под заголовок первого фрагмента.
        assert_eq!(
            plan_datagrams(10, 17, 17, 11).unwrap_err(),
            PlanError::HeaderTooLarge
        );
        // (b) limit <= later_header при ненулевом first_len.
        assert_eq!(
            plan_datagrams(5, 12, 10, 15).unwrap_err(),
            PlanError::HeaderTooLarge
        );
        // Граница (b): limit == later_header + 1 → одно продолжение влезает.
        let plan = plan_datagrams(7, 16, 10, 15).unwrap();
        assert_eq!(plan.total, 2);
        assert_eq!(plan.stride, 1);
    }

    #[test]
    fn defrag_default_is_empty() {
        let df = DeFrager::default();
        assert!(df.entries.is_empty());
    }

    #[test]
    fn defrag_sweep_keeps_capacity_under_abuse() {
        let mut df = DeFrager::new();
        let addr = addr();
        // Абьюз: > DEFRAG_MAX_ENTRIES незавершённых сообщений (каждый —
        // FRAG_TOTAL=2, приходит только FRAG_ID=0 → ничего не собирается).
        // sweep_expired вызывается на каждом feed ПЕРЕД вставкой: при
        // len > капаса вытесняются самые давние записи; кап грубый (см.
        // комментарий модуля) — максимум MAX+1 после вставки.
        let feeds = DEFRAG_MAX_ENTRIES as u16 + 2;
        for pkt_id in 0..feeds {
            assert!(df.feed(pkt_id, 2, 0, 7, &addr, b"x").is_none());
        }
        // Вытеснение состоялось: капасы не превышены.
        assert!(df.entries.len() <= DEFRAG_MAX_ENTRIES + 1);
        // Функциональность сохраняется: полное сообщение собирается после
        // давления на капас.
        assert!(df.feed(60000, 2, 0, 7, &addr, b"aa").is_none());
        let out = df.feed(60000, 2, 1, 7, &addr, b"bb").unwrap();
        assert_eq!(out.data, b"aabb");
    }
}
