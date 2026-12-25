//! UDP message fragmentation/defragmentation (reference
//! `core/internal/frag/frag.go`).
//!
//! Oversized UDP messages (`MaxUDPSize` 4096 > peer's `MaxDatagramFrameSize`)
//! are split into several datagram-sized messages sharing one `PacketID`;
//! the receiver reassembles them. Semantics mirrored EXACTLY from the
//! reference (cross-checked against Mihomo `sing-quic` and Xray
//! `proxy/hysteria`, D-48):
//!
//! * [`fragment`] — reference `FragUDPMessage`: `None` when impossible
//!   (header alone exceeds `max_size`, or more than 255 fragments needed —
//!   `FragCount` is a u8 on the wire).
//! * [`Defragger`] — reference `Defragger`: handles ONE packet ID at a time;
//!   a fragment with a different `PacketID`/`FragCount` discards previous
//!   state; duplicate `FragID` yields `None`; state is NOT reset after
//!   assembly (reference keeps the filled slot array — subsequent fragments
//!   with the same PacketID are treated as duplicates and dropped; the
//!   client sends each fragmented message under a fresh random PacketID,
//!   so collisions do not occur in practice).

use crate::frame::UdpMessage;

/// Split `msg` so every fragment serializes to at most `max_size` bytes
/// (reference `FragUDPMessage`).
///
/// Returns `Some(vec![msg.clone()])` when `msg` already fits. Returns `None`
/// when fragmentation is impossible: header size ≥ `max_size`, or the payload
/// would need more than 255 fragments.
#[must_use]
pub fn fragment(msg: &UdpMessage, max_size: usize) -> Option<Vec<UdpMessage>> {
    if msg.size() <= max_size {
        return Some(vec![msg.clone()]);
    }
    let max_payload = max_size.checked_sub(msg.header_size())?;
    if max_payload == 0 {
        return None;
    }
    // Round up; compute in usize to avoid the u8 overflow the reference
    // comments about (FragCount is uint8 on the wire).
    let frag_count = msg.data.len().div_ceil(max_payload);
    if frag_count > 255 {
        return None;
    }
    let mut out = Vec::with_capacity(frag_count);
    for (i, chunk) in msg.data.chunks(max_payload).enumerate() {
        let mut frag = msg.clone();
        frag.frag_id = i as u8;
        frag.frag_count = frag_count as u8;
        frag.data = chunk.to_vec();
        out.push(frag);
    }
    Some(out)
}

/// Reassembles fragmented UDP messages, one packet ID at a time (reference
/// `Defragger`).
#[derive(Debug, Clone, Default)]
pub struct Defragger {
    pkt_id: u16,
    frags: Vec<Option<UdpMessage>>,
    count: usize,
    size: usize,
}

impl Defragger {
    /// New empty defragger (reference `&frag.Defragger{}`).
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Feed one received message (reference `Defragger.Feed`).
    ///
    /// * `FragCount <= 1` → complete, returned as-is.
    /// * `FragID >= FragCount` → invalid, `None`.
    /// * New `PacketID`/`FragCount` → previous state discarded, fragment
    ///   stored, `None` (unless it single-handedly completes — impossible
    ///   for `FragCount >= 2`).
    /// * Known packet, new `FragID` → stored; when all fragments are in,
    ///   the assembled message is returned (based on the LAST received
    ///   fragment — reference mutates `m` in place — with `Data` replaced
    ///   by the concatenation in fragment order, `FragID=0`, `FragCount=1`).
    /// * Known packet, duplicate `FragID` → `None`.
    pub fn feed(&mut self, m: &UdpMessage) -> Option<UdpMessage> {
        if m.frag_count <= 1 {
            return Some(m.clone());
        }
        if m.frag_id >= m.frag_count {
            return None;
        }
        let frag_id = m.frag_id as usize;
        let frag_count = m.frag_count as usize;
        if m.packet_id != self.pkt_id || frag_count != self.frags.len() {
            // New message: clear previous state (reference does the same,
            // including the uint8-comparison quirk — len(frags) is always
            // ≤ 255 here because frag_count is u8).
            self.pkt_id = m.packet_id;
            self.frags = vec![None; frag_count];
            self.frags[frag_id] = Some(m.clone());
            self.count = 1;
            self.size = m.data.len();
        } else if self.frags[frag_id].is_none() {
            self.frags[frag_id] = Some(m.clone());
            self.count += 1;
            self.size += m.data.len();
            if self.count == self.frags.len() {
                // All fragments received: assemble in fragment order.
                let mut data = Vec::with_capacity(self.size);
                for frag in self.frags.iter() {
                    // Safety of unwrap: count == frags.len() and every stored
                    // slot was filled exactly once (duplicates never overwrite).
                    data.extend_from_slice(&frag.as_ref().expect("slot filled").data);
                }
                let mut assembled = m.clone();
                assembled.data = data;
                assembled.frag_id = 0;
                assembled.frag_count = 1;
                return Some(assembled);
            }
        }
        None
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn msg(packet_id: u16, frag_id: u8, frag_count: u8, data: &[u8]) -> UdpMessage {
        UdpMessage {
            session_id: 0x0102_0304,
            packet_id,
            frag_id,
            frag_count,
            addr: "8.8.8.8:53".to_owned(),
            data: data.to_vec(),
        }
    }

    #[test]
    fn fragment_fits_single() {
        let m = msg(0, 0, 1, &[1, 2, 3]);
        let frags = fragment(&m, 1200).unwrap();
        assert_eq!(frags.len(), 1);
        assert_eq!(frags[0], m);
    }

    #[test]
    fn fragment_exact_boundary() {
        // header = 8 + varint(10) + 10 = 19 байт при addr "8.8.8.8:53".
        // max_payload = 101 - 19 = 82. Данные ровно 82 → 1 фрагмент, но
        // size() = 101 <= 101 → единый (без фрагментации).
        let m = msg(0, 0, 1, &[0xab; 82]);
        assert_eq!(m.size(), 101);
        let frags = fragment(&m, 101).unwrap();
        assert_eq!(frags.len(), 1);
        // 83 байта → 2 фрагмента (82 + 1).
        let m = msg(0, 0, 1, &[0xcd; 83]);
        let frags = fragment(&m, 101).unwrap();
        assert_eq!(frags.len(), 2);
        assert_eq!(frags[0].frag_id, 0);
        assert_eq!(frags[0].frag_count, 2);
        assert_eq!(frags[0].data.len(), 82);
        assert_eq!(frags[1].frag_id, 1);
        assert_eq!(frags[1].data.len(), 1);
        for f in &frags {
            assert!(
                f.size() <= 101,
                "фрагмент {}.size()={} > 101",
                f.frag_id,
                f.size()
            );
        }
    }

    #[test]
    fn fragment_impossible_cases() {
        // Заголовок больше maxSize → None.
        let m = msg(0, 0, 1, &[1, 2, 3]);
        assert!(fragment(&m, 10).is_none());
        // > 255 фрагментов → None (FragCount — u8 на проводе).
        // addr "a:b" (header 12), max 20 → payload 8/фрагмент; 2560 байт
        // данных → 320 фрагментов → отказ.
        let mut big = msg(0, 0, 1, &[0x5a; 2560]);
        big.addr = "a:b".to_owned();
        assert!(fragment(&big, 20).is_none());
        // Ровно 255 фрагментов — допустимо (2550/... нет: header 12,
        // payload 8/фрагмент → 2040 байт данных = ровно 255 фрагментов).
        let mut exact = msg(0, 0, 1, &[0x5a; 2040]);
        exact.addr = "a:b".to_owned();
        let frags = fragment(&exact, 20).unwrap();
        assert_eq!(frags.len(), 255);
        assert_eq!(frags[254].frag_count, 255);
        assert!(frags.iter().all(|f| f.size() <= 20));
    }

    /// `max_payload == 0` ветка (frag.rs:36): `max_size` ровно равен
    /// `header_size` при непустом payload — нет ни байта места под данные.
    /// ГРАНИЦЫ: `header_size - 1` (checked_sub → None) и `header_size + 1`
    /// (один байт на фрагмент).
    #[test]
    fn fragment_max_payload_zero_is_none() {
        let m = msg(0, 0, 1, &[0xab; 5]);
        let hdr = m.header_size();
        // Payload непустой → size() > header_size: в max_size == header
        // сообщение не помещается (мимо проходит строку 31), но
        // max_payload == 0 → None.
        assert!(m.size() > hdr);
        assert!(fragment(&m, hdr).is_none());
        // Граница ниже: max_size < header_size → checked_sub → None.
        assert!(fragment(&m, hdr - 1).is_none());
        // Граница выше: max_payload == 1 → по фрагменту на байт (5 шт).
        let frags = fragment(&m, hdr + 1).unwrap();
        assert_eq!(frags.len(), 5);
        assert!(frags.iter().all(|f| f.size() <= hdr + 1));
    }

    #[test]
    fn defragger_passthrough_unfragmented() {
        let mut d = Defragger::new();
        let m = msg(0, 0, 1, &[9, 9]);
        assert_eq!(d.feed(&m).unwrap(), m);
    }

    #[test]
    fn defragger_invalid_frag_id() {
        let mut d = Defragger::new();
        // frag_id >= frag_count → отказ.
        assert!(d.feed(&msg(1, 2, 2, &[1])).is_none());
    }

    #[test]
    fn defragger_assembles_in_order() {
        let mut d = Defragger::new();
        assert!(d.feed(&msg(7, 0, 3, &[1, 2])).is_none());
        assert!(d.feed(&msg(7, 1, 3, &[3])).is_none());
        let last = msg(7, 2, 3, &[4, 5]);
        let assembled = d.feed(&last).unwrap();
        assert_eq!(assembled.data, vec![1, 2, 3, 4, 5]);
        assert_eq!(assembled.frag_id, 0);
        assert_eq!(assembled.frag_count, 1);
        // База — ПОСЛЕДНИЙ полученный фрагмент (семантика референса).
        assert_eq!(assembled.packet_id, 7);
        assert_eq!(assembled.addr, "8.8.8.8:53");
        assert_eq!(assembled.session_id, 0x0102_0304);
    }

    #[test]
    fn defragger_assembles_out_of_order() {
        let mut d = Defragger::new();
        assert!(d.feed(&msg(3, 2, 3, &[5])).is_none());
        assert!(d.feed(&msg(3, 0, 3, &[1])).is_none());
        // Fragments 1 completes the set → assembly happens HERE.
        let assembled = d.feed(&msg(3, 1, 3, &[2, 3, 4])).unwrap();
        assert_eq!(assembled.data, vec![1, 2, 3, 4, 5]);
        // После сборки состояние НЕ сбрасывается (референс): повторный
        // фрагмент с тем же PacketID/FragCount — дубликат → None.
        assert!(d.feed(&msg(3, 2, 3, &[5])).is_none());
        assert!(d.feed(&msg(3, 0, 3, &[1])).is_none());
    }

    #[test]
    fn defragger_duplicate_frag_id_dropped() {
        let mut d = Defragger::new();
        assert!(d.feed(&msg(9, 0, 2, &[1])).is_none());
        // Дубликат frag_id=0 → игнорируется (данные НЕ перезаписываются).
        assert!(d.feed(&msg(9, 0, 2, &[0xff])).is_none());
        let assembled = d.feed(&msg(9, 1, 2, &[2])).unwrap();
        assert_eq!(assembled.data, vec![1, 2]);
    }

    #[test]
    fn defragger_new_packet_id_discards_state() {
        let mut d = Defragger::new();
        assert!(d.feed(&msg(1, 0, 3, &[1])).is_none());
        assert!(d.feed(&msg(1, 1, 3, &[2])).is_none());
        // Другой PacketID → предыдущее состояние сброшено.
        assert!(d.feed(&msg(2, 0, 2, &[3])).is_none());
        let assembled = d.feed(&msg(2, 1, 2, &[4])).unwrap();
        assert_eq!(assembled.data, vec![3, 4]);
        assert_eq!(assembled.packet_id, 2);
    }

    #[test]
    fn defragger_changed_frag_count_resets() {
        let mut d = Defragger::new();
        assert!(d.feed(&msg(5, 0, 3, &[1])).is_none());
        // Тот же PacketID, но другой FragCount → сброс.
        assert!(d.feed(&msg(5, 0, 2, &[7])).is_none());
        let assembled = d.feed(&msg(5, 1, 2, &[8])).unwrap();
        assert_eq!(assembled.data, vec![7, 8]);
    }

    #[test]
    fn fragment_defrag_roundtrip() {
        // Большое сообщение (1000 байт) при лимите датаграммы 300 →
        // фрагментация → сборка в исходные данные (перемешанный порядок).
        let original = msg(
            0xdead,
            0,
            1,
            &(0..1000u32).map(|i| (i % 251) as u8).collect::<Vec<_>>(),
        );
        let frags = fragment(&original, 300).unwrap();
        assert!(frags.len() > 1);
        for f in &frags {
            assert!(f.size() <= 300);
        }
        let mut d = Defragger::new();
        let mut assembled = None;
        // Перемешанный (детерминированный) порядок.
        let mut order: Vec<usize> = (0..frags.len()).collect();
        order.reverse();
        for (i, idx) in order.iter().enumerate() {
            if let Some(a) = d.feed(&frags[*idx]) {
                assembled = Some(a);
                assert_eq!(i + 1, frags.len(), "сборка раньше всех фрагментов");
            }
        }
        let assembled = assembled.expect("сообщение не собралось");
        assert_eq!(assembled.data, original.data);
        assert_eq!(assembled.addr, original.addr);
        assert_eq!(assembled.session_id, original.session_id);
        assert_eq!(assembled.packet_id, original.packet_id);
        assert_eq!(assembled.frag_id, 0);
        assert_eq!(assembled.frag_count, 1);
    }
}
