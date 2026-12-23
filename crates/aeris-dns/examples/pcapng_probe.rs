//! П.19 живой браузерный гейт: разбор pcapng (формат `pktmon etl2pcap`)
//! и подача каждого UDP/443 payload в `aeris_dns::sniff_quic_initial`.
//!
//! Запуск (после повышенного захвата `browser_capture.ps1`):
//!   cargo run -p aeris-dns --example pcapng_probe -- <путь к .pcapng>
//!
//! Отчёт: сколько UDP/443 пакетов, сколько распознано как QUIC Initial,
//! сколько из них отдало SNI (список). Fail-closed: ошибка разбора блока
//! считается за потерянный пакет, не за панику.

use std::collections::BTreeSet;
use std::fmt::Write as _;

fn u32le(b: &[u8], off: usize) -> Option<u32> {
    Some(u32::from_le_bytes(b.get(off..off + 4)?.try_into().ok()?))
}

fn u16be(b: &[u8], off: usize) -> Option<u16> {
    Some(u16::from_be_bytes(b.get(off..off + 2)?.try_into().ok()?))
}

/// UDP-пайлоад из кадра. pktmon пишет кадры с уровня IP (без Ethernet),
/// несмотря на linktype 1 в IDB — сначала пробуем прямой IP, потом Ethernet.
fn udp_payload(frame: &[u8]) -> Option<&[u8]> {
    if frame.is_empty() {
        return None;
    }
    match frame[0] >> 4 {
        4 => udp_payload_v4(frame),
        6 => udp_payload_v6(frame),
        _ => {
            // Ethernet: dst(6)+src(6)+ethertype(2), затем IP.
            if frame.len() < 14 {
                return None;
            }
            match u16be(frame, 12)? {
                0x0800 => udp_payload_v4(&frame[14..]),
                0x86DD => udp_payload_v6(&frame[14..]),
                _ => None,
            }
        }
    }
}

/// IPv4-пайлоад UDP-датаграммы (заголовок IP начинается с нуля кадра).
fn udp_payload_v4(frame: &[u8]) -> Option<&[u8]> {
    if frame.len() < 20 {
        return None;
    }
    let ihl = ((frame[0] >> 4) & 0x0f) as usize * 4;
    if frame.len() < ihl || frame[9] != 17 {
        return None;
    }
    let udp = ihl;
    let total = u16be(frame, udp + 2)? as usize;
    let end = (udp + 8 + total.min(frame.len() - udp - 8)).min(frame.len());
    if end <= udp + 8 {
        return None;
    }
    Some(&frame[udp + 8..end])
}

/// IPv6-пайлоад UDP-датаграммы (с пропуском extension-заголовков, кроме ESP).
fn udp_payload_v6(frame: &[u8]) -> Option<&[u8]> {
    if frame.len() < 60 {
        return None;
    }
    let mut pos = 40;
    let mut next = frame[6];
    while matches!(next, 0 | 43 | 44 | 60) {
        // HBH / Routing / Fragment / Dest Options:
        // байт pos = текущий next header, байт pos+1 = длина в 8-байтных
        // словах (без первого слова); следующий next header — по new pos.
        let n = *frame.get(pos + 1)? as usize;
        let next_pos = pos + (n + 1) * 8;
        if next_pos + 8 > frame.len() {
            return None;
        }
        next = frame[next_pos];
        pos = next_pos;
    }
    if next != 17 {
        return None;
    }
    let payload_len = u16be(frame, pos + 4)? as usize;
    let end = (pos + 8 + payload_len).min(frame.len());
    if end <= pos + 8 {
        return None;
    }
    Some(&frame[pos + 8..end])
}

struct Stats {
    udp443: usize,
    long_hdr: usize,
    initial_type: usize,
    initial_ok: usize,
    snis: BTreeSet<String>,
    err_count: usize,
}

fn parse(data: &[u8], stats: &mut Stats) -> Result<(), String> {
    let mut off = 0usize;
    while off + 12 <= data.len() {
        let btype = u32le(data, off).ok_or("битый блок: тип")?;
        let blen = u32le(data, off + 4).ok_or("битый блок: длина")? as usize;
        if blen < 12 || off + blen > data.len() {
            return Err(format!(
                "битый блок на смещении {off}: btype={btype:#010x} blen={blen}"
            ));
        }
        match btype {
            0x0A0D_0D0A => {
                // Section Header: проверяем порядок байт (только LE поддерживаем).
                if u32le(data, off + 8) != Some(0x1A2B_3C4D) {
                    return Err("pcapng в BE-порядке — не поддерживается".into());
                }
            }
            0x0000_0006 => {
                // Enhanced Packet Block: поля — тип(4)+длина(4)+iface(4)+
                // ts_hi(4)+ts_lo(4)+captured(4)+original(4), затем данные.
                let cap = u32le(data, off + 20).ok_or("EPB: длина")? as usize;
                let Some(frame) = data.get(off + 28..off + 28 + cap) else {
                    return Err("EPB: данные за границей".into());
                };
                // pktmon пишет кадры с уровня IP (проверяется в udp_payload:
                // прямой IP → затем вариант с Ethernet-заголовком).
                if let Some(payload) = udp_payload(frame) {
                    stats.udp443 += 1;
                    // Независимый счётчик QUIC-заголовков (до сниффера):
                    // диагностика «есть ли QUIC на проводе вообще».
                    if let Some(&b0) = payload.first()
                        && b0 & 0xc0 == 0xc0
                    {
                        stats.long_hdr += 1;
                        if b0 & 0x30 == 0x00 {
                            stats.initial_type += 1;
                        }
                    }
                    match aeris_dns::sniff_quic_initial(payload) {
                        Ok(Some(info)) => {
                            stats.initial_ok += 1;
                            if let Some(sni) = info.sni {
                                stats.snis.insert(sni);
                            }
                        }
                        Ok(None) => {}
                        Err(_) => stats.err_count += 1,
                    }
                }
            }
            _ => {}
        }
        off += blen;
    }
    Ok(())
}

fn main() {
    let path = std::env::args().nth(1).expect("путь к pcapng");
    let data = std::fs::read(&path).expect("чтение pcapng");
    let mut stats = Stats {
        udp443: 0,
        long_hdr: 0,
        initial_type: 0,
        initial_ok: 0,
        snis: BTreeSet::new(),
        err_count: 0,
    };
    if let Err(e) = parse(&data, &mut stats) {
        eprintln!("прервано: {e}");
    }
    let mut report = String::new();
    let _ = writeln!(report, "UDP-кадров: {}", stats.udp443);
    let _ = writeln!(report, "QUIC длинный заголовок: {}", stats.long_hdr);
    let _ = writeln!(report, "в том числе тип Initial: {}", stats.initial_type);
    let _ = writeln!(report, "распознано сниффером: {}", stats.initial_ok);
    let _ = writeln!(report, "ошибок разбора (не Initial): {}", stats.err_count);
    let _ = writeln!(report, "SNI ({} уникальных):", stats.snis.len());
    for s in &stats.snis {
        let _ = writeln!(report, "  {s}");
    }
    print!("{report}");
}
