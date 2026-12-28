//! 10e-единца 6д(ii) — тесты пайплайна (журнал п.11).
//!
//! Самодостаточные моки (десинх-механика уже покрыта в `desync.rs`):
//! здесь проверяется именно пайплайн — диспетч (семейный гейт, UDP-
//! лэйн: RAW DROP при реасме, desync с `decrypt_data`), ICMP/IP-лэйн
//! (направление, профиль из ctrack, запись `dp_index`), единая точка
//! (rate-limit purge), TCP-композиция и диссч reasm-full,
//! молен-пропагация.

use std::time::SystemTime;

use super::*;
use crate::auto::HostFailPool;
use crate::conntrack::{ConntrackBinding, ConntrackPool};
use crate::desync::{
    AutoHostlistOutcome, DesyncArgs, ProfileLists, VERDICT_DROP, VERDICT_MODIFY, VERDICT_PASS,
};
use crate::dissect::{Dissect, IpAddrView};
use crate::error::DpiError;
use crate::ipcache::IpCache;
use crate::l7::L7PMask;
use crate::lists::ListSource;
use crate::lua::LuaDesyncCall;
use crate::packet_queue::RawSink;
use crate::profile::DesyncProfile;
use crate::ranges::RANGE_ALWAYS;
use crate::sources::ListRegistry;

const C_SRC: [u8; 4] = [10, 0, 0, 1];
const C_DST: [u8; 4] = [10, 0, 0, 2];
const TH_SYN: u8 = 0x02;
const TH_ACK: u8 = 0x10;
const TH_PSH: u8 = 0x08;

/// Mock injection sink (parity `rawsend` capture).
#[derive(Default)]
struct MockSink {
    sent: Vec<(IpAddrView, u32, Option<String>, Vec<u8>)>,
    fail: bool,
}

impl RawSink for MockSink {
    fn rawsend(&mut self, dst: IpAddrView, fwmark: u32, ifout: Option<&str>, data: &[u8]) -> bool {
        self.sent
            .push((dst, fwmark, ifout.map(str::to_owned), data.to_vec()));
        !self.fail
    }
}

/// Mock desync backend: records the prepared args + every technique
/// call, returns a fixed verdict. Enough to observe the lane reached
/// `desync()` and with what direction/profile/track. UDP-1(d): the
/// rdata length + the `decrypt_data` slice ride the recording (the
/// UDP lane carries the decrypted QUIC hello; the TCP surface —
/// `None`/empty).
#[derive(Default)]
struct MockBackend {
    prepared: Option<(u32, bool, bool)>, // (profile_n, b_incoming, has_track)
    calls: Vec<String>,
    verdict: u8,
    reconstruct: Option<usize>,
    rdata_len: usize,
    decrypt: Option<Vec<u8>>,
}

impl DesyncBackend for MockBackend {
    fn prepare_args(&mut self, args: &DesyncArgs<'_, '_>) {
        self.prepared = Some((args.dp.n, args.b_incoming, args.track.is_some()));
        self.rdata_len = args.rdata.len();
        self.decrypt = args.decrypt_data.map(<[u8]>::to_vec);
    }

    fn call_technique(
        &mut self,
        call: &LuaDesyncCall,
        _instance: &str,
        _func_n: u32,
    ) -> Result<u8, DpiError> {
        self.calls.push(call.func.clone());
        Ok(self.verdict)
    }

    fn cancel_requested(&self) -> bool {
        false
    }

    fn reconstruct_modifying(
        &mut self,
        _mod_buf: &mut [u8],
        _preserve_next: bool,
    ) -> Option<usize> {
        self.reconstruct
    }
}

/// A technique with explicit always-ranges and payload=ALL.
fn technique(func: &str) -> LuaDesyncCall {
    LuaDesyncCall {
        func: func.to_owned(),
        args: Vec::new(),
        payload_type: L7PMask::ALL,
        range_in: RANGE_ALWAYS,
        range_out: RANGE_ALWAYS,
    }
}

/// IPv4/TCP packet with explicit flags, seq/ack and payload.
// The argument list mirrors the desync.rs test builder parity.
#[allow(clippy::too_many_arguments)]
fn v4_tcp(
    sport: u16,
    dport: u16,
    src: [u8; 4],
    dst: [u8; 4],
    flags: u8,
    seq: u32,
    ack: u32,
    payload: &[u8],
) -> Vec<u8> {
    let mut p = vec![0u8; 40 + payload.len()];
    p[0] = 0x45;
    let total = (40 + payload.len()) as u16;
    p[2..4].copy_from_slice(&total.to_be_bytes());
    p[8] = 64;
    p[9] = 6; // IPPROTO_TCP
    p[12..16].copy_from_slice(&src);
    p[16..20].copy_from_slice(&dst);
    p[20..22].copy_from_slice(&sport.to_be_bytes());
    p[22..24].copy_from_slice(&dport.to_be_bytes());
    // seq/ack — the conntrack feed reads them for the position state.
    p[24..28].copy_from_slice(&seq.to_be_bytes());
    p[28..32].copy_from_slice(&ack.to_be_bytes());
    p[32] = 5 << 4;
    p[33] = flags;
    p[40..].copy_from_slice(payload);
    p
}

/// IPv4/UDP packet (20+8 bytes, empty payload).
fn v4_udp(sport: u16, dport: u16, src: [u8; 4], dst: [u8; 4]) -> Vec<u8> {
    let mut p = vec![0u8; 28];
    p[0] = 0x45;
    p[2..4].copy_from_slice(&28u16.to_be_bytes());
    p[8] = 64;
    p[9] = 17; // IPPROTO_UDP
    p[12..16].copy_from_slice(&src);
    p[16..20].copy_from_slice(&dst);
    p[20..22].copy_from_slice(&sport.to_be_bytes());
    p[22..24].copy_from_slice(&dport.to_be_bytes());
    p[24..26].copy_from_slice(&8u16.to_be_bytes());
    p
}

/// IPv4/ICMP packet: outer IP (20) + ICMP header (8) + `attached`
/// (the embedded packet for an error type; empty for echo).
fn v4_icmp(icmp_type: u8, icmp_code: u8, attached: &[u8], src: [u8; 4], dst: [u8; 4]) -> Vec<u8> {
    let total = 20 + 8 + attached.len();
    let mut p = vec![0u8; total];
    p[0] = 0x45;
    p[2..4].copy_from_slice(&(total as u16).to_be_bytes());
    p[8] = 64;
    p[9] = 1; // IPPROTO_ICMP
    p[12..16].copy_from_slice(&src);
    p[16..20].copy_from_slice(&dst);
    // ICMP header at offset 20: type, code, checksum(0), unused(0).
    p[20] = icmp_type;
    p[21] = icmp_code;
    // attached packet starts at offset 28.
    p[28..].copy_from_slice(attached);
    p
}

/// IPv4 packet with an arbitrary L4 proto (GRE=47) — routes to the IP
/// lane (not TCP/UDP/ICMP). No L4 header is parsed for it.
fn v4_gre(src: [u8; 4], dst: [u8; 4]) -> Vec<u8> {
    let mut p = vec![0u8; 20];
    p[0] = 0x45;
    p[2..4].copy_from_slice(&20u16.to_be_bytes());
    p[8] = 64;
    p[9] = 47; // IPPROTO_GRE
    p[12..16].copy_from_slice(&src);
    p[16..20].copy_from_slice(&dst);
    p
}

/// Minimal TLS ClientHello RECORD with an SNI extension (mirror of the
/// desync.rs fixture — the detection gates are the same).
fn tls_ch_with_sni(host: &[u8]) -> Vec<u8> {
    // SNI extension VALUE (RFC 6066): [list_len(2)][type=0(1)]
    // [name_len(2)][name]
    let name_list_len = (3 + host.len()) as u16;
    let mut value = Vec::new();
    value.extend_from_slice(&name_list_len.to_be_bytes());
    value.push(0x00); // server name type: host_name
    value.extend_from_slice(&(host.len() as u16).to_be_bytes());
    value.extend_from_slice(host);
    // extension: type 0 + length + value
    let mut ext = vec![0x00, 0x00];
    ext.extend_from_slice(&(value.len() as u16).to_be_bytes());
    ext.extend_from_slice(&value);
    // handshake body
    let mut hs = vec![0x01];
    hs.extend_from_slice(&[0x00, 0x00, 0x00]); // len24 placeholder
    hs.extend_from_slice(&[0x03, 0x03]); // version
    hs.extend_from_slice(&[0xAA; 32]); // random
    hs.push(0x00); // sid_len = 0
    hs.extend_from_slice(&2u16.to_be_bytes()); // cipher suites length
    hs.extend_from_slice(&[0xC0, 0x2F]); // one suite
    hs.push(0x01); // compression methods length
    hs.push(0x00); // null compression
    // ExtensionsLength = 4 (type+len заголовок экстипа) + значение
    hs.extend_from_slice(&((value.len() + 4) as u16).to_be_bytes());
    hs.extend_from_slice(&ext);
    // handshake length (24-bit BE) = тело без 4-байтового заголовка
    let hs_len = hs.len() - 4;
    hs[1..4].copy_from_slice(&(hs_len as u32).to_be_bytes()[1..]);
    // record header: 0x16 0x03 0x01 + len16
    let mut rec = vec![0x16, 0x03, 0x01];
    rec.extend_from_slice(&(hs.len() as u16).to_be_bytes());
    rec.extend_from_slice(&hs);
    rec
}

fn now_t() -> SystemTime {
    SystemTime::UNIX_EPOCH + std::time::Duration::from_secs(1000)
}

/// Build a standard context over caller-owned pieces. Returns the
/// context; the pieces are borrowed by it for the context's lifetime.
/// 6д(iii-a): пул MOVES into the binding (owned `ConntrackHandle` —
/// продольных борроу пула у контекста больше нет); тесты, которым
/// нужен пул после построения контекста, ходят через `ctx.binding`.
macro_rules! mk_ctx {
    ($pool:expr, $cache:expr, $entries:expr, $fail:expr, $purge:expr, $backend:expr, $auto:expr, $attr:expr) => {
        // 10g-13: `$auto` — the caller-declared
        // `&mut Option<AutoHostlistOutcome>` out-slot (the borrow must
        // outlive the context — hence a parameter, not a fixture local).
        // 10g-14б: `$attr` — the same discipline for the attribution
        // out-slot.
        PipelineCtx {
            auto_hostlist_out: $auto,
            desync_attribution_out: $attr,
            binding: {
                let mut b = ConntrackBinding::default();
                b.pool = $pool;
                std::rc::Rc::new(std::cell::RefCell::new(b))
            },
            ipcache: $cache,
            entries: $entries,
            fail_pools: $fail,
            last_purge: $purge,
            backend: $backend,
            prolog: PrologParams {
                cache_hostname: true,
                now_boot: 100,
                ..Default::default()
            },
            play_params: PlayParams::default(),
            ipcache_lifetime: 0,
            now: now_t(),
        }
    };
}

// -- dispatcher: family gate + UDP lane ------------------------------

#[test]
fn dispatcher_invalid_family_passes() {
    let dp = DesyncProfile::default();
    let entries = [ProfileEntry {
        profile: &dp,
        lists: ProfileLists::default(),
    }];
    let pool = ConntrackPool::new();
    let mut cache = IpCache::new();
    let mut fail = [HostFailPool::new()];
    let mut purge = [0u64];
    let mut backend = MockBackend::default();
    let mut sink = MockSink::default();
    let mut auto_out = Option::<AutoHostlistOutcome>::None;
    let mut attr_out = None;
    let mut ctx = mk_ctx!(
        pool,
        &mut cache,
        &entries,
        &mut fail,
        &mut purge,
        &mut backend,
        &mut auto_out,
        &mut attr_out
    );
    let mut mod_buf = [0u8; 64];
    // garbage: no valid IP family.
    let data = [0xFFu8; 40];
    let (v, ml) = dpi_desync_packet_play(
        &mut ctx,
        &mut sink,
        0,
        0,
        0,
        0,
        None,
        None,
        None,
        &data,
        &mut mod_buf,
    );
    assert_eq!(v, VERDICT_PASS);
    assert_eq!(ml, 64);
    // desync never ran.
    assert!(backend.prepared.is_none());
}

#[test]
fn dispatcher_udp_lane_empty_payload_runs_desync() {
    // UDP-1(d): плейсхолдер LANDED — пустой пейлоад no-op для плея
    // (гейт :1916), но хвост (:2050-2058) исполняет desync() с
    // rdata NULL/0 и decrypt_data nil.
    let dp = DesyncProfile {
        n: 4,
        lua_desync: vec![technique("t")],
        ..Default::default()
    };
    let entries = [ProfileEntry {
        profile: &dp,
        lists: ProfileLists::default(),
    }];
    let pool = ConntrackPool::new();
    let mut cache = IpCache::new();
    let mut fail = [HostFailPool::new()];
    let mut purge = [0u64];
    let mut backend = MockBackend::default();
    let mut sink = MockSink::default();
    let mut auto_out = Option::<AutoHostlistOutcome>::None;
    let mut attr_out = None;
    let mut ctx = mk_ctx!(
        pool,
        &mut cache,
        &entries,
        &mut fail,
        &mut purge,
        &mut backend,
        &mut auto_out,
        &mut attr_out
    );
    let mut mod_buf = [0u8; 64];
    let pkt = v4_udp(1111, 443, C_SRC, C_DST);
    let (v, ml) = dpi_desync_packet_play(
        &mut ctx,
        &mut sink,
        0,
        0,
        0,
        0,
        Some("eth0"),
        None,
        None,
        &pkt,
        &mut mod_buf,
    );
    assert_eq!(v, VERDICT_PASS);
    assert_eq!(ml, 64);
    // desync исполнился (техника есть → prepare_args вызван).
    let (n, b_incoming, has_track) = backend.prepared.expect("desync ran");
    assert_eq!(n, 4);
    // трек создан фидом пролога (UDP-создание, :1092-1104) —
    // направление из фида (forward), НЕ ifin-эвристика.
    assert!(has_track);
    assert!(!b_incoming);
    // parity :2056: rdata NULL/0 + decrypt_data nil (UDP без
    // извлечения хеллоу).
    assert_eq!(backend.rdata_len, 0);
    assert!(backend.decrypt.is_none());
}

// -- UDP lane: QUIC-оркестрация (UDP-1(d)) ---------------------------

use crate::quic::tests::{build_initial, varint_encode};

/// QUIC-фикстуры (зеркало desync.rs tests): версия 1, dcid/scid по 8
/// байт, токен 50 байт (padding до гейта `is_quic_initial` — пакет
/// >= 128 байт).
const QUIC_VER: u32 = 1;
const QUIC_DCID: [u8; 8] = [1, 2, 3, 4, 5, 6, 7, 8];
const QUIC_SCID: [u8; 8] = [9, 10, 11, 12, 13, 14, 15, 16];
const QUIC_TOKEN: [u8; 50] = [0x55; 50];

/// Зашифрованный QUIC Initial (алгоритм эталона — `build_initial`).
fn quic_initial(plaintext: &[u8]) -> Vec<u8> {
    build_initial(
        QUIC_VER,
        &QUIC_DCID,
        &QUIC_SCID,
        &QUIC_TOKEN,
        plaintext,
        0,
        4,
    )
}

/// IPv4/UDP-пакет с произвольным пейлоадом (20+8+n).
fn v4_udp_payload(sport: u16, dport: u16, src: [u8; 4], dst: [u8; 4], payload: &[u8]) -> Vec<u8> {
    let total = 28 + payload.len();
    let mut p = vec![0u8; total];
    p[0] = 0x45;
    p[2..4].copy_from_slice(&(total as u16).to_be_bytes());
    p[8] = 64;
    p[9] = 17; // IPPROTO_UDP
    p[12..16].copy_from_slice(&src);
    p[16..20].copy_from_slice(&dst);
    p[20..22].copy_from_slice(&sport.to_be_bytes());
    p[22..24].copy_from_slice(&dport.to_be_bytes());
    p[24..26].copy_from_slice(&((8 + payload.len()) as u16).to_be_bytes());
    p[28..].copy_from_slice(payload);
    p
}

/// TLS ClientHello BODY (БЕЗ TLS-заголовка записи) с SNI (зеркало
/// `tls_ch_with_sni` минус record header).
fn tls_ch_body_sni(host: &[u8]) -> Vec<u8> {
    let name_list_len = (3 + host.len()) as u16;
    let mut value = Vec::new();
    value.extend_from_slice(&name_list_len.to_be_bytes());
    value.push(0x00);
    value.extend_from_slice(&(host.len() as u16).to_be_bytes());
    value.extend_from_slice(host);
    let mut ext = vec![0x00, 0x00];
    ext.extend_from_slice(&(value.len() as u16).to_be_bytes());
    ext.extend_from_slice(&value);
    let mut hs = vec![0x01];
    hs.extend_from_slice(&[0x00, 0x00, 0x00]);
    hs.extend_from_slice(&[0x03, 0x03]);
    hs.extend_from_slice(&[0xAA; 32]);
    hs.push(0x00);
    hs.extend_from_slice(&2u16.to_be_bytes());
    hs.extend_from_slice(&[0xC0, 0x2F]);
    hs.push(0x01);
    hs.push(0x00);
    hs.extend_from_slice(&((value.len() + 4) as u16).to_be_bytes());
    hs.extend_from_slice(&ext);
    let hs_len = hs.len() - 4;
    hs[1..4].copy_from_slice(&(hs_len as u32).to_be_bytes()[1..]);
    hs
}

/// CRYPTO-фрейм: `[6][offset varint][len varint][данные]`.
fn crypto_frame(offset: u64, data: &[u8]) -> Vec<u8> {
    let mut f = vec![6];
    f.extend_from_slice(&varint_encode(offset));
    f.extend_from_slice(&varint_encode(data.len() as u64));
    f.extend_from_slice(data);
    f
}

#[test]
fn udp_lane_quic_partial_ch_with_track_drops() {
    // parity :2006-2026: частичное покрытие фрагментов + трек →
    // RAW DROP + очередь delayed (дренаж — уровень пайплайна,
    // решение 5; триггера нет).
    let dp = DesyncProfile::default();
    let entries = [ProfileEntry {
        profile: &dp,
        lists: ProfileLists::default(),
    }];
    // трек SEED'ом до перемещения пула в binding (6д(iii-a)).
    let mut pool = ConntrackPool::new();
    let seed = v4_udp(1111, 443, C_SRC, C_DST);
    let seed_dis = Dissect::parse(&seed, false);
    pool.feed(&seed_dis, 100);
    let mut cache = IpCache::new();
    let mut fail = [HostFailPool::new()];
    let mut purge = [0u64];
    let mut backend = MockBackend::default();
    let mut sink = MockSink::default();
    let mut auto_out = Option::<AutoHostlistOutcome>::None;
    let mut attr_out = None;
    let mut ctx = mk_ctx!(
        pool,
        &mut cache,
        &entries,
        &mut fail,
        &mut purge,
        &mut backend,
        &mut auto_out,
        &mut attr_out
    );
    let mut mod_buf = [0u8; 64];
    // фрагмент со смещением 8 → покрытие НЕ с нуля → bFull=false.
    let ch = tls_ch_body_sni(b"www.example.com");
    let pkt = v4_udp_payload(
        1111,
        443,
        C_SRC,
        C_DST,
        &quic_initial(&crypto_frame(8, &ch[8..])),
    );
    // ifin=None → FORWARD (гейт :1920 открыт).
    let (v, ml) = dpi_desync_packet_play(
        &mut ctx,
        &mut sink,
        0,
        0,
        0,
        0,
        None,
        None,
        None,
        &pkt,
        &mut mod_buf,
    );
    // parity :2026: RAW DROP — щит `pass:` обойдён.
    assert_eq!(v, VERDICT_DROP);
    assert_eq!(ml, 64);
    // сессия реасма запущена (:2011-2016) + пакет в очереди (:2017).
    let dis = Dissect::parse(&pkt, false);
    if let Some((_key, tr, _)) = ctx.binding.borrow_mut().pool.double_search_mut(&dis) {
        assert!(!tr.reasm_client.is_empty());
        assert_eq!(tr.delayed.count(), 1);
    } else {
        panic!("track vanished");
    }
    // ctx мёртв после последнего использования — заём backend снят
    // (прецедент icmp_lane_error_attached_inverts_and_writes_dp).
    drop(ctx);
    // desync НЕ запускался (дренаж — отдельный уровень).
    assert!(backend.prepared.is_none());
}

#[test]
fn udp_lane_quic_full_ch_no_track_runs_desync_with_decrypt() {
    // parity :1998-2004 + :2056: трека нет → извлечение хеллоу;
    // desync() получает срез decrypt_data + rdata NULL/0.
    let dp = DesyncProfile {
        n: 7,
        lua_desync: vec![technique("t")],
        ..Default::default()
    };
    let entries = [ProfileEntry {
        profile: &dp,
        lists: ProfileLists::default(),
    }];
    let pool = ConntrackPool::new();
    let mut cache = IpCache::new();
    let mut fail = [HostFailPool::new()];
    let mut purge = [0u64];
    let mut backend = MockBackend::default();
    let mut sink = MockSink::default();
    let mut auto_out = Option::<AutoHostlistOutcome>::None;
    let mut attr_out = None;
    let mut ctx = mk_ctx!(
        pool,
        &mut cache,
        &entries,
        &mut fail,
        &mut purge,
        &mut backend,
        &mut auto_out,
        &mut attr_out
    );
    let mut mod_buf = [0u8; 64];
    // полный CH одним фрагментом с нуля → bFull + bIsHello + bReqFull;
    // реасм-гейты закрыты (трека нет) → извлечение.
    let ch = tls_ch_body_sni(b"www.example.com");
    let pkt = v4_udp_payload(
        1111,
        443,
        C_SRC,
        C_DST,
        &quic_initial(&crypto_frame(0, &ch)),
    );
    let (v, ml) = dpi_desync_packet_play(
        &mut ctx,
        &mut sink,
        0,
        0,
        0,
        0,
        None,
        None,
        None,
        &pkt,
        &mut mod_buf,
    );
    // моки-вердикт = PASS; щит :2058 пропускает.
    assert_eq!(v, VERDICT_PASS);
    assert_eq!(ml, 64);
    let (n, b_incoming, has_track) = backend.prepared.expect("desync ran");
    assert_eq!(n, 7);
    assert!(!b_incoming); // forward
    // трек создан фидом пролога (UDP-создание) — но полный CH при
    // ПУСТОЙ сессии не стартует реасм (:1973: гейт `!bReqFull`) →
    // извлечение хеллоу достижимо и при треке.
    assert!(has_track);
    // parity :2056: rdata NULL/0; decrypt_data — срез хеллоу.
    assert_eq!(backend.rdata_len, 0);
    assert_eq!(backend.decrypt.as_deref(), Some(ch.as_slice()));
    assert_eq!(backend.calls, vec!["t".to_owned()]);
}

// -- single entry: rate-limited ipcache purge -----------------------

#[test]
fn single_entry_purges_rate_limited() {
    let dp = DesyncProfile::default();
    let entries = [ProfileEntry {
        profile: &dp,
        lists: ProfileLists::default(),
    }];
    let pool = ConntrackPool::new();
    let mut cache = IpCache::new();
    let mut fail = [HostFailPool::new()];
    let mut purge = [0u64];
    let mut backend = MockBackend::default();
    let mut sink = MockSink::default();
    // a stale cache entry (last=100).
    cache.touch(IpAddrView::V4(C_SRC), None, 100);
    assert_eq!(cache.len(), 1);
    let mut auto_out = Option::<AutoHostlistOutcome>::None;
    let mut attr_out = None;
    let mut ctx = mk_ctx!(
        pool,
        &mut cache,
        &entries,
        &mut fail,
        &mut purge,
        &mut backend,
        &mut auto_out,
        &mut attr_out
    );
    // far-future boot clock + a short lifetime → the stale entry dies.
    ctx.prolog.now_boot = 1000;
    ctx.ipcache_lifetime = 50;
    let mut mod_buf = [0u8; 64];
    // a UDP packet: the dispatch placeholder never re-touches the
    // cache, so the only effect is the entry purge.
    let pkt = v4_udp(1111, 443, C_SRC, C_DST);
    let (v, _) = dpi_desync_packet(
        &mut ctx,
        &mut sink,
        0,
        Some("eth0"),
        None,
        &pkt,
        &mut mod_buf,
    );
    assert_eq!(v, VERDICT_PASS);
    assert_eq!(cache.len(), 0);
}

// -- ICMP lane ------------------------------------------------------

#[test]
fn icmp_lane_echo_runs_desync_forward() {
    // echo request (type 8) — NOT an error type → no attached packet.
    let dp = DesyncProfile {
        n: 5,
        lua_desync: vec![technique("t")],
        ..Default::default()
    };
    let entries = [ProfileEntry {
        profile: &dp,
        lists: ProfileLists::default(),
    }];
    let pool = ConntrackPool::new();
    let mut cache = IpCache::new();
    let mut fail = [HostFailPool::new()];
    let mut purge = [0u64];
    let mut backend = MockBackend::default();
    let mut auto_out = Option::<AutoHostlistOutcome>::None;
    let mut attr_out = None;
    let mut ctx = mk_ctx!(
        pool,
        &mut cache,
        &entries,
        &mut fail,
        &mut purge,
        &mut backend,
        &mut auto_out,
        &mut attr_out
    );
    let mut mod_buf = [0u8; 64];
    // ICMP echo request: type 8, code 0, no attached.
    let pkt = v4_icmp(8, 0, &[], C_SRC, C_DST);
    let dis = Dissect::parse(&pkt, false);
    // ifin=eth0, ifout=None → incoming heuristic → b_reverse=true.
    let v = dpi_desync_icmp_packet(&mut ctx, 0, Some("eth0"), None, &dis, &mut mod_buf);
    let (verdict, ml) = v;
    assert_eq!(verdict, VERDICT_PASS);
    assert_eq!(ml, 64);
    // desync ran (technique called), forward direction inverted to
    // incoming (no track → ifin heuristic), no track.
    let (n, b_incoming, has_track) = backend.prepared.expect("desync ran");
    assert_eq!(n, 5);
    assert!(b_incoming);
    assert!(!has_track);
    assert_eq!(backend.calls, vec!["t".to_owned()]);
}

#[test]
fn icmp_lane_error_attached_inverts_and_writes_dp() {
    // An attached TCP SYN inside a dest-unreachable (type 3): the lane
    // finds the base connection, INVERTS the direction, and writes the
    // resolved profile index back to the track (parity :2170-2171).
    let dp = DesyncProfile {
        n: 9,
        lua_desync: vec![technique("t")],
        ..Default::default()
    };
    let entries = [ProfileEntry {
        profile: &dp,
        lists: ProfileLists::default(),
    }];
    // feed the base connection FIRST — a forward SYN creates the
    // track (before `ctx` MOVES the pool into the binding; 6д(iii-a)).
    let mut pool = ConntrackPool::new();
    let syn = v4_tcp(1111, 443, C_SRC, C_DST, TH_SYN, 1000, 0, &[]);
    let syn_dis = Dissect::parse(&syn, false);
    pool.feed(&syn_dis, 100);
    let mut cache = IpCache::new();
    let mut fail = [HostFailPool::new()];
    let mut purge = [0u64];
    let mut backend = MockBackend::default();
    let mut auto_out = Option::<AutoHostlistOutcome>::None;
    let mut attr_out = None;
    let mut ctx = mk_ctx!(
        pool,
        &mut cache,
        &entries,
        &mut fail,
        &mut purge,
        &mut backend,
        &mut auto_out,
        &mut attr_out
    );
    // the ICMP error carries the SYN as its attached packet.
    let pkt = v4_icmp(3, 0, &syn, C_DST, C_SRC);
    let dis = Dissect::parse(&pkt, false);
    let mut mod_buf = [0u8; 64];
    let (verdict, ml) = dpi_desync_icmp_packet(&mut ctx, 0, None, None, &dis, &mut mod_buf);
    assert_eq!(verdict, VERDICT_PASS);
    assert_eq!(ml, 64);
    let adis = Dissect::parse(&syn, false);
    if let Some((_key, tr, _)) = ctx.binding.borrow_mut().pool.double_search_mut(&adis) {
        assert_eq!(tr.dp_index, Some(0));
    } else {
        panic!("track vanished");
    }
    // ctx is dead after its last use above — the drop ENDS the
    // pool/backend borrows (6д(iii-a): the binding handle lives IN
    // ctx now; NLL keeps field borrows live while ctx is reachable).
    drop(ctx);
    // desync ran WITH the track (the base connection), and the profile
    // index was written back to it.
    let (n, _b_incoming, has_track) = backend.prepared.expect("desync ran");
    assert_eq!(n, 9);
    assert!(has_track);
}

#[test]
fn icmp_lane_auto_hostlist_negative_gate_skips_desync() {
    // D-g14 верификация: авто-хостлист-гейт ICMP-лэйна (паритет
    // :2173-2187) — хостнейм трека не удовлетворяет include-списку →
    // пакет проходит (десинх не запускается вовсе).
    let dp = DesyncProfile {
        n: 7,
        hostlist_auto: Some(ListSource::File("auto.txt".to_owned())),
        lua_desync: vec![technique("t")],
        ..Default::default()
    };
    let reg = ListRegistry::new();
    let include = reg.register_inline_hostlist(&["good.com".to_owned()]);
    let entries = [ProfileEntry {
        profile: &dp,
        lists: ProfileLists {
            hl_include: &[include],
            ..Default::default()
        },
    }];
    // Базовое соединение — трек несёт хостнейм.
    let mut pool = ConntrackPool::new();
    let syn = v4_tcp(1111, 443, C_SRC, C_DST, TH_SYN, 1000, 0, &[]);
    let syn_dis = Dissect::parse(&syn, false);
    pool.feed(&syn_dis, 100);
    {
        let adis = Dissect::parse(&syn, false);
        if let Some((_key, tr, _)) = pool.double_search_mut(&adis) {
            tr.hostname = Some("badhost".to_owned());
        }
    }
    let mut cache = IpCache::new();
    let mut fail = [HostFailPool::new()];
    let mut purge = [0u64];
    let mut backend = MockBackend::default();
    let mut auto_out = Option::<AutoHostlistOutcome>::None;
    let mut attr_out = None;
    let mut ctx = mk_ctx!(
        pool,
        &mut cache,
        &entries,
        &mut fail,
        &mut purge,
        &mut backend,
        &mut auto_out,
        &mut attr_out
    );
    // ICMP-ошибка с SYN как вложением — лэйн находит базовое
    // соединение и его хостнейм.
    let pkt = v4_icmp(3, 0, &syn, C_DST, C_SRC);
    let dis = Dissect::parse(&pkt, false);
    let mut mod_buf = [0u8; 64];
    let (verdict, ml) = dpi_desync_icmp_packet(&mut ctx, 0, None, None, &dis, &mut mod_buf);
    assert_eq!(verdict, VERDICT_PASS);
    assert_eq!(ml, 64);
    // Гейт отклонил: десинх не запускался (паритет :2184-2185
    // negcheck).
    assert!(backend.prepared.is_none());
    assert!(backend.calls.is_empty());
}

#[test]
fn icmp_lane_cached_negative_check_is_read_only() {
    // D-g14 верификация: гейт ЧИТАЕТ кэш bCheckDone только для
    // чтения (паритет :2175-2186 — без записи обратно, в отличие от
    // TCP-лэйна): кэшированный негатив отклоняет, даже если СВЕЖАЯ
    // проверка по спискам совпала бы.
    let dp = DesyncProfile {
        n: 8,
        hostlist_auto: Some(ListSource::File("auto.txt".to_owned())),
        lua_desync: vec![technique("t")],
        ..Default::default()
    };
    let reg = ListRegistry::new();
    // Fresh-проверка СОВПАЛА бы (хост в include) — но кэш негативен.
    let include = reg.register_inline_hostlist(&["badhost".to_owned()]);
    let entries = [ProfileEntry {
        profile: &dp,
        lists: ProfileLists {
            hl_include: &[include],
            ..Default::default()
        },
    }];
    let mut pool = ConntrackPool::new();
    let syn = v4_tcp(1111, 443, C_SRC, C_DST, TH_SYN, 1000, 0, &[]);
    let syn_dis = Dissect::parse(&syn, false);
    pool.feed(&syn_dis, 100);
    {
        let adis = Dissect::parse(&syn, false);
        if let Some((_key, tr, _)) = pool.double_search_mut(&adis) {
            tr.hostname = Some("badhost".to_owned());
            tr.b_check_done = true;
            tr.b_check_result = false;
        }
    }
    let mut cache = IpCache::new();
    let mut fail = [HostFailPool::new()];
    let mut purge = [0u64];
    let mut backend = MockBackend::default();
    let mut auto_out = Option::<AutoHostlistOutcome>::None;
    let mut attr_out = None;
    let mut ctx = mk_ctx!(
        pool,
        &mut cache,
        &entries,
        &mut fail,
        &mut purge,
        &mut backend,
        &mut auto_out,
        &mut attr_out
    );
    let pkt = v4_icmp(3, 0, &syn, C_DST, C_SRC);
    let dis = Dissect::parse(&pkt, false);
    let mut mod_buf = [0u8; 64];
    let (verdict, ml) = dpi_desync_icmp_packet(&mut ctx, 0, None, None, &dis, &mut mod_buf);
    assert_eq!(verdict, VERDICT_PASS);
    assert_eq!(ml, 64);
    // Кэш отклонил БЕЗ перепроверки: десинх не запускался (свежая
    // проверка совпала бы → кэш обязан победить).
    assert!(backend.prepared.is_none());
    assert!(backend.calls.is_empty());
}

// -- IP lane --------------------------------------------------------

#[test]
fn ip_lane_runs_with_ifin_heuristic() {
    // a GRE packet routes to the IP lane (no conntrack). The default
    // profile matches; desync runs with the ifin direction heuristic.
    let dp = DesyncProfile {
        n: 3,
        lua_desync: vec![technique("t")],
        ..Default::default()
    };
    let entries = [ProfileEntry {
        profile: &dp,
        lists: ProfileLists::default(),
    }];
    let pool = ConntrackPool::new();
    let mut cache = IpCache::new();
    let mut fail = [HostFailPool::new()];
    let mut purge = [0u64];
    let mut backend = MockBackend::default();
    let mut auto_out = Option::<AutoHostlistOutcome>::None;
    let mut attr_out = None;
    let mut ctx = mk_ctx!(
        pool,
        &mut cache,
        &entries,
        &mut fail,
        &mut purge,
        &mut backend,
        &mut auto_out,
        &mut attr_out
    );
    let mut mod_buf = [0u8; 64];
    let pkt = v4_gre(C_SRC, C_DST);
    let dis = Dissect::parse(&pkt, false);
    // ifin=eth0, ifout=None → incoming.
    let (verdict, ml) = dpi_desync_ip_packet(&mut ctx, 0, Some("eth0"), None, &dis, &mut mod_buf);
    assert_eq!(verdict, VERDICT_PASS);
    assert_eq!(ml, 64);
    let (n, b_incoming, has_track) = backend.prepared.expect("desync ran");
    assert_eq!(n, 3);
    assert!(b_incoming);
    // the IP lane never attaches a track (no conntrack).
    assert!(!has_track);
}

// -- modlen propagation + TCP composition ---------------------------

#[test]
fn tcp_branch_syn_composes_to_pass() {
    // A forward SYN: the prolog feeds the track and resolves the
    // default profile; the composition returns a verdict and the
    // modlen is the buffer length (no reconstruct here).
    let dp = DesyncProfile {
        n: 11,
        lua_desync: vec![technique("t")],
        ..Default::default()
    };
    let entries = [ProfileEntry {
        profile: &dp,
        lists: ProfileLists::default(),
    }];
    let pool = ConntrackPool::new();
    let mut cache = IpCache::new();
    let mut fail = [HostFailPool::new()];
    let mut purge = [0u64];
    let mut backend = MockBackend::default();
    let mut sink = MockSink::default();
    let mut auto_out = Option::<AutoHostlistOutcome>::None;
    let mut attr_out = None;
    let mut ctx = mk_ctx!(
        pool,
        &mut cache,
        &entries,
        &mut fail,
        &mut purge,
        &mut backend,
        &mut auto_out,
        &mut attr_out
    );
    let mut mod_buf = [0u8; 64];
    let pkt = v4_tcp(1111, 443, C_SRC, C_DST, TH_SYN, 1000, 0, &[]);
    let (verdict, ml) = dpi_desync_packet_play(
        &mut ctx,
        &mut sink,
        0,
        0,
        0,
        0,
        Some("eth0"),
        None,
        None,
        &pkt,
        &mut mod_buf,
    );
    // SYN with an empty payload: the prolog yields PASS; the exact
    // verdict rides the composition, but the modlen is the buffer.
    assert_eq!(ml, 64);
    let _ = verdict;
    // the track was fed by the prolog.
    assert_eq!(ctx.binding.borrow().pool.len(), 1);
}

#[test]
fn verdict_modify_propagates_modlen() {
    // a MODIFY verdict with a reconstruct length propagates the
    // modlen through the single entry.
    let dp = DesyncProfile {
        n: 13,
        lua_desync: vec![technique("t")],
        ..Default::default()
    };
    let entries = [ProfileEntry {
        profile: &dp,
        lists: ProfileLists::default(),
    }];
    let pool = ConntrackPool::new();
    let mut cache = IpCache::new();
    let mut fail = [HostFailPool::new()];
    let mut purge = [0u64];
    let mut backend = MockBackend {
        verdict: VERDICT_MODIFY,
        reconstruct: Some(48),
        ..Default::default()
    };
    let mut auto_out = Option::<AutoHostlistOutcome>::None;
    let mut attr_out = None;
    let mut ctx = mk_ctx!(
        pool,
        &mut cache,
        &entries,
        &mut fail,
        &mut purge,
        &mut backend,
        &mut auto_out,
        &mut attr_out
    );
    let mut mod_buf = [0u8; 64];
    let pkt = v4_icmp(8, 0, &[], C_SRC, C_DST);
    let dis = Dissect::parse(&pkt, false);
    let (verdict, ml) = dpi_desync_icmp_packet(&mut ctx, 0, Some("eth0"), None, &dis, &mut mod_buf);
    // the reconstruct length (48) rides out as the modlen.
    assert_eq!(ml, 48);
    let _ = verdict;
}

// -- reasm-full drain (6д(ii) решение 2) ------------------------------

#[test]
fn pipeline_drains_reasm_queue_on_completion() {
    // The full CH-reasm lifecycle THROUGH the pipeline entry: a
    // partial ClientHello starts the session + queues the packet
    // (RAW DROP, no replay); the tail chunk completes the session
    // (RAW DROP + reasm trigger) and the PIPELINE drains the detached
    // queue through the REAL entry — both packets replay (desync runs,
    // PASS → rawsend) — then reasm_client_fin clears the session.
    let dp = DesyncProfile {
        n: 21,
        lua_desync: vec![technique("t")],
        ..Default::default()
    };
    let entries = [ProfileEntry {
        profile: &dp,
        lists: ProfileLists::default(),
    }];
    let pool = ConntrackPool::new();
    let mut cache = IpCache::new();
    let mut fail = [HostFailPool::new()];
    let mut purge = [0u64];
    let mut backend = MockBackend::default();
    let mut sink = MockSink::default();
    let mut auto_out = Option::<AutoHostlistOutcome>::None;
    let mut attr_out = None;
    let mut ctx = mk_ctx!(
        pool,
        &mut cache,
        &entries,
        &mut fail,
        &mut purge,
        &mut backend,
        &mut auto_out,
        &mut attr_out
    );
    let mut mod_buf = [0u8; 64];

    // 1. forward SYN → the track is created (state Syn).
    let syn = v4_tcp(1111, 443, C_SRC, C_DST, TH_SYN, 1000, 0, &[]);
    let (v, _) = dpi_desync_packet_play(
        &mut ctx,
        &mut sink,
        0,
        0,
        0,
        0,
        None,
        None,
        None,
        &syn,
        &mut mod_buf,
    );
    assert_eq!(v, VERDICT_PASS);
    assert!(sink.sent.is_empty());

    // 2. partial CH chunk (20 bytes) → session start + queue + DROP.
    let ch = tls_ch_with_sni(b"example.com");
    let chunk1 = &ch[..20];
    let chunk2 = &ch[20..];
    let pkt1 = v4_tcp(1111, 443, C_SRC, C_DST, TH_ACK | TH_PSH, 1001, 0, chunk1);
    let (v1, _) = dpi_desync_packet_play(
        &mut ctx,
        &mut sink,
        0,
        0,
        0,
        0,
        Some("eth0"),
        None,
        None,
        &pkt1,
        &mut mod_buf,
    );
    assert_eq!(v1, VERDICT_DROP);
    // not full yet — no replay, nothing injected.
    assert!(sink.sent.is_empty());

    // 3. tail chunk → the session is full → DROP + the pipeline-level
    // drain: both queued packets replay through the real entry.
    let pkt2 = v4_tcp(1111, 443, C_SRC, C_DST, TH_ACK | TH_PSH, 1021, 0, chunk2);
    let (v2, _) = dpi_desync_packet_play(
        &mut ctx,
        &mut sink,
        0,
        0,
        0,
        0,
        Some("eth0"),
        None,
        None,
        &pkt2,
        &mut mod_buf,
    );
    assert_eq!(v2, VERDICT_DROP);
    // the drain replayed both queued packets through the sink.
    assert_eq!(sink.sent.len(), 2);
    assert_eq!(sink.sent[0].3, pkt1);
    assert_eq!(sink.sent[1].3, pkt2);
    // reasm_client_fin cleared the session; the queue was drained.
    let adis = Dissect::parse(&pkt2, false);
    if let Some((_key, tr, _)) = ctx.binding.borrow_mut().pool.double_search_mut(&adis) {
        assert!(tr.reasm_client.is_empty());
        assert_eq!(tr.delayed.count(), 0);
    } else {
        panic!("track vanished");
    }
    // ctx is dead after its last use above — the drop ENDS the
    // pool/backend borrows (6д(iii-a)).
    drop(ctx);
    // desync ran on the SYN too (Rediscover → tail) plus both
    // replayed packets — the technique fired 3 times.
    assert_eq!(backend.calls.len(), 3);
}
