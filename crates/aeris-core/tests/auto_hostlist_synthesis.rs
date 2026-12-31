//! 10g-14 механизм-синтетика: полный цикл обучения auto-hostlist
//! через ПОЛНЫЙ движок (грамматика → списки → Lua → десинк-драйвер →
//! вердикт → транспорт) на синтетических пакетах (D-54 mock-паттерн —
//! без захвата, без сети, без участия владельца; автоматический тест,
//! директива этапа 10 не затрагивается).
//!
//! ## Цикл (паритет desync.c)
//!
//! 1. DNS-фид сеет ipcache (hostname → IP) — профиль с `--hostlist-auto`
//!    НЕ выигрывает без хостнейма (dp_find :302-325: авто-лист
//!    регистрируется в `hl_collection` — nfqws.c:2732 — и делает
//!    коллекцию непустой, а :322 требует хостнейм для матча);
//! 2. соединение 1: SYN → CH с SNI. На CH: детект ретранс ещё спит
//!    (`hostname_ah_check=false` — редискавери ещё не выполнено),
//!    затем `dp_rediscovery` (:1710): проверка негативная →
//!    `hostname_ah_check=true` → VETO (:1511) → десинхр НЕ применяется
//!    (тест 10e :8291 фиксирует форму хвоста: отмена reasm + PASS);
//! 3. ретрансмиссии CH (тот же seq): детект (:1632 — ДО veto!) считает
//!    `req_retrans_counter`; при достижении `retrans_threshold` —
//!    fire → `auto_hostlist_failed` → fail-pool → при
//!    `fail_threshold` — `AutoHostlistOutcome::Add` → движок
//!    (цепочка 10g-13) дописывает хост в авто-файл + in-memory
//!    снапшот (LIVE со следующего пакета);
//! 4. соединение 2 (другая 4-тка → свежий трек): та же цель —
//!    `HostlistCheck` теперь ПОЗИТИВНЫЙ (хост в авто-листе) →
//!    десинхр применяется: оригинал DROPS, фрагменты идут через
//!    rawsend.
//!
//! ## Параметры профиля
//!
//! `retrans_threshold=2` (диапазон грамматики 2..10 — args.rs:1052) +
//! `fail_threshold=1` (1..20 — args.rs:1030): одна ретранс-цепочка из
//! двух пакетов даёт один fail-заметок → Add. RST-инъекция при
//! пороге (`hostlist_auto_retrans_reset` деф. true — profile.rs:34)
//! фиксируется в записях транспорта.

use std::cell::RefCell;
use std::fs;
use std::io;
use std::path::{Path, PathBuf};
use std::rc::Rc;
use std::sync::Arc;
use std::time::{Duration, SystemTime};

use aeris_core::zapret_outbound::{
    PacketMeta, PacketTransport, RecvOutcome, ZapretEngine, ZapretSettings, ZapretStrategy,
};
use aeris_dpi::conntrack::ConntrackClock;
use aeris_dpi::dissect::IpAddrView;
use aeris_dpi::lua_runtime::{DlogSink, RecordingDlogSink};
use aeris_dpi::timer::TimerClock;

// ---------------------------------------------------------------------------
// the mock transport (the flowseal_profile_mechanisms D-54 pattern)
// ---------------------------------------------------------------------------

#[derive(Default)]
struct MockTransport {
    inbox: Vec<(Vec<u8>, bool)>,
    sent: Vec<(IpAddrView, Vec<u8>)>,
    reinjects: Vec<Vec<u8>>,
}

impl MockTransport {
    fn push_outbound(&mut self, pkt: Vec<u8>) {
        self.inbox.push((pkt, true));
    }
    fn push_inbound(&mut self, pkt: Vec<u8>) {
        self.inbox.push((pkt, false));
    }
}

impl PacketTransport for MockTransport {
    fn recv(&mut self, buf: &mut [u8], _slice_budget_ms: u64) -> io::Result<RecvOutcome> {
        match self.inbox.first() {
            None => Ok(RecvOutcome::Quiesced),
            Some(_) => {
                let (pkt, outbound) = self.inbox.remove(0);
                let len = pkt.len().min(buf.len());
                buf[..len].copy_from_slice(&pkt[..len]);
                let numeric = "1.0".to_owned();
                let (if_in, if_out) = if outbound {
                    (Some(String::new()), Some(numeric))
                } else {
                    (Some(numeric), Some(String::new()))
                };
                Ok(RecvOutcome::Packet(PacketMeta { len, if_in, if_out }))
            }
        }
    }

    fn send(&mut self, dst: IpAddrView, _ifout: Option<&str>, data: &[u8]) -> io::Result<()> {
        self.sent.push((dst, data.to_vec()));
        Ok(())
    }

    fn reinject(&mut self, data: &[u8]) -> io::Result<()> {
        self.reinjects.push(data.to_vec());
        Ok(())
    }
}

fn mock_transport() -> Rc<RefCell<MockTransport>> {
    Rc::new(RefCell::new(MockTransport::default()))
}

// ---------------------------------------------------------------------------
// the fixture surfaces (the flowseal_profile_mechanisms pattern)
// ---------------------------------------------------------------------------

fn lua_dir() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("..")
        .join("aeris-dpi")
        .join("tests")
        .join("fixtures")
        .join("zapret-lua")
}

const BLOB_NAMES: [&str; 28] = [
    "ACTIVE_DISCORD_UDP.bin",
    "ACTIVE_GAME_UDP.bin",
    "quic_initial_4pda_to.bin",
    "quic_initial_5ka_ru.bin",
    "quic_initial_lemana_pro.bin",
    "quic_initial_rutube_ru.bin",
    "quic_initial_steam_chat_com.bin",
    "quic_initial_steamcommunity_com.bin",
    "quic_initial_steamstatic_com.bin",
    "quic_initial_tencent_com.bin",
    "quic_initial_www_google_com.bin",
    "quic_initial_www_google_com_2.bin",
    "quic_initial_www_google_com_3.bin",
    "stun.bin",
    "stun2.bin",
    "tls_clienthello_4pda_to.bin",
    "tls_clienthello_5ka_ru.bin",
    "tls_clienthello_awswaf_com.bin",
    "tls_clienthello_max_ru.bin",
    "tls_clienthello_retext_ai.bin",
    "tls_clienthello_sochi_park.bin",
    "tls_clienthello_steam_chat_com.bin",
    "tls_clienthello_steamstatic_com.bin",
    "tls_clienthello_teamspeak_com.bin",
    "tls_clienthello_www_google_com.bin",
    "tls_clienthello_www_google_com_2.bin",
    "tls_clienthello_www_google_com_3.bin",
    "tls_clienthello_www_sferum_ru.bin",
];

/// Уникальный суффикс `{pid}-{nanos}` (прецедент: `aeris-vless`
/// xray_server.rs): ОДИН PID — НЕ уникальный ключ между прогонами
/// (переиспользование PID → остаточные каталоги прошлых прогонов
/// коллизируют с ассертом «the auto file starts absent» — дефект
/// найден гейтом 12-50A, тест-гигиена).
fn fixture_dirs(tag: &str) -> (PathBuf, PathBuf, FixtureGuard) {
    let nanos = SystemTime::now()
        .duration_since(SystemTime::UNIX_EPOCH)
        .expect("system time")
        .as_nanos();
    let dir = std::env::temp_dir().join(format!(
        "aeris-core-10g14-{tag}-{}-{nanos}",
        std::process::id()
    ));
    let lists = dir.join("lists");
    let writable = dir.join("writable");
    fs::create_dir_all(&lists).expect("fixture lists dir");
    fs::create_dir_all(&writable).expect("fixture writable dir");
    for name in BLOB_NAMES {
        fs::write(writable.join(name), format!("synthetic {name}"))
            .expect("write the synthetic blob");
    }
    (lists, writable, FixtureGuard(dir))
}

/// Best-effort-очистка фикстур (Drop — срабатывает И на панике):
/// остаточные каталоги в %TEMP% — засорение и источник коллизий
/// (переиспользование PID фикстур БЕЗ очистки).
struct FixtureGuard(PathBuf);

impl Drop for FixtureGuard {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

// ---------------------------------------------------------------------------
// the engine builder (the dlog sink stays readable for assertions)
// ---------------------------------------------------------------------------

fn build(
    tokens: Vec<String>,
    transport: Rc<RefCell<MockTransport>>,
    dlog: &Arc<RecordingDlogSink>,
) -> ZapretEngine {
    let settings = ZapretSettings {
        strategies: vec![ZapretStrategy {
            id: "auto-hostlist-synthesis".to_owned(),
            source: Some("flowseal@25e5ea9".to_owned()),
            args: tokens,
        }],
        ..Default::default()
    };
    let widened: Rc<RefCell<dyn PacketTransport>> = transport;
    ZapretEngine::build(
        &settings,
        Arc::clone(dlog) as Arc<dyn DlogSink>,
        Rc::new(|| 1000u64) as TimerClock,
        Rc::new(|| 50u64) as ConntrackClock,
        SystemTime::UNIX_EPOCH + Duration::from_secs(1000),
        widened,
    )
    .expect("engine build")
}

// ---------------------------------------------------------------------------
// the synthetic packets (the flowseal_profile_mechanisms mirrors)
// ---------------------------------------------------------------------------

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
    p[24..28].copy_from_slice(&seq.to_be_bytes());
    p[28..32].copy_from_slice(&ack.to_be_bytes());
    p[32] = 5 << 4;
    p[33] = flags;
    p[40..].copy_from_slice(payload);
    p
}

fn v4_udp(sport: u16, dport: u16, src: [u8; 4], dst: [u8; 4], payload: &[u8]) -> Vec<u8> {
    let total = 28 + payload.len();
    let mut p = vec![0u8; total];
    p[0] = 0x45;
    p[2..4].copy_from_slice(&(total as u16).to_be_bytes());
    p[8] = 64; // ttl
    p[9] = 17; // IPPROTO_UDP
    p[12..16].copy_from_slice(&src);
    p[16..20].copy_from_slice(&dst);
    p[20..22].copy_from_slice(&sport.to_be_bytes());
    p[22..24].copy_from_slice(&dport.to_be_bytes());
    p[24..26].copy_from_slice(&((8 + payload.len()) as u16).to_be_bytes());
    p[28..].copy_from_slice(payload);
    p
}

const TH_SYN: u8 = 0x02;
const TH_ACK: u8 = 0x10;
const TH_PSH: u8 = 0x08;

/// TLS ClientHello RECORD with an SNI extension (the desync.rs
/// tls_ch_with_sni fixture mirror).
fn tls_ch_record_sni(host: &[u8]) -> Vec<u8> {
    let name_list_len = (3 + host.len()) as u16;
    let mut value = Vec::new();
    value.extend_from_slice(&name_list_len.to_be_bytes());
    value.push(0x00); // server name type: host_name
    value.extend_from_slice(&(host.len() as u16).to_be_bytes());
    value.extend_from_slice(host);
    let mut ext = vec![0x00, 0x00];
    ext.extend_from_slice(&(value.len() as u16).to_be_bytes());
    ext.extend_from_slice(&value);
    let mut hs = vec![0x01];
    hs.extend_from_slice(&[0x00, 0x00, 0x00]); // len24 placeholder
    hs.extend_from_slice(&[0x03, 0x03]); // version
    hs.extend_from_slice(&[0xAA; 32]); // random
    hs.push(0x00); // sid_len = 0
    hs.extend_from_slice(&2u16.to_be_bytes()); // cipher suites length
    hs.extend_from_slice(&[0xC0, 0x2F]); // one suite
    hs.push(0x01); // compression methods length
    hs.push(0x00); // null compression
    hs.extend_from_slice(&((value.len() + 4) as u16).to_be_bytes());
    hs.extend_from_slice(&ext);
    let hs_len = hs.len() - 4;
    hs[1..4].copy_from_slice(&(hs_len as u32).to_be_bytes()[1..]);
    let mut rec = vec![0x16, 0x03, 0x01];
    rec.extend_from_slice(&(hs.len() as u16).to_be_bytes());
    rec.extend_from_slice(&hs);
    rec
}

// -- the DNS wire fixtures (the flowseal_profile_mechanisms mirrors) ------

fn dns_question(labels: &[&str], typ: u16) -> Vec<u8> {
    let mut q = Vec::new();
    for l in labels {
        q.push(l.len() as u8);
        q.extend_from_slice(l.as_bytes());
    }
    q.push(0);
    q.extend_from_slice(&typ.to_be_bytes());
    q.extend_from_slice(&1u16.to_be_bytes()); // QCLASS IN
    q
}

fn dns_query_msg(labels: &[&str]) -> Vec<u8> {
    let mut m = vec![0x12, 0x34, 0x01, 0x00]; // QR=0, OPCODE=0
    m.extend_from_slice(&1u16.to_be_bytes()); // QDCOUNT
    m.extend_from_slice(&0u16.to_be_bytes()); // ANCOUNT
    m.extend_from_slice(&0u16.to_be_bytes()); // NSCOUNT
    m.extend_from_slice(&0u16.to_be_bytes()); // ARCOUNT
    m.extend_from_slice(&dns_question(labels, 1));
    m
}

fn dns_a_response(labels: &[&str], ip: [u8; 4]) -> Vec<u8> {
    let q = dns_question(labels, 1);
    // ответ: указатель 0xC00C + TYPE + CLASS IN + TTL + RDLENGTH + RDATA.
    let mut a = vec![0xC0, 0x0C];
    a.extend_from_slice(&1u16.to_be_bytes()); // TYPE A
    a.extend_from_slice(&1u16.to_be_bytes()); // CLASS IN
    a.extend_from_slice(&300u32.to_be_bytes()); // TTL
    a.extend_from_slice(&(ip.len() as u16).to_be_bytes());
    a.extend_from_slice(&ip);
    let mut m = vec![0x12, 0x34, 0x81, 0x80];
    m.extend_from_slice(&1u16.to_be_bytes()); // QDCOUNT
    m.extend_from_slice(&1u16.to_be_bytes()); // ANCOUNT
    m.extend_from_slice(&0u16.to_be_bytes()); // NSCOUNT
    m.extend_from_slice(&0u16.to_be_bytes()); // ARCOUNT
    m.extend_from_slice(&q);
    m.extend_from_slice(&a);
    m
}

// ---------------------------------------------------------------------------
// the synthesis
// ---------------------------------------------------------------------------

const HOST_LABELS: &[&str] = &["www", "badexample", "test"];
const HOST: &str = "www.badexample.test";
const CLIENT: [u8; 4] = [192, 0, 2, 1];
const SERVER: [u8; 4] = [192, 0, 2, 74];
const DNS_SERVER: [u8; 4] = [8, 8, 8, 8];

/// Полный цикл обучения: DNS-фид → соединение 1 (ретрансмиссии →
/// порог → Add → файл) → соединение 2 (десинхр применяется).
#[test]
fn auto_hostlist_learning_cycle_full_engine() {
    let (_lists, writable, _fixture_guard) = fixture_dirs("auto-cycle");
    let lua = lua_dir();
    // авто-файл: НЕ существует — движок создаёт его пробой
    // (register_auto_hostlist / parity fopen "a+b", nfqws.c:2718).
    let auto_file = writable.join("auto.txt");
    assert!(!auto_file.exists(), "the auto file starts absent");

    let tokens: Vec<String> = {
        let t = vec![
            // wf-поверхность (харнесс wf-фильтр не применяет —
            // токены для верности Flowseal-поверхности).
            "--wf-tcp-out=443".to_owned(),
            "--wf-udp-out=5353".to_owned(),
            "--wf-udp-in=53".to_owned(),
            format!("--writable={}", writable.display()),
            "--ipcache-hostname=1".to_owned(),
            format!("--lua-init=@{}", lua.join("wssize-retry.lua").display()),
            format!("--lua-init=@{}", lua.join("blobs.lua").display()),
            format!("--lua-init=@{}", lua.join("zapret-lib.lua").display()),
            format!("--lua-init=@{}", lua.join("zapret-antidpi.lua").display()),
            // DnsFeed — DNS-обработка (Flowseal-поверхность).
            "--name=DnsFeed".to_owned(),
            "--filter-udp=53".to_owned(),
            "--new".to_owned(),
            // Профиль обучения: авто-лист + пороги 2/1 + десинхр
            // (проверенный токен Youtube-механизма).
            "--name=Auto Learn".to_owned(),
            "--filter-tcp=443".to_owned(),
            format!("--hostlist-auto={}", auto_file.display()),
            "--hostlist-auto-fail-threshold=1".to_owned(),
            "--hostlist-auto-retrans-threshold=2".to_owned(),
            "--payload=tls_client_hello".to_owned(),
            "--lua-desync=multisplit:pos=1:seqovl=681:seqovl_pattern=tls_google:ip_id=zero"
                .to_owned(),
            "--new".to_owned(),
        ];
        t
    };

    let transport = mock_transport();
    // 1-2. DNS-фид (query-first паттерн — проверен 10g-12).
    transport.borrow_mut().push_outbound(v4_udp(
        5353,
        53,
        CLIENT,
        DNS_SERVER,
        &dns_query_msg(HOST_LABELS),
    ));
    transport.borrow_mut().push_inbound(v4_udp(
        53,
        5353,
        DNS_SERVER,
        CLIENT,
        &dns_a_response(HOST_LABELS, SERVER),
    ));
    // 3. соединение 1: SYN.
    transport
        .borrow_mut()
        .push_outbound(v4_tcp(49152, 443, CLIENT, SERVER, TH_SYN, 1000, 0, &[]));
    // 4. CH с SNI (хостнейм уже в ipcache — профиль матчится; SNI
    //    пишет трек-hостнейм для детекта).
    let ch = tls_ch_record_sni(HOST.as_bytes());
    transport.borrow_mut().push_outbound(v4_tcp(
        49152,
        443,
        CLIENT,
        SERVER,
        TH_PSH | TH_ACK,
        1001,
        1,
        &ch,
    ));
    // 5-6. ретрансмиссии CH (тот же seq — is_retransmission).
    transport.borrow_mut().push_outbound(v4_tcp(
        49152,
        443,
        CLIENT,
        SERVER,
        TH_PSH | TH_ACK,
        1001,
        1,
        &ch,
    ));
    transport.borrow_mut().push_outbound(v4_tcp(
        49152,
        443,
        CLIENT,
        SERVER,
        TH_PSH | TH_ACK,
        1001,
        1,
        &ch,
    ));
    // 7-8. соединение 2 (другая 4-тка): SYN + CH.
    transport
        .borrow_mut()
        .push_outbound(v4_tcp(49200, 443, CLIENT, SERVER, TH_SYN, 2000, 0, &[]));
    transport.borrow_mut().push_outbound(v4_tcp(
        49200,
        443,
        CLIENT,
        SERVER,
        TH_PSH | TH_ACK,
        2001,
        1,
        &ch,
    ));

    let dlog = Arc::new(RecordingDlogSink::new());
    let mut engine = build(tokens, Rc::clone(&transport), &dlog);

    // --- фаза 1: DNS-фид + соединение 1 (6 пакетов) ---
    for _ in 0..6 {
        engine.engine_step();
    }
    // хост дописан в авто-файл (цепочка 10g-13: in-memory → файл).
    let content = fs::read_to_string(&auto_file).expect("the auto file exists after the add");
    assert!(
        content.contains(HOST),
        "the learned host must ride the auto file (got {content:?})"
    );
    // паритетные строки лога (consume_auto_hostlist :1233-1267).
    let lines: Vec<String> = dlog.lines().into_iter().map(|(_, _, s)| s).collect();
    assert!(
        lines
            .iter()
            .any(|l| l.contains("fail threshold reached. about to add") && l.contains(HOST)),
        "the parity «about to add» line must appear (got {lines:?})"
    );
    // соединение 1 НЕ десинхронизировано (veto — десинхр не применялся).
    let stats = engine.stats();
    assert_eq!(
        stats.packets_dropped, 0,
        "connection 1 must NOT be tampered (the negative check vetoes)"
    );
    // 10g-14б: атрибуция — соединение 1 не дало НИ ОДНОГО применения
    // техники (veto на CH/ретранс, ранний выход на SYN/DNS).
    // 4 профиля: DnsFeed (n=1), Auto Learn (n=2), хвостовой пустой
    // (n=3, «noname») и импликант `no_action` (n=0 — паритетный
    // финальный блок парсера, args.rs:1232).
    let attr = engine.profile_attribution();
    assert_eq!(attr.len(), 4);
    assert!(
        attr.iter()
            .all(|a| a.desync_fires == 0 && a.desync_drops == 0),
        "connection 1: the veto must leave the attribution clean (got {attr:?})"
    );
    // RST-инъекция при пороге (RETRANS_RESET деф. true) — в записях.
    assert!(
        !transport.borrow().sent.is_empty(),
        "the threshold RST injection rides the sink"
    );

    // --- фаза 2: соединение 2 (2 пакета) ---
    let sent_before = transport.borrow().sent.len();
    for _ in 0..2 {
        engine.engine_step();
    }
    let stats = engine.stats();
    assert!(
        stats.packets_dropped >= 1,
        "connection 2 CH must drop (the host is in the auto list now)"
    );
    assert!(
        transport.borrow().sent.len() > sent_before,
        "the desync pieces ride the rawsend injections"
    );
    // 10g-14б: атрибуция «какая стратегия сработала» — профиль
    // обучения (n=2, «Auto Learn») применил технику ровно один раз
    // (CH соединения 2) и получил DROP; остальные профили (DnsFeed
    // без вызовов, хвостовой пустой, `no_action` без десинхр-цепочки)
    // — ноль.
    let attr = engine.profile_attribution();
    assert_eq!(attr[0].n, 1);
    assert_eq!(attr[0].name, "DnsFeed");
    assert_eq!(attr[0].desync_fires, 0, "DnsFeed carries no calls");
    assert_eq!(attr[1].n, 2);
    assert_eq!(attr[1].name, "Auto Learn");
    assert_eq!(
        attr[1].desync_fires, 1,
        "the learned profile fired exactly once (connection 2 CH)"
    );
    assert_eq!(attr[1].desync_drops, 1, "the fired packet dropped");
    assert!(
        attr[2..]
            .iter()
            .all(|a| a.desync_fires == 0 && a.desync_drops == 0),
        "the trailing/implant profiles stay clean (got {attr:?})"
    );
}

/// Контроль: БЕЗ ретрансмиссий хост НЕ обучается — соединение 2 тоже
/// не десинхронизируется (негативная проверка держит veto).
#[test]
fn auto_hostlist_no_retransmissions_no_learning() {
    let (_lists, writable, _fixture_guard) = fixture_dirs("auto-no-retrans");
    let lua = lua_dir();
    let auto_file = writable.join("auto.txt");

    let tokens = vec![
        "--wf-tcp-out=443".to_owned(),
        "--wf-udp-out=5353".to_owned(),
        "--wf-udp-in=53".to_owned(),
        format!("--writable={}", writable.display()),
        "--ipcache-hostname=1".to_owned(),
        format!("--lua-init=@{}", lua.join("wssize-retry.lua").display()),
        format!("--lua-init=@{}", lua.join("blobs.lua").display()),
        format!("--lua-init=@{}", lua.join("zapret-lib.lua").display()),
        format!("--lua-init=@{}", lua.join("zapret-antidpi.lua").display()),
        "--name=DnsFeed".to_owned(),
        "--filter-udp=53".to_owned(),
        "--new".to_owned(),
        "--name=Auto Learn".to_owned(),
        "--filter-tcp=443".to_owned(),
        format!("--hostlist-auto={}", auto_file.display()),
        "--hostlist-auto-fail-threshold=1".to_owned(),
        "--hostlist-auto-retrans-threshold=2".to_owned(),
        "--payload=tls_client_hello".to_owned(),
        "--lua-desync=multisplit:pos=1:seqovl=681:seqovl_pattern=tls_google:ip_id=zero".to_owned(),
        "--new".to_owned(),
    ];

    let transport = mock_transport();
    transport.borrow_mut().push_outbound(v4_udp(
        5353,
        53,
        CLIENT,
        DNS_SERVER,
        &dns_query_msg(HOST_LABELS),
    ));
    transport.borrow_mut().push_inbound(v4_udp(
        53,
        5353,
        DNS_SERVER,
        CLIENT,
        &dns_a_response(HOST_LABELS, SERVER),
    ));
    // соединение 1: SYN + CH + ОДИН ретранс (порог 2 не достигнут).
    transport
        .borrow_mut()
        .push_outbound(v4_tcp(49152, 443, CLIENT, SERVER, TH_SYN, 1000, 0, &[]));
    let ch = tls_ch_record_sni(HOST.as_bytes());
    transport.borrow_mut().push_outbound(v4_tcp(
        49152,
        443,
        CLIENT,
        SERVER,
        TH_PSH | TH_ACK,
        1001,
        1,
        &ch,
    ));
    transport.borrow_mut().push_outbound(v4_tcp(
        49152,
        443,
        CLIENT,
        SERVER,
        TH_PSH | TH_ACK,
        1001,
        1,
        &ch,
    ));
    // соединение 2: SYN + CH — хост НЕ обучен → veto держит.
    transport
        .borrow_mut()
        .push_outbound(v4_tcp(49200, 443, CLIENT, SERVER, TH_SYN, 2000, 0, &[]));
    transport.borrow_mut().push_outbound(v4_tcp(
        49200,
        443,
        CLIENT,
        SERVER,
        TH_PSH | TH_ACK,
        2001,
        1,
        &ch,
    ));

    let dlog = Arc::new(RecordingDlogSink::new());
    let mut engine = build(tokens, Rc::clone(&transport), &dlog);
    for _ in 0..7 {
        engine.engine_step();
    }
    let stats = engine.stats();
    assert_eq!(
        stats.packets_dropped, 0,
        "without the threshold the host stays untampered"
    );
    // 10g-14б: атрибуция чиста — техника не применялась НИ РАЗУ
    // (хост не обучен, veto держит оба соединения).
    let attr = engine.profile_attribution();
    assert!(
        attr.iter()
            .all(|a| a.desync_fires == 0 && a.desync_drops == 0),
        "below the threshold the attribution stays clean (got {attr:?})"
    );
    // файл авто-листа пуст (создан пробой, но append не было).
    let content = fs::read_to_string(&auto_file).expect("the auto file exists (probe)");
    assert!(
        !content.contains(HOST),
        "the host must NOT be learned below the threshold (got {content:?})"
    );
}
