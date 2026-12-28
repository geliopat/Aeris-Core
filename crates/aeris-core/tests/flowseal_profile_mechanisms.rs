//! 10g-12 — per-profile mechanism verification (the owner instruction
//! 28.12: «каждый профиль в запрете должен работать, даже если на моем
//! ISP не работает» — the operability proof independent of the network;
//! YouTube/Discord/voice are the VERIFICATION EXAMPLES, not the task
//! boundary — full parity means FULL operability of every profile).
//!
//! The seam: the REAL engine composition (grammar → lists → Lua
//! runtime → desync driver → verdict → transport) over a mock transport
//! with synthetic packets — no capture, no network, no owner
//! participation (the D-54 mock pattern — the engine tests precedent).
//! Each Flowseal profile receives a matching packet and its desync must
//! fire with the parity verdict shape:
//! - `multisplit`/`multidisorder` (drop-based): the original DROPS and
//!   the tampered bytes ride the fresh-address rawsend pieces;
//! - `fake` (injection-based): the original PASSES (nil verdict —
//!   parity get_result :895-896/:913-914) and the fake pieces ride the
//!   fresh-address rawsend;
//! - `wssize_*` (header modification): the MODIFY verdict shape.
//!
//! Direction spelling parity (D-g18 — zapret_divert.rs:330-337):
//! OUTBOUND = (`if_in=""`, `if_out=numeric`), INBOUND = the reverse.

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
use aeris_dpi::lua_runtime::RecordingDlogSink;
use aeris_dpi::timer::TimerClock;

// ---------------------------------------------------------------------------
// the mock transport (the D-54 pattern)
// ---------------------------------------------------------------------------

/// The mock transport: the inbox packets + the injection record (the
/// engine tests drive mocks — the zapret_outbound precedent). The
/// direction flag mirrors the adapter spelling (D-g18).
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
                // remove FIRST (a borrow of the removed entry cannot
                // alias the inbox mutation).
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
// the fixture surfaces (the self-contained fixtures discipline)
// ---------------------------------------------------------------------------

/// The registered Lua fixtures (the lua_fixtures precedent — the same
/// compatibility artifacts, NOT product resources).
fn lua_dir() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("..")
        .join("aeris-dpi")
        .join("tests")
        .join("fixtures")
        .join("zapret-lua")
}

/// The blob names — byte-exact from the registered fixture's `blobs`
/// table (the harness precedent); the CONTENT is synthetic (the
/// distribution .bin bytes are stage-12 resources).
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

/// The temporary lists + writable dirs (the lists_fixtures pattern):
/// the synthetic bins for the blobs.lua load gate; the lists ride each
/// test (their content is the profile surface under test).
fn fixture_dirs(tag: &str) -> (PathBuf, PathBuf) {
    let dir = std::env::temp_dir().join(format!("aeris-core-10g12-{tag}-{}", std::process::id()));
    let lists = dir.join("lists");
    let writable = dir.join("writable");
    fs::create_dir_all(&lists).expect("fixture lists dir");
    fs::create_dir_all(&writable).expect("fixture writable dir");
    for name in BLOB_NAMES {
        fs::write(writable.join(name), format!("synthetic {name}"))
            .expect("write the synthetic blob");
    }
    (lists, writable)
}

// ---------------------------------------------------------------------------
// the engine builder (the test-module helper pattern, :1416-1440)
// ---------------------------------------------------------------------------

fn build(tokens: Vec<String>, transport: Rc<RefCell<MockTransport>>) -> ZapretEngine {
    let settings = ZapretSettings {
        strategies: vec![ZapretStrategy {
            id: "flowseal-mechanisms".to_owned(),
            source: Some("flowseal@25e5ea9".to_owned()),
            args: tokens,
        }],
        ..Default::default()
    };
    let widened: Rc<RefCell<dyn PacketTransport>> = transport;
    ZapretEngine::build(
        &settings,
        Arc::new(RecordingDlogSink::new()),
        Rc::new(|| 1000u64) as TimerClock,
        Rc::new(|| 50u64) as ConntrackClock,
        SystemTime::UNIX_EPOCH + Duration::from_secs(1000),
        widened,
    )
    .expect("engine build")
}

// ---------------------------------------------------------------------------
// the synthetic packets (the desync.rs test-builder pattern)
// ---------------------------------------------------------------------------

/// IPv4/UDP packet (the checksums stay zero — the engine's csum wrapper
/// repairs them on the re-injection; the dissect never requires them).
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

/// The minimal STUN message (parity is_stun_message — protocol.rs:1364:
/// the top 2 type bits zero, the magic cookie 0x2112A442 at offset 4,
/// the length field multiple of 4 within the remainder after the
/// 20-byte header).
fn stun_message() -> Vec<u8> {
    let mut p = vec![0u8; 20];
    p[0] = 0x00; // the type — the top 2 bits zero
    p[1] = 0x01; // Binding Request
    // p[2..4] = the length (0 — within the remainder).
    p[4..8].copy_from_slice(&0x2112_A442u32.to_be_bytes()); // the magic cookie
    p // p[8..20] = the transaction id (zero).
}

/// IPv4/TCP packet with explicit flags, seq/ack and payload (the
/// pipeline/tests.rs v4_tcp pattern).
// The argument list mirrors the desync.rs test-builder parity.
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

const TH_SYN: u8 = 0x02;
const TH_ACK: u8 = 0x10;
const TH_PSH: u8 = 0x08;

/// TLS ClientHello RECORD with an SNI extension (the desync.rs
/// tls_ch_with_sni fixture mirror — the detection gates are the same).
fn tls_ch_record_sni(host: &[u8]) -> Vec<u8> {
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

// -- the DNS wire fixtures (the desync.rs test-builder mirrors) -------

/// DNS message: header (QR=1, RD=1, OPCODE=0) + counts + sections.
fn dns_msg(qd: u16, an: u16, questions: &[u8], answers: &[u8]) -> Vec<u8> {
    let mut m = vec![0x12, 0x34, 0x81, 0x80];
    m.extend_from_slice(&qd.to_be_bytes());
    m.extend_from_slice(&an.to_be_bytes());
    m.extend_from_slice(&0u16.to_be_bytes()); // NSCOUNT
    m.extend_from_slice(&0u16.to_be_bytes()); // ARCOUNT
    m.extend_from_slice(questions);
    m.extend_from_slice(answers);
    m
}

/// A DNS query message (parity is_dns_query gates: QR=0, standard
/// type, qdcount=1, ancount=0).
fn dns_query_msg(labels: &[&str]) -> Vec<u8> {
    let mut m = vec![0x12, 0x34, 0x01, 0x00]; // QR=0, OPCODE=0
    m.extend_from_slice(&1u16.to_be_bytes()); // QDCOUNT
    m.extend_from_slice(&0u16.to_be_bytes()); // ANCOUNT
    m.extend_from_slice(&0u16.to_be_bytes()); // NSCOUNT
    m.extend_from_slice(&0u16.to_be_bytes()); // ARCOUNT
    m.extend_from_slice(&dns_question(labels, 1));
    m
}

/// Вопрос: метки + корневая метка + QTYPE + QCLASS IN.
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

/// Запись ответа: указатель 0xC00C (на вопрос по офсету 12) +
/// TYPE + CLASS IN + TTL + RDLENGTH + RDATA.
fn dns_answer_ptr(typ: u16, rdata: &[u8]) -> Vec<u8> {
    let mut a = vec![0xC0, 0x0C];
    a.extend_from_slice(&typ.to_be_bytes());
    a.extend_from_slice(&1u16.to_be_bytes()); // CLASS IN
    a.extend_from_slice(&300u32.to_be_bytes()); // TTL
    a.extend_from_slice(&(rdata.len() as u16).to_be_bytes());
    a.extend_from_slice(rdata);
    a
}

/// The DNS A response for `labels` → `ip` (the feed fixture).
fn dns_a_response(labels: &[&str], ip: [u8; 4]) -> Vec<u8> {
    let q = dns_question(labels, 1);
    let a_rec = dns_answer_ptr(1, &ip);
    dns_msg(1, 1, &q, &a_rec)
}

// ---------------------------------------------------------------------------
// the per-profile mechanism tests
// ---------------------------------------------------------------------------

/// Discord Voice (general.bat lines 42-47): the UDP voice ports + the
/// l7 filter (discord/stun) + the payload mask (discord_ip_discovery/
/// stun) + the `fake` injection desync. The matching packet: an
/// outbound STUN message on the voice port. The parity verdict shape:
/// the original PASSES (the nil verdict — parity get_result
/// :895-896/:913-914) and the fake pieces ride the fresh-address
/// rawsend (`repeats=6` → six injections of the blob payload).
#[test]
fn discord_voice_fires_fake_injection() {
    let (lists, writable) = fixture_dirs("discord-voice");
    let _ = &lists; // the profile carries NO hostlist/ipset — the lists stay unused.
    let lua = lua_dir();
    let tokens = vec![
        // the capture parameter (the wf surface rides the engine args).
        "--wf-udp-out=19294-19344,50000-50100".to_owned(),
        format!("--writable={}", writable.display()),
        format!("--lua-init=@{}", lua.join("blobs.lua").display()),
        format!("--lua-init=@{}", lua.join("zapret-lib.lua").display()),
        format!("--lua-init=@{}", lua.join("zapret-antidpi.lua").display()),
        // Discord Voice (general.bat lines 42-47).
        "--name=Discord Voice".to_owned(),
        "--filter-udp=19294-19344,50000-50100".to_owned(),
        "--filter-l7=discord,stun".to_owned(),
        "--payload=discord_ip_discovery,stun".to_owned(),
        "--lua-desync=fake:blob=ACTIVE_DISCORD:repeats=6".to_owned(),
        "--new".to_owned(),
    ];
    let transport = mock_transport();
    transport.borrow_mut().push_outbound(v4_udp(
        40000,
        50000,
        [192, 0, 2, 1],
        [10, 10, 0, 5],
        &stun_message(),
    ));
    let mut engine = build(tokens, Rc::clone(&transport));
    let outcome = engine.engine_step();
    assert!(outcome.packet_processed, "the packet reached the engine");
    let stats = engine.stats();
    // the fake verdict shape: the original PASSES (no drop) and the
    // fake pieces ride the rawsend injections.
    assert_eq!(
        stats.packets_dropped, 0,
        "fake never drops the original (nil verdict → PASS)"
    );
    assert_eq!(stats.packets_passed, 1, "the original passed");
    let sent = &transport.borrow().sent;
    assert!(
        !sent.is_empty(),
        "the fake desync fired: the rawsend pieces injected (repeats=6)"
    );
    assert_eq!(
        transport.borrow().reinjects.len(),
        1,
        "the original re-injected through the capture address"
    );
}

// ---------------------------------------------------------------------------
// the TCP/TLS host-profile mechanism tests
//
// PARITY FINDING (empirically confirmed — youtube_multisplit_fires_on_sni
// + youtube_sni_outside_hostlist_does_not_fire): a TCP/TLS host profile draws its hostname
// from the SNI inside its OWN ClientHello. `tcp_packet_play` extracts
// the SNI (desync.rs:2484, parity desync.c:1698); `dp_rediscovery`
// re-searches the profiles with the revealed hostname; the catch-all
// `no_action` prologue match (no filter → wins) is what lets the engine
// reach play at all. NO DNS feed is required for these profiles — the
// DnsFeed's role is the QUIC/IP hostname path where the SNI is not
// extractable from a hand-built packet.
//
// Verdict shape (multisplit/multidisorder — drop-based): the original
// DROPS (VERDICT_DROP) and the tampered bytes ride the fresh-address
// rawsend pieces (the fragments_sent signal).
// ---------------------------------------------------------------------------

/// The minimal single-profile composition: the harness wf surface +
/// the writable dir + the lua quartet + the profile tokens. (The
/// discord_voice pattern, extended with wssize-retry so the full quartet
/// is present for every desync family.)
fn tcp_profile_tokens(writable: &Path, lua: &Path, profile: &[&str]) -> Vec<String> {
    let mut t = vec![
        "--wf-tcp-out=80,443,2053,2083,2087,2096,8443,12".to_owned(),
        format!("--writable={}", writable.display()),
    ];
    for name in [
        "wssize-retry.lua",
        "blobs.lua",
        "zapret-lib.lua",
        "zapret-antidpi.lua",
    ] {
        t.push(format!("--lua-init=@{}", lua.join(name).display()));
    }
    for p in profile {
        t.push((*p).to_owned());
    }
    t
}

/// A TCP host-profile run: SYN + a TLS CH carrying `sni`, then the
/// drop-based verdict assertions (the original dropped, the tampered
/// pieces injected). Returns the stats + the sent count for the caller
/// to assert on.
fn run_tcp_host_drop(sni: &[u8], dport: u16, tokens: Vec<String>) -> (u64, usize) {
    let transport = mock_transport();
    transport.borrow_mut().push_outbound(v4_tcp(
        49152,
        dport,
        [192, 0, 2, 1],
        [192, 0, 2, 74],
        TH_SYN,
        1000,
        0,
        &[],
    ));
    transport.borrow_mut().push_outbound(v4_tcp(
        49152,
        dport,
        [192, 0, 2, 1],
        [192, 0, 2, 74],
        TH_PSH | TH_ACK,
        1001,
        1,
        &tls_ch_record_sni(sni),
    ));
    let mut engine = build(tokens, Rc::clone(&transport));
    for _ in 0..2 {
        engine.engine_step();
    }
    let stats = engine.stats();
    (stats.packets_dropped, transport.borrow().sent.len())
}

/// Youtube (general.bat lines 56-61): TCP/443 + the google hostlist +
/// `multisplit:pos=1:seqovl=681:seqovl_pattern=tls_google:ip_id=zero`.
/// The matching packet: a TLS CH whose SNI is in the hostlist. The
/// hostname arrives via the CH's own SNI (the parity finding) — no DNS
/// feed. Verdict: the original drops, the split pieces inject.
#[test]
fn youtube_multisplit_fires_on_sni() {
    let (lists, writable) = fixture_dirs("youtube");
    let _ = &lists; // inline hostlist-domains — no file fixture needed.
    let lua = lua_dir();
    let tokens = tcp_profile_tokens(
        &writable,
        &lua,
        &[
            "--name=Youtube",
            "--filter-tcp=443",
            "--hostlist-domains=www.youtube.com",
            "--payload=tls_client_hello",
            "--lua-desync=multisplit:pos=1:seqovl=681:seqovl_pattern=tls_google:ip_id=zero",
            "--new",
        ],
    );
    let (dropped, sent) = run_tcp_host_drop(b"www.youtube.com", 443, tokens);
    assert!(
        dropped >= 1,
        "Youtube multisplit must drop the original CH (got dropped={dropped})"
    );
    assert!(
        sent >= 1,
        "the split pieces ride the rawsend injections (got sent={sent})"
    );
}

/// Discord Media (general.bat lines 49-54): TCP/2053,2083,2087,2096,8443
/// + the discord.media hostlist + `multisplit:pos=1:seqovl=681:
/// seqovl_pattern=tls_google`. Same SNI-driven mechanism as Youtube.
#[test]
fn discord_media_multisplit_fires_on_sni() {
    let (lists, writable) = fixture_dirs("discord-media");
    let _ = &lists;
    let lua = lua_dir();
    let tokens = tcp_profile_tokens(
        &writable,
        &lua,
        &[
            "--name=Discord Media",
            "--filter-tcp=2053,2083,2087,2096,8443",
            "--hostlist-domains=discord.media",
            "--payload=tls_client_hello",
            "--lua-desync=multisplit:pos=1:seqovl=681:seqovl_pattern=tls_google",
            "--new",
        ],
    );
    let (dropped, sent) = run_tcp_host_drop(b"discord.media", 2053, tokens);
    assert!(
        dropped >= 1,
        "Discord Media multisplit must drop the original CH (got dropped={dropped})"
    );
    assert!(
        sent >= 1,
        "the split pieces ride the rawsend injections (got sent={sent})"
    );
}

/// Domain TLS (general.bat lines 63-69): TCP/80,443 + the general
/// hostlist + `multisplit:pos=1:seqovl=568:seqovl_pattern=tls_4pda`.
/// The general list covers rutube.ru (the fixture's general domain);
/// the SNI-driven mechanism is identical.
#[test]
fn domain_tls_multisplit_fires_on_sni() {
    let (lists, writable) = fixture_dirs("domain-tls");
    let _ = &lists;
    let lua = lua_dir();
    let tokens = tcp_profile_tokens(
        &writable,
        &lua,
        &[
            "--name=Domain TLS",
            "--filter-tcp=80,443",
            "--hostlist-domains=rutube.ru",
            "--payload=tls_client_hello",
            "--lua-desync=multisplit:pos=1:seqovl=568:seqovl_pattern=tls_4pda",
            "--new",
        ],
    );
    let (dropped, sent) = run_tcp_host_drop(b"rutube.ru", 443, tokens);
    assert!(
        dropped >= 1,
        "Domain TLS multisplit must drop the original CH (got dropped={dropped})"
    );
    assert!(
        sent >= 1,
        "the split pieces ride the rawsend injections (got sent={sent})"
    );
}

// ---------------------------------------------------------------------------
// the GameFilter mechanism tests (NO hostname — ipset-only profiles)
//
// GameFilter TCP/UDP carry `--import=i` (the ipset-EXCLUDE template) and
// NO hostlist → `hostlists_empty` is TRUE → the profile wins WITHOUT a
// hostname (parity desync.rs:784-787). The match gate is the ipset
// surface: the destination must be in ipset-all (include) and NOT in
// ipset-exclude. The dummy port 12 stands in for the operator's game
// port set (the fixture's `gf_tcp`/`gf_udp`).
// ---------------------------------------------------------------------------

/// The GameFilter ipset fixtures: ipset-all covers the test destination
/// (192.0.2.0/24); ipset-exclude covers an UNRELATED range so the
/// destination is not excluded.
fn gamefilter_lists(dir: &Path) {
    fs::write(dir.join("ipset-all.txt"), "192.0.2.0/24\n").unwrap();
    fs::write(dir.join("ipset-exclude.txt"), "203.0.113.0/24\n").unwrap();
}

/// GameFilter TCP (general.bat lines 87-94): TCP port 12 + ipset-all +
/// ipset-exclude + `multisplit:...:payload=all`. NO hostname needed
/// (hostlists_empty). The trigger: a TCP data packet on port 12 to an
/// ipset-all destination. Verdict: drop-based (the original drops, the
/// split pieces inject).
#[test]
fn gamefilter_tcp_multisplit_fires_without_hostname() {
    let dir = std::env::temp_dir().join(format!("aeris-core-10g12-gf-tcp-{}", std::process::id()));
    let lists = dir.join("lists");
    let writable = dir.join("writable");
    fs::create_dir_all(&lists).expect("fixture lists dir");
    fs::create_dir_all(&writable).expect("fixture writable dir");
    for name in BLOB_NAMES {
        fs::write(writable.join(name), format!("synthetic {name}")).unwrap();
    }
    gamefilter_lists(&lists);
    let lua = lua_dir();
    let ipset_all = lists.join("ipset-all.txt").display().to_string();
    let ipset_exc = lists.join("ipset-exclude.txt").display().to_string();
    let tokens = vec![
        "--wf-tcp-out=12".to_owned(),
        format!("--writable={}", writable.display()),
        format!("--lua-init=@{}", lua.join("blobs.lua").display()),
        format!("--lua-init=@{}", lua.join("zapret-lib.lua").display()),
        format!("--lua-init=@{}", lua.join("zapret-antidpi.lua").display()),
        "--name=GameFilter TCP".to_owned(),
        "--filter-tcp=12".to_owned(),
        format!("--ipset={ipset_all}"),
        format!("--ipset-exclude={ipset_exc}"),
        "--out-range=-n3".to_owned(),
        "--payload=all".to_owned(),
        "--lua-desync=multisplit:pos=1:seqovl=568:seqovl_pattern=tls_4pda:payload=all".to_owned(),
        "--new".to_owned(),
    ];

    let transport = mock_transport();
    // SYN (creates the track) + a data packet on port 12 (the multisplit
    // trigger — payload=all accepts any payload).
    transport.borrow_mut().push_outbound(v4_tcp(
        49152,
        12,
        [192, 0, 2, 1],
        [192, 0, 2, 74],
        TH_SYN,
        1000,
        0,
        &[],
    ));
    transport.borrow_mut().push_outbound(v4_tcp(
        49152,
        12,
        [192, 0, 2, 1],
        [192, 0, 2, 74],
        TH_PSH | TH_ACK,
        1001,
        1,
        b"game filter payload data for the multisplit trigger",
    ));
    let mut engine = build(tokens, Rc::clone(&transport));
    for _ in 0..2 {
        engine.engine_step();
    }
    let stats = engine.stats();
    println!(
        "GF-TCP: received={} passed={} dropped={} sent={}",
        stats.packets_received,
        stats.packets_passed,
        stats.packets_dropped,
        transport.borrow().sent.len()
    );
    assert!(
        stats.packets_dropped >= 1,
        "GameFilter TCP multisplit must drop the data packet (no hostname needed)"
    );
    assert!(
        !transport.borrow().sent.is_empty(),
        "the split pieces ride the rawsend injections"
    );
}

/// GameFilter UDP (general.bat lines 96-102): UDP port 12 + ipset-all +
/// ipset-exclude + `fake:blob=ACTIVE_GAME:repeats=12:payload=all`. NO
/// hostname needed. The trigger: a UDP packet on port 12 to an
/// ipset-all destination. Verdict: injection-based (the original PASSES,
/// the fake pieces ride the rawsend).
#[test]
fn gamefilter_udp_fake_fires_without_hostname() {
    let dir = std::env::temp_dir().join(format!("aeris-core-10g12-gf-udp-{}", std::process::id()));
    let lists = dir.join("lists");
    let writable = dir.join("writable");
    fs::create_dir_all(&lists).expect("fixture lists dir");
    fs::create_dir_all(&writable).expect("fixture writable dir");
    for name in BLOB_NAMES {
        fs::write(writable.join(name), format!("synthetic {name}")).unwrap();
    }
    gamefilter_lists(&lists);
    let lua = lua_dir();
    let ipset_all = lists.join("ipset-all.txt").display().to_string();
    let ipset_exc = lists.join("ipset-exclude.txt").display().to_string();
    let tokens = vec![
        "--wf-udp-out=12".to_owned(),
        format!("--writable={}", writable.display()),
        format!("--lua-init=@{}", lua.join("blobs.lua").display()),
        format!("--lua-init=@{}", lua.join("zapret-lib.lua").display()),
        format!("--lua-init=@{}", lua.join("zapret-antidpi.lua").display()),
        "--name=GameFilter UDP".to_owned(),
        "--filter-udp=12".to_owned(),
        format!("--ipset={ipset_all}"),
        format!("--ipset-exclude={ipset_exc}"),
        "--out-range=-n2".to_owned(),
        "--payload=all".to_owned(),
        "--lua-desync=fake:blob=ACTIVE_GAME:repeats=12:payload=all".to_owned(),
    ];

    let transport = mock_transport();
    transport.borrow_mut().push_outbound(v4_udp(
        40000,
        12,
        [192, 0, 2, 1],
        [192, 0, 2, 74],
        b"game filter udp payload data",
    ));
    let mut engine = build(tokens, Rc::clone(&transport));
    let outcome = engine.engine_step();
    assert!(outcome.packet_processed, "the packet reached the engine");
    let stats = engine.stats();
    // the fake verdict shape: the original PASSES, the pieces inject.
    assert_eq!(
        stats.packets_dropped, 0,
        "fake never drops the original (GameFilter UDP)"
    );
    assert!(
        !transport.borrow().sent.is_empty(),
        "the fake pieces ride the rawsend injections (repeats=12)"
    );
}

// ---------------------------------------------------------------------------
// the IP TLS mechanism test (ipset-include + hostlist-exclude profile)
// ---------------------------------------------------------------------------

/// IP TLS (general.bat lines 79-85): TCP/80,443,8443 + ipset-all
/// (include) + the h-template hostlist-EXCLUDE (include EMPTY) +
/// `multisplit:pos=1:seqovl=568:seqovl_pattern=tls_4pda`. With an empty
/// hostlist include and a non-empty exclude, ANY non-excluded hostname
/// passes (parity sources.rs:526-531) — and the hostname arrives via the
/// CH's own SNI (the TCP/TLS parity finding). The destination must be
/// in ipset-all and not in ipset-exclude.
#[test]
fn ip_tls_multisplit_fires_on_sni() {
    let dir = std::env::temp_dir().join(format!("aeris-core-10g12-ip-tls-{}", std::process::id()));
    let lists = dir.join("lists");
    let writable = dir.join("writable");
    fs::create_dir_all(&lists).expect("fixture lists dir");
    fs::create_dir_all(&writable).expect("fixture writable dir");
    for name in BLOB_NAMES {
        fs::write(writable.join(name), format!("synthetic {name}")).unwrap();
    }
    // ipset-all covers the destination; ipset-exclude an unrelated range;
    // list-exclude a domain the SNI must NOT be.
    fs::write(lists.join("ipset-all.txt"), "192.0.2.0/24\n").unwrap();
    fs::write(lists.join("ipset-exclude.txt"), "203.0.113.0/24\n").unwrap();
    fs::write(lists.join("list-exclude.txt"), "excluded.example\n").unwrap();
    let lua = lua_dir();
    let ipset_all = lists.join("ipset-all.txt").display().to_string();
    let ipset_exc = lists.join("ipset-exclude.txt").display().to_string();
    let hl_exc = lists.join("list-exclude.txt").display().to_string();
    let tokens = vec![
        "--wf-tcp-out=80,443,8443".to_owned(),
        format!("--writable={}", writable.display()),
        format!("--lua-init=@{}", lua.join("blobs.lua").display()),
        format!("--lua-init=@{}", lua.join("zapret-lib.lua").display()),
        format!("--lua-init=@{}", lua.join("zapret-antidpi.lua").display()),
        "--name=IP TLS".to_owned(),
        "--filter-tcp=80,443,8443".to_owned(),
        format!("--ipset={ipset_all}"),
        format!("--ipset-exclude={ipset_exc}"),
        format!("--hostlist-exclude={hl_exc}"),
        "--payload=tls_client_hello,http_req".to_owned(),
        "--lua-desync=multisplit:pos=1:seqovl=568:seqovl_pattern=tls_4pda".to_owned(),
        "--new".to_owned(),
    ];
    // the SNI is a NON-excluded domain → the empty-include hostlist wins.
    let (dropped, sent) = run_tcp_host_drop(b"www.example.com", 443, tokens);
    assert!(
        dropped >= 1,
        "IP TLS multisplit must drop the original CH (got dropped={dropped})"
    );
    assert!(
        sent >= 1,
        "the split pieces ride the rawsend injections (got sent={sent})"
    );
}

/// GooglevideoWS (general.bat lines 84-93, the YouTube WS surface):
/// TCP/443 + the googlevideo.com hostlist + the wssize_first_retry +
/// wssize_fixer + multidisorder stack. The SNI-driven mechanism (the
/// parity finding): the CH packet's SNI resolves the profile via the
/// rediscovery; the wssize calls no-op on a data packet (no SYN window
/// scaling option to fix) while multidisorder splits the CH — the
/// original drops, the pieces inject.
#[test]
fn googlevideo_ws_multidisorder_fires_on_sni() {
    let (lists, writable) = fixture_dirs("googlevideo-ws");
    let _ = &lists;
    let lua = lua_dir();
    let tokens = tcp_profile_tokens(
        &writable,
        &lua,
        &[
            "--name=GooglevideoWS",
            "--filter-tcp=443",
            "--hostlist-domains=googlevideo.com",
            "--payload=all",
            "--lua-desync=wssize_first_retry",
            "--lua-desync=wssize_fixer:wsize=1:scale=1",
            "--payload=tls_client_hello",
            "--lua-desync=multidisorder:pos=1,midsld-1:ip_id=zero",
            "--new",
        ],
    );
    let (dropped, sent) = run_tcp_host_drop(b"www.googlevideo.com", 443, tokens);
    assert!(
        dropped >= 1,
        "GooglevideoWS multidisorder must drop the original CH (got dropped={dropped})"
    );
    assert!(
        sent >= 1,
        "the split pieces ride the rawsend injections (got sent={sent})"
    );
}

// ---------------------------------------------------------------------------
// the QUIC/DnsFeed mechanism tests (the hostname-from-ipcache path)
//
// The QUIC host profiles (Domain Quic / IP Quic) draw their hostname
// from the DNS feed — the SNI is NOT extractable from a hand-built
// packet (the decryption needs the real key schedule; the synthetic
// payload fails the AES-GCM auth). The chain the tests pin down:
//
// 1. a DNS response packet reaches `udp_packet_play` (the catch-all
//    `no_action` profile guarantees the prolog match for EVERY packet);
// 2. the UDP probe classifies the payload — `is_dns_response` →
//    `l7payload = DnsResponse`;
// 3. the feed gate is the PAYLOAD CLASSIFICATION inside play
//    (desync.rs:2893, parity desync.c:2045-2046 — BOTH directions,
//    full payload), NOT the DnsFeed profile match: `feed_dns_response`
//    seeds the ipcache (hostname → resolved IP);
// 4. the outbound QUIC Initial to the resolved IP: the prolog cache
//    miss pulls the hostname from the ipcache (desync.rs:1167-1177,
//    forward direction) → the host profile matches → the probe
//    classifies QuicInitial → the decryption fails (synthetic payload)
//    → the QUIC orchestration cancels → `dp_rediscovery` re-searches
//    with the track hostname (`b_discovered_l7` — the probe wrote the
//    l7proto back) → the desync runs → the fake pieces inject.
//
// The DIRECTION resolution (the 10g-12 open question): the feed gate
// is payload-based, so BOTH sequences seed the ipcache — query-first
// (the response hits the SWAPPED track key, reverse=true, sdport=53,
// the DnsFeed profile itself matches) AND response-first (the response
// anchors its OWN direct key, reverse=false, sdport=dport=5353 ≠ 53,
// the DnsFeed profile does NOT match — but the catch-all guarantees
// play, and the payload gate feeds anyway). The DnsFeed profile is
// the Flowseal-config surface; the feed mechanism does not depend on
// it in this composition.
// ---------------------------------------------------------------------------

/// The hand-built QUIC v1 Initial header — passes the `is_quic_initial`
/// gate (protocol.rs:1217: ≥128 B + the varint walk) WITHOUT a working
/// decryption. The payload bytes stay zero: `quic_decrypt_initial`
/// fails the AES-GCM auth, the QUIC orchestration cancels, and the
/// mechanism runs on the ipcache hostname — exactly the DNS-feed
/// scenario (the SNI is not extractable).
///
/// Layout (33-byte header):
/// - `[0]` flags: long header + fixed bits (`0xC0`);
/// - `[1..5]` version 1 (BE) — draft 34 ≥ 11;
/// - `[5]` DCID len 8, `[6..14]` DCID;
/// - `[14]` SCID len 8, `[15..23]` SCID;
/// - `[23..25]` the token length varint (2-byte form, value 0);
/// - `[25..33]` the payload length varint (8-byte form, value =
///   `total_len - 33`).
fn quic_initial_header(total_len: usize) -> Vec<u8> {
    assert!(total_len >= 128, "the gate requires ≥128 bytes");
    let payload_len = (total_len - 33) as u64;
    let mut p = vec![0u8; total_len];
    p[0] = 0xC0;
    p[1..5].copy_from_slice(&1u32.to_be_bytes());
    p[5] = 8;
    p[6..14].copy_from_slice(&[1, 2, 3, 4, 5, 6, 7, 8]);
    p[14] = 8;
    p[15..23].copy_from_slice(&[9, 10, 11, 12, 13, 14, 15, 16]);
    p[23] = 0x40; // the 2-byte varint prefix, value 0
    p[24] = 0x00;
    // the 8-byte varint: the top two bits 11 + the 62 value bits.
    p[25] = 0xC0 | ((payload_len >> 62) as u8 & 0x3F);
    p[26..33].copy_from_slice(&payload_len.to_be_bytes()[1..]);
    p
}

/// The QUIC-consumer composition: DnsFeed + the Domain-Quic-style host
/// profile (inline hostlist) + the fake quic_google desync. The wf
/// surface mirrors the Flowseal capture parameters (the harness does
/// NOT apply the wf filter — the mock transport feeds the pipeline
/// directly — but the tokens ride for fidelity).
fn quic_consumer_tokens(writable: &Path, lua: &Path) -> Vec<String> {
    vec![
        "--wf-tcp-out=80,443".to_owned(),
        "--wf-udp-out=443".to_owned(),
        "--wf-udp-in=53".to_owned(),
        format!("--writable={}", writable.display()),
        "--ipcache-hostname=1".to_owned(),
        format!("--lua-init=@{}", lua.join("blobs.lua").display()),
        format!("--lua-init=@{}", lua.join("zapret-lib.lua").display()),
        format!("--lua-init=@{}", lua.join("zapret-antidpi.lua").display()),
        // DnsFeed — the DNS-processing profile (Flowseal surface).
        "--name=DnsFeed".to_owned(),
        "--filter-udp=53".to_owned(),
        "--new".to_owned(),
        // Domain Quic mechanism (general.bat lines 34-40, inline list).
        "--name=Domain Quic".to_owned(),
        "--filter-udp=443".to_owned(),
        "--hostlist-domains=youtube.com".to_owned(),
        "--payload=quic_initial".to_owned(),
        "--lua-desync=fake:blob=quic_google:repeats=2".to_owned(),
        "--new".to_owned(),
    ]
}

/// QUERY-FIRST (the realistic sequence): the outbound query creates
/// the track (forward key), the inbound response hits the SWAPPED key
/// (reverse=true → sdport=sport=53 → the DnsFeed profile itself
/// matches) → the payload gate feeds → the ipcache learns
/// www.youtube.com → 192.0.2.74. The QUIC Initial to the resolved IP
/// then draws the hostname from the ipcache → Domain Quic fires → the
/// fake pieces inject (repeats=2).
#[test]
fn domain_quic_fake_fires_query_first() {
    let (lists, writable) = fixture_dirs("quic-query-first");
    let _ = &lists; // inline hostlist-domains — no file fixture needed.
    let lua = lua_dir();
    let tokens = quic_consumer_tokens(&writable, &lua);

    let transport = mock_transport();
    // 1. the outbound DNS query — creates the track (forward key).
    transport.borrow_mut().push_outbound(v4_udp(
        5353,
        53,
        [192, 0, 2, 1],
        [8, 8, 8, 8],
        &dns_query_msg(&["www", "youtube", "com"]),
    ));
    // 2. the inbound DNS response — the swapped-key hit (reverse).
    transport.borrow_mut().push_inbound(v4_udp(
        53,
        5353,
        [8, 8, 8, 8],
        [192, 0, 2, 1],
        &dns_a_response(&["www", "youtube", "com"], [192, 0, 2, 74]),
    ));
    // 3. the outbound QUIC Initial to the resolved IP.
    transport.borrow_mut().push_outbound(v4_udp(
        40000,
        443,
        [192, 0, 2, 1],
        [192, 0, 2, 74],
        &quic_initial_header(140),
    ));
    let mut engine = build(tokens, Rc::clone(&transport));
    for _ in 0..3 {
        engine.engine_step();
    }
    let stats = engine.stats();
    // the fake verdict shape: the original PASSES (no drop) and the
    // fake pieces ride the rawsend injections.
    assert_eq!(
        stats.packets_dropped, 0,
        "fake never drops the original (Domain Quic query-first)"
    );
    let sent = transport.borrow().sent.len();
    assert!(
        sent >= 2,
        "the Domain Quic fake fired from the DNS-fed hostname \
         (repeats=2, got sent={sent})"
    );
}

/// RESPONSE-FIRST (the direction resolution): the inbound DNS response
/// is the FIRST packet — it anchors the track on its OWN direct key
/// (reverse=false → sdport=dport=5353 → the DnsFeed profile does NOT
/// match). The feed STILL runs: the gate is the payload classification
/// inside play (desync.rs:2893, parity desync.c:2045), and the
/// catch-all `no_action` profile guarantees play for every packet. The
/// ipcache is seeded identically → the QUIC packet fires. (The earlier
/// TCP-based spike of this scenario was CONFOUNDED: the Youtube
/// profile fired from the CH's own SNI, proving nothing about the
/// feed — this UDP-only variant removes the confounder.)
#[test]
fn domain_quic_fake_fires_response_first() {
    let (lists, writable) = fixture_dirs("quic-response-first");
    let _ = &lists;
    let lua = lua_dir();
    let tokens = quic_consumer_tokens(&writable, &lua);

    let transport = mock_transport();
    // 1. the inbound DNS response — the FIRST packet of the 5-tuple.
    transport.borrow_mut().push_inbound(v4_udp(
        53,
        5353,
        [8, 8, 8, 8],
        [192, 0, 2, 1],
        &dns_a_response(&["www", "youtube", "com"], [192, 0, 2, 74]),
    ));
    // 2. the outbound QUIC Initial to the resolved IP.
    transport.borrow_mut().push_outbound(v4_udp(
        40000,
        443,
        [192, 0, 2, 1],
        [192, 0, 2, 74],
        &quic_initial_header(140),
    ));
    let mut engine = build(tokens, Rc::clone(&transport));
    for _ in 0..2 {
        engine.engine_step();
    }
    let stats = engine.stats();
    assert_eq!(
        stats.packets_dropped, 0,
        "fake never drops the original (Domain Quic response-first)"
    );
    let sent = transport.borrow().sent.len();
    assert!(
        sent >= 2,
        "response-first must seed the ipcache too (the payload gate, \
         not the profile match — repeats=2, got sent={sent})"
    );
}

/// CONTROL (no feed): the QUIC Initial WITHOUT any DNS seed — the
/// hostname is unresolvable → the host profile rejects (non-empty
/// hostlist + no hostname) → only the catch-all matches → no desync →
/// NO injection. Proves the ipcache is the hostname source for the
/// QUIC path (the SNI is not extractable from the synthetic packet).
#[test]
fn domain_quic_no_dns_seed_no_fire() {
    let (lists, writable) = fixture_dirs("quic-no-seed");
    let _ = &lists;
    let lua = lua_dir();
    let tokens = quic_consumer_tokens(&writable, &lua);

    let transport = mock_transport();
    // the QUIC Initial to an UNRESOLVED IP — no DNS packet at all.
    transport.borrow_mut().push_outbound(v4_udp(
        40000,
        443,
        [192, 0, 2, 1],
        [192, 0, 2, 74],
        &quic_initial_header(140),
    ));
    let mut engine = build(tokens, Rc::clone(&transport));
    engine.engine_step();
    let stats = engine.stats();
    assert_eq!(
        transport.borrow().sent.len(),
        0,
        "no DNS seed → no hostname → the host profile must NOT fire"
    );
    assert_eq!(
        stats.packets_dropped, 0,
        "the catch-all passes the packet untouched"
    );
}

/// IP Quic (general.bat lines 71-77): UDP/443, the ipset-all INCLUDE,
/// the h-template hostlist-EXCLUDE, and the fake quic_google. The
/// ipset surface: the destination must be in ipset-all (192.0.2.74 ∈
/// 192.0.2.0/24) and not in ipset-exclude. The hostname rides the DNS
/// feed (the same QUIC mechanism as Domain Quic — the exclude list
/// must NOT contain the resolved domain).
#[test]
fn ip_quic_fake_fires_from_dns_feed() {
    let dir = std::env::temp_dir().join(format!("aeris-core-10g12-ip-quic-{}", std::process::id()));
    let lists = dir.join("lists");
    let writable = dir.join("writable");
    fs::create_dir_all(&lists).expect("fixture lists dir");
    fs::create_dir_all(&writable).expect("fixture writable dir");
    for name in BLOB_NAMES {
        fs::write(writable.join(name), format!("synthetic {name}")).unwrap();
    }
    // ipset-all covers the destination; the exclude surfaces cover
    // UNRELATED ranges/domains.
    fs::write(lists.join("ipset-all.txt"), "192.0.2.0/24\n").unwrap();
    fs::write(lists.join("ipset-exclude.txt"), "203.0.113.0/24\n").unwrap();
    fs::write(lists.join("list-exclude.txt"), "excluded.example\n").unwrap();
    let lua = lua_dir();
    let ipset_all = lists.join("ipset-all.txt").display().to_string();
    let ipset_exc = lists.join("ipset-exclude.txt").display().to_string();
    let hl_exc = lists.join("list-exclude.txt").display().to_string();
    let tokens = vec![
        "--wf-udp-out=443".to_owned(),
        "--wf-udp-in=53".to_owned(),
        format!("--writable={}", writable.display()),
        "--ipcache-hostname=1".to_owned(),
        format!("--lua-init=@{}", lua.join("blobs.lua").display()),
        format!("--lua-init=@{}", lua.join("zapret-lib.lua").display()),
        format!("--lua-init=@{}", lua.join("zapret-antidpi.lua").display()),
        // DnsFeed — the DNS-processing profile.
        "--name=DnsFeed".to_owned(),
        "--filter-udp=53".to_owned(),
        "--new".to_owned(),
        // IP Quic (general.bat lines 71-77).
        "--name=IP Quic".to_owned(),
        "--filter-udp=443".to_owned(),
        format!("--ipset={ipset_all}"),
        format!("--ipset-exclude={ipset_exc}"),
        format!("--hostlist-exclude={hl_exc}"),
        "--payload=quic_initial".to_owned(),
        "--lua-desync=fake:blob=quic_google:repeats=2".to_owned(),
        "--new".to_owned(),
    ];

    let transport = mock_transport();
    // the DNS feed: query + response → the ipcache learns the host.
    transport.borrow_mut().push_outbound(v4_udp(
        5353,
        53,
        [192, 0, 2, 1],
        [8, 8, 8, 8],
        &dns_query_msg(&["www", "youtube", "com"]),
    ));
    transport.borrow_mut().push_inbound(v4_udp(
        53,
        5353,
        [8, 8, 8, 8],
        [192, 0, 2, 1],
        &dns_a_response(&["www", "youtube", "com"], [192, 0, 2, 74]),
    ));
    // the QUIC Initial to the ipset-all destination.
    transport.borrow_mut().push_outbound(v4_udp(
        40000,
        443,
        [192, 0, 2, 1],
        [192, 0, 2, 74],
        &quic_initial_header(140),
    ));
    let mut engine = build(tokens, Rc::clone(&transport));
    for _ in 0..3 {
        engine.engine_step();
    }
    let stats = engine.stats();
    assert_eq!(
        stats.packets_dropped, 0,
        "fake never drops the original (IP Quic)"
    );
    let sent = transport.borrow().sent.len();
    assert!(
        sent >= 2,
        "the IP Quic fake fired from the DNS-fed hostname + ipset \
         match (repeats=2, got sent={sent})"
    );
}

// ---------------------------------------------------------------------------
// the SNI hostlist negative control
// ---------------------------------------------------------------------------

/// The hostlist gate control: the SAME Youtube composition, but the CH
/// carries an SNI OUTSIDE the hostlist. The profile must NOT match —
/// the rediscovery reveals a hostname the hostlist rejects → only the
/// catch-all remains → no desync → no drop, no injection. This pins
/// the parity finding's other side: the SNI satisfies the hostlist, it
/// does not bypass it.
#[test]
fn youtube_sni_outside_hostlist_does_not_fire() {
    let (lists, writable) = fixture_dirs("youtube-negative");
    let _ = &lists;
    let lua = lua_dir();
    let tokens = tcp_profile_tokens(
        &writable,
        &lua,
        &[
            "--name=Youtube",
            "--filter-tcp=443",
            "--hostlist-domains=www.youtube.com",
            "--payload=tls_client_hello",
            "--lua-desync=multisplit:pos=1:seqovl=681:seqovl_pattern=tls_google:ip_id=zero",
            "--new",
        ],
    );
    let (dropped, sent) = run_tcp_host_drop(b"not-in-list.example", 443, tokens);
    assert_eq!(
        dropped, 0,
        "a foreign SNI must NOT satisfy the Youtube hostlist"
    );
    assert_eq!(sent, 0, "no match → no desync → no injection");
}

// The diagnostic spikes that seeded this file (the confounded TCP
// DnsFeed direction spikes, the Youtube-only isolation, the parsed-
// profile dump) were consolidated into the clean tests above: the
// direction question resolved by the UDP-only variants (the payload
// gate, not the profile match), the SNI mechanism pinned by the
// positive + negative controls, the profile dump superseded by the
// aeris-dpi fixture tests.

// ---------------------------------------------------------------------------
// 10g-16д: ALT15 youtube chain reproduction — паритета-гэп диагностика.
//
// LIVE-аномалия (окно Z2GUI_GENERAL_ALT15, DLOG-лента 526 строк):
// - youtube-профиль (fake + multisplit в одной цепочке): fake срабатывает
//   219 раз, multisplit — НИ РАЗУ (ни «split pos», ни «not acting»);
// - sferum-цепочки (domain/ip tls): 6 сплитов из ~27 fires;
// - эталон (zapret2-gui ALT15): 100% работает.
//
// Изоляция триггера: точная ALT15-цепочка против трёх вариантов (без
// ip_id, без fake, pos=1). Ожидание паритета: multisplit ДРОПИТ
// оригинал (VERDICT_DROP) — dropped >= 1.
// ---------------------------------------------------------------------------

/// ALT15 точная youtube-цепочка: `fake` + `multisplit` (pos=2,
/// seqovl=681, ip_id=zero — токены из `general (ALT15).bat`).
#[test]
fn alt15_youtube_exact_chain_multisplit_must_fire() {
    let (lists, writable) = fixture_dirs("alt15-youtube-exact");
    let _ = &lists;
    let lua = lua_dir();
    let tokens = tcp_profile_tokens(
        &writable,
        &lua,
        &[
            "--name=youtube",
            "--filter-tcp=443",
            "--hostlist-domains=www.youtube.com",
            "--payload=tls_client_hello",
            "--lua-desync=fake:blob=tls_google:repeats=8:tcp_ts=-600000:ip_id=zero",
            "--lua-desync=multisplit:pos=2:seqovl=681:seqovl_pattern=tls_google:ip_id=zero",
            "--new",
        ],
    );
    let (dropped, sent) = run_tcp_host_drop(b"www.youtube.com", 443, tokens);
    assert!(
        dropped >= 1,
        "ALT15 youtube: multisplit must drop the original CH \
         (dropped={dropped}, sent={sent})"
    );
}

/// Вариант изоляции: та же цепочка БЕЗ `ip_id=zero` (сравнение с
/// sferum-цепочками, где multisplit срабатывает).
#[test]
fn alt15_youtube_chain_without_ipid() {
    let (lists, writable) = fixture_dirs("alt15-youtube-noipid");
    let _ = &lists;
    let lua = lua_dir();
    let tokens = tcp_profile_tokens(
        &writable,
        &lua,
        &[
            "--name=youtube",
            "--filter-tcp=443",
            "--hostlist-domains=www.youtube.com",
            "--payload=tls_client_hello",
            "--lua-desync=fake:blob=tls_google:repeats=8:tcp_ts=-600000",
            "--lua-desync=multisplit:pos=2:seqovl=681:seqovl_pattern=tls_google",
            "--new",
        ],
    );
    let (dropped, sent) = run_tcp_host_drop(b"www.youtube.com", 443, tokens);
    assert!(
        dropped >= 1,
        "ALT15 youtube (no ip_id): multisplit must drop (dropped={dropped}, sent={sent})"
    );
}

/// Вариант изоляции: multisplit ПОСЛЕ fake — но pos=1 (форма
/// существующего зелёного теста + fake-предшественник).
#[test]
fn alt15_youtube_chain_fake_then_multisplit_pos1() {
    let (lists, writable) = fixture_dirs("alt15-youtube-pos1");
    let _ = &lists;
    let lua = lua_dir();
    let tokens = tcp_profile_tokens(
        &writable,
        &lua,
        &[
            "--name=youtube",
            "--filter-tcp=443",
            "--hostlist-domains=www.youtube.com",
            "--payload=tls_client_hello",
            "--lua-desync=fake:blob=tls_google:repeats=8:tcp_ts=-600000:ip_id=zero",
            "--lua-desync=multisplit:pos=1:seqovl=681:seqovl_pattern=tls_google:ip_id=zero",
            "--new",
        ],
    );
    let (dropped, sent) = run_tcp_host_drop(b"www.youtube.com", 443, tokens);
    assert!(
        dropped >= 1,
        "ALT15 youtube (pos=1 after fake): multisplit must drop \
         (dropped={dropped}, sent={sent})"
    );
}

/// Контроль: только fake (без multisplit) — оригинал PASS, инъекции есть.
#[test]
fn alt15_youtube_fake_only_passes_original() {
    let (lists, writable) = fixture_dirs("alt15-youtube-fakeonly");
    let _ = &lists;
    let lua = lua_dir();
    let tokens = tcp_profile_tokens(
        &writable,
        &lua,
        &[
            "--name=youtube",
            "--filter-tcp=443",
            "--hostlist-domains=www.youtube.com",
            "--payload=tls_client_hello",
            "--lua-desync=fake:blob=tls_google:repeats=8:tcp_ts=-600000:ip_id=zero",
            "--new",
        ],
    );
    let (dropped, sent) = run_tcp_host_drop(b"www.youtube.com", 443, tokens);
    assert_eq!(
        dropped, 0,
        "fake never drops the original (nil verdict → PASS)"
    );
    assert!(sent >= 1, "the fake pieces ride the rawsend (sent={sent})");
}

// ---------------------------------------------------------------------------
// 10g-16е: ALT15 youtube — сегментация/reasm/replay репро.
//
// Гипотеза паритета-гэпа: живой YouTube CH (post-quantum key share,
// > MSS) приходит РАЗЛОЖЕННЫМ по TCP-сегментам → движок стартует
// reasm → по завершении replay-прогон. LIVE-лента: fake стреляет на
// replay-частях, multisplit молчит НИ РАЗУ (ни «split pos», ни
// «not acting» в первом куске). Sferum-цепочки (малый CH, без
// сегментации) — сплиты есть. Репро: та же ALT15-цепочка, но CH
// с padding-расширением > MSS, розложенный на 2 сегмента.
// ---------------------------------------------------------------------------

/// CH с SNI + большим неизвестным расширением (парсер экстешнов идёт
/// по длине — любой неизвестный тип валиден). Итоговый рекорд > MSS.
fn tls_ch_record_sni_padded(host: &[u8], pad_len: usize) -> Vec<u8> {
    // SNI-экстеншн (тот же формат, что в tls_ch_record_sni).
    let name_list_len = (3 + host.len()) as u16;
    let mut sni_value = Vec::new();
    sni_value.extend_from_slice(&name_list_len.to_be_bytes());
    sni_value.push(0x00);
    sni_value.extend_from_slice(&(host.len() as u16).to_be_bytes());
    sni_value.extend_from_slice(host);
    let mut sni_ext = vec![0x00, 0x00];
    sni_ext.extend_from_slice(&(sni_value.len() as u16).to_be_bytes());
    sni_ext.extend_from_slice(&sni_value);
    // padding-экстеншн: неизвестный тип, значение = детерминированные
    // байты (содержимое не важно, важна длина).
    let mut pad_ext = vec![0x1E, 0x5E]; // тип 7758 (произвольный)
    pad_ext.extend_from_slice(&(pad_len as u16).to_be_bytes());
    pad_ext.extend(std::iter::repeat_n(0xA5, pad_len));
    // handshake body
    let mut hs = vec![0x01];
    hs.extend_from_slice(&[0x00, 0x00, 0x00]); // len24 placeholder
    hs.extend_from_slice(&[0x03, 0x03]);
    hs.extend_from_slice(&[0xAA; 32]);
    hs.push(0x00); // sid
    hs.extend_from_slice(&2u16.to_be_bytes());
    hs.extend_from_slice(&[0xC0, 0x2F]);
    hs.push(0x01);
    hs.push(0x00);
    let ext_len = (sni_ext.len() + pad_ext.len()) as u16;
    hs.extend_from_slice(&ext_len.to_be_bytes());
    hs.extend_from_slice(&sni_ext);
    hs.extend_from_slice(&pad_ext);
    let hs_len = hs.len() - 4;
    hs[1..4].copy_from_slice(&(hs_len as u32).to_be_bytes()[1..]);
    let mut rec = vec![0x16, 0x03, 0x01];
    rec.extend_from_slice(&(hs.len() as u16).to_be_bytes());
    rec.extend_from_slice(&hs);
    rec
}

/// Прогон ALT15-цепочки на СегМЕНТИРОВАННОМ CH: возвращает
/// (dropped, sent, DLOG-лента).
fn run_tcp_host_drop_with_tape(
    ch: &[u8],
    split_at: usize,
    tokens: Vec<String>,
) -> (u64, usize, Vec<String>) {
    let sink = RecordingDlogSink::new();
    let transport = mock_transport();
    transport.borrow_mut().push_outbound(v4_tcp(
        49152,
        443,
        [192, 0, 2, 1],
        [192, 0, 2, 74],
        TH_SYN,
        1000,
        0,
        &[],
    ));
    // сегмент 1: начало CH (неполный рекорд)
    transport.borrow_mut().push_outbound(v4_tcp(
        49152,
        443,
        [192, 0, 2, 1],
        [192, 0, 2, 74],
        TH_PSH | TH_ACK,
        1001,
        1,
        &ch[..split_at],
    ));
    // сегмент 2: хвост CH (рекорд полный)
    transport.borrow_mut().push_outbound(v4_tcp(
        49152,
        443,
        [192, 0, 2, 1],
        [192, 0, 2, 74],
        TH_PSH | TH_ACK,
        1001 + split_at as u32,
        1,
        &ch[split_at..],
    ));
    let settings = ZapretSettings {
        strategies: vec![ZapretStrategy {
            id: "flowseal-mechanisms".to_owned(),
            source: Some("flowseal@25e5ea9".to_owned()),
            args: tokens,
        }],
        ..Default::default()
    };
    let widened: Rc<RefCell<dyn PacketTransport>> = transport.clone();
    let mut engine = ZapretEngine::build(
        &settings,
        Arc::new(sink.clone()),
        Rc::new(|| 1000u64) as TimerClock,
        Rc::new(|| 50u64) as ConntrackClock,
        SystemTime::UNIX_EPOCH + Duration::from_secs(1000),
        widened,
    )
    .expect("engine build");
    for _ in 0..6 {
        engine.engine_step();
    }
    let stats = engine.stats();
    let tape: Vec<String> = sink.lines().into_iter().map(|(_lvl, _c, m)| m).collect();
    (stats.packets_dropped, transport.borrow().sent.len(), tape)
}

/// РЕПРО EXP1 (живой паритет-гэп 29.12, закрыт 10g-16к): точная
/// domain-tls-цепочка корпуса Z2GUI_GENERAL_EXP1 (`fake:tls_steam_chat:
/// tls_mod=rnd,dupsid,sni=steam-chat.com` + `multisplit:pos=2`).
/// ROOT CAUSE живой дивергенции: BAT ссылается на `blob=tls_steamchat`,
/// фикстура blobs.lua регистрирует `tls_steam_chat` → `blob()` кидает
/// ошибку → хвост цепочки обрывается (хост PASS-ит пакет) → Discord-
/// gateway не грузился (референс резолвит имя из встроенных блобов).
/// Фикс: маппинг имён в харнессе (adapt_blob_names); репро использует
/// АДПАТИРОВАННОЕ имя и докаывает ЭФФЕКТ техники (rawsend_result в
/// ленте), а не только механику дроп/посылки реассемблирования.
#[test]
fn exp1_domain_tls_chain_fires_on_segmented_ch() {
    let (_lists, writable) = fixture_dirs("domain-tls-exp1");
    let lua = lua_dir();
    let tokens = tcp_profile_tokens(
        &writable,
        &lua,
        &[
            "--debug",
            "--name=domain tls",
            "--filter-tcp=80,443",
            "--hostlist-domains=discord.com",
            "--payload=tls_client_hello",
            "--lua-desync=fake:blob=tls_steam_chat:tls_mod=rnd,dupsid,sni=steam-chat.com:repeats=6:tcp_ts=-600000",
            "--lua-desync=multisplit:pos=2",
            "--new",
        ],
    );
    let ch = tls_ch_record_sni(b"discord.com");
    let (dropped, sent, tape) = run_tcp_host_drop_with_tape(&ch, ch.len() / 2, tokens);
    for line in &tape {
        eprintln!("DIAG TAPE | {line}");
    }
    assert!(
        dropped >= 1,
        "EXP1 domain tls: multisplit must drop the original CH (got dropped={dropped})"
    );
    assert!(
        sent >= 1,
        "EXP1 domain tls: the fake/multisplit pieces ride the rawsend (got sent={sent})"
    );
    assert!(
        tape.iter().any(|l| l.contains("rawsend_result=true")),
        "EXP1 domain tls: the fake technique must inject (no rawsend_result=true in the tape)"
    );
}

/// РЕПРО №1: точная ALT15-цепочка (fake + multisplit) на CH > MSS,
/// розложенном на 2 сегмента. Ожидание паритета: multisplit стреляет
//  на replay-прогоне — оригинал ДРОПИТСЯ.
#[test]
fn alt15_youtube_segmented_ch_multisplit_must_fire() {
    let (lists, writable) = fixture_dirs("alt15-youtube-seg");
    let _ = &lists;
    let lua = lua_dir();
    let mut tokens = tcp_profile_tokens(
        &writable,
        &lua,
        &[
            "--name=youtube",
            "--filter-tcp=443",
            "--hostlist-domains=www.youtube.com",
            "--payload=tls_client_hello",
            "--lua-desync=fake:blob=tls_google:repeats=8:tcp_ts=-600000:ip_id=zero",
            "--lua-desync=multisplit:pos=2:seqovl=681:seqovl_pattern=tls_google:ip_id=zero",
            "--new",
        ],
    );
    tokens.push("--debug=1".to_owned());
    // CH ~1600 байт: рекорд гарантированно шире сегмента (1200).
    let ch = tls_ch_record_sni_padded(b"www.youtube.com", 1500);
    let (dropped, sent, tape) = run_tcp_host_drop_with_tape(&ch, 1200, tokens);
    let split_lines: Vec<&str> = tape
        .iter()
        .map(|s| s.as_str())
        .filter(|l| l.contains("split pos") || l.contains("not acting"))
        .collect();
    eprintln!(
        "DIAG: dropped={dropped} sent={sent} tape_len={} split_lines={split_lines:?}",
        tape.len()
    );
    for line in &tape {
        eprintln!("DIAG TAPE | {line}");
    }
    let tape_tail: Vec<&str> = tape.iter().map(|s| s.as_str()).collect::<Vec<&str>>()
        [tape.len().saturating_sub(30)..]
        .to_vec();
    assert!(
        dropped >= 1,
        "ALT15 segmented CH: multisplit must drop the original \
         (dropped={dropped}, sent={sent}); split/not-acting lines: {split_lines:?}; \
         tape tail: {tape_tail:?}"
    );
}

// ---------------------------------------------------------------------------
// 10g-16ж: ALT15 youtube — TCP-опции в сегментах (live-эквивалент).
//
// LIVE-лента (окно C, NO_INBOUND): fake на TCP-пакетах давал DLOG-дампы,
// но НИКОГДА не логировал rawsend_result — ошибка внутри
// rawsend_payload_segmented глушилась драйвером тихим PASS
// (desync.rs:4013) и обрывала цепочку (multisplit не вызывался).
// UDP-профили (fake_1/fake_6) — rawsend_result=true.
//
// Отличие репро от живого: сегменты ЖИВЫХ пакетов несут TCP timestamp
// опцию (Windows ставит TS на каждый сегмент); репро-пакеты — голый
// 40-байтовый заголовок. Гипотеза: путь сегментации/reconstruct
// падает на dissect с tcp.options.
// ---------------------------------------------------------------------------

/// IPv4/TCP сегмент с TCP timestamp-опцией (NOP NOP TS) — как в живом
/// трафике Windows. Data offset = 8 (32-байтовый TCP-заголовок:
/// 20 база + 12 опций).
#[allow(clippy::too_many_arguments)]
fn v4_tcp_ts(
    sport: u16,
    dport: u16,
    src: [u8; 4],
    dst: [u8; 4],
    flags: u8,
    seq: u32,
    ack: u32,
    payload: &[u8],
) -> Vec<u8> {
    let mut p = vec![0u8; 52 + payload.len()];
    p[0] = 0x45;
    let total = (52 + payload.len()) as u16;
    p[2..4].copy_from_slice(&total.to_be_bytes());
    p[8] = 64;
    p[9] = 6; // IPPROTO_TCP
    p[12..16].copy_from_slice(&src);
    p[16..20].copy_from_slice(&dst);
    p[20..22].copy_from_slice(&sport.to_be_bytes());
    p[22..24].copy_from_slice(&dport.to_be_bytes());
    p[24..28].copy_from_slice(&seq.to_be_bytes());
    p[28..32].copy_from_slice(&ack.to_be_bytes());
    p[32] = 8 << 4; // data offset = 32 байта
    p[33] = flags;
    p[34] = 0xFF; // window (произвольное)
    p[35] = 0xFF;
    // опции: NOP NOP TS(kind=8, len=10, tsecr + tsecr_echo)
    p[40] = 1; // NOP
    p[41] = 1; // NOP
    p[42] = 8; // TCP_KIND_TS
    p[43] = 10;
    p[44..48].copy_from_slice(&12345u32.to_be_bytes()); // tsecr
    p[48..52].copy_from_slice(&0u32.to_be_bytes()); // tsecr_echo
    p[52..].copy_from_slice(payload);
    p
}

/// Прогон ALT15 youtube-цепочки на сегментах С TCP timestamp-опцией
/// (live-эквивалент). Возвращает (dropped, sent, DLOG-лента).
fn run_tcp_ts_with_tape(
    ch: &[u8],
    split_at: usize,
    tokens: Vec<String>,
) -> (u64, usize, Vec<String>) {
    let sink = RecordingDlogSink::new();
    let transport = mock_transport();
    // SYN — без опций (MSS не отслеживается → tcp_mss = DEFAULT_MSS).
    transport.borrow_mut().push_outbound(v4_tcp(
        49152,
        443,
        [192, 0, 2, 1],
        [192, 0, 2, 74],
        TH_SYN,
        1000,
        0,
        &[],
    ));
    // сегмент 1: начало CH + TS-опция
    transport.borrow_mut().push_outbound(v4_tcp_ts(
        49152,
        443,
        [192, 0, 2, 1],
        [192, 0, 2, 74],
        TH_PSH | TH_ACK,
        1001,
        1,
        &ch[..split_at],
    ));
    // сегмент 2: хвост CH + TS-опция (рекорд полный)
    transport.borrow_mut().push_outbound(v4_tcp_ts(
        49152,
        443,
        [192, 0, 2, 1],
        [192, 0, 2, 74],
        TH_PSH | TH_ACK,
        1001 + split_at as u32,
        1,
        &ch[split_at..],
    ));
    let settings = ZapretSettings {
        strategies: vec![ZapretStrategy {
            id: "flowseal-mechanisms".to_owned(),
            source: Some("flowseal@25e5ea9".to_owned()),
            args: tokens,
        }],
        ..Default::default()
    };
    let widened: Rc<RefCell<dyn PacketTransport>> = transport.clone();
    let mut engine = ZapretEngine::build(
        &settings,
        Arc::new(sink.clone()),
        Rc::new(|| 1000u64) as TimerClock,
        Rc::new(|| 50u64) as ConntrackClock,
        SystemTime::UNIX_EPOCH + Duration::from_secs(1000),
        widened,
    )
    .expect("engine build");
    for _ in 0..6 {
        engine.engine_step();
    }
    let stats = engine.stats();
    let tape: Vec<String> = sink.lines().into_iter().map(|(_lvl, _c, m)| m).collect();
    (stats.packets_dropped, transport.borrow().sent.len(), tape)
}

/// РЕПРО 10g-16ж: точная ALT15 youtube-цепочка на TCP-сегментах С
/// timestamp-опцией. Ожидание паритета: fake завершается
/// (rawsend_result=true), multisplit стреляет — оригинал ДРОПИТСЯ.
/// LIVE-факт: fake умирал внутри rawsend (дампы без результата),
/// цепочка обрывалась тихим PASS.
#[test]
fn alt15_youtube_tcp_ts_options_rawsend_must_complete() {
    let (lists, writable) = fixture_dirs("alt15-youtube-tcp-ts");
    let _ = &lists;
    let lua = lua_dir();
    let mut tokens = tcp_profile_tokens(
        &writable,
        &lua,
        &[
            "--name=youtube",
            "--filter-tcp=443",
            "--hostlist-domains=www.youtube.com",
            "--payload=tls_client_hello",
            "--lua-desync=fake:blob=tls_google:repeats=8:tcp_ts=-600000:ip_id=zero",
            "--lua-desync=multisplit:pos=2:seqovl=681:seqovl_pattern=tls_google:ip_id=zero",
            "--new",
        ],
    );
    tokens.push("--debug=1".to_owned());
    // CH ~1960 байт (паритет живого rlen=2017): сегменты 1448 + 512.
    let ch = tls_ch_record_sni_padded(b"www.youtube.com", 1900);
    let (dropped, sent, tape) = run_tcp_ts_with_tape(&ch, 1448, tokens);
    let rawsend_lines: Vec<&str> = tape
        .iter()
        .map(|s| s.as_str())
        .filter(|l| l.contains("rawsend_result") || l.contains("rawsend ERROR"))
        .collect();
    let split_lines: Vec<&str> = tape
        .iter()
        .map(|s| s.as_str())
        .filter(|l| l.contains("split pos") || l.contains("not acting"))
        .collect();
    eprintln!(
        "DIAG: dropped={dropped} sent={sent} tape_len={} rawsend={rawsend_lines:?} split={split_lines:?}",
        tape.len()
    );
    for line in &tape {
        eprintln!("DIAG TAPE | {line}");
    }
    let error_lines: Vec<&&str> = rawsend_lines
        .iter()
        .filter(|l| l.contains("rawsend ERROR"))
        .collect();
    let ok_lines: Vec<&&str> = rawsend_lines
        .iter()
        .filter(|l| l.contains("rawsend_result=true"))
        .collect();
    assert!(
        error_lines.is_empty() && !ok_lines.is_empty(),
        "ALT15 TCP-TS: fake rawsend must complete (result=true, no ERROR); \
         errors: {error_lines:?}; ok: {ok_lines:?}; split lines: {split_lines:?}; \
         dropped={dropped} sent={sent}"
    );
    assert!(
        dropped >= 1,
        "ALT15 TCP-TS: multisplit must drop the original \
         (dropped={dropped}, sent={sent}); rawsend lines: {rawsend_lines:?}; \
         split lines: {split_lines:?}"
    );
}
