//! Oracle fixture replay tests (PROTO-02, P1 срез F: AnyTLS).
//!
//! Закоммиченная байт-фикстура независимого Go-оркла (чистая комната,
//! D-26/D-29/D-47/D-48):
//!
//! * `fixtures/anytls_vectors_mihomo.json` — mihomo `transport/anytls`
//!   @ `af0c8cd6` (тайбрейкер клиентской семантики): padding-схемы +
//!   ЖИВЫЕ writeConn-сессии mihomo на mock-conn (границы записей = TLS-
//!   записи прода), Settings StringMap, два семейства адресов, UoT v2
//!   (запрос + датаграммы), поведенческие наблюдения приёмки
//!   (SYNACK/Heart/Alert/UpdatePaddingScheme/SYN-watcher), spec-кадры.
//!
//! Baseline — anytls-go `fd6167a` (спецификация `docs/protocol.md`;
//! бинарник стенда — тест-инфраструктура, license-статус
//! `no-license-grant-test-infrastructure-only`).
//!
//! Направление проверки — ДВОЙНОЕ на каждый вектор:
//!
//! 1. encode: наш кодек/машина воспроизводит байты mihomo точь-в-точь
//!    (порядок ключей Go-карты недетерминирован — Settings сравниваются
//!    как МНОЖЕСТВО, см. `meta.notes` фикстуры);
//! 2. decode: наш парсер принимает байты mihomo и извлекает те же поля.
//!
//! Поведенческие секции (recv/watcher) — структурная сверка: наблюдения
//! оракла закреплены за документированной семантикой крейта (живые
//! сессионные тесты — `src/session.rs`; интероп — стенд-зонд, фаза D-47).
#![forbid(unsafe_code)]

use std::collections::{BTreeSet, HashMap};
use std::net::{Ipv4Addr, Ipv6Addr};
use std::path::PathBuf;

use aeris_anytls::Rng;
use aeris_anytls::addr::{Address, FamilyScheme, UOT_V2_MAGIC};
use aeris_anytls::padding::{CHECK_MARK, PaddingScheme, WriteState};
use aeris_anytls::wire::{self, Command, Frame, FrameHeader, HEADER_LEN};
use serde::Deserialize;

// ---------------------------------------------------------------------------
// Fixture schema (генератор: anytls_oracle/main.go, чистая комната)
// ---------------------------------------------------------------------------

#[derive(Deserialize)]
struct Meta {
    oracle: String,
    baseline: String,
    #[serde(default)]
    notes: Vec<String>,
}

#[derive(Deserialize)]
struct PktSizeElem {
    kind: String,
    #[serde(default)]
    fixed: i64,
    #[serde(default)]
    range_min: i64,
    #[serde(default)]
    range_max: i64,
    observed: i64,
}

#[derive(Deserialize)]
struct PktSizes {
    pkt: u32,
    elems: Vec<PktSizeElem>,
}

#[derive(Deserialize)]
struct PaddingSchemeVec {
    name: String,
    raw_hex: String,
    stop: u32,
    md5_hex: String,
    pkts: Vec<PktSizes>,
}

#[derive(Deserialize)]
struct WriteConnVec {
    name: String,
    scheme_raw_hex: String,
    client_metadata: String,
    write_data_hex: String,
    combined_len: usize,
    chunk_lengths: Vec<usize>,
    chunks_hex: Vec<String>,
    #[serde(default)]
    exact_chunks_hex: Vec<String>,
    #[serde(default)]
    stop_transition: bool,
}

#[derive(Deserialize)]
struct SettingsVec {
    name: String,
    entries: Vec<[String; 2]>,
    wire_lines: Vec<String>,
    wire_hex: String,
    round_trip: HashMap<String, String>,
}

#[derive(Deserialize)]
struct AddrVec {
    #[serde(rename = "type")]
    kind: String,
    name: String,
    value: String,
    port: u16,
    wire_hex: String,
    scheme: String,
}

#[derive(Deserialize)]
struct UotVec {
    name: String,
    is_connect: bool,
    dest_type: String,
    dest_value: String,
    dest_port: u16,
    request_hex: String,
    datagram_hex: String,
    payload_hex: String,
}

#[derive(Deserialize)]
struct RecvVec {
    name: String,
    observation: String,
    #[serde(default)]
    details: HashMap<String, String>,
}

#[derive(Deserialize)]
struct WatcherVec {
    name: String,
    alive_after: bool,
    wait_seconds: i64,
    observation: String,
}

#[derive(Deserialize)]
struct SpecFrameVec {
    name: String,
    wire_hex: String,
}

#[derive(Deserialize)]
struct Fixtures {
    meta: Meta,
    padding_schemes: Vec<PaddingSchemeVec>,
    writeconn_vectors: Vec<WriteConnVec>,
    settings_vectors: Vec<SettingsVec>,
    addr_vectors: Vec<AddrVec>,
    uot_vectors: Vec<UotVec>,
    recv_vectors: Vec<RecvVec>,
    watcher_vectors: Vec<WatcherVec>,
    spec_frame_vectors: Vec<SpecFrameVec>,
}

fn load() -> Fixtures {
    let path = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("tests")
        .join("fixtures")
        .join("anytls_vectors_mihomo.json");
    let raw =
        std::fs::read_to_string(&path).unwrap_or_else(|e| panic!("read {}: {e}", path.display()));
    serde_json::from_str(&raw).unwrap_or_else(|e| panic!("parse {}: {e}", path.display()))
}

fn hex_decode(hex: &str) -> Vec<u8> {
    let mut out = Vec::with_capacity(hex.len() / 2);
    let bytes = hex.as_bytes();
    let mut i = 0;
    while i < bytes.len() {
        let hi = (bytes[i] as char).to_digit(16).expect("hex digit") as u8;
        let lo = (bytes[i + 1] as char).to_digit(16).expect("hex digit") as u8;
        out.push(hi << 4 | lo);
        i += 2;
    }
    out
}

/// Детерминированный Rng (конвенция ss2022/hy2/tuic; семя не важно —
/// ранговые границы проверяются интервалами, фикс/чек — точно).
struct TestRng(u64);

impl Rng for TestRng {
    fn fill_random(&mut self, buf: &mut [u8]) -> aeris_anytls::Result<()> {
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

/// Посимвольный обход потока кадров (заголовок+данные до самого конца).
fn parse_frames(buf: &[u8]) -> Vec<(Command, u32, Vec<u8>)> {
    let mut out = Vec::new();
    let mut off = 0usize;
    while off + HEADER_LEN <= buf.len() {
        let mut hdr = [0u8; HEADER_LEN];
        hdr.copy_from_slice(&buf[off..off + HEADER_LEN]);
        let h = FrameHeader::parse(&hdr).unwrap_or_else(|e| panic!("frame header @ {off}: {e}"));
        let end = off + HEADER_LEN + h.len as usize;
        assert!(end <= buf.len(), "кадр обрезан @ {off}");
        out.push((h.cmd, h.sid, buf[off + HEADER_LEN..end].to_vec()));
        off = end;
    }
    assert_eq!(off, buf.len(), "хвостовые байты после кадров");
    out
}

/// Ожидаемый набор Settings-ключей writeconn-сессии (наш `start_session`
/// = mihomo `Run()`: `v`, `client`, `padding-md5`).
fn expected_settings_set(metadata: &str, md5: &str) -> BTreeSet<(String, String)> {
    [
        ("v".to_owned(), "2".to_owned()),
        ("client".to_owned(), metadata.to_owned()),
        ("padding-md5".to_owned(), md5.to_owned()),
    ]
    .into_iter()
    .collect()
}

/// Decode-направление: структура кадров НАШЕЙ склейки равна структуре
/// захвата mihomo (кадр в кадр). Settings-данные сравниваются как
/// МНОЖЕСТВО (порядок ключей Go-карты недетерминирован); остальные —
/// байт-точно.
fn assert_same_frame_structure(
    ours: &[(Command, u32, Vec<u8>)],
    oracle: &[(Command, u32, Vec<u8>)],
    name: &str,
) {
    assert_eq!(ours.len(), oracle.len(), "{name}: число кадров");
    for (i, (o, g)) in ours.iter().zip(oracle).enumerate() {
        assert_eq!(o.0, g.0, "{name}: кадр {i} cmd");
        assert_eq!(o.1, g.1, "{name}: кадр {i} sid");
        if o.0 == Command::Settings {
            let so: BTreeSet<(String, String)> = wire::decode_settings(&o.2).into_iter().collect();
            let sg: BTreeSet<(String, String)> = wire::decode_settings(&g.2).into_iter().collect();
            assert_eq!(so, sg, "{name}: кадр {i} settings");
        } else {
            assert_eq!(o.2, g.2, "{name}: кадр {i} данные");
        }
    }
}

/// Склейка захваченных чанков mihomo (из фикстуры).
fn oracle_combined(v: &WriteConnVec) -> Vec<u8> {
    v.chunks_hex.iter().flat_map(|h| hex_decode(h)).collect()
}

// ---------------------------------------------------------------------------
// Fixture sanity
// ---------------------------------------------------------------------------

#[test]
fn fixture_sizes() {
    let f = load();
    assert_eq!(f.padding_schemes.len(), 5);
    assert_eq!(f.writeconn_vectors.len(), 4);
    assert_eq!(f.settings_vectors.len(), 3);
    assert_eq!(f.addr_vectors.len(), 10);
    assert_eq!(f.uot_vectors.len(), 3);
    assert_eq!(f.recv_vectors.len(), 4);
    assert_eq!(f.watcher_vectors.len(), 2);
    assert_eq!(f.spec_frame_vectors.len(), 14);
    assert!(
        f.meta.oracle.contains("mihomo"),
        "oracle: {}",
        f.meta.oracle
    );
    assert!(f.meta.oracle.contains("af0c8cd6"), "ревизия mihomo");
    assert!(
        f.meta.baseline.contains("anytls-go"),
        "baseline: {}",
        f.meta.baseline
    );
    assert!(f.meta.baseline.contains("fd6167a"), "ревизия anytls-go");
    assert!(
        !f.meta.notes.is_empty(),
        "фикстура обязана документировать ограничения"
    );
}

// ---------------------------------------------------------------------------
// Padding-схемы
// ---------------------------------------------------------------------------

#[test]
fn padding_schemes_replay() {
    let f = load();
    for v in &f.padding_schemes {
        let raw = hex_decode(&v.raw_hex);
        let s = PaddingScheme::parse(&raw).unwrap_or_else(|e| panic!("{}: {e}", v.name));
        assert_eq!(s.stop(), v.stop, "{}: stop", v.name);
        assert_eq!(s.md5_hex(), v.md5_hex, "{}: md5", v.name);
        let mut rng = TestRng(42);
        for pk in &v.pkts {
            let sizes = s
                .record_payload_sizes(pk.pkt, &mut rng)
                .unwrap_or_else(|e| panic!("{} pkt={}: {e}", v.name, pk.pkt));
            assert_eq!(
                sizes.len(),
                pk.elems.len(),
                "{} pkt={}: число элементов",
                v.name,
                pk.pkt
            );
            for (got, elem) in sizes.iter().zip(&pk.elems) {
                match elem.kind.as_str() {
                    "fixed" => {
                        assert_eq!(*got, elem.fixed, "{} pkt={}: фикс", v.name, pk.pkt);
                        assert_eq!(*got, elem.observed);
                    }
                    "check" => {
                        assert_eq!(*got, CHECK_MARK, "{} pkt={}: чек", v.name, pk.pkt);
                        assert_eq!(*got, elem.observed);
                    }
                    "range" => {
                        assert!(
                            (elem.range_min..elem.range_max).contains(got),
                            "{} pkt={}: {} вне [{},{})",
                            v.name,
                            pk.pkt,
                            got,
                            elem.range_min,
                            elem.range_max
                        );
                    }
                    other => panic!("неизвестный kind: {other:?}"),
                }
            }
        }
        // Пакет БЕЗ записи в схеме — пустой план (наблюдение оракла:
        // `pkts` содержит только ключи схемы).
        let absent = v.pkts.iter().map(|p| p.pkt).collect::<BTreeSet<u32>>();
        for pkt in [v.stop + 1, 99] {
            if !absent.contains(&pkt) {
                assert!(
                    s.record_payload_sizes(pkt, &mut rng).unwrap().is_empty(),
                    "{} pkt={pkt}: план без записи должен быть пуст",
                    v.name
                );
            }
        }
    }
}

// ---------------------------------------------------------------------------
// writeConn: ЖИВЫЕ сессии mihomo на mock-conn (границы записей)
// ---------------------------------------------------------------------------

#[test]
fn writeconn_vectors_replay() {
    let f = load();
    for v in &f.writeconn_vectors {
        let scheme_raw = hex_decode(&v.scheme_raw_hex);
        let scheme = PaddingScheme::parse(&scheme_raw).expect("схема фикстуры валидна");
        let md5 = scheme.md5_hex().to_owned();
        let expected_entries = expected_settings_set(&v.client_metadata, &md5);

        // Кадры нашей кодировкой (те же значения, что подала mihomo-сессия:
        // Run() → Settings; OpenStream() → SYN sid=1; Stream.Write(data) →
        // PSH sid=1).
        let mut settings_frame = Vec::new();
        Frame {
            cmd: Command::Settings,
            sid: 0,
            data: wire::encode_settings(&[
                ("v", "2"),
                ("client", &v.client_metadata),
                ("padding-md5", &md5),
            ]),
        }
        .encode(&mut settings_frame)
        .expect("settings frame");
        let mut syn_frame = Vec::new();
        Frame::new(Command::Syn, 1)
            .encode(&mut syn_frame)
            .expect("syn frame");

        let mut ws = WriteState::new();
        let mut rng = TestRng(7);
        // Пакет 1 буферизуется (mihomo: Settings+SYN → буфер).
        assert!(
            ws.write_conn(&settings_frame, &scheme, &mut rng)
                .unwrap()
                .is_none(),
            "{}: settings в буфер",
            v.name
        );
        assert!(
            ws.write_conn(&syn_frame, &scheme, &mut rng)
                .unwrap()
                .is_none(),
            "{}: syn в буфер",
            v.name
        );
        // mihomo OpenStream: buffering=false СРАЗУ после SYN.
        ws.set_buffering(false);

        let data = hex_decode(&v.write_data_hex);
        let chunks = match v.name.as_str() {
            "psh_fragmentation" => {
                // Контракт фикстуры (meta.notes): 0x20000 байт, паттерн
                // byte(i & 0xFF); ВСЕ PSH-кадры ОДНИМ writeConn.
                let big: Vec<u8> = (0..0x20000u32).map(|i| (i & 0xFF) as u8).collect();
                let mut input = Vec::new();
                for chunk in big.chunks(wire::MAX_FRAME_DATA_LEN) {
                    Frame {
                        cmd: Command::Push,
                        sid: 1,
                        data: chunk.to_vec(),
                    }
                    .encode(&mut input)
                    .expect("psh frame");
                }
                let chunks = ws
                    .write_conn(&input, &scheme, &mut rng)
                    .unwrap()
                    .expect("чанки после сброса буфера");
                // 1. Длины записей — точь-в-точь.
                let lengths: Vec<usize> = chunks.iter().map(|c| c.len()).collect();
                assert_eq!(lengths, v.chunk_lengths, "{}: длины записей", v.name);
                // 2. Склейка: кадры + payload байт-точно.
                let combined: Vec<u8> = chunks.concat();
                assert_eq!(combined.len(), v.combined_len, "{}: combined", v.name);
                let frames = parse_frames(&combined);
                assert_eq!(frames.len(), 5, "{}: число кадров", v.name);
                // Decode-направление: захват mihomo — та же структура.
                assert_same_frame_structure(&frames, &parse_frames(&oracle_combined(v)), &v.name);
                assert_eq!(frames[0].0, Command::Settings);
                assert_eq!(frames[0].1, 0);
                let got: BTreeSet<(String, String)> =
                    wire::decode_settings(&frames[0].2).into_iter().collect();
                assert_eq!(got, expected_entries, "{}: settings", v.name);
                assert_eq!(frames[1], (Command::Syn, 1, Vec::new()), "{}: syn", v.name);
                let mut off = 0usize;
                for (fi, chunk) in big.chunks(wire::MAX_FRAME_DATA_LEN).enumerate() {
                    assert_eq!(frames[2 + fi].0, Command::Push, "{}: psh #{fi}", v.name);
                    assert_eq!(frames[2 + fi].1, 1, "{}: psh sid #{fi}", v.name);
                    assert_eq!(
                        frames[2 + fi].2,
                        chunk.to_vec(),
                        "{}: psh payload #{fi}",
                        v.name
                    );
                    off += chunk.len();
                }
                assert_eq!(off, big.len());
                chunks
            }
            "direct_after_stop" => {
                // Первый write: буфер + PSH(data1) одним writeConn.
                let data1 = data.clone();
                let mut psh1 = Vec::new();
                Frame {
                    cmd: Command::Push,
                    sid: 1,
                    data: data1.clone(),
                }
                .encode(&mut psh1)
                .expect("psh1");
                let chunks = ws
                    .write_conn(&psh1, &scheme, &mut rng)
                    .unwrap()
                    .expect("чанки после сброса буфера");
                // data2 — из байтов оракла (кадр PSH sid=1).
                assert_eq!(v.exact_chunks_hex.len(), 1, "{}: exact", v.name);
                let exact = hex_decode(&v.exact_chunks_hex[0]);
                let exact_frames = parse_frames(&exact);
                assert_eq!(exact_frames.len(), 1, "{}: exact кадр", v.name);
                assert_eq!(exact_frames[0].0, Command::Push, "{}: exact cmd", v.name);
                assert_eq!(exact_frames[0].1, 1, "{}: exact sid", v.name);
                let data2 = exact_frames[0].2.clone();
                // Второй write: ПРЯМАЯ запись зафреймрованного кадра
                // (pkt >= stop → send_padding=false, односторонний переход).
                let mut psh2 = Vec::new();
                Frame {
                    cmd: Command::Push,
                    sid: 1,
                    data: data2.clone(),
                }
                .encode(&mut psh2)
                .expect("psh2");
                let chunks2 = ws
                    .write_conn(&psh2, &scheme, &mut rng)
                    .unwrap()
                    .expect("второй writeConn");
                assert_eq!(chunks2.len(), 1, "{}: один чанк", v.name);
                // Байт-точная совпадение с захватом mihomo.
                assert_eq!(chunks2[0], exact, "{}: прямая запись после stop", v.name);
                assert!(v.stop_transition, "{}: stop_transition", v.name);
                // Проверка структуры первого чанка (буфер+кадры).
                let combined: Vec<u8> = chunks.concat();
                assert_eq!(combined.len(), v.chunk_lengths[0], "{}: чанк 0", v.name);
                // Сумма длин всех записей = combined_len фикстуры.
                assert_eq!(
                    v.chunk_lengths.iter().sum::<usize>(),
                    v.combined_len,
                    "{}: сумма длин",
                    v.name
                );
                let frames = parse_frames(&combined);
                assert_eq!(frames.len(), 3, "{}: кадры чанка 0", v.name);
                assert_eq!(frames[0].0, Command::Settings);
                let got: BTreeSet<(String, String)> =
                    wire::decode_settings(&frames[0].2).into_iter().collect();
                assert_eq!(got, expected_entries, "{}: settings", v.name);
                assert_eq!(frames[1], (Command::Syn, 1, Vec::new()), "{}: syn", v.name);
                assert_eq!(
                    frames[2],
                    (Command::Push, 1, data1),
                    "{}: psh(data1)",
                    v.name
                );
                // Decode-направление: обе склейки (наши + захват) — та же
                // структура кадров (4 кадра: Settings+SYN+PSH(data1)+PSH(data2)).
                let mut our_all = chunks.concat();
                our_all.extend_from_slice(&chunks2.concat());
                assert_same_frame_structure(
                    &parse_frames(&our_all),
                    &parse_frames(&oracle_combined(v)),
                    &v.name,
                );
                // Сумма длин всех записей (оба write).
                let all_lengths: Vec<usize> = chunks
                    .iter()
                    .chain(chunks2.iter())
                    .map(|c| c.len())
                    .collect();
                assert_eq!(all_lengths, v.chunk_lengths, "{}: длины", v.name);
                // Возврат: чанки первого write для внешней сверки.
                chunks
            }
            _ => {
                // packet1_fixed_20 / packet1_waste_tail: один writeConn.
                let mut psh = Vec::new();
                Frame {
                    cmd: Command::Push,
                    sid: 1,
                    data: data.clone(),
                }
                .encode(&mut psh)
                .expect("psh");
                let chunks = ws
                    .write_conn(&psh, &scheme, &mut rng)
                    .unwrap()
                    .expect("чанки после сброса буфера");
                // 1. Длины записей — точь-в-точь (план схемы).
                let lengths: Vec<usize> = chunks.iter().map(|c| c.len()).collect();
                assert_eq!(lengths, v.chunk_lengths, "{}: длины записей", v.name);
                // 2. Склейка: Settings(множество) + SYN + PSH(data).
                let combined: Vec<u8> = chunks.concat();
                assert_eq!(combined.len(), v.combined_len, "{}: combined", v.name);
                let frames = parse_frames(&combined);
                assert_eq!(frames.len(), 3, "{}: число кадров", v.name);
                assert_eq!(frames[0].0, Command::Settings, "{}: settings cmd", v.name);
                assert_eq!(frames[0].1, 0, "{}: settings sid", v.name);
                let got: BTreeSet<(String, String)> =
                    wire::decode_settings(&frames[0].2).into_iter().collect();
                assert_eq!(got, expected_entries, "{}: settings", v.name);
                assert_eq!(frames[1], (Command::Syn, 1, Vec::new()), "{}: syn", v.name);
                assert_eq!(frames[2], (Command::Push, 1, data), "{}: psh", v.name);
                // Decode-направление: захват mihomo — та же структура.
                assert_same_frame_structure(&frames, &parse_frames(&oracle_combined(v)), &v.name);
                chunks
            }
        };
        // Чанки непусты (буфер сброшен реальным write).
        assert!(!chunks.is_empty(), "{}: чанки", v.name);
    }
}

// ---------------------------------------------------------------------------
// Settings StringMap
// ---------------------------------------------------------------------------

#[test]
fn settings_vectors_replay() {
    let f = load();
    for v in &f.settings_vectors {
        let entries: Vec<(&str, &str)> = v
            .entries
            .iter()
            .map(|e| (e[0].as_str(), e[1].as_str()))
            .collect();
        let expected: BTreeSet<(String, String)> = v
            .round_trip
            .iter()
            .map(|(k, val)| (k.clone(), val.clone()))
            .collect();
        // 1. encode: наше кодирование парсится в тот же набор.
        let ours = wire::encode_settings(&entries);
        let parsed: BTreeSet<(String, String)> = wire::decode_settings(&ours).into_iter().collect();
        assert_eq!(parsed, expected, "{}: roundtrip", v.name);
        // 2. Строки wire mihomo — тот же набор (порядок Go-карты случаен).
        let mut ours_lines: Vec<String> = String::from_utf8_lossy(&ours)
            .split('\n')
            .map(str::to_owned)
            .collect();
        ours_lines.sort();
        let mut oracle_lines = v.wire_lines.clone();
        oracle_lines.sort();
        assert_eq!(ours_lines, oracle_lines, "{}: строки wire", v.name);
        // 3. decode: наш парсер принимает ЗАХваченный порядок mihomo.
        let oracle_parsed: BTreeSet<(String, String)> =
            wire::decode_settings(&hex_decode(&v.wire_hex))
                .into_iter()
                .collect();
        assert_eq!(oracle_parsed, expected, "{}: decode wire mihomo", v.name);
    }
}

// ---------------------------------------------------------------------------
// Адреса (два семейства)
// ---------------------------------------------------------------------------

#[test]
fn addr_vectors_replay() {
    let f = load();
    for v in &f.addr_vectors {
        let addr = match v.kind.as_str() {
            "ipv4" => Address::ipv4(
                v.value.parse::<Ipv4Addr>().expect("IPv4 фикстуры").octets(),
                v.port,
            ),
            "ipv6" => Address::ipv6(
                v.value.parse::<Ipv6Addr>().expect("IPv6 фикстуры").octets(),
                v.port,
            ),
            "fqdn" => Address::domain(v.value.as_bytes().to_vec(), v.port)
                .expect("домен фикстуры ≤ 255 байт"),
            other => panic!("неизвестный тип адреса: {other:?}"),
        };
        let scheme = match v.scheme.as_str() {
            "socksaddr" => FamilyScheme::Socksaddr,
            "uot" => FamilyScheme::Uot,
            other => panic!("неизвестная схема: {other:?}"),
        };
        // 1. encode: байт-точная совпадение с SocksaddrSerializer/AddrParser.
        let ours = addr.to_bytes(scheme).expect("encode адреса");
        let wire = hex_decode(&v.wire_hex);
        assert_eq!(ours, wire, "{}: encode", v.name);
        // 2. decode: наш парсер извлекает тот же адрес.
        let (decoded, n) = Address::decode(&wire, scheme).expect("decode адреса");
        assert_eq!(n, wire.len(), "{}: consume", v.name);
        assert_eq!(decoded, addr, "{}: decode", v.name);
    }
}

// ---------------------------------------------------------------------------
// UoT v2: запрос + датаграммы
// ---------------------------------------------------------------------------

#[test]
fn uot_vectors_replay() {
    let f = load();
    for v in &f.uot_vectors {
        let dest = match v.dest_type.as_str() {
            "fqdn" => Address::domain(v.dest_value.as_bytes().to_vec(), v.dest_port)
                .expect("домен фикстуры"),
            "ipv4" => {
                // dest_value содержит host:port (семантика UDPAddr().String()).
                let host = v
                    .dest_value
                    .strip_suffix(&format!(":{}", v.dest_port))
                    .unwrap_or(&v.dest_value);
                Address::ipv4(
                    host.parse::<Ipv4Addr>().expect("IPv4 фикстуры").octets(),
                    v.dest_port,
                )
            }
            other => panic!("неизвестный тип назначения: {other:?}"),
        };
        // 1. Запрос: IsConnect(1B) + Socksaddr(dest) — uot.EncodeRequest.
        let mut request = vec![u8::from(v.is_connect)];
        request.extend_from_slice(&dest.to_bytes(FamilyScheme::Socksaddr).expect("адрес"));
        assert_eq!(request, hex_decode(&v.request_hex), "{}: request", v.name);
        // 2. Кодек адреса датаграммы (AddrParser) — префикс.
        let addr_bytes = dest.to_bytes(FamilyScheme::Uot).expect("адрес uot");
        let dg = hex_decode(&v.datagram_hex);
        assert!(dg.starts_with(&addr_bytes), "{}: адрес датаграммы", v.name);
        // 3. Полная фрейм-схема датаграммы — только IsConnect=false
        //    (семантика mihomo-адаптера; при true адрес НЕ пишется —
        //    контракты покрыты юнит-тестами uot.rs).
        if !v.is_connect {
            let payload = hex_decode(&v.payload_hex);
            let mut expect = addr_bytes;
            expect.extend_from_slice(&(payload.len() as u16).to_be_bytes());
            expect.extend_from_slice(&payload);
            assert_eq!(dg, expect, "{}: datagram", v.name);
        }
    }
}

// ---------------------------------------------------------------------------
// Магический UoT-адрес (назначение стрима)
// ---------------------------------------------------------------------------

#[test]
fn uot_magic_stream_destination() {
    let f = load();
    let magic = f
        .addr_vectors
        .iter()
        .find(|v| v.name == "uot_magic")
        .expect("вектор магического адреса");
    assert_eq!(magic.value, UOT_V2_MAGIC);
    assert_eq!(magic.port, 0);
    // Наш конструктор назначения = байты оракла.
    let dest = aeris_anytls::addr::uot_request_destination();
    assert_eq!(
        dest.to_bytes(FamilyScheme::Socksaddr).unwrap(),
        hex_decode(&magic.wire_hex)
    );
}

// ---------------------------------------------------------------------------
// Поведенческие наблюдения (структурная сверка с семантикой крейта)
// ---------------------------------------------------------------------------

#[test]
fn recv_observations_match_crate_semantics() {
    let f = load();
    let names: Vec<&str> = f.recv_vectors.iter().map(|v| v.name.as_str()).collect();
    assert_eq!(
        names,
        vec![
            "synack_error_stream",
            "heart_request_response",
            "alert_closes_session",
            "update_padding_scheme",
        ],
        "состав recv-наблюдений"
    );
    for v in &f.recv_vectors {
        match v.name.as_str() {
            // SYNACK с текстом → ошибка стрима "remote: <текст>" + FIN.
            "synack_error_stream" => {
                assert_eq!(v.observation, "stream_read_error");
                assert_eq!(
                    v.details.get("error_contains").map(String::as_str),
                    Some("remote: dial failed")
                );
            }
            // HeartRequest → HeartResponse тем же sid (клиент НЕ
            // инициирует heartbeat — mihomo).
            "heart_request_response" => {
                assert_eq!(v.observation, "heart_response_same_sid");
                assert_eq!(v.details.get("sid").map(String::as_str), Some("5"));
            }
            // Alert → закрытие сессии.
            "alert_closes_session" => {
                assert_eq!(v.observation, "session_closed");
            }
            // UpdatePaddingScheme → замена фабрики (md5 новой схемы).
            "update_padding_scheme" => {
                assert_eq!(v.observation, "factory_replaced");
                assert!(v.details.contains_key("new_md5"));
            }
            other => panic!("неизвестное наблюдение: {other:?}"),
        }
    }
}

#[test]
fn watcher_observations_match_crate_constants() {
    let f = load();
    // Таймаут SYN-watcher = константа крейта (наблюдение оракла: 3s).
    for v in &f.watcher_vectors {
        assert_eq!(
            v.wait_seconds as u64,
            aeris_anytls::SYN_WATCHER_TIMEOUT.as_secs(),
            "{}: wait",
            v.name
        );
    }
    let cancel = f
        .watcher_vectors
        .iter()
        .find(|v| v.name == "synack_cancels_watcher")
        .expect("вектор отмены");
    assert!(cancel.alive_after, "SYNACK снимает watcher — сессия жива");
    assert!(
        cancel.observation.contains("жива"),
        "{}: {}",
        cancel.name,
        cancel.observation
    );
    let timeout = f
        .watcher_vectors
        .iter()
        .find(|v| v.name == "watcher_timeout_closes_session")
        .expect("вектор таймаута");
    assert!(!timeout.alive_after, "таймаут watcher — сессия закрыта");
    assert!(
        timeout.observation.contains("закрыта"),
        "{}: {}",
        timeout.name,
        timeout.observation
    );
}

// ---------------------------------------------------------------------------
// Spec-кадры (layout заголовка + таблица команд)
// ---------------------------------------------------------------------------

#[test]
fn spec_frame_vectors_replay() {
    let f = load();
    for v in &f.spec_frame_vectors {
        let wire = hex_decode(&v.wire_hex);
        assert!(wire.len() >= HEADER_LEN, "{}: длина", v.name);
        let mut hdr = [0u8; HEADER_LEN];
        hdr.copy_from_slice(&wire[..HEADER_LEN]);
        let h = FrameHeader::parse(&hdr).unwrap_or_else(|e| panic!("{}: {e}", v.name));
        // 1. Длина кадра = остаток буфера.
        assert_eq!(
            h.len as usize,
            wire.len() - HEADER_LEN,
            "{}: dataLen",
            v.name
        );
        // 2. Байт команды = наша таблица.
        assert_eq!(h.cmd.as_u8(), wire[0], "{}: cmd byte", v.name);
        // 3. Полный кадр пере-кодируется байт-точно (заголовок BE + данные).
        let frame = Frame {
            cmd: h.cmd,
            sid: h.sid,
            data: wire[HEADER_LEN..].to_vec(),
        };
        assert_eq!(frame.to_bytes().unwrap(), wire, "{}: полный кадр", v.name);
    }
}
