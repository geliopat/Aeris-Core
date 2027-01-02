#![cfg(windows)]
//! 10g-15: ПОСТРАТЕГИЧЕСКАЯ живая матрица — каждая BAT-стратегия
//! закреплённого корпуса прогоняется ИЗОЛИРОВАННО (методика
//! zapret2-gui auto-tune, ревизия `351bff4b…`: `probe_strategy` /
//! `probe_strategy_screen`, commands.rs:717/:818 — старт движка на
//! ОДНОЙ стратегии, пауза-устойчивость, пробы, изоляция ошибок:
//! «one broken strategy cannot hide the others»).
//!
//! ## Корпус
//!
//! 45 стратегии (фикстура
//! `aeris-dpi/tests/fixtures/strategy-corpus.json` — провенанс в
//! `_provenance` фикстуры. 10g-16г (решение владельца): в корпусе
//! ТОЛЬКО стратегии из zapret2-gui — Flowseal `25e5ea9` 5 встроенных
//! BAT (ALT/ALT11/General/FAKE TLS AUTO/Simple Fake; остальные 19
//! Flowseal-вариантов удалены — в gui отсутствуют) + z2gui
//! `351bff4` kinlay0 26 BAT + z2gui `351bff4` Lua 14 (транскрипция
//! `Supervisor::build_lua_preset_args` FULL-режим,
//! supervisor.rs:3135-3575 + обвязка --lua-init :2950-2995;
//! D-47/DEPENDENCY-POLICY rule 7 — инфраструктура совместимости,
//! НЕ продуктовый граф). Lua-строки: 13 обнаруживаемых скриптов
//! `discover_strategies` (INTERNAL_LUA_SCRIPTS исключены:
//! auto/lib/obfs/pcap/tests) + синтез `prism-ws` (кандидат авто-тюна,
//! AutoTuneModal.tsx:59); `zapret2-ru-ultimate` исключён (тот же
//! скрипт antidpi, иная ветка resolve_args).
//!
//! ## Метод (на каждый прогон)
//!
//! 1. рерайт токенов стратегии: `lists\X` → каталог списков окружения,
//!    `--lua-init=@lua\X` → каталог Lua-фикстур, `*-user.txt`-токены
//!    ДРОПАЮТСЯ (прецедент основного харнесса — в закреплённом репо
//!    их нет), `--writable` добавляется; `--blob=`-CLI-спеки ДРОПАЮТСЯ
//!    (РАЗВОРОТ ХАРНЕССА, не движка: движок с 10g-6в грузит
//!    blob-контент нативно; дроп сохраняется до решения по сырому
//!    прогону), вместо них подключается `blobs.lua` (глобалы из
//!    writable; тот же разворот у основного харнесса), а ссылки
//!    десинхры маппятся на глобалы `blobs.lua` (discord_udp→
//!    ACTIVE_DISCORD, game_udp→ACTIVE_GAME — ТЕ ЖЕ байты, другие имена);
//! 2. HARNESS-КОНФИГУРАЦИЯ (отклонение задокументировано): к потоку
//!    добавляются `--wf-udp-in=53` + `--ipcache-hostname=1` +
//!    профиль `DnsFeed` (хостнейм-фид — без него hostlist-стратегии
//!    не матчатся: dp_find требует хостнейм; тот же разворот, что у
//!    основного харнесса 10g-10); DnsFeed десинхр-действий не несёт
//!    (пакет проходит неизменным) и стоит ПОСЛЕ профилей стратегии
//!    (порядок матчинга не меняется);
//! 3. старт рантайма (свой WinDivert-захват — у каждой стратегии
//!    свои wf-параметры) → пауза 1 с (дисциплина z2gui: фильтр и
//!    conntrack должны устояться, иначе ложный результат) → ТЁПЛЫЕ
//!    пробы (10g-15в: до 3 попыток на цель, интервал 1.5 с — первая
//!    сеет DNS-фид/ipcache, техники «первое соединение» чинят
//!    повторное; досрочный выход при неблокирующем статусе)
//!    (YouTube + Discord Gateway + Discord Voice — тот же набор,
//!    что у финалов z2gui) → счётчики атрибуции движка → стоп;
//! 4. изоляция: ошибка старта/построения — строка матрицы с причиной,
//!    цикл продолжается.
//!
//! ## Критерий (требование владельца)
//!
//! «каждый профиль в запрете должен работать, даже если на моем ISP
//! не работает» — два столбца:
//! - МЕХАНИЗМ (ISP-независимый): `fires > 0` — техника применилась
//!   (атрибуция 10g-14б); `fires = 0` — ДОКАЗАТЕЛЬСТВА НЕТ (стратегия
//!   не сматчилась ИЛИ трафик проб не дошёл до техники — честно
//!   фиксируется, не трактуется);
//! - ISP-результат: статусы проб (честный факт провайдера, не провал
//!   теста).
//!
//! ## Env-гейты (дисциплина 10d — skip, НИКОГДА паника)
//!
//! - `AERIS_ZAPRET_STRATEGY_MATRIX` — мастер-гейт;
//! - `AERIS_WINDIVERT_DLL` — путь к официальному WinDivert.dll;
//! - `AERIS_ZAPRET_UNBLOCK_LISTS` — каталог Flowseal `lists\`
//!   (та же переменная, что у основного харнесса);
//! - `AERIS_ZAPRET_MATRIX_ONLY` — подстрока фильтра (идент/файл) —
//!   частичные перезапуски;
//! - `AERIS_ZAPRET_PROBE_DNS` — DNS проб (деф. `8.8.8.8:53`).
//! - `AERIS_ZAPRET_MATRIX_DEBUG` — 10g-16д (диагностика паритета):
//!   значение уходит в токен `--debug=` как есть (`@путь`/`syslog`/`0`/`1`);
//!   голый путь нормализуется в `@путь`. WHY: пер-пакетная DLOG-лента
//!   (детект payload, позиции сплита, результат rawsend, дропы без
//!   атрибуции) — доказательства эффекта техник, которого счётчики
//!   fires/mod не несут (разбор 10g-16д: mod=0 НОРМАЛЕН для
//!   drop-стратегий, честный сигнал — fragments_sent + DLOG).
//! - `AERIS_ZAPRET_MATRIX_RAW` — 10g-6в RAW-режим (сырая мерка
//!   владельца): токены стратегии уходят в движок КАК ЕСТЬ — без
//!   рерайта (ни DNS-фид, ни дроп `--blob=`/`*-user.txt`, ни маппинг
//!   имён блобов, ни подмена путей `lists\`/`lua\`); харнесс-окружение
//!   (фикстуры lists/lua/writable) НЕ подключается. WHY: критерий
//!   владельца — «стратегии работают КАК ЕСТЬ» (продуктовая форма),
//!   автоарбитр (пробы) не отражает действительность; вердикт — лишь
//!   ручная браузер-мерка (комбинация с HOLD_SECS). Относительные
//!   пути токенов резолвит движок от RAW_CWD (пути движка
//!   cwd-относительны: lua-скрипты/fs, блобы/Path::new, списки/
//!   canonicalize).
//! - `AERIS_ZAPRET_MATRIX_RAW_CWD` — каталог, который становится cwd
//!   процесса в RAW-режиме (ОБЯЗАТЕЛЕН). В RAW к потоку добавляется
//!   `--writable=<RAW_CWD>` — НЕ рерайт токенов: наш движок
//!   изолирует Lua io в writable-каталоге (дивергенция 16 — у рефа
//!   изоляции нет), без этого io.open в blobs.lua/техниках падает
//!   100%; токены стратегии при этом не трогаются.
//! - `AERIS_ZAPRET_MATRIX_RAW_TOKENS` — файл токенов (один токен на
//!   строку; пустые строки пропускааются) ЗАМЕСТО токенов корпусной
//!   стратегии — источник: GUI-рендер/сырой BAT; идент = ONLY-значение
//!   (или имя файла). Без файла RAW берёт токены выбранной корпусной
//!   стратегии как есть.
//!
//! ## Run (ELEVATED; ~10-25 мин на полный корпус)
//!
//!   $env:AERIS_ZAPRET_STRATEGY_MATRIX = "1"
//!   $env:AERIS_WINDIVERT_DLL = "C:\path\to\WinDivert.dll"
//!   $env:AERIS_ZAPRET_UNBLOCK_LISTS = "C:\path\to\flowseal-dir"
//!   cargo test -p aeris-core --test strategy_matrix_live_gates -- --nocapture

use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::time::Duration;

use aeris_core::zapret_outbound::{ZapretSettings, ZapretStrategy};
use aeris_core::zapret_probe::DirectProbeTransport;
use aeris_core::zapret_runtime::{ZapretRuntime, ZapretRuntimeError, ZapretStart};
use aeris_dpi::args::StrategySet;
use aeris_dpi::lua_runtime::RecordingDlogSink;
use aeris_dpi::probe::{
    ProbeKind, ProbeOutcome, ProbeRequest, ProbeTarget, ProbeTransport, classify, defaults,
};
use aeris_windivert::{WinDivertError, WinDivertLibrary};

// ---------------------------------------------------------------------------
// the corpus (the same fixtures the Level-1 parse gate pins)
// ---------------------------------------------------------------------------

/// One corpus strategy (manual `serde_json::Value` walk — serde is NOT
/// a direct aeris-core dependency; the corpus shape stays pinned by
/// the Level-1 gate's own consts).
struct CorpusStrategy {
    file: String,
    ident: String,
    tokens: Vec<String>,
}

fn corpus_path() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("..")
        .join("aeris-dpi")
        .join("tests")
        .join("fixtures")
        .join("strategy-corpus.json")
}

fn load_corpus(path: &Path) -> Vec<CorpusStrategy> {
    let text = std::fs::read_to_string(path).unwrap_or_else(|e| {
        panic!(
            "the strategy corpus fixture must exist: {}: {e}",
            path.display()
        )
    });
    let root: serde_json::Value =
        serde_json::from_str(&text).expect("the corpus fixture must parse");
    let strategies = root["strategies"].as_array().expect("strategies array");
    strategies
        .iter()
        .map(|entry| CorpusStrategy {
            file: entry["file"].as_str().expect("file").to_owned(),
            ident: entry["ident"].as_str().expect("ident").to_owned(),
            tokens: entry["tokens"]
                .as_array()
                .expect("tokens array")
                .iter()
                .map(|t| t.as_str().expect("token string").to_owned())
                .collect(),
        })
        .collect()
}

/// 10g-6в (RAW-режим): файл токенов — ОДИН токен на строку; хвостовые
/// пробелы/`\r` срезаются, пустые строки пропускаются. WHY: источник
/// вне корпуса (GUI-рендер, сырой BAT) — токены идут в движок КАК ЕСТЬ,
/// харнесс их не переписывает.
fn load_raw_tokens(path: &Path) -> Result<Vec<String>, String> {
    let text = std::fs::read_to_string(path)
        .map_err(|e| format!("не читается ({}): {e}", path.display()))?;
    Ok(text
        .lines()
        .map(str::trim_end)
        .filter(|line| !line.is_empty())
        .map(str::to_owned)
        .collect())
}

// ---------------------------------------------------------------------------
// the environment gates (the house pattern — skip, never panic)
// ---------------------------------------------------------------------------

fn library() -> Option<WinDivertLibrary> {
    let path = std::env::var_os("AERIS_WINDIVERT_DLL")?;
    let path = PathBuf::from(path);
    if !path.exists() {
        eprintln!(
            "skip: AERIS_WINDIVERT_DLL points at a missing file: {}",
            path.display()
        );
        return None;
    }
    match WinDivertLibrary::load_from(&path) {
        Ok(library) => Some(library),
        Err(err) => {
            eprintln!("skip: WinDivert.dll load failed: {err}");
            None
        }
    }
}

fn lists_dir() -> Option<PathBuf> {
    let dir = std::env::var_os("AERIS_ZAPRET_UNBLOCK_LISTS")?;
    let dir = PathBuf::from(dir);
    if !dir.join("lists").join("list-google.txt").exists() {
        eprintln!(
            "skip: AERIS_ZAPRET_UNBLOCK_LISTS lacks lists\\list-google.txt: {}",
            dir.display()
        );
        return None;
    }
    if !dir.join("lists").join("ipset-all.txt").exists() {
        eprintln!(
            "skip: AERIS_ZAPRET_UNBLOCK_LISTS lacks lists\\ipset-all.txt: {}",
            dir.display()
        );
        return None;
    }
    Some(dir)
}

fn lua_dir() -> PathBuf {
    // 10g-16е (диагностика паритета): AERIS_ZAPRET_MATRIX_LUA_DIR — оверрайд
    // каталога Lua (референс-гипотеза «старая lua GUI работает, новая
    // фикстура — нет»). Каталог должен нести весь набор --lua-init корпуса
    // (zapret-lib/antidpi/auto/blobs); несуществующий путь → тихий фолбэк.
    if let Ok(dir) = std::env::var("AERIS_ZAPRET_MATRIX_LUA_DIR") {
        let p = PathBuf::from(dir);
        if p.is_dir() {
            return p;
        }
    }
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("..")
        .join("aeris-dpi")
        .join("tests")
        .join("fixtures")
        .join("zapret-lua")
}

/// The blob names (the main-harness precedent — the real content
/// where the env dir carries it, synthetic fallback otherwise).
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

fn prepare_writable(lists: &Path) -> PathBuf {
    let writable = lists.join("writable-matrix");
    std::fs::create_dir_all(&writable).expect("create the writable dir");
    let bins = lists.join("bin");
    for name in BLOB_NAMES {
        let real = bins.join(name);
        if real.exists() {
            std::fs::copy(&real, writable.join(name)).expect("copy the real blob");
        } else {
            std::fs::write(writable.join(name), format!("synthetic {name}"))
                .expect("write the synthetic blob");
        }
    }
    writable
}

// ---------------------------------------------------------------------------
// the token rewrite (the harness configuration surface)
// ---------------------------------------------------------------------------

/// 10g-16к (паритет-гэп EXP1, живой вердикт 29.12): маппинг имён блобов
/// BAT/GUI на глобалы blobs.lua. WHY: z2gui-kinlay0 BAT ссылается на
/// `tls_steamchat` (CH steam-chat.com), тогда как наша фикстура blobs.lua
/// регистрирует `tls_steam_chat` (ТЕ ЖЕ байты: tls_clienthello_steam_chat_com.bin).
/// Референс резолвит имя из встроенных блобов (строки в zapret2.exe/
/// zapret2-svc.exe — blobs.lua у рефа НЕТ), а наш `blob()` кидает
/// `blob 'tls_steamchat' unavailable`; ошибка в члене цепочки ОБРИВАЕТ
/// её хвост (хост PASS-ит пакет): у EXP1 обе ловящие discord.com цепочки
/// (domain tls + ip tls) умирали до multisplit → Discord-gateway не
/// грузился (референс на том же BAT грузит). Маппинг на те же байты —
/// тот же приём, что discord_udp/active_discord (10g-16е).
/// Прочие имена корпуса без байтов в фикстурах (ch_clone/tls_mail/
/// tls_retext) НЕ маппятся — задокументированы как known-gap в гейте
/// corpus_blob_names_resolve_after_adaptation.
fn adapt_blob_names(token: &str) -> String {
    token
        .replace("blob=discord_udp", "blob=ACTIVE_DISCORD")
        .replace("blob=game_udp", "blob=ACTIVE_GAME")
        .replace("blob=active_discord", "blob=ACTIVE_DISCORD")
        .replace("blob=active_game", "blob=ACTIVE_GAME")
        .replace("blob=tls_steamchat", "blob=tls_steam_chat")
        // 10g-16к.1: тот же класс для fallback-аргумента clone-техники
        // (EXP5 ×2, CIRCULAR ×1, CIRCULAR1 ×2): без маппинга путь
        // fallback кидал `blob 'tls_steamchat' unavailable` и обрывал
        // цепочку на НЕ-CH пакетах. CIRCULAR/1 верифицированы ДО этого
        // маппинга — он влияет только на fallback-путь (см. журнал).
        .replace("fallback=tls_steamchat", "fallback=tls_steam_chat")
}

/// Все значения `blob=NAME` из токена (NAME — ASCII-буквы/цифры/`_` до `:`
/// или конца строки). HEX-значения (`0x...`) возвращаются как есть —
/// фильтрует вызывающий; `@file`-спеки дают пустое значение (отсев).
fn extract_blob_names(token: &str) -> Vec<String> {
    let mut names = Vec::new();
    for (idx, _) in token.match_indices("blob=") {
        let name: String = token[idx + 5..]
            .chars()
            .take_while(|c| c.is_ascii_alphanumeric() || *c == '_')
            .collect();
        if !name.is_empty() {
            names.push(name);
        }
    }
    names
}

fn rewrite_tokens(
    tokens: &[String],
    lists: &Path,
    lua: &Path,
    writable: &Path,
    debug: Option<&str>,
) -> Vec<String> {
    // 10g-16в (диагностика паритета): AERIS_ZAPRET_MATRIX_NO_DNSFEED=1 —
    // РЕФЕРЕНСНО-ПОДОБНЫЙ конфиг: убирает отклонение харнесса
    // (--wf-udp-in=53 + --ipcache-hostname=1 + профиль DnsFeed). WHY:
    // оригинальный BAT (Flowseal 25e5ea9) НЕ захватывает DNS-входящий —
    // хостнейм только из SNI/QUIC-извлечения; первый ClientHello
    // матчится IP-профилем (ipset), а не hostlist-профилем. A/B-сравнение
    // атрибуции профилей показывает, переставляет ли DNS-фид матчинг
    // (другая техника на том же трафике = кандидат parity gap).
    let no_dnsfeed = std::env::var("AERIS_ZAPRET_MATRIX_NO_DNSFEED").is_ok();
    // 10g-16е (диагностика паритета): AERIS_ZAPRET_MATRIX_NO_INBOUND=1 —
    // GUI-референсный конфиг: zapret2-gui рендерит ТОЛЬКО исходящие
    // фильтры (в аргументах его winws2 нет --wf-tcp-in/--wf-udp-in).
    // Гипотеза: перехват входящего ломает youtube-путь (cutoff/reasm
    // взаимодействие). WHY: A/B-сравнение на одном трафике.
    let no_inbound = std::env::var("AERIS_ZAPRET_MATRIX_NO_INBOUND").is_ok();
    // 10g-16в: инлайн HEX-блобы из дропнутых `--blob=NAME:0x...` спеков.
    let mut inline_blobs: Vec<(String, String)> = Vec::new();
    let mut out: Vec<String> = Vec::new();
    if !no_dnsfeed && !no_inbound {
        // the DNS-feed capture (the harness configuration — the header
        // doc; the hostlist strategies need a hostname source).
        // NO_INBOUND также убирает DNS-фид (GUI не перехватывает входящий
        // вообще — хостнейм только из SNI/QUIC-извлечения).
        out.push("--wf-udp-in=53".to_owned());
        out.push("--ipcache-hostname=1".to_owned());
    }
    out.push(format!("--writable={}", writable.display()));
    // 10g-16д: пер-пакетная DLOG-лента (диагностика паритета). WHY:
    // счётчики fires/mod не доказывают ЭФФЕКТ техники (mod=0 нормален
    // для drop-стратегий — честный сигнал fragments_sent + DLOG);
    // --debug=@файл даёт посимвольную ленту: детект payload, позиции
    // сплита, результат rawsend, дропы без атрибуции.
    if let Some(v) = debug.map(str::trim).filter(|v| !v.is_empty()) {
        // нормализация: @путь/syslog/0/1 — как есть; голый путь → @путь.
        let tok = if v.starts_with('@') || v == "syslog" || v == "0" || v == "1" {
            v.to_owned()
        } else {
            format!("@{v}")
        };
        out.push(format!("--debug={tok}"));
    }
    // blobs.lua (the main-harness precedent): the blob globals the
    // Lua strategies reference; io.open confinement = the writable
    // dir (prepare_writable carries the real bytes). Harmless for
    // the BAT rows (their streams reference no such globals).
    out.push(format!("--lua-init=@{}", lua.join("blobs.lua").display()));
    for token in tokens {
        // 10g-16е: NO_INBOUND — дроп входящих фильтров (GUI-рендер их
        // не содержит: перехват только исходящий).
        if no_inbound && (token.starts_with("--wf-tcp-in=") || token.starts_with("--wf-udp-in=")) {
            continue;
        }
        // the user-list tokens: dropped (the pinned repo lacks them —
        // the main-harness precedent).
        if token.contains("-user.txt") {
            continue;
        }
        // the `--blob=` CLI specs: DROPPED from the engine args — a
        // HARNESS deviation (the engine surface loads blob content
        // natively since 10g-6в; the drop stays until the raw-run
        // decision). The blobs.lua global-var mechanism replaces them
        // (the same deviation the main harness takes), so the desync
        // references below are renamed onto the blobs.lua globals.
        // 10g-16в (диагностика паритета, паритет-гэп «zero4»): HEX-спеки
        // (`--blob=NAME:0x...`) КАПТУРИРУЮТСЯ и синтезируются оверлей-глобалом
        // (blobs.lua их НЕ содержит — они инлайн в оригинальном BAT; winws
        // получает их как аргумент). WHY: дроп без замены убивал технику
        // (`fake:blob=zero4` → глобал nil → ошибка вызова → PASS): 10 из
        // 14 «рабочих» Flowseal-стратегий теряли YouTube-путь. @FILE-спеки
        // не трогем — их покрывает rename-маппинг на глобалы blobs.lua.
        if let Some(spec) = token.strip_prefix("--blob=") {
            // HEX-спеки (`NAME:0x...`) — в оверлей; @FILE-спеки не трогаем.
            let is_hex = |v: &&str| v.starts_with("0x") && v.len() > 2 && v.len().is_multiple_of(2);
            if let Some((name, val)) = spec.split_once(':').filter(|(_, v)| is_hex(v)) {
                inline_blobs.push((name.to_owned(), val.to_owned()));
            }
            continue;
        }
        if token.starts_with("--lua-desync=") {
            // discord_udp → ACTIVE_DISCORD (ACTIVE_DISCORD_UDP.bin),
            // game_udp → ACTIVE_GAME (ACTIVE_GAME_UDP.bin) — the blobs.lua
            // names for the SAME bytes; quic_google and fake_default_*
            // need no mapping (the global / the built-in const exists).
            // 10g-16е: НИЖНИЙ регистр `active_discord`/`active_game`
            // (ALT15 BAT) — GUI рендерит их как `--blob=active_discord:...`
            // аргумент (глоб с нижним регистром существует), а наш рендер
            // через blobs.lua знает только ВЕРХНИЙ → без маппинга техника
            // ошибалась (`blob 'active_discord' unavailable`) и умирала
            // тихим PASS. Маппинг на те же байты.
            // 10g-16к: цепочка вынесена в adapt_blob_names (+
            // tls_steamchat→tls_steam_chat — паритет-гэп EXP1).
            out.push(adapt_blob_names(token));
            continue;
        }
        if let Some(rest) = token.strip_prefix("--lua-init=@lua\\") {
            out.push(format!("--lua-init=@{}", lua.join(rest).display()));
        } else if let Some((key, val)) = token.split_once('=') {
            // the list-path tokens: `--hostlist=lists\X` и т.п. — префикс
            // `lists\` заменяется на каталог списков окружения (индекс
            // ищется ВНУТРИ значения после `=`, не всего токена).
            if let Some(file) = val.strip_prefix("lists\\") {
                out.push(format!(
                    "{key}={}",
                    lists.join("lists").join(file).display()
                ));
            } else {
                out.push(token.clone());
            }
        } else {
            out.push(token.clone());
        }
    }
    // 10g-16в: оверлей инлайн-блобов (ПОСЛЕ blobs.lua — глобалы с тем же
    // именем не конфликтуют: blobs.lua их не определяет). Файл живёт в
    // writable (ta же io-конфайнмент, что у блобов).
    if !inline_blobs.is_empty() {
        let mut overlay = String::from(
            "-- blobs-inline-overlay.lua (harness, 10g-16в): инлайн HEX-блобы\n-- из дропнутых `--blob=NAME:0x...` спеков оригинального BAT.\n",
        );
        for (name, val) in &inline_blobs {
            let hex = &val[2..];
            let bytes: Vec<String> = hex
                .as_bytes()
                .chunks(2)
                .map(|p| {
                    let s = std::str::from_utf8(p).expect("hex ascii");
                    format!("string.char(0x{})", s)
                })
                .collect();
            overlay.push_str(&format!("_G[{name:?}] = {}\n", bytes.join(", ")));
        }
        // dry-гейт крутится с плейсхолдер-путями (каталога нет): токен
        // --lua-init уходит в грамматику, а ПИСЬМО — только когда
        // writable реально существует (живой прогон: prepare_writable).
        let overlay_path = writable.join("blobs-inline-overlay.lua");
        if writable.is_dir() {
            std::fs::write(&overlay_path, overlay).expect("write the inline-blob overlay");
        }
        out.push(format!("--lua-init=@{}", overlay_path.display()));
    }
    // the DnsFeed aux profile LAST (the strategy profiles keep the
    // first-match order; DnsFeed carries NO desync actions — parity
    // desync.c:981, the packet rides through unchanged).
    // NO_DNSFEED (10g-16в): the profile is SKIPPED — the reference-
    // like config has no DNS capture at all (the original BAT).
    if !no_dnsfeed {
        out.extend([
            "--name=DnsFeed".to_owned(),
            "--filter-udp=53".to_owned(),
            "--new".to_owned(),
        ]);
    }
    out
}

// ---------------------------------------------------------------------------
// the probes (the z2gui finals set: YouTube + Discord gateway/CDN-вход)
// ---------------------------------------------------------------------------

fn probe_one(bridge: &DirectProbeTransport, target: &ProbeTarget) -> ProbeOutcome {
    let request = ProbeRequest {
        target: target.clone(),
        kind: ProbeKind::Https,
        deep_body: false,
        timeout: Duration::from_millis(defaults::TIMEOUT_MS),
    };
    bridge.probe(&request)
}

/// ТЁПЛЫЕ пробы (10g-15в, по запросу владельца «что мешает сделать
/// автотест тёплым»): до 3 попыток на цель с интервалом 1.5 с.
/// WHY: (1) первая попытка сеет DNS-фид — хостнейм попадает в ipcache
/// только после того, как DnsFeed перехватит ответ резолвинга, а TLS
/// одиночной пробы уходит СРАЗУ после резолва (холодный матч не
/// срабатывает); вторая попытка матчится уже с хостнеймом в кэше;
/// (2) техники «первое соединение» (wssize_first_retry) НАМЕРЕННО
/// рвут первое соединение и чинят повторное — одиночная проба без
/// ретрая обречена на BLOCKED; (3) тёплые условия воспроизводят ручную
/// верификацию 10g-12а (браузер владельца открылся через 1-2 мин
/// после прогрева ipcache — и YouTube/Discord/войс ЗАРАБОТАЛИ на
/// заблокированном ISP). Досрочный выход при неблокирующем статусе.
fn probe_warm(bridge: &DirectProbeTransport, target: ProbeTarget) -> ProbeOutcome {
    const ATTEMPTS: u32 = 3;
    let mut last = probe_one(bridge, &target);
    for _ in 1..ATTEMPTS {
        if classify(&last, defaults::RTT_DEGRADED_MS) != aeris_dpi::probe::ProbeStatus::Blocked {
            break;
        }
        std::thread::sleep(Duration::from_millis(1500));
        last = probe_one(bridge, &target);
    }
    last
}

/// The short matrix status (the honest verdict surface — the
/// `classify` mapping of probe.rs: Operational / Degraded / Blocked).
fn status_short(outcome: &ProbeOutcome) -> String {
    match classify(outcome, defaults::RTT_DEGRADED_MS) {
        aeris_dpi::probe::ProbeStatus::Operational => "OK".to_owned(),
        aeris_dpi::probe::ProbeStatus::Degraded => "DEGRADED".to_owned(),
        aeris_dpi::probe::ProbeStatus::Blocked => match outcome {
            ProbeOutcome::Timeout { phase } => format!("BLOCKED(timeout {phase:?})"),
            ProbeOutcome::Failure { phase, .. } => format!("BLOCKED(fail {phase:?})"),
            ProbeOutcome::Success { .. } => "BLOCKED".to_owned(),
        },
        // Checking — the classification never returns it for a
        // finished outcome (the exhaustive arm keeps the contract).
        aeris_dpi::probe::ProbeStatus::Checking => "CHECKING".to_owned(),
    }
}

// ---------------------------------------------------------------------------
// the matrix row
// ---------------------------------------------------------------------------

#[derive(Debug)]
struct MatrixRow {
    ident: String,
    fires: u64,
    drops: u64,
    youtube: String,
    discord: String,
    voice: String,
    note: String,
}

// ---------------------------------------------------------------------------
// the test
// ---------------------------------------------------------------------------

#[test]
fn strategy_matrix_live() {
    if std::env::var("AERIS_ZAPRET_STRATEGY_MATRIX").is_err() {
        eprintln!("skip: no AERIS_ZAPRET_STRATEGY_MATRIX");
        return;
    }
    let Some(library) = library() else { return };
    let only = std::env::var("AERIS_ZAPRET_MATRIX_ONLY").ok();
    // 10g-6в: RAW-режим — токены КАК ЕСТЬ + cwd окружения (см. header).
    let raw = std::env::var("AERIS_ZAPRET_MATRIX_RAW").is_ok();
    let raw_cwd = if raw {
        let cwd = match std::env::var("AERIS_ZAPRET_MATRIX_RAW_CWD") {
            Ok(v) => PathBuf::from(v),
            Err(_) => {
                eprintln!("skip: RAW-режим требует AERIS_ZAPRET_MATRIX_RAW_CWD");
                return;
            }
        };
        if !cwd.is_dir() {
            eprintln!(
                "skip: AERIS_ZAPRET_MATRIX_RAW_CWD не каталог: {}",
                cwd.display()
            );
            return;
        }
        if let Err(err) = std::env::set_current_dir(&cwd) {
            eprintln!("skip: set_current_dir({}) не удалась: {err}", cwd.display());
            return;
        }
        eprintln!("raw: cwd процесса = {}", cwd.display());
        Some(cwd)
    } else {
        None
    };
    // RAW: харнесс-окружение (lists/lua/writable-фикстуры) НЕ
    // подключается — относительные пути токенов резолвит движок от
    // RAW_CWD (а --writable=<RAW_CWD> добавляется в потоке ниже —
    // изоляция io нашего движка, дивергенция 16).
    let mut lists = PathBuf::new();
    let mut writable = PathBuf::new();
    let mut lua = PathBuf::new();
    if !raw {
        let Some(dirs) = lists_dir() else { return };
        lists = dirs;
        writable = prepare_writable(&lists);
        lua = lua_dir();
    }

    let corpus = load_corpus(&corpus_path());

    // 10g-6в: RAW_TOKENS — синтетическая стратегия из файла токенов
    // (GUI-рендер/сырой BAT): идент = ONLY (или имя файла).
    let raw_entry: Option<CorpusStrategy> =
        match std::env::var_os("AERIS_ZAPRET_MATRIX_RAW_TOKENS").filter(|_| raw) {
            None => None,
            Some(path) => {
                let path = PathBuf::from(path);
                match load_raw_tokens(&path) {
                    Err(err) => {
                        eprintln!("skip: RAW_TOKENS {err}");
                        return;
                    }
                    Ok(tokens) if tokens.is_empty() => {
                        eprintln!("skip: RAW_TOKENS пуст: {}", path.display());
                        return;
                    }
                    Ok(tokens) => Some(CorpusStrategy {
                        ident: only.clone().unwrap_or_else(|| {
                            path.file_stem()
                                .map(|s| s.to_string_lossy().into_owned())
                                .unwrap_or_else(|| "raw".to_owned())
                        }),
                        file: path.display().to_string(),
                        tokens,
                    }),
                }
            }
        };

    let dns = std::env::var("AERIS_ZAPRET_PROBE_DNS").unwrap_or_else(|_| "8.8.8.8:53".to_owned());
    let servers: Vec<SocketAddr> = dns
        .split(',')
        .filter_map(|s| s.trim().parse().ok())
        .collect();
    assert!(
        !servers.is_empty(),
        "AERIS_ZAPRET_PROBE_DNS produced no valid servers"
    );
    let bridge = DirectProbeTransport::with_system_trust(servers).expect("the trust store");

    // 10g-16а: AERIS_ZAPRET_MATRIX_EXACT=1 — ТОЧНОЕ совпадение id/file
    // вместо подстрочного. WHY: постратегическая верификация с
    // внешним арбитром (загрузка видео) гоняет ОДНУ стратегию за
    // прогон; подстрочный фильтр затягивал соседей (Z2GUI_GENERAL_EXP
    // → EXP1-5 + EXPERIMENTAL_TS; FLOWSEAL_GENERAL_ALT → ALT10-14),
    // ломая по-стратегийную атрибуцию окна.
    let exact = std::env::var("AERIS_ZAPRET_MATRIX_EXACT").is_ok();
    // 10g-6в: RAW_TOKENS заменяет корпусную селекцию (один прогон —
    // один файл токенов); иначе — обычный ONLY/EXACT-фильтр корпуса.
    let selected: Vec<&CorpusStrategy> = match &raw_entry {
        Some(entry) => vec![entry],
        None => corpus
            .iter()
            .filter(|s| {
                only.as_ref().is_none_or(|needle| {
                    if exact {
                        s.ident.eq_ignore_ascii_case(needle) || s.file.eq_ignore_ascii_case(needle)
                    } else {
                        s.ident.to_lowercase().contains(&needle.to_lowercase())
                            || s.file.to_lowercase().contains(&needle.to_lowercase())
                    }
                })
            })
            .collect(),
    };
    eprintln!(
        "matrix: {} of {} strategies selected (only={only:?})",
        selected.len(),
        corpus.len()
    );

    let mut rows: Vec<MatrixRow> = Vec::new();
    for (i, entry) in selected.iter().enumerate() {
        eprintln!(
            "=== [{}/{}] {} ({})",
            i + 1,
            selected.len(),
            entry.ident,
            entry.file
        );
        // 10g-16д: env-гейт пер-пакетной DLOG-ленты (см. header).
        let debug = std::env::var("AERIS_ZAPRET_MATRIX_DEBUG").ok();
        // 10g-6в: RAW — токены КАК ЕСТЬ (ни рерайта, ни адаптаций);
        // единственное добавление — --writable=<RAW_CWD>: изоляция io
        // нашего движка (дивергенция 16 — у рефа её нет), без него
        // io.open в blobs.lua/техниках падает 100%. Токены стратегии
        // при этом не трогаются.
        let mut args = if raw {
            entry.tokens.clone()
        } else {
            rewrite_tokens(&entry.tokens, &lists, &lua, &writable, debug.as_deref())
        };
        if let Some(cwd) = raw_cwd.as_ref() {
            args.insert(0, format!("--writable={}", cwd.display()));
        }
        let settings = ZapretSettings {
            strategies: vec![ZapretStrategy {
                id: entry.ident.clone(),
                source: Some("strategy-corpus@10g-15".to_owned()),
                args,
            }],
            ..Default::default()
        };
        let dlog = std::sync::Arc::new(RecordingDlogSink::new());
        // WinDivertLibrary is Clone (the shared module handle —
        // platform.rs:827): ONE load, a clone per run.
        let started = match ZapretRuntime::start(library.clone(), settings, dlog.clone()) {
            Ok(ZapretStart::Running(runtime)) => runtime,
            Ok(ZapretStart::FilterSaved { path }) => {
                rows.push(MatrixRow {
                    ident: entry.ident.clone(),
                    fires: 0,
                    drops: 0,
                    youtube: "-".into(),
                    discord: "-".into(),
                    voice: "-".into(),
                    note: format!("wf-save mode: {path}"),
                });
                continue;
            }
            // AUD-T5-11: corpus strategies never carry `--dry-run` —
            // the arm keeps the surface exhaustive (the row would
            // document the outcome like the wf-save class).
            Ok(ZapretStart::DryRun) => {
                rows.push(MatrixRow {
                    ident: entry.ident.clone(),
                    fires: 0,
                    drops: 0,
                    youtube: "-".into(),
                    discord: "-".into(),
                    voice: "-".into(),
                    note: "dry-run mode".into(),
                });
                continue;
            }
            Err(err) => {
                let note = match &err {
                    ZapretRuntimeError::Capture(WinDivertError::OpenFailed { code }) => {
                        format!("capture open failed (Win32 {code})")
                    }
                    other => format!("start failed: {other}"),
                };
                eprintln!("    {note}");
                rows.push(MatrixRow {
                    ident: entry.ident.clone(),
                    fires: 0,
                    drops: 0,
                    youtube: "-".into(),
                    discord: "-".into(),
                    voice: "-".into(),
                    note,
                });
                continue;
            }
        };

        // the settle pause (the z2gui discipline: the filter +
        // conntrack must settle before measuring).
        std::thread::sleep(Duration::from_secs(1));

        // 10g-16а: РУЧНОЙ режим удержания — AERIS_ZAPRET_MATRIX_HOLD_SECS=N
        // держит движок N секунд БЕЗ проб: арбитр — браузер/приложение
        // владельца. WHY: пробы доказанно НЕ арбитр (10g-16: таймаутили
        // ДАЖЕ в PASS-эру 10g-12а, где браузер владельца работал);
        // директорива владельца «каждую стратегию вручную проверяем».
        let hold_secs = std::env::var("AERIS_ZAPRET_MATRIX_HOLD_SECS")
            .ok()
            .and_then(|s| s.parse::<u64>().ok());
        let probed = if let Some(secs) = hold_secs {
            eprintln!(
                "    DPI running — MANUAL CHECK: {} — YouTube/Discord в течение {} с",
                entry.ident, secs
            );
            std::thread::sleep(Duration::from_secs(secs));
            None
        } else {
            let yt = probe_warm(&bridge, ProbeTarget::YouTube);
            let dg = probe_warm(&bridge, ProbeTarget::DiscordGateway);
            let dv = probe_warm(&bridge, ProbeTarget::DiscordVoice);
            Some((yt, dg, dv))
        };

        let stats = started.stats();
        let fires: u64 = stats.profiles.iter().map(|p| p.desync_fires).sum();
        let drops: u64 = stats.profiles.iter().map(|p| p.desync_drops).sum();
        for row in &stats.profiles {
            if row.desync_fires > 0 || row.desync_drops > 0 {
                eprintln!(
                    "    attribution: n={} «{}» fires={} drops={}",
                    row.n, row.name, row.desync_fires, row.desync_drops
                );
            }
        }
        let (ys, ds, vs) = match &probed {
            Some((yt, dg, dv)) => (status_short(yt), status_short(dg), status_short(dv)),
            // ручной режим: арбитр — владелец, столбцы проб «-».
            None => ("-".to_owned(), "-".to_owned(), "-".to_owned()),
        };
        eprintln!(
            "    probes: youtube={} discord-gateway={} discord-voice={} | packets rx={} pass={} mod={} drop={} frags={}",
            ys,
            ds,
            vs,
            stats.engine.packets_received,
            stats.engine.packets_passed,
            stats.engine.packets_modified,
            stats.engine.packets_dropped,
            stats.adapter.fragments_sent,
        );

        rows.push(MatrixRow {
            ident: entry.ident.clone(),
            fires,
            drops,
            youtube: ys,
            discord: ds,
            voice: vs,
            note: String::new(),
        });

        started.stop();
        started.join();

        // 10g-16д: DUMP записанной DLOG-ленты в файл. WHY: aeris-core НЕ
        // потребляет debug_logfile/DebugTarget (файл-таргет движка не
        // подключён) — лента rides RecordingDlogSink харнесса; токен
        // --debug=@файл лишь ВКЛЮЧАЕТ b_debug (многословные DLOG).
        // Служебные значения (0/1/syslog) — пропускаем; всё остальное —
        // путь (с нормализацией @-префикса).
        if let Some(v) = debug.as_deref().map(str::trim).filter(|v| !v.is_empty()) {
            let raw = v.strip_prefix('@').unwrap_or(v);
            if raw != "syslog" && raw != "0" && raw != "1" {
                let mut buf = String::with_capacity(1 << 16);
                for (level, _condup, msg) in dlog.lines() {
                    buf.push_str(&format!("[{level:?}] {msg}"));
                    if !msg.ends_with('\n') {
                        buf.push('\n');
                    }
                }
                match std::fs::write(raw, &buf) {
                    Ok(()) => eprintln!("    dlog dump: {} строк(а) -> {raw}", dlog.lines().len()),
                    Err(err) => eprintln!("    dlog dump FAILED ({raw}): {err}"),
                }
            }
        }
    }

    // the final matrix (the honest verdict surface — the journal copy).
    eprintln!();
    eprintln!("========================= MATRIX =========================");
    eprintln!(
        "{:<42} {:>6} {:>6} {:<14} {:<14} {:<14} note",
        "strategy", "fires", "drops", "youtube", "discord-gw", "discord-voice"
    );
    for row in &rows {
        eprintln!(
            "{:<42} {:>6} {:>6} {:<14} {:<14} {:<14} {}",
            row.ident, row.fires, row.drops, row.youtube, row.discord, row.voice, row.note
        );
    }
    let fired = rows.iter().filter(|r| r.fires > 0).count();
    eprintln!(
        " totals: {} strategies, fires>0: {}, drops>0: {}",
        rows.len(),
        fired,
        rows.iter().filter(|r| r.drops > 0).count()
    );
    eprintln!("=========================================================");
}

/// Детерминированный dry-гейт рерайта (крутится в CI — БЕЗ env-гейта,
/// сети, элевации и захвата): каждый поток корпуса проходит через
/// ТОТ ЖЕ рерайт, что и живой прогон (плейсхолдер-пути вместо
/// окружения), и результат парсится грамматикой 10a. Ловит регрессию
/// рерайта/грамматики ДО дорогого живого прогона (испорченный поток
/// упал бы на старте рантайма и потратил окно прогона).
#[test]
fn strategy_matrix_rewrite_dry_grammar() {
    let corpus = load_corpus(&corpus_path());
    assert_eq!(
        corpus.len(),
        45,
        "the pinned corpus carries 31 BAT + 14 Lua strategies (10g-16г: \
         только стратегии из zapret2-gui)"
    );

    // Плейсхолдер-пути (рерайт просто подставляет префиксы — значения
    // путей на грамматику не влияют, грамматика от значений не зависит
    // — конвенция экстракции 10g-14).
    let lists = Path::new("C:/dry/lists");
    let lua = Path::new("C:/dry/lua");
    let writable = Path::new("C:/dry/writable");

    let mut failures = Vec::new();
    for entry in &corpus {
        let args = rewrite_tokens(&entry.tokens, lists, lua, writable, None);
        if let Err(err) = StrategySet::from_tokens(&args) {
            failures.push(format!("{}: {err}", entry.ident));
        }
    }
    assert!(
        failures.is_empty(),
        "the rewritten corpus streams must all parse ({} failure(s)):\n{}",
        failures.len(),
        failures.join("\n")
    );
    eprintln!(
        "dry grammar gate: {}/45 rewritten streams parse",
        corpus.len()
    );

    // 10g-16д: вариант рерайта с --debug ТОЖЕ парсится (нормализация
    // голые пути → @путь; служебные значения проходят как есть).
    let probe = &corpus[0];
    for (raw, expect) in [
        ("C:/dry/debug.log", "--debug=@C:/dry/debug.log"),
        ("@syslog", "--debug=@syslog"),
        ("syslog", "--debug=syslog"),
        ("1", "--debug=1"),
    ] {
        let args = rewrite_tokens(&probe.tokens, lists, lua, writable, Some(raw));
        assert!(
            args.iter().any(|t| t == expect),
            "debug variant {raw:?} must produce {expect}, got: {args:?}"
        );
        if let Err(err) = StrategySet::from_tokens(&args) {
            panic!("debug variant {raw:?} must parse: {err}");
        }
    }
    // пустое/пробельное значение — токен НЕ добавляется (skip-дисциплина).
    let args = rewrite_tokens(&probe.tokens, lists, lua, writable, Some("  "));
    assert!(!args.iter().any(|t| t.starts_with("--debug")));
}

/// 10g-6в: RAW-загрузчик токенов (детерминированный — без env/сети/
/// элевации): хвостовые пробелы/`\r` срезаются, пустые строки
/// пропускаются, отсутствующий файл — понятная ошибка (skip-дисциплина
/// живого гейта печатает её и выходит).
#[test]
fn raw_tokens_loader_trims_and_skips_blank() {
    let dir = std::env::temp_dir().join("aeris-raw-tokens-loader-test");
    std::fs::create_dir_all(&dir).expect("create tmp dir");
    let path = dir.join("tokens.txt");
    std::fs::write(
        &path,
        "--wf-tcp-out=443 \r\n\r\n--lua-desync=fake:blob=stun:repeats=6\r\n",
    )
    .expect("write tokens");
    let tokens = load_raw_tokens(&path).expect("load tokens");
    assert_eq!(
        tokens,
        vec!["--wf-tcp-out=443", "--lua-desync=fake:blob=stun:repeats=6"],
        "хвостовые пробелы/\\r срезаются, пустые строки пропускаются"
    );
    let err = load_raw_tokens(&dir.join("missing.txt")).unwrap_err();
    assert!(err.contains("не читается"), "ошибка пути: {err}");
    std::fs::remove_file(&path).ok();
    std::fs::remove_dir(&dir).ok();
}

/// 10g-16к: системный гейт против рассинхрона имён блобов (класс EXP1).
/// WHY: тихая ошибка `blob() unavailable` в члене цепочки ОБРИВАЕТ её хвост
/// (хост PASS-ит пакет — без единой строки в DLOG-ленте), живой вердикт
/// расходится с референсом невидимо для ленты. Гейт: каждое `blob=NAME` из
/// корпуса ПОСЛЕ adapt_blob_names должно резолвиться в известное имя —
/// глобалы шаблона blobs.lua ∪ встроенные константы движка (fake_default_*)
/// ∪ пер-стратегийный инлайн-оверлей (--blob=NAME:0x..., 10g-16в).
/// Known-gap (статический гейт не видит рантайм-резолв):
/// - ch_clone — НЕ файловый блоб: выходной слот tls_client_hello_clone
///   («stored in desync, not global», antidpi:455); fake читает его из
///   desync[name] в рантайме, байты не нужны (ложное срабатывание);
/// - tls_mail — байтов нет ни в фикстурах, ни в реф-файлах; реф-бэкенд
///   (zapret2.exe/zapret2-svc.exe) держит встроенный реестр имён (строка
///   «tls_mail» внутри). Извлечение байтов — TODO; задевает ip-tls-слой
///   EXP2/EXP5 (вердикты несут domain-tls-цепочки — как выживший CIRCULAR).
#[test]
fn corpus_blob_names_resolve_after_adaptation() {
    let builtins = ["fake_default_tls", "fake_default_http", "fake_default_quic"];
    let known_gap = ["ch_clone", "tls_mail"];

    // глобалы blobs.lua: записи шаблона `local blobs = { NAME = "file.bin" }`.
    let blobs_src =
        std::fs::read_to_string(lua_dir().join("blobs.lua")).expect("the blobs.lua fixture");
    let mut known: Vec<String> = builtins.iter().map(|s| (*s).to_owned()).collect();
    let mut in_template = false;
    for line in blobs_src.lines() {
        let t = line.trim();
        if t.starts_with("local blobs = {") {
            in_template = true;
            continue;
        }
        if !in_template {
            continue;
        }
        if t.starts_with('}') {
            break;
        }
        if let Some((name, _)) = t.split_once('=') {
            let name = name.trim();
            if !name.is_empty() && name.chars().all(|c| c.is_ascii_alphanumeric() || c == '_') {
                known.push(name.to_owned());
            }
        }
    }

    let corpus = load_corpus(&corpus_path());
    let mut gaps: Vec<String> = Vec::new();
    for entry in &corpus {
        // инлайн-оверлей-имена стратегии (--blob=NAME:0x...): харнесс
        // синтезирует их глобалом после blobs.lua (10g-16в).
        let mut inline: Vec<String> = Vec::new();
        for token in &entry.tokens {
            if let Some((name, _val)) = token
                .strip_prefix("--blob=")
                .and_then(|s| s.split_once(':'))
                .filter(|(_, v)| v.starts_with("0x"))
            {
                inline.push(name.to_owned());
            }
        }
        for token in &entry.tokens {
            if !token.starts_with("--lua-desync=") {
                continue;
            }
            for name in extract_blob_names(&adapt_blob_names(token)) {
                if name.starts_with("0x") {
                    continue; // HEX-значение — не имя глобала
                }
                let ok = known.iter().any(|g| g == &name)
                    || inline.iter().any(|g| g == &name)
                    || known_gap.contains(&name.as_str());
                if !ok {
                    gaps.push(format!("{}: blob '{}'", entry.ident, name));
                }
            }
        }
    }
    assert!(
        gaps.is_empty(),
        "нерезолвящиеся blob-имена корпуса (класс дивергенции EXP1):\n{}",
        gaps.join("\n")
    );
    eprintln!(
        "blob-name gate: {} стратегий, {} известных имён, gap {}",
        corpus.len(),
        known.len(),
        known_gap.len()
    );
}
