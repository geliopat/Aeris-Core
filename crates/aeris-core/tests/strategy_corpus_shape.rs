//! 10g-30: SHAPE-гейт корпуса стратегий
//! (`aeris-dpi/tests/fixtures/strategy-corpus.json`).
//!
//! ## createContext
//!
//! Корпус (45 стратегий: 5 Flowseal + 26 kinlay0 + 14 Lua; фильтр
//! 10g-16г) до 10g-30 НЕ ИМЕЛ постоянный гейт в `cargo test`:
//! dry-граммар-гейт 10g-15а (64/64) был разовым прогоном, а
//! `strategies_level1.rs` пинит только BAT-константы (свои inline
//! массивы), не JSON-корпус. Между тем в Lua-записях WSSIZE/PRISM_WS
//! транскрипция 10g-15а ПОТЕРЯЛА главную TCP-секцию (11 токенов)
//! между «голым» `--new` и `--new=discord_voice` — сектор осиротел,
//! профиль остался пустым (пустой фильтр = matches ALL,
//! first-match-wins) и глушил voice/quic-секции. Механизм подтверждён
//! реф-dry-run («Profile 2 (noname) has empty filter. Everything
//! after this profile is unreachable») и зафиксирован в журнале
//! (диагноз 10g-16п6/п8 уточнён в 10g-30: «голый --new» — корректный
//! вывод GUI, дефект — потерянная секция).
//!
//! ##Ground truth
//!
//! GUI zapret2-gui @ `351bff4bfa3132e096cd87c19ad0ae9bebc38e0f`
//! (локальный checkout совпадает с закреплённой ревизией провенанса):
//! `build_lua_preset_args` FULL-режим, `wssize=true` —
//! `supervisor.rs:3414` («closing --new»: сектор закрывает WS-профиль
//! `:3285-3319` ПЕРЕД главной секцией) + `:3416-3471` (главная TCP-
//! секция безусловно) + `:3485-3545` (UDP-секции). Восстановление
//! 10g-30 вернуло паритет 1:1 (побайтовая сверка: WSSIZE 50 токенов,
//! PRISM_WS 51 токен; нормализации корпуса `lists/`→`lists\` и
//! `@`→`@lua\` — документированные в `_provenance`).
//!
//! ## Инварианты гейта
//!
//! 1. `corpus_parses_every_strategy` — грамматика 10a
//!    (`StrategySet::from_tokens`) принимает ВСЕ токены всех записей
//!    корпуса (постоянный аналог разового dry-гейта 10g-15а);
//! 2. `corpus_has_no_orphan_profile_separator` — класс дефекта 10g-30:
//!    сегмент между двумя `--new*`-секторами (или между началом
//!    списка/концом списка и сектором) НЕ может быть пустым — пустой
//!    профиль = пустой фильтр = matches ALL = first-match-wins глушит
//!    остальные секции;
//! 3. `wssize_prism_ws_main_section_pinned` — пин восстановления:
//!    в Z2GUI_LUA_WSSIZE и Z2GUI_LUA_PRISM_WS за «голым» `--new`
//!    дословно и по порядку идут 11 токенов главной TCP-секции
//!    (`supervisor.rs:3416-3471`), далее `--new=discord_voice`;
//! 4. `corpus_size_and_idents_pinned` — 45 записей (фильтр 10g-16г),
//!    ident-ы уникальны.
//!
//! D-47/DEPENDENCY-POLICY rule 7: инфраструктура совместимости, НЕ
//! продуктовый граф. Платформенно нейтрален (только чтение фикстуры
//! и грамматика) — без `cfg(windows)`, в отличие от живого харнесса
//! `strategy_matrix_live_gates.rs`.
#![cfg(test)]

use std::path::{Path, PathBuf};

use aeris_dpi::args::StrategySet;

/// One corpus strategy (manual `serde_json::Value` walk — тот же
/// паттерн, что у живого харнесса `strategy_matrix_live_gates.rs`).
struct CorpusStrategy {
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

fn load_corpus() -> Vec<CorpusStrategy> {
    let path = corpus_path();
    let text = std::fs::read_to_string(&path).unwrap_or_else(|e| {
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

/// 1.Grammaticheskiy gate: all corpus entries are parsed by the 10a
/// grammar (`StrategySet::from_tokens`) — the permanent analogue of
/// the one-shot 64/64 dry gate of 10g-15а.
#[test]
fn corpus_parses_every_strategy() {
    let corpus = load_corpus();
    let mut failures: Vec<String> = Vec::new();
    for entry in &corpus {
        if let Err(err) = StrategySet::from_tokens(&entry.tokens) {
            failures.push(format!("{}: {err}", entry.ident));
        }
    }
    assert!(
        failures.is_empty(),
        "corpus parse gate failures: {failures:?}"
    );
}

/// Sегменты профиля: список токенов, разрезанный по `--new*`-секторам.
/// `segments[0]` — неявный первый профиль; каждый следующий открывается
/// сектором `--new`/`--new=name`.
fn profile_segments(tokens: &[String]) -> Vec<Vec<String>> {
    let mut segments: Vec<Vec<String>> = Vec::new();
    let mut current: Vec<String> = Vec::new();
    for token in tokens {
        if token.starts_with("--new") {
            segments.push(std::mem::take(&mut current));
        } else {
            current.push(token.clone());
        }
    }
    segments.push(current);
    segments
}

/// 2. Инвариант класса дефекта 10g-30: ни один профиль не может быть
///    пустым. Empty profile = пустой фильтр = matches ALL; при
///    first-match-wins он перехватывает весь трафик, и все последующие
///    секции рантайм-недостижимы (механизм WARNING реф-dry-run:
///    «Profile 2 (noname) has empty filter. Everything after this
///    profile is unreachable»).
#[test]
fn corpus_has_no_orphan_profile_separator() {
    let corpus = load_corpus();
    let mut failures: Vec<String> = Vec::new();
    for entry in &corpus {
        let segments = profile_segments(&entry.tokens);
        for (index, segment) in segments.iter().enumerate() {
            if segment.is_empty() {
                failures.push(format!(
                    "{}: profile #{} is empty (orphan --new separator)",
                    entry.ident, index
                ));
            }
        }
    }
    assert!(
        failures.is_empty(),
        "orphan profile separators: {failures:?}"
    );
}

/// Glavnaya TCP-sektsiya (GUI @ 351bff4, `supervisor.rs:3416-3471`,
/// konstanty fake_tls/multisplit `:3232-3234`) — doslovno v poryadke.
const WSSIZE_MAIN_SECTION: &[&str] = &[
    "--filter-tcp=80,443,2053,2083,2087,2096,8443",
    "--hostlist-exclude=lists\\list-exclude.txt",
    "--hostlist-exclude=lists\\list-exclude-user.txt",
    "--ipset-exclude=lists\\ipset-exclude.txt",
    "--ipset-exclude=lists\\ipset-exclude-user.txt",
    "--payload=tls_client_hello",
    "--lua-desync=fake:blob=fake_default_tls:tcp_md5:tls_mod=rnd,rndsni,dupsid:tcp_ts=-600000:ip_id=zero",
    "--payload=http_req",
    "--lua-desync=fake:blob=fake_default_http:tcp_md5:tcp_ts=-600000:ip_id=zero",
    "--payload=tls_client_hello,http_req",
    "--lua-desync=multisplit:pos=2:seqovl=5:seqovl_pattern=0x1603030000",
];

/// 3. Pin vosstanovleniya 10g-30: v Z2GUI_LUA_WSSIZE i
///    Z2GUI_LUA_PRISM_WS za «golyim» `--new` (sektor GUI `:3414`)
///    idut 11 tokenov glavnoy TCP-sekcii (`:3416-3471`), dalee
///    `--new=discord_voice` (`:3485`).
#[test]
fn wssize_prism_ws_main_section_pinned() {
    let corpus = load_corpus();
    for ident in ["Z2GUI_LUA_WSSIZE", "Z2GUI_LUA_PRISM_WS"] {
        let entry = corpus
            .iter()
            .find(|candidate| candidate.ident == ident)
            .unwrap_or_else(|| panic!("{ident} must exist in the corpus"));
        let separator = entry
            .tokens
            .iter()
            .position(|token| token == "--new")
            .unwrap_or_else(|| {
                panic!(
                    "{ident}: bare --new separator must exist (GUI @ 351bff4 supervisor.rs:3414)"
                )
            });
        let rest = &entry.tokens[separator + 1..];
        assert!(
            rest.len() > WSSIZE_MAIN_SECTION.len(),
            "{ident}: main section truncated after the bare --new"
        );
        for (index, expected) in WSSIZE_MAIN_SECTION.iter().enumerate() {
            assert_eq!(
                rest[index], *expected,
                "{ident}: token {index} of the main TCP section (supervisor.rs:3416-3471)"
            );
        }
        assert_eq!(
            rest[WSSIZE_MAIN_SECTION.len()],
            "--new=discord_voice",
            "{ident}: main section must be closed by --new=discord_voice (supervisor.rs:3485)"
        );
    }
}

/// 4. Filter 10g-16г: 5 Flowseal + 26 kinlay0 + 14 Lua = 45;
///    ident-ы уникальны (matrichnyy filtr `AERIS_ZAPRET_MATRIX_ONLY`
///    opiraetsya na ident/file).
#[test]
fn corpus_size_and_idents_pinned() {
    let corpus = load_corpus();
    assert_eq!(
        corpus.len(),
        45,
        "10g-16г filter: 5 Flowseal + 26 kinlay0 + 14 Lua"
    );
    let mut idents: Vec<&str> = corpus.iter().map(|e| e.ident.as_str()).collect();
    idents.sort_unstable();
    idents.dedup();
    assert_eq!(idents.len(), 45, "corpus idents must be unique");
}
