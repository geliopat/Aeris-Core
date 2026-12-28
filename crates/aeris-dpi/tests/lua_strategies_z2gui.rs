//! 10g-14 Уровень 1 (Lua-поверхность): загрузка ВСЕХ 14 Lua-стратегий
//! zapret2-gui + библиотек через песочницу Aeris.
//!
//! Провенанс: закреплённая ревизия zapret2-gui
//! `351bff4bfa3132e096cd87c19ad0ae9bebc38e0f`, каталог
//! `strategies/*.lua` (18 файлов: 14 стратегий + 2 библиотеки + 2
//! утилиты). Фикстуры скопированы байт-в-байт в
//! `tests/fixtures/zapret-lua-z2gui/` — D-47/DEPENDENCY-POLICY rule 7:
//! инфраструктура совместимости, НЕ часть продуктового графа.
//!
//! ## Что доказывает набор
//!
//! 1. библиотеки (`zapret-lib.lua`, `zapret-antidpi.lua`,
//!    `zapret-auto.lua`) грузятся в песочницу с compat-прелюдией
//!    (тот же гейт NFQWS2_COMPAT_VER == 6, что и у Flowseal-фикстур —
//!    `lua_fixtures.rs`);
//! 2. КАЖДАЯ из 14 стратегий грузится ИЗОЛИРОВАННО (свой рантайм на
//!    стратегию — падение одной не маскирует другие) поверх
//!    lib+antidpi+auto: стратегии переопределяют функции
//!    `zapret-antidpi.lua` (`fake`/`multisplit`/`multidisorder` и
//!    другие) на этапе ЗАГРУЗКИ (`assert(...)` в оркестраторах),
//!    поэтому порядок загрузки фиксирован;
//! 3. утилиты (`zapret-pcap.lua`, `zapret-tests.lua`) — вне счётчика
//!    стратегий, но тоже прогоняются (информация).
//!
//! ## Метод (расхождения, D-36)
//!
//! - desync-вызовы не проверяются (пустой список calls): уровень 1
//!   фиксирует ЗАГРУЗКУ, привязка к профилям — 10g-12/14
//!   механизм-матрица;
//! - `--blob`-константы z2gui-дистрибутива (blobs.lua) в фикстурах
//!   ОТСУТСТВУЮТ (не скачивались — это не стратегия): стратегия,
//!   требующая blob-константы при загрузке, даст честный FAIL —
//!   результат фиксируется, а не подгоняется.

use std::path::PathBuf;

use aeris_dpi::blobs::BlobCollection;
use aeris_dpi::lua::LuaInitSource;
use aeris_dpi::lua_runtime::LuaRuntime;

fn fixtures_dir() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/zapret-lua-z2gui")
}

fn file_source(name: &str) -> LuaInitSource {
    LuaInitSource {
        raw: format!("@{}", fixtures_dir().join(name).display()),
    }
}

/// compat-гейт z2gui-библиотек (тот же контракт, что у Flowseal —
/// `lua_fixtures.rs::COMPAT_PRELUDE`).
const COMPAT_PRELUDE: &str = "NFQWS2_COMPAT_VER = 6\n";

/// Библиотечный набор (порядок значим: стратегии переопределяют
/// функции antidpi на этапе загрузки).
fn library_sources() -> Vec<LuaInitSource> {
    vec![
        LuaInitSource {
            raw: COMPAT_PRELUDE.to_string(),
        },
        file_source("zapret-lib.lua"),
        file_source("zapret-antidpi.lua"),
        file_source("zapret-auto.lua"),
    ]
}

/// 14 стратегий (счётчик журнала 10g-13/14 — `auto` учтена как
/// стратегия оркестрации).
const STRATEGIES: &[&str] = &[
    "zapret-auto.lua",
    "zapret-clone.lua",
    "zapret-discord-light.lua",
    "zapret-extsplit.lua",
    "zapret-firstbyte.lua",
    "zapret-ipfrag.lua",
    "zapret-obfs.lua",
    "zapret-orbit.lua",
    "zapret-prism.lua",
    "zapret-sites-light.lua",
    "zapret-syndata.lua",
    "zapret-tspu-max.lua",
    "zapret-wssize.lua",
    "zapret-yt4k.lua",
];

/// Утилиты (вне счётчика стратегий — информация).
const UTILITIES: &[&str] = &["zapret-pcap.lua", "zapret-tests.lua"];

#[test]
fn z2gui_libraries_load() {
    let rt =
        LuaRuntime::new(aeris_dpi::lua_runtime::LuaRuntimeConfig::default()).expect("runtime new");
    rt.init(&BlobCollection::new(), &library_sources(), &[])
        .expect("z2gui libraries must load (lib + antidpi + auto)");
}

/// Cada стратегия — изолированный рантайм; падение одной не
/// маскирует остальные.
#[test]
fn z2gui_strategies_load_isolated() {
    let mut failures: Vec<String> = Vec::new();
    for name in STRATEGIES {
        let rt = LuaRuntime::new(aeris_dpi::lua_runtime::LuaRuntimeConfig::default())
            .expect("runtime new");
        let mut sources = library_sources();
        sources.push(file_source(name));
        if let Err(err) = rt.init(&BlobCollection::new(), &sources, &[]) {
            failures.push(format!("{name}: {err}"));
        }
    }
    assert!(
        failures.is_empty(),
        "z2gui strategy load failures ({}): {failures:?}",
        failures.len()
    );
}

#[test]
fn z2gui_utilities_load_isolated() {
    let mut failures: Vec<String> = Vec::new();
    for name in UTILITIES {
        let rt = LuaRuntime::new(aeris_dpi::lua_runtime::LuaRuntimeConfig::default())
            .expect("runtime new");
        let mut sources = library_sources();
        sources.push(file_source(name));
        if let Err(err) = rt.init(&BlobCollection::new(), &sources, &[]) {
            failures.push(format!("{name}: {err}"));
        }
    }
    // утилиты — ИНФОРМАЦИЯ: прогон фиксируется, но не валит гейт,
    // если требуют отсутствующего контекста (pcap/tests).
    if !failures.is_empty() {
        eprintln!("z2gui utility load notes: {failures:?}");
    }
}
