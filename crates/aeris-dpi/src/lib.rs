//! # aeris-dpi — native Rust DPI engine, Zapret2 semantics (stage 10)
//!
//! Stage 10 slice **10a**: the parameter/profile model and the winws2
//! strategy grammar. Clean room (D-26/D-40): semantics were read from
//! the pinned reference sources — [bol-van/zapret2] `b2be05b5b98`
//! (`nfq2/params.h`, `nfq2/params.c`, `nfq2/nfqws.c`, `nfq2/nfqws.h`,
//! `nfq2/filter.c`, `nfq2/filter.h`, `nfq2/protocol.c`,
//! `nfq2/protocol.h`, `nfq2/conntrack_base.h`, `nfq2/pools.c`,
//! `nfq2/helpers.c`, `nfq2/hostlist.c`, `nfq2/ipset.c`,
//! `nfq2/applist.c`) and the Flowseal strategy surface at
//! `25e5ea9d7ac` (`general.bat`, `service.bat` variable defaults) — no
//! upstream code is ported or copied.
//!
//! Requirements: DPI-01/DPI-02 (REQUIREMENTS), D-31 (Zapret2 semantics
//! as a full outbound with Zapret2-like settings), ARCHITECTURE §6.
//! Strategy compatibility baseline: winws2 option grammar of the
//! pinned Flowseal revision (Zapret2-based transition confirmed).
//!
//! ## Scope of 10a
//!
//! - [`l7`]: L7 protocol/payload identification tables and masks
//!   (parity `protocol.c` name tables + bit-mask matching);
//! - [`filters`]: port/ICMP/IP-proto filter grammar and matching
//!   (parity `filter.c` `pf_parse`/`icf_parse`/`ipp_parse`);
//! - [`ranges`]: packet position/range grammar (parity `filter.c`
//!   `packet_pos_parse`/`packet_range_parse`, `--in-range`/`--out-range`);
//! - [`lists`]: hostlist/ipset source references (file vs inline);
//!   content parsing is slice 10b;
//! - [`lua`]: `--lua-desync` call grammar (parity `nfqws.c`
//!   `parse_lua_call`/`item_name`/`lua_call_param_add` +
//!   `is_identifier`), `--lua-init` sources, `--blob` specs; the
//!   runtime itself is slice 10c (mlua, decision R10-D1);
//! - [`capture`]: WinDivert capture parameter model (parity
//!   `__CYGWIN__` fields of `params_s`); the FFI itself is slice
//!   10d (decision R10-D2: own FFI, LGPL v3 branch);
//! - [`profile`]: desync profile model with template import
//!   (parity `params.c` `dp_init`/`dp_copy`/`dp_empty_filter`) and
//!   profile lifecycle (parity `nfqws.c` main loop `--new`/`--skip`/
//!   `--template`/`--import`). Lifecycle parity facts: the initial
//!   anonymous profile (n=1) is created BEFORE parsing and stays in
//!   the list until consumed by `--template`/`--skip` or kept as a
//!   user profile; the `no_action` default profile (n=0) is appended
//!   unconditionally after the option loop;
//! - [`args`]/[`tokenizer`]: engine arguments and the strategy-set
//!   parser (parity `nfqws.c` `exithelp` option surface + getopt
//!   dispatch, Windows/CYGWIN variant of the option catalog).
//!
//! ## Deliberate divergences (documented, D-36 discipline)
//!
//! 1. **Option surface = Windows (CYGWIN) build**: Linux/BSD-only
//!    options (`--qnum`, `--port`, `--user`, `--uid`, `--fwmark`,
//!    `--sockarg`, `--bind-fix4/6`, `--filter-mark`) and Linux-only
//!    per-profile `--filter-ssid*` are NOT in the catalog — they are
//!    rejected as unknown options exactly like the reference Windows
//!    build rejects them (getopt table is `#ifdef`-gated).
//! 2. **No option abbreviation / single-dash forms**: the reference
//!    uses `getopt_long_only` (unambiguous abbreviations, single
//!    dash). Aeris accepts strict `--name[=value]` only — stricter,
//!    no behavioural gain for the reference strategies (all use the
//!    full `--name=value` form).
//! 3. **`%VAR%` expansion is NOT part of the grammar**: Flowseal
//!    BAT strategies expand service.bat variables before invoking
//!    winws2. Per D-31 BAT strategies are declarative parameter
//!    sets; variable expansion belongs to the declarative strategy
//!    layer (fixtures expand variables explicitly and document the
//!    expansion), never to shell execution.
//! 4. **`wordexp` semantics reduced**: `@file`/`$file` config mode
//!    reads the file and tokenizes it (quote-aware, whitespace
//!    split); backslash escapes/globbing/variable expansion inside
//!    config files are not replicated (reference strategies do not
//!    use them). Config-file mode triggers on the FIRST argument
//!    only (parity `argv[1]` check) and replaces the whole token
//!    list (parity: remaining arguments ignored).
//! 5. **`atoi` quirks kept, range checks tightened**: optional-bool
//!    arguments use the reference `!optarg || atoi(optarg)`
//!    semantics ([`args::atoi_like`], exact C `atoi` behaviour);
//!    required integers use leading-number extraction (parity
//!    `sscanf("%u")`: leading whitespace + digits, trailing junk
//!    ignored) with signs rejected; the reference's bare-`atoi`
//!    options with range checks (`--hostlist-auto-*`, `--lua-gc`,
//!    `--wf-filter-lan/loopback`) accept an optional sign. Further
//!    tightenings: `--ctrack-timeouts` requires exactly 3 or 4
//!    numeric components (reference `sscanf` accepts 3+ and ignores
//!    trailing junk); `--debug=0|1` accepts exactly `0`/`1`
//!    (reference checks only the first character); `--fuzz` requires
//!    a non-negative integer (reference `atoi` wraps negatives);
//!    `--blob` requires `@` after a `+ofs` offset (reference leaves
//!    an empty filename); `--wf-priority` enforces the documented
//!    `-30000..30000` range at parse time (reference defers to the
//!    WinDivert API call).
//! 6. **No parse-time side effects**: the reference creates log files
//!    (`--hostlist-auto-debug`, `--pidfile`), the writable dir
//!    (`--writable`), checks/creates `--hostlist-auto` files (incl.
//!    the gzip probe), resolves list-file realpaths/accessibility,
//!    loads blob contents and resolves the `--chdir` `EXEDIR` env
//!    fallback during parsing; `--version` and `--nlm-list` exit
//!    mid-parse. Aeris records the configuration only; side effects
//!    and exits belong to the runtime slices (10b/10c/10d/10g).
//! 7. **Template list copy = append** (parity CONFIRMED at source
//!    level: `funclist_copy`, `port_filters_copy`,
//!    `hostlist_collection_copy`, `ipset_collection_copy` in
//!    `pools.c`/`hostlist.c`-family all `LIST_INSERT_TAIL`; l3 flags
//!    OR-merge, cookie replaces, autohostlist replacement errors —
//!    full parity `dp_copy`).
//! 8. **`--cookie` argument kind**: the reference help text shows
//!    `--cookie[=<string>]` (optional) but the getopt table declares
//!    `required_argument`; the table is authoritative (parsed as
//!    required). Divergence recorded against the help text, not
//!    against the binary.
//! 9. **Empty-filter profiles are warnings, not errors** (parity:
//!    reference logs `WARNING ! Profile %u ... unreachable`); the
//!    parser surfaces them in [`StrategySet::warnings`].
//! 10. **Positional tokens are rejected** with
//!     [`DpiError::UnexpectedToken`] (parity: the reference getopt
//!     loop exits with help on any non-option argument). An EMPTY
//!     token list parses to the minimal set instead of erroring —
//!     the reference's `argc < 2` help-exit belongs to the runtime
//!     layer (10g), not to the grammar library.
//!
//! [bol-van/zapret2]: https://github.com/bol-van/zapret2

#![forbid(unsafe_code)]

pub mod args;
pub mod capture;
pub mod error;
pub mod filters;
pub mod l7;
pub mod lists;
pub mod lua;
pub mod profile;
pub mod ranges;
pub mod tokenizer;

pub use args::{EngineArgs, StrategySet};
pub use error::DpiError;
pub use profile::DesyncProfile;

/// Parse a winws2-style argument list into the engine arguments plus
/// the strategy set (profiles + templates). Parity entry point: the
/// reference `main()` getopt loop over `argv`.
pub fn parse_strategy_set(tokens: &[String]) -> Result<StrategySet, DpiError> {
    StrategySet::from_tokens(tokens)
}
