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
//! ## Scope of 10b (lists, DPI-03)
//!
//! - [`hostlist`]: hostlist pool — line grammar (comments `# ; /
//!   CR LF`, `^`/`!` flags, ASCII lowercasing, first-wins
//!   duplicates), suffix matching with strict/excempt semantics
//!   (parity `addpool`/`SearchHostList`);
//! - [`ipset`]: CIDR parsing (parity `parse_cidr4/6` with the
//!   tightened plen grammar) and membership as sorted merged
//!   ranges (KAVL-absorption equivalence);
//! - [`sources`]: file loading with gzip auto-detection (flate2,
//!   owner decision 27.12), mod-signature reload (parity
//!   `LoadHostList`), registry with global realpath dedup and
//!   collection-level duplicate rejection, inline registrations,
//!   provenance tags (`Origin`), exclusions-first check functions
//!   (parity `HostlistCheck_`/`IpsetCheck_`), auto-list append
//!   (parity `append_to_list_file`);
//! - [`auto`]: auto-hostlist fail-counter model (parity
//!   `HostFailPool`/`auto_hostlist_failed`/purge/reset) with pure
//!   threshold decisions — packet-path wiring is slice 10e.
//!
//! ## Scope of 10c (Lua runtime, blobs, applist)
//!
//! - [`blobs`]: blob content model — loading (`name:0xHEX`,
//!   `name:[+ofs]@file`, bare file), `MAX_BLOB_SIZE` limit,
//!   synthetic clean-room defaults (`fake_default_tls/http/quic`),
//!   duplicate-name rejection, registration as Lua globals;
//! - [`lua_runtime`]: sandboxed Lua runtime (mlua + vendored PUC
//!   Lua 5.4, owner decision R10-D1) — whitelist sandbox, host-
//!   function registry (real functions + typed stubs), constants,
//!   init scripts (`@file`/`.gz`/inline with exact chunk names),
//!   `--lua-desync` existence check, injectable DLOG sink,
//!   `maybe_gc`; packet-path binding is slices 10e/10g;
//! - [`zstream`]: incremental gzip/gunzip userdata (flate2
//!   engines, role/validity/window parity `uzs`);
//! - [`applist`]: process-name registry — spec grammar with
//!   duplicate merging, file loading (`APP_PATH_MAX`, BOM strip),
//!   Windows name normalization + dedup; live process matching is
//!   a later slice (10g integration);
//! - [`sources`]: hostlist-auto registration checks (append-open
//!   probe, gzip rejection — parity `nfqws.c` auto-list guard).
//!
//! ## Scope of 10d (WinDivert boundary + filter construction)
//!
//! - [`windivert_filter`]: WinDivert filter-string construction
//!   (parity `wf_make_pf`/`wf_make_icf`/`wf_make_ipf`/`wf_make_filter`,
//!   the intercept call site and the Jenks duplicate-instance hash);
//! - the FFI boundary itself lives in the dedicated crate
//!   `aeris-windivert` (wintun precedent; decision R10-D2: own FFI,
//!   LGPL v3 branch, restricted load + TOFU pin, RAII handle);
//! - the duplicate-filter mutex and the concurrent-open serialization
//!   are slice 10g (core-service singleton concern); `--wf-save`
//!   output is slice 10e/10g runtime.
//!
//! ## Scope of 10e (packet pipeline)
//!
//! - [`dissect`]: packet dissection — parity `proto_dissect_l3l4` /
//!   `proto_check_*` / `proto_skip_*` (`darkmagic.c`): zero-copy
//!   borrowed view (offsets + scalars; the mutation layer is a
//!   separate pipeline concern), IPv4/IPv6 lanes with declared-length
//!   clamping, IPv6 extension-header walk, fragment state, payload
//!   gating;
//! - [`conntrack`]: connection-tracking pool — parity `conntrack.c`
//!   (SYN/ESTABLISHED/FIN state machine, per-direction position
//!   bookkeeping with retransmission wrap guard, counters, inactivity
//!   purge with injected boot clock, drop/double-search);
//! - [`reasm`]: incremental reassembly session — parity
//!   `ReasmInit`/`ReasmFeed`/`ReasmHasSpace`/`ReasmClear`:
//!   continuous-stream buffering without out-of-order support,
//!   gap/overlap gates (`REASM_MAX_NEG`), unix-style overlap
//!   replacement, wrapping seq arithmetic;
//! - [`desync`]: desync decision mechanics — parity `desync.c`
//!   pure C-side: position predicates (from/to bounds, cutoff
//!   asymmetry, overflow modes, u32 seq wrapping), verdict bits
//!   and aggregation, Lua-result validation, instance naming;
//!   profile matching (`dp_match_data`/`dp_match`/`dp_find`,
//!   desync.c:206-386) with the inline `filter_defaults`
//!   equivalence transform; play-prolog primitives
//!   (`setup_direction`, `ttl46`, the ipcache hostname/TTL flow,
//!   desync.c:780-880 / 1206-1240, darkmagic.c:662-665); the play
//!   prolog itself (`play_state`/`play_prolog`, desync.c:1261-1396)
//!   and the `pass:` verdict shield (:1715-1719, :681-714 — the
//!   Linux postnat workaround is NOT transcribed, Windows surface);
//!   the reasm/delayed orchestration primitives (10e-единца 4c(i):
//!   `seq_within`/`is_retransmission`, the reasm wrapper family
//!   desync.c:601-678, the auto-hostlist retrans group
//!   desync.c:395-557 with the RST builder desync.c:442-484,
//!   `replay_queue` desync.c:2330-2375 — injection via the
//!   [`RawSink`] trait, wired in unit 6);
//! - [`pipeline`]: the packet pipeline — parity `dpi_desync_icmp_packet`
//!   / `dpi_desync_ip_packet` / `dpi_desync_packet_play` /
//!   `dpi_desync_packet` (desync.c:2063-2326, 10e-единца 6д(ii)):
//!   the ICMP/IP lanes, the L4 dispatch (the UDP branch is the
//!   documented placeholder of the UDP unit) and the single packet
//!   entry (rate-limited ipcache purge); the TCP branch composes
//!   the prolog/play/tail units; the reasm-complete drain runs at
//!   the pipeline level (divergence 2 — safe-Rust ownership forbids
//!   the reference's inline reentrant form);
//! - [`timer`]: the named timer pool + the `timer_*` host family —
//!   parity `timer.c` + `lua.c:3888-4015` (10e-единца 6д(i)):
//!   millisecond periods, one-shot timers, the fire scheduling with
//!   the bulk-activation protection and the dirty-pass restart, the
//!   injected clock (divergence 1 — the engine wiring lands the real
//!   source, 10g);
//! - [`checksum`]: internet checksums — parity `checksum.c`
//!   (RFC 1071 transcription of the Linux `do_csum` optimisation,
//!   the `csum_*_magic` pseudo-header family, the `*_fix_checksum`
//!   mutation helpers with typed short-buffer errors);
//! - [`packet_queue`]: delayed raw-packet queue — parity
//!   `packet_queue.c/h` + the `rawsend` family (darkmagic.c:2066-
//!   2085) behind the injectable [`RawSink`] surface;
//! - [`protocol`]: L7 detection testers — parity `protocol.c`
//!   (10e-единца 4c(ii)): the probe mechanism (desync.c:22-46),
//!   HTTP request/reply testers + host extraction + the DPI-
//!   redirect heuristic, TLS record/handshake lengths + hello
//!   detection + extension/SNI search, XMPP stream testers,
//!   `is_bt_handshake`, `is_mtproto` (single AES-256 block, the
//!   `aes` crate — node already in the graph, zero new nodes);
//!   the UDP probe surface (QUIC/DNS/DTLS/WireGuard/...) is a
//!   later unit;
//! - [`quic`]: QUIC Initial decryption core — parity `protocol.c`
//!   (10e-единица UDP, подъединица UDP-1(a)): QUIC varints,
//!   draft-version tables, HKDF-SHA256 (RFC 5869, manual primitive
//!   over `hmac`/`sha2`), initial-secret derivation with the
//!   draft/GQUIC/v1/v2 salt tables, long-header/DCID extraction,
//!   Initial decryption (AES-128-GCM + HP mask, parity
//!   `QUICDecryptInitial`), Crypto defrag (parity `QUICDefragCrypto`);
//!   dependencies: DIRECT pins of nodes ALREADY in the graph
//!   (hmac/sha2/aes-gcm) — zero new graph nodes, new edges only;
//! - [`ipcache`]: address-keyed cache — parity `ipcacheFind`/
//!   `ipcacheTouch`/`ipcachePurgeRateLimited` (pools.c:973-1209):
//!   find-or-touch with boot-second timestamps, rate-limited
//!   inactivity purge (lifetime 0 = never expire, once per `now`);
//!
//! ## Scope of 10f (автоподбор + диагностика, DPI-04)
//!
//! - [`probe`]: probe model + history (10f-1) — the D-16 four HTTPS
//!   targets (YouTube/GoogleVideo/Discord Gateway/Discord Voice API)
//!   with the separate QUIC/UDP kinds (the D-16 anti-pattern guard:
//!   kinds never merge), the gui-parity status quartet + deep-body
//!   verdict shape, the pure classification mapping, the synchronous
//!   `ProbeTransport` seam (decision D1 — the concrete HTTPS-over-
//!   core-DIRECT transport lands in 10g), the configurable test set,
//!   the bounded per-host history (decision D9) with the
//!   `standard_hostkey`/`dissect_nld` key parity, and the
//!   Proposal/manual-apply types (D4 — manual apply by default);
//! - [`autoselect`]: the autoselect engine (10f-2а) — the DPI-04
//!   modes (quick/standard/extended/custom — decision D3) as probe-
//!   depth presets, the declarative candidate model (D-31), the
//!   `CandidateTransport` seam, the two-phase cycle (YouTube-only
//!   screen → ranked finalists cap 8 → full probes; gui parity), the
//!   score/subscore mapping (voice excluded from escalation — D8
//!   parity), the fast-mode perfect stop and the Proposal output
//!   (D4 — applying stays explicit);
//! - [`escalation`]: the escalation model (10f-2b, decision D8) —
//!   the watchdog tick cadence (clamp 5..=120 min, default 15),
//!   the consecutive-degradation streak (threshold 2, reset on
//!   strategy change/re-arm, skips neither grow nor reset), the
//!   light-check verdict (voice excluded — D8; QUIC never counts —
//!   D7; «checking» proves nothing), the mutually-exclusive
//!   probe-cycle lock, the watchdog winner + strict-win escalation
//!   decision with the fresh-current baseline (a recovered present
//!   cannot lose to an equal candidate) and the pre-apply
//!   revalidation gate (D4 — applying stays explicit);
//! - [`diagnostics`]: the diagnostics model (10f-4) — the six
//!   ARCHITECTURE:81 check areas (driver, conflicts — anti-cheat
//!   observation WITHOUT interference, CPU/RAM, DNS, logs) framed
//!   by the engine lifecycle; the gui-parity observation shapes
//!   (SupervisorState/WindivertDriverStatus/ConflictItem/DnsStatus/
//!   LogEntry subsets), the on-demand snapshot (manual-refresh
//!   parity), the `DiagnosticsCollector` seam (decision D1 — the
//!   live collectors land in the core bridge with the L-gate env
//!   pattern, 10d parity; live run — 10g) and the findings mapping
//!   emitted through the DLOG seam (decision D2 — the
//!   `aeris-core::log` binding is 10g).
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
//! 11. **List lines are read whole, never chunked** (slice 10b):
//!     the reference reads through 4096/4095-byte buffers and
//!     splits overlong lines into chunks (each chunk becoming a
//!     "line" for `addpool`); Aeris splits on `\n` and keeps whole
//!     lines — a tightening. File bytes are decoded UTF-8-lossy
//!     (the reference keeps raw bytes; valid domain/CIDR lists are
//!     ASCII).
//! 12. **Ipset membership uses sorted merged ranges** (slice 10b):
//!     the reference stores prefixes in a KAVL bit tree with
//!     absorption (`kavl_bit_add`); membership semantics (the union
//!     of stored CIDR ranges for a /32//128 query) are identical —
//!     a structural divergence only.
//! 13. **Reload swaps content atomically via `Arc`** (slice 10b):
//!     the reference destroys the pool BEFORE rereading (low-RAM
//!     concern on embedded devices) and a failed reread leaves the
//!     pool destroyed with the check failing closed; Aeris keeps
//!     the last good content on reload failure (typed error
//!     surfaced) and stat/open failures keep the copy exactly like
//!     the reference `unchanged:` path.
//! 14. **Gzip lists via `flate2`** (slice 10b, owner decision
//!     27.12): magic probe `1F 8B` parity (`is_gzip`), but the
//!     decoder is `MultiGzDecoder` — a documented superset of the
//!     reference single-member `z_readfile` (zlib window 47);
//!     concatenated gzip members are accepted.
//! 15. **Auto-hostlist runtime is modelled, not wired** (slice
//!     10b): [`auto`] provides the fail-counter pool, expiry and
//!     pure threshold decisions with injected clocks; the ctrack
//!     retrans window, RST emission and UDP pcounter plumbing land
//!     with the packet path (slice 10e) per the CONTRACT.
//! 16. **Sandbox = whitelist, stricter than upstream** (slice
//!     10c): the reference blacklists `os.execute`/`io.popen`/
//!     `debug`/`package.loaded.debug`; Aeris never loads `debug`/
//!     `ffi` (`StdLib::ALL_SAFE & !PACKAGE`), prunes `os` to
//!     `{getenv, time}` and `io` to `{stderr}` + a guarded `open`
//!     (modes `"rb"`/`"wb"` only; relative paths join onto the
//!     explicit writable dir, absolute paths must stay inside it —
//!     lexical, component-wise, case-insensitive on Windows), and
//!     removes `dofile`/`loadfile`. Violations raise the typed
//!     [`DpiError::SandboxPathOutside`] text. Symlinks are not
//!     resolved (no portable std API under `forbid(unsafe_code)`).
//! 17. **No interpreter mode** (slice 10c): `--interpreter`/
//!     `no_sandbox`, luaposix and linenoise are NOT implemented;
//!     `--lua-mods` parses (10a) and is ignored at runtime (there
//!     are no modules to load). The reference's
//!     `lua_init_static_modules` parity is `NEVER`.
//! 18. **`uname` compat shim** (slice 10c): `sysname` carries the
//!     "CYGWIN" prefix the reference Windows build reports
//!     (scripts gate absolute-path handling on
//!     `sub(sysname,1,6)=="CYGWIN"`); `nodename` = COMPUTERNAME;
//!     `release`/`version`/`machine` are honest Aeris values.
//! 19. **Default blobs are synthetic (clean room, D-26/D-40)**
//!     (slice 10c): `fake_default_tls` is an own valid TLS
//!     ClientHello with SNI `www.microsoft.com` (structure
//!     test-verified; byte-level identity with the upstream
//!     array is NOT required), `fake_default_http` carries the
//!     factual header text, `fake_default_quic` is 620 bytes with
//!     the first byte `0x40`.
//! 20. **HEX blob overflow is an explicit error** (slice 10c):
//!     beyond `MAX_BLOB_SIZE` (16384) the reference truncates
//!     silently; Aeris raises [`DpiError::BlobHexInvalid`].
//! 21. **mlua runtime artifacts** (slice 10c): `gettid` is a
//!     stable per-thread counter shim (no portable Windows TID
//!     API under `forbid(unsafe_code)`); type-error texts are
//!     unpositioned mlua-style equivalents with mlua type names
//!     ("integer expected, got string" — `integer`, not PUC's
//!     `number`); host errors arrive wrapped in
//!     `CallbackError { traceback, cause }`; script-error sink
//!     lines strip the `\nstack traceback:` mlua appends (the
//!     reference logs the raw error object — `lua_pcall(..., 0)`).
//! 22. **WinDivert filter overflow is explicit** (slice 10d): beyond
//!     `WINDIVERT_MAX` (16384) / `WINDIVERT_PORTFILTER_MAX` (4096)
//!     the reference truncates silently via `snprintf`; Aeris raises
//!     [`DpiError::FilterTooLarge`]. Further slice-10d divergences
//!     (lazy `@file` resolution, UTF-8 raw files, canonical dedup key)
//!     are documented in [`windivert_filter`]'s module header.
//!
//! [bol-van/zapret2]: https://github.com/bol-van/zapret2

#![forbid(unsafe_code)]

pub mod applist;
pub mod applist_live;
pub mod args;
pub mod auto;
pub mod autoselect;
pub mod blobs;
pub mod capture;
pub mod checksum;
pub mod conntrack;
pub mod desync;
pub mod desync_lua;
pub mod diagnostics;
pub mod dissect;
pub mod error;
pub mod escalation;
pub mod filters;
pub mod hostlist;
pub mod ipcache;
pub mod ipset;
pub mod l7;
pub mod lists;
pub mod lua;
// 10g-5а (D-g6): the residual crypto host family (hash/aes/aes_gcm/
// aes_ctr/hkdf/bcryptorandom — parity lua.c:558-775); the six names
// left the stub list. Pure-Rust crypto over the in-graph nodes
// (aes/cipher/hmac/sha2/aes-gcm/ctr/ghash/aws-lc-rs — zero new graph
// nodes; decision D-g6-разрешение: HKDF — RFC 5869 transcription,
// GCM — manual NIST SP 800-38D construction over ghash+aes).
pub mod lua_crypto;
// 10g-5б (D-g7): the get_ifaddrs host function (parity lua.c:
// 3163-3330 + helpers.c mask grammar) — the last 10c stub name left
// the list; the registry surface is fully real. Raw enumeration rides
// the aeris-iphlpapi boundary (additive adapters_full — zero new
// graph nodes); ALL byte-shaping (netmask/broadcast grammar, field
// presence, winws2 key form) lives here, testable synthetically.
pub mod lua_ifaddrs;
pub mod lua_runtime;
pub mod packet_queue;
pub mod pipeline;
pub mod probe;
pub mod profile;
pub mod protocol;
pub mod quic;
pub mod ranges;
pub mod reasm;
pub mod sources;
pub mod timer;
pub mod tokenizer;
pub mod watchdog;
pub mod windivert_filter;
pub mod zstream;

pub use args::{EngineArgs, StrategySet};
pub use error::DpiError;
pub use profile::DesyncProfile;

/// Parse a winws2-style argument list into the engine arguments plus
/// the strategy set (profiles + templates). Parity entry point: the
/// reference `main()` getopt loop over `argv`.
pub fn parse_strategy_set(tokens: &[String]) -> Result<StrategySet, DpiError> {
    StrategySet::from_tokens(tokens)
}
