# Configuration implementation status / Статус конфигурационного модуля

Development branch, not a stable YAML contract.

- The original UTF-8 text is kept privately, unchanged; no serialization back into a provider subscription.
- Single document, 16 MiB input cap, bounded parser budgets; reject duplicate keys, unsupported tags and includes. Diagnostics never print input text, parser excerpts or supplied values.
- Initial structural checks cover basic mode/ports/booleans, TUN and DNS field shapes, proxy/group identities, common references, and an iterative cycle check. Rules preserve provider ordering; user rules are a separate ordered sequence and a preview places them first.
- The checker accepts a provider-declared `GLOBAL` proxy group. Rules and `dialer-proxy` may target an implicit `GLOBAL`. Group members must reference a declared `GLOBAL`, which may appear later in the YAML. An explicit group participates in duplicate and cycle checks. Actual group construction and selection remain runtime work.
- Top-level `hosts` accepts an omitted, null, or empty mapping (CFG-01, DNS-02). Nonblank keys map to a nonblank string or a nonempty list of nonblank strings. FlClashX models scalar entries and its pinned core also accepts lists and singleton aliases, with special handling for `lan`. The synthetic fixture verifies that scoped IPv6, aliases, and other strings are preserved in the original YAML. Blank keys or values fail the structural check. Domain matching, alias cycles, literal-address validation for multi-value entries, and local resolution require separate checks before runtime activation. [FlClashX hosts model](https://github.com/pluralplay/FlClashX/blob/a9bbb66f6aec3e47359819c93976148a1d270e23/lib/models/clash_config.dart#L2192) · [Pinned Mihomo hosts parser](https://github.com/MetaCubeX/mihomo/blob/0455d0d28c4526937380505153e65a843d8612e8/config/config.go#L1137-L1165) · [Pinned host-value parser](https://github.com/MetaCubeX/mihomo/blob/0455d0d28c4526937380505153e65a843d8612e8/component/resolver/host.go#L68-L97)
- Proxy group health fields are optional. When present, `url` is a string, `interval` and `timeout` are nonnegative integers in the Windows x64 reference range, and `lazy` is a boolean. `url-test` also checks `tolerance` as an unsigned 16-bit integer. The checker preserves empty URLs, zero values, and other unchecked group fields. The synthetic `group-health.yaml` fixture exercises CFG-01 shape and reference checks. URL semantics, defaults, scheduling, and latency measurements remain runtime work. [FlClashX group test](https://github.com/pluralplay/FlClashX/blob/a9bbb66f6aec3e47359819c93976148a1d270e23/test/models/config_test.dart#L1083-L1126) · [Mihomo group options](https://github.com/MetaCubeX/mihomo/blob/0455d0d28c4526937380505153e65a843d8612e8/adapter/outboundgroup/parser.go) · [Mihomo URL test options](https://github.com/MetaCubeX/mihomo/blob/0455d0d28c4526937380505153e65a843d8612e8/adapter/outboundgroup/urltest.go#L17-L19)
- `aeris config check FILE` returns 0 only for a structural pass, 1 for a read/parse/check error, 2 for an unsupported command. It explicitly reports that runtime compatibility has NOT been verified. No network sockets, DNS, TUN, drivers or activation.
- The unchecked top-level field count only covers root keys. Sections such as `dns`, `tun`, and `proxies` have partial structural checks and can still contain unvalidated nested fields. The unchecked rule matcher count identifies rule kinds outside the checker. Protocol-specific schemas, provider contents, full rule payload validation, sub-rules, dynamic groups, and runtime activation still require implementation.
- `dns.nameserver-policy` accepts an optional mapping from nonblank selectors to nonblank strings or lists of nonblank strings (CFG-01, DNS-02). An omitted, null, or empty mapping has no entries, and an empty resolver list passes the shape check. The FlClashX serializer can emit a single resolver string or a list. The checker preserves the original YAML bytes, including selector spelling and order, list order, and `#route` fragments. It does not split selectors or resolver strings, interpret schemes, or run DNS. The `.example` fixture is synthetic and tests structure only. [FlClashX serializer test](https://github.com/pluralplay/FlClashX/blob/a9bbb66f6aec3e47359819c93976148a1d270e23/test/models/dns_override_test.dart#L109-L124) · [FlClashX core dependencies](https://github.com/pluralplay/FlClashX/blob/a9bbb66f6aec3e47359819c93976148a1d270e23/core/go.mod) · [Pinned Mihomo policy parser](https://github.com/MetaCubeX/mihomo/blob/0455d0d28c4526937380505153e65a843d8612e8/config/config.go#L1340-L1354)
- An optional `dns.fallback-filter` accepts an omitted, null, or empty mapping (CFG-01, DNS-02). Omitted or null fields add no filter settings. Non-null `geoip` is a boolean, `geoip-code` is a string including the empty string, and `ipcidr`, `domain`, and `geosite` are lists whose items must be strings. When `dns.fallback` contains a configured resolver, the checker also validates each `ipcidr` address and prefix length with the shared IPv4/IPv6 parser. Otherwise it checks the list and item types while preserving the dormant strings. The synthetic fixture covers original bytes and errors without displaying input. Resolver activation, GeoData lookup, and domain/geosite matching remain runtime work. [FlClashX fallback model](https://github.com/pluralplay/FlClashX/blob/a9bbb66f6aec3e47359819c93976148a1d270e23/lib/models/clash_config.dart#L1197-L1207) · [FlClashX serializer test](https://github.com/pluralplay/FlClashX/blob/a9bbb66f6aec3e47359819c93976148a1d270e23/test/models/dns_override_test.dart#L109-L124) · [Pinned Mihomo fallback parser](https://github.com/MetaCubeX/mihomo/blob/0455d0d28c4526937380505153e65a843d8612e8/config/config.go#L1571-L1585) · [Pinned CIDR parser](https://github.com/MetaCubeX/mihomo/blob/0455d0d28c4526937380505153e65a843d8612e8/component/cidr/ipcidr_set.go#L19-L25)
- For checked rules, the structural checker rejects unrecognized trailing arguments without echoing them. It accepts `no-resolve` and `src` on `IP-CIDR`, `IP-CIDR6`, `GEOIP`, `IP-ASN`, and `RULE-SET`. Both CIDR names accept both address families. The checker validates the address and its prefix length without masking host bits or rewriting the original. These checks cover provider and separate user rules (CFG-01/CFG-02). [Mihomo rule parser](https://github.com/MetaCubeX/mihomo/blob/0455d0d28c4526937380505153e65a843d8612e8/rules/parser.go) · [CIDR constructor](https://github.com/MetaCubeX/mihomo/blob/0455d0d28c4526937380505153e65a843d8612e8/rules/common/ipcidr.go)
- Initial limits and parser choice are implementation decisions, not new user-facing YAML options; adjust against real sanitized FlClashX fixtures and performance/security tests.
- Parser dependencies: serde-saphyr 2.2.0 and serde_json 1.x. Build lockfile and audit dependency licenses/security before merge. No upstream project code copied.

The first fixture is synthetic, not evidence of server or real-profile compatibility.

## Immutable profile candidates

The internal ProfileStore publishes structurally checked immutable snapshots, with independent user rules and a generation precondition. Invalid candidates and stale writers leave the old snapshot unchanged. Existing readers retain the old snapshot; one previous snapshot can be restored with a new generation. This is in-memory candidate storage only; there is no active configuration, disk persistence, live socket migration or runtime rollback yet. User rules with supported simple matchers are checked against candidate proxy/group/provider references. Complex matcher semantics and nested fields remain unchecked. The CLI accepts both `config check` and the documented `config test` alias.

### Separate user-rule and provider updates (CFG-02, CFG-03)

User edits submit an ordered in-memory `UserRules` value through `ProfileStore::update_user_rules`. Each entry retains its text and enabled state. Enabled entries precede provider rules in their submitted order. Disabled entries stay available for editing and are excluded from effective order, structural rule checks, and unreachable-rule diagnostics. All typed entries count toward the 16 MiB per-rule, 32 MiB total text, and YAML event-derived count limits. The existing YAML sequence of strings still loads with every entry enabled under its original decoder limits. Provider YAML remains byte-for-byte unchanged by user edits.

`ProfileStore::refresh_provider` retains the current user entries and validates enabled entries against the candidate provider. If a refreshed profile removes a target referenced by an enabled rule, the refresh fails with the current and previous snapshots retained. A caller can edit or disable the affected rule and retry with the latest generation. Only one valid edit or refresh for the same generation can publish. The losing valid candidate reports a conflict, and an invalid candidate can report its validation error. Rollback restores the previous complete in-memory snapshot under a new generation. This change covers candidate handling. GUI and IPC wiring, on-disk storage and runtime activation remain open.

The Windows workspace checks for the merged parser and snapshot changes are recorded in [STATUS.md](STATUS.md).

Текущий ограниченный декодер `serde-saphyr` и его представление YAML являются техническим выбором. Изменение декодирования на этапе 2 по D-26 должно сохранить исходные байты, лимиты, redaction, формат ошибок, порядок правил, безопасное обновление снимка и совместимость закреплённого FlClashX. Прототип проверки `profile` остаётся за пределами main до решения вопроса о написании скаляров.

## Reference fixtures and parser review (stage 2, D-28)

### Provenance

Fixtures under `tests/fixtures/flclashx/` are sanitized derivatives of shapes taken from the pinned references. Fixtures are data, not copied code; no upstream project code was copied.

| Source | Pinned revision | Used for |
|---|---|---|
| FlClashX | `a9bbb66f6aec3e47359819c93976148a1d270e23` | `test/models/dns_override_test.dart` (DNS override shapes, `ProxyProviderOptions` health-check/override), `test/models/config_test.dart` (`ProxyGroup` definition), `lib/models/clash_config.dart` (`Dns`/hosts models), `core/go.mod` (YAML library pin) |
| Mihomo (FlClashX build) | `0455d0d28c4526937380505153e65a843d8612e8` | `config/config.go` (`RawConfig`, `RawDNS`, `RawProfile`, `RawSniffer`, `RawGeoXUrl`, `RawFallbackFilter`, `parseHosts`), `constant/dns.go` (`DNSMode`/`FilterMode`), `log/level.go`, `tunnel/mode.go`, `component/process/find_process_mode.go`, `listener/config/tunnel.go` |
| go-yaml v3 | `go.yaml.in/yaml/v3 v3.0.5` (per the pinned `core/go.mod`) | `resolve.go` (scalar resolution table), `decode.go` (duplicate-key behavior) |

Sanitization: `.example` domains, documentation IP ranges (RFC 5737/6598 and 198.18.0.0/16), placeholder credentials. `listeners` is intentionally absent from the fixtures: its shape was not verified against the pinned sources yet, and it lands with its structural check rather than as a guess.

The fixture tests (`tests/flclashx_fixtures.rs`) prove that these real shapes parse, pass the structural check, and preserve the original bytes, including the complete 27-key `RawDNS` set. They are not evidence of runtime compatibility.

### D-26 parser review: serde-saphyr 2.2.0 vs go-yaml v3

The configured decoder (bounded budget, unsupported tags rejected, non-finite floats rejected) was probed empirically against the go-yaml v3 resolution table:

| Scalar class | go-yaml v3 (pinned reference) | serde-saphyr 2.2.0 (state at review; bool/octal rows fixed by options below) | Divergence |
|---|---|---|---|
| Bool | Only `true/True/TRUE`, `false/False/FALSE` | YAML 1.1 forms accepted too (`yEs`, `yes`, `on`, `y`, `n`, `no`, `off`, `tRue`, `fAlSe`) | **Yes** — false accept on bool fields (e.g. `allow-lan: yes`), false reject on string fields (`external-ui-name: yes`) |
| Null | ``, `~`, `null`, `Null`, `NULL` | Same (`NuLl` is a string in both) | No |
| Int with leading zeros | `ParseInt` base 0 → octal (`017` → 15) | Float (`017` → 17.0) | **Yes** (pathological for ports/TTL) |
| Int with underscores | Stripped (`1_000` → 1000) | Same | No |
| Int `0x`/`0o`/`0b` | Supported | Same | No |
| Sexagesimal `1:30` | String | String | No |
| Timestamps | `!!timestamp` | String | Yes (Mihomo config has no timestamp YAML fields) |
| `.inf`/`.nan` | Float | Rejected by our `NonFiniteFloatPolicy` | Intentionally stricter (fail-closed); no float fields in Mihomo config |
| Duplicate keys | Struct: error (`field already set`); map: last wins | Rejected everywhere | Stricter (fail-closed), documented |
| Tags | Resolved | Rejected (`reject_unsupported_tags`) | Matches the Aeris requirement |
| Merge `<<` | Expanded | Expanded (`MergeKeyPolicy::Merge` default) | No |
| Aliases | Supported | Supported within budget | No |

**Verdict (D-26 application)**: keep serde-saphyr 2.2.0. It meets the hard requirements: original byte preservation (the source text is kept separately and never re-serialized), bounded budgets, duplicate-key and unsupported-tag rejection, redaction-safe errors, and merge/alias handling that matches the reference. Two decoder options are required for full scalar parity with the pinned reference; both are enabled in stage 2.2 together with the `profile` section check (D-28):

1. `strict_booleans = true` — restricts boolean resolution to the YAML 1.2 core spellings, exactly the go-yaml v3 table. This fixes the `profile` scalar class and every bool field in both directions, without touching the shared decoding path for other types.
2. `legacy_octal_numbers = true` — resolves leading-zero integers as octal, like go-yaml v3 `ParseInt` base 0.

Both preserve: original bytes, limits, error format, rule order, and snapshot semantics.

### CFG-01 defects found by the review (all fixed in stage 2.2)

1. `dns.enhanced-mode`: the checker accepted `hybrid`, which the pinned reference rejects (`DNSModeMapping` = `normal`/`fake-ip`/`redir-host`), and rejected `normal`, which the reference accepts. Fixed: the accepted set is now `normal`/`fake-ip`/`redir-host`, matched case-insensitively like the reference `UnmarshalText`.
2. Enum checks generally: the pinned Mihomo unmarshals `mode` (`TunnelMode`), `log-level` (`LogLevel`), `find-process-mode` (`FindProcessMode`), `dns.enhanced-mode` (`DNSMode`), and `dns.fake-ip-filter-mode` (`FilterMode`) case-insensitively (`strings.ToLower`). Fixed: all five checks are now case-insensitive, and `log-level`/`find-process-mode` gained their structural checks. `dns.fake-ip-range`/`fake-ip-range6` are validated as CIDR prefixes only in fake-ip mode, mirroring the reference and the configured-feature precedent of `fallback-filter`.
3. Bool fields accepted YAML 1.1 spellings the pinned reference rejects (table above) — fixed by `strict_booleans`.
4. The `profile` section (`store-selected`, `store-fake-ip`) had no structural check — fixed: both fields are checked as optional reference-spelled booleans.
5. Leading-zero integers resolved as floats instead of octal ints (table above) — fixed by `legacy_octal_numbers`.

Also fixed in stage 2.2: the CONFIGURATION section 2 compatible-syntax subset gained structural checks for `external-controller`, `external-ui`, `secret`, `bind-address`, `global-ua`, `interface-name` (optional strings), `geodata-mode`/`geo-auto-update` (optional booleans), `lan-allowed-ips`/`lan-disallowed-ips` (optional CIDR lists), and `geox-url` (string map). Diagnostics carry field paths only and never echo supplied keys or values. `sniffer` and `listeners` remain unchecked pending their verified nested-shape checks.
