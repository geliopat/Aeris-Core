# Public Suffix List data assets (stage 8, sub-item 3, slice D)

Provenance for the bundled PSL data. The reference consumer (Mihomo
`getKey`, `adapter/outboundgroup/loadbalance.go`) derives the
load-balance hash key's domain part with
`golang.org/x/net/publicsuffix.EffectiveTLDPlusOne`; the x/net version
pinned by the functional baseline (v0.35.0) embeds the publicsuffix.org
list at the revision below. Aeris pins the same revision so the
clean-room eTLD+1 extractor (`src/psl.rs`) is bit-parity with the
baseline by data as well as by algorithm (D-26/D-40, DEPENDENCY-POLICY
per-artifact pinning).

## Files

| File | Role | SHA-256 |
|---|---|---|
| `public_suffix_list.dat` | upstream list, verbatim, unmodified | `4DD388D5006A37C0748F17E1088ECD05C821DA88EFF36963BCC36297D7DEA96E` |
| `rules.psl` | derived canonical ASCII rules, consumed by `src/psl.rs` | `BC027DD4A81AAA66F0131C2D319A395E3372EDC1EA6309A572BC0D9F6A9DAB06` |
| `LICENSE` | upstream license text (MPL-2.0), verbatim | `66A3107D5AD6A058AAB753EAAC2047CCB2ED0E39465DD0FE5844DA3E300D5172` |

- Source: https://github.com/publicsuffix/list, file `public_suffix_list.dat`.
- Pinned revision: `63cbc63d470d7b52c35266aa96c4c98c96ec499c`
  (2023-08-03T10:01:25Z) — the revision recorded in x/net v0.35.0
  `publicsuffix/table.go` (`version` constant).
- License: Mozilla Public License 2.0 (see `LICENSE`; the upstream file
  header carries the MPL notice). `rules.psl` is a derivative of the
  upstream data and remains MPL-2.0. No modification of upstream rules
  was performed beyond the documented conversion.

## Derivation of `rules.psl`

`rules.psl` mirrors the exact rule set the reference generator embeds:
one canonical ASCII rule per line, upstream order preserved, 9105 rules.

1. Read `public_suffix_list.dat` line by line; `TrimSpace` each line.
2. Skip lines containing `BEGIN ICANN DOMAINS` / `END ICANN DOMAINS`
   (section markers), empty lines and `//` comments — the skip logic of
   the upstream table generator `golang.org/x/net/publicsuffix` gen.go.
3. Apply `golang.org/x/net/idna.ToASCII` to every rule (the upstream
   generator converts IDN rules to punycode; 461 of the 9105 rules are
   non-ASCII in the upstream file).
4. Validate the canonical form `^[a-z0-9_!*\-\.]+$` (same as gen.go).

The conversion ran once with a throwaway Go tool outside the repository
(x/net v0.35.0 from the module cache, `GOPROXY=off`); the derived output
was verified line-for-line identical to the reference's own converted
rule list (`x/net@v0.35.0/publicsuffix/table_test.go`, `var rules`,
9105 entries, zero differences). The runtime parser consumes
`rules.psl` only and does not implement IDNA; the verbatim upstream
file is kept for provenance and diff-auditability, and a unit test
cross-checks its rule-line count against the derived asset.

Updating the list is a separate policy decision: re-download at the new
revision, re-run the documented conversion, re-verify against the
reference table, and update the hashes and decisions above.
