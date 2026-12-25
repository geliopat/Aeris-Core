// The C.6b benchmark harness module (dev-only; outside the cargo
// workspace). Dependencies are proxy-pinned by revision (journal
// 25.12: pseudo-version pins replace the local-checkout plan for
// reproducibility); hashes live in go.sum.
module github.com/geliopat/Aeris-Core/tools/bench/go

go 1.20

require github.com/metacubex/mipstack v0.0.0-20261019124225-9a80a07eaeb9
