// The C.6 benchmark harness module (dev-only; outside the cargo
// workspace). C.6b landed the mipstack line; C.6c adds the gvisor line
// (proxy pin e2cbcd6) and the system-stack line. Dependencies are
// proxy-pinned by revision (journal 25.12: pseudo-version pins replace
// the local-checkout plan for reproducibility); hashes live in go.sum.
module github.com/geliopat/Aeris-Core/tools/bench/go

go 1.20

require (
	github.com/metacubex/gvisor v0.0.0-20260922041103-e2cbcd6e7400
	github.com/metacubex/mipstack v0.0.0-20261019124225-9a80a07eaeb9
)

require (
	github.com/google/btree v1.1.2 // indirect
	golang.org/x/sys v0.30.0 // indirect
	golang.org/x/time v0.10.0 // indirect
)
