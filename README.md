# Aeris Core

**Breathe freely.** Independent Rust networking core for Windows x64. Development version 0.1.0. Initialization only: the CLI currently exposes help/version and structural YAML checks; VPN, DNS, DPI and service operations are not implemented. No network changes are made by the scaffold.

[Aeris client](https://github.com/geliopat/Aeris) · [Resources](https://github.com/geliopat/Aeris-Resources) · [Specification](docs/SPECIFICATION.md) · [Roadmap](docs/ROADMAP.md)

## Build the scaffold

```powershell
cargo build --workspace --locked --release
cargo test --workspace --locked
.\target\release\aeris-core.exe version
```

CLI installation layout (deployment order, M-28): (1) build the workspace (`cargo build --workspace --locked --release`); (2) place `aeris-core.exe` (the core binary: scaffold surface + service worker) AND `aeris.exe` (the product CLI, crate `aeris-cli`, D-60) in the core root; (3) place `cli/aeris.cmd` in its `cli` subdirectory; (4) add only the `cli` directory to PATH, not the GUI directory. Name resolution: the `aeris` command goes through `cli/aeris.cmd` to `aeris.exe` — the single user entry point (D-60); its local diagnostics (`config check` / `connect` / `resolve` / `tun`) delegate to the same core implementations (D-60 decision 4). `aeris-core.exe` keeps its own name and makes no `aeris` claim. Installer registration is not implemented. The project license is pending upstream audit; no third-party code is included here.

Configuration branch: see [implementation status](docs/CONFIG-IMPLEMENTATION.md). `aeris config check FILE` does not establish runtime compatibility or activate anything.
