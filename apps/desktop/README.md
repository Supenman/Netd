# Netd Desktop (Windows 11 x64)

Unprivileged Tauri v2 desktop application targeting **Windows 11 x64**, backed by modular Rust domain modules (`src-tauri/src/backend/*`) and a zero-bundler Swiss Precision frontend (`ui/js/*` + `ui/app.js`). It controls `NetdService` over Named Pipe IPC for full TUN takeover as well as zero-UAC local proxy / WinINet system proxy modes.

See [docs/architecture.md](../../docs/architecture.md) and [docs/v1.9-roadmap.md](../../docs/v1.9-roadmap.md) for engineering design and the Windows 11 maturity roadmap.

## Build & Test (Windows 11 x64)

```powershell
# Run desktop unit tests (Windows)
cargo test --manifest-path apps/desktop/src-tauri/Cargo.toml --target x86_64-pc-windows-msvc --locked

# Build release executable
cargo build --manifest-path apps/desktop/src-tauri/Cargo.toml --release --target x86_64-pc-windows-msvc --locked

# Or package via Tauri CLI
cargo install tauri-cli --version "^2"
cd apps\desktop\src-tauri
cargo tauri build
```

## Frontend & Regression Gates

```bash
for f in apps/desktop/ui/*.js apps/desktop/ui/js/*.js; do node --check "$f"; done
python3 apps/desktop/tests/check_i18n.py
python3 apps/desktop/tests/ui_regression.py
```
