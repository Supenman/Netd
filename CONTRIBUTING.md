# Contributing to Netd

Thank you for your interest in contributing to **Netd**! Please review these guidelines before opening an issue or pull request.

## Engineering Principles & Constraints

1. **Zero GPL / AGPL Crate Policy**: Netd is MIT-licensed. Do **not** add any GPL or AGPL Rust crate dependencies to `Cargo.toml` or `apps/desktop/src-tauri/Cargo.toml`. Windows CI enforces a strict license gate (`cargo metadata`) across both manifests.
2. **Preserve `Cargo.lock` & Version Sync**: Keep `Cargo.lock` consistent (`--locked` builds in CI) and ensure all versioned manifests stay synchronized (`Cargo.toml`, `apps/desktop/src-tauri/Cargo.toml`, `apps/desktop/src-tauri/tauri.conf.json`, `scripts/installer/netd.iss`).
3. **Bilingual Parity (`zh-CN` / `en-US`)**: Any UI change must update both locales symmetrically in [`apps/desktop/ui/i18n.js`](apps/desktop/ui/i18n.js) or use proper `isEn()`/`tr()` guards. Hardcoded CJK text in HTML or unguarded JS is blocked in CI by [`apps/desktop/tests/check_i18n.py`](apps/desktop/tests/check_i18n.py) and Chromium Playwright checks.
4. **Zero-Bundler Strict-CSP Frontend**: The desktop frontend uses plain ES modules/IIFEs under [`apps/desktop/ui/`](apps/desktop/ui/) (`js/core.js`, `js/views-*.js`, `js/actions.js`, `app.js`) with CSP `script-src 'self'`. Avoid external CDN scripts or inline JS handlers.
5. **Security & Redaction**: Never log unredacted credentials, UUIDs, proxy links, or custom DoH paths; preserve MCP default-`deny` gating and `SYSTEM` / `Administrators` ACL restrictions on Windows daemon directories.

## Local Development & Verification

### Linux / Cross-Platform Crates & Desktop UI

```bash
# 1. Core crates & CLI
cargo test --locked -p netd-profiles -p netd-protocol -p netd-cli

# 2. Tauri v2 desktop backend tests
cargo test --manifest-path apps/desktop/src-tauri/Cargo.toml

# 3. Frontend syntax, i18n coverage & Playwright E2E regression
for f in apps/desktop/ui/*.js apps/desktop/ui/js/*.js; do node --check "$f"; done
python3 apps/desktop/tests/check_i18n.py
python3 apps/desktop/tests/ui_regression.py
```

### Windows 11 x64

```powershell
cargo test --workspace --target x86_64-pc-windows-msvc --locked
cargo test --manifest-path apps/desktop/src-tauri/Cargo.toml --target x86_64-pc-windows-msvc
```

## Module Map

- `crates/profiles/src/`: `store`, `share`, `render`, `xray`, `singbox`, `routing`, `parser`, `clash_yaml`, `mcp`, `probe`, `webdav`, `update`.
- `crates/cli/src/`: `main`, `ops`, `mcp`.
- `crates/daemon/src/`, `crates/netctl/src/`, `crates/sidecar/src/`, `crates/sysproxy/src/`, `crates/protocol/src/`: Windows service, Wintun/WFP, sidecar sandboxing, WinINet SysProxy, Named Pipe IPC.
- `apps/desktop/src-tauri/src/`: `main.rs`, `backend.rs`, and `backend/{lifecycle,daemon_ops,probes,setup,local_core,system,support,imports,linux,tests}.rs`.
- `apps/desktop/ui/`: `index.html`, `styles.css`, `theme-init.js`, `i18n.js`, `js/*`, `app.js`.

## Submitting Pull Requests

- Keep commits focused and descriptive (`feat(...)`, `fix(...)`, `refactor(...)`, `docs(...)`).
- Include test additions or updated Playwright assertions when adding user-visible UI or routing behavior.
- Wait for both **Windows CI** and **Linux desktop CI** checks to pass.
