# Netd Desktop (Phase 2 Tauri v2 Shell)

Unprivileged Windows desktop control UI for `NetdService`.

- Communicates with `netd` exclusively over the SDDL-authenticated Named Pipe (`\\.\pipe\netd-ipc`) via `crates/protocol`.
- Uses a zero-bundler static frontend (`ui/`) to minimize memory footprint and build complexity.
- Kept outside the root Cargo workspace so headless builds (`cargo build --workspace --target x86_64-pc-windows-msvc --locked`) remain lightweight.

## Build (Windows 11 x64)

```powershell
cargo install tauri-cli --version "^2"
cd apps\desktop\src-tauri
cargo tauri build
```
