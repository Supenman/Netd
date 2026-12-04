# Netd

Windows 11 x64 system-level TUN proxy daemon and desktop control suite written in Rust (**MIT-licensed**, zero GPL/AGPL dependencies).

## Architecture

- **`crates/daemon` (`netd`)**: Elevated Windows service (`LocalSystem`) and `--console` runner managing Wintun, routes, interface DNS, dynamic WFP DNS leak protection (`FWPM_SESSION_FLAG_DYNAMIC`) and Kill Switch, pure-permissive L3-to-SOCKS5 forwarding (`smoltcp` / `netstack-smoltcp` + MIT RFC 1928/1929), live connection tracking, and `CoreDriver` engine supervision.
- **`crates/netctl`**: Journaled Windows network control (`C:\ProgramData\Netd\journal.json`), SHA-256-verified Wintun 0.14.1 loader, `NotifyRouteChange2` underlay bypass refresh, and dynamic WFP DNS guard / app bypass.
- **`crates/protocol`**: Framed JSON IPC protocol over SDDL-authenticated Named Pipe (`\\.\pipe\netd-ipc`).
- **`crates/cli` (`netd-cli`)**: Unprivileged CLI (`status`, `start`, `stop`, `recover`, `diagnostics`, `connections`, `logs`, optional `--json`) and an MCP stdio server (`netd-cli mcp`).
- **`crates/sysproxy` (`netd-sysproxy`)**: Unprivileged user-session WinINet system proxy manager with its own atomic recovery journal, UWP loopback exemption and `watch` mode (never touches WinINet from Session 0).
- **`crates/sidecar`**: Hash-verified, restricted-token, `KILL_ON_JOB_CLOSE` Job Object runner for external proxy cores (MPL-2.0 `Xray-core`, MIT `Hysteria2`).
- **`crates/profiles`**: Node / subscription parsing (SOCKS5, HTTP, VLESS incl. Reality/WS/gRPC/xhttp, VMess, Trojan, Shadowsocks, WireGuard, Hysteria2; Base64, Clash YAML, Sing-box, SIP008, Surge, WireGuard `.conf`), latency probing, routing modes (`Global` / `BypassCn` / `Direct`) with rule presets, and GitHub release update checks.
- **`apps/desktop`**: Standalone unprivileged Tauri v2 desktop app (tray-minimizable to free WebView2 RAM, subscriptions & node management, routing rules, live connections / logs, System Proxy mode via a local HTTP `10809` + SOCKS5 `10808` core, SHA-256-verified auto-update).

Release history: see `CHANGELOG.md` (current version **1.2.2**, shared by all crates via `[workspace.package]`).

## Build

```powershell
cargo test --workspace --target x86_64-pc-windows-msvc --locked
cargo build --workspace --release --target x86_64-pc-windows-msvc --locked
# Optional Phase 2 desktop shell:
cargo build --manifest-path apps/desktop/src-tauri/Cargo.toml --release --target x86_64-pc-windows-msvc
```

## Quick Start

1. Run `netd --console` once from an elevated terminal to provision the ACL-protected `C:\ProgramData\Netd` directory.
2. Download official **Wintun 0.14.1 amd64** from [wintun.net](https://www.wintun.net/) and place `wintun.dll` in `C:\ProgramData\Netd\wintun.dll` (SHA-256 verified before load).
3. Create `C:\ProgramData\Netd\netd.local.toml` (validate with `netd --check-config` or install with `scripts/service/apply-config.ps1`):

```toml
upstream = "<numeric SOCKS5 IP>:<port>"
dns_server = "<DNS server IP reachable through the proxy>"
# username = "<optional SOCKS5 username>"
# password = "<optional SOCKS5 password>"
# strict_dns = true
# dns_bypass_apps = ["C:\\Path\\To\\AllowedApp.exe"]
# bypass_cidrs = ["10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16"]
```

For managed external cores (such as MPL-2.0 `Xray-core`), see `docs/phase3-sidecar-guide.md`.

## Service Deployment & Verification

- **Install / Uninstall Windows Service** (elevated PowerShell):
  - `scripts/service/install-service.ps1 -SourceDir .\target\x86_64-pc-windows-msvc\release -StartNow`
  - `scripts/service/uninstall-service.ps1`
  - `scripts/service/apply-config.ps1 -ConfigFile <draft.toml>`
- **Installer (Inno Setup 6)**: `scripts/installer/netd.iss` (or tag `v*` to build via `.github/workflows/windows-release.yml`).
- **Acceptance Suite**:
  - Unified runner: `scripts/verify-all.ps1`
  - Granular modes: `scripts/phase1-acceptance/verify-phase1.ps1 -Mode All|ForceKill|PrepCrash|Cycles|Soak|NetworkWatch`
  - Phase 2 memory baseline: `scripts/phase2/measure-memory.ps1`
  - Phase 3 verification: `scripts/phase3/verify-phase3.ps1`
- **Licensing**: See `LICENSE` and `THIRD_PARTY_NOTICES.md`.
