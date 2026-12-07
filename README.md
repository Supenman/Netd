# Netd

Rust proxy suite with a system-level TUN service for Windows 11 x64 and a local-port desktop app for Windows and Linux (**MIT-licensed**, zero GPL/AGPL dependencies).

## Architecture

- **`crates/daemon` (`netd`)**: Elevated Windows service (`LocalSystem`) and `--console` runner managing Wintun, routes, interface DNS, dynamic WFP DNS leak protection (`FWPM_SESSION_FLAG_DYNAMIC`) and Kill Switch, pure-permissive L3-to-SOCKS5 forwarding (`smoltcp` / `netstack-smoltcp` + MIT RFC 1928/1929), live connection tracking, and `CoreDriver` engine supervision.
- **`crates/netctl`**: Journaled Windows network control (`C:\ProgramData\Netd\journal.json`), SHA-256-verified Wintun 0.14.1 loader, `NotifyRouteChange2` underlay bypass refresh, and dynamic WFP DNS guard / app bypass.
- **`crates/protocol`**: Framed JSON IPC protocol over SDDL-authenticated Named Pipe (`\\.\pipe\netd-ipc`).
- **`crates/cli` (`netd-cli`)**: Unprivileged CLI (`status`, `start`, `stop`, `recover`, `diagnostics`, `connections`, `logs`, optional `--json`) and an MCP stdio server (`netd-cli mcp`).
- **`crates/sysproxy` (`netd-sysproxy`)**: Unprivileged user-session WinINet system proxy manager with its own atomic recovery journal, UWP loopback exemption and `watch` mode (never touches WinINet from Session 0).
- **`crates/sidecar`**: Hash-verified, restricted-token, `KILL_ON_JOB_CLOSE` Job Object runner for external proxy cores (MPL-2.0 `Xray-core`, MIT `Hysteria2`).
- **`crates/profiles`**: Node / subscription parsing (SOCKS5, HTTP, VLESS incl. Reality/WS/gRPC/xhttp, VMess, Trojan, Shadowsocks, WireGuard, Hysteria2; Base64, Clash YAML, Sing-box, SIP008, Surge, WireGuard `.conf`), latency probing, routing modes (`Global` / `BypassCn` / `Direct`) with rule presets, and GitHub release update checks.
- **`apps/desktop`**: Standalone unprivileged Tauri v2 desktop app for subscriptions, node management, routing rules, logs and local HTTP `10809` / SOCKS5 `10808` proxies. Windows also supports TUN and WinINet integration, a tray menu and SHA-256-verified auto-update. See [desktop build and Linux setup](apps/desktop/README.md).

Release history: see `CHANGELOG.md` (current version **1.5.1-rc.1**, shared by all crates via `[workspace.package]`).

## Application and destination-port routing

In **Rules → Route Groups**, add an executable name (for example, `git.exe`) or
absolute executable path per line and select the group's outbound. Application
rules apply to TCP and UDP captured by Windows TUN. Explicit application
bypasses still take precedence, and TUN continues to handle DNS separately. Rules only see traffic captured by Netd.
The TUN sidecar reserves loopback listeners in the range 11000–11127 for
application groups.
Within proxy routing, explicit custom domain/IP rules come first, followed by
matching application rules and then regular group rules. Groups of the same
kind are evaluated in list order.

Destination ports accept a list such as `443, 8000-8100` in TUN, System Proxy,
and Local Port modes. In Direct routing mode only exit-locked groups can
override direct traffic. A bare SOCKS5 node uses the bundled Xray core when the
rules need it. A legacy Hysteria2 profile using these rules requires sing-box.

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
  - On a dedicated Windows 11 test machine with the Netd service stopped, run
    `scripts/verify-all.ps1` from elevated PowerShell. It checks crash recovery,
    repeated start/stop, soak, live TCP, and memory. For a managed-core profile,
    pass `-SidecarProcessName xray` (or the executable name of the selected
    core) to also test child-process recovery and adapter preservation.
  - Granular modes: `scripts/phase1-acceptance/verify-phase1.ps1 -Mode All|ForceKill|PrepCrash|Cycles|Soak|NetworkWatch`
  - Phase 2 memory baseline: `scripts/phase2/measure-memory.ps1`
  - Phase 3 verification: `scripts/phase3/verify-phase3.ps1`
  - On Windows 11, use two different executables against the same target to
    verify that each app uses the configured group's ingress and its actual
    outbound. Repeat with both TCP and UDP, and compare the destination-port
    result in TUN and System Proxy where the client supports that transport.
    Check Ethernet/Wi-Fi switching, suspend/resume, upgrade, and uninstall
    separately. Record DNS and route settings before and after.
- **Licensing**: See `LICENSE` and `THIRD_PARTY_NOTICES.md`.
