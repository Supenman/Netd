# Netd

[中文](README.md) | [English](README.en.md)

A modern Rust proxy suite built natively for **Windows 11 x64**, providing a **system-level TUN daemon**, a **Swiss Precision Tauri v2 desktop app**, and a **CLI / MCP automation plane**. Netd is licensed under **MIT** with strictly zero GPL/AGPL crate dependencies (enforced by CI).

## Core Capabilities

- **Simple-First Everyday UX + One-Click Advanced Mode**
  - **Default Simple Mode**: Opens with a 2-step onboarding flow and focuses on everyday controls (master power switch, System Proxy / TUN selector, Rule / Global routing switch, one-click subscription/QR import, latency ping, and node switcher).
  - **Advanced Mode Toggle**: Reveals rule groups & route tracer, live connection telemetry & detail drawer, CLI / MCP approvals & audit logs, custom DNS / FakeIP, read-only redacted rendered config preview (`***REDACTED***`), and bounded JSON Patch override (`config_override_patch`).
  - **4-State Tray & Throttled Notifications**: Distinct tray icons for `Off`, `System Proxy`, `TUN`, and `Alert`, live node/rate tooltips, safe-quit cleanup, and throttled Windows native toast notifications.
- **Three Out-of-the-Box Takeover Modes**
  - **System Proxy (WinINet, Default Primary)**: Zero-UAC instant setup backed by a user-space local core (SOCKS5 `127.0.0.1:10808` / HTTP `127.0.0.1:10809`), preserving existing PAC/WPAD flags, UWP loopback exemptions, sleep/network debounced recovery, and an atomic rollback journal.
  - **Local Port Only**: Exposes local SOCKS5/HTTP listeners without altering system proxy settings (ideal for browser extensions, terminals, containers, and dev tools), with optional LAN sharing protected by auto-generated Basic Auth credentials.
  - **TUN Virtual Adapter (Windows 11)**: Uses SHA-256 verified Wintun and an in-house pure-MIT `smoltcp` L3-to-SOCKS5 forwarder with ICMPv4/ICMPv6 `ping` & `tracert`, 1024-connection tracking, live sleep/resume & Wi-Fi/Ethernet underlay rebinding, IPv4-only fallback, and companion IPv6 DNS SMHNR protection.
- **Multi-Profile Sets, Pure-MIT QR Sync & Automatic Maintenance**
  - **Isolated Multi-Profile Sets**: Create, clone, import, rename, and switch isolated profile sets (nodes, subscriptions, routing preferences, and route groups stored separately) with live hot-reload or clean standby disconnect on empty sets.
  - **Pure-MIT Node QR Import & Export**: Export any node as a clean SVG QR code or URI for mobile devices, and import nodes via Windows clipboard screenshot DIB decoding, `Ctrl+V` paste, or image files (zero new external crates / zero GPL).
  - **Persistent 7-Day Disk Traffic & Scheduled GeoData**: Stores daily RX/TX traffic on disk shared with `netd-cli`, auto-merges legacy WebView totals, and schedules zero-UAC GeoIP/GeoSite/SRS auto-updates alongside background subscription/`proxy-providers` refreshes.
  - **Dual Core Engines & Honest Protocol Status**: Bundles **Xray-core (MPL-2.0)** and **Hysteria2 (MIT)** with optional on-demand **sing-box** installation; surfaces `load-balance` -> `AutoFastest` mapping and unsupported `Masque` rendering notices upfront in import previews and node cards.
- **Granular Routing, Dev Coexistence & Anti-Leak Hardening**
  - **Purpose-Based Route Groups & Dev Presets**: Bind domains, IPs/CIDRs, Windows processes, and ports to dedicated nodes, `AutoFastest`, `Fallback`, direct, or block; includes one-click bypass presets for WSL2 (NAT & Mirrored `.wslconfig`), Docker Desktop, Hyper-V, RFC1918 networks, and Tailscale/WARP.
  - **Per-Group Exit Lock & Dynamic WFP Kill-Switch**: Fail-closed per-group locks stay enforced in Direct mode; kernel firewall sessions (`FWPM_SESSION_FLAG_DYNAMIC`), FakeIP (`198.18.0.0/15`), and encrypted DoH/DoT/DoQ prevent leaks across crashes.
- **Swiss Precision Desktop UI, Diagnostics & Automation**
  - **Desktop UX**: Supports `light` / `dark` / `system` themes, full **zh-CN / en-US** localization (verified across 429 symmetric keys + Playwright zero-CJK checks), slide-over connection drawer, batch rule creation, cross-tab settings search, `Ctrl+K` command palette, `Ctrl+F` search focus, and `?` shortcuts.
  - **Developer, Sync & Support Tooling**: One-click PowerShell/CMD/Bash env snippets, Git global proxy toggle, encrypted WebDAV cloud sync (Windows DPAPI at rest + optional CNG AES-256-GCM payload encryption), 1-click Network Rescue Kit, **redacted support bundle export**, and SHA-256 verified in-app updates.
  - **CLI & MCP Server**: `netd-cli` and stdio MCP server (`netd-cli mcp`, 14 tools) with pre-validated write gating (`deny` / `ask` 120s atomic approval tickets / `allow`), rotating audit logs, and built-in desktop approval management in Settings.

## Quick Start

### Option 1: Desktop Installer (Recommended)

Download Windows 11 x64 installers from [GitHub Releases](https://github.com/Supenman/Netd/releases):

- **Windows 11 x64**: Run `Netd-Setup-*.exe` (or extract `Netd-Portable-x64.zip`). Bundled with Wintun, Xray-core, and Hysteria2; automatically configures `NetdService` and locked-down `C:\ProgramData\Netd` ACLs. Supports silent in-place upgrades and clean uninstalls preserving user profiles.
- For manual real-machine validation, follow the 5-minute Chinese acceptance guide: [docs/v1.9-win11-acceptance.md](docs/v1.9-win11-acceptance.md).

### Option 2: Headless Windows Daemon Setup

1. Run `netd --console` once as Administrator to initialize ACL-protected `C:\ProgramData\Netd`.
2. Download official **Wintun 0.14.1 amd64** into `C:\ProgramData\Netd\wintun.dll` (or run `scripts/service/setup-wintun.ps1`).
3. Create `C:\ProgramData\Netd\netd.local.toml` (validate via `netd --check-config` or install via `scripts/service/apply-config.ps1`). See [docs/phase3-sidecar-guide.md](docs/phase3-sidecar-guide.md) for managed sidecar options.

## CLI & MCP Automation (`netd-cli`)

`netd-cli` supports `--json`, `--version` / `-V`, and formatted terminal summaries:

```powershell
netd-cli status
netd-cli diagnostics
netd-cli connections
netd-cli kill-connections [<id>]
netd-cli singbox-status

netd-cli profiles [list | create <name> | rename <id> <name> | switch <id> | delete <id>]
netd-cli qr [<id-or-name>] [--svg]
netd-cli traffic [--days <n>]
netd-cli traffic clear

netd-cli nodes --json
netd-cli switch <node-id-or-name>
netd-cli chain <node-id-or-name> <relay-id-or-name|none>
netd-cli mode <global|rule|direct>
netd-cli route test <domain-or-url> [--app <process.exe>]
netd-cli route add <proxy|direct|block> <target>
netd-cli route groups
netd-cli route lock <group-id>
netd-cli route unlock <group-id>
netd-cli route shadows

netd-cli mcp
netd-cli mcp-policy [deny|ask|allow]
netd-cli mcp-pending
netd-cli mcp-approve <ticket-id>
netd-cli mcp-deny <ticket-id>
netd-cli mcp-audit [--limit 20]
```

## Architecture & Modules

| Crate / App | Binary / Path | Role |
| --- | --- | --- |
| `crates/daemon` | `netd` | Elevated Windows `LocalSystem` daemon: Wintun adapter, routes, DNS guard, dynamic WFP, pure-MIT `smoltcp` forwarder (ICMPv4/v6 `ping`/`tracert`, 1024-session tracking), and `CoreDriver` supervision |
| `crates/netctl` | Library | Crash-safe journaled network controller, SHA-256 Wintun loader, `NotifyRouteChange2` underlay watcher, dynamic WFP policies |
| `crates/protocol` | Library | SDDL-authenticated length-prefixed JSON IPC over `\\.\pipe\netd-ipc` |
| `crates/cli` | `netd-cli` | Unprivileged CLI (including `profiles`, `traffic`, `qr` commands) & 14-tool MCP stdio server with parameter validation, 3-state approvals, and audit log |
| `crates/sysproxy` | `netd-sysproxy` | User-session WinINet manager with independent rollback journal, PAC/WPAD preservation, UWP exemptions, clipboard DIB image reader, Windows toast notifications, and `watch` cleanup |
| `crates/sidecar` | Library | SHA-256 verified sidecar runner with Low-IL restricted tokens & `KILL_ON_JOB_CLOSE` Job Objects |
| `crates/profiles` | Library | Modular config & engine suite (`store`, `profile_sets`, `traffic`, `qr`, `share`, `render`, `xray`, `singbox`, `routing`, `parser`, `clash_yaml`, `mcp`, `probe`, `webdav`, `secrets`, `http`, `update`) |
| `apps/desktop` | `netd-desktop` | Modular Windows 11 Tauri v2 desktop app (`src-tauri/src/backend/*` Rust modules, `--smoke-test` self-check, 4-state tray, and zero-bundler static frontend `ui/js/*` + `ui/app.js`) |

See [docs/architecture.md](docs/architecture.md), [apps/desktop/README.md](apps/desktop/README.md), [docs/v1.9-win11-acceptance.md](docs/v1.9-win11-acceptance.md), [docs/v1.9-roadmap.md](docs/v1.9-roadmap.md), [CONTRIBUTING.md](CONTRIBUTING.md), and [CHANGELOG.md](CHANGELOG.md).

## Building & Testing from Source

### Windows 11 x64

```powershell
cargo test --workspace --target x86_64-pc-windows-msvc --locked
cargo test --manifest-path apps/desktop/src-tauri/Cargo.toml --target x86_64-pc-windows-msvc --locked
cargo build --workspace --release --target x86_64-pc-windows-msvc --locked
cargo build --manifest-path apps/desktop/src-tauri/Cargo.toml --release --target x86_64-pc-windows-msvc --locked
.\apps\desktop\src-tauri\target\x86_64-pc-windows-msvc\release\netd-desktop.exe --smoke-test
```

### Shared Crates & Static UI / Playwright Regression Gates

```bash
cargo test --locked -p netd-profiles -p netd-protocol -p netd-cli
cargo test --locked -p netd-sysproxy --lib

for f in apps/desktop/ui/*.js apps/desktop/ui/js/*.js; do node --check "$f"; done
python3 apps/desktop/tests/check_i18n.py
python3 apps/desktop/tests/ui_regression.py
```

## CI Install, Upgrade & Uninstall Rehearsals

- Every push to `main` automatically exercises:
  - **Windows CI**: Builds the Inno Setup installer (`scripts/installer/netd.iss`) with compiled `netd-desktop.exe`, runs silent install, verifies `NetdService`, `netd-desktop.exe --smoke-test`, and minimized live launch, performs an in-place silent upgrade with post-upgrade smoke check, and validates silent uninstall removes `NetdService`, `HKCU\...\Run\NetdDesktop`, and `HKCU\Software\Classes\netd` while preserving user profiles.
  - **UI & Shared Crates CI**: Verifies shared crate tests (`netd-profiles`, `netd-protocol`, `netd-cli`, `netd-sysproxy --lib`), JS syntax, symmetric i18n coverage (`check_i18n.py`), and Playwright Chromium E2E UI regression (`ui_regression.py`).

## License & Third-Party Notices

- Licensed under the **MIT License** ([LICENSE](LICENSE)).
- Bundled core binaries and Rust dependency notices are listed in [THIRD_PARTY_NOTICES.md](THIRD_PARTY_NOTICES.md).
