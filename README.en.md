# Netd

[中文](README.md) | [English](README.en.md)

A modern Rust proxy suite providing a **Windows 11 x64 system-level TUN daemon**, a **cross-platform Tauri v2 desktop app (Windows & Linux)**, and a **CLI / MCP automation plane**. Netd is licensed under **MIT** with strictly zero GPL/AGPL crate dependencies (enforced by CI).

## Core Capabilities

- **Three Out-of-the-Box Takeover Modes**
  - **System Proxy (WinINet)**: Zero-UAC instant setup backed by a user-space local core (SOCKS5 `127.0.0.1:10808` / HTTP `127.0.0.1:10809`), preserving existing PAC/WPAD flags, UWP loopback exemptions, and an atomic rollback journal.
  - **Local Port Only**: Exposes local SOCKS5/HTTP listeners without altering system proxy settings (supported on both Windows and Linux), with optional LAN sharing protected by auto-generated Basic Auth credentials.
  - **TUN Virtual Adapter (Windows)**: Uses SHA-256 verified Wintun and an in-house pure-MIT `smoltcp` L3-to-SOCKS5 forwarder to capture terminals, Docker, games, and proxy-unaware apps, with live Wi-Fi/Ethernet underlay rebinding, IPv4-only fallback, and companion IPv6 DNS SMHNR protection.
- **Dual Core Engines & Full Protocol Coverage**
  - Bundles **Xray-core (MPL-2.0)** and **Hysteria2 (MIT)**, with optional on-demand **sing-box** installation (SHA-256 verified, sandboxed via Low-IL restricted tokens and `KILL_ON_JOB_CLOSE` Job Objects).
  - Protocols: VLESS (Reality / WS / gRPC / xhttp / Encryption), VMess, Trojan, Shadowsocks, Hysteria2, WireGuard (including v1.11+ `endpoints`), SOCKS5, HTTP, plus AnyTLS, TUIC, ShadowTLS, Hysteria1, SSH, and chained `dialer_proxy` via sing-box.
  - Subscriptions: Clash YAML (`serde_yaml_ng` with `&`/`*`/`<<:` anchors & merge keys plus remote `rule-providers` expansion), Base64, Sing-box, SIP008, Surge, WireGuard `.conf`, and single share URIs, with an interactive Clash diff preview before saving.
- **Granular Routing & Anti-Leak Hardening**
  - **Purpose-Based Route Groups**: Bind domains, IPs/CIDRs, Windows process names/paths (TUN), and destination ports/ranges to dedicated nodes, latency-aware `AutoFastest` (30ms hysteresis), direct, or block actions—complete with priority reordering, rule-shadow warnings, and an interactive **Route Hit Tester & full-chain tracer** (`--app` support).
  - **Per-Group Exit Lock & 2-Strike Failover**: Fail-closed per-group locks stay enforced even in Direct mode and block traffic when assigned nodes vanish; background auto-failover verifies real proxy connectivity twice before failing over with a 10-minute peer cooldown.
  - **Dynamic WFP Kill-Switch & DNS Leak Protection**: Dynamic kernel firewall sessions (`FWPM_SESSION_FLAG_DYNAMIC`), per-app TCP & UDP direct bypass, FakeIP (`198.18.0.0/15`), and encrypted DoH/DoT/DoQ upstream resolution.
- **Swiss Precision Desktop UI, Diagnostics & Automation**
  - **Desktop UX**: Supports `light` / `dark` / `system` themes, full **zh-CN / en-US** localization (verified by static i18n scanning + Playwright zero-CJK checks), real-time route topology, dual-trace traffic waveform, 7-day traffic history, live connection filtering/sorting/batch rule actions/trace jumps, cross-tab settings search, `Ctrl+K` command palette, `Ctrl+F` contextual search focus, and `?` keyboard shortcut reference.
  - **Developer, Sync & Support Tooling**: One-click PowerShell/CMD/Bash env snippets, Git global proxy toggle, encrypted WebDAV cloud sync (Windows DPAPI at rest), health checks, structured **redacted support bundle export**, and SHA-256 verified in-app updates.
  - **CLI & MCP Server**: Cross-platform `netd-cli` and stdio MCP server (`netd-cli mcp`, 14 tools) with pre-validated write gating (`deny` / `ask` 120s atomic approval tickets / `allow`), rotating audit logs, and built-in desktop approval management in Settings.

## Quick Start

### Option 1: Desktop Installer (Recommended)

Download installers from [GitHub Releases](https://github.com/Supenman/Netd/releases):

- **Windows 11 x64**: Run `Netd-Setup-*.exe` (or extract `Netd-Portable-x64.zip`). Bundled with Wintun, Xray-core, and Hysteria2; automatically configures `NetdService` and locked-down `C:\ProgramData\Netd` ACLs. Supports silent in-place upgrades and clean uninstalls.
- **Linux x64 (Debian / Ubuntu)**: Install the `.deb` package for local SOCKS5 `:10808` / HTTP `:10809` proxying, LAN Basic Auth sharing, XDG autostart, GeoData & `.srs` updates, MCP approvals, and route tracing. See [Platform Parity Matrix](docs/platform-parity.md) and [apps/desktop/README.md](apps/desktop/README.md).

### Option 2: Headless Windows Daemon Setup

1. Run `netd --console` once as Administrator to initialize ACL-protected `C:\ProgramData\Netd`.
2. Download official **Wintun 0.14.1 amd64** into `C:\ProgramData\Netd\wintun.dll` (or run `scripts/service/setup-wintun.ps1`).
3. Create `C:\ProgramData\Netd\netd.local.toml` (validate via `netd --check-config` or install via `scripts/service/apply-config.ps1`). See [docs/phase3-sidecar-guide.md](docs/phase3-sidecar-guide.md) for managed sidecar options.

## CLI & MCP Automation (`netd-cli`)

`netd-cli` supports `--json`, `--version` / `-V`, and formatted terminal summaries:

```bash
netd-cli status
netd-cli diagnostics
netd-cli connections
netd-cli kill-connections [<id>]
netd-cli singbox-status

netd-cli nodes --json
netd-cli switch <node-id-or-name>
netd-cli mode <global|rule|direct>
netd-cli route test <domain-or-url> [--app <process.exe>]
netd-cli route add <proxy|direct|block> <target>
netd-cli route groups
netd-cli route lock <group-id>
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
| `crates/daemon` | `netd` | Elevated Windows `LocalSystem` daemon: Wintun adapter, routes, DNS guard, dynamic WFP, pure-MIT `smoltcp` forwarder, and `CoreDriver` supervision |
| `crates/netctl` | Library | Crash-safe journaled network controller, SHA-256 Wintun loader, `NotifyRouteChange2` underlay watcher, dynamic WFP policies |
| `crates/protocol` | Library | SDDL-authenticated length-prefixed JSON IPC over `\\.\pipe\netd-ipc` |
| `crates/cli` | `netd-cli` | Unprivileged cross-platform CLI & 14-tool MCP stdio server with parameter validation, 3-state approvals, and audit log |
| `crates/sysproxy` | `netd-sysproxy` | User-session WinINet manager with independent rollback journal, PAC/WPAD preservation, UWP exemptions, and `watch` cleanup |
| `crates/sidecar` | Library | SHA-256 verified sidecar runner with Low-IL restricted tokens & `KILL_ON_JOB_CLOSE` Job Objects |
| `crates/profiles` | Library | Modular config & engine suite (`store`, `share`, `render`, `xray`, `singbox`, `routing`, `parser`, `clash_yaml`, `mcp`, `probe`, `webdav`, `secrets`, `http`, `update`) |
| `apps/desktop` | `netd-desktop` | Modular Tauri v2 desktop app (`src-tauri/src/backend/*` Rust modules; zero-bundler static frontend `ui/js/*` + `ui/app.js`) |

See [docs/architecture.md](docs/architecture.md), [docs/platform-parity.md](docs/platform-parity.md), [CONTRIBUTING.md](CONTRIBUTING.md), and [CHANGELOG.md](CHANGELOG.md).

## Building & Testing from Source

### Windows 11 x64

```powershell
cargo test --workspace --target x86_64-pc-windows-msvc --locked
cargo test --manifest-path apps/desktop/src-tauri/Cargo.toml --target x86_64-pc-windows-msvc --locked
cargo build --workspace --release --target x86_64-pc-windows-msvc --locked
cargo build --manifest-path apps/desktop/src-tauri/Cargo.toml --release --target x86_64-pc-windows-msvc --locked
```

### Linux x64

```bash
cargo test --locked -p netd-profiles -p netd-protocol -p netd-cli
cargo test --manifest-path apps/desktop/src-tauri/Cargo.toml --locked

for f in apps/desktop/ui/*.js apps/desktop/ui/js/*.js; do node --check "$f"; done
python3 apps/desktop/tests/check_i18n.py
python3 apps/desktop/tests/ui_regression.py
```

## CI Install, Upgrade & Uninstall Rehearsals

- Every push to `main` automatically exercises full package lifecycles:
  - **Windows CI** builds the Inno Setup installer (`scripts/installer/netd.iss`), runs silent install, verifies `NetdService` IPC readiness, performs an in-place silent upgrade, and validates silent uninstall removes both `NetdService` and `HKCU\...\Run\NetdDesktop`.
  - **Linux CI** installs the generated `.deb`, performs an in-place `.deb` upgrade while preserving user profiles in `$HOME/.config/netd`, and verifies clean removal via `apt-get remove`.

## License & Third-Party Notices

- Licensed under the **MIT License** ([LICENSE](LICENSE)).
- Bundled core binaries and Rust dependency notices are listed in [THIRD_PARTY_NOTICES.md](THIRD_PARTY_NOTICES.md).
