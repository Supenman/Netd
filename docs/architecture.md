# Netd Architecture & Engineering Design (v1.9+)

Netd is a **pure MIT-licensed** (zero GPL/AGPL crate dependencies) proxy platform built in Rust exclusively for **Windows 11 x64**, delivering a `LocalSystem` TUN daemon, a modular Tauri v2 desktop app (defaulting to Simple Mode with an opt-in Advanced Mode), and a CLI / MCP control plane.

## 1. High-Level System Architecture

```mermaid
flowchart TD
    UI["Tauri v2 Desktop (ui/js/* + app.js, Simple/Advanced Modes)"] -->|"Windows TUN: Named Pipe \\\\.\\pipe\\netd-ipc (SYSTEM SID)"| IPC["NetdService (LocalSystem)"]
    UI -->|"Zero-UAC System Proxy / Local Port: Local Core + JobObject"| LC["Xray / Hysteria2 / sing-box Local Core (:10808 / :10809)"]
    UI -->|"Windows WinINet PER_CONNECTION_OPTION"| SP["SysProxyJournal (User Registry)"]
    CLI["netd-cli / MCP Server (stdio)"] -->|"Named Pipe / Shared Profile Sets / traffic-history.json / mcp-approvals.json"| IPC

    IPC --> CTRL["Control + Atomic Journal (Crash-Safe Rollback)"]
    CTRL --> NET["netctl (Wintun 0.14.1 + IP Helper + Dynamic WFP)"]
    CTRL --> SC["SidecarSupervisor (SHA-256 + Low IL + JobObject + 10s Backoff)"]
    NET --> FWD["smoltcp TUN Forwarder (TCP/UDP/ICMPv4/v6 + 1024 Sessions + PID Bypass)"]
    FWD -->|"Bypassed Apps (IP_UNICAST_IF)"| PHY["Physical Underlay NIC"]
    FWD -->|"SOCKS5 127.0.0.1:10808"| SC
    SC -->|"sockopt.interface / bindDevice = Physical Alias"| PHY
```

## 2. Workspace & Modular Code Layout

### Core Crates (`crates/`)

| Crate | Modules | Responsibility |
|---|---|---|
| `crates/protocol` | `frame.rs`, `pipe_client.rs`, `lib.rs` | Length-prefixed JSON IPC framing (`2 MiB` frame cap), Named Pipe client verifying `SYSTEM`/`Administrators` Owner SID, `Command` / `Diagnostics` / `ConnectionEntry` / `LogEntry` schemas. |
| `crates/netctl` | `windows/*`, `security.rs`, `lib.rs` | Crash-safe `Journal` state machine; SHA-256 Wintun 0.14.1 loader (MTU=1400, Metric=1, IPv4-only graceful fallback, companion IPv6 DNS); `NotifyRouteChange2` underlay hot-rebind; `WfpDnsGuard` & `WfpExitLock` (`FWPM_SESSION_FLAG_DYNAMIC` with DHCP/NDP permits); `GetExtendedTcpTable`/`GetExtendedUdpTable` process lookup & `IP_UNICAST_IF` direct dialer. |
| `crates/sidecar` | `lib.rs` | SHA-256 manifest verification (BOM-safe, intermediate reparse-point check); `CreateRestrictedToken` Low Integrity Level (`S-1-16-4096`); `KILL_ON_JOB_CLOSE` Job Object; full stdout+stderr capture. |
| `crates/daemon` | `control.rs`, `tunnel.rs`, `forwarder.rs`, `sidecar_manager.rs`, `service.rs`, `events.rs`, `config.rs`, `security.rs` | `NetdService` (`LocalSystem`): IPC listener stays online even during pending recovery; `SidecarSupervisor` resets crash backoff only after >=10s healthy uptime; Xray `sockopt.interface` & Hysteria2 `bindDevice` physical-NIC injection; `smoltcp` TCP/UDP/ICMPv4/ICMPv6 forwarder (ping & `tracert`, 1024 active sessions) with per-app direct bypass and TLS ClientHello SNI / HTTP Host sniffing. |
| `crates/sysproxy` | `windows.rs`, `uwp.rs`, `notify.rs`, `lib.rs` | WinINet `INTERNET_OPTION_PER_CONNECTION_OPTION` atomic updates preserving pre-existing PAC/WPAD flags, `SysProxyJournal`, UWP loopback exemption (`CheckNetIsolation.exe` absolute path), Win32 clipboard DIB image decoding (`CF_DIB`/`CF_DIBV5`), Windows native toast notifications, and `watch` signal cleanup. |
| `crates/profiles` | `store.rs`, `profile_sets.rs`, `traffic.rs`, `qr.rs`, `share.rs`, `render.rs`, `xray.rs`, `singbox.rs`, `routing.rs`, `parser.rs`, `clash_yaml.rs`, `mcp.rs`, `probe.rs`, `webdav.rs`, `secrets.rs`, `http.rs`, `update.rs`, `tests.rs`, `lib.rs` | Subscription/URI parser & standard Clash YAML (`serde_yaml_ng` anchors + remote `rule-providers` / `proxy-providers`), isolated multi-profile sets, disk-persisted 7-day traffic history, in-house pure-MIT QR encoder/decoder, share-URI formatter, transactional `ProfileStore` with Windows lock retry & dangling-reference pruning, multi-outbound Xray/sing-box/Hysteria2 renderers + controlled `config_override_patch` escape hatch, purpose-based `RouteGroup` + `Fallback`/per-group Exit Lock + interactive `RouteTestStep` tracer + rule-shadow warnings, dev coexistence presets, direct & local-proxy HTTP 204 latency prober, WebDAV sync (`AES-256-GCM` + HTTPS), Windows DPAPI secret storage, fail-closed SHA-256 updater, and shared MCP approval/audit engine. |
| `crates/cli` | `main.rs`, `ops.rs`, `mcp.rs` | Unprivileged CLI (`status`, `diagnostics`, `connections`, `kill-connections`, `singbox-status`, `nodes`, `switch`, `chain`, `mode`, `profiles`, `traffic`, `qr`, `route test/add/groups/lock/unlock/shadows`, `mcp-*`, `--json`, `--version`) and JSON-RPC 2.0 MCP stdio server (14 tools). |

### Desktop App (`apps/desktop/`)

| Layer | Modules | Responsibility |
|---|---|---|
| Rust Backend (`src-tauri/src/`) | `main.rs`, `backend.rs`, `backend/{lifecycle,daemon_ops,probes,setup,local_core,system,support,imports,tray,tests}.rs` | Windows 11 Tauri command & 4-state tray host (`Off` / `SysProxy` / `Tun` / `Alert`) delegating into domain modules: single-instance IPC, 2-strike real-proxy background failover with 10m cooldown, sleep/network self-healing, scheduled zero-UAC GeoData updates, transactional multi-profile switching, Windows local-core supervisor, Clash API / Xray access-log connection trackers, Windows DPAPI/CNG WebDAV secrets, sanitized rendered config preview + support bundle export, throttled native toast notifications, MCP UI approval APIs, and `--smoke-test` binary self-check. |
| Static UI (`ui/`) | `index.html`, `styles.css`, `theme-init.js`, `i18n.js`, `js/{core,views-home-nodes,views-rules-activity,views-settings,actions}.js`, `app.js` | Zero-bundler strict-CSP (`script-src 'self'`) Swiss Precision UI sharing `window.NetdApp` state and `window.NetdI18n` translations across Simple & Advanced modes (`home`, `nodes`, `rules`, `activity`, `settings`), OOBE 2-step wizard, profile-set switcher, QR modal, and the connection detail slide-over drawer. |
| Automated Gates (`tests/`) | `check_i18n.py`, `ui_regression.py` | Symmetric 429-key `zh-CN`/`en-US` check + static HTML/JS hardcoded-CJK scanner; Chromium Playwright E2E regression checking Simple/Advanced modes, OOBE, multi-profile sets, QR modal/clipboard import, rendered config preview/patch, dark/system themes, EN zero-CJK sweep, route trace, batch connection rules, connection detail drawer, MCP approvals, support bundle, and keyboard shortcuts. |

## 3. TUN Anti-Loop & Encrypted DNS Design

1. **Physical Outbound Binding**: Before launching cores under `NetdService`, Netd resolves the active physical underlay adapter (via `GetIpForwardTable2` + `ConvertInterfaceLuidToAlias`) and injects `sockopt.interface` (Xray), `bindDevice` (Hysteria2), or `route_options` binding (sing-box) across direct and proxy outbounds, preventing `/1` Wintun routing loops.
2. **Loop-Free DNS & FakeIP**: Encrypted DNS upstreams (DoH/DoT/DoQ) use dedicated loopback `dns-in` listeners with direct rules protecting CN DoH IPs (e.g. `223.5.5.5/32`) and proxy server host resolution via `default_domain_resolver: "dns-direct"` in sing-box v1.11+.
3. **True Per-App Bypass (TCP & UDP)**: The `smoltcp` forwarder looks up owning PIDs via `GetExtendedTcpTable` / `GetExtendedUdpTable` and `QueryFullProcessImageNameW`. Matching `bypass_apps` dial directly over `IP_UNICAST_IF` / `IPV6_UNICAST_IF`.
4. **Developer Networks (`DevNet`) & Coexistence Presets**: Local domains (`.localhost`, `.local`, `.lan`, `.home.arpa`, `.internal`, `.ts.net`, `.test`, `nip.io`, `sslip.io`) and CIDRs (RFC1918, CGNAT `100.64.0.0/10`, ULAs) stay routed directly even in Global mode unless overridden by explicit custom proxy/block rules, complemented by one-click WSL2, Docker Desktop, Hyper-V, RFC1918, and Tailscale/WARP coexistence presets.

## 4. Security Boundaries, MCP Approval & Sanitization

- **Privilege Separation**: Only `NetdService` runs as `LocalSystem` (Wintun, IP Helper, WFP). All sidecars run under Low-IL restricted tokens inside `KILL_ON_JOB_CLOSE` Job Objects. `C:\ProgramData\Netd` uses locale-independent numeric SID ACLs (`*S-1-5-18` SYSTEM & `*S-1-5-32-544` Administrators).
- **MCP Write Authorization (`deny` / `ask` / `allow`)**:
  - Exposed tools: `9` read-only tools (`netd_status`, `netd_diagnostics`, `netd_connections`, `netd_logs`, `netd_nodes`, `netd_route_groups`, `netd_route_test`, `netd_route_shadows`, `netd_mcp_audit`) and `5` write tools (`netd_switch_node`, `netd_set_mode`, `netd_set_group_lock`, `netd_add_rule`, `netd_set_chain`).
  - Default policy is `deny`. Arguments are schema-validated before policy enforcement. In `ask` mode, Netd issues deterministic FNV-1a hashed approval tickets (`120s` TTL) stored atomically in `mcp-approvals.json` so users can review & approve via `netd-cli mcp-approve <id>` or the Desktop Settings MCP card. All attempts append sanitized records to a `1 MiB` rotating `mcp-audit.log`.
- **Support Bundle & Config Preview Redaction**: `export_support_bundle` and `preview_rendered_config` redact bearer tokens, passwords, UUIDs, custom DNS credentials/query strings/paths (`sanitize_dns_for_support`), and strip sensitive subscription details before bundling diagnostics, shadows, and capped log tails.
- **License & CI Quality Gates**: Windows CI enforces Zero-GPL crates across both root and desktop manifests, version synchronization across all manifests (plus Scoop/WinGet digest verification), full Inno Setup compile + silent install -> `netd-desktop.exe --smoke-test` -> minimized launch -> in-place upgrade -> uninstall verification, and real Xray E2E tests; UI & Shared Crates CI verifies `netd-profiles`/`netd-protocol`/`netd-cli`/`netd-sysproxy` tests, JS syntax, `check_i18n.py`, and Playwright UI regression. See [docs/v1.9-win11-acceptance.md](v1.9-win11-acceptance.md) for the manual Windows 11 checklist.
