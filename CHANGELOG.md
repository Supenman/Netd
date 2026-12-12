# Changelog

## [Unreleased]

## v1.9.0 (2026-12-12)

- **Windows 11 x64 Focus & CI Hardening**: Scoped Netd exclusively to Windows 11 x64 (`#[cfg(not(windows))] compile_error!`), removed Linux desktop/packaging branches, stabilized `real_core_e2e` loopback timing, split headless UI/shared-crate verification into `.github/workflows/ui-ci.yml`, added `netd-desktop --smoke-test` + live minimized startup/upgrade rehearsal and packaging manifest integrity checks in `windows-ci.yml` / `windows-release.yml`, and published a 5-minute Windows 11 acceptance guide (`docs/v1.9-win11-acceptance.md`).
- **TUN ICMPv4/v6, 1024-Session Scaling, Sleep/Net Self-Healing & Coexistence**: Implemented RFC 1071 checksum and ICMPv4/ICMPv6 Echo + TTL/Hop-Limit `tracert` replies in the TUN forwarder, lifted active-connection tracking from 128 to 1024 sessions with tuned UDP NAT/TUN pools and faster local core readiness probes, deepened `Suspend`/`Resume` and network-switch recovery across TUN and local System Proxy, added one-click WSL2 (NAT/Mirrored `.wslconfig`), Docker Desktop, Hyper-V/VM, RFC1918, and Tailscale/WARP coexistence presets, and improved System Proxy / local-engine connection observability (`Reset All Connections`).
- **Simple / Advanced UX, Rendered Config Escape Hatch & 4-State Tray**: Made **Simple Mode** (`ui_advanced_mode = false`) + **System Proxy** (`takeover_mode = "sysproxy"`) + 2-step onboarding the clean default experience while keeping rule orchestration, live connections, MCP approvals, Custom DNS/FakeIP, read-only redacted config preview (`***REDACTED***`), and bounded JSON Patch override (`config_override_patch`) one toggle away in **Advanced Mode**; added 4-state tray icons (`Off` / `SysProxy` / `Tun` / `Alert`), live rate tooltips, safe-quit rollback, and throttled desktop notifications.
- **Multi-Profile Sets, Pure-MIT QR互传, Persistent 7-Day Traffic & Auto GeoData**: Isolated independent profile sets (`nodes`, `subscriptions`, `routing`, `route_groups`) with live hot-reload or clean standby disconnect on switch; added an in-house pure-MIT QR encoder/decoder + Windows clipboard DIB reader for SVG export and clipboard/Ctrl+V/file QR import (0 new crates / 0 GPL); migrated 7-day traffic history from WebView `localStorage` to disk with auto-merge + `netd-cli profiles`/`traffic`/`qr` commands; added zero-UAC scheduled GeoIP/GeoSite/SRS auto-updates; and surfaced `load-balance` -> `AutoFastest` and unsupported `Masque` rendering notices ahead of connection time.

## v1.8.0 (2026-12-11)

- **Clash `proxy-providers` & Policy Group Enhancements**: Added inline and remote HTTP `proxy-providers` expansion (`filter` / `exclude-filter` / `override` prefixes & suffixes, including provider-only Clash configs without top-level `proxies:`), `GroupAction::Fallback` sequential failover, scoped `candidate_node_ids`, regex `node_filter`, per-group `probe_url`, `tolerance_ms` hysteresis, subscription-refresh pruning of stale candidates, and inline UI candidate pickers/preview badges.
- **MCP Real-Time Approvals & Windows Native Notifications**: Added instant `instance.lock` `MCP_PENDING` wake-up, background `mcp-approvals.json` watcher, cross-tab global MCP approval banner (`#mcp-approval-banner`) + top-bar badge + tray pending count + live TTL countdown, and zero-new-crate Win32 `Shell_NotifyIconW` notifications (`dev.netd.desktop` AUMID, click-to-focus routing, and Settings toggle/test button) for MCP approvals, failover switches, background subscription refreshes, and tray takeover errors.
- **Connection Detail Slide-Over Drawer**: Preserved wire `ConnectionEntry` compatibility while enriching `DesktopConnection` (`source`, `process_path`, `inbound_type`, `start_time`, `chains`, `resolved_node`) and adding a right-hand Connection Detail Drawer (`#conn-drawer`) with ↑/↓ traffic ratio bar, clickable-to-copy metadata, outbound chain graph, embedded live route trace, WFP app bypass, quick rules, JSON copy, and connection kill.
- **Daemon, Netctl & IPC Hardening**: Hardened Windows Named Pipe / ACL / WFP / DNS / forwarder bounds and RAII `LocalFreeGuard` cleanup in `crates/protocol/src/pipe_client.rs`.
- **Profiles, Secrets & WebDAV Security**: Encrypted cloud WebDAV backups with `AES-256-GCM` (`600,000`-round PBKDF2), enforced HTTPS-only transport, added MCP file locking, and hardened Clash YAML / URI renderers and parsers.
- **SysProxy & Desktop Hardening**: Hardened Win32 clipboard, URL protocol registration (`--deep-link`), WinINet & journal rollback; added per-instance Clash API Bearer auth, pinned Xray zip SHA-256 verification, restrictive `0600`/`0700` private file writes, XDG autostart control-character/metacharacter escaping, redacted support-bundle authority scoping, and UI WebDAV/confirm-timer guards.
- **Release & Installer Hardening**: Pinned upstream Xray-core (`v26.11.9`) and Hysteria2 (`app/v2.14.0`) SHA-256 digests in CI/release workflows and `setup-xray.ps1`, switched default Authenticode timestamp URL to HTTPS, updated `netd.iss` deep-link registration and `RunForUserOrFallback` uninstall cleanup, and added `x-scheme-handler/netd` to `netd.desktop`.

## v1.7.0 (2026-12-10)

- **Architecture Modularization & Engineering Governance**:
  - Split `crates/profiles/src/lib.rs` into focused `store`, `share`, `render`, `xray`, and `tests` submodules while keeping public APIs intact.
  - Split `apps/desktop/src-tauri/src/backend.rs` into `backend/{lifecycle,daemon_ops,probes,setup,local_core,system,support,imports,linux,tests}` domain modules.
  - Split `apps/desktop/ui/app.js` into zero-bundler strict-CSP `ui/js/{core,views-home-nodes,views-rules-activity,views-settings,actions}` modules + lean wiring entry.
  - Added bilingual [`README.md`](README.md) / [`README.en.md`](README.en.md), [`docs/platform-parity.md`](docs/platform-parity.md), [`CONTRIBUTING.md`](CONTRIBUTING.md), updated [`docs/architecture.md`](docs/architecture.md), and GitHub Issue / PR templates.
- **Installer, Upgrade & CI Rehearsals**:
  - Hardened [`scripts/installer/netd.iss`](scripts/installer/netd.iss) (`RunForUserOrFallback`, `netd.exe` stop safety fallback, ordered `netd-desktop.exe` kill before WinINet/UWP/Run cleanup) and [`scripts/service/uninstall-service.ps1`](scripts/service/uninstall-service.ps1) (service `DELETE_PENDING` wait).
  - Upgraded Windows & Linux CI to run real Inno Setup silent install -> in-place upgrade -> clean uninstall rehearsals and Debian `.deb` install -> config-preserving upgrade -> removal checks alongside `netd-cli` and `check_i18n.py` gates.
- **Product Completeness, Security & Linux Parity (Batches 1–3)**:
  - Hardened URL/parser limits, UDP NAT capacity/timer bounds, WebDAV HTTPS enforcement, Fail-Closed sing-box rendering, ephemeral TUN 204 probing, 2-strike proxy-verified failover with 10m cooldown, Windows IPv4-only/IPv6 DNS resilience, WinINet PAC/WPAD retention, and Linux parity (XDG autostart, LAN Basic Auth, GeoData & `.srs` updates).
  - Added interactive Route Hit Tester with `--app` matching & full-chain trace visualization, Activity connection filtering/sorting/batch rule actions/trace jumps, structured redacted support bundles, `light`/`dark`/`system` themes, cross-tab settings filter, `Ctrl+K`/`Ctrl+F`/`?`/`Esc` shortcuts, symmetric 313-key i18n CI gate + zero-CJK EN sweep, CLI subcommands, and 14-tool MCP server with `deny`/`ask`/`allow` atomic approvals and rotating audit logs.

## v1.6.1 (2026-12-08)

- **Core, Daemon, sing-box & Windows Out-of-the-Box Fixes**: Fixed `validate_for_ipc` bounds, Hysteria2 direct `bindDevice` injection, dynamic `diagnostics()` data dir, 20s sing-box TUN startup readiness, `netd.exe` WFP self-bypass normalization, sing-box `experimental.cache_file` omission under daemon IPC, sing-box DNS circular deadlock (`default_domain_resolver: "dns-direct"`), OR-split mixed domain/IP rules, dual-stack WireGuard `local_address`, single-port Hysteria2 `server_ports`, locale-independent `icacls /setowner "*S-1-5-32-544"`, `runasoriginaluser` uninstaller cleanup, `/RELAUNCH` auto-update relaunch, TUN-mode real ephemeral HTTP 204 latency probing, transactional node/mode switching, and full `stdout`+`stderr` log capture.
- **Desktop UI Overhaul ("No More Ornaments") & Full zh-CN / en-US i18n**: Upgraded Overview (clickable hero node pill, live route topology + telemetry bar, dual-trace RX/TX sparkline, mode-scoped switches), Nodes (real quota progress, host:port subtitles, `需 sing-box` chip, fixed import modal & node editor), Rules (`block_ips` input, route-group `↑`/`↓` priority reorder, missing-node warning), Activity (pause toggle, hide 7-day history on Logs tab, log timestamps & level badges), Settings (live Dev proxy command preview, version badge, 2-step network reset), and `Ctrl+K` Command Palette keyboard navigation.
- **Documentation**: Rewrote `README.md` in Chinese for `v1.6+`.

## v1.6.0 (2026-12-08)

- **Out-of-the-Box Windows Service & Core Fixes**: Fixed `C:\ProgramData\Netd` ownership (`takeown /A` + `icacls /setowner`) and PowerShell 5.1 `sc.exe config` exit `1639` / GBK mojibake; verified daemon IPC readiness before reporting setup success; fixed TUN CN DoH DNS loop, CLI/MCP DNS preservation, transactional Windows node-switch rollback, and unified subscription refresh pruning.
- **Standard Clash YAML (`serde_yaml_ng`) & `rule-providers`**: Adopted MIT-licensed `serde_yaml_ng` with full YAML anchor/alias/merge (`&`/`*`/`<<:`) support and automatic remote Clash `rule-providers` (`domain` / `ipcidr` / `classical`) expansion during import.
- **Security Hardening**: Encrypted WebDAV credentials at rest using Windows DPAPI (`CryptProtectData` / `CryptUnprotectData`, with `0600` permissions on Unix) and removed 4 unused legacy Tauri IPC commands.
- **Unified Swiss Precision UI & Everyday UX**: Restored and unified the Swiss Precision design system across all 5 views (Braun hero switch, dot-matrix Asia-Pacific map, 2-line Connections telemetry rows, single-row Nodes toolbar, labeled Rules inputs, structured Maintenance cards, hydrated node latencies), plus **zh-CN / en-US i18n**, **3-step empty-state onboarding**, **7-day persistent traffic history chart**, **subscription quota/expiry alerts**, and an automated **Playwright UI regression suite** (`apps/desktop/tests/ui_regression.py`).

## v1.5.1-rc.5 (2026-12-08)

- Fix `sc.exe config` exit `1639` (`ERROR_INVALID_COMMAND_LINE`) on PowerShell 5.1 during upgrade install and service repair by replacing `sc.exe config binPath=` with native `Set-ItemProperty ImagePath` + `Set-Service`, and emit UTF-8 BOM on generated PowerShell setup scripts to prevent GBK mojibake.
- Unify Settings → Maintenance & Diagnostics to the same Swiss Precision `.card.settings-card` + `.hw-row` + `.hairline` layout as General and Dev/Sync, and replace the misleading `配置：缺失` badge with live `NetdService` status.

## v1.5.1-rc.4 (2026-12-08)

- Make `NetdService` and bundled components work out-of-the-box: set `SYSTEM` ownership (`takeown /A` + `icacls /setowner`) and protected ACLs on `C:\ProgramData\Netd`, deploy bundled `wintun.dll` and sidecars during installation, update existing `NetdService` `binPath`, and verify daemon IPC readiness before reporting success in `setup_all_elevated`.
- Remove the raw Home component-setup banner; transparently initialize `NetdService` on demand when switching to TUN mode, while keeping manual service repair in Settings → Maintenance.
- Restore the Swiss Precision Home dashboard (108×56 Braun hardware switch, segmented takeover selector, dotted-matrix Asia-Pacific map, live speed sparkline, active quick-switch nodes, and protection switches) and unify CSS tokens, Route Groups, Rules header, Nodes filter pill, Advanced Settings collapsible, and Clash Import Preview modal across all views.
- Fill real `v1.5.0` SHA-256 hashes in Scoop and WinGet manifests.

## v1.5.1-rc.3 (2026-12-07)

- Prevent TUN encrypted CN DoH DNS loop (`https://223.5.5.5/dns-query` + explicit `223.5.5.5/32` port `53,443` direct rule) and skip `dns` outbounds in interface injection.
- Preserve `fake_ip`, `fake_ip_excludes`, and `dns_proxy_port` across CLI/MCP `apply_store_to_daemon`.
- Make Windows `switch_node_now` transactional with local-core and `profiles.json` rollback on failure.
- Unify single, bulk, and background subscription refreshes (pruning removed nodes, repairing dangling `active_id`, and syncing `import_route_groups`).
- Read sing-box Clash API `uploadTotal` / `downloadTotal` in `local_core_metrics` and hide Windows-only hairlines on Linux.

## v1.5.1-rc.2 (2026-12-08)

- Simplify the desktop overview and distinguish proxy startup, connection records, and exit diagnostics.
- Add a Debian amd64 desktop package and Linux local HTTP and SOCKS5 proxy support.
- Windows 11 hardware validation remains pending.

## v1.5.1-rc.1 (2026-12-06)

- Preview Clash imports before saving. Choose nodes only or include convertible rules and see changes to group exits, replaced rules, and skipped entries.
- Route TUN connections by executable name or path and route by destination port or port range in TUN, System Proxy, and Local Port modes.
- Show reported rules and outbound tags separately from routing estimates in the Connections view.
- Run soak and Phase 3 validation from the unified acceptance script, and exit with an error when checks fail.

Windows 11 hardware validation is pending. See the acceptance instructions in `README.md`.

## v1.5.0 (2026-12-05)

- **Encrypted DNS & TUN FakeIP**: Added DoH (`https://`), DoT (`tls://`), and DoQ (`quic://`) support for Xray-core and sing-box with loopback `dns-in` proxy routing, plus TUN FakeIP (`198.18.0.0/15`) with SOCKS5 domain-name forwarding and per-app direct resolution.
- **Clash `proxy-groups` & Background Auto-Failover**: Added Clash `proxy-groups:` import into editable Netd Route Groups and a periodic background health-check & failover loop.
- **Connections & Desktop UX**: Added per-connection / kill-all termination (`KillConnections` IPC & sing-box Clash API), System Proxy / Local Port connection visibility, zero-flash dark theme init, top-level Rules page, and resident Local Port (`port`) mode.

## v1.4.0 (2026-12-05)

- **Hot Underlay NIC Rebind & Dual-Engine Protocols**: Added automatic Wi-Fi ↔ Ethernet underlay rebinding, native Xray-core v26.11.9 Hysteria2 outbound, sing-box v1.14.7 SRS rule-sets, and real ephemeral-sidecar HTTP 204 latency probing for UDP nodes.
- **Per-App UDP Bypass & GeoData Updater**: Added `GetExtendedUdpTable` + `IP_UNICAST_IF` per-app UDP direct bypass, System Proxy live traffic/uptime metrics, pinned SHA-256 sing-box installer, 1-click GeoIP/GeoSite updater, and dynamic tray node switcher.

## v1.3.0 (2026-12-04)

- **Purpose-based Route Groups & Per-Group Exit Lock**: Added multi-outbound Xray rendering for purpose-based route groups (`AI 服务`, `流媒体`, `开发与云`, `社交与通讯`, plus custom groups), automatic `extra_bypass_ips` for secondary nodes, and fail-closed per-group **Exit Lock** (preserved even in Direct mode; routes to `block` if the assigned node is unavailable).
- **Route Hit Tester**: Added an instant Route Hit Tester in Settings → Network & Routing (`test_route`) to inspect which route group, rule, outbound node, or Exit Lock handles any domain, URL, or IP.
- **TUN, DNS & Forwarder Hardening**: Enabled Xray inbound sniffing (`http`/`tls`/`quic`, `routeOnly: true`), split DNS (`223.5.5.5` for `geosite:cn`, `AsIs` in Global mode), custom rule precedence over AdBlock/private CIDRs, domain `node.host` bypass resolution, Wintun MTU=1400 / Metric=1 / 4 MiB ring, UDP NAT backpressure & `0.0.0.0` relay fix, `TCP_NODELAY` & half-close timeout, sleep/resume Kill Switch retention, and WFP DHCP/NDP permits.
- **WinINet SysProxy & Local Core Reliability**: Switched `sysproxy` to WinINet `INTERNET_OPTION_PER_CONNECTION_OPTION` with rollback, IPv6/local default bypass, console/logoff cleanup; bound standalone desktop local core to a `KILL_ON_JOB_CLOSE` Job Object with port `10809` liveness probe and serialized `SysProxyJournal` locking.
- **Security & Installer Fixes**: Hardened IPC framing (`512 KiB`) and Named Pipe owner SID verification, lowered sidecar restricted token to Low IL, fixed fresh-install `ProgramData\Netd` ACLs via handle-based `SetSecurityInfo`, prevented TOML/command injection & XSS, enforced updater fail-closed SHA-256 + URL allowlist, and fixed Inno Setup upgrade/autostart handling.
- **Parsers, Concurrency, MCP & CI**: Unified subscription parsers with BOM/Clash YAML nested-list/Hysteria2/VMess/Trojan/SS fixes, bounded `ping_all_nodes` concurrency (`Semaphore(24)`), proxy-aware exit/speed probes, hardened MCP stdin & JSON-RPC compliance, unified all workspace crate versions under `[workspace.package]`, and added a CI Version sync gate.

## v1.2.2 (2026-12-04)

- Fixed a `SysProxyJournal` self-deadlock.
- Added a standalone local core (HTTP `10809` + SOCKS5 `10808`) so System Proxy mode works without TUN.
- Fixed a duplicated HK label on the world map.

## v1.2.1 (2026-12-04)

- Fixed config rendering: `dns_bypass_apps` and `bypass_cidrs` are now emitted before the `[sidecar]` TOML table (previously they were swallowed into it).
- Portable setup now copies the bundled `hysteria2` sidecar.

## v1.2.0 (2026-12-04)

- **Engines**: Native Hysteria2 (MIT) engine with offline bundle.
- **Routing**: Strategy selector, AdBlock, IP/CIDR rules, 6 scenario presets, custom `block_domains` blackhole, Direct mode, 1-click quick-routing from the Connections view, Rule-Set JSON import/export, WFP app/process bypass scanner.
- **Parsers**: Sing-box, SIP008, WireGuard `.conf` and Surge.
- **Desktop**: Manual node add & share URI, latency stats tooltip, clickable map, connection/log inspector, `Ctrl+1..4` tab shortcuts, close-to-tray option, "Logo B" physical-switch tray icons with checked takeover/routing menu.

## v1.1.0 (2026-12-04)

- Full subscription & node editing modals, HTTP and WireGuard protocols, CDN-unique node IDs, skipped-protocol report and purge-timeouts action.

## v1.0.3 (2026-12-04, untagged)

- Fixed lowercase `Phase` active check (power switch & timer), `NodeKind` protocol badge/filter; refined 10-bar signal meter.

## v1.0.2 (2026-12-03)

- In-app SHA-256-verified auto-update; fixed an `app.js` syntax freeze; unified "Scheme A" icon across taskbar/tray/header; native clipboard fallback.
- Multi-subscription switcher with expiry & remove, hide-timeout filter, copy node address, persisted filter preferences.

## v1.0.1 (2026-12-03)

- Wintun / Xray / config status is now reported by the LocalSystem daemon (fixes false "missing" caused by `ProgramData` ACLs).
- Power switch guarded until nodes are imported; PowerShell UAC setup; drag-and-drop YAML import.

## v1.0.0 (2026-12-03)

- Desktop migrated back to **Tauri v2** with the "Swiss Precision" UI (Braun/TE hardware switches, DirectWrite typography, SVG map).

## v0.12.0 (2026-12-03)

- "Swiss Precision" warm-alabaster UI, GPU hardware toggles, dotted map, 3-column node grid.

## v0.11.0 (2026-12-03)

- Seamless in-place upgrade, dynamic status tray icon, 3-tier service recovery, VLESS `xhttp` transport, node latency bars.
- Release artifacts bundle official Wintun 0.14.1 and Xray-core v25.3.6 offline (installer & portable zip).
- "Aether" redesign (Midnight Obsidian & Pearl themes, PowerOrb, command palette).

## v0.10.0 (2026-12-03)

- Fusion UI (Material 3 Expressive + Bento), dotted world map with flight arcs, interactive drawers, map filtering, real 10-probe latency bars.

## v0.8.0 – v0.9.0 (2026-12-03)

- Material 3 tonal-elevation redesign; fixed elevated-setup proxy and UTF-8 logs.
- v0.8.1: fixed `install-service` self-copy bug; pure-Rust curl/tar setup.
- v0.9.0: "Broadsheet" editorial UI with live route topology canvas.

## v0.6.0 – v0.7.0 (2026-12-03)

- Desktop temporarily rewritten in pure-Rust **Iced 0.13** (later reverted to Tauri v2 in v1.0.0); wgpu DX12 acceleration.
- Auto-failover, WebDAV cloud sync, tray fastest-node switch, traffic-sorted connections, pinned favorites, custom DNS selector, HTTPUpgrade transport, network health check, LAN sharing, domain presets, 10 MiB speed test, git proxy helper, single-instance handover, backup restore.

## v0.5.0 (2026-12-03)

- Subscription-userinfo traffic/expiry parsing, real exit probe, single-UAC `setup_all_elevated`, dark/light theme, periodic subscription refresh, safe pre-uninstall cleanup.

## v0.4.0 – v0.4.1 (2026-12-03)

- Zero-UAC `Command::ApplyConfig` and node/routing switching over IPC; Clash YAML parser.
- Sidebar daily-driver UI, rich tray controls, auto-connect, latency sorting, update banner.
- v0.4.1: VLESS Reality, WS/gRPC transports, VMess URI; JS syntax CI gate.

## v0.3.0 (2026-12-02)

- **Profiles & Subscriptions (`crates/profiles`)**: Added pure-Rust URI (`socks5://`, `vless://`, `trojan://`, `ss://`), Base64, and `https://` subscription import, TCP latency ping, `RouteMode::BypassCn` / `Global` Xray routing rule generation, and automatic `extra_bypass_ips`.
- **Live Connections**: Added 64-entry connection tracker in `forwarder.rs`, `Command::Connections`, `netd-cli connections`, MCP `netd_connections`, and desktop Connections tab.
- **Desktop Daily-Driver UX (`apps/desktop`)**: 3-tab UI (Overview / Profiles / Connections), real-time upload/download throughput speed, 1-click elevated config apply, batch Ping All, and silent `--minimized` login autostart (0 MiB WebView2 at boot).
- **Sleep / Hibernate Resilience**: Added Windows `SERVICE_ACCEPT_POWEREVENT` handling in `NetdService` to proactively refresh underlay bypass routes upon system resume.
- **One-Click Dependency Setup**: Added `scripts/service/setup-wintun.ps1` (SHA-256 verified) and `scripts/service/setup-xray.ps1` (MPL-2.0 Xray-core + `xray.manifest.json`).

## v0.2.0

- Replaced `tun2proxy` / `ipstack` with `smoltcp 0.14.0` (`0BSD`) + `netstack-smoltcp` + MIT RFC 1928/1929 SOCKS5 forwarder (**0 GPL/AGPL dependencies**, 64/64 normal & half-close TCP echo verified on Windows 11).
- Added dynamic WFP `strict_dns` (with per-app `dns_bypass_apps`), dynamic WFP `exit_lock` (Kill Switch), `auto_bypass_lan`, and `bypass_cidrs`.
- Added `CoreDriver` multi-engine abstraction and `crates/sidecar` (SHA-256 verified, restricted token, `KILL_ON_JOB_CLOSE` Job Object, in-place restart keeping Wintun online).
- Added unprivileged `crates/sysproxy` (journaled WinINet + UWP AppContainer loopback exemption) and Tauri v2 desktop shell (destroys WebView2 on tray minimize, freeing ~308 MiB RAM).
- Added Windows CI (with anti-GPL license gate) and automated Inno Setup 6 Release workflow.
