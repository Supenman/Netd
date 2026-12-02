# Changelog

## v0.3.0 (Upcoming)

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
