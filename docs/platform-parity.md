# Platform Parity Matrix: Windows 11 x64 vs. Linux x86_64

Netd shares a single Rust configuration/routing engine (`crates/profiles`), IPC schema (`crates/protocol`), CLI & MCP control plane (`crates/cli`), and Tauri v2 Swiss Precision frontend across platforms, while respecting OS-level networking and privilege boundaries.

| Capability | Windows 11 x64 | Linux x86_64 | Notes |
| --- | :---: | :---: | --- |
| **Takeover Modes** | | | |
| Local Port Mode (`:10808` SOCKS5 / `:10809` HTTP) | ✅ | ✅ | Default mode on Linux; zero privilege required |
| WinINet System Proxy + Atomic Journal & PAC/WPAD Retention | ✅ | ➖ N/A | Windows registry / WinINet API |
| UWP Loopback Exemptions (`CheckNetIsolation`) | ✅ | ➖ N/A | Windows Store / AppContainer specific |
| Full-Tunnel Wintun (`smoltcp` L3-to-SOCKS5) via `NetdService` | ✅ | ⏳ Planned | Windows uses signed Wintun 0.14.1 + WFP |
| **Cores, Protocols & Routing** | | | |
| Xray-core (VLESS Reality/xhttp, VMess, Trojan, SS, WG, Hy2) | ✅ Bundled | ✅ User / `PATH` | Windows bundles Xray+Hysteria2 offline; Linux uses `${XDG_CONFIG_HOME:-~/.config}/netd/sidecars` or `PATH` |
| Hysteria2 Native Core | ✅ Bundled | ✅ User / `PATH` | Supported across subscription & manual nodes |
| Optional `sing-box` Core (AnyTLS, TUIC, ShadowTLS, SSH, etc.) | ✅ Auto / Manual Install | ✅ User / `PATH` | Automatically manages local `.srs` rule-sets |
| Chained Proxy Relays (`dialer_proxy_id`) | ✅ | ✅ | Supported in Xray & sing-box renderers and prober |
| Clash YAML (`serde_yaml_ng` anchors + `rule-providers`) & Diff Preview | ✅ | ✅ | Identical parser and interactive modal |
| Purpose-Based Route Groups, Exit Lock & Priority Reorder | ✅ | ✅ | Domain / IP / port rules on both; app-name rules inside TUN on Windows |
| Route Hit Tester (`--app`) & Full Evaluation Trace | ✅ | ✅ | Visualizes `matched` / `shadowed` / `skipped` stages |
| Rule Shadow Warnings & Target Presets | ✅ | ✅ | Identical static & runtime detection |
| Real HTTP 204 Node/Group Latency Probing & 2-Strike Auto-Failover | ✅ | ✅ | Supports TCP, UDP sidecar & active-route verification |
| FakeIP & Encrypted DNS (DoH / DoT / DoQ) | ✅ | ✅ | Used automatically by TUN and local cores |
| LAN Sharing with Auto-Generated Basic Auth | ✅ | ✅ | Loopback unauthenticated; LAN IP authenticated |
| Dynamic WFP Anti-DNS-Leak, Global Exit Lock & Per-App TCP/UDP Bypass | ✅ | ➖ N/A | Requires Windows WFP + IP Helper |
| Physical NIC Underlay Hot-Rebind (`NotifyRouteChange2`) | ✅ | ➖ N/A | TUN underlay adapter binding on Windows |
| **Desktop UX, Observability & System Integration** | | | |
| Swiss Precision UI, `light`/`dark`/`system` Themes & `zh-CN`/`en-US` | ✅ | ✅ | Checked by `check_i18n.py` + Playwright CI |
| Shortcuts (`Ctrl+K`, `Ctrl+F`, `?`, `Esc`) & Settings Live Filter | ✅ | ✅ | Cross-tab settings search |
| Activity Connections, Filter/Sort, Batch Quick-Rules, Kill & Trace | ✅ | ✅ | Powered by daemon IPC / Clash API / Xray access logs |
| 7-Day Traffic History & Dual-Trace Speed Sparkline | ✅ | ✅ | Persisted in webview storage |
| Launch at Login (Autostart) | ✅ (`HKCU\...\Run`) | ✅ (XDG `.desktop`) | `~/.config/autostart/netd.desktop` on Linux |
| Tray Icon & Menu Control | ✅ Full | ➖ Windows-only | Tray icon & menu on Windows; Linux uses main window |
| GeoIP / GeoSite / `.srs` One-Click Updater | ✅ | ✅ | Downloads via active local proxy when running |
| WebDAV Cloud Backup & Secret Storage | ✅ (DPAPI Encrypted) | ✅ (`0600` File) | AES-256-GCM (600k PBKDF2) HTTPS cloud backup; DPAPI / `0600` local secrets |
| Redacted Support Bundle Export (`netd-support-bundle.json`) | ✅ | ✅ | Sanitizes tokens, UUIDs, custom DNS paths/queries |
| SHA-256 Verified In-App Self-Updater | ✅ (Inno Setup) | ❌ Use `.deb` / `apt` | Linux upgrades cleanly via package manager |
| **CLI, MCP & Packaging** | | | |
| `netd-cli` Scripting & 14-Tool MCP Server (`deny`/`ask`/`allow`) | ✅ | ✅ | Desktop Settings MCP card works identically on both |
| Packaging & Silent Upgrade/Uninstall CI Verification | ✅ (`Netd-Setup-*.exe` + ZIP) | ✅ (`.deb` amd64) | Verified automatically on every `main` push |
