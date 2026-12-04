# Netd Architecture & Windows 11 Engineering Design

Netd is a **pure MIT-licensed** (zero GPL/AGPL) Windows 11 x64 full-tunnel proxy daemon, CLI/MCP control plane, and Tauri v2 desktop suite built in Rust.

## 1. High-Level Architecture

```mermaid
flowchart TD
    UI["Tauri v2 Desktop (User Session)"] -->|"Named Pipe \\\\.\\pipe\\netd-ipc (Owner SID = SYSTEM)"| IPC["NetdService (LocalSystem)"]
    CLI["netd-cli / MCP Server (stdio)"] -->|"Named Pipe / profiles.json"| IPC
    UI -->|"Zero-UAC System Proxy Mode"| LC["Local Core (JobObject + Port 10809 Probe)"]
    UI -->|"WinINet PER_CONNECTION_OPTION"| SP["SysProxyJournal (User Registry)"]

    IPC --> CTRL["Control + Journal (Crash-Safe Rollback)"]
    CTRL --> NET["netctl (Wintun 0.14.1 + IP Helper + WFP)"]
    CTRL --> SC["SidecarSupervisor (SHA-256 + Low IL + JobObject + Backoff)"]
    NET --> FWD["smoltcp TUN Forwarder (TCP/UDP + SNI Sniff + PID Lookup)"]
    FWD -->|"Bypassed Apps (IP_UNICAST_IF)"| PHY["Physical Underlay NIC"]
    FWD -->|"SOCKS5 127.0.0.1:10808"| XRAY["Xray-core / Hysteria2 Sidecar"]
    XRAY -->|"sockopt.interface = Physical Alias"| PHY
```

## 2. Crate Responsibilities

| Crate / App | Responsibility |
|---|---|
| `crates/protocol` | Length-prefixed JSON IPC framing (`512 KiB` cap), Named Pipe client with `SYSTEM`/`Administrators` Owner SID verification, `Diagnostics` / `ConnectionEntry` / `LogEntry` schemas. |
| `crates/netctl` | Crash-safe `Journal` state machine; Wintun 0.14.1 SHA-256 verification, MTU=1400 / Metric=1 setup; IP Helper routes & physical underlay alias/index resolution; `WfpDnsGuard` & `WfpExitLock` (with DHCPv4/v6 & NDP permits); `GetExtendedTcpTable` process owner lookup & `IP_UNICAST_IF` direct dialer. |
| `crates/sidecar` | SHA-256 manifest verification (BOM-safe, intermediate reparse-point check); `CreateRestrictedToken` lowered to Low Integrity Level (`S-1-16-4096`); `KILL_ON_JOB_CLOSE` Job Object; inheritable stderr log capture. |
| `crates/daemon` | `NetdService` (LocalSystem): `Control` (IPC stays online even if initial journal recovery is pending), `SidecarSupervisor` (exponential backoff, Xray `sockopt.interface` physical-NIC injection, stderr tail surfacing), `smoltcp` TCP/UDP forwarder (process lookup, per-app direct bypass, TLS ClientHello SNI & HTTP Host sniffing), sanitized `events` logger. |
| `crates/profiles` | Multi-format subscription & node parser (VLESS/VMess/Trojan/SS/HTTP/SOCKS5/WireGuard/Hysteria2, Clash YAML + `rules:` extractor, Sing-box, SIP008, Surge), purpose-based `RouteGroup` + per-group Exit Lock + `AutoFastest` + `DEV_NET_DOMAINS`/`DEV_NET_CIDRS` + `detect_rule_shadows` + `test_route_target`, multi-outbound Xray & Hysteria2 ACL renderer, HTTP 204 proxy latency probe, stdin-config WebDAV sync, fail-closed SHA-256 updater. |
| `crates/sysproxy` | WinINet `INTERNET_OPTION_PER_CONNECTION_OPTION` atomic updates with rollback, `SysProxyJournal`, UWP loopback exemption (`CheckNetIsolation.exe` absolute path), `watch` signal cleanup. |
| `crates/cli` | `netd-cli` (`--json` scripting for tunnel, nodes, switch, mode, route test/groups/lock/shadows, `mcp-policy`) and JSON-RPC 2.0 MCP server (`8` read-only tools + `3` policy-gated audited write tools). |
| `apps/desktop` | Tauri v2 desktop UI (HTML/CSS/JS, strict CSP, zero-UAC live switching via IPC or local JobObject-bound core). |

## 3. TUN Anti-Loop & Developer Network (DevNet) Design

1. **Physical Outbound Binding (`sockopt.interface`)**: Before launching Xray under `NetdService`, Netd resolves the active physical underlay adapter alias (via `GetIpForwardTable2` + `ConvertInterfaceLuidToAlias`) and injects `streamSettings.sockopt.interface` into every non-blackhole outbound (`freedom` direct + primary/secondary proxy outbounds). Windows binds these sockets via `IP_UNICAST_IF` / `IPV6_UNICAST_IF`, preventing `/1` Wintun route loops for `BypassCn`, `Direct`, and domain-hosted proxy servers.
2. **True Per-App Direct Bypass**: On every accepted TUN TCP flow, the forwarder resolves the owning PID and executable path via `GetExtendedTcpTable(TCP_TABLE_OWNER_PID_ALL)` + `QueryFullProcessImageNameW`. Matching `bypass_apps` are dialed directly via `connect_direct_on_interface()` (`IP_UNICAST_IF` / `IPV6_UNICAST_IF`), genuinely bypassing both the proxy and `/1` TUN routes.
3. **Developer Networks**: Local/LAN/container/Tailscale domains (`.localhost`, `.local`, `.lan`, `.home.arpa`, `.internal`, `.ts.net`, `.test`, `nip.io`, `sslip.io`) and CIDRs (RFC1918, `100.64.0.0/10`, `fc00::/7`, `fe80::/10`, `fd7a:115c:a1e0::/48`) are emitted into Xray rules (even in Global mode unless overridden by explicit user proxy/block rules), Hysteria2 ACLs, WinINet `DEFAULT_BYPASS`, and TUN bypass routes.

## 4. Security Boundaries

- **Privilege Separation**: `NetdService` runs as `LocalSystem` solely for Wintun, IP Helper, and WFP. Sidecars run under a Low-IL restricted token inside a `KILL_ON_JOB_CLOSE` Job Object.
- **IPC Validation**: `Command::ApplyConfig` restricts `sidecar.manifest` to bundled `xray`/`hysteria` manifests, pins `sidecar.args` to fixed config flags, forbids Xray `api` / file log / TLS keyFile primitives, and locks `C:\ProgramData\Netd` to `SYSTEM` + `Administrators` via handle-based `SetSecurityInfo`.
- **MCP Write Policy**: All MCP write tools (`netd_switch_node`, `netd_set_mode`, `netd_set_group_lock`) default to `deny`. Users must explicitly authorize writes from their own terminal (`netd-cli mcp-policy allow`), and every attempt is recorded to `%LOCALAPPDATA%\Netd\mcp-audit.log`.
- **License Compliance**: Enforced in CI via `License gate (forbid GPL/AGPL crates)`.

## 5. Windows 11 Feature & Verification Matrix

| Capability | Status | Verification |
|---|---|---|
| Wintun TUN + `smoltcp` TCP/UDP + IPv6 | Implemented | Windows CI unit tests + MSVC release build |
| Physical NIC binding (`sockopt.interface` / `IP_UNICAST_IF`) | Implemented | Unit tests (`sidecar_manager`) + Windows CI compile |
| Per-app TUN direct bypass + Process/SNI connection view | Implemented | Unit tests (`forwarder` SNI/HTTP) + Windows CI compile |
| Purpose-based Route Groups + Per-group Exit Lock + AutoFastest | Implemented | Unit tests (`routing`, `lib`) + Desktop UI |
| Route Hit Tester + Rule Shadow Warnings | Implemented | Unit tests (`routing`) + Desktop UI + CLI + MCP |
| WinINet System Proxy + Standalone Local Core (Zero-UAC) | Implemented | Windows CI unit tests + Tauri v2 build |
| WFP Strict DNS + Global Exit Lock (DHCP/NDP safe) | Implemented | Windows CI compile + integration |
| Inno Setup 6 Offline Installer + Portable ZIP + SHA256 Updater | Implemented | Verified on `windows-release.yml` (`v1.3.0`) |
| Native Hysteria2 Engine with Inline ACL | Implemented | Unit tests (`lib`) + Release bundle |
| Interactive Terminal UI (`tui`) / LAN Gateway Mode | Planned | Future roadmap |
