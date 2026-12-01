# Netd

Headless Windows 11 x64 TUN prototype. Build with `cargo build --workspace --target x86_64-pc-windows-msvc --locked`.

Run `netd --console` from an elevated terminal to create the protected `C:\ProgramData\Netd` directory. Place the official **Wintun 0.14.1 amd64** `wintun.dll` there along with `netd.local.toml`. The binary verifies the DLL against the pinned SHA-256 before loading it. Get the DLL and its distribution terms from the [official Wintun download](https://www.wintun.net/).

Replace the bracketed placeholders when creating the local TOML file.

```toml
upstream = "<numeric SOCKS5 IP>:<port>"
dns_server = "<DNS server IP accessible through the proxy>"
# username = "<optional SOCKS5 username>"
# password = "<optional SOCKS5 password>"
```

Use bracket notation for an IPv6 upstream address. The upstream must support SOCKS5 UDP ASSOCIATE and provide a stable numeric UDP relay IP during a Netd session. Supply both credential fields for username/password authentication. Keep the config and Wintun DLL in the protected directory.

From a normal terminal, use `netd-cli status`, `netd-cli start`, `netd-cli stop`, `netd-cli recover`, and `netd-cli diagnostics`. Service mode uses the same configuration and logs failures to the Windows Application event log.

Netd pins bypass routes for the SOCKS5 server and the relay found during the startup probe. On route changes, it waits briefly for the new underlay, then refreshes both bypasses. If a usable route does not return within the retry window, Netd rolls back the tunnel.

Netd configures DNS on its TUN interface. Windows policies and existing interfaces can still resolve some queries outside that interface.

## Service Deployment & Phase 1 Verification

- **Install / Uninstall Windows Service** (from an elevated PowerShell after building release binaries):
  - `scripts/service/install-service.ps1 -SourceDir .\target\release -StartNow`
  - `scripts/service/uninstall-service.ps1`
- **Phase 1 Acceptance & Fault-Injection Harness**:
  - `scripts/phase1-acceptance/verify-phase1.ps1 -Mode All` (ForceKill, Preparing crash recovery, 50 start/stop cycles & idle RSS baseline)
  - `scripts/phase1-acceptance/verify-phase1.ps1 -Mode Soak -SoakMinutes 30`
  - `scripts/phase1-acceptance/verify-phase1.ps1 -Mode NetworkWatch`
  - Report template: `docs/phase1-acceptance-report-template.md`
- **Licensing & Third-Party Notices**: See `LICENSE` and `THIRD_PARTY_NOTICES.md`.
