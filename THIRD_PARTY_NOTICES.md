# Third-Party Notices

Netd's own source code is licensed under the MIT License (see `LICENSE`).
This file tracks externally distributed binaries and direct third-party crates used by Netd.

## Distributed / Runtime Binaries (Not Committed to Git)

| Component | Version | Architecture | Pin / Verification | License & Terms | Official Source |
| :--- | :--- | :--- | :--- | :--- | :--- |
| Wintun (`wintun.dll`) | `0.14.1` | `amd64` (x86_64) | SHA-256: `e5da8447dc2c320edc0fc52fa01885c103de8c118481f683643cacc3220dafce` (verified at load time in `crates/netctl/src/windows/mod.rs`) | Source code is GPLv2; official prebuilt binaries from `wintun.net` are distributed under WireGuard's permissive prebuilt-binaries license (`prebuilt-binaries-license.txt`) | [Wintun Official Site](https://www.wintun.net/) / [Wintun Repository](https://git.zx2c4.com/wintun/about/) |
| Xray-core (`xray.exe`) | `26.11.9` | `amd64` (x86_64) | SHA-256 verified via `sidecars/xray.manifest.json` at spawn time | `MPL-2.0` (weak file-level copyleft; executed as an isolated external process) | [XTLS/Xray-core](https://github.com/XTLS/Xray-core) |
| Hysteria 2 (`hysteria.exe`) | `2.14.0` | `amd64` (x86_64) | SHA-256 verified via `sidecars/hysteria.manifest.json` at spawn time | `MIT` | [HyNetworks/hysteria](https://github.com/HyNetworks/hysteria) |

> **Note**: Do not commit third-party binaries (`wintun.dll`, `xray.exe`, `hysteria.exe`, `sing-box.exe`) or any `*.local.toml` file to Git. Official release installers bundle only Wintun, Xray-core (`MPL-2.0`), and Hysteria 2 (`MIT`) so default distributions contain zero GPL/AGPL code.

## Optional User-Installed Extension Core (Not Bundled in Official Releases)

| Component | Version | License | How Obtained | Purpose |
| :--- | :--- | :--- | :--- | :--- |
| sing-box (`sing-box.exe`) | `1.14.7` | `GPL-3.0-or-later` | Strictly on-demand by the user via Settings → 「一键安装扩展核心 (sing-box)」, local `.exe` import, or `scripts/service/setup-singbox.ps1` | Optional external sidecar process for `AnyTLS`, `TUIC v5`, `ShadowTLS v3`, `Hysteria1`, `SSH`, Shadowsocks `plugin`/`uot`, and multi-outbound Hysteria2 routing |

## Direct Rust Workspace Dependencies (`Cargo.lock`)

| Crate | Locked Version | SPDX License | Repository | Notes |
| :--- | :--- | :--- | :--- | :--- |
| `libloading` | `0.9.1` | `ISC` | [rust_libloading](https://github.com/nagisa/rust_libloading/) | Dynamic loading of verified `wintun.dll` |
| `log` | `0.4.35` | `MIT OR Apache-2.0` | [rust-lang/log](https://github.com/rust-lang/log) | Logging facade |
| `serde` | `1.0.229` | `MIT OR Apache-2.0` | [serde-rs/serde](https://github.com/serde-rs/serde) | Serialization framework |
| `serde_json` | `1.0.154` | `MIT OR Apache-2.0` | [serde-rs/json](https://github.com/serde-rs/json) | IPC framing and `journal.json` |
| `sha2` | `0.10.9` | `MIT OR Apache-2.0` | [RustCrypto/hashes](https://github.com/RustCrypto/hashes) | `wintun.dll` & sidecar SHA-256 verification |
| `tempfile` | `3.27.0` | `MIT OR Apache-2.0` | [Stebalien/tempfile](https://github.com/Stebalien/tempfile) | Dev-dependency for tests |
| `tokio` | `1.54.1` | `MIT` | [tokio-rs/tokio](https://github.com/tokio-rs/tokio) | Async runtime and Windows Named Pipe I/O |
| `toml` | `1.2.3+spec-1.1.0` | `MIT OR Apache-2.0` | [toml-rs/toml](https://github.com/toml-rs/toml) | Local configuration parsing |
| `netstack-smoltcp` | `0.2.5` | `MIT OR Apache-2.0` | [cavivie/netstack-smoltcp](https://github.com/cavivie/netstack-smoltcp) | RFC 793 half-close capable TCP/UDP TUN netstack backed by `smoltcp 0.14.0` (`0BSD`), paired with Netd's MIT SOCKS5 forwarder (zero GPL dependencies) |
| `windows-service` | `0.8.1` | `MIT OR Apache-2.0` | [mullvad/windows-service-rs](https://github.com/mullvad/windows-service-rs) | Windows Service Control Manager integration |
| `windows-sys` | `0.61.2` | `MIT OR Apache-2.0` | [microsoft/windows-rs](https://github.com/microsoft/windows-rs) | Win32 FFI bindings |
| `wintun-bindings` | `0.7.40` | `MIT` | [tun2proxy/wintun-bindings](https://github.com/tun2proxy/wintun-bindings) | Safe Rust wrapper for Wintun |
