# Third-Party Notices

Netd's own source code is licensed under the MIT License (see `LICENSE`).
This file tracks externally distributed binaries and direct third-party crates used by Netd.

## Distributed / Runtime Binaries (Not Committed to Git)

| Component | Version | Architecture | Pin / Verification | License & Terms | Official Source |
| :--- | :--- | :--- | :--- | :--- | :--- |
| Wintun (`wintun.dll`) | `0.14.1` | `amd64` (x86_64) | SHA-256: `e5da8447dc2c320edc0fc52fa01885c103de8c118481f683643cacc3220dafce` (verified at load time in `crates/netctl/src/windows/mod.rs`) | Source code is GPLv2; official prebuilt binaries from `wintun.net` are distributed under WireGuard's permissive prebuilt-binaries license (`prebuilt-binaries-license.txt`) | [Wintun Official Site](https://www.wintun.net/) / [Wintun Repository](https://git.zx2c4.com/wintun/about/) |

> **Note**: Do not commit `wintun.dll` or any `*.local.toml` file to Git. Obtain `wintun.dll` directly from [wintun.net](https://www.wintun.net/) and place it in `C:\ProgramData\Netd\wintun.dll`.

## Direct Rust Workspace Dependencies (`Cargo.lock`)

| Crate | Locked Version | SPDX License | Repository | Notes |
| :--- | :--- | :--- | :--- | :--- |
| `libloading` | `0.9.1` | `ISC` | [rust_libloading](https://github.com/nagisa/rust_libloading/) | Dynamic loading of verified `wintun.dll` |
| `log` | `0.4.35` | `MIT OR Apache-2.0` | [rust-lang/log](https://github.com/rust-lang/log) | Logging facade |
| `serde` | `1.0.229` | `MIT OR Apache-2.0` | [serde-rs/serde](https://github.com/serde-rs/serde) | Serialization framework |
| `serde_json` | `1.0.154` | `MIT OR Apache-2.0` | [serde-rs/json](https://github.com/serde-rs/json) | IPC framing and `journal.json` |
| `sha2` | `0.10.9` | `MIT OR Apache-2.0` | [RustCrypto/hashes](https://github.com/RustCrypto/hashes) | `wintun.dll` SHA-256 verification |
| `socks5-impl` | `0.10.3` | `GPL-3.0-or-later` | [ssrlive/socks5-impl](https://github.com/ssrlive/socks5-impl) | **Copyleft alert**: used directly for UDP ASSOCIATE probing and transitively by `tun2proxy`; review binary distribution license obligations or replace before releasing closed/MIT-only binaries |
| `tempfile` | `3.27.0` | `MIT OR Apache-2.0` | [Stebalien/tempfile](https://github.com/Stebalien/tempfile) | Dev-dependency for tests |
| `tokio` | `1.54.1` | `MIT` | [tokio-rs/tokio](https://github.com/tokio-rs/tokio) | Async runtime and Windows Named Pipe I/O |
| `toml` | `1.2.3+spec-1.1.0` | `MIT OR Apache-2.0` | [toml-rs/toml](https://github.com/toml-rs/toml) | Local configuration parsing |
| `tun2proxy` | `0.8.7` | `MIT` | [tun2proxy/tun2proxy](https://github.com/tun2proxy/tun2proxy) | Phase 1 L3-to-SOCKS5 forwarder (pulls in `socks5-impl`) |
| `windows-service` | `0.8.1` | `MIT OR Apache-2.0` | [mullvad/windows-service-rs](https://github.com/mullvad/windows-service-rs) | Windows Service Control Manager integration |
| `windows-sys` | `0.61.2` | `MIT OR Apache-2.0` | [microsoft/windows-rs](https://github.com/microsoft/windows-rs) | Win32 FFI bindings |
| `wintun-bindings` | `0.7.40` | `MIT` | [tun2proxy/wintun-bindings](https://github.com/tun2proxy/wintun-bindings) | Safe Rust wrapper for Wintun |

## Planned / Deferred Components (Not Yet Integrated)

- Future external proxy sidecars (for example, MPL-2.0 `Xray-core` in Phase 3) must be added to this manifest with exact version, SHA-256 checksum, and license text before distribution.
