# Netd Desktop

Unprivileged Tauri v2 desktop application with a modular Rust backend (`src-tauri/src/backend/*`) and a zero-bundler Swiss Precision frontend (`ui/js/*` + `ui/app.js`). On Windows 11 x64 it controls `NetdService` over Named Pipe IPC as well as a zero-UAC local core / WinINet system proxy. On Linux x86_64 it runs user-space proxy cores in Local Port mode.

See [docs/platform-parity.md](../../docs/platform-parity.md) for the complete Windows vs. Linux capability matrix.

## Build (Windows 11 x64)

```powershell
cargo install tauri-cli --version "^2"
cd apps\desktop\src-tauri
cargo tauri build
```

## Build & Run (Linux x86_64)

Install or upgrade the Debian package on Ubuntu 24.04 / Debian 13 with `sudo apt install ./netd-desktop_*_amd64.deb`. Close Netd before upgrading, then launch it from the application menu or run `netd-desktop`. Upgrades and package removal preserve user profiles and cores under `${XDG_CONFIG_HOME:-$HOME/.config}/netd`.

Install GTK and WebKitGTK development packages first:

```sh
sudo apt install build-essential libgtk-3-dev libwebkit2gtk-4.1-dev pkg-config curl xdg-utils
cargo build --release --manifest-path apps/desktop/src-tauri/Cargo.toml
packaging/linux/build-deb.sh apps/desktop/src-tauri/target/release/netd-desktop target/linux-packages
```

## Linux Feature Scope

- Place optional cores (`xray`, `geoip.dat`, `geosite.dat`, `sing-box`) in `${XDG_CONFIG_HOME:-$HOME/.config}/netd/sidecars` (or install via **Open core folder** / one-click GeoData update in Settings → Maintenance) or on `PATH`.
- Connect using HTTP `127.0.0.1:10809` / SOCKS5 `127.0.0.1:10808`, or enable **LAN Sharing** (with generated Basic Auth credentials).
- Includes Clash YAML / URL / clipboard (`wl-paste` or `xclip`) subscription import with diff preview, Route Groups, Exit Lock, Route Hit Tester (`--app` & trace), rule-shadow checks, live connection filtering/sorting/termination, GeoData & `.srs` one-click update, XDG autostart (`~/.config/autostart/netd-desktop.desktop`), WebDAV sync, sanitized support bundle export, `light`/`dark`/`system` themes, `zh-CN`/`en-US` UI, and MCP policy/approval management.
- Windows-specific features (`Wintun` TUN mode, `WinINet` system proxy, `UWP` loopback exemptions, Windows DPAPI credential wrapping, WFP per-app bypass, and in-app installer self-update) remain scoped to Windows 11.
