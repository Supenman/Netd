# Netd Desktop

Unprivileged Tauri desktop app. On Windows it controls `NetdService` over the
local Named Pipe. On Linux it starts a user-level proxy core. The static
frontend is shared, and the desktop app is built separately from the root
Cargo workspace.

## Build (Windows 11 x64)

```powershell
cargo install tauri-cli --version "^2"
cd apps\desktop\src-tauri
cargo tauri build
```

## Build and run (Linux x86_64)

Install or upgrade the Debian package on Debian 13 with `sudo apt install ./netd-desktop_…_amd64.deb`.
Close Netd before upgrading, then launch it from the application menu or run
`netd-desktop`. Package installation and removal leave XDG user configuration
and user-installed proxy cores in place.

Install the GTK and WebKitGTK development packages. On Debian 13 and Ubuntu 24.04:

```sh
sudo apt install build-essential libgtk-3-dev libwebkit2gtk-4.1-dev pkg-config curl xdg-utils
cargo build --release --manifest-path apps/desktop/src-tauri/Cargo.toml
packaging/linux/build-deb.sh apps/desktop/src-tauri/target/release/netd-desktop target/linux-packages
```

Netd uses the configuration directory at `${XDG_CONFIG_HOME:-$HOME/.config}/netd`.
The Debian package includes the desktop app. Use the **Open core folder**
button to create and open `sidecars` in the configuration directory. Put the
executable `xray` and its `geoip.dat` and `geosite.dat` files there. Netd also
checks `PATH` for installed cores. Profiles requiring sing-box need a separate
sing-box installation. [Xray downloads](https://github.com/XTLS/Xray-core/releases)

Import and select a node, then click Connect. Configure each client with HTTP
at `127.0.0.1:10809` or SOCKS5 at `127.0.0.1:10808`. The Linux build supports
local-port proxying, subscriptions, domain/IP and destination-port routing, and
diagnostics. TUN, system proxy management, application-based routing, LAN
sharing and in-app updates are outside its current scope. Clipboard import
uses `wl-paste` on Wayland or `xclip` on X11. You can also paste directly into
the import field.
