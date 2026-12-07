#!/usr/bin/env bash
set -euo pipefail

if (( $# != 2 )); then
    echo "Usage: $0 /path/to/netd-desktop output-directory" >&2
    exit 2
fi

binary=$(realpath "$1")
output_dir=$(realpath -m "$2")
repo=$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)
if [[ ! -x "$binary" ]] || ! readelf -h "$binary" | grep -q 'Machine:.*Advanced Micro Devices X86-64'; then
    echo "Expected an executable Linux x86_64 Netd binary" >&2
    exit 1
fi

version=$(python3 - "$repo/apps/desktop/src-tauri/tauri.conf.json" <<'PY'
import json
import sys

with open(sys.argv[1], encoding="utf-8") as config:
    version = json.load(config)["version"]
release, separator, prerelease = version.partition("-")
print(f"{release}~{prerelease}" if separator else release)
PY
)
version="$version-${NETD_DEB_REVISION:-1}"
dpkg --validate-version "$version"

stage=$(mktemp -d)
trap 'rm -rf "$stage"' EXIT
chmod 755 "$stage"
control="$stage/DEBIAN"
docs="$stage/usr/share/doc/netd-desktop"
install -d -m 755 "$control" "$output_dir"
install -Dm755 "$binary" "$stage/usr/bin/netd-desktop"
install -Dm644 "$repo/packaging/linux/netd.desktop" "$stage/usr/share/applications/netd.desktop"
install -Dm644 "$repo/apps/desktop/src-tauri/icons/icon.png" "$stage/usr/share/icons/hicolor/512x512/apps/netd.png"
install -Dm644 "$repo/LICENSE" "$docs/copyright"
install -Dm644 "$repo/THIRD_PARTY_NOTICES.md" "$docs/THIRD_PARTY_NOTICES.md"
install -Dm644 "$repo/apps/desktop/README.md" "$docs/README.md"

cat > "$control/control" <<CONTROL
Package: netd-desktop
Version: $version
Section: net
Priority: optional
Architecture: amd64
Maintainer: Netd contributors
Depends: libwebkit2gtk-4.1-0, curl, xdg-utils
Recommends: wl-clipboard | xclip
Description: Netd local proxy desktop
 Manage proxy nodes and serve local HTTP and SOCKS5 proxy ports.
 Install Xray or another supported proxy core separately.
CONTROL

dpkg-deb --root-owner-group --build "$stage" "$output_dir/netd-desktop_${version}_amd64.deb"
