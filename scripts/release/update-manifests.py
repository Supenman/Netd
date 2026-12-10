#!/usr/bin/env python3
"""Update or verify WinGet and Scoop packaging manifests for a Netd release."""

from __future__ import annotations

import argparse
import json
import pathlib
import re
import sys

SEMVER_RE = re.compile(r"^[0-9]+\.[0-9]+\.[0-9]+(?:-[0-9A-Za-z.-]+)?$")
SHA256_RE = re.compile(r"^[0-9a-fA-F]{64}$")
REPO_RELEASES = "https://github.com/Supenman/Netd/releases/download"


def validate_sha256(value: str, label: str) -> str:
    cleaned = value.strip().lower()
    if not SHA256_RE.match(cleaned):
        raise ValueError(f"Invalid {label} SHA-256 (expected 64 hex chars): {value!r}")
    return cleaned


def validate_version(version: str) -> str:
    cleaned = version.strip().lstrip("v")
    if not SEMVER_RE.match(cleaned):
        raise ValueError(f"Invalid release version: {version!r}")
    return cleaned


def render_winget(raw: str, version: str, setup_sha256: str) -> str:
    setup_url = f"{REPO_RELEASES}/v{version}/Netd-Setup-{version}-x64.exe"
    checks = [
        (r"(?m)^(PackageVersion:\s*).*$", rf"\g<1>{version}", "PackageVersion"),
        (r"(?m)^(\s*InstallerUrl:\s*).*$", rf"\g<1>{setup_url}", "InstallerUrl"),
        (r"(?m)^(\s*InstallerSha256:\s*).*$", rf"\g<1>{setup_sha256}", "InstallerSha256"),
    ]
    out = raw
    for pattern, repl, name in checks:
        updated, count = re.subn(pattern, repl, out, count=1)
        if count != 1:
            raise ValueError(f"WinGet manifest missing expected field {name}")
        out = updated
    return out


def render_scoop(raw: str, version: str, portable_sha256: str) -> str:
    data = json.loads(raw)
    data["version"] = version
    arch = data.setdefault("architecture", {}).setdefault("64bit", {})
    arch["url"] = f"{REPO_RELEASES}/v{version}/Netd-Portable-x64.zip"
    arch["hash"] = portable_sha256
    return json.dumps(data, indent=4, ensure_ascii=False) + "\n"


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--version", required=True, help="Release version without leading v (e.g. 1.7.0)")
    parser.add_argument("--setup-sha256", required=True, help="64-hex SHA-256 of Netd-Setup-<version>-x64.exe")
    parser.add_argument("--portable-sha256", required=True, help="64-hex SHA-256 of Netd-Portable-x64.zip")
    parser.add_argument(
        "--winget",
        default="packaging/winget/Supenman.Netd.yaml",
        help="Path to WinGet manifest YAML",
    )
    parser.add_argument(
        "--scoop",
        default="packaging/scoop/netd.json",
        help="Path to Scoop manifest JSON",
    )
    parser.add_argument(
        "--check",
        action="store_true",
        help="Verify manifests match without modifying files",
    )
    args = parser.parse_args(argv)

    try:
        version = validate_version(args.version)
        setup_sha = validate_sha256(args.setup_sha256, "setup")
        portable_sha = validate_sha256(args.portable_sha256, "portable")
    except ValueError as err:
        print(f"error: {err}", file=sys.stderr)
        return 2

    winget_path = pathlib.Path(args.winget)
    scoop_path = pathlib.Path(args.scoop)

    winget_orig = winget_path.read_text(encoding="utf-8")
    scoop_orig = scoop_path.read_text(encoding="utf-8")

    try:
        winget_next = render_winget(winget_orig, version, setup_sha)
        scoop_next = render_scoop(scoop_orig, version, portable_sha)
    except (ValueError, json.JSONDecodeError) as err:
        print(f"error: {err}", file=sys.stderr)
        return 2

    if args.check:
        mismatches = []
        if winget_orig != winget_next:
            mismatches.append(str(winget_path))
        if scoop_orig != scoop_next:
            mismatches.append(str(scoop_path))
        if mismatches:
            print("error: manifests out of sync: " + ", ".join(mismatches), file=sys.stderr)
            return 1
        print(f"Verified WinGet & Scoop manifests match v{version}")
        return 0

    winget_path.write_text(winget_next, encoding="utf-8")
    scoop_path.write_text(scoop_next, encoding="utf-8")
    print(f"Updated WinGet ({winget_path}) & Scoop ({scoop_path}) for v{version}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
