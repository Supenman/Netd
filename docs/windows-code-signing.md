# Windows 11 Code Signing & SmartScreen Trust Guide

Netd releases built on `windows-latest` via [`.github/workflows/windows-release.yml`](../.github/workflows/windows-release.yml) support automated Authenticode signing across all Windows executables (`netd.exe`, `netd-cli.exe`, `netd-sysproxy.exe`, `netd-desktop.exe`), the Inno Setup installer (`Netd-Setup-<version>-x64.exe`), and the embedded uninstaller (`unins000.exe`).

## Option 1: Traditional OV / EV `.pfx` Code-Signing Certificate (Active CI Integration)

Configure the following Repository Secrets in GitHub Settings (`Settings → Secrets and variables → Actions`):

| Secret | Required | Description |
| :--- | :---: | :--- |
| `WINDOWS_SIGN_PFX_BASE64` | Yes | Base64-encoded `.pfx` / `.p12` Authenticode certificate |
| `WINDOWS_SIGN_PASSWORD` | Yes | Export password for the `.pfx` file |
| `WINDOWS_SIGN_TIMESTAMP_URL` | No | RFC 3161 timestamp authority URL (defaults to `https://timestamp.digicert.com`) |

Exporting `.pfx` to clipboard / file on Windows PowerShell:

```powershell
[Convert]::ToBase64String([IO.File]::ReadAllBytes("C:\path\to\netd-codesign.pfx")) | Set-Clipboard
```

When `WINDOWS_SIGN_PFX_BASE64` is present, `.github/workflows/windows-release.yml` automatically signs every binary with SHA-256 + RFC 3161 timestamping and fails the release job if `Get-AuthenticodeSignature` does not report `Status = Valid`.

## Option 2: Azure Trusted Signing (Cloud HSM OV Reputation)

For teams without a hardware USB token:
1. Provision an **Azure Trusted Signing** account and identity validation profile in Azure Portal.
2. Assign the `Trusted Signing Certificate Profile Signer` role to a GitHub OIDC Federated Credential.
3. Swap the `signtool.exe` invocation in `.github/workflows/windows-release.yml` to use `azure/trusted-signing-action@v0` against the four release binaries, then rebuild and sign `Netd-Setup-*.exe`.

## Option 3: SignPath.io (Open-Source Projects)

Open-source maintainers can enroll the `Supenman/Netd` repository in SignPath Foundation:
1. Build unsigned release artifacts in GitHub Actions and upload as workflow artifacts.
2. Trigger SignPath signing policy upon verified `v*` tag release before publishing the GitHub Release + WinGet/Scoop manifests.

## Local Signature Verification & SmartScreen Reputation Notes

Verify any downloaded or locally built Netd executable or installer in PowerShell:

```powershell
Get-AuthenticodeSignature "C:\Program Files\Netd\netd-desktop.exe" | Format-List Status, StatusMessage, SignerCertificate
```

- **SmartScreen**: EV certificates and Azure Trusted Signing build reputation fastest; OV certificates clear "Unknown Publisher" warnings immediately and accumulate Microsoft Defender SmartScreen download reputation over initial releases.
- **Unverified Releases**: Always verify downloaded installers and portable archives against the release's `SHA256SUMS.txt` (`Get-FileHash -Algorithm SHA256`).
