#Requires -Version 5.1
[CmdletBinding()]
param(
    [string]$DataDir = "C:\ProgramData\Netd"
)

Set-StrictMode -Version Latest
$ErrorActionPreference = "Stop"
$ProgressPreference = "SilentlyContinue"
[Net.ServicePointManager]::SecurityProtocol = [Net.SecurityProtocolType]::Tls12

$ExpectedSha256 = "e5da8447dc2c320edc0fc52fa01885c103de8c118481f683643cacc3220dafce"
$DownloadUrl = "https://www.wintun.net/builds/wintun-0.14.1.zip"
$TargetDll = Join-Path $DataDir "wintun.dll"

if (Test-Path $TargetDll) {
    $existing = (Get-FileHash $TargetDll -Algorithm SHA256).Hash.ToLowerInvariant()
    if ($existing -eq $ExpectedSha256) {
        Write-Host "Official Wintun 0.14.1 amd64 is already installed and verified at $TargetDll."
        return
    }
}

$tmpRoot = Join-Path $env:TEMP ("netd-wintun-" + [Guid]::NewGuid().ToString("N"))
New-Item -ItemType Directory -Path $tmpRoot -Force | Out-Null
try {
    $zipPath = Join-Path $tmpRoot "wintun-0.14.1.zip"
    Write-Host "Downloading official Wintun 0.14.1 from $DownloadUrl..."
    $curl = Get-Command curl.exe -ErrorAction SilentlyContinue
    if ($curl) {
        & curl.exe -fsSL --retry 2 --connect-timeout 15 --max-time 60 -o $zipPath $DownloadUrl
        if ($LASTEXITCODE -ne 0) {
            Invoke-WebRequest -Uri $DownloadUrl -OutFile $zipPath -UseBasicParsing
        }
    } else {
        Invoke-WebRequest -Uri $DownloadUrl -OutFile $zipPath -UseBasicParsing
    }
    Expand-Archive -Path $zipPath -DestinationPath $tmpRoot -Force

    $dllSrc = Join-Path $tmpRoot "wintun\bin\amd64\wintun.dll"
    if (-not (Test-Path $dllSrc)) { throw "wintun\bin\amd64\wintun.dll not found in archive." }

    $actual = (Get-FileHash $dllSrc -Algorithm SHA256).Hash.ToLowerInvariant()
    if ($actual -ne $ExpectedSha256) {
        throw "SHA-256 mismatch! Expected $ExpectedSha256, got $actual"
    }

    New-Item -ItemType Directory -Path $DataDir -Force | Out-Null
    & icacls.exe $DataDir /setowner "*S-1-5-32-544" /T /C | Out-Null
    if ($LASTEXITCODE -ne 0) { throw "icacls /setowner failed on $DataDir ($LASTEXITCODE)" }
    & icacls.exe $DataDir /inheritance:r /grant:r "*S-1-5-18:(OI)(CI)F" "*S-1-5-32-544:(OI)(CI)F" | Out-Null
    if ($LASTEXITCODE -ne 0) { throw "icacls /grant failed on $DataDir ($LASTEXITCODE)" }
    Copy-Item -LiteralPath $dllSrc -Destination $TargetDll -Force
    Write-Host "Verified and installed Wintun 0.14.1 amd64 to $TargetDll"
} finally {
    Remove-Item -Path $tmpRoot -Recurse -Force -ErrorAction SilentlyContinue
}
