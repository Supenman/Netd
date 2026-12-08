#Requires -Version 5.1
<#
.SYNOPSIS
    Validate and atomically install netd.local.toml (and optional xray.local.json)
    into C:\ProgramData\Netd, optionally restarting an active tunnel.
.EXAMPLE
    .\scripts\service\apply-config.ps1 -ConfigFile .\netd.draft.toml -XrayConfigFile .\xray.draft.json -RestartTunnel
#>
[CmdletBinding()]
param(
    [Parameter(Mandatory = $true)]
    [string]$ConfigFile,
    [string]$XrayConfigFile = "",
    [string]$NetdExe = "C:\Program Files\Netd\netd.exe",
    [string]$CliExe = "C:\Program Files\Netd\netd-cli.exe",
    [string]$DataDir = "C:\ProgramData\Netd",
    [switch]$RestartTunnel
)

Set-StrictMode -Version Latest
$ErrorActionPreference = "Stop"

$identity = [Security.Principal.WindowsIdentity]::GetCurrent()
$principal = New-Object Security.Principal.WindowsPrincipal($identity)
if (-not $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
    throw "Run apply-config.ps1 from an elevated (Administrator) PowerShell terminal."
}

$resolved = (Resolve-Path $ConfigFile).Path
if (-not (Test-Path $NetdExe)) { throw "Missing netd executable at $NetdExe" }

if (-not [string]::IsNullOrWhiteSpace($XrayConfigFile) -and (Test-Path $XrayConfigFile)) {
    $sidecarDir = Join-Path $DataDir "sidecars"
    New-Item -ItemType Directory -Path $sidecarDir -Force | Out-Null
    $xrayDest = Join-Path $sidecarDir "xray.local.json"
    $xrayTmp = "$xrayDest.tmp"
    Copy-Item -Path (Resolve-Path $XrayConfigFile).Path -Destination $xrayTmp -Force
    Move-Item -Path $xrayTmp -Destination $xrayDest -Force
    Write-Host "Installed sidecar config to $xrayDest" -ForegroundColor Green
}

Write-Host "Validating configuration via netd --check-config..." -ForegroundColor Cyan
$prevEap = $ErrorActionPreference
$ErrorActionPreference = "Continue"
try {
    $out = & $NetdExe --check-config $resolved 2>&1
    $checkCode = $LASTEXITCODE
} finally {
    $ErrorActionPreference = $prevEap
}
if ($checkCode -ne 0) {
    throw "Configuration validation failed: $out"
}
Write-Host ($out -join "`n") -ForegroundColor Green

$dest = Join-Path $DataDir "netd.local.toml"
$tmp = "$dest.tmp"
Copy-Item -Path $resolved -Destination $tmp -Force
Move-Item -Path $tmp -Destination $dest -Force
Write-Host "Installed validated config to $dest" -ForegroundColor Green

if ($RestartTunnel -and (Test-Path $CliExe)) {
    $prev = $ErrorActionPreference
    $ErrorActionPreference = "Continue"
    try {
        $phase = (& $CliExe status 2>$null | Out-String).Trim()
        if ($LASTEXITCODE -eq 0 -and $phase -eq "active") {
            Write-Host "Restarting active Netd tunnel to apply new config..." -ForegroundColor Cyan
            & $CliExe stop | Out-Null
            & $CliExe start | Out-Null
        }
    } finally {
        $ErrorActionPreference = $prev
    }
}
