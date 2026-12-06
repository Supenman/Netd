#Requires -Version 5.1
<#
.SYNOPSIS
    Unified Windows 11 x64 acceptance runner for Netd (Phase 1 + Phase 2 + Phase 3).
.DESCRIPTION
    Requires an elevated PowerShell terminal and a valid C:\ProgramData\Netd\netd.local.toml
    plus official Wintun 0.14.1 amd64 wintun.dll. Run on a dedicated test machine
    with the installed Netd service stopped.
.EXAMPLE
    .\scripts\verify-all.ps1 -Cycles 20
#>
[CmdletBinding()]
param(
    [string]$ReleaseDir = ".\target\x86_64-pc-windows-msvc\release",
    [string]$DesktopExe = ".\apps\desktop\src-tauri\target\x86_64-pc-windows-msvc\release\netd-desktop.exe",
    [int]$Cycles = 20,
    [ValidateRange(1, 1440)]
    [int]$SoakMinutes = 30,
    [string]$SidecarProcessName = "",
    [string]$ProbeHost = "1.1.1.1",
    [int]$ProbePort = 443,
    [string]$OutputDir = ".\acceptance-report"
)

Set-StrictMode -Version Latest
$ErrorActionPreference = "Stop"

$netdExe = Join-Path $ReleaseDir "netd.exe"
$cliExe  = Join-Path $ReleaseDir "netd-cli.exe"
if (-not (Test-Path $netdExe)) { throw "Missing $netdExe. Run cargo build --workspace --release --target x86_64-pc-windows-msvc --locked first." }
if (-not (Test-Path $cliExe))  { throw "Missing $cliExe." }

New-Item -ItemType Directory -Path $OutputDir -Force | Out-Null

Write-Host "=== [1/4] Offline config validation ===" -ForegroundColor Cyan
& $netdExe --check-config
if ($LASTEXITCODE -ne 0) { throw "netd --check-config failed." }

Write-Host "`n=== [2/4] Phase 1 Core Reliability (ForceKill + PrepCrash + $Cycles Cycles + Soak) ===" -ForegroundColor Cyan
& "$PSScriptRoot\phase1-acceptance\verify-phase1.ps1" `
    -Mode All `
    -NetdExe $netdExe `
    -CliExe $cliExe `
    -Cycles $Cycles `
    -SoakMinutes $SoakMinutes `
    -ProbeHost $ProbeHost `
    -ProbePort $ProbePort `
    -OutputDir $OutputDir

Write-Host "`n=== [3/4] Phase 3 Live TCP / Sidecar Recovery ===" -ForegroundColor Cyan
& "$PSScriptRoot\phase3\verify-phase3.ps1" `
    -StartConsole `
    -NetdExe $netdExe `
    -CliExe $cliExe `
    -ProbeHost $ProbeHost `
    -ProbePort $ProbePort `
    -SidecarProcessName $SidecarProcessName `
    -ReportPath (Join-Path $OutputDir "phase3-summary.json")

Write-Host "`n=== [4/4] Phase 2 Multi-Process Memory Snapshot ===" -ForegroundColor Cyan
if (Test-Path $DesktopExe) {
    $memCsv = Join-Path $OutputDir "phase2-memory.csv"
    & "$PSScriptRoot\phase2\measure-memory.ps1" -Label "post-acceptance" -OutputCsv $memCsv
} else {
    Write-Host "Desktop binary not found at $DesktopExe; skipping desktop memory snapshot." -ForegroundColor Yellow
}

Write-Host "`nUnified acceptance completed. Reports saved in $OutputDir" -ForegroundColor Green
