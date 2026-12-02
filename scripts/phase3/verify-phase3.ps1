#Requires -Version 5.1
<#
.SYNOPSIS
    Phase 3 Windows 11 verification helper for Netd pure-MIT forwarder,
    strict_dns WFP guard, and CoreDriver/Sidecar in-place restart.
.EXAMPLE
    .\scripts\phase3\verify-phase3.ps1 -NetdExe .\target\x86_64-pc-windows-msvc\release\netd.exe -CliExe .\target\x86_64-pc-windows-msvc\release\netd-cli.exe
#>
[CmdletBinding()]
param(
    [string]$NetdExe = ".\target\x86_64-pc-windows-msvc\release\netd.exe",
    [string]$CliExe = ".\target\x86_64-pc-windows-msvc\release\netd-cli.exe",
    [string]$SidecarProcessName = "",
    [string]$ProbeHost = "1.1.1.1",
    [int]$ProbePort = 443
)

Set-StrictMode -Version Latest
$ErrorActionPreference = "Stop"

function Get-Diag {
    $out = & $CliExe diagnostics 2>&1
    if ($LASTEXITCODE -ne 0) { throw "netd-cli diagnostics failed: $out" }
    return (($out -join "`n") | ConvertFrom-Json)
}

$before = Get-Diag
Write-Host "Initial diagnostics:" -ForegroundColor Cyan
$before | Format-List

if ($before.phase -ne "active") {
    throw "Start Netd (netd-cli start) before running verify-phase3.ps1."
}

$adapterBefore = Get-NetAdapter -Name "Netd-*" -ErrorAction Stop | Select-Object -First 1
Write-Host "Active adapter GUID: $($adapterBefore.InterfaceGuid)" -ForegroundColor Green

if (-not [string]::IsNullOrWhiteSpace($SidecarProcessName)) {
    $proc = Get-Process -Name $SidecarProcessName -ErrorAction Stop | Select-Object -First 1
    Write-Host "Killing sidecar PID $($proc.Id) ($SidecarProcessName)..." -ForegroundColor Yellow
    Stop-Process -Id $proc.Id -Force
    Start-Sleep -Seconds 2

    $after = Get-Diag
    $adapterAfter = Get-NetAdapter -Name "Netd-*" -ErrorAction Stop | Select-Object -First 1
    $restarted = ($after.sidecar_restarts -gt $before.sidecar_restarts)
    $sameGuid = ($adapterAfter.InterfaceGuid -eq $adapterBefore.InterfaceGuid)
    Write-Host "Post-restart: phase=$($after.phase) engine=$($after.engine) restarts=$($after.sidecar_restarts) same_guid=$sameGuid" -ForegroundColor Green
    if (-not ($after.phase -eq "active" -and $restarted -and $sameGuid)) {
        throw "Sidecar in-place restart invariant failed."
    }
}

$client = New-Object System.Net.Sockets.TcpClient
try {
    $iar = $client.BeginConnect($ProbeHost, $ProbePort, $null, $null)
    $ok = $iar.AsyncWaitHandle.WaitOne(3000, $false)
    if ($ok) { $client.EndConnect($iar) }
    Write-Host "TCP probe ${ProbeHost}:${ProbePort} ok=$ok" -ForegroundColor Cyan
} finally {
    $client.Close()
}
