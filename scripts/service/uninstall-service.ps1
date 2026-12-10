#Requires -Version 5.1
<#
.SYNOPSIS
    Gracefully stop and uninstall NetdService.
.EXAMPLE
    .\scripts\service\uninstall-service.ps1
#>
[CmdletBinding()]
param(
    [string]$InstallDir = "C:\Program Files\Netd",
    [string]$ServiceName = "NetdService",
    [switch]$KeepInstallDir,
    [switch]$PurgeData
)

Set-StrictMode -Version Latest
$ErrorActionPreference = "Stop"

$identity = [Security.Principal.WindowsIdentity]::GetCurrent()
$principal = New-Object Security.Principal.WindowsPrincipal($identity)
if (-not $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
    throw "Run uninstall-service.ps1 from an elevated (Administrator) PowerShell terminal."
}

$cliExe = Join-Path $InstallDir "netd-cli.exe"
$existing = Get-Service -Name $ServiceName -ErrorAction SilentlyContinue
if ($existing) {
    if ($existing.Status -eq "Running" -and (Test-Path $cliExe)) {
        Write-Host "Requesting graceful tunnel stop via netd-cli..." -ForegroundColor Cyan
        & $cliExe stop 2>$null | Out-Null
    }
    if ($existing.Status -ne "Stopped") {
        Stop-Service -Name $ServiceName -Force
        $existing.WaitForStatus("Stopped", [TimeSpan]::FromSeconds(15))
    }
    Get-Process -Name "netd" -ErrorAction SilentlyContinue | Stop-Process -Force -ErrorAction SilentlyContinue
    Start-Sleep -Milliseconds 200
    & sc.exe delete $ServiceName | Out-Null
    if ($LASTEXITCODE -ne 0) { throw "sc.exe delete failed with exit code $LASTEXITCODE" }
    for ($i = 0; $i -lt 50; $i++) {
        if (-not (Get-Service -Name $ServiceName -ErrorAction SilentlyContinue)) { break }
        Start-Sleep -Milliseconds 200
    }
    if (Get-Service -Name $ServiceName -ErrorAction SilentlyContinue) {
        throw "$ServiceName remained registered after deletion timeout (DELETE_PENDING)"
    }
    Write-Host "Deleted service $ServiceName." -ForegroundColor Green
} else {
    Write-Host "Service $ServiceName is not installed." -ForegroundColor Yellow
}

if (-not $KeepInstallDir -and (Test-Path $InstallDir)) {
    Remove-Item -Path $InstallDir -Recurse -Force
    Write-Host "Removed $InstallDir." -ForegroundColor Green
}

if ($PurgeData) {
    $dataDir = "C:\ProgramData\Netd"
    if (Test-Path $dataDir) {
        Remove-Item -Path $dataDir -Recurse -Force
        Write-Host "Purged $dataDir." -ForegroundColor Yellow
    }
}
