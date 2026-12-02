#Requires -Version 5.1
<#
.SYNOPSIS
    Validate and atomically install netd.local.toml into C:\ProgramData\Netd.
.EXAMPLE
    .\scripts\service\apply-config.ps1 -ConfigFile .\my-netd.toml -NetdExe "C:\Program Files\Netd\netd.exe"
#>
[CmdletBinding()]
param(
    [Parameter(Mandatory = $true)]
    [string]$ConfigFile,
    [string]$NetdExe = "C:\Program Files\Netd\netd.exe",
    [string]$DataDir = "C:\ProgramData\Netd"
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

Write-Host "Validating configuration via netd --check-config..." -ForegroundColor Cyan
$out = & $NetdExe --check-config $resolved 2>&1
if ($LASTEXITCODE -ne 0) {
    throw "Configuration validation failed: $out"
}
Write-Host ($out -join "`n") -ForegroundColor Green

$dest = Join-Path $DataDir "netd.local.toml"
$tmp = "$dest.tmp"
Copy-Item -Path $resolved -Destination $tmp -Force
Move-Item -Path $tmp -Destination $dest -Force
Write-Host "Installed validated config to $dest" -ForegroundColor Green
