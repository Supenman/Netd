#Requires -Version 5.1
<#
.SYNOPSIS
    Install and register NetdService as a Windows LocalSystem service.
.DESCRIPTION
    Copies netd.exe and netd-cli.exe into a protected program directory
    (default: C:\Program Files\Netd) so LocalSystem never executes from a
    user-writable build folder, then registers NetdService with automatic
    crash recovery.
.EXAMPLE
    .\scripts\service\install-service.ps1 -SourceDir .\target\release
#>
[CmdletBinding()]
param(
    [string]$SourceDir = ".\target\release",
    [string]$InstallDir = "C:\Program Files\Netd",
    [string]$ServiceName = "NetdService",
    [switch]$StartNow
)

Set-StrictMode -Version Latest
$ErrorActionPreference = "Stop"

$identity = [Security.Principal.WindowsIdentity]::GetCurrent()
$principal = New-Object Security.Principal.WindowsPrincipal($identity)
if (-not $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
    throw "Run install-service.ps1 from an elevated (Administrator) PowerShell terminal."
}

$srcDaemon = Join-Path $SourceDir "netd.exe"
$srcCli = Join-Path $SourceDir "netd-cli.exe"
if (-not (Test-Path $srcDaemon)) { throw "Missing $srcDaemon. Build release binaries first." }
if (-not (Test-Path $srcCli))    { throw "Missing $srcCli. Build release binaries first." }

$existing = Get-Service -Name $ServiceName -ErrorAction SilentlyContinue
if ($existing -and $existing.Status -ne "Stopped") {
    Write-Host "Stopping existing $ServiceName..." -ForegroundColor Yellow
    Stop-Service -Name $ServiceName -Force
    $existing.WaitForStatus("Stopped", [TimeSpan]::FromSeconds(15))
}

New-Item -ItemType Directory -Path $InstallDir -Force | Out-Null
$dstDaemon = Join-Path $InstallDir "netd.exe"
$dstCli    = Join-Path $InstallDir "netd-cli.exe"
if ([IO.Path]::GetFullPath($srcDaemon) -ine [IO.Path]::GetFullPath($dstDaemon)) {
    Copy-Item -Path $srcDaemon -Destination $dstDaemon -Force
}
if ([IO.Path]::GetFullPath($srcCli) -ine [IO.Path]::GetFullPath($dstCli)) {
    Copy-Item -Path $srcCli -Destination $dstCli -Force
}

$quotedBinPath = "`"$(Join-Path $InstallDir 'netd.exe')`""
if ($existing) {
    $wmiSvc = Get-CimInstance -ClassName Win32_Service -Filter "Name='$ServiceName'" -ErrorAction SilentlyContinue
    if ($wmiSvc) {
        Invoke-CimMethod -InputObject $wmiSvc -MethodName Change -Arguments @{
            PathName = $quotedBinPath
            StartMode = "Automatic"
            DisplayName = "Netd Tunnel Service"
        } | Out-Null
    } else {
        Set-ItemProperty -Path "HKLM:\SYSTEM\CurrentControlSet\Services\$ServiceName" -Name ImagePath -Value $quotedBinPath
        Set-Service -Name $ServiceName -DisplayName "Netd Tunnel Service" -StartupType Automatic
    }
} else {
    New-Service -Name $ServiceName -BinaryPathName $quotedBinPath -DisplayName "Netd Tunnel Service" -StartupType Automatic | Out-Null
}

& sc.exe description $ServiceName "Headless Windows TUN proxy daemon with journaled network recovery." | Out-Null
# Full 3-tier automatic crash recovery (3s -> 5s -> 10s, reset counter every 24h, trigger on non-zero exit)
& sc.exe failure $ServiceName reset= 86400 actions= restart/3000/restart/5000/restart/10000 | Out-Null
& sc.exe failureflag $ServiceName 1 | Out-Null

$dataDir = "C:\ProgramData\Netd"
$dataSidecars = Join-Path $dataDir "sidecars"
New-Item -ItemType Directory -Path $dataSidecars -Force | Out-Null
$srcWintun = Join-Path $SourceDir "wintun.dll"
if (Test-Path $srcWintun) {
    Copy-Item -LiteralPath $srcWintun -Destination (Join-Path $dataDir "wintun.dll") -Force
}
$srcSidecars = Join-Path $SourceDir "sidecars"
if (Test-Path $srcSidecars) {
    Copy-Item -Path (Join-Path $srcSidecars "*") -Destination $dataSidecars -Recurse -Force
}
# Locale-independent owner + protected private DACL (SYSTEM + Administrators only; never relies on takeown /D Y)
$sidSystem = New-Object System.Security.Principal.SecurityIdentifier("S-1-5-18")
$sidAdmins = New-Object System.Security.Principal.SecurityIdentifier("S-1-5-32-544")
$acl = New-Object System.Security.AccessControl.DirectorySecurity
$acl.SetOwner($sidAdmins)
$acl.SetAccessRuleProtection($true, $false)
$inherit = [System.Security.AccessControl.InheritanceFlags]::ContainerInherit -bor [System.Security.AccessControl.InheritanceFlags]::ObjectInherit
$prop = [System.Security.AccessControl.PropagationFlags]::None
$acl.AddAccessRule((New-Object System.Security.AccessControl.FileSystemAccessRule($sidSystem, [System.Security.AccessControl.FileSystemRights]::FullControl, $inherit, $prop, [System.Security.AccessControl.AccessControlType]::Allow)))
$acl.AddAccessRule((New-Object System.Security.AccessControl.FileSystemAccessRule($sidAdmins, [System.Security.AccessControl.FileSystemRights]::FullControl, $inherit, $prop, [System.Security.AccessControl.AccessControlType]::Allow)))
Set-Acl -LiteralPath $dataDir -AclObject $acl
$wintunPath = Join-Path $dataDir "wintun.dll"
$configPath = Join-Path $dataDir "netd.local.toml"
if (-not (Test-Path $wintunPath) -or -not (Test-Path $configPath)) {
    Write-Host "Reminder: place official Wintun 0.14.1 amd64 wintun.dll and netd.local.toml in $dataDir before starting the tunnel." -ForegroundColor Yellow
}

if ($StartNow) {
    Start-Service -Name $ServiceName
    (Get-Service -Name $ServiceName).WaitForStatus("Running", [TimeSpan]::FromSeconds(15))
    Write-Host "$ServiceName is running. Normal users can now control it via `"$InstallDir\netd-cli.exe`" status|start|stop|recover." -ForegroundColor Green
} else {
    Write-Host "$ServiceName installed at $InstallDir. Start it with: Start-Service $ServiceName" -ForegroundColor Green
}
