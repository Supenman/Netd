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
Get-Process -Name "netd" -ErrorAction SilentlyContinue | Stop-Process -Force -ErrorAction SilentlyContinue
Start-Sleep -Milliseconds 300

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
$recreate = $false
if ($existing) {
    $wmiSvc = Get-CimInstance -ClassName Win32_Service -Filter "Name='$ServiceName'" -ErrorAction SilentlyContinue
    if ($wmiSvc) {
        $chg = Invoke-CimMethod -InputObject $wmiSvc -MethodName Change -Arguments @{
            PathName = $quotedBinPath
            StartMode = "Automatic"
            DisplayName = "Netd Tunnel Service"
            StartName = "LocalSystem"
            StartPassword = ""
        }
        if (-not $chg -or $chg.ReturnValue -ne 0) {
            $recreate = $true
        }
    } else {
        $recreate = $true
    }
} else {
    $recreate = $true
}
if ($recreate) {
    if (Get-Service -Name $ServiceName -ErrorAction SilentlyContinue) {
        & sc.exe delete $ServiceName | Out-Null
        for ($i = 0; $i -lt 25; $i++) {
            if (-not (Get-Service -Name $ServiceName -ErrorAction SilentlyContinue)) { break }
            Start-Sleep -Milliseconds 200
        }
    }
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
if (Test-Path -LiteralPath $srcSidecars) {
    Get-ChildItem -LiteralPath $srcSidecars | Copy-Item -Destination $dataSidecars -Recurse -Force
}
# Locale-independent owner + protected private DACL (SYSTEM + Administrators only;
# icacls with numeric SIDs auto-enables SeTakeOwnershipPrivilege/SeRestorePrivilege
# and works identically on Chinese/English Windows without takeown /D Y or Set-Acl 1307 errors).
& icacls.exe $dataDir /setowner "*S-1-5-32-544" /T /C | Out-Null
if ($LASTEXITCODE -ne 0) {
    throw "icacls /setowner failed on $dataDir (exit code $LASTEXITCODE)"
}
& icacls.exe $dataDir /inheritance:r /grant:r "*S-1-5-18:(OI)(CI)F" "*S-1-5-32-544:(OI)(CI)F" | Out-Null
if ($LASTEXITCODE -ne 0) {
    throw "icacls /grant failed on $dataDir (exit code $LASTEXITCODE)"
}
Get-ChildItem -LiteralPath $dataDir -Force -ErrorAction SilentlyContinue | ForEach-Object {
    & icacls.exe $_.FullName /reset /T /C | Out-Null
}
$wintunPath = Join-Path $dataDir "wintun.dll"
$configPath = Join-Path $dataDir "netd.local.toml"
if (-not (Test-Path $wintunPath) -or -not (Test-Path $configPath)) {
    Write-Host "Reminder: place official Wintun 0.14.1 amd64 wintun.dll and netd.local.toml in $dataDir before starting the tunnel." -ForegroundColor Yellow
}

if ($StartNow) {
    $errFile = Join-Path $dataDir "service-error.log"
    Remove-Item -LiteralPath $errFile -Force -ErrorAction SilentlyContinue
    try {
        Start-Service -Name $ServiceName
        (Get-Service -Name $ServiceName).WaitForStatus("Running", [TimeSpan]::FromSeconds(15))
    } catch {
        $msg = $_.Exception.Message
        if ($_.Exception.InnerException -and $_.Exception.InnerException.Message) {
            $msg += " | $($_.Exception.InnerException.Message)"
        }
        if (Test-Path -LiteralPath $errFile) {
            $detail = (Get-Content -LiteralPath $errFile -Raw -ErrorAction SilentlyContinue)
            if ($detail -and $detail.Trim()) {
                $msg += " | daemon: $($detail.Trim())"
            }
        }
        $service = Get-CimInstance -ClassName Win32_Service -Filter "Name='$ServiceName'" -ErrorAction SilentlyContinue
        if ($service) {
            $msg += " | State=$($service.State), ExitCode=$($service.ExitCode), Specific=$($service.ServiceSpecificExitCode), Path=$($service.PathName)"
        }
        $startTime = (Get-Date).AddMinutes(-2)
        $daemonEvent = Get-WinEvent -FilterHashtable @{ LogName = "Application"; StartTime = $startTime } -ErrorAction SilentlyContinue |
            Where-Object ProviderName -eq $ServiceName | Select-Object -First 1
        if ($daemonEvent) {
            $detail = ($daemonEvent.Properties | ForEach-Object { $_.Value }) -join " "
            if ($detail) { $msg += " | Event $($daemonEvent.Id): " + ($detail -replace '[\r\n]+', ' ').Trim() }
        }
        $scmEvent = Get-WinEvent -FilterHashtable @{ LogName = "System"; StartTime = $startTime } -ErrorAction SilentlyContinue |
            Where-Object { $_.ProviderName -eq "Service Control Manager" -and $_.Message -like "*Netd Tunnel Service*" } | Select-Object -First 1
        if ($scmEvent -and $scmEvent.Message) {
            $msg += " | Event $($scmEvent.Id): " + ($scmEvent.Message -replace '[\r\n]+', ' ').Trim()
        }
        throw $msg
    }
    Write-Host "$ServiceName is running. Normal users can now control it via `"$InstallDir\netd-cli.exe`" status|start|stop|recover." -ForegroundColor Green
} else {
    Write-Host "$ServiceName installed at $InstallDir. Start it with: Start-Service $ServiceName" -ForegroundColor Green
}
