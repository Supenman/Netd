#Requires -Version 5.1
<#
.SYNOPSIS
    Phase 3 Windows 11 verification helper for Netd pure-MIT forwarder,
    live TCP reachability, and optional CoreDriver/Sidecar in-place restart.
.EXAMPLE
    .\scripts\phase3\verify-phase3.ps1 -NetdExe .\target\x86_64-pc-windows-msvc\release\netd.exe -CliExe .\target\x86_64-pc-windows-msvc\release\netd-cli.exe
#>
[CmdletBinding()]
param(
    [string]$NetdExe = ".\target\x86_64-pc-windows-msvc\release\netd.exe",
    [string]$CliExe = ".\target\x86_64-pc-windows-msvc\release\netd-cli.exe",
    [string]$SidecarProcessName = "",
    [string]$ProbeHost = "1.1.1.1",
    [int]$ProbePort = 443,
    [switch]$StartConsole,
    [string]$ReportPath = ""
)

Set-StrictMode -Version Latest
$ErrorActionPreference = "Stop"

function Get-Diag {
    $prevEap = $ErrorActionPreference
    $ErrorActionPreference = "Continue"
    try {
        $out = & $CliExe diagnostics 2>&1
        $code = $LASTEXITCODE
    } finally {
        $ErrorActionPreference = $prevEap
    }
    if ($code -ne 0) { throw "netd-cli diagnostics failed: $out" }
    return (($out -join "`n") | ConvertFrom-Json)
}

$console = $null
try {
    if ($StartConsole) {
        if (Get-Process -Name netd -ErrorAction SilentlyContinue) {
            throw "Stop the existing Netd service or console before starting Phase 3 in console mode."
        }
        $console = Start-Process -FilePath $NetdExe -ArgumentList "--console" -PassThru -WindowStyle Hidden
        $deadline = (Get-Date).AddSeconds(10)
        $ready = $false
        while (-not $console.HasExited -and (Get-Date) -lt $deadline) {
            try {
                $ready = (Get-Diag).phase -eq "idle"
            } catch {}
            if ($ready) { break }
            Start-Sleep -Milliseconds 250
        }
        if (-not $ready -or $console.HasExited) { throw "Phase 3 console did not reach idle." }
        $phase = & $CliExe start
        if ($LASTEXITCODE -ne 0 -or $phase -ne "active") { throw "Phase 3 tunnel did not start." }
    }

    $before = Get-Diag
    if ($before.phase -ne "active") {
        throw "Start Netd before running Phase 3, or use -StartConsole."
    }
    $adapter = Get-NetAdapter -Name "Netd-*" -ErrorAction Stop | Select-Object -First 1
    $sameGuid = $null
    $restarted = $null

    if (-not [string]::IsNullOrWhiteSpace($SidecarProcessName)) {
        $daemon = @(if ($null -ne $console) { $console } else { Get-Process -Name netd })
        if ($daemon.Count -ne 1) { throw "Expected one Netd process for sidecar recovery verification." }
        $sidecarExe = [IO.Path]::GetFileNameWithoutExtension($SidecarProcessName) + ".exe"
        $children = @(Get-CimInstance Win32_Process -Filter "ParentProcessId = $($daemon[0].Id)" |
            Where-Object { $_.Name -eq $sidecarExe })
        if ($children.Count -ne 1) { throw "Expected one $sidecarExe child of the Netd process." }

        Stop-Process -Id $children[0].ProcessId -Force
        $deadline = (Get-Date).AddSeconds(15)
        do {
            Start-Sleep -Milliseconds 500
            $after = Get-Diag
            $restarted = ($after.phase -eq "active") -and ($after.sidecar_restarts -gt $before.sidecar_restarts)
        } until ($restarted -or (Get-Date) -ge $deadline)
        $adapterAfter = Get-NetAdapter -Name "Netd-*" -ErrorAction Stop | Select-Object -First 1
        $sameGuid = $adapterAfter.InterfaceGuid -eq $adapter.InterfaceGuid
    }

    $client = New-Object System.Net.Sockets.TcpClient
    $probeOk = $false
    $watch = [Diagnostics.Stopwatch]::StartNew()
    try {
        $request = $client.BeginConnect($ProbeHost, $ProbePort, $null, $null)
        if ($request.AsyncWaitHandle.WaitOne(3000, $false)) {
            $client.EndConnect($request)
            $probeOk = $true
        }
    } catch {
        Write-Warning $_.Exception.Message
    } finally {
        $watch.Stop()
        $client.Close()
    }

    $report = [pscustomobject]@{
        Engine = $before.engine
        StrictDnsEnabled = $before.strict_dns
        TcpProbePassed = $probeOk
        TcpProbeMs = $watch.ElapsedMilliseconds
        SidecarRestarted = $restarted
        AdapterPreserved = $sameGuid
        Passed = $probeOk -and ($restarted -ne $false) -and ($sameGuid -ne $false)
    }
    $report | Format-List
    if ($ReportPath) { $report | ConvertTo-Json | Set-Content -LiteralPath $ReportPath -Encoding UTF8 }
    if (-not $report.Passed) { throw "Phase 3 verification failed." }
} finally {
    if ($null -ne $console -and -not $console.HasExited) {
        try {
            & $CliExe stop | Out-Null
            if ($LASTEXITCODE -ne 0) { throw "Could not stop the Phase 3 test tunnel cleanly." }
        } finally {
            Stop-Process -Id $console.Id -Force -ErrorAction SilentlyContinue
        }
    }
}
