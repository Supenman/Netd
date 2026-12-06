#Requires -Version 5.1
<#
.SYNOPSIS
    Netd Phase 1 Windows 11 x64 acceptance and fault-injection test harness.
.DESCRIPTION
    Validates the four Phase 1 hard acceptance criteria:
      1. ForceKill   : taskkill /F auto-recovery without manual cleanup
      2. PrepCrash   : Interrupted Preparing journal recovery on startup
      3. Cycles      : Idle memory baseline (< 25 MB) + 50 start/stop cycles leak check
      4. Soak        : 30-minute soak sampling (RSS, handles, threads, adapters)
      5. NetworkWatch: Assisted monitor for 3s upstream recovery and NIC-switch bypass refresh
.EXAMPLE
    .\scripts\phase1-acceptance\verify-phase1.ps1 -Mode All -NetdExe .\target\release\netd.exe -CliExe .\target\release\netd-cli.exe
#>
[CmdletBinding()]
param(
    [ValidateSet("All", "ForceKill", "PrepCrash", "Cycles", "Soak", "NetworkWatch")]
    [string]$Mode = "All",
    [string]$NetdExe = ".\target\release\netd.exe",
    [string]$CliExe = ".\target\release\netd-cli.exe",
    [string]$DataDir = "C:\ProgramData\Netd",
    [int]$Cycles = 50,
    [ValidateRange(1, 1440)]
    [int]$SoakMinutes = 30,
    [double]$MaxIdleRssMb = 25.0,
    [string]$ProbeHost = "1.1.1.1",
    [int]$ProbePort = 443,
    [string]$OutputDir = ".\phase1-report"
)

Set-StrictMode -Version Latest
$ErrorActionPreference = "Stop"

function Assert-Admin {
    $identity = [Security.Principal.WindowsIdentity]::GetCurrent()
    $principal = New-Object Security.Principal.WindowsPrincipal($identity)
    if (-not $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
        throw "Run this script from an elevated (Administrator) PowerShell terminal."
    }
}

function Get-Diagnostics {
    $res = Invoke-Cli "diagnostics"
    if ($res.ExitCode -ne 0) {
        throw "diagnostics command failed: $($res.Output)"
    }
    return ($res.Output | ConvertFrom-Json)
}

function Invoke-Cli([string]$Command) {
    $prev = $ErrorActionPreference
    $ErrorActionPreference = "Continue"
    try {
        $out = & $CliExe $Command 2>&1
        $code = $LASTEXITCODE
    } finally {
        $ErrorActionPreference = $prev
    }
    return [pscustomobject]@{
        ExitCode = $code
        Output   = (($out | ForEach-Object { $_.ToString() }) -join "`n").Trim()
    }
}

function Wait-NetdReady($Process, [int]$TimeoutSec = 10) {
    $deadline = (Get-Date).AddSeconds($TimeoutSec)
    while ((Get-Date) -lt $deadline) {
        if ($Process.HasExited) {
            throw "The test Netd console exited before IPC was ready."
        }
        $res = Invoke-Cli "status"
        if ($res.ExitCode -eq 0 -and -not $Process.HasExited) {
            return $res.Output
        }
        Start-Sleep -Milliseconds 250
    }
    throw "Timed out waiting for netd IPC readiness."
}

function Start-NetdConsole {
    $proc = Start-Process -FilePath $NetdExe -ArgumentList "--console" -PassThru -WindowStyle Hidden
    try {
        $phase = Wait-NetdReady -Process $proc -TimeoutSec 10
        return [pscustomobject]@{ Process = $proc; InitialPhase = $phase }
    } catch {
        if (-not $proc.HasExited) { Stop-Process -Id $proc.Id -Force -ErrorAction SilentlyContinue }
        throw
    }
}

function Stop-NetdGraceful($Proc) {
    if ($null -eq $Proc -or $Proc.HasExited) { return }
    $null = Invoke-Cli "stop"
    Stop-Process -Id $Proc.Id -Force -ErrorAction SilentlyContinue
    Start-Sleep -Milliseconds 300
}

function Get-NetdAdapterCount {
    return [int](Get-NetAdapter -Name "Netd-*" -ErrorAction SilentlyContinue | Measure-Object).Count
}

function Get-ProcessMetrics([int]$ProcessId) {
    $p = Get-Process -Id $ProcessId -ErrorAction Stop
    [pscustomobject]@{
        Timestamp    = (Get-Date).ToString("o")
        WorkingSetMb = [math]::Round($p.WorkingSet64 / 1MB, 2)
        PrivateMb    = [math]::Round($p.PrivateMemorySize64 / 1MB, 2)
        Handles      = $p.HandleCount
        Threads      = $p.Threads.Count
        Adapters     = (Get-NetdAdapterCount)
    }
}

function Test-TcpProbe([string]$HostAddr, [int]$Port, [int]$TimeoutMs = 3000) {
    $sw = [System.Diagnostics.Stopwatch]::StartNew()
    $client = New-Object System.Net.Sockets.TcpClient
    try {
        $iar = $client.BeginConnect($HostAddr, $Port, $null, $null)
        if (-not $iar.AsyncWaitHandle.WaitOne($TimeoutMs, $false)) {
            return [pscustomobject]@{ Ok = $false; ElapsedMs = $sw.ElapsedMilliseconds }
        }
        $client.EndConnect($iar)
        return [pscustomobject]@{ Ok = $true; ElapsedMs = $sw.ElapsedMilliseconds }
    } catch {
        return [pscustomobject]@{ Ok = $false; ElapsedMs = $sw.ElapsedMilliseconds }
    } finally {
        $client.Close()
    }
}

function Test-ForceKillRecovery {
    Write-Host "`n[1/4] ForceKill recovery test (taskkill /F)..." -ForegroundColor Cyan
    $journalPath = Join-Path $DataDir "journal.json"
    $effectiveHost = $ProbeHost
    $effectivePort = $ProbePort
    $baselineProbe = Test-TcpProbe -HostAddr $effectiveHost -Port $effectivePort -TimeoutMs 2500
    if (-not $baselineProbe.Ok) {
        Write-Host "  Note: baseline TCP probe to ${effectiveHost}:${effectivePort} is unreachable on this network; checking 223.5.5.5:443..." -ForegroundColor Yellow
        $fallback = Test-TcpProbe -HostAddr "223.5.5.5" -Port 443 -TimeoutMs 2500
        if ($fallback.Ok) {
            $effectiveHost = "223.5.5.5"
            $effectivePort = 443
        }
    }
    $inst = Start-NetdConsole
    try {
        $startRes = Invoke-Cli "start"
        if ($startRes.ExitCode -ne 0 -or $startRes.Output -ne "active") {
            throw "Failed to start tunnel: $($startRes.Output)"
        }
        $activeAdapters = (Get-NetdAdapterCount)
        if ($activeAdapters -lt 1) {
            throw "Expected active Netd-* Wintun adapter after start."
        }

        & taskkill.exe /F /PID $inst.Process.Id | Out-Null
        Start-Sleep -Seconds 2

        $leftoverAdapters = (Get-NetdAdapterCount)
        $probeAfterKill = Test-TcpProbe -HostAddr $effectiveHost -Port $effectivePort -TimeoutMs 3000

        # Restart netd to verify journal self-healing back to idle.
        $restarted = Start-NetdConsole
        try {
            $diagAfterRestart = Get-Diagnostics
            $statusAfterRestart = Invoke-Cli "status"
            $journalRemaining = Test-Path $journalPath
        } finally {
            Stop-NetdGraceful $restarted.Process
        }

        $passed = ($leftoverAdapters -eq 0) -and $probeAfterKill.Ok -and ($statusAfterRestart.Output -eq "idle") -and ($diagAfterRestart.pending_journal_changes -eq 0) -and (-not $journalRemaining)
        return [pscustomobject]@{
            Test              = "ForceKill"
            Passed            = $passed
            LeftoverAdapters  = $leftoverAdapters
            PostKillProbeOk   = $probeAfterKill.Ok
            PostKillProbeMs   = $probeAfterKill.ElapsedMs
            RestartPhase      = $statusAfterRestart.Output
            JournalRemaining  = $journalRemaining
        }
    } finally {
        if (-not $inst.Process.HasExited) {
            Stop-NetdGraceful $inst.Process
        }
    }
}

function Test-PreparingCrashRecovery {
    Write-Host "`n[2/4] Preparing-phase crash recovery test..." -ForegroundColor Cyan
    $journalPath = Join-Path $DataDir "journal.json"
    if (Test-Path $journalPath) {
        throw "Existing journal.json found at $journalPath; recover before running PrepCrash test."
    }

    $defaultRoute = Get-NetRoute -DestinationPrefix "0.0.0.0/0" -ErrorAction Stop |
        Sort-Object -Property RouteMetric, InterfaceMetric |
        Select-Object -First 1
    $adapter = Get-NetAdapter -InterfaceIndex $defaultRoute.InterfaceIndex -ErrorAction Stop
    $guidHex = ($adapter.InterfaceGuid -replace '[{}-]', '').ToLowerInvariant()
    $testIp = "198.51.100.254"
    $gateway = $defaultRoute.NextHop

    New-NetRoute -DestinationPrefix "$testIp/32" -InterfaceIndex $defaultRoute.InterfaceIndex -NextHop $gateway -RouteMetric 0 -PolicyStore ActiveStore -ErrorAction Stop | Out-Null
    try {
        $routeKeyJson = (@{
            interface   = $guidHex
            destination = $testIp
            prefix      = 32
            gateway     = $gateway
        } | ConvertTo-Json -Compress)

        $journalJson = (@{
            phase   = "preparing"
            changes = @(
                @{
                    kind           = "route"
                    resource_id    = $routeKeyJson
                    old_value      = $null
                    expected_value = 0
                }
            )
        } | ConvertTo-Json -Depth 4)

        [IO.File]::WriteAllText($journalPath, $journalJson, [Text.UTF8Encoding]::new($false))

        $inst = Start-NetdConsole
        try {
            $status = Invoke-Cli "status"
        } finally {
            Stop-NetdGraceful $inst.Process
        }

        $routeStillExists = $null -ne (Get-NetRoute -DestinationPrefix "$testIp/32" -ErrorAction SilentlyContinue)
        $journalStillExists = Test-Path $journalPath
        $passed = (-not $routeStillExists) -and (-not $journalStillExists) -and ($status.Output -eq "idle")
        return [pscustomobject]@{
            Test               = "PrepCrash"
            Passed             = $passed
            TestRouteCleaned   = (-not $routeStillExists)
            JournalCleaned     = (-not $journalStillExists)
            PostRecoveryPhase  = $status.Output
        }
    } finally {
        Remove-NetRoute -DestinationPrefix "$testIp/32" -Confirm:$false -ErrorAction SilentlyContinue
    }
}

function Test-CyclesAndBaseline {
    Write-Host "`n[3/4] Idle RSS baseline (< $MaxIdleRssMb MB) + $Cycles start/stop cycles..." -ForegroundColor Cyan
    $inst = Start-NetdConsole
    $samples = New-Object System.Collections.Generic.List[object]
    try {
        Start-Sleep -Seconds 2
        $coldIdle = Get-ProcessMetrics -ProcessId $inst.Process.Id
        $samples.Add([pscustomobject]@{ Stage = "cold-idle"; Metrics = $coldIdle })

        # One warmup cycle initializes Wintun DLL, WinSock, and OS thread pools
        # so leak deltas measure steady-state cycles rather than one-time init.
        $ws = Invoke-Cli "start"
        if ($ws.ExitCode -ne 0 -or $ws.Output -ne "active") {
            throw "Warmup start failed: $($ws.Output)"
        }
        $wt = Invoke-Cli "stop"
        if ($wt.ExitCode -ne 0 -or $wt.Output -ne "idle") {
            throw "Warmup stop failed: $($wt.Output)"
        }
        Start-Sleep -Seconds 1
        $warmIdle = Get-ProcessMetrics -ProcessId $inst.Process.Id
        $samples.Add([pscustomobject]@{ Stage = "warm-idle"; Metrics = $warmIdle })
        Write-Host ("  Warmup done: ColdWS={0} MB (Handles={1}) -> WarmWS={2} MB (Handles={3})" -f $coldIdle.WorkingSetMb, $coldIdle.Handles, $warmIdle.WorkingSetMb, $warmIdle.Handles)

        for ($i = 1; $i -le $Cycles; $i++) {
            $s = Invoke-Cli "start"
            if ($s.ExitCode -ne 0 -or $s.Output -ne "active") {
                throw "Cycle $i start failed: $($s.Output)"
            }
            $t = Invoke-Cli "stop"
            if ($t.ExitCode -ne 0 -or $t.Output -ne "idle") {
                throw "Cycle $i stop failed: $($t.Output)"
            }
            if ($i % 10 -eq 0 -or $i -eq $Cycles) {
                $m = Get-ProcessMetrics -ProcessId $inst.Process.Id
                $samples.Add([pscustomobject]@{ Stage = "cycle-$i"; Metrics = $m })
                Write-Host ("  Cycle {0}/{1}: WS={2} MB, Handles={3}, Threads={4}, Adapters={5}" -f $i, $Cycles, $m.WorkingSetMb, $m.Handles, $m.Threads, $m.Adapters)
            }
        }

        Start-Sleep -Seconds 2
        $after = Get-ProcessMetrics -ProcessId $inst.Process.Id
        $samples.Add([pscustomobject]@{ Stage = "end-idle"; Metrics = $after })
        $rssDelta = [math]::Round($after.WorkingSetMb - $warmIdle.WorkingSetMb, 2)
        $handleDelta = $after.Handles - $warmIdle.Handles
        $passed = ($coldIdle.WorkingSetMb -lt $MaxIdleRssMb) -and ($after.WorkingSetMb -lt $MaxIdleRssMb) -and ($after.Adapters -eq 0) -and ($handleDelta -le 20)
        return [pscustomobject]@{
            Test                 = "CyclesAndBaseline"
            Passed               = $passed
            Cycles               = $Cycles
            ColdIdleWorkingSetMb = $coldIdle.WorkingSetMb
            WarmIdleWorkingSetMb = $warmIdle.WorkingSetMb
            EndWorkingSetMb      = $after.WorkingSetMb
            WarmToEndWsDeltaMb   = $rssDelta
            ColdIdleHandles      = $coldIdle.Handles
            WarmIdleHandles      = $warmIdle.Handles
            EndHandles           = $after.Handles
            WarmToEndHandleDelta = $handleDelta
            LeftoverAdapters     = $after.Adapters
            Samples              = $samples
        }
    } finally {
        Stop-NetdGraceful $inst.Process
    }
}

function Test-Soak {
    Write-Host "`n[4/4] Soak monitoring ($SoakMinutes min)..." -ForegroundColor Cyan
    New-Item -ItemType Directory -Path $OutputDir -Force | Out-Null
    $csvPath = Join-Path $OutputDir "soak-samples.csv"
    Remove-Item -LiteralPath $csvPath -ErrorAction SilentlyContinue
    $inst = Start-NetdConsole
    try {
        $s = Invoke-Cli "start"
        if ($s.ExitCode -ne 0 -or $s.Output -ne "active") {
            throw "Failed to start tunnel for soak: $($s.Output)"
        }
        $rows = New-Object System.Collections.Generic.List[object]
        $endTime = (Get-Date).AddMinutes($SoakMinutes)
        while ((Get-Date) -lt $endTime) {
            if ($inst.Process.HasExited) {
                throw "netd exited unexpectedly during soak test."
            }
            $m = Get-ProcessMetrics -ProcessId $inst.Process.Id
            $probe = Test-TcpProbe -HostAddr $ProbeHost -Port $ProbePort -TimeoutMs 3000
            $row = [pscustomobject]@{
                Timestamp    = $m.Timestamp
                WorkingSetMb = $m.WorkingSetMb
                PrivateMb    = $m.PrivateMb
                Handles      = $m.Handles
                Threads      = $m.Threads
                Adapters     = $m.Adapters
                ProbeOk      = $probe.Ok
                ProbeMs      = $probe.ElapsedMs
            }
            $rows.Add($row)
            $row | Export-Csv -Path $csvPath -NoTypeInformation -Append
            Write-Host ("  [{0}] WS={1}MB Handles={2} Threads={3} ProbeOk={4} ({5}ms)" -f $row.Timestamp, $row.WorkingSetMb, $row.Handles, $row.Threads, $row.ProbeOk, $row.ProbeMs)
            Start-Sleep -Seconds 60
        }
        $first = $rows[0]
        $last = $rows[$rows.Count - 1]
        $failedProbes = @($rows | Where-Object { -not $_.ProbeOk }).Count
        $passed = (-not $inst.Process.HasExited) -and (($last.Handles - $first.Handles) -le 30) -and ($failedProbes -eq 0)
        return [pscustomobject]@{
            Test        = "Soak"
            Passed      = $passed
            Minutes     = $SoakMinutes
            StartWsMb   = $first.WorkingSetMb
            EndWsMb     = $last.WorkingSetMb
            StartHandles = $first.Handles
            EndHandles  = $last.Handles
            CsvPath     = $csvPath
        }
    } finally {
        Stop-NetdGraceful $inst.Process
    }
}

function Watch-NetworkSwitch {
    Write-Host "`n[Assisted] Upstream 3s recovery & NIC-switch bypass watcher (Ctrl+C to stop)..." -ForegroundColor Cyan
    Write-Host "Disconnect/reconnect upstream SOCKS5 or switch Ethernet/Wi-Fi now." -ForegroundColor Yellow
    while ($true) {
        $diag = Get-Diagnostics
        $probe = Test-TcpProbe -HostAddr $ProbeHost -Port $ProbePort -TimeoutMs 3000
        $ts = (Get-Date).ToString("HH:mm:ss.fff")
        $errText = if ($diag.last_error) { " last_error='$($diag.last_error)'" } else { "" }
        Write-Host ("[{0}] phase={1} uptime={2}s bypasses={3} journal={4} probe_ok={5} latency={6}ms{7}" -f $ts, $diag.phase, $diag.uptime_secs, $diag.bypass_routes, $diag.pending_journal_changes, $probe.Ok, $probe.ElapsedMs, $errText)
        Start-Sleep -Milliseconds 500
    }
}

Assert-Admin
if ($Mode -ne "NetworkWatch" -and (Get-Process -Name netd -ErrorAction SilentlyContinue)) {
    throw "Stop the existing Netd service or console before running fault injection."
}
New-Item -ItemType Directory -Path $OutputDir -Force | Out-Null

$results = New-Object System.Collections.Generic.List[object]
switch ($Mode) {
    "ForceKill"    { $results.Add((Test-ForceKillRecovery)) }
    "PrepCrash"    { $results.Add((Test-PreparingCrashRecovery)) }
    "Cycles"       { $results.Add((Test-CyclesAndBaseline)) }
    "Soak"         { $results.Add((Test-Soak)) }
    "NetworkWatch" { Watch-NetworkSwitch; return }
    "All" {
        $results.Add((Test-ForceKillRecovery))
        $results.Add((Test-PreparingCrashRecovery))
        $results.Add((Test-CyclesAndBaseline))
        $results.Add((Test-Soak))
    }
}

$summaryPath = Join-Path $OutputDir "phase1-summary.json"
$results | ConvertTo-Json -Depth 4 | Set-Content -Path $summaryPath -Encoding UTF8
Write-Host "`n=== Phase 1 Acceptance Summary ===" -ForegroundColor Green
$results | Format-Table -AutoSize
Write-Host "Saved JSON report to $summaryPath"

$failed = @($results | Where-Object { -not $_.Passed })
if ($failed.Count -gt 0) {
    throw ("Phase 1 acceptance failed: " + ($failed.Test -join ", "))
}
