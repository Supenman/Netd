#Requires -Version 5.1
<#
.SYNOPSIS
    Records Phase 2 memory baseline across NetdService, Tauri desktop UI, and WebView2.
.EXAMPLE
    .\scripts\phase2\measure-memory.ps1 -Label "active-window-open" -OutputCsv .\phase2-memory.csv
#>
[CmdletBinding()]
param(
    [string]$Label = "snapshot",
    [string]$OutputCsv = ".\phase2-memory.csv"
)

Set-StrictMode -Version Latest
$ErrorActionPreference = "Stop"

$targets = @("netd", "netd-desktop", "netd-sysproxy", "msedgewebview2")
$rows = New-Object System.Collections.Generic.List[object]

foreach ($name in $targets) {
    $procs = @(Get-Process -Name $name -ErrorAction SilentlyContinue)
    if ($procs.Count -eq 0) {
        $wsMb = 0.0
        $privMb = 0.0
        $handles = 0
    } else {
        $wsSum = ($procs | Measure-Object -Property WorkingSet64 -Sum).Sum
        $privSum = ($procs | Measure-Object -Property PrivateMemorySize64 -Sum).Sum
        $handleSum = ($procs | Measure-Object -Property HandleCount -Sum).Sum
        $wsMb = [math]::Round(($wsSum) / 1MB, 2)
        $privMb = [math]::Round(($privSum) / 1MB, 2)
        $handles = [int]$handleSum
    }
    $rows.Add([pscustomobject]@{
        Timestamp    = (Get-Date).ToString("o")
        Label        = $Label
        ProcessName  = $name
        Count        = $procs.Count
        WorkingSetMb = $wsMb
        PrivateMb    = $privMb
        Handles      = $handles
    })
}

$rows | Export-Csv -Path $OutputCsv -NoTypeInformation -Append
$rows | Format-Table -AutoSize
Write-Host "Appended Phase 2 memory baseline to $OutputCsv" -ForegroundColor Green
