#Requires -Version 5.1
[CmdletBinding()]
param(
    [string]$Version = "26.11.9",
    [string]$DataDir = "C:\ProgramData\Netd"
)

Set-StrictMode -Version Latest
$ErrorActionPreference = "Stop"
$ProgressPreference = "SilentlyContinue"
[Net.ServicePointManager]::SecurityProtocol = [Net.SecurityProtocolType]::Tls12

$sidecarDir = Join-Path $DataDir "sidecars"
$wasRunning = $false
$svc = Get-Service -Name "NetdService" -ErrorAction SilentlyContinue
if ($svc -and $svc.Status -ne "Stopped") {
    $wasRunning = ($svc.Status -eq "Running")
    Stop-Service -Name "NetdService" -Force -ErrorAction SilentlyContinue
    try { $svc.WaitForStatus("Stopped", [TimeSpan]::FromSeconds(15)) } catch {}
}
New-Item -ItemType Directory -Path $sidecarDir -Force | Out-Null
& icacls.exe $DataDir /setowner "*S-1-5-32-544" /T /C | Out-Null
if ($LASTEXITCODE -ne 0) { throw "icacls /setowner failed on $DataDir ($LASTEXITCODE)" }
& icacls.exe $DataDir /inheritance:r /grant:r "*S-1-5-18:(OI)(CI)F" "*S-1-5-32-544:(OI)(CI)F" | Out-Null
if ($LASTEXITCODE -ne 0) { throw "icacls /grant failed on $DataDir ($LASTEXITCODE)" }

$url = "https://github.com/XTLS/Xray-core/releases/download/v$Version/Xray-windows-64.zip"
$tmp = Join-Path $env:TEMP ("netd-xray-" + [Guid]::NewGuid().ToString("N"))
New-Item -ItemType Directory -Path $tmp -Force | Out-Null

try {
    $zip = Join-Path $tmp "Xray-windows-64.zip"
    Write-Host "Downloading Xray-core v$Version (MPL-2.0) from $url..."
    $curl = Get-Command curl.exe -ErrorAction SilentlyContinue
    if ($curl) {
        & curl.exe -fsSL --proto =https --proto-redir =https --retry 2 --connect-timeout 15 --max-time 120 -o $zip -- $url
        if ($LASTEXITCODE -ne 0) {
            Invoke-WebRequest -Uri $url -OutFile $zip -UseBasicParsing
        }
    } else {
        Invoke-WebRequest -Uri $url -OutFile $zip -UseBasicParsing
    }
    Expand-Archive -Path $zip -DestinationPath $tmp -Force

    foreach ($file in @("xray.exe", "geoip.dat", "geosite.dat")) {
        $src = Join-Path $tmp $file
        if (Test-Path $src) {
            Copy-Item -Path $src -Destination (Join-Path $sidecarDir $file) -Force
        }
    }

    $xrayExe = Join-Path $sidecarDir "xray.exe"
    if (-not (Test-Path $xrayExe)) { throw "xray.exe missing in downloaded archive." }
    $sha256 = (Get-FileHash $xrayExe -Algorithm SHA256).Hash.ToLowerInvariant()

    $manifest = @{
        name                = "xray-core"
        version             = $Version
        license             = "MPL-2.0"
        executable_rel_path = "sidecars/xray.exe"
        sha256              = $sha256
    } | ConvertTo-Json -Depth 2

    $manifestPath = Join-Path $sidecarDir "xray.manifest.json"
    [IO.File]::WriteAllText($manifestPath, $manifest, [Text.UTF8Encoding]::new($false))
    Write-Host "Installed Xray-core v$Version (SHA-256: $sha256) and wrote $manifestPath"
} finally {
    Remove-Item -Path $tmp -Recurse -Force -ErrorAction SilentlyContinue
    if ($wasRunning) {
        Start-Service -Name "NetdService" -ErrorAction SilentlyContinue
    }
}
