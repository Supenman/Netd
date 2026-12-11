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
    $dgst = Join-Path $tmp "Xray-windows-64.zip.dgst"
    Write-Host "Downloading Xray-core v$Version (MPL-2.0) from $url..."
    $curl = Get-Command curl.exe -ErrorAction SilentlyContinue
    if ($curl) {
        & curl.exe -fsSL --tlsv1.2 --proto =https --proto-redir =https --retry 2 --connect-timeout 15 --max-time 120 -o $zip -- $url
        if ($LASTEXITCODE -ne 0) {
            Invoke-WebRequest -Uri $url -OutFile $zip -UseBasicParsing
        }
        & curl.exe -fsSL --tlsv1.2 --proto =https --proto-redir =https --retry 2 --connect-timeout 15 --max-time 60 -o $dgst -- "$url.dgst"
        if ($LASTEXITCODE -ne 0) {
            Invoke-WebRequest -Uri "$url.dgst" -OutFile $dgst -UseBasicParsing
        }
    } else {
        Invoke-WebRequest -Uri $url -OutFile $zip -UseBasicParsing
        Invoke-WebRequest -Uri "$url.dgst" -OutFile $dgst -UseBasicParsing
    }
    $dgstText = Get-Content $dgst -Raw
    $m = [regex]::Match($dgstText, '(?im)SHA2?-256\s*=\s*([0-9a-f]{64})')
    if (-not $m.Success) { throw "Failed to parse SHA256 from Xray-windows-64.zip.dgst" }
    $expectedZipSha = $m.Groups[1].Value.ToLowerInvariant()
    if ($Version -eq "26.11.9" -and $expectedZipSha -ne "1262522266337b824f07beb8e1375786b437683b3890105469088f8e17e0a69d") {
        throw "Pinned Xray v26.11.9 digest mismatch in .dgst: $expectedZipSha"
    }
    $actualZipSha = (Get-FileHash $zip -Algorithm SHA256).Hash.ToLowerInvariant()
    if ($actualZipSha -ne $expectedZipSha) {
        throw "Xray zip SHA-256 mismatch: expected $expectedZipSha, got $actualZipSha"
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
