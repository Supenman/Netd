#Requires -Version 5.1
<#
.SYNOPSIS
    On-demand installer for the optional sing-box full-protocol extension sidecar (GPL-3.0).
    Not bundled in Netd's MIT installer; downloaded or imported strictly at the user's request.
#>
[CmdletBinding()]
param(
    [string]$Version = "1.14.7",
    [string]$DataDir = "C:\ProgramData\Netd",
    [string]$LocalExePath = "",
    [string]$ProxyUrl = "",
    [string]$RuleSetDir = ""
)

Set-StrictMode -Version Latest
$ErrorActionPreference = "Stop"
$ProgressPreference = "SilentlyContinue"
[Net.ServicePointManager]::SecurityProtocol = [Net.SecurityProtocolType]::Tls12

function Test-SrsFile([string]$Path) {
    if (-not (Test-Path -LiteralPath $Path -PathType Leaf)) { return $false }
    $stream = [IO.File]::OpenRead((Resolve-Path -LiteralPath $Path).ProviderPath)
    try {
        return ($stream.ReadByte() -eq 83 -and $stream.ReadByte() -eq 82 -and
                $stream.ReadByte() -eq 83 -and $stream.ReadByte() -gt 0)
    } finally {
        $stream.Dispose()
    }
}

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

$dstExe = Join-Path $sidecarDir "sing-box.exe"
$tmp = Join-Path $env:TEMP ("netd-singbox-" + [Guid]::NewGuid().ToString("N"))
New-Item -ItemType Directory -Path $tmp -Force | Out-Null

try {
    if ($LocalExePath -and (Test-Path -LiteralPath $LocalExePath -PathType Leaf)) {
        Write-Host "Installing sing-box from local binary: $LocalExePath"
        Copy-Item -LiteralPath $LocalExePath -Destination $dstExe -Force
    } else {
        $url = "https://github.com/SagerNet/sing-box/releases/download/v$Version/sing-box-$Version-windows-amd64.zip"
        $zip = Join-Path $tmp "sing-box.zip"
        Write-Host "Downloading optional sing-box v$Version (GPL-3.0) from $url..."
        $iwrParams = @{ Uri = $url; OutFile = $zip; UseBasicParsing = $true }
        if ($ProxyUrl) { $iwrParams["Proxy"] = $ProxyUrl }
        $curl = Get-Command curl.exe -ErrorAction SilentlyContinue
        if ($curl) {
            $curlArgs = @("-fsSL", "--proto", "=https", "--proto-redir", "=https", "--retry", "2", "--connect-timeout", "15", "--max-time", "120")
            if ($ProxyUrl) {
                $curlArgs += @("-x", $ProxyUrl)
            }
            $curlArgs += @("-o", $zip, "--", $url)
            & curl.exe @curlArgs
            if ($LASTEXITCODE -ne 0) {
                Invoke-WebRequest @iwrParams
            }
        } else {
            Invoke-WebRequest @iwrParams
        }
        if ($Version -eq "1.14.7") {
            $expectedZipSha256 = "61b1041bf371c8c275fca15987419110a1a4f4fae3221d89b40c6b4b84cb9924"
            $actualZipSha256 = (Get-FileHash -LiteralPath $zip -Algorithm SHA256).Hash.ToLowerInvariant()
            if ($actualZipSha256 -ne $expectedZipSha256) {
                throw "sing-box v$Version archive SHA-256 mismatch: expected $expectedZipSha256, got $actualZipSha256"
            }
        }
        Expand-Archive -Path $zip -DestinationPath $tmp -Force
        $found = Get-ChildItem -Path $tmp -Filter "sing-box.exe" -Recurse | Select-Object -First 1
        if (-not $found) {
            throw "sing-box.exe missing in downloaded archive."
        }
        Copy-Item -LiteralPath $found.FullName -Destination $dstExe -Force
    }

    if (-not (Test-Path -LiteralPath $dstExe)) {
        throw "sing-box.exe installation failed."
    }

    $sha256 = (Get-FileHash -LiteralPath $dstExe -Algorithm SHA256).Hash.ToLowerInvariant()
    $manifest = @{
        name                = "sing-box"
        version             = $Version
        license             = "GPL-3.0-or-later"
        executable_rel_path = "sidecars/sing-box.exe"
        sha256              = $sha256
    } | ConvertTo-Json -Depth 2

    $manifestPath = Join-Path $sidecarDir "sing-box.manifest.json"
    [IO.File]::WriteAllText($manifestPath, $manifest, [Text.UTF8Encoding]::new($false))
    $ruleSets = [ordered]@{
        "geosite-cn.srs" = "sing-geosite"
        "geoip-cn.srs" = "sing-geoip"
        "geosite-category-ads-all.srs" = "sing-geosite"
    }
    foreach ($name in $ruleSets.Keys) {
        $ruleFile = Join-Path $sidecarDir $name
        $candidate = Join-Path $tmp $name
        if ($RuleSetDir) {
            $source = Join-Path $RuleSetDir $name
            if (Test-SrsFile $source) { Copy-Item -LiteralPath $source -Destination $candidate -Force }
        } elseif (Test-SrsFile $ruleFile) {
            continue
        } else {
            $repo = $ruleSets[$name]
            $urls = @(
                "https://cdn.jsdelivr.net/gh/SagerNet/${repo}@rule-set/$name",
                "https://raw.githubusercontent.com/SagerNet/$repo/rule-set/$name"
            )
            foreach ($ruleUrl in $urls) {
                $route = if ($ProxyUrl) { @("--noproxy", "localhost", "--proxy", $ProxyUrl) } else { @("--noproxy", "*") }
                & curl.exe -fsSL --proto "=https" --proto-redir "=https" --connect-timeout 6 --max-time 10 @route -o $candidate -- $ruleUrl
                if ($LASTEXITCODE -eq 0 -and (Test-SrsFile $candidate)) { break }
                Remove-Item -LiteralPath $candidate -Force -ErrorAction SilentlyContinue
            }
        }
        if (Test-SrsFile $candidate) {
            Move-Item -LiteralPath $candidate -Destination $ruleFile -Force
            continue
        }
        Write-Warning "Could not install $name. Put a valid rule file in $sidecarDir before using the corresponding routing mode."
    }
    Write-Host "Installed sing-box v$Version (SHA-256: $sha256) and wrote $manifestPath"
} finally {
    Remove-Item -Path $tmp -Recurse -Force -ErrorAction SilentlyContinue
    if ($wasRunning) {
        Start-Service -Name "NetdService" -ErrorAction SilentlyContinue
    }
}
