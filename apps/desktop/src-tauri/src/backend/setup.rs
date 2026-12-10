use super::*;

#[cfg(windows)]
pub fn environment_status() -> EnvironmentStatus {
    let data = PathBuf::from(r"C:\ProgramData\Netd");
    let exe_dir = std::env::current_exe()
        .ok()
        .and_then(|p| p.parent().map(PathBuf::from));
    let local_sb = private_user_work_dir("sidecars").join("sing-box.exe").is_file();
    let progdata_sb = data.join("sidecars").join("sing-box.exe").is_file()
        && data.join("sidecars").join("sing-box.manifest.json").is_file();
    let bundled_wintun = exe_dir.as_ref().is_some_and(|d| d.join("wintun.dll").is_file());
    let bundled_xray = exe_dir
        .as_ref()
        .is_some_and(|d| d.join("sidecars").join("xray.exe").is_file());
    EnvironmentStatus {
        wintun_ready: data.join("wintun.dll").is_file() || bundled_wintun,
        xray_ready: (data.join("sidecars").join("xray.exe").is_file()
            && data.join("sidecars").join("xray.manifest.json").is_file())
            || bundled_xray,
        singbox_ready: progdata_sb || local_sb,
        config_ready: data.join("netd.local.toml").is_file(),
    }
}

pub(crate) fn curl_download_file(url: &str, dest: &std::path::Path, proxy: Option<&str>) -> Result<(), String> {
    let curl = if cfg!(windows) { "curl.exe" } else { "curl" };
    let mut cmd = hidden_command(curl);
    cmd.args([
        "-fsSL",
        "--proto",
        "=https",
        "--proto-redir",
        "=https",
        "--retry",
        "2",
        "--connect-timeout",
        "15",
        "--max-time",
        "120",
    ]);
    if let Some(p) = proxy {
        cmd.args(["--noproxy", "", "-x", p]);
    }
    cmd.args(["-o", &dest.to_string_lossy(), "--", url]);
    let out = cmd.output().map_err(|e| format!("调用 {curl} 失败: {e}"))?;
    if !out.status.success() {
        let err = String::from_utf8_lossy(&out.stderr).trim().to_owned();
        return Err(if err.is_empty() {
            format!("下载失败 ({url})")
        } else {
            format!("下载失败: {err}")
        });
    }
    Ok(())
}

fn download_url_short_timeout(
    url: &str,
    dest: &std::path::Path,
    direct: bool,
    proxy: Option<&str>,
) -> Result<(), String> {
    let curl = if cfg!(windows) { "curl.exe" } else { "curl" };
    let mut cmd = hidden_command(curl);
    cmd.args([
        "-fsSL",
        "--proto",
        "=https",
        "--proto-redir",
        "=https",
        "--connect-timeout",
        "6",
        "--max-time",
        "10",
    ]);
    if direct {
        cmd.args(["--noproxy", "*"]);
    } else if let Some(p) = proxy {
        cmd.args(["--noproxy", "", "-x", p]);
    }
    cmd.args(["-o", &dest.to_string_lossy(), "--", url]);
    let out = cmd.output().map_err(|e| format!("调用 {curl} 失败: {e}"))?;
    if !out.status.success() {
        return Err(String::from_utf8_lossy(&out.stderr).trim().to_owned());
    }
    Ok(())
}

/// Best-effort download/refresh of sing-box binary `.srs` rule-set files
/// (`geosite-cn.srs`, `geoip-cn.srs`, `geosite-category-ads-all.srs`) into `target_dir`
/// so sing-box starts instantly with `"type": "local"` without blocking on GitHub DNS/TLS.
pub(crate) fn ensure_singbox_rulesets(
    target_dir: &std::path::Path,
    proxy: Option<&str>,
    tags: &[&str],
    force_refresh: bool,
) -> usize {
    static RULESET_DOWNLOAD: Mutex<()> = Mutex::new(());
    let Ok(_guard) = RULESET_DOWNLOAD.lock() else {
        return 0;
    };
    if fs::create_dir_all(target_dir).is_err() {
        return 0;
    }
    let has_env_proxy = ["https_proxy", "HTTPS_PROXY", "all_proxy", "ALL_PROXY"]
        .into_iter()
        .any(|key| std::env::var_os(key).is_some_and(|value| !value.is_empty()));
    let fallback = (proxy.is_some() || has_env_proxy).then_some((false, proxy));
    let mut ready = 0usize;
    for &tag in tags {
        let (repo, filename) = match tag {
            "geosite-cn" => ("sing-geosite", "geosite-cn.srs"),
            "geoip-cn" => ("sing-geoip", "geoip-cn.srs"),
            "geosite-category-ads-all" => ("sing-geosite", "geosite-category-ads-all.srs"),
            _ => continue,
        };
        let dst = target_dir.join(filename);
        if !force_refresh && is_srs_file(&dst) {
            ready += 1;
            continue;
        }
        let gh_url = format!("https://raw.githubusercontent.com/SagerNet/{repo}/rule-set/{filename}");
        let cdn_url = format!("https://cdn.jsdelivr.net/gh/SagerNet/{repo}@rule-set/{filename}");
        let tmp = dst.with_extension("srs.tmp");
        let mut ok = false;
        // An old WinINet entry can point at a stopped proxy. Use the host
        // connection first and retry through a working proxy when available.
        for (direct, proxy) in std::iter::once((true, None)).chain(fallback) {
            for url in [&cdn_url, &gh_url] {
                let _ = fs::remove_file(&tmp);
                if download_url_short_timeout(url, &tmp, direct, proxy).is_ok()
                    && is_srs_file(&tmp)
                    && fs::rename(&tmp, &dst).is_ok()
                {
                    ok = true;
                    break;
                }
            }
            if ok {
                break;
            }
        }
        let _ = fs::remove_file(&tmp);
        if ok {
            ready += 1;
        }
    }
    ready
}

pub(crate) fn is_srs_file(path: &std::path::Path) -> bool {
    use std::io::Read;
    let mut header = [0; 4];
    fs::File::open(path)
        .and_then(|mut file| file.read_exact(&mut header))
        .is_ok()
        && header.starts_with(b"SRS")
        && header[3] != 0
}

fn sha256_file_certutil(path: &std::path::Path) -> Result<String, String> {
    let out = hidden_command("certutil.exe")
        .args(["-hashfile", &path.to_string_lossy(), "SHA256"])
        .output()
        .map_err(|e| format!("计算 SHA-256 失败: {e}"))?;
    if !out.status.success() {
        return Err("certutil 校验返回失败".to_owned());
    }
    let text = String::from_utf8_lossy(&out.stdout);
    text.lines()
        .map(str::trim)
        .find(|l| l.len() == 64 && l.chars().all(|c| c.is_ascii_hexdigit()))
        .map(|s| s.to_ascii_lowercase())
        .ok_or_else(|| "无法解析 SHA-256 输出".to_owned())
}

pub(crate) fn private_user_work_dir(subdir: &str) -> PathBuf {
    default_data_dir().unwrap_or_else(|_| std::env::temp_dir().join("Netd")).join(subdir)
}

#[cfg(windows)]
pub fn setup_all_elevated() -> Result<String, String> {
    const WINTUN_SHA256: &str = "e5da8447dc2c320edc0fc52fa01885c103de8c118481f683643cacc3220dafce";
    let exe_dir = std::env::current_exe()
        .ok()
        .and_then(|p| p.parent().map(PathBuf::from))
        .unwrap_or_else(|| PathBuf::from(r"C:\Program Files\Netd"));

    let netd_exe = {
        let beside = exe_dir.join("netd.exe");
        let installed = PathBuf::from(r"C:\Program Files\Netd\netd.exe");
        if beside.is_file() {
            beside
        } else if installed.is_file() {
            installed
        } else {
            return Err("未找到 netd.exe 服务程序，请重新运行 Netd 安装包".to_owned());
        }
    };

    // Stage in the current user's private LOCALAPPDATA directory (never world-writable C:\Users\Public)
    let stage = private_user_work_dir("stage");
    let _ = fs::remove_dir_all(&stage);
    let stage_sidecars = stage.join("sidecars");
    fs::create_dir_all(&stage_sidecars).map_err(|e| format!("创建临时目录失败: {e}"))?;

    let active_proxy = active_http_proxy();

    // Step 1: Always stage bundled Wintun 0.14.1 next to exe (or download if not bundled)
    {
        let bundled_dll = exe_dir.join("wintun.dll");
        if bundled_dll.is_file() {
            let hash = sha256_file_certutil(&bundled_dll)?;
            if hash != WINTUN_SHA256 {
                return Err(format!("内置 Wintun SHA-256 校验失败: {hash}"));
            }
            fs::copy(&bundled_dll, stage.join("wintun.dll"))
                .map_err(|e| format!("复制内置 wintun.dll 失败: {e}"))?;
        } else {
            let zip = stage.join("wintun.zip");
            let extract_dir = stage.join("wintun_ext");
            let _ = fs::create_dir_all(&extract_dir);
            curl_download_file(
                "https://www.wintun.net/builds/wintun-0.14.1.zip",
                &zip,
                active_proxy.as_deref(),
            )?;
            let st = hidden_command("tar.exe")
                .args(["-xf", &zip.to_string_lossy(), "-C", &extract_dir.to_string_lossy()])
                .status()
                .map_err(|e| format!("解压 Wintun 失败: {e}"))?;
            if !st.success() {
                return Err("解压 wintun-0.14.1.zip 失败".to_owned());
            }
            let dll = extract_dir.join("wintun").join("bin").join("amd64").join("wintun.dll");
            if !dll.is_file() {
                return Err("压缩包中缺少 amd64/wintun.dll".to_owned());
            }
            let hash = sha256_file_certutil(&dll)?;
            if hash != WINTUN_SHA256 {
                return Err(format!("Wintun SHA-256 校验失败: {hash}"));
            }
            fs::copy(&dll, stage.join("wintun.dll")).map_err(|e| format!("暂存 wintun.dll 失败: {e}"))?;
        }
    }

    // Step 2: Always stage bundled Xray-core v26.11.9 next to exe (or download if not bundled)
    {
        let bundled_sidecars = exe_dir.join("sidecars");
        if bundled_sidecars.join("xray.exe").is_file() {
            for name in ["xray.exe", "geoip.dat", "geosite.dat", "xray.manifest.json", "hysteria.exe", "hysteria.manifest.json"] {
                let src = bundled_sidecars.join(name);
                if src.is_file() {
                    fs::copy(&src, stage_sidecars.join(name))
                        .map_err(|e| format!("复制内置 {name} 失败: {e}"))?;
                }
            }
        } else {
            let zip = stage.join("xray.zip");
            let extract_dir = stage.join("xray_ext");
            let _ = fs::create_dir_all(&extract_dir);
            curl_download_file(
                "https://github.com/XTLS/Xray-core/releases/download/v26.11.9/Xray-windows-64.zip",
                &zip,
                active_proxy.as_deref(),
            )?;
            let st = hidden_command("tar.exe")
                .args(["-xf", &zip.to_string_lossy(), "-C", &extract_dir.to_string_lossy()])
                .status()
                .map_err(|e| format!("解压 Xray 失败: {e}"))?;
            if !st.success() {
                return Err("解压 Xray-windows-64.zip 失败".to_owned());
            }
            for name in ["xray.exe", "geoip.dat", "geosite.dat"] {
                let src = extract_dir.join(name);
                if src.is_file() {
                    fs::copy(&src, stage_sidecars.join(name))
                        .map_err(|e| format!("暂存 {name} 失败: {e}"))?;
                }
            }
        }
        let xray_exe = stage_sidecars.join("xray.exe");
        if !xray_exe.is_file() {
            return Err("缺少 xray.exe".to_owned());
        }
        if !stage_sidecars.join("xray.manifest.json").is_file() {
            let sha256 = sha256_file_certutil(&xray_exe)?;
            let manifest = serde_json::json!({
                "name": "xray-core",
                "version": "26.11.9",
                "license": "MPL-2.0",
                "executable_rel_path": "sidecars/xray.exe",
                "sha256": sha256,
            });
            fs::write(
                stage_sidecars.join("xray.manifest.json"),
                serde_json::to_string_pretty(&manifest).map_err(|e| e.to_string())?,
            )
            .map_err(|e| format!("写入 xray.manifest.json 失败: {e}"))?;
        }
    }

    // Also carry over any pre-downloaded sing-box .srs rule-sets into staged sidecars
    let user_sidecars = private_user_work_dir("sidecars");
    for srs in ["geosite-cn.srs", "geoip-cn.srs", "geosite-category-ads-all.srs"] {
        let src = user_sidecars.join(srs);
        if src.is_file() {
            let _ = fs::copy(&src, stage_sidecars.join(srs));
        }
    }

    // Step 3: Clean elevated PowerShell script using single-quoted literals only (no PS expansion)
    let ps1 = stage.join("install-netd-components.ps1");
    let err_log = stage.join("install-error.txt");
    let stage_esc = stage.display().to_string().replace('\'', "''");
    let sc_esc = stage_sidecars.display().to_string().replace('\'', "''");
    let netd_esc = netd_exe.display().to_string().replace('\'', "''");
    let err_esc = err_log.display().to_string().replace('\'', "''");
    let mut ps_lines = vec![
        "$ErrorActionPreference = 'Stop'".to_owned(),
        "try {".to_owned(),
        "  $svc = Get-Service -Name 'NetdService' -ErrorAction SilentlyContinue".to_owned(),
        "  if ($svc -and $svc.Status -ne 'Stopped') {".to_owned(),
        "    Stop-Service -Name 'NetdService' -Force -ErrorAction SilentlyContinue".to_owned(),
        "    try { $svc.WaitForStatus('Stopped', [TimeSpan]::FromSeconds(15)) } catch {}".to_owned(),
        "  }".to_owned(),
        "  Get-Process -Name 'netd' -ErrorAction SilentlyContinue | Stop-Process -Force -ErrorAction SilentlyContinue".to_owned(),
        "  Start-Sleep -Milliseconds 300".to_owned(),
        "  New-Item -ItemType Directory -Path 'C:\\ProgramData\\Netd\\sidecars' -Force | Out-Null".to_owned(),
    ];
    if stage.join("wintun.dll").is_file() {
        ps_lines.push(format!("  Copy-Item -LiteralPath '{stage_esc}\\wintun.dll' -Destination 'C:\\ProgramData\\Netd\\wintun.dll' -Force"));
    }
    if stage_sidecars.join("xray.exe").is_file() {
        ps_lines.push(format!("  Get-ChildItem -LiteralPath '{sc_esc}' | Copy-Item -Destination 'C:\\ProgramData\\Netd\\sidecars' -Recurse -Force"));
    }
    ps_lines.push("  & icacls.exe 'C:\\ProgramData\\Netd' /setowner '*S-1-5-32-544' /T /C | Out-Null".to_owned());
    ps_lines.push("  if ($LASTEXITCODE -ne 0) { throw \"icacls /setowner failed ($LASTEXITCODE)\" }".to_owned());
    ps_lines.push("  & icacls.exe 'C:\\ProgramData\\Netd' /inheritance:r /grant:r '*S-1-5-18:(OI)(CI)F' '*S-1-5-32-544:(OI)(CI)F' | Out-Null".to_owned());
    ps_lines.push("  if ($LASTEXITCODE -ne 0) { throw \"icacls /grant failed ($LASTEXITCODE)\" }".to_owned());
    ps_lines.push("  Get-ChildItem -LiteralPath 'C:\\ProgramData\\Netd' -Force -ErrorAction SilentlyContinue | ForEach-Object { & icacls.exe $_.FullName /reset /T /C | Out-Null }".to_owned());
    // Copy netd.exe into protected Program Files\Netd so LocalSystem never executes from a user-writable portable folder
    ps_lines.push("  New-Item -ItemType Directory -Path 'C:\\Program Files\\Netd' -Force | Out-Null".to_owned());
    ps_lines.push(format!("  $srcNetd = '{netd_esc}'"));
    ps_lines.push("  $dstNetd = 'C:\\Program Files\\Netd\\netd.exe'".to_owned());
    ps_lines.push("  if ($srcNetd.ToLowerInvariant() -ne $dstNetd.ToLowerInvariant()) { Copy-Item -LiteralPath $srcNetd -Destination $dstNetd -Force }".to_owned());
    ps_lines.push("  if (-not (Test-Path -LiteralPath $dstNetd)) { throw \"Missing $dstNetd\" }".to_owned());
    ps_lines.push("  $quotedBin = '\"' + $dstNetd + '\"'".to_owned());
    ps_lines.push("  $recreate = $false".to_owned());
    ps_lines.push("  $wmiSvc = Get-CimInstance -ClassName Win32_Service -Filter \"Name='NetdService'\" -ErrorAction SilentlyContinue".to_owned());
    ps_lines.push("  if ($wmiSvc) {".to_owned());
    ps_lines.push("    $chg = Invoke-CimMethod -InputObject $wmiSvc -MethodName Change -Arguments @{ PathName = $quotedBin; StartMode = 'Automatic'; DisplayName = 'Netd Tunnel Service'; StartName = 'LocalSystem'; StartPassword = '' }".to_owned());
    ps_lines.push("    if (-not $chg -or $chg.ReturnValue -ne 0) { $recreate = $true }".to_owned());
    ps_lines.push("  } else { $recreate = $true }".to_owned());
    ps_lines.push("  if ($recreate) {".to_owned());
    ps_lines.push("    if (Get-Service -Name 'NetdService' -ErrorAction SilentlyContinue) {".to_owned());
    ps_lines.push("      & sc.exe delete NetdService | Out-Null".to_owned());
    ps_lines.push("      for ($i = 0; $i -lt 25; $i++) { if (-not (Get-Service -Name 'NetdService' -ErrorAction SilentlyContinue)) { break }; Start-Sleep -Milliseconds 200 }".to_owned());
    ps_lines.push("    }".to_owned());
    ps_lines.push("    New-Service -Name 'NetdService' -BinaryPathName $quotedBin -DisplayName 'Netd Tunnel Service' -StartupType Automatic | Out-Null".to_owned());
    ps_lines.push("  }".to_owned());
    ps_lines.push("  & sc.exe description NetdService 'Headless Windows TUN proxy daemon with journaled network recovery.' | Out-Null".to_owned());
    ps_lines.push("  & sc.exe failure NetdService reset= 86400 actions= restart/3000/restart/5000/restart/10000 | Out-Null".to_owned());
    ps_lines.push("  & sc.exe failureflag NetdService 1 | Out-Null".to_owned());
    ps_lines.push("  Remove-Item -LiteralPath 'C:\\ProgramData\\Netd\\service-error.log' -Force -ErrorAction SilentlyContinue".to_owned());
    ps_lines.push("  Start-Service -Name 'NetdService'".to_owned());
    ps_lines.push("  (Get-Service -Name 'NetdService').WaitForStatus('Running', [TimeSpan]::FromSeconds(15))".to_owned());
    ps_lines.push("} catch {".to_owned());
    ps_lines.push("  $parts = @($_.Exception.Message)".to_owned());
    ps_lines.push("  if ($_.Exception.InnerException -and $_.Exception.InnerException.Message) { $parts += $_.Exception.InnerException.Message }".to_owned());
    ps_lines.push("  $svcErrFile = 'C:\\ProgramData\\Netd\\service-error.log'".to_owned());
    ps_lines.push("  if (Test-Path -LiteralPath $svcErrFile) { $svcErr = (Get-Content -LiteralPath $svcErrFile -Raw -ErrorAction SilentlyContinue); if ($svcErr -and $svcErr.Trim()) { $parts += ('daemon: ' + $svcErr.Trim()) } }".to_owned());
    ps_lines.push("  try { $info = Get-CimInstance -ClassName Win32_Service -Filter \"Name='NetdService'\" -ErrorAction SilentlyContinue; if ($info) { $parts += \"Service(State=$($info.State), ExitCode=$($info.ExitCode), Specific=$($info.ServiceSpecificExitCode), Path=$($info.PathName))\" } } catch {}".to_owned());
    ps_lines.push("  try { $evts = Get-WinEvent -FilterHashtable @{ LogName = 'Application', 'System'; StartTime = (Get-Date).AddMinutes(-2) } -ErrorAction SilentlyContinue | Where-Object { $_.Message -match 'NetdService|Netd Tunnel Service' -or $_.ProviderName -eq 'NetdService' } | Select-Object -First 3; foreach ($ev in $evts) { if ($ev.Message) { $parts += ('Event: ' + ($ev.Message -replace '[\\r\\n]+', ' ').Trim()) } } } catch {}".to_owned());
    ps_lines.push(format!("  ($parts -join ' | ') | Out-File -FilePath '{err_esc}' -Encoding UTF8"));
    ps_lines.push("  exit 1".to_owned());
    ps_lines.push("}".to_owned());
    let ps_script = format!("\u{feff}{}", ps_lines.join("\r\n"));
    fs::write(&ps1, ps_script).map_err(|e| format!("生成安装脚本失败: {e}"))?;

    let ps1_esc = ps1.display().to_string().replace('\'', "''");
    let run_cmd = format!(
        "$p = Start-Process powershell.exe -Verb RunAs -PassThru -Wait -WindowStyle Hidden -ArgumentList '-NoProfile','-ExecutionPolicy','Bypass','-File','\"{ps1_esc}\"'; exit $p.ExitCode"
    );
    let st = hidden_command("powershell.exe")
        .args(["-NoProfile", "-WindowStyle", "Hidden", "-Command", &run_cmd])
        .status()
        .map_err(|e| format!("请求管理员权限失败: {e}"))?;
    let captured_err = fs::read_to_string(&err_log)
        .ok()
        .map(|s| s.trim().trim_start_matches('\u{feff}').to_owned())
        .filter(|s| !s.is_empty());
    let _ = fs::remove_dir_all(&stage);
    if !st.success() {
        if let Some(detail) = captured_err {
            return Err(format!("部署 NetdService 失败：{detail}"));
        }
        return Err("未完成管理员授权（请点击 UAC 弹窗中的“是”）".to_owned());
    }

    // Verify NetdService is actually online and reports wintun + xray ready over IPC
    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .map_err(|e| format!("初始化校验运行时失败: {e}"))?;
    let mut last_err = String::new();
    for _ in 0..20 {
        match rt.block_on(send_command(Command::Diagnostics)) {
            Ok(Response::Diagnostics { diagnostics }) => {
                if diagnostics.wintun_ready && diagnostics.xray_ready {
                    return Ok("TUN 服务已就绪！".to_owned());
                }
                let mut missing = Vec::new();
                if !diagnostics.wintun_ready {
                    missing.push("Wintun");
                }
                if !diagnostics.xray_ready {
                    missing.push("Xray");
                }
                return Err(format!("NetdService 已启动，但仍缺少组件：{}", missing.join("、")));
            }
            Ok(_) => {}
            Err(e) => last_err = e,
        }
        std::thread::sleep(Duration::from_millis(300));
    }
    Err(format!(
        "NetdService 未能建立 IPC 连接（{last_err}）。请查看 Windows 事件查看器或重新运行安装包。"
    ))
}

fn find_file_recursive(dir: &std::path::Path, target_name: &str) -> Option<PathBuf> {
    let entries = fs::read_dir(dir).ok()?;
    for entry in entries.flatten() {
        let path = entry.path();
        if path.is_file() {
            if path
                .file_name()
                .and_then(|n| n.to_str())
                .is_some_and(|n| n.eq_ignore_ascii_case(target_name))
            {
                return Some(path);
            }
        } else if path.is_dir() {
            if let Some(found) = find_file_recursive(&path, target_name) {
                return Some(found);
            }
        }
    }
    None
}

/// On-demand installer for the optional `sing-box` v1.14.7 extension core (GPL-3.0).
/// Installs immediately to `%LOCALAPPDATA%\Netd\sidecars\sing-box.exe` for zero-UAC
/// System Proxy usage, and also deploys a SHA-256 verified manifest to
/// `C:\ProgramData\Netd\sidecars\` so TUN mode (`NetdService`) can launch it safely.
#[cfg(windows)]
pub fn install_singbox_sync(local_path: Option<String>) -> Result<String, String> {
    const SINGBOX_VERSION: &str = "1.14.7";
    let user_sidecars = private_user_work_dir("sidecars");
    fs::create_dir_all(&user_sidecars).map_err(|e| format!("创建扩展核心目录失败: {e}"))?;
    let user_exe = user_sidecars.join("sing-box.exe");

    let stage = private_user_work_dir("singbox-stage");
    let _ = fs::remove_dir_all(&stage);
    fs::create_dir_all(&stage).map_err(|e| format!("创建临时目录失败: {e}"))?;

    let staged_exe = if let Some(raw_local) = local_path.as_deref().map(str::trim).filter(|s| !s.is_empty()) {
        let src = PathBuf::from(raw_local.trim_matches('"'));
        if !src.is_file() {
            let _ = fs::remove_dir_all(&stage);
            return Err(format!("未找到本地文件: {}", src.display()));
        }
        src
    } else {
        let active_proxy = active_http_proxy();
        let zip = stage.join("sing-box.zip");
        let extract_dir = stage.join("ext");
        let _ = fs::create_dir_all(&extract_dir);
        const SINGBOX_ZIP_SHA256: &str =
            "61b1041bf371c8c275fca15987419110a1a4f4fae3221d89b40c6b4b84cb9924";
        let url = format!(
            "https://github.com/SagerNet/sing-box/releases/download/v{SINGBOX_VERSION}/sing-box-{SINGBOX_VERSION}-windows-amd64.zip"
        );
        curl_download_file(&url, &zip, active_proxy.as_deref())?;
        let zip_hash = sha256_file_certutil(&zip)?;
        if zip_hash != SINGBOX_ZIP_SHA256 {
            let _ = fs::remove_dir_all(&stage);
            return Err(format!(
                "sing-box v{SINGBOX_VERSION} 压缩包 SHA-256 校验失败: 预期 {SINGBOX_ZIP_SHA256}, 实际 {zip_hash}"
            ));
        }
        let st = hidden_command("tar.exe")
            .args(["-xf", &zip.to_string_lossy(), "-C", &extract_dir.to_string_lossy()])
            .status()
            .map_err(|e| format!("解压 sing-box 失败: {e}"))?;
        if !st.success() {
            let _ = fs::remove_dir_all(&stage);
            return Err("解压 sing-box 压缩包失败".to_owned());
        }
        find_file_recursive(&extract_dir, "sing-box.exe")
            .ok_or_else(|| "压缩包中未找到 sing-box.exe".to_owned())?
    };

    // Stop any running local core before replacing user_exe so Windows doesn't throw sharing violation (OS Error 32)
    stop_local_core();
    fs::copy(&staged_exe, &user_exe).map_err(|e| format!("写入 sing-box.exe 失败: {e}"))?;

    let active_proxy = active_http_proxy();
    let rules_ready = ensure_singbox_rulesets(
        &user_sidecars,
        active_proxy.as_deref(),
        &["geosite-cn", "geoip-cn", "geosite-category-ads-all"],
        false,
    ) == 3;
    let rules_status = if rules_ready {
        ""
    } else {
        "。部分规则集尚未下载，使用对应规则前请更新规则库或手动补齐 .srs 文件"
    };

    let sha256 = sha256_file_certutil(&user_exe)?;
    let manifest = serde_json::json!({
        "name": "sing-box",
        "version": SINGBOX_VERSION,
        "license": "GPL-3.0-or-later",
        "executable_rel_path": "sidecars/sing-box.exe",
        "sha256": sha256,
    });
    let manifest_stage = stage.join("sing-box.manifest.json");
    fs::write(
        &manifest_stage,
        serde_json::to_string_pretty(&manifest).map_err(|e| e.to_string())?,
    )
    .map_err(|e| format!("生成 sing-box.manifest.json 失败: {e}"))?;

    // Also deploy to C:\ProgramData\Netd\sidecars for TUN mode NetdService verification
    let ps1 = stage.join("deploy-singbox.ps1");
    let exe_esc = user_exe.display().to_string().replace('\'', "''");
    let mf_esc = manifest_stage.display().to_string().replace('\'', "''");
    let mut ps_lines = vec![
        "$ErrorActionPreference = 'Stop'".to_owned(),
        "$wasRunning = $false".to_owned(),
        "$svc = Get-Service -Name 'NetdService' -ErrorAction SilentlyContinue".to_owned(),
        "if ($svc -and $svc.Status -ne 'Stopped') { $wasRunning = ($svc.Status -eq 'Running'); Stop-Service -Name 'NetdService' -Force -ErrorAction SilentlyContinue; try { $svc.WaitForStatus('Stopped', [TimeSpan]::FromSeconds(15)) } catch {} }".to_owned(),
        "New-Item -ItemType Directory -Path 'C:\\ProgramData\\Netd\\sidecars' -Force | Out-Null".to_owned(),
        "& icacls.exe 'C:\\ProgramData\\Netd' /setowner '*S-1-5-32-544' /T /C | Out-Null".to_owned(),
        "if ($LASTEXITCODE -ne 0) { throw \"icacls /setowner failed ($LASTEXITCODE)\" }".to_owned(),
        "& icacls.exe 'C:\\ProgramData\\Netd' /inheritance:r /grant:r '*S-1-5-18:(OI)(CI)F' '*S-1-5-32-544:(OI)(CI)F' | Out-Null".to_owned(),
        "if ($LASTEXITCODE -ne 0) { throw \"icacls /grant failed ($LASTEXITCODE)\" }".to_owned(),
        format!("Copy-Item -LiteralPath '{exe_esc}' -Destination 'C:\\ProgramData\\Netd\\sidecars\\sing-box.exe' -Force"),
        format!("Copy-Item -LiteralPath '{mf_esc}' -Destination 'C:\\ProgramData\\Netd\\sidecars\\sing-box.manifest.json' -Force"),
    ];
    for srs in ["geosite-cn.srs", "geoip-cn.srs", "geosite-category-ads-all.srs"] {
        let src = user_sidecars.join(srs);
        if is_srs_file(&src) {
            let src_esc = src.display().to_string().replace('\'', "''");
            ps_lines.push(format!(
                "if (Test-Path -LiteralPath '{src_esc}') {{ Copy-Item -LiteralPath '{src_esc}' -Destination 'C:\\ProgramData\\Netd\\sidecars\\{srs}' -Force }}"
            ));
        }
    }
    ps_lines.push("if ($wasRunning) { Start-Service -Name 'NetdService' -ErrorAction SilentlyContinue }".to_owned());
    fs::write(&ps1, format!("\u{feff}{}", ps_lines.join("\r\n")))
        .map_err(|e| format!("生成部署脚本失败: {e}"))?;

    let ps1_esc = ps1.display().to_string().replace('\'', "''");
    let run_cmd = format!(
        "$p = Start-Process powershell.exe -Verb RunAs -PassThru -Wait -WindowStyle Hidden -ArgumentList '-NoProfile','-ExecutionPolicy','Bypass','-File','\"{ps1_esc}\"'; exit $p.ExitCode"
    );
    let elevated_ok = hidden_command("powershell.exe")
        .args(["-NoProfile", "-WindowStyle", "Hidden", "-Command", &run_cmd])
        .status()
        .is_ok_and(|s| s.success());
    let _ = fs::remove_dir_all(&stage);

    if elevated_ok {
        Ok(format!(
            "sing-box v{SINGBOX_VERSION} 扩展核心已部署到 TUN 服务目录（SHA-256: {}...）{rules_status}",
            &sha256[..12]
        ))
    } else {
        Ok(format!(
            "sing-box v{SINGBOX_VERSION} 已安装到用户目录（如需 TUN 模式请授权 UAC 安装）{rules_status}"
        ))
    }
}


/// Downloads the latest `geoip.dat` and `geosite.dat` from `Loyalsoldier/v2ray-rules-dat`
/// into `%LOCALAPPDATA%\Netd\sidecars\` (and elevates once to sync `C:\ProgramData\Netd\sidecars\`
/// if the TUN service directory exists).
#[cfg(windows)]
pub fn update_geodata_sync() -> Result<String, String> {
    let active_proxy = active_http_proxy();
    let user_sidecars = private_user_work_dir("sidecars");
    fs::create_dir_all(&user_sidecars).map_err(|e| format!("创建规则库目录失败: {e}"))?;
    let stage = private_user_work_dir("geo-stage");
    let _ = fs::remove_dir_all(&stage);
    fs::create_dir_all(&stage).map_err(|e| format!("创建临时目录失败: {e}"))?;

    for name in ["geoip.dat", "geosite.dat"] {
        let url = format!(
            "https://github.com/Loyalsoldier/v2ray-rules-dat/releases/latest/download/{name}"
        );
        let dst = stage.join(name);
        curl_download_file(&url, &dst, active_proxy.as_deref())?;
        let meta = fs::metadata(&dst).map_err(|e| format!("读取 {name} 大小失败: {e}"))?;
        if meta.len() < 64 * 1024 {
            let _ = fs::remove_dir_all(&stage);
            return Err(format!("下载的 {name} 文件过小（{} 字节），已中止更新", meta.len()));
        }
        fs::copy(&dst, user_sidecars.join(name))
            .map_err(|e| format!("写入用户目录 {name} 失败: {e}"))?;
    }

    let srs_tags = ["geosite-cn", "geoip-cn", "geosite-category-ads-all"];
    let _ = ensure_singbox_rulesets(&user_sidecars, active_proxy.as_deref(), &srs_tags, true);

    let mut pd_synced = false;
    let pd_sidecars = PathBuf::from(r"C:\ProgramData\Netd\sidecars");
    if pd_sidecars.is_dir() {
        let geoip_esc = stage.join("geoip.dat").to_string_lossy().replace('\'', "''");
        let geosite_esc = stage.join("geosite.dat").to_string_lossy().replace('\'', "''");
        let ps1 = stage.join("sync-geo.ps1");
        let mut ps_lines = vec![
            "$ErrorActionPreference = 'Stop'".to_owned(),
            format!("Copy-Item -LiteralPath '{geoip_esc}' -Destination 'C:\\ProgramData\\Netd\\sidecars\\geoip.dat' -Force"),
            format!("Copy-Item -LiteralPath '{geosite_esc}' -Destination 'C:\\ProgramData\\Netd\\sidecars\\geosite.dat' -Force"),
        ];
        for srs in ["geosite-cn.srs", "geoip-cn.srs", "geosite-category-ads-all.srs"] {
            let src = user_sidecars.join(srs);
            if is_srs_file(&src) {
                let src_esc = src.display().to_string().replace('\'', "''");
                ps_lines.push(format!(
                    "if (Test-Path -LiteralPath '{src_esc}') {{ Copy-Item -LiteralPath '{src_esc}' -Destination 'C:\\ProgramData\\Netd\\sidecars\\{srs}' -Force }}"
                ));
            }
        }
        let script = format!("\u{feff}{}", ps_lines.join("\r\n"));
        if fs::write(&ps1, script).is_ok() {
            let ps1_esc = ps1.to_string_lossy().replace('\'', "''");
            let elevate_cmd = format!(
                "$p = Start-Process powershell.exe -Verb RunAs -PassThru -Wait -WindowStyle Hidden -ArgumentList '-NoProfile','-ExecutionPolicy','Bypass','-File','\"{ps1_esc}\"'; exit $p.ExitCode"
            );
            pd_synced = hidden_command("powershell.exe")
                .args(["-NoProfile", "-ExecutionPolicy", "Bypass", "-Command", &elevate_cmd])
                .status()
                .is_ok_and(|s| s.success());
        }
    }

    let _ = fs::remove_dir_all(&stage);
    if pd_sidecars.is_dir() && !pd_synced {
        Ok("已更新用户目录 GeoIP / GeoSite 规则库（系统代理立即生效；TUN 服务目录未授权同步）".to_owned())
    } else {
        Ok("已更新最新 GeoIP / GeoSite 规则库，下次切换节点或重启代理生效".to_owned())
    }
}

pub fn check_updates_sync() -> Result<netd_profiles::update::UpdateInfo, String> {
    let proxy = active_http_proxy();
    netd_profiles::update::check_latest_release_with_proxy(env!("CARGO_PKG_VERSION"), proxy.as_deref())
        .map_err(|e| format!("检查更新失败: {e}"))
}

#[cfg(windows)]
pub fn download_and_install_update_sync(
    installer_url: String,
    sha256sums_url: Option<String>,
    filename: String,
) -> Result<String, String> {
    if !netd_profiles::update::is_trusted_asset_url(&installer_url) {
        return Err("拒绝下载非官方发布源的安装包".to_owned());
    }
    let sums_url = sha256sums_url
        .filter(|u| netd_profiles::update::is_trusted_asset_url(u))
        .ok_or_else(|| "缺少官方 SHA256SUMS.txt 校验清单，已拒绝安装未校验更新".to_owned())?;

    let safe_name = filename
        .chars()
        .filter(|c| c.is_ascii_alphanumeric() || *c == '.' || *c == '-' || *c == '_')
        .collect::<String>();
    if !safe_name.starts_with("Netd-Setup-") || !safe_name.ends_with(".exe") {
        return Err("无效的安装包文件名".to_owned());
    }
    let dir = private_user_work_dir("updates");
    fs::create_dir_all(&dir).map_err(|e| format!("创建更新目录失败: {e}"))?;
    let exe_path = dir.join(&safe_name);
    let sums_path = dir.join("SHA256SUMS.txt");
    let proxy = active_http_proxy();
    curl_download_file(&installer_url, &exe_path, proxy.as_deref())?;
    curl_download_file(&sums_url, &sums_path, proxy.as_deref()).map_err(|e| {
        let _ = fs::remove_file(&exe_path);
        format!("下载 SHA256SUMS.txt 失败，已中止更新: {e}")
    })?;

    let text = fs::read_to_string(&sums_path).map_err(|e| {
        let _ = fs::remove_file(&exe_path);
        format!("读取 SHA256SUMS.txt 失败: {e}")
    })?;
    let expected = text
        .lines()
        .find_map(|line| {
            let mut parts = line.split_whitespace();
            let hash = parts.next()?;
            let name = parts.next()?.trim_start_matches('*');
            (name == safe_name && hash.len() == 64 && hash.chars().all(|c| c.is_ascii_hexdigit()))
                .then(|| hash.to_ascii_lowercase())
        })
        .ok_or_else(|| {
            let _ = fs::remove_file(&exe_path);
            format!("SHA256SUMS.txt 中未找到 {safe_name} 的校验值，已中止更新")
        })?;
    let actual = sha256_file_certutil(&exe_path).map_err(|e| {
        let _ = fs::remove_file(&exe_path);
        e
    })?;
    if actual != expected {
        let _ = fs::remove_file(&exe_path);
        return Err("安装包 SHA-256 校验不匹配，已中止更新".to_owned());
    }

    // Cleanly stop local core and restore WinINet system proxy before installer kills desktop
    stop_local_core();
    restore_sysproxy_if_active();

    let exe_esc = exe_path.display().to_string().replace('\'', "''");
    let launch_cmd = format!(
        "Start-Process -FilePath '{exe_esc}' -Verb RunAs -ArgumentList '/SILENT','/CLOSEAPPLICATIONS','/RESTARTAPPLICATIONS','/RELAUNCH'"
    );
    let st = hidden_command("powershell.exe")
        .args(["-NoProfile", "-WindowStyle", "Hidden", "-Command", &launch_cmd])
        .status()
        .map_err(|e| format!("启动安装程序失败: {e}"))?;
    if !st.success() {
        return Err("未完成更新授权（请在 UAC 弹窗点击“是”）".to_owned());
    }
    Ok("安装包已校验并启动覆盖升级，稍后将自动重启 Netd".to_owned())
}
