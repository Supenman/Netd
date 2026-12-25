use super::*;

#[cfg(windows)]
pub(crate) static INSTALLING_SINGBOX: std::sync::atomic::AtomicBool =
    std::sync::atomic::AtomicBool::new(false);

#[cfg(windows)]
pub(crate) fn is_tun_singbox_ready() -> bool {
    let data = PathBuf::from(r"C:\ProgramData\Netd\sidecars");
    (data.join("sing-box.exe").is_file() && data.join("sing-box.manifest.json").is_file())
        || private_user_work_dir("sidecars")
            .join("sing-box.tun-ready")
            .is_file()
}

/// Launches an elevated PowerShell script via UAC (`-Verb RunAs`) and reliably returns
/// `Ok(false)` when the user cancels UAC (avoiding PowerShell's default exit code 0 on
/// non-terminating `Start-Process` errors).
#[cfg(windows)]
fn run_elevated_powershell_script(ps1: &std::path::Path) -> Result<bool, String> {
    let ps1_esc = ps1.display().to_string().replace('\'', "''");
    let run_cmd = format!(
        "$ErrorActionPreference = 'Stop'; try {{ $p = Start-Process powershell.exe -Verb RunAs -PassThru -Wait -WindowStyle Hidden -ArgumentList '-NoProfile','-ExecutionPolicy','Bypass','-File','\"{ps1_esc}\"'; if (-not $p) {{ exit 1 }}; exit $p.ExitCode }} catch {{ exit 1 }}"
    );
    let st = hidden_command("powershell.exe")
        .args([
            "-NoProfile",
            "-ExecutionPolicy",
            "Bypass",
            "-WindowStyle",
            "Hidden",
            "-Command",
            &run_cmd,
        ])
        .status()
        .map_err(|e| format!("{}: {e}", bi("请求管理员权限失败", "Failed to request elevation")))?;
    Ok(st.success())
}

#[cfg(windows)]
pub fn environment_status() -> EnvironmentStatus {
    let data = PathBuf::from(r"C:\ProgramData\Netd");
    let exe_dir = std::env::current_exe()
        .ok()
        .and_then(|p| p.parent().map(PathBuf::from));
    let local_sb = private_user_work_dir("sidecars").join("sing-box.exe").is_file();
    let progdata_sb = is_tun_singbox_ready();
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

fn download_file_with_progress<F>(
    url: &str,
    dest: &std::path::Path,
    proxy: Option<&str>,
    mut on_progress: F,
) -> Result<(), String>
where
    F: FnMut(u64, Option<u64>),
{
    let opts = netd_profiles::http::HttpRequestOptions {
        proxy,
        direct: false,
        https_only: true,
        connect_timeout_ms: 15_000,
        timeout_ms: 120_000,
        max_bytes: Some(256 * 1024 * 1024),
        user_agent: "Netd-Desktop",
        headers: &[],
    };
    let mut last_err = None;
    for attempt in 0..2 {
        match netd_profiles::http::http_download_to_file(url, dest, &opts, &mut on_progress) {
            Ok(_) => return Ok(()),
            Err(e) => {
                last_err = Some(e.to_string());
                if attempt == 0 {
                    std::thread::sleep(Duration::from_millis(300));
                }
            }
        }
    }
    let detail = last_err.unwrap_or_default();
    Err(if detail.is_empty() {
        if ui_is_en() {
            format!("Download failed ({url})")
        } else {
            format!("下载失败 ({url})")
        }
    } else if ui_is_en() {
        format!("Download failed: {detail}")
    } else {
        format!("下载失败: {detail}")
    })
}

pub(crate) fn curl_download_file(url: &str, dest: &std::path::Path, proxy: Option<&str>) -> Result<(), String> {
    download_file_with_progress(url, dest, proxy, |_, _| {})
}

fn download_url_short_timeout(
    url: &str,
    dest: &std::path::Path,
    direct: bool,
    proxy: Option<&str>,
) -> Result<(), String> {
    let opts = netd_profiles::http::HttpRequestOptions {
        proxy: if direct { None } else { proxy },
        direct,
        https_only: true,
        connect_timeout_ms: 6_000,
        timeout_ms: 10_000,
        max_bytes: Some(64 * 1024 * 1024),
        user_agent: "Netd-Desktop",
        headers: &[],
    };
    netd_profiles::http::http_download_to_file(url, dest, &opts, |_, _| {})
        .map(|_| ())
        .map_err(|e| e.to_string())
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

pub(crate) fn metadata_exists_or_protected(res: std::io::Result<std::fs::Metadata>) -> bool {
    match res {
        Ok(_) => true,
        Err(e) => e.kind() == std::io::ErrorKind::PermissionDenied,
    }
}

pub(crate) fn is_missing_singbox_ruleset_error(message: &str) -> bool {
    let lower = message.to_ascii_lowercase();
    lower.contains("sing-box rule set unavailable")
        || (lower.contains(".srs") && lower.contains("rule set"))
}

#[cfg(windows)]
fn protected_programdata_sidecars_present() -> bool {
    metadata_exists_or_protected(fs::metadata(r"C:\ProgramData\Netd\sidecars"))
        || metadata_exists_or_protected(fs::metadata(r"C:\ProgramData\Netd"))
}

pub(crate) fn sha256_file(path: &std::path::Path) -> Result<String, String> {
    use sha2::{Digest, Sha256};
    use std::io::Read;

    let file = fs::File::open(path).map_err(|e| {
        format!(
            "{}: {e}",
            bi("读取校验文件失败", "Failed to open file for SHA-256")
        )
    })?;
    let mut reader = std::io::BufReader::new(file);
    let mut hasher = Sha256::new();
    let mut buf = [0u8; 64 * 1024];
    loop {
        let n = reader.read(&mut buf).map_err(|e| {
            format!(
                "{}: {e}",
                bi("计算 SHA-256 失败", "Failed to compute SHA-256")
            )
        })?;
        if n == 0 {
            break;
        }
        hasher.update(&buf[..n]);
    }
    let digest = hasher.finalize();
    let mut out = String::with_capacity(64);
    for b in digest {
        use std::fmt::Write as _;
        let _ = write!(&mut out, "{b:02x}");
    }
    Ok(out)
}

pub(crate) fn parse_sha256sum_for(text: &str, expected_filename: &str) -> Option<String> {
    let mut single_hex: Option<String> = None;
    let mut line_count = 0usize;
    for raw_line in text.lines() {
        let line = raw_line.trim().trim_start_matches('\u{feff}');
        if line.is_empty() {
            continue;
        }
        line_count += 1;
        let mut parts = line.split_whitespace();
        let Some(hash) = parts.next() else {
            continue;
        };
        if hash.len() != 64 || !hash.chars().all(|c| c.is_ascii_hexdigit()) {
            continue;
        }
        let hex = hash.to_ascii_lowercase();
        match parts.next() {
            Some(raw_name) => {
                let name = raw_name.trim_start_matches('*');
                let base = std::path::Path::new(name)
                    .file_name()
                    .and_then(|s| s.to_str())
                    .unwrap_or(name);
                if name == expected_filename || base == expected_filename {
                    return Some(hex);
                }
            }
            None => {
                single_hex = Some(hex);
            }
        }
    }
    if line_count == 1 {
        single_hex
    } else {
        None
    }
}

pub(crate) fn verify_downloaded_geodata(
    name: &str,
    stage_dir: &std::path::Path,
    proxy: Option<&str>,
    app: Option<&tauri::AppHandle>,
) -> Result<PathBuf, String> {
    let url = format!(
        "https://github.com/Loyalsoldier/v2ray-rules-dat/releases/latest/download/{name}"
    );
    let sum_url = format!("{url}.sha256sum");
    let dst = stage_dir.join(name);
    let sum_dst = stage_dir.join(format!("{name}.sha256sum"));
    if let Some(handle) = app {
        let _ = handle.emit(
            "netd://geodata-progress",
            serde_json::json!({
                "file": name,
                "stage": "downloading",
                "downloaded_bytes": 0,
                "total_bytes": Option::<u64>::None,
                "percent": Option::<u8>::None,
            }),
        );
    }
    let mut last_pct: Option<u8> = None;
    let mut last_emit = std::time::Instant::now();
    download_file_with_progress(&url, &dst, proxy, |downloaded, total| {
        if let Some(handle) = app {
            let pct = total
                .filter(|&t| t > 0)
                .map(|t| ((downloaded.saturating_mul(100)) / t).min(100) as u8);
            let should_emit = match (pct, last_pct) {
                (Some(p), Some(prev)) if p != prev => true,
                (Some(_), None) => true,
                _ => last_emit.elapsed() >= Duration::from_millis(200),
            };
            if should_emit {
                last_pct = pct;
                last_emit = std::time::Instant::now();
                let _ = handle.emit(
                    "netd://geodata-progress",
                    serde_json::json!({
                        "file": name,
                        "stage": "downloading",
                        "downloaded_bytes": downloaded,
                        "total_bytes": total,
                        "percent": pct,
                    }),
                );
            }
        }
    })?;
    if let Some(handle) = app {
        let _ = handle.emit(
            "netd://geodata-progress",
            serde_json::json!({
                "file": name,
                "stage": "verifying",
            }),
        );
    }
    curl_download_file(&sum_url, &sum_dst, proxy).map_err(|e| {
        if ui_is_en() {
            format!("Failed to download {name}.sha256sum: {e}")
        } else {
            format!("下载 {name}.sha256sum 校验文件失败: {e}")
        }
    })?;
    let meta = fs::metadata(&dst).map_err(|e| {
        if ui_is_en() {
            format!("Failed to read {name} size: {e}")
        } else {
            format!("读取 {name} 大小失败: {e}")
        }
    })?;
    if meta.len() < 64 * 1024 {
        return Err(if ui_is_en() {
            format!("Downloaded {name} is too small ({} bytes); aborted", meta.len())
        } else {
            format!("下载的 {name} 文件过小（{} 字节），已中止更新", meta.len())
        });
    }
    let sum_text = fs::read_to_string(&sum_dst).map_err(|e| {
        if ui_is_en() {
            format!("Failed to read {name}.sha256sum: {e}")
        } else {
            format!("读取 {name}.sha256sum 失败: {e}")
        }
    })?;
    let expected = parse_sha256sum_for(&sum_text, name).ok_or_else(|| {
        if ui_is_en() {
            format!("Invalid or missing checksum entry in {name}.sha256sum")
        } else {
            format!("{name}.sha256sum 中缺少有效校验值，已中止更新")
        }
    })?;
    let actual = sha256_file(&dst)?;
    if actual != expected {
        return Err(if ui_is_en() {
            format!("{name} SHA-256 verification mismatch; aborted")
        } else {
            format!("{name} SHA-256 校验不匹配，已中止更新")
        });
    }
    Ok(dst)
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
            return Err(bi(
                "未找到 netd.exe 服务程序，请重新运行 Netd 安装包",
                "netd.exe service binary not found; please re-run the Netd installer",
            ).to_owned());
        }
    };

    // Stage in the current user's private LOCALAPPDATA directory (never world-writable C:\Users\Public)
    let stage = private_user_work_dir("stage");
    let _ = fs::remove_dir_all(&stage);
    let stage_sidecars = stage.join("sidecars");
    fs::create_dir_all(&stage_sidecars).map_err(|e| format!("{}: {e}", bi("创建临时目录失败", "Failed to create staging directory")))?;

    let active_proxy = active_http_proxy();

    // Step 1: Always stage bundled Wintun 0.14.1 next to exe (or download if not bundled)
    {
        let bundled_dll = exe_dir.join("wintun.dll");
        if bundled_dll.is_file() {
            let hash = sha256_file(&bundled_dll)?;
            if hash != WINTUN_SHA256 {
                return Err(format!("{}: {hash}", bi("内置 Wintun SHA-256 校验失败", "Bundled Wintun SHA-256 mismatch")));
            }
            fs::copy(&bundled_dll, stage.join("wintun.dll"))
                .map_err(|e| format!("{}: {e}", bi("复制内置 wintun.dll 失败", "Failed to copy bundled wintun.dll")))?;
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
                .map_err(|e| format!("{}: {e}", bi("解压 Wintun 失败", "Failed to extract Wintun")))?;
            if !st.success() {
                return Err(bi("解压 wintun-0.14.1.zip 失败", "Failed to extract wintun-0.14.1.zip").to_owned());
            }
            let dll = extract_dir.join("wintun").join("bin").join("amd64").join("wintun.dll");
            if !dll.is_file() {
                return Err(bi("压缩包中缺少 amd64/wintun.dll", "Archive missing amd64/wintun.dll").to_owned());
            }
            let hash = sha256_file(&dll)?;
            if hash != WINTUN_SHA256 {
                return Err(format!("{}: {hash}", bi("Wintun SHA-256 校验失败", "Wintun SHA-256 mismatch")));
            }
            fs::copy(&dll, stage.join("wintun.dll"))
                .map_err(|e| format!("{}: {e}", bi("暂存 wintun.dll 失败", "Failed to stage wintun.dll")))?;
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
                        .map_err(|e| format!("{} {name}: {e}", bi("复制内置组件失败", "Failed to copy bundled")))?;
                }
            }
        } else {
            const XRAY_ZIP_SHA256: &str =
                "1262522266337b824f07beb8e1375786b437683b3890105469088f8e17e0a69d";
            let zip = stage.join("xray.zip");
            let extract_dir = stage.join("xray_ext");
            let _ = fs::create_dir_all(&extract_dir);
            curl_download_file(
                "https://github.com/XTLS/Xray-core/releases/download/v26.11.9/Xray-windows-64.zip",
                &zip,
                active_proxy.as_deref(),
            )?;
            let actual_sha = sha256_file(&zip)?;
            if !actual_sha.eq_ignore_ascii_case(XRAY_ZIP_SHA256) {
                let _ = fs::remove_file(&zip);
                return Err(bi(
                    "Xray-windows-64.zip SHA-256 校验失败，已终止解压",
                    "Xray-windows-64.zip SHA-256 verification failed; aborting extraction",
                )
                .to_owned());
            }
            let st = hidden_command("tar.exe")
                .args(["-xf", &zip.to_string_lossy(), "-C", &extract_dir.to_string_lossy()])
                .status()
                .map_err(|e| format!("{}: {e}", bi("解压 Xray 失败", "Failed to extract Xray")))?;
            if !st.success() {
                return Err(bi("解压 Xray-windows-64.zip 失败", "Failed to extract Xray-windows-64.zip").to_owned());
            }
            for name in ["xray.exe", "geoip.dat", "geosite.dat"] {
                let src = extract_dir.join(name);
                if src.is_file() {
                    fs::copy(&src, stage_sidecars.join(name))
                        .map_err(|e| format!("{} {name}: {e}", bi("暂存组件失败", "Failed to stage")))?;
                }
            }
        }
        let xray_exe = stage_sidecars.join("xray.exe");
        if !xray_exe.is_file() {
            return Err(bi("缺少 xray.exe", "Missing xray.exe").to_owned());
        }
        if !stage_sidecars.join("xray.manifest.json").is_file() {
            let sha256 = sha256_file(&xray_exe)?;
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
            .map_err(|e| format!("{}: {e}", bi("写入 xray.manifest.json 失败", "Failed to write xray.manifest.json")))?;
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
    fs::write(&ps1, ps_script).map_err(|e| format!("{}: {e}", bi("生成安装脚本失败", "Failed to write install script")))?;

    let elevated_ok = run_elevated_powershell_script(&ps1)?;
    let captured_err = fs::read_to_string(&err_log)
        .ok()
        .map(|s| s.trim().trim_start_matches('\u{feff}').to_owned())
        .filter(|s| !s.is_empty());
    let _ = fs::remove_dir_all(&stage);
    if !elevated_ok {
        if let Some(detail) = captured_err {
            return Err(format!("{}: {detail}", bi("部署 NetdService 失败", "Failed to deploy NetdService")));
        }
        return Err(bi(
            "未完成管理员授权（请点击 UAC 弹窗中的“是”）",
            "Administrator authorization was canceled (click Yes on the UAC prompt)",
        ).to_owned());
    }

    // Verify NetdService is actually online and reports wintun + xray ready over IPC
    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .map_err(|e| format!("{}: {e}", bi("初始化校验运行时失败", "Failed to initialize verification runtime")))?;
    let mut last_err = String::new();
    for _ in 0..20 {
        match rt.block_on(send_command(Command::Diagnostics)) {
            Ok(Response::Diagnostics { diagnostics }) => {
                if diagnostics.wintun_ready && diagnostics.xray_ready {
                    return Ok(bi("TUN 服务已就绪！", "TUN service is ready!").to_owned());
                }
                let mut missing = Vec::new();
                if !diagnostics.wintun_ready {
                    missing.push("Wintun");
                }
                if !diagnostics.xray_ready {
                    missing.push("Xray");
                }
                let sep = if ui_is_en() { ", " } else { "、" };
                return Err(format!(
                    "{}{}",
                    bi("NetdService 已启动，但仍缺少组件：", "NetdService started, but components are missing: "),
                    missing.join(sep)
                ));
            }
            Ok(_) => {}
            Err(e) => last_err = e,
        }
        std::thread::sleep(Duration::from_millis(300));
    }
    Err(if ui_is_en() {
        format!("NetdService failed to accept IPC ({last_err}). Check Windows Event Viewer or re-run the installer.")
    } else {
        format!("NetdService 未能建立 IPC 连接（{last_err}）。请查看 Windows 事件查看器或重新运行安装包。")
    })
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
    fs::create_dir_all(&user_sidecars)
        .map_err(|e| format!("{}: {e}", bi("创建扩展核心目录失败", "Failed to create sidecars directory")))?;
    let user_exe = user_sidecars.join("sing-box.exe");

    let stage = private_user_work_dir("singbox-stage");
    let _ = fs::remove_dir_all(&stage);
    fs::create_dir_all(&stage)
        .map_err(|e| format!("{}: {e}", bi("创建临时目录失败", "Failed to create staging directory")))?;

    let staged_exe = if let Some(raw_local) = local_path.as_deref().map(str::trim).filter(|s| !s.is_empty()) {
        let src = PathBuf::from(raw_local.trim_matches('"'));
        if !src.is_file() {
            let _ = fs::remove_dir_all(&stage);
            return Err(format!("{}: {}", bi("未找到本地文件", "Local file not found"), src.display()));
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
        let zip_hash = sha256_file(&zip)?;
        if zip_hash != SINGBOX_ZIP_SHA256 {
            let _ = fs::remove_dir_all(&stage);
            return Err(if ui_is_en() {
                format!("sing-box v{SINGBOX_VERSION} archive SHA-256 mismatch: expected {SINGBOX_ZIP_SHA256}, got {zip_hash}")
            } else {
                format!("sing-box v{SINGBOX_VERSION} 压缩包 SHA-256 校验失败: 预期 {SINGBOX_ZIP_SHA256}, 实际 {zip_hash}")
            });
        }
        let st = hidden_command("tar.exe")
            .args(["-xf", &zip.to_string_lossy(), "-C", &extract_dir.to_string_lossy()])
            .status()
            .map_err(|e| format!("{}: {e}", bi("解压 sing-box 失败", "Failed to extract sing-box")))?;
        if !st.success() {
            let _ = fs::remove_dir_all(&stage);
            return Err(bi("解压 sing-box 压缩包失败", "Failed to extract sing-box archive").to_owned());
        }
        find_file_recursive(&extract_dir, "sing-box.exe")
            .ok_or_else(|| bi("压缩包中未找到 sing-box.exe", "sing-box.exe not found in archive").to_owned())?
    };

    // Download .srs rule-sets while any existing local proxy is still running.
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
        bi(
            "。部分规则集尚未下载，使用对应规则前请更新规则库或手动补齐 .srs 文件",
            ". Some .srs rule-sets could not be downloaded; update rule databases before using rule mode.",
        )
    };

    struct SingboxInstallGuard;
    impl Drop for SingboxInstallGuard {
        fn drop(&mut self) {
            INSTALLING_SINGBOX.store(false, std::sync::atomic::Ordering::SeqCst);
        }
    }
    let local_was_running = is_local_core_running();
    INSTALLING_SINGBOX.store(true, std::sync::atomic::Ordering::SeqCst);
    let _install_guard = SingboxInstallGuard;

    // Stop any running local core before replacing user_exe so Windows doesn't throw sharing violation (OS Error 32)
    stop_local_core();
    let copy_res = fs::copy(&staged_exe, &user_exe)
        .map_err(|e| format!("{}: {e}", bi("写入 sing-box.exe 失败", "Failed to install sing-box.exe")));
    if let Err(err) = copy_res {
        if local_was_running && let Ok(store) = load_profiles() {
            let _ = start_local_core_for_store(&store);
        }
        let _ = fs::remove_dir_all(&stage);
        return Err(err);
    }

    let sha256 = sha256_file(&user_exe)?;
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
    .map_err(|e| format!("{}: {e}", bi("生成 sing-box.manifest.json 失败", "Failed to write sing-box.manifest.json")))?;

    // Also deploy to C:\ProgramData\Netd\sidecars for TUN mode NetdService verification
    let ps1 = stage.join("deploy-singbox.ps1");
    let exe_esc = user_exe.display().to_string().replace('\'', "''");
    let mf_esc = manifest_stage.display().to_string().replace('\'', "''");
    let mut ps_lines = vec![
        "$ErrorActionPreference = 'Stop'".to_owned(),
        "$wasRunning = $false".to_owned(),
        "$svc = Get-Service -Name 'NetdService' -ErrorAction SilentlyContinue".to_owned(),
        "if ($svc -and $svc.Status -ne 'Stopped') { $wasRunning = ($svc.Status -eq 'Running'); Stop-Service -Name 'NetdService' -Force -ErrorAction SilentlyContinue; try { $svc.WaitForStatus('Stopped', [TimeSpan]::FromSeconds(15)) } catch {} }".to_owned(),
        "try {".to_owned(),
        "  New-Item -ItemType Directory -Path 'C:\\ProgramData\\Netd\\sidecars' -Force | Out-Null".to_owned(),
        "  & icacls.exe 'C:\\ProgramData\\Netd' /setowner '*S-1-5-32-544' /T /C | Out-Null".to_owned(),
        "  if ($LASTEXITCODE -ne 0) { throw \"icacls /setowner failed ($LASTEXITCODE)\" }".to_owned(),
        "  & icacls.exe 'C:\\ProgramData\\Netd' /inheritance:r /grant:r '*S-1-5-18:(OI)(CI)F' '*S-1-5-32-544:(OI)(CI)F' | Out-Null".to_owned(),
        "  if ($LASTEXITCODE -ne 0) { throw \"icacls /grant failed ($LASTEXITCODE)\" }".to_owned(),
        format!("  Copy-Item -LiteralPath '{exe_esc}' -Destination 'C:\\ProgramData\\Netd\\sidecars\\sing-box.exe' -Force"),
        "  & icacls.exe 'C:\\ProgramData\\Netd\\sidecars\\sing-box.exe' /reset | Out-Null".to_owned(),
        "  if ($LASTEXITCODE -ne 0) { throw \"icacls /reset sing-box.exe failed ($LASTEXITCODE)\" }".to_owned(),
        format!("  Copy-Item -LiteralPath '{mf_esc}' -Destination 'C:\\ProgramData\\Netd\\sidecars\\sing-box.manifest.json' -Force"),
        "  & icacls.exe 'C:\\ProgramData\\Netd\\sidecars\\sing-box.manifest.json' /reset | Out-Null".to_owned(),
        "  if ($LASTEXITCODE -ne 0) { throw \"icacls /reset sing-box.manifest.json failed ($LASTEXITCODE)\" }".to_owned(),
    ];
    for srs in ["geosite-cn.srs", "geoip-cn.srs", "geosite-category-ads-all.srs"] {
        let src = user_sidecars.join(srs);
        if is_srs_file(&src) {
            let src_esc = src.display().to_string().replace('\'', "''");
            ps_lines.push(format!(
                "  if (Test-Path -LiteralPath '{src_esc}') {{ Copy-Item -LiteralPath '{src_esc}' -Destination 'C:\\ProgramData\\Netd\\sidecars\\{srs}' -Force; & icacls.exe 'C:\\ProgramData\\Netd\\sidecars\\{srs}' /reset | Out-Null }}"
            ));
        }
    }
    ps_lines.push("} finally {".to_owned());
    ps_lines.push("  if ($wasRunning) { Start-Service -Name 'NetdService' -ErrorAction SilentlyContinue }".to_owned());
    ps_lines.push("}".to_owned());
    fs::write(&ps1, format!("\u{feff}{}", ps_lines.join("\r\n")))
        .map_err(|e| format!("{}: {e}", bi("生成部署脚本失败", "Failed to generate deployment script")))?;

    let elevated_ok = run_elevated_powershell_script(&ps1).unwrap_or(false);
    let _ = fs::remove_dir_all(&stage);

    if elevated_ok {
        let _ = fs::write(user_sidecars.join("sing-box.tun-ready"), &sha256);
    }
    if local_was_running && let Ok(store) = load_profiles() {
        let _ = start_local_core_for_store(&store);
    }

    if elevated_ok {
        Ok(if ui_is_en() {
            format!(
                "sing-box v{SINGBOX_VERSION} deployed to TUN service directory (SHA-256: {}...){rules_status}",
                &sha256[..12]
            )
        } else {
            format!(
                "sing-box v{SINGBOX_VERSION} 扩展核心已部署到 TUN 服务目录（SHA-256: {}...）{rules_status}",
                &sha256[..12]
            )
        })
    } else {
        Ok(if ui_is_en() {
            format!("sing-box v{SINGBOX_VERSION} installed to user directory (authorize UAC to deploy for TUN mode){rules_status}")
        } else {
            format!("sing-box v{SINGBOX_VERSION} 已安装到用户目录（如需 TUN 模式请授权 UAC 安装）{rules_status}")
        })
    }
}

/// Ensures sing-box binary `.srs` rule-sets are present in `%LOCALAPPDATA%\Netd\sidecars\`
/// (downloading through the active local proxy when available) and elevates to sync them
/// into the protected `C:\ProgramData\Netd\sidecars\` directory for `NetdService`.
#[cfg(windows)]
pub(crate) fn sync_singbox_rulesets_to_programdata_sync() -> Result<usize, String> {
    let active_proxy = active_http_proxy();
    let user_sidecars = private_user_work_dir("sidecars");
    fs::create_dir_all(&user_sidecars)
        .map_err(|e| format!("{}: {e}", bi("创建规则库目录失败", "Failed to create rule data directory")))?;
    let all_tags = ["geosite-cn", "geoip-cn", "geosite-category-ads-all"];
    ensure_singbox_rulesets(&user_sidecars, active_proxy.as_deref(), &all_tags, false);

    let required = ["geosite-cn.srs", "geoip-cn.srs"];
    let missing_required: Vec<&str> = required
        .into_iter()
        .filter(|name| !is_srs_file(&user_sidecars.join(name)))
        .collect();
    if !missing_required.is_empty() {
        return Err(if ui_is_en() {
            format!(
                "Missing required sing-box rule-sets ({}). Connect System Proxy or check network access, then retry.",
                missing_required.join(", ")
            )
        } else {
            format!(
                "缺少必要的 sing-box 分流规则集（{}）。请先开启系统代理或检查网络连接后重试。",
                missing_required.join("、")
            )
        });
    }

    let stage = private_user_work_dir("srs-stage");
    let _ = fs::remove_dir_all(&stage);
    fs::create_dir_all(&stage)
        .map_err(|e| format!("{}: {e}", bi("创建临时目录失败", "Failed to create staging directory")))?;
    let ps1 = stage.join("sync-srs.ps1");
    let mut ps_lines = vec![
        "$ErrorActionPreference = 'Stop'".to_owned(),
        "New-Item -ItemType Directory -Path 'C:\\ProgramData\\Netd\\sidecars' -Force | Out-Null".to_owned(),
    ];
    let mut copied = 0usize;
    for srs in ["geosite-cn.srs", "geoip-cn.srs", "geosite-category-ads-all.srs"] {
        let src = user_sidecars.join(srs);
        if is_srs_file(&src) {
            copied += 1;
            let src_esc = src.display().to_string().replace('\'', "''");
            ps_lines.push(format!(
                "Copy-Item -LiteralPath '{src_esc}' -Destination 'C:\\ProgramData\\Netd\\sidecars\\{srs}' -Force; & icacls.exe 'C:\\ProgramData\\Netd\\sidecars\\{srs}' /reset | Out-Null"
            ));
        }
    }
    let write_res = fs::write(&ps1, format!("\u{feff}{}", ps_lines.join("\r\n")))
        .map_err(|e| format!("{}: {e}", bi("生成规则同步脚本失败", "Failed to write rule-set sync script")));
    if let Err(err) = write_res {
        let _ = fs::remove_dir_all(&stage);
        return Err(err);
    }
    let ok = run_elevated_powershell_script(&ps1).unwrap_or(false);
    let _ = fs::remove_dir_all(&stage);
    if !ok {
        return Err(bi(
            "未完成规则集同步授权（请在管理员 UAC 弹窗点击“是”）",
            "Rule-set sync authorization was canceled (click Yes on the UAC prompt)",
        )
        .to_owned());
    }
    Ok(copied)
}


/// Downloads the latest `geoip.dat` and `geosite.dat` from `Loyalsoldier/v2ray-rules-dat`
/// (verified against `.sha256sum`) into `%LOCALAPPDATA%\Netd\sidecars\` and syncs to
/// `C:\ProgramData\Netd\sidecars\` when present.
#[cfg(windows)]
fn update_geodata_with_options(app: Option<&tauri::AppHandle>, allow_uac_sync: bool) -> Result<String, String> {
    let active_proxy = active_http_proxy();
    let user_sidecars = private_user_work_dir("sidecars");
    fs::create_dir_all(&user_sidecars)
        .map_err(|e| format!("{}: {e}", bi("创建规则库目录失败", "Failed to create rule data directory")))?;
    let stage = private_user_work_dir("geo-stage");
    let _ = fs::remove_dir_all(&stage);
    fs::create_dir_all(&stage)
        .map_err(|e| format!("{}: {e}", bi("创建临时目录失败", "Failed to create staging directory")))?;

    let download_res = (|| -> Result<(), String> {
        for name in ["geoip.dat", "geosite.dat"] {
            let verified_dst =
                verify_downloaded_geodata(name, &stage, active_proxy.as_deref(), app)?;
            fs::copy(&verified_dst, user_sidecars.join(name))
                .map_err(|e| format!("{} {name}: {e}", bi("写入用户目录失败", "Failed to write user data file")))?;
        }
        Ok(())
    })();
    if let Err(err) = download_res {
        let _ = fs::remove_dir_all(&stage);
        return Err(err);
    }

    let srs_tags = ["geosite-cn", "geoip-cn", "geosite-category-ads-all"];
    let srs_ready =
        ensure_singbox_rulesets(&user_sidecars, active_proxy.as_deref(), &srs_tags, true);

    let mut pd_synced = false;
    let has_pd = protected_programdata_sidecars_present();
    if allow_uac_sync && has_pd {
        let geoip_esc = stage.join("geoip.dat").to_string_lossy().replace('\'', "''");
        let geosite_esc = stage.join("geosite.dat").to_string_lossy().replace('\'', "''");
        let ps1 = stage.join("sync-geo.ps1");
        let mut ps_lines = vec![
            "$ErrorActionPreference = 'Stop'".to_owned(),
            "if (Test-Path -LiteralPath 'C:\\ProgramData\\Netd') { New-Item -ItemType Directory -Path 'C:\\ProgramData\\Netd\\sidecars' -Force | Out-Null }".to_owned(),
            format!("Copy-Item -LiteralPath '{geoip_esc}' -Destination 'C:\\ProgramData\\Netd\\sidecars\\geoip.dat' -Force; & icacls.exe 'C:\\ProgramData\\Netd\\sidecars\\geoip.dat' /reset | Out-Null"),
            format!("Copy-Item -LiteralPath '{geosite_esc}' -Destination 'C:\\ProgramData\\Netd\\sidecars\\geosite.dat' -Force; & icacls.exe 'C:\\ProgramData\\Netd\\sidecars\\geosite.dat' /reset | Out-Null"),
        ];
        for srs in ["geosite-cn.srs", "geoip-cn.srs", "geosite-category-ads-all.srs"] {
            let src = user_sidecars.join(srs);
            if is_srs_file(&src) {
                let src_esc = src.display().to_string().replace('\'', "''");
                ps_lines.push(format!(
                    "if (Test-Path -LiteralPath '{src_esc}') {{ Copy-Item -LiteralPath '{src_esc}' -Destination 'C:\\ProgramData\\Netd\\sidecars\\{srs}' -Force; & icacls.exe 'C:\\ProgramData\\Netd\\sidecars\\{srs}' /reset | Out-Null }}"
                ));
            }
        }
        let script = format!("\u{feff}{}", ps_lines.join("\r\n"));
        if fs::write(&ps1, script).is_ok() {
            pd_synced = run_elevated_powershell_script(&ps1).unwrap_or(false);
        }
    }

    let _ = fs::remove_dir_all(&stage);
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| d.as_secs());
    if let Ok(store_path) = default_store_path() {
        let _ = ProfileStore::edit(&store_path, |store| {
            store.routing.geo_last_updated_secs = now;
            Ok(())
        });
    }
    if let Some(handle) = app {
        let _ = handle.emit(
            "netd://geodata-progress",
            serde_json::json!({ "file": "", "stage": "done" }),
        );
    }
    if has_pd && !pd_synced {
        Ok(if ui_is_en() {
            format!("Verified & updated user GeoIP/GeoSite and {srs_ready}/{} .srs sets (TUN service directory sync not authorized)", srs_tags.len())
        } else {
            format!("已校验并更新用户目录 GeoIP / GeoSite 及 {srs_ready}/{} 项 .srs 规则集（TUN 服务目录未授权同步）", srs_tags.len())
        })
    } else {
        Ok(if ui_is_en() {
            format!("Verified & updated GeoIP/GeoSite and {srs_ready}/{} .srs rule-sets; applies on next reconnect", srs_tags.len())
        } else {
            format!("已校验并更新最新 GeoIP / GeoSite 及 {srs_ready}/{} 项 .srs 规则集，下次切换节点或重启代理生效", srs_tags.len())
        })
    }
}

#[cfg(windows)]
pub fn update_geodata_sync(app: Option<&tauri::AppHandle>) -> Result<String, String> {
    update_geodata_with_options(app, true)
}

#[cfg(windows)]
pub(crate) fn update_geodata_background(app: Option<&tauri::AppHandle>) -> Result<String, String> {
    update_geodata_with_options(app, false)
}

pub fn check_updates_sync() -> Result<netd_profiles::update::UpdateInfo, String> {
    let proxy = active_http_proxy();
    let channel = load_profiles()
        .map(|s| s.routing.update_channel)
        .unwrap_or_else(|_| "stable".to_owned());
    netd_profiles::update::check_release_for_channel(
        env!("CARGO_PKG_VERSION"),
        &channel,
        proxy.as_deref(),
    )
    .map_err(|e| format!("{}: {e}", bi("检查更新失败", "Failed to check updates")))
}

#[cfg(windows)]
pub fn download_and_install_update_sync(
    app: Option<&tauri::AppHandle>,
    installer_url: String,
    sha256sums_url: Option<String>,
    filename: String,
) -> Result<String, String> {
    if !netd_profiles::update::is_trusted_asset_url(&installer_url) {
        return Err(bi(
            "拒绝下载非官方发布源的安装包",
            "Refused installer download from untrusted source",
        ).to_owned());
    }
    let sums_url = sha256sums_url
        .filter(|u| netd_profiles::update::is_trusted_asset_url(u))
        .ok_or_else(|| {
            bi(
                "缺少官方 SHA256SUMS.txt 校验清单，已拒绝安装未校验更新",
                "Missing official SHA256SUMS.txt manifest; refused unverified update",
            ).to_owned()
        })?;

    let safe_name = filename
        .chars()
        .filter(|c| c.is_ascii_alphanumeric() || *c == '.' || *c == '-' || *c == '_')
        .collect::<String>();
    if !safe_name.starts_with("Netd-Setup-") || !safe_name.ends_with(".exe") {
        return Err(bi("无效的安装包文件名", "Invalid installer filename").to_owned());
    }
    let dir = private_user_work_dir("updates");
    fs::create_dir_all(&dir)
        .map_err(|e| format!("{}: {e}", bi("创建更新目录失败", "Failed to create updates directory")))?;
    let exe_path = dir.join(&safe_name);
    let sums_path = dir.join("SHA256SUMS.txt");
    let proxy = active_http_proxy();

    if let Some(handle) = app {
        let _ = handle.emit(
            "netd://update-progress",
            serde_json::json!({
                "stage": "downloading",
                "downloaded_bytes": 0u64,
                "total_bytes": serde_json::Value::Null,
                "percent": serde_json::Value::Null,
            }),
        );
    }
    download_file_with_progress(&installer_url, &exe_path, proxy.as_deref(), |downloaded, total| {
        if let Some(handle) = app {
            let percent = total
                .filter(|&t| t > 0)
                .map(|t| downloaded.saturating_mul(100).div_ceil(t).min(100));
            let _ = handle.emit(
                "netd://update-progress",
                serde_json::json!({
                    "stage": "downloading",
                    "downloaded_bytes": downloaded,
                    "total_bytes": total,
                    "percent": percent,
                }),
            );
        }
    })?;
    curl_download_file(&sums_url, &sums_path, proxy.as_deref()).map_err(|e| {
        let _ = fs::remove_file(&exe_path);
        format!("{}: {e}", bi("下载 SHA256SUMS.txt 失败，已中止更新", "Failed to download SHA256SUMS.txt; aborted"))
    })?;

    if let Some(handle) = app {
        let _ = handle.emit("netd://update-progress", serde_json::json!({ "stage": "verifying" }));
    }
    let text = fs::read_to_string(&sums_path).map_err(|e| {
        let _ = fs::remove_file(&exe_path);
        format!("{}: {e}", bi("读取 SHA256SUMS.txt 失败", "Failed to read SHA256SUMS.txt"))
    })?;
    let expected = parse_sha256sum_for(&text, &safe_name).ok_or_else(|| {
        let _ = fs::remove_file(&exe_path);
        if ui_is_en() {
            format!("Checksum for {safe_name} missing in SHA256SUMS.txt; aborted")
        } else {
            format!("SHA256SUMS.txt 中未找到 {safe_name} 的校验值，已中止更新")
        }
    })?;
    let actual = sha256_file(&exe_path).map_err(|e| {
        let _ = fs::remove_file(&exe_path);
        e
    })?;
    if actual != expected {
        let _ = fs::remove_file(&exe_path);
        return Err(bi(
            "安装包 SHA-256 校验不匹配，已中止更新",
            "Installer SHA-256 verification failed; update aborted",
        ).to_owned());
    }

    if let (Ok(store_path), Ok(data_dir)) = (default_store_path(), default_data_dir())
        && store_path.is_file()
    {
        let backup_dir = data_dir.join("backups");
        if fs::create_dir_all(&backup_dir).is_ok() {
            let backup_file = backup_dir.join(format!(
                "profiles-pre-update-v{}.json",
                env!("CARGO_PKG_VERSION")
            ));
            let _ = fs::copy(&store_path, backup_file);
        }
    }

    if let Some(handle) = app {
        let _ = handle.emit("netd://update-progress", serde_json::json!({ "stage": "launching" }));
    }

    let exe_esc = exe_path.display().to_string().replace('\'', "''");
    let launch_cmd = format!(
        "$ErrorActionPreference = 'Stop'; try {{ Start-Process -FilePath '{exe_esc}' -Verb RunAs -ArgumentList '/SILENT','/CLOSEAPPLICATIONS','/RELAUNCH' }} catch {{ exit 1 }}"
    );
    let st = hidden_command("powershell.exe")
        .args(["-NoProfile", "-WindowStyle", "Hidden", "-Command", &launch_cmd])
        .status()
        .map_err(|e| format!("{}: {e}", bi("启动安装程序失败", "Failed to launch installer")))?;
    if !st.success() {
        return Err(bi(
            "未完成更新授权（请在 UAC 弹窗点击“是”）",
            "Update authorization was canceled (click Yes on the UAC prompt)",
        ).to_owned());
    }
    // Only after UAC succeeds and installer launches, cleanly stop local core and restore WinINet system proxy.
    stop_local_core();
    restore_sysproxy_if_active();
    Ok(bi(
        "安装包已校验并启动覆盖升级，稍后将自动重启 Netd",
        "Installer verified and launched; Netd will restart shortly",
    ).to_owned())
}
