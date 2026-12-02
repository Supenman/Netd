# Netd Phase 3 外部内核 Sidecar 接入指南（以 Xray-core 为例）

Netd 支持在 `C:\ProgramData\Netd` 受保护目录下托管外部代理内核（如 MPL-2.0 的 `Xray-core`）：

- **安全启动**：通过 `crates/sidecar` 核验清单 SHA-256、剥离高权限令牌（`CreateRestrictedToken`）并绑定 `JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE` Job Object——强杀 `netd` 时由 Windows 内核自动销毁子进程。
- **不中断 TUN 自动拉起**：运行期外部内核意外退出时，`SidecarSupervisor` 在 60 秒滑窗预算内原地重新校验哈希并重启内核，**Wintun 网卡、路由与 DNS 保持在线不重建**，`netd-cli diagnostics` 中的 `sidecar_restarts` 会记录重启次数。

## 1. 准备清单文件 `C:\ProgramData\Netd\sidecars\xray.manifest.json`

先在 PowerShell 计算官方 `xray.exe` 的 SHA-256：

```powershell
(Get-FileHash "C:\ProgramData\Netd\sidecars\xray.exe" -Algorithm SHA256).Hash.ToLowerInvariant()
```

写入清单文件：

```json
{
  "name": "xray-core",
  "version": "1.8.24",
  "license": "MPL-2.0",
  "executable_rel_path": "sidecars/xray.exe",
  "sha256": "<64位小写SHA256>"
}
```

## 2. 在 `C:\ProgramData\Netd\netd.local.toml` 启用 `[sidecar]` 与 `strict_dns`

```toml
upstream = "127.0.0.1:10808"
dns_server = "1.1.1.1"
strict_dns = true

[sidecar]
manifest = "sidecars/xray.manifest.json"
args = ["run", "-c", "C:\\ProgramData\\Netd\\sidecars\\xray.local.json"]
# 将远程代理节点的数字 IP 填入此处，Netd 会自动为其固定直连旁路路由并在切网时刷新
extra_bypass_ips = ["203.0.113.10"]
max_restarts = 5
```

## 3. 验收要点

1. 运行 `netd-cli start` 后，通过 `netd-cli diagnostics` 确认 `phase = "active"`、`strict_dns = true`、`bypass_routes >= 1`。
2. 强杀 `xray.exe` 子进程，观察 `netd-cli diagnostics` 中 `phase` 保持 `active`、`sidecar_restarts` 递增为 `1`，新连接在数秒内自动恢复。
3. 强杀 `netd.exe`（`taskkill /F`），确认 `xray.exe` 随 Job Object 关闭立即退出且无残留 Wintun 网卡与 WFP 规则。
