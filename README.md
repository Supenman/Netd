# Netd

[中文](README.md) | [English](README.en.md)

基于 Rust 构建的现代化代理套件，专为 **Windows 11 x64** 打造 **系统级 TUN 守护服务**、**Swiss Precision Tauri v2 桌面客户端** 以及 **CLI / MCP 控制工具**。项目采用 **MIT 许可证**，全工作区零 GPL / AGPL 依赖（CI 强制门禁）。

## 核心特性

- **极简新手优先 + 高级模式按需展开**
  - **默认极简模式**：首次安装只需 2 步完成引导，主界面只保留高频必需项（大开关、系统代理 / TUN 切换、智能分流 / 全局开关、一键导入与二维码扫码、测速与切换节点）。
  - **一键进入高级模式**：按需展开规则编排与路由溯源、实时连接监控抽屉、CLI / MCP 审批审计、FakeIP / 自定义 DNS，以及 **最终渲染配置脱敏只读预览 + 受控 JSON Patch 覆写**。
  - **四态系统托盘与节流通知**：区分「待机 / 系统代理 / TUN 全接管 / 异常与待审批告警」图标，悬停显示当前节点与实时速率，安全退出自动清理代理防断网。
- **开箱即用与三种接管模式**
  - **系统代理（WinINet，默认主力）**：免 UAC 即开即用，内置独立本地内核（SOCKS5 `127.0.0.1:10808` / HTTP `127.0.0.1:10809`），保留原有 PAC / WPAD 位标志，支持 UWP 环回豁免、休眠/切网防抖自愈与原子恢复日志。
  - **仅本地端口**：只开放本地 SOCKS5 / HTTP 代理端口，不修改系统代理设置（适合浏览器插件、终端、容器与开发工具），支持局域网共享与随机生成 Basic Auth 凭据。
  - **TUN 虚拟网卡（Windows 11）**：基于 SHA-256 校验的 Wintun 与自研纯 MIT L3-to-SOCKS5 转发栈（`smoltcp`），支持 ICMPv4/v6 `ping` 与 `tracert`、1024 活跃连接跟踪、休眠唤醒与 Wi-Fi / 以太网热切换自动重绑定、IPv4-only / 双栈自适应及伴随 IPv6 DNS 防 SMHNR 泄漏。
- **多配置集、二维码互传、双引擎与长期免维护**
  - **多配置集（Multi-Profile）独立切换**：创建、克隆、导入、重命名与一键切换多套互不串味的独立配置集（节点、订阅、分流规则、路由组均按配置集隔离），切换非空配置自动热重载，切至空配置安全断开原代理。
  - **纯 MIT 节点二维码互传**：支持任意节点一键生成 SVG 二维码导出给手机端，也支持从 Windows 剪贴板截图、`Ctrl+V` 贴图或本地图片扫码解码导入（纯仓库内 MIT 实现，零额外外部依赖）。
  - **7 日流量落盘 & 自动规则维护**：每日流量统计写入本地用户数据目录文件，清理浏览器缓存不丢，支持 GeoIP / GeoSite / `.srs` 免 UAC 定时自动更新，与订阅及远程 `proxy-providers` 定时刷新协同运行。
  - **双引擎与协议透明状态**：内置 **Xray-core（MPL-2.0）** 与 **Hysteria2（MIT）**，支持按需安装 **sing-box** 扩展内核；支持 VLESS（含 Reality / WS / gRPC / xhttp / Encryption）、VMess、Trojan、Shadowsocks、Hysteria2、WireGuard（含 `endpoints`）、SOCKS5、HTTP 及 sing-box 协议与链式代理；导入预览清晰提示 Clash `load-balance` -> `AutoFastest` 映射及尚未支持渲染的 `MASQUE` 状态。
- **精细分流、开发环境共存与安全防泄漏**
  - **用途路由组 & 开发环境共存预设**：支持按域名、IP/CIDR、Windows 应用名/路径与端口绑定独立出口、自动最快节点（30ms 滞回）、`Fallback` 或直连/拦截；内置 WSL2（识别 NAT/Mirrored `.wslconfig`）、Docker Desktop、Hyper-V、RFC1918 内网与 Tailscale/WARP 一键绕过预设。
  - **每组出口锁（Exit Lock）& WFP Kill-Switch**：每组出口锁在直连模式下也不降级；使用 `FWPM_SESSION_FLAG_DYNAMIC` 动态防火墙会话，进程强退或卸载后自动清理，绝不残留断网规则；支持 FakeIP（`198.18.0.0/15`）及 DoH/DoT/DoQ 加密 DNS。
- **桌面端体验、诊断与自动化生态**
  - **Swiss Precision 仪表盘**：支持 **浅色 / 深色 / 跟随系统** 与完整 **zh-CN / en-US 双语**（CI 校验 429 个词条对称与 EN 零中文泄漏），支持连接详情抽屉、批量快捷加规则、设置跨标签实时过滤、`Ctrl+K` 命令面板、`Ctrl+F` 搜索聚焦与 `?` 快捷键一览。
  - **开发、同步与运维工具**：PowerShell / CMD / Bash 代理命令复制、Git 全局代理、WebDAV 加密云同步（DPAPI + 可选 CNG AES-256-GCM）、一键网络急救箱、脱敏诊断包导出与 SHA-256 校验覆盖升级。
  - **CLI 与 MCP Server**：`netd-cli` 与标准 MCP stdio 服务端（`netd-cli mcp`，共 14 个工具），写操作支持三态授权（`deny` / `ask` 120s 原子审批单 / `allow`）与轮转审计日志。

## 快速开始

### 方式一：桌面客户端安装（推荐）

前往 [GitHub Releases](https://github.com/Supenman/Netd/releases) 下载 Windows 11 x64 安装包：

- **Windows 11 x64**：运行 `Netd-Setup-*.exe`（或便携版 `Netd-Portable-x64.zip`）。安装程序内置 Wintun、Xray-core 与 Hysteria2，会自动部署 `NetdService` 并设置受保护的 `C:\ProgramData\Netd` 权限。支持无感覆盖升级与干净卸载（自动停服删注册表自启与 URL 协议并保留用户配置）。
- 个人及朋友测试验收请直接对照 [**Windows 11 真机 5 分钟白话验收清单**](docs/v1.9-win11-acceptance.md)。

### 方式二：独立守护服务（Windows 纯命令行 / 手动部署）

1. 在管理员终端运行一次 `netd --console`，自动初始化受 ACL 保护的 `C:\ProgramData\Netd` 数据目录。
2. 从 [wintun.net](https://www.wintun.net/) 下载官方 **Wintun 0.14.1 amd64** 并将 `wintun.dll` 放置于 `C:\ProgramData\Netd\wintun.dll`（加载前强制校验 SHA-256），或运行 `scripts/service/setup-wintun.ps1`。
3. 创建 `C:\ProgramData\Netd\netd.local.toml`（可用 `netd --check-config` 校验，或通过 `scripts/service/apply-config.ps1` 安装）：

```toml
upstream = "<SOCKS5 代理 IP>:<端口>"
dns_server = "<可通过代理访问的 DNS 服务器 IP>"
# username = "<可选 SOCKS5 用户名>"
# password = "<可选 SOCKS5 密码>"
# strict_dns = true
# dns_bypass_apps = ["C:\\Path\\To\\AllowedApp.exe"]
# bypass_cidrs = ["10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16"]
```

关于托管外部代理内核的详细配置，请参阅 [Phase 3 Sidecar 指南](docs/phase3-sidecar-guide.md)。

## 命令行与 MCP 自动化（`netd-cli`）

`netd-cli` 支持 `--json`、`--version` / `-V` 以及人类可读终端输出：

```powershell
# 隧道状态、诊断、连接管理与内核状态
netd-cli status
netd-cli diagnostics
netd-cli connections
netd-cli kill-connections [<id>]
netd-cli singbox-status

# 多配置集、节点二维码与 7 日磁盘流量历史
netd-cli profiles [list | create <name> | rename <id> <name> | switch <id> | delete <id>]
netd-cli qr [<id-or-name>] [--svg]
netd-cli traffic [--days <n>]
netd-cli traffic clear

# 节点、模式与分流规则管理
netd-cli nodes --json
netd-cli switch <node-id-or-name>
netd-cli chain <node-id-or-name> <relay-id-or-name|none>
netd-cli mode <global|rule|direct>
netd-cli route test <domain-or-url> [--app <process.exe>]
netd-cli route add <proxy|direct|block> <target>
netd-cli route groups
netd-cli route lock <group-id>
netd-cli route unlock <group-id>
netd-cli route shadows

# MCP stdio 服务端与权限/审批/审计管理（默认 deny）
netd-cli mcp
netd-cli mcp-policy [deny|ask|allow]
netd-cli mcp-pending
netd-cli mcp-approve <ticket-id>
netd-cli mcp-deny <ticket-id>
netd-cli mcp-audit [--limit 20]
```

## 架构与模块说明

| 模块 | 产物 / 位置 | 职责说明 |
| --- | --- | --- |
| `crates/daemon` | `netd` | Windows 高权限守护服务（`LocalSystem`）：Wintun 网卡、系统路由、DNS 防护、动态 WFP、纯 MIT `smoltcp` L3 转发栈（含 ICMPv4/v6 `ping`/`tracert` 与 1024 会话跟踪）及 `CoreDriver` 监管 |
| `crates/netctl` | 库 | 带原子恢复日志的 Windows 网络控制、SHA-256 校验 Wintun 加载、`NotifyRouteChange2` 网卡热切换与动态 WFP 策略 |
| `crates/protocol` | 库 | 基于 SDDL 鉴权命名管道（`\\.\pipe\netd-ipc`）的定长帧 JSON IPC 协议 |
| `crates/cli` | `netd-cli` | 无特权 CLI（含多配置集 / 流量统计 / 二维码子命令）与 14 工具 MCP stdio 服务端（参数预校验、三态审批流、轮转审计日志） |
| `crates/sysproxy` | `netd-sysproxy` | 用户态 WinINet 系统代理管理器，自带独立恢复日志、PAC/WPAD 保留、UWP 环回豁免、剪贴板 DIB 位图读取、`watch` 守护与原生桌面通知 |
| `crates/sidecar` | 库 | 经 SHA-256 校验、低完整性受限令牌与 `KILL_ON_JOB_CLOSE` Job Object 监管的外部内核运行器 |
| `crates/profiles` | 库 | 模块化配置与内核生态库：`store` / `profile_sets` / `traffic` / `qr` / `share` / `render` / `xray` / `singbox` / `routing` / `parser` / `clash_yaml` / `mcp` / `probe` / `webdav` / `secrets` / `http` / `update` |
| `apps/desktop` | `netd-desktop` | 模块化 Windows 11 Tauri v2 桌面应用（后端 `src-tauri/src/backend/*`，内置 `--smoke-test` 自检、四态托盘与静态前端 `ui/js/*` + `ui/app.js`） |

更详细的系统设计与后续规划请参阅 [架构文档](docs/architecture.md)、[Windows 构建指南](apps/desktop/README.md)、[Windows 11 5 分钟验收清单](docs/v1.9-win11-acceptance.md)、[v1.9 路线图](docs/v1.9-roadmap.md)、[贡献指南](CONTRIBUTING.md) 与 [更新日志](CHANGELOG.md)。

## 从源码构建与测试

### Windows 11 x64

```powershell
# 运行工作区与桌面壳层测试
cargo test --workspace --target x86_64-pc-windows-msvc --locked
cargo test --manifest-path apps/desktop/src-tauri/Cargo.toml --target x86_64-pc-windows-msvc --locked

# 构建发布二进制与桌面客户端并运行自检
cargo build --workspace --release --target x86_64-pc-windows-msvc --locked
cargo build --manifest-path apps/desktop/src-tauri/Cargo.toml --release --target x86_64-pc-windows-msvc --locked
.\apps\desktop\src-tauri\target\x86_64-pc-windows-msvc\release\netd-desktop.exe --smoke-test
```

### 共享逻辑库 & 前端静态 / UI 回归（CI 门禁）

```bash
# 运行共享配置/协议/CLI/系统代理核心测试
cargo test --locked -p netd-profiles -p netd-protocol -p netd-cli
cargo test --locked -p netd-sysproxy --lib

# 校验前端 JS 语法、双语覆盖率门禁与 Playwright 端到端回归
for f in apps/desktop/ui/*.js apps/desktop/ui/js/*.js; do node --check "$f"; done
python3 apps/desktop/tests/check_i18n.py
python3 apps/desktop/tests/ui_regression.py
```

## 服务部署、安装包与验收演练

- **CI 自动化安装/升级/卸载与桌面自检演练**：每次推送 `main` 时，Windows CI 自动执行 `netd.iss` 编译 → 静默安装 → `NetdService` 与 `netd-desktop.exe --smoke-test` 校验 → `--minimized` 存活检查 → 带进程覆盖升级与升级后自检 → 干净卸载（校验服务删除与开机自启/URL 协议注册表清理并保留用户配置）；UI CI 自动校验共享核心测试、JS 语法、`check_i18n.py` 与 Playwright 回归。
- **Windows 服务手动脚本**（管理员 PowerShell）：
  - 安装并启动：`scripts/service/install-service.ps1 -SourceDir .\target\x86_64-pc-windows-msvc\release -StartNow`
  - 应用配置：`scripts/service/apply-config.ps1 -ConfigFile <draft.toml>`
  - 卸载服务：`scripts/service/uninstall-service.ps1`
- **Windows 11 实机验收套件与清单**：个人及朋友实机验证按 [**Windows 11 5 分钟白话验收清单**](docs/v1.9-win11-acceptance.md) 操作；深度压测可在管理员 PowerShell 运行 `scripts/verify-all.ps1`（覆盖崩溃恢复、反复启停、长稳压测与内存基线）。

## 许可证与第三方声明

- 本项目源代码基于 **MIT License** 开源，详见 [LICENSE](LICENSE)。
- 第三方依赖与内置二进制组件说明请参阅 [THIRD_PARTY_NOTICES.md](THIRD_PARTY_NOTICES.md)。
