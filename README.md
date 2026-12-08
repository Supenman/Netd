# Netd

基于 Rust 构建的现代化代理套件，提供 **Windows 11 x64 系统级 TUN 守护服务**、**Windows / Linux 跨平台 Tauri v2 桌面客户端** 以及 **CLI / MCP 控制工具**。项目采用 **MIT 许可证**，全工作区零 GPL / AGPL 依赖。

## 核心特性

- **开箱即用与三种接管模式**
  - **系统代理（WinINet）**：免 UAC 即开即用，内置独立本地内核（SOCKS5 `127.0.0.1:10808` / HTTP `127.0.0.1:10809`），支持 UWP 环回豁免与原子恢复日志。
  - **仅本地端口**：只开放本地 SOCKS5 / HTTP 代理端口，不修改系统代理设置（支持 Windows 与 Linux，适合浏览器插件、终端与开发工具）。
  - **TUN 虚拟网卡（Windows）**：基于 Wintun 与自研纯 MIT L3-to-SOCKS5 转发栈（`smoltcp`），全面接管终端、Docker、游戏及不遵循系统代理的应用，支持 Wi-Fi / 有线网卡热切换自动重绑定。
- **双引擎与全协议支持**
  - 内置 **Xray-core（MPL-2.0）** 与 **Hysteria2（MIT）**，并支持按需安装 **sing-box** 扩展内核（所有外部内核均经 SHA-256 校验，在受限令牌 + `KILL_ON_JOB_CLOSE` Job Object 沙箱中运行）。
  - 支持协议：VLESS（含 Reality / WS / gRPC / xhttp / Encryption）、VMess、Trojan、Shadowsocks、Hysteria2、WireGuard、SOCKS5、HTTP，以及经 sing-box 支持的 AnyTLS、TUIC、ShadowTLS、Hysteria1、SSH 与链式代理（`dialer_proxy`）。
  - 支持订阅格式：Clash YAML（完整支持 `&`/`*`/`<<:` 锚点合并及远程 `rule-providers` 展开）、Base64、Sing-box、SIP008、Surge、WireGuard `.conf` 与单条节点 URI；导入 Clash 配置前提供可视化差异预览。
- **精细分流与安全防泄漏**
  - **用途路由组**：支持按域名、IP/CIDR、Windows 应用名/路径（TUN）与目标端口/端口段绑定独立出口节点、自动最快节点、直连或拦截，支持优先级排序、冲突阴影检测与规则命中测试。
  - **每组出口锁（Exit Lock）**：严格防泄漏——即使切换为直连模式也不降级，当指定节点不可用时自动 Fail-Closed 拦截。
  - **WFP 防 DNS 泄漏 & Kill-Switch**：使用 `FWPM_SESSION_FLAG_DYNAMIC` 动态防火墙会话，进程异常退出后由内核自动清理，不留残余规则；支持应用直连绕过与底层直连网段。
  - **FakeIP 与加密 DNS**：支持 TUN FakeIP（`198.18.0.0/15`）及 DoH / DoT / DoQ 上游解析，自动隔离国内直连 DNS 避免回环。
- **桌面端体验与运维工具**
  - **Swiss Precision 仪表盘**：支持浅色 / 深色主题与中英双语（`zh-CN` / `en-US`），提供实时路由拓扑、双轨速率波形、7 日流量历史、实时连接监控与单条/批量断开、节点测速与后台自动故障切换、`Ctrl+K` 全局命令面板。
  - **开发与同步**：一键复制 PowerShell / CMD / Bash 代理环境变量、Git 全局代理开关、WebDAV 云同步（Windows 上使用 DPAPI 加密存储凭据）、网络健康体检与一键诊断包导出、SHA-256 校验的应用内更新。
  - **CLI 与 MCP**：提供无特权命令行工具 `netd-cli` 与标准 MCP stdio 服务端（`netd-cli mcp`），方便脚本自动化与 AI 助手集成。

## 快速开始

### 方式一：桌面客户端安装（推荐）

前往 [GitHub Releases](https://github.com/Supenman/Netd/releases) 下载最新正式版安装包：

- **Windows 11 x64**：运行 `Netd-Setup-*.exe`。安装程序内置 Wintun、Xray-core 与 Hysteria2，会自动部署 `NetdService` 并配置 `C:\ProgramData\Netd` 权限。打开桌面端后粘贴订阅链接或节点即可使用。
- **Linux x64（Debian / Ubuntu）**：安装 `.deb` 桌面包即可使用本地 SOCKS5 `:10808` / HTTP `:10809` 代理、订阅管理、分流规则与连接日志（详见 [桌面端与 Linux 构建指南](apps/desktop/README.md)）。

### 方式二：独立守护服务（纯命令行 / 手动部署）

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

关于托管外部代理内核（如 Xray-core / Hysteria2 / sing-box）的详细配置，请参阅 [Phase 3 Sidecar 指南](docs/phase3-sidecar-guide.md)。

## 架构与模块说明

| 模块 | 产物 | 职责说明 |
| --- | --- | --- |
| `crates/daemon` | `netd` | Windows 高权限守护服务（`LocalSystem`）与 `--console` 运行器：管理 Wintun、系统路由、接口 DNS、动态 WFP 防泄漏与 Kill-Switch、纯 MIT L3-to-SOCKS5 转发栈（`smoltcp`）、连接追踪及 `CoreDriver` 引擎监管 |
| `crates/netctl` | 库 | 带原子恢复日志（`C:\ProgramData\Netd\journal.json`）的 Windows 网络控制、SHA-256 校验的 Wintun 加载、`NotifyRouteChange2` 底层网卡热切换与动态 WFP 策略 |
| `crates/protocol` | 库 | 基于 SDDL 鉴权命名管道（`\\.\pipe\netd-ipc`）的定长帧 JSON IPC 协议 |
| `crates/cli` | `netd-cli` | 无特权命令行客户端（`status` / `start` / `stop` / `recover` / `diagnostics` / `connections` / `logs`，支持 `--json`）及 MCP stdio 服务端（`netd-cli mcp`） |
| `crates/sysproxy` | `netd-sysproxy` | 用户态 WinINet 系统代理管理器，自带独立恢复日志、UWP 环回豁免与 `watch` 守护模式（绝不从 Session 0 触碰 WinINet） |
| `crates/sidecar` | 库 | 经哈希校验、低完整性受限令牌与 `KILL_ON_JOB_CLOSE` Job Object 监管的外部代理内核运行器 |
| `crates/profiles` | 库 | 多协议 URI / 订阅解析、Clash YAML 与 `rule-providers` 展开、Xray / sing-box / Hysteria2 配置渲染、延迟探测、规则引擎与发布更新检查 |
| `apps/desktop` | `netd-desktop` | 无特权 Tauri v2 桌面应用（Windows 完整支持 TUN / WinINet / 本地端口与托盘，Linux 支持本地端口模式） |

更详细的系统设计请参阅 [架构文档](docs/architecture.md) 与 [更新日志](CHANGELOG.md)（当前版本由根目录 `Cargo.toml` 的 `[workspace.package]` 统一管理）。

## 路由组、应用分流与目标端口规则

在桌面端 **规则 → 路由组与分流模式** 中，可以为不同用途创建独立路由组并绑定出口策略：

- **应用分流（Windows TUN）**：每行填写一个进程名（如 `git.exe`）或可执行文件绝对路径，对 TUN 捕获的 TCP / UDP 流量生效。明确的 WFP 应用直连绕过仍具更高优先级，DNS 请求继续由 TUN DNS 通道统一处理。TUN 侧车会在本地保留 `11000–11127` 环回端口段用于应用分流组。
- **目标端口分流**：支持逗号分隔的端口或端口段（例如 `443, 8000-8100`），在 **TUN、系统代理与仅本地端口** 三种模式下均生效。
- **匹配优先级**：显式自定义域名 / IP 规则优先，其次为应用分流组，最后为常规域名 / IP / 端口路由组；同类型路由组按界面列表从上到下顺序匹配（支持 `↑` / `↓` 调整顺序）。
- **直连模式与内核说明**：在「直连」分流模式下，仅开启 **出口锁** 的路由组会继续生效；纯 SOCKS5 节点在启用分流规则时会自动借用内置 Xray 内核处理规则；旧版 Hysteria2 独立配置如需使用复杂分流规则需启用 sing-box。

## 从源码构建

### Windows 11 x64

```powershell
# 运行工作区单元测试
cargo test --workspace --target x86_64-pc-windows-msvc --locked

# 构建守护服务、CLI 与系统代理工具
cargo build --workspace --release --target x86_64-pc-windows-msvc --locked

# 构建 Tauri v2 桌面客户端
cargo build --manifest-path apps/desktop/src-tauri/Cargo.toml --release --target x86_64-pc-windows-msvc
```

### Linux x64（桌面端与核心库验证）

```bash
# 运行跨平台核心库与桌面后端测试
cargo test -p netd-profiles -p netd-protocol
cargo test --manifest-path apps/desktop/src-tauri/Cargo.toml

# 运行桌面前端 Playwright UI 回归测试
python3 apps/desktop/tests/ui_regression.py
```

Linux 桌面打包说明请参阅 [apps/desktop/README.md](apps/desktop/README.md)。

## 服务部署与验收测试

- **安装 / 卸载 Windows 服务**（管理员 PowerShell）：
  - 安装并启动：`scripts/service/install-service.ps1 -SourceDir .\target\x86_64-pc-windows-msvc\release -StartNow`
  - 应用配置：`scripts/service/apply-config.ps1 -ConfigFile <draft.toml>`
  - 卸载服务：`scripts/service/uninstall-service.ps1`
- **安装包构建（Inno Setup 6）**：使用 `scripts/installer/netd.iss`，或推送 `v*` 标签通过 `.github/workflows/windows-release.yml` 自动构建发布产物。
- **Windows 11 验收测试套件**：
  - 在停止 `NetdService` 的 Windows 11 测试机上，以管理员 PowerShell 运行 `scripts/verify-all.ps1`（覆盖崩溃恢复、反复启停、长稳压测、实时 TCP 连通性与内存基线；测试托管内核时可传 `-SidecarProcessName xray` 等参数）。
  - 分项脚本：
    - Phase 1 验收：`scripts/phase1-acceptance/verify-phase1.ps1 -Mode All|ForceKill|PrepCrash|Cycles|Soak|NetworkWatch`
    - Phase 2 内存基线：`scripts/phase2/measure-memory.ps1`
    - Phase 3 侧车验证：`scripts/phase3/verify-phase3.ps1`
  - 实机回归建议覆盖：双进程同目标的 TCP / UDP 应用分流验证、TUN 与系统代理下的端口分流对比、Wi-Fi / 以太网热切换、休眠恢复、覆盖升级与干净卸载前后的路由表 / DNS 状态核对。

## 许可证与第三方声明

- 本项目源代码基于 **MIT License** 开源，详见 [LICENSE](LICENSE)。
- 第三方依赖与内置二进制组件的许可证说明请参阅 [THIRD_PARTY_NOTICES.md](THIRD_PARTY_NOTICES.md)。
