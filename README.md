# Netd

[中文](README.md) | [English](README.en.md)

基于 Rust 构建的现代化代理套件，提供 **Windows 11 x64 系统级 TUN 守护服务**、**Windows / Linux 跨平台 Tauri v2 桌面客户端** 以及 **CLI / MCP 控制工具**。项目采用 **MIT 许可证**，全工作区零 GPL / AGPL 依赖（CI 强制门禁）。

## 核心特性

- **开箱即用与三种接管模式**
  - **系统代理（WinINet）**：免 UAC 即开即用，内置独立本地内核（SOCKS5 `127.0.0.1:10808` / HTTP `127.0.0.1:10809`），保留原有 PAC / WPAD 位标志，支持 UWP 环回豁免与原子恢复日志。
  - **仅本地端口**：只开放本地 SOCKS5 / HTTP 代理端口，不修改系统代理设置（支持 Windows 与 Linux，适合浏览器插件、终端、容器与开发工具），支持局域网共享与随机生成 Basic Auth 凭据。
  - **TUN 虚拟网卡（Windows）**：基于 SHA-256 校验的 Wintun 与自研纯 MIT L3-to-SOCKS5 转发栈（`smoltcp`），全面接管终端、Docker、游戏及不遵循系统代理的应用，支持 Wi-Fi / 以太网热切换自动重绑定、IPv4-only / 双栈自适应及伴随 IPv6 DNS 防 SMHNR 泄漏。
- **双引擎与全协议支持**
  - 内置 **Xray-core（MPL-2.0）** 与 **Hysteria2（MIT）**，并支持按需安装 **sing-box** 扩展内核（所有外部内核均经 SHA-256 校验，在受限令牌 + `KILL_ON_JOB_CLOSE` Job Object 沙箱中运行）。
  - 支持协议：VLESS（含 Reality / WS / gRPC / xhttp / Encryption）、VMess、Trojan、Shadowsocks、Hysteria2、WireGuard（含 v1.11+ `endpoints`）、SOCKS5、HTTP，以及经 sing-box 支持的 AnyTLS、TUIC、ShadowTLS、Hysteria1、SSH 与链式代理（`dialer_proxy`）。
  - 支持订阅格式：Clash YAML（`serde_yaml_ng` 完整支持 `&`/`*`/`<<:` 锚点合并及远程 `rule-providers` 展开）、Base64、Sing-box、SIP008、Surge、WireGuard `.conf` 与单条节点 URI；导入 Clash 配置前提供可视化差异预览。
- **精细分流与安全防泄漏**
  - **用途路由组**：支持按域名、IP/CIDR、Windows 应用名/路径（TUN）与目标端口/端口段绑定独立出口节点、自动最快节点（带 30ms 滞回保护）、直连或拦截，支持优先级排序、冲突阴影检测与基于真实 URL + 进程名的交互式 **路由命中检测 / 全链路溯源**。
  - **每组出口锁（Exit Lock）与双次故障转移**：严格防泄漏——即使切换为直连模式也不降级，指定节点不可用时自动 Fail-Closed 拦截；后台自动故障切换通过真实代理链路二次确认探测并带 10 分钟失败节点冷却避让。
  - **WFP 防 DNS 泄漏 & Kill-Switch**：使用 `FWPM_SESSION_FLAG_DYNAMIC` 动态防火墙会话，进程异常退出后由内核自动清理，不留残余规则；支持应用直连绕过（TCP & UDP）与底层直连网段。
  - **FakeIP 与加密 DNS**：支持 TUN FakeIP（`198.18.0.0/15`）及 DoH / DoT / DoQ 上游解析，自动隔离国内直连 DNS 与路由组代理链路避免环路。
- **桌面端体验、诊断与自动化生态**
  - **Swiss Precision 仪表盘**：支持 **浅色 / 深色 / 跟随系统** 外观与完整 **zh-CN / en-US 双语**（CI 静态扫描 + Playwright 英文零中文泄漏门禁），提供路由拓扑、双轨速率波形、7 日流量历史、实时连接筛选/排序/批量即时加规则与一键溯源、设置跨标签页实时过滤、`Ctrl+K` 全局命令面板、`Ctrl+F` 搜索聚焦与 `?` 快捷键一览。
  - **开发、同步与运维工具**：PowerShell / CMD / Bash 环境变量复制、Git 全局代理、WebDAV 云同步（Windows 上使用 DPAPI 加密存储凭据）、网络健康体检与结构化 **脱敏诊断包导出**（自动脱敏密钥、Token、UUID 与私密 DoH 路径）、应用内 SHA-256 校验覆盖升级。
  - **CLI 与 MCP Server**：提供跨平台命令行工具 `netd-cli` 与标准 MCP stdio 服务端（`netd-cli mcp`，共 14 个工具），写操作支持三态授权策略（`deny` / `ask` 120s 原子审批单 / `allow`）与轮转审计日志，并可在桌面端「设置 → 开发与同步」中直接管理策略与一键审批。

## 快速开始

### 方式一：桌面客户端安装（推荐）

前往 [GitHub Releases](https://github.com/Supenman/Netd/releases) 下载安装包：

- **Windows 11 x64**：运行 `Netd-Setup-*.exe`（或便携版 `Netd-Portable-x64.zip`）。安装程序内置 Wintun、Xray-core 与 Hysteria2，会自动部署 `NetdService` 并设置受保护的 `C:\ProgramData\Netd` 权限。支持覆盖升级与干净卸载（自动停服删注册表自启并保留用户配置）。
- **Linux x64（Debian / Ubuntu）**：安装 `.deb` 桌面包即可使用本地 SOCKS5 `:10808` / HTTP `:10809` 代理、局域网认证共享、XDG 开机自启、规则库更新、MCP 审批及分流诊断（平台功能对比见 [平台功能矩阵](docs/platform-parity.md) 与 [桌面端与 Linux 构建指南](apps/desktop/README.md)）。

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

```bash
# 隧道状态、诊断、连接管理与内核状态（跨平台）
netd-cli status
netd-cli diagnostics
netd-cli connections
netd-cli kill-connections [<id>]
netd-cli singbox-status

# 节点、模式与分流规则管理
netd-cli nodes --json
netd-cli switch <node-id-or-name>
netd-cli mode <global|rule|direct>
netd-cli route test <domain-or-url> [--app <process.exe>]
netd-cli route add <proxy|direct|block> <target>
netd-cli route groups
netd-cli route lock <group-id>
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
| `crates/daemon` | `netd` | Windows 高权限守护服务（`LocalSystem`）：Wintun 网卡、系统路由、DNS 防护、动态 WFP、纯 MIT L3-to-SOCKS5 转发栈（`smoltcp`）与 `CoreDriver` 监管 |
| `crates/netctl` | 库 | 带原子恢复日志的 Windows 网络控制、SHA-256 校验 Wintun 加载、`NotifyRouteChange2` 网卡热切换与动态 WFP 策略 |
| `crates/protocol` | 库 | 基于 SDDL 鉴权命名管道（`\\.\pipe\netd-ipc`）的定长帧 JSON IPC 协议 |
| `crates/cli` | `netd-cli` | 无特权跨平台 CLI 与 14 工具 MCP stdio 服务端（参数预校验、三态审批流、轮转审计日志） |
| `crates/sysproxy` | `netd-sysproxy` | 用户态 WinINet 系统代理管理器，自带独立恢复日志、PAC/WPAD 保留、UWP 环回豁免与 `watch` 守护 |
| `crates/sidecar` | 库 | 经 SHA-256 校验、低完整性受限令牌与 `KILL_ON_JOB_CLOSE` Job Object 监管的外部内核运行器 |
| `crates/profiles` | 库 | 模块化配置与内核生态库：`store` / `share` / `render` / `xray` / `singbox` / `routing` / `parser` / `clash_yaml` / `mcp` / `probe` / `webdav` / `secrets` / `http` / `update` |
| `apps/desktop` | `netd-desktop` | 模块化 Tauri v2 跨平台桌面应用（后端 `src-tauri/src/backend/*`，无构建器静态前端 `ui/js/*` + `ui/app.js`） |

更详细的系统设计与平台对比请参阅 [架构文档](docs/architecture.md)、[平台功能矩阵](docs/platform-parity.md)、[贡献指南](CONTRIBUTING.md) 与 [更新日志](CHANGELOG.md)。

## 从源码构建与测试

### Windows 11 x64

```powershell
# 运行工作区与桌面壳层测试
cargo test --workspace --target x86_64-pc-windows-msvc --locked
cargo test --manifest-path apps/desktop/src-tauri/Cargo.toml --target x86_64-pc-windows-msvc --locked

# 构建发布二进制与桌面客户端
cargo build --workspace --release --target x86_64-pc-windows-msvc --locked
cargo build --manifest-path apps/desktop/src-tauri/Cargo.toml --release --target x86_64-pc-windows-msvc --locked
```

### Linux x64（核心库、CLI 与桌面回归）

```bash
# 运行核心库、协议栈、CLI 及桌面端测试
cargo test --locked -p netd-profiles -p netd-protocol -p netd-cli
cargo test --manifest-path apps/desktop/src-tauri/Cargo.toml --locked

# 校验前端 JS 语法、双语覆盖率门禁与 Playwright 端到端回归
for f in apps/desktop/ui/*.js apps/desktop/ui/js/*.js; do node --check "$f"; done
python3 apps/desktop/tests/check_i18n.py
python3 apps/desktop/tests/ui_regression.py
```

Linux `.deb` 打包指南请参阅 [apps/desktop/README.md](apps/desktop/README.md)。

## 服务部署、安装包与验收演练

- **CI 自动化安装/升级/卸载演练**：每次推送 `main` 时，Windows CI 自动执行 `netd.iss` 编译 → 静默安装 → `NetdService` 握手校验 → 覆盖升级 → 干净卸载（校验服务删除与开机自启注册表清理）；Linux CI 自动执行 `.deb` 安装 → 覆盖升级保配置 → `apt-get remove` 清理校验。
- **Windows 服务手动脚本**（管理员 PowerShell）：
  - 安装并启动：`scripts/service/install-service.ps1 -SourceDir .\target\x86_64-pc-windows-msvc\release -StartNow`
  - 应用配置：`scripts/service/apply-config.ps1 -ConfigFile <draft.toml>`
  - 卸载服务：`scripts/service/uninstall-service.ps1`
- **Windows 11 实机验收套件**：在管理员 PowerShell 运行 `scripts/verify-all.ps1`（覆盖崩溃恢复、反复启停、长稳压测与内存基线）。

## 许可证与第三方声明

- 本项目源代码基于 **MIT License** 开源，详见 [LICENSE](LICENSE)。
- 第三方依赖与内置二进制组件说明请参阅 [THIRD_PARTY_NOTICES.md](THIRD_PARTY_NOTICES.md)。
