# Netd Phase 2 架构与工程落地方案

> 前置条件：Phase 1 Windows 11 实机 4 项硬性验收全部 `PASS`（强杀自愈、`Preparing` 崩溃恢复、3 秒上游恢复/切网刷新、空闲内存 `< 25 MB` 且 50 次启停 + 30 分钟压测无泄漏）。

## 1. 安装、授权与无感升级链路

- **单次提权安装**：安装包（MSI / WiX 或 Inno Setup 封装）在安装阶段以管理员权限完成三件事：
  1. 将 `netd.exe` 与 `netd-cli.exe` 部署到受系统 ACL 保护的 `C:\Program Files\Netd`（杜绝 `LocalSystem` 从用户可写目录加载二进制）。
  2. 注册 `NetdService`（`LocalSystem`、`start=auto`、配置 `sc.exe failure` 自动重启以触发启动自愈）。
  3. 初始化受保护的 `C:\ProgramData\Netd` 目录（沿用 `crates/daemon/src/security.rs` 的 `O:SYD:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)` 校验）。
- **日常免提权控制**：普通用户桌面的 `netd-cli` 与 Tauri v2 UI 仅通过 `\\.\pipe\netd-ipc`（SDDL 放行 `SY`、`BA` 和当前活动控制台用户 SID）下发控制指令，全程不弹 UAC。
- **UI 独立升级不中断连接**：UI 与托盘客户端单独安装在用户目录或独立可执行文件，升级时仅重启 UI 进程；`NetdService` 持续保持 Wintun 会话在线，UI 启动后通过 `status` 指令重新同步当前状态。

## 2. IPC 协议演进（向后兼容 `crates/protocol`）

Phase 1 已具备基于长度前缀 JSON 帧的 Named Pipe 通信（`Start` / `Stop` / `Status` / `Recover`）。Phase 2 在不破坏现有 CLI 兼容性的前提下扩展只读观测能力：

- 新增 `Command::Diagnostics`（或扩展 `Response::Ok` 的可选字段，保留 `#[serde(default)]`）：
  - `phase`: 当前状态机阶段（`idle` / `preparing` / `active` / `restoring`）
  - `uptime_secs`: 本次隧道持续秒数
  - `last_error`: 最近一次非致命告警或回滚原因（脱敏，绝不包含代理凭证）
  - `bypass_count`: 当前受管旁路路由条数
- 安全边界保持不变：仍禁止 UI 直接传入任意路由/DNS Win32 参数；配置修改通过受控命令或受保护配置校验接口完成。

## 3. Tauri v2 桌面端边界与内存预算

- **进程边界**：Tauri v2 主进程与 WebView 始终以当前登录普通用户权限运行，禁止请求 `requireAdministrator` manifest。
- **托盘与窗口按需销毁**：最小化到系统托盘时可选择销毁 WebView 窗口、仅保留轻量 Rust 托盘进程与 Named Pipe 轮询/状态同步，避免空载 WebView2 长期占高内存。
- **内存基线记录**：按 Phase 2 验收要求，分别采样记录以下三组进程在不同负载（空闲 / 活跃转发 / 窗口打开与托盘隐藏）下的 Working Set 与 Private Bytes：
  1. `netd.exe`（`LocalSystem` 服务）
  2. Tauri 主进程（托盘常驻）
  3. WebView2 渲染子进程（打开主界面 vs 隐藏到托盘）

## 4. 显式系统代理（可选，严格隔离用户会话）

- **硬约束**：Session 0 的 `NetdService` 严禁直接调用 WinINet 修改 `HKCU` / `Internet Settings`。
- **落地方案**：如 Phase 2 确认需要显式系统代理模式，单独提供无特权用户会话辅助进程 `netd-sysproxy`（随用户登录启动）：
  - 仅操作当前用户会话的 WinINet 代理配置，并在本地写入独立的恢复记录。
  - 与 `netd` 保持心跳/事件联动；若 `netd` 停止或异常退出，`netd-sysproxy` 自动恢复用户原系统代理设置；下次用户登录若发现残留状态则自动自愈。

## 5. 消除剩余 GPL-3.0 传递依赖的路线

当前 `crates/daemon` 已移除对 `socks5-impl`（`GPL-3.0-or-later`）的直接依赖，但 `tun2proxy 0.8.7` 仍传递引入 `socks5-impl`。在发布 MIT-only 桌面安装包前，两条可选路径二选一：

1. **轻量自研/替换路径（推荐用于 Phase 2 独立 MIT 发行）**：使用 `smoltcp`（`0BSD`）或 `lwip`/纯 MIT 用户态协议栈替换 `tun2proxy`，直接复用 `netd` 已实现的 MIT RFC 1928/1929 SOCKS5 协议层，彻底消除所有 GPL 依赖。
2. **Sidecar 进程边界路径（衔接 Phase 3）**：保留 `netd` 为纯 MIT 编排与网络控制层，将转发数据面下沉为独立低权限 Sidecar 进程（如 MPL-2.0 的 `Xray-core`），通过受保护目录哈希校验 + Job Object 生命周期绑定实现协议与进程双重隔离。
