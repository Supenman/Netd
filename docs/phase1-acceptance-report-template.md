# Netd Phase 1 验收测试报告模板

- **测试日期**：YYYY-MM-DD
- **Git Commit**：`<commit hash>`
- **测试环境**：Windows 11 x64（版本号 / Build）
- **Wintun 版本与校验**：`0.14.1 amd64`（SHA-256 已通过 `netd` 启动校验）
- **上游 SOCKS5**：`<IP:Port>`（确认支持 UDP ASSOCIATE）

## 1. 硬性验收结果总览

| 编号 | 验收项 | 验收标准 | 实测结果 | 结论 |
| :--- | :--- | :--- | :--- | :--- |
| 1 | 强杀自愈（`taskkill /F`） | 强杀 `netd` 后不重开界面，无残留 `Netd-*` 网卡，原有路由与 DNS 自动恢复可用；重启后 `journal.json` 自动清空回到 `idle` | | PASS / FAIL |
| 2 | `Preparing` 中途崩溃恢复 | 注入未完成 `preparing` 日志与半截路由后重启 `netd`，自动清理半截路由并删除 `journal.json` | | PASS / FAIL |
| 3 | 上游断连恢复与切网刷新 | 上游断开恢复后 `<= 3s` 内新连接恢复；拔网线 / 切 Wi-Fi 自动防抖刷新旁路路由，切网后 `stop` 不卡死在 `restoring` | | PASS / FAIL |
| 4 | 资源基线与防泄漏 | 空闲常驻内存 `< 25 MB`；50 次启停 + 30 分钟压测无内存、句柄、线程或网卡泄漏 | | PASS / FAIL |

## 2. 自动化脚本执行记录

```powershell
# 1. 构建并运行单元测试
cargo test --workspace --target x86_64-pc-windows-msvc --locked
cargo build --workspace --release --target x86_64-pc-windows-msvc --locked

# 2. 管理员终端运行强杀自愈 + Preparing 崩溃恢复 + 50 次启停基线
.\scripts\phase1-acceptance\verify-phase1.ps1 -Mode All

# 3. 30 分钟压测采样（输出 soak-samples.csv）
.\scripts\phase1-acceptance\verify-phase1.ps1 -Mode Soak -SoakMinutes 30

# 4. 辅助验证上游 3 秒恢复与切网旁路刷新
.\scripts\phase1-acceptance\verify-phase1.ps1 -Mode NetworkWatch
```

## 3. 资源采样明细

- **空闲内存（WorkingSet / Private）**：`<X> MB / <Y> MB`
- **50 次启停前后对比**：
  - 内存变化：`<before> MB -> <after> MB`
  - 句柄变化：`<before> -> <after>`
  - 线程变化：`<before> -> <after>`
  - 残留 `Netd-*` 网卡数：`0`
- **30 分钟压测结果**（附 `soak-samples.csv`）：
  - 起始 / 结束内存：`<start> MB -> <end> MB`
  - 起始 / 结束句柄：`<start> -> <end>`
  - 异常退出次数：`0`

## 4. 遗留风险与 Phase 2 准入结论

- [ ] 核查 `THIRD_PARTY_NOTICES.md` 中 `socks5-impl`（`GPL-3.0-or-later`）对后续分发许可的影响，明确是否在 Phase 2/3 替换转发层或调整发布协议。
- **准入结论**：`<通过进入 Phase 2 / 需修复阻塞项>`
