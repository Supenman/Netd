const invoke = window.__TAURI__?.core?.invoke;

const phaseBadge = document.getElementById("phase-badge");
const uptimeEl = document.getElementById("uptime");
const bypassesEl = document.getElementById("bypasses");
const journalEl = document.getElementById("journal");
const strictDnsEl = document.getElementById("strict-dns");
const restartsEl = document.getElementById("restarts");
const sysproxyStateEl = document.getElementById("sysproxy-state");
const engineSessionsEl = document.getElementById("engine-sessions");
const txTotalEl = document.getElementById("tx-total");
const rxTotalEl = document.getElementById("rx-total");
const sysproxyDetailEl = document.getElementById("sysproxy-detail");
const sysproxyInput = document.getElementById("sysproxy-input");
const messageEl = document.getElementById("message");
const btnStart = document.getElementById("btn-start");
const btnStop = document.getElementById("btn-stop");
const btnRecover = document.getElementById("btn-recover");
const btnSpEnable = document.getElementById("btn-sp-enable");
const btnSpDisable = document.getElementById("btn-sp-disable");
const uwpDetailEl = document.getElementById("uwp-detail");
const btnUwpExempt = document.getElementById("btn-uwp-exempt");
const btnUwpRestore = document.getElementById("btn-uwp-restore");
const cfgUpstream = document.getElementById("cfg-upstream");
const cfgDns = document.getElementById("cfg-dns");
const cfgStrictDns = document.getElementById("cfg-strict-dns");
const cfgBypassLan = document.getElementById("cfg-bypass-lan");
const btnSaveDraft = document.getElementById("btn-save-draft");

function formatBytes(n) {
  const units = ["B", "KB", "MB", "GB"];
  let val = Number(n || 0);
  let idx = 0;
  while (val >= 1024 && idx < units.length - 1) {
    val /= 1024;
    idx += 1;
  }
  return `${val >= 10 || idx === 0 ? val.toFixed(0) : val.toFixed(1)} ${units[idx]}`;
}

function setBusy(busy) {
  btnStart.disabled = busy;
  btnStop.disabled = busy;
  btnRecover.disabled = busy;
}

function renderPhase(phase) {
  phaseBadge.textContent = phase;
  phaseBadge.className = "badge " + (
    phase === "active" ? "badge-active" :
    phase === "idle" ? "badge-idle" :
    phase === "offline" ? "badge-offline" :
    "badge-busy"
  );
}

function renderUwp(u) {
  uwpDetailEl.textContent = `UWP 回环豁免：${u.currently_exempt}/${u.total_containers}（Netd 新增 ${u.added_by_netd}）`;
}

function renderSysProxy(sp) {
  sysproxyStateEl.textContent = sp.enabled ? "开" : "关";
  if (sp.journal_active) {
    sysproxyDetailEl.textContent = `已由 Netd 接管：${sp.server ?? "-"}`;
  } else if (sp.enabled) {
    sysproxyDetailEl.textContent = `外部代理生效中：${sp.server ?? "-"}`;
  } else {
    sysproxyDetailEl.textContent = "未接管当前用户系统代理";
  }
}

async function refresh() {
  if (!invoke) {
    renderPhase("offline");
    messageEl.textContent = "Tauri runtime unavailable.";
    return;
  }
  try {
    const diag = await invoke("netd_diagnostics");
    renderPhase(diag.phase);
    uptimeEl.textContent = `${diag.uptime_secs}s`;
    bypassesEl.textContent = String(diag.bypass_routes);
    journalEl.textContent = String(diag.pending_journal_changes);
    strictDnsEl.textContent = diag.strict_dns ? "开" : "关";
    restartsEl.textContent = String(diag.sidecar_restarts ?? 0);
    engineSessionsEl.textContent = `${diag.engine || "-"} (${diag.active_sessions ?? 0})`;
    txTotalEl.textContent = formatBytes(diag.tx_bytes);
    rxTotalEl.textContent = formatBytes(diag.rx_bytes);
    messageEl.textContent = diag.last_error || "NetdService 正常在线";
  } catch (error) {
    renderPhase("offline");
    messageEl.textContent = String(error);
  }
  try {
    const sp = await invoke("sysproxy_status");
    renderSysProxy(sp);
  } catch (error) {
    sysproxyDetailEl.textContent = String(error);
  }
}

async function runAction(command) {
  if (!invoke) return;
  setBusy(true);
  try {
    const phase = await invoke(command);
    renderPhase(phase);
    await refresh();
  } catch (error) {
    messageEl.textContent = String(error);
  } finally {
    setBusy(false);
  }
}

btnStart.addEventListener("click", () => runAction("netd_start"));
btnStop.addEventListener("click", () => runAction("netd_stop"));
btnRecover.addEventListener("click", () => runAction("netd_recover"));

btnSpEnable.addEventListener("click", async () => {
  if (!invoke) return;
  try {
    const sp = await invoke("sysproxy_enable", { server: sysproxyInput.value, bypass: null });
    renderSysProxy(sp);
  } catch (error) {
    messageEl.textContent = String(error);
  }
});

btnSpDisable.addEventListener("click", async () => {
  if (!invoke) return;
  try {
    const sp = await invoke("sysproxy_disable");
    renderSysProxy(sp);
  } catch (error) {
    messageEl.textContent = String(error);
  }
});

btnSaveDraft.addEventListener("click", async () => {
  if (!invoke) return;
  try {
    const saved = await invoke("save_config_draft", {
      draft: {
        upstream: cfgUpstream.value,
        dns_server: cfgDns.value,
        strict_dns: cfgStrictDns.checked,
        bypass_lan: cfgBypassLan.checked,
      },
    });
    messageEl.textContent = `配置草稿已保存至 ${saved}（可用 apply-config.ps1 校验并安装）`;
  } catch (error) {
    messageEl.textContent = String(error);
  }
});

async function refreshUwp() {
  if (!invoke) return;
  try {
    renderUwp(await invoke("uwp_status"));
  } catch (error) {
    uwpDetailEl.textContent = `UWP 状态不可用：${error}`;
  }
}

btnUwpExempt.addEventListener("click", async () => {
  if (!invoke) return;
  try {
    renderUwp(await invoke("uwp_exempt"));
  } catch (error) {
    messageEl.textContent = String(error);
  }
});

btnUwpRestore.addEventListener("click", async () => {
  if (!invoke) return;
  try {
    renderUwp(await invoke("uwp_restore"));
  } catch (error) {
    messageEl.textContent = String(error);
  }
});

refresh();
refreshUwp();
setInterval(refresh, 1500);
