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
const uwpDetailEl = document.getElementById("uwp-detail");
const messageEl = document.getElementById("message");
const nodeListEl = document.getElementById("node-list");
const connListEl = document.getElementById("conn-list");
const logListEl = document.getElementById("log-list");
const directDomainsEl = document.getElementById("direct-domains");
const proxyDomainsEl = document.getElementById("proxy-domains");
const subInput = document.getElementById("sub-input");
const subUrlInput = document.getElementById("sub-url-input");
const chkAutostart = document.getElementById("chk-autostart");
const cfgStrictDns = document.getElementById("cfg-strict-dns");
const cfgExitLock = document.getElementById("cfg-exit-lock");
const cfgBypassLan = document.getElementById("cfg-bypass-lan");
const cfgBypassCn = document.getElementById("cfg-bypass-cn");

let activeTab = "overview";
let prevTraffic = null;

document.querySelectorAll(".tab").forEach((btn) => {
  btn.addEventListener("click", () => {
    activeTab = btn.dataset.tab;
    document.querySelectorAll(".tab").forEach((b) => b.classList.toggle("active", b === btn));
    document.querySelectorAll(".tab-pane").forEach((p) => p.classList.toggle("active", p.id === `tab-${activeTab}`));
    if (activeTab === "profiles") loadProfiles();
    if (activeTab === "connections") { refreshConnections(); refreshLogs(); }
  });
});

function formatBytes(n) {
  const units = ["B", "KB", "MB", "GB"];
  let val = Number(n || 0);
  let idx = 0;
  while (val >= 1024 && idx < units.length - 1) { val /= 1024; idx += 1; }
  return `${val >= 10 || idx === 0 ? val.toFixed(0) : val.toFixed(1)} ${units[idx]}`;
}

function renderPhase(phase) {
  phaseBadge.textContent = phase;
  phaseBadge.className = "badge " + (
    phase === "active" ? "badge-active" :
    phase === "idle" ? "badge-idle" :
    phase === "offline" ? "badge-offline" : "badge-busy"
  );
}

function renderSysProxy(sp) {
  sysproxyStateEl.textContent = sp.enabled ? "开" : "关";
  sysproxyDetailEl.textContent = sp.journal_active
    ? `已由 Netd 接管：${sp.server ?? "-"}`
    : sp.enabled ? `外部代理生效中：${sp.server ?? "-"}` : "未接管当前用户系统代理";
}

function renderUwp(u) {
  uwpDetailEl.textContent = `UWP 回环豁免：${u.currently_exempt}/${u.total_containers}（Netd 新增 ${u.added_by_netd}）`;
}

async function refresh() {
  if (!invoke) { renderPhase("offline"); return; }
  try {
    const diag = await invoke("netd_diagnostics");
    renderPhase(diag.phase);
    uptimeEl.textContent = `${diag.uptime_secs}s`;
    bypassesEl.textContent = String(diag.bypass_routes);
    journalEl.textContent = String(diag.pending_journal_changes);
    strictDnsEl.textContent = diag.strict_dns ? "开" : "关";
    restartsEl.textContent = String(diag.sidecar_restarts ?? 0);
    engineSessionsEl.textContent = `${diag.engine || "-"} (${diag.active_sessions ?? 0})`;
    const now = Date.now();
    let txSpeed = "";
    let rxSpeed = "";
    if (prevTraffic && now > prevTraffic.ts && diag.tx_bytes >= prevTraffic.tx && diag.rx_bytes >= prevTraffic.rx) {
      const dt = (now - prevTraffic.ts) / 1000;
      txSpeed = ` (${formatBytes((diag.tx_bytes - prevTraffic.tx) / dt)}/s)`;
      rxSpeed = ` (${formatBytes((diag.rx_bytes - prevTraffic.rx) / dt)}/s)`;
    }
    prevTraffic = { ts: now, tx: diag.tx_bytes, rx: diag.rx_bytes };
    txTotalEl.textContent = formatBytes(diag.tx_bytes) + txSpeed;
    rxTotalEl.textContent = formatBytes(diag.rx_bytes) + rxSpeed;
    messageEl.textContent = diag.last_error || "NetdService 正常在线";
  } catch (error) {
    renderPhase("offline");
    messageEl.textContent = String(error);
  }
  try { renderSysProxy(await invoke("sysproxy_status")); } catch {}
  if (activeTab === "connections") refreshConnections();
}

async function refreshConnections() {
  if (!invoke) return;
  try {
    const conns = await invoke("netd_connections");
    if (!conns.length) {
      connListEl.innerHTML = '<div class="subtext">暂无连接记录</div>';
      return;
    }
    connListEl.innerHTML = "";
    for (const c of conns.slice().reverse()) {
      const div = document.createElement("div");
      div.className = "conn-item";
      div.textContent = `[${c.protocol.toUpperCase()}] ${c.destination}  ${c.active ? "●" : "○"}  ↑${formatBytes(c.tx_bytes)} ↓${formatBytes(c.rx_bytes)}`;
      connListEl.appendChild(div);
    }
  } catch (error) {
    connListEl.textContent = String(error);
  }
}

async function loadProfiles() {
  if (!invoke) return;
  try {
    const store = await invoke("profiles_list");
    if (store.routing) {
      cfgStrictDns.checked = Boolean(store.routing.strict_dns);
      cfgExitLock.checked = Boolean(store.routing.exit_lock);
      cfgBypassLan.checked = Boolean(store.routing.auto_bypass_lan);
      cfgBypassCn.checked = Boolean(store.routing.bypass_cn);
      directDomainsEl.value = (store.routing.direct_domains || []).join(", ");
      proxyDomainsEl.value = (store.routing.proxy_domains || []).join(", ");
    }
    renderProfiles(store);
  } catch (error) {
    messageEl.textContent = String(error);
  }
}

function renderProfiles(store) {
  if (!store.nodes || !store.nodes.length) {
    nodeListEl.innerHTML = '<div class="subtext">暂无节点，请在上方粘贴链接导入。</div>';
    return;
  }
  nodeListEl.innerHTML = "";
  for (const node of store.nodes) {
    const row = document.createElement("div");
    row.className = "node-item" + (store.active_id === node.id ? " active" : "");
    const info = document.createElement("div");
    info.textContent = `${node.name} (${node.protocol} · ${node.host}:${node.port})`;
    const btns = document.createElement("div");
    btns.className = "row";

    const pingBtn = document.createElement("button");
    pingBtn.className = "btn btn-sm";
    pingBtn.textContent = "测速";
    pingBtn.onclick = async () => {
      pingBtn.textContent = "...";
      try {
        const ms = await invoke("profile_ping", { host: node.host, port: node.port });
        pingBtn.textContent = `${ms}ms`;
      } catch {
        pingBtn.textContent = "超时";
      }
    };

    const useBtn = document.createElement("button");
    useBtn.className = "btn btn-sm btn-primary";
    useBtn.textContent = "选用";
    useBtn.onclick = async () => {
      try {
        const saved = await invoke("profile_select_and_export", {
          id: node.id,
          strictDns: cfgStrictDns.checked,
          exitLock: cfgExitLock.checked,
          autoBypassLan: cfgBypassLan.checked,
          bypassCn: cfgBypassCn.checked,
        });
        messageEl.textContent = `已生成配置草稿 ${saved}（管理员运行 apply-config.ps1 即可生效）`;
        loadProfiles();
      } catch (error) {
        messageEl.textContent = String(error);
      }
    };

    const delBtn = document.createElement("button");
    delBtn.className = "btn btn-sm";
    delBtn.textContent = "删";
    delBtn.onclick = async () => {
      try { renderProfiles(await invoke("profile_remove", { id: node.id })); } catch (e) { messageEl.textContent = String(e); }
    };
    btns.append(pingBtn, useBtn, delBtn);
    row.append(info, btns);
    nodeListEl.appendChild(row);
  }
}

document.getElementById("btn-start").onclick = () => invoke?.("netd_start").then(refresh).catch((e) => (messageEl.textContent = String(e)));
document.getElementById("btn-stop").onclick = () => invoke?.("netd_stop").then(refresh).catch((e) => (messageEl.textContent = String(e)));
document.getElementById("btn-recover").onclick = () => invoke?.("netd_recover").then(refresh).catch((e) => (messageEl.textContent = String(e)));
document.getElementById("btn-sp-enable").onclick = () => invoke?.("sysproxy_enable", { server: sysproxyInput.value, bypass: null }).then(renderSysProxy).catch((e) => (messageEl.textContent = String(e)));
document.getElementById("btn-sp-disable").onclick = () => invoke?.("sysproxy_disable").then(renderSysProxy).catch((e) => (messageEl.textContent = String(e)));
document.getElementById("btn-uwp-exempt").onclick = () => invoke?.("uwp_exempt").then(renderUwp).catch((e) => (messageEl.textContent = String(e)));
document.getElementById("btn-uwp-restore").onclick = () => invoke?.("uwp_restore").then(renderUwp).catch((e) => (messageEl.textContent = String(e)));
document.getElementById("btn-import-sub").onclick = async () => {
  if (!invoke) return;
  try {
    const store = await invoke("profiles_import", { text: subInput.value });
    subInput.value = "";
    renderProfiles(store);
    messageEl.textContent = `导入成功，当前共 ${store.nodes.length} 个节点`;
  } catch (error) {
    messageEl.textContent = String(error);
  }
};

document.getElementById("btn-apply-elevated").onclick = () => invoke?.("apply_draft_elevated").then((m) => { messageEl.textContent = m; refresh(); }).catch((e) => (messageEl.textContent = String(e)));

refresh();
invoke?.("uwp_status").then(renderUwp).catch(() => {});
setInterval(refresh, 1500);

document.getElementById("btn-fetch-sub").onclick = async () => {
  if (!invoke) return;
  const url = subUrlInput.value.trim();
  if (!url) return;
  messageEl.textContent = "正在拉取订阅...";
  try {
    const store = await invoke("profiles_import_url", { url });
    renderProfiles(store);
    messageEl.textContent = `订阅拉取成功，当前共 ${store.nodes.length} 个节点`;
  } catch (error) {
    messageEl.textContent = String(error);
  }
};

document.getElementById("btn-ping-all").onclick = async () => {
  if (!invoke) return;
  messageEl.textContent = "正在并发测速并筛选最快节点...";
  try {
    const results = await invoke("profiles_ping_all");
    const fastest = results.find((r) => r.latency_ms !== null && r.latency_ms !== undefined);
    if (!fastest) {
      messageEl.textContent = "全部节点测速超时或不可达";
      return;
    }
    const saved = await invoke("profile_select_and_export", {
      id: fastest.id,
      strictDns: cfgStrictDns.checked,
      exitLock: cfgExitLock.checked,
      autoBypassLan: cfgBypassLan.checked,
      bypassCn: cfgBypassCn.checked,
    });
    messageEl.textContent = `已自动选中最快节点 (${fastest.latency_ms}ms) 并生成草稿 ${saved}`;
    loadProfiles();
  } catch (e) {
    messageEl.textContent = String(e);
  }
};

document.getElementById("btn-save-rules").onclick = async () => {
  if (!invoke) return;
  const parseList = (s) => s.split(",").map((x) => x.trim()).filter(Boolean);
  try {
    await invoke("routing_save", {
      prefs: {
        strict_dns: cfgStrictDns.checked,
        exit_lock: cfgExitLock.checked,
        auto_bypass_lan: cfgBypassLan.checked,
        bypass_cn: cfgBypassCn.checked,
        direct_domains: parseList(directDomainsEl.value),
        proxy_domains: parseList(proxyDomainsEl.value),
      },
    });
    messageEl.textContent = "自定义分流规则已保存";
  } catch (e) {
    messageEl.textContent = String(e);
  }
};

chkAutostart.onchange = async () => {
  if (!invoke) return;
  try {
    chkAutostart.checked = await invoke("autostart_set", { enabled: chkAutostart.checked });
  } catch (error) {
    messageEl.textContent = String(error);
  }
};
invoke?.("autostart_status").then((v) => (chkAutostart.checked = Boolean(v))).catch(() => {});

async function refreshEnv() {
  if (!invoke) return;
  try {
    const env = await invoke("environment_status");
    const bar = document.getElementById("onboarding-bar");
    const btnW = document.getElementById("btn-setup-wintun");
    const btnX = document.getElementById("btn-setup-xray");
    btnW.style.display = env.wintun_ready ? "none" : "";
    btnX.style.display = env.xray_ready ? "none" : "";
    bar.style.display = (!env.wintun_ready || !env.xray_ready) ? "flex" : "none";
  } catch {}
}

document.getElementById("btn-setup-wintun").onclick = async () => {
  messageEl.textContent = "正在提权安装官方 Wintun 0.14.1...";
  try { messageEl.textContent = await invoke("setup_component_elevated", { component: "wintun" }); refreshEnv(); }
  catch (e) { messageEl.textContent = String(e); }
};

document.getElementById("btn-setup-xray").onclick = async () => {
  messageEl.textContent = "正在提权安装官方 Xray-core (MPL-2.0)...";
  try { messageEl.textContent = await invoke("setup_component_elevated", { component: "xray" }); refreshEnv(); }
  catch (e) { messageEl.textContent = String(e); }
};

document.getElementById("btn-refresh-subs").onclick = async () => {
  messageEl.textContent = "正在刷新已保存的订阅...";
  try {
    const store = await invoke("subscriptions_refresh_all");
    renderProfiles(store);
    messageEl.textContent = `订阅已刷新，共 ${store.nodes.length} 个节点`;
  } catch (e) { messageEl.textContent = String(e); }
};

document.getElementById("btn-export-bundle").onclick = async () => {
  try {
    const out = await invoke("export_support_bundle");
    messageEl.textContent = `脱敏排障报告已导出至 ${out}`;
  } catch (e) { messageEl.textContent = String(e); }
};

refreshEnv();

async function refreshLogs() {
  if (!invoke) return;
  try {
    const logs = await invoke("netd_logs");
    if (!logs.length) {
      logListEl.innerHTML = '<div class="subtext">暂无告警日志</div>';
      return;
    }
    logListEl.innerHTML = "";
    for (const entry of logs.slice().reverse()) {
      const div = document.createElement("div");
      div.className = "conn-item";
      div.textContent = `[${entry.level}] ${entry.message}`;
      logListEl.appendChild(div);
    }
  } catch {}
}

document.getElementById("btn-check-update").onclick = async () => {
  messageEl.textContent = "正在检查 GitHub 最新版本...";
  try {
    const info = await invoke("check_for_updates");
    messageEl.textContent = info.update_available
      ? `发现新版本 v${info.latest_version}（当前 v${info.current_version}）：${info.release_url}`
      : `当前已是最新版本 v${info.current_version}`;
  } catch (e) { messageEl.textContent = String(e); }
};

document.getElementById("btn-backup").onclick = async () => {
  try {
    const out = await invoke("profiles_export_backup");
    messageEl.textContent = `节点与分流规则已备份至 ${out}`;
  } catch (e) { messageEl.textContent = String(e); }
};
