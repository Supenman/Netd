const invoke = window.__TAURI__?.core?.invoke;

const state = {
  page: "home",
  activityTab: "conns",
  phase: "offline",
  store: { active_id: null, nodes: [], subscriptions: [], routing: { strict_dns: true, exit_lock: false, auto_bypass_lan: true, bypass_cn: true, direct_domains: [], proxy_domains: [], auto_connect: false, sub_auto_update_hours: 0 } },
  latencies: new Map(), // id -> number | "timeout"
  protoFilter: "all",
  regionFilter: "all",
  subFilter: "all",
  sortByLatency: false,
  lastTrayTooltip: "",
  hideTimeout: false,
  latestReleaseUrl: null,
  nodeSearch: "",
  actSearch: "",
  conns: [],
  logs: [],
  prevTraffic: null,
  rxHistory: new Array(48).fill(0),
  txHistory: new Array(48).fill(0),
  busyPower: false,
  switchingId: null,
};

const $ = (id) => document.getElementById(id);

function showToast(msg, kind = "info") {
  const container = $("toast-container");
  const el = document.createElement("div");
  el.className = `toast toast-${kind}`;
  el.textContent = msg;
  container.appendChild(el);
  setTimeout(() => {
    el.style.opacity = "0";
    el.style.transition = "opacity 0.2s ease";
    setTimeout(() => el.remove(), 220);
  }, 3200);
}

function formatBytes(n) {
  const units = ["B", "KB", "MB", "GB", "TB"];
  let val = Math.max(0, Number(n || 0));
  let idx = 0;
  while (val >= 1024 && idx < units.length - 1) {
    val /= 1024;
    idx += 1;
  }
  return `${val >= 10 || idx === 0 ? val.toFixed(0) : val.toFixed(1)} ${units[idx]}`;
}

function formatUptime(secs) {
  const s = Math.max(0, Math.floor(Number(secs || 0)));
  const h = Math.floor(s / 3600);
  const m = Math.floor((s % 3600) / 60);
  const rem = s % 60;
  const pad = (v) => String(v).padStart(2, "0");
  return h > 0 ? `${pad(h)}:${pad(m)}:${pad(rem)}` : `${pad(m)}:${pad(rem)}`;
}

function protoLabel(proto) {
  const map = { vless: "VLESS", vmess: "VMess", trojan: "Trojan", shadowsocks: "SS", socks5: "SOCKS5" };
  return map[proto] || String(proto || "-").toUpperCase();
}

function detectRegion(name) {
  const s = String(name || "").toUpperCase();
  if (/香港|🇭🇰|HK|HONG\s?KONG/.test(s)) return "香港";
  if (/台湾|台灣|🇹🇼|TW|TAIWAN/.test(s)) return "台湾";
  if (/日本|东京|大阪|🇯🇵|JP|JAPAN|TOKYO|OSAKA/.test(s)) return "日本";
  if (/新加坡|狮城|🇸🇬|SG|SINGAPORE/.test(s)) return "新加坡";
  if (/美国|美國|洛杉矶|硅谷|西雅图|纽约|🇺🇸|US|USA|UNITED\s?STATES/.test(s)) return "美国";
  if (/韩国|韓國|首尔|🇰🇷|KR|KOREA|SEOUL/.test(s)) return "韩国";
  if (/英国|德国|法国|荷兰|欧洲|🇬🇧|🇩🇪|🇫🇷|🇳🇱|UK|DE|FR|NL|LONDON|FRANKFURT/.test(s)) return "欧洲";
  return "其他";
}

function formatDateYmd(unixSecs) {
  if (!unixSecs) return "长期有效";
  const d = new Date(Number(unixSecs) * 1000);
  if (Number.isNaN(d.getTime())) return "-";
  const y = d.getFullYear();
  const m = String(d.getMonth() + 1).padStart(2, "0");
  const day = String(d.getDate()).padStart(2, "0");
  return `${y}-${m}-${day}`;
}

function syncTrayTooltip() {
  if (!invoke) return;
  const active = state.store.nodes.find((n) => n.id === state.store.active_id);
  const mode = state.store.routing?.bypass_cn ? "规则分流" : "全局代理";
  const text = state.phase === "active"
    ? `Netd · 已连接 · ${active ? active.name : "TUN"}（${mode}）`
    : state.phase === "idle"
      ? `Netd · 未连接${active ? " · " + active.name : ""}`
      : "Netd · 服务离线";
  if (text !== state.lastTrayTooltip) {
    state.lastTrayTooltip = text;
    invoke("tray_sync_tooltip", { text }).catch(() => {});
  }
}

function switchPage(page) {
  state.page = page;
  document.querySelectorAll(".nav-item").forEach((b) => b.classList.toggle("active", b.dataset.page === page));
  document.querySelectorAll(".page").forEach((p) => p.classList.toggle("active", p.id === `page-${page}`));
  if (page === "nodes") loadProfiles();
  if (page === "activity") refreshActivity();
  if (page === "settings") refreshSettings();
}

document.querySelectorAll(".nav-item").forEach((btn) => {
  btn.addEventListener("click", () => switchPage(btn.dataset.page));
});

$("btn-go-nodes").addEventListener("click", () => switchPage("nodes"));

// --- Sparkline Renderer ---
function renderSparkline() {
  const w = 640;
  const h = 120;
  const padTop = 12;
  const padBot = 6;
  const maxVal = Math.max(1024, ...state.rxHistory, ...state.txHistory);
  $("spark-scale").textContent = `${formatBytes(maxVal)}/s`;

  const buildPath = (arr) => {
    const step = w / (arr.length - 1);
    const pts = arr.map((v, i) => {
      const x = (i * step).toFixed(1);
      const y = (h - padBot - (v / maxVal) * (h - padTop - padBot)).toFixed(1);
      return `${x},${y}`;
    });
    const line = `M ${pts.join(" L ")}`;
    const area = `${line} L ${w},${h} L 0,${h} Z`;
    return { line, area };
  };

  const rx = buildPath(state.rxHistory);
  const tx = buildPath(state.txHistory);
  $("line-rx").setAttribute("d", rx.line);
  $("area-rx").setAttribute("d", rx.area);
  $("line-tx").setAttribute("d", tx.line);
  $("area-tx").setAttribute("d", tx.area);
}

// --- Phase & Home Rendering ---
function renderPhase(diag) {
  const phase = diag ? diag.phase : "offline";
  state.phase = phase;

  const powerBtn = $("power-btn");
  const heroCard = $("hero-card");
  const dot = $("sidebar-dot");
  const sideLabel = $("sidebar-status-text");

  powerBtn.classList.remove("state-active", "state-busy");
  heroCard.classList.toggle("is-active", phase === "active");
  dot.className = "status-dot";

  if (phase === "active") {
    powerBtn.classList.add("state-active");
    dot.classList.add("dot-active");
    sideLabel.textContent = "隧道运行中";
    $("hero-state-title").textContent = "已连接 · 系统级保护中";
    $("hero-state-sub").textContent = diag?.last_error || "所有流量已通过 Wintun 安全转发";
    $("chip-uptime").textContent = `已运行 ${formatUptime(diag?.uptime_secs)}`;
    $("chip-engine").textContent = diag?.engine ? `引擎 ${diag.engine}` : "TUN";
  } else if (phase === "preparing" || phase === "restoring") {
    powerBtn.classList.add("state-busy");
    dot.classList.add("dot-busy");
    sideLabel.textContent = phase === "preparing" ? "正在启动…" : "正在断开…";
    $("hero-state-title").textContent = phase === "preparing" ? "正在建立 TUN 隧道…" : "正在还原系统路由…";
    $("hero-state-sub").textContent = "请稍候片刻";
    $("chip-uptime").textContent = "处理中";
  } else if (phase === "idle") {
    dot.classList.add("dot-idle");
    sideLabel.textContent = "服务就绪 · 未连接";
    $("hero-state-title").textContent = "未连接";
    $("hero-state-sub").textContent = diag?.last_error || "点击左侧按钮一键开启系统级 TUN 隧道";
    $("chip-uptime").textContent = "待机";
    $("chip-engine").textContent = "TUN 就绪";
  } else {
    dot.classList.add("dot-offline");
    sideLabel.textContent = "守护服务离线";
    $("hero-state-title").textContent = "服务离线";
    $("hero-state-sub").textContent = "请确认 NetdService 已在 Windows 服务中启动";
    $("chip-uptime").textContent = "离线";
    $("chip-engine").textContent = "-";
  }
  syncTrayTooltip();
}

function renderActiveNodeSummary() {
  const active = state.store.nodes.find((n) => n.id === state.store.active_id);
  const protoEl = $("home-node-proto");
  const latEl = $("home-node-latency");
  if (!active) {
    $("home-node-name").textContent = "尚未选择节点";
    $("home-node-meta").textContent = "前往“节点”页导入 Clash YAML 或订阅链接";
    protoEl.classList.add("hidden");
    latEl.classList.add("hidden");
    return;
  }
  $("home-node-name").textContent = active.name;
  $("home-node-meta").textContent = `${active.host}:${active.port}`;
  protoEl.textContent = protoLabel(active.protocol);
  protoEl.classList.remove("hidden");

  const lat = state.latencies.get(active.id);
  if (lat !== undefined) {
    latEl.classList.remove("hidden", "latency-good", "latency-warn", "latency-bad");
    if (lat === "timeout") {
      latEl.textContent = "超时";
      latEl.classList.add("latency-bad");
    } else {
      latEl.textContent = `${lat} ms`;
      latEl.classList.add(lat < 130 ? "latency-good" : lat < 280 ? "latency-warn" : "latency-bad");
    }
  } else {
    latEl.classList.add("hidden");
  }
}

function renderRoutingControls() {
  const r = state.store.routing || {};
  $("mode-bypass-cn").classList.toggle("active", Boolean(r.bypass_cn));
  $("mode-global").classList.toggle("active", !r.bypass_cn);
  $("pill-strict-dns").classList.toggle("active", Boolean(r.strict_dns));
  $("pill-strict-dns").setAttribute("aria-pressed", String(Boolean(r.strict_dns)));
  $("pill-exit-lock").classList.toggle("active", Boolean(r.exit_lock));
  $("pill-exit-lock").setAttribute("aria-pressed", String(Boolean(r.exit_lock)));
  $("chk-bypass-lan").checked = Boolean(r.auto_bypass_lan);
  $("chk-auto-connect").checked = Boolean(r.auto_connect);
  $("sel-sub-auto-update").value = String(r.sub_auto_update_hours || 0);
  $("direct-domains").value = (r.direct_domains || []).join(", ");
  $("proxy-domains").value = (r.proxy_domains || []).join(", ");
}

// --- Power Button ---
$("power-btn").addEventListener("click", async () => {
  if (!invoke || state.busyPower) return;
  if (state.phase === "offline") {
    showToast("守护服务离线，无法启动隧道", "error");
    return;
  }
  state.busyPower = true;
  try {
    if (state.phase === "active") {
      await invoke("netd_stop");
      showToast("隧道已断开，系统路由已还原", "info");
    } else {
      await invoke("netd_start");
      showToast("系统级 TUN 隧道已启动", "success");
      setTimeout(() => runExitProbe(true), 1200);
    }
    await refreshDiagnostics();
  } catch (err) {
    showToast(String(err), "error");
  } finally {
    state.busyPower = false;
  }
});

// --- Quick Routing Mode & Protection Toggles (Zero-UAC Live Apply) ---
async function applyRoutingPatch(patch) {
  if (!invoke) return;
  const r = { ...state.store.routing, ...patch };
  state.store.routing = r;
  renderRoutingControls();
  try {
    const res = await invoke("routing_apply_now", {
      strictDns: Boolean(r.strict_dns),
      exitLock: Boolean(r.exit_lock),
      autoBypassLan: Boolean(r.auto_bypass_lan),
      bypassCn: Boolean(r.bypass_cn),
    });
    showToast(res === "saved" ? "分流偏好已保存" : "分流策略已实时生效（免 UAC）", "success");
    refreshDiagnostics();
  } catch (err) {
    showToast(`应用策略失败：${err}`, "error");
  }
}

$("mode-bypass-cn").addEventListener("click", () => {
  if (!state.store.routing.bypass_cn) applyRoutingPatch({ bypass_cn: true });
});

$("mode-global").addEventListener("click", () => {
  if (state.store.routing.bypass_cn) applyRoutingPatch({ bypass_cn: false });
});

$("pill-strict-dns").addEventListener("click", () => {
  applyRoutingPatch({ strict_dns: !state.store.routing.strict_dns });
});

$("pill-exit-lock").addEventListener("click", () => {
  applyRoutingPatch({ exit_lock: !state.store.routing.exit_lock });
});

$("chk-bypass-lan").addEventListener("change", () => {
  applyRoutingPatch({ auto_bypass_lan: $("chk-bypass-lan").checked });
});

// --- Nodes Page ---
$("btn-toggle-import").addEventListener("click", () => {
  $("import-panel").classList.toggle("hidden");
});

$("node-search").addEventListener("input", (e) => {
  state.nodeSearch = e.target.value.trim().toLowerCase();
  renderNodeGrid();
});

$("proto-filters").addEventListener("click", (e) => {
  const btn = e.target.closest(".filter-pill");
  if (!btn) return;
  state.protoFilter = btn.dataset.proto;
  document.querySelectorAll("#proto-filters .filter-pill").forEach((b) => b.classList.toggle("active", b === btn));
  renderNodeGrid();
});

$("btn-sort-latency").addEventListener("click", () => {
  state.sortByLatency = !state.sortByLatency;
  $("btn-sort-latency").classList.toggle("active", state.sortByLatency);
  renderNodeGrid();
});

$("btn-hide-timeout").addEventListener("click", () => {
  state.hideTimeout = !state.hideTimeout;
  $("btn-hide-timeout").classList.toggle("active", state.hideTimeout);
  renderNodeGrid();
});

async function runExitProbe(silent = false) {
  if (!invoke) return;
  const btn = $("btn-probe-exit");
  btn.disabled = true;
  btn.textContent = "检测中…";
  try {
    const res = await invoke("probe_exit");
    const locEl = $("exit-probe-loc");
    const msEl = $("exit-probe-ms");
    if (res.reachable) {
      $("exit-probe-ip").textContent = res.exit_ip || "已连通";
      if (res.country) {
        locEl.textContent = res.country;
        locEl.classList.remove("hidden");
      } else {
        locEl.classList.add("hidden");
      }
      if (res.latency_ms !== null && res.latency_ms !== undefined) {
        msEl.textContent = `${res.latency_ms} ms`;
        msEl.className = "latency-badge " + (res.latency_ms < 220 ? "latency-good" : res.latency_ms < 480 ? "latency-warn" : "latency-bad");
      }
      if (!silent) showToast(`真实出口连通：${res.exit_ip} (${res.country || "-"})`, "success");
    } else {
      $("exit-probe-ip").textContent = "出口不可达";
      locEl.classList.add("hidden");
      msEl.textContent = "失败";
      msEl.className = "latency-badge latency-bad";
      if (!silent) showToast(res.error || "出口连通性检测失败", "error");
    }
  } catch (err) {
    if (!silent) showToast(String(err), "error");
  } finally {
    btn.disabled = false;
    btn.textContent = "检测真实出口";
  }
}

$("btn-probe-exit").addEventListener("click", () => runExitProbe(false));

$("btn-speed-test").addEventListener("click", async () => {
  if (!invoke) return;
  const btn = $("btn-speed-test");
  btn.disabled = true;
  btn.textContent = "测速中…";
  try {
    const res = await invoke("speed_test_download");
    const spdEl = $("exit-probe-speed");
    if (res.ok) {
      spdEl.textContent = `${Number(res.mbps).toFixed(1)} MB/s`;
      spdEl.className = "latency-badge " + (res.mbps >= 8 ? "latency-good" : res.mbps >= 2 ? "latency-warn" : "latency-bad");
      showToast(`10MB 真实下行测速：${Number(res.mbps).toFixed(1)} MB/s（耗时 ${res.elapsed_ms} ms）`, "success");
    } else {
      spdEl.textContent = "测速失败";
      spdEl.className = "latency-badge latency-bad";
      showToast(res.error || "下行测速失败", "error");
    }
  } catch (err) {
    showToast(String(err), "error");
  } finally {
    btn.disabled = false;
    btn.textContent = "10MB 测速";
  }
});

function renderSubscriptions() {
  const subs = state.store.subscriptions || [];
  const strip = $("subs-strip");
  const chips = $("subs-chips");
  if (!subs.length) {
    strip.classList.add("hidden");
    state.subFilter = "all";
    return;
  }
  strip.classList.remove("hidden");
  chips.innerHTML = "";
  for (const s of subs) {
    const card = document.createElement("div");
    card.className = "sub-card" + (state.subFilter === s.id ? " active" : "");
    card.onclick = () => {
      state.subFilter = state.subFilter === s.id ? "all" : s.id;
      renderSubscriptions();
      renderNodeGrid();
    };

    const head = document.createElement("div");
    head.className = "sub-card-head";
    const label = document.createElement("span");
    label.textContent = s.name || s.url;
    const del = document.createElement("button");
    del.className = "sub-chip-del";
    del.title = "移除此订阅";
    del.textContent = "×";
    del.onclick = async (ev) => {
      ev.stopPropagation();
      try {
        state.store = await invoke("subscription_remove", { id: s.id });
        if (state.subFilter === s.id) state.subFilter = "all";
        renderSubscriptions();
        renderNodeGrid();
        showToast("已移除订阅源", "info");
      } catch (err) {
        showToast(String(err), "error");
      }
    };
    head.append(label, del);
    card.appendChild(head);

    if (s.traffic && s.traffic.total > 0) {
      const used = Number(s.traffic.upload || 0) + Number(s.traffic.download || 0);
      const total = Number(s.traffic.total);
      const pct = Math.min(100, Math.round((used / total) * 100));
      const meta = document.createElement("div");
      meta.className = "sub-card-meta mono";
      meta.textContent = `${formatBytes(used)} / ${formatBytes(total)} · ${formatDateYmd(s.traffic.expire)}`;
      const bar = document.createElement("div");
      bar.className = "sub-progress";
      const fill = document.createElement("div");
      fill.className = "sub-progress-fill" + (pct >= 90 ? " danger" : pct >= 70 ? " warn" : "");
      fill.style.width = `${pct}%`;
      bar.appendChild(fill);
      card.append(meta, bar);
    }
    chips.appendChild(card);
  }
}

function renderRegionFilters(nodes) {
  const bar = $("region-filters");
  if (!nodes.length) {
    bar.classList.add("hidden");
    return;
  }
  const counts = new Map();
  for (const n of nodes) {
    const r = detectRegion(n.name);
    counts.set(r, (counts.get(r) || 0) + 1);
  }
  const order = ["香港", "台湾", "日本", "新加坡", "美国", "韩国", "欧洲", "其他"];
  const regions = order.filter((r) => counts.has(r));
  if (regions.length <= 1) {
    bar.classList.add("hidden");
    state.regionFilter = "all";
    return;
  }
  bar.classList.remove("hidden");
  bar.innerHTML = "";
  const addPill = (key, label) => {
    const b = document.createElement("button");
    b.className = "filter-pill" + (state.regionFilter === key ? " active" : "");
    b.textContent = label;
    b.onclick = () => {
      state.regionFilter = key;
      renderNodeGrid();
    };
    bar.appendChild(b);
  };
  addPill("all", `全部地区 (${nodes.length})`);
  for (const r of regions) {
    addPill(r, `${r} (${counts.get(r)})`);
  }
}

function renderNodeGrid() {
  const grid = $("node-grid");
  const nodes = state.store.nodes || [];
  $("nav-node-count").textContent = String(nodes.length);

  if (!nodes.length) {
    $("import-panel").classList.remove("hidden");
    grid.innerHTML = `
      <div class="empty-state">
        <div class="empty-state-title">还没有任何节点</div>
        <div>在上方粘贴订阅链接或 Clash YAML / 节点链接，导入后点击卡片即可零弹窗切换。</div>
      </div>`;
    return;
  }

  let reachable = 0;
  for (const n of nodes) {
    const l = state.latencies.get(n.id);
    if (typeof l === "number") reachable += 1;
  }
  $("nodes-summary-sub").textContent = reachable > 0
    ? `共 ${nodes.length} 个节点 · 已测可用 ${reachable} 个（点击任意卡片免 UAC 即时切换）`
    : `共 ${nodes.length} 个节点（点击任意卡片即可免 UAC 实时切换生效）`;

  renderRegionFilters(nodes);

  const filtered = nodes.filter((n) => {
    if (state.protoFilter !== "all" && n.protocol !== state.protoFilter) return false;
    if (state.regionFilter !== "all" && detectRegion(n.name) !== state.regionFilter) return false;
    if (state.subFilter !== "all" && n.source_id !== state.subFilter) return false;
    if (state.hideTimeout && state.latencies.get(n.id) === "timeout") return false;
    if (state.nodeSearch) {
      const hay = `${n.name} ${n.host} ${n.port} ${n.protocol}`.toLowerCase();
      if (!hay.includes(state.nodeSearch)) return false;
    }
    return true;
  });

  if (state.sortByLatency) {
    const score = (id) => {
      const v = state.latencies.get(id);
      if (typeof v === "number") return v;
      if (v === "timeout") return 999999;
      return 500000;
    };
    filtered.sort((a, b) => score(a.id) - score(b.id));
  }

  if (!filtered.length) {
    grid.innerHTML = `
      <div class="empty-state">
        <div class="empty-state-title">没有匹配的节点</div>
        <div>尝试清空搜索关键字或切换协议筛选条件。</div>
      </div>`;
    return;
  }

  grid.innerHTML = "";
  for (const node of filtered) {
    const isActive = state.store.active_id === node.id;
    const isSwitching = state.switchingId === node.id;
    const card = document.createElement("div");
    card.className = "node-card" + (isActive ? " active" : "") + (isSwitching ? " switching" : "");

    const top = document.createElement("div");
    top.className = "node-card-top";
    const name = document.createElement("div");
    name.className = "node-name";
    name.textContent = node.name;
    top.appendChild(name);
    if (isSwitching) {
      const tag = document.createElement("span");
      tag.className = "node-active-tag";
      tag.textContent = "切换中…";
      top.appendChild(tag);
    } else if (isActive) {
      const tag = document.createElement("span");
      tag.className = "node-active-tag";
      tag.textContent = "当前";
      top.appendChild(tag);
    }

    const host = document.createElement("div");
    host.className = "node-host mono";
    host.textContent = `${node.host}:${node.port}`;

    const foot = document.createElement("div");
    foot.className = "node-card-foot";

    const proto = document.createElement("span");
    proto.className = "proto-tag";
    proto.textContent = protoLabel(node.protocol);

    const actions = document.createElement("div");
    actions.className = "node-actions";

    const latBtn = document.createElement("button");
    latBtn.className = "latency-badge";
    const lat = state.latencies.get(node.id);
    if (lat === undefined) {
      latBtn.textContent = "测速";
    } else if (lat === "timeout") {
      latBtn.textContent = "超时";
      latBtn.classList.add("latency-bad");
    } else {
      latBtn.textContent = `${lat} ms`;
      latBtn.classList.add(lat < 130 ? "latency-good" : lat < 280 ? "latency-warn" : "latency-bad");
    }
    latBtn.onclick = async (ev) => {
      ev.stopPropagation();
      latBtn.textContent = "…";
      try {
        const ms = await invoke("profile_ping", { host: node.host, port: node.port });
        state.latencies.set(node.id, ms);
      } catch {
        state.latencies.set(node.id, "timeout");
      }
      renderNodeGrid();
      renderActiveNodeSummary();
    };

    const delBtn = document.createElement("button");
    delBtn.className = "node-del-btn";
    delBtn.title = "删除节点";
    delBtn.textContent = "×";
    delBtn.onclick = async (ev) => {
      ev.stopPropagation();
      try {
        state.store = await invoke("profile_remove", { id: node.id });
        renderNodeGrid();
        renderActiveNodeSummary();
      } catch (err) {
        showToast(String(err), "error");
      }
    };

    actions.append(latBtn, delBtn);
    foot.append(proto, actions);
    card.append(top, host, foot);

    card.onclick = () => switchNodeNow(node);
    grid.appendChild(card);
  }
}

async function switchNodeNow(node) {
  if (!invoke || state.switchingId) return;
  state.switchingId = node.id;
  renderNodeGrid();
  try {
    const r = state.store.routing || {};
    await invoke("profile_switch_now", {
      id: node.id,
      strictDns: Boolean(r.strict_dns),
      exitLock: Boolean(r.exit_lock),
      autoBypassLan: Boolean(r.auto_bypass_lan),
      bypassCn: Boolean(r.bypass_cn),
    });
    state.store.active_id = node.id;
    showToast(`已切换到 ${node.name}（免 UAC 生效）`, "success");
    refreshDiagnostics();
  } catch (err) {
    showToast(`切换失败：${err}`, "error");
  } finally {
    state.switchingId = null;
    renderNodeGrid();
    renderActiveNodeSummary();
  }
}

async function loadProfiles() {
  if (!invoke) return;
  try {
    state.store = await invoke("profiles_list");
    renderRoutingControls();
    renderSubscriptions();
    renderNodeGrid();
    renderActiveNodeSummary();
  } catch (err) {
    showToast(String(err), "error");
  }
}

$("btn-fetch-sub").addEventListener("click", async () => {
  if (!invoke) return;
  const url = $("sub-url-input").value.trim();
  if (!url) return;
  const btn = $("btn-fetch-sub");
  btn.disabled = true;
  btn.textContent = "拉取中…";
  try {
    state.store = await invoke("profiles_import_url", { url });
    $("sub-url-input").value = "";
    $("import-panel").classList.add("hidden");
    renderSubscriptions();
    renderNodeGrid();
    renderActiveNodeSummary();
    showToast(`订阅导入成功，当前共 ${state.store.nodes.length} 个节点`, "success");
  } catch (err) {
    showToast(`拉取订阅失败：${err}`, "error");
  } finally {
    btn.disabled = false;
    btn.textContent = "拉取订阅";
  }
});

$("btn-import-text").addEventListener("click", async () => {
  if (!invoke) return;
  const text = $("sub-text-input").value.trim();
  if (!text) return;
  try {
    state.store = await invoke("profiles_import", { text });
    $("sub-text-input").value = "";
    $("import-panel").classList.add("hidden");
    renderNodeGrid();
    renderActiveNodeSummary();
    showToast(`解析成功，当前共 ${state.store.nodes.length} 个节点`, "success");
  } catch (err) {
    showToast(`解析失败：${err}`, "error");
  }
});

$("btn-refresh-subs").addEventListener("click", async () => {
  if (!invoke) return;
  const btn = $("btn-refresh-subs");
  btn.disabled = true;
  btn.textContent = "刷新中…";
  try {
    state.store = await invoke("subscriptions_refresh_all");
    renderSubscriptions();
    renderNodeGrid();
    renderActiveNodeSummary();
    showToast(`全部订阅已更新（共 ${state.store.nodes.length} 个节点）`, "success");
  } catch (err) {
    showToast(String(err), "error");
  } finally {
    btn.disabled = false;
    btn.textContent = "刷新全部订阅";
  }
});

async function runPingAll(autoSelectFastest) {
  if (!invoke) return;
  const btn = autoSelectFastest ? $("btn-select-fastest") : $("btn-ping-all");
  const prevText = btn.textContent;
  btn.disabled = true;
  btn.textContent = "测速中…";
  try {
    const results = await invoke("profiles_ping_all");
    for (const r of results) {
      state.latencies.set(r.id, r.latency_ms !== null && r.latency_ms !== undefined ? r.latency_ms : "timeout");
    }
    renderNodeGrid();
    renderActiveNodeSummary();
    if (autoSelectFastest) {
      const fastest = results.find((r) => r.latency_ms !== null && r.latency_ms !== undefined);
      if (!fastest) {
        showToast("全部节点测速超时或不可达", "warn");
      } else {
        const node = state.store.nodes.find((n) => n.id === fastest.id);
        if (node) {
          await switchNodeNow(node);
        }
      }
    } else {
      showToast("全部节点测速完成", "info");
    }
  } catch (err) {
    showToast(String(err), "error");
  } finally {
    btn.disabled = false;
    btn.textContent = prevText;
  }
}

$("btn-ping-all").addEventListener("click", () => runPingAll(false));
$("btn-select-fastest").addEventListener("click", () => runPingAll(true));

// --- Activity & Logs Page ---
function switchActivityTab(tab) {
  state.activityTab = tab;
  $("act-tab-conns").classList.toggle("active", tab === "conns");
  $("act-tab-logs").classList.toggle("active", tab === "logs");
  $("conns-view").classList.toggle("hidden", tab !== "conns");
  $("logs-view").classList.toggle("hidden", tab !== "logs");
  refreshActivity();
}

$("act-tab-conns").addEventListener("click", () => switchActivityTab("conns"));
$("act-tab-logs").addEventListener("click", () => switchActivityTab("logs"));
$("btn-refresh-act").addEventListener("click", () => refreshActivity());
$("act-search").addEventListener("input", (e) => {
  state.actSearch = e.target.value.trim().toLowerCase();
  renderConnections();
  renderLogs();
});

function renderConnections() {
  const tbody = $("conn-tbody");
  const list = state.conns.slice().reverse().filter((c) => {
    if (!state.actSearch) return true;
    return `${c.protocol} ${c.destination}`.toLowerCase().includes(state.actSearch);
  });
  if (!list.length) {
    tbody.innerHTML = `<tr><td colspan="5" style="text-align:center;color:var(--text-muted);padding:32px;">暂无匹配的连接记录</td></tr>`;
    return;
  }
  tbody.innerHTML = "";
  for (const c of list) {
    const tr = document.createElement("tr");
    const protoClass = c.protocol.toLowerCase() === "udp" ? "proto-udp" : "proto-tcp";

    const tdProto = document.createElement("td");
    const badge = document.createElement("span");
    badge.className = `proto-tag ${protoClass}`;
    badge.textContent = c.protocol.toUpperCase();
    tdProto.appendChild(badge);

    const tdDest = document.createElement("td");
    tdDest.className = "mono";
    tdDest.textContent = String(c.destination || "");

    const tdState = document.createElement("td");
    const stateSpan = document.createElement("span");
    stateSpan.style.color = c.active ? "#34d399" : "var(--text-muted)";
    stateSpan.textContent = c.active ? "● 活跃" : "○ 已关闭";
    tdState.appendChild(stateSpan);

    const tdTx = document.createElement("td");
    tdTx.className = "mono";
    tdTx.style.textAlign = "right";
    tdTx.style.color = "#60a5fa";
    tdTx.textContent = formatBytes(c.tx_bytes);

    const tdRx = document.createElement("td");
    tdRx.className = "mono";
    tdRx.style.textAlign = "right";
    tdRx.style.color = "#34d399";
    tdRx.textContent = formatBytes(c.rx_bytes);

    tr.append(tdProto, tdDest, tdState, tdTx, tdRx);
    tbody.appendChild(tr);
  }
}

function renderLogs() {
  const box = $("log-list");
  const list = state.logs.slice().reverse().filter((l) => {
    if (!state.actSearch) return true;
    return `${l.level} ${l.message}`.toLowerCase().includes(state.actSearch);
  });
  if (!list.length) {
    box.innerHTML = `<div style="text-align:center;color:var(--text-muted);padding:28px;">暂无运行日志</div>`;
    return;
  }
  box.innerHTML = "";
  for (const l of list) {
    const row = document.createElement("div");
    row.className = "log-row";
    const lvl = String(l.level || "INFO").toUpperCase();
    const cls = lvl.includes("ERR") ? "log-error" : lvl.includes("WARN") ? "log-warn" : "log-info";
    const lvlEl = document.createElement("span");
    lvlEl.className = `log-lvl ${cls}`;
    lvlEl.textContent = lvl;
    const msgEl = document.createElement("span");
    msgEl.textContent = l.message;
    row.append(lvlEl, msgEl);
    box.appendChild(row);
  }
}

async function refreshActivity() {
  if (!invoke) return;
  try {
    if (state.activityTab === "conns") {
      state.conns = await invoke("netd_connections");
      renderConnections();
    } else {
      state.logs = await invoke("netd_logs");
      renderLogs();
    }
  } catch {
    // Daemon offline; silently handled by sidebar dot
  }
}

// --- Settings Page ---
function renderSysProxy(sp) {
  $("sysproxy-detail").textContent = sp.journal_active
    ? `已由 Netd 接管：${sp.server ?? "-"}`
    : sp.enabled
      ? `外部代理生效中：${sp.server ?? "-"}`
      : "未接管当前用户系统代理";
}

function renderUwp(u) {
  $("uwp-detail").textContent = `已豁免 ${u.currently_exempt}/${u.total_containers} 个 UWP 容器（Netd 新增 ${u.added_by_netd}）`;
}

async function refreshEnvironment() {
  if (!invoke) return;
  try {
    const env = await invoke("environment_status");
    const setPill = (id, label, ok) => {
      const el = $(id);
      el.textContent = `${label}：${ok ? "就绪" : "缺失"}`;
      el.className = `env-pill ${ok ? "ok" : "missing"}`;
    };
    setPill("env-wintun", "Wintun", env.wintun_ready);
    setPill("env-xray", "Xray", env.xray_ready);
    setPill("env-config", "配置", env.config_ready);

    const banner = $("setup-banner");
    const needWintun = !env.wintun_ready;
    const needXray = !env.xray_ready;
    if (needWintun || needXray) {
      banner.classList.remove("hidden");
      const missing = [needWintun ? "Wintun 驱动" : null, needXray ? "Xray 内核" : null].filter(Boolean).join(" 与 ");
      $("setup-banner-desc").textContent = `缺少 ${missing}，点击右侧按钮单次授权即可自动下载并校验安装。`;
    } else {
      banner.classList.add("hidden");
    }
  } catch {}
}

function renderGitProxy(val) {
  $("git-proxy-status").textContent = val ? `当前 Git 全局代理：${val}` : "未配置 Git 全局代理";
}

async function refreshSettings() {
  if (!invoke) return;
  refreshEnvironment();
  try { $("chk-autostart").checked = await invoke("autostart_status"); } catch {}
  try { renderSysProxy(await invoke("sysproxy_status")); } catch {}
  try { renderUwp(await invoke("uwp_status")); } catch {}
  try { renderGitProxy(await invoke("git_proxy_status")); } catch {}
}

$("chk-autostart").addEventListener("change", async () => {
  try {
    const on = await invoke("autostart_set", { enabled: $("chk-autostart").checked });
    showToast(on ? "已开启开机静默自启" : "已关闭开机自启", "info");
  } catch (err) {
    showToast(String(err), "error");
  }
});

$("chk-auto-connect").addEventListener("change", async () => {
  try {
    const on = await invoke("auto_connect_set", { enabled: $("chk-auto-connect").checked });
    state.store.routing.auto_connect = on;
    showToast(on ? "已开启启动时自动重连" : "已关闭自动重连", "info");
  } catch (err) {
    showToast(String(err), "error");
  }
});

$("btn-sp-enable").addEventListener("click", async () => {
  try {
    renderSysProxy(await invoke("sysproxy_enable", { server: $("sysproxy-input").value, bypass: null }));
    showToast("已接管当前用户系统代理", "success");
  } catch (err) { showToast(String(err), "error"); }
});

$("btn-sp-disable").addEventListener("click", async () => {
  try {
    renderSysProxy(await invoke("sysproxy_disable"));
    showToast("已还原系统代理设置", "info");
  } catch (err) { showToast(String(err), "error"); }
});

$("btn-uwp-exempt").addEventListener("click", async () => {
  try {
    renderUwp(await invoke("uwp_exempt"));
    showToast("已完成 UWP 应用回环豁免", "success");
  } catch (err) { showToast(String(err), "error"); }
});

$("btn-uwp-restore").addEventListener("click", async () => {
  try {
    renderUwp(await invoke("uwp_restore"));
    showToast("已还原 UWP 豁免状态", "info");
  } catch (err) { showToast(String(err), "error"); }
});

$("btn-save-routing").addEventListener("click", async () => {
  if (!invoke) return;
  const parseList = (v) => v.split(/[\s,]+/).map((s) => s.trim()).filter(Boolean);
  const prefs = {
    strict_dns: Boolean(state.store.routing.strict_dns),
    exit_lock: Boolean(state.store.routing.exit_lock),
    auto_bypass_lan: $("chk-bypass-lan").checked,
    bypass_cn: Boolean(state.store.routing.bypass_cn),
    direct_domains: parseList($("direct-domains").value),
    proxy_domains: parseList($("proxy-domains").value),
    auto_connect: Boolean(state.store.routing.auto_connect),
    sub_auto_update_hours: Number(state.store.routing.sub_auto_update_hours || 0),
  };
  try {
    await invoke("routing_save", { prefs });
    state.store.routing = prefs;
    await invoke("routing_apply_now", {
      strictDns: prefs.strict_dns,
      exitLock: prefs.exit_lock,
      autoBypassLan: prefs.auto_bypass_lan,
      bypassCn: prefs.bypass_cn,
    });
    showToast("自定义分流规则已保存并热生效", "success");
  } catch (err) {
    showToast(String(err), "error");
  }
});

async function runSetupComponent(component) {
  try {
    showToast(`正在调用安装脚本安装 ${component}…`, "info");
    const msg = await invoke("setup_component_elevated", { component });
    showToast(msg, "success");
    refreshEnvironment();
  } catch (err) {
    showToast(String(err), "error");
  }
}

$("banner-setup-all").addEventListener("click", async () => {
  if (!invoke) return;
  const btn = $("banner-setup-all");
  btn.disabled = true;
  btn.textContent = "正在安装…";
  try {
    showToast("正在单次授权安装所需底层组件…", "info");
    const msg = await invoke("setup_all_elevated");
    showToast(msg, "success");
    refreshEnvironment();
  } catch (err) {
    showToast(String(err), "error");
  } finally {
    btn.disabled = false;
    btn.textContent = "一键安装所需组件";
  }
});
$("btn-setup-wintun").addEventListener("click", () => runSetupComponent("wintun"));
$("btn-setup-xray").addEventListener("click", () => runSetupComponent("xray"));

$("btn-backup").addEventListener("click", async () => {
  try {
    const out = await invoke("profiles_export_backup");
    showToast(`节点配置已备份到 ${out}`, "success");
  } catch (err) { showToast(String(err), "error"); }
});

$("btn-update").addEventListener("click", async () => {
  try {
    const info = await invoke("check_for_updates");
    if (info.update_available) {
      state.latestReleaseUrl = info.release_url;
      $("update-banner-text").textContent = `发现新版本 v${info.latest_version}（当前 v${info.current_version}）`;
      $("update-banner").classList.remove("hidden");
      showToast(`发现新版本 v${info.latest_version}`, "warn");
    } else {
      $("update-banner").classList.add("hidden");
      showToast(`当前已是最新版本 v${info.current_version}`, "success");
    }
  } catch (err) { showToast(String(err), "error"); }
});

$("btn-open-release").addEventListener("click", async () => {
  if (!state.latestReleaseUrl) return;
  try {
    await invoke("open_external_url", { url: state.latestReleaseUrl });
  } catch (err) {
    showToast(String(err), "error");
  }
});

$("btn-support-bundle").addEventListener("click", async () => {
  try {
    const out = await invoke("export_support_bundle");
    showToast(`诊断包已导出至 ${out}`, "success");
  } catch (err) { showToast(String(err), "error"); }
});

$("btn-apply-elevated").addEventListener("click", async () => {
  try {
    const msg = await invoke("apply_draft_elevated");
    showToast(msg, "success");
    refreshDiagnostics();
  } catch (err) { showToast(String(err), "error"); }
});

$("btn-recover").addEventListener("click", async () => {
  try {
    await invoke("netd_recover");
    showToast("已完成网络状态恢复与清理", "success");
    refreshDiagnostics();
  } catch (err) { showToast(String(err), "error"); }
});

// --- Periodic Telemetry Loop ---
async function refreshDiagnostics() {
  if (!invoke) {
    renderPhase(null);
    return;
  }
  try {
    const diag = await invoke("netd_diagnostics");
    renderPhase(diag);

    const now = Date.now();
    let rxRate = 0;
    let txRate = 0;
    if (state.prevTraffic && now > state.prevTraffic.ts && diag.rx_bytes >= state.prevTraffic.rx && diag.tx_bytes >= state.prevTraffic.tx) {
      const dt = (now - state.prevTraffic.ts) / 1000;
      rxRate = (diag.rx_bytes - state.prevTraffic.rx) / dt;
      txRate = (diag.tx_bytes - state.prevTraffic.tx) / dt;
    }
    state.prevTraffic = { ts: now, rx: diag.rx_bytes, tx: diag.tx_bytes };

    state.rxHistory.push(rxRate);
    state.rxHistory.shift();
    state.txHistory.push(txRate);
    state.txHistory.shift();
    renderSparkline();

    const rxText = `${formatBytes(rxRate)}/s`;
    const txText = `${formatBytes(txRate)}/s`;
    $("home-rx-speed").textContent = rxText;
    $("home-tx-speed").textContent = txText;
    $("sidebar-rx-speed").textContent = rxText;
    $("sidebar-tx-speed").textContent = txText;
    $("home-rx-total").textContent = formatBytes(diag.rx_bytes);
    $("home-tx-total").textContent = formatBytes(diag.tx_bytes);
    $("home-sessions").textContent = String(diag.active_sessions ?? 0);

    const connPill = $("nav-conn-count");
    const activeCount = Number(diag.active_sessions || 0);
    connPill.textContent = String(activeCount);
    connPill.classList.toggle("hidden", activeCount === 0);
  } catch {
    renderPhase(null);
  }

  if (state.page === "activity" && state.activityTab === "conns") {
    refreshActivity();
  }
}


function applyTheme(theme) {
  const mode = theme === "light" ? "light" : "dark";
  document.documentElement.setAttribute("data-theme", mode);
  $("theme-dark").classList.toggle("active", mode === "dark");
  $("theme-light").classList.toggle("active", mode === "light");
  try { localStorage.setItem("netd_theme", mode); } catch {}
  invoke?.("window_set_theme", { theme: mode }).catch(() => {});
}

$("theme-dark").addEventListener("click", () => applyTheme("dark"));
$("theme-light").addEventListener("click", () => applyTheme("light"));

$("sel-sub-auto-update").addEventListener("change", async () => {
  if (!invoke) return;
  const hours = Number($("sel-sub-auto-update").value || 0);
  try {
    const saved = await invoke("sub_auto_update_set", { hours });
    state.store.routing.sub_auto_update_hours = saved;
    showToast(saved > 0 ? `已开启每 ${saved} 小时静默更新订阅` : "已关闭订阅定时自动刷新", "info");
  } catch (err) {
    showToast(String(err), "error");
  }
});


async function importSmartText(rawText) {
  if (!invoke) return;
  const text = String(rawText || "").trim();
  if (!text) {
    showToast("内容为空，未发现可导入的订阅或节点", "warn");
    return;
  }
  try {
    if (/^https?:\/\/\S+$/i.test(text) && !text.includes("\n")) {
      showToast("识别到订阅链接，正在拉取…", "info");
      state.store = await invoke("profiles_import_url", { url: text });
    } else {
      state.store = await invoke("profiles_import", { text });
    }
    $("import-panel").classList.add("hidden");
    renderSubscriptions();
    renderNodeGrid();
    renderActiveNodeSummary();
    showToast(`导入成功，当前共 ${state.store.nodes.length} 个节点`, "success");
  } catch (err) {
    showToast(`导入失败：${err}`, "error");
  }
}

$("btn-paste-import").addEventListener("click", async () => {
  try {
    const clip = await navigator.clipboard.readText();
    await importSmartText(clip);
  } catch {
    $("import-panel").classList.remove("hidden");
    showToast("请直接在下方输入框按 Ctrl+V 粘贴导入", "info");
  }
});

// Window-wide Drag & Drop YAML / subscription file import
let dragDepth = 0;
window.addEventListener("dragenter", (e) => {
  e.preventDefault();
  dragDepth += 1;
  $("drop-overlay").classList.remove("hidden");
});
window.addEventListener("dragover", (e) => {
  e.preventDefault();
});
window.addEventListener("dragleave", () => {
  dragDepth = Math.max(0, dragDepth - 1);
  if (dragDepth === 0) $("drop-overlay").classList.add("hidden");
});
window.addEventListener("drop", async (e) => {
  e.preventDefault();
  dragDepth = 0;
  $("drop-overlay").classList.add("hidden");
  const file = e.dataTransfer?.files?.[0];
  if (!file) return;
  try {
    const content = await file.text();
    switchPage("nodes");
    await importSmartText(content);
  } catch (err) {
    showToast(`读取拖入文件失败：${err}`, "error");
  }
});

// Developer tools proxy helpers
function currentProxyAddr() {
  return ($("sysproxy-input").value || "127.0.0.1:10808").trim();
}

async function copyShellSnippet(label, snippet) {
  try {
    await navigator.clipboard.writeText(snippet);
    showToast(`已复制 ${label} 代理命令到剪贴板`, "success");
  } catch {
    showToast("复制失败，请手动复制：" + snippet, "warn");
  }
}

$("btn-copy-ps").addEventListener("click", () => {
  const addr = currentProxyAddr();
  copyShellSnippet("PowerShell", `$env:HTTP_PROXY="http://${addr}"; $env:HTTPS_PROXY="http://${addr}"; $env:ALL_PROXY="socks5h://${addr}"`);
});
$("btn-copy-cmd").addEventListener("click", () => {
  const addr = currentProxyAddr();
  copyShellSnippet("CMD", `set HTTP_PROXY=http://${addr} && set HTTPS_PROXY=http://${addr} && set ALL_PROXY=socks5h://${addr}`);
});
$("btn-copy-bash").addEventListener("click", () => {
  const addr = currentProxyAddr();
  copyShellSnippet("Bash", `export HTTP_PROXY="http://${addr}" HTTPS_PROXY="http://${addr}" ALL_PROXY="socks5h://${addr}"`);
});

$("btn-git-enable").addEventListener("click", async () => {
  if (!invoke) return;
  try {
    const url = `socks5h://${currentProxyAddr()}`;
    renderGitProxy(await invoke("git_proxy_set", { proxy: url }));
    showToast(`已启用 Git 全局代理（${url}）`, "success");
  } catch (err) {
    showToast(String(err), "error");
  }
});

$("btn-git-clear").addEventListener("click", async () => {
  if (!invoke) return;
  try {
    renderGitProxy(await invoke("git_proxy_set", { proxy: null }));
    showToast("已清除 Git 全局代理", "info");
  } catch (err) {
    showToast(String(err), "error");
  }
});

$("btn-restore-backup").addEventListener("click", async () => {
  if (!invoke) return;
  try {
    state.store = await invoke("profiles_restore_default_backup");
    renderRoutingControls();
    renderSubscriptions();
    renderNodeGrid();
    renderActiveNodeSummary();
    showToast(`已从备份恢复 ${state.store.nodes.length} 个节点`, "success");
  } catch (err) {
    showToast(String(err), "error");
  }
});

$("btn-open-data-dir").addEventListener("click", async () => {
  if (!invoke) return;
  try {
    await invoke("open_data_dir");
  } catch (err) {
    showToast(String(err), "error");
  }
});

// Apply persisted theme immediately
try {
  applyTheme(localStorage.getItem("netd_theme") || "dark");
} catch {}

// Initial bootstrap
renderSparkline();
loadProfiles();
refreshEnvironment();
refreshDiagnostics();
setInterval(refreshDiagnostics, 1200);
