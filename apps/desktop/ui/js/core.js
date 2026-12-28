(() => {
  const App = (window.NetdApp = window.NetdApp || {});
  const invoke = window.__TAURI__?.core?.invoke;
  const $ = (id) => document.getElementById(id);
  const tr = (key, fallback, vars) => window.NetdI18n?.t(key, vars) || fallback;
  const isEn = () => !!window.NetdI18n?.isEn?.();

  const SINGBOX_PROTOS = new Set(["any_tls", "tuic", "shadow_tls", "hysteria1", "ssh"]);
  function nodeRequiresSingbox(n) {
    const k = protoInfo(n).key;
    return SINGBOX_PROTOS.has(k) || (k === "shadowsocks" && (!!n?.plugin || !!n?.uot));
  }

  const state = {
    page: "home",
    appVersion: "1.9.0",
    actTab: "conns",
    sTab: "general",
    diag: null,
    diagLoaded: false,
    localCoreRunning: false,
    localCoreEngine: null,
    env: { wintun_ready: true, xray_ready: true, singbox_ready: false, config_ready: true },
    store: { nodes: [], subscriptions: [], pinned_ids: [], active_id: null, routing: { ui_advanced_mode: false, config_override_patch: null, bypass_cn: true, strict_dns: false, exit_lock: false, block_webrtc: false, auto_bypass_lan: true, allow_lan: false, desktop_notifications: true, local_socks_port: 10808, local_http_port: 10809, auto_connect: false, auto_failover: false, sub_auto_update_hours: 0, dns_server: "1.1.1.1", direct_domains: [], proxy_domains: [], block_domains: [], direct_ips: [], proxy_ips: [], block_ips: [], theme: "light" } },
    autostart: false,
    sysproxy: null,
    uwpText: "",
    gitProxy: null,
    webdav: { url: "", username: "", password: "", passphrase: "" },
    lanIp: null,
    crashNotice: null,
    protocolStatus: { netd_registered: false, clash_registered: false },
    pendingDeepLink: null,
    lastSyncedTheme: null,
    latencies: {},      // id -> number | "timeout"
    latHistory: {},     // id -> Array<number|null> (max 20)
    nodeSpeeds: {},     // id -> { mbps, ok, error }
    conns: [],
    logs: [],
    prevTraffic: null,
    rxSpeed: 0,
    txSpeed: 0,
    rxHist: new Array(40).fill(0),
    txHist: new Array(40).fill(0),
    exitProbe: null,
    speedTest: null,
    regionFilter: "all",
    protoFilter: "all",
    subFilter: "all",
    onlyPinned: false,
    sortLatency: localStorage.getItem("netd.sortLatency") === "1",
    hideTimeout: localStorage.getItem("netd.hideTimeout") === "1",
    nodesView: localStorage.getItem("netd.nodesView") === "list" ? "list" : "card",
    onlyActiveConns: localStorage.getItem("netd.onlyActiveConns") === "1",
    actSort: localStorage.getItem("netd.actSort") || "recent",
    actRouteFilter: "all",
    selectedConnTargets: new Set(),
    actPaused: false,
    closeToTray: localStorage.getItem("netd.closeToTray") !== "0",
    actProtoFilter: "all",
    logLevelFilter: "all",
    confirmClear: false,
    confirmPurgeTo: false,
    confirmRecover: false,
    busyPower: false,
    takeoverError: null,
    busyPing: null,
    pingProgress: null,
    activePingStreamIds: null,
    nodeBatchResult: "",
    busyPingNodes: new Set(),
    busySpeedNodes: new Set(),
    busyProbe: false,
    busySpeed: false,
    busySetup: false,
    busyUpdate: false,
    updateInfo: null,
    lastSidecarRestarts: 0,
    toastTimer: null,
    mcpState: { policy: "deny", pending_approvals: [], recent_audit: [] },
    supportBundle: null,
    settingsFilter: "",
    lastModalTrigger: null,
    editingNode: null,
    createMode: false,
    editingGroupId: null,
    expandedGroupCandId: null,
    selectedConnId: null,
    connDrawerTrace: null,
    connDrawerTraceKey: "",
    groupProbeLatency: {},
    cmdMatches: [],
    cmdIndex: 0,
    importInProgress: false,
    busyHealth: false,
    busyRescue: false,
    oobeStep: 1,
    subAlertDismissed: false,
    updateProgress: null,
    pollDiagBusy: false,
    devEnv: null,
    busyDevScan: false,
    cfgPreviewMode: "sysproxy",
    cfgRedact: true,
    cfgPreview: null,
    cfgPreviewError: null,
    cfgPreviewLoading: false,
    cfgPatchFeedback: null,
  };

  function toast(msg, isErr = false) {
    $("toast-msg").textContent = msg;
    const dot = $("toast").querySelector(".toast-dot");
    if (dot) dot.classList.toggle("err", !!isErr);
    $("toast").classList.remove("hidden");
    clearTimeout(state.toastTimer);
    state.toastTimer = setTimeout(() => $("toast").classList.add("hidden"), isErr ? 4600 : 3400);
  }

  function fmtBytesParts(n) {
    const units = ["B", "KB", "MB", "GB", "TB"];
    let v = Math.max(0, Number(n) || 0), i = 0;
    while (v >= 1024 && i < units.length - 1) { v /= 1024; i++; }
    return { val: (v >= 10 || i === 0) ? v.toFixed(0) : v.toFixed(1), unit: units[i] };
  }

  function fmtBytes(n) {
    const p = fmtBytesParts(n);
    return `${p.val} ${p.unit}`;
  }

  function fmtUptime(s) {
    const sec = Math.max(0, Math.floor(s || 0));
    const h = String(Math.floor(sec / 3600)).padStart(2, "0");
    const m = String(Math.floor((sec % 3600) / 60)).padStart(2, "0");
    const r = String(sec % 60).padStart(2, "0");
    return `${h}:${m}:${r}`;
  }

  function fmtRelativeTime(unixSecs) {
    if (!unixSecs || unixSecs <= 0) return "";
    const diff = Math.max(0, Math.floor(Date.now() / 1000) - unixSecs);
    if (diff < 60) return isEn() ? "just now" : "刚刚更新";
    if (diff < 3600) {
      const m = Math.floor(diff / 60);
      return isEn() ? `${m}m ago` : `${m} 分钟前`;
    }
    if (diff < 86400) {
      const h = Math.floor(diff / 3600);
      return isEn() ? `${h}h ago` : `${h} 小时前`;
    }
    const d = Math.floor(diff / 86400);
    return isEn() ? `${d}d ago` : `${d} 天前`;
  }

  function detectRegion(name = "") {
    const s = String(name || "");
    const u = s.toUpperCase();
    if (s.includes("香港") || s.includes("🇭🇰") || /(^|[^A-Z])HK([^A-Z]|$)/.test(u) || /HONG\s*KONG/.test(u)) return "香港";
    if (s.includes("日本") || s.includes("东京") || s.includes("大阪") || s.includes("🇯🇵") || /(^|[^A-Z])JP([^A-Z]|$)/.test(u) || /JAPAN|TOKYO|OSAKA/.test(u)) return "日本";
    if (s.includes("新加坡") || s.includes("狮城") || s.includes("🇸🇬") || /(^|[^A-Z])SG([^A-Z]|$)/.test(u) || /SINGAPORE/.test(u)) return "新加坡";
    if (s.includes("台湾") || s.includes("台灣") || s.includes("台北") || s.includes("🇹🇼") || /(^|[^A-Z])TW([^A-Z]|$)/.test(u) || /TAIWAN|TAIPEI/.test(u)) return "台湾";
    if (s.includes("美国") || s.includes("美國") || s.includes("洛杉矶") || s.includes("西雅图") || s.includes("硅谷") || s.includes("🇺🇸") || /(^|[^A-Z])(US|USA)([^A-Z]|$)/.test(u) || /AMERICA|LOS\s*ANGELES|SEATTLE|SAN\s*JOSE|NEW\s*YORK/.test(u)) return "美国";
    if (s.includes("韩国") || s.includes("首尔") || s.includes("🇰🇷") || /(^|[^A-Z])KR([^A-Z]|$)/.test(u) || /KOREA|SEOUL/.test(u)) return "韩国";
    if (s.includes("英国") || s.includes("德国") || s.includes("法国") || s.includes("荷兰") || s.includes("欧洲") || /[🇬🇧🇩🇪🇫🇷🇳🇱]/.test(s) || /(^|[^A-Z])(UK|GB|DE|FR|NL|EU)([^A-Z]|$)/.test(u) || /LONDON|FRANKFURT|EUROPE|GERMANY|NETHERLANDS/.test(u)) return "欧洲";
    return "其他";
  }

  function regionLabel(reg) {
    if (!isEn()) return reg;
    const map = { "香港": "HK", "日本": "Japan", "新加坡": "Singapore", "台湾": "Taiwan", "美国": "US", "韩国": "Korea", "欧洲": "Europe", "其他": "Other" };
    return map[reg] || reg;
  }

  function isPhaseActive(phase) {
    return String(phase || "").toLowerCase() === "active";
  }

  function protoInfo(kind) {
    if (!kind) return { key: "other", label: "NODE" };
    const raw = typeof kind === "string" ? kind : (kind.protocol || Object.keys(kind).at(0) || "");
    const k = String(raw).toLowerCase();
    const map = new Map([
      ["vless", { key: "vless", label: "VLESS" }],
      ["vmess", { key: "vmess", label: "VMess" }],
      ["trojan", { key: "trojan", label: "Trojan" }],
      ["shadowsocks", { key: "shadowsocks", label: "SS" }],
      ["http", { key: "http", label: "HTTP" }],
      ["wireguard", { key: "wireguard", label: "WireGuard" }],
      ["hysteria2", { key: "hysteria2", label: "Hysteria2" }],
      ["any_tls", { key: "any_tls", label: "AnyTLS" }],
      ["tuic", { key: "tuic", label: "TUIC" }],
      ["shadow_tls", { key: "shadow_tls", label: "ShadowTLS" }],
      ["hysteria1", { key: "hysteria1", label: "Hysteria1" }],
      ["ssh", { key: "ssh", label: "SSH" }],
      ["masque", { key: "masque", label: "MASQUE" }],
      ["socks5", { key: "socks5", label: "SOCKS5" }],
    ]);
    return map.get(k) || { key: k || "other", label: (k || "node").toUpperCase() };
  }

  function setSwitch(el, on) {
    if (el) el.setAttribute("aria-checked", on ? "true" : "false");
  }

  const NODE_METRICS_KEY = "netd.nodeMetrics.v1";
  const NODE_SPEEDS_KEY = "netd.nodeSpeeds.v1";
  const OOBE_DONE_KEY = "netd.oobeDone.v1";

  function loadNodeMetrics(validIds) {
    try {
      const raw = JSON.parse(localStorage.getItem(NODE_METRICS_KEY) || "{}");
      if (!raw || typeof raw !== "object") return {};
      const validSet = Array.isArray(validIds) ? new Set(validIds) : null;
      const cleaned = {};
      Object.entries(raw).forEach(([id, samples]) => {
        if (validSet && !validSet.has(id)) return;
        if (!Array.isArray(samples)) return;
        const norm = samples.slice(-20).map((v) => (typeof v === "number" && Number.isFinite(v) ? v : null));
        if (norm.length) cleaned[id] = norm;
      });
      return cleaned;
    } catch { return {}; }
  }

  function saveNodeMetrics() {
    try {
      localStorage.setItem(NODE_METRICS_KEY, JSON.stringify(state.latHistory || {}));
    } catch {}
  }

  function loadNodeSpeeds(validIds) {
    try {
      const raw = JSON.parse(localStorage.getItem(NODE_SPEEDS_KEY) || "{}");
      if (!raw || typeof raw !== "object") return {};
      const validSet = Array.isArray(validIds) ? new Set(validIds) : null;
      const cleaned = {};
      Object.entries(raw).forEach(([id, rec]) => {
        if (validSet && !validSet.has(id)) return;
        if (!rec || typeof rec !== "object") return;
        if (typeof rec.ok !== "boolean") return;
        cleaned[id] = {
          ok: rec.ok,
          mbps: typeof rec.mbps === "number" && Number.isFinite(rec.mbps) ? rec.mbps : 0,
          error: typeof rec.error === "string" ? rec.error : null,
        };
      });
      return cleaned;
    } catch { return {}; }
  }

  function saveNodeSpeeds() {
    try {
      localStorage.setItem(NODE_SPEEDS_KEY, JSON.stringify(state.nodeSpeeds || {}));
    } catch {}
  }

  function recordNodeSpeed(id, res) {
    if (!id || !res || typeof res !== "object") return;
    state.nodeSpeeds[id] = {
      ok: !!res.ok,
      mbps: typeof res.mbps === "number" && Number.isFinite(res.mbps) ? res.mbps : 0,
      error: res.error || null,
    };
    saveNodeSpeeds();
  }

  function latencyTier(v) {
    if (typeof v === "number" && Number.isFinite(v)) {
      if (v < 150) return "good";
      if (v < 350) return "warn";
      return "bad";
    }
    if (v === "timeout") return "bad";
    return "idle";
  }

  function speedTier(rec) {
    if (!rec) return "idle";
    if (!rec.ok) return "bad";
    if (rec.mbps >= 10) return "good";
    if (rec.mbps >= 3) return "warn";
    return "low";
  }

  function formatSpeedMbps(mbps) {
    const n = Number(mbps) || 0;
    if (n > 0 && n < 0.1) return `${n.toFixed(2)} MB/s`;
    return `${n.toFixed(1)} MB/s`;
  }

  function nodeAvailability(nodeId) {
    const hist = state.latHistory[nodeId] || [];
    if (!hist.length) return { count: 0, okCount: 0, pct: 0, avg: null };
    const ok = hist.filter((x) => typeof x === "number");
    const pct = Math.round((ok.length / hist.length) * 100);
    const avg = ok.length ? Math.round(ok.reduce((a, b) => a + b, 0) / ok.length) : null;
    return { count: hist.length, okCount: ok.length, pct, avg };
  }

  function latencyTooltip(nodeId) {
    const hist = state.latHistory[nodeId] || [];
    if (!hist.length) return isEn() ? "Click to test real proxy latency" : "点击测试该节点真实代理延迟";
    const ok = hist.filter((x) => typeof x === "number");
    const avail = Math.round((ok.length / hist.length) * 100);
    if (!ok.length) return isEn() ? `Last ${hist.length} tests timed out (0% avail) · Click to retest` : `最近 ${hist.length} 次均超时 (可用率 0%) · 点击重测`;
    const min = Math.min(...ok), max = Math.max(...ok);
    const avg = Math.round(ok.reduce((a, b) => a + b, 0) / ok.length);
    return isEn()
      ? `Last ${hist.length}: min ${min}ms · avg ${avg}ms · max ${max}ms · avail ${avail}% · Click to retest`
      : `最近 ${hist.length} 次：最小 ${min}ms · 均值 ${avg}ms · 最大 ${max}ms · 可用率 ${avail}% · 点击重测`;
  }

  function buildSigBarsHTML(nodeId) {
    const full = state.latHistory[nodeId] || [];
    const hist = full.slice(-10);
    const latest = state.latencies[nodeId];
    const okAll = full.filter((v) => typeof v === "number");
    const avg = okAll.length ? Math.round(okAll.reduce((a, b) => a + b, 0) / okAll.length) : null;
    const avail = full.length ? Math.round((okAll.length / full.length) * 100) : 0;
    const tip = full.length
      ? (isEn() ? `Last ${full.length} · avg ${avg == null ? "--" : avg + "ms"} · avail ${avail}%` : `最近 ${full.length} 次 · 平均 ${avg == null ? "--" : avg + "ms"} · 可用率 ${avail}%`)
      : (isEn() ? "Not tested yet" : "尚未测速");
    let html = `<span class="sig-bars" title="${escapeHtml(tip)}">`;
    if (hist.length === 0) {
      for (let i = 0; i < 10; i++) html += '<i class="sig-bar"></i>';
      return html + "</span>";
    }
    if (hist.length < 3) {
      let lit = 0;
      let cls = "";
      if (typeof latest === "number") {
        if (latest < 90) { lit = 9; cls = "jade"; }
        else if (latest < 160) { lit = 7; cls = "jade"; }
        else if (latest < 260) { lit = 5; cls = "amber"; }
        else { lit = 3; cls = "orange"; }
      } else {
        lit = 1; cls = "orange";
      }
      for (let i = 0; i < 10; i++) {
        if (i < lit) {
          const isPeak = (i === lit - 1 && cls === "jade");
          html += `<i class="sig-bar filled${isPeak ? " jade" : cls === "jade" ? "" : " " + cls}"></i>`;
        } else {
          html += '<i class="sig-bar"></i>';
        }
      }
      return html + "</span>";
    }
    const offset = Math.max(0, 10 - hist.length);
    for (let i = 0; i < 10; i++) {
      if (i < offset) {
        html += '<i class="sig-bar"></i>';
      } else {
        const ms = hist.at(i - offset);
        if (ms == null) html += '<i class="sig-bar filled orange"></i>';
        else if (ms < 130) html += `<i class="sig-bar filled${i === 9 ? " jade" : ""}"></i>`;
        else if (ms < 260) html += '<i class="sig-bar filled amber"></i>';
        else html += '<i class="sig-bar filled orange"></i>';
      }
    }
    return html + "</span>";
  }

  function recordLatency(id, ms, persist = true) {
    state.latencies[id] = ms == null ? "timeout" : ms;
    const arr = state.latHistory[id] || [];
    arr.push(ms == null ? null : ms);
    if (arr.length > 20) arr.shift();
    state.latHistory[id] = arr;
    if (persist) saveNodeMetrics();
  }

  function buildCurvePath(data, maxV, w, h) {
    const step = w / (data.length - 1);
    const pts = data.map((v, i) => [i * step, h - 4 - (v / maxV) * (h - 12)]);
    let d = `M ${pts[0][0].toFixed(1)} ${pts[0][1].toFixed(1)}`;
    for (let i = 1; i < pts.length; i++) {
      const mx = ((pts[i - 1][0] + pts[i][0]) * 0.5).toFixed(1);
      d += ` C ${mx} ${pts[i - 1][1].toFixed(1)}, ${mx} ${pts[i][1].toFixed(1)}, ${pts[i][0].toFixed(1)} ${pts[i][1].toFixed(1)}`;
    }
    return d;
  }
  function sortedNodes() {
    const activeId = state.store.active_id;
    const pins = new Set(state.store.pinned_ids || []);
    return [...(state.store.nodes || [])].sort((a, b) => {
      const aa = a.id === activeId ? 0 : 1, ba = b.id === activeId ? 0 : 1;
      if (aa !== ba) return aa - ba;
      const ap = pins.has(a.id) ? 0 : 1, bp = pins.has(b.id) ? 0 : 1;
      if (ap !== bp) return ap - bp;
      const al = typeof state.latencies[a.id] === "number" ? state.latencies[a.id] : 999999;
      const bl = typeof state.latencies[b.id] === "number" ? state.latencies[b.id] : 999999;
      return al - bl;
    });
  }
  function getFilteredNodes() {
    const nodes = state.store?.nodes || [];
    const q = ($("node-search")?.value || "").trim().toLowerCase();
    const pins = new Set(state.store?.pinned_ids || []);
    const list = nodes.filter((n) => {
      if (state.regionFilter !== "all" && detectRegion(n.name) !== state.regionFilter) return false;
      if (state.protoFilter !== "all" && protoInfo(n).key !== state.protoFilter) return false;
      if (state.subFilter !== "all" && n.source_id !== state.subFilter) return false;
      if (state.onlyPinned && !pins.has(n.id)) return false;
      if (state.hideTimeout && Object.prototype.hasOwnProperty.call(state.latencies, n.id) && state.latencies[n.id] === "timeout") return false;
      if (q && !`${n.name} ${n.host} ${n.port}`.toLowerCase().includes(q)) return false;
      return true;
    });
    list.sort((a, b) => {
      const ap = pins.has(a.id) ? 0 : 1, bp = pins.has(b.id) ? 0 : 1;
      if (ap !== bp) return ap - bp;
      if (!state.sortLatency) return 0;
      const al = typeof state.latencies[a.id] === "number" ? state.latencies[a.id] : 999999;
      const bl = typeof state.latencies[b.id] === "number" ? state.latencies[b.id] : 999999;
      return al - bl;
    });
    return list;
  }
  const themeMediaQuery = window.matchMedia?.("(prefers-color-scheme: dark)") || null;
  function escapeHtml(s = "") {
    return String(s).replace(/[&<>"']/g, (m) => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" }[m]));
  }
  function connectionContext() {
    return JSON.stringify([state.store.active_id, state.store.routing?.routing_mode,
      state.store.routing?.takeover_mode, state.localCoreRunning, state.sysproxy?.journal_active, state.diag?.phase]);
  }
  const TRAFFIC_HIST_KEY = "netd.trafficHistory.v1";
  state.profileSets = { active_id: "default", profiles: [] };
  state.trafficHistory = { days: {} };
  let pendingTrafficRx = 0;
  let pendingTrafficTx = 0;
  let pendingTrafficTimer = null;
  let trafficFlushInFlight = false;

  function todayKey(offsetDays = 0) {
    const dt = new Date(Date.now() - offsetDays * 86400000);
    return `${dt.getFullYear()}-${String(dt.getMonth() + 1).padStart(2, "0")}-${String(dt.getDate()).padStart(2, "0")}`;
  }
  function isNodeRenderSupported(node) {
    return protoInfo(node).key !== "masque";
  }
  async function flushPendingTraffic() {
    if (trafficFlushInFlight || !invoke) return;
    const rxDelta = Math.round(pendingTrafficRx);
    const txDelta = Math.round(pendingTrafficTx);
    if (rxDelta <= 0 && txDelta <= 0) return;
    pendingTrafficRx = 0;
    pendingTrafficTx = 0;
    trafficFlushInFlight = true;
    try {
      const updated = await invoke("record_traffic_delta", {
        dateKey: todayKey(0),
        rxDelta,
        txDelta,
      });
      if (updated && updated.days && typeof updated.days === "object") {
        state.trafficHistory = { days: { ...updated.days } };
      }
    } catch {
      pendingTrafficRx += rxDelta;
      pendingTrafficTx += txDelta;
    } finally {
      trafficFlushInFlight = false;
      if ((pendingTrafficRx > 0 || pendingTrafficTx > 0) && !pendingTrafficTimer) {
        pendingTrafficTimer = setTimeout(() => {
          pendingTrafficTimer = null;
          flushPendingTraffic();
        }, 800);
      }
    }
  }
  async function hydrateTrafficHistory(serverHist) {
    const days = serverHist && serverHist.days && typeof serverHist.days === "object"
      ? { ...serverHist.days }
      : {};
    state.trafficHistory = { days };
    try {
      const raw = JSON.parse(localStorage.getItem(TRAFFIC_HIST_KEY) || "{}");
      if (raw && typeof raw === "object") {
        const legacy = {};
        for (const [k, v] of Object.entries(raw)) {
          if (/^\d{4}-\d{2}-\d{2}$/.test(k) && v && typeof v === "object") {
            const rx = Math.max(0, Math.round(Number(v.rx) || 0));
            const tx = Math.max(0, Math.round(Number(v.tx) || 0));
            if (rx > 0 || tx > 0) legacy[k] = { rx, tx };
          }
        }
        if (Object.keys(legacy).length > 0 && invoke) {
          const merged = await invoke("merge_traffic_history", { days: legacy });
          if (merged && merged.days && typeof merged.days === "object") {
            state.trafficHistory = { days: { ...merged.days } };
          }
        }
        localStorage.removeItem(TRAFFIC_HIST_KEY);
      }
    } catch {}
  }
  function loadTrafficHistory() {
    return (state.trafficHistory && state.trafficHistory.days && typeof state.trafficHistory.days === "object")
      ? state.trafficHistory.days
      : {};
  }
  function recordDailyTraffic(drx, dtx) {
    if (drx <= 0 && dtx <= 0) return;
    if (!state.trafficHistory || typeof state.trafficHistory !== "object") {
      state.trafficHistory = { days: {} };
    }
    if (!state.trafficHistory.days || typeof state.trafficHistory.days !== "object") {
      state.trafficHistory.days = {};
    }
    const k = todayKey(0);
    const cur = state.trafficHistory.days[k] || { rx: 0, tx: 0 };
    const incRx = Math.max(0, Math.round(drx));
    const incTx = Math.max(0, Math.round(dtx));
    state.trafficHistory.days[k] = { rx: (cur.rx || 0) + incRx, tx: (cur.tx || 0) + incTx };
    const keys = Object.keys(state.trafficHistory.days).sort();
    while (keys.length > 30) { delete state.trafficHistory.days[keys.shift()]; }
    pendingTrafficRx += incRx;
    pendingTrafficTx += incTx;
    if (!pendingTrafficTimer) {
      pendingTrafficTimer = setTimeout(() => {
        pendingTrafficTimer = null;
        flushPendingTraffic();
      }, 250);
    }
  }
  function clearPendingTraffic() {
    pendingTrafficRx = 0;
    pendingTrafficTx = 0;
    if (pendingTrafficTimer) {
      clearTimeout(pendingTrafficTimer);
      pendingTrafficTimer = null;
    }
  }
  function isEditableTarget(el) {
    if (!el) return false;
    const tag = (el.tagName || "").toUpperCase();
    return tag === "INPUT" || tag === "TEXTAREA" || tag === "SELECT" || el.isContentEditable;
  }
  async function withButtonBusy(btn, busyLabel, fn) {
    if (!btn || btn.disabled) return;
    const orig = btn.textContent;
    btn.disabled = true;
    if (busyLabel) btn.textContent = busyLabel;
    try { await fn(); }
    finally { btn.disabled = false; btn.textContent = orig; }
  }
  function generateLanPassword() {
    const alphabet = "ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz23456789";
    const bytes = new Uint8Array(12);
    if (window.crypto?.getRandomValues) {
      window.crypto.getRandomValues(bytes);
    } else {
      for (let i = 0; i < bytes.length; i++) bytes[i] = Math.floor(Math.random() * 256);
    }
    return Array.from(bytes, (b) => alphabet[b % alphabet.length]).join("");
  }
  function localPorts() {
    const r = state.store?.routing || {};
    const socks = Number(r.local_socks_port) >= 1024 && Number(r.local_socks_port) <= 65500
      ? Number(r.local_socks_port) : 10808;
    const rawHttp = Number(r.local_http_port) >= 1024 && Number(r.local_http_port) <= 65500
      ? Number(r.local_http_port) : 10809;
    const http = rawHttp !== socks ? rawHttp : (socks < 65500 ? socks + 1 : socks - 1);
    const isReserved = (p) => p < 1024 || p === socks || p === http || p === 10553 || (p >= 11000 && p < 11128);
    let lanAuthSocks = 0;
    let lanAuthHttp = 0;
    if (socks + 10 <= 65535 && http + 10 <= 65535 && !isReserved(socks + 10) && !isReserved(http + 10)) {
      lanAuthSocks = socks + 10;
      lanAuthHttp = http + 10;
    } else if (socks >= 1034 && http >= 1034 && !isReserved(socks - 10) && !isReserved(http - 10)) {
      lanAuthSocks = socks - 10;
      lanAuthHttp = http - 10;
    } else {
      for (let p = 20000; p <= 65000; p++) {
        if (!isReserved(p)) {
          if (!lanAuthSocks) lanAuthSocks = p;
          else { lanAuthHttp = p; break; }
        }
      }
    }
    return { socks, http, lanAuthSocks, lanAuthHttp };
  }
  function deriveSocksAddr(httpAddr) {
    const { socks, http } = localPorts();
    const m = /^(.+):(\d+)$/.exec(httpAddr);
    if (!m) return `127.0.0.1:${socks}`;
    const port = Number(m[2]);
    return `${m[1]}:${port === http ? socks : (port > 1 ? port - 1 : socks)}`;
  }
  function formatImportToast(out) {
    const en = isEn();
    const grp = out.imported_groups
      ? (en ? `, ${out.imported_groups} route groups` : `、${out.imported_groups} 个策略组`)
      : "";
    const parts = [
      en
        ? `Imported ${out.imported_count} nodes${grp} (${out.store.nodes.length} total)`
        : `导入 ${out.imported_count} 个节点${grp}（共 ${out.store.nodes.length} 个）`,
    ];
    if (out.skipped_protocols && out.skipped_protocols.length) {
      parts.push(`${en ? "Skipped unsupported: " : "跳过暂不支持协议："}${out.skipped_protocols.join(", ")}`);
    }
    if (out.mapped_load_balance_groups && out.mapped_load_balance_groups.length) {
      parts.push(
        en
          ? `load-balance mapped to AutoFastest: ${out.mapped_load_balance_groups.join(", ")}`
          : `load-balance 已映射为自动最快：${out.mapped_load_balance_groups.join("、")}`
      );
    }
    if (out.unsupported_render_nodes && out.unsupported_render_nodes.length) {
      parts.push(
        en
          ? `Render unsupported (MASQUE): ${out.unsupported_render_nodes.join(", ")}`
          : `暂不支持内核渲染的节点：${out.unsupported_render_nodes.join("、")}`
      );
    }
    return parts.join(" · ");
  }
  function formatRouteLabel(raw, en) {
    if (!en || !raw) return raw || "";
    const exact = {
      "自定义规则": "Custom Rules",
      "自定义黑洞拦截 IP": "Custom Block IP",
      "自定义强制代理 IP": "Custom Proxy IP",
      "自定义强制直连 IP": "Custom Direct IP",
      "自定义黑洞拦截域名": "Custom Block Domain",
      "自定义强制代理域名": "Custom Proxy Domain",
      "自定义强制直连域名": "Custom Direct Domain",
      "应用进程直连绕过 (WFP)": "App Bypass (WFP)",
      "私有 / 开发者网络": "Private / Dev Network",
      "全局直连模式": "Direct Mode",
      "全局代理兜底": "Global Fallback",
      "智能分流（中国大陆后缀）": "Rule Mode (.cn suffix)",
      "智能分流默认（非 CN 走主节点）": "Rule Mode Default",
      "内置国内直连 (geosite:cn / geoip:cn)": "Built-in CN Direct (geosite:cn / geoip:cn)",
      "默认路由": "Default Route",
      "开发者 / 局域网 / Tailscale 域名": "Dev / LAN / Tailscale Domain",
    };
    if (exact[raw]) return exact[raw];
    return raw
      .replace(/^路由组 · /, "Route Group · ")
      .replace("（出口锁生效：指定节点不可用）", " (Exit Lock: assigned node missing)")
      .replace("（回退主节点）", " (fallback to primary)")
      .replace("（自动最快）", " (Auto Fastest)");
  }

  function formatTraceNote(note, en) {
    if (!note) return "";
    if (!en) {
      const zhMap = {
        "disabled": "已停用",
        "direct mode skips non-exit-locked groups": "直连模式跳过未锁定的路由组",
        "evaluated at runtime by core": "由核心在运行时按 GeoSite / GeoIP 规则判定",
        "if matched by geosite:cn / geoip:cn at runtime, routes direct": "若运行时命中 geosite:cn / geoip:cn 则直连，否则走主节点",
        "auto_bypass_lan is disabled": "已关闭自动绕过局域网",
        "no active node; exit_lock fails closed to block": "未选中活动节点，出口锁阻断防泄漏",
        "no compatible node; exit_lock fails closed to block": "无可用兼容节点，出口锁阻断防泄漏",
        "assigned node missing; exit_lock fails closed to block": "指定节点失效，出口锁阻断防泄漏",
        "assigned node missing; falling back to active node": "指定节点已失效，回退默认主节点",
      };
      return zhMap[note] || note;
    }
    return note;
  }
  function formatUwpText(raw) {
    const s = String(raw || "").trim();
    if (!s || !isEn()) return s;
    const m = s.match(/(\d+)\s*\/\s*(\d+).*?(\d+)/);
    if (m) return `UWP exempt ${m[1]}/${m[2]} (+${m[3]} by Netd)`;
    if (s.includes("不可用")) return "UWP status unavailable";
    if (s.includes("已豁免")) return "UWP exempt";
    return s;
  }

  function resolveRouteGroupPreview(g) {
    if (!g || typeof g !== "object") return { node: null, latencyMs: null, candidates: [] };
    const nodes = state.store?.nodes || [];
    const latMap = state.latencies || {};
    const storedLat = state.store?.routing?.node_latencies || {};
    const latencyOf = (id) => {
      if (typeof latMap[id] === "number") return latMap[id];
      if (typeof storedLat[id] === "number") return storedLat[id];
      return null;
    };
    const candIds = Array.isArray(g.candidate_node_ids) ? g.candidate_node_ids : [];
    let cands = candIds.length
      ? candIds.map((id) => nodes.find((n) => n.id === id)).filter(Boolean)
      : [...nodes];
    const rawFilter = String(g.node_filter || "").trim();
    if (rawFilter) {
      const patStr = rawFilter.replace(/^\(\?[ims-]+\)/i, "");
      let re = null;
      try {
        re = new RegExp(patStr, rawFilter.startsWith("(?-i)") ? "" : "i");
      } catch {
        re = null;
      }
      const matchFn = (n) => (re ? re.test(n.name) : n.name.toLowerCase().includes(patStr.toLowerCase()));
      cands = cands.filter(matchFn);
    }
    const usable = cands.filter((n) => protoInfo(n).key !== "masque");
    const kind = g.action?.kind || "default_proxy";
    let picked = null;
    if (kind === "auto_fastest") {
      let bestMs = Infinity;
      for (const n of usable) {
        const ms = latencyOf(n.id);
        const score = typeof ms === "number" ? ms : Number.MAX_SAFE_INTEGER;
        if (!picked || score < bestMs) {
          picked = n;
          bestMs = score;
        }
      }
    } else if (kind === "fallback") {
      picked = usable.find((n) => typeof latencyOf(n.id) === "number") || usable[0] || null;
    } else if (kind === "node" && g.action?.value) {
      picked = nodes.find((n) => n.id === g.action.value) || null;
    } else if (kind === "default_proxy") {
      picked = nodes.find((n) => n.id === state.store?.active_id) || null;
    }
    return {
      node: picked,
      latencyMs: picked ? latencyOf(picked.id) : null,
      candidates: cands,
    };
  }

  function formatServiceError(raw) {
    const text = String(raw || "");
    if (!text) return "";
    if (/sing-box rule set unavailable/i.test(text)) {
      return isEn()
        ? "sing-box rule sets for TUN mode are not synced yet. Click \"Sync rule sets\" or switch to TUN again to sync automatically."
        : "TUN 服务的 sing-box 分流规则集尚未同步。点击右侧「同步规则库」或直接重切 TUN 即可自动补齐。";
    }
    if (/sing-box is not installed for NetdService/i.test(text)) {
      return isEn()
        ? "sing-box is not deployed to the TUN background service yet. Open Settings -> Maintenance & Diagnostics to install or re-import it."
        : "TUN 后台服务尚未部署 sing-box 扩展核心，请前往「设置 → 维护与诊断」安装或重新导入。";
    }
    return text;
  }

  Object.assign(App, { state, $, invoke, tr, isEn, NODE_METRICS_KEY, NODE_SPEEDS_KEY, OOBE_DONE_KEY, SINGBOX_PROTOS, TRAFFIC_HIST_KEY, themeMediaQuery, buildCurvePath, buildSigBarsHTML, clearPendingTraffic, connectionContext, deriveSocksAddr, detectRegion, escapeHtml, fmtBytes, fmtBytesParts, fmtRelativeTime, fmtUptime, formatImportToast, formatRouteLabel, formatServiceError, formatSpeedMbps, formatTraceNote, formatUwpText, generateLanPassword, getFilteredNodes, hydrateTrafficHistory, isEditableTarget, isNodeRenderSupported, isPhaseActive, latencyTier, latencyTooltip, loadNodeMetrics, loadNodeSpeeds, loadTrafficHistory, localPorts, nodeAvailability, nodeRequiresSingbox, protoInfo, recordDailyTraffic, recordLatency, recordNodeSpeed, regionLabel, resolveRouteGroupPreview, saveNodeMetrics, saveNodeSpeeds, setSwitch, sortedNodes, speedTier, toast, todayKey, withButtonBusy });
})();
