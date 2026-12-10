(() => {
  const invoke = window.__TAURI__?.core?.invoke;
  const $ = (id) => document.getElementById(id);
  const tr = (key, fallback, vars) => window.NetdI18n?.t(key, vars) || fallback;
  const isEn = () => !!window.NetdI18n?.isEn?.();

  const SINGBOX_PROTOS = new Set(["any_tls", "tuic", "shadow_tls", "hysteria1", "ssh", "wireguard", "masque"]);

  const state = {
    page: "home",
    linux: false,
    appVersion: "1.6.1",
    actTab: "conns",
    sTab: "general",
    diag: null,
    diagLoaded: false,
    localCoreRunning: false,
    env: { wintun_ready: true, xray_ready: true, singbox_ready: false, config_ready: true },
    store: { nodes: [], subscriptions: [], pinned_ids: [], active_id: null, routing: { bypass_cn: true, strict_dns: false, exit_lock: false, auto_bypass_lan: true, allow_lan: false, auto_connect: false, auto_failover: false, sub_auto_update_hours: 0, dns_server: "1.1.1.1", direct_domains: [], proxy_domains: [], block_domains: [], direct_ips: [], proxy_ips: [], block_ips: [], theme: "light" } },
    autostart: false,
    sysproxy: null,
    uwpText: "",
    gitProxy: null,
    webdav: { url: "", username: "", password: "" },
    lanIp: null,
    latencies: {},      // id -> number | "timeout"
    latHistory: {},     // id -> Array<number|null> (max 10)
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
    onlyActiveConns: localStorage.getItem("netd.onlyActiveConns") === "1",
    actSort: localStorage.getItem("netd.actSort") || "recent",
    actRouteFilter: "all",
    selectedConnTargets: new Set(),
    actPaused: false,
    closeToTray: localStorage.getItem("netd.closeToTray") !== "0",
    actProtoFilter: "all",
    logLevelFilter: "all",
    confirmClear: false,
    confirmRecover: false,
    busyPower: false,
    takeoverError: null,
    busyPing: null,
    nodeBatchResult: "",
    busyPingNodes: new Set(),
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

  function latencyTooltip(nodeId) {
    const hist = state.latHistory[nodeId] || [];
    if (!hist.length) return isEn() ? "Click to test latency" : "点击测速";
    const ok = hist.filter((x) => typeof x === "number");
    const loss = Math.round(((hist.length - ok.length) / hist.length) * 100);
    if (!ok.length) return isEn() ? `Last ${hist.length} tests timed out (100% loss)` : `最近 ${hist.length} 次均超时 (丢包 100%)`;
    const min = Math.min(...ok), max = Math.max(...ok);
    const avg = Math.round(ok.reduce((a, b) => a + b, 0) / ok.length);
    return isEn()
      ? `Last ${hist.length}: min ${min}ms · avg ${avg}ms · max ${max}ms · loss ${loss}%`
      : `最近 ${hist.length} 次：最小 ${min}ms · 均值 ${avg}ms · 最大 ${max}ms · 丢包 ${loss}%`;
  }

  function buildSigBarsHTML(nodeId) {
    const hist = state.latHistory[nodeId] || [];
    const latest = state.latencies[nodeId];
    const okVals = hist.filter((v) => typeof v === "number");
    const avg = okVals.length ? Math.round(okVals.reduce((a, b) => a + b, 0) / okVals.length) : null;
    const loss = hist.length ? Math.round(((hist.length - okVals.length) / hist.length) * 100) : 0;
    const tip = hist.length
      ? (isEn() ? `Last ${hist.length} · avg ${avg == null ? "--" : avg + "ms"} · loss ${loss}%` : `最近 ${hist.length} 次测速 · 平均 ${avg == null ? "--" : avg + "ms"} · 丢包 ${loss}%`)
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

  function recordLatency(id, ms) {
    state.latencies[id] = ms == null ? "timeout" : ms;
    const arr = state.latHistory[id] || [];
    arr.push(ms == null ? null : ms);
    if (arr.length > 10) arr.shift();
    state.latHistory[id] = arr;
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

  function renderSparkline() {
    const rxData = state.rxHist;
    const txData = state.txHist;
    const rxPeak = Math.max(...rxData, 0);
    const txPeak = Math.max(...txData, 0);
    const peak = Math.max(rxPeak, txPeak, 0);
    const w = 300, h = 66;
    const peakEl = $("spark-peak");
    if (peakEl) {
      const p = fmtBytesParts(rxPeak);
      peakEl.textContent = `${tr("home.peak", "峰值")} ${p.val} ${p.unit}/s`;
    }
    const sessEl = $("home-session-total");
    if (sessEl) {
      const rxB = state.diag?.rx_bytes || 0;
      const txB = state.diag?.tx_bytes || 0;
      sessEl.textContent = `↓ ${fmtBytes(rxB)} · ↑ ${fmtBytes(txB)}`;
    }
    if (peak < 1) {
      $("spark-area")?.setAttribute("d", "");
      $("spark-line")?.setAttribute("d", `M 0 ${h - 4} L ${w} ${h - 4}`);
      $("spark-tx-line")?.setAttribute("d", `M 0 ${h - 4} L ${w} ${h - 4}`);
      return;
    }
    const maxV = Math.max(peak, 1024);
    const rxPath = buildCurvePath(rxData, maxV, w, h);
    const txPath = buildCurvePath(txData, maxV, w, h);
    $("spark-line")?.setAttribute("d", rxPath);
    $("spark-area")?.setAttribute("d", `${rxPath} L ${w} ${h} L 0 ${h} Z`);
    $("spark-tx-line")?.setAttribute("d", txPath);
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

  function renderHome() {
    const phase = state.diag?.phase || null;
    const active = isPhaseActive(phase);
    const spActive = !!state.sysproxy?.journal_active;
    const portActive = !active && !spActive && !!state.localCoreRunning;
    const engaged = active || spActive || portActive;
    const preferred = state.store.routing?.takeover_mode;
    const prefTake = active ? "tun" : spActive ? "sysproxy" : portActive || state.linux ? "port"
      : ["sysproxy", "port", "tun"].includes(preferred) ? preferred : "sysproxy";

    const power = $("hero-power-switch");
    power.disabled = state.busyPower || state.busySetup;
    power.classList.toggle("busy", state.busyPower || state.busySetup);
    setSwitch(power, engaged);

    const nodes = state.store.nodes || [];
    const activeNode = nodes.find((n) => n.id === state.store.active_id);
    const activeLat = activeNode ? state.latencies[activeNode.id] : null;
    const engineTag = state.diag?.engine ? ` · ${state.diag.engine}` : "";
    const relayNode = activeNode?.dialer_proxy_id
      ? nodes.find((x) => x.id === activeNode.dialer_proxy_id || x.name.toLowerCase() === String(activeNode.dialer_proxy_id).toLowerCase())
      : null;
    const chainTag = relayNode ? (isEn() ? ` · Chain ${relayNode.name}` : ` · 链式 ${relayNode.name} → 落地`) : "";
    const takeErr = state.takeoverError && state.takeoverError.nodeId === state.store.active_id
      ? state.takeoverError.message
      : null;

    if ($("hero-node-label")) {
      $("hero-node-label").textContent = activeNode ? activeNode.name : tr("home.no_node", "未选节点");
    }
    if ($("hero-node-meta")) {
      $("hero-node-meta").textContent = activeNode
        ? (typeof activeLat === "number" ? `${activeLat}ms` : protoInfo(activeNode).label)
        : "";
    }

    const restoring = String(phase).toLowerCase() === "restoring";
    const busy = state.busySetup || state.busyPower;
    const fault = restoring || !!takeErr || !!state.diag?.last_error;
    const faultPanel = $("hero-fault");
    faultPanel.hidden = !fault || busy;
    if (!fault || busy) faultPanel.querySelector("details").open = false;
    const pending = state.diag?.pending_journal_changes ?? 0;
    $("hero-fault-title").textContent = restoring
      ? (isEn() ? `Recovery required · ${pending} pending` : `需要恢复网络 · 待恢复 ${pending} 项`)
      : takeErr ? (isEn() ? "Connection operation failed" : "连接操作失败")
        : (isEn() ? "Service details" : "服务提示");
    $("hero-fault-detail").textContent = restoring
      ? state.diag?.last_error || takeErr || (isEn() ? "Open Maintenance to retry recovery." : "前往维护与诊断重试恢复。")
      : takeErr || state.diag?.last_error || "";
    $("hero-fault-maint").textContent = restoring
      ? (isEn() ? "Open recovery" : "前往网络恢复")
      : (isEn() ? "Diagnostics" : "查看诊断");
    $("hero-title").textContent = state.busySetup
      ? tr("home.status_setup", "正在初始化服务")
      : state.busyPower
        ? tr("home.status_switching", "正在切换接管")
        : restoring && !engaged
          ? (isEn() ? "TUN recovery pending" : "TUN 待恢复")
          : active
            ? tr("home.status_tun", "TUN 已连接")
            : spActive
              ? tr("home.status_sysproxy", "系统代理已开启")
              : portActive
                ? tr("home.status_port", "本地代理已开启")
                : tr("home.status_idle", "未接管 · 待机");
    $("hero-sub").textContent = active
      ? `${isEn() ? "Wintun · Full system" : "Wintun · 全系统接管"}${engineTag}${chainTag}`
      : spActive
        ? `WinINet · ${state.sysproxy?.server || "127.0.0.1:10809"}${engineTag}${chainTag}`
        : portActive
          ? `SOCKS5 :10808 / HTTP :10809${engineTag}${chainTag}`
          : !activeNode
            ? (isEn() ? "Import or select a node" : "导入或选择节点")
            : "";

    $("home-takeover-seg")?.querySelectorAll("[data-take]").forEach((b) => {
      b.classList.toggle("active", b.dataset.take === prefTake);
      b.disabled = state.busyPower || state.busySetup;
    });
    const timerEl = $("hero-timer");
    if (engaged && state.diag?.uptime_secs != null) {
      timerEl.textContent = fmtUptime(state.diag.uptime_secs);
      timerEl.classList.remove("standby");
    } else {
      timerEl.textContent = restoring ? "" : prefTake === "tun" ? "TUN · IDLE" : ":10808 / :10809";
      timerEl.classList.add("standby");
    }
    $("page-home").classList.toggle("is-connected", engaged);

    const routeStrip = $("home-route-strip");
    const routeEngaged = engaged && !!activeNode && !restoring && state.store.routing?.routing_mode !== "direct";
    routeStrip.classList.toggle("route-engaged", routeEngaged);
    routeStrip.classList.toggle("route-chained", !!relayNode);
    $("home-route-engine").textContent = restoring ? (isEn() ? "Recovery pending" : "待恢复")
      : engaged ? state.diag?.engine || (isEn() ? "Proxy active" : "代理运行中")
        : (isEn() ? "Standby" : "待机");
    $("home-route-relay").hidden = !relayNode;
    $("home-route-relay-wire").hidden = !relayNode;
    $("home-route-relay-name").textContent = relayNode?.name || "";
    $("home-route-relay-name").title = relayNode?.name || "";
    $("home-route-node-name").textContent = activeNode?.name || tr("home.no_node", "未选节点");
    const endpoint = activeNode
      ? `${protoInfo(activeNode).label} · ${activeNode.host}:${activeNode.port}`
      : "";
    $("home-route-address").textContent = endpoint;
    $("home-route-node").title = activeNode ? `${activeNode.name} · ${endpoint}` : "";
    $("home-route-latency").textContent = typeof activeLat === "number" ? `${activeLat} ms`
      : activeLat === "timeout" ? (isEn() ? "Timeout" : "超时") : "—";
    const enabledGroups = (state.store.routing?.route_groups || []).filter((group) => group.enabled).length;
    $("home-route-groups").textContent = isEn()
      ? `${enabledGroups} active groups →` : `${enabledGroups} 个启用路由组 →`;

    const rxP = fmtBytesParts(state.rxSpeed);
    const txP = fmtBytesParts(state.txSpeed);
    $("rx-val").textContent = rxP.val;
    $("rx-unit").textContent = `${rxP.unit}/s`;
    $("tx-val").textContent = txP.val;
    $("tx-unit").textContent = `${txP.unit}/s`;
    renderSparkline();

    const exitEl = $("home-exit-text");
    if (state.exitProbe?.reachable && state.speedTest?.ok) {
      exitEl.textContent = `${state.exitProbe.exit_ip} (${state.exitProbe.country}) · ${state.speedTest.mbps.toFixed(1)} MB/s`;
      exitEl.classList.add("clickable");
    } else if (state.exitProbe?.reachable) {
      exitEl.textContent = `${state.exitProbe.exit_ip} (${state.exitProbe.country}) · ${state.exitProbe.latency_ms || 0}ms`;
      exitEl.classList.add("clickable");
    } else if (state.exitProbe && !state.exitProbe.reachable) {
      exitEl.textContent = tr("home.exit_failed", "出口检测未通过");
      exitEl.classList.remove("clickable");
    } else if (state.speedTest?.ok) {
      exitEl.textContent = `10MB ${state.speedTest.mbps.toFixed(1)} MB/s`;
      exitEl.classList.remove("clickable");
    } else {
      exitEl.textContent = tr("home.exit_unverified", "未验证真实出口");
      exitEl.classList.remove("clickable");
    }
    const exitError = state.exitProbe && !state.exitProbe.reachable;
    exitEl.dataset.result = exitError ? "error" : state.exitProbe?.reachable ? "ok" : "pending";
    $("home-exit-error").textContent = exitError
      ? (engaged ? (isEn() ? "Proxy is still running. Check the node or retry exit probe." : "代理仍在运行。请检查节点或重试出口检测。") : (isEn() ? "Check local network and retry." : "请检查本机网络后重试。"))
      : "";
    $("home-exit-error").title = exitError ? state.exitProbe.error || "" : "";

    const r = state.store.routing || {};
    setSwitch($("sw-home-dns"), !!r.strict_dns);
    setSwitch($("sw-home-lock"), !!r.exit_lock);
    const isTunScope = prefTake === "tun";
    $("home-row-dns")?.classList.toggle("mode-inactive", !isTunScope);
    $("home-row-lock")?.classList.toggle("mode-inactive", !isTunScope);

    const rmode = r.routing_mode || (r.bypass_cn ? "rule" : "global");
    $("home-rmode-seg")?.querySelectorAll("[data-rmode]").forEach((b) => {
      b.classList.toggle("active", b.dataset.rmode === rmode);
    });
    if ($("home-mode-hint")) {
      const enabledGrps = (r.route_groups || []).filter((g) => g.enabled).length;
      const baseHint = rmode === "direct"
        ? (isEn() ? "All traffic direct" : "全部流量直连")
        : rmode === "global"
          ? (isEn() ? "All traffic proxied" : "全部流量代理")
          : (isEn() ? "Bypass CN · LAN" : "绕过大陆 · 内网直连");
      const extras = [];
      if (enabledGrps > 0) extras.push(isEn() ? `${enabledGrps} grp` : `${enabledGrps}组`);
      if (r.block_ads) extras.push("AdBlock");
      $("home-mode-hint").textContent = extras.length ? `${baseHint} · ${extras.join(" · ")}` : baseHint;
    }
    const modeTag = $("home-mode-tag");
    if (modeTag) {
      modeTag.classList.remove("warn", "neutral");
      if (prefTake === "tun") {
        if (!state.diag) {
          modeTag.textContent = isEn() ? "Service Off" : "服务未启";
          modeTag.classList.add("warn");
        } else {
          modeTag.textContent = "WFP TUN";
        }
      } else if (prefTake === "port") {
        modeTag.textContent = isEn() ? "Local Port" : "本地端口";
        modeTag.classList.add("neutral");
      } else {
        modeTag.textContent = tr("home.no_uac", "免 UAC");
      }
    }
    const curStrat = r.node_strategy || (r.auto_failover ? "failover" : "fixed");
    $("home-strategy-seg")?.querySelectorAll(".mseg-btn").forEach((b) => b.classList.toggle("active", b.dataset.strat === curStrat));

    // Top 3 quick nodes
    const list = $("home-node-list");
    if (list) {
      const top3 = sortedNodes().slice(0, 3);
      if ($("home-nodes-count")) {
        $("home-nodes-count").textContent = nodes.length ? `${top3.length}/${nodes.length}` : "";
      }
      if (!top3.length) {
        list.innerHTML = `<div class="onboard-box">
          <div class="onboard-steps">
            <div class="onboard-step"><span class="onboard-num">1</span><span>${isEn() ? "Paste a subscription URL or import from clipboard" : "粘贴订阅链接或从剪贴板导入节点"}</span></div>
            <div class="onboard-step"><span class="onboard-num">2</span><span>${isEn() ? "Test latencies and select the fastest node" : "自动测速并选出最快出口节点"}</span></div>
            <div class="onboard-step"><span class="onboard-num">3</span><span>${isEn() ? "Flip the top-left switch to connect" : "拨动左上角实体开关开启保护"}</span></div>
          </div>
          <div class="onboard-actions">
            <button class="btn-jade sm" id="btn-empty-paste">${isEn() ? "Import Clipboard" : "剪贴板一键导入"}</button>
            <button class="btn-soft sm" id="btn-empty-import">${isEn() ? "Add Subscription" : "输入订阅链接"}</button>
          </div>
        </div>`;
        $("btn-empty-paste")?.addEventListener("click", doPasteImport);
        $("btn-empty-import")?.addEventListener("click", () => {
          switchPage("nodes");
          $("import-drawer").classList.remove("hidden");
          $("input-sub-url")?.focus();
        });
      } else {
        list.innerHTML = top3.map((n) => {
          const isSel = n.id === state.store.active_id;
          const lv = state.latencies[n.id];
          const msTxt = typeof lv === "number" ? `${lv}ms` : lv === "timeout" ? (isEn() ? "Timeout" : "超时") : "--";
          const pi = protoInfo(n);
          return `<div class="qnode-row ${isSel ? "active" : ""}" data-id="${escapeHtml(n.id)}" role="button" tabindex="0">
            <span class="qnode-name" title="${escapeHtml(n.name)}">${escapeHtml(n.name)}</span>
            <span class="qnode-proto">${escapeHtml(pi.label)}</span>
            <span class="qnode-ms mono">${msTxt}</span>
            ${buildSigBarsHTML(n.id)}
            <span class="active-dot ${isSel ? "on" : ""}"></span>
          </div>`;
        }).join("");
        list.querySelectorAll(".qnode-row").forEach((el) => {
          el.addEventListener("click", () => doSwitchNode(el.dataset.id));
          el.addEventListener("keydown", (e) => {
            if (e.key === "Enter" || e.key === " ") {
              e.preventDefault();
              doSwitchNode(el.dataset.id);
            }
          });
        });
      }
    }

    for (const surface of ["home", "nodes"]) {
      const testButton = $(`btn-${surface}-ping`);
      const switchButton = $(`btn-${surface}-fastest`);
      testButton.disabled = switchButton.disabled = !!state.busyPing || !nodes.length;
      testButton.textContent = state.busyPing === "measure"
        ? tr("home.testing", "测速中…") : tr("home.btn_ping", "全部测速");
      switchButton.textContent = state.busyPing === "switch"
        ? (isEn() ? "Finding fastest…" : "正在选最快…") : tr("home.btn_fastest", "测速并切换");
    }
  }

  function renderNodes() {
    const nodes = state.store.nodes || [];
    const regionCounts = {};
    nodes.forEach((n) => { const rg = detectRegion(n.name); regionCounts[rg] = (regionCounts[rg] || 0) + 1; });
    const order = ["香港", "日本", "新加坡", "台湾", "美国", "韩国", "欧洲", "其他"].filter((r) => regionCounts[r]);

    const rp = $("region-pills");
    rp.innerHTML = `<button class="pill-chip ${state.regionFilter === "all" ? "active" : ""}" data-reg="all">${escapeHtml(tr("nodes.all_regions", "全部"))} ${nodes.length ? `<span class="mono">${nodes.length}</span>` : ""}</button>` +
      order.map((r) => `<button class="pill-chip ${state.regionFilter === r ? "active" : ""}" data-reg="${r}">${escapeHtml(regionLabel(r))} <span class="mono">${regionCounts[r]}</span></button>`).join("");
    rp.querySelectorAll("button").forEach((b) => b.addEventListener("click", () => { state.regionFilter = b.dataset.reg; renderNodes(); }));

    const subs = state.store.subscriptions || [];
    if (subs.length > 0) {
      $("sub-strip").classList.remove("hidden");
      const sp = $("sub-pills");
      sp.innerHTML = `<button class="pill-chip ${state.subFilter === "all" ? "active" : ""}" data-sub="all">${escapeHtml(tr("nodes.all_subs", "全部订阅"))} (${subs.length})</button>` +
        subs.map((s) => `<span class="sub-chip-wrap"><button class="pill-chip ${state.subFilter === s.id ? "active" : ""}" data-sub="${escapeHtml(s.id)}">${escapeHtml(s.name)}</button><button class="sub-del-btn" data-delsub="${escapeHtml(s.id)}" title="${isEn() ? "Remove subscription" : "移除订阅"}">×</button></span>`).join("");
      sp.querySelectorAll("[data-sub]").forEach((b) => b.addEventListener("click", () => { state.subFilter = b.dataset.sub; renderNodes(); }));
      sp.querySelectorAll("[data-delsub]").forEach((b) => b.addEventListener("click", async () => {
        try {
          state.store = await invoke("remove_subscription", { id: b.dataset.delsub });
          if (state.subFilter === b.dataset.delsub) state.subFilter = "all";
          toast(isEn() ? "Subscription removed" : "已移除订阅源");
          renderAll();
        } catch (err) { toast(String(err), true); }
      }));

      const curSub = subs.find((s) => s.id === state.subFilter) || subs.at(0);
      const subNodeCount = nodes.filter((n) => n.source_id === curSub.id).length;
      const used = curSub.traffic ? (curSub.traffic.upload + curSub.traffic.download) : 0;
      const total = curSub.traffic ? curSub.traffic.total : 0;
      const ratio = total > 0 ? used / total : 0;
      let expTxt = "";
      let alerts = [];
      if (ratio >= 0.85) alerts.push(isEn() ? "Quota Low" : "流量紧张");
      if (curSub.traffic && curSub.traffic.expire) {
        const expMs = curSub.traffic.expire * 1000;
        const dt = new Date(expMs);
        if (!Number.isNaN(dt.getTime())) {
          expTxt = ` · ${isEn() ? "Exp" : "到期"} ${dt.getFullYear()}-${String(dt.getMonth() + 1).padStart(2, "0")}-${String(dt.getDate()).padStart(2, "0")}`;
          const daysLeft = Math.ceil((expMs - Date.now()) / 86400000);
          if (daysLeft <= 0) alerts.push(isEn() ? "Expired" : "已过期");
          else if (daysLeft <= 7) alerts.push(isEn() ? `${daysLeft}d left` : `剩余 ${daysLeft} 天`);
        }
      }
      const relUpd = fmtRelativeTime(curSub.last_updated_secs);
      const updSuffix = relUpd ? ` · ${relUpd}` : "";
      const alertHtml = alerts.map((a) => `<span class="sub-alert-pill">${escapeHtml(a)}</span>`).join("");
      const baseTxt = total > 0
        ? `${curSub.name} (${subNodeCount}) · ${isEn() ? "Used" : "已用"} ${fmtBytes(used)} / ${fmtBytes(total)}${expTxt}${updSuffix}`
        : `${curSub.name} · ${subNodeCount} ${isEn() ? "nodes" : "个节点"}${expTxt}${updSuffix}`;
      $("sub-strip-label").innerHTML = `${escapeHtml(baseTxt)}${alertHtml}`;
      $("sub-progress-track")?.classList.toggle("hidden", total <= 0);
      if (total > 0) {
        $("sub-progress-fill").style.width = `${Math.max(4, Math.min(100, ratio * 100))}%`;
        $("sub-progress-fill").classList.toggle("warn", alerts.length > 0);
      }
    } else {
      $("sub-strip").classList.add("hidden");
    }

    const pp = $("proto-pills");
    const protos = [["all", tr("nodes.all_protos", "全部协议")], ["vless", "VLESS"], ["vmess", "VMess"], ["trojan", "Trojan"], ["hysteria2", "Hysteria2"], ["any_tls", "AnyTLS"], ["tuic", "TUIC"], ["shadow_tls", "ShadowTLS"], ["shadowsocks", "SS"], ["hysteria1", "Hysteria1"], ["ssh", "SSH"], ["wireguard", "WireGuard"], ["masque", "MASQUE"], ["http", "HTTP"], ["socks5", "SOCKS5"]];
    pp.innerHTML = `<select class="compact-select" id="node-protocol-filter" aria-label="${escapeHtml(tr("nodes.all_protos", "筛选节点协议"))}">
      ${protos.map(([key, label]) => `<option value="${key}" ${state.protoFilter === key ? "selected" : ""}>${escapeHtml(label)}</option>`).join("")}
      </select>` +
      `<button class="pill-chip ${state.sortLatency ? "active" : ""}" id="chip-sort-lat">${escapeHtml(tr("nodes.sort_lat", "按延迟排序"))}</button>` +
      `<button class="pill-chip ${state.onlyPinned ? "active" : ""}" id="chip-only-pin">${escapeHtml(tr("nodes.only_pin", "★ 仅收藏"))}</button>` +
      `<button class="pill-chip ${state.hideTimeout ? "active" : ""}" id="chip-hide-to">${escapeHtml(tr("nodes.hide_to", "隐藏超时"))}</button>` +
      `<button class="pill-chip" id="chip-purge-to" title="${isEn() ? "Remove timed-out nodes" : "一键移除已测速超时的节点"}">${escapeHtml(tr("nodes.purge_to", "清理超时"))}</button>`;
    $("node-protocol-filter").addEventListener("change", (event) => {
      state.protoFilter = event.target.value;
      renderNodes();
      $("node-protocol-filter").focus();
    });
    $("chip-sort-lat").addEventListener("click", () => { state.sortLatency = !state.sortLatency; localStorage.setItem("netd.sortLatency", state.sortLatency ? "1" : "0"); renderNodes(); });
    $("chip-only-pin").addEventListener("click", () => { state.onlyPinned = !state.onlyPinned; renderNodes(); });
    $("chip-hide-to").addEventListener("click", () => { state.hideTimeout = !state.hideTimeout; localStorage.setItem("netd.hideTimeout", state.hideTimeout ? "1" : "0"); renderNodes(); });
    $("chip-purge-to").addEventListener("click", async () => {
      const deadIds = (state.store.nodes || []).filter((n) => state.latencies[n.id] === "timeout").map((n) => n.id);
      if (!deadIds.length) { toast(isEn() ? "No timed-out nodes to purge" : "当前没有已测超时的节点"); return; }
      try {
        state.store = await invoke("remove_nodes_bulk", { ids: deadIds });
        toast(isEn() ? `Purged ${deadIds.length} timed-out nodes` : `已清理 ${deadIds.length} 个超时节点`);
        renderAll();
      } catch (err) { toast(String(err), true); }
    });

    const q = ($("node-search").value || "").trim().toLowerCase();
    const pins = new Set(state.store.pinned_ids || []);
    let list = nodes.filter((n) => {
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

    const grid = $("nodes-grid");
    const selected = nodes.find((node) => node.id === state.store.active_id);
    $("nodes-primary-label").textContent = selected?.name || tr("home.no_node", "未选节点");
    $("nodes-primary-label").title = selected?.name || "";
    $("nodes-filter-count").textContent = isEn() ? `${list.length} of ${nodes.length} shown` : `显示 ${list.length} / ${nodes.length} 个节点`;
    $("nodes-batch-result").textContent = state.busyPing === "measure"
      ? (isEn() ? "Testing node latencies…" : "正在测量节点延迟…")
      : state.busyPing === "switch"
        ? (isEn() ? "Finding the fastest node…" : "正在测速并选择主节点…")
        : state.nodeBatchResult;
    if (!list.length) {
      grid.innerHTML = `<div class="card empty-box" style="grid-column:1/-1">${isEn() ? "No matching nodes · Click Import to add a subscription or node URI" : "暂无匹配的节点 · 点击「导入」或直接粘贴订阅链接"}</div>`;
      return;
    }
    grid.innerHTML = list.map((n) => {
      const isSel = n.id === state.store.active_id;
      const isPin = pins.has(n.id);
      const pi = protoInfo(n);
      const needsSb = SINGBOX_PROTOS.has(pi.key) && !state.env.singbox_ready;
      const pinging = state.busyPingNodes.has(n.id);
      const lv = state.latencies[n.id];
      const msTxt = pinging
        ? tr("home.testing", "测速中…")
        : typeof lv === "number" ? `${lv}ms` : lv === "timeout" ? (isEn() ? "Timeout" : "超时") : (isEn() ? "Test" : "测速");
      const safeId = escapeHtml(n.id);
      return `<div class="card node-card ${isSel ? "active" : ""}" data-id="${safeId}">
        <div class="node-card-top">
          <span class="node-card-name" title="${escapeHtml(n.name)}">${escapeHtml(n.name)}</span>
          <button class="star-btn ${isPin ? "pinned" : ""}" data-pin="${safeId}" title="${isEn() ? "Pin node" : "置顶收藏"}">${isPin ? "★" : "☆"}</button>
        </div>
        <div class="node-host-line mono" title="${escapeHtml(n.host)}:${n.port}">${escapeHtml(n.host)}:${n.port}</div>
        <div class="node-card-mid">
          <div>
            <span class="proto-pill">${pi.label}</span>${n.dialer_proxy_id ? `<span class="proto-pill" title="${isEn() ? "Chained relay proxy" : "链式代理中转"}">${isEn() ? "Chain" : "链式"}</span>` : ""}${needsSb ? `<span class="proto-pill warn" title="${isEn() ? "Install optional sing-box core in Settings → Maintenance" : "需在「设置 → 维护与诊断」安装 sing-box 扩展核心"}">${escapeHtml(tr("nodes.need_sb", "需 sing-box"))}</span>` : ""}
          </div>
          <details class="row-actions node-more">
            <summary class="btn-soft sm">${isEn() ? "More" : "更多"}</summary>
            <div class="row-action-list">
              <button class="copy-btn" data-share="${safeId}" title="${isEn() ? "Copy share URI" : "复制节点分享链接"}">${isEn() ? "URI" : "分享"}</button>
              <button class="copy-btn" data-edit="${safeId}" title="${isEn() ? "Edit node" : "编辑节点"}">${isEn() ? "Edit" : "编辑"}</button>
              <button class="copy-btn" data-copy="${escapeHtml(n.host)}:${n.port}" title="${isEn() ? "Copy server address" : "复制服务器地址"}">${isEn() ? "Copy" : "复制"}</button>
              <button class="del-btn" data-del="${safeId}" title="${isEn() ? "Delete node" : "删除节点"}">×</button>
            </div>
          </details>
        </div>
        <div class="node-card-bot">
          <button class="node-lat-btn mono" data-ping="${safeId}" data-host="${escapeHtml(n.host)}" data-port="${n.port}" ${pinging ? "disabled" : ""} title="${escapeHtml(latencyTooltip(n.id))}">${msTxt}</button>
          ${buildSigBarsHTML(n.id)}
          ${isSel
            ? `<span class="node-selected">${isEn() ? "Primary" : "主节点"}</span>`
            : `<button class="btn-soft sm" data-select-node="${safeId}">${isEn() ? "Select" : "选用"}</button>`}
        </div>
      </div>`;
    }).join("");

    grid.querySelectorAll("[data-select-node]").forEach((button) => {
      button.addEventListener("click", () => doSwitchNode(button.dataset.selectNode));
    });
    grid.querySelectorAll("[data-pin]").forEach((b) => b.addEventListener("click", async (e) => {
      e.stopPropagation();
      try { state.store = await invoke("toggle_pin", { id: b.dataset.pin }); renderAll(); } catch (err) { toast(String(err), true); }
    }));
    grid.querySelectorAll("[data-copy]").forEach((b) => b.addEventListener("click", async (e) => {
      e.stopPropagation();
      try { await navigator.clipboard.writeText(b.dataset.copy); toast(isEn() ? `Copied: ${b.dataset.copy}` : `已复制地址：${b.dataset.copy}`); } catch (err) { toast(String(err), true); }
    }));
    grid.querySelectorAll("[data-share]").forEach((b) => b.addEventListener("click", async (e) => {
      e.stopPropagation();
      try {
        const uri = await invoke("export_node_uri", { id: b.dataset.share });
        await navigator.clipboard.writeText(uri);
        toast(isEn() ? "Share URI copied to clipboard" : "已复制节点分享链接到剪贴板");
      } catch (err) { toast(String(err), true); }
    }));
    grid.querySelectorAll("[data-edit]").forEach((b) => b.addEventListener("click", (e) => {
      e.stopPropagation();
      openNodeEditor(b.dataset.edit);
    }));
    grid.querySelectorAll("[data-del]").forEach((b) => b.addEventListener("click", async (e) => {
      e.stopPropagation();
      try { state.store = await invoke("remove_node", { id: b.dataset.del }); renderAll(); } catch (err) { toast(String(err), true); }
    }));
    grid.querySelectorAll("[data-ping]").forEach((b) => b.addEventListener("click", async (e) => {
      e.stopPropagation();
      const id = b.dataset.ping;
      if (state.busyPingNodes.has(id)) return;
      state.busyPingNodes.add(id);
      renderNodes();
      try {
        const ms = await invoke("ping_node", { id, host: b.dataset.host, port: Number(b.dataset.port) });
        recordLatency(id, ms);
      } catch (err) {
        toast(String(err), true);
      } finally {
        state.busyPingNodes.delete(id);
        renderAll();
      }
    }));
  }

  function classifyConnOutcome(c) {
    const out = String(c.outbound || "").toLowerCase();
    const route = String(c.route || "").toLowerCase();
    const ruleStr = String(c.rule || c.estimated_rule || "").toLowerCase();
    if (out === "block" || route === "block" || ruleStr.includes("block") || ruleStr.includes("category-ads")) {
      return "block";
    }
    if (route === "direct-app" || out === "direct" || route === "direct"
      || ruleStr === "direct" || ruleStr.includes("geosite:cn") || ruleStr.includes("private")) {
      return "direct";
    }
    return "proxy";
  }

  function updateBatchBar() {
    const bar = $("conn-batch-bar");
    if (!bar) return;
    const count = state.selectedConnTargets ? state.selectedConnTargets.size : 0;
    const visible = state.actTab === "conns" && count > 0;
    bar.classList.toggle("hidden", !visible);
    if (visible && $("conn-batch-count")) {
      $("conn-batch-count").textContent = isEn()
        ? `${count} selected target(s)`
        : `已选 ${count} 个目标`;
    }
  }

  function renderActivity() {
    const en = isEn();
    $("act-tun-hint")?.classList.toggle("hidden", state.actTab !== "conns" || isPhaseActive(state.diag?.phase));
    $("traffic-history-card")?.classList.toggle("hidden", state.actTab !== "conns");
    const historyOnly = (state.diag?.engine === "xray" && !isPhaseActive(state.diag?.phase))
      || (state.conns.length > 0 && state.conns.every((c) => c.from_access_log));
    const showLiveControls = state.actTab === "conns" && !historyOnly;
    $("tab-conns").textContent = historyOnly ? tr("act.conns_log", "连接记录") : tr("act.conns", "连接");
    $("act-stats").classList.toggle("hidden", state.actTab !== "conns");
    $("btn-only-active").classList.toggle("hidden", !showLiveControls);
    const sortSel = $("act-sort");
    if (sortSel) {
      sortSel.classList.toggle("hidden", !showLiveControls);
      sortSel.value = state.actSort || "recent";
    }
    const pauseBtn = $("btn-pause-act");
    if (pauseBtn) {
      pauseBtn.classList.toggle("active", state.actPaused);
      pauseBtn.textContent = state.actPaused ? tr("act.resume", "已暂停") : tr("act.pause", "暂停刷新");
    }
    const activeCnt = state.conns.filter((c) => c.active).length;
    const closedCnt = state.conns.length - activeCnt;
    const total = state.diag ? (state.diag.rx_bytes + state.diag.tx_bytes) : 0;
    $("stat-active-label").textContent = historyOnly
      ? tr("act.stat_recorded", "访问记录") : tr("act.stat_active", "活跃会话");
    $("stat-active").textContent = historyOnly ? state.conns.length : activeCnt;
    $("stat-ratio-card").classList.toggle("hidden", historyOnly);
    $("stat-ratio").textContent = `${activeCnt} / ${closedCnt}`;
    $("stat-total").textContent = fmtBytes(total);
    $("dot-only-active").classList.toggle("on", state.onlyActiveConns);

    $("btn-copy-logs").classList.toggle("hidden", state.actTab !== "logs");
    $("btn-kill-all-conns")?.classList.toggle("hidden", state.actTab !== "conns" || (historyOnly && !state.localCoreRunning));
    const sf = $("act-subfilters");
    const q = ($("act-search").value || "").trim().toLowerCase();
    const box = $("activity-list");

    if (state.actTab === "conns") {
      let rows = [...state.conns].reverse().filter((c) => {
        if (!historyOnly && state.onlyActiveConns && !c.active) return false;
        if (state.actProtoFilter !== "all" && c.protocol.toLowerCase() !== state.actProtoFilter) return false;
        if (state.actRouteFilter !== "all" && classifyConnOutcome(c) !== state.actRouteFilter) return false;
        if (q && !`${c.protocol} ${c.destination} ${c.process_name || ""} ${c.host || ""} ${c.route || ""} ${c.rule || ""} ${c.estimated_rule || ""} ${c.outbound || ""}`.toLowerCase().includes(q)) return false;
        return true;
      });
      if (state.actSort === "traffic") {
        rows.sort((a, b) => (b.rx_bytes + b.tx_bytes) - (a.rx_bytes + a.tx_bytes));
      } else if (state.actSort === "host") {
        rows.sort((a, b) => String(a.host || a.destination || "").localeCompare(String(b.host || b.destination || "")));
      } else if (state.actSort === "process") {
        rows.sort((a, b) => String(a.process_name || "").localeCompare(String(b.process_name || "")));
      }

      const visibleSlice = rows.slice(0, 80);
      const getRuleTarget = (c) => {
        const destination = String(c.destination || "");
        const bracketedHost = destination.match(/^\[([^\]]+)\](?::\d+)?$/)?.[1];
        return c.host || bracketedHost || destination.replace(/^([^:]+):\d+$/, "$1");
      };
      const visibleTargets = Array.from(new Set(visibleSlice.map(getRuleTarget).filter(Boolean)));
      const allVisibleSelected = visibleTargets.length > 0 && visibleTargets.every((t) => state.selectedConnTargets.has(t));

      const protoHtml = [["all", tr("nodes.all_protos", "全部协议")], ["tcp", "TCP"], ["udp", "UDP"]]
        .map(([k, l]) => `<button class="pill-chip ${state.actProtoFilter === k ? "active" : ""}" data-ap="${k}">${escapeHtml(l)}</button>`).join("");
      const routeHtml = [
        ["all", en ? "All Routes" : "全部出站"],
        ["proxy", en ? "Proxy" : "代理"],
        ["direct", en ? "Direct" : "直连"],
        ["block", en ? "Block" : "拦截"],
      ].map(([k, l]) => `<button class="pill-chip ${state.actRouteFilter === k ? "active" : ""}" data-ar="${k}">${escapeHtml(l)}</button>`).join("");
      const selHtml = visibleTargets.length
        ? `<span class="filter-sep"></span><button class="pill-chip ${allVisibleSelected ? "active" : ""}" id="btn-select-visible-conns">${allVisibleSelected ? (en ? "Deselect Visible" : "取消全选") : (en ? "Select Visible" : "全选当前")}</button>`
        : "";
      sf.innerHTML = `${protoHtml}<span class="filter-sep"></span>${routeHtml}${selHtml}`;
      sf.querySelectorAll("[data-ap]").forEach((b) => b.addEventListener("click", () => { state.actProtoFilter = b.dataset.ap; renderActivity(); }));
      sf.querySelectorAll("[data-ar]").forEach((b) => b.addEventListener("click", () => { state.actRouteFilter = b.dataset.ar; renderActivity(); }));
      $("btn-select-visible-conns")?.addEventListener("click", () => {
        if (allVisibleSelected) {
          visibleTargets.forEach((t) => state.selectedConnTargets.delete(t));
        } else {
          visibleTargets.forEach((t) => state.selectedConnTargets.add(t));
        }
        renderActivity();
      });

      updateBatchBar();
      if (!rows.length) {
        box.innerHTML = `<div class="empty-box">${en ? "No matching connections" : "暂无匹配的连接记录"}</div>`;
        return;
      }
      box.innerHTML = visibleSlice.map((c) => {
        const destination = String(c.destination || "");
        const ruleTarget = getRuleTarget(c);
        const portMatch = destination.match(/:(\d+)$/)?.[1];
        const traceTarget = c.host && portMatch ? `${c.host}:${portMatch}` : (c.host || destination);
        const traceApp = c.process_name && !c.from_access_log ? c.process_name : "";
        const isSelected = !!ruleTarget && state.selectedConnTargets.has(ruleTarget);

        const procBadge = c.process_name && !c.from_access_log ? `<span class="conn-proc" title="${escapeHtml(c.process_name)}">${escapeHtml(c.process_name)}</span>` : "";
        const groupIngress = c.route?.startsWith("app-group:") ? c.route.slice("app-group:".length) : null;
        const routeBadge = c.route === "direct-app"
          ? `<span class="tag-direct">${en ? "App Direct" : "应用直连"}</span>`
          : groupIngress
            ? `<span class="conn-proc" title="${en ? "TUN app ingress" : "TUN 按应用选择的入口"}">${en ? "App" : "应用入口"} · <span class="user-data" title="${escapeHtml(groupIngress)}">${escapeHtml(groupIngress)}</span></span>`
            : c.route === "fakeip"
            ? `<span class="tag-proxy">FakeIP</span>`
            : "";
        const rawRule = c.rule || c.estimated_rule;
        const rule = formatRouteLabel(rawRule, en);
        const ruleLabel = c.rule ? (en ? "Core" : "内核命中") : (en ? "Rule" : "规则推算");
        const ruleBadge = rule
          ? `<span class="conn-proc" title="${ruleLabel}">${ruleLabel} · <span class="user-data" title="${escapeHtml(rule)}">${escapeHtml(rule)}</span></span>`
          : "";
        const outboundBadge = c.outbound
          ? `<span class="conn-proc" title="${en ? "Outbound: " : "内核报告的出口标签："}${escapeHtml(c.outbound)}">${en ? "Out" : "出口"} · ${escapeHtml(c.outbound)}</span>`
          : "";
        const killBtn = c.active ? `<button class="conn-act-btn blk" data-kill="${c.id}" title="${en ? "Close connection" : "断开此连接"}">${en ? "Kill" : "断开"}</button>` : "";
        const destHtml = c.host
          ? `<span class="conn-dest mono">${escapeHtml(c.host)}<span class="conn-host-sub">${escapeHtml(c.destination)}</span></span>`
          : `<span class="conn-dest mono">${escapeHtml(c.destination)}</span>`;
        return `<div class="conn-row${isSelected ? " selected" : ""}">
          <div class="conn-main">
            <input type="checkbox" class="conn-select-cb" data-conntarget="${escapeHtml(ruleTarget)}" aria-label="${escapeHtml(ruleTarget)}" ${isSelected ? "checked" : ""} />
            ${procBadge}
            ${destHtml}
            <span class="conn-proto">${escapeHtml(c.protocol.toUpperCase())}</span>
            <span class="${c.active ? "tag-proxy" : "tag-direct"}">${c.from_access_log ? (en ? "Logged" : "已记录") : c.active ? (en ? "Active" : "活跃") : (en ? "Closed" : "已关闭")}</span>
            ${c.from_access_log ? "" : `<span class="conn-split mono">↑ ${fmtBytes(c.tx_bytes)} · ↓ ${fmtBytes(c.rx_bytes)}</span>
            <span class="conn-bytes mono">${fmtBytes(c.rx_bytes + c.tx_bytes)}</span>`}
          </div>
          <div class="conn-meta">
            <div class="conn-tags">
              ${routeBadge}
              ${ruleBadge}
              ${outboundBadge}
            </div>
            <div class="conn-acts">
              <button class="conn-act-btn" data-trace-host="${escapeHtml(traceTarget)}" data-trace-app="${escapeHtml(traceApp)}" title="${en ? "Inspect route rule match & trace" : "跳转规则页检测命中链路"}">${en ? "Trace" : "溯源"}</button>
              <details class="row-actions conn-rule-actions">
                <summary class="conn-act-btn">${en ? "Add rule" : "添加规则"}</summary>
                <div class="row-action-list">
                  <button class="conn-act-btn" data-qrule="proxy" data-host="${escapeHtml(ruleTarget)}">${en ? "Proxy" : "代理"}</button>
                  <button class="conn-act-btn" data-qrule="direct" data-host="${escapeHtml(ruleTarget)}">${en ? "Direct" : "直连"}</button>
                  <button class="conn-act-btn blk" data-qrule="block" data-host="${escapeHtml(ruleTarget)}">${en ? "Block" : "拦截"}</button>
                </div>
              </details>
              ${killBtn}
            </div>
          </div>
        </div>`;
      }).join("");
      box.querySelectorAll(".conn-select-cb").forEach((cb) => cb.addEventListener("change", () => {
        const tgt = cb.dataset.conntarget;
        if (!tgt) return;
        if (cb.checked) state.selectedConnTargets.add(tgt);
        else state.selectedConnTargets.delete(tgt);
        renderActivity();
      }));
      box.querySelectorAll("[data-trace-host]").forEach((b) => b.addEventListener("click", () => {
        if ($("input-route-test")) $("input-route-test").value = b.dataset.traceHost || "";
        if ($("input-route-test-app")) $("input-route-test-app").value = b.dataset.traceApp || "";
        switchPage("rules");
        runRouteTest();
      }));
      box.querySelectorAll("[data-qrule]").forEach((b) => b.addEventListener("click", () => {
        const actions = b.closest("details");
        actions.open = false;
        actions.querySelector("summary").focus();
        quickRouteHost(b.dataset.host, b.dataset.qrule);
      }));
      box.querySelectorAll("[data-kill]").forEach((b) => b.addEventListener("click", async () => {
        try {
          const n = await invoke("kill_connections", { id: Number(b.dataset.kill) });
          toast(n > 0 ? (isEn() ? "Connection closed" : "已断开该连接") : (isEn() ? "Already closed" : "该连接已关闭"));
          state.conns = await invoke("get_connections");
          renderActivity();
        } catch (err) { toast(String(err), true); }
      }));
    } else {
      updateBatchBar();
      sf.innerHTML = [["all", en ? "All Levels" : "全部级别"], ["info", "INFO"], ["warn", "WARN"], ["error", "ERROR"]]
        .map(([k, l]) => `<button class="pill-chip ${state.logLevelFilter === k ? "active" : ""}" data-ll="${k}">${escapeHtml(l)}</button>`).join("");
      sf.querySelectorAll("[data-ll]").forEach((b) => b.addEventListener("click", () => { state.logLevelFilter = b.dataset.ll; renderActivity(); }));
      const rows = [...state.logs].reverse().filter((l) => {
        if (state.logLevelFilter !== "all" && !String(l.level || "").toLowerCase().includes(state.logLevelFilter)) return false;
        if (q && !`${l.level} ${l.message}`.toLowerCase().includes(q)) return false;
        return true;
      });
      if (!rows.length) {
        box.innerHTML = `<div class="empty-box">${en ? "No runtime logs yet" : "暂无运行日志"}</div>`;
        return;
      }
      box.innerHTML = rows.slice(0, 140).map((l) => {
        const lvRaw = String(l.level || "info").toLowerCase();
        const lvCls = lvRaw.includes("err") || lvRaw.includes("fatal") ? "error" : lvRaw.includes("warn") ? "warn" : "info";
        const tsHtml = l.timestamp_secs
          ? `<span class="log-ts mono">${new Date(l.timestamp_secs * 1000).toTimeString().slice(0, 8)}</span>`
          : "";
        return `<div class="log-row">
          ${tsHtml}
          <span class="log-lvl mono ${lvCls}">${escapeHtml(lvRaw.toUpperCase())}</span>
          <span class="log-msg mono">${escapeHtml(l.message)}</span>
        </div>`;
      }).join("");
    }
  }

  function updateDevCmdPreview() {
    const el = $("dev-cmd-preview");
    if (!el) return;
    const a = $("input-sysproxy")?.value.trim() || "127.0.0.1:10809";
    const s = deriveSocksAddr(a);
    el.textContent = state.linux
      ? `export HTTP_PROXY="http://${a}" HTTPS_PROXY="http://${a}" ALL_PROXY="socks5h://${s}"`
      : `$env:HTTP_PROXY="http://${a}"; $env:HTTPS_PROXY="http://${a}"; $env:ALL_PROXY="socks5h://${s}"`;
  }

  const themeMediaQuery = window.matchMedia?.("(prefers-color-scheme: dark)") || null;
  function resolveTheme(pref) {
    if (pref === "dark" || pref === "light") return pref;
    return themeMediaQuery?.matches ? "dark" : "light";
  }
  function applyThemeUi(pref) {
    const mode = (pref === "dark" || pref === "system") ? pref : "light";
    const resolved = resolveTheme(mode);
    document.documentElement.setAttribute("data-theme", resolved);
    try { localStorage.setItem("netd.theme", mode); } catch {}
    $("btn-theme-light")?.classList.toggle("active", mode === "light");
    $("btn-theme-dark")?.classList.toggle("active", mode === "dark");
    $("btn-theme-system")?.classList.toggle("active", mode === "system");
  }
  themeMediaQuery?.addEventListener?.("change", () => {
    if ((state.store?.routing?.theme || "light") === "system") {
      applyThemeUi("system");
    }
  });

  function renderSettings() {
    const r = state.store.routing || {};
    setSwitch($("sw-autostart"), !!state.autostart);
    setSwitch($("sw-autoconnect"), !!r.auto_connect);
    setSwitch($("sw-failover"), !!r.auto_failover);
    $("failover-interval-row")?.classList.toggle("mode-inactive", !r.auto_failover);
    setSwitch($("sw-close-tray"), !!state.closeToTray);
    setSwitch($("sw-set-dns"), !!r.strict_dns);
    setSwitch($("sw-set-lock"), !!r.exit_lock);
    setSwitch($("sw-set-lan"), !!r.auto_bypass_lan);
    setSwitch($("sw-fake-ip"), !!r.fake_ip);
    setSwitch($("sw-allow-lan"), !!r.allow_lan);
    setSwitch($("sw-block-ads"), !!r.block_ads);

    applyThemeUi(r.theme || "light");

    const dns = r.dns_server || "1.1.1.1";
    $("dns-seg").querySelectorAll("[data-dns]").forEach((b) => b.classList.toggle("active", b.dataset.dns === dns));
    const dnsInput = $("dns-custom-input");
    if (dnsInput && document.activeElement !== dnsInput) dnsInput.value = dns;
    const fint = Number(r.failover_interval_secs || 300);
    $("failover-interval-seg")?.querySelectorAll("[data-fint]").forEach((b) => b.classList.toggle("active", Number(b.dataset.fint) === fint));
    $("sub-refresh-seg").querySelectorAll("[data-hours]").forEach((b) => b.classList.toggle("active", Number(b.dataset.hours) === Number(r.sub_auto_update_hours || 0)));

    const lanRow = $("lan-auth-row");
    if (lanRow) {
      lanRow.classList.toggle("hidden", !r.allow_lan);
      const uIn = $("lan-auth-user");
      const pIn = $("lan-auth-pass");
      if (uIn && document.activeElement !== uIn) uIn.value = r.lan_auth_user || "";
      if (pIn && document.activeElement !== pIn) pIn.value = r.lan_auth_pass || "";
    }
    const lanIp = state.lanIp || "0.0.0.0";
    const lanUser = (r.lan_auth_user || "").trim();
    const lanPass = (r.lan_auth_pass || "").trim();
    $("lan-share-desc").textContent = r.allow_lan
      ? ((lanUser && lanPass)
        ? (isEn() ? `Authenticated LAN proxy: ${lanIp}:10818 (SOCKS5) / :10819 (HTTP) · User ${lanUser}` : `已开放认证局域网代理：${lanIp}:10818 (SOCKS5) / :10819 (HTTP) · 用户 ${lanUser}`)
        : (isEn() ? `Open LAN proxy: ${lanIp}:10808 / :10809 (set password below)` : `已开放局域网代理：${lanIp}:10808 / :10809（建议在下方设置认证密码）`))
      : (isEn() ? "Allow devices on your LAN to connect to local proxy ports" : "允许同局域网设备连接本机代理端口");
    if ($("wd-note")) {
      $("wd-note").textContent = state.linux
        ? tr("set.wd_note_linux", "凭据以仅本用户可读权限 (0600) 保存于本地 webdav.json，不随备份外泄")
        : tr("set.wd_note", "凭据使用 DPAPI 加密保存于本地 webdav.json，不随备份外泄");
    }
    const sp = state.sysproxy;
    const spTxt = sp?.journal_active
      ? (isEn() ? `Managed by Netd: ${sp.server || "-"}` : `已由 Netd 接管：${sp.server || "-"}`)
      : sp?.enabled
        ? (isEn() ? `External proxy active: ${sp.server || "-"}` : `外部代理生效中：${sp.server || "-"}`)
        : (isEn() ? "System proxy not enabled" : "未接管当前用户系统代理");
    $("sysproxy-desc").textContent = [spTxt, formatUwpText(state.uwpText)].filter(Boolean).join(" · ");
    $("git-proxy-desc").textContent = state.gitProxy
      ? (isEn() ? `Current Git proxy: ${state.gitProxy}` : `当前 Git 全局代理：${state.gitProxy}`)
      : (isEn() ? "Git global proxy not configured" : "未配置 Git 全局代理");
    updateDevCmdPreview();
    if ($("maint-version-badge")) {
      $("maint-version-badge").textContent = `v${state.appVersion || "1.6.1"}`;
    }

    const proxyDom = r.proxy_domains || [];
    $("preset-ai").classList.toggle("active", proxyDom.includes("domain:openai.com"));
    $("preset-dev").classList.toggle("active", proxyDom.includes("domain:github.com"));
    $("preset-media").classList.toggle("active", proxyDom.includes("domain:youtube.com"));
    $("preset-social").classList.toggle("active", proxyDom.includes("domain:telegram.org"));
    const directDom = r.direct_domains || [];
    $("preset-game").classList.toggle("active", directDom.includes("domain:steamcontent.com"));

    const sep = isEn() ? ": " : "：";
    $("env-badges").innerHTML = [
      ...(!state.linux ? [[isEn() ? "Service" : "服务", !!state.diag, isEn() ? "Running" : "运行中", isEn() ? "Stopped" : "未启动", true]] : []),
      ...(!state.linux ? [["Wintun", state.env.wintun_ready, isEn() ? "Ready" : "就绪", isEn() ? "Pending" : "待部署", false]] : []),
      ["Xray", state.env.xray_ready, isEn() ? "Ready" : "就绪", isEn() ? "Missing" : "未找到", true],
      ["sing-box", !!state.env.singbox_ready, isEn() ? "Installed" : "已安装", isEn() ? "On-demand" : "按需安装", false],
    ].map(([k, ok, okTxt, missTxt, warn]) => `<span class="${ok ? "tag-proxy" : (warn ? "chip-warn" : "tag-direct")}">${k}${sep}${ok ? okTxt : missTxt}</span>`).join("");

    renderMcpPanel();
    renderSupportBundleResult();
    applySettingsFilter();
  }

  function renderAll() {
    renderHome();
    renderNodes();
    renderActivity();
    renderSettings();
    renderRuleControls();
  }

  function syncRuleInput(id, arr) {
    const el = $(id);
    if (el && document.activeElement !== el) {
      el.value = (arr || []).join(", ");
    }
  }

  function renderRuleControls() {
    const prefs = state.store.routing || {};
    const mode = prefs.routing_mode || (prefs.bypass_cn ? "rule" : "global");
    $("route-mode").querySelectorAll("[data-rmode]").forEach((button) => {
      const selected = button.dataset.rmode === mode;
      button.classList.toggle("active", selected);
      button.setAttribute("aria-pressed", String(selected));
    });
    syncRuleInput("input-direct-domains", prefs.direct_domains);
    syncRuleInput("input-proxy-domains", prefs.proxy_domains);
    syncRuleInput("input-block-domains", prefs.block_domains);
    syncRuleInput("input-direct-ips", prefs.direct_ips);
    syncRuleInput("input-proxy-ips", prefs.proxy_ips);
    syncRuleInput("input-block-ips", prefs.block_ips);
    syncRuleInput("input-bypass-cidrs", prefs.bypass_cidrs);
    renderBypassAppsList();
    renderRouteGroups();
  }

  function escapeHtml(s = "") {
    return String(s).replace(/[&<>"']/g, (m) => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" }[m]));
  }

  // Actions
  async function refreshQuickState() {
    if (!invoke) return;
    try {
      const q = await invoke("get_quick_state");
      state.sysproxy = q.sysproxy;
      state.localCoreRunning = !!q.local_core_running;
    } catch {}
  }

  async function doSetTakeover(mode) {
    if (state.busyPower || state.busySetup) return;
    if (mode !== "off" && (!state.store.nodes.length || !state.store.active_id)) {
      toast(isEn() ? "Import and select a node in Nodes first" : "请先在「节点」页导入并选择一个节点，再开启接管", true);
      switchPage("nodes");
      $("import-drawer").classList.remove("hidden");
      return;
    }
    if (mode === "tun" && !state.linux && (!state.diag || !state.env.wintun_ready || !state.env.xray_ready)) {
      const ok = await doSetupAll(true);
      if (!ok) return;
    }
    const nodeId = state.store.active_id;
    state.takeoverError = null;
    state.exitProbe = null;
    state.speedTest = null;
    state.busyPower = true;
    renderHome();
    try {
      if (mode === "tun" && !state.env.config_ready && state.store.active_id) {
        state.store = await invoke("switch_node", { id: state.store.active_id, routing: state.store.routing });
      }
      const msg = await invoke("set_takeover_mode", { mode });
      if (mode !== "off") {
        state.store.routing = { ...(state.store.routing || {}), takeover_mode: mode };
      }
      toast(msg);
      await refreshQuickState();
      await pollDiag();
    } catch (e) {
      state.takeoverError = { mode, nodeId, message: String(e) };
    }
    state.busyPower = false;
    renderAll();
  }

  async function doTogglePower() {
    const tunOn = isPhaseActive(state.diag?.phase);
    const spOn = !!state.sysproxy?.journal_active;
    const portOn = !tunOn && !spOn && !!state.localCoreRunning;
    if (tunOn || spOn || portOn) {
      await doSetTakeover("off");
    } else {
      const m = state.store.routing?.takeover_mode;
      const pref = state.linux ? "port" : (m === "tun" || m === "port") ? m : "sysproxy";
      const node = state.store.nodes.find((entry) => entry.id === state.store.active_id);
      if (!node) {
        toast(isEn() ? "Please import and select a node first" : "请先导入并选择一个节点", true);
        switchPage("nodes");
        if (!state.store.nodes.length) {
          $("import-drawer").classList.remove("hidden");
          $("input-sub-text").focus();
        }
        return;
      }
      if (state.diagLoaded && state.linux && !state.env.xray_ready && !state.env.singbox_ready) {
        toast(isEn() ? "Proxy core not found, opening sidecars folder…" : "未找到代理内核，正在打开 sidecars 目录…", true);
        await invoke("open_data_dir", { sidecars: true }).catch((error) => toast(String(error), true));
        return;
      }
      await doSetTakeover(pref);
    }
  }

  async function doApplyRouting(patch) {
    const previous = state.store.routing;
    state.store.routing = { ...(state.store.routing || {}), ...patch };
    renderAll();
    try {
      state.store = await invoke("apply_routing", { routing: state.store.routing });
      state.takeoverError = null;
      state.exitProbe = null;
      state.speedTest = null;
      toast(isEn() ? "Policy applied live (no UAC)" : "策略已实时生效（免 UAC）");
      renderAll();
    } catch (e) {
      const current = await invoke("get_bootstrap").catch(() => null);
      state.store = current?.store || { ...state.store, routing: previous };
      renderAll();
      toast(isEn() ? `Apply failed: ${e}` : `应用失败：${e}`, true);
    }
  }

  async function doSaveRouting(patch, msg) {
    const previous = state.store.routing;
    state.store.routing = { ...(state.store.routing || {}), ...patch };
    renderAll();
    try {
      state.store = await invoke("save_routing", { routing: state.store.routing });
      if (msg) toast(msg);
      renderAll();
    } catch (e) {
      state.store = { ...state.store, routing: previous };
      renderAll();
      toast(String(e), true);
    }
  }

  async function doSwitchNode(id) {
    closeCmd();
    try {
      state.store = await invoke("switch_node", { id, routing: state.store.routing });
      state.takeoverError = null;
      state.exitProbe = null;
      state.speedTest = null;
      const n = (state.store.nodes || []).find((x) => x.id === id);
      const engaged = isPhaseActive(state.diag?.phase) || !!state.sysproxy?.journal_active || !!state.localCoreRunning;
      const name = n ? n.name : (isEn() ? "new node" : "新节点");
      toast(engaged
        ? (isEn() ? `Switched to ${name}` : `已切换到 ${name}（免 UAC 热生效）`)
        : (isEn() ? `Selected ${name} (standby)` : `已选中 ${name}（待机中，拨动总览开关即可连接）`));
      renderAll();
    } catch (e) { toast(`${isEn() ? "Switch failed: " : "切换失败："}${e}`, true); }
  }

  async function runNodeLatencyBatch(operation) {
    if (state.busyPing || !state.store.nodes.length) return;
    state.busyPing = operation;
    state.nodeBatchResult = "";
    const initialNode = state.store.active_id;
    renderAll();
    try {
      const results = await invoke("ping_all_nodes");
      const liveIds = new Set(state.store.nodes.map((node) => node.id));
      let best;
      const cached = { ...state.store.routing.node_latencies };
      let tested = 0;
      let reachable = 0;
      for (const result of results) {
        if (!liveIds.has(result.id)) continue;
        tested += 1;
        const latency = result.latency_ms;
        recordLatency(result.id, latency);
        if (Number.isFinite(latency)) {
          cached[result.id] = latency;
          reachable += 1;
          if (!best || latency < best.latency_ms) best = result;
        } else {
          delete cached[result.id];
        }
      }
      state.store.routing.node_latencies = cached;
      if (operation === "measure") {
        state.nodeBatchResult = isEn()
          ? `${reachable}/${tested} reachable · Latencies updated`
          : `${reachable}/${tested} 个节点可达 · 延迟已更新`;
        toast(state.nodeBatchResult);
      } else if (!best) {
        toast(isEn() ? "All nodes timed out" : "全部节点测速超时", true);
      } else if (operation !== "failover" || (
        state.store.routing.auto_failover && state.store.active_id === initialNode
      )) {
        if (best.id !== state.store.active_id) await doSwitchNode(best.id);
        else toast(isEn() ? "Current node has the lowest latency" : "当前主节点延迟最低");
      }
    } catch (e) {
      toast(String(e), true);
    } finally {
      state.busyPing = null;
      renderAll();
    }
  }

  async function ensureActiveNodeAfterImport() {
    if (!state.store.active_id && state.store.nodes.length > 0) {
      try {
        state.store = await invoke("switch_node", { id: state.store.nodes[0].id, routing: state.store.routing });
      } catch {}
    }
  }

  $("import-preview").addEventListener("click", (event) => {
    const choice = event.target.closest("[data-import-choice]");
    if (choice) event.currentTarget.close(choice.dataset.importChoice);
  });

  function chooseImportMode(preview) {
    const dialog = $("import-preview");
    const routes = preview.routes;
    const en = isEn();
    const describeExit = (action, exit) => {
      switch (action.kind) {
        case "node": return exit || (en ? "Node unavailable" : "节点已不可用");
        case "auto_fastest": return en ? "Auto fastest" : "自动选最快节点";
        case "direct": return en ? "Direct" : "直连";
        case "block": return en ? "Block" : "拦截";
        default: return en ? "Primary node" : "当前主节点";
      }
    };
    const escape = escapeHtml;
    $("import-preview-summary").textContent = en
      ? `Found ${preview.node_count} nodes and ${routes.groups.length} convertible route groups.`
      : `可导入 ${preview.node_count} 个节点、转换 ${routes.groups.length} 个路由组。`;
    $("import-preview-protocols").textContent = preview.skipped_protocols.length
      ? `${en ? "Skipped unsupported protocols: " : "跳过的节点协议："}${preview.skipped_protocols.join(en ? ", " : "、")}` : "";
    $("import-preview-groups").innerHTML = routes.source_groups.map((source) => {
      const converted = routes.groups.find((item) => item.group.name === source.name);
      const name = escape(source.name);
      const kind = escape(source.group_type || (en ? "Unknown" : "未知类型"));
      if (!converted) {
        return `<p><strong>${name}</strong> · ${kind} → ${en ? "Skipped (no convertible rules)" : "跳过（无可转换的分组规则）"}</p>`;
      }
      const { group, existing, exit } = converted;
      const effective = existing || group;
      const notes = existing ? (en ? " · Update rules, keep existing exit" : " · 更新现有组的规则，保留现有出口设置") : "";
      const stateText = effective.enabled ? (effective.exit_lock ? (en ? " · Exit-locked" : " · 出口已锁定") : "") : (en ? " · Disabled" : " · 已停用");
      const appLbl = en ? "App" : "应用";
      const portLbl = en ? "Port" : "端口";
      const rules = [...group.domains, ...group.ips, ...(group.apps || []).map((app) => `${appLbl}: ${app}`), ...(group.ports || []).map((port) => `${portLbl}: ${port}`)];
      const imported = rules.map((rule) => `<li>${escape(rule)}</li>`).join("");
      const removed = existing ? [
        ...existing.domains, ...existing.ips, ...(existing.apps || []).map((app) => `${appLbl}: ${app}`),
        ...(existing.ports || []).map((port) => `${portLbl}: ${port}`),
      ].filter((rule) => !rules.includes(rule)) : [];
      const removedHtml = removed.length
        ? `<p>${en ? "Will remove from existing group:" : "将从现有组移除："}</p><ul>${removed.map((rule) => `<li>${escape(rule)}</li>`).join("")}</ul>` : "";
      const sourcePolicy = source.proxies.length ? `<p>${en ? "Original members: " : "原组成员："}${escape(source.proxies.join(en ? ", " : "、"))}</p>` : "";
      return `<details><summary><strong>${name}</strong> · ${kind} → ${escape(describeExit(effective.action, exit))}${stateText}${notes}</summary>${sourcePolicy}<ul>${imported}</ul>${removedHtml}</details>`;
    }).join("");
    const skipped = $("import-preview-skipped");
    skipped.hidden = !routes.skipped_rules.length;
    skipped.open = false;
    skipped.querySelector("summary").textContent = en
      ? `Skipped rules or options (${routes.skipped_rules.length})`
      : `跳过的规则或选项（${routes.skipped_rules.length}）`;
    skipped.querySelector("ul").innerHTML = routes.skipped_rules.map((rule) => `<li>${escape(rule)}</li>`).join("");
    $("import-preview-providers").hidden = !routes.has_rule_providers;
    $("btn-import-with-routes").disabled = !routes.groups.length;
    dialog.returnValue = "";
    return new Promise((resolve) => {
      dialog.showModal();
      dialog.addEventListener("close", () => resolve(dialog.returnValue), { once: true });
    });
  }

  let importInProgress = false;
  async function importWithPreview(input, isUrl) {
    if (importInProgress) return false;
    importInProgress = true;
    let ticket;
    try {
      if (isUrl) toast(isEn() ? "Fetching subscription…" : "正在拉取订阅…");
      const preview = await invoke("prepare_import", { input, isUrl });
      ticket = preview.ticket;
      const choice = preview.routes ? await chooseImportMode(preview) : "nodes";
      if (choice !== "nodes" && choice !== "routes") return false;
      const outcome = await invoke("finish_import", { ticket, includeRoutes: choice === "routes" });
      ticket = undefined;
      state.store = outcome.store;
      await ensureActiveNodeAfterImport();
      $("import-drawer").classList.add("hidden");
      toast(formatImportToast(outcome));
      renderAll();
      return true;
    } catch (error) {
      toast(String(error), true);
      return false;
    } finally {
      if (ticket !== undefined) {
        await invoke("finish_import", { ticket, includeRoutes: null }).catch(() => {});
      }
      importInProgress = false;
    }
  }

  async function doPasteImport() {
    let raw = "";
    try { raw = await navigator.clipboard.readText(); } catch {}
    if (!raw && invoke) {
      try { raw = await invoke("read_clipboard"); } catch {}
    }
    const text = (raw || "").trim();
    if (!text) { toast(isEn() ? "Clipboard is empty" : "剪贴板为空", true); return; }
    await importWithPreview(text, /^https?:\/\//i.test(text) && !text.includes("\n"));
  }

  async function doProbeExit() {
    if (state.busyProbe) return;
    state.busyProbe = true;
    $("btn-probe-exit").disabled = true;
    $("btn-probe-exit").textContent = tr("home.probing", "探测中…");
    const context = connectionContext();
    try {
      const r = await invoke("probe_exit");
      if (context !== connectionContext() || state.busyPower) return;
      state.exitProbe = r;
      toast(r.reachable
        ? (isEn() ? `Exit IP: ${r.exit_ip} (${r.country} · ${r.latency_ms}ms)` : `真实出口：${r.exit_ip} (${r.country} · ${r.latency_ms}ms)`)
        : (r.error || (isEn() ? "Exit probe failed" : "出口探测失败")), !r.reachable);
      renderHome();
    } catch (e) { toast(String(e), true); }
    finally {
      state.busyProbe = false;
      $("btn-probe-exit").disabled = false;
      $("btn-probe-exit").textContent = tr("home.probe_exit", "检测出口");
    }
  }

  function connectionContext() {
    return JSON.stringify([state.store.active_id, state.store.routing?.routing_mode,
      state.store.routing?.takeover_mode, state.localCoreRunning, state.sysproxy?.journal_active, state.diag?.phase]);
  }

  async function doSpeedTest() {
    if (state.busySpeed) return;
    state.busySpeed = true;
    $("btn-speed-test").disabled = true;
    $("btn-speed-test").textContent = tr("home.speeding", "测速中…");
    toast(isEn() ? "Running 10MB download speed test…" : "正在执行 10MB 真实下行测速…");
    try {
      const r = await invoke("run_speed_test");
      state.speedTest = r;
      toast(r.ok
        ? (isEn() ? `10MB Download: ${r.mbps.toFixed(1)} MB/s` : `10MB 实测下行：${r.mbps.toFixed(1)} MB/s`)
        : (r.error || (isEn() ? "Speed test failed" : "测速失败")), !r.ok);
      renderHome();
    } catch (e) { toast(String(e), true); }
    finally {
      state.busySpeed = false;
      $("btn-speed-test").disabled = false;
      $("btn-speed-test").textContent = tr("home.speed_test", "10MB 测速");
    }
  }

  let busyHealth = false;
  async function doHealthCheck() {
    if (busyHealth) return;
    busyHealth = true;
    const btns = [$("btn-gen-health"), $("btn-maint-health")].filter(Boolean);
    btns.forEach((b) => { b.disabled = true; });
    toast(isEn() ? "Running network health check…" : "正在执行网络体检…");
    try {
      const items = await invoke("run_health_check");
      const ok = items.filter((x) => x.ok).length;
      toast(isEn() ? `Health check: ${ok}/${items.length} passed` : `网络体检完成：${ok}/${items.length} 项正常`, ok < items.length);
      $("health-results").innerHTML = items.map((x) => `<div class="health-item"><strong style="color:${x.ok ? "var(--jade)" : "var(--red)"}">${x.ok ? "✓" : "✗"}</strong><strong>${escapeHtml(x.name)}</strong><span class="flex-1" style="color:var(--text-sec)">${escapeHtml(x.detail)}</span></div>`).join("");
      switchPage("settings");
      switchSettingsTab("maint");
    } catch (e) { toast(String(e), true); }
    finally {
      busyHealth = false;
      btns.forEach((b) => { b.disabled = false; });
    }
  }

  async function doSetupAll(autoConnect = false) {
    if (state.busySetup) return false;
    state.busySetup = true;
    renderHome();
    toast(autoConnect
      ? (isEn() ? "Initializing TUN service…" : "正在初始化 TUN 服务…")
      : (isEn() ? "Deploying components and starting NetdService…" : "正在部署运行组件并启动 NetdService…"));
    let ok = false;
    try {
      const msg = await invoke("setup_all");
      if (!autoConnect) toast(msg);
      await bootstrap();
      await pollDiag();
      ok = !!state.diag;
      if (!ok) toast(isEn() ? "NetdService started but IPC connection failed; please retry or re-run installer" : "NetdService 启动后未能建立连接，请重试或重新运行安装包", true);
    } catch (e) {
      state.takeoverError = { mode: "tun", nodeId: state.store.active_id, message: String(e) };
      if (!autoConnect) toast(isEn() ? "Service setup failed · see Overview" : "服务部署失败 · 详见总览", true);
    } finally {
      state.busySetup = false;
      renderHome();
    }
    return ok;
  }

  async function doInstallSingbox(localPath) {
    if (state.busySingbox) return;
    state.busySingbox = true;
    const btn = $("btn-install-singbox");
    const origText = btn ? btn.textContent : "";
    if (btn) { btn.disabled = true; btn.textContent = isEn() ? "Installing…" : "安装中…"; }
    toast(localPath
      ? (isEn() ? "Verifying and importing local sing-box.exe…" : "正在校验并导入本地 sing-box.exe…")
      : (isEn() ? "Downloading sing-box v1.14.7 core from GitHub…" : "正在从 GitHub 下载 sing-box v1.14.7 扩展核心…"));
    try {
      const msg = await invoke("install_singbox", { localPath: localPath || null });
      toast(msg);
      $("singbox-local-row")?.classList.add("hidden");
      if ($("input-singbox-path")) $("input-singbox-path").value = "";
      await bootstrap();
      await pollDiag();
    } catch (e) {
      toast(String(e), true);
    } finally {
      state.busySingbox = false;
      if (btn) { btn.disabled = false; btn.textContent = origText || tr("set.maint_sb_install", "安装扩展核心"); }
    }
  }

  function switchPage(page) {
    state.page = page;
    document.querySelectorAll(".nav-tab").forEach((t) => {
      const active = t.dataset.page === page;
      t.classList.toggle("active", active);
      t.setAttribute("aria-selected", String(active));
    });
    document.querySelectorAll(".page").forEach((p) => p.classList.toggle("active", p.id === `page-${page}`));
    if (page === "activity") pollActivity();
    if (page === "rules") refreshRuleShadows();
    if (page === "settings" && state.sTab === "devsync") refreshMcpState();
    renderAll();
  }

  function switchSettingsTab(stab) {
    state.sTab = stab;
    $("settings-tabs").querySelectorAll("[data-stab]").forEach((b) => b.classList.toggle("active", b.dataset.stab === stab));
    document.querySelectorAll(".stab-panel").forEach((p) => p.classList.toggle("active", p.id === `stab-${stab}`));
    if (stab === "devsync") refreshMcpState();
    applySettingsFilter();
  }

  function anyModalOpen() {
    return ["cmd-backdrop", "sub-modal-backdrop", "node-modal-backdrop", "shortcuts-modal-backdrop"]
      .some((id) => {
        const el = $(id);
        return !!el && !el.classList.contains("hidden");
      });
  }

  function restoreModalFocus() {
    if (anyModalOpen()) return;
    const target = state.lastModalTrigger;
    state.lastModalTrigger = null;
    if (target && typeof target.focus === "function" && document.contains(target)) {
      target.focus();
    }
  }

  function openShortcutsModal() {
    state.lastModalTrigger = document.activeElement;
    $("shortcuts-modal-backdrop")?.classList.remove("hidden");
    setTimeout(() => $("btn-shortcuts-close")?.focus(), 20);
  }

  function closeShortcutsModal() {
    const backdrop = $("shortcuts-modal-backdrop");
    if (!backdrop || backdrop.classList.contains("hidden")) return;
    backdrop.classList.add("hidden");
    restoreModalFocus();
  }

  // Command Palette with full ArrowUp/ArrowDown keyboard selection
  let cmdMatches = [];
  let cmdIndex = 0;

  function openCmd() {
    state.lastModalTrigger = document.activeElement;
    $("cmd-backdrop").classList.remove("hidden");
    $("cmd-input").value = "";
    cmdIndex = 0;
    renderCmdList("");
    setTimeout(() => $("cmd-input").focus(), 20);
  }
  function closeCmd() {
    if ($("cmd-backdrop").classList.contains("hidden")) return;
    $("cmd-backdrop").classList.add("hidden");
    restoreModalFocus();
  }

  function cmdEntries() {
    const active = isPhaseActive(state.diag?.phase) || state.localCoreRunning || state.sysproxy?.journal_active;
    const curTheme = state.store.routing.theme || "light";
    const nextTheme = curTheme === "light" ? "dark" : (curTheme === "dark" ? "system" : "light");
    const actions = [
      { title: active ? (isEn() ? "Disconnect Proxy" : "断开代理") : (isEn() ? "Connect Proxy" : "连接代理"), tag: isEn() ? "Power" : "电源", run: doTogglePower },
      ...(!state.linux ? [
        { title: isEn() ? "Mode: TUN Virtual NIC" : "切换接管：TUN 虚拟网卡", tag: isEn() ? "Mode" : "接管", run: () => doSetTakeover("tun") },
        { title: isEn() ? "Mode: System Proxy (WinINet)" : "切换接管：系统代理（WinINet）", tag: isEn() ? "Mode" : "接管", run: () => doSetTakeover("sysproxy") },
      ] : []),
      { title: isEn() ? "Mode: Local Port Only (:10808 / :10809)" : "切换接管：仅本地端口 (:10808 / :10809)", tag: isEn() ? "Mode" : "接管", run: () => doSetTakeover("port") },
      { title: isEn() ? "Routing: Rule Mode (Bypass CN)" : "切换为：规则模式（绕过大陆）", tag: isEn() ? "Route" : "分流", run: () => doApplyRouting({ routing_mode: "rule", bypass_cn: true }) },
      { title: isEn() ? "Routing: Global Mode" : "切换为：全局模式", tag: isEn() ? "Route" : "分流", run: () => doApplyRouting({ routing_mode: "global", bypass_cn: false }) },
      { title: isEn() ? "Routing: Direct Mode" : "切换为：直连模式", tag: isEn() ? "Route" : "分流", run: () => doApplyRouting({ routing_mode: "direct", bypass_cn: false }) },
      { title: isEn() ? "Auto Test & Switch to Fastest Node" : "自动测速并切换到最快节点", tag: isEn() ? "Ping" : "测速", run: () => runNodeLatencyBatch("switch") },
      { title: isEn() ? "Check Exit IP & Latency" : "检测真实出口 IP 与延迟", tag: isEn() ? "Exit" : "出口", run: doProbeExit },
      { title: isEn() ? "Run 10MB Download Speed Test" : "执行 10MB 真实下行测速", tag: isEn() ? "Speed" : "测速", run: doSpeedTest },
      { title: isEn() ? "Run Network Health Check" : "执行网络健康体检", tag: isEn() ? "Diag" : "诊断", run: doHealthCheck },
      { title: isEn() ? `Cycle Theme (Light / Dark / System -> ${nextTheme})` : `切换外观主题（浅色 / 深色 / 跟随系统 -> ${nextTheme}）`, tag: isEn() ? "Theme" : "外观", run: () => doSaveRouting({ theme: nextTheme }) },
      { title: isEn() ? "Show Keyboard Shortcuts" : "显示键盘快捷键列表", tag: isEn() ? "Help" : "帮助", run: openShortcutsModal },
      { title: isEn() ? "Go to Overview" : "前往：总览", tag: isEn() ? "Nav" : "页面", run: () => switchPage("home") },
      { title: isEn() ? "Go to Nodes" : "前往：节点", tag: isEn() ? "Nav" : "页面", run: () => switchPage("nodes") },
      { title: isEn() ? "Go to Rules" : "前往：规则", tag: isEn() ? "Nav" : "页面", run: () => switchPage("rules") },
      { title: isEn() ? "Go to Connections & Logs" : "前往：连接与日志", tag: isEn() ? "Nav" : "页面", run: () => switchPage("activity") },
      { title: isEn() ? "Go to Settings" : "前往：设置", tag: isEn() ? "Nav" : "页面", run: () => switchPage("settings") },
    ];
    const nodeItems = (state.store.nodes || []).map((n) => ({
      title: `${n.name} (${regionLabel(detectRegion(n.name))})`,
      tag: typeof state.latencies[n.id] === "number" ? `${state.latencies[n.id]}ms` : protoInfo(n).label,
      run: () => doSwitchNode(n.id),
    }));
    return [...actions, ...nodeItems];
  }

  function highlightCmdSelection() {
    const items = $("cmd-list").querySelectorAll(".cmd-item");
    items.forEach((el, i) => {
      const sel = i === cmdIndex;
      el.classList.toggle("selected", sel);
      if (sel) el.scrollIntoView({ block: "nearest" });
    });
  }

  function renderCmdList(q) {
    const k = q.trim().toLowerCase();
    cmdMatches = cmdEntries().filter((it) => !k || it.title.toLowerCase().includes(k) || it.tag.toLowerCase().includes(k)).slice(0, 12);
    cmdIndex = 0;
    $("cmd-list").innerHTML = cmdMatches.length
      ? cmdMatches.map((it, idx) => `<button class="cmd-item${idx === 0 ? " selected" : ""}" data-idx="${idx}"><span>${escapeHtml(it.title)}</span><span class="cmd-tag">${escapeHtml(it.tag)}</span></button>`).join("")
      : `<div class="empty-box">${isEn() ? "No matching commands or nodes" : "没有匹配的指令或节点"}</div>`;
    $("cmd-list").querySelectorAll(".cmd-item").forEach((b) => {
      b.addEventListener("mouseenter", () => {
        cmdIndex = Number(b.dataset.idx);
        highlightCmdSelection();
      });
      b.addEventListener("click", () => {
        const fn = cmdMatches[Number(b.dataset.idx)]?.run;
        closeCmd();
        if (fn) fn();
      });
    });
  }

  const TRAFFIC_HIST_KEY = "netd.trafficHistory.v1";
  function todayKey(offsetDays = 0) {
    const dt = new Date(Date.now() - offsetDays * 86400000);
    return `${dt.getFullYear()}-${String(dt.getMonth() + 1).padStart(2, "0")}-${String(dt.getDate()).padStart(2, "0")}`;
  }
  function loadTrafficHistory() {
    try {
      const raw = JSON.parse(localStorage.getItem(TRAFFIC_HIST_KEY) || "{}");
      return raw && typeof raw === "object" ? raw : {};
    } catch { return {}; }
  }
  function recordDailyTraffic(drx, dtx) {
    if (drx <= 0 && dtx <= 0) return;
    const hist = loadTrafficHistory();
    const k = todayKey(0);
    const cur = hist[k] || { rx: 0, tx: 0 };
    hist[k] = { rx: (cur.rx || 0) + Math.max(0, drx), tx: (cur.tx || 0) + Math.max(0, dtx) };
    const keys = Object.keys(hist).sort();
    while (keys.length > 30) { delete hist[keys.shift()]; }
    try { localStorage.setItem(TRAFFIC_HIST_KEY, JSON.stringify(hist)); } catch {}
  }
  function renderTrafficHistory() {
    const wrap = $("history-bars");
    if (!wrap) return;
    const hist = loadTrafficHistory();
    const days = [];
    for (let i = 6; i >= 0; i--) {
      const key = todayKey(i);
      const entry = hist[key] || { rx: 0, tx: 0 };
      days.push({ key, label: i === 0 ? (isEn() ? "Today" : "今日") : key.slice(5), rx: entry.rx || 0, tx: entry.tx || 0, total: (entry.rx || 0) + (entry.tx || 0), isToday: i === 0 });
    }
    const maxVal = Math.max(...days.map((d) => d.total), 1);
    const sum7 = days.reduce((acc, d) => acc + d.total, 0);
    const todayTotal = days[days.length - 1].total;
    if ($("history-summary-text")) {
      $("history-summary-text").textContent = isEn()
        ? `Today ${fmtBytes(todayTotal)} · 7d Total ${fmtBytes(sum7)}`
        : `今日 ${fmtBytes(todayTotal)} · 7 日累计 ${fmtBytes(sum7)}`;
    }
    wrap.innerHTML = days.map((d) => {
      const pct = d.total > 0 ? Math.max(8, Math.round((d.total / maxVal) * 100)) : 4;
      const tip = `${d.key} · ${isEn() ? "Total" : "总计"} ${fmtBytes(d.total)} (↓ ${fmtBytes(d.rx)} / ↑ ${fmtBytes(d.tx)})`;
      return `<div class="hbar-col ${d.isToday ? "today" : ""}" title="${escapeHtml(tip)}">
        <div class="hbar-track"><div class="hbar-fill ${d.total === 0 ? "zero" : ""}" style="height:${pct}%"></div></div>
        <span class="hbar-lbl mono">${escapeHtml(d.label)}</span>
      </div>`;
    }).join("");
  }

  let pollDiagBusy = false;
  async function pollDiag() {
    if (!invoke || pollDiagBusy) return;
    pollDiagBusy = true;
    try {
      const [d] = await Promise.all([
        invoke("get_diagnostics"),
        state.linux ? Promise.resolve() : refreshQuickState(),
      ]);
      const now = performance.now();
      if (state.prevTraffic) {
        const dt = (now - state.prevTraffic.t) / 1000;
        if (dt > 0.1 && d.rx_bytes >= state.prevTraffic.rx && d.tx_bytes >= state.prevTraffic.tx) {
          const drx = d.rx_bytes - state.prevTraffic.rx;
          const dtx = d.tx_bytes - state.prevTraffic.tx;
          state.rxSpeed = drx / dt;
          state.txSpeed = dtx / dt;
          recordDailyTraffic(drx, dtx);
        } else if (d.rx_bytes < state.prevTraffic.rx || d.tx_bytes < state.prevTraffic.tx) {
          state.rxSpeed = 0;
          state.txSpeed = 0;
        }
      }
      state.prevTraffic = { t: now, rx: d.rx_bytes, tx: d.tx_bytes };
      state.rxHist.push(state.rxSpeed);
      if (state.rxHist.length > 40) state.rxHist.shift();
      state.txHist.push(state.txSpeed);
      if (state.txHist.length > 40) state.txHist.shift();
      const restarts = d.sidecar_restarts || 0;
      if (!isPhaseActive(d.phase) || restarts < state.lastSidecarRestarts) {
        state.lastSidecarRestarts = restarts;
      }
      const triggerFailover = state.store.routing.auto_failover
        && isPhaseActive(d.phase)
        && restarts >= state.lastSidecarRestarts + 2
        && (state.store.nodes || []).length > 1
        && !state.busyPing;
      state.diag = d;
      if (state.linux) state.localCoreRunning = !!d.engine;
      state.env = {
        wintun_ready: !!d.wintun_ready,
        xray_ready: !!d.xray_ready,
        singbox_ready: !!state.env.singbox_ready,
        config_ready: !!d.config_ready,
      };
      if (triggerFailover) {
        state.lastSidecarRestarts = restarts;
        toast(isEn() ? "Node crashed repeatedly, switching to fastest backup…" : "检测到当前节点异常重启，正在自动切换至最快备用节点…", true);
        runNodeLatencyBatch("failover");
      }
    } catch {
      state.diag = null;
      state.rxSpeed = 0;
      state.txSpeed = 0;
      if (!state.linux) await refreshQuickState();
    } finally {
      state.diagLoaded = true;
      pollDiagBusy = false;
    }
    renderHome();
    if (state.page === "settings") renderSettings();
    if (state.page === "activity" && !state.actPaused) pollActivity(true);
  }

  async function pollActivity(background = false) {
    if (!invoke) return;
    const tab = state.actTab;
    try {
      const rows = await invoke(tab === "conns" ? "get_connections" : "get_logs");
      if (state.page !== "activity" || state.actTab !== tab) return;
      const list = $("activity-list");
      if (background && (
        state.actPaused || list.contains(document.activeElement)
        || $("act-subfilters").contains(document.activeElement) || list.querySelector("details[open]")
        || (tab === "conns" && state.selectedConnTargets.size > 0)
      )) return;
      if (tab === "conns") state.conns = rows;
      else state.logs = rows;
      renderActivity();
    } catch {}
  }

  async function bootstrap() {
    if (!invoke) { renderAll(); return; }
    try {
      const b = await invoke("get_bootstrap");
      state.linux = b.platform === "linux";
      state.appVersion = b.version || "1.6.1";
      document.documentElement.dataset.platform = state.linux ? "linux" : "windows";
      if (state.linux) {
        state.closeToTray = false;
        $("btn-close").title = isEn() ? "Quit Netd" : "退出 Netd";
      }
      state.env = b.env;
      state.store = b.store;
      if (b.store?.routing?.mcp_write_policy) {
        state.mcpState = { ...(state.mcpState || {}), policy: b.store.routing.mcp_write_policy };
      }
      if (b.store?.routing?.node_latencies) {
        Object.entries(b.store.routing.node_latencies).forEach(([id, ms]) => {
          if (typeof ms === "number" && state.latencies[id] == null) recordLatency(id, ms);
        });
      }
      state.autostart = b.settings.autostart;
      state.sysproxy = b.settings.sysproxy;
      state.localCoreRunning = !!b.local_core_running;
      state.gitProxy = b.settings.git_proxy;
      state.uwpText = b.uwp_text;
      state.webdav = b.webdav;
      state.lanIp = b.lan_ip;
      invoke("set_close_to_tray", { enabled: state.closeToTray }).catch(() => {});
      $("wd-url").value = state.webdav.url || "";
      $("wd-user").value = state.webdav.username || "";
      $("wd-pass").value = state.webdav.password || "";
      renderAll();
    } catch (e) { toast(String(e), true); }
  }

  function togglePreset(key) {
    const sets = {
      ai: ["domain:openai.com", "domain:chatgpt.com", "domain:anthropic.com", "domain:claude.ai", "domain:gemini.google.com"],
      dev: ["domain:github.com", "domain:githubusercontent.com", "domain:npmjs.org", "domain:crates.io", "domain:huggingface.co"],
      media: ["domain:youtube.com", "domain:googlevideo.com", "domain:netflix.com", "domain:spotify.com", "domain:disneyplus.com"],
      social: ["domain:t.me", "domain:telegram.org", "domain:x.com", "domain:twitter.com", "domain:discord.com"],
    };
    if (key === "game") {
      const gList = ["domain:steamcontent.com", "domain:steampowered.com", "domain:epicgames.com", "domain:battle.net"];
      const cur = [...(state.store.routing.direct_domains || [])];
      const hasAll = gList.every((d) => cur.includes(d));
      const next = hasAll ? cur.filter((x) => !gList.includes(x)) : Array.from(new Set([...cur, ...gList]));
      $("input-direct-domains").value = next.join(", ");
      doApplyRouting({ direct_domains: next });
      return;
    }
    const list = sets[key] || [];
    const cur = [...(state.store.routing.proxy_domains || [])];
    const hasAll = list.every((d) => cur.includes(d));
    const next = hasAll ? cur.filter((x) => !list.includes(x)) : Array.from(new Set([...cur, ...list]));
    $("input-proxy-domains").value = next.join(", ");
    doApplyRouting({ proxy_domains: next });
  }

  // Event wiring
  ["chrome-drag", "brand-drag", "nav-drag"].forEach((id) => {
    $(id).addEventListener("mousedown", (e) => { if (e.buttons === 1 && e.detail === 1 && invoke) invoke("win_drag"); });
    $(id).addEventListener("dblclick", () => invoke?.("win_toggle_maximize"));
  });
  $("btn-min").addEventListener("click", () => invoke?.("win_minimize"));
  $("btn-max").addEventListener("click", () => invoke?.("win_toggle_maximize"));
  $("btn-close").addEventListener("click", () => invoke?.(state.closeToTray ? "win_hide" : "win_quit"));

  const navTabs = Array.from($("nav-tabs").querySelectorAll(".nav-tab"));
  navTabs.forEach((t, idx) => {
    t.addEventListener("click", () => switchPage(t.dataset.page));
    t.addEventListener("keydown", (e) => {
      if (e.key !== "ArrowLeft" && e.key !== "ArrowRight") return;
      e.preventDefault();
      const nextIdx = (idx + (e.key === "ArrowRight" ? 1 : -1) + navTabs.length) % navTabs.length;
      const targetTab = navTabs[nextIdx];
      targetTab.focus();
      switchPage(targetTab.dataset.page);
    });
  });
  $("btn-cmd-open").addEventListener("click", openCmd);
  $("cmd-backdrop").addEventListener("click", (e) => { if (e.target === $("cmd-backdrop")) closeCmd(); });
  $("cmd-input").addEventListener("input", (e) => renderCmdList(e.target.value));
  $("cmd-input").addEventListener("keydown", (e) => {
    if (e.key === "ArrowDown" && cmdMatches.length) {
      e.preventDefault();
      cmdIndex = (cmdIndex + 1) % cmdMatches.length;
      highlightCmdSelection();
    } else if (e.key === "ArrowUp" && cmdMatches.length) {
      e.preventDefault();
      cmdIndex = (cmdIndex - 1 + cmdMatches.length) % cmdMatches.length;
      highlightCmdSelection();
    } else if (e.key === "Enter" && cmdMatches[cmdIndex]) {
      e.preventDefault();
      const fn = cmdMatches[cmdIndex].run;
      closeCmd();
      fn();
    } else if (e.key === "Escape") {
      e.preventDefault();
      closeCmd();
    }
  });

  function isEditableTarget(el) {
    if (!el) return false;
    const tag = (el.tagName || "").toUpperCase();
    return tag === "INPUT" || tag === "TEXTAREA" || tag === "SELECT" || el.isContentEditable;
  }

  window.addEventListener("keydown", (e) => {
    if (e.altKey) return;
    const mod = e.ctrlKey || e.metaKey;
    const keyLower = (e.key || "").toLowerCase();

    if (mod && !e.shiftKey && keyLower === "k") {
      e.preventDefault();
      if ($("cmd-backdrop")?.classList.contains("hidden")) openCmd();
      else closeCmd();
      return;
    }
    if (e.key === "Escape" && !$("import-preview")?.open) {
      if (anyModalOpen()) {
        e.preventDefault();
        closeCmd();
        closeSubModal();
        closeNodeEditor();
        closeShortcutsModal();
        return;
      }
      const openMenu = document.querySelector("details.row-actions[open]");
      if (openMenu) {
        e.preventDefault();
        openMenu.open = false;
        openMenu.querySelector("summary")?.focus();
        return;
      }
      const activeEl = document.activeElement;
      if (activeEl && ["settings-search", "node-search", "act-search"].includes(activeEl.id) && activeEl.value) {
        e.preventDefault();
        activeEl.value = "";
        activeEl.dispatchEvent(new Event("input", { bubbles: true }));
        return;
      }
      return;
    }

    const shortcutsOpen = !$("shortcuts-modal-backdrop")?.classList.contains("hidden");
    if ((mod && !e.shiftKey && e.key === "/") || (!isEditableTarget(e.target) && !mod && e.key === "?")) {
      if (!anyModalOpen() || shortcutsOpen) {
        e.preventDefault();
        if (shortcutsOpen) closeShortcutsModal();
        else openShortcutsModal();
      }
      return;
    }

    if (mod && !e.shiftKey && keyLower === "f" && !anyModalOpen()) {
      e.preventDefault();
      if (state.page === "activity") {
        $("act-search")?.focus();
      } else if (state.page === "rules") {
        $("input-route-test")?.focus();
      } else if (state.page === "settings") {
        $("settings-search")?.focus();
      } else {
        if (state.page !== "nodes") switchPage("nodes");
        $("node-search")?.focus();
      }
      return;
    }

    if (anyModalOpen() || isEditableTarget(e.target)) return;
    if (mod && e.shiftKey && keyLower === "c") { e.preventDefault(); doTogglePower(); }
    else if (mod && e.key === "1") { e.preventDefault(); switchPage("home"); }
    else if (mod && e.key === "2") { e.preventDefault(); switchPage("nodes"); }
    else if (mod && e.key === "3") { e.preventDefault(); switchPage("rules"); }
    else if (mod && e.key === "4") { e.preventDefault(); switchPage("activity"); }
    else if (mod && e.key === "5") { e.preventDefault(); switchPage("settings"); }
    else if (mod && !e.shiftKey && keyLower === "r") { e.preventDefault(); pollDiag(); toast(isEn() ? "Telemetry refreshed" : "已刷新实时状态"); }
  });

  $("hero-power-switch").addEventListener("click", doTogglePower);
  $("hero-node-pill")?.addEventListener("click", () => switchPage("nodes"));
  function openNetworkRecovery() {
    switchPage("settings");
    switchSettingsTab("maint");
    $("btn-recover").focus();
  }

  $("hero-fault-maint").addEventListener("click", () => {
    if (String(state.diag?.phase).toLowerCase() === "restoring") {
      openNetworkRecovery();
    } else {
      switchPage("settings");
      switchSettingsTab("maint");
      $("btn-support").focus();
    }
  });
  $("home-exit-text")?.addEventListener("click", async () => {
    const ip = state.exitProbe?.reachable ? state.exitProbe.exit_ip : null;
    if (!ip) return;
    try {
      await navigator.clipboard.writeText(ip);
      toast(isEn() ? `Copied exit IP: ${ip}` : `已复制出口 IP：${ip}`);
    } catch (err) { toast(String(err), true); }
  });
  $("btn-probe-exit").addEventListener("click", doProbeExit);
  $("btn-speed-test").addEventListener("click", doSpeedTest);
  $("btn-goto-nodes").addEventListener("click", () => switchPage("nodes"));
  $("btn-act-switch-tun")?.addEventListener("click", () => doSetTakeover("tun"));
  $("btn-home-fastest")?.addEventListener("click", () => runNodeLatencyBatch("switch"));
  $("btn-home-ping")?.addEventListener("click", () => runNodeLatencyBatch("measure"));
  $("sw-home-dns")?.addEventListener("click", () => doApplyRouting({ strict_dns: !state.store.routing.strict_dns }));
  $("sw-home-lock")?.addEventListener("click", () => doApplyRouting({ exit_lock: !state.store.routing.exit_lock }));
  $("home-rmode-seg")?.querySelectorAll("[data-rmode]").forEach((b) => {
    b.addEventListener("click", () => {
      const m = b.dataset.rmode;
      doApplyRouting({ routing_mode: m, bypass_cn: m === "rule" });
    });
  });
  $("home-strategy-seg")?.querySelectorAll(".mseg-btn").forEach((b) => {
    b.addEventListener("click", async () => {
      const strat = b.dataset.strat;
      if (strat === "fastest") {
        await doSaveRouting({ node_strategy: "fastest", auto_failover: true });
        runNodeLatencyBatch("switch");
      } else if (strat === "failover") {
        await doSaveRouting({ node_strategy: "failover", auto_failover: true }, isEn() ? "Strategy: Auto Failover" : "已切换策略：异常自动切备用");
      } else {
        await doSaveRouting({ node_strategy: "fixed", auto_failover: false }, isEn() ? "Strategy: Fixed Node" : "已切换策略：固定当前节点");
      }
    });
  });
  $("home-route-node").addEventListener("click", () => {
    state.regionFilter = "all";
    switchPage("nodes");
  });
  $("home-route-groups").addEventListener("click", () => switchPage("rules"));
  $("route-mode")?.querySelectorAll("[data-rmode]").forEach((button) => {
    button.addEventListener("click", () => {
      const mode = button.dataset.rmode;
      doApplyRouting({ routing_mode: mode, bypass_cn: mode === "rule" });
    });
  });
  $("home-takeover-seg")?.querySelectorAll("[data-take]").forEach((b) => {
    b.addEventListener("click", () => {
      const target = b.dataset.take;
      const engaged = isPhaseActive(state.diag?.phase) || !!state.sysproxy?.journal_active || !!state.localCoreRunning;
      if (engaged) {
        doSetTakeover(target);
      } else {
        const msg = target === "sysproxy"
          ? (isEn() ? "Mode set: System Proxy (flip switch to start)" : "已设为系统代理模式（拨动开关生效）")
          : target === "port"
            ? (isEn() ? "Mode set: Local Port (flip switch to start)" : "已设为仅本地端口模式（拨动开关生效）")
            : (isEn() ? "Mode set: TUN NIC (flip switch to start)" : "已设为 TUN 网卡模式（拨动开关生效）");
        doSaveRouting({ takeover_mode: target }, msg);
      }
    });
  });
  window.__TAURI__?.event?.listen?.("netd://sync", () => { bootstrap().then(pollDiag); });
  window.__TAURI__?.event?.listen?.("netd://open-settings", () => { switchPage("settings"); });
  window.__TAURI__?.event?.listen?.("netd://open-recovery", openNetworkRecovery);
  window.__TAURI__?.event?.listen?.("netd://takeover-result", ({ payload: [mode, message] }) => {
    state.takeoverError = message ? { mode, nodeId: state.store.active_id, message } : null;
    if (message) switchPage("home");
    renderHome();
  });

  const bindEnter = (inputId, handler) => {
    $(inputId)?.addEventListener("keydown", (e) => {
      if (e.key === "Enter") { e.preventDefault(); handler(); }
    });
  };
  async function withButtonBusy(btn, busyLabel, fn) {
    if (!btn || btn.disabled) return;
    const orig = btn.textContent;
    btn.disabled = true;
    if (busyLabel) btn.textContent = busyLabel;
    try { await fn(); }
    finally { btn.disabled = false; btn.textContent = orig; }
  }

  $("node-search").addEventListener("input", renderNodes);
  $("btn-nodes-fastest").addEventListener("click", () => runNodeLatencyBatch("switch"));
  $("btn-nodes-ping").addEventListener("click", () => runNodeLatencyBatch("measure"));
  $("btn-toggle-import").addEventListener("click", () => $("import-drawer").classList.toggle("hidden"));
  $("btn-paste-import").addEventListener("click", doPasteImport);
  const doFetchUrl = async () => {
    const url = $("input-sub-url").value.trim();
    if (url && await importWithPreview(url, true)) $("input-sub-url").value = "";
  };
  const doImportText = async () => {
    const text = $("input-sub-text").value.trim();
    if (text && await importWithPreview(text, false)) $("input-sub-text").value = "";
  };
  $("btn-fetch-url").addEventListener("click", doFetchUrl);
  $("btn-import-text").addEventListener("click", doImportText);
  bindEnter("input-sub-url", doFetchUrl);
  bindEnter("input-sub-text", doImportText);

  $("btn-clear-nodes").addEventListener("click", async () => {
    if (!state.confirmClear) {
      state.confirmClear = true;
      $("btn-clear-nodes").textContent = isEn() ? "Confirm Clear?" : "确认清空?";
      setTimeout(() => { state.confirmClear = false; $("btn-clear-nodes").textContent = tr("nodes.btn_clear", "清空节点"); }, 4000);
      return;
    }
    state.confirmClear = false;
    $("btn-clear-nodes").textContent = tr("nodes.btn_clear", "清空节点");
    try { state.store = await invoke("clear_nodes"); toast(isEn() ? "All nodes cleared" : "已清空全部节点"); renderAll(); } catch (e) { toast(String(e), true); }
  });
  $("btn-refresh-subs").addEventListener("click", () => withButtonBusy($("btn-refresh-subs"), isEn() ? "Refreshing…" : "刷新中…", async () => {
    toast(isEn() ? "Refreshing subscriptions…" : "正在刷新订阅…");
    try { state.store = await invoke("refresh_subs"); toast(isEn() ? "Subscriptions refreshed" : "订阅刷新完成"); renderAll(); } catch (e) { toast(String(e), true); }
  }));

  $("tab-conns").addEventListener("click", () => { state.actTab = "conns"; $("tab-conns").classList.add("active"); $("tab-logs").classList.remove("active"); pollActivity(); });
  $("tab-logs").addEventListener("click", () => { state.actTab = "logs"; $("tab-logs").classList.add("active"); $("tab-conns").classList.remove("active"); pollActivity(); });
  $("act-search").addEventListener("input", renderActivity);
  $("btn-pause-act")?.addEventListener("click", () => {
    state.actPaused = !state.actPaused;
    if (!state.actPaused) pollActivity();
    else renderActivity();
  });
  $("btn-only-active").addEventListener("click", () => { state.onlyActiveConns = !state.onlyActiveConns; localStorage.setItem("netd.onlyActiveConns", state.onlyActiveConns ? "1" : "0"); renderActivity(); });
  $("act-sort")?.addEventListener("change", () => {
    state.actSort = $("act-sort").value || "recent";
    try { localStorage.setItem("netd.actSort", state.actSort); } catch {}
    renderActivity();
  });
  async function applyBatchConnRule(action) {
    const targets = Array.from(state.selectedConnTargets || []);
    if (!targets.length) return;
    await quickRouteHosts(targets, action);
    state.selectedConnTargets.clear();
    renderActivity();
  }
  $("btn-batch-proxy")?.addEventListener("click", () => applyBatchConnRule("proxy"));
  $("btn-batch-direct")?.addEventListener("click", () => applyBatchConnRule("direct"));
  $("btn-batch-block")?.addEventListener("click", () => applyBatchConnRule("block"));
  $("btn-batch-clear")?.addEventListener("click", () => {
    state.selectedConnTargets.clear();
    renderActivity();
  });
  $("btn-kill-all-conns")?.addEventListener("click", async () => {
    try {
      const n = await invoke("kill_connections", { id: null });
      toast(n > 0 ? (isEn() ? `Closed ${n} active connections` : `已断开 ${n} 条活跃连接`) : (isEn() ? "No active connections to close" : "当前无活跃连接需要断开"));
      state.conns = await invoke("get_connections");
      renderActivity();
    } catch (err) { toast(String(err), true); }
  });

  function applySettingsFilter() {
    const input = $("settings-search");
    const q = (state.settingsFilter || "").trim().toLowerCase();
    if (input && document.activeElement !== input && input.value !== state.settingsFilter) {
      input.value = state.settingsFilter;
    }
    $("btn-settings-search-clear")?.classList.toggle("hidden", !q);
    const panels = Array.from(document.querySelectorAll("#page-settings .stab-panel"));
    const adv = document.querySelector("#page-settings details.advanced-settings");
    if (!q) {
      panels.forEach((p) => {
        p.style.display = "";
        p.classList.toggle("active", p.id === `stab-${state.sTab}`);
        p.querySelectorAll(".settings-card").forEach((c) => { c.style.display = ""; });
      });
      if (adv && adv.dataset.filterOpened === "1") {
        adv.open = false;
        delete adv.dataset.filterOpened;
      }
      $("settings-search-empty")?.classList.add("hidden");
      return;
    }
    let totalMatched = 0;
    panels.forEach((p) => {
      let panelCount = 0;
      p.querySelectorAll(".settings-card").forEach((card) => {
        const hay = `${card.dataset.keywords || ""} ${card.textContent || ""}`.toLowerCase();
        const hit = hay.includes(q);
        card.style.display = hit ? "" : "none";
        if (hit) {
          panelCount += 1;
          totalMatched += 1;
          if (card === adv && !adv.open) {
            adv.open = true;
            adv.dataset.filterOpened = "1";
          }
        }
      });
      p.classList.toggle("active", panelCount > 0);
      p.style.display = panelCount > 0 ? "flex" : "none";
    });
    $("settings-search-empty")?.classList.toggle("hidden", totalMatched > 0);
  }

  function renderMcpPanel() {
    const pol = state.mcpState?.policy || state.store?.routing?.mcp_write_policy || "deny";
    $("mcp-policy-seg")?.querySelectorAll("[data-mcp-pol]").forEach((b) => {
      b.classList.toggle("active", b.dataset.mcpPol === pol);
    });
    const en = isEn();
    const pendingBox = $("mcp-pending-list");
    if (pendingBox) {
      const pending = Array.isArray(state.mcpState?.pending_approvals) ? state.mcpState.pending_approvals : [];
      if (!pending.length) {
        pendingBox.innerHTML = `<div class="hw-desc">${en ? "No pending agent write requests" : "当前暂无待审批的 Agent 写请求"}</div>`;
      } else {
        const now = Math.floor(Date.now() / 1000);
        pendingBox.innerHTML = pending.map((t) => {
          const rem = typeof t.expires_at_secs === "number" ? Math.max(0, t.expires_at_secs - now) : 0;
          const ttlTxt = rem > 0 ? `${rem}s` : (en ? "active" : "待处理");
          return `<div class="mcp-pending-item">
            <div class="mcp-pending-meta">
              <div><strong class="mono">${escapeHtml(t.tool)}</strong> <span class="conn-proc mono">${escapeHtml(t.id)}</span> <span class="hw-desc mono">${escapeHtml(ttlTxt)}</span></div>
              <div class="hw-desc">${escapeHtml(t.summary || "")}</div>
            </div>
            <div class="pill-group">
              <button type="button" class="btn-jade sm" data-mcp-approve="${escapeHtml(t.id)}">${en ? "Approve" : "批准"}</button>
              <button type="button" class="btn-danger sm" data-mcp-deny="${escapeHtml(t.id)}">${en ? "Deny" : "拒绝"}</button>
            </div>
          </div>`;
        }).join("");
        pendingBox.querySelectorAll("[data-mcp-approve]").forEach((b) => b.addEventListener("click", async () => {
          try {
            state.mcpState = await invoke("decide_mcp_approval", { id: b.dataset.mcpApprove, approve: true });
            renderMcpPanel();
            toast(isEn() ? "MCP write request approved" : "已批准 MCP 写请求");
          } catch (e) { toast(String(e), true); }
        }));
        pendingBox.querySelectorAll("[data-mcp-deny]").forEach((b) => b.addEventListener("click", async () => {
          try {
            state.mcpState = await invoke("decide_mcp_approval", { id: b.dataset.mcpDeny, approve: false });
            renderMcpPanel();
            toast(isEn() ? "MCP write request denied" : "已拒绝 MCP 写请求");
          } catch (e) { toast(String(e), true); }
        }));
      }
    }

    const auditBox = $("mcp-audit-list");
    if (auditBox) {
      const entries = Array.isArray(state.mcpState?.recent_audit) ? state.mcpState.recent_audit : [];
      if (!entries.length) {
        auditBox.innerHTML = `<div class="hw-desc">${en ? "No MCP audit entries recorded yet" : "暂无 MCP 操作审计记录"}</div>`;
      } else {
        auditBox.innerHTML = entries.slice(0, 8).map((entry) => {
          const ts = entry.timestamp_secs ? new Date(entry.timestamp_secs * 1000).toTimeString().slice(0, 8) : "--:--:--";
          const out = String(entry.outcome || "");
          const cls = out.includes("ALLOW") || out.includes("APPROVED")
            ? "tag-proxy"
            : out.includes("DENI") || out.includes("ERR")
              ? "chip-warn"
              : "tag-direct";
          return `<div class="mcp-audit-row">
            <span class="log-ts mono">${escapeHtml(ts)}</span>
            <span class="${cls} mono">${escapeHtml(out)}</span>
            <strong class="mono">${escapeHtml(entry.tool || "")}</strong>
            <span class="mcp-audit-detail mono">${escapeHtml(entry.detail || "")}</span>
          </div>`;
        }).join("");
      }
    }
  }

  async function refreshMcpState() {
    if (!invoke) return;
    try {
      const res = await invoke("get_mcp_state");
      if (res) {
        state.mcpState = res;
        if (state.store?.routing && res.policy) {
          state.store.routing.mcp_write_policy = res.policy;
        }
        renderMcpPanel();
      }
    } catch {}
  }

  $("settings-tabs").querySelectorAll("[data-stab]").forEach((b) => b.addEventListener("click", () => {
    if (state.settingsFilter) {
      state.settingsFilter = "";
      if ($("settings-search")) $("settings-search").value = "";
    }
    switchSettingsTab(b.dataset.stab);
  }));
  $("settings-search")?.addEventListener("input", () => {
    state.settingsFilter = $("settings-search").value || "";
    applySettingsFilter();
  });
  $("btn-settings-search-clear")?.addEventListener("click", () => {
    state.settingsFilter = "";
    if ($("settings-search")) {
      $("settings-search").value = "";
      $("settings-search").focus();
    }
    applySettingsFilter();
  });
  $("mcp-policy-seg")?.querySelectorAll("[data-mcp-pol]").forEach((b) => b.addEventListener("click", async () => {
    const policy = b.dataset.mcpPol;
    try {
      state.mcpState = await invoke("set_mcp_policy", { policy });
      if (state.store?.routing && state.mcpState?.policy) {
        state.store.routing.mcp_write_policy = state.mcpState.policy;
      }
      renderMcpPanel();
      toast(isEn() ? `MCP write policy set to ${policy}` : `MCP 写权限已设为：${policy}`);
    } catch (e) { toast(String(e), true); }
  }));
  $("btn-mcp-refresh")?.addEventListener("click", refreshMcpState);
  $("btn-open-shortcuts")?.addEventListener("click", openShortcutsModal);
  $("btn-shortcuts-close")?.addEventListener("click", closeShortcutsModal);
  $("shortcuts-modal-backdrop")?.addEventListener("click", (e) => {
    if (e.target === $("shortcuts-modal-backdrop")) closeShortcutsModal();
  });

  $("sw-autostart").addEventListener("click", async () => {
    try { state.autostart = await invoke("set_autostart", { on: !state.autostart }); toast(state.autostart ? (isEn() ? "Launch at login enabled" : "已开启开机静默自启") : (isEn() ? "Launch at login disabled" : "已关闭开机自启")); renderSettings(); } catch (e) { toast(String(e), true); }
  });
  $("sw-autoconnect").addEventListener("click", () => doSaveRouting({ auto_connect: !state.store.routing.auto_connect }, isEn() ? "Auto-connect updated" : "已更新启动自动连接"));
  $("sw-failover").addEventListener("click", () => doSaveRouting({ auto_failover: !state.store.routing.auto_failover }, isEn() ? "Failover setting updated" : "已更新后台自动测速与故障切换"));
  $("failover-interval-seg")?.querySelectorAll("[data-fint]").forEach((b) => b.addEventListener("click", () => doSaveRouting({ failover_interval_secs: Number(b.dataset.fint) }, isEn() ? "Probe interval updated" : "已更新自动巡检间隔")));
  $("btn-theme-light").addEventListener("click", () => doSaveRouting({ theme: "light" }));
  $("btn-theme-dark").addEventListener("click", () => doSaveRouting({ theme: "dark" }));
  $("btn-theme-system")?.addEventListener("click", () => doSaveRouting({ theme: "system" }));
  $("sw-set-dns").addEventListener("click", () => doApplyRouting({ strict_dns: !state.store.routing.strict_dns }));
  $("sw-set-lock").addEventListener("click", () => doApplyRouting({ exit_lock: !state.store.routing.exit_lock }));
  $("sw-set-lan").addEventListener("click", () => doApplyRouting({ auto_bypass_lan: !state.store.routing.auto_bypass_lan }));
  $("sw-fake-ip")?.addEventListener("click", () => doApplyRouting({ fake_ip: !state.store.routing.fake_ip }));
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

  $("sw-allow-lan").addEventListener("click", () => {
    const r = state.store.routing || {};
    const nextAllow = !r.allow_lan;
    const patch = { allow_lan: nextAllow };
    if (nextAllow && !String(r.lan_auth_pass || "").trim()) {
      patch.lan_auth_user = String(r.lan_auth_user || "").trim() || "netd";
      patch.lan_auth_pass = generateLanPassword();
    }
    doApplyRouting(patch);
  });
  $("btn-lan-auth-gen")?.addEventListener("click", () => {
    if ($("lan-auth-user") && !$("lan-auth-user").value.trim()) $("lan-auth-user").value = "netd";
    if ($("lan-auth-pass")) $("lan-auth-pass").value = generateLanPassword();
  });
  $("btn-lan-auth-apply")?.addEventListener("click", () => {
    const user = ($("lan-auth-user")?.value || "").trim();
    const pass = ($("lan-auth-pass")?.value || "").trim();
    if (!user || !pass) {
      toast(isEn() ? "Enter both LAN username and password" : "请填写完整的局域网用户名与密码", true);
      return;
    }
    doApplyRouting({ lan_auth_user: user, lan_auth_pass: pass });
  });
  $("dns-seg").querySelectorAll("[data-dns]").forEach((b) => b.addEventListener("click", () => doApplyRouting({ dns_server: b.dataset.dns })));
  const applyCustomDns = () => {
    const val = ($("dns-custom-input")?.value || "").trim();
    if (!val) { toast(isEn() ? "Enter an IP or https:// / tls:// / quic:// DNS address" : "请输入 IP 地址或 https:// / tls:// / quic:// DNS 地址", true); return; }
    doApplyRouting({ dns_server: val });
  };
  $("btn-dns-custom-apply")?.addEventListener("click", applyCustomDns);
  bindEnter("dns-custom-input", applyCustomDns);

  $("sub-refresh-seg").querySelectorAll("[data-hours]").forEach((b) => b.addEventListener("click", () => doSaveRouting({ sub_auto_update_hours: Number(b.dataset.hours) }, isEn() ? "Refresh interval updated" : "已更新订阅自动刷新周期")));
  $("btn-gen-health").addEventListener("click", doHealthCheck);
  $("btn-maint-health").addEventListener("click", doHealthCheck);
  $("btn-maint-setup").addEventListener("click", () => doSetupAll(false));
  $("btn-install-singbox")?.addEventListener("click", () => doInstallSingbox(null));
  $("btn-toggle-sb-local")?.addEventListener("click", () => {
    $("singbox-local-row")?.classList.toggle("hidden");
    $("input-singbox-path")?.focus();
  });
  const importSingboxLocal = () => {
    const p = $("input-singbox-path")?.value.trim();
    if (!p) { toast(isEn() ? "Enter local path to sing-box.exe" : "请先输入 sing-box.exe 的本地路径", true); return; }
    doInstallSingbox(p);
  };
  $("btn-import-singbox")?.addEventListener("click", importSingboxLocal);
  bindEnter("input-singbox-path", importSingboxLocal);

  $("btn-update-geodata")?.addEventListener("click", () => withButtonBusy($("btn-update-geodata"), isEn() ? "Updating…" : "正在更新…", async () => {
    try {
      const msg = await invoke("update_geodata");
      toast(msg);
    } catch (e) { toast(String(e), true); }
  }));

  $("input-sysproxy")?.addEventListener("input", updateDevCmdPreview);
  $("btn-sp-on").addEventListener("click", () => doSetTakeover("sysproxy"));
  $("btn-sp-off").addEventListener("click", () => doSetTakeover("off"));
  $("btn-uwp").addEventListener("click", async () => { try { state.uwpText = await invoke("exempt_uwp"); toast(isEn() ? "UWP loopback exemptions updated" : "UWP 回环豁免已更新"); renderSettings(); } catch (e) { toast(String(e), true); } });
  $("preset-ai").addEventListener("click", () => togglePreset("ai"));
  $("preset-dev").addEventListener("click", () => togglePreset("dev"));
  $("preset-media").addEventListener("click", () => togglePreset("media"));
  $("btn-save-domains").addEventListener("click", () => {
    const parse = (s) => s.split(/[\s,]+/).map((x) => x.trim()).filter(Boolean);
    doApplyRouting({
      direct_domains: parse($("input-direct-domains").value),
      proxy_domains: parse($("input-proxy-domains").value),
      block_domains: parse($("input-block-domains").value),
      direct_ips: parse($("input-direct-ips").value),
      proxy_ips: parse($("input-proxy-ips").value),
      block_ips: parse($("input-block-ips")?.value || ""),
      bypass_cidrs: parse($("input-bypass-cidrs")?.value || ""),
    });
  });

  function deriveSocksAddr(httpAddr) {
    const m = /^(.+):(\d+)$/.exec(httpAddr);
    if (!m) return "127.0.0.1:10808";
    const port = Number(m[2]);
    return `${m[1]}:${port === 10809 ? 10808 : (port > 1 ? port - 1 : 10808)}`;
  }
  const copyShell = async (label, txt) => { try { await navigator.clipboard.writeText(txt); toast(isEn() ? `Copied ${label} command` : `已复制 ${label} 代理命令`); } catch (e) { toast(String(e), true); } };
  $("btn-copy-ps").addEventListener("click", () => { const a = $("input-sysproxy").value.trim() || "127.0.0.1:10809"; const s = deriveSocksAddr(a); copyShell("PowerShell", `$env:HTTP_PROXY="http://${a}"; $env:HTTPS_PROXY="http://${a}"; $env:ALL_PROXY="socks5h://${s}"`); });
  $("btn-copy-cmd").addEventListener("click", () => { const a = $("input-sysproxy").value.trim() || "127.0.0.1:10809"; const s = deriveSocksAddr(a); copyShell("CMD", `set HTTP_PROXY=http://${a} && set HTTPS_PROXY=http://${a} && set ALL_PROXY=socks5h://${s}`); });
  $("btn-copy-bash").addEventListener("click", () => { const a = $("input-sysproxy").value.trim() || "127.0.0.1:10809"; const s = deriveSocksAddr(a); copyShell("Bash", `export HTTP_PROXY="http://${a}" HTTPS_PROXY="http://${a}" ALL_PROXY="socks5h://${s}"`); });
  $("btn-git-on").addEventListener("click", async () => { try { const a = $("input-sysproxy").value.trim() || "127.0.0.1:10809"; state.gitProxy = await invoke("set_git_proxy", { url: `http://${a}` }); toast(isEn() ? "Git global proxy enabled" : "已启用 Git 全局代理"); renderSettings(); } catch (e) { toast(String(e), true); } });
  $("btn-git-off").addEventListener("click", async () => { try { state.gitProxy = await invoke("set_git_proxy", { url: null }); toast(isEn() ? "Git global proxy cleared" : "已清除 Git 全局代理"); renderSettings(); } catch (e) { toast(String(e), true); } });

  const getWd = () => ({ url: $("wd-url").value.trim(), username: $("wd-user").value.trim(), password: $("wd-pass").value });
  $("btn-wd-up").addEventListener("click", () => withButtonBusy($("btn-wd-up"), isEn() ? "Uploading…" : "上传中…", async () => {
    toast(isEn() ? "Uploading to WebDAV…" : "正在上传到 WebDAV…");
    try { const u = await invoke("webdav_upload", { cfg: getWd() }); toast(isEn() ? `Synced: ${u}` : `同步成功：${u}`); } catch (e) { toast(String(e), true); }
  }));
  $("btn-wd-down").addEventListener("click", () => withButtonBusy($("btn-wd-down"), isEn() ? "Restoring…" : "恢复中…", async () => {
    toast(isEn() ? "Restoring from WebDAV…" : "正在从 WebDAV 恢复…");
    try { state.store = await invoke("webdav_download", { cfg: getWd() }); toast(isEn() ? "Restored from cloud" : "已从云端恢复配置"); renderAll(); } catch (e) { toast(String(e), true); }
  }));

  $("btn-backup").addEventListener("click", () => withButtonBusy($("btn-backup"), null, async () => {
    try { toast(`${isEn() ? "Backed up to " : "已备份至 "}${await invoke("backup_profiles")}`); } catch (e) { toast(String(e), true); }
  }));
  $("btn-restore").addEventListener("click", () => withButtonBusy($("btn-restore"), null, async () => {
    try { state.store = await invoke("restore_backup"); toast(isEn() ? "Backup restored" : "已从备份恢复"); renderAll(); } catch (e) { toast(String(e), true); }
  }));
  $("btn-open-dir").addEventListener("click", () => invoke?.("open_data_dir").catch((e) => toast(String(e), true)));
  function renderUpdateUI() {
    const info = state.updateInfo;
    const avail = !!(info && info.update_available);
    $("btn-top-update").classList.toggle("hidden", !avail);
    $("upd-banner").classList.toggle("hidden", !avail);
    if (avail) {
      $("btn-top-update").textContent = `${isEn() ? "Update" : "更新"} v${info.latest_version}`;
      const sizeTxt = info.installer_size ? `（${(info.installer_size / 1048576).toFixed(1)} MB）` : "";
      $("upd-title").textContent = isEn() ? `New version v${info.latest_version}${sizeTxt}` : `发现新版本 v${info.latest_version}${sizeTxt}`;
      $("upd-desc").textContent = isEn()
        ? `Current v${info.current_version} · Click to download, verify SHA-256, and upgrade`
        : `当前版本 v${info.current_version} · 点击右侧按钮在应用内下载、校验 SHA-256 并自动覆盖升级`;
    }
  }

  async function doCheckUpdates(silent = false) {
    if (!invoke) return;
    if (!silent) toast(isEn() ? "Checking for updates…" : "正在检查最新版本…");
    try {
      const info = await invoke("check_updates");
      state.updateInfo = info;
      renderUpdateUI();
      if (!silent) {
        if (info.update_available) toast(isEn() ? `Update v${info.latest_version} available` : `发现新版本 v${info.latest_version}，可点击「立即下载并更新」`);
        else toast(isEn() ? `Already up to date (v${info.current_version})` : `当前已是最新版本 v${info.current_version}`);
      }
    } catch (e) {
      if (!silent) toast(String(e), true);
    }
  }

  async function doInstallUpdate() {
    const info = state.updateInfo;
    if (!info || !info.update_available || state.busyUpdate) return;
    if (!info.installer_url || !info.installer_name) {
      invoke("open_release_url", { url: info.release_url });
      return;
    }
    state.busyUpdate = true;
    $("btn-install-upd").disabled = true;
    $("btn-install-upd").textContent = isEn() ? "Downloading & Verifying…" : "正在下载并校验…";
    toast(isEn() ? `Downloading v${info.latest_version} installer…` : `正在应用内下载 v${info.latest_version} 安装包…`);
    try {
      const msg = await invoke("download_and_install_update", {
        installerUrl: info.installer_url,
        sha256sumsUrl: info.sha256sums_url || null,
        filename: info.installer_name,
      });
      toast(msg);
    } catch (e) {
      toast(String(e), true);
    } finally {
      state.busyUpdate = false;
      $("btn-install-upd").disabled = false;
      $("btn-install-upd").textContent = tr("set.btn_install_upd", "立即下载并更新");
    }
  }

  $("btn-top-update").addEventListener("click", () => {
    switchPage("settings");
    switchSettingsTab("maint");
  });
  $("btn-check-upd").addEventListener("click", () => doCheckUpdates(false));
  $("btn-install-upd").addEventListener("click", doInstallUpdate);
  setTimeout(() => { if (!state.linux) doCheckUpdates(true); }, 5000);
  function renderSupportBundleResult() {
    const box = $("support-bundle-result");
    if (!box) return;
    const bundle = state.supportBundle;
    if (!bundle || !bundle.path) {
      box.classList.add("hidden");
      return;
    }
    const en = isEn();
    const sizeTxt = typeof bundle.size_bytes === "number" ? fmtBytes(bundle.size_bytes) : "";
    const secs = Array.isArray(bundle.included_sections) ? bundle.included_sections : [];
    const metaParts = [];
    if (sizeTxt) metaParts.push(sizeTxt);
    if (secs.length) metaParts.push(en ? `${secs.length} sections: ${secs.join(", ")}` : `含 ${secs.length} 项：${secs.join(", ")}`);
    $("support-bundle-badge").classList.toggle("hidden", bundle.redacted === false);
    $("support-bundle-meta").textContent = metaParts.join(" · ");
    $("support-bundle-path").textContent = bundle.path;
    box.classList.remove("hidden");
  }

  $("btn-support").addEventListener("click", () => withButtonBusy($("btn-support"), isEn() ? "Exporting…" : "导出中…", async () => {
    try {
      const res = await invoke("export_support_bundle");
      const bundle = typeof res === "string"
        ? { path: res, redacted: true, included_sections: [] }
        : (res || {});
      state.supportBundle = bundle;
      renderSupportBundleResult();
      toast(`${isEn() ? "Support bundle exported: " : "诊断包已导出："}${bundle.path || ""}`);
    } catch (e) { toast(String(e), true); }
  }));
  $("btn-support-copy")?.addEventListener("click", async () => {
    const path = state.supportBundle?.path || $("support-bundle-path")?.textContent?.trim();
    if (!path) return;
    try {
      await navigator.clipboard.writeText(path);
      toast(isEn() ? "Support bundle path copied" : "已复制诊断包路径");
    } catch (e) { toast(String(e), true); }
  });
  $("btn-support-open")?.addEventListener("click", async () => {
    try {
      await invoke("open_data_dir", { sidecars: false });
    } catch (e) { toast(String(e), true); }
  });
  $("btn-recover").addEventListener("click", async () => {
    if (!state.confirmRecover) {
      state.confirmRecover = true;
      $("btn-recover").textContent = isEn() ? "Confirm TUN recovery?" : "确认恢复 TUN？";
      setTimeout(() => { state.confirmRecover = false; $("btn-recover").textContent = tr("set.maint_recover_btn", "恢复 TUN 网络"); }, 4500);
      return;
    }
    state.confirmRecover = false;
    await withButtonBusy($("btn-recover"), isEn() ? "Recovering…" : "恢复中…", async () => {
      try {
        await invoke("recover_network");
        await refreshQuickState();
        await pollDiag();
        toast(isEn() ? "Network routes & firewall restored" : "已完成网络状态恢复");
      } catch (e) { toast(String(e), true); }
    });
    $("btn-recover").textContent = tr("set.maint_recover_btn", "恢复 TUN 网络");
  });

  // Drag-and-drop Clash YAML / subscription text file directly onto window
  document.addEventListener("dragover", (e) => { e.preventDefault(); });
  document.addEventListener("drop", async (e) => {
    e.preventDefault();
    const file = e.dataTransfer?.files?.item(0);
    if (!file || !invoke) return;
    try {
      const content = await file.text();
      if (!content.trim()) return;
      if (await importWithPreview(content, false)) switchPage("nodes");
    } catch (err) { toast(String(err), true); }
  });


  function formatImportToast(out) {
    const en = isEn();
    const grp = out.imported_groups
      ? (en ? `, ${out.imported_groups} route groups` : `、${out.imported_groups} 个策略组`)
      : "";
    const base = en
      ? `Imported ${out.imported_count} nodes${grp} (${out.store.nodes.length} total)`
      : `导入 ${out.imported_count} 个节点${grp}（共 ${out.store.nodes.length} 个）`;
    if (out.skipped_protocols && out.skipped_protocols.length) {
      return `${base} · ${en ? "Skipped unsupported: " : "跳过暂不支持协议："}${out.skipped_protocols.join(", ")}`;
    }
    return base;
  }

  function openSubModal() {
    state.lastModalTrigger = document.activeElement;
    renderSubModalList();
    $("sub-modal-backdrop").classList.remove("hidden");
    setTimeout(() => $("btn-sub-modal-close")?.focus(), 20);
  }
  function closeSubModal() {
    if ($("sub-modal-backdrop").classList.contains("hidden")) return;
    $("sub-modal-backdrop").classList.add("hidden");
    restoreModalFocus();
  }

  function renderSubModalList() {
    const subs = state.store.subscriptions || [];
    const box = $("sub-modal-list");
    const en = isEn();
    if (!subs.length) {
      box.innerHTML = `<div class="empty-box">${en ? 'No saved subscriptions yet · click "Import" to add a subscription URL' : "暂无已保存的订阅源 · 请先点击「导入订阅」添加订阅链接"}</div>`;
      return;
    }
    box.innerHTML = subs.map((s) => {
      const cnt = (state.store.nodes || []).filter((n) => n.source_id === s.id).length;
      const used = s.traffic ? (s.traffic.upload + s.traffic.download) : 0;
      const total = s.traffic ? s.traffic.total : 0;
      const exp = s.traffic?.expire
        ? ` · ${en ? "Expires" : "到期"} ${new Date(s.traffic.expire * 1000).toLocaleDateString()}`
        : "";
      const nodeUnit = en ? "nodes" : "节点";
      const meta = total > 0
        ? `${cnt} ${nodeUnit} · ${en ? "Used" : "已用"} ${fmtBytes(used)} / ${fmtBytes(total)}${exp}`
        : `${cnt} ${nodeUnit}${exp}`;
      return `<div class="sub-edit-card" data-sub-card="${escapeHtml(s.id)}">
        <div class="field-2col">
          <div class="field-row" style="max-width:180px"><label>${en ? "Subscription Name" : "订阅名称"}</label><input type="text" class="sub-ed-name" value="${escapeHtml(s.name)}" /></div>
          <div class="field-row"><label>${en ? "Subscription URL" : "订阅链接 (URL)"}</label><input type="text" class="sub-ed-url mono" value="${escapeHtml(s.url)}" /></div>
        </div>
        <div class="sub-edit-actions">
          <span class="hw-desc">${escapeHtml(meta)}</span>
          <div class="pill-group">
            <button class="btn-jade sm sub-act-save">${en ? "Save" : "保存"}</button>
            <button class="btn-soft sm sub-act-refresh">${en ? "Refresh" : "单独刷新"}</button>
            <button class="btn-soft sm sub-act-copy">${en ? "Copy URL" : "复制链接"}</button>
            <button class="btn-danger sm sub-act-del">${en ? "Delete" : "删除"}</button>
          </div>
        </div>
      </div>`;
    }).join("");

    box.querySelectorAll(".sub-edit-card").forEach((card) => {
      const id = card.dataset.subCard;
      card.querySelector(".sub-act-save").addEventListener("click", async () => {
        const name = card.querySelector(".sub-ed-name").value.trim();
        const url = card.querySelector(".sub-ed-url").value.trim();
        try {
          state.store = await invoke("update_subscription", { id, name, url });
          toast(isEn() ? "Subscription updated" : "订阅信息已保存");
          renderAll();
          renderSubModalList();
        } catch (err) { toast(String(err), true); }
      });
      card.querySelector(".sub-act-refresh").addEventListener("click", async (e) => {
        const btn = e.currentTarget;
        btn.disabled = true; btn.textContent = isEn() ? "Refreshing…" : "刷新中…";
        try {
          const out = await invoke("refresh_one_subscription", { id });
          state.store = out.store;
          toast(formatImportToast(out));
          renderAll();
          renderSubModalList();
        } catch (err) { toast(String(err), true); btn.disabled = false; btn.textContent = isEn() ? "Refresh" : "单独刷新"; }
      });
      card.querySelector(".sub-act-copy").addEventListener("click", async () => {
        const url = card.querySelector(".sub-ed-url").value.trim();
        try { await navigator.clipboard.writeText(url); toast(isEn() ? "Subscription URL copied" : "已复制订阅链接"); } catch (err) { toast(String(err), true); }
      });
      card.querySelector(".sub-act-del").addEventListener("click", async () => {
        try {
          state.store = await invoke("remove_subscription", { id });
          if (state.subFilter === id) state.subFilter = "all";
          toast(isEn() ? "Subscription removed" : "已删除该订阅源");
          renderAll();
          renderSubModalList();
        } catch (err) { toast(String(err), true); }
      });
    });
  }

  function populateDialerSelect(excludeId, currentVal) {
    const sel = $("ed-node-dialer");
    if (!sel) return;
    const opts = [`<option value="">${isEn() ? "Direct (no relay)" : "直连落地（不使用中转）"}</option>`];
    const nodes = state.store.nodes || [];
    let resolvedVal = currentVal || "";
    if (resolvedVal && !nodes.some((x) => x.id === resolvedVal)) {
      const byName = nodes.find((x) => x.name.toLowerCase() === String(resolvedVal).toLowerCase());
      if (byName) resolvedVal = byName.id;
    }
    for (const item of nodes) {
      if (excludeId && item.id === excludeId) continue;
      const p = protoInfo(item).label;
      opts.push(`<option value="${escapeHtml(item.id)}">[${escapeHtml(p)}] ${escapeHtml(item.name)}</option>`);
    }
    sel.innerHTML = opts.join("");
    sel.value = resolvedVal;
  }

  let editingNode = null;
  function openNodeEditor(nodeId) {
    state.lastModalTrigger = document.activeElement;
    createMode = false;
    $("ed-create-proto-row").classList.add("hidden");
    $("ed-method-wrap").classList.add("hidden");
    const n = (state.store.nodes || []).find((x) => x.id === nodeId);
    if (!n) return;
    editingNode = JSON.parse(JSON.stringify(n));
    $("node-modal-title").textContent = `${isEn() ? "Edit Node" : "编辑节点"} · ${protoInfo(n).label}`;
    $("ed-node-name").value = n.name || "";
    $("ed-node-host").value = n.host || "";
    $("ed-node-port").value = n.port || 443;
    const hasSni = ("sni" in n);
    const hasInsecure = ("allow_insecure" in n);
    $("ed-sni-wrap").classList.toggle("hidden", !hasSni);
    $("ed-insecure-wrap").classList.toggle("hidden", !hasInsecure);
    if (hasSni) $("ed-node-sni").value = n.sni || "";
    if (hasInsecure) setSwitch($("ed-node-insecure"), !!n.allow_insecure);
    const hasReality = ("public_key" in n && "short_id" in n);
    const hasAlpn = ("alpn" in n);
    const hasXhttp = ("xhttp_mode" in n);
    const hasHy2 = (n.protocol === "hysteria2");
    $("ed-adv-wrap")?.classList.toggle("hidden", !(hasReality || hasAlpn || hasXhttp || hasHy2));
    $("ed-reality-wrap")?.classList.toggle("hidden", !hasReality);
    $("ed-alpn-wrap")?.classList.toggle("hidden", !(hasAlpn || hasXhttp));
    $("ed-xhttp-wrap")?.classList.toggle("hidden", !hasXhttp);
    $("ed-hy2-wrap")?.classList.toggle("hidden", !hasHy2);
    $("ed-hy2-bw-wrap")?.classList.toggle("hidden", !hasHy2);
    if (hasReality) {
      $("ed-node-pbk").value = n.public_key || "";
      $("ed-node-sid").value = n.short_id || "";
    }
    if (hasAlpn) $("ed-node-alpn").value = Array.isArray(n.alpn) ? n.alpn.join(",") : "";
    if (hasXhttp) $("ed-node-xhttp").value = n.xhttp_mode || "";
    if (hasHy2) {
      $("ed-node-mport").value = n.mport || "";
      $("ed-node-pin").value = n.pin_sha256 || "";
      $("ed-node-up").value = n.up_mbps || "";
      $("ed-node-down").value = n.down_mbps || "";
    }
    populateDialerSelect(n.id, n.dialer_proxy_id || "");
    const net = n.network ? ` · ${isEn() ? "Transport" : "传输"} ${n.network}` : "";
    $("ed-node-proto-info").textContent = `${isEn() ? "Protocol" : "协议"} ${protoInfo(n).label}${net}`;
    $("node-modal-backdrop").classList.remove("hidden");
    setTimeout(() => $("ed-node-name")?.focus(), 20);
  }
  function closeNodeEditor() {
    if ($("node-modal-backdrop").classList.contains("hidden")) return;
    $("node-modal-backdrop").classList.add("hidden");
    editingNode = null;
    restoreModalFocus();
  }

  $("btn-manage-subs").addEventListener("click", openSubModal);
  $("btn-sub-modal-close").addEventListener("click", closeSubModal);
  $("sub-modal-backdrop").addEventListener("click", (e) => { if (e.target === $("sub-modal-backdrop")) closeSubModal(); });

  $("btn-node-modal-close").addEventListener("click", closeNodeEditor);
  $("node-modal-backdrop").addEventListener("click", (e) => { if (e.target === $("node-modal-backdrop")) closeNodeEditor(); });
  $("ed-node-insecure").addEventListener("click", () => {
    const cur = $("ed-node-insecure").getAttribute("aria-checked") === "true";
    setSwitch($("ed-node-insecure"), !cur);
  });
  $("btn-node-save").addEventListener("click", async () => {
    const dialerProxyId = $("ed-node-dialer")?.value.trim() || null;
    if (createMode) {
      const proto = $("ed-node-proto").value;
      const name = $("ed-node-name").value.trim();
      const host = $("ed-node-host").value.trim();
      const port = Number($("ed-node-port").value);
      const secret = $("ed-node-secret").value.trim();
      const sni = $("ed-node-sni").value.trim() || null;
      const allowInsecure = $("ed-node-insecure").getAttribute("aria-checked") === "true";
      if (!name || !host || !(port >= 1 && port <= 65535)) {
        toast(isEn() ? "Enter a valid node name, host, and port" : "请填写有效的节点名称、地址和端口", true);
        return;
      }
      let kind;
      if (proto === "vless") {
        if (!secret) { toast(isEn() ? "Enter VLESS UUID" : "请填写 VLESS UUID", true); return; }
        kind = { protocol: "vless", uuid: secret, security: "tls", sni, network: "tcp", allow_insecure: allowInsecure };
      } else if (proto === "trojan") {
        if (!secret) { toast(isEn() ? "Enter Trojan password" : "请填写 Trojan 密码", true); return; }
        kind = { protocol: "trojan", password: secret, sni, allow_insecure: allowInsecure };
      } else if (proto === "hysteria2") {
        if (!secret) { toast(isEn() ? "Enter Hysteria2 password" : "请填写 Hysteria2 密码", true); return; }
        kind = { protocol: "hysteria2", password: secret, sni, allow_insecure: allowInsecure };
      } else if (proto === "any_tls") {
        if (!secret) { toast(isEn() ? "Enter AnyTLS password" : "请填写 AnyTLS 密码", true); return; }
        kind = { protocol: "any_tls", password: secret, sni, allow_insecure: allowInsecure };
      } else if (proto === "tuic") {
        if (!secret) { toast(isEn() ? "Enter TUIC UUID (optional :password)" : "请填写 TUIC UUID（可附 :密码）", true); return; }
        const colonIdx = secret.indexOf(":");
        const uuid = colonIdx >= 0 ? secret.slice(0, colonIdx) : secret;
        const pw = colonIdx >= 0 ? secret.slice(colonIdx + 1) : "";
        kind = { protocol: "tuic", uuid, password: pw, sni, congestion_control: "bbr", udp_relay_mode: "native", allow_insecure: allowInsecure };
      } else if (proto === "hysteria1") {
        if (!secret) { toast(isEn() ? "Enter Hysteria1 auth password" : "请填写 Hysteria1 认证密码", true); return; }
        kind = { protocol: "hysteria1", auth: secret, sni, up_mbps: 50, down_mbps: 200, allow_insecure: allowInsecure };
      } else if (proto === "ssh") {
        const user = $("ed-node-method").value.trim() || "root";
        kind = { protocol: "ssh", username: user, password: secret || null };
      } else if (proto === "shadowsocks") {
        if (!secret) { toast(isEn() ? "Enter Shadowsocks password" : "请填写 Shadowsocks 密码", true); return; }
        kind = { protocol: "shadowsocks", method: $("ed-node-method").value.trim() || "aes-256-gcm", password: secret };
      } else if (proto === "http") {
        kind = { protocol: "http", tls: !!sni, sni, allow_insecure: allowInsecure };
      } else {
        kind = { protocol: "socks5", tls: !!sni, sni, allow_insecure: allowInsecure };
      }
      try {
        state.store = await invoke("add_node", { node: { id: "", name, host, port, dialer_proxy_id: dialerProxyId, ...kind } });
        toast(isEn() ? `Node created: ${name}` : `已新建节点：${name}`);
        closeNodeEditor();
        renderAll();
      } catch (err) { toast(String(err), true); }
      return;
    }
    if (!editingNode) return;
    const name = $("ed-node-name").value.trim();
    const host = $("ed-node-host").value.trim();
    const port = Number($("ed-node-port").value);
    if (!name || !host || !(port >= 1 && port <= 65535)) {
      toast(isEn() ? "Enter a valid node name, host, and port" : "请填写有效的节点名称、地址和端口", true);
      return;
    }
    editingNode.name = name;
    editingNode.host = host;
    editingNode.port = port;
    editingNode.dialer_proxy_id = dialerProxyId;
    if ("sni" in editingNode) {
      const sni = $("ed-node-sni").value.trim();
      editingNode.sni = sni || null;
    }
    if ("allow_insecure" in editingNode) {
      editingNode.allow_insecure = $("ed-node-insecure").getAttribute("aria-checked") === "true";
    }
    if ("public_key" in editingNode && "short_id" in editingNode) {
      editingNode.public_key = $("ed-node-pbk").value.trim() || null;
      editingNode.short_id = $("ed-node-sid").value.trim() || null;
    }
    if ("alpn" in editingNode) {
      const rawAlpn = $("ed-node-alpn").value.trim();
      editingNode.alpn = rawAlpn ? rawAlpn.split(",").map((x) => x.trim()).filter(Boolean) : [];
    }
    if ("xhttp_mode" in editingNode) {
      editingNode.xhttp_mode = $("ed-node-xhttp").value.trim() || null;
    }
    if (editingNode.protocol === "hysteria2") {
      editingNode.mport = $("ed-node-mport").value.trim() || null;
      editingNode.pin_sha256 = $("ed-node-pin").value.trim() || null;
      const up = Number($("ed-node-up").value);
      const dn = Number($("ed-node-down").value);
      editingNode.up_mbps = up > 0 ? up : null;
      editingNode.down_mbps = dn > 0 ? dn : null;
    }
    try {
      state.store = await invoke("update_node", { node: editingNode, routing: state.store.routing });
      toast(isEn() ? "Node saved (applied live if active)" : "节点已保存（若为当前节点已免 UAC 热生效）");
      closeNodeEditor();
      renderAll();
    } catch (err) { toast(String(err), true); }
  });


  // v1.2.0 AdBlock, Social/Game presets, Rule JSON export/import, Copy logs
  $("sw-block-ads").addEventListener("click", () => doApplyRouting({ block_ads: !state.store.routing.block_ads }));
  $("preset-social").addEventListener("click", () => togglePreset("social"));
  $("preset-game").addEventListener("click", () => togglePreset("game"));
  $("btn-export-rules").addEventListener("click", async () => {
    const r = state.store.routing || {};
    const payload = JSON.stringify({
      format: "netd-ruleset-v1",
      block_ads: !!r.block_ads,
      direct_domains: r.direct_domains || [],
      proxy_domains: r.proxy_domains || [],
      block_domains: r.block_domains || [],
      direct_ips: r.direct_ips || [],
      proxy_ips: r.proxy_ips || [],
      block_ips: r.block_ips || [],
      bypass_apps: r.bypass_apps || [],
      bypass_cidrs: r.bypass_cidrs || [],
      route_groups: r.route_groups || [],
    }, null, 2);
    try { await navigator.clipboard.writeText(payload); toast(isEn() ? "Exported full ruleset JSON to clipboard" : "已导出完整规则集 JSON 到剪贴板"); } catch (e) { toast(String(e), true); }
  });
  $("btn-import-rules").addEventListener("click", async () => {
    try {
      let txt = "";
      try { txt = (await navigator.clipboard.readText()).trim(); } catch {}
      if (!txt && invoke) txt = (await invoke("read_clipboard")).trim();
      const obj = JSON.parse(txt);
      if (!obj || typeof obj !== "object") throw new Error("invalid");
      const patch = {};
      if (typeof obj.block_ads === "boolean") patch.block_ads = obj.block_ads;
      for (const k of ["direct_domains", "proxy_domains", "block_domains", "direct_ips", "proxy_ips", "block_ips", "bypass_apps", "bypass_cidrs"]) {
        const v = Reflect.get(obj, k);
        if (Array.isArray(v)) Reflect.set(patch, k, v.map(String));
      }
      if (Array.isArray(obj.route_groups)) {
        patch.route_groups = obj.route_groups.filter((g) => g && typeof g === "object" && typeof g.id === "string" && typeof g.name === "string");
      }
      await doApplyRouting(patch);
      toast(isEn() ? "Imported ruleset from clipboard and applied" : "已从剪贴板导入完整规则集并实时生效");
    } catch (e) { toast(isEn() ? "Clipboard does not contain valid rule JSON" : "剪贴板中不是有效的规则 JSON", true); }
  });
  $("btn-copy-logs").addEventListener("click", async () => {
    const lines = (state.logs || []).map((l) => `[${l.level.toUpperCase()}] ${l.message}`).join("\n");
    if (!lines) { toast(isEn() ? "No logs available to copy" : "当前暂无日志可复制"); return; }
    try { await navigator.clipboard.writeText(lines); toast(isEn() ? `Copied ${state.logs.length} log entries` : `已复制 ${state.logs.length} 条运行日志`); } catch (e) { toast(String(e), true); }
  });

  // v1.2.0 Manual Node Create mode on Node Modal
  let createMode = false;
  function updateCreateProtoFields() {
    const proto = $("ed-node-proto").value;
    const isMethodRow = proto === "shadowsocks" || proto === "ssh";
    $("ed-method-wrap").classList.toggle("hidden", !isMethodRow);
    if ($("ed-method-label")) {
      $("ed-method-label").textContent = proto === "ssh"
        ? (isEn() ? "SSH Username" : "SSH 用户名")
        : (isEn() ? "Cipher (SS)" : "加密方式（SS）");
    }
    if (proto === "ssh" && $("ed-node-method").value === "aes-256-gcm") {
      $("ed-node-method").value = "root";
    } else if (proto === "shadowsocks" && $("ed-node-method").value === "root") {
      $("ed-node-method").value = "aes-256-gcm";
    }
    const tlsProto = ["vless", "trojan", "hysteria2", "any_tls", "tuic", "hysteria1", "http", "socks5"].includes(proto);
    $("ed-sni-wrap").classList.toggle("hidden", !tlsProto);
    $("ed-insecure-wrap").classList.toggle("hidden", !tlsProto);
    $("ed-secret-wrap").classList.toggle("hidden", proto === "socks5" || proto === "http");
    $("ed-secret-label").textContent = proto === "vless"
      ? "UUID"
      : (proto === "tuic" ? (isEn() ? "UUID[:Password]" : "UUID[:密码]") : (isEn() ? "Password" : "密码"));
  }
  $("ed-node-proto").addEventListener("change", updateCreateProtoFields);
  $("btn-add-node").addEventListener("click", () => {
    state.lastModalTrigger = document.activeElement;
    createMode = true;
    editingNode = null;
    $("node-modal-title").textContent = isEn() ? "Create Node" : "手动新建节点";
    $("ed-create-proto-row").classList.remove("hidden");
    $("ed-adv-wrap")?.classList.add("hidden");
    $("ed-reality-wrap")?.classList.add("hidden");
    $("ed-alpn-wrap")?.classList.add("hidden");
    $("ed-xhttp-wrap")?.classList.add("hidden");
    $("ed-hy2-wrap")?.classList.add("hidden");
    $("ed-hy2-bw-wrap")?.classList.add("hidden");
    $("ed-node-proto").value = "vless";
    $("ed-node-name").value = "";
    $("ed-node-host").value = "";
    $("ed-node-port").value = 443;
    $("ed-node-secret").value = "";
    $("ed-node-sni").value = "";
    setSwitch($("ed-node-insecure"), false);
    populateDialerSelect(null, "");
    $("ed-node-proto-info").textContent = isEn() ? "Added to library after saving" : "新建后自动加入节点库";
    updateCreateProtoFields();
    $("node-modal-backdrop").classList.remove("hidden");
    setTimeout(() => $("ed-node-name")?.focus(), 20);
  });


  async function quickRouteHosts(hosts, rtype) {
    const r = state.store.routing || {};
    let directIps = [...(r.direct_ips || [])];
    let proxyIps = [...(r.proxy_ips || [])];
    let blockIps = [...(r.block_ips || [])];
    let direct = [...(r.direct_domains || [])];
    let proxy = [...(r.proxy_domains || [])];
    let block = [...(r.block_domains || [])];
    let touchedIps = false;
    let touchedDomains = false;
    const seen = new Set();

    for (const host of hosts || []) {
      const raw = String(host || "").trim().replace(/^\[|\]$/g, "");
      if (!raw || seen.has(raw.toLowerCase())) continue;
      seen.add(raw.toLowerCase());
      const isIpv4 = /^(\d{1,3}\.){3}\d{1,3}$/.test(raw);
      const isIpv6 = raw.includes(":") && /^[0-9a-fA-F:]+$/.test(raw);
      if (isIpv4 || isIpv6) {
        touchedIps = true;
        const cidr = isIpv4 ? `${raw}/32` : `${raw}/128`;
        directIps = directIps.filter((x) => x !== cidr && x !== raw);
        proxyIps = proxyIps.filter((x) => x !== cidr && x !== raw);
        blockIps = blockIps.filter((x) => x !== cidr && x !== raw);
        if (rtype === "direct") directIps.push(cidr);
        else if (rtype === "block") blockIps.push(cidr);
        else proxyIps.push(cidr);
      } else {
        touchedDomains = true;
        const norm = raw.toLowerCase().replace(/\.$/, "");
        const entry = norm.startsWith("domain:") || norm.startsWith("full:") || norm.startsWith("keyword:")
          ? norm
          : `domain:${norm}`;
        direct = direct.filter((x) => x !== entry && x !== norm);
        proxy = proxy.filter((x) => x !== entry && x !== norm);
        block = block.filter((x) => x !== entry && x !== norm);
        if (rtype === "direct") direct.push(entry);
        else if (rtype === "block") block.push(entry);
        else proxy.push(entry);
      }
    }

    if (!touchedIps && !touchedDomains) return;
    const patch = {};
    if (touchedIps) {
      patch.direct_ips = directIps;
      patch.proxy_ips = proxyIps;
      patch.block_ips = blockIps;
      if ($("input-direct-ips")) $("input-direct-ips").value = directIps.join(", ");
      if ($("input-proxy-ips")) $("input-proxy-ips").value = proxyIps.join(", ");
      if ($("input-block-ips")) $("input-block-ips").value = blockIps.join(", ");
    }
    if (touchedDomains) {
      patch.direct_domains = direct;
      patch.proxy_domains = proxy;
      patch.block_domains = block;
      if ($("input-direct-domains")) $("input-direct-domains").value = direct.join(", ");
      if ($("input-proxy-domains")) $("input-proxy-domains").value = proxy.join(", ");
      if ($("input-block-domains")) $("input-block-domains").value = block.join(", ");
    }
    await doApplyRouting(patch);
  }

  function quickRouteHost(host, rtype) {
    return quickRouteHosts([host], rtype);
  }

  $("sw-close-tray").addEventListener("click", () => {
    state.closeToTray = !state.closeToTray;
    localStorage.setItem("netd.closeToTray", state.closeToTray ? "1" : "0");
    invoke?.("set_close_to_tray", { enabled: state.closeToTray }).catch(() => {});
    toast(state.closeToTray
      ? (isEn() ? "Window will minimize to tray on close" : "关闭窗口时将最小化到托盘")
      : (isEn() ? "Window will quit Netd on close" : "关闭窗口时将直接退出 Netd"));
    renderSettings();
  });

  function renderBypassAppsList() {
    const box = $("bypass-apps-list");
    if (!box) return;
    const apps = state.store.routing.bypass_apps || [];
    if (!apps.length) {
      box.innerHTML = `<span class="hw-desc">${isEn() ? "No bypass apps configured yet (takes effect when DNS Guard or Kill-Switch is enabled)" : "暂未配置直连绕过应用（开启防 DNS 泄漏或出口锁定时生效）"}</span>`;
      return;
    }
    box.innerHTML = apps.map((p, idx) => {
      const shortName = p.split(/[\\/]/).pop() || p;
      return `<span class="sub-chip-wrap"><span class="pill-chip" title="${escapeHtml(p)}">${escapeHtml(shortName)}</span><button class="sub-del-btn" data-delapp="${idx}" title="${isEn() ? "Remove" : "移除"}">×</button></span>`;
    }).join("");
    box.querySelectorAll("[data-delapp]").forEach((b) => b.addEventListener("click", () => {
      const i = Number(b.dataset.delapp);
      const next = (state.store.routing.bypass_apps || []).filter((_, idx) => idx !== i);
      doApplyRouting({ bypass_apps: next });
    }));
  }

  $("btn-add-app")?.addEventListener("click", () => {
    const val = ($("input-bypass-app")?.value || "").trim().replace(/^"|"$/g, "");
    if (!val || val.length < 4 || val.charAt(1) !== ":") {
      toast(isEn() ? "Enter a valid Windows absolute path (e.g. C:\\...\\WeChat.exe)" : "请输入有效的 Windows 绝对路径（如 C:\\...\\WeChat.exe）", true);
      return;
    }
    const cur = [...(state.store.routing.bypass_apps || [])];
    if (!cur.includes(val)) cur.push(val);
    $("input-bypass-app").value = "";
    doApplyRouting({ bypass_apps: cur });
  });
  $("input-bypass-app")?.addEventListener("keydown", (e) => {
    if (e.key === "Enter") { e.preventDefault(); $("btn-add-app")?.click(); }
  });

  $("btn-save-bypass-cidrs")?.addEventListener("click", () => {
    const items = ($("input-bypass-cidrs")?.value || "").split(/[,\n\s]+/).map((x) => x.trim()).filter(Boolean);
    doApplyRouting({ bypass_cidrs: items });
  });
  $("input-bypass-cidrs")?.addEventListener("keydown", (e) => {
    if (e.key === "Enter") { e.preventDefault(); $("btn-save-bypass-cidrs")?.click(); }
  });

  $("btn-scan-apps")?.addEventListener("click", async () => {
    try {
      const apps = await invoke("detect_installed_apps");
      const box = $("detected-apps-pills");
      if (!apps.length) {
        toast(isEn() ? "No common apps detected in default directories; paste an .exe path manually" : "未在默认安装目录探测到常用应用，可手动粘贴 .exe 路径");
        return;
      }
      box.innerHTML = apps.map((a) => `<button class="pill-chip" data-addapp="${escapeHtml(a.path)}" title="${escapeHtml(a.path)}">+ ${escapeHtml(a.label)}</button>`).join("");
      box.querySelectorAll("[data-addapp]").forEach((b) => b.addEventListener("click", () => {
        const cur = [...(state.store.routing.bypass_apps || [])];
        if (!cur.includes(b.dataset.addapp)) cur.push(b.dataset.addapp);
        doApplyRouting({ bypass_apps: cur });
      }));
      toast(isEn() ? `Detected ${apps.length} installed apps — click any to add bypass` : `已探测到 ${apps.length} 个本机应用，点击即可一键加入直连绕过`);
    } catch (e) { toast(String(e), true); }
  });

  // Wave 4 + P1: Purpose-based Route Groups, AutoFastest, HTTP 204 Group Probe & Rule Shadows
  let editingGroupId = null;
  const groupProbeLatency = {};

  function groupActionToKey(action) {
    if (!action || typeof action !== "object") return "default_proxy";
    if (action.kind === "auto_fastest") return "auto_fastest";
    if (action.kind === "node" && action.value) return `node:${action.value}`;
    if (action.kind === "direct") return "direct";
    if (action.kind === "block") return "block";
    return "default_proxy";
  }

  function keyToGroupAction(key) {
    if (key === "auto_fastest") return { kind: "auto_fastest" };
    if (key === "direct") return { kind: "direct" };
    if (key === "block") return { kind: "block" };
    if (key && key.startsWith("node:")) return { kind: "node", value: key.slice(5) };
    return { kind: "default_proxy" };
  }

  async function refreshRuleShadows() {
    const banner = $("rule-shadow-banner");
    if (!banner || !invoke) return;
    try {
      const list = await invoke("get_rule_shadows");
      if (!Array.isArray(list) || !list.length) {
        banner.classList.add("hidden");
        banner.innerHTML = "";
        return;
      }
      banner.innerHTML = list.slice(0, 6).map((w) => {
        const isErr = w.severity === "error";
        return `<div class="shadow-item${isErr ? " err" : ""}"><span>${isErr ? "⛔" : "⚠️"}</span><span>${escapeHtml(w.message)}</span></div>`;
      }).join("");
      banner.classList.remove("hidden");
    } catch {}
  }

  function readGroupRules(domains, ips, apps, ports) {
    const list = (value) => value.split(/[,\n]+/).map((entry) => entry.trim()).filter(Boolean);
    const portRules = list(ports);
    if (portRules.some((rule) => {
      const match = rule.match(/^(\d+)\s*(?:-\s*(\d+))?$/);
      return !match || Number(match[1]) < 1 || Number(match[2] || match[1]) > 65535
        || Number(match[1]) > Number(match[2] || match[1]);
    })) {
      toast(isEn() ? "Target ports must be in 1–65535 with low-high ranges" : "目标端口须在 1–65535 内，范围按从小到大填写", true);
      return null;
    }
    return {
      domains: list(domains),
      ips: list(ips),
      apps: apps.split(/\n+/).map((entry) => entry.trim()).filter(Boolean),
      ports: portRules,
    };
  }

  function renderRouteGroups() {
    const box = $("route-groups-list");
    if (!box) return;
    if (state.page === "rules") refreshRuleShadows();
    const groups = state.store.routing?.route_groups || [];
    const nodes = state.store.nodes || [];
    const en = isEn();
    if (!groups.length) {
      box.innerHTML = `<div class="hw-desc">${en ? 'No route groups yet — click "+ New Group" above to create one' : "暂无路由组，点击右上角「+ 新建路由组」即可创建"}</div>`;
      return;
    }
    box.innerHTML = groups.map((g, idx) => {
      const curKey = groupActionToKey(g.action);
      const domains = Array.isArray(g.domains) ? g.domains : [];
      const ips = Array.isArray(g.ips) ? g.ips : [];
      const apps = g.apps || [];
      const ports = g.ports || [];
      const selectors = [
        ...apps.map((app) => `${en ? "App" : "应用"}: ${app}`),
        ...ports.map((port) => `${en ? "Port" : "端口"}: ${port}`),
        ...domains,
        ...ips,
      ];
      const preview = selectors.slice(0, 4).join(", ") + (selectors.length > 4 ? " …" : "");
      const lat = groupProbeLatency[g.id];
      const latHtml = lat === "loading"
        ? `<span class="rg-latency mono">${en ? "Probing…" : "测速中…"}</span>`
        : typeof lat === "number"
          ? `<span class="rg-latency mono">${lat} ms</span>`
          : lat === "fail"
            ? `<span class="chip-warn">${en ? "Unreachable" : "不可达"}</span>`
            : "";
      const missingNode = curKey.startsWith("node:") && !nodes.some((n) => `node:${n.id}` === curKey);
      const missingOpt = missingNode
        ? `<option value="${escapeHtml(curKey)}" selected>⚠ ${en ? "Missing Node" : "节点已失效"}</option>`
        : "";
      const optsHtml = [
        missingOpt,
        `<option value="default_proxy"${curKey === "default_proxy" ? " selected" : ""}>${en ? "Follow Primary" : "跟随主节点"}</option>`,
        `<option value="auto_fastest"${curKey === "auto_fastest" ? " selected" : ""}>⚡ ${en ? "Auto Fastest" : "自动最快节点"}</option>`,
        `<option value="direct"${curKey === "direct" ? " selected" : ""}>${en ? "Direct" : "直连（Direct）"}</option>`,
        `<option value="block"${curKey === "block" ? " selected" : ""}>${en ? "Block" : "拦截（Block）"}</option>`,
        ...nodes.map((n) => {
          const val = `node:${n.id}`;
          return `<option value="${escapeHtml(val)}"${curKey === val ? " selected" : ""}>${en ? "Node" : "节点"} · ${escapeHtml(n.name)}</option>`;
        }),
      ].join("");
      const isEditing = editingGroupId === g.id;
      const editHtml = isEditing
        ? `<div class="rg-edit-box">
            <label>${en ? "Domains" : "域名"}<input type="text" class="mono" data-rgdomains value="${escapeHtml(domains.join(", "))}" placeholder="domain:example.com" /></label>
            <label>IP / CIDR<input type="text" class="mono" data-rgips value="${escapeHtml(ips.join(", "))}" placeholder="192.0.2.0/24" /></label>
            <label>${en ? "Apps (TUN)" : "应用（TUN）"}<textarea class="mono" data-rgapps rows="2" placeholder="${en ? "One filename or absolute path per line" : "每行一个文件名或绝对路径"}">${escapeHtml(apps.join("\n"))}</textarea></label>
            <label>${en ? "Target Ports" : "目标端口"}<input type="text" class="mono" data-rgports value="${escapeHtml(ports.join(", "))}" placeholder="443, 8000-8100" /></label>
            <button class="btn-jade sm" data-rgsave="${escapeHtml(g.id)}">${en ? "Save" : "保存"}</button>
            <button class="btn-soft sm" data-rgcancel="${escapeHtml(g.id)}">${en ? "Cancel" : "取消"}</button>
          </div>`
        : "";
      const countText = en ? `${selectors.length} rules` : `${selectors.length} 条`;
      return `<div class="rg-item${g.enabled ? "" : " disabled"}">
        <div class="rg-row">
          <button class="hw-switch sm${g.enabled ? " on" : ""}" data-rgtoggle="${escapeHtml(g.id)}" role="switch" aria-checked="${g.enabled ? "true" : "false"}">
            <span class="hw-track"><span class="hw-led"></span><span class="hw-knob"><span class="hw-knob-dish"></span></span></span>
          </button>
          <div class="rg-info">
            <div class="rg-title">${escapeHtml(g.name)} <span class="rg-count">${countText}</span> ${missingNode ? `<span class="chip-warn">${en ? "Missing Node" : "节点已失效"}</span>` : ""} ${latHtml} ${g.exit_lock ? `<span class="chip-warn">${en ? "Exit lock" : "出口已锁定"}</span>` : ""}</div>
            <div class="rg-preview mono" title="${escapeHtml(selectors.join(", "))}">${escapeHtml(preview || (en ? "No rules" : "暂无规则"))}</div>
          </div>
          <select class="rg-select" data-rgaction="${escapeHtml(g.id)}">${optsHtml}</select>
          <button class="btn-soft sm" data-rgedit="${escapeHtml(g.id)}">${en ? "Edit" : "编辑"}</button>
          <details class="row-actions rg-more">
            <summary class="btn-soft sm">${en ? "More" : "更多"}</summary>
            <div class="row-action-list">
              <button class="btn-soft sm" data-rgprobe="${escapeHtml(g.id)}" title="${en ? "Probe real HTTPS latency through current proxy" : "通过当前代理实测该路由组目标站点真实 HTTPS 延迟"}">${en ? "Probe" : "测速"}</button>
              <button class="rg-lock-btn${g.exit_lock ? " active" : ""}" data-rglock="${escapeHtml(g.id)}" title="${en ? "Exit Lock: block instead of falling back to direct if node is unavailable" : "出口锁：直连模式不降级，指定节点不可用时自动阻断防泄漏"}">🔒 ${en ? "Lock" : "出口锁"}</button>
              <div class="rg-order-group">
                <button class="rg-order-btn" data-rgmove="up" data-rgid="${escapeHtml(g.id)}" title="${en ? "Move up (higher priority)" : "上移（提高优先级）"}"${idx === 0 ? " disabled" : ""}>↑</button>
                <button class="rg-order-btn" data-rgmove="down" data-rgid="${escapeHtml(g.id)}" title="${en ? "Move down (lower priority)" : "下移（降低优先级）"}"${idx === groups.length - 1 ? " disabled" : ""}>↓</button>
              </div>
              <button class="btn-soft sm" data-rgdel="${escapeHtml(g.id)}" title="${en ? "Delete route group" : "删除此路由组"}">${en ? "Delete" : "删除"}</button>
            </div>
          </details>
        </div>
        ${editHtml}
      </div>`;
    }).join("");

    const updateGroups = (mutator) => {
      const next = (state.store.routing?.route_groups || []).map((x) => ({
        ...x,
        domains: [...(x.domains || [])],
        ips: [...(x.ips || [])],
        apps: [...(x.apps || [])],
        ports: [...(x.ports || [])],
        action: x.action ? { ...x.action } : { kind: "default_proxy" },
      }));
      const res = mutator(next);
      doApplyRouting({ route_groups: Array.isArray(res) ? res : next });
    };

    box.querySelectorAll("[data-rgmove]").forEach((btn) => btn.addEventListener("click", () => {
      const id = btn.dataset.rgid;
      const dir = btn.dataset.rgmove;
      updateGroups((list) => {
        const i = list.findIndex((x) => x.id === id);
        if (i < 0) return list;
        const j = dir === "up" ? i - 1 : i + 1;
        if (j < 0 || j >= list.length) return list;
        [list[i], list[j]] = [list[j], list[i]];
        return list;
      });
    }));

    box.querySelectorAll("[data-rgprobe]").forEach((btn) => btn.addEventListener("click", async () => {
      const id = btn.dataset.rgprobe;
      groupProbeLatency[id] = "loading";
      renderRouteGroups();
      try {
        const ms = await invoke("probe_group_latency", { groupId: id });
        groupProbeLatency[id] = typeof ms === "number" ? ms : "fail";
      } catch {
        groupProbeLatency[id] = "fail";
      }
      renderRouteGroups();
    }));

    box.querySelectorAll("[data-rgtoggle]").forEach((btn) => btn.addEventListener("click", () => {
      const id = btn.dataset.rgtoggle;
      updateGroups((list) => {
        const g = list.find((x) => x.id === id);
        if (g) g.enabled = !g.enabled;
      });
    }));

    box.querySelectorAll("[data-rgaction]").forEach((sel) => sel.addEventListener("change", () => {
      const id = sel.dataset.rgaction;
      const val = sel.value;
      updateGroups((list) => {
        const g = list.find((x) => x.id === id);
        if (g) g.action = keyToGroupAction(val);
      });
    }));

    box.querySelectorAll("[data-rglock]").forEach((btn) => btn.addEventListener("click", () => {
      const id = btn.dataset.rglock;
      updateGroups((list) => {
        const g = list.find((x) => x.id === id);
        if (g) g.exit_lock = !g.exit_lock;
      });
    }));

    box.querySelectorAll("[data-rgedit]").forEach((btn) => btn.addEventListener("click", () => {
      const id = btn.dataset.rgedit;
      editingGroupId = editingGroupId === id ? null : id;
      renderRouteGroups();
    }));

    box.querySelectorAll("[data-rgcancel]").forEach((btn) => btn.addEventListener("click", () => {
      editingGroupId = null;
      renderRouteGroups();
    }));

    box.querySelectorAll("[data-rgsave]").forEach((btn) => btn.addEventListener("click", () => {
      const id = btn.dataset.rgsave;
      const editor = btn.closest(".rg-edit-box");
      const rules = readGroupRules(
        editor.querySelector("[data-rgdomains]").value,
        editor.querySelector("[data-rgips]").value,
        editor.querySelector("[data-rgapps]").value,
        editor.querySelector("[data-rgports]").value,
      );
      if (!rules) return;
      editingGroupId = null;
      updateGroups((list) => {
        const g = list.find((x) => x.id === id);
        if (g) Object.assign(g, rules);
      });
    }));

    box.querySelectorAll("[data-rgdel]").forEach((btn) => btn.addEventListener("click", () => {
      const id = btn.dataset.rgdel;
      if (editingGroupId === id) editingGroupId = null;
      updateGroups((list) => list.filter((x) => x.id !== id));
    }));
  }

  $("btn-add-route-group")?.addEventListener("click", () => {
    $("rg-new-form")?.classList.toggle("hidden");
    $("rg-new-name")?.focus();
  });
  $("rg-new-cancel")?.addEventListener("click", () => {
    $("rg-new-form")?.classList.add("hidden");
  });
  $("rg-new-name")?.addEventListener("keydown", (e) => {
    if (e.key === "Enter") { e.preventDefault(); $("rg-new-save")?.click(); }
  });
  $("rg-new-save")?.addEventListener("click", () => {
    const name = ($("rg-new-name")?.value || "").trim();
    if (!name) { toast(isEn() ? "Enter a route group name" : "请输入路由组名称", true); return; }
    const fields = ["rg-new-domains", "rg-new-ips", "rg-new-apps", "rg-new-ports"].map($);
    const rules = readGroupRules(...fields.map((field) => field.value));
    if (!rules) return;
    if (!Object.values(rules).some((list) => list.length)) {
      toast(isEn() ? "Enter at least one rule" : "请至少输入一条规则", true);
      return;
    }
    const cur = [...(state.store.routing?.route_groups || []), {
      id: `grp-${Date.now().toString(36)}`,
      name,
      enabled: true,
      ...rules,
      action: { kind: "default_proxy" },
      exit_lock: false,
    }];
    $("rg-new-name").value = "";
    fields.forEach((field) => { field.value = ""; });
    $("rg-new-form")?.classList.add("hidden");
    doApplyRouting({ route_groups: cur });
  });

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
        "evaluated at runtime by core": "由核心在运行时按 GeoSite 规则判定",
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

  async function runRouteTest() {
    const target = ($("input-route-test")?.value || "").trim();
    const appInput = ($("input-route-test-app")?.value || "").trim();
    const box = $("route-test-result");
    if (!target) { toast(isEn() ? "Enter a domain, URL, or IP to test" : "请输入待测试的域名、URL 或 IP", true); return; }
    try {
      const res = await invoke("test_route", { target, app: appInput || null });
      const en = isEn();
      const actTag = res.action === "proxy"
        ? `<span class="tag-proxy">${en ? "Proxy" : "代理 Proxy"}</span>`
        : res.action === "block"
          ? `<span class="chip-warn">${en ? "Block" : "拦截 Block"}</span>`
          : `<span class="tag-direct">${en ? "Direct" : "直连 Direct"}</span>`;
      const targetDisplay = res.port ? `${res.target}:${res.port}` : res.target;
      const appTag = res.app ? `<span class="conn-proc">${en ? "App" : "应用"}: ${escapeHtml(res.app)}</span>` : "";
      const nodeHtml = res.node_name ? `<span>${en ? "Outbound: " : "出口节点："}<strong class="mono">${escapeHtml(res.node_name)}</strong></span>` : "";
      const lockHtml = res.exit_locked ? `<span class="rt-lock">🔒 ${en ? "Exit Lock active" : "出口锁生效"}</span>` : "";
      const matchedBy = formatRouteLabel(res.matched_by, en);
      const matchedRule = formatRouteLabel(res.matched_rule, en);
      const outcomeLabels = {
        matched: en ? "Matched" : "命中",
        shadowed: en ? "Shadowed" : "被遮蔽",
        skipped: en ? "Skipped" : "跳过",
        unmatched: en ? "Miss" : "未命中",
      };
      const traceRows = Array.isArray(res.trace) ? res.trace : [];
      const traceHtml = traceRows.length
        ? `<ol class="rt-trace">${traceRows.map((step) => {
            const o = step.outcome || "unmatched";
            const label = formatRouteLabel(step.label, en);
            const ruleHtml = step.rule ? `<code class="mono">${escapeHtml(formatRouteLabel(step.rule, en))}</code>` : "";
            const actHtml = step.action ? `<span class="mono">→ ${escapeHtml(step.action)}</span>` : "";
            const noteStr = formatTraceNote(step.note, en);
            const noteHtml = noteStr ? `<span class="rt-step-note">(${escapeHtml(noteStr)})</span>` : "";
            return `<li class="rt-step ${escapeHtml(o)}">
              <span class="rt-dot ${escapeHtml(o)}" aria-hidden="true"></span>
              <span class="rt-outcome ${escapeHtml(o)}">${escapeHtml(outcomeLabels[o] || o)}</span>
              <span class="rt-step-label">${escapeHtml(label)}</span>
              ${ruleHtml}
              ${actHtml}
              ${noteHtml}
            </li>`;
          }).join("")}</ol>`
        : "";
      box.innerHTML = `<div class="rt-summary">
        <div class="rt-summary-main">
          ${actTag}
          <span class="mono">${escapeHtml(targetDisplay)}</span>
          ${appTag}
          <span class="rt-meta">${en ? "Matched: " : "命中："}${escapeHtml(matchedBy)} (<code class="mono">${escapeHtml(matchedRule)}</code>)</span>
          ${nodeHtml}
          ${lockHtml}
        </div>
        <div class="rt-quick-acts">
          <button type="button" class="conn-act-btn" data-rtquick="proxy">${en ? "Set Proxy" : "设为代理"}</button>
          <button type="button" class="conn-act-btn" data-rtquick="direct">${en ? "Set Direct" : "设为直连"}</button>
          <button type="button" class="conn-act-btn blk" data-rtquick="block">${en ? "Set Block" : "设为拦截"}</button>
        </div>
      </div>${traceHtml}`;
      box.querySelectorAll("[data-rtquick]").forEach((btn) => btn.addEventListener("click", async () => {
        await quickRouteHosts([res.target], btn.dataset.rtquick);
        runRouteTest();
      }));
      box.classList.remove("hidden");
    } catch (e) {
      toast(String(e), true);
    }
  }
  $("btn-route-test")?.addEventListener("click", runRouteTest);
  $("input-route-test")?.addEventListener("keydown", (e) => {
    if (e.key === "Enter") runRouteTest();
  });
  $("input-route-test-app")?.addEventListener("keydown", (e) => {
    if (e.key === "Enter") runRouteTest();
  });

  $("btn-clear-traffic-hist")?.addEventListener("click", () => {
    try { localStorage.removeItem(TRAFFIC_HIST_KEY); } catch {}
    renderTrafficHistory();
    toast(isEn() ? "Traffic history cleared" : "已清空历史流量记录");
  });
  function formatUwpText(raw) {
    const s = String(raw || "").trim();
    if (!s || !isEn()) return s;
    const m = s.match(/(\d+)\s*\/\s*(\d+).*?(\d+)/);
    if (m) return `UWP exempt ${m[1]}/${m[2]} (+${m[3]} by Netd)`;
    if (s.includes("不可用")) return "UWP status unavailable";
    if (s.includes("已豁免")) return "UWP exempt";
    return s;
  }

  function applyLanguageChange(lang) {
    clearTimeout(state.toastTimer);
    $("toast")?.classList.add("hidden");
    window.NetdI18n?.applyI18n(lang);
    if (state.linux && $("btn-close")) {
      $("btn-close").title = isEn() ? "Quit Netd" : "退出 Netd";
    }
    renderAll();
    renderTrafficHistory();
    renderUpdateUI();
  }
  $("btn-lang-zh")?.addEventListener("click", () => applyLanguageChange("zh-CN"));
  $("btn-lang-en")?.addEventListener("click", () => applyLanguageChange("en-US"));

  window.NetdI18n?.applyI18n(window.NetdI18n?.getLang());
  renderTrafficHistory();
  bootstrap().then(() => pollDiag().then(renderTrafficHistory));
  setInterval(() => pollDiag().then(() => { if (state.page === "activity") renderTrafficHistory(); }), 2000);
})();
