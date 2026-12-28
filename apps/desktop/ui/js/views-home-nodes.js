(() => {
  const App = window.NetdApp;
  const { state, $, invoke, tr, isEn, SINGBOX_PROTOS, TRAFFIC_HIST_KEY, themeMediaQuery } = App;

  function renderSparkline() {
    const rxData = state.rxHist;
    const txData = state.txHist;
    const rxPeak = Math.max(...rxData, 0);
    const txPeak = Math.max(...txData, 0);
    const peak = Math.max(rxPeak, txPeak, 0);
    const w = 300, h = 66;
    const peakEl = $("spark-peak");
    if (peakEl) {
      const p = App.fmtBytesParts(rxPeak);
      peakEl.textContent = `${tr("home.peak", "峰值")} ${p.val} ${p.unit}/s`;
    }
    const sessEl = $("home-session-total");
    if (sessEl) {
      const rxB = state.diag?.rx_bytes || 0;
      const txB = state.diag?.tx_bytes || 0;
      sessEl.textContent = `↓ ${App.fmtBytes(rxB)} · ↑ ${App.fmtBytes(txB)}`;
    }
    if (peak < 1) {
      $("spark-area")?.setAttribute("d", "");
      $("spark-line")?.setAttribute("d", `M 0 ${h - 4} L ${w} ${h - 4}`);
      $("spark-tx-line")?.setAttribute("d", `M 0 ${h - 4} L ${w} ${h - 4}`);
      return;
    }
    const maxV = Math.max(peak, 1024);
    const rxPath = App.buildCurvePath(rxData, maxV, w, h);
    const txPath = App.buildCurvePath(txData, maxV, w, h);
    $("spark-line")?.setAttribute("d", rxPath);
    $("spark-area")?.setAttribute("d", `${rxPath} L ${w} ${h} L 0 ${h} Z`);
    $("spark-tx-line")?.setAttribute("d", txPath);
  }
  function renderHome() {
    const crashBanner = $("crash-notice-banner");
    if (crashBanner) {
      const notice = state.crashNotice;
      crashBanner.classList.toggle("hidden", !notice);
      if (notice && $("crash-notice-text")) {
        const ts = notice.timestamp ? new Date(notice.timestamp * 1000).toLocaleString() : "";
        const summary = notice.summary || tr("home.crash_desc", "Netd 上次退出时捕获到异常日志，建议导出脱敏诊断包以便排查");
        $("crash-notice-text").textContent = ts ? `${ts} · ${summary}` : summary;
      }
    }
    const subBanner = $("sub-alert-banner");
    if (subBanner) {
      const subWarnings = [];
      if (!state.subAlertDismissed) {
        (state.store?.subscriptions || []).forEach((s) => {
          const t = s.traffic;
          if (!t) return;
          const used = (t.upload || 0) + (t.download || 0);
          const total = t.total || 0;
          const issues = [];
          if (total > 0 && used / total >= 0.85) {
            const pct = Math.min(100, Math.round((used / total) * 100));
            issues.push(isEn() ? `quota ${pct}% used` : `流量已用 ${pct}%`);
          }
          if (t.expire) {
            const daysLeft = Math.ceil((t.expire * 1000 - Date.now()) / 86400000);
            if (daysLeft <= 0) issues.push(isEn() ? "expired" : "已过期");
            else if (daysLeft <= 7) issues.push(isEn() ? `expires in ${daysLeft}d` : `${daysLeft} 天后到期`);
          }
          if (issues.length) subWarnings.push(`${s.name} (${issues.join(", ")})`);
        });
      }
      subBanner.classList.toggle("hidden", !subWarnings.length);
      if (subWarnings.length && $("sub-alert-text")) {
        $("sub-alert-text").textContent = subWarnings.join(" · ");
      }
    }
    const { socks: socksPort, http: httpPort } = App.localPorts();
    const portBtn = $("home-takeover-seg")?.querySelector('[data-take="port"]');
    if (portBtn) {
      portBtn.title = isEn()
        ? `Start local SOCKS5 :${socksPort} / HTTP :${httpPort} only without touching OS proxy`
        : `仅启动本地 SOCKS5 :${socksPort} / HTTP :${httpPort} 端口，不改动系统代理（适合 SwitchyOmega / 终端）`;
    }
    const phase = state.diag?.phase || null;
    const active = App.isPhaseActive(phase);
    const spActive = !!state.sysproxy?.journal_active;
    const portActive = !active && !spActive && !!state.localCoreRunning;
    const engaged = active || spActive || portActive;
    const preferred = state.store.routing?.takeover_mode;
    const prefTake = active ? "tun" : spActive ? "sysproxy" : portActive ? "port"
      : ["sysproxy", "port", "tun"].includes(preferred) ? preferred : "sysproxy";

    const power = $("hero-power-switch");
    power.disabled = state.busyPower || state.busySetup;
    power.classList.toggle("busy", state.busyPower || state.busySetup);
    App.setSwitch(power, engaged);

    const nodes = state.store.nodes || [];
    const activeNode = nodes.find((n) => n.id === state.store.active_id);
    const activeLat = activeNode ? state.latencies[activeNode.id] : null;
    const isAdv = !!App.isAdvancedMode?.();
    const inferredEngine = (() => {
      if (!activeNode) return null;
      const pk = App.protoInfo(activeNode).key;
      if (pk === "hysteria2") return "hysteria2";
      if (App.nodeRequiresSingbox(activeNode)) return "sing-box";
      return "xray";
    })();
    const activeEngine = active
      ? (state.diag?.engine || inferredEngine)
      : (spActive || portActive)
        ? (state.localCoreEngine || inferredEngine)
        : null;
    const engineTag = activeEngine ? ` · ${activeEngine}` : "";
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
        ? (typeof activeLat === "number" ? `${activeLat}ms` : App.protoInfo(activeNode).label)
        : "";
    }

    const restoring = String(phase).toLowerCase() === "restoring";
    const busy = state.busySetup || state.busyPower;
    const showDiagErr = !!state.diag?.last_error && (restoring || active || prefTake === "tun");
    const fault = restoring || !!takeErr || showDiagErr;
    const faultPanel = $("hero-fault");
    faultPanel.hidden = !fault || busy;
    if (!fault || busy) faultPanel.querySelector("details").open = false;
    const pending = state.diag?.pending_journal_changes ?? 0;
    const rawDetail = restoring
      ? state.diag?.last_error || takeErr || (isEn() ? "Open Maintenance to retry recovery." : "前往维护与诊断重试恢复。")
      : takeErr || (showDiagErr ? state.diag?.last_error : "") || "";
    const isMissingSrs = !restoring && /sing-box rule set unavailable|\.srs/i.test(rawDetail);
    $("hero-fault-title").textContent = restoring
      ? (isEn() ? `Recovery required · ${pending} pending` : `需要恢复网络 · 待恢复 ${pending} 项`)
      : takeErr ? (isEn() ? "Connection operation failed" : "连接操作失败")
        : (isEn() ? "Service details" : "服务提示");
    $("hero-fault-detail").textContent = App.formatServiceError(rawDetail);
    const faultBtn = $("hero-fault-maint");
    faultBtn.dataset.action = restoring ? "recover" : isMissingSrs ? "sync-geo" : "diag";
    faultBtn.textContent = restoring
      ? (isEn() ? "Open recovery" : "前往网络恢复")
      : isMissingSrs
        ? (isEn() ? "Sync rule sets" : "同步规则库")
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
      ? (isAdv
        ? `${isEn() ? "Wintun · Full system" : "Wintun · 全系统接管"}${engineTag}${chainTag}`
        : (isEn() ? "All apps protected via TUN" : "全部应用已通过虚拟网卡保护"))
      : spActive
        ? (isAdv
          ? `WinINet · ${state.sysproxy?.server || `127.0.0.1:${httpPort}`}${engineTag}${chainTag}`
          : (isEn() ? "Browsers & desktop apps proxied" : "浏览器与日常应用已走代理"))
        : portActive
          ? `SOCKS5 :${socksPort} / HTTP :${httpPort}${engineTag}${chainTag}`
          : !activeNode
            ? (isEn() ? "Import or select a node" : "导入或选择节点")
            : (isEn() ? "Flip the switch on the left to connect" : "点击左侧开关开启保护");

    $("home-takeover-seg")?.querySelectorAll("[data-take]").forEach((b) => {
      b.classList.toggle("active", b.dataset.take === prefTake);
      b.disabled = state.busyPower || state.busySetup;
      if (b.dataset.take === "port") {
        b.style.display = (!App.isAdvancedMode?.() && prefTake === "port") ? "inline-flex" : "";
      }
    });
    const timerEl = $("hero-timer");
    if (engaged && state.diag?.uptime_secs != null) {
      timerEl.textContent = App.fmtUptime(state.diag.uptime_secs);
      timerEl.classList.remove("standby");
    } else {
      timerEl.textContent = restoring ? "" : prefTake === "tun" ? "TUN · IDLE" : `:${socksPort} / :${httpPort}`;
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
      ? `${App.protoInfo(activeNode).label} · ${activeNode.host}:${activeNode.port}`
      : "";
    $("home-route-address").textContent = endpoint;
    $("home-route-node").title = activeNode ? `${activeNode.name} · ${endpoint}` : "";
    $("home-route-latency").textContent = typeof activeLat === "number" ? `${activeLat} ms`
      : activeLat === "timeout" ? (isEn() ? "Timeout" : "超时") : "—";
    const enabledGroups = (state.store.routing?.route_groups || []).filter((group) => group.enabled).length;
    $("home-route-groups").textContent = isEn()
      ? `${enabledGroups} active groups →` : `${enabledGroups} 个启用路由组 →`;

    const rxP = App.fmtBytesParts(state.rxSpeed);
    const txP = App.fmtBytesParts(state.txSpeed);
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
    const exitOverride = state.exitProbe?.reachable ? (state.exitProbe.route_override || "") : "";
    exitEl.dataset.result = exitError ? "error" : state.exitProbe?.reachable ? "ok" : "pending";
    $("home-exit-error").textContent = exitError
      ? (engaged ? (isEn() ? "Proxy is still running. Check the node or retry exit probe." : "代理仍在运行。请检查节点或重试出口检测。") : (isEn() ? "Check local network and retry." : "请检查本机网络后重试。"))
      : exitOverride;
    $("home-exit-error").title = exitError ? state.exitProbe.error || "" : exitOverride;

    const r = state.store.routing || {};
    App.setSwitch($("sw-home-dns"), !!r.strict_dns);
    App.setSwitch($("sw-home-lock"), !!r.exit_lock);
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
          modeTag.textContent = isAdv ? "WFP TUN" : (isEn() ? "Full TUN" : "全局网卡");
        }
      } else if (prefTake === "port") {
        modeTag.textContent = isEn() ? "Local Port" : "本地端口";
        modeTag.classList.add("neutral");
      } else {
        modeTag.textContent = isAdv
          ? tr("home.no_uac", "免 UAC")
          : tr("home.ready_tag", "即开即用");
      }
    }
    const curStrat = r.node_strategy || (r.auto_failover ? "failover" : "fixed");
    $("home-strategy-seg")?.querySelectorAll(".mseg-btn").forEach((b) => b.classList.toggle("active", b.dataset.strat === curStrat));

    // Quick nodes list (5 in spacious Simple Mode 2-col layout, 4 in Advanced Mode)
    const list = $("home-node-list");
    if (list) {
      const quickLimit = isAdv ? 4 : 5;
      const topQuick = App.sortedNodes().slice(0, quickLimit);
      if ($("home-nodes-count")) {
        $("home-nodes-count").textContent = nodes.length ? `${topQuick.length}/${nodes.length}` : "";
      }
      if (!topQuick.length) {
        list.innerHTML = `<div class="onboard-box">
          <div class="onboard-steps">
            <div class="onboard-step"><span class="onboard-num">1</span><span>${isEn() ? "Paste a subscription URL or import from clipboard" : "粘贴订阅链接或从剪贴板导入节点"}</span></div>
            <div class="onboard-step"><span class="onboard-num">2</span><span>${isEn() ? "Test latencies and select the fastest node" : "自动测速并选出最快出口节点"}</span></div>
            <div class="onboard-step"><span class="onboard-num">3</span><span>${isEn() ? "Flip the top-left switch to connect" : "拨动左上角实体开关开启保护"}</span></div>
          </div>
          <div class="onboard-actions">
            <button class="btn-jade sm" id="btn-empty-paste">${isEn() ? "Import Clipboard" : "剪贴板一键导入"}</button>
            <button class="btn-soft sm" id="btn-empty-import">${isEn() ? "Add Subscription" : "输入订阅链接"}</button>
            <button class="btn-soft sm" id="btn-empty-oobe">${isEn() ? "Setup Wizard" : "2 步上手向导"}</button>
          </div>
        </div>`;
        $("btn-empty-paste")?.addEventListener("click", App.doPasteImport);
        $("btn-empty-import")?.addEventListener("click", () => {
          App.switchPage("nodes");
          $("import-drawer").classList.remove("hidden");
          $("input-sub-url")?.focus();
        });
        $("btn-empty-oobe")?.addEventListener("click", () => App.openOobeModal?.(1));
      } else {
        list.innerHTML = topQuick.map((n) => {
          const isSel = n.id === state.store.active_id;
          const lv = state.latencies[n.id];
          const tier = App.latencyTier(lv);
          const msTxt = typeof lv === "number" ? `${lv}ms` : lv === "timeout" ? (isEn() ? "Timeout" : "超时") : "--";
          const sp = state.nodeSpeeds?.[n.id];
          const spHtml = sp?.ok
            ? `<span class="speed-badge ${App.speedTier(sp)} mono">${App.escapeHtml(App.formatSpeedMbps(sp.mbps))}</span>`
            : "";
          const pi = App.protoInfo(n);
          return `<div class="qnode-row ${isSel ? "active" : ""}" data-id="${App.escapeHtml(n.id)}" role="button" tabindex="0">
            <span class="qnode-name" title="${App.escapeHtml(n.name)}">${App.escapeHtml(n.name)}</span>
            <span class="qnode-proto">${App.escapeHtml(pi.label)}</span>
            <span class="lat-badge ${tier} mono" title="${App.escapeHtml(App.latencyTooltip(n.id))}"><i class="lat-dot"></i>${msTxt}</span>
            ${spHtml}
            <span class="active-dot ${isSel ? "on" : ""}"></span>
          </div>`;
        }).join("");
        list.querySelectorAll(".qnode-row").forEach((el) => {
          el.addEventListener("click", () => App.doSwitchNode(el.dataset.id));
          el.addEventListener("keydown", (e) => {
            if (e.key === "Enter" || e.key === " ") {
              e.preventDefault();
              App.doSwitchNode(el.dataset.id);
            }
          });
        });
      }
    }

    syncLatencyButtons("home", nodes.length > 0);
  }

  function formatPingBusyText() {
    const p = state.pingProgress;
    if (p && p.total > 0 && p.done > 0) {
      return isEn() ? `Testing ${p.done}/${p.total}…` : `测延迟 ${p.done}/${p.total}…`;
    }
    return tr("home.testing", "测延迟中…");
  }

  function syncLatencyButtons(surface, hasNodes) {
    const testButton = $(`btn-${surface}-ping`);
    const switchButton = $(`btn-${surface}-fastest`);
    const pickFastestMenuBtn = surface === "nodes" ? $("btn-nodes-pick-fastest") : null;
    if (testButton) {
      testButton.disabled = !!state.busyPing || !hasNodes;
      testButton.textContent = state.busyPing === "measure"
        ? formatPingBusyText()
        : (surface === "nodes" ? tr("nodes.btn_ping", "测延迟") : tr("home.btn_ping", "测延迟"));
    }
    if (switchButton) {
      switchButton.disabled = !!state.busyPing || !hasNodes;
      switchButton.textContent = state.busyPing === "switch"
        ? (isEn() ? "Finding fastest…" : "正在选最快…")
        : tr("home.btn_fastest", "自动选最快");
    }
    if (pickFastestMenuBtn) {
      pickFastestMenuBtn.disabled = !!state.busyPing || !hasNodes;
    }
  }

  function renderNodes() {
    const nodes = state.store.nodes || [];
    syncLatencyButtons("nodes", nodes.length > 0);
    const regionCounts = {};
    nodes.forEach((n) => { const rg = App.detectRegion(n.name); regionCounts[rg] = (regionCounts[rg] || 0) + 1; });
    const order = ["香港", "日本", "新加坡", "台湾", "美国", "韩国", "欧洲", "其他"].filter((r) => regionCounts[r]);

    const rp = $("region-pills");
    rp.innerHTML = `<button class="pill-chip ${state.regionFilter === "all" ? "active" : ""}" data-reg="all">${App.escapeHtml(tr("nodes.all_regions", "全部"))} ${nodes.length ? `<span class="mono">${nodes.length}</span>` : ""}</button>` +
      order.map((r) => `<button class="pill-chip ${state.regionFilter === r ? "active" : ""}" data-reg="${r}">${App.escapeHtml(App.regionLabel(r))} <span class="mono">${regionCounts[r]}</span></button>`).join("");
    rp.querySelectorAll("button").forEach((b) => b.addEventListener("click", () => { state.regionFilter = b.dataset.reg; renderNodes(); }));

    const subs = state.store.subscriptions || [];
    if (subs.length > 0) {
      $("sub-strip").classList.remove("hidden");
      const sp = $("sub-pills");
      sp.innerHTML = `<button class="pill-chip ${state.subFilter === "all" ? "active" : ""}" data-sub="all">${App.escapeHtml(tr("nodes.all_subs", "全部订阅"))} (${subs.length})</button>` +
        subs.map((s) => `<span class="sub-chip-wrap"><button class="pill-chip ${state.subFilter === s.id ? "active" : ""}" data-sub="${App.escapeHtml(s.id)}">${App.escapeHtml(s.name)}</button><button class="sub-del-btn" data-delsub="${App.escapeHtml(s.id)}" title="${isEn() ? "Remove subscription" : "移除订阅"}">×</button></span>`).join("");
      sp.querySelectorAll("[data-sub]").forEach((b) => b.addEventListener("click", () => { state.subFilter = b.dataset.sub; renderNodes(); }));
      sp.querySelectorAll("[data-delsub]").forEach((b) => b.addEventListener("click", async () => {
        try {
          state.store = await invoke("remove_subscription", { id: b.dataset.delsub });
          if (state.subFilter === b.dataset.delsub) state.subFilter = "all";
          App.toast(isEn() ? "Subscription removed" : "已移除订阅源");
          App.renderAll();
        } catch (err) { App.toast(String(err), true); }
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
      const relUpd = App.fmtRelativeTime(curSub.last_updated_secs);
      const updSuffix = relUpd ? ` · ${relUpd}` : "";
      const alertHtml = alerts.map((a) => `<span class="sub-alert-pill">${App.escapeHtml(a)}</span>`).join("");
      const baseTxt = total > 0
        ? `${curSub.name} (${subNodeCount}) · ${isEn() ? "Used" : "已用"} ${App.fmtBytes(used)} / ${App.fmtBytes(total)}${expTxt}${updSuffix}`
        : `${curSub.name} · ${subNodeCount} ${isEn() ? "nodes" : "个节点"}${expTxt}${updSuffix}`;
      $("sub-strip-label").innerHTML = `${App.escapeHtml(baseTxt)}${alertHtml}`;
      $("sub-progress-track")?.classList.toggle("hidden", total <= 0);
      if (total > 0) {
        $("sub-progress-fill").style.width = `${Math.max(4, Math.min(100, ratio * 100))}%`;
        $("sub-progress-fill").classList.toggle("warn", alerts.length > 0);
      }
    } else {
      $("sub-strip").classList.add("hidden");
    }

    const pp = $("proto-pills");
    const presentProtos = new Set(nodes.map((n) => App.protoInfo(n).key));
    if (state.protoFilter !== "all" && !presentProtos.has(state.protoFilter)) {
      state.protoFilter = "all";
    }
    const allProtoDefs = [["vless", "VLESS"], ["vmess", "VMess"], ["trojan", "Trojan"], ["hysteria2", "Hysteria2"], ["any_tls", "AnyTLS"], ["tuic", "TUIC"], ["shadow_tls", "ShadowTLS"], ["shadowsocks", "SS"], ["hysteria1", "Hysteria1"], ["ssh", "SSH"], ["wireguard", "WireGuard"], ["masque", "MASQUE"], ["http", "HTTP"], ["socks5", "SOCKS5"]];
    const protos = [["all", tr("nodes.all_protos", "全部协议")], ...allProtoDefs.filter(([k]) => presentProtos.has(k))];
    const protoSelectHtml = protos.length > 2
      ? `<select class="compact-select" id="node-protocol-filter" aria-label="${App.escapeHtml(tr("nodes.all_protos", "筛选节点协议"))}">
          ${protos.map(([key, label]) => `<option value="${key}" ${state.protoFilter === key ? "selected" : ""}>${App.escapeHtml(label)}</option>`).join("")}
        </select>`
      : "";
    pp.innerHTML = protoSelectHtml +
      `<button class="pill-chip ${state.sortLatency ? "active" : ""}" id="chip-sort-lat">${App.escapeHtml(tr("nodes.sort_lat", "按延迟排序"))}</button>` +
      `<button class="pill-chip ${state.onlyPinned ? "active" : ""}" id="chip-only-pin">${App.escapeHtml(tr("nodes.only_pin", "★ 仅收藏"))}</button>` +
      `<button class="pill-chip ${state.hideTimeout ? "active" : ""}" id="chip-hide-to">${App.escapeHtml(tr("nodes.hide_to", "隐藏超时"))}</button>`;
    $("node-protocol-filter")?.addEventListener("change", (event) => {
      state.protoFilter = event.target.value;
      renderNodes();
      $("node-protocol-filter")?.focus();
    });
    $("chip-sort-lat").addEventListener("click", () => { state.sortLatency = !state.sortLatency; localStorage.setItem("netd.sortLatency", state.sortLatency ? "1" : "0"); renderNodes(); });
    $("chip-only-pin").addEventListener("click", () => { state.onlyPinned = !state.onlyPinned; renderNodes(); });
    $("chip-hide-to").addEventListener("click", () => { state.hideTimeout = !state.hideTimeout; localStorage.setItem("netd.hideTimeout", state.hideTimeout ? "1" : "0"); renderNodes(); });

    const pins = new Set(state.store.pinned_ids || []);
    const list = App.getFilteredNodes();

    const isListView = state.nodesView === "list";
    $("btn-nodes-view-card")?.classList.toggle("active", !isListView);
    $("btn-nodes-view-list")?.classList.toggle("active", isListView);

    const grid = $("nodes-grid");
    grid.classList.toggle("list-view", isListView);
    const selected = nodes.find((node) => node.id === state.store.active_id);
    $("nodes-primary-label").textContent = selected?.name || tr("home.no_node", "未选节点");
    $("nodes-primary-label").title = selected?.name || "";
    $("nodes-filter-count").textContent = isEn() ? `${list.length} of ${nodes.length} shown` : `显示 ${list.length} / ${nodes.length} 个节点`;
    const prog = state.pingProgress;
    const progSuffix = prog && prog.total > 0 && prog.done > 0 ? ` ${prog.done}/${prog.total}` : "";
    $("nodes-batch-result").textContent = state.busyPing === "measure"
      ? (isEn() ? `Testing node latencies${progSuffix}…` : `正在测量节点延迟${progSuffix}…`)
      : state.busyPing === "switch"
        ? (isEn() ? `Finding the fastest node${progSuffix}…` : `正在测量并选择最快节点${progSuffix}…`)
        : state.nodeBatchResult;
    if (!list.length) {
      grid.innerHTML = `<div class="card empty-box" style="grid-column:1/-1">${isEn() ? "No matching nodes · Click Import to add a subscription or node URI" : "暂无匹配的节点 · 点击「导入」或直接粘贴订阅链接"}</div>`;
      return;
    }
    grid.innerHTML = list.map((n) => {
      const isSel = n.id === state.store.active_id;
      const isPin = pins.has(n.id);
      const pi = App.protoInfo(n);
      const supported = App.isNodeRenderSupported(n);
      const needsSb = App.nodeRequiresSingbox(n) && !state.env.singbox_ready;
      const pinging = state.busyPingNodes.has(n.id);
      const speeding = state.busySpeedNodes.has(n.id);
      const lv = state.latencies[n.id];
      const latTier = pinging ? "idle" : App.latencyTier(lv);
      const msTxt = pinging
        ? (isEn() ? "Ping…" : "测延迟…")
        : typeof lv === "number" ? `${lv}ms` : lv === "timeout" ? (isEn() ? "Timeout" : "超时") : (isEn() ? "Ping" : "测延迟");
      const sp = state.nodeSpeeds?.[n.id];
      const spdTier = speeding ? "idle" : App.speedTier(sp);
      const spdTxt = speeding
        ? (isEn() ? "Testing…" : "测速中…")
        : sp?.ok
          ? App.formatSpeedMbps(sp.mbps)
          : sp && !sp.ok
            ? (isEn() ? "Failed" : "失败")
            : (isEn() ? "Speed" : "测速");
      const spdTitle = speeding
        ? (isEn() ? "Measuring download speed for this node…" : "正在单独测试该节点下行速度…")
        : sp?.ok
          ? (isEn() ? `Download ${App.formatSpeedMbps(sp.mbps)} · Click to retest (won't disrupt active connection)` : `实测下行 ${App.formatSpeedMbps(sp.mbps)} · 点击重测（不中断当前连接）`)
          : sp && !sp.ok
            ? (sp.error ? `${sp.error} · ${isEn() ? "Click to retry" : "点击重试"}` : (isEn() ? "Speed test failed · Click to retry" : "测速失败 · 点击重试"))
            : (isEn() ? "Test download speed for this node (won't interrupt active connection)" : "单独测试该节点下行速度（不中断当前连接）");
      const safeId = App.escapeHtml(n.id);
      const avail = App.nodeAvailability(n.id);
      const availHtml = avail.count >= 3
        ? `<span class="node-avail-pill mono adv-only" title="${App.escapeHtml(isEn() ? `Availability ${avail.pct}% (${avail.okCount}/${avail.count})` : `历史可用率 ${avail.pct}% (${avail.okCount}/${avail.count})`)}">${avail.pct}%</span>`
        : "";
      const hostTitle = `${n.name} · ${n.host}:${n.port}`;
      return `<div class="card node-card ${isSel ? "active" : ""} ${supported && !isSel ? "selectable" : ""}" data-id="${safeId}">
        <div class="node-card-top">
          <button class="star-btn ${isPin ? "pinned" : ""}" data-pin="${safeId}" title="${isEn() ? "Pin node" : "置顶收藏"}">${isPin ? "★" : "☆"}</button>
          <span class="node-card-name" title="${App.escapeHtml(hostTitle)}">${App.escapeHtml(n.name)}</span>
          ${isSel ? `<span class="node-active-badge">${isEn() ? "Active" : "使用中"}</span>` : ""}
        </div>
        <div class="node-host-line mono adv-only" title="${App.escapeHtml(n.host)}:${n.port}">${App.escapeHtml(n.host)}:${n.port}</div>
        <div class="node-card-mid">
          <div class="node-pills-wrap">
            <span class="proto-pill">${pi.label}</span>${n.dialer_proxy_id ? `<span class="proto-pill" title="${isEn() ? "Chained relay proxy" : "链式代理中转"}">${isEn() ? "Chain" : "链式"}</span>` : ""}${needsSb ? `<span class="proto-pill warn" title="${isEn() ? "Install optional sing-box core in Settings → Maintenance" : "需在「设置 → 维护与诊断」安装 sing-box 扩展核心"}">${App.escapeHtml(tr("nodes.need_sb", "需 sing-box"))}</span>` : ""}${!supported ? `<span class="proto-pill err" title="${App.escapeHtml(tr("nodes.unsupported_select_title", "该协议（MASQUE）当前暂不支持内核渲染"))}">${App.escapeHtml(tr("nodes.unsupported_render", "暂不支持渲染"))}</span>` : ""}
          </div>
          <details class="row-actions node-more">
            <summary class="btn-soft sm">${isEn() ? "More" : "更多"}</summary>
            <div class="row-action-list">
              ${supported ? `<button class="copy-btn" data-qr="${safeId}" title="${isEn() ? "Show QR Code" : "生成分享二维码"}">${isEn() ? "QR" : "二维码"}</button>` : ""}
              <button class="copy-btn" data-share="${safeId}" title="${isEn() ? "Copy share URI" : "复制节点分享链接"}">${isEn() ? "URI" : "分享"}</button>
              <button class="copy-btn" data-edit="${safeId}" title="${isEn() ? "Edit node" : "编辑节点"}">${isEn() ? "Edit" : "编辑"}</button>
              <button class="copy-btn" data-copy="${App.escapeHtml(n.host)}:${n.port}" title="${isEn() ? "Copy server address" : "复制服务器地址"}">${isEn() ? "Copy" : "复制"}</button>
              <button class="del-btn" data-del="${safeId}" title="${isEn() ? "Delete node" : "删除节点"}">×</button>
            </div>
          </details>
        </div>
        <div class="node-card-bot">
          <div class="node-metrics-group">
            <button class="node-lat-btn lat-pill ${latTier} mono" data-ping="${safeId}" data-host="${App.escapeHtml(n.host)}" data-port="${n.port}" ${pinging ? "disabled" : ""} title="${App.escapeHtml(App.latencyTooltip(n.id))}"><i class="lat-dot"></i><span>${msTxt}</span></button>
            <button class="node-speed-btn speed-pill ${spdTier} mono" data-speedtest="${safeId}" ${speeding || !supported ? "disabled" : ""} title="${App.escapeHtml(spdTitle)}">${App.escapeHtml(spdTxt)}</button>
            ${availHtml}
          </div>
          ${isSel
            ? `<span class="node-selected list-only-active">${isEn() ? "Active" : "使用中"}</span>`
            : (!supported
              ? `<button class="btn-soft sm" data-select-node="${safeId}" disabled title="${App.escapeHtml(tr("nodes.unsupported_select_title", "该协议（MASQUE）当前暂不支持内核渲染"))}">${isEn() ? "Unsupported" : "暂不支持"}</button>`
              : `<button class="btn-soft sm" data-select-node="${safeId}">${isEn() ? "Select" : "选用"}</button>`)}
        </div>
      </div>`;
    }).join("");

    grid.querySelectorAll(".node-card.selectable").forEach((card) => {
      card.addEventListener("click", (e) => {
        if (e.target.closest("button, details, summary, a, input")) return;
        App.doSwitchNode(card.dataset.id);
      });
    });
    grid.querySelectorAll(".node-more").forEach((det) => {
      det.addEventListener("toggle", () => {
        if (!det.open) return;
        grid.querySelectorAll(".node-more[open]").forEach((other) => {
          if (other !== det) other.open = false;
        });
      });
    });
    grid.querySelectorAll("[data-select-node]").forEach((button) => {
      button.addEventListener("click", (e) => {
        e.stopPropagation();
        App.doSwitchNode(button.dataset.selectNode);
      });
    });
    grid.querySelectorAll("[data-qr]").forEach((b) => b.addEventListener("click", (e) => {
      e.stopPropagation();
      b.closest("details")?.removeAttribute("open");
      App.openNodeQrModal?.(b.dataset.qr);
    }));
    grid.querySelectorAll("[data-pin]").forEach((b) => b.addEventListener("click", async (e) => {
      e.stopPropagation();
      try { state.store = await invoke("toggle_pin", { id: b.dataset.pin }); App.renderAll(); } catch (err) { App.toast(String(err), true); }
    }));
    grid.querySelectorAll("[data-copy]").forEach((b) => b.addEventListener("click", async (e) => {
      e.stopPropagation();
      b.closest("details")?.removeAttribute("open");
      try { await navigator.clipboard.writeText(b.dataset.copy); App.toast(isEn() ? `Copied: ${b.dataset.copy}` : `已复制地址：${b.dataset.copy}`); } catch (err) { App.toast(String(err), true); }
    }));
    grid.querySelectorAll("[data-share]").forEach((b) => b.addEventListener("click", async (e) => {
      e.stopPropagation();
      b.closest("details")?.removeAttribute("open");
      try {
        const uri = await invoke("export_node_uri", { id: b.dataset.share });
        await navigator.clipboard.writeText(uri);
        App.toast(isEn() ? "Share URI copied to clipboard" : "已复制节点分享链接到剪贴板");
      } catch (err) { App.toast(String(err), true); }
    }));
    grid.querySelectorAll("[data-edit]").forEach((b) => b.addEventListener("click", (e) => {
      e.stopPropagation();
      b.closest("details")?.removeAttribute("open");
      openNodeEditor(b.dataset.edit);
    }));
    grid.querySelectorAll("[data-del]").forEach((b) => b.addEventListener("click", async (e) => {
      e.stopPropagation();
      try { state.store = await invoke("remove_node", { id: b.dataset.del }); App.renderAll(); } catch (err) { App.toast(String(err), true); }
    }));
    grid.querySelectorAll("[data-speedtest]").forEach((b) => b.addEventListener("click", (e) => {
      e.stopPropagation();
      App.doSpeedTestNode(b.dataset.speedtest);
    }));
    grid.querySelectorAll("[data-ping]").forEach((b) => b.addEventListener("click", async (e) => {
      e.stopPropagation();
      const id = b.dataset.ping;
      if (state.busyPingNodes.has(id)) return;
      state.busyPingNodes.add(id);
      renderNodes();
      try {
        const ms = await invoke("ping_node", { id, host: b.dataset.host, port: Number(b.dataset.port) });
        App.recordLatency(id, ms);
        const routing = state.store.routing || (state.store.routing = {});
        const cached = { ...(routing.node_latencies || {}) };
        if (typeof ms === "number" && Number.isFinite(ms)) cached[id] = ms;
        else delete cached[id];
        routing.node_latencies = cached;
      } catch (err) {
        App.toast(String(err), true);
      } finally {
        state.busyPingNodes.delete(id);
        App.renderAll();
      }
    }));
  }
  function renderTrafficHistory() {
    const wrap = $("history-bars");
    if (!wrap) return;
    const hist = App.loadTrafficHistory();
    const days = [];
    for (let i = 6; i >= 0; i--) {
      const key = App.todayKey(i);
      const entry = hist[key] || { rx: 0, tx: 0 };
      days.push({ key, label: i === 0 ? (isEn() ? "Today" : "今日") : key.slice(5), rx: entry.rx || 0, tx: entry.tx || 0, total: (entry.rx || 0) + (entry.tx || 0), isToday: i === 0 });
    }
    const maxVal = Math.max(...days.map((d) => d.total), 1);
    const sum7 = days.reduce((acc, d) => acc + d.total, 0);
    const todayTotal = days[days.length - 1].total;
    if ($("history-summary-text")) {
      $("history-summary-text").textContent = isEn()
        ? `Today ${App.fmtBytes(todayTotal)} · 7d Total ${App.fmtBytes(sum7)}`
        : `今日 ${App.fmtBytes(todayTotal)} · 7 日累计 ${App.fmtBytes(sum7)}`;
    }
    wrap.innerHTML = days.map((d) => {
      const pct = d.total > 0 ? Math.max(8, Math.round((d.total / maxVal) * 100)) : 4;
      const tip = `${d.key} · ${isEn() ? "Total" : "总计"} ${App.fmtBytes(d.total)} (↓ ${App.fmtBytes(d.rx)} / ↑ ${App.fmtBytes(d.tx)})`;
      return `<div class="hbar-col ${d.isToday ? "today" : ""}" title="${App.escapeHtml(tip)}">
        <div class="hbar-track"><div class="hbar-fill ${d.total === 0 ? "zero" : ""}" style="height:${pct}%"></div></div>
        <span class="hbar-lbl mono">${App.escapeHtml(d.label)}</span>
      </div>`;
    }).join("");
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
    App.restoreModalFocus();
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
        ? `${cnt} ${nodeUnit} · ${en ? "Used" : "已用"} ${App.fmtBytes(used)} / ${App.fmtBytes(total)}${exp}`
        : `${cnt} ${nodeUnit}${exp}`;
      return `<div class="sub-edit-card" data-sub-card="${App.escapeHtml(s.id)}">
        <div class="field-2col">
          <div class="field-row" style="max-width:180px"><label>${en ? "Subscription Name" : "订阅名称"}</label><input type="text" class="sub-ed-name" value="${App.escapeHtml(s.name)}" /></div>
          <div class="field-row"><label>${en ? "Subscription URL" : "订阅链接 (URL)"}</label><input type="text" class="sub-ed-url mono" value="${App.escapeHtml(s.url)}" /></div>
        </div>
        <div class="sub-edit-actions">
          <span class="hw-desc">${App.escapeHtml(meta)}</span>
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
          App.toast(isEn() ? "Subscription updated" : "订阅信息已保存");
          App.renderAll();
          renderSubModalList();
        } catch (err) { App.toast(String(err), true); }
      });
      card.querySelector(".sub-act-refresh").addEventListener("click", async (e) => {
        const btn = e.currentTarget;
        btn.disabled = true; btn.textContent = isEn() ? "Refreshing…" : "刷新中…";
        try {
          const out = await invoke("refresh_one_subscription", { id });
          state.store = out.store;
          App.toast(App.formatImportToast(out));
          App.renderAll();
          renderSubModalList();
        } catch (err) { App.toast(String(err), true); btn.disabled = false; btn.textContent = isEn() ? "Refresh" : "单独刷新"; }
      });
      card.querySelector(".sub-act-copy").addEventListener("click", async () => {
        const url = card.querySelector(".sub-ed-url").value.trim();
        try { await navigator.clipboard.writeText(url); App.toast(isEn() ? "Subscription URL copied" : "已复制订阅链接"); } catch (err) { App.toast(String(err), true); }
      });
      card.querySelector(".sub-act-del").addEventListener("click", async () => {
        try {
          state.store = await invoke("remove_subscription", { id });
          if (state.subFilter === id) state.subFilter = "all";
          App.toast(isEn() ? "Subscription removed" : "已删除该订阅源");
          App.renderAll();
          renderSubModalList();
        } catch (err) { App.toast(String(err), true); }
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
      const p = App.protoInfo(item).label;
      opts.push(`<option value="${App.escapeHtml(item.id)}">[${App.escapeHtml(p)}] ${App.escapeHtml(item.name)}</option>`);
    }
    sel.innerHTML = opts.join("");
    sel.value = resolvedVal;
  }
  function openNodeEditor(nodeId) {
    state.lastModalTrigger = document.activeElement;
    state.createMode = false;
    $("ed-create-proto-row").classList.add("hidden");
    const n = (state.store.nodes || []).find((x) => x.id === nodeId);
    if (!n) return;
    state.editingNode = JSON.parse(JSON.stringify(n));
    $("node-modal-title").textContent = `${isEn() ? "Edit Node" : "编辑节点"} · ${App.protoInfo(n).label}`;
    $("ed-node-name").value = n.name || "";
    $("ed-node-host").value = n.host || "";
    $("ed-node-port").value = n.port || 443;
    const proto = String(n.protocol || "").toLowerCase();
    const hasMethod = proto === "shadowsocks" || proto === "ssh" || proto === "http" || proto === "socks5";
    const hasSecret = ["vless", "vmess", "trojan", "hysteria2", "any_tls", "tuic", "hysteria1", "shadowsocks", "shadow_tls", "ssh", "http", "socks5"].includes(proto);
    $("ed-method-wrap").classList.toggle("hidden", !hasMethod);
    if (hasMethod) {
      if ($("ed-method-label")) {
        $("ed-method-label").textContent = proto === "shadowsocks"
          ? (isEn() ? "Cipher (SS)" : "加密方式（SS）")
          : proto === "ssh"
            ? (isEn() ? "SSH Username" : "SSH 用户名")
            : (isEn() ? "Username (optional)" : "用户名（可选）");
      }
      $("ed-node-method").value = proto === "shadowsocks" ? (n.method || "") : (n.username || "");
    }
    $("ed-secret-wrap").classList.toggle("hidden", !hasSecret);
    if (hasSecret) {
      if ($("ed-secret-label")) {
        $("ed-secret-label").textContent = (proto === "vless" || proto === "vmess")
          ? "UUID"
          : proto === "tuic"
            ? (isEn() ? "UUID[:Password]" : "UUID[:密码]")
            : (proto === "http" || proto === "socks5" || proto === "ssh")
              ? (isEn() ? "Password (optional)" : "密码（可选）")
              : (isEn() ? "Password" : "密码");
      }
      if (proto === "tuic") {
        $("ed-node-secret").value = n.password ? `${n.uuid || ""}:${n.password}` : (n.uuid || "");
      } else if (proto === "vless" || proto === "vmess") {
        $("ed-node-secret").value = n.uuid || "";
      } else if (proto === "hysteria1") {
        $("ed-node-secret").value = n.auth || "";
      } else {
        $("ed-node-secret").value = n.password || "";
      }
    }
    const hasSni = ("sni" in n);
    const hasInsecure = ("allow_insecure" in n);
    $("ed-sni-wrap").classList.toggle("hidden", !hasSni);
    $("ed-insecure-wrap").classList.toggle("hidden", !hasInsecure);
    if (hasSni) $("ed-node-sni").value = n.sni || "";
    if (hasInsecure) App.setSwitch($("ed-node-insecure"), !!n.allow_insecure);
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
    $("ed-node-proto-info").textContent = `${isEn() ? "Protocol" : "协议"} ${App.protoInfo(n).label}${net}`;
    $("node-modal-backdrop").classList.remove("hidden");
    setTimeout(() => $("ed-node-name")?.focus(), 20);
  }
  function closeNodeEditor() {
    if ($("node-modal-backdrop").classList.contains("hidden")) return;
    $("node-modal-backdrop").classList.add("hidden");
    state.editingNode = null;
    App.restoreModalFocus();
  }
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

  function renderProfileSwitcher() {
    const label = $("btn-profile-name");
    if (!label) return;
    const ps = state.profileSets || {};
    const list = Array.isArray(ps.profiles) ? ps.profiles : [];
    const active = list.find((p) => p.id === ps.active_id) || list.find((p) => p.is_active) || list[0];
    if (active && active.name) {
      label.textContent = (active.id === "default" && (active.name === "\u9ed8\u8ba4\u914d\u7f6e" || active.name === "Default"))
        ? tr("nav.profile_default", "默认配置")
        : active.name;
    } else {
      label.textContent = tr("nav.profile_default", "默认配置");
    }
  }

  function renderProfileModal() {
    const box = $("profile-set-list");
    if (!box) return;
    const ps = state.profileSets || {};
    const list = Array.isArray(ps.profiles) ? ps.profiles : [];
    const en = isEn();
    const canDelete = list.length > 1;
    if (!list.length) {
      box.innerHTML = `<div class="empty-box">${en ? "Default profile active" : "当前仅默认配置集"}</div>`;
      return;
    }
    box.innerHTML = list.map((p) => {
      const isAct = p.id === ps.active_id || !!p.is_active;
      const safeId = App.escapeHtml(p.id);
      const displayName = (p.id === "default" && (p.name === "\u9ed8\u8ba4\u914d\u7f6e" || p.name === "Default"))
        ? tr("nav.profile_default", "默认配置")
        : p.name;
      const meta = en
        ? `${p.node_count || 0} nodes · ${p.subscription_count || 0} subs · ${p.route_group_count || 0} groups`
        : `${p.node_count || 0} 个节点 · ${p.subscription_count || 0} 个订阅 · ${p.route_group_count || 0} 个路由组`;
      return `<div class="profile-card ${isAct ? "active" : ""}" data-profile-id="${safeId}">
        <div class="profile-card-info">
          <div class="profile-card-title">
            <span class="user-data">${App.escapeHtml(displayName)}</span>
            ${isAct ? `<span class="tag-proxy">${en ? "Active" : "当前"}</span>` : ""}
          </div>
          <div class="profile-card-meta">${App.escapeHtml(meta)}</div>
          <div class="profile-rename-row hidden" data-rename-row="${safeId}">
            <input type="text" class="profile-rename-input" value="${App.escapeHtml(displayName)}" />
            <button type="button" class="btn-jade sm profile-act-rename-save">${en ? "Save" : "保存"}</button>
            <button type="button" class="btn-soft sm profile-act-rename-cancel">${en ? "Cancel" : "取消"}</button>
          </div>
        </div>
        <div class="profile-card-actions">
          ${!isAct ? `<button type="button" class="btn-jade sm profile-act-switch">${en ? "Switch" : "切换"}</button>` : ""}
          <button type="button" class="btn-soft sm profile-act-rename">${en ? "Rename" : "重命名"}</button>
          <button type="button" class="btn-danger sm profile-act-del" ${canDelete ? "" : "disabled"}>${en ? "Delete" : "删除"}</button>
        </div>
      </div>`;
    }).join("");

    box.querySelectorAll(".profile-card").forEach((card) => {
      const id = card.dataset.profileId;
      const renameRow = card.querySelector(".profile-rename-row");
      const renameIn = card.querySelector(".profile-rename-input");
      card.querySelector(".profile-act-switch")?.addEventListener("click", () => App.doSwitchProfileSet?.(id));
      card.querySelector(".profile-act-rename")?.addEventListener("click", () => {
        renameRow?.classList.remove("hidden");
        renameIn?.focus();
        renameIn?.select();
      });
      card.querySelector(".profile-act-rename-cancel")?.addEventListener("click", () => {
        renameRow?.classList.add("hidden");
      });
      card.querySelector(".profile-act-rename-save")?.addEventListener("click", () => {
        App.doRenameProfileSet?.(id, renameIn?.value || "");
      });
      renameIn?.addEventListener("keydown", (e) => {
        if (e.key === "Enter") { e.preventDefault(); App.doRenameProfileSet?.(id, renameIn.value || ""); }
        else if (e.key === "Escape") { e.stopPropagation(); renameRow?.classList.add("hidden"); }
      });
      card.querySelector(".profile-act-del")?.addEventListener("click", () => App.doDeleteProfileSet?.(id));
    });
  }

  Object.assign(App, { closeNodeEditor, closeSubModal, openNodeEditor, openSubModal, populateDialerSelect, renderHome, renderNodes, renderProfileModal, renderProfileSwitcher, renderSparkline, renderSubModalList, renderTrafficHistory, updateCreateProtoFields });
})();
