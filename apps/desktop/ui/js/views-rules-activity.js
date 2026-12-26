(() => {
  const App = window.NetdApp;
  const { state, $, invoke, tr, isEn, SINGBOX_PROTOS, TRAFFIC_HIST_KEY, themeMediaQuery } = App;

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

  async function handleKillOutcome(res, single) {
    if (res && typeof res === "object") {
      App.toast(res.message || (isEn() ? "Done" : "操作完成"), res.supported === false);
      if (res.restarted_core) {
        await App.pollDiag?.();
      }
    } else {
      const n = Number(res) || 0;
      if (single) {
        App.toast(n > 0 ? (isEn() ? "Connection closed" : "已断开该连接") : (isEn() ? "Already closed" : "该连接已关闭"));
      } else {
        App.toast(n > 0 ? (isEn() ? `Closed ${n} active connections` : `已断开 ${n} 条活跃连接`) : (isEn() ? "No active connections to close" : "当前无活跃连接需要断开"));
      }
    }
    state.conns = await invoke("get_connections");
    renderActivity();
  }

  function renderActivity() {
    const en = isEn();
    const activeTun = App.isPhaseActive(state.diag?.phase);
    const localEng = String(state.diag?.engine || "").toLowerCase();
    const isLocalXrayOrHy2 = !activeTun && state.localCoreRunning && (localEng === "xray" || localEng === "hysteria2");
    $("act-tun-hint")?.classList.toggle("hidden", state.actTab !== "conns" || activeTun);
    if (!activeTun) {
      const titleEl = $("act-tun-hint-title");
      const descEl = $("act-tun-hint-desc");
      if (titleEl && descEl) {
        if (localEng === "xray") {
          titleEl.textContent = tr("act.tun_hint_xray_title", en ? "Local Xray System Proxy Mode (showing access log history)" : "当前为本地 Xray 系统代理模式（展示最近访问日志）");
          descEl.textContent = tr("act.tun_hint_xray_desc", en ? "Xray in System Proxy mode does not expose live per-connection bytes or single-kill; use Reset All Connections or switch to TUN" : "系统代理下的 Xray 不支持单连接字节统计与精准单条断开，可点右上“重置全部连接”或切换 TUN 网卡模式");
        } else if (localEng === "hysteria2") {
          titleEl.textContent = tr("act.tun_hint_hy2_title", en ? "Local Hysteria2 System Proxy Mode (totals & uptime only)" : "当前为本地 Hysteria2 系统代理模式（展示内核总流量与运行时长）");
          descEl.textContent = tr("act.tun_hint_hy2_desc", en ? "Hysteria2 does not report individual connections; switch to TUN mode for per-connection monitoring and kill" : "Hysteria2 客户端不暴露单连接明细，如需逐条连接观测与精细规则控制请切换 TUN 模式");
        } else if (localEng === "sing-box") {
          titleEl.textContent = tr("act.tun_hint_sb_title", en ? "Local sing-box System Proxy Mode (live Clash API active)" : "当前为本地 sing-box 系统代理模式（支持 Clash API 实时管控）");
          descEl.textContent = tr("act.tun_hint_sb_desc", en ? "Live session list and single-connection kill are active; switch to TUN mode to capture CLI, WSL2, or Docker traffic" : "可实时查看与精准断开单条代理连接；如需对不走系统代理的 CLI/WSL/Docker 全接管可切换 TUN 模式");
        } else {
          titleEl.textContent = tr("act.tun_hint_title", en ? "Local Proxy Mode (showing core connection log)" : "当前为代理端口模式（已展示内核连接记录）");
          descEl.textContent = tr("act.tun_hint_desc", en ? "Switch to TUN NIC mode for per-process tracking, live byte counters, and FakeIP" : "如需按 Windows 进程名追踪、逐连接实时流量统计或 FakeIP，可切换到 TUN 网卡模式");
        }
      }
    }
    $("traffic-history-card")?.classList.toggle("hidden", state.actTab !== "conns");
    const historyOnly = (state.diag?.engine === "xray" && !activeTun)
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
    $("stat-total").textContent = App.fmtBytes(total);
    $("dot-only-active").classList.toggle("on", state.onlyActiveConns);

    const rbEl = $("act-route-breakdown");
    if (rbEl) {
      if (state.actTab !== "conns" || !state.conns.length) {
        rbEl.classList.add("hidden");
        rbEl.innerHTML = "";
      } else {
        const counts = { proxy: 0, direct: 0, block: 0 };
        const byGroup = new Map();
        state.conns.forEach((c) => {
          const outcome = classifyConnOutcome(c);
          counts[outcome] += 1;
          const label = String(c.outbound || c.route || outcome);
          byGroup.set(label, (byGroup.get(label) || 0) + 1);
        });
        const topGroups = Array.from(byGroup.entries()).sort((a, b) => b[1] - a[1]).slice(0, 3);
        const chips = [
          `<span class="rb-chip proxy mono">${en ? "Proxy" : "代理"} ${counts.proxy}</span>`,
          `<span class="rb-chip mono">${en ? "Direct" : "直连"} ${counts.direct}</span>`,
          ...(counts.block ? [`<span class="rb-chip block mono">${en ? "Block" : "拦截"} ${counts.block}</span>`] : []),
          ...topGroups.map(([name, cnt]) => `<span class="rb-chip mono"><span class="user-data">${App.escapeHtml(name)}</span> · ${cnt}</span>`),
        ];
        rbEl.innerHTML = chips.join("");
        rbEl.classList.remove("hidden");
      }
    }

    $("btn-copy-logs").classList.toggle("hidden", state.actTab !== "logs");
    const killAllBtn = $("btn-kill-all-conns");
    if (killAllBtn) {
      killAllBtn.classList.toggle("hidden", state.actTab !== "conns" || (historyOnly && !state.localCoreRunning));
      if (isLocalXrayOrHy2) {
        killAllBtn.textContent = tr("act.reset_all", en ? "Reset All Connections" : "重置全部连接");
        killAllBtn.title = tr("act.reset_all_title", en ? "Restart the local proxy core to force-close all connections" : "重启本地代理内核以强制断开全部连接");
      } else {
        killAllBtn.textContent = tr("act.kill_all", en ? "Close All" : "断开全部");
        killAllBtn.title = tr("act.kill_all_title", en ? "Close all active connections" : "断开当前所有活跃连接");
      }
    }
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

      const visibleSlice = rows.slice(0, 200);
      const getRuleTarget = (c) => {
        const destination = String(c.destination || "");
        const bracketedHost = destination.match(/^\[([^\]]+)\](?::\d+)?$/)?.[1];
        return c.host || bracketedHost || destination.replace(/^([^:]+):\d+$/, "$1");
      };
      const visibleTargets = Array.from(new Set(visibleSlice.map(getRuleTarget).filter(Boolean)));
      const allVisibleSelected = visibleTargets.length > 0 && visibleTargets.every((t) => state.selectedConnTargets.has(t));

      const protoHtml = [["all", tr("nodes.all_protos", "全部协议")], ["tcp", "TCP"], ["udp", "UDP"]]
        .map(([k, l]) => `<button class="pill-chip ${state.actProtoFilter === k ? "active" : ""}" data-ap="${k}">${App.escapeHtml(l)}</button>`).join("");
      const routeHtml = [
        ["all", en ? "All Routes" : "全部出站"],
        ["proxy", en ? "Proxy" : "代理"],
        ["direct", en ? "Direct" : "直连"],
        ["block", en ? "Block" : "拦截"],
      ].map(([k, l]) => `<button class="pill-chip ${state.actRouteFilter === k ? "active" : ""}" data-ar="${k}">${App.escapeHtml(l)}</button>`).join("");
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
        const emptyMsg = !activeTun && state.localCoreRunning && localEng === "hysteria2"
          ? (en ? "Hysteria2 local System Proxy reports aggregate traffic & uptime only (no per-connection list)" : "本地 Hysteria2 系统代理仅上报总流量与运行时长，暂不暴露逐条连接列表")
          : (en ? "No matching connections" : "暂无匹配的连接记录");
        box.innerHTML = `<div class="empty-box">${emptyMsg}</div>`;
        return;
      }
      box.innerHTML = visibleSlice.map((c) => {
        const destination = String(c.destination || "");
        const ruleTarget = getRuleTarget(c);
        const portMatch = destination.match(/:(\d+)$/)?.[1];
        const traceTarget = c.host && portMatch ? `${c.host}:${portMatch}` : (c.host || destination);
        const traceApp = c.process_name && !c.from_access_log ? c.process_name : "";
        const isSelected = !!ruleTarget && state.selectedConnTargets.has(ruleTarget);
        const isDrawerActive = state.selectedConnId !== null && Number(state.selectedConnId) === Number(c.id);

        const procBadge = c.process_name && !c.from_access_log ? `<span class="conn-proc user-data" title="${App.escapeHtml(c.process_name)}">${App.escapeHtml(c.process_name)}</span>` : "";
        const groupIngress = c.route?.startsWith("app-group:") ? c.route.slice("app-group:".length) : null;
        const routeBadge = c.route === "direct-app"
          ? `<span class="tag-direct">${en ? "App Direct" : "应用直连"}</span>`
          : groupIngress
            ? `<span class="conn-proc" title="${en ? "TUN app ingress" : "TUN 按应用选择的入口"}">${en ? "App" : "应用入口"} · <span class="user-data" title="${App.escapeHtml(groupIngress)}">${App.escapeHtml(groupIngress)}</span></span>`
            : c.route === "fakeip"
            ? `<span class="tag-proxy">FakeIP</span>`
            : "";
        const rawRule = c.rule || c.estimated_rule;
        const rule = App.formatRouteLabel(rawRule, en);
        const ruleLabel = c.rule ? (en ? "Core" : "内核命中") : (en ? "Rule" : "规则推算");
        const ruleBadge = rule
          ? `<span class="conn-proc" title="${ruleLabel}">${ruleLabel} · <span class="user-data" title="${App.escapeHtml(rule)}">${App.escapeHtml(rule)}</span></span>`
          : "";
        const outboundBadge = c.outbound
          ? `<span class="conn-proc" title="${en ? "Outbound: " : "内核报告的出口标签："}${App.escapeHtml(c.outbound)}">${en ? "Out" : "出口"} · <span class="user-data">${App.escapeHtml(c.outbound)}</span></span>`
          : "";
        const nodeBadge = c.resolved_node
          ? `<span class="conn-proc user-data" title="${App.escapeHtml(c.resolved_node)}">↳ ${App.escapeHtml(c.resolved_node)}</span>`
          : "";
        const killBtn = (c.active && c.can_kill_single !== false) ? `<button class="conn-act-btn blk" data-kill="${c.id}" title="${en ? "Close connection" : "断开此连接"}">${en ? "Kill" : "断开"}</button>` : "";
        const destHtml = c.host
          ? `<span class="conn-dest mono user-data">${App.escapeHtml(c.host)}<span class="conn-host-sub">${App.escapeHtml(c.destination)}</span></span>`
          : `<span class="conn-dest mono user-data">${App.escapeHtml(c.destination)}</span>`;
        return `<div class="conn-row${isSelected ? " selected" : ""}${isDrawerActive ? " drawer-active" : ""}" data-conn-id="${c.id}">
          <div class="conn-main">
            <input type="checkbox" class="conn-select-cb" data-conntarget="${App.escapeHtml(ruleTarget)}" aria-label="${App.escapeHtml(ruleTarget)}" ${isSelected ? "checked" : ""} />
            ${procBadge}
            ${destHtml}
            <span class="conn-proto">${App.escapeHtml(c.protocol.toUpperCase())}</span>
            <span class="${c.active ? "tag-proxy" : "tag-direct"}">${c.from_access_log ? (en ? "Logged" : "已记录") : c.active ? (en ? "Active" : "活跃") : (en ? "Closed" : "已关闭")}</span>
            ${c.from_access_log ? "" : `<span class="conn-split mono">↑ ${App.fmtBytes(c.tx_bytes)} · ↓ ${App.fmtBytes(c.rx_bytes)}</span>
            <span class="conn-bytes mono">${App.fmtBytes(c.rx_bytes + c.tx_bytes)}</span>`}
          </div>
          <div class="conn-meta">
            <div class="conn-tags">
              ${routeBadge}
              ${ruleBadge}
              ${outboundBadge}
              ${nodeBadge}
            </div>
            <div class="conn-acts">
              <button class="conn-act-btn" data-trace-host="${App.escapeHtml(traceTarget)}" data-trace-app="${App.escapeHtml(traceApp)}" title="${en ? "Inspect route rule match & trace" : "跳转规则页检测命中链路"}">${en ? "Trace" : "溯源"}</button>
              <details class="row-actions conn-rule-actions">
                <summary class="conn-act-btn">${en ? "Add rule" : "添加规则"}</summary>
                <div class="row-action-list">
                  <button class="conn-act-btn" data-qrule="proxy" data-host="${App.escapeHtml(ruleTarget)}">${en ? "Proxy" : "代理"}</button>
                  <button class="conn-act-btn" data-qrule="direct" data-host="${App.escapeHtml(ruleTarget)}">${en ? "Direct" : "直连"}</button>
                  <button class="conn-act-btn blk" data-qrule="block" data-host="${App.escapeHtml(ruleTarget)}">${en ? "Block" : "拦截"}</button>
                </div>
              </details>
              ${killBtn}
            </div>
          </div>
        </div>`;
      }).join("");
      box.querySelectorAll(".conn-row[data-conn-id]").forEach((row) => row.addEventListener("click", (e) => {
        if (e.target.closest("button, input, summary, details, a, label")) return;
        openConnectionDrawer(Number(row.dataset.connId));
      }));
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
        App.switchPage("rules");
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
          const res = await invoke("kill_connections", { id: Number(b.dataset.kill) });
          await handleKillOutcome(res, true);
        } catch (err) { App.toast(String(err), true); }
      }));
      if (state.selectedConnId !== null && !$("conn-drawer-backdrop")?.classList.contains("hidden")) {
        renderConnectionDrawer();
      }
    } else {
      updateBatchBar();
      sf.innerHTML = [["all", en ? "All Levels" : "全部级别"], ["info", "INFO"], ["warn", "WARN"], ["error", "ERROR"]]
        .map(([k, l]) => `<button class="pill-chip ${state.logLevelFilter === k ? "active" : ""}" data-ll="${k}">${App.escapeHtml(l)}</button>`).join("");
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
          <span class="log-lvl mono ${lvCls}">${App.escapeHtml(lvRaw.toUpperCase())}</span>
          <span class="log-msg mono">${App.escapeHtml(l.message)}</span>
        </div>`;
      }).join("");
    }
  }
  function syncRuleInput(id, arr) {
    const el = $(id);
    const joined = (arr || []).join(", ");
    if (el && document.activeElement !== el && (!el.dataset.dirty || el.dataset.synced !== joined)) {
      el.value = joined;
      el.dataset.synced = joined;
      delete el.dataset.dirty;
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
    const cnBarText = $("rules-cn-direct-text");
    if (cnBarText) {
      const en = isEn();
      cnBarText.textContent = mode === "rule"
        ? (en
          ? "Built-in CN Direct active: mainland China domains (geosite:cn / .cn) and CN IPs (geoip:cn) route direct automatically, with domestic DNS split to 223.5.5.5."
          : "内置国内直连已生效：中国大陆域名（geosite:cn / .cn）与国内 IP（geoip:cn）自动直连，国内域名使用 223.5.5.5 分流解析。")
        : mode === "global"
          ? (en
            ? "Global mode active: built-in CN Direct is paused (only LAN bypass and explicit direct rules apply)."
            : "当前为全局代理模式：内置国内直连已暂停（仅局域网与上方显式直连规则生效）。")
          : (en
            ? "Direct mode active: all traffic connects directly without going through proxy nodes."
            : "当前为全局直连模式：全部流量直接连接，不经过代理节点。");
    }
    syncRuleInput("input-direct-domains", prefs.direct_domains);
    syncRuleInput("input-proxy-domains", prefs.proxy_domains);
    syncRuleInput("input-block-domains", prefs.block_domains);
    syncRuleInput("input-direct-ips", prefs.direct_ips);
    syncRuleInput("input-proxy-ips", prefs.proxy_ips);
    syncRuleInput("input-block-ips", prefs.block_ips);
    syncRuleInput("input-bypass-cidrs", prefs.bypass_cidrs);
    renderBypassAppsList();
    renderDevCoexistence();
    renderRouteGroups();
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
      const el = $("input-direct-domains");
      if (el) {
        el.value = next.join(", ");
        delete el.dataset.dirty;
      }
      App.doApplyRouting({ direct_domains: next });
      return;
    }
    const list = sets[key] || [];
    const cur = [...(state.store.routing.proxy_domains || [])];
    const hasAll = list.every((d) => cur.includes(d));
    const next = hasAll ? cur.filter((x) => !list.includes(x)) : Array.from(new Set([...cur, ...list]));
    const el = $("input-proxy-domains");
    if (el) {
      el.value = next.join(", ");
      delete el.dataset.dirty;
    }
    App.doApplyRouting({ proxy_domains: next });
  }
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
    await App.doApplyRouting(patch);
  }

  function quickRouteHost(host, rtype) {
    return quickRouteHosts([host], rtype);
  }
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
      return `<span class="sub-chip-wrap"><span class="pill-chip" title="${App.escapeHtml(p)}">${App.escapeHtml(shortName)}</span><button class="sub-del-btn" data-delapp="${idx}" title="${isEn() ? "Remove" : "移除"}">×</button></span>`;
    }).join("");
    box.querySelectorAll("[data-delapp]").forEach((b) => b.addEventListener("click", () => {
      const i = Number(b.dataset.delapp);
      const next = (state.store.routing.bypass_apps || []).filter((_, idx) => idx !== i);
      App.doApplyRouting({ bypass_apps: next });
    }));
  }

  const FALLBACK_COEXIST_RULES = {
    wsl2: { cidrs: ["172.16.0.0/12"], domains: ["domain:mshome.net", "domain:wsl.internal"], apps: ["wsl.exe", "wslhost.exe", "wslservice.exe", "vmmemwsl.exe"] },
    docker: { cidrs: ["172.17.0.0/16", "172.18.0.0/15", "172.20.0.0/14", "192.168.65.0/24"], domains: ["domain:docker.internal", "full:host.docker.internal", "full:gateway.docker.internal"], apps: ["docker.exe", "com.docker.backend.exe", "com.docker.build.exe", "dockerd.exe"] },
    hyperv: { cidrs: ["172.16.0.0/12", "192.168.56.0/24", "192.168.122.0/24"], domains: ["domain:mshome.net"], apps: ["vmwp.exe", "vmcompute.exe", "vmware-vmx.exe", "VirtualBoxVM.exe"] },
    corp_lan: { cidrs: ["10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16"], domains: ["domain:corp", "domain:intranet", "domain:internal", "domain:lan", "domain:home.arpa"], apps: [] },
    tailscale_warp: { cidrs: ["100.64.0.0/10", "fd7a:115c:a1e0::/48"], domains: ["domain:ts.net", "domain:beta.tailscale.net"], apps: ["tailscaled.exe", "tailscale-ipn.exe", "warp-svc.exe", "zerotier-one_x64.exe"] },
  };

  function presetFallbackMeta(id, en) {
    if (id === "wsl2") return { name: en ? "WSL2 Coexistence" : "WSL2 兼容", summary: en ? "Bypass WSL2 virtual subnets and .mshome.net/.wsl.internal domains" : "放行 WSL2 虚拟网段与镜像/NAT DNS，避免拉库与内网解析断连" };
    if (id === "docker") return { name: en ? "Docker Desktop" : "Docker 容器", summary: en ? "Bypass Docker bridge subnets, host.docker.internal, and Docker helper processes" : "放行 Docker 默认网桥与宿主机域名，避免容器拉取与互访异常" };
    if (id === "hyperv") return { name: en ? "Hyper-V & VMs" : "虚拟机 / Hyper-V", summary: en ? "Bypass Hyper-V Default Switch, VirtualBox/libvirt subnets, and VM hypervisors" : "放行 Hyper-V Default Switch 与常见本地虚拟机网段及宿主机进程" };
    if (id === "corp_lan") return { name: en ? "Corporate Intranet" : "公司内网 / RFC1918", summary: en ? "Explicitly bypass RFC1918 networks and internal suffixes across Wintun and System Proxy" : "显式放行私有网段与常见内网后缀，确保系统代理与 Wintun 均不误劫持" };
    return { name: en ? "Tailscale / WARP / Overlay VPN" : "Tailscale / WARP / ZeroTier", summary: en ? "Bypass 100.64.0.0/10 CGNAT, Tailscale IPv6/ts.net, and overlay VPN daemons" : "放行 CGNAT 100.64/10、ts.net 与共存客户端进程，避免与 TUN 争抢路由" };
  }

  function isCoexistenceApplied(preset) {
    const r = state.store.routing || {};
    const cidrs = (r.bypass_cidrs || []).map((x) => String(x).trim().toLowerCase());
    const domains = (r.direct_domains || []).map((x) => String(x).trim().toLowerCase());
    const apps = (r.bypass_apps || []).map((x) => String(x).trim().split(/[\\/]/).pop().toLowerCase());
    const hasCidr = (preset.cidrs || []).every((c) => cidrs.includes(String(c).trim().toLowerCase()));
    const hasDomain = (preset.domains || []).every((d) => {
      const ld = String(d).trim().toLowerCase();
      const bare = ld.startsWith("domain:") ? ld.slice(7) : "";
      return domains.includes(ld) || (!!bare && domains.includes(bare));
    });
    const hasApp = (preset.apps || []).every((a) => apps.includes(String(a).trim().toLowerCase()));
    return hasCidr && hasDomain && hasApp;
  }

  function renderDevCoexistence() {
    const pillsEl = $("dev-coexist-pills");
    const notesEl = $("dev-coexist-notes");
    if (!pillsEl) return;
    const en = isEn();
    const detectedSet = new Set(state.devEnv?.detected_ids || []);
    const serverApplied = new Set(state.devEnv?.applied_ids || []);
    const presets = state.devEnv?.presets?.length
      ? state.devEnv.presets
      : Object.entries(FALLBACK_COEXIST_RULES).map(([id, rules]) => {
          const meta = presetFallbackMeta(id, en);
          return { id, name_en: meta.name, name_zh: meta.name, summary_en: meta.summary, summary_zh: meta.summary, ...rules };
        });

    pillsEl.innerHTML = presets.map((p) => {
      const label = en ? (p.name_en || p.id) : (p.name_zh || p.id);
      const summary = en ? (p.summary_en || "") : (p.summary_zh || "");
      const detected = detectedSet.has(p.id);
      const applied = isCoexistenceApplied(p) || (state.devEnv === null && serverApplied.has(p.id));
      const badge = detected ? ` · ${en ? "Detected" : "已检测到"}` : "";
      return `<button class="pill-chip${applied ? " active" : ""}${detected ? " detected" : ""}" data-coexist="${App.escapeHtml(p.id)}" aria-pressed="${applied}" title="${App.escapeHtml(summary)}">${App.escapeHtml(label)}${badge}</button>`;
    }).join("");

    pillsEl.querySelectorAll("[data-coexist]").forEach((btn) => btn.addEventListener("click", async () => {
      if (!invoke) return;
      const id = btn.dataset.coexist;
      const preset = presets.find((p) => p.id === id);
      const wasApplied = preset ? isCoexistenceApplied(preset) : btn.classList.contains("active");
      const enable = !wasApplied;
      try {
        const nextStore = await invoke("apply_coexistence_preset", { presetId: id, enable });
        state.store = nextStore;
        if (state.devEnv && Array.isArray(state.devEnv.applied_ids)) {
          const s = new Set(state.devEnv.applied_ids);
          if (enable) s.add(id); else s.delete(id);
          state.devEnv.applied_ids = Array.from(s);
        }
        App.renderAll();
        App.toast(en ? (enable ? "Applied coexistence preset" : "Removed coexistence preset") : (enable ? "已启用共存预设" : "已移除共存预设"));
      } catch (err) {
        App.toast(String(err), true);
      }
    }));

    if (notesEl) {
      const notes = state.devEnv?.detected_notes || [];
      if (notes.length) {
        notesEl.textContent = notes.join(" · ");
        notesEl.classList.remove("hidden");
      } else {
        notesEl.textContent = "";
        notesEl.classList.add("hidden");
      }
    }
  }

  async function scanDevEnvironments(silent = false) {
    if (!invoke || state.busyDevScan) return;
    state.busyDevScan = true;
    const btn = $("btn-scan-dev-env");
    if (btn && !silent) btn.disabled = true;
    try {
      const res = await invoke("detect_dev_environments");
      state.devEnv = res || null;
      renderDevCoexistence();
      if (!silent) {
        const en = isEn();
        const count = (res?.detected_ids || []).length;
        App.toast(count > 0
          ? (en ? `Detected ${count} dev/intranet environment(s)` : `检测到 ${count} 项开发/内网环境`)
          : (en ? "Scan complete; click any preset below to enable manually" : "扫描完成，暂未发现特殊开发环境，可按需手动点选"));
      }
    } catch (err) {
      if (!silent) App.toast(String(err), true);
    } finally {
      state.busyDevScan = false;
      if (btn) btn.disabled = false;
    }
  }
  function groupActionToKey(action) {
    if (!action || typeof action !== "object") return "default_proxy";
    if (action.kind === "auto_fastest") return "auto_fastest";
    if (action.kind === "fallback") return "fallback";
    if (action.kind === "node" && action.value) return `node:${action.value}`;
    if (action.kind === "direct") return "direct";
    if (action.kind === "block") return "block";
    return "default_proxy";
  }

  function keyToGroupAction(key) {
    if (key === "auto_fastest") return { kind: "auto_fastest" };
    if (key === "fallback") return { kind: "fallback" };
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
        return `<div class="shadow-item${isErr ? " err" : ""}"><span>${isErr ? "⛔" : "⚠️"}</span><span>${App.escapeHtml(w.message)}</span></div>`;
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
      App.toast(isEn() ? "Target ports must be in 1–65535 with low-high ranges" : "目标端口须在 1–65535 内，范围按从小到大填写", true);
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
      const candIds = Array.isArray(g.candidate_node_ids) ? g.candidate_node_ids : [];
      const selectors = [
        ...apps.map((app) => `${en ? "App" : "应用"}: ${app}`),
        ...ports.map((port) => `${en ? "Port" : "端口"}: ${port}`),
        ...domains,
        ...ips,
      ];
      const preview = selectors.slice(0, 4).join(", ") + (selectors.length > 4 ? " …" : "");
      const lat = state.groupProbeLatency[g.id];
      const latHtml = lat === "loading"
        ? `<span class="rg-latency mono">${en ? "Probing…" : "测速中…"}</span>`
        : typeof lat === "number"
          ? `<span class="rg-latency mono">${lat} ms</span>`
          : lat === "fail"
            ? `<span class="chip-warn">${en ? "Unreachable" : "不可达"}</span>`
            : "";
      const previewInfo = App.resolveRouteGroupPreview(g);
      let resolvedBadgeHtml = "";
      if (curKey === "auto_fastest" || curKey === "fallback") {
        const pNode = previewInfo.node;
        const pMs = typeof previewInfo.latencyMs === "number" ? ` · ${previewInfo.latencyMs} ms` : "";
        const candCnt = previewInfo.candidates.length;
        const candNote = en ? `${candCnt} cand.` : `${candCnt} 候选`;
        const outTxt = pNode ? `${pNode.name}${pMs}` : (en ? "No match" : "无匹配节点");
        resolvedBadgeHtml = `<span class="rg-resolved-badge" title="${App.escapeHtml(outTxt)}"><span class="user-data">${App.escapeHtml(outTxt)}</span> · ${App.escapeHtml(candNote)}</span>`;
      }
      const missingNode = curKey.startsWith("node:") && !nodes.some((n) => `node:${n.id}` === curKey);
      const missingOpt = missingNode
        ? `<option value="${App.escapeHtml(curKey)}" selected>⚠ ${en ? "Missing Node" : "节点已失效"}</option>`
        : "";
      const optsHtml = [
        missingOpt,
        `<option value="default_proxy"${curKey === "default_proxy" ? " selected" : ""}>${en ? "Follow Primary" : "跟随主节点"}</option>`,
        `<option value="auto_fastest"${curKey === "auto_fastest" ? " selected" : ""}>⚡ ${en ? "Auto Fastest" : "自动最快节点"}</option>`,
        `<option value="fallback"${curKey === "fallback" ? " selected" : ""}>🔁 ${tr("rg.act_fallback", "顺序故障转移")}</option>`,
        `<option value="direct"${curKey === "direct" ? " selected" : ""}>${en ? "Direct" : "直连（Direct）"}</option>`,
        `<option value="block"${curKey === "block" ? " selected" : ""}>${en ? "Block" : "拦截（Block）"}</option>`,
        ...nodes.map((n) => {
          const val = `node:${n.id}`;
          return `<option value="${App.escapeHtml(val)}"${curKey === val ? " selected" : ""}>${en ? "Node" : "节点"} · ${App.escapeHtml(n.name)}</option>`;
        }),
      ].join("");
      const isEditing = state.editingGroupId === g.id;
      const showCandPicker = state.expandedGroupCandId === g.id;
      const isPolicyGroup = curKey === "auto_fastest" || curKey === "fallback";
      const advBarHtml = (isPolicyGroup || candIds.length || g.node_filter || g.probe_url)
        ? `<div class="rg-adv-bar">
            <button type="button" class="pill-chip${showCandPicker ? " active" : ""}" data-rgcand-toggle="${App.escapeHtml(g.id)}">${App.escapeHtml(tr("rg.candidates", "候选节点"))} (${candIds.length || nodes.length})</button>
            ${g.node_filter ? `<span class="conn-proc mono user-data">${App.escapeHtml(g.node_filter)}</span>` : ""}
            ${g.probe_url ? `<span class="conn-proc mono user-data" title="${App.escapeHtml(g.probe_url)}">${App.escapeHtml(g.probe_url)}</span>` : ""}
          </div>`
        : "";
      const candPickerHtml = showCandPicker
        ? `<div class="rg-cand-picker">
            ${nodes.length
              ? nodes.map((n) => {
                  const pos = candIds.indexOf(n.id);
                  const on = pos >= 0;
                  return `<button type="button" class="rg-cand-chip${on ? " active" : ""}" data-rgcand-gid="${App.escapeHtml(g.id)}" data-rgcand-nid="${App.escapeHtml(n.id)}">${on ? `<span class="mono">#${pos + 1}</span>` : ""}<span class="user-data">${App.escapeHtml(n.name)}</span></button>`;
                }).join("")
              : `<span class="hw-desc">${en ? "No nodes imported" : "暂无可用节点"}</span>`}
          </div>`
        : "";
      const editHtml = isEditing
        ? `<div class="rg-edit-box">
            <label>${en ? "Domains" : "域名"}<input type="text" class="mono" data-rgdomains value="${App.escapeHtml(domains.join(", "))}" placeholder="domain:example.com" /></label>
            <label>IP / CIDR<input type="text" class="mono" data-rgips value="${App.escapeHtml(ips.join(", "))}" placeholder="192.0.2.0/24" /></label>
            <label>${en ? "Apps (TUN)" : "应用（TUN）"}<textarea class="mono" data-rgapps rows="2" placeholder="${en ? "One filename or absolute path per line" : "每行一个文件名或绝对路径"}">${App.escapeHtml(apps.join("\n"))}</textarea></label>
            <label>${en ? "Target Ports" : "目标端口"}<input type="text" class="mono" data-rgports value="${App.escapeHtml(ports.join(", "))}" placeholder="443, 8000-8100" /></label>
            <div class="rg-edit-grid2">
              <label>${App.escapeHtml(tr("rg.node_filter", "节点正则筛选"))}<input type="text" class="mono" data-rgfilter value="${App.escapeHtml(g.node_filter || "")}" placeholder="(?i)HK|SG|JP" /></label>
              <label>${App.escapeHtml(tr("rg.probe_url", "测速 URL"))}<input type="text" class="mono" data-rgprobeurl value="${App.escapeHtml(g.probe_url || "")}" placeholder="https://www.gstatic.com/generate_204" /></label>
              <label>${App.escapeHtml(tr("rg.tolerance", "切换容差 (ms)"))}<input type="number" min="0" max="5000" step="10" class="mono" data-rgtol value="${g.tolerance_ms ?? ""}" placeholder="30" /></label>
            </div>
            <button class="btn-jade sm" data-rgsave="${App.escapeHtml(g.id)}">${en ? "Save" : "保存"}</button>
            <button class="btn-soft sm" data-rgcancel="${App.escapeHtml(g.id)}">${en ? "Cancel" : "取消"}</button>
          </div>`
        : "";
      const countText = en ? `${selectors.length} rules` : `${selectors.length} 条`;
      return `<div class="rg-item${g.enabled ? "" : " disabled"}">
        <div class="rg-row">
          <button class="hw-switch sm${g.enabled ? " on" : ""}" data-rgtoggle="${App.escapeHtml(g.id)}" role="switch" aria-checked="${g.enabled ? "true" : "false"}">
            <span class="hw-track"><span class="hw-led"></span><span class="hw-knob"><span class="hw-knob-dish"></span></span></span>
          </button>
          <div class="rg-info">
            <div class="rg-title">${App.escapeHtml(g.name)} <span class="rg-count">${countText}</span> ${missingNode ? `<span class="chip-warn">${en ? "Missing Node" : "节点已失效"}</span>` : ""} ${resolvedBadgeHtml} ${latHtml} ${g.exit_lock ? `<span class="chip-warn">${en ? "Exit lock" : "出口已锁定"}</span>` : ""}</div>
            <div class="rg-preview mono user-data" title="${App.escapeHtml(selectors.join(", "))}">${App.escapeHtml(preview || (en ? "No rules" : "暂无规则"))}</div>
          </div>
          <select class="rg-select" data-rgaction="${App.escapeHtml(g.id)}">${optsHtml}</select>
          <button class="btn-soft sm" data-rgedit="${App.escapeHtml(g.id)}">${en ? "Edit" : "编辑"}</button>
          <details class="row-actions rg-more">
            <summary class="btn-soft sm">${en ? "More" : "更多"}</summary>
            <div class="row-action-list">
              <button class="btn-soft sm" data-rgprobe="${App.escapeHtml(g.id)}" title="${en ? "Probe real HTTPS latency through current proxy" : "通过当前代理实测该路由组目标站点真实 HTTPS 延迟"}">${en ? "Probe" : "测速"}</button>
              <button class="rg-lock-btn${g.exit_lock ? " active" : ""}" data-rglock="${App.escapeHtml(g.id)}" title="${en ? "Exit Lock: block instead of falling back to direct if node is unavailable" : "出口锁：直连模式不降级，指定节点不可用时自动阻断防泄漏"}">🔒 ${en ? "Lock" : "出口锁"}</button>
              <div class="rg-order-group">
                <button class="rg-order-btn" data-rgmove="up" data-rgid="${App.escapeHtml(g.id)}" title="${en ? "Move up (higher priority)" : "上移（提高优先级）"}"${idx === 0 ? " disabled" : ""}>↑</button>
                <button class="rg-order-btn" data-rgmove="down" data-rgid="${App.escapeHtml(g.id)}" title="${en ? "Move down (lower priority)" : "下移（降低优先级）"}"${idx === groups.length - 1 ? " disabled" : ""}>↓</button>
              </div>
              <button class="btn-soft sm" data-rgdel="${App.escapeHtml(g.id)}" title="${en ? "Delete route group" : "删除此路由组"}">${en ? "Delete" : "删除"}</button>
            </div>
          </details>
        </div>
        ${advBarHtml}
        ${candPickerHtml}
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
        candidate_node_ids: [...(x.candidate_node_ids || [])],
        node_filter: x.node_filter ?? null,
        probe_url: x.probe_url ?? null,
        tolerance_ms: x.tolerance_ms ?? null,
        action: x.action ? { ...x.action } : { kind: "default_proxy" },
      }));
      const res = mutator(next);
      App.doApplyRouting({ route_groups: Array.isArray(res) ? res : next });
    };

    box.querySelectorAll("[data-rgcand-toggle]").forEach((btn) => btn.addEventListener("click", () => {
      const id = btn.dataset.rgcandToggle;
      state.expandedGroupCandId = state.expandedGroupCandId === id ? null : id;
      renderRouteGroups();
    }));

    box.querySelectorAll("[data-rgcand-nid]").forEach((btn) => btn.addEventListener("click", () => {
      const gid = btn.dataset.rgcandGid;
      const nid = btn.dataset.rgcandNid;
      updateGroups((list) => {
        const g = list.find((x) => x.id === gid);
        if (!g) return;
        const idx = g.candidate_node_ids.indexOf(nid);
        if (idx >= 0) g.candidate_node_ids.splice(idx, 1);
        else g.candidate_node_ids.push(nid);
      });
    }));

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
      state.groupProbeLatency[id] = "loading";
      renderRouteGroups();
      try {
        const ms = await invoke("probe_group_latency", { groupId: id });
        state.groupProbeLatency[id] = typeof ms === "number" ? ms : "fail";
      } catch {
        state.groupProbeLatency[id] = "fail";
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
      state.editingGroupId = state.editingGroupId === id ? null : id;
      renderRouteGroups();
    }));

    box.querySelectorAll("[data-rgcancel]").forEach((btn) => btn.addEventListener("click", () => {
      state.editingGroupId = null;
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
      const filterVal = (editor.querySelector("[data-rgfilter]")?.value || "").trim();
      const probeVal = (editor.querySelector("[data-rgprobeurl]")?.value || "").trim();
      if (probeVal && !/^https?:\/\/\S+$/i.test(probeVal)) {
        App.toast(isEn() ? "Probe URL must start with http:// or https://" : "测速 URL 须以 http:// 或 https:// 开头", true);
        return;
      }
      const tolRaw = (editor.querySelector("[data-rgtol]")?.value || "").trim();
      const tolNum = tolRaw === "" ? null : Math.max(0, Math.min(5000, Math.round(Number(tolRaw))));
      if (tolRaw !== "" && !Number.isFinite(tolNum)) {
        App.toast(isEn() ? "Tolerance must be a valid integer" : "切换容差须为有效整数", true);
        return;
      }
      state.editingGroupId = null;
      updateGroups((list) => {
        const g = list.find((x) => x.id === id);
        if (g) {
          Object.assign(g, rules);
          g.node_filter = filterVal || null;
          g.probe_url = probeVal || null;
          g.tolerance_ms = tolNum;
        }
      });
    }));

    box.querySelectorAll("[data-rgdel]").forEach((btn) => btn.addEventListener("click", () => {
      const id = btn.dataset.rgdel;
      if (state.editingGroupId === id) state.editingGroupId = null;
      if (state.expandedGroupCandId === id) state.expandedGroupCandId = null;
      updateGroups((list) => list.filter((x) => x.id !== id));
    }));
  }
  async function runRouteTest() {
    const target = ($("input-route-test")?.value || "").trim();
    const appInput = ($("input-route-test-app")?.value || "").trim();
    const box = $("route-test-result");
    if (!target) { App.toast(isEn() ? "Enter a domain, URL, or IP to test" : "请输入待测试的域名、URL 或 IP", true); return; }
    try {
      const res = await invoke("test_route", { target, app: appInput || null });
      const en = isEn();
      const actTag = res.action === "proxy"
        ? `<span class="tag-proxy">${en ? "Proxy" : "代理 Proxy"}</span>`
        : res.action === "block"
          ? `<span class="chip-warn">${en ? "Block" : "拦截 Block"}</span>`
          : `<span class="tag-direct">${en ? "Direct" : "直连 Direct"}</span>`;
      const targetDisplay = res.port ? `${res.target}:${res.port}` : res.target;
      const appTag = res.app ? `<span class="conn-proc">${en ? "App" : "应用"}: ${App.escapeHtml(res.app)}</span>` : "";
      const nodeHtml = res.node_name ? `<span>${en ? "Outbound: " : "出口节点："}<strong class="mono">${App.escapeHtml(res.node_name)}</strong></span>` : "";
      const lockHtml = res.exit_locked ? `<span class="rt-lock">🔒 ${en ? "Exit Lock active" : "出口锁生效"}</span>` : "";
      const matchedBy = App.formatRouteLabel(res.matched_by, en);
      const matchedRule = App.formatRouteLabel(res.matched_rule, en);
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
            const label = App.formatRouteLabel(step.label, en);
            const ruleHtml = step.rule ? `<code class="mono">${App.escapeHtml(App.formatRouteLabel(step.rule, en))}</code>` : "";
            const actHtml = step.action ? `<span class="mono">→ ${App.escapeHtml(step.action)}</span>` : "";
            const noteStr = App.formatTraceNote(step.note, en);
            const noteHtml = noteStr ? `<span class="rt-step-note">(${App.escapeHtml(noteStr)})</span>` : "";
            return `<li class="rt-step ${App.escapeHtml(o)}">
              <span class="rt-dot ${App.escapeHtml(o)}" aria-hidden="true"></span>
              <span class="rt-outcome ${App.escapeHtml(o)}">${App.escapeHtml(outcomeLabels[o] || o)}</span>
              <span class="rt-step-label">${App.escapeHtml(label)}</span>
              ${ruleHtml}
              ${actHtml}
              ${noteHtml}
            </li>`;
          }).join("")}</ol>`
        : "";
      box.innerHTML = `<div class="rt-summary">
        <div class="rt-summary-main">
          ${actTag}
          <span class="mono">${App.escapeHtml(targetDisplay)}</span>
          ${appTag}
          <span class="rt-meta">${en ? "Matched: " : "命中："}${App.escapeHtml(matchedBy)} (<code class="mono">${App.escapeHtml(matchedRule)}</code>)</span>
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
      App.toast(String(e), true);
    }
  }

  function findConnSnapshot(id) {
    if (id === null || id === undefined) return null;
    const live = (state.conns || []).find((c) => Number(c.id) === Number(id));
    if (live) {
      state.selectedConnSnapshot = { ...live };
      return live;
    }
    if (state.selectedConnSnapshot && Number(state.selectedConnSnapshot.id) === Number(id)) {
      return state.selectedConnSnapshot;
    }
    return null;
  }

  function renderConnectionDrawerTrace() {
    const box = $("conn-drawer-trace");
    if (!box) return;
    const en = isEn();
    const res = state.connDrawerTrace;
    if (res === "loading") {
      box.innerHTML = `<div class="hw-desc">${en ? "Tracing route match…" : "正在追踪规则匹配链路…"}</div>`;
      return;
    }
    if (!res || typeof res !== "object") {
      box.innerHTML = `<div class="hw-desc">${en ? "No route trace available" : "暂无规则匹配明细"}</div>`;
      return;
    }
    const actTag = res.action === "proxy"
      ? `<span class="tag-proxy">${en ? "Proxy" : "代理 Proxy"}</span>`
      : res.action === "block"
        ? `<span class="chip-warn">${en ? "Block" : "拦截 Block"}</span>`
        : `<span class="tag-direct">${en ? "Direct" : "直连 Direct"}</span>`;
    const matchedBy = App.formatRouteLabel(res.matched_by, en);
    const matchedRule = App.formatRouteLabel(res.matched_rule, en);
    const outcomeLabels = {
      matched: en ? "Matched" : "命中",
      shadowed: en ? "Shadowed" : "被遮蔽",
      skipped: en ? "Skipped" : "跳过",
      unmatched: en ? "Miss" : "未命中",
    };
    const steps = Array.isArray(res.trace) ? res.trace : [];
    const traceHtml = steps.length
      ? `<ol class="rt-trace">${steps.map((step) => {
          const o = step.outcome || "unmatched";
          const label = App.formatRouteLabel(step.label, en);
          const ruleHtml = step.rule ? `<code class="mono user-data">${App.escapeHtml(App.formatRouteLabel(step.rule, en))}</code>` : "";
          const actHtml = step.action ? `<span class="mono">→ ${App.escapeHtml(step.action)}</span>` : "";
          const noteStr = App.formatTraceNote(step.note, en);
          const noteHtml = noteStr ? `<span class="rt-step-note">(${App.escapeHtml(noteStr)})</span>` : "";
          return `<li class="rt-step ${App.escapeHtml(o)}">
            <span class="rt-dot ${App.escapeHtml(o)}" aria-hidden="true"></span>
            <span class="rt-outcome ${App.escapeHtml(o)}">${App.escapeHtml(outcomeLabels[o] || o)}</span>
            <span class="rt-step-label user-data">${App.escapeHtml(label)}</span>
            ${ruleHtml}
            ${actHtml}
            ${noteHtml}
          </li>`;
        }).join("")}</ol>`
      : "";
    box.innerHTML = `<div class="rt-summary">
      <div class="rt-summary-main">
        ${actTag}
        <span class="rt-meta"><span class="user-data">${App.escapeHtml(matchedBy)}</span> (<code class="mono user-data">${App.escapeHtml(matchedRule)}</code>)</span>
        ${res.node_name ? `<span>${en ? "Node: " : "节点："}<strong class="mono user-data">${App.escapeHtml(res.node_name)}</strong></span>` : ""}
      </div>
    </div>${traceHtml}`;
  }

  function renderConnectionDrawer() {
    const backdrop = $("conn-drawer-backdrop");
    if (!backdrop || backdrop.classList.contains("hidden") || state.selectedConnId === null) return;
    const conn = findConnSnapshot(state.selectedConnId);
    if (!conn) {
      closeConnectionDrawer();
      return;
    }
    const en = isEn();
    const destination = String(conn.destination || "");
    const bracketedHost = destination.match(/^\[([^\]]+)\](?::\d+)?$/)?.[1];
    const ruleTarget = conn.host || bracketedHost || destination.replace(/^([^:]+):\d+$/, "$1");
    const portMatch = destination.match(/:(\d+)$/)?.[1];
    const traceTarget = conn.host && portMatch ? `${conn.host}:${portMatch}` : (conn.host || destination);
    const traceApp = conn.process_name && !conn.from_access_log ? conn.process_name : "";

    if ($("conn-drawer-title")) {
      $("conn-drawer-title").textContent = conn.host || conn.destination || tr("cd.title", "连接详情");
    }
    const stEl = $("conn-drawer-status");
    if (stEl) {
      stEl.className = conn.active ? "tag-proxy" : "tag-direct";
      stEl.textContent = conn.from_access_log
        ? (en ? "Logged" : "已记录")
        : conn.active
          ? (en ? "Active" : "活跃")
          : (en ? "Closed" : "已关闭");
    }

    const tx = Number(conn.tx_bytes || 0);
    const rx = Number(conn.rx_bytes || 0);
    const total = tx + rx;
    const txPct = total > 0 ? Math.max(2, Math.min(98, Math.round((tx / total) * 100))) : 50;
    const rxPct = 100 - txPct;
    if ($("conn-drawer-traffic")) {
      $("conn-drawer-traffic").innerHTML = `<div class="conn-ratio-nums mono">
        <span>↑ ${App.escapeHtml(App.fmtBytes(tx))}</span>
        <span>${en ? "Total" : "总计"} ${App.escapeHtml(App.fmtBytes(total))}</span>
        <span>↓ ${App.escapeHtml(App.fmtBytes(rx))}</span>
      </div>
      <div class="conn-ratio-track" aria-hidden="true">
        <div class="conn-ratio-tx" style="width:${txPct}%"></div>
        <div class="conn-ratio-rx" style="width:${rxPct}%"></div>
      </div>`;
    }

    const metaBox = $("conn-drawer-meta");
    if (metaBox) {
      const ruleDisplay = App.formatRouteLabel(conn.rule || conn.estimated_rule || "-", en);
      const protoDisplay = [String(conn.protocol || "").toUpperCase(), conn.inbound_type].filter(Boolean).join(" · ") || "-";
      const fields = [
        [en ? "Host" : "主机域名", conn.host || "-", false],
        [en ? "Destination" : "目标地址", conn.destination || "-", false],
        [en ? "Source" : "来源地址", conn.source || "-", false],
        [en ? "Protocol / Inbound" : "协议 / 入站", protoDisplay, false],
        [en ? "Process" : "进程名称", conn.process_name || "-", false],
        [en ? "Started" : "建立时间", conn.start_time || "-", false],
        [en ? "Process Path" : "进程路径", conn.process_path || "-", true],
        [en ? "Matched Rule" : "命中规则", ruleDisplay, true],
      ];
      metaBox.innerHTML = fields.map(([lbl, val, wide]) => `<div class="conn-meta-item${wide ? " wide" : ""}">
        <div class="conn-meta-lbl">${App.escapeHtml(lbl)}</div>
        <div class="conn-meta-val mono user-data" data-copy-val="${App.escapeHtml(val)}" title="${en ? "Click to copy" : "点击复制"}">${App.escapeHtml(val)}</div>
      </div>`).join("");
      metaBox.querySelectorAll("[data-copy-val]").forEach((el) => el.addEventListener("click", async () => {
        const val = el.dataset.copyVal;
        if (!val || val === "-") return;
        try {
          await navigator.clipboard.writeText(val);
          App.toast(isEn() ? "Copied to clipboard" : "已复制到剪贴板");
        } catch {}
      }));
    }

    const chainsBox = $("conn-drawer-chains");
    if (chainsBox) {
      const rawChains = Array.isArray(conn.chains) && conn.chains.length
        ? conn.chains
        : (conn.outbound || conn.route ? [conn.outbound || conn.route] : []);
      const pills = rawChains.map((cName) => `<span class="conn-chain-pill mono user-data">${App.escapeHtml(cName)}</span>`);
      if (conn.resolved_node && !rawChains.includes(conn.resolved_node)) {
        pills.push(`<span class="conn-chain-pill exit mono user-data">${App.escapeHtml(conn.resolved_node)}</span>`);
      }
      chainsBox.innerHTML = pills.length
        ? pills.join('<span class="hw-desc" aria-hidden="true">→</span>')
        : '<span class="hw-desc">-</span>';
    }

    renderConnectionDrawerTrace();

    if ($("btn-cd-proxy")) $("btn-cd-proxy").onclick = () => quickRouteHost(ruleTarget, "proxy");
    if ($("btn-cd-direct")) $("btn-cd-direct").onclick = () => quickRouteHost(ruleTarget, "direct");
    if ($("btn-cd-block")) $("btn-cd-block").onclick = () => quickRouteHost(ruleTarget, "block");
    const bypassBtn = $("btn-cd-bypass-app");
    if (bypassBtn) {
      const bypassTarget = (conn.process_path || "").trim() || traceApp;
      bypassBtn.disabled = !bypassTarget;
      bypassBtn.onclick = () => {
        if (!bypassTarget) return;
        const cur = [...(state.store.routing?.bypass_apps || [])];
        if (cur.some((item) => item.toLowerCase() === bypassTarget.toLowerCase())) {
          App.toast(isEn() ? "App already in WFP bypass list" : "该应用已在 WFP 绕过列表中");
          return;
        }
        App.doApplyRouting({ bypass_apps: [...cur, bypassTarget] });
      };
    }
    if ($("btn-cd-trace")) {
      $("btn-cd-trace").onclick = () => {
        if ($("input-route-test")) $("input-route-test").value = traceTarget;
        if ($("input-route-test-app")) $("input-route-test-app").value = traceApp;
        closeConnectionDrawer();
        App.switchPage("rules");
        runRouteTest();
      };
    }
    if ($("btn-cd-copy-json")) {
      $("btn-cd-copy-json").onclick = async () => {
        try {
          await navigator.clipboard.writeText(JSON.stringify(conn, null, 2));
          App.toast(isEn() ? "Connection JSON copied" : "已复制连接详情 JSON");
        } catch (e) { App.toast(String(e), true); }
      };
    }
    const killBtn = $("btn-cd-kill");
    if (killBtn) {
      killBtn.classList.toggle("hidden", !conn.active || conn.can_kill_single === false);
      killBtn.onclick = async () => {
        try {
          const res = await invoke("kill_connections", { id: Number(conn.id) });
          await handleKillOutcome(res, true);
        } catch (e) { App.toast(String(e), true); }
      };
    }
  }

  async function openConnectionDrawer(id) {
    const conn = findConnSnapshot(id);
    if (!conn) return;
    state.lastModalTrigger = document.activeElement;
    state.selectedConnId = conn.id;
    $("conn-drawer-backdrop")?.classList.remove("hidden");
    document.querySelectorAll(".conn-row[data-conn-id]").forEach((row) => {
      row.classList.toggle("drawer-active", Number(row.dataset.connId) === Number(conn.id));
    });

    const destination = String(conn.destination || "");
    const portMatch = destination.match(/:(\d+)$/)?.[1];
    const traceTarget = conn.host && portMatch ? `${conn.host}:${portMatch}` : (conn.host || destination);
    const traceApp = conn.process_name && !conn.from_access_log ? conn.process_name : "";
    const traceKey = `${conn.id}|${traceTarget}|${traceApp}`;

    if (traceKey !== state.connDrawerTraceKey) {
      state.connDrawerTraceKey = traceKey;
      state.connDrawerTrace = invoke && traceTarget ? "loading" : null;
    }
    renderConnectionDrawer();
    setTimeout(() => $("btn-conn-drawer-close")?.focus(), 20);

    if (state.connDrawerTrace === "loading" && invoke && traceTarget) {
      try {
        const res = await invoke("test_route", { target: traceTarget, app: traceApp || null });
        if (state.selectedConnId === conn.id && state.connDrawerTraceKey === traceKey) {
          state.connDrawerTrace = res;
          renderConnectionDrawerTrace();
        }
      } catch {
        if (state.selectedConnId === conn.id && state.connDrawerTraceKey === traceKey) {
          state.connDrawerTrace = null;
          renderConnectionDrawerTrace();
        }
      }
    }
  }

  function closeConnectionDrawer() {
    const backdrop = $("conn-drawer-backdrop");
    if (!backdrop || backdrop.classList.contains("hidden")) return;
    backdrop.classList.add("hidden");
    state.selectedConnId = null;
    document.querySelectorAll(".conn-row.drawer-active").forEach((row) => row.classList.remove("drawer-active"));
    App.restoreModalFocus?.();
  }

  Object.assign(App, { classifyConnOutcome, closeConnectionDrawer, groupActionToKey, handleKillOutcome, keyToGroupAction, openConnectionDrawer, quickRouteHost, quickRouteHosts, readGroupRules, refreshRuleShadows, renderActivity, renderBypassAppsList, renderConnectionDrawer, renderDevCoexistence, renderRouteGroups, renderRuleControls, runRouteTest, scanDevEnvironments, syncRuleInput, togglePreset, updateBatchBar });
})();
