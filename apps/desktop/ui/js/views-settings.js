(() => {
  const App = window.NetdApp;
  const { state, $, invoke, tr, isEn, SINGBOX_PROTOS, TRAFFIC_HIST_KEY, themeMediaQuery } = App;

  function updateDevCmdPreview() {
    const el = $("dev-cmd-preview");
    if (!el) return;
    const { http } = App.localPorts();
    const a = $("input-sysproxy")?.value.trim() || `127.0.0.1:${http}`;
    const s = App.deriveSocksAddr(a);
    el.textContent = `$env:HTTP_PROXY="http://${a}"; $env:HTTPS_PROXY="http://${a}"; $env:ALL_PROXY="socks5h://${s}"`;
  }
  function resolveTheme(pref) {
    if (pref === "dark" || pref === "light") return pref;
    return themeMediaQuery?.matches ? "dark" : "light";
  }
  function applyThemeUi(pref = state.store?.routing?.theme || "light") {
    const mode = (pref === "dark" || pref === "system") ? pref : "light";
    const resolved = resolveTheme(mode);
    document.documentElement.setAttribute("data-theme", resolved);
    try { localStorage.setItem("netd.theme", mode); } catch {}
    $("btn-theme-light")?.classList.toggle("active", mode === "light");
    $("btn-theme-dark")?.classList.toggle("active", mode === "dark");
    $("btn-theme-system")?.classList.toggle("active", mode === "system");
    if (state.lastSyncedTheme !== resolved) {
      state.lastSyncedTheme = resolved;
      invoke?.("sync_window_theme", { dark: resolved === "dark" }).catch(() => {});
    }
  }
  function isAdvancedMode() {
    return !!state.store?.routing?.ui_advanced_mode;
  }
  function applyUiModeUi(isAdv = isAdvancedMode()) {
    const mode = isAdv ? "advanced" : "simple";
    document.documentElement.setAttribute("data-ui-mode", mode);
    try { localStorage.setItem("netd.uiMode", mode); } catch {}
    App.setSwitch($("sw-ui-advanced"), !!isAdv);
    const pill = $("btn-ui-mode");
    if (pill) {
      pill.classList.toggle("is-advanced", !!isAdv);
      pill.setAttribute("aria-pressed", String(!!isAdv));
    }
    const lbl = $("btn-ui-mode-label");
    if (lbl) {
      lbl.textContent = isAdv
        ? tr("nav.ui_mode_adv", "高级模式")
        : tr("nav.ui_mode_simple", "极简模式");
    }
    if (!isAdv) {
      if (state.page === "rules" || state.page === "activity") {
        state.page = "home";
        document.querySelectorAll(".nav-tab").forEach((t) => {
          const active = t.dataset.page === "home";
          t.classList.toggle("active", active);
          t.setAttribute("aria-selected", String(active));
        });
        document.querySelectorAll(".page").forEach((p) => p.classList.toggle("active", p.id === "page-home"));
        App.renderHome?.();
      }
      if (state.sTab === "devsync") {
        state.sTab = "general";
        $("settings-tabs")?.querySelectorAll("[data-stab]").forEach((b) => b.classList.toggle("active", b.dataset.stab === "general"));
        document.querySelectorAll(".stab-panel").forEach((p) => p.classList.toggle("active", p.id === "stab-general"));
      }
    }
  }
  async function setUiAdvancedMode(enabled) {
    const next = !!enabled;
    const msg = next
      ? (isEn() ? "Advanced mode enabled" : "已切换到高级模式")
      : (isEn() ? "Simple mode enabled" : "已切换到极简模式");
    return App.doSaveRouting({ ui_advanced_mode: next }, msg);
  }
  function renderSettings() {
    const r = state.store.routing || {};
    applyUiModeUi(isAdvancedMode());
    const { socks, http, lanAuthSocks, lanAuthHttp } = App.localPorts();
    App.setSwitch($("sw-autostart"), !!state.autostart);
    App.setSwitch($("sw-autoconnect"), !!r.auto_connect);
    App.setSwitch($("sw-failover"), !!r.auto_failover);
    $("failover-interval-row")?.classList.toggle("mode-inactive", !r.auto_failover);
    App.setSwitch($("sw-close-tray"), !!state.closeToTray);
    App.setSwitch($("sw-desktop-notify"), r.desktop_notifications !== false);
    App.setSwitch($("sw-set-dns"), !!r.strict_dns);
    App.setSwitch($("sw-set-lock"), !!r.exit_lock);
    App.setSwitch($("sw-block-webrtc"), !!r.block_webrtc);
    App.setSwitch($("sw-set-lan"), !!r.auto_bypass_lan);
    App.setSwitch($("sw-fake-ip"), !!r.fake_ip);
    const isTunScope = App.isPhaseActive(state.diag?.phase) || r.takeover_mode === "tun";
    $("sw-set-dns")?.closest(".hw-row")?.classList.toggle("mode-inactive", !isTunScope);
    $("sw-set-lock")?.closest(".hw-row")?.classList.toggle("mode-inactive", !isTunScope);
    $("sw-fake-ip")?.closest(".hw-row")?.classList.toggle("mode-inactive", !isTunScope);
    $("set-sysproxy-leak-hint")?.classList.toggle("hidden", isTunScope);
    App.setSwitch($("sw-allow-lan"), !!r.allow_lan);
    App.setSwitch($("sw-block-ads"), !!r.block_ads);
    App.setSwitch($("sw-proto-netd"), !!state.protocolStatus?.netd_registered);
    App.setSwitch($("sw-proto-clash"), !!state.protocolStatus?.clash_registered);

    applyThemeUi(r.theme || "light");

    const socksIn = $("input-socks-port");
    const httpIn = $("input-http-port");
    if (socksIn && document.activeElement !== socksIn && (!socksIn.dataset.dirty || socksIn.dataset.synced !== String(socks))) {
      socksIn.value = String(socks);
      socksIn.dataset.synced = String(socks);
      delete socksIn.dataset.dirty;
    }
    if (httpIn && document.activeElement !== httpIn && (!httpIn.dataset.dirty || httpIn.dataset.synced !== String(http))) {
      httpIn.value = String(http);
      httpIn.dataset.synced = String(http);
      delete httpIn.dataset.dirty;
    }
    const spIn = $("input-sysproxy");
    if (spIn && document.activeElement !== spIn) {
      spIn.value = `127.0.0.1:${http}`;
    }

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
        ? (isEn() ? `Authenticated LAN proxy: ${lanIp}:${lanAuthSocks} (SOCKS5) / :${lanAuthHttp} (HTTP) · User ${lanUser}` : `已开放认证局域网代理：${lanIp}:${lanAuthSocks} (SOCKS5) / :${lanAuthHttp} (HTTP) · 用户 ${lanUser}`)
        : (isEn() ? `Open LAN proxy: ${lanIp}:${socks} / :${http} (set password below)` : `已开放局域网代理：${lanIp}:${socks} / :${http}（建议在下方设置认证密码）`))
      : (isEn() ? "Allow devices on your LAN to connect to local proxy ports" : "允许同局域网设备连接本机代理端口");
    if ($("wd-note")) {
      $("wd-note").textContent = tr("set.wd_note", "凭据使用 DPAPI 加密保存于本地 webdav.json；填写口令后将以 AES-256-GCM 加密上传");
    }
    const sp = state.sysproxy;
    const spTxt = sp?.journal_active
      ? (isEn() ? `Managed by Netd: ${sp.server || "-"}` : `已由 Netd 接管：${sp.server || "-"}`)
      : sp?.enabled
        ? (isEn() ? `External proxy active: ${sp.server || "-"}` : `外部代理生效中：${sp.server || "-"}`)
        : (isEn() ? "System proxy not enabled" : "未接管当前用户系统代理");
    $("sysproxy-desc").textContent = [spTxt, App.formatUwpText(state.uwpText)].filter(Boolean).join(" · ");
    $("git-proxy-desc").textContent = state.gitProxy
      ? (isEn() ? `Current Git proxy: ${state.gitProxy}` : `当前 Git 全局代理：${state.gitProxy}`)
      : (isEn() ? "Git global proxy not configured" : "未配置 Git 全局代理");
    updateDevCmdPreview();
    if ($("maint-version-badge")) {
      $("maint-version-badge").textContent = `v${state.appVersion || "1.9.0"}`;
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
      [isEn() ? "Service" : "服务", !!state.diag, isEn() ? "Running" : "运行中", isEn() ? "Stopped" : "未启动", true],
      ["Wintun", state.env.wintun_ready, isEn() ? "Ready" : "就绪", isEn() ? "Pending" : "待部署", false],
      ["Xray", state.env.xray_ready, isEn() ? "Ready" : "就绪", isEn() ? "Missing" : "未找到", true],
      ["sing-box", !!state.env.singbox_ready, isEn() ? "Installed" : "已安装", isEn() ? "On-demand" : "按需安装", false],
    ].map(([k, ok, okTxt, missTxt, warn]) => `<span class="${ok ? "tag-proxy" : (warn ? "chip-warn" : "tag-direct")}">${k}${sep}${ok ? okTxt : missTxt}</span>`).join("");

    const uchan = (r.update_channel || "stable").toLowerCase() === "prerelease" ? "prerelease" : "stable";
    $("upd-channel-seg")?.querySelectorAll("[data-uchan]").forEach((b) => b.classList.toggle("active", b.dataset.uchan === uchan));
    if (typeof renderOobeModal === "function" && !$("oobe-modal-backdrop")?.classList.contains("hidden")) {
      renderOobeModal();
    }

    renderMcpPanel();
    renderSupportBundleResult();
    renderConfigPreview();
    applySettingsFilter();
  }
  function switchPage(page) {
    if (!isAdvancedMode() && (page === "rules" || page === "activity")) {
      page = "home";
    }
    state.page = page;
    document.querySelectorAll(".nav-tab").forEach((t) => {
      const active = t.dataset.page === page;
      t.classList.toggle("active", active);
      t.setAttribute("aria-selected", String(active));
    });
    document.querySelectorAll(".page").forEach((p) => p.classList.toggle("active", p.id === `page-${page}`));
    if (page === "activity") App.pollActivity();
    if (page === "rules") {
      App.refreshRuleShadows();
      if (state.devEnv === null) App.scanDevEnvironments?.(true);
    }
    if (page === "settings" && state.sTab === "devsync") {
      if (!isAdvancedMode()) {
        state.sTab = "general";
      } else {
        refreshMcpState();
        if (!state.cfgPreview && !state.cfgPreviewLoading) refreshConfigPreview(false);
      }
    }
    App.renderAll();
  }

  function switchSettingsTab(stab) {
    if (!isAdvancedMode() && stab === "devsync") {
      stab = "general";
    }
    state.sTab = stab;
    $("settings-tabs").querySelectorAll("[data-stab]").forEach((b) => b.classList.toggle("active", b.dataset.stab === stab));
    document.querySelectorAll(".stab-panel").forEach((p) => p.classList.toggle("active", p.id === `stab-${stab}`));
    if (stab === "devsync") {
      refreshMcpState();
      if (!state.cfgPreview && !state.cfgPreviewLoading) refreshConfigPreview(false);
    }
    applySettingsFilter();
  }

  function anyModalOpen() {
    return ["cmd-backdrop", "sub-modal-backdrop", "node-modal-backdrop", "shortcuts-modal-backdrop", "oobe-modal-backdrop", "profile-modal-backdrop", "qr-modal-backdrop", "conn-drawer-backdrop"]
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
  function openCmd() {
    state.lastModalTrigger = document.activeElement;
    $("cmd-backdrop").classList.remove("hidden");
    $("cmd-input").value = "";
    state.cmdIndex = 0;
    renderCmdList("");
    setTimeout(() => $("cmd-input").focus(), 20);
  }
  function closeCmd() {
    if ($("cmd-backdrop").classList.contains("hidden")) return;
    $("cmd-backdrop").classList.add("hidden");
    restoreModalFocus();
  }

  function cmdEntries() {
    const adv = isAdvancedMode();
    const active = App.isPhaseActive(state.diag?.phase) || state.localCoreRunning || state.sysproxy?.journal_active;
    const curTheme = state.store.routing.theme || "light";
    const nextTheme = curTheme === "light" ? "dark" : (curTheme === "dark" ? "system" : "light");
    const actions = [
      { title: active ? (isEn() ? "Disconnect Proxy" : "断开代理") : (isEn() ? "Connect Proxy" : "连接代理"), tag: isEn() ? "Power" : "电源", run: App.doTogglePower },
      { title: isEn() ? "Mode: TUN Virtual NIC" : "切换接管：TUN 虚拟网卡", tag: isEn() ? "Mode" : "接管", run: () => App.doSetTakeover("tun") },
      { title: isEn() ? "Mode: System Proxy (WinINet)" : "切换接管：系统代理（WinINet）", tag: isEn() ? "Mode" : "接管", run: () => App.doSetTakeover("sysproxy") },
      ...(adv ? [
        { title: isEn() ? `Mode: Local Port Only (:${App.localPorts().socks} / :${App.localPorts().http})` : `切换接管：仅本地端口 (:${App.localPorts().socks} / :${App.localPorts().http})`, tag: isEn() ? "Mode" : "接管", run: () => App.doSetTakeover("port") },
      ] : []),
      { title: isEn() ? "Routing: Rule Mode (Bypass CN)" : "切换为：规则模式（绕过大陆）", tag: isEn() ? "Route" : "分流", run: () => App.doApplyRouting({ routing_mode: "rule", bypass_cn: true }) },
      { title: isEn() ? "Routing: Global Mode" : "切换为：全局模式", tag: isEn() ? "Route" : "分流", run: () => App.doApplyRouting({ routing_mode: "global", bypass_cn: false }) },
      ...(adv ? [
        { title: isEn() ? "Routing: Direct Mode" : "切换为：直连模式", tag: isEn() ? "Route" : "分流", run: () => App.doApplyRouting({ routing_mode: "direct", bypass_cn: false }) },
      ] : []),
      { title: isEn() ? "Auto Test & Switch to Fastest Node" : "自动测速并切换到最快节点", tag: isEn() ? "Ping" : "测速", run: () => App.runNodeLatencyBatch("switch") },
      { title: isEn() ? "Check Exit IP & Latency" : "检测真实出口 IP 与延迟", tag: isEn() ? "Exit" : "出口", run: App.doProbeExit },
      { title: isEn() ? "Run 10MB Download Speed Test" : "执行 10MB 真实下行测速", tag: isEn() ? "Speed" : "测速", run: App.doSpeedTest },
      { title: isEn() ? "Run Network Health Check" : "执行网络健康体检", tag: isEn() ? "Diag" : "诊断", run: App.doHealthCheck },
      { title: isEn() ? "Run Network Rescue Kit" : "运行一键网络急救箱", tag: isEn() ? "Rescue" : "急救", run: () => App.doNetworkRescue?.() },
      { title: isEn() ? "Open Setup Wizard" : "打开快速上手向导", tag: isEn() ? "Guide" : "向导", run: () => App.openOobeModal?.(1) },
      { title: adv ? (isEn() ? "Switch to Simple Mode" : "切换到：极简模式") : (isEn() ? "Switch to Advanced Mode" : "切换到：高级模式"), tag: isEn() ? "UI" : "界面", run: () => setUiAdvancedMode(!adv) },
      { title: isEn() ? `Cycle Theme (Light / Dark / System -> ${nextTheme})` : `切换外观主题（浅色 / 深色 / 跟随系统 -> ${nextTheme}）`, tag: isEn() ? "Theme" : "外观", run: () => App.doSaveRouting({ theme: nextTheme }) },
      { title: isEn() ? "Show Keyboard Shortcuts" : "显示键盘快捷键列表", tag: isEn() ? "Help" : "帮助", run: openShortcutsModal },
      { title: isEn() ? "Go to Overview" : "前往：总览", tag: isEn() ? "Nav" : "页面", run: () => switchPage("home") },
      { title: isEn() ? "Go to Nodes" : "前往：节点", tag: isEn() ? "Nav" : "页面", run: () => switchPage("nodes") },
      ...(adv ? [
        { title: isEn() ? "Go to Rules" : "前往：规则", tag: isEn() ? "Nav" : "页面", run: () => switchPage("rules") },
        { title: isEn() ? "Go to Connections & Logs" : "前往：连接与日志", tag: isEn() ? "Nav" : "页面", run: () => switchPage("activity") },
      ] : []),
      { title: isEn() ? "Go to Settings" : "前往：设置", tag: isEn() ? "Nav" : "页面", run: () => switchPage("settings") },
    ];
    const nodeItems = (state.store.nodes || []).map((n) => ({
      title: `${n.name} (${App.regionLabel(App.detectRegion(n.name))})`,
      tag: typeof state.latencies[n.id] === "number" ? `${state.latencies[n.id]}ms` : App.protoInfo(n).label,
      run: () => App.doSwitchNode(n.id),
    }));
    return [...actions, ...nodeItems];
  }

  function highlightCmdSelection() {
    const items = $("cmd-list").querySelectorAll(".cmd-item");
    items.forEach((el, i) => {
      const sel = i === state.cmdIndex;
      el.classList.toggle("selected", sel);
      if (sel) el.scrollIntoView({ block: "nearest" });
    });
  }

  function renderCmdList(q) {
    const k = q.trim().toLowerCase();
    state.cmdMatches = cmdEntries().filter((it) => !k || it.title.toLowerCase().includes(k) || it.tag.toLowerCase().includes(k)).slice(0, 12);
    state.cmdIndex = 0;
    $("cmd-list").innerHTML = state.cmdMatches.length
      ? state.cmdMatches.map((it, idx) => `<button class="cmd-item${idx === 0 ? " selected" : ""}" data-idx="${idx}"><span>${App.escapeHtml(it.title)}</span><span class="cmd-tag">${App.escapeHtml(it.tag)}</span></button>`).join("")
      : `<div class="empty-box">${isEn() ? "No matching commands or nodes" : "没有匹配的指令或节点"}</div>`;
    $("cmd-list").querySelectorAll(".cmd-item").forEach((b) => {
      b.addEventListener("mouseenter", () => {
        state.cmdIndex = Number(b.dataset.idx);
        highlightCmdSelection();
      });
      b.addEventListener("click", () => {
        const fn = state.cmdMatches[Number(b.dataset.idx)]?.run;
        closeCmd();
        if (fn) fn();
      });
    });
  }
  function openNetworkRecovery() {
    switchPage("settings");
    switchSettingsTab("maint");
    $("btn-recover").focus();
  }
  function applySettingsFilter() {
    const advMode = isAdvancedMode();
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
        const panelBlocked = !advMode && p.classList.contains("adv-only");
        p.style.display = panelBlocked ? "none" : "";
        p.classList.toggle("active", !panelBlocked && p.id === `stab-${state.sTab}`);
        p.querySelectorAll(".settings-card").forEach((c) => {
          c.style.display = (!advMode && c.classList.contains("adv-only")) ? "none" : "";
        });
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
      if (!advMode && p.classList.contains("adv-only")) {
        p.classList.remove("active");
        p.style.display = "none";
        return;
      }
      let panelCount = 0;
      p.querySelectorAll(".settings-card").forEach((card) => {
        if (!advMode && card.classList.contains("adv-only")) {
          card.style.display = "none";
          return;
        }
        let hay = "";
        if (advMode) {
          hay = `${card.dataset.keywords || ""} ${card.textContent || ""}`.toLowerCase();
        } else {
          const parts = [];
          const heading = card.querySelector(".card-heading, summary");
          if (heading) parts.push(heading.textContent || "");
          card.querySelectorAll(".hw-row, .hw-desc, button, .maint-row").forEach((el) => {
            if (el.closest(".adv-only")) return;
            parts.push(el.dataset?.keywords || "", el.textContent || "");
          });
          hay = parts.join(" ").toLowerCase();
        }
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

  function getUnexpiredMcpPending() {
    const raw = Array.isArray(state.mcpState?.pending_approvals) ? state.mcpState.pending_approvals : [];
    const now = Math.floor(Date.now() / 1000);
    return raw.filter((t) => typeof t.expires_at_secs !== "number" || t.expires_at_secs > now);
  }

  function renderMcpGlobalAlert() {
    const pending = getUnexpiredMcpPending();
    if (Array.isArray(state.mcpState?.pending_approvals)
      && pending.length !== state.mcpState.pending_approvals.length) {
      state.mcpState.pending_approvals = pending;
    }
    const count = pending.length;
    const badge = $("btn-top-mcp");
    if (badge) {
      badge.classList.toggle("hidden", count === 0);
      if ($("btn-top-mcp-count")) $("btn-top-mcp-count").textContent = String(count);
    }
    const banner = $("mcp-approval-banner");
    if (banner) {
      banner.classList.toggle("hidden", count === 0);
      if (count > 0) {
        const ticket = pending[0];
        const now = Math.floor(Date.now() / 1000);
        const rem = typeof ticket.expires_at_secs === "number" ? Math.max(0, ticket.expires_at_secs - now) : 0;
        banner.dataset.mcpBannerId = ticket.id || "";
        if ($("mcp-banner-count")) $("mcp-banner-count").textContent = String(count);
        if ($("mcp-banner-ttl")) {
          const en = isEn();
          $("mcp-banner-ttl").textContent = rem > 0 ? `${rem}s` : (en ? "active" : "待处理");
        }
        if ($("mcp-banner-summary")) {
          const summary = ticket.summary ? `${ticket.tool || ""}: ${ticket.summary}` : String(ticket.tool || "");
          $("mcp-banner-summary").textContent = summary;
        }
      } else {
        delete banner.dataset.mcpBannerId;
      }
    }
  }

  function renderMcpPanel() {
    const pol = state.mcpState?.policy || state.store?.routing?.mcp_write_policy || "deny";
    $("mcp-policy-seg")?.querySelectorAll("[data-mcp-pol]").forEach((b) => {
      b.classList.toggle("active", b.dataset.mcpPol === pol);
    });
    renderMcpGlobalAlert();
    const en = isEn();
    const pendingBox = $("mcp-pending-list");
    if (pendingBox) {
      const pending = getUnexpiredMcpPending();
      if (!pending.length) {
        pendingBox.innerHTML = `<div class="hw-desc">${en ? "No pending agent write requests" : "当前暂无待审批的 Agent 写请求"}</div>`;
      } else {
        const now = Math.floor(Date.now() / 1000);
        pendingBox.innerHTML = pending.map((t) => {
          const rem = typeof t.expires_at_secs === "number" ? Math.max(0, t.expires_at_secs - now) : 0;
          const ttlTxt = rem > 0 ? `${rem}s` : (en ? "active" : "待处理");
          return `<div class="mcp-pending-item">
            <div class="mcp-pending-meta">
              <div><strong class="mono">${App.escapeHtml(t.tool)}</strong> <span class="conn-proc mono">${App.escapeHtml(t.id)}</span> <span class="hw-desc mono">${App.escapeHtml(ttlTxt)}</span></div>
              <div class="hw-desc user-data">${App.escapeHtml(t.summary || "")}</div>
            </div>
            <div class="pill-group">
              <button type="button" class="btn-jade sm" data-mcp-approve="${App.escapeHtml(t.id)}">${en ? "Approve" : "批准"}</button>
              <button type="button" class="btn-danger sm" data-mcp-deny="${App.escapeHtml(t.id)}">${en ? "Deny" : "拒绝"}</button>
            </div>
          </div>`;
        }).join("");
        pendingBox.querySelectorAll("[data-mcp-approve]").forEach((b) => b.addEventListener("click", async () => {
          try {
            state.mcpState = await invoke("decide_mcp_approval", { id: b.dataset.mcpApprove, approve: true });
            renderMcpPanel();
            App.toast(isEn() ? "MCP write request approved" : "已批准 MCP 写请求");
          } catch (e) { App.toast(String(e), true); }
        }));
        pendingBox.querySelectorAll("[data-mcp-deny]").forEach((b) => b.addEventListener("click", async () => {
          try {
            state.mcpState = await invoke("decide_mcp_approval", { id: b.dataset.mcpDeny, approve: false });
            renderMcpPanel();
            App.toast(isEn() ? "MCP write request denied" : "已拒绝 MCP 写请求");
          } catch (e) { App.toast(String(e), true); }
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
            <span class="log-ts mono">${App.escapeHtml(ts)}</span>
            <span class="${cls} mono">${App.escapeHtml(out)}</span>
            <strong class="mono">${App.escapeHtml(entry.tool || "")}</strong>
            <span class="mcp-audit-detail mono user-data">${App.escapeHtml(entry.detail || "")}</span>
          </div>`;
        }).join("");
      }
    }
  }

  setInterval(() => {
    if (Array.isArray(state.mcpState?.pending_approvals) && state.mcpState.pending_approvals.length > 0) {
      renderMcpGlobalAlert();
      if (state.page === "settings" && state.sTab === "devsync") {
        renderMcpPanel();
      }
    }
  }, 1000);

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
  function renderUpdateUI() {
    const info = state.updateInfo;
    const avail = !!(info && info.update_available);
    $("btn-top-update").classList.toggle("hidden", !avail);
    $("upd-banner").classList.toggle("hidden", !avail);
    if (avail) {
      $("btn-top-update").textContent = `${isEn() ? "Update" : "更新"} v${info.latest_version}`;
      const sizeTxt = info.installer_size ? `（${(info.installer_size / 1048576).toFixed(1)} MB）` : "";
      $("upd-title").textContent = isEn() ? `New version v${info.latest_version}${sizeTxt}` : `发现新版本 v${info.latest_version}${sizeTxt}`;
      $("upd-prerelease-pill")?.classList.toggle("hidden", !info.prerelease);
      $("upd-desc").textContent = isEn()
        ? `Current v${info.current_version} · Click to download, verify SHA-256, and upgrade`
        : `当前版本 v${info.current_version} · 点击右侧按钮在应用内下载、校验 SHA-256 并自动覆盖升级`;
      const notes = (info.release_notes || "").trim();
      const notesEl = $("upd-notes");
      const notesBody = $("upd-notes-body");
      if (notesEl && notesBody) {
        notesEl.hidden = !notes;
        notesBody.textContent = notes;
        if (!notes) notesEl.open = false;
      }
    } else if ($("upd-notes")) {
      $("upd-prerelease-pill")?.classList.add("hidden");
      $("upd-progress-wrap")?.classList.add("hidden");
      $("upd-notes").hidden = true;
      $("upd-notes").open = false;
    }
  }
  function handleUpdateProgress(payload) {
    const stage = payload?.stage;
    const btn = $("btn-install-upd");
    const wrap = $("upd-progress-wrap");
    const fill = $("upd-progress-fill");
    const txt = $("upd-progress-text");
    if (!stage) return;
    state.updateProgress = payload;
    if (stage === "downloading") {
      const dl = Number(payload.downloaded_bytes);
      const tot = Number(payload.total_bytes);
      const pct = typeof payload.percent === "number" ? Math.max(0, Math.min(100, payload.percent)) : null;
      if (wrap && fill && txt) {
        wrap.classList.remove("hidden");
        fill.style.width = `${pct != null ? pct : 15}%`;
        if (Number.isFinite(dl) && dl > 0) {
          txt.textContent = pct != null && Number.isFinite(tot) && tot > 0
            ? `${pct}% · ${App.fmtBytes(dl)} / ${App.fmtBytes(tot)}`
            : App.fmtBytes(dl);
        } else {
          txt.textContent = isEn() ? "Starting download…" : "准备下载…";
        }
      }
      if (btn) btn.textContent = pct != null ? `${isEn() ? "Downloading" : "下载中"} ${pct}%` : (isEn() ? "Downloading…" : "正在下载…");
    } else if (stage === "verifying") {
      if (wrap && fill && txt) {
        wrap.classList.remove("hidden");
        fill.style.width = "100%";
        txt.textContent = isEn() ? "Verifying SHA-256…" : "正在校验 SHA-256…";
      }
      if (btn) btn.textContent = isEn() ? "Verifying SHA-256…" : "正在校验 SHA-256…";
    } else if (stage === "launching") {
      if (wrap && fill && txt) {
        wrap.classList.remove("hidden");
        fill.style.width = "100%";
        txt.textContent = isEn() ? "Launching Installer…" : "正在启动安装程序…";
      }
      if (btn) btn.textContent = isEn() ? "Launching Installer…" : "正在启动安装程序…";
    }
  }
  function renderGeodataMaintenance() {
    const sel = $("geo-auto-interval");
    const lastEl = $("geo-last-updated");
    const r = state.store?.routing || {};
    if (sel) {
      const val = String(Number.isFinite(Number(r.geo_auto_update_days)) ? Number(r.geo_auto_update_days) : 7);
      if (["0", "3", "7", "14", "30"].includes(val)) sel.value = val;
      else sel.value = "7";
    }
    if (lastEl) {
      const ts = Number(r.geo_last_updated_secs || 0);
      if (ts > 0) {
        const dt = new Date(ts * 1000);
        const dateStr = `${dt.getFullYear()}-${String(dt.getMonth() + 1).padStart(2, "0")}-${String(dt.getDate()).padStart(2, "0")}`;
        lastEl.textContent = isEn() ? `Last updated: ${dateStr}` : `上次更新：${dateStr}`;
      } else {
        lastEl.textContent = isEn() ? "Not updated yet" : "尚未执行更新";
      }
    }
  }
  function handleGeodataProgress(payload) {
    const stage = payload?.stage;
    const wrap = $("geo-progress-wrap");
    const fill = $("geo-progress-fill");
    const txt = $("geo-progress-text");
    if (!stage || !wrap || !fill || !txt) return;
    if (stage === "done") {
      wrap.classList.add("hidden");
      fill.style.width = "0%";
      txt.textContent = "";
      return;
    }
    const file = payload.file ? `${payload.file} · ` : "";
    wrap.classList.remove("hidden");
    if (stage === "verifying") {
      fill.style.width = "100%";
      txt.textContent = isEn() ? `${file}Verifying SHA-256…` : `${file}正在校验 SHA-256…`;
    } else if (stage === "downloading") {
      const dl = Number(payload.downloaded_bytes);
      const tot = Number(payload.total_bytes);
      const pct = typeof payload.percent === "number" ? Math.max(0, Math.min(100, payload.percent)) : null;
      fill.style.width = `${pct != null ? pct : 15}%`;
      if (Number.isFinite(dl) && dl > 0) {
        txt.textContent = pct != null && Number.isFinite(tot) && tot > 0
          ? `${file}${pct}% · ${App.fmtBytes(dl)} / ${App.fmtBytes(tot)}`
          : `${file}${App.fmtBytes(dl)}`;
      } else {
        txt.textContent = isEn() ? `${file}Downloading…` : `${file}正在下载…`;
      }
    }
  }

  async function doCheckUpdates(silent = false) {
    if (!invoke) return;
    if (!silent) App.toast(isEn() ? "Checking for updates…" : "正在检查最新版本…");
    try {
      const info = await invoke("check_updates");
      state.updateInfo = info;
      renderUpdateUI();
      if (!silent) {
        if (info.update_available) App.toast(isEn() ? `Update v${info.latest_version} available` : `发现新版本 v${info.latest_version}，可点击「立即下载并更新」`);
        else App.toast(isEn() ? `Already up to date (v${info.current_version})` : `当前已是最新版本 v${info.current_version}`);
      }
    } catch (e) {
      if (!silent) App.toast(String(e), true);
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
    App.toast(isEn() ? `Downloading v${info.latest_version} installer…` : `正在应用内下载 v${info.latest_version} 安装包…`);
    try {
      const msg = await invoke("download_and_install_update", {
        installerUrl: info.installer_url,
        sha256sumsUrl: info.sha256sums_url || null,
        filename: info.installer_name,
      });
      App.toast(msg);
    } catch (e) {
      $("upd-progress-wrap")?.classList.add("hidden");
      App.toast(String(e), true);
    } finally {
      state.busyUpdate = false;
      $("btn-install-upd").disabled = false;
      $("btn-install-upd").textContent = tr("set.btn_install_upd", "立即下载并更新");
    }
  }

  async function doNetworkRescue(targetBoxId = "rescue-results") {
    if (!invoke || state.busyRescue) return;
    state.busyRescue = true;
    const btns = [$("btn-network-rescue"), $("btn-oobe-rescue")].filter(Boolean);
    btns.forEach((b) => { b.disabled = true; });
    App.toast(isEn() ? "Running Network Rescue Kit…" : "正在执行一键网络急救…");
    try {
      const report = await invoke("run_network_rescue", { options: null });
      const items = Array.isArray(report?.items) ? report.items : [];
      const html = items.map((x) => `<div class="health-item"><strong style="color:${x.ok ? "var(--jade)" : "var(--red)"}">${x.ok ? "✓" : "✗"}</strong><strong>${App.escapeHtml(x.name)}</strong><span class="flex-1" style="color:var(--text-sec)">${App.escapeHtml(x.detail)}</span></div>`).join("");
      const box = $(targetBoxId) || $("rescue-results");
      if (box) box.innerHTML = html;
      App.toast(report?.summary || (isEn() ? "Network rescue complete" : "网络急救完成"), !report?.all_ok);
      await App.refreshQuickState?.();
      await App.pollDiag?.();
    } catch (e) {
      App.toast(String(e), true);
    } finally {
      state.busyRescue = false;
      btns.forEach((b) => { b.disabled = false; });
    }
  }

  function renderOobeModal() {
    const step = Math.max(1, Math.min(2, Number(state.oobeStep || 1)));
    state.oobeStep = step;
    const en = isEn();
    $("oobe-steps")?.querySelectorAll("[data-oobe-step]").forEach((b) => {
      b.classList.toggle("active", Number(b.dataset.oobeStep) === step);
    });
    for (let i = 1; i <= 2; i++) {
      $(`oobe-step-${i}`)?.classList.toggle("active", i === step);
    }
    if ($("btn-oobe-prev")) $("btn-oobe-prev").disabled = step === 1;
    $("btn-oobe-next")?.classList.toggle("hidden", step === 2);
    $("btn-oobe-finish")?.classList.toggle("hidden", step !== 2);

    const nodes = state.store?.nodes || [];
    const active = nodes.find((n) => n.id === state.store?.active_id);
    if ($("oobe-node-summary")) {
      $("oobe-node-summary").innerHTML = nodes.length
        ? (en
          ? `${nodes.length} node(s) imported · Primary: <strong class="user-data">${App.escapeHtml(active?.name || "-")}</strong>`
          : `已导入 ${nodes.length} 个节点 · 当前主节点：<strong class="user-data">${App.escapeHtml(active?.name || "-")}</strong>`)
        : (en ? "No nodes imported yet — paste a subscription link or import from clipboard" : "尚未导入节点，可粘贴订阅或从剪贴板导入");
    }

    const prefTake = state.store?.routing?.takeover_mode || "sysproxy";
    $("oobe-take-seg")?.querySelectorAll("[data-oobe-take]").forEach((b) => {
      b.classList.toggle("active", b.dataset.oobeTake === prefTake);
    });
    if ($("oobe-exit-status")) {
      const ep = state.exitProbe;
      const errMsg = state.takeoverError?.message ? App.formatServiceError(state.takeoverError.message) : "";
      $("oobe-exit-status").textContent = ep
        ? (ep.reachable ? `${ep.exit_ip || "-"} (${ep.country || "-"}) · ${ep.latency_ms || 0} ms` : (ep.error || (en ? "Unreachable" : "出口不可达")))
        : errMsg;
    }
  }

  function openOobeModal(step = 1) {
    state.lastModalTrigger = document.activeElement;
    state.oobeStep = step;
    $("oobe-modal-backdrop")?.classList.remove("hidden");
    renderOobeModal();
    setTimeout(() => ($("oobe-sub-url") || $("btn-oobe-close"))?.focus(), 20);
  }

  function closeOobeModal(markDone = false) {
    const backdrop = $("oobe-modal-backdrop");
    if (markDone) {
      try { localStorage.setItem(App.OOBE_DONE_KEY, "1"); } catch {}
    }
    if (!backdrop || backdrop.classList.contains("hidden")) return;
    backdrop.classList.add("hidden");
    restoreModalFocus();
  }

  function renderSupportBundleResult() {
    const box = $("support-bundle-result");
    if (!box) return;
    const bundle = state.supportBundle;
    if (!bundle || !bundle.path) {
      box.classList.add("hidden");
      return;
    }
    const en = isEn();
    const sizeTxt = typeof bundle.size_bytes === "number" ? App.fmtBytes(bundle.size_bytes) : "";
    const secs = Array.isArray(bundle.included_sections) ? bundle.included_sections : [];
    const metaParts = [];
    if (sizeTxt) metaParts.push(sizeTxt);
    if (secs.length) metaParts.push(en ? `${secs.length} sections: ${secs.join(", ")}` : `含 ${secs.length} 项：${secs.join(", ")}`);
    $("support-bundle-badge").classList.toggle("hidden", bundle.redacted === false);
    $("support-bundle-meta").textContent = metaParts.join(" · ");
    $("support-bundle-path").textContent = bundle.path;
    box.classList.remove("hidden");
  }

  function renderConfigPreview() {
    const en = isEn();
    const mode = state.cfgPreviewMode === "tun" ? "tun" : "sysproxy";
    state.cfgPreviewMode = mode;
    $("cfg-preview-mode")?.querySelectorAll("[data-cfg-mode]").forEach((b) => {
      b.classList.toggle("active", b.dataset.cfgMode === mode);
    });
    const redactBtn = $("btn-cfg-redact");
    if (redactBtn) {
      redactBtn.textContent = state.cfgRedact
        ? tr("set.cfg_redacted", "已脱敏")
        : tr("set.cfg_unredacted", "显示原始敏感字段");
      redactBtn.setAttribute("aria-pressed", String(!!state.cfgRedact));
    }
    const patchIn = $("cfg-patch-input");
    const savedPatch = state.store?.routing?.config_override_patch || "";
    if (patchIn && document.activeElement !== patchIn && (!patchIn.dataset.dirty || patchIn.dataset.synced !== savedPatch)) {
      patchIn.value = savedPatch;
      patchIn.dataset.synced = savedPatch;
      delete patchIn.dataset.dirty;
    }

    const metaEl = $("cfg-preview-meta");
    const codeEl = $("cfg-preview-code");
    const preview = state.cfgPreview;
    if (metaEl) {
      if (state.cfgPreviewLoading) {
        metaEl.textContent = en ? "Rendering config preview…" : "正在渲染配置预览…";
      } else if (preview) {
        const modeTxt = preview.mode === "tun" ? "TUN" : (en ? "System Proxy" : "系统代理");
        const patchTxt = preview.patch_applied
          ? (en ? "Patch Applied" : "已应用覆写补丁")
          : (en ? "Default Output" : "默认渲染输出");
        const protectedPaths = Array.isArray(preview.protected_paths) && preview.protected_paths.length
          ? `${en ? "Protected: " : "受保护路径："}${preview.protected_paths.join(", ")}`
          : "";
        const parts = [
          `<strong class="user-data">${App.escapeHtml(preview.node_name || "-")}</strong>`,
          App.escapeHtml(`${preview.engine || "-"} (${modeTxt})`),
          App.escapeHtml(patchTxt),
        ];
        if (protectedPaths) parts.push(App.escapeHtml(protectedPaths));
        metaEl.innerHTML = parts.join(" · ");
      } else if (state.cfgPreviewError) {
        metaEl.textContent = state.cfgPreviewError;
      } else {
        metaEl.textContent = en
          ? "Open Dev & Sync or click Refresh to inspect rendered config"
          : "点击“刷新预览”查看当前节点渲染后的完整内核配置";
      }
    }
    if (codeEl) {
      codeEl.textContent = preview ? (preview.core_config_json || preview.netd_toml || "") : "";
    }
    const statusEl = $("cfg-patch-status");
    if (statusEl) {
      const fb = state.cfgPatchFeedback;
      if (fb && fb.message) {
        statusEl.classList.remove("hidden", "is-error", "is-ok");
        statusEl.classList.add(fb.ok ? "is-ok" : "is-error");
        statusEl.textContent = fb.message;
      } else {
        statusEl.classList.add("hidden");
        statusEl.classList.remove("is-error", "is-ok");
        statusEl.textContent = "";
      }
    }
  }

  async function refreshConfigPreview(useDraft = false) {
    if (!invoke) return null;
    if (!state.store?.active_id || !(state.store?.nodes || []).length) {
      state.cfgPreview = null;
      state.cfgPreviewError = isEn() ? "Select an active node first to preview config" : "请先选择一个代理节点再预览配置";
      renderConfigPreview();
      return null;
    }
    const rawPatch = useDraft ? ($("cfg-patch-input")?.value ?? "") : null;
    state.cfgPreviewLoading = true;
    renderConfigPreview();
    try {
      const preview = await invoke("preview_rendered_config", {
        mode: state.cfgPreviewMode,
        patch: rawPatch,
        redact: !!state.cfgRedact,
      });
      state.cfgPreview = preview;
      state.cfgPreviewError = null;
      if (useDraft) {
        state.cfgPatchFeedback = {
          ok: true,
          message: (rawPatch && rawPatch.trim())
            ? (isEn() ? "Patch validated and preview updated (click Validate & Apply to save)." : "补丁校验通过并已刷新预览（点击“校验并应用”生效）。")
            : (isEn() ? "Patch is empty — showing default rendered config." : "补丁为空，当前展示默认渲染配置。"),
        };
      }
      return preview;
    } catch (err) {
      const msg = String(err);
      state.cfgPreviewError = msg;
      state.cfgPatchFeedback = { ok: false, message: msg };
      return null;
    } finally {
      state.cfgPreviewLoading = false;
      renderConfigPreview();
    }
  }

  Object.assign(App, { anyModalOpen, applySettingsFilter, applyThemeUi, applyUiModeUi, closeCmd, closeOobeModal, closeShortcutsModal, cmdEntries, doCheckUpdates, doInstallUpdate, doNetworkRescue, handleGeodataProgress, handleUpdateProgress, highlightCmdSelection, isAdvancedMode, openCmd, openNetworkRecovery, openOobeModal, openShortcutsModal, refreshConfigPreview, refreshMcpState, renderCmdList, renderConfigPreview, renderGeodataMaintenance, renderMcpGlobalAlert, renderMcpPanel, renderOobeModal, renderSettings, renderSupportBundleResult, renderUpdateUI, resolveTheme, restoreModalFocus, setUiAdvancedMode, switchPage, switchSettingsTab, updateDevCmdPreview });
})();
