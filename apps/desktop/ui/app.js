(() => {
  const App = window.NetdApp;
  const { state, $, invoke, tr, isEn, SINGBOX_PROTOS, TRAFFIC_HIST_KEY, themeMediaQuery } = App;

  themeMediaQuery?.addEventListener?.("change", () => {
    if ((state.store?.routing?.theme || "light") === "system") {
      App.applyThemeUi("system");
    }
  });

  // Actions

  $("import-preview").addEventListener("click", (event) => {
    const choice = event.target.closest("[data-import-choice]");
    if (choice) event.currentTarget.close(choice.dataset.importChoice);
  });

  // Command Palette with full ArrowUp/ArrowDown keyboard selection

  // Event wiring
  ["chrome-drag", "brand-drag", "nav-drag"].forEach((id) => {
    $(id).addEventListener("mousedown", (e) => { if (e.buttons === 1 && e.detail === 1 && invoke) invoke("win_drag"); });
    $(id).addEventListener("dblclick", () => invoke?.("win_toggle_maximize"));
  });
  $("btn-min").addEventListener("click", () => invoke?.("win_minimize"));
  $("btn-max").addEventListener("click", () => invoke?.("win_toggle_maximize"));
  $("btn-close").addEventListener("click", () => invoke?.(state.closeToTray ? "win_hide" : "win_quit"));

  const navTabs = Array.from($("nav-tabs").querySelectorAll(".nav-tab"));
  navTabs.forEach((t) => {
    t.addEventListener("click", () => App.switchPage(t.dataset.page));
    t.addEventListener("keydown", (e) => {
      if (e.key !== "ArrowLeft" && e.key !== "ArrowRight") return;
      const visibleTabs = navTabs.filter((el) => el.offsetParent !== null);
      if (!visibleTabs.length) return;
      const curIdx = Math.max(0, visibleTabs.indexOf(t));
      const delta = e.key === "ArrowRight" ? 1 : -1;
      e.preventDefault();
      const targetTab = visibleTabs[(curIdx + delta + visibleTabs.length) % visibleTabs.length];
      targetTab.focus();
      App.switchPage(targetTab.dataset.page);
    });
  });
  $("btn-ui-mode")?.addEventListener("click", () => App.setUiAdvancedMode?.(!App.isAdvancedMode?.()));
  $("btn-cmd-open").addEventListener("click", App.openCmd);
  $("cmd-backdrop").addEventListener("click", (e) => { if (e.target === $("cmd-backdrop")) App.closeCmd(); });
  $("cmd-input").addEventListener("input", (e) => App.renderCmdList(e.target.value));
  $("cmd-input").addEventListener("keydown", (e) => {
    if (e.key === "ArrowDown" && state.cmdMatches.length) {
      e.preventDefault();
      state.cmdIndex = (state.cmdIndex + 1) % state.cmdMatches.length;
      App.highlightCmdSelection();
    } else if (e.key === "ArrowUp" && state.cmdMatches.length) {
      e.preventDefault();
      state.cmdIndex = (state.cmdIndex - 1 + state.cmdMatches.length) % state.cmdMatches.length;
      App.highlightCmdSelection();
    } else if (e.key === "Enter" && state.cmdMatches[state.cmdIndex]) {
      e.preventDefault();
      const fn = state.cmdMatches[state.cmdIndex].run;
      App.closeCmd();
      fn();
    } else if (e.key === "Escape") {
      e.preventDefault();
      App.closeCmd();
    }
  });

  window.addEventListener("keydown", (e) => {
    if (e.altKey) return;
    const mod = e.ctrlKey || e.metaKey;
    const keyLower = (e.key || "").toLowerCase();

    if (mod && !e.shiftKey && keyLower === "k") {
      e.preventDefault();
      if ($("cmd-backdrop")?.classList.contains("hidden")) App.openCmd();
      else App.closeCmd();
      return;
    }
    if (e.key === "Escape" && !$("import-preview")?.open) {
      if (App.anyModalOpen()) {
        e.preventDefault();
        App.closeCmd();
        App.closeSubModal();
        App.closeNodeEditor();
        App.closeShortcutsModal();
        if (!$("oobe-modal-backdrop")?.classList.contains("hidden")) {
          App.closeOobeModal?.(true);
        }
        App.closeProfileModal?.();
        App.closeQrModal?.();
        App.closeConnectionDrawer?.();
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
    if ((mod && !e.shiftKey && e.key === "/") || (!App.isEditableTarget(e.target) && !mod && e.key === "?")) {
      if (!App.anyModalOpen() || shortcutsOpen) {
        e.preventDefault();
        if (shortcutsOpen) App.closeShortcutsModal();
        else App.openShortcutsModal();
      }
      return;
    }

    if (mod && !e.shiftKey && keyLower === "f" && !App.anyModalOpen()) {
      e.preventDefault();
      if (state.page === "activity") {
        $("act-search")?.focus();
      } else if (state.page === "rules") {
        $("input-route-test")?.focus();
      } else if (state.page === "settings") {
        $("settings-search")?.focus();
      } else {
        if (state.page !== "nodes") App.switchPage("nodes");
        $("node-search")?.focus();
      }
      return;
    }

    if (App.anyModalOpen() || App.isEditableTarget(e.target)) return;
    if (mod && e.shiftKey && keyLower === "c") { e.preventDefault(); App.doTogglePower(); }
    else if (mod && e.key === "1") { e.preventDefault(); App.switchPage("home"); }
    else if (mod && e.key === "2") { e.preventDefault(); App.switchPage("nodes"); }
    else if (mod && e.key === "3" && App.isAdvancedMode?.()) { e.preventDefault(); App.switchPage("rules"); }
    else if (mod && e.key === "4" && App.isAdvancedMode?.()) { e.preventDefault(); App.switchPage("activity"); }
    else if (mod && e.key === "5") { e.preventDefault(); App.switchPage("settings"); }
    else if (mod && !e.shiftKey && keyLower === "r") { e.preventDefault(); App.pollDiag(); App.toast(isEn() ? "Telemetry refreshed" : "已刷新实时状态"); }
  });

  $("hero-power-switch").addEventListener("click", App.doTogglePower);
  $("hero-node-pill")?.addEventListener("click", () => App.switchPage("nodes"));

  $("hero-fault-maint").addEventListener("click", () => {
    const action = $("hero-fault-maint").dataset.action || (String(state.diag?.phase).toLowerCase() === "restoring" ? "recover" : "diag");
    if (action === "recover") {
      App.openNetworkRecovery();
    } else if (action === "sync-geo") {
      App.withButtonBusy($("hero-fault-maint"), isEn() ? "Syncing…" : "正在同步…", async () => {
        try {
          const msg = await invoke("update_geodata");
          state.takeoverError = null;
          App.toast(msg);
          await App.pollDiag();
          App.renderAll();
        } catch (e) {
          App.toast(String(e), true);
        }
      });
    } else {
      App.switchPage("settings");
      App.switchSettingsTab("maint");
      $("btn-support").focus();
    }
  });
  $("home-exit-text")?.addEventListener("click", async () => {
    const ip = state.exitProbe?.reachable ? state.exitProbe.exit_ip : null;
    if (!ip) return;
    try {
      await navigator.clipboard.writeText(ip);
      App.toast(isEn() ? `Copied exit IP: ${ip}` : `已复制出口 IP：${ip}`);
    } catch (err) { App.toast(String(err), true); }
  });
  $("btn-probe-exit").addEventListener("click", App.doProbeExit);
  $("btn-speed-test").addEventListener("click", App.doSpeedTest);
  $("btn-goto-nodes").addEventListener("click", () => App.switchPage("nodes"));
  $("btn-home-open-adv")?.addEventListener("click", () => App.setUiAdvancedMode?.(true));
  $("btn-home-quick-import")?.addEventListener("click", () => {
    App.switchPage("nodes");
    $("import-drawer")?.classList.remove("hidden");
    setTimeout(() => $("input-sub-url")?.focus(), 20);
  });
  $("btn-act-switch-tun")?.addEventListener("click", () => App.doSetTakeover("tun"));
  $("btn-home-fastest")?.addEventListener("click", () => App.runNodeLatencyBatch("switch"));
  $("btn-home-ping")?.addEventListener("click", () => App.runNodeLatencyBatch("measure"));
  $("sw-home-dns")?.addEventListener("click", () => App.doApplyRouting({ strict_dns: !state.store.routing.strict_dns }));
  $("sw-home-lock")?.addEventListener("click", () => App.doApplyRouting({ exit_lock: !state.store.routing.exit_lock }));
  $("home-rmode-seg")?.querySelectorAll("[data-rmode]").forEach((b) => {
    b.addEventListener("click", () => {
      const m = b.dataset.rmode;
      App.doApplyRouting({ routing_mode: m, bypass_cn: m === "rule" });
    });
  });
  $("home-strategy-seg")?.querySelectorAll(".mseg-btn").forEach((b) => {
    b.addEventListener("click", async () => {
      const strat = b.dataset.strat;
      if (strat === "fastest") {
        await App.doSaveRouting({ node_strategy: "fastest", auto_failover: true });
        App.runNodeLatencyBatch("switch");
      } else if (strat === "failover") {
        await App.doSaveRouting({ node_strategy: "failover", auto_failover: true }, isEn() ? "Strategy: Auto Failover" : "已切换策略：异常自动切备用");
      } else {
        await App.doSaveRouting({ node_strategy: "fixed", auto_failover: false }, isEn() ? "Strategy: Fixed Node" : "已切换策略：固定当前节点");
      }
    });
  });
  $("home-route-node").addEventListener("click", () => {
    state.regionFilter = "all";
    App.switchPage("nodes");
  });
  $("home-route-groups").addEventListener("click", () => App.switchPage("rules"));
  $("route-mode")?.querySelectorAll("[data-rmode]").forEach((button) => {
    button.addEventListener("click", () => {
      const mode = button.dataset.rmode;
      App.doApplyRouting({ routing_mode: mode, bypass_cn: mode === "rule" });
    });
  });
  $("btn-rules-open-geodata")?.addEventListener("click", () => {
    App.switchPage("settings");
    App.switchSettingsTab("maint");
  });
  $("home-takeover-seg")?.querySelectorAll("[data-take]").forEach((b) => {
    b.addEventListener("click", () => {
      const target = b.dataset.take;
      const engaged = App.isPhaseActive(state.diag?.phase) || !!state.sysproxy?.journal_active || !!state.localCoreRunning;
      if (engaged) {
        App.doSetTakeover(target);
      } else {
        const msg = target === "sysproxy"
          ? (isEn() ? "Mode set: System Proxy (flip switch to start)" : "已设为系统代理模式（拨动开关生效）")
          : target === "port"
            ? (isEn() ? "Mode set: Local Port (flip switch to start)" : "已设为仅本地端口模式（拨动开关生效）")
            : (isEn() ? "Mode set: TUN NIC (flip switch to start)" : "已设为 TUN 网卡模式（拨动开关生效）");
        App.doSaveRouting({ takeover_mode: target }, msg);
      }
    });
  });
  window.__TAURI__?.event?.listen?.("netd://sync", () => { App.bootstrap().then(App.pollDiag); });
  window.__TAURI__?.event?.listen?.("netd://open-settings", () => { App.switchPage("settings"); });
  window.__TAURI__?.event?.listen?.("netd://open-recovery", App.openNetworkRecovery);
  window.__TAURI__?.event?.listen?.("netd://takeover-result", ({ payload: [mode, message] }) => {
    state.takeoverError = message ? { mode, nodeId: state.store.active_id, message } : null;
    if (message) App.switchPage("home");
    App.renderHome();
  });
  window.__TAURI__?.event?.listen?.("netd://ping-progress", ({ payload }) => {
    if (!payload || !payload.id) return;
    App.recordLatency(payload.id, payload.latency_ms, false);
    state.activePingStreamIds?.add(payload.id);
    if (typeof payload.done === "number" && typeof payload.total === "number") {
      state.pingProgress = { done: payload.done, total: payload.total };
    }
    if (state.page === "nodes") App.renderNodes();
    else if (state.page === "home") App.renderHome();
  });

  document.addEventListener("click", (e) => {
    document.querySelectorAll("details.node-more[open], details.nodes-manage[open]").forEach((det) => {
      if (!det.contains(e.target)) det.open = false;
    });
  });

  const bindEnter = (inputId, handler) => {
    $(inputId)?.addEventListener("keydown", (e) => {
      if (e.key === "Enter") { e.preventDefault(); handler(); }
    });
  };

  let nodeSearchTimer = null;
  $("node-search").addEventListener("input", () => {
    clearTimeout(nodeSearchTimer);
    nodeSearchTimer = setTimeout(App.renderNodes, 120);
  });
  $("btn-nodes-ping").addEventListener("click", () => {
    const visible = App.getFilteredNodes();
    const total = (state.store.nodes || []).length;
    const ids = visible.length > 0 && visible.length < total ? visible.map((n) => n.id) : null;
    App.runNodeLatencyBatch("measure", ids);
  });
  $("btn-nodes-pick-fastest")?.addEventListener("click", () => {
    $("nodes-manage-menu")?.removeAttribute("open");
    App.doPickFastestNode();
  });
  let confirmPurgeTimer = null;
  const resetPurgeConfirm = () => {
    clearTimeout(confirmPurgeTimer);
    confirmPurgeTimer = null;
    state.confirmPurgeTo = false;
    const btn = $("btn-nodes-purge-to");
    if (btn) btn.textContent = tr("nodes.purge_to", "清理超时节点");
  };
  $("btn-nodes-purge-to")?.addEventListener("click", async () => {
    const deadIds = (state.store.nodes || []).filter((n) => state.latencies[n.id] === "timeout").map((n) => n.id);
    if (!deadIds.length) {
      resetPurgeConfirm();
      $("nodes-manage-menu")?.removeAttribute("open");
      App.toast(isEn() ? "No timed-out nodes to purge" : "当前没有已测超时的节点");
      return;
    }
    if (!state.confirmPurgeTo) {
      state.confirmPurgeTo = true;
      $("btn-nodes-purge-to").textContent = isEn() ? `Confirm Purge (${deadIds.length})?` : `确认清理 ${deadIds.length} 个?`;
      clearTimeout(confirmPurgeTimer);
      confirmPurgeTimer = setTimeout(resetPurgeConfirm, 4500);
      return;
    }
    resetPurgeConfirm();
    $("nodes-manage-menu")?.removeAttribute("open");
    try {
      state.store = await invoke("remove_nodes_bulk", { ids: deadIds });
      App.toast(isEn() ? `Purged ${deadIds.length} timed-out nodes` : `已清理 ${deadIds.length} 个超时节点`);
      App.renderAll();
    } catch (err) { App.toast(String(err), true); }
  });
  $("nodes-view-seg")?.querySelectorAll("[data-view]").forEach((btn) => {
    btn.addEventListener("click", () => {
      const next = btn.dataset.view === "list" ? "list" : "card";
      if (state.nodesView === next) return;
      state.nodesView = next;
      try { localStorage.setItem("netd.nodesView", next); } catch {}
      App.renderNodes();
    });
  });
  $("btn-toggle-import").addEventListener("click", () => $("import-drawer").classList.toggle("hidden"));
  $("btn-paste-import").addEventListener("click", App.doPasteImport);
  const doFetchUrl = async () => {
    const url = $("input-sub-url").value.trim();
    if (url && await App.importWithPreview(url, true)) $("input-sub-url").value = "";
  };
  const doImportText = async () => {
    const text = $("input-sub-text").value.trim();
    if (text && await App.importWithPreview(text, false)) $("input-sub-text").value = "";
  };
  $("btn-fetch-url").addEventListener("click", doFetchUrl);
  $("btn-import-text").addEventListener("click", doImportText);
  bindEnter("input-sub-url", doFetchUrl);
  bindEnter("input-sub-text", doImportText);

  let confirmClearTimer = null;
  $("btn-clear-nodes").addEventListener("click", async () => {
    if (!state.confirmClear) {
      state.confirmClear = true;
      $("btn-clear-nodes").textContent = isEn() ? "Confirm Clear?" : "确认清空?";
      clearTimeout(confirmClearTimer);
      confirmClearTimer = setTimeout(() => { state.confirmClear = false; $("btn-clear-nodes").textContent = tr("nodes.btn_clear", "清空节点"); }, 4000);
      return;
    }
    clearTimeout(confirmClearTimer);
    confirmClearTimer = null;
    state.confirmClear = false;
    $("btn-clear-nodes").textContent = tr("nodes.btn_clear", "清空节点");
    try { state.store = await invoke("clear_nodes"); App.toast(isEn() ? "All nodes cleared" : "已清空全部节点"); App.renderAll(); } catch (e) { App.toast(String(e), true); }
  });
  $("btn-refresh-subs").addEventListener("click", () => App.withButtonBusy($("btn-refresh-subs"), isEn() ? "Refreshing…" : "刷新中…", async () => {
    App.toast(isEn() ? "Refreshing subscriptions…" : "正在刷新订阅…");
    try { state.store = await invoke("refresh_subs"); App.toast(isEn() ? "Subscriptions refreshed" : "订阅刷新完成"); App.renderAll(); } catch (e) { App.toast(String(e), true); }
  }));

  $("tab-conns").addEventListener("click", () => { state.actTab = "conns"; $("tab-conns").classList.add("active"); $("tab-logs").classList.remove("active"); App.pollActivity(); });
  $("tab-logs").addEventListener("click", () => { state.actTab = "logs"; $("tab-logs").classList.add("active"); $("tab-conns").classList.remove("active"); App.pollActivity(); });
  $("act-search").addEventListener("input", App.renderActivity);
  $("btn-pause-act")?.addEventListener("click", () => {
    state.actPaused = !state.actPaused;
    if (!state.actPaused) App.pollActivity();
    else App.renderActivity();
  });
  $("btn-only-active").addEventListener("click", () => { state.onlyActiveConns = !state.onlyActiveConns; localStorage.setItem("netd.onlyActiveConns", state.onlyActiveConns ? "1" : "0"); App.renderActivity(); });
  $("act-sort")?.addEventListener("change", () => {
    state.actSort = $("act-sort").value || "recent";
    try { localStorage.setItem("netd.actSort", state.actSort); } catch {}
    App.renderActivity();
  });
  $("btn-batch-proxy")?.addEventListener("click", () => App.applyBatchConnRule("proxy"));
  $("btn-batch-direct")?.addEventListener("click", () => App.applyBatchConnRule("direct"));
  $("btn-batch-block")?.addEventListener("click", () => App.applyBatchConnRule("block"));
  $("btn-batch-clear")?.addEventListener("click", () => {
    state.selectedConnTargets.clear();
    App.renderActivity();
  });
  $("btn-kill-all-conns")?.addEventListener("click", async () => {
    try {
      const res = await invoke("kill_connections", { id: null });
      await App.handleKillOutcome(res, false);
    } catch (err) { App.toast(String(err), true); }
  });

  $("settings-tabs").querySelectorAll("[data-stab]").forEach((b) => b.addEventListener("click", () => {
    if (state.settingsFilter) {
      state.settingsFilter = "";
      if ($("settings-search")) $("settings-search").value = "";
    }
    App.switchSettingsTab(b.dataset.stab);
  }));
  $("settings-search")?.addEventListener("input", () => {
    state.settingsFilter = $("settings-search").value || "";
    App.applySettingsFilter();
  });
  $("btn-settings-search-clear")?.addEventListener("click", () => {
    state.settingsFilter = "";
    if ($("settings-search")) {
      $("settings-search").value = "";
      $("settings-search").focus();
    }
    App.applySettingsFilter();
  });
  $("mcp-policy-seg")?.querySelectorAll("[data-mcp-pol]").forEach((b) => b.addEventListener("click", async () => {
    const policy = b.dataset.mcpPol;
    try {
      state.mcpState = await invoke("set_mcp_policy", { policy });
      if (state.store?.routing && state.mcpState?.policy) {
        state.store.routing.mcp_write_policy = state.mcpState.policy;
      }
      App.renderMcpPanel();
      App.toast(isEn() ? `MCP write policy set to ${policy}` : `MCP 写权限已设为：${policy}`);
    } catch (e) { App.toast(String(e), true); }
  }));
  $("btn-mcp-refresh")?.addEventListener("click", App.refreshMcpState);
  $("btn-open-shortcuts")?.addEventListener("click", App.openShortcutsModal);
  $("btn-shortcuts-close")?.addEventListener("click", App.closeShortcutsModal);
  $("shortcuts-modal-backdrop")?.addEventListener("click", (e) => {
    if (e.target === $("shortcuts-modal-backdrop")) App.closeShortcutsModal();
  });

  $("sw-ui-advanced")?.addEventListener("click", () => App.setUiAdvancedMode?.(!App.isAdvancedMode?.()));
  $("sw-autostart").addEventListener("click", async () => {
    try { state.autostart = await invoke("set_autostart", { on: !state.autostart }); App.toast(state.autostart ? (isEn() ? "Launch at login enabled" : "已开启开机静默自启") : (isEn() ? "Launch at login disabled" : "已关闭开机自启")); App.renderSettings(); } catch (e) { App.toast(String(e), true); }
  });
  $("sw-autoconnect").addEventListener("click", () => App.doSaveRouting({ auto_connect: !state.store.routing.auto_connect }, isEn() ? "Auto-connect updated" : "已更新启动自动连接"));
  $("sw-failover").addEventListener("click", () => App.doSaveRouting({ auto_failover: !state.store.routing.auto_failover }, isEn() ? "Failover setting updated" : "已更新后台自动测速与故障切换"));
  $("failover-interval-seg")?.querySelectorAll("[data-fint]").forEach((b) => b.addEventListener("click", () => App.doSaveRouting({ failover_interval_secs: Number(b.dataset.fint) }, isEn() ? "Probe interval updated" : "已更新自动巡检间隔")));
  $("btn-theme-light").addEventListener("click", () => App.doSaveRouting({ theme: "light" }));
  $("btn-theme-dark").addEventListener("click", () => App.doSaveRouting({ theme: "dark" }));
  $("btn-theme-system")?.addEventListener("click", () => App.doSaveRouting({ theme: "system" }));
  $("sw-set-dns").addEventListener("click", () => App.doApplyRouting({ strict_dns: !state.store.routing.strict_dns }));
  $("sw-set-lock").addEventListener("click", () => App.doApplyRouting({ exit_lock: !state.store.routing.exit_lock }));
  $("sw-block-webrtc")?.addEventListener("click", () => App.doApplyRouting({ block_webrtc: !state.store.routing.block_webrtc }));
  $("btn-set-switch-tun")?.addEventListener("click", () => App.doSetTakeover("tun"));
  $("sw-set-lan").addEventListener("click", () => App.doApplyRouting({ auto_bypass_lan: !state.store.routing.auto_bypass_lan }));
  $("sw-fake-ip")?.addEventListener("click", () => App.doApplyRouting({ fake_ip: !state.store.routing.fake_ip }));

  $("sw-allow-lan").addEventListener("click", () => {
    const r = state.store.routing || {};
    const nextAllow = !r.allow_lan;
    const patch = { allow_lan: nextAllow };
    if (nextAllow && !String(r.lan_auth_pass || "").trim()) {
      patch.lan_auth_user = String(r.lan_auth_user || "").trim() || "netd";
      patch.lan_auth_pass = App.generateLanPassword();
    }
    App.doApplyRouting(patch);
  });
  $("btn-lan-auth-gen")?.addEventListener("click", () => {
    if ($("lan-auth-user") && !$("lan-auth-user").value.trim()) $("lan-auth-user").value = "netd";
    if ($("lan-auth-pass")) $("lan-auth-pass").value = App.generateLanPassword();
  });
  $("btn-lan-auth-apply")?.addEventListener("click", () => {
    const user = ($("lan-auth-user")?.value || "").trim();
    const pass = ($("lan-auth-pass")?.value || "").trim();
    if (!user || !pass) {
      App.toast(isEn() ? "Enter both LAN username and password" : "请填写完整的局域网用户名与密码", true);
      return;
    }
    App.doApplyRouting({ lan_auth_user: user, lan_auth_pass: pass });
  });
  $("dns-seg").querySelectorAll("[data-dns]").forEach((b) => b.addEventListener("click", () => App.doApplyRouting({ dns_server: b.dataset.dns })));
  const applyCustomDns = () => {
    const val = ($("dns-custom-input")?.value || "").trim();
    if (!val) { App.toast(isEn() ? "Enter an IP or https:// / tls:// / quic:// DNS address" : "请输入 IP 地址或 https:// / tls:// / quic:// DNS 地址", true); return; }
    App.doApplyRouting({ dns_server: val });
  };
  $("btn-dns-custom-apply")?.addEventListener("click", applyCustomDns);
  bindEnter("dns-custom-input", applyCustomDns);

  $("sub-refresh-seg").querySelectorAll("[data-hours]").forEach((b) => b.addEventListener("click", () => App.doSaveRouting({ sub_auto_update_hours: Number(b.dataset.hours) }, isEn() ? "Refresh interval updated" : "已更新订阅自动刷新周期")));
  $("btn-gen-health").addEventListener("click", App.doHealthCheck);
  $("btn-maint-health").addEventListener("click", App.doHealthCheck);
  $("btn-maint-setup").addEventListener("click", () => App.doSetupAll(false));
  $("btn-install-singbox")?.addEventListener("click", () => App.doInstallSingbox(null));
  $("btn-toggle-sb-local")?.addEventListener("click", () => {
    $("singbox-local-row")?.classList.toggle("hidden");
    $("input-singbox-path")?.focus();
  });
  const importSingboxLocal = () => {
    const p = $("input-singbox-path")?.value.trim();
    if (!p) { App.toast(isEn() ? "Enter local path to sing-box.exe" : "请先输入 sing-box.exe 的本地路径", true); return; }
    App.doInstallSingbox(p);
  };
  $("btn-import-singbox")?.addEventListener("click", importSingboxLocal);
  bindEnter("input-singbox-path", importSingboxLocal);

  $("btn-update-geodata")?.addEventListener("click", () => App.withButtonBusy($("btn-update-geodata"), isEn() ? "Updating…" : "正在更新…", async () => {
    try {
      const msg = await invoke("update_geodata");
      App.toast(msg);
    } catch (e) {
      App.toast(String(e), true);
    } finally {
      App.handleGeodataProgress?.({ stage: "done" });
    }
  }));

  $("btn-crash-export")?.addEventListener("click", () => App.withButtonBusy($("btn-crash-export"), isEn() ? "Exporting…" : "导出中…", async () => {
    try {
      const res = await invoke("export_support_bundle");
      const bundle = typeof res === "string"
        ? { path: res, redacted: true, included_sections: [] }
        : (res || {});
      state.supportBundle = bundle;
      App.renderSupportBundleResult();
      App.toast(`${isEn() ? "Support bundle exported: " : "诊断包已导出："}${bundle.path || ""}`);
    } catch (e) { App.toast(String(e), true); }
  }));
  $("btn-crash-dismiss")?.addEventListener("click", async () => {
    try {
      await invoke("dismiss_crash_notice");
      state.crashNotice = null;
      App.renderHome();
      App.toast(isEn() ? "Crash notice dismissed" : "已忽略本次崩溃提醒");
    } catch (e) { App.toast(String(e), true); }
  });

  const applyLocalPorts = async () => {
    const socks = Number($("input-socks-port")?.value);
    const http = Number($("input-http-port")?.value);
    const valid = (p) => Number.isInteger(p) && p >= 1024 && p <= 65500;
    if (!valid(socks) || !valid(http) || socks === http) {
      App.toast(isEn() ? "Ports must be distinct integers in 1024–65500" : "SOCKS5 与 HTTP 端口须为 1024–65500 之间且互不相同的整数", true);
      return;
    }
    const conflict = (p) => p === 10553 || (p >= 11000 && p < 11128);
    if (conflict(socks) || conflict(http)) {
      App.toast(isEn() ? "Port conflicts with reserved internal ports (10553 / 11000–11127)" : "端口与内置保留端口（10553 / 11000–11127）冲突", true);
      return;
    }
    if ($("input-socks-port")) delete $("input-socks-port").dataset.dirty;
    if ($("input-http-port")) delete $("input-http-port").dataset.dirty;
    await App.doApplyRouting({ local_socks_port: socks, local_http_port: http });
  };
  $("input-socks-port")?.addEventListener("input", (e) => { e.target.dataset.dirty = "1"; });
  $("input-http-port")?.addEventListener("input", (e) => { e.target.dataset.dirty = "1"; });
  $("btn-ports-apply")?.addEventListener("click", applyLocalPorts);
  bindEnter("input-socks-port", applyLocalPorts);
  bindEnter("input-http-port", applyLocalPorts);

  $("input-sysproxy")?.addEventListener("input", App.updateDevCmdPreview);
  $("btn-sp-on").addEventListener("click", () => App.doSetTakeover("sysproxy"));
  $("btn-sp-off").addEventListener("click", () => App.doSetTakeover("off"));
  $("btn-uwp").addEventListener("click", async () => { try { state.uwpText = await invoke("exempt_uwp"); App.toast(isEn() ? "UWP loopback exemptions updated" : "UWP 回环豁免已更新"); App.renderSettings(); } catch (e) { App.toast(String(e), true); } });
  $("preset-ai").addEventListener("click", () => App.togglePreset("ai"));
  $("preset-dev").addEventListener("click", () => App.togglePreset("dev"));
  $("preset-media").addEventListener("click", () => App.togglePreset("media"));
  const RULE_INPUT_IDS = [
    "input-direct-domains",
    "input-proxy-domains",
    "input-block-domains",
    "input-direct-ips",
    "input-proxy-ips",
    "input-block-ips",
    "input-bypass-cidrs",
  ];
  RULE_INPUT_IDS.forEach((id) => {
    $(id)?.addEventListener("input", (e) => { e.target.dataset.dirty = "1"; });
  });
  $("btn-save-domains").addEventListener("click", async () => {
    const parse = (s) => s.split(/[\s,]+/).map((x) => x.trim()).filter(Boolean);
    const ok = await App.doApplyRouting({
      direct_domains: parse($("input-direct-domains").value),
      proxy_domains: parse($("input-proxy-domains").value),
      block_domains: parse($("input-block-domains").value),
      direct_ips: parse($("input-direct-ips").value),
      proxy_ips: parse($("input-proxy-ips").value),
      block_ips: parse($("input-block-ips")?.value || ""),
      bypass_cidrs: parse($("input-bypass-cidrs")?.value || ""),
    });
    if (ok) {
      RULE_INPUT_IDS.forEach((id) => { if ($(id)) delete $(id).dataset.dirty; });
    }
  });

  const copyShell = async (label, txt) => { try { await navigator.clipboard.writeText(txt); App.toast(isEn() ? `Copied ${label} command` : `已复制 ${label} 代理命令`); } catch (e) { App.toast(String(e), true); } };
  $("btn-copy-ps").addEventListener("click", () => { const a = $("input-sysproxy").value.trim() || `127.0.0.1:${App.localPorts().http}`; const s = App.deriveSocksAddr(a); copyShell("PowerShell", `$env:HTTP_PROXY="http://${a}"; $env:HTTPS_PROXY="http://${a}"; $env:ALL_PROXY="socks5h://${s}"`); });
  $("btn-copy-cmd").addEventListener("click", () => { const a = $("input-sysproxy").value.trim() || `127.0.0.1:${App.localPorts().http}`; const s = App.deriveSocksAddr(a); copyShell("CMD", `set HTTP_PROXY=http://${a} && set HTTPS_PROXY=http://${a} && set ALL_PROXY=socks5h://${s}`); });
  $("btn-copy-bash").addEventListener("click", () => { const a = $("input-sysproxy").value.trim() || `127.0.0.1:${App.localPorts().http}`; const s = App.deriveSocksAddr(a); copyShell("Bash", `export HTTP_PROXY="http://${a}" HTTPS_PROXY="http://${a}" ALL_PROXY="socks5h://${s}"`); });
  $("btn-git-on").addEventListener("click", async () => { try { const a = $("input-sysproxy").value.trim() || `127.0.0.1:${App.localPorts().http}`; state.gitProxy = await invoke("set_git_proxy", { url: `http://${a}` }); App.toast(isEn() ? "Git global proxy enabled" : "已启用 Git 全局代理"); App.renderSettings(); } catch (e) { App.toast(String(e), true); } });
  $("btn-git-off").addEventListener("click", async () => { try { state.gitProxy = await invoke("set_git_proxy", { url: null }); App.toast(isEn() ? "Git global proxy cleared" : "已清除 Git 全局代理"); App.renderSettings(); } catch (e) { App.toast(String(e), true); } });

  const bindProtocolSwitch = (id, scheme) => {
    $(id)?.addEventListener("click", () => {
      const currentlyOn = $(id)?.getAttribute("aria-checked") === "true";
      const next = !currentlyOn;
      App.withButtonBusy($(id), null, async () => {
        try {
          state.protocolStatus = await invoke("set_protocol_handler", { scheme, enabled: next });
          App.renderSettings();
          App.toast(
            next
              ? (isEn() ? `Registered ${scheme}:// URL handler` : `已注册 ${scheme}:// 协议接管`)
              : (isEn() ? `Unregistered ${scheme}:// URL handler` : `已取消注册 ${scheme}:// 协议`)
          );
        } catch (e) { App.toast(String(e), true); }
      });
    });
  };
  bindProtocolSwitch("sw-proto-netd", "netd");
  bindProtocolSwitch("sw-proto-clash", "clash");

  const getWd = () => ({
    url: $("wd-url").value.trim(),
    username: $("wd-user").value.trim(),
    password: $("wd-pass").value,
    passphrase: $("wd-passphrase")?.value || "",
  });
  $("btn-wd-up").addEventListener("click", () => App.withButtonBusy($("btn-wd-up"), isEn() ? "Uploading…" : "上传中…", async () => {
    App.toast(isEn() ? "Uploading to WebDAV…" : "正在上传到 WebDAV…");
    try { const u = await invoke("webdav_upload", { cfg: getWd() }); App.toast(isEn() ? `Synced: ${u}` : `同步成功：${u}`); } catch (e) { App.toast(String(e), true); }
  }));
  $("btn-wd-down").addEventListener("click", () => App.withButtonBusy($("btn-wd-down"), isEn() ? "Restoring…" : "恢复中…", async () => {
    App.toast(isEn() ? "Restoring from WebDAV…" : "正在从 WebDAV 恢复…");
    try { state.store = await invoke("webdav_download", { cfg: getWd() }); App.toast(isEn() ? "Restored from cloud" : "已从云端恢复配置"); App.renderAll(); } catch (e) { App.toast(String(e), true); }
  }));

  $("btn-backup").addEventListener("click", () => App.withButtonBusy($("btn-backup"), null, async () => {
    try { App.toast(`${isEn() ? "Backed up to " : "已备份至 "}${await invoke("backup_profiles")}`); } catch (e) { App.toast(String(e), true); }
  }));
  $("btn-restore").addEventListener("click", () => App.withButtonBusy($("btn-restore"), null, async () => {
    try { state.store = await invoke("restore_backup"); App.toast(isEn() ? "Backup restored" : "已从备份恢复"); App.renderAll(); } catch (e) { App.toast(String(e), true); }
  }));
  $("btn-open-dir").addEventListener("click", () => invoke?.("open_data_dir").catch((e) => App.toast(String(e), true)));

  $("btn-top-update").addEventListener("click", () => {
    App.switchPage("settings");
    App.switchSettingsTab("maint");
  });
  $("btn-check-upd").addEventListener("click", () => App.doCheckUpdates(false));
  $("btn-install-upd").addEventListener("click", App.doInstallUpdate);
  setTimeout(() => App.doCheckUpdates(true), 5000);

  $("btn-support").addEventListener("click", () => App.withButtonBusy($("btn-support"), isEn() ? "Exporting…" : "导出中…", async () => {
    try {
      const res = await invoke("export_support_bundle");
      const bundle = typeof res === "string"
        ? { path: res, redacted: true, included_sections: [] }
        : (res || {});
      state.supportBundle = bundle;
      App.renderSupportBundleResult();
      App.toast(`${isEn() ? "Support bundle exported: " : "诊断包已导出："}${bundle.path || ""}`);
    } catch (e) { App.toast(String(e), true); }
  }));
  $("btn-support-copy")?.addEventListener("click", async () => {
    const path = state.supportBundle?.path || $("support-bundle-path")?.textContent?.trim();
    if (!path) return;
    try {
      await navigator.clipboard.writeText(path);
      App.toast(isEn() ? "Support bundle path copied" : "已复制诊断包路径");
    } catch (e) { App.toast(String(e), true); }
  });
  $("btn-support-open")?.addEventListener("click", async () => {
    try {
      await invoke("open_data_dir", { sidecars: false });
    } catch (e) { App.toast(String(e), true); }
  });
  let confirmRecoverTimer = null;
  $("btn-recover").addEventListener("click", async () => {
    if (!state.confirmRecover) {
      state.confirmRecover = true;
      $("btn-recover").textContent = isEn() ? "Confirm TUN recovery?" : "确认恢复 TUN？";
      clearTimeout(confirmRecoverTimer);
      confirmRecoverTimer = setTimeout(() => { state.confirmRecover = false; $("btn-recover").textContent = tr("set.maint_recover_btn", "恢复 TUN 网络"); }, 4500);
      return;
    }
    clearTimeout(confirmRecoverTimer);
    confirmRecoverTimer = null;
    state.confirmRecover = false;
    await App.withButtonBusy($("btn-recover"), isEn() ? "Recovering…" : "恢复中…", async () => {
      try {
        await invoke("recover_network");
        await App.refreshQuickState();
        await App.pollDiag();
        App.toast(isEn() ? "Network routes & firewall restored" : "已完成网络状态恢复");
      } catch (e) { App.toast(String(e), true); }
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
      if (await App.importWithPreview(content, false)) App.switchPage("nodes");
    } catch (err) { App.toast(String(err), true); }
  });

  $("btn-manage-subs").addEventListener("click", App.openSubModal);
  $("btn-sub-modal-close").addEventListener("click", App.closeSubModal);
  $("sub-modal-backdrop").addEventListener("click", (e) => { if (e.target === $("sub-modal-backdrop")) App.closeSubModal(); });

  $("btn-node-modal-close").addEventListener("click", App.closeNodeEditor);
  $("node-modal-backdrop").addEventListener("click", (e) => { if (e.target === $("node-modal-backdrop")) App.closeNodeEditor(); });
  $("ed-node-insecure").addEventListener("click", () => {
    const cur = $("ed-node-insecure").getAttribute("aria-checked") === "true";
    App.setSwitch($("ed-node-insecure"), !cur);
  });
  $("btn-node-save").addEventListener("click", async () => {
    const dialerProxyId = $("ed-node-dialer")?.value.trim() || null;
    if (state.createMode) {
      const proto = $("ed-node-proto").value;
      const name = $("ed-node-name").value.trim();
      const host = $("ed-node-host").value.trim();
      const port = Number($("ed-node-port").value);
      const secret = $("ed-node-secret").value.trim();
      const sni = $("ed-node-sni").value.trim() || null;
      const allowInsecure = $("ed-node-insecure").getAttribute("aria-checked") === "true";
      if (!name || !host || !(port >= 1 && port <= 65535)) {
        App.toast(isEn() ? "Enter a valid node name, host, and port" : "请填写有效的节点名称、地址和端口", true);
        return;
      }
      let kind;
      if (proto === "vless") {
        if (!secret) { App.toast(isEn() ? "Enter VLESS UUID" : "请填写 VLESS UUID", true); return; }
        kind = { protocol: "vless", uuid: secret, security: "tls", sni, network: "tcp", allow_insecure: allowInsecure };
      } else if (proto === "trojan") {
        if (!secret) { App.toast(isEn() ? "Enter Trojan password" : "请填写 Trojan 密码", true); return; }
        kind = { protocol: "trojan", password: secret, sni, allow_insecure: allowInsecure };
      } else if (proto === "hysteria2") {
        if (!secret) { App.toast(isEn() ? "Enter Hysteria2 password" : "请填写 Hysteria2 密码", true); return; }
        kind = { protocol: "hysteria2", password: secret, sni, allow_insecure: allowInsecure };
      } else if (proto === "any_tls") {
        if (!secret) { App.toast(isEn() ? "Enter AnyTLS password" : "请填写 AnyTLS 密码", true); return; }
        kind = { protocol: "any_tls", password: secret, sni, allow_insecure: allowInsecure };
      } else if (proto === "tuic") {
        if (!secret) { App.toast(isEn() ? "Enter TUIC UUID (optional :password)" : "请填写 TUIC UUID（可附 :密码）", true); return; }
        const colonIdx = secret.indexOf(":");
        const uuid = colonIdx >= 0 ? secret.slice(0, colonIdx) : secret;
        const pw = colonIdx >= 0 ? secret.slice(colonIdx + 1) : "";
        kind = { protocol: "tuic", uuid, password: pw, sni, congestion_control: "bbr", udp_relay_mode: "native", allow_insecure: allowInsecure };
      } else if (proto === "hysteria1") {
        if (!secret) { App.toast(isEn() ? "Enter Hysteria1 auth password" : "请填写 Hysteria1 认证密码", true); return; }
        kind = { protocol: "hysteria1", auth: secret, sni, up_mbps: 50, down_mbps: 200, allow_insecure: allowInsecure };
      } else if (proto === "ssh") {
        const user = $("ed-node-method").value.trim() || "root";
        kind = { protocol: "ssh", username: user, password: secret || null };
      } else if (proto === "shadowsocks") {
        if (!secret) { App.toast(isEn() ? "Enter Shadowsocks password" : "请填写 Shadowsocks 密码", true); return; }
        kind = { protocol: "shadowsocks", method: $("ed-node-method").value.trim() || "aes-256-gcm", password: secret };
      } else if (proto === "http") {
        kind = { protocol: "http", tls: !!sni, sni, allow_insecure: allowInsecure };
      } else {
        kind = { protocol: "socks5", tls: !!sni, sni, allow_insecure: allowInsecure };
      }
      try {
        state.store = await invoke("add_node", { node: { id: "", name, host, port, dialer_proxy_id: dialerProxyId, ...kind } });
        App.toast(isEn() ? `Node created: ${name}` : `已新建节点：${name}`);
        App.closeNodeEditor();
        App.renderAll();
      } catch (err) { App.toast(String(err), true); }
      return;
    }
    if (!state.editingNode) return;
    const name = $("ed-node-name").value.trim();
    const host = $("ed-node-host").value.trim();
    const port = Number($("ed-node-port").value);
    if (!name || !host || !(port >= 1 && port <= 65535)) {
      App.toast(isEn() ? "Enter a valid node name, host, and port" : "请填写有效的节点名称、地址和端口", true);
      return;
    }
    state.editingNode.name = name;
    state.editingNode.host = host;
    state.editingNode.port = port;
    state.editingNode.dialer_proxy_id = dialerProxyId;
    const editProto = String(state.editingNode.protocol || "").toLowerCase();
    const editSecret = $("ed-node-secret")?.value.trim() || "";
    const editMethod = $("ed-node-method")?.value.trim() || "";
    if (editProto === "vless" || editProto === "vmess") {
      if (editSecret) state.editingNode.uuid = editSecret;
    } else if (editProto === "tuic") {
      if (editSecret) {
        const colonIdx = editSecret.indexOf(":");
        state.editingNode.uuid = colonIdx >= 0 ? editSecret.slice(0, colonIdx) : editSecret;
        state.editingNode.password = colonIdx >= 0 ? editSecret.slice(colonIdx + 1) : "";
      }
    } else if (editProto === "hysteria1") {
      if (editSecret) state.editingNode.auth = editSecret;
    } else if (editProto === "shadowsocks") {
      if (editMethod) state.editingNode.method = editMethod;
      if (editSecret) state.editingNode.password = editSecret;
    } else if (editProto === "ssh") {
      state.editingNode.username = editMethod || state.editingNode.username || "root";
      state.editingNode.password = editSecret || null;
    } else if (editProto === "http" || editProto === "socks5") {
      state.editingNode.username = editMethod || null;
      state.editingNode.password = editSecret || null;
    } else if (["trojan", "hysteria2", "any_tls", "shadow_tls"].includes(editProto)) {
      if (editSecret) state.editingNode.password = editSecret;
    }
    if ("sni" in state.editingNode) {
      const sni = $("ed-node-sni").value.trim();
      state.editingNode.sni = sni || null;
    }
    if ("allow_insecure" in state.editingNode) {
      state.editingNode.allow_insecure = $("ed-node-insecure").getAttribute("aria-checked") === "true";
    }
    if ("public_key" in state.editingNode && "short_id" in state.editingNode) {
      state.editingNode.public_key = $("ed-node-pbk").value.trim() || null;
      state.editingNode.short_id = $("ed-node-sid").value.trim() || null;
    }
    if ("alpn" in state.editingNode) {
      const rawAlpn = $("ed-node-alpn").value.trim();
      state.editingNode.alpn = rawAlpn ? rawAlpn.split(",").map((x) => x.trim()).filter(Boolean) : [];
    }
    if ("xhttp_mode" in state.editingNode) {
      state.editingNode.xhttp_mode = $("ed-node-xhttp").value.trim() || null;
    }
    if (state.editingNode.protocol === "hysteria2") {
      state.editingNode.mport = $("ed-node-mport").value.trim() || null;
      state.editingNode.pin_sha256 = $("ed-node-pin").value.trim() || null;
      const up = Number($("ed-node-up").value);
      const dn = Number($("ed-node-down").value);
      state.editingNode.up_mbps = up > 0 ? up : null;
      state.editingNode.down_mbps = dn > 0 ? dn : null;
    }
    try {
      state.store = await invoke("update_node", { node: state.editingNode, routing: state.store.routing });
      App.toast(isEn() ? "Node saved (applied live if active)" : "节点已保存（若为当前节点已免 UAC 热生效）");
      App.closeNodeEditor();
      App.renderAll();
    } catch (err) { App.toast(String(err), true); }
  });

  // v1.2.0 AdBlock, Social/Game presets, Rule JSON export/import, Copy logs
  $("sw-block-ads").addEventListener("click", () => App.doApplyRouting({ block_ads: !state.store.routing.block_ads }));
  $("preset-social").addEventListener("click", () => App.togglePreset("social"));
  $("preset-game").addEventListener("click", () => App.togglePreset("game"));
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
    try { await navigator.clipboard.writeText(payload); App.toast(isEn() ? "Exported full ruleset JSON to clipboard" : "已导出完整规则集 JSON 到剪贴板"); } catch (e) { App.toast(String(e), true); }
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
      await App.doApplyRouting(patch);
      App.toast(isEn() ? "Imported ruleset from clipboard and applied" : "已从剪贴板导入完整规则集并实时生效");
    } catch (e) { App.toast(isEn() ? "Clipboard does not contain valid rule JSON" : "剪贴板中不是有效的规则 JSON", true); }
  });
  $("btn-copy-logs").addEventListener("click", async () => {
    const lines = (state.logs || []).map((l) => `[${l.level.toUpperCase()}] ${l.message}`).join("\n");
    if (!lines) { App.toast(isEn() ? "No logs available to copy" : "当前暂无日志可复制"); return; }
    try { await navigator.clipboard.writeText(lines); App.toast(isEn() ? `Copied ${state.logs.length} log entries` : `已复制 ${state.logs.length} 条运行日志`); } catch (e) { App.toast(String(e), true); }
  });

  // v1.2.0 Manual Node Create mode on Node Modal
  $("ed-node-proto").addEventListener("change", App.updateCreateProtoFields);
  $("btn-add-node").addEventListener("click", () => {
    state.lastModalTrigger = document.activeElement;
    state.createMode = true;
    state.editingNode = null;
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
    App.setSwitch($("ed-node-insecure"), false);
    App.populateDialerSelect(null, "");
    $("ed-node-proto-info").textContent = isEn() ? "Added to library after saving" : "新建后自动加入节点库";
    App.updateCreateProtoFields();
    $("node-modal-backdrop").classList.remove("hidden");
    setTimeout(() => $("ed-node-name")?.focus(), 20);
  });

  $("sw-close-tray").addEventListener("click", () => {
    state.closeToTray = !state.closeToTray;
    localStorage.setItem("netd.closeToTray", state.closeToTray ? "1" : "0");
    invoke?.("set_close_to_tray", { enabled: state.closeToTray }).catch(() => {});
    App.toast(state.closeToTray
      ? (isEn() ? "Window will minimize to tray on close" : "关闭窗口时将最小化到托盘")
      : (isEn() ? "Window will quit Netd on close" : "关闭窗口时将直接退出 Netd"));
    App.renderSettings();
  });

  $("btn-add-app")?.addEventListener("click", () => {
    const val = ($("input-bypass-app")?.value || "").trim().replace(/^"|"$/g, "");
    const isAbsWin = /^[a-zA-Z]:[\\/]/.test(val) && val.length >= 4;
    const isBareExe = /^[^\\/:*?"<>|\s]+\.exe$/i.test(val);
    if (!isAbsWin && !isBareExe) {
      App.toast(isEn() ? "Enter an .exe name or Windows path (e.g. WeChat.exe or C:\\...\\WeChat.exe)" : "请输入有效的进程名或 Windows 路径（如 WeChat.exe 或 C:\\...\\WeChat.exe）", true);
      return;
    }
    const cur = [...(state.store.routing.bypass_apps || [])];
    if (!cur.includes(val)) cur.push(val);
    $("input-bypass-app").value = "";
    App.doApplyRouting({ bypass_apps: cur });
  });
  $("input-bypass-app")?.addEventListener("keydown", (e) => {
    if (e.key === "Enter") { e.preventDefault(); $("btn-add-app")?.click(); }
  });

  $("btn-save-bypass-cidrs")?.addEventListener("click", async () => {
    const items = ($("input-bypass-cidrs")?.value || "").split(/[,\n\s]+/).map((x) => x.trim()).filter(Boolean);
    const ok = await App.doApplyRouting({ bypass_cidrs: items });
    if (ok && $("input-bypass-cidrs")) delete $("input-bypass-cidrs").dataset.dirty;
  });
  $("input-bypass-cidrs")?.addEventListener("keydown", (e) => {
    if (e.key === "Enter") { e.preventDefault(); $("btn-save-bypass-cidrs")?.click(); }
  });

  $("btn-scan-apps")?.addEventListener("click", async () => {
    try {
      const apps = await invoke("detect_installed_apps");
      const box = $("detected-apps-pills");
      if (!apps.length) {
        App.toast(isEn() ? "No common apps detected in default directories; paste an .exe path manually" : "未在默认安装目录探测到常用应用，可手动粘贴 .exe 路径");
        return;
      }
      box.innerHTML = apps.map((a) => `<button class="pill-chip" data-addapp="${App.escapeHtml(a.path)}" title="${App.escapeHtml(a.path)}">+ ${App.escapeHtml(a.label)}</button>`).join("");
      box.querySelectorAll("[data-addapp]").forEach((b) => b.addEventListener("click", () => {
        const cur = [...(state.store.routing.bypass_apps || [])];
        if (!cur.includes(b.dataset.addapp)) cur.push(b.dataset.addapp);
        App.doApplyRouting({ bypass_apps: cur });
      }));
      App.toast(isEn() ? `Detected ${apps.length} installed apps — click any to add bypass` : `已探测到 ${apps.length} 个本机应用，点击即可一键加入直连绕过`);
    } catch (e) { App.toast(String(e), true); }
  });

  $("btn-scan-dev-env")?.addEventListener("click", () => App.scanDevEnvironments?.(false));

  // Wave 4 + P1: Purpose-based Route Groups, AutoFastest, HTTP 204 Group Probe & Rule Shadows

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
  $("rg-new-save")?.addEventListener("click", async () => {
    const name = ($("rg-new-name")?.value || "").trim();
    if (!name) { App.toast(isEn() ? "Enter a route group name" : "请输入路由组名称", true); return; }
    const fields = ["rg-new-domains", "rg-new-ips", "rg-new-apps", "rg-new-ports"].map($);
    const rules = App.readGroupRules(...fields.map((field) => field.value));
    if (!rules) return;
    if (!Object.values(rules).some((list) => list.length)) {
      App.toast(isEn() ? "Enter at least one rule" : "请至少输入一条规则", true);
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
    const ok = await App.doApplyRouting({ route_groups: cur });
    if (ok) {
      $("rg-new-name").value = "";
      fields.forEach((field) => { field.value = ""; });
      $("rg-new-form")?.classList.add("hidden");
    }
  });

  $("btn-route-test")?.addEventListener("click", App.runRouteTest);
  $("input-route-test")?.addEventListener("keydown", (e) => {
    if (e.key === "Enter") App.runRouteTest();
  });
  $("input-route-test-app")?.addEventListener("keydown", (e) => {
    if (e.key === "Enter") App.runRouteTest();
  });

  $("btn-clear-traffic-hist")?.addEventListener("click", async () => {
    try {
      App.clearPendingTraffic?.();
      if (invoke) {
        state.trafficHistory = await invoke("clear_traffic_history");
      } else {
        state.trafficHistory = { days: {} };
      }
      try { localStorage.removeItem(TRAFFIC_HIST_KEY); } catch {}
      App.renderTrafficHistory();
      App.toast(isEn() ? "Traffic history cleared" : "已清空历史流量记录");
    } catch (err) { App.toast(String(err), true); }
  });

  $("btn-lang-zh")?.addEventListener("click", () => App.applyLanguageChange("zh-CN"));
  $("btn-lang-en")?.addEventListener("click", () => App.applyLanguageChange("en-US"));

  $("btn-sub-alert-refresh")?.addEventListener("click", async () => {
    try {
      state.store = await invoke("refresh_subs");
      state.subAlertDismissed = false;
      App.toast(isEn() ? "Subscriptions refreshed" : "订阅刷新完成");
      App.renderAll();
    } catch (e) { App.toast(String(e), true); }
  });
  $("btn-sub-alert-dismiss")?.addEventListener("click", () => {
    state.subAlertDismissed = true;
    App.renderHome();
  });

  $("btn-network-rescue")?.addEventListener("click", () => App.doNetworkRescue("rescue-results"));
  $("upd-channel-seg")?.querySelectorAll("[data-uchan]").forEach((b) => {
    b.addEventListener("click", async () => {
      const chan = b.dataset.uchan === "prerelease" ? "prerelease" : "stable";
      await App.doSaveRouting(
        { update_channel: chan },
        isEn()
          ? `Update channel: ${chan === "prerelease" ? "Pre-release" : "Stable"}`
          : `已切换更新通道：${chan === "prerelease" ? "预览版" : "稳定版"}`,
      );
      App.doCheckUpdates(true);
    });
  });

  $("btn-open-oobe")?.addEventListener("click", () => App.openOobeModal(1));
  $("btn-oobe-close")?.addEventListener("click", () => App.closeOobeModal(true));
  $("oobe-modal-backdrop")?.addEventListener("click", (e) => {
    if (e.target === $("oobe-modal-backdrop")) App.closeOobeModal(true);
  });
  $("oobe-steps")?.querySelectorAll("[data-oobe-step]").forEach((b) => {
    b.addEventListener("click", () => {
      state.oobeStep = Number(b.dataset.oobeStep || 1);
      App.renderOobeModal();
    });
  });
  $("btn-oobe-prev")?.addEventListener("click", () => {
    state.oobeStep = Math.max(1, Number(state.oobeStep || 1) - 1);
    App.renderOobeModal();
  });
  $("btn-oobe-next")?.addEventListener("click", () => {
    state.oobeStep = Math.min(2, Number(state.oobeStep || 1) + 1);
    App.renderOobeModal();
  });
  $("btn-oobe-finish")?.addEventListener("click", () => {
    App.closeOobeModal(true);
    App.toast(isEn() ? "Setup complete" : "新手向导已完成");
  });
  $("btn-oobe-check")?.addEventListener("click", () => App.withButtonBusy($("btn-oobe-check"), isEn() ? "Checking…" : "检测中…", async () => {
    try {
      const items = await invoke("run_health_check");
      const list = Array.isArray(items) ? items : [];
      if ($("oobe-health-list")) {
        $("oobe-health-list").innerHTML = list.map((x) => `<div class="health-item"><strong style="color:${x.ok ? "var(--jade)" : "var(--red)"}">${x.ok ? "✓" : "✗"}</strong><strong>${App.escapeHtml(x.name)}</strong><span class="flex-1" style="color:var(--text-sec)">${App.escapeHtml(x.detail)}</span></div>`).join("");
      }
      const ok = list.filter((x) => x.ok).length;
      App.toast(isEn() ? `Environment check: ${ok}/${list.length} passed` : `环境体检完成：${ok}/${list.length} 项正常`, ok < list.length);
    } catch (e) { App.toast(String(e), true); }
  }));
  $("btn-oobe-rescue")?.addEventListener("click", () => App.doNetworkRescue("oobe-health-list"));
  $("btn-oobe-setup")?.addEventListener("click", async () => {
    await App.doSetupAll(false);
    App.renderOobeModal();
  });
  const doOobeFetch = async () => {
    const url = ($("oobe-sub-url")?.value || "").trim();
    if (url && await App.importWithPreview(url, true)) {
      if ($("oobe-sub-url")) $("oobe-sub-url").value = "";
      App.renderOobeModal();
    }
  };
  $("btn-oobe-fetch")?.addEventListener("click", doOobeFetch);
  bindEnter("oobe-sub-url", doOobeFetch);
  $("btn-oobe-paste")?.addEventListener("click", async () => {
    await App.doPasteImport();
    App.renderOobeModal();
  });
  $("btn-oobe-fastest")?.addEventListener("click", async () => {
    await App.runNodeLatencyBatch("switch");
    App.renderOobeModal();
  });
  $("oobe-take-seg")?.querySelectorAll("[data-oobe-take]").forEach((b) => {
    b.addEventListener("click", async () => {
      await App.doSaveRouting({ takeover_mode: b.dataset.oobeTake });
      App.renderOobeModal();
    });
  });
  $("btn-oobe-connect")?.addEventListener("click", async () => {
    const mode = state.store?.routing?.takeover_mode || "sysproxy";
    await App.doSetTakeover(mode);
    App.renderOobeModal();
  });
  $("btn-oobe-probe")?.addEventListener("click", async () => {
    await App.doProbeExit();
    App.renderOobeModal();
  });

  $("btn-deeplink-cancel")?.addEventListener("click", () => App.closeDeepLinkModal?.());
  $("deeplink-modal")?.addEventListener("cancel", (e) => {
    e.preventDefault();
    App.closeDeepLinkModal?.();
  });
  $("btn-deeplink-confirm")?.addEventListener("click", async () => {
    const payload = state.pendingDeepLink;
    App.closeDeepLinkModal?.();
    if (!payload?.input) return;
    if (await App.importWithPreview(payload.input, !!payload.is_url)) {
      App.switchPage("nodes");
    }
  });

  $("sw-desktop-notify")?.addEventListener("click", () => {
    const enabled = !(state.store.routing?.desktop_notifications !== false);
    App.doSaveRouting(
      { desktop_notifications: enabled },
      enabled
        ? (isEn() ? "Windows notifications enabled" : "已开启 Windows 原生桌面通知")
        : (isEn() ? "Windows notifications muted" : "已关闭 Windows 原生桌面通知"),
    );
  });
  $("btn-test-notify")?.addEventListener("click", async () => {
    try {
      await invoke("send_test_notification");
      App.toast(isEn() ? "Test notification sent" : "已发送测试通知，请留意右下角提示");
    } catch (e) { App.toast(String(e), true); }
  });

  const openMcpReviewSection = async () => {
    if (!App.isAdvancedMode?.()) {
      await App.setUiAdvancedMode?.(true);
    }
    App.switchPage("settings");
    App.switchSettingsTab("devsync");
    App.refreshMcpState?.();
    setTimeout(() => $("card-mcp")?.scrollIntoView({ behavior: "smooth", block: "nearest" }), 60);
  };
  $("btn-top-mcp")?.addEventListener("click", openMcpReviewSection);
  $("btn-mcp-banner-open")?.addEventListener("click", openMcpReviewSection);
  $("btn-mcp-banner-approve")?.addEventListener("click", async () => {
    const id = $("mcp-approval-banner")?.dataset?.mcpBannerId;
    if (!id || !invoke) return;
    try {
      state.mcpState = await invoke("decide_mcp_approval", { id, approve: true });
      App.renderMcpPanel?.();
      App.toast(isEn() ? "MCP write request approved" : "已批准 MCP 写请求");
    } catch (e) { App.toast(String(e), true); }
  });
  $("btn-mcp-banner-deny")?.addEventListener("click", async () => {
    const id = $("mcp-approval-banner")?.dataset?.mcpBannerId;
    if (!id || !invoke) return;
    try {
      state.mcpState = await invoke("decide_mcp_approval", { id, approve: false });
      App.renderMcpPanel?.();
      App.toast(isEn() ? "MCP write request denied" : "已拒绝 MCP 写请求");
    } catch (e) { App.toast(String(e), true); }
  });

  $("cfg-preview-mode")?.querySelectorAll("[data-cfg-mode]").forEach((b) => {
    b.addEventListener("click", () => {
      state.cfgPreviewMode = b.dataset.cfgMode === "tun" ? "tun" : "sysproxy";
      App.refreshConfigPreview?.(false);
    });
  });
  $("btn-cfg-redact")?.addEventListener("click", () => {
    state.cfgRedact = !state.cfgRedact;
    App.refreshConfigPreview?.(false);
  });
  $("btn-cfg-refresh")?.addEventListener("click", () => {
    state.cfgPatchFeedback = null;
    App.refreshConfigPreview?.(false);
  });
  $("btn-cfg-copy")?.addEventListener("click", async () => {
    const text = $("cfg-preview-code")?.textContent || "";
    if (!text.trim()) {
      App.toast(isEn() ? "Nothing to copy yet" : "当前暂无可复制的配置内容", true);
      return;
    }
    try {
      await navigator.clipboard.writeText(text);
      App.toast(isEn() ? "Rendered config copied" : "已复制当前渲染配置");
    } catch (e) { App.toast(String(e), true); }
  });
  $("cfg-patch-input")?.addEventListener("input", () => {
    $("cfg-patch-input").dataset.dirty = "1";
  });
  $("btn-cfg-preview-patch")?.addEventListener("click", () => App.refreshConfigPreview?.(true));
  $("btn-cfg-apply-patch")?.addEventListener("click", async () => {
    const patchIn = $("cfg-patch-input");
    const raw = (patchIn?.value || "").trim();
    if (!raw) {
      state.cfgPatchFeedback = null;
      if (patchIn) delete patchIn.dataset.dirty;
      await App.doApplyRouting({ config_override_patch: null });
      await App.refreshConfigPreview?.(false);
      return;
    }
    try {
      const preview = await invoke("preview_rendered_config", {
        mode: state.cfgPreviewMode,
        patch: raw,
        redact: !!state.cfgRedact,
      });
      if (patchIn) delete patchIn.dataset.dirty;
      await App.doApplyRouting({ config_override_patch: raw });
      state.cfgPreview = preview;
      state.cfgPreviewError = null;
      state.cfgPatchFeedback = {
        ok: true,
        message: isEn() ? "Override patch validated and applied." : "覆写补丁已校验保存并生效。",
      };
      await App.refreshConfigPreview?.(false);
    } catch (e) {
      const msg = String(e);
      state.cfgPatchFeedback = { ok: false, message: msg };
      App.renderConfigPreview?.();
      App.toast(msg, true);
    }
  });
  $("btn-cfg-clear-patch")?.addEventListener("click", async () => {
    const patchIn = $("cfg-patch-input");
    if (patchIn) {
      patchIn.value = "";
      patchIn.dataset.synced = "";
      delete patchIn.dataset.dirty;
    }
    state.cfgPatchFeedback = null;
    await App.doApplyRouting({ config_override_patch: null });
    await App.refreshConfigPreview?.(false);
  });

  $("btn-conn-drawer-close")?.addEventListener("click", () => App.closeConnectionDrawer?.());
  $("conn-drawer-backdrop")?.addEventListener("click", (e) => {
    if (e.target === $("conn-drawer-backdrop")) App.closeConnectionDrawer?.();
  });

  window.__TAURI__?.event?.listen?.("netd://update-progress", (e) => {
    App.handleUpdateProgress?.(e?.payload);
  });
  window.__TAURI__?.event?.listen?.("netd://geodata-progress", (e) => {
    App.handleGeodataProgress?.(e?.payload);
  });
  window.__TAURI__?.event?.listen?.("netd://deep-link", (e) => {
    App.openDeepLinkModal?.(e?.payload);
  });
  window.__TAURI__?.event?.listen?.("netd://open-rescue", () => {
    App.switchPage("settings");
    App.switchSettingsTab("maint");
    setTimeout(() => $("btn-network-rescue")?.focus(), 40);
  });
  window.__TAURI__?.event?.listen?.("netd://mcp-pending", (e) => {
    const list = Array.isArray(e?.payload) ? e.payload : [];
    state.mcpState = { ...(state.mcpState || {}), pending_approvals: list };
    App.renderMcpPanel?.();
  });
  window.__TAURI__?.event?.listen?.("netd://open-mcp", openMcpReviewSection);
  window.__TAURI__?.event?.listen?.("netd://open-nodes", () => {
    App.switchPage("nodes");
  });

  $("btn-profile-switcher")?.addEventListener("click", () => App.openProfileModal?.());
  $("btn-profile-modal-close")?.addEventListener("click", () => App.closeProfileModal?.());
  $("profile-modal-backdrop")?.addEventListener("click", (e) => {
    if (e.target === $("profile-modal-backdrop")) App.closeProfileModal?.();
  });
  $("btn-profile-create-blank")?.addEventListener("click", () => App.withButtonBusy($("btn-profile-create-blank"), null, async () => {
    const inp = $("profile-new-name");
    const ok = await App.doCreateProfileSet?.(inp?.value || "", null);
    if (ok && inp) inp.value = "";
  }));
  $("btn-profile-create-clone")?.addEventListener("click", () => App.withButtonBusy($("btn-profile-create-clone"), null, async () => {
    const inp = $("profile-new-name");
    const activeId = state.profileSets?.active_id || "default";
    const ok = await App.doCreateProfileSet?.(inp?.value || "", activeId);
    if (ok && inp) inp.value = "";
  }));
  $("btn-profile-import-submit")?.addEventListener("click", () => App.withButtonBusy($("btn-profile-import-submit"), null, async () => {
    const nameIn = $("profile-import-name");
    const payIn = $("profile-import-payload");
    const ok = await App.doImportProfileSet?.(nameIn?.value || "", payIn?.value || "");
    if (ok) {
      if (nameIn) nameIn.value = "";
      if (payIn) payIn.value = "";
    }
  }));

  $("btn-qr-modal-close")?.addEventListener("click", () => App.closeQrModal?.());
  $("qr-modal-backdrop")?.addEventListener("click", (e) => {
    if (e.target === $("qr-modal-backdrop")) App.closeQrModal?.();
  });
  $("btn-qr-copy-uri")?.addEventListener("click", async () => {
    const uri = state.activeQrExport?.uri || $("qr-uri-text")?.textContent?.trim();
    if (!uri) return;
    try {
      await navigator.clipboard.writeText(uri);
      App.toast(isEn() ? "Share URI copied to clipboard" : "已复制节点分享链接到剪贴板");
    } catch (e) { App.toast(String(e), true); }
  });
  $("btn-qr-download-svg")?.addEventListener("click", () => {
    const qr = state.activeQrExport;
    if (!qr?.svg) return;
    const blob = new Blob([qr.svg], { type: "image/svg+xml;charset=utf-8" });
    const url = URL.createObjectURL(blob);
    const a = document.createElement("a");
    const safeName = String(qr.name || "netd-node").replace(/[\\/:*?"<>|\s]+/g, "_");
    a.href = url;
    a.download = `${safeName}.qr.svg`;
    document.body.appendChild(a);
    a.click();
    a.remove();
    setTimeout(() => URL.revokeObjectURL(url), 1000);
  });

  $("btn-import-qr-clipboard")?.addEventListener("click", () => App.withButtonBusy($("btn-import-qr-clipboard"), isEn() ? "Scanning…" : "识别中…", () => App.scanClipboardQr?.()));
  $("btn-import-qr-file")?.addEventListener("click", () => $("input-qr-file")?.click());
  $("input-qr-file")?.addEventListener("change", async (e) => {
    const file = e.target.files?.[0];
    if (file) await App.scanImageFileQr?.(file);
    e.target.value = "";
  });
  $("import-drawer")?.addEventListener("paste", async (e) => {
    const items = e.clipboardData?.items ? Array.from(e.clipboardData.items) : [];
    const imgItem = items.find((it) => it.kind === "file" && it.type.startsWith("image/"));
    if (imgItem) {
      e.preventDefault();
      const file = imgItem.getAsFile();
      if (file) await App.scanImageFileQr?.(file);
    }
  });

  $("geo-auto-interval")?.addEventListener("change", (e) => {
    const days = Number(e.target.value);
    const label = days === 0
      ? (isEn() ? "GeoData auto-update disabled" : "已关闭规则库定时自动更新")
      : (isEn() ? `GeoData auto-update set to every ${days} days` : `已设置规则库每 ${days} 天自动更新`);
    App.doSaveRouting({ geo_auto_update_days: days }, label);
  });

  window.NetdI18n?.applyI18n(window.NetdI18n?.getLang());
  App.renderTrafficHistory();
  App.bootstrap().then(() => App.pollDiag().then(App.renderTrafficHistory));
  setInterval(() => App.pollDiag().then(() => { if (state.page === "activity") App.renderTrafficHistory(); }), 2000);

})();
