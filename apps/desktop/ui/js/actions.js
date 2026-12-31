(() => {
  const App = window.NetdApp;
  const { state, $, invoke, tr, isEn, SINGBOX_PROTOS, TRAFFIC_HIST_KEY, themeMediaQuery } = App;

  function renderAll() {
    App.applyUiModeUi?.();
    App.applyThemeUi?.(state.store?.routing?.theme || "light");
    App.renderProfileSwitcher?.();
    App.renderGeodataMaintenance?.();
    if (!$("profile-modal-backdrop")?.classList.contains("hidden")) {
      App.renderProfileModal?.();
    }
    const page = state.page || "home";
    if (page === "home") {
      App.renderHome();
    } else if (page === "nodes") {
      App.renderNodes();
    } else if (page === "activity") {
      App.renderActivity();
      App.renderTrafficHistory?.();
    } else if (page === "settings") {
      App.renderSettings();
    } else if (page === "rules") {
      App.renderRuleControls();
    } else {
      App.renderHome();
    }
    App.renderMcpGlobalAlert?.();
  }
  let autoProbeTimer = null;
  function scheduleAutoExitProbe(delayMs = 900) {
    clearTimeout(autoProbeTimer);
    const expectedCtx = App.connectionContext();
    autoProbeTimer = setTimeout(() => {
      if (state.busyPower || state.busyProbe) return;
      if (state.exitProbe) return;
      if (App.connectionContext() !== expectedCtx) return;
      const engaged = App.isPhaseActive(state.diag?.phase) || !!state.sysproxy?.journal_active || !!state.localCoreRunning;
      if (!engaged) return;
      doProbeExit(true);
    }, delayMs);
  }

  async function refreshQuickState() {
    if (!invoke) return;
    try {
      const q = await invoke("get_quick_state");
      state.sysproxy = q.sysproxy;
      state.localCoreRunning = !!q.local_core_running;
      state.localCoreEngine = q.local_core_engine || null;
    } catch {}
  }

  async function doSetTakeover(mode) {
    if (state.busyPower || state.busySetup) return;
    if (mode !== "off" && (!state.store.nodes.length || !state.store.active_id)) {
      App.toast(isEn() ? "Import and select a node in Nodes first" : "请先在「节点」页导入并选择一个节点，再开启接管", true);
      App.switchPage("nodes");
      $("import-drawer").classList.remove("hidden");
      return;
    }
    if (mode === "tun" && (!state.diag || !state.env.wintun_ready || !state.env.xray_ready)) {
      const ok = await doSetupAll(true);
      if (!ok) return;
    }
    const nodeId = state.store.active_id;
    state.takeoverError = null;
    state.exitProbe = null;
    state.speedTest = null;
    state.busyPower = true;
    App.renderHome();
    try {
      if (mode === "tun" && !state.env.config_ready && state.store.active_id) {
        state.store = await invoke("switch_node", { id: state.store.active_id, routing: state.store.routing });
      }
      const msg = await invoke("set_takeover_mode", { mode });
      if (mode !== "off") {
        state.store.routing = { ...(state.store.routing || {}), takeover_mode: mode };
      }
      App.toast(msg);
      await refreshQuickState();
      await pollDiag();
    } catch (e) {
      state.takeoverError = { mode, nodeId, message: String(e) };
    }
    state.busyPower = false;
    renderAll();
    if (mode !== "off" && !state.takeoverError) {
      scheduleAutoExitProbe(900);
    }
  }

  async function doTogglePower() {
    const tunOn = App.isPhaseActive(state.diag?.phase);
    const spOn = !!state.sysproxy?.journal_active;
    const portOn = !tunOn && !spOn && !!state.localCoreRunning;
    if (tunOn || spOn || portOn) {
      await doSetTakeover("off");
    } else {
      const m = state.store.routing?.takeover_mode;
      const pref = (m === "tun" || m === "port") ? m : "sysproxy";
      const node = state.store.nodes.find((entry) => entry.id === state.store.active_id);
      if (!node) {
        App.toast(isEn() ? "Please import and select a node first" : "请先导入并选择一个节点", true);
        App.switchPage("nodes");
        if (!state.store.nodes.length) {
          $("import-drawer").classList.remove("hidden");
          $("input-sub-text").focus();
        }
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
      App.toast(isEn() ? "Policy applied live (no UAC)" : "策略已实时生效（免 UAC）");
      renderAll();
      return true;
    } catch (e) {
      const current = await invoke("get_bootstrap").catch(() => null);
      state.store = current?.store || { ...state.store, routing: previous };
      renderAll();
      App.toast(isEn() ? `Apply failed: ${e}` : `应用失败：${e}`, true);
      return false;
    }
  }

  async function doSaveRouting(patch, msg) {
    const previous = state.store.routing;
    state.store.routing = { ...(state.store.routing || {}), ...patch };
    renderAll();
    try {
      state.store = await invoke("save_routing", { routing: state.store.routing });
      if (msg) App.toast(msg);
      renderAll();
    } catch (e) {
      state.store = { ...state.store, routing: previous };
      renderAll();
      App.toast(String(e), true);
    }
  }

  async function doSwitchNode(id) {
    App.closeCmd();
    const target = (state.store.nodes || []).find((x) => x.id === id);
    if (target && !App.isNodeRenderSupported(target)) {
      App.toast(
        isEn()
          ? "This node protocol (MASQUE) is not yet supported for core rendering"
          : "该节点协议（MASQUE）当前暂不支持内核渲染，请选择其他节点",
        true
      );
      return;
    }
    try {
      state.store = await invoke("switch_node", { id, routing: state.store.routing });
      state.takeoverError = null;
      state.exitProbe = null;
      state.speedTest = null;
      state.prevTraffic = null;
      state.rxSpeed = 0;
      state.txSpeed = 0;
      await refreshQuickState();
      const n = (state.store.nodes || []).find((x) => x.id === id);
      const engaged = App.isPhaseActive(state.diag?.phase) || !!state.sysproxy?.journal_active || !!state.localCoreRunning;
      const name = n ? n.name : (isEn() ? "new node" : "新节点");
      App.toast(engaged
        ? (isEn() ? `Switched to ${name}` : `已切换到 ${name}`)
        : (isEn() ? `Selected ${name} (standby)` : `已选中 ${name}（待机中，拨动总览开关即可连接）`));
      renderAll();
      if (engaged) {
        scheduleAutoExitProbe(900);
      }
    } catch (e) { App.toast(`${isEn() ? "Switch failed: " : "切换失败："}${e}`, true); }
  }

  async function runNodeLatencyBatch(operation, targetIds = null) {
    if (state.busyPing || !state.store.nodes.length) return;
    const ids = Array.isArray(targetIds) && targetIds.length ? targetIds : null;
    const totalCount = ids ? ids.length : state.store.nodes.length;
    state.busyPing = operation;
    state.pingProgress = { done: 0, total: totalCount };
    state.activePingStreamIds = new Set();
    state.nodeBatchResult = "";
    const initialNode = state.store.active_id;
    renderAll();
    try {
      const results = await invoke("ping_all_nodes", ids ? { ids } : {});
      const liveIds = new Set(state.store.nodes.map((node) => node.id));
      const streamedIds = state.activePingStreamIds || new Set();
      let best;
      const cached = { ...state.store.routing.node_latencies };
      let tested = 0;
      let reachable = 0;
      for (const result of results) {
        if (!liveIds.has(result.id)) continue;
        tested += 1;
        const latency = result.latency_ms;
        if (!streamedIds.has(result.id)) {
          App.recordLatency(result.id, latency, false);
        }
        if (typeof latency === "number" && Number.isFinite(latency)) {
          cached[result.id] = latency;
          reachable += 1;
          if (!best || latency < best.latency_ms) best = result;
        } else {
          delete cached[result.id];
        }
      }
      App.saveNodeMetrics();
      state.store.routing.node_latencies = cached;
      if (operation === "measure") {
        state.nodeBatchResult = isEn()
          ? `${reachable}/${tested} reachable · Latencies updated`
          : `${reachable}/${tested} 个节点可达 · 延迟已更新`;
        App.toast(state.nodeBatchResult);
      } else if (!best) {
        App.toast(isEn() ? "All nodes timed out" : "全部节点连接超时", true);
      } else if (operation !== "failover" || (
        state.store.routing.auto_failover && state.store.active_id === initialNode
      )) {
        if (best.id !== state.store.active_id) await doSwitchNode(best.id);
        else App.toast(isEn() ? "Current node has the lowest latency" : "当前主节点延迟最低");
      }
    } catch (e) {
      App.toast(String(e), true);
    } finally {
      state.busyPing = null;
      state.pingProgress = null;
      state.activePingStreamIds = null;
      renderAll();
    }
  }

  async function doSpeedTestNode(id) {
    if (!id || state.busySpeedNodes.has(id)) return;
    const node = (state.store.nodes || []).find((n) => n.id === id);
    if (!node) return;
    if (!App.isNodeRenderSupported(node)) {
      App.toast(
        isEn()
          ? "This node protocol is not supported for speed testing"
          : "该节点协议暂不支持测速",
        true
      );
      return;
    }
    state.busySpeedNodes.add(id);
    renderAll();
    try {
      const res = await invoke("speed_test_node", { id });
      App.recordNodeSpeed(id, res);
      if (res?.ok) {
        App.toast(
          isEn()
            ? `${node.name}: ${App.formatSpeedMbps(res.mbps)}`
            : `${node.name} 实测下载：${App.formatSpeedMbps(res.mbps)}`
        );
      } else {
        App.toast(
          res?.error || (isEn() ? `${node.name}: speed test failed` : `${node.name} 测速失败`),
          true
        );
      }
    } catch (e) {
      const msg = String(e);
      App.recordNodeSpeed(id, { ok: false, mbps: 0, error: msg });
      App.toast(msg, true);
    } finally {
      state.busySpeedNodes.delete(id);
      renderAll();
    }
  }

  async function doPickFastestNode() {
    const visible = App.getFilteredNodes().filter((n) => App.isNodeRenderSupported(n));
    const pool = visible.length ? visible : (state.store.nodes || []).filter((n) => App.isNodeRenderSupported(n));
    if (!pool.length) return;
    let best = null;
    let bestMs = Infinity;
    for (const n of pool) {
      const lv = state.latencies[n.id];
      if (typeof lv === "number" && Number.isFinite(lv) && lv < bestMs) {
        best = n;
        bestMs = lv;
      }
    }
    if (best) {
      if (best.id === state.store.active_id) {
        App.toast(isEn() ? "Current node already has the lowest latency" : "当前主节点已是延迟最低");
      } else {
        await doSwitchNode(best.id);
      }
      return;
    }
    // None tested yet: measure the visible pool and switch to the fastest reachable node.
    const ids = pool.length < (state.store.nodes || []).length ? pool.map((n) => n.id) : null;
    await runNodeLatencyBatch("switch", ids);
  }

  async function ensureActiveNodeAfterImport() {
    if (!state.store.active_id && state.store.nodes.length > 0) {
      const firstSupported = state.store.nodes.find((n) => App.isNodeRenderSupported(n));
      if (!firstSupported) return;
      try {
        state.store = await invoke("switch_node", { id: firstSupported.id, routing: state.store.routing });
      } catch {}
    }
  }
  function chooseImportMode(preview) {
    const dialog = $("import-preview");
    const routes = preview.routes;
    const en = isEn();
    const describeExit = (action, exit) => {
      switch (action.kind) {
        case "node": return exit || (en ? "Node unavailable" : "节点已不可用");
        case "auto_fastest": return en ? "Auto fastest" : "自动选最快节点";
        case "fallback": return en ? "Failover" : "顺序故障转移";
        case "direct": return en ? "Direct" : "直连";
        case "block": return en ? "Block" : "拦截";
        default: return en ? "Primary node" : "当前主节点";
      }
    };
    const escape = App.escapeHtml;
    $("import-preview-summary").textContent = en
      ? `Found ${preview.node_count} nodes and ${routes.groups.length} convertible route groups.`
      : `可导入 ${preview.node_count} 个节点、转换 ${routes.groups.length} 个路由组。`;
    $("import-preview-protocols").textContent = preview.skipped_protocols.length
      ? `${en ? "Skipped unsupported protocols: " : "跳过的节点协议："}${preview.skipped_protocols.join(en ? ", " : "、")}` : "";
    const ppEl = $("import-preview-proxy-providers");
    if (ppEl) {
      const pCount = Number(preview.provider_count || 0);
      const pFailed = Array.isArray(preview.provider_failed) ? preview.provider_failed : [];
      if (pCount > 0 || pFailed.length > 0) {
        const failTxt = pFailed.length
          ? (en ? ` (failed: ${pFailed.join(", ")})` : `（拉取失败：${pFailed.join("、")}）`)
          : "";
        ppEl.textContent = en
          ? `Expanded ${pCount} proxy-providers group(s)${failTxt}.`
          : `已展开 ${pCount} 个 proxy-providers 节点集${failTxt}。`;
        ppEl.hidden = false;
      } else {
        ppEl.textContent = "";
        ppEl.hidden = true;
      }
    }
    const compatEl = $("import-preview-compat");
    if (compatEl) {
      const compatMsgs = [];
      const lbGroups = Array.isArray(routes.mapped_load_balance_groups) ? routes.mapped_load_balance_groups : [];
      if (lbGroups.length) {
        compatMsgs.push(
          en
            ? `Clash load-balance group(s) (${lbGroups.join(", ")}) will be mapped to AutoFastest (lowest-latency auto selection).`
            : `Clash load-balance 策略组（${lbGroups.join("、")}）将自动映射为「自动选最快 (AutoFastest)」。`
        );
      }
      const hasMasqueSkip = Array.isArray(preview.skipped_protocols)
        && preview.skipped_protocols.some((p) => String(p).toLowerCase() === "masque");
      const unsupRender = Array.isArray(preview.unsupported_render_nodes) ? preview.unsupported_render_nodes : [];
      if (hasMasqueSkip || unsupRender.length) {
        compatMsgs.push(
          en
            ? "Note: MASQUE is not yet supported for core rendering and will not be selected as an active outbound."
            : "提示：MASQUE 协议当前暂不支持内核渲染，不会参与代理出站连接。"
        );
      }
      compatEl.textContent = compatMsgs.join(" ");
      compatEl.hidden = compatMsgs.length === 0;
    }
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
      const sourcePolicy = source.proxies.length ? `<p>${en ? "Original members: " : "原组成员："}<span class="user-data">${escape(source.proxies.join(en ? ", " : "、"))}</span></p>` : "";
      return `<details><summary><strong class="user-data">${name}</strong> · ${kind} → <span class="user-data">${escape(describeExit(effective.action, exit))}</span>${stateText}${notes}</summary>${sourcePolicy}<ul>${imported}</ul>${removedHtml}</details>`;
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
  async function importWithPreview(input, isUrl) {
    if (state.importInProgress) return false;
    state.importInProgress = true;
    let ticket;
    try {
      if (isUrl) App.toast(isEn() ? "Fetching subscription…" : "正在拉取订阅…");
      const preview = await invoke("prepare_import", { input, isUrl });
      ticket = preview.ticket;
      const choice = preview.routes ? await chooseImportMode(preview) : "nodes";
      if (choice !== "nodes" && choice !== "routes") return false;
      const outcome = await invoke("finish_import", { ticket, includeRoutes: choice === "routes" });
      ticket = undefined;
      state.store = outcome.store;
      await ensureActiveNodeAfterImport();
      $("import-drawer").classList.add("hidden");
      App.toast(App.formatImportToast(outcome));
      renderAll();
      return true;
    } catch (error) {
      App.toast(String(error), true);
      return false;
    } finally {
      if (ticket !== undefined) {
        await invoke("finish_import", { ticket, includeRoutes: null }).catch(() => {});
      }
      state.importInProgress = false;
    }
  }

  async function doPasteImport() {
    let raw = "";
    try { raw = await navigator.clipboard.readText(); } catch {}
    if (!raw && invoke) {
      try { raw = await invoke("read_clipboard"); } catch {}
    }
    const text = (raw || "").trim();
    if (!text) { App.toast(isEn() ? "Clipboard is empty" : "剪贴板为空", true); return; }
    await importWithPreview(text, /^https?:\/\//i.test(text) && !text.includes("\n"));
  }

  async function doProbeExit(silent = false) {
    const isSilent = silent === true;
    if (state.busyProbe) return;
    state.busyProbe = true;
    const btn = $("btn-probe-exit");
    if (btn) {
      btn.disabled = true;
      btn.textContent = tr("home.probing", "探测中…");
    }
    const context = App.connectionContext();
    try {
      const r = await invoke("probe_exit");
      if (context !== App.connectionContext() || state.busyPower) return;
      state.exitProbe = r;
      if (!isSilent) {
        App.toast(r.reachable
          ? (isEn() ? `Exit IP: ${r.exit_ip} (${r.country} · ${r.latency_ms}ms)` : `真实出口：${r.exit_ip} (${r.country} · ${r.latency_ms}ms)`)
          : (r.error || (isEn() ? "Exit probe failed" : "出口探测失败")), !r.reachable);
      }
      App.renderHome();
    } catch (e) {
      if (!isSilent) App.toast(String(e), true);
    }
    finally {
      state.busyProbe = false;
      if (btn) {
        btn.disabled = false;
        btn.textContent = tr("home.probe_exit", "检测出口");
      }
    }
  }
  async function doSpeedTest() {
    if (state.busySpeed) return;
    state.busySpeed = true;
    $("btn-speed-test").disabled = true;
    $("btn-speed-test").textContent = tr("home.speeding", "测速中…");
    App.toast(isEn() ? "Running 10MB download speed test…" : "正在执行 10MB 真实下行测速…");
    const context = App.connectionContext();
    try {
      const r = await invoke("run_speed_test");
      if (context !== App.connectionContext() || state.busyPower) return;
      state.speedTest = r;
      App.toast(r.ok
        ? (isEn() ? `10MB Download: ${r.mbps.toFixed(1)} MB/s` : `10MB 实测下行：${r.mbps.toFixed(1)} MB/s`)
        : (r.error || (isEn() ? "Speed test failed" : "测速失败")), !r.ok);
      App.renderHome();
    } catch (e) { App.toast(String(e), true); }
    finally {
      state.busySpeed = false;
      $("btn-speed-test").disabled = false;
      $("btn-speed-test").textContent = tr("home.speed_test", "10MB 测速");
    }
  }
  async function doHealthCheck() {
    if (state.busyHealth) return;
    state.busyHealth = true;
    const btns = [$("btn-gen-health"), $("btn-maint-health")].filter(Boolean);
    btns.forEach((b) => { b.disabled = true; });
    App.toast(isEn() ? "Running network health check…" : "正在执行网络体检…");
    try {
      const items = await invoke("run_health_check");
      const ok = items.filter((x) => x.ok).length;
      App.toast(isEn() ? `Health check: ${ok}/${items.length} passed` : `网络体检完成：${ok}/${items.length} 项正常`, ok < items.length);
      $("health-results").innerHTML = items.map((x) => `<div class="health-item"><strong style="color:${x.ok ? "var(--jade)" : "var(--red)"}">${x.ok ? "✓" : "✗"}</strong><strong>${App.escapeHtml(x.name)}</strong><span class="flex-1" style="color:var(--text-sec)">${App.escapeHtml(x.detail)}</span></div>`).join("");
      App.switchPage("settings");
      App.switchSettingsTab("maint");
    } catch (e) { App.toast(String(e), true); }
    finally {
      state.busyHealth = false;
      btns.forEach((b) => { b.disabled = false; });
    }
  }

  async function doSetupAll(autoConnect = false) {
    if (state.busySetup) return false;
    state.busySetup = true;
    App.renderHome();
    App.toast(autoConnect
      ? (isEn() ? "Initializing TUN service…" : "正在初始化 TUN 服务…")
      : (isEn() ? "Deploying components and starting NetdService…" : "正在部署运行组件并启动 NetdService…"));
    let ok = false;
    try {
      const msg = await invoke("setup_all");
      if (!autoConnect) App.toast(msg);
      await bootstrap();
      await pollDiag();
      ok = !!state.diag;
      if (!ok) App.toast(isEn() ? "NetdService started but IPC connection failed; please retry or re-run installer" : "NetdService 启动后未能建立连接，请重试或重新运行安装包", true);
    } catch (e) {
      state.takeoverError = { mode: "tun", nodeId: state.store.active_id, message: String(e) };
      if (!autoConnect) App.toast(isEn() ? "Service setup failed · see Overview" : "服务部署失败 · 详见总览", true);
    } finally {
      state.busySetup = false;
      App.renderHome();
    }
    return ok;
  }

  async function doInstallSingbox(localPath) {
    if (state.busySingbox) return;
    state.busySingbox = true;
    const btn = $("btn-install-singbox");
    const origText = btn ? btn.textContent : "";
    if (btn) { btn.disabled = true; btn.textContent = isEn() ? "Installing…" : "安装中…"; }
    App.toast(localPath
      ? (isEn() ? "Verifying and importing local sing-box.exe…" : "正在校验并导入本地 sing-box.exe…")
      : (isEn() ? "Downloading sing-box v1.14.7 core from GitHub…" : "正在从 GitHub 下载 sing-box v1.14.7 扩展核心…"));
    try {
      const msg = await invoke("install_singbox", { localPath: localPath || null });
      App.toast(msg);
      $("singbox-local-row")?.classList.add("hidden");
      if ($("input-singbox-path")) $("input-singbox-path").value = "";
      await bootstrap();
      await pollDiag();
    } catch (e) {
      App.toast(String(e), true);
    } finally {
      state.busySingbox = false;
      if (btn) { btn.disabled = false; btn.textContent = origText || tr("set.maint_sb_install", "安装扩展核心"); }
    }
  }
  async function pollDiag() {
    if (!invoke || state.pollDiagBusy) return;
    state.pollDiagBusy = true;
    try {
      const [d] = await Promise.all([
        invoke("get_diagnostics"),
        refreshQuickState(),
      ]);
      const now = performance.now();
      if (state.prevTraffic) {
        const dt = (now - state.prevTraffic.t) / 1000;
        if (dt > 0.1 && d.rx_bytes >= state.prevTraffic.rx && d.tx_bytes >= state.prevTraffic.tx) {
          const drx = d.rx_bytes - state.prevTraffic.rx;
          const dtx = d.tx_bytes - state.prevTraffic.tx;
          state.rxSpeed = drx / dt;
          state.txSpeed = dtx / dt;
          App.recordDailyTraffic(drx, dtx);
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
      if (!App.isPhaseActive(d.phase) || restarts < state.lastSidecarRestarts) {
        state.lastSidecarRestarts = restarts;
      }
      const triggerFailover = state.store.routing.auto_failover
        && App.isPhaseActive(d.phase)
        && restarts >= state.lastSidecarRestarts + 2
        && (state.store.nodes || []).length > 1
        && !state.busyPing;
      state.diag = d;
      state.env = {
        wintun_ready: !!d.wintun_ready,
        xray_ready: !!d.xray_ready,
        singbox_ready: !!state.env.singbox_ready,
        config_ready: !!d.config_ready,
      };
      if (triggerFailover) {
        state.lastSidecarRestarts = restarts;
        App.toast(isEn() ? "Node crashed repeatedly, switching to fastest backup…" : "检测到当前节点异常重启，正在自动切换至最快备用节点…", true);
        runNodeLatencyBatch("failover");
      }
    } catch {
      state.diag = null;
      state.rxSpeed = 0;
      state.txSpeed = 0;
      await refreshQuickState();
    } finally {
      state.diagLoaded = true;
      state.pollDiagBusy = false;
    }
    App.renderHome();
    if (state.page === "settings") App.renderSettings();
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
      App.renderActivity();
    } catch {}
  }

  async function bootstrap() {
    if (!invoke) { renderAll(); return; }
    try {
      const b = await invoke("get_bootstrap");
      state.appVersion = b.version || "1.9.6";
      document.documentElement.dataset.platform = "windows";
      const prevActiveId = state.store?.active_id ?? null;
      const prevRmode = state.store?.routing?.routing_mode ?? null;
      const prevTmode = state.store?.routing?.takeover_mode ?? null;
      state.env = b.env;
      state.store = b.store;
      if (
        prevActiveId != null
        && (prevActiveId !== (b.store?.active_id ?? null)
          || prevRmode !== (b.store?.routing?.routing_mode ?? null)
          || prevTmode !== (b.store?.routing?.takeover_mode ?? null))
      ) {
        state.exitProbe = null;
        state.speedTest = null;
      }
      state.profileSets = b.profile_sets || { active_id: "default", profiles: [] };
      await App.hydrateTrafficHistory?.(b.traffic_history);
      state.crashNotice = b.crash_notice || null;
      if (b.store?.routing?.mcp_write_policy) {
        state.mcpState = { ...(state.mcpState || {}), policy: b.store.routing.mcp_write_policy };
      }
      const validIds = (b.store?.nodes || []).map((n) => n.id);
      state.latHistory = App.loadNodeMetrics(validIds);
      state.nodeSpeeds = App.loadNodeSpeeds(validIds);
      if (b.store?.routing?.node_latencies) {
        Object.entries(b.store.routing.node_latencies).forEach(([id, ms]) => {
          if (typeof ms === "number" && validIds.includes(id)) {
            if (state.latencies[id] == null) state.latencies[id] = ms;
            if (!Array.isArray(state.latHistory[id]) || !state.latHistory[id].length) {
              state.latHistory[id] = [ms];
            }
          }
        });
        App.saveNodeMetrics();
      }
      state.autostart = b.settings.autostart;
      state.sysproxy = b.settings.sysproxy;
      state.localCoreRunning = !!b.local_core_running;
      state.localCoreEngine = b.local_core_engine || null;
      state.gitProxy = b.settings.git_proxy;
      state.uwpText = b.uwp_text;
      state.webdav = b.webdav || {};
      state.lanIp = b.lan_ip;
      state.protocolStatus = b.protocol_status || { netd_registered: false, clash_registered: false };
      invoke("set_close_to_tray", { enabled: state.closeToTray }).catch(() => {});
      const persistedLang = b.store?.routing?.language;
      if (persistedLang && persistedLang !== window.NetdI18n?.getLang?.()) {
        window.NetdI18n?.applyI18n(persistedLang);
      }
      invoke("set_language", { lang: window.NetdI18n?.getLang?.() || persistedLang || "zh-CN" }).catch(() => {});
      const wdUrl = $("wd-url");
      if (wdUrl && document.activeElement !== wdUrl) wdUrl.value = state.webdav.url || "";
      const wdUser = $("wd-user");
      if (wdUser && document.activeElement !== wdUser) wdUser.value = state.webdav.username || "";
      const wdPass = $("wd-pass");
      if (wdPass && document.activeElement !== wdPass) wdPass.value = state.webdav.password || "";
      const wdPassphrase = $("wd-passphrase");
      if (wdPassphrase && document.activeElement !== wdPassphrase) wdPassphrase.value = state.webdav.passphrase || "";
      renderAll();
      App.refreshMcpState?.();
      if (b.pending_deep_link) {
        openDeepLinkModal(b.pending_deep_link);
      } else if (validIds.length === 0 && !localStorage.getItem(App.OOBE_DONE_KEY)) {
        App.openOobeModal?.(1);
      }
    } catch (e) { App.toast(String(e), true); }
  }
  function openDeepLinkModal(payload) {
    const dlg = $("deeplink-modal");
    if (!dlg || !payload || !payload.input) return;
    state.pendingDeepLink = payload;
    const scheme = String(payload.scheme || "netd").toLowerCase();
    if ($("deeplink-scheme")) $("deeplink-scheme").textContent = `${scheme}://`;
    if ($("deeplink-url")) $("deeplink-url").textContent = payload.input;
    const nameRow = $("deeplink-name-row");
    const nameEl = $("deeplink-name");
    if (nameRow && nameEl) {
      const hasName = !!(payload.name && payload.name.trim());
      nameRow.classList.toggle("hidden", !hasName);
      nameEl.textContent = hasName ? payload.name.trim() : "";
    }
    if (!dlg.open) dlg.showModal();
  }
  function closeDeepLinkModal() {
    const dlg = $("deeplink-modal");
    state.pendingDeepLink = null;
    if (dlg?.open) dlg.close();
  }
  async function applyBatchConnRule(action) {
    const targets = Array.from(state.selectedConnTargets || []);
    if (!targets.length) return;
    await App.quickRouteHosts(targets, action);
    state.selectedConnTargets.clear();
    App.renderActivity();
  }
  function applyLanguageChange(lang) {
    clearTimeout(state.toastTimer);
    $("toast")?.classList.add("hidden");
    state.cfgPatchFeedback = null;
    state.cfgPreviewError = null;
    state.nodeBatchResult = "";
    state.confirmPurgeTo = false;
    ["rescue-results", "health-results", "oobe-health-list"].forEach((id) => {
      const el = $(id);
      if (el) el.innerHTML = "";
    });
    window.NetdI18n?.applyI18n(lang);
    invoke?.("set_language", { lang }).catch(() => {});
    state.devEnv = null;
    if (state.page === "rules") App.scanDevEnvironments?.(true);
    renderAll();
    App.renderTrafficHistory();
    App.renderUpdateUI();
  }

  async function openNodeQrModal(nodeId) {
    if (!invoke) return;
    state.lastModalTrigger = document.activeElement;
    try {
      const qr = await invoke("export_node_qr", { id: nodeId });
      state.activeQrExport = qr;
      if ($("qr-modal-title")) {
        $("qr-modal-title").textContent = `${qr.name || "QR"} · ${qr.protocol || ""}`;
      }
      const wrap = $("qr-svg-wrap");
      if (wrap) {
        const doc = new DOMParser().parseFromString(String(qr.svg || ""), "image/svg+xml");
        const svgEl = doc?.documentElement;
        if (svgEl && svgEl.tagName?.toLowerCase() === "svg") {
          wrap.replaceChildren(document.importNode(svgEl, true));
        } else {
          wrap.replaceChildren();
        }
      }
      if ($("qr-uri-text")) $("qr-uri-text").textContent = qr.uri || "";
      $("qr-modal-backdrop")?.classList.remove("hidden");
      setTimeout(() => $("btn-qr-copy-uri")?.focus(), 20);
    } catch (e) { App.toast(String(e), true); }
  }
  function closeQrModal() {
    const backdrop = $("qr-modal-backdrop");
    if (!backdrop || backdrop.classList.contains("hidden")) return;
    backdrop.classList.add("hidden");
    state.activeQrExport = null;
    App.restoreModalFocus?.();
  }
  async function importQrDecodedPayload(text) {
    const trimmed = String(text || "").trim();
    if (!trimmed) {
      App.toast(isEn() ? "QR code contains empty content" : "二维码内容为空", true);
      return false;
    }
    const isUrl = /^https?:\/\//i.test(trimmed);
    const ok = await importWithPreview(trimmed, isUrl);
    if (ok) App.switchPage?.("nodes");
    return ok;
  }
  async function scanClipboardQr() {
    if (!invoke) return;
    try {
      const decoded = await invoke("decode_clipboard_qr");
      await importQrDecodedPayload(decoded);
    } catch (e) { App.toast(String(e), true); }
  }
  async function scanImageFileQr(file) {
    if (!invoke || !file) return;
    const objUrl = URL.createObjectURL(file);
    try {
      const img = await new Promise((resolve, reject) => {
        const image = new Image();
        image.onload = () => resolve(image);
        image.onerror = () => reject(new Error(isEn() ? "Unable to decode selected image file" : "无法加载所选图片文件"));
        image.src = objUrl;
      });
      const srcW = img.naturalWidth || img.width || 0;
      const srcH = img.naturalHeight || img.height || 0;
      if (srcW < 21 || srcH < 21) {
        throw new Error(isEn() ? "Image is too small to contain a QR code" : "图片尺寸过小，无法包含有效二维码");
      }
      const maxSide = 1600;
      const scale = Math.max(srcW, srcH) > maxSide ? (maxSide / Math.max(srcW, srcH)) : 1;
      const w = Math.max(21, Math.round(srcW * scale));
      const h = Math.max(21, Math.round(srcH * scale));
      const canvas = document.createElement("canvas");
      canvas.width = w;
      canvas.height = h;
      const ctx = canvas.getContext("2d");
      if (!ctx) throw new Error(isEn() ? "Canvas context unavailable" : "无法初始化图像画布");
      ctx.fillStyle = "#ffffff";
      ctx.fillRect(0, 0, w, h);
      ctx.drawImage(img, 0, 0, w, h);
      const rgba = ctx.getImageData(0, 0, w, h).data;
      const luma = new Uint8Array(w * h);
      for (let i = 0, p = 0; i < luma.length; i++, p += 4) {
        luma[i] = (77 * rgba[p] + 150 * rgba[p + 1] + 29 * rgba[p + 2] + 128) >> 8;
      }
      let bin = "";
      const CHUNK = 8192;
      for (let i = 0; i < luma.length; i += CHUNK) {
        bin += String.fromCharCode(...luma.subarray(i, i + CHUNK));
      }
      const lumaBase64 = btoa(bin);
      const decoded = await invoke("decode_qr_luma", { width: w, height: h, lumaBase64 });
      await importQrDecodedPayload(decoded);
    } catch (e) {
      App.toast(String(e?.message || e), true);
    } finally {
      URL.revokeObjectURL(objUrl);
    }
  }

  function applyProfileSwitchOutcome(outcome, customMsg) {
    if (!outcome) return;
    if (outcome.profile_sets) state.profileSets = outcome.profile_sets;
    if (outcome.store) state.store = outcome.store;
    state.subFilter = "all";
    state.regionFilter = "all";
    state.protoFilter = "all";
    state.onlyPinned = false;
    state.editingGroupId = null;
    state.latencies = {};
    const validIds = (state.store?.nodes || []).map((n) => n.id);
    state.latHistory = App.loadNodeMetrics(validIds);
    state.nodeSpeeds = App.loadNodeSpeeds(validIds);
    if (state.store?.routing?.node_latencies) {
      Object.entries(state.store.routing.node_latencies).forEach(([id, ms]) => {
        if (typeof ms === "number" && validIds.includes(id)) {
          state.latencies[id] = ms;
          if (!Array.isArray(state.latHistory[id]) || !state.latHistory[id].length) {
            state.latHistory[id] = [ms];
          }
        }
      });
    }
    state.exitProbe = null;
    state.speedTest = null;
    state.takeoverError = null;
    state.cfgPreview = null;
    state.cfgPatchFeedback = null;
    state.cfgPreviewError = null;
    const lang = state.store?.routing?.language;
    if (lang) window.NetdI18n?.applyI18n(lang);
    App.applyThemeUi?.();
    App.applyUiModeUi?.();
    renderAll();
    App.renderProfileModal?.();
    if (customMsg) {
      App.toast(customMsg);
    } else if (outcome.reconnected) {
      App.toast(isEn() ? "Switched profile set and hot-reloaded proxy" : "已切换配置集并热重载当前代理连接");
    } else if (outcome.disconnected) {
      App.toast(isEn() ? "Switched to empty profile set; active proxy safely stopped" : "已切换至空配置集，已安全断开原代理接管");
    } else {
      App.toast(isEn() ? "Profile set switched" : "已切换配置集");
    }
  }
  async function openProfileModal() {
    state.lastModalTrigger = document.activeElement;
    if (invoke) {
      try { state.profileSets = await invoke("list_profile_sets"); } catch {}
    }
    App.renderProfileModal?.();
    $("profile-modal-backdrop")?.classList.remove("hidden");
    setTimeout(() => $("profile-new-name")?.focus(), 20);
  }
  function closeProfileModal() {
    const backdrop = $("profile-modal-backdrop");
    if (!backdrop || backdrop.classList.contains("hidden")) return;
    backdrop.classList.add("hidden");
    App.restoreModalFocus?.();
  }
  async function doSwitchProfileSet(id) {
    if (!invoke || !id) return;
    try {
      const outcome = await invoke("switch_profile_set", { id });
      applyProfileSwitchOutcome(outcome);
    } catch (e) { App.toast(String(e), true); }
  }
  async function doCreateProfileSet(name, cloneFromId = null) {
    if (!invoke) return false;
    const trimmed = String(name || "").trim();
    if (!trimmed) {
      App.toast(isEn() ? "Enter a profile name first" : "请先输入配置集名称", true);
      return false;
    }
    try {
      const outcome = await invoke("create_profile_set", {
        name: trimmed,
        cloneFromId: cloneFromId || null,
        switchNow: true,
      });
      applyProfileSwitchOutcome(
        outcome,
        outcome.reconnected
          ? (isEn() ? `Created & switched to "${trimmed}" (reloaded)` : `已创建并切换到「${trimmed}」（已热重载）`)
          : (outcome.disconnected
            ? (isEn() ? `Created & switched to "${trimmed}" (standby)` : `已创建并切换到「${trimmed}」（空配置集已安全待机）`)
            : (isEn() ? `Created & switched to "${trimmed}"` : `已创建并切换到配置集「${trimmed}」`))
      );
      return true;
    } catch (e) { App.toast(String(e), true); return false; }
  }
  async function doImportProfileSet(name, payload) {
    if (!invoke) return false;
    const trimmedName = String(name || "").trim();
    const trimmedPayload = String(payload || "").trim();
    if (!trimmedName || !trimmedPayload) {
      App.toast(isEn() ? "Enter profile name and import content" : "请填写配置集名称与导入文本内容", true);
      return false;
    }
    try {
      const outcome = await invoke("import_profile_set", {
        name: trimmedName,
        payload: trimmedPayload,
        switchNow: true,
      });
      applyProfileSwitchOutcome(
        outcome,
        isEn()
          ? `Imported "${trimmedName}" (${outcome.imported_count || 0} nodes)`
          : `已创建并导入配置集「${trimmedName}」（共 ${outcome.imported_count || 0} 个节点）`
      );
      return true;
    } catch (e) {
      App.toast(String(e), true);
      return false;
    }
  }
  async function doRenameProfileSet(id, name) {
    if (!invoke || !id) return;
    const trimmed = String(name || "").trim();
    if (!trimmed) {
      App.toast(isEn() ? "Profile name cannot be empty" : "配置集名称不能为空", true);
      return;
    }
    try {
      state.profileSets = await invoke("rename_profile_set", { id, name: trimmed });
      renderAll();
      App.renderProfileModal?.();
      App.toast(isEn() ? `Renamed profile to "${trimmed}"` : `配置集已重命名为「${trimmed}」`);
    } catch (e) { App.toast(String(e), true); }
  }
  async function doDeleteProfileSet(id) {
    if (!invoke || !id) return;
    try {
      const outcome = await invoke("delete_profile_set", { id });
      applyProfileSwitchOutcome(outcome, isEn() ? "Profile set deleted" : "已删除该配置集");
    } catch (e) { App.toast(String(e), true); }
  }

  Object.assign(App, { applyBatchConnRule, applyLanguageChange, bootstrap, chooseImportMode, closeDeepLinkModal, closeProfileModal, closeQrModal, doApplyRouting, doCreateProfileSet, doDeleteProfileSet, doHealthCheck, doImportProfileSet, doInstallSingbox, doPasteImport, doPickFastestNode, doProbeExit, doRenameProfileSet, doSaveRouting, doSetTakeover, doSetupAll, doSpeedTest, doSpeedTestNode, doSwitchNode, doSwitchProfileSet, doTogglePower, ensureActiveNodeAfterImport, importWithPreview, openDeepLinkModal, openNodeQrModal, openProfileModal, pollActivity, pollDiag, refreshQuickState, renderAll, runNodeLatencyBatch, scanClipboardQr, scanImageFileQr });
})();
