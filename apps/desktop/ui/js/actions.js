(() => {
  const App = window.NetdApp;
  const { state, $, invoke, tr, isEn, SINGBOX_PROTOS, TRAFFIC_HIST_KEY, themeMediaQuery } = App;

  function renderAll() {
    App.renderHome();
    App.renderNodes();
    App.renderActivity();
    App.renderSettings();
    App.renderRuleControls();
    App.renderMcpGlobalAlert?.();
  }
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
      App.toast(isEn() ? "Import and select a node in Nodes first" : "请先在「节点」页导入并选择一个节点，再开启接管", true);
      App.switchPage("nodes");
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
  }

  async function doTogglePower() {
    const tunOn = App.isPhaseActive(state.diag?.phase);
    const spOn = !!state.sysproxy?.journal_active;
    const portOn = !tunOn && !spOn && !!state.localCoreRunning;
    if (tunOn || spOn || portOn) {
      await doSetTakeover("off");
    } else {
      const m = state.store.routing?.takeover_mode;
      const pref = state.linux ? "port" : (m === "tun" || m === "port") ? m : "sysproxy";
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
      if (state.diagLoaded && state.linux && !state.env.xray_ready && !state.env.singbox_ready) {
        App.toast(isEn() ? "Proxy core not found, opening sidecars folder…" : "未找到代理内核，正在打开 sidecars 目录…", true);
        await invoke("open_data_dir", { sidecars: true }).catch((error) => App.toast(String(error), true));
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
    } catch (e) {
      const current = await invoke("get_bootstrap").catch(() => null);
      state.store = current?.store || { ...state.store, routing: previous };
      renderAll();
      App.toast(isEn() ? `Apply failed: ${e}` : `应用失败：${e}`, true);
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
    try {
      state.store = await invoke("switch_node", { id, routing: state.store.routing });
      state.takeoverError = null;
      state.exitProbe = null;
      state.speedTest = null;
      const n = (state.store.nodes || []).find((x) => x.id === id);
      const engaged = App.isPhaseActive(state.diag?.phase) || !!state.sysproxy?.journal_active || !!state.localCoreRunning;
      const name = n ? n.name : (isEn() ? "new node" : "新节点");
      App.toast(engaged
        ? (isEn() ? `Switched to ${name}` : `已切换到 ${name}（免 UAC 热生效）`)
        : (isEn() ? `Selected ${name} (standby)` : `已选中 ${name}（待机中，拨动总览开关即可连接）`));
      renderAll();
    } catch (e) { App.toast(`${isEn() ? "Switch failed: " : "切换失败："}${e}`, true); }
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
        App.recordLatency(result.id, latency);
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
        App.toast(state.nodeBatchResult);
      } else if (!best) {
        App.toast(isEn() ? "All nodes timed out" : "全部节点测速超时", true);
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

  async function doProbeExit() {
    if (state.busyProbe) return;
    state.busyProbe = true;
    $("btn-probe-exit").disabled = true;
    $("btn-probe-exit").textContent = tr("home.probing", "探测中…");
    const context = App.connectionContext();
    try {
      const r = await invoke("probe_exit");
      if (context !== App.connectionContext() || state.busyPower) return;
      state.exitProbe = r;
      App.toast(r.reachable
        ? (isEn() ? `Exit IP: ${r.exit_ip} (${r.country} · ${r.latency_ms}ms)` : `真实出口：${r.exit_ip} (${r.country} · ${r.latency_ms}ms)`)
        : (r.error || (isEn() ? "Exit probe failed" : "出口探测失败")), !r.reachable);
      App.renderHome();
    } catch (e) { App.toast(String(e), true); }
    finally {
      state.busyProbe = false;
      $("btn-probe-exit").disabled = false;
      $("btn-probe-exit").textContent = tr("home.probe_exit", "检测出口");
    }
  }
  async function doSpeedTest() {
    if (state.busySpeed) return;
    state.busySpeed = true;
    $("btn-speed-test").disabled = true;
    $("btn-speed-test").textContent = tr("home.speeding", "测速中…");
    App.toast(isEn() ? "Running 10MB download speed test…" : "正在执行 10MB 真实下行测速…");
    try {
      const r = await invoke("run_speed_test");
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
      if (state.linux) state.localCoreRunning = !!d.engine;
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
      if (!state.linux) await refreshQuickState();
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
      state.linux = b.platform === "linux";
      state.appVersion = b.version || "1.7.0";
      document.documentElement.dataset.platform = state.linux ? "linux" : "windows";
      if (state.linux) {
        state.closeToTray = false;
        $("btn-close").title = isEn() ? "Quit Netd" : "退出 Netd";
      }
      state.env = b.env;
      state.store = b.store;
      state.crashNotice = b.crash_notice || null;
      if (b.store?.routing?.mcp_write_policy) {
        state.mcpState = { ...(state.mcpState || {}), policy: b.store.routing.mcp_write_policy };
      }
      const validIds = (b.store?.nodes || []).map((n) => n.id);
      state.latHistory = App.loadNodeMetrics(validIds);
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
      state.gitProxy = b.settings.git_proxy;
      state.uwpText = b.uwp_text;
      state.webdav = b.webdav || {};
      state.lanIp = b.lan_ip;
      state.protocolStatus = b.protocol_status || { netd_registered: false, clash_registered: false };
      invoke("set_close_to_tray", { enabled: state.closeToTray }).catch(() => {});
      invoke("set_language", { lang: window.NetdI18n?.getLang?.() || "zh-CN" }).catch(() => {});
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
      } else if (!state.linux && validIds.length === 0 && !localStorage.getItem(App.OOBE_DONE_KEY)) {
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
    ["rescue-results", "health-results", "oobe-health-list"].forEach((id) => {
      const el = $(id);
      if (el) el.innerHTML = "";
    });
    window.NetdI18n?.applyI18n(lang);
    invoke?.("set_language", { lang }).catch(() => {});
    if (state.linux && $("btn-close")) {
      $("btn-close").title = isEn() ? "Quit Netd" : "退出 Netd";
    }
    renderAll();
    App.renderTrafficHistory();
    App.renderUpdateUI();
  }

  Object.assign(App, { applyBatchConnRule, applyLanguageChange, bootstrap, chooseImportMode, closeDeepLinkModal, doApplyRouting, doHealthCheck, doInstallSingbox, doPasteImport, doProbeExit, doSaveRouting, doSetTakeover, doSetupAll, doSpeedTest, doSwitchNode, doTogglePower, ensureActiveNodeAfterImport, importWithPreview, openDeepLinkModal, pollActivity, pollDiag, refreshQuickState, renderAll, runNodeLatencyBatch });
})();
