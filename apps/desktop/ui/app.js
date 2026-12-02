const invoke = window.__TAURI__?.core?.invoke;

const phaseBadge = document.getElementById("phase-badge");
const uptimeEl = document.getElementById("uptime");
const bypassesEl = document.getElementById("bypasses");
const journalEl = document.getElementById("journal");
const strictDnsEl = document.getElementById("strict-dns");
const restartsEl = document.getElementById("restarts");
const messageEl = document.getElementById("message");
const btnStart = document.getElementById("btn-start");
const btnStop = document.getElementById("btn-stop");
const btnRecover = document.getElementById("btn-recover");

function setBusy(busy) {
  btnStart.disabled = busy;
  btnStop.disabled = busy;
  btnRecover.disabled = busy;
}

function renderPhase(phase) {
  phaseBadge.textContent = phase;
  phaseBadge.className = "badge " + (
    phase === "active" ? "badge-active" :
    phase === "idle" ? "badge-idle" :
    phase === "offline" ? "badge-offline" :
    "badge-busy"
  );
}

async function refresh() {
  if (!invoke) {
    renderPhase("offline");
    messageEl.textContent = "Tauri runtime unavailable.";
    return;
  }
  try {
    const diag = await invoke("netd_diagnostics");
    renderPhase(diag.phase);
    uptimeEl.textContent = `${diag.uptime_secs}s`;
    bypassesEl.textContent = String(diag.bypass_routes);
    journalEl.textContent = String(diag.pending_journal_changes);
    strictDnsEl.textContent = diag.strict_dns ? "开" : "关";
    restartsEl.textContent = String(diag.sidecar_restarts ?? 0);
    messageEl.textContent = diag.last_error || "NetdService 正常在线";
  } catch (error) {
    renderPhase("offline");
    messageEl.textContent = String(error);
  }
}

async function runAction(command) {
  if (!invoke) return;
  setBusy(true);
  try {
    const phase = await invoke(command);
    renderPhase(phase);
    await refresh();
  } catch (error) {
    messageEl.textContent = String(error);
  } finally {
    setBusy(false);
  }
}

btnStart.addEventListener("click", () => runAction("netd_start"));
btnStop.addEventListener("click", () => runAction("netd_stop"));
btnRecover.addEventListener("click", () => runAction("netd_recover"));

refresh();
setInterval(refresh, 1500);
