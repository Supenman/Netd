#!/usr/bin/env python3
"""Automated Playwright UI & visual layout regression suite for Netd Desktop UI."""

import os
import pathlib
import re
import sys
import threading
from functools import partial
from http.server import SimpleHTTPRequestHandler, ThreadingHTTPServer
from playwright.sync_api import sync_playwright

ROOT = pathlib.Path(__file__).resolve().parents[1]
UI_DIR = ROOT / "ui"
TESTS_DIR = pathlib.Path(__file__).resolve().parent
if str(TESTS_DIR) not in sys.path:
    sys.path.insert(0, str(TESTS_DIR))
import check_i18n  # noqa: E402

MOCK_INIT_JS = r"""
(() => {
  const store = {
    active_id: "node-jp-1",
    pinned_ids: ["node-jp-1", "node-hk-1"],
    nodes: [
      { id: "node-jp-1", name: "日本 东京 IEPL 01", host: "jp1.example.net", port: 443, protocol: "vless", sni: "jp1.example.net", source_id: "sub-1" },
      { id: "node-hk-1", name: "香港 专线 BGP 02", host: "hk2.example.net", port: 443, protocol: "hysteria2", sni: "hk2.example.net", source_id: "sub-1" },
      { id: "node-sg-1", name: "新加坡 狮城 01", host: "sg1.example.net", port: 443, protocol: "trojan", sni: "sg1.example.net", source_id: "sub-1" },
      { id: "node-us-1", name: "美国 洛杉矶 AI 专线", host: "us1.example.net", port: 443, protocol: "any_tls", sni: "us1.example.net", source_id: "sub-2" },
      { id: "node-eu-1", name: "德国 法兰克福 01", host: "de1.example.net", port: 443, protocol: "vmess", sni: "de1.example.net", source_id: "sub-2" },
      { id: "node-tw-1", name: "台湾 台北 流媒体", host: "tw1.example.net", port: 443, protocol: "shadowsocks", source_id: "sub-1" }
    ],
    subscriptions: [
      { id: "sub-1", name: "主力专线订阅", url: "https://sub.example.net/clash.yaml", traffic: { upload: 18400000000, download: 142000000000, total: 536870912000, expire: 1798675200 } },
      { id: "sub-2", name: "AI 备用订阅", url: "https://ai.example.net/sub", traffic: { upload: 2100000000, download: 19500000000, total: 107374182400, expire: 1804000000 } }
    ],
    routing: {
      ui_advanced_mode: window.mockSimpleMode ? false : true, config_override_patch: null,
      routing_mode: "rule", bypass_cn: true, strict_dns: true, exit_lock: true,
      auto_bypass_lan: true, fake_ip: true, allow_lan: false, block_ads: true, desktop_notifications: true,
      takeover_mode: "tun", theme: "light", language: "zh-CN", update_channel: "stable", local_socks_port: 10808, local_http_port: 10809,
      dns_server: "https://1.1.1.1/dns-query",
      auto_connect: true, auto_failover: true, failover_interval_secs: 300,
      sub_auto_update_hours: 12, geo_auto_update_days: 7, geo_last_updated_secs: 1765000000,
      node_strategy: "failover", mcp_write_policy: "deny",
      direct_domains: ["domain:steamcontent.com"], proxy_domains: ["domain:openai.com"],
      block_domains: ["domain:ads.example.com"], direct_ips: ["10.0.0.0/8"],
      proxy_ips: ["149.154.160.0/20"], block_ips: ["198.51.100.1/32"], bypass_apps: [], bypass_cidrs: [],
      route_groups: [
        { id: "grp-ai", name: "AI 服务", enabled: true, domains: ["domain:openai.com"], ips: [], apps: [], ports: [], action: { kind: "node", value: "node-us-1" }, exit_lock: true, candidate_node_ids: [], node_filter: null, probe_url: null, tolerance_ms: null },
        { id: "grp-stale", name: "失效分组", enabled: true, domains: ["domain:old.example.com"], ips: [], apps: [], ports: [], action: { kind: "node", value: "node-deleted" }, exit_lock: false, candidate_node_ids: [], node_filter: null, probe_url: null, tolerance_ms: null },
        { id: "grp-media", name: "流媒体", enabled: true, domains: ["domain:netflix.com"], ips: [], apps: [], ports: [], action: { kind: "fallback" }, exit_lock: false, candidate_node_ids: ["node-hk-1", "node-tw-1"], node_filter: "(?i)HK|TW|香港|台湾", probe_url: "https://www.youtube.com/generate_204", tolerance_ms: 40 }
      ],
      node_latencies: { "node-jp-1": 42, "node-hk-1": 28, "node-sg-1": 65, "node-us-1": 148 }
    }
  };
  let activeProfileId = "default";
  const profileStores = { default: store };
  const profileMeta = [
    { id: "default", name: "\u9ed8\u8ba4\u914d\u7f6e", created_at_secs: 1765000000, updated_at_secs: 1765000000 }
  ];
  const currentStore = () => profileStores[activeProfileId] || store;
  const buildProfileSets = () => ({
    active_id: activeProfileId,
    profiles: profileMeta.map((m) => {
      const s = profileStores[m.id] || { nodes: [], subscriptions: [], routing: { route_groups: [] } };
      return {
        ...m,
        is_active: m.id === activeProfileId,
        node_count: (s.nodes || []).length,
        subscription_count: (s.subscriptions || []).length,
        route_group_count: (s.routing?.route_groups || []).length,
      };
    }),
  });
  const d0 = new Date();
  const fmtDay = (d) => `${d.getFullYear()}-${String(d.getMonth() + 1).padStart(2, "0")}-${String(d.getDate()).padStart(2, "0")}`;
  const todayStr = fmtDay(d0);
  const yest = new Date(d0.getTime() - 86400000);
  let trafficHistory = {
    days: {
      [fmtDay(yest)]: { rx: 1200000, tx: 300000 },
      [todayStr]: { rx: 2400000, tx: 600000 },
    },
  };
  let mcpState = {
    policy: "deny",
    pending_approvals: [
      { id: "apr-demo0001", tool: "netd_set_mode", summary: "set routing mode to `global`", args_hash: "0".repeat(32), created_at_secs: 1765140000, expires_at_secs: 9999999999, status: "pending" }
    ],
    recent_audit: [
      { timestamp_secs: 1765140010, tool: "netd_switch_node", outcome: "DENIED", detail: "policy=deny" }
    ]
  };
  let tick = 0;
  window.mockTrayEvent = {};
  window.mockSetLanguages = [];
  window.mockSyncedThemes = [];
  window.mockTestNotifyCount = 0;
  window.mockProtocolStatus = { netd_registered: true, clash_registered: false };
  window.__TAURI__ = {
    event: { listen: (event, handler) => {
      window.mockTrayEvent[event] = handler;
      return Promise.resolve(() => {});
    } },
    core: {
      invoke: async (cmd, args) => {
        if (cmd === "get_bootstrap") return {
          platform: "windows",
          version: "1.9.6",
          env: { wintun_ready: true, xray_ready: true, singbox_ready: false, config_ready: true },
          store: currentStore(),
          profile_sets: buildProfileSets(),
          traffic_history: trafficHistory,
          local_core_running: !!window.mockLocalEngine, uwp_text: "UWP 已豁免", lan_ip: "192.168.1.42",
          crash_notice: window.mockCrashDismissed ? null : {
            timestamp: 1765140000,
            summary: "[1765140000] thread=main panic at src/main.rs:42: simulated panic",
            log_path: "C:\\Users\\demo\\AppData\\Local\\Netd\\crash.log"
          },
          protocol_status: window.mockProtocolStatus,
          pending_deep_link: null,
          webdav: { url: "", username: "", password: "", passphrase: "" },
          settings: { autostart: true, git_proxy: null, sysproxy: { enabled: false, journal_active: false, server: null } }
        };
        if (cmd === "list_profile_sets") return buildProfileSets();
        if (cmd === "create_profile_set") {
          const newId = `prof-${profileMeta.length + 1}`;
          const src = args?.cloneFromId ? profileStores[args.cloneFromId] : null;
          const base = currentStore();
          profileStores[newId] = src ? JSON.parse(JSON.stringify(src)) : {
            active_id: null,
            pinned_ids: [],
            nodes: [],
            subscriptions: [],
            routing: {
              ...JSON.parse(JSON.stringify(base.routing)),
              direct_domains: [], proxy_domains: [], block_domains: [],
              direct_ips: [], proxy_ips: [], block_ips: [],
              bypass_apps: [], bypass_cidrs: [], route_groups: [], node_latencies: {},
            },
          };
          profileMeta.push({ id: newId, name: String(args?.name || newId), created_at_secs: 1765000001, updated_at_secs: 1765000001 });
          if (args?.switchNow !== false) activeProfileId = newId;
          return { profile_sets: buildProfileSets(), store: currentStore(), reconnected: false, disconnected: false };
        }
        if (cmd === "import_profile_set") {
          const newId = `prof-${profileMeta.length + 1}`;
          const base = currentStore();
          profileStores[newId] = {
            active_id: "imp-1",
            pinned_ids: [],
            nodes: [{ id: "imp-1", name: "Imported-Profile-Node", host: "imp.example.net", port: 443, protocol: "socks5" }],
            subscriptions: [],
            routing: { ...JSON.parse(JSON.stringify(base.routing)), route_groups: [], node_latencies: {} },
          };
          profileMeta.push({ id: newId, name: String(args?.name || newId), created_at_secs: 1765000002, updated_at_secs: 1765000002 });
          if (args?.switchNow !== false) activeProfileId = newId;
          return { profile_sets: buildProfileSets(), store: currentStore(), reconnected: false, disconnected: false, imported_count: 1 };
        }
        if (cmd === "rename_profile_set") {
          const item = profileMeta.find((m) => m.id === args?.id);
          if (item) item.name = String(args?.name || item.name);
          return buildProfileSets();
        }
        if (cmd === "switch_profile_set") {
          activeProfileId = args?.id || "default";
          return { profile_sets: buildProfileSets(), store: currentStore(), reconnected: false, disconnected: false };
        }
        if (cmd === "delete_profile_set") {
          const idx = profileMeta.findIndex((m) => m.id === args?.id);
          if (idx >= 0 && profileMeta.length > 1) {
            profileMeta.splice(idx, 1);
            delete profileStores[args.id];
            if (activeProfileId === args.id) activeProfileId = profileMeta[0].id;
          }
          return { profile_sets: buildProfileSets(), store: currentStore(), reconnected: false, disconnected: false };
        }
        if (cmd === "export_node_qr") {
          const s = currentStore();
          const n = (s.nodes || []).find((x) => x.id === args?.id) || s.nodes[0];
          return {
            id: n.id,
            name: n.name,
            protocol: String(n.protocol || "vless").toUpperCase(),
            uri: `socks5://${n.host}:${n.port}#${encodeURIComponent(n.name)}`,
            svg: '<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 29 29"><rect width="29" height="29" fill="#ffffff"/><path d="M4,4h7v7h-7z" fill="#111317"/></svg>',
          };
        }
        if (cmd === "decode_clipboard_qr") return "socks5://198.51.100.88:1080#QR-Clipboard-Node";
        if (cmd === "decode_qr_luma") return "socks5://198.51.100.89:1080#QR-Image-Node";
        if (cmd === "get_traffic_history") return trafficHistory;
        if (cmd === "record_traffic_delta") {
          const dk = String(args?.dateKey || todayStr);
          const cur = trafficHistory.days[dk] || { rx: 0, tx: 0 };
          trafficHistory.days[dk] = { rx: cur.rx + Number(args?.rxDelta || 0), tx: cur.tx + Number(args?.txDelta || 0) };
          return trafficHistory;
        }
        if (cmd === "merge_traffic_history") {
          for (const [dk, dv] of Object.entries(args?.days || {})) {
            const cur = trafficHistory.days[dk] || { rx: 0, tx: 0 };
            trafficHistory.days[dk] = { rx: Math.max(cur.rx, dv.rx || 0), tx: Math.max(cur.tx, dv.tx || 0) };
          }
          return trafficHistory;
        }
        if (cmd === "clear_traffic_history") {
          trafficHistory = { days: {} };
          return trafficHistory;
        }
        if (cmd === "prepare_import" && args?.input === "socks5://198.51.100.88:1080#QR-Clipboard-Node") {
          window.mockPendingQrImport = {
            id: "node-qr-clip",
            name: "QR-Clipboard-Node",
            host: "198.51.100.88",
            port: 1080,
            protocol: "socks5",
          };
          return {
            ticket: 8801,
            node_count: 1,
            skipped_protocols: [],
            unsupported_render_nodes: [],
            routes: null,
            provider_count: 0,
            provider_failed: [],
          };
        }
        if (cmd === "finish_import" && args?.ticket === 8801) {
          const st = currentStore();
          if (window.mockPendingQrImport && !st.nodes.some((n) => n.id === window.mockPendingQrImport.id)) {
            st.nodes.push(window.mockPendingQrImport);
          }
          return {
            store: st,
            imported_count: 1,
            imported_groups: 0,
            skipped_protocols: [],
            mapped_load_balance_groups: [],
            unsupported_render_nodes: [],
          };
        }
        if (cmd === "prepare_import" && args?.input === "mock://compat-lb-masque") {
          return {
            ticket: 8802,
            node_count: 1,
            skipped_protocols: ["masque"],
            unsupported_render_nodes: [],
            routes: {
              source_groups: [{ name: "BalGrp", group_type: "load-balance", proxies: ["日本 东京 IEPL 01"] }],
              groups: [{
                group: { id: "grp-bal", name: "BalGrp", enabled: true, domains: ["domain:example.com"], ips: [], apps: [], ports: [], action: { kind: "auto_fastest" }, exit_lock: false },
                existing: null,
                exit: null,
              }],
              skipped_rules: [],
              has_rule_providers: false,
              mapped_load_balance_groups: ["BalGrp"],
            },
            provider_count: 0,
            provider_failed: [],
          };
        }
        if (cmd === "sync_window_theme") {
          window.mockSyncedThemes.push(!!args?.dark);
          return null;
        }
        if (cmd === "send_test_notification") {
          window.mockTestNotifyCount += 1;
          return null;
        }
        if (cmd === "get_protocol_status") {
          return window.mockProtocolStatus;
        }
        if (cmd === "set_protocol_handler") {
          if (args?.scheme === "netd") window.mockProtocolStatus = { ...window.mockProtocolStatus, netd_registered: !!args.enabled };
          if (args?.scheme === "clash") window.mockProtocolStatus = { ...window.mockProtocolStatus, clash_registered: !!args.enabled };
          return window.mockProtocolStatus;
        }
        if (cmd === "update_geodata") {
          return store.routing.language === "en-US" ? "GeoData updated" : "规则库已更新";
        }
        if (cmd === "dismiss_crash_notice") {
          window.mockCrashDismissed = true;
          return null;
        }
        if (cmd === "set_language") {
          window.mockSetLanguages.push(args?.lang);
          store.routing.language = args?.lang;
          return null;
        }
        if (cmd === "check_updates") {
          const isPre = store.routing.update_channel === "prerelease";
          const ver = isPre ? "1.10.0-rc.1" : "1.10.0";
          return {
            current_version: "1.9.6",
            latest_version: ver,
            update_available: true,
            prerelease: isPre,
            channel: isPre ? "prerelease" : "stable",
            release_url: `https://github.com/Supenman/Netd/releases/tag/v${ver}`,
            installer_url: `https://github.com/Supenman/Netd/releases/download/v${ver}/Netd-Setup-${ver}-x64.exe`,
            sha256sums_url: `https://github.com/Supenman/Netd/releases/download/v${ver}/SHA256SUMS.txt`,
            installer_name: `Netd-Setup-${ver}-x64.exe`,
            installer_size: 18874368,
            release_notes: "### Highlights\n- DPAPI secret protection\n- Configurable local ports",
            published_at: "2026-12-10T00:00:00Z"
          };
        }
        if (cmd === "run_network_rescue") {
          const en = store.routing.language === "en-US";
          return {
            items: [
              { id: "wininet", name: en ? "WinINet System Proxy Reset" : "WinINet 系统代理清理", ok: true, detail: "WinINet system proxy is already clean" },
              { id: "dns_cache", name: en ? "System DNS Cache Flush" : "系统 DNS 缓存刷新", ok: true, detail: "DNS resolver cache flushed" }
            ],
            summary: en ? "Network rescue complete: 2/2 checks passed" : "网络急救完成：2/2 项正常",
            all_ok: true
          };
        }
        if (cmd === "run_health_check") return [
          { name: "Local Proxy Ports", ok: true, detail: "Available (SOCKS5 :10808 · HTTP :10809)" },
          { name: "System Clock Skew", ok: true, detail: "Within 90s (+1s)" }
        ];
        if (cmd === "get_quick_state") return {
          sysproxy: window.mockSysproxy || { enabled: false, journal_active: false, server: null },
          local_core_running: !!window.mockLocalEngine
        };
        if (cmd === "get_diagnostics") {
          tick += 1;
          return {
            phase: window.mockPhase || "Active", pending_journal_changes: window.mockPhase === "restoring" ? 1 : 0,
            uptime_secs: 3842 + tick * 2, engine: window.mockLocalEngine || "xray-core",
            wintun_ready: true, xray_ready: true, config_ready: true,
            rx_bytes: 120000000 + tick * 6400000, tx_bytes: 14000000 + tick * 920000,
            sidecar_restarts: 0,
            last_error: window.mockLastError !== undefined
              ? window.mockLastError
              : (window.mockPhase === "restoring" ? "Adapter: " + "X".repeat(240) : null)
          };
        }
        if (cmd === "get_connections" && window.mockAccessLog) return [
          { id: 3, active: false, from_access_log: true, can_kill_single: false, protocol: "tcp", destination: "192.0.2.10:443", tx_bytes: 0, rx_bytes: 0 }
        ];
        if (cmd === "get_connections") return [
          { id: 1, active: true, can_kill_single: true, protocol: "tcp", host: "api.openai.com", destination: "104.18.7.192:443", process_name: "chrome.exe", process_path: "C:\\Program Files\\Google\\Chrome\\Application\\chrome.exe", source: "127.0.0.1:53120", inbound_type: "Mixed", start_time: "2026-12-10T10:00:00Z", chains: ["grp-ai", "node-us-1"], resolved_node: "美国 洛杉矶 AI 专线", route: "fakeip", rule: "AI 服务", outbound: "grp-ai", tx_bytes: 184200, rx_bytes: 2941200 },
          { id: 2, active: true, can_kill_single: true, protocol: "udp", host: "rr2---sn-oguesnzz.googlevideo.com", destination: "142.250.196.78:443", process_name: "msedge.exe", process_path: "C:\\Program Files (x86)\\Microsoft\\Edge\\Application\\msedge.exe", source: "127.0.0.1:53122", inbound_type: "Mixed", start_time: "2026-12-10T10:01:00Z", chains: ["grp-media", "node-hk-1"], resolved_node: "香港 专线 BGP 02", route: "fakeip", rule: "流媒体", outbound: "grp-media", tx_bytes: 512000, rx_bytes: 48200000 },
          { id: 3, active: false, can_kill_single: false, protocol: "tcp", host: "cn.example.cn", destination: "223.5.5.5:443", process_name: "curl.exe", process_path: "C:\\Windows\\System32\\curl.exe", source: "127.0.0.1:53124", inbound_type: "SOCKS5", start_time: "2026-12-10T10:02:00Z", chains: ["direct"], resolved_node: null, route: "direct", rule: "geosite:cn", outbound: "direct", tx_bytes: 1200, rx_bytes: 8400 }
        ];
        if (cmd === "kill_connections") {
          window.mockKillCalls = (window.mockKillCalls || 0) + 1;
          const en = (document.documentElement.lang || "").startsWith("en");
          if (args?.id == null && (window.mockLocalEngine === "xray" || window.mockLocalEngine === "hysteria2")) {
            return {
              count: 1, supported: true, restarted_core: true, engine: window.mockLocalEngine,
              message: en ? ("Reset local " + window.mockLocalEngine + " core; all connections were closed.") : ("已重启本地 " + window.mockLocalEngine + " 内核并重置全部连接")
            };
          }
          return {
            count: args?.id != null ? 1 : 2, supported: true, restarted_core: false, engine: window.mockLocalEngine || "tun",
            message: en ? "Closed active connections" : "已断开活跃连接"
          };
        }
        if (cmd === "detect_dev_environments") {
          const en = (document.documentElement.lang || "").startsWith("en");
          const presets = [
            { id: "wsl2", name_zh: "WSL2 兼容", name_en: "WSL2 Coexistence", summary_zh: "放行 WSL2 虚拟网段与 DNS", summary_en: "Bypass WSL2 subnets & DNS", cidrs: ["172.16.0.0/12"], domains: ["domain:mshome.net", "domain:wsl.internal"], apps: ["wsl.exe", "wslhost.exe", "wslservice.exe", "vmmemwsl.exe"] },
            { id: "docker", name_zh: "Docker 容器", name_en: "Docker Desktop", summary_zh: "放行 Docker 网桥", summary_en: "Bypass Docker bridges", cidrs: ["172.17.0.0/16", "172.18.0.0/15", "172.20.0.0/14", "192.168.65.0/24"], domains: ["domain:docker.internal", "full:host.docker.internal", "full:gateway.docker.internal"], apps: ["docker.exe", "com.docker.backend.exe", "com.docker.build.exe", "dockerd.exe"] },
            { id: "hyperv", name_zh: "虚拟机 / Hyper-V", name_en: "Hyper-V & VMs", summary_zh: "放行 Hyper-V 与本地虚拟机", summary_en: "Bypass Hyper-V & VMs", cidrs: ["172.16.0.0/12", "192.168.56.0/24", "192.168.122.0/24"], domains: ["domain:mshome.net"], apps: ["vmwp.exe", "vmcompute.exe", "vmware-vmx.exe", "VirtualBoxVM.exe"] },
            { id: "corp_lan", name_zh: "公司内网 / RFC1918", name_en: "Corporate Intranet", summary_zh: "显式放行私有网段", summary_en: "Bypass RFC1918 subnets", cidrs: ["10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16"], domains: ["domain:corp", "domain:intranet", "domain:internal", "domain:lan", "domain:home.arpa"], apps: [] },
            { id: "tailscale_warp", name_zh: "Tailscale / WARP / ZeroTier", name_en: "Tailscale / WARP / Overlay VPN", summary_zh: "放行 CGNAT 100.64/10", summary_en: "Bypass 100.64.0.0/10 CGNAT", cidrs: ["100.64.0.0/10", "fd7a:115c:a1e0::/48"], domains: ["domain:ts.net", "domain:beta.tailscale.net"], apps: ["tailscaled.exe", "tailscale-ipn.exe", "warp-svc.exe", "zerotier-one_x64.exe"] }
          ];
          const applied_ids = presets.filter((p) => p.cidrs.every((c) => (store.routing.bypass_cidrs || []).includes(c))).map((p) => p.id);
          return {
            presets,
            detected_ids: ["wsl2", "docker"],
            applied_ids,
            wsl_networking_mode: "mirrored",
            detected_notes: [
              en ? "Detected WSL2 (networkingMode=mirrored); enable WSL2 Coexistence preset" : "检测到 WSL2 (networkingMode=mirrored 镜像网络)，建议启用「WSL2 兼容」预设"
            ]
          };
        }
        if (cmd === "apply_coexistence_preset") {
          const map = {
            wsl2: { cidrs: ["172.16.0.0/12"], domains: ["domain:mshome.net", "domain:wsl.internal"], apps: ["wsl.exe", "wslhost.exe", "wslservice.exe", "vmmemwsl.exe"] },
            docker: { cidrs: ["172.17.0.0/16", "172.18.0.0/15", "172.20.0.0/14", "192.168.65.0/24"], domains: ["domain:docker.internal", "full:host.docker.internal", "full:gateway.docker.internal"], apps: ["docker.exe", "com.docker.backend.exe", "com.docker.build.exe", "dockerd.exe"] },
            hyperv: { cidrs: ["172.16.0.0/12", "192.168.56.0/24", "192.168.122.0/24"], domains: ["domain:mshome.net"], apps: ["vmwp.exe", "vmcompute.exe", "vmware-vmx.exe", "VirtualBoxVM.exe"] },
            corp_lan: { cidrs: ["10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16"], domains: ["domain:corp", "domain:intranet", "domain:internal", "domain:lan", "domain:home.arpa"], apps: [] },
            tailscale_warp: { cidrs: ["100.64.0.0/10", "fd7a:115c:a1e0::/48"], domains: ["domain:ts.net", "domain:beta.tailscale.net"], apps: ["tailscaled.exe", "tailscale-ipn.exe", "warp-svc.exe", "zerotier-one_x64.exe"] }
          };
          const p = map[args?.presetId] || { cidrs: [], domains: [], apps: [] };
          const uniq = (arr) => Array.from(new Set(arr));
          if (args?.enable) {
            store.routing.bypass_cidrs = uniq([...(store.routing.bypass_cidrs || []), ...p.cidrs]);
            store.routing.direct_domains = uniq([...(store.routing.direct_domains || []), ...p.domains]);
            store.routing.bypass_apps = uniq([...(store.routing.bypass_apps || []), ...p.apps]);
          } else {
            store.routing.bypass_cidrs = (store.routing.bypass_cidrs || []).filter((x) => !p.cidrs.includes(x));
            store.routing.direct_domains = (store.routing.direct_domains || []).filter((x) => !p.domains.includes(x));
            store.routing.bypass_apps = (store.routing.bypass_apps || []).filter((x) => !p.apps.includes(x));
          }
          return store;
        }
        if (cmd === "get_logs") return [
          { timestamp_secs: 1765140000, level: "INFO", message: "NetdService active" },
          { timestamp_secs: 1765140012, level: "WARN", message: "DNS fallback check" }
        ];
        if (cmd === "ping_all_nodes") {
          const allRes = [
            { id: "node-jp-1", latency_ms: 84 },
            { id: "node-hk-1", latency_ms: 12 }
          ];
          const wanted = Array.isArray(args?.ids) && args.ids.length ? new Set(args.ids) : null;
          const res = wanted ? allRes.filter((r) => wanted.has(r.id)) : allRes;
          await new Promise(resolve => setTimeout(resolve, 150));
          if (window.mockTrayEvent?.["netd://ping-progress"]) {
            res.forEach((r, idx) => {
              window.mockTrayEvent["netd://ping-progress"]({
                payload: { id: r.id, latency_ms: r.latency_ms, done: idx + 1, total: res.length }
              });
            });
          }
          await new Promise(resolve => setTimeout(resolve, 120));
          return res;
        }
        if (cmd === "speed_test_node") {
          window.mockNodeSpeedTests = (window.mockNodeSpeedTests || 0) + 1;
          await new Promise(resolve => setTimeout(resolve, 120));
          return { ok: true, mbps: 18.4, bytes: 5242880, elapsed_ms: 280, error: null };
        }
        if (cmd === "switch_node") {
          window.mockNodeSwitches = (window.mockNodeSwitches || 0) + 1;
          store.active_id = args.id;
          store.routing = args.routing;
          return store;
        }
        if (cmd === "get_rule_shadows") return [];
        if (cmd === "test_route") {
          const tgt = String(args?.target || "example.com").replace(/^https?:\/\//, "").split("/")[0];
          const hostOnly = tgt.includes(":") ? tgt.split(":")[0] : tgt;
          return {
            target: hostOnly,
            action: "block",
            matched_by: "自定义黑洞拦截域名",
            matched_rule: "domain:" + hostOnly,
            node_name: null,
            exit_locked: false,
            port: tgt.includes(":") ? Number(tgt.split(":")[1]) || 8443 : 443,
            app: args?.app || null,
            trace: [
              { stage: "custom_rules", label: "自定义黑洞拦截域名", outcome: "matched", rule: "domain:" + hostOnly, action: "block", note: null },
              { stage: "route_group", label: "路由组 · AI 服务", outcome: "shadowed", rule: "domain:" + hostOnly, action: "proxy", note: null },
              { stage: "mode_fallback", label: "智能分流默认（非 CN 走主节点）", outcome: "shadowed", rule: "MATCH -> proxy", action: "proxy", note: null }
            ]
          };
        }
        if (cmd === "export_support_bundle") return {
          path: "C:\\Users\\demo\\AppData\\Local\\Netd\\netd-support-bundle.json",
          size_bytes: 4820,
          generated_at_secs: 1765140100,
          included_sections: ["environment", "routing_summary", "diagnostics", "recent_logs"],
          redacted: true
        };
        if (cmd === "get_mcp_state") return mcpState;
        if (cmd === "set_mcp_policy") {
          mcpState = { ...mcpState, policy: args.policy };
          store.routing.mcp_write_policy = args.policy;
          return mcpState;
        }
        if (cmd === "decide_mcp_approval") {
          mcpState = {
            ...mcpState,
            pending_approvals: mcpState.pending_approvals.filter((t) => t.id !== args.id),
            recent_audit: [
              { timestamp_secs: 1765140200, tool: "netd_set_mode", outcome: args.approve ? "UI_APPROVED" : "UI_DENIED", detail: args.id },
              ...mcpState.recent_audit
            ]
          };
          return mcpState;
        }
        if (cmd === "open_data_dir") return "C:\\Users\\demo\\AppData\\Local\\Netd";
        if (cmd === "probe_exit") return { reachable: true, exit_ip: "203.0.113.9", country: "JP", latency_ms: 38, error: null };
        if (cmd === "run_speed_test") return { ok: true, mbps: 42.5, bytes: 10485760, duration_ms: 247, error: null };
        if (cmd === "update_subscription" || cmd === "remove_subscription") return store;
        const PROTECTED_CFG_PATHS = ["/inbounds", "/api"];
        const isProtectedPointer = (ptr) => PROTECTED_CFG_PATHS.some((p) => ptr === p || ptr.startsWith(p + "/") || p.startsWith(ptr + "/"));
        const applyMockConfigPatch = (baseObj, rawPatch) => {
          const trimmed = String(rawPatch || "").trim();
          if (!trimmed) return { doc: baseObj, patchApplied: false };
          let parsed;
          try { parsed = JSON.parse(trimmed); } catch (e) { throw `Invalid JSON patch: ${e.message}`; }
          if (Array.isArray(parsed)) {
            for (const op of parsed) {
              if (!op || typeof op !== "object" || typeof op.path !== "string") throw "Invalid RFC 6902 patch op";
              if (!["add", "replace", "remove"].includes(op.op)) throw `Unsupported op: ${op.op}`;
              if (isProtectedPointer(op.path)) throw `Blocked protected path: ${op.path}`;
              const segs = op.path.replace(/^\//, "").split("/").filter(Boolean);
              if (!segs.length) throw "Blocked root overwrite";
              let cur = baseObj;
              for (let i = 0; i < segs.length - 1; i++) {
                if (typeof cur[segs[i]] !== "object" || cur[segs[i]] === null) cur[segs[i]] = {};
                cur = cur[segs[i]];
              }
              const last = segs[segs.length - 1];
              if (op.op === "remove") delete cur[last];
              else cur[last] = op.value;
            }
            return { doc: baseObj, patchApplied: true };
          }
          if (parsed && typeof parsed === "object") {
            const mergeObj = (target, patchObj, prefix = "") => {
              for (const [k, v] of Object.entries(patchObj)) {
                const ptr = `${prefix}/${k}`;
                if (isProtectedPointer(ptr)) throw `Blocked protected path: ${ptr}`;
                if (v === null) {
                  delete target[k];
                } else if (v && typeof v === "object" && !Array.isArray(v) && target[k] && typeof target[k] === "object" && !Array.isArray(target[k])) {
                  mergeObj(target[k], v, ptr);
                } else {
                  target[k] = v;
                }
              }
            };
            mergeObj(baseObj, parsed);
            return { doc: baseObj, patchApplied: true };
          }
          throw "Patch must be JSON object or array";
        };
        if (cmd === "preview_rendered_config") {
          const node = store.nodes.find((n) => n.id === store.active_id) || store.nodes[0];
          const redact = args?.redact !== false;
          const mode = args?.mode === "tun" ? "tun" : "sysproxy";
          const baseCfg = {
            log: { loglevel: "warning" },
            inbounds: [{ tag: "socks-in", port: store.routing.local_socks_port || 10808, protocol: "socks" }],
            api: { tag: "api", services: ["StatsService"] },
            outbounds: [{
              tag: "proxy",
              protocol: "vless",
              settings: {
                vnext: [{
                  address: node?.host || "jp1.example.net",
                  port: node?.port || 443,
                  users: [{ id: redact ? "***REDACTED***" : "11111111-2222-3333-4444-555555555555" }]
                }]
              }
            }]
          };
          const rawPatch = args?.patch != null ? args.patch : store.routing.config_override_patch;
          const { doc, patchApplied } = applyMockConfigPatch(baseCfg, rawPatch);
          return {
            node_name: node?.name || "-",
            engine: "xray",
            mode,
            redacted: redact,
            patch_applied: patchApplied,
            protected_paths: PROTECTED_CFG_PATHS,
            core_config_json: JSON.stringify(doc, null, 2),
            netd_toml: 'mode = "tun"\n'
          };
        }
        if (cmd === "save_routing" || cmd === "apply_routing") {
          const nextPatch = args?.routing?.config_override_patch;
          if (typeof nextPatch === "string" && nextPatch.trim()) {
            applyMockConfigPatch({ log: { loglevel: "warning" } }, nextPatch);
          }
          store.routing = { ...store.routing, ...(args?.routing || {}) };
          return store;
        }
        return null;
      }
    }
  };
})();
"""


def assert_no_undefined_css_vars():
    css = (UI_DIR / "styles.css").read_text(encoding="utf-8")
    html = (UI_DIR / "index.html").read_text(encoding="utf-8")
    defined = set(re.findall(r"(--[a-z0-9-]+)\s*:", css, re.I))
    used = set(re.findall(r"var\((--[a-z0-9-]+)", css + html, re.I))
    missing = sorted(used - defined)
    assert not missing, f"Undefined CSS variables: {missing}"


def assert_no_visible_en_cjk(page, stage_label):
    leaks = page.evaluate(
        """() => {
          const cjk = /[\\u4e00-\\u9fff]/;
          const exempt = '.node-name, .node-card-name, #home-route-node, #home-route-node-name, #home-route-relay-name, #hero-node-label, #nodes-primary-label, .rg-title, #sub-pills, #sub-strip-label, #home-node-list, #btn-lang-zh, .log-msg, #route-test-result, .user-data';
          const out = [];
          const walk = document.createTreeWalker(document.body, NodeFilter.SHOW_TEXT);
          let node;
          while ((node = walk.nextNode())) {
            const txt = (node.nodeValue || '').trim();
            if (!txt || !cjk.test(txt)) continue;
            const el = node.parentElement;
            if (!el || !el.offsetParent) continue;
            if (el.closest(exempt)) continue;
            out.push(`${el.tagName}#${el.id}.${el.className}: ${txt.slice(0, 60)}`);
          }
          document.querySelectorAll('[title],[placeholder],[aria-label]').forEach((el) => {
            if (!el.offsetParent || el.closest(exempt)) return;
            for (const attr of ['title', 'placeholder', 'aria-label']) {
              const v = el.getAttribute(attr);
              if (v && cjk.test(v)) out.push(`${el.tagName}#${el.id}[${attr}]: ${v.slice(0, 60)}`);
            }
          });
          return out.slice(0, 8);
        }"""
    )
    assert not leaks, f"Visible CJK leaked in EN mode ({stage_label}): {leaks}"


def main():
    check_i18n.run_checks()
    assert_no_undefined_css_vars()
    handler = partial(SimpleHTTPRequestHandler, directory=UI_DIR)
    with ThreadingHTTPServer(("127.0.0.1", 0), handler) as server:
        threading.Thread(target=server.serve_forever, daemon=True).start()
        try:
            run_browser(f"http://127.0.0.1:{server.server_port}/index.html")
        finally:
            server.shutdown()


def run_browser(url):
    with sync_playwright() as p:
        browser = p.chromium.launch(executable_path=os.environ.get("NETD_TEST_CHROMIUM"), headless=True)
        page = browser.new_page(viewport={"width": 1080, "height": 720})
        errors = []
        page.on("pageerror", lambda err: errors.append(f"PAGEERROR: {err}"))
        page.on("console", lambda msg: errors.append(f"CONSOLE_ERR: {msg.text}") if msg.type == "error" else None)
        page.add_init_script(MOCK_INIT_JS)
        page.goto(url)
        page.wait_for_timeout(450)

        # 1. Home: crash notice banner, Braun hero switch, hero node pill, primary node path, dual-trace sparkline, hydrated latencies, no overflow
        assert page.locator("#crash-notice-banner").is_visible(), "Crash notice banner did not render on boot"
        assert "simulated panic" in page.locator("#crash-notice-text").inner_text()
        page.click("#btn-crash-export")
        page.wait_for_timeout(150)
        assert page.locator("#support-bundle-result").is_visible() or "诊断包已导出" in page.locator("#toast-msg").inner_text()
        page.click("#btn-crash-dismiss")
        page.wait_for_timeout(120)
        assert not page.locator("#crash-notice-banner").is_visible(), "Crash notice banner should hide after dismiss"
        assert page.evaluate("window.mockCrashDismissed === true"), "dismiss_crash_notice command was not invoked"

        sw_box = page.locator("#hero-power-switch").bounding_box()
        assert sw_box and sw_box["width"] >= 100, f"Hero switch too small: {sw_box}"
        assert page.locator("#home-route-strip").is_visible()
        assert not page.locator("#home-route-relay").is_visible(), "Direct node should have no relay"
        assert page.locator("#home-route-node-name").inner_text() == "日本 东京 IEPL 01"
        assert page.locator("#home-route-address").inner_text() == "VLESS · jp1.example.net:443"
        assert page.locator("#home-route-latency").inner_text() == "42 ms"
        assert "日本 东京 IEPL 01" in page.locator("#hero-node-pill").inner_text(), "Hero node pill missing active node"
        assert page.locator("#spark-tx-line").count() == 1, "Dual-trace TX sparkline missing"
        assert "42ms" in page.locator("#home-node-list").inner_text(), "Saved latencies not hydrated on Home"
        page.evaluate("document.getElementById('hero-sub').textContent = '连接失败 · ' + 'X'.repeat(240)")
        page.wait_for_timeout(50)
        assert page.locator("#home-route-strip").evaluate(
            "(route) => document.querySelector('.viewport').getBoundingClientRect().bottom - route.getBoundingClientRect().bottom < 30"
        ), "Overview left unused space below the route strip"
        route_box = page.locator("#home-route-strip").bounding_box()
        assert route_box and route_box["x"] + route_box["width"] <= 1080, f"Route strip pushed off-screen: {route_box}"
        assert page.evaluate("document.documentElement.scrollWidth <= window.innerWidth"), "Horizontal overflow detected on Home"

        # Recovery stays visible beside the connection controls at narrow widths.
        page.set_viewport_size({"width": 680, "height": 700})
        page.evaluate("window.mockPhase = 'restoring'")
        page.wait_for_function("document.getElementById('hero-title').textContent === 'TUN 待恢复'")
        page.locator("#hero-fault-title").click()
        assert "待恢复 1 项" in page.locator("#hero-fault-title").inner_text()
        assert "Adapter:" in page.locator("#hero-fault-detail").inner_text()
        assert page.evaluate("document.documentElement.scrollWidth <= window.innerWidth"), "Recovery details overflowed Home"
        page.locator("#hero-fault-maint").click()
        assert page.locator("#btn-recover").is_visible(), "Recovery shortcut did not open Maintenance"
        assert page.locator("#btn-recover").evaluate("(button) => button === document.activeElement")
        page.evaluate("delete window.mockPhase")
        page.locator('.nav-tab[data-page="home"]').click()
        page.wait_for_function("document.getElementById('hero-fault').hidden")
        page.set_viewport_size({"width": 1080, "height": 720})

        page.evaluate("window.mockTrayEvent['netd://takeover-result']({payload:['tun','TUN failed']})")
        assert page.locator("#hero-fault-title").is_visible()
        page.evaluate("window.mockTrayEvent['netd://takeover-result']({payload:['tun',null]})")
        assert not page.locator("#hero-fault").is_visible()
        page.evaluate("window.mockTrayEvent['netd://open-recovery']({})")
        assert page.locator("#btn-recover").is_visible(), "Tray recovery shortcut did not open Maintenance"

        # Stale daemon .srs error is hidden while System Proxy is running normally.
        page.locator('.nav-tab[data-page="home"]').click()
        page.evaluate("""() => {
          window.mockPhase = 'idle';
          window.mockLocalEngine = 'sing-box';
          window.mockSysproxy = { enabled: true, journal_active: true, server: '127.0.0.1:10809' };
          window.mockLastError = 'sing-box rule set unavailable: C:\\\\ProgramData\\\\Netd\\\\sidecars\\\\geosite-cn.srs. Install or update the rule sets before starting TUN.';
        }""")
        page.evaluate("window.NetdApp.pollDiag()")
        page.wait_for_function("document.getElementById('hero-title').textContent === '系统代理已开启'")
        assert page.locator("#hero-fault").evaluate("(el) => el.hidden"), "Stale TUN error should stay hidden in healthy System Proxy mode"

        # In TUN mode, missing .srs rule-set shows localized Chinese hint + Sync rule sets CTA.
        page.evaluate("""() => {
          window.mockPhase = 'Active';
          window.mockLocalEngine = null;
          window.mockSysproxy = null;
        }""")
        page.evaluate("window.NetdApp.pollDiag()")
        page.wait_for_function("document.getElementById('hero-title').textContent === 'TUN 已连接'")
        assert not page.locator("#hero-fault").evaluate("(el) => el.hidden"), "TUN mode should show missing .srs rule-set warning"
        page.locator("#hero-fault-title").click()
        assert "分流规则集尚未同步" in page.locator("#hero-fault-detail").inner_text()
        assert page.locator("#hero-fault-maint").inner_text().strip() == "同步规则库"

        # netd://sync changing active node clears stale exitProbe & speedTest card text.
        page.evaluate("""() => {
          delete window.mockLastError;
          delete window.mockPhase;
          window.NetdApp.state.store = { ...window.NetdApp.state.store, active_id: 'node-hk-1' };
          window.NetdApp.state.exitProbe = { reachable: true, exit_ip: '203.0.113.9', country: 'JP', latency_ms: 38 };
          window.NetdApp.state.speedTest = { ok: true, mbps: 2.7 };
          window.NetdApp.renderHome();
        }""")
        page.wait_for_function("document.getElementById('home-exit-text').textContent.includes('2.7 MB/s')")
        page.evaluate("window.mockTrayEvent['netd://sync']({})")
        page.wait_for_function("document.getElementById('home-exit-text').textContent.includes('未验证真实出口')")
        page.wait_for_function("document.getElementById('hero-fault').hidden")

        # 2. Nodes: clean toolbar (no duplicate switch button), real latency + single-node speed test, card/list toggle
        page.click('.nav-tab[data-page="nodes"]')
        page.wait_for_timeout(200)
        search_box = page.locator("#node-search").bounding_box()
        imp_box = page.locator("#btn-toggle-import").bounding_box()
        assert abs(search_box["y"] - imp_box["y"]) < 10, f"Import button wrapped onto 2nd row: {search_box} vs {imp_box}"
        assert page.locator("#btn-nodes-fastest").count() == 0, "Redundant Test & Switch button should be removed from Nodes toolbar"
        nodes_text = page.locator("#nodes-grid").inner_text()
        assert "jp1.example.net:443" in nodes_text, "Node host:port subtitle missing in Advanced mode"
        assert "需 sing-box" in nodes_text, "Missing sing-box requirement chip for AnyTLS node"

        page.locator("#btn-nodes-ping").click()
        assert "测延迟" in page.locator("#btn-nodes-ping").inner_text()
        page.wait_for_function("document.getElementById('nodes-batch-result').textContent.includes('延迟已更新')")
        assert page.locator("#nodes-primary-label").inner_text() == "日本 东京 IEPL 01"
        hk_lat = page.locator('.node-card[data-id="node-hk-1"] [data-ping]')
        assert hk_lat.inner_text().strip() == "12ms"
        assert "good" in (hk_lat.get_attribute("class") or ""), "Fast latency should be jade/good tier"
        assert page.evaluate("window.mockNodeSwitches || 0") == 0, "Test Latency invoked a node switch"

        # Single-node download speed test without switching active node
        hk_spd = page.locator('.node-card[data-id="node-hk-1"] [data-speedtest="node-hk-1"]')
        hk_spd.click()
        page.wait_for_function("document.querySelector('.node-card[data-id=\"node-hk-1\"] [data-speedtest]')?.textContent?.includes('18.4 MB/s')")
        assert "good" in (hk_spd.get_attribute("class") or ""), "High speed result should be jade/good tier"
        assert page.evaluate("window.mockNodeSwitches || 0") == 0, "Single-node speed test should not switch active node"
        assert page.evaluate("window.mockNodeSpeedTests || 0") == 1, "Single-node speed test should invoke speed_test_node once"

        # Pick Fastest inside Manage dropdown uses measured latencies directly
        page.locator("#nodes-manage-menu > summary").click()
        page.locator("#btn-nodes-pick-fastest").click()
        page.wait_for_function("document.getElementById('nodes-primary-label').textContent === '香港 专线 BGP 02'")
        assert page.evaluate("window.mockNodeSwitches") == 1, "Pick Fastest should switch to the lowest-latency node once"

        # 2-step confirmation guard on Purge Timed-Out inside Manage dropdown
        page.evaluate("window.NetdApp.state.latencies['node-us-1'] = 'timeout'; window.NetdApp.renderNodes();")
        page.locator("#nodes-manage-menu > summary").click()
        page.locator("#btn-nodes-purge-to").click()
        assert "确认清理 1 个" in page.locator("#btn-nodes-purge-to").inner_text(), "Purge Timed-Out must require 2-step confirmation"
        page.locator("#nodes-manage-menu > summary").click()
        page.evaluate("window.NetdApp.state.latencies['node-us-1'] = 148; window.NetdApp.state.confirmPurgeTo = false; window.NetdApp.renderNodes();")

        # Card <-> List view toggle + responsive width check in both modes
        page.locator("#btn-nodes-view-list").click()
        assert "list-view" in (page.locator("#nodes-grid").get_attribute("class") or ""), "List view class not applied"
        page.set_viewport_size({"width": 820, "height": 560})
        assert page.locator("#nodes-grid").evaluate(
            "(grid) => grid.scrollWidth <= grid.clientWidth"
        ), "Node list rows exceeded the minimum window width"
        page.locator("#btn-nodes-view-card").click()
        assert "list-view" not in (page.locator("#nodes-grid").get_attribute("class") or ""), "Card view toggle failed"
        assert page.locator("#nodes-grid").evaluate(
            "(grid) => grid.scrollWidth <= grid.clientWidth"
        ), "Node cards exceeded the minimum window width"
        page.set_viewport_size({"width": 1080, "height": 720})

        # 3. Rules: no standalone H1, labeled custom domain & block_ips inputs, missing-node warning, priority reorder
        page.click('.nav-tab[data-page="rules"]')
        page.wait_for_timeout(200)
        assert page.locator("#page-rules h1").count() == 0, "Unexpected standalone <h1> on Rules page"
        assert page.locator('label[for="input-direct-domains"]').is_visible()
        assert "198.51.100.1/32" in page.locator("#input-block-ips").input_value(), "block_ips input not populated"
        rg_text = page.locator("#route-groups-list").inner_text()
        assert "节点已失效" in rg_text, f"Missing-node warning not shown for deleted node: {rg_text}"
        # Move second route group up and verify order swaps
        page.locator("#route-groups-list .rg-more > summary").nth(1).click()
        page.locator('[data-rgmove="up"][data-rgid="grp-stale"]').click()
        page.wait_for_timeout(150)
        first_rg_title = page.locator("#route-groups-list .rg-title").first.inner_text()
        assert "失效分组" in first_rg_title, f"Route group reorder failed: first title is {first_rg_title}"

        # 4. Activity: 2-line telemetry rows, readable hostnames, pause toggle, Logs tab hides 7-day history
        page.click('.nav-tab[data-page="activity"]')
        page.wait_for_selector(".conn-dest", state="visible", timeout=3000)
        dest_box = page.locator(".conn-dest").first.bounding_box()
        act_box = page.locator(".conn-act-btn").first.bounding_box()
        assert dest_box and dest_box["width"] >= 180, f"Connection hostname squished: {dest_box}"
        assert act_box and act_box["height"] <= 28, f"Connection action button wrapped vertically: {act_box}"
        rule_menu = page.locator(".conn-rule-actions > summary").first
        rule_menu.click()
        focused_rule = page.locator(".conn-rule-actions[open] [data-qrule=proxy]")
        focused_rule.focus()
        page.wait_for_timeout(2200)
        assert focused_rule.evaluate("(button) => document.activeElement === button"), "Background polling stole rule action focus"
        rule_menu.click()
        assert page.locator("#history-bars .hbar-col").count() == 7, "7-day traffic history chart missing bars"
        assert page.locator("#traffic-history-card").is_visible(), "7-day traffic history should be visible on Connections tab"
        assert page.locator("#act-route-breakdown").is_visible(), "Local route breakdown should be visible on Connections tab"
        rb_txt = page.locator("#act-route-breakdown").inner_text()
        assert "代理 2" in rb_txt and "直连 1" in rb_txt, f"Unexpected route breakdown text: {rb_txt}"
        page.click("#btn-pause-act")
        page.wait_for_timeout(100)
        assert "active" in (page.locator("#btn-pause-act").get_attribute("class") or ""), "Pause button did not activate"
        page.click("#btn-pause-act")
        page.click("#tab-logs")
        page.wait_for_timeout(200)
        assert not page.locator("#traffic-history-card").is_visible(), "7-day traffic history should hide on Logs tab"
        assert page.locator("#activity-list .log-lvl").count() >= 2, "Log level badges missing"

        page.evaluate("window.mockAccessLog = true")
        page.click("#tab-conns")
        page.wait_for_function("document.getElementById('stat-active-label').textContent === '访问记录'")
        assert page.locator("#stat-active").inner_text() == "1"
        assert not page.locator("#stat-ratio-card").is_visible()
        page.evaluate("window.mockAccessLog = false")
        page.click("#tab-logs")
        page.click("#tab-conns")
        page.wait_for_function("document.getElementById('stat-active-label').textContent === '活跃会话'")
        assert page.locator("#stat-active").inner_text() == "2"
        assert page.locator("#stat-ratio-card").is_visible()

        # Batch 3 Activity: route filter, sort selector, batch selection bar, and one-click rule trace
        page.click('[data-ar="direct"]')
        page.wait_for_timeout(120)
        assert "cn.example.cn" in page.locator("#page-activity").inner_text(), "Direct route filter should show cn.example.cn"
        page.click('[data-ar="all"]')
        page.wait_for_timeout(120)

        assert page.locator("#act-sort").input_value() == "recent"
        page.select_option("#act-sort", "traffic")
        page.wait_for_timeout(120)
        assert page.locator("#act-sort").input_value() == "traffic"
        page.select_option("#act-sort", "host")
        page.wait_for_timeout(120)
        assert page.locator("#act-sort").input_value() == "host"
        page.select_option("#act-sort", "recent")
        page.wait_for_timeout(100)

        page.locator(".conn-select-cb").first.check()
        page.wait_for_timeout(100)
        assert page.locator("#conn-batch-bar").is_visible(), "Batch action bar should show when connection is selected"
        page.click("#btn-batch-proxy")
        page.wait_for_timeout(150)
        assert not page.locator("#conn-batch-bar").is_visible(), "Batch action bar should hide after batch rule action"

        page.locator("[data-trace-host]").first.click()
        page.wait_for_timeout(200)
        assert page.locator("#page-rules").is_visible(), "Trace action should jump to Rules page"
        assert len(page.locator("#input-route-test").input_value().strip()) > 0
        assert len(page.locator("#input-route-test-app").input_value().strip()) > 0
        assert page.locator("#route-test-result .rt-trace .rt-step.matched").count() >= 1
        assert page.locator("#route-test-result .rt-trace .rt-step.shadowed").count() >= 1

        # Batch 3 Rules: manual URL + process/app route test
        page.fill("#input-route-test", "https://api.openai.com:8443/v1")
        page.fill("#input-route-test-app", "chrome.exe")
        page.click("#btn-route-test")
        page.wait_for_timeout(180)
        assert page.locator("#route-test-result .rt-trace .rt-step.matched").count() >= 1

        # 5. Settings: styled DNS input, Dev command preview, MCP approval, Maintenance support bundle & version badge, search, themes & EN/ZH i18n
        page.click('.nav-tab[data-page="settings"]')
        page.wait_for_timeout(200)
        dns_radius = page.locator("#dns-custom-input").evaluate("el => parseFloat(getComputedStyle(el).borderRadius)")
        assert dns_radius >= 8.0, f"#dns-custom-input missing Swiss border-radius: {dns_radius}"
        page.set_viewport_size({"width": 820, "height": 560})
        assert page.locator("#btn-dns-custom-apply").evaluate(
            "(button) => button.getBoundingClientRect().right <= document.querySelector('.viewport').getBoundingClientRect().right"
        ), "Custom DNS apply button clipped at minimum window width"
        page.set_viewport_size({"width": 1080, "height": 720})

        page.click('#settings-tabs [data-stab="devsync"]')
        page.wait_for_timeout(150)
        assert "127.0.0.1:10809" in page.locator("#dev-cmd-preview").inner_text(), "Dev command preview missing proxy address"

        # Batch 3 MCP policy switcher, pending approval card & audit log
        page.click('#card-mcp [data-mcp-pol="ask"]')
        page.wait_for_timeout(150)
        assert "apr-demo0001" in page.locator("#card-mcp").inner_text(), "Expected pending MCP ticket apr-demo0001"
        page.click('[data-mcp-approve="apr-demo0001"]')
        page.wait_for_timeout(150)
        assert page.locator("[data-mcp-approve]").count() == 0, "Pending MCP approve buttons should clear after approval"
        assert "UI_APPROVED" in page.locator("#mcp-audit-list").inner_text(), "Expected UI_APPROVED in MCP audit log"

        page.click('#settings-tabs [data-stab="maint"]')
        page.wait_for_timeout(200)
        badges_text = page.locator("#env-badges").inner_text()
        assert "服务：运行中" in badges_text and "配置：缺失" not in badges_text, f"Unexpected env badges: {badges_text}"
        assert "v1.9.6" in page.locator("#maint-version-badge").inner_text(), "Maintenance version badge missing v1.9.6"

        page.click("#btn-check-upd")
        page.wait_for_timeout(150)
        assert page.locator("#upd-banner").is_visible(), "Update banner did not appear"
        assert page.locator("#upd-notes").is_visible(), "Collapsible update notes should be visible"
        page.locator("#upd-notes summary").click()
        page.wait_for_timeout(80)
        assert "DPAPI secret protection" in page.locator("#upd-notes-body").inner_text(), "Update notes body missing expected highlights"

        # Batch 2 Maintenance: Network Rescue Kit, Update Channel (prerelease) & progress bar
        page.click("#btn-network-rescue")
        page.wait_for_timeout(150)
        assert page.locator("#rescue-results .health-item").count() >= 2, "Rescue results did not render"
        assert "WinINet" in page.locator("#rescue-results").inner_text()

        page.click('#upd-channel-seg [data-uchan="prerelease"]')
        page.wait_for_timeout(200)
        assert page.locator("#upd-prerelease-pill").is_visible(), "Prerelease pill did not appear after switching channel"
        assert "1.10.0-rc.1" in page.locator("#upd-title").inner_text()
        page.evaluate("window.mockTrayEvent['netd://update-progress']({payload:{stage:'downloading',downloaded_bytes:8388608,total_bytes:20971520,percent:40}})")
        page.wait_for_timeout(100)
        assert page.locator("#upd-progress-wrap").is_visible(), "Update progress bar did not appear"
        assert "40%" in page.locator("#upd-progress-text").inner_text(), "Update progress text missing 40%"
        page.click('#upd-channel-seg [data-uchan="stable"]')
        page.wait_for_timeout(150)

        # Batch 3 Geodata live progress bar & done auto-hide
        page.evaluate("window.mockTrayEvent['netd://geodata-progress']({payload:{stage:'downloading',file:'geoip.dat',downloaded_bytes:4194304,total_bytes:10485760,percent:40}})")
        page.wait_for_timeout(100)
        assert page.locator("#geo-progress-wrap").is_visible(), "Geodata progress bar did not appear"
        assert "40%" in page.locator("#geo-progress-text").inner_text(), "Geodata progress text missing 40%"
        page.evaluate("window.mockTrayEvent['netd://geodata-progress']({payload:{stage:'done',file:'geosite.dat',percent:100}})")
        page.wait_for_timeout(100)
        assert not page.locator("#geo-progress-wrap").is_visible(), "Geodata progress bar did not hide on done"

        # Batch 3 Support bundle export card
        page.click("#btn-support")
        page.wait_for_timeout(150)
        assert page.locator("#support-bundle-result").is_visible(), "Support bundle result card did not appear"
        assert "netd-support-bundle.json" in page.locator("#support-bundle-result").inner_text()
        assert page.locator("#btn-support-copy").is_visible()
        assert page.locator("#btn-support-open").is_visible()

        # Tray open-rescue switches from Home back to Settings -> Maintenance
        page.click('.nav-tab[data-page="home"]')
        page.wait_for_timeout(80)
        page.evaluate("window.mockTrayEvent['netd://open-rescue']({})")
        page.wait_for_timeout(150)
        assert page.locator("#btn-update-geodata").is_visible(), "netd://open-rescue did not navigate to Settings Maintenance tab"

        page.click('#settings-tabs [data-stab="general"]')
        page.wait_for_timeout(120)

        # Batch 2 OOBE 2-step Setup Wizard (ZH step walkthrough)
        page.click("#btn-open-oobe")
        page.wait_for_timeout(120)
        assert page.locator("#oobe-modal").is_visible(), "OOBE wizard did not open"
        assert "6 个节点" in page.locator("#oobe-node-summary").inner_text()
        page.click("#btn-oobe-next")
        page.wait_for_timeout(80)
        assert page.locator("#btn-oobe-finish").is_visible()
        page.locator("#oobe-diag-details summary").click()
        page.wait_for_timeout(80)
        page.click("#btn-oobe-check")
        page.wait_for_timeout(150)
        assert "System Clock Skew" in page.locator("#oobe-health-list").inner_text()
        page.keyboard.press("Escape")
        page.wait_for_timeout(120)
        assert not page.locator("#oobe-modal").is_visible(), "Escape did not close OOBE modal"

        # Batch 3 Settings live cross-tab search & clear
        page.fill("#settings-search", "WebDAV")
        page.wait_for_timeout(150)
        assert page.locator("#wd-url").is_visible(), "Settings search for WebDAV should reveal #wd-url across tabs"
        assert page.locator("#wd-passphrase").is_visible(), "Settings search for WebDAV should reveal #wd-passphrase on Windows"
        assert not page.locator("#sw-autostart").is_visible(), "Settings search for WebDAV should hide general settings"
        page.click("#btn-settings-search-clear")
        page.wait_for_timeout(150)
        assert page.locator("#sw-autostart").is_visible(), "Clearing settings search should restore general settings"

        # Batch 3 Theme switching (light / system / dark)
        page.click("#btn-theme-light")
        page.wait_for_timeout(120)
        assert page.evaluate("document.documentElement.getAttribute('data-theme')") == "light"
        page.click("#btn-theme-system")
        page.wait_for_timeout(120)
        assert page.evaluate("document.documentElement.getAttribute('data-theme')") in ("light", "dark")
        page.click("#btn-theme-dark")
        page.wait_for_timeout(150)
        assert page.evaluate("document.documentElement.getAttribute('data-theme')") == "dark"
        assert page.evaluate("Array.isArray(window.mockSyncedThemes) && window.mockSyncedThemes.includes(false) && window.mockSyncedThemes.includes(true)"), f"Expected sync_window_theme calls for both light and dark, got: {page.evaluate('window.mockSyncedThemes')}"

        page.click("#btn-lang-en")
        page.wait_for_timeout(150)
        assert page.locator('.nav-tab[data-page="home"]').inner_text().strip() == "Overview"
        assert "en-US" in (page.evaluate("window.mockSetLanguages") or []), "set_language('en-US') was not invoked"
        assert_no_visible_en_cjk(page, "settings-general")

        # Deep-link confirmation modal in EN (zero CJK check)
        page.evaluate("window.mockTrayEvent['netd://deep-link']({payload:{scheme:'netd',input:'https://example.com/sub?token=abc',is_url:true,name:'Example Sub'}})")
        page.wait_for_timeout(120)
        assert page.locator("#deeplink-modal").is_visible(), "Deep-link modal did not open in EN"
        assert "https://example.com/sub?token=abc" in (page.locator("#deeplink-url").text_content() or "")
        assert_no_visible_en_cjk(page, "deeplink-modal-en")
        page.click("#btn-deeplink-cancel")
        page.wait_for_timeout(100)
        assert not page.locator("#deeplink-modal").is_visible(), "Cancel did not close deep-link modal"
        page.click("#btn-open-oobe")
        page.wait_for_timeout(120)
        assert_no_visible_en_cjk(page, "oobe-step1")
        page.click("#btn-oobe-next")
        page.wait_for_timeout(80)
        assert_no_visible_en_cjk(page, "oobe-step2")
        page.keyboard.press("Escape")
        page.wait_for_timeout(120)
        page.click('#settings-tabs [data-stab="devsync"]')
        page.wait_for_timeout(120)
        assert_no_visible_en_cjk(page, "settings-devsync")
        page.click('#settings-tabs [data-stab="maint"]')
        page.wait_for_timeout(120)
        assert_no_visible_en_cjk(page, "settings-maint")

        page.click('.nav-tab[data-page="rules"]')
        page.wait_for_timeout(150)
        assert "Missing Node" in page.locator("#route-groups-list").inner_text(), "EN translation missing on Rules route groups"
        assert_no_visible_en_cjk(page, "rules")

        page.click('.nav-tab[data-page="activity"]')
        page.wait_for_timeout(150)
        assert_no_visible_en_cjk(page, "activity")

        # Batch 1 EN checks on Home (.qnode-row a11y + post-click probe/speed text)
        page.click('.nav-tab[data-page="home"]')
        page.wait_for_timeout(150)
        assert_no_visible_en_cjk(page, "home")
        qrow = page.locator(".qnode-row").first
        if qrow.count() > 0:
            assert qrow.get_attribute("role") == "button"
            assert qrow.get_attribute("tabindex") == "0"
        page.click("#btn-probe-exit")
        page.wait_for_timeout(150)
        assert page.locator("#btn-probe-exit").inner_text().strip() == "Check Exit"
        page.click("#btn-speed-test")
        page.wait_for_timeout(150)
        assert page.locator("#btn-speed-test").inner_text().strip() == "10MB Speed"

        # Batch 1 EN & ARIA checks on Nodes modals and Command Palette
        page.locator("#home-route-node").click()
        page.wait_for_timeout(150)
        assert page.locator("#page-nodes").is_visible()
        assert_no_visible_en_cjk(page, "nodes")
        assert page.locator("#node-modal").get_attribute("role") == "dialog"
        assert page.locator("#node-modal").get_attribute("aria-modal") == "true"
        assert page.locator("#sub-modal").get_attribute("role") == "dialog"
        assert page.locator("#sub-modal").get_attribute("aria-modal") == "true"
        assert page.locator("#cmd-modal").get_attribute("role") == "dialog"
        assert page.locator("#cmd-modal").get_attribute("aria-modal") == "true"
        assert page.locator("#oobe-modal").get_attribute("role") == "dialog"
        assert page.locator("#oobe-modal").get_attribute("aria-modal") == "true"

        page.click("details.nodes-manage summary")
        page.wait_for_timeout(100)
        page.click("#btn-add-node")
        page.wait_for_timeout(150)
        assert page.locator("#node-modal").is_visible()
        node_modal_text = page.locator("#node-modal").inner_text()
        assert "节点名称" not in node_modal_text and "协议类型" not in node_modal_text, f"Unlocalized #node-modal: {node_modal_text}"
        page.keyboard.press("Escape")
        page.wait_for_timeout(150)

        if not page.locator("#btn-manage-subs").is_visible():
            page.click("details.nodes-manage summary")
            page.wait_for_timeout(100)
        page.click("#btn-manage-subs")
        page.wait_for_timeout(150)
        assert page.locator("#sub-modal").is_visible()
        sub_modal_text = page.locator("#sub-modal").inner_text()
        assert "暂无已保存" not in sub_modal_text, f"Unlocalized #sub-modal: {sub_modal_text}"
        page.keyboard.press("Escape")
        page.wait_for_timeout(150)

        page.click('.nav-tab[data-page="settings"]')
        page.click('#settings-tabs [data-stab="general"]')
        page.click("#btn-lang-zh")
        page.wait_for_timeout(150)
        assert page.locator('.nav-tab[data-page="home"]').inner_text().strip() == "总览"

        # Batch 1 LAN auth auto-password, port labels & custom local ports on Settings -> General -> Advanced
        page.click('#settings-tabs [data-stab="general"]')
        page.locator("details.advanced-settings summary").click()
        page.wait_for_timeout(150)
        assert page.locator("#sw-proto-netd").get_attribute("aria-checked") == "true", "#sw-proto-netd should start registered"
        assert page.locator("#sw-proto-clash").get_attribute("aria-checked") == "false", "#sw-proto-clash should start unregistered"
        page.click("#sw-proto-clash")
        page.wait_for_timeout(120)
        assert page.locator("#sw-proto-clash").get_attribute("aria-checked") == "true", "#sw-proto-clash did not toggle to registered"
        assert page.evaluate("Boolean(window.mockProtocolStatus && window.mockProtocolStatus.clash_registered)"), "mockProtocolStatus.clash_registered not updated"
        page.click("#sw-allow-lan")
        page.wait_for_timeout(150)
        assert page.locator("#lan-auth-row").is_visible()
        lan_pass = page.locator("#lan-auth-pass").input_value().strip()
        assert len(lan_pass) >= 8, f"Expected auto-generated LAN auth password, got: {lan_pass!r}"
        lan_desc = page.locator("#lan-share-desc").inner_text()
        assert ":10818" in lan_desc and ":10819" in lan_desc, f"Expected :10818 and :10819 in {lan_desc!r}"

        # ZH deep-link modal check + cancel leaves subscriptions untouched
        sub_count_before = page.locator("#sub-select option").count()
        page.evaluate("window.mockTrayEvent['netd://deep-link']({payload:{scheme:'netd',input:'https://example.com/zh-sub',is_url:true,name:'ZH Sub'}})")
        page.wait_for_timeout(120)
        assert page.locator("#deeplink-modal").is_visible(), "Deep-link modal did not open in ZH"
        dl_text = page.locator("#deeplink-modal").inner_text()
        assert "netd://" in dl_text and "https://example.com/zh-sub" in dl_text, f"Unexpected ZH deep-link modal text: {dl_text}"
        page.click("#btn-deeplink-cancel")
        page.wait_for_timeout(100)
        assert not page.locator("#deeplink-modal").is_visible(), "Cancel did not close ZH deep-link modal"
        assert page.locator("#sub-select option").count() == sub_count_before, "Cancelling deep-link modal should not add subscriptions"

        page.fill("#input-socks-port", "10828")
        page.fill("#input-http-port", "10829")
        page.click("#btn-ports-apply")
        page.wait_for_timeout(180)
        assert page.locator("#input-sysproxy").input_value().strip() == "127.0.0.1:10829", "Custom HTTP port did not update #input-sysproxy"
        lan_desc_custom = page.locator("#lan-share-desc").inner_text()
        assert ":10838" in lan_desc_custom and ":10839" in lan_desc_custom, f"Custom LAN auth ports missing in {lan_desc_custom!r}"
        page.click('#settings-tabs [data-stab="devsync"]')
        page.wait_for_timeout(120)
        dev_preview_custom = page.locator("#dev-cmd-preview").inner_text()
        assert "127.0.0.1:10829" in dev_preview_custom and "127.0.0.1:10828" in dev_preview_custom, f"Custom ports missing in dev preview: {dev_preview_custom!r}"
        page.click('.nav-tab[data-page="home"]')
        page.wait_for_timeout(120)
        port_title = page.locator('#home-takeover-seg [data-take="port"]').get_attribute("title") or ""
        assert ":10828" in port_title and ":10829" in port_title, f"Custom ports missing from Home port button title: {port_title!r}"

        # 6. Keyboard shortcuts (Ctrl+F, Ctrl+K toggle & ArrowDown, ? shortcuts modal & Escape)
        page.click('.nav-tab[data-page="activity"]')
        page.wait_for_timeout(120)
        page.keyboard.press("Control+f")
        page.wait_for_timeout(80)
        assert page.evaluate("document.activeElement?.id") == "act-search", "Ctrl+F should focus #act-search on Activity"

        page.click('.nav-tab[data-page="settings"]')
        page.wait_for_timeout(120)
        page.keyboard.press("Control+f")
        page.wait_for_timeout(80)
        assert page.evaluate("document.activeElement?.id") == "settings-search", "Ctrl+F should focus #settings-search on Settings"
        page.evaluate("document.activeElement?.blur?.()")

        page.keyboard.press("Control+k")
        page.wait_for_timeout(150)
        assert not page.locator("#cmd-backdrop").evaluate("el => el.classList.contains('hidden')"), "Command palette did not open"
        assert page.locator("#cmd-list .cmd-item.selected").count() == 1, "Command palette initial selection missing"
        first_sel = page.locator("#cmd-list .cmd-item.selected").inner_text()
        page.keyboard.press("ArrowDown")
        page.wait_for_timeout(80)
        second_sel = page.locator("#cmd-list .cmd-item.selected").inner_text()
        assert first_sel != second_sel, "ArrowDown did not advance Command Palette selection"
        page.keyboard.press("Control+k")
        page.wait_for_timeout(120)
        assert page.locator("#cmd-backdrop").evaluate("el => el.classList.contains('hidden')"), "Ctrl+K did not toggle Command palette closed"

        page.click('.nav-tab[data-page="home"]')
        page.wait_for_timeout(120)
        page.keyboard.press("Shift+Slash")
        page.wait_for_timeout(150)
        assert page.locator("#shortcuts-modal").is_visible(), "? shortcut should open #shortcuts-modal"
        page.keyboard.press("Escape")
        page.wait_for_timeout(120)
        assert not page.locator("#shortcuts-modal").is_visible(), "Escape should close #shortcuts-modal"

        chained = browser.new_page(viewport={"width": 550, "height": 720})
        chained.add_init_script(MOCK_INIT_JS.replace(
            'id: "node-jp-1", name:',
            'id: "node-jp-1", dialer_proxy_id: "node-hk-1", name:',
        ))
        chained.goto(url)
        relay = chained.locator("#home-route-relay")
        relay.wait_for()
        assert "香港 专线 BGP 02" in relay.inner_text()
        assert chained.evaluate("document.getElementById('home-route-strip').scrollWidth <= document.getElementById('home-route-strip').clientWidth")
        chained.locator("#home-route-node").click()
        assert chained.locator("#page-nodes").is_visible()
        chained.locator('.nav-tab[data-page="home"]').click()
        chained.locator("#home-route-groups").click()
        assert chained.locator("#page-rules").is_visible()

        sub_alert_page = browser.new_page(viewport={"width": 1080, "height": 720})
        sub_alert_page.on("pageerror", lambda e: errors.append(f"sub-alert pageerror: {e}"))
        sub_alert_page.add_init_script(MOCK_INIT_JS.replace(
            "download: 142000000000",
            "download: 500000000000",
        ))
        sub_alert_page.goto(url)
        sub_alert_page.locator("#sub-alert-banner").wait_for()
        assert "主力专线订阅" in sub_alert_page.locator("#sub-alert-text").inner_text()
        sub_alert_page.click("#btn-sub-alert-dismiss")
        sub_alert_page.wait_for_timeout(100)
        assert not sub_alert_page.locator("#sub-alert-banner").is_visible(), "Subscription alert banner did not dismiss"

        # Batch 3 Windows High-Frequency Features: Global MCP Banner, Failover Policy Groups, Native Notifications, Connection Detail Drawer
        b3 = browser.new_page(viewport={"width": 1080, "height": 720})
        b3.on("pageerror", lambda e: errors.append(f"batch3 pageerror: {e}"))
        b3.on("console", lambda m: errors.append(f"batch3 console error: {m.text}") if m.type == "error" else None)
        b3.add_init_script(MOCK_INIT_JS)
        b3.goto(url)
        b3.locator("#mcp-approval-banner").wait_for()
        assert b3.locator("#btn-top-mcp").is_visible(), "Header #btn-top-mcp badge missing on pending approval"
        assert "1" in b3.locator("#mcp-banner-count").inner_text()
        assert "netd_set_mode" in b3.locator("#mcp-banner-summary").inner_text()
        assert "s" in b3.locator("#mcp-banner-ttl").inner_text()

        # Windows native notifications toggle + test button
        b3.click('.nav-tab[data-page="settings"]')
        b3.wait_for_timeout(150)
        assert b3.locator("#sw-desktop-notify").is_visible(), "#sw-desktop-notify should be visible on Windows"
        assert b3.locator("#btn-test-notify").is_visible(), "#btn-test-notify should be visible on Windows"
        b3.click("#btn-test-notify")
        b3.wait_for_timeout(100)
        assert b3.evaluate("window.mockTestNotifyCount === 1"), "Clicking #btn-test-notify did not invoke send_test_notification"

        # Rules: Fallback group + candidate picker + node filter + probe URL + tolerance
        b3.click('.nav-tab[data-page="rules"]')
        b3.wait_for_timeout(180)
        assert b3.locator('[data-rgaction="grp-media"]').input_value() == "fallback"
        media_text = b3.locator('#route-groups-list').inner_text()
        assert "香港 专线 BGP 02" in media_text, f"Resolved fallback node missing in #route-groups-list: {media_text}"
        b3.click('[data-rgcand-toggle="grp-media"]')
        b3.wait_for_timeout(100)
        assert b3.locator('.rg-cand-picker .rg-cand-chip.active').count() == 2, "Candidate picker did not highlight selected nodes"
        b3.click('[data-rgedit="grp-media"]')
        b3.wait_for_timeout(100)
        assert "(?i)HK|TW" in b3.locator('[data-rgfilter]').input_value()
        assert "youtube.com/generate_204" in b3.locator('[data-rgprobeurl]').input_value()
        assert b3.locator('[data-rgtol]').input_value() == "40"

        # Block 2: Dev & overlay coexistence scan + one-click preset toggle syncing bypass_cidrs
        b3.click("#btn-scan-dev-env")
        b3.wait_for_timeout(150)
        wsl_pill = b3.locator('#dev-coexist-pills [data-coexist="wsl2"]')
        assert wsl_pill.is_visible() and "已检测到" in wsl_pill.inner_text(), f"WSL2 detected pill missing: {wsl_pill.inner_text()}"
        assert "mirrored" in b3.locator("#dev-coexist-notes").inner_text(), "WSL2 mirrored note missing"
        wsl_pill.click()
        b3.wait_for_timeout(150)
        assert "172.16.0.0/12" in b3.locator("#input-bypass-cidrs").input_value(), "Applying WSL2 preset did not sync bypass CIDRs input"
        assert "active" in (wsl_pill.get_attribute("class") or ""), "WSL2 preset pill did not activate"
        wsl_pill.click()
        b3.wait_for_timeout(150)
        assert "172.16.0.0/12" not in b3.locator("#input-bypass-cidrs").input_value(), "Disabling WSL2 preset did not clean bypass CIDRs input"

        # Connection Detail Drawer (metadata, chains, embedded trace, Escape close) + EN zero-CJK verification
        b3.click('.nav-tab[data-page="settings"]')
        b3.click("#btn-lang-en")
        b3.wait_for_timeout(150)
        assert_no_visible_en_cjk(b3, "batch3-settings-mcp-banner")

        b3.click('.nav-tab[data-page="rules"]')
        b3.wait_for_timeout(150)
        assert "WSL2 Coexistence" in b3.locator("#dev-coexist-pills").inner_text()
        assert_no_visible_en_cjk(b3, "batch3-rules-fallback")

        b3.click('.nav-tab[data-page="activity"]')
        b3.wait_for_timeout(200)
        b3.locator('.conn-row[data-conn-id="1"] .conn-main').click()
        b3.locator("#conn-drawer").wait_for()
        drawer_txt = b3.locator("#conn-drawer").inner_text()
        assert "api.openai.com" in drawer_txt
        assert "127.0.0.1:53120" in drawer_txt
        assert "Mixed" in drawer_txt
        assert "chrome.exe" in drawer_txt
        assert b3.locator("#conn-drawer-chains .conn-chain-pill.exit").is_visible()
        assert b3.locator("#conn-drawer-trace .rt-trace .rt-step.matched").count() >= 1
        assert b3.locator("#btn-cd-bypass-app").is_visible()
        assert_no_visible_en_cjk(b3, "batch3-conn-drawer-en")
        b3.keyboard.press("Escape")
        b3.wait_for_timeout(150)
        assert not b3.locator("#conn-drawer").is_visible(), "Escape did not close Connection Detail Drawer"

        # MCP banner approve clears initial ticket, then real-time netd://mcp-pending brings banner & badge back
        assert b3.locator("#mcp-approval-banner").is_visible()
        b3.click("#btn-mcp-banner-approve")
        b3.wait_for_timeout(150)
        assert not b3.locator("#mcp-approval-banner").is_visible(), "Approving via global banner did not hide banner"
        assert not b3.locator("#btn-top-mcp").is_visible(), "Approving via global banner did not hide top MCP badge"
        b3.evaluate("window.mockTrayEvent['netd://mcp-pending']({payload:[{id:'apr-live01',tool:'netd_set_mode',summary:'live pending check',expires_at_secs:9999999999}]})")
        b3.wait_for_timeout(100)
        assert b3.locator("#mcp-approval-banner").is_visible()
        assert "live pending check" in b3.locator("#mcp-banner-summary").inner_text()
        b3.click("#btn-top-mcp")
        b3.wait_for_timeout(150)
        assert b3.locator("#card-mcp").is_visible(), "Clicking #btn-top-mcp did not navigate to #card-mcp"

        # Block 2: Local Xray System Proxy banner, Reset All Connections label/action, and zero EN CJK leak
        b3.click('.nav-tab[data-page="activity"]')
        b3.evaluate("window.mockPhase = 'Idle'; window.mockLocalEngine = 'xray'; window.mockAccessLog = true;")
        b3.evaluate("window.NetdApp.pollDiag().then(() => window.NetdApp.pollActivity())")
        b3.wait_for_function("document.getElementById('btn-kill-all-conns')?.textContent === 'Reset All Connections'")
        assert "Xray" in b3.locator("#act-tun-hint-title").inner_text()
        assert b3.locator("#act-tun-hint").is_visible()
        b3.click("#btn-kill-all-conns")
        b3.wait_for_timeout(150)
        assert b3.evaluate("window.mockKillCalls === 1"), "Reset All Connections did not invoke kill_connections"
        assert "Reset local xray core" in b3.locator("#toast-msg").inner_text()
        assert_no_visible_en_cjk(b3, "batch3-local-xray-en")

        b3.click('.nav-tab[data-page="settings"]')
        b3.click('#settings-tabs [data-stab="general"]')
        b3.click("#btn-lang-zh")
        b3.click('.nav-tab[data-page="activity"]')
        b3.wait_for_function("document.getElementById('btn-kill-all-conns')?.textContent === '重置全部连接'")
        assert "Xray" in b3.locator("#act-tun-hint-title").inner_text()

        # Block 3: Default Simple Mode -> 2-step OOBE -> Advanced Mode -> Config Preview/Patch -> Revert to Simple Mode
        simple_page = browser.new_page(viewport={"width": 1080, "height": 720})
        simple_page.on("pageerror", lambda e: errors.append(f"simple pageerror: {e}"))
        simple_page.on("console", lambda m: errors.append(f"simple console error: {m.text}") if m.type == "error" else None)
        simple_page.add_init_script("window.mockSimpleMode = true;\n" + MOCK_INIT_JS)
        simple_page.goto(url)
        simple_page.wait_for_timeout(350)

        assert simple_page.evaluate("document.documentElement.getAttribute('data-ui-mode')") == "simple", "Expected default data-ui-mode=simple"
        assert not simple_page.locator('.nav-tab[data-page="rules"]').is_visible(), "Rules tab should be hidden in Simple Mode"
        assert not simple_page.locator('.nav-tab[data-page="activity"]').is_visible(), "Connections tab should be hidden in Simple Mode"
        assert not simple_page.locator("#btn-cmd-open").is_visible(), "Command palette pill should be hidden in Simple Mode"
        assert not simple_page.locator('#home-takeover-seg [data-take="port"]').is_visible(), "Local port mode should be hidden in Simple Mode"
        assert not simple_page.locator('#home-rmode-seg [data-rmode="direct"]').is_visible(), "Direct routing mode should be hidden in Simple Mode"
        assert not simple_page.locator("#home-row-dns").is_visible(), "Home DNS guard switch should be hidden in Simple Mode"
        assert not simple_page.locator("#home-row-lock").is_visible(), "Home kill-switch should be hidden in Simple Mode"
        assert not simple_page.locator("#home-strategy-seg").is_visible(), "Home strategy selector should be hidden in Simple Mode"
        assert not simple_page.locator("#home-route-strip").is_visible(), "Home route strip should be hidden in Simple Mode"
        assert simple_page.locator("#btn-home-quick-import").is_visible(), "#btn-home-quick-import missing in Simple Mode"
        assert simple_page.locator("#btn-home-open-adv").is_visible(), "#btn-home-open-adv missing in Simple Mode"

        simple_page.click("#btn-home-quick-import")
        simple_page.wait_for_timeout(120)
        assert simple_page.locator("#page-nodes").is_visible(), "#btn-home-quick-import did not switch to Nodes"
        assert simple_page.locator("#import-drawer").is_visible(), "#btn-home-quick-import did not open #import-drawer"
        simple_page.click("#btn-toggle-import")
        simple_page.wait_for_timeout(80)

        simple_page.click('.nav-tab[data-page="settings"]')
        simple_page.wait_for_timeout(120)
        assert not simple_page.locator('#settings-tabs [data-stab="devsync"]').is_visible(), "Dev & Sync tab should be hidden in Simple Mode"
        assert not simple_page.locator("details.advanced-settings").is_visible(), "Advanced settings card should be hidden in Simple Mode"
        assert not simple_page.locator("#sw-fake-ip").is_visible(), "FakeIP toggle should be hidden in Simple Mode"
        assert not simple_page.locator("#dns-custom-input").is_visible(), "Custom DNS input should be hidden in Simple Mode"
        assert simple_page.locator("#sw-ui-advanced").is_visible(), "#sw-ui-advanced should be visible in Settings"
        assert simple_page.locator("#sw-ui-advanced").get_attribute("aria-checked") == "false"

        simple_page.fill("#settings-search", "WebDAV")
        simple_page.wait_for_timeout(120)
        assert simple_page.locator("#settings-search-empty").is_visible(), "Searching WebDAV in Simple Mode should show #settings-search-empty"
        assert not simple_page.locator("#wd-url").is_visible(), "#wd-url must not leak into Simple Mode search"
        simple_page.click("#btn-settings-search-clear")
        simple_page.wait_for_timeout(100)

        simple_page.click("#btn-open-oobe")
        simple_page.wait_for_timeout(120)
        assert simple_page.locator("#oobe-steps [data-oobe-step]").count() == 2, "OOBE should have exactly 2 steps"
        simple_page.click("#btn-oobe-next")
        simple_page.wait_for_timeout(100)
        assert not simple_page.locator('[data-oobe-take="port"]').is_visible(), "OOBE port takeover option should be hidden in Simple Mode"
        assert simple_page.locator("#btn-oobe-finish").is_visible(), "#btn-oobe-finish missing on OOBE Step 2"
        simple_page.keyboard.press("Escape")
        simple_page.wait_for_timeout(100)

        simple_page.click("#btn-lang-en")
        simple_page.wait_for_timeout(120)
        assert_no_visible_en_cjk(simple_page, "simple-settings-en")
        simple_page.click("#btn-open-oobe")
        simple_page.wait_for_timeout(100)
        assert_no_visible_en_cjk(simple_page, "simple-oobe-step1-en")
        simple_page.click("#btn-oobe-next")
        simple_page.wait_for_timeout(80)
        assert_no_visible_en_cjk(simple_page, "simple-oobe-step2-en")
        simple_page.keyboard.press("Escape")
        simple_page.wait_for_timeout(100)
        simple_page.click('.nav-tab[data-page="home"]')
        simple_page.wait_for_timeout(120)
        assert_no_visible_en_cjk(simple_page, "simple-home-en")

        simple_page.click("#btn-ui-mode")
        simple_page.wait_for_timeout(150)
        assert simple_page.evaluate("document.documentElement.getAttribute('data-ui-mode')") == "advanced", "Failed to toggle to Advanced Mode"
        assert simple_page.locator('.nav-tab[data-page="rules"]').is_visible(), "Rules tab did not appear in Advanced Mode"
        simple_page.click('.nav-tab[data-page="settings"]')
        simple_page.wait_for_timeout(100)
        assert simple_page.locator('#settings-tabs [data-stab="devsync"]').is_visible(), "Dev & Sync tab did not appear in Advanced Mode"
        simple_page.click('#settings-tabs [data-stab="devsync"]')
        simple_page.wait_for_function("(document.getElementById('cfg-preview-code')?.textContent || '').includes('***REDACTED***')")
        assert "/inbounds" in simple_page.locator("#cfg-preview-meta").inner_text()

        simple_page.click("#btn-cfg-redact")
        simple_page.wait_for_function("(document.getElementById('cfg-preview-code')?.textContent || '').includes('11111111-2222-3333-4444-555555555555')")
        simple_page.click("#btn-cfg-redact")
        simple_page.wait_for_function("(document.getElementById('cfg-preview-code')?.textContent || '').includes('***REDACTED***')")

        simple_page.fill("#cfg-patch-input", '{"inbounds": []}')
        simple_page.click("#btn-cfg-preview-patch")
        simple_page.wait_for_timeout(150)
        assert simple_page.locator("#cfg-patch-status").is_visible(), "Protected path error status missing"
        assert "/inbounds" in simple_page.locator("#cfg-patch-status").inner_text()

        simple_page.fill("#cfg-patch-input", '{"log": {"loglevel": "debug"}}')
        simple_page.click("#btn-cfg-apply-patch")
        simple_page.wait_for_function("(document.getElementById('cfg-preview-code')?.textContent || '').includes('debug')")
        assert "is-ok" in (simple_page.locator("#cfg-patch-status").get_attribute("class") or "")
        assert_no_visible_en_cjk(simple_page, "block3-config-override-en")

        simple_page.click("#btn-cfg-clear-patch")
        simple_page.wait_for_function("!(document.getElementById('cfg-preview-code')?.textContent || '').includes('debug')")
        assert simple_page.locator("#cfg-patch-input").input_value() == ""

        simple_page.click('.nav-tab[data-page="rules"]')
        simple_page.wait_for_timeout(120)
        assert simple_page.locator("#page-rules").is_visible()

        # Block 4: Multi-profile isolation, QR export/import, disk traffic history, GeoData schedule, protocol notices
        assert simple_page.locator("#btn-profile-switcher").is_visible(), "#btn-profile-switcher missing in top nav"
        simple_page.click("#btn-profile-switcher")
        simple_page.wait_for_timeout(120)
        assert simple_page.locator("#profile-modal-backdrop").is_visible(), "Profile modal did not open"
        assert_no_visible_en_cjk(simple_page, "block4-profile-modal-en")
        assert simple_page.locator(".profile-card .profile-act-del").first.is_disabled(), "Last remaining profile delete button must be disabled"

        simple_page.fill("#profile-new-name", "Work")
        simple_page.click("#btn-profile-create-blank")
        simple_page.wait_for_function("(document.getElementById('btn-profile-name')?.textContent || '').trim() === 'Work'")
        assert simple_page.locator(".profile-card").count() == 2
        simple_page.keyboard.press("Escape")
        simple_page.wait_for_timeout(100)
        simple_page.click('.nav-tab[data-page="nodes"]')
        simple_page.wait_for_timeout(120)
        assert simple_page.locator("#nodes-grid .node-card").count() == 0, "New blank profile should isolate node list"

        simple_page.click("#btn-profile-switcher")
        simple_page.wait_for_timeout(100)
        simple_page.locator('.profile-card[data-profile-id="prof-2"] .profile-act-rename').click()
        simple_page.fill('.profile-card[data-profile-id="prof-2"] .profile-rename-input', "Office")
        simple_page.click('.profile-card[data-profile-id="prof-2"] .profile-act-rename-save')
        simple_page.wait_for_function("(document.getElementById('btn-profile-name')?.textContent || '').trim() === 'Office'")
        simple_page.click('.profile-card[data-profile-id="default"] .profile-act-switch')
        simple_page.wait_for_function("document.querySelectorAll('#nodes-grid .node-card').length === 6")
        simple_page.click('.profile-card[data-profile-id="prof-2"] .profile-act-del')
        simple_page.wait_for_function("document.querySelectorAll('#profile-set-list .profile-card').length === 1")
        assert simple_page.locator(".profile-card .profile-act-del").first.is_disabled()
        simple_page.keyboard.press("Escape")
        simple_page.wait_for_timeout(100)

        # Node QR export modal + clipboard QR import
        simple_page.click('.node-card[data-id="node-jp-1"] details.node-more summary')
        simple_page.click('.node-card[data-id="node-jp-1"] [data-qr="node-jp-1"]')
        simple_page.wait_for_timeout(120)
        assert simple_page.locator("#qr-modal-backdrop").is_visible(), "QR export modal did not open"
        assert simple_page.locator("#qr-svg-wrap svg").is_visible(), "QR modal SVG not rendered"
        assert "socks5://jp1.example.net:443" in simple_page.locator("#qr-uri-text").inner_text()
        assert_no_visible_en_cjk(simple_page, "block4-qr-modal-en")
        simple_page.keyboard.press("Escape")
        simple_page.wait_for_timeout(100)

        simple_page.click("#btn-toggle-import")
        simple_page.wait_for_timeout(100)
        assert simple_page.locator("#btn-import-qr-clipboard").is_visible(), "Clipboard QR scan button missing"
        simple_page.click("#btn-import-qr-clipboard")
        simple_page.wait_for_function("!!document.querySelector('.node-card[data-id=\"node-qr-clip\"]')")

        # MASQUE unsupported render card status + load-balance/MASQUE import preview notices
        simple_page.evaluate("""() => {
          window.NetdApp.state.store.nodes.push({ id: "mock-masque", name: "Masque-Demo", host: "198.51.100.99", port: 443, protocol: "masque" });
          window.NetdApp.renderAll();
        }""")
        simple_page.wait_for_timeout(100)
        assert simple_page.locator('.node-card[data-id="mock-masque"] .proto-pill.err').is_visible(), "MASQUE unsupported badge missing"
        assert simple_page.locator('.node-card[data-id="mock-masque"] [data-select-node="mock-masque"]').is_disabled(), "MASQUE Select button must be disabled"

        simple_page.evaluate("() => { window.__b4PreviewPromise = window.NetdApp.importWithPreview('mock://compat-lb-masque', true); }")
        simple_page.wait_for_selector("#import-preview[open]", timeout=3000)
        compat_txt = simple_page.locator("#import-preview-compat").inner_text()
        assert "AutoFastest" in compat_txt and "MASQUE" in compat_txt, f"Unexpected compat notice: {compat_txt}"
        assert_no_visible_en_cjk(simple_page, "block4-compat-preview-en")
        simple_page.click('#import-preview [data-import-choice="cancel"]')
        simple_page.wait_for_timeout(100)

        # Disk traffic history summary & clear + GeoData auto-update interval
        simple_page.click('.nav-tab[data-page="activity"]')
        simple_page.wait_for_timeout(120)
        hist_before = simple_page.locator("#history-summary-text").inner_text()
        assert "7d Total 0 B" not in hist_before, f"Expected seeded disk traffic history, got: {hist_before}"
        simple_page.click("#btn-clear-traffic-hist")
        simple_page.wait_for_function("(document.getElementById('history-summary-text')?.textContent || '').includes('7d Total 0 B')")

        simple_page.click('.nav-tab[data-page="settings"]')
        simple_page.wait_for_timeout(100)
        simple_page.click('#settings-tabs [data-stab="maint"]')
        simple_page.wait_for_timeout(100)
        assert simple_page.locator("#geo-auto-interval").input_value() == "7"
        simple_page.select_option("#geo-auto-interval", "14")
        simple_page.wait_for_function("window.NetdApp.state.store?.routing?.geo_auto_update_days === 14")

        simple_page.click('.nav-tab[data-page="rules"]')
        simple_page.wait_for_timeout(80)
        simple_page.click("#btn-ui-mode")
        simple_page.wait_for_timeout(150)
        assert simple_page.evaluate("document.documentElement.getAttribute('data-ui-mode')") == "simple"
        assert simple_page.locator("#page-home").is_visible(), "Returning to Simple Mode from Rules should redirect to Home"
        # Simple Mode 2-column Home layout: Active Nodes sits to the right of Speed card, Switches sits below Speed card
        spd_box = simple_page.locator(".speed-card").bounding_box()
        sw_box = simple_page.locator(".switches-card").bounding_box()
        act_box = simple_page.locator(".active-nodes-card").bounding_box()
        assert spd_box and sw_box and act_box and act_box["x"] > spd_box["x"] + 100 and sw_box["y"] > spd_box["y"] + 80, (
            f"Simple Mode Home should use balanced 2-column grid: speed={spd_box}, switches={sw_box}, nodes={act_box}"
        )

        # Batch 3 stabilization assertions: TUN-only badges, WebRTC guard toggle, 65500 port cap, OOBE dismiss persistence, node credential editor
        simple_page.click('.nav-tab[data-page="settings"]')
        simple_page.wait_for_timeout(120)
        simple_page.click('#settings-tabs [data-stab="general"]')
        simple_page.wait_for_timeout(80)
        assert simple_page.locator("#sw-set-dns").locator("xpath=..").locator(".scope-pill").count() == 1, "Missing TUN-only pill on strict DNS"
        assert simple_page.locator("#sw-set-lock").locator("xpath=..").locator(".scope-pill").count() == 1, "Missing TUN-only pill on exit lock"
        assert simple_page.locator("#sw-block-webrtc").is_visible(), "WebRTC leak guard toggle should be visible in Settings"
        simple_page.click("#sw-block-webrtc")
        simple_page.wait_for_function("window.NetdApp.state.store?.routing?.block_webrtc === true")
        assert simple_page.locator("#sw-block-webrtc").get_attribute("aria-checked") == "true"
        assert simple_page.locator("#input-socks-port").get_attribute("max") == "65500", "SOCKS port max must be 65500"
        assert simple_page.locator("#input-http-port").get_attribute("max") == "65500", "HTTP port max must be 65500"
        simple_page.evaluate("localStorage.removeItem(window.NetdApp.OOBE_DONE_KEY)")
        simple_page.click("#btn-open-oobe")
        simple_page.wait_for_timeout(80)
        simple_page.click("#btn-oobe-close")
        simple_page.wait_for_timeout(80)
        assert simple_page.evaluate("localStorage.getItem(window.NetdApp.OOBE_DONE_KEY)") == "1", "Closing OOBE did not persist dismissal"
        simple_page.click('.nav-tab[data-page="nodes"]')
        simple_page.wait_for_timeout(100)
        simple_page.evaluate("window.NetdApp.openNodeEditor('node-jp-1')")
        simple_page.wait_for_timeout(80)
        assert simple_page.locator("#ed-secret-wrap").is_visible(), "Node editor should expose credential input when editing existing node"
        assert simple_page.locator("#ed-secret-label").inner_text() == "UUID"
        simple_page.click("#btn-node-modal-close")

        browser.close()
        assert not errors, f"Runtime JS/console errors: {errors}"
    print("ALL NETD UI REGRESSION ASSERTIONS PASSED!")


if __name__ == "__main__":
    main()
