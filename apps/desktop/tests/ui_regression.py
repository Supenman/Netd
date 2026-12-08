#!/usr/bin/env python3
"""Automated Playwright UI & visual layout regression suite for Netd Desktop UI."""

import pathlib
import re
import sys
from playwright.sync_api import sync_playwright

ROOT = pathlib.Path(__file__).resolve().parents[1]
UI_DIR = ROOT / "ui"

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
      routing_mode: "rule", bypass_cn: true, strict_dns: true, exit_lock: true,
      auto_bypass_lan: true, fake_ip: true, allow_lan: false, block_ads: true,
      takeover_mode: "tun", theme: "light", dns_server: "https://1.1.1.1/dns-query",
      auto_connect: true, auto_failover: true, failover_interval_secs: 300,
      sub_auto_update_hours: 12, node_strategy: "failover",
      direct_domains: ["domain:steamcontent.com"], proxy_domains: ["domain:openai.com"],
      block_domains: ["domain:ads.example.com"], direct_ips: ["10.0.0.0/8"],
      proxy_ips: ["149.154.160.0/20"], bypass_apps: [], bypass_cidrs: [],
      route_groups: [
        { id: "grp-ai", name: "AI 服务", enabled: true, domains: ["domain:openai.com"], ips: [], apps: [], ports: [], action: { kind: "node", node_id: "node-us-1" }, exit_lock: true }
      ],
      node_latencies: { "node-jp-1": 42, "node-hk-1": 28, "node-sg-1": 65, "node-us-1": 148 }
    }
  };
  let tick = 0;
  window.__TAURI__ = {
    event: { listen: () => Promise.resolve(() => {}) },
    core: {
      invoke: async (cmd, args) => {
        if (cmd === "get_bootstrap") return {
          platform: "windows",
          env: { wintun_ready: true, xray_ready: true, singbox_ready: false, config_ready: true },
          store, local_core_running: false, uwp_text: "UWP 已豁免", lan_ip: "192.168.1.42",
          webdav: { url: "", username: "", password: "" },
          settings: { autostart: true, git_proxy: null, sysproxy: { enabled: false, journal_active: false, server: null } }
        };
        if (cmd === "get_diagnostics") {
          tick += 1;
          return {
            phase: "Active", uptime_secs: 3842 + tick * 2, engine: "xray-core",
            wintun_ready: true, xray_ready: true, config_ready: true,
            rx_bytes: 120000000 + tick * 6400000, tx_bytes: 14000000 + tick * 920000,
            sidecar_restarts: 0, last_error: null
          };
        }
        if (cmd === "get_connections") return [
          { id: 1, active: true, protocol: "tcp", host: "api.openai.com", destination: "104.18.7.192:443", process_name: "chrome.exe", route: "fakeip", rule: "AI 服务", outbound: "grp-ai", tx_bytes: 184200, rx_bytes: 2941200 },
          { id: 2, active: true, protocol: "udp", host: "rr2---sn-oguesnzz.googlevideo.com", destination: "142.250.196.78:443", process_name: "msedge.exe", route: "fakeip", rule: "流媒体", outbound: "grp-media", tx_bytes: 512000, rx_bytes: 48200000 }
        ];
        if (cmd === "get_logs") return [{ level: "INFO", message: "NetdService active" }];
        if (cmd === "get_rule_shadows") return [];
        if (cmd === "save_routing" || cmd === "apply_routing") {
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


def main():
    assert_no_undefined_css_vars()
    with sync_playwright() as p:
        browser = p.chromium.launch(executable_path="/usr/bin/google-chrome", headless=True)
        page = browser.new_page(viewport={"width": 1080, "height": 720})
        errors = []
        page.on("pageerror", lambda err: errors.append(f"PAGEERROR: {err}"))
        page.on("console", lambda msg: errors.append(f"CONSOLE_ERR: {msg.text}") if msg.type == "error" else None)
        page.add_init_script(MOCK_INIT_JS)
        page.goto(f"file://{UI_DIR}/index.html")
        page.wait_for_timeout(400)

        # 1. Home: Braun hero switch, map dots, hydrated latencies, and no horizontal overflow on long errors
        sw_box = page.locator("#hero-power-switch").bounding_box()
        assert sw_box and sw_box["width"] >= 100, f"Hero switch too small: {sw_box}"
        assert page.locator("#map-dots circle").count() > 100, "Swiss map dots missing"
        assert "42ms" in page.locator("#home-node-list").inner_text(), "Saved latencies not hydrated on Home"
        page.evaluate("document.getElementById('hero-sub').textContent = '连接失败 · ' + 'X'.repeat(240)")
        page.wait_for_timeout(50)
        map_box = page.locator(".hero-map-card").bounding_box()
        assert map_box and map_box["x"] + map_box["width"] <= 1080, f"Map card pushed off-screen: {map_box}"
        assert page.evaluate("document.documentElement.scrollWidth <= window.innerWidth"), "Horizontal overflow detected on Home"

        # 2. Nodes: single-row primary toolbar (no orphan wrapping)
        page.click('.nav-tab[data-page="nodes"]')
        page.wait_for_timeout(200)
        search_box = page.locator("#node-search").bounding_box()
        imp_box = page.locator("#btn-toggle-import").bounding_box()
        assert abs(search_box["y"] - imp_box["y"]) < 10, f"Import button wrapped onto 2nd row: {search_box} vs {imp_box}"

        # 3. Rules: no standalone H1, labeled custom domain inputs
        page.click('.nav-tab[data-page="rules"]')
        page.wait_for_timeout(200)
        assert page.locator("#page-rules h1").count() == 0, "Unexpected standalone <h1> on Rules page"
        assert page.locator('label[for="input-direct-domains"]').is_visible()

        # 4. Activity: 2-line telemetry rows, readable hostnames, non-wrapping action pills, 7-day history chart
        page.click('.nav-tab[data-page="activity"]')
        page.wait_for_timeout(250)
        dest_box = page.locator(".conn-dest").first.bounding_box()
        act_box = page.locator(".conn-act-btn").first.bounding_box()
        assert dest_box and dest_box["width"] >= 180, f"Connection hostname squished: {dest_box}"
        assert act_box and act_box["height"] <= 28, f"Connection action button wrapped vertically: {act_box}"
        assert page.locator("#history-bars .hbar-col").count() == 7, "7-day traffic history chart missing bars"

        # 5. Settings: styled DNS input, Maintenance live service badge, Dark mode & EN/ZH i18n toggles
        page.click('.nav-tab[data-page="settings"]')
        page.wait_for_timeout(200)
        dns_radius = page.locator("#dns-custom-input").evaluate("el => parseFloat(getComputedStyle(el).borderRadius)")
        assert dns_radius >= 8.0, f"#dns-custom-input missing Swiss border-radius: {dns_radius}"

        page.click('#settings-tabs [data-stab="maint"]')
        page.wait_for_timeout(200)
        badges_text = page.locator("#env-badges").inner_text()
        assert "服务：运行中" in badges_text and "配置：缺失" not in badges_text, f"Unexpected env badges: {badges_text}"

        page.click('#settings-tabs [data-stab="general"]')
        page.click("#btn-theme-dark")
        page.wait_for_timeout(150)
        assert page.evaluate("document.documentElement.getAttribute('data-theme')") == "dark"

        page.click("#btn-lang-en")
        page.wait_for_timeout(150)
        assert page.locator('.nav-tab[data-page="home"]').inner_text().strip() == "Overview"
        page.click("#btn-lang-zh")
        page.wait_for_timeout(150)
        assert page.locator('.nav-tab[data-page="home"]').inner_text().strip() == "总览"

        browser.close()
        assert not errors, f"Runtime JS/console errors: {errors}"
    print("ALL NETD UI REGRESSION ASSERTIONS PASSED!")


if __name__ == "__main__":
    main()
