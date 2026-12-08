(() => {
  const DICT = {
    "zh-CN": {
      "nav.home": "总览",
      "nav.nodes": "节点",
      "nav.rules": "规则",
      "nav.activity": "连接",
      "nav.settings": "设置",
      "nav.search": "搜索节点 / Ctrl K",
      "nav.update": "新版本",
      "home.takeover": "流量接管",
      "home.take.sysproxy": "系统代理",
      "home.take.port": "仅本地端口",
      "home.take.tun": "TUN 网卡",
      "home.rx": "下载速率",
      "home.tx": "上传速率",
      "home.exit_check": "出口检测",
      "home.btn_probe": "检测出口",
      "home.btn_speed": "10MB 测速",
      "home.active_nodes": "活动节点",
      "home.strat.fixed": "固定",
      "home.strat.fastest": "最快",
      "home.strat.failover": "备用",
      "home.all_nodes": "全部 →",
      "home.btn_fastest": "自动选最快",
      "home.btn_ping": "全部测速",
      "home.dns_guard": "防DNS泄漏",
      "home.exit_lock": "出口锁定",
      "home.routing": "分流",
      "home.rmode.rule": "规则",
      "home.rmode.global": "全局",
      "home.rmode.direct": "直连",
      "home.no_uac": "免 UAC",
      "nodes.search_ph": "搜索节点名称或地址…",
      "nodes.manage_subs": "管理订阅",
      "nodes.add": "+ 新建",
      "nodes.import": "导入",
      "nodes.refresh_all": "刷新全部",
      "rules.groups_title": "路由组与分流模式",
      "rules.groups_desc": "为不同用途绑定出口。应用规则仅在 Windows TUN 中生效；域名、IP 和目标端口可用于所有代理模式。",
      "rules.add_group": "+ 新建路由组",
      "rules.tester_title": "规则测试",
      "rules.tester_desc": "根据当前配置推算规则和出口",
      "rules.btn_test": "测试命中",
      "rules.custom_title": "自定义分流域名",
      "rules.save": "保存并生效",
      "act.conns": "连接",
      "act.logs": "运行日志",
      "act.search_ph": "过滤域名、IP 或规则…",
      "act.only_active": "仅看活跃",
      "act.sort_traffic": "按流量排序",
      "act.kill_all": "断开全部",
      "act.stat_active": "活跃会话",
      "act.stat_ratio": "活跃 / 已关闭",
      "act.stat_total": "本次累计",
      "act.history_title": "近 7 天历史流量",
      "act.history_clear": "清空记录",
      "set.tab.general": "常规",
      "set.tab.devsync": "开发与同步",
      "set.tab.maint": "维护与诊断",
      "set.basic_title": "基础与启动",
      "set.autostart": "开机静默自启",
      "set.autoconnect": "启动时自动连接",
      "set.failover": "后台自动测速与故障切换",
      "set.close_tray": "关闭窗口时最小化到托盘",
      "set.appearance": "外观主题",
      "set.theme.light": "浅色仪表",
      "set.theme.dark": "深色暗夜",
      "set.language": "界面语言",
      "set.tunnel_title": "隧道与安全",
      "set.dns_guard": "防 DNS 泄漏 (WFP)",
      "set.exit_lock": "出口锁定 (Kill-Switch)",
      "set.lan_bypass": "局域网直连",
      "set.fake_ip": "FakeIP 加速",
      "set.enc_dns": "加密 DNS 解析",
      "set.health_btn": "网络体检",
      "set.advanced": "高级网络设置",
      "set.maint_diag": "系统状态与网络诊断",
      "set.maint_core": "服务与代理内核",
      "set.maint_backup": "配置备份与版本更新",
    },
    "en-US": {
      "nav.home": "Overview",
      "nav.nodes": "Nodes",
      "nav.rules": "Rules",
      "nav.activity": "Connections",
      "nav.settings": "Settings",
      "nav.search": "Search nodes / Ctrl K",
      "nav.update": "Update",
      "home.takeover": "Mode",
      "home.take.sysproxy": "System Proxy",
      "home.take.port": "Local Port",
      "home.take.tun": "TUN NIC",
      "home.rx": "Download",
      "home.tx": "Upload",
      "home.exit_check": "Exit Check",
      "home.btn_probe": "Check Exit",
      "home.btn_speed": "10MB Speed",
      "home.active_nodes": "Active Nodes",
      "home.strat.fixed": "Fixed",
      "home.strat.fastest": "Fastest",
      "home.strat.failover": "Failover",
      "home.all_nodes": "All →",
      "home.btn_fastest": "Auto Fastest",
      "home.btn_ping": "Test All",
      "home.dns_guard": "DNS Leak Guard",
      "home.exit_lock": "Kill-Switch",
      "home.routing": "Routing",
      "home.rmode.rule": "Rule",
      "home.rmode.global": "Global",
      "home.rmode.direct": "Direct",
      "home.no_uac": "No UAC",
      "nodes.search_ph": "Search node name or host…",
      "nodes.manage_subs": "Subscriptions",
      "nodes.add": "+ New",
      "nodes.import": "Import",
      "nodes.refresh_all": "Refresh All",
      "rules.groups_title": "Route Groups & Mode",
      "rules.groups_desc": "Bind outbound nodes per purpose. App rules apply in Windows TUN; domains, IPs, and ports work in all modes.",
      "rules.add_group": "+ New Group",
      "rules.tester_title": "Route Hit Tester",
      "rules.tester_desc": "Simulate rule & outbound matching for any host or IP",
      "rules.btn_test": "Test Match",
      "rules.custom_title": "Custom Routing Rules",
      "rules.save": "Save & Apply",
      "act.conns": "Connections",
      "act.logs": "Logs",
      "act.search_ph": "Filter domain, IP, or rule…",
      "act.only_active": "Active Only",
      "act.sort_traffic": "Sort by Traffic",
      "act.kill_all": "Close All",
      "act.stat_active": "Active Sessions",
      "act.stat_ratio": "Active / Closed",
      "act.stat_total": "Session Total",
      "act.history_title": "7-Day Traffic History",
      "act.history_clear": "Clear",
      "set.tab.general": "General",
      "set.tab.devsync": "Dev & Sync",
      "set.tab.maint": "Maintenance",
      "set.basic_title": "General & Startup",
      "set.autostart": "Launch at Login",
      "set.autoconnect": "Auto-Connect on Startup",
      "set.failover": "Background Latency & Failover",
      "set.close_tray": "Minimize to Tray on Close",
      "set.appearance": "Appearance",
      "set.theme.light": "Light Ceramic",
      "set.theme.dark": "Dark Obsidian",
      "set.language": "Language",
      "set.tunnel_title": "Tunnel & Security",
      "set.dns_guard": "DNS Leak Guard (WFP)",
      "set.exit_lock": "Exit Lock (Kill-Switch)",
      "set.lan_bypass": "Bypass LAN",
      "set.fake_ip": "FakeIP Acceleration",
      "set.enc_dns": "Encrypted DNS",
      "set.health_btn": "Run Network Health Check",
      "set.advanced": "Advanced Network Settings",
      "set.maint_diag": "System Status & Diagnostics",
      "set.maint_core": "Service & Proxy Cores",
      "set.maint_backup": "Backup & Updates",
    },
  };

  function getLang() {
    try {
      const saved = localStorage.getItem("netd.lang");
      if (saved === "en-US" || saved === "zh-CN") return saved;
    } catch {}
    return "zh-CN";
  }

  function t(key) {
    const lang = getLang();
    return (DICT[lang] && DICT[lang][key]) || DICT["zh-CN"][key] || key;
  }

  function applyI18n(lang) {
    const chosen = lang === "en-US" ? "en-US" : "zh-CN";
    try { localStorage.setItem("netd.lang", chosen); } catch {}
    document.documentElement.lang = chosen;
    document.documentElement.dataset.lang = chosen;
    document.querySelectorAll("[data-i18n]").forEach((el) => {
      const k = el.dataset.i18n;
      const val = (DICT[chosen] && DICT[chosen][k]) || DICT["zh-CN"][k];
      if (val) el.textContent = val;
    });
    document.querySelectorAll("[data-i18n-ph]").forEach((el) => {
      const k = el.dataset.i18nPh;
      const val = (DICT[chosen] && DICT[chosen][k]) || DICT["zh-CN"][k];
      if (val) el.placeholder = val;
    });
    document.getElementById("btn-lang-zh")?.classList.toggle("active", chosen === "zh-CN");
    document.getElementById("btn-lang-en")?.classList.toggle("active", chosen === "en-US");
  }

  window.NetdI18n = { getLang, t, applyI18n };
})();
