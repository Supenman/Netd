#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]

mod backend;
mod icons;
mod sparkline;
mod theme;

use std::collections::HashMap;
use std::sync::{Arc, Mutex, mpsc};
use std::time::{Duration, Instant};

use iced::widget::{
    Space, button, canvas, column, container, row, scrollable, text, text_input,
};
use iced::{Alignment, Element, Font, Length, Size, Subscription, Task, Theme, clipboard, event, font, keyboard, time, window};
use netd_profiles::{ExitProbeResult, NodeProfile, PingResult, ProfileStore, SpeedTestResult, WebDavConfig};
use netd_protocol::{ConnectionEntry, Diagnostics, LogEntry, Phase};

use crate::backend::{
    EnvironmentStatus, SettingsSnapshot, SysProxyStatus, TrayAction, detect_region, format_bytes, format_uptime,
    proto_key, proto_label,
};
use crate::sparkline::TrafficSparkline;
use crate::theme::*;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Page {
    Home,
    Nodes,
    Activity,
    Settings,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ActivityTab {
    Connections,
    Logs,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum SettingsTab {
    General,
    Network,
    DevSync,
    Maintenance,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum LatencyState {
    Ms(u64),
    Timeout,
}

#[derive(Debug, Clone)]
enum Message {
    Tick,
    TrayPoll,
    DiagnosticsLoaded(Result<Diagnostics, String>),
    ProfilesLoaded(Result<ProfileStore, String>),
    ConnectionsLoaded(Result<Vec<ConnectionEntry>, String>),
    LogsLoaded(Result<Vec<LogEntry>, String>),
    SwitchPage(Page),
    SwitchActivityTab(ActivityTab),
    SwitchSettingsTab(SettingsTab),
    TogglePower,
    PowerDone(Result<Phase, String>),
    SetBypassCn(bool),
    ToggleStrictDns,
    ToggleExitLock,
    ToggleBypassLan,
    ToggleAllowLan,
    ToggleAutoConnect,
    ToggleAutoFailover,
    ToggleOnlyActiveConns,
    ToggleSortConnsTraffic,
    ClearNodesClicked,
    WebDavUrlChanged(String),
    WebDavUserChanged(String),
    WebDavPassChanged(String),
    WebDavUpload,
    WebDavDownload,
    WebDavUploadDone(Result<String, String>),
    ApplyDomainPreset(&'static str),
    FocusNodeSearch,
    SetSubAutoUpdate(u32),
    SetTheme(AppTheme),
    RoutingApplied(Result<ProfileStore, String>),
    SwitchNode(String),
    NodeSwitched(Result<ProfileStore, String>),
    PingNode(String, String, u16),
    NodePinged(String, Option<u64>),
    PingAll(bool),
    PingAllDone(Vec<PingResult>, bool),
    RemoveNode(String),
    TogglePinNode(String),
    ToggleOnlyPinned,
    SetDnsServer(String),
    RunHealthCheck,
    HealthCheckDone(Vec<(String, bool, String)>),
    RemoveSubscription(String),
    ToggleImportPanel,
    SubUrlChanged(String),
    SubTextChanged(String),
    FetchSubUrl,
    ImportSubText,
    PasteImport,
    ClipboardRead(Option<String>),
    RefreshAllSubs,
    ImportDone(Result<ProfileStore, String>),
    NodeSearchChanged(String),
    ActSearchChanged(String),
    SetProtoFilter(String),
    SetRegionFilter(String),
    SetSubFilter(String),
    ToggleSortLatency,
    ToggleHideTimeout,
    ProbeExit,
    ExitProbed(ExitProbeResult),
    RunSpeedTest,
    SpeedTested(SpeedTestResult),
    SetupAll,
    SetupDone(Result<String, String>),
    SettingsLoaded(SettingsSnapshot),
    ToggleAutostart,
    AutostartDone(Result<bool, String>),
    SysProxyInputChanged(String),
    SysProxyEnable,
    SysProxyDisable,
    SysProxyUpdated(Result<SysProxyStatus, String>),
    UwpExempt,
    UwpRestore,
    UwpUpdated(Result<netd_sysproxy::uwp::UwpLoopbackStatus, String>),
    DirectDomainsChanged(String),
    ProxyDomainsChanged(String),
    SaveCustomDomains,
    CopyShell(String, String),
    GitProxyEnable,
    GitProxyClear,
    GitProxyUpdated(Result<Option<String>, String>),
    BackupProfiles,
    RestoreBackup,
    OpenDataDir,
    CheckUpdates,
    UpdatesChecked(Result<netd_profiles::update::UpdateInfo, String>),
    OpenReleaseUrl,
    ExportSupportBundle,
    RecoverNetwork,
    Toast(String),
    FileDropped(std::path::PathBuf),
    WindowCloseRequested(window::Id),
    HideWindowOnStart,
}

struct NetdApp {
    page: Page,
    activity_tab: ActivityTab,
    settings_tab: SettingsTab,
    theme: AppTheme,
    diag: Option<Diagnostics>,
    store: ProfileStore,
    env_status: EnvironmentStatus,
    sysproxy: Option<SysProxyStatus>,
    uwp_text: String,
    autostart: bool,
    git_proxy: Option<String>,
    latencies: HashMap<String, LatencyState>,
    conns: Vec<ConnectionEntry>,
    logs: Vec<LogEntry>,
    prev_traffic: Option<(Instant, u64, u64)>,
    rx_speed: f32,
    tx_speed: f32,
    rx_history: Vec<f32>,
    tx_history: Vec<f32>,
    busy_power: bool,
    busy_ping_all: bool,
    busy_probe: bool,
    busy_speed: bool,
    busy_setup: bool,
    setup_error: Option<String>,
    switching_id: Option<String>,
    show_import: bool,
    sub_url_input: String,
    sub_text_input: String,
    node_search: String,
    act_search: String,
    proto_filter: String,
    region_filter: String,
    sub_filter: String,
    sort_by_latency: bool,
    hide_timeout: bool,
    only_active_conns: bool,
    only_pinned: bool,
    sort_conns_traffic: bool,
    confirm_clear_nodes: bool,
    last_sidecar_restarts: u32,
    webdav: WebDavConfig,
    busy_webdav: bool,
    busy_health: bool,
    health_items: Vec<(String, bool, String)>,
    lan_ip: Option<String>,
    node_search_id: text_input::Id,
    exit_probe: Option<ExitProbeResult>,
    speed_result: Option<SpeedTestResult>,
    sysproxy_input: String,
    direct_domains_input: String,
    proxy_domains_input: String,
    update_info: Option<netd_profiles::update::UpdateInfo>,
    toast: Option<(String, Instant)>,
    tray_rx: Arc<Mutex<mpsc::Receiver<TrayAction>>>,
    _tray_guard: Option<tray_icon::TrayIcon>,
    last_tooltip: String,
    minimized_start: bool,
}

fn toggle_switch<'a>(p: Palette, on: bool, msg: Message) -> Element<'a, Message> {
    let knob = container(Space::new(16, 16)).style(switch_knob_style());
    let track_content = if on {
        row![Space::with_width(Length::Fill), knob].align_y(Alignment::Center)
    } else {
        row![knob, Space::with_width(Length::Fill)].align_y(Alignment::Center)
    };
    button(track_content)
        .width(42)
        .height(22)
        .padding(3)
        .style(switch_track_style(p, on))
        .on_press(msg)
        .into()
}

fn bold_font() -> Font {
    Font {
        weight: font::Weight::Bold,
        ..Font::with_name("Microsoft YaHei UI")
    }
}

impl NetdApp {
    fn new(
        tray_rx: Arc<Mutex<mpsc::Receiver<TrayAction>>>,
        tray_guard: Option<tray_icon::TrayIcon>,
        minimized_start: bool,
    ) -> (Self, Task<Message>) {
        let store = backend::load_profiles().unwrap_or_default();
        let direct_domains_input = store.routing.direct_domains.join(", ");
        let proxy_domains_input = store.routing.proxy_domains.join(", ");
        let env_status = backend::environment_status();
        let sysproxy = backend::sysproxy_status().ok();
        let uwp_text = backend::uwp_status()
            .map(|u| format!("已豁免 {}/{} 个 UWP 容器（Netd 新增 {}）", u.currently_exempt, u.total_containers, u.added_by_netd))
            .unwrap_or_else(|_| "UWP 状态不可用".to_owned());
        let autostart = backend::autostart_status();
        let git_proxy = backend::git_proxy_status();
        let webdav = backend::load_webdav_config();
        let show_import = store.nodes.is_empty();

        let initial_theme = if store.routing.theme.as_deref() == Some("light") { AppTheme::Light } else { AppTheme::Dark };
        let lan_ip = backend::detect_lan_ipv4();
        let app = Self {
            page: Page::Home,
            activity_tab: ActivityTab::Connections,
            settings_tab: SettingsTab::General,
            theme: initial_theme,
            diag: None,
            store,
            env_status,
            sysproxy,
            uwp_text,
            autostart,
            git_proxy,
            latencies: HashMap::new(),
            conns: Vec::new(),
            logs: Vec::new(),
            prev_traffic: None,
            rx_speed: 0.0,
            tx_speed: 0.0,
            rx_history: vec![0.0; 48],
            tx_history: vec![0.0; 48],
            busy_power: false,
            busy_ping_all: false,
            busy_probe: false,
            busy_speed: false,
            busy_setup: false,
            setup_error: None,
            switching_id: None,
            show_import,
            sub_url_input: String::new(),
            sub_text_input: String::new(),
            node_search: String::new(),
            act_search: String::new(),
            proto_filter: "all".to_owned(),
            region_filter: "all".to_owned(),
            sub_filter: "all".to_owned(),
            sort_by_latency: false,
            hide_timeout: false,
            only_active_conns: false,
            only_pinned: false,
            sort_conns_traffic: false,
            confirm_clear_nodes: false,
            last_sidecar_restarts: 0,
            webdav,
            busy_webdav: false,
            busy_health: false,
            health_items: Vec::new(),
            lan_ip,
            node_search_id: text_input::Id::unique(),
            exit_probe: None,
            speed_result: None,
            sysproxy_input: "127.0.0.1:10808".to_owned(),
            direct_domains_input,
            proxy_domains_input,
            update_info: None,
            toast: None,
            tray_rx,
            _tray_guard: tray_guard,
            last_tooltip: String::new(),
            minimized_start,
        };

        let mut tasks = vec![
            Task::perform(backend::fetch_diagnostics(), Message::DiagnosticsLoaded),
            Task::perform(
                async {
                    backend::maybe_auto_connect_on_startup().await;
                    backend::fetch_diagnostics().await
                },
                Message::DiagnosticsLoaded,
            ),
        ];
        if minimized_start {
            tasks.push(Task::done(Message::HideWindowOnStart));
        }
        (app, Task::batch(tasks))
    }

    fn set_toast(&mut self, msg: impl Into<String>) {
        self.toast = Some((msg.into(), Instant::now()));
    }

    fn sync_tray_tooltip(&mut self) {
        let active_name = self
            .store
            .nodes
            .iter()
            .find(|n| self.store.active_id.as_deref() == Some(n.id.as_str()))
            .map(|n| n.name.as_str());
        let mode = if self.store.routing.bypass_cn { "规则分流" } else { "全局代理" };
        let tip = match self.diag.as_ref().map(|d| d.phase) {
            Some(Phase::Active) => format!("Netd · 已连接 · {}（{mode}）", active_name.unwrap_or("TUN")),
            Some(Phase::Idle) => format!("Netd · 未连接{}", active_name.map(|n| format!(" · {n}")).unwrap_or_default()),
            Some(Phase::Preparing) => "Netd · 正在建立隧道…".to_owned(),
            Some(Phase::Restoring) => "Netd · 正在断开…".to_owned(),
            None => "Netd · 守护服务离线".to_owned(),
        };
        if tip != self.last_tooltip {
            self.last_tooltip = tip.clone();
            if let Some(ref tray) = self._tray_guard {
                let _ = tray.set_tooltip(Some(tip));
            }
        }
    }

    fn title(&self) -> String {
        "Netd".to_owned()
    }

    fn theme(&self) -> Theme {
        self.theme.iced_theme()
    }

    fn subscription(&self) -> Subscription<Message> {
        let diag_tick = time::every(Duration::from_millis(2000)).map(|_| Message::Tick);
        let tray_tick = time::every(Duration::from_millis(450)).map(|_| Message::TrayPoll);
        let win_events = event::listen_with(|ev, _status, id| match ev {
            iced::Event::Window(window::Event::CloseRequested) => Some(Message::WindowCloseRequested(id)),
            iced::Event::Window(window::Event::FileDropped(path)) => Some(Message::FileDropped(path)),
            iced::Event::Keyboard(keyboard::Event::KeyPressed { key, modifiers, .. }) => {
                if modifiers.control() && !modifiers.alt() {
                    match key.as_ref() {
                        keyboard::Key::Character("k") | keyboard::Key::Character("K") => Some(Message::FocusNodeSearch),
                        keyboard::Key::Character("1") => Some(Message::SwitchPage(Page::Home)),
                        keyboard::Key::Character("2") => Some(Message::SwitchPage(Page::Nodes)),
                        keyboard::Key::Character("3") => Some(Message::SwitchPage(Page::Activity)),
                        keyboard::Key::Character("4") => Some(Message::SwitchPage(Page::Settings)),
                        keyboard::Key::Character("c") | keyboard::Key::Character("C") if modifiers.shift() => {
                            Some(Message::TogglePower)
                        }
                        _ => None,
                    }
                } else {
                    None
                }
            }
            _ => None,
        });
        Subscription::batch([diag_tick, tray_tick, win_events])
    }

    fn update(&mut self, message: Message) -> Task<Message> {
        if let Some((_, ts)) = self.toast {
            if ts.elapsed() > Duration::from_secs(4) {
                self.toast = None;
            }
        }

        match message {
            Message::HideWindowOnStart => {
                if self.minimized_start {
                    self.minimized_start = false;
                    return window::get_latest().and_then(|id| window::change_mode(id, window::Mode::Hidden));
                }
                Task::none()
            }
            Message::WindowCloseRequested(id) => {
                window::change_mode(id, window::Mode::Hidden)
            }
            Message::TrayPoll => {
                let actions: Vec<TrayAction> = self
                    .tray_rx
                    .lock()
                    .map(|rx| rx.try_iter().collect())
                    .unwrap_or_default();
                let mut tasks = Vec::new();
                for act in actions {
                    match act {
                        TrayAction::ShowWindow => {
                            tasks.push(window::get_latest().and_then(|id| {
                                Task::batch([
                                    window::change_mode(id, window::Mode::Windowed),
                                    window::gain_focus(id),
                                ])
                            }));
                        }
                        TrayAction::ToggleTunnel => {
                            tasks.push(Task::done(Message::TogglePower));
                        }
                        TrayAction::ModeBypassCn => {
                            tasks.push(Task::done(Message::SetBypassCn(true)));
                        }
                        TrayAction::ModeGlobal => {
                            tasks.push(Task::done(Message::SetBypassCn(false)));
                        }
                        TrayAction::SwitchFastest => {
                            tasks.push(Task::done(Message::PingAll(true)));
                        }
                        TrayAction::Quit => {
                            backend::restore_sysproxy_if_active();
                            return iced::exit();
                        }
                    }
                }
                Task::batch(tasks)
            }
            Message::Tick => {
                let mut tasks = vec![Task::perform(
                    backend::fetch_diagnostics(),
                    Message::DiagnosticsLoaded,
                )];
                if self.page == Page::Activity {
                    if self.activity_tab == ActivityTab::Connections {
                        tasks.push(Task::perform(backend::fetch_connections(), Message::ConnectionsLoaded));
                    } else {
                        tasks.push(Task::perform(backend::fetch_logs(), Message::LogsLoaded));
                    }
                }
                Task::batch(tasks)
            }
            Message::DiagnosticsLoaded(res) => {
                match res {
                    Ok(diag) => {
                        let now = Instant::now();
                        if let Some((prev_ts, prev_rx, prev_tx)) = self.prev_traffic {
                            let dt = now.duration_since(prev_ts).as_secs_f32();
                            if dt > 0.05 && diag.rx_bytes >= prev_rx && diag.tx_bytes >= prev_tx {
                                self.rx_speed = (diag.rx_bytes - prev_rx) as f32 / dt;
                                self.tx_speed = (diag.tx_bytes - prev_tx) as f32 / dt;
                            }
                        }
                        self.prev_traffic = Some((now, diag.rx_bytes, diag.tx_bytes));
                        self.rx_history.push(self.rx_speed);
                        if self.rx_history.len() > 48 {
                            self.rx_history.remove(0);
                        }
                        self.tx_history.push(self.tx_speed);
                        if self.tx_history.len() > 48 {
                            self.tx_history.remove(0);
                        }
                        let trigger_failover = self.store.routing.auto_failover
                            && diag.phase == Phase::Active
                            && diag.sidecar_restarts >= self.last_sidecar_restarts.saturating_add(2)
                            && self.store.nodes.len() > 1
                            && !self.busy_ping_all;
                        self.last_sidecar_restarts = diag.sidecar_restarts;
                        self.diag = Some(diag);
                        if trigger_failover {
                            self.set_toast("检测到当前节点异常重启，正在自动切换至最快备用节点…");
                            self.sync_tray_tooltip();
                            return Task::done(Message::PingAll(true));
                        }
                    }
                    Err(_) => {
                        self.diag = None;
                        self.rx_speed = 0.0;
                        self.tx_speed = 0.0;
                    }
                }
                self.sync_tray_tooltip();
                Task::none()
            }
            Message::ProfilesLoaded(res) => {
                if let Ok(store) = res {
                    self.direct_domains_input = store.routing.direct_domains.join(", ");
                    self.proxy_domains_input = store.routing.proxy_domains.join(", ");
                    self.store = store;
                    self.sync_tray_tooltip();
                }
                Task::none()
            }
            Message::ConnectionsLoaded(res) => {
                if let Ok(c) = res {
                    self.conns = c;
                }
                Task::none()
            }
            Message::LogsLoaded(res) => {
                if let Ok(l) = res {
                    self.logs = l;
                }
                Task::none()
            }
            Message::SwitchPage(page) => {
                self.page = page;
                match page {
                    Page::Nodes => Task::perform(async { backend::load_profiles() }, Message::ProfilesLoaded),
                    Page::Activity => {
                        if self.activity_tab == ActivityTab::Connections {
                            Task::perform(backend::fetch_connections(), Message::ConnectionsLoaded)
                        } else {
                            Task::perform(backend::fetch_logs(), Message::LogsLoaded)
                        }
                    }
                    Page::Settings => Task::perform(
                        tokio::task::spawn_blocking(backend::load_settings_snapshot),
                        |r| match r {
                            Ok(snap) => Message::SettingsLoaded(snap),
                            Err(_) => Message::Toast("刷新设置状态失败".to_owned()),
                        },
                    ),
                    Page::Home => Task::none(),
                }
            }
            Message::SwitchSettingsTab(tab) => {
                self.settings_tab = tab;
                Task::none()
            }
            Message::SwitchActivityTab(tab) => {
                self.activity_tab = tab;
                if tab == ActivityTab::Connections {
                    Task::perform(backend::fetch_connections(), Message::ConnectionsLoaded)
                } else {
                    Task::perform(backend::fetch_logs(), Message::LogsLoaded)
                }
            }
            Message::TogglePower => {
                if self.busy_power {
                    return Task::none();
                }
                let Some(ref d) = self.diag else {
                    self.set_toast("守护服务离线，无法启动隧道");
                    return Task::none();
                };
                self.busy_power = true;
                if d.phase == Phase::Active {
                    Task::perform(backend::netd_stop(), Message::PowerDone)
                } else {
                    Task::perform(backend::netd_start(), Message::PowerDone)
                }
            }
            Message::PowerDone(res) => {
                self.busy_power = false;
                match res {
                    Ok(Phase::Active) => {
                        self.set_toast("系统级 TUN 隧道已启动");
                        return Task::batch([
                            Task::perform(backend::fetch_diagnostics(), Message::DiagnosticsLoaded),
                            Task::perform(
                                tokio::task::spawn_blocking(backend::probe_exit_sync),
                                |r| Message::ExitProbed(r.unwrap_or(ExitProbeResult {
                                    reachable: false, latency_ms: None, exit_ip: None, country: None, error: None
                                })),
                            ),
                        ]);
                    }
                    Ok(_) => {
                        self.set_toast("隧道已断开，系统路由已还原");
                        return Task::perform(backend::fetch_diagnostics(), Message::DiagnosticsLoaded);
                    }
                    Err(e) => self.set_toast(e),
                }
                Task::none()
            }
            Message::SetBypassCn(v) => {
                if self.store.routing.bypass_cn == v {
                    return Task::none();
                }
                self.store.routing.bypass_cn = v;
                let r = self.store.routing.clone();
                Task::perform(backend::apply_routing_now(r), Message::RoutingApplied)
            }
            Message::ToggleStrictDns => {
                self.store.routing.strict_dns = !self.store.routing.strict_dns;
                let r = self.store.routing.clone();
                Task::perform(backend::apply_routing_now(r), Message::RoutingApplied)
            }
            Message::ToggleExitLock => {
                self.store.routing.exit_lock = !self.store.routing.exit_lock;
                let r = self.store.routing.clone();
                Task::perform(backend::apply_routing_now(r), Message::RoutingApplied)
            }
            Message::ToggleBypassLan => {
                self.store.routing.auto_bypass_lan = !self.store.routing.auto_bypass_lan;
                let r = self.store.routing.clone();
                Task::perform(backend::apply_routing_now(r), Message::RoutingApplied)
            }
            Message::ToggleAutoConnect => {
                self.store.routing.auto_connect = !self.store.routing.auto_connect;
                let r = self.store.routing.clone();
                match backend::save_routing_prefs(r) {
                    Ok(s) => {
                        self.store = s;
                        self.set_toast(if self.store.routing.auto_connect {
                            "已开启启动时自动重连"
                        } else {
                            "已关闭自动重连"
                        });
                    }
                    Err(e) => self.set_toast(e),
                }
                Task::none()
            }
            Message::SetSubAutoUpdate(hours) => {
                self.store.routing.sub_auto_update_hours = hours;
                let r = self.store.routing.clone();
                match backend::save_routing_prefs(r) {
                    Ok(s) => {
                        self.store = s;
                        self.set_toast(if hours > 0 {
                            format!("已开启每 {hours} 小时静默刷新订阅")
                        } else {
                            "已关闭定时刷新订阅".to_owned()
                        });
                    }
                    Err(e) => self.set_toast(e),
                }
                Task::none()
            }
            Message::ToggleAllowLan => {
                self.store.routing.allow_lan = !self.store.routing.allow_lan;
                self.lan_ip = backend::detect_lan_ipv4();
                let r = self.store.routing.clone();
                Task::perform(backend::apply_routing_now(r), Message::RoutingApplied)
            }
            Message::ToggleOnlyActiveConns => {
                self.only_active_conns = !self.only_active_conns;
                Task::none()
            }
            Message::ToggleSortConnsTraffic => {
                self.sort_conns_traffic = !self.sort_conns_traffic;
                Task::none()
            }
            Message::ToggleAutoFailover => {
                self.store.routing.auto_failover = !self.store.routing.auto_failover;
                match backend::save_routing_prefs(self.store.routing.clone()) {
                    Ok(s) => {
                        self.store = s;
                        self.set_toast(if self.store.routing.auto_failover {
                            "已开启节点异常自动故障转移"
                        } else {
                            "已关闭自动故障转移"
                        });
                    }
                    Err(e) => self.set_toast(e),
                }
                Task::none()
            }
            Message::ClearNodesClicked => {
                if !self.confirm_clear_nodes {
                    self.confirm_clear_nodes = true;
                    self.set_toast("再次点击“确认清空”将删除全部节点");
                    return Task::none();
                }
                self.confirm_clear_nodes = false;
                match backend::clear_all_nodes() {
                    Ok(s) => {
                        self.store = s;
                        self.latencies.clear();
                        self.set_toast("已清空全部节点");
                    }
                    Err(e) => self.set_toast(e),
                }
                Task::none()
            }
            Message::WebDavUrlChanged(v) => {
                self.webdav.url = v;
                Task::none()
            }
            Message::WebDavUserChanged(v) => {
                self.webdav.username = v;
                Task::none()
            }
            Message::WebDavPassChanged(v) => {
                self.webdav.password = v;
                Task::none()
            }
            Message::WebDavUpload => {
                if self.busy_webdav {
                    return Task::none();
                }
                self.busy_webdav = true;
                self.set_toast("正在上传配置到 WebDAV 云端…");
                let cfg = self.webdav.clone();
                Task::perform(
                    tokio::task::spawn_blocking(move || backend::webdav_sync_upload(cfg)),
                    |r| Message::WebDavUploadDone(r.unwrap_or_else(|e| Err(e.to_string()))),
                )
            }
            Message::WebDavUploadDone(res) => {
                self.busy_webdav = false;
                match res {
                    Ok(url) => self.set_toast(format!("已成功同步至 {url}")),
                    Err(e) => self.set_toast(e),
                }
                Task::none()
            }
            Message::WebDavDownload => {
                if self.busy_webdav {
                    return Task::none();
                }
                self.busy_webdav = true;
                self.set_toast("正在从 WebDAV 拉取并恢复配置…");
                let cfg = self.webdav.clone();
                Task::perform(
                    tokio::task::spawn_blocking(move || backend::webdav_sync_download(cfg)),
                    |r| Message::ImportDone(r.unwrap_or_else(|e| Err(e.to_string()))),
                )
            }
            Message::FocusNodeSearch => {
                self.page = Page::Nodes;
                text_input::focus(self.node_search_id.clone())
            }
            Message::ApplyDomainPreset(preset) => {
                let domains: &[&str] = match preset {
                    "ai" => &[
                        "domain:openai.com",
                        "domain:chatgpt.com",
                        "domain:anthropic.com",
                        "domain:claude.ai",
                        "domain:gemini.google.com",
                    ],
                    "dev" => &[
                        "domain:github.com",
                        "domain:githubusercontent.com",
                        "domain:npmjs.org",
                        "domain:crates.io",
                        "domain:huggingface.co",
                    ],
                    "media" => &[
                        "domain:youtube.com",
                        "domain:googlevideo.com",
                        "domain:netflix.com",
                        "domain:spotify.com",
                    ],
                    _ => &[],
                };
                let all_present = domains
                    .iter()
                    .all(|d| self.store.routing.proxy_domains.iter().any(|x| x == d));
                if all_present {
                    self.store.routing.proxy_domains.retain(|x| !domains.contains(&x.as_str()));
                } else {
                    for d in domains {
                        if !self.store.routing.proxy_domains.iter().any(|x| x == d) {
                            self.store.routing.proxy_domains.push((*d).to_owned());
                        }
                    }
                }
                self.proxy_domains_input = self.store.routing.proxy_domains.join(", ");
                let r = self.store.routing.clone();
                Task::perform(backend::apply_routing_now(r), Message::RoutingApplied)
            }
            Message::SetTheme(t) => {
                self.theme = t;
                self.store.routing.theme = Some(match t {
                    AppTheme::Dark => "dark".to_owned(),
                    AppTheme::Light => "light".to_owned(),
                });
                let _ = backend::save_routing_prefs(self.store.routing.clone());
                Task::none()
            }
            Message::RoutingApplied(res) => {
                match res {
                    Ok(store) => {
                        self.store = store;
                        self.set_toast("分流策略已实时生效（免 UAC）");
                        self.sync_tray_tooltip();
                        return Task::perform(backend::fetch_diagnostics(), Message::DiagnosticsLoaded);
                    }
                    Err(e) => self.set_toast(format!("策略应用失败：{e}")),
                }
                Task::none()
            }
            Message::SwitchNode(id) => {
                if self.switching_id.is_some() {
                    return Task::none();
                }
                self.switching_id = Some(id.clone());
                let r = self.store.routing.clone();
                Task::perform(backend::switch_node_now(id, r), Message::NodeSwitched)
            }
            Message::NodeSwitched(res) => {
                self.switching_id = None;
                match res {
                    Ok(store) => {
                        let name = store
                            .nodes
                            .iter()
                            .find(|n| store.active_id.as_deref() == Some(n.id.as_str()))
                            .map(|n| n.name.clone())
                            .unwrap_or_else(|| "新节点".to_owned());
                        self.store = store;
                        self.set_toast(format!("已切换到 {name}（免 UAC 生效）"));
                        self.sync_tray_tooltip();
                        return Task::perform(backend::fetch_diagnostics(), Message::DiagnosticsLoaded);
                    }
                    Err(e) => self.set_toast(format!("切换失败：{e}")),
                }
                Task::none()
            }
            Message::PingNode(id, host, port) => {
                Task::perform(
                    async move { (id, backend::ping_one(host, port).await) },
                    |(id, ms)| Message::NodePinged(id, ms),
                )
            }
            Message::NodePinged(id, ms) => {
                self.latencies.insert(
                    id,
                    match ms {
                        Some(v) => LatencyState::Ms(v),
                        None => LatencyState::Timeout,
                    },
                );
                Task::none()
            }
            Message::PingAll(auto_select) => {
                if self.busy_ping_all || self.store.nodes.is_empty() {
                    return Task::none();
                }
                self.busy_ping_all = true;
                let nodes = self.store.nodes.clone();
                Task::perform(
                    async move { (backend::ping_all(nodes).await, auto_select) },
                    |(results, auto)| Message::PingAllDone(results, auto),
                )
            }
            Message::PingAllDone(results, auto_select) => {
                self.busy_ping_all = false;
                for r in &results {
                    self.latencies.insert(
                        r.id.clone(),
                        match r.latency_ms {
                            Some(ms) => LatencyState::Ms(ms),
                            None => LatencyState::Timeout,
                        },
                    );
                }
                if auto_select {
                    if let Some(fastest) = results.iter().find(|r| r.latency_ms.is_some()) {
                        return Task::done(Message::SwitchNode(fastest.id.clone()));
                    } else {
                        self.set_toast("全部节点测速超时或不可达");
                    }
                } else {
                    self.set_toast("全部节点测速完成");
                }
                Task::none()
            }
            Message::RemoveNode(id) => {
                match backend::remove_node(id) {
                    Ok(s) => self.store = s,
                    Err(e) => self.set_toast(e),
                }
                Task::none()
            }
            Message::TogglePinNode(id) => {
                match backend::toggle_pin_node(id) {
                    Ok(s) => self.store = s,
                    Err(e) => self.set_toast(e),
                }
                Task::none()
            }
            Message::ToggleOnlyPinned => {
                self.only_pinned = !self.only_pinned;
                Task::none()
            }
            Message::SetDnsServer(dns) => {
                self.store.routing.dns_server = Some(dns);
                let r = self.store.routing.clone();
                Task::perform(backend::apply_routing_now(r), Message::RoutingApplied)
            }
            Message::RunHealthCheck => {
                if self.busy_health {
                    return Task::none();
                }
                self.busy_health = true;
                self.set_toast("正在执行四项网络体检…");
                Task::perform(backend::run_network_health_check(), Message::HealthCheckDone)
            }
            Message::HealthCheckDone(items) => {
                self.busy_health = false;
                let ok_count = items.iter().filter(|(_, ok, _)| *ok).count();
                self.set_toast(format!("网络体检完成：{ok_count}/{} 项正常", items.len()));
                self.health_items = items;
                Task::none()
            }
            Message::RemoveSubscription(id) => {
                match backend::remove_subscription(id.clone()) {
                    Ok(s) => {
                        if self.sub_filter == id {
                            self.sub_filter = "all".to_owned();
                        }
                        self.store = s;
                        self.set_toast("已移除订阅源");
                    }
                    Err(e) => self.set_toast(e),
                }
                Task::none()
            }
            Message::ToggleImportPanel => {
                self.show_import = !self.show_import;
                Task::none()
            }
            Message::SubUrlChanged(v) => {
                self.sub_url_input = v;
                Task::none()
            }
            Message::SubTextChanged(v) => {
                self.sub_text_input = v;
                Task::none()
            }
            Message::FetchSubUrl => {
                let url = self.sub_url_input.trim().to_owned();
                if url.is_empty() {
                    return Task::none();
                }
                self.set_toast("正在拉取订阅…");
                Task::perform(
                    tokio::task::spawn_blocking(move || backend::import_url(url)),
                    |r| Message::ImportDone(r.unwrap_or_else(|e| Err(e.to_string()))),
                )
            }
            Message::ImportSubText => {
                let text = self.sub_text_input.trim().to_owned();
                if text.is_empty() {
                    return Task::none();
                }
                Task::perform(
                    tokio::task::spawn_blocking(move || backend::import_text(text)),
                    |r| Message::ImportDone(r.unwrap_or_else(|e| Err(e.to_string()))),
                )
            }
            Message::PasteImport => clipboard::read().map(Message::ClipboardRead),
            Message::ClipboardRead(opt) => {
                let text = opt.unwrap_or_default().trim().to_owned();
                if text.is_empty() {
                    self.set_toast("剪贴板为空");
                    return Task::none();
                }
                if (text.starts_with("https://") || text.starts_with("http://")) && !text.contains('\n') {
                    self.set_toast("识别到订阅链接，正在拉取…");
                    Task::perform(
                        tokio::task::spawn_blocking(move || backend::import_url(text)),
                        |r| Message::ImportDone(r.unwrap_or_else(|e| Err(e.to_string()))),
                    )
                } else {
                    Task::perform(
                        tokio::task::spawn_blocking(move || backend::import_text(text)),
                        |r| Message::ImportDone(r.unwrap_or_else(|e| Err(e.to_string()))),
                    )
                }
            }
            Message::FileDropped(path) => {
                self.page = Page::Nodes;
                Task::perform(
                    tokio::task::spawn_blocking(move || {
                        let content = std::fs::read_to_string(&path)
                            .map_err(|e| format!("读取拖入文件失败: {e}"))?;
                        backend::import_text(content)
                    }),
                    |r| Message::ImportDone(r.unwrap_or_else(|e| Err(e.to_string()))),
                )
            }
            Message::RefreshAllSubs => {
                self.set_toast("正在刷新全部订阅…");
                Task::perform(
                    tokio::task::spawn_blocking(backend::refresh_all_subscriptions),
                    |r| Message::ImportDone(r.unwrap_or_else(|e| Err(e.to_string()))),
                )
            }
            Message::ImportDone(res) => {
                self.busy_webdav = false;
                match res {
                    Ok(store) => {
                        let count = store.nodes.len();
                        self.store = store;
                        self.sub_url_input.clear();
                        self.sub_text_input.clear();
                        self.show_import = false;
                        self.set_toast(format!("导入成功，当前共 {count} 个节点"));
                        self.sync_tray_tooltip();
                    }
                    Err(e) => self.set_toast(e),
                }
                Task::none()
            }
            Message::NodeSearchChanged(v) => {
                self.node_search = v;
                Task::none()
            }
            Message::ActSearchChanged(v) => {
                self.act_search = v;
                Task::none()
            }
            Message::SetProtoFilter(p) => {
                self.proto_filter = p;
                Task::none()
            }
            Message::SetRegionFilter(r) => {
                self.region_filter = r;
                Task::none()
            }
            Message::SetSubFilter(s) => {
                self.sub_filter = if self.sub_filter == s { "all".to_owned() } else { s };
                Task::none()
            }
            Message::ToggleSortLatency => {
                self.sort_by_latency = !self.sort_by_latency;
                Task::none()
            }
            Message::ToggleHideTimeout => {
                self.hide_timeout = !self.hide_timeout;
                Task::none()
            }
            Message::ProbeExit => {
                if self.busy_probe {
                    return Task::none();
                }
                self.busy_probe = true;
                Task::perform(
                    tokio::task::spawn_blocking(backend::probe_exit_sync),
                    |r| Message::ExitProbed(r.unwrap_or(ExitProbeResult {
                        reachable: false, latency_ms: None, exit_ip: None, country: None, error: Some("探测任务异常".to_owned())
                    })),
                )
            }
            Message::ExitProbed(res) => {
                self.busy_probe = false;
                if res.reachable {
                    self.set_toast(format!(
                        "真实出口：{}（{} · {} ms）",
                        res.exit_ip.as_deref().unwrap_or("-"),
                        res.country.as_deref().unwrap_or("-"),
                        res.latency_ms.unwrap_or(0)
                    ));
                } else {
                    self.set_toast(res.error.clone().unwrap_or_else(|| "出口检测失败".to_owned()));
                }
                self.exit_probe = Some(res);
                Task::none()
            }
            Message::RunSpeedTest => {
                if self.busy_speed {
                    return Task::none();
                }
                self.busy_speed = true;
                self.set_toast("正在执行 10MB 真实下行测速…");
                Task::perform(
                    tokio::task::spawn_blocking(backend::speed_test_sync),
                    |r| Message::SpeedTested(r.unwrap_or(SpeedTestResult {
                        ok: false, mbps: 0.0, bytes: 0, elapsed_ms: 0, error: Some("测速任务异常".to_owned())
                    })),
                )
            }
            Message::SpeedTested(res) => {
                self.busy_speed = false;
                if res.ok {
                    self.set_toast(format!("10MB 真实下行：{:.1} MB/s（{} ms）", res.mbps, res.elapsed_ms));
                } else {
                    self.set_toast(res.error.clone().unwrap_or_else(|| "测速失败".to_owned()));
                }
                self.speed_result = Some(res);
                Task::none()
            }
            Message::SetupAll => {
                if self.busy_setup {
                    return Task::none();
                }
                self.busy_setup = true;
                self.set_toast("正在单次授权安装所需组件…");
                Task::perform(
                    tokio::task::spawn_blocking(backend::setup_all_elevated),
                    |r| Message::SetupDone(r.unwrap_or_else(|e| Err(e.to_string()))),
                )
            }
            Message::SettingsLoaded(snap) => {
                self.env_status = snap.env_status;
                self.sysproxy = snap.sysproxy;
                self.autostart = snap.autostart;
                self.git_proxy = snap.git_proxy;
                Task::none()
            }
            Message::SetupDone(res) => {
                self.busy_setup = false;
                self.env_status = backend::environment_status();
                match res {
                    Ok(msg) => {
                        self.setup_error = None;
                        self.set_toast(msg);
                    }
                    Err(e) => {
                        self.setup_error = Some(e.clone());
                        self.set_toast(e);
                    }
                }
                Task::perform(backend::fetch_diagnostics(), Message::DiagnosticsLoaded)
            }
            Message::ToggleAutostart => {
                let target = !self.autostart;
                Task::perform(
                    tokio::task::spawn_blocking(move || backend::autostart_set(target)),
                    |r| Message::AutostartDone(r.unwrap_or_else(|e| Err(e.to_string()))),
                )
            }
            Message::AutostartDone(res) => {
                match res {
                    Ok(on) => {
                        self.autostart = on;
                        self.set_toast(if on { "已开启开机静默自启" } else { "已关闭开机自启" });
                    }
                    Err(e) => self.set_toast(e),
                }
                Task::none()
            }
            Message::SysProxyInputChanged(v) => {
                self.sysproxy_input = v;
                Task::none()
            }
            Message::SysProxyEnable => {
                let addr = self.sysproxy_input.clone();
                Task::perform(
                    tokio::task::spawn_blocking(move || backend::sysproxy_enable(addr)),
                    |r| Message::SysProxyUpdated(r.unwrap_or_else(|e| Err(e.to_string()))),
                )
            }
            Message::SysProxyDisable => Task::perform(
                tokio::task::spawn_blocking(backend::sysproxy_disable),
                |r| Message::SysProxyUpdated(r.unwrap_or_else(|e| Err(e.to_string()))),
            ),
            Message::SysProxyUpdated(res) => {
                match res {
                    Ok(sp) => {
                        self.set_toast(if sp.journal_active { "已接管当前用户系统代理" } else { "已还原系统代理" });
                        self.sysproxy = Some(sp);
                    }
                    Err(e) => self.set_toast(e),
                }
                Task::none()
            }
            Message::UwpExempt => Task::perform(
                tokio::task::spawn_blocking(backend::uwp_exempt),
                |r| Message::UwpUpdated(r.unwrap_or_else(|e| Err(e.to_string()))),
            ),
            Message::UwpRestore => Task::perform(
                tokio::task::spawn_blocking(backend::uwp_restore),
                |r| Message::UwpUpdated(r.unwrap_or_else(|e| Err(e.to_string()))),
            ),
            Message::UwpUpdated(res) => {
                match res {
                    Ok(u) => {
                        self.uwp_text = format!(
                            "已豁免 {}/{} 个 UWP 容器（Netd 新增 {}）",
                            u.currently_exempt, u.total_containers, u.added_by_netd
                        );
                        self.set_toast("UWP 回环豁免状态已更新");
                    }
                    Err(e) => self.set_toast(e),
                }
                Task::none()
            }
            Message::DirectDomainsChanged(v) => {
                self.direct_domains_input = v;
                Task::none()
            }
            Message::ProxyDomainsChanged(v) => {
                self.proxy_domains_input = v;
                Task::none()
            }
            Message::SaveCustomDomains => {
                let parse = |s: &str| -> Vec<String> {
                    s.split(|c: char| c == ',' || c.is_whitespace())
                        .map(str::trim)
                        .filter(|x| !x.is_empty())
                        .map(str::to_owned)
                        .collect()
                };
                self.store.routing.direct_domains = parse(&self.direct_domains_input);
                self.store.routing.proxy_domains = parse(&self.proxy_domains_input);
                let r = self.store.routing.clone();
                Task::perform(backend::apply_routing_now(r), Message::RoutingApplied)
            }
            Message::CopyShell(label, snippet) => {
                self.set_toast(format!("已复制 {label} 代理命令到剪贴板"));
                clipboard::write(snippet)
            }
            Message::GitProxyEnable => {
                let url = format!("socks5h://{}", self.sysproxy_input.trim());
                Task::perform(
                    tokio::task::spawn_blocking(move || backend::git_proxy_set(Some(url))),
                    |r| Message::GitProxyUpdated(r.unwrap_or_else(|e| Err(e.to_string()))),
                )
            }
            Message::GitProxyClear => Task::perform(
                tokio::task::spawn_blocking(|| backend::git_proxy_set(None)),
                |r| Message::GitProxyUpdated(r.unwrap_or_else(|e| Err(e.to_string()))),
            ),
            Message::GitProxyUpdated(res) => {
                match res {
                    Ok(val) => {
                        self.set_toast(if val.is_some() { "已启用 Git 全局代理" } else { "已清除 Git 全局代理" });
                        self.git_proxy = val;
                    }
                    Err(e) => self.set_toast(e),
                }
                Task::none()
            }
            Message::BackupProfiles => {
                match backend::export_backup() {
                    Ok(p) => self.set_toast(format!("已备份至 {p}")),
                    Err(e) => self.set_toast(e),
                }
                Task::none()
            }
            Message::RestoreBackup => {
                match backend::restore_default_backup() {
                    Ok(s) => {
                        let n = s.nodes.len();
                        self.store = s;
                        self.set_toast(format!("已从备份恢复 {n} 个节点"));
                    }
                    Err(e) => self.set_toast(e),
                }
                Task::none()
            }
            Message::OpenDataDir => {
                if let Err(e) = backend::open_data_dir() {
                    self.set_toast(e);
                }
                Task::none()
            }
            Message::CheckUpdates => {
                self.set_toast("正在检查 GitHub 新版本…");
                Task::perform(
                    tokio::task::spawn_blocking(backend::check_updates_sync),
                    |r| Message::UpdatesChecked(r.unwrap_or_else(|e| Err(e.to_string()))),
                )
            }
            Message::UpdatesChecked(res) => {
                match res {
                    Ok(info) => {
                        if info.update_available {
                            self.set_toast(format!("发现新版本 v{}", info.latest_version));
                        } else {
                            self.set_toast(format!("当前已是最新版本 v{}", info.current_version));
                        }
                        self.update_info = Some(info);
                    }
                    Err(e) => self.set_toast(e),
                }
                Task::none()
            }
            Message::OpenReleaseUrl => {
                if let Some(ref info) = self.update_info {
                    if let Err(e) = backend::open_release_url(&info.release_url) {
                        self.set_toast(e);
                    }
                }
                Task::none()
            }
            Message::ExportSupportBundle => Task::perform(
                backend::export_support_bundle(),
                |res| match res {
                    Ok(p) => Message::Toast(format!("诊断包已导出至 {p}")),
                    Err(e) => Message::Toast(e),
                },
            ),
            Message::RecoverNetwork => Task::perform(
                backend::netd_recover(),
                |res| match res {
                    Ok(_) => Message::Toast("已完成网络状态恢复与清理".to_owned()),
                    Err(e) => Message::Toast(e),
                },
            ),
            Message::Toast(m) => {
                self.set_toast(m);
                Task::none()
            }
        }
    }

    fn view(&self) -> Element<'_, Message> {
        let p = self.theme.palette();
        let sidebar = self.view_sidebar(p);
        let content: Element<'_, Message> = match self.page {
            Page::Home => self.view_home(p),
            Page::Nodes => self.view_nodes(p),
            Page::Activity => self.view_activity(p),
            Page::Settings => self.view_settings(p),
        };

        let mut main_col = column![scrollable(container(content).padding(24).width(Length::Fill)).height(Length::Fill)];
        if let Some((ref msg, _)) = self.toast {
            main_col = main_col.push(
                container(
                    text(msg.as_str()).size(13).color(p.text),
                )
                .padding([10, 16])
                .width(Length::Fill)
                .style(card_style(p)),
            );
        }

        row![
            sidebar,
            container(main_col)
                .width(Length::Fill)
                .height(Length::Fill)
                .style(main_bg_style(p))
        ]
        .width(Length::Fill)
        .height(Length::Fill)
        .into()
    }

    fn view_sidebar(&self, p: Palette) -> Element<'_, Message> {
        let phase = self.diag.as_ref().map(|d| d.phase);
        let (dot_color, status_text) = match phase {
            Some(Phase::Active) => (p.green, "隧道运行中"),
            Some(Phase::Idle) => (p.text_muted, "服务就绪 · 未连接"),
            Some(Phase::Preparing) => (p.amber, "正在启动…"),
            Some(Phase::Restoring) => (p.amber, "正在断开…"),
            None => (p.red, "守护服务离线"),
        };

        let bold = Font {
            weight: font::Weight::Bold,
            ..Font::with_name("Microsoft YaHei UI")
        };
        let nav_btn = |icon_el: Element<'static, Message>, label: String, badge: Option<String>, page: Page| {
            let active = self.page == page;
            let mut r = row![
                icon_el,
                text(label).size(13.5).font(if active { bold } else { Font::with_name("Microsoft YaHei UI") }),
            ]
            .spacing(10)
            .align_y(Alignment::Center);
            if let Some(b) = badge {
                r = r.push(Space::with_width(Length::Fill)).push(
                    container(text(b).size(11).color(if active { p.accent } else { p.text_muted }))
                        .padding([1, 7])
                        .style(badge_style(
                            if active { p.accent_soft } else { p.recessed },
                            if active { p.accent } else { p.text_muted },
                        )),
                );
            }
            button(r)
                .padding([10, 12])
                .width(Length::Fill)
                .style(nav_button_style(p, active))
                .on_press(Message::SwitchPage(page))
        };

        let sessions = self.diag.as_ref().map_or(0, |d| d.active_sessions);
        let nav_color = |pg: Page| if self.page == pg { p.accent } else { p.text_secondary };

        container(
            column![
                row![
                    container(icons::shield_logo(20.0, iced::Color::WHITE))
                        .padding(8)
                        .style(logo_badge_style(p)),
                    column![
                        text("Netd").size(17).font(bold).color(p.text),
                        text(format!("v{} · Native GPU", env!("CARGO_PKG_VERSION")))
                            .size(11)
                            .color(p.text_muted),
                    ]
                    .spacing(1)
                ]
                .spacing(11)
                .align_y(Alignment::Center),
                Space::with_height(20),
                nav_btn(icons::home(16.0, nav_color(Page::Home)).into(), "总览".to_owned(), None, Page::Home),
                nav_btn(icons::globe(16.0, nav_color(Page::Nodes)).into(), "节点".to_owned(), Some(self.store.nodes.len().to_string()), Page::Nodes),
                nav_btn(icons::activity(16.0, nav_color(Page::Activity)).into(), "连接".to_owned(), (sessions > 0).then(|| sessions.to_string()), Page::Activity),
                nav_btn(icons::settings(16.0, nav_color(Page::Settings)).into(), "设置".to_owned(), None, Page::Settings),
                Space::with_height(Length::Fill),
                container(Space::with_height(1)).width(Length::Fill).style(divider_style(p)),
                Space::with_height(10),
                row![
                    text("●").size(11).color(dot_color),
                    text(status_text).size(12).color(p.text_secondary),
                    Space::with_width(Length::Fill),
                    button(if self.theme == AppTheme::Dark {
                        icons::sun(14.0, p.text_secondary)
                    } else {
                        icons::moon(14.0, p.text_secondary)
                    })
                    .padding(5)
                    .style(nav_button_style(p, false))
                    .on_press(Message::SetTheme(if self.theme == AppTheme::Dark {
                        AppTheme::Light
                    } else {
                        AppTheme::Dark
                    })),
                ]
                .spacing(7)
                .align_y(Alignment::Center),
                row![
                    text(format!("↓ {}/s", format_bytes(self.rx_speed as u64)))
                        .size(11)
                        .color(p.green),
                    Space::with_width(Length::Fill),
                    text(format!("↑ {}/s", format_bytes(self.tx_speed as u64)))
                        .size(11)
                        .color(p.accent),
                ]
            ]
            .spacing(6),
        )
        .padding(16)
        .width(204)
        .height(Length::Fill)
        .style(sidebar_style(p))
        .into()
    }

    fn view_home(&self, p: Palette) -> Element<'_, Message> {
        let bold = bold_font();
        let mut col = column![].spacing(16).max_width(940);

        let phase = self.diag.as_ref().map(|d| d.phase);
        let is_active = phase == Some(Phase::Active);
        let is_busy = self.busy_power || matches!(phase, Some(Phase::Preparing | Phase::Restoring));
        let (title, sub, uptime_txt) = match phase {
            Some(Phase::Active) => (
                "已连接 · 系统级保护中",
                "全部系统流量已通过 Wintun 安全转发",
                format!("已运行 {}", format_uptime(self.diag.as_ref().map_or(0, |d| d.uptime_secs))),
            ),
            Some(Phase::Preparing) => ("正在建立 TUN 隧道…", "请稍候片刻", "启动中".to_owned()),
            Some(Phase::Restoring) => ("正在还原系统路由…", "请稍候片刻", "断开中".to_owned()),
            Some(Phase::Idle) => ("未连接", "点击下方电源键一键开启系统级 TUN 隧道", "待机".to_owned()),
            None => ("守护服务未运行", "请点击初始化按钮或检查 Windows 服务 NetdService", "离线".to_owned()),
        };

        // Top Header Row: Title + Segmented Route Mode Switch
        col = col.push(
            row![
                column![
                    text("控制总览").size(20).font(bold).color(p.text),
                    text(sub).size(12).color(p.text_secondary),
                ]
                .spacing(2)
                .width(Length::Fill),
                container(
                    row![
                        button(text("规则分流").size(12.5))
                            .padding([6, 14])
                            .style(seg_btn_style(p, self.store.routing.bypass_cn))
                            .on_press(Message::SetBypassCn(true)),
                        button(text("全局代理").size(12.5))
                            .padding([6, 14])
                            .style(seg_btn_style(p, !self.store.routing.bypass_cn))
                            .on_press(Message::SetBypassCn(false)),
                    ]
                    .spacing(3),
                )
                .padding(3)
                .style(segmented_wrap_style(p)),
            ]
            .spacing(12)
            .align_y(Alignment::Center),
        );

        // Conditional Setup Notice Card
        if !self.env_status.wintun_ready || !self.env_status.xray_ready {
            let mut pills = row![].spacing(6);
            if !self.env_status.wintun_ready {
                pills = pills.push(
                    container(text("Wintun 缺失").size(11).color(p.amber))
                        .padding([2, 8])
                        .style(badge_style(p.amber_soft, p.amber)),
                );
            }
            if !self.env_status.xray_ready {
                pills = pills.push(
                    container(text("Xray 缺失").size(11).color(p.amber))
                        .padding([2, 8])
                        .style(badge_style(p.amber_soft, p.amber)),
                );
            }
            let desc_text = self
                .setup_error
                .as_deref()
                .unwrap_or("点击右侧单次管理员授权，自动下载校验组件并拉起 NetdService。");
            let desc_color = if self.setup_error.is_some() { p.red } else { p.text_secondary };

            col = col.push(
                container(
                    row![
                        icons::alert(20.0, p.amber),
                        column![
                            row![
                                text("运行组件初始化").size(13.5).font(bold).color(p.text),
                                pills,
                            ]
                            .spacing(8)
                            .align_y(Alignment::Center),
                            text(desc_text).size(12).color(desc_color),
                        ]
                        .spacing(4)
                        .width(Length::Fill),
                        button(text(if self.busy_setup { "正在下载安装…" } else { "一键安装并启动" }).size(12.5))
                            .padding([8, 14])
                            .style(primary_btn_style(p))
                            .on_press_maybe((!self.busy_setup).then_some(Message::SetupAll)),
                    ]
                    .spacing(12)
                    .align_y(Alignment::Center),
                )
                .padding([13, 18])
                .width(Length::Fill)
                .style(banner_style(p)),
            );
        }

        // BENTO ROW 1: Left Power Dial Card + Right Active Node & Real Exit Card
        let power_icon_color = if is_active || is_busy { iced::Color::WHITE } else { p.text };
        let power_btn = container(
            button(
                container(icons::power(32.0, power_icon_color))
                    .width(Length::Fill)
                    .height(Length::Fill)
                    .center_x(Length::Fill)
                    .center_y(Length::Fill),
            )
            .width(84)
            .height(84)
            .style(power_btn_style(p, is_active, is_busy))
            .on_press(Message::TogglePower),
        )
        .padding(8)
        .style(power_halo_style(p, is_active, is_busy));

        let left_card = container(
            column![
                row![
                    power_btn,
                    column![
                        text(title).size(19).font(bold).color(p.text),
                        row![
                            container(text(uptime_txt).size(11).color(if is_active { p.green } else { p.text_secondary }))
                                .padding([3, 9])
                                .style(badge_style(if is_active { p.green_soft } else { p.recessed }, if is_active { p.green } else { p.text_secondary })),
                            container(text(self.diag.as_ref().and_then(|d| d.engine.as_deref()).unwrap_or("Wintun")).size(11).color(p.text_secondary))
                                .padding([3, 9])
                                .style(recessed_style(p)),
                        ]
                        .spacing(6),
                    ]
                    .spacing(8)
                    .width(Length::Fill),
                ]
                .spacing(16)
                .align_y(Alignment::Center),
                container(Space::with_height(1)).width(Length::Fill).style(divider_style(p)),
                row![
                    button(
                        row![
                            icons::shield(14.0, if self.store.routing.strict_dns { p.green } else { p.text_muted }),
                            text("防 DNS 泄漏").size(12.5),
                        ]
                        .spacing(6)
                        .align_y(Alignment::Center),
                    )
                    .padding([7, 12])
                    .width(Length::Fill)
                    .style(toggle_pill_style(p, self.store.routing.strict_dns))
                    .on_press(Message::ToggleStrictDns),
                    button(
                        row![
                            icons::lock(14.0, if self.store.routing.exit_lock { p.green } else { p.text_muted }),
                            text("出口锁定").size(12.5),
                        ]
                        .spacing(6)
                        .align_y(Alignment::Center),
                    )
                    .padding([7, 12])
                    .width(Length::Fill)
                    .style(toggle_pill_style(p, self.store.routing.exit_lock))
                    .on_press(Message::ToggleExitLock),
                ]
                .spacing(8),
            ]
            .spacing(14),
        )
        .padding(18)
        .width(Length::FillPortion(11))
        .style(hero_card_style(p, is_active));

        let active_node = self
            .store
            .nodes
            .iter()
            .find(|n| self.store.active_id.as_deref() == Some(n.id.as_str()));

        let exit_summary = match &self.exit_probe {
            Some(r) if r.reachable => format!(
                "{} · {} · {} ms",
                r.exit_ip.as_deref().unwrap_or("-"),
                r.country.as_deref().unwrap_or("-"),
                r.latency_ms.unwrap_or(0)
            ),
            Some(_) => "出口不可达".to_owned(),
            None => "点击下方按钮验证真实出口".to_owned(),
        };

        let mut exit_row = row![
            text(exit_summary).size(12).color(p.text_secondary).width(Length::Fill),
        ]
        .spacing(6)
        .align_y(Alignment::Center);
        if let Some(ref s) = self.speed_result {
            if s.ok {
                exit_row = exit_row.push(
                    container(text(format!("{:.1} MB/s", s.mbps)).size(11).font(bold).color(p.green))
                        .padding([2, 8])
                        .style(badge_style(p.green_soft, p.green)),
                );
            }
        }

        let right_card = container(
            column![
                row![
                    text("当前节点与出口").size(12).color(p.text_muted),
                    Space::with_width(Length::Fill),
                    button(text("切换节点 →").size(12).color(p.accent))
                        .padding([2, 6])
                        .style(nav_button_style(p, false))
                        .on_press(Message::SwitchPage(Page::Nodes)),
                ]
                .align_y(Alignment::Center),
                text(active_node.map_or("尚未选择节点", |n| n.name.as_str()))
                    .size(16)
                    .font(bold)
                    .color(p.text),
                text(active_node.map_or_else(
                    || "前往节点页粘贴订阅或拖入 Clash YAML".to_owned(),
                    |n| format!("{} · {} · {}:{}", detect_region(&n.name), proto_label(&n.kind), n.host, n.port)
                ))
                .size(12)
                .color(p.text_muted),
                container(Space::with_height(1)).width(Length::Fill).style(divider_style(p)),
                exit_row,
                row![
                    button(
                        row![
                            icons::refresh(13.0, p.text_secondary),
                            text(if self.busy_probe { "检测中…" } else { "检测出口" }).size(12),
                        ]
                        .spacing(5)
                        .align_y(Alignment::Center),
                    )
                    .padding([6, 11])
                    .width(Length::Fill)
                    .style(secondary_btn_style(p))
                    .on_press_maybe((!self.busy_probe).then_some(Message::ProbeExit)),
                    button(
                        row![
                            icons::zap(13.0, p.amber),
                            text(if self.busy_speed { "测速中…" } else { "10MB 测速" }).size(12),
                        ]
                        .spacing(5)
                        .align_y(Alignment::Center),
                    )
                    .padding([6, 11])
                    .width(Length::Fill)
                    .style(secondary_btn_style(p))
                    .on_press_maybe((!self.busy_speed).then_some(Message::RunSpeedTest)),
                ]
                .spacing(8),
            ]
            .spacing(10),
        )
        .padding(18)
        .width(Length::FillPortion(9))
        .style(card_style(p));

        col = col.push(row![left_card, right_card].spacing(14));

        // BENTO ROW 2: Live Telemetry & Smooth Bezier Sparkline
        let rx_total = self.diag.as_ref().map_or(0, |d| d.rx_bytes);
        let tx_total = self.diag.as_ref().map_or(0, |d| d.tx_bytes);
        let sessions = self.diag.as_ref().map_or(0, |d| d.active_sessions);

        let kpi = |label: &'static str, val: String, color: iced::Color| {
            container(
                column![
                    text(label).size(11).color(p.text_muted),
                    text(val).size(15).font(bold).color(color),
                ]
                .spacing(3),
            )
            .padding([10, 14])
            .width(Length::Fill)
            .style(recessed_style(p))
        };

        let chart = canvas(TrafficSparkline {
            rx: self.rx_history.clone(),
            tx: self.tx_history.clone(),
            palette: p,
        })
        .width(Length::Fill)
        .height(126);

        col = col.push(
            container(
                column![
                    row![
                        kpi("实时下载", format!("↓ {}/s", format_bytes(self.rx_speed as u64)), p.green),
                        kpi("实时上传", format!("↑ {}/s", format_bytes(self.tx_speed as u64)), p.accent),
                        kpi("累计流量", format!("{} / {}", format_bytes(rx_total), format_bytes(tx_total)), p.text),
                        kpi("活跃连接", sessions.to_string(), p.text),
                    ]
                    .spacing(10),
                    container(chart).padding(4).width(Length::Fill).style(recessed_style(p)),
                ]
                .spacing(12),
            )
            .padding(18)
            .width(Length::Fill)
            .style(card_style(p)),
        );

        col.into()
    }

    fn view_nodes(&self, p: Palette) -> Element<'_, Message> {
        let mut col = column![].spacing(14).max_width(920);

        let reachable = self
            .store
            .nodes
            .iter()
            .filter(|n| matches!(self.latencies.get(&n.id), Some(LatencyState::Ms(_))))
            .count();
        let sub_text = if reachable > 0 {
            format!("共 {} 个节点 · 已测可用 {} 个（点击卡片免 UAC 即时切换，支持直接拖入 YAML 文件）", self.store.nodes.len(), reachable)
        } else {
            format!("共 {} 个节点（点击任意卡片免 UAC 即时切换，支持拖入 Clash YAML 文件）", self.store.nodes.len())
        };

        let bold = Font {
            weight: font::Weight::Bold,
            ..Font::with_name("Microsoft YaHei UI")
        };
        col = col.push(
            column![
                row![
                    column![
                        text("节点与订阅").size(20).font(bold).color(p.text),
                        text(sub_text).size(12).color(p.text_secondary),
                    ]
                    .spacing(3)
                    .width(Length::Fill),
                    button(text("自动选最快").size(12.5))
                        .padding([7, 14])
                        .style(primary_btn_style(p))
                        .on_press_maybe((!self.busy_ping_all).then_some(Message::PingAll(true))),
                ]
                .spacing(10)
                .align_y(Alignment::Center),
                row![
                    button(row![icons::clipboard(13.0, p.text_secondary), text("剪贴板导入").size(12)].spacing(5).align_y(Alignment::Center))
                        .padding([6, 12])
                        .style(secondary_btn_style(p))
                        .on_press(Message::PasteImport),
                    button(text("+ 手动导入").size(12))
                        .padding([6, 12])
                        .style(secondary_btn_style(p))
                        .on_press(Message::ToggleImportPanel),
                    button(text(if self.busy_ping_all { "测速中…" } else { "全部测速" }).size(12))
                        .padding([6, 12])
                        .style(secondary_btn_style(p))
                        .on_press_maybe((!self.busy_ping_all).then_some(Message::PingAll(false))),
                    button(text(if self.confirm_clear_nodes { "确认清空?" } else { "清空节点" }).size(12))
                        .padding([6, 12])
                        .style(danger_btn_style(p))
                        .on_press(Message::ClearNodesClicked),
                ]
                .spacing(8)
                .wrap(),
            ]
            .spacing(10),
        );

        // Collapsible Import Drawer
        if self.show_import {
            let drawer = container(
                column![
                    row![
                        text_input("粘贴订阅链接（支持 Clash YAML / Base64 / URI）", &self.sub_url_input)
                            .on_input(Message::SubUrlChanged)
                            .on_submit(Message::FetchSubUrl)
                            .padding(9)
                            .style(input_style(p))
                            .width(Length::Fill),
                        button(text("拉取订阅").size(13))
                            .padding([9, 14])
                            .style(primary_btn_style(p))
                            .on_press(Message::FetchSubUrl),
                    ]
                    .spacing(8),
                    row![
                        text_input("或粘贴节点链接 / Clash YAML / Base64 文本…", &self.sub_text_input)
                            .on_input(Message::SubTextChanged)
                            .on_submit(Message::ImportSubText)
                            .padding(9)
                            .style(input_style(p))
                            .width(Length::Fill),
                        button(text("解析导入").size(13))
                            .padding([9, 14])
                            .style(secondary_btn_style(p))
                            .on_press(Message::ImportSubText),
                    ]
                    .spacing(8),
                ]
                .spacing(10),
            )
            .padding(16)
            .width(Length::Fill)
            .style(card_style(p));
            col = col.push(drawer);
        }

        // Saved Subscriptions with Traffic & Expiry
        if !self.store.subscriptions.is_empty() {
            let mut sub_row = row![].spacing(8).align_y(Alignment::Center);
            for s in &self.store.subscriptions {
                let mut label = s.name.clone();
                if let Some(ref t) = s.traffic {
                    if t.total > 0 {
                        let used = t.upload + t.download;
                        label = format!("{}  ({}/{})", s.name, format_bytes(used), format_bytes(t.total));
                    }
                }
                let active = self.sub_filter == s.id;
                sub_row = sub_row.push(
                    row![
                        button(text(label).size(12))
                            .padding([5, 10])
                            .style(pill_btn_style(p, active))
                            .on_press(Message::SetSubFilter(s.id.clone())),
                        button(text("×").size(12))
                            .padding([5, 7])
                            .style(secondary_btn_style(p))
                            .on_press(Message::RemoveSubscription(s.id.clone())),
                    ]
                    .spacing(2),
                );
            }
            sub_row = sub_row.push(Space::with_width(Length::Fill));
            sub_row = sub_row.push(
                button(text("刷新全部订阅").size(12))
                    .padding([6, 11])
                    .style(secondary_btn_style(p))
                    .on_press(Message::RefreshAllSubs),
            );
            col = col.push(
                container(sub_row)
                    .padding([10, 14])
                    .width(Length::Fill)
                    .style(card_style(p)),
            );
        }

        // Dedicated full-width search bar (zero overlap!)
        col = col.push(
            text_input("搜索节点名称或服务器地址… (Ctrl+K)", &self.node_search)
                .id(self.node_search_id.clone())
                .on_input(Message::NodeSearchChanged)
                .padding(9)
                .style(input_style(p))
                .width(Length::Fill),
        );

        // Wrapped protocol & quick-filter pills
        let mut proto_row = row![].spacing(6);
        for (key, lbl) in [
            ("all", "全部"),
            ("vless", "VLESS"),
            ("vmess", "VMess"),
            ("trojan", "Trojan"),
            ("shadowsocks", "SS"),
            ("socks5", "SOCKS5"),
        ] {
            proto_row = proto_row.push(
                button(text(lbl).size(12))
                    .padding([5, 11])
                    .style(pill_btn_style(p, self.proto_filter == key))
                    .on_press(Message::SetProtoFilter(key.to_owned())),
            );
        }
        proto_row = proto_row.push(
            button(text("按延迟排序").size(12))
                .padding([5, 11])
                .style(pill_btn_style(p, self.sort_by_latency))
                .on_press(Message::ToggleSortLatency),
        );
        proto_row = proto_row.push(
            button(text("★ 收藏").size(12))
                .padding([5, 11])
                .style(pill_btn_style(p, self.only_pinned))
                .on_press(Message::ToggleOnlyPinned),
        );
        proto_row = proto_row.push(
            button(text("隐藏超时").size(12))
                .padding([5, 11])
                .style(pill_btn_style(p, self.hide_timeout))
                .on_press(Message::ToggleHideTimeout),
        );
        col = col.push(proto_row.wrap());

        // Auto-detected Region Filter Pills
        let mut region_counts: HashMap<&'static str, usize> = HashMap::new();
        for n in &self.store.nodes {
            *region_counts.entry(detect_region(&n.name)).or_insert(0) += 1;
        }
        let region_order = ["香港", "台湾", "日本", "新加坡", "美国", "韩国", "欧洲", "其他"];
        let active_regions: Vec<&'static str> = region_order
            .into_iter()
            .filter(|r| region_counts.contains_key(r))
            .collect();
        if active_regions.len() > 1 {
            let mut rrow = row![
                button(text(format!("全部地区 ({})", self.store.nodes.len())).size(12))
                    .padding([5, 10])
                    .style(pill_btn_style(p, self.region_filter == "all"))
                    .on_press(Message::SetRegionFilter("all".to_owned())),
            ]
            .spacing(6);
            for r in active_regions {
                let c = region_counts[r];
                rrow = rrow.push(
                    button(text(format!("{r} ({c})")).size(12))
                        .padding([5, 10])
                        .style(pill_btn_style(p, self.region_filter == r))
                        .on_press(Message::SetRegionFilter(r.to_owned())),
                );
            }
            col = col.push(rrow);
        }

        // Filter & Sort Nodes
        let q = self.node_search.trim().to_ascii_lowercase();
        let mut filtered: Vec<&NodeProfile> = self
            .store
            .nodes
            .iter()
            .filter(|n| {
                if self.proto_filter != "all" && proto_key(&n.kind) != self.proto_filter {
                    return false;
                }
                if self.region_filter != "all" && detect_region(&n.name) != self.region_filter {
                    return false;
                }
                if self.sub_filter != "all" && n.source_id.as_deref() != Some(self.sub_filter.as_str()) {
                    return false;
                }
                if self.only_pinned && !self.store.pinned_ids.iter().any(|p| p == &n.id) {
                    return false;
                }
                if self.hide_timeout && self.latencies.get(&n.id) == Some(&LatencyState::Timeout) {
                    return false;
                }
                if !q.is_empty() {
                    let hay = format!("{} {} {}", n.name, n.host, n.port).to_ascii_lowercase();
                    if !hay.contains(&q) {
                        return false;
                    }
                }
                true
            })
            .collect();

        filtered.sort_by_key(|n| {
            let pinned_rank = if self.store.pinned_ids.iter().any(|p| p == &n.id) { 0u8 } else { 1u8 };
            let lat_rank = if self.sort_by_latency {
                match self.latencies.get(&n.id) {
                    Some(LatencyState::Ms(ms)) => *ms,
                    None => 500_000,
                    Some(LatencyState::Timeout) => 999_999,
                }
            } else {
                0
            };
            (pinned_rank, lat_rank)
        });

        if filtered.is_empty() {
            col = col.push(
                container(
                    column![
                        text("暂无匹配的节点").size(15).color(p.text),
                        text("点击“剪贴板导入”、“+ 手动导入”，或直接将 Clash YAML 文件拖入窗口。").size(12).color(p.text_muted),
                    ]
                    .spacing(6)
                    .align_x(Alignment::Center),
                )
                .padding(40)
                .width(Length::Fill)
                .center_x(Length::Fill)
                .style(card_style(p)),
            );
        } else {
            // 2-Column Node Card Grid
            for pair in filtered.chunks(2) {
                let mut r = row![].spacing(12);
                for node in pair {
                    r = r.push(self.view_node_card(p, node));
                }
                if pair.len() == 1 {
                    r = r.push(Space::with_width(Length::Fill));
                }
                col = col.push(r);
            }
        }

        col.into()
    }

    fn view_node_card<'a>(&self, p: Palette, node: &'a NodeProfile) -> Element<'a, Message> {
        let is_active = self.store.active_id.as_deref() == Some(node.id.as_str());
        let is_switching = self.switching_id.as_deref() == Some(node.id.as_str());

        let (lat_text, lat_color) = match self.latencies.get(&node.id) {
            Some(LatencyState::Ms(ms)) if *ms < 130 => (format!("{ms} ms"), p.green),
            Some(LatencyState::Ms(ms)) if *ms < 280 => (format!("{ms} ms"), p.amber),
            Some(LatencyState::Ms(ms)) => (format!("{ms} ms"), p.red),
            Some(LatencyState::Timeout) => ("超时".to_owned(), p.red),
            None => ("测速".to_owned(), p.text_muted),
        };

        let mut top = row![text(&node.name).size(14).color(p.text)].spacing(8).align_y(Alignment::Center);
        top = top.push(Space::with_width(Length::Fill));
        if is_switching {
            top = top.push(
                container(text("切换中…").size(11).color(p.amber))
                    .padding([2, 8])
                    .style(badge_style(p.amber_soft, p.amber)),
            );
        } else if is_active {
            top = top.push(
                container(text("当前").size(11).color(p.green))
                    .padding([2, 8])
                    .style(badge_style(p.green_soft, p.green)),
            );
        }

        let card_body = column![
            top,
            text(format!("{}:{}", node.host, node.port)).size(12).color(p.text_muted),
            row![
                container(text(proto_label(&node.kind)).size(11).color(p.text_secondary))
                    .padding([2, 7])
                    .style(recessed_style(p)),
                Space::with_width(Length::Fill),
                button(text(lat_text).size(11).color(lat_color))
                    .padding([3, 8])
                    .style(secondary_btn_style(p))
                    .on_press(Message::PingNode(node.id.clone(), node.host.clone(), node.port)),
                button(text(if self.store.pinned_ids.iter().any(|pid| pid == &node.id) { "★" } else { "☆" }).size(12).color(if self.store.pinned_ids.iter().any(|pid| pid == &node.id) { p.amber } else { p.text_muted }))
                    .padding([3, 7])
                    .style(secondary_btn_style(p))
                    .on_press(Message::TogglePinNode(node.id.clone())),
                button(text("×").size(12).color(p.text_muted))
                    .padding([3, 7])
                    .style(secondary_btn_style(p))
                    .on_press(Message::RemoveNode(node.id.clone())),
            ]
            .spacing(6)
            .align_y(Alignment::Center),
        ]
        .spacing(7);

        button(card_body)
            .padding(14)
            .width(Length::Fill)
            .style(node_card_btn_style(p, is_active))
            .on_press(Message::SwitchNode(node.id.clone()))
            .into()
    }

    fn view_activity(&self, p: Palette) -> Element<'_, Message> {
        let mut col = column![].spacing(14).max_width(920);
        col = col.push(
            row![
                column![
                    text("实时连接与日志").size(20).color(p.text),
                    text("查看通过 Netd TUN 隧道的活跃连接与守护进程记录").size(12).color(p.text_secondary),
                ]
                .spacing(2),
                Space::with_width(Length::Fill),
                button(text("连接").size(12))
                    .padding([6, 12])
                    .style(seg_btn_style(p, self.activity_tab == ActivityTab::Connections))
                    .on_press(Message::SwitchActivityTab(ActivityTab::Connections)),
                button(text("日志").size(12))
                    .padding([6, 12])
                    .style(seg_btn_style(p, self.activity_tab == ActivityTab::Logs))
                    .on_press(Message::SwitchActivityTab(ActivityTab::Logs)),
                button(text("仅看活跃").size(12))
                    .padding([6, 10])
                    .style(pill_btn_style(p, self.only_active_conns))
                    .on_press(Message::ToggleOnlyActiveConns),
                button(text("按流量排序").size(12))
                    .padding([6, 10])
                    .style(pill_btn_style(p, self.sort_conns_traffic))
                    .on_press(Message::ToggleSortConnsTraffic),
                button(text("刷新").size(12))
                    .padding([6, 12])
                    .style(secondary_btn_style(p))
                    .on_press(Message::SwitchActivityTab(self.activity_tab)),
            ]
            .spacing(8)
            .align_y(Alignment::Center),
        );

        col = col.push(
            text_input("按目标地址、协议或关键字筛选…", &self.act_search)
                .on_input(Message::ActSearchChanged)
                .padding(8)
                .style(input_style(p)),
        );

        let q = self.act_search.trim().to_ascii_lowercase();
        if self.activity_tab == ActivityTab::Connections {
            let mut list = column![
                container(
                    row![
                        text("协议").size(11).color(p.text_muted).width(58),
                        text("目标地址").size(11).color(p.text_muted).width(Length::Fill),
                        text("状态").size(11).color(p.text_muted).width(62),
                        text("上传").size(11).color(p.text_muted).width(78),
                        text("下载").size(11).color(p.text_muted).width(78),
                    ]
                    .spacing(12),
                )
                .padding([6, 14])
                .width(Length::Fill)
                .style(recessed_style(p)),
            ]
            .spacing(6);
            let mut visible_conns: Vec<&ConnectionEntry> = self
                .conns
                .iter()
                .rev()
                .filter(|c| {
                    if self.only_active_conns && !c.active {
                        return false;
                    }
                    if !q.is_empty() && !format!("{} {}", c.protocol, c.destination).to_ascii_lowercase().contains(&q) {
                        return false;
                    }
                    true
                })
                .collect();
            if self.sort_conns_traffic {
                visible_conns.sort_by(|a, b| (b.rx_bytes + b.tx_bytes).cmp(&(a.rx_bytes + a.tx_bytes)));
            }
            let count = visible_conns.len();
            for c in visible_conns {
                list = list.push(
                    container(
                        row![
                            container(text(c.protocol.to_uppercase()).size(11).color(p.accent))
                                .padding([2, 7])
                                .style(badge_style(p.accent_soft, p.accent)),
                            text(&c.destination).size(13).color(p.text).width(Length::Fill),
                            text(if c.active { "● 活跃" } else { "○ 关闭" })
                                .size(12)
                                .color(if c.active { p.green } else { p.text_muted }),
                            text(format!("↑ {}", format_bytes(c.tx_bytes))).size(12).color(p.accent),
                            text(format!("↓ {}", format_bytes(c.rx_bytes))).size(12).color(p.green),
                        ]
                        .spacing(12)
                        .align_y(Alignment::Center),
                    )
                    .padding([9, 14])
                    .width(Length::Fill)
                    .style(recessed_style(p)),
                );
            }
            if count == 0 {
                list = list.push(text("暂无匹配的连接记录").size(13).color(p.text_muted));
            }
            col = col.push(container(list).padding(14).width(Length::Fill).style(card_style(p)));
        } else {
            let mut list = column![].spacing(6);
            let mut count = 0;
            for l in self.logs.iter().rev() {
                if !q.is_empty() && !format!("{} {}", l.level, l.message).to_ascii_lowercase().contains(&q) {
                    continue;
                }
                count += 1;
                let lvl = l.level.to_ascii_uppercase();
                let lvl_color = if lvl.contains("ERR") {
                    p.red
                } else if lvl.contains("WARN") {
                    p.amber
                } else {
                    p.accent
                };
                list = list.push(
                    container(
                        row![
                            text(lvl).size(11).color(lvl_color).width(52),
                            text(&l.message).size(12).color(p.text).width(Length::Fill),
                        ]
                        .spacing(10),
                    )
                    .padding([7, 12])
                    .width(Length::Fill)
                    .style(recessed_style(p)),
                );
            }
            if count == 0 {
                list = list.push(text("暂无运行日志").size(13).color(p.text_muted));
            }
            col = col.push(container(list).padding(14).width(Length::Fill).style(card_style(p)));
        }

        col.into()
    }

    fn view_settings(&self, p: Palette) -> Element<'_, Message> {
        let bold = bold_font();
        let mut col = column![].spacing(16).max_width(940);

        col = col.push(
            row![
                column![
                    text("设置与维护").size(20).font(bold).color(p.text),
                    text("外观、自启、分流网络、开发工具与系统维护").size(12).color(p.text_secondary),
                ]
                .spacing(2)
                .width(Length::Fill),
                container(
                    row![
                        button(text("常规").size(12.5)).padding([6, 12]).style(seg_btn_style(p, self.settings_tab == SettingsTab::General)).on_press(Message::SwitchSettingsTab(SettingsTab::General)),
                        button(text("分流与网络").size(12.5)).padding([6, 12]).style(seg_btn_style(p, self.settings_tab == SettingsTab::Network)).on_press(Message::SwitchSettingsTab(SettingsTab::Network)),
                        button(text("开发与同步").size(12.5)).padding([6, 12]).style(seg_btn_style(p, self.settings_tab == SettingsTab::DevSync)).on_press(Message::SwitchSettingsTab(SettingsTab::DevSync)),
                        button(text("组件与体检").size(12.5)).padding([6, 12]).style(seg_btn_style(p, self.settings_tab == SettingsTab::Maintenance)).on_press(Message::SwitchSettingsTab(SettingsTab::Maintenance)),
                    ]
                    .spacing(3),
                )
                .padding(3)
                .style(segmented_wrap_style(p)),
            ]
            .spacing(12)
            .align_y(Alignment::Center),
        );

        match self.settings_tab {
            SettingsTab::General => {
                col = col.push(
                    container(
                        column![
                            row![
                                column![
                                    text("开机静默自启").size(14).font(bold).color(p.text),
                                    text("登录 Windows 后自动驻留托盘，不弹出主窗口").size(12).color(p.text_muted),
                                ]
                                .width(Length::Fill),
                                toggle_switch(p, self.autostart, Message::ToggleAutostart),
                            ]
                            .align_y(Alignment::Center),
                            container(Space::with_height(1)).width(Length::Fill).style(divider_style(p)),
                            row![
                                column![
                                    text("启动时自动重连上次节点").size(14).font(bold).color(p.text),
                                    text("搭配开机自启，登录后无缝恢复 TUN 保护").size(12).color(p.text_muted),
                                ]
                                .width(Length::Fill),
                                toggle_switch(p, self.store.routing.auto_connect, Message::ToggleAutoConnect),
                            ]
                            .align_y(Alignment::Center),
                            container(Space::with_height(1)).width(Length::Fill).style(divider_style(p)),
                            row![
                                column![
                                    text("节点异常自动故障转移").size(14).font(bold).color(p.text),
                                    text("检测到当前节点连续重启异常时，自动测速并免 UAC 切换至最快备用节点").size(12).color(p.text_muted),
                                ]
                                .width(Length::Fill),
                                toggle_switch(p, self.store.routing.auto_failover, Message::ToggleAutoFailover),
                            ]
                            .align_y(Alignment::Center),
                            container(Space::with_height(1)).width(Length::Fill).style(divider_style(p)),
                            row![
                                column![
                                    text("外观主题").size(14).font(bold).color(p.text),
                                    text("切换深色 / 浅色原生 GPU 加速界面（自动持久化）").size(12).color(p.text_muted),
                                ]
                                .width(Length::Fill),
                                button(text("深色").size(12)).padding([6, 12]).style(seg_btn_style(p, self.theme == AppTheme::Dark)).on_press(Message::SetTheme(AppTheme::Dark)),
                                button(text("浅色").size(12)).padding([6, 12]).style(seg_btn_style(p, self.theme == AppTheme::Light)).on_press(Message::SetTheme(AppTheme::Light)),
                            ]
                            .spacing(6)
                            .align_y(Alignment::Center),
                            container(Space::with_height(1)).width(Length::Fill).style(divider_style(p)),
                            row![
                                column![
                                    text("订阅定时自动刷新").size(14).font(bold).color(p.text),
                                    text("托盘常驻期间按周期静默更新已保存的订阅节点与流量").size(12).color(p.text_muted),
                                ]
                                .width(Length::Fill),
                                button(text("关闭").size(12)).padding([5, 10]).style(pill_btn_style(p, self.store.routing.sub_auto_update_hours == 0)).on_press(Message::SetSubAutoUpdate(0)),
                                button(text("6h").size(12)).padding([5, 10]).style(pill_btn_style(p, self.store.routing.sub_auto_update_hours == 6)).on_press(Message::SetSubAutoUpdate(6)),
                                button(text("12h").size(12)).padding([5, 10]).style(pill_btn_style(p, self.store.routing.sub_auto_update_hours == 12)).on_press(Message::SetSubAutoUpdate(12)),
                                button(text("24h").size(12)).padding([5, 10]).style(pill_btn_style(p, self.store.routing.sub_auto_update_hours == 24)).on_press(Message::SetSubAutoUpdate(24)),
                            ]
                            .spacing(6)
                            .align_y(Alignment::Center),
                        ]
                        .spacing(14),
                    )
                    .padding(20)
                    .width(Length::Fill)
                    .style(card_style(p)),
                );
            }
            SettingsTab::Network => {
                let sp_desc = match &self.sysproxy {
                    Some(sp) if sp.journal_active => format!("已由 Netd 接管：{}", sp.server.as_deref().unwrap_or("-")),
                    Some(sp) if sp.enabled => format!("外部代理生效中：{}", sp.server.as_deref().unwrap_or("-")),
                    _ => "未接管当前用户系统代理".to_owned(),
                };

                col = col.push(
                    container(
                        column![
                            row![
                                column![
                                    text("局域网与 Tailscale 自动直连").size(14).font(bold).color(p.text),
                                    text("自动绕过 RFC1918 内网段与 100.64.0.0/10 虚拟组网").size(12).color(p.text_muted),
                                ]
                                .width(Length::Fill),
                                toggle_switch(p, self.store.routing.auto_bypass_lan, Message::ToggleBypassLan),
                            ]
                            .align_y(Alignment::Center),
                            container(Space::with_height(1)).width(Length::Fill).style(divider_style(p)),
                            row![
                                column![
                                    text("局域网共享代理（LAN Sharing）").size(14).font(bold).color(p.text),
                                    text(if self.store.routing.allow_lan {
                                        format!("已开放给同 Wi-Fi 设备连接：{}:10808", self.lan_ip.as_deref().unwrap_or("0.0.0.0"))
                                    } else {
                                        "开启后允许同局域网的手机、平板或游戏机连接本机代理端口".to_owned()
                                    })
                                    .size(12)
                                    .color(p.text_muted),
                                ]
                                .width(Length::Fill),
                                toggle_switch(p, self.store.routing.allow_lan, Message::ToggleAllowLan),
                            ]
                            .align_y(Alignment::Center),
                            container(Space::with_height(1)).width(Length::Fill).style(divider_style(p)),
                            row![
                                column![
                                    text("隧道上游 DNS 服务器").size(14).font(bold).color(p.text),
                                    text("选择防污染 DNS 解析地址，点选后免 UAC 热生效").size(12).color(p.text_muted),
                                ]
                                .width(Length::Fill),
                                button(text("1.1.1.1").size(12)).padding([5, 10]).style(pill_btn_style(p, self.store.routing.dns_server.as_deref().unwrap_or("1.1.1.1") == "1.1.1.1")).on_press(Message::SetDnsServer("1.1.1.1".to_owned())),
                                button(text("8.8.8.8").size(12)).padding([5, 10]).style(pill_btn_style(p, self.store.routing.dns_server.as_deref() == Some("8.8.8.8"))).on_press(Message::SetDnsServer("8.8.8.8".to_owned())),
                                button(text("9.9.9.9").size(12)).padding([5, 10]).style(pill_btn_style(p, self.store.routing.dns_server.as_deref() == Some("9.9.9.9"))).on_press(Message::SetDnsServer("9.9.9.9".to_owned())),
                                button(text("223.5.5.5").size(12)).padding([5, 10]).style(pill_btn_style(p, self.store.routing.dns_server.as_deref() == Some("223.5.5.5"))).on_press(Message::SetDnsServer("223.5.5.5".to_owned())),
                            ]
                            .spacing(6)
                            .align_y(Alignment::Center),
                            container(Space::with_height(1)).width(Length::Fill).style(divider_style(p)),
                            row![
                                column![
                                    text("WinINet 系统代理与 UWP 兼容").size(14).font(bold).color(p.text),
                                    text(format!("{sp_desc}  ·  {}", self.uwp_text)).size(12).color(p.text_muted),
                                ]
                                .width(Length::Fill),
                                text_input("127.0.0.1:10808", &self.sysproxy_input).on_input(Message::SysProxyInputChanged).padding(6).style(input_style(p)).width(140),
                                button(text("接管").size(12)).padding([6, 10]).style(primary_btn_style(p)).on_press(Message::SysProxyEnable),
                                button(text("还原").size(12)).padding([6, 10]).style(secondary_btn_style(p)).on_press(Message::SysProxyDisable),
                                button(text("UWP 豁免").size(12)).padding([6, 10]).style(secondary_btn_style(p)).on_press(Message::UwpExempt),
                            ]
                            .spacing(6)
                            .align_y(Alignment::Center),
                        ]
                        .spacing(14),
                    )
                    .padding(20)
                    .width(Length::Fill)
                    .style(card_style(p)),
                );

                col = col.push(
                    container(
                        column![
                            row![
                                text("自定义分流域名").size(14).font(bold).color(p.text),
                                Space::with_width(Length::Fill),
                                button(text("+ AI 服务").size(11)).padding([4, 10]).style(pill_btn_style(p, self.store.routing.proxy_domains.iter().any(|x| x == "domain:openai.com"))).on_press(Message::ApplyDomainPreset("ai")),
                                button(text("+ 开发者").size(11)).padding([4, 10]).style(pill_btn_style(p, self.store.routing.proxy_domains.iter().any(|x| x == "domain:github.com"))).on_press(Message::ApplyDomainPreset("dev")),
                                button(text("+ 流媒体").size(11)).padding([4, 10]).style(pill_btn_style(p, self.store.routing.proxy_domains.iter().any(|x| x == "domain:youtube.com"))).on_press(Message::ApplyDomainPreset("media")),
                            ]
                            .spacing(6)
                            .align_y(Alignment::Center),
                            text_input("直连域名（逗号分隔，如 example.cn, internal.corp）", &self.direct_domains_input)
                                .on_input(Message::DirectDomainsChanged)
                                .padding(8)
                                .style(input_style(p)),
                            text_input("强制代理域名（逗号分隔，如 domain:openai.com, domain:github.com）", &self.proxy_domains_input)
                                .on_input(Message::ProxyDomainsChanged)
                                .padding(8)
                                .style(input_style(p)),
                            row![
                                text("保存后自动同步当前节点并免 UAC 热生效").size(12).color(p.text_muted),
                                Space::with_width(Length::Fill),
                                button(text("保存并生效").size(12)).padding([7, 14]).style(primary_btn_style(p)).on_press(Message::SaveCustomDomains),
                            ]
                            .align_y(Alignment::Center),
                        ]
                        .spacing(10),
                    )
                    .padding(20)
                    .width(Length::Fill)
                    .style(card_style(p)),
                );
            }
            SettingsTab::DevSync => {
                let addr = self.sysproxy_input.trim().to_owned();
                let ps_cmd = format!(r#"$env:HTTP_PROXY="http://{addr}"; $env:HTTPS_PROXY="http://{addr}"; $env:ALL_PROXY="socks5h://{addr}""#);
                let cmd_cmd = format!("set HTTP_PROXY=http://{addr} && set HTTPS_PROXY=http://{addr} && set ALL_PROXY=socks5h://{addr}");
                let bash_cmd = format!(r#"export HTTP_PROXY="http://{addr}" HTTPS_PROXY="http://{addr}" ALL_PROXY="socks5h://{addr}""#);
                let git_desc = match &self.git_proxy {
                    Some(v) => format!("当前 Git 全局代理：{v}"),
                    None => "未配置 Git 全局代理".to_owned(),
                };

                col = col.push(
                    container(
                        column![
                            text("终端与开发工具代理").size(14).font(bold).color(p.text),
                            row![
                                column![
                                    text("一键复制终端代理环境变量").size(13.5).color(p.text),
                                    text("让 PowerShell / CMD / Bash 下的 curl、pip、npm、cargo 走本地代理").size(12).color(p.text_muted),
                                ]
                                .width(Length::Fill),
                                button(text("PowerShell").size(12)).padding([6, 11]).style(secondary_btn_style(p)).on_press(Message::CopyShell("PowerShell".to_owned(), ps_cmd)),
                                button(text("CMD").size(12)).padding([6, 11]).style(secondary_btn_style(p)).on_press(Message::CopyShell("CMD".to_owned(), cmd_cmd)),
                                button(text("Bash").size(12)).padding([6, 11]).style(secondary_btn_style(p)).on_press(Message::CopyShell("Bash".to_owned(), bash_cmd)),
                            ]
                            .spacing(6)
                            .align_y(Alignment::Center),
                            container(Space::with_height(1)).width(Length::Fill).style(divider_style(p)),
                            row![
                                column![
                                    text("Git 全局代理").size(13.5).color(p.text),
                                    text(git_desc).size(12).color(p.text_muted),
                                ]
                                .width(Length::Fill),
                                button(text("启用 Git 代理").size(12)).padding([6, 12]).style(primary_btn_style(p)).on_press(Message::GitProxyEnable),
                                button(text("清除").size(12)).padding([6, 12]).style(secondary_btn_style(p)).on_press(Message::GitProxyClear),
                            ]
                            .spacing(6)
                            .align_y(Alignment::Center),
                        ]
                        .spacing(12),
                    )
                    .padding(20)
                    .width(Length::Fill)
                    .style(card_style(p)),
                );

                col = col.push(
                    container(
                        column![
                            text("WebDAV 云同步（多设备配置备份）").size(14).font(bold).color(p.text),
                            text_input("WebDAV 目录地址（如 https://dav.jianguoyun.com/dav/Netd）", &self.webdav.url)
                                .on_input(Message::WebDavUrlChanged)
                                .padding(8)
                                .style(input_style(p)),
                            row![
                                text_input("用户名", &self.webdav.username).on_input(Message::WebDavUserChanged).padding(8).style(input_style(p)).width(Length::Fill),
                                text_input("应用专用密码", &self.webdav.password).on_input(Message::WebDavPassChanged).secure(true).padding(8).style(input_style(p)).width(Length::Fill),
                            ]
                            .spacing(8),
                            row![
                                text("凭据单独保存于本地 webdav.json，不会随节点备份外泄").size(11).color(p.text_muted),
                                Space::with_width(Length::Fill),
                                button(text(if self.busy_webdav { "同步中…" } else { "上传至云端" }).size(12)).padding([6, 12]).style(primary_btn_style(p)).on_press_maybe((!self.busy_webdav).then_some(Message::WebDavUpload)),
                                button(text("从云端恢复").size(12)).padding([6, 12]).style(secondary_btn_style(p)).on_press_maybe((!self.busy_webdav).then_some(Message::WebDavDownload)),
                            ]
                            .spacing(8)
                            .align_y(Alignment::Center),
                        ]
                        .spacing(10),
                    )
                    .padding(20)
                    .width(Length::Fill)
                    .style(card_style(p)),
                );
            }
            SettingsTab::Maintenance => {
                let env_badge = |label: &str, ok: bool| {
                    let (bg, fg, st) = if ok { (p.green_soft, p.green, "就绪") } else { (p.amber_soft, p.amber, "缺失") };
                    container(text(format!("{label}：{st}")).size(12).color(fg))
                        .padding([4, 10])
                        .style(badge_style(bg, fg))
                };

                let mut maint_col = column![
                    text("运行组件与网络体检").size(14).font(bold).color(p.text),
                    row![
                        env_badge("Wintun", self.env_status.wintun_ready),
                        env_badge("Xray", self.env_status.xray_ready),
                        env_badge("配置", self.env_status.config_ready),
                    ]
                    .spacing(8),
                    row![
                        button(text(if self.busy_health { "体检中…" } else { "一键网络体检" }).size(12)).padding([7, 13]).style(primary_btn_style(p)).on_press_maybe((!self.busy_health).then_some(Message::RunHealthCheck)),
                        button(text("一键安装 / 修复组件").size(12)).padding([7, 12]).style(secondary_btn_style(p)).on_press(Message::SetupAll),
                        button(text("备份配置").size(12)).padding([7, 12]).style(secondary_btn_style(p)).on_press(Message::BackupProfiles),
                        button(text("从备份恢复").size(12)).padding([7, 12]).style(secondary_btn_style(p)).on_press(Message::RestoreBackup),
                        button(text("打开配置目录").size(12)).padding([7, 12]).style(secondary_btn_style(p)).on_press(Message::OpenDataDir),
                        button(text("检查更新").size(12)).padding([7, 12]).style(secondary_btn_style(p)).on_press(Message::CheckUpdates),
                        button(text("导出诊断包").size(12)).padding([7, 12]).style(secondary_btn_style(p)).on_press(Message::ExportSupportBundle),
                        button(text("重置并恢复网络").size(12)).padding([7, 12]).style(danger_btn_style(p)).on_press(Message::RecoverNetwork),
                    ]
                    .spacing(8)
                    .wrap(),
                ]
                .spacing(12);

                if let Some(ref info) = self.update_info {
                    if info.update_available {
                        maint_col = maint_col.push(
                            container(
                                row![
                                    text(format!("发现新版本 v{}（当前 v{}）", info.latest_version, info.current_version)).size(13).color(p.accent),
                                    Space::with_width(Length::Fill),
                                    button(text("前往下载更新 →").size(12)).padding([6, 12]).style(primary_btn_style(p)).on_press(Message::OpenReleaseUrl),
                                ]
                                .align_y(Alignment::Center),
                            )
                            .padding([10, 14])
                            .width(Length::Fill)
                            .style(recessed_style(p)),
                        );
                    }
                }

                if !self.health_items.is_empty() {
                    let mut hcol = column![].spacing(6);
                    for (name, ok, detail) in &self.health_items {
                        hcol = hcol.push(
                            container(
                                row![
                                    text(if *ok { "✓" } else { "✗" }).size(13).font(bold).color(if *ok { p.green } else { p.red }),
                                    text(name).size(12).font(bold).color(p.text).width(150),
                                    text(detail).size(12).color(p.text_secondary).width(Length::Fill),
                                ]
                                .spacing(8)
                                .align_y(Alignment::Center),
                            )
                            .padding([8, 12])
                            .width(Length::Fill)
                            .style(recessed_style(p)),
                        );
                    }
                    maint_col = maint_col.push(hcol);
                }

                col = col.push(container(maint_col).padding(20).width(Length::Fill).style(card_style(p)));
            }
        }

        col.into()
    }
}

fn main() -> iced::Result {
    let Some(instance_listener) = backend::try_acquire_single_instance() else {
        return Ok(());
    };

    backend::restore_sysproxy_if_active();
    backend::spawn_background_subscription_updater();

    let (tray_tx, tray_rx) = mpsc::channel::<TrayAction>();
    backend::spawn_single_instance_listener(instance_listener, tray_tx.clone());
    let tray_guard = backend::init_system_tray(tray_tx);
    let minimized = std::env::args().any(|a| a == "--minimized");

    let tray_rx = Arc::new(Mutex::new(tray_rx));
    let tray_cell = Arc::new(Mutex::new(tray_guard));

    let mut app = iced::application(NetdApp::title, NetdApp::update, NetdApp::view)
        .subscription(NetdApp::subscription)
        .theme(NetdApp::theme)
        .window(window::Settings {
            size: Size::new(940.0, 640.0),
            min_size: Some(Size::new(780.0, 540.0)),
            resizable: true,
            exit_on_close_request: false,
            icon: backend::build_window_icon(),
            ..Default::default()
        });

    let cjk_fonts = backend::load_cjk_fonts();
    if !cjk_fonts.is_empty() {
        for bytes in cjk_fonts {
            app = app.font(bytes);
        }
        app = app.default_font(Font::with_name("Microsoft YaHei UI"));
    }

    app.run_with(move || {
        let guard = tray_cell.lock().ok().and_then(|mut g| g.take());
        NetdApp::new(tray_rx.clone(), guard, minimized)
    })
}
