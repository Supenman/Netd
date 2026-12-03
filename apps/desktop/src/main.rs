#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]

mod backend;
mod hero_canvas;
mod icons;
mod sparkline;
mod theme;

use std::collections::HashMap;
use std::sync::{Arc, Mutex, mpsc};
use std::time::{Duration, Instant};

use iced::widget::{
    Space, button, canvas, column, container, mouse_area, row, scrollable, text, text_input,
};
use iced::{Alignment, Element, Font, Length, Size, Subscription, Task, Theme, clipboard, event, font, keyboard, time, window};
use netd_profiles::{ExitProbeResult, NodeProfile, PingResult, ProfileStore, SpeedTestResult, WebDavConfig};
use netd_protocol::{ConnectionEntry, Diagnostics, LogEntry, Phase};

use crate::backend::{
    EnvironmentStatus, SettingsSnapshot, SysProxyStatus, TrayAction, detect_region, format_bytes, format_uptime,
    proto_key, proto_label,
};
use crate::hero_canvas::{LatencyBars, RouteMapCanvas};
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
    WindowDrag,
    WindowMinimize,
    WindowToggleMaximize,
    AnimTick,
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
    pulse: f32,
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

fn serif_font() -> Font {
    Font::with_name("Georgia")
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
            pulse: 0.0,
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
        let is_active = self.diag.as_ref().is_some_and(|d| d.phase == Phase::Active);
        if is_active {
            let anim = time::every(Duration::from_millis(36)).map(|_| Message::AnimTick);
            Subscription::batch([diag_tick, tray_tick, win_events, anim])
        } else {
            Subscription::batch([diag_tick, tray_tick, win_events])
        }
    }

    fn update(&mut self, message: Message) -> Task<Message> {
        if let Some((_, ts)) = self.toast {
            if ts.elapsed() > Duration::from_secs(4) {
                self.toast = None;
            }
        }

        match message {
            Message::AnimTick => {
                self.pulse = (self.pulse + 0.014).fract();
                Task::none()
            }
            Message::WindowDrag => window::get_latest().and_then(window::drag),
            Message::WindowMinimize => window::get_latest().and_then(|id| window::minimize(id, true)),
            Message::WindowToggleMaximize => window::get_latest().and_then(window::toggle_maximize),
            Message::HideWindowOnStart => {
                if self.minimized_start {
                    self.minimized_start = false;
                    return window::get_latest().and_then(|id| window::change_mode(id, window::Mode::Hidden));
                }
                Task::none()
            }
            Message::WindowCloseRequested(_id) => {
                window::get_latest().and_then(|id| window::change_mode(id, window::Mode::Hidden))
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
        let masthead = self.view_masthead(p);
        let body: Element<'_, Message> = match self.page {
            Page::Home => container(self.view_home(p))
                .width(Length::Fill)
                .height(Length::Fill)
                .into(),
            Page::Nodes => scrollable(container(self.view_nodes(p)).padding([20, 24]).width(Length::Fill))
                .height(Length::Fill)
                .into(),
            Page::Activity => scrollable(container(self.view_activity(p)).padding([20, 24]).width(Length::Fill))
                .height(Length::Fill)
                .into(),
            Page::Settings => scrollable(container(self.view_settings(p)).padding([20, 24]).width(Length::Fill))
                .height(Length::Fill)
                .into(),
        };

        let mut shell = column![
            masthead,
            container(Space::with_height(1)).width(Length::Fill).style(divider_style(p)),
            body,
        ];

        if let Some((ref msg, _)) = self.toast {
            shell = shell.push(
                container(
                    row![
                        text("●").size(10).color(p.lime),
                        text(msg.as_str()).size(12.5).color(p.text),
                    ]
                    .spacing(8)
                    .align_y(Alignment::Center),
                )
                .padding([8, 18])
                .width(Length::Fill)
                .style(sidebar_style(p)),
            );
        }

        container(shell)
            .width(Length::Fill)
            .height(Length::Fill)
            .style(main_bg_style(p))
            .into()
    }

    fn view_masthead(&self, p: Palette) -> Element<'_, Message> {
        let bold = bold_font();
        let phase = self.diag.as_ref().map(|d| d.phase);
        let (dot_color, status_short) = match phase {
            Some(Phase::Active) => (p.green, "正常"),
            Some(Phase::Idle) => (p.text_muted, "待机"),
            Some(Phase::Preparing) => (p.amber, "启动中"),
            Some(Phase::Restoring) => (p.amber, "断开中"),
            None => (p.red, "离线"),
        };

        let nav_tab = |label: String, page: Page| {
            let active = self.page == page;
            button(
                text(label)
                    .size(13)
                    .font(if active { bold } else { Font::with_name("Microsoft YaHei UI") }),
            )
            .padding([6, 15])
            .style(nav_button_style(p, active))
            .on_press(Message::SwitchPage(page))
        };

        let sessions = self.diag.as_ref().map_or(0, |d| d.active_sessions);
        let act_lbl = if sessions > 0 { format!("连接 ({sessions})") } else { "连接".to_owned() };
        let drag_spacer = mouse_area(Space::with_width(Length::Fill).height(34)).on_press(Message::WindowDrag);
        let theme_lbl = if self.theme == AppTheme::Dark { "浅色" } else { "深色" };

        container(
            row![
                nav_tab("总览".to_owned(), Page::Home),
                nav_tab(format!("节点 ({})", self.store.nodes.len()), Page::Nodes),
                nav_tab(act_lbl, Page::Activity),
                drag_spacer,
                container(
                    row![
                        text("●").size(10).color(dot_color),
                        text(status_short).size(12).color(p.text),
                    ]
                    .spacing(6)
                    .align_y(Alignment::Center),
                )
                .padding([5, 12])
                .style(recessed_style(p)),
                button(text(theme_lbl).size(12))
                    .padding([5, 11])
                    .style(secondary_btn_style(p))
                    .on_press(Message::SetTheme(if self.theme == AppTheme::Dark {
                        AppTheme::Light
                    } else {
                        AppTheme::Dark
                    })),
                button(
                    row![
                        icons::settings(13.5, if self.page == Page::Settings { p.lime_ink } else { p.text_secondary }),
                        text("设置").size(12.5),
                    ]
                    .spacing(5)
                    .align_y(Alignment::Center),
                )
                .padding([6, 12])
                .style(nav_button_style(p, self.page == Page::Settings))
                .on_press(Message::SwitchPage(Page::Settings)),
                button(text("─").size(12)).padding([4, 10]).style(win_ctrl_btn_style(p, false)).on_press(Message::WindowMinimize),
                button(text("□").size(12)).padding([4, 10]).style(win_ctrl_btn_style(p, false)).on_press(Message::WindowToggleMaximize),
                button(text("×").size(14)).padding([3, 11]).style(win_ctrl_btn_style(p, true)).on_press(Message::WindowCloseRequested(window::Id::unique())),
            ]
            .spacing(6)
            .align_y(Alignment::Center),
        )
        .padding([8, 14])
        .width(Length::Fill)
        .style(sidebar_style(p))
        .into()
    }

    fn view_home(&self, p: Palette) -> Element<'_, Message> {
        let bold = bold_font();
        let phase = self.diag.as_ref().map(|d| d.phase);
        let is_active = phase == Some(Phase::Active);
        let is_busy = self.busy_power || matches!(phase, Some(Phase::Preparing | Phase::Restoring));
        let needs_setup = !self.env_status.wintun_ready || !self.env_status.xray_ready || phase.is_none();

        let active_node = self
            .store
            .nodes
            .iter()
            .find(|n| self.store.active_id.as_deref() == Some(n.id.as_str()));

        let active_title = active_node.map_or_else(
            || "尚未选择节点".to_owned(),
            |n| format!("[{}] {}", detect_region(&n.name), n.name),
        );
        let active_region = active_node.map_or_else(|| "香港".to_owned(), |n| detect_region(&n.name).to_owned());

        // LEFT COLUMN (~58%): Active Node Header + Scrollable 10-Bar Latency Node List
        let power_lbl = if is_busy { "处理中…" } else if is_active { "断开" } else { "开启隧道" };

        let mut header_actions = row![
            container(
                row![
                    button(text("规则分流").size(11.5)).padding([5, 11]).style(seg_btn_style(p, self.store.routing.bypass_cn)).on_press(Message::SetBypassCn(true)),
                    button(text("全局").size(11.5)).padding([5, 11]).style(seg_btn_style(p, !self.store.routing.bypass_cn)).on_press(Message::SetBypassCn(false)),
                ]
                .spacing(2),
            )
            .padding(3)
            .style(segmented_wrap_style(p)),
            button(text(power_lbl).size(12).font(bold))
                .padding([7, 15])
                .style(power_seal_style(p, is_active, is_busy))
                .on_press(Message::TogglePower),
        ]
        .spacing(8)
        .align_y(Alignment::Center);

        if needs_setup {
            header_actions = row![
                button(text(if self.busy_setup { "安装中…" } else { "初始化组件" }).size(11.5).font(bold))
                    .padding([7, 12])
                    .style(secondary_btn_style(p))
                    .on_press_maybe((!self.busy_setup).then_some(Message::SetupAll)),
                header_actions,
            ]
            .spacing(8)
            .align_y(Alignment::Center);
        }

        let mut left_head = column![
            row![
                column![
                    text(if is_active { "当前主出口 · 已保护" } else if phase.is_none() { "等待初始化服务" } else { "当前选中出口 · 待机" })
                        .size(11.5)
                        .color(p.text_muted),
                    text(active_title).size(18).font(bold).color(p.text),
                ]
                .spacing(3)
                .width(Length::Fill),
                header_actions,
            ]
            .spacing(10)
            .align_y(Alignment::Center),
        ]
        .spacing(6);

        if let Some(ref err) = self.setup_error {
            left_head = left_head.push(text(err).size(11.5).color(p.red));
        }

        // Dense Scannable Node Latency List (Bowel style!)
        let mut node_rows = column![].spacing(4);
        let mut sorted_nodes: Vec<&NodeProfile> = self.store.nodes.iter().collect();
        sorted_nodes.sort_by_key(|n| {
            let is_act = if self.store.active_id.as_deref() == Some(n.id.as_str()) { 0u8 } else { 1u8 };
            let is_pin = if self.store.pinned_ids.iter().any(|pid| pid == &n.id) { 0u8 } else { 1u8 };
            let lat = match self.latencies.get(&n.id) {
                Some(LatencyState::Ms(ms)) => *ms,
                None => 500_000,
                Some(LatencyState::Timeout) => 999_999,
            };
            (is_act, is_pin, lat)
        });

        if sorted_nodes.is_empty() {
            node_rows = node_rows.push(
                container(
                    column![
                        text("尚未导入节点").size(14).font(bold).color(p.text),
                        text("点击下方按钮一键读取剪贴板订阅或管理全部节点").size(12).color(p.text_muted),
                        row![
                            button(text("剪贴板导入").size(12)).padding([7, 14]).style(primary_btn_style(p)).on_press(Message::PasteImport),
                            button(text("前往节点页 →").size(12)).padding([7, 14]).style(secondary_btn_style(p)).on_press(Message::SwitchPage(Page::Nodes)),
                        ]
                        .spacing(8),
                    ]
                    .spacing(10)
                    .align_x(Alignment::Center),
                )
                .padding(36)
                .width(Length::Fill)
                .center_x(Length::Fill),
            );
        } else {
            for node in sorted_nodes {
                let is_sel = self.store.active_id.as_deref() == Some(node.id.as_str());
                let reg = detect_region(&node.name);
                let lat_ms = match self.latencies.get(&node.id) {
                    Some(LatencyState::Ms(ms)) => Some(*ms),
                    _ => None,
                };
                let (ms_txt, ms_col) = match self.latencies.get(&node.id) {
                    Some(LatencyState::Ms(ms)) if *ms < 130 => (format!("{ms} ms"), p.green),
                    Some(LatencyState::Ms(ms)) if *ms < 260 => (format!("{ms} ms"), p.amber),
                    Some(LatencyState::Ms(ms)) => (format!("{ms} ms"), p.red),
                    Some(LatencyState::Timeout) => ("超时".to_owned(), p.red),
                    None => ("—".to_owned(), p.text_muted),
                };

                let bars = canvas(LatencyBars {
                    latency_ms: lat_ms,
                    palette: p,
                })
                .width(58)
                .height(14);

                let row_el = row![
                    container(text(reg).size(10.5).color(if is_sel { p.lime } else { p.text_secondary }))
                        .padding([2, 7])
                        .style(badge_style(
                            if is_sel { iced::Color::from_rgba(p.lime.r, p.lime.g, p.lime.b, 0.14) } else { p.surface_high },
                            if is_sel { p.lime } else { p.text_secondary },
                        )),
                    column![
                        text(&node.name).size(13).font(if is_sel { bold } else { Font::with_name("Microsoft YaHei UI") }).color(p.text),
                        text(format!("{} · {}:{}", proto_label(&node.kind), node.host, node.port))
                            .size(11)
                            .color(p.text_muted),
                    ]
                    .spacing(1)
                    .width(Length::Fill),
                    bars,
                    text(ms_txt).size(12).font(Font::MONOSPACE).color(ms_col).width(58),
                ]
                .spacing(10)
                .align_y(Alignment::Center);

                node_rows = node_rows.push(
                    button(row_el)
                        .padding([8, 12])
                        .width(Length::Fill)
                        .style(node_row_btn_style(p, is_sel))
                        .on_press(Message::SwitchNode(node.id.clone())),
                );
            }
        }

        let left_pane = container(
            column![
                container(left_head).padding([14, 18]).width(Length::Fill),
                container(Space::with_height(1)).width(Length::Fill).style(divider_style(p)),
                scrollable(container(node_rows).padding([8, 10]).width(Length::Fill)).height(Length::Fill),
            ],
        )
        .width(Length::FillPortion(58))
        .height(Length::Fill)
        .style(bento_cell_style(p));

        // RIGHT COLUMN (~42%): Dotted World Map + Glowing Flight Arcs
        let mut regions: Vec<String> = self.store.nodes.iter().map(|n| detect_region(&n.name).to_owned()).collect();
        regions.sort();
        regions.dedup();

        let map_canvas = canvas(RouteMapCanvas {
            active: is_active,
            active_region,
            available_regions: regions,
            pulse: self.pulse,
            palette: p,
        })
        .width(Length::Fill)
        .height(Length::Fill);

        let right_pane = container(
            column![
                row![
                    text(if is_active {
                        "实时路由航线 · 脉冲为活跃流量"
                    } else {
                        "全球节点航线图 · 开启后激活"
                    })
                    .size(11.5)
                    .color(p.text_muted),
                    Space::with_width(Length::Fill),
                    button(text(if self.busy_ping_all { "测速中" } else { "测速" }).size(11))
                        .padding([3, 9])
                        .style(secondary_btn_style(p))
                        .on_press_maybe((!self.busy_ping_all).then_some(Message::PingAll(false))),
                ]
                .align_y(Alignment::Center),
                map_canvas,
            ]
            .spacing(6),
        )
        .padding([12, 14])
        .width(Length::FillPortion(42))
        .height(Length::Fill)
        .style(recessed_style(p));

        // BOTTOM 2x3 HAIRLINE TELEMETRY BENTO GRID (exact Bowel bottom layout!)
        let rx_total = self.diag.as_ref().map_or(0, |d| d.rx_bytes);
        let tx_total = self.diag.as_ref().map_or(0, |d| d.tx_bytes);
        let sessions = self.diag.as_ref().map_or(0, |d| d.active_sessions);

        let exit_val = match (&self.exit_probe, &self.speed_result) {
            (Some(r), Some(s)) if r.reachable && s.ok => format!(
                "{} ({}) · {:.1} MB/s",
                r.exit_ip.as_deref().unwrap_or("-"),
                r.country.as_deref().unwrap_or("-"),
                s.mbps
            ),
            (Some(r), _) if r.reachable => format!(
                "{} ({}) · {} ms",
                r.exit_ip.as_deref().unwrap_or("-"),
                r.country.as_deref().unwrap_or("-"),
                r.latency_ms.unwrap_or(0)
            ),
            (_, Some(s)) if s.ok => format!("{:.1} MB/s", s.mbps),
            _ => "点击右侧检测".to_owned(),
        };

        let bottom_grid = column![
            // Row 1: 模式 | 接管 | 分流
            row![
                container(
                    column![
                        text("模式").size(11.5).color(p.text_muted),
                        row![
                            text(if self.store.routing.bypass_cn { "规则" } else { "全局" }).size(17).font(bold).color(p.text),
                            text(if self.store.routing.bypass_cn { "绕过大陆 · 自动内网" } else { "全部流量走隧道" }).size(11.5).color(p.text_muted),
                        ]
                        .spacing(8)
                        .align_y(Alignment::Center),
                    ]
                    .spacing(4),
                )
                .padding([12, 18])
                .width(Length::FillPortion(4))
                .style(bento_cell_style(p)),
                container(Space::with_width(1)).height(Length::Fill).style(divider_style(p)),
                container(
                    column![
                        text("接管与防护").size(11.5).color(p.text_muted),
                        row![
                            text("Wintun TUN").size(15).font(bold).color(p.text),
                            button(text("防DNS").size(11)).padding([2, 8]).style(toggle_pill_style(p, self.store.routing.strict_dns)).on_press(Message::ToggleStrictDns),
                            button(text("出口锁").size(11)).padding([2, 8]).style(toggle_pill_style(p, self.store.routing.exit_lock)).on_press(Message::ToggleExitLock),
                        ]
                        .spacing(6)
                        .align_y(Alignment::Center),
                    ]
                    .spacing(4),
                )
                .padding([12, 18])
                .width(Length::FillPortion(3))
                .style(bento_cell_style(p)),
                container(Space::with_width(1)).height(Length::Fill).style(divider_style(p)),
                container(
                    column![
                        text("分流规则").size(11.5).color(p.text_muted),
                        row![
                            text("●").size(11).color(p.route_ai),
                            text("●").size(11).color(p.route_media),
                            text("●").size(11).color(p.route_dev),
                            text("●").size(11).color(p.route_other),
                            text(format!("{} 条自定义", self.store.routing.proxy_domains.len() + self.store.routing.direct_domains.len()))
                                .size(13)
                                .font(bold)
                                .color(p.text),
                        ]
                        .spacing(5)
                        .align_y(Alignment::Center),
                    ]
                    .spacing(4),
                )
                .padding([12, 18])
                .width(Length::FillPortion(3))
                .style(bento_cell_style(p)),
            ]
            .height(64),
            container(Space::with_height(1)).width(Length::Fill).style(divider_style(p)),
            // Row 2: 此刻速度 | 出口验证 | 刚刚
            row![
                container(
                    column![
                        text("此刻速度").size(11.5).color(p.text_muted),
                        row![
                            text(format!("↓ {}/s", format_bytes(self.rx_speed as u64))).size(16).font(bold).color(p.text),
                            text(format!("↑ {}/s · 累计 {}", format_bytes(self.tx_speed as u64), format_bytes(rx_total + tx_total)))
                                .size(11.5)
                                .color(p.text_muted),
                        ]
                        .spacing(8)
                        .align_y(Alignment::Center),
                    ]
                    .spacing(4),
                )
                .padding([12, 18])
                .width(Length::FillPortion(4))
                .style(bento_cell_style(p)),
                container(Space::with_width(1)).height(Length::Fill).style(divider_style(p)),
                container(
                    column![
                        text("真实出口").size(11.5).color(p.text_muted),
                        row![
                            text(exit_val).size(13).font(bold).color(p.text).width(Length::Fill),
                            button(text(if self.busy_probe { "…" } else { "出口" }).size(11)).padding([3, 8]).style(secondary_btn_style(p)).on_press_maybe((!self.busy_probe).then_some(Message::ProbeExit)),
                            button(text(if self.busy_speed { "…" } else { "测速" }).size(11)).padding([3, 8]).style(secondary_btn_style(p)).on_press_maybe((!self.busy_speed).then_some(Message::RunSpeedTest)),
                        ]
                        .spacing(5)
                        .align_y(Alignment::Center),
                    ]
                    .spacing(4),
                )
                .padding([12, 18])
                .width(Length::FillPortion(3))
                .style(bento_cell_style(p)),
                container(Space::with_width(1)).height(Length::Fill).style(divider_style(p)),
                container(
                    column![
                        text("状态").size(11.5).color(p.text_muted),
                        row![
                            text(if is_active { "● 实时" } else { "○ 待机" })
                                .size(15)
                                .font(bold)
                                .color(if is_active { p.green } else { p.text_secondary }),
                            text(if is_active {
                                format!("{} · {sessions} 会话", format_uptime(self.diag.as_ref().map_or(0, |d| d.uptime_secs)))
                            } else {
                                "等待连接".to_owned()
                            })
                            .size(11.5)
                            .color(p.text_muted),
                        ]
                        .spacing(8)
                        .align_y(Alignment::Center),
                    ]
                    .spacing(4),
                )
                .padding([12, 18])
                .width(Length::FillPortion(3))
                .style(bento_cell_style(p)),
            ]
            .height(64),
        ];

        column![
            row![
                left_pane,
                container(Space::with_width(1)).height(Length::Fill).style(divider_style(p)),
                right_pane,
            ]
            .height(Length::Fill),
            container(Space::with_height(1)).width(Length::Fill).style(divider_style(p)),
            bottom_grid,
        ]
        .width(Length::Fill)
        .height(Length::Fill)
        .into()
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
                    .style(badge_style(p.amber_container, p.amber)),
            );
        } else if is_active {
            top = top.push(
                container(text("当前").size(11).color(p.green))
                    .padding([2, 8])
                    .style(badge_style(p.green_container, p.green)),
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
                                .style(badge_style(p.accent_container, p.accent)),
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
                    let (bg, fg, st) = if ok { (p.green_container, p.green, "就绪") } else { (p.amber_container, p.amber, "缺失") };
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
            decorations: false,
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
