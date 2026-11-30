//! 界面：左侧客户端列表，中间 DORA 流程图，右侧报文详情。

use std::io::Read;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::mpsc::{self, Receiver, TryRecvError};
use std::time::{Duration, Instant};

use eframe::egui::{
    self, pos2, vec2, Align, Align2, Color32, CursorIcon, FontId, Id, Margin, Rect, Response,
    RichText, Rounding, Sense, Stroke, Ui,
};
use eframe::epaint::Shape;
use sha2::{Digest, Sha256};

use crate::analysis::{
    analyze_http, analyze_tftp, boot_info, boot_url, diagnose_http, diagnose_tftp, human_bytes,
    BootInfo, Flow, FlowStatus, HttpSession, HttpState, Severity, Step, StepState, TftpSession,
    TftpState, STUCK_AFTER_SECS,
};
use crate::capture::{self, now_epoch, CaptureEvent, IfaceInfo, LiveCapture};
use crate::demo;
use crate::dhcp::{
    format_clock, human_duration, mac_str, option_name, option_value, DhcpPacket, MsgType,
};
use crate::report;
use crate::tcp::TcpPacket;
use crate::tftp::TftpPacket;

mod theme {
    use eframe::egui::Color32;

    pub const BG: Color32 = Color32::from_rgb(0xF1, 0xF4, 0xF8);
    pub const WHITE: Color32 = Color32::WHITE;
    pub const SOFT: Color32 = Color32::from_rgb(0xF8, 0xFA, 0xFC);
    pub const BORDER: Color32 = Color32::from_rgb(0xE2, 0xE8, 0xF0);
    pub const TEXT: Color32 = Color32::from_rgb(0x12, 0x1C, 0x2E);
    pub const MUTED: Color32 = Color32::from_rgb(0x64, 0x74, 0x8B);
    pub const FAINT: Color32 = Color32::from_rgb(0x94, 0xA3, 0xB8);
    pub const ACCENT: Color32 = Color32::from_rgb(0x2D, 0x6C, 0xDF);
    pub const ACCENT_BG: Color32 = Color32::from_rgb(0xEA, 0xF1, 0xFE);
    pub const GREEN: Color32 = Color32::from_rgb(0x15, 0x80, 0x3D);
    pub const GREEN_BG: Color32 = Color32::from_rgb(0xEA, 0xF7, 0xEE);
    pub const AMBER: Color32 = Color32::from_rgb(0xB4, 0x53, 0x09);
    pub const AMBER_BG: Color32 = Color32::from_rgb(0xFD, 0xF4, 0xE3);
    pub const RED: Color32 = Color32::from_rgb(0xDC, 0x26, 0x26);
    pub const RED_BG: Color32 = Color32::from_rgb(0xFD, 0xEC, 0xEC);
    pub const GREY_BG: Color32 = Color32::from_rgb(0xF3, 0xF5, 0xF8);
}

use theme::*;

#[derive(Clone, Copy, PartialEq, Eq)]
enum Mode {
    Empty,
    Demo,
    Live,
    File,
}

impl Mode {
    fn label(self) -> &'static str {
        match self {
            Mode::Empty => "等待数据",
            Mode::Demo => "演示模式",
            Mode::Live => "实时抓包",
            Mode::File => "离线分析",
        }
    }
}

pub enum StartMode {
    Empty,
    Demo,
    File(PathBuf),
}

enum CenterAction {
    Demo,
    OpenFile,
    Export,
    RenewDhcp,
}

#[derive(Clone, PartialEq)]
enum InstallPhase {
    Idle,
    Downloading,
    Launched,
    Failed(String),
}

#[derive(Clone)]
struct LocalInstaller {
    path: PathBuf,
    official: bool,
    size: u64,
}

pub struct App {
    packets: Vec<DhcpPacket>,
    tftp_packets: Vec<TftpPacket>,
    tftp_sessions: Vec<TftpSession>,
    http_packets: Vec<TcpPacket>,
    http_sessions: Vec<HttpSession>,
    flows: Vec<Flow>,
    selected_mac: Option<[u8; 6]>,
    selected_step: Option<Step>,
    selected_packet: Option<usize>,
    mode: Mode,
    capture: Option<LiveCapture>,
    capture_error: Option<String>,
    interfaces: Vec<IfaceInfo>,
    iface_idx: usize,
    iface_error: Option<String>,
    dirty: bool,
    last_analyze: Instant,
    toast: Option<(String, Instant)>,
    show_help: bool,
    show_npcap_wizard: bool,
    install_phase: InstallPhase,
    install_rx: Option<Receiver<Result<PathBuf, String>>>,
    local_installer: Option<LocalInstaller>,
    last_driver_check: Instant,
    dhcp_renew_rx: Option<Receiver<Result<(), String>>>,
    dhcp_renew_running: bool,
    show_renew_confirm: bool,
    show_all_interfaces: bool,
    logo: Option<egui::TextureHandle>,
    only_problems: bool,
    source_label: String,
}

impl App {
    pub fn new(cc: &eframe::CreationContext<'_>, start: StartMode) -> Self {
        setup_fonts(&cc.egui_ctx);
        setup_style(&cc.egui_ctx);

        let (interfaces, iface_error) = capture::list_interfaces();
        let (interfaces, iface_idx) = prepare_interfaces(interfaces);
        let driver_missing = interfaces.is_empty() && iface_error.is_some();
        // 冷启动且缺驱动时，直接弹安装引导；用 --demo / pcap 启动时不打扰。
        let auto_wizard = driver_missing && matches!(&start, StartMode::Empty);

        let mut app = Self {
            packets: Vec::new(),
            tftp_packets: Vec::new(),
            tftp_sessions: Vec::new(),
            http_packets: Vec::new(),
            http_sessions: Vec::new(),
            flows: Vec::new(),
            selected_mac: None,
            selected_step: None,
            selected_packet: None,
            mode: Mode::Empty,
            capture: None,
            capture_error: None,
            interfaces,
            iface_idx,
            iface_error,
            dirty: false,
            last_analyze: Instant::now(),
            toast: None,
            show_help: false,
            show_npcap_wizard: auto_wizard,
            install_phase: InstallPhase::Idle,
            install_rx: None,
            local_installer: find_local_installer(),
            last_driver_check: Instant::now(),
            dhcp_renew_rx: None,
            dhcp_renew_running: false,
            show_renew_confirm: false,
            show_all_interfaces: false,
            logo: load_logo_texture(&cc.egui_ctx),
            only_problems: false,
            source_label: "未开始".to_string(),
        };

        match start {
            StartMode::Demo => app.load_demo(),
            StartMode::File(path) => app.load_file(path),
            StartMode::Empty => {}
        }
        app
    }

    fn toast(&mut self, msg: impl Into<String>) {
        self.toast = Some((msg.into(), Instant::now()));
    }

    fn current_now(&self) -> f64 {
        match self.mode {
            Mode::Live => now_epoch(),
            _ => {
                let last = self
                    .packets
                    .iter()
                    .map(|p| p.ts)
                    .chain(self.tftp_packets.iter().map(|p| p.ts))
                    .chain(self.http_packets.iter().map(|p| p.ts))
                    .fold(f64::MIN, f64::max);
                last.max(0.0) + 60.0
            }
        }
    }

    fn rebuild(&mut self, force_select: bool) {
        let now = self.current_now();
        self.tftp_sessions = analyze_tftp(&self.tftp_packets);
        self.http_sessions = analyze_http(&self.http_packets);
        self.flows = crate::analysis::analyze_flows(
            &self.packets,
            &self.tftp_sessions,
            &self.http_sessions,
            now,
        );
        self.last_analyze = Instant::now();
        self.dirty = false;

        let still_exists = self
            .selected_mac
            .map(|m| self.flows.iter().any(|f| f.mac == m))
            .unwrap_or(false);
        if force_select || !still_exists {
            let first = self.flows.first().map(|f| f.mac);
            if let Some(mac) = first {
                self.select_flow(mac);
            } else {
                self.selected_mac = None;
                self.selected_step = None;
                self.selected_packet = None;
            }
        }
        if let Some(idx) = self.selected_packet {
            let max = self
                .flows
                .iter()
                .find(|f| Some(f.mac) == self.selected_mac)
                .map(|f| f.packets.len())
                .unwrap_or(0);
            if idx >= max {
                self.selected_packet = None;
            }
        }
    }

    fn select_flow(&mut self, mac: [u8; 6]) {
        crate::log_line(format!("select_flow {}", mac_str(&mac)));
        self.selected_mac = Some(mac);
        let blocked = self
            .flows
            .iter()
            .find(|f| f.mac == mac)
            .and_then(|f| f.diag.blocked_at);
        let step = blocked.or_else(|| {
            Step::ALL
                .iter()
                .copied()
                .find(|s| self.first_packet_for_step(*s).is_some())
        });
        self.selected_step = step;
        self.selected_packet = step
            .and_then(|s| self.first_packet_for_step(s))
            .or_else(|| self.first_extra_packet());
    }

    fn select_step(&mut self, step: Step) {
        self.selected_step = Some(step);
        self.selected_packet = self
            .first_packet_for_step(step)
            .or_else(|| self.first_extra_packet());
    }

    fn first_packet_for_step(&self, step: Step) -> Option<usize> {
        let flow = self
            .flows
            .iter()
            .find(|f| Some(f.mac) == self.selected_mac)?;
        flow.packets
            .iter()
            .position(|p| p.xid == flow.xid && p.msg_type == step.msg_type())
    }

    fn first_extra_packet(&self) -> Option<usize> {
        let flow = self
            .flows
            .iter()
            .find(|f| Some(f.mac) == self.selected_mac)?;
        flow.packets.iter().position(|p| {
            p.xid == flow.xid && matches!(p.msg_type, MsgType::Nak | MsgType::Decline)
        })
    }

    /// 重新加载网卡列表；成功时顺带关闭安装引导。
    fn recheck_driver(&mut self) -> bool {
        let (interfaces, err) = capture::list_interfaces();
        if interfaces.is_empty() {
            self.iface_error = err.or_else(|| self.iface_error.clone());
            self.interfaces.clear();
            self.iface_idx = 0;
            false
        } else {
            let (interfaces, idx) = prepare_interfaces(interfaces);
            self.interfaces = interfaces;
            self.iface_idx = idx;
            self.iface_error = None;
            self.show_npcap_wizard = false;
            self.install_phase = InstallPhase::Idle;
            true
        }
    }

    fn refresh_interfaces(&mut self) {
        if self.recheck_driver() {
            self.toast("网卡列表已刷新");
        } else {
            self.toast("仍未检测到抓包驱动，点「安装 Npcap」按引导安装");
        }
    }

    fn poll_npcap_download(&mut self) {
        let Some(rx) = &self.install_rx else {
            return;
        };
        match rx.try_recv() {
            Ok(Ok(path)) => {
                self.install_rx = None;
                match launch_npcap_installer(&path, true) {
                    Ok(()) => {
                        self.install_phase = InstallPhase::Launched;
                        self.last_driver_check = Instant::now();
                    }
                    Err(e) => self.install_phase = InstallPhase::Failed(e),
                }
            }
            Ok(Err(e)) => {
                self.install_rx = None;
                self.install_phase = InstallPhase::Failed(e);
            }
            Err(TryRecvError::Empty) => {}
            Err(TryRecvError::Disconnected) => {
                self.install_rx = None;
                self.install_phase =
                    InstallPhase::Failed("下载线程异常退出，请重试。".to_string());
            }
        }
    }

    fn start_npcap_download(&mut self) {
        if self.install_rx.is_some() {
            return;
        }
        let (tx, rx) = mpsc::channel();
        self.install_rx = Some(rx);
        self.install_phase = InstallPhase::Downloading;
        std::thread::spawn(move || {
            let _ = tx.send(download_npcap());
        });
    }

    fn start_capture(&mut self) {
        let Some(iface) = self.interfaces.get(self.iface_idx) else {
            self.show_npcap_wizard = true;
            self.capture_error = Some(
                "没有可用的网卡：抓包驱动可能未安装。已为你打开安装引导；也可以点中间的「看演示数据」/「打开 pcap 文件」。"
                    .to_string(),
            );
            return;
        };
        let name = iface.name.clone();
        let label = iface.label.clone();
        match LiveCapture::start(&name, &label) {
            Ok(cap) => {
                self.capture = Some(cap);
                self.mode = Mode::Live;
                self.source_label = format!("实时抓包 · {label}");
                self.capture_error = None;
                self.toast(format!("开始在「{}」上抓包", short_iface(&label)));
            }
            Err(e) => {
                self.capture_error = Some(e);
            }
        }
    }

    fn stop_capture(&mut self) {
        if self.capture.take().is_some() {
            self.toast("已停止抓包");
        }
        self.dhcp_renew_rx = None;
        self.dhcp_renew_running = false;
        self.show_renew_confirm = false;
    }

    fn selected_iface_ip(&self) -> Option<String> {
        self.interfaces
            .get(self.iface_idx)
            .and_then(|i| i.ipv4.first().cloned())
    }

    fn request_renew(&mut self) {
        if self.capture.is_none() {
            self.toast("请先点「开始抓包」，再重新获取 IP");
            return;
        }
        if self.dhcp_renew_running {
            return;
        }
        if self.selected_iface_ip().is_none() {
            self.toast("所选网卡没有 IPv4 地址，无法自动重新获取；可直接在命令行执行 ipconfig /renew");
            return;
        }
        self.show_renew_confirm = true;
    }

    fn start_dhcp_renew(&mut self) {
        let Some(ip) = self.selected_iface_ip() else {
            self.toast("所选网卡没有 IPv4 地址");
            return;
        };
        if self.capture.is_none() {
            self.toast("请先点「开始抓包」");
            return;
        }
        let (tx, rx) = mpsc::channel();
        self.dhcp_renew_rx = Some(rx);
        self.dhcp_renew_running = true;
        self.toast("正在释放并重新获取 IP（会短暂断网）…");
        std::thread::spawn(move || {
            let _ = tx.send(run_dhcp_renew(&ip));
        });
    }

    fn poll_dhcp_renew(&mut self) {
        let Some(rx) = &self.dhcp_renew_rx else {
            return;
        };
        match rx.try_recv() {
            Ok(Ok(())) => {
                self.dhcp_renew_rx = None;
                self.dhcp_renew_running = false;
                self.toast("已触发 DHCP 重新获取，等待报文…");
            }
            Ok(Err(e)) => {
                self.dhcp_renew_rx = None;
                self.dhcp_renew_running = false;
                self.toast(e);
            }
            Err(TryRecvError::Empty) => {}
            Err(TryRecvError::Disconnected) => {
                self.dhcp_renew_rx = None;
                self.dhcp_renew_running = false;
                self.toast("重新获取 IP 的进程异常退出，请在命令行手动执行 ipconfig /renew");
            }
        }
    }

    fn renew_confirm_window(&mut self, ctx: &egui::Context) {
        if !self.show_renew_confirm {
            return;
        }
        let iface_label = self
            .interfaces
            .get(self.iface_idx)
            .map(|i| i.label.clone())
            .unwrap_or_default();
        let ip = self.selected_iface_ip().unwrap_or_default();
        let mut close = false;
        let mut go = false;
        egui::Window::new("重新获取 IP？")
            .collapsible(false)
            .resizable(false)
            .default_width(520.0)
            .anchor(Align2::CENTER_CENTER, [0.0, 0.0])
            .show(ctx, |ui| {
                ui.label(
                    RichText::new("会对这张网卡执行释放 + 重新获取 DHCP 地址：")
                        .size(12.0)
                        .color(TEXT),
                );
                ui.add_space(4.0);
                egui::Frame::none()
                    .fill(SOFT)
                    .stroke(stroke(1.0, BORDER))
                    .rounding(Rounding::same(8.0))
                    .inner_margin(Margin::same(10.0))
                    .show(ui, |ui| {
                        ui.label(RichText::new(iface_label).size(11.0).color(TEXT));
                        ui.label(RichText::new(format!("IPv4：{ip}")).size(11.0).color(MUTED));
                    });
                ui.add_space(8.0);
                ui.label(
                    RichText::new(
                        "网络会中断几秒，远程桌面、会议或下载可能掉线。请确认已经点过「开始抓包」再继续。",
                    )
                    .size(11.0)
                    .color(AMBER),
                );
                ui.add_space(8.0);
                ui.horizontal(|ui| {
                    let btn = egui::Button::new(
                        RichText::new("开始重新获取").color(WHITE).strong(),
                    )
                    .fill(ACCENT)
                    .min_size(vec2(130.0, 30.0));
                    if ui.add(btn).clicked() {
                        go = true;
                    }
                    if ui.button("取消").clicked() {
                        close = true;
                    }
                });
            });
        if go {
            self.show_renew_confirm = false;
            self.start_dhcp_renew();
        } else if close {
            self.show_renew_confirm = false;
        }
    }

    fn load_demo(&mut self) {
        crate::log_line("load_demo start");
        self.stop_capture();
        let base = now_epoch();
        self.packets = demo::demo_packets(base);
        self.tftp_packets = demo::demo_tftp(base);
        self.http_packets = demo::demo_http(base);
        self.mode = Mode::Demo;
        self.source_label = "内置演示数据".to_string();
        self.capture_error = None;
        self.rebuild(true);
        // 演示默认聚焦最典型的“卡在 OFFER”场景
        if let Some(flow) = self
            .flows
            .iter()
            .find(|f| f.diag.blocked_at == Some(Step::Offer))
            .map(|f| f.mac)
        {
            self.select_flow(flow);
        }
        self.toast("已加载演示数据：7 个典型场景");
        crate::log_line(format!(
            "load_demo done: flows={}, tftp={}, http={}",
            self.flows.len(),
            self.tftp_sessions.len(),
            self.http_sessions.len()
        ));
    }

    fn load_file(&mut self, path: PathBuf) {
        match capture::load_capture_file(&path) {
            Ok(capture) => {
                self.stop_capture();
                let dhcp_count = capture.dhcp.len();
                let tftp_count = capture.tftp.len();
                let tcp_count = capture.tcp.len();
                self.packets = capture.dhcp;
                self.tftp_packets = capture.tftp;
                self.http_packets = capture.tcp;
                self.mode = Mode::File;
                self.source_label = format!(
                    "文件 · {}",
                    path.file_name()
                        .map(|n| n.to_string_lossy().to_string())
                        .unwrap_or_else(|| path.display().to_string())
                );
                self.capture_error = None;
                self.rebuild(true);
                self.toast(format!(
                    "已加载 {dhcp_count} 个 DHCP 报文、{tftp_count} 个 TFTP 报文、{tcp_count} 个 TCP 报文"
                ));
            }
            Err(e) => self.toast(format!("打开失败：{e}")),
        }
    }

    fn open_file_dialog(&mut self) {
        if let Some(path) = rfd::FileDialog::new()
            .add_filter("抓包文件", &["pcap", "cap", "pcapng"])
            .set_title("选择 pcap / pcapng 文件")
            .pick_file()
        {
            self.load_file(path);
        }
    }

    fn export_report(&mut self) {
        if self.flows.is_empty() && self.tftp_sessions.is_empty() {
            self.toast("没有可导出的数据");
            return;
        }
        let default = format!(
            "dhcp-诊断报告-{}.md",
            chrono::Local::now().format("%Y%m%d-%H%M%S")
        );
        if let Some(path) = rfd::FileDialog::new()
            .set_file_name(&default)
            .add_filter("Markdown", &["md"])
            .save_file()
        {
            let now = self.current_now();
            let text =
                report::build_report(&self.flows, &self.tftp_sessions, &self.source_label, now);
            match std::fs::write(&path, text) {
                Ok(_) => self.toast(format!("报告已保存：{}", path.display())),
                Err(e) => self.toast(format!("保存失败：{e}")),
            }
        }
    }

    fn save_pcap_dialog(&mut self) {
        if self.packets.is_empty() && self.tftp_packets.is_empty() {
            self.toast("没有可保存的报文");
            return;
        }
        let default = format!(
            "dhcp-capture-{}.pcap",
            chrono::Local::now().format("%Y%m%d-%H%M%S")
        );
        if let Some(path) = rfd::FileDialog::new()
            .set_file_name(&default)
            .add_filter("pcap", &["pcap"])
            .set_title("保存 DHCP + TFTP 报文")
            .save_file()
        {
            match capture::save_pcap(&path, &self.packets, &self.tftp_packets) {
                Ok(n) => self.toast(format!("已保存 {n} 个报文：{}", path.display())),
                Err(e) => self.toast(format!("保存失败：{e}")),
            }
        }
    }

    fn clear_all(&mut self) {
        self.stop_capture();
        self.packets.clear();
        self.tftp_packets.clear();
        self.tftp_sessions.clear();
        self.http_packets.clear();
        self.http_sessions.clear();
        self.flows.clear();
        self.selected_mac = None;
        self.selected_step = None;
        self.selected_packet = None;
        self.mode = Mode::Empty;
        self.source_label = "未开始".to_string();
        self.dirty = false;
    }

    fn poll_capture(&mut self) {
        let Some(cap) = self.capture.as_ref() else {
            return;
        };
        let events = cap.poll();
        let mut added = 0usize;
        let mut error = None;
        for ev in events {
            match ev {
                CaptureEvent::Dhcp(p) => {
                    self.packets.push(*p);
                    added += 1;
                }
                CaptureEvent::Tftp(t) => {
                    self.tftp_packets.push(*t);
                    added += 1;
                }
                CaptureEvent::Tcp(t) => {
                    self.http_packets.push(*t);
                    added += 1;
                }
                CaptureEvent::Error(e) => {
                    error = Some(e);
                    break;
                }
            }
        }
        if added > 0 {
            self.dirty = true;
        }
        if let Some(e) = error {
            self.capture = None;
            self.capture_error = Some(e);
        }
    }

    fn selected_flow_index(&self) -> Option<usize> {
        self.selected_mac
            .and_then(|m| self.flows.iter().position(|f| f.mac == m))
    }
}

fn short_iface(label: &str) -> String {
    let s = label.split("  ·  ").next().unwrap_or(label);
    if s.chars().count() > 28 {
        s.chars().take(28).collect::<String>() + "…"
    } else {
        s.to_string()
    }
}

/// 整理网卡列表：标记默认路由网卡、排序、挑一个默认选中项。
fn prepare_interfaces(mut interfaces: Vec<IfaceInfo>) -> (Vec<IfaceInfo>, usize) {
    if interfaces.is_empty() {
        return (interfaces, 0);
    }

    let ip_count = interfaces.iter().filter(|i| i.has_ip).count();
    let default_ips = if ip_count > 1 {
        detect_default_route_ips()
    } else {
        Vec::new()
    };
    for iface in &mut interfaces {
        iface.is_default = iface
            .ipv4
            .iter()
            .any(|ip| default_ips.iter().any(|d| d == ip));
    }

    interfaces.sort_by(|a, b| {
        (
            !a.is_default,
            a.is_loopback,
            !a.has_ip,
            a.label.to_lowercase(),
        )
            .cmp(&(
                !b.is_default,
                b.is_loopback,
                !b.has_ip,
                b.label.to_lowercase(),
            ))
    });

    let idx = interfaces
        .iter()
        .position(|i| i.is_default)
        .or_else(|| {
            interfaces
                .iter()
                .position(|i| !i.is_loopback && i.has_ip && looks_physical(i))
        })
        .or_else(|| interfaces.iter().position(|i| !i.is_loopback && i.has_ip))
        .or_else(|| interfaces.iter().position(|i| !i.is_loopback))
        .unwrap_or(0);
    (interfaces, idx)
}

#[cfg(windows)]
fn detect_default_route_ips() -> Vec<String> {
    let script = "Get-NetIPConfiguration | Where-Object { $_.IPv4DefaultGateway -ne $null } | ForEach-Object { $_.IPv4Address.IPAddress }";
    let output = hidden_command("powershell.exe")
        .args([
            "-NoProfile",
            "-ExecutionPolicy",
            "Bypass",
            "-Command",
            script,
        ])
        .output();
    if let Ok(out) = output {
        if out.status.success() {
            let text = String::from_utf8_lossy(&out.stdout);
            return text
                .lines()
                .map(|s| s.trim().to_string())
                .filter(|s| !s.is_empty())
                .collect();
        }
    }
    Vec::new()
}

#[cfg(not(windows))]
fn detect_default_route_ips() -> Vec<String> {
    Vec::new()
}

fn looks_physical(i: &IfaceInfo) -> bool {
    let lower = i.label.to_lowercase();
    ![
        "hyper-v",
        "vmware",
        "virtualbox",
        "wan miniport",
        "loopback",
        "vpn",
        "tap-",
        "tailscale",
        "zerotier",
        "wireguard",
        "openvpn",
        "npcap",
    ]
    .iter()
    .any(|name| lower.contains(name))
}

/// 默认下拉列表里隐藏的网卡：虚拟网卡、WAN Miniport、无 IPv4、Loopback。
/// 当前默认路由所在网卡永远显示。
fn interface_is_hidden(i: &IfaceInfo) -> bool {
    if i.is_default {
        return false;
    }
    if !i.has_ip {
        return true;
    }
    let lower = i.label.to_lowercase();
    [
        "wan miniport",
        "loopback",
        "kernel debug",
        "hyper-v",
        "vmware",
        "virtualbox",
        "npcap",
        "vpn",
        "tap-",
        "tailscale",
        "zerotier",
        "wireguard",
        "openvpn",
    ]
    .iter()
    .any(|name| lower.contains(name))
}

fn interface_display_label(i: &IfaceInfo) -> String {
    if i.is_default {
        format!("{}   ● 当前上网", i.label)
    } else {
        i.label.clone()
    }
}

impl eframe::App for App {
    fn update(&mut self, ctx: &egui::Context, _frame: &mut eframe::Frame) {
        self.poll_capture();
        self.poll_npcap_download();
        self.poll_dhcp_renew();

        // 安装引导开着时，每 2 秒自动重新检测一次驱动
        if self.show_npcap_wizard
            && self.interfaces.is_empty()
            && self.last_driver_check.elapsed() >= Duration::from_secs(2)
        {
            self.last_driver_check = Instant::now();
            if self.recheck_driver() {
                self.toast("Npcap 已就绪，可以开始抓包了");
            }
        }

        // 支持把 pcap 文件直接拖进窗口
        if let Some(path) = ctx.input(|i| {
            i.raw
                .dropped_files
                .iter()
                .find_map(|f| f.path.clone())
        }) {
            self.load_file(path);
        }

        let elapsed = self.last_analyze.elapsed();
        let periodic = self.mode == Mode::Live && elapsed >= Duration::from_millis(800);
        if (self.dirty && elapsed >= Duration::from_millis(150)) || periodic {
            self.rebuild(false);
        }
        if self.mode == Mode::Live {
            ctx.request_repaint_after(Duration::from_millis(300));
        } else if self.dirty {
            ctx.request_repaint_after(Duration::from_millis(150));
        }
        if self.show_npcap_wizard || self.install_rx.is_some() || self.dhcp_renew_running {
            ctx.request_repaint_after(Duration::from_millis(400));
        }

        self.top_panel(ctx);
        self.left_panel(ctx);
        self.right_panel(ctx);
        self.central(ctx);
        self.npcap_wizard(ctx);
        self.renew_confirm_window(ctx);
        self.help_window(ctx);
        self.draw_toast(ctx);
    }
}

// ---------------------------------------------------------------------------
// 顶部工具栏
// ---------------------------------------------------------------------------

impl App {
    fn top_panel(&mut self, ctx: &egui::Context) {
        egui::TopBottomPanel::top("top")
            .frame(
                egui::Frame::none()
                    .fill(WHITE)
                    .inner_margin(Margin {
                        left: 16.0,
                        right: 16.0,
                        top: 10.0,
                        bottom: 10.0,
                    }),
            )
            .show(ctx, |ui| {
                ui.horizontal(|ui| {
                    if let Some(logo) = &self.logo {
                        ui.add(egui::Image::new(egui::load::SizedTexture::new(
                            logo.id(),
                            vec2(40.0, 40.0),
                        )));
                    } else {
                        let (mark, _) =
                            ui.allocate_exact_size(vec2(36.0, 36.0), Sense::hover());
                        ui.painter()
                            .rect_filled(mark, Rounding::same(10.0), ACCENT);
                        ui.painter().text(
                            mark.center(),
                            Align2::CENTER_CENTER,
                            "D",
                            FontId::proportional(21.0),
                            WHITE,
                        );
                    }
                    ui.add_space(10.0);
                    ui.vertical(|ui| {
                        ui.label(RichText::new("DHCP 数据包分析").size(18.0).strong().color(TEXT));
                        ui.label(
                            RichText::new("抓包 · DORA 流程图 · 一眼看出卡在哪一步")
                                .size(11.0)
                                .color(MUTED),
                        );
                    });
                    ui.with_layout(egui::Layout::right_to_left(Align::Center), |ui| {
                        let (mode_color, mode_bg) = match self.mode {
                            Mode::Live => (GREEN, GREEN_BG),
                            Mode::Demo => (ACCENT, ACCENT_BG),
                            Mode::File => (MUTED, GREY_BG),
                            Mode::Empty => (MUTED, GREY_BG),
                        };
                        chip(ui, self.mode.label(), mode_color, mode_bg);
                        ui.label(
                            RichText::new(format!(
                                "{} 报文 · {} 客户端",
                                self.packets.len(),
                                self.flows.len()
                            ))
                            .size(11.0)
                            .color(MUTED),
                        );
                    });
                });

                ui.add_space(8.0);
                ui.horizontal_wrapped(|ui| {
                    ui.label(RichText::new("网卡").size(12.0).color(MUTED));
                    let current = self
                        .interfaces
                        .get(self.iface_idx)
                        .map(|i| {
                            let base = short_iface(&i.label);
                            if i.is_default {
                                format!("● {base}")
                            } else {
                                base
                            }
                        })
                        .unwrap_or_else(|| "未检测到网卡".to_string());

                    let mut new_idx = self.iface_idx;
                    let mut show_all = self.show_all_interfaces;
                    let mut hidden_count = 0usize;
                    let mut items: Vec<(usize, String)> = Vec::new();
                    for (i, iface) in self.interfaces.iter().enumerate() {
                        let hidden = interface_is_hidden(iface);
                        if hidden {
                            hidden_count += 1;
                        }
                        if !hidden || show_all || i == self.iface_idx {
                            items.push((i, interface_display_label(iface)));
                        }
                    }

                    egui::ComboBox::from_id_source("iface_combo")
                        .width(320.0)
                        .selected_text(RichText::new(current).size(12.0))
                        .show_ui(ui, |ui| {
                            ui.checkbox(
                                &mut show_all,
                                RichText::new("显示全部网卡（含虚拟 / 无 IP）").size(11.0),
                            );
                            if hidden_count > 0 && !show_all {
                                ui.label(
                                    RichText::new(format!(
                                        "已隐藏 {hidden_count} 张虚拟 / 无 IP 网卡"
                                    ))
                                    .size(10.0)
                                    .color(FAINT),
                                );
                            }
                            ui.separator();
                            if items.is_empty() {
                                ui.label(
                                    RichText::new("没有可用网卡").size(12.0).color(MUTED),
                                );
                            }
                            for (i, label) in &items {
                                ui.selectable_value(
                                    &mut new_idx,
                                    *i,
                                    RichText::new(label.clone()).size(12.0),
                                );
                            }
                        });
                    if show_all != self.show_all_interfaces {
                        self.show_all_interfaces = show_all;
                    }
                    if new_idx != self.iface_idx {
                        self.iface_idx = new_idx;
                    }
                    if ui.button("刷新").clicked() {
                        self.refresh_interfaces();
                    }
                    ui.separator();

                    if self.capture.is_some() {
                        let btn = egui::Button::new(
                            RichText::new("■  停止抓包").color(WHITE).strong(),
                        )
                        .fill(RED)
                        .min_size(vec2(108.0, 28.0));
                        if ui.add(btn).clicked() {
                            self.stop_capture();
                        }
                    } else {
                        let btn = egui::Button::new(
                            RichText::new("●  开始抓包").color(WHITE).strong(),
                        )
                        .fill(ACCENT)
                        .min_size(vec2(108.0, 28.0));
                        if ui.add(btn).clicked() {
                            self.start_capture();
                        }
                    }

                    ui.separator();
                    if ui.button("清空").clicked() {
                        self.clear_all();
                    }
                    if ui
                        .add_enabled(!self.flows.is_empty(), egui::Button::new("导出报告"))
                        .clicked()
                    {
                        self.export_report();
                    }
                    if ui
                        .add_enabled(!self.packets.is_empty(), egui::Button::new("保存 pcap"))
                        .on_hover_text(
                            "只保存 DHCP 报文（UDP 67/68），可直接用 Wireshark 打开",
                        )
                        .clicked()
                    {
                        self.save_pcap_dialog();
                    }
                    if ui.button("帮助").clicked() {
                        self.show_help = true;
                    }
                });

                if let Some(err) = self.capture_error.clone() {
                    ui.add_space(8.0);
                    let mut close = false;
                    egui::Frame::none()
                        .fill(RED_BG)
                        .stroke(stroke(1.0, RED.gamma_multiply(0.35)))
                        .rounding(Rounding::same(8.0))
                        .inner_margin(Margin::symmetric(10.0, 6.0))
                        .show(ui, |ui| {
                            ui.horizontal(|ui| {
                                ui.label(
                                    RichText::new("抓包提示").size(11.0).strong().color(RED),
                                );
                                if ui.small_button("关闭").clicked() {
                                    close = true;
                                }
                            });
                            ui.add(
                                egui::Label::new(RichText::new(err).size(11.0).color(TEXT))
                                    .wrap(true),
                            );
                        });
                    if close {
                        self.capture_error = None;
                    }
                }

                if self.interfaces.is_empty() {
                    ui.add_space(6.0);
                    let mut retry = false;
                    let mut install = false;
                    let err = self
                        .iface_error
                        .clone()
                        .unwrap_or_else(|| "没有检测到可用网卡。".to_string());
                    egui::Frame::none()
                        .fill(AMBER_BG)
                        .stroke(stroke(1.0, AMBER.gamma_multiply(0.3)))
                        .rounding(Rounding::same(8.0))
                        .inner_margin(Margin::symmetric(10.0, 6.0))
                        .show(ui, |ui| {
                            ui.horizontal(|ui| {
                                ui.label(
                                    RichText::new("找不到网卡：抓包驱动未就绪")
                                        .size(11.5)
                                        .strong()
                                        .color(AMBER),
                                );
                                if ui.small_button("安装 Npcap").clicked() {
                                    install = true;
                                }
                                if ui.small_button("重新检测").clicked() {
                                    retry = true;
                                }
                            });
                            ui.add(
                                egui::Label::new(RichText::new(err).size(10.5).color(TEXT))
                                    .wrap(true),
                            );
                        });
                    if install {
                        self.show_npcap_wizard = true;
                    }
                    if retry {
                        self.refresh_interfaces();
                    }
                }
            });
    }
}

// ---------------------------------------------------------------------------
// 左侧客户端列表
// ---------------------------------------------------------------------------

impl App {
    fn left_panel(&mut self, ctx: &egui::Context) {
        let mut clicked: Option<[u8; 6]> = None;
        egui::SidePanel::left("clients")
            .resizable(true)
            .default_width(292.0)
            .width_range(256.0..=360.0)
            .frame(
                egui::Frame::none()
                    .fill(WHITE)
                    .inner_margin(Margin {
                        left: 12.0,
                        right: 8.0,
                        top: 12.0,
                        bottom: 10.0,
                    }),
            )
            .show(ctx, |ui| {
                ui.horizontal(|ui| {
                    ui.label(RichText::new("客户端").size(15.0).strong().color(TEXT));
                    ui.label(
                        RichText::new(format!("{}", self.flows.len()))
                            .size(11.0)
                            .color(MUTED),
                    );
                    ui.with_layout(egui::Layout::right_to_left(Align::Center), |ui| {
                        ui.checkbox(&mut self.only_problems, RichText::new("只看异常").size(11.0));
                    });
                });
                ui.label(
                    RichText::new("红色 = 卡住/失败，点一行看流程图")
                        .size(10.5)
                        .color(FAINT),
                );
                ui.add_space(6.0);
                ui.separator();
                ui.add_space(2.0);

                let problem_count = self
                    .flows
                    .iter()
                    .filter(|f| f.diag.status != FlowStatus::Ok)
                    .count();
                if problem_count > 0 && !self.only_problems {
                    ui.add_space(2.0);
                    ui.label(
                        RichText::new(format!("发现 {problem_count} 个异常会话"))
                            .size(10.5)
                            .color(RED),
                    );
                }

                // egui 0.27 在可滚动列表里点击行时，行和 ScrollArea 的拖拽控件
                // 会同时命中，触发 hit_test 的 unwrap panic。关掉拖拽滚动即可，
                // 滚轮滚动不受影响。
                egui::ScrollArea::vertical().drag_to_scroll(false)
                    .auto_shrink([false, false])
                    .show(ui, |ui| {
                        if self.flows.is_empty() {
                            return;
                        }
                        for flow in &self.flows {
                            if self.only_problems && flow.diag.status == FlowStatus::Ok {
                                continue;
                            }
                            if draw_flow_row(ui, flow, self.selected_mac == Some(flow.mac))
                                .clicked()
                            {
                                clicked = Some(flow.mac);
                            }
                            ui.add_space(2.0);
                        }
                    });
            });
        if let Some(mac) = clicked {
            self.select_flow(mac);
        }
    }
}

fn draw_flow_row(ui: &mut Ui, flow: &Flow, selected: bool) -> Response {
    let width = ui.available_width();
    let (rect, resp) = ui.allocate_exact_size(vec2(width, 66.0), Sense::click());
    if !ui.is_rect_visible(rect) {
        return resp;
    }
    let hovered = resp.hovered();
    let card = rect.shrink2(vec2(0.0, 2.0));
    let bg = if selected {
        ACCENT_BG
    } else if hovered {
        Color32::from_rgb(0xF4, 0xF7, 0xFB)
    } else {
        WHITE
    };
    let painter = ui.painter();
    painter.rect_filled(card, Rounding::same(9.0), bg);
    if selected {
        painter.rect_stroke(card, Rounding::same(9.0), stroke(1.5, ACCENT));
    }

    let status = flow.diag.status;
    let (fg, _) = status_palette(status);
    painter.circle_filled(pos2(card.left() + 15.0, card.top() + 18.0), 4.5, fg);

    let title = if flow.hostname.is_empty() {
        flow.mac_str()
    } else {
        flow.hostname.clone()
    };
    let status_text = match flow.diag.blocked_at {
        Some(step) => {
            if status == FlowStatus::Waiting {
                format!("等待 {}", step.title())
            } else if status == FlowStatus::Failed {
                format!("失败于 {}", step.title())
            } else {
                format!("卡在 {}", step.title())
            }
        }
        None => "四步完成".to_string(),
    };

    let galley = painter.layout_no_wrap(
        status.label().to_string(),
        FontId::proportional(10.0),
        fg,
    );
    let pill_w = galley.size().x + 14.0;
    let pill = Rect::from_min_size(
        pos2(card.right() - 10.0 - pill_w, card.top() + 10.0),
        vec2(pill_w, 18.0),
    );
    painter.rect_filled(pill, Rounding::same(9.0), status_palette(status).1);
    painter.galley(
        pill.center() - galley.size() / 2.0,
        galley,
        fg,
    );

    let clip = Rect::from_min_max(
        pos2(card.left() + 10.0, card.top()),
        pos2(card.right() - pill_w - 22.0, card.bottom()),
    )
    .intersect(card);
    let p = ui.painter().with_clip_rect(clip);
    p.text(
        pos2(card.left() + 26.0, card.top() + 9.0),
        Align2::LEFT_TOP,
        title,
        FontId::proportional(14.0),
        TEXT,
    );
    p.text(
        pos2(card.left() + 26.0, card.top() + 29.0),
        Align2::LEFT_TOP,
        flow.mac_str(),
        FontId::proportional(10.0),
        FAINT,
    );
    p.text(
        pos2(card.left() + 26.0, card.top() + 46.0),
        Align2::LEFT_TOP,
        status_text,
        FontId::proportional(10.5),
        fg,
    );
    painter.text(
        pos2(card.right() - 10.0, card.top() + 33.0),
        Align2::RIGHT_TOP,
        format!("{} 个报文", flow.packets.len()),
        FontId::proportional(9.5),
        FAINT,
    );

    resp.on_hover_cursor(CursorIcon::PointingHand)
}

// ---------------------------------------------------------------------------
// 中间：状态卡片 + DORA 流程图 + 诊断
// ---------------------------------------------------------------------------

impl App {
    fn central(&mut self, ctx: &egui::Context) {
        let mut action: Option<CenterAction> = None;
        let mut clicked_step: Option<Step> = None;
        let now = self.current_now();

        egui::CentralPanel::default()
            .frame(
                egui::Frame::none().fill(BG).inner_margin(Margin {
                    left: 14.0,
                    right: 14.0,
                    top: 12.0,
                    bottom: 12.0,
                }),
            )
            .show(ctx, |ui| {
                if self.flows.is_empty() {
                    if !self.tftp_sessions.is_empty() {
                        egui::ScrollArea::vertical().drag_to_scroll(false)
                            .auto_shrink([false, false])
                            .show(ui, |ui| {
                                draw_tftp_only(ui, &self.tftp_sessions, now);
                            });
                        return;
                    }
                    let live_stats = self
                        .capture
                        .as_ref()
                        .map(|c| (c.frames(), c.dhcp_packets()));
                    if let Some(a) = draw_empty_state(ui, live_stats) {
                        action = Some(a);
                    }
                    return;
                }

                if let Some(idx) = self.flows.iter().position(|f| Some(f.mac) == self.selected_mac) {
                    let flow = &self.flows[idx];
                    egui::ScrollArea::vertical().drag_to_scroll(false)
                        .auto_shrink([false, false])
                        .show(ui, |ui| {
                            draw_flow_header(ui, flow);
                            ui.add_space(10.0);

                            card(ui, WHITE, BORDER, |ui| {
                                ui.horizontal(|ui| {
                                    ui.label(
                                        RichText::new("DORA 流程图")
                                            .size(14.0)
                                            .strong()
                                            .color(TEXT),
                                    );
                                    ui.label(
                                        RichText::new("点击任意步骤，右侧看该步报文")
                                            .size(10.5)
                                            .color(FAINT),
                                    );
                                    ui.with_layout(
                                        egui::Layout::right_to_left(Align::Center),
                                        |ui| {
                                            ui.label(
                                                RichText::new(format!(
                                                    "本次事务 {} 个报文",
                                                    flow.attempt_packets().count()
                                                ))
                                                .size(10.5)
                                                .color(FAINT),
                                            );
                                        },
                                    );
                                });
                                ui.add_space(4.0);
                                if let Some(s) =
                                    draw_flowchart(ui, flow, self.selected_step)
                                {
                                    clicked_step = Some(s);
                                }
                            });

                            ui.add_space(10.0);
                            draw_analysis(ui, flow, &mut action);

                            if !flow.tftp.is_empty() {
                                ui.add_space(10.0);
                                draw_pxe(ui, flow, now);
                            }

                            if boot_info(flow).as_ref().and_then(boot_url).is_some() {
                                ui.add_space(10.0);
                                draw_http(ui, flow, now);
                            }

                            ui.add_space(8.0);
                            ui.label(
                                RichText::new(format!(
                                    "判定阈值：最后一条报文后超过 {:.0} 秒没有下一步，就算卡住",
                                    STUCK_AFTER_SECS
                                ))
                                .size(10.0)
                                .color(FAINT),
                            );
                        });
                } else {
                    ui.centered_and_justified(|ui| {
                        ui.label(RichText::new("请选择左侧的客户端").color(MUTED));
                    });
                }
            });

        if let Some(step) = clicked_step {
            self.select_step(step);
        }
        match action {
            Some(CenterAction::Demo) => self.load_demo(),
            Some(CenterAction::OpenFile) => self.open_file_dialog(),
            Some(CenterAction::Export) => self.export_report(),
            Some(CenterAction::RenewDhcp) => self.request_renew(),
            None => {}
        }
    }
}

fn draw_flow_header(ui: &mut Ui, flow: &Flow) {
    let diag = &flow.diag;
    let (fg, bg) = status_palette(diag.status);
    egui::Frame::none()
        .fill(bg)
        .stroke(stroke(1.0, fg.gamma_multiply(0.25)))
        .rounding(Rounding::same(12.0))
        .inner_margin(Margin::same(16.0))
        .show(ui, |ui| {
            ui.horizontal_top(|ui| {
                status_icon(ui, diag.status);
                ui.add_space(12.0);
                ui.vertical(|ui| {
                    ui.add(
                        egui::Label::new(
                            RichText::new(&diag.title)
                                .size(19.0)
                                .strong()
                                .color(TEXT),
                        )
                        .wrap(true),
                    );
                    ui.add_space(2.0);
                    ui.add(
                        egui::Label::new(
                            RichText::new(&diag.subtitle).size(12.0).color(MUTED),
                        )
                        .wrap(true),
                    );
                });
            });
            ui.add_space(10.0);
            ui.horizontal_wrapped(|ui| {
                chip(ui, format!("MAC {}", flow.mac_str()), MUTED, GREY_BG);
                chip(
                    ui,
                    format!("xid 0x{:08X}", flow.xid),
                    MUTED,
                    GREY_BG,
                );
                chip(
                    ui,
                    format!("耗时 {}", human_duration(flow.duration())),
                    MUTED,
                    GREY_BG,
                );
                if diag.retries > 0 {
                    chip(
                        ui,
                        format!("DISCOVER 重试 {} 次", diag.retries),
                        AMBER,
                        AMBER_BG,
                    );
                }
                if let Some(ip) = diag.lease_ip {
                    chip(ui, format!("地址 {ip}"), GREEN, GREEN_BG);
                }
                if let Some(vlan) = flow.packets.iter().find_map(|p| p.vlan) {
                    chip(ui, format!("VLAN {vlan}"), ACCENT, ACCENT_BG);
                }
                if let Some(g) = flow
                    .packets
                    .iter()
                    .map(|p| p.giaddr)
                    .find(|g| !g.is_unspecified())
                {
                    chip(ui, format!("中继 {g}"), ACCENT, ACCENT_BG);
                }
                if let Some(h) = diag.server {
                    let text = if diag.conflict.is_conflict() {
                        format!("服务器 {h}（选中）")
                    } else {
                        format!("服务器 {h}")
                    };
                    chip(ui, text, MUTED, GREY_BG);
                }
            });
        });
}

fn draw_flowchart(ui: &mut Ui, flow: &Flow, selected: Option<Step>) -> Option<Step> {
    let width = ui.available_width();
    let height = 228.0;
    let (rect, _) = ui.allocate_exact_size(vec2(width, height), Sense::hover());
    let painter = ui.painter_at(rect);
    painter.rect_filled(rect, Rounding::same(10.0), SOFT);

    let gap = (width * 0.035).clamp(10.0, 34.0);
    let node_w = ((width - 3.0 * gap - 12.0) / 4.0).max(72.0);
    let total = node_w * 4.0 + gap * 3.0;
    let start_x = rect.left() + ((width - total) * 0.5).max(4.0);
    let node_h = 106.0;
    let node_top = rect.top() + 46.0;

    let mut rects = [Rect::NOTHING; 4];
    let mut hovered = [false; 4];
    let mut clicked = None;
    for i in 0..4 {
        let x = start_x + i as f32 * (node_w + gap);
        let r = Rect::from_min_size(pos2(x, node_top), vec2(node_w, node_h));
        rects[i] = r;
        let resp = ui
            .interact(r, Id::new(("flow-step", i)), Sense::click())
            .on_hover_cursor(CursorIcon::PointingHand);
        hovered[i] = resp.hovered();
        if resp.clicked() {
            clicked = Some(Step::ALL[i]);
        }
    }

    // 先画节点之间的箭头
    for i in 0..3 {
        let a = pos2(rects[i].right() + 3.0, rects[i].center().y);
        let b = pos2(rects[i + 1].left() - 4.0, rects[i + 1].center().y);
        let next_state = flow.diag.steps[i + 1].state;
        let (color, dashed) = match next_state {
            StepState::Done => (GREEN.gamma_multiply(0.8), false),
            StepState::Pending => (AMBER, true),
            StepState::Stuck | StepState::Failed => (RED, true),
            _ => (FAINT, true),
        };
        if dashed {
            painter.extend(Shape::dashed_line(
                &[a, pos2(b.x - 7.0, b.y)],
                stroke(2.0, color),
                5.0,
                4.0,
            ));
        } else {
            painter.line_segment([a, pos2(b.x - 7.0, b.y)], stroke(2.0, color));
        }
        painter.add(Shape::convex_polygon(
            vec![
                pos2(b.x, b.y),
                pos2(b.x - 8.0, b.y - 5.0),
                pos2(b.x - 8.0, b.y + 5.0),
            ],
            color,
            Stroke::NONE,
        ));
    }

    for (i, step) in Step::ALL.iter().enumerate() {
        let r = rects[i];
        let info = &flow.diag.steps[i];
        let (fg, bg) = step_palette(info.state);
        let is_selected = selected == Some(*step);
        let is_blocked = flow.diag.blocked_at == Some(*step);

        painter.rect_filled(r, Rounding::same(10.0), bg);
        if is_selected {
            painter.rect_stroke(
                r.expand(2.0),
                Rounding::same(12.0),
                stroke(1.5, ACCENT.gamma_multiply(0.5)),
            );
        }
        let border = if is_selected {
            ACCENT
        } else if hovered[i] {
            fg.gamma_multiply(0.8)
        } else {
            fg.gamma_multiply(0.35)
        };
        painter.rect_stroke(
            r,
            Rounding::same(10.0),
            stroke(if is_selected { 2.0 } else { 1.0 }, border),
        );

        painter.text(
            pos2(r.center().x, r.top() + 17.0),
            Align2::CENTER_CENTER,
            format!("{}. {}", i + 1, step.title()),
            FontId::proportional(14.0),
            TEXT,
        );
        painter.text(
            pos2(r.center().x, r.top() + 41.0),
            Align2::CENTER_CENTER,
            info.state.label(),
            FontId::proportional(10.5),
            fg,
        );

        let note = if info.note.is_empty() { "—" } else { &info.note };
        let galley = painter.layout(
            note.to_string(),
            FontId::proportional(9.5),
            MUTED,
            (node_w - 12.0).max(20.0),
        );
        let note_rect = Rect::from_min_max(
            pos2(r.left() + 6.0, r.top() + 54.0),
            pos2(r.right() - 6.0, r.top() + 86.0),
        );
        let p = painter.with_clip_rect(note_rect);
        p.galley(pos2(r.left() + 6.0, r.top() + 55.0), galley, MUTED);

        let time = info
            .first_ts
            .map(|t| format!("+{:.3}s", (t - flow.diag.attempt_start).max(0.0)))
            .unwrap_or_else(|| "—".to_string());
        painter.text(
            pos2(r.center().x, r.bottom() - 11.0),
            Align2::CENTER_CENTER,
            format!("{} · {}", step.direction_cn(), time),
            FontId::proportional(8.5),
            FAINT,
        );

        if is_blocked {
            let (label, color) = if info.state == StepState::Pending {
                ("等待回应", AMBER)
            } else if info.state == StepState::Failed {
                ("在这一步失败", RED)
            } else {
                ("卡在这里", RED)
            };
            let pill_w = 88.0_f32;
            let pill = Rect::from_center_size(
                pos2(r.center().x, r.top() - 19.0),
                vec2(pill_w, 22.0),
            );
            painter.rect_filled(pill, Rounding::same(11.0), color);
            painter.text(
                pill.center(),
                Align2::CENTER_CENTER,
                label,
                FontId::proportional(11.0),
                WHITE,
            );
            painter.add(Shape::convex_polygon(
                vec![
                    pos2(pill.center().x - 4.0, pill.bottom() - 1.0),
                    pos2(pill.center().x + 4.0, pill.bottom() - 1.0),
                    pos2(pill.center().x, pill.bottom() + 5.0),
                ],
                color,
                Stroke::NONE,
            ));
        }
    }

    // 图例
    let mut x = rect.left() + 14.0;
    for (label, color) in [
        ("已完成", GREEN),
        ("等待中", AMBER),
        ("卡住 / 失败", RED),
        ("未发生", FAINT),
    ] {
        painter.circle_filled(pos2(x + 4.0, rect.bottom() - 20.0), 4.0, color);
        painter.text(
            pos2(x + 12.0, rect.bottom() - 20.0),
            Align2::LEFT_CENTER,
            label,
            FontId::proportional(9.5),
            MUTED,
        );
        x += 12.0 + 10.0 * label.chars().count() as f32 + 14.0;
    }
    if width > 580.0 {
        painter.text(
            pos2(rect.right() - 14.0, rect.bottom() - 20.0),
            Align2::RIGHT_CENTER,
            "实线箭头 = 已完成   虚线 = 缺失/异常",
            FontId::proportional(9.5),
            FAINT,
        );
    }
    clicked
}

fn draw_pxe(ui: &mut Ui, flow: &Flow, now: f64) {
    let boot = boot_info(flow);
    card(ui, WHITE, BORDER, |ui| {
        ui.horizontal(|ui| {
            ui.label(
                RichText::new("PXE 启动 · TFTP")
                    .size(14.0)
                    .strong()
                    .color(TEXT),
            );
            ui.label(
                RichText::new(format!("{} 次传输", flow.tftp.len()))
                    .size(10.5)
                    .color(FAINT),
            );
        });

        if let Some(boot) = &boot {
            let mut parts = Vec::new();
            if let Some(server) = &boot.server {
                parts.push(format!("option 66 = {server}"));
            }
            if let Some(file) = &boot.file {
                parts.push(format!("option 67 = {file}"));
            }
            if !parts.is_empty() {
                ui.label(RichText::new(parts.join("  ·  ")).size(10.5).color(MUTED));
            }
        }

        ui.add_space(6.0);
        for (index, session) in flow.tftp.iter().enumerate() {
            if index > 0 {
                ui.add_space(8.0);
                ui.separator();
                ui.add_space(8.0);
            }
            draw_tftp_session(ui, session, now, boot.as_ref());
        }
    });
}

fn draw_tftp_session(ui: &mut Ui, session: &TftpSession, now: f64, boot: Option<&BootInfo>) {
    let state = session.state(now);
    let (fg, bg) = match state {
        TftpState::Completed => (GREEN, GREEN_BG),
        TftpState::Running => (ACCENT, ACCENT_BG),
        TftpState::NoResponse | TftpState::Failed => (RED, RED_BG),
    };

    ui.horizontal(|ui| {
        chip(ui, state.cn(), fg, bg);
        ui.label(
            RichText::new(if session.filename.is_empty() {
                "(未命名文件)"
            } else {
                session.filename.as_str()
            })
            .size(13.0)
            .strong()
            .color(TEXT),
        );
    });

    ui.add_space(4.0);
    let server = if session.server_port == 0 {
        session.server_ip.to_string()
    } else {
        format!("{}:{}", session.server_ip, session.server_port)
    };
    ui.label(
        RichText::new(format!(
            "服务器 {server}  ·  客户端 {}:{}",
            session.client_ip, session.client_port
        ))
        .size(10.5)
        .color(MUTED),
    );

    let size = session.data_bytes as f64 / 1024.0;
    let total = session.tsize().map(|t| t as f64 / 1024.0);
    let size_text = match total {
        Some(total) => format!("{size:.1} / {total:.1} KiB"),
        None => format!("{size:.1} KiB"),
    };
    ui.label(
        RichText::new(format!(
            "{}  ·  {} 块  ·  用时 {:.2}s  ·  {:.0} KiB/s",
            size_text,
            session.blocks_seen,
            session.duration(),
            session.rate_kib()
        ))
        .size(10.5)
        .color(FAINT),
    );

    if let Some(total) = total {
        if total > 0.0 {
            let progress = (size / total).clamp(0.0, 1.0) as f32;
            ui.add(
                egui::ProgressBar::new(progress)
                    .desired_height(6.0),
            );
        }
    }

    if !session.options.is_empty() {
        let options = session
            .options
            .iter()
            .map(|(key, value)| format!("{key}={value}"))
            .collect::<Vec<_>>()
            .join("  ");
        ui.label(RichText::new(options).size(10.0).color(FAINT));
    }

    ui.add_space(6.0);
    for finding in diagnose_tftp(session, now, boot) {
        let (color, bg) = match finding.severity {
            Severity::Info => (GREEN, GREEN_BG),
            Severity::Warn => (AMBER, AMBER_BG),
            Severity::Error => (RED, RED_BG),
        };
        egui::Frame::none()
            .fill(bg)
            .rounding(Rounding::same(8.0))
            .inner_margin(Margin::symmetric(10.0, 6.0))
            .show(ui, |ui| {
                ui.label(RichText::new(&finding.title).size(11.5).strong().color(color));
                if !finding.detail.is_empty() {
                    ui.label(
                        RichText::new(&finding.detail)
                            .size(10.5)
                            .color(TEXT),
                    );
                }
            });
        ui.add_space(4.0);
    }
}

/// 只有 TFTP、没有 DHCP 的抓包（例如从 PXE 传输中途开始抓）。
fn draw_tftp_only(ui: &mut Ui, sessions: &[TftpSession], now: f64) {
    ui.add_space(4.0);
    ui.label(
        RichText::new("未发现 DHCP 报文，仅显示 TFTP 会话")
            .size(13.0)
            .strong()
            .color(TEXT),
    );
    ui.add_space(8.0);
    card(ui, WHITE, BORDER, |ui| {
        for (index, session) in sessions.iter().enumerate() {
            if index > 0 {
                ui.add_space(8.0);
                ui.separator();
                ui.add_space(8.0);
            }
            draw_tftp_session(ui, session, now, None);
        }
    });
}

fn draw_http(ui: &mut Ui, flow: &Flow, now: f64) {
    let boot = boot_info(flow);
    let Some(url) = boot.as_ref().and_then(crate::analysis::boot_url) else {
        return;
    };

    card(ui, WHITE, BORDER, |ui| {
        ui.horizontal(|ui| {
            ui.label(
                RichText::new("PXE 启动 · HTTP")
                    .size(14.0)
                    .strong()
                    .color(TEXT),
            );
            chip(
                ui,
                if url.https { "HTTPS" } else { "HTTP" },
                ACCENT,
                ACCENT_BG,
            );
            ui.label(
                RichText::new(format!("{}:{}", url.host, url.port))
                    .size(10.5)
                    .color(FAINT),
            );
        });

        if let Some(file) = boot.as_ref().and_then(|b| b.file.as_ref()) {
            ui.label(RichText::new(file).size(10.5).color(MUTED));
        }

        ui.add_space(6.0);
        if flow.http.is_empty() {
            ui.label(
                RichText::new("DHCP 指定了 HTTP 引导地址，但没有看到对应的 TCP 连接。")
                    .size(11.0)
                    .color(AMBER),
            );
            ui.label(
                RichText::new("检查客户端是否支持 HTTP Boot、服务器 80/443 是否可达。")
                    .size(10.5)
                    .color(FAINT),
            );
            return;
        }

        for (index, session) in flow.http.iter().enumerate() {
            if index > 0 {
                ui.add_space(8.0);
                ui.separator();
                ui.add_space(8.0);
            }
            draw_http_session(ui, session, now, boot.as_ref());
        }
    });
}

fn draw_http_session(ui: &mut Ui, session: &HttpSession, now: f64, boot: Option<&BootInfo>) {
    let state = session.state(now);
    let (fg, bg) = match state {
        HttpState::Completed => (GREEN, GREEN_BG),
        HttpState::Connecting | HttpState::Established => (ACCENT, ACCENT_BG),
        HttpState::NoResponse | HttpState::Failed => (RED, RED_BG),
    };

    ui.horizontal(|ui| {
        chip(ui, state.cn(), fg, bg);
        ui.label(
            RichText::new(
                session
                    .request_line
                    .clone()
                    .unwrap_or_else(|| "TCP 连接".to_string()),
            )
            .size(12.5)
            .strong()
            .color(TEXT),
        );
    });

    ui.add_space(4.0);
    ui.label(
        RichText::new(format!(
            "{}:{} → {}:{}  ·  上行 {}  ·  下行 {}",
            session.client_ip,
            session.client_port,
            session.server_ip,
            session.server_port,
            human_bytes(session.bytes_up),
            human_bytes(session.bytes_down)
        ))
        .size(10.5)
        .color(MUTED),
    );

    if let Some(status) = &session.status_line {
        ui.label(RichText::new(status).size(10.5).color(FAINT));
    }

    ui.add_space(6.0);
    for finding in diagnose_http(session, now, boot) {
        let (color, bg) = match finding.severity {
            Severity::Info => (GREEN, GREEN_BG),
            Severity::Warn => (AMBER, AMBER_BG),
            Severity::Error => (RED, RED_BG),
        };
        egui::Frame::none()
            .fill(bg)
            .rounding(Rounding::same(8.0))
            .inner_margin(Margin::symmetric(10.0, 6.0))
            .show(ui, |ui| {
                ui.label(RichText::new(&finding.title).size(11.5).strong().color(color));
                if !finding.detail.is_empty() {
                    ui.label(RichText::new(&finding.detail).size(10.5).color(TEXT));
                }
            });
        ui.add_space(4.0);
    }
}

fn draw_analysis(ui: &mut Ui, flow: &Flow, action: &mut Option<CenterAction>) {
    let diag = &flow.diag;
    card(ui, WHITE, BORDER, |ui| {
        if diag.conflict.is_conflict() {
            ui.label(
                RichText::new(format!(
                    "网内 {} 台 DHCP 服务器同时应答",
                    diag.conflict.servers().len()
                ))
                .size(14.0)
                .strong()
                .color(AMBER),
            );
            ui.add_space(6.0);
            for (i, line) in diag.conflict.lines().iter().enumerate() {
                numbered_row(ui, i + 1, line, AMBER);
            }
            ui.add_space(8.0);
        }

        if !diag.causes.is_empty() {
            ui.label(
                RichText::new("可能原因")
                    .size(14.0)
                    .strong()
                    .color(TEXT),
            );
            ui.add_space(6.0);
            for (i, cause) in diag.causes.iter().enumerate() {
                numbered_row(ui, i + 1, cause, RED);
            }
            ui.add_space(8.0);
        }

        if !diag.fixes.is_empty() {
            ui.label(
                RichText::new("怎么排查")
                    .size(14.0)
                    .strong()
                    .color(TEXT),
            );
            ui.add_space(6.0);
            for (i, fix) in diag.fixes.iter().enumerate() {
                numbered_row(ui, i + 1, fix, ACCENT);
            }
            ui.add_space(8.0);
        }

        if !diag.evidence.is_empty() {
            ui.collapsing(
                RichText::new(format!("证据 / 线索（{}）", diag.evidence.len()))
                    .size(12.0)
                    .color(MUTED),
                |ui| {
                    for e in &diag.evidence {
                        ui.horizontal_top(|ui| {
                            ui.label(RichText::new("·").size(11.0).color(FAINT));
                            ui.add(
                                egui::Label::new(
                                    RichText::new(e).size(11.0).color(MUTED),
                                )
                                .wrap(true),
                            );
                        });
                    }
                },
            );
        }

        if diag.blocked_at.is_some() {
            ui.add_space(4.0);
            ui.separator();
            ui.add_space(4.0);
            ui.label(
                RichText::new(format!(
                    "红色标记就是卡点：{}（{}）。右侧点开节点可以看到那一步的原始报文。",
                    diag.blocked_at.map(|s| s.title()).unwrap_or(""),
                    diag.blocked_at.map(|s| s.cn()).unwrap_or("")
                ))
                .size(11.0)
                .color(MUTED),
            );
        }

        ui.add_space(8.0);
        ui.horizontal(|ui| {
            if ui.button("复制诊断结果").clicked() {
                ui.ctx().copy_text(diagnosis_text(flow));
            }
            if ui.button("导出 Markdown 报告").clicked() {
                *action = Some(CenterAction::Export);
            }
        });
    });
}

fn diagnosis_text(flow: &Flow) -> String {
    let d = &flow.diag;
    let mut s = String::new();
    s.push_str(&format!("【{}】{}\n", d.status.label(), flow.name()));
    s.push_str(&format!("{}\n{}\n\n", d.title, d.subtitle));
    if !d.causes.is_empty() {
        s.push_str("可能原因：\n");
        for (i, c) in d.causes.iter().enumerate() {
            s.push_str(&format!("{}. {}\n", i + 1, c));
        }
        s.push('\n');
    }
    if !d.fixes.is_empty() {
        s.push_str("排查建议：\n");
        for (i, c) in d.fixes.iter().enumerate() {
            s.push_str(&format!("{}. {}\n", i + 1, c));
        }
        s.push('\n');
    }
    if !d.evidence.is_empty() {
        s.push_str("证据：\n");
        for c in &d.evidence {
            s.push_str(&format!("- {c}\n"));
        }
    }
    s
}

fn numbered_row(ui: &mut Ui, n: usize, text: &str, color: Color32) {
    ui.horizontal_top(|ui| {
        let (r, _) = ui.allocate_exact_size(vec2(18.0, 18.0), Sense::hover());
        ui.painter()
            .circle_filled(r.center(), 8.5, color.gamma_multiply(0.14));
        ui.painter()
            .text(r.center(), Align2::CENTER_CENTER, n.to_string(), FontId::proportional(10.0), color);
        ui.add(
            egui::Label::new(RichText::new(text).size(12.0).color(TEXT)).wrap(true),
        );
    });
    ui.add_space(4.0);
}

// ---------------------------------------------------------------------------
// 右侧：报文详情
// ---------------------------------------------------------------------------

impl App {
    fn right_panel(&mut self, ctx: &egui::Context) {
        let mut pkt_selection = self.selected_packet;
        let mut goto: Option<(Step, Option<usize>)> = None;
        egui::SidePanel::right("details")
            .resizable(true)
            .default_width(392.0)
            .width_range(340.0..=460.0)
            .frame(
                egui::Frame::none()
                    .fill(WHITE)
                    .inner_margin(Margin {
                        left: 12.0,
                        right: 12.0,
                        top: 12.0,
                        bottom: 10.0,
                    }),
            )
            .show(ctx, |ui| {
                if let Some(idx) = self.selected_flow_index() {
                    let flow = &self.flows[idx];
                    let mut next: Option<Step> = None;
                    egui::ScrollArea::vertical().drag_to_scroll(false)
                        .auto_shrink([false, false])
                        .show(ui, |ui| {
                            next = draw_details(
                                ui,
                                flow,
                                self.selected_step,
                                &mut pkt_selection,
                            );
                        });
                    if let Some(step) = next {
                        let packet = flow
                            .packets
                            .iter()
                            .position(|p| p.xid == flow.xid && p.msg_type == step.msg_type());
                        goto = Some((step, packet));
                    }
                } else {
                    ui.label(RichText::new("报文详情").size(15.0).strong());
                    ui.add_space(6.0);
                    ui.label(
                        RichText::new("选中左侧客户端、再点流程图的步骤节点，就能看到报文细节。")
                            .size(11.0)
                            .color(MUTED),
                    );
                }
            });
        self.selected_packet = pkt_selection;
        if let Some((step, packet)) = goto {
            self.selected_step = Some(step);
            self.selected_packet = packet;
        }
    }
}

fn draw_details(
    ui: &mut Ui,
    flow: &Flow,
    step: Option<Step>,
    pkt_sel: &mut Option<usize>,
) -> Option<Step> {
    let mut next_step: Option<Step> = None;
    ui.horizontal(|ui| {
        ui.label(RichText::new("报文详情").size(15.0).strong().color(TEXT));
        ui.with_layout(egui::Layout::right_to_left(Align::Center), |ui| {
            ui.label(
                RichText::new(format!("{} 个报文", flow.packets.len()))
                    .size(10.0)
                    .color(FAINT),
            );
        });
    });
    ui.label(
        RichText::new("点流程图里的步骤，查看那一步的报文")
            .size(10.5)
            .color(FAINT),
    );
    ui.add_space(8.0);

    let Some(step) = step else {
        draw_flow_overview(ui, flow);
        return None;
    };

    let info = &flow.diag.steps[step.index()];
    let (fg, bg) = step_palette(info.state);
    egui::Frame::none()
        .fill(bg)
        .stroke(stroke(1.0, fg.gamma_multiply(0.25)))
        .rounding(Rounding::same(10.0))
        .inner_margin(Margin::same(12.0))
        .show(ui, |ui| {
            ui.horizontal(|ui| {
                ui.label(
                    RichText::new(format!("第 {} 步 · {}", step.index() + 1, step.title()))
                        .size(14.0)
                        .strong()
                        .color(TEXT),
                );
                chip(ui, info.state.label(), fg, WHITE);
            });
            ui.add_space(2.0);
            ui.label(
                RichText::new(format!("{} · {}", step.cn(), step.direction_cn()))
                    .size(10.5)
                    .color(MUTED),
            );
            ui.add_space(4.0);
            ui.add(
                egui::Label::new(RichText::new(step.why()).size(11.5).color(MUTED))
                    .wrap(true),
            );
            ui.add_space(4.0);
            let extra = if info.count > 0 {
                format!("抓到 {} 个报文 · {}", info.count, info.note)
            } else {
                "这一步没有抓到报文".to_string()
            };
            ui.label(RichText::new(extra).size(10.5).color(fg));
        });

    ui.add_space(8.0);

    let indices: Vec<usize> = flow
        .packets
        .iter()
        .enumerate()
        .filter(|(_, p)| p.xid == flow.xid && p.msg_type == step.msg_type())
        .map(|(i, _)| i)
        .collect();

    if indices.is_empty() {
        let failed = matches!(info.state, StepState::Failed);
        let pending = matches!(info.state, StepState::Pending);
        let heading = if failed {
            "这一步以失败结束"
        } else if pending {
            "还在等待回应"
        } else {
            "没有报文 = 卡点"
        };
        let body = if failed {
            format!(
                "{} 没有正常完成，服务器回了 NAK 或客户端发了 DECLINE（见下面的附加报文）。",
                step.title()
            )
        } else if pending {
            format!(
                "{} 已经等待 {:.1} 秒。超过 {:.0} 秒仍没有下一步，就会判定为卡住。",
                step.title(),
                flow.diag.wait_secs.max(0.0),
                STUCK_AFTER_SECS
            )
        } else {
            format!(
                "前一步完成后，{} 在 {:.1} 秒内没有出现。这就是需要排查的位置。",
                step.title(),
                flow.diag.wait_secs.max(0.0)
            )
        };
        egui::Frame::none()
            .fill(RED_BG)
            .stroke(stroke(1.0, RED.gamma_multiply(0.25)))
            .rounding(Rounding::same(10.0))
            .inner_margin(Margin::same(12.0))
            .show(ui, |ui| {
                ui.label(RichText::new(heading).size(12.0).strong().color(RED));
                ui.add_space(2.0);
                ui.add(
                    egui::Label::new(RichText::new(body).size(11.0).color(TEXT)).wrap(true),
                );
            });

        // NAK / DECLINE 没有对应的 DORA 节点，但也属于这次事务，单独列出来。
        let extras: Vec<usize> = flow
            .packets
            .iter()
            .enumerate()
            .filter(|(_, p)| {
                p.xid == flow.xid
                    && matches!(p.msg_type, MsgType::Nak | MsgType::Decline)
            })
            .map(|(i, _)| i)
            .collect();
        if !extras.is_empty() {
            ui.add_space(8.0);
            ui.label(
                RichText::new("附加报文（失败原因）")
                    .size(11.0)
                    .strong()
                    .color(TEXT),
            );
            ui.add_space(4.0);
            for i in extras {
                let p = &flow.packets[i];
                if draw_packet_row(ui, p, *pkt_sel == Some(i), flow.diag.attempt_start) {
                    *pkt_sel = if *pkt_sel == Some(i) { None } else { Some(i) };
                }
                ui.add_space(2.0);
            }
        }

        // 卡住的步骤没有报文时，给一个直达上一步的按钮
        let prev_step = Step::ALL
            .iter()
            .take(step.index())
            .rev()
            .copied()
            .find(|s| {
                flow.packets
                    .iter()
                    .any(|p| p.xid == flow.xid && p.msg_type == s.msg_type())
            });
        if let Some(prev) = prev_step {
            ui.add_space(6.0);
            if ui
                .button(format!("查看上一步 {} 的报文", prev.title()))
                .clicked()
            {
                next_step = Some(prev);
            }
        }
    } else {
        for &i in &indices {
            let p = &flow.packets[i];
            if draw_packet_row(ui, p, *pkt_sel == Some(i), flow.diag.attempt_start) {
                *pkt_sel = if *pkt_sel == Some(i) { None } else { Some(i) };
            }
            ui.add_space(2.0);
        }
    }

    if let Some(i) = *pkt_sel {
        if let Some(p) = flow.packets.get(i) {
            ui.add_space(8.0);
            draw_packet_detail(ui, p);
        }
    }

    next_step
}

fn draw_flow_overview(ui: &mut Ui, flow: &Flow) {
    card(ui, SOFT, BORDER, |ui| {
        field_row(ui, "客户端", &flow.name());
        field_row(ui, "MAC", &flow.mac_str());
        field_row(ui, "xid", &format!("0x{:08X}", flow.xid));
        field_row(ui, "首次出现", &format_clock(flow.first_ts));
        field_row(ui, "最后出现", &format_clock(flow.last_ts));
        field_row(
            ui,
            "结论",
            &format!("{} · {}", flow.diag.status.label(), flow.diag.title),
        );
    });
    ui.add_space(8.0);
    ui.label(
        RichText::new("点击上面的流程图节点（DISCOVER / OFFER / REQUEST / ACK）查看报文。")
            .size(11.0)
            .color(MUTED),
    );
}

fn field_row(ui: &mut Ui, label: &str, value: &str) {
    ui.horizontal_top(|ui| {
        ui.add_sized(
            [72.0, 16.0],
            egui::Label::new(RichText::new(label).size(10.5).color(FAINT)),
        );
        ui.add(
            egui::Label::new(RichText::new(value).size(11.0).color(TEXT)).wrap(true),
        );
    });
}

fn draw_packet_row(ui: &mut Ui, p: &DhcpPacket, selected: bool, base: f64) -> bool {
    let (rect, resp) = ui.allocate_exact_size(vec2(ui.available_width(), 58.0), Sense::click());
    if !ui.is_rect_visible(rect) {
        return resp.clicked();
    }
    let (fg, bg) = msg_palette(p.msg_type);
    let fill = if selected {
        ACCENT_BG
    } else if resp.hovered() {
        Color32::from_rgb(0xF6, 0xF8, 0xFC)
    } else {
        WHITE
    };
    let painter = ui.painter();
    painter.rect_filled(rect.shrink2(vec2(0.0, 1.0)), Rounding::same(7.0), fill);
    if selected {
        painter.rect_stroke(
            rect.shrink2(vec2(0.0, 1.0)),
            Rounding::same(7.0),
            stroke(1.0, ACCENT),
        );
    }
    let galley = painter.layout_no_wrap(
        p.msg_type.name().to_string(),
        FontId::proportional(10.0),
        fg,
    );
    let pill = Rect::from_min_size(
        pos2(rect.left() + 6.0, rect.top() + 7.0),
        vec2(galley.size().x + 10.0, 16.0),
    );
    painter.rect_filled(pill, Rounding::same(8.0), bg);
    painter.galley(pill.center() - galley.size() / 2.0, galley, fg);

    painter.text(
        pos2(rect.right() - 6.0, rect.top() + 7.0),
        Align2::RIGHT_TOP,
        format!("+{:.3}s", (p.ts - base).max(0.0)),
        FontId::proportional(9.5),
        FAINT,
    );
    let clip = Rect::from_min_max(
        pos2(rect.left() + 6.0, rect.top() + 26.0),
        pos2(rect.right() - 6.0, rect.bottom()),
    );
    let pnt = ui.painter().with_clip_rect(clip);
    pnt.text(
        pos2(rect.left() + 7.0, rect.top() + 26.0),
        Align2::LEFT_TOP,
        p.summary(),
        FontId::proportional(10.0),
        TEXT,
    );
    pnt.text(
        pos2(rect.left() + 7.0, rect.top() + 42.0),
        Align2::LEFT_TOP,
        format!("{} → {}", p.src_ip, p.dst_ip),
        FontId::proportional(9.0),
        FAINT,
    );
    resp.on_hover_cursor(CursorIcon::PointingHand).clicked()
}

fn draw_packet_detail(ui: &mut Ui, p: &DhcpPacket) {
    card(ui, SOFT, BORDER, |ui| {
        ui.horizontal(|ui| {
            ui.label(
                RichText::new(p.msg_type.name())
                    .size(14.0)
                    .strong()
                    .color(msg_palette(p.msg_type).0),
            );
            ui.label(
                RichText::new(format!("{} · {}", p.msg_type.cn(), p.direction_cn()))
                    .size(10.5)
                    .color(MUTED),
            );
        });
        ui.add_space(6.0);
        field_row(ui, "时间", &format_clock(p.ts));
        field_row(ui, "源", &format!("{}:{}", p.src_ip, p.src_port));
        field_row(ui, "目的", &format!("{}:{}", p.dst_ip, p.dst_port));
        field_row(
            ui,
            "源 MAC",
            &if p.src_mac == [0; 6] {
                "—".to_string()
            } else {
                mac_str(&p.src_mac)
            },
        );
        field_row(ui, "客户端 MAC", &p.client_mac_str());
        field_row(ui, "xid", &format!("0x{:08X}", p.xid));
        field_row(ui, "ciaddr", &p.ciaddr.to_string());
        field_row(ui, "yiaddr", &p.yiaddr.to_string());
        field_row(ui, "siaddr", &p.siaddr.to_string());
        field_row(ui, "giaddr", &p.giaddr.to_string());
        field_row(ui, "hops", &p.hops.to_string());
        field_row(ui, "secs", &format!("{} 秒", p.secs));
        field_row(ui, "来源", p.origin.label());
        field_row(ui, "硬件", &format!("htype {} · hlen {}", p.htype, p.hlen));
        field_row(
            ui,
            "flags",
            &format!(
                "0x{:04X}{}",
                p.flags,
                if p.broadcast_flag() { "（要求广播回复）" } else { "" }
            ),
        );
        if let Some(vlan) = p.vlan {
            field_row(ui, "VLAN", &vlan.to_string());
        }
    });

    ui.add_space(8.0);
    ui.label(RichText::new("DHCP 选项").size(12.0).strong().color(TEXT));
    ui.add_space(2.0);
    for opt in &p.options {
        let name = option_name(opt.code);
        let value = option_value(opt.code, &opt.data);
        ui.horizontal_top(|ui| {
            ui.add_sized(
                [26.0, 16.0],
                egui::Label::new(
                    RichText::new(format!("{:02}", opt.code))
                        .size(10.0)
                        .monospace()
                        .color(FAINT),
                ),
            );
            ui.label(RichText::new(name).size(10.5).color(MUTED));
        });
        ui.horizontal_top(|ui| {
            ui.add_space(26.0);
            ui.add(
                egui::Label::new(RichText::new(value).size(10.5).color(TEXT)).wrap(true),
            );
        });
        ui.add_space(5.0);
    }

    ui.add_space(6.0);
    egui::CollapsingHeader::new(
        RichText::new("原始报文（十六进制）").size(11.5).color(MUTED),
    )
    .default_open(false)
    .show(ui, |ui| {
        let mut text = hex_dump(&p.raw);
        ui.add(
            egui::TextEdit::multiline(&mut text)
                .font(egui::TextStyle::Monospace)
                .desired_width(f32::INFINITY)
                .desired_rows(8)
                .interactive(false),
        );
        if ui.small_button("复制十六进制").clicked() {
            ui.ctx().copy_text(hex_dump(&p.raw));
        }
    });
}

// ---------------------------------------------------------------------------
// 空状态
// ---------------------------------------------------------------------------

fn draw_empty_state(ui: &mut Ui, live: Option<(u64, u64)>) -> Option<CenterAction> {
    let mut action = None;
    let capturing = live.is_some();
    ui.add_space(if capturing { 20.0 } else { 26.0 });
    ui.vertical_centered(|ui| {
        if let Some((frames, dhcp)) = live {
            ui.label(
                RichText::new("正在抓包，等待 DHCP…")
                    .size(23.0)
                    .strong()
                    .color(TEXT),
            );
            ui.add_space(4.0);
            ui.label(
                RichText::new(format!(
                    "网卡已收到 {frames} 个帧，其中 DHCP 报文 {dhcp} 个。"
                ))
                .size(12.5)
                .color(MUTED),
            );
            ui.add_space(14.0);

            let hint = if frames == 0 {
                "一个帧都没收到：可能选错网卡，或这张网卡当前没有流量。用 ipconfig 确认当前上网的网卡，再点右上角「刷新」重新选择。"
            } else if dhcp == 0 {
                "有流量，但还没有 DHCP。说明现在没有客户端在申请地址。点下面的按钮主动释放并重新获取一次 IP，就能立刻看到完整 DORA。"
            } else {
                "已经抓到 DHCP 报文，左侧马上会列出客户端和 DORA 流程图。"
            };
            egui::Frame::none()
                .fill(SOFT)
                .stroke(stroke(1.0, BORDER))
                .rounding(Rounding::same(10.0))
                .inner_margin(Margin::same(12.0))
                .show(ui, |ui| {
                    ui.set_max_width(620.0);
                    ui.add(
                        egui::Label::new(RichText::new(hint).size(11.5).color(TEXT))
                            .wrap(true),
                    );
                });
            ui.add_space(14.0);
            ui.horizontal(|ui| {
                let renew = egui::Button::new(
                    RichText::new("重新获取 IP（触发 DHCP）")
                        .color(WHITE)
                        .strong(),
                )
                .fill(GREEN)
                .min_size(vec2(200.0, 32.0));
                if ui.add(renew).clicked() {
                    action = Some(CenterAction::RenewDhcp);
                }
                if ui
                    .add(egui::Button::new("看演示数据").min_size(vec2(110.0, 32.0)))
                    .clicked()
                {
                    action = Some(CenterAction::Demo);
                }
            });
            ui.add_space(8.0);
            ui.label(
                RichText::new(
                    "只显示 DHCP（UDP 67/68）；网页、视频等普通流量不会出现在左侧。手动触发：管理员执行 ipconfig /release 再 ipconfig /renew。",
                )
                .size(10.0)
                .color(FAINT),
            );
        } else {
            ui.label(RichText::new("还没有数据").size(24.0).strong().color(TEXT));
            ui.add_space(4.0);
            ui.label(
                RichText::new("先选一张网卡，点「开始抓包」。")
                    .size(12.5)
                    .color(MUTED),
            );
            ui.add_space(14.0);
            ui.horizontal(|ui| {
                let demo_btn =
                    egui::Button::new(RichText::new("看演示数据").color(WHITE).strong())
                        .fill(ACCENT)
                        .min_size(vec2(128.0, 32.0));
                if ui.add(demo_btn).clicked() {
                    action = Some(CenterAction::Demo);
                }
                if ui
                    .add(egui::Button::new("打开 pcap 文件").min_size(vec2(128.0, 32.0)))
                    .clicked()
                {
                    action = Some(CenterAction::OpenFile);
                }
            });
        }
    });

    if capturing {
        return action;
    }

    ui.add_space(28.0);
    let card_w = ((ui.available_width() - 28.0) / 3.0).max(150.0);
    ui.horizontal(|ui| {
        empty_card(
            ui,
            card_w,
            "①",
            "开始抓包",
            "选网卡 → 点「开始抓包」。Windows 需要安装 Npcap，并以管理员身份运行。",
            ACCENT,
        );
        ui.add_space(14.0);
        empty_card(
            ui,
            card_w,
            "②",
            "看流程图",
            "DISCOVER → OFFER → REQUEST → ACK，哪一步缺了、红了，就是卡点。",
            GREEN,
        );
        ui.add_space(14.0);
        empty_card(
            ui,
            card_w,
            "③",
            "点开细节",
            "点流程图节点，右侧能看到这一步的原始报文、选项和十六进制。",
            AMBER,
        );
    });
    action
}

fn empty_card(ui: &mut Ui, width: f32, num: &str, title: &str, text: &str, color: Color32) {
    egui::Frame::none()
        .fill(WHITE)
        .stroke(stroke(1.0, BORDER))
        .rounding(Rounding::same(10.0))
        .inner_margin(Margin::same(12.0))
        .show(ui, |ui| {
            ui.set_width(width - 26.0);
            ui.vertical(|ui| {
                ui.label(RichText::new(num).size(18.0).strong().color(color));
                ui.add_space(2.0);
                ui.label(RichText::new(title).size(13.0).strong().color(TEXT));
                ui.add_space(3.0);
                ui.add(
                    egui::Label::new(RichText::new(text).size(10.5).color(MUTED)).wrap(true),
                );
            });
        });
}

// ---------------------------------------------------------------------------
// 帮助与提示
// ---------------------------------------------------------------------------

impl App {
    fn help_window(&mut self, ctx: &egui::Context) {
        if !self.show_help {
            return;
        }
        let mut close = false;
        let mut install = false;
        egui::Window::new("怎么用（30 秒看完）")
            .collapsible(false)
            .resizable(false)
            .default_width(560.0)
            .anchor(Align2::CENTER_CENTER, [0.0, 0.0])
            .show(ctx, |ui| {
                ui.label(
                    RichText::new("DHCP 自动获取地址只做四件事")
                        .size(15.0)
                        .strong()
                        .color(TEXT),
                );
                ui.add_space(6.0);
                for (name, desc) in [
                    ("1. DISCOVER", "客户端广播：我需要一个 IP。"),
                    ("2. OFFER", "服务器回应：这个地址给你，还有网关和 DNS。"),
                    ("3. REQUEST", "客户端确认：我就要这个地址。"),
                    ("4. ACK", "服务器确认：租给你了，去用吧。"),
                ] {
                    ui.horizontal_top(|ui| {
                        ui.add_sized(
                            [96.0, 16.0],
                            egui::Label::new(
                                RichText::new(name).size(12.0).strong().color(ACCENT),
                            ),
                        );
                        ui.add(
                            egui::Label::new(RichText::new(desc).size(11.5).color(MUTED))
                                .wrap(true),
                        );
                    });
                }
                ui.add_space(8.0);
                ui.separator();
                ui.add_space(6.0);
                ui.label(RichText::new("界面怎么读").size(14.0).strong().color(TEXT));
                ui.add_space(4.0);
                for line in [
                    "左侧：每个客户端一行，红色 = 卡住或失败。",
                    "中间：四步流程图。绿色实线 = 已完成，红色 = 卡在这里，灰色 = 没发生。",
                    "右侧：点流程图节点，看那一步的报文；再点报文，看字段、选项和十六进制。",
                    "「可能原因 / 怎么排查」是按现场常见故障写的，照做即可。",
                ] {
                    ui.label(RichText::new(format!("· {line}")).size(11.5).color(MUTED));
                }
                ui.add_space(8.0);
                ui.label(RichText::new("抓不到包？").size(14.0).strong().color(TEXT));
                ui.add_space(4.0);
                ui.add(
                    egui::Label::new(
                        RichText::new(
                            "Windows 实时抓包需要 Npcap。启动时会自动检测；缺驱动会弹出安装引导，可以一键从 npcap.com 下载官方安装包（受 Npcap 许可证限制，安装包不能打进 exe）。安装后需要管理员权限才能抓包。\n开始抓包后一直没有客户端：先看顶部「网卡 N 帧」；如果帧数在涨但 DHCP 是 0，点中间的「重新获取 IP」触发一次（会短暂断网）。\n不想装驱动：直接点中间「看演示数据」，或把 Wireshark/tcpdump 抓到的 .pcap 文件拖进来分析。",
                        )
                        .size(11.5)
                        .color(MUTED),
                    )
                    .wrap(true),
                );
                ui.add_space(10.0);
                ui.horizontal(|ui| {
                    let demo = egui::Button::new(RichText::new("看演示数据").color(WHITE).strong())
                        .fill(ACCENT);
                    if ui.add(demo).clicked() {
                        close = true;
                        self.load_demo();
                    }
                    if ui.button("安装 Npcap 驱动").clicked() {
                        install = true;
                    }
                    if ui.button("知道了").clicked() {
                        close = true;
                    }
                });
            });
        if close {
            self.show_help = false;
        }
        if install {
            self.show_help = false;
            self.show_npcap_wizard = true;
        }
    }

    fn npcap_wizard(&mut self, ctx: &egui::Context) {
        if !self.show_npcap_wizard {
            return;
        }
        if self.local_installer.is_none() {
            self.local_installer = find_local_installer();
        }
        let mut close = false;
        let mut demo = false;
        let mut download = false;
        let mut recheck = false;
        let mut open_site = false;
        let mut pick_local = false;
        let mut rescan = false;
        let mut install_local: Option<PathBuf> = None;

        egui::Window::new("还差一步：安装 Npcap 抓包驱动")
            .collapsible(false)
            .resizable(false)
            .default_width(660.0)
            .anchor(Align2::CENTER_CENTER, [0.0, 0.0])
            .show(ctx, |ui| {
                ui.label(
                    RichText::new("实时抓包需要 Npcap")
                        .size(18.0)
                        .strong()
                        .color(TEXT),
                );
                ui.add_space(4.0);
                ui.add(
                    egui::Label::new(
                        RichText::new(
                            "Npcap 是 Windows 的抓包驱动。安装包不能随本工具一起分发（Npcap 许可证明确禁止再分发），但这里可以一键从官网下载并安装，不用你自己找链接。",
                        )
                        .size(11.5)
                        .color(MUTED),
                    )
                    .wrap(true),
                );
                ui.add_space(8.0);

                egui::Frame::none()
                    .fill(SOFT)
                    .stroke(stroke(1.0, BORDER))
                    .rounding(Rounding::same(8.0))
                    .inner_margin(Margin::same(10.0))
                    .show(ui, |ui| {
                        for (n, text) in [
                            (1, "点「一键安装本地 Npcap」，或「下载并安装 Npcap」（联网）。"),
                            (2, "在弹出的 UAC 窗口确认发布者为 Nmap Project，然后点「是」。"),
                            (3, "安装向导保持默认选项，一路 Next 完成。"),
                            (4, "回到本窗口会自动检测；也可以点「重新检测」。"),
                        ] {
                            ui.horizontal_top(|ui| {
                                ui.label(
                                    RichText::new(format!("{n}."))
                                        .size(11.0)
                                        .strong()
                                        .color(ACCENT),
                                );
                                ui.add(
                                    egui::Label::new(
                                        RichText::new(text).size(11.0).color(TEXT),
                                    )
                                    .wrap(true),
                                );
                            });
                            ui.add_space(3.0);
                        }
                    });

                ui.add_space(8.0);
                if let Some(local) = &self.local_installer {
                    let name = local
                        .path
                        .file_name()
                        .and_then(|n| n.to_str())
                        .unwrap_or("npcap-installer.exe")
                        .to_string();
                    let size_mb = local.size as f64 / (1024.0 * 1024.0);
                    let full_path = local.path.display().to_string();
                    egui::Frame::none()
                        .fill(GREEN_BG)
                        .stroke(stroke(1.0, GREEN.gamma_multiply(0.3)))
                        .rounding(Rounding::same(8.0))
                        .inner_margin(Margin::same(10.0))
                        .show(ui, |ui| {
                            ui.horizontal(|ui| {
                                ui.label(
                                    RichText::new("已找到本地安装包")
                                        .size(11.0)
                                        .strong()
                                        .color(GREEN),
                                );
                                ui.label(
                                    RichText::new(format!("{name} · {size_mb:.1} MB"))
                                        .size(10.5)
                                        .color(TEXT),
                                )
                                .on_hover_text(full_path);
                            });
                            if local.official {
                                ui.label(
                                    RichText::new("官方 SHA-256 校验通过，无需联网")
                                        .size(10.0)
                                        .color(GREEN),
                                );
                            } else {
                                ui.label(
                                    RichText::new(
                                        "未通过官方 SHA-256 校验，请确认来源；UAC 里核对发布者",
                                    )
                                    .size(10.0)
                                    .color(AMBER),
                                );
                            }
                            ui.add_space(4.0);
                            let btn = egui::Button::new(
                                RichText::new("一键安装本地 Npcap").color(WHITE).strong(),
                            )
                            .fill(GREEN)
                            .min_size(vec2(190.0, 28.0));
                            if ui.add(btn).clicked() {
                                install_local = Some(local.path.clone());
                            }
                        });
                    ui.add_space(6.0);
                } else {
                    ui.label(
                        RichText::new(
                            "提示：也可以把 npcap-*.exe 放到本程序同目录，程序会自动识别，不用联网。",
                        )
                        .size(10.0)
                        .color(FAINT),
                    );
                    ui.add_space(4.0);
                }

                match &self.install_phase {
                    InstallPhase::Downloading => {
                        ui.horizontal(|ui| {
                            ui.spinner();
                            ui.label(
                                RichText::new("正在从 npcap.com 下载官方安装包…")
                                    .size(11.0)
                                    .color(AMBER),
                            );
                        });
                    }
                    InstallPhase::Launched => {
                        ui.label(
                            RichText::new(
                                "安装向导已打开（若没看到窗口，可能是取消了 UAC，请再点一次「下载并安装」）。装完后会自动检测，也可以点「重新检测」。",
                            )
                            .size(11.0)
                            .color(AMBER),
                        );
                    }
                    InstallPhase::Failed(e) => {
                        ui.add(
                            egui::Label::new(RichText::new(e).size(11.0).color(RED))
                                .wrap(true),
                        );
                    }
                    InstallPhase::Idle => {
                        if self.interfaces.is_empty() && self.iface_error.is_some() {
                            ui.label(
                                RichText::new("当前状态：未找到 wpcap.dll，或无法枚举网卡。")
                                    .size(10.5)
                                    .color(MUTED),
                            );
                        }
                    }
                }

                ui.add_space(6.0);
                ui.horizontal_wrapped(|ui| {
                    let downloading = matches!(self.install_phase, InstallPhase::Downloading);
                    let download_label = if self.local_installer.is_some() {
                        "下载最新版并安装（约 1.3 MB）"
                    } else {
                        "下载并安装 Npcap（约 1.3 MB）"
                    };
                    let btn = egui::Button::new(
                        RichText::new(download_label).color(WHITE).strong(),
                    )
                    .fill(ACCENT)
                    .min_size(vec2(210.0, 30.0));
                    if ui.add_enabled(!downloading, btn).clicked() {
                        download = true;
                    }
                    if ui.button("重新检测").clicked() {
                        recheck = true;
                    }
                    if ui.button("选择本地安装包").clicked() {
                        pick_local = true;
                    }
                    if ui.button("重新扫描目录").clicked() {
                        rescan = true;
                    }
                    if ui.button("打开官网").clicked() {
                        open_site = true;
                    }
                });
                ui.add_space(4.0);
                ui.horizontal(|ui| {
                    if ui.button("先看演示，稍后安装").clicked() {
                        demo = true;
                    }
                    if ui.button("关闭").clicked() {
                        close = true;
                    }
                });
                ui.add_space(6.0);
                ui.separator();
                ui.label(
                    RichText::new(
                        "安装包从 npcap.com 官方地址下载；UAC 里请确认发布者是 Nmap Project。Npcap 免费版默认限 5 台设备，商用请遵守 Nmap Project 的许可证。",
                    )
                    .size(9.5)
                    .color(FAINT),
                );
            });

        if close || demo {
            self.install_rx = None;
            self.install_phase = InstallPhase::Idle;
            self.show_npcap_wizard = false;
            if demo {
                self.load_demo();
            }
            return;
        }
        if download {
            self.start_npcap_download();
        }
        if rescan {
            self.local_installer = find_local_installer();
            if self.local_installer.is_some() {
                self.toast("已找到本地 Npcap 安装包");
            } else {
                self.toast("同目录没有找到 npcap-*.exe");
            }
        }
        if let Some(path) = install_local {
            self.install_phase = match launch_npcap_installer(&path, false) {
                Ok(()) => InstallPhase::Launched,
                Err(e) => InstallPhase::Failed(e),
            };
        }
        if recheck {
            if self.recheck_driver() {
                self.toast("Npcap 已就绪，可以开始抓包了");
            } else {
                self.toast("还是没检测到驱动：确认安装完成后点重新检测");
            }
        }
        if open_site {
            open_website("https://npcap.com/#download");
        }
        if pick_local {
            if let Some(path) = rfd::FileDialog::new()
                .add_filter("安装程序", &["exe"])
                .set_title("选择 Npcap 安装包")
                .pick_file()
            {
                self.install_phase = match launch_npcap_installer(&path, false) {
                    Ok(()) => InstallPhase::Launched,
                    Err(e) => InstallPhase::Failed(e),
                };
            }
        }
    }

    fn draw_toast(&mut self, ctx: &egui::Context) {
        let Some((text, at)) = self.toast.clone() else {
            return;
        };
        let age = at.elapsed();
        if age > Duration::from_secs(4) {
            self.toast = None;
            return;
        }
        let alpha = if age > Duration::from_secs(3) {
            (1.0 - (age.as_secs_f32() - 3.0)).clamp(0.0, 1.0)
        } else {
            1.0
        };
        egui::Area::new(Id::new("toast"))
            .anchor(Align2::RIGHT_BOTTOM, [-18.0, -18.0])
            .order(egui::Order::Foreground)
            .show(ctx, |ui| {
                egui::Frame::none()
                    .fill(Color32::from_rgb(0x1E, 0x29, 0x3B).gamma_multiply(alpha))
                    .rounding(Rounding::same(8.0))
                    .inner_margin(Margin::symmetric(12.0, 8.0))
                    .show(ui, |ui| {
                        ui.label(
                            RichText::new(text)
                                .size(11.5)
                                .color(WHITE.gamma_multiply(alpha)),
                        );
                    });
            });
        ctx.request_repaint_after(Duration::from_millis(100));
    }
}

// ---------------------------------------------------------------------------
// 通用绘制工具
// ---------------------------------------------------------------------------

fn stroke(width: f32, color: Color32) -> Stroke {
    Stroke::new(width, color)
}

fn card<R>(ui: &mut Ui, fill: Color32, border: Color32, add: impl FnOnce(&mut Ui) -> R) -> R {
    egui::Frame::none()
        .fill(fill)
        .stroke(stroke(1.0, border))
        .rounding(Rounding::same(12.0))
        .inner_margin(Margin::same(14.0))
        .show(ui, add)
        .inner
}

fn chip(ui: &mut Ui, text: impl Into<String>, fg: Color32, bg: Color32) {
    egui::Frame::none()
        .fill(bg)
        .rounding(Rounding::same(6.0))
        .inner_margin(Margin::symmetric(7.0, 2.0))
        .show(ui, |ui| {
            ui.label(RichText::new(text.into()).size(10.5).color(fg));
        });
}

fn status_palette(status: FlowStatus) -> (Color32, Color32) {
    match status {
        FlowStatus::Ok => (GREEN, GREEN_BG),
        FlowStatus::Waiting => (AMBER, AMBER_BG),
        FlowStatus::Conflict => (AMBER, AMBER_BG),
        FlowStatus::Stuck | FlowStatus::Failed => (RED, RED_BG),
    }
}

fn step_palette(state: StepState) -> (Color32, Color32) {
    match state {
        StepState::Done => (GREEN, GREEN_BG),
        StepState::Pending => (AMBER, AMBER_BG),
        StepState::Stuck | StepState::Failed => (RED, RED_BG),
        StepState::Skipped | StepState::Missing => (FAINT, GREY_BG),
    }
}

fn msg_palette(msg: MsgType) -> (Color32, Color32) {
    match msg {
        MsgType::Nak => (RED, RED_BG),
        MsgType::Decline => (AMBER, AMBER_BG),
        MsgType::Discover | MsgType::Request | MsgType::Release | MsgType::Inform => {
            (ACCENT, ACCENT_BG)
        }
        MsgType::Offer | MsgType::Ack => (GREEN, GREEN_BG),
    }
}

fn status_icon(ui: &mut Ui, status: FlowStatus) {
    let (rect, _) = ui.allocate_exact_size(vec2(36.0, 36.0), Sense::hover());
    let c = rect.center();
    let color = status_palette(status).0;
    let painter = ui.painter();
    painter.circle_filled(c, 18.0, color);
    match status {
        FlowStatus::Ok => {
            painter.line_segment(
                [c + vec2(-8.0, 0.0), c + vec2(-2.0, 6.0)],
                stroke(2.4, WHITE),
            );
            painter.line_segment(
                [c + vec2(-2.0, 6.0), c + vec2(8.0, -6.0)],
                stroke(2.4, WHITE),
            );
        }
        FlowStatus::Waiting => {
            painter.line_segment([c, c + vec2(0.0, -7.0)], stroke(2.2, WHITE));
            painter.line_segment([c, c + vec2(6.0, 2.0)], stroke(2.2, WHITE));
        }
        FlowStatus::Stuck | FlowStatus::Failed | FlowStatus::Conflict => {
            painter.line_segment(
                [c + vec2(0.0, -8.0), c + vec2(0.0, 2.0)],
                stroke(2.6, WHITE),
            );
            painter.circle_filled(c + vec2(0.0, 8.0), 1.9, WHITE);
        }
    }
}

fn hex_dump(data: &[u8]) -> String {
    let mut out = String::new();
    for (i, chunk) in data.chunks(8).enumerate() {
        out.push_str(&format!("{:04X}  ", i * 8));
        for b in chunk {
            out.push_str(&format!("{b:02X} "));
        }
        for _ in chunk.len()..8 {
            out.push_str("   ");
        }
        out.push_str(" |");
        for b in chunk {
            out.push(if b.is_ascii_graphic() { *b as char } else { '.' });
        }
        out.push_str("|\n");
    }
    out
}

// ---------------------------------------------------------------------------
// 字体与主题
// ---------------------------------------------------------------------------

fn load_logo_texture(ctx: &egui::Context) -> Option<egui::TextureHandle> {
    let bytes = include_bytes!("../assets/logo-256.png");
    let img = image::load_from_memory(bytes).ok()?.to_rgba8();
    let size = [img.width() as usize, img.height() as usize];
    let pixels = img.into_raw();
    let color = egui::ColorImage::from_rgba_unmultiplied(size, &pixels);
    Some(ctx.load_texture(
        "dhcp-lens-logo",
        color,
        egui::TextureOptions::LINEAR,
    ))
}

fn setup_fonts(ctx: &egui::Context) {
    // egui 自带字体没有中文，运行时从系统加载一份中文字体。
    let candidates: [(&str, u32); 11] = [
        ("assets/NotoSansSC-Regular.otf", 0),
        ("assets/font.ttf", 0),
        ("C:\\Windows\\Fonts\\msyh.ttc", 0),
        ("C:\\Windows\\Fonts\\msyh.ttf", 0),
        ("C:\\Windows\\Fonts\\simhei.ttf", 0),
        ("C:\\Windows\\Fonts\\Deng.ttf", 0),
        ("C:\\Windows\\Fonts\\simsun.ttc", 0),
        ("C:\\Windows\\Fonts\\msjh.ttc", 0),
        ("/System/Library/Fonts/PingFang.ttc", 0),
        ("/usr/share/fonts/opentype/noto/NotoSansCJK-Regular.ttc", 0),
        ("/usr/share/fonts/truetype/wqy/wqy-microhei.ttc", 0),
    ];
    for (path, index) in candidates {
        let Ok(bytes) = std::fs::read(path) else {
            continue;
        };
        let mut fonts = egui::FontDefinitions::default();
        let mut data = egui::FontData::from_owned(bytes);
        data.index = index;
        fonts.font_data.insert("cjk".to_string(), data);
        for family in [egui::FontFamily::Proportional, egui::FontFamily::Monospace] {
            fonts
                .families
                .entry(family)
                .or_default()
                .push("cjk".to_string());
        }
        ctx.set_fonts(fonts);
        return;
    }
}

fn setup_style(ctx: &egui::Context) {
    let mut style = (*ctx.style()).clone();
    let mut visuals = egui::Visuals::light();
    visuals.panel_fill = BG;
    visuals.window_fill = WHITE;
    visuals.window_stroke = stroke(1.0, BORDER);
    visuals.extreme_bg_color = SOFT;
    visuals.faint_bg_color = SOFT;
    visuals.selection.bg_fill = ACCENT.gamma_multiply(0.22);
    visuals.selection.stroke = stroke(1.0, ACCENT);
    visuals.widgets.noninteractive.bg_fill = WHITE;
    visuals.widgets.noninteractive.bg_stroke = stroke(1.0, BORDER);
    visuals.widgets.inactive.weak_bg_fill = Color32::from_rgb(0xF1, 0xF5, 0xF9);
    visuals.widgets.inactive.bg_stroke = stroke(1.0, BORDER);
    visuals.widgets.hovered.weak_bg_fill = ACCENT_BG;
    visuals.widgets.hovered.bg_stroke = stroke(1.0, ACCENT.gamma_multiply(0.6));
    visuals.widgets.active.weak_bg_fill = Color32::from_rgb(0xDD, 0xE8, 0xFA);
    style.visuals = visuals;
    style.spacing.button_padding = vec2(10.0, 5.0);
    style.spacing.item_spacing = vec2(8.0, 6.0);
    style.text_styles = [
        (egui::TextStyle::Body, FontId::proportional(13.0)),
        (egui::TextStyle::Button, FontId::proportional(13.0)),
        (egui::TextStyle::Small, FontId::proportional(11.0)),
        (egui::TextStyle::Monospace, FontId::monospace(11.0)),
        (egui::TextStyle::Heading, FontId::proportional(18.0)),
    ]
    .into();
    ctx.set_style(style);
}

// ---------------------------------------------------------------------------
// Npcap 安装引导（下载官方安装包并调起安装）
// ---------------------------------------------------------------------------

const NPCAP_INSTALLER_URL: &str = "https://npcap.com/dist/npcap-1.90.exe";

/// 启动子进程时隐藏控制台窗口（本程序是 windows 子系统，不隐藏会闪黑框）。
fn hidden_command(program: &str) -> Command {
    let mut cmd = Command::new(program);
    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt;
        cmd.creation_flags(0x0800_0000); // CREATE_NO_WINDOW
    }
    cmd
}

fn download_npcap() -> Result<PathBuf, String> {
    let dir = std::env::temp_dir().join("dhcp-lens");
    std::fs::create_dir_all(&dir).map_err(|e| format!("创建临时目录失败：{e}"))?;
    let dest = dir.join("npcap-1.90.exe");

    if is_official_npcap(&dest) {
        return Ok(dest);
    }
    let _ = std::fs::remove_file(&dest);

    // 先走系统代理，失败后再直连。国内网络/公司代理两种情况都能覆盖。
    let mut ok = try_curl_download(&dest, false);
    if !ok || !is_official_npcap(&dest) {
        let _ = std::fs::remove_file(&dest);
        ok = try_curl_download(&dest, true);
    }
    if !ok || !is_official_npcap(&dest) {
        let _ = std::fs::remove_file(&dest);
        ok = try_powershell_download(&dest, false);
    }
    if !ok || !is_official_npcap(&dest) {
        let _ = std::fs::remove_file(&dest);
        ok = try_powershell_download(&dest, true);
    }

    if !ok || !is_official_npcap(&dest) {
        let _ = std::fs::remove_file(&dest);
        return Err(format!(
            "下载失败：访问 npcap.com 超时或被拦截。可以点「打开官网」手动下载，再点「选择本地安装包」；下载地址：{NPCAP_INSTALLER_URL}"
        ));
    }

    Ok(dest)
}

fn try_curl_download(dest: &Path, direct: bool) -> bool {
    let mut args: Vec<&str> = vec![
        "-L",
        "--fail",
        "--silent",
        "--show-error",
        "--retry",
        "2",
        "--connect-timeout",
        "20",
        "--max-time",
        "300",
    ];
    if direct {
        args.extend(["--noproxy", "*"]);
    }
    args.push("-o");
    hidden_command("curl.exe")
        .args(&args)
        .arg(dest)
        .arg(NPCAP_INSTALLER_URL)
        .status()
        .map(|s| s.success())
        .unwrap_or(false)
}

fn try_powershell_download(dest: &Path, direct: bool) -> bool {
    let safe_path = dest.display().to_string().replace('\'', "''");
    let prefix = if direct {
        "[System.Net.WebRequest]::DefaultWebProxy = $null; $env:HTTPS_PROXY=''; $env:HTTP_PROXY=''; "
    } else {
        ""
    };
    let script = format!(
        "{prefix}[Net.ServicePointManager]::SecurityProtocol = [Net.SecurityProtocolType]::Tls12; \
         $ProgressPreference='SilentlyContinue'; \
         Invoke-WebRequest -UseBasicParsing -Uri '{NPCAP_INSTALLER_URL}' -OutFile '{safe_path}'"
    );
    hidden_command("powershell.exe")
        .args([
            "-NoProfile",
            "-ExecutionPolicy",
            "Bypass",
            "-Command",
            &script,
        ])
        .status()
        .map(|s| s.success())
        .unwrap_or(false)
}

const NPCAP_OFFICIAL_SHA256: &str =
    "682b57e1c05ef375931975c9d6ded40888f4bfdf9f4b11571e654f962f1199b6";

/// 结构上像个 Npcap 安装包（MZ 头 + 足够大）。用于用户自选的本地安装包。
fn is_npcap_installer(path: &Path) -> bool {
    let Ok(meta) = std::fs::metadata(path) else {
        return false;
    };
    if meta.len() < 500_000 {
        return false;
    }
    let Ok(mut file) = std::fs::File::open(path) else {
        return false;
    };
    let mut magic = [0u8; 2];
    file.read_exact(&mut magic).is_ok() && &magic == b"MZ"
}

/// 是否是官方 npcap-1.90.exe（SHA-256 校验）。用于下载文件，防止缓存损坏/被替换。
fn is_official_npcap(path: &Path) -> bool {
    if !is_npcap_installer(path) {
        return false;
    }
    let Ok(mut file) = std::fs::File::open(path) else {
        return false;
    };
    let mut hasher = Sha256::new();
    let mut buf = [0u8; 64 * 1024];
    loop {
        match file.read(&mut buf) {
            Ok(0) => break,
            Ok(n) => hasher.update(&buf[..n]),
            Err(_) => return false,
        }
    }
    let digest = hasher.finalize();
    let hex: String = digest.iter().map(|b| format!("{b:02x}")).collect();
    hex == NPCAP_OFFICIAL_SHA256
}

fn find_local_installer() -> Option<LocalInstaller> {
    let mut dirs: Vec<PathBuf> = Vec::new();
    if let Ok(exe) = std::env::current_exe() {
        if let Some(dir) = exe.parent() {
            dirs.push(dir.to_path_buf());
            if let Some(parent) = dir.parent() {
                dirs.push(parent.to_path_buf());
            }
            dirs.push(dir.join("installers"));
        }
    }
    if let Ok(cwd) = std::env::current_dir() {
        dirs.push(cwd.clone());
        if let Some(parent) = cwd.parent() {
            dirs.push(parent.to_path_buf());
        }
    }

    let mut seen = Vec::new();
    for dir in dirs {
        if seen.contains(&dir) {
            continue;
        }
        seen.push(dir.clone());
        let Ok(entries) = std::fs::read_dir(&dir) else {
            continue;
        };
        let mut candidates: Vec<PathBuf> = entries
            .flatten()
            .map(|e| e.path())
            .filter(|path| {
                let name = path
                    .file_name()
                    .and_then(|n| n.to_str())
                    .unwrap_or("")
                    .to_ascii_lowercase();
                name.starts_with("npcap") && name.ends_with(".exe") && is_npcap_installer(path)
            })
            .collect();
        candidates.sort();
        if let Some(path) = candidates.pop() {
            let official = is_official_npcap(&path);
            let size = std::fs::metadata(&path).map(|m| m.len()).unwrap_or(0);
            return Some(LocalInstaller {
                path,
                official,
                size,
            });
        }
    }
    None
}

fn launch_npcap_installer(path: &Path, require_official: bool) -> Result<(), String> {
    #[cfg(windows)]
    {
        if require_official && !is_official_npcap(path) {
            return Err(
                "下载的安装包校验失败（SHA-256 不匹配），为安全起见已阻止运行。请重试，或从 npcap.com 手动下载。"
                    .to_string(),
            );
        }
        if !is_npcap_installer(path) {
            return Err("这不是有效的 Npcap 安装包（文件太小或已损坏）。".to_string());
        }
        let safe_path = path.display().to_string().replace('\'', "''");
        let script = format!("Start-Process -FilePath '{safe_path}' -Verb RunAs");
        hidden_command("powershell.exe")
            .args([
                "-NoProfile",
                "-ExecutionPolicy",
                "Bypass",
                "-Command",
                &script,
            ])
            .spawn()
            .map(|_| ())
            .map_err(|e| format!("无法调起安装程序：{e}"))
    }
    #[cfg(not(windows))]
    {
        let _ = (path, require_official);
        Err("当前系统请用包管理器安装 libpcap，例如：sudo apt install libpcap0.8".to_string())
    }
}

fn open_website(url: &str) {
    #[cfg(windows)]
    {
        let _ = Command::new("rundll32.exe")
            .arg("url.dll,FileProtocolHandler")
            .arg(url)
            .spawn();
    }
    #[cfg(target_os = "macos")]
    {
        let _ = Command::new("open").arg(url).spawn();
    }
    #[cfg(all(unix, not(target_os = "macos")))]
    {
        let _ = Command::new("xdg-open").arg(url).spawn();
    }
}

fn run_dhcp_renew(ip: &str) -> Result<(), String> {
    #[cfg(windows)]
    {
        if ip.is_empty() || !ip.chars().all(|c| c.is_ascii_digit() || c == '.') {
            return Err("IP 地址格式不正确。".to_string());
        }
        // 先按 IP 找到对应的网卡（连接名），只对这张网卡释放/重新获取，避免影响其他网卡。
        let script = format!(
            "$ErrorActionPreference='SilentlyContinue'; \
             $a = Get-NetIPAddress -IPAddress '{ip}' -AddressFamily IPv4 -ErrorAction SilentlyContinue; \
             if (-not $a) {{ exit 2 }}; \
             $n = (Get-NetAdapter -InterfaceIndex $a.InterfaceIndex -ErrorAction SilentlyContinue).Name; \
             if (-not $n) {{ exit 2 }}; \
             ipconfig /release \"$n\" | Out-Null; \
             Start-Sleep -Milliseconds 400; \
             ipconfig /renew \"$n\" | Out-Null; \
             exit $LASTEXITCODE"
        );
        let output = hidden_command("powershell.exe")
            .args([
                "-NoProfile",
                "-ExecutionPolicy",
                "Bypass",
                "-Command",
                &script,
            ])
            .output()
            .map_err(|e| format!("无法调用 ipconfig：{e}"))?;
        match output.status.code() {
            Some(0) => Ok(()),
            Some(2) => Err(
                "没有找到这张网卡对应的系统接口（IP 可能刚变化）。请刷新网卡列表后重试。"
                    .to_string(),
            ),
            _ => Err(
                "重新获取失败：请确认以管理员身份运行（run-as-admin.bat），并确认这张网卡是 DHCP 获取地址。"
                    .to_string(),
            ),
        }
    }
    #[cfg(not(windows))]
    {
        let _ = ip;
        Err("当前系统请手动执行：sudo dhclient -r && sudo dhclient".to_string())
    }
}
