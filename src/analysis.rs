//! DORA 流程重组与“卡在哪一步”的诊断规则。
//!
//! 思路：按客户端 MAC 把报文分组，再取最近一次事务（xid），
//! 对照 DISCOVER → OFFER → REQUEST → ACK 四步找出缺失/失败的一步，
//! 并给出人话解释、可能原因和排查动作。

use std::collections::BTreeMap;
use std::collections::BTreeSet;
use std::net::Ipv4Addr;

use crate::dhcp::{
    format_clock, human_duration, mac_str, DhcpPacket, MsgType,
};
use crate::tftp::{TftpOp, TftpPacket};
use crate::tcp::{TcpPacket, FLAG_ACK, FLAG_FIN, FLAG_RST, FLAG_SYN};

/// 超过这个时间还没有下一步，就认为“卡住了”。
pub const STUCK_AFTER_SECS: f64 = 5.0;

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Step {
    Discover,
    Offer,
    Request,
    Ack,
}

impl Step {
    pub const ALL: [Step; 4] = [Step::Discover, Step::Offer, Step::Request, Step::Ack];

    pub fn index(self) -> usize {
        match self {
            Step::Discover => 0,
            Step::Offer => 1,
            Step::Request => 2,
            Step::Ack => 3,
        }
    }

    pub fn msg_type(self) -> MsgType {
        match self {
            Step::Discover => MsgType::Discover,
            Step::Offer => MsgType::Offer,
            Step::Request => MsgType::Request,
            Step::Ack => MsgType::Ack,
        }
    }

    pub fn title(self) -> &'static str {
        match self {
            Step::Discover => "DISCOVER",
            Step::Offer => "OFFER",
            Step::Request => "REQUEST",
            Step::Ack => "ACK",
        }
    }

    pub fn cn(self) -> &'static str {
        match self {
            Step::Discover => "发现服务器",
            Step::Offer => "服务器提供地址",
            Step::Request => "客户端确认",
            Step::Ack => "服务器最终确认",
        }
    }

    pub fn from_client(self) -> bool {
        matches!(self, Step::Discover | Step::Request)
    }

    pub fn direction_cn(self) -> &'static str {
        if self.from_client() {
            "客户端 → 服务器"
        } else {
            "服务器 → 客户端"
        }
    }

    pub fn why(self) -> &'static str {
        match self {
            Step::Discover => {
                "客户端还不知道谁能给自己分配地址，于是向 255.255.255.255（或广播地址）喊一嗓子：我需要一个 IP。"
            }
            Step::Offer => {
                "服务器从地址池里挑一个没人用的 IP，带着网关、DNS、租期等信息回给客户端。"
            }
            Step::Request => {
                "客户端（可能收到多个 OFFER）选定一个，广播确认：我就要这个地址，其他服务器可以收回了。"
            }
            Step::Ack => {
                "服务器把租约写进数据库，回 ACK 确认。到这一步客户端才会真正把 IP 配到网卡上。"
            }
        }
    }
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum StepState {
    Done,
    Pending,
    Stuck,
    Failed,
    Skipped,
    Missing,
}

impl StepState {
    pub fn label(self) -> &'static str {
        match self {
            StepState::Done => "已完成",
            StepState::Pending => "等待中",
            StepState::Stuck => "超时",
            StepState::Failed => "失败",
            StepState::Skipped => "跳过",
            StepState::Missing => "未发生",
        }
    }
}

#[derive(Clone, Debug)]
pub struct StepInfo {
    pub step: Step,
    pub state: StepState,
    pub count: usize,
    pub first_ts: Option<f64>,
    pub note: String,
}

#[derive(Clone, Debug)]
pub struct ExtraMsg {
    pub msg: MsgType,
    pub ts: f64,
    pub note: String,
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum FlowStatus {
    Ok,
    Waiting,
    Stuck,
    Failed,
    /// 地址拿到了，但同一个广播域里还有别的 DHCP 服务器在抢答，需要人去处理。
    Conflict,
}

impl FlowStatus {
    pub fn label(self) -> &'static str {
        match self {
            FlowStatus::Ok => "正常",
            FlowStatus::Waiting => "等待中",
            FlowStatus::Stuck => "卡住",
            FlowStatus::Failed => "失败",
            FlowStatus::Conflict => "多服务器",
        }
    }

    pub fn rank(self) -> u8 {
        match self {
            FlowStatus::Failed => 0,
            FlowStatus::Conflict => 1,
            FlowStatus::Stuck => 2,
            FlowStatus::Waiting => 3,
            FlowStatus::Ok => 4,
        }
    }
}

/// 同一次事务里出现的“多余应答”：网内还有别的 DHCP 服务器在抢答。
///
/// 客户端只认先到的 OFFER、并只在 REQUEST 里点名一台服务器（option 54），
/// 其他还在应答的服务器属于抢答，必须单独列出来，否则用户只看到“分配成功”，
/// 下次却可能拿到另一个网段的地址。
#[derive(Clone, Debug, Default)]
pub struct ServerConflict {
    /// 回了 OFFER 的服务器（去重）：(服务器 IP, 它提供的地址)。
    pub offers: Vec<(Ipv4Addr, Ipv4Addr)>,
    /// 客户端最终选中的服务器（REQUEST 里的 option 54）。
    pub chosen: Option<Ipv4Addr>,
    /// 不是被选中的服务器，却也回了 ACK：(服务器 IP, 它自己分配的地址)。
    pub stray_acks: Vec<(Ipv4Addr, Ipv4Addr)>,
    /// 不是被选中的服务器，却回了 NAK：(服务器 IP, 原因文本)。
    pub stray_naks: Vec<(Ipv4Addr, String)>,
}

impl ServerConflict {
    /// 除客户端选中的那台之外，还有别的服务器在应答。
    pub fn is_conflict(&self) -> bool {
        self.offers.len() > 1 || !self.stray_acks.is_empty() || !self.stray_naks.is_empty()
    }

    /// 参与应答的服务器 IP（OFFER / 多余 ACK / 多余 NAK 的并集，去重）。
    pub fn servers(&self) -> Vec<Ipv4Addr> {
        let mut set: BTreeSet<Ipv4Addr> = BTreeSet::new();
        set.extend(self.offers.iter().map(|(server, _)| *server));
        set.extend(self.stray_acks.iter().map(|(server, _)| *server));
        set.extend(self.stray_naks.iter().map(|(server, _)| *server));
        set.into_iter().collect()
    }

    /// 给人看的明细：谁给了什么地址、谁在乱回 ACK/NAK。
    pub fn lines(&self) -> Vec<String> {
        let mut v: Vec<String> = Vec::new();
        for (server, ip) in &self.offers {
            let tag = if Some(*server) == self.chosen {
                "（客户端选中）"
            } else {
                ""
            };
            v.push(format!("服务器 {server} 提供 {ip}{tag}"));
        }
        for (server, ip) in &self.stray_acks {
            v.push(format!(
                "服务器 {server} 不是被选中的那台，却回了 ACK（它记的地址是 {ip}）"
            ));
        }
        for (server, reason) in &self.stray_naks {
            if reason.is_empty() {
                v.push(format!("服务器 {server} 回了 NAK（报文里没写原因）"));
            } else {
                v.push(format!("服务器 {server} 回了 NAK：{reason}"));
            }
        }
        v
    }
}

#[derive(Clone, Debug)]
pub struct Diagnosis {
    pub status: FlowStatus,
    /// 卡在第几步（用于流程图上的红色标记）。
    pub blocked_at: Option<Step>,
    /// 网内多台 DHCP 服务器抢答的明细（没有冲突时为空）。
    pub conflict: ServerConflict,
    /// 这次事务“说了算”的服务器：REQUEST 的 option 54 → 选中服务器的 ACK → 最后一条带 option 54 的报文。
    pub server: Option<Ipv4Addr>,
    pub title: String,
    pub subtitle: String,
    pub causes: Vec<String>,
    pub fixes: Vec<String>,
    pub evidence: Vec<String>,
    pub steps: Vec<StepInfo>,
    pub extras: Vec<ExtraMsg>,
    pub lease_ip: Option<Ipv4Addr>,
    pub retries: usize,
    pub wait_secs: f64,
    pub attempt_start: f64,
}

#[derive(Clone, Debug)]
pub struct Flow {
    pub mac: [u8; 6],
    pub hostname: String,
    pub xid: u32,
    pub packets: Vec<DhcpPacket>,
    pub first_ts: f64,
    pub last_ts: f64,
    pub diag: Diagnosis,
    /// 同一客户端在 PXE 阶段发起的 TFTP 传输。
    pub tftp: Vec<TftpSession>,
    /// 同一客户端在 PXE HTTP Boot 阶段发起的 TCP 连接。
    pub http: Vec<HttpSession>,
}

impl Flow {
    pub fn mac_str(&self) -> String {
        mac_str(&self.mac)
    }

    pub fn name(&self) -> String {
        if self.hostname.is_empty() {
            self.mac_str()
        } else {
            format!("{}  ·  {}", self.hostname, self.mac_str())
        }
    }

    pub fn duration(&self) -> f64 {
        (self.last_ts - self.first_ts).max(0.0)
    }

    pub fn attempt_packets(&self) -> impl Iterator<Item = &DhcpPacket> {
        self.packets.iter().filter(move |p| p.xid == self.xid)
    }
}

// ---------------------------------------------------------------------------
// TFTP / PXE 会话
// ---------------------------------------------------------------------------

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Severity {
    Info,
    Warn,
    Error,
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum TftpState {
    NoResponse,
    Running,
    Completed,
    Failed,
}

impl TftpState {
    pub fn cn(self) -> &'static str {
        match self {
            Self::NoResponse => "无响应",
            Self::Running => "传输中",
            Self::Completed => "完成",
            Self::Failed => "失败",
        }
    }
}

/// 一次 TFTP 传输（一个 RRQ 对应一个会话）。
#[derive(Clone, Debug)]
pub struct TftpSession {
    pub client_mac: [u8; 6],
    pub client_ip: Ipv4Addr,
    pub client_port: u16,
    pub server_ip: Ipv4Addr,
    pub server_port: u16,
    pub filename: String,
    pub mode: String,
    pub options: Vec<(String, String)>,
    pub start_ts: f64,
    pub end_ts: f64,
    pub last_data_ts: f64,
    pub packets: usize,
    pub data_bytes: u64,
    pub blocks_seen: u32,
    pub max_block: u16,
    pub retransmits: u32,
    pub block_size: usize,
    pub last_data_len: usize,
    pub completed: bool,
    pub error: Option<(u16, String)>,
}

impl TftpSession {
    pub fn duration(&self) -> f64 {
        (self.end_ts - self.start_ts).max(0.0)
    }

    pub fn rate_kib(&self) -> f64 {
        let secs = self.duration();
        if secs < 0.001 {
            0.0
        } else {
            self.data_bytes as f64 / 1024.0 / secs
        }
    }

    /// OACK/RRQ 里协商的文件总大小。
    pub fn tsize(&self) -> Option<u64> {
        self.options
            .iter()
            .find(|(k, _)| k.eq_ignore_ascii_case("tsize"))
            .and_then(|(_, v)| v.trim().parse().ok())
    }

    pub fn state(&self, now: f64) -> TftpState {
        if self.error.is_some() {
            TftpState::Failed
        } else if self.completed {
            TftpState::Completed
        } else if self.packets <= 1 && (now - self.start_ts).max(0.0) > STUCK_AFTER_SECS {
            TftpState::NoResponse
        } else {
            TftpState::Running
        }
    }
}

#[derive(Clone, Debug)]
pub struct Finding {
    pub severity: Severity,
    pub title: String,
    pub detail: String,
}

/// DHCP 里带下来的 PXE 启动信息（option 66 / 67）。
#[derive(Clone, Debug, Default)]
pub struct BootInfo {
    pub server: Option<String>,
    pub file: Option<String>,
}

/// 把 TFTP 报文聚合成会话。
pub fn analyze_tftp(packets: &[TftpPacket]) -> Vec<TftpSession> {
    let mut sessions: BTreeMap<(Ipv4Addr, u16, Ipv4Addr), TftpSession> = BTreeMap::new();
    let mut blocks: BTreeMap<(Ipv4Addr, u16, Ipv4Addr), BTreeSet<u16>> = BTreeMap::new();

    for packet in packets {
        let key = if packet.op.is_request() {
            Some((packet.src_ip, packet.src_port, packet.dst_ip))
        } else {
            sessions
                .keys()
                .find(|(client_ip, client_port, server_ip)| {
                    (*client_ip == packet.dst_ip
                        && *client_port == packet.dst_port
                        && *server_ip == packet.src_ip)
                        || (*client_ip == packet.src_ip
                            && *client_port == packet.src_port
                            && *server_ip == packet.dst_ip)
                })
                .copied()
        };
        let Some(key) = key else {
            continue;
        };

        let session = sessions.entry(key).or_insert_with(|| TftpSession {
            client_mac: packet.src_mac,
            client_ip: key.0,
            client_port: key.1,
            server_ip: key.2,
            server_port: 0,
            filename: String::new(),
            mode: String::new(),
            options: Vec::new(),
            start_ts: packet.ts,
            end_ts: packet.ts,
            last_data_ts: packet.ts,
            packets: 0,
            data_bytes: 0,
            blocks_seen: 0,
            max_block: 0,
            retransmits: 0,
            block_size: 512,
            last_data_len: 0,
            completed: false,
            error: None,
        });

        session.packets += 1;
        session.end_ts = session.end_ts.max(packet.ts);

        if !packet.op.is_request() && session.server_port == 0 {
            session.server_port = if packet.src_ip == session.server_ip {
                packet.src_port
            } else {
                packet.dst_port
            };
        }

        match packet.op {
            TftpOp::Rrq | TftpOp::Wrq => {
                session.filename = packet.filename.clone().unwrap_or_default();
                session.mode = packet.mode.clone().unwrap_or_default();
                session.options = packet.options.clone();
                session.block_size = option_usize(&packet.options, "blksize").unwrap_or(512);
                session.start_ts = packet.ts;
                session.last_data_ts = packet.ts;
            }
            TftpOp::Oack => {
                for (k, v) in &packet.options {
                    if !session
                        .options
                        .iter()
                        .any(|(existing, _)| existing.eq_ignore_ascii_case(k))
                    {
                        session.options.push((k.clone(), v.clone()));
                    }
                }
                if let Some(size) = option_usize(&packet.options, "blksize") {
                    session.block_size = size;
                }
            }
            TftpOp::Data => {
                if let Some(block) = packet.block {
                    let seen = blocks.entry(key).or_default();
                    if seen.insert(block) {
                        session.blocks_seen += 1;
                        session.data_bytes += packet.payload_len as u64;
                        session.max_block = session.max_block.max(block);
                        session.last_data_len = packet.payload_len;
                        session.last_data_ts = packet.ts;
                    } else {
                        session.retransmits += 1;
                    }
                }
                let full_size = session.block_size.max(1);
                if packet.payload_len < full_size {
                    session.completed = true;
                }
                if let Some(total) = session.tsize() {
                    if session.data_bytes >= total {
                        session.completed = true;
                    }
                }
            }
            TftpOp::Error => {
                session.error = packet.error.clone();
            }
            TftpOp::Ack => {}
        }
    }

    let mut out: Vec<TftpSession> = sessions.into_values().collect();
    out.sort_by(|a, b| {
        a.start_ts
            .partial_cmp(&b.start_ts)
            .unwrap_or(std::cmp::Ordering::Equal)
    });
    out
}

fn option_usize(options: &[(String, String)], name: &str) -> Option<usize> {
    options
        .iter()
        .find(|(key, _)| key.eq_ignore_ascii_case(name))
        .and_then(|(_, value)| value.trim().parse().ok())
}

/// 针对一次 TFTP 传输给出结论、原因和建议。
pub fn diagnose_tftp(
    session: &TftpSession,
    now: f64,
    boot: Option<&BootInfo>,
) -> Vec<Finding> {
    let mut findings = Vec::new();
    let state = session.state(now);

    if let Some((code, message)) = &session.error {
        let detail = if message.trim().is_empty() {
            crate::tftp::error_text(*code).to_string()
        } else {
            format!("{}（{}）", crate::tftp::error_text(*code), message.trim())
        };
        findings.push(Finding {
            severity: Severity::Error,
            title: format!("TFTP 服务器返回错误 {code}"),
            detail,
        });
    }

    match state {
        TftpState::NoResponse => findings.push(Finding {
            severity: Severity::Error,
            title: "RRQ 没有收到任何响应".to_string(),
            detail: format!(
                "{} 秒内服务器没有回 OACK 或 DATA。常见原因：TFTP 服务未启动、防火墙拦了 UDP 69、服务器地址不对。",
                (now - session.start_ts).max(0.0).round()
            ),
        }),
        TftpState::Running => {
            let idle = (now - session.last_data_ts).max(0.0);
            if idle > STUCK_AFTER_SECS && session.packets > 1 {
                findings.push(Finding {
                    severity: Severity::Warn,
                    title: format!("传输停滞 {:.0} 秒", idle),
                    detail: "已经收到过数据，但之后没有新块。可能是丢包、服务端限速或客户端放弃。"
                        .to_string(),
                });
            }
        }
        TftpState::Completed => {
            let size = human_bytes(session.data_bytes);
            findings.push(Finding {
                severity: Severity::Info,
                title: "TFTP 传输完成".to_string(),
                detail: format!(
                    "{}，共 {} 块，用时 {}，平均 {}。",
                    size,
                    session.blocks_seen,
                    human_duration(session.duration()),
                    rate_text(session.rate_kib())
                ),
            });
            if let Some(total) = session.tsize() {
                if session.data_bytes < total {
                    findings.push(Finding {
                        severity: Severity::Warn,
                        title: "文件大小不足".to_string(),
                        detail: format!(
                            "收到 {}，但 OACK 声明的 tsize 是 {}，文件可能被截断。",
                            human_bytes(session.data_bytes),
                            human_bytes(total)
                        ),
                    });
                }
            }
        }
        TftpState::Failed => {}
    }

    if session.retransmits > 0 {
        findings.push(Finding {
            severity: if session.retransmits > 3 {
                Severity::Warn
            } else {
                Severity::Info
            },
            title: format!("检测到 {} 次重复块", session.retransmits),
            detail: "重复块说明 ACK 丢失或网络抖动，重传本身正常，次数过多会明显拖慢启动。"
                .to_string(),
        });
    }

    if let Some(boot) = boot {
        if let Some(file) = &boot.file {
            if !session.filename.is_empty() && !session.filename.eq_ignore_ascii_case(file) {
                findings.push(Finding {
                    severity: Severity::Warn,
                    title: "启动文件名与 DHCP 不一致".to_string(),
                    detail: format!(
                        "DHCP option 67 是 {}，实际请求的是 {}。检查引导程序和 DHCP 配置。",
                        file, session.filename
                    ),
                });
            }
        }
    }

    findings
}

pub fn human_bytes(bytes: u64) -> String {
    const UNITS: [&str; 4] = ["B", "KiB", "MiB", "GiB"];
    let mut value = bytes as f64;
    let mut unit = 0;
    while value >= 1024.0 && unit + 1 < UNITS.len() {
        value /= 1024.0;
        unit += 1;
    }
    if unit == 0 {
        format!("{bytes} B")
    } else {
        format!("{value:.1} {}", UNITS[unit])
    }
}

fn rate_text(kib_per_sec: f64) -> String {
    if kib_per_sec >= 1024.0 {
        format!("{:.1} MiB/s", kib_per_sec / 1024.0)
    } else {
        format!("{kib_per_sec:.0} KiB/s")
    }
}

/// 从 DHCP 报文里取 PXE 启动信息（option 66 / 67）。
pub fn boot_info(flow: &Flow) -> Option<BootInfo> {
    flow.packets.iter().rev().find_map(|packet| {
        let file = packet.option_str(67);
        let server = packet.option_str(66);
        if file.is_none() && server.is_none() {
            None
        } else {
            Some(BootInfo { server, file })
        }
    })
}

// ---------------------------------------------------------------------------
// HTTP Boot 会话
// ---------------------------------------------------------------------------

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum HttpState {
    NoResponse,
    Connecting,
    Established,
    Completed,
    Failed,
}

impl HttpState {
    pub fn cn(self) -> &'static str {
        match self {
            Self::NoResponse => "无响应",
            Self::Connecting => "连接中",
            Self::Established => "已连接",
            Self::Completed => "完成",
            Self::Failed => "失败",
        }
    }
}

/// 一次 HTTP Boot 的 TCP 连接。
#[derive(Clone, Debug)]
pub struct HttpSession {
    pub client_mac: [u8; 6],
    pub client_ip: Ipv4Addr,
    pub client_port: u16,
    pub server_ip: Ipv4Addr,
    pub server_port: u16,
    pub start_ts: f64,
    pub end_ts: f64,
    pub established: bool,
    pub closed: bool,
    pub reset: bool,
    pub request_line: Option<String>,
    pub status_line: Option<String>,
    pub bytes_up: u64,
    pub bytes_down: u64,
}

impl HttpSession {
    pub fn duration(&self) -> f64 {
        (self.end_ts - self.start_ts).max(0.0)
    }

    pub fn state(&self, now: f64) -> HttpState {
        if self.reset {
            HttpState::Failed
        } else if self.closed && self.established {
            HttpState::Completed
        } else if self.established {
            HttpState::Established
        } else if (now - self.start_ts).max(0.0) > STUCK_AFTER_SECS {
            HttpState::NoResponse
        } else {
            HttpState::Connecting
        }
    }

    pub fn status_code(&self) -> Option<u16> {
        let line = self.status_line.as_ref()?;
        let code = line.split_whitespace().nth(1)?;
        code.parse().ok()
    }
}

/// 把 TCP 报文聚合成 HTTP 连接（按 SYN 方向确定客户端）。
pub fn analyze_http(packets: &[TcpPacket]) -> Vec<HttpSession> {
    let mut sessions: BTreeMap<(Ipv4Addr, u16, Ipv4Addr, u16), HttpSession> = BTreeMap::new();

    for packet in packets {
        let key = if packet.flags & FLAG_SYN != 0 && packet.flags & FLAG_ACK == 0 {
            Some((packet.src_ip, packet.src_port, packet.dst_ip, packet.dst_port))
        } else {
            sessions
                .keys()
                .find(|(client_ip, client_port, server_ip, server_port)| {
                    (*client_ip == packet.dst_ip
                        && *client_port == packet.dst_port
                        && *server_ip == packet.src_ip
                        && *server_port == packet.src_port)
                        || (*client_ip == packet.src_ip
                            && *client_port == packet.src_port
                            && *server_ip == packet.dst_ip
                            && *server_port == packet.dst_port)
                })
                .copied()
        };
        let Some(key) = key else {
            continue;
        };

        let session = sessions.entry(key).or_insert_with(|| HttpSession {
            client_mac: packet.src_mac,
            client_ip: key.0,
            client_port: key.1,
            server_ip: key.2,
            server_port: key.3,
            start_ts: packet.ts,
            end_ts: packet.ts,
            established: false,
            closed: false,
            reset: false,
            request_line: None,
            status_line: None,
            bytes_up: 0,
            bytes_down: 0,
        });

        session.end_ts = session.end_ts.max(packet.ts);
        if packet.flags & FLAG_SYN != 0 && packet.flags & FLAG_ACK != 0 {
            session.established = true;
        }
        if packet.flags & FLAG_RST != 0 {
            session.reset = true;
        }
        if packet.flags & FLAG_FIN != 0 {
            session.closed = true;
        }

        let from_client = packet.src_ip == key.0 && packet.src_port == key.1;
        if from_client {
            session.bytes_up += packet.payload_len as u64;
            if session.request_line.is_none() && !packet.head.is_empty() {
                if let Some(line) = http_line(&packet.head) {
                    if is_http_request(&line) {
                        session.request_line = Some(line);
                    }
                }
            }
        } else {
            session.bytes_down += packet.payload_len as u64;
            if session.status_line.is_none() && packet.head.starts_with(b"HTTP/") {
                session.status_line = http_line(&packet.head);
            }
        }
    }

    let mut out: Vec<HttpSession> = sessions.into_values().collect();
    out.sort_by(|a, b| {
        a.start_ts
            .partial_cmp(&b.start_ts)
            .unwrap_or(std::cmp::Ordering::Equal)
    });
    out
}

fn http_line(head: &[u8]) -> Option<String> {
    let end = head
        .iter()
        .position(|&b| b == b'\r' || b == b'\n')
        .unwrap_or(head.len());
    if end == 0 {
        return None;
    }
    Some(String::from_utf8_lossy(&head[..end]).trim().to_string())
}

fn is_http_request(line: &str) -> bool {
    const METHODS: [&str; 7] = ["GET ", "POST ", "HEAD ", "PUT ", "OPTIONS ", "PATCH ", "DELETE "];
    METHODS.iter().any(|method| line.starts_with(method))
}

/// 从 option 67 里解析 HTTP 引导 URL。
pub struct BootUrl {
    pub https: bool,
    pub host: String,
    pub port: u16,
}

pub fn boot_url(boot: &BootInfo) -> Option<BootUrl> {
    let file = boot.file.as_deref()?;
    let (https, rest) = if let Some(rest) = file.strip_prefix("http://") {
        (false, rest)
    } else {
        (true, file.strip_prefix("https://")?)
    };
    let authority = rest.split('/').next().unwrap_or(rest);
    if authority.is_empty() {
        return None;
    }
    let (host, port) = match authority.rsplit_once(':') {
        Some((host, port)) => (host, port.parse().ok()?),
        None => (authority, if https { 443 } else { 80 }),
    };
    Some(BootUrl {
        https,
        host: host.to_string(),
        port,
    })
}

/// 针对一次 HTTP Boot 连接给出结论。
pub fn diagnose_http(session: &HttpSession, now: f64, boot: Option<&BootInfo>) -> Vec<Finding> {
    let mut findings = Vec::new();

    match session.state(now) {
        HttpState::NoResponse => findings.push(Finding {
            severity: Severity::Error,
            title: "TCP 握手没有响应".to_string(),
            detail: format!(
                "向 {}:{} 发了 SYN，{:.0} 秒内没有 SYN-ACK。检查 HTTP 服务是否启动、防火墙是否放行该端口。",
                session.server_ip,
                session.server_port,
                (now - session.start_ts).max(0.0).round()
            ),
        }),
        HttpState::Failed => findings.push(Finding {
            severity: Severity::Error,
            title: "连接被重置".to_string(),
            detail: "服务器回了 RST。常见原因：端口没监听、WAF/IPS 拦截、URL 路径被拒绝。"
                .to_string(),
        }),
        HttpState::Established if session.status_line.is_none() => findings.push(Finding {
            severity: Severity::Warn,
            title: "已建立连接，但没有 HTTP 响应".to_string(),
            detail: "收到了 SYN-ACK，但没看到状态行。可能是抓包开始得晚，或者服务器处理超时。"
                .to_string(),
        }),
        _ => {}
    }

    if let Some(status) = session.status_code() {
        let severity = if status >= 400 {
            Severity::Error
        } else if status >= 300 {
            Severity::Warn
        } else {
            Severity::Info
        };
        findings.push(Finding {
            severity,
            title: format!("HTTP {status}"),
            detail: session.status_line.clone().unwrap_or_default(),
        });
    }

    if let Some(boot) = boot {
        if let Some(url) = boot_url(boot) {
            if url.port != session.server_port {
                findings.push(Finding {
                    severity: Severity::Warn,
                    title: "端口与 option 67 不一致".to_string(),
                    detail: format!(
                        "URL 指向 {} 端口 {}，实际连接的是 {} 端口 {}。",
                        url.host, url.port, session.server_ip, session.server_port
                    ),
                });
            } else if let Ok(ip) = url.host.parse::<Ipv4Addr>() {
                if ip != session.server_ip {
                    findings.push(Finding {
                        severity: Severity::Warn,
                        title: "服务器地址与 option 67 不一致".to_string(),
                        detail: format!("URL 里是 {ip}，实际连的是 {}。", session.server_ip),
                    });
                }
            }
        }
    }

    if findings.is_empty() && session.bytes_down > 0 && session.state(now) == HttpState::Completed
    {
        findings.push(Finding {
            severity: Severity::Info,
            title: "HTTP 引导文件已传输".to_string(),
            detail: format!(
                "{}，用时 {:.2}s。",
                human_bytes(session.bytes_down),
                session.duration()
            ),
        });
    }

    findings
}

/// 把一批报文按客户端归并成会话并做诊断。
pub fn analyze_flows(
    packets: &[DhcpPacket],
    tftp: &[TftpSession],
    http: &[HttpSession],
    now: f64,
) -> Vec<Flow> {
    let mut groups: BTreeMap<[u8; 6], Vec<DhcpPacket>> = BTreeMap::new();
    for p in packets {
        groups.entry(p.client_mac()).or_default().push(p.clone());
    }

    let mut flows: Vec<Flow> = groups
        .into_iter()
        .map(|(mac, mut pkts)| {
            pkts.sort_by(|a, b| a.ts.partial_cmp(&b.ts).unwrap_or(std::cmp::Ordering::Equal));
            let latest = pkts.last().expect("group is never empty");
            let xid = latest.xid;
            let attempt: Vec<DhcpPacket> = pkts.iter().filter(|p| p.xid == xid).cloned().collect();
            let hostname = pkts
                .iter()
                .rev()
                .find_map(|p| p.hostname())
                .unwrap_or_default();
            let first_ts = pkts.first().map(|p| p.ts).unwrap_or(now);
            let last_ts = pkts.last().map(|p| p.ts).unwrap_or(now);
            let diag = diagnose(&attempt, now, &mac);
            let client_tftp: Vec<TftpSession> = tftp
                .iter()
                .filter(|s| s.client_mac == mac)
                .cloned()
                .collect();
            let client_http: Vec<HttpSession> = http
                .iter()
                .filter(|s| s.client_mac == mac)
                .cloned()
                .collect();
            Flow {
                mac,
                hostname,
                xid,
                packets: pkts,
                first_ts,
                last_ts,
                diag,
                tftp: client_tftp,
                http: client_http,
            }
        })
        .collect();

    flows.sort_by(|a, b| {
        a.diag
            .status
            .rank()
            .cmp(&b.diag.status.rank())
            .then_with(|| {
                b.last_ts
                    .partial_cmp(&a.last_ts)
                    .unwrap_or(std::cmp::Ordering::Equal)
            })
    });
    flows
}

fn diagnose(attempt: &[DhcpPacket], now: f64, mac: &[u8; 6]) -> Diagnosis {
    let mac_s = mac_str(mac);
    let first_ts = attempt.first().map(|p| p.ts).unwrap_or(now);
    let last_ts = attempt.last().map(|p| p.ts).unwrap_or(now);
    let since_last = (now - last_ts).max(0.0);

    let collect = |m: MsgType| -> Vec<&DhcpPacket> {
        attempt.iter().filter(|p| p.msg_type == m).collect()
    };
    let discover = collect(MsgType::Discover);
    let offer = collect(MsgType::Offer);
    let request = collect(MsgType::Request);
    let ack = collect(MsgType::Ack);
    let nak = collect(MsgType::Nak);
    let decline = collect(MsgType::Decline);
    let release = collect(MsgType::Release);
    let inform = collect(MsgType::Inform);

    let renewal = discover.is_empty()
        && offer.is_empty()
        && !request.is_empty()
        && request.iter().any(|p| !p.ciaddr.is_unspecified());

    let mut states = [StepState::Missing; 4];
    let mut notes: [String; 4] = std::array::from_fn(|_| String::new());

    let buckets: [&Vec<&DhcpPacket>; 4] = [&discover, &offer, &request, &ack];
    for (i, pkts) in buckets.iter().enumerate() {
        if !pkts.is_empty() {
            states[i] = StepState::Done;
            notes[i] = done_note(Step::ALL[i], pkts);
        }
    }
    if renewal {
        states[0] = StepState::Skipped;
        notes[0] = "续租时跳过".into();
        states[1] = StepState::Skipped;
        notes[1] = "续租时跳过".into();
    }

    let mut extras = Vec::new();
    for p in nak.iter() {
        extras.push(ExtraMsg {
            msg: MsgType::Nak,
            ts: p.ts,
            note: p
                .option(56)
                .map(|d| String::from_utf8_lossy(d).to_string())
                .filter(|s| !s.is_empty())
                .unwrap_or_else(|| "服务器拒绝了这次请求".into()),
        });
    }
    for p in decline.iter() {
        extras.push(ExtraMsg {
            msg: MsgType::Decline,
            ts: p.ts,
            note: "客户端 ARP 探测发现地址已被占用".into(),
        });
    }
    for p in release.iter() {
        extras.push(ExtraMsg {
            msg: MsgType::Release,
            ts: p.ts,
            note: "客户端主动释放地址".into(),
        });
    }
    for p in inform.iter() {
        extras.push(ExtraMsg {
            msg: MsgType::Inform,
            ts: p.ts,
            note: "只查询配置（不申请新地址）".into(),
        });
    }

    // 多服务器抢答时，成功分支还要再改判一次（Ok → Conflict），所以这三个绑定要可变。
    let mut status: FlowStatus;
    let mut blocked_at: Option<Step> = None;
    let mut title;
    let mut subtitle;
    let mut causes: Vec<String> = Vec::new();
    let mut fixes: Vec<String> = Vec::new();

    let server_of = |pkts: &[&DhcpPacket]| -> String {
        pkts.iter()
            .rev()
            .find_map(|p| p.server_id())
            .map(|ip| ip.to_string())
            .unwrap_or_else(|| "-".to_string())
    };
    let ip_of = |p: &DhcpPacket| -> Ipv4Addr {
        if !p.yiaddr.is_unspecified() {
            p.yiaddr
        } else if !p.requested_ip().unwrap_or(Ipv4Addr::UNSPECIFIED).is_unspecified() {
            p.requested_ip().unwrap()
        } else {
            p.ciaddr
        }
    };

    // 多服务器检测：只有 REQUEST 里点名的那台（option 54）才算“正主”，
    // 同一个 xid 里其他服务器的 OFFER / ACK / NAK 都属于抢答，要单独记下来。
    let mut conflict = ServerConflict {
        chosen: request.iter().rev().find_map(|p| p.server_id()),
        ..Default::default()
    };
    for p in &offer {
        if let Some(server) = p.server_id() {
            let entry = (server, ip_of(p));
            if !conflict.offers.contains(&entry) {
                conflict.offers.push(entry);
            }
        }
    }
    for p in &ack {
        if let Some(server) = p.server_id() {
            if conflict.chosen.is_none() {
                conflict.chosen = Some(server);
            }
            if Some(server) != conflict.chosen {
                let entry = (server, ip_of(p));
                if !conflict.stray_acks.contains(&entry) {
                    conflict.stray_acks.push(entry);
                }
            }
        }
    }
    // 客户端已经拿到 ACK 时，别的服务器再回 NAK 只是抢答，不能把这次成功判成失败；
    // 没有 ACK 时 NAK 是唯一答复，仍然按失败处理。
    let has_ack = !ack.is_empty();
    for p in &nak {
        let server = p.server_id().unwrap_or(p.src_ip);
        if has_ack && Some(server) != conflict.chosen {
            let reason = p
                .option(56)
                .map(|d| String::from_utf8_lossy(d).trim().to_string())
                .unwrap_or_default();
            let entry = (server, reason);
            if !conflict.stray_naks.contains(&entry) {
                conflict.stray_naks.push(entry);
            }
        }
    }

    if let Some(nak_pkt) = nak.last().filter(|p| {
        let server = p.server_id().unwrap_or(p.src_ip);
        !has_ack || Some(server) == conflict.chosen
    }) {
        status = FlowStatus::Failed;
        blocked_at = Some(Step::Ack);
        states[3] = StepState::Failed;
        let reason = nak_pkt
            .option(56)
            .map(|d| String::from_utf8_lossy(d).trim().to_string())
            .filter(|s| !s.is_empty());
        notes[3] = if let Some(r) = &reason {
            format!("服务器拒绝：{r}")
        } else {
            "服务器返回 NAK".to_string()
        };
        title = "被服务器拒绝（DHCPNAK）".to_string();
        subtitle = format!(
            "{mac_s} 的请求被服务器 {} 拒绝{}。客户端需要重新走一遍 DISCOVER。",
            server_of(&nak),
            reason.map(|r| format!("：{r}")).unwrap_or_default()
        );
        causes = vec![
            "请求的 IP 不属于这台服务器管理的网段（换过 VLAN/网络后还带着旧地址）。".into(),
            "租约已过期或被服务器回收，服务器要求客户端重新申请。".into(),
            "地址池里的这个地址被标记为冲突（之前有 DECLINE）或已被保留。".into(),
        ];
        fixes = vec![
            "客户端执行 `ipconfig /release` 再 `ipconfig /renew`（Linux：`dhclient -r`）。".into(),
            "在服务器上核对作用域网段、保留地址和冲突记录，确认地址池与客户端 VLAN 匹配。".into(),
            "如果刚改过网络/VLAN：先释放旧地址，再重新接入。".into(),
        ];
    } else if !decline.is_empty() && ack.is_empty() {
        status = FlowStatus::Failed;
        blocked_at = Some(Step::Request);
        states[2] = StepState::Failed;
        states[3] = StepState::Missing;
        let offered = offer.last().map(|p| ip_of(p)).unwrap_or(Ipv4Addr::UNSPECIFIED);
        notes[2] = "客户端发送 DECLINE（地址冲突）".into();
        title = "地址冲突：客户端放弃了这个 IP".to_string();
        subtitle = format!(
            "{mac_s} 收到 {} 的 OFFER（{offered}）后发送 DHCPDECLINE —— 客户端用 ARP 探测发现这个地址已经被别的设备占用了。",
            server_of(&offer)
        );
        causes = vec![
            "网络里有手工配置的静态 IP，正好落在 DHCP 地址池范围内。".into(),
            "另一台设备、虚拟机或扫描器占用了这个地址，或者 ARP 表里有残留。".into(),
            "地址池没有排除网关、服务器等需要保留的地址。".into(),
        ];
        fixes = vec![
            format!("找出占用 {offered} 的设备（`arp -a`、交换机 MAC 地址表），改成静态或从池中排除。"),
            "在 DHCP 服务器上查看冲突地址列表，清理后让客户端重试。".into(),
            "检查地址池的排除范围，把网关/服务器/打印机等固定地址排除掉。".into(),
        ];
    } else if !ack.is_empty() {
        status = FlowStatus::Ok;
        // 网内有多台服务器时，以客户端选中的那台回的 ACK 为准，
        // 不能把抢答服务器的地址当成最终结果。
        let ack_pkt = ack
            .iter()
            .rev()
            .find(|p| p.server_id() == conflict.chosen)
            .copied()
            .unwrap_or_else(|| *ack.last().unwrap());
        let ip = ip_of(ack_pkt);
        let lease = ack_pkt.lease_time();
        let server = ack_pkt
            .server_id()
            .map(|s| s.to_string())
            .unwrap_or_else(|| "-".into());
        notes[3] = match lease {
            Some(l) => format!("租期 {}", human_duration(l as f64)),
            None => "已确认".into(),
        };
        if renewal {
            title = "续租成功".to_string();
            subtitle = format!(
                "{mac_s} 通过单播向 {server} 续租成功，继续使用 {ip}{}。",
                lease
                    .map(|l| format!("，新租期 {}", human_duration(l as f64)))
                    .unwrap_or_default()
            );
            fixes = vec![
                "续租正常，无需处理。".into(),
                "如果客户端仍然上不了网，问题通常不在 DHCP，请继续检查网关、ARP、DNS。".into(),
            ];
        } else {
            title = "分配成功：四步都走完了".to_string();
            subtitle = format!(
                "{mac_s} 拿到地址 {ip}，服务器 {server}{}。",
                lease
                    .map(|l| format!("，租期 {}", human_duration(l as f64)))
                    .unwrap_or_default()
            );
            fixes = vec![
                "DHCP 已经成功。若客户端还是不能上网，请继续检查默认网关、ARP 和 DNS。".into(),
                "想确认续租是否正常：等租期过半（T1）时再抓一次，应看到单播 REQUEST → ACK。".into(),
            ];
            if conflict.is_conflict() {
                status = FlowStatus::Conflict;
                title = format!(
                    "分配成功，但网内有 {} 台 DHCP 服务器同时应答",
                    conflict.servers().len()
                );
                subtitle = format!(
                    "{mac_s} 最终从 {server} 拿到 {ip}，但同一次事务里还有别的服务器抢答：{}。多服务器抢答会让客户端时好时坏，甚至拿到别的网段的地址。",
                    conflict.lines().join("；")
                );
            }
        }
    } else if !discover.is_empty() && offer.is_empty() {
        blocked_at = Some(Step::Offer);
        let waiting = since_last < STUCK_AFTER_SECS;
        status = if waiting {
            FlowStatus::Waiting
        } else {
            FlowStatus::Stuck
        };
        states[1] = if waiting {
            StepState::Pending
        } else {
            StepState::Stuck
        };
        notes[1] = if waiting {
            format!("等待 {:.1}s", since_last)
        } else {
            format!("等了 {:.1}s 无响应", since_last)
        };
        title = if waiting {
            "等待 OFFER：报文已发出，还没有服务器回应".to_string()
        } else {
            "卡在 OFFER：没有服务器回应".to_string()
        };
        subtitle = format!(
            "{mac_s} 已发送 {} 次 DISCOVER，最后一条之后已经 {:.1}s 没有收到任何 OFFER。",
            discover.len(),
            since_last
        );
        causes = offer_causes(attempt, &discover);
        fixes = offer_fixes(discover.last().copied());
    } else if !offer.is_empty() && request.is_empty() {
        blocked_at = Some(Step::Request);
        let waiting = since_last < STUCK_AFTER_SECS;
        status = if waiting {
            FlowStatus::Waiting
        } else {
            FlowStatus::Stuck
        };
        states[2] = if waiting {
            StepState::Pending
        } else {
            StepState::Stuck
        };
        notes[2] = if waiting {
            format!("等待 {:.1}s", since_last)
        } else {
            format!("等了 {:.1}s 无回应", since_last)
        };
        let offered = offer.last().map(|p| ip_of(p)).unwrap_or(Ipv4Addr::UNSPECIFIED);
        title = if waiting {
            "等待 REQUEST：服务器已给地址，客户端还没确认".to_string()
        } else {
            "卡在 REQUEST：客户端没有继续确认".to_string()
        };
        subtitle = format!(
            "服务器 {} 提供了 {offered}，但 {mac_s} 在 {:.1}s 内没有发送 REQUEST。",
            server_of(&offer),
            since_last
        );
        causes = request_causes(attempt, &offer);
        fixes = vec![
            "在客户端抓包/看系统日志，确认 OFFER 是否真的到达了客户端（回程是否被防火墙拦截）。".into(),
            format!("检查 {offered} 是否已被静态占用（ping / arp-scan），冲突时客户端会放弃。"),
            "如果网络里有多台 DHCP 服务器，确认客户端是不是选了另一台（看 server identifier）。".into(),
            "重启客户端 DHCP 服务：Windows `ipconfig /release` + `ipconfig /renew`，Linux `dhclient -r`。".into(),
        ];
    } else if !request.is_empty() && ack.is_empty() {
        blocked_at = Some(Step::Ack);
        let waiting = since_last < STUCK_AFTER_SECS;
        status = if waiting {
            FlowStatus::Waiting
        } else {
            FlowStatus::Stuck
        };
        states[3] = if waiting {
            StepState::Pending
        } else {
            StepState::Stuck
        };
        notes[3] = if waiting {
            format!("等待 {:.1}s", since_last)
        } else {
            format!("等了 {:.1}s 无回应", since_last)
        };
        let req_ip = request.last().map(|p| ip_of(p)).unwrap_or(Ipv4Addr::UNSPECIFIED);
        title = if waiting {
            "等待 ACK：REQUEST 已发出，还没收到确认".to_string()
        } else {
            "卡在 ACK：服务器没有最终确认".to_string()
        };
        subtitle = format!(
            "{mac_s} 已发送 REQUEST（请求 {req_ip}），等待 {:.1}s 没有收到 ACK 或 NAK。",
            since_last
        );
        causes = ack_causes(attempt, &request);
        fixes = vec![
            "在服务器和客户端两侧同时抓包：确认 REQUEST 是否到达服务器、ACK 是否发出。".into(),
            "检查服务器地址池/租约数据库是否正常（写入失败时不会回 ACK）。".into(),
            "跨网段场景检查中继回程路由，以及 UDP 68 是否被 ACL/防火墙放行。".into(),
            "核对 REQUEST 里的 server identifier 是否就是这台 DHCP 服务器。".into(),
        ];
    } else if !release.is_empty() {
        title = "客户端主动释放了地址".to_string();
        subtitle = format!("{mac_s} 发送了 DHCPRELEASE，之后会重新走 DISCOVER。");
        fixes = vec!["这是正常操作（关机、禁用网卡、`ipconfig /release` 都会触发）。".into()];
        status = FlowStatus::Ok;
    } else if !inform.is_empty() {
        title = "仅查询配置（DHCPINFORM）".to_string();
        subtitle = format!("{mac_s} 已有地址，只想再问一下网关/DNS 等配置。");
        fixes = vec!["INFORM 不申请新地址，属于正常行为。".into()];
        status = FlowStatus::Ok;
    } else if attempt.is_empty() {
        status = FlowStatus::Waiting;
        title = "没有解析到 DHCP 报文".to_string();
        subtitle = "换个网卡或检查抓包过滤条件。".to_string();
    } else {
        // 只抓到 ACK 等中途报文
        status = FlowStatus::Ok;
        title = "抓到服务器响应（抓包开始于会话中途）".to_string();
        subtitle = format!(
            "{mac_s} 的这次事务只抓到 {}。",
            attempt
                .iter()
                .map(|p| p.msg_type.name())
                .collect::<Vec<_>>()
                .join(" / ")
        );
        fixes = vec!["重新从客户端发起一次 DHCP（拔插网线 / `ipconfig /renew`）即可看到完整四步。".into()];
    }

    if conflict.is_conflict() {
        let mut merged = conflict_causes(&conflict);
        merged.append(&mut causes);
        causes = merged;
        fixes.extend(conflict_fixes(&conflict));
    }

    let steps = Step::ALL
        .iter()
        .enumerate()
        .map(|(i, step)| StepInfo {
            step: *step,
            state: states[i],
            count: buckets[i].len(),
            first_ts: buckets[i].first().map(|p| p.ts),
            note: notes[i].clone(),
        })
        .collect();

    let retries = discover.len().saturating_sub(1);
    let wait_secs = since_last;
    let lease_ip = ack
        .iter()
        .rev()
        .find(|p| p.server_id() == conflict.chosen)
        .map(|p| ip_of(p))
        .or_else(|| ack.last().map(|p| ip_of(p)))
        .or_else(|| {
            offer
                .iter()
                .rev()
                .find(|p| p.server_id() == conflict.chosen)
                .map(|p| ip_of(p))
        })
        .or_else(|| offer.last().map(|p| ip_of(p)))
        .filter(|ip| !ip.is_unspecified());

    let mut evidence = Vec::new();
    if let Some(p) = attempt.last() {
        evidence.push(format!(
            "xid = 0x{:08X}，本次事务共 {} 个报文",
            p.xid,
            attempt.len()
        ));
    }
    if let Some(p) = attempt.first() {
        if !p.giaddr.is_unspecified() {
            evidence.push(format!(
                "经过 DHCP 中继：giaddr = {}，hops = {}",
                p.giaddr, p.hops
            ));
        } else if p.hops == 0 {
            evidence.push("没有经过中继（giaddr = 0.0.0.0），请求在本地广播域内".into());
        }
        if let Some(vlan) = p.vlan {
            evidence.push(format!("VLAN = {vlan}"));
        }
        if p.broadcast_flag() {
            evidence.push("客户端要求服务器用广播回复（flags 广播位 = 1）".into());
        }
        if let Some(v) = p.vendor_class() {
            evidence.push(format!("客户端厂商类别 = {v}"));
        }
    }
    if discover.len() > 1 {
        let times: Vec<String> = discover
            .iter()
            .take(4)
            .map(|p| format!("+{:.3}s", p.ts - first_ts))
            .collect();
        evidence.push(format!(
            "DISCOVER 重试 {} 次：{}",
            discover.len(),
            times.join("，")
        ));
    }
    if let Some(ip) = discover.iter().find_map(|p| p.requested_ip()) {
        evidence.push(format!("客户端希望使用 {ip}（option 50）"));
    }
    if conflict.offers.len() > 1 {
        evidence.push(format!(
            "收到 {} 台服务器的 OFFER：{}（多服务器容易互相抢答）",
            conflict.offers.len(),
            conflict
                .offers
                .iter()
                .map(|(server, ip)| format!("{server} 给 {ip}"))
                .collect::<Vec<_>>()
                .join("，")
        ));
    }
    if !conflict.stray_acks.is_empty() {
        evidence.push(format!(
            "有 {} 台服务器不是被选中的那台却也回了 ACK：{}",
            conflict.stray_acks.len(),
            conflict
                .stray_acks
                .iter()
                .map(|(server, ip)| format!("{server}（{ip}）"))
                .collect::<Vec<_>>()
                .join("，")
        ));
    }
    if !conflict.stray_naks.is_empty() {
        evidence.push(format!(
            "有 {} 台服务器回了 NAK：{}",
            conflict.stray_naks.len(),
            conflict
                .stray_naks
                .iter()
                .map(|(server, reason)| if reason.is_empty() {
                    server.to_string()
                } else {
                    format!("{server}（{reason}）")
                })
                .collect::<Vec<_>>()
                .join("，")
        ));
    }
    if let Some(ack_pkt) = ack
        .iter()
        .rev()
        .find(|p| p.server_id() == conflict.chosen)
        .copied()
        .or_else(|| ack.last().copied())
    {
        if let Some(gw) = ack_pkt.option_str(3) {
            evidence.push(format!("网关 = {gw}"));
        }
        if let Some(dns) = ack_pkt.option_str(6) {
            evidence.push(format!("DNS = {dns}"));
        }
    }
    if attempt.len() > 1 {
        evidence.push(format!(
            "事务时间：{} → {}（跨度 {:.3}s）",
            format_clock(first_ts),
            format_clock(last_ts),
            last_ts - first_ts
        ));
    }

    // 别用“最后一条带 option 54 的报文”：多服务器时那可能是抢答服务器的 NAK。
    let server = conflict
        .chosen
        .or_else(|| attempt.iter().rev().find_map(|p| p.server_id()));

    Diagnosis {
        status,
        blocked_at,
        conflict,
        server,
        title,
        subtitle,
        causes,
        fixes,
        evidence,
        steps,
        extras,
        lease_ip,
        retries,
        wait_secs,
        attempt_start: first_ts,
    }
}

/// 多服务器抢答的可能原因（带具体地址，拿到报告就能直接去查）。
fn conflict_causes(conflict: &ServerConflict) -> Vec<String> {
    let mut v: Vec<String> = Vec::new();
    if conflict.offers.len() > 1 {
        v.push(format!(
            "同一个广播域里有 {} 台服务器回了 OFFER：{}。客户端只认先到的那台，地址段、网关、DNS 都可能完全不同。",
            conflict.offers.len(),
            conflict
                .offers
                .iter()
                .map(|(server, ip)| format!("{server} 给 {ip}"))
                .collect::<Vec<_>>()
                .join("，")
        ));
    }
    for (server, ip) in &conflict.stray_acks {
        v.push(format!(
            "服务器 {server} 没被客户端选中，却也对同一个 xid 回了 ACK（它认为客户端要用 {ip}）：它没检查 REQUEST 里的 server identifier（option 54），属于配置错误或私接设备。"
        ));
    }
    for (server, _) in &conflict.stray_naks {
        v.push(format!(
            "服务器 {server} 对这次请求回了 NAK：它管理的网段里没有客户端要的地址，说明网内存在第二套地址规划。"
        ));
    }
    v.push(
        "常见来源：私接的路由器/无线 AP 自带 DHCP、虚拟机软件（VMware vmnet8、Hyper-V、VirtualBox）的 DHCP 服务、树莓派/NAS 上的 dnsmasq、旧 DHCP 服务器没下线、双机热备没做正规 HA。"
            .to_string(),
    );
    v
}

/// 多服务器抢答怎么处理：先止血，再定位，最后做正规方案。
fn conflict_fixes(conflict: &ServerConflict) -> Vec<String> {
    let mut v: Vec<String> = Vec::new();
    if !conflict.stray_naks.is_empty() {
        v.push("先处理会回 NAK 的那台：它会让客户端放掉刚拿到的地址，是最直接的破网原因。".to_string());
    }
    v.push(
        "按 server identifier 的 IP 逐台定位：在交换机 MAC 地址表里找端口，或看客户端 arp 表，关掉多余的 DHCP 服务。"
            .into(),
    );
    v.push(
        "在接入交换机上开 DHCP Snooping，只把上联到正式 DHCP 服务器（或中继）的端口设为信任口，其余端口丢弃服务器方向的 DHCP。"
            .into(),
    );
    v.push(
        "虚拟机宿主机：VMware「虚拟网络编辑器」里关掉 vmnet 的 DHCP，或让虚拟机网卡桥接到物理网并由物理网 DHCP 统一分配。"
            .into(),
    );
    v.push(
        "确实需要两台时走正规方案：地址池不重叠（split scope）或做 DHCP 故障转移/HA，并保证两台下发的网关/DNS 完全一致。"
            .into(),
    );
    v.push(
        "复测时只看一台服务器就能确认：抓 udp 67，同一个 xid 应该只有一台服务器应答。"
            .into(),
    );
    v
}

fn offer_causes(attempt: &[DhcpPacket], discover: &[&DhcpPacket]) -> Vec<String> {
    let mut v = vec![
        "服务器没收到请求，或收到了但没有能分的地址（地址池耗尽 / 作用域网段不匹配 / 服务没启动）。".to_string(),
        "中间设备把 DHCP 拦了：防火墙或 ACL 过滤 UDP 67、交换机 DHCP Snooping 端口未设为信任、无线隔离。".to_string(),
    ];
    let p = discover.last().copied().or_else(|| attempt.first());
    if let Some(p) = p {
        if !p.giaddr.is_unspecified() {
            v.insert(
                0,
                format!(
                    "请求经过中继（giaddr = {}）。中继没拿到 OFFER 时，优先查中继到 DHCP 服务器的路由、ACL，以及服务器上有没有这个网段的地址池。",
                    p.giaddr
                ),
            );
        } else {
            v.push(
                "客户端和服务器不在同一个广播域，又没有配置 DHCP 中继（Relay），请求根本到不了服务器。".into(),
            );
        }
        if let Some(vlan) = p.vlan {
            v.push(format!("抓到的报文带 VLAN {vlan}，确认服务器/中继的地址池覆盖了这个 VLAN。"));
        }
    }
    v
}

fn offer_fixes(pkt: Option<&DhcpPacket>) -> Vec<String> {
    let mut v = vec![
        "在 DHCP 服务器上确认服务在跑、作用域已启用、地址池还有剩余地址。".into(),
        "在服务器侧抓包：`tcpdump -ni any udp port 67`，看是否收到该客户端的 DISCOVER。".into(),
        "同网段排查：交换机 VLAN、上联口、DHCP Snooping 信任端口；跨网段排查中继和路由。".into(),
        "临时关闭防火墙/ACL 里的 UDP 67 限制做对比验证（验证完记得恢复）。".into(),
    ];
    if let Some(p) = pkt {
        if !p.giaddr.is_unspecified() {
            v.insert(
                0,
                format!(
                    "确认中继（giaddr = {}）到 DHCP 服务器的路由可达，并且服务器上存在该网段的作用域。",
                    p.giaddr
                ),
            );
        }
    }
    v
}

fn request_causes(attempt: &[DhcpPacket], offer: &[&DhcpPacket]) -> Vec<String> {
    let mut v = vec![
        "客户端没有收到 OFFER：回程被拦截，或者服务器用了单播而客户端当时还没有 IP。".into(),
        "客户端同时收到多个 OFFER，选了别的服务器（对比 server identifier 就能看出来）。".into(),
        "客户端做地址冲突检测（ARP 探测）时发现这个 IP 已被占用，于是放弃。".into(),
        "客户端网卡/系统 DHCP 服务异常，或网卡上配置了静态 IP。".into(),
    ];
    if let Some(p) = offer.last() {
        if p.broadcast_flag() == false && p.dst_ip != Ipv4Addr::BROADCAST {
            v.push(format!(
                "OFFER 使用了单播（目的 {}），如果客户端还没配好 IP，单播可能收不到。",
                p.dst_ip
            ));
        }
    }
    if attempt.iter().any(|p| p.msg_type == MsgType::Offer) {
        let servers: BTreeSet<String> = attempt
            .iter()
            .filter(|p| p.msg_type == MsgType::Offer)
            .filter_map(|p| p.server_id())
            .map(|ip| ip.to_string())
            .collect();
        if servers.len() > 1 {
            v.push(format!(
                "这次事务里有 {} 台服务器给了 OFFER：{}。",
                servers.len(),
                servers.into_iter().collect::<Vec<_>>().join("，")
            ));
        }
    }
    v
}

fn ack_causes(attempt: &[DhcpPacket], request: &[&DhcpPacket]) -> Vec<String> {
    let mut v = vec![
        "服务器收到 REQUEST 但写租约失败（服务异常、数据库满、并发分配冲突）。".into(),
        "ACK 以单播回程，被路由/ACL/防火墙丢掉了（跨网段中继场景最常见）。".into(),
        "REQUEST 里的 server identifier 指向的不是当前 DHCP 服务器。".into(),
        "抓包点只看到了客户端方向，ACK 从另一条链路回去了。".into(),
    ];
    if let Some(p) = request.last() {
        if !p.giaddr.is_unspecified() {
            v.push(format!(
                "这次请求经过中继（giaddr = {}），重点检查中继回程。",
                p.giaddr
            ));
        }
    }
    if attempt.iter().any(|p| p.msg_type == MsgType::Offer) {
        v.push("服务器已经给过 OFFER，说明请求方向基本通，问题更可能在回程或服务器状态。".into());
    }
    v
}

fn done_note(step: Step, pkts: &[&DhcpPacket]) -> String {
    match step {
        Step::Discover => {
            if pkts.len() > 1 {
                format!("已发送 {} 次", pkts.len())
            } else {
                "已发送".to_string()
            }
        }
        Step::Offer => {
            // 多服务器抢答时把每台给的地址都列出来：只取最后一条会让人以为网里只有一台。
            let mut pairs: Vec<(Ipv4Addr, Ipv4Addr)> = Vec::new();
            for p in pkts.iter() {
                if let Some(server) = p.server_id() {
                    let entry = (server, p.yiaddr);
                    if !pairs.contains(&entry) {
                        pairs.push(entry);
                    }
                }
            }
            if pairs.len() > 1 {
                return pairs
                    .iter()
                    .map(|(server, ip)| format!("{server} 提供 {ip}"))
                    .collect::<Vec<_>>()
                    .join("；");
            }
            let p = pkts.last().unwrap();
            let server = p
                .server_id()
                .map(|ip| ip.to_string())
                .unwrap_or_else(|| "-".into());
            let ip = if p.yiaddr.is_unspecified() {
                "-".to_string()
            } else {
                p.yiaddr.to_string()
            };
            format!("{server} 提供 {ip}")
        }
        Step::Request => {
            let p = pkts.last().unwrap();
            let ip = p
                .requested_ip()
                .or(if p.ciaddr.is_unspecified() {
                    None
                } else {
                    Some(p.ciaddr)
                })
                .map(|ip| ip.to_string())
                .unwrap_or_else(|| "-".into());
            if !p.ciaddr.is_unspecified() {
                format!("续租 {ip}")
            } else {
                format!("请求 {ip}")
            }
        }
        Step::Ack => {
            let p = pkts.last().unwrap();
            match p.lease_time() {
                Some(l) => format!("租期 {}", human_duration(l as f64)),
                None => "已确认".to_string(),
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::demo;

    #[test]
    fn detects_stuck_offer() {
        let packets = demo::demo_packets(1_700_000_000.0);
        let flows = analyze_flows(&packets, &[], &[], 1_700_000_100.0);
        let stuck = flows
            .iter()
            .find(|f| f.mac_str() == "A4:5E:60:3F:88:02")
            .expect("demo flow");
        assert_eq!(stuck.diag.status, FlowStatus::Stuck);
        assert_eq!(stuck.diag.blocked_at, Some(Step::Offer));
        assert_eq!(stuck.diag.retries, 2);
        assert!(stuck.diag.title.contains("OFFER"));
        assert!(!stuck.diag.causes.is_empty());
    }

    #[test]
    fn healthy_flow_has_ack() {
        let packets = demo::demo_packets(1_700_000_000.0);
        let flows = analyze_flows(&packets, &[], &[], 1_700_000_100.0);
        let ok = flows
            .iter()
            .find(|f| f.mac_str() == "3C:52:82:1A:2B:01")
            .expect("demo flow");
        assert_eq!(ok.diag.status, FlowStatus::Ok);
        assert_eq!(ok.diag.lease_ip, Some(Ipv4Addr::new(192, 168, 1, 101)));
        assert_eq!(ok.diag.steps[3].state, StepState::Done);
    }

    #[test]
    fn nak_is_failure() {
        let packets = demo::demo_packets(1_700_000_000.0);
        let flows = analyze_flows(&packets, &[], &[], 1_700_000_100.0);
        let nak = flows
            .iter()
            .find(|f| f.mac_str() == "00:1A:2B:3C:4D:04")
            .expect("demo flow");
        assert_eq!(nak.diag.status, FlowStatus::Failed);
        assert_eq!(nak.diag.blocked_at, Some(Step::Ack));
        assert!(!nak.diag.extras.is_empty());
    }

    #[test]
    fn waiting_when_fresh() {
        let packets = demo::demo_packets(1_700_000_000.0);
        // 取“卡在 OFFER”那个客户端最后一条 DISCOVER 的时间，再往后 1 秒
        let last_discover = packets
            .iter()
            .filter(|p| p.client_mac_str() == "A4:5E:60:3F:88:02" && p.msg_type == MsgType::Discover)
            .map(|p| p.ts)
            .fold(f64::MIN, f64::max);
        let flows = analyze_flows(&packets, &[], &[], last_discover + 1.0);
        let waiting = flows
            .iter()
            .find(|f| f.mac_str() == "A4:5E:60:3F:88:02")
            .expect("demo flow");
        assert_eq!(waiting.diag.status, FlowStatus::Waiting);
    }

    /// 用真实编码器造一条报文，避免测试里手写 BOOTP 字节。
    #[allow(clippy::too_many_arguments)]
    fn pkt(
        ts: f64,
        xid: u32,
        client: [u8; 6],
        server: Ipv4Addr,
        yiaddr: Ipv4Addr,
        msg: MsgType,
        extra: Vec<(u8, Vec<u8>)>,
    ) -> DhcpPacket {
        use crate::dhcp::{build_dhcp, parse_dhcp, Origin};

        let from_client = msg.from_client();
        let raw = build_dhcp(
            if from_client { 1 } else { 2 },
            xid,
            0,
            0x8000,
            Ipv4Addr::UNSPECIFIED,
            yiaddr,
            Ipv4Addr::UNSPECIFIED,
            client,
            msg,
            &extra,
        );
        let server_mac = [0x00, 0x11, 0x22, 0x33, 0x44, 0x55];
        let (src_mac, dst_mac, src_ip, dst_ip, sport, dport) = if from_client {
            (client, [0xFF; 6], Ipv4Addr::UNSPECIFIED, Ipv4Addr::BROADCAST, 68, 67)
        } else {
            (server_mac, client, server, Ipv4Addr::BROADCAST, 67, 68)
        };
        parse_dhcp(
            &raw, ts, Origin::Demo, src_mac, dst_mac, src_ip, dst_ip, sport, dport, None,
        )
        .expect("测试报文应能解析")
    }

    /// 两台服务器抢答、第三台还回 NAK 时，结论必须是“分配成功 + 多服务器冲突”，
    /// 不能因为那条 NAK 就把整次分配判成失败。
    #[test]
    fn multi_server_conflict_is_flagged() {
        let mac = [0x00, 0x0C, 0x29, 0xA6, 0xA7, 0x62];
        let srv_a = Ipv4Addr::new(192, 168, 25, 22);
        let srv_b = Ipv4Addr::new(192, 168, 25, 204);
        let srv_c = Ipv4Addr::new(192, 168, 25, 254);
        let ip_a = Ipv4Addr::new(192, 168, 25, 9);
        let ip_b = Ipv4Addr::new(192, 168, 25, 49);
        let xid = 0x2BA6_A762;
        let t = 1_700_000_000.0;
        let lease = 86_400u32.to_be_bytes().to_vec();

        let packets = vec![
            pkt(t, xid, mac, srv_a, Ipv4Addr::UNSPECIFIED, MsgType::Discover, vec![]),
            pkt(
                t + 0.001,
                xid,
                mac,
                srv_a,
                ip_a,
                MsgType::Offer,
                vec![(54, srv_a.octets().to_vec()), (51, lease.clone())],
            ),
            pkt(
                t + 0.060,
                xid,
                mac,
                srv_b,
                ip_b,
                MsgType::Offer,
                vec![(54, srv_b.octets().to_vec()), (51, lease.clone())],
            ),
            pkt(
                t + 1.000,
                xid,
                mac,
                srv_a,
                Ipv4Addr::UNSPECIFIED,
                MsgType::Request,
                vec![
                    (54, srv_a.octets().to_vec()),
                    (50, ip_a.octets().to_vec()),
                ],
            ),
            pkt(
                t + 1.001,
                xid,
                mac,
                srv_a,
                ip_a,
                MsgType::Ack,
                vec![(54, srv_a.octets().to_vec()), (51, lease.clone())],
            ),
            // B 没被客户端选中，却也回了 ACK（没看 option 54）
            pkt(
                t + 1.002,
                xid,
                mac,
                srv_b,
                ip_b,
                MsgType::Ack,
                vec![(54, srv_b.octets().to_vec()), (51, lease)],
            ),
            // C 直接 NAK：它的网段里没有 192.168.25.9
            pkt(
                t + 1.005,
                xid,
                mac,
                srv_c,
                Ipv4Addr::UNSPECIFIED,
                MsgType::Nak,
                vec![
                    (54, srv_c.octets().to_vec()),
                    (56, b"requested address not available".to_vec()),
                ],
            ),
        ];

        let flows = analyze_flows(&packets, &[], &[], t + 60.0);
        let flow = flows.iter().find(|f| f.mac == mac).expect("flow");
        assert_eq!(flow.diag.status, FlowStatus::Conflict);
        assert_eq!(flow.diag.lease_ip, Some(ip_a));
        assert!(flow.diag.title.contains("同时应答"));
        assert_eq!(flow.diag.conflict.offers.len(), 2);
        assert_eq!(flow.diag.conflict.chosen, Some(srv_a));
        assert_eq!(flow.diag.conflict.stray_acks, vec![(srv_b, ip_b)]);
        assert_eq!(flow.diag.conflict.stray_naks.len(), 1);
        assert_eq!(flow.diag.conflict.servers().len(), 3);
        // 头部“服务器”必须是被选中的那台，不能是回 NAK 的 .254
        assert_eq!(flow.diag.server, Some(srv_a));
        // 流程图 OFFER 节点必须把两台服务器都写出来
        let note = &flow.diag.steps[1].note;
        assert!(note.contains("192.168.25.22 提供 192.168.25.9"), "{note}");
        assert!(note.contains("192.168.25.204 提供 192.168.25.49"), "{note}");
        assert!(flow
            .diag
            .causes
            .iter()
            .any(|c| c.contains("192.168.25.204")));
    }

    /// 只有一台服务器、NAK 就是唯一答复时，仍然判失败。
    #[test]
    fn lone_nak_stays_failure() {
        let mac = [0x00, 0x0C, 0x29, 0xA6, 0xA7, 0x63];
        let srv = Ipv4Addr::new(192, 168, 25, 254);
        let wanted = Ipv4Addr::new(192, 168, 25, 9);
        let xid = 0x1122_3344;
        let t = 1_700_000_000.0;
        let packets = vec![
            pkt(t, xid, mac, srv, Ipv4Addr::UNSPECIFIED, MsgType::Discover, vec![]),
            pkt(
                t + 0.001,
                xid,
                mac,
                srv,
                wanted,
                MsgType::Offer,
                vec![(54, srv.octets().to_vec())],
            ),
            pkt(
                t + 0.500,
                xid,
                mac,
                srv,
                Ipv4Addr::UNSPECIFIED,
                MsgType::Request,
                vec![(54, srv.octets().to_vec()), (50, wanted.octets().to_vec())],
            ),
            pkt(
                t + 0.501,
                xid,
                mac,
                srv,
                Ipv4Addr::UNSPECIFIED,
                MsgType::Nak,
                vec![(54, srv.octets().to_vec())],
            ),
        ];
        let flows = analyze_flows(&packets, &[], &[], t + 60.0);
        let flow = flows.iter().find(|f| f.mac == mac).expect("flow");
        assert_eq!(flow.diag.status, FlowStatus::Failed);
        assert!(!flow.diag.conflict.is_conflict());
    }
}
