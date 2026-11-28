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
}

impl FlowStatus {
    pub fn label(self) -> &'static str {
        match self {
            FlowStatus::Ok => "正常",
            FlowStatus::Waiting => "等待中",
            FlowStatus::Stuck => "卡住",
            FlowStatus::Failed => "失败",
        }
    }

    pub fn rank(self) -> u8 {
        match self {
            FlowStatus::Failed => 0,
            FlowStatus::Stuck => 1,
            FlowStatus::Waiting => 2,
            FlowStatus::Ok => 3,
        }
    }
}

#[derive(Clone, Debug)]
pub struct Diagnosis {
    pub status: FlowStatus,
    /// 卡在第几步（用于流程图上的红色标记）。
    pub blocked_at: Option<Step>,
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

/// 把一批报文按客户端归并成会话并做诊断。
pub fn analyze_flows(packets: &[DhcpPacket], now: f64) -> Vec<Flow> {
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
            Flow {
                mac,
                hostname,
                xid,
                packets: pkts,
                first_ts,
                last_ts,
                diag,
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

    let status: FlowStatus;
    let mut blocked_at: Option<Step> = None;
    let title;
    let subtitle;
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

    if let Some(nak_pkt) = nak.last() {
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
        let ack_pkt = ack.last().unwrap();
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
        .last()
        .map(|p| ip_of(p))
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
    let servers: BTreeSet<String> = offer
        .iter()
        .filter_map(|p| p.server_id())
        .map(|ip| ip.to_string())
        .collect();
    if servers.len() > 1 {
        evidence.push(format!(
            "收到 {} 台服务器的 OFFER：{}（多服务器容易互相抢答）",
            servers.len(),
            servers.into_iter().collect::<Vec<_>>().join("，")
        ));
    }
    if let Some(ack_pkt) = ack.last() {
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

    Diagnosis {
        status,
        blocked_at,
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
        let flows = analyze_flows(&packets, 1_700_000_100.0);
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
        let flows = analyze_flows(&packets, 1_700_000_100.0);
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
        let flows = analyze_flows(&packets, 1_700_000_100.0);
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
        let flows = analyze_flows(&packets, last_discover + 1.0);
        let waiting = flows
            .iter()
            .find(|f| f.mac_str() == "A4:5E:60:3F:88:02")
            .expect("demo flow");
        assert_eq!(waiting.diag.status, FlowStatus::Waiting);
    }
}
