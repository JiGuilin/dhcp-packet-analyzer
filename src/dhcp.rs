//! DHCP / BOOTP 报文模型与解析。
//!
//! 只关心 DHCP（UDP 67/68），把以太网帧解析成结构化数据，
//! 后续的诊断和界面都基于这里的 `DhcpPacket`。

use std::fmt;
use std::net::Ipv4Addr;

pub const MAGIC_COOKIE: [u8; 4] = [99, 130, 83, 99];
pub const DHCP_SERVER_PORT: u16 = 67;
pub const DHCP_CLIENT_PORT: u16 = 68;

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Origin {
    Live,
    File,
    Demo,
}

impl Origin {
    pub fn label(self) -> &'static str {
        match self {
            Origin::Live => "实时抓包",
            Origin::File => "pcap 文件",
            Origin::Demo => "演示数据",
        }
    }
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum MsgType {
    Discover,
    Offer,
    Request,
    Decline,
    Ack,
    Nak,
    Release,
    Inform,
}

impl MsgType {
    pub fn from_code(code: u8) -> Option<Self> {
        Some(match code {
            1 => MsgType::Discover,
            2 => MsgType::Offer,
            3 => MsgType::Request,
            4 => MsgType::Decline,
            5 => MsgType::Ack,
            6 => MsgType::Nak,
            7 => MsgType::Release,
            8 => MsgType::Inform,
            _ => return None,
        })
    }

    pub fn code(self) -> u8 {
        match self {
            MsgType::Discover => 1,
            MsgType::Offer => 2,
            MsgType::Request => 3,
            MsgType::Decline => 4,
            MsgType::Ack => 5,
            MsgType::Nak => 6,
            MsgType::Release => 7,
            MsgType::Inform => 8,
        }
    }

    /// 程序里统一使用的英文名（与 RFC 一致，抓包软件里看到的也是它）。
    pub fn name(self) -> &'static str {
        match self {
            MsgType::Discover => "DISCOVER",
            MsgType::Offer => "OFFER",
            MsgType::Request => "REQUEST",
            MsgType::Decline => "DECLINE",
            MsgType::Ack => "ACK",
            MsgType::Nak => "NAK",
            MsgType::Release => "RELEASE",
            MsgType::Inform => "INFORM",
        }
    }

    pub fn cn(self) -> &'static str {
        match self {
            MsgType::Discover => "发现",
            MsgType::Offer => "提供",
            MsgType::Request => "请求",
            MsgType::Decline => "拒绝",
            MsgType::Ack => "确认",
            MsgType::Nak => "拒绝确认",
            MsgType::Release => "释放",
            MsgType::Inform => "查询配置",
        }
    }

    /// 客户端发出（true）还是服务器发出（false）。
    pub fn from_client(self) -> bool {
        matches!(
            self,
            MsgType::Discover | MsgType::Request | MsgType::Decline | MsgType::Release | MsgType::Inform
        )
    }
}

#[derive(Clone, Debug)]
pub struct DhcpOption {
    pub code: u8,
    pub data: Vec<u8>,
}

#[derive(Clone, Debug)]
pub struct DhcpPacket {
    pub ts: f64,
    pub origin: Origin,
    pub src_mac: [u8; 6],
    pub dst_mac: [u8; 6],
    pub src_ip: Ipv4Addr,
    pub dst_ip: Ipv4Addr,
    pub src_port: u16,
    pub dst_port: u16,
    pub vlan: Option<u16>,
    pub op: u8,
    pub htype: u8,
    pub hlen: u8,
    pub hops: u8,
    pub xid: u32,
    pub secs: u16,
    pub flags: u16,
    pub ciaddr: Ipv4Addr,
    pub yiaddr: Ipv4Addr,
    pub siaddr: Ipv4Addr,
    pub giaddr: Ipv4Addr,
    pub chaddr: [u8; 6],
    pub msg_type: MsgType,
    pub options: Vec<DhcpOption>,
    pub raw: Vec<u8>,
}

impl DhcpPacket {
    pub fn option(&self, code: u8) -> Option<&[u8]> {
        self.options
            .iter()
            .find(|o| o.code == code)
            .map(|o| o.data.as_slice())
    }

    pub fn option_str(&self, code: u8) -> Option<String> {
        self.option(code).map(|d| option_value(code, d))
    }

    pub fn hostname(&self) -> Option<String> {
        self.option(12)
            .map(|d| String::from_utf8_lossy(d).trim_matches('\0').trim().to_string())
            .filter(|s| !s.is_empty())
    }

    pub fn vendor_class(&self) -> Option<String> {
        self.option(60)
            .map(|d| String::from_utf8_lossy(d).trim_matches('\0').trim().to_string())
            .filter(|s| !s.is_empty())
    }

    pub fn server_id(&self) -> Option<Ipv4Addr> {
        self.option(54).and_then(|d| {
            (d.len() >= 4).then(|| Ipv4Addr::new(d[0], d[1], d[2], d[3]))
        })
    }

    pub fn requested_ip(&self) -> Option<Ipv4Addr> {
        self.option(50).and_then(|d| {
            (d.len() >= 4).then(|| Ipv4Addr::new(d[0], d[1], d[2], d[3]))
        })
    }

    pub fn lease_time(&self) -> Option<u32> {
        self.option(51)
            .and_then(|d| (d.len() >= 4).then(|| u32::from_be_bytes([d[0], d[1], d[2], d[3]])))
    }

    pub fn broadcast_flag(&self) -> bool {
        self.flags & 0x8000 != 0
    }

    /// 真正属于哪个客户端（服务器回的 OFFER/ACK 里 chaddr 也带客户端 MAC）。
    pub fn client_mac(&self) -> [u8; 6] {
        if self.chaddr != [0u8; 6] {
            self.chaddr
        } else if self.op == 1 {
            self.src_mac
        } else {
            self.dst_mac
        }
    }

    pub fn direction_cn(&self) -> &'static str {
        if self.op == 1 {
            "客户端 → 服务器"
        } else {
            "服务器 → 客户端"
        }
    }

    pub fn summary(&self) -> String {
        match self.msg_type {
            MsgType::Offer | MsgType::Ack => format!(
                "{} · 分配 {} · 服务器 {}",
                self.msg_type.name(),
                self.yiaddr,
                self.server_id().map(|ip| ip.to_string()).unwrap_or_else(|| "-".into())
            ),
            MsgType::Nak => format!(
                "NAK · 服务器 {}",
                self.server_id().map(|ip| ip.to_string()).unwrap_or_else(|| "-".into())
            ),
            _ => {
                let req = self
                    .requested_ip()
                    .map(|ip| format!(" · 请求 {ip}"))
                    .unwrap_or_default();
                format!("{}{}", self.msg_type.name(), req)
            }
        }
    }

}

impl fmt::Display for DhcpPacket {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "{} {} {} -> {}",
            self.msg_type.name(),
            self.client_mac_str(),
            self.src_ip,
            self.dst_ip
        )
    }
}

pub fn mac_str(mac: &[u8; 6]) -> String {
    mac.iter()
        .map(|b| format!("{b:02X}"))
        .collect::<Vec<_>>()
        .join(":")
}

impl DhcpPacket {
    pub fn client_mac_str(&self) -> String {
        mac_str(&self.client_mac())
    }
}

/// 从完整以太网帧解析 DHCP（兼容 802.1Q VLAN）。
pub fn parse_ethernet(data: &[u8], ts: f64, origin: Origin) -> Option<DhcpPacket> {
    if data.len() < 14 {
        return None;
    }
    let dst_mac: [u8; 6] = data[0..6].try_into().ok()?;
    let src_mac: [u8; 6] = data[6..12].try_into().ok()?;
    let mut ethertype = u16::from_be_bytes([data[12], data[13]]);
    let mut offset = 14usize;
    let mut vlan = None;
    while ethertype == 0x8100 || ethertype == 0x88A8 {
        if data.len() < offset + 4 {
            return None;
        }
        vlan = Some(u16::from_be_bytes([data[offset], data[offset + 1]]) & 0x0FFF);
        ethertype = u16::from_be_bytes([data[offset + 2], data[offset + 3]]);
        offset += 4;
    }
    match ethertype {
        0x0800 => parse_ipv4(
            &data[offset..],
            ts,
            origin,
            src_mac,
            dst_mac,
            vlan,
        ),
        _ => None,
    }
}

/// 不带以太网头的原始 IP（pcap linktype = 101）。
pub fn parse_raw_ipv4(data: &[u8], ts: f64, origin: Origin) -> Option<DhcpPacket> {
    parse_ipv4(data, ts, origin, [0; 6], [0; 6], None)
}

fn parse_ipv4(
    ip: &[u8],
    ts: f64,
    origin: Origin,
    src_mac: [u8; 6],
    dst_mac: [u8; 6],
    vlan: Option<u16>,
) -> Option<DhcpPacket> {
    if ip.len() < 20 || ip[0] >> 4 != 4 {
        return None;
    }
    let ihl = ((ip[0] & 0x0F) as usize) * 4;
    if ihl < 20 || ip.len() < ihl + 8 || ip[9] != 17 {
        return None;
    }
    let total_len = u16::from_be_bytes([ip[2], ip[3]]) as usize;
    let avail = ip.len().min(total_len.max(ihl + 8));
    let src_ip = Ipv4Addr::new(ip[12], ip[13], ip[14], ip[15]);
    let dst_ip = Ipv4Addr::new(ip[16], ip[17], ip[18], ip[19]);
    let udp = &ip[ihl..avail];
    if udp.len() < 8 {
        return None;
    }
    let src_port = u16::from_be_bytes([udp[0], udp[1]]);
    let dst_port = u16::from_be_bytes([udp[2], udp[3]]);
    if src_port != DHCP_SERVER_PORT
        && src_port != DHCP_CLIENT_PORT
        && dst_port != DHCP_SERVER_PORT
        && dst_port != DHCP_CLIENT_PORT
    {
        return None;
    }
    let udp_len = u16::from_be_bytes([udp[4], udp[5]]) as usize;
    let end = udp_len.clamp(8, udp.len());
    let payload = &udp[8..end];
    parse_dhcp(
        payload, ts, origin, src_mac, dst_mac, src_ip, dst_ip, src_port, dst_port, vlan,
    )
}

#[allow(clippy::too_many_arguments)]
pub fn parse_dhcp(
    payload: &[u8],
    ts: f64,
    origin: Origin,
    src_mac: [u8; 6],
    dst_mac: [u8; 6],
    src_ip: Ipv4Addr,
    dst_ip: Ipv4Addr,
    src_port: u16,
    dst_port: u16,
    vlan: Option<u16>,
) -> Option<DhcpPacket> {
    if payload.len() < 240 {
        return None;
    }
    let op = payload[0];
    if op != 1 && op != 2 {
        return None;
    }
    let htype = payload[1];
    let hlen = payload[2];
    let hops = payload[3];
    let xid = u32::from_be_bytes([payload[4], payload[5], payload[6], payload[7]]);
    let secs = u16::from_be_bytes([payload[8], payload[9]]);
    let flags = u16::from_be_bytes([payload[10], payload[11]]);
    let ciaddr = Ipv4Addr::new(payload[12], payload[13], payload[14], payload[15]);
    let yiaddr = Ipv4Addr::new(payload[16], payload[17], payload[18], payload[19]);
    let siaddr = Ipv4Addr::new(payload[20], payload[21], payload[22], payload[23]);
    let giaddr = Ipv4Addr::new(payload[24], payload[25], payload[26], payload[27]);
    let chaddr: [u8; 6] = payload[28..34].try_into().ok()?;
    if payload[236..240] != MAGIC_COOKIE {
        return None;
    }

    let mut options = Vec::new();
    let mut i = 240;
    while i < payload.len() {
        let code = payload[i];
        i += 1;
        if code == 0 {
            continue; // pad
        }
        if code == 255 {
            break;
        }
        if i >= payload.len() {
            break;
        }
        let len = payload[i] as usize;
        i += 1;
        if i + len > payload.len() {
            break;
        }
        options.push(DhcpOption {
            code,
            data: payload[i..i + len].to_vec(),
        });
        i += len;
    }

    let msg_type = options
        .iter()
        .find(|o| o.code == 53)
        .and_then(|o| o.data.first().copied())
        .and_then(MsgType::from_code)?;

    Some(DhcpPacket {
        ts,
        origin,
        src_mac,
        dst_mac,
        src_ip,
        dst_ip,
        src_port,
        dst_port,
        vlan,
        op,
        htype,
        hlen,
        hops,
        xid,
        secs,
        flags,
        ciaddr,
        yiaddr,
        siaddr,
        giaddr,
        chaddr,
        msg_type,
        options,
        raw: payload.to_vec(),
    })
}

/// Linux cooked capture（pcap linktype 113 / 276），tcpdump 在 `-i any` 时会用它。
pub fn parse_linux_sll(data: &[u8], ts: f64, origin: Origin) -> Option<DhcpPacket> {
    if data.len() < 16 {
        return None;
    }
    let protocol = u16::from_be_bytes([data[14], data[15]]);
    if protocol != 0x0800 {
        return None;
    }
    // SLL 里源 MAC 在 6..12（地址长度可能为 0，不关键）
    let src_mac: [u8; 6] = data[6..12].try_into().ok()?;
    parse_ipv4(&data[16..], ts, origin, src_mac, [0; 6], None)
}

pub fn option_name(code: u8) -> &'static str {
    match code {
        1 => "子网掩码",
        3 => "默认网关",
        6 => "DNS 服务器",
        12 => "主机名",
        15 => "域名",
        26 => "接口 MTU",
        28 => "广播地址",
        42 => "NTP 服务器",
        43 => "厂商私有选项",
        50 => "请求的 IP",
        51 => "租期（秒）",
        52 => "选项重载",
        53 => "消息类型",
        54 => "服务器标识",
        55 => "参数请求列表",
        56 => "错误信息",
        57 => "最大报文长度",
        58 => "T1 续租时间",
        59 => "T2 重绑定时间",
        60 => "厂商类别",
        61 => "客户端标识",
        66 => "TFTP 服务器名",
        67 => "启动文件名",
        81 => "客户端 FQDN",
        82 => "中继代理信息",
        119 => "域名搜索列表",
        121 => "无类别路由",
        150 => "TFTP 服务器地址",
        252 => "WPAD",
        255 => "结束",
        _ => "未知选项",
    }
}

pub fn option_value(code: u8, data: &[u8]) -> String {
    match code {
        1 | 28 => ipv4_list(data),
        3 | 6 | 42 | 150 => ipv4_list(data),
        12 | 15 | 56 | 60 | 66 | 67 | 81 => {
            String::from_utf8_lossy(data).trim_matches('\0').trim().to_string()
        }
        50 | 54 => ipv4_list(data),
        51 | 58 | 59 => {
            if data.len() >= 4 {
                let secs = u32::from_be_bytes([data[0], data[1], data[2], data[3]]);
                format!("{secs}（{}）", human_duration(secs as f64))
            } else {
                hex(data)
            }
        }
        52 => data.first().map(|v| v.to_string()).unwrap_or_default(),
        53 => data
            .first()
            .and_then(|c| MsgType::from_code(*c))
            .map(|m| format!("{}（{}）", m.name(), m.cn()))
            .unwrap_or_else(|| hex(data)),
        55 => {
            if data.is_empty() {
                String::new()
            } else {
                data.iter()
                    .map(|c| format!("{} {}", c, option_name(*c)))
                    .collect::<Vec<_>>()
                    .join(", ")
            }
        }
        61 => {
            if data.len() == 7 && data[0] == 1 {
                format!("01 + MAC {}", mac_str(&[data[1], data[2], data[3], data[4], data[5], data[6]]))
            } else {
                format!("{}（{}）", hex(data), hex(data))
            }
        }
        82 => relay_agent_info(data),
        _ => hex(data),
    }
}

fn relay_agent_info(data: &[u8]) -> String {
    let mut parts = Vec::new();
    let mut i = 0;
    while i + 2 <= data.len() {
        let code = data[i];
        let len = data[i + 1] as usize;
        i += 2;
        if i + len > data.len() {
            break;
        }
        let name = match code {
            1 => "Circuit-ID",
            2 => "Remote-ID",
            4 => "DOCSIS 设备名",
            5 => "链路选择",
            _ => "子选项",
        };
        let value = String::from_utf8_lossy(&data[i..i + len]).to_string();
        parts.push(format!("{name}={value}"));
        i += len;
    }
    if parts.is_empty() {
        hex(data)
    } else {
        parts.join("；")
    }
}

fn ipv4_list(data: &[u8]) -> String {
    data.chunks_exact(4)
        .map(|c| Ipv4Addr::new(c[0], c[1], c[2], c[3]).to_string())
        .collect::<Vec<_>>()
        .join(", ")
}

pub fn hex(data: &[u8]) -> String {
    data.iter()
        .map(|b| format!("{b:02x}"))
        .collect::<Vec<_>>()
        .join(" ")
}

pub fn human_duration(secs: f64) -> String {
    if secs < 1.0 {
        return format!("{:.0} 毫秒", secs * 1000.0);
    }
    if secs < 60.0 {
        return format!("{secs:.1} 秒");
    }
    let m = (secs / 60.0).floor();
    let s = secs - m * 60.0;
    if m < 60.0 {
        format!("{m:.0} 分 {s:.0} 秒")
    } else {
        let h = (m / 60.0).floor();
        format!("{h:.0} 小时 {:.0} 分", m - h * 60.0)
    }
}

pub fn format_clock(ts: f64) -> String {
    use chrono::{Local, TimeZone};
    let secs = ts.trunc() as i64;
    let nanos = ((ts.fract()) * 1e9) as u32;
    match Local.timestamp_opt(secs, nanos) {
        chrono::LocalResult::Single(dt) => dt.format("%H:%M:%S%.3f").to_string(),
        _ => format!("{ts:.3}"),
    }
}

/// 生成一段标准 DHCP 报文（演示与测试共用）。
pub fn build_dhcp(
    op: u8,
    xid: u32,
    secs: u16,
    flags: u16,
    ciaddr: Ipv4Addr,
    yiaddr: Ipv4Addr,
    giaddr: Ipv4Addr,
    chaddr: [u8; 6],
    msg: MsgType,
    extra: &[(u8, Vec<u8>)],
) -> Vec<u8> {
    let mut p = vec![0u8; 240];
    p[0] = op;
    p[1] = 1; // Ethernet
    p[2] = 6; // MAC 长度
    p[3] = if giaddr.is_unspecified() { 0 } else { 1 };
    p[4..8].copy_from_slice(&xid.to_be_bytes());
    p[8..10].copy_from_slice(&secs.to_be_bytes());
    p[10..12].copy_from_slice(&flags.to_be_bytes());
    p[12..16].copy_from_slice(&ciaddr.octets());
    p[16..20].copy_from_slice(&yiaddr.octets());
    p[24..28].copy_from_slice(&giaddr.octets());
    p[28..34].copy_from_slice(&chaddr);
    p[236..240].copy_from_slice(&MAGIC_COOKIE);
    p.push(53);
    p.push(1);
    p.push(msg.code());
    for (code, data) in extra {
        p.push(*code);
        p.push(data.len() as u8);
        p.extend_from_slice(data);
    }
    p.push(255);
    while p.len() < 300 {
        p.push(0);
    }
    p
}

impl DhcpPacket {
    /// 把解析后的报文重新封装成以太网帧（用于生成演示 pcap）。
    pub fn to_ethernet_frame(&self) -> Vec<u8> {
        let payload = &self.raw;
        let udp_len = 8 + payload.len();
        let mut udp = vec![0u8; 8];
        udp[0..2].copy_from_slice(&self.src_port.to_be_bytes());
        udp[2..4].copy_from_slice(&self.dst_port.to_be_bytes());
        udp[4..6].copy_from_slice(&(udp_len as u16).to_be_bytes());
        udp.extend_from_slice(payload);

        let total_len = 20 + udp.len();
        let mut ip = vec![0u8; 20];
        ip[0] = 0x45;
        ip[2..4].copy_from_slice(&(total_len as u16).to_be_bytes());
        ip[8] = 64;
        ip[9] = 17;
        ip[12..16].copy_from_slice(&self.src_ip.octets());
        ip[16..20].copy_from_slice(&self.dst_ip.octets());
        let cksum = ipv4_checksum(&ip);
        ip[10..12].copy_from_slice(&cksum.to_be_bytes());
        ip.extend_from_slice(&udp);

        let mut frame = Vec::with_capacity(14 + ip.len());
        frame.extend_from_slice(&self.dst_mac);
        frame.extend_from_slice(&self.src_mac);
        if let Some(vlan) = self.vlan {
            frame.extend_from_slice(&[0x81, 0x00]);
            frame.extend_from_slice(&(vlan & 0x0FFF).to_be_bytes());
        }
        frame.extend_from_slice(&0x0800u16.to_be_bytes());
        frame.extend_from_slice(&ip);
        frame
    }
}

fn ipv4_checksum(header: &[u8]) -> u16 {
    let mut sum: u32 = 0;
    let mut i = 0;
    while i + 1 < header.len() {
        sum += u16::from_be_bytes([header[i], header[i + 1]]) as u32;
        i += 2;
    }
    if i < header.len() {
        sum += (header[i] as u32) << 8;
    }
    while sum >> 16 != 0 {
        sum = (sum & 0xFFFF) + (sum >> 16);
    }
    !(sum as u16)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn builds_and_parses_discover() {
        let raw = build_dhcp(
            1,
            0x1234_5678,
            0,
            0x8000,
            Ipv4Addr::UNSPECIFIED,
            Ipv4Addr::UNSPECIFIED,
            Ipv4Addr::UNSPECIFIED,
            [0xAA, 0xBB, 0xCC, 0xDD, 0xEE, 0xFF],
            MsgType::Discover,
            &[(12, b"test-pc".to_vec()), (55, vec![1, 3, 6])],
        );
        let pkt = parse_dhcp(
            &raw,
            1.0,
            Origin::Demo,
            [0; 6],
            [0xFF; 6],
            Ipv4Addr::UNSPECIFIED,
            Ipv4Addr::BROADCAST,
            68,
            67,
            None,
        )
        .expect("parse ok");
        assert_eq!(pkt.msg_type, MsgType::Discover);
        assert_eq!(pkt.xid, 0x1234_5678);
        assert_eq!(pkt.hostname().as_deref(), Some("test-pc"));
        assert!(pkt.broadcast_flag());
        assert_eq!(pkt.client_mac_str(), "AA:BB:CC:DD:EE:FF");
    }

    #[test]
    fn parses_vlan_ethernet_frame() {
        let raw = build_dhcp(
            2,
            42,
            0,
            0,
            Ipv4Addr::UNSPECIFIED,
            Ipv4Addr::new(192, 168, 1, 23),
            Ipv4Addr::UNSPECIFIED,
            [0xAA, 0xBB, 0xCC, 0xDD, 0xEE, 0xFF],
            MsgType::Offer,
            &[(54, vec![192, 168, 1, 1])],
        );
        let mut udp = vec![0u8; 8];
        udp[0..2].copy_from_slice(&67u16.to_be_bytes());
        udp[2..4].copy_from_slice(&68u16.to_be_bytes());
        udp[4..6].copy_from_slice(&((raw.len() + 8) as u16).to_be_bytes());
        udp.extend_from_slice(&raw);
        let mut ip = vec![0u8; 20];
        ip[0] = 0x45;
        ip[2..4].copy_from_slice(&((udp.len() + 20) as u16).to_be_bytes());
        ip[8] = 64;
        ip[9] = 17;
        ip[12..16].copy_from_slice(&[192, 168, 1, 1]);
        ip[16..20].copy_from_slice(&[192, 168, 1, 23]);
        ip.extend_from_slice(&udp);

        let mut frame = vec![0u8; 12];
        frame[0..6].copy_from_slice(&[0xAA; 6]);
        frame.extend_from_slice(&[0x81, 0x00, 0x00, 0x64, 0x08, 0x00]);
        frame.extend_from_slice(&ip);

        let pkt = parse_ethernet(&frame, 2.0, Origin::File).expect("vlan frame");
        assert_eq!(pkt.vlan, Some(100));
        assert_eq!(pkt.msg_type, MsgType::Offer);
        assert_eq!(pkt.yiaddr, Ipv4Addr::new(192, 168, 1, 23));
        assert_eq!(pkt.server_id(), Some(Ipv4Addr::new(192, 168, 1, 1)));
    }
}
