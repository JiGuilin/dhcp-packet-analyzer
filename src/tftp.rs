//! TFTP（PXE 启动的第二阶段）报文解析。
//!
//! PXE 客户端先通过 DHCP 拿到 option 66/67，然后向 TFTP 服务器 69 端口发 RRQ，
//! 服务器用一个新的临时端口（TID）回 DATA，客户端再用 ACK 确认。
//! 这里只负责单个报文的解析，会话聚合放在 `analysis::tftp`。

use std::net::Ipv4Addr;

use crate::net::UdpDatagram;

/// TFTP 服务端固定端口。
pub const TFTP_PORT: u16 = 69;

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum TftpOp {
    Rrq,
    Wrq,
    Data,
    Ack,
    Error,
    Oack,
}

impl TftpOp {
    fn from_code(code: u16) -> Option<Self> {
        Some(match code {
            1 => Self::Rrq,
            2 => Self::Wrq,
            3 => Self::Data,
            4 => Self::Ack,
            5 => Self::Error,
            6 => Self::Oack,
            _ => return None,
        })
    }

    pub fn is_request(self) -> bool {
        matches!(self, Self::Rrq | Self::Wrq)
    }

    fn code(self) -> u16 {
        match self {
            Self::Rrq => 1,
            Self::Wrq => 2,
            Self::Data => 3,
            Self::Ack => 4,
            Self::Error => 5,
            Self::Oack => 6,
        }
    }
}

#[derive(Clone, Debug)]
pub struct TftpPacket {
    pub ts: f64,
    pub src_mac: [u8; 6],
    pub dst_mac: [u8; 6],
    pub vlan: Option<u16>,
    pub src_ip: Ipv4Addr,
    pub dst_ip: Ipv4Addr,
    pub src_port: u16,
    pub dst_port: u16,
    pub op: TftpOp,
    /// RRQ / WRQ 的文件名。
    pub filename: Option<String>,
    /// RRQ / WRQ 的传输模式，通常是 octet。
    pub mode: Option<String>,
    /// RRQ / WRQ / OACK 里的选项，例如 blksize=1468。
    pub options: Vec<(String, String)>,
    /// DATA / ACK 的块号。
    pub block: Option<u16>,
    /// DATA 块里的有效载荷长度。
    pub payload_len: usize,
    /// DATA 块的实际内容（导出 pcap 时用）。
    pub data: Vec<u8>,
    /// ERROR 报文的错误码和消息。
    pub error: Option<(u16, String)>,
}

impl TftpPacket {
    /// 按 TFTP 报文结构重新拼出 UDP 载荷。
    fn payload(&self) -> Vec<u8> {
        let mut out = Vec::new();
        out.extend_from_slice(&self.op.code().to_be_bytes());
        match self.op {
            TftpOp::Rrq | TftpOp::Wrq => {
                out.extend_from_slice(self.filename.as_deref().unwrap_or("").as_bytes());
                out.push(0);
                out.extend_from_slice(self.mode.as_deref().unwrap_or("octet").as_bytes());
                out.push(0);
                for (key, value) in &self.options {
                    out.extend_from_slice(key.as_bytes());
                    out.push(0);
                    out.extend_from_slice(value.as_bytes());
                    out.push(0);
                }
            }
            TftpOp::Data => {
                out.extend_from_slice(&self.block.unwrap_or(0).to_be_bytes());
                out.extend_from_slice(&self.data);
            }
            TftpOp::Ack => out.extend_from_slice(&self.block.unwrap_or(0).to_be_bytes()),
            TftpOp::Error => {
                let (code, message) = self
                    .error
                    .as_ref()
                    .map(|(code, message)| (*code, message.as_str()))
                    .unwrap_or((0, ""));
                out.extend_from_slice(&code.to_be_bytes());
                out.extend_from_slice(message.as_bytes());
                out.push(0);
            }
            TftpOp::Oack => {
                for (key, value) in &self.options {
                    out.extend_from_slice(key.as_bytes());
                    out.push(0);
                    out.extend_from_slice(value.as_bytes());
                    out.push(0);
                }
            }
        }
        out
    }

    /// 重新封装成以太网帧，用于导出 pcap。
    pub fn to_ethernet_frame(&self) -> Vec<u8> {
        let payload = self.payload();
        let udp_len = 8 + payload.len();
        let mut udp = vec![0u8; 8];
        udp[0..2].copy_from_slice(&self.src_port.to_be_bytes());
        udp[2..4].copy_from_slice(&self.dst_port.to_be_bytes());
        udp[4..6].copy_from_slice(&(udp_len as u16).to_be_bytes());
        udp.extend_from_slice(&payload);

        let total_len = 20 + udp.len();
        let mut ip = vec![0u8; 20];
        ip[0] = 0x45;
        ip[2..4].copy_from_slice(&(total_len as u16).to_be_bytes());
        ip[8] = 64;
        ip[9] = 17;
        ip[12..16].copy_from_slice(&self.src_ip.octets());
        ip[16..20].copy_from_slice(&self.dst_ip.octets());
        let checksum = crate::dhcp::ipv4_checksum(&ip);
        ip[10..12].copy_from_slice(&checksum.to_be_bytes());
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

/// 从一个 UDP 数据报里解析 TFTP 报文。
///
/// 走到这里的所有报文都可能是 TFTP（数据块会用临时端口），
/// 是否属于已知会话由 [`TftpFilter`] 判断。
pub fn parse_datagram(d: &UdpDatagram<'_>, ts: f64) -> Option<TftpPacket> {
    let payload = d.payload;
    if payload.len() < 4 {
        return None;
    }
    let op = TftpOp::from_code(u16::from_be_bytes([payload[0], payload[1]]))?;

    let mut packet = TftpPacket {
        ts,
        src_mac: d.src_mac,
        dst_mac: d.dst_mac,
        vlan: d.vlan,
        src_ip: d.src_ip,
        dst_ip: d.dst_ip,
        src_port: d.src_port,
        dst_port: d.dst_port,
        op,
        filename: None,
        mode: None,
        options: Vec::new(),
        block: None,
        payload_len: 0,
        data: Vec::new(),
        error: None,
    };

    match op {
        TftpOp::Rrq | TftpOp::Wrq => {
            // 只有发往 69 端口的才可能是请求（服务端不会发 RRQ/WRQ）。
            if d.dst_port != TFTP_PORT {
                return None;
            }
            let (filename, rest) = split_nul(&payload[2..])?;
            if filename.is_empty() {
                return None;
            }
            let (mode, rest) = split_nul(rest)?;
            packet.filename = Some(filename);
            packet.mode = Some(mode);
            packet.options = parse_options(rest);
        }
        TftpOp::Data => {
            packet.block = Some(u16::from_be_bytes([payload[2], payload[3]]));
            packet.payload_len = payload.len() - 4;
            packet.data = payload[4..].to_vec();
        }
        TftpOp::Ack => {
            if payload.len() != 4 {
                return None;
            }
            packet.block = Some(u16::from_be_bytes([payload[2], payload[3]]));
        }
        TftpOp::Error => {
            let code = u16::from_be_bytes([payload[2], payload[3]]);
            let message = String::from_utf8_lossy(&payload[4..])
                .trim_end_matches('\0')
                .to_string();
            packet.error = Some((code, message));
        }
        TftpOp::Oack => {
            packet.options = parse_options(&payload[2..]);
            if packet.options.is_empty() {
                return None;
            }
        }
    }

    Some(packet)
}

fn split_nul(data: &[u8]) -> Option<(String, &[u8])> {
    let pos = data.iter().position(|&b| b == 0)?;
    Some((
        String::from_utf8_lossy(&data[..pos]).to_string(),
        &data[pos + 1..],
    ))
}

fn parse_options(mut data: &[u8]) -> Vec<(String, String)> {
    let mut options = Vec::new();
    while !data.is_empty() {
        let Some((key, rest)) = split_nul(data) else {
            break;
        };
        if key.is_empty() {
            break;
        }
        let Some((value, rest)) = split_nul(rest) else {
            break;
        };
        options.push((key, value));
        data = rest;
    }
    options
}

/// TFTP 错误码说明。
pub fn error_text(code: u16) -> &'static str {
    match code {
        0 => "未定义错误",
        1 => "文件不存在",
        2 => "访问违规（权限不足）",
        3 => "磁盘空间不足",
        4 => "非法 TFTP 操作",
        5 => "未知传输 ID（TID）",
        6 => "文件已存在",
        7 => "无此用户",
        8 => "选项协商失败",
        _ => "未知错误码",
    }
}

/// 只放行属于已知 TFTP 会话的报文。
///
/// RRQ/WRQ 发往 69 端口时登记会话；服务端第一次回包时会学到它真正的
/// 临时端口（TID），之后的 DATA/ACK 都按这条四元组过滤，
/// 这样可以避免把普通 UDP 流量误判成 TFTP。
#[derive(Default)]
pub struct TftpFilter {
    sessions: Vec<PendingSession>,
}

struct PendingSession {
    client_ip: Ipv4Addr,
    client_port: u16,
    server_ip: Ipv4Addr,
    server_port: Option<u16>,
    last_ts: f64,
}

impl TftpFilter {
    pub fn accept(&mut self, packet: &TftpPacket) -> bool {
        if packet.op.is_request() {
            if packet.dst_port != TFTP_PORT {
                return false;
            }
            self.sessions.retain(|s| packet.ts - s.last_ts < 300.0);
            self.sessions.push(PendingSession {
                client_ip: packet.src_ip,
                client_port: packet.src_port,
                server_ip: packet.dst_ip,
                server_port: None,
                last_ts: packet.ts,
            });
            return true;
        }

        self.sessions.retain(|s| packet.ts - s.last_ts < 300.0);

        for session in &mut self.sessions {
            // 客户端 → 服务端
            if session.client_ip == packet.src_ip
                && session.client_port == packet.src_port
                && session.server_ip == packet.dst_ip
            {
                if session.server_port.is_none() {
                    session.server_port = Some(packet.dst_port);
                }
                if session.server_port == Some(packet.dst_port) {
                    session.last_ts = packet.ts;
                    return true;
                }
            }
            // 服务端 → 客户端
            if session.client_ip == packet.dst_ip
                && session.client_port == packet.dst_port
                && session.server_ip == packet.src_ip
            {
                if session.server_port.is_none() {
                    session.server_port = Some(packet.src_port);
                }
                if session.server_port == Some(packet.src_port) {
                    session.last_ts = packet.ts;
                    return true;
                }
            }
        }

        false
    }
}
