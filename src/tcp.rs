//! 最小的 TCP 解析，用于分析 PXE 的 HTTP Boot 阶段。
//!
//! 不做流重组，只保留 TCP 头、载荷长度和每段的前 96 字节，
//! 足够识别 SYN / SYN-ACK / RST 以及 HTTP 请求行和状态行。

use std::net::Ipv4Addr;

use crate::net::{self, IpPacket};

pub const FLAG_FIN: u8 = 0x01;
pub const FLAG_SYN: u8 = 0x02;
pub const FLAG_RST: u8 = 0x04;
pub const FLAG_ACK: u8 = 0x10;

/// 只跟踪这些端口的 TCP 连接。
pub fn is_http_port(port: u16) -> bool {
    matches!(port, 80 | 443 | 8080)
}

#[derive(Clone, Debug)]
pub struct TcpPacket {
    pub ts: f64,
    pub src_mac: [u8; 6],
    pub src_ip: Ipv4Addr,
    pub dst_ip: Ipv4Addr,
    pub src_port: u16,
    pub dst_port: u16,
    pub flags: u8,
    pub payload_len: usize,
    /// 载荷开头最多 96 字节，用来识别 HTTP 请求行 / 状态行。
    pub head: Vec<u8>,
}

pub fn parse(data: &[u8], ts: f64) -> Option<TcpPacket> {
    let ip = net::ip_from_ethernet(data)
        .or_else(|| net::ip_from_linux_sll(data))
        .or_else(|| net::ip_from_raw_ipv4(data))?;
    from_ip(&ip, ts)
}

fn from_ip(ip: &IpPacket<'_>, ts: f64) -> Option<TcpPacket> {
    if ip.protocol != net::IPPROTO_TCP || ip.payload.len() < 20 {
        return None;
    }
    let tcp = ip.payload;
    let header_len = ((tcp[12] >> 4) as usize) * 4;
    if header_len < 20 || tcp.len() < header_len {
        return None;
    }
    let payload = &tcp[header_len..];
    Some(TcpPacket {
        ts,
        src_mac: ip.src_mac,
        src_ip: ip.src_ip,
        dst_ip: ip.dst_ip,
        src_port: u16::from_be_bytes([tcp[0], tcp[1]]),
        dst_port: u16::from_be_bytes([tcp[2], tcp[3]]),
        flags: tcp[13],
        payload_len: payload.len(),
        head: payload[..payload.len().min(96)].to_vec(),
    })
}
