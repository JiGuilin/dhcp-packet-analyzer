//! 链路层 → IPv4 / UDP 的通用解析。
//!
//! DHCP、TFTP、HTTP 都要从以太网帧里取出传输层载荷，这里统一实现一次，
//! 避免几套重复的 Ethernet / VLAN / IPv4 解析代码。

use std::net::Ipv4Addr;

const ETH_IPV4: u16 = 0x0800;
const ETH_VLAN: u16 = 0x8100;
const ETH_QINQ: u16 = 0x88A8;

pub const IPPROTO_TCP: u8 = 6;
pub const IPPROTO_UDP: u8 = 17;

/// 一个 IPv4 报文（还没解析传输层）。
pub struct IpPacket<'a> {
    pub src_mac: [u8; 6],
    pub dst_mac: [u8; 6],
    pub vlan: Option<u16>,
    pub src_ip: Ipv4Addr,
    pub dst_ip: Ipv4Addr,
    pub protocol: u8,
    pub payload: &'a [u8],
}

/// 从帧里解析出的一个 UDP 数据报。
pub struct UdpDatagram<'a> {
    pub src_mac: [u8; 6],
    pub dst_mac: [u8; 6],
    pub vlan: Option<u16>,
    pub src_ip: Ipv4Addr,
    pub dst_ip: Ipv4Addr,
    pub src_port: u16,
    pub dst_port: u16,
    pub payload: &'a [u8],
}

impl<'a> IpPacket<'a> {
    pub fn udp(&self) -> Option<UdpDatagram<'a>> {
        if self.protocol != IPPROTO_UDP || self.payload.len() < 8 {
            return None;
        }
        let udp = self.payload;
        let udp_len = u16::from_be_bytes([udp[4], udp[5]]) as usize;
        let end = udp_len.clamp(8, udp.len());
        Some(UdpDatagram {
            src_mac: self.src_mac,
            dst_mac: self.dst_mac,
            vlan: self.vlan,
            src_ip: self.src_ip,
            dst_ip: self.dst_ip,
            src_port: u16::from_be_bytes([udp[0], udp[1]]),
            dst_port: u16::from_be_bytes([udp[2], udp[3]]),
            payload: &udp[8..end],
        })
    }
}

/// 带以太网头（含 802.1Q / QinQ 标签）的帧。
pub fn ip_from_ethernet(data: &[u8]) -> Option<IpPacket<'_>> {
    if data.len() < 14 {
        return None;
    }
    let dst_mac: [u8; 6] = data[0..6].try_into().ok()?;
    let src_mac: [u8; 6] = data[6..12].try_into().ok()?;
    let mut ethertype = u16::from_be_bytes([data[12], data[13]]);
    let mut offset = 14usize;
    let mut vlan = None;
    while ethertype == ETH_VLAN || ethertype == ETH_QINQ {
        if data.len() < offset + 4 {
            return None;
        }
        vlan = Some(u16::from_be_bytes([data[offset], data[offset + 1]]) & 0x0FFF);
        ethertype = u16::from_be_bytes([data[offset + 2], data[offset + 3]]);
        offset += 4;
    }
    if ethertype != ETH_IPV4 {
        return None;
    }
    ip_from_ipv4(&data[offset..], src_mac, dst_mac, vlan)
}

/// Linux cooked capture（pcap linktype 113 / 276），`tcpdump -i any` 会用它。
pub fn ip_from_linux_sll(data: &[u8]) -> Option<IpPacket<'_>> {
    if data.len() < 16 {
        return None;
    }
    let protocol = u16::from_be_bytes([data[14], data[15]]);
    if protocol != ETH_IPV4 {
        return None;
    }
    // SLL 的源 MAC 在 6..12，地址长度可能为 0，不影响后续解析。
    let src_mac: [u8; 6] = data[6..12].try_into().ok()?;
    ip_from_ipv4(&data[16..], src_mac, [0; 6], None)
}

/// 不带链路层头的原始 IPv4（pcap linktype = 101）。
pub fn ip_from_raw_ipv4(data: &[u8]) -> Option<IpPacket<'_>> {
    ip_from_ipv4(data, [0; 6], [0; 6], None)
}

fn ip_from_ipv4<'a>(
    ip: &'a [u8],
    src_mac: [u8; 6],
    dst_mac: [u8; 6],
    vlan: Option<u16>,
) -> Option<IpPacket<'a>> {
    if ip.len() < 20 || ip[0] >> 4 != 4 {
        return None;
    }
    let ihl = ((ip[0] & 0x0F) as usize) * 4;
    if ihl < 20 || ip.len() < ihl {
        return None;
    }
    let total_len = u16::from_be_bytes([ip[2], ip[3]]) as usize;
    let avail = ip.len().min(total_len.max(ihl));
    Some(IpPacket {
        src_mac,
        dst_mac,
        vlan,
        src_ip: Ipv4Addr::new(ip[12], ip[13], ip[14], ip[15]),
        dst_ip: Ipv4Addr::new(ip[16], ip[17], ip[18], ip[19]),
        protocol: ip[9],
        payload: &ip[ihl..avail],
    })
}

/// 带以太网头的 UDP 数据报。
pub fn from_ethernet(data: &[u8]) -> Option<UdpDatagram<'_>> {
    ip_from_ethernet(data)?.udp()
}

/// Linux cooked capture 的 UDP 数据报。
pub fn from_linux_sll(data: &[u8]) -> Option<UdpDatagram<'_>> {
    ip_from_linux_sll(data)?.udp()
}

/// 原始 IPv4 的 UDP 数据报。
pub fn from_raw_ipv4(data: &[u8]) -> Option<UdpDatagram<'_>> {
    ip_from_raw_ipv4(data)?.udp()
}
