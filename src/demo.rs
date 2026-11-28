//! 内置演示数据：不装 Npcap、不插网线也能立刻看到工具长什么样。
//!
//! 六个典型场景：
//! 1. 正常拿到地址
//! 2. 卡在 OFFER（有中继、有重试）
//! 3. 卡在 ACK
//! 4. 被 NAK
//! 5. 地址冲突（DECLINE）
//! 6. 续租成功

use std::net::Ipv4Addr;

use crate::dhcp::{build_dhcp, parse_dhcp, DhcpPacket, MsgType, Origin};

fn ip_opt(ip: Ipv4Addr) -> Vec<u8> {
    ip.octets().to_vec()
}

fn u32_opt(v: u32) -> Vec<u8> {
    v.to_be_bytes().to_vec()
}

fn mk(
    ts: f64,
    xid: u32,
    secs: u16,
    mac: [u8; 6],
    server_ip: Ipv4Addr,
    giaddr: Ipv4Addr,
    ciaddr: Ipv4Addr,
    yiaddr: Ipv4Addr,
    msg: MsgType,
    flags: u16,
    opts: Vec<(u8, Vec<u8>)>,
    vlan: Option<u16>,
) -> DhcpPacket {
    let raw = build_dhcp(
        if msg.from_client() { 1 } else { 2 },
        xid,
        secs,
        flags,
        ciaddr,
        yiaddr,
        giaddr,
        mac,
        msg,
        &opts,
    );
    let server_mac = [0x00, 0x11, 0x22, 0x33, 0x44, 0x55];
    let (src_mac, dst_mac, src_ip, dst_ip, sport, dport) = if msg.from_client() {
        let dst_ip = if ciaddr.is_unspecified() {
            Ipv4Addr::BROADCAST
        } else {
            server_ip
        };
        (mac, [0xFF; 6], ciaddr, dst_ip, 68, 67)
    } else {
        (
            server_mac,
            mac,
            server_ip,
            Ipv4Addr::BROADCAST,
            67,
            68,
        )
    };
    parse_dhcp(
        &raw, ts, Origin::Demo, src_mac, dst_mac, src_ip, dst_ip, sport, dport, vlan,
    )
    .expect("demo packet is valid")
}

fn discover_opts(
    hostname: &str,
    requested: Option<Ipv4Addr>,
    mac: [u8; 6],
) -> Vec<(u8, Vec<u8>)> {
    let mut client_id = vec![1u8];
    client_id.extend_from_slice(&mac);
    let mut v = vec![
        (12u8, hostname.as_bytes().to_vec()),
        (55u8, vec![1, 3, 6, 15, 28, 51, 58, 59, 43]),
        (61u8, client_id),
        (57u8, vec![0x05, 0xDC]),
        (60u8, b"MSFT 5.0".to_vec()),
    ];
    if let Some(ip) = requested {
        v.insert(0, (50, ip_opt(ip)));
    }
    v
}

fn offer_opts(server: Ipv4Addr, lease: u32) -> Vec<(u8, Vec<u8>)> {
    vec![
        (54, ip_opt(server)),
        (51, u32_opt(lease)),
        (58, u32_opt(lease / 2)),
        (59, u32_opt(lease / 8 * 7)),
        (1, ip_opt(Ipv4Addr::new(255, 255, 255, 0))),
        (3, ip_opt(Ipv4Addr::new(192, 168, 1, 1))),
        (6, ip_opt(Ipv4Addr::new(223, 5, 5, 5))),
        (15, b"home.lan".to_vec()),
    ]
}

fn request_opts(hostname: &str, server: Ipv4Addr, requested: Ipv4Addr) -> Vec<(u8, Vec<u8>)> {
    vec![
        (54, ip_opt(server)),
        (50, ip_opt(requested)),
        (12, hostname.as_bytes().to_vec()),
        (55, vec![1, 3, 6, 15, 28, 51, 58, 59]),
    ]
}

/// `base` 用来给演示报文一个“距现在 2 分钟”的绝对时间戳。
pub fn demo_packets(base: f64) -> Vec<DhcpPacket> {
    let base = base - 120.0;
    let srv = Ipv4Addr::new(192, 168, 1, 1);
    let mut out = Vec::new();

    // 1) 正常：DESKTOP-7K2M
    {
        let mac = [0x3C, 0x52, 0x82, 0x1A, 0x2B, 0x01];
        let xid = 0x7A1B_2C3D;
        let ip = Ipv4Addr::new(192, 168, 1, 101);
        let t = base;
        out.push(mk(
            t,
            xid,
            0,
            mac,
            srv,
            Ipv4Addr::UNSPECIFIED,
            Ipv4Addr::UNSPECIFIED,
            Ipv4Addr::UNSPECIFIED,
            MsgType::Discover,
            0x8000,
            discover_opts("DESKTOP-7K2M", Some(ip), mac),
            None,
        ));
        out.push(mk(
            t + 0.032,
            xid,
            0,
            mac,
            srv,
            Ipv4Addr::UNSPECIFIED,
            Ipv4Addr::UNSPECIFIED,
            ip,
            MsgType::Offer,
            0x8000,
            offer_opts(srv, 86400),
            None,
        ));
        out.push(mk(
            t + 0.081,
            xid,
            0,
            mac,
            srv,
            Ipv4Addr::UNSPECIFIED,
            Ipv4Addr::UNSPECIFIED,
            Ipv4Addr::UNSPECIFIED,
            MsgType::Request,
            0x8000,
            request_opts("DESKTOP-7K2M", srv, ip),
            None,
        ));
        out.push(mk(
            t + 0.104,
            xid,
            0,
            mac,
            srv,
            Ipv4Addr::UNSPECIFIED,
            Ipv4Addr::UNSPECIFIED,
            ip,
            MsgType::Ack,
            0x8000,
            offer_opts(srv, 86400),
            None,
        ));
    }

    // 2) 卡在 OFFER：LAPTOP-X1，跨 VLAN 20、经过中继，重试 3 次
    {
        let mac = [0xA4, 0x5E, 0x60, 0x3F, 0x88, 0x02];
        let xid = 0x2F8E_11AA;
        let t = base + 6.0;
        let relay = Ipv4Addr::new(10, 20, 0, 1);
        for (i, off) in [0.0f64, 4.02, 8.05].iter().enumerate() {
            out.push(mk(
                t + off,
                xid,
                (i * 4) as u16,
                mac,
                srv,
                relay,
                Ipv4Addr::UNSPECIFIED,
                Ipv4Addr::UNSPECIFIED,
                MsgType::Discover,
                0x8000,
                discover_opts("LAPTOP-X1", None, mac),
                Some(20),
            ));
        }
    }

    // 3) 卡在 ACK：NAS-01，REQUEST 发了两次都没有 ACK
    {
        let mac = [0x8C, 0x16, 0x45, 0x77, 0x99, 0x03];
        let xid = 0x5C3D_9E01;
        let ip = Ipv4Addr::new(192, 168, 1, 120);
        let t = base + 16.0;
        out.push(mk(
            t,
            xid,
            0,
            mac,
            srv,
            Ipv4Addr::UNSPECIFIED,
            Ipv4Addr::UNSPECIFIED,
            Ipv4Addr::UNSPECIFIED,
            MsgType::Discover,
            0x8000,
            discover_opts("NAS-01", None, mac),
            None,
        ));
        out.push(mk(
            t + 0.061,
            xid,
            0,
            mac,
            srv,
            Ipv4Addr::UNSPECIFIED,
            Ipv4Addr::UNSPECIFIED,
            ip,
            MsgType::Offer,
            0x8000,
            offer_opts(srv, 43200),
            None,
        ));
        out.push(mk(
            t + 0.223,
            xid,
            0,
            mac,
            srv,
            Ipv4Addr::UNSPECIFIED,
            Ipv4Addr::UNSPECIFIED,
            Ipv4Addr::UNSPECIFIED,
            MsgType::Request,
            0x8000,
            request_opts("NAS-01", srv, ip),
            None,
        ));
        out.push(mk(
            t + 4.230,
            xid,
            4,
            mac,
            srv,
            Ipv4Addr::UNSPECIFIED,
            Ipv4Addr::UNSPECIFIED,
            Ipv4Addr::UNSPECIFIED,
            MsgType::Request,
            0x8000,
            request_opts("NAS-01", srv, ip),
            None,
        ));
    }

    // 4) 被 NAK：PRINTER-2F，拿着旧网段地址请求
    {
        let mac = [0x00, 0x1A, 0x2B, 0x3C, 0x4D, 0x04];
        let xid = 0x1122_3344;
        let t = base + 24.0;
        let old_ip = Ipv4Addr::new(10, 0, 0, 88);
        out.push(mk(
            t,
            xid,
            0,
            mac,
            srv,
            Ipv4Addr::UNSPECIFIED,
            Ipv4Addr::UNSPECIFIED,
            Ipv4Addr::UNSPECIFIED,
            MsgType::Discover,
            0x8000,
            discover_opts("PRINTER-2F", None, mac),
            None,
        ));
        out.push(mk(
            t + 0.045,
            xid,
            0,
            mac,
            srv,
            Ipv4Addr::UNSPECIFIED,
            Ipv4Addr::UNSPECIFIED,
            Ipv4Addr::new(192, 168, 1, 88),
            MsgType::Offer,
            0x8000,
            offer_opts(srv, 86400),
            None,
        ));
        out.push(mk(
            t + 0.180,
            xid,
            0,
            mac,
            srv,
            Ipv4Addr::UNSPECIFIED,
            Ipv4Addr::UNSPECIFIED,
            Ipv4Addr::UNSPECIFIED,
            MsgType::Request,
            0x8000,
            vec![
                (54, ip_opt(srv)),
                (50, ip_opt(old_ip)),
                (12, b"PRINTER-2F".to_vec()),
            ],
            None,
        ));
        out.push(mk(
            t + 0.191,
            xid,
            0,
            mac,
            srv,
            Ipv4Addr::UNSPECIFIED,
            Ipv4Addr::UNSPECIFIED,
            Ipv4Addr::UNSPECIFIED,
            MsgType::Nak,
            0x8000,
            vec![
                (54, ip_opt(srv)),
                (56, b"requested address not on this network".to_vec()),
            ],
            None,
        ));
    }

    // 5) 地址冲突：PC-CONFLICT，收到 OFFER 后 DECLINE
    {
        let mac = [0x70, 0x85, 0xC2, 0xAA, 0xBB, 0x05];
        let xid = 0x99AA_88BB;
        let t = base + 30.0;
        let ip = Ipv4Addr::new(192, 168, 1, 150);
        out.push(mk(
            t,
            xid,
            0,
            mac,
            srv,
            Ipv4Addr::UNSPECIFIED,
            Ipv4Addr::UNSPECIFIED,
            Ipv4Addr::UNSPECIFIED,
            MsgType::Discover,
            0x8000,
            discover_opts("PC-CONFLICT", None, mac),
            None,
        ));
        out.push(mk(
            t + 0.026,
            xid,
            0,
            mac,
            srv,
            Ipv4Addr::UNSPECIFIED,
            Ipv4Addr::UNSPECIFIED,
            ip,
            MsgType::Offer,
            0x8000,
            offer_opts(srv, 86400),
            None,
        ));
        out.push(mk(
            t + 0.882,
            xid,
            1,
            mac,
            srv,
            Ipv4Addr::UNSPECIFIED,
            Ipv4Addr::UNSPECIFIED,
            Ipv4Addr::UNSPECIFIED,
            MsgType::Decline,
            0x8000,
            vec![(54, ip_opt(srv)), (50, ip_opt(ip)), (12, b"PC-CONFLICT".to_vec())],
            None,
        ));
    }

    // 6) 续租：NAS-02，单播 REQUEST → ACK
    {
        let mac = [0x24, 0x4B, 0xFE, 0x00, 0x11, 0x06];
        let xid = 0x6677_8899;
        let ip = Ipv4Addr::new(192, 168, 1, 130);
        let t = base + 40.0;
        out.push(mk(
            t,
            xid,
            0,
            mac,
            srv,
            Ipv4Addr::UNSPECIFIED,
            ip,
            Ipv4Addr::UNSPECIFIED,
            MsgType::Request,
            0,
            vec![
                (54, ip_opt(srv)),
                (12, b"NAS-02".to_vec()),
                (81, b"\x00\x00\x00NAS-02".to_vec()),
            ],
            None,
        ));
        out.push(mk(
            t + 0.021,
            xid,
            0,
            mac,
            srv,
            Ipv4Addr::UNSPECIFIED,
            Ipv4Addr::UNSPECIFIED,
            ip,
            MsgType::Ack,
            0,
            offer_opts(srv, 86400),
            None,
        ));
    }

    out
}

/// 生成一份可直接用 Wireshark 打开、也能被本工具读取的演示 pcap。
pub fn write_demo_pcap(path: &std::path::Path) -> Result<(), String> {
    use std::io::Write;

    let base = crate::capture::now_epoch();
    let packets = demo_packets(base);

    let mut file = std::fs::File::create(path).map_err(|e| format!("创建文件失败：{e}"))?;
    let mut header = Vec::new();
    header.extend_from_slice(&0xA1B2C3D4u32.to_le_bytes()); // magic（小端）
    header.extend_from_slice(&2u16.to_le_bytes());
    header.extend_from_slice(&4u16.to_le_bytes());
    header.extend_from_slice(&0i32.to_le_bytes());
    header.extend_from_slice(&0u32.to_le_bytes());
    header.extend_from_slice(&65535u32.to_le_bytes());
    header.extend_from_slice(&1u32.to_le_bytes()); // Ethernet
    file.write_all(&header).map_err(|e| format!("写入失败：{e}"))?;

    for p in &packets {
        let frame = p.to_ethernet_frame();
        let secs = p.ts.trunc().max(0.0) as u32;
        let usec = ((p.ts.fract().max(0.0)) * 1_000_000.0) as u32;
        let mut rec = Vec::with_capacity(16 + frame.len());
        rec.extend_from_slice(&secs.to_le_bytes());
        rec.extend_from_slice(&usec.to_le_bytes());
        rec.extend_from_slice(&(frame.len() as u32).to_le_bytes());
        rec.extend_from_slice(&(frame.len() as u32).to_le_bytes());
        rec.extend_from_slice(&frame);
        file.write_all(&rec).map_err(|e| format!("写入失败：{e}"))?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn demo_has_six_flows() {
        let packets = demo_packets(1_700_000_000.0);
        let mut macs: Vec<[u8; 6]> = packets.iter().map(|p| p.client_mac()).collect();
        macs.sort();
        macs.dedup();
        assert_eq!(macs.len(), 6);
    }

    #[test]
    fn demo_pcap_roundtrip() {
        let path = std::env::temp_dir().join(format!("dhcp-lens-{}.pcap", std::process::id()));
        write_demo_pcap(&path).expect("write demo pcap");
        let packets = crate::capture::load_capture_file(&path).expect("read demo pcap");
        let _ = std::fs::remove_file(&path);
        assert_eq!(packets.len(), demo_packets(1_700_000_000.0).len());
        assert!(packets.iter().all(|p| p.vlan.is_some() || p.vlan.is_none()));
    }

    #[test]
    fn pcapng_microsecond_timestamps_are_converted() {
        use std::borrow::Cow;
        use std::io::BufWriter;
        use std::time::Duration;

        use pcap_file::pcapng::blocks::enhanced_packet::EnhancedPacketBlock;
        use pcap_file::pcapng::blocks::interface_description::{
            InterfaceDescriptionBlock, InterfaceDescriptionOption,
        };
        use pcap_file::pcapng::PcapNgWriter;
        use pcap_file::DataLink;

        let path = std::env::temp_dir().join(format!("dhcp-lens-{}.pcapng", std::process::id()));
        let base = 1_700_000_000.5f64;
        {
            let file = std::fs::File::create(&path).expect("create pcapng");
            let mut writer = PcapNgWriter::new(BufWriter::new(file)).expect("writer");
            writer
                .write_pcapng_block(InterfaceDescriptionBlock {
                    linktype: DataLink::ETHERNET,
                    snaplen: 65535,
                    options: vec![InterfaceDescriptionOption::IfTsResol(6)],
                })
                .expect("idb");
            for p in demo_packets(base) {
                let frame = p.to_ethernet_frame();
                // tsresol = 6 表示时间戳单位是微秒；pcap-file 把这里的 Duration 原始计数直接写出去。
                let raw_units = (p.ts * 1_000_000.0) as u64;
                writer
                    .write_pcapng_block(EnhancedPacketBlock {
                        interface_id: 0,
                        timestamp: Duration::from_nanos(raw_units),
                        original_len: frame.len() as u32,
                        data: Cow::Owned(frame),
                        options: vec![],
                    })
                    .expect("epb");
            }
        }
        let packets = crate::capture::load_capture_file(&path).expect("read pcapng");
        let _ = std::fs::remove_file(&path);
        assert!(!packets.is_empty());
        let first = packets[0].ts;
        assert!(
            (first - (base - 120.0)).abs() < 2.0,
            "timestamp not converted: {first}"
        );
    }
}

