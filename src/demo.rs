//! 内置演示数据：不装 Npcap、不插网线也能立刻看到工具长什么样。
//!
//! 七个典型场景：
//! 1. 正常拿到地址
//! 2. 卡在 OFFER（有中继、有重试）
//! 3. 卡在 ACK
//! 4. 被 NAK
//! 5. 地址冲突（DECLINE）
//! 6. 续租成功
//! 7. HTTP Boot（PXE 走 HTTP 引导）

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

    // 7) HTTP Boot：PXE-HTTP-07，option 67 是 http:// 地址
    {
        let mac = [0x98, 0xFA, 0x9B, 0x10, 0x20, 0x07];
        let xid = 0x7711_22AB;
        let ip = Ipv4Addr::new(192, 168, 1, 107);
        let t = base + 30.0;
        let mut discover = discover_opts("PXE-HTTP-07", None, mac);
        discover.retain(|(code, _)| *code != 60);
        discover.push((60, b"HTTPClient".to_vec()));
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
            discover,
            Some(30),
        ));
        out.push(mk(
            t + 0.02,
            xid,
            0,
            mac,
            srv,
            Ipv4Addr::UNSPECIFIED,
            Ipv4Addr::UNSPECIFIED,
            ip,
            MsgType::Offer,
            0,
            offer_opts(srv, 86400),
            Some(30),
        ));
        out.push(mk(
            t + 0.05,
            xid,
            0,
            mac,
            srv,
            Ipv4Addr::UNSPECIFIED,
            Ipv4Addr::UNSPECIFIED,
            Ipv4Addr::UNSPECIFIED,
            MsgType::Request,
            0x8000,
            request_opts("PXE-HTTP-07", srv, ip),
            Some(30),
        ));
        let mut ack = offer_opts(srv, 86400);
        ack.push((60, b"HTTPClient".to_vec()));
        ack.push((67, b"http://192.168.1.10/bootx64.efi".to_vec()));
        out.push(mk(
            t + 0.07,
            xid,
            0,
            mac,
            srv,
            Ipv4Addr::UNSPECIFIED,
            Ipv4Addr::UNSPECIFIED,
            ip,
            MsgType::Ack,
            0,
            ack,
            Some(30),
        ));
    }

    out
}

/// PXE 阶段的演示数据：一次成功的 TFTP 传输。
///
/// 客户端和 DHCP 演示里的第一个场景一致，因此会挂到同一个客户端下。
pub fn demo_tftp(base: f64) -> Vec<crate::tftp::TftpPacket> {
    use crate::tftp::{TftpOp, TftpPacket};

    const CLIENT_MAC: [u8; 6] = [0x3C, 0x52, 0x82, 0x1A, 0x2B, 0x01];
    const SERVER_MAC: [u8; 6] = [0x00, 0x11, 0x22, 0x33, 0x44, 0x55];

    let client = Ipv4Addr::new(192, 168, 1, 101);
    let server = Ipv4Addr::new(192, 168, 1, 10);
    let client_port = 49152u16;
    let server_port = 51000u16;
    let start = base - 55.0;

    let mut out = Vec::new();

    let push = |ts: f64, from_client: bool, op: TftpOp| -> TftpPacket {
        TftpPacket {
            ts,
            src_mac: if from_client { CLIENT_MAC } else { SERVER_MAC },
            dst_mac: if from_client { SERVER_MAC } else { CLIENT_MAC },
            vlan: None,
            src_ip: if from_client { client } else { server },
            dst_ip: if from_client { server } else { client },
            src_port: if from_client { client_port } else { server_port },
            dst_port: if from_client { server_port } else { client_port },
            op,
            filename: None,
            mode: None,
            options: Vec::new(),
            block: None,
            payload_len: 0,
            data: Vec::new(),
            error: None,
        }
    };

    let mut request = push(start, true, TftpOp::Rrq);
    request.dst_port = 69;
    request.filename = Some("boot\\x64\\wdsnbp.com".to_string());
    request.mode = Some("octet".to_string());
    request.options = vec![
        ("blksize".to_string(), "1468".to_string()),
        ("tsize".to_string(), "11696".to_string()),
    ];
    out.push(request);

    let mut oack = push(start + 0.012, false, TftpOp::Oack);
    oack.options = vec![
        ("blksize".to_string(), "1468".to_string()),
        ("tsize".to_string(), "11696".to_string()),
    ];
    out.push(oack);

    let mut ack0 = push(start + 0.018, true, TftpOp::Ack);
    ack0.block = Some(0);
    out.push(ack0);

    let block_size = 1468usize;
    let total = 11696usize;
    let mut sent = 0usize;
    let mut block = 1u16;
    let mut ts = start + 0.02;
    while sent < total {
        let len = (total - sent).min(block_size);
        let mut data = push(ts, false, TftpOp::Data);
        data.block = Some(block);
        data.payload_len = len;
        data.data = vec![0u8; len];
        out.push(data);

        let mut ack = push(ts + 0.004, true, TftpOp::Ack);
        ack.block = Some(block);
        out.push(ack);

        sent += len;
        block += 1;
        ts += 0.012;
    }

    out
}

/// HTTP Boot 演示：TCP 三次握手 + GET + 200。
pub fn demo_http(base: f64) -> Vec<crate::tcp::TcpPacket> {
    use crate::tcp::{TcpPacket, FLAG_ACK, FLAG_FIN, FLAG_SYN};

    const CLIENT_MAC: [u8; 6] = [0x98, 0xFA, 0x9B, 0x10, 0x20, 0x07];
    const SERVER_MAC: [u8; 6] = [0x00, 0x11, 0x22, 0x33, 0x44, 0x55];

    let client = Ipv4Addr::new(192, 168, 1, 107);
    let server = Ipv4Addr::new(192, 168, 1, 10);
    let client_port = 49200u16;
    let start = base - 25.0;

    let mut out = Vec::new();
    let mut push = |ts: f64,
                    from_client: bool,
                    flags: u8,
                    payload_len: usize,
                    head: &[u8]| {
        out.push(TcpPacket {
            ts,
            src_mac: if from_client { CLIENT_MAC } else { SERVER_MAC },
            src_ip: if from_client { client } else { server },
            dst_ip: if from_client { server } else { client },
            src_port: if from_client { client_port } else { 80 },
            dst_port: if from_client { 80 } else { client_port },
            flags,
            payload_len,
            head: head.to_vec(),
        });
    };

    push(start, true, FLAG_SYN, 0, b"");
    push(start + 0.001, false, FLAG_SYN | FLAG_ACK, 0, b"");
    push(start + 0.002, true, FLAG_ACK, 0, b"");
    push(
        start + 0.004,
        true,
        FLAG_ACK | 0x08,
        62,
        b"GET /bootx64.efi HTTP/1.1\r\nHost: 192.168.1.10\r\n\r\n",
    );
    push(
        start + 0.020,
        false,
        FLAG_ACK | 0x08,
        1024,
        b"HTTP/1.1 200 OK\r\nContent-Length: 1024\r\n\r\n",
    );
    push(start + 0.030, true, FLAG_ACK, 0, b"");
    push(start + 0.040, false, FLAG_FIN | FLAG_ACK, 0, b"");
    push(start + 0.041, true, FLAG_FIN | FLAG_ACK, 0, b"");
    push(start + 0.042, false, FLAG_ACK, 0, b"");

    out
}

/// 生成一份可直接用 Wireshark 打开、也能被本工具读取的演示 pcap。
pub fn write_demo_pcap(path: &std::path::Path) -> Result<(), String> {
    let base = crate::capture::now_epoch();
    let packets = demo_packets(base);
    let tftp = demo_tftp(base);
    crate::capture::save_pcap(path, &packets, &tftp).map(|_| ())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn demo_has_seven_flows() {
        let packets = demo_packets(1_700_000_000.0);
        let mut macs: Vec<[u8; 6]> = packets.iter().map(|p| p.client_mac()).collect();
        macs.sort();
        macs.dedup();
        assert_eq!(macs.len(), 7);
    }

    #[test]
    fn demo_pcap_roundtrip() {
        let path = std::env::temp_dir().join(format!("dhcp-lens-{}.pcap", std::process::id()));
        write_demo_pcap(&path).expect("write demo pcap");
        let packets = crate::capture::load_capture_file(&path).expect("read demo pcap").dhcp;
        let _ = std::fs::remove_file(&path);
        assert_eq!(packets.len(), demo_packets(1_700_000_000.0).len());
        assert!(packets.iter().all(|p| {
            p.src_port == 67 || p.src_port == 68 || p.dst_port == 67 || p.dst_port == 68
        }));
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
        let packets = crate::capture::load_capture_file(&path).expect("read pcapng").dhcp;
        let _ = std::fs::remove_file(&path);
        assert!(!packets.is_empty());
        let first = packets[0].ts;
        assert!(
            (first - (base - 120.0)).abs() < 2.0,
            "timestamp not converted: {first}"
        );
    }
}

