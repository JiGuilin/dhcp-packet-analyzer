//! 网卡实时抓包 + pcap / pcapng 文件读取。
//!
//! 实时抓包不依赖编译期 SDK：运行时动态加载 Npcap 的 `wpcap.dll`
//! （Linux/macOS 则是 libpcap），所以用户只需要装 Npcap 就能用。
//! 文件读取是纯 Rust 实现，完全不需要驱动。

use std::ffi::{CStr, CString};
use std::fs::File;
use std::io::{BufReader, Read};
use std::net::Ipv4Addr;
use std::os::raw::{c_char, c_int, c_void};
use std::path::Path;
use std::ptr;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::mpsc::{self, Receiver};
use std::sync::Arc;
use std::thread;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

#[cfg(not(windows))]
use libloading::Library;
use pcap_file::pcap::PcapReader;
use pcap_file::pcapng::{Block, PcapNgReader};

#[cfg(windows)]
type PcapLib = libloading::os::windows::Library;
#[cfg(not(windows))]
type PcapLib = Library;

use crate::dhcp::{parse_ethernet, parse_linux_sll, parse_raw_ipv4, DhcpPacket, Origin};
use crate::tftp::{self, TftpFilter, TftpPacket};
use crate::tcp::{self, TcpPacket};

pub fn now_epoch() -> f64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs_f64())
        .unwrap_or(0.0)
}

#[derive(Clone, Debug)]
pub struct IfaceInfo {
    pub name: String,
    pub label: String,
    pub is_loopback: bool,
    pub has_ip: bool,
    pub ipv4: Vec<String>,
    pub is_default: bool,
}

// ---------------------------------------------------------------------------
// libpcap 最小 FFI
// ---------------------------------------------------------------------------

#[repr(C)]
struct PcapIf {
    next: *mut PcapIf,
    name: *mut c_char,
    description: *mut c_char,
    addresses: *mut PcapAddr,
    flags: u32,
}

#[repr(C)]
struct PcapAddr {
    next: *mut PcapAddr,
    addr: *mut SockAddr,
    netmask: *mut SockAddr,
    broadaddr: *mut SockAddr,
    dstaddr: *mut SockAddr,
}

#[repr(C)]
struct SockAddr {
    family: u16,
    data: [u8; 14],
}

#[cfg(windows)]
#[repr(C)]
#[derive(Clone, Copy)]
struct Timeval {
    tv_sec: i32,
    tv_usec: i32,
}

#[cfg(not(windows))]
#[repr(C)]
#[derive(Clone, Copy)]
struct Timeval {
    tv_sec: i64,
    tv_usec: i64,
}

#[repr(C)]
struct PcapPkthdr {
    ts: Timeval,
    caplen: u32,
    len: u32,
}

type FindAllDevsFn = unsafe extern "C" fn(*mut *mut PcapIf, *mut c_char) -> c_int;
type FreeAllDevsFn = unsafe extern "C" fn(*mut PcapIf);
type OpenLiveFn =
    unsafe extern "C" fn(*const c_char, c_int, c_int, c_int, *mut c_char) -> *mut c_void;
type NextExFn =
    unsafe extern "C" fn(*mut c_void, *mut *mut PcapPkthdr, *mut *const u8) -> c_int;
type CloseFn = unsafe extern "C" fn(*mut c_void);
type GetErrFn = unsafe extern "C" fn(*mut c_void) -> *mut c_char;

struct PcapApi {
    _lib: PcapLib,
    findalldevs: FindAllDevsFn,
    freealldevs: FreeAllDevsFn,
    open_live: OpenLiveFn,
    next_ex: NextExFn,
    close: CloseFn,
    geterr: GetErrFn,
}

fn library_candidates() -> Vec<String> {
    #[cfg(windows)]
    {
        let root = std::env::var("SystemRoot").unwrap_or_else(|_| "C:\\Windows".to_string());
        vec![
            // Npcap 默认（原生）安装位置；同目录下还有 Packet.dll
            format!("{root}\\System32\\Npcap\\wpcap.dll"),
            // WinPcap 兼容模式 / PATH 里的 wpcap.dll
            "wpcap.dll".to_string(),
            format!("{root}\\System32\\wpcap.dll"),
        ]
    }
    #[cfg(target_os = "macos")]
    {
        vec![
            "libpcap.dylib".to_string(),
            "/usr/lib/libpcap.A.dylib".to_string(),
        ]
    }
    #[cfg(all(unix, not(target_os = "macos")))]
    {
        vec![
            "libpcap.so.1".to_string(),
            "libpcap.so.0.8".to_string(),
            "libpcap.so".to_string(),
        ]
    }
    #[cfg(not(any(unix, windows)))]
    {
        vec!["libpcap.so".to_string()]
    }
}

#[cfg(windows)]
unsafe fn load_pcap_lib(name: &str) -> Result<PcapLib, libloading::Error> {
    use libloading::os::windows::LOAD_WITH_ALTERED_SEARCH_PATH;
    // Npcap 原生模式把 wpcap.dll 和依赖的 Packet.dll 一起放在 System32\Npcap，
    // 必须用 “从 DLL 所在目录找依赖” 的方式加载，否则会报找不到模块。
    PcapLib::load_with_flags(name, LOAD_WITH_ALTERED_SEARCH_PATH)
}

#[cfg(not(windows))]
unsafe fn load_pcap_lib(name: &str) -> Result<PcapLib, libloading::Error> {
    PcapLib::new(name)
}

fn load_api() -> Result<PcapApi, String> {
    let mut last_err = String::new();
    for name in library_candidates() {
        let lib = match unsafe { load_pcap_lib(&name) } {
            Ok(lib) => lib,
            Err(e) => {
                last_err = e.to_string();
                continue;
            }
        };
        let findalldevs = unsafe {
            lib.get::<FindAllDevsFn>(b"pcap_findalldevs\0")
                .map(|s| *s)
                .map_err(|e| e.to_string())?
        };
        let freealldevs = unsafe {
            lib.get::<FreeAllDevsFn>(b"pcap_freealldevs\0")
                .map(|s| *s)
                .map_err(|e| e.to_string())?
        };
        let open_live = unsafe {
            lib.get::<OpenLiveFn>(b"pcap_open_live\0")
                .map(|s| *s)
                .map_err(|e| e.to_string())?
        };
        let next_ex = unsafe {
            lib.get::<NextExFn>(b"pcap_next_ex\0")
                .map(|s| *s)
                .map_err(|e| e.to_string())?
        };
        let close = unsafe {
            lib.get::<CloseFn>(b"pcap_close\0")
                .map(|s| *s)
                .map_err(|e| e.to_string())?
        };
        let geterr = unsafe {
            lib.get::<GetErrFn>(b"pcap_geterr\0")
                .map(|s| *s)
                .map_err(|e| e.to_string())?
        };

        return Ok(PcapApi {
            _lib: lib,
            findalldevs,
            freealldevs,
            open_live,
            next_ex,
            close,
            geterr,
        });
    }

    Err(format!(
        "找不到抓包驱动（wpcap.dll 未加载）。\n安装 Npcap 后点右上角「刷新」：https://npcap.com（默认安装即可，程序会同时查找 System32\\Npcap 和 WinPcap 兼容模式）。\n已安装仍失败：检查服务是否在运行（管理员执行 `net start npcap`），并用管理员身份运行本程序。\n不想装驱动：点「看演示数据」，或打开 pcap 文件。\n（{last_err}）"
    ))
}

unsafe fn cstr_ptr(p: *const c_char) -> String {
    if p.is_null() {
        String::new()
    } else {
        CStr::from_ptr(p).to_string_lossy().to_string()
    }
}

unsafe fn cstr_buf(buf: &[c_char]) -> String {
    CStr::from_ptr(buf.as_ptr()).to_string_lossy().to_string()
}

impl PcapApi {
    fn list_devices(&self) -> Result<Vec<IfaceInfo>, String> {
        let mut errbuf = [0 as c_char; 256];
        let mut devs: *mut PcapIf = ptr::null_mut();
        let rc = unsafe { (self.findalldevs)(&mut devs, errbuf.as_mut_ptr()) };
        if rc != 0 {
            return Err(format!(
                "枚举网卡失败：{}",
                unsafe { cstr_buf(&errbuf) }
            ));
        }

        let mut out = Vec::new();
        let mut cur = devs;
        while !cur.is_null() {
            let dev = unsafe { &*cur };
            let name = unsafe { cstr_ptr(dev.name) };
            let desc = unsafe { cstr_ptr(dev.description) };
            let mut ips: Vec<String> = Vec::new();
            let mut addr = dev.addresses;
            while !addr.is_null() {
                let a = unsafe { &*addr };
                if !a.addr.is_null() {
                    let sa = unsafe { &*a.addr };
                    if sa.family == 2 {
                        let ip = Ipv4Addr::new(
                            sa.data[2],
                            sa.data[3],
                            sa.data[4],
                            sa.data[5],
                        );
                        if !ip.is_loopback() {
                            ips.push(ip.to_string());
                        }
                    }
                }
                addr = a.next;
            }
            if !name.is_empty() {
                let ip_text = if ips.is_empty() {
                    "无 IPv4".to_string()
                } else {
                    ips.join(" / ")
                };
                let title = if desc.trim().is_empty() {
                    name.clone()
                } else {
                    desc.trim().to_string()
                };
                out.push(IfaceInfo {
                    name,
                    label: format!("{title}  ·  {ip_text}"),
                    is_loopback: dev.flags & 1 != 0,
                    has_ip: !ips.is_empty(),
                    ipv4: ips,
                    is_default: false,
                });
            }
            cur = dev.next;
        }
        unsafe { (self.freealldevs)(devs) };

        out.sort_by(|a, b| {
            (a.is_loopback, !a.has_ip, &a.label).cmp(&(b.is_loopback, !b.has_ip, &b.label))
        });
        Ok(out)
    }
}

/// 枚举网卡（Npcap / libpcap）。
pub fn list_interfaces() -> (Vec<IfaceInfo>, Option<String>) {
    match load_api() {
        Ok(api) => match api.list_devices() {
            Ok(list) => (list, None),
            Err(e) => (Vec::new(), Some(e)),
        },
        Err(e) => (Vec::new(), Some(e)),
    }
}

pub enum CaptureEvent {
    Dhcp(Box<DhcpPacket>),
    Tftp(Box<TftpPacket>),
    Tcp(Box<TcpPacket>),
    Error(String),
}

pub struct LiveCapture {
    stop: Arc<AtomicBool>,
    rx: Receiver<CaptureEvent>,
    worker: Option<thread::JoinHandle<()>>,
    frames: Arc<AtomicU64>,
    dhcp_packets: Arc<AtomicU64>,
}

impl LiveCapture {
    pub fn start(iface_name: &str, _iface_label: &str) -> Result<Self, String> {
        let device = CString::new(iface_name)
            .map_err(|_| "网卡名称包含非法字符，请刷新网卡列表。".to_string())?;

        let (tx, rx) = mpsc::channel::<CaptureEvent>();
        let (ready_tx, ready_rx) = mpsc::channel::<Result<(), String>>();
        let stop = Arc::new(AtomicBool::new(false));
        let stop_worker = stop.clone();
        let frames = Arc::new(AtomicU64::new(0));
        let dhcp_packets = Arc::new(AtomicU64::new(0));
        let frames_worker = frames.clone();
        let dhcp_worker = dhcp_packets.clone();

        let worker = thread::spawn(move || {
            let api = match load_api() {
                Ok(a) => a,
                Err(e) => {
                    let _ = ready_tx.send(Err(e));
                    return;
                }
            };

            let mut errbuf = [0 as c_char; 256];
            let handle = unsafe {
                (api.open_live)(
                    device.as_ptr(),
                    65535,
                    1,
                    120,
                    errbuf.as_mut_ptr(),
                )
            };
            if handle.is_null() {
                let msg = unsafe { cstr_buf(&errbuf) };
                let _ = ready_tx.send(Err(format!(
                    "打开网卡失败：{msg}\n\n请确认：\n• 已安装 Npcap，并以管理员身份运行\n• 网卡没有被其他抓包软件独占"
                )));
                return;
            }

            // 不设置 BPF 过滤器：VLAN 标签会让 “udp port 67” 之类的过滤器漏包。
            // 所有帧都复制到用户态，由 parse_any_frame / parse_tftp_frame 在程序内过滤。
            let _ = ready_tx.send(Ok(()));

            let mut tftp_filter = TftpFilter::default();

            while !stop_worker.load(Ordering::Relaxed) {
                let mut hdr: *mut PcapPkthdr = ptr::null_mut();
                let mut data: *const u8 = ptr::null();
                let rc = unsafe { (api.next_ex)(handle, &mut hdr, &mut data) };
                match rc {
                    1 => {
                        frames_worker.fetch_add(1, Ordering::Relaxed);
                        if hdr.is_null() || data.is_null() {
                            continue;
                        }
                        let h = unsafe { &*hdr };
                        let len = h.caplen as usize;
                        if len == 0 {
                            continue;
                        }
                        let ts = h.ts.tv_sec as f64 + h.ts.tv_usec as f64 / 1_000_000.0;
                        let frame = unsafe { std::slice::from_raw_parts(data, len) };
                        if let Some(pkt) = parse_any_frame(frame, ts, Origin::Live) {
                            dhcp_worker.fetch_add(1, Ordering::Relaxed);
                            if tx.send(CaptureEvent::Dhcp(Box::new(pkt))).is_err() {
                                break;
                            }
                        } else if let Some(pkt) =
                            parse_tftp_frame(frame, ts, &mut tftp_filter)
                        {
                            if tx.send(CaptureEvent::Tftp(Box::new(pkt))).is_err() {
                                break;
                            }
                        } else if let Some(pkt) = parse_tcp_frame(frame, ts) {
                            if tx.send(CaptureEvent::Tcp(Box::new(pkt))).is_err() {
                                break;
                            }
                        }
                    }
                    0 => continue, // 超时
                    -2 => break,   // 文件结束（实时抓包不会出现）
                    _ => {
                        let msg = unsafe { cstr_ptr((api.geterr)(handle)) };
                        let _ = tx.send(CaptureEvent::Error(format!(
                            "抓包中断：{msg}\n可尝试重新开始抓包。"
                        )));
                        break;
                    }
                }
            }

            unsafe { (api.close)(handle) };
        });

        match ready_rx.recv_timeout(Duration::from_secs(10)) {
            Ok(Ok(())) => Ok(Self {
                stop,
                rx,
                worker: Some(worker),
                frames,
                dhcp_packets,
            }),
            Ok(Err(e)) => {
                stop.store(true, Ordering::Relaxed);
                Err(e)
            }
            Err(_) => {
                stop.store(true, Ordering::Relaxed);
                Err("打开网卡超时：请确认 Npcap 已安装，并以管理员身份运行。".to_string())
            }
        }
    }

    pub fn poll(&self) -> Vec<CaptureEvent> {
        let mut out = Vec::new();
        while let Ok(ev) = self.rx.try_recv() {
            out.push(ev);
        }
        out
    }

    /// 网卡上收到的原始帧数（包括非 DHCP），用于判断到底有没有流量。
    pub fn frames(&self) -> u64 {
        self.frames.load(Ordering::Relaxed)
    }

    /// 解析出的 DHCP 报文数。
    pub fn dhcp_packets(&self) -> u64 {
        self.dhcp_packets.load(Ordering::Relaxed)
    }
}

impl Drop for LiveCapture {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::Relaxed);
        if let Some(handle) = self.worker.take() {
            let _ = handle.join();
        }
    }
}

// ---------------------------------------------------------------------------
// 报文解析入口
// ---------------------------------------------------------------------------

/// 依次尝试以太网 / Linux cooked / 原始 IP，兼容常见 pcap 抓包格式。
pub fn parse_any_frame(data: &[u8], ts: f64, origin: Origin) -> Option<DhcpPacket> {
    parse_ethernet(data, ts, origin)
        .or_else(|| parse_linux_sll(data, ts, origin))
        .or_else(|| parse_raw_ipv4(data, ts, origin))
}

/// 从一个帧里解析 TFTP 报文，并且只放行已知会话。
pub fn parse_tftp_frame(
    data: &[u8],
    ts: f64,
    filter: &mut TftpFilter,
) -> Option<TftpPacket> {
    let datagram = crate::net::from_ethernet(data)
        .or_else(|| crate::net::from_linux_sll(data))
        .or_else(|| crate::net::from_raw_ipv4(data))?;
    let packet = tftp::parse_datagram(&datagram, ts)?;
    if filter.accept(&packet) {
        Some(packet)
    } else {
        None
    }
}

/// 解析前往 HTTP 端口的 TCP 报文（PXE HTTP Boot 用）。
pub fn parse_tcp_frame(data: &[u8], ts: f64) -> Option<TcpPacket> {
    let packet = tcp::parse(data, ts)?;
    if tcp::is_http_port(packet.src_port) || tcp::is_http_port(packet.dst_port) {
        Some(packet)
    } else {
        None
    }
}

// ---------------------------------------------------------------------------
// pcap / pcapng 文件读取
// ---------------------------------------------------------------------------

/// 把 DHCP 和 TFTP 报文重新封装成以太网帧写入 pcap。
///
/// 程序只保留这两类报文，导出的文件里不会包含其他流量。
pub fn save_pcap(
    path: &Path,
    dhcp: &[DhcpPacket],
    tftp: &[TftpPacket],
) -> Result<usize, String> {
    use std::io::Write;

    if dhcp.is_empty() && tftp.is_empty() {
        return Err("没有可保存的报文。".to_string());
    }

    let file = File::create(path).map_err(|e| format!("创建文件失败：{e}"))?;
    let mut writer = std::io::BufWriter::new(file);

    let mut header = Vec::with_capacity(24);
    header.extend_from_slice(&0xA1B2C3D4u32.to_le_bytes()); // magic（小端）
    header.extend_from_slice(&2u16.to_le_bytes());
    header.extend_from_slice(&4u16.to_le_bytes());
    header.extend_from_slice(&0i32.to_le_bytes());
    header.extend_from_slice(&0u32.to_le_bytes());
    header.extend_from_slice(&65535u32.to_le_bytes());
    header.extend_from_slice(&1u32.to_le_bytes()); // Ethernet
    writer
        .write_all(&header)
        .map_err(|e| format!("写入失败：{e}"))?;

    let mut frames: Vec<(f64, Vec<u8>)> = Vec::with_capacity(dhcp.len() + tftp.len());
    for packet in dhcp {
        frames.push((packet.ts, packet.to_ethernet_frame()));
    }
    for packet in tftp {
        frames.push((packet.ts, packet.to_ethernet_frame()));
    }
    frames.sort_by(|a, b| a.0.partial_cmp(&b.0).unwrap_or(std::cmp::Ordering::Equal));

    let mut count = 0usize;
    for (ts, frame) in frames {
        let ts = ts.max(0.0);
        let secs = ts.trunc() as u64;
        let secs =
            u32::try_from(secs).map_err(|_| "时间戳超出 pcap 范围。".to_string())?;
        let usec = (ts.fract() * 1_000_000.0) as u32;
        let len = u32::try_from(frame.len()).map_err(|_| "报文过大。".to_string())?;

        let mut record = Vec::with_capacity(16 + frame.len());
        record.extend_from_slice(&secs.to_le_bytes());
        record.extend_from_slice(&usec.to_le_bytes());
        record.extend_from_slice(&len.to_le_bytes());
        record.extend_from_slice(&len.to_le_bytes());
        record.extend_from_slice(&frame);
        writer
            .write_all(&record)
            .map_err(|e| format!("写入失败：{e}"))?;
        count += 1;
    }
    writer.flush().map_err(|e| format!("写入失败：{e}"))?;
    Ok(count)
}

pub fn load_capture_file(path: &Path) -> Result<CaptureFile, String> {
    let mut file = File::open(path).map_err(|e| format!("打不开文件：{e}"))?;
    let mut magic = [0u8; 4];
    let n = file.read(&mut magic).map_err(|e| format!("读取失败：{e}"))?;
    if n < 4 {
        return Err("文件太小，不是有效的抓包文件。".to_string());
    }

    let capture = match magic {
        [0x0A, 0x0D, 0x0D, 0x0A] => read_pcapng(path)?,
        [0xD4, 0xC3, 0xB2, 0xA1]
        | [0xA1, 0xB2, 0xC3, 0xD4]
        | [0x4D, 0x3C, 0xB2, 0xA1]
        | [0xA1, 0xB2, 0x3C, 0x4D] => read_pcap(path)?,
        _ => {
            return Err(
                "不认识的文件格式。请使用 Wireshark/tcpdump 保存的 .pcap 或 .pcapng 文件。"
                    .to_string(),
            )
        }
    };

    if capture.dhcp.is_empty() && capture.tftp.is_empty() && capture.tcp.is_empty() {
        return Err(
            "文件读取成功，但没有找到 DHCP（UDP 67/68）、TFTP（UDP 69）或 HTTP（TCP 80/443）报文。"
                .to_string(),
        );
    }
    Ok(capture)
}

/// 从抓包文件里读出的三类报文。
#[derive(Default)]
pub struct CaptureFile {
    pub dhcp: Vec<DhcpPacket>,
    pub tftp: Vec<TftpPacket>,
    pub tcp: Vec<TcpPacket>,
}

fn read_pcap(path: &Path) -> Result<CaptureFile, String> {
    let file = File::open(path).map_err(|e| format!("打不开文件：{e}"))?;
    let mut reader =
        PcapReader::new(BufReader::new(file)).map_err(|e| format!("解析 pcap 头失败：{e}"))?;
    let mut capture = CaptureFile::default();
    let mut filter = TftpFilter::default();
    while let Some(item) = reader.next_packet() {
        let Ok(pkt) = item else { break };
        let ts = pkt.timestamp.as_secs_f64();
        if let Some(p) = parse_any_frame(&pkt.data, ts, Origin::File) {
            capture.dhcp.push(p);
        } else if let Some(t) = parse_tftp_frame(&pkt.data, ts, &mut filter) {
            capture.tftp.push(t);
        } else if let Some(t) = parse_tcp_frame(&pkt.data, ts) {
            capture.tcp.push(t);
        }
    }
    Ok(capture)
}

fn read_pcapng(path: &Path) -> Result<CaptureFile, String> {
    use pcap_file::pcapng::blocks::interface_description::InterfaceDescriptionOption;

    let file = File::open(path).map_err(|e| format!("打不开文件：{e}"))?;
    let mut reader =
        PcapNgReader::new(BufReader::new(file)).map_err(|e| format!("解析 pcapng 头失败：{e}"))?;
    let mut capture = CaptureFile::default();
    let mut filter = TftpFilter::default();
    let mut last_ts = now_epoch();
    // 每个接口的 if_tsresol（默认 6 = 微秒），需要把原始计数换算成秒。
    let mut resolutions: Vec<u8> = Vec::new();
    while let Some(item) = reader.next_block() {
        let Ok(block) = item else { break };
        match block {
            Block::SectionHeader(_) => {
                resolutions.clear();
            }
            Block::InterfaceDescription(idb) => {
                let mut resol = 6u8;
                for opt in &idb.options {
                    if let InterfaceDescriptionOption::IfTsResol(r) = opt {
                        resol = *r;
                    }
                }
                resolutions.push(resol);
            }
            Block::EnhancedPacket(epb) => {
                let resol = resolutions
                    .get(epb.interface_id as usize)
                    .copied()
                    .unwrap_or(6);
                let raw = epb.timestamp.as_nanos() as f64;
                last_ts = if resol <= 9 {
                    raw / 10f64.powi(resol as i32)
                } else {
                    raw / 1e9
                };
                if let Some(p) = parse_any_frame(&epb.data, last_ts, Origin::File) {
                    capture.dhcp.push(p);
                } else if let Some(t) =
                    parse_tftp_frame(&epb.data, last_ts, &mut filter)
                {
                    capture.tftp.push(t);
                } else if let Some(t) = parse_tcp_frame(&epb.data, last_ts) {
                    capture.tcp.push(t);
                }
            }
            Block::SimplePacket(spb) => {
                // Simple Packet Block 没有时间戳，给个递增的占位值。
                last_ts += 0.001;
                if let Some(p) = parse_any_frame(&spb.data, last_ts, Origin::File) {
                    capture.dhcp.push(p);
                } else if let Some(t) =
                    parse_tftp_frame(&spb.data, last_ts, &mut filter)
                {
                    capture.tftp.push(t);
                } else if let Some(t) = parse_tcp_frame(&spb.data, last_ts) {
                    capture.tcp.push(t);
                }
            }
            _ => {}
        }
    }
    Ok(capture)
}
