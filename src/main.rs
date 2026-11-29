#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]

mod analysis;
mod app;
mod capture;
mod demo;
mod dhcp;
mod net;
mod report;
mod tcp;
mod tftp;

use std::path::PathBuf;

use app::StartMode;

/// 日志目录：%LOCALAPPDATA%\dhcp-lens
pub fn log_dir() -> PathBuf {
    std::env::var_os("LOCALAPPDATA")
        .map(PathBuf::from)
        .unwrap_or_else(std::env::temp_dir)
        .join("dhcp-lens")
}

/// 追加一行运行日志，崩溃排查用。
pub fn log_line(msg: impl AsRef<str>) {
    use std::io::Write;

    let dir = log_dir();
    let _ = std::fs::create_dir_all(&dir);
    let path = dir.join("app.log");
    if let Ok(mut file) = std::fs::OpenOptions::new()
        .create(true)
        .append(true)
        .open(path)
    {
        let _ = writeln!(
            file,
            "[{}] {}",
            chrono::Local::now().format("%Y-%m-%d %H:%M:%S%.3f"),
            msg.as_ref()
        );
    }
}

/// 把 panic 信息（含回溯）写入 crash.log，GUI 程序没有控制台也能事后排查。
fn install_panic_hook() {
    use std::io::Write;

    let path = log_dir().join("crash.log");
    std::panic::set_hook(Box::new(move |info| {
        let backtrace = std::backtrace::Backtrace::force_capture();
        let text = format!(
            "[{}] {}\n{}\n\n",
            chrono::Local::now().format("%Y-%m-%d %H:%M:%S"),
            info,
            backtrace
        );
        let _ = std::fs::create_dir_all(log_dir());
        if let Ok(mut file) = std::fs::OpenOptions::new()
            .create(true)
            .append(true)
            .open(&path)
        {
            let _ = file.write_all(text.as_bytes());
        }
    }));
}

fn main() -> eframe::Result<()> {
    install_panic_hook();
    log_line(format!("app start v{}", env!("CARGO_PKG_VERSION")));

    let args: Vec<String> = std::env::args().skip(1).collect();

    if args.iter().any(|a| a == "--help" || a == "-h") {
        print_help();
        return Ok(());
    }

    if let Some(pos) = args.iter().position(|a| a == "--make-demo") {
        let path = args
            .get(pos + 1)
            .cloned()
            .unwrap_or_else(|| "dhcp-demo.pcap".to_string());
        match demo::write_demo_pcap(std::path::Path::new(&path)) {
            Ok(_) => println!("已生成示例 pcap：{path}"),
            Err(e) => eprintln!("生成失败：{e}"),
        }
        return Ok(());
    }

    let start = if args.iter().any(|a| a == "--demo") {
        StartMode::Demo
    } else if let Some(path) = args.iter().find(|a| !a.starts_with("--")) {
        StartMode::File(PathBuf::from(path))
    } else {
        StartMode::Empty
    };

    let options = eframe::NativeOptions {
        viewport: eframe::egui::ViewportBuilder::default()
            .with_inner_size([1400.0, 880.0])
            .with_min_inner_size([1200.0, 700.0])
            .with_icon(load_icon())
            .with_title(format!(
                "DHCP 数据包分析 v{} · 抓包诊断",
                env!("CARGO_PKG_VERSION")
            )),
        ..Default::default()
    };

    eframe::run_native(
        "DHCP 数据包分析",
        options,
        Box::new(move |cc| Box::new(app::App::new(cc, start))),
    )
}

fn load_icon() -> eframe::egui::IconData {
    let bytes = include_bytes!("../assets/logo-256.png");
    match image::load_from_memory(bytes) {
        Ok(img) => {
            let rgba = img.to_rgba8();
            let (width, height) = rgba.dimensions();
            eframe::egui::IconData {
                rgba: rgba.into_raw(),
                width,
                height,
            }
        }
        Err(_) => eframe::egui::IconData {
            rgba: vec![0, 0, 0, 0],
            width: 1,
            height: 1,
        },
    }
}

fn print_help() {
    println!("DHCP 数据包分析 v{} - DHCP 抓包分析工具", env!("CARGO_PKG_VERSION"));
    println!();
    println!("用法：");
    println!("  dhcp-lens                    启动界面（空状态，选网卡开始抓包）");
    println!("  dhcp-lens --demo             启动并加载内置演示数据");
    println!("  dhcp-lens 抓包.pcap          启动并直接分析 pcap / pcapng 文件");
    println!("  dhcp-lens --make-demo out.pcap  生成一份演示用 pcap 文件");
    println!();
    println!("提示：Windows 实时抓包需要 Npcap（安装时勾选 WinPcap API 兼容模式），");
    println!("      并以管理员身份运行。");
}
