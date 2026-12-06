# AGENTS.md

本文件给在本仓库工作的 AI/人类协作者提供项目约定。修改代码前先读这里。

## 项目概览

- **产品**：Windows 64 位 DHCP 抓包分析工具，Rust 2021 + eframe/egui 0.27.2。
- **显示名**：`DHCP 数据包分析`（界面、安装向导、开始菜单）。
- **英文元数据**：`DHCP Packet Analyzer`（exe/安装包 ProductName、CompanyName、FileDescription）。
- **可执行文件**：`dhcp-lens.exe`；包名 `dhcp-lens`。
- **当前版本**：以 `Cargo.toml` 的 `version` 为准（README、NSIS 默认值只做展示/兜底）。
- **核心能力**：实时抓包 / 离线 pcap、pcapng；DHCP DORA 状态机与卡点诊断；PXE（option 66/67）+ TFTP + HTTP Boot；Markdown 报告；pcap 导出。

## 构建与验证

```powershell
cargo build                 # 开发构建
cargo test --locked         # 单元测试（CI 用同一命令）
cargo build --release --locked
cargo run -- --demo         # 直接打开界面并加载演示数据
```

- 工具链：stable MSVC（README 写明 Rust 1.75+）。
- `.cargo/config.toml` 配了阿里云 crates.io 镜像；CI 会先删除它再构建。本地构建失败时先确认镜像可用。
- Clippy 基线有 6 条历史 warning（`analysis.rs` 的 `from_*`/`== false`、`demo.rs::mk` 参数过多、`dhcp.rs` 的 `from_*`/`chunks_exact`/参数过多）。不要新增 warning，也不要为了消 warning 大改公共 API。
- 截图模式：`cargo run --features screenshot`，配合环境变量 `EFRAME_SCREENSHOT_TO=<out.png>`；产物放在 `docs/`。

### 一键编译 + 打包（复刻 `release.yml`）

```powershell
.\scripts\build.ps1            # test + release + NSIS + portable/source zip + SHA256SUMS + winget
.\scripts\build.ps1 -SkipWinget -SkipSource
```

- 参数：`-Version`（默认读 `Cargo.toml`，传入时必须一致）、`-OutDir`、`-SkipTests`、`-SkipInstaller`、`-SkipPortable`、`-SkipSource`、`-SkipChecksums`、`-SkipWinget`。
- 本地产物不签名；源码 zip 来自 `git archive HEAD`，不含未提交改动。
- `scripts\build.bat` 是双击/命令行用的包装器。

### 安装包（NSIS）

```powershell
& "C:\Program Files (x86)\NSIS\makensis.exe" "/DAPP_VERSION=1.1.1" "installer\dhcp-lens.nsi"
```

- 输出：仓库根目录 `DHCP-Packet-Analyzer-Setup-<version>.exe`。
- CI 用 tag 版本传 `/DAPP_VERSION`，脚本里的默认值只用于本地。
- 安装包构建细节和文案规则见技能 `installer`。

## 架构地图

| 文件 | 职责 |
| --- | --- |
| `src/main.rs` | 入口、命令行参数、日志与 panic hook、窗口图标 |
| `src/net.rs` | Ethernet / Linux SLL / 裸 IPv4 → IPv4 → UDP/TCP 解包 |
| `src/dhcp.rs` | BOOTP/DHCP 解析（VLAN、option 82/61 等） |
| `src/tftp.rs` | TFTP 解析、RRQ/TID 会话过滤、帧重建 |
| `src/tcp.rs` | 最小 TCP 解析（端口 80/443/8080） |
| `src/capture.rs` | 实时抓包（运行时加载 wpcap/libpcap）、pcap/pcapng 读取与导出 |
| `src/analysis.rs` | 按客户端重组 DORA、TFTP/HTTP 会话、诊断规则 |
| `src/app.rs` | egui 全部界面：顶栏、左中右面板、弹窗 |
| `src/demo.rs` | 7 个内置演示场景 + 生成示例 pcap |
| `src/report.rs` | Markdown 报告 |
| `build.rs` | Windows exe 图标与版本资源（winres） |
| `installer/dhcp-lens.nsi` | NSIS 安装/卸载脚本 |
| `packaging/winget/` | winget 清单与生成脚本 |

数据流：`capture` 产出 `DhcpPacket` / `TftpPacket` / `TcpPacket` → `analysis` 产出 `Flow` / `TftpSession` / `HttpSession` → `app` 渲染、`report` 导出。

## 代码约定

- **界面中文，元数据英文**：UI 文案用中文；`ProductName`/`CompanyName`/`FileDescription` 用英文 `DHCP Packet Analyzer`，避免安装包与 exe 元数据不一致。
- **不要在界面重复显示版本号或标题**；版本只在窗口标题、关于页、安装向导标题出现。
- **纯解析、可测试**：解析函数不要依赖 UI 或全局状态；新协议要能用构造的字节帧做单元测试。
- **时间戳统一用 `f64` epoch 秒**（`capture::now_epoch()`），不要混用 `Duration`。
- **诊断文案要可执行**：`Finding` 里写「看到什么 → 为什么 → 下一步查什么」，不要只给结论。
- **Npcap 不打包、不分发**：只能运行时 `libloading` 加载，未安装时由程序引导用户去官网下载。
- **新增协议按固定管线**：`net.rs` 解包 → 新模块解析 → `capture.rs` 事件/文件读取 → `analysis.rs` 会话与诊断 → `demo.rs` 演示场景 → `app.rs` 卡片 → `report.rs` 报告 → `save_pcap` → 测试 → README。详见技能 `protocol-analysis`。

## 已知坑（务必遵守）

1. **`installer/dhcp-lens.nsi` 必须保留 UTF-8 BOM（`EF BB BF`）**。没有 BOM 时 NSIS 会把中文当 ANSI，安装界面变乱码。用编辑工具改完要复查首字节。
2. **egui 里不要在 `ScrollArea` 内使用 `ProgressBar::desired_width(f32::INFINITY)`**。会产生 NaN 几何，触发 `egui hit_test` 的 `unwrap()` panic，表现为点客户端直接闪退。用默认宽度。
3. **不要删除 `main.rs` 的日志/panic hook**：`%LOCALAPPDATA%\dhcp-lens\app.log` 与 `crash.log` 是排查用户闪退的唯一线索。
4. **测试证书签名的包永远不要发布**。`sign-test.yml` 只用 Actions artifact；发布必须走正式证书。
5. **Release 资产固定 4 个**：安装包、portable zip、source zip、`SHA256SUMS.txt`。winget 清单只作为 Actions artifact 上传，不要塞进 Release 页面。
6. **tag 必须与 `Cargo.toml` 版本一致**，否则 `release.yml` 的 Resolve version 步骤会直接失败。

## 不要提交

`target/`、`dist/`、`*.exe`、`*.zip`、`SHA256SUMS.txt`、`npcap-*.exe`、`ji_guilin.cer`、`ji_guilin.pem`。这些已在 `.gitignore` 中，`git add -A` 前仍要检查。

## 发布

发布流程、签名状态、winget 提交步骤见技能 `release`。当前状态：v1.1.1 已发布；签名仍为 SignPath 测试证书阶段；winget PR #492257 等待合并。
