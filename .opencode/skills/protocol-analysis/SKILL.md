---
name: Protocol Analysis
description: 为 DHCP 数据包分析新增协议解析与诊断（解析→会话→界面→报告→导出→演示→测试）
---

# 新增协议解析

## 何时使用

要分析新协议（例如 DHCPv6、NTP、DNS、ARP），或扩展已有 TFTP/HTTP 诊断时。

## 固定管线（按顺序改）

### 1. 解包：`src/net.rs`

- 复用 `from_ethernet` / `from_linux_sll` / `from_raw_ipv4` 得到 `IpPacket`。
- UDP 用 `udp()`，TCP 用 `net::IPPROTO_TCP` + `payload`。
- 不要在这里做协议语义判断，只做三层/四层拆包。

### 2. 解析模块：`src/<proto>.rs`

- 纯函数：`parse(&[u8], ts) -> Option<Packet>`，不碰 UI、不读全局。
- 结构体字段用 `pub`，时间戳 `f64`（epoch 秒），MAC 用 `[u8; 6]`。
- 端口/魔数等常量放模块顶部并 `pub`。
- 需要跨包状态时（如 TFTP 的 TID），单独写 `Filter` 结构，在 `capture.rs` 的抓包循环里持有。

参考实现：`src/tftp.rs`（含会话过滤与帧重建）、`src/tcp.rs`（最小解析）。

### 3. 抓包与文件：`src/capture.rs`

- 在 `CaptureEvent` 增加枚举分支。
- 实时循环里解析并 `send` 事件。
- `CaptureFile` 增加字段；`load_capture_file` 解析对应帧。
- 若支持导出，扩展 `save_pcap`：多协议按时间戳归并，重建链路层帧。
- 注意：`load_capture_file` 在所有协议都为空时才报错，错误文案要列出支持的协议。

### 4. 分析与诊断：`src/analysis.rs`

- 会话结构：`XxxSession`，字段包含两端、关键参数、计数、完成/错误状态。
- `analyze_xxx(packets) -> Vec<XxxSession>`：只做重组，不做文案。
- `diagnose_xxx(...) -> Vec<Finding>`：输出可执行建议，含 `Severity`。
- 把会话挂到 `Flow` 上（参考 `tftp` / `http` 字段），并更新 `analyze_flows` 签名与所有调用点。
- 面向用户的字节/速率格式化复用 `human_bytes`、`rate_text`。

### 5. 界面：`src/app.rs`

- `App` 增加 `xxx_packets` / `xxx_sessions` 字段，在 `rebuild` 里重算。
- 新增 `draw_xxx` 卡片，接入 `central` 的对应流程（客户端详情 / 独立页签）。
- 卡片只展示：状态、两端、关键指标、发现的问题；细节放右侧面板。
- **不要在 `ScrollArea` 里用 `desired_width(f32::INFINITY)`**（见技能 `egui-debug`）。

### 6. 演示数据：`src/demo.rs`

- 新增 `demo_xxx(base)` 场景，保持 MAC/时间线自洽。
- 更新场景数量文案（当前 7 个）和 `demo_has_seven_flows` 测试。
- 演示数据必须能走通「解析 → 会话 → 诊断 → 报告」全链路。

### 7. 报告：`src/report.rs`

- 在对应 flow 段落增加 `### 协议 / 小节`。
- 附录：没有 DHCP 上下文的独立会话也要能出现在报告里。
- 文案保持中文、可执行。

### 8. 文档与截图

- README 增加协议说明与限制（抓包起点、端口、是否重组）。
- 截图：`cargo run --features screenshot` + `EFRAME_SCREENSHOT_TO=docs/screenshot-xxx.png`。

## 测试要求

至少覆盖：

1. 正常报文解析（字段值、长度边界）
2. 截断/畸形报文返回 `None` 而不 panic
3. 会话重组（重传、乱序、缺失起始包）
4. 诊断状态（成功/失败/进行中）
5. 演示数据 → pcap 写出 → 读回一致（若支持导出）

```powershell
cargo test --locked
cargo build --release --locked
```

## 设计约束

- **不要为解析引入新依赖**，现有 `pcap-file`、`sha2`、`chrono` 足够；确需新增要先说明理由。
- 抓包线程不能阻塞 UI；解析失败只记录/忽略，不能 panic。
- 只支持 IPv4 是已知限制，新增 IPv6 要单独评估（`net.rs` 目前只处理 IPv4）。
- HTTP 目前不做流重组，只看每个 TCP 段前 96 字节；扩展时明确写进 README 限制。
