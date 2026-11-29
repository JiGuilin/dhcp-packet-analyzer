---
name: Egui Debug
description: 排查 egui/eframe 界面崩溃、布局异常与闪退，读取 app.log/crash.log 并复现验证
---

# egui 界面排查

## 何时使用

用户反馈「点某个客户端就闪退」「界面空白/错位」「滚动卡死」，或修改 `app.rs` 布局后需要自测时。

## 1. 先读日志

GUI 程序没有控制台，日志在：

```
%LOCALAPPDATA%\dhcp-lens\app.log
%LOCALAPPDATA%\dhcp-lens\crash.log
```

```powershell
Get-Content "$env:LOCALAPPDATA\dhcp-lens\app.log" -Tail 40
Get-Content "$env:LOCALAPPDATA\dhcp-lens\crash.log" -Tail 80
```

`app.log` 记录启动版本、`load_demo`、`select_flow <mac>`；最后一行通常就是触发崩溃的操作。`crash.log` 含 panic 信息和回溯。

不要删除 `main.rs` 里的 `log_line` / `install_panic_hook`。

## 2. 已知崩溃模式

### NaN / 无限几何 → `hit_test.rs` unwrap

症状：

```
panicked at egui-0.27.2/src/hit_test.rs:265:71:
called `Option::unwrap()` on a `None` value
```

原因：`ProgressBar::desired_width(f32::INFINITY)` 放在 `ScrollArea` 内，宽度计算成 `inf`/`NaN`；egui 用 `==` 比较矩形，`NaN != NaN`，查表失败后 `unwrap()` panic。

修复：去掉 `.desired_width(f32::INFINITY)`，用默认宽度；需要占满时用 `ui.available_width()` 并做有限值保护。

只有带 TFTP 会话的客户端会显示进度条，所以表现为「点某一个客户端才崩」。

### 滚动区域嵌套

所有 `egui::ScrollArea::vertical()` 已加 `.drag_to_scroll(false)`，避免拖动内容时误触发滚动/命中测试异常。新增滚动区域保持同样设置。

## 3. 复现

```powershell
cargo run -- --demo
```

依次点击左侧每个客户端，重点点带 TFTP/HTTP 卡片的场景（演示数据里的 PXE 客户端）。进程应保持存活。

也可以直接用命令行加载文件：

```powershell
cargo run -- docs\dhcp-demo.pcap
```

## 4. 验证修复

1. `cargo build` 通过
2. `cargo test --locked` 通过
3. 手动/自动化点击所有演示客户端，进程不退出
4. 再查看 `crash.log` 没有新增记录（可先记录文件修改时间）

```powershell
(Get-Item "$env:LOCALAPPDATA\dhcp-lens\crash.log" -ErrorAction SilentlyContinue).LastWriteTime
```

## 5. 截图回归

改了布局后生成截图对比：

```powershell
$env:EFRAME_SCREENSHOT_TO="docs\screenshot-demo.png"
cargo run --features screenshot -- --demo
```

需要 `screenshot` feature（`eframe/__screenshot`）。截图文件应与 `docs/` 中现有风格一致，中文不出现方块/乱码。

## 布局约定

- 窗口最小 1200×700，默认 1400×880；新增面板要考虑最小宽度。
- 卡片内文字用 `ui.label`/`RichText`，不要硬编码像素宽度。
- 长文本用 `ui.add(egui::Label::new(...).wrap())`，避免撑破布局。
- 弹窗（Npcap 向导、续租确认）用 `egui::Window`，关闭时清理对应状态字段。
