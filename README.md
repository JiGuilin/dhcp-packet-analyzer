<p align="center">
  <img src="assets/logo-256.png" width="96" alt="DHCP 数据包分析 logo">
</p>

[![CI](https://github.com/JiGuilin/dhcp-packet-analyzer/actions/workflows/ci.yml/badge.svg)](https://github.com/JiGuilin/dhcp-packet-analyzer/actions/workflows/ci.yml)
[![Release](https://img.shields.io/github/v/release/JiGuilin/dhcp-packet-analyzer)](https://github.com/JiGuilin/dhcp-packet-analyzer/releases/latest)

# DHCP 数据包分析

> 当前版本 **v1.2.0** · 抓一次包，用一张 DORA 流程图告诉你：DHCP 到底卡在哪一步、为什么、下一步查什么。

**下载：** [GitHub Releases](https://github.com/JiGuilin/dhcp-packet-analyzer/releases/latest) · [Code signing policy](#code-signing-policy) · `winget install --id JiGuilin.DHCPPacketAnalyzer -e`

![界面总览](docs/screenshot-demo.png)

---

## 它解决什么问题

DHCP 排障最痛苦的不是抓包，而是“抓到了但看不懂”：

- 客户端一直 169.254 自保留地址，到底是没发 DISCOVER，还是服务器没回 OFFER？
- 服务器说地址池正常，客户端说拿不到地址，中间是谁把包丢了？
- 跨网段、走中继的场景，giaddr、VLAN、单播回程到底哪一环断了？

**DHCP 数据包分析**把 UDP 67/68 的报文按客户端自动重组，画成四步流程图：

**DISCOVER → OFFER → REQUEST → ACK**

哪一步没发生、哪一步超时、哪一步被 NAK，都会用一个红色的 **“卡在这里”** 标出来，并给出：

- 一句人话结论（例如“卡在 OFFER：没有服务器回应”）
- 可能原因（结合中继 giaddr、VLAN、重试次数、多服务器抢答等现场证据）
- 具体排查动作（可以直接照着做）
- 点节点就能看到那一步的原始报文、DHCP 选项和十六进制
- 继续看 PXE 阶段：从 DHCP option 66/67 一路跟踪 TFTP 引导文件下载，定位卡在哪一块
- 一键保存只含 DHCP 的 pcap，交给 Wireshark 或同事继续分析

不需要会写 Wireshark 过滤器，也不需要背 DHCP 报文格式。

---

## 三种使用方式

| 方式 | 适合场景 | 是否需要 Npcap |
| --- | --- | --- |
| **实时抓包** | 在本机复现“拿不到 IP” | 需要（Windows 用 Npcap）+ 管理员权限 |
| **打开 pcap 文件** | 已经用 Wireshark / tcpdump 抓好了包 | 不需要，纯离线分析 |
| **内置演示数据** | 第一次打开、给别人演示、教学 | 不需要，零依赖 |

没有装 Npcap、没有网卡也没关系：点 **「看演示数据」** 立刻能看到 7 个典型场景（正常 / 卡 OFFER / 卡 ACK / NAK / 地址冲突 / 续租 / HTTP Boot）。

---

## 快速开始

### 方式一：安装包（推荐给最终用户）

直接运行 **`DHCP-Packet-Analyzer-Setup-1.2.0.exe`**：

- 安装到 `C:\Program Files\DHCP Packet Analyzer`；
- 自动创建开始菜单、桌面快捷方式，以及「DHCP 数据包分析（管理员）」快捷方式（实时抓包用）；
- 控制面板可正常卸载；
- **不包含 Npcap**（许可证禁止再分发），首次启动由程序引导下载或选择本地安装包；
- 安装包未做代码签名，Windows SmartScreen 提示时点 **「更多信息 → 仍要运行」**。

自己编译安装包（需要 NSIS 3.x，没装可执行 `winget install NSIS.NSIS`）：

```powershell
# 一键：测试 + release 构建 + 安装包 + portable/source zip + SHA256SUMS + winget 清单
.\scripts\build.ps1

# 只要 exe 和安装包
.\scripts\build.ps1 -SkipPortable -SkipSource -SkipChecksums -SkipWinget
```

脚本复刻 `.github/workflows/release.yml` 的步骤，支持 `-SkipTests`、`-SkipInstaller`、`-SkipWinget`、`-OutDir` 等开关。本地产物不签名（签名只在 CI 走 SignPath），源码 zip 来自 `git archive HEAD`，不含未提交改动。也可以手动执行：

```bash
cargo build --release
makensis installer\dhcp-lens.nsi
# 输出：DHCP-Packet-Analyzer-Setup-1.2.0.exe
```

### 方式二：免安装运行（zip）

1. 双击 **`run-as-admin.bat`**（自动弹 UAC，推荐），或右键 `dhcp-lens.exe` → **以管理员身份运行**。
2. 首次启动会自动检查抓包驱动 **Npcap**：
   - 已安装 → 直接选择网卡 → 点 **「开始抓包」**；
   - 没安装 → 自动弹出安装引导，点 **「下载并安装 Npcap」**，从 npcap.com 官方地址下载约 1.3 MB 的安装包并自动调起安装（需在 UAC 里确认发布者为 Nmap Project）。
3. 在客户端复现问题：拔插网线、禁用/启用网卡、`ipconfig /release` + `ipconfig /renew`。
4. 看左侧列表里红色的客户端，中间的流程图会标出卡点。

> 不想装驱动：直接点 **「看演示数据」**，或点 **「打开 pcap 文件」** 选择 Wireshark 保存的 `.pcap` 文件，也可以把文件直接拖进窗口。

> **为什么安装包没有直接内置在 exe 里？**
> Npcap 的许可证明确写着 “may not be redistributed or used in other software without special permission”，免费版还默认限 5 台设备。把安装包打进 exe 属于再分发，所以本工具采用“应用内一键从官网下载”的方式；如果你所在公司有 **Npcap OEM Redistribution License**，可以替换成内置 OEM 安装包并静默安装。
>
> **已经自己下载了 `npcap-1.90.exe`？**
> 把它放在 `dhcp-lens.exe` 同目录（或上一级目录）即可。程序启动时自动扫描同目录的 `npcap-*.exe`，弹窗里会出现「已找到本地安装包」，点「一键安装本地 Npcap」即可离线安装。它不会被塞进 exe，也不会随安装包一起分发（许可证原因）；官方 1.90 的 SHA-256 会自动校验。
>
> 下载失败（代理/内网）时：点「打开官网」手动下载，或点「选择本地安装包」使用你已经下载好的 `npcap-*.exe`。

### 方式三：从源码构建

```bash
# Rust 1.75+（Windows 使用 MSVC 工具链）
cargo build --release
# 产物：target/release/dhcp-lens.exe
```

> 仓库里的 `.cargo/config.toml` 配置了国内镜像（aliyun）。如果你的网络可以直连 crates.io，删掉该文件即可。

### 方式四：命令行

```bash
dhcp-lens                    # 打开空界面
dhcp-lens --demo             # 打开并加载演示数据
dhcp-lens capture.pcap       # 打开并直接分析抓包文件
dhcp-lens --make-demo out.pcap   # 生成一份演示用 pcap（可用 Wireshark 打开）
```

---

## 界面怎么读

![报文详情](docs/screenshot-file.png)

界面分成三栏：

### 左侧 · 客户端

每个 MAC 一行，按“问题优先”排序：

- **红色** = 卡住 / 失败，**黄色** = 等待中 / 多服务器抢答，**绿色** = 四步完成
- 第三行直接写明卡点，例如“卡在 OFFER”“失败于 REQUEST”
- 点一行，中间和右侧立即切到这个客户端

### 中间 · DORA 流程图

四个节点对应 DHCP 四步，节点颜色就是状态：

| 颜色 | 含义 |
| --- | --- |
| 绿色 + 实线箭头 | 已完成 |
| 黄色 | 已发出，正在等回应（5 秒内） |
| 红色 + 虚线箭头 | 卡住 / 超时 / 失败，节点上方会出现“卡在这里” |
| 灰色 | 还没发生 |

节点里还能直接看到关键信息：客户端重试了几次、服务器给了哪个地址、租期多久、这一步发生在第几毫秒。

流程图下方是 **可能原因 / 怎么排查 / 证据线索**，以及 **复制诊断结果** 和 **导出 Markdown 报告**。

### 右侧 · 报文详情

点流程图里的任意节点，右侧会列出这一步抓到的报文：

- 再点一条报文，可以看到完整字段：源/目的 IP 和端口、xid、ciaddr/yiaddr/giaddr、hops、flags、VLAN、来源（实时/文件/演示）
- DHCP 选项逐条展开：消息类型、服务器标识、请求 IP、租期、网关、DNS、客户端标识（option 61）、中继信息（option 82）……
- 最下面可以展开 **原始报文（十六进制）**，带 ASCII 对照，支持一键复制

如果某个节点是卡点、没有报文，右侧会明确写“没有报文 = 卡点”，并提供 **“查看上一步的报文”** 按钮；NAK / DECLINE 这类不属于四步的报文会单独列在“附加报文（失败原因）”里。

---

## 卡点判断规则

工具只认一条主线：**DISCOVER → OFFER → REQUEST → ACK**。

```mermaid
flowchart TD
    S([抓到某个客户端的 DHCP 报文]) --> D{有 DISCOVER?}
    D -- 没有 --> D0[客户端没发请求<br/>查网卡/链路/VLAN/系统 DHCP 服务]
    D -- 有 --> O{有 OFFER?}
    O -- 没有 --> O0[【卡在 OFFER】<br/>服务器没响应]
    O -- 有 --> R{有 REQUEST?}
    R -- 没有 --> R0[【卡在 REQUEST】<br/>客户端没确认]
    R -- 有 --> N{有 NAK?}
    N -- 有 --> N1{NAK 来自选中的服务器?}
    N1 -- 是 --> N0[【被服务器拒绝】<br/>地址不属于本网段 / 租约冲突]
    N1 -- 否（已经收到 ACK） --> OK2[分配成功，但网内有多台 DHCP 服务器]
    N -- 没有 --> A{有 ACK?}
    A -- 有 --> OK[分配成功]
    A -- 没有 --> A0[【卡在 ACK】<br/>服务器没最终确认]
```

正常情况下，四步在 1 秒内完成：

```mermaid
sequenceDiagram
    participant C as 客户端
    participant S as DHCP 服务器
    C->>S: DISCOVER（广播：我需要 IP）
    S->>C: OFFER（这个地址给你，含网关/DNS/租期）
    C->>S: REQUEST（我就要这个地址）
    S->>C: ACK（确认租约，客户端开始使用）
```

> **判定阈值**：最后一条报文之后超过 **5 秒** 没有下一步，就判定为“卡住”。5 秒以内显示“等待中”，避免刚发出请求就误报。

### 七种结论与优先排查项

| 结论 | 典型现象 | 优先检查 |
| --- | --- | --- |
| **卡在 OFFER** | DISCOVER 重试多次，没有任何 OFFER | ① 服务器 DHCP 服务/作用域/地址池 ② 是否跨广播域且没配中继 ③ 交换机 DHCP Snooping 信任口、ACL 是否放行 UDP 67 ④ 中继 giaddr 到服务器的路由 |
| **卡在 REQUEST** | 有 OFFER，客户端不确认 | ① 客户端是否真的收到 OFFER（单播回程是否被拦）② 地址是否被静态占用（ARP 探测冲突）③ 是否有多台 DHCP 服务器抢答 ④ 客户端 DHCP Client 服务 |
| **卡在 ACK** | REQUEST 发了，没有 ACK/NAK | ① 服务器租约库/数据库是否正常 ② 单播 ACK 回程路由/ACL ③ server identifier 是否指向当前服务器 ④ 抓包点是否只看到单向流量 |
| **被 NAK** | 服务器回 DHCPNAK，且没有别的服务器回 ACK | ① 请求的 IP 是否属于本网段（换过 VLAN/网络）② 租约是否过期/被回收 ③ 地址是否被标记冲突 |
| **多服务器抢答** | 同一个 xid 里两台以上服务器回 OFFER；没被选中的那台也回 ACK，甚至被第三台回 NAK | ① 按 server identifier 的 IP 逐台定位（交换机 MAC 地址表 → 端口）② 关掉私接路由器/AP 和虚拟机 vmnet 的 DHCP ③ 接入交换机开 DHCP Snooping，只信任上联口 ④ 确实要两台就做 split scope / 故障转移 |
| **地址冲突** | 客户端收到 OFFER 后发 DECLINE | ① 是否有静态 IP 占了地址池 ② 扫描器/虚拟机/残留 ARP ③ 地址池是否排除了网关、服务器等固定地址 |
| **分配成功** | 四步完整，收到 ACK | DHCP 已经成功；如果仍不能上网，继续查网关、ARP、DNS |

工具还会把这些“现场证据”放进诊断卡片：

- 经过中继：`giaddr`、`hops`
- VLAN 标签
- DISCOVER 重试次数和各次时间点
- 客户端请求的 IP（option 50）
- 是否同时收到多台服务器的 OFFER（列出每台服务器给的地址）
- 多服务器抢答明细：谁没被选中却也回了 ACK / NAK，以及 NAK 的原因文本
- 客户端要求广播回复（flags）
- 客户端厂商类别、主机名

---

## PXE 启动 / TFTP

PXE 启动失败经常发生在 DHCP 之后：客户端已经拿到地址，但下载引导文件这一步没有任何提示。

![PXE 启动分析](docs/screenshot-pxe.png)

工具会把两个阶段串起来看：

- 从 DHCP ACK 里取 **option 66**（TFTP 服务器）和 **option 67**（引导文件名）
- 自动识别 TFTP 的 RRQ / OACK / DATA / ACK / ERROR，包括服务器协商出来的临时端口
- 统计传输大小、块数、耗时、平均速率、重复块
- 校验实际请求的文件名是否和 option 67 一致
- 给出卡点结论：没有响应、服务器报错、传输停滞、文件不完整、文件名不一致

常见结论：

| 现象 | 结论 |
| --- | --- |
| RRQ 之后没有任何回包 | TFTP 服务未启动 / 防火墙拦了 UDP 69 / 服务器地址不对 |
| 收到 ERROR | 按错误码解释：文件不存在、权限不足、磁盘满等 |
| 传输中途长时间没有新块 | 丢包、限速，或者客户端已经放弃 |
| 重复块很多 | ACK 丢失或链路抖动，重传会明显拖慢启动 |
| 收到的字节数少于 tsize | 文件被截断 |
| 请求的文件名和 option 67 不一致 | 引导程序或 DHCP 配置不一致 |

### HTTP Boot

UEFI 客户端也常用 HTTP 启动：DHCP 的 option 67 直接是 `http://` 或 `https://` 地址。工具会：

- 识别 option 67 的 URL、主机和端口
- 跟踪对应的 TCP 连接：SYN / SYN-ACK / RST、HTTP 请求行和状态行
- 给出结论：握手无响应、连接被重置、4xx/5xx、地址或端口和 URL 不一致

![HTTP Boot 分析](docs/screenshot-http.png)

> 抓包从 TCP 连接中途开始、或服务端不在 80/443/8080 端口时，只能看到部分信息。

TFTP 会话显示在对应客户端的 DORA 流程图下方；如果抓包里只有 TFTP 没有 DHCP，会单独列出会话。

---

## 导出诊断报告

点 **「导出报告」** 会生成一份 Markdown：

- 会话总览表（客户端、MAC、状态、卡点、分配地址、结论）
- 每个会话的 DORA 四步表
- 可能原因、排查建议、证据
- 完整报文明细（时间、方向、源/目的、摘要）

可以直接贴到工单、聊天窗口或运维文档里。

### 保存 pcap（只含 DHCP）

点 **「保存 pcap」** 会把当前抓到的 DHCP 报文导出成一个标准 `.pcap`：

- **只包含 DHCP（UDP 67/68）**，不会把网页、视频等普通流量写进去；
- 保留原始时间戳、VLAN 标签、MAC/IP/端口和完整 DHCP 选项；
- 可直接用 Wireshark 打开，或发给同事继续分析；
- 实时抓包、pcap 文件分析、演示数据都可以保存。

---

## 项目结构

```
dhcp-lens/
├─ src/
│  ├─ main.rs       程序入口 / 命令行参数
│  ├─ dhcp.rs       BOOTP/DHCP 报文解析（含 VLAN、option 82、option 61）
│  ├─ analysis.rs   按客户端重组 DORA + 卡点诊断规则
│  ├─ capture.rs    实时抓包（动态加载 wpcap/libpcap）+ pcap/pcapng 读取
│  ├─ demo.rs       6 个内置演示场景 + 生成示例 pcap
│  ├─ app.rs        egui 界面（流程图、详情、报告按钮）
│  └─ report.rs     Markdown 报告生成
├─ docs/            截图、示例 pcap
├─ assets/          logo.png / logo-256.png / dhcp-lens.ico
├─ tools/
│  └─ make_icon.py  用 Pillow 重新生成 logo 和多尺寸 ico
├─ build.rs         Windows exe 图标/版本资源（winres）
├─ Cargo.toml
└─ .cargo/config.toml   国内 crates.io 镜像（可删）
```

技术要点：

- **纯 Rust 解析**：不依赖 libpcap 的数据结构，自己解析 Ethernet / IPv4 / UDP / BOOTP，兼容 802.1Q VLAN。
- **实时抓包零编译期依赖**：运行时用 `libloading` 加载 `wpcap.dll` / `libpcap.so`，用户只需要装 Npcap，不需要 WinPcap SDK。
- **界面用 egui/eframe**：单 exe、无 WebView、无运行时依赖，字体从系统加载（微软雅黑/苹方/Noto CJK）。

---

## CI / 自动发布

仓库包含三个 GitHub Actions 工作流：

- `.github/workflows/ci.yml`：push / PR 自动跑 `cargo test`、`cargo build --release`，并用 NSIS 构建安装包，上传 Actions artifact。
- `.github/workflows/release.yml`：推送 `v*` tag 时构建并发布 GitHub Release。配置了 SignPath 变量后会先签名再发布；未配置时发布未签名版。
- `.github/workflows/sign-test.yml`：手动运行，构建安装包并用 SignPath 测试证书签名，产物只上传到 Actions artifact，不创建 Release。该工作流通过 SignPath REST API 直接提交（不需要 Trusted Build System），仅用于验证签名链路；正式发布仍走 GitHub connector。

SignPath 配置（仓库 Settings → Secrets and variables → Actions）：

Variables：

- `SIGNPATH_ORGANIZATION_ID`
- `SIGNPATH_PROJECT_SLUG`
- `SIGNPATH_TEST_SIGNING_POLICY_SLUG`
- `SIGNPATH_TEST_ARTIFACT_CONFIG_SLUG`
- `SIGNPATH_RELEASE_SIGNING_POLICY_SLUG`
- `SIGNPATH_RELEASE_ARTIFACT_CONFIG_SLUG`

Secret：

- `SIGNPATH_API_TOKEN`

测试流程：先在 SignPath 里创建项目/证书/签名策略，填好 `SIGNPATH_TEST_*` 变量，然后手动运行 **SignPath Test**，从 Actions 下载签名后的安装包验证。正式发布时把 `SIGNPATH_RELEASE_*` 指向 Foundation 证书对应的策略即可。

发版流程：

1. 修改 `Cargo.toml` 里的 `version`；
2. 提交；
3. 打 tag：`git tag vX.Y.Z`；
4. 推送 tag：`git push origin vX.Y.Z`。

安装包脚本里的默认版本只用于本地构建，CI 会用 tag 版本自动覆盖。

## winget

Windows 用户可以直接安装：

```powershell
winget install --id JiGuilin.DHCPPacketAnalyzer -e
```

清单在 `packaging/winget/JiGuilin.DHCPPacketAnalyzer/<version>/`，由 `packaging/winget/generate.ps1` 根据安装包自动生成（版本号、SHA256、下载地址）。

发布新版本时：

1. Release 工作流会自动生成 `winget-manifests-<version>`，作为 Actions artifact 上传（不放进 Release 页面，避免干扰普通用户）
2. 也可以本地重新生成：

   ```powershell
   .\packaging\winget\generate.ps1 -Version 1.0.3 -InstallerPath "DHCP-Packet-Analyzer-Setup-1.0.3.exe"
   ```

3. 提交到 [winget-pkgs](https://github.com/microsoft/winget-pkgs)：

   ```powershell
   wingetcreate submit "packaging\winget\JiGuilin.DHCPPacketAnalyzer\1.0.3" --prtitle "Update JiGuilin.DHCPPacketAnalyzer to 1.0.3"
   ```

## 开发与测试

```bash
cargo test          # 11 个单元测试：解析、VLAN、演示数据、诊断状态机（含多服务器抢答）、pcap / pcapng 往返
cargo run -- --demo # 开发模式直接看界面
```

测试覆盖：

- 构造 DHCP DISCOVER / OFFER 并解析
- 带 VLAN 的以太网帧解析
- “卡在 OFFER”判定与重试次数
- 正常 DORA、NAK、等待中状态
- 演示数据 → pcap 文件 → 再读回来
- pcapng 微秒时间戳（if_tsresol）换算

---

## 开始抓包后一个客户端都没有？

先看顶部状态：**网卡 N 帧 · DHCP M 个**。

| 现象 | 说明 | 处理 |
| --- | --- | --- |
| 网卡 0 帧 | 网卡没收到任何流量 | 选错网卡（用 `ipconfig` 看当前上网的网卡），或该网卡没连接 |
| 帧数在涨、DHCP 为 0 | 有流量，但当前没有客户端申请地址 | 点 **「重新获取 IP」**，程序会对所选网卡执行 release + renew，立刻产生一次完整 DORA |
| DHCP > 0、客户端仍为 0 | 界面还没刷新 | 等 1 秒；还不行就把 pcap 保存下来反馈 |

「重新获取 IP」只对当前选中的网卡执行，**会短暂断网**，需要管理员权限。也可以手动：

```powershell
ipconfig /release
ipconfig /renew
```

工具只显示 DHCP（UDP 67/68），网页、视频等普通流量不会出现在左侧。

> 网卡下拉默认会隐藏 **Hyper-V / WAN Miniport / Loopback / 无 IPv4** 的虚拟网卡，并把默认路由所在网卡标成 **「● 当前上网」** 自动选中。要抓虚拟网卡（Hyper-V / VPN / WSL）时，打开下拉顶部的 **「显示全部网卡」** 即可。

---

## 启动时看不到网卡？

这几乎都是**抓包驱动没加载**，而不是网卡坏了。程序会在启动时自动检测，并按下面的顺序加载：

1. `C:\Windows\System32\Npcap\wpcap.dll`（Npcap 默认的“原生模式”）
2. `wpcap.dll`（WinPcap 兼容模式 / PATH）
3. `C:\Windows\System32\wpcap.dll`

排查顺序：

```powershell
# 1. 看 Npcap 是否安装
Test-Path $env:SystemRoot\System32\Npcap\wpcap.dll
Test-Path $env:SystemRoot\System32\wpcap.dll

# 2. 看驱动服务是否在运行（需要管理员）
Get-Service npcap
```

- 文件不存在：程序里点「安装 Npcap」，按引导一键下载安装。
- 服务没运行：管理员执行 `net start npcap`，然后点「重新检测」。
- 都正常但仍列不出网卡：用管理员身份运行 `run-as-admin.bat`，再点「重新检测」。
- 公司内网下载失败：点「打开官网」手动下载，再点「选择本地安装包」。

---

## Code signing policy

Free code signing provided by [SignPath.io](https://about.signpath.io), certificate by [SignPath Foundation](https://signpath.org).

- Committers and reviewers: [@JiGuilin](https://github.com/JiGuilin)
- Approvers: [@JiGuilin](https://github.com/JiGuilin) — every signing request requires explicit approval.
- Signed artifacts: Windows installer `DHCP-Packet-Analyzer-Setup-*.exe`, built by GitHub Actions from this repository. Only CI-built artifacts are submitted for signing.
- Privacy: This program does not collect telemetry. It will not transfer any information to other networked systems unless specifically requested by the user (for example, downloading the optional Npcap driver from npcap.com).

## 已知限制

- 实时抓包只支持 **IPv4 DHCP**（UDP 67/68），不支持 DHCPv6。
- Windows 实时抓包需要 **Npcap + 管理员权限**。受 Npcap 许可证限制，安装包不内置，首次使用由程序引导从官网下载（或选择本地安装包）。
- 同一 MAC 的多次请求只分析 **最近一次事务（xid）**，历史报文仍保留在详情和报告里。
- “卡住”阈值固定为 5 秒，可在 `src/analysis.rs` 的 `STUCK_AFTER_SECS` 调整。
- 本工具只做“看包 + 给建议”，不会修改任何网络配置。

---

## License

MIT
