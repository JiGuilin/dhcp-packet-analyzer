---
name: Installer
description: 修改和构建 NSIS 安装包：页面文案、版本元数据、UTF-8 BOM、静默安装与产物验证
---

# NSIS 安装包

## 何时使用

改安装/卸载向导文案、页面标题、版本资源，或排查安装包乱码、元数据不一致时。

文件：`installer/dhcp-lens.nsi`（NSIS 3.10，`Unicode true`，MUI2）。

## 铁律：保留 UTF-8 BOM

脚本开头必须是 `EF BB BF`。编辑工具可能把 BOM 丢掉，改完立刻检查：

```powershell
$b=[IO.File]::ReadAllBytes("installer\dhcp-lens.nsi")
"BOM: {0:X2} {1:X2} {2:X2}" -f $b[0],$b[1],$b[2]
```

应为 `BOM: EF BB BF`。若丢失，重新加回（不要用 `Set-Content` 整体重写）：

```powershell
$p="installer\dhcp-lens.nsi"
$b=[IO.File]::ReadAllBytes($p)
if (-not ($b[0] -eq 0xEF -and $b[1] -eq 0xBB -and $b[2] -eq 0xBF)) {
  $bom=[byte[]](0xEF,0xBB,0xBF)
  [IO.File]::WriteAllBytes($p, $bom + $b)
}
```

没有 BOM 的症状：中文全部变成 `æ•°æ®åŒ…åˆ†æž` 之类的乱码。

## 元数据规则

| 键 | 值 |
| --- | --- |
| `Name` | `DHCP 数据包分析 <version>`（窗口标题，中文） |
| `ProductName` | `DHCP Packet Analyzer` |
| `CompanyName` | `DHCP Packet Analyzer` |
| `FileDescription` | `DHCP Packet Analyzer installer` |
| `FileVersion` | `${APP_VERSION}.0` |
| `ProductVersion` | `${APP_VERSION}` |
| `LegalCopyright` | `MIT License` |

- 版本来自 `!ifndef APP_VERSION` 默认值，CI 用 `/DAPP_VERSION=` 覆盖。
- 安装目录 `$PROGRAMFILES64\DHCP Packet Analyzer`，卸载键 `Software\Microsoft\Windows\CurrentVersion\Uninstall\DHCPLens`。
- 必须 `RequestExecutionLevel admin`（写 Program Files + 卸载项）。

## 文案去重

MUI2 的页面标题和副标题来自语言文件，只在页面上改 `MUI_*PAGE_TEXT_*` 会残留重复。正确做法：

- 页面内正文：`MUI_WELCOMEPAGE_TITLE/TEXT`、`MUI_LICENSEPAGE_TEXT_TOP/BOTTOM`、`MUI_DIRECTORYPAGE_TEXT_TOP`、`MUI_FINISHPAGE_TITLE/TEXT/RUN_TEXT`、`MUI_UNCONFIRMPAGE_TEXT_TOP`。
- 页面顶部标题/副标题：在插入页面宏之前临时定义，宏会自己取消定义：

```nsis
!define MUI_PAGE_HEADER_TEXT "许可证协议"
!define MUI_PAGE_HEADER_SUBTEXT "请阅读以下许可条款。"
!insertmacro MUI_PAGE_LICENSE "..\LICENSE"
```

已覆盖的页面：LICENSE、DIRECTORY、INSTFILES、UNPAGE_CONFIRM、UNPAGE_INSTFILES。

- 退出确认：`MUI_ABORTWARNING_TEXT` / `MUI_UNABORTWARNING_TEXT`。
- 不要加 `BrandingText`（会多出一行重复文案）。
- 允许保留的中文标题：安装窗口标题、控制面板「程序和功能」条目。

## 构建

```powershell
& "C:\Program Files (x86)\NSIS\makensis.exe" `
  "/DAPP_VERSION=<version>" "installer\dhcp-lens.nsi"
```

产物：仓库根目录 `DHCP-Packet-Analyzer-Setup-<version>.exe`。

若本机没有 NSIS：`choco install nsis -y`，或使用 `%TEMP%\nsis-3.10\...\makensis.exe`。

## 验证清单

1. 版本资源：

```powershell
(Get-Item "DHCP-Packet-Analyzer-Setup-<version>.exe").VersionInfo |
  Select-Object FileVersion,ProductVersion,ProductName,CompanyName,FileDescription
```

2. 解包检查内嵌 exe（7-Zip）：

```powershell
& "C:\Program Files\7-Zip\7z.exe" x "DHCP-Packet-Analyzer-Setup-<version>.exe" "-o$env:TEMP\nsis-check" -y
```

确认 `dhcp-lens.exe` 存在且版本正确；签名只在正式发布时处理。

3. 静默安装（管理员 PowerShell）：

```powershell
Start-Process ".\DHCP-Packet-Analyzer-Setup-<version>.exe" -ArgumentList "/S" -Wait
Test-Path "$env:ProgramFiles\DHCP Packet Analyzer\dhcp-lens.exe"
```

4. 卸载：控制面板或 `Uninstall.exe /S`，确认目录与开始菜单项被清理。

## 常见错误

- 乱码 → BOM 丢失
- 页面标题重复 → 只改了正文变量，没改 `MUI_PAGE_HEADER_*`
- `makensis` 报找不到 `LICENSE`/图标 → 工作目录必须是仓库根目录
- 安装包元数据与 exe 不一致 → 检查 `build.rs` 与 `.nsi` 是否都用了英文 ProductName
