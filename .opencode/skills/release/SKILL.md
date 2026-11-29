---
name: Release
description: 发布 DHCP 数据包分析新版本：改版本、本地验证、打 tag、检查 Release 资产、提交 winget 清单
---

# 发布新版本

## 何时使用

用户要求「发版 / 打 tag / 发布 vX.Y.Z / 更新 winget」时。

## 1. 统一版本号

按顺序检查：

1. `Cargo.toml` 的 `version`（唯一源头）
2. `installer/dhcp-lens.nsi` 的 `!ifndef APP_VERSION` 默认值（仅本地兜底）
3. `README.md` 中出现的版本、安装包文件名（简介、下载命令、CI 说明）
4. `packaging/winget/JiGuilin.DHCPPacketAnalyzer/<version>/` 是否需要新增目录（可稍后由脚本生成）

不要改 `target/`、`dist/` 里的产物。

## 2. 本地验证

```powershell
cargo test --locked
cargo build --release --locked

& "C:\Program Files (x86)\NSIS\makensis.exe" `
  "/DAPP_VERSION=<version>" "installer\dhcp-lens.nsi"
if ($LASTEXITCODE -ne 0) { throw "makensis failed" }
```

构建后核对元数据：

```powershell
(Get-Item "DHCP-Packet-Analyzer-Setup-<version>.exe").VersionInfo |
  Select-Object FileVersion, ProductVersion, ProductName, CompanyName, FileDescription
```

期望：`FileVersion=<version>.0`、`ProductVersion=<version>`、`ProductName=DHCP Packet Analyzer`。

## 3. 提交并打 tag

```powershell
git add -A
git status --short          # 确认没有 exe/zip/证书
git commit -m "release: v<version>"
git push origin main
git tag v<version>
git push origin v<version>
```

- tag 必须是 `v` + `Cargo.toml` 版本，否则 Release 工作流会报 `Tag ... does not match Cargo.toml version`。
- 不能用 GitHub MCP 创建 tag；这一步必须用本地 git 或网页。

## 4. 观察 Release 工作流

`.github/workflows/release.yml` 会依次：

1. 校验 tag 与版本
2. `cargo test --locked` + `cargo build --release --locked`
3. 构建 NSIS 安装包
4. 若配置了 `SIGNPATH_RELEASE_SIGNING_POLICY_SLUG`，走 SignPath 签名并替换安装包
5. 生成 portable zip（exe + README/LICENSE/run-as-admin.bat/docs/assets）
6. `git archive` 生成 source zip
7. 生成 `SHA256SUMS.txt`（小写 SHA256）
8. 用 `packaging/winget/generate.ps1` 生成 winget 清单，作为 Actions artifact 上传
9. 发布 Release，资产固定 4 个

```powershell
gh run list --repo JiGuilin/dhcp-packet-analyzer --limit 3
gh run watch <run-id> --repo JiGuilin/dhcp-packet-analyzer --exit-status
```

失败常见原因：

- tag 与 Cargo 版本不一致
- `fail_on_unmatched_files`：安装包/zip 文件名与 workflow 里的模式不一致
- 配了签名变量但策略/证书不可用

## 5. 检查发布结果

- Release 页面只有 4 个资产：Setup exe、portable zip、source zip、SHA256SUMS.txt
- 下载安装包，核对 `SHA256SUMS.txt` 里的哈希
- 安装包签名状态（若已启用正式签名）：

```powershell
Get-AuthenticodeSignature .\DHCP-Packet-Analyzer-Setup-<version>.exe |
  Format-List Status, SignerCertificate
```

未启用签名时状态为 `NotSigned`，属预期；**不要**用测试证书签名的包替换发布资产。

## 6. 提交 winget 更新

只用最新版本提交，避免重复 PR。

```powershell
# 清单来自 Release 的 artifact，或用脚本本地生成
.\packaging\winget\generate.ps1 -Version <version> `
  -InstallerPath "DHCP-Packet-Analyzer-Setup-<version>.exe"

winget validate --manifest "packaging\winget\JiGuilin.DHCPPacketAnalyzer\<version>"
wingetcreate submit "packaging\winget\JiGuilin.DHCPPacketAnalyzer\<version>" `
  --prtitle "Update JiGuilin.DHCPPacketAnalyzer to <version>"
```

- `generate.ps1` 会写入版本、下载 URL、`InstallerSha256`，必须与 Release 安装包一致。
- PR 提交后需要 winget 社区版主合并，通常 1～3 个工作日；不要重复开 PR。
- 合并后验证：`winget install --id JiGuilin.DHCPPacketAnalyzer -e`。

## 7. 发布后

- 确认 README 徽章与版本描述正确
- 旧版本的 winget PR 若仍未合并，关闭并说明由新版本取代
- 若本次修了安装包/解析逻辑，补一条简短更新说明
