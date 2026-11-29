# Generates winget manifests for a release installer.
#
# Usage:
#   .\packaging\winget\generate.ps1 -Version 1.0.3 -InstallerPath ..\DHCP-Packet-Analyzer-Setup-1.0.3.exe
#
# The manifests are written to
#   packaging\winget\JiGuilin.DHCPPacketAnalyzer\<version>\
# and must be submitted to microsoft/winget-pkgs with wingetcreate.

param(
    [Parameter(Mandatory = $true)][string]$Version,
    [Parameter(Mandatory = $true)][string]$InstallerPath,
    [string]$Repository = "JiGuilin/dhcp-packet-analyzer",
    [string]$OutDir = ""
)

$ErrorActionPreference = "Stop"

if (-not (Test-Path $InstallerPath)) {
    throw "Installer not found: $InstallerPath"
}

$installer = Get-Item $InstallerPath
$sha256 = (Get-FileHash $installer.FullName -Algorithm SHA256).Hash

if (-not $OutDir) {
    $OutDir = Join-Path $PSScriptRoot "JiGuilin.DHCPPacketAnalyzer\$Version"
}
New-Item -ItemType Directory -Force $OutDir | Out-Null

$id = "JiGuilin.DHCPPacketAnalyzer"
$url = "https://github.com/$Repository/releases/download/v$Version/$($installer.Name)"
$releaseUrl = "https://github.com/$Repository/releases/tag/v$Version"
$repoUrl = "https://github.com/$Repository"

$versionManifest = @"
PackageIdentifier: $id
PackageVersion: $Version
DefaultLocale: en-US
ManifestType: version
ManifestVersion: 1.6.0
"@

$installerManifest = @"
PackageIdentifier: $id
PackageVersion: $Version
InstallerLocale: zh-CN
Platform:
  - Windows.Desktop
MinimumOSVersion: 10.0.0.0
InstallerType: nullsoft
Scope: machine
InstallModes:
  - interactive
  - silent
  - silentWithProgress
UpgradeBehavior: install
AppsAndFeaturesEntries:
  - DisplayName: DHCP 数据包分析
    Publisher: DHCP Packet Analyzer
    DisplayVersion: $Version
    ProductCode: DHCPLens
Installers:
  - Architecture: x64
    InstallerUrl: $url
    InstallerSha256: $sha256
ManifestType: installer
ManifestVersion: 1.6.0
"@

$enUsManifest = @"
PackageIdentifier: $id
PackageVersion: $Version
PackageLocale: en-US
Publisher: JiGuilin
PublisherUrl: https://github.com/JiGuilin
PublisherSupportUrl: $repoUrl/issues
Author: JiGuilin
PackageName: DHCP Packet Analyzer
PackageUrl: $repoUrl
License: MIT
LicenseUrl: $repoUrl/blob/main/LICENSE
Copyright: Copyright (c) JiGuilin
ShortDescription: DHCP/DORA packet analyzer that shows where a DHCP lease fails.
Description: Opens a pcap or captures live traffic, parses DHCP (DORA) exchanges and presents them as a flowchart with per-step diagnosis, so you can see which step failed, why, and what to check next. Supports pcap export and guided Npcap installation.
Moniker: dhcp-lens
Tags:
  - dhcp
  - dora
  - network
  - analyzer
  - packet-capture
  - pcap
  - troubleshooting
ReleaseNotesUrl: $releaseUrl
ManifestType: defaultLocale
ManifestVersion: 1.6.0
"@

$zhCnManifest = @"
PackageIdentifier: $id
PackageVersion: $Version
PackageLocale: zh-CN
Publisher: JiGuilin
PublisherUrl: https://github.com/JiGuilin
PublisherSupportUrl: $repoUrl/issues
Author: JiGuilin
PackageName: DHCP 数据包分析
PackageUrl: $repoUrl
License: MIT
LicenseUrl: $repoUrl/blob/main/LICENSE
Copyright: Copyright (c) JiGuilin
ShortDescription: 用一张 DORA 流程图告诉你 DHCP 到底卡在哪一步。
Description: 打开 pcap 文件或实时抓包，解析 DHCP（DORA）交互过程，并以流程图形式逐步诊断：哪一步失败、原因是什么、下一步该查什么。支持导出 pcap 和引导安装 Npcap。
Tags:
  - dhcp
  - dora
  - 网络
  - 抓包
  - 排障
ReleaseNotesUrl: $releaseUrl
ManifestType: locale
ManifestVersion: 1.6.0
"@

$utf8 = New-Object System.Text.UTF8Encoding($false)

function Write-Manifest {
    param([string]$Name, [string]$Content)
    $path = Join-Path $OutDir $Name
    [System.IO.File]::WriteAllText($path, $Content.Replace("`r`n", "`n"), $utf8)
    Write-Host "wrote $path"
}

Write-Manifest "$id.yaml" $versionManifest
Write-Manifest "$id.installer.yaml" $installerManifest
Write-Manifest "$id.locale.en-US.yaml" $enUsManifest
Write-Manifest "$id.locale.zh-CN.yaml" $zhCnManifest

Write-Host "InstallerSha256: $sha256"
