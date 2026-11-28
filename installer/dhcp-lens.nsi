Unicode true
SetCompressor /SOLID lzma
SetCompressorDictSize 64

!include "MUI2.nsh"
!include "x64.nsh"

!define APP_NAME "DHCP 数据包分析"
!ifndef APP_VERSION
  !define APP_VERSION "1.0.2"
!endif
!define APP_PUBLISHER "DHCP Packet Analyzer"
!define APP_EXE "dhcp-lens.exe"
!define UNINST_KEY "Software\Microsoft\Windows\CurrentVersion\Uninstall\DHCPLens"

Name "${APP_NAME} ${APP_VERSION}"
OutFile "..\DHCP-Packet-Analyzer-Setup-${APP_VERSION}.exe"
InstallDir "$PROGRAMFILES64\DHCP Packet Analyzer"
InstallDirRegKey HKLM "${UNINST_KEY}" "InstallLocation"
RequestExecutionLevel admin
BrandingText "${APP_NAME} v${APP_VERSION}"

VIProductVersion "${APP_VERSION}.0"
VIAddVersionKey /LANG=2052 "ProductName" "DHCP Packet Analyzer"
VIAddVersionKey /LANG=2052 "ProductVersion" "${APP_VERSION}"
VIAddVersionKey /LANG=2052 "CompanyName" "${APP_PUBLISHER}"
VIAddVersionKey /LANG=2052 "FileDescription" "DHCP Packet Analyzer installer"
VIAddVersionKey /LANG=2052 "FileVersion" "${APP_VERSION}.0"
VIAddVersionKey /LANG=2052 "LegalCopyright" "MIT License"

!define MUI_ICON "..\assets\dhcp-lens.ico"
!define MUI_UNICON "..\assets\dhcp-lens.ico"
!define MUI_ABORTWARNING
!define MUI_FINISHPAGE_RUN "$INSTDIR\${APP_EXE}"
!define MUI_FINISHPAGE_RUN_TEXT "启动 DHCP 数据包分析（管理员权限）"
!define MUI_FINISHPAGE_TEXT "安装完成。$\r$\n$\r$\n首次启动会自动检测 Npcap 抓包驱动；如果没有安装，程序内会引导你从官网下载。$\r$\n实时抓包需要管理员权限。"

!insertmacro MUI_PAGE_WELCOME
!insertmacro MUI_PAGE_LICENSE "..\LICENSE"
!insertmacro MUI_PAGE_DIRECTORY
!insertmacro MUI_PAGE_INSTFILES
!insertmacro MUI_PAGE_FINISH

!insertmacro MUI_UNPAGE_CONFIRM
!insertmacro MUI_UNPAGE_INSTFILES

!insertmacro MUI_LANGUAGE "SimpChinese"

Function .onInit
  ${IfNot} ${RunningX64}
    MessageBox MB_ICONSTOP "DHCP 数据包分析仅支持 64 位 Windows。"
    Abort
  ${EndIf}
  SetRegView 64
FunctionEnd

Section "Install"
  SetShellVarContext all
  SetRegView 64
  SetOutPath "$INSTDIR"

  File "..\target\release\dhcp-lens.exe"
  File "..\README.md"
  File "..\LICENSE"
  File "..\run-as-admin.bat"

  SetOutPath "$INSTDIR\docs"
  File "..\docs\dhcp-demo.pcap"
  File "..\docs\screenshot-demo.png"
  File "..\docs\screenshot-file.png"
  File "..\docs\screenshot-empty.png"

  SetOutPath "$INSTDIR\assets"
  File "..\assets\logo-256.png"
  File "..\assets\logo.png"

  SetOutPath "$INSTDIR"
  WriteUninstaller "$INSTDIR\uninstall.exe"

  CreateDirectory "$SMPROGRAMS\${APP_NAME}"
  CreateShortCut "$SMPROGRAMS\${APP_NAME}\${APP_NAME}.lnk" \
    "$INSTDIR\${APP_EXE}" "" "$INSTDIR\${APP_EXE}" 0
  CreateShortCut "$SMPROGRAMS\${APP_NAME}\${APP_NAME}（管理员）.lnk" \
    "$SYSDIR\WindowsPowerShell\v1.0\powershell.exe" \
    "-NoProfile -WindowStyle Hidden -Command $\"Start-Process -FilePath '$INSTDIR\${APP_EXE}' -Verb RunAs$\"" \
    "$INSTDIR\${APP_EXE}" 0
  CreateShortCut "$SMPROGRAMS\${APP_NAME}\卸载 ${APP_NAME}.lnk" "$INSTDIR\uninstall.exe"
  CreateShortCut "$DESKTOP\${APP_NAME}.lnk" \
    "$INSTDIR\${APP_EXE}" "" "$INSTDIR\${APP_EXE}" 0

  WriteRegStr HKLM "${UNINST_KEY}" "DisplayName" "${APP_NAME}"
  WriteRegStr HKLM "${UNINST_KEY}" "DisplayVersion" "${APP_VERSION}"
  WriteRegStr HKLM "${UNINST_KEY}" "Publisher" "${APP_PUBLISHER}"
  WriteRegStr HKLM "${UNINST_KEY}" "DisplayIcon" "$INSTDIR\${APP_EXE}"
  WriteRegStr HKLM "${UNINST_KEY}" "InstallLocation" "$INSTDIR"
  WriteRegStr HKLM "${UNINST_KEY}" "UninstallString" "$\"$INSTDIR\uninstall.exe$\""
  WriteRegDWORD HKLM "${UNINST_KEY}" "NoModify" 1
  WriteRegDWORD HKLM "${UNINST_KEY}" "NoRepair" 1
SectionEnd

Section "Uninstall"
  SetShellVarContext all
  SetRegView 64

  Delete "$DESKTOP\${APP_NAME}.lnk"
  Delete "$SMPROGRAMS\${APP_NAME}\${APP_NAME}.lnk"
  Delete "$SMPROGRAMS\${APP_NAME}\${APP_NAME}（管理员）.lnk"
  Delete "$SMPROGRAMS\${APP_NAME}\卸载 ${APP_NAME}.lnk"
  RMDir "$SMPROGRAMS\${APP_NAME}"

  Delete "$INSTDIR\dhcp-lens.exe"
  Delete "$INSTDIR\README.md"
  Delete "$INSTDIR\LICENSE"
  Delete "$INSTDIR\run-as-admin.bat"
  Delete "$INSTDIR\docs\dhcp-demo.pcap"
  Delete "$INSTDIR\docs\screenshot-demo.png"
  Delete "$INSTDIR\docs\screenshot-file.png"
  Delete "$INSTDIR\docs\screenshot-empty.png"
  RMDir "$INSTDIR\docs"
  Delete "$INSTDIR\assets\logo-256.png"
  Delete "$INSTDIR\assets\logo.png"
  RMDir "$INSTDIR\assets"
  Delete "$INSTDIR\uninstall.exe"
  RMDir "$INSTDIR"

  DeleteRegKey HKLM "${UNINST_KEY}"
SectionEnd
