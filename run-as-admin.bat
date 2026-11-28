@echo off
cd /d "%~dp0"
powershell -NoProfile -Command "Start-Process -FilePath '.\dhcp-lens.exe' -WorkingDirectory '%~dp0' -Verb RunAs"
