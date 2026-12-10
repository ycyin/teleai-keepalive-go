@echo off
chcp 65001 >nul
cd /d "%~dp0"
echo Starting TeleAgent Go (close this window to exit)...
"TeleAgentGo.exe"
pause
