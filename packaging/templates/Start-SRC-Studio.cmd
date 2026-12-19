@echo off
chcp 65001 >nul
cd /d "%~dp0"
start "" "%~dp0SRC-Studio.exe" %*
