@echo off
chcp 65001 >nul
setlocal
cd /d "%~dp0"
where python >nul 2>nul
if errorlevel 1 (
  echo [!] Python 3.12+ was not found in PATH.
  echo     Install Python from https://www.python.org/ and enable "Add python.exe to PATH".
  pause
  exit /b 1
)
python -m src_studio %*
if errorlevel 1 (
  echo.
  echo [!] SRC Studio exited with an error. See the message above.
  pause
)
endlocal
