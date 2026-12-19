# SRC Studio · 猎迹工作台 启动脚本
# 用法：.\run-studio.ps1           启动本地工作台并打开浏览器
#       .\run-studio.ps1 --no-browser --port 8765
$ErrorActionPreference = 'Stop'
try { [Console]::OutputEncoding = [System.Text.UTF8Encoding]::new($false) } catch { }
Set-Location -LiteralPath $PSScriptRoot
$python = Get-Command python -ErrorAction SilentlyContinue
if (-not $python) {
    Write-Host '[!] 未找到 Python 3.12+，请先安装并加入 PATH。' -ForegroundColor Red
    exit 1
}
& $python.Source -m src_studio @args
exit $LASTEXITCODE
