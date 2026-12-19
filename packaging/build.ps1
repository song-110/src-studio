# SRC Studio Windows 发行版构建
# 用法：
#   .\packaging\build.ps1              # 缺 PyInstaller 时自动安装，并生成 dist\SRC-Studio-Windows-x64.zip
#   .\packaging\build.ps1 -SkipInstall # 已安装 PyInstaller 时跳过检查
param(
    [switch]$SkipInstall,
    [switch]$NoZip
)
$ErrorActionPreference = 'Stop'
$root = Split-Path -Parent $PSScriptRoot
Set-Location -LiteralPath $root
try { [Console]::OutputEncoding = [System.Text.UTF8Encoding]::new($false) } catch { }

if (-not $SkipInstall) {
    & python -c "import PyInstaller" 2>$null
    if ($LASTEXITCODE -ne 0) {
        Write-Host '[build] 安装 PyInstaller（仅构建机需要）…'
        & python -m pip install --disable-pip-version-check 'pyinstaller>=6.0'
        if ($LASTEXITCODE -ne 0) { throw 'PyInstaller 安装失败' }
    }
}

& python packaging\make_icon.py
if ($LASTEXITCODE -ne 0) { throw '图标生成失败' }

Write-Host '[build] PyInstaller 打包中…'
& python -m PyInstaller --noconfirm --clean --distpath dist --workpath build\src-studio packaging\src-studio.spec
if ($LASTEXITCODE -ne 0) { throw 'PyInstaller 构建失败' }

$dist = Join-Path $root 'dist\SRC-Studio'
if (-not (Test-Path (Join-Path $dist 'SRC-Studio.exe'))) { throw '未找到 dist\SRC-Studio\SRC-Studio.exe' }

Write-Host '[build] 准备工作区模板（不含任何真实范围/报告/日志）…'
foreach ($dir in @('config', 'data\wordlists', 'data\targets', 'data\runs', 'logs', 'reports')) {
    New-Item -ItemType Directory -Force -Path (Join-Path $dist $dir) | Out-Null
}
Copy-Item -LiteralPath 'packaging\templates\workspace\config\settings.yaml' -Destination (Join-Path $dist 'config\settings.yaml') -Force
Copy-Item -LiteralPath 'packaging\templates\workspace\config\scope.yaml' -Destination (Join-Path $dist 'config\scope.yaml') -Force
Copy-Item -LiteralPath 'packaging\templates\workspace\config\scope.example.yaml' -Destination (Join-Path $dist 'config\scope.example.yaml') -Force
Copy-Item -LiteralPath 'packaging\templates\workspace\config\scope.lab.yaml' -Destination (Join-Path $dist 'config\scope.lab.yaml') -Force
Copy-Item -LiteralPath 'config\fingerprints.yaml' -Destination (Join-Path $dist 'config\fingerprints.yaml') -Force
Copy-Item -Path 'data\wordlists\*' -Destination (Join-Path $dist 'data\wordlists') -Force
Copy-Item -LiteralPath 'packaging\templates\workspace\data\targets\example.txt' -Destination (Join-Path $dist 'data\targets\example.txt') -Force
# PyInstaller 6 把 datas 放在 _internal 下；顶层另放一份可读副本，方便用户直接阅读/维护。
# 先确保目标目录存在，避免 Copy-Item 在目标不存在时把目录名当成文件。
foreach ($dir in @('workflows', 'knowledge')) {
    $destDir = Join-Path $dist $dir
    if (Test-Path $destDir -PathType Leaf) { Remove-Item -LiteralPath $destDir -Force }
    New-Item -ItemType Directory -Force -Path $destDir | Out-Null
}
Copy-Item -Path 'workflows\*' -Destination (Join-Path $dist 'workflows') -Recurse -Force
Copy-Item -Path 'knowledge\*' -Destination (Join-Path $dist 'knowledge') -Recurse -Force
Copy-Item -LiteralPath 'docs\产品\SRC-Studio-使用说明.md' -Destination (Join-Path $dist '使用说明.md') -Force
Copy-Item -LiteralPath 'packaging\templates\Start-SRC-Studio.cmd' -Destination (Join-Path $dist 'Start-SRC-Studio.cmd') -Force

# DSH 插件副本：projectRoot 留空，插件会相对自身位置自动识别工作区/发行版根目录；
# 发行包内存在 SRC-Studio.exe 时，插件直接调用 `SRC-Studio.exe bridge`，不要求系统另有 Python。
$pluginSrc = Join-Path $root 'dsh-plugins\src-studio'
$pluginDst = Join-Path $dist 'dsh-plugin\src-studio'
New-Item -ItemType Directory -Force -Path $pluginDst | Out-Null
Copy-Item -Path (Join-Path $pluginSrc '*') -Destination $pluginDst -Recurse -Force

if (-not $NoZip) {
    $zip = Join-Path $root 'dist\SRC-Studio-Windows-x64.zip'
    if (Test-Path $zip) { Remove-Item -LiteralPath $zip -Force }
    Write-Host '[build] 压缩发行包…'
    Compress-Archive -Path $dist -DestinationPath $zip -CompressionLevel Optimal
    Write-Host "[build] 完成：$zip"
} else {
    Write-Host "[build] 完成：$dist"
}
