# -*- mode: python ; coding: utf-8 -*-
"""SRC Studio Windows onedir 打包配置。构建：.\packaging\build.ps1"""
from pathlib import Path
from PyInstaller.utils.hooks import collect_submodules

REPO = Path(SPECPATH).resolve().parent
datas = [
    (str(REPO / "src_studio" / "web"), "src_studio/web"),
    (str(REPO / "workflows"), "workflows"),
    (str(REPO / "knowledge"), "knowledge"),
]
hiddenimports = collect_submodules("autosrc") + collect_submodules("src_studio") + [
    "yaml", "requests", "dns", "dns.resolver", "dns.exception",
]

a = Analysis(
    [str(REPO / "packaging" / "entry.py")],
    pathex=[str(REPO)],
    binaries=[],
    datas=datas,
    hiddenimports=hiddenimports,
    hookspath=[],
    hooksconfig={},
    runtime_hooks=[],
    excludes=["tkinter", "PIL", "markdown", "flask", "playwright"],
    noarchive=False,
    optimize=0,
)
pyz = PYZ(a.pure)
exe = EXE(
    pyz,
    a.scripts,
    [],
    exclude_binaries=True,
    name="SRC-Studio",
    debug=False,
    bootloader_ignore_signals=False,
    strip=False,
    upx=False,
    console=True,
    icon=str(REPO / "packaging" / "assets" / "src-studio.ico"),
)
coll = COLLECT(
    exe,
    a.binaries,
    a.datas,
    strip=False,
    upx=False,
    name="SRC-Studio",
)
