"""路径解析：源码运行、冻结 exe、测试三种方式共用。"""
from __future__ import annotations

import os
import sys
from pathlib import Path


def is_frozen() -> bool:
    return bool(getattr(sys, "frozen", False))


def project_root(override: str | Path | None = None) -> Path:
    """仓库/工作区根目录（源码运行时是 src_studio 的上一级）。"""
    if override:
        return Path(override).expanduser().resolve()
    env = os.environ.get("SRC_STUDIO_PROJECT_ROOT", "").strip()
    if env:
        return Path(env).expanduser().resolve()
    if is_frozen():
        exe_dir = Path(sys.executable).resolve().parent
        for candidate in (exe_dir, exe_dir.parent):
            if (candidate / "config").is_dir() or (candidate / "autosrc").is_dir():
                return candidate
        return exe_dir
    return Path(__file__).resolve().parent.parent


def resource_root(project: str | Path | None = None) -> Path:
    """只读资源根：打包时是 _MEIPASS，源码时是项目根。"""
    if is_frozen():
        meipass = Path(getattr(sys, "_MEIPASS", Path(sys.executable).resolve().parent))
        if (meipass / "workflows").is_dir() or (meipass / "knowledge").is_dir():
            return meipass
    if project:
        return Path(project).resolve()
    return project_root()


def default_home(project: str | Path | None = None) -> Path:
    """可写数据目录。打包后放在 exe 同级，源码运行时放在 data/studio。"""
    env = os.environ.get("SRC_STUDIO_HOME", "").strip()
    if env:
        return Path(env).expanduser().resolve()
    if is_frozen():
        return Path(sys.executable).resolve().parent / "SRC-Studio-Data"
    root = Path(project).resolve() if project else project_root()
    return (root / "data" / "studio").resolve()


def web_root() -> Path:
    """前端静态目录：打包资源优先，其次源码目录。"""
    if is_frozen():
        meipass = Path(getattr(sys, "_MEIPASS", Path(sys.executable).resolve().parent))
        candidate = meipass / "src_studio" / "web"
        if candidate.is_dir():
            return candidate
        candidate = meipass / "web"
        if candidate.is_dir():
            return candidate
    return Path(__file__).resolve().parent / "web"
