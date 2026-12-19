"""配置加载：默认值 + config/settings.yaml 深度合并。"""
from __future__ import annotations

import copy
import os
import re
import sys
from datetime import datetime
from pathlib import Path
from typing import Any

import yaml

if getattr(sys, "frozen", False):
    # SRC Studio 打包 exe 内嵌 AutoSRC 时，配置/字典/日志以 exe 所在工作区为根，
    # 而不是只读的 PyInstaller 资源目录；启动扫描的子进程会显式传入该环境变量。
    ROOT = Path(os.environ.get("SRC_STUDIO_PROJECT_ROOT") or Path(sys.executable).resolve().parent).resolve()
else:
    ROOT = Path(__file__).resolve().parent.parent

DEFAULTS: dict[str, Any] = {
    "project": "我的SRC项目",
    "http": {
        "timeout": 8,
        "retries": 1,
        "threads": 20,
        "rate_limit_per_sec": 20,
        "verify_tls": False,
        "max_body": 524288,
        "user_agent": "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/124.0 Safari/537.36",
        "proxy": "",
        "extra_headers": {},
    },
    "subdomain": {
        "enabled": True,
        "passive_sources": ["crt_sh", "otx", "hackertarget"],
        "brute": False,
        "wordlist": "data/wordlists/subdomains.txt",
        "resolvers": ["223.5.5.5", "119.29.29.29", "1.1.1.1"],
        "dns_timeout": 3,
    },
    "probe": {
        "ports": [80, 443, 8080, 8443, 8000, 8888, 9000, 7001, 9090],
        "tls_info": True,
        "follow_redirects": True,
    },
    "crawl": {"enabled": True, "max_depth": 2, "max_urls": 300, "parse_js_paths": True},
    "dirmap": {
        "enabled": True,
        "wordlist": "data/wordlists/dirs.txt",
        "extra_paths": [],
        "soft404_samples": 3,
        "similarity": 0.92,
    },
    "checks": {
        "enabled": ["exposure", "spring", "swagger", "cors", "jsleak", "takeover"],
        "jsleak": {"max_js_files": 20, "max_bytes": 262144},
    },
    "report": {
        "formats": ["json", "md", "html"],
        "min_severity": "info",
        "title": "SRC 自动化扫描报告",
    },
    "paths": {
        "data_dir": "data",
        "runs_dir": "data/runs",
        "reports_dir": "reports",
        "logs_dir": "logs",
    },
}


def _deep_merge(base: dict, override: dict) -> dict:
    out = copy.deepcopy(base)
    for key, value in (override or {}).items():
        if isinstance(value, dict) and isinstance(out.get(key), dict):
            out[key] = _deep_merge(out[key], value)
        else:
            out[key] = value
    return out


def root() -> Path:
    return ROOT


def resolve_path(value: str | Path) -> Path:
    """把配置里的相对路径统一解析到项目根目录。"""
    p = Path(value)
    return p if p.is_absolute() else (ROOT / p)


def load_settings(config_path: str | Path | None = None) -> dict[str, Any]:
    path = Path(config_path) if config_path else ROOT / "config" / "settings.yaml"
    data: dict[str, Any] = {}
    if path.exists():
        loaded = yaml.safe_load(path.read_text(encoding="utf-8")) or {}
        if not isinstance(loaded, dict):
            raise ValueError(f"配置文件格式错误：{path}")
        data = loaded
    settings = _deep_merge(DEFAULTS, data)
    settings["_config_path"] = str(path)
    return settings


def load_fingerprints(path: str | Path | None = None) -> list[dict[str, Any]]:
    p = Path(path) if path else ROOT / "config" / "fingerprints.yaml"
    if not p.exists():
        return []
    data = yaml.safe_load(p.read_text(encoding="utf-8")) or {}
    rules = []
    for rule in data.get("rules", []):
        patterns = [re.compile(pat, re.I) for pat in rule.get("patterns", []) if pat]
        rules.append({"name": rule.get("name", "?"), "patterns": patterns})
    return rules


def slugify(text: str, limit: int = 40) -> str:
    keep = []
    for ch in text:
        if ch.isalnum() or ch in "-_":
            keep.append(ch)
        elif ch in " .:/":
            keep.append("-")
    slug = "".join(keep).strip("-")
    return (slug or "run")[:limit]


def new_run_dir(settings: dict[str, Any], name: str = "") -> Path:
    runs = resolve_path(settings["paths"]["runs_dir"])
    stamp = datetime.now().strftime("%Y%m%d-%H%M%S")
    label = slugify(name or settings.get("project", "run"))
    run_dir = runs / f"{stamp}_{label}"
    run_dir.mkdir(parents=True, exist_ok=True)
    return run_dir