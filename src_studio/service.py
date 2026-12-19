"""SRC Studio 核心服务：案例、研究图谱、运行导入、漏洞包与导出。"""
from __future__ import annotations

import io
import json
import logging
import os
import re
import shutil
import struct
import subprocess
import sys
import threading
import time
import zipfile
from pathlib import Path
from typing import Any
from urllib.parse import urlsplit

from . import __version__
from .ai import AIService, AI_SYSTEM_PROMPT, chat_messages_with_context, clean_messages
from .ops import OpsService, apply_asset_ops, asset_ops_defaults
from .paths import default_home, is_frozen, project_root as resolve_project_root, resource_root
from .reports import (
    SEVERITIES,
    SEVERITY_LABEL,
    TEMPLATES,
    VULN_STATUSES,
    placeholders as report_placeholders,
    render_report,
)
from .storage import (
    StudioError,
    allowed_relative,
    append_jsonl,
    atomic_write_bytes,
    atomic_write_json,
    atomic_write_text,
    clean_list,
    clean_tags,
    is_valid_id,
    new_id,
    now_iso,
    read_json,
    read_jsonl,
    resolve_inside,
    sanitize_filename,
    sanitize_title_folder,
    sha256_bytes,
)

LOG = logging.getLogger("src_studio")

NODE_TYPES = ["asset", "endpoint", "hypothesis", "test", "evidence", "finding", "blocker", "note"]
NODE_STATUSES = ["todo", "testing", "confirmed", "rejected", "parked", "info"]
NODE_TYPE_LABEL = {
    "asset": "资产",
    "endpoint": "入口",
    "hypothesis": "假设",
    "test": "验证",
    "evidence": "证据",
    "finding": "发现/线索",
    "blocker": "瓶颈",
    "note": "记录",
}
CASE_STATUSES = ["active", "paused", "done"]
CASE_MODES = ["vuln", "ops"]
STAGES = ["recon", "probe", "crawl", "dirmap", "checks", "report"]
AVATAR_STATUS = {"线索": "todo", "验证中": "testing", "可提交": "confirmed", "已提交": "confirmed", "放弃": "rejected"}

MAX_ATTACHMENT = 2 * 1024 * 1024
MAX_IMAGE = 8 * 1024 * 1024
MAX_JSON = 16 * 1024 * 1024
MAX_LOG_TAIL = 9000

VULN_TEXT_LIMITS = {
    "title": 240,
    "vuln_type": 120,
    "method": 16,
    "endpoint": 600,
    "param": 300,
    "asset": 300,
    "asset_url": 1000,
    "platform": 80,
    "modules": 600,
    "environment": 1200,
    "accounts": 1200,
    "discovered_at": 120,
    "timeline_note": 6000,
    "declaration": 4000,
    "manual_repro": 4000,
    "ai_usage": 4000,
}
VULN_LONG_FIELDS = [
    "precondition",
    "affected_scope",
    "impact",
    "root_cause",
    "remediation",
    "expected",
    "actual",
]
VULN_FIELDS = list(VULN_TEXT_LIMITS) + VULN_LONG_FIELDS + [
    "severity", "status", "template", "repro_steps", "facts", "inferences", "hypotheses", "qa",
]

QA_KEYS = [f"q{i}" for i in range(1, 10)]


def _sha(data: bytes) -> str:
    return sha256_bytes(data)


def _read_tail(path: Path, limit: int = MAX_LOG_TAIL) -> str:
    try:
        size = path.stat().st_size
        with path.open("rb") as fh:
            if size > limit:
                fh.seek(size - limit)
            raw = fh.read()
        return raw.decode("utf-8", errors="replace")
    except OSError:
        return ""


def _asset_key(url: str) -> str:
    raw = str(url or "").strip()
    if not raw:
        return ""
    if "://" in raw:
        try:
            parts = urlsplit(raw)
            scheme = parts.scheme.lower()
            host = (parts.hostname or "").lower()
            port = parts.port
            if port and not ((scheme == "http" and port == 80) or (scheme == "https" and port == 443)):
                host = f"{host}:{port}"
            path = parts.path.rstrip("/") or "/"
            query = f"?{parts.query}" if parts.query else ""
            return f"{scheme}://{host}{path}{query}"
        except ValueError:
            return raw.rstrip("/").lower()
    return raw.rstrip("/").lower()


def _parse_png_size(data: bytes) -> tuple[int, int] | None:
    if len(data) < 24 or data[:8] != b"\x89PNG\r\n\x1a\n" or data[12:16] != b"IHDR":
        return None
    width, height = struct.unpack(">II", data[16:24])
    return (int(width), int(height))


def _parse_jpeg_size(data: bytes) -> tuple[int, int] | None:
    if len(data) < 4 or data[:3] != b"\xff\xd8\xff":
        return None
    i = 2
    sof_markers = {0xC0, 0xC1, 0xC2, 0xC3, 0xC5, 0xC6, 0xC7, 0xC9, 0xCA, 0xCB, 0xCD, 0xCE, 0xCF}
    while i < len(data) - 1:
        if data[i] != 0xFF:
            i += 1
            continue
        while i < len(data) and data[i] == 0xFF:
            i += 1
        if i >= len(data):
            break
        marker = data[i]
        i += 1
        if marker in (0xD8, 0xD9) or 0xD0 <= marker <= 0xD7:
            continue
        if marker == 0xDA:  # start of scan, dimensions should have appeared before
            break
        if i + 2 > len(data):
            break
        seg_len = int.from_bytes(data[i:i + 2], "big")
        if seg_len < 2 or i + seg_len > len(data):
            break
        if marker in sof_markers and seg_len >= 7:
            height = int.from_bytes(data[i + 3:i + 5], "big")
            width = int.from_bytes(data[i + 5:i + 7], "big")
            return (width, height)
        i += seg_len
    return None


def _detect_image(data: bytes) -> tuple[str, str, int, int] | None:
    """返回 (format, ext, width, height)。仅按真实魔数识别，保证字节原样。"""
    png = _parse_png_size(data)
    if png and png[0] > 0 and png[1] > 0:
        return ("png", ".png", png[0], png[1])
    jpg = _parse_jpeg_size(data)
    if jpg and jpg[0] > 0 and jpg[1] > 0:
        return ("jpeg", ".jpg", jpg[0], jpg[1])
    return None


class StudioService:
    def __init__(
        self,
        home: str | Path | None = None,
        project: str | Path | None = None,
        resource: str | Path | None = None,
    ) -> None:
        self.project_root = Path(project).resolve() if project else resolve_project_root()
        self.home = Path(home).expanduser().resolve() if home else default_home(self.project_root)
        self.home.mkdir(parents=True, exist_ok=True)
        self.cases_dir = self.home / "cases"
        self.cases_dir.mkdir(parents=True, exist_ok=True)
        self.resource_root = Path(resource).resolve() if resource else resource_root(self.project_root)
        self._lock = threading.RLock()
        self._jobs: dict[str, dict[str, Any]] = {}
        self._knowledge_cache: tuple[float, dict[str, Any]] | None = None
        self.ai = AIService(self.home)
        self.ops = OpsService(self)
        self._recover_jobs()

    # ------------------------------------------------------------------ paths
    def _case_dir(self, case_id: str) -> Path:
        if not is_valid_id(case_id):
            raise StudioError("无效的案例 ID")
        path = resolve_inside(self.cases_dir, case_id)
        if not (path / "case.json").exists():
            raise StudioError(f"案例不存在：{case_id}")
        return path

    def _case_file(self, case_id: str, *parts: str) -> Path:
        return resolve_inside(self._case_dir(case_id), *parts)

    def _vuln_dir(self, case_id: str, vuln_id: str) -> Path:
        if not is_valid_id(vuln_id):
            raise StudioError("无效的漏洞 ID")
        path = self._case_file(case_id, "vulnerabilities", vuln_id)
        if not (path / "meta.json").exists():
            raise StudioError(f"漏洞不存在：{vuln_id}")
        return path

    def _resource_path(self, relative: str) -> Path:
        for base in (self.resource_root, self.project_root):
            candidate = base / relative
            if candidate.exists():
                return candidate
        return self.resource_root / relative

    def _project_file(self, relative: str, *, must_exist: bool = True, label: str = "文件") -> tuple[Path, str]:
        raw = str(relative or "").strip().replace("\\", "/")
        if not raw:
            raise StudioError(f"{label}路径为空")
        try:
            path = allowed_relative(self.project_root, raw, must_exist=must_exist)
        except StudioError as exc:
            raise StudioError(f"{label}必须是工作区内的相对路径：{raw}") from exc
        return path, path.relative_to(self.project_root).as_posix()

    def _list_config_files(self, pattern: str) -> list[str]:
        config_dir = self.project_root / "config"
        if not config_dir.is_dir():
            return []
        out = []
        for item in sorted(config_dir.glob(pattern)):
            if item.is_file():
                out.append(item.relative_to(self.project_root).as_posix())
        return out

    # ------------------------------------------------------------------ case basics
    def _load_case(self, case_id: str) -> dict[str, Any]:
        data = read_json(self._case_file(case_id, "case.json"))
        if not isinstance(data, dict):
            raise StudioError(f"案例数据损坏：{case_id}")
        if data.get("mode") not in CASE_MODES:
            data["mode"] = "vuln"
        return data

    def _save_case(self, case_id: str, case: dict[str, Any]) -> None:
        case["updated_at"] = now_iso()
        atomic_write_json(self._case_file(case_id, "case.json"), case)

    def _trail(self, case_id: str, kind: str, title: str, detail: str = "", node_id: str | None = None, refs: Any = None) -> dict[str, Any]:
        entry = {
            "id": new_id("t"),
            "ts": now_iso(),
            "kind": kind,
            "title": str(title)[:300],
            "detail": str(detail or "")[:4000],
            "node_id": node_id or "",
            "refs": refs or {},
        }
        append_jsonl(self._case_file(case_id, "trail.jsonl"), entry)
        return entry

    def _load_graph(self, case_id: str) -> dict[str, Any]:
        graph = read_json(self._case_file(case_id, "graph.json"), None)
        if not isinstance(graph, dict):
            graph = {"nodes": [], "edges": [], "updated_at": now_iso()}
        graph.setdefault("nodes", [])
        graph.setdefault("edges", [])
        return graph

    def _save_graph(self, case_id: str, graph: dict[str, Any]) -> None:
        graph["updated_at"] = now_iso()
        atomic_write_json(self._case_file(case_id, "graph.json"), graph)

    def _load_assets(self, case_id: str) -> list[dict[str, Any]]:
        data = read_json(self._case_file(case_id, "assets.json"), [])
        return data if isinstance(data, list) else []

    def _save_assets(self, case_id: str, assets: list[dict[str, Any]]) -> None:
        atomic_write_json(self._case_file(case_id, "assets.json"), assets)

    def _load_runs(self, case_id: str) -> list[dict[str, Any]]:
        data = read_json(self._case_file(case_id, "runs.json"), [])
        return data if isinstance(data, list) else []

    def _save_runs(self, case_id: str, runs: list[dict[str, Any]]) -> None:
        atomic_write_json(self._case_file(case_id, "runs.json"), runs)

    def _load_jobs(self, case_id: str) -> list[dict[str, Any]]:
        data = read_json(self._case_file(case_id, "jobs.json"), [])
        return data if isinstance(data, list) else []

    def _save_jobs(self, case_id: str, jobs: list[dict[str, Any]]) -> None:
        atomic_write_json(self._case_file(case_id, "jobs.json"), jobs)

    def list_cases(self) -> list[dict[str, Any]]:
        out: list[dict[str, Any]] = []
        if not self.cases_dir.is_dir():
            return out
        for folder in self.cases_dir.iterdir():
            if not folder.is_dir() or not (folder / "case.json").exists():
                continue
            try:
                case = read_json(folder / "case.json")
                if not isinstance(case, dict):
                    continue
                graph = read_json(folder / "graph.json", {}) or {}
                vuln_dir = folder / "vulnerabilities"
                vuln_count = 0
                if vuln_dir.is_dir():
                    vuln_count = sum(1 for p in vuln_dir.iterdir() if p.is_dir() and (p / "meta.json").exists())
                assets = read_json(folder / "assets.json", []) or []
                runs = read_json(folder / "runs.json", []) or []
                out.append({
                    "id": case.get("id"),
                    "name": case.get("name"),
                    "platform": case.get("platform", ""),
                    "status": case.get("status", "active"),
                    "scope_file": case.get("scope_file", ""),
                    "mode": case.get("mode") if case.get("mode") in CASE_MODES else "vuln",
                    "window": case.get("window", ""),
                    "qps": case.get("qps", 5),
                    "created_at": case.get("created_at", ""),
                    "updated_at": case.get("updated_at", ""),
                    "stats": {
                        "nodes": len(graph.get("nodes") or []),
                        "edges": len(graph.get("edges") or []),
                        "trail": len(read_jsonl(folder / "trail.jsonl")),
                        "vulns": vuln_count,
                        "assets": len(assets) if isinstance(assets, list) else 0,
                        "runs": len(runs) if isinstance(runs, list) else 0,
                    },
                })
            except StudioError:
                continue
        out.sort(key=lambda c: (c.get("updated_at") or "", c.get("id") or ""), reverse=True)
        return out

    def create_case(self, data: dict[str, Any]) -> dict[str, Any]:
        if not isinstance(data, dict):
            raise StudioError("请求格式错误")
        name = str(data.get("name") or "").strip()
        if not name:
            raise StudioError("项目名称不能为空")
        if len(name) > 120:
            raise StudioError("项目名称过长")
        platform = str(data.get("platform") or "其他").strip()[:60] or "其他"
        status = str(data.get("status") or "active")
        if status not in CASE_STATUSES:
            status = "active"
        mode = str(data.get("mode") or "vuln").strip().lower()
        if mode not in CASE_MODES:
            raise StudioError("无效的功能模式（仅支持 vuln / ops）")
        scope_file = str(data.get("scope_file") or "config/scope.yaml").strip() or "config/scope.yaml"
        settings_file = str(data.get("settings_file") or "config/settings.yaml").strip() or "config/settings.yaml"
        scope_file = self._project_file(scope_file, must_exist=False, label="范围文件")[1]
        settings_file = self._project_file(settings_file, must_exist=False, label="配置文件")[1]
        try:
            qps = float(data.get("qps", 5))
        except (TypeError, ValueError):
            qps = 5.0
        qps = max(1.0, min(50.0, qps))
        case_id = new_id("case")
        now = now_iso()
        case = {
            "id": case_id,
            "name": name,
            "platform": platform,
            "status": status,
            "mode": mode,
            "scope_file": scope_file,
            "settings_file": settings_file,
            "scope_note": str(data.get("scope_note") or "").strip()[:4000],
            "window": str(data.get("window") or "").strip()[:200],
            "qps": int(qps) if float(qps).is_integer() else qps,
            "accounts": str(data.get("accounts") or "").strip()[:2000],
            "tags": clean_tags(data.get("tags")),
            "created_at": now,
            "updated_at": now,
        }
        with self._lock:
            case_dir = resolve_inside(self.cases_dir, case_id)
            (case_dir / "vulnerabilities").mkdir(parents=True, exist_ok=True)
            (case_dir / "runs").mkdir(parents=True, exist_ok=True)
            (case_dir / "jobs").mkdir(parents=True, exist_ok=True)
            (case_dir / "scan-input").mkdir(parents=True, exist_ok=True)
            atomic_write_json(case_dir / "case.json", case)
            graph = {"nodes": [], "edges": [], "updated_at": now}
            self._save_graph(case_id, graph)
            self._save_assets(case_id, [])
            self._save_runs(case_id, [])
            self._save_jobs(case_id, [])
            self._trail(case_id, "case.created", f"新建项目：{name}", f"平台：{platform}；范围文件：{scope_file}；QPS：{case['qps']}")
            self.add_node(case_id, {
                "node_type": "note",
                "title": "项目启动",
                "summary": "先定界，再建模；从资产或假设开始记录。左侧“手法库 / 瓶颈手册 / 工作流”随时可查。",
                "status": "info",
            })
        return self.get_case(case_id)["case"]

    def update_case(self, case_id: str, data: dict[str, Any]) -> dict[str, Any]:
        if not isinstance(data, dict):
            raise StudioError("请求格式错误")
        with self._lock:
            case = self._load_case(case_id)
            changed: list[str] = []
            if "name" in data:
                name = str(data.get("name") or "").strip()
                if not name:
                    raise StudioError("项目名称不能为空")
                case["name"] = name[:120]
                changed.append("name")
            if "platform" in data:
                case["platform"] = str(data.get("platform") or "其他").strip()[:60] or "其他"
                changed.append("platform")
            if "status" in data:
                status = str(data.get("status") or "active")
                if status not in CASE_STATUSES:
                    raise StudioError("无效的项目状态")
                case["status"] = status
                changed.append("status")
            if "mode" in data:
                mode = str(data.get("mode") or "").strip().lower()
                if mode not in CASE_MODES:
                    raise StudioError("无效的功能模式（仅支持 vuln / ops）")
                case["mode"] = mode
                changed.append("mode")
            if "scope_file" in data:
                case["scope_file"] = self._project_file(str(data.get("scope_file") or ""), must_exist=False, label="范围文件")[1]
                changed.append("scope_file")
            if "settings_file" in data:
                case["settings_file"] = self._project_file(str(data.get("settings_file") or ""), must_exist=False, label="配置文件")[1]
                changed.append("settings_file")
            for key, limit in (("scope_note", 4000), ("window", 200), ("accounts", 2000)):
                if key in data:
                    case[key] = str(data.get(key) or "").strip()[:limit]
                    changed.append(key)
            if "qps" in data:
                try:
                    qps = float(data.get("qps"))
                except (TypeError, ValueError) as exc:
                    raise StudioError("QPS 必须是数字") from exc
                qps = max(1.0, min(50.0, qps))
                case["qps"] = int(qps) if qps.is_integer() else qps
                changed.append("qps")
            if "tags" in data:
                case["tags"] = clean_tags(data.get("tags"))
                changed.append("tags")
            if changed:
                self._save_case(case_id, case)
                self._trail(case_id, "case.updated", f"更新项目信息：{case['name']}", "变更：" + "、".join(changed))
            return case

    def get_case(self, case_id: str) -> dict[str, Any]:
        case = self._load_case(case_id)
        graph = self._load_graph(case_id)
        trail = read_jsonl(self._case_file(case_id, "trail.jsonl"))
        assets = self._load_assets(case_id)
        runs = self._load_runs(case_id)
        jobs = self.get_jobs(case_id)
        vulns = self.list_vulnerabilities(case_id)
        stats = {
            "nodes": len(graph["nodes"]),
            "edges": len(graph["edges"]),
            "trail": len(trail),
            "assets": len(assets),
            "runs": len(runs),
            "vulns": len(vulns),
            "by_type": {},
        }
        for node in graph["nodes"]:
            ntype = node.get("type", "note")
            stats["by_type"][ntype] = stats["by_type"].get(ntype, 0) + 1
        scope = self.read_scope(case_id)
        return {
            "case": case,
            "graph": graph,
            "trail": trail,
            "assets": assets,
            "runs": runs,
            "jobs": [self._job_public(j) for j in jobs],
            "vulns": vulns,
            "stats": stats,
            "scope": scope,
        }

    def read_scope(self, case_id: str) -> dict[str, Any]:
        case = self._load_case(case_id)
        rel = case.get("scope_file") or "config/scope.yaml"
        try:
            path, rel_norm = self._project_file(rel, must_exist=True, label="范围文件")
            from autosrc.scope import Scope  # local import: 复用现有范围硬闸门

            scope = Scope.from_file(path)
            return {
                "exists": True,
                "file": rel_norm,
                "domains": list(scope.domains),
                "ips": list(scope.ips),
                "cidrs": list(scope.cidrs),
                "exclude": list(scope.exclude),
                "include_subdomains": bool(scope.include_subdomains),
                "allow_private": bool(scope.allow_private),
                "count": len(scope),
            }
        except Exception as exc:  # noqa: BLE001 - 读取范围不应让整个案例接口失败
            return {"exists": False, "file": rel, "error": str(exc), "domains": [], "ips": [], "cidrs": [], "exclude": [], "count": 0}

    # ------------------------------------------------------------------ graph
    def _find_node(self, graph: dict[str, Any], node_id: str) -> dict[str, Any] | None:
        for node in graph["nodes"]:
            if node.get("id") == node_id:
                return node
        return None

    def _auto_position(self, graph: dict[str, Any], node_type: str) -> tuple[float, float]:
        # 紧凑网格：让新案例的前十几个节点在同一屏内可见，用户拖动后的位置会被持久化。
        count = len(graph["nodes"])
        cols = 3
        col = count % cols
        row = count // cols
        return (50 + col * 245, 50 + row * 140)

    def add_node(self, case_id: str, data: dict[str, Any], *, _log: bool = True) -> dict[str, Any]:
        if not isinstance(data, dict):
            raise StudioError("请求格式错误")
        node_type = str(data.get("node_type") or data.get("type") or "note")
        if node_type not in NODE_TYPES:
            raise StudioError("未知节点类型")
        title = str(data.get("title") or "").strip()
        if not title:
            raise StudioError("节点标题不能为空")
        status = str(data.get("status") or ("info" if node_type == "note" else "todo"))
        if status not in NODE_STATUSES:
            status = "todo"
        with self._lock:
            graph = self._load_graph(case_id)
            x = data.get("x")
            y = data.get("y")
            if not isinstance(x, (int, float)) or not isinstance(y, (int, float)):
                x, y = self._auto_position(graph, node_type)
            node = {
                "id": new_id("n"),
                "type": node_type,
                "title": title[:300],
                "summary": str(data.get("summary") or "")[:4000],
                "status": status,
                "url": str(data.get("url") or "")[:1000],
                "vuln_id": str(data.get("vuln_id") or ""),
                "tags": clean_tags(data.get("tags")),
                "source": str(data.get("source") or "manual")[:80],
                "source_key": str(data.get("source_key") or "")[:300],
                "x": round(float(x), 1),
                "y": round(float(y), 1),
                "created_at": now_iso(),
                "updated_at": now_iso(),
            }
            graph["nodes"].append(node)
            self._save_graph(case_id, graph)
            if _log:
                self._trail(case_id, "node.created", f"新建节点：{node['title']}", node["summary"] or NODE_TYPE_LABEL.get(node_type, node_type), node_id=node["id"], refs={"url": node["url"], "type": node_type, "status": status})
            return node

    def update_node(self, case_id: str, node_id: str, data: dict[str, Any]) -> dict[str, Any]:
        if not isinstance(data, dict):
            raise StudioError("请求格式错误")
        with self._lock:
            graph = self._load_graph(case_id)
            node = self._find_node(graph, node_id)
            if node is None:
                raise StudioError("节点不存在")
            changed: list[str] = []
            if "title" in data:
                title = str(data.get("title") or "").strip()
                if not title:
                    raise StudioError("节点标题不能为空")
                node["title"] = title[:300]
                changed.append("title")
            if "summary" in data:
                node["summary"] = str(data.get("summary") or "")[:4000]
                changed.append("summary")
            if "node_type" in data or "type" in data:
                ntype = str(data.get("node_type") or data.get("type"))
                if ntype not in NODE_TYPES:
                    raise StudioError("未知节点类型")
                node["type"] = ntype
                changed.append("type")
            if "status" in data:
                status = str(data.get("status") or "")
                if status not in NODE_STATUSES:
                    raise StudioError("未知节点状态")
                node["status"] = status
                changed.append("status")
            if "url" in data:
                node["url"] = str(data.get("url") or "")[:1000]
                changed.append("url")
            if "tags" in data:
                node["tags"] = clean_tags(data.get("tags"))
                changed.append("tags")
            if "x" in data and isinstance(data.get("x"), (int, float)):
                node["x"] = round(float(data["x"]), 1)
                changed.append("x")
            if "y" in data and isinstance(data.get("y"), (int, float)):
                node["y"] = round(float(data["y"]), 1)
                changed.append("y")
            node["updated_at"] = now_iso()
            self._save_graph(case_id, graph)
            if any(k not in ("x", "y") for k in changed):
                self._trail(case_id, "node.updated", f"更新节点：{node['title']}", "变更：" + "、".join(changed), node_id=node["id"])
            return node

    def delete_node(self, case_id: str, node_id: str) -> dict[str, Any]:
        with self._lock:
            graph = self._load_graph(case_id)
            node = self._find_node(graph, node_id)
            if node is None:
                raise StudioError("节点不存在")
            graph["nodes"] = [n for n in graph["nodes"] if n.get("id") != node_id]
            graph["edges"] = [e for e in graph["edges"] if e.get("from") != node_id and e.get("to") != node_id]
            self._save_graph(case_id, graph)
            self._trail(case_id, "node.deleted", f"删除节点：{node.get('title', node_id)}", "同时移除相连的连线", node_id=node_id)
            return {"ok": True, "id": node_id}

    def add_edge(self, case_id: str, data: dict[str, Any], *, _log: bool = True) -> dict[str, Any]:
        if not isinstance(data, dict):
            raise StudioError("请求格式错误")
        from_id = str(data.get("from") or data.get("from_node") or "").strip()
        to_id = str(data.get("to") or data.get("to_node") or "").strip()
        if not from_id or not to_id or from_id == to_id:
            raise StudioError("请选择两个不同的节点")
        label = str(data.get("label") or "关联").strip()[:120] or "关联"
        with self._lock:
            graph = self._load_graph(case_id)
            a = self._find_node(graph, from_id)
            b = self._find_node(graph, to_id)
            if a is None or b is None:
                raise StudioError("节点不存在")
            for edge in graph["edges"]:
                if edge.get("from") == from_id and edge.get("to") == to_id and edge.get("label") == label:
                    return edge
            edge = {
                "id": new_id("e"),
                "from": from_id,
                "to": to_id,
                "label": label,
                "created_at": now_iso(),
            }
            graph["edges"].append(edge)
            self._save_graph(case_id, graph)
            if _log:
                self._trail(case_id, "edge.created", f"连线：{a['title']} → {b['title']}", label, refs={"from": from_id, "to": to_id})
            return edge

    def delete_edge(self, case_id: str, edge_id: str) -> dict[str, Any]:
        with self._lock:
            graph = self._load_graph(case_id)
            found = next((e for e in graph["edges"] if e.get("id") == edge_id), None)
            if found is None:
                raise StudioError("连线不存在")
            graph["edges"] = [e for e in graph["edges"] if e.get("id") != edge_id]
            self._save_graph(case_id, graph)
            self._trail(case_id, "edge.deleted", "删除连线", f"{found.get('from')} → {found.get('to')}（{found.get('label', '')}）")
            return {"ok": True, "id": edge_id}

    def add_trail(self, case_id: str, data: dict[str, Any]) -> dict[str, Any]:
        if not isinstance(data, dict):
            raise StudioError("请求格式错误")
        title = str(data.get("title") or "").strip()
        if not title:
            raise StudioError("记录标题不能为空")
        node_type = data.get("node_type") or data.get("type")
        detail = str(data.get("detail") or "").strip()
        node: dict[str, Any] | None = None
        if node_type:
            node = self.add_node(case_id, {
                "node_type": node_type,
                "title": title,
                "summary": detail,
                "status": data.get("status"),
                "url": data.get("asset_url") or data.get("url"),
                "tags": data.get("tags"),
            }, _log=False)
        entry = self._trail(
            case_id,
            str(data.get("kind") or ("note" if not node else "node.created")),
            title,
            detail,
            node_id=node["id"] if node else None,
            refs={"type": node_type} if node_type else {},
        )
        return {"trail": entry, "node": node}

    # ------------------------------------------------------------------ assets & runs
    def add_asset(self, case_id: str, data: dict[str, Any]) -> dict[str, Any]:
        if not isinstance(data, dict):
            raise StudioError("请求格式错误")
        url = str(data.get("url") or "").strip()
        if not url:
            raise StudioError("资产 URL/主机不能为空")
        label = str(data.get("label") or data.get("title") or url).strip()[:300] or url
        kind = str(data.get("kind") or "web").strip()[:30] or "web"
        key = _asset_key(url)
        with self._lock:
            assets = self._load_assets(case_id)
            existing = next((a for a in assets if a.get("key") == key), None)
            if existing:
                return {"asset": existing, "deduped": True, "node": None}
            asset = {
                "id": new_id("a"),
                "key": key,
                "label": label,
                "url": url[:1000],
                "kind": kind,
                "status": str(data.get("status") or "待确认")[:40],
                "source": str(data.get("source") or "manual")[:80],
                "note": str(data.get("note") or "")[:2000],
                "tags": clean_tags(data.get("tags")),
                "created_at": now_iso(),
                "updated_at": now_iso(),
            }
            apply_asset_ops(asset, data, creating=True)
            assets.append(asset)
            self._save_assets(case_id, assets)
            summary_bits = [f"{url}", f"状态：{asset['status']}｜来源：{asset['source']}"]
            if asset.get("owner") or asset.get("criticality"):
                summary_bits.append(f"负责人：{asset.get('owner') or '未填'}｜关键度：{asset.get('criticality') or '未分级'}")
            node = self.add_node(case_id, {
                "node_type": "asset",
                "title": label,
                "summary": "\n".join(summary_bits),
                "status": "info",
                "url": url,
                "tags": asset["tags"],
                "source": asset["source"],
                "source_key": f"asset:{key}",
            }, _log=False)
            self._trail(case_id, "asset.added", f"登记资产：{label}", url, node_id=node["id"], refs={"url": url})
            return {"asset": asset, "deduped": False, "node": node}

    def update_asset(self, case_id: str, asset_id: str, data: dict[str, Any]) -> dict[str, Any]:
        """更新资产（运维版字段为主）；同步研究图谱中的资产节点。"""
        if not isinstance(data, dict):
            raise StudioError("请求格式错误")
        if not is_valid_id(asset_id):
            raise StudioError("无效的资产 ID")
        with self._lock:
            assets = self._load_assets(case_id)
            asset = next((a for a in assets if a.get("id") == asset_id), None)
            if asset is None:
                raise StudioError("资产不存在")
            before = {k: asset.get(k) for k in ("label", "owner", "criticality", "environment", "backup", "monitoring")}
            if "label" in data or "title" in data:
                label = str(data.get("label") if "label" in data else data.get("title")).strip()
                if not label:
                    raise StudioError("资产名称不能为空")
                asset["label"] = label[:300]
            if "kind" in data:
                asset["kind"] = str(data.get("kind") or "web").strip()[:30] or "web"
            if "status" in data:
                asset["status"] = str(data.get("status") or "待确认").strip()[:40] or "待确认"
            if "note" in data:
                asset["note"] = str(data.get("note") or "")[:2000]
            if "tags" in data:
                asset["tags"] = clean_tags(data.get("tags"))
            apply_asset_ops(asset, data, creating=False)
            asset["updated_at"] = now_iso()
            self._save_assets(case_id, assets)
            changed = [k for k in ("label", "owner", "criticality", "environment", "backup", "monitoring") if before.get(k) != asset.get(k)]
            graph = self._load_graph(case_id)
            node = next((n for n in graph["nodes"] if n.get("source_key") == f"asset:{asset.get('key')}"), None)
            if node is None:
                node = next((n for n in graph["nodes"] if n.get("type") == "asset" and n.get("url") == asset.get("url")), None)
            if node is not None:
                node["title"] = asset["label"]
                bits = [asset["url"], f"状态：{asset['status']}｜来源：{asset['source']}"]
                if asset.get("owner") or asset.get("criticality"):
                    bits.append(f"负责人：{asset.get('owner') or '未填'}｜关键度：{asset.get('criticality') or '未分级'}")
                node["summary"] = "\n".join(bits)
                node["url"] = asset["url"]
                node["tags"] = asset.get("tags") or []
                node["updated_at"] = now_iso()
                self._save_graph(case_id, graph)
            self._trail(case_id, "asset.updated", f"更新资产：{asset['label']}", asset["url"] + (("；字段：" + "、".join(changed)) if changed else ""), node_id=node["id"] if node else None, refs={"asset_id": asset_id})
            return {"asset": asset, "node": node}

    def scope_check(self, case_id: str, value: str) -> dict[str, Any]:
        value = str(value or "").strip()
        if not value:
            raise StudioError("请输入 host/URL/IP/CIDR")
        case = self._load_case(case_id)
        rel = case.get("scope_file") or "config/scope.yaml"
        path, rel_norm = self._project_file(rel, must_exist=True, label="范围文件")
        from autosrc.scope import Scope

        scope = Scope.from_file(path)
        return {
            "value": value,
            "allowed": bool(scope.allows(value)),
            "scope_file": rel_norm,
            "domains": list(scope.domains),
            "ips": list(scope.ips),
            "cidrs": list(scope.cidrs),
            "exclude": list(scope.exclude),
            "allow_private": bool(scope.allow_private),
            "count": len(scope),
        }

    def ingest_run(self, case_id: str, run_dir: str | Path) -> dict[str, Any]:
        path = Path(run_dir)
        if not path.is_absolute():
            path = (self.project_root / path).resolve()
        else:
            path = path.resolve()
        run_file = path / "run.json"
        if not run_file.exists():
            alt = path / "report.json"
            if alt.exists():
                run_file = alt
            else:
                raise StudioError("运行目录缺少 run.json/report.json")
        data = read_json(run_file, {})
        if not isinstance(data, dict):
            raise StudioError("运行结果格式错误")
        run_id = str(data.get("run_id") or path.name)[:120]
        targets = [str(x) for x in (data.get("targets") or []) if str(x).strip()][:5000]
        lives = [x for x in (data.get("lives") or []) if isinstance(x, dict)][:5000]
        findings = [x for x in (data.get("findings") or []) if isinstance(x, dict)][:5000]
        stats = data.get("stats") if isinstance(data.get("stats"), dict) else {}
        with self._lock:
            graph = self._load_graph(case_id)
            assets = self._load_assets(case_id)
            asset_keys = {a.get("key") for a in assets}
            node_by_source = {n.get("source_key"): n for n in graph["nodes"] if n.get("source_key")}
            edge_keys = {(e.get("from"), e.get("to"), e.get("label")) for e in graph["edges"]}

            def ensure_node(node_type: str, title: str, summary: str, url: str, status: str, source_key: str) -> dict[str, Any]:
                existing = node_by_source.get(source_key)
                if existing:
                    return existing
                x, y = self._auto_position(graph, node_type)
                node = {
                    "id": new_id("n"),
                    "type": node_type,
                    "title": title[:300],
                    "summary": summary[:4000],
                    "status": status,
                    "url": url[:1000],
                    "vuln_id": "",
                    "tags": ["autosrc", run_id],
                    "source": "autosrc",
                    "source_key": source_key[:300],
                    "x": x,
                    "y": y,
                    "created_at": now_iso(),
                    "updated_at": now_iso(),
                }
                graph["nodes"].append(node)
                node_by_source[source_key] = node
                return node

            def link(a: str, b: str, label: str) -> None:
                if not a or not b or a == b:
                    return
                key = (a, b, label)
                if key in edge_keys:
                    return
                edge_keys.add(key)
                graph["edges"].append({"id": new_id("e"), "from": a, "to": b, "label": label, "created_at": now_iso()})

            def ensure_asset(url: str, label: str, kind: str, status: str) -> dict[str, Any]:
                key = _asset_key(url)
                if key in asset_keys:
                    return next(a for a in assets if a.get("key") == key)
                asset = {
                    "id": new_id("a"), "key": key, "label": label[:300], "url": url[:1000], "kind": kind,
                    "status": status, "source": f"autosrc:{run_id}", "note": "", "tags": ["autosrc"],
                    "created_at": now_iso(),
                }
                assets.append(asset)
                asset_keys.add(key)
                return asset

            target_nodes: dict[str, dict[str, Any]] = {}
            for value in targets:
                node = ensure_node(
                    "asset", value, f"autosrc 目标（{run_id}）\n{value}", value if "://" in value else "",
                    "info", f"run:{run_id}:target:{value}",
                )
                target_nodes[value] = node
                ensure_asset(value, value, "web" if "://" in value else "domain", "目标")
            live_nodes_by_url: dict[str, dict[str, Any]] = {}
            host_node: dict[str, dict[str, Any]] = {}
            for live in lives:
                url = str(live.get("url") or "").strip()
                if not url:
                    continue
                summary = "\n".join(
                    line for line in (
                        str(live.get("title") or "")[:120],
                        f"HTTP {live.get('status', '')} · {live.get('server', '')} · {live.get('tech', '')}".strip(),
                        str(live.get("redirect") or ""),
                    ) if line.strip()
                )
                node = ensure_node("asset", url, summary, url, "info", f"run:{run_id}:live:{url}")
                live_nodes_by_url[url] = node
                host = (urlsplit(url).hostname or "").lower()
                if host:
                    host_node[host] = node
                ensure_asset(url, url, "web", f"HTTP {live.get('status', '')}")
                # 根域/目标节点 → live 节点
                for tvalue, tnode in target_nodes.items():
                    thost = (urlsplit(tvalue).hostname or tvalue).lower() if "://" in tvalue else tvalue.lower()
                    if host and thost and (host == thost or host.endswith("." + thost)):
                        link(tnode["id"], node["id"], "解析/存活")
            for finding in findings:
                url = str(finding.get("url") or "").strip()
                check_id = str(finding.get("check_id") or "finding")
                title = str(finding.get("title") or check_id)
                severity = str(finding.get("severity") or "info")
                sev_label = SEVERITY_LABEL.get(severity, severity)
                key = f"run:{run_id}:finding:{check_id}|{url}|{title}"
                summary = "\n".join(
                    line for line in (
                        f"等级：{sev_label}（建议，未人工确认）",
                        f"URL：{url}",
                        f"检测项：{check_id} · 置信度：{finding.get('confidence', '')}",
                        str(finding.get("evidence") or "")[:500],
                        str(finding.get("description") or "")[:500],
                    ) if line.strip()
                )
                node = ensure_node("finding", f"[线索/{sev_label}] {title}", summary, url, "todo", key)
                host = (urlsplit(url).hostname or "").lower() if "://" in url else ""
                source_node = live_nodes_by_url.get(url) or (host_node.get(host) if host else None)
                if source_node:
                    link(source_node["id"], node["id"], "规则命中（待人工验证）")
            self._save_graph(case_id, graph)
            self._save_assets(case_id, assets)
            runs = self._load_runs(case_id)
            record = {
                "run_id": run_id,
                "source_path": str(path),
                "imported_at": now_iso(),
                "started_at": str(data.get("started_at") or ""),
                "finished_at": str(data.get("finished_at") or ""),
                "live_count": len(lives),
                "finding_count": len(findings),
                "targets_count": len(targets),
                "stats": stats,
            }
            runs = [r for r in runs if r.get("run_id") != run_id]
            runs.insert(0, record)
            self._save_runs(case_id, runs)
            self._trail(
                case_id,
                "run.imported",
                f"导入运行：{run_id}",
                f"目标 {len(targets)}，存活 {len(lives)}，规则线索 {len(findings)}（仅线索，需人工验证）",
                refs={"run_id": run_id, "source_path": str(path)},
            )
            return {
                "run_id": run_id,
                "targets": len(targets),
                "lives": len(lives),
                "findings": len(findings),
                "nodes_total": len(graph["nodes"]),
                "edges_total": len(graph["edges"]),
                "record": record,
            }

    def get_run_file(self, case_id: str, run_id: str, relative_path: str) -> tuple[bytes, str]:
        runs = self._load_runs(case_id)
        record = next((r for r in runs if r.get("run_id") == run_id), None)
        if not record:
            raise StudioError("运行记录不存在")
        base = Path(record.get("source_path") or "")
        if not base.is_dir():
            raise StudioError("运行目录已不存在")
        path = allowed_relative(base, relative_path, must_exist=True)
        if not path.is_file():
            raise StudioError("文件不存在")
        if path.stat().st_size > 20 * 1024 * 1024:
            raise StudioError("文件过大")
        data = path.read_bytes()
        suffix = path.suffix.lower()
        content_type = {
            ".html": "text/html; charset=utf-8",
            ".md": "text/markdown; charset=utf-8",
            ".json": "application/json; charset=utf-8",
            ".txt": "text/plain; charset=utf-8",
            ".tsv": "text/tab-separated-values; charset=utf-8",
            ".png": "image/png",
            ".jpg": "image/jpeg",
            ".jpeg": "image/jpeg",
        }.get(suffix, "application/octet-stream")
        return data, content_type

    # ------------------------------------------------------------------ jobs
    def _autosrc_command(self) -> list[str]:
        if is_frozen():
            return [sys.executable, "__autosrc"]
        return [sys.executable, "-m", "autosrc"]

    def _job_public(self, job: dict[str, Any]) -> dict[str, Any]:
        out = dict(job)
        log_file = out.pop("log_file", "")
        if log_file:
            out["log_tail"] = _read_tail(Path(log_file))
        else:
            out["log_tail"] = ""
        return out

    def get_jobs(self, case_id: str) -> list[dict[str, Any]]:
        return self._load_jobs(case_id)

    def get_job(self, case_id: str, job_id: str) -> dict[str, Any]:
        jobs = self._load_jobs(case_id)
        job = next((j for j in jobs if j.get("id") == job_id), None)
        if not job:
            raise StudioError("任务不存在")
        return self._job_public(job)

    def start_scan(self, case_id: str, payload: dict[str, Any]) -> dict[str, Any]:
        if not isinstance(payload, dict):
            raise StudioError("请求格式错误")
        case = self._load_case(case_id)
        raw_targets = payload.get("targets")
        if isinstance(raw_targets, str):
            targets = [line.strip() for line in raw_targets.splitlines()]
        elif isinstance(raw_targets, list):
            targets = [str(x).strip() for x in raw_targets]
        else:
            targets = []
        targets = [t for t in targets if t and not t.startswith("#")]
        targets = list(dict.fromkeys(targets))
        if not targets:
            raise StudioError("请填写至少一个目标（每行一个域名或 URL）")
        if len(targets) > 5000:
            raise StudioError("目标数量过多（上限 5000）")
        raw_stages = payload.get("stages") or STAGES
        if isinstance(raw_stages, str):
            raw_stages = [s.strip() for s in raw_stages.split(",")]
        stages = [s for s in STAGES if s in list(raw_stages)]
        if not stages:
            raise StudioError("至少选择一个阶段")
        dry_run = bool(payload.get("dry_run"))
        if not dry_run and not bool(payload.get("confirmed")):
            raise StudioError("正式运行前请勾选确认：已核对授权范围、资产归属与测试时间窗")
        try:
            qps = float(payload.get("qps", case.get("qps", 5)))
        except (TypeError, ValueError) as exc:
            raise StudioError("QPS 必须是数字") from exc
        qps = max(1.0, min(50.0, qps))
        config_rel = str(payload.get("config_file") or case.get("settings_file") or "config/settings.yaml")
        scope_rel = str(payload.get("scope_file") or case.get("scope_file") or "config/scope.yaml")
        config_path, config_rel = self._project_file(config_rel, must_exist=True, label="配置文件")
        scope_path, scope_rel = self._project_file(scope_rel, must_exist=True, label="范围文件")
        with self._lock:
            job_id = new_id("job")
            case_dir = self._case_dir(case_id)
            targets_path = case_dir / "scan-input" / f"{job_id}.txt"
            atomic_write_text(targets_path, "\n".join(targets) + "\n")
            log_path = case_dir / "jobs" / f"{job_id}.log"
            log_path.parent.mkdir(parents=True, exist_ok=True)
            run_dir = case_dir / "runs" / job_id
            name = str(payload.get("name") or case.get("name") or "SRC").strip()[:80]
            cmd = self._autosrc_command() + [
                "--config", str(config_path),
                "--scope", str(scope_path),
                "scan",
                "-t", str(targets_path),
                "-n", name,
                "--stages", ",".join(stages),
                "--qps", str(qps),
                "--run-dir", str(run_dir),
            ]
            if dry_run:
                cmd.append("--dry-run")
            job: dict[str, Any] = {
                "id": job_id,
                "case_id": case_id,
                "type": "scan",
                "status": "running",
                "dry_run": dry_run,
                "created_at": now_iso(),
                "finished_at": "",
                "returncode": None,
                "run_dir": str(run_dir),
                "log_file": str(log_path),
                "stages": stages,
                "qps": qps,
                "scope_file": scope_rel,
                "config_file": config_rel,
                "targets_count": len(targets),
                "targets_file": str(targets_path),
                "import_summary": None,
                "cancel_requested": False,
            }
            jobs = self._load_jobs(case_id)
            jobs.insert(0, job)
            self._save_jobs(case_id, jobs)
            log_handle = None
            try:
                env = os.environ.copy()
                env["PYTHONIOENCODING"] = "utf-8"
                env["PYTHONUTF8"] = "1"
                env["SRC_STUDIO_PROJECT_ROOT"] = str(self.project_root)
                log_handle = log_path.open("wb")
                creationflags = getattr(subprocess, "CREATE_NO_WINDOW", 0) if os.name == "nt" else 0
                proc = subprocess.Popen(
                    cmd,
                    cwd=str(self.project_root),
                    stdin=subprocess.DEVNULL,
                    stdout=log_handle,
                    stderr=subprocess.STDOUT,
                    env=env,
                    creationflags=creationflags,
                )
            except Exception as exc:  # noqa: BLE001
                if log_handle is not None:
                    try:
                        log_handle.write(f"启动失败：{exc}\n".encode("utf-8"))
                        log_handle.close()
                    except OSError:
                        pass
                job["status"] = "failed"
                job["finished_at"] = now_iso()
                job["error"] = f"启动失败：{exc}"
                self._save_jobs(case_id, jobs)
                raise StudioError(job["error"]) from exc
            self._jobs[job_id] = {"proc": proc, "log_handle": log_handle, "cancel_requested": False}
            self._trail(case_id, "scan.started", f"启动 autosrc 任务：{job_id}", f"目标 {len(targets)}，阶段 {','.join(stages)}，QPS {qps}，干跑={dry_run}", refs={"job_id": job_id})
            thread = threading.Thread(target=self._wait_job, args=(case_id, job_id), daemon=True, name=f"studio-{job_id}")
            thread.start()
            return self._job_public(job)

    def _wait_job(self, case_id: str, job_id: str) -> None:
        entry = self._jobs.get(job_id)
        if not entry:
            return
        proc: subprocess.Popen = entry["proc"]
        try:
            returncode = proc.wait()
        except Exception as exc:  # noqa: BLE001
            LOG.warning("任务等待失败 %s: %s", job_id, exc)
            returncode = -1
        finally:
            try:
                entry.get("log_handle") and entry["log_handle"].close()
            except Exception:  # noqa: BLE001
                pass
        import_summary = None
        import_error = ""
        with self._lock:
            jobs = self._load_jobs(case_id)
            job = next((j for j in jobs if j.get("id") == job_id), None)
            if not job:
                return
            cancelled = bool(entry.get("cancel_requested") or job.get("cancel_requested"))
            will_import = returncode == 0 and not job.get("dry_run") and not cancelled
            job["returncode"] = returncode
            job["finished_at"] = now_iso()
            if cancelled:
                job["status"] = "cancelled"
            elif will_import:
                # 先进入 importing，避免前端在自动导入完成前看到 done 而停止轮询。
                job["status"] = "importing"
            elif returncode == 0:
                job["status"] = "done"
            else:
                job["status"] = "failed"
            self._save_jobs(case_id, jobs)
            if will_import:
                try:
                    import_summary = self.ingest_run(case_id, job["run_dir"])
                    job["import_summary"] = import_summary
                    job["status"] = "done"
                    self._save_jobs(case_id, jobs)
                except Exception as exc:  # noqa: BLE001
                    import_error = str(exc)
                    job["status"] = "import_failed"
                    job["error"] = f"扫描完成但导入失败：{exc}"
                    self._save_jobs(case_id, jobs)
            else:
                status_text = "取消" if cancelled else ("干跑完成" if job.get("dry_run") else f"退出码 {returncode}")
                self._trail(case_id, "scan.finished", f"任务结束：{job_id}", status_text, refs={"job_id": job_id, "returncode": returncode, "status": job["status"]})
            if import_summary:
                self._trail(case_id, "scan.imported", f"任务结果已导入：{job_id}", f"存活 {import_summary['lives']}，规则线索 {import_summary['findings']}", refs={"job_id": job_id, "run_id": import_summary["run_id"]})
        self._jobs.pop(job_id, None)

    def cancel_job(self, case_id: str, job_id: str) -> dict[str, Any]:
        with self._lock:
            entry = self._jobs.get(job_id)
            if not entry or entry["proc"].poll() is not None:
                raise StudioError("任务已结束或不在运行")
            entry["cancel_requested"] = True
            jobs = self._load_jobs(case_id)
            job = next((j for j in jobs if j.get("id") == job_id), None)
            if job:
                job["status"] = "cancelling"
                job["cancel_requested"] = True
                self._save_jobs(case_id, jobs)
            try:
                entry["proc"].terminate()
            except OSError:
                pass
            return {"ok": True, "job_id": job_id, "status": "cancelling"}

    def _recover_jobs(self) -> None:
        if not self.cases_dir.is_dir():
            return
        for folder in self.cases_dir.iterdir():
            jobs_file = folder / "jobs.json"
            if not jobs_file.exists():
                continue
            try:
                jobs = read_json(jobs_file, [])
                changed = False
                for job in jobs if isinstance(jobs, list) else []:
                    if isinstance(job, dict) and job.get("status") in ("running", "cancelling"):
                        job["status"] = "interrupted"
                        job["finished_at"] = now_iso()
                        job["error"] = "服务重启，任务已中断"
                        changed = True
                if changed:
                    atomic_write_json(jobs_file, jobs)
            except Exception:  # noqa: BLE001
                continue

    # ------------------------------------------------------------------ AI assistant
    def get_ai_chat(self, case_id: str) -> dict[str, Any]:
        self._case_dir(case_id)
        data = read_json(self._case_file(case_id, "ai_chat.json"), None)
        messages: list[dict[str, str]] = []
        updated_at = ""
        if isinstance(data, dict) and isinstance(data.get("messages"), list):
            updated_at = str(data.get("updated_at") or "")
            for item in data["messages"][-200:]:
                if not isinstance(item, dict):
                    continue
                role = str(item.get("role") or "")
                content = item.get("content")
                if role in ("user", "assistant") and isinstance(content, str):
                    messages.append({"role": role, "content": content[:20000], "ts": str(item.get("ts") or "")[:40]})
        return {"messages": messages, "updated_at": updated_at}

    def save_ai_chat(self, case_id: str, data: dict[str, Any]) -> dict[str, Any]:
        if not isinstance(data, dict) or not isinstance(data.get("messages"), list):
            raise StudioError("messages 必须是数组")
        clean: list[dict[str, str]] = []
        for item in data["messages"][-200:]:
            if not isinstance(item, dict):
                continue
            role = str(item.get("role") or "")
            if role not in ("user", "assistant"):
                continue
            content = item.get("content")
            if not isinstance(content, str) or not content.strip():
                continue
            clean.append({"role": role, "content": content[:20000], "ts": str(item.get("ts") or "")[:40]})
        now = now_iso()
        atomic_write_json(self._case_file(case_id, "ai_chat.json"), {"messages": clean, "updated_at": now})
        return {"ok": True, "messages_count": len(clean), "updated_at": now}

    def ai_chat(self, data: dict[str, Any]) -> dict[str, Any]:
        if not isinstance(data, dict):
            raise StudioError("请求格式错误")
        provider_id = str(data.get("provider_id") or "").strip()
        if not provider_id:
            raise StudioError("请先选择模型配置")
        messages = clean_messages(data.get("messages"))
        case_id = str(data.get("case_id") or "").strip() or None
        if case_id:
            self._load_case(case_id)
        use_context = bool(data.get("use_context", True))
        try:
            temperature = float(data.get("temperature", 0.3))
        except (TypeError, ValueError) as exc:
            raise StudioError("temperature 必须是数字") from exc
        temperature = max(0.0, min(2.0, temperature))
        try:
            max_tokens = int(data.get("max_tokens", 1200))
        except (TypeError, ValueError) as exc:
            raise StudioError("max_tokens 必须是整数") from exc
        max_tokens = max(64, min(4096, max_tokens))
        full_messages = chat_messages_with_context(self, case_id, messages, use_context) if case_id else [
            {"role": "system", "content": AI_SYSTEM_PROMPT}
        ] + messages
        return self.ai.chat(provider_id, full_messages, temperature=temperature, max_tokens=max_tokens)

    def ai_chat_providers(self) -> list[dict[str, Any]]:
        return self.ai.list_providers_public()

    # ------------------------------------------------------------------ knowledge
    def knowledge(self) -> dict[str, Any]:
        path = self._resource_path("knowledge/techniques.json")
        try:
            mtime = path.stat().st_mtime
        except OSError as exc:
            raise StudioError("知识库文件不存在：knowledge/techniques.json") from exc
        if self._knowledge_cache and self._knowledge_cache[0] == mtime:
            return self._knowledge_cache[1]
        data = read_json(path, {})
        if not isinstance(data, dict):
            raise StudioError("知识库格式错误")
        self._knowledge_cache = (mtime, data)
        return data

    def knowledge_meta(self) -> dict[str, Any]:
        kb = self.knowledge()
        return {
            "techniques": len(kb.get("techniques") or []),
            "bottlenecks": len(kb.get("bottlenecks") or []),
            "queries": len(kb.get("queries") or []),
            "updated": kb.get("updated", ""),
        }

    def search_knowledge(self, query: str = "", kind: str = "all", category: str = "", limit: int = 30) -> dict[str, Any]:
        kb = self.knowledge()
        tokens = [t for t in re.split(r"\s+", str(query or "").strip().lower()) if t]
        limit = max(1, min(100, int(limit or 30)))

        def haystack(items: list[Any]) -> str:
            parts: list[str] = []
            for item in items:
                if isinstance(item, dict):
                    parts.append(haystack(list(item.values())))
                elif isinstance(item, (list, tuple)):
                    parts.append(haystack(list(item)))
                elif item is not None:
                    parts.append(str(item))
            return "\n".join(parts).lower()

        def matches(obj: dict[str, Any], fields: list[str], title_keys: list[str]) -> bool:
            if category and obj.get("category") != category:
                return False
            if not tokens:
                return True
            hay = haystack([obj.get(k) for k in fields])
            return all(tok in hay for tok in tokens)

        out: dict[str, Any] = {"query": query, "techniques": [], "bottlenecks": [], "queries": [], "total": 0}
        if kind in ("all", "techniques", "technique"):
            fields = ["id", "name", "category", "aliases", "summary", "where", "signals", "minimal_proof", "evidence", "stop", "bottlenecks", "skills"]
            for item in kb.get("techniques") or []:
                if matches(item, fields, ["name", "aliases"]):
                    out["techniques"].append(item)
        if kind in ("all", "bottlenecks", "bottleneck"):
            fields = ["id", "title", "symptoms", "first_split", "search", "next", "stop", "techniques"]
            for item in kb.get("bottlenecks") or []:
                if matches(item, fields, ["title"]):
                    out["bottlenecks"].append(item)
        if kind in ("all", "queries", "query"):
            fields = ["source", "syntax", "usage"]
            for item in kb.get("queries") or []:
                if matches(item, fields, ["source", "syntax"]):
                    out["queries"].append(item)
        out["techniques"] = out["techniques"][:limit]
        out["bottlenecks"] = out["bottlenecks"][:limit]
        out["queries"] = out["queries"][:limit]
        out["total"] = len(out["techniques"]) + len(out["bottlenecks"]) + len(out["queries"])
        return out

    # ------------------------------------------------------------------ workflows
    def list_workflows(self) -> list[dict[str, Any]]:
        path = self._resource_path("workflows/index.json")
        data = read_json(path, {})
        items = data.get("workflows") if isinstance(data, dict) else []
        out: list[dict[str, Any]] = []
        for item in items or []:
            if not isinstance(item, dict):
                continue
            file_name = str(item.get("file") or "")
            if not file_name or "/" in file_name or "\\" in file_name or not file_name.endswith(".md"):
                continue
            if not (self._resource_path("workflows") / file_name).exists():
                continue
            out.append({
                "id": item.get("id") or file_name[:-3],
                "title": item.get("title") or file_name[:-3],
                "description": item.get("description") or "",
                "phase": item.get("phase") or "",
                "minutes": item.get("minutes") or 0,
                "file": file_name,
            })
        return out

    def read_workflow(self, key: str) -> dict[str, Any]:
        key = str(key or "").strip()
        for item in self.list_workflows():
            if key in (item["id"], item["title"], item["file"]):
                path = self._resource_path("workflows") / item["file"]
                try:
                    content = path.read_text(encoding="utf-8")
                except OSError as exc:
                    raise StudioError(f"读取工作流失败：{exc}") from exc
                return {**item, "content": content}
        raise StudioError(f"工作流不存在：{key}")

    # ------------------------------------------------------------------ vulnerabilities
    def _new_vuln_meta(self, case_id: str, case: dict[str, Any], data: dict[str, Any]) -> dict[str, Any]:
        vid = new_id("v")
        now = now_iso()
        meta: dict[str, Any] = {
            "id": vid,
            "case_id": case_id,
            "title": "未命名漏洞",
            "vuln_type": "",
            "severity": "",
            "status": "线索",
            "platform": case.get("platform", ""),
            "template": "standard",
            "asset": "",
            "asset_url": "",
            "method": "",
            "endpoint": "",
            "param": "",
            "precondition": "",
            "affected_scope": "",
            "impact": "",
            "root_cause": "",
            "remediation": "",
            "expected": "",
            "actual": "",
            "modules": "",
            "environment": "",
            "accounts": "",
            "discovered_at": "",
            "declaration": "",
            "manual_repro": "",
            "ai_usage": "",
            "timeline_note": "",
            "repro_steps": [],
            "facts": [],
            "inferences": [],
            "hypotheses": [],
            "qa": {**{k: False for k in QA_KEYS}, "note": ""},
            "attachments": [],
            "images": [],
            "created_at": now,
            "updated_at": now,
        }
        self._apply_vuln_fields(meta, data, creating=True)
        return meta

    def _apply_vuln_fields(self, meta: dict[str, Any], data: dict[str, Any], *, creating: bool = False) -> None:
        if not isinstance(data, dict):
            raise StudioError("请求格式错误")
        if "title" in data:
            title = str(data.get("title") or "").strip()
            if not title and not creating:
                raise StudioError("漏洞标题不能为空")
            meta["title"] = (title or "未命名漏洞")[:240]
        if "vuln_type" in data:
            meta["vuln_type"] = str(data.get("vuln_type") or "").strip()[:120]
        if "severity" in data:
            severity = str(data.get("severity") or "").strip().lower()
            if severity not in SEVERITIES and severity != "":
                raise StudioError("无效的危害等级")
            meta["severity"] = severity
        if "status" in data:
            status = str(data.get("status") or "").strip()
            if status not in VULN_STATUSES:
                raise StudioError("无效的漏洞状态")
            meta["status"] = status
        if "platform" in data:
            meta["platform"] = str(data.get("platform") or "").strip()[:80]
        if "template" in data:
            template = str(data.get("template") or "standard").strip()
            if template not in TEMPLATES:
                raise StudioError("无效的报告模板")
            meta["template"] = template
        for key in VULN_TEXT_LIMITS:
            if key in data and key not in ("title", "platform"):
                meta[key] = str(data.get(key) or "").strip()[:VULN_TEXT_LIMITS[key]]
        for key in VULN_LONG_FIELDS:
            if key in data:
                meta[key] = str(data.get(key) or "").strip()[:12000]
        for key in ("repro_steps", "facts", "inferences", "hypotheses"):
            if key in data:
                meta[key] = clean_list(data.get(key), item_limit=6000, max_items=80)
        if "qa" in data and isinstance(data.get("qa"), dict):
            qa = meta.setdefault("qa", {**{k: False for k in QA_KEYS}, "note": ""})
            for key in QA_KEYS:
                if key in data["qa"]:
                    qa[key] = bool(data["qa"][key])
            if "note" in data["qa"]:
                qa["note"] = str(data["qa"].get("note") or "")[:4000]
        if creating and "status" not in data:
            meta["status"] = "线索"

    def _vuln_public(self, case_id: str, vuln_id: str) -> dict[str, Any]:
        vdir = self._vuln_dir(case_id, vuln_id)
        meta = read_json(vdir / "meta.json", {})
        if not isinstance(meta, dict):
            raise StudioError("漏洞数据损坏")
        report_path = vdir / "report.md"
        report = report_path.read_text(encoding="utf-8") if report_path.exists() else ""
        manifest = read_json(vdir / "manifest.json", {}) or {}
        qa = meta.get("qa") or {}
        return {
            "meta": meta,
            "report": report,
            "manifest": manifest,
            "placeholders": report_placeholders(report),
            "qa_passed": all(bool(qa.get(k)) for k in QA_KEYS),
            "report_sha256": _sha(report.encode("utf-8")),
            "files": {
                "attachments": meta.get("attachments") or [],
                "images": meta.get("images") or [],
            },
        }

    def _write_manifest(self, case_id: str, vuln_id: str, meta: dict[str, Any]) -> None:
        vdir = self._vuln_dir(case_id, vuln_id)
        report_path = vdir / "report.md"
        report_sha = _sha(report_path.read_bytes()) if report_path.exists() else ""
        manifest = {
            "version": 1,
            "vuln_id": vuln_id,
            "updated_at": now_iso(),
            "policy": {
                "attachments": "txt-only; byte-copy; sha256 recorded",
                "images": "original PNG/JPEG bytes only; no crop, transpose, transcode, annotation, or synthesis",
            },
            "report_sha256": report_sha,
            "attachments": meta.get("attachments") or [],
            "images": meta.get("images") or [],
        }
        atomic_write_json(vdir / "manifest.json", manifest)

    def _sync_vuln_node(self, case_id: str, meta: dict[str, Any], *, log: bool = False) -> None:
        graph = self._load_graph(case_id)
        node = next((n for n in graph["nodes"] if n.get("vuln_id") == meta["id"]), None)
        if not node:
            return
        node["title"] = f"[漏洞] {meta.get('title') or '未命名漏洞'}"[:300]
        node["status"] = AVATAR_STATUS.get(meta.get("status", "线索"), "todo")
        node["url"] = str(meta.get("asset_url") or node.get("url") or "")[:1000]
        node["summary"] = "\n".join(x for x in (
            f"状态：{meta.get('status', '线索')} · 等级：{SEVERITY_LABEL.get(meta.get('severity', ''), meta.get('severity') or '未定级')}",
            f"类型：{meta.get('vuln_type') or '未填写'}",
            str(meta.get("impact") or "")[:400],
        ) if x)
        node["updated_at"] = now_iso()
        self._save_graph(case_id, graph)

    def create_vulnerability(self, case_id: str, data: dict[str, Any]) -> dict[str, Any]:
        with self._lock:
            case = self._load_case(case_id)
            meta = self._new_vuln_meta(case_id, case, data)
            vid = meta["id"]
            vdir = resolve_inside(self._case_file(case_id, "vulnerabilities"), vid)
            (vdir / "attachments").mkdir(parents=True, exist_ok=True)
            (vdir / "images").mkdir(parents=True, exist_ok=True)
            atomic_write_json(vdir / "meta.json", meta)
            atomic_write_text(vdir / "report.md", render_report(meta))
            self._write_manifest(case_id, vid, meta)
            node = self.add_node(case_id, {
                "node_type": "finding",
                "title": f"[漏洞] {meta['title']}",
                "summary": f"状态：{meta['status']} · 类型：{meta['vuln_type'] or '未填写'}",
                "status": AVATAR_STATUS.get(meta["status"], "todo"),
                "url": meta.get("asset_url") or "",
                "vuln_id": vid,
            }, _log=False)
            self._trail(case_id, "vuln.created", f"新建漏洞：{meta['title']}", f"模板：{meta['template']}；状态：{meta['status']}", node_id=node["id"], refs={"vuln_id": vid})
            return self._vuln_public(case_id, vid)

    def list_vulnerabilities(self, case_id: str) -> list[dict[str, Any]]:
        vuln_root = self._case_file(case_id, "vulnerabilities")
        if not vuln_root.is_dir():
            return []
        out: list[dict[str, Any]] = []
        for folder in vuln_root.iterdir():
            if not folder.is_dir() or not (folder / "meta.json").exists():
                continue
            try:
                meta = read_json(folder / "meta.json", {})
                if not isinstance(meta, dict):
                    continue
                out.append({
                    "id": meta.get("id") or folder.name,
                    "title": meta.get("title") or "未命名漏洞",
                    "vuln_type": meta.get("vuln_type") or "",
                    "severity": meta.get("severity") or "",
                    "status": meta.get("status") or "线索",
                    "template": meta.get("template") or "standard",
                    "platform": meta.get("platform") or "",
                    "asset": meta.get("asset") or "",
                    "asset_url": meta.get("asset_url") or "",
                    "attachment_count": len(meta.get("attachments") or []),
                    "image_count": len(meta.get("images") or []),
                    "qa_passed": all(bool((meta.get("qa") or {}).get(k)) for k in QA_KEYS),
                    "created_at": meta.get("created_at") or "",
                    "updated_at": meta.get("updated_at") or "",
                })
            except StudioError:
                continue
        out.sort(key=lambda v: (v.get("updated_at") or "", v.get("id") or ""), reverse=True)
        return out

    def get_vulnerability(self, case_id: str, vuln_id: str) -> dict[str, Any]:
        return self._vuln_public(case_id, vuln_id)

    def update_vulnerability(self, case_id: str, vuln_id: str, data: dict[str, Any]) -> dict[str, Any]:
        if not isinstance(data, dict):
            raise StudioError("请求格式错误")
        with self._lock:
            vdir = self._vuln_dir(case_id, vuln_id)
            meta = read_json(vdir / "meta.json", {})
            if not isinstance(meta, dict):
                raise StudioError("漏洞数据损坏")
            self._apply_vuln_fields(meta, data)
            meta["updated_at"] = now_iso()
            atomic_write_json(vdir / "meta.json", meta)
            rendered = False
            if data.get("regenerate"):
                atomic_write_text(vdir / "report.md", render_report(meta))
                rendered = True
            self._write_manifest(case_id, vuln_id, meta)
            self._sync_vuln_node(case_id, meta)
            self._trail(case_id, "vuln.updated", f"更新漏洞：{meta['title']}", "重新生成报告" if rendered else "更新结构化信息", refs={"vuln_id": vuln_id})
            return self._vuln_public(case_id, vuln_id)

    def render_vulnerability(self, case_id: str, vuln_id: str, template: str | None = None) -> dict[str, Any]:
        with self._lock:
            vdir = self._vuln_dir(case_id, vuln_id)
            meta = read_json(vdir / "meta.json", {})
            if template:
                if template not in TEMPLATES:
                    raise StudioError("无效的报告模板")
                meta["template"] = template
            meta["updated_at"] = now_iso()
            atomic_write_text(vdir / "report.md", render_report(meta))
            atomic_write_json(vdir / "meta.json", meta)
            self._write_manifest(case_id, vuln_id, meta)
            self._trail(case_id, "report.generated", f"生成报告正文：{meta['title']}", f"模板：{meta['template']}（未填写项保留占位）", refs={"vuln_id": vuln_id})
            return self._vuln_public(case_id, vuln_id)

    def save_report(self, case_id: str, vuln_id: str, content: str) -> dict[str, Any]:
        if not isinstance(content, str):
            raise StudioError("报告内容必须是文本")
        if len(content.encode("utf-8")) > 2 * 1024 * 1024:
            raise StudioError("报告过大（上限 2MB）")
        with self._lock:
            vdir = self._vuln_dir(case_id, vuln_id)
            meta = read_json(vdir / "meta.json", {})
            meta["updated_at"] = now_iso()
            atomic_write_text(vdir / "report.md", content)
            atomic_write_json(vdir / "meta.json", meta)
            self._write_manifest(case_id, vuln_id, meta)
            self._trail(case_id, "report.updated", f"保存报告正文：{meta.get('title', vuln_id)}", f"长度 {len(content)} 字符", refs={"vuln_id": vuln_id})
            return self._vuln_public(case_id, vuln_id)

    def _unique_name(self, directory: Path, desired: str) -> str:
        existing = {p.name.lower() for p in directory.iterdir() if p.is_file()} if directory.is_dir() else set()
        if desired.lower() not in existing:
            return desired
        stem, dot, ext = desired.rpartition(".")
        if not dot:
            stem, ext = desired, ""
        i = 2
        while True:
            candidate = f"{stem}-{i}{'.' + ext if ext else ''}"
            if candidate.lower() not in existing:
                return candidate
            i += 1

    def add_text_attachment(self, case_id: str, vuln_id: str, filename: str, content: str | bytes) -> dict[str, Any]:
        original = str(filename or "").strip()
        if not original.lower().endswith(".txt"):
            raise StudioError("txt 附件仅接受 .txt 文件")
        data = content.encode("utf-8") if isinstance(content, str) else bytes(content)
        if not data:
            raise StudioError("附件内容为空")
        if len(data) > MAX_ATTACHMENT:
            raise StudioError("附件过大（上限 2MB）")
        digest = _sha(data)
        with self._lock:
            vdir = self._vuln_dir(case_id, vuln_id)
            meta = read_json(vdir / "meta.json", {})
            for item in meta.get("attachments") or []:
                if item.get("sha256") == digest:
                    return {**self._vuln_public(case_id, vuln_id), "deduped": True}
            safe = sanitize_filename(original, fallback="evidence.txt")
            if not safe.lower().endswith(".txt"):
                safe = (safe.rstrip(".") or "evidence") + ".txt"
            attach_dir = vdir / "attachments"
            attach_dir.mkdir(exist_ok=True)
            name = self._unique_name(attach_dir, safe)
            atomic_write_bytes(attach_dir / name, data)
            item = {
                "name": name,
                "original_name": original[:240],
                "size": len(data),
                "sha256": digest,
                "imported_at": now_iso(),
            }
            meta.setdefault("attachments", []).append(item)
            meta["updated_at"] = now_iso()
            atomic_write_json(vdir / "meta.json", meta)
            self._write_manifest(case_id, vuln_id, meta)
            self._trail(case_id, "attachment.added", f"新增 txt 附件：{name}", f"{len(data)} 字节 · sha256 {digest[:16]}…", refs={"vuln_id": vuln_id, "name": name})
            return {**self._vuln_public(case_id, vuln_id), "deduped": False}

    def add_screenshot(self, case_id: str, vuln_id: str, filename: str, content: bytes, source_url: str = "", captured_at: str = "", note: str = "") -> dict[str, Any]:
        data = bytes(content or b"")
        if not data:
            raise StudioError("图片内容为空")
        if len(data) > MAX_IMAGE:
            raise StudioError("图片过大（上限 8MB）")
        detected = _detect_image(data)
        if not detected:
            raise StudioError("截图只接受原始 PNG/JPEG 文件（不支持 SVG/WebP/编辑后的占位图）")
        fmt, ext, width, height = detected
        if width <= 0 or height <= 0 or width > 30000 or height > 30000:
            raise StudioError("图片尺寸异常")
        digest = _sha(data)
        original = str(filename or f"screenshot{ext}").strip()
        with self._lock:
            vdir = self._vuln_dir(case_id, vuln_id)
            meta = read_json(vdir / "meta.json", {})
            for item in meta.get("images") or []:
                if item.get("sha256") == digest:
                    return {**self._vuln_public(case_id, vuln_id), "deduped": True}
            safe = sanitize_filename(original, fallback="screenshot" + ext)
            stem = Path(safe).stem or "screenshot"
            # 按真实魔数决定扩展名，原本的字节保持不动
            desired = sanitize_filename(stem + ext, fallback="screenshot" + ext)
            img_dir = vdir / "images"
            img_dir.mkdir(exist_ok=True)
            name = self._unique_name(img_dir, desired)
            atomic_write_bytes(img_dir / name, data)
            item = {
                "name": name,
                "original_name": original[:240],
                "format": fmt,
                "width": width,
                "height": height,
                "size": len(data),
                "sha256": digest,
                "source_url": str(source_url or "").strip()[:1000],
                "captured_at": str(captured_at or "").strip()[:80],
                "note": str(note or "").strip()[:500],
                "imported_at": now_iso(),
            }
            meta.setdefault("images", []).append(item)
            meta["updated_at"] = now_iso()
            atomic_write_json(vdir / "meta.json", meta)
            self._write_manifest(case_id, vuln_id, meta)
            self._trail(case_id, "screenshot.added", f"新增原始截图：{name}", f"{width}×{height} {fmt.upper()} · {len(data)} 字节 · sha256 {digest[:16]}…", refs={"vuln_id": vuln_id, "name": name})
            return {**self._vuln_public(case_id, vuln_id), "deduped": False}

    def get_evidence_file(self, case_id: str, vuln_id: str, kind: str, name: str) -> tuple[bytes, str, str]:
        if kind not in ("attachment", "image"):
            raise StudioError("未知的证据类型")
        vdir = self._vuln_dir(case_id, vuln_id)
        meta = read_json(vdir / "meta.json", {})
        items = meta.get("attachments" if kind == "attachment" else "images") or []
        item = next((i for i in items if i.get("name") == name), None)
        if not item:
            raise StudioError("证据文件不存在")
        folder = "attachments" if kind == "attachment" else "images"
        path = resolve_inside(vdir, folder, str(item["name"]))
        if not path.is_file():
            raise StudioError("证据文件已丢失")
        content_type = "text/plain; charset=utf-8" if kind == "attachment" else ("image/png" if item.get("format") == "png" else "image/jpeg")
        return path.read_bytes(), content_type, str(item["name"])

    def verify_vulnerability(self, case_id: str, vuln_id: str) -> dict[str, Any]:
        vdir = self._vuln_dir(case_id, vuln_id)
        meta = read_json(vdir / "meta.json", {})
        manifest = read_json(vdir / "manifest.json", {}) or {}
        failures: list[dict[str, str]] = []
        checked = 0

        def check_file(rel: str, expected_sha: str, label: str) -> None:
            nonlocal checked
            checked += 1
            path = resolve_inside(vdir, rel)
            if not path.is_file():
                failures.append({"item": label, "reason": "文件缺失"})
                return
            if _sha(path.read_bytes()) != expected_sha:
                failures.append({"item": label, "reason": "SHA-256 与清单不一致（文件被改动）"})

        for item in meta.get("attachments") or []:
            check_file(f"attachments/{item.get('name')}", str(item.get("sha256") or ""), f"attachments/{item.get('name')}")
        for item in meta.get("images") or []:
            check_file(f"images/{item.get('name')}", str(item.get("sha256") or ""), f"images/{item.get('name')}")
        report_path = vdir / "report.md"
        if report_path.exists():
            checked += 1
            expected = str(manifest.get("report_sha256") or "")
            if expected and _sha(report_path.read_bytes()) != expected:
                failures.append({"item": "report.md", "reason": "报告与 manifest 记录的哈希不一致"})
        return {"ok": not failures, "checked": checked, "failures": failures}

    def export_vulnerability(self, case_id: str, vuln_id: str) -> tuple[bytes, str]:
        with self._lock:
            vdir = self._vuln_dir(case_id, vuln_id)
            meta = read_json(vdir / "meta.json", {})
            report_path = vdir / "report.md"
            if not report_path.exists():
                raise StudioError("report.md 不存在")
            verification = self.verify_vulnerability(case_id, vuln_id)
            if not verification["ok"]:
                raise StudioError("完整性校验失败，拒绝导出：" + "；".join(f"{f['item']} {f['reason']}" for f in verification["failures"]))
            top = sanitize_title_folder(str(meta.get("title") or "漏洞报告"))
            buf = io.BytesIO()
            with zipfile.ZipFile(buf, "w", compression=zipfile.ZIP_DEFLATED) as zf:
                zf.writestr(f"{top}/report.md", report_path.read_bytes())
                for kind, folder in (("attachments", "attachments"), ("images", "images")):
                    for item in meta.get(kind) or []:
                        name = str(item.get("name") or "")
                        if not name:
                            continue
                        path = resolve_inside(vdir, folder, name)
                        if not path.is_file():
                            raise StudioError(f"证据文件缺失：{name}")
                        zf.writestr(f"{top}/{folder}/{name}", path.read_bytes())
                if (vdir / "images").is_dir():
                    lines = []
                    for item in meta.get("images") or []:
                        lines.append(f"{item.get('sha256', '')}  {item.get('name', '')}")
                    sha_text = "\n".join(lines) + ("\n" if lines else "")
                    zf.writestr(f"{top}/images/sha256.txt", sha_text.encode("utf-8"))
            filename = f"{top}.zip"
            self._trail(case_id, "vuln.exported", f"导出漏洞包：{meta.get('title', vuln_id)}", f"zip 包 {len(buf.getvalue())} 字节；完整性校验通过", refs={"vuln_id": vuln_id})
            return buf.getvalue(), filename

    # ------------------------------------------------------------------ bridge helpers
    def latest_case_id(self) -> str | None:
        cases = self.list_cases()
        return cases[0]["id"] if cases else None

    def resolve_case(self, case_id: str | None) -> str:
        if case_id:
            self._load_case(case_id)
            return case_id
        latest = self.latest_case_id()
        if not latest:
            raise StudioError("还没有案例，请先在工作台新建项目")
        return latest

    def bootstrap(self) -> dict[str, Any]:
        return {
            "app": "SRC Studio",
            "version": __version__,
            "home": str(self.home),
            "project_root": str(self.project_root),
            "cases": self.list_cases(),
            "knowledge_meta": self.knowledge_meta(),
            "workflows": self.list_workflows(),
            "scope_files": self._list_config_files("scope*.yaml"),
            "settings_files": self._list_config_files("settings*.yaml"),
            "has_autosrc": (self.project_root / "autosrc").is_dir() or is_frozen(),
            "ai_providers": self.ai.list_providers_public(),
            "ops_knowledge_meta": self.ops.knowledge_meta(),
        }
