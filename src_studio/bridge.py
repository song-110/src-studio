"""DSH 插件与命令行之间的 JSON 桥接（stdin -> stdout）。"""
from __future__ import annotations

import json
import sys
from pathlib import Path
from typing import Any

from . import __version__
from .paths import default_home, project_root as resolve_project_root
from .service import StudioService
from .storage import StudioError, read_json


def _runtime_info(home: Path) -> dict[str, Any] | None:
    info = read_json(home / "runtime.json", None)
    if isinstance(info, dict):
        return info
    return None


def execute(service: StudioService, request: dict[str, Any]) -> dict[str, Any]:
    if not isinstance(request, dict):
        raise StudioError("请求必须是 JSON 对象")
    action = str(request.get("action") or "").strip()

    if action in ("overview", "status"):
        return {
            "ok": True,
            "version": __version__,
            "home": str(service.home),
            "project_root": str(service.project_root),
            "cases": service.list_cases(),
            "knowledge_meta": service.knowledge_meta(),
            "runtime": _runtime_info(service.home),
            "next": "用 src_studio_record 记录节点/轨迹；用 src_studio_workflow 读取完整工作流。",
        }
    if action in ("cases.list", "list_cases"):
        return {"ok": True, "cases": service.list_cases()}
    if action in ("cases.create", "create_case"):
        case = service.create_case(request.get("data") or {})
        return {"ok": True, "case": case}
    if action in ("cases.update", "update_case"):
        cid = service.resolve_case(request.get("case_id"))
        case = service.update_case(cid, request.get("data") or {})
        return {"ok": True, "case": case}
    if action == "record":
        cid = service.resolve_case(request.get("case_id"))
        node_type = request.get("node_type", "note")
        if node_type in ("", "none", None):
            node_type = None
        title = str(request.get("title") or "").strip()
        if not title:
            raise StudioError("title 不能为空")
        result = service.add_trail(cid, {
            "title": title,
            "detail": request.get("detail") or "",
            "node_type": node_type,
            "status": request.get("status") or None,
            "asset_url": request.get("asset_url") or request.get("url") or "",
            "tags": request.get("tags") or [],
            "kind": request.get("kind") or ("note" if not node_type else "node.created"),
        })
        return {"ok": True, "case_id": cid, "trail": result["trail"], "node": result["node"]}
    if action == "link":
        cid = service.resolve_case(request.get("case_id"))
        edge = service.add_edge(cid, {
            "from": request.get("from_node") or request.get("from"),
            "to": request.get("to_node") or request.get("to"),
            "label": request.get("label") or "关联",
        })
        return {"ok": True, "case_id": cid, "edge": edge}
    if action == "vuln.create":
        cid = service.resolve_case(request.get("case_id"))
        fields = request.get("fields") if isinstance(request.get("fields"), dict) else {}
        vuln = service.create_vulnerability(cid, fields)
        return {"ok": True, "case_id": cid, "vuln": vuln}
    if action == "vuln.update":
        cid = service.resolve_case(request.get("case_id"))
        vuln_id = str(request.get("vuln_id") or "").strip()
        if not vuln_id:
            raise StudioError("vuln_id 不能为空")
        fields = request.get("fields") if isinstance(request.get("fields"), dict) else {}
        vuln = service.update_vulnerability(cid, vuln_id, fields)
        return {"ok": True, "case_id": cid, "vuln": vuln}
    if action == "vuln.generate":
        cid = service.resolve_case(request.get("case_id"))
        vuln_id = str(request.get("vuln_id") or "").strip()
        if not vuln_id:
            raise StudioError("vuln_id 不能为空")
        vuln = service.render_vulnerability(cid, vuln_id, template=request.get("template") or None)
        return {"ok": True, "case_id": cid, "vuln": vuln}
    if action == "vuln.get":
        cid = service.resolve_case(request.get("case_id"))
        vuln_id = str(request.get("vuln_id") or "").strip()
        if not vuln_id:
            raise StudioError("vuln_id 不能为空")
        return {"ok": True, "case_id": cid, "vuln": service.get_vulnerability(cid, vuln_id)}
    if action == "playbook.search":
        res = service.search_knowledge(
            query=str(request.get("query") or ""),
            kind=str(request.get("kind") or "all"),
            category=str(request.get("category") or ""),
            limit=int(request.get("limit") or 8),
        )
        return {"ok": True, **res}
    if action in ("workflow.list", "workflows.list"):
        return {"ok": True, "workflows": service.list_workflows()}
    if action in ("workflow.read", "workflows.read"):
        name = str(request.get("name") or request.get("id") or "").strip()
        if not name:
            raise StudioError("name 不能为空")
        return {"ok": True, "workflow": service.read_workflow(name)}
    if action in ("run.import", "import_run"):
        cid = service.resolve_case(request.get("case_id"))
        run_dir = str(request.get("run_dir") or "").strip()
        if not run_dir:
            raise StudioError("run_dir 不能为空")
        result = service.ingest_run(cid, run_dir)
        return {"ok": True, "case_id": cid, "result": result}
    raise StudioError(f"未知的 bridge action：{action or '(空)'}")


def bridge_main(argv: list[str] | None = None) -> int:
    """从 stdin 读取 JSON 请求，输出 JSON 响应。参数解析由 __main__ 处理。"""
    argv = list(argv or [])
    home = None
    project = None
    i = 0
    while i < len(argv):
        if argv[i] == "--home" and i + 1 < len(argv):
            home = argv[i + 1]
            i += 2
        elif argv[i] == "--project-root" and i + 1 < len(argv):
            project = argv[i + 1]
            i += 2
        else:
            i += 1
    try:
        raw = sys.stdin.buffer.read().decode("utf-8-sig")
        request = json.loads(raw) if raw.strip() else {}
        project_path = resolve_project_root(project)
        svc = StudioService(home=home or default_home(project_path), project=project_path)
        response = execute(svc, request)
    except StudioError as exc:
        response = {"ok": False, "error": str(exc)}
    except Exception as exc:  # noqa: BLE001 - 桥接错误必须转成可读 JSON
        response = {"ok": False, "error": f"{type(exc).__name__}: {exc}"}
    sys.stdout.buffer.write((json.dumps(response, ensure_ascii=False) + "\n").encode("utf-8"))
    sys.stdout.buffer.flush()
    return 0
