"""Swagger / OpenAPI 接口文档暴露。"""
from __future__ import annotations

import json
import re

from ..findings import Finding
from .base import CheckContext

ID = "swagger"
NAME = "接口文档暴露"

PATHS = [
    "swagger-ui.html",
    "swagger-ui/index.html",
    "doc.html",
    "swagger-resources",
    "v2/api-docs",
    "v3/api-docs",
    "api-docs",
    "openapi.json",
    "swagger.json",
]

REMEDIATION = "生产环境关闭 Swagger/OpenAPI 文档，或增加登录鉴权与 IP 白名单；不要把内部接口文档暴露在公网。"


def _json_doc(text: str) -> dict | None:
    body = (text or "").strip()
    if not body.startswith("{"):
        return None
    try:
        data = json.loads(body)
    except json.JSONDecodeError:
        return None
    return data if isinstance(data, dict) else None


def _count_paths(doc: dict) -> int:
    paths = doc.get("paths")
    return len(paths) if isinstance(paths, dict) else 0


def run(ctx: CheckContext) -> list[Finding]:
    findings: list[Finding] = []
    seen_host = set()
    for path in PATHS:
        resp = ctx.get(path, allow_redirects=True)
        if resp.status != 200:
            continue
        body = resp.text or ""
        doc = _json_doc(body)
        is_json_doc = bool(doc and ("swagger" in doc or "openapi" in doc or "paths" in doc))
        is_ui = bool(re.search(r"swagger[- ]?ui", body, re.I)) and "html" in resp.content_type
        if not (is_json_doc or is_ui):
            continue
        if "swagger" in seen_host and is_ui:
            continue
        seen_host.add("swagger")
        if is_json_doc and doc:
            count = _count_paths(doc)
            evidence = f"版本：{doc.get('swagger') or doc.get('openapi') or '未知'}，接口数量：{count}"
            title = f"Swagger/OpenAPI 接口文档泄露（{count} 个接口）"
        else:
            evidence = re.sub(r"\s+", " ", body)[:160]
            title = "Swagger UI 页面暴露"
        findings.append(
            Finding(
                check_id=ID,
                title=title,
                severity="medium",
                url=ctx.url(path),
                evidence=evidence,
                description="目标对外开放接口文档，攻击者可直接获取全部 API 路径、参数与数据模型，便于进一步测试越权、未授权访问等漏洞。",
                remediation=REMEDIATION,
            )
        )
        break
    return findings