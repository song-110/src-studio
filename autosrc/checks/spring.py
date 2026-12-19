"""Spring Boot Actuator / Gateway 端点暴露。"""
from __future__ import annotations

import re

from ..findings import Finding
from .base import CheckContext

ID = "spring"
NAME = "Spring Actuator 端点暴露"

REMEDIATION = "生产环境关闭或鉴权 Actuator 端点（management.endpoints.web.exposure.include 仅保留 health），并为管理端点增加网络层访问控制。"

ENDPOINTS = [
    ("actuator", "info", "Actuator 索引页暴露"),
    ("actuator/env", "high", "Actuator env 环境变量泄露"),
    ("actuator/configprops", "high", "Actuator configprops 配置泄露"),
    ("actuator/heapdump", "high", "Actuator heapdump 堆转储可下载"),
    ("actuator/mappings", "medium", "Actuator mappings 路由泄露"),
    ("actuator/beans", "medium", "Actuator beans 信息泄露"),
    ("actuator/threaddump", "medium", "Actuator threaddump 线程信息泄露"),
    ("actuator/gateway/routes", "high", "Spring Cloud Gateway 路由暴露"),
    ("env", "high", "Actuator env 环境变量泄露 (1.x)"),
    ("heapdump", "high", "Java 堆转储可下载"),
    ("jolokia/list", "high", "Jolokia JMX 端点暴露"),
]


def _looks_like_json(text: str) -> bool:
    head = (text or "").lstrip()[:1]
    return head in ("{", "[")


def _snippet(text: str, limit: int = 180) -> str:
    return re.sub(r"\s+", " ", (text or "").strip())[:limit]


def _validate(path: str, status: int, text: str, headers: dict[str, str]) -> bool:
    body = text or ""
    if status != 200 or not body:
        return False
    if "heapdump" in path:
        return headers.get("content-type", "").startswith("application/octet-stream") or body.startswith("JAVA PROFILE")
    if path.endswith("env") or "configprops" in path:
        return "propertySources" in body or "properties" in body
    if "gateway/routes" in path:
        return _looks_like_json(body) and ("route_id" in body or "predicate" in body)
    if "jolokia" in path:
        return _looks_like_json(body) and "value" in body
    if path in ("actuator",):
        return "_links" in body
    return _looks_like_json(body) and any(
        key in body for key in ("_links", "status", "mappings", "beans", "propertySources", "timestamp")
    )


def run(ctx: CheckContext) -> list[Finding]:
    findings: list[Finding] = []
    for path, severity, title in ENDPOINTS:
        resp = ctx.get(path, allow_redirects=False)
        if not _validate(path, resp.status, resp.text, resp.headers):
            continue
        findings.append(
            Finding(
                check_id=ID,
                title=title,
                severity=severity,
                url=ctx.url(path),
                evidence=_snippet(resp.text),
                description=f"未授权可直接访问 /{path}，攻击者可据此读取配置、环境变量或内存数据，进而获取数据库口令、内网地址等敏感信息。",
                remediation=REMEDIATION,
            )
        )
    return findings