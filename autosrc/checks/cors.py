"""CORS 配置错误检测。"""
from __future__ import annotations

from ..findings import Finding
from .base import CheckContext

ID = "cors"
NAME = "CORS 跨域配置"

EVIL_ORIGIN = "https://evil.autosrc.test"


def _check(ctx: CheckContext, url: str) -> Finding | None:
    resp = ctx.client.get(url, headers={"Origin": EVIL_ORIGIN})
    if resp.status == 0:
        return None
    allow_origin = resp.header("access-control-allow-origin").strip()
    allow_creds = resp.header("access-control-allow-credentials").strip().lower()
    if not allow_origin:
        return None
    if allow_origin not in (EVIL_ORIGIN, "*"):
        return None
    evidence = (
        f"Origin: {EVIL_ORIGIN}\n"
        f"Access-Control-Allow-Origin: {allow_origin}\n"
        f"Access-Control-Allow-Credentials: {allow_creds or '(未返回)'}"
    )
    if allow_origin == EVIL_ORIGIN and allow_creds == "true":
        severity, title = "high", "CORS 任意来源 + 携带凭证"
    elif allow_origin == EVIL_ORIGIN:
        severity, title = "medium", "CORS 任意来源反射"
    else:
        severity, title = "low", "CORS 通配符放行"
    return Finding(
        check_id=ID,
        title=title,
        severity=severity,
        url=url,
        evidence=evidence,
        description="服务端将请求 Origin 原样回显且允许携带 Cookie，攻击者页面可跨域读取用户敏感数据（越权读取个人信息、令牌等）。",
        remediation="使用白名单校验 Origin，禁止反射任意来源；携带凭证时不得使用 *，并限制允许的方法与请求头。",
    )


def run(ctx: CheckContext) -> list[Finding]:
    findings: list[Finding] = []
    finding = _check(ctx, ctx.origin + "/")
    if finding:
        findings.append(finding)
    return findings