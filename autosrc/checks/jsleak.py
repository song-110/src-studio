"""JS 敏感信息泄露：AK/SK、Token、硬编码口令、内网地址。"""
from __future__ import annotations

import re

from ..findings import Finding
from .base import CheckContext

ID = "jsleak"
NAME = "前端敏感信息泄露"

REMEDIATION = "不要把密钥、口令写进前端代码；改用后端签名/临时凭证；已泄露的密钥立即轮换，并清理打包产物中的内网地址。"

PATTERNS: list[tuple[str, str, re.Pattern[str]]] = [
    ("AWS AccessKey", "high", re.compile(r"\b(AKIA[0-9A-Z]{16})\b")),
    ("阿里云 AccessKey", "high", re.compile(r"\b(LTAI[0-9A-Za-z]{12,24})\b")),
    ("腾讯云 SecretId", "high", re.compile(r"\b(AKID[0-9A-Za-z]{13,24})\b")),
    ("Google API Key", "medium", re.compile(r"\b(AIza[0-9A-Za-z\-_]{35})\b")),
    ("GitHub Token", "high", re.compile(r"\b(gh[pousr]_[0-9A-Za-z]{36,})\b")),
    ("Slack Token", "medium", re.compile(r"\b(xox[baprs]-[0-9A-Za-z-]{10,})\b")),
    ("JWT", "low", re.compile(r"\b(eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{5,})\b")),
    ("私钥", "critical", re.compile(r"(-----BEGIN (?:RSA |EC |OPENSSH )?PRIVATE KEY-----)")),
    (
        "硬编码口令",
        "medium",
        re.compile(
            r"""(?:password|passwd|pwd|secret|token|api_?key|access_?key|app_?secret)\s*[:=]\s*["']([^"'\s]{6,64})["']""",
            re.I,
        ),
    ),
    (
        "内网地址",
        "low",
        re.compile(r"\b(10\.\d{1,3}\.\d{1,3}\.\d{1,3}|172\.(?:1[6-9]|2\d|3[01])\.\d{1,3}\.\d{1,3}|192\.168\.\d{1,3}\.\d{1,3})\b"),
    ),
]

PLACEHOLDERS = {"password", "passwd", "********", "******", "null", "undefined", "true", "false", "example", "test", "your_password", "todo"}


def mask(value: str) -> str:
    value = value.strip()
    if len(value) <= 8:
        return value[:2] + "***"
    return f"{value[:4]}***{value[-2:]}"


def _iter_lines(text: str):
    for line_no, line in enumerate(text.splitlines(), 1):
        if len(line) > 4000:
            line = line[:4000]
        yield line_no, line


def run(ctx: CheckContext) -> list[Finding]:
    cfg = ctx.settings.get("checks", {}).get("jsleak", {})
    max_files = int(cfg.get("max_js_files", 20))
    max_bytes = int(cfg.get("max_bytes", 262144))
    scripts = [s for s in dict.fromkeys(ctx.scripts) if s.lower().endswith(".js") or ".js?" in s][:max_files]
    findings: list[Finding] = []
    seen: set[tuple[str, str]] = set()
    for script in scripts:
        resp = ctx.client.get(script)
        if resp.status != 200 or not resp.text:
            continue
        text = resp.text[:max_bytes]
        for kind, severity, pattern in PATTERNS:
            for line_no, line in _iter_lines(text):
                match = pattern.search(line)
                if not match:
                    continue
                value = match.group(1)
                if kind == "硬编码口令" and value.lower() in PLACEHOLDERS:
                    continue
                key = (kind, mask(value))
                if key in seen:
                    break
                seen.add(key)
                evidence = f"{script}:{line_no}  匹配类型：{kind}\n值（已脱敏）：{mask(value)}"
                findings.append(
                    Finding(
                        check_id=ID,
                        title=f"JS 中发现{kind}",
                        severity=severity,
                        url=script,
                        evidence=evidence,
                        description="前端静态资源中包含敏感凭证或内网信息，任何人下载 JS 即可获取，可能被用于云资源接管、接口越权或内网探测。",
                        remediation=REMEDIATION,
                        confidence="medium" if kind in ("硬编码口令", "JWT") else "high",
                    )
                )
                break
            if len(findings) >= 15:
                return findings
    return findings