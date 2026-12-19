"""敏感文件 / 备份文件 / 配置泄露。"""
from __future__ import annotations

import random
import re
import string
from typing import Any

from ..dirmap import Baseline
from ..findings import Finding
from ..net import Response
from .base import CheckContext

ID = "exposure"
NAME = "敏感文件与备份泄露"

REMEDIATION = "删除或禁止访问该文件；敏感文件应放在 Web 根目录之外，并检查备份/版本控制目录是否可公开访问。"


def _snippet(text: str, limit: int = 200) -> str:
    text = re.sub(r"\s+", " ", text or "").strip()
    text = re.sub(r"(.)\1{39,}", r"\1…", text)  # 折叠压缩包等长串填充
    return text[:limit]


def _is_git_head(resp: Response) -> bool:
    return bool(re.match(r"ref:\s+refs/", (resp.text or "").strip()))


def _is_git_config(resp: Response) -> bool:
    body = resp.text or ""
    return "[core]" in body and "repositoryformatversion" in body


def _is_env(resp: Response) -> bool:
    body = resp.text or ""
    if "<html" in body[:500].lower() or "<!doctype" in body[:500].lower():
        return False
    return bool(re.search(r"^[A-Z][A-Z0-9_]{2,}\s*=", body, re.M)) and (
        "password" in body.lower() or "secret" in body.lower() or "key" in body.lower() or len(body) > 40
    )


def _is_webxml(resp: Response) -> bool:
    return "<web-app" in (resp.text or "") or "<servlet" in (resp.text or "")


def _is_phpinfo(resp: Response) -> bool:
    body = resp.text or ""
    return "PHP Version" in body or "phpinfo()" in body


def _is_apache_status(resp: Response) -> bool:
    return "Apache Server Status" in (resp.text or "")


def _is_nginx_status(resp: Response) -> bool:
    return "Active connections" in (resp.text or "")


def _is_htaccess(resp: Response) -> bool:
    return bool(re.search(r"(RewriteEngine|Options\s|AddType|Require\s)", resp.text or "", re.I))


def _is_htpasswd(resp: Response) -> bool:
    return bool(re.search(r"^[^:\s]+:\$?(apr1|2y|2a|1|5|6)\$", resp.text or "", re.M))


def _is_aws_credentials(resp: Response) -> bool:
    body = resp.text or ""
    return "aws_access_key_id" in body and "[default]" in body


def _is_private_key(resp: Response) -> bool:
    return "PRIVATE KEY-----" in (resp.text or "")


def _is_json_manifest(resp: Response) -> bool:
    body = (resp.text or "").strip()
    if not body.startswith("{"):
        return False
    try:
        import json

        data = json.loads(body[:20000])
    except Exception:  # noqa: BLE001
        return False
    return isinstance(data, dict) and any(k in data for k in ("name", "dependencies", "require", "scripts", "version"))


def _is_dockerfile(resp: Response) -> bool:
    body = (resp.text or "").lstrip()
    return body.startswith("FROM ") or "\nFROM " in body[:500]


def _is_compose(resp: Response) -> bool:
    body = resp.text or ""
    return ("services:" in body or "version:" in body) and ("image:" in body or "build:" in body)


def _is_archive(resp: Response) -> bool:
    body = resp.text or ""
    if len(body) < 200:
        return False
    ctype = resp.content_type
    return any(k in ctype for k in ("zip", "octet-stream", "x-gzip", "x-tar", "sql", "x-7z")) or body.startswith("PK\x03\x04")


def _is_sql_dump(resp: Response) -> bool:
    body = (resp.text or "")[:20000]
    return bool(re.search(r"(CREATE TABLE|INSERT INTO|DROP TABLE)", body, re.I)) and len(body) > 200


def _is_ds_store(resp: Response) -> bool:
    return "Bud1" in (resp.text or "")[:200] or resp.text.startswith("\x00\x00\x00\x01Bud1")


def _is_svn(resp: Response) -> bool:
    body = resp.text or ""
    return "SQLite format" in body[:100] or ("svn" in body[:200].lower() and "dir" in body[:200].lower())


def _is_history(resp: Response) -> bool:
    body = resp.text or ""
    return bool(re.search(r"^(ls|cd|cat|sudo|ssh|mysql|git)\b", body, re.M))


def _is_editor_config(resp: Response) -> bool:
    body = resp.text or ""
    return ("<project" in body and "workspace" in body.lower()) or ('"editor"' in body or '"files.exclude"' in body)


RULES: list[dict[str, Any]] = [
    {"path": ".git/HEAD", "label": "Git 源码仓库泄露 (.git)", "severity": "high", "check": _is_git_head},
    {"path": ".git/config", "label": "Git 配置文件泄露", "severity": "high", "check": _is_git_config},
    {"path": ".svn/wc.db", "label": "SVN 元数据泄露", "severity": "medium", "check": _is_svn},
    {"path": ".env", "label": "环境变量文件泄露 (.env)", "severity": "high", "check": _is_env},
    {"path": ".env.bak", "label": "环境变量备份泄露", "severity": "high", "check": _is_env},
    {"path": ".env.local", "label": "环境变量文件泄露 (.env.local)", "severity": "high", "check": _is_env},
    {"path": "WEB-INF/web.xml", "label": "Java 应用配置泄露 (WEB-INF)", "severity": "medium", "check": _is_webxml},
    {"path": "phpinfo.php", "label": "phpinfo 信息泄露", "severity": "medium", "check": _is_phpinfo},
    {"path": "server-status", "label": "Apache 状态页暴露", "severity": "medium", "check": _is_apache_status},
    {"path": "nginx_status", "label": "Nginx 状态页暴露", "severity": "low", "check": _is_nginx_status},
    {"path": ".htaccess", "label": ".htaccess 配置文件泄露", "severity": "low", "check": _is_htaccess},
    {"path": ".htpasswd", "label": ".htpasswd 密码文件泄露", "severity": "high", "check": _is_htpasswd},
    {"path": ".aws/credentials", "label": "AWS 凭证泄露", "severity": "critical", "check": _is_aws_credentials},
    {"path": "id_rsa", "label": "SSH 私钥泄露", "severity": "critical", "check": _is_private_key},
    {"path": ".ssh/id_rsa", "label": "SSH 私钥泄露", "severity": "critical", "check": _is_private_key},
    {"path": "package.json", "label": "前端构建清单暴露", "severity": "info", "check": _is_json_manifest},
    {"path": "composer.json", "label": "PHP 依赖清单暴露", "severity": "info", "check": _is_json_manifest},
    {"path": "Dockerfile", "label": "Dockerfile 泄露", "severity": "low", "check": _is_dockerfile},
    {"path": "docker-compose.yml", "label": "docker-compose 配置泄露", "severity": "low", "check": _is_compose},
    {"path": "backup.zip", "label": "备份压缩包可下载", "severity": "high", "check": _is_archive},
    {"path": "www.zip", "label": "站点源码压缩包可下载", "severity": "high", "check": _is_archive},
    {"path": "web.zip", "label": "站点源码压缩包可下载", "severity": "high", "check": _is_archive},
    {"path": "db.sql", "label": "数据库导出文件可下载", "severity": "high", "check": _is_sql_dump},
    {"path": "backup.sql", "label": "数据库备份可下载", "severity": "high", "check": _is_sql_dump},
    {"path": ".DS_Store", "label": ".DS_Store 目录结构泄露", "severity": "low", "check": _is_ds_store},
    {"path": ".bash_history", "label": "Shell 历史命令泄露", "severity": "medium", "check": _is_history},
    {"path": ".idea/workspace.xml", "label": "IDE 工程配置泄露", "severity": "low", "check": _is_editor_config},
]


def run(ctx: CheckContext) -> list[Finding]:
    findings: list[Finding] = []
    token = "".join(random.choices(string.ascii_lowercase, k=14))
    samples = [ctx.client.get(ctx.url(f"{token}{index}.html")) for index in range(2)]
    baseline = Baseline(samples, 0.92)
    for rule in RULES:
        resp = ctx.get(rule["path"], allow_redirects=False)
        if resp.status != 200:
            continue
        if baseline.is_noise(resp):
            continue
        try:
            confirmed = rule["check"](resp)
        except Exception:  # noqa: BLE001
            confirmed = False
        if not confirmed:
            continue
        findings.append(
            Finding(
                check_id=ID,
                title=rule["label"],
                severity=rule["severity"],
                url=ctx.url(rule["path"]),
                evidence=_snippet(resp.text, 160),
                description=f"目标可直接访问 {rule['path']}，响应内容符合敏感文件特征，可能导致源码、配置或凭证泄露。",
                remediation=REMEDIATION,
            )
        )
    return findings