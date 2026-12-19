"""检测模块公共上下文。"""
from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any
from urllib.parse import urljoin

from ..findings import Finding
from ..models import Live
from ..net import HttpClient, Response
from ..waf import detect


@dataclass
class CheckContext:
    client: HttpClient
    settings: dict[str, Any]
    live: Live
    urls: list[str] = field(default_factory=list)
    scripts: list[str] = field(default_factory=list)
    logger: Any = None
    resolver: Any = None

    @property
    def origin(self) -> str:
        return self.live.url.rstrip("/")

    def url(self, path: str) -> str:
        return urljoin(self.origin + "/", path.lstrip("/"))

    def get(self, path: str, **kwargs: Any) -> Response:
        resp = self.client.get(self.url(path), **kwargs)
        # WAF 拦截页/人机挑战页不是业务响应，统一按失败处理，避免误报
        reason = detect(resp)
        if reason:
            return Response(url=resp.url or self.url(path), status=0, error=f"waf:{reason}", blocked=resp.url)
        return resp

    def add(self, title: str, severity: str, url: str, **kwargs: Any) -> Finding:
        check_id = kwargs.pop("check_id", getattr(self, "check_id", "misc"))
        return Finding(
            check_id=check_id,
            title=title,
            severity=severity,
            url=url,
            evidence=kwargs.pop("evidence", ""),
            description=kwargs.pop("description", ""),
            remediation=kwargs.pop("remediation", ""),
            confidence=kwargs.pop("confidence", "high"),
        )