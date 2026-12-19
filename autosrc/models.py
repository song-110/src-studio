"""通用数据结构。"""
from __future__ import annotations

from dataclasses import dataclass, field, asdict
from typing import Any


@dataclass
class Live:
    """一个存活的 Web 入口。"""

    host: str
    url: str
    ip: str = ""
    status: int = 0
    title: str = ""
    server: str = ""
    length: int = 0
    tech: list[str] = field(default_factory=list)
    redirect: str = ""
    tls: dict[str, Any] = field(default_factory=dict)
    source: str = "probe"  # probe / target

    def to_row(self) -> dict[str, Any]:
        d = asdict(self)
        d["tech"] = ",".join(self.tech)
        d["tls"] = self.tls.get("subject", "") if self.tls else ""
        return d


@dataclass
class Target:
    """扫描目标：域名或完整 URL。"""

    value: str
    kind: str = "domain"  # domain / url

    @classmethod
    def parse(cls, raw: str) -> "Target":
        raw = raw.strip()
        if raw.startswith(("http://", "https://")):
            return cls(value=raw.rstrip("/"), kind="url")
        return cls(value=raw.lower().strip("."), kind="domain")


@dataclass
class DirHit:
    """目录/路径扫描命中。"""

    url: str
    status: int
    length: int
    title: str = ""
    kind: str = "dir"  # dir / listing / file