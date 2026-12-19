"""漏洞/风险条目模型与去重排序。"""
from __future__ import annotations

from dataclasses import asdict, dataclass

SEVERITY_ORDER = {"critical": 0, "high": 1, "medium": 2, "low": 3, "info": 4}
SEVERITY_LABEL = {"critical": "严重", "high": "高危", "medium": "中危", "low": "低危", "info": "信息"}
SEVERITY_COLOR = {
    "critical": "#7b1fa2",
    "high": "#c62828",
    "medium": "#ef6c00",
    "low": "#1565c0",
    "info": "#546e7a",
}


@dataclass
class Finding:
    check_id: str
    title: str
    severity: str = "info"
    url: str = ""
    evidence: str = ""
    description: str = ""
    remediation: str = ""
    confidence: str = "high"

    @property
    def key(self) -> str:
        return f"{self.check_id}|{self.url}|{self.title}"

    def to_dict(self) -> dict:
        data = asdict(self)
        data["severity_label"] = SEVERITY_LABEL.get(self.severity, self.severity)
        data["severity_rank"] = SEVERITY_ORDER.get(self.severity, 9)
        return data


def dedupe(findings: list[Finding]) -> list[Finding]:
    seen: dict[str, Finding] = {}
    for item in findings:
        existing = seen.get(item.key)
        if existing is None:
            seen[item.key] = item
        elif len(item.evidence) > len(existing.evidence):
            seen[item.key] = item
    return list(seen.values())


def sort_findings(findings: list[Finding]) -> list[Finding]:
    return sorted(
        findings,
        key=lambda f: (SEVERITY_ORDER.get(f.severity, 9), f.check_id, f.url),
    )


def count_by_severity(findings: list[Finding]) -> dict[str, int]:
    counts = {key: 0 for key in SEVERITY_ORDER}
    for item in findings:
        if item.severity in counts:
            counts[item.severity] += 1
    return counts