"""检测模块注册表。"""
from __future__ import annotations

from typing import Any

from ..findings import Finding
from . import cors, exposure, jsleak, spring, swagger, takeover
from .base import CheckContext

REGISTRY: dict[str, Any] = {
    module.ID: module for module in (exposure, spring, swagger, cors, jsleak, takeover)
}

ORDER = ["exposure", "spring", "swagger", "cors", "jsleak", "takeover"]
LABELS = {module_id: module.NAME for module_id, module in REGISTRY.items()}


def available() -> list[str]:
    return [module_id for module_id in ORDER if module_id in REGISTRY]


def run_checks(ctx: CheckContext, enabled: list[str]) -> list[Finding]:
    findings: list[Finding] = []
    for module_id in enabled:
        module = REGISTRY.get(module_id)
        if module is None:
            if ctx.logger:
                ctx.logger.warning("未知检测模块：%s", module_id)
            continue
        try:
            findings.extend(module.run(ctx) or [])
        except Exception as exc:  # noqa: BLE001 - 单个模块异常不影响整体
            if ctx.logger:
                ctx.logger.warning("检测模块 %s 在 %s 出错：%s", module_id, ctx.origin, exc)
    return findings