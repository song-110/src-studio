"""WAF / 人机挑战页识别。

阿里云盾（alicfw）这类防护会对**任意路径**返回 200 + JS 挑战页，若不识别：
- `exposure` 会把 `.env`、`.git` 等全部误判为"存在"；
- `cors` 会把拦截页的响应头当成业务响应，产出不可复现的"漏洞"。

因此检测模块统一在 `CheckContext.get()` 处过滤：命中即视为请求失败（status=0）。
"""
from __future__ import annotations

from typing import TYPE_CHECKING

if TYPE_CHECKING:  # pragma: no cover
    from .net import Response

# 响应头命中即判定（阿里云 WAF 的匹配策略头 / Cloudflare 挑战标记）
HEADER_MARKERS = ("x-match-policy", "cf-mitigated")

# 正文命中即判定（JS 挑战页 / 阻断页 / 浏览器环境检查页）
BODY_MARKERS = (
    "alicfw",
    "阻断页面",
    "aliyun_waf",
    "访问被阻断",
    "浏览器环境检查",
    "cf-challenge",
)


def detect(resp: "Response") -> str:
    """返回命中原因；空串表示不是 WAF 页面。"""
    for name in HEADER_MARKERS:
        if resp.header(name):
            return f"header:{name}"
    body = (resp.text or "")[:8192].lower()
    for marker in BODY_MARKERS:
        if marker.lower() in body:
            return f"body:{marker}"
    return ""