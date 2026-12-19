"""把用户给的“新范围”逐行识别并追加到现有 scope。

支持的行类型：
  - 域名（可带 `*.` 通配，也可给 URL；端口/路径不进入 scope）
  - IPv4 / IPv6 地址
  - IPv4 / IPv6 CIDR
  - ICP 备案号（只登记为“待精确匹配”，不直接放进 scope）
  - 企业关键词（只作为 Agent 检索提示，不直接放进 scope）

域名/IP/CIDR 追加到目标 scope YAML；ICP 与企业关键词写到同目录的
`<scope-stem>.hints.yaml`，避免把“提示”误当“授权”。
"""
from __future__ import annotations

import ipaddress
import json
import re
from dataclasses import dataclass
from pathlib import Path
from typing import Iterable
from urllib.parse import urlparse

import yaml

from .scope import normalize_host

_ICP_PROVINCES = "京津冀晋蒙辽吉黑沪苏浙皖闽赣鲁豫鄂湘粤桂琼渝川贵云藏陕甘青宁新"
_ICP_RE = re.compile(
    rf"^(?:[{_ICP_PROVINCES}]?ICP(?:备|证)\d{{4,}}号(?:-\d+)?|"
    rf"[{_ICP_PROVINCES}]?B2-\d{{4,}}号(?:-\d+)?)$",
    re.IGNORECASE,
)
_LABEL_RE = re.compile(r"^(?!-)[a-z0-9_-]{1,63}(?<!-)$", re.IGNORECASE)


@dataclass(frozen=True)
class ScopeItem:
    raw: str
    kind: str  # domain / ip / cidr / icp / keyword
    value: str
    note: str = ""


def default_hints_path(scope_path: str | Path) -> Path:
    path = Path(scope_path)
    return path.with_name(path.stem + ".hints" + path.suffix)


def _strip_inline_comment(line: str) -> str:
    return re.split(r"\s+#", line, maxsplit=1)[0].strip()


def _try_ip(text: str) -> ipaddress.IPv4Address | ipaddress.IPv6Address | None:
    try:
        return ipaddress.ip_address((text or "").strip().strip("[]"))
    except ValueError:
        return None


def _try_network(text: str) -> ipaddress.IPv4Network | ipaddress.IPv6Network | None:
    if "/" not in (text or ""):
        return None
    try:
        return ipaddress.ip_network(text.strip(), strict=False)
    except ValueError:
        return None


def normalize_domain(text: str) -> str | None:
    """把域名/通配域名归一化；不是域名时返回 None。"""
    text = (text or "").strip().rstrip(".")
    if not text:
        return None
    wildcard = text.startswith("*.")
    core = text[2:] if wildcard else text
    if not core or any(ch.isspace() for ch in core) or "/" in core or ":" in core:
        return None
    try:
        ascii_core = core.encode("idna").decode("ascii").lower()
    except (UnicodeError, ValueError):
        return None
    labels = ascii_core.split(".")
    if len(labels) < 2:
        return None
    for label in labels:
        if len(label) > 63 or not _LABEL_RE.match(label):
            return None
    if labels[-1].isdigit():
        return None
    return ("*." if wildcard else "") + ascii_core


def classify_line(line: str) -> ScopeItem | None:
    """识别单行范围条目；注释/空行返回 None。"""
    raw = (line or "").lstrip("\ufeff").strip()
    if not raw or raw.startswith("#"):
        return None
    content = _strip_inline_comment(raw)
    if not content:
        return None

    # CIDR 与 IP（含 IPv6）；不带 scheme 的 "1.2.3.4:80" 交给 normalize_host 处理。
    if "://" not in content:
        network = _try_network(content)
        if network is not None:
            return ScopeItem(raw, "cidr", str(network))
        ip = _try_ip(content)
        if ip is not None:
            return ScopeItem(raw, "ip", str(ip))

    # ICP 备案号：压缩空白后按完整格式匹配，保留后缀 -1/-2。
    compact = re.sub(r"\s+", "", content).upper()
    if _ICP_RE.fullmatch(compact):
        return ScopeItem(raw, "icp", compact)

    # 域名 / URL：URL 只取主机名。
    if "://" in content:
        host = normalize_host(content)
        if host:
            ip = _try_ip(host)
            if ip is not None:
                return ScopeItem(raw, "ip", str(ip), "URL 按主机名识别")
            domain = normalize_domain(host)
            if domain:
                return ScopeItem(raw, "domain", domain, "URL 按主机名识别，端口/路径不入 scope")
        return ScopeItem(raw, "keyword", content)

    domain = normalize_domain(content)
    if domain:
        return ScopeItem(raw, "domain", domain)

    # 其余统一视为企业关键词（只进 hints，不进入 scope）。
    return ScopeItem(raw, "keyword", content)


def classify_text(text: str) -> list[ScopeItem]:
    items: list[ScopeItem] = []
    for line in (text or "").splitlines():
        item = classify_line(line)
        if item is not None:
            items.append(item)
    return items


def _yaml_scalar(value: str) -> str:
    return json.dumps(value, ensure_ascii=False)


def _find_top_level(lines: list[str], key: str) -> int | None:
    pattern = re.compile(rf"^{re.escape(key)}\s*:")
    for idx, line in enumerate(lines):
        if line and not line[0].isspace() and pattern.match(line):
            return idx
    return None


def append_yaml_list(text: str, key: str, values: Iterable[str]) -> str:
    """在 YAML 顶层列表 key 后追加值，尽量保留原文件的注释与格式。"""
    vals = [str(v) for v in values if str(v)]
    if not vals:
        return text
    lines = text.splitlines()
    idx = _find_top_level(lines, key)
    if idx is None:
        if lines and lines[-1].strip():
            lines.append("")
        lines.append(f"{key}:")
        for value in vals:
            lines.append(f"  - {_yaml_scalar(value)}")
        return "\n".join(lines) + "\n"

    # 处理 `key: []` 这种内联空列表；其它内联形式不安全，直接拒绝。
    key_line = lines[idx]
    after = key_line.split(":", 1)[1].strip()
    if after and not after.startswith("#"):
        if after == "[]":
            lines[idx] = f"{key}:"
        else:
            raise ValueError(f"{key} 不是块状列表，无法自动追加：{key_line!r}")

    block_end = len(lines)
    for pos in range(idx + 1, len(lines)):
        line = lines[pos]
        if not line.strip():
            continue
        if line[0].isspace():
            continue
        if line.lstrip().startswith("#"):
            continue
        block_end = pos
        break

    indent: str | None = None
    last_item: int | None = None
    for pos in range(idx + 1, block_end):
        match = re.match(r"^(\s+)-\s+", lines[pos])
        if match:
            if indent is None:
                indent = match.group(1)
            if match.group(1) == indent:
                last_item = pos
    indent = indent or "  "
    insert_at = (last_item + 1) if last_item is not None else (idx + 1)
    new_lines = [f"{indent}- {_yaml_scalar(value)}" for value in vals]
    lines[insert_at:insert_at] = new_lines
    return "\n".join(lines) + "\n"


_HINTS_HEADER = """# ICP / 企业关键词提示（不是授权清单）
# 由 `autosrc scope import` 维护；本文件不参与 Scope 放行。
# icp: 仅用于精确匹配，匹配到的资产需确认后写入 scope.yaml。
# enterprise_keywords: 仅作为 Agent 检索提示，不自动授权。
"""


def _load_hints(path: Path) -> tuple[str, set[str], set[str]]:
    if not path.exists():
        return _HINTS_HEADER, set(), set()
    text = path.read_text(encoding="utf-8")
    data = yaml.safe_load(text) or {}
    icp = {str(x).strip() for x in (data.get("icp") or [])}
    keywords = {str(x).strip() for x in (data.get("enterprise_keywords") or [])}
    return text, icp, keywords


def import_scope_text(
    text: str,
    scope_path: str | Path,
    hints_path: str | Path | None = None,
    apply: bool = True,
) -> dict:
    """把一段逐行文本识别并追加到现有 scope。返回统计信息。"""
    scope_path = Path(scope_path)
    if not scope_path.exists():
        raise FileNotFoundError(f"scope 文件不存在：{scope_path}")
    hints_path = Path(hints_path) if hints_path else default_hints_path(scope_path)

    scope_text = scope_path.read_text(encoding="utf-8")
    scope_data = yaml.safe_load(scope_text) or {}
    if not isinstance(scope_data, dict):
        raise ValueError("scope 文件顶层必须是 YAML 映射")

    # 用 Scope 统一归一化现有 entries（包括旧配置里混在 domains 的 IP/CIDR）。
    from .scope import Scope

    current = Scope.from_file(scope_path)
    existing_domains = set(current.domains)
    existing_ips = set(current.ips)
    existing_cidrs = set(current.cidrs)

    hints_text, existing_icp, existing_keywords = _load_hints(hints_path)

    items = classify_text(text)
    counts = {"domain": 0, "ip": 0, "cidr": 0, "icp": 0, "keyword": 0}
    added = {"domains": [], "ips": [], "cidrs": [], "icp": [], "keywords": []}
    skipped = {"domains": [], "ips": [], "cidrs": [], "icp": [], "keywords": []}
    seen: set[tuple[str, str]] = set()

    for item in items:
        counts[item.kind] = counts.get(item.kind, 0) + 1
        key = (item.kind, item.value)
        if key in seen:
            continue
        seen.add(key)
        if item.kind == "domain":
            if item.value in existing_domains:
                skipped["domains"].append(item.value)
            else:
                existing_domains.add(item.value)
                added["domains"].append(item.value)
        elif item.kind == "ip":
            if item.value in existing_ips:
                skipped["ips"].append(item.value)
            else:
                existing_ips.add(item.value)
                added["ips"].append(item.value)
        elif item.kind == "cidr":
            if item.value in existing_cidrs:
                skipped["cidrs"].append(item.value)
            else:
                existing_cidrs.add(item.value)
                added["cidrs"].append(item.value)
        elif item.kind == "icp":
            if item.value in existing_icp:
                skipped["icp"].append(item.value)
            else:
                existing_icp.add(item.value)
                added["icp"].append(item.value)
        elif item.kind == "keyword":
            if item.value in existing_keywords:
                skipped["keywords"].append(item.value)
            else:
                existing_keywords.add(item.value)
                added["keywords"].append(item.value)

    # 先算出最终文本并校验，校验通过后才写文件。
    final_scope = scope_text
    if added["domains"]:
        final_scope = append_yaml_list(final_scope, "domains", added["domains"])
    if added["ips"]:
        final_scope = append_yaml_list(final_scope, "ips", added["ips"])
    if added["cidrs"]:
        final_scope = append_yaml_list(final_scope, "cidrs", added["cidrs"])
    final_scope_data = yaml.safe_load(final_scope) or {}
    if not isinstance(final_scope_data, dict):
        raise ValueError("追加后 scope 文件解析失败")

    final_hints = hints_text
    if added["icp"]:
        final_hints = append_yaml_list(final_hints, "icp", added["icp"])
    if added["keywords"]:
        final_hints = append_yaml_list(final_hints, "enterprise_keywords", added["keywords"])
    if final_hints.strip():
        if not str(final_hints).endswith("\n"):
            final_hints += "\n"
        yaml.safe_load(final_hints)

    if apply:
        scope_path.write_text(final_scope, encoding="utf-8")
        if added["icp"] or added["keywords"]:
            hints_path.parent.mkdir(parents=True, exist_ok=True)
            hints_path.write_text(final_hints, encoding="utf-8")

    return {
        "scope_path": str(scope_path),
        "hints_path": str(hints_path),
        "applied": bool(apply),
        "counts": counts,
        "added": added,
        "skipped": skipped,
        "items": items,
    }


def format_summary(result: dict) -> str:
    counts = result.get("counts", {})
    added = result.get("added", {})
    skipped = result.get("skipped", {})
    lines = [
        f"scope 文件：{result.get('scope_path')}",
        f"提示文件：{result.get('hints_path')}",
        "识别："
        + "，".join(f"{key}={counts.get(key, 0)}" for key in ("domain", "ip", "cidr", "icp", "keyword")),
    ]
    labels = {
        "domains": "追加域名",
        "ips": "追加 IP",
        "cidrs": "追加 CIDR",
        "icp": "登记 ICP（待精确匹配）",
        "keywords": "登记企业关键词（仅提示）",
    }
    for key, label in labels.items():
        values = added.get(key) or []
        skipped_values = skipped.get(key) or []
        if values or skipped_values:
            line = f"{label}：{len(values)}"
            if skipped_values:
                line += f"（跳过重复 {len(skipped_values)}）"
            lines.append(line)
            if values:
                lines.append("  " + ", ".join(values))
    if not result.get("applied"):
        lines.append("**dry-run：未写入任何文件**")
    return "\n".join(lines)
