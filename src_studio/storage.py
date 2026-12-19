"""文件系统小工具：原子 JSON、轨迹、路径安全、哈希。"""
from __future__ import annotations

import hashlib
import json
import os
import re
import secrets
import tempfile
import unicodedata
from datetime import datetime
from pathlib import Path
from typing import Any, Iterable

ID_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_-]{2,80}$")
_WIN_RESERVED = {
    "CON", "PRN", "AUX", "NUL",
    *(f"COM{i}" for i in range(1, 10)),
    *(f"LPT{i}" for i in range(1, 10)),
}
_BAD_FILENAME_CHARS = re.compile(r'[<>:"/\\|?*\x00-\x1f\x7f]')


class StudioError(ValueError):
    """面向用户的领域错误（输入校验、范围、路径）。"""


def now_iso() -> str:
    return datetime.now().astimezone().isoformat(timespec="seconds")


def new_id(prefix: str) -> str:
    stamp = datetime.now().strftime("%Y%m%d-%H%M%S")
    return f"{prefix}-{stamp}-{secrets.token_hex(3)}"


def is_valid_id(value: str) -> bool:
    return bool(value and ID_RE.match(value))


def _clean_text(value: Any, limit: int = 4000) -> str:
    if value is None:
        return ""
    if not isinstance(value, str):
        value = str(value)
    value = value.replace("\r\n", "\n").replace("\r", "\n")
    return value[:limit]


def sanitize_filename(name: str, fallback: str = "file", limit: int = 120) -> str:
    """取 basename、去非法字符与 Windows 保留名；保留扩展名。"""
    raw = unicodedata.normalize("NFC", str(name or "")).replace("\\", "/")
    raw = raw.split("/")[-1].strip()
    raw = _BAD_FILENAME_CHARS.sub("_", raw)
    raw = raw.strip(" .")
    if not raw:
        raw = fallback
    stem, dot, ext = raw.rpartition(".")
    if dot:
        safe_stem = _BAD_FILENAME_CHARS.sub("_", stem).strip(" .") or fallback
        ext = re.sub(r"[^A-Za-z0-9]", "", ext)[:12]
        if safe_stem.upper() in _WIN_RESERVED:
            safe_stem = "_" + safe_stem
        if ext:
            raw = f"{safe_stem}.{ext}"
        else:
            raw = safe_stem
    else:
        if raw.upper() in _WIN_RESERVED:
            raw = "_" + raw
    if len(raw) > limit:
        stem, dot, ext = raw.rpartition(".")
        if dot and len(ext) <= 12:
            raw = stem[: max(1, limit - len(ext) - 1)] + "." + ext
        else:
            raw = raw[:limit]
    return raw or fallback


def sanitize_title_folder(title: str, fallback: str = "漏洞报告", limit: int = 80) -> str:
    """zip 顶层/导出目录名：保留中文但去掉非法字符。"""
    raw = unicodedata.normalize("NFC", str(title or "")).strip()
    raw = _BAD_FILENAME_CHARS.sub("_", raw)
    raw = re.sub(r"\s+", " ", raw).strip(" .")
    if not raw:
        raw = fallback
    if raw.upper() in _WIN_RESERVED:
        raw = "_" + raw
    return raw[:limit].rstrip(" .") or fallback


def allowed_relative(base: Path, relative: str, must_exist: bool = False) -> Path:
    """把相对路径限制在 base 内，拒绝绝对路径、盘符与 ../ 逃逸。"""
    base = base.resolve()
    rel = str(relative or "").replace("\\", "/")
    if not rel or rel.startswith("/") or re.match(r"^[A-Za-z]:", rel):
        raise StudioError("路径必须是目录内的相对路径")
    target = (base / rel).resolve()
    try:
        target.relative_to(base)
    except ValueError as exc:
        raise StudioError("路径越界") from exc
    if must_exist and not target.exists():
        raise StudioError(f"路径不存在：{rel}")
    return target


def resolve_inside(base: Path, *parts: str) -> Path:
    base = base.resolve()
    target = base.joinpath(*parts).resolve()
    try:
        target.relative_to(base)
    except ValueError as exc:
        raise StudioError("路径越界") from exc
    return target


def read_json(path: Path, default: Any = None) -> Any:
    try:
        return json.loads(Path(path).read_text(encoding="utf-8"))
    except FileNotFoundError:
        return default
    except (OSError, json.JSONDecodeError) as exc:
        raise StudioError(f"读取失败：{Path(path).name}（{exc}）") from exc


def atomic_write_bytes(path: Path, data: bytes) -> None:
    path = Path(path)
    path.parent.mkdir(parents=True, exist_ok=True)
    fd, tmp = tempfile.mkstemp(prefix=".tmp-", dir=str(path.parent))
    try:
        with os.fdopen(fd, "wb") as fh:
            fh.write(data)
            fh.flush()
            os.fsync(fh.fileno())
        os.replace(tmp, path)
    finally:
        try:
            if os.path.exists(tmp):
                os.unlink(tmp)
        except OSError:
            pass


def atomic_write_text(path: Path, text: str) -> None:
    atomic_write_bytes(path, text.encode("utf-8"))


def atomic_write_json(path: Path, data: Any) -> None:
    text = json.dumps(data, ensure_ascii=False, indent=2) + "\n"
    atomic_write_text(path, text)


def append_jsonl(path: Path, record: dict[str, Any]) -> None:
    path = Path(path)
    path.parent.mkdir(parents=True, exist_ok=True)
    line = json.dumps(record, ensure_ascii=False) + "\n"
    with path.open("a", encoding="utf-8", newline="\n") as fh:
        fh.write(line)
        fh.flush()
        try:
            os.fsync(fh.fileno())
        except OSError:
            pass


def read_jsonl(path: Path) -> list[dict[str, Any]]:
    rows: list[dict[str, Any]] = []
    try:
        text = Path(path).read_text(encoding="utf-8")
    except FileNotFoundError:
        return rows
    for line in text.splitlines():
        line = line.strip()
        if not line:
            continue
        try:
            item = json.loads(line)
        except json.JSONDecodeError:
            continue
        if isinstance(item, dict):
            rows.append(item)
    return rows


def sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def human_clean(value: Any, limit: int = 4000) -> str:
    return _clean_text(value, limit)


def clean_list(values: Any, item_limit: int = 4000, max_items: int = 80) -> list[str]:
    if isinstance(values, str):
        values = values.splitlines()
    if not isinstance(values, (list, tuple)):
        return []
    out: list[str] = []
    for item in values:
        if item is None:
            continue
        text = str(item).strip()
        if text:
            out.append(text[:item_limit])
        if len(out) >= max_items:
            break
    return out


def clean_tags(values: Any, max_items: int = 20) -> list[str]:
    if isinstance(values, str):
        values = re.split(r"[,，\s]+", values)
    if not isinstance(values, (list, tuple)):
        return []
    out: list[str] = []
    for item in values:
        text = str(item or "").strip()[:32]
        if text and text not in out:
            out.append(text)
        if len(out) >= max_items:
            break
    return out
