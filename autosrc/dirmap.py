"""目录/敏感路径扫描：带软 404 基线，降低误报。"""
from __future__ import annotations

import concurrent.futures
import difflib
import hashlib
import random
import re
import string
from typing import Any, Mapping
from urllib.parse import urljoin

from .config import resolve_path
from .models import DirHit
from .net import HttpClient, Response

LISTING_HINTS = (
    "index of /",
    "directory listing for",
    "<title>index of",
    "?c=n;o=d",
    "[to parent directory]",
)

PATH_TOKEN_RE = re.compile(r"/[a-z0-9_\-./]{2,}", re.I)


def _norm(text: str) -> str:
    """归一化：抹掉被回显的请求路径与数字，让软 404 页面彼此可比。"""
    text = (text or "").lower()
    text = PATH_TOKEN_RE.sub("/path", text)
    text = re.sub(r"\d+", "#", text)
    text = re.sub(r"\s+", " ", text).strip()
    return text[:4000]


class Baseline:
    """用随机路径采样，识别"任何路径都返回 200"的软 404。"""

    def __init__(self, samples: list[Response], similarity: float = 0.92) -> None:
        self.samples = []
        for sample in samples:
            normalized = _norm(sample.text)
            self.samples.append((sample.status, len(sample.text), normalized, hashlib.sha1(normalized.encode("utf-8")).hexdigest()))
        self.similarity = similarity

    def is_noise(self, resp: Response) -> bool:
        normalized = _norm(resp.text)
        digest = hashlib.sha1(normalized.encode("utf-8")).hexdigest()
        for status, length, base, base_digest in self.samples:
            if status != resp.status:
                continue
            if digest == base_digest:
                return True
            if abs(length - len(resp.text)) <= 2:
                return True
            if base and abs(len(base) - len(normalized)) < max(len(base), len(normalized)) * 0.5:
                if difflib.SequenceMatcher(None, base, normalized).ratio() >= self.similarity:
                    return True
        return False


def build_baseline(root: str, client: HttpClient, samples: int = 3, similarity: float = 0.92) -> Baseline:
    responses = []
    for _ in range(max(1, samples)):
        token = "".join(random.choices(string.ascii_lowercase, k=14))
        responses.append(client.get(urljoin(root, f"{token}{random.randint(100, 999)}.html")))
    return Baseline(responses, similarity)


def load_paths(settings: Mapping[str, Any]) -> list[str]:
    cfg = settings.get("dirmap", {})
    paths: list[str] = []
    path = resolve_path(cfg.get("wordlist", "")) if cfg.get("wordlist") else None
    if path and path.exists():
        for line in path.read_text(encoding="utf-8", errors="ignore").splitlines():
            line = line.strip()
            if line and not line.startswith("#"):
                paths.append(line)
    for extra in cfg.get("extra_paths") or []:
        if extra and extra not in paths:
            paths.append(extra)
    return list(dict.fromkeys(paths))


def _is_listing(resp: Response) -> bool:
    body = (resp.text or "")[:20000].lower()
    return any(hint in body for hint in LISTING_HINTS)


def _title(text: str) -> str:
    match = re.search(r"<title[^>]*>(.*?)</title>", text or "", re.I | re.S)
    if not match:
        return ""
    return re.sub(r"\s+", " ", match.group(1)).strip()[:80]


def scan(
    root: str,
    client: HttpClient,
    settings: Mapping[str, Any],
    logger: Any = None,
    baseline: Baseline | None = None,
) -> list[DirHit]:
    cfg = settings.get("dirmap", {})
    if not cfg.get("enabled", True):
        return []
    paths = load_paths(settings)
    if not paths:
        if logger:
            logger.warning("  目录字典为空，跳过多目录扫描")
        return []
    if baseline is None:
        baseline = build_baseline(root, client, int(cfg.get("soft404_samples", 3)), float(cfg.get("similarity", 0.92)))
    workers = int(settings.get("http", {}).get("threads", 20))
    hits: list[DirHit] = []

    def check(path: str) -> DirHit | None:
        url = urljoin(root, path.lstrip("/"))
        resp = client.get(url, allow_redirects=False)
        if resp.status not in (200, 201, 204, 301, 302, 401, 403, 500):
            return None
        if resp.status in (200, 201, 204) and baseline.is_noise(resp):
            return None
        length = len(resp.text)
        kind = "listing" if _is_listing(resp) else ("file" if "." in path.rsplit("/", 1)[-1] else "dir")
        return DirHit(url=url, status=resp.status, length=length, title=_title(resp.text), kind=kind)

    with concurrent.futures.ThreadPoolExecutor(max_workers=min(workers, max(4, len(paths)))) as pool:
        for hit in pool.map(check, paths):
            if hit:
                hits.append(hit)
    hits.sort(key=lambda h: (h.status, -h.length))
    if logger:
        logger.info("  目录扫描 %d 条字典，命中 %d", len(paths), len(hits))
    return hits