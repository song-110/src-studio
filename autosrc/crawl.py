"""爬虫：同站链接、JS 路径、robots.txt / sitemap.xml。"""
from __future__ import annotations

import re
from collections import deque
from typing import Any, Mapping
from urllib.parse import urldefrag, urljoin, urlparse

from .net import HttpClient

LINK_RE = re.compile(r"""(?:href|src|action)\s*=\s*["']([^"'#\s][^"']*)["']""", re.I)
JS_PATH_RE = re.compile(r"""["'`]((?:/|\./)[A-Za-z0-9_\-./?=&%:@~+]{2,120})["'`]""")
LOC_RE = re.compile(r"<loc>\s*(.*?)\s*</loc>", re.I | re.S)
SCRIPT_RE = re.compile(r"""<script[^>]+src\s*=\s*["']([^"']+)["']""", re.I)

ASSET_EXT = (".js", ".css", ".png", ".jpg", ".jpeg", ".gif", ".svg", ".ico", ".woff", ".woff2", ".ttf", ".map", ".mp4", ".webp")


def _origin(url: str) -> str:
    parsed = urlparse(url)
    return f"{parsed.scheme}://{parsed.netloc}"


def _same_host(url: str, host: str) -> bool:
    try:
        return (urlparse(url).hostname or "").lower() == host.lower()
    except ValueError:
        return False


def _clean(url: str) -> str:
    url, _ = urldefrag(url)
    return url.rstrip()


def parse_robots(text: str, origin: str) -> list[str]:
    paths = []
    for line in (text or "").splitlines():
        line = line.strip()
        if line.lower().startswith(("disallow:", "allow:")):
            path = line.split(":", 1)[1].strip()
            if path and path != "/":
                paths.append(urljoin(origin, path))
    return paths


def parse_sitemap(text: str, origin: str) -> list[str]:
    out = []
    for match in LOC_RE.findall(text or ""):
        url = _clean(match.strip())
        if url.startswith("http"):
            out.append(url)
        elif url:
            out.append(urljoin(origin, url))
    return out


def crawl(
    root_url: str,
    client: HttpClient,
    settings: Mapping[str, Any],
    logger: Any = None,
) -> tuple[list[str], list[str]]:
    """返回 (页面 URL 列表, JS 文件列表)。"""
    cfg = settings.get("crawl", {})
    if not cfg.get("enabled", True):
        return [root_url], []
    max_depth = int(cfg.get("max_depth", 2))
    max_urls = int(cfg.get("max_urls", 300))
    parse_js_paths = bool(cfg.get("parse_js_paths", True))

    host = urlparse(root_url).hostname or ""
    origin = _origin(root_url)
    queue: deque[tuple[str, int]] = deque([(root_url, 0)])
    visited: set[str] = set()
    pages: list[str] = []
    scripts: list[str] = []
    discovered: set[str] = set()
    inline_js: list[str] = []

    # robots / sitemap
    for name in ("robots.txt", "sitemap.xml"):
        resp = client.get(urljoin(origin + "/", name))
        if resp.status != 200 or not resp.text:
            continue
        if name == "robots.txt":
            discovered.update(parse_robots(resp.text, origin))
        else:
            discovered.update(parse_sitemap(resp.text, origin))

    while queue and len(visited) < max_urls:
        url, depth = queue.popleft()
        url = _clean(url)
        if url in visited or not _same_host(url, host):
            continue
        visited.add(url)
        resp = client.get(url, allow_redirects=True)
        if resp.status == 0 or not resp.ok:
            continue
        if "html" not in resp.content_type and resp.content_type:
            continue
        pages.append(resp.url or url)
        if depth >= max_depth:
            continue
        body = resp.text or ""
        for raw in LINK_RE.findall(body):
            raw = raw.strip()
            if raw.startswith(("javascript:", "mailto:", "tel:", "data:", "#")):
                continue
            absolute = urljoin(resp.url or url, raw)
            if not absolute.startswith(("http://", "https://")):
                continue
            absolute = _clean(absolute)
            if not _same_host(absolute, host):
                continue
            extension = urlparse(absolute).path.rsplit(".", 1)[-1].lower() if "." in urlparse(absolute).path.rsplit("/", 1)[-1] else ""
            if absolute.lower().endswith(ASSET_EXT) or extension in ("js", "css", "png", "jpg", "jpeg", "gif", "svg", "ico", "woff", "woff2"):
                if extension == "js":
                    scripts.append(absolute)
                continue
            if absolute not in visited:
                queue.append((absolute, depth + 1))
        for script in SCRIPT_RE.findall(body):
            script_url = urljoin(resp.url or url, script.strip())
            if script_url.startswith(("http://", "https://")) and _same_host(script_url, host):
                scripts.append(script_url)
        if parse_js_paths:
            inline_js.append(body)

    # 去重
    scripts = list(dict.fromkeys(scripts))
    pages = list(dict.fromkeys(pages))

    # JS 文件里的接口路径
    js_paths: set[str] = set()
    for script in scripts[:20]:
        resp = client.get(script)
        if resp.status == 200 and resp.text:
            js_paths.update(JS_PATH_RE.findall(resp.text))
    for body in inline_js[:10]:
        js_paths.update(JS_PATH_RE.findall(body))
    for path in list(js_paths)[:200]:
        absolute = urljoin(origin + "/", path.lstrip("."))
        if _same_host(absolute, host):
            discovered.add(_clean(absolute))

    urls = sorted(set(pages) | {u for u in discovered if _same_host(u, host)})
    if logger:
        logger.info("  爬取值 %d 个链接，发现 %d 个 JS", len(urls), len(scripts))
    return urls, scripts[:50]