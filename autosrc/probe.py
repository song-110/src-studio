"""存活探测：端口/协议探测、标题、指纹、证书信息。"""
from __future__ import annotations

import concurrent.futures
import html
import re
import socket
import ssl
import tempfile
from typing import Any, Iterable, Mapping
from urllib.parse import urlparse

from .models import Live
from .net import HttpClient

TITLE_RE = re.compile(r"<title[^>]*>(.*?)</title>", re.I | re.S)
TAG_RE = re.compile(r"<[^>]+>")

HTTPS_PORTS = {443, 8443, 9443, 4443, 6443}
HTTP_PORTS = {80, 8080, 8000, 8888, 9000, 7001, 9090, 8889}


def clean_title(page: str, limit: int = 120) -> str:
    match = TITLE_RE.search(page or "")
    if not match:
        return ""
    text = html.unescape(TAG_RE.sub("", match.group(1)))
    text = re.sub(r"\s+", " ", text).strip()
    return text[:limit]


def fingerprint(rules: Iterable[dict[str, Any]], headers_text: str, body: str, title: str) -> list[str]:
    haystack = f"{headers_text}\n{title}\n{body}"
    names: list[str] = []
    for rule in rules:
        for pattern in rule.get("patterns", []):
            if pattern.search(haystack):
                names.append(rule["name"])
                break
    return names


def tls_info(host: str, port: int, timeout: float = 5.0) -> dict[str, Any]:
    """采集证书主题/颁发者/到期时间；失败不影响主流程。"""
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    context.check_hostname = False
    context.verify_mode = ssl.CERT_NONE
    try:
        with socket.create_connection((host, port), timeout=timeout) as sock:
            with context.wrap_socket(sock, server_hostname=host) as tls:
                der = tls.getpeercert(binary_form=True)
                info: dict[str, Any] = {"version": tls.version(), "cipher": (tls.cipher() or ("",))[0]}
    except Exception as exc:  # noqa: BLE001
        return {"error": str(exc)[:120]}
    if not der:
        return info
    pem = ssl.DER_cert_to_PEM_cert(der)
    path = None
    try:
        with tempfile.NamedTemporaryFile("w", suffix=".pem", delete=False, encoding="ascii") as fh:
            fh.write(pem)
            path = fh.name
        decoded = ssl._ssl._test_decode_cert(path)  # type: ignore[attr-defined]
    except Exception:  # noqa: BLE001
        return info
    finally:
        if path:
            try:
                import os

                os.unlink(path)
            except OSError:
                pass
    info["subject"] = dict(x[0] for x in decoded.get("subject", ())).get("commonName", "")
    info["issuer"] = dict(x[0] for x in decoded.get("issuer", ())).get("organizationName", "")
    info["not_after"] = decoded.get("notAfter", "")
    info["san"] = [value for kind, value in decoded.get("subjectAltName", ()) if kind == "DNS"][:20]
    return info


def _candidate_urls(host: str, port: int) -> list[str]:
    if port in HTTPS_PORTS:
        order = ("https", "http")
    elif port in HTTP_PORTS:
        order = ("http", "https")
    else:
        order = ("http", "https")
    suffix = "" if port in (80, 443) else f":{port}"
    return [f"{scheme}://{host}{suffix}/" for scheme in order]


def probe_url(
    url: str,
    client: HttpClient,
    settings: Mapping[str, Any],
    rules: Iterable[dict[str, Any]],
    ip: str = "",
    source: str = "probe",
) -> Live | None:
    resp = client.get(url, allow_redirects=bool(settings.get("probe", {}).get("follow_redirects", True)))
    if resp.status == 0 or not resp.ok:
        return None
    headers_text = "\n".join(f"{k}: {v}" for k, v in resp.headers.items())
    title = clean_title(resp.text)
    tech = fingerprint(rules, headers_text, resp.text, title)
    live = Live(
        host=(urlparse(url).hostname or ""),
        url=resp.url or url,
        ip=ip,
        status=resp.status,
        title=title,
        server=resp.header("server"),
        length=len(resp.text),
        tech=tech,
        redirect="" if (resp.url or url) == url else resp.url,
        source=source,
    )
    if url.startswith("https://") and settings.get("probe", {}).get("tls_info", True):
        port = urlparse(url).port or 443
        live.tls = tls_info(urlparse(url).hostname or "", port)
    return live


def probe_host(
    host: str,
    client: HttpClient,
    settings: Mapping[str, Any],
    rules: Iterable[dict[str, Any]],
    ip: str = "",
) -> list[Live]:
    ports = settings.get("probe", {}).get("ports", [80, 443])
    results: list[Live] = []
    for port in ports:
        for url in _candidate_urls(host, int(port)):
            live = probe_url(url, client, settings, rules, ip=ip)
            if live:
                results.append(live)
                break
    return results


def probe_hosts(
    hosts: Iterable[str],
    client: HttpClient,
    settings: Mapping[str, Any],
    rules: Iterable[dict[str, Any]],
    ips: Mapping[str, str] | None = None,
    logger: Any = None,
) -> list[Live]:
    hosts = list(hosts)
    rules = list(rules)
    results: list[Live] = []
    if not hosts:
        return results
    workers = int(settings.get("http", {}).get("threads", 20))
    with concurrent.futures.ThreadPoolExecutor(max_workers=max(4, min(workers, len(hosts) * 3))) as pool:
        futures = {pool.submit(probe_host, host, client, settings, rules, (ips or {}).get(host, "")): host for host in hosts}
        for future in concurrent.futures.as_completed(futures):
            host = futures[future]
            try:
                found = future.result()
            except Exception as exc:  # noqa: BLE001
                if logger:
                    logger.debug("探测 %s 失败：%s", host, exc)
                continue
            if found:
                results.extend(found)
            elif logger:
                logger.debug("未存活：%s", host)
    seen: set[str] = set()
    unique: list[Live] = []
    for item in results:
        if item.url in seen:
            continue
        seen.add(item.url)
        unique.append(item)
    return unique