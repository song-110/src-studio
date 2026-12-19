"""子域收集：免 key 被动源 + 可选 DNS 爆破。"""
from __future__ import annotations

import concurrent.futures
import json
import re
from typing import Any, Callable, Mapping

from .dnsx import Resolver
from .net import HttpClient

PASSIVE = ("crt_sh", "hackertarget", "rapiddns", "certspotter")


# ---------------- 被动源 ----------------
def from_crt_sh(domain: str, client: HttpClient, logger: Any) -> set[str]:
    out: set[str] = set()
    url = f"https://crt.sh/?q=%25.{domain}&output=json"
    resp = client.get(url, timeout=30)
    if resp.status != 200 or not resp.text.strip().startswith(("[", "{")):
        logger.debug("crt.sh 无有效响应：%s", resp.error or resp.status)
        return out
    try:
        data = json.loads(resp.text)
    except json.JSONDecodeError:
        logger.debug("crt.sh 返回非 JSON")
        return out
    for item in data if isinstance(data, list) else []:
        for name in str(item.get("name_value", "")).splitlines():
            name = name.strip().lower().lstrip("*.").rstrip(".")
            if name and (name == domain or name.endswith("." + domain)):
                out.add(name)
    return out


def from_otx(domain: str, client: HttpClient, logger: Any) -> set[str]:
    out: set[str] = set()
    url = f"https://otx.alienvault.com/api/v1/indicators/domain/{domain}/passive_dns"
    resp = client.get(url, timeout=20)
    if resp.status != 200:
        return out
    try:
        data = json.loads(resp.text)
    except json.JSONDecodeError:
        return out
    for item in data.get("passive_dns", []) or []:
        name = str(item.get("hostname", "")).strip().lower().rstrip(".")
        if name and (name == domain or name.endswith("." + domain)):
            out.add(name)
    return out


def from_hackertarget(domain: str, client: HttpClient, logger: Any) -> set[str]:
    out: set[str] = set()
    url = f"https://api.hackertarget.com/hostsearch/?q={domain}"
    resp = client.get(url, timeout=20)
    if resp.status != 200 or "error" in resp.text.lower()[:80]:
        return out
    for line in resp.text.splitlines():
        host = line.split(",")[0].strip().lower()
        if host and (host == domain or host.endswith("." + domain)):
            out.add(host)
    return out


def _clean_name(name: str, domain: str) -> str:
    name = name.strip().lower().lstrip("*.").rstrip(".")
    if name and (name == domain or name.endswith("." + domain)):
        return name
    return ""


def from_rapiddns(domain: str, client: HttpClient, logger: Any) -> set[str]:
    out: set[str] = set()
    url = f"https://rapiddns.io/subdomain/{domain}?full=1"
    resp = client.get(url, timeout=25)
    if resp.status != 200:
        return out
    pattern = re.compile(r"[a-z0-9_][a-z0-9_.-]*\." + re.escape(domain) + r"\b")
    for match in pattern.findall(resp.text.lower()):
        name = _clean_name(match, domain)
        if name:
            out.add(name)
    return out


def from_certspotter(domain: str, client: HttpClient, logger: Any) -> set[str]:
    out: set[str] = set()
    url = (
        f"https://api.certspotter.com/v1/issuances?domain={domain}"
        "&include_subdomains=true&expand=dns_names"
    )
    resp = client.get(url, timeout=25)
    if resp.status != 200:
        return out
    try:
        data = json.loads(resp.text)
    except json.JSONDecodeError:
        return out
    for item in data if isinstance(data, list) else []:
        for name in item.get("dns_names", []) or []:
            clean = _clean_name(str(name), domain)
            if clean:
                out.add(clean)
    return out


SOURCES: dict[str, Callable[[str, HttpClient, Any], set[str]]] = {
    "crt_sh": from_crt_sh,
    "otx": from_otx,
    "hackertarget": from_hackertarget,
    "rapiddns": from_rapiddns,
    "certspotter": from_certspotter,
}


def passive_collect(domain: str, settings: Mapping[str, Any], client: HttpClient, logger: Any) -> set[str]:
    cfg = settings.get("subdomain", {})
    names = [n for n in cfg.get("passive_sources", PASSIVE) if n in SOURCES]
    result: set[str] = set()
    if not names:
        return result
    with concurrent.futures.ThreadPoolExecutor(max_workers=len(names)) as pool:
        futures = {pool.submit(SOURCES[name], domain, client, logger): name for name in names}
        for future in concurrent.futures.as_completed(futures):
            name = futures[future]
            try:
                found = future.result()
            except Exception as exc:  # noqa: BLE001
                logger.debug("被动源 %s 失败：%s", name, exc)
                continue
            logger.info("  被动源 %-12s 发现 %d 条", name, len(found))
            result |= found
    return result


# ---------------- 主动爆破 ----------------
def load_wordlist(path: Any) -> list[str]:
    try:
        text = open(path, "r", encoding="utf-8", errors="ignore").read()
    except OSError:
        return []
    words = []
    for line in text.splitlines():
        line = line.strip()
        if line and not line.startswith("#"):
            words.append(line.lower())
    return words


def brute_collect(domain: str, settings: Mapping[str, Any], logger: Any) -> set[str]:
    cfg = settings.get("subdomain", {})
    from .config import resolve_path

    words = load_wordlist(resolve_path(cfg.get("wordlist", "")))
    if not words:
        logger.warning("  字典为空，跳过 DNS 爆破")
        return set()
    resolver = Resolver(cfg.get("resolvers"), cfg.get("dns_timeout", 3))
    wildcard = resolver.wildcard_ips(domain)
    if wildcard:
        logger.info("  检测到泛解析 %s，爆破结果会剔除", sorted(wildcard)[:3])
    result: set[str] = set()

    def check(word: str) -> None:
        host = f"{word}.{domain}"
        ips = resolver.a(host)
        if ips and not (wildcard and set(ips) <= wildcard):
            result.add(host)

    with concurrent.futures.ThreadPoolExecutor(max_workers=30) as pool:
        list(pool.map(check, words))
    logger.info("  DNS 爆破 %d 条字典，命中 %d", len(words), len(result))
    return result


def collect(domain: str, settings: Mapping[str, Any], client: HttpClient, logger: Any) -> list[str]:
    cfg = settings.get("subdomain", {})
    hosts: set[str] = {domain}
    if cfg.get("enabled", True):
        hosts |= passive_collect(domain, settings, client, logger)
        if cfg.get("brute"):
            hosts |= brute_collect(domain, settings, logger)
    return sorted(hosts)