"""DNS 解析：A 记录、CNAME、泛解析检测（优先 dnspython，缺失时降级 socket）。"""
from __future__ import annotations

import concurrent.futures
import random
import socket
import string
import threading
from typing import Iterable

try:  # 可选依赖
    import dns.exception
    import dns.resolver

    HAS_DNSPYTHON = True
except Exception:  # noqa: BLE001
    HAS_DNSPYTHON = False


class Resolver:
    def __init__(self, servers: Iterable[str] | None = None, timeout: float = 3.0) -> None:
        self.servers = [s for s in (servers or []) if s]
        self.timeout = float(timeout or 3)
        self._cache: dict[tuple[str, str], list[str]] = {}
        self._lock = threading.Lock()
        self._resolver = None
        if HAS_DNSPYTHON and self.servers:
            r = dns.resolver.Resolver(configure=False)
            r.nameservers = self.servers[:3]
            r.lifetime = self.timeout
            r.timeout = self.timeout
            self._resolver = r

    def _cached(self, host: str, rtype: str) -> list[str] | None:
        with self._lock:
            return self._cache.get((host, rtype))

    def _store(self, host: str, rtype: str, values: list[str]) -> list[str]:
        with self._lock:
            self._cache[(host, rtype)] = values
        return values

    def a(self, host: str) -> list[str]:
        host = host.lower().strip(".")
        cached = self._cached(host, "A")
        if cached is not None:
            return cached
        if self._resolver is not None:
            try:
                answers = self._resolver.resolve(host, "A")
                return self._store(host, "A", sorted({item.address for item in answers}))
            except Exception:  # noqa: BLE001
                return self._store(host, "A", [])
        try:
            infos = socket.getaddrinfo(host, None, socket.AF_INET)
            return self._store(host, "A", sorted({info[4][0] for info in infos}))
        except Exception:  # noqa: BLE001
            return self._store(host, "A", [])

    def cname(self, host: str) -> list[str]:
        host = host.lower().strip(".")
        cached = self._cached(host, "CNAME")
        if cached is not None:
            return cached
        if self._resolver is None:
            return self._store(host, "CNAME", [])
        try:
            answers = self._resolver.resolve(host, "CNAME")
            return self._store(host, "CNAME", sorted({str(item).rstrip(".").lower() for item in answers}))
        except Exception:  # noqa: BLE001
            return self._store(host, "CNAME", [])

    def wildcard_ips(self, domain: str, samples: int = 2) -> set[str]:
        """随机子域若能解析，说明存在泛解析。"""
        found: set[str] = set()
        for _ in range(max(1, samples)):
            label = "".join(random.choices(string.ascii_lowercase + string.digits, k=12))
            found.update(self.a(f"{label}.{domain}"))
        return found

    def resolve_many(self, hosts: Iterable[str], workers: int = 20) -> dict[str, list[str]]:
        hosts = list(hosts)
        result: dict[str, list[str]] = {}
        if not hosts:
            return result
        with concurrent.futures.ThreadPoolExecutor(max_workers=min(workers, max(4, len(hosts)))) as pool:
            futures = {pool.submit(self.a, host): host for host in hosts}
            for future in concurrent.futures.as_completed(futures):
                host = futures[future]
                try:
                    result[host] = future.result()
                except Exception:  # noqa: BLE001
                    result[host] = []
        return result