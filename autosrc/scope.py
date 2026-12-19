"""授权范围校验：所有网络请求前必须先过这道闸门。"""
from __future__ import annotations

import ipaddress
from pathlib import Path
from typing import Iterable
from urllib.parse import urlparse

import yaml

from .config import ROOT


def normalize_host(value: str) -> str:
    """从 URL / host:port / 域名 中取出裸主机名。"""
    value = (value or "").strip()
    if not value:
        return ""
    if "://" not in value:
        value = "//" + value
    try:
        host = urlparse(value).hostname or ""
    except ValueError:
        host = ""
    return host.lower().strip(".")


def is_private_ip(text: str) -> bool:
    try:
        ip = ipaddress.ip_address(text)
    except ValueError:
        return False
    return ip.is_private or ip.is_loopback or ip.is_link_local or ip.is_reserved or ip.is_multicast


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


class Scope:
    def __init__(
        self,
        domains: Iterable[str],
        include_subdomains: bool = True,
        exclude: Iterable[str] = (),
        allow_private: bool = False,
        ips: Iterable[str] = (),
        cidrs: Iterable[str] = (),
    ) -> None:
        self.include_subdomains = include_subdomains
        self.allow_private = allow_private
        self.domains: list[str] = []
        self.ips: list[str] = []
        self.cidrs: list[str] = []

        # 兼容旧配置：domains 里也可能混入 IP/CIDR。按类型归位，避免把它们
        # 当成域名后缀规则匹配。
        self._add_allowed_entries(domains)
        self._add_allowed_entries(ips)
        self._add_allowed_entries(cidrs)

        self._rules = [self._parse_rule(d) for d in self.domains]
        self._ip_objects = [ipaddress.ip_address(x) for x in self.ips]
        self._ip_set = set(self._ip_objects)
        self._networks = [ipaddress.ip_network(x, strict=False) for x in self.cidrs]

        self.exclude: list[str] = []
        self._exclude_domains: list[str] = []
        self._exclude_ips: list[ipaddress.IPv4Address | ipaddress.IPv6Address] = []
        self._exclude_networks: list[ipaddress.IPv4Network | ipaddress.IPv6Network] = []
        for item in exclude:
            raw = str(item or "").strip()
            if not raw:
                continue
            self.exclude.append(raw.lower().strip("."))
            network = _try_network(raw)
            if network is not None:
                self._exclude_networks.append(network)
                continue
            ip = _try_ip(raw)
            if ip is not None:
                self._exclude_ips.append(ip)
                continue
            domain = raw[2:] if raw.startswith("*.") else raw
            self._exclude_domains.append(domain.lower().strip("."))

    def _add_allowed_entries(self, entries: Iterable[str]) -> None:
        for entry in entries or []:
            text = str(entry or "").strip()
            if not text:
                continue
            network = _try_network(text)
            if network is not None:
                value = str(network)
                if value not in self.cidrs:
                    self.cidrs.append(value)
                continue
            ip = _try_ip(text)
            if ip is not None:
                value = str(ip)
                if value not in self.ips:
                    self.ips.append(value)
                continue
            value = text.lower().strip(".")
            if value and value not in self.domains:
                self.domains.append(value)

    @classmethod
    def from_file(cls, path: str | Path | None = None) -> "Scope":
        p = Path(path) if path else ROOT / "config" / "scope.yaml"
        data = {}
        if p.exists():
            data = yaml.safe_load(p.read_text(encoding="utf-8")) or {}
        return cls(
            domains=data.get("domains") or [],
            include_subdomains=bool(data.get("include_subdomains", True)),
            exclude=data.get("exclude") or [],
            allow_private=bool(data.get("allow_private", False)),
            ips=data.get("ips") or [],
            cidrs=data.get("cidrs") or [],
        )

    def __len__(self) -> int:
        return len(self.domains) + len(self.ips) + len(self.cidrs)

    @staticmethod
    def _parse_rule(entry: str) -> tuple[str, bool]:
        """解析单条域名规则，返回 (裸域名, 是否仅匹配子域)。

        `*.example.com`：只匹配子域（厂商清单常写 `*.foo.com`，字面不含裸域）。
        `example.com`  ：匹配主机本身；子域是否匹配由全局 include_subdomains 决定。
        """
        text = (entry or "").strip().lower().strip(".")
        if text.startswith("*."):
            return text[2:].strip("."), True
        return text, False

    def _match_domain(self, host: str) -> bool:
        for domain, sub_only in self._rules:
            if not domain:
                continue
            if host == domain:
                # `*.foo.com` 字面不包含 foo.com；是否放行裸域由厂商清单说了算，
                # 保守起见只认显式列出的裸域名。
                if not sub_only:
                    return True
                continue
            if host.endswith("." + domain) and (sub_only or self.include_subdomains):
                return True
        return False

    def _excluded_host(self, host: str) -> bool:
        for domain in self._exclude_domains:
            if not domain:
                continue
            if host == domain or host.endswith("." + domain):
                return True
        return False

    def _excluded_ip(self, ip: ipaddress.IPv4Address | ipaddress.IPv6Address) -> bool:
        if ip in self._exclude_ips:
            return True
        return any(net.version == ip.version and ip in net for net in self._exclude_networks)

    def _excluded_network(self, network: ipaddress.IPv4Network | ipaddress.IPv6Network) -> bool:
        if any(
            net.version == network.version and network.overlaps(net)
            for net in self._exclude_networks
        ):
            return True
        return any(ip.version == network.version and ip in network for ip in self._exclude_ips)

    def _allows_ip(self, ip: ipaddress.IPv4Address | ipaddress.IPv6Address) -> bool:
        if not self.allow_private and is_private_ip(str(ip)):
            return False
        if self._excluded_ip(ip):
            return False
        if ip in self._ip_set:
            return True
        return any(net.version == ip.version and ip in net for net in self._networks)

    def _allows_network(self, network: ipaddress.IPv4Network | ipaddress.IPv6Network) -> bool:
        if not self.allow_private and not network.is_global:
            return False
        if self._excluded_network(network):
            return False
        if any(
            net.version == network.version and network.subnet_of(net)
            for net in self._networks
        ):
            return True
        if network.prefixlen == network.max_prefixlen:
            return any(
                ip.version == network.version and ip == network.network_address
                for ip in self._ip_objects
            )
        return False

    def allows(self, value: str) -> bool:
        """value 可以是 URL、host:port、域名、IP 或 CIDR。"""
        raw = (value or "").strip()
        if not raw:
            return False

        # 裸 CIDR 目标：要求整个网段被授权网段包含（或单个 /32 命中授权 IP）。
        if "://" not in raw and "/" in raw:
            network = _try_network(raw)
            if network is not None:
                return self._allows_network(network)

        # 裸 IP（含 IPv6）在 normalize_host 之前识别，避免 IPv6 被当域名/端口。
        if "://" not in raw:
            ip = _try_ip(raw)
            if ip is not None:
                return self._allows_ip(ip)

        host = normalize_host(raw)
        if not host:
            return False

        ip = _try_ip(host)
        if ip is not None:
            return self._allows_ip(ip)
        if self._excluded_host(host):
            return False
        if not self.domains:
            return False
        return self._match_domain(host)

    def covers(self, value: str) -> bool:
        """value 是否是"其下存在授权资产"的根域名。

        只用于放行子域收集的根（如清单只给了 `*.foo.com`，根 `foo.com` 本身
        不授权，但必须拿它去查被动子域）。任何真正发出的请求仍走 allows()。
        """
        host = normalize_host(value)
        if not host or "." not in host:
            return False
        if self._excluded_host(host) or (is_private_ip(host) and not self.allow_private):
            return False
        for domain, _sub_only in self._rules:
            if not domain:
                continue
            if host == domain or host.endswith("." + domain) or domain.endswith("." + host):
                return True
        return False

    def allows_target(self, value: str) -> bool:
        """扫描目标级校验。

        URL 必须逐条落在授权域名内；
        裸域名只作为被动子域收集的根，允许"其下存在授权资产"的根域名
        （厂商清单常只给 `*.foo.com`）。真正发请求时仍走 allows()。
        """
        if "://" in (value or ""):
            return self.allows(value)
        return self.allows(value) or self.covers(value)

    def check(self, value: str) -> None:
        if not self.allows(value):
            raise ScopeError(
                f"目标不在授权范围内：{value!r}\n"
                f"允许的域名：{', '.join(self.domains) or '（未配置）'}\n"
                f"允许的 IP：{', '.join(self.ips) or '（未配置）'}\n"
                f"允许的 CIDR：{', '.join(self.cidrs) or '（未配置）'}\n"
                f"请先把资产加入 config/scope.yaml，并确认你已获得授权。"
            )

    def check_target(self, value: str) -> None:
        """扫描目标级校验（裸域名按"收集根"放行，见 allows_target）。"""
        if not self.allows_target(value):
            raise ScopeError(
                f"目标不在授权范围内：{value!r}\n"
                f"允许的域名：{', '.join(self.domains) or '（未配置）'}\n"
                f"允许的 IP：{', '.join(self.ips) or '（未配置）'}\n"
                f"允许的 CIDR：{', '.join(self.cidrs) or '（未配置）'}\n"
                f"请先把资产加入 config/scope.yaml，并确认你已获得授权。"
            )

    def filter(self, values: Iterable[str]) -> list[str]:
        return [v for v in values if self.allows(v)]


class ScopeError(RuntimeError):
    pass
