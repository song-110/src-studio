"""HTTP 客户端：线程内复用 Session、全局限速、重试、正文截断。"""
from __future__ import annotations

import threading
import time
from dataclasses import dataclass, field
from typing import Any, Mapping
from urllib.parse import urljoin

import requests
from urllib3.exceptions import InsecureRequestWarning

try:
    import urllib3

    urllib3.disable_warnings(InsecureRequestWarning)
except Exception:  # noqa: BLE001
    pass


@dataclass
class Response:
    url: str
    status: int = 0
    headers: dict[str, str] = field(default_factory=dict)
    text: str = ""
    elapsed: float = 0.0
    error: str = ""
    # 非空表示该请求或它的一跳重定向被范围闸门拦下（未发出范围外请求）
    blocked: str = ""

    @property
    def ok(self) -> bool:
        return 200 <= self.status < 400

    def header(self, name: str, default: str = "") -> str:
        return self.headers.get(name.lower(), default)

    @property
    def content_type(self) -> str:
        return self.header("content-type").lower()


class RateLimiter:
    """令牌桶，保证全局 QPS 不超过配置值。"""

    def __init__(self, qps: float) -> None:
        self.qps = max(float(qps or 0), 0.5)
        self.capacity = max(1.0, min(self.qps, 20.0))
        self.tokens = self.capacity
        self.last = time.monotonic()
        self.lock = threading.Lock()

    def acquire(self) -> None:
        while True:
            with self.lock:
                now = time.monotonic()
                self.tokens = min(self.capacity, self.tokens + (now - self.last) * self.qps)
                self.last = now
                if self.tokens >= 1:
                    self.tokens -= 1
                    return
                wait = (1 - self.tokens) / self.qps
            time.sleep(min(wait, 1.0))


class HttpClient:
    """scope 为空时不做范围校验（仅用于请求第三方被动源）；
    传入 Scope 后，每个请求与每一跳重定向都会先过闸门，范围外一律不发。"""

    MAX_REDIRECTS = 5

    def __init__(self, settings: Mapping[str, Any], timeout: float | None = None, scope: Any = None) -> None:
        self.scope = scope
        self.cfg: dict[str, Any] = dict(settings.get("http", {}))
        if timeout:
            self.cfg["timeout"] = timeout
        self.timeout = float(self.cfg.get("timeout", 8))
        self.max_body = int(self.cfg.get("max_body", 524288))
        self.limiter = RateLimiter(self.cfg.get("rate_limit_per_sec", 20))
        self._local = threading.local()
        self._stats = {"requests": 0, "errors": 0}
        self._stats_lock = threading.Lock()

    # ---------- 内部 ----------
    def _session(self) -> requests.Session:
        session = getattr(self._local, "session", None)
        if session is not None:
            return session
        session = requests.Session()
        session.trust_env = False
        session.verify = bool(self.cfg.get("verify_tls", False))
        session.headers.update(
            {
                "User-Agent": self.cfg.get("user_agent", "Mozilla/5.0"),
                "Accept": "text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8",
                "Accept-Language": "zh-CN,zh;q=0.9,en;q=0.8",
                "Accept-Encoding": "gzip, deflate",
                "Connection": "close",
            }
        )
        extra = self.cfg.get("extra_headers") or {}
        for key, value in extra.items():
            session.headers[str(key)] = str(value)
        proxy = (self.cfg.get("proxy") or "").strip()
        if proxy:
            session.proxies = {"http": proxy, "https": proxy}
        self._local.session = session
        return session

    def _decode(self, response: requests.Response, raw: bytes) -> str:
        encoding = response.encoding
        if not encoding or encoding.lower() in ("iso-8859-1",):
            encoding = response.apparent_encoding or "utf-8"
        try:
            return raw.decode(encoding, errors="replace")
        except LookupError:
            return raw.decode("utf-8", errors="replace")

    def _count(self, error: bool) -> None:
        with self._stats_lock:
            self._stats["requests"] += 1
            if error:
                self._stats["errors"] += 1

    # ---------- 内部 ----------
    def _once(
        self,
        method: str,
        url: str,
        headers: Mapping[str, str] | None,
        allow_redirects: bool,
        timeout: float | None,
        data: Any,
        json_body: Any,
    ) -> Response:
        attempts = int(self.cfg.get("retries", 1)) + 1
        last_error = ""
        for attempt in range(attempts):
            self.limiter.acquire()
            started = time.monotonic()
            try:
                resp = self._session().request(
                    method,
                    url,
                    headers=dict(headers or {}),
                    allow_redirects=allow_redirects,
                    timeout=timeout or self.timeout,
                    data=data,
                    json=json_body,
                    stream=True,
                )
                # 只读前 max_body 字节，避免把 heapdump / 大压缩包整个拉下来
                try:
                    raw = resp.raw.read(self.max_body + 1, decode_content=True) or b""
                except Exception:  # noqa: BLE001 - 某些流不支持直接读
                    raw = resp.content[: self.max_body]
                elapsed = time.monotonic() - started
                out = Response(
                    url=str(resp.url),
                    status=resp.status_code,
                    headers={k.lower(): v for k, v in resp.headers.items()},
                    text=self._decode(resp, raw),
                    elapsed=elapsed,
                )
                resp.close()
                self._count(False)
                return out
            except requests.RequestException as exc:
                last_error = f"{type(exc).__name__}: {exc}"
                if attempt + 1 < attempts:
                    time.sleep(0.3 * (attempt + 1))
            except Exception as exc:  # noqa: BLE001 - 网络层任何异常都不应中断流程
                last_error = f"{type(exc).__name__}: {exc}"
                break
        self._count(True)
        return Response(url=url, error=last_error or "请求失败")

    # ---------- 对外 ----------
    def request(
        self,
        method: str,
        url: str,
        *,
        headers: Mapping[str, str] | None = None,
        allow_redirects: bool = True,
        timeout: float | None = None,
        data: Any = None,
        json_body: Any = None,
    ) -> Response:
        url = (url or "").strip()
        if not url.lower().startswith(("http://", "https://")):
            return Response(url=url, error="仅支持 http/https")

        # 闸门 1：请求地址本身必须在授权范围内
        if self.scope is not None and not self.scope.allows(url):
            return Response(url=url, error=f"scope: 目标不在授权范围内 {url}", blocked=url)

        # 有 scope 时自己跟随重定向，逐跳校验；无 scope 时保持 requests 原生行为
        manual = bool(allow_redirects) and self.scope is not None
        resp = self._once(method, url, headers, False if manual else allow_redirects, timeout, data, json_body)

        hops = 0
        while manual and 300 <= resp.status < 400 and hops < self.MAX_REDIRECTS:
            location = resp.header("location")
            if not location:
                break
            nxt = urljoin(resp.url or url, location)
            if not nxt.lower().startswith(("http://", "https://")):
                break
            # 闸门 2：重定向目标也要在范围内，绝不把请求发送到范围外主机
            if not self.scope.allows(nxt):
                resp.blocked = nxt
                resp.error = f"scope: 重定向到范围外，已阻断 {nxt}"
                return resp
            hop_method = method if method in ("GET", "HEAD") and resp.status != 303 else "GET"
            resp = self._once(hop_method, nxt, headers, False, timeout, data, json_body)
            hops += 1
        return resp

    def get(self, url: str, **kwargs: Any) -> Response:
        return self.request("GET", url, **kwargs)

    def head(self, url: str, **kwargs: Any) -> Response:
        kwargs.setdefault("allow_redirects", True)
        return self.request("HEAD", url, **kwargs)

    def post(self, url: str, **kwargs: Any) -> Response:
        return self.request("POST", url, **kwargs)

    @property
    def stats(self) -> dict[str, int]:
        with self._stats_lock:
            return dict(self._stats)