"""OpenAI 兼容大模型配置与调用。

- 只支持 OpenAI Chat Completions 格式：POST {base_url}/chat/completions，GET {base_url}/models。
- API Key 仅保存在本机；Windows 上使用当前用户 DPAPI（CryptProtectData）加密，接口只返回掩码提示。
- 所有请求由本地服务发起，浏览器不会直接拿到 Key，也不依赖目标站点的 CORS。
"""
from __future__ import annotations

import base64
import ctypes
import json
import os
import ssl
import time
import urllib.error
import urllib.request
from pathlib import Path
from typing import Any
from urllib.parse import urlsplit, urlunsplit

from .storage import StudioError, atomic_write_json, is_valid_id, new_id, now_iso, read_json, sha256_bytes

CHAT_SUFFIX = "/chat/completions"
MODELS_SUFFIX = "/models"
MAX_PROVIDER_NAME = 80
MAX_BASE_URL = 600
MAX_MODEL_NAME = 200
MAX_API_KEY = 800
HTTP_BODY_LIMIT = 4 * 1024 * 1024
DEFAULT_TIMEOUT = 120

AI_SYSTEM_PROMPT = (
    "你是 SRC Studio（猎迹工作台）里的本地安全研究助手。你的职责是帮助用户在已授权范围内做非破坏、最小证明式的 SRC 研究。\n"
    "硬纪律：\n"
    "1. 遵守 scope/授权清单/测试时间窗；发现越界、真实用户数据、写入、权限提升或横向时立即建议停止并记录。\n"
    "2. 区分 F（实际请求/响应/观察）、I（由 F 支撑的推断）、H（待验证假设）。不得编造请求、响应、截图、日志、影响或复现结果；缺证据就写“待补充”。\n"
    "3. 自动化/规则命中只当线索；版本号不是漏洞；必须给最小验证路径、预期观测与证伪条件。\n"
    "4. 优先 1 个请求可证的只读方向；不做爆破、撞库、WAF 绕过、拖库或批量遍历；不输出可直接生产的利用/驻留代码。\n"
    "5. 结合当前项目上下文与手法库；遇到瓶颈给出具体搜索方向与止损条件；回答用简体中文，结构清晰、可执行、简洁。\n"
    "6. 用户要求写报告时只基于已有 F/I；缺失字段使用【待补充：…】占位，并提醒人工独立复现与原始截图要求。"
)


class AIError(StudioError):
    """上游模型调用或本机加密错误（默认映射为 502）。"""

    def __init__(self, message: str, status: int = 502) -> None:
        super().__init__(message)
        self.status = status


# ---------------------------------------------------------------------- DPAPI
def _blob_structs():
    from ctypes import wintypes

    class DATA_BLOB(ctypes.Structure):
        _fields_ = [("cbData", wintypes.DWORD), ("pbData", ctypes.POINTER(ctypes.c_ubyte))]

    return DATA_BLOB, wintypes


def _dpapi_call(protect: bool, data: bytes) -> bytes | None:
    if os.name != "nt":
        return None
    try:
        DATA_BLOB, wintypes = _blob_structs()
        buffer = (ctypes.c_ubyte * max(1, len(data))).from_buffer_copy(data or b"\x00")
        in_blob = DATA_BLOB(len(data), ctypes.cast(buffer, ctypes.POINTER(ctypes.c_ubyte)))
        entropy_bytes = b"SRC-Studio-LLM-Key-v1"
        entropy_buf = (ctypes.c_ubyte * len(entropy_bytes)).from_buffer_copy(entropy_bytes)
        entropy = DATA_BLOB(len(entropy_bytes), ctypes.cast(entropy_buf, ctypes.POINTER(ctypes.c_ubyte)))
        out_blob = DATA_BLOB()
        crypt32 = ctypes.WinDLL("crypt32", use_last_error=True)
        kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
        kernel32.LocalFree.argtypes = [wintypes.HLOCAL]
        kernel32.LocalFree.restype = wintypes.HLOCAL
        flags = 0x01  # CRYPTPROTECT_UI_FORBIDDEN
        if protect:
            func = crypt32.CryptProtectData
            func.argtypes = [
                ctypes.POINTER(DATA_BLOB), wintypes.LPCWSTR, ctypes.POINTER(DATA_BLOB),
                ctypes.c_void_p, ctypes.c_void_p, wintypes.DWORD, ctypes.POINTER(DATA_BLOB),
            ]
            func.restype = wintypes.BOOL
            ok = func(ctypes.byref(in_blob), "SRC Studio LLM API key", ctypes.byref(entropy), None, None, flags, ctypes.byref(out_blob))
        else:
            func = crypt32.CryptUnprotectData
            func.argtypes = [
                ctypes.POINTER(DATA_BLOB), ctypes.c_void_p, ctypes.POINTER(DATA_BLOB),
                ctypes.c_void_p, ctypes.c_void_p, wintypes.DWORD, ctypes.POINTER(DATA_BLOB),
            ]
            func.restype = wintypes.BOOL
            ok = func(ctypes.byref(in_blob), None, ctypes.byref(entropy), None, None, flags, ctypes.byref(out_blob))
        if not ok:
            return None
        try:
            return ctypes.string_at(out_blob.pbData, out_blob.cbData)
        finally:
            kernel32.LocalFree(out_blob.pbData)
    except Exception:  # noqa: BLE001
        return None


# ---------------------------------------------------------------------- helpers
def _mask_key(message: str, key: str | None) -> str:
    text = str(message or "")
    if key and len(key) >= 4:
        text = text.replace(key, "[REDACTED]")
    return text[:600]


def normalize_base_url(value: Any) -> str:
    raw = str(value or "").strip()
    if not raw:
        raise StudioError("Base URL 不能为空")
    if len(raw) > MAX_BASE_URL:
        raise StudioError("Base URL 过长")
    try:
        parts = urlsplit(raw)
    except ValueError as exc:
        raise StudioError("Base URL 格式错误") from exc
    if parts.scheme.lower() not in ("http", "https") or not parts.hostname:
        raise StudioError("Base URL 必须是 http:// 或 https:// 开头的地址")
    if parts.query or parts.fragment:
        raise StudioError("Base URL 只填写到 /v1 这样的根路径，不要带 ?query 或 #fragment")
    path = parts.path.rstrip("/")
    for suffix in (CHAT_SUFFIX, MODELS_SUFFIX):
        if path.endswith(suffix):
            path = path[: -len(suffix)]
    if not path:
        path = ""
    return urlunsplit((parts.scheme.lower(), parts.netloc, path, "", "")).rstrip("/")


def chat_url(base_url: str) -> str:
    return base_url.rstrip("/") + CHAT_SUFFIX


def models_url(base_url: str) -> str:
    return base_url.rstrip("/") + MODELS_SUFFIX


def provider_public(record: dict[str, Any]) -> dict[str, Any]:
    return {
        "id": record.get("id", ""),
        "name": record.get("name", ""),
        "base_url": record.get("base_url", ""),
        "model": record.get("model", ""),
        "has_key": bool(record.get("key_blob")),
        "key_hint": record.get("key_hint", ""),
        "created_at": record.get("created_at", ""),
        "updated_at": record.get("updated_at", ""),
        "last_test_ok": record.get("last_test_ok"),
        "last_test_at": record.get("last_test_at", ""),
        "last_test_error": record.get("last_test_error", ""),
        "last_test_models": record.get("last_test_models", 0),
    }


def _clean_key(value: Any) -> str:
    key = str(value or "").strip()
    if len(key) > MAX_API_KEY:
        raise StudioError("API Key 过长")
    return key


def _key_hint(key: str) -> str:
    if not key:
        return ""
    return key[-4:] if len(key) >= 4 else "已保存"


class AIService:
    def __init__(self, home: str | Path) -> None:
        self.home = Path(home).resolve()
        self.folder = self.home / "ai"
        self.folder.mkdir(parents=True, exist_ok=True)
        self.file = self.folder / "providers.json"

    # ------------------------------------------------------------------ storage
    def _load(self) -> list[dict[str, Any]]:
        data = read_json(self.file, [])
        return [item for item in data if isinstance(item, dict)] if isinstance(data, list) else []

    def _save(self, providers: list[dict[str, Any]]) -> None:
        atomic_write_json(self.file, providers)

    def _protect_key(self, key: str) -> dict[str, str]:
        if not key:
            return {"key_mode": "none", "key_blob": "", "key_hint": ""}
        if os.name == "nt":
            blob = _dpapi_call(True, key.encode("utf-8"))
            if blob is None:
                raise AIError("当前 Windows 用户上下文无法加密保存 API Key，未保存该模型", 500)
            return {"key_mode": "dpapi", "key_blob": base64.b64encode(blob).decode("ascii"), "key_hint": _key_hint(key)}
        return {"key_mode": "plain", "key_blob": base64.b64encode(key.encode("utf-8")).decode("ascii"), "key_hint": _key_hint(key)}

    def _unprotect_key(self, record: dict[str, Any]) -> str | None:
        mode = record.get("key_mode") or "none"
        blob = record.get("key_blob") or ""
        if mode == "none" or not blob:
            return None
        try:
            raw_blob = base64.b64decode(blob.encode("ascii"), validate=True)
        except Exception as exc:  # noqa: BLE001
            raise AIError("已保存的 API Key 数据损坏，请在设置中重新填写", 500) from exc
        if mode == "dpapi":
            plain = _dpapi_call(False, raw_blob)
            if plain is None:
                raise AIError("无法解密已保存的 API Key（可能更换了 Windows 用户），请在设置中重新填写", 500)
            return plain.decode("utf-8", errors="strict")
        if mode == "plain":
            return raw_blob.decode("utf-8", errors="replace")
        raise AIError("未知的 API Key 存储格式，请在设置中重新填写", 500)

    def _find(self, provider_id: str) -> tuple[list[dict[str, Any]], dict[str, Any]]:
        if not is_valid_id(provider_id):
            raise StudioError("无效的模型配置 ID")
        providers = self._load()
        for item in providers:
            if item.get("id") == provider_id:
                return providers, item
        raise StudioError("模型配置不存在")

    # ------------------------------------------------------------------ CRUD
    def list_providers_public(self) -> list[dict[str, Any]]:
        rows = [provider_public(p) for p in self._load()]
        rows.sort(key=lambda p: (p.get("updated_at") or "", p.get("id") or ""), reverse=True)
        return rows

    def create_provider(self, data: dict[str, Any]) -> dict[str, Any]:
        if not isinstance(data, dict):
            raise StudioError("请求格式错误")
        name = str(data.get("name") or "").strip()[:MAX_PROVIDER_NAME]
        if not name:
            raise StudioError("请填写模型显示名称")
        base_url = normalize_base_url(data.get("base_url"))
        model = str(data.get("model") or "").strip()[:MAX_MODEL_NAME]
        if not model:
            raise StudioError("请填写模型 ID（例如 gpt-4o-mini / deepseek-chat）")
        api_key = _clean_key(data.get("api_key"))
        now = now_iso()
        record: dict[str, Any] = {
            "id": new_id("llm"),
            "name": name,
            "base_url": base_url,
            "model": model,
            "created_at": now,
            "updated_at": now,
            "last_test_ok": None,
            "last_test_at": "",
            "last_test_error": "",
            "last_test_models": 0,
        }
        record.update(self._protect_key(api_key))
        providers = self._load()
        providers.append(record)
        self._save(providers)
        return provider_public(record)

    def update_provider(self, provider_id: str, data: dict[str, Any]) -> dict[str, Any]:
        if not isinstance(data, dict):
            raise StudioError("请求格式错误")
        providers, record = self._find(provider_id)
        if "name" in data:
            name = str(data.get("name") or "").strip()[:MAX_PROVIDER_NAME]
            if not name:
                raise StudioError("模型显示名称不能为空")
            record["name"] = name
        if "base_url" in data:
            record["base_url"] = normalize_base_url(data.get("base_url"))
        if "model" in data:
            model = str(data.get("model") or "").strip()[:MAX_MODEL_NAME]
            if not model:
                raise StudioError("模型 ID 不能为空")
            record["model"] = model
        if bool(data.get("clear_api_key")):
            record.update({"key_mode": "none", "key_blob": "", "key_hint": ""})
        elif "api_key" in data and _clean_key(data.get("api_key")):
            new_key = _clean_key(data.get("api_key"))
            record.update(self._protect_key(new_key))
        record["updated_at"] = now_iso()
        self._save(providers)
        return provider_public(record)

    def delete_provider(self, provider_id: str) -> None:
        providers, _record = self._find(provider_id)
        self._save([p for p in providers if p.get("id") != provider_id])

    # ------------------------------------------------------------------ HTTP
    def _request_json(self, method: str, url: str, api_key: str | None, payload: dict[str, Any] | None = None, timeout: int = DEFAULT_TIMEOUT) -> tuple[dict[str, Any], int, str]:
        data = json.dumps(payload, ensure_ascii=False).encode("utf-8") if payload is not None else None
        headers = {"Accept": "application/json", "User-Agent": "SRC-Studio/0.1.0"}
        if data is not None:
            headers["Content-Type"] = "application/json"
        if api_key:
            headers["Authorization"] = f"Bearer {api_key}"
        req = urllib.request.Request(url, data=data, headers=headers, method=method)
        context = ssl.create_default_context()
        started = time.monotonic()
        try:
            with urllib.request.urlopen(req, timeout=timeout, context=context) as resp:
                raw = resp.read(HTTP_BODY_LIMIT + 1)
                status = int(getattr(resp, "status", 200))
        except urllib.error.HTTPError as exc:
            body = ""
            try:
                body = exc.read(65536).decode("utf-8", errors="replace")
            except Exception:  # noqa: BLE001
                pass
            message = ""
            try:
                parsed = json.loads(body)
                err = parsed.get("error") if isinstance(parsed, dict) else None
                if isinstance(err, dict):
                    message = str(err.get("message") or err.get("code") or "")
                elif isinstance(err, str):
                    message = err
                if not message and isinstance(parsed, dict):
                    message = str(parsed.get("message") or "")
            except Exception:  # noqa: BLE001
                message = " ".join(body.split())[:400]
            message = _mask_key(message, api_key)
            if exc.code in (401, 403):
                prefix = "鉴权失败（检查 API Key）"
            elif exc.code == 404:
                prefix = "接口不存在（检查 Base URL 是否包含 /v1 等前缀）"
            elif exc.code == 429:
                prefix = "上游限流或额度不足"
            elif exc.code >= 500:
                prefix = "上游模型服务异常"
            else:
                prefix = "模型服务返回错误"
            raise AIError(f"{prefix}：{message or str(exc.reason)}（HTTP {exc.code}）", 502) from exc
        except urllib.error.URLError as exc:
            reason = _mask_key(str(exc.reason), api_key)
            raise AIError(f"无法连接模型服务：{reason}", 502) from exc
        except TimeoutError as exc:
            raise AIError(f"模型服务请求超时（{timeout}s）", 502) from exc
        except ssl.SSLError as exc:
            raise AIError(f"模型服务 TLS 握手失败：{_mask_key(str(exc), api_key)}", 502) from exc
        except OSError as exc:
            raise AIError(f"模型服务连接失败：{_mask_key(str(exc), api_key)}", 502) from exc
        if len(raw) > HTTP_BODY_LIMIT:
            raise AIError("模型服务响应过大（超过 4MB）", 502)
        text = raw.decode("utf-8", errors="replace")
        try:
            parsed = json.loads(text)
        except json.JSONDecodeError as exc:
            raise AIError("模型服务返回了非 JSON 响应，请确认该地址是 OpenAI 兼容接口", 502) from exc
        if not isinstance(parsed, dict):
            raise AIError("模型服务返回格式错误（期望 JSON 对象）", 502)
        return parsed, status, f"{time.monotonic() - started:.2f}"

    def _fetch_models(self, base_url: str, api_key: str | None) -> list[str]:
        url = models_url(base_url)
        parsed, status, _latency = self._request_json("GET", url, api_key, timeout=45)
        data = parsed.get("data")
        if not isinstance(data, list):
            raise AIError("模型列表响应不是 OpenAI /models 格式（缺少 data 数组）", 502)
        ids: list[str] = []
        for item in data:
            if isinstance(item, dict) and str(item.get("id") or "").strip():
                mid = str(item["id"]).strip()
                if mid not in ids:
                    ids.append(mid)
            if len(ids) >= 300:
                break
        return ids

    def list_models(self, base_url: Any = None, api_key: Any = None, provider_id: Any = None) -> list[str]:
        if provider_id:
            _providers, record = self._find(str(provider_id))
            base = normalize_base_url(base_url) if str(base_url or "").strip() else normalize_base_url(record.get("base_url"))
            key = _clean_key(api_key) or self._unprotect_key(record)
            return self._fetch_models(base, key)
        base = normalize_base_url(base_url)
        key = _clean_key(api_key) or None
        return self._fetch_models(base, key)

    def test_provider(self, provider_id: str) -> dict[str, Any]:
        providers, record = self._find(provider_id)
        key = self._unprotect_key(record)
        started = time.monotonic()
        error = ""
        models: list[str] = []
        try:
            models = self._fetch_models(normalize_base_url(record.get("base_url")), key)
        except AIError as exc:
            error = str(exc)
        record["last_test_ok"] = not error
        record["last_test_at"] = now_iso()
        record["last_test_error"] = error[:400]
        record["last_test_models"] = len(models)
        self._save(providers)
        if error:
            raise AIError(error, 502)
        return {
            "ok": True,
            "models_count": len(models),
            "sample_models": models[:8],
            "latency_ms": int((time.monotonic() - started) * 1000),
            "provider": provider_public(record),
        }

    def chat(self, provider_id: str, messages: list[dict[str, str]], temperature: float = 0.3, max_tokens: int = 1200) -> dict[str, Any]:
        _providers, record = self._find(provider_id)
        key = self._unprotect_key(record)
        payload: dict[str, Any] = {
            "model": record.get("model"),
            "messages": messages,
            "temperature": temperature,
            "max_tokens": max_tokens,
            "stream": False,
        }
        started = time.monotonic()
        parsed, _status, _latency = self._request_json("POST", chat_url(normalize_base_url(record.get("base_url"))), key, payload, timeout=180)
        choices = parsed.get("choices")
        if not isinstance(choices, list) or not choices:
            raise AIError("模型响应不是 OpenAI chat/completions 格式（缺少 choices）", 502)
        first = choices[0] if isinstance(choices[0], dict) else {}
        message = first.get("message") if isinstance(first.get("message"), dict) else {}
        content = message.get("content")
        if isinstance(content, list):
            parts = []
            for part in content:
                if isinstance(part, dict) and isinstance(part.get("text"), str):
                    parts.append(part["text"])
            content = "\n".join(parts)
        if not isinstance(content, str):
            content = ""
        content = content.strip()
        if not content:
            raise AIError("模型返回了空内容", 502)
        if len(content) > 120000:
            content = content[:120000]
        usage = parsed.get("usage") if isinstance(parsed.get("usage"), dict) else {}
        usage_clean = {
            "prompt_tokens": int(usage.get("prompt_tokens") or 0),
            "completion_tokens": int(usage.get("completion_tokens") or 0),
            "total_tokens": int(usage.get("total_tokens") or 0),
        }
        return {
            "content": content,
            "model": str(parsed.get("model") or record.get("model") or ""),
            "provider": provider_public(record),
            "usage": usage_clean,
            "latency_ms": int((time.monotonic() - started) * 1000),
        }


# ---------------------------------------------------------------------- context
def clean_messages(raw: Any) -> list[dict[str, str]]:
    if not isinstance(raw, list) or not raw:
        raise StudioError("messages 不能为空")
    cleaned: list[dict[str, str]] = []
    for item in raw[-80:]:
        if not isinstance(item, dict):
            raise StudioError("messages 条目格式错误")
        role = str(item.get("role") or "").strip()
        if role not in ("user", "assistant"):
            raise StudioError("仅支持 user / assistant 消息（system 由本机服务注入）")
        content = item.get("content")
        if not isinstance(content, str):
            raise StudioError("消息内容必须是文本")
        content = content.strip()
        if not content:
            raise StudioError("消息内容不能为空")
        cleaned.append({"role": role, "content": content[:12000]})
    if cleaned[-1]["role"] != "user":
        raise StudioError("最后一条消息必须是用户消息")
    # 控制上下文预算：从最新往回保留，约 48000 字符。
    kept: list[dict[str, str]] = []
    total = 0
    for item in reversed(cleaned):
        size = len(item["content"])
        if kept and total + size > 48000:
            break
        kept.append(item)
        total += size
    kept.reverse()
    return kept


def _clip(text: Any, limit: int) -> str:
    value = " ".join(str(text or "").split())
    return value[:limit] + ("…" if len(value) > limit else "")


def build_case_context(service: Any, case_id: str, query: str) -> str:
    """构造给模型的项目摘要（只含本地研究工作台数据，不含任何 API Key）。"""
    data = service.get_case(case_id)
    case = data.get("case") or {}
    scope = data.get("scope") or {}
    graph = data.get("graph") or {}
    mode = case.get("mode") if case.get("mode") in ("vuln", "ops") else "vuln"
    mode_label = "运维版（全面巡检、深度检查、整改闭环与修复完整性）" if mode == "ops" else "漏洞版（证据、最小证明与危害定级）"
    lines: list[str] = ["【当前项目上下文（来自本机 SRC Studio 数据）】"]
    lines.append(f"项目：{case.get('name', '')}；平台：{case.get('platform', '')}；状态：{case.get('status', '')}；功能模式：{mode_label}")
    if mode == "ops":
        lines.append("本模式回答重点：全面覆盖与检查深度并重；整改必须包含根因、实施步骤、变更影响/窗口、回滚方案、验证复测与长期加固；缺失项明确标注待补充。")
    lines.append(f"范围文件：{case.get('scope_file', '')}；时间窗：{case.get('window') or '未填'}；QPS：{case.get('qps')}；账号前置：{_clip(case.get('accounts'), 240)}")
    if scope.get("exists"):
        domains = "、".join(list(scope.get("domains") or [])[:16]) or "（无）"
        if len(scope.get("domains") or []) > 16:
            domains += " 等"
        lines.append(
            f"范围摘要：{scope.get('count', 0)} 条规则（域名 {len(scope.get('domains') or [])} / IP {len(scope.get('ips') or [])} / CIDR {len(scope.get('cidrs') or [])}，排除 {len(scope.get('exclude') or [])}）；允许域名示例：{domains}"
        )
    else:
        lines.append(f"范围文件当前不可用：{_clip(scope.get('error'), 160)}")
    if case.get("scope_note"):
        lines.append(f"授权/归属说明：{_clip(case.get('scope_note'), 500)}")
    nodes = graph.get("nodes") or []
    lines.append(f"\n研究图谱（{len(nodes)} 个节点，展示前 50 个）：")
    for n in nodes[:50]:
        summary = _clip(n.get("summary"), 140)
        lines.append(f"- [{n.get('type')}/{n.get('status')}] {_clip(n.get('title'), 140)}" + (f"：{summary}" if summary else "") + (f" <{n.get('url')}>" if n.get("url") else ""))
    trail = data.get("trail") or []
    lines.append(f"\n最近轨迹（共 {len(trail)} 条，展示最近 18 条）：")
    for t in trail[-18:]:
        lines.append(f"- {t.get('ts', '')} [{t.get('kind', '')}] {_clip(t.get('title'), 160)}" + (f"：{_clip(t.get('detail'), 200)}" if t.get("detail") else ""))
    vulns = data.get("vulns") or []
    lines.append(f"\n漏洞包（{len(vulns)} 个，展示前 10 个）：")
    for v in vulns[:10]:
        lines.append(f"- {_clip(v.get('title'), 160)}；等级：{v.get('severity') or '未定级'}；状态：{v.get('status')}；附件 {v.get('attachment_count', 0)} / 原图 {v.get('image_count', 0)}；9问全过：{'是' if v.get('qa_passed') else '否'}")
    if mode == "ops":
        try:
            ops_summary = service.ops.summary(case_id)
            ops_issues = service.ops._load_issues(case_id)
            lines.append("\n【运维版上下文（巡检、资产覆盖与整改闭环）】")
            lines.append(
                f"资产：{ops_summary.get('assets_total', 0)} 个；有负责人 {ops_summary.get('assets_owned', 0)}；已分级 {ops_summary.get('assets_classified', 0)}；"
                f"备份已启用 {ops_summary.get('assets_backup', 0)}；监控已启用 {ops_summary.get('assets_monitoring', 0)}"
            )
            lines.append(
                f"基线巡检：覆盖 {ops_summary.get('coverage_pct', 0)}%（已检查 {ops_summary.get('checks_done', 0)}/{ops_summary.get('checks_total', 0)}，"
                f"异常 {ops_summary.get('checks_issue', 0)}，不适用 {ops_summary.get('checks_na', 0)}）"
            )
            lines.append(
                f"整改项：总数 {ops_summary.get('issues_total', 0)}，未关闭 {ops_summary.get('open_issues', 0)}，P0/P1 未关闭 {ops_summary.get('high_open', 0)}，"
                f"逾期 {ops_summary.get('overdue', 0)}，未关闭项平均闭环完整度 {ops_summary.get('avg_completeness', 0)}%"
            )
            weak_domains = [d for d in (ops_summary.get("domains") or []) if d.get("coverage_pct", 0) < 100 or d.get("issue", 0) > 0]
            if weak_domains:
                lines.append("巡检薄弱领域：" + "；".join(f"{d.get('name')} {d.get('coverage_pct')}%（异常 {d.get('issue', 0)}）" for d in weak_domains[:12]))
            open_rows = [i for i in ops_issues if i.get("status") not in ("已完成", "已接受风险")][:12]
            if open_rows:
                lines.append("未关闭整改项（优先级/状态/闭环/标题）：")
                for i in open_rows:
                    lines.append(f"- {i.get('priority')} / {i.get('status')} / {service.ops._gates_done(i)}/8 / {_clip(i.get('title'), 120)}；负责人：{i.get('owner') or '未填'}；到期：{i.get('due_date') or '未填'}")
            ops_cards = service.ops.search_knowledge(_clip(query, 120), limit=3)
            if ops_cards:
                lines.append("相关运维知识卡（供修复完整性参考）：")
                for card in ops_cards:
                    rem = card.get("remediation") or {}
                    lines.append(
                        f"- {_clip(card.get('name'), 60)}：{_clip(card.get('summary'), 160)}；深查：{_clip('；'.join(card.get('deep_checks') or [])[:3], 220)}；"
                        f"步骤：{_clip('；'.join(rem.get('steps') or [])[:4], 240)}；验证：{_clip('；'.join(rem.get('validation') or [])[:2], 160)}；回滚：{_clip('；'.join(rem.get('rollback') or [])[:2], 140)}"
                    )
        except Exception:  # noqa: BLE001
            pass
    try:
        knowledge = service.search_knowledge(_clip(query, 120), limit=4 if mode != "ops" else 2)
    except Exception:  # noqa: BLE001
        knowledge = {}
    techs = knowledge.get("techniques") or []
    bots = knowledge.get("bottlenecks") or []
    if techs or bots:
        lines.append("\n与当前问题相关的本地手法/瓶颈（供参考，非执行授权）：")
    for t in techs[:3]:
        lines.append(f"- 手法：{_clip(t.get('name'), 80)}；位置：{_clip('；'.join(t.get('where') or [])[:400], 240)}；最小证明：{_clip('；'.join(t.get('minimal_proof') or [])[:400], 240)}；停止：{_clip('；'.join(t.get('stop') or [])[:300], 180)}")
    for b in bots[:2]:
        lines.append(f"- 瓶颈：{_clip(b.get('title'), 80)}；搜索：{_clip('；'.join(b.get('search') or [])[:300], 200)}；下一步：{_clip('；'.join(b.get('next') or [])[:300], 200)}")
    text = "\n".join(lines)
    return text[:14000]


def chat_messages_with_context(service: Any, case_id: str | None, messages: list[dict[str, str]], use_context: bool = True) -> list[dict[str, str]]:
    system: list[dict[str, str]] = [{"role": "system", "content": AI_SYSTEM_PROMPT}]
    if case_id and use_context:
        system.append({"role": "system", "content": build_case_context(service, case_id, messages[-1]["content"])})
    return system + messages


def key_fingerprint(provider: dict[str, Any]) -> str:
    """仅用于调试/诊断：不返回任何密钥材料。"""
    return sha256_bytes(
        json.dumps(
            {k: provider.get(k) for k in ("id", "name", "base_url", "model", "key_hint", "updated_at")},
            ensure_ascii=False,
            sort_keys=True,
        ).encode("utf-8")
    )[:12]
