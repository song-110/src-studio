"""本地 HTTP 服务：127.0.0.1 + 随机 token + CSP，无外部依赖。"""
from __future__ import annotations

import base64
import json
import os
import secrets
import sys
import threading
import traceback
import webbrowser
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any
from urllib.parse import parse_qs, quote, unquote, urlsplit

from . import __version__
from .ai import AIError
from .paths import web_root
from .service import MAX_JSON, StudioService
from .storage import StudioError, atomic_write_json, now_iso, read_json


class ApiError(Exception):
    def __init__(self, status: int, message: str) -> None:
        super().__init__(message)
        self.status = status
        self.message = message


STATIC_TYPES = {
    "index.html": "text/html; charset=utf-8",
    "app.js": "application/javascript; charset=utf-8",
    "styles.css": "text/css; charset=utf-8",
    "favicon.png": "image/png",
    "logo.png": "image/png",
}
CSP = (
    "default-src 'self'; img-src 'self' blob: data:; style-src 'self' 'unsafe-inline'; "
    "script-src 'self'; connect-src 'self'; frame-ancestors 'none'; base-uri 'none'; form-action 'self'"
)


class StudioHTTPServer(ThreadingHTTPServer):
    daemon_threads = True
    allow_reuse_address = True

    def __init__(self, address: tuple[str, int], handler: type[BaseHTTPRequestHandler], service: StudioService, token: str, static_dir: Path) -> None:
        self.service = service
        self.token = token
        self.static_dir = static_dir
        super().__init__(address, handler)


class StudioHandler(BaseHTTPRequestHandler):
    server_version = f"SRCStudio/{__version__}"
    server: StudioHTTPServer  # type: ignore[assignment]

    # ------------------------------------------------------------------ plumbing
    def log_message(self, format: str, *args: Any) -> None:  # noqa: A002
        return

    def _port(self) -> int:
        return int(self.server.server_address[1])

    def _origin_ok(self) -> bool:
        host = (self.headers.get("Host") or "").lower()
        allowed_hosts = {f"127.0.0.1:{self._port()}", f"localhost:{self._port()}"}
        if host not in allowed_hosts:
            return False
        origin = (self.headers.get("Origin") or "").strip().rstrip("/").lower()
        if origin and origin not in {f"http://127.0.0.1:{self._port()}", f"http://localhost:{self._port()}"}:
            return False
        return True

    def _api_authorized(self) -> bool:
        supplied = self.headers.get("X-Studio-Token") or ""
        return bool(supplied) and secrets.compare_digest(supplied, self.server.token)

    def _security_headers(self) -> None:
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("Referrer-Policy", "no-referrer")
        self.send_header("X-Frame-Options", "DENY")
        self.send_header("Content-Security-Policy", CSP)
        self.send_header("Cache-Control", "no-store")

    def _send_bytes(self, status: int, body: bytes, content_type: str, extra: dict[str, str] | None = None) -> None:
        self.send_response(status)
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(len(body)))
        self._security_headers()
        for key, value in (extra or {}).items():
            self.send_header(key, value)
        self.end_headers()
        if self.command != "HEAD":
            try:
                self.wfile.write(body)
            except (BrokenPipeError, ConnectionResetError):
                pass

    def _send_json(self, status: int, payload: Any) -> None:
        body = json.dumps(payload, ensure_ascii=False).encode("utf-8")
        self._send_bytes(status, body, "application/json; charset=utf-8")

    def _read_json(self) -> dict[str, Any]:
        raw_len = self.headers.get("Content-Length")
        try:
            length = int(raw_len or "0")
        except ValueError:
            raise ApiError(400, "无效的 Content-Length")
        if length < 0:
            raise ApiError(400, "无效的 Content-Length")
        if length > MAX_JSON:
            raise ApiError(413, "请求体过大")
        if length == 0:
            return {}
        raw = self.rfile.read(length)
        try:
            data = json.loads(raw.decode("utf-8"))
        except (UnicodeDecodeError, json.JSONDecodeError) as exc:
            raise ApiError(400, "JSON 格式错误") from exc
        if not isinstance(data, dict):
            raise ApiError(400, "请求体必须是 JSON 对象")
        return data

    @staticmethod
    def _b64(value: Any, label: str = "文件") -> bytes:
        if not isinstance(value, str) or not value:
            raise StudioError(f"{label}内容为空")
        try:
            return base64.b64decode(value, validate=True)
        except Exception as exc:  # noqa: BLE001
            raise StudioError(f"{label} base64 解码失败") from exc

    # ------------------------------------------------------------------ HTTP verbs
    def do_GET(self) -> None:  # noqa: N802
        self._dispatch("GET")

    def do_POST(self) -> None:  # noqa: N802
        self._dispatch("POST")

    def do_PATCH(self) -> None:  # noqa: N802
        self._dispatch("PATCH")

    def do_PUT(self) -> None:  # noqa: N802
        self._dispatch("PUT")

    def do_DELETE(self) -> None:  # noqa: N802
        self._dispatch("DELETE")

    def _dispatch(self, method: str) -> None:
        split = urlsplit(self.path)
        path = split.path
        try:
            if not self._origin_ok():
                raise ApiError(403, "Host/Origin 校验失败")
            if path.startswith("/api/") or path == "/api":
                if not self._api_authorized():
                    raise ApiError(401, "缺少或无效的 X-Studio-Token")
                self._handle_api(method, path, parse_qs(split.query))
            else:
                if method == "GET":
                    self._serve_static(path)
                else:
                    raise ApiError(404, "未找到")
        except ApiError as exc:
            self._send_json(exc.status, {"error": exc.message})
        except AIError as exc:
            self._send_json(exc.status, {"error": str(exc)})
        except StudioError as exc:
            self._send_json(400, {"error": str(exc)})
        except (BrokenPipeError, ConnectionResetError):
            return
        except Exception as exc:  # noqa: BLE001
            traceback.print_exc(file=sys.stderr)
            self._send_json(500, {"error": f"服务内部错误：{type(exc).__name__}: {exc}"})

    # ------------------------------------------------------------------ static
    def _serve_static(self, path: str) -> None:
        decoded = unquote(path)
        if decoded in ("/", "/index.html"):
            name = "index.html"
        elif decoded.startswith("/"):
            name = decoded[1:]
        else:
            name = ""
        if name not in STATIC_TYPES:
            raise ApiError(404, "未找到")
        target = (self.server.static_dir / name).resolve()
        try:
            target.relative_to(self.server.static_dir.resolve())
        except ValueError as exc:
            raise ApiError(404, "未找到") from exc
        if not target.is_file():
            raise ApiError(404, "未找到")
        self._send_bytes(200, target.read_bytes(), STATIC_TYPES[name])

    # ------------------------------------------------------------------ API router
    def _handle_api(self, method: str, path: str, query: dict[str, list[str]]) -> None:
        svc = self.server.service
        parts = [unquote(p) for p in path.strip("/").split("/") if p]
        # parts[0] == "api"
        if len(parts) < 2 or parts[0] != "api":
            raise ApiError(404, "未知接口")
        resource = parts[1]

        if method == "GET" and resource == "bootstrap" and len(parts) == 2:
            self._send_json(200, svc.bootstrap())
            return
        if method == "GET" and resource == "knowledge" and len(parts) == 2:
            self._send_json(200, svc.knowledge())
            return
        if method == "GET" and resource == "workflows" and len(parts) == 3:
            self._send_json(200, svc.read_workflow(parts[2]))
            return
        if method == "GET" and resource == "ops" and len(parts) == 3 and parts[2] == "knowledge":
            self._send_json(200, svc.ops.knowledge())
            return

        if resource == "ai":
            tail = parts[2:]
            if not tail:
                raise ApiError(404, "未知接口")
            if tail[0] == "providers":
                if len(tail) == 1:
                    if method == "GET":
                        self._send_json(200, {"providers": svc.ai.list_providers_public()})
                        return
                    if method == "POST":
                        created = svc.ai.create_provider(self._read_json())
                        self._send_json(200, {"provider": created, "providers": svc.ai.list_providers_public()})
                        return
                elif len(tail) == 2:
                    provider_id = tail[1]
                    if method == "PATCH":
                        updated = svc.ai.update_provider(provider_id, self._read_json())
                        self._send_json(200, {"provider": updated, "providers": svc.ai.list_providers_public()})
                        return
                    if method == "DELETE":
                        svc.ai.delete_provider(provider_id)
                        self._send_json(200, {"ok": True, "providers": svc.ai.list_providers_public()})
                        return
                elif len(tail) == 3 and tail[2] == "test" and method == "POST":
                    self._send_json(200, svc.ai.test_provider(tail[1]))
                    return
            if tail[0] == "models" and len(tail) == 1 and method == "POST":
                body = self._read_json()
                models = svc.ai.list_models(base_url=body.get("base_url"), api_key=body.get("api_key"), provider_id=body.get("provider_id"))
                self._send_json(200, {"models": models})
                return
            if tail[0] == "chat" and len(tail) == 1 and method == "POST":
                self._send_json(200, svc.ai_chat(self._read_json()))
                return
            raise ApiError(404, "未知接口或方法不允许")

        if resource == "cases":
            if len(parts) == 2:
                if method == "POST":
                    self._send_json(200, svc.create_case(self._read_json()))
                    return
                if method == "GET":
                    self._send_json(200, {"cases": svc.list_cases()})
                    return
                raise ApiError(405, "方法不允许")
            case_id = parts[2]
            if len(parts) == 3:
                if method == "GET":
                    self._send_json(200, svc.get_case(case_id))
                    return
                if method == "PATCH":
                    self._send_json(200, svc.update_case(case_id, self._read_json()))
                    return
                raise ApiError(405, "方法不允许")
            sub = parts[3]
            rest = parts[4:]
            if sub == "nodes":
                if method == "POST" and not rest:
                    self._send_json(200, svc.add_node(case_id, self._read_json()))
                    return
                if len(rest) == 1 and method == "PATCH":
                    self._send_json(200, svc.update_node(case_id, rest[0], self._read_json()))
                    return
                if len(rest) == 1 and method == "DELETE":
                    self._send_json(200, svc.delete_node(case_id, rest[0]))
                    return
            if sub == "edges":
                if method == "POST" and not rest:
                    self._send_json(200, svc.add_edge(case_id, self._read_json()))
                    return
                if len(rest) == 1 and method == "DELETE":
                    self._send_json(200, svc.delete_edge(case_id, rest[0]))
                    return
            if sub == "trail" and method == "POST" and not rest:
                self._send_json(200, svc.add_trail(case_id, self._read_json()))
                return
            if sub == "assets" and method == "POST" and not rest:
                self._send_json(200, svc.add_asset(case_id, self._read_json()))
                return
            if sub == "assets" and len(rest) == 1 and method == "PATCH":
                self._send_json(200, svc.update_asset(case_id, rest[0], self._read_json()))
                return
            if sub == "ops":
                if not rest and method == "GET":
                    self._send_json(200, svc.ops.bundle(case_id))
                    return
                if len(rest) == 2 and rest[0] == "checks" and method == "PATCH":
                    check = svc.ops.update_check(case_id, rest[1], self._read_json())
                    self._send_json(200, {"check": check, "summary": svc.ops.summary(case_id)})
                    return
                if rest and rest[0] == "issues":
                    if len(rest) == 1 and method == "POST":
                        issue = svc.ops.create_issue(case_id, self._read_json())
                        self._send_json(200, {"issue": issue})
                        return
                    if len(rest) == 2 and method == "PATCH":
                        issue = svc.ops.update_issue(case_id, rest[1], self._read_json())
                        self._send_json(200, {"issue": issue})
                        return
                    if len(rest) == 2 and method == "DELETE":
                        svc.ops.delete_issue(case_id, rest[1])
                        self._send_json(200, {"ok": True})
                        return
                    if len(rest) == 3 and rest[2] == "report" and method == "GET":
                        data, filename = svc.ops.get_issue_report(case_id, rest[1])
                        disposition = f"attachment; filename=\"remediation.md\"; filename*=UTF-8''{quote(filename)}"
                        self._send_bytes(200, data, "text/markdown; charset=utf-8", {"Content-Disposition": disposition})
                        return
                raise ApiError(404, "未知运维接口或方法不允许")
            if sub == "scope-check" and method == "POST" and not rest:
                body = self._read_json()
                self._send_json(200, svc.scope_check(case_id, str(body.get("value") or "")))
                return
            if sub == "scan" and method == "POST" and not rest:
                self._send_json(200, svc.start_scan(case_id, self._read_json()))
                return
            if sub == "jobs" and len(rest) == 1 and method == "GET":
                self._send_json(200, svc.get_job(case_id, rest[0]))
                return
            if sub == "jobs" and len(rest) == 2 and rest[1] == "cancel" and method == "POST":
                self._send_json(200, svc.cancel_job(case_id, rest[0]))
                return
            if sub == "ai" and not rest:
                if method == "GET":
                    self._send_json(200, svc.get_ai_chat(case_id))
                    return
                if method == "PUT":
                    self._send_json(200, svc.save_ai_chat(case_id, self._read_json()))
                    return
            if sub == "runs" and len(rest) == 1 and rest[0] == "import" and method == "POST":
                body = self._read_json()
                self._send_json(200, svc.ingest_run(case_id, str(body.get("run_dir") or "")))
                return
            if sub == "runs" and len(rest) == 2 and rest[1] == "file" and method == "GET":
                run_id = rest[0]
                rel = (query.get("path") or [""])[0]
                data, ctype = svc.get_run_file(case_id, run_id, rel)
                self._send_bytes(200, data, ctype)
                return
            if sub == "vulns":
                if method == "POST" and not rest:
                    self._send_json(200, svc.create_vulnerability(case_id, self._read_json()))
                    return
                if rest:
                    vid = rest[0]
                    if len(rest) == 1 and method == "GET":
                        self._send_json(200, svc.get_vulnerability(case_id, vid))
                        return
                    if len(rest) == 1 and method == "PATCH":
                        self._send_json(200, svc.update_vulnerability(case_id, vid, self._read_json()))
                        return
                    action = rest[1] if len(rest) > 1 else ""
                    if action == "render" and len(rest) == 2 and method == "POST":
                        body = self._read_json()
                        self._send_json(200, svc.render_vulnerability(case_id, vid, body.get("template") or None))
                        return
                    if action == "report" and len(rest) == 2 and method == "PUT":
                        body = self._read_json()
                        self._send_json(200, svc.save_report(case_id, vid, str(body.get("content") or "")))
                        return
                    if action == "attachments" and len(rest) == 2 and method == "POST":
                        body = self._read_json()
                        data = self._b64(body.get("content_b64"), "txt 附件")
                        self._send_json(200, svc.add_text_attachment(case_id, vid, str(body.get("filename") or "evidence.txt"), data))
                        return
                    if action == "screenshots" and len(rest) == 2 and method == "POST":
                        body = self._read_json()
                        data = self._b64(body.get("content_b64"), "截图")
                        self._send_json(200, svc.add_screenshot(
                            case_id, vid,
                            str(body.get("filename") or "screenshot.png"),
                            data,
                            source_url=str(body.get("source_url") or ""),
                            captured_at=str(body.get("captured_at") or ""),
                            note=str(body.get("note") or ""),
                        ))
                        return
                    if action == "verify" and len(rest) == 2 and method == "POST":
                        self._send_json(200, svc.verify_vulnerability(case_id, vid))
                        return
                    if action == "export" and len(rest) == 2 and method == "POST":
                        data, filename = svc.export_vulnerability(case_id, vid)
                        ascii_name = "vuln-report.zip"
                        disposition = f"attachment; filename=\"{ascii_name}\"; filename*=UTF-8''{quote(filename)}"
                        self._send_bytes(200, data, "application/zip", {"Content-Disposition": disposition})
                        return
                    if action == "file" and len(rest) == 2 and method == "GET":
                        kind = (query.get("kind") or [""])[0]
                        name = (query.get("name") or [""])[0]
                        data, ctype, _ = svc.get_evidence_file(case_id, vid, kind, name)
                        self._send_bytes(200, data, ctype)
                        return
        raise ApiError(404, "未知接口或方法不允许")


# ---------------------------------------------------------------------- server setup
def create_server(
    home: str | Path | None = None,
    project: str | Path | None = None,
    port: int = 0,
    token: str | None = None,
    service: StudioService | None = None,
) -> tuple[StudioHTTPServer, str, str]:
    svc = service or StudioService(home=home, project=project)
    token = token or secrets.token_urlsafe(24)
    static_dir = web_root()
    if not (static_dir / "index.html").exists():
        raise StudioError(f"前端资源缺失：{static_dir / 'index.html'}")
    httpd = StudioHTTPServer(("127.0.0.1", int(port)), StudioHandler, svc, token, static_dir)
    actual_port = int(httpd.server_address[1])
    url = f"http://127.0.0.1:{actual_port}/?token={token}"
    atomic_write_json(svc.home / "runtime.json", {
        "port": actual_port,
        "url": url,
        "pid": os.getpid(),
        "started_at": now_iso(),
        "version": __version__,
        "project_root": str(svc.project_root),
    })
    return httpd, token, url


def serve(home: str | Path | None = None, project: str | Path | None = None, port: int = 0, open_browser: bool = True) -> int:
    httpd, token, url = create_server(home=home, project=project, port=port)
    print("=" * 62)
    print(f"  SRC Studio v{__version__} · 猎迹工作台")
    print(f"  Local:  {url}")
    print(f"  Data:   {httpd.service.home}")
    print("  仅监听 127.0.0.1；地址中的 token 仅用于本次会话，请勿外传。")
    print("  按 Ctrl+C 停止服务（数据保留在本机）。")
    print("=" * 62)
    sys.stdout.flush()
    if open_browser:
        threading.Timer(0.45, lambda: webbrowser.open(url)).start()
    try:
        httpd.serve_forever(poll_interval=0.25)
    except KeyboardInterrupt:
        print("\n正在停止 SRC Studio …")
    finally:
        try:
            httpd.server_close()
        except Exception:  # noqa: BLE001
            pass
        try:
            rt = read_json(httpd.service.home / "runtime.json", None)
            if isinstance(rt, dict) and int(rt.get("port", -1)) == int(httpd.server_address[1]):
                (httpd.service.home / "runtime.json").unlink(missing_ok=True)
        except Exception:  # noqa: BLE001
            pass
    return 0
