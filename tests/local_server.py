"""本地靶场：模拟常见泄露与配置问题，用于端到端自测。

用法：
    python tests/local_server.py        # 启动后浏览器访问提示的地址
"""
from __future__ import annotations

import json
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from typing import Callable

Handler = Callable[..., None]
ROUTES: dict[str, Handler] = {}

HOME = """<!DOCTYPE html>
<html><head><meta charset="utf-8"><title>本地靶场首页</title>
<script src="/js/app.js"></script></head>
<body><h1>AutoSRC 本地靶场</h1>
<a href="/uploads/">文件下载</a> <a href="/admin/">管理后台</a> <a href="/login">登录</a>
<a href="/api/health">健康检查</a></body></html>"""

SOFT_404 = """<!DOCTYPE html><html><head><title>页面不存在</title></head>
<body><h1>抱歉，页面不存在</h1><p>请求路径：{path}</p><p>请返回首页重新访问。</p></body></html>"""


def _send(handler: BaseHTTPRequestHandler, status: int, body, ctype: str, extra: dict | None = None) -> None:
    if isinstance(body, str):
        body = body.encode("utf-8")
    handler.send_response(status)
    handler.send_header("Content-Type", ctype)
    handler.send_header("Content-Length", str(len(body)))
    for key, value in (extra or {}).items():
        handler.send_header(key, value)
    handler.end_headers()
    if handler.command != "HEAD":
        handler.wfile.write(body)


def _text(body: str, status: int = 200, ctype: str = "text/html; charset=utf-8") -> Handler:
    def handler(server: BaseHTTPRequestHandler, cors: dict) -> None:
        _send(server, status, body, ctype, cors)

    return handler


def _json(data: dict, status: int = 200) -> Handler:
    def handler(server: BaseHTTPRequestHandler, cors: dict) -> None:
        _send(server, status, json.dumps(data, ensure_ascii=False), "application/json", cors)

    return handler


def build_routes() -> None:
    ROUTES.clear()
    ROUTES["/"] = _text(HOME)
    ROUTES["/index.html"] = _text(HOME)
    ROUTES["/uploads/"] = _text(
        "<html><head><title>Index of /uploads</title></head><body><h1>Index of /uploads</h1>"
        '<a href="app.log">app.log</a> <a href="2024-01.zip">2024-01.zip</a></body></html>'
    )
    ROUTES["/admin/"] = _text("<html><head><title>登录</title></head><body>请先登录</body></html>", 401)
    ROUTES["/login"] = _text("<html><head><title>登录</title></head><body><form></form></body></html>")
    ROUTES["/.git/HEAD"] = _text("ref: refs/heads/main\n", ctype="text/plain")
    ROUTES["/.git/config"] = _text("[core]\n\trepositoryformatversion = 0\n\tbare = false\n", ctype="text/plain")
    ROUTES["/.env"] = _text("DB_HOST=127.0.0.1\nDB_USER=root\nDB_PASSWORD=SuperSecret123\n", ctype="text/plain")
    ROUTES["/.DS_Store"] = _text("Bud1\x00\x00\x00\x08\x00\x00\x10\x00\x00\x00\x00\x00", ctype="application/octet-stream")
    ROUTES["/.htaccess"] = _text("RewriteEngine On\nRewriteRule ^index\\.php$ - [L]\n", ctype="text/plain")
    ROUTES["/phpinfo.php"] = _text("<html><body>PHP Version 8.1.2</body></html>")
    ROUTES["/server-status"] = _text("<html><body>Apache Server Status for 127.0.0.1</body></html>")
    ROUTES["/package.json"] = _json({"name": "demo-app", "version": "1.0.0", "dependencies": {"vue": "^3.0.0"}})
    ROUTES["/Dockerfile"] = _text("FROM nginx:alpine\nCOPY . /usr/share/nginx/html\n", ctype="text/plain")
    ROUTES["/id_rsa"] = _text("-----BEGIN RSA PRIVATE KEY-----\nMIIEow...\n-----END RSA PRIVATE KEY-----", ctype="text/plain")
    ROUTES["/WEB-INF/web.xml"] = _text('<?xml version="1.0"?><web-app><servlet></servlet></web-app>', ctype="application/xml")
    ROUTES["/backup.zip"] = _text("PK\x03\x04" + "A" * 400, ctype="application/zip")
    ROUTES["/db.sql"] = _text("CREATE TABLE users (id int);\nINSERT INTO users VALUES (1);\n" * 20, ctype="text/plain")
    ROUTES["/robots.txt"] = _text("User-agent: *\nDisallow: /admin/\nDisallow: /backup/\n", ctype="text/plain")
    ROUTES["/sitemap.xml"] = _text(
        '<?xml version="1.0"?><urlset><url><loc>/about</loc></url></urlset>', ctype="application/xml"
    )
    ROUTES["/about"] = _text("<html><head><title>关于我们</title></head><body>about</body></html>")
    ROUTES["/api/health"] = _json({"status": "ok"})
    ROUTES["/api/internal/users"] = _json({"code": 401, "msg": "unauthorized"}, 401)
    ROUTES["/js/app.js"] = _text(
        "var api='/api/internal/users';\n"
        "var cdn='http://10.1.2.3:8080/admin';\n"
        "var password = 'p@ssw0rd123';\n"
        "var ak = 'AKIAIOSFODNN7EXAMPLE';\n"
        "var token = 'eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.dozjgNryP4J3jVmNHl0w5N_XgL0n3I9PlFUP0THsR8U';\n",
        ctype="application/javascript",
    )
    ROUTES["/swagger-ui.html"] = _text(
        "<html><head><title>Swagger UI</title></head><body><div id='swagger-ui'></div></body></html>"
    )
    ROUTES["/v2/api-docs"] = _json({"swagger": "2.0", "paths": {"/api/user": {"get": {}}, "/api/order": {"post": {}}}})
    ROUTES["/actuator"] = _json({"_links": {"self": {"href": "/actuator"}, "env": {"href": "/actuator/env"}}})
    ROUTES["/actuator/env"] = _json({"propertySources": [{"name": "systemProperties", "properties": {"db.url": {"value": "jdbc:mysql://10.0.0.5:3306/app"}}}]})
    ROUTES["/actuator/health"] = _json({"status": "UP"})
    ROUTES["/actuator/heapdump"] = _text("JAVA PROFILE 1.0.2" + "B" * 300, ctype="application/octet-stream")
    ROUTES["/big.bin"] = _text("A" * 3_000_000, ctype="application/octet-stream")
    # 重定向靶点：用于验证"逐跳范围校验"
    ROUTES["/redirect-in"] = lambda s, cors: _send(s, 302, "", "text/html", {**cors, "Location": "/about"})
    ROUTES["/redirect-out"] = lambda s, cors: _send(
        s, 302, "", "text/html", {**cors, "Location": "http://not-authorized.example/"}
    )
    # WAF 人机挑战页：200 + 把 Origin 原样回显，用于验证检测模块不会把它当业务响应
    ROUTES["/waf.html"] = lambda s, cors: _send(
        s,
        200,
        "<html><script>var x='alicfw';</script></html>",
        "text/html",
        {**cors, "Access-Control-Allow-Origin": cors.get("Access-Control-Allow-Origin", "https://evil.autosrc.test"),
         "Access-Control-Allow-Credentials": "true"},
    )


def make_handler() -> type[BaseHTTPRequestHandler]:
    if not ROUTES:
        build_routes()

    class Handler(BaseHTTPRequestHandler):
        server_version = "AutoSRC-Lab/1.0"
        sys_version = ""

        def log_message(self, *args) -> None:  # noqa: D102 - 静默
            pass

        def do_HEAD(self) -> None:  # noqa: N802
            self.do_GET()

        def do_GET(self) -> None:  # noqa: N802
            path = self.path.split("?")[0] or "/"
            origin = self.headers.get("Origin")
            cors: dict[str, str] = {}
            if origin:
                cors = {"Access-Control-Allow-Origin": origin, "Access-Control-Allow-Credentials": "true"}
            route = ROUTES.get(path)
            if route is not None:
                route(self, cors)
                return
            _send(self, 200, SOFT_404.format(path=path), "text/html; charset=utf-8", cors)

        def do_OPTIONS(self) -> None:  # noqa: N802
            origin = self.headers.get("Origin") or ""
            self.send_response(204)
            if origin:
                self.send_header("Access-Control-Allow-Origin", origin)
                self.send_header("Access-Control-Allow-Credentials", "true")
            self.send_header("Content-Length", "0")
            self.end_headers()

    return Handler


def start(port: int = 0) -> tuple[ThreadingHTTPServer, int]:
    httpd = ThreadingHTTPServer(("127.0.0.1", port), make_handler())
    httpd.daemon_threads = True
    threading.Thread(target=httpd.serve_forever, daemon=True).start()
    return httpd, httpd.server_address[1]


if __name__ == "__main__":
    httpd, actual_port = start(18080)
    print(f"本地靶场已启动：http://127.0.0.1:{actual_port}/")
    try:
        threading.Event().wait()
    except KeyboardInterrupt:
        httpd.shutdown()