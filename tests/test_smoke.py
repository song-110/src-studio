"""端到端自测：起本地靶场 -> 跑完整流水线 -> 校验检出与报告。

运行：
    python -m unittest discover -s tests -t . -v
"""
from __future__ import annotations

import json
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))
sys.path.insert(0, str(Path(__file__).resolve().parent))

import local_server  # noqa: E402
from autosrc.config import load_settings  # noqa: E402
from autosrc.pipeline import STAGES, Pipeline  # noqa: E402
from autosrc.scope import Scope, ScopeError  # noqa: E402


class TestScope(unittest.TestCase):
    def test_subdomain_and_exclude(self) -> None:
        scope = Scope(["example.com"], include_subdomains=True, exclude=["pay.example.com"])
        self.assertTrue(scope.allows("https://a.example.com/login"))
        self.assertTrue(scope.allows("example.com"))
        self.assertFalse(scope.allows("example.com.evil.net"))
        self.assertFalse(scope.allows("evil.net"))
        self.assertFalse(scope.allows("https://pay.example.com/"))

    def test_private_network_guard(self) -> None:
        self.assertFalse(Scope(["127.0.0.1"]).allows("http://127.0.0.1:8080/"))
        self.assertTrue(Scope(["127.0.0.1"], allow_private=True).allows("http://127.0.0.1:8080/"))

    def test_empty_scope_denies_all(self) -> None:
        self.assertFalse(Scope([]).allows("example.com"))

    def test_wildcard_entry_matches_subdomains_only(self) -> None:
        """`*.foo.com` 只认子域：裸域、相似域、跨域后缀都不放行。"""
        scope = Scope(["*.example.com"], include_subdomains=False)
        self.assertTrue(scope.allows("https://a.example.com/login"))
        self.assertTrue(scope.allows("a.b.example.com"))
        self.assertFalse(scope.allows("example.com"))
        self.assertFalse(scope.allows("notexample.com"))
        self.assertFalse(scope.allows("example.com.evil.net"))

    def test_bare_entry_is_apex_only_when_subdomains_disabled(self) -> None:
        scope = Scope(["example.com"], include_subdomains=False)
        self.assertTrue(scope.allows("example.com"))
        self.assertFalse(scope.allows("a.example.com"))

    def test_mixed_wildcard_and_apex_scope(self) -> None:
        """同时表达"某域含子域、另一域只测裸域"，且排除项覆盖子树。"""
        scope = Scope(
            ["corp.example", "*.app.example"],
            include_subdomains=False,
            exclude=["*.admin.app.example"],
        )
        self.assertTrue(scope.allows("corp.example"))
        self.assertFalse(scope.allows("sub.corp.example"))
        self.assertTrue(scope.allows("sub.app.example"))
        self.assertFalse(scope.allows("app.example"))
        self.assertFalse(scope.allows("x.admin.app.example"))

    def test_collection_root_allowed_for_wildcard_scope(self) -> None:
        """厂商只给 `*.foo.com` 时，裸域可作为收集根，但本身不授权。"""
        scope = Scope(["*.example.com"], include_subdomains=False)
        self.assertFalse(scope.allows("example.com"))
        self.assertTrue(scope.covers("example.com"))
        self.assertTrue(scope.allows_target("example.com"))
        self.assertFalse(scope.allows_target("https://example.com/"))
        self.assertFalse(scope.covers("evil.net"))
        self.assertFalse(scope.covers("com"))
        self.assertFalse(scope.covers("notexample.com"))
        # 更深层通配：上层域也可作为收集根
        self.assertTrue(Scope(["*.a.example.com"], include_subdomains=False).covers("example.com"))
        with self.assertRaises(ScopeError):
            scope.check_target("https://evil.net/")


class TestPipeline(unittest.TestCase):
    def setUp(self) -> None:
        self.httpd, self.port = local_server.start()
        self.addCleanup(self._stop_server)
        self.target = f"http://127.0.0.1:{self.port}/"

    def _stop_server(self) -> None:
        self.httpd.shutdown()
        self.httpd.server_close()

    def _settings(self) -> dict:
        settings = load_settings()
        settings["http"].update({"timeout": 3, "retries": 0, "threads": 8, "rate_limit_per_sec": 300})
        settings["probe"].update({"ports": [self.port], "tls_info": False})
        settings["crawl"].update({"max_depth": 2, "max_urls": 100})
        settings["dirmap"].update({"wordlist": str(ROOT / "data" / "wordlists" / "dirs.txt")})
        settings["checks"]["enabled"] = ["exposure", "spring", "swagger", "cors", "jsleak", "takeover"]
        return settings

    def test_full_scan(self) -> None:
        scope = Scope(["127.0.0.1"], allow_private=True)
        with tempfile.TemporaryDirectory() as tmp:
            run_dir = Path(tmp) / "run"
            pipeline = Pipeline(
                settings=self._settings(),
                scope=scope,
                targets=[self.target],
                run_dir=run_dir,
                stages=STAGES,
            )
            meta = pipeline.run()

            self.assertGreaterEqual(meta["live_count"], 1)
            findings = meta["findings"]
            ids = {item["check_id"] for item in findings}
            for expected in ("exposure", "spring", "swagger", "cors", "jsleak", "listing"):
                self.assertIn(expected, ids, f"缺少 {expected} 检出")

            titles = " ".join(item["title"] for item in findings)
            self.assertIn(".git", titles)
            self.assertIn(".env", titles)
            self.assertIn("heapdump", titles)
            self.assertIn("CORS", titles)
            self.assertIn("AKIA", json.dumps(findings, ensure_ascii=False))

            # 软 404 不应被误报
            for item in findings:
                self.assertNotIn("页面不存在", item.get("evidence", ""))

            # 报告齐全且密钥已脱敏
            for name in ("report.json", "report.md", "report.html", "run.json"):
                self.assertTrue((run_dir / name).exists(), f"缺少 {name}")
            md = (run_dir / "report.md").read_text(encoding="utf-8")
            self.assertNotIn("AKIAIOSFODNN7EXAMPLE", md)
            self.assertIn("风险总览", md)

    def test_out_of_scope_aborts(self) -> None:
        scope = Scope(["example.com"])
        with tempfile.TemporaryDirectory() as tmp:
            pipeline = Pipeline(
                settings=self._settings(),
                scope=scope,
                targets=["http://not-authorized.test/"],
                run_dir=Path(tmp) / "run",
            )
            with self.assertRaises(ScopeError):
                pipeline.run()


class TestHttpClient(unittest.TestCase):
    def test_body_is_truncated(self) -> None:
        httpd, port = local_server.start()
        self.addCleanup(lambda: (httpd.shutdown(), httpd.server_close()))
        from autosrc.net import HttpClient

        settings = {"http": {"max_body": 1024, "rate_limit_per_sec": 100, "timeout": 3, "retries": 0, "verify_tls": False}}
        resp = HttpClient(settings).get(f"http://127.0.0.1:{port}/big.bin")
        self.assertEqual(resp.status, 200)
        self.assertLessEqual(len(resp.text), 1025)

    def test_scope_gate_blocks_out_of_scope_redirect(self) -> None:
        """有 scope 的客户端：同域重定向照常跟随，跨域重定向必须被拦下且不发出。"""
        httpd, port = local_server.start()
        self.addCleanup(lambda: (httpd.shutdown(), httpd.server_close()))
        from autosrc.net import HttpClient

        settings = {"http": {"rate_limit_per_sec": 100, "timeout": 3, "retries": 0, "verify_tls": False}}
        client = HttpClient(settings, scope=Scope(["127.0.0.1"], allow_private=True))
        base = f"http://127.0.0.1:{port}"

        inside = client.get(f"{base}/redirect-in")
        self.assertEqual(inside.status, 200)
        self.assertTrue(inside.url.endswith("/about"))
        self.assertEqual(inside.blocked, "")

        outside = client.get(f"{base}/redirect-out")
        self.assertEqual(outside.status, 302)
        self.assertIn("not-authorized.example", outside.blocked)
        self.assertEqual(outside.text, "")  # 没有读取范围外页面

        direct = client.get("http://not-authorized.example/x")
        self.assertEqual(direct.status, 0)
        self.assertIn("scope", direct.error)

    def test_waf_challenge_is_not_a_business_response(self) -> None:
        """WAF 挑战页（任意路径 200 + 回显 Origin）不得被检测模块当成业务响应。"""
        httpd, port = local_server.start()
        self.addCleanup(lambda: (httpd.shutdown(), httpd.server_close()))
        from autosrc.checks.base import CheckContext
        from autosrc.models import Live
        from autosrc.net import HttpClient

        settings = {"http": {"rate_limit_per_sec": 100, "timeout": 3, "retries": 0, "verify_tls": False}}
        client = HttpClient(settings)
        ctx = CheckContext(
            client=client,
            settings=settings,
            live=Live(host="127.0.0.1", url=f"http://127.0.0.1:{port}", status=200),
        )
        resp = ctx.get("/waf.html")
        self.assertEqual(resp.status, 0)
        self.assertIn("waf", resp.error)

        # 正常页面不受影响
        normal = ctx.get("/about")
        self.assertEqual(normal.status, 200)

    def test_waf_detect_markers(self) -> None:
        from autosrc.net import Response
        from autosrc.waf import detect

        self.assertEqual(detect(Response(url="x", status=200, headers={"x-match-policy": "info 004 001"}, text="")), "header:x-match-policy")
        self.assertEqual(detect(Response(url="x", status=200, headers={}, text="<script>alicfw</script>")), "body:alicfw")
        self.assertEqual(detect(Response(url="x", status=200, headers={}, text="<title>阻断页面</title>")), "body:阻断页面")
        self.assertEqual(detect(Response(url="x", status=200, headers={}, text="<h1>hello</h1>")), "")


if __name__ == "__main__":
    unittest.main(verbosity=2)