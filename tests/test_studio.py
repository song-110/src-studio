# -*- coding: utf-8 -*-
"""SRC Studio 核心与 HTTP API 测试。"""
from __future__ import annotations

import base64
import io
import json
import os
import struct
import tempfile
import threading
import time
import unittest
import urllib.error
import urllib.parse
import urllib.request
import zipfile
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

from src_studio.bridge import execute as bridge_execute
from src_studio.reports import placeholders, render_report
from src_studio.server import create_server
from src_studio.service import StudioService
from src_studio.storage import StudioError

ROOT = Path(__file__).resolve().parent.parent
PNG_1 = (
    b"\x89PNG\r\n\x1a\n"
    + b"\x00\x00\x00\rIHDR"
    + struct.pack(">II", 320, 180)
    + b"\x08\x02\x00\x00\x00"
    + b"\x00\x00\x00\x00"
    + b"\x00\x00\x00\x00IEND\xaeB`\x82"
)
PNG_2 = PNG_1[:16] + struct.pack(">II", 640, 360) + PNG_1[24:]
FAKE_KEY = "sk-test-secret-1234"
FAKE_REPLY = "演示答复：下一步最小证明是 1 次只读请求；F/I/H 待你确认。"


class FakeOpenAIHandler(BaseHTTPRequestHandler):
    def log_message(self, fmt, *args):  # noqa: A002
        return

    def _json(self, status, payload):
        body = json.dumps(payload, ensure_ascii=False).encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def _check_auth(self):
        auth = self.headers.get("Authorization") or ""
        if auth == f"Bearer {FAKE_KEY}":
            return True
        self._json(401, {"error": {"message": f"invalid api key: {auth.replace('Bearer ', '')}"}})
        return False

    def do_GET(self):  # noqa: N802
        if self.path == "/v1/models":
            if not self._check_auth():
                return
            self._json(200, {"object": "list", "data": [{"id": "fake-model", "object": "model"}, {"id": "fake-2", "object": "model"}]})
            return
        self._json(404, {"error": {"message": "not found"}})

    def do_POST(self):  # noqa: N802
        if self.path != "/v1/chat/completions":
            self._json(404, {"error": {"message": "not found"}})
            return
        if not self._check_auth():
            return
        length = int(self.headers.get("Content-Length") or 0)
        try:
            body = json.loads(self.rfile.read(length).decode("utf-8"))
        except Exception:
            self._json(400, {"error": {"message": "bad json"}})
            return
        self.server.requests.append({"body": body, "auth": self.headers.get("Authorization")})
        self._json(200, {
            "id": "chatcmpl-fake", "object": "chat.completion", "model": body.get("model"),
            "choices": [{"index": 0, "message": {"role": "assistant", "content": FAKE_REPLY}, "finish_reason": "stop"}],
            "usage": {"prompt_tokens": 12, "completion_tokens": 8, "total_tokens": 20},
        })


def start_fake_openai():
    httpd = ThreadingHTTPServer(("127.0.0.1", 0), FakeOpenAIHandler)
    httpd.daemon_threads = True
    httpd.requests = []
    thread = threading.Thread(target=httpd.serve_forever, kwargs={"poll_interval": 0.05}, daemon=True)
    thread.start()
    return httpd, int(httpd.server_address[1]), thread


class ServiceTestBase(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = tempfile.TemporaryDirectory()
        self.home = Path(self.tmp.name) / "studio"
        self.svc = StudioService(home=self.home, project=ROOT)

    def tearDown(self) -> None:
        self.tmp.cleanup()

    def new_case(self, **overrides):
        data = {
            "name": "单元测试项目",
            "platform": "EDUSRC",
            "scope_file": "config/scope.lab.yaml",
            "settings_file": "tests/lab_settings.yaml",
            "scope_note": "仅本地靶场自测",
            "window": "2026-12-19 00:00 ~ 2026-12-20 00:00",
            "qps": 5,
            "accounts": "两个自控账号",
        }
        data.update(overrides)
        return self.svc.create_case(data)


class TestCaseGraph(ServiceTestBase):
    def test_case_trail_graph_and_dedupe(self) -> None:
        case = self.new_case()
        cid = case["id"]
        data = self.svc.get_case(cid)
        self.assertEqual(len(data["graph"]["nodes"]), 1)
        self.assertEqual(data["graph"]["nodes"][0]["type"], "note")
        self.assertGreaterEqual(len(data["trail"]), 2)
        self.assertEqual(data["scope"]["count"], 1)
        self.assertTrue(data["scope"]["allow_private"])

        result = self.svc.add_trail(cid, {
            "title": "测试假设：只读对象级授权",
            "detail": "若 A 能读取 B 的只读对象，则存在水平越权；证伪：403/空结构。",
            "node_type": "hypothesis",
        })
        node = result["node"]
        self.assertEqual(node["type"], "hypothesis")
        self.assertEqual(node["status"], "todo")
        self.assertEqual(result["trail"]["node_id"], node["id"])

        asset = self.svc.add_node(cid, {"node_type": "asset", "title": "示例入口", "url": "https://app.example.test/"})
        edge = self.svc.add_edge(cid, {"from": asset["id"], "to": node["id"], "label": "提出假设"})
        self.assertEqual(edge["label"], "提出假设")
        again = self.svc.add_edge(cid, {"from": asset["id"], "to": node["id"], "label": "提出假设"})
        self.assertEqual(again["id"], edge["id"])

        updated = self.svc.update_node(cid, node["id"], {"status": "testing", "summary": "仍在验证"})
        self.assertEqual(updated["status"], "testing")
        self.assertEqual(updated["summary"], "仍在验证")

        self.svc.delete_node(cid, asset["id"])
        data = self.svc.get_case(cid)
        self.assertEqual(data["graph"]["edges"], [])
        self.assertNotIn(asset["id"], [n["id"] for n in data["graph"]["nodes"]])
        self.assertTrue(any(t["kind"] == "node.deleted" for t in data["trail"]))

        # 手工资产去重
        a1 = self.svc.add_asset(cid, {"url": "https://App.Example.test/"})
        a2 = self.svc.add_asset(cid, {"url": "https://app.example.test"})
        self.assertFalse(a1["deduped"])
        self.assertTrue(a2["deduped"])
        self.assertEqual(a1["asset"]["id"], a2["asset"]["id"])

    def test_update_case_validation(self) -> None:
        case = self.new_case()
        with self.assertRaises(StudioError):
            self.svc.create_case({"name": "  "})
        with self.assertRaises(StudioError):
            self.svc.update_case(case["id"], {"scope_file": "../outside.yaml"})
        updated = self.svc.update_case(case["id"], {"name": "新名称", "qps": 999})
        self.assertEqual(updated["name"], "新名称")
        self.assertEqual(updated["qps"], 50)

    def test_knowledge_and_workflows(self) -> None:
        self.assertEqual(self.svc.knowledge_meta()["techniques"], 21)
        self.assertEqual(self.svc.knowledge_meta()["bottlenecks"], 13)
        self.assertGreaterEqual(self.svc.knowledge_meta()["queries"], 15)
        res = self.svc.search_knowledge("actuator")
        self.assertTrue(any(t["id"] == "info-exposure" for t in res["techniques"]))
        res = self.svc.search_knowledge("401", kind="bottlenecks")
        self.assertTrue(any(b["id"] == "all-401-403" for b in res["bottlenecks"]))
        flows = self.svc.list_workflows()
        self.assertGreaterEqual(len(flows), 7)
        doc = self.svc.read_workflow(flows[0]["id"])
        self.assertIn("总流程", doc["title"])
        self.assertIn("硬停止条件", doc["content"])
        with self.assertRaises(StudioError):
            self.svc.read_workflow("../README.md")


class TestRunsAndScope(ServiceTestBase):
    def test_scope_check(self) -> None:
        case = self.new_case()
        ok = self.svc.scope_check(case["id"], "http://127.0.0.1:18080/")
        self.assertTrue(ok["allowed"])
        no = self.svc.scope_check(case["id"], "https://example.com/")
        self.assertFalse(no["allowed"])

    def test_ingest_run_is_idempotent(self) -> None:
        case = self.new_case()
        cid = case["id"]
        run_dir = Path(self.tmp.name) / "fake-run"
        run_dir.mkdir()
        run = {
            "run_id": "run-demo-001", "started_at": "2026-12-19 10:00:00", "finished_at": "2026-12-19 10:01:00",
            "targets": ["https://app.example.test/"],
            "lives": [{"url": "https://app.example.test/", "title": "演示站点", "status": 200, "server": "nginx", "tech": "Vue", "redirect": ""}],
            "findings": [{"check_id": "exposure", "title": "示例配置暴露", "severity": "medium", "url": "https://app.example.test/config", "evidence": "demo", "description": "demo", "confidence": "medium"}],
            "stats": {"medium": 1},
        }
        (run_dir / "run.json").write_text(json.dumps(run, ensure_ascii=False), encoding="utf-8")
        (run_dir / "report.html").write_text("<html>demo report</html>", encoding="utf-8")
        first = self.svc.ingest_run(cid, str(run_dir))
        self.assertEqual(first["targets"], 1)
        self.assertEqual(first["lives"], 1)
        self.assertEqual(first["findings"], 1)
        data = self.svc.get_case(cid)
        node_ids = {n["id"] for n in data["graph"]["nodes"]}
        self.assertEqual(len(node_ids), len(data["graph"]["nodes"]))
        finding_nodes = [n for n in data["graph"]["nodes"] if "规则命中" in n.get("title", "") or n.get("title", "").startswith("[线索/")]
        self.assertEqual(len(finding_nodes), 1)
        self.assertEqual(finding_nodes[0]["status"], "todo")
        # AutoSRC 线索不自动生成漏洞包
        self.assertEqual(self.svc.list_vulnerabilities(cid), [])
        count_before = len(data["graph"]["nodes"])
        second = self.svc.ingest_run(cid, str(run_dir))
        self.assertEqual(second["nodes_total"], count_before)
        self.assertEqual(len(self.svc.get_case(cid)["graph"]["nodes"]), count_before)
        self.assertEqual(len(self.svc.list_vulnerabilities(cid)), 0)

        content, ctype = self.svc.get_run_file(cid, "run-demo-001", "report.html")
        self.assertIn(b"demo report", content)
        self.assertIn("text/html", ctype)
        with self.assertRaises(StudioError):
            self.svc.get_run_file(cid, "run-demo-001", "../run.json")

    def test_scan_dry_run_and_confirmation_gate(self) -> None:
        case = self.new_case()
        cid = case["id"]
        with self.assertRaises(StudioError):
            self.svc.start_scan(cid, {"targets": "http://127.0.0.1:18080/", "stages": ["recon"]})
        job = self.svc.start_scan(cid, {
            "targets": "http://127.0.0.1:18080/", "stages": ["recon"], "dry_run": True,
            "scope_file": "config/scope.lab.yaml", "config_file": "tests/lab_settings.yaml", "qps": 5,
        })
        self.assertTrue(job["dry_run"])
        deadline = time.time() + 30
        current = job
        while time.time() < deadline:
            current = self.svc.get_job(cid, job["id"])
            if current["status"] in ("done", "failed", "cancelled", "interrupted", "import_failed"):
                break
            time.sleep(0.25)
        self.assertEqual(current["status"], "done", current)
        self.assertEqual(current["returncode"], 0)
        self.assertIn("干跑模式", current.get("log_tail", ""))
        # 干跑绝不生成运行结果导入记录
        self.assertEqual(self.svc.get_case(cid)["runs"], [])


class TestVulnerabilityBundle(ServiceTestBase):
    def setUp(self) -> None:
        super().setUp()
        self.case = self.new_case()
        self.cid = self.case["id"]
        self.vuln = self.svc.create_vulnerability(self.cid, {
            "title": "演示平台未授权读取配置（中危）",
            "vuln_type": "未授权访问",
            "severity": "medium",
            "template": "standard",
            "asset": "演示平台",
            "asset_url": "https://app.example.test/api/config",
            "impact": "",
        })
        self.vid = self.vuln["meta"]["id"]

    def test_templates_use_placeholders_not_fabrication(self) -> None:
        meta = {
            "title": "演示标题", "severity": "high", "status": "线索", "platform": "EDUSRC",
            "template": "standard", "impact": "", "repro_steps": [], "facts": [], "inferences": [],
            "attachments": [], "images": [], "qa": {},
        }
        text = render_report(meta, "standard")
        self.assertIn("【待补充：一句话影响", text)
        self.assertIn("【待补充：可照做的复现步骤", text)
        self.assertIn("【待补充：关键环节原始截图", text)
        self.assertNotIn("攻击者可读取任意用户", text)
        osrc = render_report(meta, "osrc")
        self.assertTrue(osrc.startswith("# 【漏洞盒子】演示标题"))
        self.assertIn("## 提交前待替换清单", osrc)
        self.assertIn("提交后 AI 审核会判不通过", osrc)
        self.assertTrue(placeholders(osrc))
        # 已填字段进入正文；缺失仍为占位
        meta2 = dict(meta, impact="普通用户可只读访问自己的控制台配置。", facts=["F 观测示例"])
        text2 = render_report(meta2, "standard")
        self.assertIn("普通用户可只读访问自己的控制台配置。", text2)
        self.assertIn("F 观测示例", text2)
        self.assertIn("【待补充：", text2)

    def test_attachment_and_image_policy_and_export(self) -> None:
        cid, vid = self.cid, self.vid
        content = b"GET /api/config HTTP/1.1\r\nHost: app.example.test\r\n\r\nHTTP/1.1 200 OK\r\n"
        res = self.svc.add_text_attachment(cid, vid, "request-1.txt", content)
        self.assertEqual(len(res["meta"]["attachments"]), 1)
        att = res["meta"]["attachments"][0]
        self.assertEqual(att["name"], "request-1.txt")
        self.assertEqual(att["size"], len(content))
        stored = Path(self.home / "cases" / cid / "vulnerabilities" / vid / "attachments" / "request-1.txt").read_bytes()
        self.assertEqual(stored, content)
        dup = self.svc.add_text_attachment(cid, vid, "copy.txt", content)
        self.assertTrue(dup["deduped"])
        self.assertEqual(len(dup["meta"]["attachments"]), 1)
        with self.assertRaises(StudioError):
            self.svc.add_text_attachment(cid, vid, "evil.html", b"<script>alert(1)</script>")
        with self.assertRaises(StudioError):
            self.svc.add_text_attachment(cid, vid, "huge.txt", b"a" * (2 * 1024 * 1024 + 1))

        res = self.svc.add_screenshot(cid, vid, "001-original.png", PNG_1, source_url="https://app.example.test/", captured_at="2026-12-19 12:00:00", note="匿名访问")
        self.assertEqual(len(res["meta"]["images"]), 1)
        img = res["meta"]["images"][0]
        self.assertEqual((img["width"], img["height"], img["format"]), (320, 180, "png"))
        self.assertEqual(img["sha256"], self._sha(PNG_1))
        stored_img = Path(self.home / "cases" / cid / "vulnerabilities" / vid / "images" / img["name"]).read_bytes()
        self.assertEqual(stored_img, PNG_1)
        dup2 = self.svc.add_screenshot(cid, vid, "renamed.png", PNG_1)
        self.assertTrue(dup2["deduped"])
        with self.assertRaises(StudioError):
            self.svc.add_screenshot(cid, vid, "evil.svg", b"<svg xmlns='http://www.w3.org/2000/svg'></svg>")
        with self.assertRaises(StudioError):
            self.svc.add_screenshot(cid, vid, "fake.png", b"not an image")
        second = self.svc.add_screenshot(cid, vid, "002-original.png", PNG_2)
        self.assertEqual(len(second["meta"]["images"]), 2)

        # 保存报告并校验
        rendered = self.svc.render_vulnerability(cid, vid, "standard")
        self.assertIn("演示平台", rendered["report"])
        saved = self.svc.save_report(cid, vid, rendered["report"] + "\n人工补充：对照请求见 request-1.txt。\n")
        self.assertIn("人工补充", saved["report"])
        verify = self.svc.verify_vulnerability(cid, vid)
        self.assertTrue(verify["ok"], verify)

        # 导出 zip
        zip_bytes, filename = self.svc.export_vulnerability(cid, vid)
        self.assertTrue(filename.endswith(".zip"))
        with zipfile.ZipFile(io.BytesIO(zip_bytes)) as zf:
            names = set(zf.namelist())
            top = "演示平台未授权读取配置（中危）"
            self.assertIn(f"{top}/report.md", names)
            self.assertIn(f"{top}/attachments/request-1.txt", names)
            self.assertIn(f"{top}/images/{img['name']}", names)
            self.assertIn(f"{top}/images/sha256.txt", names)
            self.assertNotIn(f"{top}/meta.json", names)
            self.assertEqual(zf.read(f"{top}/attachments/request-1.txt"), content)
            self.assertEqual(zf.read(f"{top}/images/{img['name']}"), PNG_1)

        # 篡改图片一个字节 → 校验失败且拒绝导出
        image_path = Path(self.home / "cases" / cid / "vulnerabilities" / vid / "images" / img["name"])
        original = image_path.read_bytes()
        image_path.write_bytes(original[:-1] + bytes([original[-1] ^ 0x01]))
        check = self.svc.verify_vulnerability(cid, vid)
        self.assertFalse(check["ok"])
        self.assertTrue(any("SHA-256" in f["reason"] or "哈希" in f["reason"] for f in check["failures"]))
        with self.assertRaises(StudioError):
            self.svc.export_vulnerability(cid, vid)
        image_path.write_bytes(original)
        self.assertTrue(self.svc.verify_vulnerability(cid, vid)["ok"])

    def test_qa_and_status(self) -> None:
        cid, vid = self.cid, self.vid
        meta = self.svc.get_vulnerability(cid, vid)["meta"]
        qa = {f"q{i}": True for i in range(1, 10)}
        qa["note"] = "自检通过，待人工复核"
        res = self.svc.update_vulnerability(cid, vid, {"qa": qa, "status": "可提交"})
        self.assertTrue(all(res["meta"]["qa"][f"q{i}"] for i in range(1, 10)))
        self.assertEqual(res["meta"]["status"], "可提交")
        # 关联漏洞节点状态同步
        graph = self.svc.get_case(cid)["graph"]
        node = next(n for n in graph["nodes"] if n.get("vuln_id") == vid)
        self.assertEqual(node["status"], "confirmed")
        with self.assertRaises(StudioError):
            self.svc.update_vulnerability(cid, vid, {"status": "不存在状态"})

    @staticmethod
    def _sha(data: bytes) -> str:
        import hashlib
        return hashlib.sha256(data).hexdigest()


class TestOpsMode(ServiceTestBase):
    def setUp(self) -> None:
        super().setUp()
        self.case = self.new_case(mode="ops")
        self.cid = self.case["id"]

    def test_case_mode_assets_and_ops_fields(self) -> None:
        self.assertEqual(self.case["mode"], "ops")
        self.assertEqual(self.new_case(name="默认模式")["mode"], "vuln")
        with self.assertRaises(StudioError):
            self.new_case(mode="unknown")
        with self.assertRaises(StudioError):
            self.svc.update_case(self.cid, {"mode": "bad"})
        self.assertEqual(self.svc.update_case(self.cid, {"mode": "vuln"})["mode"], "vuln")
        self.assertEqual(self.svc.update_case(self.cid, {"mode": "ops"})["mode"], "ops")
        self.assertEqual(next(c for c in self.svc.list_cases() if c["id"] == self.cid)["mode"], "ops")

        added = self.svc.add_asset(self.cid, {
            "url": "https://pay.example.test/", "label": "统一支付平台", "kind": "web",
            "owner": "张三", "environment": "生产", "criticality": "核心", "exposure": "公网",
            "stack": "Nginx + Spring Boot", "version": "3.2.1", "os": "Linux", "ip": "203.0.113.10", "ports": "443",
            "backup": "已启用", "monitoring": "已启用", "tls": "正常，2027-01-01 到期", "last_checked": "2026-12-19", "ops_note": "演示数据",
        })
        asset = added["asset"]
        self.assertEqual(asset["owner"], "张三")
        self.assertEqual(asset["criticality"], "核心")
        self.assertEqual(asset["backup"], "已启用")
        updated = self.svc.update_asset(self.cid, asset["id"], {"owner": "李四", "criticality": "重要", "backup": "部分", "label": "统一支付平台（新）"})
        self.assertEqual(updated["asset"]["owner"], "李四")
        self.assertEqual(updated["asset"]["criticality"], "重要")
        self.assertEqual(updated["asset"]["label"], "统一支付平台（新）")
        self.assertEqual(updated["node"]["title"], "统一支付平台（新）")
        self.assertIn("李四", updated["node"]["summary"])
        with self.assertRaises(StudioError):
            self.svc.update_asset(self.cid, asset["id"], {"environment": "火星"})
        with self.assertRaises(StudioError):
            self.svc.add_asset(self.cid, {"url": "https://bad.example.test/", "criticality": "超核心"})
        with self.assertRaises(StudioError):
            self.svc.update_asset(self.cid, "not-a-real-id!", {"owner": "x"})

    def test_checks_initialized_and_summary(self) -> None:
        kb = self.svc.ops.knowledge()
        self.assertEqual(len(kb["domains"]), 12)
        total_checks = sum(len(d["checks"]) for d in kb["domains"])
        self.assertEqual(total_checks, 36)
        self.assertEqual(self.svc.bootstrap()["ops_knowledge_meta"]["domains"], 12)
        bundle = self.svc.ops.bundle(self.cid)
        self.assertEqual(len(bundle["checks"]), 36)
        self.assertTrue(all(c["status"] == "todo" for c in bundle["checks"]))
        self.assertEqual(bundle["summary"]["coverage_pct"], 0)
        self.assertEqual(bundle["summary"]["checks_total"], 36)

        chk = self.svc.ops.update_check(self.cid, "asset:inventory", {"status": "issue", "asset": "统一支付平台", "note": "缺少负责人"})
        self.assertEqual(chk["status"], "issue")
        self.assertEqual(chk["asset"], "统一支付平台")
        summary = self.svc.ops.summary(self.cid)
        self.assertEqual(summary["checks_issue"], 1)
        self.assertEqual(summary["checks_done"], 1)
        self.assertEqual(summary["coverage_pct"], round(1 / 36 * 100))
        self.svc.ops.update_check(self.cid, "asset:owner", {"status": "ok"})
        self.svc.ops.update_check(self.cid, "asset:lifecycle", {"status": "na", "note": "本地演示无历史资产"})
        summary = self.svc.ops.summary(self.cid)
        self.assertEqual((summary["checks_ok"], summary["checks_issue"], summary["checks_na"], summary["checks_done"]), (1, 1, 1, 3))
        self.assertEqual(summary["coverage_pct"], round((3 - 1) / (36 - 1) * 100))
        domain_asset = next(d for d in summary["domains"] if d["id"] == "asset")
        self.assertEqual(domain_asset["total"], 3)
        self.assertEqual(domain_asset["issue"], 1)
        with self.assertRaises(StudioError):
            self.svc.ops.update_check(self.cid, "asset:inventory", {"status": "bad"})
        with self.assertRaises(StudioError):
            self.svc.ops.update_check(self.cid, "no:such", {"status": "ok"})

    def test_issue_remediation_gates_and_report(self) -> None:
        self.svc.add_asset(self.cid, {"url": "https://pay.example.test/", "label": "统一支付平台", "owner": "张三", "criticality": "核心", "environment": "生产"})
        with self.assertRaises(StudioError):
            self.svc.ops.create_issue(self.cid, {"category": "账号、口令与权限"})
        issue = self.svc.ops.create_issue(self.cid, {
            "title": "核心支付平台管理员未启用 MFA", "category": "账号、口令与权限", "priority": "p1", "severity": "high",
            "status": "待修复", "asset": "统一支付平台", "asset_url": "https://pay.example.test/admin",
            "owner": "张三", "due_date": "2020-01-01", "problem": "管理员账号登录仅需口令", "evidence": "配置核对截图与只读检查记录（演示）",
            "impact": "口令泄露可导致管理后台被接管", "root_cause": "未接入统一认证 MFA 策略",
        })
        iid = issue["id"]
        self.assertEqual(issue["priority"], "P1")
        self.assertEqual(issue["gates_done"], 0)
        self.assertEqual(issue["completeness_pct"], 0)
        self.assertIn("# 核心支付平台管理员未启用 MFA · 运维整改单", issue["report"])
        self.assertIn("【待补充：整改实施步骤", issue["report"])
        self.assertIn("闭环进度：0/8（0%）", issue["report"])
        self.assertIn("尚未全部确认", issue["report"])
        summary = self.svc.ops.summary(self.cid)
        self.assertEqual(summary["open_issues"], 1)
        self.assertEqual(summary["high_open"], 1)
        self.assertEqual(summary["overdue"], 1)
        self.assertEqual(summary["avg_completeness"], 0)
        with self.assertRaises(StudioError):
            self.svc.ops.update_issue(self.cid, iid, {"status": "已完成"})

        vuln = self.svc.create_vulnerability(self.cid, {"title": "演示漏洞", "severity": "medium"})
        vid = vuln["meta"]["id"]
        full = {
            "linked_vuln_id": vid,
            "remediation_goal": "管理员登录强制 MFA，未启用 MFA 的账号不得登录后台；验收以测试账号登录流程为准。",
            "remediation_steps": ["导出管理员账号清单并确认责任人", "小范围启用 MFA 策略并验证登录", "全量启用并清理例外账号", "更新监控与基线并复盘"],
            "change_impact": "低峰窗口 23:00-23:30；提前通知值班与管理员；审批人：安全负责人（示例）。",
            "rollback_plan": "若管理员无法登录，使用应急管理员通过堡垒机恢复旧策略；10 分钟内无法恢复则回退变更并通知。",
            "validation_plan": "用测试管理员账号验证未 MFA 登录被拒、MFA 登录成功；抽查 5 个管理员账号。",
            "verification_result": "2026-12-19 测试环境验证：未 MFA 登录被拒，MFA 登录成功 2/2（演示）。",
            "sustainment": "将 MFA 纳入统一认证强制策略与季度权限复核，监控异常登录；复盘并更新基线。",
            "gates": {**{f"g{i}": True for i in range(1, 9)}, "note": "演示闭环"},
        }
        updated = self.svc.ops.update_issue(self.cid, iid, full)
        self.assertEqual(updated["gates_done"], 8)
        self.assertEqual(updated["completeness_pct"], 100)
        self.assertIn("演示漏洞", updated["report"])
        self.assertIn("- [x] 长期加固与复盘", updated["report"])
        self.assertIn("闭环进度：8/8（100%）", updated["report"])
        self.assertNotIn("尚未全部确认", updated["report"])
        summary = self.svc.ops.summary(self.cid)
        self.assertEqual(summary["avg_completeness"], 100)
        self.assertEqual(summary["open_issues"], 1)
        with self.assertRaises(StudioError):
            self.svc.ops.update_issue(self.cid, iid, {"linked_vuln_id": "v-not-exist"})
        with self.assertRaises(StudioError):
            self.svc.ops.update_issue(self.cid, iid, {"priority": "P9"})
        with self.assertRaises(StudioError):
            self.svc.ops.update_issue(self.cid, iid, {"status": "完成"})
        done = self.svc.ops.update_issue(self.cid, iid, {"status": "已完成"})
        self.assertEqual(done["status"], "已完成")
        summary = self.svc.ops.summary(self.cid)
        self.assertEqual((summary["open_issues"], summary["closed_issues"], summary["overdue"]), (0, 1, 0))
        report_bytes, filename = self.svc.ops.get_issue_report(self.cid, iid)
        self.assertTrue(filename.endswith("-整改单.md"))
        self.assertIn("核心支付平台管理员未启用 MFA", report_bytes.decode("utf-8"))
        self.svc.ops.delete_issue(self.cid, iid)
        self.assertEqual(self.svc.ops.bundle(self.cid)["issues"], [])
        self.assertFalse((self.home / "cases" / self.cid / "ops_reports" / f"{iid}.md").exists())

    def test_ai_context_includes_ops_summary(self) -> None:
        # 运维模式下 AI 上下文应带上资产/巡检/整改摘要（用假模型服务验证）
        self.svc.add_asset(self.cid, {"url": "https://ops.example.test/", "label": "运维演示资产", "owner": "张三", "criticality": "核心"})
        self.svc.ops.update_check(self.cid, "asset:inventory", {"status": "issue", "note": "台账缺少版本"})
        self.svc.ops.create_issue(self.cid, {"title": "运维演示整改项", "priority": "P1", "category": "资产与配置管理"})
        fake, fake_port, fake_thread = start_fake_openai()
        try:
            pid = self.svc.ai.create_provider({"name": "AI", "base_url": f"http://127.0.0.1:{fake_port}/v1", "api_key": FAKE_KEY, "model": "demo-model"})["id"]
            res = self.svc.ai_chat({"provider_id": pid, "case_id": self.cid, "use_context": True, "messages": [{"role": "user", "content": "资产台账还缺什么？"}]})
            self.assertIn("演示答复", res["content"])
            system_text = "\n".join(m["content"] for m in fake.requests[-1]["body"]["messages"] if m["role"] == "system")
            self.assertIn("运维版", system_text)
            self.assertIn("基线巡检", system_text)
            self.assertIn("运维演示整改项", system_text)
            self.assertIn("运维演示资产", system_text)
        finally:
            fake.shutdown(); fake.server_close(); fake_thread.join(timeout=5)


class TestAI(ServiceTestBase):
    def setUp(self) -> None:
        super().setUp()
        self.fake, self.fake_port, self.fake_thread = start_fake_openai()
        self.base_url = f"http://127.0.0.1:{self.fake_port}/v1"
        self.case = self.new_case()
        self.cid = self.case["id"]

    def tearDown(self) -> None:
        self.fake.shutdown()
        self.fake.server_close()
        self.fake_thread.join(timeout=5)
        super().tearDown()

    def test_provider_crud_dpapi_models_and_chat(self) -> None:
        provider = self.svc.ai.create_provider({"name": "演示模型", "base_url": self.base_url + "/chat/completions", "api_key": FAKE_KEY, "model": "demo-model"})
        pid = provider["id"]
        self.assertEqual(provider["base_url"], self.base_url)
        self.assertTrue(provider["has_key"])
        self.assertEqual(provider["key_hint"], "1234")
        self.assertNotIn("api_key", provider)
        self.assertNotIn(FAKE_KEY, json.dumps(provider, ensure_ascii=False))
        raw_cfg = (self.home / "ai" / "providers.json").read_text(encoding="utf-8")
        self.assertNotIn(FAKE_KEY, raw_cfg)
        if os.name == "nt":
            self.assertEqual(json.loads(raw_cfg)[0]["key_mode"], "dpapi")
        public = self.svc.ai.list_providers_public()
        self.assertEqual(len(public), 1)
        self.assertNotIn(FAKE_KEY, json.dumps(public, ensure_ascii=False))

        models = self.svc.ai.list_models(provider_id=pid)
        self.assertEqual(models, ["fake-model", "fake-2"])
        tested = self.svc.ai.test_provider(pid)
        self.assertTrue(tested["ok"])
        self.assertEqual(tested["models_count"], 2)
        self.assertEqual(tested["sample_models"][0], "fake-model")

        result = self.svc.ai_chat({
            "provider_id": pid, "case_id": self.cid, "use_context": True,
            "messages": [{"role": "user", "content": "actuator 暴露下一步最小验证是什么？"}],
        })
        self.assertIn("演示答复", result["content"])
        self.assertEqual(result["usage"]["total_tokens"], 20)
        self.assertEqual(result["model"], "demo-model")
        self.assertNotIn(FAKE_KEY, json.dumps(result, ensure_ascii=False))
        sent = self.fake.requests[-1]
        self.assertEqual(sent["auth"], "Bearer " + FAKE_KEY)
        body = sent["body"]
        self.assertEqual(body["model"], "demo-model")
        self.assertEqual(body["messages"][0]["role"], "system")
        self.assertIn("SRC Studio", body["messages"][0]["content"])
        self.assertTrue(any("单元测试项目" in m["content"] for m in body["messages"] if m["role"] == "system"))
        self.assertEqual(body["messages"][-1], {"role": "user", "content": "actuator 暴露下一步最小验证是什么？"})
        self.assertTrue(self.svc.get_ai_chat(self.cid)["messages"] == [])
        trail_text = (self.home / "cases" / self.cid / "trail.jsonl").read_text(encoding="utf-8")
        self.assertNotIn(FAKE_KEY, trail_text)

        # 更新时留空 Key 保留旧 Key
        updated = self.svc.ai.update_provider(pid, {"name": "改名模型", "model": "demo-model-2", "api_key": ""})
        self.assertEqual(updated["name"], "改名模型")
        self.assertTrue(updated["has_key"])
        self.assertEqual(self.svc.ai.test_provider(pid)["provider"]["model"], "demo-model-2")
        # 清除 Key 后不再发送 Authorization
        cleared = self.svc.ai.update_provider(pid, {"clear_api_key": True})
        self.assertFalse(cleared["has_key"])
        with self.assertRaises(StudioError):
            self.svc.ai.test_provider(pid)
        self.svc.ai.delete_provider(pid)
        self.assertEqual(self.svc.ai.list_providers_public(), [])

    def test_chat_errors_mask_key_and_validation(self) -> None:
        bad = self.svc.ai.create_provider({"name": "错误 Key", "base_url": self.base_url, "api_key": "sk-wrong-secret-9999", "model": "demo-model"})
        with self.assertRaises(StudioError) as ctx:
            self.svc.ai_chat({"provider_id": bad["id"], "case_id": self.cid, "messages": [{"role": "user", "content": "hi"}]})
        self.assertIn("401", str(ctx.exception))
        self.assertNotIn("sk-wrong-secret-9999", str(ctx.exception))
        good = self.svc.ai.create_provider({"name": "正常", "base_url": self.base_url, "api_key": FAKE_KEY, "model": "demo-model"})
        # 本地校验：system 注入、末尾非 user、URL 格式
        with self.assertRaises(StudioError):
            self.svc.ai_chat({"provider_id": good["id"], "messages": [{"role": "system", "content": "x"}]})
        with self.assertRaises(StudioError):
            self.svc.ai_chat({"provider_id": good["id"], "messages": [{"role": "user", "content": "hi"}, {"role": "assistant", "content": "x"}]})
        with self.assertRaises(StudioError):
            self.svc.ai.create_provider({"name": "坏地址", "base_url": "ftp://example.com/v1", "model": "m"})
        # 无 Key 创建允许（本地无鉴权端点）
        keyless = self.svc.ai.create_provider({"name": "本地", "base_url": self.base_url, "model": "m"})
        self.assertFalse(keyless["has_key"])

    def test_chat_history_validation(self) -> None:
        saved = self.svc.save_ai_chat(self.cid, {"messages": [{"role": "user", "content": "问题", "ts": "2026-12-19T01:00:00Z"}, {"role": "assistant", "content": "回答", "ts": "2026-12-19T01:00:05Z"}, {"role": "system", "content": "drop"}]})
        self.assertEqual(saved["messages_count"], 2)
        chat = self.svc.get_ai_chat(self.cid)
        self.assertEqual([m["role"] for m in chat["messages"]], ["user", "assistant"])
        with self.assertRaises(StudioError):
            self.svc.save_ai_chat(self.cid, {"messages": "bad"})


class TestHttpAndBridge(ServiceTestBase):
    def setUp(self) -> None:
        super().setUp()
        self.httpd, self.token, self.url = create_server(home=self.home, project=ROOT, service=self.svc)
        self.port = int(self.httpd.server_address[1])
        self.thread = threading.Thread(target=self.httpd.serve_forever, kwargs={"poll_interval": 0.05}, daemon=True)
        self.thread.start()

    def tearDown(self) -> None:
        self.httpd.shutdown()
        self.httpd.server_close()
        self.thread.join(timeout=5)
        super().tearDown()

    def call(self, path, method="GET", body=None, token="__default__", headers=None, raw_body=None):
        data = None
        hdrs = {"X-Studio-Token": self.token if token == "__default__" else token}
        if headers:
            hdrs.update(headers)
        if raw_body is not None:
            data = raw_body
            hdrs.setdefault("Content-Type", "application/json")
        elif body is not None:
            data = json.dumps(body, ensure_ascii=False).encode("utf-8")
            hdrs["Content-Type"] = "application/json"
        req = urllib.request.Request(f"http://127.0.0.1:{self.port}{path}", data=data, headers=hdrs, method=method)
        try:
            with urllib.request.urlopen(req, timeout=10) as resp:
                return resp.status, dict(resp.headers), resp.read()
        except urllib.error.HTTPError as exc:
            return exc.code, dict(exc.headers), exc.read()

    def json_call(self, path, method="GET", body=None, token="__default__", headers=None):
        status, hdrs, raw = self.call(path, method, body, token, headers)
        return status, json.loads(raw.decode("utf-8")) if raw else {}

    def test_static_auth_headers_and_host_origin(self) -> None:
        status, headers, raw = self.call("/", token="")
        self.assertEqual(status, 200)
        self.assertIn(b"SRC Studio", raw)
        self.assertIn(b"/logo.png", raw)
        self.assertIn("script-src 'self'", headers.get("Content-Security-Policy", ""))
        status, headers, logo = self.call("/logo.png", token="")
        self.assertEqual(status, 200)
        self.assertEqual(logo[:8], b"\x89PNG\r\n\x1a\n")
        status, _, _ = self.call("/api/bootstrap", token="")
        self.assertEqual(status, 401)
        status, _, _ = self.call("/api/bootstrap", token="wrong")
        self.assertEqual(status, 401)
        status, data = self.json_call("/api/bootstrap")
        self.assertEqual(status, 200)
        self.assertEqual(data["version"], "0.1.0")
        status, _, _ = self.call("/api/bootstrap", headers={"Origin": "https://evil.example"})
        self.assertEqual(status, 403)
        status, _, _ = self.call("/api/bootstrap", headers={"Host": "evil.example"})
        self.assertEqual(status, 403)
        for bad in ("/config/scope.yaml", "/..%2fREADME.md", "/app.js/../index.html"):
            status, _, _ = self.call(bad, token="")
            self.assertEqual(status, 404, bad)

    def test_http_flow_to_export(self) -> None:
        status, data = self.json_call("/api/cases", "POST", {"name": "HTTP 项目", "scope_file": "config/scope.lab.yaml", "settings_file": "tests/lab_settings.yaml"})
        self.assertEqual(status, 200)
        cid = data["id"]
        status, data = self.json_call(f"/api/cases/{cid}")
        self.assertEqual(status, 200)
        self.assertEqual(data["case"]["name"], "HTTP 项目")
        status, data = self.json_call(f"/api/cases/{cid}/trail", "POST", {"title": "HTTP 假设", "node_type": "hypothesis"})
        self.assertEqual(status, 200)
        nid = data["node"]["id"]
        status, data = self.json_call(f"/api/cases/{cid}/nodes/{nid}", "PATCH", {"status": "testing"})
        self.assertEqual(status, 200)
        self.assertEqual(data["status"], "testing")
        status, data = self.json_call(f"/api/cases/{cid}/scope-check", "POST", {"value": "http://127.0.0.1:18080/"})
        self.assertEqual(status, 200)
        self.assertTrue(data["allowed"])
        status, data = self.json_call("/api/workflows/" + urllib.parse.quote("00-总流程与决策闸门"))
        self.assertEqual(status, 200)
        self.assertIn("总流程", data["title"])
        status, _, raw = self.call("/api/cases/" + cid + "/vulns", "POST", {"severity": "bogus"})
        self.assertEqual(status, 400)
        status, data = self.json_call("/api/cases/" + cid + "/vulns", "POST", {"title": "HTTP 漏洞", "severity": "low", "template": "standard"})
        self.assertEqual(status, 200)
        vid = data["meta"]["id"]
        status, data = self.json_call(f"/api/cases/{cid}/vulns/{vid}/attachments", "POST", {"filename": "request-1.txt", "content_b64": base64.b64encode(b"REQ").decode()})
        self.assertEqual(status, 200)
        status, data = self.json_call(f"/api/cases/{cid}/vulns/{vid}/screenshots", "POST", {"filename": "001.png", "content_b64": base64.b64encode(PNG_1).decode(), "source_url": "https://app.example.test/", "captured_at": "2026-12-19 12:00:00"})
        self.assertEqual(status, 200)
        status, data = self.json_call(f"/api/cases/{cid}/vulns/{vid}/attachments", "POST", {"filename": "bad.html", "content_b64": base64.b64encode(b"x").decode()})
        self.assertEqual(status, 400)
        status, data = self.json_call(f"/api/cases/{cid}/vulns/{vid}/render", "POST", {"template": "osrc"})
        self.assertEqual(status, 200)
        self.assertIn("【漏洞盒子】HTTP 漏洞", data["report"])
        status, data = self.json_call(f"/api/cases/{cid}/vulns/{vid}/report", "PUT", {"content": data["report"] + "\n补充\n"})
        self.assertEqual(status, 200)
        status, data = self.json_call(f"/api/cases/{cid}/vulns/{vid}/verify", "POST", {})
        self.assertEqual(status, 200)
        self.assertTrue(data["ok"])
        status, hdrs, raw = self.call(f"/api/cases/{cid}/vulns/{vid}/export", "POST", {})
        self.assertEqual(status, 200)
        self.assertIn("application/zip", hdrs.get("Content-Type", ""))
        with zipfile.ZipFile(io.BytesIO(raw)) as zf:
            names = zf.namelist()
            self.assertTrue(any(n.endswith("/report.md") for n in names))
            self.assertTrue(any(n.endswith("/attachments/request-1.txt") for n in names))
            self.assertTrue(any(n.endswith(".png") and "/images/" in n for n in names))
        status, _, raw = self.call(f"/api/cases/{cid}/vulns/{vid}/file?kind=image&name=" + urllib.parse.quote("001.png"))
        self.assertEqual(status, 200)
        self.assertEqual(raw, PNG_1)
        status, _, raw = self.call("/api/cases/..%2f..%2fetc")
        self.assertIn(status, (400, 404))
        status, data = self.json_call("/api/cases", "POST", token=self.token, headers={"Content-Type": "application/json"})
        self.assertEqual(status, 400)

    def test_ai_http_flow_and_secret_never_returned(self) -> None:
        fake, fake_port, fake_thread = start_fake_openai()
        try:
            base_url = f"http://127.0.0.1:{fake_port}/v1"
            status, data = self.json_call("/api/cases", "POST", {"name": "AI HTTP 项目", "scope_file": "config/scope.lab.yaml", "settings_file": "tests/lab_settings.yaml"})
            self.assertEqual(status, 200)
            cid = data["id"]
            status, hdrs, raw = self.call("/api/ai/providers", "POST", {"name": "HTTP 模型", "base_url": base_url, "api_key": FAKE_KEY, "model": "demo-model"})
            self.assertEqual(status, 200, raw)
            self.assertNotIn(FAKE_KEY.encode(), raw)
            data = json.loads(raw.decode("utf-8"))
            provider = data["provider"]
            pid = provider["id"]
            self.assertTrue(provider["has_key"])
            self.assertEqual(provider["key_hint"], "1234")
            status, data = self.json_call("/api/ai/providers")
            self.assertEqual(status, 200)
            self.assertEqual(len(data["providers"]), 1)
            self.assertNotIn(FAKE_KEY, json.dumps(data))
            status, data = self.json_call("/api/ai/models", "POST", {"provider_id": pid})
            self.assertEqual(status, 200)
            self.assertEqual(data["models"], ["fake-model", "fake-2"])
            status, data = self.json_call(f"/api/ai/providers/{pid}/test", "POST", {})
            self.assertEqual(status, 200)
            self.assertTrue(data["ok"])
            self.assertEqual(data["models_count"], 2)
            status, data = self.json_call("/api/ai/chat", "POST", {"provider_id": pid, "case_id": cid, "use_context": True, "messages": [{"role": "user", "content": "下一步最小验证？"}]})
            self.assertEqual(status, 200)
            self.assertIn("演示答复", data["content"])
            self.assertNotIn(FAKE_KEY, json.dumps(data, ensure_ascii=False))
            self.assertTrue(any("AI HTTP 项目" in m["content"] for m in fake.requests[-1]["body"]["messages"] if m["role"] == "system"))
            # 对话记录随案例保存
            status, data = self.json_call(f"/api/cases/{cid}/ai", "PUT", {"messages": [{"role": "user", "content": "问", "ts": "2026-12-19T01:00:00Z"}, {"role": "assistant", "content": "答", "ts": "2026-12-19T01:00:03Z"}]})
            self.assertEqual(status, 200)
            status, data = self.json_call(f"/api/cases/{cid}/ai")
            self.assertEqual(status, 200)
            self.assertEqual([m["role"] for m in data["messages"]], ["user", "assistant"])
            self.assertNotIn(FAKE_KEY, json.dumps(data))
            # 坏 Key：上游错误脱敏，不把 Key 回显给浏览器或写进轨迹
            status, data = self.json_call("/api/ai/providers", "POST", {"name": "坏 Key", "base_url": base_url, "api_key": "sk-bad-secret-5678", "model": "demo-model"})
            self.assertEqual(status, 200)
            bad_id = data["provider"]["id"]
            status, data = self.json_call("/api/ai/chat", "POST", {"provider_id": bad_id, "case_id": cid, "messages": [{"role": "user", "content": "test"}]})
            self.assertEqual(status, 502)
            self.assertNotIn("sk-bad-secret-5678", data.get("error", ""))
            trail_text = (self.home / "cases" / cid / "trail.jsonl").read_text(encoding="utf-8")
            self.assertNotIn(FAKE_KEY, trail_text)
            self.assertNotIn("sk-bad-secret-5678", trail_text)
            # 非法 URL 本地校验 400
            status, data = self.json_call("/api/ai/providers", "POST", {"name": "坏 URL", "base_url": "javascript:alert(1)", "model": "m"})
            self.assertEqual(status, 400)
            status, data = self.json_call(f"/api/ai/providers/{bad_id}", "DELETE")
            self.assertEqual(status, 200)
            self.assertEqual(len(data["providers"]), 1)
        finally:
            fake.shutdown()
            fake.server_close()
            fake_thread.join(timeout=5)

    def test_ops_http_flow(self) -> None:
        status, kb = self.json_call("/api/ops/knowledge")
        self.assertEqual(status, 200)
        self.assertEqual(len(kb["domains"]), 12)
        status, case = self.json_call("/api/cases", "POST", {"name": "运维 HTTP 项目", "mode": "ops", "scope_file": "config/scope.lab.yaml", "settings_file": "tests/lab_settings.yaml"})
        self.assertEqual(status, 200)
        self.assertEqual(case["mode"], "ops")
        cid = case["id"]
        status, data = self.json_call(f"/api/cases/{cid}", "PATCH", {"mode": "vuln"})
        self.assertEqual(status, 200)
        self.assertEqual(data["mode"], "vuln")
        status, data = self.json_call(f"/api/cases/{cid}", "PATCH", {"mode": "ops"})
        self.assertEqual(data["mode"], "ops")
        status, data = self.json_call("/api/cases", "POST", {"name": "坏模式", "mode": "bad"})
        self.assertEqual(status, 400)

        status, data = self.json_call(f"/api/cases/{cid}/assets", "POST", {"url": "https://ops.example.test/", "label": "运维入口", "owner": "张三", "environment": "生产", "criticality": "核心", "backup": "已启用", "monitoring": "已启用"})
        self.assertEqual(status, 200)
        asset_id = data["asset"]["id"]
        status, data = self.json_call(f"/api/cases/{cid}/assets/{asset_id}", "PATCH", {"owner": "李四", "criticality": "重要", "exposure": "公网"})
        self.assertEqual(status, 200)
        self.assertEqual(data["asset"]["owner"], "李四")
        self.assertEqual(data["node"]["title"], "运维入口")
        status, data = self.json_call(f"/api/cases/{cid}/assets/{asset_id}", "PATCH", {"environment": "月球"})
        self.assertEqual(status, 400)

        status, data = self.json_call(f"/api/cases/{cid}/ops")
        self.assertEqual(status, 200)
        self.assertEqual(len(data["checks"]), 36)
        self.assertEqual(data["issues"], [])
        self.assertEqual(data["summary"]["assets_owned"], 1)
        check_path = "/api/cases/" + cid + "/ops/checks/" + urllib.parse.quote("asset:inventory", safe="")
        status, data = self.json_call(check_path, "PATCH", {"status": "issue", "note": "缺少版本字段", "asset": "运维入口"})
        self.assertEqual(status, 200)
        self.assertEqual(data["check"]["status"], "issue")
        self.assertEqual(data["summary"]["checks_issue"], 1)

        status, data = self.json_call(f"/api/cases/{cid}/ops/issues", "POST", {"title": "运维整改 HTTP 测试", "category": "资产与配置管理", "priority": "P1", "severity": "high", "status": "待修复", "owner": "李四", "problem": "资产台账缺少版本", "evidence": "巡检记录"})
        self.assertEqual(status, 200)
        iid = data["issue"]["id"]
        self.assertEqual(data["issue"]["gates_done"], 0)
        gates = {**{f"g{i}": True for i in range(1, 9)}, "note": "HTTP 测试闭环"}
        status, data = self.json_call(f"/api/cases/{cid}/ops/issues/{iid}", "PATCH", {"impact": "影响补丁排期与追责", "root_cause": "登记流程未强制版本字段", "change_impact": "低峰窗口更新登记流程，不影响现网", "remediation_goal": "台账补齐版本字段", "remediation_steps": ["确认版本", "更新台账", "复核"], "rollback_plan": "回退台账导入前快照", "validation_plan": "抽查版本字段与现网一致", "verification_result": "测试环境抽查通过", "sustainment": "上线流程增加版本必填", "gates": gates, "status": "已完成"})
        self.assertEqual(status, 200)
        self.assertEqual(data["issue"]["completeness_pct"], 100)
        status, data = self.json_call(f"/api/cases/{cid}/ops")
        self.assertEqual(status, 200)
        self.assertEqual(len(data["issues"]), 1)
        self.assertEqual(data["summary"]["checks_issue"], 1)
        self.assertEqual(data["summary"]["closed_issues"], 1)
        self.assertIn("HTTP 测试闭环", data["issues"][0]["report"])
        status, hdrs, raw = self.call(f"/api/cases/{cid}/ops/issues/{iid}/report")
        self.assertEqual(status, 200)
        self.assertIn("text/markdown", hdrs.get("Content-Type", ""))
        self.assertIn("运维整改 HTTP 测试", raw.decode("utf-8"))
        status, data = self.json_call(f"/api/cases/{cid}/ops/issues/{iid}", "DELETE")
        self.assertEqual(status, 200)
        status, data = self.json_call(f"/api/cases/{cid}/ops")
        self.assertEqual(data["issues"], [])

    def test_bridge_execute(self) -> None:
        case = self.new_case()
        cid = case["id"]
        res = bridge_execute(self.svc, {"action": "record", "case_id": cid, "title": "来自 DSH 的记录", "detail": "F: ...", "node_type": "note"})
        self.assertTrue(res["ok"])
        self.assertEqual(res["node"]["type"], "note")
        res = bridge_execute(self.svc, {"action": "playbook.search", "query": "GraphQL", "kind": "techniques", "limit": 5})
        self.assertTrue(res["ok"])
        self.assertTrue(any(t["id"] == "graphql-api" for t in res["techniques"]))
        res = bridge_execute(self.svc, {"action": "vuln.create", "case_id": cid, "fields": {"title": "DSH 草稿", "severity": "info"}})
        self.assertTrue(res["ok"])
        vid = res["vuln"]["meta"]["id"]
        res = bridge_execute(self.svc, {"action": "vuln.update", "case_id": cid, "vuln_id": vid, "fields": {"impact": "已填写影响"}})
        self.assertTrue(res["ok"])
        res = bridge_execute(self.svc, {"action": "vuln.generate", "case_id": cid, "vuln_id": vid, "template": "standard"})
        self.assertTrue(res["ok"])
        self.assertIn("已填写影响", res["vuln"]["report"])
        res = bridge_execute(self.svc, {"action": "overview"})
        self.assertTrue(res["ok"])
        self.assertGreaterEqual(len(res["cases"]), 1)
        with self.assertRaises(StudioError):
            bridge_execute(self.svc, {"action": "no_such_action"})


if __name__ == "__main__":
    unittest.main()
