# -*- coding: utf-8 -*-
"""SRC Studio 浏览器冒烟 + 截图（可选，开发验证用）。

用法：python tools/verify_studio_ui.py [截图输出目录]
需要：pip install playwright；python -m playwright install chromium（或本机已有浏览器）
"""
from __future__ import annotations

import io
import json
import shutil
import sys
import tempfile
import threading
import time
import zipfile
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from src_studio.server import create_server
from src_studio.service import StudioService
from tests.test_studio import FAKE_KEY, start_fake_openai


def make_fake_run(base: Path) -> Path:
    run = base / "ui-demo-run"
    run.mkdir(parents=True, exist_ok=True)
    data = {
        "run_id": "ui-demo-run",
        "project": "UI 演示项目",
        "started_at": "2026-12-19 12:00:00",
        "finished_at": "2026-12-19 12:00:42",
        "targets": ["https://pay.example.test/"],
        "lives": [
            {"url": "https://pay.example.test/", "host": "pay.example.test", "status": 200, "title": "统一支付平台", "server": "nginx", "tech": "Vue", "redirect": ""},
            {"url": "https://pay.example.test/api/", "host": "pay.example.test", "status": 401, "title": "401", "server": "nginx", "tech": "", "redirect": ""},
        ],
        "findings": [
            {"check_id": "exposure", "title": "运行时配置接口可匿名读取（示例线索）", "severity": "high", "url": "https://pay.example.test/api/config", "evidence": "示例结构：activeProfiles / upload.maxSize（仅用于 UI 联调）", "description": "自动规则命中，需人工最小验证。", "confidence": "medium"},
            {"check_id": "swagger", "title": "接口文档暴露（示例线索）", "severity": "medium", "url": "https://pay.example.test/swagger-ui.html", "evidence": "示例结构：paths 列表", "description": "仅线索，不等同于漏洞。", "confidence": "medium"},
        ],
        "stats": {"high": 1, "medium": 1},
    }
    (run / "run.json").write_text(json.dumps(data, ensure_ascii=False, indent=2), encoding="utf-8")
    (run / "report.html").write_text("<!doctype html><meta charset='utf-8'><h1>UI 演示运行报告</h1><p>仅为联调数据，非真实目标。</p>", encoding="utf-8")
    return run


def main() -> int:
    out_dir = Path(sys.argv[1]).resolve() if len(sys.argv) > 1 else ROOT / "docs" / "images"
    out_dir.mkdir(parents=True, exist_ok=True)
    tmp = Path(tempfile.mkdtemp(prefix="src-studio-ui-"))
    home = tmp / "studio"
    svc = StudioService(home=home, project=ROOT)
    httpd, token, url = create_server(home=home, project=ROOT, service=svc)
    port = int(httpd.server_address[1])
    thread = threading.Thread(target=httpd.serve_forever, kwargs={"poll_interval": 0.05}, daemon=True)
    thread.start()
    fake_run = make_fake_run(tmp / "fake-run")
    fake_ai, fake_ai_port, fake_ai_thread = start_fake_openai()
    errors: list[str] = []
    failed_requests: list[str] = []
    downloads = tmp / "downloads"
    downloads.mkdir()

    try:
        from playwright.sync_api import sync_playwright
        with sync_playwright() as p:
            browser = p.chromium.launch(headless=True)
            context = browser.new_context(viewport={"width": 1440, "height": 960}, accept_downloads=True, locale="zh-CN", bypass_csp=True)
            page = context.new_page()
            page.on("pageerror", lambda exc: errors.append(f"pageerror: {exc}"))
            page.on("console", lambda msg: errors.append(f"console: {msg.text}") if msg.type == "error" else None)
            page.on("response", lambda res: failed_requests.append(f"{res.status} {res.url}") if res.status >= 400 else None)
            page.on("dialog", lambda d: d.accept())
            page.goto(url, wait_until="networkidle")
            page.wait_for_selector("#shell:not(.hidden)", timeout=15000)
            page.screenshot(path=str(out_dir / "01-welcome.png"), full_page=False)
            print("welcome ok")

            # 新建项目
            page.click('[data-action="new-case"]')
            page.wait_for_selector("#new-case-form")
            page.fill("#nc-name", "演示 SRC 项目 · 授权研究")
            page.select_option("#nc-platform", "EDUSRC")
            page.fill("#nc-scope", "config/scope.lab.yaml")
            page.fill("#nc-window", "2026-12-19 10:00 ~ 2026-12-25 18:00")
            page.fill("#nc-qps", "5")
            page.fill("#nc-scope-note", "本案例仅用于本地 UI 联调；真实项目请填写授权依据、归属证据与时间窗。")
            page.fill("#nc-accounts", "两个自控账号 A/B（仅用于示例说明）")
            page.click("#nc-create")
            page.wait_for_selector(".hero h2", timeout=10000)
            page.wait_for_timeout(500)
            print("case created")

            # 总览快速记录
            page.fill("#ov-note-title", "假设：查询接口可能未校验对象归属")
            page.select_option("#ov-note-type", "hypothesis")
            page.fill("#ov-note-detail", "若 A 会话只读访问 B 的自控对象并返回非公开字段，则存在水平越权；证伪：403/空结构。")
            page.click("#ov-note-save")
            page.wait_for_timeout(600)

            # 资产：Scope Check + 干跑 + 导入运行
            page.click('[data-nav="assets"]')
            page.wait_for_selector("#scope-check-input")
            page.fill("#scope-check-input", "http://127.0.0.1:18080/")
            page.click("#scope-check-btn")
            page.wait_for_timeout(400)
            assert "在授权范围内" in page.inner_text("#scope-check-result"), page.inner_text("#scope-check-result")
            page.fill("#scan-targets", "http://127.0.0.1:18080/")
            page.click("#scan-dry")
            page.wait_for_selector(".job-card", timeout=10000)
            page.wait_for_function("document.querySelector('.job-card') && /完成|失败/.test(document.querySelector('.job-card').innerText)", timeout=45000)
            page.fill("#import-run-dir", str(fake_run))
            page.click("#import-run-btn")
            page.wait_for_timeout(900)
            assert "ui-demo-run" in page.inner_text("#runs-panel"), page.inner_text("#runs-panel")[:300]
            page.screenshot(path=str(out_dir / "02-assets.png"), full_page=False)
            print("assets ok")

            # 研究台（含导入后的图谱）
            page.click('[data-nav="research"]')
            page.wait_for_selector("#graph-stage .gnode")
            page.wait_for_timeout(400)
            page.fill("#quick-title", "资产：统一支付入口")
            page.select_option("#quick-type", "asset")
            page.click("#quick-save")
            page.wait_for_timeout(700)
            # 选中一个节点并连线
            page.click('.gnode:has-text("资产：统一支付入口")')
            page.wait_for_selector("#node-save")
            target_value = page.eval_on_selector("#edge-target", "el => el.options.length ? el.options[0].value : ''")
            if target_value:
                page.select_option("#edge-target", target_value)
                page.fill("#edge-label", "待验证入口")
                page.click("#edge-add")
                page.wait_for_timeout(700)
            # 选中导入线索节点展示检查器
            page.click('.gnode.type-finding')
            page.wait_for_selector("#node-save")
            page.wait_for_timeout(300)
            page.wait_for_function("document.querySelectorAll('.toast').length === 0", timeout=7000)
            page.screenshot(path=str(out_dir / "03-research.png"), full_page=False)
            print("research ok")

            # 手法库
            page.click('[data-nav="playbook"]')
            page.wait_for_selector(".technique-card")
            page.fill("#pb-search", "actuator")
            page.wait_for_timeout(250)
            assert page.locator(".technique-card").count() >= 1
            page.wait_for_function("document.querySelectorAll('.toast').length === 0", timeout=7000)
            page.screenshot(path=str(out_dir / "04-playbook.png"), full_page=False)
            page.click('[data-pb-tab="bottlenecks"]')
            page.fill("#pb-search", "401")
            page.wait_for_timeout(250)
            assert page.locator(".technique-card").count() >= 1
            page.locator(".technique-card").first.click()
            page.wait_for_timeout(200)
            page.click('[data-pb-tab="queries"]')
            page.fill("#pb-search", "")
            page.wait_for_selector(".query-card")
            page.locator(".query-card").first.click()
            page.wait_for_timeout(200)
            print("playbook ok")

            # 工作流
            page.click('[data-nav="workflows"]')
            page.wait_for_selector(".markdown h1", timeout=10000)
            page.screenshot(path=str(out_dir / "05-workflows.png"), full_page=False)
            print("workflow ok")

            # 大模型配置（OpenAI 兼容）：URL + API Key + 模型；Key 不回显
            page.click('[data-nav="settings"]')
            page.wait_for_selector("#ai-add-provider")
            page.locator("#ai-add-provider").scroll_into_view_if_needed()
            page.wait_for_timeout(250)
            page.screenshot(path=str(out_dir / "11-settings-ai.png"), full_page=False)
            page.click("#ai-add-provider")
            page.wait_for_selector("#provider-form")
            page.fill("#pv-name", "演示模型（OpenAI 兼容）")
            page.fill("#pv-base", f"http://127.0.0.1:{fake_ai_port}/v1")
            page.fill("#pv-key", FAKE_KEY)
            page.click("#pv-fetch-models")
            page.wait_for_function("document.querySelector('#pv-status') && document.querySelector('#pv-status').textContent.includes('连接成功')", timeout=10000)
            assert page.input_value("#pv-model") == "fake-model", page.input_value("#pv-model")
            page.click("#pv-save")
            page.wait_for_selector("[data-ai-test]", timeout=10000)
            page.wait_for_timeout(400)
            assert FAKE_KEY not in page.content(), "API Key leaked into DOM"
            page.click("[data-ai-test]")
            page.wait_for_function("document.querySelector('.provider-status') && document.querySelector('.provider-status').textContent.includes('连接成功')", timeout=10000)
            page.wait_for_timeout(300)
            assert FAKE_KEY not in page.content(), "API Key leaked into DOM after test"
            page.locator("#ai-add-provider").scroll_into_view_if_needed()
            page.wait_for_timeout(200)
            page.screenshot(path=str(out_dir / "11-settings-ai.png"), full_page=False)
            print("ai settings ok")

            # AI 助手：带项目上下文对话并记入研究台
            page.click('[data-nav="ai"]')
            page.wait_for_selector(".ai-layout", timeout=10000)
            page.wait_for_timeout(300)
            page.fill("#ai-input", "请按 9 问门审视当前研究状态，并给出下一步最小动作。")
            page.click("#ai-send")
            page.wait_for_selector(".ai-msg.assistant:has-text('演示答复')", timeout=15000)
            page.wait_for_timeout(500)
            assert fake_ai.requests, "fake model was not called"
            sent = fake_ai.requests[-1]["body"]
            assert sent["model"] == "fake-model", sent.get("model")
            assert any("演示 SRC 项目" in m.get("content", "") for m in sent["messages"] if m["role"] == "system"), "case context missing"
            assert FAKE_KEY not in page.content(), "API Key leaked into AI chat DOM"
            page.wait_for_function("document.querySelectorAll('.toast').length === 0", timeout=8000)
            page.screenshot(path=str(out_dir / "12-ai-chat.png"), full_page=False)
            page.locator("[data-ai-save-msg]").last.click()
            page.wait_for_selector(".toast:has-text('已记入研究台')", timeout=8000)
            page.wait_for_timeout(300)
            page.screenshot(path=str(out_dir / "13-ai-saved.png"), full_page=False)
            print("ai chat ok")

            # 漏洞包：新建、填写、生成
            page.click('[data-nav="vault"]')
            page.wait_for_selector('[data-action="new-vuln"]')
            page.click('[data-action="new-vuln"]')
            page.wait_for_selector("#new-vuln-form")
            page.fill("#nv-title", "演示支付平台配置接口未授权访问（中危）")
            page.fill("#nv-type", "未授权访问")
            page.select_option("#nv-severity", "medium")
            page.select_option("#nv-template", "standard")
            page.fill("#nv-asset", "统一支付平台（UI 演示）")
            page.fill("#nv-asset-url", "https://pay.example.test/api/config")
            page.click("#nv-create")
            page.wait_for_selector("#vuln-form", timeout=10000)
            page.fill('[name="impact"]', "匿名用户可只读访问示例配置接口，返回结构与运行配置相关的字段（演示数据，未对真实目标验证）。")
            page.fill('[name="affected_scope"]', "匿名可访问面（仅演示）")
            page.fill('[name="precondition"]', "无需登录")
            page.fill('[name="environment"]', "Windows 11 + Chrome 124 + 演示数据")
            page.fill('[name="repro_steps"]', "打开演示环境的 /api/config 页面\n未登录直接发起 GET 请求\n观察响应结构与附件 request-1.txt")
            page.fill('[name="expected"]', "应要求登录或返回 401/403")
            page.fill('[name="actual"]', "演示响应 200，含配置结构字段（见附件与原始截图）")
            page.fill('[name="accounts"]', "匿名；演示数据不涉及真实账号")
            page.fill('[name="root_cause"]', "演示：示例接口缺少鉴权中间件；真实报告请填实际观察到的根因证据。")
            page.fill('[name="remediation"]', "为 /api/config 增加登录与角色校验；返回字段最小化；补充回归测试。")
            page.fill('[name="facts"]', "F：匿名 GET /api/config 返回 200，含配置结构字段（demo）\nF：对照接口返回 401（demo）")
            page.fill('[name="inferences"]', "I：该只读接口未要求登录，越过匿名/登录信任边界（基于上述演示 F）")
            page.fill('[name="manual_repro"]', "演示：提交人需按步骤独立复现并填写真实环境、时间与结论。")
            page.fill('[name="ai_usage"]', "演示：AI 仅辅助整理结构化字段与报告排版，未代替人工复现。")
            page.fill('[name="timeline_note"]', "完成最小只读验证即停；未批量、未写入、未留存真实数据。")
            page.fill('[name="discovered_at"]', "2026-12-19")
            page.click("#vuln-save")
            page.wait_for_timeout(700)
            page.click("#vuln-generate")
            page.wait_for_selector("#report-editor", timeout=10000)
            page.wait_for_timeout(400)
            page.screenshot(path=str(out_dir / "06-vuln-report.png"), full_page=False)
            print("report ok")

            # 证据：txt 上传 + 浏览器原始截图（PNG/JPEG）
            txt = tmp / "request-1.txt"
            txt.write_text("REQUEST\nGET /api/config HTTP/1.1\nHost: pay.example.test\n\nRESPONSE\nHTTP/1.1 200 OK\nContent-Type: application/json\n\n{\"activeProfiles\":[\"demo\"],\"upload\":{\"maxSize\":\"demo\"}}\n", encoding="utf-8")
            page.click('[data-vtab="evidence"]')
            page.wait_for_selector("#txt-file", state="attached")
            page.set_input_files("#txt-file", str(txt))
            page.wait_for_timeout(900)
            # 采集当前真实页面的两张原始截图（作为上传样本）
            shot_png = tmp / "001-browser-original.png"
            shot_jpg = tmp / "002-browser-original.jpg"
            page.screenshot(path=str(shot_png), type="png")
            page.screenshot(path=str(shot_jpg), type="jpeg", quality=92)
            # 截图操作后可能停留在 evidence tab
            page.wait_for_selector("#shot-file", state="attached")
            page.fill("#shot-source", "https://pay.example.test/api/config")
            page.set_input_files("#shot-file", [str(shot_png), str(shot_jpg)])
            page.wait_for_timeout(1500)
            page.wait_for_function("Array.from(document.querySelectorAll('img.shot-thumb')).length >= 2 && Array.from(document.querySelectorAll('img.shot-thumb')).every(i => i.complete && i.naturalWidth > 0)", timeout=15000)
            assert "可匿名读取" in page.content() or "request-1.txt" in page.inner_text("body")
            page.click("#vuln-verify")
            page.wait_for_timeout(900)
            page.wait_for_function("document.querySelectorAll('.toast').length === 0", timeout=7000)
            page.screenshot(path=str(out_dir / "07-vuln-evidence.png"), full_page=False)
            print("evidence ok")

            # 9 问门
            page.click('[data-vtab="qa"]')
            page.wait_for_selector('[data-qa="q1"]')
            for box in page.locator("[data-qa]").all():
                box.check()
            page.fill("#qa-note", "演示数据：9 问自检全部通过，仍需人工复核。")
            page.click("#qa-save")
            page.wait_for_timeout(700)
            page.screenshot(path=str(out_dir / "08-vuln-qa.png"), full_page=False)
            print("qa ok")

            # 导出
            with page.expect_download(timeout=15000) as dl:
                page.click("#vuln-export")
            download = dl.value
            zip_path = downloads / download.suggested_filename
            download.save_as(str(zip_path))
            with zipfile.ZipFile(zip_path) as zf:
                names = zf.namelist()
            print("export:", zip_path.name, "entries:", names)
            assert any(n.endswith("/report.md") for n in names)
            assert any(n.endswith("/attachments/request-1.txt") for n in names)
            assert any(n.endswith(".png") for n in names) and any(n.endswith(".jpg") for n in names)

            # 总览最终截图 + 漏洞仓列表
            page.click('[data-nav="vault"]')
            page.wait_for_selector(".vuln-card")
            page.screenshot(path=str(out_dir / "09-vault.png"), full_page=False)
            page.click('[data-nav="overview"]')
            page.wait_for_timeout(500)
            page.wait_for_function("document.querySelectorAll('.toast').length === 0", timeout=9000)
            page.screenshot(path=str(out_dir / "10-overview.png"), full_page=False)

            # 运维版：切换模式、资产台账、基线巡检、整改项、8 门闭环、报告、运维知识库
            page.click('#mode-switch [data-mode="ops"]')
            page.wait_for_selector('#mode-switch [data-mode="ops"].active')
            page.wait_for_selector('.hero-kicker:has-text("OPS MODE")', timeout=10000)
            page.wait_for_timeout(400)
            page.click('[data-nav="ops_assets"]')
            page.wait_for_selector('#ops-asset-add')
            page.wait_for_selector('#ops-checks-container')
            page.click('#ops-asset-add')
            page.wait_for_selector('#ops-asset-form')
            page.fill('#oa-url', 'https://ops.example.test/')
            page.fill('#oa-label', '运维演示：统一支付平台')
            page.fill('#oa-owner', '张三')
            page.select_option('#oa-environment', '生产')
            page.select_option('#oa-criticality', '核心')
            page.select_option('#oa-exposure', '公网')
            page.select_option('#oa-backup', '已启用')
            page.select_option('#oa-monitoring', '已启用')
            page.fill('#oa-stack', 'Nginx + Spring Boot')
            page.fill('#oa-version', '3.2.1')
            page.fill('#oa-last-checked', '2026-12-19')
            page.fill('#oa-ops-note', '演示数据：用于验证运维版资产台账字段')
            page.click('#oa-save')
            page.wait_for_selector('#ops-asset-form', state='detached', timeout=10000)
            page.wait_for_selector('#ops-assets-body:has-text("运维演示：统一支付平台")', timeout=10000)
            # 基线巡检：保存异常项并转为整改项
            check_row = page.locator('[data-ops-check-row="asset:inventory"]')
            check_row.locator('[data-ops-check-status]').select_option('issue')
            check_row.locator('[data-ops-check-asset]').fill('运维演示：统一支付平台')
            check_row.locator('[data-ops-check-note]').fill('缺少版本字段与负责人复核记录（演示）')
            check_row.locator('[data-ops-check-save]').click()
            page.wait_for_selector('[data-ops-check-row="asset:inventory"] [data-ops-check-to-issue]', timeout=10000)
            page.locator('[data-ops-check-row="asset:inventory"] [data-ops-check-to-issue]').click()
            page.wait_for_selector('#ops-new-issue-form')
            assert '缺少版本字段' in page.input_value('#oi-problem')
            page.select_option('#oi-priority', 'P1')
            page.fill('#oi-owner', '李四')
            page.fill('#oi-due', '2026-12-31')
            page.click('#oi-create')
            page.wait_for_selector('#ops-issue-form', timeout=10000)
            issue_form = page.locator('#ops-issue-form')
            issue_form.locator('[name="impact"]').fill('资产台账缺少版本与责任人复核，影响漏洞影响评估、补丁排期与追责（演示）。')
            issue_form.locator('[name="root_cause"]').fill('登记流程只收集 URL，未把负责人/版本/关键度设为必填（演示）。')
            issue_form.locator('[name="remediation_goal"]').fill('补齐资产负责人、版本与关键度；新资产登记表单设为必填；抽查 10 项台账与现网一致。')
            issue_form.locator('[name="remediation_steps"]').fill('导出核心资产清单并确认复核人\n在低峰窗口补录版本、负责人与关键度\n更新资产登记流程并配置必填校验\n抽查 10 项资产并复核巡检状态')
            issue_form.locator('[name="change_impact"]').fill('低峰窗口 22:00-22:30；只更新台账与登记流程，不修改现网配置；审批人：运维负责人（演示）。')
            issue_form.locator('[name="rollback_plan"]').fill('使用变更前台账快照与流程配置备份恢复；回滚后重新核对 10 项样例并通知值班（演示）。')
            issue_form.locator('[name="validation_plan"]').fill('抽查 10 项资产的负责人、版本、关键度与备份/监控字段；新登记表单缺少必填项时无法提交。')
            issue_form.locator('[name="verification_result"]').fill('2026-12-19 隔离环境复测：10/10 字段齐全，表单必填校验生效（演示）。')
            issue_form.locator('[name="sustainment"]').fill('将资产字段纳入上线检查与季度盘点；每月抽查；把登记完整度接入运维总览（演示）。')
            issue_form.locator('[name="status"]').select_option('已完成')
            for box in page.locator('[data-ops-gate]').all():
                box.check()
            page.fill('#ops-gate-note', '演示闭环：8 门已确认，复测通过')
            page.click('#ops-issue-save-bottom')
            page.wait_for_selector('.toast:has-text("整改单已保存")', timeout=10000)
            page.wait_for_selector('#ops-issue-detail:has-text("8/8")', timeout=10000)
            page.wait_for_function("document.querySelectorAll('.toast').length === 0", timeout=9000)
            page.screenshot(path=str(out_dir / "15-ops-risk.png"), full_page=False)
            # 预览整改单并下载 Markdown
            page.click('#ops-issue-preview')
            page.wait_for_selector('#modal-root .markdown')
            page.wait_for_timeout(300)
            report_preview = page.inner_text('#modal-root .markdown')
            assert '闭环进度：8/8（100%）' in report_preview, report_preview[:400]
            assert '长期加固与复盘' in report_preview
            page.screenshot(path=str(out_dir / "16-ops-report.png"), full_page=False)
            page.click('#ops-report-close')
            with page.expect_download(timeout=15000) as dl:
                page.click('#ops-issue-download')
            md_download = dl.value
            md_path = downloads / md_download.suggested_filename
            md_download.save_as(str(md_path))
            assert md_path.read_text(encoding='utf-8').startswith('# ') and '整改闭环自检' in md_path.read_text(encoding='utf-8')
            print("ops risk/report ok:", md_path.name)
            # 运维总览 / 资产巡检 / 运维知识库
            page.click('[data-nav="ops_assets"]')
            page.wait_for_selector('#ops-asset-add')
            page.wait_for_function("document.querySelectorAll('.toast').length === 0", timeout=9000)
            page.screenshot(path=str(out_dir / "17-ops-assets.png"), full_page=False)
            page.click('[data-nav="ops"]')
            page.wait_for_selector('.stat-grid.ops')
            page.wait_for_function("document.querySelectorAll('.toast').length === 0", timeout=9000)
            overview_text = page.inner_text('#view')
            assert '平均闭环' in overview_text and '逾期整改' in overview_text
            page.screenshot(path=str(out_dir / "14-ops-overview.png"), full_page=False)
            page.click('[data-nav="ops_playbook"]')
            page.wait_for_selector('.domain-card')
            page.fill('#ops-kb-search', 'MFA')
            page.wait_for_timeout(300)
            assert page.locator('.domain-card').count() >= 1
            page.locator('.domain-card').first.click()
            page.wait_for_timeout(250)
            page.screenshot(path=str(out_dir / "18-ops-playbook.png"), full_page=False)
            # 刷新页面：验证项目模式、当前视图与运维数据持久化
            page.reload(wait_until="networkidle")
            page.wait_for_selector('#shell:not(.hidden)', timeout=15000)
            page.wait_for_selector('#mode-switch [data-mode="ops"].active', timeout=10000)
            page.wait_for_selector('[data-nav="ops_risks"]', timeout=10000)
            page.wait_for_selector('#ops-kb-search', timeout=10000)
            # 切回漏洞版，验证数据与页面仍可用
            page.click('#mode-switch [data-mode="vuln"]')
            page.wait_for_selector('#mode-switch [data-mode="vuln"].active')
            page.wait_for_selector('[data-nav="vault"]')
            page.wait_for_timeout(300)
            print("ops mode ok")

            browser.close()
    finally:
        httpd.shutdown()
        httpd.server_close()
        thread.join(timeout=5)
        fake_ai.shutdown()
        fake_ai.server_close()
        fake_ai_thread.join(timeout=5)
        try:
            shutil.rmtree(tmp, ignore_errors=True)
        except OSError:
            pass

    # 忽略 favicon.ico 等无关 404（如出现）
    browser_errors = [e for e in errors if "favicon" not in e.lower()]
    if browser_errors:
        print("BROWSER ERRORS:")
        for e in browser_errors:
            print(" ", e)
    if failed_requests:
        print("BAD RESPONSES:", failed_requests[:10])
    print("UI smoke complete; errors:", len(browser_errors), "bad responses:", len(failed_requests))
    return 1 if browser_errors else 0


if __name__ == "__main__":
    raise SystemExit(main())
