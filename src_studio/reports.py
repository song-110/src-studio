"""漏洞报告模板：标准七段 / EDUSRC / OSRC 六章。

生成器只写用户已经填写的事实；缺失项一律占位，不编造请求、响应、影响或复现结果。
"""
from __future__ import annotations

import re
from typing import Any

SEVERITY_LABEL = {
    "critical": "严重",
    "high": "高危",
    "medium": "中危",
    "low": "低危",
    "info": "信息",
}
SEVERITIES = list(SEVERITY_LABEL.keys())
VULN_STATUSES = ["线索", "验证中", "可提交", "已提交", "放弃"]
TEMPLATES = ["standard", "edusrc", "osrc"]
TEMPLATE_LABEL = {"standard": "标准七段", "edusrc": "EDUSRC / 补天", "osrc": "OSRC 六章"}

PLACEHOLDER_RE = re.compile(r"【待补充：[^】]+】")


def ph(what: str, how: str) -> str:
    return f"【待补充：{what}｜取证：{how}】"


def _text(meta: dict[str, Any], key: str) -> str:
    value = meta.get(key, "")
    return str(value).strip() if value is not None else ""


def _or(meta: dict[str, Any], key: str, what: str, how: str) -> str:
    value = _text(meta, key)
    return value if value else ph(what, how)


def _bullets(lines: list[str], placeholder: str | None = None) -> str:
    items = [str(x).strip() for x in lines if str(x).strip()]
    if not items:
        return placeholder or ""
    return "\n".join(f"- {item}" for item in items)


def _numbered(lines: list[str], placeholder: str) -> str:
    items = [str(x).strip() for x in lines if str(x).strip()]
    if not items:
        return placeholder
    out = []
    for i, item in enumerate(items, 1):
        # 多行步骤缩进续行
        parts = item.splitlines()
        out.append(f"{i}. {parts[0]}")
        for extra in parts[1:]:
            out.append(f"   {extra}")
    return "\n".join(out)


def _entry(meta: dict[str, Any]) -> str:
    method = _text(meta, "method").upper()
    endpoint = _text(meta, "endpoint")
    parts = [p for p in (method, endpoint) if p]
    if not parts:
        return ph("请求方法/入口", "从实际请求中填写，例如 GET /api/example")
    return " ".join(parts)


def _attachments_block(meta: dict[str, Any]) -> str:
    items = meta.get("attachments") or []
    lines = []
    for item in items:
        name = str(item.get("name", "")).strip()
        if name:
            lines.append(f"- [{name}](<attachments/{name}>)")
    return "\n".join(lines) if lines else ph(
        "原始请求/响应 txt 附件",
        "把实际请求与响应脱敏后上传到 attachments/request-1.txt、response-1.txt",
    )


def _images_block(meta: dict[str, Any]) -> str:
    items = meta.get("images") or []
    lines = []
    for item in items:
        name = str(item.get("name", "")).strip()
        if name:
            lines.append(f"![{name}](<images/{name}>)")
    return "\n".join(lines) if lines else ph(
        "关键环节原始截图",
        "对真实页面/响应直接截图，按原始 PNG/JPEG 文件入库；禁止合成、占位或二次编辑",
    )


def _facts_block(meta: dict[str, Any]) -> str:
    return _bullets(
        meta.get("facts") or [],
        ph("事实 F", "写实际请求/响应摘要（状态码、关键字段、时间），并绑定附件文件名"),
    )


def _inferences_block(meta: dict[str, Any]) -> str:
    return _bullets(
        meta.get("inferences") or [],
        ph("由事实支撑的推断 I", "只写由 F 按确定规则推出的结论，并指向对应的事实"),
    )


def _hypotheses_block(meta: dict[str, Any]) -> str:
    return _bullets(meta.get("hypotheses") or [])


def _declaration_items(meta: dict[str, Any]) -> list[str]:
    return [
        f"- 发现时间：{_or(meta, 'discovered_at', '发现时间', '填写首次观测到该事实的日期')}",
        f"- 复现环境：{_or(meta, 'environment', '复现环境', '填写操作系统、浏览器/工具版本与网络前提')}",
        f"- 测试账号：{_or(meta, 'accounts', '测试账号说明', '写清自控账号 A/B 的来源与权限；不要写真实凭据')}",
        f"- 人工复现声明：{_or(meta, 'manual_repro', '人工复现声明', '由提交人按步骤独立复现后填写：环境、时间、结论、是否越界')}",
        f"- AI/自动化参与说明：{_or(meta, 'ai_usage', 'AI/自动化参与说明', '如实填写辅助范围；AI/自动化结果不替代人工复现')}",
        f"- 边界与时间线：{_or(meta, 'timeline_note', '测试边界与时间线', '写明最小验证范围、未批量/未写入/未留存及停止点')}",
    ]


def _title(meta: dict[str, Any], prefix: str = "") -> str:
    title = _text(meta, "title") or ph("漏洞标题（资产 + 漏洞类型 + 等级）", "在结构化信息中填写标题")
    if prefix and not title.startswith(prefix):
        title = prefix + title
    return title


def _render_standard(meta: dict[str, Any], edusrc: bool = False) -> str:
    severity = SEVERITY_LABEL.get(_text(meta, "severity"), _text(meta, "severity") or "未定级")
    status = _text(meta, "status") or "线索"
    platform = _text(meta, "platform") or "未填写"
    out: list[str] = []
    out.append(f"# {_title(meta)}")
    out.append("")
    out.append(f"> 等级：{severity} · 状态：{status} · 平台：{platform} · 模板：{'EDUSRC / 补天' if edusrc else '标准七段'}")
    out.append("")
    out.append("## 一、一句话影响")
    out.append("")
    out.append(_or(meta, "impact", "一句话影响", "写清谁能利用、需要什么前置、对哪些对象造成什么具体后果"))
    out.append("")
    out.append("## 二、影响范围")
    out.append("")
    asset = _text(meta, "asset")
    asset_url = _text(meta, "asset_url")
    affected_asset = asset_url or asset
    if asset and asset_url and asset not in asset_url:
        affected_asset = f"{asset}（{asset_url}）"
    out.append(f"- 受影响资产：{affected_asset or ph('受影响资产', '填写授权范围内的资产名称与 URL/端点/模块/包名版本')}")
    out.append(f"- 入口：{_entry(meta)}")
    out.append(f"- 关键参数：{_text(meta, 'param') or ph('关键参数/字段', '从实际请求中填写；没有参数入口则写“无参数/路径参数”')}")
    out.append(f"- 影响对象：{_or(meta, 'affected_scope', '影响对象', '填写受影响角色/用户范围；未知写“范围待确认”')}")
    out.append(f"- 前置条件：{_or(meta, 'precondition', '前置条件', '填写匿名/普通账号/特定业务状态等前提')}")
    out.append("")
    out.append("## 三、复现步骤")
    out.append("")
    out.append(f"> 复现环境：{_or(meta, 'environment', '复现环境', '填写 OS、浏览器/工具版本与网络前提')}")
    out.append("")
    out.append(_numbered(
        [str(x) for x in (meta.get("repro_steps") or [])],
        ph("可照做的复现步骤", "按“准备测试账号/对象 → 发出实际请求 → 观察结果 → 对照请求”写成编号步骤"),
    ))
    expected = _text(meta, "expected")
    actual = _text(meta, "actual")
    if expected or actual:
        out.append("")
        out.append("### 预期结果与实际结果")
        out.append("")
        out.append(f"- 预期结果：{expected or ph('预期结果', '按正常鉴权/业务规则填写预期')}")
        out.append(f"- 实际结果：{actual or ph('实际结果', '只写实际观察到的状态码、字段或差异，并对应 F/附件')}")
    out.append("")
    out.append("## 四、证据")
    out.append("")
    out.append("### 4.1 事实（F）")
    out.append("")
    out.append(_facts_block(meta))
    out.append("")
    out.append("### 4.2 由事实支撑的推断（I）")
    out.append("")
    out.append(_inferences_block(meta))
    out.append("")
    out.append("### 4.3 附件（txt）")
    out.append("")
    out.append(_attachments_block(meta))
    out.append("")
    out.append("### 4.4 原始截图（仅原样本）")
    out.append("")
    out.append(_images_block(meta))
    hyps = _hypotheses_block(meta)
    if hyps:
        out.append("")
        out.append("### 4.5 后续验证计划（假设 H，不作为结论）")
        out.append("")
        out.append(hyps)
    out.append("")
    out.append("## 五、根因分析")
    out.append("")
    out.append(_or(meta, "root_cause", "根因分析", "具体到鉴权/归属校验/参数处理/配置行为，不猜未看到的源码行号"))
    out.append("")
    out.append("## 六、修复建议")
    out.append("")
    out.append(_or(meta, "remediation", "修复建议", "写可执行的代码/配置/中间件修复要点与回归验证方法"))
    out.append("")
    out.append("## 七、时间线与声明")
    out.append("")
    out.extend(_declaration_items(meta))
    out.append("")
    if edusrc:
        out.append("## 八、人工复现与提交前核对")
        out.append("")
        out.append("- [ ] 以上结论由提交人本人独立复现，步骤、数据与实际环境一致")
        out.append("- [ ] 关键请求/响应与真实截图已核对，截图来自真实目标且未经合成或编辑")
        out.append("- [ ] 已查重并对照平台规则，确认不是已知/忽略/范围外问题")
        out.append("- [ ] 所有 `【待补充…】` 已按平台要求补全或处理，敏感信息已脱敏")
        out.append("")
    return "\n".join(out).rstrip() + "\n"


def _find_placeholders(text: str) -> list[str]:
    seen: list[str] = []
    for item in PLACEHOLDER_RE.findall(text or ""):
        if item not in seen:
            seen.append(item)
    return seen


def _render_osrc(meta: dict[str, Any]) -> str:
    out: list[str] = []
    out.append(f"# {_title(meta, prefix='【漏洞盒子】')}")
    out.append("")
    out.append("## 一、漏洞摘要")
    out.append("")
    out.append(f"- 一句话影响：{_or(meta, 'impact', '一句话影响', '写清谁能利用、前置条件与具体后果')}")
    out.append(f"- 触发条件：{_or(meta, 'precondition', '触发条件', '填写匿名/普通账号/特定状态等前提')}")
    out.append(f"- 漏洞类型：{_or(meta, 'vuln_type', '漏洞类型', '填写分类，如未授权访问 / 越权 / 信息泄露')}")
    out.append("")
    out.append("## 二、受影响资产")
    out.append("")
    asset = _text(meta, "asset")
    asset_url = _text(meta, "asset_url")
    out.append(f"- 资产/URL：{asset_url or asset or ph('受影响资产', '填写授权范围内资产名称与 URL')}")
    out.append(f"- 入口：{_entry(meta)}")
    out.append(f"- 关键参数：{_text(meta, 'param') or ph('关键参数/字段', '从实际请求中填写')}")
    out.append(f"- 模块/版本/包名：{_text(meta, 'modules') or ph('模块/版本/包名', '有则写实际观测到的版本或包名；未知写“未确认”，不要猜')}")
    out.append("")
    out.append("## 三、复现手册")
    out.append("")
    out.append("### 1. 测试环境")
    out.append("")
    out.append(_or(meta, "environment", "测试环境", "填写 OS、浏览器/工具版本、账号与网络前提"))
    out.append("")
    out.append("### 2. 操作步骤")
    out.append("")
    out.append(_numbered(
        [str(x) for x in (meta.get("repro_steps") or [])],
        ph("可照做的复现步骤", "按实际操作顺序编写，不写未执行的命令输出"),
    ))
    out.append("")
    out.append("### 3. 预期结果与实际结果")
    out.append("")
    out.append(f"- 预期结果：{_or(meta, 'expected', '预期结果', '按正常规则填写预期状态/数据')}")
    out.append(f"- 实际结果：{_or(meta, 'actual', '实际结果', '只写实际观测到的状态码、字段或差异，并对应下方证据')}")
    out.append("")
    out.append("## 四、附件 POC")
    out.append("")
    out.append("> 审核方不读取附件实体时，关键请求/响应与结论依据必须在本章正文自证。")
    out.append("")
    out.append("### 4.1 事实（F）")
    out.append("")
    out.append(_facts_block(meta))
    out.append("")
    out.append("### 4.2 由事实支撑的推断（I）")
    out.append("")
    out.append(_inferences_block(meta))
    hyps = _hypotheses_block(meta)
    if hyps:
        out.append("")
        out.append("### 4.3 后续验证计划（假设 H，不作为结论）")
        out.append("")
        out.append(hyps)
    out.append("")
    out.append("### 附件与截图对应")
    out.append("")
    out.append("**TXT 附件**")
    out.append("")
    out.append(_attachments_block(meta))
    out.append("")
    out.append("**原始截图**")
    out.append("")
    out.append(_images_block(meta))
    out.append("")
    out.append("## 五、风险影响评估")
    out.append("")
    out.append(f"- 影响对象：{_or(meta, 'affected_scope', '影响对象', '填写受影响角色/范围')}")
    out.append(f"- 影响描述：{_or(meta, 'impact', '风险影响评估', '写已验证的影响，不夸大未验证的后果')}")
    out.append(f"- 根因：{_or(meta, 'root_cause', '根因', '具体到鉴权/归属/配置层')}")
    out.append("")
    out.append("## 六、修复建议")
    out.append("")
    out.append(_or(meta, "remediation", "修复建议", "写具体修复与回归验证方法"))
    out.append("")
    out.extend(_declaration_items(meta))
    out.append("")
    placeholders = _find_placeholders("\n".join(out))
    out.append("---")
    out.append("")
    out.append("## 提交前待替换清单")
    out.append("")
    if placeholders:
        for item in placeholders:
            out.append(f"- [ ] {item}")
        out.append("")
        out.append("以上占位未替换前不可直接提交，提交后 AI 审核会判不通过。")
    else:
        out.append("- 无")
    out.append("")
    return "\n".join(out).rstrip() + "\n"


def render_report(meta: dict[str, Any], template: str | None = None) -> str:
    chosen = template or _text(meta, "template") or "standard"
    if chosen not in TEMPLATES:
        chosen = "standard"
    if chosen == "osrc":
        return _render_osrc(meta)
    return _render_standard(meta, edusrc=(chosen == "edusrc"))


def placeholders(report_text: str) -> list[str]:
    return _find_placeholders(report_text)
