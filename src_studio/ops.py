"""运维版（OPS mode）：全面巡检清单、整改闭环与可验证的修复文档。

数据落在案例目录：
- ops_checks.json   基线巡检结果（按知识库 36 项初始化并合并）
- ops_issues.json   整改项（含 8 个闭环门）
- ops_reports/<id>.md  每项整改单（缺失项保留占位，不编造）
"""
from __future__ import annotations

import json
from datetime import date
from pathlib import Path
from typing import Any

from .reports import SEVERITY_LABEL
from .storage import (
    StudioError,
    atomic_write_json,
    atomic_write_text,
    clean_list,
    human_clean,
    is_valid_id,
    new_id,
    now_iso,
    read_json,
    sanitize_title_folder,
)

CHECK_STATUSES = {"todo": "未检查", "ok": "正常", "issue": "异常", "na": "不适用"}
ISSUE_STATUSES = ["待评估", "待修复", "修复中", "待验证", "已完成", "已接受风险", "已搁置"]
CLOSED_ISSUE_STATUSES = {"已完成", "已接受风险"}
PRIORITIES = ["P0", "P1", "P2", "P3"]
SEVERITY_VALUES = ["", "critical", "high", "medium", "low", "info"]
GATE_DEFS = [
    ("g1", "范围与资产确认", "受影响资产、环境与边界已确认。"),
    ("g2", "根因与影响明确", "现象、影响范围与根因有事实与证据支撑。"),
    ("g3", "修复目标与验收标准", "目标状态、验收口径与完成定义清晰。"),
    ("g4", "变更步骤完整", "实施步骤可执行，包含前置检查、备份与顺序。"),
    ("g5", "变更影响、窗口与审批", "影响评估、变更窗口、通知与审批已确认。"),
    ("g6", "回滚方案", "失败判定、回滚步骤、回滚验证与责任人明确。"),
    ("g7", "验证/复测结果", "按验证方案复测并记录结果，风险已消除或受控。"),
    ("g8", "长期加固与复盘", "监控、基线与流程固化，复盘行动项有责任人与期限。"),
]

ENVIRONMENTS = ["生产", "预发", "测试", "开发", "办公", "未知"]
CRITICALITIES = ["核心", "重要", "一般", "未分级"]
EXPOSURES = ["公网", "内网", "仅登录", "未知"]
BACKUP_STATES = ["已启用", "部分", "未启用", "未知"]
MONITOR_STATES = ["已启用", "部分", "未启用", "未知"]
OPS_ASSET_FIELDS: dict[str, int] = {
    "owner": 120,
    "environment": 20,
    "criticality": 20,
    "exposure": 20,
    "stack": 300,
    "version": 200,
    "os": 200,
    "ip": 120,
    "ports": 300,
    "backup": 20,
    "monitoring": 20,
    "tls": 200,
    "last_checked": 64,
    "ops_note": 2000,
}

ISSUE_LIMITS: dict[str, int] = {
    "title": 240,
    "category": 120,
    "asset": 300,
    "asset_url": 1000,
    "owner": 120,
    "due_date": 64,
    "linked_vuln_id": 100,
    "source": 80,
    "problem": 8000,
    "evidence": 8000,
    "impact": 8000,
    "root_cause": 8000,
    "remediation_goal": 8000,
    "change_impact": 8000,
    "rollback_plan": 8000,
    "validation_plan": 8000,
    "verification_result": 8000,
    "sustainment": 8000,
}


def asset_ops_defaults() -> dict[str, str]:
    return {key: "" for key in OPS_ASSET_FIELDS}


def apply_asset_ops(asset: dict[str, Any], data: dict[str, Any], *, creating: bool = False) -> None:
    """把运维字段写入资产记录（校验枚举），供新增/更新资产共用。"""
    if creating:
        for key in OPS_ASSET_FIELDS:
            asset.setdefault(key, "")
    for key, limit in OPS_ASSET_FIELDS.items():
        if key in data:
            asset[key] = str(data.get(key) or "").strip()[:limit]
    if "environment" in data and asset["environment"] not in ("", *ENVIRONMENTS):
        raise StudioError("环境取值无效（生产/预发/测试/开发/办公/未知）")
    if "criticality" in data and asset["criticality"] not in ("", *CRITICALITIES):
        raise StudioError("关键度取值无效（核心/重要/一般/未分级）")
    if "exposure" in data and asset["exposure"] not in ("", *EXPOSURES):
        raise StudioError("暴露面取值无效（公网/内网/仅登录/未知）")
    if "backup" in data and asset["backup"] not in ("", *BACKUP_STATES):
        raise StudioError("备份状态取值无效")
    if "monitoring" in data and asset["monitoring"] not in ("", *MONITOR_STATES):
        raise StudioError("监控状态取值无效")


def _ph(what: str, how: str) -> str:
    return f"【待补充：{what}｜{how}】"


def _or(value: Any, what: str, how: str) -> str:
    text = str(value or "").strip()
    return text if text else _ph(what, how)


def _bullets(lines: list[str], placeholder: str) -> str:
    items = [str(x).strip() for x in lines if str(x).strip()]
    return "\n".join(f"- {item}" for item in items) if items else placeholder


def _numbered(lines: list[str], placeholder: str) -> str:
    items = [str(x).strip() for x in lines if str(x).strip()]
    if not items:
        return placeholder
    out = []
    for i, item in enumerate(items, 1):
        parts = item.splitlines()
        out.append(f"{i}. {parts[0]}")
        for extra in parts[1:]:
            out.append(f"   {extra}")
    return "\n".join(out)


class OpsService:
    def __init__(self, svc: Any) -> None:
        self.svc = svc
        self._kb_cache: dict[str, Any] | None = None

    # ------------------------------------------------------------------ knowledge
    def knowledge(self) -> dict[str, Any]:
        if self._kb_cache is not None:
            return self._kb_cache
        path = self.svc._resource_path("knowledge/ops.json")
        data = read_json(path, None)
        if not isinstance(data, dict) or not isinstance(data.get("domains"), list):
            raise StudioError("运维版知识库缺失或格式错误：knowledge/ops.json")
        self._kb_cache = data
        return data

    def knowledge_meta(self) -> dict[str, Any]:
        kb = self.knowledge()
        domains = kb.get("domains") or []
        return {
            "domains": len(domains),
            "checks": sum(len(d.get("checks") or []) for d in domains),
            "updated": kb.get("updated", ""),
        }

    def search_knowledge(self, query: str, limit: int = 4) -> list[dict[str, Any]]:
        tokens = [t for t in str(query or "").lower().split() if t]
        out: list[tuple[int, dict[str, Any]]] = []
        for index, domain in enumerate(self.knowledge().get("domains") or []):
            hay = json.dumps(domain, ensure_ascii=False).lower()
            if tokens and not all(tok in hay for tok in tokens):
                continue
            name = str(domain.get("name") or "")
            score = sum(3 for tok in tokens if tok in name.lower()) + len(tokens)
            out.append((score - index * 0.01, domain))
        out.sort(key=lambda x: x[0], reverse=True)
        return [item for _score, item in out[: max(1, int(limit))]]

    def _default_checks(self) -> list[dict[str, Any]]:
        items: list[dict[str, Any]] = []
        for domain in self.knowledge().get("domains") or []:
            domain_id = str(domain.get("id") or "")
            domain_name = str(domain.get("name") or domain_id)
            for check in domain.get("checks") or []:
                cid = f"{domain_id}:{check.get('id')}"
                items.append({
                    "id": cid,
                    "domain_id": domain_id,
                    "domain": domain_name,
                    "title": str(check.get("title") or cid),
                    "detail": str(check.get("detail") or ""),
                    "status": "todo",
                    "asset": "",
                    "note": "",
                    "updated_at": "",
                })
        return items

    # ------------------------------------------------------------------ checks
    def _load_checks(self, cid: str) -> list[dict[str, Any]]:
        path = self.svc._case_file(cid, "ops_checks.json")
        existing = read_json(path, None)
        by_id: dict[str, dict[str, Any]] = {}
        if isinstance(existing, list):
            for item in existing:
                if isinstance(item, dict) and item.get("id"):
                    by_id[str(item["id"])] = item
        defaults = self._default_checks()
        merged: list[dict[str, Any]] = []
        changed = not isinstance(existing, list) or len(existing) != len(defaults)
        for default in defaults:
            old = by_id.get(default["id"])
            if old:
                status = old.get("status") if old.get("status") in CHECK_STATUSES else "todo"
                item = {
                    **default,
                    "status": status,
                    "asset": str(old.get("asset") or "")[:200],
                    "note": str(old.get("note") or "")[:2000],
                    "updated_at": str(old.get("updated_at") or "")[:40],
                }
            else:
                item = default
                changed = True
            merged.append(item)
        if changed:
            atomic_write_json(path, merged)
        return merged

    def get_checks(self, cid: str) -> list[dict[str, Any]]:
        with self.svc._lock:
            return self._load_checks(cid)

    def update_check(self, cid: str, check_id: str, data: dict[str, Any]) -> dict[str, Any]:
        if not isinstance(data, dict):
            raise StudioError("请求格式错误")
        with self.svc._lock:
            checks = self._load_checks(cid)
            item = next((c for c in checks if c.get("id") == check_id), None)
            if item is None:
                raise StudioError("巡检项不存在")
            if "status" in data:
                status = str(data.get("status") or "")
                if status not in CHECK_STATUSES:
                    raise StudioError("巡检状态无效（todo/ok/issue/na）")
                item["status"] = status
            if "asset" in data:
                item["asset"] = human_clean(data.get("asset"), 200).strip()
            if "note" in data:
                item["note"] = human_clean(data.get("note"), 2000).strip()
            item["updated_at"] = now_iso()
            atomic_write_json(self.svc._case_file(cid, "ops_checks.json"), checks)
            self.svc._trail(cid, "ops.check.updated", f"巡检：{item['title']}", f"状态：{CHECK_STATUSES.get(item['status'], item['status'])}" + (f"；资产：{item['asset']}" if item['asset'] else "") + (f"；{item['note']}" if item['note'] else ""))
            return item

    # ------------------------------------------------------------------ issues
    def _load_issues(self, cid: str) -> list[dict[str, Any]]:
        data = read_json(self.svc._case_file(cid, "ops_issues.json"), [])
        return [x for x in data if isinstance(x, dict)] if isinstance(data, list) else []

    def _save_issues(self, cid: str, issues: list[dict[str, Any]]) -> None:
        atomic_write_json(self.svc._case_file(cid, "ops_issues.json"), issues)

    def _bump_case(self, cid: str) -> None:
        case = self.svc._load_case(cid)
        self.svc._save_case(cid, case)

    def _validate_linked_vuln(self, cid: str, vuln_id: str) -> str:
        if not vuln_id:
            return ""
        vulns = self.svc.list_vulnerabilities(cid)
        if not any(v.get("id") == vuln_id for v in vulns):
            raise StudioError("关联的漏洞包不存在")
        return vuln_id

    def _new_issue(self, cid: str, data: dict[str, Any]) -> dict[str, Any]:
        now = now_iso()
        issue: dict[str, Any] = {
            "id": new_id("ops"),
            "title": "",
            "category": "其他",
            "priority": "P2",
            "severity": "",
            "status": "待评估",
            "asset": "",
            "asset_url": "",
            "owner": "",
            "due_date": "",
            "linked_vuln_id": "",
            "source": "manual",
            "problem": "",
            "evidence": "",
            "impact": "",
            "root_cause": "",
            "remediation_goal": "",
            "remediation_steps": [],
            "change_impact": "",
            "rollback_plan": "",
            "validation_plan": "",
            "verification_result": "",
            "sustainment": "",
            "gates": {**{k: False for k, _, _ in GATE_DEFS}, "note": ""},
            "created_at": now,
            "updated_at": now,
        }
        self._apply_issue_fields(cid, issue, data, creating=True)
        return issue

    def _apply_issue_fields(self, cid: str, issue: dict[str, Any], data: dict[str, Any], *, creating: bool = False) -> None:
        if "title" in data or creating:
            title = str(data.get("title") or "").strip()
            if not title and creating:
                raise StudioError("整改项标题不能为空")
            if "title" in data:
                if not title:
                    raise StudioError("整改项标题不能为空")
                issue["title"] = title[:240]
        if "category" in data:
            issue["category"] = (str(data.get("category") or "").strip() or "其他")[:120]
        if "priority" in data:
            priority = str(data.get("priority") or "").strip().upper()
            if priority not in PRIORITIES:
                raise StudioError("优先级无效（P0/P1/P2/P3）")
            issue["priority"] = priority
        if "severity" in data:
            severity = str(data.get("severity") or "").strip().lower()
            if severity not in SEVERITY_VALUES:
                raise StudioError("严重等级无效")
            issue["severity"] = severity
        if "status" in data:
            status = str(data.get("status") or "").strip()
            if status not in ISSUE_STATUSES:
                raise StudioError("整改状态无效")
            issue["status"] = status
        if "linked_vuln_id" in data:
            issue["linked_vuln_id"] = self._validate_linked_vuln(cid, str(data.get("linked_vuln_id") or "").strip())
        for key, limit in ISSUE_LIMITS.items():
            if key in ("title", "linked_vuln_id"):
                continue
            if key in data:
                issue[key] = human_clean(data.get(key), limit).strip()
        if "remediation_steps" in data:
            issue["remediation_steps"] = clean_list(data.get("remediation_steps"), item_limit=2000, max_items=60)
        if "gates" in data and isinstance(data.get("gates"), dict):
            gates = issue.setdefault("gates", {**{k: False for k, _, _ in GATE_DEFS}, "note": ""})
            for key, _title, _desc in GATE_DEFS:
                if key in data["gates"]:
                    gates[key] = bool(data["gates"][key])
            if "note" in data["gates"]:
                gates["note"] = human_clean(data["gates"].get("note"), 4000).strip()
        if issue.get("status") == "已完成":
            gates_done = self._gates_done(issue)
            required_fields = [
                ("problem", "现象"), ("impact", "影响"), ("root_cause", "根因"), ("evidence", "证据"),
                ("remediation_goal", "整改目标"), ("remediation_steps", "整改步骤"),
                ("change_impact", "变更影响/窗口/审批"), ("rollback_plan", "回滚方案"),
                ("validation_plan", "验证方案"), ("verification_result", "验证结果"),
                ("sustainment", "长期加固"), ("owner", "责任人"),
            ]
            missing = []
            for key, label in required_fields:
                value = issue.get(key)
                present = bool(value) if key == "remediation_steps" else bool(str(value or "").strip())
                if not present:
                    missing.append(label)
            if gates_done < len(GATE_DEFS) or missing:
                parts = []
                if gates_done < len(GATE_DEFS):
                    parts.append(f"8 个闭环门已确认 {gates_done}/{len(GATE_DEFS)}")
                if missing:
                    parts.append("待补齐：" + "、".join(missing))
                raise StudioError("标记为“已完成”前需完成整改闭环（" + "；".join(parts) + "）")

    def _gates_done(self, issue: dict[str, Any]) -> int:
        gates = issue.get("gates") or {}
        return sum(1 for key, _t, _d in GATE_DEFS if gates.get(key))

    def _render_report(self, cid: str, issue: dict[str, Any]) -> str:
        gates = issue.get("gates") or {}
        done = self._gates_done(issue)
        total = len(GATE_DEFS)
        pct = round(done / total * 100)
        linked = ""
        if issue.get("linked_vuln_id"):
            vulns = self.svc.list_vulnerabilities(cid)
            v = next((x for x in vulns if x.get("id") == issue["linked_vuln_id"]), None)
            linked = f"{issue['linked_vuln_id']}（{v.get('title') if v else '已删除/未知'}）"
        severity = SEVERITY_LABEL.get(issue.get("severity", ""), issue.get("severity") or "未定级")
        out: list[str] = []
        out.append(f"# {issue.get('title') or '未命名整改项'} · 运维整改单")
        out.append("")
        out.append(f"> 优先级：{issue.get('priority', 'P2')} · 严重等级：{severity} · 状态：{issue.get('status', '待评估')} · 分类：{issue.get('category', '其他')}")
        out.append("")
        out.append("## 一、范围与责任人")
        out.append("")
        out.append(f"- 受影响资产：{_or(issue.get('asset'), '受影响资产', '填写资产名称与应用/系统')}")
        out.append(f"- 资产 URL / 位置：{_or(issue.get('asset_url'), '资产 URL/位置', '填写入口 URL、主机或配置路径')}")
        out.append(f"- 责任人：{_or(issue.get('owner'), '整改责任人', '填写技术负责人及复核人')}")
        out.append(f"- 计划完成时间：{_or(issue.get('due_date'), '计划完成时间', '填写日期或整改窗口')}")
        out.append(f"- 来源：{issue.get('source') or 'manual'}；关联漏洞包：{linked or '无'}")
        out.append("")
        out.append("## 二、问题、影响与根因")
        out.append("")
        out.append(f"- 现象：{_or(issue.get('problem'), '现象描述', '写清实际观察到的配置、版本或运行状态')}")
        out.append(f"- 影响：{_or(issue.get('impact'), '影响评估', '说明对可用性、完整性、保密性或合规的具体影响')}")
        out.append(f"- 根因：{_or(issue.get('root_cause'), '根因分析', '具体到配置、流程、权限或版本原因，不猜未看到的内容')}")
        out.append("")
        out.append("### 证据")
        out.append("")
        out.append(_or(issue.get('evidence'), '证据', '附上脱敏后的配置片段、命令输出、监控/备份记录或原图路径'))
        out.append("")
        out.append("## 三、整改目标与验收标准")
        out.append("")
        out.append(_or(issue.get('remediation_goal'), '整改目标与验收标准', '写明目标状态、可量化验收标准与回归范围'))
        out.append("")
        out.append("## 四、整改实施步骤")
        out.append("")
        out.append(_numbered(issue.get('remediation_steps') or [], _ph('整改实施步骤', '按前置检查→备份→实施→观察→验证→收尾写成编号步骤')))
        out.append("")
        out.append("## 五、变更影响、窗口与审批")
        out.append("")
        out.append(_or(issue.get('change_impact'), '变更影响、窗口与审批', '写清影响范围、业务低峰窗口、通知对象、审批人与紧急联系人'))
        out.append("")
        out.append("## 六、回滚方案")
        out.append("")
        out.append(_or(issue.get('rollback_plan'), '回滚方案', '写清失败判定条件、回滚步骤、回滚后验证与责任人'))
        out.append("")
        out.append("## 七、验证与复测")
        out.append("")
        out.append(f"### 验证方案\n\n{_or(issue.get('validation_plan'), '验证方案', '写清复测命令/检查点、预期结果与判定标准')}")
        out.append("")
        out.append(f"### 验证结果\n\n{_or(issue.get('verification_result'), '验证结果', '只写实际复测得到的结果、时间与执行人')}")
        out.append("")
        out.append("## 八、长期加固与复盘")
        out.append("")
        out.append(_or(issue.get('sustainment'), '长期加固与复盘', '写清监控告警、基线固化、责任归属、复盘与复发预防'))
        out.append("")
        out.append("## 九、整改闭环自检（8 项）")
        out.append("")
        for key, title, desc in GATE_DEFS:
            mark = "x" if gates.get(key) else " "
            out.append(f"- [{mark}] {title}：{desc}")
        out.append("")
        out.append(f"- 闭环进度：{done}/{total}（{pct}%）")
        if done < total:
            out.append("- 结论：整改闭环尚未全部确认，未完成项不得标记为“已完成”。")
        else:
            out.append("- 结论：闭环自检项已全部确认；仍需按验证结果与复核意见完成最终关闭。")
        if gates.get("note"):
            out.append(f"- 备注：{gates['note']}")
        out.append("")
        out.append("## 十、时间线")
        out.append("")
        out.append(f"- 创建：{issue.get('created_at', '')}")
        out.append(f"- 最近更新：{issue.get('updated_at', '')}")
        out.append(f"- 当前状态：{issue.get('status', '待评估')}")
        out.append("")
        return "\n".join(out).rstrip() + "\n"

    def _report_path(self, cid: str, issue_id: str) -> Path:
        if not is_valid_id(issue_id):
            raise StudioError("无效的整改项 ID")
        return self.svc._case_file(cid, "ops_reports", f"{issue_id}.md")

    def _write_report(self, cid: str, issue: dict[str, Any]) -> str:
        text = self._render_report(cid, issue)
        path = self._report_path(cid, issue["id"])
        atomic_write_text(path, text)
        return text

    def _enrich(self, cid: str, issue: dict[str, Any]) -> dict[str, Any]:
        item = dict(issue)
        gates = issue.get("gates") if isinstance(issue.get("gates"), dict) else {}
        item["gates"] = {**{k: bool(gates.get(k)) for k, _t, _d in GATE_DEFS}, "note": str(gates.get("note") or "")}
        done = self._gates_done(item)
        item["gates_done"] = done
        item["completeness_pct"] = round(done / len(GATE_DEFS) * 100)
        path = self._report_path(cid, issue["id"])
        try:
            text = path.read_text(encoding="utf-8")
        except OSError:
            text = self._write_report(cid, issue)
        item["report"] = text
        return item

    def create_issue(self, cid: str, data: dict[str, Any]) -> dict[str, Any]:
        if not isinstance(data, dict):
            raise StudioError("请求格式错误")
        with self.svc._lock:
            issue = self._new_issue(cid, data)
            issues = self._load_issues(cid)
            issues.append(issue)
            self._save_issues(cid, issues)
            self._write_report(cid, issue)
            self.svc._trail(cid, "ops.issue.created", f"新建整改项：{issue['title']}", f"优先级 {issue['priority']}；状态 {issue['status']}；分类 {issue['category']}", refs={"issue_id": issue["id"]})
            self._bump_case(cid)
            return self._enrich(cid, issue)

    def update_issue(self, cid: str, issue_id: str, data: dict[str, Any]) -> dict[str, Any]:
        if not isinstance(data, dict):
            raise StudioError("请求格式错误")
        with self.svc._lock:
            issues = self._load_issues(cid)
            issue = next((x for x in issues if x.get("id") == issue_id), None)
            if issue is None:
                raise StudioError("整改项不存在")
            before = self._gates_done(issue)
            self._apply_issue_fields(cid, issue, data)
            issue["updated_at"] = now_iso()
            self._save_issues(cid, issues)
            self._write_report(cid, issue)
            after = self._gates_done(issue)
            self.svc._trail(cid, "ops.issue.updated", f"更新整改项：{issue['title']}", f"状态 {issue['status']}；闭环 {after}/{len(GATE_DEFS)}" + (f"（门项 {before}→{after}）" if before != after else ""), refs={"issue_id": issue_id})
            self._bump_case(cid)
            return self._enrich(cid, issue)

    def delete_issue(self, cid: str, issue_id: str) -> None:
        with self.svc._lock:
            issues = self._load_issues(cid)
            issue = next((x for x in issues if x.get("id") == issue_id), None)
            if issue is None:
                raise StudioError("整改项不存在")
            self._save_issues(cid, [x for x in issues if x.get("id") != issue_id])
            try:
                self._report_path(cid, issue_id).unlink(missing_ok=True)
            except OSError:
                pass
            self.svc._trail(cid, "ops.issue.deleted", f"删除整改项：{issue.get('title', issue_id)}", "", refs={"issue_id": issue_id})
            self._bump_case(cid)

    def get_issue_report(self, cid: str, issue_id: str) -> tuple[bytes, str]:
        issues = self._load_issues(cid)
        issue = next((x for x in issues if x.get("id") == issue_id), None)
        if issue is None:
            raise StudioError("整改项不存在")
        path = self._report_path(cid, issue_id)
        try:
            text = path.read_text(encoding="utf-8")
        except OSError:
            text = self._write_report(cid, issue)
        filename = sanitize_title_folder(str(issue.get("title") or "整改项")) + "-整改单.md"
        return text.encode("utf-8"), filename

    # ------------------------------------------------------------------ summary
    def _compute_summary(self, assets: list[dict[str, Any]], checks: list[dict[str, Any]], issues: list[dict[str, Any]]) -> dict[str, Any]:
        asset_total = len(assets)
        owned = sum(1 for a in assets if str(a.get("owner") or "").strip())
        classified = sum(1 for a in assets if a.get("criticality") in ("核心", "重要", "一般"))
        env_known = sum(1 for a in assets if a.get("environment") in ("生产", "预发", "测试", "开发", "办公"))
        exposure_known = sum(1 for a in assets if a.get("exposure") in EXPOSURES)
        backup_on = sum(1 for a in assets if a.get("backup") == "已启用")
        monitor_on = sum(1 for a in assets if a.get("monitoring") == "已启用")
        checked_assets = sum(1 for a in assets if str(a.get("last_checked") or "").strip())

        domains: dict[str, dict[str, Any]] = {}
        for domain in self.knowledge().get("domains") or []:
            domains[str(domain.get("id"))] = {"id": str(domain.get("id")), "name": str(domain.get("name")), "total": 0, "done": 0, "ok": 0, "issue": 0, "todo": 0, "na": 0}
        for item in checks:
            stat = domains.setdefault(item.get("domain_id", "other"), {"id": item.get("domain_id", "other"), "name": item.get("domain", "其他"), "total": 0, "done": 0, "ok": 0, "issue": 0, "todo": 0, "na": 0})
            stat["total"] += 1
            status = item.get("status") if item.get("status") in CHECK_STATUSES else "todo"
            stat[status] += 1
            if status != "todo":
                stat["done"] += 1
        for stat in domains.values():
            denominator = stat["total"] - stat["na"]
            stat["coverage_pct"] = round((stat["done"] - stat["na"]) / denominator * 100) if denominator > 0 else 100
        checks_total = len(checks)
        checks_done = sum(1 for c in checks if c.get("status") != "todo")
        checks_ok = sum(1 for c in checks if c.get("status") == "ok")
        checks_issue = sum(1 for c in checks if c.get("status") == "issue")
        checks_na = sum(1 for c in checks if c.get("status") == "na")
        checks_todo = sum(1 for c in checks if c.get("status", "todo") == "todo")
        denom = checks_total - checks_na
        coverage_pct = round((checks_done - checks_na) / denom * 100) if denom > 0 else (100 if checks_total else 0)

        today = date.today().isoformat()
        by_status = {s: 0 for s in ISSUE_STATUSES}
        by_priority = {p: 0 for p in PRIORITIES}
        open_issues: list[dict[str, Any]] = []
        overdue = 0
        comp_total = 0
        for issue in issues:
            status = issue.get("status") if issue.get("status") in ISSUE_STATUSES else "待评估"
            by_status[status] = by_status.get(status, 0) + 1
            priority = issue.get("priority") if issue.get("priority") in PRIORITIES else "P2"
            by_priority[priority] = by_priority.get(priority, 0) + 1
            if status not in CLOSED_ISSUE_STATUSES:
                open_issues.append(issue)
                comp_total += round(self._gates_done(issue) / len(GATE_DEFS) * 100)
                due = str(issue.get("due_date") or "").strip()[:10]
                if due and due < today:
                    overdue += 1
        open_count = len(open_issues)
        avg_comp = round(comp_total / open_count) if open_count else 100
        return {
            "assets_total": asset_total,
            "assets_owned": owned,
            "assets_classified": classified,
            "assets_env_known": env_known,
            "assets_exposure_known": exposure_known,
            "assets_backup": backup_on,
            "assets_monitoring": monitor_on,
            "assets_checked": checked_assets,
            "checks_total": checks_total,
            "checks_done": checks_done,
            "checks_ok": checks_ok,
            "checks_issue": checks_issue,
            "checks_na": checks_na,
            "checks_todo": checks_todo,
            "coverage_pct": coverage_pct,
            "domains": list(domains.values()),
            "issues_total": len(issues),
            "open_issues": open_count,
            "closed_issues": len(issues) - open_count,
            "high_open": sum(1 for i in open_issues if i.get("priority") in ("P0", "P1")),
            "overdue": overdue,
            "avg_completeness": avg_comp,
            "by_status": by_status,
            "by_priority": by_priority,
        }

    def summary(self, cid: str) -> dict[str, Any]:
        with self.svc._lock:
            assets = self.svc._load_assets(cid)
            checks = self._load_checks(cid)
            issues = self._load_issues(cid)
            return self._compute_summary(assets, checks, issues)

    def bundle(self, cid: str) -> dict[str, Any]:
        with self.svc._lock:
            assets = self.svc._load_assets(cid)
            checks = self._load_checks(cid)
            issues = [self._enrich(cid, i) for i in self._load_issues(cid)]
            summary = self._compute_summary(assets, checks, issues)
            return {"checks": checks, "issues": issues, "summary": summary}
