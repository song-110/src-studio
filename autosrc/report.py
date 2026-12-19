"""报告生成：JSON / Markdown / HTML（单文件，无外部依赖）。"""
from __future__ import annotations

import html
import json
from datetime import datetime
from pathlib import Path
from typing import Any

from .findings import SEVERITY_COLOR, SEVERITY_LABEL, SEVERITY_ORDER, count_by_severity, sort_findings
from .models import Live

DISCLAIMER = (
    "本报告由自动化工具生成，仅用于已获得授权的安全测试与自查。"
    "部分结论需要人工复核，未列出的问题不代表不存在。"
)


def _fmt_time(value: Any) -> str:
    if isinstance(value, datetime):
        return value.strftime("%Y-%m-%d %H:%M:%S")
    return str(value or "")


def build_meta(
    project: str,
    run_id: str,
    started_at: datetime,
    finished_at: datetime,
    targets: list[str],
    lives: list[Live],
    findings: list[Any],
    artifacts: dict[str, str],
    extra: dict[str, Any] | None = None,
) -> dict[str, Any]:
    ordered = sort_findings(list(findings))
    meta = {
        "project": project,
        "run_id": run_id,
        "started_at": _fmt_time(started_at),
        "finished_at": _fmt_time(finished_at),
        "duration_seconds": round((finished_at - started_at).total_seconds(), 1),
        "targets": targets,
        "live_count": len(lives),
        "lives": [live.to_row() for live in lives],
        "findings": [item.to_dict() for item in ordered],
        "stats": count_by_severity(ordered),
        "artifacts": artifacts,
        "disclaimer": DISCLAIMER,
    }
    if extra:
        meta.update(extra)
    return meta


# ---------------- Markdown ----------------
def build_markdown(meta: dict[str, Any]) -> str:
    stats = meta.get("stats", {})
    lines: list[str] = []
    lines.append(f"# {meta.get('project', 'SRC')} - 安全扫描报告")
    lines.append("")
    lines.append(f"- 任务 ID：`{meta.get('run_id', '')}`")
    lines.append(f"- 开始时间：{meta.get('started_at', '')}")
    lines.append(f"- 结束时间：{meta.get('finished_at', '')}（耗时 {meta.get('duration_seconds', 0)} 秒）")
    lines.append(f"- 扫描目标：{len(meta.get('targets', []))} 个，存活 Web：{meta.get('live_count', 0)} 个")
    lines.append("")
    lines.append("## 风险总览")
    lines.append("")
    lines.append("| 等级 | 数量 |")
    lines.append("| --- | --- |")
    for key in SEVERITY_ORDER:
        lines.append(f"| {SEVERITY_LABEL[key]} | {stats.get(key, 0)} |")
    lines.append(f"| **合计** | **{sum(stats.values())}** |")
    lines.append("")
    if not meta.get("findings"):
        lines.append("> 本次未发现自动化规则命中的风险项。建议结合手工测试继续验证。")
        lines.append("")
    else:
        lines.append("## 风险详情")
        lines.append("")
        for index, item in enumerate(meta["findings"], 1):
            label = SEVERITY_LABEL.get(item.get("severity", "info"), item.get("severity", ""))
            lines.append(f"### {index}. [{label}] {item.get('title', '')}")
            lines.append("")
            lines.append(f"- 地址：{item.get('url', '')}")
            lines.append(f"- 检测项：`{item.get('check_id', '')}`　置信度：{item.get('confidence', '')}")
            if item.get("evidence"):
                lines.append("")
                lines.append("```text")
                lines.append(str(item["evidence"])[:1200])
                lines.append("```")
            if item.get("description"):
                lines.append("")
                lines.append(f"**说明**：{item['description']}")
            if item.get("remediation"):
                lines.append("")
                lines.append(f"**修复建议**：{item['remediation']}")
            lines.append("")
    lines.append("## 资产清单")
    lines.append("")
    if meta.get("lives"):
        lines.append("| # | URL | 状态码 | 标题 | Server | 指纹 |")
        lines.append("| --- | --- | --- | --- | --- | --- |")
        for index, live in enumerate(meta["lives"], 1):
            title = _md_cell(str(live.get("title", ""))[:60])
            lines.append(
                f"| {index} | {_md_cell(str(live.get('url', '')))} | {live.get('status', '')} | "
                f"{title} | {_md_cell(str(live.get('server', ''))[:30])} | {_md_cell(str(live.get('tech', ''))[:60])} |"
            )
    else:
        lines.append("无存活资产。")
    lines.append("")
    lines.append("---")
    lines.append("")
    lines.append(f"> {meta.get('disclaimer', DISCLAIMER)}")
    lines.append("")
    return "\n".join(lines)


def _md_cell(text: str) -> str:
    return text.replace("|", "\\|").replace("\n", " ")


# ---------------- HTML ----------------
def build_html(meta: dict[str, Any]) -> str:
    stats = meta.get("stats", {})
    cards = "".join(
        f'<div class="card" style="border-color:{SEVERITY_COLOR[key]}">'
        f'<div class="card-num" style="color:{SEVERITY_COLOR[key]}">{stats.get(key, 0)}</div>'
        f"<div class=\"card-label\">{SEVERITY_LABEL[key]}</div></div>"
        for key in SEVERITY_ORDER
    )

    rows = []
    for item in meta.get("findings", []):
        severity = item.get("severity", "info")
        label = SEVERITY_LABEL.get(severity, severity)
        evidence = html.escape(str(item.get("evidence", ""))[:1500])
        rows.append(
            f'<details class="finding" open>'
            f'<summary><span class="badge" style="background:{SEVERITY_COLOR.get(severity, "#666")}">{label}</span>'
            f'<span class="f-title">{html.escape(item.get("title", ""))}</span>'
            f'<span class="f-url">{html.escape(item.get("url", ""))}</span></summary>'
            f'<div class="f-body">'
            f'<p><b>检测项：</b><code>{html.escape(item.get("check_id", ""))}</code>　'
            f'<b>置信度：</b>{html.escape(item.get("confidence", ""))}</p>'
            + (f"<pre>{evidence}</pre>" if evidence else "")
            + (f'<p><b>说明：</b>{html.escape(item.get("description", ""))}</p>' if item.get("description") else "")
            + (f'<p><b>修复建议：</b>{html.escape(item.get("remediation", ""))}</p>' if item.get("remediation") else "")
            + "</div></details>"
        )
    findings_html = "\n".join(rows) or '<p class="muted">本次未发现自动化规则命中的风险项。</p>'

    asset_rows = "".join(
        f"<tr><td>{i}</td><td class='mono'>{html.escape(str(live.get('url', '')))}</td>"
        f"<td>{live.get('status', '')}</td><td>{html.escape(str(live.get('title', ''))[:70])}</td>"
        f"<td>{html.escape(str(live.get('server', '')))}</td><td>{html.escape(str(live.get('tech', '')))}</td></tr>"
        for i, live in enumerate(meta.get("lives", []), 1)
    )

    return f"""<!DOCTYPE html>
<html lang="zh-CN">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>{html.escape(meta.get('project', 'SRC'))} 扫描报告</title>
<style>
  :root {{ color-scheme: light; }}
  * {{ box-sizing: border-box; }}
  body {{ margin: 0; padding: 32px; font: 14px/1.6 -apple-system, "Segoe UI", "Microsoft YaHei", sans-serif;
         color: #1f2933; background: #f5f7fa; }}
  .wrap {{ max-width: 1080px; margin: 0 auto; }}
  h1 {{ font-size: 24px; margin: 0 0 8px; }}
  .meta {{ color: #5f6b7a; font-size: 13px; margin-bottom: 24px; }}
  .meta span {{ margin-right: 18px; }}
  .cards {{ display: flex; gap: 12px; flex-wrap: wrap; margin: 20px 0 28px; }}
  .card {{ background: #fff; border: 1px solid #e4e7eb; border-top: 3px solid #999; border-radius: 8px;
           padding: 12px 18px; min-width: 108px; }}
  .card-num {{ font-size: 26px; font-weight: 700; line-height: 1.1; }}
  .card-label {{ color: #616e7c; font-size: 12px; }}
  h2 {{ font-size: 17px; margin: 28px 0 12px; padding-bottom: 6px; border-bottom: 1px solid #e4e7eb; }}
  .finding {{ background: #fff; border: 1px solid #e4e7eb; border-radius: 8px; margin-bottom: 10px; }}
  .finding summary {{ cursor: pointer; padding: 12px 16px; display: flex; align-items: center; gap: 10px; }}
  .badge {{ color: #fff; border-radius: 4px; padding: 2px 8px; font-size: 12px; flex: none; }}
  .f-title {{ font-weight: 600; }}
  .f-url {{ color: #616e7c; font-size: 12px; margin-left: auto; word-break: break-all; }}
  .f-body {{ padding: 0 16px 14px; border-top: 1px dashed #e4e7eb; }}
  pre {{ background: #f0f4f8; padding: 10px 12px; border-radius: 6px; overflow: auto; font-size: 12px; white-space: pre-wrap; }}
  code {{ background: #eef1f5; padding: 1px 5px; border-radius: 4px; }}
  table {{ width: 100%; border-collapse: collapse; background: #fff; border: 1px solid #e4e7eb; border-radius: 8px; overflow: hidden; }}
  th, td {{ text-align: left; padding: 8px 12px; border-bottom: 1px solid #eef1f5; font-size: 13px; }}
  th {{ background: #f7f9fb; color: #52606d; font-weight: 600; }}
  .mono {{ font-family: Consolas, monospace; font-size: 12px; }}
  .muted {{ color: #7b8794; }}
  footer {{ margin-top: 32px; color: #7b8794; font-size: 12px; border-top: 1px solid #e4e7eb; padding-top: 12px; }}
</style>
</head>
<body>
<div class="wrap">
  <h1>{html.escape(meta.get('project', 'SRC'))} - 安全扫描报告</h1>
  <div class="meta">
    <span>任务：{html.escape(meta.get('run_id', ''))}</span>
    <span>时间：{html.escape(meta.get('started_at', ''))} ~ {html.escape(meta.get('finished_at', ''))}</span>
    <span>耗时：{meta.get('duration_seconds', 0)}s</span>
    <span>目标：{len(meta.get('targets', []))} 个 / 存活 Web：{meta.get('live_count', 0)} 个</span>
  </div>
  <div class="cards">{cards}</div>

  <h2>风险详情</h2>
  {findings_html}

  <h2>资产清单</h2>
  <table>
    <thead><tr><th>#</th><th>URL</th><th>状态</th><th>标题</th><th>Server</th><th>指纹</th></tr></thead>
    <tbody>{asset_rows or '<tr><td colspan="6" class="muted">无存活资产</td></tr>'}</tbody>
  </table>

  <footer>{html.escape(meta.get('disclaimer', DISCLAIMER))}</footer>
</div>
</body>
</html>"""


def write_reports(meta: dict[str, Any], run_dir: Path, formats: list[str]) -> dict[str, str]:
    written: dict[str, str] = {}
    run_dir.mkdir(parents=True, exist_ok=True)
    if "json" in formats:
        path = run_dir / "report.json"
        path.write_text(json.dumps(meta, ensure_ascii=False, indent=2), encoding="utf-8")
        written["json"] = str(path)
    if "md" in formats:
        path = run_dir / "report.md"
        path.write_text(build_markdown(meta), encoding="utf-8")
        written["md"] = str(path)
    if "html" in formats:
        path = run_dir / "report.html"
        path.write_text(build_html(meta), encoding="utf-8")
        written["html"] = str(path)
    return written