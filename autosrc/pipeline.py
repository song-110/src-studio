"""流水线编排：子域 -> 探测 -> 爬虫 -> 目录 -> 检测 -> 报告。"""
from __future__ import annotations

import ipaddress
import json
import logging
import time
from datetime import datetime
from pathlib import Path
from typing import Any, Iterable
from urllib.parse import urlparse

from .checks import run_checks
from .checks.base import CheckContext
from .config import load_fingerprints, new_run_dir
from .crawl import crawl
from .dirmap import scan as dirmap_scan
from .dnsx import Resolver
from .findings import Finding, dedupe, sort_findings
from .models import DirHit, Live, Target
from .net import HttpClient
from .probe import probe_hosts, probe_url
from .recon import collect as recon_collect
from .report import build_meta, write_reports
from .scope import Scope

STAGES = ["recon", "probe", "crawl", "dirmap", "checks", "report"]


def _write_lines(path: Path, lines: Iterable[str]) -> None:
    text = "\n".join(str(line) for line in lines)
    path.write_text(text + ("\n" if text else ""), encoding="utf-8")


class Pipeline:
    def __init__(
        self,
        settings: dict[str, Any],
        scope: Scope,
        targets: list[str],
        run_dir: Path | None = None,
        name: str = "",
        stages: list[str] | None = None,
        resume: bool = False,
        logger: logging.Logger | None = None,
    ) -> None:
        self.settings = settings
        self.scope = scope
        self.log = logger or logging.getLogger("autosrc")
        self.targets = [Target.parse(item) for item in targets if item.strip()]
        self.stages = [s for s in (stages or STAGES) if s in STAGES]
        self.resume = resume
        self.run_dir = run_dir or new_run_dir(settings, name)
        self.run_dir.mkdir(parents=True, exist_ok=True)

        self.client = HttpClient(settings, scope=scope)
        # 被动源（crt.sh / OTX / HackerTarget）是第三方接口，不属于目标资产，不能走目标范围闸门
        self.recon_client = HttpClient(settings)
        sub = settings.get("subdomain", {})
        self.resolver = Resolver(sub.get("resolvers"), sub.get("dns_timeout", 3))
        self.rules = load_fingerprints()

        self.hosts: list[str] = []
        self.lives: list[Live] = []
        self.urls: dict[str, list[str]] = {}
        self.scripts: dict[str, list[str]] = {}
        self.dir_hits: list[DirHit] = []
        self.findings: list[Finding] = []
        self.artifacts: dict[str, str] = {}

    # ---------------- 工具 ----------------
    def _stage(self, name: str) -> bool:
        return name in self.stages

    def _artifact(self, name: str) -> Path:
        return self.run_dir / name

    def _exists(self, name: str) -> bool:
        return self.resume and self._artifact(name).exists()

    def _banner(self, index: int, title: str) -> None:
        self.log.info("[%d/%d] %s", index, len(self.stages), title)

    # ---------------- 各阶段 ----------------
    def stage_recon(self, index: int) -> list[str]:
        self._banner(index, "子域收集")
        domains = [t.value for t in self.targets if t.kind == "domain"]
        hosts: set[str] = set()
        if self._exists("subdomains.txt"):
            hosts = {line.strip() for line in self._artifact("subdomains.txt").read_text(encoding="utf-8").splitlines() if line.strip()}
            self.log.info("  复用已有结果：%d 个子域", len(hosts))
        else:
            for domain in domains:
                self.log.info("  收集 %s", domain)
                found = recon_collect(domain, self.settings, self.recon_client, self.log)
                self.log.info("  %s 共 %d 个子域", domain, len(found))
                hosts.update(found)
            _write_lines(self._artifact("subdomains.txt"), sorted(hosts))
            self.artifacts["subdomains"] = str(self._artifact("subdomains.txt"))
        for target in self.targets:
            if target.kind == "url":
                hosts.add(urlparse(target.value).hostname or "")
        filtered = [h for h in sorted(hosts) if h and self.scope.allows(h)]
        skipped = len(hosts) - len(filtered)
        if skipped:
            self.log.warning("  %d 个资产不在授权范围内，已跳过", skipped)
        self.hosts = filtered
        return filtered

    def stage_probe(self, index: int) -> list[Live]:
        self._banner(index, "存活探测与指纹识别")
        if not self.hosts:
            self.hosts = [t.value for t in self.targets if t.kind == "domain" and self.scope.allows(t.value)]
        if self._exists("live.tsv"):
            lives = self._load_live()
            self.log.info("  复用已有结果：%d 个存活 Web", len(lives))
            self.lives = lives
            return lives

        lives: list[Live] = []
        for target in self.targets:
            if target.kind != "url":
                continue
            live = probe_url(target.value, self.client, self.settings, self.rules, source="target")
            if live:
                lives.append(live)
            else:
                self.log.warning("  目标不可达：%s", target.value)

        domain_hosts = [h for h in self.hosts if h not in {l.host for l in lives}]
        ips: dict[str, str] = {}
        dns_rows: list[str] = []
        if domain_hosts:
            self.log.info("  解析 %d 个主机名", len(domain_hosts))
            resolved = self.resolver.resolve_many(domain_hosts)
            for host, values in resolved.items():
                if not values and _is_ip(host):
                    values = [host]
                    resolved[host] = values
                dns_rows.append(f"{host}\t{','.join(values)}")
                if values:
                    ips[host] = values[0]
            _write_lines(self._artifact("dns.tsv"), dns_rows)
            live_hosts = [h for h in domain_hosts if resolved.get(h)]
            self.log.info("  DNS 存活 %d/%d，开始 HTTP 探测", len(live_hosts), len(domain_hosts))
            found = probe_hosts(live_hosts, self.client, self.settings, self.rules, ips, self.log)
            lives.extend(found)

        lives = _unique_lives(lives)
        self.lives = lives
        rows = ["host\turl\tip\tstatus\ttitle\tserver\tlength\ttech\tredirect"]
        for live in lives:
            rows.append(
                "\t".join(
                    str(value).replace("\t", " ").replace("\n", " ")
                    for value in (live.host, live.url, live.ip, live.status, live.title, live.server, live.length, ",".join(live.tech), live.redirect)
                )
            )
        _write_lines(self._artifact("live.tsv"), rows)
        self.artifacts["live"] = str(self._artifact("live.tsv"))
        self.log.info("  存活 Web %d 个", len(lives))
        return lives

    def stage_crawl(self, index: int) -> None:
        self._banner(index, "页面爬取")
        if self._exists("urls.json"):
            data = json.loads(self._artifact("urls.json").read_text(encoding="utf-8"))
            self.urls = data.get("urls", {})
            self.scripts = data.get("scripts", {})
            self.log.info("  复用已有结果：%d 个入口", len(self.urls))
            return
        for live in self.lives:
            root = live.url if live.url.endswith("/") else live.url + "/"
            urls, scripts = crawl(root, self.client, self.settings, self.log)
            self.urls[live.url] = urls
            self.scripts[live.url] = scripts
        payload = {"urls": self.urls, "scripts": self.scripts}
        self._artifact("urls.json").write_text(json.dumps(payload, ensure_ascii=False, indent=2), encoding="utf-8")
        self.artifacts["urls"] = str(self._artifact("urls.json"))
        total = sum(len(v) for v in self.urls.values())
        self.log.info("  共 %d 个 URL，%d 个 JS", total, sum(len(v) for v in self.scripts.values()))

    def stage_dirmap(self, index: int) -> None:
        self._banner(index, "目录与敏感路径扫描")
        if self._exists("dirs.tsv"):
            self.dir_hits = self._load_dirs()
            self.log.info("  复用已有结果：%d 条", len(self.dir_hits))
            return
        hits: list[DirHit] = []
        for live in self.lives:
            root = live.url if live.url.endswith("/") else live.url + "/"
            try:
                found = dirmap_scan(root, self.client, self.settings, self.log)
            except Exception as exc:  # noqa: BLE001
                self.log.warning("  %s 目录扫描失败：%s", root, exc)
                continue
            for hit in found:
                hits.append(hit)
            if found:
                self.log.info("  %s 命中 %d 条", root, len(found))
        self.dir_hits = hits
        rows = ["url\tstatus\tlength\tkind\ttitle"]
        for hit in hits:
            rows.append("\t".join(str(v).replace("\t", " ") for v in (hit.url, hit.status, hit.length, hit.kind, hit.title)))
        _write_lines(self._artifact("dirs.tsv"), rows)
        self.artifacts["dirs"] = str(self._artifact("dirs.tsv"))

    def stage_checks(self, index: int) -> list[Finding]:
        self._banner(index, "漏洞检测")
        if not self.dir_hits and self._artifact("dirs.tsv").exists():
            self.dir_hits = self._load_dirs()
        if not self.urls and self._artifact("urls.json").exists():
            data = json.loads(self._artifact("urls.json").read_text(encoding="utf-8"))
            self.urls = data.get("urls", {})
            self.scripts = data.get("scripts", {})
        enabled = self.settings.get("checks", {}).get("enabled", [])
        findings: list[Finding] = []
        for live in self.lives:
            urls = self.urls.get(live.url, [live.url])
            scripts = self.scripts.get(live.url, [])
            ctx = CheckContext(
                client=self.client,
                settings=self.settings,
                live=live,
                urls=urls,
                scripts=scripts,
                logger=self.log,
                resolver=self.resolver,
            )
            found = run_checks(ctx, enabled)
            findings.extend(found)
            if found:
                self.log.info("  %s 发现 %d 项", live.url, len(found))
        findings = sort_findings(dedupe(findings))
        findings.extend(self._listing_findings())
        findings = sort_findings(dedupe(findings))
        self.findings = findings
        payload = [item.to_dict() for item in findings]
        self._artifact("findings.json").write_text(json.dumps(payload, ensure_ascii=False, indent=2), encoding="utf-8")
        self.artifacts["findings"] = str(self._artifact("findings.json"))
        self.log.info("  合计 %d 项风险", len(findings))
        return findings

    def _listing_findings(self) -> list[Finding]:
        out = []
        for hit in self.dir_hits:
            if hit.kind != "listing":
                continue
            out.append(
                Finding(
                    check_id="listing",
                    title="目录列表未关闭",
                    severity="low",
                    url=hit.url,
                    evidence=f"HTTP {hit.status}，页面标题：{hit.title or '(无)'}",
                    description="Web 服务器开启了目录浏览，攻击者可枚举目录下的文件，可能发现备份、日志、源码等敏感内容。",
                    remediation="关闭目录浏览（Apache: Options -Indexes；Nginx: autoindex off），并移除目录下的敏感文件。",
                )
            )
        return out

    def stage_report(self, index: int, started_at: datetime) -> dict[str, Any]:
        self._banner(index, "生成报告")
        finished = datetime.now()
        formats = self.settings.get("report", {}).get("formats", ["json", "md", "html"])
        meta = build_meta(
            project=self.settings.get("project", "SRC"),
            run_id=self.run_dir.name,
            started_at=started_at,
            finished_at=finished,
            targets=[t.value for t in self.targets],
            lives=self.lives,
            findings=self.findings,
            artifacts=self.artifacts,
        )
        meta["artifacts"].update(write_reports(meta, self.run_dir, formats))
        self.artifacts = meta["artifacts"]
        (self._artifact("run.json")).write_text(json.dumps(meta, ensure_ascii=False, indent=2), encoding="utf-8")
        return meta

    # ---------------- 结果复用 ----------------
    def _load_live(self) -> list[Live]:
        lives: list[Live] = []
        lines = self._artifact("live.tsv").read_text(encoding="utf-8").splitlines()
        for line in lines[1:]:
            parts = line.split("\t")
            if len(parts) < 8:
                continue
            host, url, ip, status, title, server, length, tech = parts[:8]
            redirect = parts[8] if len(parts) > 8 else ""
            lives.append(
                Live(
                    host=host,
                    url=url,
                    ip=ip,
                    status=int(status or 0),
                    title=title,
                    server=server,
                    length=int(length or 0),
                    tech=[t for t in tech.split(",") if t],
                    redirect=redirect,
                )
            )
        return lives

    def _load_dirs(self) -> list[DirHit]:
        hits: list[DirHit] = []
        lines = self._artifact("dirs.tsv").read_text(encoding="utf-8").splitlines()
        for line in lines[1:]:
            parts = line.split("\t")
            if len(parts) < 4:
                continue
            url, status, length, kind = parts[:4]
            title = parts[4] if len(parts) > 4 else ""
            hits.append(DirHit(url=url, status=int(status or 0), length=int(length or 0), title=title, kind=kind))
        return hits

    # ---------------- 主流程 ----------------
    def run(self) -> dict[str, Any]:
        started_at = datetime.now()
        self.log.info("任务目录：%s", self.run_dir)
        _write_lines(self._artifact("targets.txt"), [t.value for t in self.targets])

        for target in self.targets:
            self.scope.check_target(target.value)

        # 复用任务目录时，即使本次没跑 recon/probe，也先恢复已有资产
        if not self.lives and self._artifact("live.tsv").exists():
            self.lives = self._load_live()
            self.log.info("复用已有资产：%d 个存活 Web", len(self.lives))
        if not self.hosts and self._artifact("subdomains.txt").exists():
            self.hosts = [
                line.strip()
                for line in self._artifact("subdomains.txt").read_text(encoding="utf-8").splitlines()
                if line.strip()
            ]

        for index, stage in enumerate(self.stages, 1):
            stage_started = time.monotonic()
            if stage == "recon":
                self.stage_recon(index)
            elif stage == "probe":
                self.stage_probe(index)
            elif stage == "crawl":
                self.stage_crawl(index)
            elif stage == "dirmap":
                self.stage_dirmap(index)
            elif stage == "checks":
                self.stage_checks(index)
            elif stage == "report":
                meta = self.stage_report(index, started_at)
                self.log.info("  报告：%s", self.artifacts.get("html") or self.artifacts.get("md") or "")
                self._log_summary()
                return meta
            self.log.info("  阶段耗时 %.1fs", time.monotonic() - stage_started)
        return {"run_dir": str(self.run_dir), "findings": len(self.findings), "lives": len(self.lives)}

    def _log_summary(self) -> None:
        counts: dict[str, int] = {}
        for item in self.findings:
            counts[item.severity] = counts.get(item.severity, 0) + 1
        order = ["critical", "high", "medium", "low", "info"]
        labels = {"critical": "严重", "high": "高危", "medium": "中危", "low": "低危", "info": "信息"}
        summary = "，".join(f"{labels[k]} {counts[k]}" for k in order if counts.get(k))
        self.log.info("  风险汇总：%s", summary or "无")


def _is_ip(value: str) -> bool:
    try:
        ipaddress.ip_address(value)
        return True
    except ValueError:
        return False


def _unique_lives(lives: list[Live]) -> list[Live]:
    seen: set[str] = set()
    out: list[Live] = []
    for live in lives:
        if live.url in seen:
            continue
        seen.add(live.url)
        out.append(live)
    return out