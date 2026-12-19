"""命令行入口。"""
from __future__ import annotations

import argparse
import json
import logging
import sys
from datetime import datetime
from pathlib import Path

from .config import ROOT, load_settings, resolve_path
from .pipeline import STAGES, Pipeline
from .report import write_reports
from .scope import Scope, ScopeError
from .scope_input import format_summary, import_scope_text

LOG = logging.getLogger("autosrc")


def _utf8_console() -> None:
    for stream in (sys.stdout, sys.stderr):
        try:
            stream.reconfigure(encoding="utf-8", errors="replace")  # type: ignore[attr-defined]
        except Exception:  # noqa: BLE001
            pass


def setup_logging(settings: dict, verbose: bool = False, quiet: bool = False) -> None:
    logs_dir = resolve_path(settings.get("paths", {}).get("logs_dir", "logs"))
    logs_dir.mkdir(parents=True, exist_ok=True)
    log_file = logs_dir / f"scan-{datetime.now().strftime('%Y%m%d')}.log"
    handlers: list[logging.Handler] = [logging.FileHandler(log_file, encoding="utf-8")]
    if not quiet:
        handlers.append(logging.StreamHandler(sys.stdout))
    logging.basicConfig(
        level=logging.DEBUG if verbose else logging.INFO,
        format="%(asctime)s %(levelname)-5s %(message)s",
        datefmt="%H:%M:%S",
        handlers=handlers,
        force=True,
    )


def _load_targets(args: argparse.Namespace) -> list[str]:
    targets: list[str] = []
    for path in args.targets or []:
        p = Path(path)
        if not p.exists():
            raise SystemExit(f"目标文件不存在：{p}")
        for line in p.read_text(encoding="utf-8", errors="ignore").splitlines():
            line = line.strip()
            if line and not line.startswith("#"):
                targets.append(line)
    targets.extend(args.domain or [])
    targets.extend(args.url or [])
    if not targets:
        default_dir = ROOT / "data" / "targets"
        if default_dir.exists():
            for p in sorted(default_dir.glob("*.txt")):
                for line in p.read_text(encoding="utf-8", errors="ignore").splitlines():
                    line = line.strip()
                    if line and not line.startswith("#"):
                        targets.append(line)
    return list(dict.fromkeys(targets))


def cmd_scan(args: argparse.Namespace) -> int:
    settings = load_settings(args.config)
    if args.threads:
        settings["http"]["threads"] = int(args.threads)
    if args.qps:
        settings["http"]["rate_limit_per_sec"] = float(args.qps)
    scope = Scope.from_file(args.scope)
    setup_logging(settings, verbose=args.verbose, quiet=args.quiet)

    targets = _load_targets(args)
    if not targets:
        LOG.error("没有扫描目标。请编辑 data/targets/*.txt 或使用 -d 指定域名。")
        return 2
    if not len(scope):
        LOG.error("授权范围为空。请先在 config/scope.yaml 的 domains 中填写已授权域名。")
        return 2

    denied = [t for t in targets if not scope.allows_target(t)]
    if denied:
        LOG.error("以下目标不在授权范围内，已终止：%s", ", ".join(denied))
        LOG.error("如确认已获授权，请将其加入 config/scope.yaml。")
        return 2

    if args.dry_run:
        LOG.info("=== 干跑模式（不发起任何请求）===")
        LOG.info("目标 %d 个：%s", len(targets), ", ".join(targets[:10]))
        LOG.info("授权域名：%s", ", ".join(scope.domains))
        LOG.info("授权 IP：%s", ", ".join(scope.ips) or "（空）")
        LOG.info("授权 CIDR：%s", ", ".join(scope.cidrs) or "（空）")
        LOG.info("阶段：%s", ", ".join(args.stages.split(",") if args.stages else STAGES))
        return 0

    stages = [s.strip() for s in args.stages.split(",")] if args.stages else None
    run_dir = Path(args.run_dir).resolve() if args.run_dir else None
    pipeline = Pipeline(
        settings=settings,
        scope=scope,
        targets=targets,
        run_dir=run_dir,
        name=args.name or settings.get("project", ""),
        stages=stages,
        resume=args.resume,
        logger=LOG,
    )
    try:
        result = pipeline.run()
    except ScopeError as exc:
        LOG.error("%s", exc)
        return 2
    except KeyboardInterrupt:
        LOG.warning("已中断，任务目录保留：%s", pipeline.run_dir)
        return 130

    LOG.info("完成。任务目录：%s", pipeline.run_dir)
    stats = result.get("stats") if isinstance(result, dict) else None
    if stats:
        LOG.info("风险统计：%s", stats)
    return 0


def cmd_report(args: argparse.Namespace) -> int:
    settings = load_settings(args.config)
    run_dir = Path(args.run).resolve()
    if not run_dir.exists():
        LOG.error("任务目录不存在：%s", run_dir)
        return 2
    meta_path = run_dir / "run.json"
    if not meta_path.exists():
        LOG.error("缺少 run.json，无法重新生成报告：%s", meta_path)
        return 2
    meta = json.loads(meta_path.read_text(encoding="utf-8"))
    formats = [f.strip() for f in args.formats.split(",")] if args.formats else settings["report"]["formats"]
    written = write_reports(meta, run_dir, formats)
    for kind, path in written.items():
        print(f"{kind}: {path}")
    return 0


def cmd_scope(args: argparse.Namespace) -> int:
    if args.action == "import":
        scope_path = Path(args.scope) if args.scope else ROOT / "config" / "scope.yaml"
        parts: list[str] = []
        if not args.values:
            parts.append(sys.stdin.read())
        else:
            for value in args.values:
                if value == "-":
                    parts.append(sys.stdin.read())
                    continue
                path = Path(value)
                if not path.exists():
                    print(f"文件不存在：{path}", file=sys.stderr)
                    return 2
                parts.append(path.read_text(encoding="utf-8"))
        try:
            result = import_scope_text("\n".join(parts), scope_path, apply=not args.dry_run)
        except Exception as exc:  # noqa: BLE001
            print(f"导入失败：{exc}", file=sys.stderr)
            return 2
        print(format_summary(result))
        return 0

    scope = Scope.from_file(args.scope)
    if args.action == "list":
        print(f"授权域名：{', '.join(scope.domains) or '（空）'}")
        print(f"授权 IP：{', '.join(scope.ips) or '（空）'}")
        print(f"授权 CIDR：{', '.join(scope.cidrs) or '（空）'}")
        print(f"包含子域：{scope.include_subdomains}")
        print(f"排除项：{', '.join(scope.exclude) or '（无）'}")
        return 0
    status = 0
    for value in args.values:
        allowed = scope.allows(value)
        print(f"{'[允许]' if allowed else '[拒绝]'} {value}")
        status = status or (0 if allowed else 2)
    return status


def cmd_init(args: argparse.Namespace) -> int:
    for rel in ("data/targets", "data/runs", "data/wordlists", "reports", "logs"):
        (ROOT / rel).mkdir(parents=True, exist_ok=True)
    example = ROOT / "data" / "targets" / "example.txt"
    if not example.exists() or args.force:
        example.write_text(
            "# 每行一个目标：域名或完整 URL\n"
            "# 示例（请替换为你 SRC 项目中的授权资产）\n"
            "# example.com\n"
            "# https://app.example.com\n",
            encoding="utf-8",
        )
    print("目录已就绪。下一步：")
    print("  1) 编辑 data/targets/*.txt 填写目标")
    print("  2) 编辑 config/scope.yaml 填写已授权域名")
    print("  3) 运行：run.cmd  或  python -m autosrc scan")
    return 0


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="autosrc",
        description="SRC 自动化信息收集与漏洞检测流水线（仅限授权测试）",
    )
    parser.add_argument("--config", help="配置文件路径（默认 config/settings.yaml）")
    parser.add_argument("--scope", help="授权范围文件路径（默认 config/scope.yaml）")
    parser.add_argument("-v", "--verbose", action="store_true", help="输出调试日志")
    sub = parser.add_subparsers(dest="command", required=True)

    scan = sub.add_parser("scan", help="执行扫描")
    scan.add_argument("-t", "--targets", nargs="*", help="目标文件（每行一个域名/URL）")
    scan.add_argument("-d", "--domain", action="append", help="直接指定域名，可重复")
    scan.add_argument("-u", "--url", action="append", help="直接指定 URL，可重复")
    scan.add_argument("-n", "--name", help="任务名称（用于结果目录）")
    scan.add_argument("--stages", help="只跑指定阶段，逗号分隔：recon,probe,crawl,dirmap,checks,report")
    scan.add_argument("--resume", action="store_true", help="复用已有阶段结果（配合 --run-dir 断点续跑）")
    scan.add_argument("--run-dir", help="复用指定任务目录（默认按时间新建）")
    scan.add_argument("--dry-run", action="store_true", help="只校验目标与授权，不发请求")
    scan.add_argument("--threads", type=int, help="覆盖配置中的并发线程数")
    scan.add_argument("--qps", type=float, help="覆盖配置中的全局限速（每秒请求数），真实目标建议 5~10")
    scan.add_argument("--quiet", action="store_true", help="只写日志文件，不打印到控制台")
    scan.set_defaults(func=cmd_scan)

    report = sub.add_parser("report", help="用已有结果重新生成报告")
    report.add_argument("--run", required=True, help="任务目录，如 data/runs/20260101-120000_xxx")
    report.add_argument("--formats", help="json,md,html")
    report.set_defaults(func=cmd_report)

    scope = sub.add_parser("scope", help="查看/校验/追加授权范围")
    scope.add_argument("action", choices=["list", "check", "import"])
    scope.add_argument(
        "values",
        nargs="*",
        help="要校验的域名/URL/IP/CIDR；import 时是输入文件（- 表示 stdin）",
    )
    scope.add_argument("--dry-run", action="store_true", help="scope import 时仅预览，不写入")
    scope.set_defaults(func=cmd_scope)

    init = sub.add_parser("init", help="初始化目录与示例文件")
    init.add_argument("--force", action="store_true")
    init.set_defaults(func=cmd_init)
    return parser


def main(argv: list[str] | None = None) -> int:
    _utf8_console()
    parser = build_parser()
    args = parser.parse_args(argv)
    try:
        return int(args.func(args) or 0)
    except ScopeError as exc:
        print(f"授权范围错误：{exc}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    raise SystemExit(main())