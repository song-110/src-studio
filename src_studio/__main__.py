"""SRC Studio 命令行入口。

    python -m src_studio           启动本地工作台
    python -m src_studio serve     同上（可带 --port --no-browser --home）
    python -m src_studio bridge    从 stdin 读取 JSON 并输出 JSON（DSH 插件使用）
    python -m src_studio __autosrc 打包 exe 内部调用 autosrc 的隐藏入口
"""
from __future__ import annotations

import argparse
import sys

from . import __version__


def _autosrc_entry(argv: list[str]) -> int:
    from autosrc.cli import main as autosrc_main

    return int(autosrc_main(argv) or 0)


def _serve_entry(argv: list[str]) -> int:
    from .server import serve

    if argv and argv[0] == "serve":
        argv = argv[1:]
    parser = argparse.ArgumentParser(prog="src-studio", description="SRC Studio（猎迹工作台）本地服务")
    parser.add_argument("--home", help="数据目录（默认 data/studio；打包后为 exe 同级 SRC-Studio-Data）")
    parser.add_argument("--project-root", help="工作区根目录（包含 config/、autosrc/、workflows/）")
    parser.add_argument("--port", type=int, default=0, help="端口；0 表示自动选择空闲端口")
    parser.add_argument("--no-browser", action="store_true", help="不自动打开浏览器")
    parser.add_argument("--version", action="store_true", help="显示版本")
    args = parser.parse_args(argv)
    if args.version:
        print(f"SRC Studio {__version__}")
        return 0
    if args.port < 0 or args.port > 65535:
        parser.error("端口必须在 0–65535 之间")
    return serve(home=args.home, project=args.project_root, port=args.port, open_browser=not args.no_browser)


def main(argv: list[str] | None = None) -> int:
    argv = list(sys.argv[1:] if argv is None else argv)
    if argv and argv[0] == "__autosrc":
        return _autosrc_entry(argv[1:])
    if argv and argv[0] == "bridge":
        from .bridge import bridge_main

        return bridge_main(argv[1:])
    if argv and argv[0] in ("-h", "--help"):
        print(
            "SRC Studio 猎迹工作台\n\n"
            "  python -m src_studio [serve] [--port N] [--no-browser] [--home DIR] [--project-root DIR]\n"
            "  python -m src_studio bridge [--home DIR] [--project-root DIR]   # stdin JSON -> stdout JSON\n"
            f"  python -m src_studio --version\n\n版本：{__version__}"
        )
        return 0
    return _serve_entry(argv)


if __name__ == "__main__":
    raise SystemExit(main())
