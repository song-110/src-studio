# -*- coding: utf-8 -*-
"""PyInstaller 入口：保持 src_studio 的包上下文（相对导入可用）。"""
from __future__ import annotations

from src_studio.__main__ import main

if __name__ == "__main__":
    raise SystemExit(main())
