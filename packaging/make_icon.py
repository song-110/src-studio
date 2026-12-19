# -*- coding: utf-8 -*-
"""从 branding/logo-source.jpg 生成 Web / exe / DSH 插件图标。

logo 由用户提供；本脚本只做等比缩放与中心方形裁切，不改变画面内容。
输出：
  src_studio/web/logo.png / favicon.png
  packaging/assets/src-studio.png / src-studio.ico
  dsh-plugins/src-studio/icon.png
"""
from __future__ import annotations

from pathlib import Path

from PIL import Image

HERE = Path(__file__).resolve().parent
REPO = HERE.parent
SOURCE = REPO / "branding" / "logo-source.jpg"


def square_logo(size: int) -> Image.Image:
    if not SOURCE.exists():
        raise SystemExit(f"缺少 logo 源文件：{SOURCE}")
    img = Image.open(SOURCE).convert("RGB")
    w, h = img.size
    side = min(w, h)
    left = (w - side) // 2
    top = (h - side) // 2
    img = img.crop((left, top, left + side, top + side))
    return img.resize((size, size), Image.Resampling.LANCZOS)


def save_png(img: Image.Image, path: Path) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    img.save(path, format="PNG", optimize=True)


def main() -> None:
    web = REPO / "src_studio" / "web"
    assets = HERE / "assets"
    plugin = REPO / "dsh-plugins" / "src-studio"
    save_png(square_logo(256), web / "logo.png")
    save_png(square_logo(64), web / "favicon.png")
    save_png(square_logo(256), plugin / "icon.png")
    big = square_logo(512)
    save_png(big, assets / "src-studio.png")
    big.save(
        assets / "src-studio.ico",
        format="ICO",
        sizes=[(16, 16), (24, 24), (32, 32), (48, 48), (64, 64), (128, 128), (256, 256)],
    )
    for path in (web / "logo.png", web / "favicon.png", plugin / "icon.png", assets / "src-studio.ico"):
        print(f"{path.relative_to(REPO)}  {path.stat().st_size} bytes")


if __name__ == "__main__":
    main()
