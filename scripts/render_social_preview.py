#!/usr/bin/env python3
"""assets/social-preview.svg → assets/social-preview.png(社会预览图重出)。

为什么有这个脚本:SVG 里的公开源总数由源数字闸(scripts/check_source_counts.py,
ADR 0018)钉着,改了 SVG 数字之后 PNG 必须重出,否则 GitHub / 社交平台拿到的还是
旧图(2026-11-25 的 PNG 写着旧数,拖到 2026-12-05 才被发现,#839 评审收尾)。
PNG 不进闸:git 里两个文件的 mtime 都是检出时间,比不出谁新谁旧。

依赖:cairosvg(需 `pip install cairosvg`;系统 python3 与 backend/.venv 都不自带)。
用法:python3 scripts/render_social_preview.py   # 覆盖 assets/social-preview.png
     python3 scripts/render_social_preview.py --check   # 只报两文件内容哈希,不写
"""
from __future__ import annotations

import hashlib
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
SVG = ROOT / "assets" / "social-preview.svg"
PNG = ROOT / "assets" / "social-preview.png"


def _sha(p: Path) -> str:
    return hashlib.sha256(p.read_bytes()).hexdigest()[:12]


def main(argv: list[str]) -> int:
    if not SVG.exists():
        print(f"FATAL 缺 {SVG.relative_to(ROOT)}", file=sys.stderr)
        return 2
    if "--check" in argv:
        if PNG.exists():
            print(f"{PNG.relative_to(ROOT)} sha256[:12]={_sha(PNG)}(不重出)")
        else:
            print(f"{PNG.relative_to(ROOT)} 不存在")
        return 0
    try:
        import cairosvg  # type: ignore[import-not-found]
    except ModuleNotFoundError:
        print(
            "FATAL 缺 cairosvg:用带它的 python3 跑(系统 python3 或 pip install cairosvg;"
            "backend/.venv 里没有)",
            file=sys.stderr,
        )
        return 2
    before = _sha(PNG) if PNG.exists() else "无"
    cairosvg.svg2png(url=str(SVG), write_to=str(PNG), output_width=1280, output_height=640)
    print(f"{SVG.relative_to(ROOT)} → {PNG.relative_to(ROOT)}: {before} → {_sha(PNG)}(1280x640)")
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
