#!/usr/bin/env python3
"""导出仓库首页社交预览图 assets/social-preview.svg → assets/social-preview.png。

所有者裁决(2026-12-23 12:55,Q16):「装个固定环境方便后面出图」——
每次加源后都要重出预览图,为此固定一个专用 venv,不依赖任何临时环境。

环境(一次性建好,不入 git;dev/ 已 gitignore):
    backend/.venv/bin/python -m venv dev/venv-preview
    dev/venv-preview/bin/pip install -r dev/venv-preview/requirements.txt

用法(在仓库根跑):
    dev/venv-preview/bin/python scripts/export_social_preview.py

输出:覆盖 assets/social-preview.png(1280×640,GitHub 社交预览推荐尺寸)。
venv 不存在时打印建法并退出码 2;本脚本绝不自动装包。
"""

from __future__ import annotations

import sys
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent
VENV_PY = REPO_ROOT / "dev" / "venv-preview" / "bin" / "python"
SVG = REPO_ROOT / "assets" / "social-preview.svg"
PNG = REPO_ROOT / "assets" / "social-preview.png"

# 脚本必须用固定 venv 的解释器跑(dev/venv-preview),否则退出码 3。
# 比较真实路径,兼容 macOS /bin → /usr/bin 之类的符号链接布局。
try:
    same = Path(sys.executable).resolve() == VENV_PY.resolve()
except OSError:
    same = False
if not same:
    print(
        "错误:请用固定 venv 解释器运行本脚本(dev/venv-preview),"
        f"当前解释器是 {sys.executable}",
        file=sys.stderr,
    )
    sys.exit(3)


def main() -> int:
    if not VENV_PY.exists():
        print("错误:固定环境 dev/venv-preview 不存在。建法(两条命令,一次性):")
        print("  backend/.venv/bin/python -m venv dev/venv-preview")
        print("  dev/venv-preview/bin/pip install -r dev/venv-preview/requirements.txt")
        print("本脚本不自动装包。")
        return 2
    if not SVG.exists():
        print(f"错误:找不到源 SVG {SVG}", file=sys.stderr)
        return 2

    import cairosvg  # 固定 venv 内可用;钉版本见 dev/venv-preview/requirements.txt

    cairosvg.svg2png(url=str(SVG), write_to=str(PNG), output_width=1280, output_height=640)
    size = PNG.stat().st_size
    print(f"已导出 {PNG}({size} 字节,1280×640)")
    print("上传到 GitHub 仓库 Settings → Social preview 需所有者亲手操作(脚本无权限)。")
    return 0


if __name__ == "__main__":
    sys.exit(main())
