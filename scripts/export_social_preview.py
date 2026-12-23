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

import os
import subprocess
import sys
from pathlib import Path


def _find_venv_py(repo_root: Path) -> Path:
    """固定环境的位置按顺序找:本检出的 dev/venv-preview → 环境变量
    IP_RADAR_PREVIEW_VENV → 主检出的 dev/venv-preview(工作树里跑时主检出才有)。
    都没有就返回本检出下的默认路径(由调用方报建法)。"""
    candidates = [repo_root / "dev" / "venv-preview"]
    env_dir = os.environ.get("IP_RADAR_PREVIEW_VENV")
    if env_dir:
        candidates.append(Path(env_dir))
    try:
        common_dir = subprocess.run(
            ["git", "rev-parse", "--path-format=absolute", "--git-common-dir"],
            cwd=repo_root, capture_output=True, text=True, check=True,
        ).stdout.strip()
        if common_dir:
            candidates.append(Path(common_dir).parent / "dev" / "venv-preview")
    except (OSError, subprocess.CalledProcessError):
        pass
    for cand in candidates:
        py = cand / "bin" / "python"
        if py.exists():
            return py
    return candidates[0] / "bin" / "python"


REPO_ROOT = Path(__file__).resolve().parent.parent
VENV_PY = _find_venv_py(REPO_ROOT)
SVG = REPO_ROOT / "assets" / "social-preview.svg"
PNG = REPO_ROOT / "assets" / "social-preview.png"

# 脚本必须用固定 venv 的解释器跑(dev/venv-preview),否则退出码 3。
# 固定环境不存在时先报建法(退 2),再判解释器(退 3)——顺序不能反:
# venv 不存在时解释器比较必然不等,先比就会把「没装」误报成「用错解释器」。
if not VENV_PY.exists():
    print("错误:固定环境 dev/venv-preview 不存在。建法(两条命令,一次性):")
    print("  backend/.venv/bin/python -m venv dev/venv-preview")
    print("  dev/venv-preview/bin/pip install -r dev/venv-preview/requirements.txt")
    print("本脚本不自动装包。")
    sys.exit(2)
# 判解释器不能比 resolve() 后的真实路径:venv 的 bin/python 本身是指向系统
# 解释器的软链,resolve 后两边相同,系统 python 会被当成 venv 放行。比 sys.prefix
# (venv 下它等于 venv 根目录)才分得开。
try:
    same = Path(sys.prefix).resolve() == VENV_PY.parent.parent.resolve()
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
    if not SVG.exists():
        print(f"错误:找不到源 SVG {SVG}", file=sys.stderr)
        return 2

    import cairosvg  # 固定 venv 内可用;钉版本见 dev/venv-preview/requirements.txt

    cairosvg.svg2png(url=str(SVG), write_to=str(PNG), output_width=1280, output_height=640)
    size = PNG.stat().st_size
    print(f"已导出 {PNG}({size} 字节,1280×640)")
    print("上传到 GitHub 仓库 Settings → Social preview:跑 scripts/upload_social_preview.py"
          "(第一次会弹窗口由所有者登录一次,之后全自动)。")
    return 0


if __name__ == "__main__":
    sys.exit(main())
