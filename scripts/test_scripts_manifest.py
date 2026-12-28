"""scripts/ 名册与目录一致性检查(#2125,结构批乙)。

第一版只拦两条(任务书 §5.2,先窄后宽):
1. 名单与目录一致:新文件没登记红、登记了但文件没了也红;
2. scripts/README.md 里出现的路径必须都是名册的键(索引不漂移)。
callers / tests 两列登记但不拦,存在性拦截留后续票。

跑法:cwd 必须是 backend/(repo_gates 的 `python -m pytest ../scripts`),
scripts/ 没有 __init__.py,裸 import 靠 sys.path 插入 scripts/。
"""
from pathlib import Path
import re

import scripts_manifest

SCRIPTS = Path(__file__).resolve().parent

# 名册模块和本测试自己不进「实际文件集」——不排除自己,门永远红。
SELF = {"scripts_manifest.py", "test_scripts_manifest.py"}


def _actual_files() -> set:
    out = set()
    for p in SCRIPTS.rglob("*"):
        if not p.is_file():
            continue
        if "__pycache__" in p.parts or ".pytest_cache" in p.parts:
            continue
        rel = p.relative_to(SCRIPTS).as_posix()
        if rel in SELF:
            continue
        out.add(rel)
    return out


def test_manifest_matches_directory():
    """scripts/ 每个文件都登记了:新脚本落地没登记、文件删了名册没跟上,都红。"""
    actual = _actual_files()
    assert actual == set(scripts_manifest.MANIFEST), (
        f"名册与 scripts/ 不一致;差集: "
        f"未登记 {sorted(actual - set(scripts_manifest.MANIFEST))} / "
        f"登记了但不存在 {sorted(set(scripts_manifest.MANIFEST) - actual)}")


def test_readme_paths_are_registered():
    """scripts/README.md 里出现的路径都必须是名册的键(或名册/测试自己)。
    README 由名册生成口径维护:索引漂了以名册为准。"""
    text = (SCRIPTS / "README.md").read_text(encoding="utf-8")
    allowed = set(scripts_manifest.MANIFEST) | SELF
    found = set(re.findall(r"`([A-Za-z0-9][A-Za-z0-9_./@+-]*)`", text))
    stray = sorted(p for p in found if p not in allowed and ("/" in p or "." in p))
    assert stray == [], f"README 出现了名册之外的路径: {stray}"
