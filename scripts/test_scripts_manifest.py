"""scripts/ 名册与目录一致性检查(#2125,结构批乙)。

第一版只拦两条(任务书 §5.2,先窄后宽):
1. 名单与目录一致:新文件没登记红、登记了但文件没了也红;
2. scripts/README.md 里出现的路径必须都是名册的键(索引不漂移)。
callers / tests 两列登记但不拦,存在性拦截留后续票。

跑法:cwd 必须是 backend/(repo_gates 的 `python -m pytest ../scripts`),
scripts/ 没有 __init__.py,裸 import 靠 sys.path 插入 scripts/。
"""
from pathlib import Path
import ast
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


def test_manifest_source_has_no_duplicate_keys():
    """review-2256-r3 P2:字典字面量同键后者覆盖前者,import 后数键数
    对不上真相(重复键已被解释器吞掉);ast 读源码里 MANIFEST 赋值的
    Dict 节点数键,重复即红。合并 origin/master 双方各留一条时最容易复发。"""
    tree = ast.parse((SCRIPTS / "scripts_manifest.py").read_text(encoding="utf-8"))
    manifests = [
        n.value for n in ast.walk(tree)
        if isinstance(n, ast.Assign)
        and any(isinstance(t, ast.Name) and t.id == "MANIFEST" for t in n.targets)
    ]
    assert len(manifests) == 1, f"MANIFEST 赋值应恰一处,实见 {len(manifests)}"
    dups = []
    seen = set()
    for k in manifests[0].keys:
        key = ast.literal_eval(k)
        if key in seen:
            dups.append(key)
        seen.add(key)
    assert dups == [], f"MANIFEST 源码里有重复键(后值覆盖前值): {dups}"


def test_readme_paths_are_registered():
    """scripts/README.md 里出现的路径都必须是名册的键(或名册/测试自己)。
    README 由名册生成口径维护:索引漂了以名册为准。"""
    text = (SCRIPTS / "README.md").read_text(encoding="utf-8")
    allowed = set(scripts_manifest.MANIFEST) | SELF
    found = set(re.findall(r"`([A-Za-z0-9][A-Za-z0-9_./@+-]*)`", text))
    stray = sorted(p for p in found if p not in allowed and ("/" in p or "." in p))
    assert stray == [], f"README 出现了名册之外的路径: {stray}"
    # review-2256-r3 P2:同一路径两行 = 合并时双方条目都留下的残影,同一份索引自相矛盾。
    counted = re.findall(r"^- `(\S+)` —", text, flags=re.M)
    repeated = sorted({p for p in counted if counted.count(p) > 1})
    assert repeated == [], f"README 工具清单里同一路径出现多行: {repeated}"
