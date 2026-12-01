# backend/tests/core/test_codemap.py
"""#724:CODEMAP 路径存在性门。

docs/CODEMAP.md(嵌套 docs 仓)里出现的每个仓内路径都必须真实存在——
代码地图是导航件,锚点漂移(文件改名/搬目录)会让全图静默失真;本门把
「图上路径 → 盘上文件」钉成机器判定,漂移即红。

口径:
- 只检查以仓内顶级目录开头、带已知源码/文档扩展名的路径
  (backend/ frontend/ ops/ scripts/ deploy/ docker/ integrations/ docs/);
  裸文件名(main.py)、`dev/` 一次性本地件、外部 URL 不在口径内。
- 行号后缀 `file.py:123` 按 `file.py` 解析(锚点约定 = 符号为主、行号为辅)。
- docs/ 开头的路径解析到嵌套 docs 仓(仓根/docs 即其检出处)。
- docs 仓缺失时(纯主仓检出、CI、无软链的工作树)整门 skip——
  CODEMAP 本体不在主仓 git 里;同型先例:`.github/workflows/ci.yml`
  「CI checkout 无嵌套 docs 仓 → SKIP 行显式计 PASS」+ `tests/core/test_glossary_anchors.py` 同款 skip。
"""
from __future__ import annotations

import re
from pathlib import Path

import pytest

REPO_ROOT = Path(__file__).resolve().parents[3]  # backend/tests/core/ → 仓根
CODEMAP = REPO_ROOT / "docs" / "CODEMAP.md"

# 仓内顶级目录 + 扩展名闭集;字符类不含 `:`(自然截掉行号后缀)与分隔符。
# 扩展名交替按最长优先:pyi 先于 py、tsx 先于 ts、json 先于 js——否则交替在
# 短支提前命中把 `.json` 截成 `.js`(#724 修批跑门抓到的提取器截断 bug)。
_PATH_RE = re.compile(
    r"(?<![\w./\-])((?:backend|frontend|ops|scripts|deploy|docker|integrations|docs)"
    r"/[A-Za-z0-9_][A-Za-z0-9_./\-]*\."
    r"(?:pyi|py|tsx|ts|json|mjs|cjs|js|sh|yml|yaml|md|conf|txt|csv|service|timer))"
)


def _codemap_paths() -> list[str]:
    text = CODEMAP.read_text(encoding="utf-8")
    seen: dict[str, None] = {}
    for m in _PATH_RE.finditer(text):
        p = m.group(1).rstrip(".")  # 句末标点
        seen.setdefault(p, None)
    return list(seen)


def test_codemap_paths_exist() -> None:
    if not CODEMAP.exists():
        pytest.skip("docs/CODEMAP.md 不在(嵌套 docs 仓未检出)——门只在有 docs 仓的环境跑")
    missing = [p for p in _codemap_paths() if not (REPO_ROOT / p).exists()]
    assert not missing, (
        "CODEMAP 引用了不存在的仓内路径(锚点漂移,重生成或修正 CODEMAP):"
        f"\n" + "\n".join(f"  - {p}" for p in missing)
    )


def test_codemap_extracts_a_useful_number_of_paths() -> None:
    """防呆:提取器失灵(正则改坏/CODEMAP 空了)时,门会空转绿——
    钉一个下限,别让「零路径」冒充通过。"""
    if not CODEMAP.exists():
        pytest.skip("docs/CODEMAP.md 不在(嵌套 docs 仓未检出)")
    paths = _codemap_paths()
    assert len(paths) >= 29, f"CODEMAP 只提取到 {len(paths)} 条路径,提取器或正文失灵"


# 必含哨兵:四个易断支(tsx/py/docs/deploy)各钉一条,防单支正则失灵
# (如 .tsx 从扩展名闭集掉队、删掉一段正文)时下限仍被其余支撑住空转绿。
_SENTINEL_PATHS = [
    "frontend/src/tasks/TaskProvider.tsx",   # tsx 支
    "backend/ipdb/_coldstart.py",            # py 支
    "docs/tech-debt-index.md",               # docs 支(嵌套仓)
    "deploy/ops-cron-v2.sh",                 # deploy 支
]


def test_codemap_extracts_sentinel_paths() -> None:
    if not CODEMAP.exists():
        pytest.skip("docs/CODEMAP.md 不在(嵌套 docs 仓未检出)")
    paths = set(_codemap_paths())
    missing = [p for p in _SENTINEL_PATHS if p not in paths]
    assert not missing, (
        "CODEMAP 哨兵路径未被提取器抓到(对应支的正则或正文断了):"
        f"\n" + "\n".join(f"  - {p}" for p in missing)
    )
