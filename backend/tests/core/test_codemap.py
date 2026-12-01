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
  CODEMAP 本体不在主仓 git 里,这是既定事实(#724 评审记录)。
"""
from __future__ import annotations

import re
from pathlib import Path

import pytest

REPO_ROOT = Path(__file__).resolve().parents[3]  # backend/tests/core/ → 仓根
CODEMAP = REPO_ROOT / "docs" / "CODEMAP.md"

# 仓内顶级目录 + 扩展名闭集;字符类不含 `:`(自然截掉行号后缀)与分隔符。
_PATH_RE = re.compile(
    r"(?<![\w./\-])((?:backend|frontend|ops|scripts|deploy|docker|integrations|docs)"
    r"/[A-Za-z0-9_][A-Za-z0-9_./\-]*\."
    r"(?:py|pyi|tsx|ts|mjs|cjs|js|json|sh|yml|yaml|md|conf|txt|csv|service|timer))"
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
    assert len(paths) >= 20, f"CODEMAP 只提取到 {len(paths)} 条路径,提取器或正文失灵"
