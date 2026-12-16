"""#1062: classifications[*].sources 数组序不得随进程哈希种子漂。

根因:_merge._assess_classification 用 set 去重源名后按 set 迭代序展开,
str set 迭代序随 PYTHONHASHSEED 变 → 跨进程字节比对假红(#1041 门 5)。
修法口径:sorted(先例:指控池列表序 2026-10-30 grill Q2 人裁 sorted)。
"""

import subprocess
import sys
import textwrap
from pathlib import Path

BACKEND_DIR = Path(__file__).resolve().parents[2]

_PROBE = textwrap.dedent("""
    from types import SimpleNamespace
    from ipdb._merge import _assess_classification

    names = ["src-d", "src-c", "src-a", "src-e", "src-b"]
    obs = [
        SimpleNamespace(
            source=n, classification_type="malicious_ip", verdict="malicious",
            reliability=0.9, first_seen=None, last_seen=None, malware_name=None,
            confidence=None, comment=None, tags=None, reporter_count=None,
            extra=None, native_categories=None)
        for n in names
    ]
    ca = _assess_classification(obs, score=False)
    print([s.source for s in ca.sources])
""")


def _sources_under_seed(seed: str) -> list[str]:
    env = {"PYTHONHASHSEED": seed, "PATH": "/usr/bin:/bin"}
    out = subprocess.run([sys.executable, "-c", _PROBE],
                         cwd=BACKEND_DIR, env=env, check=True,
                         capture_output=True, text=True, timeout=60)
    return eval(out.stdout.strip())  # noqa: S307 - probe prints a list literal


def test_sources_array_order_stable_across_hash_seeds():
    order0 = _sources_under_seed("0")
    order1 = _sources_under_seed("1")
    assert order0 == sorted(order0)
    assert order0 == order1
