"""build_identity 的行为钉子(#2388)。

① 同一目录当 pre 与 post → 退 0(顺带钉死建表确定性:两侧各起一个
   子进程独立建表,字节全同才算过);当前夹具下数据文件个数 = 25
   (G-B 判据,出处 docs/reports/2026-12-29-scale-1000/review-2346-r2.md
   字节一致段);
② 人为改一个产物字节 → 退 1 且报出文件名。变异「比较改恒同」→ ② 红。

跑法:cwd = backend/,解释器 = backend/.venv/bin/python(带 lmdb,
子进程继承 sys.executable):
  backend/.venv/bin/python -m pytest ../scripts/test_build_identity.py
"""
from __future__ import annotations

import re
import subprocess
import sys
from pathlib import Path

import pytest

SCRIPT = Path(__file__).resolve().parent / "build_identity.py"
BACKEND = SCRIPT.parent.parent / "backend"

sys.path.insert(0, str(SCRIPT.parent))
import build_identity as bi  # noqa: E402


@pytest.fixture(scope="module")
def built(tmp_path_factory):
    """跑一遍完整 CLI(两侧各建一份 v4a + v4b + v6),回 (退出码, 输出, 产物目录)。"""
    out = tmp_path_factory.mktemp("build-identity")
    r = subprocess.run(
        [sys.executable, str(SCRIPT),
         "--pre", str(BACKEND), "--post", str(BACKEND), "--out", str(out)],
        capture_output=True, text=True)
    return r.returncode, r.stdout, out


def test_same_dir_pre_post_exits_zero(built):
    """① pre 与 post 同目录 → 退 0,且数据文件个数 = 25(G-B 判据)。"""
    rc, stdout, _ = built
    assert rc == 0, stdout
    m = re.search(r"(\d+) 个数据文件 sha256 全同", stdout)
    assert m, stdout
    assert int(m.group(1)) == 25, stdout


def test_tampered_byte_exits_one_with_filename(built, capsys, tmp_path):
    """② 改一个产物字节 → 退 1 且报出文件名(比较改恒同则此测试红)。"""
    _, _, out = built
    keys = sorted(bi.sha_map(out / "pre"))
    assert keys, "无产物文件"
    target = out / "pre" / keys[0]  # 任意一个入对比的数据文件(meta.json 不入对比,不改它)
    assert target.name != "meta.json"
    data = bytearray(target.read_bytes())
    data[0] ^= 0xFF
    target.write_bytes(bytes(data))
    rc = bi.report(bi.compare(out / "pre", out / "post"))
    captured = capsys.readouterr().out
    assert rc == 1
    assert target.relative_to(out / "pre").as_posix() in captured


def test_meta_json_excluded_from_compare(built):
    """旁证一:meta.json 的 build_seconds 计时不入对比(同一目录两侧计时不同仍全同)。"""
    _, _, out = built
    assert "v4a/segtable.v4.1/meta.json" not in bi.sha_map(out / "pre")


def test_compare_on_untouched_dirs_is_empty(built):
    """旁证二:② 只改了 v4a 首个文件;未动过的 v4b 目录 compare 为空
    (② 报的差异确实来自变异,不是两侧建表本身不齐)。"""
    _, _, out = built
    assert bi.compare(out / "pre" / "v4b", out / "post" / "v4b") == []
