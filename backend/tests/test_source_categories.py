"""`ipdb/_source_categories.py` 只读命令的测试(票 #1487;评审 P2-3,PR #1533)。

分类表的唯一来源是这条命令;`discover_categories()` 的类筛选是
`_registry._discover_sources` 的手写镜像,两侧漂移只会静默少源或全落
other——本文件把命令输出钉在注册表共享表与源名册上。子进程那条覆盖
生产 stub 分支(绕开 `ipdb/__init__` 的 import 链)与「不读数据目录、
不建目录」的只读承诺(`IP_RADAR_DATA_DIR` 指向不存在的临时路径)。
"""

import os
import subprocess
import sys
from pathlib import Path

BACKEND_DIR = Path(__file__).resolve().parents[1]
SCRIPT = BACKEND_DIR / "ipdb" / "_source_categories.py"


def _parse(stdout: str) -> dict[str, str]:
    rows = {}
    for line in stdout.splitlines():
        name, _, category = line.partition("\t")
        rows[name] = category
    return rows


def test_categories_match_registry_table():
    """进程内:命令输出 == 注册表共享表;源名集合 == 注册表源名册。"""
    import ipdb._registry as reg
    from ipdb._source_categories import discover_categories

    rows = discover_categories()
    assert len(rows) == len(set(name for name, _ in rows)), "源名不重复"
    table = dict(rows)
    assert table == dict(reg.SOURCE_CATEGORIES), "命令输出与注册表共享表漂移"
    roster_names = {s.name for s in reg.default._sources}
    assert set(table) == roster_names, "命令覆盖的源名集合与源名册漂移"


def test_subprocess_stub_cleanup_in_fresh_process(tmp_path):
    """子进程（评审 P2-3 可选补法，#1533 r2）：pytest 进程里 `ipdb` 必已导入，
    stub 分支的 finally 清理走不到——这里在干净解释器里先调一次
    `discover_categories()`，钉住「"ipdb" 不在 sys.modules 且 sys.path 复原」。"""
    snippet = (
        "import importlib.util, sys\n"
        "saved_path = list(sys.path)\n"
        f"spec = importlib.util.spec_from_file_location('_src_cats_probe', r'''{SCRIPT}''')\n"
        "mod = importlib.util.module_from_spec(spec)\n"
        "spec.loader.exec_module(mod)\n"
        "rows = mod.discover_categories()\n"
        "assert rows, 'no categories discovered'\n"
        "assert 'ipdb' not in sys.modules, 'stub ipdb left in sys.modules'\n"
        "assert not any(k.startswith('ipdb.') for k in sys.modules), 'ipdb.* left in sys.modules'\n"
        "assert sys.path == saved_path, 'sys.path not restored'\n"
    )
    missing_dir = tmp_path / "no-such-data-dir-cleanup"
    env = dict(os.environ)
    env["IP_RADAR_DATA_DIR"] = str(missing_dir)
    proc = subprocess.run(
        [sys.executable, "-c", snippet],
        cwd=str(tmp_path),
        env=env, capture_output=True, text=True, timeout=180,
    )
    assert proc.returncode == 0, proc.stderr
    assert not missing_dir.exists(), "命令不得创建数据目录"


def test_subprocess_stub_branch_is_read_only(tmp_path):
    """子进程:别的 cwd + `IP_RADAR_DATA_DIR` 指向不存在的目录 → 输出仍与
    上表相等,且该目录没被创建(纯导入、不读数据目录、不联网)。"""
    missing_dir = tmp_path / "no-such-data-dir"
    env = dict(os.environ)
    env["IP_RADAR_DATA_DIR"] = str(missing_dir)
    proc = subprocess.run(
        [sys.executable, str(SCRIPT)],
        cwd=str(tmp_path),  # 别的 cwd,验证与 cwd 无关
        env=env, capture_output=True, text=True, timeout=180,
    )
    assert proc.returncode == 0, proc.stderr
    import ipdb._registry as reg
    from ipdb._source_categories import discover_categories

    assert _parse(proc.stdout) == dict(discover_categories())
    assert not missing_dir.exists(), "命令不得创建数据目录"
