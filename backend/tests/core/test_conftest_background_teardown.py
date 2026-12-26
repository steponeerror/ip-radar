"""收尾夹具探针:backend/tests/conftest.py 的 autouse 夹具
``background_threads_teardown``(卡 4 / #2055 U2)。

照 tests/core/test_conftest_pins_data_dir.py 的 ``_run_probe_child``:探针
测试文件写进临时目录,``PYTHONPATH`` = backend/tests + backend,
``-p conftest`` 起最小 pytest 子进程加载仓里这份 conftest。现在产品代码
还没有人登记,夹具对现有测试是空操作;探针里显式 ``import ipdb._background``
登记假件验证三条通路:登记 → 收尾停掉并等完(退出 0、停止动作真跑过)、
等不完 → 收尾断言红(退出非 0、输出带夹具消息和名字)、不登记 → 退出 0。
"""
import os
import subprocess
import sys
import tempfile
from pathlib import Path

_TESTS_DIR = Path(__file__).resolve().parent.parent


def _run_probe_child(probe_body: str, expect_ok: bool) -> subprocess.CompletedProcess:
    with tempfile.TemporaryDirectory(prefix="card4-probe-") as td:
        probe = Path(td) / "test_background_teardown_probe.py"
        probe.write_text(probe_body)
        env = dict(os.environ)
        env["PYTHONPATH"] = os.pathsep.join(
            [str(_TESTS_DIR), str(_TESTS_DIR.parent)])  # backend/tests + backend
        r = subprocess.run(
            [sys.executable, "-m", "pytest", str(probe),
             "-p", "conftest", "-p", "no:cacheprovider", "-q"],
            cwd=td, env=env, capture_output=True, text=True, timeout=300,
            check=False)
        if expect_ok:
            assert r.returncode == 0, f"子进程 pytest 红:\n{r.stdout}\n{r.stderr}"
        return r


def test_teardown_stops_registered_thread_and_runs_stop_action(tmp_path):
    """探针 ①:登记「停止动作往临时文件写一行、等待回真」→ 子进程退出 0,
    文件里有那一行(停止动作在收尾真的被调过)。"""
    side = tmp_path / "stop-side-effect.txt"
    body = (
        "import ipdb._background\n"
        f"def stop():\n"
        f"    with open({str(side)!r}, 'w', encoding='utf-8') as f:\n"
        f"        f.write('stopped\\n')\n"
        "def test_probe():\n"
        "    ipdb._background.register('探针件', stop=stop,\n"
        "                             wait=lambda budget: True)\n"
    )
    r = _run_probe_child(body, expect_ok=True)
    assert side.read_text(encoding="utf-8") == "stopped\n"
    assert "passed" in r.stdout


def test_teardown_fails_when_wait_never_finishes(tmp_path):
    """探针 ②:登记「等待恒回假」→ 子进程退出非 0,输出含收尾夹具的
    断言消息和那个名字。"""
    body = (
        "import ipdb._background\n"
        "def test_probe():\n"
        "    ipdb._background.register('赖着不走的', stop=None,\n"
        "                             wait=lambda budget: False)\n"
    )
    r = _run_probe_child(body, expect_ok=False)
    assert r.returncode != 0
    combined = r.stdout + r.stderr
    assert "秒内停下" in combined
    assert "赖着不走的" in combined


def test_teardown_noop_without_registrations(tmp_path):
    """探针 ③:什么都不登记 → 退出 0(夹具对空登记是空操作)。"""
    body = (
        "def test_probe():\n"
        "    assert True\n"
    )
    r = _run_probe_child(body, expect_ok=True)
    assert "passed" in r.stdout
