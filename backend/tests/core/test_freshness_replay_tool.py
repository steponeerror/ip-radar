"""卡 7 U0:录放工具 freshness_replay.py 自己的测试(工单 #2054)。

只测工具的纯函数与加载纪律,不碰任何数据目录:模块顶层不 import ipdb
(T1)、digest 键序不敏感值敏感(T2)、diff_points 只报变化的时刻×通道
(T3)、time_grid 在告警线两侧各 1 秒处都有点且含线本身(T4)、自检判红
对「任一通道 0 个不同」报红、字符串读数(不适用)不报红(T5)。
脚本加载办法照 test_key_replay_switch.py(importlib.util.
spec_from_file_location)。
"""
import importlib.util
import sys
import tempfile
from pathlib import Path

_SCRIPT = (Path(__file__).resolve().parents[2] / "scripts" / "freshness_replay.py")
_LOADED: dict = {}


def _load_freshness_replay():
    if not _LOADED:
        spec = importlib.util.spec_from_file_location("freshness_replay", _SCRIPT)
        mod = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(mod)
        _LOADED["mod"] = mod
    return _LOADED["mod"]


def test_module_load_does_not_import_ipdb(tmp_path, monkeypatch):
    """加载脚本模块本身不 import ipdb、不建临时重放目录(--help 不碰数据
    的前置:副作用全部发生在 main() 设好环境变量之后)。
    #2232:快照对着本测试私有目录——xdist 下别的 worker 会同时在系统临时
    目录建文件。"""
    monkeypatch.setattr(tempfile, "tempdir", str(tmp_path))
    had_ipdb = "ipdb" in sys.modules
    before = {m for m in sys.modules if m == "ipdb" or m.startswith("ipdb.")}
    tmp = Path(tempfile.gettempdir())
    before_tmp = {p.name for p in tmp.iterdir()}
    mod = _load_freshness_replay()
    after = {m for m in sys.modules if m == "ipdb" or m.startswith("ipdb.")}
    assert after - before == set()
    if not had_ipdb:
        assert "ipdb" not in sys.modules
    # 差集为空而非绝对断言:别的车道留下的同名残件不该打红本测试。
    assert {p.name for p in tmp.iterdir()} - before_tmp == set()
    assert mod is not None


def test_digest_ignores_key_order_but_not_values():
    mod = _load_freshness_replay()
    assert mod.digest({"a": 1, "b": [2, 3]}) == mod.digest({"b": [2, 3], "a": 1})
    assert mod.digest({"a": 1, "b": [2, 3]}) != mod.digest({"a": 2, "b": [2, 3]})


def test_diff_points_reports_only_changed_pairs():
    mod = _load_freshness_replay()
    a = {
        "5.0": {"D": "d", "F": "f", "G": "g1", "C": "c"},
        "6.0": {"D": "d", "F": "f", "G": "g", "C": "c"},
    }
    b = {
        "5.0": {"D": "d", "F": "f", "G": "g2", "C": "c"},
        "6.0": {"D": "d", "F": "f", "G": "g", "C": "c"},
    }
    res = mod.diff_points(a, b)
    assert res["G"]["points_differing"] == 1
    assert res["G"]["first"] == "5.0"
    for ch in ("D", "F", "C"):
        assert res[ch]["points_differing"] == 0
        assert res[ch]["first"] is None


class _Src:
    """够用的假源:time_grid 只读 name/stale_days,其余信号靠注入的量具。"""

    name = "s"
    stale_days = 7


def test_time_grid_has_one_second_each_side_of_alert_line():
    mod = _load_freshness_replay()
    m = 5000.0
    grid = mod.time_grid(
        t0=1000.0,
        sources=[_Src()],
        read_mtime=lambda s: m,
        period_of=lambda stale_days, declared=None: stale_days * 86400,
        observed_interval_h=lambda name, now, min_interval_s=None: None,
        stall_threshold_h=lambda stale_days, observed_h, period_h=None: float(stale_days * 24),
        content_status=lambda name, now: (None, 0),
        content_stall_threshold_h=lambda stale_days, period_h, declared_days: 72.0,
        slot_grid=43200,
    )
    line = m + 168 * 3600
    for want in (line - 1, line, line + 1):
        assert want in grid


def test_selfcheck_red_rows_reports_zero_channel_and_skips_na_strings():
    """T5:自检判红 = 任一通道报 0 个不同即红(先红后绿各验一遍);
    字符串读数(如「不适用(代码已改)」)不是整数读数,不算红。"""
    mod = _load_freshness_replay()
    green = ("M3", "告警线", ["D", "C"], [12, 12], ["t1", "t2"])
    assert mod.selfcheck_red_rows([green]) == []
    red = ("M4", "冻结线", ["G", "C"], [8, 0], ["t1", None])
    assert mod.selfcheck_red_rows([green, red]) == ["M4/C"]
    na = ("M2", "超龄系数", ["F"], "不适用(未找到系数定义)", "-")
    assert mod.selfcheck_red_rows([na]) == []
