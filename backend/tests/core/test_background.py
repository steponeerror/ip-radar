"""登记处单测:卡 4 / #2055 U2。设计件 design-card4-thread-registry.md §2,
接口面见 backend/ipdb/_background.py 模块头注释。等待动作签名
``wait(budget_seconds) -> bool``(收到「最多等几秒」、回「等到了没有」),
停止动作无参。"""
import logging
import threading
import time

import pytest

from ipdb import _background


@pytest.fixture(autouse=True)
def _clean_registry():
    before = set(_background.names())
    yield
    for name in set(_background.names()) - before:
        _background.unregister(name)


def test_stop_and_wait_reverse_order_each_wait_called_once():
    """事 1:停止顺序 = 登记倒序;等待动作各调一次;回空名单。"""
    order = []
    waits = []

    def make(name):
        return (
            lambda: order.append("stop-" + name),
            lambda budget: waits.append("wait-" + name) or True,
        )

    for name in ("甲", "乙", "丙"):
        stop, wait = make(name)
        _background.register(name, stop=stop, wait=wait)

    unfinished = _background.stop_all_and_wait(1.0)
    assert unfinished == []
    assert order == ["stop-丙", "stop-乙", "stop-甲"]
    # 等待阶段同一倒序,每条恰好一次
    assert waits == ["wait-丙", "wait-乙", "wait-甲"]


def test_wait_returning_false_goes_into_unfinished():
    """事 2:等待回「没等到」的那条进名单,其余照常。"""
    _background.register("好", stop=None, wait=lambda budget: True)
    _background.register("坏", stop=None, wait=lambda budget: False)
    unfinished = _background.stop_all_and_wait(1.0)
    assert unfinished == ["坏"]


def test_budget_split_evenly_and_leftover_reallocated():
    """事 3:均分 = 剩余墙钟 ÷ 还没等的条数。第一条故意用光自己那份,
    后两条仍各收到 > 0(早结束让时间给后面)。"""
    received = []

    def hog(budget):
        received.append(budget)
        time.sleep(budget)  # 故意用光自己那份
        return True

    _background.register("吃光的", stop=None, wait=hog)
    _background.register("快1", stop=None,
                         wait=lambda b: received.append(b) or True)
    _background.register("快2", stop=None,
                         wait=lambda b: received.append(b) or True)

    unfinished = _background.stop_all_and_wait(0.9)
    assert unfinished == []
    assert len(received) == 3
    assert received[0] == pytest.approx(0.3, rel=0.3)
    assert received[1] > 0
    assert received[2] > 0


def test_unregister_idempotent():
    """事 4:没登记过的名字注销不抛;登记后注销两次也不抛。"""
    _background.unregister("没有过的名字")
    _background.register("甲", stop=None, wait=None)
    _background.unregister("甲")
    _background.unregister("甲")
    assert _background.names() == []


def test_same_name_reregister_moves_to_tail_and_drops_old_actions():
    """事 5:同名再登记顶掉旧条并挪到表尾;旧的停止 / 等待动作不再被调。"""
    calls = []
    _background.register("同", stop=lambda: calls.append("旧停"),
                         wait=lambda b: calls.append("旧等") or True)
    _background.register("同", stop=lambda: calls.append("新停"),
                         wait=lambda b: calls.append("新等") or True)
    assert _background.names() == ["同"]
    unfinished = _background.stop_all_and_wait(1.0)
    assert unfinished == []
    assert calls == ["新停", "新等"]


def test_unique_name_sequence_not_recycled():
    """事 6:第一个实例叫本名,之后 kind-2、kind-3;注销不回收序号。"""
    assert _background.unique_name("x") == "x"
    assert _background.unique_name("x") == "x-2"
    assert _background.unique_name("x") == "x-3"
    _background.unregister("x")
    assert _background.unique_name("x") == "x-4"


def test_stop_exception_logged_others_continue(caplog):
    """事 7:停止动作抛异常只记日志(带名字),其余照常;名单里只有真
    没等到的。"""
    def bad_stop():
        raise RuntimeError("停不下")

    _background.register("炸", stop=bad_stop, wait=lambda b: True)
    _background.register("好", stop=lambda: None, wait=lambda b: True)
    with caplog.at_level(logging.ERROR, logger="ipdb._background"):
        unfinished = _background.stop_all_and_wait(1.0)
    assert unfinished == []
    assert any("炸" in rec.getMessage() and rec.exc_info for rec in caplog.records)


def test_zero_timeout_all_unfinished_but_all_stops_called():
    """事 8:时限 0 → 有等待动作的条目全部进「没等完」,停止动作仍都被调;
    没有等待动作的条目不进名单。"""
    stops = []
    _background.register("甲", stop=lambda: stops.append("甲"),
                         wait=lambda b: True)
    _background.register("乙", stop=lambda: stops.append("乙"),
                         wait=lambda b: False)
    _background.register("丙", stop=lambda: stops.append("丙"), wait=None)
    unfinished = _background.stop_all_and_wait(0)
    assert sorted(unfinished) == ["乙", "甲"]
    assert stops == ["丙", "乙", "甲"]


def test_import_purity_matches_bare_ipdb_import():
    """判据③守卫:import ipdb._background 引入的 ipdb 系模块集合 ==
    裸 ``import ipdb`` 的集合。基线事实:ipdb/__init__.py 本来就 eager
    import 全包(约 120 个 ipdb 系模块),原任务书「只有两个」的口径
    在本仓不可能成立,2026-12-26 主会话裁改集合比对——登记处自身
    不得多拉任何 ipdb 模块。干净子进程各跑一次取集合。"""
    import os
    import subprocess
    import sys
    from pathlib import Path

    backend_dir = Path(__file__).resolve().parents[2]
    code = (
        "import sys; import ipdb{suffix}; "
        "print('\\n'.join(sorted(m for m in sys.modules if m.startswith('ipdb'))))"
    )
    env = dict(os.environ, PYTHONPATH=str(backend_dir))
    out = {}
    for key, suffix in (("bare", ""), ("with_module", "._background")):
        r = subprocess.run(
            [sys.executable, "-c", code.format(suffix=suffix)],
            capture_output=True, text=True, env=env,
            cwd=str(backend_dir), timeout=120, check=True)
        out[key] = set(r.stdout.splitlines())
    assert out["with_module"] - {"ipdb._background"} == out["bare"]
