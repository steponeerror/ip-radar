"""登记处单测:卡 4 / #2055 U2。设计件 design-card4-thread-registry.md §2,
接口面见 backend/ipdb/_background.py 模块头注释。等待动作签名
``wait(budget_seconds) -> bool``(收到「最多等几秒」、回「等到了没有」),
停止动作无参。"""
import logging
import threading
import time

import pytest

from ipdb import _background

# import 期单例 UpdateManager 已自登记(卡 4 U3)。本文件的单测要在
# 干净的登记处上断言精确名单,夹具先把既有条目摘走、测完按原动作放回。


@pytest.fixture(autouse=True)
def _clean_registry():
    before = set(_background.names())
    for name in before:
        _background.unregister(name)
    yield
    for name in set(_background.names()):
        _background.unregister(name)
    if "update-manager" in before:
        # 单例条目按原动作放回(conftest 收尾夹具靠名单工作,恢复原状)
        from ipdb import manager
        _background.register("update-manager",
                             manager.cancel_all, manager.wait_idle)


def test_stop_and_wait_reverse_order_each_wait_called_once():
    """事 1:先停全部、再等全部(ADR 决策一的核心性质:所有件先同时收到
    停止信号)。单个 calls 列表钉住两阶段不交错——逐条「停完就等」的
    实现过不了这条。"""
    calls = []

    def make(name):
        return (
            lambda: calls.append("stop-" + name),
            lambda budget: calls.append("wait-" + name) or True,
        )

    for name in ("甲", "乙", "丙"):
        stop, wait = make(name)
        _background.register(name, stop=stop, wait=wait)

    unfinished = _background.stop_all_and_wait(1.0)
    assert unfinished == []
    assert calls == ["stop-丙", "stop-乙", "stop-甲",
                     "wait-丙", "wait-乙", "wait-甲"]


def test_wait_count_only_counts_entries_with_wait_action():
    """#2328 三审:总时限按「带等待动作的条数」算,这个过滤要有独立
    测试钉住(变异:改成数全部条目 `return len(_entries)`,红原文进
    工作日志)。只有 stop 的条目不计;带 wait 的计 1;同名重登记把
    wait 顶成 None 后回 0;unregister 之后仍为 0。"""
    _background.register("只有停", stop=lambda: None, wait=None)
    assert _background.wait_count() == 0
    _background.register("带等待", stop=None, wait=lambda b: True)
    assert _background.wait_count() == 1
    _background.register("带等待", stop=None, wait=None)  # 同名顶掉旧条
    assert _background.wait_count() == 0
    _background.unregister("带等待")
    assert _background.wait_count() == 0


def test_wait_returning_false_goes_into_unfinished():
    """事 2:等待回「没等到」的那条进名单,其余照常。"""
    _background.register("好", stop=None, wait=lambda budget: True)
    _background.register("坏", stop=None, wait=lambda budget: False)
    unfinished = _background.stop_all_and_wait(1.0)
    assert unfinished == ["坏"]


def test_budget_split_evenly_and_leftover_reallocated():
    """事 3:均分 = 剩余墙钟 ÷ 还没等的条数(不是 ÷ 总条数)。「吃光的」
    只睡自己那份的一半并回真,让出半份:第二条收到的预算应为
    0.75 / 2 = 0.375(÷ 剩余条数);按总条数均分只会给 0.2,过不了这条。"""
    received = []

    def hog(budget):
        received.append(budget)
        time.sleep(budget / 2)  # 只睡自己那份的一半,回真
        return True

    # 登记序:快1、快2、吃光的 → 倒序等的时候吃光的先等(拿到 0.9/3),
    # 它睡一半让出半份,快1 拿到 0.75/2 = 0.375。
    _background.register("快1", stop=None,
                         wait=lambda b: received.append(b) or True)
    _background.register("快2", stop=None,
                         wait=lambda b: received.append(b) or True)
    _background.register("吃光的", stop=None, wait=hog)

    unfinished = _background.stop_all_and_wait(0.9)
    assert unfinished == []
    assert len(received) == 3
    assert received[0] == pytest.approx(0.3, rel=0.3)
    assert received[1] == pytest.approx(0.375, rel=0.2)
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


def test_wait_action_raising_goes_unfinished_and_later_still_waited(caplog):
    """事 9(评审 P2):等待动作抛异常 → 该条进名单、日志带名字和
    exc_info;排在它后面的条目仍被等。删掉 wait 外的 try/except
    这条就红。"""

    def boom(budget):
        raise ValueError("等待动作炸了")

    waited = []
    _background.register("炸等", stop=None, wait=boom)
    _background.register("好等", stop=None,
                         wait=lambda b: waited.append(True) or True)
    with caplog.at_level(logging.ERROR, logger="ipdb._background"):
        unfinished = _background.stop_all_and_wait(1.0)
    assert unfinished == ["炸等"]
    assert waited == [True]
    assert any("炸等" in rec.getMessage() and rec.exc_info
               for rec in caplog.records)


def test_budget_exhausted_midway_skips_remaining_waits():
    """事 10(评审 P2):前一条用光时限后回真 → 后面那条进名单,且它的
    等待动作没被调(时限用完后不再开等)。删掉 left <= 0 分支这条就红。"""
    waited = []

    def burn(budget):
        time.sleep(budget * 3)  # 它只分到一半,睡三倍把剩余时限整个吃光
        return True

    # 登记序保证倒序等的时候烧光的先等、把时限用光。
    _background.register("没等到", stop=None,
                         wait=lambda b: waited.append(True) or True)
    _background.register("烧光的", stop=None, wait=burn)
    unfinished = _background.stop_all_and_wait(0.4)
    assert unfinished == ["没等到"]
    assert waited == []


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
    assert out["with_module"] == out["bare"]


def test_join_thread_returns_bool_and_skips_dead_threads():
    """U4:等线程退出,回「它已经不在跑」。没起过(None / 未 start)或已
    结束的线程不 join 直接回真;还在跑的等不进时限回假、等到回真。"""
    never_started = threading.Thread(target=lambda: None, daemon=True)
    assert _background.join_thread(never_started, 1.0) is True
    assert _background.join_thread(None, 1.0) is True
    ev = threading.Event()
    running = threading.Thread(target=ev.wait, args=(30.0,), daemon=True)
    running.start()
    assert _background.join_thread(running, 0.05) is False   # 等不进
    ev.set()
    assert _background.join_thread(running, 1.0) is True     # 等到了
