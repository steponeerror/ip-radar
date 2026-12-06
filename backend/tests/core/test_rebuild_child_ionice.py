"""#657:重建子进程 IO 优先级 = best-effort 最低档(ioprio_set BE+7)。
#932 起兼收同一子进程入口的 CPU 优先级姊妹开关(nice)用例,见文件尾。

断言用字面值 0x4007(linux/ioprio.h:IOPRIO_CLASS_BE=2,左移 13 位,
层内档位 7),不用被测模块自己的常量——否则把常量改成空闲档(3)或
档位 4,测试照样绿(#657 评审 M1)。每条用例结束把本进程优先级还原
到进场值,不把 pytest 进程留在 BE+7。"""

import os
import sys

import pytest

from ipdb import _rebuild_child

_BE_N7 = 0x4007          # (2 << 13) | 7

pytestmark = pytest.mark.skipif(sys.platform != "linux",
                                reason="ioprio 是 Linux syscall;"
                                "表外架构下用例 1 刻意红而不跳(防呆)")


@pytest.fixture
def restore_io_priority():
    before = _rebuild_child._get_io_priority()
    yield before
    if before is not None:
        nr_set, _ = _rebuild_child._IOPRIO_SYSCALLS.get(
            sys.platform == "linux" and __import__("platform").machine(),
            (None, None))
        if nr_set is not None:
            _rebuild_child._set_io_priority_raw(nr_set, before)


def test_constants_match_linux_ioprio_h():
    """常量出处:linux/ioprio.h。"""
    assert (_rebuild_child._IOPRIO_CLASS_BE,
            _rebuild_child._IOPRIO_BE_LEVEL,
            _rebuild_child._IOPRIO_CLASS_SHIFT,
            _rebuild_child._IOPRIO_WHO_PROCESS) == (2, 7, 13, 1)


def test_set_io_low_priority_reads_back_be_n7(restore_io_priority):
    """设 best-effort 最低档后 ioprio_get 读回 0x4007:class=BE(2)、数据=7。"""
    before = _rebuild_child._get_io_priority()
    assert before is not None, "ioprio_get 读不到:检查架构编号表"
    assert _rebuild_child.set_io_low_priority() is True, \
        "ioprio_set 失败:降到 BE 最低档无需 CAP_SYS_NICE,不该失败"
    after = _rebuild_child._get_io_priority()
    assert after == _BE_N7, \
        f"读回 {after:#x}(进场 {before:#x}),期望 0x4007 = BE(2)+7"


def test_maybe_set_skips_when_env_zero(monkeypatch):
    """IP_RADAR_REBUILD_IONICE=0 时开关函数不碰 syscall(探针计数为 0)。"""
    calls = []
    monkeypatch.setattr(_rebuild_child, "set_io_low_priority",
                        lambda: calls.append(1) or True)
    monkeypatch.setenv("IP_RADAR_REBUILD_IONICE", "0")
    _rebuild_child._maybe_set_io_low_priority()
    assert calls == []


def test_maybe_set_default_on_calls_setter(monkeypatch):
    """缺省(未设 env)开关打开:探针被调一次。"""
    calls = []
    monkeypatch.setattr(_rebuild_child, "set_io_low_priority",
                        lambda: calls.append(1) or True)
    monkeypatch.delenv("IP_RADAR_REBUILD_IONICE", raising=False)
    _rebuild_child._maybe_set_io_low_priority()
    assert calls == [1]


def test_maybe_set_default_on_sets_be_n7(monkeypatch, restore_io_priority):
    """缺省开关走真实路径一次后,本进程优先级 = 0x4007(与 _main 开头同形)。"""
    monkeypatch.delenv("IP_RADAR_REBUILD_IONICE", raising=False)
    _rebuild_child._maybe_set_io_low_priority()
    assert _rebuild_child._get_io_priority() == _BE_N7


# ── #932:CPU 优先级 nice(IP_RADAR_REBUILD_NICE,缺省 10)──
# 三条用例各钉一个变异:①删 os.nice 调用或缺省改非 10 → 用例 1 红;
# ②删 0/负数守卫 → 用例 2 红;③删非整数解析守卫 → 用例 3 红。
# 还原夹具:非特权进程降 nice 可能 PermissionError,尽力还原即可
# (nice 高于进场值对 pytest 进程无害)。


@pytest.fixture
def restore_nice():
    before = os.nice(0)
    yield before
    delta = os.nice(0) - before
    if delta > 0:
        try:
            os.nice(-delta)
        except OSError:
            pass


def test_maybe_set_nice_default_applies_plus10(monkeypatch, restore_nice):
    """缺省(未设 IP_RADAR_REBUILD_NICE)走真实路径:nice 恰好 +10。
    变异面:删 set_cpu_low_priority 里的 os.nice 调用,或缺省改非 10,本例红。"""
    monkeypatch.delenv("IP_RADAR_REBUILD_NICE", raising=False)
    before = os.nice(0)
    _rebuild_child._maybe_set_cpu_low_priority()
    assert os.nice(0) == before + 10


def test_maybe_set_nice_env_zero_skips(monkeypatch, restore_nice):
    """IP_RADAR_REBUILD_NICE=0 → 不调 nice(探针公开名计数 0,进程 nice 不动)。
    变异面:删 0/负数守卫 → 探针被调,nice 变动,本例红。"""
    calls = []
    monkeypatch.setattr(_rebuild_child, "set_cpu_low_priority",
                        lambda n: calls.append(n) or True)
    monkeypatch.setenv("IP_RADAR_REBUILD_NICE", "0")
    before = os.nice(0)
    _rebuild_child._maybe_set_cpu_low_priority()
    assert calls == []
    assert os.nice(0) == before


def test_maybe_set_nice_env_non_integer_ignored(monkeypatch, restore_nice):
    """IP_RADAR_REBUILD_NICE=ten(非整数)→ 忽略不炸,进程 nice 不动。
    变异面:删 int 解析守卫 → ValueError 穿出,本例红。"""
    calls = []
    monkeypatch.setattr(_rebuild_child, "set_cpu_low_priority",
                        lambda n: calls.append(n) or True)
    monkeypatch.setenv("IP_RADAR_REBUILD_NICE", "ten")
    before = os.nice(0)
    _rebuild_child._maybe_set_cpu_low_priority()
    assert calls == []
    assert os.nice(0) == before
