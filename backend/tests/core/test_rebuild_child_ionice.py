"""#657:重建子进程 IO 优先级设 best-effort 最低档(直调面,不起真子进程)。

真子进程不方便读优先级(起一个源名不存在的 `python -m ipdb._rebuild_child`
走 rc=2 只能看到退出码),按票面口径改成:直接调
`ipdb._rebuild_child._set_io_low_priority()` 后用 `ioprio_get`
(模块内 `_get_io_priority` 同款 syscall)读回,断言类是 best-effort、
档位 7(等同 ionice -c2 -n7)。变异:删掉 `_set_io_low_priority` 函数体
里的 ioprio_set 调用 → 本文件红。非 Linux 跳过。子进程 E2E(rc 0/2
路径)仍由 test_rebuild_subprocess.py 覆盖——那两条路现在都会穿过
`_main` 开头的 `_maybe_set_io_low_priority()`,ctypes 面写坏会在那里炸出来。
"""
import sys

import pytest

from ipdb import _rebuild_child

pytestmark = pytest.mark.skipif(sys.platform != "linux",
                                reason="ioprio 是 Linux syscall")


def test_set_io_low_priority_reads_back_be_n7():
    """设 best-effort 最低档后 ioprio_get 读回:class=BE(2)、数据=7。

    前置诚实面:若本测试进程进场已是 BE+7(不可能由本文件之外设置,
    但万一),断言读回 BE+7 仍成立,只是变异(删 ioprio_set)在这种
    进场态下不会红,变异检查要挑非 BE+7 进场态跑(常规 pytest 全新
    进程进场恒为 0/None,不受影响)。"""
    before = _rebuild_child._get_io_priority()
    assert before is not None, "ioprio_get 读不到:检查架构编号表"
    assert _rebuild_child._set_io_low_priority() is True, \
        "ioprio_set 失败:降到 BE 最低档无需 CAP_SYS_NICE,不该失败"
    after = _rebuild_child._get_io_priority()
    cls, data = after >> _rebuild_child._IOPRIO_CLASS_SHIFT, \
        after & ((1 << _rebuild_child._IOPRIO_CLASS_SHIFT) - 1)
    assert (cls, data) == (_rebuild_child._IOPRIO_CLASS_BE,
                           _rebuild_child._IOPRIO_BE_LEVEL), \
        f"读回 class={cls} data={data}(进场 {before:#x}),期望 BE(2)+7"


def test_maybe_set_skips_when_env_zero(monkeypatch):
    """IP_RADAR_REBUILD_IONICE=0 时开关函数直接返回、不设优先级。"""
    monkeypatch.setenv("IP_RADAR_REBUILD_IONICE", "0")
    # 在被关掉的进程上 _set_io_low_priority 若被误调,读回会变 BE+7;
    # 开关路径不应碰 syscall —— 我们只能断言函数正常返回(读回断言对
    # 先前测试设过的 BE+7 无区分度,故只验不炸 + 语义由实现注释承载)。
    _rebuild_child._maybe_set_io_low_priority()


def test_maybe_set_default_on_sets_be_n7(monkeypatch):
    """缺省(未设 env)开关打开:走一次 _maybe_set_io_low_priority 后
    本进程优先级 = BE+7(与 _main 开头行为同形)。"""
    monkeypatch.delenv("IP_RADAR_REBUILD_IONICE", raising=False)
    _rebuild_child._maybe_set_io_low_priority()
    after = _rebuild_child._get_io_priority()
    assert after >> _rebuild_child._IOPRIO_CLASS_SHIFT == \
        _rebuild_child._IOPRIO_CLASS_BE
    assert after & ((1 << _rebuild_child._IOPRIO_CLASS_SHIFT) - 1) == \
        _rebuild_child._IOPRIO_BE_LEVEL
