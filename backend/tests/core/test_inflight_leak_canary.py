"""#1230 探针(canary):在飞任务泄漏守卫(no_inflight_leaks)的红绿证据件。

修前证据(work-log-1230.md 存尾行):本文件的原始探针形态「enqueue_one
后不收口立刻结束」在未加守卫的 master 上绿(`1 passed`);加守卫后同一
探针 teardown 红(`AssertionError: 用例在单例 manager 上留下新的在飞任务:
['sleepycanary=queued (id=…)]`)。探针本身留红不进仓,最终形态 =
①正向用例(收口后绿)+ ②守卫红路单测(直接调用 conftest 的
new_inflight_violations 纯函数)。"""
import time

import pytest

from ipdb._sources._download import CancelledError

_CANARY_SOURCE = "sleepycanary"


class _SleepySource:
    """探针假源:download 分片长跑(令牌协作可取消,收口秒级),
    rebuild/harvest_keys 秒回不碰盘。"""

    name = _CANARY_SOURCE
    download_host = None

    def download(self, token=None):
        for _ in range(300):  # 上限 30s,靠 token 协作取消提前断
            if token is not None and token.is_cancelled():
                raise CancelledError()
            time.sleep(0.1)

    def rebuild(self):
        return 0

    def harvest_keys(self):
        return iter(())


@pytest.fixture
def _canary_installed():
    from ipdb import _registry
    _registry.install_sources([_SleepySource()])
    return _registry


def _wait_terminal(manager, task_id: str, deadline_s: float = 10.0) -> str:
    """轮询 snapshot() 到任务终态,返回终态名(照 test_main_routes
    _drain_singleton_manager 的收口口径,不新造机制)。"""
    from ipdb._tasks import TASK_STATES_IN_FLIGHT
    deadline = time.monotonic() + deadline_s
    while True:
        t = manager.task_state(task_id)
        if t is not None and t not in TASK_STATES_IN_FLIGHT:
            return t
        assert time.monotonic() < deadline, (
            f"canary 任务 {task_id} {deadline_s}s 未收口")
        time.sleep(0.05)


def test_canary_enqueue_then_drain_ends_clean(_canary_installed):
    """正向用例:入队后收口(逐任务 cancel + 轮询终态)再结束 → 守卫绿。"""
    from ipdb._registry import manager
    task = manager.enqueue_one(_CANARY_SOURCE)
    manager.cancel(task.id)
    state = _wait_terminal(manager, task.id)
    assert state == "cancelled"


def test_new_inflight_violations_flags_deliberate_leak():
    """守卫红路单测:故意漏一个在飞任务,new_inflight_violations 必须点名
    (source=state)。直接调 conftest 的纯函数,不起真 worker。"""
    import sys
    conftest = None
    for plugin in sys.modules.values():
        if (getattr(plugin, "__file__", "") or "").endswith("tests/conftest.py"):
            conftest = plugin
            break
    assert conftest is not None, "没找到 tests/conftest.py 模块"
    fn = conftest.new_inflight_violations
    before = {"t1"}
    tasks = [
        {"id": "t1", "source": "prior", "state": "downloading"},   # setup 前已在飞:不背锅
        {"id": "t2", "source": "clean", "state": "done"},          # 新但终态:放行
        {"id": "t3", "source": "leaky", "state": "queued"},        # 新在飞:点名
        {"id": "t4", "source": "leaky2", "state": "loading"},      # 新在飞:点名
    ]
    assert fn(before, tasks) == [
        "leaky=queued (id=t3)", "leaky2=loading (id=t4)"]
