"""#2328:teardown 停线程等待预算的守卫单测。

预算公式(``tests/conftest.py::_background_stop_wait_s``):基数 10 秒 ×
max(1, worker 数 ÷ 核数),封顶 60 秒。走 conftest 的测试缝参数
(base / cap / workers / cores,缺省 = 生产行为,#557 私名 patch 基线
只许降——这里不 patch 任何私名),不起真 worker。
"""

import threading


def _load_conftest():
    import sys
    for plugin in sys.modules.values():
        if (getattr(plugin, "__file__", "") or "").endswith("tests/conftest.py"):
            return plugin
    raise AssertionError("没找到 tests/conftest.py 模块")


def test_budget_floor_is_base_without_xdist():
    """单 worker、1 核(不放大):预算 = 基数 10 秒。
    变异:基数改 5 秒 → 本条红。"""
    conftest = _load_conftest()
    assert conftest._background_stop_wait_s(workers=1, cores=1) == 10.0


def test_budget_scales_with_worker_contention():
    """CI 2 核 4 worker:预算放大到 20 秒(#2244/#2246 同族 teardown 红
    的负载口径)。变异:删掉放大(恒回基数)→ 本条红。"""
    conftest = _load_conftest()
    assert conftest._background_stop_wait_s(workers=4, cores=2) == 20.0


def test_budget_is_capped():
    """worker 数极大时被封顶(60 秒),真卡死仍在有界时间内被杀。
    变异:删掉封顶 → 本条红。"""
    conftest = _load_conftest()
    assert conftest._background_stop_wait_s(workers=64, cores=2) == 60.0


def test_never_stopping_thread_hits_timeout_path():
    """兜底仍在:永不停的假线程在(缩小的)预算内等不完 → 进「没等完」
    名单,teardown 的断言路径仍会被触发。变异:teardown 把名单吞掉
    (恒回空名单)→ 本条红。"""
    conftest = _load_conftest()
    never = threading.Event()
    from ipdb import _background
    _background.register("永不停的", stop=None,
                         wait=lambda b: never.wait(b))
    try:
        unfinished, wait_s = conftest._teardown_stop_background(
            set(), base=0.05, cap=0.05)
    finally:
        _background.unregister("永不停的")
    assert unfinished == ["永不停的"]
    assert wait_s <= 0.5
    assert not never.is_set()


def test_budget_never_blocks_forever():
    """真实生产路径(worker 数缺省走环境变量、核数缺省走 cpu_count)
    的预算恒有界,teardown 不会无限等。变异:封顶改 float('inf') → 红。"""
    conftest = _load_conftest()
    budget = conftest._background_stop_wait_s()
    assert 10.0 <= budget <= 60.0
