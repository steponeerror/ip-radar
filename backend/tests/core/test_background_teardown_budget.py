"""#2328:teardown 停线程等待预算的守卫单测。

预算公式(``tests/conftest.py::_background_stop_wait_s``,主会话裁决
2027-01-02):总时限 = min(60 秒, 10 秒 × 调用那一刻登记表里带等待动作
的条数)——与 worker 数、核数无关(CI 用 ``-n auto``,worker 数恒等于
核数,按 worker 数放大的公式在 CI 是空操作)。每条等待者封顶前至少
拿到 10 秒,真卡死由封顶保证仍在有界时间内报错。均分规则本身不改
(diag-2244-teardown.md,所有者 2026-12-25 裁决 Q18)。

登记假等待动作不起真线程、不 patch 任何私名(#557 私名 patch
基线只许降)。
"""

import time

import pytest


def _load_conftest():
    import sys
    for plugin in sys.modules.values():
        if (getattr(plugin, "__file__", "") or "").endswith("tests/conftest.py"):
            return plugin
    raise AssertionError("没找到 tests/conftest.py 模块")


@pytest.mark.parametrize("k", [1, 3, 7])
def test_budget_is_10s_per_registered_waiter_capped_at_60(k):
    """登记 k 条假等待动作(k = 1、3、7):每条都等到,且每条收到的
    份额至少 5 秒,总时限 = min(60, 10 × 当时登记的带等待动作条数;
    环境里已有的登记一并计入)。假等待只记 budget、恒回真,不睡(三审裁决 2027-01-02:5 秒睡眠不贡献杀伤力,
    白付 CI 约 65 秒;「每条封顶前至少拿到自己的 10 秒份额」改由
    min(收到值) >= 5.0 直接钉住)。变异:条数系数改 5 → 三腿全红
    (10 ≠ 20、20 ≠ 40、40 ≠ 60,n0 = 1);删掉封顶 → k=7 腿
    80 ≠ 60 红(封顶由本参数化打死,永不停那条 n = 2 碰不到封顶);
    返回正确的 wait_s 却给 stop_all_and_wait 传常数 10 → 变异 B 红
    在 `min(budgets) >= 5.0`(k=7 腿 10/8 = 1.25)。"""
    conftest = _load_conftest()
    from ipdb import _background
    # 环境里可能已有别的带等待动作的登记(如 import 过 startup 的单例);
    # 预算按「当时的总条数」算,这里记下底数,断言的是本测试新加的 k 条
    # 每条都在总时限里拿到自己的份额并等到。
    n0 = _background.wait_count()
    budgets = []
    for i in range(k):
        _background.register(f"假等待-{i}", stop=None,
                             wait=lambda b: budgets.append(b) or True)
    try:
        unfinished, wait_s = conftest._teardown_stop_background()
    finally:
        for i in range(k):
            _background.unregister(f"假等待-{i}")
    assert len(budgets) == k, "有等待动作没被等到"
    assert unfinished == []
    assert wait_s == min(60.0, 10.0 * (n0 + k))
    assert min(budgets) >= 5.0, (
        f"份额不足: min(budgets) = {min(budgets)}")


def test_never_stopping_waiter_is_reported_within_bounded_time():
    """兜底仍在:一条永不停的等待动作 → 进「没等完」名单,总耗时有界
    (环境里已有 1 条登记,n0 = 1 → 预算 20 秒,留 1 秒余量)。变异:
    teardown 把名单吞掉(恒回空名单)→ 本条红,吞名单是 1 failed +
    3 passed;`wait_count` 恒回 0 时另有夹具 error,合 4 failed +
    4 error。"""
    conftest = _load_conftest()
    from ipdb import _background
    _background.register("永不停的", stop=None,
                         wait=lambda b: time.sleep(b) or False)
    started = time.monotonic()
    try:
        unfinished, wait_s = conftest._teardown_stop_background()
    finally:
        _background.unregister("永不停的")
    elapsed = time.monotonic() - started
    assert unfinished == ["永不停的"]
    assert wait_s <= 60.0
    assert elapsed <= 61.0, f"收尾耗时 {elapsed:.1f} 秒,超出有界预算"
