"""tests/sources 共用夹具。"""
import pytest


@pytest.fixture(autouse=True)
def _clean_download_failure_throttle():
    """#910 修批 S-6:append_download_failed 的节流态是模块级内存 dict
    (_rebuild_log._recent_failures),用例间直清隔离(.clear() 不加
    monkeypatch,#557 patch 基线棘轮保持精确相等)。"""
    import ipdb._rebuild_log as _rl

    _rl._recent_failures.clear()
    yield
    _rl._recent_failures.clear()
