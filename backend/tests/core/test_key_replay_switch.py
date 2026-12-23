"""#1866 第二阶段 a:key_replay --allow-epoch-change(迁移模式开关)与
「快照有键、现在读出 0 个 = 漂移」。

钉什么:
- 不带开关:键库纪元不同 → 照旧 `DATA DRIFT: key-store epochs differ`、
  退 1(行为不退);
- 带开关:纪元不同放行(打 `epochs changed (allowed)`),样本与重放判据
  照跑,结果相同 → 0;
- 快照 keyset_sizes 里某源 ≥1 键、现在读出 0 个 → `key store empty`、
  退 1(迁移模式下也判;ADR 0031「上线与回滚」第 1 点的回滚坑:旧代码
  读新库不报错、只是查不到)。

注入办法(#557 私名补丁闸只许降,新增测试不打私名 patch):key_replay.main
留了只给测试用的关键字参数缝(sources / epochs / keysets / replay,缺省
None = 生产行为不变),这里全部经参数缝注入假源与假键集,不碰注册表。
脚本加载办法照 test_bench_lookup.py(顶层 PYTHONHASHSEED execv 守卫 →
先 setenv "0" 再 exec_module)。
"""
import importlib.util
import sys
from pathlib import Path

import orjson
import pytest

_SCRIPT = (Path(__file__).resolve().parents[2] / "scripts" / "key_replay.py")
_LOADED: dict = {}


def _load_key_replay():
    if not _LOADED:
        spec = importlib.util.spec_from_file_location("key_replay", _SCRIPT)
        mod = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(mod)
        _LOADED["mod"] = mod
    return _LOADED["mod"]


class _FakeSrc:
    """够用的假带键源:main 只用 .name 与 has_keys 经参数缝绕开注册表。"""

    def __init__(self, name):
        self.name = name
        self.has_keys = True


def _fake_replay(k, *, asof=None, enforce_key_types=False):
    """重放桩:确定性载荷(asof 进载荷,保证两轮可比)。"""
    return {"k": k, "asof": asof}, None, None


@pytest.fixture()
def key_replay(monkeypatch):
    monkeypatch.setenv("PYTHONHASHSEED", "0")
    return _load_key_replay()


def _snapshot(tmp_path, key_replay):
    out = tmp_path / "base.json"
    rc = key_replay.main(
        ["--snapshot", str(out)],
        sources=[_FakeSrc("s1")],
        epochs={"s1": 1},
        keysets={"s1": {f"k{i}.example" for i in range(5)}},
        replay=_fake_replay)
    assert rc == 0
    return out


def test_compare_epoch_change_requires_switch(key_replay, tmp_path, capsys):
    """不带开关:纪元不同 → DATA DRIFT + 退 1(行为不退)。"""
    base = _snapshot(tmp_path, key_replay)
    rc = key_replay.main(
        ["--compare", str(base)],
        sources=[_FakeSrc("s1")],
        epochs={"s1": 2},     # 与快照不同
        keysets={"s1": {f"k{i}.example" for i in range(5)}},
        replay=_fake_replay)
    out = capsys.readouterr().out
    assert rc == 1
    assert "DATA DRIFT: key-store epochs differ" in out


def test_compare_allow_epoch_change_still_replays(key_replay, tmp_path, capsys):
    """带开关:纪元不同放行、重放照跑;结果相同 → 0,汇总行带
    epoch_change=allowed。"""
    base = _snapshot(tmp_path, key_replay)
    rc = key_replay.main(
        ["--compare", str(base), "--allow-epoch-change"],
        sources=[_FakeSrc("s1")],
        epochs={"s1": 2},
        keysets={"s1": {f"k{i}.example" for i in range(5)}},
        replay=_fake_replay)
    out = capsys.readouterr().out
    assert rc == 0
    assert "epochs changed (allowed)" in out
    assert "epoch_change=allowed" in out


def test_compare_key_store_empty_is_drift(key_replay, tmp_path, capsys):
    """快照 5 键、现在 0 键 → key store empty + 退 1;带 --allow-epoch-change
    且纪元也变了仍判(回修评审 P2:「迁移模式下也判」此前没有用例钉住,
    空库用例不带开关,走的只是无开关路径;空库检查在纪元放行之前,
    直接退 1,不放行)。"""
    base = _snapshot(tmp_path, key_replay)
    rc = key_replay.main(
        ["--compare", str(base), "--allow-epoch-change"],
        sources=[_FakeSrc("s1")],
        epochs={"s1": 2},
        keysets={"s1": set()},
        replay=_fake_replay)
    out = capsys.readouterr().out
    assert rc == 1
    assert "key store empty for s1" in out
    assert "epochs changed (allowed)" not in out
