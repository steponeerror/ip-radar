"""#1971:key_replay 判据改成「共同键 value_diff = 0」。

钉什么:
- 两侧键集不同(现在多出键)、共同键 value 全同 → 只印 only_A / only_B
  与归因提示行,不判 DATA DRIFT,verdict 过(退 0);
- 共同键有 1 条 value 不同 → verdict 不过(退 1)并点名该键;
- 归因提示行(「键集差 = 两侧数据时间不同…」)存在。

背景(#1866 R-E2 ③,所有者 2026-12-24 裁):E-1 演练里 smet_nrd
only_A=780,133、共同键 value_diff=0,是镜像数据被本地重建造成的时间差,
不是代码读写差异;旧判据把它误报成 DATA DRIFT。

注入办法照 test_key_replay_switch.py(main 的 sources / epochs / keysets /
replay 关键字参数缝,#557 私名补丁闸);脚本加载先 setenv PYTHONHASHSEED=0
(脚本顶层 execv 守卫)。
"""
import importlib.util
import os
from pathlib import Path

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
    def __init__(self, name):
        self.name = name
        self.has_keys = True


def _payload(k, *, asof=None, marker="same"):
    return {"k": k, "asof": asof, "marker": marker}, None, None


def _replay_same(k, *, asof=None, enforce_key_types=False):
    return _payload(k, asof=asof)


def _replay_one_diff(k, *, asof=None, enforce_key_types=False):
    marker = "moved" if k == "k0.example" else "same"
    return _payload(k, asof=asof, marker=marker)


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
        replay=_replay_same)
    assert rc == 0
    return out


def test_keyset_diff_common_values_equal_passes(key_replay, tmp_path, capsys):
    """键集不同(s1 现在多 3 键)、共同键 value 全同 → 过;only_A / only_B
    与归因提示行照印,不再 DATA DRIFT。"""
    base = _snapshot(tmp_path, key_replay)
    rc = key_replay.main(
        ["--compare", str(base), "--allow-epoch-change"],
        sources=[_FakeSrc("s1")],
        epochs={"s1": 2},
        keysets={"s1": {f"k{i}.example" for i in range(5)}
                 | {"extra1.example", "extra2.example", "extra3.example"}},
        replay=_replay_same)
    out = capsys.readouterr().out
    assert rc == 0
    assert "DATA DRIFT" not in out
    assert "only_A=" in out
    assert "only_B=" in out
    assert "键集差 = 两侧数据时间不同,不是读者差异" in out
    assert "判读者等价看共同键 value_diff" in out
    # 逐源键数差点名(快照 5 键 → 现在 8 键)
    assert "s1: snapshot=5 current=8 (+3)" in out


def test_common_key_value_diff_fails_and_names(key_replay, tmp_path, capsys):
    """共同键 1 条 value 不同 → 退 1,点名该键。"""
    base = _snapshot(tmp_path, key_replay)
    rc = key_replay.main(
        ["--compare", str(base)],
        sources=[_FakeSrc("s1")],
        epochs={"s1": 1},
        keysets={"s1": {f"k{i}.example" for i in range(5)}},
        replay=_replay_one_diff)
    out = capsys.readouterr().out
    assert rc == 1
    assert "k0.example" in out


def test_attribution_hint_present(key_replay, tmp_path, capsys):
    """归因提示行存在(键集差触发时必带)。"""
    base = _snapshot(tmp_path, key_replay)
    key_replay.main(
        ["--compare", str(base), "--allow-epoch-change"],
        sources=[_FakeSrc("s1")],
        epochs={"s1": 2},
        keysets={"s1": {f"k{i}.example" for i in range(5)}
                 | {"extra1.example"}},
        replay=_replay_same)
    out = capsys.readouterr().out
    assert out.count("键集差 = 两侧数据时间不同,不是读者差异;") == 2
