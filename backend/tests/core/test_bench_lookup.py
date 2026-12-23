"""#1122:bench_lookup 快照钉时刻(generated_at + asof 对称)。

钉什么:
- --snapshot 写入 generated_at,两侧 lookup 都用 asof=generated_at;
- --compare 缺 generated_at / 类型不对 → exit 2;
- 快照年龄按 generated_at 算(mtime 会被拷贝改写),过期只警告;
- 结果不同 → exit 1。
"""
import importlib.util
import json
import sys
import time
from pathlib import Path

import orjson
import pytest

_SCRIPT = (Path(__file__).resolve().parents[2]
           / "scripts" / "bench_lookup.py")
_LOADED: dict = {}


def _load_bench_lookup():
    """加载 scripts/bench_lookup.py,只加载一次。

    bench_lookup 顶层在 PYTHONHASHSEED != "0" 时会 execv 重启自己,
    所以加载必须在 fixture 里、先 monkeypatch.setenv 钉成 "0" 再
    exec_module(不能在模块级改 os.environ,会污染整个 pytest 进程)。
    """
    if not _LOADED:
        spec = importlib.util.spec_from_file_location(
            "bench_lookup", _SCRIPT)
        mod = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(mod)
        _LOADED["mod"] = mod
    return _LOADED["mod"]


class _FakeResult:
    def __init__(self, asof):
        self.asof = asof

    def to_dict(self):
        return {"asof": self.asof}


@pytest.fixture()
def bench_lookup(monkeypatch):
    monkeypatch.setenv("PYTHONHASHSEED", "0")
    return _load_bench_lookup()


@pytest.fixture()
def bench_env(monkeypatch, tmp_path, bench_lookup):
    """替换 load_db / lookup 为记录参数的桩,返回 (调用列表, tmp_path)。"""
    calls: list = []
    monkeypatch.setattr(bench_lookup, "load_db", lambda: None)
    monkeypatch.setattr(bench_lookup, "lookup",
                        lambda ip, *, asof=None: calls.append((ip, asof))
                        or _FakeResult(asof))
    monkeypatch.setattr(bench_lookup, "source_epochs", lambda: {"e": 1})
    monkeypatch.setattr(bench_lookup, "IPS", ["1.2.3.4"])
    return calls, tmp_path


def _run(bench_lookup, argv):
    monkey = pytest.MonkeyPatch()
    monkey.setattr(sys, "argv", ["bench_lookup.py", *argv])
    try:
        return bench_lookup.main()
    finally:
        monkey.undo()


def test_bench_lookup_snapshot_records_generated_at(bench_env):
    calls, tmp_path = bench_env
    out = tmp_path / "snap.json"
    rc = _run(_LOADED["mod"], ["--snapshot", str(out)])
    assert rc == 0
    snap = json.loads(out.read_bytes())
    assert isinstance(snap["generated_at"], int)
    # 两侧对称:打快照侧 lookup 也收到 asof=generated_at
    assert calls and all(asof == snap["generated_at"] for _, asof in calls)


def test_bench_lookup_compare_passes_asof_generated_at(bench_env):
    calls, tmp_path = bench_env
    base = tmp_path / "base.json"
    base.write_bytes(orjson.dumps(
        {"generated_at": 1797334163, "epochs": {"e": 1},
         "results": {"1.2.3.4": {"asof": 1797334163}}}))
    rc = _run(_LOADED["mod"], ["--compare", str(base)])
    assert rc == 0
    assert calls and all(asof == 1797334163 for _, asof in calls)


def test_bench_lookup_compare_missing_generated_at_exits_2(
        bench_env, bench_lookup, capsys):
    _calls, tmp_path = bench_env
    base = tmp_path / "old.json"
    base.write_bytes(orjson.dumps(
        {"epochs": {"e": 1}, "results": {"1.2.3.4": {}}}))
    rc = _run(bench_lookup, ["--compare", str(base)])
    assert rc == 2
    assert "generated_at" in capsys.readouterr().out


def test_bench_lookup_compare_non_int_generated_at_exits_2(
        bench_env, bench_lookup, capsys):
    """generated_at 是字符串会一路漏到 asof_to_now 抛 traceback,
    exit 1 与「有差异」撞车 → 必须在校验处 exit 2。"""
    _calls, tmp_path = bench_env
    base = tmp_path / "bad.json"
    base.write_bytes(orjson.dumps(
        {"generated_at": "1797334163", "epochs": {"e": 1},
         "results": {"1.2.3.4": {"asof": 1797334163}}}))
    rc = _run(bench_lookup, ["--compare", str(base)])
    assert rc == 2
    assert "generated_at" in capsys.readouterr().out


def test_bench_lookup_compare_warns_on_stale_snapshot(
        bench_env, bench_lookup, capsys):
    """过期按快照里的 generated_at 算,不看文件 mtime。"""
    _calls, tmp_path = bench_env
    stale = int(time.time()) - (bench_lookup.SNAPSHOT_MAX_AGE_DAYS + 1) * 86400
    base = tmp_path / "base.json"
    base.write_bytes(orjson.dumps(
        {"generated_at": stale, "epochs": {"e": 1},
         "results": {"1.2.3.4": {"asof": stale}}}))
    rc = _run(bench_lookup, ["--compare", str(base)])
    assert rc == 0
    assert "WARNING" in capsys.readouterr().out


def test_bench_lookup_compare_diff_exits_1(bench_env, bench_lookup):
    """results 与现算不一致 → rc 1,而不是误落到 2 或 0。"""
    _calls, tmp_path = bench_env
    base = tmp_path / "base.json"
    base.write_bytes(orjson.dumps(
        {"generated_at": 1797334163, "epochs": {"e": 1},
         "results": {"1.2.3.4": {"asof": 1797334163, "other": 1}}}))
    rc = _run(bench_lookup, ["--compare", str(base)])
    assert rc == 1


# ── #1866 第二阶段 a:--allow-epoch-change(迁移模式开关)──────────────


def test_compare_epoch_change_requires_switch(bench_env, bench_lookup,
                                              capsys, monkeypatch):
    """纪元不同且不带开关 → 照旧 DATA DRIFT、退 1(行为不退)。"""
    _calls, tmp_path = bench_env
    monkeypatch.setattr(bench_lookup, "source_epochs", lambda: {"e": 2})
    base = tmp_path / "base.json"
    base.write_bytes(orjson.dumps(
        {"generated_at": 1797334163, "epochs": {"e": 1},
         "results": {"1.2.3.4": {"asof": 1797334163}}}))
    rc = _run(bench_lookup, ["--compare", str(base)])
    assert rc == 1
    assert "DATA DRIFT" in capsys.readouterr().out


def test_compare_allow_epoch_change_still_compares_ips(bench_env, bench_lookup,
                                                       capsys, monkeypatch):
    """带开关:纪元不同放行,逐 IP 输出照比——结果相同 → 0;不同 → 1 + DIFF。"""
    _calls, tmp_path = bench_env
    monkeypatch.setattr(bench_lookup, "source_epochs", lambda: {"e": 2})
    good = tmp_path / "good.json"
    good.write_bytes(orjson.dumps(
        {"generated_at": 1797334163, "epochs": {"e": 1},
         "results": {"1.2.3.4": {"asof": 1797334163}}}))
    rc = _run(bench_lookup, ["--compare", str(good), "--allow-epoch-change"])
    out = capsys.readouterr().out
    assert rc == 0
    assert "EPOCH CHANGE ALLOWED" in out
    bad = tmp_path / "bad.json"
    bad.write_bytes(orjson.dumps(
        {"generated_at": 1797334163, "epochs": {"e": 1},
         "results": {"1.2.3.4": {"asof": 1797334163, "other": 1}}}))
    rc = _run(bench_lookup, ["--compare", str(bad), "--allow-epoch-change"])
    out = capsys.readouterr().out
    assert rc == 1 and "DIFF" in out
