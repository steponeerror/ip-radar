"""diag_cold_faults 的行为钉子测试(OCR-2201 修复轮)。

钉两件事:
1. --keep 的过滤:keep 点名的源不进 drop_paths(查前不做 DONTNEED),
   all_paths 仍全量用于常驻统计(OCR-2201-1,--keep 原先根本没接线);
2. attribute 输出带 keep 标记,且 _attribute_once 不再返回恒空的 acc
   (OCR-2201-2)。

跑法:cwd=backend(repo_gates 的 `python -m pytest ../scripts`)。
"""
import importlib.util
import random
import sys
from pathlib import Path

_SCRIPTS = Path(__file__).resolve().parent


def _load(name, path):
    spec = importlib.util.spec_from_file_location(name, path)
    mod = importlib.util.module_from_spec(spec)
    sys.modules.setdefault(name, mod)
    spec.loader.exec_module(mod)
    return mod


_load("bench_query_speed", _SCRIPTS / "bench_query_speed.py")
diag = _load("diag_cold_faults", _SCRIPTS / "diag_cold_faults.py")


MDBS = {"a_src": Path("/tmp/a/data.mdb"), "b_src": Path("/tmp/b/data.mdb")}


def test_drop_for_excludes_keep_sources():
    assert diag._drop_for(MDBS, ["a_src"]) == [Path("/tmp/b/data.mdb")]
    assert diag._drop_for(MDBS, None) == list(MDBS.values())
    assert diag._drop_for(MDBS, []) == list(MDBS.values())


def test_run_attribute_wires_keep(monkeypatch):
    """run_attribute 把 keep 传到 drop_paths,all_paths 仍全量。"""
    seen = {}

    def fake_once(reg, ips, drop_paths, all_paths):
        seen["drop"] = drop_paths
        seen["all"] = all_paths
        return {"per_ip": []}

    monkeypatch.setattr(diag, "_all_v4_mdbs", lambda reg: dict(MDBS))
    monkeypatch.setattr(diag.bqs, "sample_random_ips", lambda rng, n: ["1.2.3.4"])
    monkeypatch.setattr(diag, "_attribute_once", fake_once)
    doc = diag.run_attribute(None, random.Random(7), 1, keep=["b_src"])
    assert seen["drop"] == [Path("/tmp/a/data.mdb")]
    assert set(seen["all"]) == set(MDBS.values())
    assert doc["keep"] == ["b_src"]
    assert "acc" not in doc


def test_keep_normalized_and_unknown_rejected():
    """keep 名剥扩展名归一;不在读集里的名报错退出,不许无声全冷
    (review-old-protos-r2 #2201 P2)。"""
    assert diag._resolve_names(["b_src.csv.gz"], MDBS) == ["b_src"]
    try:
        diag._resolve_names(["no_such_store"], MDBS)
    except SystemExit as e:
        assert "no_such_store" in str(e)
        assert "已知名" in str(e)
    else:
        raise AssertionError("unknown store must exit non-zero")
