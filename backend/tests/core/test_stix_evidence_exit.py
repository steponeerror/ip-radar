"""A2 门 1(证据行出口)与门 9(老行为不变,#1024 任务书 §5)。

钉什么:
- group_observations 纯函数:bening 观测并进每个指控组 / 无指控组成一组;
- fuse 用同一份分组规则(组 details == 单组 _assess_classification);
- lookup_with_input / lookup_key_with_input:证据行 + 分组出口、守卫短路、
  allowed_sources / asof 传递;
- lookup / lookup_key 是薄包装,行为逐字节不变(运行时证据 + bench --compare)。
"""
import importlib.util
import json
import os

import orjson
import pathlib
import sys
import time

import pytest

from ipdb._merge import _assess_classification
from ipdb._registry import (Registry, group_observations, new_input)
from ipdb._sources._base import CsvSource
from ipdb._types import EvidenceObservation

ASOF = 1796860800.0   # 2026-12-10T00:00:00Z(语料同一锚)
FIRST_SEEN = "2026-12-01T00:00:00+00:00"   # 锚前 9 天,近锚几乎不衰减
FAR_ASOF = ASOF + int(6 * 365.25 * 86400)   # 一远一近,衰减差要能看出来


def _obs(**kw):
    base = dict(source="src", classification_type="c2-server",
                verdict="malicious")
    base.update(kw)
    return EvidenceObservation(**base)


# ── 门 1:group_observations 纯函数 ──────────────────────────────────

def test_group_observations_benign_merges_into_every_group():
    """两条不同类型的指控 + 一条良性 → 两组;每组 = 指控行在前、良性行
    在后;组顺序 = 首现顺序。"""
    a = _obs(classification_type="c2-server")
    b = _obs(classification_type="blacklist")
    benign = _obs(classification_type="benign_list", verdict="benign")
    got = group_observations([a, b, benign])
    assert got == [("c2-server", (0, 2)), ("blacklist", (1, 2))]


def test_group_observations_benign_only_forms_one_group():
    """只有良性 → 一组,类型 = 第一条良性观测的类型。"""
    b1 = _obs(classification_type="benign_list", verdict="benign")
    b2 = _obs(classification_type="benign_list", verdict="benign")
    assert group_observations([b1, b2]) == [("benign_list", (0, 1))]


def test_group_observations_no_benign_keeps_first_appearance_order():
    o1 = _obs(classification_type="blacklist")
    o2 = _obs(classification_type="c2-server")
    assert group_observations([o1, o2]) == [("blacklist", (0,)),
                                            ("c2-server", (1,))]


# ── 门 1:fuse 用同一份分组(假 IP 源) ─────────────────────────────

class _IpSrc(CsvSource):
    """假 IP 证据源:csv 行 "ip,classification_type,verdict,confidence"。
    6.6.6.6 = 非 curated 公网地址(载入期 infra 过滤放行,test_lossless
    同款),不用 TEST-NET(保留地址守卫会短路)。"""

    name = "ipsrc"
    filename = "ipsrc.csv"
    fields = ("marker",)
    stale_days = 1
    reliability = 0.8

    def parse_row(self, row):
        return {"_ip": row[0], "classification_type": row[1],
                "verdict": row[2], "confidence": int(row[3])}


ROWS = ("6.6.6.6,c2-server,malicious,80\n"
        "6.6.6.6,blacklist,malicious,70\n"
        "6.6.6.6,benign_list,benign,50\n")


def _loaded_registry(tmp_path):
    f = tmp_path / "ipsrc.csv"
    f.write_text(ROWS)
    src = _IpSrc(data_dir=tmp_path)
    src.rebuild()
    src.load()
    return Registry(sources=[src]), src


def test_fuse_uses_group_observations(tmp_path):
    reg, _src = _loaded_registry(tmp_path)
    res, inp, groups = reg.lookup_with_input("6.6.6.6", asof=ASOF)
    assert groups == group_observations(inp.observations)
    got = res.to_dict()["classifications"]
    for ctype, idxs in groups:
        want = _assess_classification(
            [inp.observations[i] for i in idxs], asof=ASOF)
        assert got[ctype]["details"] == want.details


def test_lookup_with_input_returns_input_and_groups(tmp_path):
    reg, _src = _loaded_registry(tmp_path)
    res, inp, groups = reg.lookup_with_input("6.6.6.6")
    assert res.to_dict() == reg.lookup("6.6.6.6").to_dict()
    assert [o.source for o in inp.observations] == ["ipsrc"] * 3
    assert groups == group_observations(inp.observations)
    assert ("c2-server", (0, 2)) in groups


def test_lookup_with_input_short_circuits(tmp_path):
    reg, _src = _loaded_registry(tmp_path)
    res, inp, groups = reg.lookup_with_input("not-an-ip")
    assert res.error == "invalid IP format" and inp is None and groups is None
    res, inp, groups = reg.lookup_with_input("192.168.1.1")
    assert res.is_reserved and inp is None and groups is None


def test_lookup_with_input_passes_allowed_sources(tmp_path):
    reg, _src = _loaded_registry(tmp_path)
    scope = frozenset({"elsewhere"})
    _res, inp, _groups = reg.lookup_with_input("6.6.6.6", scope)
    assert inp.allowed_sources == scope
    _res, inp, _groups = reg.lookup_with_input("6.6.6.6", None)
    assert inp.allowed_sources is None


def test_lookup_with_input_requires_loaded_db(tmp_path):
    reg = Registry(sources=[])
    with pytest.raises(RuntimeError):
        reg.lookup_with_input("6.6.6.6")


class _KeySrc(CsvSource):
    """假键源(修批 P2-1:原文件里连续重复定义了两份,提为模块级一份;
    证据行带固定 first_seen,asof 衰减才有得比)。"""

    name = "keysrc"
    filename = "keysrc.csv"
    fields = ("marker",)
    stale_days = 1
    reliability = 0.8
    has_keys = True

    def __init__(self, data_dir):
        super().__init__(data_dir)
        self.rows_by_key = {"evil.example": [
            {"classification_type": "c2-server", "verdict": "malicious",
             "reliability": 0.8, "confidence": 90,
             "first_seen": FIRST_SEEN}]}

    def parse_row(self, row):
        return {"_ip": row[0]}

    def query_key(self, key):
        return list(self.rows_by_key.get(key, []))


def test_lookup_key_with_input_passes_asof(tmp_path):
    """证据行带固定 first_seen,一近一远两个时间锚各调一次:近锚的
    classifications["c2-server"]["confidence"] 严格大于远锚(修批 P2-1:
    原用例同锚两次互比,删掉 asof 传递也不红);同锚两次仍逐字节相同。"""
    import json
    reg = Registry(sources=[_KeySrc(tmp_path)])
    a = reg.lookup_key_with_input("evil.example", asof=ASOF)
    b = reg.lookup_key_with_input("evil.example", asof=ASOF)
    assert json.dumps(a[0], sort_keys=True) == json.dumps(b[0], sort_keys=True)
    assert json.dumps(a[2], sort_keys=True) == json.dumps(b[2], sort_keys=True)
    assert [o.source for o in a[1].observations] == \
        [o.source for o in b[1].observations]
    near = reg.lookup_key_with_input("evil.example", asof=ASOF)[0]
    far = reg.lookup_key_with_input("evil.example", asof=FAR_ASOF)[0]
    c_near = near["classifications"]["c2-server"]["confidence"]
    c_far = far["classifications"]["c2-server"]["confidence"]
    assert c_near > c_far, (c_near, c_far)


def test_lookup_key_with_input_passes_allowed_sources(tmp_path):
    """allowed_sources 传给取数面:白名单不含 keysrc → 零证据行;
    含 keysrc / None → 证据回来(修批 P2-1 补的单点)。"""
    reg = Registry(sources=[_KeySrc(tmp_path)])
    scope = frozenset({"elsewhere"})
    payload, inp, _groups = reg.lookup_key_with_input(
        "evil.example", allowed_sources=scope)
    assert inp.allowed_sources == scope
    assert payload["classifications"] == {}
    payload, inp, _groups = reg.lookup_key_with_input(
        "evil.example", allowed_sources=frozenset({"keysrc"}))
    assert payload["classifications"], "白名单含 keysrc 时证据要回来"
    payload, _inp, _groups = reg.lookup_key_with_input(
        "evil.example", allowed_sources=None)
    assert payload["classifications"]


def test_lookup_key_wrapper_keeps_wall_clock(tmp_path):
    reg = Registry(sources=[_KeySrc(tmp_path)])
    assert reg.lookup_key("evil.example") == \
        reg.lookup_key_with_input("evil.example")[0]


# ── 门 9:薄包装(运行时证据;字节级另见 bench_lookup.py --compare)──

def test_lookup_is_thin_wrapper(tmp_path):
    reg, _src = _loaded_registry(tmp_path)
    for ip in ("6.6.6.6", "2606:4700:4700::1001", "192.168.1.1",
               "not-an-ip", "9.9.9.9"):
        assert reg.lookup(ip).to_dict() == reg.lookup_with_input(ip)[0].to_dict(), ip


def test_module_level_forwarders(tmp_path):
    import ipdb._registry as R
    _reg, src = _loaded_registry(tmp_path)
    R.install_sources([src])      # 模块级转发走 default 注册表
    assert R.group_observations is group_observations
    res, inp, groups = R.lookup_with_input("6.6.6.6", asof=ASOF)
    assert isinstance(res.to_dict(), dict)
    assert groups == group_observations(inp.observations)
    payload, inp2, groups2 = R.lookup_key_with_input("nobody.example")
    assert payload["key"] == "nobody.example" and payload["error"] is None
    assert groups2 == []


# ── #1122:bench_lookup 快照钉时刻(generated_at + asof 对称)──────────

# bench_lookup 顶层在 PYTHONHASHSEED != "0" 时会 execv 重启自己,
# 测试进程里必须先钉成 "0" 再 import(execv 只在非 0 时触发)。
os.environ.setdefault("PYTHONHASHSEED", "0")
_SCRIPT = (pathlib.Path(__file__).resolve().parents[2]
           / "scripts" / "bench_lookup.py")
_spec = importlib.util.spec_from_file_location("bench_lookup", _SCRIPT)
bench_lookup = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(bench_lookup)


class _FakeResult:
    def __init__(self, asof):
        self.asof = asof

    def to_dict(self):
        return {"asof": self.asof}


@pytest.fixture()
def bench_env(monkeypatch, tmp_path):
    """替换 load_db / lookup 为记录参数的桩,返回记录到的调用列表。"""
    calls: list = []
    monkeypatch.setattr(bench_lookup, "load_db", lambda: None)
    monkeypatch.setattr(bench_lookup, "lookup",
                        lambda ip, *, asof=None: calls.append((ip, asof))
                        or _FakeResult(asof))
    monkeypatch.setattr(bench_lookup, "_epochs", lambda: {"e": 1})
    monkeypatch.setattr(bench_lookup, "IPS", ["1.2.3.4"])
    return calls, tmp_path


def _run(argv):
    monkey = pytest.MonkeyPatch()
    monkey.setattr(sys, "argv", ["bench_lookup.py", *argv])
    try:
        return bench_lookup.main()
    finally:
        monkey.undo()


def test_bench_lookup_snapshot_records_generated_at(bench_env):
    calls, tmp_path = bench_env
    out = tmp_path / "snap.json"
    rc = _run(["--snapshot", str(out)])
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
    rc = _run(["--compare", str(base)])
    assert rc == 0
    assert calls and all(asof == 1797334163 for _, asof in calls)


def test_bench_lookup_compare_missing_generated_at_exits_2(bench_env, capsys):
    _calls, tmp_path = bench_env
    base = tmp_path / "old.json"
    base.write_bytes(orjson.dumps(
        {"epochs": {"e": 1}, "results": {"1.2.3.4": {}}}))
    old_mtime = time.time() - 86400
    os.utime(base, (old_mtime, old_mtime))
    rc = _run(["--compare", str(base)])
    assert rc == 2
    assert "generated_at" in capsys.readouterr().out


def test_bench_lookup_compare_warns_on_stale_snapshot(bench_env, capsys):
    _calls, tmp_path = bench_env
    base = tmp_path / "base.json"
    base.write_bytes(orjson.dumps(
        {"generated_at": 1797334163, "epochs": {"e": 1},
         "results": {"1.2.3.4": {"asof": 1797334163}}}))
    old_mtime = time.time() - (bench_lookup.SNAPSHOT_MAX_AGE_DAYS + 1) * 86400
    os.utime(base, (old_mtime, old_mtime))
    rc = _run(["--compare", str(base)])
    assert rc == 0
    assert "WARNING" in capsys.readouterr().out
