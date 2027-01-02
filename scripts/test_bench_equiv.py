"""bench_equiv 的行为钉子(#2196):规范化确定性、字段路径差异、样本
生成种子确定、(type,key) 排序、compare 退码。

跑法:cwd=scripts(或 backend 跑 pytest ../scripts)。
"""
import importlib.util
import hashlib
import json
import os as _os
import random
import struct as _struct
import sys
from pathlib import Path

import numpy as np

import pytest

import ipaddress

_SCRIPTS = Path(__file__).resolve().parent
_spec = importlib.util.spec_from_file_location(
    "bench_equiv", _SCRIPTS / "bench_equiv.py")
bench_equiv = importlib.util.module_from_spec(_spec)
sys.modules.setdefault("bench_equiv", bench_equiv)
_spec.loader.exec_module(bench_equiv)

_spec_bqs = importlib.util.spec_from_file_location(
    "bench_query_speed", _SCRIPTS / "bench_query_speed.py")
bqs = importlib.util.module_from_spec(_spec_bqs)
sys.modules.setdefault("bench_query_speed", bqs)
_spec_bqs.loader.exec_module(bqs)


# ── 1. 规范化确定性 ───────────────────────────────────────────────

def test_canonical_deterministic_and_sorted_keys():
    obj = {"b": 1, "a": {"d": 2.5, "c": "中文"}}
    assert bench_equiv._canonical(obj) == bench_equiv._canonical(obj)
    # 键排序、无空白、中文不转义
    assert bench_equiv._canonical(obj) == '{"a":{"c":"中文","d":2.5},"b":1}'


def test_sha_of_lines_stable_and_sensitive():
    lines = ['{"key":"a","result":{"x":1},"type":"ipv4_random"}',
             '{"key":"b","result":{"x":2},"type":"ipv4_random"}']
    s1 = bench_equiv._sha256_of_lines(lines)
    assert s1 == bench_equiv._sha256_of_lines(lines)
    mutated = lines[:]
    mutated[0] = '{"key":"a","result":{"x":99},"type":"ipv4_random"}'
    assert s1 != bench_equiv._sha256_of_lines(mutated)


# ── 2. 字段路径差异 ───────────────────────────────────────────────

def test_diff_paths_reports_nested_field():
    a = {"result": {"sources": {"a": {"score": 1}}, "verdict": "ok"}}
    b = {"result": {"sources": {"a": {"score": 3}}, "verdict": "ok"}}
    diffs = list(bench_equiv._diff_paths(a, b))
    assert len(diffs) == 1
    assert "$.result.sources.a.score" in diffs[0]
    assert "1" in diffs[0] and "3" in diffs[0]


def test_diff_paths_list_length():
    diffs = list(bench_equiv._diff_paths({"r": [1, 2]}, {"r": [1]}))
    assert any("列表长度" in d for d in diffs)


def test_diff_paths_identical_empty():
    assert list(bench_equiv._diff_paths({"a": 1}, {"a": 1})) == []


# ── 3. 样本生成 ───────────────────────────────────────────────────

def test_sample_random_v6_seed_deterministic():
    a = bench_equiv.sample_random_v6(random.Random(2196), 50)
    b = bench_equiv.sample_random_v6(random.Random(2196), 50)
    assert a == b and len(a) == 50
    c = bench_equiv.sample_random_v6(random.Random(2197), 50)
    assert a != c


def test_sample_random_v6_all_public_in_2000_slash_3():
    for ip in bench_equiv.sample_random_v6(random.Random(2196), 40):
        obj = ipaddress.ip_address(ip)
        assert obj.version == 6
        assert obj in ipaddress.ip_network("2000::/3")


def test_is_public_v4_filter():
    import ipaddress as _ipa
    f = bqs._is_public_v4
    assert f(_ipa.ip_address("8.8.8.8"))
    assert not f(_ipa.ip_address("10.0.0.1"))
    assert not f(_ipa.ip_address("127.0.0.1"))
    assert not f(_ipa.ip_address("169.254.1.1"))
    assert not f(_ipa.ip_address("224.0.0.1"))
    assert not f(_ipa.ip_address("0.0.0.0"))


def test_sorted_records_orders_by_type_then_key():
    recs = [{"type": "ip_hit", "key": "9.9.9.9"},
            {"type": "domain", "key": "z.example"},
            {"type": "domain", "key": "a.example"},
            {"type": "ipv4_random", "key": "1.2.3.4"}]
    out = bench_equiv._sorted_records(recs)
    assert [(r["type"], r["key"]) for r in out] == [
        ("domain", "a.example"), ("domain", "z.example"),
        ("ip_hit", "9.9.9.9"), ("ipv4_random", "1.2.3.4")]


# ── 4. compare 退码与差异报告 ─────────────────────────────────────

def _rec(key, score):
    return {"type": "ipv4_random", "key": key, "result": {"score": score}}


# 「已钉」条件(R2-5):夹具 dump 的摘要带 asof / epochs_md5 /
# pythonhashseed,让其余 compare 测试都在钉了环境的条件下跑,而不是
# 靠两边都取到 None 碰巧通过绑定检查。
_PIN_ASO = 1798000000.0
_PIN_EPOCHS = "0" * 32


def _write_dump(path, records, seed=2196):
    recs = bench_equiv._sorted_records(records)
    lines = [bench_equiv._canonical(r) for r in recs]
    summary = {"schema": bench_equiv.SCHEMA, "kind": "equiv-dump-summary",
               "n": len(recs), "sha256": bench_equiv._sha256_of_lines(lines),
               "per_type": {}, "seed": seed, "git_head": "deadbee",
               "asof": _PIN_ASO, "epochs_md5": _PIN_EPOCHS,
               "pythonhashseed": "0"}
    path.write_text("\n".join(lines + [bench_equiv._canonical(summary)])
                    + "\n")


def _run_compare(a, b):
    import contextlib
    import io
    buf, err = io.StringIO(), io.StringIO()
    with contextlib.redirect_stdout(buf), contextlib.redirect_stderr(err):
        rc = bench_equiv.cmd_compare(Path(a), Path(b))
    return rc, buf.getvalue() + err.getvalue()


def test_compare_identical_dumps_exit_0_with_sha(tmp_path):
    a, b = tmp_path / "a.jsonl", tmp_path / "b.jsonl"
    recs = [_rec("1.1.1.1", 1), _rec("2.2.2.2", 2)]
    _write_dump(a, recs)
    _write_dump(b, recs)
    rc, out = _run_compare(a, b)
    assert rc == 0 and "一致" in out


def test_compare_mutated_field_exit_1_names_path(tmp_path):
    a, b = tmp_path / "a.jsonl", tmp_path / "b.jsonl"
    _write_dump(a, [_rec("1.1.1.1", 1), _rec("2.2.2.2", 2)])
    _write_dump(b, [_rec("1.1.1.1", 1), _rec("2.2.2.2", 99)])
    rc, out = _run_compare(a, b)
    assert rc == 1
    assert "$.result.score" in out
    assert "2.2.2.2" in out
    assert "99" in out  # 后值报到;原「1" in out」近恒真已删(P2-2)


def test_compare_different_sample_count_exit_1(tmp_path):
    a, b = tmp_path / "a.jsonl", tmp_path / "b.jsonl"
    _write_dump(a, [_rec("1.1.1.1", 1)])
    _write_dump(b, [_rec("1.1.1.1", 1), _rec("2.2.2.2", 2)])
    rc, out = _run_compare(a, b)
    assert rc == 1 and "样本数不同" in out


def test_compare_length_mismatch_reports_diffs_by_type(tmp_path):
    # 评审 #2239 r1 P3:长度不同退 1 之前先打按型计数行,尾部未配对
    # 记录按型计入(尾部那条 ipv4_random 算 1 个差异)
    a, b = tmp_path / "a.jsonl", tmp_path / "b.jsonl"
    _write_dump(a, [_rec("1.1.1.1", 1)])
    _write_dump(b, [_rec("1.1.1.1", 1), _rec("2.2.2.2", 2)])
    rc, out = _run_compare(a, b)
    assert rc == 1
    assert "diffs_by_type" in out
    assert "ipv4_random=1" in out
    for t in ("ipv6_random", "ip_hit", "domain", "url", "hash"):
        assert f"{t}=0" in out


def test_compare_empty_file_exit_2(tmp_path):
    a, b = tmp_path / "a.jsonl", tmp_path / "b.jsonl"
    a.write_text("")
    b.write_text("")
    rc, _ = _run_compare(a, b)
    assert rc == 2


def test_compare_env_binding_mismatch_exit_2(tmp_path):
    # asof / seed / epochs_md5 / PYTHONHASHSEED 不同 → 退 2(P1-1):
    # 不在同一条件下,字节差没有语义。
    a, b = tmp_path / "a.jsonl", tmp_path / "b.jsonl"
    recs = [_rec("1.1.1.1", 1)]
    _write_dump(a, recs)
    _write_dump(b, recs)
    import json as _json
    for field, va, vb in (("asof", 1.0, 2.0),
                          ("seed", 2196, 2197),
                          ("epochs_md5", "aa", "bb"),
                          ("pythonhashseed", "0", None)):
        sa = _json.loads(a.read_text().splitlines()[-1])
        sb = _json.loads(b.read_text().splitlines()[-1])
        sa[field], sb[field] = va, vb
        a.write_text("\n".join(a.read_text().splitlines()[:-1]
                               + [bench_equiv._canonical(sa)]) + "\n")
        b.write_text("\n".join(b.read_text().splitlines()[:-1]
                               + [bench_equiv._canonical(sb)]) + "\n")
        rc, out = _run_compare(a, b)
        assert rc == 2, field
        assert field in out
        # 复原到「已钉」值(R2-5 后 asof 双 None 会退 2,不能靠置 None
        # 复原;compare 按固定顺序取第一个不同项,上轮改过的字段必须归位)
        sa[field] = sb[field] = {"asof": _PIN_ASO,
                                 "seed": 2196,
                                 "epochs_md5": _PIN_EPOCHS,
                                 "pythonhashseed": "0"}[field]
        a.write_text("\n".join(a.read_text().splitlines()[:-1]
                               + [bench_equiv._canonical(sa)]) + "\n")
        b.write_text("\n".join(b.read_text().splitlines()[:-1]
                               + [bench_equiv._canonical(sb)]) + "\n")


def test_compare_sample_sequence_mismatch_exit_2(tmp_path):
    # (type, key) 序列不同 → 退 2 而不是逐行报字段差(P1-1):
    # 两边样本集合不同,逐行比对失去意义。
    a, b = tmp_path / "a.jsonl", tmp_path / "b.jsonl"
    _write_dump(a, [_rec("1.1.1.1", 1), _rec("3.3.3.3", 3)])
    _write_dump(b, [_rec("1.1.1.1", 1), _rec("4.4.4.4", 3)])
    rc, out = _run_compare(a, b)
    assert rc == 2 and "样本序列不一致" in out


def test_compare_length_and_sequence_mismatch_exit_2(tmp_path):
    # 长度不同且共同前缀的 (type, key) 序列也不同 → 退 2:按型计数靠按行
    # 配对,序列错位时计数失真,序列检查必须先于长度检查(评审 #2239 r2 P2)。
    a, b = tmp_path / "a.jsonl", tmp_path / "b.jsonl"
    _write_dump(a, [_rec("1.1.1.1", 1)])
    _write_dump(b, [_rec("9.9.9.9", 1), _rec("2.2.2.2", 2)])
    rc, out = _run_compare(a, b)
    assert rc == 2 and "样本序列不一致" in out


def test_compare_double_none_asof_exit_2(tmp_path):
    # 两份 dump 都没钉 asof → 退 2 提示加 --asof(R2-5/OCR-2197-3):
    # 双 None 相等检查照过,墙钟衰减差会被报成不一致,缺省路径不能走通。
    a, b = tmp_path / "a.jsonl", tmp_path / "b.jsonl"
    _write_dump(a, [_rec("1.1.1.1", 1)])
    _write_dump(b, [_rec("1.1.1.1", 1)])
    import json as _json
    for p in (a, b):
        s = _json.loads(p.read_text().splitlines()[-1])
        s["asof"] = None
        p.write_text("\n".join(p.read_text().splitlines()[:-1]
                               + [bench_equiv._canonical(s)]) + "\n")
    rc, out = _run_compare(a, b)
    assert rc == 2 and "--asof" in out


def test_compare_double_none_pythonhashseed_warns_not_blocks(tmp_path):
    # PYTHONHASHSEED 双缺省只打警告不拦(R2-5):键序不确定只影响键行,
    # 拦下会让缺省环境永远比不了;有其他差异时仍按差异退 1。
    a, b = tmp_path / "a.jsonl", tmp_path / "b.jsonl"
    _write_dump(a, [_rec("1.1.1.1", 1)])
    _write_dump(b, [_rec("1.1.1.1", 1)])
    import json as _json
    for p in (a, b):
        s = _json.loads(p.read_text().splitlines()[-1])
        s["pythonhashseed"] = None
        p.write_text("\n".join(p.read_text().splitlines()[:-1]
                               + [bench_equiv._canonical(s)]) + "\n")
    rc, out = _run_compare(a, b)
    assert rc == 0 and "PYTHONHASHSEED" in out


def test_epochs_fingerprint_covers_v6(monkeypatch):
    # R2-4/OCR-2197-1:双属性 _lmdb_base / _lmdb6_base 都取,键写
    # 「源名:族」;只读 v4 时 v6 源重建指纹不变,假红退 1。
    import ipdb._sources._lmdb as lmdb
    b4, b6, b6b = object(), object(), object()
    ptrs = {id(b4): 100, id(b6): 200, id(b6b): 300}
    monkeypatch.setattr(lmdb, "read_ptr",
                        lambda base: ptrs.get(id(base)))

    class _Src:
        name = "src"
        _lmdb_base = b4
        _lmdb6_base = b6

    reg = type("R", (), {"enabled_sources": staticmethod(
        lambda: [_Src()])})()
    epochs, md5 = bench_equiv._epochs_fingerprint(reg)
    assert epochs == {"src:v4": 100, "src:v6": 200}
    # v6 纪元变 → md5 必变(旧行为只读 v4 时不变,这正是要防的假红)
    _Src._lmdb6_base = b6b
    _, md5_after = bench_equiv._epochs_fingerprint(reg)
    assert md5_after != md5


# ── 5. 键侧缺口(#2230):keys-n / miss-keys / only、按型差异、0 键警告 ──

class _FakeRegistry:
    """lookup 回带 to_dict 的对象;键行执行器同一签名回空结果。"""

    class _R:
        def to_dict(self):
            return {}

    def lookup(self, ip, allowed, asof=None):
        return self._R()

    def lookup_key_with_input(self, key, asof=None, enforce_key_types=False):
        return ({}, None, [])

    def enabled_sources(self):
        return []


def _run_dump(monkeypatch, tmp_path, *, only="all", keys_n=None,
              miss_keys=0, n=600, key_result=None, hit=([], [], False)):
    monkeypatch.setattr(bench_equiv, "_load_registry", lambda data: _FakeRegistry())
    bebqs = bench_equiv.bqs  # bench_equiv 内部引用的同一模块对象
    monkeypatch.setattr(bebqs, "sample_hit_ips", lambda *a, **k: hit)
    captured = {}
    if key_result is not None:
        def fake_skt(registry, v4, v6, rng, per_type=50, **kw):
            captured["per_type"] = per_type
            return key_result
        monkeypatch.setattr(bebqs, "sample_key_type", fake_skt)
    out = Path(tmp_path)
    if out.suffix != ".jsonl":
        out = out / "out.jsonl"
    import contextlib
    import io
    buf, err = io.StringIO(), io.StringIO()
    with contextlib.redirect_stdout(buf), contextlib.redirect_stderr(err):
        rc = bench_equiv.cmd_dump(Path("data"), n, 2196, out,
                                  asof=1798000000.0, keys_n=keys_n,
                                  miss_keys=miss_keys, only=only)
    return rc, out, buf.getvalue() + err.getvalue(), captured


def _key_result(count):
    return {t: {"keys": [f"{t}-key{i}.example" for i in range(count)],
                "n": count} for t in ("domain", "url", "hash")}


def _summary(path):
    return json.loads(path.read_text().splitlines()[-1])


def _records(path):
    return [json.loads(l) for l in path.read_text().splitlines()[:-1]]


def test_dump_keys_only_has_no_ip_rows_and_follows_keys_n(monkeypatch,
                                                          tmp_path):
    rc, out, text, cap = _run_dump(
        monkeypatch, tmp_path, only="keys", keys_n=300,
        key_result=_key_result(100))
    assert rc == 0
    assert cap["per_type"] == 100  # keys_n // 3,不是 n × 10% 的旧口径
    recs = _records(out)
    types = {r["type"] for r in recs}
    assert types == {"domain", "url", "hash"}
    for t in ("domain", "url", "hash"):
        assert sum(1 for r in recs if r["type"] == t) == 100
    s = _summary(out)
    assert s["only"] == "keys" and s["keys_n"] == 300 and s["miss_keys"] == 0
    # #2337 r2:无段表环境 status() 照读(enabled=False + epochs 全 None
    # + 全零);读数失败才是 None,单独在下一条直接测(_segtable_readings
    # 的 except 支,OCR-2336-3 一跑)。enabled 字段 = 摘要自描述(OCR-2336-1
    # 二跑:开关关不许被当成「验过且零触发」);epochs = ptr 缺自描述
    # (OCR-2336-2 五跑:开关开但无表由 compare 侧验 epochs)。
    assert s["segtable"] == {"start": {"enabled": False,
                                      "epochs": {"v4": None, "v6": None},
                                      "degrade_count": {},
                                      "fullskip_streak_max": {}},
                            "end": {"enabled": False,
                                    "epochs": {"v4": None, "v6": None},
                                    "degrade_count": {},
                                    "fullskip_streak_max": {}}}


def test_segtable_readings_none_on_failure(monkeypatch):
    """#2337 r2(OCR-2336-3):status() 抛错 → 读数记 None + stderr 一句,
    不与「读到、零触发」混淆;compare 侧 _segtable_degraded 对 None 返 False。"""
    from ipdb import _segtable as st
    monkeypatch.setattr(st, "status",
                        lambda *a, **k: (_ for _ in ()).throw(
                            RuntimeError("boom")))
    import contextlib, io
    buf = io.StringIO()
    with contextlib.redirect_stderr(buf):
        out = bench_equiv._segtable_readings()
    assert out is None
    assert "读数失败" in buf.getvalue()
    assert bench_equiv._segtable_degraded({"start": None, "end": None}) is False


def test_compare_warns_on_disabled_segtable_arm(tmp_path):
    """OCR-2336-1 二跑:开关关(enabled=False)的臂不许被当成「验过
    且零降级」——compare 警告一句、不退。夹具带 epochs 且断言钉住
    「enabled=False」字样(评审 P2-A:不带 epochs 时删掉 enabled 分支
    会落进 epochs 分支,仅验「跳过门未被验到」照样绿,钉不住)。"""
    a, b = tmp_path / "a.jsonl", tmp_path / "b.jsonl"
    seg = {"start": {"enabled": False, "epochs": {"v4": "e1", "v6": None},
                     "degrade_count": {}, "fullskip_streak_max": {}},
           "end": {"enabled": False, "epochs": {"v4": "e1", "v6": None},
                   "degrade_count": {}, "fullskip_streak_max": {}}}
    for p in (a, b):
        recs = bench_equiv._sorted_records([_rec("1.1.1.1", 1)])
        lines = [bench_equiv._canonical(r) for r in recs]
        summary = {"schema": bench_equiv.SCHEMA, "kind": "equiv-dump-summary",
                   "n": len(recs), "sha256": bench_equiv._sha256_of_lines(lines),
                   "per_type": {}, "seed": 2196, "git_head": "deadbee",
                   "asof": _PIN_ASO, "epochs_md5": _PIN_EPOCHS,
                   "pythonhashseed": "0", "segtable": seg}
        p.write_text("\n".join(lines + [bench_equiv._canonical(summary)]) + "\n")
    rc, out = _run_compare(a, b)
    assert rc == 0
    assert "enabled=False" in out


def test_compare_warns_on_missing_table_epochs(tmp_path):
    """OCR-2336-2 五跑:开关开但 ptr 缺(enabled=True、epochs 全 None)
    ——enabled 分支兑不住,需 epochs 分支警告「无表」,静默绿不许。"""
    a, b = tmp_path / "a.jsonl", tmp_path / "b.jsonl"
    seg = {"start": {"enabled": True, "epochs": {"v4": None, "v6": None},
                     "degrade_count": {}, "fullskip_streak_max": {}},
           "end": {"enabled": True, "epochs": {"v4": None, "v6": None},
                   "degrade_count": {}, "fullskip_streak_max": {}}}
    for p in (a, b):
        recs = bench_equiv._sorted_records([_rec("1.1.1.1", 1)])
        lines = [bench_equiv._canonical(r) for r in recs]
        summary = {"schema": bench_equiv.SCHEMA, "kind": "equiv-dump-summary",
                   "n": len(recs), "sha256": bench_equiv._sha256_of_lines(lines),
                   "per_type": {}, "seed": 2196, "git_head": "deadbee",
                   "asof": _PIN_ASO, "epochs_md5": _PIN_EPOCHS,
                   "pythonhashseed": "0", "segtable": seg}
        p.write_text("\n".join(lines + [bench_equiv._canonical(summary)]) + "\n")
    rc, out = _run_compare(a, b)
    assert rc == 0
    assert "无表(ptr 缺,epochs 全 None)" in out


def test_dump_miss_keys_are_canonical_and_counted(monkeypatch, tmp_path):
    rc, out, text, _cap = _run_dump(
        monkeypatch, tmp_path, only="keys", keys_n=300, miss_keys=30,
        key_result=_key_result(100))
    assert rc == 0
    from ipdb import _keys
    recs = _records(out)
    for t in ("domain", "url", "hash"):
        assert sum(1 for r in recs if r["type"] == t) == 110
    # 未收录键(.invalid / sha256: 形)都是规范写法、型对;gen_miss_keys
    # 自身已逐个断言,这里对产物再核一遍
    for r in recs:
        if ".invalid" in r["key"] or r["key"].startswith("sha256:"):
            got = _keys.recognize(r["key"])
            assert got is not None and got.type == r["type"] \
                and got.value == r["key"]
    assert _summary(out)["miss_keys"] == 30
    # 同种子两份逐字节相同
    rc2, out2, _, _ = _run_dump(
        monkeypatch, tmp_path / "out2.jsonl", only="keys", keys_n=300,
        miss_keys=30, key_result=_key_result(100))
    assert out2.read_text() == out.read_text()


def test_dump_miss_keys_below_three_skips_insertion(monkeypatch, tmp_path):
    # miss_keys=2:三型各 2 // 3 = 0,不掺任何未收录键(#2230):退 0、
    # stderr 提示、per_type 不变、摘要 miss_keys 记 0(评审 #2239 r2 P3)。
    rc, out, text, cap = _run_dump(
        monkeypatch, tmp_path, only="keys", keys_n=300, miss_keys=2,
        key_result=_key_result(100))
    assert rc == 0
    assert "不会掺任何未收录键" in text
    recs = _records(out)
    for t in ("domain", "url", "hash"):
        assert _summary(out)["per_type"][t] == 100
        assert sum(1 for r in recs if r["type"] == t) == 100
    assert _summary(out)["miss_keys"] == 0


def test_dump_keys_only_without_key_data_exits_2(monkeypatch, tmp_path):
    empty = {t: None for t in ("domain", "url", "hash")}
    for t in ("domain", "url", "hash"):
        empty[f"{t}_reason"] = "无"
    rc, out, text, _cap = _run_dump(
        monkeypatch, tmp_path, only="keys", keys_n=300, key_result=empty)
    assert rc == 2 and "没数据" in text


def test_default_dump_keeps_today_key_quota(monkeypatch, tmp_path):
    rc, out, text, cap = _run_dump(
        monkeypatch, tmp_path, n=600, key_result=_key_result(20))
    assert rc == 0
    assert cap["per_type"] == max(1, 60 // 3)
    s = _summary(out)
    assert s["only"] == "all" and s["keys_n"] == 60 and s["miss_keys"] == 0


def test_compare_exits_1_when_segtable_degrade_rose(tmp_path):
    """#2337 r2:任一臂摘要 segtable.degrade_count 终值 > 起值 = 本次
    样本走过降级(段表被 bypass),跳过门没被验到 → 先打两臂 sha 再退
    1;终值 ≤ 起值(合法无覆盖全跳、探针无命中)/ 读数 None / 字段缺席
    (老格式快照)照旧退 0。"""
    a, b = tmp_path / "a.jsonl", tmp_path / "b.jsonl"
    recs = [_rec("1.1.1.1", 1)]
    _write_dump(a, recs)
    _write_dump(b, recs)
    rc, out = _run_compare(a, b)
    assert rc == 0 and "degrade" not in out
    # 终值 > 起值:退 1,且两臂 sha 都打出来(P2)
    s = _summary(a)
    s["segtable"] = {"start": {"degrade_count": {}},
                     "end": {"degrade_count": {"v4": 3}}}
    a.write_text("\n".join(a.read_text().splitlines()[:-1]
                           + [bench_equiv._canonical(s)]) + "\n")
    rc, out = _run_compare(a, b)
    assert rc == 1 and "终值 > 起值" in out
    sa, sb = _summary(a)["sha256"], _summary(b)["sha256"]
    assert sa in out and sb in out
    # 合法无覆盖(全跳 streak 涨、降级不涨):退 0
    s["segtable"] = {"start": {"degrade_count": {}, "fullskip_streak_max": {}},
                     "end": {"degrade_count": {}, "fullskip_streak_max":
                             {"v4": 256}}}
    a.write_text("\n".join(a.read_text().splitlines()[:-1]
                           + [bench_equiv._canonical(s)]) + "\n")
    rc, out = _run_compare(a, b)
    assert rc == 0
    # 读数失败(None):警告不退(OCR-2336-3)
    s["segtable"] = {"start": None, "end": None}
    a.write_text("\n".join(a.read_text().splitlines()[:-1]
                           + [bench_equiv._canonical(s)]) + "\n")
    rc, out = _run_compare(a, b)
    assert rc == 0 and "读数缺失" in out


def test_compare_reports_diffs_by_type(tmp_path):
    a, b = tmp_path / "a.jsonl", tmp_path / "b.jsonl"
    _write_dump(a, [{"type": "domain", "key": "x.example", "result": {"s": 1}},
                    _rec("1.1.1.1", 1)])
    _write_dump(b, [{"type": "domain", "key": "x.example", "result": {"s": 2}},
                    _rec("1.1.1.1", 9)])
    rc, out = _run_compare(a, b)
    assert rc == 1
    assert "diffs_by_type" in out
    assert "domain=1" in out and "ipv4_random=1" in out
    assert "ipv6_random=0" in out and "ip_hit=0" in out
    assert "url=0" in out and "hash=0" in out


def test_compare_warns_when_key_samples_are_zero(tmp_path):
    a, b = tmp_path / "a.jsonl", tmp_path / "b.jsonl"
    recs = [_rec("1.1.1.1", 1)]
    _write_dump(a, recs)
    _write_dump(b, recs)
    for p in (a, b):
        s = _summary(p)
        s["only"] = "all"
        p.write_text("\n".join(p.read_text().splitlines()[:-1]
                               + [bench_equiv._canonical(s)]) + "\n")
    rc, out = _run_compare(a, b)
    assert rc == 0 and "键样本都是 0" in out
    # 老格式(没有 only 字段)不打警告
    for p in (a, b):
        s = _summary(p)
        del s["only"]
        p.write_text("\n".join(p.read_text().splitlines()[:-1]
                               + [bench_equiv._canonical(s)]) + "\n")
    rc, out = _run_compare(a, b)
    assert rc == 0 and "键样本都是 0" not in out


def test_dump_ip_only_skips_key_sampling(monkeypatch, tmp_path):
    # --only ip 三处钉子(评审 #2239 r1 P2):完全不调 sample_key_type、
    # 不掺未收录键、摘要 keys_n / miss_keys 记 0;两份该输出 compare
    # 退 0 且不打「键样本都是 0」警告(only == ip 不算键侧没验到)。
    def _fail_skt(*a, **k):
        pytest.fail("sample_key_type 在 --only ip 下被调用")
    monkeypatch.setattr(bench_equiv.bqs, "sample_key_type", _fail_skt)
    rc, out, _text, _cap = _run_dump(
        monkeypatch, tmp_path, only="ip", keys_n=300, miss_keys=30)
    assert rc == 0
    s = _summary(out)
    assert s["only"] == "ip"
    assert s["keys_n"] == 0 and s["miss_keys"] == 0
    recs = _records(out)
    for t in ("domain", "url", "hash"):
        assert s["per_type"][t] == 0
        assert sum(1 for r in recs if r["type"] == t) == 0
    rc2, out2, _t2, _c2 = _run_dump(
        monkeypatch, tmp_path / "out2.jsonl", only="ip", keys_n=300,
        miss_keys=30)
    assert rc2 == 0 and out2.read_text() == out.read_text()
    rc3, ctext = _run_compare(out, tmp_path / "out2.jsonl")
    assert rc3 == 0 and "键样本都是 0" not in ctext


# ── 哈希三层两臂比对(#2278,设计稿 D5/D6)──────────────────────

def _write_sidecar(path, values):
    """按现行落盘形状写头(#2309):留档名 16 字节零锚、键库名 40 字节
    出处头(锚 + scanned, n, entries)+ 小端 u64(锚值本票不比)。"""
    path.parent.mkdir(parents=True, exist_ok=True)
    header = (b"\x00" * 16 if "hash-retention." in path.name
              else _struct.pack("<qqqqq", 0, 0, len(values),
                                len(values), len(values)))
    path.write_bytes(header
                     + b"".join(_struct.pack("<Q", v) for v in values))


def _canon_of(i):
    return f"sha256:{i:064x}"


def _u64_of(canonical):
    from ipdb import _strkeys
    return int.from_bytes(_strkeys._digest(canonical)[:8], "big")


def _samples_env(tmp_path, n_total=200, n_active=20):
    """合成表目录:留档小文件 = 全部摘要;现役键库边车 = 末 n_active 个。"""
    table = tmp_path / "table"
    neg = table / "negidx"
    canons = [_canon_of(i) for i in range(1, n_total + 1)]
    u64s = [_u64_of(c) for c in canons]
    _write_sidecar(neg / "hash-retention.7.retidx.u64", u64s)
    _write_sidecar(neg / "keylib.strkeys.lmdb.negidx.3.u64",
                   u64s[n_total - n_active:])
    return table, neg, canons, u64s


def _run_samples(tmp_path, monkeypatch, pairs, table, neg, n_l1=50000,
                 n_l3=5, seed=2221):
    monkeypatch.setattr(bench_equiv, "_scan_retention_canonicals",
                        lambda root: iter(pairs))
    out = tmp_path / "samples.jsonl"
    summ = tmp_path / "summary.json"
    rc = bench_equiv.cmd_hashret_samples(tmp_path / "ret", neg, table,
                                         n_l1=n_l1, n_l3=n_l3, seed=seed,
                                         out=out, summary_out=summ)
    return rc, out, summ


def test_hashret_samples_layers_dedup_and_deterministic(tmp_path, monkeypatch):
    table, neg, canons, u64s = _samples_env(tmp_path)
    rc, out, summ = _run_samples(tmp_path, monkeypatch,
                                 list(zip(canons, u64s)), table, neg)
    assert rc == 0
    rows = [json.loads(l) for l in out.read_text().splitlines()]
    assert rows == sorted(rows, key=lambda r: (r["layer"], r["key"]))
    by_layer = {l: [r for r in rows if r["layer"] == l] for l in (1, 2, 3)}
    # 层 ② = 留档 − 现役并集 = 前 180 个;两边都有的末 20 个不算
    assert [r["key"] for r in by_layer[2]] == sorted(canons[:180])
    # 层 ① 严格每第 40 个:第 40/80/120/160 个落在层 ② 集合只归层 ②;
    # 第 200 个在现役并集里、不在层 ② → 归层 ①
    assert [r["key"] for r in by_layer[1]] == [canons[199]]
    # 层 ③:recognize 认,且 u64 留档与现役两边都不在
    from ipdb import _keys
    assert len(by_layer[3]) == 5
    for r in by_layer[3]:
        got = _keys.recognize(r["key"])
        assert got is not None and got.type == "hash" and got.value == r["key"]
        all_sorted = np.array(sorted(u64s))
        assert not bench_equiv._in_sorted(all_sorted, r["digest"])
    # 同 seed 两次字节相同
    rc2, out2, _ = _run_samples(tmp_path, monkeypatch,
                                list(zip(canons, u64s)), table, neg)
    assert rc2 == 0
    assert out.read_bytes() == out2.read_bytes()


def test_hashret_samples_scan_missing_l2_exit_2(tmp_path, monkeypatch):
    """层 ② 集合里有、统计表扫描没见到的:边车与统计表不同纪元,退 2 不落盘。"""
    table, neg, canons, u64s = _samples_env(tmp_path)
    rc, out, _ = _run_samples(tmp_path, monkeypatch,
                              list(zip(canons[:170], u64s[:170])),
                              table, neg)
    assert rc == 2
    assert not out.exists()


def test_hashret_samples_empty_l2_exit_2(tmp_path, monkeypatch):
    """现役并集吞掉全部留档摘要:层 ② 为 0 = 镜像或目录不对,退 2。"""
    table, neg, canons, u64s = _samples_env(tmp_path, n_total=10, n_active=10)
    rc, out, _ = _run_samples(tmp_path, monkeypatch,
                              list(zip(canons, u64s)), table, neg)
    assert rc == 2
    assert not out.exists()


class _ArmRegistry:
    """假注册表(#2278 §4.4 假测试自查):只按 key 与「开关在调用时的
    环境变量取值」决定返回,不按「量具期望什么」返回。模式:
    identical = 两臂同返回;missing = 新臂少 extra.retention 块;
    flaky = 新臂 over_5y 首查与旧臂不同、重跑一致(时钟毛刺);
    persistent = 新臂 over_5y 一直不同(真差异)。"""

    def __init__(self, mode="identical"):
        self.mode = mode
        self.calls: dict[str, int] = {}

    def enabled_sources(self):
        return []

    def _base(self):
        # over_5y 真值是 bool(retention_block / apply_retention 同口),
        # 假体形状照真返回(review-2281-r1 P3-6)
        return {"sources": ["s"],
                "extra": {"retention": {"covered": True,
                                        "over_5y": False}}}

    def lookup_key_with_input(self, key, asof=None, enforce_key_types=False):
        # 开关是加载期读的(T25/T27 接缝前的假说):臂属性由加载器在
        # 环境变量还挂着时打标,查中不再看环境变量——同真注册表的读法
        env_new = getattr(self, "is_new", False)
        if not env_new or self.mode == "identical":
            return (self._base(), None, [])
        if self.mode == "missing":
            r = self._base()
            del r["extra"]["retention"]
            return (r, None, [])
        n = self.calls.get(key, 0) + 1
        self.calls[key] = n
        if self.mode == "flaky" and n > 1:
            return (self._base(), None, [])
        r = self._base()
        r["extra"]["retention"]["over_5y"] = True
        return (r, None, [])


def _write_samples(tmp_path, rows):
    p = tmp_path / "s.jsonl"
    p.write_text("\n".join(json.dumps(r, sort_keys=True) for r in rows) + "\n")
    summ = tmp_path / "s.sum.json"
    summ.write_text(json.dumps(
        {"sha256": hashlib.sha256(p.read_bytes()).hexdigest()}))
    return p, summ


def _equiv_table(tmp_path, covered=True):
    # 平铺纪元目录(自带 meta.json)+ 父目录的 ptr:父进程认表根要
    # 两样都看,且 ptr 要指向本目录纪元(#2282;r1 P2-1 后目录名带纪元,
    # 与 ptr 互证)
    table = tmp_path / "keytable.keys.2"
    table.mkdir(exist_ok=True)
    (table / "meta.json").write_text(json.dumps(
        {"retention": {"covered": covered}}))
    (tmp_path / "keytable.keys.ptr").write_text("2")
    return table


class _FakeArmWriter:
    """_spawn_arm 替身(#2282 §6.1):按 role 持久一个 _ArmRegistry
    (flaky 的「首查不同、重跑一致」要跨两次子进程成立),按 keys 文件
    回写 hashret-arm 形状的 dump;enabled / 臂标从收到的环境变量算,
    不按量具期望什么返回。"""

    def __init__(self, mode="identical", opens_by_role=None,
                 status_by_role=None, epochs_md5="0" * 32,
                 rc_by_role=None, git_head="deadbee",
                 enabled_by_role=None, l1_no_retention=False,
                 pythonhashseed=None, keys_sha256_by_role=None,
                 n_by_role=None, drop_last_record_role=None,
                 rerun_rc=None, rerun_dump_bad=False):
        self.mode = mode
        self.opens_by_role = opens_by_role or {}
        self.status_by_role = status_by_role or {}
        self.epochs_md5 = epochs_md5
        self.rc_by_role = rc_by_role or {}
        self.git_head = git_head
        self.enabled_by_role = enabled_by_role or {}
        self.l1_no_retention = l1_no_retention
        self.pythonhashseed = pythonhashseed
        self.keys_sha256_by_role = keys_sha256_by_role or {}
        self.n_by_role = n_by_role or {}
        self.drop_last_record_role = drop_last_record_role
        self.rerun_rc = rerun_rc
        self.rerun_dump_bad = rerun_dump_bad
        self.calls = []
        self.calls_per_role: dict[str, int] = {}
        self.fakes = {}

    def __call__(self, role, data, keys, out, env):
        self.calls.append((role, env.get(bench_equiv._KEYTABLE_ENV),
                           env.get("IP_RADAR_KEYTABLE_DIR")))
        nth = self.calls_per_role.get(role, 0) + 1
        self.calls_per_role[role] = nth
        rc = self.rc_by_role.get(role, 0)
        if rc == 0 and nth > 1 and self.rerun_rc is not None:
            rc = self.rerun_rc  # 只对重跑那对生效(r1 P2-3)
        if rc != 0:
            out.with_suffix(".stdout.log").write_text(
                "Traceback (most recent call last):\n  boom\n")
            return rc
        if self.rerun_dump_bad and nth > 1:
            # 重跑 dump 坏(末行解析不出):守卫必须接住(r1 P1-1)
            Path(out).write_text("not-json\n")
            return 0
        fake = self.fakes.setdefault(role, _ArmRegistry(self.mode))
        fake.is_new = env.get(bench_equiv._KEYTABLE_ENV) == "1"
        rows = [json.loads(l) for l in Path(keys).read_text().splitlines()
                if l.strip()]
        lines = []
        for row in rows:
            result = fake.lookup_key_with_input(row["key"],
                                                enforce_key_types=False)[0]
            if row["layer"] == 1 and not self.l1_no_retention and not (
                    fake.is_new and self.mode == "missing_top"):
                # 真行为:留档库开成时层 ① 结果带顶层 retention 块;
                # missing_top = 新臂少顶层键(mirror 冒烟同形,r1 P3-5)
                result = dict(result)
                result["retention"] = {"covered": True, "over_5y": False}
            lines.append(bench_equiv._canonical(
                {"layer": row["layer"], "key": row["key"],
                 "result": result}))
        if role == self.drop_last_record_role and lines:
            lines.pop()  # 序列不符旋钮(r1 P2-3)
        enabled = self.enabled_by_role.get(
            role, env.get(bench_equiv._KEYTABLE_ENV) == "1")
        n = self.n_by_role.get(role, len(rows))
        keys_sha = self.keys_sha256_by_role.get(
            role, bench_equiv._file_sha256(Path(keys)))
        head = (self.git_head[role] if isinstance(self.git_head, dict)
                else self.git_head)
        seed = (self.pythonhashseed[role]
                if isinstance(self.pythonhashseed, dict)
                else self.pythonhashseed)
        status = self.status_by_role.get(role, {
            "epoch": None, "retention_covered": None, "degraded": False}
            if role == "old" else
            {"epoch": 2, "retention_covered": True, "degraded": False})
        md5 = (self.epochs_md5[role] if isinstance(self.epochs_md5, dict)
               else self.epochs_md5)
        summary = {"schema": bench_equiv.SCHEMA,
                   "kind": "hashret-arm-summary", "enabled": enabled,
                   "status": status, "n": n,
                   "opens": self.opens_by_role.get(role, [0, 0, 0, 0]),
                   "keys_sha256": keys_sha,
                   "epochs": {}, "epochs_md5": md5,
                   "git_head": head, "pythonhashseed": seed,
                   "sha256": bench_equiv._sha256_of_lines(lines)}
        Path(out).write_text(
            "\n".join(lines + [bench_equiv._canonical(summary)]) + "\n")
        return 0


def _run_equiv(tmp_path, monkeypatch, writer, rows, arm="old-vs-new",
               only_layer=None, table=None, ledger=True, tamper=False,
               dumps_dir=None):
    monkeypatch.setattr(bench_equiv, "_spawn_arm", writer)
    p, summ = _write_samples(tmp_path, rows)
    if tamper:
        summ.write_text(json.dumps({"sha256": "0" * 64}))
    if table is None:
        table = _equiv_table(tmp_path)
    ledger_out = tmp_path / "ledger.jsonl" if ledger else None
    rc = bench_equiv.cmd_hashret_equiv(tmp_path, p, summ, table, arm=arm,
                                       only_layer=only_layer,
                                       ledger_out=ledger_out,
                                       dumps_dir=dumps_dir)
    return rc, ledger_out


def _hash_rows(keys):
    return [{"layer": (i % 3) + 1, "key": k, "digest": _u64_of(k)}
            for i, k in enumerate(keys)]


def test_hashret_equiv_real_subprocess_old_vs_old(tmp_path, capsys):
    """真子进程双 dump(#2282 第 0 步,不替换任何接缝):空数据目录、
    3 条层 ③ 键,old-vs-old 必须退 0、两份 dump 各 4 行、尾行 diff=0
    且 opens_old=3 opens_new=3(每键留档 lookup_all 各 1 次)。"""
    data = tmp_path / "empty"
    data.mkdir()
    keys = bench_equiv.gen_miss_keys(random.Random(1), 3, "hash")
    rows = [{"layer": 3, "key": k,
             "digest": bench_equiv._retention_digest_u64(k)}
            for k in keys]
    p, summ = _write_samples(tmp_path, rows)
    table = tmp_path / "t"
    table.mkdir()
    dumps = tmp_path / "dumps"
    rc = bench_equiv.main([
        "hashret-equiv", "--data", str(data), "--samples", str(p),
        "--samples-summary", str(summ), "--table", str(table),
        "--arm", "old-vs-old", "--dumps-dir", str(dumps)])
    assert rc == 0
    for role in ("old", "new"):
        lines = (dumps / f"{role}.ndjson").read_text().splitlines()
        assert len(lines) == 4  # 3 结果 + 摘要
    out = capsys.readouterr().out
    assert "diff=0" in out and "opens_old=3 opens_new=3" in out


def test_hashret_arm_dumps_rows_and_summary(tmp_path, monkeypatch):
    """子进程那一侧(进程内):整字典落盘、摘要 kind / enabled / n /
    opens / sha256 各就各位;开关关时 enabled False;空键清单退 2。"""
    from ipdb import _hashretention as hr
    calls = {"n": 0}

    def counting(root, key, *a, **k):
        calls["n"] += 1
        return None  # 不调真函数:假根会抛 RetentionUnavailable,计数不需要

    monkeypatch.setattr(hr, "lookup_all", counting)

    class _ArmFake:
        def enabled_sources(self):
            return []

        def lookup_key_with_input(self, key, asof=None,
                                  enforce_key_types=False):
            if bench_equiv._keytable_enabled_now():
                hr.lookup_all("root", key)
            return ({"sources": ["s"], "extra": {"retention":
                    {"covered": True, "over_5y": False}}}, None, [])

    monkeypatch.setattr(bench_equiv, "_load_registry",
                        lambda data: _ArmFake())
    keys_p = tmp_path / "keys.jsonl"
    ks = [_canon_of(i) for i in range(1, 4)]
    keys_p.write_text("\n".join(
        json.dumps({"layer": i, "key": k}, sort_keys=True)
        for i, k in enumerate(ks, 1)) + "\n")
    out_p = tmp_path / "arm.ndjson"
    monkeypatch.setenv(bench_equiv._KEYTABLE_ENV, "1")
    rc = bench_equiv.cmd_hashret_arm(tmp_path, keys_p, out_p)
    assert rc == 0
    lines = out_p.read_text().splitlines()
    recs = [json.loads(l) for l in lines[:3]]
    summ = json.loads(lines[3])
    assert [r["layer"] for r in recs] == [1, 2, 3]
    assert recs[0]["result"] == {"sources": ["s"], "extra":
                                 {"retention": {"covered": True,
                                                "over_5y": False}}}
    assert summ["kind"] == "hashret-arm-summary" and summ["enabled"] is True
    assert summ["n"] == 3 and summ["opens"] == [0, 1, 1, 1]
    assert summ["sha256"] == bench_equiv._sha256_of_lines(lines[:3])
    assert summ["keys_sha256"] == bench_equiv._file_sha256(keys_p)
    # 开关关:enabled False,开库计数归旧臂列(空)——不开库
    monkeypatch.setenv(bench_equiv._KEYTABLE_ENV, "0")
    out2 = tmp_path / "arm-off.ndjson"
    rc2 = bench_equiv.cmd_hashret_arm(tmp_path, keys_p, out2)
    assert rc2 == 0
    assert json.loads(out2.read_text().splitlines()[3])["enabled"] is False
    # 空键清单退 2
    empty = tmp_path / "empty-keys.jsonl"
    empty.write_text("")
    assert bench_equiv.cmd_hashret_arm(tmp_path, empty,
                                       tmp_path / "x.ndjson") == 2


def test_hashret_equiv_identical_exit_0(tmp_path, monkeypatch):
    keys = [_canon_of(i) for i in range(1, 4)]
    table = _equiv_table(tmp_path)
    writer = _FakeArmWriter("identical")
    snap = dict(_os.environ)
    rc, _ = _run_equiv(tmp_path, monkeypatch, writer, _hash_rows(keys),
                       table=table)
    assert rc == 0
    assert dict(_os.environ) == snap  # 父进程环境前后一字不变(#2282)
    # 关臂显式 0 且无表根;开臂 1 + 表根(#2282)
    assert writer.calls == [("old", "0", None),
                            ("new", "1", str(table.parent))]


def test_env_for_product_installs_keytable_real_functions(tmp_path,
                                                          monkeypatch):
    """钉子(#2312,review-2313-r1 P1):_env_for 的产物套进环境后,真
    keytable_enabled() 必须读出开、真 _resolve_root() 必须指到表根;
    关臂的产物套进环境后必须读出关且 DIR 变量不得残留。#2311 的替身只
    读环境字典,这条用真函数读——env 变量名漂移或 _env_for 写错值都红。"""
    from ipdb import _keytable
    keys = [_canon_of(i) for i in range(1, 4)]
    (tmp_path / "keytable.keys.2").mkdir()
    (tmp_path / "keytable.keys.2" / "meta.json").write_text(json.dumps(
        {"retention": {"covered": True}}))
    (tmp_path / "keytable.keys.ptr").write_text("2")
    writer = _FakeArmWriter("identical")
    rc, _ = _run_equiv(tmp_path, monkeypatch, writer, _hash_rows(keys),
                       table=tmp_path)
    assert rc == 0
    old_role, old_switch, old_dir = writer.calls[0]
    new_role, new_switch, new_dir = writer.calls[1]
    assert (old_role, new_role) == ("old", "new")
    assert new_switch == "1" and new_dir == str(tmp_path)
    assert old_switch == "0" and old_dir is None
    # 开臂产物:真函数读出开、根指对
    monkeypatch.setenv(bench_equiv._KEYTABLE_ENV, new_switch)
    monkeypatch.setenv(bench_equiv._KEYTABLE_DIR_ENV, new_dir)
    assert _keytable.keytable_enabled() is True
    assert _keytable._resolve_root(None) == Path(new_dir)
    # 关臂产物:开关显式 "0" 必须读出关(DIR 缺席由 setenv 的反操作守)
    monkeypatch.setenv(bench_equiv._KEYTABLE_ENV, old_switch)
    monkeypatch.delenv(bench_equiv._KEYTABLE_DIR_ENV, raising=False)
    assert _keytable.keytable_enabled() is False


@pytest.mark.parametrize("bad_status", [
    pytest.param({"epoch": None, "retention_covered": True,
                 "degraded": False}, id="epoch-none"),
    pytest.param({"epoch": 2, "retention_covered": False,
                 "degraded": False}, id="retention-not-covered"),
    pytest.param({"epoch": 2, "retention_covered": True,
                 "degraded": True}, id="degraded"),
    pytest.param({"epoch": None, "retention_covered": False,
                 "degraded": True}, id="all-bad"),
])
def test_hashret_equiv_new_arm_table_not_installed_exit_2(tmp_path,
                                                          monkeypatch,
                                                          capsys,
                                                          bad_status):
    """钉子(#2312,review-2313-r1 P1-1 / r2 P2-a):新臂装不上表的
    status 形态逐项单独钉(析取守卫的每一项各坏一根,防止删单项仍绿):
    epoch=None = 表根认不出纪元、retention_covered=False = 覆盖期不足、
    degraded=True = ptr+meta 都好但视图装表失败;四例守卫都必须退 2,
    stderr 点名「新臂键表状态不对」——不出 diff=0 假等价、不静默。"""
    keys = [_canon_of(i) for i in range(1, 4)]
    rc, _ = _run_equiv(tmp_path, monkeypatch, _FakeArmWriter("identical",
                       status_by_role={"new": bad_status}),
                       _hash_rows(keys))
    assert rc == 2
    assert "新臂键表状态不对" in capsys.readouterr().err


def test_hashret_equiv_table_root_missing_epoch_exit_2(tmp_path, monkeypatch,
                                                       capsys):
    """钉子(#2312,review-2313-r1 P1-1):表根可达但 ptr 指的纪元目录
    缺失(装不上表的形态之一)——认表阶段必须退 2 并说明,不把空根
    递给子进程静默比空表。"""
    keys = [_canon_of(i) for i in range(1, 4)]
    (tmp_path / "keytable.keys.ptr").write_text("2")  # 纪元目录不存在
    rc, _ = _run_equiv(tmp_path, monkeypatch, _FakeArmWriter("identical"),
                       _hash_rows(keys), table=tmp_path)
    assert rc == 2
    assert "表目录认不出" in capsys.readouterr().err


def test_hashret_equiv_missing_retention_exit_1(tmp_path, monkeypatch):
    keys = [_canon_of(i) for i in range(1, 4)]
    rc, ledger = _run_equiv(tmp_path, monkeypatch, _FakeArmWriter("missing"),
                            _hash_rows(keys))
    assert rc == 1
    # 台账逐键落盘:证据不灭失,差异条数可只凭台账复核
    led = [json.loads(l) for l in ledger.read_text().splitlines()]
    assert len(led) == 3 and all(r["sha_old"] != r["sha_new"] for r in led)


def test_hashret_equiv_samples_sha_mismatch_exit_2(tmp_path, monkeypatch):
    keys = [_canon_of(i) for i in range(1, 4)]
    writer = _FakeArmWriter("identical")
    rc, _ = _run_equiv(tmp_path, monkeypatch, writer,
                       _hash_rows(keys), tamper=True)
    assert rc == 2
    assert writer.calls == []  # 前置不过,一个子进程都不该起


def test_hashret_equiv_covered_false_exit_2(tmp_path, monkeypatch):
    keys = [_canon_of(i) for i in range(1, 4)]
    rc, _ = _run_equiv(tmp_path, monkeypatch, _FakeArmWriter("identical"),
                       _hash_rows(keys), table=_equiv_table(tmp_path,
                                                            covered=False))
    assert rc == 2


def test_hashret_equiv_empty_after_filter_exit_2(tmp_path, monkeypatch):
    rows = _hash_rows([_canon_of(1)])
    rows[0]["layer"] = 2
    rc, _ = _run_equiv(tmp_path, monkeypatch, _FakeArmWriter("identical"),
                       rows, only_layer=3)
    assert rc == 2


def test_hashret_equiv_old_vs_old_exit_0(tmp_path, monkeypatch):
    """自检臂:两臂都关。假注册表若真被翻开关就会差(old-vs-old 下
    两臂都显式 0),diff=0 同时证明量具没把开关漏翻。"""
    keys = [_canon_of(i) for i in range(1, 4)]
    writer = _FakeArmWriter("missing")
    rc, _ = _run_equiv(tmp_path, monkeypatch, writer,
                       _hash_rows(keys), arm="old-vs-old")
    assert rc == 0
    assert [c[1] for c in writer.calls] == ["0", "0"]


def test_hashret_equiv_child_failure_exit_2(tmp_path, monkeypatch, capsys):
    """子进程退非零:日志末几行进 stderr,退 2,台账不落。"""
    keys = [_canon_of(i) for i in range(1, 4)]
    writer = _FakeArmWriter("identical", rc_by_role={"new": 3})
    rc, ledger = _run_equiv(tmp_path, monkeypatch, writer,
                            _hash_rows(keys))
    assert rc == 2
    assert "boom" in capsys.readouterr().err
    assert ledger is None or not Path(ledger).exists()


def test_hashret_equiv_epochs_mismatch_exit_2(tmp_path, monkeypatch):
    """两臂纪元指纹不同 = 不是同一份副本(H2 契约原有),退 2。"""
    keys = [_canon_of(i) for i in range(1, 4)]
    writer = _FakeArmWriter("identical",
                            epochs_md5={"old": "a" * 32, "new": "b" * 32})
    rc, _ = _run_equiv(tmp_path, monkeypatch, writer, _hash_rows(keys))
    assert rc == 2


def test_hashret_equiv_new_arm_not_enabled_exit_2(tmp_path, monkeypatch):
    """新臂子进程报开关没开 = 门没有判别力,退 2(顶替旧
    「两臂同一注册表对象」守卫,#2282)。"""
    keys = [_canon_of(i) for i in range(1, 4)]
    writer = _FakeArmWriter("identical", enabled_by_role={"new": False})
    rc, _ = _run_equiv(tmp_path, monkeypatch, writer, _hash_rows(keys))
    assert rc == 2


def test_hashret_equiv_l1_without_retention_exit_2(tmp_path, monkeypatch):
    """空留档守卫(R2 采纳):层 ① 样本在旧臂一条顶层 retention 块
    都没有 = 留档库没开成,比了等于没比,退 2;只要有一条带块就不触发。"""
    rows = [{"layer": 1, "key": _canon_of(i), "digest": _u64_of(_canon_of(i))}
            for i in (1, 2)]
    rc, _ = _run_equiv(tmp_path, monkeypatch,
                       _FakeArmWriter("identical", l1_no_retention=True),
                       rows)
    assert rc == 2
    d2 = tmp_path / "with-retention"
    d2.mkdir()
    rc2, _ = _run_equiv(d2, monkeypatch, _FakeArmWriter("identical"), rows)
    assert rc2 == 0


def test_hashret_equiv_over5y_flake_single_column(tmp_path, monkeypatch,
                                                  capsys):
    """首查不同、批量重跑一致 = over_5y 时钟毛刺:单列不计 diff,但
    毛刺条数非 0 同样退 1(R4 甲);重跑只起两臂各一次、keys 只含候选;
    一直不同 = 真差异,也退 1。"""
    keys = [_canon_of(i) for i in range(1, 4)]
    dumps = tmp_path / "d"
    writer = _FakeArmWriter("flaky")
    rc, _ = _run_equiv(tmp_path, monkeypatch, writer, _hash_rows(keys),
                       dumps_dir=dumps)
    out = capsys.readouterr().out
    assert rc == 1 and "time_flakes=3" in out and "diff=0" in out
    assert len(writer.calls) == 4  # 第一遍 2 + 批量重跑 2
    rerun = [json.loads(l)
             for l in (dumps / "rerun.jsonl").read_text().splitlines()]
    assert sorted(r["key"] for r in rerun) == sorted(keys)
    d2 = tmp_path / "persistent"
    d2.mkdir()
    rc1, _ = _run_equiv(d2, monkeypatch, _FakeArmWriter("persistent"),
                        _hash_rows(keys))
    # 一直不同 = 真差异,退 1
    assert rc1 == 1


def test_hashret_equiv_open_counter_matches(tmp_path, monkeypatch, capsys):
    """开库计数进读数:替身按 role 回写 opens(新臂三层各 1、旧臂全
    0),尾行 opens_new / opens_old 必须等于两臂摘要之和;计数本身由
    test_hashret_arm_dumps_rows_and_summary 在子进程那一侧验。"""
    keys = [_canon_of(i) for i in range(1, 6)]
    writer = _FakeArmWriter("identical",
                            opens_by_role={"old": [0, 0, 0, 0],
                                           "new": [0, 1, 1, 1]})
    rc, _ = _run_equiv(tmp_path, monkeypatch, writer, _hash_rows(keys))
    out = capsys.readouterr().out
    assert rc == 0
    assert "opens_new=3" in out and "opens_old=0" in out


def test_hashret_mutate_removes_exactly_one(tmp_path):
    sc = tmp_path / "hash-retention.7.retidx.u64"
    _write_sidecar(sc, [5, 6, 7])
    out = tmp_path / "mutated.u64"
    rc = bench_equiv.cmd_hashret_mutate(sc, 6, out)
    assert rc == 0
    raw, mut = sc.read_bytes(), out.read_bytes()
    head_n = 16  # 头锚字节数(同 H1 边车头〈qq〉)
    assert len(mut) == len(raw) - 8        # 恰好少一条 8 字节
    assert mut[:head_n] == raw[:head_n]    # 头锚不动
    assert list(np.frombuffer(mut, dtype="<u8", offset=16)) == [5, 7]


def test_hashret_mutate_absent_digest_exit_2(tmp_path):
    sc = tmp_path / "hash-retention.7.retidx.u64"
    _write_sidecar(sc, [5, 6, 7])
    out = tmp_path / "mutated.u64"
    rc = bench_equiv.cmd_hashret_mutate(sc, 99, out)
    assert rc == 2
    assert not out.exists()


def _desource_tables(tmp_path, with_d, without_d):
    d1, d2 = tmp_path / "with", tmp_path / "without"
    for d, vals in ((d1, with_d), (d2, without_d)):
        d.mkdir(exist_ok=True)
        (d / "keys.bin").write_bytes(  # 覆盖写:同 tmp_path 复用时清旧内容
            b"".join(_struct.pack(">QH", v, 0) for v in vals))
    return d1, d2


def test_hashret_desource_match_exit_0(tmp_path):
    l2 = [_u64_of(_canon_of(i)) for i in range(1, 6)]
    rows = [{"layer": 2, "key": _canon_of(i), "digest": d}
            for i, d in enumerate(l2, 1)]
    p, _ = _write_samples(tmp_path, rows)
    d1, d2 = _desource_tables(tmp_path, l2 + [10**6], [10**6])
    rc = bench_equiv.cmd_hashret_desource(d1, d2, p)
    assert rc == 0
    # only_with 多出一条非层 ②:l2_match=false → 退 1
    d3, d4 = _desource_tables(tmp_path, l2 + [10**6, 10**6 + 1], [10**6])
    rc2 = bench_equiv.cmd_hashret_desource(d3, d4, p)
    assert rc2 == 1


def test_hashret_desource_only_without_exit_1(tmp_path):
    l2 = [_u64_of(_canon_of(i)) for i in range(1, 6)]
    rows = [{"layer": 2, "key": _canon_of(i), "digest": d}
            for i, d in enumerate(l2, 1)]
    p, _ = _write_samples(tmp_path, rows)
    # 不带留档的表反而多一条:only_without 非 0 → 退 1(建表污染)
    d1, d2 = _desource_tables(tmp_path, l2 + [10**6], [10**6, 10**6 + 2])
    rc = bench_equiv.cmd_hashret_desource(d1, d2, p)
    assert rc == 1


def test_hashret_desource_samples_sha_mismatch_exit_2(tmp_path):
    """给了 --samples-summary 就校验样本 sha256,不符退 2(review-
    2281-r1 P2-3:样本被改过 / 拿错批次时 l2_match 无意义)。"""
    l2 = [_u64_of(_canon_of(i)) for i in range(1, 6)]
    rows = [{"layer": 2, "key": _canon_of(i), "digest": d}
            for i, d in enumerate(l2, 1)]
    p, summ = _write_samples(tmp_path, rows)
    summ.write_text(json.dumps({"sha256": "0" * 64}))
    d1, d2 = _desource_tables(tmp_path, l2, [])
    rc = bench_equiv.cmd_hashret_desource(d1, d2, p,
                                          samples_summary=summ)
    assert rc == 2
    # 不给 summary 行为不变(可选参数)
    rc2 = bench_equiv.cmd_hashret_desource(d1, d2, p)
    assert rc2 == 0


# ── r1 修复轮:new guards(P1-1 / P2-1 / P2-2 / P2-3 / P3-5)──────

@pytest.mark.parametrize("kw", [
    {"enabled_by_role": {"old": True}},
    {"git_head": {"old": "a" * 7, "new": "b" * 7}},
    {"pythonhashseed": {"old": "0", "new": "1"}},
    {"keys_sha256_by_role": {"new": "0" * 64}},
    {"n_by_role": {"new": 99}},
    {"drop_last_record_role": "new"},
    {"mode": "flaky", "rerun_rc": 3},
    {"mode": "flaky", "rerun_dump_bad": True},
], ids=["old-enabled-true", "git-head", "pyhashseed", "keys-sha",
        "n-mismatch", "seq-mismatch", "rerun-nonzero", "rerun-dump-bad"])
def test_hashret_equiv_guard_variants_exit_2(tmp_path, monkeypatch, kw):
    # 首轮与重跑那对 dump 同一套守卫(r1 P1-1);无测试的守卫分支补齐
    # (r1 P2-3)
    keys = [_canon_of(i) for i in range(1, 4)]
    rc, _ = _run_equiv(tmp_path, monkeypatch, _FakeArmWriter(**kw),
                       _hash_rows(keys))
    assert rc == 2


def test_hashret_equiv_table_unrecognized_exit_2(tmp_path, monkeypatch):
    keys = [_canon_of(i) for i in range(1, 4)]
    bad = tmp_path / "notatable"
    bad.mkdir()
    rc, _ = _run_equiv(tmp_path, monkeypatch, _FakeArmWriter("identical"),
                       _hash_rows(keys), table=bad)
    assert rc == 2


def test_hashret_equiv_flat_epoch_ptr_mismatch_exit_2(tmp_path, monkeypatch):
    # 平铺纪元目录的 ptr 缺失或指向别的纪元:会静默比错表,退 2(r1 P2-1)
    keys = [_canon_of(i) for i in range(1, 4)]
    table = tmp_path / "keytable.keys.2"
    table.mkdir()
    (table / "meta.json").write_text(json.dumps(
        {"retention": {"covered": True}}))
    rc, _ = _run_equiv(tmp_path, monkeypatch, _FakeArmWriter("identical"),
                       _hash_rows(keys), table=table)
    assert rc == 2  # ptr 缺
    (tmp_path / "keytable.keys.ptr").write_text("3")
    rc2, _ = _run_equiv(tmp_path, monkeypatch, _FakeArmWriter("identical"),
                        _hash_rows(keys), table=table)
    assert rc2 == 2  # ptr 指向别的纪元


def test_hashret_equiv_table_root_exit_0(tmp_path, monkeypatch):
    """表根形态(table = tmp_path:根下 keytable.keys.2 + ptr=2)走根分支:
    该分支 r1 修通后第一次可达(r2 P2-1),断言退 0 且新臂表根 = 根;
    根分支改坏(认不出表 / ptr 读错纪元)时此测试红。"""
    keys = [_canon_of(i) for i in range(1, 4)]
    (tmp_path / "keytable.keys.2").mkdir()
    (tmp_path / "keytable.keys.2" / "meta.json").write_text(json.dumps(
        {"retention": {"covered": True}}))
    (tmp_path / "keytable.keys.ptr").write_text("2")
    writer = _FakeArmWriter("identical")
    rc, _ = _run_equiv(tmp_path, monkeypatch, writer, _hash_rows(keys),
                       table=tmp_path)
    assert rc == 0
    assert writer.calls == [("old", "0", None),
                            ("new", "1", str(tmp_path))]


def test_hashret_equiv_double_none_pyhashseed_warns(tmp_path, monkeypatch,
                                                    capsys):
    # 两臂 PYTHONHASHSEED 双 None:警告在 != 判断之外(r1 P2-2,同
    # cmd_compare),不拦比对
    keys = [_canon_of(i) for i in range(1, 4)]
    rc, _ = _run_equiv(tmp_path, monkeypatch, _FakeArmWriter("identical"),
                       _hash_rows(keys))
    assert rc == 0
    assert "PYTHONHASHSEED" in capsys.readouterr().err


def test_hashret_equiv_new_arm_missing_top_retention_exit_1(tmp_path,
                                                            monkeypatch):
    # mirror 冒烟同形(r1 P3-5):新臂层 ① 少顶层 retention 键(布隆漏)
    # → 逐键 diff 退 1,不出假等价
    keys = [_canon_of(i) for i in range(1, 4)]
    rc, ledger = _run_equiv(tmp_path, monkeypatch,
                            _FakeArmWriter("missing_top"), _hash_rows(keys))
    assert rc == 1
    led = [json.loads(l) for l in ledger.read_text().splitlines()]
    assert len(led) == 3 and all(r["sha_old"] != r["sha_new"] for r in led)


# ── hashret-delta(#2363,S7a 单元 A):造纪元 + v1 臂 + 自检 ──────────

def _delta_key(i: int) -> str:
    return "sha256:" + hashlib.sha256(str(i).encode("utf-8")).hexdigest()


def _delta_raw_dir(tmp_path, days):
    """小 raw 集:<ISO日>.jsonl.gz,每行 raw_line(k, e, round) 形状。
    days = [[(键, 证据行), …], …],第 i 个列表 = 第 i 天(1 基)。"""
    import gzip
    from ipdb._hashretention._raw import raw_line
    raw = tmp_path / "raw"
    raw.mkdir()
    for i, rows in enumerate(days, 1):
        day = f"2026-01-{i:02d}"
        blob = b"".join(raw_line(k, e, f"{day}T12:00:00Z")
                        for k, e in rows)
        (raw / f"{day}.jsonl.gz").write_bytes(gzip.compress(blob))
    return raw


def test_hashret_delta_epoch_roundtrips(tmp_path):
    """B-E3(#2363):造出来的纪元 _strkeys.iter_rows 读回,行数 / 键 /
    证据与写进去的相同,游标序 = sha256 序,ptr 停在最后一天。"""
    from ipdb import _strkeys
    from ipdb._sources import _lmdb
    ks = [_delta_key(i) for i in range(6)]
    e0 = {"verdict": "malicious", "first_seen": "2026-01-01T00:00:00Z"}
    e1 = {"verdict": "malicious", "first_seen": "2026-01-01T00:00:00Z",
          "last_seen": "2026-01-02T00:00:00Z"}
    raw = _delta_raw_dir(tmp_path, [
        [(k, e0) for k in ks],          # 第 1 天:6 键全量
        [(ks[0], e1)],                  # 第 2 天:只有 0 号键改了证据
    ])
    base = tmp_path / "keys" / "codelake_hashes.txt.strkeys.lmdb"
    info = bench_equiv._delta_build_epochs(raw, base, fraction=1.0, seed=1,
                                           drop_from=5, drop=0.0)
    assert info["days"] == ["2026-01-01", "2026-01-02"]
    assert info["raw_lines_in"] == 7 and info["gone"] == 0
    assert info["keys"] == sorted(ks)
    rows = list(_strkeys.iter_rows(base))
    keys_in_order = [k for k, _ in rows]
    assert len(keys_in_order) == 6
    assert keys_in_order == sorted(          # 游标序 = 行键序 = sha256 序
        keys_in_order,
        key=lambda k: hashlib.sha256(k.encode("utf-8")).digest())
    by_key = {}
    for k, e in rows:
        by_key.setdefault(k, []).append(e)
    assert set(by_key) == set(ks)
    assert by_key[ks[0]] == [e1]             # 只留 round 最晚那轮的行
    assert all(by_key[k] == [e0] for k in ks[1:])
    assert _lmdb.read_ptr(base) == 1         # 停在最后一天(0 基序号)


def test_hashret_delta_v1_selfcheck(tmp_path, capsys):
    """单元 A 主门(#2363,判据 A1–A3 的 v1 版,小 raw 集真子进程):
    30 键 × 3 天,第 2 天改 1 键,收盘时消失集全收(--drop-from 2 --drop 1.0,
    第 3 天起不喂),fraction=1.0 单种子
    真子进程跑 role → 退 0、raw_cmp=same、arms=v1 / diff=null(v1-only
    无对臂,单元 B 起填数)、dump 行数 == 摘要 keys == 30、checks.no_hit=0、
    iter_bad_rows=0;消失键摘日后不喂(raw 总行数 = 30 + 1)。"""
    ks = [_delta_key(i) for i in range(30)]
    raw = _delta_raw_dir(tmp_path, [
        [(k, {"verdict": "malicious"}) for k in ks],   # 第 1 天:30 键
        [(ks[0], {"verdict": "malicious",
                  "last_seen": "2026-01-02T00:00:00Z"})],  # 第 2 天:1 键改
        [],                                            # 第 3 天:空(全消失)
    ])
    out = tmp_path / "work"
    rc = bench_equiv.main([
        "hashret-delta", "--raw", str(raw), "--out", str(out),
        "--fraction", "1.0", "--seeds", "7", "--arms", "v1",
        "--drop-from", "2", "--drop", "1.0"])
    assert rc == 0
    seed_dir = out / "seed-7"
    cmpj = json.loads((seed_dir / "delta-cmp-7.json").read_text())
    assert cmpj["kind"] == "hashret-delta-cmp" and cmpj["arms"] == "v1"
    assert cmpj["diff"] is None             # v1-only 无对臂(r1 P2-2)
    assert cmpj["raw_cmp"] == "same" and cmpj["raw_lines_in"] == 31
    assert cmpj["checks"] == {"ev": 0, "stats": 0, "ret": 0, "no_hit": 0}
    dump_lines = (seed_dir / "dumps" / "delta-v1-7.ndjson") \
        .read_text().splitlines()
    assert len(dump_lines) == 31             # 30 键行 + 摘要
    summ = json.loads(dump_lines[-1])
    assert summ["kind"] == "hashret-delta-summary"
    assert summ["keys"] == 30 and summ["gone"] == 30
    assert summ["iter_bad_rows"] == 0
    rows = [json.loads(l) for l in dump_lines[:30]]
    assert [r["k"] for r in rows] == sorted(ks)
    assert all(r["hits"] and r["hits"][0]["source"] == "codelake_hashes"
               for r in rows)
    assert all(r["hits"][0]["ret"]["rounds_listed"] == 2 for r in rows)
    assert "hashret-delta seed=7" in capsys.readouterr().out


def test_hashret_delta_same_day_rounds(tmp_path):
    """r1 P2-1(= OCR-2372-1):同日同键两轮,旧轮组被新轮替换,替换掉的
    行不计——raw_lines_in 改按状态算后与实际喂进纪元的行恒等,不随输入
    形状分叉(旧实现边读边加会把这例数成 2,对账假红)。"""
    import gzip
    from ipdb._hashretention._raw import raw_line
    k = _delta_key(0)
    raw = tmp_path / "raw"
    raw.mkdir()
    blob = (raw_line(k, {"verdict": "malicious"}, "2026-01-01T10:00:00Z")
            + raw_line(k, {"verdict": "malicious",
                           "last_seen": "2026-01-01T18:00:00Z"},
                       "2026-01-01T12:00:00Z"))
    (raw / "2026-01-01.jsonl.gz").write_bytes(gzip.compress(blob))
    info = bench_equiv._delta_build_epochs(
        raw, tmp_path / "keys" / "codelake_hashes.txt.strkeys.lmdb",
        fraction=1.0, seed=1, drop_from=5, drop=0.0)
    assert info["raw_lines_in"] == 1
    assert info["keys"] == [k] and info["gone"] == 0


def test_hashret_delta_arms_guard(tmp_path):
    """单元 A 只许 v1 臂:--arms both 当场退 2(v2 / both 要 S3–S6,
    单元 B 加)。"""
    with pytest.raises(SystemExit) as ei:
        bench_equiv.main(["hashret-delta", "--raw", str(tmp_path),
                          "--out", str(tmp_path / "o"), "--arms", "both"])
    assert ei.value.code == 2
