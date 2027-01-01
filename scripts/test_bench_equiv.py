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
    table = tmp_path / "table"
    table.mkdir(exist_ok=True)
    (table / "meta.json").write_text(json.dumps(
        {"retention": {"covered": covered}}))
    return table


def _run_equiv(tmp_path, monkeypatch, fake, rows, arm="old-vs-new",
               only_layer=None, table=None, ledger=True, tamper=False):
    def loader(data):
        # 两臂各加载一次:每次给一个新假体,在环境变量还挂着时打臂标
        fake2 = _ArmRegistry(fake.mode)
        fake2.is_new = _os.environ.get(bench_equiv._KEYTABLE_ENV) is not None
        return fake2
    monkeypatch.setattr(bench_equiv, "_load_registry", loader)
    p, summ = _write_samples(tmp_path, rows)
    if tamper:
        summ.write_text(json.dumps({"sha256": "0" * 64}))
    if table is None:
        table = _equiv_table(tmp_path)
    ledger_out = tmp_path / "ledger.jsonl" if ledger else None
    rc = bench_equiv.cmd_hashret_equiv(tmp_path, p, summ, table, arm=arm,
                                       only_layer=only_layer,
                                       ledger_out=ledger_out)
    return rc, ledger_out


def _hash_rows(keys):
    return [{"layer": (i % 3) + 1, "key": k, "digest": _u64_of(k)}
            for i, k in enumerate(keys)]


def test_hashret_equiv_identical_exit_0(tmp_path, monkeypatch):
    keys = [_canon_of(i) for i in range(1, 4)]
    rc, _ = _run_equiv(tmp_path, monkeypatch, _ArmRegistry("identical"),
                       _hash_rows(keys))
    assert rc == 0
    assert _os.environ.get(bench_equiv._KEYTABLE_ENV) is None  # 收尾要清


def test_hashret_equiv_missing_retention_exit_1(tmp_path, monkeypatch):
    keys = [_canon_of(i) for i in range(1, 4)]
    rc, ledger = _run_equiv(tmp_path, monkeypatch, _ArmRegistry("missing"),
                            _hash_rows(keys))
    assert rc == 1
    # 台账逐键落盘:证据不灭失,差异条数可只凭台账复核
    led = [json.loads(l) for l in ledger.read_text().splitlines()]
    assert len(led) == 3 and all(r["sha_old"] != r["sha_new"] for r in led)


def test_hashret_equiv_samples_sha_mismatch_exit_2(tmp_path, monkeypatch):
    keys = [_canon_of(i) for i in range(1, 4)]
    rc, _ = _run_equiv(tmp_path, monkeypatch, _ArmRegistry("identical"),
                       _hash_rows(keys), tamper=True)
    assert rc == 2


def test_hashret_equiv_covered_false_exit_2(tmp_path, monkeypatch):
    keys = [_canon_of(i) for i in range(1, 4)]
    rc, _ = _run_equiv(tmp_path, monkeypatch, _ArmRegistry("identical"),
                       _hash_rows(keys), table=_equiv_table(tmp_path,
                                                            covered=False))
    assert rc == 2


def test_hashret_equiv_empty_after_filter_exit_2(tmp_path, monkeypatch):
    rows = _hash_rows([_canon_of(1)])
    rows[0]["layer"] = 2
    rc, _ = _run_equiv(tmp_path, monkeypatch, _ArmRegistry("identical"),
                       rows, only_layer=3)
    assert rc == 2


def test_hashret_equiv_old_vs_old_exit_0(tmp_path, monkeypatch):
    """自检臂:两臂都关。假注册表若真被翻开关就会差(old-vs-old 下
    新臂环境变量也不设),diff=0 同时证明量具没把开关漏翻。"""
    keys = [_canon_of(i) for i in range(1, 4)]
    rc, _ = _run_equiv(tmp_path, monkeypatch, _ArmRegistry("missing"),
                       _hash_rows(keys), arm="old-vs-old")
    assert rc == 0


def test_hashret_equiv_same_registry_object_exit_2(tmp_path, monkeypatch):
    """两臂同一注册表对象 = 同进程分不了两臂,退 2 不落 ledger
    (review-2281-r1 P1-1:真代码上 _load_registry 返回 _registry 模块
    单例,测试替身每次 new 假体把这条盖住了;loader 返回同一对象钉住)。"""
    fake = _ArmRegistry("missing")

    def loader(data):
        fake.is_new = _os.environ.get(bench_equiv._KEYTABLE_ENV) is not None
        return fake
    monkeypatch.setattr(bench_equiv, "_load_registry", loader)
    keys = [_canon_of(i) for i in range(1, 4)]
    p, summ = _write_samples(tmp_path, _hash_rows(keys))
    ledger_out = tmp_path / "ledger.jsonl"
    rc = bench_equiv.cmd_hashret_equiv(tmp_path, p, summ,
                                       _equiv_table(tmp_path),
                                       ledger_out=ledger_out)
    assert rc == 2
    assert not ledger_out.exists()
    assert _os.environ.get(bench_equiv._KEYTABLE_ENV) is None  # 收尾要清


def test_hashret_equiv_over5y_flake_single_column(tmp_path, monkeypatch):
    """首查不同、重跑一致 = over_5y 时钟毛刺:单列不计 diff,但毛刺
    条数非 0 同样退 1(R4 甲:宁多报红,主会话 2027-01-01 裁,修
    review-2281-r1 P2-1);一直不同 = 真差异,也退 1。"""
    keys = [_canon_of(i) for i in range(1, 4)]
    rc, _ = _run_equiv(tmp_path, monkeypatch, _ArmRegistry("flaky"),
                       _hash_rows(keys))
    assert rc == 1
    rc1, _ = _run_equiv(tmp_path, monkeypatch, _ArmRegistry("persistent"),
                        _hash_rows(keys))
    # 一直不同 = 真差异,退 1
    assert rc1 == 1


def test_hashret_equiv_open_counter_matches(tmp_path, monkeypatch, capsys):
    """开库计数仪表:假注册表只在开关开时调 _hashretention.lookup_all,
    monkeypatch 包一层计数,次数必须与尾行 opens_new 一致、opens_old=0。"""
    from ipdb import _hashretention as hr
    calls = {"n": 0}
    orig = hr.lookup_all

    def counting(root, key, *a, **k):
        calls["n"] += 1
        return orig(root, key, *a, **k)

    monkeypatch.setattr(hr, "lookup_all", counting)

    class _OpenArm(_ArmRegistry):
        def lookup_key_with_input(self, key, asof=None,
                                  enforce_key_types=False):
            if getattr(self, "is_new", False):
                hr.lookup_all("root", key)
            return super().lookup_key_with_input(key, asof=asof,
                                                 enforce_key_types=enforce_key_types)

    keys = [_canon_of(i) for i in range(1, 6)]
    rc, _ = _run_equiv(tmp_path, monkeypatch, _OpenArm("identical"),
                       _hash_rows(keys))
    out = capsys.readouterr().out
    assert rc == 0
    assert f"opens_new={calls['n']}" in out
    assert "opens_old=0" in out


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
