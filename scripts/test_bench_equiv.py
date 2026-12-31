"""bench_equiv 的行为钉子(#2196):规范化确定性、字段路径差异、样本
生成种子确定、(type,key) 排序、compare 退码。

跑法:cwd=scripts(或 backend 跑 pytest ../scripts)。
"""
import importlib.util
import json
import random
import sys
from pathlib import Path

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
