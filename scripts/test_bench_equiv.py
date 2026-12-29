"""bench_equiv 的行为钉子(#2196):规范化确定性、字段路径差异、样本
生成种子确定、(type,key) 排序、compare 退码。

跑法:cwd=scripts(或 backend 跑 pytest ../scripts)。
"""
import importlib.util
import json
import random
import sys
from pathlib import Path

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


def _write_dump(path, records, seed=2196):
    recs = bench_equiv._sorted_records(records)
    lines = [bench_equiv._canonical(r) for r in recs]
    summary = {"schema": bench_equiv.SCHEMA, "kind": "equiv-dump-summary",
               "n": len(recs), "sha256": bench_equiv._sha256_of_lines(lines),
               "per_type": {}, "seed": seed, "git_head": "deadbee"}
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
        # 复原,下一字段不被上一字段的残留绊倒(compare 按固定顺序取
        # 第一个不同项,上轮改过的字段必须归零)
        sa[field] = sb[field] = None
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
