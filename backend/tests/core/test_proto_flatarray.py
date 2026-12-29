"""扁平有序数组原型脚本的测试(#2195 N1)。

scripts/proto_flatarray.py 是只读测量脚本(照 test_scan_units.py 的
spec_from_file_location 写法按路径加载);这里钉:一键多行、漏行 / 错序 / 载荷错配(verify 负例)、稀疏索引窗口
边界、v6 边界(起点 / 终点 / 终点 +1 / 空隙)。
"""

import importlib.util
import ipaddress
import json
import logging
import struct
from pathlib import Path

import orjson
import pytest
import lmdb

_SCRIPT = Path(__file__).resolve().parents[3] / "scripts" / "proto_flatarray.py"
_spec = importlib.util.spec_from_file_location("proto_flatarray", _SCRIPT)
proto = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(proto)


def _rebuild(records, base, **kw):
    from ipdb._sources._lmdb import rebuild_lmdb
    envs = []
    rebuild_lmdb(records, base, lambda e, d: envs.append(e), **kw)
    envs[0].close()


def _build(base_name, family, data, out):
    rc = proto.main(["build", "--data", str(data), "--base", base_name,
                     "--family", family, "--out", str(out)])
    return rc


def _verify(base_name, family, data, out):
    rc = proto.main(["verify", "--data", str(data), "--base", base_name,
                     "--family", family, "--out", str(out)])
    return rc


def _records_disjoint():
    return [
        ("10.0.0.0/8", {"country_code": "US", "_net": "10.0.0.0/8"}),
        ("20.0.0.0/8", {"country_code": "AU", "_net": "20.0.0.0/8"}),
        ("30.128.0.0/9", {"country_code": "DE", "_net": "30.128.0.0/9"}),
        ("40.0.0.0/8", {"country_code": "JP", "_net": "40.0.0.0/8"}),
    ]


def _random_member_checks(tmp_path, base_name):
    """200 个随机成员地址:扁平两种读法的 (end, evidence) 等于
    _lmdb.lookup。"""
    from ipdb._sources import _lmdb
    base = tmp_path / base_name
    epoch = _lmdb.read_ptr(base)
    env = _lmdb.open_env_read(_lmdb.env_dir(base, epoch))
    reader = proto.FlatReader(tmp_path / "out" / f"{base_name}.v4", "v4")
    import random
    rng = random.Random(2196)
    for _ in range(200):
        start, end, _pid = reader.record(rng.randrange(reader.n))
        addr = rng.randint(start, end)
        lm_ev = _lmdb.lookup(env, addr, disjoint=True, ip_version=4)
        for sparse in (False, True):
            got = reader.lookup(addr, sparse=sparse)
            assert got is not None
            end_f, ev_f = got
            assert end_f >= addr
            assert ev_f == lm_ev
    reader.close()
    env.close()


def test_build_verify_disjoint_interned(tmp_path):
    base_name = "s.csv.lmdb"
    _rebuild(_records_disjoint(), tmp_path / base_name)  # intern_payloads 缺省 True
    out = tmp_path / "out"
    assert _build(base_name, "v4", tmp_path, out) == 0
    assert _verify(base_name, "v4", tmp_path, out) == 0
    _random_member_checks(tmp_path, base_name)


def test_build_verify_inline(tmp_path):
    base_name = "inline.csv.lmdb"
    _rebuild(_records_disjoint(), tmp_path / base_name, intern_payloads=False)
    out = tmp_path / "out"
    assert _build(base_name, "v4", tmp_path, out) == 0
    assert _verify(base_name, "v4", tmp_path, out) == 0
    _random_member_checks(tmp_path, base_name)


def test_keystore_format1_roundtrip(tmp_path):
    from ipdb import _strkeys
    from ipdb._sources import _lmdb
    base_name = "k.jsonl.strkeys.lmdb"
    base = tmp_path / base_name
    d = tmp_path / f"{base_name}.1"
    d.mkdir()
    env = lmdb.open(str(d), subdir=True, map_size=1 << 22, max_dbs=3)
    canonicals = ["example.com", "a.example.org", "b.example.net",
                  "deep.sub.example.io", "zzz.example.dev"]
    with env.begin(write=True) as txn:
        for i, k in enumerate(canonicals):
            kb = _strkeys._digest(k) + b"\x00" + struct.pack(">I", i)
            txn.put(kb, orjson.dumps({"e": {"score": i, "k": k}, "k": k}))
    env.close()
    (tmp_path / f"{base_name}.ptr").write_text("1\n")
    out = tmp_path / "out"
    assert _build(base_name, "keys", tmp_path, out) == 0
    assert _verify(base_name, "keys", tmp_path, out) == 0
    env_dir = _lmdb.env_dir(base, _lmdb.read_ptr(base))
    reader = proto.FlatReader(out / f"{base_name}.keys", "keys")
    for k in canonicals:
        expect = _strkeys.read_rows(base, k)
        for sparse in (False, True):
            got = proto._decode_key_rows(
                env_dir, k, reader.lookup_key(k, sparse=sparse))
            assert got == expect
    reader.close()


def test_nested_refused(tmp_path, caplog):
    from ipdb._sources import _lmdb
    base_name = "nested.csv.lmdb"
    base = tmp_path / base_name
    _rebuild(_records_disjoint(), base)
    epoch = _lmdb.read_ptr(base)
    _lmdb.disjoint_path(base).write_text(f"{epoch} 0\n")
    caplog.set_level(logging.WARNING, logger="proto_flatarray")
    rc = proto.main(["build", "--data", str(tmp_path), "--base", base_name,
                     "--family", "v4", "--out", str(tmp_path / "out")])
    assert rc == 3
    assert any("嵌套库本原型不做" in r.message for r in caplog.records)


def test_sparse_equals_bisect_on_boundaries(tmp_path):
    for n in (255, 256, 257, 512):
        base_name = f"n{n}.csv.lmdb"
        # /24 带间隙(起点隔 64K):start-1 与 end+1 都落进空隙,才能
        # 核「不覆盖 = None」;相邻 /8 会让 start-1 命中前一条(end)。
        records = [
            (f"{ipaddress.ip_address((2 * i) << 16)}/24", {"i": i})
            for i in range(n)
        ]
        _rebuild(records, tmp_path / base_name)
        out = tmp_path / "out"
        assert _build(base_name, "v4", tmp_path, out) == 0
        reader = proto.FlatReader(out / f"{base_name}.v4", "v4")
        assert reader.n == n
        for i in range(n):
            start, end, _pid = reader.record(i)
            lo = reader.lookup(start, sparse=False)
            sp = reader.lookup(start, sparse=True)
            assert lo == sp, (n, i)
            assert lo is not None and lo[0] == end
            assert reader.lookup(end + 1, sparse=False) is None
            assert reader.lookup(end + 1, sparse=True) is None
            assert reader.lookup(end, sparse=False) == \
                reader.lookup(end, sparse=True)
        reader.close()


def test_keystore_format1_multiline(tmp_path):
    """同一规范键 ≥2 行(格式 1):lookup_key 两种读法都要返回全部行,
    且与 read_rows 行序一致(R1-1:落点曾是最后一行,只回一行)。"""
    from ipdb import _strkeys
    from ipdb._sources import _lmdb
    base_name = "multi.jsonl.strkeys.lmdb"
    base = tmp_path / base_name
    d = tmp_path / f"{base_name}.1"
    d.mkdir()
    env = lmdb.open(str(d), subdir=True, map_size=1 << 22, max_dbs=3)
    rows = [("example.com", 1), ("example.com", 2),   # 同键两行
            ("a.example.org", 3), ("zzz.example.dev", 4)]
    with env.begin(write=True) as txn:
        for k, i in rows:
            kb = _strkeys._digest(k) + b"\x00" + struct.pack(">I", i)
            txn.put(kb, orjson.dumps({"e": {"score": i, "k": k}, "k": k}))
    env.close()
    (tmp_path / f"{base_name}.ptr").write_text("1\n")
    out = tmp_path / "out"
    assert _build(base_name, "keys", tmp_path, out) == 0
    assert _verify(base_name, "keys", tmp_path, out) == 0
    env_dir = _lmdb.env_dir(base, _lmdb.read_ptr(base))
    reader = proto.FlatReader(out / f"{base_name}.keys", "keys")
    for k in {k for k, _ in rows}:
        expect = _strkeys.read_rows(base, k)
        for sparse in (False, True):
            raw = reader.lookup_key(k, sparse=sparse)
            assert len(raw) == len(expect), (k, sparse, len(raw))
            assert proto._decode_key_rows(
                env_dir, k, raw) == expect, (k, sparse)
    reader.close()


def test_report_renders_cold_files_from_json(tmp_path):
    """report 的冷查表「逐出/计数的文件」一格只从 bench.json 的 cold_files
    键取(F2:增量分支要有产物作证;合成 JSON 用独特字符串自证来路)。"""
    out = tmp_path / "report-out"
    out.mkdir()
    marker = "合成清单-records.bin+合成清单-sparse.idx"
    (out / "synth.base.v4.bench.json").write_text(json.dumps({
        "base": "synth.base", "family": "v4",
        "cold_rounds": 1,
        "cold": {m: {"cold_p50_ms": 1.0, "cold_majflt_per_lookup": 1.0,
                     "invalid_rounds": 0, "invalid_reason_head": []}
                 for m in proto._MODES},
        "hot_p50_us": {m: 1.0 for m in proto._MODES},
        "cold_files": {m: marker for m in proto._MODES},
    }, ensure_ascii=False))
    assert proto.main(["report", "--out", str(out)]) == 0
    table = (out / "table.md").read_text()
    assert marker in table


def _corrupt_flat(out_d, kind):
    """build 产物各破坏一次:返回恢复无用(测试用一次性目录)。"""
    import json as _json
    if kind == "truncate_last_row":
        rec = out_d / "records.bin"
        meta_path = out_d / "meta.json"
        meta = _json.loads(meta_path.read_text())
        recw = 12 if meta["family"] != "v6" else 36
        data = rec.read_bytes()
        rec.write_bytes(data[:-recw])
        meta["rows"] -= 1
        meta_path.write_text(_json.dumps(meta, ensure_ascii=False))
    elif kind == "swap_two_records":
        rec = out_d / "records.bin"
        data = bytearray(rec.read_bytes())
        recw = 12   # 本参数化恒 v4
        first, second = data[:recw], data[recw:2 * recw]
        data[:recw], data[recw:2 * recw] = second, first
        rec.write_bytes(bytes(data))
    elif kind == "flip_payload_byte":
        # 定长替换合法 JSON 内的字节(避免翻成非法 UTF-8 让 orjson 抛异常)
        pay = out_d / "payloads.bin"
        data = bytearray(pay.read_bytes())
        i = data.find(b'"US"')
        assert i > 0
        data[i + 1:i + 3] = b"FR"
        pay.write_bytes(bytes(data))
    else:
        raise AssertionError(kind)


@pytest.mark.parametrize("kind", ["truncate_last_row", "swap_two_records",
                                  "flip_payload_byte"])
def test_verify_detects_corruption(tmp_path, kind, capsys):
    """verify 负例:build 成功后各破坏一次,断言退 2 且打出 DIFF
    (R1-2:此前五条测试全在正确数据上跑,恒退 0 变异全绿)。"""
    base_name = f"c_{kind}.csv.lmdb"
    _rebuild(_records_disjoint(), tmp_path / base_name)
    out = tmp_path / "out"
    assert _build(base_name, "v4", tmp_path, out) == 0
    _corrupt_flat(out / f"{base_name}.v4", kind)
    assert _verify(base_name, "v4", tmp_path, out) == 2
    assert "DIFF" in capsys.readouterr().out


def test_v6_boundaries(tmp_path):
    """v6 边界:起点命中、终点命中、终点 +1 不覆盖、空隙地址 None
    (R2-6:此前 v6 只有真实数据 verify 盖着)。"""
    base_name = "v6b.csv.lmdb"
    records = [
        ("2001:db8::/48", {"i": 0}),
        ("2001:db9::/48", {"i": 1}),
        ("3fff:db8::/32", {"i": 2}),   # 与上一条之间留空隙
    ]
    _rebuild(records, tmp_path / base_name, ip_version=6)
    out = tmp_path / "out"
    assert _build(base_name, "v6", tmp_path, out) == 0
    reader = proto.FlatReader(out / f"{base_name}.v6", "v6")
    for i in range(reader.n):
        start, end, _pid = reader.record(i)
        for sparse in (False, True):
            assert reader.lookup(start, sparse=sparse) is not None
            assert reader.lookup(start, sparse=sparse)[0] == end
            assert reader.lookup(end, sparse=sparse) is not None
            assert reader.lookup(end, sparse=sparse)[0] == end
            assert reader.lookup(end + 1, sparse=sparse) is None
    gap = int(ipaddress.IPv6Address("2001:dba::"))  # db9:0::/48 终点与
    # 3fff:db8::/32 起点之间的空隙(两个 /48 都占 16bit 中段 = 0000,
    # db8::/48 的终点 +1 = 2001:db8:0001:: 仍在空隙里,不落下一条起点)。
    for sparse in (False, True):
        assert reader.lookup(gap, sparse=sparse) is None
    reader.close()
