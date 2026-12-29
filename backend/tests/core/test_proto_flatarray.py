"""扁平有序数组原型脚本的测试(#2195 N1)。

scripts/proto_flatarray.py 是只读测量脚本(照 test_scan_units.py 的
spec_from_file_location 写法按路径加载);这里钉五种错各一种:
漏行 / 错序 / 载荷错配(verify 全量)、摘要碰撞核、稀疏索引窗口边界。
"""

import importlib.util
import ipaddress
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


def _random_member_checks(tmp_path, base_name, n_records):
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
    _random_member_checks(tmp_path, base_name, 4)


def test_build_verify_inline(tmp_path):
    base_name = "inline.csv.lmdb"
    _rebuild(_records_disjoint(), tmp_path / base_name, intern_payloads=False)
    out = tmp_path / "out"
    assert _build(base_name, "v4", tmp_path, out) == 0
    assert _verify(base_name, "v4", tmp_path, out) == 0
    _random_member_checks(tmp_path, base_name, 4)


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
