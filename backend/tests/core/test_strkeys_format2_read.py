"""K1 读侧(T1866-b,ADR 0031):格式 2 行值(0x01 + 模板号 >I + 规范键
UTF-8,证据在 templates 子库)的五处读全部经 decode_row,解出的
(规范键, 证据) 和同一行格式 1 逐字节相同;模板缺号 → read_rows 抛
TemplateMissingError(ValueError 子类);伪造行(值里的规范键 ≠ 查询键)
被 read_rows 跳过;反查索引从格式 2 暂存库建出的结果和格式 1 孪生库相同。

两个库都手工拼(不走写侧):写侧用不用格式 2 由规则自动判,本文件钉的
是「读得出」,不能依赖写侧的判定结果。
"""
import struct
from pathlib import Path

import lmdb
import orjson
import pytest

from ipdb import _strkeys
from ipdb._sources import _lmdb as _db
from tests.core.revindex_probe import dump_main, open_readonly

# 同一批行喂两个库:同规范键两条证据、非 ASCII 规范键、嵌套 dict/list、
# 大整数(> 2^53,ort json/json 往返钉精度)、first_seen。
_ROWS = [
    ("dup.example", {"classification_type": "bot", "verdict": "malicious",
                     "malware_name": "TestBot", "src": "x"}),
    ("dup.example", {"classification_type": "bot", "verdict": "malicious",
                     "malware_name": "TestBot", "src": "y"}),
    ("ünïcode.example", {"a": [1, 2, {"b": 2 ** 60}],
                         "first_seen": "2026-01-02T03:04:05"}),
    ("third.example", {"nested": {"z": 1, "a": 2},
                       "malware_name": "OtherBot"}),
]


def _make_store(base: Path, fmt: int) -> None:
    """手工建一个键库纪元:fmt=1 逐行 JSON 行值;fmt=2 模板号行值 +
    templates 子库。库键布局相同(sha256 + NUL + 序号),提交 ptr/.count。"""
    epoch_dir = base.parent / f"{base.name}.1"
    env = lmdb.open(str(epoch_dir), map_size=1 << 22, subdir=True, max_dbs=2)
    entries = []          # (库键, 行值)
    if fmt == 1:
        seqs: dict = {}
        for canonical, ev in _ROWS:
            seq = seqs.get(canonical, 0)
            seqs[canonical] = seq + 1
            entries.append((_strkeys._db_key(canonical, seq),
                            _strkeys._db_value(canonical, ev)))
    else:
        tpl_ids: dict[bytes, int] = {}
        tpl_rows: list[tuple[bytes, bytes]] = []
        seqs = {}
        for canonical, ev in _ROWS:
            seg = _strkeys._e_segment(ev)
            tid = tpl_ids.get(seg)
            if tid is None:
                tid = len(tpl_ids)
                tpl_ids[seg] = tid
                tpl_rows.append((struct.pack(">I", tid), seg))
            seq = seqs.get(canonical, 0)
            seqs[canonical] = seq + 1
            value = (b"\x01" + struct.pack(">I", tid)
                     + canonical.encode("utf-8"))
            entries.append((_strkeys._db_key(canonical, seq), value))
    entries.sort(key=lambda e: e[0])
    # 先写主库行、后建 templates 子库(与写侧同序:开子库会在主库多一条
    # 登记键,append=True 要求严格递增,主库行必须先写完)
    with env.begin(write=True) as txn:
        for k, v in entries:
            assert txn.put(k, v, append=True)
    if fmt == 2:
        tpl_rows = []
        tpl_ids: dict[bytes, int] = {}
        for canonical, ev in _ROWS:
            seg = _strkeys._e_segment(ev)
            tid = tpl_ids.get(seg)
            if tid is None:
                tid = len(tpl_ids)
                tpl_ids[seg] = tid
                tpl_rows.append((struct.pack(">I", tid), seg))
        tpl_db = env.open_db(_strkeys.TEMPLATES_DB_NAME, create=True)
        with env.begin(write=True, db=tpl_db) as txn:
            ok = txn.cursor().putmulti(tpl_rows)
            assert ok == (len(tpl_rows), len(tpl_rows))
    env.sync(True)
    env.close()
    (base.parent / f"{base.name}.ptr").write_text("1\n")
    (base.parent / f"{base.name}.count").write_text(f"{len(_ROWS)}\n")


@pytest.fixture()
def pair(tmp_path):
    """格式 1 与格式 2 孪生库,base 路径元组。"""
    b1 = tmp_path / "a.csv.strkeys.lmdb"
    b2 = tmp_path / "b.csv.strkeys.lmdb"
    _make_store(b1, 1)
    _make_store(b2, 2)
    return b1, b2


def test_format2_row_reads_same_as_format1(pair, tmp_path):
    """T1:五处读逐个断言格式 2 与格式 1 结果相等(orjson.dumps 后字节
    相等;iter_rows / _iter_staged 的证据键序也一并比)。"""
    b1, b2 = pair
    # ① read_rows:逐键点查
    for canonical, _ev in _ROWS:
        r1 = _strkeys.read_rows(b1, canonical)
        r2 = _strkeys.read_rows(b2, canonical)
        assert orjson.dumps(r1) == orjson.dumps(r2), canonical
    assert _strkeys.read_rows(b2, "absent.example") == []
    # ② scan_canonical_keys:全扫规范键集合
    assert _strkeys.scan_canonical_keys(b1) == _strkeys.scan_canonical_keys(b2)
    # ③ iter_rows:流式 (规范键, 证据) 全列
    it1 = list(_strkeys.iter_rows(b1))
    it2 = list(_strkeys.iter_rows(b2))
    assert orjson.dumps(it1) == orjson.dumps(it2)
    # ④ _iter_staged:直接对纪元 env 扫(⑤ scan_keyset 在 keyed_evidence 侧测)
    for b in (b1, b2):
        env = _db.open_env_read(_db.env_dir(b, _db.read_ptr(b)))
        try:
            with env.begin() as txn:
                staged = list(_strkeys._iter_staged(env))
        finally:
            env = None
        if b is b1:
            staged1 = staged
        else:
            assert orjson.dumps(staged) == orjson.dumps(staged1)
    # ⑤ keyed_evidence.scan_keyset
    from ipdb._eval import keyed_evidence
    s1 = keyed_evidence.scan_keyset(b1, _db.read_ptr(b1))
    s2 = keyed_evidence.scan_keyset(b2, _db.read_ptr(b2))
    assert s1 is not None and s2 is not None
    agg1, rows1, bad1 = s1
    agg2, rows2, bad2 = s2
    assert orjson.dumps(agg1) == orjson.dumps(agg2)
    assert rows1 == rows2 == len(_ROWS)
    assert bad1 == bad2 == 0


def test_missing_template_raises(pair, tmp_path):
    """T2:格式 2 行的模板号在 templates 子库里没有 → read_rows 抛
    TemplateMissingError(必炸不降级;批量扫描口按坏行跳过)。"""
    b1, b2 = pair
    epoch_dir = _db.env_dir(b2, _db.read_ptr(b2))
    # 把 templates 子库整张删掉:登记记录与条目一起消失,行值全变缺号
    env = lmdb.open(str(epoch_dir), map_size=1 << 22, subdir=True, max_dbs=2)
    try:
        tpl_db = env.open_db(_strkeys.TEMPLATES_DB_NAME, create=False)
        with env.begin(write=True) as txn:
            txn.drop(tpl_db, delete=True)
    finally:
        env.close()
    _strkeys._TEMPLATES_DB_CACHE.pop(str(epoch_dir), None)
    with pytest.raises(_strkeys.TemplateMissingError):
        _strkeys.read_rows(b2, "dup.example")


def test_forged_format2_row_skipped(tmp_path):
    """T3:格式 2 行值里的规范键改成别的 → read_rows(原规范键)返回空
    (防摘要碰撞核对在调用方,宁少算)。"""
    base = tmp_path / "forged.csv.strkeys.lmdb"
    _make_store(base, 2)
    epoch_dir = _db.env_dir(base, _db.read_ptr(base))
    env = lmdb.open(str(epoch_dir), map_size=1 << 22, subdir=True, max_dbs=2)
    try:
        with env.begin(write=True) as txn:
            k = _strkeys._db_key("third.example", 0)
            row = txn.get(k)
            forged = row[:5] + b"evil.example"
            assert txn.put(k, forged)
    finally:
        env.close()
    assert _strkeys.read_rows(base, "third.example") == []


def test_reverse_index_builds_from_format2_rows(pair):
    """T4:格式 2 暂存库建出的反查索引和格式 1 孪生库相同(revindex 子库
    逐字节;_iter_staged 经 decode_row 认两种格式)。"""
    b1, b2 = pair
    outs = []
    for b in (b1, b2):
        env = lmdb.open(str(_db.env_dir(b, _db.read_ptr(b))),
                        map_size=1 << 22, subdir=True, max_dbs=2)
        try:
            stats = _strkeys._build_reverse_index(
                env, _strkeys._iter_staged(env), "fmt-test")
            assert stats is not None and stats.items > 0
            dump = dump_main(env)
            with env.begin() as txn:
                db = env.open_db(b"revindex", create=False)
                idx = {k: v for k, v in txn.cursor(db=db)}
        finally:
            env.close()
        outs.append(idx)
    assert outs[0] == outs[1]


def test_format1_epoch_still_reads(tmp_path):
    """老纪元(格式 1、无 templates 子库)在新代码下读、建索引照旧。"""
    base = tmp_path / "old.csv.strkeys.lmdb"
    _make_store(base, 1)
    assert _strkeys.read_rows(base, "dup.example") == [
        _ROWS[0][1], _ROWS[1][1]]
    assert _strkeys.scan_canonical_keys(base) == {
        c for c, _e in _ROWS}
