"""K1 读侧(T1866-b,ADR 0031):格式 2 行值(0x01 + 模板号 >I + 规范键
UTF-8,证据在 templates 子库)的四处读经 decode_row,全扫口经
decode_row_key(#1889),解出的
(规范键, 证据) 和同一行格式 1 逐字节相同;模板缺号 → read_rows 抛
TemplateMissingError(ValueError 子类);伪造行(值里的规范键 ≠ 查询键)
被 read_rows 跳过;反查索引从格式 2 暂存库建出的结果和格式 1 孪生库相同。

两个库都手工拼(不走写侧):写侧用不用格式 2 由规则自动判,本文件钉的
是「读得出」,不能依赖写侧的判定结果。
"""
import hashlib
import logging
import re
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
        # 模板表已在上面逐行循环时攒好(tpl_ids / tpl_rows),这里直接写
        # (#1883 评审 P2-7:原稿第一遍算完即弃、写前又重建一遍)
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
    # 模板句柄不再有缓存(#1883 评审 P2-3),删子库即刻对下次 read_rows 生效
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


# ---- #1889:只解规范键的兄弟纯函数 decode_row_key ----

def test_decode_row_key_agrees_with_decode_row_on_every_row(pair):
    """#1889 T1:全库每一行,decode_row_key 的键与 decode_row 的键逐行相等。"""
    b1, b2 = pair
    for b in (b1, b2):
        env = _db.open_env_read(_db.env_dir(b, _db.read_ptr(b)))
        try:
            with env.begin() as txn:
                tpl_db = _strkeys._templates_db(env, txn)
                for k, v in txn.cursor():
                    if len(k) != 37 or k[32:33] != b"\x00":
                        continue
                    assert _strkeys.decode_row_key(v) == \
                        _strkeys.decode_row(env, txn, k, v, tpl_db)[0], k
        finally:
            env = None


@pytest.mark.parametrize("value,expected", [
    (b'{"e":{"a":1},"k":"x.example"}', "x.example"),
    ('{"e":{},"k":"ünïcode.example"}'.encode(), "ünïcode.example"),
    (b"\x01" + struct.pack(">I", 7) + "ünïcode.example".encode(),
     "ünïcode.example"),
    (b"\x01" + struct.pack(">I", 0), ""),  # 正好 5 字节:空规范键,与 decode_row 同答案
    (b"\x01\x00\x00", ("truncated format-2 strkeys row",)),
    # 非 UTF-8 → UnicodeDecodeError(ValueError 子类);expected 写 ("",) 哨兵 =
    # match 串为空,经 re.escape("") or None 变 match=None,只断言抛 ValueError、不断文案。
    (b"\x01" + struct.pack(">I", 0) + b"\xff\xfe", ("",)),
    (b'[1,2]', ("unknown strkeys row format",)),  # 首字节不是 { / 0x01,先进格式判定
    (b'{"e":{}}', ("strkeys row JSON missing 'k'",)),
    (b'{"e":{},"k":null}', ("strkeys row JSON missing 'k'",)),
    (b"\x02junk", ("unknown strkeys row format",)),
])
def test_decode_row_key_byte_cases(value, expected):
    """#1889 T2:纯字节用例表(不开库)。expected 是元组时断言抛
    ValueError 且文案匹配(match 串可截前缀)。"""
    if isinstance(expected, tuple):
        match = expected[0]
        with pytest.raises(ValueError, match=re.escape(match) or None):
            _strkeys.decode_row_key(value)
    else:
        assert _strkeys.decode_row_key(value) == expected


def _write_raw_store(base: Path, values: list[bytes], templates: dict[int, bytes]) -> None:
    """手拼键库:直接写原始行值(不走 _db_value)。templates: 模板号 → 行值。"""
    epoch_dir = base.parent / f"{base.name}.1"
    env = lmdb.open(str(epoch_dir), map_size=1 << 22, subdir=True, max_dbs=2)
    entries = []
    for i, v in enumerate(values):
        entries.append((hashlib.sha256(str(i).encode()).digest()
                        + b"\x00" + struct.pack(">I", 0), v))
    entries.sort(key=lambda e: e[0])
    with env.begin(write=True) as txn:
        for k, v in entries:
            assert txn.put(k, v, append=True)
    if templates:
        tpl_db = env.open_db(_strkeys.TEMPLATES_DB_NAME, create=True)
        with env.begin(write=True, db=tpl_db) as txn:
            for tid, raw in sorted(templates.items()):
                assert txn.put(struct.pack(">I", tid), raw)
    env.sync(True)
    env.close()
    (base.parent / f"{base.name}.ptr").write_text("1\n")
    (base.parent / f"{base.name}.count").write_text(f"{len(values)}\n")


def _outcome(fn):
    """结果归一:键,或 (异常类名, 文案)——坏行对拍用。"""
    try:
        return fn()
    except ValueError as exc:  # 含 UnicodeDecodeError / JSONDecodeError / TemplateMissingError
        return (type(exc).__name__, str(exc))


def test_decode_row_key_agrees_with_decode_row_on_bad_rows(tmp_path):
    """#1889 T3:行值自己坏掉的行,两个函数的结果(键或异常类名+文案)
    逐行相等;NaN 行钉住「格式 1 分支用标准库 json」。"""
    b1 = tmp_path / "bad1.csv.strkeys.lmdb"
    b2 = tmp_path / "bad2.csv.strkeys.lmdb"
    _write_raw_store(b1, [
        b'{"e":{"a":1},"k":"good.example"}',
        b'[1,2]',
        b'{"e":{}}',
        b'{"e":{},"k":null}',
        b'{"e":{},"k":5}',
        b'{"e":NaN,"k":"nan.example"}',
        b'not json',
        b'\x02junk',
    ], {})
    _write_raw_store(b2, [
        b'\x01' + struct.pack(">I", 0) + b'good.example',
        b'\x01\x00\x00',
        b'\x01' + struct.pack(">I", 0),          # 正好 5 字节,空规范键
        b'\x01' + struct.pack(">I", 0) + b'\xff\xfe',  # 非 UTF-8
    ], {0: b'{"e":{}}'})
    for b in (b1, b2):
        env = _db.open_env_read(_db.env_dir(b, _db.read_ptr(b)))
        try:
            with env.begin() as txn:
                tpl_db = _strkeys._templates_db(env, txn)
                for k, v in txn.cursor():
                    if len(k) != 37 or k[32:33] != b"\x00":
                        continue
                    a = _outcome(lambda: _strkeys.decode_row(
                        env, txn, k, v, tpl_db)[0])
                    r = _outcome(lambda: _strkeys.decode_row_key(v))
                    assert a == r, (k.hex()[:16], a, r)
        finally:
            env = None


@pytest.mark.parametrize("mode", ["drop", "badjson"])
def test_scan_collects_keys_when_templates_are_broken(pair, mode):
    """#1889 T4(证红,钉 R1 路 A):模板子库整张删掉 / 每个模板值都是坏
    JSON 时,全扫口照收全部规范键(模板缺号不算坏行,证据缺失由点查报);
    点查那条路的行为不变。"""
    b1, b2 = pair
    epoch_dir = _db.env_dir(b2, _db.read_ptr(b2))
    env = lmdb.open(str(epoch_dir), map_size=1 << 22, subdir=True, max_dbs=2)
    try:
        if mode == "drop":
            # (a) templates 子库整张删掉
            tpl_db = env.open_db(_strkeys.TEMPLATES_DB_NAME, create=False)
            with env.begin(write=True) as txn:
                txn.drop(tpl_db, delete=True)
        else:
            # (b) 每一个模板值都改成坏 JSON
            tpl_db = env.open_db(_strkeys.TEMPLATES_DB_NAME, create=False)
            with env.begin(write=True, db=tpl_db) as txn:
                for k, _v in list(txn.cursor()):
                    assert txn.put(k, b"{not json")
    finally:
        env.close()
    # 点查那条路的行为不变:(a) 删子库 → 抛 TemplateMissingError;(b) 坏模板 → 空列表
    if mode == "drop":
        with pytest.raises(_strkeys.TemplateMissingError):
            _strkeys.read_rows(b2, "dup.example")
    else:
        assert _strkeys.read_rows(b2, "dup.example") == []
        assert _strkeys.read_rows(b2, "third.example") == []
    # 全扫口照收全部规范键(模板缺失不计坏行)
    assert _strkeys.scan_canonical_keys(b2) == {c for c, _e in _ROWS}
    assert _strkeys.scan_canonical_keys(b1) == {c for c, _e in _ROWS}


def _write_bad_store(base: Path) -> None:
    """两条好行 + 截断 / 非 UTF-8 / 未知首字节三条坏行(两个扫描口共用,
    #1996 U1a 自 test_scan_still_counts_row_level_bad_rows 提出为模块级帮手)。"""
    _write_raw_store(base, [
        b'\x01' + struct.pack(">I", 0) + b'good1.example',
        b'\x01' + struct.pack(">I", 0) + b'good2.example',
        b'\x01\x00\x00',                                  # 截断
        b'\x01' + struct.pack(">I", 0) + b'\xff\xfe',     # 非 UTF-8
        b'\x02junk',                                      # 未知首字节
    ], {0: b'{"e":{}}'})


def test_scan_still_counts_row_level_bad_rows(tmp_path, caplog):
    """#1889 T5(守护,改前改后都绿):行值自己坏了(截断 / 非 UTF-8 /
    未知首字节)仍计坏行、扫完打一条汇总 WARNING。"""
    base = tmp_path / "badrows.csv.strkeys.lmdb"
    _write_bad_store(base)
    with caplog.at_level(logging.WARNING, logger="ipdb._strkeys"):
        out = _strkeys.scan_canonical_keys(base)
    assert out == {"good1.example", "good2.example"}
    warns = [r for r in caplog.records
             if "bad row(s) skipped" in r.getMessage()]
    assert len(warns) == 1 and "3 bad row(s) skipped" in warns[0].getMessage()


# ---- #1996 U1a:iter_canonical_keys = scan_canonical_keys 的循环体抽成生成器 ----


def test_iter_keys_yields_what_scan_collects(tmp_path):
    for fmt in (1, 2):
        base = tmp_path / f"b{fmt}.csv.strkeys.lmdb"
        _make_store(base, fmt)
        got = list(_strkeys.iter_canonical_keys(base))
        # 字面期望(从 _make_store 的行推出):三个规范键,dup 两行各产出一次
        # (review-2104 F2:原先对拍 scan_canonical_keys,R2 后恒真)
        assert sorted(set(got)) == ["dup.example", "third.example",
                                    "ünïcode.example"]
        # 同一键两行证据就产出两次;去重是调用方的事
        assert got.count("dup.example") == 2


def test_iter_keys_reads_ptr_only_when_advanced(tmp_path, caplog):
    # 建生成器时不读盘:指针在第一次推进前被拿掉 → 空产出 + WARNING
    base = tmp_path / "b.csv.strkeys.lmdb"
    _make_store(base, 1)
    gen = _strkeys.iter_canonical_keys(base)
    (base.parent / f"{base.name}.ptr").unlink()
    with caplog.at_level(logging.WARNING, logger="ipdb._strkeys"):
        assert list(gen) == []
    assert any("no active epoch ptr" in r.getMessage() for r in caplog.records)


def test_iter_keys_abandon_midway_leaves_store_usable(tmp_path):
    base = tmp_path / "b.csv.strkeys.lmdb"
    _make_store(base, 1)
    gen = _strkeys.iter_canonical_keys(base)
    next(gen)
    gen.close()                 # 读事务还开着就弃用
    assert sorted(set(_strkeys.iter_canonical_keys(base))) == [
        "dup.example", "third.example", "ünïcode.example"]   # 字面期望(review-2104 F2)
    assert len(_strkeys.read_rows(base, "dup.example")) == 2   # 同一张强表的句柄还能点查


def test_iter_keys_no_ptr_yields_nothing(tmp_path, caplog):
    with caplog.at_level(logging.WARNING, logger="ipdb._strkeys"):
        assert list(_strkeys.iter_canonical_keys(
            tmp_path / "none.strkeys.lmdb")) == []
    assert any("no active epoch ptr" in r.getMessage()
               for r in caplog.records)


def test_iter_keys_counts_row_level_bad_rows(tmp_path, caplog):
    base = tmp_path / "badrows.csv.strkeys.lmdb"
    _write_bad_store(base)
    with caplog.at_level(logging.WARNING, logger="ipdb._strkeys"):
        assert sorted(_strkeys.iter_canonical_keys(base)) == [
            "good1.example", "good2.example"]
    warns = [r for r in caplog.records
             if "bad row(s) skipped" in r.getMessage()]
    assert len(warns) == 1 and "3 bad row(s) skipped" in warns[0].getMessage()


def test_iter_keys_gives_up_when_ptr_leads_nowhere(tmp_path, caplog):
    # 指针指向不存在的纪元目录:两次重试都追不上 → 不产出键、打一条 WARNING
    base = tmp_path / "gone.csv.strkeys.lmdb"
    (base.parent / f"{base.name}.ptr").write_text("99\n")
    with caplog.at_level(logging.WARNING, logger="ipdb._strkeys"):
        assert list(_strkeys.iter_canonical_keys(base)) == []
    assert any("ptr kept changing (last=99)" in r.getMessage()
               for r in caplog.records)
