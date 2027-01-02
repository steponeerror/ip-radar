"""K1(#1031)落到库上的门:G1(证据行逐字节不变)、G2(索引等于
独立复算)、G4(旧代码读新目录)、G5(失败形态)、G9(序号连续 /
键序 / 退格计数)、G10(分隔符)、开关、备份演练守卫。假源桩从
test_strkeys 拿(tests 是不带 __init__.py 的目录包,先例
tests/auth/test_security_matrix.py:29)。

同一库路径上,帮手自开的只读环境必须先用完先关,read_rows 放最后
(py-lmdb 不许同进程同路径双开,见本仓 test_reader_pair.py:146-149)。
"""
import ipaddress
import random
import sys
import os
import urllib.parse
from collections import OrderedDict
from pathlib import Path

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.dirname(
    os.path.abspath(__file__)))))

import lmdb
import pytest

import ipdb._revindex as _revindex
from ipdb import _strkeys
from ipdb._sources import _lmdb as _db
from tests.core.revindex_probe import (count_via_tail, dump_main, has_index,
                                       make_random_rows, open_readonly,
                                       read_entry, reference_index,
                                       walk_index)
from tests.core.test_strkeys import _Ev, _FakeSrc, _RebuildingSrc

ROWS_G2 = make_random_rows(random.Random(20261210), 600)


def _build(src, monkeypatch=None, switch=None):
    if switch is not None:
        monkeypatch.setenv(_revindex.SWITCH_ENV, switch)
    staged = _strkeys.stage_keys(src)
    assert staged is not None
    staged.commit()
    return staged


def _active_env_dir(base: Path) -> Path:
    return _db.env_dir(base, _db.read_ptr(base))


def _assert_no_index_record(base: Path) -> None:
    """现役纪元主库里:没有子库、非 37 字节的键 0 条。帮手环境用完即关。"""
    env = open_readonly(_active_env_dir(base))
    try:
        assert not has_index(env)
        # 排除 templates 字面(T1866-b:格式 2 键库的子库登记键也是非 37
        # 字节,先改好免得 K2 红得莫名其妙)
        assert sum(1 for k in dump_main(env)
                   if len(k) != 37 and k != b"templates") == 0
    finally:
        env.close()


# ── G1:证据行逐字节不变 ──────────────────────────────────

def test_g1_main_db_identical_switch_off_vs_on(tmp_path, monkeypatch):
    rows = make_random_rows(random.Random(20261210), 40)
    off_dir, on_dir = tmp_path / "off", tmp_path / "on"
    off_dir.mkdir()
    on_dir.mkdir()
    off_staged = _build(_FakeSrc(off_dir, rows), monkeypatch, switch="0")
    assert off_staged.reverse_index is None
    on_staged = _build(_FakeSrc(on_dir, rows), monkeypatch, switch="1")
    assert on_staged.reverse_index is not None
    assert on_staged.reverse_index.items > 0

    off_env = open_readonly(_active_env_dir(off_staged.base))
    on_env = open_readonly(_active_env_dir(on_staged.base))
    try:
        off_main = dump_main(off_env)
        on_main = dump_main(on_env)
        # 开的减去关的,恰好多一条:键 == REVINDEX_DB_NAME,值 48 字节
        extra = {k: v for k, v in on_main.items() if k not in off_main}
        assert list(extra.keys()) == [_revindex.REVINDEX_DB_NAME]
        assert len(next(iter(extra.values()))) == 48
        # 其余键集合相同、逐个值逐字节相同
        assert set(off_main) == {k for k in on_main
                                 if k != _revindex.REVINDEX_DB_NAME}
        assert all(on_main[k] == off_main[k] for k in off_main)
        # 开的那个主库里「长度不是 37 字节的键」恰好一条(排除 templates
        # 登记,同上)
        assert sum(1 for k in on_main
                   if len(k) != 37 and k != b"templates") == 1
        assert on_staged.n_keys == on_staged.n_rows == len(rows)
        assert off_staged.n_keys == off_staged.n_rows == len(rows)
    finally:
        off_env.close()
        on_env.close()
    # 两份 .count 都等于行数
    for staged in (off_staged, on_staged):
        assert int(_db.count_path(staged.base).read_text().strip()) == \
            len(rows)


# ── G2:索引等于独立复算 ──────────────────────────────────

def _g2_library(tmp_path):
    src = _FakeSrc(tmp_path, ROWS_G2)
    staged = _build(src)
    return src, staged


def test_g2_index_equals_independent_reference(tmp_path):
    src, _staged = _g2_library(tmp_path)
    base = _strkeys.keys_base(src)
    env = open_readonly(_active_env_dir(base))
    try:
        indexed = {}
        for _db_key, item in walk_index(env):
            indexed.setdefault((item.kind, item.name), []).append(
                (item.key_type, item.key, item.last_seen))
        # 不先排序再比(P2-3 修批):walk_index 按键序读,字典相等自带
        # 入口内顺序(任务书 8.3 G2 第 2 步)。
        # 作为字典相等(每个入口的清单顺序也要相同)
        assert indexed == reference_index(ROWS_G2)
        keys_in_index = {item.key for _k, item in walk_index(env)}
        fam_by_key = {}
        dom_by_key = {}
        ip_by_key = {}
        for (kind, name), items in indexed.items():
            for _ktype, canonical, _ts in items:
                if kind == "family":
                    fam_by_key.setdefault(canonical, set()).add(name)
                elif kind == "domain":
                    dom_by_key[canonical] = name
                else:
                    ip_by_key[canonical] = name
    finally:
        env.close()
    # 反向查三件(不用 _revindex 的归类;read_rows 放最后)
    for canonical in keys_in_index:
        rows = _strkeys.read_rows(base, canonical)
        assert rows, canonical
        for name in fam_by_key.get(canonical, ()):
            assert any(r.get("malware_name") == name for r in rows), \
                (canonical, name)
        if canonical in dom_by_key:
            ktype = _revindex.key_type_of(canonical)
            host = (canonical if ktype == "domain"
                    else urllib.parse.urlsplit(canonical).hostname)
            try:
                ipaddress.ip_address(host)
                is_ip = True
            except ValueError:
                is_ip = False
            # 规则四防回退:主机是 IP 的键绝不该出现在主域名入口
            assert not is_ip, f"rule 4 regression: {canonical}"
            if all(seg.isdigit() for seg in host.split(".")):
                continue
            from ipdb._keys import normalize_domain
            from ipdb._psl import registrable_domain
            canon = normalize_domain(host)
            r = registrable_domain(canon) if canon else None
            assert r is not None and r.domain == dom_by_key[canonical], \
                (canonical, dom_by_key[canonical])
        if canonical in ip_by_key:
            # R1a(#1052)反回核对:ip_host 入口里的键必须是网址键,
            # 且入口名 = 主机地址的标准写法
            ktype = _revindex.key_type_of(canonical)
            assert ktype == "url", canonical
            host = urllib.parse.urlsplit(canonical).hostname
            assert host and ipaddress.ip_address(host).compressed == \
                ip_by_key[canonical], (canonical, ip_by_key[canonical])


# ── G4:旧代码读新目录 ────────────────────────────────────

def test_g4_old_style_reader_sees_same_rows(tmp_path, monkeypatch):
    off_dir, on_dir = tmp_path / "off", tmp_path / "on"
    off_dir.mkdir()
    on_dir.mkdir()
    rows = make_random_rows(random.Random(20261210), 40)
    off_src = _FakeSrc(off_dir, rows)
    _build(off_src, monkeypatch, switch="0")
    on_src = _FakeSrc(on_dir, rows)
    _build(on_src, monkeypatch, switch="1")
    # ①模拟老版本:不给 max_dbs,只扫主库、跳过长度不是 37 字节的键
    old_env = lmdb.open(str(_active_env_dir(_strkeys.keys_base(on_src))),
                        readonly=True, lock=False, subdir=True)
    try:
        old_main = {k: v for k, v in old_env.begin().cursor()
                    if len(k) == 37}
    finally:
        old_env.close()
    off_env = open_readonly(_active_env_dir(_strkeys.keys_base(off_src)))
    try:
        # 证据行(37 字节键)逐字节比对;非 37 字节的命名子库登记键
        # (revindex / templates,T1866-b)不在比对面
        off_rows = {k: v for k, v in dump_main(off_env).items()
                    if len(k) == 37}
        assert old_main == off_rows
    finally:
        off_env.close()
    # ②_lmdb.open_env_read(max_dbs=2) 在带子库的库上不报错,能开事务走游标
    read_env = _db.open_env_read(_active_env_dir(_strkeys.keys_base(on_src)))
    try:
        with read_env.begin() as txn:
            n = sum(1 for _k, _v in txn.cursor())
        assert n > 0
    finally:
        read_env.close()
    # ③read_rows 逐键相等(放最后)
    seen = set()
    for canonical, _ev in rows:
        if canonical in seen:
            continue
        seen.add(canonical)
        assert (_strkeys.read_rows(_strkeys.keys_base(on_src), canonical)
                == _strkeys.read_rows(_strkeys.keys_base(off_src), canonical)), \
            canonical


# ── G5:失败形态 ──────────────────────────────────────────

def _boom(*_a, **_kw):
    raise ValueError("boom index")


def test_g5_index_failure_commits_rows_without_index(tmp_path, monkeypatch,
                                                     caplog):
    rows = [(f"k{i}.example", _Ev({"i": i})) for i in range(5)]
    src = _RebuildingSrc(tmp_path, rows)
    # 流式版(#1865 第③步)不再调 build_entries;第一遍的注入点换到
    # rank_of(公开名,不走私名补丁闸):第一遍每行调一次,首行即抛,
    # 同样走到「建索引失败」路。原断言全留。
    monkeypatch.setattr(_revindex, "rank_of", _boom)
    with caplog.at_level("WARNING"):
        n = _strkeys.rebuild_with_keys(src)
    assert n == 1 and src.rebuild_calls == 1      # IP 库照常建
    base = _strkeys.keys_base(src)
    assert _db.read_ptr(base) is not None         # 键库 ptr 换到新纪元
    assert int(_db.count_path(base).read_text().strip()) == len(rows)
    _assert_no_index_record(base)                 # 无子库、非 37 字节键 0 条
    for i in range(5):
        assert _strkeys.read_rows(base, f"k{i}.example") == [{"i": i}]
    assert any(r.levelname == "WARNING" and "fakekeys" in r.message
               and "reverse index build failed" in r.message
               and "boom index" in r.message for r in caplog.records)


def test_g5_drop_failure_fails_whole_rebuild(tmp_path, monkeypatch, caplog):
    rows = [(f"k{i}.example", _Ev({"i": i})) for i in range(5)]
    src = _RebuildingSrc(tmp_path, rows)
    # 先有一轮正常提交(开关关),让 ptr 指向旧纪元
    base = _strkeys.keys_base(src)
    monkeypatch.setenv(_revindex.SWITCH_ENV, "0")
    staged = _strkeys.stage_keys(src)
    assert staged is not None
    staged.commit()
    old_epoch = _db.read_ptr(base)
    monkeypatch.delenv(_revindex.SWITCH_ENV)

    def _boom(classified):
        raise ValueError("boom index")

    def _drop_boom(env):
        raise lmdb.Error("drop boom")

    monkeypatch.setattr(_revindex, "rank_of", _boom)
    monkeypatch.setattr(_strkeys, "drop_reverse_index", _drop_boom)
    with caplog.at_level("ERROR"):
        with pytest.raises(RuntimeError, match="could not be dropped"):
            _strkeys.rebuild_with_keys(src)
    assert src.rebuild_calls == 0                  # IP 重建没跑
    assert _db.read_ptr(base) == old_epoch         # 键库 .ptr 还是旧纪元
    assert not list(tmp_path.glob("*.new.*"))      # 没有 .new.* 暂存目录
    assert any(r.levelname == "ERROR" and "could not be dropped"
               in r.message for r in caplog.records)


def test_g5_failure_midwrite_removes_subdb(tmp_path, monkeypatch, caplog):
    rows = [(f"k{i}.example", _Ev({"i": i})) for i in range(60)]
    src = _RebuildingSrc(tmp_path, rows)
    # P2-5 修批:事务缩小到 20 行,让失败发生时前两个事务的 40 条已经
    # 落盘——“半截”不再是空子库(BATCH_ROWS 大写名字,补丁闸不数)。
    monkeypatch.setattr(_strkeys, "BATCH_ROWS", 20)
    # 流式版(#1865 第③步):第二遍选出胜者后才 decode_value;写侧
    # _write_index 仍在写那一刻调 encode_value(第一遍编码是为了落盘,
    # 不在此注入)。BATCH_ROWS = 20 下第二遍解到第 50 条时前两个事务
    # 已提交 40 条,与改前「encode_value 第 50 次抛」的意图相同:
    # items_in_subdb_at_drop == 40 = 前两个事务已提交。
    calls = {"n": 0}
    real_decode = _revindex.decode_value

    def _decode_at_50(value):
        calls["n"] += 1
        if calls["n"] >= 50:
            raise ValueError("midwrite boom")
        return real_decode(value)

    monkeypatch.setattr(_revindex, "decode_value", _decode_at_50)
    # 数一下删的那一刻子库里已提交多少条(drop_reverse_index 收到写环境,
    # 同一进程不能再开同一路径,只能从它的参数上看)
    seen = {}
    real_drop = _strkeys.drop_reverse_index

    def _drop_counting(env):
        db = env.open_db(_revindex.REVINDEX_DB_NAME, create=False)
        with env.begin(db=db) as txn:
            seen["items_in_subdb_at_drop"] = txn.stat(db=db)["entries"]
        return real_drop(env)

    monkeypatch.setattr(_strkeys, "drop_reverse_index", _drop_counting)
    with caplog.at_level("WARNING"):
        n = _strkeys.rebuild_with_keys(src)
    assert n == 1
    assert seen["items_in_subdb_at_drop"] == 40
    base = _strkeys.keys_base(src)
    assert _db.read_ptr(base) is not None
    assert int(_db.count_path(base).read_text().strip()) == len(rows)
    _assert_no_index_record(base)                  # 半截子库已被删掉
    for i in range(60):
        assert _strkeys.read_rows(base, f"k{i}.example") == [{"i": i}]
    assert any(r.levelname == "WARNING"
               and "reverse index build failed" in r.message
               for r in caplog.records)


def test_g5_map_full_during_index_grows_and_retries(tmp_path, monkeypatch):
    # P2-4 修批,原断言 grown == [180224, 360448](第一次来自
    # _write_batches)在 #1865 第②步两遍化后不再成立:主库写入改
    # 「先分桶、再按序追加」,map 由 _estimate_map_size 一次估足。改钉:
    # 压低估算常数让估算落到下限(主库写入一定写满重试),断言扩容
    # 发生过、首元素 == 起始 × 2,索引建成(条数对得上)。
    monkeypatch.setattr(_strkeys, "MAP_SIZE_START", 90112)
    monkeypatch.setattr(_strkeys, "MAP_HEADROOM", 0.001)
    monkeypatch.setattr(_strkeys, "IDX_BYTES_PER_ROW", 0)
    grown: list[int] = []
    real_open = lmdb.open

    class _RecordingEnv:
        """只拦 set_mapsize 记一笔,其余全部透传真 env(照
        test_map_full_grows_and_retries 的壳)。"""

        def __init__(self, env):
            self._env = env

        def set_mapsize(self, size):
            grown.append(size)
            return self._env.set_mapsize(size)

        def __getattr__(self, name):
            return getattr(self._env, name)

    def _spy_open(path, **kw):
        return _RecordingEnv(real_open(path, **kw))

    monkeypatch.setattr(lmdb, "open", _spy_open)
    src = _FakeSrc(tmp_path, ROWS_G2)
    staged = _build(src)
    assert grown, "估算被压到下限仍没写满(_grow_map 从未发生?)"
    assert grown[0] == 90112 * 2
    base = _strkeys.keys_base(src)
    assert int(_db.count_path(base).read_text().strip()) == 600
    assert staged.reverse_index is not None
    env = open_readonly(_active_env_dir(base))
    try:
        n_items = sum(1 for _k, _item in walk_index(env))
    finally:
        env.close()
    assert n_items == staged.reverse_index.items


def test_g5_map_full_at_open_db_grows_and_retries(tmp_path, monkeypatch):
    """P2-1 修批:开子库那一步也在「写满 → 翻倍 → 重试」里。评审复现:
    MAP_SIZE_START=81920、600 行时证据行写完后 map 只剩几页,open_db
    (create=True) 自己开写事务提交时写满,旧代码把这一步当建索引失败,
    索引静默不建(reverse_index 是 None)。"""
    monkeypatch.setattr(_strkeys, "MAP_SIZE_START", 81920)
    monkeypatch.setattr(_strkeys, "MAP_HEADROOM", 0.001)
    monkeypatch.setattr(_strkeys, "IDX_BYTES_PER_ROW", 0)
    src = _FakeSrc(tmp_path, ROWS_G2)
    staged = _build(src)
    assert staged.reverse_index is not None
    base = _strkeys.keys_base(src)
    assert int(_db.count_path(base).read_text().strip()) == 600
    env = open_readonly(_active_env_dir(base))
    try:
        assert has_index(env)
        n_items = sum(1 for _k, _item in walk_index(env))
    finally:
        env.close()
    assert n_items == staged.reverse_index.items


def test_write_index_rejects_non_increasing_keys(tmp_path):
    """P1-2 修批:_write_index 写入时自检库键严格递增。流式版(#1865
    第③步)不再调 build_entries,原注入点(把 build_entries 换成返回
    倒序条目)会变成假绿;改为直调 _write_index 喂倒序条目,断言意图
    不变:乱序是编程错误,RuntimeError(文案 strictly increasing)。
    端到端形态(RuntimeError 走 not_built 路而不逃出去、行照常提交、
    无索引记录、带 WARNING)见下一条。"""
    rows = [(f"k{i}.example", {"malware_name": "mozi"}) for i in range(5)]
    entries, _stats = _revindex.build_entries(_revindex.classify_rows(rows))
    env = lmdb.open(str(tmp_path / "env"), map_size=1 << 24, subdir=True,
                    writemap=False, sync=False, metasync=False, max_dbs=1)
    try:
        with pytest.raises(RuntimeError, match="strictly increasing"):
            _strkeys._write_index(env, list(reversed(entries)))
    finally:
        env.close()


def test_rebuild_rejects_non_increasing_keys_end_to_end(tmp_path, monkeypatch,
                                                        caplog):
    """#1888 评审 P2-2:直调版丢了原端到端断言,这里补回。注入点用公开
    名 _revindex.encode_db_key(私名补丁闸只数带下划线的名字):让它按
    调用次序递减,第二个库键必然 <= 第一个,_write_index 的严格递增
    自检在第二个键即抛;异常走「建索引失败」路而不逃出去——行照常
    提交、现役纪元没有索引记录、一行 WARNING 同时含
    reverse index build failed 与 strictly increasing。"""
    rows = [(f"k{i}.example", _Ev({"i": i})) for i in range(5)]
    src = _RebuildingSrc(tmp_path, rows)
    calls = {"n": 0}

    def _decreasing(digest, seq):
        calls["n"] += 1
        return bytes([0xFF - calls["n"]]) + b"\x00" * 36

    monkeypatch.setattr(_revindex, "encode_db_key", _decreasing)
    with caplog.at_level("WARNING"):
        n = _strkeys.rebuild_with_keys(src)
    assert n == 1 and src.rebuild_calls == 1       # IP 库照常建
    base = _strkeys.keys_base(src)
    assert _db.read_ptr(base) is not None
    assert int(_db.count_path(base).read_text().strip()) == len(rows)
    _assert_no_index_record(base)
    for i in range(5):
        assert _strkeys.read_rows(base, f"k{i}.example") == [{"i": i}]
    assert calls["n"] >= 2                          # 真写到了第二个键才红
    assert any(r.levelname == "WARNING"
               and "reverse index build failed" in r.message
               and "strictly increasing" in r.message
               for r in caplog.records)


# ── G9:两条硬要求 ────────────────────────────────────────

def test_g9_sequences_contiguous_key_order_and_tail_count(tmp_path):
    src, _staged = _g2_library(tmp_path)
    env = open_readonly(_active_env_dir(_strkeys.keys_base(src)))
    try:
        groups: "OrderedDict[bytes, list[bytes]]" = OrderedDict()
        for db_key, _item in walk_index(env):
            groups.setdefault(db_key[:32], []).append(db_key)
        prev_digest = None
        for digest, keys in groups.items():
            # 库键依次是 摘要 + KEY_SEP + 序号,序号 0、1、2……无跳号、无重复
            seqs = [int.from_bytes(k[-4:], "big") for k in keys]
            assert seqs == list(range(len(keys))), "序号跳号/重复"
            # 各组摘要严格升序(没有两个组同摘要)
            assert prev_digest is None or digest > prev_digest
            prev_digest = digest
            # 组内解码出的规范键严格升序
            items = read_entry(env, digest)
            canon = [it.key for it in items]
            assert canon == sorted(canon) and len(set(canon)) == len(canon)
            assert count_via_tail(env, digest) == len(keys)
        assert count_via_tail(env, b"\x01" * 32) == 0   # 不存在的摘要
        sub = env.open_db(_revindex.REVINDEX_DB_NAME, create=False)
        with env.begin() as txn:
            assert txn.stat(db=sub)["overflow_pages"] == 0
    finally:
        env.close()


# ── G10:分隔符 ───────────────────────────────────────────

def test_g10_separator_in_name_not_indexed_counted_logged(tmp_path,
                                                          caplog):
    rows = [("a.example.com", _Ev({"malware_name": "a"})),
            ("b.example.com", _Ev({"malware_name": "a\x00b"})),
            ("c.example.com", _Ev({"malware_name": "b"}))]
    src = _FakeSrc(tmp_path, rows)
    with caplog.at_level("INFO"):
        staged = _build(src)
    assert staged.reverse_index.bad_name == 1
    base = _strkeys.keys_base(src)
    env = open_readonly(_active_env_dir(base))
    try:
        fam_a = _revindex.entry_digest("family", "a")
        items = read_entry(env, fam_a)
        assert count_via_tail(env, fam_a) == len(items) == 1
        assert items[0].key == "a.example.com"
        sep_digest = _revindex.entry_digest("family", "a\x00b")
        assert read_entry(env, sep_digest) == []
        assert count_via_tail(env, sep_digest) == 0
    finally:
        env.close()
    built = [r.message for r in caplog.records
             if "reverse index built" in r.message]
    assert built and "bad_name=1" in built[-1]


def test_g10_every_value_carries_its_entry_name(tmp_path):
    """G10(P1-1 修批收紧):值里的类别 + 入口名与所在库键互相核对——
    entry_digest(条目的类别, 条目的入口名) == 库键前 32 字节。"""
    src, _staged = _g2_library(tmp_path)
    env = open_readonly(_active_env_dir(_strkeys.keys_base(src)))
    try:
        for db_key, item in walk_index(env):
            assert (_revindex.entry_digest(item.kind, item.name)
                    == db_key[:32]), (db_key[:32], item)
    finally:
        env.close()


# ── 开关 ─────────────────────────────────────────────────

def test_switch_off_skips_classification(tmp_path, monkeypatch):
    monkeypatch.setenv(_revindex.SWITCH_ENV, "0")

    def _boom(*_a, **_kw):
        raise ValueError("should not be called")

    calls = {"n": 0}

    def _counting_boom(*a, **kw):
        calls["n"] += 1
        return _boom(*a, **kw)

    # 流式版(#1865 第③步)第一遍调的是 _classify_one,不经
    # classify_rows;原注入点(_revindex.classify_rows)在流式版下会
    # 变成假绿。换到 rank_of(第一遍每行调一次、开关关着不跑第一遍),
    # 并用计数器证开关关着时它一次都不被调。证红记录:换注入点前用旧
    # 注入点跑过一遍,用例绿但计数为 0(见工作日志)。
    monkeypatch.setattr(_revindex, "rank_of", _counting_boom)
    src = _FakeSrc(tmp_path, [("a.example", _Ev({}))])
    staged = _strkeys.stage_keys(src)
    assert staged is not None and staged.reverse_index is None
    assert calls["n"] == 0
    staged.commit()
    env = open_readonly(_active_env_dir(_strkeys.keys_base(src)))
    try:
        assert not has_index(env)
        assert _revindex.REVINDEX_DB_NAME not in dump_main(env)
    finally:
        env.close()


# ── 备份演练守卫(任务书 7.3)──────────────────────────

def test_backup_rehearsal_check_envs_passes_on_real_indexed_keystore(
        tmp_path):
    """备份演练守卫(P2-6 修批,改行为测试):用 stage_keys 真建一个带
    反查索引的键库族(放进临时数据目录,形状照
    scripts/test_backup_rehearsal.py 的造族),跑
    scripts/backup_rehearsal.py 的 check_envs,断言零失败。子库常量一改
    (登记记录变成别的名字、逐键数不再跳过)、跳过条件一改,这条都红;
    旧守卫只查源码里有 b"revindex" 字面量,注释一行就让它空转。"""
    rows = [(f"k{i}.example.com", _Ev({"malware_name": "mozi"}))
            for i in range(5)]
    src = _FakeSrc(tmp_path, rows)
    staged = _build(src)
    assert staged.reverse_index is not None
    # 包搬深一层(#2388 波5):_strkeys 从 ipdb/_strkeys.py 变 ipdb/_strkeys/__init__.py,
    # parents 多跳一级才回仓根
    script_dir = Path(_strkeys.__file__).resolve().parents[3] / "scripts"
    sys_path = list(sys.path)
    sys.path.insert(0, str(script_dir))
    try:
        import backup_rehearsal as br
    finally:
        sys.path[:] = sys_path
    opened, fails = br.check_envs(tmp_path)
    assert fails == []
    assert {f["base"].name: f["entries"] for f in opened} == {
        "fake.csv.strkeys.lmdb": 5}
