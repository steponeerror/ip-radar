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
        assert sum(1 for k in dump_main(env) if len(k) != 37) == 0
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
        # 开的那个主库里「长度不是 37 字节的键」恰好一条
        assert sum(1 for k in on_main if len(k) != 37) == 1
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
        for v in indexed.values():
            v.sort(key=lambda t: t[1])
        # 作为字典相等(每个入口的清单顺序也要相同)
        assert indexed == reference_index(ROWS_G2)
        keys_in_index = {item.key for _k, item in walk_index(env)}
        fam_by_key = {}
        dom_by_key = {}
        for (kind, name), items in indexed.items():
            for _ktype, canonical, _ts in items:
                if kind == "family":
                    fam_by_key.setdefault(canonical, set()).add(name)
                else:
                    dom_by_key[canonical] = name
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
                continue                          # 主机是 IP:不归主域名
            except ValueError:
                pass
            if all(seg.isdigit() for seg in host.split(".")):
                continue
            from ipdb._keys import normalize_domain
            from ipdb._psl import registrable_domain
            canon = normalize_domain(host)
            r = registrable_domain(canon) if canon else None
            assert r is not None and r.domain == dom_by_key[canonical], \
                (canonical, dom_by_key[canonical])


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
        assert old_main == dump_main(off_env)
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

def _boom(classified):
    raise ValueError("boom index")


def test_g5_index_failure_commits_rows_without_index(tmp_path, monkeypatch,
                                                     caplog):
    rows = [(f"k{i}.example", _Ev({"i": i})) for i in range(5)]
    src = _RebuildingSrc(tmp_path, rows)
    monkeypatch.setattr(_revindex, "build_entries", _boom)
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

    monkeypatch.setattr(_revindex, "build_entries", _boom)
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
    calls = {"n": 0}
    real_encode = _revindex.encode_value

    def _encode_at_50(item):
        calls["n"] += 1
        if calls["n"] >= 50:
            raise ValueError("midwrite boom")
        return real_encode(item)

    monkeypatch.setattr(_revindex, "encode_value", _encode_at_50)
    with caplog.at_level("WARNING"):
        n = _strkeys.rebuild_with_keys(src)
    assert n == 1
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
    monkeypatch.setattr(_strkeys, "MAP_SIZE_START", 16 * 1024)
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
    assert grown, "扩容从未发生(16 KiB 起始装不下 600 行 + 索引?)"
    base = _strkeys.keys_base(src)
    assert int(_db.count_path(base).read_text().strip()) == 600
    assert staged.reverse_index is not None
    env = open_readonly(_active_env_dir(base))
    try:
        n_items = sum(1 for _k, _item in walk_index(env))
    finally:
        env.close()
    assert n_items == staged.reverse_index.items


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
    src, _staged = _g2_library(tmp_path)
    env = open_readonly(_active_env_dir(_strkeys.keys_base(src)))
    try:
        ref = reference_index(ROWS_G2)
        digest_to_name = {_revindex.entry_digest(kind, name): name
                          for kind, name in ref}
        for db_key, item in walk_index(env):
            assert digest_to_name[db_key[:32]] == item.name
    finally:
        env.close()


# ── 开关 ─────────────────────────────────────────────────

def test_switch_off_skips_classification(tmp_path, monkeypatch):
    monkeypatch.setenv(_revindex.SWITCH_ENV, "0")

    def _boom(rows):
        raise ValueError("should not be called")

    monkeypatch.setattr(_revindex, "classify_rows", _boom)
    src = _FakeSrc(tmp_path, [("a.example", _Ev({}))])
    staged = _strkeys.stage_keys(src)
    assert staged is not None and staged.reverse_index is None
    staged.commit()
    env = open_readonly(_active_env_dir(_strkeys.keys_base(src)))
    try:
        assert not has_index(env)
        assert _revindex.REVINDEX_DB_NAME not in dump_main(env)
    finally:
        env.close()


# ── 备份演练守卫(任务书 7.3)──────────────────────────

def test_backup_rehearsal_skips_the_index_subdb_name():
    """scripts/backup_rehearsal.py 的 check_envs 必须按字面量跳过
    b"revindex" 登记记录(该函数不许 import ipdb,注释载);子库名
    改了这条会红,提醒两处一起改。照 test_manual_contract.py 读源码
    做检查的写法。"""
    script = Path(_strkeys.__file__).resolve().parents[2] / "scripts" / \
        "backup_rehearsal.py"
    text = script.read_text(encoding="utf-8")
    assert "b'revindex'" in text or 'b"revindex"' in text
