"""#1032 K2 S1:反查索引读函数(_strkeys 读侧)落到库上的门。

钉什么:_open_current / _index_handle 经 count_entry / read_entry_page /
index_meta / reverse_index_state 的行为——取总数(退一格读序号,不数
条数)、翻页、未建(开关关 / 无 ptr / 无子库)、序号跳号、值解不开、
值里入口名与库键对不上(结构核对丢条,丢条占一个位置,后面的条目
照样回)、建索引记录件(内容、写失败则
索引一并撤掉、没有记录回 None)。

注入用例(#1032 任务书 §5):先注入、后读取——注入用读写环境(不许
lock=False),用完关掉,再走读函数;顺序反了会报 already open in this
process。帮手自开的只读环境先用完先关(test_strkeys_revindex 同律)。
"""
import logging
import os
import random
import re
import sys
from pathlib import Path

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.dirname(
    os.path.abspath(__file__)))))

import lmdb
import pytest

import ipdb._revindex as _revindex
from ipdb import _psl, _strkeys
from ipdb._sources import _lmdb as _db
from tests.core.revindex_probe import (has_index, make_random_rows,
                                       open_readonly, reference_index,
                                       walk_index)
from tests.core.test_strkeys import _Ev, _FakeSrc

ROWS = make_random_rows(random.Random(20261210), 300)


def _build(src, monkeypatch=None, switch=None):
    if switch is not None:
        monkeypatch.setenv(_revindex.SWITCH_ENV, switch)
    staged = _strkeys.stage_keys(src)
    assert staged is not None
    staged.commit()
    return staged


def _active_env_dir(base: Path) -> Path:
    return _db.env_dir(base, _db.read_ptr(base))


def _build_lib(tmp_path, rows=ROWS, name="fakekeys"):
    src = _FakeSrc(tmp_path, rows)
    if name != "fakekeys":
        src = type("NamedFakeSrc", (_FakeSrc,), {"name": name})(
            tmp_path, rows)
    staged = _build(src)
    return src, staged


def _entry_list(kind, name):
    return reference_index(ROWS).get((kind, name), [])


def _inject(base: Path, mutate):
    """读写打开现役纪元、取子库句柄、跑 mutate(txn)、关环境。
    必须在任何读函数之前调(读写打开不许 lock=False;同路径双开禁止)。"""
    env = lmdb.open(str(_active_env_dir(base)), max_dbs=1, subdir=True)
    try:
        db = env.open_db(_revindex.REVINDEX_DB_NAME, create=False)
        with env.begin(write=True, db=db) as txn:
            mutate(txn)
    finally:
        env.close()


# ── count_entry / read_entry_page 往返 ────────────────────────────

def test_count_entry_matches_reference(tmp_path):
    _src, staged = _build_lib(tmp_path)
    base = staged.base
    ref = reference_index(ROWS)
    # 随机池含主机是 IP 的网址键,ip_host 入口必须在场(防空转)
    assert any(k == "ip_host" for k, _n in ref)
    for (kind, name), entries in ref.items():
        assert _strkeys.count_entry(
            base, _revindex.entry_digest(kind, name)) == len(entries)


def test_count_entry_zero_for_absent_entry(tmp_path):
    _src, staged = _build_lib(tmp_path)
    absent = _revindex.entry_digest("family", "no.such.family")
    assert _strkeys.count_entry(staged.base, absent) == 0


def test_read_entry_page_equals_reference(tmp_path):
    _src, staged = _build_lib(tmp_path)
    base = staged.base
    for (kind, name), entries in reference_index(ROWS).items():
        page = _strkeys.read_entry_page(
            base, _revindex.entry_digest(kind, name), 0,
            max(len(entries), 1))
        assert page is not None
        assert page.dropped == 0 and page.stop_reason is None
        got = [(it.key_type, it.key, it.last_seen) for it in page.items]
        assert got == entries


def test_read_entry_page_paginates_without_overlap(tmp_path):
    _src, staged = _build_lib(tmp_path)
    base = staged.base
    ref = reference_index(ROWS)
    kind, name, entries = next(
        (k, n, e) for (k, n), e in ref.items() if len(e) >= 5)
    digest = _revindex.entry_digest(kind, name)
    seen = []
    offset = 0
    while True:
        page = _strkeys.read_entry_page(base, digest, offset, 3)
        assert page is not None
        if not page.items:
            break
        seen.extend((it.key_type, it.key, it.last_seen) for it in page.items)
        offset += len(page.items)
    assert seen == entries
    assert _strkeys.read_entry_page(
        base, digest, len(entries), 5).items == []


# ── 未建 ──────────────────────────────────────────────────────────

def test_not_built_switch_off(tmp_path, monkeypatch):
    off_dir = tmp_path / "off"
    off_dir.mkdir()
    src_off = _FakeSrc(off_dir, ROWS[:20])
    _build(src_off, monkeypatch, switch="0")
    off_base = _strkeys.keys_base(src_off)
    assert _strkeys.count_entry(off_base, b"x" * 32) is None
    assert _strkeys.read_entry_page(off_base, b"x" * 32, 0, 5) is None
    assert _strkeys.reverse_index_state(off_base) == "not_built"
    assert _strkeys.index_meta(off_base) is None


def test_not_built_without_store(tmp_path):
    base = tmp_path / "nothing.strkeys.lmdb"
    assert _strkeys.count_entry(base, b"x" * 32) is None
    assert _strkeys.read_entry_page(base, b"x" * 32, 0, 5) is None
    assert _strkeys.reverse_index_state(base) == "not_built"
    assert _strkeys.index_meta(base) is None


def test_not_built_without_subdb(tmp_path, monkeypatch):
    # 开关关着建的库:ptr 在、纪元在,但没子库 → 未建
    src = _FakeSrc(tmp_path, ROWS[:20])
    _build(src, monkeypatch, switch="0")
    base = _strkeys.keys_base(src)
    digest = b"x" * 32
    assert _strkeys.count_entry(base, digest) is None
    assert _strkeys.read_entry_page(base, digest, 0, 5) is None
    assert _strkeys.reverse_index_state(base) == "not_built"


def test_state_built_after_normal_build(tmp_path):
    _src, staged = _build_lib(tmp_path)
    assert _strkeys.reverse_index_state(staged.base) == "built"


# ── 注入:序号跳号 / 值解不开 / 入口名对不上 ──────────────────────

def _middle_db_key(base, kind, name):
    """某入口中间一条的库键(帮手只读环境用完即关)。"""
    digest = _revindex.entry_digest(kind, name)
    env = open_readonly(_active_env_dir(base), max_dbs=2)
    try:
        pairs = [(k, v) for k, v in walk_index(env)]
    finally:
        env.close()
    cands = [k for k, _v in pairs
             if k[:32] == digest and k[32:33] == _revindex.KEY_SEP]
    assert len(cands) >= 3
    return cands[len(cands) // 2]


def test_seq_gap_stops_page_with_warning(tmp_path, caplog):
    _src, staged = _build_lib(tmp_path)
    base = staged.base
    kind, name, entries = next(
        (k, n, e) for (k, n), e in reference_index(ROWS).items()
        if len(e) >= 5)
    victim = _middle_db_key(base, kind, name)
    _inject(base, lambda txn: txn.delete(victim))
    digest = _revindex.entry_digest(kind, name)
    with caplog.at_level(logging.WARNING, logger="ipdb._strkeys"):
        page = _strkeys.read_entry_page(base, digest, 0, 100)
    assert page.stop_reason == "seq_gap"
    seq = int.from_bytes(victim[-4:], "big")
    assert len(page.items) == seq
    assert any("seq_gap" in r.message for r in caplog.records)
    assert any(staged.base.name in r.message for r in caplog.records)


def test_bad_value_stops_page(tmp_path):
    _src, staged = _build_lib(tmp_path)
    base = staged.base
    kind, name, _entries = next(
        (k, n, e) for (k, n), e in reference_index(ROWS).items()
        if len(e) >= 5)
    victim = _middle_db_key(base, kind, name)
    digest = victim[:32]
    seq = int.from_bytes(victim[-4:], "big")
    _inject(base, lambda txn: txn.put(victim, b"\xff\xff broken"))
    page = _strkeys.read_entry_page(base, digest, 0, 100)
    assert page.stop_reason == "bad_value"
    assert len(page.items) == seq


def test_entry_name_mismatch_dropped(tmp_path):
    """规则十第二条措施:值里的入口名重新摘要必须等于库键摘要,
    不等 → 丢这一条接着读(dropped),不整页停。"""
    _src, staged = _build_lib(tmp_path)
    base = staged.base
    kind, name, entries = next(
        (k, n, e) for (k, n), e in reference_index(ROWS).items()
        if len(e) >= 5)
    victim = _middle_db_key(base, kind, name)
    seq = int.from_bytes(victim[-4:], "big")
    orig = next(item for k, item in _walk_all(base) if k == victim)
    forged = _revindex.IndexItem(kind=orig.kind, name="forged.family",
                                 key_type=orig.key_type, key=orig.key,
                                 last_seen=orig.last_seen)
    _inject(base, lambda txn: txn.put(
        victim, _revindex.encode_value(forged)))
    page = _strkeys.read_entry_page(base, victim[:32], 0, 100)
    # 伪造那条被丢(dropped=1),但页不停在它那:丢条占一个位置,
    # 序号按「走过的库键个数」比(offset + consumed),后面的条目照样回
    assert page.dropped == 1
    assert page.stop_reason is None
    got = [(it.key_type, it.key, it.last_seen) for it in page.items]
    assert got == entries[:seq] + entries[seq + 1:]


def test_page_with_dropped_entry_does_not_overlap_next_page(tmp_path):
    """窗口里有丢条时按位置翻页不重不漏:第一页按「走过的库键个数」
    在第 limit 个位置停(丢条也占位置),被丢的序号不出现在任何一页;
    窗口正好从被丢条开始时,同样按位置切。"""
    rows = [(f"{c}.example.com", {"malware_name": "Mozi"})
            for c in "abcd"]
    _src, staged = _build_lib(tmp_path, rows=rows)
    base = staged.base
    entries = reference_index(rows)[("family", "Mozi")]
    assert len(entries) == 4
    digest = _revindex.entry_digest("family", "Mozi")
    pairs = [(k, v) for k, v in _walk_all(base)
             if k[:32] == digest and k[32:33] == _revindex.KEY_SEP]
    assert len(pairs) == 4
    victim, orig = pairs[1]                    # 序号 1 那个位置(值已解开)
    forged = _revindex.IndexItem(kind=orig.kind, name="forged.family",
                                 key_type=orig.key_type, key=orig.key,
                                 last_seen=orig.last_seen)
    _inject(base, lambda txn: txn.put(
        victim, _revindex.encode_value(forged)))

    def _keys(page):
        return [(it.key_type, it.key, it.last_seen) for it in page.items]

    first = _strkeys.read_entry_page(base, digest, 0, 2)
    assert _keys(first) == entries[:1]
    assert first.dropped == 1 and first.stop_reason is None

    second = _strkeys.read_entry_page(base, digest, 2, 2)
    assert _keys(second) == entries[2:]

    # 两页合起来 = 参考清单去掉序号 1 那条,且两页之间没有重复的键
    assert [(it.key_type, it.key) for it in first.items + second.items] == \
        [(kt, k) for kt, k, _ in entries[:1] + entries[2:]]
    assert len({(it.key_type, it.key)
                for it in first.items + second.items}) == 3

    third = _strkeys.read_entry_page(base, digest, 1, 2)
    assert _keys(third) == entries[2:3]
    assert third.dropped == 1 and third.stop_reason is None


def _walk_all(base):
    env = open_readonly(_active_env_dir(base), max_dbs=2)
    try:
        return walk_index(env)
    finally:
        env.close()


# ── 入参检查 ──────────────────────────────────────────────────────

def test_input_validation_valueerrors(tmp_path):
    _src, staged = _build_lib(tmp_path)
    with pytest.raises(ValueError):
        _strkeys.count_entry(staged.base, b"short")
    with pytest.raises(ValueError):
        _strkeys.read_entry_page(staged.base, b"short", 0, 5)
    digest = _revindex.entry_digest("family", "Mozi")
    with pytest.raises(ValueError):
        _strkeys.read_entry_page(staged.base, digest, -1, 5)
    with pytest.raises(ValueError):
        _strkeys.read_entry_page(staged.base, digest, 0, 0)


# ── 建索引记录件(§3.4)────────────────────────────────────────────

def test_index_meta_written_with_fixed_keys(tmp_path):
    src, staged = _build_lib(tmp_path)
    meta = _strkeys.index_meta(staged.base)
    assert meta is not None
    assert list(meta) == ["format", "source", "psl_version", "built_at",
                          "entries"]
    assert meta["format"] == 1
    assert meta["source"] == "fakekeys"
    assert meta["psl_version"] == _psl.PSL_VERSION
    assert re.fullmatch(r"\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}Z",
                        meta["built_at"])
    ref = reference_index(ROWS)
    total_items = sum(len(v) for v in ref.values())
    assert meta["entries"] == total_items
    # 文件就在现役纪元目录里
    assert (_active_env_dir(staged.base)
            / _revindex.REVINDEX_META_NAME).exists()


def test_index_meta_none_without_record(tmp_path, caplog):
    _src, staged = _build_lib(tmp_path)
    (_active_env_dir(staged.base)
     / _revindex.REVINDEX_META_NAME).unlink()
    assert _strkeys.index_meta(staged.base) is None
    assert not caplog.records           # 文件不在是正常状态,不警告


def test_index_meta_unreadable_reports_none(tmp_path, caplog):
    """记录件在但读不出来(不是 JSON / 缺 psl_version)→ None,
    各打一行 WARNING(P2-4)。"""
    _src, staged = _build_lib(tmp_path)
    p = (_active_env_dir(staged.base)
         / _revindex.REVINDEX_META_NAME)
    for bad in ("{not json", '{"format": 1}'):
        caplog.clear()
        p.write_text(bad, encoding="utf-8")
        with caplog.at_level(logging.WARNING, logger="ipdb._strkeys"):
            assert _strkeys.index_meta(staged.base) is None
        assert any("meta file unreadable" in r.message
                   for r in caplog.records), bad


def test_meta_write_failure_drops_index(tmp_path, monkeypatch, caplog):
    """写记录抛 OSError → 按建索引失败走:删刚建的子库、证据行照常提交。"""
    def _boom(env_dir, meta):
        raise OSError("disk on fire")

    monkeypatch.setattr(_strkeys, "write_index_meta", _boom)
    src = _FakeSrc(tmp_path, ROWS[:30])
    staged = _build(src)
    assert staged.reverse_index is None
    base = staged.base
    env = open_readonly(_active_env_dir(base), max_dbs=2)
    try:
        assert not has_index(env)
    finally:
        env.close()
    # 证据行照常提交
    assert int(_db.count_path(base).read_text().strip()) == 30
    assert _strkeys.reverse_index_state(base) == "not_built"


# ── 读错误按缺席(#1032 §8:不让 /api/sources 500)────────────────

def test_state_probe_error_reports_not_built(tmp_path, monkeypatch, caplog):
    _src, staged = _build_lib(tmp_path)
    base = staged.base

    def _boom(base_path):
        raise OSError("ptr exploded")

    # patch 不带下划线的名字(_lmdb.read_ptr;闸不数)——read_ptr 是
    # _open_current 的第一行,OSError 从这里冒出正好走 state 探子的
    # 「读错误按缺席」分支。
    monkeypatch.setattr(_strkeys._lmdb, "read_ptr", _boom)
    with caplog.at_level(logging.WARNING, logger="ipdb._strkeys"):
        assert _strkeys.reverse_index_state(base) == "not_built"
    assert any("not_built" in r.message for r in caplog.records)


# ── R1a(#1052):ip_host 入口落在库上 ──────────────────────

def test_forged_ip_host_entry_name_dropped(tmp_path):
    """值里入口名被伪造的 ip_host 条目:结构核对丢条(dropped=1),
    同页后面的条目照样回(与家族 / 主域名同一段规则十第二条措施)。
    随机池的 ip_host 入口都只有 1 条,这里自造 5 条同地址的网址键。"""
    rows = ([(f"http://200.14.250.72/p{i}.bin", {"malware_name": None,
                                                 "last_seen": None})
             for i in range(5)]
            + [("a.example.com", {"malware_name": "Mozi"})])
    src = _FakeSrc(tmp_path, rows)
    staged = _build(src)
    base = staged.base
    kind, name, entries = ("ip_host", "200.14.250.72",
                           reference_index(rows)[("ip_host",
                                                  "200.14.250.72")])
    victim = _middle_db_key(base, kind, name)
    seq = int.from_bytes(victim[-4:], "big")
    orig = next(item for k, item in _walk_all(base) if k == victim)
    forged = _revindex.IndexItem(kind=orig.kind, name="203.0.113.9",
                                 key_type=orig.key_type, key=orig.key,
                                 last_seen=orig.last_seen)
    _inject(base, lambda txn: txn.put(
        victim, _revindex.encode_value(forged)))
    page = _strkeys.read_entry_page(base, victim[:32], 0, 100)
    assert page.dropped == 1
    assert page.stop_reason is None
    got = [(it.key_type, it.key, it.last_seen) for it in page.items]
    assert got == entries[:seq] + entries[seq + 1:]
