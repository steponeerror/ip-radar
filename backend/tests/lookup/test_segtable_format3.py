"""段表格式 3 读侧语义(T38/#2221,T41 起格式 3 唯一):真建表
(build_family,缺省即格式 3)钉「富化位图行 ∪ 成员面」的成员对拍、
计数器、needs_rebuild 不误报、load() 分派与旧格式拒载降级。

布局出处:design-members-compress.md §3 表 F(写侧 = T37 的
_memberface);读法 = §6;降级口径 = §7。基准读数见工作日志
work-log-2221-T38.md(转码前缀,不在单测里跑)。
"""

from __future__ import annotations

import json
import random

import pytest

from ipdb import _segtable as st

from tests.lookup.test_segtable_v4 import (
    _BUILT_BLOCKS,
    _brute_members,
    _build_small_table,
    _build_table,
)

# 三源:一个密集 + 两个稀疏(覆盖富化位图行 ∪ 成员面的并集语义;
# 区间均 CIDR 对齐,键走 start + 前缀长)
_NAMES = ("abuseipdb", "blocklist_de", "dbip_city")
_DENSE = ("dbip_city",)  # 封闭名单内(build_family 按名单定密集)
_INTERVALS = [
    ("abuseipdb", 9 * 2**24, 9 * 2**24 + 2**12 - 1),
    ("blocklist_de", 5 * 2**24, 5 * 2**24 + 2**8 - 1),
    ("dbip_city", 9 * 2**24, 9 * 2**24 + 2**16 - 1),
    ("blocklist_de", 2**30, 2**30 + 2**20 - 1),
]


def _built_pair(tmp_path):
    """真建表:_INTERVALS → (SegTable, meta, 目标目录)。"""
    root = tmp_path / "seg"
    blocks: dict[str, list] = {n: [] for n in _NAMES}
    for name, s, e in _INTERVALS:
        blocks[name].append((s, e))
    target, meta = _build_table(root, _NAMES, blocks, _DENSE)
    return st.SegTable("v4", meta, target), meta, target


def _probe_addrs():
    """探针地址:每条间隔的起 / 终 / 终+1 / 终+2(末两个多为未命中)
    + 固定种子随机 300 个 u32。"""
    rng = random.Random(2221)
    out: list[int] = []
    for _, s, e in _INTERVALS:
        out += [s, s + 1, e, e + 1, e + 2]
    out += [rng.randrange(2**32) for _ in range(300)]
    return out


def test_default_build_is_format3(tmp_path):
    """T40:缺省建表 = 格式 3(FORMAT = 3;CLI 没有 --format 旗子,
    缺省即生效,任务书 §3 第 1 条)。digest 名单跟登记处走。"""
    root = tmp_path / "seg"
    target, meta = _build_small_table(root)
    assert st.FORMAT == 3
    assert meta["format"] == 3
    assert meta["content_digest"] == st._seg_content_digest(target, st._FORMAT3_FILES)
    t = st.SegTable("v4", meta, target)
    try:
        assert t.format == 3
    finally:
        t.close()


def test_members_match_brute_truth(tmp_path):
    """判据 ①(T41 起对拍对象 = 暴力真值,格式 2 表已停读):成员面
    members 与逐源区间真值在全部探针地址上一致(位图行 ∪ 成员面)。"""
    t, _meta, _target = _built_pair(tmp_path)
    try:
        for a in _probe_addrs():
            assert t.members(a) == _brute_members(_NAMES, _INTERVALS, a), f"addr {a}"
    finally:
        t.close()


def test_build_family_writes_member_face_meta(tmp_path):
    """写侧接线:build_family 的 meta 带 format=3 与成员面三键,
    member_face_bytes 逐文件对得上 face 落盘字节数。"""
    _t, meta, target = _built_pair(tmp_path)
    assert meta["format"] == 3
    assert meta["n_rows"] >= 1 and meta["n_face_pages"] >= 1
    assert set(meta["member_face_bytes"]) == set(st._FORMAT3_FACE_FILES)
    for n in st._FORMAT3_FACE_FILES:
        assert (target / n).stat().st_size == meta["member_face_bytes"][n]


def test_row_pages_counter_and_member_table_untouched(tmp_path):
    """判据 ② 的计数器翼:每次成员面定位 row_pages +1(命中或未命中);
    旧 member_pages 计数器随格式 2 读路径一并删除(T41)。"""
    t, _meta, _target = _built_pair(tmp_path)
    a_hit = _INTERVALS[0][1]        # abuseipdb + dbip_city 段
    a_miss = _INTERVALS[0][2] + 5   # 紧邻之后的空段
    try:
        _ = t.members(a_hit)
        assert t.row_pages_read() == 1
        _ = t.members(a_miss)
        assert t.row_pages_read() == 2
        assert not hasattr(t, "member_pages_read")
    finally:
        t.close()


def test_format3_does_not_trigger_rebuild(tmp_path):
    """needs_rebuild:格式 3 表 → False(不触发重建);变异「分派漏 3」
    的钉子。"""
    from ipdb._sources import _lmdb

    root = tmp_path / "seg"
    target, meta = _build_small_table(root)
    _lmdb._write_staged(_lmdb.ptr_path(st.table_base("v4", root)), "1")
    assert st.needs_rebuild("v4", root) is False


def test_reader_rejects_formats_outside_supported(tmp_path):
    """判据 ③(T41,R3):meta.format 高于 FORMAT(4)或低于 FORMAT
    (旧格式 2)都 ValueError;格式 2 旧表 needs_rebuild 为真(排重建,
    重建完成前查询按族降级退回逐源直问;调用方 except 接线见
    test_segtable_lookup 的降级组)。"""
    from ipdb._sources import _lmdb

    root = tmp_path / "seg"
    target, meta = _build_small_table(root)
    base = st.table_base("v4", root)

    bad4 = dict(meta, format=4)
    with pytest.raises(ValueError, match="not supported"):
        st.SegTable("v4", dict(bad4), target)
    bad2 = dict(meta, format=2)
    with pytest.raises(ValueError, match="not supported"):
        st.SegTable("v4", dict(bad2), target)

    # 排重建:目录 meta 改成格式 2 → needs_rebuild True、load 冒泡 ValueError
    m = json.loads((target / "meta.json").read_text())
    m["format"] = 2
    (target / "meta.json").write_text(json.dumps(m, ensure_ascii=False) + "\n")
    _lmdb._write_staged(_lmdb.ptr_path(base), "1")
    assert st.needs_rebuild("v4", root) is True


def test_load_dispatches_format3(tmp_path, monkeypatch):
    """load() 回格式 3 表且读数正确(格式 > 3 → ValueError 冒泡,降级在
    调用方)。"""
    from ipdb import _paths
    from ipdb._sources import _lmdb

    root = tmp_path / "seg"
    target, meta = _build_small_table(root)
    monkeypatch.setattr(_paths, "data_dir", lambda: root)
    monkeypatch.setattr(st, "segtable_enabled", lambda: True)
    monkeypatch.setattr(st, "table_base", lambda fam, r: root / "base")
    monkeypatch.setattr(_lmdb, "read_ptr", lambda base: 7)
    monkeypatch.setattr(_lmdb, "env_dir", lambda base, epoch: target)
    t = st.load("v4", root)
    assert t is not None and t.format == 3
    a = _INTERVALS[0][1]
    ref = st.SegTable("v4", meta, target)
    try:
        assert t.members(a) == ref.members(a)
    finally:
        ref.close()
        t.close()
    monkeypatch.setattr(_lmdb, "env_dir", lambda base, epoch: target)
