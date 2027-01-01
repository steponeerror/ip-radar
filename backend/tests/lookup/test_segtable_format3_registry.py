"""格式 3 登记处钉子(T39,#2221/#2322):文件清单常量逐文件钉死。

清单是 digest 名单(cmd_verify 的仓内唯一消费方);漏一件或多一件都会
静默破坏摘要口径,逐字面钉住。写侧脱钩即红的钉子在
test_format3_writer_files_match_registry(T39 一审 P1-A ④)。
"""
from ipdb import _segtable

_FACE_FILES = ("strec.bin", "rows.bin", "rows.off", "blk.off")
_AXIS_COMMON = ("sparse.idx", "enrich.u8")


def test_format3_files_v4():
    assert _segtable._FORMAT3_FILES == ("starts.u32",) + _AXIS_COMMON + _FACE_FILES


def test_format3_files_v6():
    assert _segtable._FORMAT3_FILES_V6 == (
        "starts.hi.u64", "starts.lo.u64") + _AXIS_COMMON + _FACE_FILES


def test_format3_replaces_member_table_files():
    # 成员面四件在名单里;旧成员表三件与 sbloom 随格式 2 读路径删除(T41)
    for f in ("members.u16", "tseg.u32", "toff.u32"):
        assert f not in _segtable._FORMAT3_FILES
        assert f not in _segtable._FORMAT3_FILES_V6
    for f in _FACE_FILES:
        assert f in _segtable._FORMAT3_FILES
        assert f in _segtable._FORMAT3_FILES_V6


def test_format3_no_sbloom():
    # 段布隆由存在位图取代(设计稿 §3 表 F),过渡期目录里暂留、T41 删,
    # 但不进 digest 名单(T39 一审 P2-A)
    assert "sbloom.bin" not in _segtable._FORMAT3_FILES
    assert "sbloom.bin" not in _segtable._FORMAT3_FILES_V6


def test_format3_writer_files_match_registry(tmp_path):
    # 写侧与登记处脱钩即红(T39 一审 P1-A ④):write_member_face 的产物
    # 目录文件名集合 == 登记处去掉格式 2 轴侧件后的差集(写器不写轴件)。
    import numpy as np

    from ipdb import _memberface

    tseg = np.array([0, 5, 1024, 2000], dtype="<u4")
    toff = np.array([0, 1, 2, 3, 4], dtype="<u4")
    members = np.array([0, 1, 0, 2], dtype="<u2")
    _memberface.write_member_face(tseg, toff, members, 2048, tmp_path)
    got = {p.name for p in tmp_path.iterdir() if p.is_file()}
    expected_v4 = set(_segtable._FORMAT3_FILES) - {
        "starts.u32", "sparse.idx", "enrich.u8"}
    expected_v6 = set(_segtable._FORMAT3_FILES_V6) - {
        "starts.hi.u64", "starts.lo.u64", "sparse.idx", "enrich.u8"}
    assert got == expected_v4 == expected_v6
    assert "sbloom.bin" not in got
