"""格式 3 登记处钉子(T39,#2221/#2322):文件清单常量逐文件钉死。

清单是 digest 与逐文件 fsync 的唯一名单(裸引用审计的分派锚点),
漏一件或多一件都会静默破坏摘要口径,逐字面钉住。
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
