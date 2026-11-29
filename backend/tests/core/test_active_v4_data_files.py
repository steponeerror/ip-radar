"""#631 「找 v4 活动库文件」单点函数(ipdb._sources._lmdb.active_v4_data_files)
测试。

缓存盘保温(ipdb._warm.v4_data_files)与量盘命令(ipdb._disk_tier.
_v4_db_files)原先各写一遍「源 → _lmdb_base → read_ptr → 纪元目录 →
data.mdb」,收拢到 _lmdb.active_v4_data_files(#631)。本文件钉该单点:
有库/无 _lmdb_base 的取舍、路径与大小、按源名排序、read_ptr 抛错不
炸、ptr 为 None 与 data.mdb 缺失两种跳过各打的日志、只收 v4(v6 库
不收)、sources 必填,以及真执行 _disk_tier._v4_db_files 的「实际占
用优先」排序。两边调用方行为不变的证据 = 改前/改后在主检出真数据上
函数输出逐字节相同(dev/631-before.json / dev/631-after.json,不入库
的本地件)。
"""
import logging
import os

import pytest

from ipdb._sources import _lmdb


class _FakeSource:
    """源形状的假对象:只带单点函数用到的两个字段(同 test_ssd_cache_warm)。"""

    def __init__(self, name, base, lmdb6_base=None):
        self.name = name
        self._lmdb_base = base
        self._lmdb6_base = lmdb6_base


def _make_source(tmp_path, name, *, with_ptr=True, epoch=7, with_data=True,
                 size=2048):
    """目录形状:<name>.lmdb.ptr + <name>.lmdb.<epoch>/data.mdb(同
    test_ssd_cache_warm 的合成夹具;函数只读 ptr 文本与 stat,不开真
    LMDB env)。"""
    base = tmp_path / f"{name}.lmdb"
    env = tmp_path / f"{name}.lmdb.{epoch}"
    env.mkdir()
    if with_data:
        (env / "data.mdb").write_bytes(b"\0" * size)
    if with_ptr:
        (tmp_path / f"{name}.lmdb.ptr").write_text(f"{epoch}\n")
    return _FakeSource(name, base)


def test_returns_only_source_with_db_path_and_size(tmp_path):
    has_db = _make_source(tmp_path, "b_has", epoch=9)
    no_base = _FakeSource("a_nolmdb", None)        # 无 _lmdb_base:跳过
    files = _lmdb.active_v4_data_files([no_base, has_db])
    assert files == [(tmp_path / "b_has.lmdb.9" / "data.mdb", 2048)]


def test_sorted_by_source_name(tmp_path):
    b = _make_source(tmp_path, "bbb", epoch=1)
    a = _make_source(tmp_path, "aaa", epoch=2)
    files = _lmdb.active_v4_data_files([b, a])
    assert [p.parent.name for p, _ in files] == ["aaa.lmdb.2", "bbb.lmdb.1"]


def test_read_ptr_raise_skips_source_no_crash(tmp_path, monkeypatch):
    s = _make_source(tmp_path, "boom", epoch=3)

    def _boom(base):
        raise RuntimeError("ptr read exploded")

    monkeypatch.setattr(_lmdb, "read_ptr", _boom)
    assert _lmdb.active_v4_data_files([s]) == []


def test_ptr_none_and_missing_data_skipped(tmp_path, caplog):
    """两种跳过各打一行日志:ptr 为 None 打 debug(「no ptr」),
data.mdb 缺失静默跳过。去掉「if epoch is None: continue」的变异体:
ptr 为 None 走到拼纪元路径、stat 失败静默,「no ptr」行消失,本用例
红。"""
    no_ptr = _make_source(tmp_path, "noptr", with_ptr=False)   # 没建过库
    no_data = _make_source(tmp_path, "nodata", with_data=False)  # data.mdb 缺
    with caplog.at_level(logging.DEBUG, logger="ipdb._sources._lmdb"):
        assert _lmdb.active_v4_data_files([no_ptr, no_data]) == []
    msgs = [r.getMessage() for r in caplog.records]
    assert any("noptr" in m and "no ptr" in m for m in msgs)
    assert not any("nodata" in m for m in msgs)


def test_v6_library_not_collected(tmp_path):
    """只收 v4:v6 库在 _lmdb6_base(<name>.v6.lmdb.<epoch>/),不经
    active_v4_data_files——只有 v6 库的源不进结果;两库都有的源只回
    v4 那份。变异「顺手也收 _lmdb6_base」:本用例红。"""
    six_env = tmp_path / "onlysix.v6.lmdb.4"
    six_env.mkdir()
    (six_env / "data.mdb").write_bytes(b"\0" * 2048)
    (tmp_path / "onlysix.v6.lmdb.ptr").write_text("4\n")
    only_six = _FakeSource("onlysix", None,
                           lmdb6_base=tmp_path / "onlysix.v6.lmdb")
    assert _lmdb.active_v4_data_files([only_six]) == []

    both = _make_source(tmp_path, "fam", epoch=3)
    both._lmdb6_base = tmp_path / "fam.v6.lmdb"
    assert _lmdb.active_v4_data_files([both]) == [
        (tmp_path / "fam.lmdb.3" / "data.mdb", 2048)]


def test_sources_parameter_is_required():
    """sources 必填:不传参报 TypeError(存储模块不认识注册表)。"""
    with pytest.raises(TypeError):
        _lmdb.active_v4_data_files()


def test_v4_db_files_prefers_actual_usage_over_nominal(tmp_path, monkeypatch):
    """真执行 _disk_tier._v4_db_files(排序键 = 实际占用 st_blocks*512,
    不是名义大小):大而稀疏(truncate 出来、几乎不占块)排在小而实之
    后,limit 截断生效。钉住 cands 元组顺序 (size, used, p):写成
    (used, size, p) 时排序退回名义大小,稀疏的排前头,本用例红。"""
    import ipdb._registry as reg

    from ipdb import _disk_tier as dt

    dense = _make_source(tmp_path, "dense", epoch=1, size=256 * 1024)  # 小而实
    sparse_env = tmp_path / "sparse.lmdb.2"                            # 大而稀疏
    sparse_env.mkdir()
    (sparse_env / "data.mdb").write_bytes(b"")
    os.truncate(sparse_env / "data.mdb", 4 * 1024 * 1024)
    (tmp_path / "sparse.lmdb.ptr").write_text("2\n")
    sparse = _FakeSource("sparse", tmp_path / "sparse.lmdb")

    monkeypatch.setattr(reg, "enabled_sources", lambda: [dense, sparse])
    dense_path = tmp_path / "dense.lmdb.1" / "data.mdb"
    sparse_path = tmp_path / "sparse.lmdb.2" / "data.mdb"
    assert dt._v4_db_files(limit=2, blocks=1) == [dense_path, sparse_path]
    assert dt._v4_db_files(limit=1, blocks=1) == [dense_path]
