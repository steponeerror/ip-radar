"""#631 「找 v4 活动库文件」单点函数(ipdb._sources._lmdb.active_v4_data_files)
测试。

缓存盘保温(ipdb._warm.v4_data_files)与量盘命令(ipdb._disk_tier.
_v4_db_files)原先各写一遍「源 → _lmdb_base → read_ptr → 纪元目录 →
data.mdb」,收拢到 _lmdb.active_v4_data_files(#631)。本文件钉该单点:
有库/无 _lmdb_base 的取舍、路径与大小、read_ptr 抛错不炸、缺省
sources 走全源注册表。两边调用方行为不变的证据 = 改前/改后在主检出
真数据上函数输出逐字节相同(dev/631-before.json / dev/631-after.json)。
"""
import pytest

from ipdb._sources import _lmdb


class _FakeSource:
    """源形状的假对象:只带单点函数用到的两个字段(同 test_ssd_cache_warm)。"""

    def __init__(self, name, base):
        self.name = name
        self._lmdb_base = base


def _make_source(tmp_path, name, *, with_ptr=True, epoch=7, with_data=True):
    """目录形状:<name>.lmdb.ptr + <name>.lmdb.<epoch>/data.mdb(同
    test_ssd_cache_warm 的合成夹具;函数只读 ptr 文本与 stat,不开真
    LMDB env)。"""
    base = tmp_path / f"{name}.lmdb"
    env = tmp_path / f"{name}.lmdb.{epoch}"
    env.mkdir()
    if with_data:
        (env / "data.mdb").write_bytes(b"\0" * 2048)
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


def test_ptr_none_and_missing_data_skipped(tmp_path):
    no_ptr = _make_source(tmp_path, "noptr", with_ptr=False)   # 没建过库
    no_data = _make_source(tmp_path, "nodata", with_data=False)  # data.mdb 缺
    assert _lmdb.active_v4_data_files([no_ptr, no_data]) == []


def test_default_sources_is_registry_all_sources(tmp_path, monkeypatch):
    """缺省 sources = ipdb._registry.sources()(全源,非 enabled 子集);
    桩注册表验证,不真发现源。"""
    s = _make_source(tmp_path, "z", epoch=5)
    import ipdb._registry as reg
    monkeypatch.setattr(reg, "sources", lambda: [s])
    assert _lmdb.active_v4_data_files() == [
        (tmp_path / "z.lmdb.5" / "data.mdb", 2048)]
