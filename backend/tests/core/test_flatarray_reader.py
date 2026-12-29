"""FlatReader / build / 清理单测(#2195 N2 原型;设计稿 §4.2 画法一)。

两份小库各验一遍「逐键等于 LMDB」:不相交字典化(intern_payloads 缺省
True,行 = 键 + payloads 子库)与不相交内联(intern_payloads=False,行
内嵌载荷);再加 ptr 守卫、旧纪元清理与 .count 断言。
"""
import os
from pathlib import Path

import json

import pytest

from ipdb._source_base import Source
from ipdb._sources import _flatarray
from ipdb._sources._lmdb import (
    read_ptr, read_disjoint_flag, ip_to_int, cleanup_stale, drop_staging)
from ipdb._evidence import Evidence


class _DictSource(Source):
    name = "t"; filename = "t.txt"; fields = ("is_x",)
    single_evidence = True

    def harvest(self):
        yield "9.9.9.0/24", Evidence(verdict="malicious")
        yield "10.1.2.0/24", Evidence(verdict="suspicious")
        yield "11.0.0.0/24", Evidence(verdict="benign")


class _InlineSource(_DictSource):
    name = "ti"; filename = "ti.txt"
    intern_payloads = False


class _NestedSource(_DictSource):
    name = "tn"; filename = "tn.txt"

    def harvest(self):
        yield "10.0.0.0/8", Evidence(verdict="malicious")
        yield "10.1.0.0/16", Evidence(verdict="suspicious")   # 嵌套 → flag 0


def _make_source(cls, data_dir: Path):
    s = cls(data_dir)
    (data_dir / cls.filename).write_text("placeholder")
    s.rebuild()
    s._reader.close()          # rebuild 后立刻关 env,避免同进程双开
    return s


def _hit_cases():
    # 纯命中 IP 元组(P1-2,评审 r3:旧版每项带区间末址 last、循环从不读,
    # 注释辩解同删);区间外 miss 用例见测试体里的 8.8.8.8。
    return ("9.9.9.9", "10.1.2.3", "11.0.0.7")


@pytest.mark.parametrize("cls", [_DictSource, _InlineSource],
                         ids=["dict", "inline"])
def test_flat_lookup_equals_query_per_key(tmp_path, cls):
    """不相交两布局(字典化 / 内联):FlatReader 命中/未命中输出与
    SourceBase.query(LMDB 路)逐值一致。"""
    s = _make_source(cls, tmp_path)
    base = tmp_path / (cls.filename + ".lmdb")
    epoch = read_ptr(base)
    assert read_disjoint_flag(base, epoch) is True
    d = _flatarray.build(base, source_name=cls.name)
    assert d is not None
    assert _flatarray.read_flat_ptr(base) == epoch
    r = _flatarray.FlatReader(d)
    try:
        for ip in _hit_cases():
            ev = r.lookup(ip_to_int(ip))
            assert ev is not None
            assert ev == s.query(ip)            # LMDB 路同值
        # 评审 P1-7:end 端点不随 lookup 返回;区间内命中(上面三例)
        # 与区间外 miss(下面 8.8.8.8)各一档,合盖范围判定。
        assert r.lookup(ip_to_int("8.8.8.8")) is None
        assert s.query("8.8.8.8") == {}
    finally:
        r.close()


def test_ptr_mismatch_or_missing_file_falls_back(tmp_path):
    """.flat.ptr 不同纪元 / 目录缺件 → ptr_matches None → open_reader None
    (读侧退 LMDB,纯优化件)。"""
    s = _make_source(_DictSource, tmp_path)
    base = tmp_path / "t.txt.lmdb"
    d = _flatarray.build(base, source_name="t")
    assert d is not None
    assert _flatarray.open_reader(base) is not None
    _flatarray.flat_ptr(base).write_text("999999")
    assert _flatarray.ptr_matches(base) is None
    assert _flatarray.open_reader(base, source_name="t") is None
    (d / "payloads.bin").unlink()
    _flatarray.flat_ptr(base).write_text(str(read_ptr(base)))
    assert _flatarray.ptr_matches(base) is None
    s._reader.close()


def test_nested_lib_not_built(tmp_path):
    """disjoint 标志非 1(嵌套库)build 返 None,不落任何扁平件。"""
    s = _make_source(_NestedSource, tmp_path)
    base = tmp_path / "tn.txt.lmdb"
    epoch = read_ptr(base)
    assert read_disjoint_flag(base, epoch) is False
    assert _flatarray.build(base, source_name="tn") is None
    assert not list(tmp_path.glob("tn.txt.lmdb.flat*"))
    s._reader.close()


def test_build_raises_on_count_mismatch(tmp_path):
    """记录数 ≠ .count sidecar → build 抛(宁停不静,写侧丢行红线)。"""
    s = _make_source(_DictSource, tmp_path)
    base = tmp_path / "t.txt.lmdb"
    assert _flatarray.build(base, source_name="t") is not None
    (tmp_path / "t.txt.lmdb.count").write_text("2")
    _flatarray.flat_ptr(base).unlink()   # P2-1:同纪元五件齐会先跳过,拆掉 ptr 才走到计数断言
    with pytest.raises(AssertionError, match=r"rows=3 != \.count=2"):
        _flatarray.build(base, source_name="t")


def test_cleanup_stale_and_drop_staging_handle_flat_dirs(tmp_path):
    """评审 P0-1 改后口径:_lmdb.cleanup_stale 的既有 children 扫描顺带
    处理扁平目录(旧纪元删、当前纪元留、死 pid 暂存删、活 pid 暂存跳);
    _lmdb.drop_staging 不探活。已无 _flatarray.prune_stale。"""
    s = _make_source(_DictSource, tmp_path)
    base = tmp_path / "t.txt.lmdb"
    epoch = read_ptr(base)
    d = _flatarray.build(base, source_name="t")
    assert d is not None
    old = tmp_path / f"t.txt.lmdb.flat.{epoch - 1}"
    old.mkdir()
    dead_stg = tmp_path / f"t.txt.lmdb.flat.{epoch}.new.99999"
    dead_stg.mkdir()
    live_stg = tmp_path / f"t.txt.lmdb.flat.{epoch}.new.{os.getpid()}"
    live_stg.mkdir()
    cleanup_stale(base)
    assert not old.exists()
    assert not dead_stg.exists()
    assert live_stg.exists()                    # 活 pid 跳过(#2001 同律)
    assert d.exists()                           # 当前纪元不动
    live_stg.rmdir()
    assert drop_staging(base) == 0
    dead_stg.mkdir()
    assert drop_staging(base) == 1
    assert not dead_stg.exists()
    s._reader.close()


def test_build_out_writes_no_ptr(tmp_path):
    """评审 P1-4:out= 指定落点(如服务器 :ro 数据卷)时不写 .flat.ptr,
    落点 meta.json 带源名与纪元。"""
    s = _make_source(_DictSource, tmp_path)
    base = tmp_path / (_DictSource.filename + ".lmdb")
    epoch = read_ptr(base)
    out = tmp_path / "flatout"
    d = _flatarray.build(base, source_name=_DictSource.name, out=out)
    assert d == out
    assert out.exists() and (out / _flatarray.META).exists()
    meta = json.loads((out / _flatarray.META).read_text())
    assert meta["source"] == _DictSource.name
    assert meta["epoch"] == epoch
    assert not _flatarray.flat_ptr(base).exists()


def test_build_same_epoch_skip(tmp_path):
    """评审 P2-1:同纪元且五件齐(含 meta)→ build 直接跳过,不重派生。"""
    s = _make_source(_DictSource, tmp_path)
    base = tmp_path / (_DictSource.filename + ".lmdb")
    d1 = _flatarray.build(base, source_name=_DictSource.name)
    mtime = (d1 / _flatarray._RECORDS).stat().st_mtime_ns
    d2 = _flatarray.build(base, source_name=_DictSource.name)
    assert d2 == d1
    assert (d1 / _flatarray._RECORDS).stat().st_mtime_ns == mtime


def test_flat_meta_size_mismatch_raises(tmp_path):
    """评审 P2-3:四件实际字节数与 meta.json 对不上 → FlatReader 抛
    ValueError;open_reader 接住(含 KeyError)返 None 走 LMDB。"""
    s = _make_source(_DictSource, tmp_path)
    base = tmp_path / (_DictSource.filename + ".lmdb")
    d = _flatarray.build(base, source_name=_DictSource.name)
    with open(d / _flatarray._PAYLOADS, "ab") as f:
        f.write(b"junk")                       # 尾部追加 → 尺寸漂移
    with pytest.raises(ValueError):
        _flatarray.FlatReader(d)
    r = _flatarray.open_reader(base, source_name=_DictSource.name)
    assert r is None
    # meta 缺行 → KeyError 同样被 open_reader 接住
    meta = json.loads((d / _flatarray.META).read_text())
    del meta["bytes"][_flatarray._SPARSE]
    (d / _flatarray.META).write_text(json.dumps(meta))
    with pytest.raises(KeyError):
        _flatarray.FlatReader(d)
    assert _flatarray.open_reader(base, source_name=_DictSource.name) is None


def test_build_empty_meta_rederives(tmp_path):
    """评审 P2-1(r3,OCR-2208-2):META 截成 0 字节(断电残局:目录项已
    落、内容空)再 build → 不提前返回,重派生(行数与载荷数应与首建
    meta 一致),修好的 META 可被 FlatReader 读。"""
    s = _make_source(_DictSource, tmp_path)
    base = tmp_path / (_DictSource.filename + ".lmdb")
    d1 = _flatarray.build(base, source_name=_DictSource.name)
    meta1 = json.loads((d1 / _flatarray.META).read_text())
    (d1 / _flatarray.META).write_text("")      # 截断残局
    d2 = _flatarray.build(base, source_name=_DictSource.name)
    assert d2 == d1
    meta2 = json.loads((d2 / _flatarray.META).read_text())
    assert meta2["rows"] == meta1["rows"]
    assert meta2["payloads"] == meta1["payloads"]
    r = _flatarray.open_reader(base, source_name=_DictSource.name)
    assert r is not None
    r.close()
    s._reader.close()
