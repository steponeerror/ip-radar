"""#1996 U2:磁盘键集视图。真键库走一遍「扫 → 外排 → 排序去重 → 采样」,
和测试注入的内存集合给出同一个答案。只经 main(...) 的关键字接缝注入,不 patch 私名;
直接调用 _DiskKeys 这类带下划线的名字是只读调用,不算 patch。"""
import heapq
import subprocess
import tempfile
from pathlib import Path

import lmdb
import pytest

from ipdb import _strkeys
from tests.core.test_key_replay_value_diff import _replay_same, key_replay  # noqa: F401 (fixture)

KEYS_S1 = [f"k{i:04d}.example" for i in range(450)]      # STRIDE 槽位 0 / 200 / 400
KEYS_S2 = ["k0000.example", "k0200.example", "zz.example",
           "é.example", "中.example", "A.example"]


class _Src:
    """keys_base() 只看 name / _data_dir / filename 三个属性,不用整套源对象。"""

    def __init__(self, name: str, data_dir: Path):
        self.name = name
        self._data_dir = data_dir
        self.filename = f"{name}.csv"
        self.has_keys = True


def _store(src: _Src, keys) -> None:
    """手工建一个格式 1 键库纪元(一个键一行),提交 ptr / .count。写法照
    test_strkeys_format2_read._make_store(fmt=1),只是键换成传进来的。"""
    base = _strkeys.keys_base(src)
    env = lmdb.open(str(base.parent / f"{base.name}.1"), map_size=1 << 24,
                    subdir=True, max_dbs=2)
    entries = sorted((_strkeys._db_key(k, 0), _strkeys._db_value(k, {"src": src.name}))
                     for k in keys)
    with env.begin(write=True) as txn:
        for k, v in entries:
            assert txn.put(k, v, append=True)
    env.sync(True)
    env.close()
    (base.parent / f"{base.name}.ptr").write_text("1\n")
    (base.parent / f"{base.name}.count").write_text(f"{len(keys)}\n")


def _two_sources(tmp_path):
    """建两个真键库,回 (源对象列表, 等价的内存键集 dict)。"""
    out, sets = [], {}
    for name, want in (("s1", KEYS_S1), ("s2", KEYS_S2)):
        d = tmp_path / name
        d.mkdir()
        src = _Src(name, d)
        _store(src, want)
        out.append(src)
        sets[name] = set(want)
    return out, sets


def _disk(tmp_path, key_replay, sources):
    work = tmp_path / "work"
    work.mkdir()
    return key_replay._DiskKeys.build(sources, work), work


def test_disk_keys_order_size_stride_counts_contains(tmp_path, key_replay):
    sources, _ = _two_sources(tmp_path)
    dk, work = _disk(tmp_path, key_replay, sources)
    try:
        assert dk.names() == ["s1", "s2"]
        assert dk.size("s1") == 450 and dk.size("nope") == 0
        for name, want in (("s1", sorted(set(KEYS_S1))), ("s2", sorted(set(KEYS_S2)))):
            # 含 é / 中 / 大写 A:LC_ALL=C 的字节序要和 Python 码点序一致
            assert list(dk.keys(name)) == want
            assert list(dk.stride(name)) == want[::key_replay.STRIDE]
        counts = dict(dk.counts(["s1", "s2"]))
        assert counts["k0000.example"] == 2 and counts["zz.example"] == 1
        assert dk.contains("s2", "é.example") and not dk.contains("s2", "nope.example")
        assert not dk.contains("nope", "k0000.example")   # 不在键集里的名字恒 False
    finally:
        dk.close()
    assert not (work / "s1.raw").exists()                 # 原始文件排完就删


def test_sample_from_disk_equals_sample_from_sets(tmp_path, key_replay):
    sources, sets = _two_sources(tmp_path)
    dk, _ = _disk(tmp_path, key_replay, sources)
    try:
        assert (key_replay._sample(sources, dk)
                == key_replay._sample(sources, key_replay._SetKeys(sets)))
    finally:
        dk.close()


def test_snapshot_bytes_same_with_injected_sets_and_real_stores(tmp_path, key_replay, monkeypatch):
    # 守护用例(U2 改前改后都绿):同一个假键库,注入 dict 和扫真库写出同一份快照
    sources, sets = _two_sources(tmp_path)
    monkeypatch.setattr(tempfile, "tempdir", str(tmp_path))   # 工作目录建在 tmp_path 下,好查清理
    out_sets, out_disk = tmp_path / "sets.json", tmp_path / "disk.json"
    kw = dict(sources=sources, epochs={"s1": 1, "s2": 1}, replay=_replay_same)
    assert key_replay.main(["--snapshot", str(out_sets)], keysets=sets, **kw) == 0
    assert key_replay.main(["--snapshot", str(out_disk)], keysets=None, **kw) == 0
    assert out_sets.read_bytes() == out_disk.read_bytes()
    assert list(tmp_path.glob("keyreplay-*")) == []           # 临时工作目录用完即删


def test_missing_sort_is_a_clear_error(tmp_path, key_replay, monkeypatch):
    sources, _ = _two_sources(tmp_path)
    (tmp_path / "nobin").mkdir()
    monkeypatch.setenv("PATH", str(tmp_path / "nobin"))
    work = tmp_path / "work"
    work.mkdir()
    with pytest.raises(SystemExit, match=r"GNU sort \(coreutils\) not found on PATH"):
        key_replay._DiskKeys.build(sources, work)
    assert not list(work.glob("*.raw"))                      # 失败时原始文件也清掉


def test_spill_refuses_nul_in_key(tmp_path, key_replay):
    with pytest.raises(ValueError, match="contains NUL"):
        key_replay._spill_keys(["a\x00b"], tmp_path / "x.raw")


def test_iter_records_refuses_unterminated_tail(tmp_path, key_replay):
    p = tmp_path / "x.sorted"
    p.write_bytes(b"a\0b\0c")
    with pytest.raises(ValueError, match="without NUL terminator"):
        list(key_replay._iter_records(p))
    p.write_bytes(b"a\0b\0c\0")
    assert list(key_replay._iter_records(p)) == [b"a", b"b", b"c"]


def test_run_counts_counts_streams_per_record(tmp_path, key_replay):
    merged = heapq.merge([b"a", b"b", b"z"], [b"a", b"z"], [b"z"])
    assert list(key_replay._run_counts(merged)) == [(b"a", 2), (b"b", 1), (b"z", 3)]


def test_no_ptr_source_is_an_empty_keyset(tmp_path, key_replay):
    # 无 ptr 的源(生产上 1 个)旧实现给空集合;磁盘视图要给 size 0、空文件
    sources, _ = _two_sources(tmp_path)
    d = tmp_path / "s3"
    d.mkdir()
    gone = _Src("s3", d)                                     # 不建库:没有 ptr
    dk, _ = _disk(tmp_path, key_replay, sources + [gone])
    try:
        assert dk.size("s3") == 0 and list(dk.keys("s3")) == []
        assert not dk.contains("s3", "k0000.example")
    finally:
        dk.close()


def test_failed_disk_build_removes_its_workdir(tmp_path, key_replay, monkeypatch):
    """sort 缺失 / 退非 0 时,_key_view 建到一半也要删掉临时目录。"""
    sources, _ = _two_sources(tmp_path)
    empty = tmp_path / "empty-bin"
    empty.mkdir()
    monkeypatch.setattr(tempfile, "tempdir", str(tmp_path))
    out = tmp_path / "out.json"

    monkeypatch.setenv("PATH", str(empty))          # sort 不存在
    with pytest.raises(SystemExit, match=r"GNU sort \(coreutils\) not found on PATH"):
        key_replay.main(["--snapshot", str(out)], keysets=None, sources=sources,
                        epochs={"s1": 1, "s2": 1}, replay=_replay_same)
    assert list(tmp_path.glob("keyreplay-*")) == []

    bad = empty / "sort"                             # sort 退非 0
    bad.write_text("#!/bin/sh\nexit 3\n")
    bad.chmod(0o755)
    with pytest.raises(subprocess.CalledProcessError):
        key_replay.main(["--snapshot", str(out)], keysets=None, sources=sources,
                        epochs={"s1": 1, "s2": 1}, replay=_replay_same)
    assert list(tmp_path.glob("keyreplay-*")) == []
