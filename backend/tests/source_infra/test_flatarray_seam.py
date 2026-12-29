"""扁平读接缝测试(#2195 N2;设计稿 §4.2 画法一:FlatReader 是纯优化件)。

勾选 flat_array 的测试源走 commit_dual_family 提交尾自动派生扁平件,
load() 后 query 逐字节同不勾选;删 .flat.ptr 重 load 行为不变;build
异常只告警、commit 返回值不变;_warm.flat_files 列四件且读后页常驻。
"""
import importlib.util
import mmap
import os
from pathlib import Path

from ipdb._source_base import Source
from ipdb._evidence import Evidence


class _FlatSource(Source):
    name = "flat_t"; filename = "flat_t.txt"; fields = ("is_x",)
    single_evidence = True
    flat_array = ("v4",)

    def harvest(self):
        yield "9.9.9.0/24", Evidence(verdict="malicious")
        yield "10.1.2.0/24", Evidence(verdict="suspicious")


class _PlainSource(_FlatSource):
    name = "plain_t"; filename = "plain_t.txt"
    flat_array = ()


def _make(cls, data_dir: Path):
    s = cls(data_dir)
    (data_dir / cls.filename).write_text("placeholder")
    n = s.rebuild()          # commit_dual_family 提交尾自动派生扁平件
    return s, n


def test_commit_hook_builds_and_query_matches_plain(tmp_path):
    """勾选源 rebuild 后扁平件就位;query 走扁平读,输出与不勾选源一致。"""
    from ipdb._sources import _flatarray
    fs, n = _make(_FlatSource, tmp_path)
    assert n == 2
    base = tmp_path / "flat_t.txt.lmdb"
    assert _flatarray.ptr_matches(base) is not None
    (tmp_path / "plain_data").mkdir()
    ps, _ = _make(_PlainSource, tmp_path / "plain_data")
    for ip in ("9.9.9.9", "10.1.2.3", "8.8.8.8"):
        assert fs.query(ip) == ps.query(ip)
    # 确认真走了扁平读(_flat4 非 None)
    assert fs._flat4 is not None
    assert ps._flat4 is None
    fs._reader.close(); ps._reader.close()


def test_delete_flat_ptr_reload_unchanged(tmp_path):
    """删 .flat.ptr 重 load:查询输出不变(回滚 = 删 .flat.ptr)。"""
    from ipdb._sources import _flatarray
    fs, _ = _make(_FlatSource, tmp_path)
    ips = ("9.9.9.9", "10.1.2.3", "8.8.8.8")
    before = {ip: fs.query(ip) for ip in ips}
    _flatarray.flat_ptr(tmp_path / "flat_t.txt.lmdb").unlink()
    assert fs.load() == 2
    assert fs._flat4 is None
    assert before == {ip: fs.query(ip) for ip in ips}
    fs._reader.close()


def test_commit_build_failure_leaves_return_unchanged(tmp_path, monkeypatch):
    """build 抛异常:commit_dual_family 只告警,返回值与 LMDB 状态不变。"""
    import ipdb._sources._flatarray as fa
    def _boom(*a, **k):
        raise RuntimeError("flat boom")
    monkeypatch.setattr(fa, "build", _boom)
    s = _FlatSource(tmp_path)
    (tmp_path / "flat_t.txt").write_text("placeholder")
    assert s.rebuild() == 2
    assert (tmp_path / "flat_t.txt.lmdb.ptr").exists()
    s.query("9.9.9.9")        # LMDB 路照常
    s._reader.close()


def test_load_zero_extra_syscalls_when_flat_off(tmp_path, monkeypatch):
    """评审 P0-1(#2195 N2):未勾选 flat_array 的源,load() 不得因扁平
    读多出任何目录扫描——iterdir 次数 = cleanup_stale 自身每 base 两遍
    (children 快照 + #1939 暂存件扫),v4/v6 共 4。旧 `.flat.<n>` 目录
    的清理并入同一次扫描(评审 P0-1 最小修法)。"""
    from pathlib import Path as _P
    ps, _ = _make(_PlainSource, tmp_path)
    ps._reader.close()
    base = tmp_path / "plain_t.txt.lmdb"
    old = tmp_path / f"plain_t.txt.lmdb.flat.{999999}"
    old.mkdir()
    live_stg = tmp_path / f"plain_t.txt.lmdb.flat.999999.new.{os.getpid()}"
    live_stg.mkdir()
    calls = {"iterdir": 0}
    real_iterdir = _P.iterdir

    def counting_iterdir(self):
        calls["iterdir"] += 1
        return real_iterdir(self)

    monkeypatch.setattr(_P, "iterdir", counting_iterdir)
    ps.load()
    assert calls["iterdir"] == 4
    assert not old.exists()                  # 旧扁平纪元顺带清掉
    assert live_stg.exists()                 # 活 pid 暂存跳过(#2001 同律)


# ── _warm.flat_files 接缝(常驻读数用 scripts/bench_query_speed 的
# mincore 探法,spec_from_file_location 加载,tests/core/test_bench_lookup.py 同款)──

_SCRIPT = Path(__file__).resolve().parents[3] / "scripts" / "bench_query_speed.py"
_BENCH: dict = {}


def _bench_helpers():
    if not _BENCH:
        spec = importlib.util.spec_from_file_location("bench_query_speed", _SCRIPT)
        mod = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(mod)
        _BENCH["mod"] = mod
    return _BENCH["mod"]


def test_warm_flat_files_resident(tmp_path):
    """_warm.flat_files 列四件;warm_files(keep=) 普通读后页常驻 ≥ 0.9
    (keep 口径 = 读后不 DONTNEED)。"""
    from ipdb import _warm
    fs, _ = _make(_FlatSource, tmp_path)
    files = _warm.flat_files([fs])
    assert len(files) == 4
    _warm._KEEP.clear()
    _warm._KEEP.update(files)          # keep 口径 = 读后不 DONTNEED
    try:
        read, nbytes, _dt = _warm.warm_files(files, threads=4)
    finally:
        _warm._KEEP.clear()
    assert read == 4 and nbytes > 0
    helpers = _bench_helpers()
    page = mmap.PAGESIZE
    total = resident = 0
    for p in files:
        m = helpers._mincore_resident_map(p)
        assert m is not None, f"mincore unavailable for {p}"
        total += p.stat().st_size
        resident += sum(m) * page
    assert total > 0 and resident / total >= 0.9
    fs._reader.close()
