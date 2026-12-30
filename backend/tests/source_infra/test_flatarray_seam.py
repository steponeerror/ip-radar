"""扁平读接缝测试(#2195 N2;设计稿 §4.2 画法一:FlatReader 是纯优化件)。

勾选 flat_array 的测试源走 commit_dual_family 提交尾自动派生扁平件,
load() 后 query 逐字节同不勾选;删 .flat.ptr 重 load 行为不变;build
异常只告警、commit 返回值不变;_warm.flat_files 列四件且读后页常驻。
"""
import importlib.util
import mmap
import os
from pathlib import Path

import pytest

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


def test_commit_build_failure_resets_flat_slot(tmp_path, monkeypatch):
    """评审 P0-2:提交尾 build 期间与抛错后,扁平槽都是 None——期间
    不得拿旧纪元扁平件答查询(答案旧纪元),失败后也不得残留旧读槽。"""
    import ipdb._sources._flatarray as fa
    fs, _ = _make(_FlatSource, tmp_path)
    assert fs._flat4 is not None          # 第一轮已接上旧纪元读槽
    states = {}

    def spy_build(*a, **k):
        states["during"] = fs._flat4
        raise RuntimeError("flat boom")

    monkeypatch.setattr(fa, "build", spy_build)
    fs.rebuild()                          # 第二轮 → 新纪元
    assert states["during"] is None
    assert fs._flat4 is None
    assert fs.query("9.9.9.9") == [{"verdict": "malicious"}]  # LMDB 路照常
    fs._reader.close()


def test_commit_swap_clears_flat_slot_same_stack(tmp_path):
    """评审 P0-3(r2):换槽回调里扁平槽必须已清——LMDB 槽切到新纪元那
    一刻 _flat4 就得是 None,不许等 rebuild_dual_family 返回才清(中间
    窗口 = v4 提交尾余段 + 整条 v6 腿,旧纪元扁平件照常答查询)。"""
    fs, _ = _make(_FlatSource, tmp_path)
    assert fs._flat4 is not None          # 第一轮已接上旧纪元读槽
    seen = []
    real = type(fs)._set_reader4

    def spy(self, env, disjoint):
        seen.append(self._flat4)          # 换槽那一刻的扁平槽
        real(self, env, disjoint)

    type(fs)._set_reader4 = spy
    try:
        fs._path.write_text("placeholder")   # bump raw mtime → 两族都重跑
        fs.rebuild()                      # 第二轮 → 新纪元
    finally:
        type(fs)._set_reader4 = real
    assert seen and seen[-1] is None
    fs._reader.close()


def test_v6_leg_abort_leaves_flat_slot_cleared(tmp_path):
    """评审 P0-3(r2):v6 腿弃提交(异常穿出 rebuild_dual_family)时,
    扁平槽已在 v4 提交回调里清掉,不残留旧纪元读槽;query 退 LMDB 照常答。"""
    fs, _ = _make(_FlatSource, tmp_path)
    assert fs._flat4 is not None
    fs._path.write_text("placeholder")    # bump raw mtime → v6 腿也重跑(两族都要建)

    def boom(self, env, disjoint):
        raise RuntimeError("v6 leg abort")

    real = type(fs)._set_reader6
    type(fs)._set_reader6 = boom
    try:
        with pytest.raises(RuntimeError, match="v6 leg abort"):
            fs.rebuild()
    finally:
        type(fs)._set_reader6 = real
    assert fs._flat4 is None
    assert fs.query("9.9.9.9") == [{"verdict": "malicious"}]  # LMDB 路照常
    fs._reader.close()


def test_load_body_resets_flat_slot_before_reader_swap(tmp_path, monkeypatch):
    """评审 P0-2:_load_body 里 open_reader 解析前扁平槽必须已置 None——
    不许留「新 LMDB 纪元配旧扁平件」的窗口。"""
    import ipdb._sources._flatarray as fa
    fs, _ = _make(_FlatSource, tmp_path)
    old_reader = fs._flat4
    assert old_reader is not None
    seen = {}
    real_open = fa.open_reader

    def spy_open(*a, **k):
        seen["at_call"] = fs._flat4
        return real_open(*a, **k)

    monkeypatch.setattr(fa, "open_reader", spy_open)
    fs.load()
    assert seen["at_call"] is None
    assert fs._flat4 is not old_reader
    fs._reader.close()


def test_query_epoch_gone_clears_flat_slot(tmp_path, monkeypatch):
    """评审 P0-2:query() 的「纪元消失」分支(ptr 没了、重开拿不到)清
    _pair4 也要清 _flat4——否则旧扁平 mmap 继续答旧纪元。"""
    import lmdb as _lmdb_mod
    import ipdb._sources._base as base_mod
    from ipdb._sources._lmdb import read_ptr

    class _GoneReopen(_FlatSource):
        """重开恒失败(纪元消失分支的测试缝:子类覆写,不 patch 私名)。"""

        def _reopen_after_fault(self, base):
            return None, None, None

    fs, _ = _make(_GoneReopen, tmp_path)
    epoch = read_ptr(tmp_path / "flat_t.txt.lmdb")
    assert fs._flat4 is not None
    fs._flat4.lookup = lambda ip_int: (_ for _ in ()).throw(
        ValueError("flat gone"))      # 扁平路先异常退 LMDB,再撞纪元消失
    monkeypatch.setattr(base_mod, "lookup",
                        lambda *a, **k: (_ for _ in ()).throw(
                            _lmdb_mod.Error("env gone")))
    assert fs.query("9.9.9.9") == {}      # 纪元没了 = 空结果
    assert fs._flat4 is None
    if fs._reader is not None:            # 纪元消失分支连 reader 槽一起清
        fs._reader.close()


def test_query_flat_read_error_falls_back_once(tmp_path, monkeypatch, caplog):
    """评审 P0-2 + P2-2:扁平读异常(含 struct.error)退 LMDB、清槽只
    告警一次;后续查询直接走 LMDB 不再触发扁平路径。"""
    import struct
    import logging
    fs, _ = _make(_FlatSource, tmp_path)
    assert fs._flat4 is not None

    def boom(ip_int):
        raise struct.error("unpack requires a buffer of 12 bytes")

    fs._flat4.lookup = boom
    with caplog.at_level(logging.WARNING):
        assert fs.query("9.9.9.9") == [{"verdict": "malicious"}]
        assert fs.query("9.9.9.9") == [{"verdict": "malicious"}]
    assert fs._flat4 is None
    warnings = [r for r in caplog.records if r.levelno == logging.WARNING
                and "flat read failed" in r.getMessage()]
    assert len(warnings) == 1             # 只告警一次(槽已清,不再走扁平)
    fs._reader.close()


def test_flat_reader_active_log_line(tmp_path, caplog):
    """评审 P1-5:扁平读接上时打一行
    `flat reader active source=<名> family=v4 epoch=<n>`。"""
    import logging
    from ipdb._sources._lmdb import read_ptr
    with caplog.at_level(logging.INFO):
        fs, _ = _make(_FlatSource, tmp_path)
    epoch = read_ptr(tmp_path / "flat_t.txt.lmdb")
    hits = [r for r in caplog.records
            if r.levelno == logging.INFO
            and f"flat reader active source=flat_t family=v4 epoch={epoch}"
            in r.getMessage()]
    assert hits
    fs._reader.close()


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
    read, nbytes, _dt = _warm.warm_files(files, threads=4, keep=set(files))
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


def test_production_sources_not_opted_in():
    """钉:dbip_city / geolite_city / rir_delegated 当前不带 flat_array 属性。

    出处:2026-12-30 所有者裁决(docs/reports/2026-12-29-scale-1000/
    rulings-2026-12-30-1021.md Q4=(a))——扁平读原型代码合入,但三个源
    暂不勾选,冷查真实收益在服务器机械盘上量到之后再启用。勾选回来
    前先撤掉本条或改写出处。
    """
    import importlib
    mods = ("dbip_city", "geolite_city", "rir_delegated")
    for m in mods:
        mod = importlib.import_module(f"ipdb._sources.{m}")
        cls = next(obj for obj in vars(mod).values()
                   if isinstance(obj, type)
                   and obj.__module__ == mod.__name__
                   and obj.__name__.endswith("Source"))
        assert "flat_array" not in cls.__dict__, (
            f"{cls.__name__} 带了 flat_array;启用须经所有者裁决 "
            "(rulings-2026-12-30-1021.md Q4)"
        )
    # 全量钉(review-2208-r5 R5-4):遍历 ipdb._sources 全部模块,断言
    # 除 SourceBase 外没有任何类的 __dict__ 带 flat_array——堵「第四个
    # 源加属性」「子类继承后注册」两个绕过口子(实例赋值不追:现在没有
    # 实例,追它要实例化全部源)。pkgutil.iter_modules 是标准库;源发现
    # (discover_sources)按 data_dir 文件走,不适用这里,故不复用。
    import pkgutil
    import ipdb._sources as pkg
    for m in pkgutil.iter_modules(pkg.__path__):
        mod = importlib.import_module(f"ipdb._sources.{m.name}")
        for obj in vars(mod).values():
            if (isinstance(obj, type) and obj.__name__ != "SourceBase"
                    and "flat_array" in obj.__dict__):
                raise AssertionError(
                    f"{obj.__name__} 在 __dict__ 带 flat_array;"
                    "启用须经所有者裁决 (rulings-2026-12-30-1021.md Q4)"
                )


def test_build_by_name_unopted_source_with_out(tmp_path, monkeypatch):
    """CLI build 按名字取源,不按勾选过滤(review-2208-r5 R5-1):
    未勾选源带 --out 退 0、扁平件落在 --out、不写 .flat.ptr。
    """
    from ipdb._sources import _flatarray
    import ipdb._registry as reg

    class _UnoptedSource(Source):
        name = "unopted_t"; filename = "unopted_t.txt"; fields = ("is_x",)
        single_evidence = True

        def harvest(self):
            yield "9.9.9.0/24", Evidence(verdict="malicious")

    s, _ = _make(_UnoptedSource, tmp_path)
    monkeypatch.setattr(reg, "enabled_sources", lambda: [s])
    out = tmp_path / "out"
    rc = _flatarray.main(["build", "--source", "unopted_t",
                          "--out", str(out)])
    assert rc == 0, f"build 未勾选源带 --out 应退 0,实际 {rc}"
    assert (out / _flatarray.META).exists()
    assert _flatarray.flat_ptr(s._lmdb_base) is None or not \
        _flatarray.flat_ptr(s._lmdb_base).exists()
    s._reader.close()


def test_build_unopted_source_without_out_rejected(tmp_path, monkeypatch):
    """未勾选源不带 --out 拒绝:不写 .flat.ptr、不动数据卷(R5-1)。"""
    from ipdb._sources import _flatarray
    import ipdb._registry as reg

    class _Unopted2Source(Source):
        name = "unopted2_t"; filename = "unopted2_t.txt"; fields = ("is_x",)
        single_evidence = True

        def harvest(self):
            yield "9.9.9.0/24", Evidence(verdict="malicious")

    s, _ = _make(_Unopted2Source, tmp_path)
    monkeypatch.setattr(reg, "enabled_sources", lambda: [s])
    rc = _flatarray.main(["build", "--source", "unopted2_t"])
    assert rc != 0
    assert _flatarray.flat_ptr(s._lmdb_base) is None or not \
        _flatarray.flat_ptr(s._lmdb_base).exists()
    s._reader.close()
