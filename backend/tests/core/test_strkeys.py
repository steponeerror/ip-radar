"""B2(#981):每源非 IP 键小 LMDB(_strkeys)的存储与重建接线。

钉什么(表驱动,一个用例只钉一件事):
- 存储往返:同键多证据按写入顺序读回、键间不串、2048 字符 URL 键、
  摘要碰撞防御(row["k"] == key 核对,变异①:删核对 →
  test_digest_collision_other_key_not_returned 红);
- 提交协议:commit 换 ptr / .count=entries / prune 旧纪元(变异②:不写
  .count → test_commit_swaps_ptr_count_prunes 红)、abort 旧态原样;
- 守卫:暂存写完后原始文件被换 RuntimeError、零行返回 None + WARNING、
  MapFull 扩容重试;
- 接线协议(rebuild_with_keys,顺序是本票核心):两库都建、IP 重建抛错
  键库不提交、IP 提交后原始文件被换键库不提交(变异③:删第 4 步 →
  test_raw_swapped_after_ip_commit_keys_not_committed 红)、无键库源
  恰调一次 rebuild 且不产生键库目录。
"""
import lmdb
import pytest
import threading
import time
from pathlib import Path

from ipdb import _strkeys
from ipdb._sources import _lmdb as _db


class _Ev:
    """Evidence 同构最小桩(to_dict 形状与源 IP 行一致)。"""

    def __init__(self, d):
        self._d = d

    def to_dict(self):
        return dict(self._d)


class _FakeSrc:
    """最小源桩:stage_keys / rebuild_with_keys 用到的面齐了
    (_path / _data_files / filename / _data_dir / harvest_keys)。"""

    name = "fakekeys"
    filename = "fake.csv"
    has_keys = True
    key_types = ("domain", "url", "hash")

    def __init__(self, data_dir, rows=()):
        self._data_dir = Path(data_dir)
        self._path = self._data_dir / self.filename
        self._path.write_text("1.2.3.4\n")      # 原始文件(签名对象)
        self.rows = list(rows)
        self.rebuild_calls = 0

    def _data_files(self):
        return [self._path]

    def harvest_keys(self):
        yield from self.rows


class _RebuildingSrc(_FakeSrc):
    """rebuild 走真实提交路径(rebuild_lmdb:新纪元 + ptr swap + sidecars)
    的假源,验证 rebuild_with_keys 的接线协议。"""

    def rebuild(self, progress=None):
        from ipdb._sources._lmdb import rebuild_lmdb
        envs = []
        n = rebuild_lmdb(
            [("1.2.3.0/24", [{"classification_type": "c2-server",
                              "verdict": "malicious", "reliability": 0.7}])],
            self._data_dir / f"{self.filename}.lmdb",
            lambda e, d: envs.append(e))
        envs[0].close()
        self.rebuild_calls += 1
        return n


ROWS3 = [("evil.example", _Ev({"classification_type": "c2-server",
                               "verdict": "malicious", "reliability": 0.7})),
         ("evil.example", _Ev({"classification_type": "bot", "verdict": "malicious"})),
         ("evil.example", _Ev({"classification_type": "other"}))]


def _commit_store(src):
    staged = _strkeys.stage_keys(src)
    assert staged is not None
    staged.commit()
    return staged


# ── 存储往返 ──────────────────────────────────────────────

def test_same_key_three_evidence_read_back_in_order(tmp_path):
    src = _FakeSrc(tmp_path, ROWS3)
    staged = _strkeys.stage_keys(src)
    assert (staged.n_keys, staged.n_rows) == (3, 3)   # 每行一条证据,同键多证据算多行
    staged.commit()
    rows = _strkeys.read_rows(_strkeys.keys_base(src), "evil.example")
    assert [r["classification_type"] for r in rows] == ["c2-server", "bot", "other"]


def test_two_keys_do_not_cross(tmp_path):
    src = _FakeSrc(tmp_path, [("a.example", _Ev({"marker": "A"})),
                              ("b.example", _Ev({"marker": "B"}))])
    _commit_store(src)
    base = _strkeys.keys_base(src)
    assert _strkeys.read_rows(base, "a.example") == [{"marker": "A"}]
    assert _strkeys.read_rows(base, "b.example") == [{"marker": "B"}]
    assert _strkeys.read_rows(base, "c.example") == []


def test_2048_char_url_key_roundtrip(tmp_path):
    url = "http://evil.example/p?" + "a" * 2026      # 规范键 2048 字符
    assert len(url) == 2048
    src = _FakeSrc(tmp_path, [(url, _Ev({"marker": "U"}))])
    _commit_store(src)
    assert _strkeys.read_rows(_strkeys.keys_base(src), url) == [{"marker": "U"}]


@pytest.mark.parametrize("bad", ["", "a\x00b", "x" * 2049])
def test_invalid_canonical_key_raises(tmp_path, bad):
    src = _FakeSrc(tmp_path, [(bad, _Ev({}))])
    with pytest.raises(ValueError):
        _strkeys.stage_keys(src)


def test_digest_collision_other_key_not_returned(tmp_path):
    """变异①判别:同摘要(sha256 碰撞不可造,用「直接往库里写一行
    k=A 摘要下但 k 字段是 B 的行」模拟)另一键不得读回——读侧必须核
    row["k"] == key。"""
    src = _FakeSrc(tmp_path, [("real.example", _Ev({"marker": "R"}))])
    _commit_store(src)
    base = _strkeys.keys_base(src)
    epoch = _db.read_ptr(base)
    env = lmdb.open(str(_db.env_dir(base, epoch)), subdir=True, max_dbs=1)
    with env.begin(write=True) as txn:
        txn.put(_strkeys._db_key("real.example", 99),
                _strkeys._db_value("forged.example", {"marker": "F"}))
    env.close()
    # 同摘要前缀(同键的下一序号)但 k ≠ 查询键:必须被核对拦下,宁少算
    assert _strkeys.read_rows(base, "real.example") == [{"marker": "R"}]


def test_read_rows_missing_ptr_empty(tmp_path):
    base = tmp_path / "nothing.strkeys.lmdb"
    assert _strkeys.read_rows(base, "a.example") == []


# ── 提交 / 弃提交协议 ──────────────────────────────────────

def test_commit_stamps_keys_rev(tmp_path):
    # 键库自己的代码代戳(ADR 0031,T1866-b):commit 之后 .rev 在、
    # 内容是 KEYS_FORMAT_REV;顺序(.count → .rev → .ptr)由
    # test_strkeys_dict_write.py::test_rev_stamped_between_count_and_ptr
    # 拦 os.replace 钉,这里只钉终态。
    src = _FakeSrc(tmp_path, [("a.example", _Ev({}))])
    staged = _strkeys.stage_keys(src)
    staged.commit()
    base = _strkeys.keys_base(src)
    rev = _strkeys.rev_path(base)
    assert rev.exists()
    assert int(rev.read_text().strip()) == _strkeys.KEYS_FORMAT_REV


def test_commit_swaps_ptr_count_prunes(tmp_path):
    src = _FakeSrc(tmp_path, [("a.example", _Ev({}))])
    (tmp_path / "fake.csv.strkeys.lmdb.0").mkdir()    # 旧纪元目录,commit 后必须被 prune
    (tmp_path / "fake.csv.strkeys.lmdb.0" / "data.mdb").write_bytes(b"x")
    staged = _strkeys.stage_keys(src)
    first = staged.epoch
    assert first == 1                                  # 首建 = 最大现存 + 1
    staged.commit()
    base = _strkeys.keys_base(src)
    assert _db.read_ptr(base) == first
    assert int(_db.count_path(base).read_text().strip()) == staged.n_keys == 1
    assert not (tmp_path / "fake.csv.strkeys.lmdb.0").exists()
    # 二轮:再 commit 一个新纪元,旧纪元(第一轮)被 prune
    src.rows = [("b.example", _Ev({}))]
    _commit_store(src)
    assert _db.read_ptr(base) == first + 1
    assert not (tmp_path / f"fake.csv.strkeys.lmdb.{first}").exists()


def test_abort_keeps_old_ptr_epoch_no_staging(tmp_path):
    src = _FakeSrc(tmp_path, [("a.example", _Ev({}))])
    _commit_store(src)
    base = _strkeys.keys_base(src)
    old_epoch = _db.read_ptr(base)
    src.rows = [("b.example", _Ev({}))]
    staged = _strkeys.stage_keys(src)
    staged.abort()
    assert _db.read_ptr(base) == old_epoch
    assert (_db.env_dir(base, old_epoch)).is_dir()
    assert not list(tmp_path.glob("*.strkeys.lmdb.*.new.*"))


def test_raw_swapped_after_staging_raises_ptr_unchanged(tmp_path):
    src = _FakeSrc(tmp_path, [("a.example", _Ev({}))])
    _commit_store(src)
    base = _strkeys.keys_base(src)
    old_epoch = _db.read_ptr(base)

    class _SwapMid(_FakeSrc):
        """harvest 中途改原始文件(size/mtime 变 → 签名变)。"""

        def harvest_keys(self):
            yield "b.example", _Ev({"marker": "1"})
            with open(self._path, "a") as f:
                f.write("5.6.7.8\n")
            yield "c.example", _Ev({"marker": "2"})

    src2 = _SwapMid(tmp_path, [])
    with pytest.raises(RuntimeError, match="raw file changed during rebuild"):
        _strkeys.stage_keys(src2)
    assert _db.read_ptr(base) == old_epoch
    assert not list(tmp_path.glob("*.strkeys.lmdb.*.new.*"))


def test_zero_rows_returns_none_with_warning(tmp_path, caplog):
    src = _FakeSrc(tmp_path, [("a.example", _Ev({}))])
    _commit_store(src)
    base = _strkeys.keys_base(src)
    old_epoch = _db.read_ptr(base)
    src.rows = []
    with caplog.at_level("WARNING"):
        assert _strkeys.stage_keys(src) is None
    assert any("keeping old key store" in r.message for r in caplog.records)
    assert _db.read_ptr(base) == old_epoch          # ptr 不变


def test_zero_rows_no_history_returns_none_with_warning(tmp_path, caplog):
    """#1058 T5:首建(无旧键库)零行不再静默——stage_keys 统一打一条
    WARNING(含检查提示、指名来源),且不建任何暂存 / 指针 / .count。
    (#1071 时代这里断言「静默」,变异③红位随 T5 挪到本用例 +
    test_keyed_only_sources 首建用例——唯一那条 "0 rows" 告警出自
    stage_keys,rebuild_with_keys 不再重复打。)"""
    src = _FakeSrc(tmp_path, [])
    with caplog.at_level("WARNING"):
        assert _strkeys.stage_keys(src) is None     # 仍返回 None,不建暂存
    hits = [r for r in caplog.records
            if "harvest_keys()" in r.message and "0 rows" in r.message]
    assert len(hits) == 1 and hits[0].funcName == "stage_keys"
    assert not any("keeping old key store" in r.message
                   for r in caplog.records)
    assert not list(tmp_path.glob("*.strkeys.lmdb*"))


def test_stage_keys_missing_raw_file_returns_none(tmp_path, caplog):
    """#982 评审 P2-2:原始数据文件不存在 → 不建暂存、打 WARNING、
    返回 None(与零行同一出口)。Source.rebuild 对缺文件返回 0,两条
    重建车道对「缺文件 = 空源」的口径从此一致(原先 harvest 开文件抛
    FileNotFoundError,整轮判失败)。"""
    src = _FakeSrc(tmp_path, [("a.example", _Ev({}))])
    src._path.unlink()
    with caplog.at_level("WARNING"):
        assert _strkeys.stage_keys(src) is None
    assert any("skipping key store" in r.message for r in caplog.records)
    assert not list(tmp_path.glob("*.strkeys.lmdb.*.new.*"))   # 未建任何暂存


def test_map_full_grows_and_retries(tmp_path, monkeypatch):
    """MapFullError 扩容路径(#981 修批 P2-3:起始 16 KiB,600 行远装
    不下——扩容必须真的发生过才可能成功)。lmdb 2.3.0(cffi)只有
    set_mapsize(工作日志 B2 节实测)且 Environment 是不可变类型、类上
    打不了 spy——包公开缝 lmdb.open,给返回的 env 套一层只记录
    set_mapsize 调用的透传壳,断言扩容序列;数据无损。"""
    monkeypatch.setattr(_strkeys, "MAP_SIZE_START", 16 * 1024)
    # #1865 第②步:map_size 由 _estimate_map_size 估出;不压低它会一次
    # 给足(估算含索引余量),MapFull 永不触发、grown 为空。把两个估算
    # 常数都压到 ~0,估算被夹到下限 16 KiB,一定写满。
    monkeypatch.setattr(_strkeys, "MAP_HEADROOM", 0.001)
    monkeypatch.setattr(_strkeys, "IDX_BYTES_PER_ROW", 0)
    grown: list[int] = []
    real_open = lmdb.open

    class _RecordingEnv:
        """只拦 set_mapsize 记一笔,其余全部透传真 env。"""

        def __init__(self, env):
            self._env = env

        def set_mapsize(self, size):
            grown.append(size)
            return self._env.set_mapsize(size)

        def __getattr__(self, name):
            return getattr(self._env, name)

    def _spy_open(path, **kw):
        return _RecordingEnv(real_open(path, **kw))

    monkeypatch.setattr(lmdb, "open", _spy_open)
    rows = [(f"k{i}.example", _Ev({"i": i})) for i in range(600)]
    src = _FakeSrc(tmp_path, rows)
    _commit_store(src)
    base = _strkeys.keys_base(src)
    assert grown, "扩容从未发生(16 KiB 起始装不下 600 行却没触 MapFull 重试?)"
    assert grown[0] == 16 * 1024 * 2          # 首次扩容 = 起始 × 2
    assert grown[-1] > 16 * 1024
    assert _db.read_ptr(base) is not None
    for i in range(600):
        assert _strkeys.read_rows(base, f"k{i}.example") == [{"i": i}]


def test_open_env_read_on_strkeys_env_ok(tmp_path):
    """读侧复用 _lmdb.open_env_read:它开完会预热 payloads 子库句柄,
    单库 env 应当只是缓存 None,不报错(#981 任务书 §1 要求测试证明)。"""
    from ipdb._sources import _lmdb
    src = _FakeSrc(tmp_path, [("a.example", _Ev({}))])
    _commit_store(src)
    base = _strkeys.keys_base(src)
    env = _lmdb.open_env_read(_db.env_dir(base, _db.read_ptr(base)))
    with env.begin() as txn:
        # 主库 = 1 行证据 + 1 条子库名记录(反查索引的子库,K1 #1031)
        assert txn.stat()["entries"] == 2
        assert sum(1 for k, _v in txn.cursor() if len(k) == 37) == 1   # 37 字节 = 证据行的库键


# ── 重建接线 rebuild_with_keys ─────────────────────────────

def test_rebuild_with_keys_builds_both(tmp_path):
    src = _RebuildingSrc(tmp_path, [("evil.example", _Ev({"marker": "E"}))])
    n = _strkeys.rebuild_with_keys(src)
    assert n == 1 and src.rebuild_calls == 1
    ip_base = tmp_path / "fake.csv.lmdb"
    assert _db.read_ptr(ip_base) is not None
    assert int(_db.count_path(ip_base).read_text().strip()) == 1
    assert _strkeys.read_rows(_strkeys.keys_base(src), "evil.example") == [{"marker": "E"}]


def test_rebuild_error_aborts_keys(tmp_path):
    src = _RebuildingSrc(tmp_path, [("a.example", _Ev({}))])
    _commit_store(src)
    base = _strkeys.keys_base(src)
    old_epoch = _db.read_ptr(base)
    src.rows = [("b.example", _Ev({}))]
    # K1 #1031 G5:弃提交时行和索引都不出现——先验证暂存里行和索引都有
    staged = _strkeys.stage_keys(src)
    assert staged.reverse_index is not None and staged.reverse_index.items > 0
    staged.abort()

    def _boom(progress=None):
        raise RuntimeError("rebuild exploded")

    src.rebuild = _boom
    with pytest.raises(RuntimeError, match="rebuild exploded"):
        _strkeys.rebuild_with_keys(src)
    assert _db.read_ptr(base) == old_epoch                       # 键库 ptr 不变
    assert not list(tmp_path.glob("*.strkeys.lmdb.*.new.*"))     # 无暂存
    assert not _db.env_dir(base, old_epoch + 1).exists()         # 新纪元目录不存在(K1 #1031)
    assert src.rebuild_calls == 0


def test_raw_swapped_after_ip_commit_keys_not_committed(tmp_path):
    """变异③判别:IP 库提交完后原始文件被换 → 键库不提交并抛(第 4 步)。
    此时 IP 库已是新数据、键库还是旧版——唯一的两边不同版窗口,抛出去
    让任务按既有失败退避重试自愈。"""

    class _SwapAfterCommit(_RebuildingSrc):
        def rebuild(self, progress=None):
            n = super().rebuild(progress=progress)     # IP 库已提交(ptr 已换)
            with open(self._path, "a") as f:           # 然后原始文件被换
                f.write("9.9.9.9\n")
            return n

    src = _SwapAfterCommit(tmp_path, [("a.example", _Ev({}))])
    _commit_store(src)
    base = _strkeys.keys_base(src)
    old_epoch = _db.read_ptr(base)
    src.rows = [("b.example", _Ev({}))]
    # K1 #1031 G5:暂存里行和索引都有,弃提交后两者都不出现
    staged = _strkeys.stage_keys(src)
    assert staged.reverse_index is not None and staged.reverse_index.items > 0
    staged.abort()
    with pytest.raises(RuntimeError, match="raw file changed during rebuild"):
        _strkeys.rebuild_with_keys(src)
    assert _db.read_ptr(base) == old_epoch             # 键库不提交
    assert not list(tmp_path.glob("*.strkeys.lmdb.*.new.*"))
    assert not _db.env_dir(base, old_epoch + 1).exists()   # 新纪元目录不存在(K1 #1031)


class _NoKeys(_RebuildingSrc):
    has_keys = False


def test_no_keys_source_rebuild_once_no_key_dirs(tmp_path):
    src = _NoKeys(tmp_path, [("a.example", _Ev({}))])   # rows 应被完全无视
    n = _strkeys.rebuild_with_keys(src)
    assert n == 1
    assert src.rebuild_calls == 1                       # rebuild 恰好被调一次
    assert not list(tmp_path.rglob("*strkeys*"))        # 没有任何键库目录产生


# ── 修批(#981 评审 P2)─────────────────────────────

def test_read_rows_concurrent_threads_agree(tmp_path):
    """P2-2 判别:read_rows 的 env 强引用表 + 探活复用。两线程并发数
    百次打同一键库,不得抛 py-lmdb「already open in this process」(旧实
    现每调用开关一次 env、_OPEN_ENVS 弱值表无人持强引用,同路径重开可
    撞注册表竞态,test_reader_pair.py:146-149 载),结果与单线程基线一
    致。不用 sleep 凑时序。"""
    src = _FakeSrc(tmp_path, ROWS3)
    _commit_store(src)
    base = _strkeys.keys_base(src)
    baseline = _strkeys.read_rows(base, "evil.example")
    assert baseline
    errors: list[BaseException] = []
    barrier = threading.Barrier(2)

    def worker():
        try:
            barrier.wait()
            for _ in range(300):
                if _strkeys.read_rows(base, "evil.example") != baseline:
                    raise AssertionError(
                        "concurrent read_rows diverged from baseline")
        except BaseException as e:      # noqa: BLE001 — 原样回传主线程
            errors.append(e)

    ts = [threading.Thread(target=worker) for _ in range(2)]
    for t in ts:
        t.start()
    for t in ts:
        t.join(timeout=30)
    assert not errors, errors[:3]


def test_stage_keys_cleans_stale_staging_dir(tmp_path):
    """P2-5:stage_keys 入口调 _lmdb.cleanup_stale——上次崩溃留下的
    .new.<pid> 暂存目录(pid 写一个不存在的)在下一轮重建入口被清掉。

    两腿:①任务书字面(整轮重建后 .new.<pid> 被删——这腿本身不判别:
    next_epoch 把 .new.<pid> 头算进纪元、commit 的 prune 又删 < epoch
    目录,不带清扫也会碰巧删掉);②判别腿 = 零行重建:0 行提前返回
    「不提交保旧库」,commit 的 prune 够不到它,没有入口清扫就永远躺
    着(变异②删 cleanup_stale 调用 → 本腿红)。"""
    src = _FakeSrc(tmp_path, [("a.example", _Ev({}))])
    _commit_store(src)                       # 先有现役键库(ptr=1)
    base = _strkeys.keys_base(src)
    stale_a = base.parent / f"{base.name}.2.new.4194303"
    stale_a.mkdir()
    (stale_a / "data.mdb").write_bytes(b"x")
    src.rows = [("b.example", _Ev({}))]      # 腿①:整轮重建
    _commit_store(src)
    assert not stale_a.exists()
    stale_b = base.parent / f"{base.name}.9.new.4194303"
    stale_b.mkdir()
    (stale_b / "data.mdb").write_bytes(b"x")
    src.rows = []                            # 腿②:零行,不提交
    assert _strkeys.stage_keys(src) is None
    assert not stale_b.exists()              # 入口清扫已删
    assert _db.read_ptr(base) is not None    # 旧库原样


def _make_manager(by_name: dict, tmp_path):
    """照 test_rebuild_subprocess._make_manager 的搭法(锁表注入);
    代价账本 cost_path 指 tmp,不碰真数据目录。"""
    from ipdb._tasks import UpdateManager
    locks: dict[str, threading.Lock] = {}

    def lock_for(n):
        locks.setdefault(n, threading.Lock())
        return locks[n]

    return UpdateManager(resolve_source=lambda n: by_name.get(n),
                         lock_for=lock_for, cost_path=tmp_path / "cost.json")


def _wait_terminal(mgr, task, timeout=30):
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        state = mgr.task_state(task.id)
        if state in ("done", "failed", "cancelled"):
            return state
        time.sleep(0.05)
    return mgr.task_state(task.id)


def test_manager_lane_writes_key_store(tmp_path):
    """P2-4(manager 车道,_tasks.py _run_task 进程内调用点):
    has_keys=True 的源经 UpdateManager 真任务 rebuild_only 重建后键库
    落盘:ptr 存在、read_rows 取得到行。"""
    src = _RebuildingSrc(tmp_path, [("evil.example", _Ev({"marker": "M"}))])
    mgr = _make_manager({"fakekeys": src}, tmp_path)
    task = mgr.enqueue_one_detached("fakekeys", rebuild_only=True)
    assert _wait_terminal(mgr, task) == "done"
    base = _strkeys.keys_base(src)
    assert _db.read_ptr(base) is not None
    assert _strkeys.read_rows(base, "evil.example") == [{"marker": "M"}]


def test_rebuild_child_main_lane_writes_key_store(tmp_path, monkeypatch):
    """P2-4(子进程车道,_rebuild_child.py _main 调用点)。生产命令是
    `python -m ipdb._rebuild_child <name>`,但子进程 registry 固定名册、
    注入不了假源(test_rebuild_subprocess.py 注释载,真源要到 B2b 才
    has_keys=True)——故进程内直调 _main,monkeypatch 公开门
    ipdb._registry.find_source 交假源。两个优先级开关设 0:_main 会给
    本进程 ionice/nice,pytest 进程不该被降。"""
    monkeypatch.setenv("IP_RADAR_REBUILD_IONICE", "0")
    monkeypatch.setenv("IP_RADAR_REBUILD_NICE", "0")
    src = _RebuildingSrc(tmp_path, [("evil.example", _Ev({"marker": "C"}))])
    import ipdb._registry as _registry_mod
    monkeypatch.setattr(_registry_mod, "find_source", lambda n: src)
    from ipdb import _rebuild_child
    assert _rebuild_child._main(["fakekeys"]) == 0
    base = _strkeys.keys_base(src)
    assert _db.read_ptr(base) is not None
    assert _strkeys.read_rows(base, "evil.example") == [{"marker": "C"}]


def test_key_env_evicts_old_epochs_of_same_base(tmp_path):
    """终审 P1-1(#678 切法一):换纪元后 _key_env 逐出同 base 的旧纪元
    句柄(只 pop 不 close)——旧 data.mdb 所在目录已被 commit prune,
    句柄永驻则每个被查过的纪元留 24–102 MB 磁盘不回收。表键是纪元目录
    路径 <base>.<epoch>,同 base 各纪元共享去掉尾段纪元号的词干。删除
    逐出循环本条红(变异①)。"""
    _strkeys._KEY_ENVS.clear()
    try:
        src = _FakeSrc(tmp_path, [("evil.example", _Ev({"marker": "N"}))])
        base = _strkeys.keys_base(src)
        _commit_store(src)                       # 纪元 0
        epoch0 = _db.read_ptr(base)
        assert _strkeys.read_rows(base, "evil.example") == [{"marker": "N"}]
        assert _db.env_dir(base, epoch0) and str(_db.env_dir(base, epoch0)) in _strkeys._KEY_ENVS
        _commit_store(src)                       # 纪元 1(换纪元)
        epoch1 = _db.read_ptr(base)
        assert epoch1 != epoch0
        _strkeys.read_rows(base, "evil.example")
        remaining = [k for k in _strkeys._KEY_ENVS
                     if k.startswith(str(base) + ".")]
        assert remaining == [str(_db.env_dir(base, epoch1))]
    finally:
        _strkeys._KEY_ENVS.clear()


# ── #992 边收边写(stage_keys 不再把全部键行攒进内存)────────────

def _big_fake_rows(n, evidence_pad, uniform=False):
    """产 n 行的生成器,每行证据里带 evidence_pad 字符的填充串
    (≈2 KiB)。每行的串各自独立分配——共享一个串对象的话
    tracemalloc 只记一份,量不出收行列表的真实占用。
    uniform=True:证据内容逐行相同(T1866-b 模板表只驻一条,量
    「行本身不被保留」的口径;缺省 distinct = 模板表按每行一条驻留)。"""
    for i in range(n):
        blob = ("x" * evidence_pad if uniform
                else f"{i:06d}" + "x" * (evidence_pad - 6))
        yield (f"k{i:06d}.example",
               _Ev({"classification_type": "malicious", "blob": blob}))


class _LazySrc(_FakeSrc):
    """harvest_keys 逐行产出的源桩(同真实源),行不预攒成列表——
    否则行内存发生在 tracemalloc.start() 之前,量不到。"""

    def __init__(self, data_dir, gen):
        self._gen = gen
        self._data_dir = Path(data_dir)
        self._path = self._data_dir / self.filename
        self._path.write_text("1.2.3.4\n")
        self.rows = ()

    def harvest_keys(self):
        yield from self._gen


_HEAP_PROBE_CHILD = r"""
import sys, tempfile, tracemalloc
sys.path.insert(0, sys.argv[1])
import test_strkeys as t

tmp = tempfile.mkdtemp(dir=sys.argv[2])
t._strkeys.BATCH_ROWS = 2_000
tracemalloc.start()
assert tracemalloc.is_tracing()  # 防未来有人删 start:没 start 时峰值恒 0 会假绿
try:
    src = t._LazySrc(tmp, t._big_fake_rows(20_000, 2048,
                                           uniform=sys.argv[3] == "uniform"))
    staged = t._strkeys.stage_keys(src)
    peak = tracemalloc.get_traced_memory()[1]
finally:
    tracemalloc.stop()
assert staged is not None and staged.n_rows == 20_000
print(f"{peak / 1048576:.2f}")
"""


def test_stage_keys_heap_peak_bounded_with_streaming(tmp_path):
    """#992:stage_keys 期间 tracemalloc 堆峰值不随行数线性增长。

    20,000 行 × ≈2 KiB 证据:改前收行列表整张在手,实测 46.4 MiB;
    #992 边收边写后手里只留一批;#1865 第②步两遍化后手里只留一个桶
    (单桶原始字节上限约 10 MB)。界线 24 MiB 不动(预期更宽松)。

    量法(#1223):峰值在干净子进程里量。tracemalloc 量的是本进程
    堆峰,xdist 同 worker 前面测试的前置负载会把读数抬高——CI 三次
    读数 25.8 / 61.5 / 84.0 MiB(2026-12-16),同进程量出来抖过界线;
    干净进程单跑稳定 19.5 MiB ×3,子进程隔离后与前置负载解耦,
    界线不必放宽。子进程跑法先例:test_eval_cli_json.py
    (subprocess.run + sys.executable + cwd=backend)。

    子进程超时 600 秒的依据(#2055 卡 4 U11 收尾):超时是量具的,
    不是被测代码的——读数从没越线(单跑 19.5 MiB ×3)。带前置负载时
    子进程启动与探针运行被拖慢,十轮实测带负载 106–195 秒(第 6、9、
    10 轮撞过写死的 120 秒超时假红)、空载 23 秒、单独跑 16 秒。
    出处:docs/reports/2026-12-25-batch-day2/impl-card4-u11.md。"""
    import os
    import subprocess
    import sys

    backend_dir = Path(__file__).resolve().parents[2]
    core_dir = str(Path(__file__).resolve().parent)
    proc = subprocess.run(
        [sys.executable, "-c", _HEAP_PROBE_CHILD, core_dir, str(tmp_path),
         "uniform"],
        cwd=str(backend_dir), capture_output=True, text=True, timeout=600,
        env=os.environ.copy())
    assert proc.returncode == 0, proc.stderr[-2000:]
    peak_mib = float(proc.stdout.strip().splitlines()[-1])
    assert peak_mib < 24, f"heap peak {peak_mib:.1f} MiB >= 24"

    # T1866-b(ADR 0031):第一遍收割顺手驻留模板表——distinct 证据时
    # 每种证据一条(本探针 20k 条 × 2 KiB ≈ 45 MiB,受 MAX_TEMPLATES 上限
    # 约束,不随行数无限涨),行本身依旧不驻留:uniform 证据变体仍过
    # 24 MiB 原线,两条合起来把「涨的是模板表、不是行」钉死。
    proc = subprocess.run(
        [sys.executable, "-c", _HEAP_PROBE_CHILD, core_dir, str(tmp_path),
         "distinct"],
        cwd=str(backend_dir), capture_output=True, text=True, timeout=600,
        env=os.environ.copy())
    assert proc.returncode == 0, proc.stderr[-2000:]
    peak_mib = float(proc.stdout.strip().splitlines()[-1])
    assert peak_mib < 80, f"heap peak {peak_mib:.1f} MiB >= 80 (templates table)"


def test_invalid_key_in_later_batch_raises_and_drops_staging(
        tmp_path, monkeypatch):
    """#992:非法键在第 N 行之后才抛(改前在收行循环、开库之前抛;
    #1865 第②步两遍化后在第一遍分桶落盘的中途抛)。抛错后暂存目录
    必须已删,不留半截 .new.<pid>。"""
    def rows():
        yield from _big_fake_rows(5_000, 64)
        yield ("a\x00b", _Ev({}))          # 非法键:收割中途(第 5,001 行)
    src = _LazySrc(tmp_path, rows())
    base = _strkeys.keys_base(src)
    with pytest.raises(ValueError):
        _strkeys.stage_keys(src)
    leftovers = [p.name for p in base.parent.glob("*.new.*")]
    assert leftovers == [], f"staging left behind: {leftovers}"


# ── #1371:声明外类型 WARNING(键照常入库)──────────────────────────

def test_undeclared_key_type_warns_once_per_type_keys_kept(tmp_path, caplog):
    """#1371 验收 2(decisions.md D2):建库收到的键类型超出源类
    key_types 声明 → 每 (源, 类型) 只记一行 WARNING,键照常入库
    (证据不灭失;不因声明滞后丢数据)。"""
    src = _FakeSrc(tmp_path, [("evil.example", _Ev({"marker": "d"})),
                              ("http://evil.example/p", _Ev({"marker": "u"})),
                              ("http://evil.example/q", _Ev({"marker": "u2"}))])
    src.key_types = ("domain",)          # 声明只认域名,喂了 URL 行
    with caplog.at_level("WARNING"):
        staged = _strkeys.stage_keys(src)
    assert staged is not None
    staged.commit()
    hits = [r for r in caplog.records
            if "not declared in key_types" in r.message]
    assert len(hits) == 1                      # 每 (源, 类型) 一行,不逐行刷
    assert "url" in hits[0].getMessage()
    base = _strkeys.keys_base(src)
    rows = _strkeys.read_rows(base, "http://evil.example/p")
    assert rows == [{"marker": "u"}]           # 键入库,证据不丢
