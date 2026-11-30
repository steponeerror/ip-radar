"""写法接缝的行为钉(#658 PR3a):写法适配器、主人属性、调用面闭集。

全部只用公开名字(LegacyWriteMode / set_stage_sink / commit_dual_family /
rebuild_lmdb 的 write_mode 参数),不 patch 任何带下划线开头的名字
(scripts/check_patch_baseline.py 的总数不升)。
"""
import ast
import inspect
from pathlib import Path

import pytest
lmdb = pytest.importorskip("lmdb")


def _open_product(base: Path):
    """按 .ptr 指向的纪元打开产物 env(经公开口 open_env_read:同进程
    重复打开同一路径会撞 lmdb 的单开限制,open_env_read 幂等)。"""
    from ipdb._sources._lmdb import env_dir, open_env_read, ptr_path
    epoch = int(ptr_path(base).read_text().strip())
    return open_env_read(env_dir(base, epoch))


def test_write_mode_adapter_drives_writes(tmp_path, monkeypatch):
    """假适配器接管六步,写库循环与提交段全部改走 write_mode:put_batch
    按 BATCH_SIZE 分批、seal 恰一次、on_commit 恰一次且 env 为 None。

    夹具说明(与任务书字面的一处偏离,行为面等价):rebuild_lmdb 的
    _flush 里 `env.begin(write=True)` 建事务留在接缝外,假 open 若真返回
    None 会 AttributeError;这里 open 返回 (真 env, None, None)(两个
    命名库 None = 不字典化);on_commit 收到的 env 仍按任务书 = None
    —— 经公开名字 open_env_read 的 monkeypatch(不是私名)。
    """
    import ipdb._sources._lmdb as _lmdb
    from ipdb._sources._lmdb import BATCH_SIZE, rebuild_lmdb

    class FakeMode:
        """六个方法与 LegacyWriteMode 同名;只记账,不写真库。"""

        def __init__(self):
            self.batch_sizes = []
            self.seals = 0
            self.syncs = 0
            self.aborts = 0
            self.rows = 0

        def open(self, staging, map_size, intern_payloads):
            env = lmdb.open(str(staging), map_size=map_size, subdir=True)
            return env, None, None

        def put_batch(self, txn, batch, pidx_db, pay_db, next_id):
            self.batch_sizes.append(len(batch))
            self.rows += len(batch)
            return next_id

        def sync(self, env):
            self.syncs += 1

        def count_keys(self, env, intern_payloads):
            return self.rows        # 假适配器自己数的总行数

        def seal(self, staging, target, stage):
            self.seals += 1

        def abort(self, env, staging):
            self.aborts += 1

    fake = FakeMode()
    recs = [(f"10.{i}.0.0/24", [{"u": i}]) for i in range(7)]
    committed = []
    monkeypatch.setattr(_lmdb, "open_env_read", lambda path: None)
    n = rebuild_lmdb(recs, tmp_path / "t.lmdb",
                     lambda env, disjoint: committed.append(env),
                     write_mode=fake, map_size=2 ** 20,
                     intern_payloads=False)
    # 批列表按 BATCH_SIZE 上取整:每批 ≤ BATCH_SIZE,行数总量守恒
    assert fake.batch_sizes == [7]
    assert all(b <= BATCH_SIZE for b in fake.batch_sizes)
    assert sum(fake.batch_sizes) == len(recs)
    assert fake.seals == 1                          # seal 恰一次
    assert fake.syncs >= 1                          # 提交段必调一次 sync
    assert fake.aborts == 0                         # 正常路径不调 abort
    assert len(committed) == 1                      # on_commit 恰一次
    assert committed[0] is None                     # on_commit 收到的 env 是 None
    assert n == len(recs)                           # count_keys 的返回值就是函数返回值


class _BareOwner:
    """commit_dual_family 所需的最小 owner 面(照 test_covered_ips._make_tiny
    的写法;不继承 SourceBase,才能构造「没有 intern_payloads 属性」的一腿)。"""

    filename = "bare.csv"

    def __init__(self, data_dir: Path):
        self._path = data_dir / self.filename
        # #675:commit_dual_family 读 owner._data_files 当目录型清单钩子;
        # 单文件源返回 [_path] 被普通文件分支忽略(与 SourceBase 缺省同口径)
        self._data_files = lambda: [self._path]
        self._lmdb_base = data_dir / f"{self.filename}.lmdb"
        self._lmdb6_base = data_dir / f"{self.filename}.lmdb6"
        self._count = 0
        self._count6 = 0
        self._covered_ips = None
        self._covered_v6_nets = None
        self._loaded_at = 0.0

    def _set_reader4(self, env, disjoint):
        self._pair4 = (env, disjoint)

    def _set_reader6(self, env, disjoint):
        self._pair6 = (env, disjoint)


def test_commit_dual_family_reads_owner_attribute(tmp_path):
    """属性在 owner 身上:False = 内联产物(主库无 payloads 命名库);
    属性不存在 = 缺省 True(payloads 命名库在场,entries 比键数多 1)。"""
    from ipdb._sources._lmdb import commit_dual_family

    records = [("1.2.3.0/24", {"v": 1}), ("4.5.6.0/24", {"v": 1})]   # 同 payload ×2

    # 情形 A:owner 有 intern_payloads = False → 产物主库没有 payloads 命名库
    a_dir = tmp_path / "a"
    a_dir.mkdir()
    owner_a = _BareOwner(a_dir)
    owner_a._path.write_text("ignored\n")
    owner_a.intern_payloads = False
    n4 = commit_dual_family(owner_a, records, cov4=None, cov6=None)
    assert n4 == 2
    env_a = _open_product(owner_a._lmdb_base)
    try:
        with pytest.raises(lmdb.NotFoundError):
            env_a.open_db(b"payloads", create=False)
        assert env_a.stat()["entries"] == 2      # 2 键,无描述符键
    finally:
        env_a.close()

    # 情形 B:owner 没有这个属性 → 缺省 True,payloads 命名库在场
    b_dir = tmp_path / "b"
    b_dir.mkdir()
    owner_b = _BareOwner(b_dir)
    owner_b._path.write_text("ignored\n")
    assert not hasattr(owner_b, "intern_payloads")
    n4 = commit_dual_family(owner_b, records, cov4=None, cov6=None)
    assert n4 == 2
    env_b = _open_product(owner_b._lmdb_base)
    try:
        pay = env_b.open_db(b"payloads", create=False)
        assert env_b.stat()["entries"] == 3      # 2 键 + 1 描述符键
        with env_b.begin() as txn:
            assert txn.stat(db=pay)["entries"] == 1   # 同 payload 去重成 1 条
    finally:
        env_b.close()


def test_commit_dual_family_calls_pass_no_owner_attributes():
    """调用面闭集(#658 PR3a):产品代码里任何 commit_dual_family( 调用
    都不许再传 intern_payloads= 或 stage= —— 属性从 owner 身上读,心跳走
    注册口,忘了传在结构上不可能也不需要。写法照
    tests/source_infra/test_reader_pair.py::test_rebuild_dual_family_only_inside_commit_dual_family。
    """
    import ipdb._sources._lmdb as _lmdb
    from ipdb._sources._lmdb import commit_dual_family

    backend_root = Path(inspect.getfile(_lmdb)).parents[2]   # …/backend
    # 签名面(建议改 5):有人把参数加回签名时,守卫本身要改(显式决策)
    sig_names = set(inspect.signature(commit_dual_family).parameters)
    assert not ({"intern_payloads", "stage"} & sig_names), sorted(sig_names)
    offences = []
    for p in sorted((backend_root / "ipdb").rglob("*.py")):
        rel = p.relative_to(backend_root).as_posix()
        tree = ast.parse(p.read_text())
        for node in ast.walk(tree):
            if not (isinstance(node, ast.Call)
                    and getattr(node.func, "id",
                                getattr(node.func, "attr", None))
                    == "commit_dual_family"):
                continue
            for kw in node.keywords:
                if kw.arg in ("intern_payloads", "stage"):
                    offences.append(f"{rel}:{node.lineno} {kw.arg}=…")
    assert not offences, offences
