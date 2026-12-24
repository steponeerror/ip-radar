"""写法接缝的行为钉(#658 PR3a):写法适配器、主人属性、调用面闭集。

全部只用公开名字(LegacyWriteMode / set_stage_sink / commit_dual_family /
rebuild_lmdb 的 write_mode 参数),不 patch 任何带下划线开头的名字
(scripts/check_patch_baseline.py 的总数不升)。
"""
import ast
import inspect
from pathlib import Path

import pytest


from tests._declared_helpers import declared_cls

# #1798 T2 批 1:原类文件已删;类属性面钉在声明编译类上,
# 取法收进 tests/_declared_helpers.declared_cls(P2-6 单点同律)。
GreensnowSource = declared_cls("greensnow")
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

        def put_batch(self, txn, batch, pidx_db, pay_db, next_id, *,
                      sorted_input=False, ip_version=4):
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


# ── BatchedWriteMode(#658 PR3b):两个实现 × 同一组契约 ──────────────


def _stage_collector(names: list):
    return names.append


def _compare_epochs(dir_a: Path, dir_b: Path, base_name: str) -> None:
    """两个纪元目录对:键集合相同、每个键的值字节相同、五个旁表逐字节
    相同、ptr 相同(同编号纪元)。键值比较经公开口 open_env_read 游标。"""
    from ipdb._sources._lmdb import (env_dir, open_env_read, ptr_path,
                                     read_ptr, PAYLOADS_NAME)
    pa, pb = ptr_path(dir_a / base_name), ptr_path(dir_b / base_name)
    assert read_ptr(dir_a / base_name) == read_ptr(dir_b / base_name)
    ea, eb = env_dir(dir_a / base_name, int(pa.read_text())), \
        env_dir(dir_b / base_name, int(pb.read_text()))
    env_a, env_b = open_env_read(ea), open_env_read(eb)
    try:
        cur_a, cur_b = env_a.begin().cursor(), env_b.begin().cursor()
        ka, va = cur_a.first(), cur_b.first()
        keys_a = []
        while ka:
            if cur_a.key() != PAYLOADS_NAME:  # 描述符键 = LMDB 内部几何,非数据,跳过
                keys_a.append((cur_a.key(), cur_a.value()))
            ka = cur_a.next()
        keys_b = []
        kb = True
        while kb:
            if cur_b.key() != PAYLOADS_NAME:
                keys_b.append((cur_b.key(), cur_b.value()))
            kb = cur_b.next()
        assert keys_a == keys_b   # 键集合相同且顺序一致,值字节相同
    finally:
        env_a.close()
        env_b.close()
    for suffix in (".count", ".cov", ".disjoint", ".rev", ".plens"):
        fa = dir_a / (base_name + suffix)
        fb = dir_b / (base_name + suffix)
        assert fa.read_bytes() == fb.read_bytes(), suffix
    # 无 .cmp 残留、无 staging 残留(评审返工建议 1:两侧目录都查,
    # 原来只查 legacy 侧,batched 侧的 staging 残留没人看)
    for d in (dir_a, dir_b):
        assert not list(d.glob(base_name + ".*.cmp"))
        assert not list(d.glob(base_name + ".*.new.*"))


_CONTRACT_RECORDS = [
    ("1.0.0.0/24", {"v": 1, "c": "AU"}),
    ("1.0.1.0/24", {"v": 2, "c": "US"}),
    ("2.2.2.0/24", {"v": 3}),
    ("9.9.9.0/24", {"v": 3}),      # 同载荷:字典化侧应去重成同一 ref_id
]


def test_batched_and_legacy_same_contract(tmp_path, caplog):
    """同一记录集,LegacyWriteMode 与 BatchedWriteMode 各建一个纪元:键
    集合相同、值字节相同、五旁表(.count/.cov/.plens/.disjoint/.rev)
    逐字节相同;batched 目录无 .cmp 残留、提交段心跳只有 rename 没有
    compact、staging 文件未压实也未被 map 预分配(data.mdb < map_size)。
    内联与字典化两式都盖。"""
    import logging
    from ipdb._sources._lmdb import (
        BatchedWriteMode, LegacyWriteMode, rebuild_lmdb,
    )

    def _build(root: Path, mode, intern: bool, map_size: int):
        from ipdb._sources._lmdb import Auto
        stages: list = []
        caplog.clear()
        with caplog.at_level(logging.INFO, logger="ipdb._sources._lmdb"):
            n = rebuild_lmdb(
                _CONTRACT_RECORDS, root / "x.lmdb",
                lambda e, d: None, covered=Auto,
                map_size=map_size, intern_payloads=intern,
                write_mode=mode, records_sorted=True,
                stage=_stage_collector(stages))
        return n, stages

    for intern in (False, True):
        la, lb = tmp_path / f"legacy{intern}", tmp_path / f"batched{intern}"
        la.mkdir()
        lb.mkdir()
        n, stages_l = _build(la, LegacyWriteMode(), intern, 2 ** 20)
        mode = BatchedWriteMode()
        n_b, stages_b = _build(lb, mode, intern, 2 ** 20)
        assert n == n_b == 4
        _compare_epochs(la, lb, "x.lmdb")
        assert "compact" not in stages_b            # seal 不压实(M4)
        assert "rename" in stages_b
        assert not list(lb.glob("x.lmdb.*.cmp"))    # 不创建 .cmp
        data_mdb = lb / "x.lmdb.1" / "data.mdb"
        assert data_mdb.stat().st_size < 2 ** 20    # 未按 map 预分配(M3)
        assert "append_fallback=" in caplog.text    # batched seal 日志行在场


def test_legacy_synced_same_contract(tmp_path):
    """legacy_synced(每批提交自动落盘,#1978):同一记录集与 legacy 各建
    一次,键集/值/五旁表内容相同(_compare_epochs),且两族 data.mdb
    逐字节相同(cmp 级)——落盘时机不改内容,只改脏页什么时候写回
    (设计稿 §2.2 (3)/(7))。"""
    from ipdb._sources._lmdb import (
        Auto, LegacyWriteMode, SyncedLegacyWriteMode, rebuild_lmdb,
    )

    roots = []
    for name, mode in (("legacy", LegacyWriteMode()),
                       ("legacy_synced", SyncedLegacyWriteMode())):
        root = tmp_path / name
        root.mkdir()
        n = rebuild_lmdb(
            _CONTRACT_RECORDS, root / "x.lmdb",
            lambda e, d: None, covered=Auto, map_size=2 ** 20,
            intern_payloads=True, write_mode=mode)
        assert n == 4
        roots.append(root)
    _compare_epochs(roots[0], roots[1], "x.lmdb")
    a = roots[0] / "x.lmdb.1" / "data.mdb"
    b = roots[1] / "x.lmdb.1" / "data.mdb"
    assert a.read_bytes() == b.read_bytes(), "data.mdb"


def test_commit_dual_family_accepts_legacy_synced(tmp_path):
    """owner 声明 rebuild_write_mode = "legacy_synced" 时 commit_dual_family
    照常建库(#1978;改前非法名 fail-loud 抛 ValueError,红)。"""
    from ipdb._sources._lmdb import commit_dual_family

    records = [("1.2.3.0/24", {"v": 1}), ("4.5.6.0/24", {"v": 1})]
    c_dir = tmp_path / "c"
    c_dir.mkdir()
    owner_c = _BareOwner(c_dir)
    owner_c._path.write_text("ignored\n")
    owner_c.rebuild_write_mode = "legacy_synced"
    n4 = commit_dual_family(owner_c, records, cov4=None, cov6=None)
    assert n4 == 2
    env_c = _open_product(owner_c._lmdb_base)
    try:
        assert env_c.stat()["entries"] == 3      # 2 键 + payloads 描述符键
    finally:
        env_c.close()


def test_batched_append_fallback_keeps_unsorted_rows(tmp_path):
    """乱序输入(含同键重复)在声明有序时逐行退回普通写,两键都在、
    回退计数落实例、重复键后者覆盖;MapFullError 不在此路(只接
    KeyExistsError/False,见 test_batched_mapfull_not_swallowed)。变异
    M1(回退删掉)红;第三行与第二行值不同(返工建议 2):钉住
    「重复键后者覆盖」——丢了或没覆盖都会读到旧值而红。"""
    from ipdb._sources._lmdb import BatchedWriteMode, open_env_read, \
        rebuild_lmdb
    recs = [("10.2.0.0/24", {"v": 2}),      # 先大后小:追加被拒 → 退普通写
            ("10.1.0.0/24", {"v": 1}),
            ("10.1.0.0/24", {"v": 1, "x": 2})]   # 同键重复、异值:再退一次
    mode = BatchedWriteMode()
    envs = []
    n = rebuild_lmdb(recs, tmp_path / "t.lmdb",
                     lambda e, d: envs.append(e),
                     write_mode=mode, records_sorted=True,
                     intern_payloads=False, map_size=2 ** 20)
    assert n == 2                            # 两键,重复行归并
    assert mode.append_fallbacks == 2        # 10.1 首写 + 重复覆盖,各退一次
    env = open_env_read(tmp_path / "t.lmdb.1")
    try:
        keys = {}
        with env.begin() as txn:
            cur = txn.cursor()
            ok = cur.first()
            while ok:
                keys[cur.key()] = cur.value()
                ok = cur.next()
        assert len(keys) == 2
        # 重复键的终值 = 后者(评审亲核:append 同键异值返 False 不写,
        # 退普通 put 后覆盖 —— 丢了或没覆盖都会读到 b'{"v":1}' 而红)
        assert b'"x":2' in next(v for k, v in keys.items()
                                if k.endswith(bytes([24])))
    finally:
        env.close()


class _AppendMapFullTxn:
    """put(append=True) 抛 MapFullError、普通 put 成功的假事务:钉住
    「只接 KeyExistsError,False 退回;MapFullError 必须原样抛出」。
    变异 M2(改成 except lmdb.Error)会把 MapFullError 吞成回退写,
    本用例红(服务器原型崩 MDB_BAD_TXN 的教训,README-pr3b-proto.md)。"""

    def put(self, k, v, append=False, db=None):
        if append:
            raise lmdb.MapFullError("map full on append")
        return True

    def get(self, k, db=None):
        return None


def test_batched_mapfull_not_swallowed():
    """映射满必须从 put_batch 原样抛给 _flush(事务中止 → 扩映射 → 重试),
    不许被回退分支吞掉。"""
    from ipdb._sources._lmdb import BatchedWriteMode
    mode = BatchedWriteMode()
    batch = [(b"\x01", 10, b"e", b"", None)]   # 五元组(#1866 PR-3)
    with pytest.raises(lmdb.MapFullError):
        mode.put_batch(_AppendMapFullTxn(), batch, None, None, 1,
                       sorted_input=True)


def test_rebuild_lmdb_body_free_of_write_mode_details():
    """AST 守卫(#658 PR3b;返工建议 3 扩四函数):rebuild_lmdb、
    _dual_rebuild_one_pass、_commit_lane、_Lane.flush 四个函数体内(文档
    串除外)不得出现 writemap / append=True / compact —— 写法细节全在
    两个实现里,接缝与一遍分流保持写法无关(PR3c 把写库循环搬进
    _Lane.flush、提交段搬进 _commit_lane 后,守卫跟着搬家的段落走)。"""
    import ipdb._sources._lmdb as _lmdb_mod
    src = Path(inspect.getfile(_lmdb_mod)).read_text()
    tree = ast.parse(src)
    wanted = {"rebuild_lmdb", "_dual_rebuild_one_pass", "_commit_lane"}
    found: dict = {}

    def _visit(node, cls):
        for child in ast.iter_child_nodes(node):
            if isinstance(child, ast.ClassDef):
                _visit(child, child.name)
            elif isinstance(child, ast.FunctionDef):
                qual = f"{cls}.{child.name}" if cls else child.name
                if qual in wanted or (cls == "_Lane" and child.name == "flush"):
                    found[qual] = child
                _visit(child, cls)
            else:
                _visit(child, cls)

    _visit(tree, "")
    missing = (wanted | {"_Lane.flush"}) - set(found)
    assert not missing, f"守卫没找到目标函数(函数被改名/搬家时同步改本用例): {sorted(missing)}"
    for qual, fn in found.items():
        body = fn.body
        if (body and isinstance(body[0], ast.Expr)
                and isinstance(body[0].value, ast.Constant)):
            body = body[1:]                  # 剥文档串
        offences = []
        for node in ast.walk(ast.Module(body=body, type_ignores=[])):
            if isinstance(node, ast.keyword) and node.arg in (
                    "writemap", "append", "compact"):
                offences.append(f"{qual}: keyword {node.arg}= line {node.value.lineno}")
            name = getattr(node, "id", None) or getattr(node, "attr", None)
            if isinstance(name, str) and ("writemap" in name or "compact" in name):
                offences.append(f"{qual}: name {name} line {getattr(node, 'lineno', '?')}")
        assert not offences, offences


def test_selection_switch_via_greensnow(tmp_path, caplog):
    """选择开关生效(#658 PR3b):greensnow 属性翻 batched(经子类声明,
    原类不动)重建 → 走 BatchedWriteMode(seal 日志 append_fallback= 在场、
    提交段无 compact 段),产物可查询。变异 M6(commit_dual_family 恒选
    legacy)红。"""
    import logging

    class _BatchedGreensnow(GreensnowSource):
        rebuild_write_mode = "batched"       # 临时翻属性,原类不动

    (tmp_path / "greensnow.txt").write_text("1.2.3.4\n5.6.7.8\n# c\n")
    s = _BatchedGreensnow(tmp_path)
    caplog.clear()
    with caplog.at_level(logging.INFO, logger="ipdb._sources._lmdb"):
        n = s.rebuild()
    assert n == 2
    assert s.query("1.2.3.4")
    assert "append_fallback=" in caplog.text
    assert not list(tmp_path.glob("greensnow.txt.lmdb.*.cmp"))
    s._reader.close()


def test_one_pass_dual_family_uses_batched_mode(tmp_path, caplog):
    """一遍分流路径的写法接线(#658 PR3b 评审返工必改 3):两族都未收敛
    时 rebuild_dual_family 走 _dual_rebuild_one_pass,那里吃同一份
    write_mode / records_sorted(与单族路径同一个解析,不另写第二份);
    显式传 BatchedWriteMode 时两个 lane 都走新写法:提交段心跳无 compact、
    seal 日志 append_fallback= 在场、两侧目录无 .cmp。
    变异 M7(解析改回恒 DEFAULT_WRITE_MODE)→ lane 换 Legacy → compact
    段出现在场,本用例红。"""
    import logging
    from ipdb._sources._lmdb import BatchedWriteMode, rebuild_dual_family

    recs = [("1.0.0.0/24", {"v": 1}),
            ("1.0.1.0/24", {"v": 2}),
            ("::1/128", {"v": 3})]
    stages: list = []
    caplog.clear()
    with caplog.at_level(logging.INFO, logger="ipdb._sources._lmdb"):
        n4, n6 = rebuild_dual_family(
            recs, tmp_path / "t4.lmdb", tmp_path / "t6.lmdb",
            on_commit4=lambda e, d: None, on_commit6=lambda e, d: None,
            intern_payloads=False, stage=_stage_collector(stages),
            write_mode=BatchedWriteMode(), records_sorted=True)
    assert (n4, n6) == (2, 1)
    assert "compact" not in stages           # 两个 lane 都 batched(M7 红)
    assert "sync" in stages and "rename" in stages
    assert "append_fallback=" in caplog.text  # 两条 seal 日志都在场
    assert not list(tmp_path.glob("t4.lmdb.*.cmp"))
    assert not list(tmp_path.glob("t6.lmdb.*.cmp"))
