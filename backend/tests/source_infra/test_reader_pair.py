"""#630:源重载时 reader 与 disjoint 一次换完(槽;`_reader`/`_reader6` 只读,#645)。

并发用例的构造(照 tests/core/test_lmdb_disjoint.py 的建库写法):两个真
LMDB 库,不相交库 D(disjoint=True)与嵌套库 N(10.0.0.0/8 +
10.1.0.0/16,disjoint=False),探测地址 10.255.0.9 两库都命中(N 里只有
父段 /8 覆盖)。于是:(D, True) 命中;(N, False) 命中(走前缀探测);
错配 (N, True) 返回 {}(漏报);错配 (D, False) 命中(慢)。断言恒为
「结果非 {}」——旧实现分两次写,读线程撞上「新 reader + 旧 flag」或反向
就会撕开,这里抓的就是它。
"""
import ast
import inspect
import os
import shutil
import sys
from pathlib import Path
import threading
import time

import pytest

from ipdb._sources._base import IpListSource, SourceBase
from ipdb._sources._lmdb import load_v6_side_state, rebuild_lmdb
from ipdb._sources.cn_isp import ChineseISPSource
from ipdb._sources.ipinfo_lite import IPinfoLiteSource

PROBE = "10.255.0.9"          # 两库都命中;N 里只有父段 /8 覆盖
PROBE6 = "2001:db8::9"        # v6 同款:嵌套库 6 里只有父段 /32 覆盖

_DISJOINT = [("10.0.0.0/8", {"a": 1}), ("20.0.0.0/16", {"a": 2})]
_NESTED = [("10.0.0.0/8", {"a": 1}), ("10.1.0.0/16", {"a": 2})]
# 与 v4 同构的真相交:/48 不落在 /32 里(db8 ≠ db9),detect_disjoint 判 True
# (旧值 2001:db8:2::/48 嵌在 /32 里判 False——评审 M1 发现,用它建「True 档」
# 实际建出 False 档)。
_DISJOINT6 = [("2001:db8::/32", {"a": 1}), ("2001:db9:2::/48", {"a": 2})]
_NESTED6 = [("2001:db8::/32", {"a": 1}), ("2001:db8:1::/48", {"a": 2})]


class _S(IpListSource):
    name, filename, url, fields = "t630", "t630.csv", "http://x", ("a",)


@pytest.fixture
def fast_switch():
    """sys.setswitchinterval 调到最小(必须还原:source_infra 目录单进程
    合跑,别污染同进程的其它用例)。"""
    old = sys.getswitchinterval()
    sys.setswitchinterval(1e-6)
    yield
    sys.setswitchinterval(old)


def _build_env(tmp_path, records, tag, ip_version=4):
    """建一个真 LMDB 库并按 read_ptr 打开 env,返回 (base, env)。
    env 不显式 close(与 test_lmdb_disjoint 的用法一致,进程收尾回收)。"""
    from ipdb._sources._lmdb import open_env_read, read_ptr
    base = tmp_path / f"{tag}.lmdb"
    rebuild_lmdb(iter(records), base, on_commit=lambda e, d: None,
                 ip_version=ip_version)
    env = open_env_read(base.parent / f"{base.name}.{read_ptr(base)}")
    return base, env


def _run_stress(switch_pair, query, probe, tmp_path, ip_version,
                rounds=4, seconds=1.0, readers=3):
    """应力骨架:写线程在 (D, True) 与 (N, False) 之间交替写槽,读线程
    循环 query(probe) 断言非 {}。reader 断言失败经 errors 传回主线程
    (线程内 assert 不会自己 fail 测试)。

    多轮机制:撕开窗口(写线程换对的间隙落在读线程取 reader 与取
    disjoint 之间)被 GIL 派发粒度稀释,单轮 2 读者 ×1s 实测约 1/6 次才
    撞见(M1 变异实测);本函数默认的 4 轮 × 3 读者 ×1s(seconds=1.0,
    代码默认值)在 M1 变异实测 5/5 次红,累计撞见率 >95% 即在此档测得。
    修复后的代码单次解包是原子的,不可能假红,轮数只加检测力。"""
    d_base, d_env = _build_env(tmp_path, _DISJOINT if ip_version == 4
                               else _DISJOINT6, f"{probe}-d",
                               ip_version=ip_version)
    n_base, n_env = _build_env(tmp_path, _NESTED if ip_version == 4
                               else _NESTED6, f"{probe}-n",
                               ip_version=ip_version)
    for rnd in range(rounds):
        stop = threading.Event()
        errors: list[BaseException] = []
        writes = 0

        def writer():
            nonlocal writes
            use_d = True
            while not stop.is_set():
                switch_pair(d_env, True) if use_d else switch_pair(n_env, False)
                writes += 1
                use_d = not use_d

        def reader():
            while not stop.is_set():
                try:
                    if query(probe) == {}:
                        errors.append(AssertionError(
                            f"查询 {probe} 返回空:配对撕开了"))
                        stop.set()
                        return
                except BaseException as e:      # noqa: BLE001 — 原样传回主线程
                    errors.append(e)
                    stop.set()
                    return

        switch_pair(d_env, True)               # 起点先放完整一对,别让读线程见 (None, False)
        wt = threading.Thread(target=writer)
        rts = [threading.Thread(target=reader) for _ in range(readers)]
        wt.start()
        for rt in rts:
            rt.start()
        deadline = time.monotonic() + seconds
        while time.monotonic() < deadline:   # 时长是下限:撞见窗口靠采样量
            time.sleep(0.01)
        stop.set()
        wt.join(timeout=10)
        for rt in rts:
            rt.join(timeout=10)
        assert writes > 1000, f"第 {rnd} 轮写线程没真在换:writes={writes}"
        assert not errors, errors[:3]


def test_reader_pair_swap_never_tears_v4(tmp_path, fast_switch):
    s = _S(tmp_path)
    _run_stress(s._set_reader4, s.query, PROBE, tmp_path, ip_version=4)


def test_reader_pair_swap_never_tears_v6(tmp_path, fast_switch):
    s = _S(tmp_path)
    _run_stress(s._set_reader6, s.query, PROBE6, tmp_path, ip_version=6)


# ── 真 load 对 query(端到端;不用私有写入口)──
# 两个纪元目录(D 不相交 / N 嵌套)挂在同一 base 下,写线程按生产提交
# 同序(先 sidecar 后 ptr)交替换向,每轮调 s.load();读线程循环 query
# 断言非 {}。master 上必红(测得到「新 reader + 旧 disjoint」窗口),改后绿。

def test_load_swap_never_tears_query(tmp_path, fast_switch):
    from ipdb._sources._lmdb import disjoint_path, open_env_read, read_ptr

    s = _S(tmp_path)
    base = s._lmdb_base
    # 8 个纪元目录(偶数位 = 不相交 D,奇数位 = 嵌套 N),轮换写 ptr:
    # 被换下的旧 env 在槽被替换后由引用计数立刻 GC-close,而 py-lmdb 的
    # 「同进程已打开」注册表要等 close() 走完才注销;若只有 2 个纪元来回
    # 切,下一次 open 同路径会撞进这个 GC-close 窗口(实测偶发
    # "already open in this process"——与被测的撕裂窗口无关的 py-lmdb
    # 注册表竞态)。8 路轮换让同路径重现隔 >10ms,竞态实际不可达。
    # 每个纪元目录独立构建一份(rebuild_lmdb 每 base 只保留最新纪元,
    # 同一 base 连建会把老纪元 prune 掉);建完把纪元目录改名挂到源自己
    # 的 _lmdb_base 名下(load() 按 filename 派生的 base 找 ptr/纪元目录)。
    EPOCHS = [101, 202, 303, 404, 505, 606, 707, 808]
    for i, ep in enumerate(EPOCHS):
        b, env = _build_env(tmp_path,
                            _DISJOINT if i % 2 == 0 else _NESTED,
                            f"swap-{i}")
        # #1584:close 后再改名——lmdb 3.0 的同进程双开守卫改按
        # (st_dev, st_ino) 认文件(上游 py-lmdb issue #491),同一文件换路径
        # 再开会被拒(2.3 按 realpath 认不出)。这也正是 rebuild 提交段
        # 「rename closed env dir」不变量的要求,测试构造对齐它。
        env.close()
        shutil.move(str(b.parent / f"{b.name}.{read_ptr(b)}"),
                    str(tmp_path / f"{base.name}.{ep}"))
    ptr, side = base.parent / f"{base.name}.ptr", disjoint_path(base)
    flags = {ep: (i % 2 == 0) for i, ep in enumerate(EPOCHS)}

    # cleanup_stale 会把 ptr 不指向的纪元目录当垃圾删掉(IP_RADAR_POOL_CHILD
    # 下是 no-op,批查询 worker 同款豁免)——测试里两端纪元都要活,借用同款旗标。
    old_flag = os.environ.get("IP_RADAR_POOL_CHILD")
    os.environ["IP_RADAR_POOL_CHILD"] = "1"
    try:
        stop = threading.Event()
        errors: list[BaseException] = []
        loads = 0

        def writer():
            nonlocal loads
            idx = 0
            while not stop.is_set():
                epoch = EPOCHS[idx % len(EPOCHS)]
                side.write_text(f"{epoch} {int(flags[epoch])}")   # 先 sidecar
                ptr.write_text(str(epoch))                        # 后 ptr(生产同序)
                try:
                    s.load()
                except BaseException as e:     # noqa: BLE001 — 原样传回主线程
                    errors.append(e)
                    stop.set()
                    return
                loads += 1
                idx += 1

        def reader():
            # 单读线程:两个自旋读者会把写线程饿到 ~200 load/s(GIL 实测),
            # 一个读者下写线程 ~700 load/s,窗口采样密度反而更高。
            while not stop.is_set():
                try:
                    if s.query(PROBE) == {}:
                        errors.append(AssertionError(
                            f"查询 {PROBE} 返回空:load 换向撕开了"))
                        stop.set()
                        return
                except BaseException as e:     # noqa: BLE001
                    errors.append(e)
                    stop.set()
                    return

        ptr.write_text(str(EPOCHS[0]))         # 起点先落盘上状态
        side.write_text(f"{EPOCHS[0]} 1")
        s.load()
        wt = threading.Thread(target=writer)
        rt = threading.Thread(target=reader)
        wt.start()
        rt.start()
        deadline = time.monotonic() + 2.0
        while time.monotonic() < deadline and loads <= 200:
            time.sleep(0.01)
        stop.set()
        wt.join(timeout=30)
        rt.join(timeout=30)
        # 先看 errors(读者抓到撕裂时的第一手证据),再看写线程活着
        assert not errors, errors[:3]
        assert loads > 200, f"写线程没真在 load:loads={loads}"
    finally:
        if old_flag is None:
            os.environ.pop("IP_RADAR_POOL_CHILD", None)
        else:
            os.environ["IP_RADAR_POOL_CHILD"] = old_flag


# ── 兼容属性退役后的形状(#645)──

def test_compat_attrs_retired_shape():
    """#645 退役后的面就是长的这样:_reader/_reader6 只读(getter 在挣
    钱:health() 与测试里的 .close() 经它拿句柄),setter 与 _disjoint/_disjoint6
    整体删除;写入口只剩 _set_reader4/_set_reader6(上面的槽守卫钉死)。"""
    assert SourceBase._reader.fset is None
    assert SourceBase._reader6.fset is None
    assert "_disjoint" not in SourceBase.__dict__
    assert "_disjoint6" not in SourceBase.__dict__


def test_subclasses_do_not_revive_retired_attrs():
    """评审建议 4:形状用例只看 SourceBase;某个源类自己把 `_reader` 定义成
    普通类属性(遮住只读 property,实例赋值就重新能写)或复活 `_disjoint`,
    三道守卫都不红——这里按源类枚举补一道。"""
    revived = []
    stack = [SourceBase]
    seen = set()
    while stack:
        cls = stack.pop()
        if cls in seen:
            continue
        seen.add(cls)
        stack.extend(cls.__subclasses__())
        for name in ("_reader", "_reader6", "_disjoint", "_disjoint6"):
            if name in cls.__dict__ and cls is not SourceBase:
                revived.append(f"{cls.__name__}.{name}")
    assert not revived, revived


# ── _load_v6_side 的落点 ──
# 库必须建在源自己的 _lmdb6_base 上(评审 M1:旧写法建在 v6side.lmdb,与
# 源的 <filename>.v6.lmdb 两条路径,_load_v6_side 走 ptr 早退,断言比的全
# 是零态空跑)。参数化两档:真相交库 → flag True,嵌套库 → flag False。

@pytest.mark.parametrize("records,flag", [(_DISJOINT6, True), (_NESTED6, False)])
def test_load_v6_side_lands_in_slot(tmp_path, records, flag):
    s = _S(tmp_path)
    base, env = _build_env(tmp_path, records, "t630.csv.v6", ip_version=6)
    assert base == s._lmdb6_base            # 建错路径立刻炸,不再空跑
    s._load_v6_side()
    assert s._reader6 is not None
    assert s._pair6[1] is flag
    assert s._pair6 == (s._reader6, flag)
    env.close()


# ── 「写入口只写一次」源码级守卫(#630 评审 S1)──
# 相邻两写在并发用例下不可观测(见 _run_stress docstring 的 M2a 实测:
# STORE 间隙 ~ns 级,远小于 GIL 派发粒度),故用结构守卫而不是加应力:
# 凡对 self._pair4/self._pair6 的直接赋值(ast.Assign;__init__ 的带注解
# 初始化是 AnnAssign,不计入),所在函数只许是两个写入口
# `_set_reader4`/`_set_reader6`,且每处恰好一次(#645 起兼容 setter 已删)。
# 先例:
# tests/core/test_registry_front_door.py:126-150(AST 契约同款)。

_PAIR_SLOTS = ("_pair4", "_pair6")
_PAIR_WRITER_FUNCS = frozenset({"_set_reader4", "_set_reader6"})
_RETIRED_ATTRS = frozenset({"_reader", "_reader6", "_disjoint", "_disjoint6"})


def _direct_pair_writes(fn):
    """函数体内对 self._pair4/_pair6 的 ast.Assign 清单;不深入嵌套函数
    (赋值归属最内层 def)。"""
    writes = []
    stack = list(fn.body)
    while stack:
        node = stack.pop()
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef, ast.Lambda)):
            continue
        if isinstance(node, ast.Assign):
            for t in node.targets:
                if (isinstance(t, ast.Attribute)
                        and isinstance(t.value, ast.Name)
                        and t.value.id == "self"
                        and t.attr in _PAIR_SLOTS):
                    writes.append((node.lineno, t.attr))
        stack.extend(ast.iter_child_nodes(node))
    return writes


def test_pair_slots_assigned_only_in_entry_points():
    tree = ast.parse(inspect.getsource(SourceBase))
    offences, per_func = [], {}
    for node in ast.walk(tree):
        if not isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
            continue
        _banned_setattr_self(node, offences)
        writes = _direct_pair_writes(node)
        if not writes:
            continue
        per_func[node.name] = writes
        if node.name not in _PAIR_WRITER_FUNCS:
            offences.append(
                f"{node.name}:{writes[0][0]} 对槽直接赋值(不在写入口名单)")
        elif len(writes) != 1:
            offences.append(
                f"{node.name} 对槽赋值 {len(writes)} 次(入口只许写一次)")
    assert not offences, offences
    # 两个写入口各恰好一处,少了同样是漂移(__init__ 是 AnnAssign,不在表里)
    assert set(per_func) == {"_set_reader4", "_set_reader6"}


def _banned_setattr_self(fn, offences):
    """#645:setter 已删,`setattr(self, "_reader"/"_disjoint"/…, …)` 是
    绕开写入口名单的字符串写法(槽守卫抓不到)——出现即红。槽名
    `_pair4`/`_pair6` 同禁(评审建议 2:`setattr(self, "_pair4", …)` 连写
    两次就是分两步写一对值的原样回潮)。"""
    for node in ast.walk(fn):
        if (isinstance(node, ast.Call) and isinstance(node.func, ast.Name)
                and node.func.id == "setattr" and len(node.args) >= 2
                and isinstance(node.args[1], ast.Constant)
                and node.args[1].value in _RETIRED_ATTRS | frozenset(_PAIR_SLOTS)):
            offences.append(f"{fn.name}:{node.lineno} setattr 绕开写入口")


def test_rebuild_commit_is_one_pair_callback():
    """rebuild 提交尾一对值一次交出(#646)的源码级守卫:

    1. `rebuild_lmdb` 参数表里没有旧回调名(换句柄/标记两个旧可选回调,
       名字下方用拼接构造:残留检查门 rg 0 命中),提交尾函数 `_commit_lane`
       (#658 PR3c 从 rebuild_lmdb 提出,单族/双族共用)函数体里对
       `on_commit` 的调用恰好 1 处(分两次交出即旧三步舞回潮);两个函数的
       回调参数都必填、无默认值(改成可选即红);
    2. 四个产品文件不许出现 `setattr(<对象>, "_reader"/"_disjoint"/…, …)`
       字符串形式的属性写。四文件扫描盖 `_lmdb.py`/`_source_base.py`/
       `firehol.py`/`ipinfo_lite.py`,与上面只盖 SourceBase 的
       `_banned_setattr_self` 互补(#645 同源:字符串写法绕过写入口名单)。先例:
       tests/core/test_registry_front_door.py:126-150(同款 AST 契约)。"""
    import ipdb._sources._lmdb as _lmdb

    # 名字拼接构造:#646 残留检查门要求仓根 rg 旧名 0 命中(见 brief 门清单),
    # 守卫自身不得出现字面量
    old_setter_names = {"reader_" + "setter", "flag_" + "setter"}
    # 提交尾函数(#658 PR3c 从 rebuild_lmdb 提出):on_commit 恰一次
    src = inspect.getsource(_lmdb._commit_lane)
    tree = ast.parse(src)
    fn = tree.body[0]
    argnames = {a.arg for a in fn.args.args} | {a.arg for a in fn.args.kwonlyargs}
    assert not (old_setter_names & argnames), argnames
    on_commit_calls = [
        node for node in ast.walk(fn)
        if isinstance(node, ast.Call) and isinstance(node.func, ast.Name)
        and node.func.id == "on_commit"
    ]
    assert len(on_commit_calls) == 1, len(on_commit_calls)
    # rebuild_lmdb 本身不经手回调(提交尾已提出去);钉它不许再出现
    # on_commit 调用(回归即 = 尾巴回潮)。
    rl_src = inspect.getsource(_lmdb.rebuild_lmdb)
    assert not any(isinstance(node, ast.Call) and isinstance(node.func, ast.Name)
                   and node.func.id == "on_commit"
                   for node in ast.walk(ast.parse(rl_src)))
    backend_root = Path(inspect.getfile(_lmdb)).parents[2]   # …/backend
    # 3. 「必填」这条——#646 真正堵的洞——要钉住:rebuild_lmdb 的三个
    #    positional 都没有默认值;rebuild_dual_family 的 on_commit4/6 是
    #    keyword-only 且无默认值(改成「可选、缺省跳过」上面两条都不会红)。
    rl_fn = ast.parse(rl_src).body[0]
    assert not rl_fn.args.defaults, rl_fn.args.defaults
    assert [a.arg for a in rl_fn.args.args][:3] == ["records", "base", "on_commit"]
    dfn = ast.parse(inspect.getsource(_lmdb.rebuild_dual_family)).body[0]
    kw = [a.arg for a in dfn.args.kwonlyargs]
    assert "on_commit4" in kw and "on_commit6" in kw, kw
    for name, default in zip(kw, dfn.args.kw_defaults):
        if name in ("on_commit4", "on_commit6"):
            assert default is None, (name, ast.dump(default))
    assert not (old_setter_names & (set(kw) | {a.arg for a in dfn.args.args}))
    # 4. 四个产品文件里每个 rebuild_dual_family( 调用的 on_commit4= /
    #    on_commit6= 必须是 `<x>._set_reader4` / `<x>._set_reader6`(或转发的
    #    形参名),不许是丢值的 lambda(直调站点漏接,上面的 setattr 扫描抓不到)。
    allowed = {"_set_reader4", "_set_reader6", "on_commit4", "on_commit6"}
    weak = []
    for rel in ("ipdb/_sources/_lmdb.py", "ipdb/_source_base.py",
                "ipdb/_sources/firehol.py", "ipdb/_sources/ipinfo_lite.py"):
        ptree = ast.parse((backend_root / rel).read_text())
        for node in ast.walk(ptree):
            if not (isinstance(node, ast.Call)
                    and getattr(node.func, "id", getattr(node.func, "attr", None))
                    == "rebuild_dual_family"):
                continue
            for kw_ in node.keywords:
                if kw_.arg in ("on_commit4", "on_commit6"):
                    v = kw_.value
                    name = getattr(v, "attr", None) or getattr(v, "id", None)
                    if name not in allowed:
                        weak.append(f"{rel}:{node.lineno} {kw_.arg}={ast.dump(v)[:40]}")
    assert not weak, weak

    banned = {"_reader", "_disjoint", "_reader6", "_disjoint6"}
    offenders = []
    for rel in ("ipdb/_sources/_lmdb.py", "ipdb/_source_base.py",
                "ipdb/_sources/firehol.py", "ipdb/_sources/ipinfo_lite.py"):
        ptree = ast.parse((backend_root / rel).read_text())
        for node in ast.walk(ptree):
            if (isinstance(node, ast.Call) and isinstance(node.func, ast.Name)
                    and node.func.id == "setattr" and len(node.args) >= 2
                    and isinstance(node.args[1], ast.Constant)
                    and node.args[1].value in banned):
                offenders.append(f"{rel}:{node.lineno} setattr {node.args[1].value!r}")
    assert not offenders, offenders


def test_rebuild_dual_family_only_inside_commit_dual_family():
    """#656 结构性守卫:产品代码(ipdb/**/*.py)里名为 rebuild_dual_family
    的调用或导入只许出现在 _lmdb.commit_dual_family 函数体内。

    本票删掉的模式 = 源直调 rebuild_dual_family 再手写六态回写尾巴;
    现有规则(:389 起的 on_commit 接线扫描)只盖四个旧文件,新源文件
    不在扫面内,抓不住回潮。走本门:新源重建一律经 commit_dual_family。
    """
    import ipdb._sources._lmdb as _lmdb

    backend_root = Path(inspect.getfile(_lmdb)).parents[2]   # …/backend
    offences = []
    for p in sorted((backend_root / "ipdb").rglob("*.py")):
        rel = p.relative_to(backend_root).as_posix()
        tree = ast.parse(p.read_text())
        # 豁免面 = commit_dual_family 函数体内的节点(按节点身份比对)
        exempt_ids = set()
        if rel == "ipdb/_sources/_lmdb.py":
            cdf = next(n for n in tree.body
                       if isinstance(n, ast.FunctionDef)
                       and n.name == "commit_dual_family")
            exempt_ids = {id(n) for n in ast.walk(cdf)}
        for node in ast.walk(tree):
            if isinstance(node, ast.ImportFrom) and any(
                    a.name == "rebuild_dual_family" for a in node.names):
                offences.append(f"{rel}:{node.lineno} import rebuild_dual_family")
            elif (isinstance(node, ast.Call)
                  and getattr(node.func, "id",
                              getattr(node.func, "attr", None))
                  == "rebuild_dual_family"
                  and id(node) not in exempt_ids):
                offences.append(f"{rel}:{node.lineno} call rebuild_dual_family")
    assert not offences, offences


# ── 不许拷贝回来(先例 tests/source_infra/test_source_query_shapes.py:26-32)──

def test_no_copied_lifecycle_overrides():
    assert "load" not in ChineseISPSource.__dict__
    assert "query" not in ChineseISPSource.__dict__
    assert "query" not in IPinfoLiteSource.__dict__
    assert "_query6" not in IPinfoLiteSource.__dict__
