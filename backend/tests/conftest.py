"""Shared test fixtures/helpers for the ipdb test suite."""
import asyncio
import functools
import os
import subprocess
import sys
import tempfile
import threading
import warnings
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

# 缺省数据目录兜底,模块顶部版(#909 路径冻结修复):注册表源的库/原始路径
# 在 ipdb **导入时**一次性冻结(build_default_registry → _discover_sources(
# _paths.data_dir()),backend/ipdb/_registry.py build_default_registry)。
# #606 的旧兜底是 session 夹具,生效在收集之后——那时 ipdb 已导入,路径早
# 冻在真 backend/data,测试进程照旧写真目录(.ptr 纪元残留),随后 dedup
# 体检门向上找到该目录读到残缺纪元 → 假红。所以兜底必须发生在任何 ipdb
# import 之前:本文件由 pytest 在收集测试模块之前导入,顶部赋值即早于全部
# 测试触发的 ipdb 导入。本文件顶部不得 import ipdb(不抢在 env 之前触发
# 注册表冻结);要读真数据的用例照旧显式 setenv 真路径(不经注册表的直接
# 文件读不受冻结影响,见 tests/sources/test_dedup_ratio_inline_gate.py)。
# ── #1151:环境不再能把测试进程的注册表指到别处 ──
# 写入通道(事实包 facts-1151.md,#606 取证 dev/arch-r4-scan/606/data_writes.md
# 抓到过现行):单例 UpdateManager 的 worker 是 daemon 线程
# (backend/ipdb/_tasks.py:401),任何一条没把 _startup 打桩的 lifespan 测试
# 都会把真源的下载+重建排进全局队列;测试结束后线程继续跑,写的目录是
# import 期冻结的那个。旧判定「IP_RADAR_DATA_DIR 未设才兜底」意味着「环境
# 指着真 backend/data 跑全量」时后台线程就写真目录。现在改为:未显式设
# IP_RADAR_ACCEPT_REAL_DATA=1 时,一律钉临时目录并覆盖 IP_RADAR_DATA_DIR;
# 卡 4-2(U1)起每测夹具再把 IP_RADAR_DATA_DIR 指到当测的 tmp_path/data
# 并换注册表,测试体永远不写 ambient。显式接受时只保留 import 期 /
# 收集期的旧语义(import 期注册表仍冻结在环境目录,告警),每测隔离
# 照样生效——开关不再能让测试体写到真目录。
# 原环境值记入模块级常量,供守卫测试(tests/core/test_conftest_pins_data_dir.py)
# 断言。要读真数据的门(tests/sources/test_dedup_ratio_inline_gate.py、
# tests/source_infra/test_batched_write_mode_guard.py)从测试文件位置向上找真目录,
# 不依赖本变量,不受影响。症状层兜底(#999/PR #1158 对小纪元跳过)不动。
_AMBIENT_IP_RADAR_DATA_DIR = os.environ.get("IP_RADAR_DATA_DIR")
_ACCEPT_REAL_DATA = os.environ.get("IP_RADAR_ACCEPT_REAL_DATA") == "1"
if _ACCEPT_REAL_DATA:
    warnings.warn(
        "IP_RADAR_ACCEPT_REAL_DATA=1:import 期 / 收集期的注册表仍指环境给的"
        f"数据目录({_AMBIENT_IP_RADAR_DATA_DIR or '<backend>/data 缺省'}),"
        "这段窗口(及残留 daemon 线程)可能写真目录(#1151)——仅限显式"
        "接受受控风险时使用。每测夹具随后仍把 IP_RADAR_DATA_DIR 指到当测"
        "的临时目录并换注册表(card4 U1),测试体不再写环境目录;"
        "指向真目录跑全量时,收尾清点比对仍会把本进程在 import / 收集期"
        "窗口对它的写入报成改动(运行记录文件也在盯的范围内、不豁免)。")
else:
    # 目录要真建出来(#909 后并入的 #906 磁盘告警对 data_dir 真跑
    # shutil.disk_usage/statvfs,目录不存在直接 FileNotFoundError;
    # 旧 #606 session 夹具同款有 data.mkdir(),上移时语义照携)。
    # TemporaryDirectory 对象模块级持有(修批 S-1:原 mkdtemp 从不清理,
    # 每次会话漏一个 /tmp/ipradar-test-data-*;TemporaryDirectory 在
    # 进程退出时统一删,注册表经测试写出的残留也随之回收)。
    _TEST_DATA = tempfile.TemporaryDirectory(prefix="ipradar-test-data-")
    _data = Path(_TEST_DATA.name) / "data"
    _data.mkdir(parents=True, exist_ok=True)
    os.environ["IP_RADAR_DATA_DIR"] = str(_data)

# #1357 外部阳性对照(--exclusive 附加组)测试缺省关:单测零网络、
# 零真数据目录写入(#1151 清点门);要测它的用例自己 setenv 开
# (tests/eval/test_external_control.py 同款缝)。
os.environ["IP_RADAR_EVAL_EXTERNAL_CONTROL"] = "0"

# admin 认证 fixture 常量(Task 3):bootstrap_admin 的默认邮箱 + 测试密码。
ADMIN_EMAIL = "admin@ipradar.local"
ADMIN_PASSWORD = "s3cret-pass-123"

# API key JWT secret(Task 4):conftest fixture 与用例内伪造 token 共用同值。
KEY_JWT_SECRET = "x" * 48

# Task 6:四查询端点(query/upload stream、lookup、stix)挂 api_key_dep 后
# 匿名 TestClient(无 Origin/Referer)会 401。TestClient Host 恒 testserver,
# _same_origin 对 Host 比对 scheme 不敏感 → 既有测试作为同源浏览器请求放行,
# 继续测它们原本测的东西(门控/400/503 语义),不是鉴权。
SAME_ORIGIN = {"Origin": "https://testserver"}


def run_probe_under_seed(script: str, seed: str, *, cwd, timeout: int = 120) -> str:
    """跨哈希种子探测脚手架共用 helper(#1192 终审 P2-8,统一 1062/1153
    两套各写一版的口径):子进程继承 os.environ 再钉 PYTHONHASHSEED,
    返回 stdout(由调用方 json.loads 解析,不在测试里 eval)。"""
    import subprocess

    env = dict(os.environ)
    env["PYTHONHASHSEED"] = seed
    out = subprocess.run([sys.executable, "-c", script], cwd=cwd, env=env,
                         check=True, capture_output=True, text=True,
                         timeout=timeout)
    return out.stdout


# ── 真目录清点比对(#1151 第 E 招,brief-1151.md §5.3)──
# A 招(顶部兜底钉临时目录)负责拦,E 招负责发现:整个 pytest 会话开始前
# (pytest_sessionstart,连收集期导入测试文件的写入也看得见)和结束后
# 各清点一遍被盯目录,两边不一样就红并点名文件。实测(2026-12-16 两轮
# 全量,brief-1151.md §3)真目录里留下的全是运行记录文件,所以盯整个
# 目录,不只盯纪元/.ptr。跳过 lock.mdb:只读打开 LMDB 也会新建它
# (8192 字节,真目录 116 个 data.mdb 只有 42 个 lock.mdb),不跳必假红。
# .ptr 额外记内容哈希:指针从 3 改 4 再把 mtime 拨回去也要被抓到。

def _dir_inventory(root: Path) -> dict[str, tuple[int, int, str | None]]:
    """相对路径 → (大小, mtime 纳秒, .ptr 的内容哈希);跳过 lock.mdb。"""
    import hashlib

    inv: dict[str, tuple[int, int, str | None]] = {}
    for p in sorted(root.rglob("*")):
        if p.is_file() and p.name != "lock.mdb":
            rel = str(p.relative_to(root))
            h = hashlib.sha256(p.read_bytes()).hexdigest() if p.suffix == ".ptr" else None
            st = p.stat()
            inv[rel] = (st.st_size, st.st_mtime_ns, h)
    return inv


def _inventory_diff(before, after):
    """返回 (新增, 删除, 改动) 三份相对路径清单,各自排好序。"""
    added = sorted(set(after) - set(before))
    removed = sorted(set(before) - set(after))
    changed = sorted(k for k in set(before) & set(after) if before[k] != after[k])
    return added, removed, changed


# ── #1904:写入归因(sys.addaudithook)──
# 清点比对盯的是共享真目录,同一台机器上别的会话 / 脚本(ops 门、另一条
# 车道的全量门)同时在写时,差异会被记到本会话头上误报 error(2026-12-23
# #1859 票 A 的门实测 7516 passed, 1 error)。修法:sessionstart 装一条
# 审计钩子,只记录「本进程自己」往被盯目录的写类 open / 删改路径;收尾
# 比对时只把「本进程写过/删过的路径」判红,没归到本进程头上的差异降为
# warning(证据不灭失:外部写入者仍在,只是不再算本会话的错)。原本要
# 拦的事不变:本会话任何测试(含收集期导入、daemon 线程、ACCEPT_REAL_DATA
# 下的后台重建)写真目录,收尾必红。py-lmdb 在 C 层直接 open()、不发审计
# 事件(CPython 审计只覆盖 Python 层),所以装钩子时把公开名 lmdb.open
# 包一层:非 readonly 打开把 <path>/data.mdb(subdir=False 时是 path 本身)
# 记入台账(只包公开名,不碰私名,#557 patch 基线门)。已知盲区(审计
# 钩子是进程级的,以下三类都看不见):①经子进程泄漏出去的写入(env 泄
# 给 child pytest)——这类漏网原来也主要靠 #909 顶部兜底拦住;②重建
# 子进程车道(backend/ipdb/_tasks.py,IP_RADAR_REBUILD_SUBPROCESS=1,
# 缺省关)在独立进程里建库;③_batch_pool 的 spawn worker
# (backend/ipdb/_batch_pool.py)同样在独立进程里。②③缺省分支不触发,
# 且 conftest 顶部已把数据目录钉进 tmp,子进程泄出去写的也是 tmp。
# 性能开关:IP_RADAR_WRITE_AUDIT_HOOK=0 整个不装(台账与 lmdb 包装都不
# 生效,收尾比对退回「外部写入也全量 warning」)——仅供量钩子开销用
# (P2-1 读数),正常跑门不要设;开关关掉时 sessionstart 打一条
# warning(P2-1,review-1906-r2)不让安全闸静默消失。
# 已知盲区补全(review-1906-r2 P2-3,与首轮三类并列):④os.* 经
# dir_fd 传裸文件名(backend/ipdb/_ops_store.py 的 atomic_write_text,
# 审计参数不含目录,_realpath 按 cwd 解析永远匹配不上,<data_dir>/ops/
# 下的 web-search.json / auth.json 写了不归本会话);⑤sqlite3 在 C 层
# 开文件不发 open 事件(backend/ipdb/_alerts.py、_scan.py,只有
# IP_RADAR_ACCEPT_REAL_DATA=1 或 SOURCE_STATE_PATH 指真目录才碰得到);
# ⑥会话中途才出现的被盯目录(sessionstart 只算一次 _watched_prefixes,
# 但收尾 _own_changes 对前缀不在台账里的目录直接返回未过滤差异,
# 全量判本会话——宁多算勿漏算,#1151 修批 P2-a 场景)。
_session_write_targets: set[str] = set()
_watched_prefixes: tuple[str, ...] = ()
_write_audit_hook_installed = False
# open 事件的写判据(模块级常量,P2-1:原 8 元组每次事件重建,改常量)。
_WRITE_OPEN_MODE_CHARS = frozenset("wax+")
_WRITE_OPEN_FLAGS = os.O_WRONLY | os.O_RDWR | os.O_CREAT | os.O_TRUNC
_WRITE_PATH_EVENTS = frozenset({
    "os.remove", "os.rmdir", "os.truncate", "os.mkdir",
    "os.rename", "os.replace", "os.link", "os.symlink",
    # P2-4:只拨 mtime 的写(os.utime)也会让清点条目变「改动」,
    # chmod/chown 同理改变元数据,一并记台账。
    "os.utime", "os.chmod", "os.chown",
})


def _realpath(s: str) -> str:
    # P2-5:符号链接两边统一。被盯目录去重用 resolve()(= realpath),
    # 记台账这边也解析,否则测试进程经解析后的路径写时匹配不上未解析
    # 前缀,自有写入被降级(macOS /tmp 是链接会假红)。
    return os.path.realpath(s)


def _record_write_target(path) -> None:
    """路径落在被盯目录前缀内就记入本会话写入台账。绝不抛(审计钩子
    里抛异常会炸掉正常 IO)。"""
    try:
        if not _watched_prefixes:  # P2-3:半装状态不记账
            return
        # P1-1(review-1906-r2):os.fspath 统一 str / bytes / Path。
        # 实测(2026-12-24,主检出 backend/.venv,CPython 3.12.3):
        # open(PosixPath,'w') 与 Path.write_text 发的 open 事件第一个
        # 参数已经是 str(type(args[0]).__name__=='str'),io.open 会自己
        # 转路径对象——所以评审担心的「PosixPath 原样进事件」形状现在
        # 不会出现;这里仍统一一次,让该形状从此不可能(#1904 / #1906)。
        s = _realpath(os.fsdecode(path))
        if s.startswith(_watched_prefixes):
            _session_write_targets.add(s)
    except Exception:
        pass


def _install_write_audithook(watched_dirs: list[Path]) -> None:
    """装 #1904 写入归因审计钩子。IP_RADAR_WRITE_AUDIT_HOOK=0 时不装:
    台账为空,收尾所有差异都走外部写入 warning 分支(P2-1:与上方段
    注释一致,不是「全量判红」;sessionstart 对此另打 warning)。"""
    global _watched_prefixes, _write_audit_hook_installed
    if _write_audit_hook_installed or \
            os.environ.get("IP_RADAR_WRITE_AUDIT_HOOK") == "0":
        return
    _watched_prefixes = tuple(sorted({_realpath(str(d)) + os.sep
                                      for d in watched_dirs}))
    if not _watched_prefixes:  # P2-3:先判空再置状态,不留半装
        return
    _write_audit_hook_installed = True

    def _hook(event, args):
        try:
            if event == "open":
                path, mode, flags = (args + (None, None, None))[:3]
                is_write = (
                    isinstance(mode, str) and
                    any(c in mode for c in _WRITE_OPEN_MODE_CHARS)
                ) or (
                    isinstance(flags, int) and flags & _WRITE_OPEN_FLAGS
                )
                if is_write:
                    _record_write_target(path)
            elif event in _WRITE_PATH_EVENTS:
                for a in args:
                    if isinstance(a, (str, bytes)):
                        _record_write_target(a)
        except Exception:
            pass

    sys.addaudithook(_hook)

    # P1-1:py-lmdb 在 C 里直接调 libc open(),CPython 不发审计事件。
    # 包公开名 lmdb.open(不碰私名,#557 patch 基线门):非 readonly 的
    # 打开把主库文件记入台账。readonly 取关键字参数(py-lmdb 的 open
    # 签名 readonly 为关键字带缺省 False;仓内三处调用全走关键字)。
    try:
        import lmdb as _lmdb_mod
        _orig_lmdb_open = _lmdb_mod.open

        @functools.wraps(_orig_lmdb_open)  # P2-5:保住名字/文档/签名
        def _patched_lmdb_open(path, *args, **kwargs):
            try:
                if not kwargs.get("readonly", False):
                    base = path.decode() if isinstance(path, bytes) else path
                    db_file = base if kwargs.get("subdir", True) is False \
                        else os.path.join(base, "data.mdb")
                    _record_write_target(db_file)
            except Exception:
                pass
            return _orig_lmdb_open(path, *args, **kwargs)

        _lmdb_mod.open = _patched_lmdb_open
    except Exception:
        pass  # 没有 lmdb 的环境照旧纯审计钩子


def _watched_real_data_dirs(ambient: str | None = None) -> list[Path]:
    """要清点比对的目录,按解析后路径去重。一个都没有(CI/容器)就
    返回空表 → 会话钩子什么都不做、不告警。ambient 缺省回落到
    _AMBIENT_IP_RADAR_DATA_DIR(覆盖前的环境原值);测试用例可以直接
    传自己的路径,不必 patch 私有名(#1228,patch 基线门 #557)。
    ambient 值仍会盯(显式 IP_RADAR_ACCEPT_REAL_DATA=1 时):卡 4-2(U1)
    的每测隔离之后,测试体不再写 ambient,但 import 期 / 收集期窗口与
    残留 daemon 线程仍可能写它,收尾清点仍要把这些写入归到本会话头上;
    缺省分支下 ambient 一律被覆盖为 tmp,本会话不会写它——盯它只会逮到
    「上一个测试进程残留的 daemon 下载线程写进它自己那份 tmp」的噪声
    ——两个会话互踩的假红(池测试 lifespan 起的刷新线程 + 本变量经
    os.environ 泄给子进程 pytest,守卫收尾比对看到改动)。"""
    watched: list[Path] = []
    if ambient is None:
        ambient = _AMBIENT_IP_RADAR_DATA_DIR
    if ambient and \
            os.environ.get("IP_RADAR_ACCEPT_REAL_DATA") == "1":
        watched.append(Path(ambient))
    watched.append(Path(__file__).resolve().parents[1] / "data")
    # #999 两条体检门的找法:从本文件向上找第一份含 .ptr 的 backend/data
    # (工作树里真目录只有这样才能找到)。与
    # tests/source_infra/test_batched_write_mode_guard.py 的 _real_data_dir 同口径。
    for anc in Path(__file__).resolve().parents:
        cand = anc / "backend" / "data"
        if cand.is_dir() and any(cand.glob("*.lmdb.ptr")):
            watched.append(cand)
            break
    seen: set[str] = set()
    out: list[Path] = []
    for d in watched:
        key = str(d.resolve())
        if d.is_dir() and key not in seen:
            seen.add(key)
            out.append(d)
    return out


_session_dir_inventory: dict[str, dict] = {}


def pytest_sessionstart(session):
    # P2-1(review-1906-r2):开关显式关掉时打一条 warning,安全闸不许
    # 静默消失(只在显式 =0 时告;未设时缺省开启,不噪)。
    if os.environ.get("IP_RADAR_WRITE_AUDIT_HOOK") == "0":
        warnings.warn(
            "IP_RADAR_WRITE_AUDIT_HOOK=0:#1904 写入归因钩子未装,"
            "收尾清点对真目录的任何差异都只 warning 不判红。",
            stacklevel=1)
    watched = _watched_real_data_dirs()
    for d in watched:
        _session_dir_inventory[str(d)] = _dir_inventory(d)
    _install_write_audithook(watched)


def _own_changes(d: Path):
    """收尾清点差异里「归到本进程头上」的部分(#1904):diff 条目的绝对
    路径必须出现在审计钩子记录的本会话写入台账里才判红;外部写入者
    (别的会话 / 脚本同时写共享真目录)造成的差异不在此列。返回六元组
    (本会话 新增/删除/改动, 外部 新增/删除/改动),各自排好序——
    一趟 _session_dir_diff 分成两组,不再扫两遍(P2-5,review-1906-r2)。
    被盯目录的前缀不在 _watched_prefixes 里(会话中途才出现的目录,
    #1151 修批 P2-a;P2-3):台账必然为空,若仍按归因过滤会整目录漏判,
    直接返回未过滤差异全判本会话(宁多算勿漏算)。"""
    added, removed, changed = _session_dir_diff(d)
    prefix = _realpath(str(d))
    if _watched_prefixes and \
            not (prefix + os.sep).startswith(_watched_prefixes):
        return (list(added), list(removed), list(changed), [], [], [])

    def _owned(rel: str) -> bool:
        return _realpath(os.path.join(prefix, rel)) in _session_write_targets

    own = tuple(sorted(r for r in group if _owned(r))
                for group in (added, removed, changed))
    ext = tuple(sorted(r for r in group if not _owned(r))
                for group in (added, removed, changed))
    return own + ext


def _session_dir_diff(d: Path):
    """收尾比对单个被盯目录。开跑时没清点过(会话中途才出现的目录,
    #1151 修批 P2-a)就不当它不存在:以前置清点为空表,里面所有现存
    文件全部按「新增」报出来——这正是「测试会话写了真目录」的证据。"""
    before = _session_dir_inventory.get(str(d), {})
    return _inventory_diff(before, _dir_inventory(d))


@pytest.fixture(autouse=True, scope="session")
def _real_data_dir_inventory_check(request):
    """会话收尾比对真目录清点:#1151。断言失败以 ERROR 出现在错误区、
    退出码非 0。不放 pytest_sessionfinish 里断言(钩子里抛异常会被当成
    pytest 内部错误)。"""
    yield
    for d in _watched_real_data_dirs():
        (added, removed, changed,
         ext_added, ext_removed, ext_changed) = _own_changes(d)
        if added or removed or changed:
            lines = [f"被盯数据目录在测试会话期间被本会话改动:{d}"]
            for label, items in (("新增", added), ("删除", removed), ("改动", changed)):
                if items:
                    lines.append(f"  {label}({len(items)}):")
                    lines += [f"    {n}" for n in items[:20]]
            lines.append(
                "  这些路径都被本会话的写入审计钩子(#1904)记录在案。")
            if _ACCEPT_REAL_DATA:
                lines.append(
                    "  本会话设了 IP_RADAR_ACCEPT_REAL_DATA=1,"
                    "运行记录文件被写属预期,按设计必红。")
            # P2-2(证据永不灭失):自有写入判红时,外部同时写的也不隐——
            # 条数与首个例子附在错误文本里。
            ext_n = len(ext_added) + len(ext_removed) + len(ext_changed)
            if ext_n > 0:
                ext_first = (ext_added + ext_removed + ext_changed)[0]
                lines.append(
                    f"  另有 {ext_n} 处非本会话写入的变动未列出,"
                    f"例:{ext_first}(别的会话 / 脚本在写同一目录,#1904)。")
            raise AssertionError("\n".join(lines))
        # 外部写入者的差异不再判红,但也不灭失:降为 warning 提一句
        # (#1904;证据还在,只是不算本会话的错)。
        ext_total = len(ext_added) + len(ext_removed) + len(ext_changed)
        if ext_total:
            warnings.warn(
                f"被盯数据目录在本会话期间有 {ext_total} 处非本会话写入的变动"
                f"(目录:{d},例:{(ext_added + ext_removed + ext_changed)[0]});"
                "别的会话 / 脚本在写同一个真目录,不计入本会话(#1904)。",
                stacklevel=1)


def build_lmdb(records, base):
    """测试构库:rebuild 后立即关闭 env,避免同进程双开。"""
    from ipdb._sources._lmdb import rebuild_lmdb
    envs = []
    rebuild_lmdb(records, base, lambda e, d: envs.append(e))
    envs[0].close()


# ── 缺省 auth.db 兜底(#606 第二段·任务书项 1):会话级 autouse ──
# IP_RADAR_DATA_DIR 的兜底在本文件模块顶部(#909 上移;#1151 起一律
# 覆盖为临时目录,显式 IP_RADAR_ACCEPT_REAL_DATA=1 才放行并告警);
# 这里只管 IP_RADAR_AUTH_DB:未设时指到 pytest tmp 并警告一次,让
# 「env 未设 → 回落 <backend>/data」的生产回落(_paths.py 约定)在本仓
# 测试进程里不可达——暗地里依赖真 backend/data 的用例会当场暴露。
_warned_default_data_dir = False


@pytest.fixture(autouse=True, scope="session")
def _default_data_dirs_off_real_checkout(tmp_path_factory):
    """#606 任务书项 1:缺省 IP_RADAR_AUTH_DB 兜底 tmp。

    IP_RADAR_DATA_DIR 的同款兜底在本文件模块顶部(#909 上移,#1151 起
    一律覆盖为临时目录):注册表
    路径在 ipdb 导入时冻结,兜底必须早于任何 ipdb import,session 夹具
    来不及。这里只兜 auth.db(lifespan 运行期才落点,不涉导入期冻结)。
    确实要读真数据/真库的用例不许吃兜底——在自己的用例里显式声明
    (monkeypatch.setenv 指真路径 + skip 判据同源,见
    tests/core/test_eval_cli_json.py 的 happy path)。"""
    global _warned_default_data_dir
    root = tmp_path_factory.mktemp("default-data")
    if not os.environ.get("IP_RADAR_AUTH_DB"):
        os.environ["IP_RADAR_AUTH_DB"] = str(root / "auth.db")
        if not _warned_default_data_dir:
            _warned_default_data_dir = True
            warnings.warn(
                "IP_RADAR_AUTH_DB 未设:本会话兜底指向 pytest tmp,"
                "不再回落 <backend>/data/auth.db(#606)。")
    yield


@pytest.fixture(autouse=True)
def _data_dir_per_test(tmp_path, monkeypatch):
    # card4 验收①:每个测试一个数据目录。import 期的会话级钉目录不动(它先于任何夹具);
    # 这里把环境变量指到本测目录,再走正门换一张源表(源对象在构造时冻结路径)。
    from ipdb import _registry
    root = tmp_path / "data"
    root.mkdir()
    monkeypatch.setenv("IP_RADAR_DATA_DIR", str(root))
    monkeypatch.delenv("IP_RADAR_AUTH_DB", raising=False)  # 会话级兜底值退场,auth.db 跟着数据目录走
    _registry.install_sources(_registry.discover_sources(root))


# ── #934 修批 P2-4:单查路由写模块级 LRU,全套件 autouse 卫生 ──
# GET 单查/STIX 路由(#934 起)经 _batch_pool.single_lookup 写模块级
# _cached_lookup LRU;此前只有三个测试文件自清,其余文件桩出的假源结果
# 可能经缓存泄进别的用例。前后各清一次:前清保证本用例冷缓存(不被上一
# 个用例的假源结果命中),后清不让本用例的桩结果外泄。经 _batch_pool
# 公开模块属性访问缓存(不打私名补丁,基线不升)。
@pytest.fixture(autouse=True)
def single_lookup_lru_hygiene():
    from ipdb import _batch_pool
    # 个别用例把 _cached_lookup 整个换成无 cache_clear 的普通函数
    # (test_batch_dedup 池 worker 直查用例),清理前先探属性。
    _batch_pool._cached_lookup.cache_clear()
    yield
    fn = getattr(_batch_pool._cached_lookup, "cache_clear", None)
    if fn is not None:
        fn()


# ── #1995 二审收尾:播种 / 补播线程不跨用例存活 ──
# start_seed_background 的模块级单例线程若在用例中途被拉起(调度器
# scan 尾重拉、lifespan 启动播种),用例结束时不拦就会带着注册表/数据
# 目录的临时态跨进后面的用例写盘。收尾先 stop_seed() 置停位(线程循环
# 内看 stop_event 自退),再 join_seed 等它落地;没起过线程时
# 两函数都是零动作(幂等,单文件跑也安全)。只保证「本用例结束后线程
# 不活着」,不替代会话结尾的 no_inflight_leaks 清点(那个保留)。
@pytest.fixture(autouse=True)
def hashretention_seed_thread_hygiene(request):
    from ipdb import _hashretention
    yield
    # T9 探针(review-1995-r3 Finding 1 建议,三行):收尾时播种线程仍活
    # 着 = 有用例起过线程且未被收口,只覆盖线程这条路径。pytest.ini 没
    # 有 filterwarnings 升 error,用 warnings.warn 不改退出码,下次全量
    # 门就能给出线索(哪个用例节点起过线程)。
    if _hashretention.seed_thread_alive():
        warnings.warn(
            "hash-retention seed thread still alive after test: "
            + request.node.nodeid)
    _hashretention.stop_seed()
    _hashretention.join_seed()


@pytest.fixture(autouse=True)
def registry_snapshot_restore():
    """#555 9a(裁决 #526-⑤):每测一扇干净门 = 快照恢复。

    测试经正门改注册表状态(install_sources/set_disabled/set_private_names/
    swap_strategies),卸载时经同一批门恢复四元组;恢复后对象身份回到改前,
    身份键控缓存(_enabled_cache/_org_hooks_cache/_asset_hooks_cache/
    _loaded_cache)随之按 is 比对自然重算——与今天 monkeypatch 自动还原的
    可观测行为逐点等价。构造全新实例留作个别测试的逃生口。"""
    from ipdb import _registry
    snap = (_registry.sources(), _registry.disabled_names(),
            _registry.private_source_names(), _registry.strategies(),
            _registry.key_types_state())
    yield
    _registry.install_sources(snap[0])
    _registry.set_disabled(snap[1])
    _registry.set_private_names(snap[2])
    _registry.swap_strategies(snap[3])
    # #1371:按类型总开关也逐测还原(内存态是查询拦截唯一真源);只在
    # 有拨动时才写回,不白落盘。
    _cur = _registry.key_types_state()
    for _t, _on in snap[4].items():
        if _cur.get(_t) != _on:
            _registry.set_key_type_enabled(_t, _on)


_DNS_DEFAULT_MODULES = ("ipdb._dns_round", "ipdb._dns_obs")


def _reset_dns_default_singletons() -> None:
    # 先清解析轮、再清折索引(解析轮状态持有折索引的引用;test_dns_round
    # 原局部夹具同序)。模块没被导入就什么都不做。
    for mod_name in _DNS_DEFAULT_MODULES:
        mod = sys.modules.get(mod_name)
        if mod is not None:
            mod.reset_default()


@pytest.fixture(autouse=True)
def dns_default_singletons_hygiene():
    """每测一扇干净门:解析轮状态 / 折索引两个模块级默认单例。

    生产的 lifespan 只在启动时建、退出时不清(#1048 / #1049),测试里进过
    lifespan 的用例会把带数据的单例留给后面的用例。D4 修批 2 复审
    (2026-12-12,#1050):全量没红只靠文件名字母序——test_lookup_resolutions
    留下带 3 个名字的折索引,紧跟的 test_stix_bundle_endpoint 的
    test_old_lookup_endpoint_response_unchanged 就红。这里每测前后各清一次;
    test_dns_round 原来的局部夹具并入这里。"""
    _reset_dns_default_singletons()
    yield
    _reset_dns_default_singletons()


_BACKGROUND_STOP_WAIT_BASE_S = 10.0
# 封顶:#2328——放大只解决「慢」,不掩盖「卡死」;封顶让真卡死仍然
# 在有界时间内报错(线程是 daemon,进程退出时被丢弃,不另杀)。
_BACKGROUND_STOP_WAIT_CAP_S = 60.0


def _background_stop_wait_s(*, base=None, cap=None, waiters=None):
    """#2328:停线程等待预算,按登记表里带等待动作的条数放大。

    依据:diag-2244-teardown.md——总时限是整池预算,`stop_all_and_wait`
    按「剩余墙钟 ÷ 还没等的条数」均分(均分规则本身不改,所有者
    2026-12-25 裁决 Q18);测试留下一个 5 秒不可中断的等待动作在飞时,
    update-manager 的 wait_idle 分到的份额不够,#2244/#2246 同族
    teardown 红。新口径(主会话裁决 2027-01-02):总时限 = 10 秒 ×
    调用那一刻登记表里带等待动作的条数,封顶 60 秒;与 worker 数、
    核数无关——CI 用 `-n auto`,worker 数恒等于核数,按 worker 数
    放大的公式在 CI 是空操作。每条等待者封顶前至少拿到 10 秒;
    真卡死由封顶保证仍在有界时间内报错。

    base / cap / waiters 是测试缝(#557 私名 patch 基线只许降):
    缺省 None = 生产行为(条数现读 `ipdb._background.wait_count()`),
    守卫单测传小值免等真预算。"""
    base = _BACKGROUND_STOP_WAIT_BASE_S if base is None else base
    cap = _BACKGROUND_STOP_WAIT_CAP_S if cap is None else cap
    if waiters is None:
        from ipdb import _background  # 顶部不得 import ipdb(见文件头注)
        waiters = _background.wait_count()
    return min(cap, base * waiters)


def _teardown_stop_background(*, base=None, cap=None):
    """停全部后台件并按预算等,回(没等完的名单, 实际等待预算)。
    拆出来是为了守卫单测可以直接喂一个永不停的假线程钉超时路径;
    base / cap 是测试缝,透传给 _background_stop_wait_s。"""
    from ipdb import _background  # 顶部不得 import ipdb(见文件头注)
    wait_s = _background_stop_wait_s(base=base, cap=cap)
    unfinished = _background.stop_all_and_wait(wait_s)
    return unfinished, wait_s


@pytest.fixture(autouse=True)
def background_threads_teardown():
    """每测收尾:把用例里登记过的后台线程停掉并等完(卡 4 / #2055)。

    定义在 no_inflight_leaks 之前:autouse 的收尾顺序和定义顺序相反,
    这样它的收尾排在清点之后,不抢在清点前面把在飞任务取消掉。现在每测
    收尾都会停掉的登记件(U4/U5 已落地,卡 4 / #2055):import 期单例
    UpdateManager(先取消并等闲)、内存阀门采样器、刷新调度器、保温线程、
    哈希保留种子线程、dns 探活与轮调度线程、dns-obs 线程,以及冷启动 /
    ops 轮 / 评估等待三类一次性线程(若本测有起过)。"""
    from ipdb import _background  # 顶部不得 import ipdb(见文件头注)
    before = set(_background.names())
    yield
    unfinished, wait_s = _teardown_stop_background()
    for name in set(_background.names()) - before:
        _background.unregister(name)
    assert not unfinished, (
        f"后台线程没在 {wait_s:g} 秒内停下: {sorted(unfinished)}")


@pytest.fixture
def tiny_db(tmp_path, monkeypatch):
    """最小可用库: tmp 下建 ipinfo_lite LMDB, 打开查询门。
    CI 干净检出没有仓库根 data/, 不建库则 lookup/流式接口全 503
    (Database not loaded / 冷启动门)。正门 install_sources 换源表(#555);
    spawn 子进程靠 IP_RADAR_DATA_DIR 环境继承 (monkeypatch 过不了进程边界)。
    load_db 钉死后测试内两处双载不再双开 LMDB。"""
    from ipdb import _registry
    from ipdb._sources._lmdb import rebuild_lmdb
    envs = []
    rebuild_lmdb([
        ("8.8.8.0/24", {"country_code": "US", "_net": "8.8.8.0/24", "has_asn": False}),
        ("1.1.1.0/24", {"country_code": "AU", "_net": "1.1.1.0/24", "has_asn": False}),
    ], tmp_path / "ipinfo_lite.csv.lmdb", lambda e, d: envs.append(e))
    envs[0].close()  # py-lmdb 同路径双开禁止, rebuild 句柄先关
    monkeypatch.setenv("IP_RADAR_DATA_DIR", str(tmp_path))
    _registry.install_sources(_registry.discover_sources(tmp_path))
    _registry.load_db()
    monkeypatch.setattr(_registry, "load_db", lambda: None)


@pytest.fixture
def tiny_db_v6(tmp_path, monkeypatch):
    """tiny_db 的双族版:v4 8.8.8.0/24(US) + v6 2a00:1450:4001::/48(DE)。

    v6 段必须全球可路由——文档段(2001:db8::/32)is_global=False 会走
    reserved 短路,当不了正常命中 fixture(T10 先例)。同测试函数内模块级
    autouse _tiny_db 先跑且已把 _registry.load_db 钉成 no-op,故这里用
    `from ipdb import load_db`(包 import 期绑定,不受 _registry 上 pin 影响)
    重新加载;tmp_path 函数级共享,v4 base 的二次 rebuild 是新 epoch 覆写,
    1.1.1.0/24 不再可见(本 fixture 的测试只用 8.8.8.8)。"""
    from ipdb import _registry, load_db
    from ipdb._sources._lmdb import rebuild_lmdb
    envs = []
    rebuild_lmdb([
        ("8.8.8.0/24", {"country_code": "US", "_net": "8.8.8.0/24",
                        "has_asn": False, "asn": "N/A"}),
    ], tmp_path / "ipinfo_lite.csv.lmdb", lambda e, d: envs.append(e))
    rebuild_lmdb([
        ("2a00:1450:4001::/48", {"country_code": "DE",
                                 "_net": "2a00:1450:4001::/48",
                                 "has_asn": False, "asn": "N/A"}),
    ], tmp_path / "ipinfo_lite.csv.v6.lmdb", lambda e, d: envs.append(e), ip_version=6)
    for e in envs:
        e.close()  # py-lmdb 同路径双开禁止, rebuild 句柄先关
    monkeypatch.setenv("IP_RADAR_DATA_DIR", str(tmp_path))
    _registry.install_sources(_registry.discover_sources(tmp_path))
    load_db()  # 真实引用(绕开 _tiny_db 的 no-op pin)
    monkeypatch.setattr(_registry, "load_db", lambda: None)


# ── admin 认证 fixtures(顶层共享:tests/auth 之外的核心路由测试也用)──
# controller ruling:目录级 conftest 不可见 → 单一定义点放顶层。
@pytest.fixture()
def auth_env(tmp_path, monkeypatch):
    """隔离的 auth db + 已配置 admin 密码。只被 auth_client/client_as_admin
    依赖(惰性),不用 auth 的测试看不到任何 env 变化。"""
    monkeypatch.setenv("IP_RADAR_AUTH_DB", str(tmp_path / "auth.db"))
    monkeypatch.setenv("IP_RADAR_ADMIN_PASSWORD", ADMIN_PASSWORD)


@pytest.fixture()
def auth_client(auth_env):
    """未登录 TestClient。auth db 已 init+bootstrap(Task 2 模式:不进
    `with` — lifespan 重活不跑;https base_url 让 Secure cookie 可回发)。"""
    import main  # noqa: F401  (import 触发 app 组装;惰性 — 非 auth 测试不受影响)
    from ipdb import _auth
    asyncio.run(_auth.init_auth_db())
    asyncio.run(_auth.bootstrap_admin())
    return TestClient(main.app, base_url="https://testserver")


@pytest.fixture()
def client_as_admin(auth_client):
    """登录超管后的同一 client(管理端点 Task 3 起全部要求超管 cookie)。"""
    r = auth_client.post("/api/auth/jwt/login",
                         data={"username": ADMIN_EMAIL,
                               "password": ADMIN_PASSWORD})
    assert r.status_code == 204  # CookieTransport 契约:204 No Content
    return auth_client


# ── API key fixtures(Task 4):_apikeys 全链路;后续密钥管理端点任务复用 ──
@pytest.fixture()
def key_env(tmp_path, monkeypatch):
    """隔离 auth db + 已配置 JWT secret(≥32B)——issue/verify/dep 可用。"""
    monkeypatch.setenv("IP_RADAR_AUTH_DB", str(tmp_path / "auth.db"))
    monkeypatch.setenv("IP_RADAR_API_JWT_SECRET", KEY_JWT_SECRET)


# ── alerts db 隔离(Task 4):全套件 autouse ──
# scheduler 挂钩后 scan() 会在源循环与轮末告警周期里写 _alerts(缺省
# 路径 = _registry 数据目录,即真 data/)。auth 走惰性 fixture(用到才见
# env),但 alerts 写点埋在 scheduler 流程深处,任何间接驱动 scan 的既有
# 测试都无法逐一口头记隔离 → autouse 兜底;不用 _alerts 的测试只是多
# 一个无害 env 变量。tests/alerts/* 的用例级 fixture 会再 setenv 同一
# 路径(同值覆盖,不冲突)。
@pytest.fixture(autouse=True)
def alerts_db_isolated(tmp_path, monkeypatch):
    monkeypatch.setenv("IP_RADAR_ALERTS_DB", str(tmp_path / "alerts.db"))


# ── 运营每日摘要(#741):测试期默认关闭 ──
# digest hook 挂在 scheduler scan 尾部,判「已过 09:00 Europe/Berlin 且今日
# 未发」即真发推送(真实时钟)。时钟依赖会让任何驱动 scan 的既有测试在
# 上午 9 点后新增一条预期外推送 → autouse 熄火;digest 用例(test_ops_
# notify.py)经依赖本 fixture 的 digest_on 重开并注入可测时钟。
@pytest.fixture(autouse=True)
def ops_digest_off(monkeypatch):
    import ipdb._ops_notify as _ops_notify
    monkeypatch.setattr(_ops_notify, "daily_digest_tick", lambda now=None: False)
    yield


# ── #900 磁盘将满告警(A5):测试期默认关闭 ──
# disk hook 挂在 scheduler scan 尾部告警周期里,每轮 scan 都量一次盘——
# data_dir 虽被兜到 pytest tmp,shutil.disk_usage 量的仍是宿主盘;宿主盘
# 可用低于阈值的机器上,任何驱动 scan 的既有精确推送断言都会多出一条预期
# 外推送(与 ops_digest_off 同一类 hazard,2026-12-05 评审 P2-1 实锤:
# IP_RADAR_DISK_FREE_ALERT_PCT=101 下 test_scheduler_hook.py 7 红)→
# autouse 熄火。A5 本体用例(test_disk_free_alert.py)经 disk_alert_on
# 夹具换回真身(digest_on 同律)再走注入缝直测 check_disk_free;
# scheduler 挂点钉子(test_scheduler_hook.py)在用例内换回真函数重开。
@pytest.fixture(autouse=True)
def disk_alert_off(monkeypatch):
    import ipdb._alerts as _alerts
    monkeypatch.setattr(_alerts, "check_disk_free", lambda now, **k: False)
    yield


# ── rate limiting(Task 7):测试期默认关闭 ──
# 全套件测试共用 TestClient 地址 "testclient"(limiter 存储是进程级,跨
# TestClient 实例共享):匿名 12/min 会让既有 ~1100 条测试级联 429。生产
# 默认开启(ipdb/_ratelimit.py 的 IP_RADAR_RATELIMIT=0 灭火开关);这里
# autouse 关闭,tests/auth/test_ratelimit.py 经依赖本 fixture 的 rl_on 重开。
@pytest.fixture(autouse=True)
def rate_limit_off():
    from ipdb import _ratelimit
    _ratelimit.limiter.enabled = False
    yield
    _ratelimit.limiter.enabled = False


# ── eval env 钉住(全套件 autouse;truth-v2 终审 P2 合一)──
# eval 面(CLI/装配函数)在 import 期快照解析 IP_RADAR_EVAL_ENV /
# IP_RADAR_EVAL_DIR,ambient 非法值(如空串,跑过月轮命令的 shell 常见)
# 会让测试假红。autouse 先删这两个变量,测试函数期对 shell 环境零依赖
# ——注意是「函数期」(评审环条目 4h 改口): 收集期模块 import 发生在
# 本 fixture 之前, import 期冻结的模块常量(REPORT_DIR)不在保护范围,
# 模块级代码不得读这两个变量(需要的测试都在函数内 import/monkeypatch)。
# 原为三个 truth_v2 测试文件各持一份(T2 评审 P2-1),终审 P2 收敛于此。
# 需要设值的测试在用例内 monkeypatch.setenv 即可(在 fixture 之后生效)。
@pytest.fixture(autouse=True)
def _pin_env(monkeypatch):
    monkeypatch.delenv("IP_RADAR_EVAL_ENV", raising=False)
    monkeypatch.delenv("IP_RADAR_EVAL_DIR", raising=False)


# ── 任务状态机严格模式(#484,第四轮架构评审第 21 张卡):全套件 autouse ──
# 非法状态转移在测试里当场抛 ValueError(开关在 ipdb._task_state,缺省关 =
# 生产的记录模式:错误日志 + 计数、状态照写)。整个套件开着它跑一遍,才
# 能证明现有路径里没藏着没登记的转移。个别用例要测记录模式就在用例内把
# 开关 monkeypatch 回 False(卸载时还原到本夹具之前的值)。
@pytest.fixture(autouse=True)
def task_state_strict(monkeypatch):
    from ipdb import _task_state
    monkeypatch.setattr(_task_state, "_strict", True)


# ── 后台线程异常观察(#484 返工,评审第 7 条):全套件 autouse ──
# 严格模式在 worker 线程里抛错时,用例本身只会靠超时红、线程异常只是一条
# warning——非法转移可能被悄悄漏过。本夹具把 threading.excepthook 收到的
# 异常记下来,卸载时断言为空:任何后台线程带未处理异常退出,当前用例当场
# 报错(原 hook 照常调,warning/ stderr 行为不变)。若全套件跑出早已存在的
# 线程异常,逐条查清:预期内的在用例里局部豁免并写明原因,不是预期的修。
@pytest.fixture(autouse=True)
def no_thread_exception_leaks(request):
    seen = []
    orig = threading.excepthook

    def _hook(args):
        seen.append(args)
        orig(args)

    threading.excepthook = _hook
    yield
    threading.excepthook = orig
    if request.node.get_closest_marker("thread_exception_expected") is not None:
        return  # 用例声明的预期内线程异常(理由在 marker 的 reason 里),不拦
    assert not seen, (
        f"后台线程带未处理异常退出({len(seen)} 条;首条线程 "
        f"{seen[0].thread.name if seen[0].thread is not None else '?'!r}): "
        f"{seen[0].exc_type.__name__}: {seen[0].exc_value}"
    )


def pytest_configure(config):
    config.addinivalue_line(
        "markers",
        "thread_exception_expected(reason): 本用例的 worker/后台线程按被测现象"
        "带异常退出,豁免 no_thread_exception_leaks 的卸载断言;reason 必填")
    config.addinivalue_line(
        "markers",
        "allow_in_flight(reason): 本用例故意把任务留在单例 manager 上在飞结束"
        "(worker 按被测现象续跑),豁免 no_inflight_leaks 的卸载断言;"
        "reason 必须写明为什么(#1230)")


# ── real_mirror 标记缺省跳过(#2055)──
# 读本机 untracked 生产数据副本(.eval-gate-mirror / .eval-prod-data /
# dev 下真文件副本)的用例缺省退场:换机找不到副本、结果随机器变。
# 设 IP_RADAR_TEST_REAL_MIRROR=1(本地手跑)后照常真跑;network 标记的
# 缺省跳过(#693)在本钩子后段,口径同款。本段必须在 network 段的提前
# return 之前:CI 预置 IP_RADAR_E2E_NETWORK=1,放后面 real_mirror 段
# 就被跳过了。
def pytest_collection_modifyitems(config, items):
    if os.environ.get("IP_RADAR_TEST_REAL_MIRROR", "").strip() != "1":
        skip_mirror = pytest.mark.skip(
            reason="real_mirror: 用例读本机生产数据副本,缺省跳过(#2055;"
                   "设 IP_RADAR_TEST_REAL_MIRROR=1 打开)")
        for item in items:
            if item.get_closest_marker("real_mirror") is not None:
                item.add_marker(skip_mirror)
    # ── network 标记缺省跳过(#693,2026-12-01)──
    # 真起外网连接的用例(打标规则见 pytest.ini 头注)默认退场:网络一抖就红、
    # 红位随网络漂移(2026-11-30 夜同一用例三工作树红在三个不同的门,#693),
    # 与代码回归无关。设 IP_RADAR_E2E_NETWORK=1(本地手跑/CI)后照常真跑;
    # 显式 -m network 选中同样吃本钩子(要真跑就设变量,不另设旁门)。
    if os.environ.get("IP_RADAR_E2E_NETWORK", "").strip() == "1":
        return
    skip_network = pytest.mark.skip(
        reason="network: 用例真起外网连接,缺省跳过(#693;"
               "设 IP_RADAR_E2E_NETWORK=1 打开)")
    for item in items:
        if item.get_closest_marker("network") is not None:
            item.add_marker(skip_network)


# ── 后台重建打桩(#1226/#1229)──
# 真 _startup 会把源重建批排上单例 manager,daemon worker(_tasks.py:401 一带)
# 在用例结束后台续跑:后续用例的 tracemalloc 窗口被它的重建分配污染
# (test_strkeys 堆峰值门实测 66.4 MiB ≫ 24 MiB 预算,CI 49802550898 /
# 49802938416 两次红 61.5/97.8 MiB),caplog 也会捕到后台的
# `done: … keys=?` 行(test_tasks_done_timing 的「2 行 vs 1 行」红,同根)。
# 谁的用例跑真 lifespan(`with TestClient(...)` / _run_lifespan)就引用这
# 只具名夹具(#1229 起 test_stream_pool / test_stream_key_pool 两家;
# 私名 patch 只此一处,#557 计数闸基线不涨)。建池逻辑在 lifespan 里不依赖
# _startup,打桩不影响断言。
@pytest.fixture
def no_background_startup(monkeypatch):
    import startup  # 惰性 import;startup 不组装 app,要用 app 的用例自己 import main
    monkeypatch.setattr(startup, "_startup", lambda: None)


# ── 在飞任务泄漏守卫(#1230 方案 B,全套件 autouse)──
# 五次泄漏事故(#604/#606/#611/#1226/#1229)全是同一根因:某用例把任务
# 排上单例 UpdateManager(真 _startup 冷/温支、或直接 enqueue)后结束,
# daemon worker(_tasks.py:401 一带,无 shutdown/join 口)带着任务后台
# 续跑——红历史上爆在下游文件(跨文件污染,人工归因多轮)。本夹具在
# 每个用例 teardown 断言:单例 manager 上没有**本用例新增**的在飞任务
# (state ∈ TASK_STATES_IN_FLIGHT,backend/ipdb/_task_state.py:54-55),
# 有就红在肇事用例,报错带 source 名与 state。
# 判定面全公有(snapshot()/TASK_STATES_IN_FLIGHT),零 patch,#557 闸零增量。
# 归因口径:setup 先记一份在飞 task id 集,teardown 只对**新增的** id 红——
# 上一用例的残留不在本用例头上背锅(重用 single_lookup_lru_hygiene 前后
# 各记一次的先例)。诚实声明(事实包 §3):用例结束前任务已跑完终态的
# 泄漏会漏过——本守卫保证「用例结束时无新增在飞」,不追诉过程;历史
# 五案全是分钟级长活,实际覆盖足够。
# 豁免:确实要起 worker 的用例打 allow_in_flight(reason) marker,
# reason 必须写明为什么(名单见各 marker 的 reason,预期近乎空)。
def new_inflight_violations(before_ids: set[str], tasks: list[dict]) -> list[str]:
    """纯函数:tasks(如 manager.snapshot()[\"tasks\"] 的 to_dict 列表)里
    id 不在 before_ids 且 state 在飞的,返回 "source=state (id=…)` 描述行。
    单独提出来供 test_inflight_leak_canary 的守卫红路单测直接调用。"""
    from ipdb._tasks import TASK_STATES_IN_FLIGHT
    return [f"{t['source']}={t['state']} (id={t['id']})" for t in tasks
            if t["id"] not in before_ids and t["state"] in TASK_STATES_IN_FLIGHT]


@pytest.fixture(autouse=True)
def no_inflight_leaks(request):
    from ipdb import _registry
    before = {t["id"] for t in _registry.manager.snapshot()["tasks"]}
    yield
    if request.node.get_closest_marker("allow_in_flight") is not None:
        return  # 用例声明的故意在飞(marker reason 写明为什么),不拦
    offenders = new_inflight_violations(
        before, _registry.manager.snapshot()["tasks"])
    assert not offenders, (
        f"用例在单例 manager 上留下新的在飞任务: {offenders};"
        "查本用例谁把任务排上了全局队列(真 _startup / enqueue),收口或打 "
        "allow_in_flight(reason) 豁免并写明为什么(#1230)")


# ── #2001 review P2-3:确定已死 pid 的共享夹具 ─────────────────────────
# 写死 pid 当「崩溃残留」的测试夹具依赖环境存活状态(本机或 CI 恰好死才
# 绿;刚重启的机器上低号 pid 被系统进程占着就假红,P1 修前撞别的用户的
# 进程还会抛 PermissionError)。起一个立即退出的子进程拿 pid,确定已死。


@pytest.fixture()
def dead_pid() -> int:
    """起一个立即退出的子进程,wait 后返回其 pid——确定已死。"""
    p = subprocess.Popen([sys.executable, "-c", "pass"])
    p.wait()
    return p.pid
