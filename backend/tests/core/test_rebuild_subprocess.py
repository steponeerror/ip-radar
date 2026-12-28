"""Rebuild 子进程隔离(IP_RADAR_REBUILD_SUBPROCESS)三场景。

- 默认 off:rebuild-only 任务走原 in-process 路径(位等价约束)。
- 子进程 E2E:`python -m ipdb._rebuild_child greensnow` 对 tmp 数据目录
  重建 → rc 0 + OK 行 + ptr sidecar。
- 父进程开关:manager 走子进程车道 → done + ptr 推进;未知源名 rc 2 →
  failed 且 error 非空。

取消路径不做时序测试(terminate 与子进程写管道的竞态复杂度过高,
见任务报告);记账语义由 _run_task 共享尾巴保证,与 in-process 取消同路。
↑ 这段指本文件前三个原始场景;下方 #478 新增场景用 Popen 拦截注入假
子进程,取消/停顿/读事故都有时序断言(返工评审建议 9 的口径澄清)。
源选 greensnow:全仓最简 IpListSource(零覆写 download/rebuild,裸 IP 列表)。
"""
import os
import subprocess
import sys
import threading
import time
import lmdb

from pathlib import Path

import pytest

from ipdb._sources._lmdb import read_ptr
from ipdb._tasks import TASK_STATES_IN_FLIGHT, UpdateManager


from tests._declared_helpers import declared_cls

# #1798 T2 批 1:原类文件已删;类属性面钉在声明编译类上,
# 取法收进 tests/_declared_helpers.declared_cls(P2-6 单点同律)。
GreensnowSource = declared_cls("greensnow")

BACKEND = Path(__file__).resolve().parents[2]


@pytest.fixture(autouse=True)
def _clean_singleton_slab():
    """进场断言:单例 manager 无在飞任务、无残留后台线程(#606 项 4,#604)。

    本文件的 Popen 拦截只有在「没有别的 manager 活着往里 spawn」的前提
    下才可复现:残留任务(前序文件真 lifespan 留下的)经 _resolve 拿当前
    注册表源表,在拦截生效后 spawn 重建 → 假子进程产出且登记被插队
    覆盖(取证 work-log.md 发现 3)。有残留当场红并点名是谁留的,让
    前序文件自己修,而不是本文件抗压。"""
    from ipdb import manager as singleton
    live = [t for t in singleton.snapshot()["tasks"]
            if t["state"] in TASK_STATES_IN_FLIGHT]
    assert not live, (
        "进场时单例 UpdateManager 仍有在飞任务(谁留的: 前序跑真 lifespan "
        "的测试文件): "
        f"{[(t['id'], t['source'], t['state']) for t in live]}")
    leftovers = [t.name for t in threading.enumerate()
                 if t.name in ("cold-start", "refresh-scheduler")
                 and t.is_alive()]
    assert not leftovers, f"进场时残留后台线程: {leftovers}"
    yield


def _make_manager(by_name: dict):
    locks: dict[str, threading.Lock] = {}

    def lock_for(n):
        locks.setdefault(n, threading.Lock())
        return locks[n]

    return UpdateManager(resolve_source=lambda n: by_name.get(n),
                         lock_for=lock_for)


def _wait_terminal(mgr, task, timeout=30):
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        state = mgr.task_state(task.id)
        if state in ("done", "failed", "cancelled"):
            return state
        time.sleep(0.05)
    return mgr.task_state(task.id)


def test_default_off_runs_rebuild_in_process(tmp_path, monkeypatch):
    """不设 IP_RADAR_REBUILD_SUBPROCESS:rebuild-only 任务走原 in-process
    路径(位等价)——rebuild 在父进程对象上执行,任务 done。"""
    monkeypatch.delenv("IP_RADAR_REBUILD_SUBPROCESS", raising=False)
    calls = {"rebuild": 0}

    class Src:
        name = "s"
        download_host = None

        def __init__(self):
            self._path = tmp_path / "s.raw"
            self._path.write_text("x")

        def download(self, token=None):
            raise AssertionError("rebuild-only 且 raw 存在时不得下载")

        def rebuild(self):
            calls["rebuild"] += 1

    mgr = _make_manager({"s": Src()})
    task = mgr.enqueue_one_detached("s", rebuild_only=True)
    assert _wait_terminal(mgr, task) == "done"
    assert calls["rebuild"] == 1


def test_child_e2e_builds_and_commits_ptr(tmp_path, monkeypatch):
    """子进程 E2E:IP_RADAR_DATA_DIR 指 tmp(仅子进程导入期读取,父测试
    进程的 registry 不受影响),raw 落一份小 greensnow 列表 → 子进程
    rc 0、stdout 有 OK 行、tmp 下 ptr sidecar 出现。"""
    monkeypatch.setenv("IP_RADAR_DATA_DIR", str(tmp_path))
    raw = tmp_path / "greensnow.txt"
    raw.write_text("1.2.3.4\n5.6.7.8\n9.9.9.9\n")
    r = subprocess.run(
        [sys.executable, "-m", "ipdb._rebuild_child", "greensnow"],
        cwd=str(BACKEND), capture_output=True, text=True, timeout=120)
    assert r.returncode == 0, r.stderr[-400:]
    assert "OK 3" in r.stdout.splitlines()      # 3 个 v4 /32 → 3 键
    assert read_ptr(tmp_path / "greensnow.txt.lmdb") is not None


def test_manager_subprocess_lane_done_ptr_advances_and_rc2_fails(
        tmp_path, monkeypatch):
    """父进程开关路径:两 env 齐设,manager 的 rebuild-only 任务走子进程
    车道 → done、tmp 下 ptr 推进、父进程 load() 重同步 count;对子进程
    侧不存在的源名 → rc 2 → failed 且 error 非空。"""
    monkeypatch.setenv("IP_RADAR_DATA_DIR", str(tmp_path))
    monkeypatch.setenv("IP_RADAR_REBUILD_SUBPROCESS", "1")
    raw = tmp_path / "greensnow.txt"
    raw.write_text("1.2.3.4\n5.6.7.8\n")
    src = GreensnowSource(tmp_path)

    class UnknownSource:
        """失败注入:子进程 registry 里没有此名 → rc 2;父进程侧的
        rebuild/load 均不得被触达。"""
        name = "no_such_source_zz"
        download_host = None

        def __init__(self):
            self._path = raw                # 存在即可:rebuild-only 跳过下载

        def rebuild(self):
            raise AssertionError("rc!=0 路径不得调用父进程 rebuild")

        def load(self):
            raise AssertionError("rc!=0 不得走到父进程 load()")

    mgr = _make_manager({"greensnow": src,
                         "no_such_source_zz": UnknownSource()})
    base = tmp_path / "greensnow.txt.lmdb"

    task = mgr.enqueue_one_detached("greensnow", rebuild_only=True)
    assert _wait_terminal(mgr, task) == "done"
    ptr1 = read_ptr(base)
    assert ptr1 is not None                  # tmp 下 ptr sidecar 出现
    assert src._count == 2                   # 父进程已重同步到新 epoch

    # raw 内容前进 + mtime 显式后移(防文件系统时间粒度把族级增量
    # needs_convert 判成已收敛而跳过重建)
    raw.write_text("1.2.3.4\n5.6.7.8\n9.9.9.9\n")
    fut = time.time() + 10
    os.utime(raw, (fut, fut))
    task2 = mgr.enqueue_one_detached("greensnow", rebuild_only=True)
    assert _wait_terminal(mgr, task2) == "done"
    assert read_ptr(base) > ptr1             # ptr 推进(子进程换新 epoch)
    assert src._count == 3

    bad = mgr.enqueue_one_detached("no_such_source_zz", rebuild_only=True)
    assert _wait_terminal(mgr, bad) == "failed"
    assert bad.error                         # stderr 尾部非空
    assert bad.error_code == "rebuild"       # 子进程车道构建失败码(2026-10-17 裁定)


def test_child_infra_exclusion_log_survives_lanes(tmp_path, monkeypatch, caplog):
    """issue #183 排除留痕在两条 rebuild 车道都可见:
    - 子进程车道:child basicConfig(INFO)→ stderr 带 infra noise filter 行
      (否则 logger.info 落 lastResort(WARNING+)之下,生产容器永不可见);
    - 父进程成功路径:stderr 人类可读行转发父 logger.info(原先只在失败
      尾摘 300 字,成功即丢)。
    源选 gorkemgun_sgb_blocklist:事故源之一(114DNS 误列,#392 接入,
    infra_noise_filter=True;myip_ms 已于 2026-12-28 撤源 #1802)。"""
    import logging as _logging
    import subprocess as _sp
    import sys as _sys
    from tests._declared_helpers import declared_cls
    monkeypatch.setenv("IP_RADAR_DATA_DIR", str(tmp_path))
    raw = tmp_path / "sgb_ipv4.txt"
    raw.write_text("# header\n8.8.8.8\n203.0.113.7\n")

    # 子进程车道:排除计数日志随 stderr 落地(关不掉的审计面)
    r = _sp.run([_sys.executable, "-m", "ipdb._rebuild_child",
                 "gorkemgun_sgb_blocklist"],
                cwd=str(BACKEND), capture_output=True, text=True, timeout=120)
    assert r.returncode == 0, r.stderr[-400:]
    assert "OK 1" in r.stdout                    # 8.8.8.8 载入面被排
    assert "infra noise filter" in r.stderr
    assert "8.8.8.8/32" in r.stderr

    # 父进程车道:成功路径的 stderr 行转发到父 logger(容器日志面)
    monkeypatch.setenv("IP_RADAR_REBUILD_SUBPROCESS", "1")
    src = declared_cls("gorkemgun_sgb_blocklist")(tmp_path)
    mgr = _make_manager({"gorkemgun_sgb_blocklist": src})
    fut = time.time() + 10
    os.utime(raw, (fut, fut))                    # 族级增量:mtime 前移再重建
    with caplog.at_level(_logging.INFO, logger="ipdb._tasks"):
        task = mgr.enqueue_one_detached("gorkemgun_sgb_blocklist", rebuild_only=True)
        assert _wait_terminal(mgr, task) == "done"
    assert any("infra noise filter" in rec.getMessage() and
               "gorkemgun_sgb_blocklist" in
               rec.getMessage() for rec in caplog.records)
    assert src._count == 1


# ── #478:停顿超时 + 随时可取消 ──
# 子进程命令硬编码 `python -m ipdb._rebuild_child <name>`,子进程 registry
# 是固定名册,测试进程没法向子进程注入假源 —— 假子进程在 Popen 层拦:
# 命中 rebuild-child 命令形状的调用换成测试给的 argv,其余透传(测试
# 进程里其它 subprocess 用户不受影响)。拦截器必须在打补丁前抓真 Popen。
_real_popen = subprocess.Popen


class _PopenIntercept:
    def __init__(self, child_argv):
        self._child_argv = child_argv
        # #606 项 4:本用例独占登记。旧写法单槽 self.proc 会被「别的
        # manager 在拦截生效后 spawn 的重建」覆盖(#604 根因),断言押在
        # 易被覆盖的全局观察点上;现在每次 Popen(含透传)都 append,
        # 用例只认自己登记的那个(replaced[0] = 本用例车道自己的子进程:
        # 夹具已断言进场无残留,用例内第一条 rebuild-child 命令就是它)。
        self.procs: list = []
        # 被替换的重建子进程单独登记(#611 评审建议):断言只认这一份,
        # 透传进程只进 procs 供收尾清扫——将来拦截窗口里先起别的进程
        # 也不会让「子进程已不在」的断言空过。
        self.replaced: list = []
        self._lock = threading.Lock()

    def __call__(self, argv, **kwargs):
        with self._lock:
            if argv[1:3] == ["-m", "ipdb._rebuild_child"]:
                proc = _real_popen(self._child_argv, **kwargs)
                self.replaced.append(proc)
            else:
                proc = _real_popen(argv, **kwargs)
            self.procs.append(proc)
            return proc


class _QuietSrc:
    """父进程侧源对象:子进程车道里 rebuild/load 都不该被触达
    (failed/cancelled 都在 load() 之前收口)。_path 必须存在 ——
    rebuild-only 车道 raw 缺失会回退 download。"""
    name = "quiet_src"
    download_host = None

    def __init__(self, path):
        self._path = path

    def rebuild(self):
        raise AssertionError("子进程车道父进程 rebuild 不得被调")

    def load(self):
        raise AssertionError("非成功路径不得走到父进程 load()")


_SILENT_CHILD = "import time; time.sleep(600)"
# 输出不停的孩子:每 0.2s 一行 PROG,永不自己退出(被 terminate 才死)
_CHATTY_CHILD = (
    "import time\n"
    "for i in range(600):\n"
    "    print(f'PROG {i} 600', flush=True)\n"
    "    time.sleep(0.2)\n"
)


def _wait_loading(mgr, task, timeout=10):
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        if mgr.task_state(task.id) == "loading":
            return True
        time.sleep(0.02)
    return False


def test_stall_timeout_fails_silent_child_and_cleans_staging(
        tmp_path, monkeypatch):
    """假子进程永不出声:IP_RADAR_REBUILD_QUIET_MAX_MIN 是分钟浮点口径
    (返工裁决改名;原 STALL_MIN 撞 _lmdb._stall_budget_s 的
    IP_RADAR_REBUILD_STALL_S 秒口径),测试设 0.1 分 = 6s。
    阈值不能贴着秒级定(#568):停顿线从车道起点起算
    (_tasks.py:871 last_output = 车道起点),而假子进程必须先起解释器
    再造暂存 —— 全量宽面高负载下子进程启动可被推迟到 1.2s 阈值之外
    (这是 #523/#531 宽面偶发红的推测成因,和本地复现吻合:历史原始
    失败面貌无日志可查,成因未经逐帧回放证实;模拟子进程晚 2.5s 起
    即复现「车道先于暂存创建就终态」),阈值要盖过负载下的启动延迟:
    实测负载 48(3×16 核)下解释器启动 ≤90ms,6s ≈ 60 倍余量。
    子进程先造一个
    <base>.<epoch>.new.<pid> 暂存再睡:failed 后暂存必须被车道定点清掉
    (返工必须改 5)—— 反复停顿每次换 pid 留一个大暂存,原口径要等
    下次成功重建后的 load() 或重启才清,40G 小机盘会被占满。等待上限
    全部放宽到 30s(造暂存 30s、终态 30s):变异(去掉停顿段)时本用例
    超时转红而不是挂死,其余绝对时长不进断言 —— 用例只依赖顺序
    (暂存先于终态、终态 ⇒ 子进程已退出),不赌固定毫秒数。断言:
    failed、error_code=rebuild(2026-10-17 裁定)、说明有「停顿」、
    子进程已不在、tmp 下无 .new. 残留。"""
    monkeypatch.setenv("IP_RADAR_REBUILD_SUBPROCESS", "1")
    monkeypatch.setenv("IP_RADAR_REBUILD_QUIET_MAX_MIN", "0.1")
    staging = tmp_path / "greensnow.txt.lmdb.41.new.99999"
    icpt = _PopenIntercept([
        sys.executable, "-c",
        f"import os, time; os.makedirs({str(staging)!r}, exist_ok=True); "
        "time.sleep(600)"])
    monkeypatch.setattr(subprocess, "Popen", icpt)
    raw = tmp_path / "greensnow.txt"
    raw.write_text("x")
    mgr = _make_manager({"greensnow": GreensnowSource(tmp_path)})
    t0 = time.monotonic()   # 下界基线:车道起点不早于 enqueue 之前
    task = mgr.enqueue_one_detached("greensnow", rebuild_only=True)
    try:
        # 30s 只盖负载下的子进程启动延迟(#568),不是被测行为的一部分
        deadline = time.monotonic() + 30
        while not staging.exists():
            assert time.monotonic() < deadline, "假子进程未在时限内造出暂存"
            assert mgr.task_state(task.id) not in ("done", "failed",
                                                   "cancelled"), \
                "车道先于暂存创建就终态:阈值相对子进程启动过短"
            assert not icpt.replaced or icpt.replaced[-1].poll() is None, \
                "子进程在造出暂存前就死了"
            time.sleep(0.01)
        # 30s 盖「剩余停顿线(阈值 6s + 轮询间隔 ≤1s = ≤7s)+
        # terminate + wait + 终态写」(#568)
        assert _wait_terminal(mgr, task, timeout=30) == "failed"
        # 下界:终态不得早于车道起点 + 阈值 —— 防停顿判定被改坏成
        # 「第一次轮询就触发」而用例仍绿(变异 >= quiet_max_s → >= 0
        # 时本断言红,#568 评审 S-1)
        assert time.monotonic() - t0 >= 6.0, \
            "终态早于车道起点 + 6s 阈值:停顿判定过早触发"
        assert task.error_code == "rebuild"
        assert "停顿" in task.error
        assert icpt.replaced and icpt.replaced[0].poll() is not None  # 子进程已不在,无残留
        # 产品侧 #1759 mB 口径:证据先行(落账/stderr 转发)→ _drop_child_staging
        # (盘点+rmtree)→ 最后才 _set_state("failed") 唤醒等待者;顺序由下方
        # test_stall_drop_staging_precedes_failed_write 钉住。读侧短轮询等暂存
        # 清空,不赌清扫时刻(#1756,写法同 _wait_ledger_rows 先例)
        deadline = time.monotonic() + 30
        while list(tmp_path.glob("*.new.*")):
            assert time.monotonic() < deadline, "终态后 30s 暂存仍未清空"
            time.sleep(0.05)
        assert not list(tmp_path.glob("*.new.*"))  # 暂存被定点清,无残留
    finally:
        for p in icpt.procs:                      # 不给套件留孤儿子进程
            if p.poll() is None:
                p.kill()


def test_stall_drop_staging_precedes_failed_write(tmp_path, monkeypatch):
    """#1759:失败车道的收尾顺序必须是「证据先行(落账/转发)→ 清暂存
    (_drop_child_staging)→ 终态写」,即终态 failed 对外可见之前清扫
    已经跑过(不变量 FailedVisibleWhileStaged,verify-update-manager
    mB 变体 9/9 绿;清扫自身失败只留 drop staging failed 日志,
    不挡终态——本用例探针量的是调用顺序,不是清扫结果)。确定性断言:在源对象上包一层 drop_staging 探针,
    记录清扫调用那一刻的任务状态与暂存目录 —— 原顺序(failed 先写、
    清暂存后跑)下探针会看到 state 已是 failed,本用例必红(变异证红
    2026-12-22 实测)。"""
    monkeypatch.setenv("IP_RADAR_REBUILD_SUBPROCESS", "1")
    monkeypatch.setenv("IP_RADAR_REBUILD_QUIET_MAX_MIN", "0.1")
    staging = tmp_path / "greensnow.txt.lmdb.41.new.99999"
    icpt = _PopenIntercept([
        sys.executable, "-c",
        f"import os, time; os.makedirs({str(staging)!r}, exist_ok=True); "
        "time.sleep(600)"])
    monkeypatch.setattr(subprocess, "Popen", icpt)
    raw = tmp_path / "greensnow.txt"
    raw.write_text("x")
    src = GreensnowSource(tmp_path)
    mgr = _make_manager({"greensnow": src})
    task = mgr.enqueue_one_detached("greensnow", rebuild_only=True)
    probe = {}
    orig_drop = src.drop_staging

    def drop_spy():
        # 清扫调用那刻:车道还在终态写之前 → 任务不得已终态,且暂存还在
        probe["state_at_drop"] = task.state
        probe["staging_at_drop"] = sorted(
            p.name for p in tmp_path.glob("*.new.*"))
        return orig_drop()

    monkeypatch.setattr(src, "drop_staging", drop_spy)
    try:
        assert _wait_terminal(mgr, task, timeout=30) == "failed"
        assert probe, "drop_staging 从未被调用:定点清扫被移除(顺序被改动)"
        assert probe["state_at_drop"] == "loading", (
            f"#1759 顺序被改回旧口径:清扫时任务已终态 "
            f"({probe['state_at_drop']})而暂存仍在 —— "
            f"终态可见时暂存未清")
        assert probe["staging_at_drop"], "清扫时暂存已不存在:探针口径失真"
        assert not list(tmp_path.glob("*.new.*")), \
            "终态后暂存仍残留:清扫未在终态写前完成"
        assert task.error_code == "rebuild"
    finally:
        for p in icpt.procs:
            if p.poll() is None:
                p.kill()


def test_cancel_while_silent_within_2s(tmp_path, monkeypatch):
    """安静期取消(#478 主诉求):原实现逐行读才查取消,子进程不出声
    时取消不可达;改后主循环至多每 1 秒看一次。cancel 后 2 秒内变
    cancelled,子进程被结束。STALL_MIN 不设(缺省 60 分),停顿线绝不
    先到 —— 本用例量的是取消通路,与停顿无关。"""
    monkeypatch.setenv("IP_RADAR_REBUILD_SUBPROCESS", "1")
    monkeypatch.delenv("IP_RADAR_REBUILD_QUIET_MAX_MIN", raising=False)
    icpt = _PopenIntercept([sys.executable, "-c", _SILENT_CHILD])
    monkeypatch.setattr(subprocess, "Popen", icpt)
    raw = tmp_path / "quiet_src.raw"
    raw.write_text("x")
    mgr = _make_manager({"quiet_src": _QuietSrc(raw)})
    task = mgr.enqueue_one_detached("quiet_src", rebuild_only=True)
    assert _wait_loading(mgr, task)
    t0 = time.monotonic()
    mgr.cancel(task.id)
    while mgr.task_state(task.id) != "cancelled":
        assert time.monotonic() - t0 < 2.0, (
            f"cancel 未在 2s 内生效,state={mgr.task_state(task.id)}")
        time.sleep(0.02)
    assert icpt.replaced and icpt.replaced[0].poll() is not None   # 子进程被结束


def test_cancel_during_output_still_works(tmp_path, monkeypatch):
    """输出途中取消(老路径,#478 重构读循环后照旧绿):假子进程每
    0.2s 发一行 PROG,取消在下一行(≤1s)被看到 → cancelled;PROG 行
    照常驱动进度面。"""
    monkeypatch.setenv("IP_RADAR_REBUILD_SUBPROCESS", "1")
    monkeypatch.delenv("IP_RADAR_REBUILD_QUIET_MAX_MIN", raising=False)
    icpt = _PopenIntercept([sys.executable, "-c", _CHATTY_CHILD])
    monkeypatch.setattr(subprocess, "Popen", icpt)
    raw = tmp_path / "quiet_src.raw"
    raw.write_text("x")
    mgr = _make_manager({"quiet_src": _QuietSrc(raw)})
    task = mgr.enqueue_one_detached("quiet_src", rebuild_only=True)
    assert _wait_loading(mgr, task)
    deadline = time.monotonic() + 5
    while task.received <= 0:                 # 等 PROG 真到进度面,别赌 sleep
        assert time.monotonic() < deadline, "PROG 行从未到达进度面"
        time.sleep(0.02)
    mgr.cancel(task.id)
    assert _wait_terminal(mgr, task, timeout=5) == "cancelled"
    assert icpt.replaced and icpt.replaced[0].poll() is not None


def test_quiet_max_threshold_parsing(monkeypatch, caplog):
    """阈值解析直接面(返工必须改 2):未设→缺省 3600s;「1.5」分钟口径
    → 90s;「0」→ None(关掉检查);负数/非数字/NaN → 缺省 + 告警
    (写错的开关不得静默关掉挂死保护;单式比较 not val>=0 把负数和
    NaN 一起判掉 —— NaN 两侧皆假,漏拦会静默落进 nan*60 的永假阈值,
    主会话已实测 max(0.0, float('nan')) == 0.0)。"""
    import logging
    from ipdb import _tasks
    default_s = _tasks._REBUILD_QUIET_MAX_MIN_DEFAULT * 60.0
    cases = [
        (None, default_s, False),   # 未设
        ("1.5", 90.0, False),       # 分钟 → 秒
        ("0", None, False),         # 0 = 关
        ("-5", default_s, True),    # 负数 → 缺省 + 告警
        ("abc", default_s, True),   # 非数字 → 缺省 + 告警
        ("nan", default_s, True),   # NaN → 缺省 + 告警
    ]
    with caplog.at_level(logging.WARNING, logger="ipdb._tasks"):
        for raw, want, want_warn in cases:
            if raw is None:
                monkeypatch.delenv("IP_RADAR_REBUILD_QUIET_MAX_MIN",
                                   raising=False)
            else:
                monkeypatch.setenv("IP_RADAR_REBUILD_QUIET_MAX_MIN", raw)
            got = _tasks._rebuild_quiet_max_s()
            assert got == want, f"env={raw!r}: got {got!r}, want {want!r}"
            warns = [r for r in caplog.records
                     if "IP_RADAR_REBUILD_QUIET_MAX_MIN" in r.getMessage()]
            assert bool(warns) == want_warn, \
                f"env={raw!r}: warn={bool(warns)}, want {want_warn}"
            caplog.clear()


def test_reader_crash_fails_fast(tmp_path, monkeypatch):
    """读事故快速失败(返工必须改 1):读线程里的异常随队列递回主循环,
    立即按 failed 收口(异常文本进 error、子进程被结束),不等停顿阈值
    —— 注入点 = queue.Queue 子类在含 BOOM 的行上 put 抛错,模拟「iter
    迭代中途炸」(encoding/errors=replace 之后真实解码炸已不可能,见
    任务报告 M1 取舍)。"""
    import queue as _queue
    monkeypatch.setenv("IP_RADAR_REBUILD_SUBPROCESS", "1")
    monkeypatch.delenv("IP_RADAR_REBUILD_QUIET_MAX_MIN", raising=False)
    icpt = _PopenIntercept([
        sys.executable, "-c",
        "import time\n"
        "print('hello BOOM line', flush=True)\n"
        "time.sleep(600)\n"])

    class _BoomOnMarkerQueue(_queue.Queue):
        def put(self, item, *a, **k):
            if isinstance(item, str) and "BOOM" in item:
                raise RuntimeError("injected reader crash")
            return super().put(item, *a, **k)

    monkeypatch.setattr(_queue, "Queue", _BoomOnMarkerQueue)
    monkeypatch.setattr(subprocess, "Popen", icpt)
    raw = tmp_path / "quiet_src.raw"
    raw.write_text("x")
    mgr = _make_manager({"quiet_src": _QuietSrc(raw)})
    task = mgr.enqueue_one_detached("quiet_src", rebuild_only=True)
    try:
        assert _wait_terminal(mgr, task, timeout=10) == "failed"
        assert "injected reader crash" in (task.error or "")
        assert task.error_code == "rebuild"
        assert icpt.replaced and icpt.replaced[0].poll() is not None
    finally:
        for p in icpt.procs:
            if p.poll() is None:
                p.kill()


# ── #658:提交段阶段心跳(STAGE 行)+ stderr 保留异常链末段 ──


def test_stage_line_recorded_and_not_counted_as_progress(tmp_path, monkeypatch):
    """STAGE 行解析(#658):`STAGE sync` 不报错、不进 received/total,
    但落任务记录(Task.stage);随后 OK 行照常收口 done。"""
    monkeypatch.setenv("IP_RADAR_REBUILD_SUBPROCESS", "1")
    monkeypatch.delenv("IP_RADAR_REBUILD_QUIET_MAX_MIN", raising=False)
    icpt = _PopenIntercept([
        sys.executable, "-c",
        "print('STAGE sync', flush=True)\n"
        "print('STAGE rewrite', flush=True)\n"
        "print('OK 0', flush=True)\n"])
    monkeypatch.setattr(subprocess, "Popen", icpt)

    class _LoadOk(_QuietSrc):
        load_calls = 0

        def load(self):
            _LoadOk.load_calls += 1
            return 0

    raw = tmp_path / "quiet_src.raw"
    raw.write_text("x")
    mgr = _make_manager({"quiet_src": _LoadOk(raw)})
    task = mgr.enqueue_one_detached("quiet_src", rebuild_only=True)
    assert _wait_terminal(mgr, task) == "done"
    assert task.stage == "rewrite"               # 最后一条 STAGE 落任务记录(#1866 compact→rewrite)
    assert task.received == 0 and task.total == 0  # STAGE 不计进度
    assert _LoadOk.load_calls == 1


def test_stderr_tail_keeps_last_frames_not_300_chars(tmp_path, monkeypatch):
    """F2(#658):失败终态的 error 保留异常链最后几帧——合成 60 行
    traceback 形状的 stderr,断言 error 含多行 `File "…", line N`;
    旧写法 [-300:] 只剩最后一行,变异时本用例红。"""
    monkeypatch.setenv("IP_RADAR_REBUILD_SUBPROCESS", "1")
    monkeypatch.delenv("IP_RADAR_REBUILD_QUIET_MAX_MIN", raising=False)
    # 帧行故意拉长(每帧 ~300 字):旧写法 [-300:] 只够最后一帧的尾巴 +
    # 异常行 —— 真实 traceback 调用栈帧往往远比 300 字长,这正是事故当晚
    # 根因帧丢失的形状;帧短时 300 字也能容下好几帧,测试就测不穿变异。
    frame_lines = "".join(
        f'  File "/app/lib/mod{i}.py", line {100 + i}, in fn{i}\n'
        f"    call{i}()  # {'x' * 260}\n" for i in range(60))
    child_code = (
        "import sys\n"
        f"sys.stderr.write({frame_lines + 'ValueError: boom at the end'!r})\n"
        "sys.exit(1)\n")
    icpt = _PopenIntercept([sys.executable, "-c", child_code])
    monkeypatch.setattr(subprocess, "Popen", icpt)
    raw = tmp_path / "quiet_src.raw"
    raw.write_text("x")
    mgr = _make_manager({"quiet_src": _QuietSrc(raw)})
    task = mgr.enqueue_one_detached("quiet_src", rebuild_only=True)
    try:
        assert _wait_terminal(mgr, task, timeout=15) == "failed"
        assert task.error_code == "rebuild"
        file_lines = [ln for ln in (task.error or "").splitlines()
                      if ln.strip().startswith('File "')]
        assert len(file_lines) >= 2, f"异常链帧丢失: {task.error!r}"
        assert "boom at the end" in task.error
        assert len(task.error) <= 2000, (
            f"error 超 2000 字(2000 字帽失效): {len(task.error)} 字")
    finally:
        for p in icpt.procs:
            if p.poll() is None:
                p.kill()


def test_stage_heartbeat_keeps_quiet_line_at_bay(tmp_path, monkeypatch):
    """心跳不停顿线(#658 C 的行为面):quiet_max_s 压到 1 秒,子进程只
    每 0.3 秒打一行 STAGE(无 PROG)——2.5 秒后任务仍在 loading,不被
    停顿线杀;取消后正常收口 cancelled。停顿计时对任何输出行重置。"""
    monkeypatch.setenv("IP_RADAR_REBUILD_SUBPROCESS", "1")
    monkeypatch.setenv("IP_RADAR_REBUILD_QUIET_MAX_MIN", "0.0166")   # ≈1s
    icpt = _PopenIntercept([
        sys.executable, "-c",
        "import time\n"
        "for i in range(10):\n"
        "    print(f'STAGE tick{i}', flush=True)\n"
        "    time.sleep(0.3)\n"
        "time.sleep(600)\n"])
    monkeypatch.setattr(subprocess, "Popen", icpt)
    raw = tmp_path / "quiet_src.raw"
    raw.write_text("x")
    mgr = _make_manager({"quiet_src": _QuietSrc(raw)})
    task = mgr.enqueue_one_detached("quiet_src", rebuild_only=True)
    try:
        assert _wait_loading(mgr, task)
        # 负向断言(卡 4 U7):「只打 STAGE 行不被停顿线杀」没有可见信号
        # (等的是不发生),只能等墙钟;秒数 = 静默线阈值 1s 的 2.5 倍,
        # 期间子进程以 0.3s 间距打 8 行 STAGE,阈值调小的变异必红。
        _QUIET_LINE_KEEP_S = 2.5
        time.sleep(_QUIET_LINE_KEEP_S)
        assert mgr.task_state(task.id) == "loading", \
            f"只打 STAGE 行的子进程被停顿线杀了: state={mgr.task_state(task.id)}"
        assert (task.stage or "").startswith("tick")   # 最后一条 STAGE 已落记录
    finally:
        mgr.cancel(task.id)
        _wait_terminal(mgr, task, timeout=10)
        for p in icpt.procs:
            if p.poll() is None:
                p.kill()


# ── #658 返工(评审后):子进程端 stage 接线、F2 40 行分支、D 兜底盘点 ──


def test_child_main_emits_stage_for_ipinfo_lite(tmp_path, monkeypatch):
    """子进程端接线(#658 PR3a):python -m ipdb._rebuild_child 把 _stage
    回调经 _lmdb.set_stage_sink 注册口交出,ipinfo_lite 的提交段照常在
    stdout 发 STAGE 行 —— 心跳由底层发,不再依赖源签名带 stage。上一轮
    评审的变异(删 stage 探针)全绿;变异时本用例红。走真子进程:
    registry 在导入期解析 IP_RADAR_DATA_DIR,进程内调 _main 会拿到旧
    导入的环境,只有新解释器才是产品路径。

    #658 PR3b 起 ipinfo_lite 走 BatchedWriteMode,seal 不压实 → 没有
    compact 段(sync/rename 照旧);compact 段的心跳由 legacy 写法的源
    (greensnow,下一条用例的真子进程经 LegacyWriteMode)继续盖。
    新建数据目录 → 两族都未收敛 → 本用例走的是 PR3c 的一遍分流路径
    (_dual_rebuild_one_pass),评审返工必改 3 后那里吃同一份写法解析;
    紧邻的 test_one_pass_dual_family_uses_batched_mode 用进程内断言钉
    同一面,变异 M7 两处都红。"""
    import subprocess as _sp
    monkeypatch.setenv("IP_RADAR_DATA_DIR", str(tmp_path))
    (tmp_path / "ipinfo_lite.csv").write_text(
        "network,country,country_code,continent,continent_code,"
        "asn,as_name,as_domain\n"
        "1.0.0.0/24,Australia,AU,Oceania,OC,AS13335,Cloudflare,cloudflare.com\n")
    r = _sp.run([sys.executable, "-m", "ipdb._rebuild_child", "ipinfo_lite"],
                cwd=str(BACKEND), capture_output=True, text=True, timeout=120)
    assert r.returncode == 0, r.stderr[-400:]
    assert "STAGE sync" in r.stdout, f"子进程没发 STAGE 行(M8 面): {r.stdout!r}"
    assert "STAGE rename" in r.stdout
    assert "STAGE compact" not in r.stdout   # PR3b:batched 写法不压实(#1866 起收尾是 rewrite)
    assert "OK 1" in r.stdout


def test_child_main_emits_stage_for_source_without_stage_param(tmp_path, monkeypatch):
    """反向腿(#658 PR3a):greensnow 的 rebuild 只有 progress,心跳由
    _rebuild_child 注册(set_stage_sink)、rebuild_lmdb 发,不再依赖源
    签名 —— 不传 stage 形参也照常发 STAGE 行、照常 OK。greensnow 走
    LegacyWriteMode(缺省属性),#1866 起收尾心跳叫 rewrite:legacy 的
    重写段心跳在场 —— 仓库里钉住「legacy 有收尾段」的用例就这一条
    (ipinfo_lite 翻 batched 后自身不再发)。"""
    import subprocess as _sp
    monkeypatch.setenv("IP_RADAR_DATA_DIR", str(tmp_path))
    (tmp_path / "greensnow.txt").write_text("1.2.3.4\n")
    r = _sp.run([sys.executable, "-m", "ipdb._rebuild_child", "greensnow"],
                cwd=str(BACKEND), capture_output=True, text=True, timeout=120)
    assert r.returncode == 0, r.stderr[-400:]
    assert "STAGE sync" in r.stdout and "STAGE rename" in r.stdout, \
        f"心跳注册口没生效: {r.stdout!r}"
    assert "STAGE rewrite" in r.stdout, \
        f"legacy 重写段心跳不在场(greensnow 应走 Legacy): {r.stdout!r}"
    assert "OK 1" in r.stdout


def test_stderr_tail_short_frames_use_last_40_lines(tmp_path, monkeypatch):
    """F2 的 40 行分支(返工建议 4):帧短、总长 < 2000 字、行数 > 40 时
    error 恰好是最后 40 行 —— 只按 2000 字截(不留 40 行帽)或全留的
    写法都会让本用例红;旧 [-300:] 由上一条长帧用例钉。"""
    monkeypatch.setenv("IP_RADAR_REBUILD_SUBPROCESS", "1")
    monkeypatch.delenv("IP_RADAR_REBUILD_QUIET_MAX_MIN", raising=False)
    lines = [f"frame line {i:02d}" for i in range(60)]     # 60 行 ≈ 840 字 < 2000
    text = "\n".join(lines) + "\nValueError: boom at the end"
    icpt = _PopenIntercept([
        sys.executable, "-c",
        "import sys\n"
        f"sys.stderr.write({text!r})\n"
        "sys.exit(1)\n"])
    monkeypatch.setattr(subprocess, "Popen", icpt)
    raw = tmp_path / "quiet_src.raw"
    raw.write_text("x")
    mgr = _make_manager({"quiet_src": _QuietSrc(raw)})
    task = mgr.enqueue_one_detached("quiet_src", rebuild_only=True)
    try:
        assert _wait_terminal(mgr, task, timeout=15) == "failed"
        assert task.error_code == "rebuild"
        want = (lines + ["ValueError: boom at the end"])[-40:]
        got = (task.error or "").splitlines()
        assert got == want, ("40 行帽没生效或截错段:\n"
                             f"got {len(got)} 行, want {len(want)} 行\n"
                             f"first got={got[:1]!r} want={want[:1]!r}")
    finally:
        for p in icpt.procs:
            if p.poll() is None:
                p.kill()


def test_cancel_with_staging_left_logs_inventory(tmp_path, monkeypatch, caplog):
    """D 兜底盘点(返工建议 5,变异 M12:if inv or task.stage → if False
    时红):取消一个已留下暂存目录的子进程,清扫前的 warning 要含目录
    路径、size= 与 last stage: —— 2026-11-29 事故「死在提交段哪一步」
    由此直接有答案,不再靠 .cmp 目录在不在反推。"""
    import logging
    monkeypatch.setenv("IP_RADAR_REBUILD_SUBPROCESS", "1")
    monkeypatch.delenv("IP_RADAR_REBUILD_QUIET_MAX_MIN", raising=False)
    staging = tmp_path / "greensnow.txt.lmdb.41.new.99999"
    icpt = _PopenIntercept([
        sys.executable, "-c",
        f"import os, time; os.makedirs({str(staging)!r}, exist_ok=True); "
        "time.sleep(600)"])
    monkeypatch.setattr(subprocess, "Popen", icpt)
    raw = tmp_path / "greensnow.txt"
    raw.write_text("x")
    mgr = _make_manager({"greensnow": GreensnowSource(tmp_path)})
    task = mgr.enqueue_one_detached("greensnow", rebuild_only=True)
    try:
        with caplog.at_level(logging.WARNING, logger="ipdb._tasks"):
            # 30s 盖负载下的子进程启动延迟(#568 同款余量),不是被测行为
            deadline = time.monotonic() + 30
            while not staging.exists():
                assert time.monotonic() < deadline, "假子进程未在时限内造出暂存"
                assert mgr.task_state(task.id) not in ("done", "failed",
                                                       "cancelled")
                time.sleep(0.01)
            mgr.cancel(task.id)
            assert _wait_terminal(mgr, task, timeout=10) == "cancelled"
            warns = [r.getMessage() for r in caplog.records
                     if "dropping staging dirs" in r.getMessage()]
            assert warns, "清扫暂存前没有盘点 warning(M12 面本用例红)"
            assert "size=" in warns[0] and "last stage:" in warns[0]
            assert str(staging) in warns[0]
    finally:
        for p in icpt.procs:
            if p.poll() is None:
                p.kill()


# ── #670:重建成功的日志行 ──

def test_child_stderr_carries_committed_line_per_leg(tmp_path, monkeypatch):
    """#670:每条腿提交完成有一行 committed info,纪元号、键数、行数、
    两段秒数都在对应行里(grep 面直接可查)。子进程车道里这行随子进程
    stderr 落地(rebuild_lmdb 的 logger,子进程 basicConfig(INFO));
    v6 空腿(allow_empty,n4>0)也提交,也有一行 keys=0。"""
    import re
    monkeypatch.setenv("IP_RADAR_DATA_DIR", str(tmp_path))
    raw = tmp_path / "greensnow.txt"
    raw.write_text("1.2.3.4\n5.6.7.8\n9.9.9.9\n")
    r = subprocess.run(
        [sys.executable, "-m", "ipdb._rebuild_child", "greensnow"],
        cwd=str(BACKEND), capture_output=True, text=True, timeout=120)
    assert r.returncode == 0, r.stderr[-400:]
    committed = [ln for ln in r.stderr.splitlines() if " committed:" in ln]
    assert len(committed) == 2, r.stderr[-800:]   # v4 腿 + v6 空腿
    v4 = next(ln for ln in committed if " v4 committed:" in ln)
    v6 = next(ln for ln in committed if " v6 committed:" in ln)
    # 键数 = 主库实际键数(3 个 /32 → 3 键),行数 = 流式读到 3 行
    assert re.search(r"committed: epoch=\d+ keys=3 rows=3 "
                     r"build_s=[\d.]+ commit_s=[\d.]+$", v4), v4
    assert re.search(r"committed: epoch=\d+ keys=0 rows=0 "
                     r"build_s=[\d.]+ commit_s=[\d.]+$", v6), v6


def test_subprocess_lane_forwards_committed_and_done_summary(
        tmp_path, monkeypatch, caplog):
    """#670:父进程子进程车道成功路径——committed 行随 stderr 整段转发,
    行带「forwarded at child exit」说明(转发时机 ≠ 行发生时间,#659 的
    IO priority 行曾被误读);双腿完成后再有一行 done 汇总(源名 +
    两族键数 + 总秒数)。"""
    import logging
    monkeypatch.setenv("IP_RADAR_DATA_DIR", str(tmp_path))
    monkeypatch.setenv("IP_RADAR_REBUILD_SUBPROCESS", "1")
    raw = tmp_path / "greensnow.txt"
    raw.write_text("1.2.3.4\n5.6.7.8\n")
    src = GreensnowSource(tmp_path)
    mgr = _make_manager({"greensnow": src})
    with caplog.at_level(logging.INFO, logger="ipdb._tasks"):
        task = mgr.enqueue_one_detached("greensnow", rebuild_only=True)
        assert _wait_terminal(mgr, task) == "done"
    msgs = [rec.getMessage() for rec in caplog.records]
    # 子进程的 stderr 是 logging basicConfig 原文(INFO:logger:<行>),
    # committed 行本体是 `rebuild <base> v4 committed: ...`。
    fwd = [m for m in msgs if "v4 committed:" in m]
    assert fwd, msgs
    assert "rebuild child greensnow (forwarded at child exit)" in fwd[0]
    assert "epoch=" in fwd[0] and "keys=2" in fwd[0]
    summary = [m for m in msgs if m.startswith("rebuild greensnow: done:")]
    assert len(summary) == 1
    assert "keys4=2" in summary[0] and "keys6=0" in summary[0]
    assert "elapsed_s=" in summary[0]


@pytest.mark.parametrize("lane", ["stalled", "cancelled"])
def test_failed_lane_still_forwards_committed_lines(
        tmp_path, monkeypatch, caplog, lane):
    """#670 返工(评审必须改 2):cancelled/reader_error/stalled 三条失败
    车道此前整段丢弃 stderr 缓冲,已提交腿的 committed 行跟着丢——
    「v4 腿已提交、v6 腿被停顿线杀」正是 #658 事故的形状。现在失败车道
    收口前只转发含 ` committed:` 的行(前缀与成功车道同款),其余行
    维持现状不扩面(孩子多打一行杂音,断言它不被转发)。
    参数化 stalled(停顿线杀)/ cancelled(手动取消)两条车道;
    reader_error 车道与 stalled 同一收口点(同一处 _forward_stderr 调用),
    变异同处覆盖。假子进程先往 stderr 打一行 committed 再写哨兵文件、
    然后睡:哨兵保证取消发生在行已落地之后。"""
    import logging
    committed_line = ("INFO:ipdb._sources._lmdb:rebuild x.txt.lmdb "
                      "v4 committed: epoch=7 keys=3 rows=3 "
                      "build_s=0.1 commit_s=0.2")
    sentinel = tmp_path / "committed-written"
    child = (
        "import sys, time\n"
        f"sys.stderr.write({committed_line!r} + chr(10))\n"
        "sys.stderr.write('INFO:root:uncommitted noise line' + chr(10))\n"
        "sys.stderr.flush()\n"
        f"open({str(sentinel)!r}, 'w').close()\n"
        "time.sleep(600)\n")
    monkeypatch.setenv("IP_RADAR_REBUILD_SUBPROCESS", "1")
    if lane == "stalled":
        monkeypatch.setenv("IP_RADAR_REBUILD_QUIET_MAX_MIN", "0.1")  # 6s
    icpt = _PopenIntercept([sys.executable, "-c", child])
    monkeypatch.setattr(subprocess, "Popen", icpt)
    raw = tmp_path / "greensnow.txt"
    raw.write_text("x")
    mgr = _make_manager({"greensnow": GreensnowSource(tmp_path)})
    try:
        with caplog.at_level(logging.INFO, logger="ipdb._tasks"):
            task = mgr.enqueue_one_detached("greensnow", rebuild_only=True)
            # 30s 只盖负载下的子进程启动延迟(#568 同款余量)
            deadline = time.monotonic() + 30
            while not sentinel.exists():
                assert time.monotonic() < deadline, "假子进程未在时限内写出 committed 行"
                assert mgr.task_state(task.id) not in ("failed",)
                time.sleep(0.01)
            if lane == "stalled":
                assert _wait_terminal(mgr, task, timeout=30) == "failed"
                assert "停顿" in task.error
            else:
                mgr.cancel(task.id)
                assert _wait_terminal(mgr, task, timeout=30) == "cancelled"
            msgs = [r.getMessage() for r in caplog.records]
            fwd = [m for m in msgs if "v4 committed: epoch=7" in m]
            assert fwd, f"失败车道({lane})丢已提交腿的 committed 行: {msgs}"
            assert ("rebuild child greensnow (forwarded at child exit)" in fwd[0])
            # 其余行不扩面:杂音行在失败车道不得被转发
            assert not any("uncommitted noise line" in m for m in msgs), msgs
    finally:
        for p in icpt.procs:
            if p.poll() is None:
                p.kill()


def test_subprocess_lane_done_row_carries_mat_s(tmp_path, monkeypatch, caplog):
    """#913:先物化后提交型源(greensnow = 裸 IpListSource,rebuild 内
    get_insert_data + 逐行 ip_network 物化完才进 commit_dual_family)
    经子进程车道重建:孩子在 _rebuild_child 里调 set_rebuild_origin 设
    起点时钟 → 提交机入口打 materialized 行落 stderr → 父解析进
    Task._mat_s,done 行带 mat_s=(非负)。修批 S-1(#930 评审)变异
    声明改准:删 _rebuild_child 的 set_rebuild_origin 调用 → 红;删
    两处 _lmdb 入口打点 → 红(commit 入口把 source_name=
    getattr(owner, "name") 透传给 rebuild 入口,两处输出逐字相同,只
    删一处会被另一处同文顶上,不红);删 _MAT_S_EMITTED 守卫会双发 →
    恰一行断言红;删 _tasks 解析 → done 行无 mat_s 红。"""
    import logging
    import re
    monkeypatch.setenv("IP_RADAR_DATA_DIR", str(tmp_path))
    monkeypatch.setenv("IP_RADAR_REBUILD_SUBPROCESS", "1")
    raw = tmp_path / "greensnow.txt"
    raw.write_text("1.2.3.4\n5.6.7.8\n")
    mgr = _make_manager({"greensnow": GreensnowSource(tmp_path)})
    with caplog.at_level(logging.INFO, logger="ipdb._tasks"):
        task = mgr.enqueue_one_detached("greensnow", rebuild_only=True)
        assert _wait_terminal(mgr, task) == "done"
    msgs = [r.getMessage() for r in caplog.records]
    row = next(m for m in msgs if m.startswith("rebuild greensnow: done:"))
    assert " mat_s=" in row, row
    mat_s = float(re.search(r"mat_s=([\d.]+)", row).group(1))
    assert 0 <= mat_s
    # 任务实例上确实被填了(读实例属性,不动基线;#908 修批 P2-1 同款)
    assert task._mat_s is not None and task._mat_s >= 0
    # 孩子侧原行随 stderr 转发(成功车道全量转发),可与 done 行交叉验证;
    # 修批 S-1:恰一行 —— 钉「先打者赢」(commit → rebuild 两级入口,
    # emitted 旗标防双发;删守卫变异在此红)。
    fwd = [m for m in msgs if " materialized:" in m]
    assert len(fwd) == 1, fwd
    child_mat = float(re.search(r"mat_s=([\d.]+)", fwd[0]).group(1))
    assert child_mat == pytest.approx(mat_s, abs=0.1)   # done 行 %.1f 舍入


# ── #1727(设计件 design-1714 §4b):子进程车道失败终态进账用例 ──────

def _ledger_rows():
    """直读 alerts.db 的 failure_events(conftest autouse 已把
    IP_RADAR_ALERTS_DB 指到本用例 tmp;绕开读面 API,断言才独立)。"""
    import os
    import sqlite3
    conn = sqlite3.connect(os.environ["IP_RADAR_ALERTS_DB"])
    rows = conn.execute(
        "SELECT source, stage, category, exc_type, error_tail, task_id"
        " FROM failure_events ORDER BY id").fetchall()
    conn.close()
    return rows


def _wait_ledger_rows(task_id, timeout=10):
    # 产品侧 _set_state 先把状态写成 failed 并唤醒等待者,_settle 才调
    # _write_failure_rows 落账;读侧短轮询等账行出现,不赌写盘时刻
    # (评审 P1-1:三条进账用例共用,首跑红过的停顿用例同因)
    import sqlite3
    deadline = time.monotonic() + timeout
    rows = []
    while time.monotonic() < deadline:
        try:
            rows = [r for r in _ledger_rows() if r[5] == task_id]
        except sqlite3.OperationalError:
            # failure_events 表随首笔写入才建;写前轮询撞 no such table
            # 属于「还没落」,不算失败(连跑实测 20 次 10 次撞上)
            rows = []
        if rows:
            break
        time.sleep(0.05)
    return rows


def test_stall_failure_writes_ledger_row(tmp_path, monkeypatch):
    """停顿线杀掉(无异常对象):failed 终态要进失败账一行——stage=rebuild
    (2026-10-17 车道全线构建码)、exc_type 空(该路手里没有异常对象)、
    category=timeout(#1987:文字规则认「重建停顿」,修前归 memory、
    慢而合法被杀 ≠ 内存问题,本批钉死这一稳定面)、
    error_tail 截 200 字内。若 _settle 不写账或车道失败面改掉终态码,
    本用例红。"""
    monkeypatch.setenv("IP_RADAR_REBUILD_SUBPROCESS", "1")
    monkeypatch.setenv("IP_RADAR_REBUILD_QUIET_MAX_MIN", "0.1")
    staging = tmp_path / "greensnow.txt.lmdb.41.new.99999"
    icpt = _PopenIntercept([
        sys.executable, "-c",
        f"import os, time; os.makedirs({str(staging)!r}, exist_ok=True); "
        "time.sleep(600)"])
    monkeypatch.setattr(subprocess, "Popen", icpt)
    raw = tmp_path / "greensnow.txt"
    raw.write_text("x")
    mgr = _make_manager({"greensnow": GreensnowSource(tmp_path)})
    task = mgr.enqueue_one_detached("greensnow", rebuild_only=True)
    try:
        assert _wait_terminal(mgr, task, timeout=30) == "failed"
        [row] = _wait_ledger_rows(task.id)
        assert row[0] == "greensnow" and row[1] == "rebuild"
        assert row[2] == "timeout"         # #1987:「重建停顿」文字规则 → timeout(修前 memory)
        assert row[3] is None              # 停顿路没有异常对象
        assert 0 < len(row[4]) <= 200
        assert "停顿" in row[4]
    finally:
        for p in icpt.procs:
            if p.poll() is None:
                p.kill()


def test_rc2_failure_writes_ledger_row(tmp_path, monkeypatch):
    """返回码非 0(无异常对象):rc!=0 → failed 也要进账一行,stage=rebuild、
    exc_type 空、error_tail = stderr 尾部截 200 字内非空。不钉 category
    (stderr 文字随失败原因漂,类别面本批不钉死,见 design-1714 裁 ④)。"""
    monkeypatch.setenv("IP_RADAR_DATA_DIR", str(tmp_path))
    monkeypatch.setenv("IP_RADAR_REBUILD_SUBPROCESS", "1")
    raw = tmp_path / "greensnow.txt"
    raw.write_text("1.2.3.4\n")

    class UnknownSource:
        name = "no_such_source_zz"
        download_host = None

        def __init__(self):
            self._path = raw

        def rebuild(self):
            raise AssertionError("rc!=0 路径不得调用父进程 rebuild")

        def load(self):
            raise AssertionError("rc!=0 不得走到父进程 load()")

    mgr = _make_manager({"no_such_source_zz": UnknownSource()})
    task = mgr.enqueue_one_detached("no_such_source_zz", rebuild_only=True)
    assert _wait_terminal(mgr, task) == "failed"
    [row] = _wait_ledger_rows(task.id)
    assert row[0] == "no_such_source_zz" and row[1] == "rebuild"
    assert row[3] is None                  # rc!=0 路没有异常对象
    assert 0 < len(row[4]) <= 200


def test_spawn_failure_writes_ledger_row_with_exc_type(tmp_path, monkeypatch):
    """起子进程失败(Popen 抛):failed 终态进账一行,exc_type 随行
    (#1564:手里有异常对象的车道要带类名),error_tail 截 200 字内。
    删 spawn 分支的 exc_type 赋值本用例红。"""
    monkeypatch.setenv("IP_RADAR_DATA_DIR", str(tmp_path))
    monkeypatch.setenv("IP_RADAR_REBUILD_SUBPROCESS", "1")

    def boom(*_a, **_k):
        raise RuntimeError("spawn boom")

    monkeypatch.setattr(subprocess, "Popen", boom)
    raw = tmp_path / "greensnow.txt"
    raw.write_text("x")
    mgr = _make_manager({"greensnow": GreensnowSource(tmp_path)})
    task = mgr.enqueue_one_detached("greensnow", rebuild_only=True)
    assert _wait_terminal(mgr, task) == "failed"
    [row] = _wait_ledger_rows(task.id)
    assert row[0] == "greensnow" and row[1] == "rebuild"
    assert row[3] == "RuntimeError"        # 异常类名随行
    assert 0 < len(row[4]) <= 200


# ── #2116:子进程车道「已提交、主进程加载失败」照实报(phase 键)──

@pytest.fixture(autouse=True)
def _clean_2116_failure_throttle():
    """#2116:rebuild_failed 的节流态是模块级内存 dict(_rebuild_log
    ._recent_failures),用例间直清隔离(同
    tests/sources/test_rebuild_log_ndjson._clean_download_failure_throttle
    的写法;夹具放本文件不放 conftest,理由见那份注释)。"""
    import ipdb._rebuild_log as _rl
    _rl._recent_failures.clear()
    yield
    _rl._recent_failures.clear()


def test_subprocess_lane_post_commit_load_failure_logs_phase(
        tmp_path, monkeypatch):
    """rc==0 后父进程 source.load() 炸:任务 failed,但子进程已提交(ptr
    在)、台账行带 phase=post_commit_load、源对象记 reload_error。"""
    import json

    import ipdb._rebuild_log as _rl
    from ipdb._sources import _lmdb as src_lmdb

    monkeypatch.setenv("IP_RADAR_DATA_DIR", str(tmp_path))
    monkeypatch.setenv("IP_RADAR_REBUILD_SUBPROCESS", "1")
    raw = tmp_path / "greensnow.txt"
    raw.write_text("1.2.3.4\n5.6.7.8\n")
    src = GreensnowSource(tmp_path)
    mgr = _make_manager({"greensnow": src})
    base = tmp_path / "greensnow.txt.lmdb"

    # 第一轮照常跑通:槽里已有读者(没有指针、没有读者的启动期失败
    # 不记 reload 状态,所以失败注入必须装在第一轮之后)。
    task = mgr.enqueue_one_detached("greensnow", rebuild_only=True)
    assert _wait_terminal(mgr, task) == "done"
    assert read_ptr(base) is not None

    # 公开名字的 patch(同 test_retry_pruned_epoch 换 read_ptr 的做法):
    # 只在第一次、且路径含 greensnow.txt.lmdb 时抛「已打开」,其余转给
    # 真函数 —— 失败发生在真实 SourceBase.load() 里面。子进程是新起的
    # 解释器,不受这个 patch 影响。
    real_open = src_lmdb.open_env_read
    fired = []

    def flaky(path):
        if not fired and "greensnow.txt.lmdb" in str(path):
            fired.append(str(path))
            raise lmdb.Error(
                f"The environment '{path}' is already open in this process.")
        return real_open(path)

    monkeypatch.setattr(src_lmdb, "open_env_read", flaky)

    raw.write_text("1.2.3.4\n5.6.7.8\n9.9.9.9\n")
    fut = time.time() + 10
    os.utime(raw, (fut, fut))
    task2 = mgr.enqueue_one_detached("greensnow", rebuild_only=True)
    assert _wait_terminal(mgr, task2) == "failed"
    assert read_ptr(base) is not None         # 子进程确实提交了
    assert mgr.task_failure_kind(task2.id) == "rebuild"
    assert src.reload_error.startswith("Error: ")

    log = _rl.rebuild_log_path()
    rows = [json.loads(ln) for ln in log.read_text().splitlines() if ln]
    hits = [r for r in rows if r.get("event") == "rebuild_failed"]
    assert len(hits) == 1
    row = hits[0]
    assert row.get("phase") == "post_commit_load"   # 先红行:修前无此键
    assert row.get("exit_code") is None
    assert row.get("status") == "Error"


def test_rebuild_failed_row_phase_key_optional():
    """不带 phase 的调用行字节不变(无 phase 键);带 phase 的行带上它。
    两次用不同源名:节流键含源名,同名同状态 10 分钟内只落一行。"""
    import json

    import ipdb._rebuild_log as _rl
    from ipdb import _tasks

    log = _rl.rebuild_log_path()
    before = len([ln for ln in log.read_text().splitlines() if ln]) \
        if log.exists() else 0

    _tasks._append_rebuild_failed_row(
        "phaseless_src_zz", "x.lmdb", status="RuntimeError", exit_code=None,
        error_tail="boom", elapsed_s=0.1)
    _tasks._append_rebuild_failed_row(
        "phase_src_zz", "x.lmdb", status="RuntimeError", exit_code=None,
        error_tail="boom", elapsed_s=0.1, phase="post_commit_load")

    lines = [ln for ln in log.read_text().splitlines() if ln][before:]
    rows = [json.loads(ln) for ln in lines]
    a = next(r for r in rows if r["source"] == "phaseless_src_zz")
    b = next(r for r in rows if r["source"] == "phase_src_zz")
    assert "phase" not in a
    assert b["phase"] == "post_commit_load"
