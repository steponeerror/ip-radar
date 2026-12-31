"""#901:重建 done 汇总行四段耗时账(download_s/prep_s/build_s/commit_s
+ elapsed_s)。

- 对账口径:四段之和 ≈ elapsed_s(入队起算),差值 = 排队与锁等待等
  未分段窗口(容差 1 秒;真时钟整跑一次真实提交机)。
- build_s/commit_s 与 committed 行(#670)同源同值:进程内车道经
  _lmdb.take_lane_timings(),子进程车道由父进程解析 stderr committed 行
  —— 两车道各钉一条用例。
- 分段真伪用步进假时钟钉(UpdateManager(clock=...) 注入,不 patch 私
  名):download_s/prep_s 各恰是一次首尾差,变异(去掉赋值 / prep 与
  build 取同一点)各自红一条。
"""
import logging
import re
import threading
import time
from contextlib import contextmanager

import pytest

from ipdb._tasks import UpdateManager, _parse_committed_timings, _parse_materialized_timing


from tests._declared_helpers import declared_cls

# #1798 T2 批 1:原类文件已删;类属性面钉在声明编译类上,
# 取法收进 tests/_declared_helpers.declared_cls(P2-6 单点同律)。
GreensnowSource = declared_cls("greensnow")

# done 汇总行的四段 + elapsed(_tasks._run_task 唯一格式点);mat_s
# (#913)可有可无(只在有读数时追加,排在 prep_s 与 build_s 之间),
# 非捕获可选段,不破既有分组;mat_s 本身的断言在进程内对账用例
# (#913 修批 P1-1 起,默认车道也有读数)与子进程端到端用例
# (test_rebuild_subprocess)里。
_ROW_PAT = (r"download_s=([\d.]+) prep_s=([\d.]+)(?: mat_s=[\d.]+)?"
            r" build_s=([\d.]+) commit_s=([\d.]+) elapsed_s=([\d.]+)")


def _make_manager(by_name: dict, clock=None):
    locks: dict[str, threading.Lock] = {}

    def lock_for(n):
        locks.setdefault(n, threading.Lock())
        return locks[n]

    return UpdateManager(resolve_source=lambda n: by_name.get(n),
                         lock_for=lock_for, clock=clock)


def _wait_terminal(mgr, task, timeout=30):
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        state = mgr.task_state(task.id)
        if state in ("done", "failed", "cancelled"):
            return state
        time.sleep(0.05)
    return mgr.task_state(task.id)


def _done_row(msgs):
    rows = [m for m in msgs if ": done:" in m and "download_s=" in m]
    assert len(rows) == 1, rows
    return rows[0]


@contextmanager
def _task_log_window(caplog, level=logging.INFO):
    """#1591:caplog 断言只认本用例的时间窗,不认「谁碰巧同进程打日志」。

    历史(#744 探索 36 F1,master 12-16 连红两轮):别的用例留在单例
    manager 上的后台重建任务(echelon 真下载 37 秒)在本用例的 caplog
    窗口里落了 ``rebuild echelon: done: …`` 行,_done_row 按
    ``: done:`` + ``download_s=`` 过滤就吃到两行。泄漏源已由 conftest
    的 #1151 数据目录钉 / #1229 no_background_startup / #1230
    no_inflight_leaks 三层守卫收口(实测探针:tests/core 2735 条 +
    tests/sources 1802 条在 IP_RADAR_E2E_NETWORK=1 下 echelon 的
    download_file 零真调),但机制上 caplog 挂根 handler,任何线程的
    INFO 都进 records——本窗口把断言面缩到「arm 之后到达、且行文含
    ``rebuild <source>``」的记录,即使再有泄漏也进不了。

    只按时间窗 + 源名过滤、不按 logger 名过滤:done 行出自
    ipdb._tasks,committed 行出自 ipdb._sources._lmdb(进程内车道),
    两家都要;泄漏行与 done 行同出 ipdb._tasks,logger 名过滤挡不住,
    起作用的是时间窗与源名。"""
    caplog.clear()
    with caplog.at_level(level):
        start = len(caplog.records)

        def msgs(source: str) -> list[str]:
            return [r.getMessage() for r in caplog.records[start:]
                    if f"rebuild {source}" in r.getMessage()]

        yield msgs


class _StepClock:
    """每次读固定步进的单调假时钟(线程共享,worker 线程里也推进)。

    步进假时钟而非「在 download 里拨钟」:分段边界处各恰一次取钟,
    每段的值 = 步进 × 该窗口内的取钟次数 —— 窗口被改成同一点(变异)
    段值立即归 0,无需任何注入钩子。"""

    def __init__(self, step=5.0):
        self.t = 1000.0
        self.step = step

    def __call__(self):
        self.t += self.step
        return self.t


def test_parse_committed_timings_synthetic_lines():
    """修批 P2-1:stderr 解析提纯成模块级纯函数,合成行钉口径 —— 双腿行
    build_s 同窗口取 max、commit_s 顺序相加;单腿退化成立;无行/无数值
    段返回 None(回退口径)。变异(sum→max)在此红:双腿变 (3.0, 5.0)。"""
    two = ["rebuild greensnow v4 committed: epoch=3 keys=2 rows=3 "
           "build_s=3.0 commit_s=5.0",
           "rebuild greensnow v6 committed: epoch=3 keys=1 rows=0 "
           "build_s=3.0 commit_s=2.0"]
    assert _parse_committed_timings(two) == (3.0, 7.0)
    assert _parse_committed_timings(two[:1]) == (3.0, 5.0)
    assert _parse_committed_timings([]) is None
    assert _parse_committed_timings(
        ["rebuild greensnow: done: download_s=1.0 prep_s=0.0"]) is None
    # 修批 P2-2:数值段收紧后脏 token 不再吞字(裸 [\d.]+ 会把 "1."
    # 当 1.0);整段异常/无数值都走 None 回退。
    assert _parse_committed_timings(
        ["x committed: build_s=1. commit_s=2.0 junk"]) is None


def test_done_row_segments_reconcile_with_elapsed(tmp_path, monkeypatch, caplog):
    """真时钟整跑一次真实提交机(Greensnow 本地文件源,download 换成本
    地写):done 行四段齐全、非负,四段之和与 elapsed_s 差 < 1 秒;且
    done 行的 build_s 与 v4 committed 行同值(同源同时钟,不另取表)。"""
    monkeypatch.delenv("IP_RADAR_REBUILD_SUBPROCESS", raising=False)
    raw = tmp_path / "greensnow.txt"
    raw.write_text("1.2.3.4\n5.6.7.8\n")
    src = GreensnowSource(tmp_path)
    # 实例属性覆写 download(公共名,不涉私名 patch 基线):不连外网,
    # 本地落 raw 模拟下载段(真实时钟窗口,值多少不论,只进对账和)。
    src.download = lambda token=None: raw.write_text("1.2.3.4\n5.6.7.8\n9.9.9.9\n")
    mgr = _make_manager({"greensnow": src})
    with _task_log_window(caplog) as window:
        task = mgr.enqueue_one("greensnow")
        assert _wait_terminal(mgr, task) == "done"
    msgs = window("greensnow")
    row = _done_row(msgs)
    m = re.search(_ROW_PAT, row)
    assert m, row
    dl, prep, build, commit, elapsed = (float(g) for g in m.groups())
    assert dl >= 0 and prep >= 0 and build >= 0 and commit >= 0
    # #913 修批 P1-1(#930 评审):进程内车道(默认车道)也有物化读数
    # —— done 行带 mat_s 段、非负,五段对账。变异(删进程内分支的
    # set_rebuild_origin 调用)→ 本条红(done 行无 mat_s)。
    assert " mat_s=" in row, row
    mat = float(re.search(r"mat_s=([\d.]+)", row).group(1))
    assert 0 <= mat
    assert abs(dl + prep + mat + build + commit - elapsed) < 1.0
    v4 = next(ln for ln in msgs if "v4 committed:" in ln)
    assert f"build_s={build:.1f}" in v4, (v4, row)
    # 修批 S-1:进程内车道 build/commit 来自线程本地腿账 → lane。
    assert "t_src=lane" in row, row


def test_done_row_segments_are_real_windows_step_clock(tmp_path, monkeypatch,
                                                       caplog):
    """步进假时钟钉分段真伪:download_s/prep_s 各恰是一次首尾差(一个
    步进),build_s 走回退口径(假源未走提交机 = 重建段全程)、commit_s
    记 0。变异 1(去掉 download_s 赋值)、变异 2(prep_s 取 build_s 同一
    时钟点 → 恒 0)、变异 3(修批 S-5 静默形:download_s 置 0.0)各自让
    本用例红。"""
    # 修批 S-3:显式 delenv 子进程开关,防环境变量泄漏把本用例拐进子进程
    # 车道(用例没有 stderr 面,拐过去四段全空)。
    monkeypatch.delenv("IP_RADAR_REBUILD_SUBPROCESS", raising=False)
    class _LocalSrc:
        name = "timing_src"
        download_host = None

        def __init__(self, path):
            self._path = path
            self._path.write_text("1.2.3.4\n")

        def download(self, token=None):
            self._path.write_text("1.2.3.4\n5.5.5.5\n")

        def rebuild(self, progress=None):
            return 0   # 假源不走提交机:done 行 build/commit 走回退口径

    clock = _StepClock(step=5.0)
    mgr = _make_manager({"timing_src": _LocalSrc(tmp_path / "timing_src.raw")},
                        clock=clock)
    with _task_log_window(caplog) as window:
        task = mgr.enqueue_one("timing_src")
        assert _wait_terminal(mgr, task) == "done"
    row = _done_row(window("timing_src"))
    m = re.search(_ROW_PAT, row)
    assert m, row
    dl, prep, build, commit, elapsed = (float(g) for g in m.groups())
    # 取钟序列:入队、t_run0、t_dl0、t_dl1、t_build0、t_done —— 各窗口
    # 内恰一次首尾差 = 一个步进;elapsed 从入队起算(6 次读 = 5 步)。
    assert dl == 5.0, row     # 变异 1(赋值删除/置 0)与变异 3(静默置 0.0)在此红
    assert prep == 5.0, row   # 变异 2(prep 同 build 钟点 → 恒 0)在此红
    assert build == 5.0 and commit == 0.0, row
    assert elapsed == 25.0, row
    # 修批 S-1:假源不走提交机,build/commit 走回退口径 → fallback。
    assert "t_src=fallback" in row, row


def test_rebuild_only_lane_reports_download_s_zero(tmp_path, monkeypatch, caplog):
    """rebuild-only 车道跳过下载:download_s 记 0(修批 S-4 换步进假时钟:
    无下载相位 = t_dl1 处不取钟,dl 恒 0,把「真实无窗口」和「静默置零」
    区分开 —— 正常路径置 0 会红),prep 恰一个步进;Greensnow 走真提交
    机,build/commit 来自线程本地腿账(真钟值,不进对账断言,只钉非负
    与判别尾)。"""
    monkeypatch.delenv("IP_RADAR_REBUILD_SUBPROCESS", raising=False)
    raw = tmp_path / "greensnow.txt"
    raw.write_text("1.2.3.4\n5.6.7.8\n")
    src = GreensnowSource(tmp_path)
    mgr = _make_manager({"greensnow": src}, clock=_StepClock(step=5.0))
    with _task_log_window(caplog) as window:
        task = mgr.enqueue_one_detached("greensnow", rebuild_only=True)
        assert _wait_terminal(mgr, task) == "done"
    row = _done_row(window("greensnow"))
    m = re.search(_ROW_PAT, row)
    assert m, row
    dl, prep, build, commit, elapsed = (float(g) for g in m.groups())
    # 取钟序列(无下载相位):入队、t_run0、t_build0、t_done —— prep/build
    # 各恰一个步进,dl 恒 0;elapsed = 3 步。
    assert dl == 0.0, row
    assert prep == 5.0, row
    assert build >= 0 and commit >= 0
    assert elapsed == 15.0, row
    # 修批 S-1:Greensnow 走真提交机(进程内车道)→ lane。
    assert "t_src=lane" in row, row


def test_rebuild_origin_is_thread_local(tmp_path):
    """#913 修批 P1-1(#930 评审):起点/旗标线程本地 —— 线程 A 设 50
    秒前的起点,线程 B 设现在,B 的登记不得串进 A 的打点:A 跑真
    GreensnowSource.rebuild() 后取到约 50 秒,B 取到 None。变异(改回
    模块全局)→ 红:B 的 set_rebuild_origin 覆盖 t0 并复位旗标,A 的
    打点算出 now − tB ≈ 0。只用公开名(set_rebuild_origin /
    take_lane_mat_s / 真 rebuild),不动基线。"""
    from ipdb._sources._lmdb import set_rebuild_origin, take_lane_mat_s
    raw = tmp_path / "greensnow.txt"
    raw.write_text("1.2.3.4\n5.6.7.8\n")   # 不写 raw 文件 rebuild 早退,到不了提交机
    results: dict[str, "float | None"] = {}

    def worker(tag: str, t0: float):
        set_rebuild_origin(t0)
        if tag == "a":
            GreensnowSource(tmp_path).rebuild()   # 真提交机入口打点
        results[tag] = take_lane_mat_s()

    ta = threading.Thread(target=worker, args=("a", time.monotonic() - 50.0))
    tb = threading.Thread(target=worker, args=("b", time.monotonic()))
    ta.start()
    tb.start()
    ta.join()
    tb.join()
    assert results["a"] == pytest.approx(50.0, abs=2.0), results
    assert results["b"] is None, results


def test_subprocess_lane_build_commit_from_committed_lines(
        tmp_path, monkeypatch, caplog):
    """子进程车道:父进程取不到孩子腿的时钟,build_s/commit_s 从 stderr
    committed 行解析(build_s 双腿同窗口取 max;commit_s 两腿顺序执行相
    加),done 行的 build_s 与转发的 v4 committed 行同值。"""
    monkeypatch.setenv("IP_RADAR_DATA_DIR", str(tmp_path))
    monkeypatch.setenv("IP_RADAR_REBUILD_SUBPROCESS", "1")
    raw = tmp_path / "greensnow.txt"
    raw.write_text("1.2.3.4\n5.6.7.8\n")
    src = GreensnowSource(tmp_path)
    src.download = lambda token=None: raw.write_text("1.2.3.4\n5.6.7.8\n")
    mgr = _make_manager({"greensnow": src})
    with _task_log_window(caplog) as window:
        task = mgr.enqueue_one("greensnow")
        assert _wait_terminal(mgr, task) == "done"
    msgs = window("greensnow")
    row = _done_row(msgs)
    m = re.search(_ROW_PAT, row)
    assert m, row
    dl, prep, build, commit, elapsed = (float(g) for g in m.groups())
    assert dl >= 0 and prep >= 0
    v4 = next(ln for ln in msgs if "v4 committed:" in ln)
    assert f"build_s={build:.1f}" in v4, (v4, row)
    # commit_s ≥ v4 腿值(v6 腿顺序执行,相加口径);修批 P2-1:任务实例
    # 上确实被填了(读实例属性,不动基线)。
    v4_commit = float(re.search(r"commit_s=([\d.]+)", v4).group(1))
    assert commit >= v4_commit
    assert task._build_s is not None
    assert "t_src=stderr" in row, row


def test_parse_materialized_timing_synthetic_lines():
    """#913:materialized 行合成行钉口径 —— 正则认 `` materialized:``
    标记,字段序固定 ``materialized: src=<名> mat_s=<数>``,取首条;
    无行/无标记行/畸形数值段("1." 脏 token,P2-2 同款收紧)返回 None;
    同一条 stderr 里 committed 与 materialized 各解析各的、互不吞。
    变异(删 _rebuild_via_subprocess 里的解析调用)→ 子进程端到端用例
    红(test_rebuild_subprocess);本用例钉纯函数本体(删正则认改吞
    行 → 畸形行断言红)。"""
    one = ["rebuild greensnow: materialized: src=greensnow mat_s=12.345"]
    assert _parse_materialized_timing(one) == 12.345
    assert _parse_materialized_timing([]) is None
    # 无 materialized 标记的行不吞(done 行即便带 mat_s= 也无标记词)
    assert _parse_materialized_timing(
        ["rebuild greensnow: done: download_s=1.0 prep_s=0.0 mat_s=9.9"]) is None
    # 畸形数值段:mat_s= 后不是合法数(后随空白/行尾的收紧口径)→ None
    assert _parse_materialized_timing(
        ["x materialized: src=x mat_s=1. junk"]) is None
    # 同一条 stderr:committed 与 materialized 各解析各的
    both = ["rebuild greensnow v4 committed: epoch=3 keys=2 rows=3 "
            "build_s=3.0 commit_s=5.0",
            "rebuild greensnow: materialized: src=greensnow mat_s=1.5"]
    assert _parse_committed_timings(both) == (3.0, 5.0)
    assert _parse_materialized_timing(both) == 1.5


def test_lane_mat_s_slot_take_then_clear(tmp_path):
    """#913 进程内槽:走公开路径(起点时钟 set_rebuild_origin 与 mat_s
    同一个钟 + Greensnow 真提交机入口打点)写进线程本地槽 _LANE_MAT_S,
    take_lane_mat_s() 取后清、第二次 None;无打点返回 None 不写 0 冒充。
    打点旗标是「本轮一次」:本用例消费后旗标保持已打、起点未再设 →
    后续进程内用例的打点被抑制(done 行无 mat_s = 既有口径),互不串账;
    子进程车道不受影响(孩子在别的进程,模块状态全新)。修批 P1-1 后
    起点/旗标线程本地(S-8,#930 评审):本用例跑在测试线程,同线程上
    别的文件可能留读数(tests/core/test_strkeys.py 的
    test_rebuild_child_main_lane_writes_key_store 在测试线程里进程内直调
    _rebuild_child._main,起点设了旗标没打,之后的重建会写入 mat_s 而没人
    取;xdist --dist loadfile 下每个 worker 的前序文件不同,残留会变成
    假红)——进场先取一次丢掉残留,再断言无打点返回 None。"""
    from ipdb._sources._lmdb import set_rebuild_origin, take_lane_mat_s
    take_lane_mat_s()                      # 丢掉同线程前序文件残留(见 docstring)
    assert take_lane_mat_s() is None       # 无打点返回 None 不写 0 冒充
    set_rebuild_origin(time.monotonic())
    raw = tmp_path / "greensnow.txt"
    raw.write_text("1.2.3.4\n5.6.7.8\n")
    GreensnowSource(tmp_path).rebuild()
    first = take_lane_mat_s()
    assert first is not None and first >= 0
    assert take_lane_mat_s() is None          # 取后清:第二次 None
