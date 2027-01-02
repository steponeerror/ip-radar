"""_tasks — 源更新任务管理器(UpdateManager)与重建子进程编排。

职责:UpdateManager / Task / Batch 的唯一实现地;单例 manager 的 enqueue、
在飞跟踪、cancel、事件发布(任务级 + batch 级)与重建子进程车道编排。
入口:包外只用本模块 `__all__` 里的名字;任务状态字面量全集在 `_task_state`,
这里不复制、不旁路(写入口只经 `_write_state` / `_write_batch_state`)。
改它先读:docs/reports/2027-01-02-restructure/design-revised.md §2.1、
.pi/skills/verify-update-manager/SKILL.md(TLC 建模与 SYNC_COMMIT 门)、
backend/tests/core/test_vocab_contract.py(状态写入口合同)。
不要放:状态转移表(在 `_task_state`)、下载协议细节(在 `_sources._download`)、
运维轮与数据面逻辑(在 ops 侧)。
"""
import asyncio
import inspect
import json
import logging
import math
import os
import queue
import re
import statistics
import subprocess
import sys
import threading
import time
import uuid
from urllib.parse import urlsplit   # #910:下载失败行只记 URL 主机名
from collections import deque
from dataclasses import dataclass, field
from pathlib import Path
from typing import Callable, Optional

from .._ops_store import atomic_write_text   # #942:代价账本原子写先例
from .. import _background   # 卡 4:自登记进后台登记处(见 __init__ 尾部)
from .._paths import data_dir
from .._sources._download import CancelledError, CancelToken
from .._task_state import (
    BatchState, OPS_ROUND_SOURCE, TaskState, TerminalTaskState,
    TASK_STATES_IN_FLIGHT, TASK_STATES_RUNNING_SOURCE, TASK_STATES_TERMINAL,
    TASK_STATES_WAITING, enforce_batch_transition, enforce_task_transition,
)

logger = logging.getLogger(__name__)

# ops 轮 stderr 日志尾窗(2026-10-26 修):= 前端
# frontend/src/tasks/taskEvents.ts 的 LOG_KEEP_LINES 同值(#292 常数
# 已从 TaskProvider 迁出)——尾随快照出后前端同窗截留,两端窗口一致防
# 播种面反复增缩。进度面非存档,证据本体在包/台账(哲学 1)。
_OPS_LOG_KEEP = 200

# ── #478 子进程车道:停顿超时 + 随时可取消 ──
# stdout 读线程→队列,主循环 get 至多等 1 秒:静默期(写库前的收获阶段,
# 多证据源收完整个文件才开始写库,合法地数分钟无输出)取消标记每秒至少
# 被看一次。
_STDOUT_POLL_S = 1.0
# terminate 后留 30 秒宽限再 kill(对照评估子进程 _eval_manager 的
# communicate(timeout) 模式)。只用在「取消」「停顿」「读事故」三条
# 失败路上(返工裁决,#478 评审必须改 3):正常读到结束那条路,EOF 的
# 时刻就是子进程退出、内核在退出路径里关管道 fd 的时刻(print OK 之后
# 从不显式关 stdout;CPython 收尾在 exit 之前,那段静默归停顿线管),
# EOF 后的 wait 毫秒级返回,不存在「关了输出再慢慢退出」的窗口。
_TERM_GRACE_S = 30.0
# 停顿阈值缺省(分钟)。60 的理由:子进程有两段合法的长时间不出声
# ——①写库之前的收获阶段,多证据源收完整个文件才开始写库,小机上最
# 大的源光收文件就要好几分钟(_rebuild_child 模块头);②最后一条
# PROG 之后还有同步落盘、关 env、按键序重写收尾(#1866 起,_lmdb
# .rebuild_lmdb 提交段),打印 OK 之后还有解释器收尾,大源在小机上都要数分钟。60 分钟
# 留足余量,合法重建不会被误杀;真挂死最多白占一个 worker 线程 60 分钟。
_REBUILD_QUIET_MAX_MIN_DEFAULT = 60.0


def _rebuild_quiet_max_s() -> float | None:
    """停顿阈值:env `IP_RADAR_REBUILD_QUIET_MAX_MIN`(分钟,可小数)
    → 秒;返回 None = 关掉停顿检查(不设上限)。

    取值口径(2026-11-26 返工裁决;写法照兄弟函数 _lmdb._stall_budget_s:
    一次 `not val >= 0` 把负数和 NaN 一起判掉 —— 单式比较 NaN 两侧皆假,
    漏拦会静默落进 `nan*60` 的永假阈值):
    - 未设 → 缺省 60 分钟(理由见 _REBUILD_QUIET_MAX_MIN_DEFAULT 注)。
    - 「0」→ None,关掉检查(运维写 0 的自然意图是「别管」)。
    - 负数、非数字、NaN → 回退缺省 + 告警:打错的开关不该静默关掉挂死
      保护。
    分钟是运维口径;测试直接设小数(如 0.0005 分 ≈ 30ms)即得秒级阈值,
    不另开测试专用入口。
    """
    raw = os.environ.get("IP_RADAR_REBUILD_QUIET_MAX_MIN")
    if raw is None:
        return _REBUILD_QUIET_MAX_MIN_DEFAULT * 60.0
    try:
        val = float(raw)
    except ValueError:
        logger.warning("IP_RADAR_REBUILD_QUIET_MAX_MIN=%r not a number; "
                       "using default %.0f min",
                       raw, _REBUILD_QUIET_MAX_MIN_DEFAULT)
        return _REBUILD_QUIET_MAX_MIN_DEFAULT * 60.0
    if not val >= 0:   # 负/NaN 一并按非法(单式比较,NaN 两侧皆假)
        logger.warning("IP_RADAR_REBUILD_QUIET_MAX_MIN=%r negative/NaN; "
                       "using default %.0f min",
                       raw, _REBUILD_QUIET_MAX_MIN_DEFAULT)
        return _REBUILD_QUIET_MAX_MIN_DEFAULT * 60.0
    if val == 0:       # 0 = 关掉停顿检查(不设上限)
        return None
    return val * 60.0


def _dir_size_bytes(path: Path) -> int:
    """目录字节总量(rglob 普通文件求和;staging 里就是 data.mdb/lock.mdb)。
    #658 D 兕底专用:盘点失败已由调用方吞掉,不可反噬清扫。"""
    total = 0
    for p in path.rglob("*"):
        try:
            if p.is_file():
                total += p.stat().st_size
        except OSError:
            pass
    return total


@dataclass
class Task:
    id: str
    source_name: str
    host: Optional[str]
    # 状态闭集、在飞/终态集合与合法转移表都在 _task_state.py(#484);字段的
    # 唯一写入口是 UpdateManager._write_state。running = ops 轮相位(P2 票
    # #134;源任务不用——下载/构建沿既有相位,has_active_offline_tasks 四态
    # 不含 running → 轮次不阻查询门,冷启动验收 1)。
    state: TaskState = "queued"
    error: Optional[str] = None
    # 失败终态的语义码:值域 = _errors ErrorCode 值 + 任务相位码
    # download/rebuild(2026-10-17 裁定);None=未失败。SSE/快照消费。
    error_code: Optional[str] = None
    batch_id: Optional[str] = None
    # 阶段内进度计数(事件/快照展示用):downloading=字节,loading=记录数。
    # 阶段切换由 _run_task 在 _set_state 之前清零(事件不得携带上一相位计数)。
    received: int = 0
    total: int = 0
    # 提交段阶段心跳(#658):子进程 `STAGE <name>` 行的最后一个阶段名
    # (drop-pidx/sync/rewrite/rename;#1866 起 compact 段改叫 rewrite)。停顿被杀时随暂存目录状态一起落
    # 日志,「死在提交段哪一步」不再靠 .cmp 目录在不在反推;诊断面,
    # 不入 to_dict(非前端契约)。
    stage: Optional[str] = None
    token: CancelToken = field(default_factory=CancelToken)
    # rebuild-only 车道(2026-10-14 收敛批):scheduler needs_rebuild 触发、
    # raw 已最新时跳过 download 直进 loading。刻意不入 to_dict:前端照旧
    # 显示 loading,无新契约。
    _rebuild_only: bool = False
    # #880:部分失败快照(聚合源多 feed 整体 done 但有家挂了)。_run_task
    # 在 download 成功返回后从 source.last_partial_failure / last_partial_
    # errors 抄进任务面(每轮 download 结束覆写,读到的恒为本轮);失败/
    # 取消路径不抄(全败 raise 走 failed 链,CancelledError 无证据)。终态
    # done 时 _ops_detectors 经 to_dict() 快照消费产 medium 条——高危连败
    # 计数留给整源失败。rebuild-only 车道跳过 download,两字段保持缺省。
    partial_failure: Optional[list] = None
    partial_errors: dict = field(default_factory=dict)
    # #901 耗时账(诊断面,不入 to_dict):_t_enqueued = 入队时刻
    # (time.monotonic,经 UpdateManager._clock 注入),done 汇总行的
    # elapsed_s 从这里起算 —— 四段之和 ≈ elapsed_s,差值 = 排队(入队→
    # 起跑)与主机/源锁等待等未分段窗口。_build_s/_commit_s 只在子进程
    # 车道由父进程从 committed 行(#670)解析填入(孩子进程的腿耗时
    # 父进程取不到时钟);进程内车道直接读 _lmdb.take_lane_timings()。
    # 修批 P2-1:解析提成模块级纯函数 _parse_committed_timings。
    _t_enqueued: float = 0.0
    _build_s: Optional[float] = None
    _commit_s: Optional[float] = None
    # #913 物化段(诊断面,同不入 to_dict):子进程车道由父进程从
    # materialized 行解析(_parse_materialized_timing);进程内车道经
    # _lmdb.take_lane_mat_s()。解析不到就没有(None),done 行不追加,
    # 不写 0 冒充读数。
    _mat_s: Optional[float] = None
    # #1564:失败现场的异常类名(type(e).__name__),终态 failed 时随行
    # 写进 failure_events.exc_type(归类与复盘靠它);诊断面,不入
    # to_dict(前端契约不动)。子进程车道无异常对象的失败路径保持 None。
    exc_type: Optional[str] = None
    # Idempotency guard for _settle: a terminal task can be settled from two
    # places (cancel()'s _settle and _run_task's finally _settle) when cancel
    # races dispatch. Without this flag, both calls increment batch.done (#1).
    _settled: bool = False

    def to_dict(self) -> dict:
        # partial_failure/partial_errors(#880)只加键:探测器消费面;SSE/
        # 前端多收两个键,未知键照旧忽略。探测器内部键——读的是源对象
        # 实况(_run_task 抄写),不进任务历史:任务终态后源对象下一轮
        # download 覆写,迟到读者以快照为准,不承诺回放任意历史轮。
        return {"id": self.id, "source": self.source_name, "host": self.host,
                "state": self.state, "error": self.error,
                "error_code": self.error_code, "batch_id": self.batch_id,
                "received": self.received, "total": self.total,
                "partial_failure": self.partial_failure,
                "partial_errors": self.partial_errors}


@dataclass
class Batch:
    id: str
    state: BatchState = "running"  # running|paused|done(转移表 _task_state.py #484)
    done: int = 0
    total: int = 0

    def to_dict(self) -> dict:
        return {"id": self.id, "state": self.state, "done": self.done, "total": self.total}


def _parse_committed_timings(lines) -> "Optional[tuple[float, float]]":
    """从子进程 stderr 的 committed 行(#670)解析腿耗时,返回
    (build_s, commit_s);无可解析行返回 None → 任务面走回退口径
    (build_s = 重建段全程、commit_s = 0,#901 修批 P2-1 从
    _rebuild_via_subprocess 提纯)。口径:双腿行 build_s 量同一段交错
    窗口(同 t_build0/t_built)取值相等 → 取 max;commit_s 两腿顺序
    执行(v4 提交完才开 v6)→ 相加。单腿/族级增量路径只有一行,规则
    退化后仍成立。修批 P2-2 收紧:数值段只收 ``\\d+(?:\\.\\d+)?``
    (裸 ``[\\d.]+`` 会吞 "1." 一类脏 token),整段 try/except 兜底
    返回 None —— stderr 是跨进程文本面,格式漂移只配降级不配炸任务。
    """
    builds: list[float] = []
    commits: list[float] = []
    try:
        for ln in lines:
            if " committed:" not in ln:
                continue
            m = re.search(
                r"build_s=(\d+(?:\.\d+)?) commit_s=(\d+(?:\.\d+)?)", ln)
            if m:
                builds.append(float(m.group(1)))
                commits.append(float(m.group(2)))
    except Exception:                # noqa: BLE001 — 脏行只降级不炸
        return None
    if not builds:
        return None
    return max(builds), sum(commits)


def _parse_materialized_timing(lines) -> "Optional[float]":
    """从子进程 stderr 的 materialized 行(#913)解析物化段秒数:
    ``rebuild()`` 调用点前 → 进提交机入口(修批 S-3 改实话:起点在
    _rebuild_child 调 rebuild() 之前,之前的解释器启动、_registry 导入、
    构源都留在差值里;commit_dual_family/rebuild_dual_family 入口打
    点),即先物化后提交型源(IpListSource/CsvSource/非流式 SourceBase)
    的解析段;流式源(single_evidence、ipinfo_lite 生成器)入口即刻到达,
    mat_s≈0。字段序固定 ``materialized: src=<名> mat_s=<数>``(修批
    S-2:docstring 补冒号,与真实行格式一致),正则认
    `` materialized:`` 标记(与 committed 行不同标记,互不干扰);一行
    至多一条(打点旗标本轮一次,#913),取首条。解析不到 → None(done
    行不追加 mat_s,不写 0 冒充读数);fail-soft 契约同
    _parse_committed_timings:stderr 是跨进程文本面,格式漂移只配降级
    不配炸任务。数值段只收 ``\\d+(?:\\.\\d+)?`` 且后随空白/行尾(P2-2
    同款收紧:裸 ``[\\d.]+`` 会吞 "1." 一类脏 token)。"""
    try:
        for ln in lines:
            if " materialized:" not in ln:
                continue
            m = re.search(
                r"materialized: src=\S+ mat_s=(\d+(?:\.\d+)?)(?:\s|$)", ln)
            if m:
                return float(m.group(1))
    except Exception:                # noqa: BLE001 — 脏行只降级不炸
        return None
    return None


def _append_partial_feed_rows(source_name, store, feeds, errors, elapsed_s):
    """#916/#920 共用的逐家 partial 行组装(修批 P2-3 提纯:#916 成功
    路径与 #920 全挂路径的调用体逐字重复约 25 行,只有清单/尾摘映射/
    elapsed 三个输入不同)。每家一行 download_failed 事件(partial:
    true、feed=家名;尾摘脱敏截 200、空则 None;family/host/status/
    retries 为 null)。fail-soft 契约:import 与逐家组装都包 try,任何
    失败只 warning、不挡任务收尾。脱敏正则与 _download.redact_url_in_text
    (#922)原是同款字面各写一份,#927 S-1 合一:改调 redact_url_in_text,
    打码失败兜底(redact_url → urlsplit 对畸形 URL 抛 ValueError)在
    该函数内部整段抹 <url>,不再丢整段尾摘、保行(宁少算方向)。
    errors 复制一份在循环外(#920 旧写法逐家 dict() 复制,顺手提出
    循环)。
    """
    try:
        from .. import _rebuild_log
        from .._sources._download import redact_url_in_text
    except Exception as log_err:  # noqa: BLE001 — 契约同上
        logger.warning("rebuild-log import failed: %s", log_err)
        return
    errors = dict(errors or {})
    for feed in feeds or []:
        try:
            tail = redact_url_in_text(
                str(errors.get(feed) or ""))[:200]
        except Exception as tail_err:  # noqa: BLE001
            logger.warning(
                "rebuild-log tail redaction failed source=%s feed=%s: %s",
                source_name, feed, tail_err)
            tail = ""
        _rebuild_log.append_download_failed({
            "ts": time.time(),
            "source": source_name,
            "store": store,
            "family": None,
            "host": None,
            "status": None,
            "feed": feed,
            "partial": True,
            "error_tail": tail or None,
            "retries": None,
            "elapsed_s": elapsed_s,
        })


# rc≠0 车道尾摘里的异常行形态:行首是标识符/点号串(如
# requests.exceptions.ConnectionError),类名以这些后缀之一结尾,
# 后面可跟 `: 消息`(#1649)。
_EXC_LINE_RE = re.compile(
    r"^[A-Za-z_][\w.]*?"
    r"(?:Error|Exception|Interrupt|Exit|StopIteration|Warning)"
    r"(?::.*)?$")


def _keep_exception_tail(redacted: str, max_chars: int = 200) -> str:
    """从脱敏后的 stderr 里保住最后一个异常行(及其后续行)再截
    #1649:窗口取末 max_chars 字时,异常行自身超长会把 `类名:` 前缀
    截掉(rc≠0 车道 status=null,类名只活在 error_tail 里;facts-1649
    复现读数:257 字 ValueError 行改前 ValueError_kept=False)。保留块
    = 从最后一个异常行到末尾的整段(多行异常消息、末行类名不在后缀
    表里的行如 RebuildAborted / DownloadTruncated / RetentionBusy、
    解释器收尾行一并保住——只留一行会比改前少证据,评审回修 P1-2,
    2026-12-20):块 ≤ 上限时剩余额度用它前面的尾部回填(回填可能把
    前一行切成半截,可接受——证据完整性优先于行边界),总长仍
    max_chars 且与改前末 max_chars 字节一致;块超上限取块首 max_chars
    (类名 + 消息开头保得住);找不到异常行(非 Python 子进程 /
    OOM kill / 无 traceback):回落取末 max_chars。
    """
    lines = redacted.split("\n")
    start = 0
    exc_start = None
    for ln in lines:
        if _EXC_LINE_RE.match(ln):
            exc_start = start
        start += len(ln) + 1
    if exc_start is None:
        return redacted[-max_chars:]
    block = redacted[exc_start:]
    if len(block) <= max_chars:
        budget = max_chars - len(block)
        return redacted[max(0, exc_start - budget):exc_start] + block
    return block[:max_chars]


def _release_stale_key_envs_after_task(source) -> None:
    """#2116:一轮任务收尾时放掉该源非现役纪元的键库句柄。只对声明了
    键库的源做(has_keys 缺省 False 不摸表);release_stale_key_envs
    本身只 pop 不 close、不抛业务异常,这里再兜一层:收尾路径不许因
    它抛(轮内后续源还要跑)。"""
    if not getattr(source, "has_keys", False):
        return
    try:
        from .. import _strkeys
        _strkeys.release_stale_key_envs(_strkeys.keys_base(source))
    except Exception:
        logger.warning("release stale key envs failed for %s: %s",
                       getattr(source, "name", "?"), sys.exc_info()[1])


def _append_rebuild_failed_row(source_name, store, *, status, exit_code,
                               error_tail, elapsed_s,
                               phase: "str | None" = None):
    """#1628:建库/解析终态失败落卷 rebuild_failed 事件(挂点 =
    _run_task 进程内车道 except 与 _rebuild_via_subprocess 各失败终态;
    cancelled 不落行——用户动作,同下载车道口径)。字段同
    download_failed 族:status=异常类名(子进程 rc!=0 路径为 null)、
    exit_code=子进程退出码(进程内为 null)、error_tail=异常文本/
    stderr 全文(过 redact_url_in_text 先脱敏,保住最后一个异常行及
    其后续行再截 200——评审回修 P1-2,2026-12-20:traceback 根因行在
    末尾,取头 200 只留调用栈头;
    先脱敏后截,截口不会落在打码前的 URL 上漏 token;与
    _append_partial_feed_rows 的「取头 200」口径不同,download_failed
    尾摘短、无此问题,且旧行字节不变契约钉死取头);family/host/
    retries 恒 null(建库相位无单族/单家语义)。节流键含 event 位与
    exit_code 位(见 _append_throttled_event)——rc!=0 行 status=null,
    不同退出码各自成键,同源 10 分钟一轮各只落一行。fail-soft 契约
    同 _append_partial_feed_rows:import 与组装都包 try,任何失败只
    warning、不挡任务收尾。"""
    try:
        from .. import _rebuild_log
        from .._sources._download import redact_url_in_text
    except Exception as log_err:  # noqa: BLE001 — 契约同上
        logger.warning("rebuild-log import failed: %s", log_err)
        return
    try:
        tail = _keep_exception_tail(
            redact_url_in_text(str(error_tail or "")))
    except Exception as tail_err:  # noqa: BLE001
        logger.warning("rebuild-log tail redaction failed source=%s: %s",
                       source_name, tail_err)
        tail = ""
    try:
        row = {
            "ts": time.time(),
            "source": source_name,
            "store": store,
            "family": None,
            "host": None,
            "status": status,
            "exit_code": exit_code,
            "error_tail": tail or None,
            "retries": None,
            "elapsed_s": elapsed_s,
        }
        if phase is not None:
            # #2116:「子进程已提交、父进程加载失败」的行带阶段标记;
            # 不带 phase 的调用行字节不变(键不出现,不是 null)。
            row["phase"] = phase
        _rebuild_log.append_rebuild_failed(row)
    except Exception as append_err:  # noqa: BLE001 — 契约同上(append
        # 本身炸也不穿出任务收尾,#910 挂点同款;worker 线程不许带异常死)
        logger.warning("rebuild-log append failed: %s", append_err)


class UpdateManager:
    def __init__(self, resolve_source: Callable, lock_for: Callable,
                 concurrency: int = 3,
                 queue_cap: int = 256, valve=None,
                 clock: Optional[Callable[[], float]] = None,
                 cost_path: Optional[Path] = None):
        self._resolve = resolve_source
        self._lock_for = lock_for
        self._concurrency = concurrency
        self._queue_cap = queue_cap
        self._valve = valve
        # #901 耗时账取时钟口(缺省 time.monotonic):只服务 done 汇总行
        # 的分段/elapsed 计时(入队时刻 + download/prep/build 三处边界),
        # 不供其他用途 —— wait_for_state/停顿线等超时仍走 time.monotonic,
        # 测试注入假时钟(每次读固定步进)才不会乱掉等待逻辑。
        self._clock = clock if clock is not None else time.monotonic

        self._tasks: dict[str, Task] = {}
        self._by_source: dict[str, str] = {}      # source_name -> active task_id
        self._batches: dict[str, Batch] = {}
        self._active_batch: Optional[str] = None
        # Set while enqueue_batch is still populating the queue. Blocks
        # _maybe_finish_batch from nulling _active_batch mid-enqueue: without
        # it, a fast-first source can finish (via _settle) before the rest are
        # enqueued, orphaning later tasks (batch_id=None) and leaving the batch
        # done with done < total (#2 enqueue_batch early-done race).
        self._populating_batch: bool = False
        # Per-task download-progress throttle state: task_id -> (last_ts, last_pct).
        # Reset whenever a task (re-)enters the downloading phase.
        self._prog: dict[str, tuple[float, int]] = {}
        # PROG 落日志节流(#658 F3):task_id -> last info 时间戳。PROG
        # 原先只进任务字段 + SSE,速率曲线事后无日志可回放(2026-11-29
        # 事故复盘即缺此数据)。
        self._prog_info_log: dict[str, float] = {}

        self._host_locks: dict[str, threading.Lock] = {}
        self._host_guard = threading.Lock()

        # 终态/批完成钩子注册表(#2014,取代旧单槽回调属性):消费方经
        # register_terminal_hook / register_batch_done_hook 注册,按注册顺序依次调用(main.lifespan 先探测器 #154 后保温 #620,
        # 顺序 = 生产行为顺序)。入参 = to_dict() 只读快照;无注册 = 无消费
        # (位等价:既有测试/未装配路径零行为变化)。每条钩子异常各自隔离
        # (全吞 + 警告日志)——单个钩子故障不得反噬任务状态机/串行车道/
        # 查询门,也不得拖累后续钩子。幂等 = 同一函数对象重复注册不叠加。
        self._terminal_hooks: list[Callable[[dict], None]] = []
        self._batch_hooks: list[Callable[[dict], None]] = []
        self._hook_lock = threading.Lock()

        # ops 轮串行车道(P2 票 #134,裁①闸二):在飞 ops 轮 task_id;非 None
        # 时 worker 全局停摆(轮次与源更新互斥,964MB 小机 OOM 前科),
        # finish_ops_round 的 notify_all 放行。
        self._ops_active: Optional[str] = None

        # ops 轮 stderr 日志尾(2026-10-26 修,驾驶舱「展开全量日志」中途
        # 开页只见订阅后行的根因):task_log 即时流之外的有界留存,快照面
        # 携带(snapshot() "logs" 键,键=task_id)——中途开页/SSE 重连可
        # 播种订阅前已发行。窗=前端 TaskProvider LOG_KEEP_LINES 同值(200);
        # 证据本体在包/台账,这里只是即时进度面(哲学 1)。生命周期同
        # _tasks 的 ops 面:start 建、下一轮 start 清扫(终态后仍随快照出,
        # 供轮后开页播「上一轮」尾行)。
        self._ops_logs: dict[str, deque[str]] = {}

        self._queue: deque[str] = deque()
        self._queue_cv = threading.Condition()

        # 已派发集合(#1049 D3a):已被 worker 从 _queue 弹出、正在 _run_task
        # 里但还没翻出 queued 的源任务 id。老占道判定只看任务 state,而
        # 「刚弹出、还没翻成 downloading」这个窗口里 state 仍是 queued,
        # 既不在队列里也不在 RUNNING_SOURCE 里——start_ops_round 会在
        # 这个窗里误放行解析轮,源任务随后起跑就撞上轮占道。由
        # _queue_cv 保护(worker 弹出与登记同一临界区,占道判定外层先拿
        # _queue_cv),等待两态之外多一道与队列无关的占道证据。
        self._dispatched: set[str] = set()

        # #942 重建代价账本:源名 -> {"cost_s": 上次重建代价, "ts": 墙钟}。
        # 代价 = done 行四段之和(prep+mat+build+commit;download 不计——
        # 选队要的是重建体量代理,网络快慢不该改排队序),_run_task 的 done
        # 行同点更新;持久化 <data_dir>/rebuild_cost.json(原子写,fail-soft),
        # 启动读一次(缺文件 = 空表首启常态;坏文件 = warning + 空表,不挡
        # 启动)。消费面只在 _worker 选队:无记录源取账本中位数,账本空 =
        # inf(全 FIFO)。测试注入 cost_path 免碰真数据目录。
        self._cost_path = Path(cost_path) if cost_path is not None \
            else data_dir() / "rebuild_cost.json"
        self._rebuild_costs: dict[str, dict] = {}
        self._cost_lock = threading.Lock()
        self._load_rebuild_costs()

        self._go = threading.Event(); self._go.set()  # cleared => paused
        self._lock = threading.RLock()

        # event bus
        self._subs: set = set()
        self._subs_lock = threading.Lock()
        self._loop: Optional[asyncio.AbstractEventLoop] = None

        # #411 转移事件面:生命周期等待 cv(wait_for_state/wait_snapshot 的
        # 唤醒源)。锁序约束(终审 P1 补全):全局单向 _queue_cv → 
        # _lifecycle_cv → self._lock,禁反向嵌套——①notify 一律在 self._lock
        # 外取本 cv(等待面会 cv→self._lock 短临界区读态;反序 self._lock→cv
        # = 死锁对);②worker 的转移打戳在 _queue_cv 内、其 _notify_lifecycle
        # 随 _set_state 同点触发 = _queue_cv→cv 嵌套边(合法向);③旧
        # self._lock→_queue_cv 嵌套(_enqueue_one 持锁入队)已拆(见 
        # _enqueue_one 内注释),否则①②③闭成三锁死锁环。唤醒点 = 相位写点
        # _set_state(= 写入口 _write_state + 唤醒,#484)、终态记账 _settle、
        # ops 轮占道/收口与 cancel 的排队中分支(这两处只经写入口写字段、
        # 不唤醒:前者各自在锁段外通知,后者由紧随的 _settle 尾部通知)。
        self._lifecycle_cv = threading.Condition()

        # worker 只在本 __init__ 起(仓内唯一创建点;停后的重启也只在新
        # _restart_if_stopped 里重建,#2287):留住线程对象,#2287 关停时
        # 可确定性 join 到「全部退出」。
        self._concurrency = concurrency
        self._workers = [threading.Thread(target=self._worker, daemon=True)
                         for _ in range(concurrency)]
        # #2287:置位 = 关停信号。只在登记的停止动作里置一次,调度面
        # (pause/resume/_go)永不碰它;join 期间没有重新拉起路径——
        # 重启只由公有 enqueue 入口的 _restart_if_stopped 触发(登记处
        # 先全量 stop 再 join,两段间无用户代码入队)。
        self._stop_event = threading.Event()
        # 关停轮在飞旗(#2287 修复轮 OCR-2294-1):_shutdown 置、_join 收口
        # 清;置/清/查都在 _queue_cv 内,与重启的重查同一把锁,无
        # check-then-act 窗。初值 False,在两个 worker 线程可见之前先建。
        self._stopping = False
        for t in self._workers:
            t.start()
        # 卡 4 / ADR 0032:自登记进后台登记处(worker 起之后)。名字带序号
        # (unique_name):测试里自建的 manager 很多,同名会互相顶掉。
        # 不注销自己——worker 线程对象留着,#2287 关停时可确定性 join。
        # 登记的停止动作 = _shutdown(先 cancel_all 停调度源,再置 _stop_event
        # 让 worker 退出);等待动作 = _join(等线程真退出)。旧口径「登记处
        # 等的是任务闲下来,不是线程退出」(所有者 2026-12-26 Q16)被本票
        # 取代:CI 2 核高载下 wait_idle 返回后线程仍未停,conftest 10 秒
        # 判定红(#2287)。合入前关停路径不取消本 manager 手上的活,worker
        # 在写盘途中被硬杀;现在由 lifespan 经登记处在关停时走
        # _shutdown → _join(先后顺序见 _background.stop_all_and_wait)。
        _background.register(_background.unique_name("update-manager"),
                             self._shutdown, self._join)

    # --- public ---
    def enqueue_one(self, name: str) -> Task:
        # _active_batch 必须在锁内读:锁外求值拿到 stale batch_id 会把任务
        # 挂上已完成 batch,后续 _settle 把 done 推过 total(3/2 · 150%)。
        # 读点在 _enqueue_one 自己的锁段内(attach_active_batch 参数,
        # #1049 D3a 修批 P0-1):本方法不得持 self._lock 再走 _enqueue——
        # _enqueue 拿 _queue_cv,而 start/finish_ops_round 是 _queue_cv →
        # self._lock;外层 RLock 在 _enqueue 返回前不真正释放 =
        # _lock → _queue_cv 与之闭成双锁死锁环(评审探针 100% 复现)。
        # #2287:入队前先重启被上次关停打散的 worker(OCR-2294-1:模块单例
        # manager 被 conftest 每测 stop 后,下个用例的入队必须有活 worker)。
        self._restart_if_stopped()
        return self._enqueue_one(name, None, attach_active_batch=True)

    def enqueue_one_detached(self, name: str, rebuild_only: bool = False) -> Task:
        """Enqueue a task with batch_id=None, so scheduler-triggered refreshes
        are never absorbed into an in-flight manual batch (which would corrupt
        that batch's done/total via _settle). Shares dedup with enqueue_one:
        if the source already has an in-flight task, that task is returned
        unchanged — no new task, no new pollution.

        rebuild_only=True:needs_rebuild 车道专用(raw 已最新)——_run_task
        跳过 download 直进 loading;raw 缺失时 _run_task 自动回退全量。

        入队前先重启被上次关停打散的 worker(#2287,同 enqueue_one)。"""
        self._restart_if_stopped()
        return self._enqueue_one(name, None, rebuild_only=rebuild_only)

    def _enqueue_one(self, name: str, batch_id: Optional[str],
                     rebuild_only: bool = False,
                     attach_active_batch: bool = False) -> Task:
        source = self._resolve(name)
        if source is None:
            raise ValueError(f"unknown source: {name}")
        with self._lock:
            if attach_active_batch:
                batch_id = self._active_batch
            existing = self._by_source.get(name)
            if existing and self._tasks[existing].state in TASK_STATES_IN_FLIGHT:
                return self._tasks[existing]
            # Evict the source's prior TERMINAL tasks (and their progress state)
            # before installing the new one, so _tasks/_prog stay O(sources)
            # instead of growing one entry per run forever (#5). _settle clears
            # _by_source on termination, so terminal tasks linger in _tasks with
            # no back-reference — sweep by source_name. A terminal task was
            # retained until now so snapshot()/task_state() could report the last
            # phase; once the source moves on it's stale.
            stale = [tid for tid, t in self._tasks.items()
                     if t.source_name == name and t.state in TASK_STATES_TERMINAL]
            for tid in stale:
                self._tasks.pop(tid, None)
                self._prog.pop(tid, None)
                self._prog_info_log.pop(tid, None)  # F3 节流表同清(#658 返工建议 4)
            task = Task(id=uuid.uuid4().hex[:12], source_name=name,
                        host=getattr(source, "download_host", None),
                        batch_id=batch_id, _rebuild_only=rebuild_only,
                        _t_enqueued=self._clock())
            self._tasks[task.id] = task
            self._by_source[name] = task.id
            # 挂上活跃批次就计数(#1106 修法 D,2026-12-13 所有者定):这是
            # total 唯一的加一入口,填充期(populating)也加——旧口径填充期跳
            # 过、靠循环末按 _tasks 重算兜底,清扫窗里会漏计;新口径入批/
            # 结算两头各加一,恒等式不依赖重算。去重命中返回既有任务的早退
            # (上方)不加:batchless 既有任务不入批结算,两头平衡。
            if batch_id is not None and batch_id == self._active_batch:
                self._batches[batch_id].total += 1
                # 批运行中途再挂单源时即时推 batch 事件(#1106 评审 P1,
                # 2026-12-14):否则事件流里的 total 停在建批时的值。填充期
                # (populating)不发——建批循环逐源各发一条会把 SSE 队列消息
                # 量翻倍,填充结束由 enqueue_batch 的 finally 统一补推一条
                # 带实际 total 的事件。
                if not self._populating_batch:
                    self._emit({"type": "batch",
                                "batch": self._batches[batch_id].to_dict()})
            self._emit({"type": "task", "task": task.to_dict()})
        # 入队出锁序段(#411 终审 P1):旧序在此持 self._lock 嵌套取 _queue_cv,
        # 与 worker 的 _queue_cv→_lifecycle_cv(转移通知)及等待者的
        # _lifecycle_cv→self._lock(谓词读态)闭成三锁死锁环;外移后全局锁序
        # 无环:_queue_cv → _lifecycle_cv → self._lock。注册先于入队,worker
        # 持同一 _queue_cv 弹出后查 _tasks 必见(happens-before 经 cv)。
        self._enqueue(task.id)
        return task

    def task_state(self, task_id: str) -> Optional[str]:
        """Lock-guarded lookup of a task's state. Returns None if task_id is
        unknown (evicted/garbage). The scheduler uses this during backoff
        reconciliation to distinguish terminal from non-terminal tasks."""
        with self._lock:
            task = self._tasks.get(task_id)
            return task.state if task is not None else None

    def task_rebuild_only(self, task_id: str) -> bool:
        """Whether the task runs the rebuild-only lane (skip download). The
        scheduler's reconcile uses this: done-but-mtime-unchanged is EXPECTED
        for this lane (no download ran), not the "unreachable" warning case."""
        with self._lock:
            task = self._tasks.get(task_id)
            return task._rebuild_only if task is not None else False

    def task_failure_kind(self, task_id: str) -> Optional[str]:
        """失败任务的 error_code(2026-10-17 用户裁定:源监控告警须说清
        挂的是哪一环——下载失败就报下载失败,构建失败就报构建失败)。
        task 存在且 state=="failed" → 其 error_code("download"/"rebuild"
        等分类码;source_not_found 非下载/构建失败原样透传);否则 None。
        循 task_state/task_rebuild_only 惯例:锁内查,供 scheduler
        reconcile 分类计梯。"""
        with self._lock:
            task = self._tasks.get(task_id)
            if task is not None and task.state == "failed":
                return task.error_code
            return None

    def task_error(self, task_id: str) -> Optional[str]:
        """失败任务的 error 文本(#371:源告警带失败原因)。task 存在且
        state=="failed" → 其 error(下载异常 str / 重建子进程 stderr 尾
        ~300 字,可含换行);否则 None(done/partial/cancelled 无失败
        文本)。循 task_failure_kind 惯例:锁内查,scheduler reconcile
        升退避时取当次失败原因。"""
        with self._lock:
            task = self._tasks.get(task_id)
            if task is not None and task.state == "failed":
                return task.error
            return None

    # --- #411 转移事件面:可等待的转移观察 ---
    def _notify_lifecycle(self) -> None:
        """唤醒生命周期等待者。锁序:调用点一律不持 self._lock(__init__
        _lifecycle_cv 注释);无等待者时本调用 ≈ 一次无争用锁 + 空唤
        醒(热路径预算:相位转移非查询车道,不碰每请求面)。"""
        with self._lifecycle_cv:
            self._lifecycle_cv.notify_all()

    def wait_for_state(self, task_id: str, states, timeout: float = 5.0) -> Optional[str]:
        """阻塞等 task_id 的相位进入 states;命中返回该相位,超时返回当下
        相位(供断言直读实际值,而非空泛超时错),task 未知/已被清扫返回 None。

        #411:替代 flake 家族的 bare time.sleep 等待——唤醒挂相位写点
        (_set_state + ops 轮占道/收口 + cancel 排队中分支随后的 _settle),
        真转移即时醒,门上下文调度延迟只吃 timeout 富余而非窗口上限。检查与
        wait 在 cv 内原子(写点先写态后通知,无丢唤醒)。"""
        states = set(states)
        deadline = time.monotonic() + timeout
        with self._lifecycle_cv:
            while True:
                with self._lock:
                    task = self._tasks.get(task_id)
                    state = None if task is None else task.state
                if state is None or state in states:
                    return state
                remaining = deadline - time.monotonic()
                if remaining <= 0:
                    return state
                self._lifecycle_cv.wait(remaining)

    def wait_snapshot(self, predicate, timeout: float = 5.0) -> dict:
        """阻塞等快照满足 predicate(事件驱动谓词等待);满足即返,超时返
        回当下快照(断言直读)。与 wait_for_state 同唤醒源:相位转移、
        终态记账(_settle 的批计数/清槽)、ops 车道占道/收口均唤醒复查。
        快照在 cv 内取:谓词判定与 wait 原子,无丢唤醒。唤醒面不含
        「任务出现」本身——新任务的首个相位转移会唤醒;暂停档纯排队
        的快照变化无等待者(现有等待面都等转移,不等出现)。"""
        deadline = time.monotonic() + timeout
        with self._lifecycle_cv:
            while True:
                snap = self.snapshot()
                if predicate(snap):
                    return snap
                remaining = deadline - time.monotonic()
                if remaining <= 0:
                    return snap
                self._lifecycle_cv.wait(remaining)

    def cancel_all(self) -> int:
        """关停用:把排队中和在飞的任务逐个交给公有 cancel(task_id)。

        合入前关停路径不取消本 manager 手上的活,worker 线程在进程退出时
        被硬杀,可能还在写原始文件、rebuild-log.ndjson 和 LMDB;现在由
        lifespan 经登记处在关停时调本方法(作 _shutdown 的调度源半边,
        __init__ 登记处注释指向这里)。排队中的会被出队并写成 cancelled;在飞的只拿取消信号,状态由
        _run_task 收口时写。每条各自 try/except 记日志,一条的钩子抛异常
        不挡后面的。回「调过且没抛异常」的条数。不开新锁、不碰 _queue_cv、
        不碰 _dispatched、不碰 worker(worker 的退出与 join 走
        _stop_event/_join,#2287;Q16 的 wait_idle 口径被 #2287 取代,
        本方法现在是登记停止动作 _shutdown 的调度源半边)。
        """
        ids = [t["id"] for t in self.snapshot()["tasks"]
               if t["state"] in TASK_STATES_IN_FLIGHT]
        done = 0
        for task_id in ids:
            try:
                self.cancel(task_id)
            except Exception:
                logger.exception("cancel_all: cancel(%s) failed", task_id)
            else:
                done += 1
        return done

    def wait_idle(self, timeout: float) -> bool:
        """关停用:等到没有排队中或在飞的任务;timeout=0 只看一眼。

        等的是任务,不是 worker 线程:线程对象留在那里,进程退出时被硬杀,
        那时它手上没有活。等的是任务终态;终态之后的 _settle 记账(失败
        账、钩子)不在等待范围内。只走公有 wait_snapshot,不抛异常。
        """

        def idle(snap: dict) -> bool:
            return all(t["state"] not in TASK_STATES_IN_FLIGHT
                       for t in snap["tasks"])

        deadline = time.monotonic() + timeout
        while True:
            remaining = deadline - time.monotonic()
            snap = self.wait_snapshot(idle, timeout=max(0.0, remaining))
            if idle(snap):
                return True
            if remaining <= 0:
                return False

    def _shutdown(self) -> None:
        """登记的停止动作(#2287):确定性收尾的前半段。

        顺序 = 先停调度源(cancel_all,在飞任务拿取消信号、排队中出队),
        再置 _stop_event 让全部 worker 从 _queue_cv 等待里退出;同时置
        _stopping 旗(与置位同在 _queue_cv 内,OCR-2294-1 的
        check-then-act 窗口就在这),关停轮收口(_join 成功)前拒绝重启
        ——调度器 scan 尾仍可能在本 stop 与 join 之间入队,那时入队只
        落队列、不拉线程。幂等:重复调用安全。本方法不 join——join 是
        登记的等待动作 _join。停后的 manager 不是永久失效(OCR-2294-1
        首轮:模块单例要跨 conftest 每测 teardown 活着):关停轮收口后,
        下一次公有 enqueue 经 _restart_if_stopped 重建 worker。
        """
        self.cancel_all()
        with self._queue_cv:
            self._stopping = True
            self._stop_event.set()
            self._queue_cv.notify_all()

    def _restart_if_stopped(self) -> None:
        """#2287 / OCR-2294-1:上次关停把 worker 全部 join 死后,下一次
        公有入队把线程池重建回 _concurrency(清 _stop_event + 补齐存活
        线程)。只拿 _queue_cv、不得在持 self._lock 时调(锁序见
        enqueue_one 注释);幂等(未停直接回);关停轮在飞(_stopping)
        时拒绝——join 收口前不允许重新拉起(修复轮 OCR-2294-1);通知
        唤醒新 worker 消化关停期间积压的排队任务。进程退出路径上 join
        完成后不再有人入队,不影响关停确定性。"""
        with self._queue_cv:
            if not self._stop_event.is_set() or self._stopping:
                return
            self._stop_event.clear()
            self._workers = [t for t in self._workers if t.is_alive()]
            while len(self._workers) < self._concurrency:
                t = threading.Thread(target=self._worker, daemon=True)
                self._workers.append(t)
                t.start()
            self._queue_cv.notify_all()

    def _join(self, timeout: float) -> bool:
        """登记的等待动作(#2287):等全部 worker 线程退出。

        与 Q16 旧口径(wait_idle 等任务闲下来)不同:这里等线程对象真
        消失,conftest 的「10 秒内停下」判定拿到的就是线程事实。超时未
        全退按登记处契约回 False(真停不下仍然要红,不放宽);逐线程
        均分预算用 _background.join_thread。worker 列表入口快照、收口在
        _queue_cv 内复查:重启中途发生(停位被清)就如实回 False,不给
        假成功(修复轮 OCR-2294-2);正常关停轮收口时清 _stopping 旗,
        超时未全退则旗保持置位(重启继续被拒),契约照旧回 False。
        """
        deadline = time.monotonic() + timeout
        with self._queue_cv:
            workers = list(self._workers)
        for t in workers:
            if not _background.join_thread(t, max(0.0, deadline - time.monotonic())):
                return False
        with self._queue_cv:
            if not self._stop_event.is_set():
                return False
            self._stopping = False
        return True

    def snapshot(self) -> dict:
        with self._lock:
            # _tasks accumulates terminal tasks across batches; iteration order
            # is insertion (oldest→newest), so the last task seen per source is
            # the current one. Collapse to one-per-source so a stale terminal
            # task can't mask a re-enqueued source's live phase.
            by_source: dict[str, "Task"] = {}
            for t in self._tasks.values():
                by_source[t.source_name] = t
            tasks = [t.to_dict() for t in by_source.values()]
            batch = self._batches[self._active_batch].to_dict() if self._active_batch else None
            # ops 日志尾随快照出(键=task_id;源任务无此面)——中途开页/
            # SSE 重连播种订阅前已发行(__init__ _ops_logs 注释)。
            logs = {tid: list(lines) for tid, lines in self._ops_logs.items()}
            return {"tasks": tasks, "batch": batch, "logs": logs}

    # --- batch control (Task 4) / pause / cancel / bus: added in later tasks ---
    def enqueue_batch(self, source_names: list[str]) -> str:
        # #2287:同 enqueue_one,入队前重启被上次关停打散的 worker。这里
        # 不能放进 _enqueue_one(本方法循环里持 _lock 调它,重启要拿
        # _queue_cv,_lock → _queue_cv 是死锁环,见 enqueue_one 注释)。
        self._restart_if_stopped()
        with self._lock:
            # Reject overlap: reuse the active batch if one is still running.
            if self._active_batch:
                return self._active_batch
            # Bounded retention: evict terminal batches beyond the 10 most recent.
            done = [bid for bid, b in self._batches.items() if b.state == "done"]
            for bid in done[:-10]:
                del self._batches[bid]
            batch = Batch(id=uuid.uuid4().hex[:12])
            self._batches[batch.id] = batch
            self._active_batch = batch.id
            names = [n for n in source_names
                     if self._resolve(n) is not None]
            # total 不再预填(#1106 修法 D,2026-12-13 所有者定):总数改为
            # 「入批加一、结算加一」——_enqueue_one 每挂一个新任务进本批就
            # total += 1,_settle 每收口一个挂批任务就 done += 1,两头的加一
            # 都在同一把 self._lock 内,恒等式不依赖事后重算。旧口径预填
            # len(names) + 循环末按 _tasks 残留重算,在填充期任务被同源再入队
            # 清扫(_enqueue_one 的 stale sweep)时会漏计,出现 done > total
            # 倒挂或提前结批(BatchAccountingSound)。事件流口径(#1106 评审
            # P1,2026-12-14 补):建批瞬间首条 batch 事件的 total 是 0,填充
            # 结束(enqueue_batch 的 finally)再推一条带实际 total 的 batch
            # 事件,批内中途新增单源也即时推 batch 事件(_enqueue_one,填充
            # 期除外)——订阅端不会停在 0/0;前端进度计算有 batch.total > 0
            # 守卫(frontend/src/tasks/progress.ts 的 batchProgress),不受影响。
            # Hold the populate guard across the enqueue loop so a fast-first
            # source finishing mid-loop cannot null _active_batch (via
            # _settle→_maybe_finish_batch) before later tasks are enqueued —
            # otherwise they'd read batch_id=None and orphan (#2).
            self._populating_batch = True
            self._emit({"type": "batch", "batch": batch.to_dict()})
        try:
            for n in names:
                try:
                    self.enqueue_one(n)
                except ValueError:
                    pass
        finally:
            # Always clear the guard — if it stayed True on an exception,
            # _maybe_finish_batch would early-return forever, stalling every
            # future batch as perpetually "running".
            with self._lock:
                self._populating_batch = False
                # 旧口径在这里按 _tasks 残留重算 total(2026-12-13 删,#1106
                # 修法 D):计数已改为 _enqueue_one 入批加一,重算在清扫窗
                # 里漏计反而造假账。
                # 填充结束补推真实总数(#1106 评审 P1,2026-12-14):首条
                # batch 事件 total=0,填充期逐源入队只涨内存计数不发事件,
                # 首个源结算前订阅端会停在 0/0——这里补一条带实际 total 的
                # 事件;批次已不在活跃槽(槽被后续批次复用)时不补,不给
                # 别的批次造幽灵事件。
                if (self._active_batch == batch.id
                        and self._batches[batch.id].total > 0):
                    self._emit({"type": "batch",
                                "batch": self._batches[batch.id].to_dict()})
        self._maybe_finish_batch()
        return batch.id

    def enqueue_stale(self, stale_names: list[str]) -> str | None:
        if not stale_names:
            return None
        return self.enqueue_batch(stale_names)

    def has_active_offline_tasks(self, source_filter=None) -> bool:
        """True while any offline-source task is queued/downloading/
        loading/throttled. The cold-start gate holds the integral window on
        this: a paused batch keeps its tasks in these states (so pausing
        holds the gate until the deadline releases it), and a rebuild
        batch's tasks re-arm the window for the whole rebuild.
        `source_filter(name)` further restricts which sources count — the
        gate passes a "source not yet loaded" filter so refresh of
        already-loaded sources never holds queries."""
        with self._lock:
            for t in self._tasks.values():
                if t.state in TASK_STATES_IN_FLIGHT:
                    src = self._resolve(t.source_name)
                    if src is not None \
                            and (source_filter is None or source_filter(t.source_name)):
                        return True
            return False

    def _maybe_finish_batch(self):
        # 批完成钩子快照(#620):锁外消费(与 _settle 的终态钩子同序——
        # 回调不持 self._lock,保温整读 25 s 级绝不占锁),锁内只取快照
        # 与钩子名单(#2014:注册制,按注册顺序依次调用,异常各自隔离)。
        done_snapshot = None
        batch_hooks: list = []
        finished = False
        with self._lock:
            if not self._active_batch:
                return
            # Don't finish while enqueue_batch is still populating — a fast-first
            # source can otherwise null _active_batch before later tasks land (#2).
            if self._populating_batch:
                return
            b = self._batches[self._active_batch]
            if b.state == "done":
                return
            # Counter-based completion, NOT a state scan: a task flips terminal
            # via _set_state at the end of _run_task, but its b.done increment
            # lands later in _settle — a state scan can see "all terminal" while
            # the last 1..N increments are still in flight and emit the terminal
            # done event with done < total (#6). b.done only moves under this
            # lock, so the check is atomic with the increments.
            if b.done < b.total:
                return
            self._write_batch_state(b, "done")
            self._emit({"type": "done", "batch": b.to_dict()})
            # Release the active slot so a terminal batch stops being
            # reported as active. Without this, _active_batch leaks and
            # later single-source updates (enqueue_one) silently attach to
            # the finished batch, accruing its done/total counter (e.g.
            # 3/2 · 150%) and showing stale batch context.
            self._active_batch = None
            # 批次收尾时重开派发闸(#1106 修法 C,2026-12-13 所有者定):暂停中
            # 的批次跑完也会走到这里(paused → done 是合法转移),不重开 _go
            # 的话 worker 永远睡在 _queue_cv.wait(),之后排队的单源更新永不
            # 派发且无 Resume 入口(NoWedgedWorkers)。与 pause 的 clear、
            # resume 的 set 同锁串行,保住不变式:_go 关 ⇔ 存在 paused 的
            # 活跃批次(提前返回的分支不碰 _go)。
            self._go.set()
            finished = True
            with self._hook_lock:
                batch_hooks = list(self._batch_hooks)
            if batch_hooks:
                done_snapshot = b.to_dict()
        if finished:
            # _go.set() 本身不唤醒 cv-wait 的 worker(Event 与条件变量无关),
            # 必须在锁外补一次 notify_all(#1106 修法 C;resume/finish_ops_round
            # 同款——持 _lock 取 _queue_cv 是已拆的坏边,#411)。
            with self._queue_cv:
                self._queue_cv.notify_all()
        if done_snapshot is not None:
            for hook in batch_hooks:
                try:
                    hook(done_snapshot)
                except Exception:
                    logger.warning("batch-done hook raised for batch %s",
                                   done_snapshot.get("id"), exc_info=True)

    def notify_valve_changed(self) -> None:
        """阀门状态或占用变化后唤醒源 worker 重新评估(2026-12-29 主会话批,
        第一轮评审 F6):段表建表等外部持槽方释放内存阀门槽后调用,让被压
        在 queued/throttled 的任务不必等下一次入队、批次收尾或 30 分钟扫描。
        拿 _queue_cv 后 notify_all,与 finish_ops_round 的锁外补 notify 同款
        (#411:不持 _lock 取 _queue_cv)。"""
        with self._queue_cv:
            self._queue_cv.notify_all()

    # --- pause / resume / cancel (Task 5) ---
    def pause(self):
        with self._lock:
            if not self._active_batch:
                # batchless(单源更新)时 no-op:清 _go 会永久卡死 worker
                # 队列且无 batch 事件可供前端渲染 Resume,只能重启恢复。
                return
            b = self._batches[self._active_batch]
            # 状态写与 _go.clear 都在锁内:只保状态写的话,_maybe_finish_batch
            # 可在锁释放后、clear 前置 done 并清 active —— 清完的 batch 无 Resume
            # 入口,_go 已清 = 同一个永久卡死窗口。
            self._write_batch_state(b, "paused")
            self._go.clear()

    def resume(self):
        with self._lock:
            if self._active_batch:
                b = self._batches[self._active_batch]
                if b.state == "paused":
                    self._write_batch_state(b, "running")
            # _go.set() 挪进 _lock(#1106 修法 C,2026-12-13 所有者定):与
            # pause() 的 clear 同锁串行,消除「resume 写完 running、放锁后
            # set 前插进一个 pause(批回 paused、_go 已清),陈旧的 set 再把
            # _go 打开」的窗口——不变式:_go 关 ⇔ 存在 paused 的活跃批次。
            # 无活跃批次时也置(既有行为:worker 选队用例手动 clear 后靠
            # resume() 公开恢复);pause() 对 batchless 是 no-op,不会造出
            # _go 关而无 paused 批次的状态。
            self._go.set()
        with self._queue_cv:
            self._queue_cv.notify_all()

    def cancel(self, task_id):
        # 判定整体进 _queue_cv(#1106 修法 A,2026-12-13 所有者定):与 worker
        # 的出队/已派发登记(_dispatched 同受本 cv 保护,_worker 出队段)互斥,
        # 消除「无锁读到 queued、任务其实已被领走」的判定窗。锁序不变:
        # _queue_cv → self._lock(_settle 在临界区外调,#411 合法向)。
        settle_task = None
        with self._queue_cv:
            task = self._tasks.get(task_id)
            if task is None:
                return
            if task_id in self._dispatched or task.state not in TASK_STATES_WAITING:
                # 已被工作线程领走(已派发集合)或在飞/终态/运营轮任务:状态
                # 只由工作线程写(#1106 第 1、4 项,2026-12-13 所有者定)。
                # 此前 cancel() 对无锁读到的 queued 代写 cancelled,而 worker
                # 可能已过起跑预检、马上翻相位——健康检查轮(start_ops_round)
                # 见任务「已终态」便与真跑着的源并行(SerialLaneExclusion),
                # 严格模式下 worker 的相位写还打出非法转移炸死线程。这里只设
                # 取消标记,不写状态、不结算;收口交给 _run_task 自己(起跑
                # 预检 / 下载与重建段的取消检查,写法见各检查点)。
                task.token.cancel()
                return
            # 排队中且未被领走:token 先于状态写(#484:外界看到 cancelled 时
            # 下载一定已被叫停)。不重写已 cancelled 的任务(重写 = cancelled
            # → cancelled,出边清空后属非法转移,还会重发终态事件)。队列
            # 清理与 _settle 照走,两者对终态任务幂等(_settled 旗标)。
            task.token.cancel()
            if task.state != "cancelled":
                self._write_state(task, "cancelled")
            self._queue = deque(t for t in self._queue if t != task_id)
            self._queue_cv.notify_all()
            settle_task = task
        # _settle 会跑终态钩子,必须在 _queue_cv 外调(#1106:
        # 持 cv 调它会卡死所有 worker;钉子
        # test_ops_round_not_blocked_by_terminal_task_settle_window 用的就是
        # 阻塞钩子)。#411:排队中分支落终态(_write_state 不唤醒)后的唤醒
        # 由 _settle 尾部通知承担(同线程同步到达,无丢唤醒窗口);此处不
        # 另发——避免任何 cancel 调用点未来被包进 self._lock 时引入
        # cv 反序嵌套。
        self._settle(settle_task)

    def cancel_batch(self, batch_id: str | None = None):
        with self._lock:
            if batch_id is None:
                if self._active_batch:
                    target = self._active_batch
                else:
                    # 无 active batch 的 abort:清所有在飞的 batchless 任务
                    # (单源更新路径 — 前端 Abort 对它们同样是真实按钮)。
                    ids = [tid for tid, t in self._tasks.items()
                           if t.batch_id is None and t.state in TASK_STATES_IN_FLIGHT]
                    target = None
            else:
                if batch_id not in self._batches:
                    return
                target = batch_id
            if target is not None:
                ids = [tid for tid, t in self._tasks.items()
                       if t.batch_id == target and t.state in TASK_STATES_IN_FLIGHT]
        for tid in ids:
            self.cancel(tid)

    # --- ops 轮串行车道(P2,票 #134;裁①闸二:轮次与源更新互斥)---
    def start_ops_round(self, round_type: str):
        """占串行车道并登记 ops 轮任务;返回 (Task, None) 或 (None, busy_reason)。

        busy_reason="sources" = 任一源任务真跑着(downloading/loading,#1049
        D3a 起)或已被 worker 出队尚未翻态(已派发集合 _dispatched);
        queued/throttled 排队中的不算占道——排队源任务给解析轮/运营轮
        让路,worker 的等待谓词照旧在 _ops_active 非空时停摆,排队任务
        不会被取走,车道释放后照常被取出。"round" = ops 轮在飞(一轮一
        车道)。占道成功即建 running 态任务并发 task 事件;ops 任务不入
        worker 队列/_by_source(驱动方是轮次线程,不走 _run_task/_settle)。
        清扫上一轮终态 ops 任务(镜像 _enqueue_one 的 stale 清扫,快照不
        随轮次累积)。

        锁序(#1049 D3a):外层 _queue_cv → 内层 _lock(全局锁序合法向)——
        _dispatched 与 _queue 同受 _queue_cv 保护,占道判定拿一份连贯
        快照,消除「worker 刚弹出、尚未翻成 downloading」的并发窗。
        """
        with self._queue_cv:
            with self._lock:
                if self._ops_active is not None:
                    return None, "round"
                # 已派发集合只拦未进终态的(P1-3 #1049 修批):任务落终态
                # 后要等 _settle、终态钩子、worker 的 finally
                # 跑完才 discard,这段调度延迟不再误挡轮次;任务对象缺失
                # (已清扫)时按占道保守处理。刚出队未翻态(queued)与
                # _run_task 意外异常尚未落终态的任务照样被拦(T10a-④)。
                if any((t := self._tasks.get(tid)) is None
                       or t.state not in TASK_STATES_TERMINAL
                       for tid in self._dispatched):
                    return None, "sources"
                for t in self._tasks.values():
                    if t.state in TASK_STATES_RUNNING_SOURCE:
                        return None, "sources"
                # 以下清扫、建任务、写 _ops_active 与 _write_state 全在同一
                # _queue_cv → _lock 临界区内原子完成(P0-2 #1049 修批:
                # 曾缩进漏出锁外,并发 snapshot() 字典瘦身 RuntimeError、
                # cancel_batch(None) 误抓半成品 ops 任务)。
                stale = [tid for tid, t in self._tasks.items()
                         if t.source_name == OPS_ROUND_SOURCE
                         and t.state in TASK_STATES_TERMINAL]
                for tid in stale:
                    self._tasks.pop(tid, None)
                    self._prog.pop(tid, None)
                    self._prog_info_log.pop(tid, None)  # F3 节流表同清(#658 返工建议 4)
                    self._ops_logs.pop(tid, None)
                task = Task(id=uuid.uuid4().hex[:12], source_name=OPS_ROUND_SOURCE, host=None)
                self._tasks[task.id] = task
                self._ops_logs[task.id] = deque(maxlen=_OPS_LOG_KEEP)
                self._ops_active = task.id
                # #484:ops 任务出生即 running——以缺省 queued 构造,在同一锁段内经
                # 写入口进 running(转移表的出生边 queued → running);task 事件
                # 由写入口发。写入口不唤醒,唤醒照旧在锁段外(_notify_lifecycle)。
                self._write_state(task, "running")
                result = (task, None)
        self._notify_lifecycle()  # ops 轮相位不经 _set_state:占道写点自通知(#411)
        return result

    def finish_ops_round(self, task_id: str, state: TerminalTaskState,
                         error: Optional[str] = None,
                         error_code: Optional[str] = None) -> None:
        """ops 轮收口:终态落任务(emit)+ 释放车道(notify_all 放行源 worker)。

        锁序(#1049 D3a):外层 _queue_cv → 内层 _lock;唤醒在 _queue_cv 内
        (worker 的等待谓词与已派发登记同在这个 cv 上,一次唤醒放行);
        _notify_lifecycle 退完两把锁再调(锁序纪律:通知不持 self._lock)。
        """
        with self._queue_cv:
            with self._lock:
                task = self._tasks.get(task_id)
                if task is not None:
                    # #484:终态经写入口落(判转移 + 写字段 + 发 task 事件)。在
                    # self._lock 内调用:写入口自身不取锁、不唤醒,锁序不变。
                    self._write_state(task, state, error, error_code)
                if self._ops_active == task_id:
                    self._ops_active = None
            self._queue_cv.notify_all()
        self._notify_lifecycle()  # ops 轮收口写点(#411;同上不经 _set_state)

    def ops_lane_owner(self) -> Optional[str]:
        """当前占道的 ops 轮 task_id(None=车道空闲)。#411 结构性收口面:
        ops_lane_guard(_ops_rounds)退出时读它判定「轮体是否漏收口」;测试/
        观察面亦可直接看车道归属。锁内读(与 start/finish 同锁,无窗口)。"""
        with self._lock:
            return self._ops_active

    def ops_log(self, task_id: str, line: str) -> None:
        """轮次 stderr 进度行([turn]/[tool],spawn 契约面)→ 事件总线 → SSE;
        同步入有界日志尾(快照面,__init__ _ops_logs 注释)。未知 task_id
        (恢复轮替身等)只发事件不建尾——尾随 start_ops_round 生命周期。"""
        with self._lock:
            tail = self._ops_logs.get(task_id)
            if tail is not None:
                tail.append(line)
        self._emit({"type": "task_log", "task_id": task_id, "line": line})

    # --- internals ---
    def _host_lock(self, host):
        if host is None:
            return None
        with self._host_guard:
            if host not in self._host_locks:
                self._host_locks[host] = threading.Lock()
            return self._host_locks[host]

    def _enqueue(self, task_id):
        with self._queue_cv:
            self._queue.append(task_id)
            self._queue_cv.notify()

    # --- #942 重建代价账本 ---
    def _load_rebuild_costs(self) -> None:
        """启动读一次;缺文件 = 静默空表(首启常态),坏文件 = warning +
        空表(代价账本只是排队启发,证据文件损坏不该挡服务启动)。"""
        try:
            raw = json.loads(self._cost_path.read_text(encoding="utf-8"))
        except FileNotFoundError:
            return
        except Exception:
            logger.warning("rebuild cost ledger unreadable at %s; starting empty",
                           self._cost_path, exc_info=True)
            return
        if not isinstance(raw, dict):
            logger.warning("rebuild cost ledger at %s is not an object; "
                           "starting empty", self._cost_path)
            return
        costs: dict[str, dict] = {}
        for name, rec in raw.items():
            if (isinstance(rec, dict)
                    and isinstance(rec.get("cost_s"), (int, float))
                    and not isinstance(rec.get("cost_s"), bool)):
                costs[str(name)] = {"cost_s": float(rec["cost_s"]),
                                    "ts": rec.get("ts")}
        self._rebuild_costs = costs

    def _record_rebuild_cost(self, source_name: str, cost_s: float) -> None:
        """done 行同点更新:记下该源本次重建代价并持久化。写失败 fail-soft
        只 warning——内存里的账仍新,排队启发不因盘面故障降级。"""
        rec = {"cost_s": round(cost_s, 3), "ts": time.time()}
        with self._cost_lock:
            self._rebuild_costs[source_name] = rec
            payload = {k: dict(v) for k, v in self._rebuild_costs.items()}
        try:
            atomic_write_text(self._cost_path, json.dumps(
                payload, ensure_ascii=False, sort_keys=True))
        except Exception:
            logger.warning("rebuild cost ledger write failed at %s "
                           "(in-memory cost kept)", self._cost_path,
                           exc_info=True)

    def _pick_cost(self, source_name: str) -> float:
        """选队代价(#942):有记录取记录;无记录取账本中位数(票面裁定:
        没有历史的排中间,不排最前也不排最后);账本空 = inf(全 inf 时
        严格 min 退化为队头 = FIFO)。代价相同按入队先后(调方用
        (cost, 队内下标) 排序,deque 序即入队序)。"""
        with self._cost_lock:
            rec = self._rebuild_costs.get(source_name)
            if rec is not None:
                return rec["cost_s"]
            costs = [r["cost_s"] for r in self._rebuild_costs.values()]
        if not costs:
            return math.inf
        return statistics.median(costs)

    def _worker(self):
        # #2287:循环顶看 _stop_event;等待谓词里置位即返回。无 _stop_event
        # 时与旧 while True 行为一致——_stop_event 只在登记的停止动作
        # (_shutdown)里置,调度面(pause/resume/_go)永不碰它。
        while not self._stop_event.is_set():
            with self._queue_cv:
                # ops 轮在飞 = 全局停摆(P2 裁①闸二:轮次与源更新串行);车道
                # 释放(finish_ops_round)的 notify_all 在此唤醒。
                while (not self._go.is_set()) or (not self._queue) \
                        or (self._ops_active is not None):
                    if self._stop_event.is_set():
                        return
                    self._queue_cv.wait()
                # Scan the queue for ADMISSIBLE tasks instead of only peeking
                # queue[0]. A throttled (valve-blocked) task at the head must
                # not starve tasks queued behind it — pre-fix, workers peeked
                # queue[0], saw can_run=False, wait+cont without popping, so
                # queue[1..N] never reached any worker (#3 FIFO head-block).
                # #942:先按原规则筛可放行(状态在等待集 + 阀门放行;阀门
                # 与任务无关,can_run() 在扫描前判一次即可),再在可放行集合
                # 里选「上次重建代价」最小的(小源先跑);代价相同按入队
                # 先后(下标序)。阀门、throttled、取消、头部阻塞逻辑不动。
                admissible: list[int] = []
                skipped_admit = False
                valve_open = self._valve is None or self._valve.can_run()
                for i, tid in enumerate(self._queue):
                    task = self._tasks.get(tid)
                    if task is None or task.state not in TASK_STATES_WAITING:
                        continue
                    if not valve_open:
                        if task.state == "queued":
                            self._set_state(task, "throttled")
                        skipped_admit = True
                        continue
                    admissible.append(i)
                chosen_idx = None
                if admissible:
                    chosen_idx = min(
                        admissible,
                        key=lambda i: (self._pick_cost(
                            self._tasks[self._queue[i]].source_name), i))
                if chosen_idx is None:
                    # Either every runnable task is throttled, or the queue is
                    # all cancelled/garbage. Purge dead entries, then wait for a
                    # notify (valve target rising, a cancel, or a new enqueue).
                    if not skipped_admit:
                        self._queue = deque(
                            t for t in self._queue
                            if self._tasks.get(t) is not None
                            and self._tasks[t].state in TASK_STATES_WAITING)
                    self._queue_cv.wait()
                    continue
                task_id = self._queue[chosen_idx]
                task = self._tasks.get(task_id)
                # Re-check state under the cv RIGHT before popping: cancel() can
                # flip a queued task to 'cancelled' between the scan above and
                # here. Without this, a cancelled task runs and both cancel's
                # _settle and _run_task's _settle increment batch.done (#1).
                if task is None or task.state not in TASK_STATES_WAITING:
                    del self._queue[chosen_idx]
                    continue
                # 出队前防御复查(#1049 D3a 修批 P2-1 挪位):谓词醒来到真正
                # 出队之间理论上有 _ops_active 翻非空的可能(测试直接改
                # _ops_active 绕开锁时是真实窗口;原位紧贴等待谓词 = 走不到
                # 的死代码),真被轮占了就不出队、留在原队列里(排队源任务
                # 给轮让路的出队侧半边)。
                if self._ops_active is not None:
                    continue
                if self._valve is not None:
                    if task.state == "throttled":
                        self._set_state(task, "queued")
                    self._valve.on_start()
                del self._queue[chosen_idx]
                # 已派发登记(#1049 D3a):此刻起任务不在 _queue 里、state 仍
                # queued——start_ops_round 的占道判定经 _dispatched 仍能看见
                # 它(消除「刚弹出尚未翻态」的并发窗);仍在 _queue_cv 内,
                # 与占道判定互斥。discard 在下方 finally 同锁段执行。
                self._dispatched.add(task_id)
            try:
                self._run_task(task)
            finally:
                # 阀门计数先减、再清登记并唤醒(P2-2 #1049 修批:内层
                # try/finally 保证 on_finish 抛异常也一定清理;顺序不能反——
                # notify 必须在计数递减之后,否则醒来的 worker 看旧计数又
                # 睡回去)。
                try:
                    if self._valve is not None:
                        self._valve.on_finish()
                finally:
                    # 已派发出队(#1049 D3a):无论任务成败,出队即清,顺带唤醒
                    # (等这任务收口的占道判定/等待谓词同在这把 cv 上)。原来
                    # notify_all 只在有阀门时发;登记面不依赖阀门,一律执行。
                    with self._queue_cv:
                        self._dispatched.discard(task_id)
                        self._queue_cv.notify_all()

    def _write_state(self, task: Task, state: TaskState,
                     error: Optional[str] = None,
                     error_code: Optional[str] = None) -> None:
        """任务状态字段的唯一写入口(#484):判转移(含类别闸:运营轮任务只许
        running/终态,源任务不许 running)→ 写字段 → 发 task 事件。返回值无;
        守门返回 False(仅记录模式下从终态 done/failed/cancelled 出发的非法写入;
        #488 评审建议改 2 把 cancelled 并入)时不写字段
        不发事件——终态下游(_settle、终态钩子、调度器退避、告警)都按终态
        消费,覆盖会造出假 failed 告警;车道清理/唤醒等下游动作由调用点
        (finish_ops_round / cancel / _set_state)在本方法之后照走,任务线程
        不因这张表卡住。不取 self._lock(调用点自己决定持不持:cancel() 不持,
        ops 轮两处持),不唤醒(_set_state / 锁段外的 _notify_lifecycle /
        _settle 负责)。_tasks.py 里对 task.state 的直接赋值只许出现在这里
        (test_vocab_contract 的守卫用例盯着)。"""
        if not enforce_task_transition(task.id, task.source_name, task.state, state):
            return
        task.state = state
        task.error = error
        task.error_code = error_code
        self._emit({"type": "task", "task": task.to_dict()})

    def _write_batch_state(self, b: Batch, state: BatchState) -> None:
        """批次状态字段的唯一写入口(#484),同 _write_state:判转移 → 写 → 发
        batch 事件;记录模式下从终态 done 出发的非法写入拒写(表本来就没有
        done 出边,现行代码走不到)。三个调用点(pause / resume /
        _maybe_finish_batch)都持 self._lock。"""
        if not enforce_batch_transition(b.id, b.state, state):
            return
        b.state = state
        self._emit({"type": "batch", "batch": b.to_dict()})

    def _set_state(self, task: Task, state: TaskState, error: Optional[str] = None,
                   error_code: Optional[str] = None):
        """源任务的相位写点 = 写入口 + 唤醒。"""
        self._write_state(task, state, error, error_code)
        # #411 转移事件面:相位写后的唤醒(本方法是不持 self._lock 的写点;
        # notify 在 emit 后,等待者醒来读到的一定是已发事件的态)。
        self._notify_lifecycle()

    def _emit_progress(self, task: Task, received: int, total: int) -> None:
        """Throttled phase-progress event (downloading=bytes, loading=records).
        Emits at most every 0.15s or on a >=3 percentage-point change, plus the
        final 100% — so a large download yields a smooth bar without flooding
        SSE. 计数无条件落 Task(to_dict/快照读它),仅事件本身节流。"""
        task.received = received
        task.total = total
        now = time.time()
        # F3(#658):PROG 只进任务字段 + SSE 不落容器日志,事后无法回放
        # 速率曲线(2026-11-29 事故复盘即缺此数据)。每 60 秒至多一条 info:
        # 源名、received/total、当前阶段(若有)。
        if now - self._prog_info_log.get(task.id, 0.0) >= 60.0:
            self._prog_info_log[task.id] = now
            # 相位随行(#670):下载期的 `rebuild <源>: n/n` 曾被误读成
            # 重建已在跑(2026-11-29 读数「二之四」,据此错开过 #669)。
            # 带上任务相位(downloading/loading),数字与单位含义不变;
            # stage 后缀保留。无消费方解析此行(backend/ops/scripts
            # 全查过,#670 工作日志)。
            logger.info("rebuild %s: %d/%d (%s%s)", task.source_name,
                        received, total, task.state,
                        f", stage {task.stage}" if task.stage else "")
        pct = int(received * 100 / total) if total > 0 else 0
        last_ts, last_pct = self._prog.get(task.id, (0.0, -1))
        finished = total > 0 and received >= total
        if finished or (now - last_ts) >= 0.15 or abs(pct - last_pct) >= 3:
            self._prog[task.id] = (now, pct)
            self._emit({"type": "task_progress", "task_id": task.id,
                        "received": received, "total": total})

    def _drop_child_staging(self, source, task: Task) -> None:
        """子进程车道失败终态(取消/停顿/读事故/管道异常)的定点暂存清扫
        (#478 返工裁决,评审建议 6 延伸):子进程被结束会留下
        <base>.<epoch>.new.<pid> 暂存,原先要等下次成功重建后的 load()
        或重启才清 —— 停顿反复发生时每次换一个 pid,大源会把 40G 小机盘
        占满。只清暂存不动纪元(SourceBase.drop_staging →
        _lmdb.drop_staging);清不动不反噬任务状态,只 log。成功与子进程
        自己报错退出两条路不清:前者 load() 里的 cleanup_stale 顺路清,
        后者属「下次载入或重启时清」的既有口径(评审建议 6)。
        """
        drop = getattr(source, "drop_staging", None)
        if drop is None:
            return
        # D 兕底(#658):删之前把每个暂存目录的完整路径、大小、有无 .cmp
        # 目录、任务记录里最后一条 STAGE 落 warning——2026-11-29 事故「死在
        # 提交段哪一步」只能靠 .cmp 目录在不在反推;此日志让下一次事故
        # 直接有答案。best-effort:盘点失败不挡清扫本身。
        try:
            inv = []
            for attr in ("_lmdb_base", "_lmdb6_base"):
                b = getattr(source, attr, None)
                if b is None or not b.parent.exists():
                    continue
                for child in sorted(b.parent.glob(b.name + ".*")):
                    tail = child.name[len(b.name) + 1:]
                    parts = tail.split(".")
                    if not child.is_dir():
                        continue
                    if tail.endswith(".cmp"):
                        # .cmp 是 compact 产物目录,不是「死在提交段哪一步」
                        # 的证据本体(暂存目录在不在才算证据);不算大小、
                        # 不找兄弟(返工建议 10:无害但多余,#658 评审)
                        continue
                    if (parts[-1].isdigit() and len(parts) >= 2
                            and parts[-2] == "new"):
                        cmp_sib = Path(str(child) + ".cmp")
                        inv.append(f"{child} size={_dir_size_bytes(child)} "
                                   f"cmp={'yes' if cmp_sib.exists() else 'no'}")
            if inv or task.stage:
                logger.warning(
                    "rebuild %s: dropping staging dirs [%s]; last stage: %s",
                    task.source_name, "; ".join(inv), task.stage or "none")
        except Exception:
            logger.warning("staging inventory failed for %s",
                           task.source_name, exc_info=True)
        try:
            n = drop()
        except Exception:
            logger.warning("drop staging failed for %s",
                           task.source_name, exc_info=True)
            return
        if n:
            logger.info("dropped %d staging dir(s) for %s",
                        n, task.source_name)

    def _rebuild_via_subprocess(self, task: Task, source) -> bool:
        """loading 相位的子进程重建(IP_RADAR_REBUILD_SUBPROCESS=1 车道,
        2026-10 小机 RSS 棘轮根修)。

        子进程 `python -m ipdb._rebuild_child <name>`(stdout 行协议 PROG/OK,
        见该模块头);数据目录经继承的 IP_RADAR_DATA_DIR 解析,与父进程
        一致。rc==0 后父进程 source.load() 把 reader/count 重同步到子进程
        提交的新 epoch(子进程不回写父进程对象状态);load 抛 → failed。
        rc!=0 → failed(stderr 保留异常链末段入 error:尾部 2000 字与
        最后 40 行取先到者,#658 F2——原 300 字常只剩最后一行,调用栈
        帧丢失;2026-11-29 第一次事故根因因此不可考)。

        取消:主循环 get 至多等 1 秒(#478:stdout 挪进读线程 + 队列),
        取消标记在子进程安静时也每秒被看一次;命中即 terminate + 30 秒
        宽限 wait(不退再 kill)+ cancelled。取消不回滚(返工评审措辞
        修正):子进程车道里取消可以落在写库途中 —— 已换的 ptr 不动
        (父进程下次 load() 接上),没换的 ptr 仍指旧纪元、照常可查
        (grill Q8 2026-10-11 的「不回滚」不变量照旧,只是成因说准)。
        停顿超时(#478):「多久没读到子进程的任何一行输出」超过
        IP_RADAR_REBUILD_QUIET_MAX_MIN(分钟,缺省 60;0=关掉;负数/
        非数字/NaN 回退缺省并告警;两段合法静默期与 60 的理由见
        _REBUILD_QUIET_MAX_MIN_DEFAULT 注)判挂死:terminate → 30 秒
        不退 kill → failed,error_code 沿用 rebuild(2026-10-17 裁定
        车道全线构建码,「连续构建失败」告警接得上),错误说明带
        「重建停顿」。
        读事故(返工必须改 1):stdout 读线程里的任何异常经队列递回主
        循环,立刻按失败收口(异常文本进 error),不等停顿阈值 —— 否则
        这类事故最长等满阈值,且可能把 rc=0 的成功重建报成「重建停顿」
        (老主线程读版本则是当场 failed 带异常文本)。
        被杀不留半截:子进程提交是「先写 <base>.<epoch>.new.<pid> 暂存、
        最后换 ptr」(_lmdb.rebuild_lmdb 提交顺序不变量),ptr 仍指旧完整
        epoch,上一可用版本照常可查;取消/停顿/读事故/管道异常四个失败
        终态在确认子进程结束后顺手清暂存(_drop_child_staging →
        SourceBase.drop_staging → _lmdb.drop_staging,只清暂存不动
        纪元),成功与子进程自己报错退出两条路仍由 cleanup_stale 在下次
        成功重建后的 load() 或重启时清(原口径)。
        返回 True 仅当 rc==0 且 load() 成功 —— 取消/停顿/读事故/失败都
        在此内置终态并返回 False,由 _run_task 的 finally 走 _settle。Popen/管道
        层异常同样映射 failed:炸出 _run_task 会杀死 worker 线程,任务
        永久卡 loading、batch 永不完成。
        """
        stderr_buf: list[str] = []
        t_lane0 = time.monotonic()   # #1628:rebuild_failed 行 elapsed_s 起点

        def _forward_stderr(committed_only: bool) -> None:
            """子进程 stderr 缓冲 → 父 logger(容器日志面)。

            成功车道(committed_only=False)全量转发(载入期 infra 排除
            计数等人类可读行,issue #183;正常子进程 stderr 为空,零噪
            音)。三条失败车道(cancelled/reader_error/stalled,均在
            rc==0 收口前返回)只捞含 ` committed:` 的行(#670 返工,
            评审必须改 2):「v4 腿已提交、v6 腿被停顿线杀」正是 #658
            事故的形状,已提交腿的提交行不能跟着整段缓冲一起丢;其余
            行维持现状不扩面。转发时机都是子进程退出后,行出现时间 ≠
            行发生时间(#659 的 IO priority 行曾被误读)。"""
            for ln in stderr_buf:
                if not ln.strip():
                    continue
                if committed_only and " committed:" not in ln:
                    continue
                logger.info("rebuild child %s (forwarded at child "
                            "exit): %s",
                            task.source_name, ln.rstrip())

        task.stage = None          # 车道起点清上一轮阶段(#658;Task.stage 字段)
        try:
            proc = subprocess.Popen(
                [sys.executable, "-m", "ipdb._rebuild_child",
                 task.source_name],
                stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True,
                encoding="utf-8", errors="replace")
                # encoding/errors 对齐 _ops_rounds(返工必须改 1 顺手项):
                # traceback 带源名/URL 的非 UTF-8 字节不再炸解码;stdout
                # 与 stderr 同一 Popen,一并兜住。
        except Exception as e:
            logger.warning("rebuild subprocess spawn failed for %s: %s",
                           task.source_name, e)
            task.exc_type = type(e).__name__   # #1564:随行 failure_events
            # 子进程车道全线 rebuild 码:构建失败就报构建失败(2026-10-17
            # 用户裁定,失败分类告警)。
            self._set_state(task, "failed", str(e), error_code="rebuild")
            # #1628:spawn 失败也是建库终态失败,落卷留痕(容器日志 recreate
            # 即失;fail-soft,见 _append_rebuild_failed_row)。评审回修 P1-1
            # (2026-12-20):挂点原落在 return False 之后,是死代码——挪到
            # return 之前;monkeypatch Popen 抛错用例钉它(改前红)。
            _append_rebuild_failed_row(
                task.source_name,
                getattr(getattr(source, "_lmdb_base", None), "name", None),
                status=type(e).__name__, exit_code=None,
                error_tail=str(e),
                elapsed_s=round(time.monotonic() - t_lane0, 3))
            return False
        # stderr 独立 reader 线程:子进程把 64KB stderr 管道缓冲写满而父
        # 进程只逐行读 stdout 时,子进程阻塞在 stderr 写上,OK 永远到不了
        # —— 经典双管道死锁。

        def _drain_stderr():
            for ln in proc.stderr:
                stderr_buf.append(ln)

        stderr_reader = threading.Thread(target=_drain_stderr, daemon=True)
        stderr_reader.start()
        # stdout 同样挪进读线程 + 队列(#478):原实现主循环
        # `for line in proc.stdout` 阻塞在读上,取消只在每行末尾被看一次
        # —— 子进程安静时取消不可达、挂死无人管。改后主循环 get 至多等
        # _STDOUT_POLL_S 秒,静默期每秒看一次取消、核一次停顿线。
        stdout_q: queue.Queue = queue.Queue()

        def _drain_stdout():
            ended = False

            def _end(item) -> None:
                nonlocal ended
                if not ended:
                    ended = True
                    stdout_q.put(item)

            try:
                for ln in proc.stdout:
                    stdout_q.put(ln)
            except Exception as e:
                _end(e)         # 读事故随队列递回主循环:快速失败,不伪装停顿
            finally:
                _end(None)      # 结束信号必达(try/finally,返工必须改 1)

        stdout_reader = threading.Thread(target=_drain_stdout, daemon=True)
        stdout_reader.start()
        cancelled = False
        stalled = False
        reader_error: BaseException | None = None  # 读线程递回的异常(必须改 1)
        quiet_max_s = _rebuild_quiet_max_s()
        last_output = time.monotonic()      # 停顿线基线 = 车道起点
        last_output_line: str | None = None   # #1987:kill 留痕
        try:
            try:
                while True:
                    try:
                        line = stdout_q.get(timeout=_STDOUT_POLL_S)
                    except queue.Empty:
                        # 静默期:取消每秒至少可见(#478);停顿线 = 距
                        # 最近一行输出超过阈值即判挂死(两段合法静默期
                        # 可达数分钟以上,阈值不能定短,理由见缺省值注;
                        # None = 运维写 0,关掉检查)。
                        if task.token.is_cancelled():
                            cancelled = True
                            break
                        if (quiet_max_s is not None and
                                time.monotonic() - last_output >= quiet_max_s):
                            stalled = True
                            break
                        continue
                    if isinstance(line, BaseException):
                        # 读事故(必须改 1):读线程的异常随队列递回,当场
                        # 失败,不等停顿线,也不把 rc==0 的成功重建误报成
                        # 「重建停顿」。
                        reader_error = line
                        break
                    if line is None:
                        break               # stdout EOF:子进程退出中
                    last_output = time.monotonic()
                    last_output_line = line.rstrip()   # #1987:kill 留痕用
                    parts = line.split()
                    if len(parts) in (2, 3) and parts[0] == "STAGE":
                        # C(#658):提交段阶段心跳。停顿计时已被上方任意行
                        # 重置;这里把阶段名落任务记录 + 容器日志("死在
                        # sync 还是 compact"从事后反推变成当场可查)。#1987:
                        # 重建静默长段(keys-spill / keys-sort / rev-harvest
                        # / archive)的时间节流心跳也走同一形状,第三词是
                        # 累计行数(三词形状同样落阶段名;行数不进
                        # task.stage)。与 PROG(len 3 但首词不同)和
                        # OK(len 2 但首词不同)不冲突。
                        task.stage = parts[1]
                        logger.info("rebuild %s: stage %s",
                                    task.source_name, parts[1])
                    if len(parts) == 3 and parts[0] == "PROG":
                        try:
                            r, t = int(parts[1]), int(parts[2])
                        except ValueError:
                            pass
                        else:
                            self._emit_progress(task, r, t)
                    if task.token.is_cancelled():
                        cancelled = True
                        break
                failed_lane = cancelled or stalled or reader_error is not None
                if failed_lane:
                    proc.terminate()
                # wait 上限按路选(返工必须改 3):取消/停顿/读事故给
                # _TERM_GRACE_S 宽限(不退 kill)。正常 EOF 那条路:EOF 的
                # 时刻就是子进程退出、内核在退出路径里关 fd 的时刻,wait
                # 本应毫秒级返回;上限设成停顿线(None=不设上限)而不设
                # 30 秒硬帽,防极端慢的退出收尾把 rc==0 的重建错杀成
                # failed(主会话实测:读到结束只在子进程退出时发生,
                # print OK 之后并不关 stdout)。
                wait_cap = _TERM_GRACE_S if failed_lane else quiet_max_s
                try:
                    rc = proc.wait(timeout=wait_cap)
                except subprocess.TimeoutExpired:
                    # terminate 不退(拦截 SIGTERM/卡在不可中断态)→ kill
                    # 兜底:原实现 wait 无限等,挂死进程永久占住车道。
                    proc.kill()
                    rc = proc.wait()
            finally:
                # 收尾顺序(返工必须改 4):先兜底 terminate —— 进程若还
                # 活着,reader 线程就还卡在读上,先 join 会白等满超时;
                # 再 join 两个读线程(子进程已退出 ⇒ 两管道必至 EOF ⇒
                # 线程必退出),最后才关两根管道。
                if proc.returncode is None:     # 异常路径兜底:不留僵尸
                    proc.terminate()
                    proc.wait()
                stdout_reader.join(timeout=5)
                stderr_reader.join(timeout=5)
                proc.stdout.close()
                proc.stderr.close()
        except Exception as e:
            logger.warning("rebuild subprocess pipe failed for %s: %s",
                           task.source_name, e)
            task.exc_type = type(e).__name__   # #1564:随行 failure_events
            # 走到这已过 finally(子进程确认结束):按四个失败终态之一清暂存。
            # #1759(2026-12-22 裁定采 mB):证据先行(落账/转发),再清暂存,
            # 最后才写终态 —— 终态事件对外可见之前清扫已经跑过
            # (不变量 FailedVisibleWhileStaged,verify-update-manager 9/9;
            # 清扫自身失败只留 drop staging failed 日志,不挡终态)。
            _append_rebuild_failed_row(
                task.source_name,
                getattr(getattr(source, "_lmdb_base", None), "name", None),
                status=type(e).__name__, exit_code=None,
                error_tail=str(e),
                elapsed_s=round(time.monotonic() - t_lane0, 3))
            self._drop_child_staging(source, task)
            self._set_state(task, "failed", str(e), error_code="rebuild")
            return False
        if cancelled:
            # #488(2026-11-28):已 cancelled 不重写(取消写入与子进程车道收尾的窄窗口)。
            # #1759:清暂存放终态写之前(同 stall/读事故/管道异常三路的
            # mB 口径),cancelled 对外可见之前清扫已经跑过(清扫失败
            # 只留日志,不挡终态);取消可见时刻因此晚一个 rmtree。
            _forward_stderr(committed_only=True)   # #670:已提交腿的提交行
            self._drop_child_staging(source, task)
            if task.state != "cancelled":
                self._set_state(task, "cancelled")
            return False
        if reader_error is not None:
            # 读事故终态(必须改 1):异常文本进 error,快速失败。
            # #1564 评审 P2-5:手里有异常对象,exc_type 随行 failure_events
            # (同本函数其余异常路径口径;归类与复盘靠它)。
            task.exc_type = type(reader_error).__name__
            logger.warning("rebuild stdout reader crashed for %s: %s",
                           task.source_name, reader_error)
            # #1759:证据先行(落账+转发)→ 清暂存 → 终态写,见上方 mB 注。
            _append_rebuild_failed_row(
                task.source_name,
                getattr(getattr(source, "_lmdb_base", None), "name", None),
                status=type(reader_error).__name__, exit_code=None,
                error_tail=str(reader_error),
                elapsed_s=round(time.monotonic() - t_lane0, 3))
            _forward_stderr(committed_only=True)   # #670:已提交腿的提交行
            self._drop_child_staging(source, task)
            self._set_state(task, "failed", str(reader_error),
                            error_code="rebuild")
            return False
        if stalled:
            quiet = time.monotonic() - last_output
            error = (f"重建停顿:最后一条输出在 {quiet:.0f} 秒前"
                     if quiet < 60.0 else
                     f"重建停顿:最后一条输出在 {quiet / 60.0:.0f} 分钟前")
            logger.warning("rebuild subprocess stalled for %s: %s",
                           task.source_name, error)
            # #1987:kill 留痕一行(阶段 / 最后一条输出原文 / 静默秒数)
            # ——「死在哪一段」从事后 rebuild-log elapsed_s 反推变成当场
            # 可查;facts-1987 九次中止全部反推自账本三元组。
            logger.warning(
                "rebuild subprocess stalled for %s: stage=%s "
                "last_output=%r quiet=%.0fs",
                task.source_name, task.stage, last_output_line, quiet)
            # #1759:证据先行(落账+转发)→ 清暂存 → 终态写(mB):
            # 终态事件(_set_state 内 emit + 唤醒等待者)对外可见之前清扫
            # 已经跑过(清扫失败只留日志,不挡终态);原顺序(failed 先写、
            # rmtree 后跑)在满载下窗口被拉大,#1756 的 stall 测试红过。
            # 代价(2026-12-22 开发机实测:1GB 单文件 44ms、2 万小文件
            # 0.35s,LMDB 暂存形状典型 <0.1s;生产慢盘未实测):ops 轮最早
            # 启动、取消可见、has_active_offline_tasks(冷启门)各晚一个
            # rmtree。
            _append_rebuild_failed_row(
                task.source_name,
                getattr(getattr(source, "_lmdb_base", None), "name", None),
                status="stalled", exit_code=None, error_tail=error,
                elapsed_s=round(time.monotonic() - t_lane0, 3))
            _forward_stderr(committed_only=True)   # #670:已提交腿的提交行
            self._drop_child_staging(source, task)
            self._set_state(task, "failed", error, error_code="rebuild")
            return False
        if rc == 0:
            # 成功路径也留痕子进程 stderr 人类可读行(如载入期 infra 排除
            # 计数,issue #183):原先只在失败尾摘 300 字,成功即丢 ——
            # 排除日志在生产容器将不可见。正常子进程 stderr 为空,零噪音。
            _forward_stderr(committed_only=False)
            try:
                source.load()
            except Exception as e:
                logger.warning("post-subprocess load failed for %s: %s",
                               task.source_name, e)
                task.exc_type = type(e).__name__   # #1564:随行 failure_events
                self._set_state(task, "failed", str(e), error_code="rebuild")
                _append_rebuild_failed_row(
                    task.source_name,
                    getattr(getattr(source, "_lmdb_base", None), "name", None),
                    status=type(e).__name__, exit_code=None,
                    error_tail=str(e),
                    elapsed_s=round(time.monotonic() - t_lane0, 3),
                    phase="post_commit_load")   # #2116:子进程已提交(rc==0),
                    # 败在父进程加载;ptr 已推进,kind 仍是 rebuild,台账行
                    # 带阶段标记供运营分辨「提交失败」与「提交成功但没接上」。
                return False
            # #901:孩子在别的进程,父进程取不到腿耗时 —— 从已转发的
            # committed 行(#670)解析(口径与降级契约见纯函数
            # _parse_committed_timings,修批 P2-1/P2-2)。done 汇总行
            # (_run_task)从这里拿两段。
            parsed = _parse_committed_timings(stderr_buf)
            if parsed is not None:
                task._build_s, task._commit_s = parsed
            # #913:物化段从同一条 stderr 的 materialized 行解析;解析
            # 不到就没有(None),done 行不追加,不写 0 冒充。
            mat_s = _parse_materialized_timing(stderr_buf)
            if mat_s is not None:
                task._mat_s = mat_s
            return True
        # F2(#658):原截尾 [-300:] 只留最后一行——Python traceback 调用栈
        # 在前、异常在末尾,300 字常常只剩最后一行,2026-11-29 第一次事故
        # 的根因帧因此丢失。保留异常链最后几帧:尾部 2000 字与最后 40 行
        # 取先到者(哪个上限先触到用哪个,两者都不超时取更大面)。
        text = "".join(stderr_buf).strip()
        tail_40 = "\n".join(text.splitlines()[-40:])
        tail = tail_40 if len(tail_40) <= 2000 else text[-2000:]
        logger.warning("rebuild subprocess failed for %s: %s",
                       task.source_name, tail)
        self._set_state(task, "failed", tail or f"rc={rc}",
                        error_code="rebuild")
        # #1628:子进程非零退出 = 建库终态失败,落卷留痕(exit_code 在行、
        # stderr 尾摘做 error_tail;status=null——无异常类)。评审回修 P1-2
        # (2026-12-20):传全量 stderr(text)不传再截过的 tail——traceback
        # 根因行在末尾,tail(末 40 行/2000 字)仍可能被 helper 的 200 字窗
        # 截在调用栈中段;helper 侧「先脱敏,保住最后一个异常行(及
        # 其后续行)再截 200」。
        _append_rebuild_failed_row(
            task.source_name,
            getattr(getattr(source, "_lmdb_base", None), "name", None),
            status=None, exit_code=rc, error_tail=text,
            elapsed_s=round(time.monotonic() - t_lane0, 3))
        return False

    def _run_task(self, task: Task):
        # #901:后段还用 take_lane_timings / take_lane_mat_s(#913 修批
        # P1-1 起),函数体内任何位置再 import 会把整个名字当局部变量
        # → 提到函数开头一次(避免 UnboundLocalError)。
        from .._sources._lmdb import (take_lane_timings, take_lane_mat_s,
                                     set_rebuild_origin)
        from .. import _strkeys
        source = self._resolve(task.source_name)
        if source is None:
            # 防御分支,现行装配不可达(#488 评审记一笔 7,2026-11-28 查证;
            # #555 评审 S5 改口径):resolve_source 生产接线 =
            # _registry.find_source,它扫模块级 _sources 列表;生产装配不调
            # install_sources 等写入口,该列表 import 时构建一次、运行期
            # 不再变,而 _enqueue_one 入队时先 resolve 过(未知源当场
            # ValueError),队列里的任务到起跑之间注册表不会失去条目 →
            # 这里查不出 None。测试亦无路径(install_sources 换表在夹具
            # 装配期完成,用例中途不换;无用例打
            # source disappeared)。若未来接线改成运行期可变的源表,这里会先
            # 于锁后的取消检查(#488)执行:已 cancelled 的任务在此也只会被
            # 拒写(NO_WRITE_FROM 拒终态出发,#488 评审建议改 2),不会落假
            # failed;届时再评估要不要把取消检查上移。
            self._set_state(task, "failed", "source disappeared",
                            error_code="source_not_found"); self._settle(task); return
        host_lock = self._host_lock(task.host)
        src_lock = self._lock_for(task.source_name)
        if host_lock:
            host_lock.acquire()
        src_lock.acquire()
        try:
            # #488(2026-11-28,取消与起跑竞态的宽窗口根修):cancel() 写 cancelled 不持
            # self._lock(#411 锁序,该路径不碰条件变量),worker 卡在本方法
            # 开头的主机锁/源锁上(同主机前一个源整个下载完)时,任务可能已
            # 落 cancelled;起跑前查取消标记,已置位直接返回——不加锁、不碰
            # #411 锁序。#1106 修法 A 起 cancel() 对已派发任务只设标记不写
            # 状态(状态只由工作线程写),所以收口在这里自己补写 cancelled
            # (已终态不重写,写法与下方 CancelledError / 下载后 / 重建后
            # 检查同款);finally 收尾幂等:锁必释放,_settle 有 _settled
            # 旗标(#1);cancelled 的登记出边随之清空(_task_state.py)。
            if task.token.is_cancelled():
                if task.state != "cancelled":
                    self._set_state(task, "cancelled")
                return
            # #901 耗时账起点:四段(download/prep/build/commit)从这里
            # 起量。elapsed_s 另从入队时刻(task._t_enqueued)起算 —— 两点
            # 之差 = 排队(入队→起跑)与上方主机/源锁等待等未分段窗口,
            # 即 done 行里四段之和与 elapsed_s 的差值口径。
            t_run0 = self._clock()
            # rebuild-only 车道(2026-10-14 收敛批):needs_rebuild 触发的任务
            # raw 已最新,重抓是纯浪费 —— 跳过 download 直进 loading(状态机
            # 少一个相位,进度语义不变);raw 缺失回退正常全量,旗标不制造
            # 假失败(手动 enqueue/降级路径不受影响)。
            p = getattr(source, "_path", None)
            if not (task._rebuild_only and p is not None and Path(p).exists()):
                task.received = task.total = 0
                self._set_state(task, "downloading")
                self._prog[task.id] = (0.0, -1)
                task.token.on_progress = lambda r, t: self._emit_progress(task, r, t)
                # #920 修批 P2-1:本轮守卫基线——download 之前记下源的
                # 部分失败清单**对象身份**。13 家部分容忍源每轮
                # download 里都重新绑定清单(逐一核过,brief-review-920
                # P2-1),挂点读到的对象 ≠ 基线 = 本轮覆写;相同 =
                # download 在覆写前就抛(mkdir/旧文件读取等 OSError
                # 路径),读到的是上一轮残留 → 挂点零行,不拿旧账当
                # 本轮真因(回声不是印证)。
                _pf0 = getattr(source, "last_partial_failure", None)
                t_dl0 = self._clock()   # #901:download_s 首点;#910 download_failed 行 elapsed_s 同点起量
                try:
                    source.download(token=task.token)
                    t_dl1 = self._clock()   # #901:download_s 尾点
                except CancelledError:
                    # #488(2026-11-28):cancel() 窄窗口里可能已落过 cancelled(它读态到
                    # 写之间 worker 已翻 downloading),不重写终态(重发事件
                    # + 出边清空后属非法转移),收尾照走。
                    if task.state != "cancelled":
                        self._set_state(task, "cancelled")
                    return
                except Exception as e:
                    if task.token.is_cancelled():
                        # 取消优先(#1106 第 6 项,2026-12-13 所有者定):token 已设
                        # 的普通异常按 cancelled 收口,不落 failed、不进下载失败
                        # 账本(与子进程车道的取消收口同口径);为假才照旧写
                        # failed。已终态不重写(同下方各取消检查点)。日志带
                        # 异常类名(#1106 评审 P2):取消与真故障撞在同一瞬间
                        # 时,容器日志里查得到当时抛了什么。
                        logger.info("download aborted for %s: cancelled (suppressed %s)",
                                    task.source_name, type(e).__name__)
                        if task.state != "cancelled":
                            self._set_state(task, "cancelled")
                        return
                    # 静默失败清偿(2026-10 小机事故诊断痛点):失败必须留痕。
                    logger.warning("download failed for %s: %s",
                                   task.source_name, e)
                    task.exc_type = type(e).__name__   # #1564:随行 failure_events
                    # 失败分类(2026-10-17 用户裁定):下载相位异常记
                    # download——scheduler 按此分梯,告警渲染「下载连续失败」。
                    self._set_state(task, "failed", str(e),
                                    error_code="download")
                    # #910:下载任务级最终失败落卷 rebuild-log.ndjson
                    # (download_failed 事件)。口径(修批 P1-1 写实):
                    # 本票只落 download() 整体抛到任务面的最终失败——重试
                    # 在各源内部包装(_retry.with_retries / Source.download
                    # 循环)已耗尽,此处是任务面最终收敛点(所有下载路径
                    # 都经 source.download)。部分容忍源(13 家聚合源,
                    # 如 vps_geofeeds InterServer 403 那类单家 feed 失败)
                    # 的 download 正常返回、不经本挂点 → #916 起在下方
                    # download 成功返回后逐家落 partial: true 行;全挂
                    # 路径任务级只有本行(不重复;各家真因行 #920 起见
                    # 下方本 except 内的逐家段)。出处分开
                    # 写(修批 S-7):url 只记主机名是 redact_url 同款红线
                    # (2026-10-08 C 批,查询串 token 泄漏事故;完整 URL
                    # 可能带 token 查询串不落盘);#159 是另一件事(abuse.ch
                    # 路径段 Auth-Key,走 _mask_secret)。status =
                    # HTTPError.code(整数),其余记异常类名。retries 在源侧
                    # 各包装内部,任务面拿不到 → null(任务书口径:拿不到
                    # 记 null 并写明);family 在下载相位无单族语义(一次
                    # 下载服务双族)→ null。fail-soft 契约同提交行
                    # (#905 修批 P2-2):import 与组装也包进 try,任何失败
                    # 不挡任务收尾。
                    # #920 修批 S-1:_dl_s 提到任务级块之前取一次,任务
                    # 级行与单家行共用同值 —— 读端拿 elapsed_s 配对同
                    # 轮两类行是精确键(原单家行在任务级行 fsync 之后
                    # 取钟,只能近似配对)。
                    _dl_s = round(self._clock() - t_dl0, 3)
                    try:
                        from .. import _rebuild_log
                        _u = urlsplit(getattr(source, "url", "") or "")
                        _code = getattr(e, "code", None)
                        _rebuild_log.append_download_failed({
                            "ts": time.time(),
                            "source": task.source_name,
                            "store": getattr(
                                getattr(source, "_lmdb_base", None),
                                "name", None),   # 主库位名;底座恒设(修批
                                                 # S-2:SourceBase 构造即设,
                                                 # getattr 只防非底座假源)
                            "family": None,
                            "host": _u.hostname or None,
                            "status": _code if isinstance(_code, int)
                            else type(e).__name__,
                            "retries": None,
                            "elapsed_s": _dl_s,
                        })
                    except Exception as log_err:  # noqa: BLE001 — 契约同上
                        logger.warning("rebuild-log append failed: %s",
                                       log_err)
                    # #920:全挂 raise 的源若是部分容忍形态(聚合源容错
                    # 汇总异常,如一成几家全 403 后整源 raise),
                    # last_partial_failure 里也有本轮真因清单——任务级行
                    # 之后逐家落 partial: true 行(口径同 #916:以这个
                    # 列表为准;尾摘取 last_partial_errors,脱敏截 200、
                    # 无则 None;family/host/status/retries 为 null)。
                    # 任务级行照旧保留(任务面最终收敛点);两类行节流键
                    # 不同(任务级 = (source, host, status),单家 =
                    # (source, feed, None)),互不吞。同窗重试又全挂时单家
                    # 行按窗去重是既定行为(#916 同律)。失败路径不抄
                    # task.partial_failure(#880 注:失败/取消路径不抄),
                    # 故直接读源对象;「本轮」由 _pf0 身份守卫保证(上方
                    # P2-1:download 在覆写清单之前就抛的残留清单 → 零
                    # 行;echelon 的覆写也已上移到 raise 判空之前,#921
                    # 修批 P1-1)。逐家组装提纯进模块级
                    # _append_partial_feed_rows(#921 修批 P2-3,与 #916
                    # 成功路径共用一份;fail-soft 契约在 helper 内)。
                    _pf = getattr(source, "last_partial_failure", None)
                    if _pf is not None and _pf is not _pf0:
                        _append_partial_feed_rows(
                            task.source_name,
                            getattr(getattr(source, "_lmdb_base", None),
                                    "name", None),   # 主库位名(修批 S-2 同款)
                            _pf,
                            getattr(source, "last_partial_errors", None),
                            _dl_s)
                    return
                finally:
                    task.token.on_progress = None
                if task.token.is_cancelled():
                    # #488(2026-11-28):同上,已 cancelled 不重写(取消写入与下载收尾的
                    # 窄窗口)。
                    if task.state != "cancelled":
                        self._set_state(task, "cancelled")
                    return
                # #880:download 成功返回后的部分失败快照进任务面(见 Task.
                # partial_failure 注)。done 终态时探测器消费;失败路径不走到这
                # (全败 raise 在上方 except),cancelled 已在上方返回。
                pf = getattr(source, "last_partial_failure", None)
                task.partial_failure = list(pf) if pf else None
                task.partial_errors = dict(
                    getattr(source, "last_partial_errors", None) or {})
                # #916:部分容忍源单家下载失败逐行落卷(download_failed
                # 事件,partial: true)。只以 task.partial_failure(列表)
                # 为准决定落哪几行——列表为空/None 时零行(防源在 raise
                # 路径留下的旧值;全挂 raise 已走上方任务级行,不重复);
                # rebuild-only 车道跳过下载段、两字段保持缺省 → 也零行。
                # 脱敏(2026-10-08 C 批 redact_url 同红线):尾摘里出现
                # https?://\S+ 的一律过 _sources._download.redact_url——
                # 源码里 token 可能藏在任意参数,逐参数白名单不做;截
                # 200 字,空串 → None。partial_errors 只供尾摘(值 =
                # 源侧 error_tail(e),如 _sources 里各源的 error_tail);家名是短
                # 标签(文件名/家缩写,不含 URL)。store/elapsed_s 同上
                # 方任务级行口径;family/host/status 为 null(单家失败
                # 无单族语义,host 不适用,status 不代表整源)。逐家
                # 组装提纯进模块级 _append_partial_feed_rows(#921 修批
                # P2-3,与 #920 全挂路径共用一份;fail-soft 契约在
                # helper 内,既有钉 #918 修批用例自动覆盖 helper)。
                _append_partial_feed_rows(
                    task.source_name,
                    getattr(getattr(source, "_lmdb_base", None),
                            "name", None),   # 主库位名(修批 S-2 同款)
                    task.partial_failure or [],
                    task.partial_errors,
                    round(t_dl1 - t_dl0, 3))   # 同轮各行同值(评审 S-3)
                download_s = t_dl1 - t_dl0
            else:
                # rebuild-only 车道跳过下载段:download_s 记 0,prep 从账
                # 起点(t_run0)起算 —— 不留空段,四段之和口径不破。
                # download_s=0 是真实口径(没有下载相位),不是静默置零
                # (正常路径置 0 会被步进假时钟用例抓红,修批 S-5)。
                download_s = 0.0
                t_dl1 = t_run0
            task.received = task.total = 0
            self._set_state(task, "loading")
            self._prog[task.id] = (0.0, -1)
            # #901:prep/build 边界。prep_s 是任务面窗口(下载完成 →
            # rebuild 调用:相位切换、取消检查、部分失败抄写等),生产恒
            # 约 0 —— rebuild 内部的解压/解析任务面看不见,去哪取决于源
            # 形态:先物化后提交型(IpListSource/CsvSource/非流式
            # SourceBase)的解析在 _lmdb 入口之前,哪段都不进(自 #913
            # 起由 mat_s 单独量出,见 done 行注);只有流式源
            # (single_evidence、ipinfo_lite 生成器)的解析在提交机
            # build 窗口内、进 build_s(修批 P1-1 改实话,原注把
            # 「解析归 build 段」写满了)。#670 的 t_loading 从此由
            # t_build0 接任;elapsed_s 改从入队时刻起算(见 t_run0 注)。
            t_build0 = self._clock()
            prep_s = t_build0 - t_dl1
            take_lane_timings()   # #901:清本线程上一轮残腿,防跨轮串账
            # #913 修批 P1-1(#930 评审):清本线程上一轮残 mat 槽 ——
            # 进程内车道在 rebuild 返回后还有「取消即返回」路径不取槽,
            # 残值不清会被下一轮当本轮读数回声。
            take_lane_mat_s()
            if os.environ.get("IP_RADAR_REBUILD_SUBPROCESS") == "1":
                # 子进程车道(2026-10 小机 RSS 棘轮根修):rebuild 在一次性
                # 子进程执行,退出即归还堆高水位(动因见 _rebuild_child
                # 模块头)。默认关:不设开关时下方原路径逐位不动(位等价)。
                if not self._rebuild_via_subprocess(task, source):
                    return
            else:
                task.token.on_progress = lambda d, t: self._emit_progress(task, d, t)
                # #913 修批 P1-1(#930 评审):进程内车道(默认车道,
                # 随仓部署即它)也设物化起点 —— 必须用 time.monotonic(),
                # 与 _tap_materialized 同钟;不能用 self._clock()(可被
                # 注入假钟,混钟算出垃圾值)。子进程车道起点在孩子侧
                # (_rebuild_child)设,父进程不设。
                set_rebuild_origin(time.monotonic())
                try:
                    # 预检而非 try/except TypeError 回退:后者会吞 rebuild 内部
                    # 真实 TypeError 并重复执行整个重建。
                    # #981 B2 接线:有键库(has_keys)的源走 rebuild_with_keys
                    # (键库暂存 → IP 重建 → 二次签名核对 → 键库提交);
                    # 无键库源逐字等价 source.rebuild(...),行为与改前完全一样。
                    if "progress" in inspect.signature(source.rebuild).parameters:
                        _strkeys.rebuild_with_keys(source, progress=task.token.on_progress)
                    else:
                        _strkeys.rebuild_with_keys(source)
                except Exception as e:
                    if task.token.is_cancelled():
                        # 取消优先(#1106 第 6 项,2026-12-13 所有者定):同下载段,
                        # token 已设的重建异常按 cancelled 收口,不落 failed。
                        # 日志带异常类名(#1106 评审 P2),排查取消撞真故障。
                        logger.info(
                            "in-process rebuild aborted for %s: "
                            "cancelled (suppressed %s)",
                            task.source_name, type(e).__name__)
                        if task.state != "cancelled":
                            self._set_state(task, "cancelled")
                        return
                    # 静默失败清偿(2026-10 小机事故诊断痛点):失败必须留痕。
                    logger.warning("in-process rebuild failed for %s: %s",
                                   task.source_name, e)
                    task.exc_type = type(e).__name__   # #1564:随行 failure_events
                    # 失败分类(2026-10-17 用户裁定):构建相位异常记
                    # rebuild——告警渲染「构建连续失败」(子进程车道同码,
                    # 见 _rebuild_via_subprocess)。
                    self._set_state(task, "failed", str(e),
                                    error_code="rebuild")
                    # #1628:建库/解析终态失败落卷 rebuild_failed 事件
                    # (崩溃不再只活在容器日志;fail-soft,见 helper 注)。
                    _append_rebuild_failed_row(
                        task.source_name,
                        getattr(getattr(source, "_lmdb_base", None),
                                "name", None),
                        status=type(e).__name__, exit_code=None,
                        error_tail=str(e),
                        elapsed_s=round(self._clock() - t_build0, 3))
                    return
                finally:
                    task.token.on_progress = None
            # 与 download→loading 边界检查对称:loading 期间点的取消在
            # rebuild 返回后生效(按钮在 loading 态是启用的,无视会误导)。
            # 取消只影响记账:epoch 已安全换新(rebuild 返回即 ptr 已切换,
            # 数据不回滚;grill Q8 2026-10-11)。
            if task.token.is_cancelled():
                # #488(2026-11-28):已 cancelled 不重写(取消写入与重建收尾的窄窗口)。
                if task.state != "cancelled":
                    self._set_state(task, "cancelled")
                return
            # #670/#901:双腿都提交完成后的一行汇总(源名 + 两族键数 +
            # 耗时分账;键数读 owner._count/_count6,两条车道都在收尾重同步;
            # 测试假源没有这对槽 → "?")。成功重建此前在任务面没有任何
            # 收尾行,哪一刻建完只能拿 stage rename 的时间反推。
            # 耗时口径(#901;修批 P1-1 改实话):download_s/prep_s 任务面
            # 自量(t_run0/t_dl0/t_dl1/t_build0 同一个 _clock)。download_s
            # = download() 整段首尾差,不逐文件累计(聚合源各 feed 之间的
            # 退避与限速等待也在内;IpListSource.download 自身做解析校验,
            # 那段解析在 download_s 里);prep_s 是任务面窗口(下载完成 →
            # rebuild 调用),生产恒约 0。build_s/commit_s 与 committed
            # 行(#670)同源同值 —— 子进程车道从 stderr 行解析(孩子进程
            # 父取不到时钟,见 _parse_committed_timings),进程内车道经
            # take_lane_timings()(与 committed 行同一处时钟);build_s
            # 双腿量同一段交错窗口,取主腿(v4)值,不逐腿相加。mat_s
            # 两车道都有读数(#913 修批 P1-1:进程内分支也设起点):
            # 先物化后提交型(IpListSource/CsvSource/非流式 SourceBase)
            # 的解析在 _lmdb 提交机入口前,自 #913 起由 mat_s 单独量出
            # (rebuild() 调用点前 → 进提交机入口,修批 S-3 改实话,见
            # 下方 done 行注);只有流式源(single_evidence、ipinfo_lite
            # 生成器)的解析在提交机 build 窗口内进 build_s。都没有时
            # (假源/未走提交机的 rebuild)回退:build_s = 重建段全程
            # (含提交尾)、commit_s = 0、mat_s = None。四段之和 +
            # mat_s(#913)≈ elapsed_s(入队起算),差值 = 未分段窗口
            # (列全):排队、主机/源锁等待、提交后尾段
            # (cleanup_legacy_mmdb / on_commit / 旧纪元 prune),子进程
            # 车道另有子进程启动(解释器 + registry 导入 + 构源,#913
            # 修批 S-3 点名)与父进程 load() —— 非精确和。行尾
            # t_src=stderr|lane|fallback 标明 build/commit 两段的来源
            # (修批 S-1)。
            t_done = self._clock()
            lane_timings = take_lane_timings()
            lane_mat_s = take_lane_mat_s()   # #913:进程内车道物化段
            if task._build_s is not None:
                build_s = task._build_s
                commit_s = task._commit_s or 0.0
                t_src = "stderr"
                mat_s = task._mat_s
            elif lane_timings:
                # S-2:腿键是 (base.name, ip_version),名只作防串源诊断,
                # 消费按族键取 —— 同线程同源重建被源锁串行、prep 已清残
                # 腿,dict 只含本轮(假设注见 _lmdb._LANE_TIMINGS)。
                legs4 = [v for k, v in lane_timings.items() if k[1] == 4]
                legs6 = [v for k, v in lane_timings.items() if k[1] == 6]
                build_s = (legs4 if legs4 else legs6)[0][0]
                commit_s = sum(c for _, c in lane_timings.values())
                t_src = "lane"
                mat_s = lane_mat_s
                task._mat_s = lane_mat_s   # 修批 S-5(#930 评审):与 stderr 路径对称
            else:
                build_s, commit_s = t_done - t_build0, 0.0
                t_src = "fallback"
                mat_s = None   # 假源/未走提交机:无物化读数,不冒充 0
            # #913:mat_s 只在有读数时追加(解析不到不写 0 冒充),排在
            # prep_s 之后、build_s 之前(fact-pack §6 预期行)。分工:
            # prep_s 是任务面窗口(下载完成 → rebuild 调用),生产恒约 0;
            # 先物化后提交型源的解析时间(#908 评审 P1-1 实情:此前整个
            # 落在四段之外的差值里)现在由 mat_s 单独量出 —— rebuild()
            # 调用点前 → 进提交机入口(_lmdb 提交机入口打点;修批 S-3
            # 改实话,子进程启动那一段留在差值里)。对账式更新:
            # download_s + prep_s + mat_s + build_s + commit_s ≈
            # elapsed_s − 差值。修批 S-6(#930 评审):可选段预渲染,一条
            # 格式串一个调用点 —— 双格式串已经炸过一次 TypeError(#913
            # 实现坑 2:元组未 splat),不再留漂移面。
            mat_seg = f" mat_s={mat_s:.1f}" if mat_s is not None else ""
            logger.info(
                "rebuild %s: done: keys4=%s keys6=%s download_s=%.1f "
                "prep_s=%.1f%s build_s=%.1f commit_s=%.1f elapsed_s=%.1f "
                "t_src=%s",
                task.source_name, getattr(source, "_count", "?"),
                getattr(source, "_count6", "?"), download_s, prep_s,
                mat_seg, build_s, commit_s, t_done - task._t_enqueued, t_src)
            # #942:代价账本在 done 行同点更新。代价 = 有读数的段相加
            # (prep+mat+build+commit;download 不计);mat_s 无读数(None)
            # 不计,走到这里 prep/build/commit 恒有读数,无「全无读数」分支。
            self._record_rebuild_cost(
                task.source_name,
                prep_s + build_s + commit_s
                + (mat_s if mat_s is not None else 0.0))
            self._set_state(task, "done")
        finally:
            _release_stale_key_envs_after_task(source)   # #2116:先放旧键库句柄
            src_lock.release()
            if host_lock:
                host_lock.release()
            self._settle(task)

    def _settle(self, task: Task):
        """Bookkeeping after a task leaves the active set. Does NOT emit a
        terminal `task` event — every terminal path has already emitted via the
        write entry `_write_state` (`_set_state`, or `cancel()`'s queued
        branch), so emitting here would double-broadcast. Only the batch-progress
        event (done-counter increment) and `_maybe_finish_batch` are owned here.

        Idempotent: a terminal task can reach _settle twice when cancel()
        races dispatch (cancel's _settle + _run_task's finally _settle). The
        _settled flag ensures batch.done increments exactly once (#1)."""
        with self._lock:
            if task._settled:
                return
            terminal = task.state in TASK_STATES_TERMINAL
            if self._by_source.get(task.source_name) == task.id and terminal:
                del self._by_source[task.source_name]
            if task.batch_id and task.batch_id in self._batches and terminal:
                b = self._batches[task.batch_id]
                b.done += 1
                self._emit({"type": "batch", "batch": b.to_dict()})
            if terminal:
                task._settled = True
        self._maybe_finish_batch()
        # #1564 失败账写入(唯一写点,design-1564 §3.2):_settled 旗标保证
        # 恰好一次;锁段之外,写账失败只打警告、不碰状态机(与终态
        # 钩子吞异常同一规矩)。硬失败 = 终态 failed;done-但部分失败 = 每个
        # 失败清单一行(带 feed)。软失败(done 但文件未重写)在调度器
        # _reconcile 的警告分支记(那里才知道 mtime 没动),不在送。
        # 顺序:先落账再调钩子 —— 探测器连败数播种读账(design §5.2),
        # 当次失败必须已在账里,重启后首败的 streak 才不含 off-by-one。
        if task.state in TASK_STATES_TERMINAL:
            try:
                self._write_failure_rows(task)
            except Exception:
                logger.warning("failure ledger write failed for %s(%s/%s)",
                               task.id, task.source_name, task.state,
                               exc_info=True)
        # P1 T2 终态旁挂(票 #154):_settled 幂等保证恰好一次;快照只读
        # (dict 拷贝,不传活 task 对象),每条钩子异常吞掉只留警告日志、
        # 不拖累后续钩子(#2014:注册制按序调用,取代单槽属性)。
        if task.state in TASK_STATES_TERMINAL:
            with self._hook_lock:
                hooks = list(self._terminal_hooks)
            snapshot = task.to_dict()
            for hook in hooks:
                try:
                    hook(snapshot)
                except Exception:
                    logger.warning("terminal hook raised for %s(%s/%s)",
                                   task.id, task.source_name, task.state,
                                   exc_info=True)
        # #411:终态记账(b.done 递增 / _maybe_finish_batch 清槽)也唤醒
        # 谓词等待者——「全终态」为真后批释放断言不再靠时序窗口。此刻
        # 不持任何锁(落账/hook 均已返回)。
        self._notify_lifecycle()

    # --- #2014 钩子注册面(main.lifespan 装配,测试走同一入口)---
    def register_terminal_hook(self, hook: Callable[[dict], None]) -> None:
        """Register a task-terminal hook (receives the Task.to_dict() read-only
        snapshot). Idempotent by identity: re-registering the same function
        object is a no-op. Hooks run in registration order at _settle, each
        exception-isolated (a raising hook is logged and skipped; later hooks
        still run — #746 判例:单槽链式包装装错曾让保温腿整段不跑)."""
        with self._hook_lock:
            if any(h is hook for h in self._terminal_hooks):
                return
            self._terminal_hooks.append(hook)

    def register_batch_done_hook(self, hook: Callable[[dict], None]) -> None:
        """Register a batch-done hook (batch.to_dict() snapshot when the whole
        batch flips done). Same order / identity-idempotence / isolation
        discipline as register_terminal_hook."""
        with self._hook_lock:
            if any(h is hook for h in self._batch_hooks):
                return
            self._batch_hooks.append(hook)

    @property
    def terminal_hooks(self) -> tuple:
        """Read-only view of registered terminal hooks, in call order."""
        with self._hook_lock:
            return tuple(self._terminal_hooks)

    @property
    def batch_hooks(self) -> tuple:
        """Read-only view of registered batch-done hooks, in call order."""
        with self._hook_lock:
            return tuple(self._batch_hooks)

    def active_task_id(self, name: str) -> Optional[str]:
        """Task id currently registered for `name` (lock-guarded); None when
        the source has no live task. #2014:_registry 源替换链原直读
        manager._by_source,改走本公开查询。"""
        with self._lock:
            return self._by_source.get(name)

    def start_valve_sampler(self, stop_event: threading.Event,
                            interval: float = 2.0) -> None:
        """Start the memory-valve sampler thread against this manager's own
        queue condition variable (#2014:调用方不再摸 _queue_cv)。valve 未绑
        (测试缺省 None)= 不起线程。target 变化时 valve 内部 notify 本 cv,
        唤醒 _worker。"""
        if self._valve is None:
            return
        self._valve.start_sampler(self._queue_cv, stop_event, interval=interval)

    def _write_failure_rows(self, task: Task) -> None:
        """#1564:任务终态 → failure_events 行(design-1564 §3.2/§3.4)。
        失败任务的 stage 列收敛为设计口径二值 download / rebuild(#1564
        评审 P2-6:防御码归 download,原始码走 error_code 参数);
        done-但-部分失败按错误清单逐家一行(rebuild-only 车道跳过下载、
        partial 两字段缺省,自然不产生行)。时间取墙钟:账的窗口/留存
        (7 天读、90 天清)都按真实时刻算,不用 monotonic。"""
        from .. import _alerts
        if task.source_name == "ops":
            return   # ops 轮伪源(与探测器同口径,不进失败账)
        now = time.time()
        if task.state == "failed":
            # #1564 评审 P2-6:stage 列收敛为设计口径的二值(download /
            # rebuild)——source_not_found 等防御码发生在下载相位入队面,
            # 归 download;原始码保留在 error_code 参数进分类器(归类走
            # other),不丢证据(哲学 1)。
            stage = task.error_code \
                if task.error_code in ("download", "rebuild") else "download"
            _alerts.record_failure(
                task.source_name, stage, at=now,
                error_code=task.error_code, exc_type=task.exc_type,
                error_text=task.error or "", task_id=task.id)
            return
        if task.state == "done" and task.partial_failure:
            errors = task.partial_errors or {}
            for feed in task.partial_failure:
                _alerts.record_failure(
                    task.source_name, "download", at=now,
                    error_code="download",
                    error_text=str(errors.get(feed) or ""),
                    feed=str(feed), task_id=task.id)

    # --- event bus (Task 6) ---
    def subscribe(self, loop: asyncio.AbstractEventLoop) -> "asyncio.Queue[dict]":
        """Register a bounded subscriber queue. `loop` is the asyncio loop the
        SSE endpoint runs in; `_emit` schedules puts onto it via
        `call_soon_threadsafe`. Caller owns the queue's lifetime and must call
        `unsubscribe(q)` on disconnect to avoid leaking entries in `_subs`."""
        self._loop = loop
        q: asyncio.Queue = asyncio.Queue(maxsize=self._queue_cap)
        with self._subs_lock:
            self._subs.add(q)
        return q

    def unsubscribe(self, q) -> None:
        with self._subs_lock:
            self._subs.discard(q)

    def _emit(self, event: dict):
        with self._subs_lock:
            subs = list(self._subs)
        loop = self._loop
        if not subs or loop is None:
            return

        def _deliver(q: "asyncio.Queue[dict]", evt: dict) -> None:
            # Runs inside the subscriber loop via call_soon_threadsafe, so
            # QueueFull is raised (and caught) here — not in the worker thread
            # that called _emit. On overflow: drop oldest, retry once.
            try:
                q.put_nowait(evt)
            except asyncio.QueueFull:
                try:
                    q.get_nowait()  # drop oldest
                except asyncio.QueueEmpty:
                    pass
                try:
                    q.put_nowait(evt)
                except asyncio.QueueFull:
                    pass  # still full after drop (concurrent producer): give up

        for q in subs:
            try:
                loop.call_soon_threadsafe(_deliver, q, event)
            except RuntimeError:  # loop closed mid-flight
                pass


__all__ = ["UpdateManager"]
