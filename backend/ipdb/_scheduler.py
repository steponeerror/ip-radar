"""Background auto-refresh scheduler.

A single daemon thread that scans enabled offline sources every `interval`
seconds and enqueues each at its deterministic 12h-grid slot when due
(`_due_at`; daily tier twice a day; periods beyond the 12h grid lead
their target slot by one full grid — #398) — or
immediately, behind the backoff gate, for partial-tolerant multi-feed
sources with a standing feed failure (spec 2026-10-02 §2.3) — via
enqueue_one_detached (batch_id=None, so scheduler tasks never pollute an
in-flight manual batch).
Backoff is inferred on the NEXT scan: a float-mtime diff plus one task_state
lookup distinguishes "didn't run yet" (valve-throttled) from "ran and failed".

Started/stopped from startup.lifespan, mirroring _ensure_valve_sampler.

「一个源何时刷新」要叠着跑的 11 个判定特例，逐条总述在文档仓
docs/ops/scheduling-special-cases.md（review round4 卡 13 尾款，#727）；
代码侧可枚举标记 = 下方 SCHEDULING_SPECIAL_CASES，对拍测试钉两头漂移。
"""
import hashlib
import logging
import threading
import time
from dataclasses import dataclass
from typing import Callable, Optional

from . import _alerts
from ._task_state import TASK_STATES_IN_FLIGHT

logger = logging.getLogger(__name__)

# Backoff seconds for fail_count 1..5: 1h, 2h, 4h, 8h, 12h (cap).
_BACKOFF_SECONDS = [3600, 7200, 14400, 28800, 43200]
# #880 修批(P2-5):多家同挂整体超 200 字时每家尾摘的小预算(名字恒保留,
# 尾摘装得下多少算多少,余下家数缀「等 N 家」点名;单家仍享全量 200)
_PARTIAL_TAIL_BUDGET = 40

SLOT_GRID = 43200  # 12h slot grid — per-source deterministic refresh anchors
# ponytail: guard covers slot-fire→file-mtime lag (scan ≤1800s + download);
# downloads >1h skip one slot that day and self-recover next cycle
REFRESH_GUARD = 3600

# ── #727 漂移钉（review round4 卡 13 尾款）─────────────────────
# 调度模型的 11 个判定特例（卡 13：「一个源何时刷新推不出来」）逐条总述
# 在文档仓 docs/ops/scheduling-special-cases.md：触发条件、影响面、为什么
# 存在（出处票号/实测）、能不能收掉。本表是代码侧的可枚举标记：
#   键 = 特例名（必须与文档条目标题中的键一致）
#   值 = （相对 backend/ 的源文件路径, 该特例实现里必须仍 grep 得到的锚）
# 对拍测试 backend/tests/core/test_scheduling_special_cases.py 核三件事：
# ①文档条目数 == len(本表)；②文档含每个键名；③每个锚仍在源文件里。
# 新增/收掉/挪动特例必须表 + 文档 + 实现三处同改，漂移即红。只收「影响
# 一个源何时刷新」的判定规则；扫描间隔、去重、失败分类等机制面不计入
# （清单边界见文档「边界」节）。只读常量，不参与任何运行时判定——
# 纯枚举面，调度行为零影响。
SCHEDULING_SPECIAL_CASES: dict[str, tuple[str, str]] = {
    # 12h 槽网格 + sha256(源名) 确定性偏移（_slot_of/_due_at）
    "slot-grid": ("ipdb/_scheduler.py", "SLOT_GRID = 43200"),
    # 日更档（stale_days<=1）没声明刷新周期的 period=12h，一天两刷（_period_of；
    # 声明了 refresh_period_h 的按声明周期排期，见下 refresh-period-override）
    "daily-double-refresh": ("ipdb/_scheduler.py", "stale_days <= 1"),
    # 到期线回拨 1h 护栏，吸收槽位触发→mtime 落地滞后（_due_at）
    "refresh-guard": ("ipdb/_scheduler.py", "REFRESH_GUARD = 3600"),
    # 周更及以上档 deadline 提前一整格（#398 告警抖动判例）
    "weekly-slot-lead":
        ("ipdb/_scheduler.py", "lead = SLOT_GRID if period > SLOT_GRID else 0"),
    # 失败退避梯 1h→2h→4h→8h→12h 封顶（_BACKOFF_SECONDS/_escalate_backoff）
    "backoff-ladder":
        ("ipdb/_scheduler.py", "_BACKOFF_SECONDS = [3600, 7200, 14400, 28800, 43200]"),
    # 多 feed 部分失败绕过槽位立即重试（spec 2026-10-02 §2.3 自愈）
    "partial-immediate-retry": ("ipdb/_scheduler.py", "hiding the dead one"),
    # 完整性未恢复（raw 在 ptr 缺）立即重建且跳下载（2026-10-14 收敛批）
    "needs-rebuild-immediate": ("ipdb/_scheduler.py", "needs_rebuild is immediate"),
    # lmdb_backed=False 源豁免重建判定（2026-10-14 demo 幻影环，registry）
    "lmdb-backed-exempt":
        ("ipdb/_registry.py", 'getattr(source, "lmdb_backed", True)'),
    # mtime None（下载失败残缺/声明文件全缺席）立即到期，退避限速（#509）
    "mtime-none-immediately-due":
        ("ipdb/_scheduler.py", "residue) is immediately due"),
    # 目录型源取声明清单最新 mtime，暂存件不参与（#465 卡16/#509）
    "dir-mtime-newest": ("ipdb/_scheduler.py", "_freshness.newest_mtime"),
    # 热启动补账按数据足迹升序,小源先收敛查询门(_coldstart.catchup_footprint)
    "startup-small-first": ("ipdb/_coldstart.py", "def catchup_footprint"),
    # refresh_exempt 源豁免调度:不入队、不进告警快照(#824/#826;文档 §12
    # 2026-12-04 先落,代码枚举 2026-12-06 补齐——对拍门当时只红在
    # 有嵌套 docs 仓的机器上,CI 无 docs 仓即 skip)
    "refresh-exempt":
        ("ipdb/_scheduler.py", 'getattr(source, "refresh_exempt", False)'),
    # 排队中的源任务给解析轮/运营轮让路(#1049 D3a):占道只认真跑着的
    # 源任务(downloading/loading)与已出队尚未翻态的 _dispatched 集合,
    # queued/throttled 排队中的不算——worker 停摆谓词不变,排队任务
    # 不出队;出队登记与占道判定同在队列条件变量上互斥
    # 另一条特例——日更档源声明刷新周期后一天一刷(工单 #1169):声明了
    # refresh_period_h 的源按声明周期排期(_period_of/_due_at 声明分支),
    # 没声明的日更源维持一天两刷不变
    "refresh-period-override":
        ("ipdb/_scheduler.py", "refresh_period_h is not None"),
    "ops-lane-yield-queued":
        ("ipdb/_tasks.py", "TASK_STATES_RUNNING_SOURCE"),
}


def _slot_of(name: str) -> int:
    """Deterministic per-source offset within the 12h grid (0..SLOT_GRID-1)."""
    return int(hashlib.sha256(name.encode()).hexdigest()[:8], 16) % SLOT_GRID


def _period_of(stale_days: int,
               refresh_period_h: int | None = None) -> int:
    """Tier period: daily (stale_days<=1) → 12h (twice a day); else stale_days days.

    #1169: a source may declare ``refresh_period_h`` (its upstream publishes
    once a day, so the second daily slot re-downloads the same file). A
    declared period wins over the stale_days tier; the ``stale_days <= 1``
    tier below stays for undeclared sources (daily-double-refresh special
    case keeps grepping it). Only multiples of the 12h grid ≥ 24h are
    accepted: due times must land on the slot grid — 18h would silently
    collapse to a 12h cycle.
    """
    if refresh_period_h is not None:
        if refresh_period_h < 24 or refresh_period_h % 12:
            raise ValueError(
                f"refresh_period_h must be a multiple of 12h and >= 24, "
                f"got {refresh_period_h}")
        return refresh_period_h * 3600
    return SLOT_GRID if stale_days <= 1 else stale_days * 86400


def _due_at(name: str, mtime: float, stale_days: int,
            refresh_period_h: int | None = None) -> float:
    """First slot strictly after (mtime + period - guard [- lead]).

    The guard absorbs slot-fire→mtime lag. Without it, mtime always trails the
    slot point, so each cycle's first_slot lands one grid further out: daily
    sources drift to 24h/cycle and weekly to 7.5d with +12h wall-clock drift.
    #398 (2026-11-22): the drift alone already pushes real weekly cycles past
    the stale alert line (stale_days×24h, _alerts.stall_threshold_h floor) —
    queue+download lag beyond the guard (964MB-box valve queues, commonly >1h)
    made every cycle cross it, flapping a stale alert + auto-recovery weekly.
    Fix: periods longer than the grid lead by one full slot (deadline −
    SLOT_GRID). Margin map (#398 review hand-calc): lag ≤ guard → ≈6.5d
    cycles, ≈11h under the line; lag > guard → cycle pinned at exactly
    stale_days×24 and still never fires, because scan age is strictly
    < cycle and the alert predicate is strictly age > stale_days×24;
    residual = lag rising between rounds (Δlag > 30-min scan step) → an
    occasional one-off alert, accepted for observation. Daily tier
    (period == grid) keeps the legacy formula bit-for-bit: a lead there
    leaves every scan overdue (refresh storm).
    """
    slot = _slot_of(name)
    period = _period_of(stale_days, refresh_period_h)
    # #398(2026-11-22 判例):周期>12h 档目标槽位提前一整格——槽位网格+排队下载延迟
    # (964MB 小机内存阀门排队,实测常见>1h)使实际周期滑到 7.5d,越过 7.0d stale
    # 告警线,每周期必抖一轮告警+恢复。提前一格:延迟≤guard 档周期≈6.5d(余量≈11h);
    # 延迟>guard 档周期钉在恰 stale_days×24——扫描年龄恒严格小于周期、告警谓词是
    # 严格 age>线,最坏相位仍不触发(#398 评审手算);残余=轮间延迟上升(增量>30min
    # 扫描步长)偶发单轮告警,已裁接受,观察窗盯 1-3h 延迟带。
    # 日更档(period=12h=网格)不适用:提前一格=恒到期刷新风暴。
    # #1169: a DECLARED period longer than the grid drops the #398 lead and
    # widens the guard to a full slot instead: deadline = mtime + period −
    # SLOT_GRID. Hand-calc (24h tier): if last cycle's file lands within 12h
    # of its slot, the next deadline = that mtime + 12h, so the first slot
    # strictly after it is exactly the same slot next day → a stable 24h
    # beat. A lag >12h pushes the next due to +36h, and the round after
    # returns to 24h (self-healing, no drift accumulation). The fixed slot
    # is whichever the last successful refresh before the change landed in.
    # The undeclared path keeps the #398 formula byte-for-byte below
    # (weekly-slot-lead special case keeps grepping it).
    declared = refresh_period_h is not None
    lead = SLOT_GRID if period > SLOT_GRID else 0
    if declared and period > SLOT_GRID:
        deadline = mtime + period - SLOT_GRID
    else:
        deadline = mtime + period - lead - REFRESH_GUARD
    first_slot = (deadline // SLOT_GRID) * SLOT_GRID + slot
    if first_slot <= deadline:
        first_slot += SLOT_GRID
    return first_slot


@dataclass
class _Backoff:
    fail_count: int
    next_attempt: float
    # 失败模式分类(2026-10-17 用户裁定:告警分报下载/构建失败):"download"
    # /"rebuild"/""(缺省 = 旧通用文案,兼容存量路径)。
    kind: str = ""
    # 双计数(2026-10-17 裁定修):逐 kind 连败数——kind 切换重归 1,同 kind
    # +1;只驱动告警文案 ×N。fail_count 是任意类连败总数,kind 切换不
    # 重置(≥2 告警/恢复判定/退避计时梯全由总数驱动)。
    kind_count: int = 1
    # 当次失败原因(#371:告警带失败原因):当次失败 task 的 error 尾摘
    # (空白折叠、截 ~200 字);成功路径 pop 整个退避项即随之清空。
    error: str = ""


class RefreshScheduler:
    def __init__(self, manager, enabled_offline_sources: Callable[[], list],
                 needs_rebuild_of: Callable[[object], bool], interval: int = 1800,
                 on_scan: Optional[Callable[[list, float], None]] = None,
                 keys_rebuild_reason_of: Optional[Callable[[object], Optional[str]]] = None):
        self._manager = manager
        self._enabled_offline_sources = enabled_offline_sources
        self._needs_rebuild_of = needs_rebuild_of
        # #989:键库补建判定回调(缺省恒 None = 位等价,既有装配零变化)。
        self._keys_rebuild_reason_of = (keys_rebuild_reason_of
                                        if keys_rebuild_reason_of is not None
                                        else (lambda _s: None))
        self._interval = interval
        # P1 T2 超龄探测器旁挂(票 #154,spec #152 §2):每轮扫描尾回调
        # (enabled_sources, now) 只读消费;None = 位等价(既有测试零变化)。
        # 装配在 startup.lifespan(_ops_detectors.run_staleness_detector),
        # 本模块零存储依赖;回调异常独立吞掉(仿告警周期兑错律)。
        self._on_scan = on_scan
        self._last_task: dict[str, str] = {}
        self._last_attempt: dict[str, float] = {}
        self._baseline_mtime: dict[str, Optional[float]] = {}
        self._backoff: dict[str, _Backoff] = {}
        # #1574:重启后内存 _backoff 归零,首个快照 fail_count=0 会把重启前
        # 已在 alert_state 挂着的 (源, 'fail') 误判成「已恢复」——源只是还没
        # 轮到重试,并没有真成功。启动时用持久证据播种 fail_count,next_
        # attempt=0 不改重试节奏(首轮扫描照旧立即到期)。#1564 评审 P1
        # 回修:播种高度改按 failure_events 持久账取 max(_FAIL_COUNT,
        # consecutive_failures(name))——账为空(重启前失败行已过窗/被
        # prune)时维持 #1574 的下限 2。#1714 裁①:consecutive_failures 已
        # 改按「一轮算一次」数(同 task_id 多行只算一次),与调度器内存梯
        # 子同口径;剩两处已知差异,有意不抹平——手动/批量/预热触发的失
        # 败账里有、内存梯子里没有(重启后的高度仍可能比重启前高一点);
        # 播种项不带失败类别(首败前告警文案退旧通用口径,= #1574 起现
        # 状)。恢复口径 = 文件被成功重写即恢复,不分谁触发(调度器任务、
        # 预热、手动/批量一视同仁;scan 的槽位到期分支 pop 与 _reconcile
        # 成功 pop 同一规矩)。播种失败只 log 不拦启动(告警侧故障不碰调度,
        # 同 scan 的兑错律)。
        try:
            for seeded_name in _alerts.sources_in_fail_alert():
                self._backoff[seeded_name] = _Backoff(
                    fail_count=max(_alerts._FAIL_COUNT,
                                   _alerts.consecutive_failures(seeded_name)),
                    next_attempt=0.0)
        except Exception:
            logger.exception(
                "scheduler: seeding backoff from alert_state failed; continuing")
        self._last_scan_at: Optional[float] = None
        # #890:扫描循环起跑时刻(start() 入口记;直接调 scan() 的测试路径
        # 不经过 start(),恒 None)——auto_refresh_status() 的 scheduler_age_s
        # 由此出:重启后首扫前的短窗里 last_scan_age_s 是 null,前端拿
        # scheduler_age_s 区分「重启后还没到首扫」与「调度器没跑」。
        self._started_at: Optional[float] = None
        # #478:跑扫描循环的线程(start() 装入,循环退出即清)——
        # auto_refresh_status() 的 running 依据;直接调 scan() 的测试路径
        # 不经过 start(),running 恒 False。
        self._thread: Optional[threading.Thread] = None
        # #1995 二审 P3:本调度器实例的停位(start() 装入;直接调 scan()
        # 的测试路径不经过 start(),恒 None = 不设关停约束)。scan() 尾
        # 补播重拉据此不再在关停中重拉播种线程。
        self._stop_event: Optional[threading.Event] = None

    # --- public ---
    def start(self, stop_event: threading.Event) -> None:
        """Run the scan loop until stop_event is set. Blocks the caller."""
        self._stop_event = stop_event
        # #478:记下本线程供 auto_refresh_status() 查 running;收到 stop
        # 循环退出即清(调度器被停后状态口如实报不在跑)。
        self._thread = threading.current_thread()
        # #890:起跑时刻即在此记(调度器「启动至今」的唯一锚;不落盘,
        # 重启归零是语义本身——报的就是本进程活了多久)。
        self._started_at = time.time()
        try:
            while not stop_event.wait(timeout=self._interval):
                try:
                    self.scan()
                except Exception:
                    logger.exception("scheduler scan raised; continuing")
        finally:
            self._thread = None

    def auto_refresh_status(self, now: Optional[float] = None) -> dict:
        """「服务会不会自动刷新」公开查询面(#478:/api/db-status 的
        auto_refresh 段由此出,调用方不得拿 _last_scan_at 等私有名)。

        enabled 恒 True:本对象被构造即配置上已开 —— 装配门在 main
        ._ensure_refresh_scheduler(IPRADAR_AUTO_REFRESH=0 时根本不构造),
        关停态的字面由调用方给(五键全 None/False)。running =
        扫描线程在不在跑;last_scan_age_s 还没扫过 → null,否则距上次
        扫描的秒数 —— 口径是扫描「开始」时刻(scan() 一进来就记
        _last_scan_at,不等扫完;返工评审建议 11),不是扫完时刻。
        scheduler_age_s(#890):start() 起跑至今的秒数;还没起跑 → null。
        与 last_scan_age_s 联动的语义:线程在跑 + last_scan null = 重启后
        还没到首个扫描间隔(缺省 30 分钟,IPRADAR_REFRESH_INTERVAL_SEC;
        调度器健康,只是首扫未到),不是「调度器没跑」。"""
        if now is None:
            now = time.time()
        t = self._thread
        return {
            "enabled": True,
            "running": t is not None and t.is_alive(),
            "interval_s": self._interval,
            "last_scan_age_s": None if self._last_scan_at is None
            else max(0.0, now - self._last_scan_at),
            # #890:重启后首扫前 last_scan_age_s=null 的短窗,前端靠本键
            # 区分「首扫未到」与「调度器没跑」;未起跑(start 未调)→ null。
            "scheduler_age_s": None if self._started_at is None
            else max(0.0, now - self._started_at),
        }

    def scan(self, now: Optional[float] = None) -> None:
        """One scan pass. Public so tests can drive it deterministically."""
        if now is None:
            now = time.time()
        self._last_scan_at = now
        for source in self._enabled_offline_sources():
            name = source.name
            try:
                # ── 内容更新事件记账(#455,原种子块与 reconcile 记账并入
                # 这一处):每轮对每个启用源比一次数据文件 mtime,比账本
                # 水位(source_watermark 表,重启不丢)新才记一条,at 用
                # 文件自己的修改时间。谁触发的落盘都算——调度器任务、页面
                # 手动/批量、冷启动建库、脚本一视同仁;mtime None(无文件)
                # 跳过。放在 _reconcile 之前:记账只认文件事实,与调度任务
                # 的内存状态无关。record_count 尽力取 health()(读不到如
                # epoch 损坏 → 事件照记,计数留空)。独立兜错:告警侧故障
                # 不碰下方调度逻辑。
                try:
                    obs_mtime = self._read_mtime(source)
                    if obs_mtime is not None:
                        try:
                            rc = source.health().record_count
                        except Exception:
                            rc = None
                        # #467:指纹经 content_hash_of 延迟传入——记不记由
                        # observe_update 内部比水位决定,只在要落新事件时才
                        # 调到(平时扫描不算指纹,见 observe_update 注)。
                        # #1677:字节合计同延迟契约(纯 stat,零内容 IO)。
                        _alerts.observe_update(
                            name, obs_mtime, record_count=rc,
                            content_hash_of=lambda: self._content_fingerprint_of(source),
                            size_of=lambda: self._content_size_of(source))
                except Exception:
                    logger.exception(
                        "scheduler: update observation failed for %s; continuing",
                        name)
                had_task = name in self._last_task
                self._reconcile(name, source, now)
                if had_task:
                    continue  # just resolved (or still tracking); re-eligible next scan
                # refresh_exempt 豁免源(#824,vps_providers):自建内存表、
                # 无 url 无数据文件——mtime None 会掉进下方「立即到期」车道,
                # 每 scan 周期空入队一次刷新任务(生产开子进程车道还白起
                # 进程)。形式照 lmdb_backed=False 豁免 needs_rebuild 的
                # getattr 兜底 False(存量源行为不变);手动重建仍可走
                # (rebuild=load)。
                if getattr(source, "refresh_exempt", False):
                    continue
                partial = self._partial_failure_of(source)
                # #989:IP 族要重建或键库要补建,任一成立即走立即车道
                # (rebuild-only 跳下载),仍受下方退避闸与内存阀门管束。
                ip_needs = self._needs_rebuild_of(source)
                keys_reason = self._keys_rebuild_reason_of(source)
                needs_any_rebuild = ip_needs or (keys_reason is not None)
                if partial is None and not needs_any_rebuild:
                    # needs_rebuild is immediate (local integrity, no quota).
                    # Otherwise: slot-based due. mtime None (download-failure
                    # residue) is immediately due; backoff throttles retries.
                    # A standing partial failure (partial-tolerant multi-feed
                    # source: overall done, some feeds failed) is likewise due
                    # now — the slot check keys on the dir mtime, which any
                    # landed feed advances, hiding the dead one (spec
                    # 2026-10-02 §2.3); the backoff gate below paces it.
                    # #1574 评审 P1:走到这里 = 文件新、未到期、无
                    # partial、无需重建——调度器记过的失败要么文件没
                    # 被重写(仍到期或 mtime None),要么走 partial /
                    # needs_rebuild 车道,都到不了此分支;所以只能是一
                    # 次真重写(预热/手动/批量落盘都算,同 observe_
                    # update 的「谁触发的落盘都算」口径)。退避整项 pop
                    # = 计数清零,下轮快照 fail_count=0,告警清、发恢复;
                    # 不 pop 则播种/旧梯会把恢复挂到下个调度器自成功。
                    # 局限(#1574 评审 P2-1):partial 标记(last_partial_
                    # failure)是内存态,重启后源对象重建即丢——partial
                    # 容错源重启后若文件已因落地的 feed 变新,这里会误
                    # 判恢复;这类源不在 #1574 覆盖,另票跟进。
                    mtime = self._read_mtime(source)
                    if mtime is not None and now < _due_at(
                            name, mtime, source.stale_days,
                            getattr(source, "refresh_period_h", None)):
                        self._backoff.pop(name, None)
                        continue
                # 退避闸(#1574 评审 P2-3:挪到「文件未到期即恢复」判断
                # 之后):运行中途手动/预热成功重写也即恢复,不等旧梯
                # next_attempt 开闸;未到期且新鲜的源已在上面 continue,
                # 闸只对「到期要重试 / 车道要入队」的源生效。取舍:到期
                # 源多一次 _read_mtime stat(读盘属性,单次成本可忽略)。
                b = self._backoff.get(name)
                if b is not None and now < b.next_attempt:
                    continue  # still backing off
                # needs_rebuild 立即车道(2026-10-14 收敛批):raw 已最新
                # 只欠重建,重抓是纯浪费 → rebuild-only 跳下载。partial
                # 车道相反(死 feed 要重抓)、slot 车道有新内容要抓,
                # 均不传。needs_rebuild=True 蕴含 raw 在,故 _run_task
                # 的 raw 缺失回退分支在此仅是防御。
                rebuild_only = partial is None and needs_any_rebuild
                if rebuild_only and keys_reason is not None:   # #989:键库补建排程留一句日志
                    logger.info(
                        "scheduler: enqueueing %s for key-store rebuild "
                        "(reason=%s, ip_needs_rebuild=%s)",
                        name, keys_reason, ip_needs)
                task = self._manager.enqueue_one_detached(
                    name, rebuild_only=rebuild_only)
                self._last_task[name] = task.id
                self._last_attempt[name] = now
                self._baseline_mtime[name] = self._read_mtime(source)
            except Exception:
                logger.exception("scheduler: error processing source %s; skipping", name)

        # ── 告警周期(Task 4):快照 → evaluate → push → prune ──
        # 独立 try/except:告警侧任何异常只 log,scheduler 永不因告警死
        # (约束 5 同精神,把评估/存储/推送一并兑住)。快照必须是 enabled
        # 源全集——缺失的源会被 evaluate 静默清状态。
        try:
            # 惰性 import 放循环外(任务书 U4 要求):避免每源一次 sys.modules 查找。
            from ._sources import _freshness
            snapshots = []
            for source in self._enabled_offline_sources():
                # refresh_exempt 豁免源（#824 vps_providers 表即代码）不进快照：
                # 无数据文件 → mtime None → content_age_h None，会被
                # _alerts.evaluate 当「从未更新」必触发 stale（_STALE 判
                # `age_h is None or age_h > thr`），落 alert_state 后每 24h
                # 重发（_RE_NOTIFY_S）——表即代码源没有「过期」证据，无证据
                # 即无话；快照缺席 = evaluate 对缺失源静默清态，同样安全。
                if getattr(source, "refresh_exempt", False):
                    continue
                # #2054 卡7 U4:取数收口到判定模块(一次 observe +
                # observe_content_state,不查实测节奏——快照没有这个键,
                # 不为它多读一次库);mtime None → content_age_h None 的
                # 语义、content_status 的 fail-soft 行为都由模块原样保留。
                obs = _freshness.observe_content_state(
                    _freshness.observe(source, now))
                b = self._backoff.get(source.name)
                ptr = getattr(source, "_mmdb_path", None)   # ptr 文件(registry/scheduler 契约名)
                snapshots.append({
                    "name": source.name,
                    "stale_days": obs.stale_days,
                    # mtime None(无文件)→ content_age_h None = 视为 ∞ 必触发
                    "content_age_h": obs.age_h,
                    # #1564 评审 P1 回修:快照只信内存退避(它是本次失败
                    # 现场,kind/error 都随行);没退避项 = 本进程没见过该源
                    # 失败,照旧 0。逐轮账读(consecutive_failures)已撤——
                    # 「上次成功」锚在 update_events 的文件重写时刻,而
                    # rebuild-only / 键库补建车道成功不重写文件(零新证据),
                    # 账里旧失败行会把已恢复的源钉在告警线上,恢复分支
                    # 永不走(重启前在 alert_state 的态由 __init__ 播种兜住,
                    # 不靠这里)。
                    "fail_count": b.fail_count if b is not None else 0,
                    # 2026-10-17 裁定:失败分类随快照交给告警渲染(缺省 ""
                    # = 旧「连续 N 次更新失败」通用文案);×N 口径 = 逐 kind 连败
                    # 数 fail_kind_count(裁定修:kind 切换重归 1,只动文案)
                    "fail_kind": b.kind if b is not None else "",
                    "fail_kind_count": b.kind_count if b is not None else 0,
                    # #371:当次失败原因随快照交给告警渲染(缺省 "" = 旧行
                    # 无原因段,位等价);只加键,既有键名不动。
                    "fail_error": b.error if b is not None else "",
                    # #1169:声明刷新周期随快照交给告警侧(stale 线抬到
                    # 2×周期);缺省 None = 旧快照形态,位等价
                    "refresh_period_h": obs.declared_period_h,
                    # #1677:内容停更三键随快照交给告警侧;声明容忍窗口
                    # content_stall_days 随源属性透传(缺省 None = 缺省线)。
                    "content_unchanged_h": obs.unchanged_h,
                    "content_same_fetches": obs.same_fetches,
                    "content_stall_days": obs.content_stall_days,
                    # OL-4:epoch 损坏不得静默缺席——ptr 在(库已建成)而
                    # reader None(load 抛)即降级告警;不触发自动 rebuild(人裁)
                    "reader_error": ptr is not None and ptr.exists()
                    and not source.health().loaded,
                })
            # S6:env 给心跳路径才查月轮心跳过期(未设 None = 旧有行为不变);
            # 时基独立 —— 生产侧只看文件 mtime,不采信管线自报时间。
            msg = _alerts.evaluate(
                snapshots, now, eval_heartbeat=_alerts._heartbeat_path())
            if msg is not None:
                _alerts.push(msg["title"], msg["body"])
            _alerts.prune(now)
            # #1564:账一变(design §4.2)或文件超龄(评审 P2-1:窗口滑动
            # 让旧失败出窗)就重写派生文件 failure-summary.json(生产定时
            # 轮 cron 直跑不经后端,这是文件保鲜的唯一常规时机)。脏标记
            # 只在写盘成功后清(评审 P2-2:写失败仍置位,下一轮扫描重试,
            # 不等下一次新失败);失败只打警告,扫描零影响。
            if _alerts.failure_summary_stale(now):
                try:
                    from . import _ops_rounds
                    _ops_rounds.write_failure_summary_file(now)
                    _alerts.mark_failure_summary_flushed()
                except Exception:
                    logger.warning("failure-summary.json write failed",
                                   exc_info=True)
            from . import _ops_notify   # #741:每日摘要 09:00 Europe/Berlin 惰性判到
            _ops_notify.daily_digest_tick(now)
            # #1562:round_fail 恢复扫(轮事实驱动,cron node 直跑车道不经
            # backend,由本轮扫按 rounds/<id>/state.json 最新终态判恢复)。
            _ops_notify.sweep_round_recovery()
            # A5 磁盘将满告警(#900):数据目录所在盘可用 <阈值推一条,24h
            # 至多一条(状态面在 _alerts.check_disk_free 内;异常由本块
            # 兜底 except 吞,调度零影响)。
            _alerts.check_disk_free(now)
        except Exception:
            logger.exception("scheduler: alert cycle raised; continuing")

        # ── #1989 R2:留档按纪元补播的第二触发点(裁决 2026-12-25 04:45:
        # 启动 + 调度器扫描两处都按「留档 meta 纪元 ≠ 键库 ptr 纪元」触发)。
        # 有落后源且播种线程没在跑时重拉(start_seed_background),一个扫描
        # 周期内自愈;有在途重建任务的源不进名单(子进程提交后自己会归档)。
        # 独立兑错:补播面故障只 log,调度行为零影响(同告警周期兑错律)。
        try:
            self._rearm_retention_catchup()
        except Exception:
            logger.exception(
                "scheduler: retention catchup rearm raised; continuing")

        # ── P1 T2 超龄探测器旁挂(票 #154):扫描尾只读回调,独立兑错 ──
        # (探测面故障只 log,调度行为零影响;默认 None = 位等价)。
        if self._on_scan is not None:
            try:
                self._on_scan(self._enabled_offline_sources(), now)
            except Exception:
                logger.exception("scheduler: on_scan hook raised; continuing")

    def _rearm_retention_catchup(self) -> None:
        """#1989 R2:扫描尾发现留档落后 → 重拉播种线程(见 scan 内注释)。"""
        from ipdb import _hashretention
        if not _hashretention.catchup_enabled():
            return
        if _hashretention.seed_thread_alive():
            return                 # 线程已在跑,不重复起(也不打断在途播种)
        # 关停中不重拉(#1995 二审 P3,lifespan 关停顺序里调度器先停、
        # stop_event 已置后 scan 尾仍可能重拉播种线程):停位已置直接回,
        # 不看名单(补播等下一次启动,宁少算)。
        if self._stop_event is not None and self._stop_event.is_set():
            return
        busy = set()
        for name, task_id in self._last_task.items():
            state = self._manager.task_state(task_id)
            if state is not None and state not in ("done", "failed", "cancelled"):
                busy.add(name)     # 在途重建任务:子进程提交后自己会归档
        cands = [s for s in self._enabled_offline_sources()
                 if s.name not in busy]
        cands = _hashretention.catchup_candidates(cands)
        if cands:
            # #1995 二审:目录在起线程的线程里定死成 default_root(),线程内
            # 不再运行期重读环境变量(关停期数据目录可能已被换/清)。
            from ipdb._hashretention._layout import default_root
            _hashretention.start_seed_background(sources=cands,
                                                 root=default_root())

    def _reconcile(self, name: str, source, now: float) -> None:
        """Infer the previous cycle's outcome. No-op if name not in _last_task."""
        task_id = self._last_task.get(name)
        if task_id is None:
            return
        current = self._read_mtime(source)
        baseline = self._baseline_mtime.get(name)
        if current != baseline:
            # file was rewritten -> download landed; integrity still to check
            if self._partial_failure_of(source) is not None:
                # done-but-partial: the overall download succeeded and mtime
                # advanced, but some feeds failed — escalate backoff instead
                # of clearing it, so the dead feeds keep the 1h..12h retry
                # pacing instead of waiting out the full stale period (spec
                # 2026-10-02 §2.3 self-heal; final-review Important #1).
                # #880:done 任务 task_error 恒空 → 原因改取部分失败信号,
                # 告警文案带上坏家名(「(InterServer: HTTP Error 403…)」)。
                self._escalate_backoff(name, now, kind="download",
                                       error=self._task_error_tail(task_id)
                                       or self._partial_error_tail(source))
            elif self._needs_rebuild_of(source) \
                    or (self._keys_rebuild_reason_of(source) is not None):
                # 2026-10-14 demo 五源自增强环:mtime 前进(下载成功)但 ptr
                # 未推进(rebuild 被 memory valve 卡住/纪元冻结)= 完整性未
                # 恢复;归成功清退避会失去唯一刹车 → 每 30min scan 全量重抓
                # (ipinfo 330MB/轮)。升退避 1h→12h 梯;ptr 推进后自动回
                # else 清退避,正常槽位节奏不受影响。ptr 冻结 = 构建未成
                # → kind=rebuild(2026-10-17 裁定)。
                # #989:键库提交被放弃(IP 提交而键库落后)同罪——不清退避,
                # 按 kind=rebuild 升梯,退避期满由 scan 的键库补建车道追平。
                self._escalate_backoff(name, now, kind="rebuild",
                                       error=self._task_error_tail(task_id))
            else:
                self._backoff.pop(name, None)
            self._last_task.pop(name, None)
            self._baseline_mtime.pop(name, None)
            # 内容变化的事件记账已上收进 scan() 开头的 observe_update(#455):
            # 本分支只管调度状态收敛(退避/任务跟踪),不再记账。
            return
        # mtime unchanged -> classify by terminal state
        state = self._manager.task_state(task_id)
        # 在飞四态引用词表(#484,原手抄元组 _NON_TERMINAL)。调度器只跟踪自己
        # enqueue 的源任务 id,ops 轮的 running 不会出现在这里。
        if state in TASK_STATES_IN_FLIGHT or state is None:
            # didn't run yet (throttled) or task evicted -> leave _last_task to retry reconcile
            if state is None:
                self._last_task.pop(name, None)
                self._baseline_mtime.pop(name, None)
            return
        if state == "failed":
            # 失败分类(2026-10-17 裁定):取任务自己的 error_code——下载
            # 异常 download/构建异常 rebuild;其余码(source_not_found 等
            # 非下载/构建失败)原样透传为非空 kind,告警侧未知 kind 走
            # else 通用文案(可观测行为同 "",机制是透传非重写);旧任务
            # 无 error_code → ""。
            self._escalate_backoff(
                name, now, kind=self._manager.task_failure_kind(task_id) or "",
                error=self._task_error_tail(task_id))
            self._last_task.pop(name, None)
            self._baseline_mtime.pop(name, None)
            return
        if state == "cancelled":
            self._last_task.pop(name, None)
            self._baseline_mtime.pop(name, None)
            return
        if state == "done":
            if self._partial_failure_of(source) is not None:
                # Normal path since F-4 (A1/Task 3): spamhaus/x4bnet_vpn's
                # v6-sibling failure records the flag and returns done
                # WITHOUT rewriting the join file, so mtime is unchanged —
                # escalate so the dead sibling keeps the 1h..12h retry
                # pacing instead of per-scan retries (30-min re-pull storm
                # guard). Dir-shaped multi-feed sources (cloud_ranges) with
                # any landed feed take the mtime-advanced branch above.
                # 部分挂 = 下载相位失败 → kind=download(2026-10-17 裁定)。
                # #880:原因尾摘带坏家名(同上方 mtime-advanced 分支)。
                self._escalate_backoff(name, now, kind="download",
                                       error=self._task_error_tail(task_id)
                                       or self._partial_error_tail(source))
            elif self._manager.task_rebuild_only(task_id):
                # rebuild-only 车道(2026-10-14 收敛批):mtime 不变是预期
                # (没下载)。收敛(needs_rebuild 翻 False)→ 清退避 —— 内容
                # 事件不记,事件在下载轮已记,重建轮零新证据(哲学 3);
                # 仍 needs_rebuild(另一族被 valve 卡住仍冻)→ 升梯,
                # ptr 推进前不重抓(与 mtime-advanced 分支同刹车);ptr 冻
                # = 构建未成 → kind=rebuild(2026-10-17 裁定)。
                if self._needs_rebuild_of(source) \
                        or (self._keys_rebuild_reason_of(source) is not None):
                    # #989:rebuild-only 完成但键库指针仍缺/仍旧(如混源本次
                    # 0 键行被 stage_keys 跳过)= 未收敛 → 升梯刹车,不让
                    # 调度器每 30 分钟空转重排;指针推进后双判均假,照旧清。
                    self._escalate_backoff(name, now, kind="rebuild",
                                           error=self._task_error_tail(task_id))
                else:
                    self._backoff.pop(name, None)
            else:
                logger.warning(
                    "scheduler: source %s task %s is 'done' but mtime unchanged "
                    "(theoretically unreachable); needs_rebuild will catch a stale MMDB",
                    name, task_id)
                # #1564 软失败落账(design-1564 §3.4:任务 done、没抛异常、
                # 数据文件没被重写——典型如没配凭据直接跳过下载的源,旧代码
                # 只撞这句「理论上到不了」的警告)。soft=1 行,读面默认不数;
                # 写账失败只打警告,不碰调度状态机。rebuild-only 车道在上方
                # 分支收口,到不了这里,不误记(设计明确不算失败)。
                try:
                    _alerts.record_failure(
                        name, "download", at=now, error_code="download",
                        error_text="task done but data file not rewritten "
                                   "(download skipped or no-op)",
                        task_id=task_id, soft=True)
                except Exception:
                    logger.warning("failure ledger write failed for %s", name,
                                   exc_info=True)
            self._last_task.pop(name, None)
            self._baseline_mtime.pop(name, None)
            return

    def _escalate_backoff(self, name: str, now: float, kind: str = "",
                          error: str = "") -> None:
        """Bump the failure ladder: 1h, 2h, 4h, 8h, 12h (cap). Shared by the
        real-failure path and the done-but-partial path (spec §2.3).

        kind(2026-10-17 用户裁定:告警分报下载/构建失败)+ 双计数(裁定修):
        fail_count = 任意类连败总数,kind 切换**不**重置——≥2 告警条件、
        恢复判定(只有真成功才清,与改前逐位同)与退避计时梯全由总数驱动
        (kind 中途切换 ≠ 成功,不得下假「已恢复」);kind_count = 逐 kind
        连败数,切换重归 1——只驱动告警文案 ×N(报什么就像什么,×N 逐
        kind 真实)。next_attempt 落梯公式不变(按总数)。

        error(#371:源告警带失败原因):当次失败 task 的 error 尾摘,
        随梯子存入 _Backoff.error 供快照/告警渲染;每次升级覆盖为当次
        原因,成功路径 pop 整项即清空。"""
        b = self._backoff.get(name)
        same_kind = b is not None and b.kind == kind
        fail_count = (b.fail_count + 1) if b is not None else 1
        kind_count = (b.kind_count + 1) if same_kind else 1
        idx = min(fail_count, len(_BACKOFF_SECONDS)) - 1
        self._backoff[name] = _Backoff(
            fail_count=fail_count, next_attempt=now + _BACKOFF_SECONDS[idx],
            kind=kind, kind_count=kind_count, error=error)

    def _task_error_tail(self, task_id: str) -> str:
        """当次失败 task 的 error 尾摘(#371):空白折叠成单空格(stderr 尾
        含换行,告警体按行 join 不得炸行)+ 截 200 字;task 无/非 failed
        (成功/partial/取消路径)→ ""。取数走 manager 既有按 id 查询面
        (task_error),不新起进程不翻日志。"""
        err = self._manager.task_error(task_id) or ""
        return " ".join(err.split())[:200]

    def _partial_error_tail(self, source) -> str:
        """#880:done-但-部分失败的告警原因——一句话定位坏的是哪一家
        (「InterServer: HTTP Error 403: Forbidden」形;无错误尾摘的家
        只报名)。done 任务的 task_error 恒空(_tasks.task_error 对 done
        返回 None),家名/尾摘只能从源对象的部分失败信号取:
        _partial_failure_of(名清单)+ last_partial_errors(名 → 尾摘,
        每轮 download 重写)。#880 修批(P2-5):多家拼接后整体守 200 字
        预算(同 _task_error_tail 式——告警行不炸行,_alerts 侧存 200 字
        的注释对齐):超预算时每家尾摘收小预算 _PARTIAL_TAIL_BUDGET 重拼
        (家名恒保留),仍装不下的家缀「等 N 家」点名——不让后面的家被
        整体截断无声丢失。"""
        names = self._partial_failure_of(source) or []
        errors = getattr(source, "last_partial_errors", None) or {}

        def _part(n, budget):
            tail = " ".join(str(errors.get(n, "")).split())[:budget]
            return f"{n}: {tail}" if tail else str(n)

        parts = [_part(n, 200) for n in names]   # 单家/少数家:每家全预算
        if len("; ".join(parts)) <= 200:
            return "; ".join(parts)
        small = [_part(n, _PARTIAL_TAIL_BUDGET) for n in names]
        out: list[str] = []
        used = 0
        for p in small:
            add = len(p) + (2 if out else 0)     # "; " 分隔符
            if used + add > 200 - 10:            # 留「; 等 N 家」位
                return "; ".join(out) + f"; 等 {len(small) - len(out)} 家"
            out.append(p)
            used += add
        return "; ".join(small)

    @staticmethod
    def _partial_failure_of(source) -> Optional[list]:
        """Partial-tolerance signal (cloud_ranges): download() records the
        feeds that failed in `last_partial_failure`. Non-empty → the source
        is not healthy despite a fresh dir mtime. Sources without the attr
        (legacy/custom sources) report None — scheduling unchanged."""
        return getattr(source, "last_partial_failure", None) or None

    @staticmethod
    def _data_files_or_legacy(source) -> list:
        """内容输入集(#501 起指纹用,#509 起修改时间同走这份):有
        _data_files() 钩子的源返回钩子声明的清单;无钩子的自定义源/
        测试桩退回旧口径——_path 是文件 → [文件],是目录 → 目录内全部
        普通文件(暂存件照吃,旧行为原样);_path 缺失或列目录失败 →
        [](两个消费面算空集同为「算不出」:newest_mtime → None、
        content_fingerprint → None)。_data_files() 抛异常 → 记 warning
        (带源名与异常类型)后退回旧口径,输入集不因钩子故障硬丢。
        清单里出现目录(目录型 _path 不覆写钩子时,基类默认返回的就是
        目录自己)→ 记 warning(带源名与目录项)后退回旧口径:「有钩子」
        ≠「清单可信」,拿目录自身 mtime 当内容新鲜度会回到 #465 卡16
        的「46 天误报」(#509 评审记一笔 8)。
        """
        from pathlib import Path
        data_files = getattr(source, "_data_files", None)
        if data_files is not None:
            try:
                declared = list(data_files())
                dir_items = [str(f) for f in declared if Path(f).is_dir()]
                if not dir_items:
                    return declared
                logger.warning(
                    "scheduler: _data_files() for %s lists directory "
                    "item(s) [%s]; falling back to legacy path listing",
                    getattr(source, "name", "?"), ", ".join(dir_items))
            except Exception as e:      # 钩子故障不丢记账:退回旧口径
                logger.warning(
                    "scheduler: _data_files() failed for %s (%s); "
                    "falling back to legacy path listing",
                    getattr(source, "name", "?"), type(e).__name__)
        p = getattr(source, "_path", None)
        if p is None:
            return []
        path = Path(p)
        try:
            if path.is_dir():
                return [c for c in path.iterdir() if c.is_file()]
            return [path]
        except OSError:
            return []

    @staticmethod
    def _content_fingerprint_of(source) -> Optional[str]:
        """#467:源数据文件字节指纹;经 observe_update 的 content_hash_of 延迟
        调用,只在落新事件时进本函数(平时扫描不算指纹,零开销)。

        输入集 = _data_files_or_legacy(#501,还 #465 卡16 的挂账;#509
        起 _read_mtime 同走这份输入集):有 _data_files() 钩子的源走
        钩子返回的声明清单——与 health()、/api/sources 的 content_age_h
        同一输入集,下载暂存件(.dl、.dl.tmp、cn_isp 的 .tmp)不再混进
        指纹。#455 评审 R-2 的窗口两半都已关(对有 _data_files() 覆写
        的源;钩子抛异常退回旧口径时,对那一个源重新打开,有 warning):
        「暂存件进指纹」这一半 #501 关了;「扫描落在下载途中多记一条」
        那一半 #509 关了(_read_mtime 不再看暂存件,那条假事件不再产生;
        存量库历史区间的读数仍按 _alerts.py 头注的读数注意②剔除)。无钩子的自定义
        源/测试桩退回旧口径:_path 是文件 → 单文件;是目录 → 目录内
        文件列表(排序由 _alerts.content_fingerprint 内部做,这里不排)。
        _path 缺失、列目录失败、目录空 → None(指纹列落 NULL,事件照记)。

        缺席裁决(#501 主会话定):声明清单里任一文件不存在 → 整次指纹
        None——None 在读数时按「不可比」剔除,永远不会被算成「没变」
        (宁少算,哲学 2:算不出可比指纹就不硬造);缺席经
        _alerts.content_fingerprint 的 OSError 规则落 None(任一文件读
        不了/列表为空同为 None),不在此处另立一份缺席判定。

        _data_files() 调用抛异常 → 退回旧口径并记 warning(带源名与
        异常类型),指纹不因钩子故障硬丢。
        """
        return _alerts.content_fingerprint(
            RefreshScheduler._data_files_or_legacy(source))

    @staticmethod
    def _content_size_of(source) -> Optional[int]:
        """#1677:源数据文件字节合计(纯 stat,不读内容;随 size_of 延迟
        传入 observe_update,只在落新事件时取一次)。输入集与指纹同走
        _data_files_or_legacy(#501),合计口径 = 压缩后落盘字节(设计件
        §2 已知局限:压缩件重打包会变字节,与指纹同一口径,不另设);
        任一文件 stat 不了(OSError)或清单为空 → None(列落 NULL,
        宁少算)。"""
        files = RefreshScheduler._data_files_or_legacy(source)
        if not files:
            return None
        total = 0
        try:
            from pathlib import Path
            for p in files:
                total += Path(p).stat().st_size
        except OSError:
            return None
        return total

    @staticmethod
    def _read_mtime(source) -> Optional[float]:
        """内容修改时间:更新账本水位(#455)、slot 到期(scan)、告警
        content_age_h、超龄探测器(ops_detectors)的共同信号源。

        #509:目录分支的输入集与 _content_fingerprint_of 同走
        _data_files_or_legacy——有 _data_files() 钩子的源取声明清单的
        最新 mtime,下载暂存件(.dl、.dl.tmp、cn_isp 的 .tmp)不再被
        当成「源刚更新过」。清单里的文件全都不存在 → 返回 None:和
        「下载失败的残缺」同一处理(None = 立即到期,见 scan() 的 slot
        注释)——声明文件全缺席 = 完整性未恢复,宁可立即重抓,也不拿
        暂存件的「刚写入」冒充内容新鲜度(暂存件一出现就算更新过、被
        改名或清掉 mtime 又变回去,_reconcile 会把这种波动误判成下载
        落地,即 #455 评审 R-2 窗口的成因)。无钩子源退回旧口径(目录
        内全部普通文件取最新);_path 是文件的源完全不变(直接 stat
        的 mtime,与指纹的 [_path] 输入集天然一致)。
        """
        from pathlib import Path
        import stat as _stat
        p = getattr(source, "_path", None)
        if p is None:
            return None
        try:
            st = Path(p).stat()
            if _stat.S_ISDIR(st.st_mode):
                # 目录型源(cn_isp isp/、cloud_ranges/):内容 mtime = 数据
                # 文件清单里最新的。重写文件不改目录 mtime(线上实证:isp/
                # 目录停在首建日 08-18,文件当天 10-03 刚刷新),只看目录
                # 会把新鲜多 feed 源误判 46 天过期。#465 卡16:取最大收
                # _freshness 单源点;#509:输入集改走声明清单(暂存件
                # 不参与;清单全缺席 → None,裁决见 docstring)。
                from ._sources import _freshness
                return _freshness.newest_mtime(
                    RefreshScheduler._data_files_or_legacy(source))
            return st.st_mtime
        except OSError:
            return None


def _iso(ts: Optional[float]) -> Optional[str]:
    if ts is None:
        return None
    return time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(ts))
