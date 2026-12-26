"""「一个源的数据文件有多新」的唯一算法源(#465 卡16,伞票 #451)。

第四轮架构评审卡16(文档仓 reviews/2026-11-25-architecture-review-round4.md
第 16 张卡):这段算法此前抄在 12 处——基类 SourceBase.health() 一份、
单文件覆写两份(caida_asorg/insightflare_asn_blocklist)、多文件「取最新
mtime」四份(blocklist_de/echelon/cn_isp/firehol)、逐家 FeedHealth 三份
(rir_abuse/rir_delegated/cloud_ranges)、调度器 _scheduler._read_mtime 与
_registry 的 source_info 的 content_age_h 两处各算各的,其中注册表一处已和
health() 漂移(目录型源取到目录自身 mtime;调度器早就取目录内最新文件,
未漂)。本模块只放函数、不依赖任何源类:
源侧只声明数据文件清单(SourceBase._data_files 钩子),算法统一走这里。

#2054 卡7 起本文件还是「过期 / 冻结 / 超龄三种判定的唯一拼装处」:
Observation / Verdict 两个只读对象 + observe 系取数函数 + judge。调用方
五个——_ops_autoclose.stale_free_sources、_ops_detectors.run_staleness_detector、
_alerts.evaluate、_scheduler.RefreshScheduler.scan 的告警快照块、
_registry.Registry.source_info——已接三处(前三个);扫描快照与
source_info 随 PR-2 接上;收拢范围裁决 #2054 Q6(页面秒级线、完整性、
排期三类不收)。

行为契约(与 2026-11-26 master 02006a69 的旧实现逐字对齐;工单验收:
health() 改前改后逐源逐字段相同):
- convention 4(全文自 _base.py health() 迁入):staleness 跟 DATA FILE
  的 mtime,不跟内存 _loaded_at——load_db 前它为 0,跟内存值会逼每次
  重启都重下载。
- freshness:一个存在的文件都没有 → (None, True);否则 (最新 mtime 的
  UTC 串, now - 最新 mtime > stale_days*86400)。mtime 恰为 0 时
  last_updated 沿用旧基类 ``if file_mtime else None`` 的口径出 None
  (is_stale 同旧体照算)——仅 mtime==0 边界与「无文件」结果重合,
  保真不动;该口径与 feed_health 路径的旧体(rir_* 系,无 0 特例)在
  mtime==0 处差一档(mtime==0 即 1970-01-01T00:00:00Z 整,做得到——
  os.utime(p, (0, 0)) 或解包带零时间戳的 tar 成员——但本仓的下载和
  解包路径不产生修改时间为 0 的文件),不改旧语义。
- feed_health:文件缺失 → (None, True);存在 → 按各自停更线判。
"""
import dataclasses
import time
from pathlib import Path

from .._types import FeedHealth

_ISO_FMT = "%Y-%m-%dT%H:%M:%SZ"


def newest_mtime(paths) -> float | None:
    """paths(可迭代)里存在的文件的 mtime 取最大;一个都不存在 → None。

    调度器目录分支对 OSError 自有 try/except(保持原位),本函数不吞。
    """
    mtimes = [Path(p).stat().st_mtime for p in paths if Path(p).exists()]
    return max(mtimes) if mtimes else None


def freshness(paths, *, stale_days: int, now: float | None = None,
              min_window_s: float = 0) -> tuple[str | None, bool]:
    """(last_updated, is_stale)。规则与旧 SourceBase.health() 逐字一致,
    见模块 docstring 的行为契约。

    min_window_s(#1169):过期判定窗口取 max(stale_days*86400,
    min_window_s)。声明刷新周期的源由 health() 传 2×声明周期——漏掉
    一整轮刷新才算过期;传 0(缺省)= 旧口径不变。"""
    if now is None:
        now = time.time()
    m = newest_mtime(paths)
    if m is None:
        return None, True
    last_updated = time.strftime(_ISO_FMT, time.gmtime(m)) if m else None
    return last_updated, now - m > max(stale_days * 86400, min_window_s)


def feed_health(specs, *, now: float | None = None) -> list[FeedHealth]:
    """specs 每项 (名字, 路径, 停更天数) → FeedHealth 列表(顺序保持)。

    逐家规则与 rir_abuse/rir_delegated/cloud_ranges 旧体一致(rir_* 用
    源级 stale_days,cloud_ranges 查 _FEEDS 表);缺文件 → last_updated
    None / is_stale True。源级裁决(任一家过期或无文件 → 源级过期;
    last_updated = 最新文件)留在各源 health(),此处不越权。
    """
    if now is None:
        now = time.time()
    feeds = []
    for name, path, stale_days in specs:
        last_updated, is_stale = freshness(
            [path], stale_days=stale_days, now=now)
        feeds.append(FeedHealth(
            name=name, last_updated=last_updated, is_stale=is_stale))
    return feeds


# ── #2054 卡7:过期 / 冻结 / 超龄三种判定的唯一拼装处 ──
# 调用方(收拢目标,#2054 Q6,在 U2–U6 逐个接上):
#   _ops_autoclose.stale_free_sources、_ops_detectors.run_staleness_detector、
#   _alerts.evaluate、_scheduler.RefreshScheduler.scan 的告警快照块、
#   _registry.Registry.source_info。
# 页面秒级线(SourceBase.health 调本模块 freshness)、完整性、排期三类
# 不收(裁决 Q6)。

# 超龄系数:内容年龄 > 2× 刷新周期(spec #152 §2)。从 _ops_detectors.py
# 搬来,数值不变。
STALENESS_FACTOR = 2


@dataclasses.dataclass(frozen=True)
class Observation:
    """一次观察到的全部原始读数;调用方只读(frozen,改字段即抛)。

    取数拆两半(observe_interval / observe_content_state)的理由:五个
    调用方从库里读的东西并不一样——探测器只读文件;自动关闭和 evaluate
    只读实测节奏(evaluate 的内容未变状态是扫描铺好放在快照里带过来的);
    扫描快照块和 source_info 两样都读。observe_history 是两者先后做一遍,
    每个调用方只读它今天读的那几样。
    """

    name: str
    now: float
    stale_days: int                      # int(getattr(source, "stale_days", 7) or 7)
    declared_period_h: int | None        # refresh_period_h 原值;没声明 = None(不换算)
    content_stall_days: float | None     # 源属性 content_stall_days 的原值
    mtime: float | None                  # 内容修改时间;没有数据文件 = None
    age_h: float | None                  # (now - mtime) / 3600.0;没有数据文件 = None
    observed_h: float | None = None      # 实测节奏(observe_interval 填)
    unchanged_h: float | None = None     # 内容未变时长(observe_content_state 填)
    same_fetches: int = 0                # 同一份字节连续拉到几次(observe_content_state 填)

    @classmethod
    def from_snapshot(cls, snap: dict, now: float) -> "Observation":
        """从调度快照造 Observation(_alerts.evaluate 用,U5 接)。

        键名与缺省值逐个对齐 evaluate 今天的 .get(...):stale_days 取
        原值不做 int 转换;快照没有修改时间,mtime 恒 None。
        """
        return cls(
            name=snap["name"],
            now=now,
            stale_days=snap["stale_days"],
            declared_period_h=snap.get("refresh_period_h"),
            content_stall_days=snap.get("content_stall_days"),
            mtime=None,
            age_h=snap.get("content_age_h"),
            unchanged_h=snap.get("content_unchanged_h"),
            same_fetches=snap.get("content_same_fetches", 0),
        )


@dataclasses.dataclass(frozen=True)
class Verdict:
    """judge 的判定结果;调用方只读。"""

    period_h: float                  # 有效周期(小时)= _period_of(...)/3600.0
    alert_line_h: float              # 告警线(小时)
    past_alert_line: bool            # 内容年龄 > 告警线;无文件 = True(从未更新)
    frozen_line_h: float             # 冻结线(小时)
    frozen: bool                     # 未变时长 > 冻结线 且连续同字节 ≥ 2 次
    past_detector_line: bool | None  # 年龄 > 2×有效周期(按秒比);无文件 = None


def observe(source, now: float) -> Observation:
    """只碰文件系统和源属性,不查库,不抛(读不到文件 → mtime None)。

    每轮扫描都跑的探测器用它不多花库读;要「实测节奏」再走
    observe_interval,要「内容未变状态」再走 observe_content_state,
    两样都要走 observe_history。
    """
    from .._scheduler import RefreshScheduler
    mtime = RefreshScheduler._read_mtime(source)
    return Observation(
        name=source.name,
        now=now,
        stale_days=int(getattr(source, "stale_days", 7) or 7),
        declared_period_h=getattr(source, "refresh_period_h", None),
        content_stall_days=getattr(source, "content_stall_days", None),
        mtime=mtime,
        age_h=None if mtime is None else (now - mtime) / 3600.0,
    )


def observe_interval(obs: Observation) -> Observation:
    """只补一样库里的证据:实测节奏。不碰内容未变状态,不吞异常。"""
    from .. import _alerts
    return dataclasses.replace(
        obs,
        observed_h=_alerts.observed_interval_h(
            obs.name, obs.now, min_interval_s=obs.stale_days * 86400 / 4),
    )


def observe_content_state(obs: Observation) -> Observation:
    """只补另一样库里的证据:内容未变了多久、同字节连续几次。不碰实测
    节奏,不吞异常(content_status 自己对读失败回 (None, 0),原样传出)。"""
    from .. import _alerts
    unchanged_h, same_fetches = _alerts.content_status(obs.name, obs.now)
    return dataclasses.replace(obs, unchanged_h=unchanged_h,
                               same_fetches=same_fetches)


def observe_history(obs: Observation) -> Observation:
    """两样库证据都补;调用方自己决定库读失败怎么办。"""
    return observe_interval(observe_content_state(obs))


def judge(obs: Observation) -> Verdict:
    """纯算术,只收一个 Observation;不查库、不读文件。

    三条线的特例(设计件 design-card7-freshness.md §4 第 9/12/13 条):
    ① 没有数据文件的源——过期判定算旧(past_alert_line=True,「从未
    更新」)、超龄探测器不产条目(past_detector_line=None)、排期侧是
    立即到期,但那是 _scheduler 的事,不在这里;② #1747:自动关闭这边
    曾把换算后的周期当声明周期传进告警线,14 个未声明源的自动关闭线
    被放宽一倍——所以这里周期只有一个输入字段 declared_period_h(源
    属性原值,不换算);③ refresh_exempt(表即代码源)不在这里处理,
    各调用方自己跳过。
    """
    from .. import _alerts
    from .._scheduler import _period_of
    period_s = _period_of(obs.stale_days, obs.declared_period_h)
    alert_line_h = _alerts.stall_threshold_h(
        obs.stale_days, obs.observed_h, obs.declared_period_h)
    frozen_line_h = _alerts.content_stall_threshold_h(
        obs.stale_days, obs.declared_period_h, obs.content_stall_days)
    return Verdict(
        period_h=period_s / 3600.0,
        alert_line_h=alert_line_h,
        past_alert_line=obs.age_h is None or obs.age_h > alert_line_h,
        frozen_line_h=frozen_line_h,
        frozen=(obs.unchanged_h is not None and obs.same_fetches >= 2
                and obs.unchanged_h > frozen_line_h),
        past_detector_line=(None if obs.mtime is None
                            else (obs.now - obs.mtime)
                            > STALENESS_FACTOR * period_s),
    )
