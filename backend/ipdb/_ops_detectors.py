"""ops 确定性探测器(P1 §2,票 #154,spec #152 §2)。

零 LLM:两类确定性信号直接产待审条目(_ops_items.create_item),幂等与
复开链指复用 T1 条目库(dedup_key 语义键,同因在飞不双开),本模块不
重复实现。探测器本体不吞错(坏条目文件等显式报错沿 _ops_items 口径);
故障隔离在挂点的独立兜错(经 register_terminal_hook 注册的终态钩子在
_tasks._settle 的 try/except、
_scheduler.scan 的 on_scan try/except):探测面故障只 log,不反噬任务
状态机/调度行为。

- 下载失败探测器(make_download_fail_detector →
  register_terminal_hook):挂 UpdateManager 终态缝(_settle 收口)而非轮询——spec #152 验收要求
  「停用真源 → 失败条目即时出现」,事件驱动是唯一直达路径;轮询面
  (snapshot)的终态任务会被同源再入队清扫,且同一失败任务跨扫描重复
  计数。只读消费 to_dict() 快照,范围裁记:
  * 只认 error_code=="download"(下载相位失败):探测器名与可逆动作
    建议 retry_download 只对下载失败成立;rebuild/source_not_found 归
    既有告警面(_alerts 分报构建失败),宁少算勿多算(spec §2 名
    「下载失败探测器」);
  * source=="ops"(ops 轮伪源)跳过:ops 任务不经 _settle(驱动方是
    轮次线程),此为防御性守卫——伪源失败归轮次信封面,不产数据源条目;
  * 连续失败计数自持(任务对象无此状态):error_code=download 计入,
    done 清零,failed(rebuild)= 下载已落地亦清零,cancelled 无证据
    不动(无证据即无话)。进程内状态,重启归零——重启后首次失败重计 1,
    幂等由条目库兜(同因在飞不双开),不虚增;
  * done-但-部分失败(#880,聚合源多 feed:整体 done 但 last_partial_
    failure 非空,快照键 partial_failure/partial_errors):每错误族产一
    条 medium 待审(同族同因去重按条目库既有规则)——severity 恒 medium,
    不进整源连败计数。恢复语义(#880 修批 P2-3):source_recovered 带
    keep_keys=本轮错误族——本轮族键不关(坏家还挂着不是恢复),同源
    其它族整源失败旧键照常「已恢复」;换族旧条目挂到整源全绿的 done
    才关(保守恢复语义,避免逐轮关+重开把即时族告警重推成刷屏);
  * 已知边界(#880 修批 P2-2,写明不改):整源失败与 partial 共用
    dedup 键 (source, download, family)——同族 partial 条目在飞时,
    整源失败不另开 high 条目、也不重推(条目库在飞不双开 + 已推键
    永不重发);经典告警行(_alerts 连败 ≥2)照报,高危语义由经典
    告警承担,不由条目库重复承担;
  * severity:连续≥3 high / 其余 medium(票 #154;本值 3 未随 #371
    把 _alerts._FAIL_COUNT 下调到 2 一起调——#371 只留了「待下次 ops
    票订正」,探测器常量是否跟随从未裁过,#1727 把「独立口径」改回
    待裁表述,不把没裁过的事写成事实)。在飞条目不升级改写(T1 无此 API,severity
    是产条时快照):升级沿复开链实现——人审处置终态后同因再犯,新条目
    按当次连败数定级,证据不灭失;
  * error_signature = 错误族(闭集,http_401/403 单列——与探测降噪刀一
    的「需令牌·正常」同口径;认不出归 error_code 兜底):同族失败同因
    去重,换族 = 新事实开新条目。

- 超龄探测器(run_staleness_detector → RefreshScheduler.on_scan):内容
  年龄 > 2× 刷新周期 → 产条(spec §2「45h/12h 实证案例」:日更源内容
  45h 旧,> 2×12h 应产条,而告警面阈值 max(stale_days×24, observed×4)
  = 48h 拦不住——探测器补此细粒度空档)。取数、换算周期、2 倍线的比较
  都走 `_sources/_freshness`(`observe` + `judge`);没有数据文件不产条目。
  恰 2× 不产(严格大于)。
  挂 scheduler 扫描尾:扫描节律即探测节律,源清单就地取。无数据文件
  (mtime None)不产:无内容年龄证据,冷启动/首拉未成不是超龄(拉不到
  的因归下载失败探测器;无证据≠清白,但也无证据即无话)。
"""

import logging
import threading
import time
from pathlib import Path

from . import _ops_items
from ._fail_classify import classify_failure as _classify_failure

logger = logging.getLogger(__name__)

# severity 门线:连续失败 ≥3 → high(票 #154;本值 3 未随 #371 把
# _alerts._FAIL_COUNT 下调到 2 一起调,是否跟随待裁——#1727 订正注释)
DOWNLOAD_FAIL_HIGH_THRESHOLD = 3
# cause_group 闭集词表(冻结于 T2,票 #154):真源 = spec #152 §2 的两类
# 确定性探测器——下载失败/内容超龄;_ops_items 存储层只保证非空不校验
# 闭集,新组须经 spec 裁决入此表,不许调用点散写字面。
CAUSE_GROUPS = ("download_failure", "staleness", "redundancy", "capacity")
CAUSE_DOWNLOAD_FAILURE, CAUSE_STALENESS, CAUSE_REDUNDANCY, CAUSE_CAPACITY = CAUSE_GROUPS
# capacity(#2221 T35,所有者裁 R18:入闭集词表,rulings-2027-01-01-2307):
# 盘账本探测器专用——数据目录对 60 GB 线的占用;不进
# _ops_autoclose.AUTO_CLOSE_CAUSE_GROUPS(只报,人裁终局)。名字取 capacity
# 的理由(任务书 T35 §8):复用 staleness 语义错且会被自动关;disk 太窄,
# 内存线以后要再加一组。别处复用仍走 spec 裁决;裁定变动只改这一处常量。
# redundancy(#2176,父票 #2150 乙2):独占率准入探针产条专用——
# 不进 _ops_autoclose.AUTO_CLOSE_CAUSE_GROUPS(所有者裁:redundancy
# 不进自动关,条目只能人裁关),探测与产条见 _admission_probe。
# 下载失败 error_signature 兜底族(= 任务失败分类码 error_code 本身)
_FALLBACK_FAMILY = "download"
# (_HTTP_STATUS_RE 已删:#1564 评审 P2-6——HTTP 族归类收口到
# _fail_classify 后,本文件那份再无引用,死常量不留。)


def _error_family(error_code, error_text) -> str:
    """错误文本 → 错误族闭集(宁少算勿多算:认不出的归 error_code 兜底)。

    #1564 起改为委托 _fail_classify.classify_failure(七类闭集的唯一认法
    在 _fail_classify 一处);本函数保持旧签名与旧返回域(401/403/4xx/
    5xx/timeout/network/error_code 兼底)不动探测器行为——黄金行由
    test_ops_mirror_literals 钉住。闭集外的新类别(parse/disk/memory/other)
    兑回旧兜底口径。"""
    category, family = _classify_failure("download", None, error_code,
                                         error_text)
    if family is not None:
        return family
    if category in ("timeout", "network"):
        return category
    return error_code if error_code else _FALLBACK_FAMILY


# #1487(2026-12-19 所有者裁):「数据停更」尾巴按源分类选——caida_asorg 等
# geo_asn 源不投威胁票,写「威胁覆盖面收缩」名不副实;尾巴表与 JS 侧
# IMPACT_BY_BUCKET 同一套逐字文案(rulings-2026-12-19)。认不出的分类按 other。
STOP_UPDATE_TAILS = {
    "threat": "威胁覆盖面收缩",
    "geo_asn": "归属与路由信息可能过期",
    "asset": "基础设施角色信息可能过期",
    "other": "该源提供的信息可能过期",
}


def _default_category_of(name):
    """缺省分类查询:注册表共享表(build_default_registry 灌装);认不出 = other。"""
    from ._registry import SOURCE_CATEGORIES
    return SOURCE_CATEGORIES.get(name, "other")


def _utc_now_iso() -> str:
    return time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())


def _create_partial_items(source: str, failed: list, errors) -> None:
    """#880:done-但-部分失败 → 每错误族一条 medium 待审条目。

    failed = 任务快照 partial_failure(失败家名清单);errors = partial_
    errors(家名 → 错误尾摘,可缺省——尾摘缺的家错误族走 _error_family
    兜底族)。dedup 键 = (source, download, family),同一家同一族去重
    按条目库既有规则(在飞不双开);severity 恒 medium,不进整源连败
    计数(高危票留给整源失败,票面原文)。通知链挂点与整源失败同式。
    """
    errors = errors if isinstance(errors, dict) else {}
    fams: dict[str, list[str]] = {}
    for feed in failed:
        fam = _error_family("download", str(errors.get(feed) or ""))
        fams.setdefault(fam, []).append(feed)
    from . import _ops_notify
    for fam, feeds in sorted(fams.items()):
        res = _ops_items.create_item(
            source=source,
            probe_class="download",
            error_signature=fam,
            action="retry_download",
            args={"source": source},
            evidence={
                "partial_feeds": feeds,
                "errors": {f: str(errors.get(f) or "")[:200] for f in feeds},
                "error_family": fam,
                "observed_at": _utc_now_iso(),
            },
            impact=f"{source} 部分 feed 停拉,该类证据覆盖面收缩",
            rollback="重新触发下载即可恢复;无不可逆变更",
            severity="medium",   # #880:恒 medium,高危票留给整源失败
            cause_group=CAUSE_DOWNLOAD_FAILURE,
            summary=(
                f"# 待审:源 {source} 部分 feed 下载失败({', '.join(feeds)})\n\n"
                f"错误族 {fam};整源下载未挂,不计整源连败。"
                f"失败家与错误尾摘见 evidence。\n"
            ),
        )
        _ops_notify.item_created(res, {
            "dedup_key": {"source": source, "probe_class": "download",
                          "error_signature": fam}})


def make_download_fail_detector(category_of=None):
    """下载失败探测器(线程安全可调用,经 register_terminal_hook 注册)。

    入参 = task.to_dict() 只读快照(state/source/error/error_code)。
    产条参数面见模块头裁记;连败计数是本闭包状态(每 manager 一实例,
    测试自建实例互不串)。
    category_of:源名 → 分类(threat/geo_asn/asset/other)显式注入缝
    (#1487;缺省才读注册表共享表,测试不依赖真实注册表)。
    """
    cat_of = category_of or _default_category_of
    lock = threading.Lock()
    streaks: dict[str, int] = {}   # source → 连续下载失败数
    # #1564(design §5.2):连败数持久化 —— 首次失败从持久账播种
    # (重启不归零,部署后不再先出假「已恢复」再重新告警,R8);本轮
    # 进程内的后续失败仍内存递增(与旧行为逐位同;_settle 先落账再调
    # 钩子,账读数含当次失败);done 清内存项(账读数口径:成功后有
    # update_events 新行,下次播种自然变小)。
    # #1714 裁①+⑤(2026-12-21):播种只数「整源下载失败」行
    # (whole_download_only)——这是下载失败探测器,建库行与逐清单行不
    # 撑下载连败(生产判例 smet_nrd 2026-12-20:两次建库停顿 + 首次下载
    # 失败被记成连败 3、severity=high,直接跳档)。
    def _next_streak(source: str) -> int:
        from . import _alerts
        with lock:
            if source in streaks:
                streaks[source] += 1
            else:
                try:
                    base = _alerts.consecutive_failures(
                        source, whole_download_only=True)
                except Exception:
                    base = 0
                streaks[source] = max(1, base)
            return streaks[source]

    def on_task_terminal(task: dict) -> None:
        if not isinstance(task, dict):
            return
        source = task.get("source")
        state = task.get("state")
        if not isinstance(source, str) or not source:
            return
        if state == "done":
            with lock:
                streaks.pop(source, None)   # 成功清连败(_alerts 恢复判定同律)
            partial = task.get("partial_failure")
            if isinstance(partial, list) and partial:
                # #880:done-但-部分失败(聚合源多 feed,整源下载没挂)→
                # 每错误族一条 medium;恢复定点化(#880 修批 P2-3):
                # source_recovered 带 keep_keys=本轮族,本轮族键不关,
                # 其它族整源失败键照关(详见模块头裁记)。
                errors = task.get("partial_errors")
                errors = errors if isinstance(errors, dict) else {}
                fams = {_error_family("download", str(errors.get(f) or ""))
                        for f in partial}
                _create_partial_items(source, partial, errors)
                from . import _ops_notify   # #741:done → 定点恢复挂点
                _ops_notify.source_recovered(source, keep_keys=fams)
                return
            from . import _ops_notify   # #741:done → 该源 detector 键推恢复并关
            _ops_notify.source_recovered(source)
            return
        if state != "failed":
            return                           # cancelled:无证据不动
        if source == "ops":
            return                           # ops 轮伪源(防御性,见模块头)
        error_code = task.get("error_code")
        if error_code != "download":
            with lock:
                streaks.pop(source, None)   # rebuild 等:下载已落地,连败断
            return
        streak = _next_streak(source)
        error_text = str(task.get("error") or "")
        family = _error_family(error_code, error_text)
        res = _ops_items.create_item(
            source=source,
            probe_class="download",
            error_signature=family,
            action="retry_download",
            args={"source": source},
            evidence={
                "consecutive_failures": streak,
                "error_code": error_code,
                "error_family": family,
                "last_error": error_text[:300],
                "last_failed_at": _utc_now_iso(),
            },
            impact=f"{source} 数据停更,{STOP_UPDATE_TAILS.get(cat_of(source), STOP_UPDATE_TAILS['other'])}",  # #1487 尾巴按分类选
            rollback="重新触发下载即可恢复;无不可逆变更",
            severity=("high" if streak >= DOWNLOAD_FAIL_HIGH_THRESHOLD
                      else "medium"),
            cause_group=CAUSE_DOWNLOAD_FAILURE,
            summary=(
                f"# 待审:源 {source} 下载失败(连续 {streak} 轮)\n\n"
                f"末次错误({error_code}/{family}):{error_text[:300] or '(无消息)'}\n"
                f"建议动作 retry_download(可逆);失败画像与时间戳见 evidence。\n"
            ),
        )
        # 通知链挂点(#741):产条后喂编排面(缺 key 族即时文本,其余要裁类
        # 连续第 2 见推);编排面自身吞异常,产条主链路零影响
        from . import _ops_notify
        _ops_notify.item_created(res, {
            "dedup_key": {"source": source, "probe_class": "download",
                          "error_signature": family}})

    return on_task_terminal


def run_staleness_detector(sources, now=None) -> None:
    """超龄探测器(挂 RefreshScheduler.on_scan;测试可独立驱动)。

    sources = enabled offline source 对象集(读 name/stale_days/_path,
    与 scheduler/_alerts 同信号面);无 _path/文件不存在 → 跳过(见模块
    头裁记)。幂等由条目库保证:同因在飞不双开,每轮扫描重复调用零害。
    """
    if now is None:
        now = time.time()
    from ._sources import _freshness
    for source in sources:
        name = getattr(source, "name", None)
        if not isinstance(name, str) or not name:
            continue
        path = getattr(source, "_path", None)
        if not isinstance(path, (str, Path)):
            continue
        obs = _freshness.observe(source, now)     # 只读文件,不查库:每轮扫描都跑,不多加库读
        verdict = _freshness.judge(obs)
        if not verdict.past_detector_line:        # None = 没有数据文件 = 无内容年龄证据,不产
            continue
        stale_days = obs.stale_days
        age_h = obs.age_h
        period_h = verdict.period_h
        _ops_items.create_item(
            source=name,
            probe_class="staleness",
            error_signature="age_gt_2x_refresh",
            action="refresh_source",
            args={"source": name},
            evidence={
                "content_age_h": round(age_h, 2),
                "refresh_period_h": round(period_h, 2),
                "stale_days": stale_days,
                "observed_at": _utc_now_iso(),
            },
            impact=f"{name} 内容超龄,数据新鲜度与覆盖受损",
            rollback="刷新成功即自愈;无不可逆变更",
            severity="medium",
            cause_group=CAUSE_STALENESS,
            summary=(
                f"# 待审:源 {name} 内容超龄\n\n"
                f"内容年龄 {age_h:.1f}h > 2×刷新周期 {period_h:.1f}h"
                f"(stale_days={stale_days})。建议动作 refresh_source;"
                f"读数与观测时间见 evidence。\n"
            ),
        )


# 退役线(doc/SOURCE-ADMISSION.md §3.2:90 天,「机器能做的是把什么时候
# 该摆到所有者桌上写死」);测试不导入本常量,以独立字面钉住,防套套逻辑。
_RETIRE_LINE_DAYS = 90


def run_retire_line_detector(sources, now=None) -> None:
    """退役线探测器(#2157,父票 #2150;挂 RefreshScheduler.on_scan,
    与 run_staleness_detector 并排;测试可独立驱动)。

    只读 + 开条目,永不自动停用(测量建言,人裁终局;R1 所有者裁了先不开):
    对每个启用源查两条线——①content_state:当前内容首见距今 > 90 天且
    同一份字节连续拉到 ≥ 2 次(design-1677 frozen 前提 N ≥ 2 同款);
    ②alert_state 的 stale 行 active_since 距今 > 90 天。任一过线开
    retire_line 待审条目(建议动作 disable_source,由所有者点),走现成
    告警链 _ops_notify.item_created。读失败 = 未知 → 跳过不抛
    (content_status / condition_since 均 fail-soft,未知 ≠ 清白)。
    幂等由条目库保证:同 dedup_key 在飞不双开,每轮重复调用零害。
    """
    if now is None:
        now = time.time()
    from . import _alerts
    from . import _ops_notify
    for source in sources:
        name = getattr(source, "name", None)
        if not isinstance(name, str) or not name:
            continue
        stale_days = getattr(source, "stale_days", None)
        content_h, same_fetches = _alerts.content_status(name, now)
        stale_active_d = _alerts.condition_since(name, "stale", now)
        lines: list[tuple[str, dict]] = []
        if (content_h is not None and same_fetches >= 2
                and content_h / 24.0 > _RETIRE_LINE_DAYS):
            lines.append(("content_90d", {
                "content_days": round(content_h / 24.0, 2),
                "same_fetches": same_fetches,
                "stale_days": stale_days,
                "observed_at": _utc_now_iso(),
            }))
        if stale_active_d is not None and stale_active_d > _RETIRE_LINE_DAYS:
            lines.append(("stale_90d", {
                "stale_active_days": round(stale_active_d, 2),
                "stale_days": stale_days,
                "observed_at": _utc_now_iso(),
            }))
        for sig, evidence in lines:
            res = _ops_items.create_item(
                source=name,
                probe_class="retire_line",
                error_signature=sig,
                action="disable_source",
                args={"source": name},
                evidence=evidence,
                impact=f"{name} 停更超 {_RETIRE_LINE_DAYS} 天退役线,"
                       f"该类证据新鲜度存疑",
                rollback="重新启用即恢复;无不可逆变更",
                severity="high",
                cause_group=CAUSE_STALENESS,
                summary=(
                    f"# 待审:源 {name} 停更超 {_RETIRE_LINE_DAYS} 天退役线\n\n"
                    f"过线依据({sig})与两张账表读数见 evidence。建议动作"
                    f" disable_source,由所有者裁定;机器不自动停用。\n"
                ),
            )
            _ops_notify.item_created(res, {
                "dedup_key": {"source": name, "probe_class": "retire_line",
                              "error_signature": sig}})


# 盘账本探测器接缝常量(#2221 T35;设计 scale-1000 §8 的 60 GB 线):
# 伪源名照 ops 轮次伪源先例(source 要过 _ops_items._SOURCE_RE);
# 0.8 是提前量线(48 GiB),所有者要改只动 DISK_WARN_RATIO 一处。
DISK_PROBE_SOURCE = "disk_ledger"
DISK_PROBE_CLASS = "disk_usage"
DISK_WARN_RATIO = 0.8    # 占用 / 60 GB 线 ≥ 0.8 开 medium
DISK_OVER_RATIO = 1.0    # ≥ 1.0 开 high
# error_signature(字面 "data_gt_80pct" / "data_over_limit")刻意不按
# DISK_WARN_RATIO 派生(PR #2321 二审 OCR-2321-1):阈值进签名会换
# dedup_key,而 capacity 不进自动关——改一次阈值旧在飞条目永远关不掉、
# 还另开新条目。签名定死两字面,阈值独立调。


def run_disk_detector(*, ledger_fn=None, limit_bytes=None):
    """盘账本探测器(设计 §8,只报):数据目录已分配字节 / 60 GB 线
    ≥ DISK_WARN_RATIO 开 medium 条目,≥ DISK_OVER_RATIO 开 high 条目;
    线下 = 无证据不发声(回 None)。只读 + 开条目,永不自动删(测量建言,
    人裁终局)。ledger_fn 是测试缝(缺省 _disk_ledger.ledger);limit_bytes
    缺省走账本自己的 60 GB。幂等由条目库保证:同因在飞不双开。
    返回 create_item 的结果;没开条目回 None。

    账本量不全(r1 评审 P1,T34 契约 complete=false):过线照开条目,但
    evidence 带 complete / unmeasured_count、summary 标注「占用是下界」
    (原语 2:无证据 ≠ 清白);线下不开条目(无证据即无话)但不静默,
    打 warning 留痕。r1 评审顺手(OCR-2321-2):过线时 impact 写「已超」,
    不写负余量。now 死形参已删(OCR-2321-1):observed_at 走
    _utc_now_iso(),与另两个探测器签名对齐不构成留参理由。

    与 _alerts.check_disk_free 的分工:那条量「数据目录所在盘」可用占比、
    走 webhook(每集 24h 至多一条),本条量「数据目录离自己的 60 GB 预算
    线多远、哪一类占的」、走待办条目,两条线互不重叠,并存不改。
    探测器自己不包 try:抛了由 _scheduler.scan() 的 on_scan 包底(与另两个
    探测器同一个主人)。条目证据带 ledger_seconds(本次量取墙钟):生产数据
    在机械盘上,冷 inode 的 stat 可能慢,上线后第一次读数补数;大了再议挪
    后台线程(候选,不在本票)。
    """
    from . import _disk_ledger
    from . import _ops_notify
    fn = ledger_fn if ledger_fn is not None else _disk_ledger.ledger
    t0 = time.perf_counter()
    reading = fn(limit_bytes=limit_bytes) if limit_bytes is not None else fn()
    ledger_seconds = round(time.perf_counter() - t0, 3)
    gaps = reading.get("unmeasured") or []
    n_gap = len(gaps)
    # complete 与 n_gap 同真源(PR #2321 二审 P3):缺省从 unmeasured 推,
    # 防「complete=false 而缺口 0 项」的两真源漂移。
    complete = reading.get("complete", not gaps)

    def _gap_path(p) -> str:
        # 生产里 gap 是 _disk_ledger.measure_dir 的 {"path","error"} 字典
        # (OCR-2321-1/2 已复现:str(字典) 会把整个 repr 塞进日志/证据);
        # 测试缝可能传纯字符串。
        return str(p.get("path", p)) if isinstance(p, dict) else str(p)
    ratio = reading["ratio"]
    if ratio < DISK_WARN_RATIO:
        if not complete:
            # 原语 2「无证据 ≠ 清白」:线下且量不全不静默,warning 留痕。
            # 路径带前 3 条(PR #2321 二审 P3):人要看是哪条量不到,
            # 不必重跑 T34;全量在 reading.unmeasured,不在此复制。
            logger.warning("盘账本量不全,余量未知(complete=false,缺口 %d 项:%s),"
                           "本轮不开条目", n_gap, ", ".join(map(_gap_path, gaps[:3])))
        return None
    over = ratio >= DISK_OVER_RATIO
    sig = "data_over_limit" if over else "data_gt_80pct"
    data_bytes = reading["bytes"]
    headroom = reading["headroom_bytes"]
    cats = reading["categories"]
    top3 = sorted(
        ((c, v["bytes"]) for c, v in cats.items() if v["bytes"] > 0),
        key=lambda x: (-x[1], x[0]))[:3]
    gib = lambda n: n / (1 << 30)  # noqa: E731  1 GiB = 1 << 30,写进 impact 保留 1 位
    top_cat, top_bytes = top3[0] if top3 else ("(空)", 0)
    residue = reading["residue"]
    res = _ops_items.create_item(
        source=DISK_PROBE_SOURCE,
        probe_class=DISK_PROBE_CLASS,
        error_signature=sig,
        action="review_disk_ledger",
        args={"ratio": round(ratio, 3), "headroom_bytes": headroom},
        evidence={
            "data_bytes": data_bytes,
            "limit_bytes": reading["limit_bytes"],
            "ratio": ratio,
            "headroom_bytes": headroom,
            "categories": cats,
            "residue": {"entries": residue["entries"],
                        "bytes": residue["bytes"], "top": residue["top"]},
            "fs_total_bytes": reading["fs_total_bytes"],
            "fs_used_bytes": reading["fs_used_bytes"],
            "fs_free_bytes": reading["fs_free_bytes"],
            "ledger_seconds": ledger_seconds,
            "observed_at": _utc_now_iso(),
            "complete": complete,
            "unmeasured_count": n_gap,
            # 前 5 条路径(照 residue.top 口径;证据不灭失,人可直读哪条缺口)
            "unmeasured_top": [_gap_path(p) for p in gaps[:5]],
        },
        impact=f"数据目录已分配 {gib(data_bytes):.1f} GiB,"
               + (f"已超 60 GB 线 {gib(-headroom):.1f} GiB" if over
                  else f"离 60 GB 线 {gib(headroom):.1f} GiB")
               + f";最大类别 {top_cat}({gib(top_bytes):.1f} GiB)"
               + (f"(账本有缺口 {n_gap} 项,下界)" if not complete else ""),
        rollback="探测器只读,无状态变更;清理由人按条目执行",
        severity="high" if over else "medium",
        cause_group=CAUSE_CAPACITY,
        summary=(
            f"# 待审:数据目录占用 {ratio:.0%} of 60 GB 线\n\n"
            + "".join(f"- {c}:{gib(b):.1f} GiB\n" for c, b in top3)
            + f"临时残留 {residue['entries']} 项({gib(residue['bytes']):.1f} GiB)。"
            + (f"账本有缺口 {n_gap} 项,占用是下界。" if not complete else "")
            + "清理顺序见设计 §8:① 临时残留与孤儿目录(段表清扫器 / 既有清扫器)"
            "② 超龄旧纪元(cleanup_stale)③ 镜像副本先出清单(T36);"
            "机器不自动删。\n"
        ),
    )
    _ops_notify.item_created(res, {
        "dedup_key": {"source": DISK_PROBE_SOURCE,
                      "probe_class": DISK_PROBE_CLASS,
                      "error_signature": sig}})
    return res
