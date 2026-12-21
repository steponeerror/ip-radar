"""#1218 运营告警治理:恢复对齐自动关单编排。

只编排不碰协议:恢复证据(源当前不 stale)复用 _alerts 的 staleness 数学,
连续健康轮次的计数原语在 _alerts.ops_health_streaks 表,判例/条目语义在
_ops_store/_ops_items/_ops_review,不重复实现。设计出处 =
docs/reports/2026-12-16-ops-nag/design-1218.md(工单 #1218):
- ①「一键关已恢复项」(design ②C):POST /api/ops/items/close-recovered 的
  编排本体。恢复证据口径 = 「该源当前不 stale」(设计稿原文)+ 该源在
  ops_alert_state 里没有任何在飞坏键(两产源任一scope还挂着坏键 = 未恢复,
  宁少算)。只关 active:snoozed 是人裁「继续观察」(decide watch),自动关
  不得覆盖人裁观察期(红线:人裁终局)。逐条落判例 agreed(自动动作也要
  可审计可翻案,design ②B「判例留痕」同律)。评审修批(2026-12-16,所有者
  Q7 裁;二轮修批改口径):只关 AUTO_CLOSE_CAUSE_GROUPS 两族条目;
  digest_ignore 是 refuted 的建议「动作」不是族(线上 refuted 条目形状 =
  action=digest_ignore + cause_group ∈ download_failure/staleness +
  severity=low,ops/pipeline-core/pipeline/steps.mjs:310/345),按动作
  过滤:action=digest_ignore 一律不碰(digest 归档不落判例,等所有者)。
  判例写明「未执行条目建议动作」
  (一键关只关单,不执行停用/刷新,免「同意停用」误导面)。
  已知限度(评审 P2 记一笔):恢复证据第二条腿(无在飞坏键)在恢复分支
  删键后基本不起作用,实际主要靠 stale 判定兜——方向是少关,接受。
- ②连续 N 轮健康自动关(design ②B):健康轮状态件轮转挂点
  (_ops_notify.after_round → round_health_tick)。N 可配置
  (IP_RADAR_OPS_AUTO_CLOSE_STREAK,缺省 3;设计稿建议 ≥2,缺省保守取 3;
  0 = 关闭自动关)。自动关面窄口径:只对 cause_group ∈
  {download_failure, staleness} 两族生效(两族才有「恢复」定义,设计稿
  ②B 原文),且 action=digest_ignore 的条目不碰(二轮修批:digest_ignore
  是 refuted 的动作字段不是族,线上 refuted 条目 cause_group 恰落这两族,
  只按族过滤永不生效)。守卫语义(#1243 乙案精确版,替代二轮修批的
  「整轮一刀切」近似):echo 轮仍整轮跳 tick(不 +1 不归零);
  suppressed>0 的轮不再一刀切——调用方 after_round 读同目录抑制工件
  (02-verify-suppressed.json),rule_id=in_flight 的源当坏键归零
  (实情 = 条目在飞还有未决问题,不是健康),规则命中的源照常计健康
  (规则命中 = 人裁已知噪音,不是源健康,是条目清理——按健康计数只是
  让计数面继续走,关单面窄口径与「当前无在飞坏键」两条腿照挡);
  抑制工件读不到时才整轮不计数(无证据不计数,方向是少关)。跟踪范围
  (#1486,所有者 2026-12-19 裁):round_health_tick 每轮把「状态不是
  done / dismissed 的条目」的源(_ops_items.list_items)一并传给
  bump_ops_health_rounds 计数——计数表建立之前就开着的条目、源此后一直
  健康的,照样计健康轮并到期自动关;观察期内只计数不碰条目。
- ③按源聚合读面 = aggregate_by_source(真源在 _ops_items,本模块不复制)。

失败语义与 _ops_review 同律:分步提交 + 幂等自愈,不吞不回滚——判例/状态
写一步落一步,重放经幂等面零重复副作用;错误显式上抛由路由分诊。
"""

import logging
import os
import time

from . import _alerts, _ops_items, _ops_store
from ._ops_review import _suggestion_line

logger = logging.getLogger(__name__)

# 连续健康轮次 N 的旋钮(缺省 3:健康轮一天 3 轮,连续 3 轮 ≈ 一整天无坏键;
# 设计稿建议 ≥2,但单轮缺席可能只是上游抽风,保守取 3;0 = 显式关闭自动关)。
AUTO_CLOSE_STREAK_ENV = "IP_RADAR_OPS_AUTO_CLOSE_STREAK"
AUTO_CLOSE_STREAK_DEFAULT = 3
# 自动关面窄口径(design ②B):两族才有「恢复」定义。
AUTO_CLOSE_CAUSE_GROUPS = frozenset({"download_failure", "staleness"})


def auto_close_streak(env: dict | None = None) -> int:
    """连续 N 轮健康自动关的 N(旋钮每次用到时现读,不 import 期读死;
    _warm.interval_hours / disk_free_threshold_pct 同律)。非整数/负数回落
    缺省并 warning(死值不替运维改语义);0 = 关闭自动关,照收。"""
    raw = (os.environ if env is None else env).get(AUTO_CLOSE_STREAK_ENV)
    if raw is None:
        return AUTO_CLOSE_STREAK_DEFAULT
    try:
        val = int(raw)
    except ValueError:
        logger.warning("%s=%r 非整数,回落缺省 %d",
                       AUTO_CLOSE_STREAK_ENV, raw, AUTO_CLOSE_STREAK_DEFAULT)
        return AUTO_CLOSE_STREAK_DEFAULT
    if val < 0:
        logger.warning("%s=%r 为负,回落缺省 %d",
                       AUTO_CLOSE_STREAK_ENV, raw, AUTO_CLOSE_STREAK_DEFAULT)
        return AUTO_CLOSE_STREAK_DEFAULT
    return val


def stale_free_sources(sources: set[str], now: float | None = None,
                       registry=None) -> set[str]:
    """恢复证据(design ②C 口径「该源当前不 stale」):输入源名集合,返回
    其中当前 staleness 未触发的源名子集。

    判定式与 _alerts.evaluate 的 _STALE 条件同数学(单源点 = _alerts 的
    observed_interval_h / stall_threshold_h,不复制阈值公式;#1703 回修
    后声明周期进第三参,封顶同口径);mtime 读法
    = RefreshScheduler._read_mtime(更新账本/告警/探测器共同信号源,#509
    声明清单口径,不复制)。禁用源不在 enabled_sources 里、refresh_exempt
    表即代码源无 staleness 证据、mtime None = 数据文件缺席(完整性未恢复,
    _read_mtime docstring)——三种都视为「无法证明健康」,不入集合
    (宁少算勿多算;无证据即无话)。registry = 测试缝(#615 纪律:显式
    参数注入,缺省 _registry.default,避免 monkeypatch 计数)。"""
    if registry is None:
        from . import _registry      # 惰性(_ops_review._execute_action 同律)
        registry = _registry.default
    from ._scheduler import RefreshScheduler
    now = time.time() if now is None else now
    healthy: set[str] = set()
    for source in registry.enabled_sources():
        name = source.name
        if name not in sources or getattr(source, "refresh_exempt", False):
            continue
        mtime = RefreshScheduler._read_mtime(source)
        if mtime is None:
            continue
        age_h = (now - mtime) / 3600.0
        observed = _alerts.observed_interval_h(
            name, now, min_interval_s=source.stale_days * 86400 / 4)
        # #1703 回修(facts-1747):声明周期传第三参,与 _alerts.evaluate
        # 同口径——否则声明源在 Lark 侧封 3×声明周期、自动关闭侧无界,
        # 会「Lark 正在报停更、工单却被自动关掉」。period 取源声明的
        # refresh_period_h 本身(未声明 = None,与 Lark 快照同口径;
        # #1747:回修时误传 _period_of(stale_days, 声明档位)/3600,
        # 未声明周期算出 stale_days×24、凭空多出 2×周期项,14 个
        # 未声明源的自动关闭线被放宽一倍,design-1747 §5)。
        period_h = getattr(source, "refresh_period_h", None)
        if age_h <= _alerts.stall_threshold_h(
                source.stale_days, observed, period_h):
            healthy.add(name)
    return healthy


def _close_item(item: dict, note: str, *, today) -> dict:
    """单条自动关:判例 agreed(自动动作留痕,可审计可翻案)→ set_status
    done。执行序 = 判例 → 状态(decide 同律);任一步失败上抛,已落步骤
    保持(分步提交 + 幂等自愈,模块头)。"""
    _ops_store.write_ruling(
        None, _suggestion_line(item) + note, "agreed",
        today=today, item_id=item["id"])
    _ops_items.set_status(item["id"], "done")
    return {"item": item["id"], "source": item["dedup_key"]["source"]}


def close_recovered(*, today=None, now: float | None = None,
                    health=None) -> dict:
    """一键关已恢复项(#1218 ②C;POST /api/ops/items/close-recovered 本体)。

    恢复证据 = stale_free_sources(该源当前不 stale)+ 该源在
    ops_alert_state 无任何在飞坏键(任一 scope 还挂着 = 未恢复,宁少算)。
    窄口径(评审修批,所有者 Q7 裁;二轮修批改按动作):只关 cause_group ∈
    AUTO_CLOSE_CAUSE_GROUPS 两族,且 action=digest_ignore 一律不碰
    (digest_ignore 是 refuted 的动作字段不是族——线上 refuted 条目
    cause_group 恰落这两族,只按族过滤对它永不生效)。
    只关 active 条目(snoozed = 人裁观察期,不碰,模块头);逐条判例
    agreed「一键关已恢复项(未执行条目建议动作)」+ done。health =
    测试缝(#615 纪律:显式参数注入,缺省 stale_free_sources;签名
    (sources, now) -> set)。
    返回 {checked(在飞 active 总数), closed:[{item, source}]}。
    """
    healthy_fn = health if health is not None else stale_free_sources
    active = [it for it in _ops_items.list_items() if it["status"] == "active"]
    sources = {it["dedup_key"]["source"] for it in active}
    healthy = healthy_fn(sources, now)
    closed: list[dict] = []
    for it in active:
        source = it["dedup_key"]["source"]
        if source not in healthy or _alerts.source_ops_key_count(source) \
                or it["cause_group"] not in AUTO_CLOSE_CAUSE_GROUPS \
                or it.get("action") == "digest_ignore":
            continue
        closed.append(_close_item(
            it, ";一键关已恢复项(源当前不 stale,未执行条目建议动作,#1218)",
            today=today))
    return {"checked": len(active), "closed": closed}


def round_health_tick(bad_sources: set[str], now: float, *,
                      today=None) -> list[dict]:
    """健康轮状态件轮转挂点(_ops_notify.after_round 调,#1218 ②B):
    先步进连续健康计数(_alerts.bump_ops_health_rounds:本轮坏键源归零,
    已跟踪源无坏键 +1),再把「连续 N 轮无坏键且当前无在飞坏键」的源的
    active 条目(限 AUTO_CLOSE_CAUSE_GROUPS 两族,action=digest_ignore
    不碰,见 close_recovered)自动置 done + 判例「自动关:连续 N 轮健康」。
    N = auto_close_streak()(0 = 只计数不关)。snoozed 不碰(人裁观察期,
    模块头)。返回本次自动关清单。

    「空清单≠健康」(二轮修批 2026-12-16,评审 P1-B):清单为空不能证明
    该源无坏键——VERIFY 把三类旗标踢出幸存集发生在出行之前
    (ops/pipeline-core/pipeline/steps.mjs:262-270),它们永远不会出现在
    rows 里:①同签条目在飞的(in_flight);②被 suppress 规则命中的
    (清单头 suppressed 计数);③echo 行 = replay 轮回声(resume 无 replay_of,不出 echo),非健康
    证据。这三类若被当健康计数,会出现「凑满 N 误关→下轮旗标复活条目
    重开→假判例循环」。守卫在调用方 _ops_notify.after_round(#1243 乙案
    精确版):echo 轮整轮不调本函数(不 +1 也不归零);suppressed>0 不再
    一刀切——读同目录抑制工件,in_flight 源并入坏键归零(实情 = 条目
    在飞还有未决问题),规则命中的源不算坏键照常 +1;工件读不到时整轮
    不计数(无证据不计数,方向是少关)。跟踪范围(#1486,所有者
    2026-12-19 裁):非终态条目的源也入表计数,计数表建立前就开着的
    条目也能自动关。"""
    n = auto_close_streak()
    # 终态 = 迁移表里没有出边的状态(_ops_items._ITEM_TRANSITIONS 推导,
    # 不手写第二份;#1486)。跨模块取私有名因授权面不含 _ops_items.py。
    terminal = frozenset(
        s for s, targets in _ops_items._ITEM_TRANSITIONS.items()
        if not targets)
    also_track = {
        it["dedup_key"]["source"]
        for it in _ops_items.list_items()
        if it["status"] not in terminal}
    streaks = _alerts.bump_ops_health_rounds(
        set(bad_sources), now, also_track=also_track)
    if n <= 0:
        return []
    closed: list[dict] = []
    for source, streak in streaks.items():
        if streak < n or _alerts.source_ops_key_count(source):
            continue
        for it in _ops_items.list_items():
            if it["status"] != "active" \
                    or it["dedup_key"]["source"] != source \
                    or it["cause_group"] not in AUTO_CLOSE_CAUSE_GROUPS \
                    or it.get("action") == "digest_ignore":
                continue
            closed.append(_close_item(
                it, f";自动关:连续 {n} 轮健康(自上次坏键起连续 {n} 轮"
                    "无坏键,#1218)", today=today))
    return closed
