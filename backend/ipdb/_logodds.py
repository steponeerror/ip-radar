"""log-odds 评分内核(spec 2026-08-29)。

纯函数、零外部依赖;被 _merge.py(标量/威胁)与 _registry.py(asset)消费。
语义:r = 该源单独作证时答对的频率(单源 conf = r);证据随龄指数衰减,
方向不变强度衰减;多类别带背景质量(未观测答案的隐含概率)。
"""
import logging
import math
from collections.abc import Iterable, Mapping
from datetime import datetime, timezone

from . import _classification

logger = logging.getLogger(__name__)

DEFAULT_HALF_LIFE_DAYS: float = 60.0
# 按类型的半衰期表继续空着 = 全类型统一 60d(spec §3.1;#523 裁决 2026-11-28
# 「Q29:空着,注释写明原因」)。不为它估数的三个理由:
# ① 留存率读数(#350/#540)量的是「记录在上游名单里待多久」,不是
#    「指控多久失效」——前者直接填表会混淆两个不同的量;
# ② 各类型的证据年龄分布差一到两个数量级(调研-538 混合口径,#540
#    §2.3 转引:扫描/暴力破解/漏洞利用/出口网络中位约 3.5 天;垃圾帖/
#    拒绝服务约 120 天;命令控制 45 天),统一 60d 对哪一端都在错配,
#    但没有阳性锚(下条)就不该猜;
# ③ 没有阳性锚可以校准——表填错方向比不填更糟(宁少算哲学;票 #350)。
# 钟已在 #523 修;改钟后重扫的读数(#697 票 A,2026-12-01,生产镜像
# 5.5M 单元):留存率仍只有蜜罐看得见的类型(scanner / brute-force)
# 接近 30 天半衰期,spam / ddos / c2-server 在 60 天下系数只剩
# 16–42%,「假设 30 天」不支持;设计稿里按首见槽算的年龄放大了 2 倍
# (半数首见槽存的是「最近见到」),已勘误。结论(主人点头前不填):
# 表继续空着;填表的三个前提 = 阳性锚(真值层)、按语义分开的首见 /
# 最近见到两列、人裁;流程与判据见工单 #543 与 PR #700(回放门 C5
# 腿 + 月轮两列已就位,表空时 C5 是空表对空表)。
# 另:#701/#702 的时钟合并让同源跨 ctype 共享合并钟,按类型半衰期落地后
# 须同步改成按 (r, ctype) 各取各的 ls(#702 评审报告 ① 的反例;#804 设计
# §2.3 补充发现:这个「各取各的」在【空表】下落也会动分数——共享合并钟
# 让同源跨 ctype 共享「最早的那个首见」,年轻行被老行拖旧;改各取各的会
# 把这部分降分还回去(反例手算:#804 设计 §2.3,现网池 0.0366 → 0.607),
# 且 C2/C5 两道门都看不见这个位移(空表对空表位移恒 0;C2 两侧同走现行
# 代码)。所以它必须和真正填值绑在同一票落(#804 所有者裁方案甲:本轮
# 只落机制不落代码),不能当成零漂移提前落。
#
# 填表读数现状(#804 票 A 2026-11-30 按年龄分桶真值层命中率):四类量过
# 的类型无一可填——scanner / brute-force 预注册假设不成立(老桶命中
# 率高于新桶,方向与「缩短」相反;「约 3 倍」只在 blocklist_netua
# 单源上成立 0.1074/0.0332,scanner 全类 1.3×、brute-force
# 1.1–1.5×,#896 评审 S5);c2-server / spam 覆盖不足(真值
# 覆盖各 28 / 152 条,关键桶 n=3/1)。缺的读数 = T1「类型 × 年龄桶命中
# 率」维(v4 语义首个正式 T1 轮 2027-01-01,#801)。上游时间字段核实
# (#800 事实包):threatfox 首见上游不改写(ioc_id 级 13,211/13,211 跨
# 3 个月不变),c2-server 将来填值不需特殊处理;urlhaus 的时间是「当前
# 在榜 URL 的入库时间」,观测集按天换血,不能当首见依据——改它的
# single_timestamp_means 声明会让钟变年轻、分数上升,须单独开票过门。
# 表验证绊线 = decay_table_errors()(五档:词表外键/年龄≈零/上游重写
# 时间/良性标签/非正数值,阳性对照在 test_logodds.py)。复评节奏(ADR 0023 决策 5):每 3 轮月轮看月报两列;
# 表非空时月报出复评行(monthly.compose_monthly_md),表空不出。
DECAY_OVERRIDES: dict[str, float] = {}
# 不进半衰期表的词表键(#804,ADR 0023 决策 6)。tor / proxy /
# abuse-reports:钟 = 每日重报的「最近见到」,年龄≈0——12-01 月轮
# consensus 读数 abuse-reports n=116 平均衰减因子 0.995、tor n=6
# 0.994(backend/data/eval/monthly/monthly-20261201-172112.md:34),
# 填了没意义(旧注「年龄恒为 0」与自家读数不符,#896 评审 P2-3 勘误)。
# blacklist:时间被上游重写(ziyadnz),ADR 0023 决策 6 明文「该类型
# 不进表」——事实包曾把它读成源级(ziyadnz 所在部分),本实现取 ADR
# 字面的类型级排除,改口径要先改 ADR。
# dns/ntp 是良性②断言的服务角色标签,不在威胁衰减词汇——原「键 ⊆
# CLASSIFICATION_TYPES」绊线拦不住它们(词表含良性②标签)。
# 注:「other」双重身份——既是良性②的服务角色兜底标签,又是威胁
# 兜底类型(_classification.py:46),绊线按键无法区分两种用途,故
# 不拦,靠表注由人读(#896 评审 S12)。
_AGE_ALWAYS_ZERO_TYPES = frozenset({"tor", "proxy", "abuse-reports"})
_UPSTREAM_REWRITES_TIME_TYPES = frozenset({"blacklist"})
_BENIGN_LABEL_TYPES = frozenset({"dns", "ntp"})
# 谱系去重的派生源集合(R1-F1):种子 = 无 _registry 导入时的兜底;
# _registry 导入时按源 class attr(derived=True)fill-in-place 覆盖
# (clear+update,同 _merge.SOURCE_RELIABILITY 模式——_eval/audit.py 值
# 绑定本对象身份,严禁重新赋值)。新聚合器声明 derived=True 即入谱系
# 去重,无需改中央字面量表。
DERIVED_SOURCES: set[str] = {
    "firehol", "ipsum", "otx", "otx_subscribed", "greensnow", "drb_ra"}
# 谱系锚(DQ-1,审计 2026-10-06;#464 卡2上半改灌装):target → 原创
# 锚元组(一个转载者可转载多个原创)。声明面只在各源类的 republishes
# 属性上(声明旁注实测同场共现率与口径,清单见各源文件旁注,不在此
# 复抄——评审 B8:抄一份漂移一份);此处留空字典只为名字先存在,
# _registry 导入时无条件 clear+update 灌装,任何 import ipdb 之后表
# 内容 = 声明全集(评审 A2:旧两条字面量种子在任何 import 后不可见,
# 且与源类声明同写两处,已删)。重新赋值本名字会让按模块属性读表的
# 一方(_eval/events.py、测试)拿着旧表,只许原位灌装。
# otx/otx_subscribed 互嵌无实测数字,不声明(现状钉死,grill Q2
# 2026-10-11)。判式不变(卡2后半另票):任一锚在场且系数不低于
# target → target 视为回声剔除(宁少算);锚全缺席或更强 → 保留。
LINEAGE_ANCHORS: dict[str, tuple[str, ...]] = {}

SOURCE_PUBLISHERS: dict[str, str] = {}
"""源名 → 发布者名(#1059)。_registry 导入时 clear+update 原位灌装
(同 LINEAGE_ANCHORS,严禁重新赋值)。表里没有的名字按源名算——
测试假源与不经注册表的调用方都走这条。"""


def logit(p: float) -> float:
    """ln(p/(1-p));钳 [1e-6, 0.98] 防发散(spec §3.4;下钳 1e-6 与上钳 0.98
    对称,p=0 输入全安全)。"""
    p = min(max(p, 1e-6), 0.98)
    return math.log(p / (1 - p))


def half_life_for(ctype: str | None) -> float:
    return DECAY_OVERRIDES.get(ctype or "", DEFAULT_HALF_LIFE_DAYS)


def decay_factor(age_days: float | None,
                 half_life_days: float = DEFAULT_HALF_LIFE_DAYS) -> float:
    if age_days is None:
        return 1.0
    return 2.0 ** (-age_days / half_life_days)


def decay_table_errors(table: dict) -> dict[str, str]:
    """半衰期表绊线验证(#804,#543 §3.5② 两条绊线收口成纯函数,让
    「绊线真的会红」有阳性对照可测——空表下原用例是空转的,循环体
    删掉照样绿)。返回 {键: 原因},空 dict = 干净;原因串带稳定档位
    前缀(「词表外键」/「年龄≈零」/「上游重写时间」/「良性标签」/
    「非正数值」五档,#896 评审 P2-2 扩上游重写时间、S6 统一档数),
    调用方可按档位过滤(原两条绊线用例各查一档)。判定:
    · 键 ∉ CLASSIFICATION_TYPES → 词表外键(拼错类型名经
      half_life_for.get 无声回落 60d 缺省,该行等于没写);
    · tor / proxy / abuse-reports → 年龄≈零(ADR 0023 决策 6 排除;
      钟=每日重报的「最近见到」,年龄≈0——12-01 月轮读数衰减因子
      abuse-reports 0.995(n=116)/ tor 0.994(n=6),出处
      backend/data/eval/monthly/monthly-20261201-172112.md:34,
      填了没意义;旧文案「年龄恒为 0」与读数不符,P2-3 勘误);
    · blacklist → 上游重写时间(ADR 0023 决策 6:时间被上游重写的源
      所在类型,ziyadnz → blacklist,不进表;事实包把它读成源级,
      本实现取 ADR 字面,改口径要先改 ADR);
    · dns / ntp → 良性标签(良性②断言的服务角色标签,不进威胁衰减
      表;原「键 ⊆ 词表」绊线拦不住它们,词表含良性②标签);
    · 值非数值或 ≤ 0 → 非正数值(h=0 除零,负 h 因子 > 1 钟反向)。
    值 ≤ 60 不钉:ADR 0023 决策 6 给放宽留了多一档证据的口子,C5
    判据③已按「只缩短时才适用」处理。「四件」(值/出处/人裁/复评
    日期)留在表注由人读,格式检查脆弱不做(设计 §3.2)。"""
    errors: dict[str, str] = {}
    for key, value in table.items():
        if key not in _classification.CLASSIFICATION_TYPES:
            errors[key] = ("词表外键: 不在 CLASSIFICATION_TYPES,经 "
                           "half_life_for.get 无声回落 60d 缺省(该行等于没写)")
        elif key in _AGE_ALWAYS_ZERO_TYPES:
            errors[key] = ("年龄≈零: ADR 0023 决策 6 排除;钟=每日重报的"
                           "「最近见到」,年龄≈0(12-01 月轮读数衰减因子 "
                           "abuse-reports 0.995 n=116 / tor 0.994 n=6,"
                           "monthly-20261201-172112.md:34),填了没意义")
        elif key in _UPSTREAM_REWRITES_TIME_TYPES:
            errors[key] = ("上游重写时间: ADR 0023 决策 6:时间被上游重写的"
                           "源所在类型(ziyadnz → blacklist)不进表")
        elif key in _BENIGN_LABEL_TYPES:
            errors[key] = "良性标签: 良性断言的服务角色标签,不进威胁衰减表"
        elif (not isinstance(value, (int, float)) or isinstance(value, bool)
                or not value > 0):
            errors[key] = "非正数值: h=0 会除零,负 h 因子>1(越老越强,钟反向)"
    return errors


def parse_ts(value) -> datetime | None:
    """ISO 解析时间戳(Z 后缀容忍,naive 视作 UTC);缺失/不可解析
    → None。first_seen 与 last_seen(#523)两个时间共用同一套解析;
    打分期(_age_days)与 rebuild 绊线(_source_base)也走同一口径
    ——同一函数,免得两边判法漂移。"""
    if not value:
        return None
    try:
        ts = datetime.fromisoformat(str(value).replace("Z", "+00:00"))
    except ValueError:
        return None
    if ts.tzinfo is None:
        ts = ts.replace(tzinfo=timezone.utc)
    return ts


    # 旧名已删(#523 改名;返工评审 7:唯一旧名消费方 test_threatcluster
    # 已改 parse_ts,别名理由不成立,留双拼写只会分叉)。


def _age_days(first_seen, now: datetime | None,
              last_seen=None) -> float | None:
    """时钟按「最近见到」(#523 裁决 Q26,2026-11-28;返工裁决 2026-11-28:
    两个时间都可解析时取较晚的那个——「最近见到」逻辑上不会早于
    「首次见到」,上游给错时保守退回首见时钟,量级只有极少几条):
    两个年龄都算出来取小;只有一个可解析就用那一个;两个都缺失或都
    不可解析 → None(不衰减,同旧行为)。旧记录(上游名单还列着、
    首见很久)不再被首见时间过度打折。"""
    ts_fs, ts_ls = parse_ts(first_seen), parse_ts(last_seen)
    if ts_fs is None and ts_ls is None:
        return None
    now = now or datetime.now(timezone.utc)
    if ts_fs is None:
        ts = ts_ls
    elif ts_ls is None:
        ts = ts_fs
    else:
        ts = max(ts_fs, ts_ls)          # 较晚的时间 = 较小的年龄
    return max(0.0, (now - ts).total_seconds() / 86400.0)


def asof_to_now(asof: float | None) -> datetime | None:
    """F2/S37 时钟锚:asof epoch 秒 → UTC datetime;None → None(=墙钟,
    默认路径逐位不变)。打分期两处 coefficient 消费点(_merge 组级 /
    _types threat 重融合)共用本换算,免得口径漂移(parse_ts
    同款纪律)。"""
    if asof is None:
        return None
    return datetime.fromtimestamp(asof, tz=timezone.utc)


def coefficient(r: float, first_seen: str | None, ctype: str | None = None,
                now: datetime | None = None, *,
                last_seen: str | None = None) -> float:
    """证据系数 = logit(r) × 2^(−age/h);符号随证据方向保留(B3)。
    年龄时钟按「最近见到」(#523,裁决 Q26;返工裁决:两个时间都可
    解析时取较晚的,见 _age_days)。last_seen 仅关键字参数——既有
    位置调用面(coefficient(r, fs, ctype, now))零漂移。"""
    age = _age_days(first_seen, now, last_seen)
    return logit(r) * decay_factor(age, half_life_for(ctype))


def dedup_lineage(coeffs: list[tuple[str, float]]) -> list[tuple[str, float]]:
    """谱系去重(保守近似,spec §3.3):存在非 derived 源时,剔除系数
    不高于最强非 derived 的 derived 源(相等也剔——宁少算勿重算)。
    谱系锚(LINEAGE_ANCHORS)同判式且对纯 derived 组同样生效——锚判式
    在早退判别之前(grill Q2 2026-10-11 前移;此前纯 derived 早退全
    保留,镜像对同一出版方算两票、corroborated 假真):target 在其任一
    锚源在场且锚系数不低于它时同样剔除(锚全缺席或更强 → 保留;
    #464 卡2上半起表由 registry 按 republishes 声明灌装,target 可声明
    多锚,判式逐锚不变)。"""
    non_derived_max = max((c for s, c in coeffs if s not in DERIVED_SOURCES),
                          default=None)
    kept: list[tuple[str, float]] = []
    for s, c in coeffs:
        if (non_derived_max is not None and s in DERIVED_SOURCES
                and c <= non_derived_max):
            continue
        for anchor in LINEAGE_ANCHORS.get(s, ()):
            # 锚在场 = 锚源出现在输入 coeffs(逐前置判别,不看 kept 集合);
            # 多锚(#464)任一在场且不低于 target 即剔(判式不变,宁少算)
            anchor_max = max((c2 for s2, c2 in coeffs if s2 == anchor),
                             default=None)
            if anchor_max is not None and anchor_max >= c:
                break
        else:
            kept.append((s, c))
    return kept


def publisher_of(source: str, table: Mapping[str, str] | None = None) -> str:
    """源名的发布者;表里没有 = 源名自己(#1059)。"""
    return (SOURCE_PUBLISHERS if table is None else table).get(source, source)


def publisher_groups(sources: Iterable[str],
                     table: Mapping[str, str] | None = None) -> dict[str, list[str]]:
    """按发布者分组:发布者名 → 成员源名。键和成员都排序(#1059)。"""
    groups: dict[str, list[str]] = {}
    for s in sources:
        groups.setdefault(publisher_of(s, table), []).append(s)
    return {p: sorted(m) for p, m in sorted(groups.items())}


def dedup_publisher(coeffs: list[tuple[str, float]],
                    table: Mapping[str, str] | None = None
                    ) -> list[tuple[str, float]]:
    """同发布者去重(#1059,排在 dedup_lineage 之后;只对键侧开,IP 侧
    不调):同一发布者下系数 > 0 的成员只留系数最高的一个,相等留源名
    字母序靠前的(结果确定)。系数 ≤ 0 的成员原样保留——它们本来就不
    算证人(_first_hand_names 只数 > 0),留着只会把合计往下拉;若也剔,
    合计会升(例:+1.0 与 -0.5 剔后者,合计从 +0.5 变 +1.0),与
    「宁少算」相反。本函数保证合计只降不升,不依赖校准值。保持输入顺序。
    未覆盖的角(评审 P2-4,现状够不着):同发布者下若混进派生源(在
    DERIVED_SOURCES 里)且系数压过第一手源,留下的只有派生源,这家
    发布者的证人会从 1 变 0——仍是少算方向;等出现带键的派生源再裁
    (记在 doc/NEEDS.md)。"""
    best: dict[str, tuple[float, str]] = {}
    for s, c in coeffs:
        if c <= 0.0:
            continue
        p = publisher_of(s, table)
        cur = best.get(p)
        if cur is None or c > cur[0] or (c == cur[0] and s < cur[1]):
            best[p] = (c, s)
    keep = {s for _c, s in best.values()}
    return [(s, c) for s, c in coeffs if c <= 0.0 or s in keep]


def _first_hand_names(pool: list[tuple[str, float]]) -> tuple[str, ...]:
    """第一手指控源资格滤(单一真源,#576 返工 2026-11-29 主会话裁
    「和印证旗同一条流水线」):非派生(不在 DERIVED_SOURCES)且系数
    > 0 的源名,排序后返回便于比较。印证旗(corroborated_after_dedup)
    与展示徽标(_types.threat_summary 经 first_hand_votes)数的是同一
    批源,两个判式共享本段代码,不许各写一份——#522 裁决原话「负系数
    是对分数的反向贡献,不算一票」只落在这里。"""
    return tuple(sorted(s for s, c in pool
                        if s not in DERIVED_SOURCES and c > 0.0))


def first_hand_votes(entries: Iterable[tuple[str, float, str | None]
                                       | tuple[str, float, str | None, str | None]
                                       | tuple[str, float, str | None, str | None,
                                               str | None]],
                     ctype: str | None = None, *,
                     now: datetime | None = None,
                     by_publisher: bool = False) -> tuple[str, ...]:
    """第一手指控源名(#576 返工;#521 first_hand_source_count 口径收口):
    accuser_pool(逐源系数取 max → dedup_lineage)→ _first_hand_names
    资格滤——与印证旗完全同一条流水线:同一地址同一分类组,徽标上的
    数就是旗判「≥2」时用的那个数,不存在「对不对得上」的问题。两个
    后果(均在裁决内,消费方须知情):
    ① 系数 0 的源(生产里 r=0.5 的 hookzof/proxyscrape/thespeedx/
       tweetfeed)不算第一手指控源——系数恒 0 不贡献分数,印证旗
       本来就不数它们(#522);
    ② 转载者比原创强时(数字示意,非现值——#723 核对:现声明
       emerging_threats 0.85 < spamhaus 0.90,声明 r 域无此形状;
       行为方向不变:衰减路径 accuser_pool 新鲜转载者仍可压过陈旧
       原创),
       dedup_lineage 现行取舍是两个都留(锚弱于 target 才剔 target),
       徽标 2、旗亮——按 dedup_lineage 现行取舍是主人裁决明说允许的;
       改 dedup_lineage 本身走同数据重跑比对,另票。
    entries 形制同 accuser_pool(三/四/五元组);now 非 None = F2/S37
    时钟锚(eval 快照重算走默认墙钟)。

    by_publisher(#1059):键侧传真——在转载去重之后再做同发布者去重
    (dedup_publisher,同一发布者的几个源只算一个证人);缺省关,IP 侧
    逐位不变。"""
    return _first_hand_names(accuser_pool(entries, ctype, now=now,
                                          by_publisher=by_publisher))


# 源时间语义缓存(#701):源名 → SourceBase.single_timestamp_means 取值
# ("first_seen" 缺省 / "last_seen")。声明面只在各源 class attr
# (SourceBase.single_timestamp_means;现值六个 last_seen 语义源 =
# tor_exits / abuseipdb / reportedip / dataplane / stopforumspam,名单
# 以声明面 grep single_timestamp_means 为准),首次调用 accuser_pool
# 时经 _registry 灌装——不学 DERIVED_SOURCES/LINEAGE_ANCHORS 的 import
# 期 fill-in-place 是因为消费时机在打分热路径,懒灌装让纯 _logodds
# 单测不必拖起整个注册表;查不到的名字(测试假源名/未登记名)按缺省
# first_seen。缓存键 = (default 对象身份, registry 版本号)(#702 评审 ②
# + #832):default 换实例即重灌;同实例上经写门(install_sources 等)
# 换源表也重灌——写门必过 _invalidate_caches → _version 加一
# (Registry.version 的既有合同,#556 提交 2),单比身份会在「换表再
# 还原同一实例」的测试路径(#832 test_registry_new install_sources 桩)
# 留 stale 表。不给 Registry 加新回调:身份键控缓存的失效口径保持
# 「读侧自比对」,与 _enabled_cache 等四只同款。
_ts_semantics: dict[str, str] = {}
_ts_semantics_reg: object | None = None
_ts_semantics_version: int | None = None


def _source_ts_semantics(src: str) -> str:
    """查源的上游唯一时间语义(#701,#523 裁决 Q27 的消费侧):注册表
    函数内延迟导入(模块级会循环:_registry → _merge → _logodds),按
    default 注册表源实例的 class attr 灌缓存,default 换实例或写门
    (install_sources 等)换表即重灌;发现失败 warning 后按空表继续——
    所有名字落缺省 "first_seen"(取最早,宁少算)。"""
    global _ts_semantics_reg, _ts_semantics_version
    from . import _registry   # 延迟导入,理由见上表注
    reg_version = _registry.default.version()
    if (_ts_semantics_reg is not _registry.default
            or _ts_semantics_version != reg_version):
        try:
            semantics = {
                s.name: getattr(s, "single_timestamp_means", "first_seen")
                for s in _registry.default.sources()}
        except Exception as e:
            logger.warning("accuser_pool 源时间语义表灌装失败(%r),"
                           "全部按缺省 first_seen(宁少算)", e)
            semantics = {}
        _ts_semantics.clear()
        _ts_semantics.update(semantics)
        _ts_semantics_reg = _registry.default
        _ts_semantics_version = reg_version
    return _ts_semantics.get(src, "first_seen")


def accuser_pool(entries: Iterable[tuple[str, float, str | None]
                                   | tuple[str, float, str | None, str | None]
                                   | tuple[str, float, str | None, str | None,
                                           str | None]],
                 ctype: str | None = None, *,
                 now: datetime | None = None,
                 by_publisher: bool = False) -> list[tuple[str, float]]:
    """指控池核心循环,单源化(issue #244;GLOSSARY「指控池」「k 族」):
    逐源 coefficient(r, first_seen, ctype)×decay 取 max → dedup_lineage,
    排序口径统一 sorted()(2026-10-30 grill Q2 人裁;此前 eval 四份
    sorted、生产 _merge 插入序漂移——统一仅动池列表序,Σ/conf 与
    计数不变,回放闸门把关)。

    entries = (source, reliability, first_seen) 三元组,或携第 4 元
    ctype 的四元组(issue #246 跨组池化:_types.threat_summary 把多个
    指控组的 detail 池进一个池,逐 detail 携所属组 ctype——衰减按
    各证据自己类型的半衰期;第 4 元缺省回退形参 ctype。组内单
    ctype 调用面仍可走三元组/四元组 + ctype 形参,五元组见下)。
    五元组末位再带 last_seen(#523 时钟改「最近见到」,返工裁决:
    两时间都可解析取较晚):第 4 元
    是逐条类型的位置不变,新元素只许放最后;三/四元老写法继续可用
    (无 last_seen → 时钟退 first_seen,旧快照/合成用例零漂移)。
    指控章判定(verdict ∈ _ACCUSING)留在调用方执行——判定面各异,
    不许吞:
    ① eval detail 级滤(agg_share/sinkhole_probe/anchor_readouts);
    ② eval 证据级一律调 _eval.accusation.is_accusation,缺 verdict 键
       不算指控(#529,2026-11-28;旧「兑底 malicious」口径已废);
    ③ 生产 _merge voters-else-回退池调用方预滤(纯存档组退回全量
    Σ,决策 5/乙——回退池含非指控观测,不可在本函数再滤);
    ④ 生产 _types.threat_summary 组级 + detail 级双滤(跨组池化)。
    now 非 None = F2/S37 时钟锚(生产 _merge/_types 传 asof;eval
    快照重算走默认墙钟)。

    同源多观测先并钟再计系数(#701,2026-12-01;量与对拍见 fact-pack
    docs/reports/2026-11-26-arch-r4-landing/_prep/701-first-seen-min/):
    旧逐行计系数取 max 会把同源胜出行留在 fs 最新的一行——钟被喂年轻,
    系数偏高(threatfox 镜像实测 4,170 地址、Σ系数损 286.47,与哲学 3
    「宁少算」相反)。合并规则按源时间语义分(#523 裁决 Q27):
    first_seen 语义(缺省)取 min(fs 可解析者),last_seen 语义取
    max(fs);ls 一律取 max(ls 可解析者);再用 (fs*, ls*) 算该源系数
    (同源各行同系数,取 max 循环退化为每 (r, 有效 ctype) 组合一次)。

    「只降不升」两条性质的前提是各 ctype 半衰期相同(DECAY_OVERRIDES
    为空,2026-12-01 现状;#702 评审 M1/①):
    last_seen 语义源合并钟 = max(max fs, max ls) = 旧逐行最大有效钟,
    系数逐位不变(镜像读数:dataplane 等 drop=0);first_seen 语义源
    合并钟 ≤ 旧逐行最大有效钟,且 r 取任何符号都不升——正系数变老变
    小;负系数池取 max 本落在最老一行(最接近 0),合并钟不早于最早
    一行的钟,只会更负或不变(#702 评审 M2 更正:初版「r<0.5 向 0 升」
    方向写反)。一旦按类型半衰期落地(#543 填 DECAY_OVERRIDES),跨组
    池化下同源不同 ctype 共享最年轻一行的合并钟,系数可能高于旧逐行
    max(反例见 #702 评审报告 ①)——届时须改为按 (r, ctype) 各取各的
    ls 或另票。ls* < fs* 的上游错值组合由 _age_days 既有钳制兜住(取
    较晚者 = fs*,#523 返工裁决;能合并出该组合必追溯到某行自身 ls<fs,
    属入库绊线辖区,不在此另判也不在计分路径告警)。胜出行概念对系数
    失效(同源各行同系数);details 展示逐观测自己的 fs/ls,不经本函数,
    不受影响。

    by_publisher(#1059):键侧(by_publisher=True)在转载去重之后再做
    同发布者去重(dedup_publisher,同一发布者的几个源只算一个证人);
    缺省关,IP 侧逐位不变。"""
    merged: dict[str, tuple[list, list, set]] = {}
    # 值 = (可解析 fs 列表, 可解析 ls 列表, (r, 有效ctype) 组合集);
    # 组合集逐行收,跨组池化下同源不同 ctype 各按合并钟算一次取 max
    # ——半衰期查表仍按各行类型,钟是全源共享的(M1 前提见 docstring)。
    for src, r, first_seen, *per_entry in entries:
        row = merged.get(src)
        if row is None:
            row = merged[src] = ([], [], set())
        eff_ctype = per_entry[0] if per_entry else ctype
        row[2].add((r, eff_ctype))
        ts_fs = parse_ts(first_seen)
        if ts_fs is not None:
            row[0].append(ts_fs)
        ts_ls = parse_ts(per_entry[1]) if len(per_entry) > 1 else None
        if ts_ls is not None:
            row[1].append(ts_ls)
    by_source: dict[str, float] = {}
    for src, (fss, lss, rctypes) in merged.items():
        if _source_ts_semantics(src) == "last_seen":
            fs = max(fss) if fss else None      # 最近见到语义:最晚 fs
        else:
            fs = min(fss) if fss else None      # 真首见语义:最早 fs(宁少算)
        ls = max(lss) if lss else None          # last_seen 一律取最晚
        fs_s = fs.isoformat() if fs else None
        ls_s = ls.isoformat() if ls else None
        by_source[src] = max(
            coefficient(r, fs_s, ct, now=now, last_seen=ls_s)
            for r, ct in rctypes)
    deduped = dedup_lineage(sorted(by_source.items()))
    # #1059:键侧(by_publisher=True)在转载去重之后再做同发布者去重;
    # 缺省关,IP 侧逐位不变。哈希侧不经本函数,另一套计数
    # (_hash_conclusion)单独改数发布者。
    return dedup_publisher(deduped) if by_publisher else deduped


def strongest_ctype(entries, pool, *, now=None) -> str | None:
    """地址→类型归属(#543 票 B,C5 腿与月轮两列共用一份口径,评审返工
    必改 1 收口成纯函数——此前回放门脚本与 _eval/layered.py 各写一份
    归属表达式,且 `max((coef, i, ct))` 元组比较在系数并列时取 i 更大的
    = 更晚条目,与两处注释「并列取更早条目」相反;同源同地址跨组证据
    在空表下系数恒并列,归属取决于插入序,必须钉死成真「更早」)。

    规则:pool = accuser_pool 输出的 (source, coeff) 池(非空,调用方
    自判);归属 = 池中系数最强的源条目所属类型;同源多条证据按
    coefficient(同表同钟)取最大,系数并列取条目序更早的一条
    (min((-coef, i, ct)):系数取大、序取小)。entries = (source,
    reliability, first_seen, ctype, last_seen) 五元组序列(同
    accuser_pool 形制);now 同 accuser_pool 语义(None = 墙钟)。
    池空/没有匹配条目(不可能,防御)→ None,调用方宁少算不记。"""
    if not pool:
        return None
    dom_src = max(pool, key=lambda e: e[1])[0]
    cand = [(-coefficient(r, fs, ct, now=now, last_seen=ls), i, ct)
            for i, (s, r, fs, ct, ls) in enumerate(entries)
            if s == dom_src]
    return min(cand)[2] if cand else None


def corroborated_after_dedup(deduped: list[tuple[str, float]]) -> bool:
    """印证旗判式单一真源(生产 _merge 与评测重算共用,禁止各算各的):
    入参池(谱系去重后的池)过 _first_hand_names 资格滤——「非派生
    (不在 DERIVED_SOURCES)且系数 > 0」的源 ≥2 才算印证;#576 返工
    起徽标第一手源数(first_hand_votes)与本旗共用同一资格滤,同一条
    流水线(工单 #522,2026-11-28 所有者裁丙口径;取代 grill Q2
    2026-10-11「纯 derived 组互证仍算 corroborated」的旧语义——该语义
    此前只披露不改,注明「改语义须另票」,本票即那张票;2026-11-28 评
    审后主会话裁「非零」收窄为「大于 0」:可靠性校准可把系数压到 0.5
    以下为负(dshield 0.01→logit≈-4.6),负系数是对分数的反向贡献,
    不算一票;另衰减半衰 60 天、恰好衰到 0 需约 176 年,实际够不着,
    「> 0」不会误伤正常正票)。三口径全量读数(本票自扫 2026-11-28,
    dev/arch-r4-scan/i522_corrob_pinned.json,含 CIDR):丢旗 65,300
    = 纯派生互证 64,044 + 两个可靠性 0.5 源互证 938 + 一票第一手配
    零系数/派生回声 318;conf≥70 只丢 56。

    挡三类回声 + 一条负系数边(哲学 3「宁少算,回声不是印证」;
    分桶与扫描件 drop_reason 对齐):
    ① 纯派生源(聚合器)互相印证——两个聚合器抄的是同一批上游,
      不是两票(64,044 组);
    ② 零系数源互证/抬旗——可靠性声明 0.5 → logit(0.5)=0 →
      系数恒 0,与钟无关(hookzof/thespeedx/proxyscrape/tweetfeed,
      938 组);
    ③ 恰一个真第一手票,其余是零系数源或派生回声——一票不足两票
      (318 组,conf≥70 的 56 组全在这里)。

    先后关系:入参必须是 dedup_lineage / accuser_pool 的输出(谱系去重
    在前,本判式只做资格过滤,不再去重);conf/Σ 照旧由全池系数算,
    本判式只决定旗,不进置信度(旗是独立字段)。"""
    return len(_first_hand_names(deduped)) >= 2


def assertion_confidence(coeffs: list[float]) -> int:
    """σ(Σcoeff) → 0-100;空列表 = 50(中立)。"""
    s = sum(coeffs)
    p = 1.0 / (1.0 + math.exp(-s))
    return round(p * 100)


def multicategory_posterior(s_by_value: dict) -> dict:
    """P(v) = exp(s_v)/(Σ_u exp(s_u) + 1);背景质量 1 = 「未观测答案」
    (spec 审计 A1:否则单源 conf=100,违反单源 conf=r)。"""
    exps = {v: math.exp(s) for v, s in s_by_value.items()}
    total = sum(exps.values()) + 1.0
    return {v: e / total for v, e in exps.items()}
