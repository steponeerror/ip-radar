"""详情归一汇总层(ADR 0027 决策 2;设计稿
docs/reports/2026-12-06-day-batch/data-sources/detail-increment-design.md
§2.2 归一规则 v0、§3 方案甲):家族词元并集、首见最早、末见最晚,
后端一处算,网页/CSV/STIX/评估(落地票 3–5)共用同一份——改一次规则
只追一处。逐源原始记录一个字不动(哲学 1「证据不灭失」);同一家族名
转载多少次在并集里只占一格(转载回声的详情不另处理,设计稿 §3)。

纯函数,无 IO 无状态;时间戳解析走 _logodds.parse_ts(同一口径,免得
两边判法漂移),源时间语义查法与指控池合并钟同源(_logodds.
_source_ts_semantics——「单时间戳语义为末见」的源其 first_seen 实为
「最近见到」,不参与首见、参与末见)。"""

from datetime import datetime, timedelta
from typing import Any, Optional

from ._logodds import parse_ts, _source_ts_semantics

# 平台/形态前缀(设计稿 §2.2 v0):剥**一次**,
# 注意与前端 NOT 同名单:前端 threatDisplay.ts 的 familyShort 只含其中
# 6 个、另加 trojan/worm/backdoor,分隔符还认 `_` `-`;两表并不并由所有者
# 在落地票 4(网页/CSV 改读后端词元)裁,这里按设计稿 8 个(评审 #948 P2-1)。
# 不迭代、不做空格/连字符归一、不做同义词表(cobalt strike 与
# cobaltstrike 算两个)——没量过误并率,宁少算(哲学 3)。
_FAMILY_PREFIXES = (
    "win.", "elf.", "android.", "js.", "osx.", "linux.", "mac.", "ios.",
)


def family_token(raw: Any) -> Optional[str]:
    """malware_name → 家族词元;None = 不参与并集(缺失/占位/剥后为空)。

    占位词判定复用 _merge 既有单一真源 _has_malware_family(#503 的
    unknown 口径,勿抄字面量)。延迟导入:_merge 在模块头 import 本模块,
    反向模块级导入会成环(_logodds.accuser_pool 延迟导入 _registry 同例)。
    """
    from ._merge import _has_malware_family
    if not _has_malware_family(raw):
        return None
    token = str(raw).strip().lower()
    for prefix in _FAMILY_PREFIXES:      # 命中即剥一层返回:只剥一次
        if token.startswith(prefix):
            stripped = token[len(prefix):]
            # 评审 #948 S-2:剥后为空("win.")或剩占位("win.unknown")
            # 都不进并集——占位判定同 _has_malware_family 单一真源。
            return stripped if _has_malware_family(stripped) else None
    return token


# 别名一行(ADR 0027 票 3):第 2 票调用点(summarize_details、
# tests/core/test_merge_scalar.py)不动,公开消费面走 family_token。
_family_token = family_token


def summarize_details(details: list[dict]) -> dict:
    """一组逐源 detail dict → 归一汇总三键。

    输入每项 = 一个源对某地址的那条记录(_merge._assess_classification
    details 列表同形:含 `source` 名与它带的字段)。输出::

        {"detail_families": [...],          # 词元并集,按首次出现顺序
         "detail_first_seen": str | None,   # 最早首见(ISO,parse_ts 可解析者)
         "detail_last_seen": str | None}    # 最晚末见(ISO)

    时间口径(设计稿 §2.2;与 _logodds.accuser_pool 合并钟同规则):
    - 首见:只在「首见语义」的源里比——声明 single_timestamp_means ==
      "last_seen" 的源(abuseipdb/reportedip/dataplane/stopforumspam/
      tor_exits/threatbook_aiagent,以源类属性为准)其 first_seen 实为「最近见到」,不参与;
    - 末见:任意源;上述源的 first_seen 在这里当末见用;
    - 不可解析的时间戳不参与(宁少算)。
    - 输入的 details 含存档章(informational / benign)观测,与
      malware_names 同例一并计入(评审 #948 S-5;票 5 已裁 2026-12-07:
      STIX 侧只取指控行再调本函数,过滤落在 _stix_export,本函数不自带
      verdict 过滤)。
    """
    families: list[str] = []
    seen: set[str] = set()
    firsts: list[datetime] = []
    lasts: list[datetime] = []
    for d in details or []:
        token = family_token(d.get("malware_name"))
        if token and token not in seen:
            seen.add(token)
            families.append(token)
        last_seen_semantics = (
            _source_ts_semantics(d.get("source")) == "last_seen")
        ts_fs = parse_ts(d.get("first_seen"))
        if ts_fs is not None:
            if last_seen_semantics:
                lasts.append(ts_fs)   # 「最近见到」当末见,不进首见
            else:
                firsts.append(ts_fs)
        ts_ls = parse_ts(d.get("last_seen"))
        if ts_ls is not None:
            lasts.append(ts_ls)       # 末见任意源,一律取最晚
    return {
        "detail_families": families,
        "detail_first_seen": min(firsts).isoformat() if firsts else None,
        "detail_last_seen": max(lasts).isoformat() if lasts else None,
    }


def detail_increment(candidate: list[dict], others: list[dict], *,
                     horizon_days: int) -> dict:
    """详情增量三判(ADR 0027 决策 1,只测量不持门;设计稿
    detail-increment-design.md §2.2 推荐定义):对一个地址,候选源的
    detail 行(`candidate`)与同址其他源的 detail 行(`others`),返回::

        {"family": bool,             # 候选家族词元里至少一个不在 others 并集
         "earlier_first_seen": bool, # 候选最早首见比 others 最早首见早
                                     #  ≥ horizon_days(只算首见语义源)
         "later_last_seen": bool}    # 候选最晚末见比 others 最晚末见晚
                                     #  ≥ horizon_days

    归一规则不在此抄第二份:两侧都走 summarize_details(家族词元、
    single_timestamp_means=="last_seen" 六源的 first_seen 当末见不进
    首见、不可解析时间戳不参与,全部同一处)。任一侧无读数 → False
    (宁少算,哲学 3):比较窗口 horizon_days 由调用方给
    (_eval/config.DETAIL_HORIZON_DAYS,所有者裁),本函数不自带缺省。
    """
    cand = summarize_details(candidate or [])
    oth = summarize_details(others or [])
    family = bool(set(cand["detail_families"]) - set(oth["detail_families"]))
    cand_fs = parse_ts(cand["detail_first_seen"])
    oth_fs = parse_ts(oth["detail_first_seen"])
    earlier = (cand_fs is not None and oth_fs is not None
               and (oth_fs - cand_fs) >= timedelta(days=horizon_days))
    cand_ls = parse_ts(cand["detail_last_seen"])
    oth_ls = parse_ts(oth["detail_last_seen"])
    later = (cand_ls is not None and oth_ls is not None
             and (cand_ls - oth_ls) >= timedelta(days=horizon_days))
    return {"family": family, "earlier_first_seen": earlier,
            "later_last_seen": later}
