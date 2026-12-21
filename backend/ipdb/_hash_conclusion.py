"""文件哈希的结论层(#1041,所有者 2026-12-11 裁「hash 只有惡意和非惡意,
不打分」;「没有源列过的叫未查出」2026-12-11 10:48 裁):查文件哈希不出
0–100 的置信度数字,只出结论词 —— malicious(恶意)/ suspicious(可疑)/
not_found(未查出)/ benign(非恶意)。#1667(所有者 2026-12-21 令按
方案件推荐执行,读法乙「不新增第四态 = 不发明新词」):结论层保留指控的
档位 —— 只有可疑行(suspicious ∈ _ACCUSING,词汇表「指控证据」)的哈希
顶层显示 suspicious,不再说过头话显示 malicious;有恶意行仍是 malicious;
计票、打分、_ACCUSING、域名 / 网址 / IP 一律不动(方案件
docs/reports/2026-12-20-1667-suspicious-verdict/design-1667.md §5)。

纯函数:不读盘、不 import _registry(LookupInput 定义在那里,import 会
绕回组合根),只收 Registry.lookup_key 逐源 ingest 之后手里的两样东西
(inp.observations / inp.attributes)。证据部分(分组、逐源记录)与 IP
路径同一套代码:_merge.group_observations + _merge.assess_evidence;
组字典经 _types.classification_to_dict 出海,键序不会出现第二种。
"""

from ._types import _ACCUSING, classification_to_dict
from ._merge import assess_evidence, group_observations
from . import _logodds as _lo


def conclusion_of(observations: list) -> tuple[str, int]:
    """哈希行的(结论, 举报源数)。

    规则(#1667 起,原设计稿 §5.1 三词 + 可疑档):有恶意行 →
    malicious;没有恶意行、只有可疑行 → suspicious(读法乙:suspicious
    是现成的态,不算新词);两者都没有、有良性行 → benign;什么行都没
    有(只有 informational)→ not_found(今天没有源只给 informational 哈希
    行;#1667 前带哈希行的源 verdict 恒 malicious,本 PR 起 loldrivers 会给
    suspicious;用例钉住)。
    举报源数照旧 = 所有指控章行(两档都算,Q3 裁:举报 = 指控章)的源
    里去掉聚合器源(转载别人清单的不算举报,名单单一真源 =
    _logodds.DERIVED_SOURCES,只对表、不碰系数运算)。
    """
    accusing = [o for o in observations if o.verdict in _ACCUSING]
    malicious = [o for o in observations if o.verdict == "malicious"]
    benign = [o for o in observations if o.verdict == "benign"]
    if malicious:
        conclusion = "malicious"
    elif accusing:
        # 指控章里只剩可疑档(#1667):源只说可疑,顶层就说可疑。
        conclusion = "suspicious"
    elif benign:
        conclusion = "benign"
    else:
        # 只有 informational 行也落这里 → not_found:设计稿 §5.1 表的字面结果,
        # 今天没有源只给 informational 哈希行(带哈希行的源不是恒 malicious,
        # loldrivers 给 suspicious);用例钉住。
        conclusion = "not_found"
    n_sources = len({_lo.publisher_of(o.source) for o in accusing
                     if o.source not in _lo.DERIVED_SOURCES})
    # #1059:同发布者算一个,与域名、网址共用 publisher_of。
    return conclusion, n_sources


def conclude(key: str, observations: list, attributes: dict) -> dict:
    """哈希键的结果行。observations、attributes 是 Registry.lookup_key 逐源
    ingest 之后手里的两样东西(inp.observations / inp.attributes);
    key_type / raw 留 None 由调用方填。不带 threat,不打分。
    retention 键留给 #1042/H3,本票不加。资产陈述的排序(_order_asset_stmts)
    留在调用方,这里只读传进来的 attributes。"""
    groups = group_observations(observations)
    classifications = {}
    for ctype, grp in groups.items():
        ca = assess_evidence(grp)
        # 印证另算(#1041 设计稿 §4.4):组内非聚合器的指控源 ≥2 才算,
        # 不经过衰减、不看 reliability(assess_evidence 恒 False,这里覆盖)。
        # #1059:按发布者数(同发布者算一个,与域名、网址共用 publisher_of)。
        acc_sources = {_lo.publisher_of(o.source) for o in grp
                       if o.verdict in _ACCUSING
                       and o.source not in _lo.DERIVED_SOURCES}
        ca.corroborated = len(acc_sources) >= 2
        # #1059:哈希行恒在键侧,组字典带同发布者三新键;三新键由
        # classification_to_dict 自己算并写出(只在真归并时),这里的
        # by_publisher=True 只放行那一步,本函数不参与归并(评审 P2-5)。
        # 现役数据上哈希行无同发布者成对源,逐字节不变(键侧重跑门按键型读数)。
        classifications[ctype] = classification_to_dict(ca, by_publisher=True)
    conclusion, n_sources = conclusion_of(observations)
    return {
        "key": key, "key_type": None, "raw": None,
        "conclusion": conclusion,
        "reporting_source_count": n_sources,
        "classifications": classifications,
        "attributes": {
            akey: [{"source": s.source, "value": s.value,
                    "native_type": s.native_type}
                   for s in stmts]
            for akey, stmts in attributes.items()
        },
        "error": None,
    }
