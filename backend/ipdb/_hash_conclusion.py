"""文件哈希的结论层(#1041,所有者 2026-12-11 裁「hash 只有惡意和非惡意,
不打分」;「没有源列过的叫未查出」2026-12-11 10:48 裁):查文件哈希不出
0–100 的置信度数字,只出三个词之一的结论 —— malicious(恶意)/
not_found(未查出)/ benign(非恶意)。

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

    规则(设计稿 §5.1,所有者 2026-12-11 点名三个词):有指控行
    (verdict in _ACCUSING)→ malicious;没有指控行也没有良性行
    (verdict == "benign")→ not_found;只有良性行 → benign。
    举报源数 = 有指控行的源里去掉聚合器源(转载别人清单的不算举报,
    名单单一真源 = _logodds.DERIVED_SOURCES,只对表、不碰系数运算)。
    """
    accusing = [o for o in observations if o.verdict in _ACCUSING]
    benign = [o for o in observations if o.verdict == "benign"]
    if accusing:
        conclusion = "malicious"
    elif benign:
        conclusion = "benign"
    else:
        # 只有 informational 行也落这里 → not_found:设计稿 §5.1 表的字面结果,
        # 今天不可达(三个带哈希行的源 verdict 恒 malicious);用例钉住。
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
