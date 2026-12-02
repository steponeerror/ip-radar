"""转载判式「剔弱侧」前提钉(#723;事实包
docs/reports/2026-11-26-arch-r4-landing/723-facts/findings.md §2–3,
2026-12-01 逐对实测 15 对:「转载者 > 原创者」0 对、平手 1 对
ziyadnz×ipsum 0.55=0.55;该平手对随 2026-12-02 撤源消失,断言按性质
写,再现平手对自动进钉)。

钉住的前提:声明 r 域里,`LINEAGE_ANCHORS` 全集(registry 按 republishes
声明灌装,#464 卡2上半)不存在转载者比原创者更可靠的对——锚判式
(`_logodds.dedup_lineage` 的「任一锚在场且系数 ≥ target 即剔 target」)
在声明值域剔的恒是转载侧。票面据此裁「判式暂不改,加一条测试钉住
前提」。

本测试红 = 新声明(或 _calibrated.json 覆盖)让转载者比原创者更可靠,
判式「剔转载侧」不再成立——要改判式(卡 2 下半),先过同数据重跑
比对(回放门)再合;不许为绿本钉而放宽断言。
"""
import ipdb._registry  # noqa: F401  # import 即灌装:build_default_registry
# 在模块尾执行(_registry.py:1288),SOURCE_RELIABILITY / LINEAGE_ANCHORS
# 全集就位;不 import 本模块直接读表拿到的是空字典,钉不到前提。

from ipdb._logodds import LINEAGE_ANCHORS, dedup_lineage, logit
from ipdb._merge import SOURCE_RELIABILITY


def test_lineage_anchor_declared_r_at_least_target():
    """前提钉:每对 (target, anchor) 满足 r(锚) ≥ r(转载者)。

    r 取 registry 灌装的 SOURCE_RELIABILITY(= 各源 class attr 声明值;
    _calibrated.json 的 default 域覆盖也算在内——校准把转载者抬过
    原创同样应红,#723 事实包 §2 实测仓内无此文件)。"""
    assert LINEAGE_ANCHORS, "LINEAGE_ANCHORS 为空 = 灌装没跑,前提钉不到"
    assert SOURCE_RELIABILITY, "SOURCE_RELIABILITY 为空 = 灌装没跑,前提钉不到"
    for target in sorted(LINEAGE_ANCHORS):
        for anchor in LINEAGE_ANCHORS[target]:
            r_target = SOURCE_RELIABILITY[target]
            r_anchor = SOURCE_RELIABILITY[anchor]
            assert r_anchor >= r_target, (
                f"转载者比原创者更可靠:{target}(r={r_target}) > "
                f"{anchor}(r={r_anchor})——锚判式「剔转载侧」的前提破,"
                f"要改 dedup_lineage(卡 2 下半),先过回放门再合(#723)")


def test_lineage_tie_pair_drops_republisher_side():
    """平手对(声明 r 相等)单独断言:判式「相等也剔」必须剔转载侧
    (宁少算),不许剔原创。#723 时代唯一平手 = ziyadnz×ipsum 0.55=0.55
    (事实包 §3 #13;2026-12-02 撤源后现役声明域无平手对,本断言
    按性质写不点名源——新平手对自动进本断言)。"""
    for target in sorted(LINEAGE_ANCHORS):
        for anchor in LINEAGE_ANCHORS[target]:
            r_target = SOURCE_RELIABILITY[target]
            r_anchor = SOURCE_RELIABILITY[anchor]
            if r_target != r_anchor:
                continue
            # 双员池跑真判式,系数口径 = LogOddsVoting 路径的 logit(声明 r)
            pool = [(target, logit(r_target)), (anchor, logit(r_anchor))]
            kept = [s for s, _ in dedup_lineage(pool)]
            assert kept == [anchor], (
                f"平手对 {target}×{anchor}(r 均={r_target})剔错了侧:"
                f"kept={kept},按「相等也剔转载侧」应剔 {target} 留 "
                f"{anchor}(#723)")
