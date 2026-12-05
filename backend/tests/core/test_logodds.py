"""log-odds 内核纯函数测试(spec 2026-08-29 §3)。数字全部手工推导。

brief 两处算术笔误已修正并留痕:
- 0.0625 = 2^-4 对应 240d(4 个半衰期),365d 实为 2^(-365/60)≈0.0147
- dedup 场景1 注释要求「derived 弱于非 derived」,系数应为 0.59 而非 0.69
"""
import math
import random
from datetime import datetime, timedelta, timezone

from ipdb._logodds import (
    logit, decay_factor, coefficient, dedup_lineage, accuser_pool,
    assertion_confidence, multicategory_posterior, asof_to_now,
    corroborated_after_dedup,
)


def test_logit_identity_and_clamp():
    assert round(1 / (1 + math.exp(-logit(0.85))) * 100) == 85   # σ(logit(p)) = p
    assert logit(1.0) == logit(0.98)                             # 上界钳制


def test_logit_lower_clamp_inputs_safe():
    """p=0/1e-7 不炸:下钳 1e-6 与上钳 0.98 对称(输入域 [0,1] 全安全,
    加固 2026-10-11 PR-1)。"""
    assert math.isfinite(logit(0.0))
    assert math.isfinite(logit(1e-7))
    assert logit(0.0) == logit(1e-6)                             # 钳位锚点


def test_decay_checkpoints():
    # h=60d:30d→0.707,120d→0.25,240d→0.0625(每 60d 减半)
    assert abs(decay_factor(30) - 0.7071) < 1e-3
    assert abs(decay_factor(60) - 0.5) < 1e-9
    assert abs(decay_factor(120) - 0.25) < 1e-9
    assert abs(decay_factor(240) - 0.0625) < 1e-9
    assert decay_factor(None) == 1.0


def test_decay_preserves_sign():
    """B3:衰减作用于系数整体,方向不变。"""
    now = datetime(2026, 8, 29, tzinfo=timezone.utc)
    fresh = coefficient(0.85, "2026-08-28T00:00:00+00:00", now=now)
    stale = coefficient(0.85, "2024-08-29T00:00:00+00:00", now=now)
    assert fresh > 0 and stale > 0 and stale < fresh


def test_unparseable_first_seen_no_decay():
    assert coefficient(0.7, "not-a-date") == logit(0.7)


def test_dedup_lineage_scenarios():
    # 场景1:derived 弱于非 derived → 被剔除
    out = dedup_lineage([("firehol", 0.59), ("blocklist_de", 0.62)])
    assert [s for s, _ in out] == ["blocklist_de"]
    # 场景2:derived 是最强 → 保留,非 derived 照常
    out = dedup_lineage([("firehol", 0.90), ("a", 0.40), ("b", 0.30)])
    assert sorted(s for s, _ in out) == ["a", "b", "firehol"]
    # 场景2b:derived 恰好相等 → 也剔除(spec §3.3「≥ 即剔」)
    out = dedup_lineage([("firehol", 0.62), ("blocklist_de", 0.62)])
    assert [s for s, _ in out] == ["blocklist_de"]
    # 场景3:全是 derived 且无锚对 → 全保留(锚对在场例外:弱侧回声剔,
    # grill Q2 2026-10-11 翻案,见 test_dedup_lineage_pure_derived_mirror_pair)
    out = dedup_lineage([("firehol", 0.5), ("ipsum", 0.4)])
    assert len(out) == 2


def test_dedup_lineage_pure_derived_mirror_pair():
    """grill Q2 翻案(2026-10-11):谱系锚判式对纯 derived 组同样生效——
    修复前纯 derived 早退全保留,firehol r=.5 + greensnow r=.6(OC=1.0
    镜像对,greensnow 原创内容被 firehol 再发布,包含度 ≥0.9,eval
    谱系簇 2026-09-01)同场时同一出版方算两票、corroborated 假真。
    修后 greensnow 在场且系数不低于 firehol → firehol 剔回声:单票
    (corroborated=len(dedup)≥2 → False),conf=σ(logit(.6))=60=单源 r。
    firehol 系数=logit(.5)·decay≡0,剔它不改任何分数——回放闸门 C2
    退化恒等由构造成立。"""
    gs = coefficient(0.6, None)                     # logit(.6),无龄不衰减
    out = dedup_lineage([("firehol", coefficient(0.5, None)),
                         ("greensnow", gs)])
    assert out == [("greensnow", gs)]               # 单票 → corroborated=False
    assert assertion_confidence([c for _, c in out]) == 60  # conf=单源 r


def test_dedup_lineage_mixed_pool_zero_change():
    """非 derived 在场行为零变(grill Q2 影响面):混合组里 firehol
    本就被「derived ≤ 最强非 derived」剔(0 ≤ logit(.55)),锚判式前移
    不改变保留集——本测试修复前后同绿,是影响面钉子而非红证。"""
    kept = dedup_lineage([("firehol", coefficient(0.5, None)),
                          ("greensnow", coefficient(0.6, None)),
                          ("blocklist_de", coefficient(0.55, None))])
    assert [s for s, _ in kept] == ["greensnow", "blocklist_de"]


def test_dedup_lineage_otx_pair_still_double_vote():
    """otx/otx_subscribed 互嵌无实测数字,不入锚表(grill Q2:无数字
    不入,现状钉死)——纯 derived 双票保持。"""
    out = dedup_lineage([("otx", coefficient(0.5, None)),
                         ("otx_subscribed", coefficient(0.5, None))])
    assert [s for s, _ in out] == ["otx", "otx_subscribed"]


def test_assertion_confidence_numbers():
    assert assertion_confidence([logit(0.85)]) == 85            # 单源 conf = r
    two = assertion_confidence([logit(0.65), logit(0.65)])      # 两独立 0.65
    assert two == 78                                            # σ(2×0.6190)≈0.775
    assert assertion_confidence([]) == 50                       # 无系数→中立


def test_multicategory_background_mass():
    # 单源 0.85 → 85(B1/A1:背景质量修复 softmax 单源 100 的 bug)
    p = multicategory_posterior({"HK": logit(0.85)})
    assert round(p["HK"] * 100) == 85
    # 等权 2:2 → 各 ~44%,背景 ~12%
    s = 2 * logit(0.65)
    p = multicategory_posterior({"HK": s, "US": s})
    assert abs(p["HK"] - p["US"]) < 1e-9
    assert 0.43 < p["HK"] < 0.45
    assert abs(sum(p.values()) - (1 - 1 / (math.exp(s) * 2 + 1))) < 1e-9  # 概率和 < 1


def test_dedup_lineage_greensnow_mirror_dropped():
    # greensnow mirrors firehol (containment ≥0.9, spec 2026-09-02-brief §5.1): as a derived
    # source it must never out-vote its non-derived competitor's ceiling.
    coeffs = [("firehol", 2.0), ("spamhaus", 1.5), ("greensnow", 1.4)]
    assert dedup_lineage(coeffs) == [("firehol", 2.0), ("spamhaus", 1.5)]


def test_dedup_lineage_anchor_scenarios():
    """DQ-1 谱系锚(emerging_threats ⊇ spamhaus DROP,/12 巨块回声审计
    实证):锚在场且系数不低于 target → 剔;缺席/更弱/单独 → 保留。"""
    # 双在场(emerging ≤)→ emerging 剔,spamhaus 保留
    assert dedup_lineage([("spamhaus", 2.2), ("emerging_threats", 1.7)]) == [
        ("spamhaus", 2.2)]
    # 相等也剔(与 derived 同判式,宁少算)
    assert dedup_lineage([("spamhaus", 1.7), ("emerging_threats", 1.7)]) == [
        ("spamhaus", 1.7)]
    # 锚缺席 → emerging 保留(非 derived,照常计票)
    assert dedup_lineage(
        [("emerging_threats", 1.7), ("blocklist_de", 0.6)]) == [
        ("emerging_threats", 1.7), ("blocklist_de", 0.6)]
    # 锚系数更低 → emerging 保留(锚不能压过更强证据)
    assert dedup_lineage(
        [("spamhaus", 1.0), ("emerging_threats", 1.7),
         ("blocklist_de", 0.6)]) == [
        ("spamhaus", 1.0), ("emerging_threats", 1.7), ("blocklist_de", 0.6)]
    # emerging 单独在场 → 保留
    assert dedup_lineage([("emerging_threats", 1.7)]) == [
        ("emerging_threats", 1.7)]


def test_dedup_lineage_drop12_echo_42_208(monkeypatch):
    """「42.208.0.0/12 回声」回归(DQ-1,审计 2026-10-06:firehol/
    spamhaus/emerging 在 42.128/160/208.0.0/12 边界逐位相同,每 IP 白
    得 3 个「独立」证人 rel .5/.85/.9,corroborated≥2 判真,14.9M IP
    受影响)。等新鲜度下系数 = logit(rel):spamhaus 最强、firehol 最弱。
    修复前(锚表空 = 旧行为):firehol 恒剔(derived 弱于最强非
    derived)→ 有效票 3→2,佐证门仍被回声凑满;修复后 emerging 因锚
    在场再剔 → 有效票 1,回声破。"""
    coeffs = [("firehol", logit(0.5)), ("emerging_threats", logit(0.85)),
              ("spamhaus", logit(0.9))]
    monkeypatch.setattr("ipdb._logodds.LINEAGE_ANCHORS", {})
    baseline = dedup_lineage(coeffs)
    assert [s for s, _ in baseline] == ["emerging_threats", "spamhaus"]  # 3→2
    monkeypatch.undo()
    assert dedup_lineage(coeffs) == [("spamhaus", logit(0.9))]  # →1


def test_accuser_pool_max_per_source_and_sorted():
    """同源多条观测只计最强单条断言(spec §3.3 宁少算);输出按源名
    sorted(issue #244 排序口径统一,grill Q2 2026-10-30)。"""
    entries = [
        ("spamhaus", 0.5, None),        # 同源两条,弱者在先
        ("abuseipdb", 0.7, None),
        ("spamhaus", 0.9, None),        # 强者胜出
    ]
    pool = accuser_pool(entries, "blacklist")
    assert pool == [("abuseipdb", logit(0.7)), ("spamhaus", logit(0.9))]


def test_accuser_pool_insertion_order_irrelevant():
    """插入序不影响池内容与序位(生产 _merge 从插入序改 sorted 的
    行为面钉子:仅池列表序变化,集合与逐位系数不变)。"""
    a = [("zeta", 0.8, None), ("alpha", 0.6, None), ("mid", 0.7, None)]
    assert accuser_pool(a, "blacklist") == accuser_pool(reversed(a), "blacklist")
    assert [s for s, _ in accuser_pool(a, "blacklist")] == ["alpha", "mid", "zeta"]


def test_accuser_pool_dedup_integration():
    """derived 弱于最强非 derived → 剔(与直调 dedup_lineage 同判);
    无 first_seen → 不衰减。"""
    pool = accuser_pool(
        [("firehol", 0.5, None), ("spamhaus", 0.9, None)], "blacklist")
    assert pool == [("spamhaus", logit(0.9))]


def test_accuser_pool_now_anchor_passthrough():
    """now(时钟锚 F2/S37)透传 coefficient:同 entries 不同锚刻
    衰减不同;None → 墙钟默认路径同直调。"""
    now = datetime(2026, 8, 29, tzinfo=timezone.utc)
    fresh = accuser_pool(
        [("s", 0.85, "2026-08-28T00:00:00+00:00")], "blacklist", now=now)
    stale = accuser_pool(
        [("s", 0.85, "2020-08-28T00:00:00+00:00")], "blacklist", now=now)
    assert fresh == [("s", coefficient(0.85, "2026-08-28T00:00:00+00:00", now=now))]
    assert stale[0][1] < fresh[0][1]
    assert accuser_pool([("s", 0.7, "not-a-date")], "blacklist") == \
        [("s", logit(0.7))]


def test_accuser_pool_per_entry_ctype_cross_group(monkeypatch):
    """跨组池化(issue #246,_types.threat_summary 判例):entry 携第 4 元
    ctype,衰减按各证据自己类型的半衰期;第 4 元缺省回退形参 ctype。
    DECAY_OVERRIDES 现为空表(全类型 60d,两路径同值——零行为变更),
    注入 override 后分道:钉语义,不钉空表现状。"""
    now = datetime(2026, 10, 31, tzinfo=timezone.utc)
    fs = "2026-10-01T00:00:00+00:00"          # 龄 30d
    # 空表现状:跨组两源同 r 同刻,ctype 异名但同半衰期 → 与显式单
    # ctype 直算逐位相同(收编前后零行为变更的护栏)
    assert accuser_pool(
        [("abuseipdb", 0.9, fs, "scanner"), ("threatfox", 0.9, fs, "c2-server")],
        now=now)[0][1] == coefficient(0.9, fs, "scanner", now=now)
    # 注入 scanner 半衰期 600d → 30d 龄仅衰 ~3.4%,显著高于 60d 半衰期
    # 的 0.707 衰减;无 override 的 c2-server 与缺省回退形参的 zeta
    # 同刻同 r 同 h → 系数逐位相同
    monkeypatch.setattr("ipdb._logodds.DECAY_OVERRIDES", {"scanner": 600.0})
    out = accuser_pool(
        [("abuseipdb", 0.9, fs, "scanner"),   # 第 4 元 scanner(600d)
         ("threatfox", 0.9, fs, "c2-server"),  # 第 4 元无 override(60d)
         ("zeta", 0.9, fs)],                   # 缺省回退形参 blacklist(60d)
        "blacklist", now=now)
    assert out == [
        ("abuseipdb", coefficient(0.9, fs, "scanner", now=now)),
        ("threatfox", coefficient(0.9, fs, "c2-server", now=now)),
        ("zeta", coefficient(0.9, fs, "blacklist", now=now)),
    ]
    assert out[0][1] > out[1][1] == out[2][1]


def test_last_seen_clock_preferred_over_first_seen():
    """#523 裁决 Q26 + 返工裁决(2026-11-28):两个时间都可解析时取较晚
    的当「最近见到」(年龄取小);只有一个可解析就用那一个;两个都缺
    → 不衰减。手工推导锚逐一钉。"""
    now = datetime(2026, 8, 29, tzinfo=timezone.utc)
    fs = "2026-05-31T00:00:00+00:00"      # 龄 90d
    ls = "2026-08-28T00:00:00+00:00"      # 龄 1d
    fresh = coefficient(0.85, fs, now=now, last_seen=ls)
    assert fresh == logit(0.85) * 2 ** (-1 / 60)
    assert fresh > coefficient(0.85, fs, now=now)
    # 返工裁决:ls 早于 fs(上游给错)→ 取较晚的 fs,与旧时钟逐位相同
    # ——这是 threatfox 那 136 条「ls 早几小时」回到保守旧时钟的依据
    assert coefficient(0.85, fs, now=now, last_seen="2026-05-30T00:00:00+00:00") \
        == coefficient(0.85, fs, now=now)
    # 脏 last_seen → 退 first_seen,与不传 last_seen 逐位相同(旧镜像里
    # 双填同值,这是「五源分数不变」读数的函数级依据)
    assert coefficient(0.85, fs, now=now, last_seen="junk") \
        == coefficient(0.85, fs, now=now)
    # 两处都缺 → None 龄不衰减
    assert coefficient(0.85, None, now=now) == logit(0.85)
    # 五个改键源在生产里的真实形状:fs 缺 + ls 有值(返工评审 4)
    assert coefficient(0.85, None, now=now, last_seen=ls) \
        == logit(0.85) * 2 ** (-1 / 60)


def test_accuser_pool_5tuple_single_ts_shape(monkeypatch):
    """返工评审 4:五元组 (src, r, None, ctype, ls) —— 五个改键源在生产
    details 里的真实形状(first_seen 为空 + last_seen 有值):池子系数
    必须按 ls 衰减,fs 为 None 不得把证据打成「无时间=满权重」。"""
    now = datetime(2026, 10, 31, tzinfo=timezone.utc)
    ls = "2026-10-30T00:00:00+00:00"       # 龄 1d
    out = accuser_pool(
        [("stopforumspam", 0.7, None, "spam", ls)], now=now)
    assert out == [("stopforumspam",
                    coefficient(0.7, None, "spam", now=now, last_seen=ls))]
    assert out[0][1] < logit(0.7)          # 确实在衰减,不是满权重


def test_accuser_pool_5tuple_last_seen(monkeypatch):
    """#523 五元组:第 4 元仍是逐条 ctype,末位才是 last_seen;老写法
    (3/4 元)继续可用。注入 scanner 半衰期 600d 让「ctype 生效」与
    「last_seen 生效」都可分辨。"""
    now = datetime(2026, 10, 31, tzinfo=timezone.utc)
    fs = "2026-07-02T00:00:00+00:00"       # 龄 120d
    ls = "2026-10-30T00:00:00+00:00"       # 龄 1d
    monkeypatch.setattr("ipdb._logodds.DECAY_OVERRIDES", {"scanner": 600.0})
    out = accuser_pool(
        [("abuseipdb", 0.9, fs, "scanner", ls)], now=now)
    assert out == [("abuseipdb", coefficient(0.9, fs, "scanner", now=now,
                                              last_seen=ls))]
    assert out[0][1] > coefficient(0.9, fs, "scanner", now=now)   # 时钟变年轻
    # 四元老写法仍可用(末位缺席 → 时钟退 first_seen,零漂移)
    assert accuser_pool([("x", 0.9, fs, "scanner")], now=now) == \
        [("x", coefficient(0.9, fs, "scanner", now=now))]
    # 三元老写法仍可用(组级 ctype 形参)
    assert accuser_pool([("x", 0.9, fs)], "scanner", now=now) == \
        [("x", coefficient(0.9, fs, "scanner", now=now))]


def test_accuser_pool_cross_group_with_asof_anchor():
    """跨组池化 × asof 时钟锚(F2/S37)联合直断——生产 _types.threat_summary
    的调用形态(4 元组 + now=asof_to_now(asof)):锚回拨 → 证据更
    「年轻」→ 系数更高;epoch 秒锚经 asof_to_now 与 datetime 锚同刻
    (生产链路:_types.asof → helper now,月度读数可复现)。"""
    t0 = datetime(2026, 10, 31, tzinfo=timezone.utc)
    fs = "2026-10-01T00:00:00+00:00"
    entries = [("abuseipdb", 0.9, fs, "scanner"),
               ("threatfox", 0.9, fs, "c2-server")]
    fresh = accuser_pool(entries, now=t0)                     # 龄 30d
    past = accuser_pool(entries, now=t0 - timedelta(days=20))  # 锚回拨 20d → 龄 10d
    assert past[0][1] > fresh[0][1]
    assert past == accuser_pool(entries, now=asof_to_now(
        (t0 - timedelta(days=20)).timestamp()))
    assert accuser_pool(entries, now=asof_to_now(t0.timestamp())) == fresh


def test_dedup_lineage_multi_anchor_any_hit_drops(monkeypatch):
    """#464 卡2上半:一个 target 可声明多锚,任一锚在场且系数不低于
    target 即剔(判式逐锚不变,宁少算)。mutation ② 钉:实现退化成只看
    第一个锚时,首锚缺席/次锚在场的用例必红。"""
    monkeypatch.setattr("ipdb._logodds.LINEAGE_ANCHORS", {"t": ("a1", "a2")})
    # 首锚缺席、次锚在场且更强 → 剔
    assert dedup_lineage([("t", logit(0.55)), ("a2", logit(0.70))]) == [
        ("a2", logit(0.70))]
    # 次锚恰等 → 也剔(宁少算;首锚在场但更弱不拦判)
    assert dedup_lineage([("t", logit(0.70)), ("a1", logit(0.10)),
                          ("a2", logit(0.70))]) == [
        ("a1", logit(0.10)), ("a2", logit(0.70))]
    # 两锚都在场但都更弱 → 保留(锚不能压过更强证据)
    assert dedup_lineage([("t", logit(0.90)), ("a1", logit(0.60)),
                          ("a2", logit(0.70))]) == [
        ("t", logit(0.90)), ("a1", logit(0.60)), ("a2", logit(0.70))]
    # 锚全缺席 → 保留
    assert dedup_lineage([("t", logit(0.55))]) == [("t", logit(0.55))]


def test_dedup_lineage_ustc_blackip_declared_chain():
    """#464 实声明计分面(registry 灌装后的现行表):ustc_blackip 转载
    spamhaus + emerging_threats(2026-11-26 实测包含率 100.0%/99.66%),
    同场两原创俱在且系数更高 → 转载者剔回声,单票;原创缺席 → 转载者
    照常计票。mutation ① 钉:去掉 ustc_blackip 的 republishes 声明,
    首断言转红(表少一对,转载者被计票)。"""
    coeffs = [("spamhaus", logit(0.90)), ("emerging_threats", logit(0.85)),
              ("ustc_blackip", logit(0.55))]
    assert dedup_lineage(coeffs) == [("spamhaus", logit(0.90))]
    assert dedup_lineage([("ustc_blackip", logit(0.55))]) == [
        ("ustc_blackip", logit(0.55))]


def test_dedup_lineage_declared_republisher_dropped(monkeypatch):
    """转载声明计分面(现役声明):firehol 转载 greensnow/spamhaus/
    emerging_threats/ustc_blackip(firehol.py republishes)。同场任一锚
    在场且系数不低于它 → 转载者被剔,锚都留(两个第一手源可亮印证旗);
    锚全缺席 → 转载者自留。

    历史注:本测试原钉 ziyadnz 四锚(#641/#662/#687/#665,含「全派生池
    系数相等也剔」的 ipsum 平手腿);ziyadnz 随 2026-12-02 撤源退场,
    声明冻结面由 tests/eval/test_eval_config.py 钉,平手边界改由下方
    合成锚钉判式本身(现役声明无平手对,#723 前提钉同律)。
    """
    fh = logit(0.50); gs = logit(0.60); sp = logit(0.90)
    assert dedup_lineage([("firehol", fh), ("spamhaus", sp)]) == [
        ("spamhaus", sp)]
    assert dedup_lineage([("firehol", fh), ("spamhaus", sp),
                          ("greensnow", gs)]) == [("spamhaus", sp)]
    # greensnow 同场被派生剔除规则先剔(系数 ≤ 最强非 derived);
    # 纯派生池里 greensnow 幸存(无非 derived 参照,锚判式接管):
    assert dedup_lineage([("firehol", fh), ("greensnow", gs)]) == [
        ("greensnow", gs)]
    assert dedup_lineage([("firehol", fh)]) == [("firehol", fh)]
    # 「相等也剔」边界(宁少算):锚系数 == 转载者系数同样剔转载侧。
    # 现役声明域无平手对,合成锚钉判式(不碰注册表)。
    import ipdb._logodds as _lo
    monkeypatch.setattr(_lo, "LINEAGE_ANCHORS", {"tie_rep": ("tie_orig",)})
    t = logit(0.60)
    assert dedup_lineage([("tie_rep", t), ("tie_orig", t)]) == [("tie_orig", t)]


def test_dedup_lineage_never_empties_nonempty_pool():
    """现行谱系表(DERIVED_SOURCES/LINEAGE_ANCHORS)下,dedup_lineage
    对任何非空源池输出非空(PR #250 第 1 轮审查 B席 P2-1;#246 把
    threat_summary 判空从 `if pool:` 改 `if deduped:` 所依赖的不变式)。
    穷举现行两表构造的全部相关池(derived 成员 ∪ 锚表键 ∪ 锚表值 ∪
    一个普通非 derived 源),系数剖面取全相等(「≥ 即剔」的并列最坏
    面)/升序/降序/随机种子三抽;只断言性质(非空 + 确有池被剔小、
    断言非平凡),不镜像实现。未来谱系表改出可整池剔空的形态(如互为
    锚的环)即红。表扩张超过 20 名时退化为分层采样(单/双源全量 +
    随机池;#469 评审 B5:表 13→18 已越过旧线 15,提线到 20,n=18
    穷举实测 6.9s / 1,572,858 次 dedup 调用,2026-11-26)。"""
    import ipdb._logodds as lo
    universe = sorted(set(lo.DERIVED_SOURCES) | set(lo.LINEAGE_ANCHORS)
                      | {a for t in lo.LINEAGE_ANCHORS.values() for a in t}
                      | {"blocklist_de"})
    assert len(universe) >= 5          # 现行表非退化(防空表误跑成恒真)
    n = len(universe)
    rng = random.Random(20261031)
    if n <= 20:
        # 全部非空子集(位掩码)。n=18 实测穷举 6.9s(2026-11-26,评审
        # B5 提线 15→20);再涨(≥21 名,穷举约 60s+)走下面采样。
        subsets = range(1, 1 << n)
    else:                              # 表扩张:分层采样保时效
        subsets = [1 << i for i in range(n)]
        subsets += [(1 << i) | (1 << j)
                    for i in range(n) for j in range(i + 1, n)]
        subsets += [rng.getrandbits(n) or 1 for _ in range(20000)]
    profiles = [
        [1.0] * n,                                     # 全相等:并列最坏面
        [float(i + 1) for i in range(n)],              # 升序
        [float(n - i) for i in range(n)],              # 降序
    ] + [[rng.uniform(0.05, 2.5) for _ in range(n)] for _ in range(3)]
    shrank = 0
    for mask in subsets:
        for coeffs in profiles:
            pool = [(universe[i], coeffs[i])
                    for i in range(n) if mask >> i & 1]
            out = dedup_lineage(pool)
            assert out, f"非空池被剔空: {pool}"
            shrank += len(out) < len(pool)
    assert shrank > 0                  # 现行表下确有剔除发生(断言非平凡)


# ── 印证旗判式单一真源(#522,2026-11-28 丙口径)──

def test_corroborated_after_dedup_two_first_hand_true():
    """两个非派生且系数 > 0 的源 ≥2 → True(旗的本义不变)。"""
    assert corroborated_after_dedup(
        [("threatfox", 1.7), ("abuseipdb", 1.1)]) is True


def test_corroborated_after_dedup_pure_derived_pair_false():
    """#522 情形①:两个聚合器抄同一批上游,不是两票(扫描面纯派生
    丢旗共 64,044 组,含两个都非零的回声对与含零系数的回声对)。变异③
    (去掉「非派生」条件)→ 本测试红。"""
    assert corroborated_after_dedup(
        [("otx", 0.2), ("otx_subscribed", 0.4)]) is False
    assert corroborated_after_dedup(
        [("otx", 0.1872), ("cps_collected_iocs", 0.0)]) is False


def test_corroborated_after_dedup_negative_coeff_not_a_vote():
    """系数为负 = 对分数有反向贡献,不算一票(评审后主会话裁,#522
    返工):可靠性校准可压到 0.5 以下(_registry._calibrated,如
    dshield 0.01)。变异(改回 `c != 0.0`)→ 本测试红。"""
    assert corroborated_after_dedup(
        [("dshield", -4.6), ("calibrated_low", -4.6)]) is False
    # 负系数第一手也不抬旗:1 个正贡献票不足两票
    assert corroborated_after_dedup(
        [("threatfox", 1.7), ("dshield", -4.6)]) is False


def test_corroborated_after_dedup_zero_coeff_does_not_lift():
    """#522 情形②:r=0.5 → logit=0 → 系数恒 0,第一手源也不抬旗
    (本票扫描件:零系数抬旗 938 + 一票第一手配零系数/派生回声 318,
    dev/arch-r4-scan/i522_corrob_pinned.json)。变异②(去掉「系数
    > 0」条件)→ 本测试红。"""
    assert corroborated_after_dedup(
        [("threatfox", 0.0), ("tweetfeed", 0.0)]) is False
    assert corroborated_after_dedup(
        [("threatfox", 1.7), ("tweetfeed", 0.0)]) is False


def test_corroborated_after_dedup_first_hand_plus_derived_echo_false():
    """1 个第一手正系数票 + 派生回声(即使派生更强、dedup 幸存)不足两票
    (读数①形 157 组)。"""
    assert corroborated_after_dedup(
        [("abuseipdb", 1.386), ("otx", 2.197)]) is False


def test_corroborated_after_dedup_empty_and_solo_false():
    assert corroborated_after_dedup([]) is False
    assert corroborated_after_dedup([("threatfox", 1.7)]) is False


def test_corroborated_after_dedup_derived_stronger_still_counts_first_hands():
    """派生源在场不稀释:非派生且系数 > 0 ≥2 照样 True(派生幸存票只进占比
    披露,不影响旗)。"""
    assert corroborated_after_dedup(
        [("abuseipdb", 1.386), ("spamhaus", 1.0), ("otx", 2.197)]) is True


# ── #701 同源多观测时钟合并(首见取最早、最近见到取最晚)──────────

def test_source_ts_semantics_lookup():
    """语义查法(#701):注册表按源名查 single_timestamp_means——真实
    声明源(abuseipdb,#523 五改键之一)返回 last_seen;未登记名按缺省
    first_seen。真路径接线钉子(测试不打桩,#615 基线闸:新增测试
    不加 monkeypatch.setattr)。"""
    from ipdb._logodds import _source_ts_semantics
    assert _source_ts_semantics("abuseipdb") == "last_seen"
    assert _source_ts_semantics("no-such-source-in-registry") == "first_seen"


def test_source_ts_semantics_refills_after_install_sources():
    """#832 顺序敏感回归:同实例写门换表(install_sources)后缓存必须重灌,
    不能靠 default 对象身份判定。真路径接线钉子(不打桩):先真表灌缓存,
    再换假表(无 abuseipdb)断言落缺省 first_seen,还原真表后必须回到
    last_seen——修复前单比身份会读 stale 表,中间断言红(#832 污染机制:
    test_registry_new 的 install_sources 桩窗口把缓存灌成假表后,夹具还原
    同一实例,缓存不失效)。自还原,不依赖卸载夹具。"""
    from ipdb import _registry
    from ipdb._logodds import _source_ts_semantics
    snap = _registry.sources()
    assert _source_ts_semantics("abuseipdb") == "last_seen"   # 真表灌缓存

    class _Fake832:
        name = "fake832"

    _registry.install_sources([_Fake832()])
    assert _source_ts_semantics("fake832") == "first_seen"     # 假表重灌
    assert _source_ts_semantics("abuseipdb") == "first_seen"   # 真 ab源不在假表

    _registry.install_sources(list(snap))                       # 还原真表
    assert _source_ts_semantics("abuseipdb") == "last_seen"    # 必须再次重灌


def test_accuser_pool_clock_merge_first_seen_takes_min():
    """#701 主案:同源两行 fs 新旧不同、ls 全缺(first_seen 语义源)→
    系数按最早 fs 算,不再落在最新行(旧取法 = fs_max,钟被喂年轻)。
    threatfox 镜像形状(多行 IOC,fs 漂移)的函数级钉子;把 min 改回
    max 本用例必红。源名未注册 → 缺省 first_seen 语义,免注册表桩
    (#615)。"""
    now = datetime(2026, 12, 1, tzinfo=timezone.utc)
    old_fs, new_fs = "2026-04-07T00:00:00+00:00", "2026-09-14T00:00:00+00:00"
    entries = [
        ("logodds-701-src", 0.85, new_fs),   # 新 fs 在先(旧取法胜出行)
        ("logodds-701-src", 0.85, old_fs),
    ]
    pool = accuser_pool(entries, "c2-server", now=now)
    assert pool == [("logodds-701-src",
                     coefficient(0.85, old_fs, "c2-server", now=now))]
    assert pool[0][1] < coefficient(0.85, new_fs, "c2-server", now=now)


def test_accuser_pool_clock_merge_last_seen_takes_max():
    """#701:同源两行 ls 不同 → 取最晚(last_seen 一律 max);合并钟
    = max(max fs, max ls) = 旧逐行最大有效钟,系数与旧取法逐位同值
    (fact-pack Q3:「last_seen 取 max 在钟龄意义上已是现状」)。"""
    now = datetime(2026, 12, 1, tzinfo=timezone.utc)
    entries = [
        ("logodds-701-src", 0.9, "2026-06-01T00:00:00+00:00", "scanner",
         "2026-08-01T00:00:00+00:00"),
        ("logodds-701-src", 0.9, "2026-07-01T00:00:00+00:00", "scanner",
         "2026-08-15T00:00:00+00:00"),
    ]
    pool = accuser_pool(entries, now=now)
    assert pool == [("logodds-701-src", coefficient(
        0.9, "2026-06-01T00:00:00+00:00", "scanner", now=now,
        last_seen="2026-08-15T00:00:00+00:00"))]


def test_accuser_pool_clock_merge_last_seen_semantics_fs_takes_max():
    """#701:last_seen 语义源(真实注册源 abuseipdb,#523 五改键之一)
    的「唯一时间」= 最近一次见到,多行取 max(fs) 而非 min——取错方向
    会把钟退回最早一行。本用例与 min 变异互斥(max 改 min 本用例红)。
    带 first_seen 是镜像滞后期的形状(生产里 #523 后 abuseipdb 只写
    last_seen,#702 评审 N5);作为语义分支的单元测试成立。"""
    now = datetime(2026, 12, 1, tzinfo=timezone.utc)
    entries = [
        ("abuseipdb", 0.9, "2026-01-01T00:00:00+00:00", "abuse"),
        ("abuseipdb", 0.9, "2026-10-01T00:00:00+00:00", "abuse"),
    ]
    pool = accuser_pool(entries, now=now)
    assert pool == [("abuseipdb",
                     coefficient(0.9, "2026-10-01T00:00:00+00:00", "abuse",
                                 now=now))]


def test_accuser_pool_clock_merge_ls_older_than_fs_clamped():
    """#701 + #523 返工裁决既有钳制:合并出 ls* < fs* 的上游错值组合
    (行 A 只有旧 fs,行 B 新 fs + 更早 ls)→ _age_days 取较晚者
    (= fs*,#702 评审 N4:正系数域里是较高系数的那个选择,仍 ≤ 旧逐行
    max),不另判。"""
    now = datetime(2026, 12, 1, tzinfo=timezone.utc)
    entries = [
        ("logodds-701-src", 0.85, "2026-06-01T00:00:00+00:00"),
        ("logodds-701-src", 0.85, "2026-08-01T00:00:00+00:00", "scanner",
         "2026-05-01T00:00:00+00:00"),   # ls 早于合并后 fs*
    ]
    pool = accuser_pool(entries, now=now)
    assert pool == [("logodds-701-src",
                     coefficient(0.85, "2026-06-01T00:00:00+00:00", "scanner",
                                 now=now))]


def test_accuser_pool_clock_merge_never_raises_any_coeff():
    """#701 「只降不升」:任一同源多行输入,合并后系数 ≤ 旧逐行 max
    取法,r 取任何符号(fact-pack §1 全镜像模拟无地址分数上升;
    #702 评审 M2 更正:负系数域同样成立——池取 max 本落在最老一行,
    合并钟不早于最早行钟,只会更负或不变,不存在「向 0 升」)。
    前提 = 各 ctype 半衰期相同(DECAY_OVERRIDES 空,本用例同 ctype);
    跨 ctype × 按类型半衰期的已知边界另见
    test_accuser_pool_cross_ctype_shared_clock。严格档(两行 fs 可解析
    且不同、ls 全不可解析)用严格 <,让 min→max 主变异必红(#702
    评审 S3:原版在该档取 ≤ 是恒真式)。"""
    now = datetime(2026, 12, 1, tzinfo=timezone.utc)
    fss = ["2026-01-01T00:00:00+00:00", "2026-05-01T00:00:00+00:00",
           "2026-09-01T00:00:00+00:00", None, "not-a-date"]
    lss = [None, "2026-07-01T00:00:00+00:00", "2026-11-01T00:00:00+00:00",
           "junk"]
    for r in (0.4, 0.55, 0.7, 0.85, 0.95):   # 0.4 = 负系数域(M2 更正后入域)
        for fs_a in fss:
            for ls_a in lss:
                for fs_b in fss:
                    entries = [("logodds-701-src", r, fs_a, "abuse", ls_a),
                               ("logodds-701-src", r, fs_b, "abuse")]
                    merged_c = accuser_pool(entries, now=now)[0][1]
                    old_c = max(
                        coefficient(r, fs_a, "abuse", now=now, last_seen=ls_a),
                        coefficient(r, fs_b, "abuse", now=now))
                    strict = (r > 0.5
                              and fs_a in fss[:3] and fs_b in fss[:3]
                              and fs_a != fs_b
                              and ls_a in (None, "junk"))
                    # r ≤ 0.5 时该形状合并钟 = 最老行钟,合并 = 旧 max
                    # (相等非严格),严格档只设在正系数域
                    if strict:
                        assert merged_c < old_c, (r, fs_a, ls_a, fs_b)
                    else:
                        assert merged_c <= old_c + 1e-12, (r, fs_a, ls_a, fs_b)


def test_accuser_pool_cross_ctype_shared_clock():
    """跨组池化下同源不同 ctype(#702 评审 S3/M1 反例档):合并钟全源
    共享,半衰期查表仍按各行类型(空表现状 = 同值)。按类型半衰期
    (#543 填 DECAY_OVERRIDES)落地后,最年轻一行的钟会借给别的 ctype、
    系数可能高于旧逐行 max——这里会升,是已知边界(反例推导见 #702
    评审报告 ①);届时须改按 (r, ctype) 各取各的 ls 或另票。
    空表现状逐位钉:两 ctype 同值 = 最早 fs 的系数,不随新 fs 行变年轻。"""
    now = datetime(2026, 12, 1, tzinfo=timezone.utc)
    entries = [
        ("logodds-701-src", 0.85, "2026-01-01T00:00:00+00:00", "c2-server"),
        ("logodds-701-src", 0.85, "2026-09-01T00:00:00+00:00", "scanner"),
    ]
    pool = accuser_pool(entries, now=now)
    assert pool == [("logodds-701-src",
                     coefficient(0.85, "2026-01-01T00:00:00+00:00",
                                 "c2-server", now=now))]
    assert pool[0][1] == coefficient(0.85, "2026-01-01T00:00:00+00:00",
                                     "scanner", now=now)   # 空 = 同半衰期
    assert pool[0][1] < coefficient(0.85, "2026-09-01T00:00:00+00:00",
                                    "scanner", now=now)    # 未被新行喂年轻


# ── #543/#698 半衰期表绊线(票 B 第三件;#804 收口成 decay_table_errors
# ── 纯函数 + 阳性对照——空表下两条绊线是空转的,循环体删掉照样绿,#804
# ── 把「绊线真的会红」钉进测试(#698 变异证据的手工操作转正)──

def test_decay_table_errors_positive_controls():
    """绊线的阳性对照(#804 设计 §3.2):拼错键、非正值、不该进表的键
    都要被 decay_table_errors 点名;合法行(scanner=30.0)干净。
    变异证据(#698):临时把表改成 {"scaner": 30.0}(拼错)→ 红的
    手工操作,由本用例转正为常驻机检。"""
    from ipdb._logodds import decay_table_errors
    assert decay_table_errors({"scaner": 30.0})            # 拼错 → 无声回落 60d
    assert decay_table_errors({"scanner": 0.0})
    assert decay_table_errors({"scanner": -5.0})
    assert decay_table_errors({"tor": 30.0})               # ADR 0023 决策 6:年龄≈零
    assert decay_table_errors({"blacklist": 30.0})         # ADR 0023 决策 6:上游重写时间(ziyadnz)
    assert decay_table_errors({"dns": 30.0})               # 良性标签
    assert decay_table_errors({"scanner": True})           # bool 不是合法半衰期值(#896 评审 S9)
    assert decay_table_errors({"scanner": "30"})           # 字符串值(#896 评审 S9)
    assert decay_table_errors({"scanner": float("nan")})   # NaN:非正数值档(#896 评审 S9)
    assert decay_table_errors({"scanner": 30.0}) == {}


def test_decay_overrides_real_table_clean():
    """现行 DECAY_OVERRIDES 全表干净(#804):表空(方案甲现状)恒过;
    将来填值时本用例把整张表按全部绊线档过一遍。
    变异记录(#896 评审 S10):临时把表注入 {"tor": 30.0}(五档之一)
    → 本用例红,还原复绿(实测 2026-12-05 修批)。"""
    from ipdb._logodds import DECAY_OVERRIDES, decay_table_errors
    assert decay_table_errors(DECAY_OVERRIDES) == {}


def test_decay_overrides_keys_must_be_classification_types():
    """绊线(#543 §3.5②,原名保留;#804 起改调 decay_table_errors):
    DECAY_OVERRIDES 键拼错类型名会经 half_life_for.get 无声回落 60d
    缺省——表有行没效果,还让人以为「该类型已特殊处理」。本绊线只
    查「词表外键」档;其余档归 values 用例与阳性对照。"""
    import ipdb._logodds as lo
    from ipdb._classification import CLASSIFICATION_TYPES
    bad = {k: why for k, why in lo.decay_table_errors(lo.DECAY_OVERRIDES).items()
           if k not in CLASSIFICATION_TYPES}
    assert not bad, (
        f"DECAY_OVERRIDES 有不在 CLASSIFICATION_TYPES 里的键(拼错类型名"
        f"会无声回落 60d,该行等于没写): {bad}")


def test_decay_overrides_values_must_be_positive():
    """绊线值域(评审返工建议 2,原名保留;#804 起改调
    decay_table_errors):h≤0 会两处炸/反向——h=0 时 decay_factor 的
    2^(−age/0) 除零;负 h 给出 >1 的因子(越老越强,钟反向)。值必须
    > 0;「≤ 60(比缺省还短)是否钉死」等主人另裁,不在本绊线范围
    (ADR 0023 决策 6 给放宽留了多一档证据的口子)。"""
    import ipdb._logodds as lo
    bad = {k: why for k, why in lo.decay_table_errors(lo.DECAY_OVERRIDES).items()
           if why.startswith("非正数值")}
    assert not bad, (
        f"DECAY_OVERRIDES 有非正数值(h=0 会除零,负 h 因子>1 钟反向): "
        f"{bad}")


def test_strongest_ctype_tie_takes_earlier_entry():
    """类型归属并列规则(评审返工必改 1):同源多条证据系数并列时取
    条目序更早的一条(min((-coef, i, ct)):系数取大、序取小)。
    旧回放门/layered 各写的 max((coef, i, ct)) 元组比较并列取 i 更大
    = 更晚条目,与注释相反——本用例把真「更早」钉死。"""
    from datetime import datetime, timezone
    from ipdb._logodds import accuser_pool, strongest_ctype
    now = datetime(2026, 11, 25, tzinfo=timezone.utc)
    # 同源两条无时间戳证据(系数恒并列,不随表/钟动):更早条目是 scanner
    entries = [("blocklist_netua", 0.70, None, "scanner", None),
               ("blocklist_netua", 0.70, None, "blacklist", None)]
    pool = accuser_pool(entries, now=now)
    assert strongest_ctype(entries, pool, now=now) == "scanner"
    # 反转条目序 → 归属跟着翻(证明钉的是「条目序」不是类型名字典序)
    entries_rev = list(reversed(entries))
    pool_rev = accuser_pool(entries_rev, now=now)
    assert strongest_ctype(entries_rev, pool_rev, now=now) == "blacklist"


def test_strongest_ctype_empty_pool_and_no_match_none():
    """池空 / 条目不匹配(防御面)→ None,调用方宁少算不记(#543 票 B)。"""
    from ipdb._logodds import strongest_ctype
    entries = [("s", 0.7, None, "scanner", None)]
    assert strongest_ctype(entries, [], now=None) is None
    assert strongest_ctype([], [("s", 1.0)], now=None) is None


def test_threat_summary_top_confidence_with_filled_table_hand_calc(monkeypatch):
    """#543 §3.5① 生产链路端到端(票 B):表非空时 _types.threat_summary
    顶层 confidence = 手算池(同一张表、同一锚刻)的 σ(Σcoeff)——
    此前只有 accuser_pool 函数级(test_threat_summary_pool_uses_last_seen
    _hand_calc,test_last_seen_chain.py),本用例把链补穿到 threat_summary。
    用例形状同上条(threatfox + stopforumspam 双源 c2-server,asof 固定,
    龄 91d 让 30d/60d 两表的差距大过 round 整数化);注入
    {"c2-server": 30.0} 让表可分辨,并加空表对照(30d 半衰期压得更低,
    证明表确实流进了生产链)。"""
    from datetime import datetime, timezone

    from ipdb._logodds import accuser_pool, asof_to_now, assertion_confidence
    from ipdb._merge import _ACCUSING, _assess_classification
    from ipdb._types import EvidenceObservation, LookupResult, MergedField

    asof = datetime(2026, 8, 2, tzinfo=timezone.utc).timestamp()
    monkeypatch.setattr("ipdb._logodds.DECAY_OVERRIDES", {"c2-server": 30.0})

    def _mf():
        return MergedField("N/A", 0, "voting", [])

    obs_a = EvidenceObservation(source="threatfox",
                                classification_type="c2-server",
                                verdict="malicious", reliability=0.85,
                                first_seen="2026-05-03T00:00:00+00:00",
                                last_seen="2026-05-03T00:00:00+00:00")
    obs_b = EvidenceObservation(source="stopforumspam",
                                classification_type="c2-server",
                                verdict="malicious", reliability=0.70,
                                last_seen="2026-05-03T00:00:00+00:00")
    ca = _assess_classification([obs_a, obs_b], asof=asof)
    r = LookupResult(ip="1.2.3.4", country=_mf(), city=_mf(), asn=_mf(),
                     as_name=_mf(), ip_range=_mf(), is_isp=False,
                     classifications={"c2-server": ca}, asof=asof)
    ts = r.threat_summary()

    # 手算池:同一条目序列、同一张表、同一锚刻
    now = asof_to_now(asof)
    ents = [(d["source"], d["reliability"], d.get("first_seen"), "c2-server",
             d.get("last_seen")) for d in ca.details
            if d.get("verdict") in _ACCUSING]
    pool = accuser_pool(ents, now=now)
    assert len(pool) == 2
    assert ts["confidence"] == assertion_confidence([c for _, c in pool])

    # 表确实生效:换回空表(全 60d)重算同一载荷,30d 半衰期压得更低
    monkeypatch.setattr("ipdb._logodds.DECAY_OVERRIDES", {})
    assert ts["confidence"] < r.threat_summary()["confidence"]
