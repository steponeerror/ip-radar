#!/usr/bin/env python3
"""融合回放门(C2–C5 实证)—— 在生产数据镜像上并行重算
旧顶层选角(b3db5ee2)与新证据级融合(308310f1)的分数,逐 IP 流式聚合,
对部署门三判据给出 PASS/FAIL:

  C2  单指控组 IP 新旧分数恰好相等(退化恒等,全量计数)
  C3  benign 语料(指控 IP ∩ MISP warning lists 云/CDN/DNS 基础设施)
      分数 ≥70 占比:新 ≤ 旧(良性误报不升高)
      (2026-12-06 起登记「已知预存红」正式豁免,ADR 0025;豁免判定
      见 c3_exempt_state / gate_rc_c3_exempt——触发线越线即回真红)
  C4  Spearman ρ(分数 × dedup 后独立指控源数):新 ≥ 旧(佐证区分度不下降)
  C5  半衰期表位移(#543 §3.4,票 B):同一份语料的指控池按「空表 / 当前表」
      各算一遍 Σ系数 → 分数;判据三条——①池里没有带时间证据的地址分数
      逐位不变(影响面钉子,空表下自动成立,先验证腿本身);②良性语料
      ≥70 数量 当前表 ≤ 空表;③当前表只缩短(≤60d)时「升」= 0。
      表空时腿必须 PASS 且位移全 0。

语料 = 31 个指控源(malicious/suspicious)LMDB v4 键起点(CIDR 起点)的
并集,k 路归并流式遍历,不物化 —— 每个起点代表该源一条区间证据;任意
被指控 IP 的证据集含于其最近左侧起点的证据集(evidence(x) ⊆
evidence(start(x)) 恒真;等号不总成立——起点证据可严格超于区间内成员),
故起点并集是无冗余的超集代表探测集。少量起点落在保留地址(查询短路)或纯存档证据
(firehol 子 feed informational verdict)→ 控池空,新旧同为 0/存档组
回退,恒等成立;C4 主口径取指控池非空语料,全探测到 ω 仅作语境。
benign 语料复用 `_eval` 基建:pymispwarninglists 装载 +
`_eval/config.IP_WARNINGLISTS` provider 口径(与 _eval.benign 同源);因库
内 slow_search 为 138ms/IP(全量不可行),区间包含判定改为本地折叠区间
数组 + bisect(语义同库 cidr 分支,启动时对样例自校验)。

内存红线(2026-10-03 教训):`main()` 首行设 `RLIMIT_DATA = 4GiB`(R3-F3:
import 本模块零副作用、不钳调用方 rlimit;CLI 跑语义不变)—— 限制
Python 侧匿名堆(brk + 私有匿名 mmap),超限分配立即 MemoryError(已
实测 5GiB bytearray 被拒)。不用 RLIMIT_AS:registry 需以只读 mmap 打开
全部 90 个 LMDB env,合计 map ≈ 6.94GB 地址空间,4GiB AS 下 load_db
直接不可能;红线本意是禁语料/结果全量物化(匿名堆),RLIMIT_DATA 精确
表达该约束。聚合器仅:直方图、列联表、计数器;逐 IP 处理完即丢。

用法(在 worktree 内跑主仓生产镜像;解释器用主仓 venv):
  /home/huxiao/dev/pi-ip-lookup-tool/backend/.venv/bin/python \
      scripts/fusion_replay_gate.py \
      --data /home/huxiao/dev/pi-ip-lookup-tool/.eval-prod-data \
      --report <工作区>/replay-report.md
小切片自测:加 --limit 300(或系统抽样 --stride 100 --limit 250000)。

数据目录只读:导入 ipdb 前设 IP_RADAR_POOL_CHILD=1(Source.load 的
cleanup_stale 直接返回,绝不 rmtree 镜像),全程无写调用。
"""
from __future__ import annotations

import argparse
import bisect
import contextlib
import heapq
import ipaddress
import json
import os
import resource
import sys
import time
from collections import Counter
from datetime import datetime, timezone
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[1]          # scripts/ -> 仓库根
BACKEND_DIR = REPO_ROOT / "backend"                       # 代码 = 脚本所在仓(worktree)

# 与 b3db5ee2 / _types.VERDICT_PRECEDENCE 同一的 verdict 优先级(旧规则冻结语义)。
# 本脚本模块级只许 stdlib(tests/core/test_fusion_replay_gate_import.py 钉
# 「import 零副作用」,不能模块级 import 项目模块)→ 保留手抄;与真源的
# 对拍 = tests/core/test_manual_contract.py::test_verdict_precedence_single_home(#515)。
_PRECEDENCE = {"malicious": 0, "suspicious": 1, "benign": 2, "informational": 3}
# 指控章语义口径(源筛选/组计数用;实现侧 live 口径从 _types 导入,见 main)
_ACCUSING = frozenset({"malicious", "suspicious"})

# C3 阈值（判据给定）与次级观察阈值
C3_THRESHOLD = 70
C3_THRESHOLD_HI = 90

# C3「已知预存红」豁免参数(ADR 0025,票 #903;2026-12-06 所有者裁):
# 抽样判定线(决策 4)与豁免失效触发线(决策 5)。依据 = 2026-10-04
# movers 画像(新晋良性 99.96% 为 k≥2 多源佐证、材料性 0.00128%、
# 下行穿越 0),画像前提(跨组池化规则、良性 provider 名单)变了豁免
# 随之作废。
C3_SAMPLING_MIN_N = 10_000    # 良性语料 n < 10,000 即视为抽样,只报不判
C3_EXEMPT_TRIGGER_PP = 0.5    # 差值连续两轮 > 0.5pp 触发豁免失效
C3_EXEMPT_ADR = "ADR 0025"    # 豁免出处统一拼写(尾行与门报告共用)


def old_rule(result) -> int:
    """旧顶层选角，逐字内联自 b3db5ee2:backend/ipdb/_types.py threat_summary()
    —— 最坏 verdict（优先级最小）组内取 max 组置信度。只进本脚本，绝不回生产代码。"""
    detected = [v for v in result.classifications.values() if v.detected]
    if not detected:
        return 0
    worst = min(detected, key=lambda v: _PRECEDENCE.get(v.verdict, 99))
    return max(v.confidence for v in detected if v.verdict == worst.verdict)


def pool_entries(result, accusing_verdicts):
    """指控池条目(与 _types.threat_summary 同构)。fusion_pool 与 C5 腿
    共用同一份条目构造,防两处形制漂移(xcheck 兜底)。返回 list——
    C5 腿要按两张表各算一遍,生成器只能消费一次。"""
    return [
        (d["source"], d["reliability"], d.get("first_seen"), v.type,
         d.get("last_seen"))   # 末位 last_seen(#523,与 _types.threat_summary 同步)
        for v in result.classifications.values()
        if v.verdict in accusing_verdicts
        for d in v.details
        if d.get("verdict") in accusing_verdicts]


def fusion_pool(result, accuser_pool, asof_to_now, accusing_verdicts, *, now=None):
    """镜像 _types.threat_summary 的指控池(同源跨组取 max);指控章集合用
    _types._ACCUSING live 导入(与本脚本重算交叉核对,
    失配会计入 xcheck_bad,防镜像与实现漂移)。池化数学单源化到
    _logodds.accuser_pool 后(issue #246 同改),本函数只剩入口构造
    (pool_entries,fusion_pool 与 C5 腿共用):
    组级 + detail 级双滤与跨组 ctype 携带(第 4 元);asof 锚同生产
    ——now 缺省 = asof_to_now(result.asof)(回放 lookup 未传 asof →
    None → 墙钟,与生产 None 路径同刻;评审返工建议 3 采纳:调用方传
    同一 now_c5 让主流程与 C5 的「当前表」遍共用同一池)。
    返回 dedup+sorted 后池列表(池非空 ⟹ dedup 非空:现行谱系表下
    最强非 derived 源必存活)。"""
    return accuser_pool(pool_entries(result, accusing_verdicts),
                        now=now if now is not None else asof_to_now(result.asof))


def shift_pools(entries, accuser_pool, lo, now, cur=None):
    """C5 腿机械(#543 §3.4):同一份指控池条目按「空表 / 当前表」各算
    一遍池。表切换原位 clear/update(表按模块属性被 half_life_for 读,
    与 _logodds.DERIVED_SOURCES 同纪律,不重新赋值),try/finally 保证
    恢复。两遍共用调用方给的同一 now——墙钟两次取刻差微秒,_age_days
    的浮点龄逐位漂移,判据①(位等价)就钉不住。cur 非空 = 调用方已用
    同 entries 同 now 算好当前表池(评审返工建议 3:主流程 deduped 即
    C5 当前表遍,省一次 accuser_pool)。返回 (空表池, 当前表池)。"""
    saved = dict(lo.DECAY_OVERRIDES)
    lo.DECAY_OVERRIDES.clear()
    try:
        empty = accuser_pool(entries, now=now)
    finally:
        lo.DECAY_OVERRIDES.update(saved)
    return empty, (cur if cur is not None else accuser_pool(entries, now=now))


def has_time_evidence(entries5, now) -> bool:
    """池内任一条目带可解析时间证据(首见/最近见到任一可解析,#523
    「最近见到」钟口径,五元组同 pool_entries 形制)。判式抽自 C5 判
    据① 钉子的内联 any(...)(#543 评审返工建议 1),#804 起 C5 钉子
    与 C2 分账共用同一份,免得两处判法漂移(设计 §3.1)。模块级
    stdlib-only 红线(test_fusion_replay_gate_import)→ _lo 延迟导入。"""
    import ipdb._logodds as _lo
    return any(_lo._age_days(e[2], now, e[4]) is not None for e in entries5)


def c2_ledger(has_time: bool, old_conf, new_conf,
              table_nonempty: bool) -> str | None:
    """C2 分账(#804,ADR 0022 第 8 条 / ADR 0023 决策 4;放宽条件按
    ADR 0022 第 8 条字面「填表那次……放宽」,#896 评审 P2-1):新旧分数
    不等时记哪本账——带时间证据且表非空(放宽生效)→ "timed"(只报
    不判:半衰期表落地后带时间地址的分数位移是预期行为,不是回归);
    无时间证据,或表空(严格口径:带时间地址照旧纳入相等检查——表空
    时它们也不可能变,覆盖面免费)→ "bad"(计判据);相等 → None
    (两本账都不进)。「带时间」判法 = has_time_evidence(),与 C5 钉子
    同源。gate_rc 不改:c2_pass 仍 = 两口径 bad 均为 0。"""
    if old_conf == new_conf:
        return None
    return "timed" if has_time and table_nonempty else "bad"


def c5_leg_pass(nail_pass, benign_pass, up_pass):
    """C5 腿级合成(评审返工必改 2):任一项 False → False(真 FAIL,
    优先于语料不足——判据① 不需要良性语料就能测,测出来就该算数);
    判据①② 任一 None → None(没测成;判据① 现实现恒可测,此支留
    防御);判据③ None = 表含放宽行时「不适用」,不拉低(设计 §3.4
    「只缩不放」的语义只在只缩时适用)。"""
    if nail_pass is False or benign_pass is False or up_pass is False:
        return False
    if nail_pass is None or benign_pass is None:
        return None
    return True


def spearman_from_contingency(counts: dict[tuple[int, int], int]) -> float:
    """列联表精确 Spearman ρ(并列取中秩;Pearson-of-midranks)。
    counts[(score, k)] = IP 数;score∈0..100,k = dedup 后独立源数 —— 表
    尺寸 ≤101×32,内存 O(1),不存 per-IP 对。"""
    if not counts:
        return float("nan")
    nx: Counter = Counter()
    ny: Counter = Counter()
    for (x, y), c in counts.items():
        nx[x] += c
        ny[y] += c
    n = sum(nx.values())

    def midranks(marg: Counter) -> dict[int, float]:
        out, below = {}, 0
        for v in sorted(marg):
            cnt = marg[v]
            out[v] = below + (cnt + 1) / 2     # 区间 [below+1, below+cnt] 的中点
            below += cnt
        return out

    rx, ry = midranks(nx), midranks(ny)
    ex = sum(c * rx[x] for x, c in nx.items()) / n
    ey = sum(c * ry[y] for y, c in ny.items()) / n
    vx = sum(c * (rx[x] - ex) ** 2 for x, c in nx.items()) / n
    vy = sum(c * (ry[y] - ey) ** 2 for y, c in ny.items()) / n
    cxy = sum(c * (rx[x] - ex) * (ry[y] - ey) for (x, y), c in counts.items()) / n
    if vx == 0 or vy == 0:
        return float("nan")
    return cxy / (vx * vy) ** 0.5


class BenignIndex:
    """benign 基础设施包含判定:复用 _eval.benign 的 pymispwarninglists
    装载与 _provider/IP_WARNINGLISTS 口径,把命中的 provider 列表折叠为
    有序不相交区间数组,bisect 判包含(语义 = 库 slow_search 的 cidr 分支;
    启动时对样例与库逐一对拍)。"""

    def __init__(self, loader):
        from ipdb._eval.benign import _provider          # 复用 _eval 口径函数
        from ipdb._eval import config
        wl = loader()
        ivs: list[tuple[int, int, str]] = []
        for lst in wl.warninglists.values():
            prov = _provider(lst.name)
            if not prov:
                continue
            for entry in lst.list:
                try:
                    net = ipaddress.ip_network(str(entry), strict=False)
                except (ValueError, TypeError):
                    continue
                if net.version != 4:
                    continue
                ivs.append((int(net.network_address), int(net.broadcast_address), prov))
        ivs.sort()
        starts, ends, provs = [], [], []
        for s, e, p in ivs:                              # 折叠重叠/相邻区间,保留任一 provider 标签
            if starts and s <= ends[-1] + 1:
                if e > ends[-1]:
                    ends[-1] = e
                continue
            starts.append(s); ends.append(e); provs.append(p)
        self._starts, self._ends, self._provs = starts, ends, provs

    def provider(self, ip_int: int) -> str | None:
        i = bisect.bisect_right(self._starts, ip_int) - 1
        if i >= 0 and ip_int <= self._ends[i]:
            return self._provs[i]
        return None

    def cross_check(self, loader, ips: list[str]) -> int:
        """与库 slow_search(含 CIDR 的权威包含判定)对拍,返回二值失配数
        (折叠归并后具体 provider 名可不同,命中与否必须一致)。"""
        from ipdb._eval.benign import _provider
        slow = type(loader())(slow_search=True)          # 同列表慢模式 = 权威包含判定
        bad = 0
        for ip in ips:
            lib = next((_provider(h.name) for h in (slow.search(ip) or [])
                        if _provider(h.name)), None)
            mine = self.provider(int(ipaddress.IPv4Address(ip)))
            if (lib is None) != (mine is None):
                bad += 1
        return bad


def iter_source_starts(source):
    """单个指控源 LMDB v4 键起点流(CIDR 起点;跳过 payloads 描述符键)。
    复用 registry 已打开的 _reader(py-lmdb 同进程禁双开)。"""
    from ipdb._sources._lmdb import PAYLOADS_NAME, key_start
    env = source._reader
    with env.begin() as txn:                             # 长只读事务:全程无写者,安全
        cur = txn.cursor()
        ok = cur.first()
        while ok:
            key = cur.key()
            if key != PAYLOADS_NAME:
                # #575 步 1:键长双形态(4B 旧 / 5B 新含 plen 尾字节),取起点段;
                # 旧格式 epoch 上 key_start 原样返回,行为不变(超集代表论证仍成立)
                yield int.from_bytes(key_start(key), "big")
            ok = cur.next()


def merged_union(starts_iterables):
    """k 路归并去重:全序唯一键起点流,内存 O(k)。"""
    prev = None
    for v in heapq.merge(*starts_iterables):
        if v != prev:
            prev = v
            yield v


def read_hwm_kb() -> int:
    with open("/proc/self/status") as f:
        for line in f:
            if line.startswith("VmHWM"):
                return int(line.split()[1])
    return -1


def fmt_ip(v: int) -> str:
    return str(ipaddress.IPv4Address(v))


def gate_rc(c2_pass, c2_strict_n, c2_loose_n, c3_pass, c4_pass,
            c5_pass, c5_n):
    """rc 聚合单源(#193 评审D P1-1「回放门=死门」修;C5 腿 #543 票 B):

    rc 0 = 全 PASS 且语料充分;rc 1 = 任一腿真 FAIL(真 FAIL 优先于
    语料不足——带病≠没测);rc 2 = 无真 FAIL 但语料不足/空语料
    (vacuous PASS 不冒充绿;与真 FAIL 区分,消费者可分「红」与
    「没测成」)。返回 (rc, fail_legs, insufficient_legs);调用方
    main() 末尾照单返回(报告与机器可读摘要同步落 gate 块)。

    语料下限:C2 严格/宽两口径各需 N≥1(任一口径空 = 判据半 vacuous
    = 没测成);C3/C4 的 pass=None(benign 语料空/ρ NaN)同律归
    insufficient。既有早退 rc:数据目录缺失=2、benign 对拍失配=3,
    与本函数分立(入口面 vs 判据面)。"""
    fail_legs: list[str] = []
    insufficient_legs: list[str] = []
    if c2_pass is False:
        fail_legs.append("C2")
    if c2_strict_n < 1 or c2_loose_n < 1:
        insufficient_legs.append("C2")
    if c3_pass is False:
        fail_legs.append("C3")
    elif c3_pass is None:
        insufficient_legs.append("C3")
    if c4_pass is False:
        fail_legs.append("C4")
    elif c4_pass is None:
        insufficient_legs.append("C4")
    if c5_pass is False:
        fail_legs.append("C5")
    elif c5_pass is None:
        if "C5" not in insufficient_legs:      # 不重复(评审返工建议 5)
            insufficient_legs.append("C5")
    if c5_n < 1 and "C5" not in insufficient_legs:
        insufficient_legs.append("C5")   # 双保险:池空 = 判据 vacuous(与 C2 同律)
    if fail_legs:
        return 1, fail_legs, insufficient_legs
    if insufficient_legs:
        return 2, fail_legs, insufficient_legs
    return 0, fail_legs, insufficient_legs


def c3_exempt_triggers(delta_pp, down_crossings, prev_delta_pps):
    """C3 豁免失效触发机检(ADR 0025 决策 5,票 #903,纯函数),可机检
    两条:

    - 下行穿越(old ≥70 > new,fail2ban 退封方向)> 0;
    - 差值连续两轮 > C3_EXEMPT_TRIGGER_PP:prev_delta_pps = 边车 JSON
      里的历史差值(时间序,末位 = 上一轮);无历史时只按本轮判,单轮
      越线不触发(2026-10-04 画像时全量差值 0.14–0.17pp,单轮越线
      无历史佐证不足以判「连续两轮」)。

    「动跨组谱系去重 / 良性 provider 选角或阈值」这类代码变更不可机检,
    触发豁免重估须人工(ADR 0025 决策 5 原文),本函数不判。返回触发
    名单(空 = 无触发)。"""
    out = []
    if down_crossings > 0:
        out.append(f"下行穿越 {down_crossings} 个(fail2ban 退封方向)")
    if (delta_pp is not None and delta_pp > C3_EXEMPT_TRIGGER_PP
            and prev_delta_pps and prev_delta_pps[-1] > C3_EXEMPT_TRIGGER_PP):
        out.append(f"差值连续两轮 >{C3_EXEMPT_TRIGGER_PP:g}pp")
    return out


def c3_exempt_state(benign_n, c3_pass, delta_pp, down_crossings, prev_delta_pps):
    """C3「已知预存红」豁免判定(ADR 0025 决策 1/4/5;票 #903,纯函数)。

    背景:C3 判据(良性误报不升高)与融合「跨组佐证计入分数」的设计
    目标方向相反,自门诞生(2026-10-04)首跑起恒红、全量差值稳定
    0.14–0.17pp 无新退化;2026-12-06 所有者裁登记为已知预存红正式
    豁免。判据文本不改——它仍是报警器,触发即回真红:

    - 抽样(良性语料 n < C3_SAMPLING_MIN_N)→ 只报不判:单 IP 粒度
      0.074pp 而系统差约 0.15pp,判值随机翻面(12-01 假 PASS 34 vs 34
      → 12-05 FAIL 44 vs 45),rc 侧按「无失效触发」处理(决策 4);
    - 失效触发(可机检两条,经 c3_exempt_triggers)→ 豁免失效,
      C3 回真红回主人桌(决策 5)。

    返回 dict:sampling(是否抽样跑)/ judged(是否判定;抽样 = False
    = 只报不判)/ exempted(C3 真红且非抽样且无触发,对应 rc 豁免
    分支)/ triggers(失效触发名单)。"""
    sampling = 0 < benign_n < C3_SAMPLING_MIN_N
    triggers = ([] if sampling
                else c3_exempt_triggers(delta_pp, down_crossings, prev_delta_pps))
    return {
        "sampling": sampling,
        "judged": not sampling,
        "exempted": c3_pass is False and not sampling and not triggers,
        "triggers": triggers,
    }


def c3_verdict_line(state, benign_n):
    """门报告「门裁决」节的 C3 行(ADR 0025 决策 3:机读标记
    `known_pre_existing_red` + 读数旁注明依据;决策 4:抽样行「抽样
    读数,不判定」)。C3 不在豁免语义覆盖内(全量且无触发且非红)时
    返回空串(不添行)。"""
    if state["sampling"]:
        return (f"- C3: 抽样读数,不判定(良性语料 n={benign_n:,} < "
                f"{C3_SAMPLING_MIN_N:,};{C3_EXEMPT_ADR} 决策 4)")
    if state["triggers"]:
        return (f"- C3: 真红,豁免失效触发({C3_EXEMPT_ADR} 决策 5):"
                + "、".join(state["triggers"]) + " —— 回主人桌")
    if state["exempted"]:
        return (f"- C3: `known_pre_existing_red`(依据 {C3_EXEMPT_ADR})"
                "—— 已知预存红,豁免")
    return ""


def gate_rc_c3_exempt(c2_pass, c2_strict_n, c2_loose_n, c3_pass, c4_pass,
                      c5_pass, c5_n, c3_benign_n, c3_delta_pp,
                      c3_down_crossings, c3_prev_delta_pps):
    """rc 聚合 + C3 豁免(ADR 0025 决策 3;票 #903)= gate_rc 之上的
    C3 感知层,main() 换用本函数;gate_rc 本体不动(纯聚合语义保持,
    既有用例钉住)。规则:

    - 只有 C3 一条腿红、且无失效触发 → rc 0,尾行「C3 已知预存红,
      豁免(ADR 0025)」;
    - C3 之外的腿红 → rc 照旧非 0(与现行一致);
    - C3 伴随失效触发 → C3 算真红,rc 非 0,尾行写明触发的是哪一条
      (触发即使 c3_pass=True 也回真红:豁免前提 = 2026-10-04 画像,
      画像前提破了豁免即失效,ADR 0025 决策 5);
    - 抽样(n < C3_SAMPLING_MIN_N)C3 红不算红也不算绿,rc 侧按
      「无失效触发」处理(决策 4),尾行注明只报不判。

    返回 (rc, fail_legs, insufficient_legs, tail);tail = 门裁决尾行
    文字(空串 = 无附加说明)。"""
    rc, fail_legs, insuff = gate_rc(
        c2_pass=c2_pass, c2_strict_n=c2_strict_n, c2_loose_n=c2_loose_n,
        c3_pass=c3_pass, c4_pass=c4_pass, c5_pass=c5_pass, c5_n=c5_n)
    state = c3_exempt_state(c3_benign_n, c3_pass, c3_delta_pp,
                            c3_down_crossings, c3_prev_delta_pps)
    tail = ""
    if state["sampling"] and c3_pass is False:
        fail_legs = [leg for leg in fail_legs if leg != "C3"]
        rc = 1 if fail_legs else (2 if insuff else 0)
        tail = (f"C3 抽样读数,不判定(n={c3_benign_n:,} < "
                f"{C3_SAMPLING_MIN_N:,};{C3_EXEMPT_ADR} 决策 4)")
        return rc, fail_legs, insuff, tail
    if state["triggers"] and "C3" not in fail_legs:
        fail_legs = fail_legs + ["C3"]
        rc = 1
    if state["exempted"] and fail_legs == ["C3"]:
        # 豁免只抹掉 C3 这一条红;别的腿「语料不足」仍在 → rc 2 照旧
        # (gate_rc 原律:无真 FAIL 但语料不足 ≠ 绿),不能被豁免顺带洗绿。
        rc = 2 if insuff else 0
        fail_legs = []
        tail = f"C3 已知预存红,豁免({C3_EXEMPT_ADR})"
    elif "C3" in fail_legs and state["triggers"]:
        tail = (f"C3 真红,豁免失效触发: {'、'.join(state['triggers'])}"
                f"({C3_EXEMPT_ADR} 决策 5)")
    return rc, fail_legs, insuff, tail


def main() -> int:
    # 内存红线(R3-F3):4GiB 匿名堆硬顶在 main() 首行设置 —— CLI 跑语义
    # 不变,而 import 本模块零副作用(测试/工具可安全 import,不钳调用方
    # rlimit)。必须在下方重导入 ipdb 前生效;理由见模块 docstring
    # (RLIMIT_AS 与只读 mmap 数据面互斥,不可用)。
    resource.setrlimit(resource.RLIMIT_DATA, (4 * 1024**3, 4 * 1024**3))
    ap = argparse.ArgumentParser(description="融合回放门:C2–C5 实证(流式,内存红线)")
    ap.add_argument("--data", default=str(REPO_ROOT / ".eval-prod-data"),
                    help="生产数据镜像目录(默认 <脚本仓>/.eval-prod-data;worktree 跑时指主仓)")
    ap.add_argument("--stride", type=int, default=1,
                    help="系统抽样步长:每 N 个探测 IP 取 1(默认全量)")
    ap.add_argument("--limit", type=int, default=0,
                    help="处理探测 IP 上限(0=不限;小切片自测用)")
    ap.add_argument("--report", default="",
                    help="Markdown 报告输出路径（缺省=stdout）")
    ap.add_argument("--dump-movers", default="",
                    metavar="PATH",
                    help="C3 补证 + 终审 Important-1:阈值穿越 IP 逐条流式落盘 JSONL"
                         "(ip/old/new/direction/k/provider;direction=up 为新晋 ≥70"
                         " old<70≤new;down 为跌出 ≥70 old≥70>new,即 fail2ban"
                         " 退封方向),不进内存")
    args = ap.parse_args()

    data_dir = Path(args.data).resolve()
    if not data_dir.is_dir():
        print(f"数据目录不存在: {data_dir}", file=sys.stderr)
        return 2
    # 只读语义:导入 ipdb 前设旗标(Source.load 的 cleanup_stale 早退,不 rmtree)
    os.environ["IP_RADAR_POOL_CHILD"] = "1"
    os.environ["IP_RADAR_DATA_DIR"] = str(data_dir)
    sys.path.insert(0, str(BACKEND_DIR))

    t_start = time.time()
    import ipdb._registry as reg
    import ipdb._logodds as _lo
    import ipdb._types as _types
    from ipdb._eval.benign import _default_loader
    from ipdb._eval import config as _eval_config
    from ipdb._sources._lmdb import read_ptr
    providers = list(_eval_config.IP_WARNINGLISTS)

    log = lambda msg: print(msg, file=sys.stderr, flush=True)

    reg.load_db()

    # ── 指控源集合（与 lookup 同一使能口径）──
    accusing = [
        s for s in reg.enabled_sources()  # #555:注册表读门(旧私名已去)
        if getattr(s, "classification_type", None)
        and getattr(s, "verdict", "malicious") in _ACCUSING
        and s._reader is not None
    ]
    src_meta = []
    iters = []
    for s in accusing:
        src_meta.append({"name": s.name, "type": s.classification_type,
                         "verdict": s.verdict, "epoch": read_ptr(s._lmdb_base)})
        iters.append(iter_source_starts(s))

    # ── benign 基础设施索引(复用 _eval 装载与 provider 口径)──
    benign = BenignIndex(_default_loader)

    # 对拍自检:索引与库 slow_search 权威 CIDR 包含二值一致(口径不可漂移)
    xcheck_ips = ["52.95.120.130", "13.107.42.14", "1.1.1.1", "8.8.8.8",
                  "203.0.113.7"]                          # 已知 AWS/Azure/DNS/保留样例
    ab = next((s for s in accusing if s.name == "abuseipdb"), None)
    if ab is not None:
        for i, v in enumerate(iter_source_starts(ab)):
            if i >= 15:
                break
            xcheck_ips.append(fmt_ip(v))
    bad_benign = benign.cross_check(_default_loader, xcheck_ips)
    if bad_benign:
        log(f"benign 索引对拍失配 {bad_benign}/{len(xcheck_ips)} —— 中止")
        return 3
    log(f"benign 对拍: {len(xcheck_ips)} 样例与库 slow_search 二值一致")

    # ── 聚合器(内存只留这些)──
    n_probe = 0
    n_accused = 0                       # 指控池非空(<探测总数:保留地址/纯存档证据等空池起点不计;首轮实测空池 19,173 个,恰=k_hist[0])
    hist_old = [0] * 101
    hist_new = [0] * 101
    cont_old: dict[tuple[int, int], int] = {}     # 全探测到列联(语境)
    cont_new: dict[tuple[int, int], int] = {}
    cont_acc_old: dict[tuple[int, int], int] = {}  # 指控池非空(判据主口径)
    cont_acc_new: dict[tuple[int, int], int] = {}
    k_hist: Counter = Counter()
    moved_up = moved_down = moved_same = 0
    delta_sum = 0
    c2_strict_n = c2_strict_bad = 0     # 严格:恰好一个 detected 组且指控
    c2_loose_n = c2_loose_bad = 0       # 宽:恰一个指控组(可有 benign/存档组)
    # #804 C2 分账:带时间证据的地址数 / 其中新旧不等的数(只报不判,
    # ADR 0022 第 8 条 / ADR 0023 决策 4;表落地后带时间地址位移是预期)
    c2_strict_timed_n = c2_strict_timed_diff = 0
    c2_loose_timed_n = c2_loose_timed_diff = 0
    c2_examples: list[dict] = []
    # 带时间档样例(#896 评审 S3):timed_diff > 0 时有样例可查(上限 10)
    c2_timed_examples: list[dict] = []
    benign_n = 0
    benign_ge70_old = benign_ge70_new = 0
    benign_ge90_old = benign_ge90_new = 0
    benign_prov: Counter = Counter()
    benign_ge70_new_prov: Counter = Counter()
    xcheck_bad = 0                      # 本地重算融合分 vs threat_summary 失配
    n_err = 0
    # ── C5 半衰期表位移腿(#543 票 B)聚合器 ──
    c5_n_pooled = 0                     # 两表都算出分的地址数(= 指控池非空)
    c5_nail_n = 0                       # 判据①受检地址数(池内无带时间证据的)
    c5_nail_bad = 0                     # 判据①违例:池内无带时间证据但分数变了
    c5_nail_examples: list[dict] = []
    c5_by_ctype: dict[str, dict] = {}   # ctype → {n, up, flat, down, delta_sum, cross70_up, cross70_down}
    c5_benign_ge70_empty = c5_benign_ge70_cur = 0   # 判据②两计数
    # 类型归属:调 _logodds.strongest_ctype 纯函数(评审返工必改 1 收口,
    # 与 _eval/layered.py 共用同一份;单源地址 k=1 占 94%,天然无歧义)
    decay_table = dict(_lo.DECAY_OVERRIDES)          # 本轮生效表(运行中恒定)
    # C2 放宽只在表非空时生效(ADR 0022 第 8 条字面「填表那次放宽」,
    # #896 评审 P2-1):表空 = 严格口径,带时间地址照旧纳入相等检查。
    c2_relaxed = bool(decay_table)
    n_movers70 = 0                       # C3 补证:上行穿越 old<70≤new 计数(与落盘独立)
    n_movers_down = 0                    # 终审 Important-1:下行穿越 old≥70>new 计数(fail2ban 退封方向)
    # 落盘句柄交给 with 托管(nullcontext 兼容未开 --dump-movers 的运行):
    # 中途异常退出也保证 close→flush,已缓冲的画像行不丢。
    movers_cm = (open(args.dump_movers, "w", encoding="utf-8")
                 if args.dump_movers else contextlib.nullcontext())

    log(f"数据: {data_dir}")
    log(f"指控源 {len(accusing)} 个;stride={args.stride} limit={args.limit or '∞'}")
    log(f"benign 区间索引: {len(benign._starts):,} 个折叠区间")

    t_probe = time.time()
    with movers_cm as movers_fh:
        for raw in merged_union(iters):
            n_probe += 1
            if args.stride > 1 and (n_probe - 1) % args.stride != 0:
                continue
            ip = fmt_ip(raw)
            now_c5 = None
            entries5 = None
            try:
                result = reg.lookup(ip)
                new_conf = result.threat_summary()["confidence"]   # 生产融合实现（worktree 代码）
                old_conf = old_rule(result)
                now_c5 = _lo.asof_to_now(result.asof) or datetime.now(timezone.utc)
                entries5 = pool_entries(result, _types._ACCUSING)
                # 指控池镜像已返回 dedup+sorted 后列表(issue #246 单源化
                # 同改,池化数学在 _logodds.accuser_pool);now_c5 与 C5
                # 同刻(评审返工建议 3:deduped 即 C5 的当前表遍)
                deduped = fusion_pool(result, _lo.accuser_pool, _lo.asof_to_now,
                                      _types._ACCUSING, now=now_c5)
            except Exception as e:                          # 单 IP 失败不终止整轮
                n_err += 1
                if n_err <= 5:
                    log(f"lookup 错误 {ip}: {e!r}")
                continue

            n_accused += 1 if deduped else 0
            # 交叉核对:本地镜像池化重算 == 生产 threat_summary(防脚本镜像漂移)
            if deduped:
                mine = _lo.assertion_confidence([c for _, c in deduped])
                if mine != new_conf:
                    xcheck_bad += 1

            k = len(deduped)

            # ── C5 半衰期表位移(空表 vs 当前表;#543 §3.4)──
            c5_cur = c5_empty = None
            if deduped:
                pool_empty, pool_cur = shift_pools(
                    entries5, _lo.accuser_pool, _lo, now_c5, cur=deduped)
                c5_empty = _lo.assertion_confidence([c for _, c in pool_empty])
                c5_cur = _lo.assertion_confidence([c for _, c in pool_cur])
                c5_n_pooled += 1
                d5 = c5_cur - c5_empty
                # 判据①影响面钉子:池内无带时间证据 → 两表同分逐位不变
                # (时钟口径照抄 _logodds._age_days:首见/最近见到取晚,
                # 不另写判式;#804 起判式抽成 has_time_evidence,C5 钉子
                # 与 C2 分账共用)
                if not has_time_evidence(entries5, now_c5):
                    c5_nail_n += 1                  # 受检数(评审返工建议 1)
                    if pool_cur != pool_empty:      # 位等价:整池逐位比,不比 round 后整数
                        c5_nail_bad += 1
                        if len(c5_nail_examples) < 10:
                            c5_nail_examples.append(
                                {"ip": ip, "cur": c5_cur, "empty": c5_empty})
                ctype = _lo.strongest_ctype(entries5, pool_cur, now=now_c5)
                st = c5_by_ctype.setdefault(
                    ctype, {"n": 0, "up": 0, "flat": 0, "down": 0,
                            "delta_sum": 0, "cross70_up": 0, "cross70_down": 0}) if ctype else None
                if st is not None:
                    st["n"] += 1
                    st["delta_sum"] += d5
                    st["up" if d5 > 0 else "down" if d5 < 0 else "flat"] += 1
                    if c5_empty < C3_THRESHOLD <= c5_cur:
                        st["cross70_up"] += 1
                    elif c5_empty >= C3_THRESHOLD > c5_cur:
                        st["cross70_down"] += 1

            # C2:恒等计数(严格/宽两口径)。#804 分账:只有「没有带
            # 时间证据」的地址新旧不等才计 bad;带时间的只报不判
            # (c2_ledger,ADR 0022 第 8 条 / ADR 0023 决策 4)。
            timed = has_time_evidence(entries5, now_c5)
            detected = [v for v in result.classifications.values() if v.detected]
            accusing_groups = [v for v in detected if v.verdict in _ACCUSING]
            if len(detected) == 1 and len(accusing_groups) == 1:
                c2_strict_n += 1
                if timed:
                    c2_strict_timed_n += 1
                ledger = c2_ledger(timed, old_conf, new_conf, c2_relaxed)
                if ledger == "bad":
                    c2_strict_bad += 1
                    if len(c2_examples) < 10:
                        c2_examples.append({"ip": ip, "old": old_conf, "new": new_conf,
                                            "strict": True})
                elif ledger == "timed":
                    c2_strict_timed_diff += 1
                    if len(c2_timed_examples) < 10:
                        c2_timed_examples.append({"ip": ip, "old": old_conf,
                                                  "new": new_conf, "strict": True})
            if len(accusing_groups) == 1:
                c2_loose_n += 1
                if timed:
                    c2_loose_timed_n += 1
                ledger = c2_ledger(timed, old_conf, new_conf, c2_relaxed)
                if ledger == "bad":
                    c2_loose_bad += 1
                    if len(c2_examples) < 10:
                        c2_examples.append({"ip": ip, "old": old_conf, "new": new_conf,
                                            "strict": False})
                elif ledger == "timed":
                    c2_loose_timed_diff += 1
                    if len(c2_timed_examples) < 10:
                        c2_timed_examples.append({"ip": ip, "old": old_conf,
                                                  "new": new_conf, "strict": False})

            # 直方图 / 列联表 / 变动统计
            hist_old[old_conf] += 1
            hist_new[new_conf] += 1
            cont_old[(old_conf, k)] = cont_old.get((old_conf, k), 0) + 1
            cont_new[(new_conf, k)] = cont_new.get((new_conf, k), 0) + 1
            if deduped:                                      # 判据主口径：指控语料
                cont_acc_old[(old_conf, k)] = cont_acc_old.get((old_conf, k), 0) + 1
                cont_acc_new[(new_conf, k)] = cont_acc_new.get((new_conf, k), 0) + 1
            k_hist[k] += 1
            d = new_conf - old_conf
            delta_sum += d
            if d > 0:
                moved_up += 1
            elif d < 0:
                moved_down += 1
            else:
                moved_same += 1

            # C3:benign 基础设施（警告表 provider 口径）上的误报
            prov = benign.provider(raw)
            if prov is not None:
                benign_n += 1
                benign_prov[prov] += 1
                if old_conf >= C3_THRESHOLD:
                    benign_ge70_old += 1
                if new_conf >= C3_THRESHOLD:
                    benign_ge70_new += 1
                    benign_ge70_new_prov[prov] += 1
                if old_conf >= C3_THRESHOLD_HI:
                    benign_ge90_old += 1
                if new_conf >= C3_THRESHOLD_HI:
                    benign_ge90_new += 1
                # C5 判据②:良性语料 ≥70 数量,当前表 ≤ 空表
                if c5_cur is not None:
                    if c5_empty >= C3_THRESHOLD:
                        c5_benign_ge70_empty += 1
                    if c5_cur >= C3_THRESHOLD:
                        c5_benign_ge70_cur += 1

            # C3 补证 + 终审 Important-1:阈值穿越画像流式落盘(provider 可为 null)
            # direction="up"   = 新晋 ≥70(old<70≤new),沿用 C3 补证口径;
            # direction="down" = 跌出 ≥70(old≥70>new),即 fail2ban 退封方向——
            # 封禁决策取查询时点分数,分数回落不追溯已下发的封禁。
            if old_conf < C3_THRESHOLD <= new_conf:
                direction = "up"
            elif old_conf >= C3_THRESHOLD > new_conf:
                direction = "down"
            else:
                direction = None
            if direction == "up":
                n_movers70 += 1
            elif direction == "down":
                n_movers_down += 1
            if direction is not None and movers_fh is not None:
                movers_fh.write(json.dumps(
                    {"ip": ip, "old": old_conf, "new": new_conf,
                     "direction": direction, "k": k,
                     "provider": prov}, ensure_ascii=False) + "\n")

            if n_probe % 200_000 == 0:
                rate = n_probe / (time.time() - t_probe)
                log(f"  {n_probe:,} probes | {rate:,.0f}/s | "
                    f"elapsed {time.time()-t_probe:,.0f}s | VmHWM {read_hwm_kb()/1e6:.2f}GB")

            if args.limit and n_probe >= args.limit:
                break

    elapsed = time.time() - t_start
    hwm_kb = read_hwm_kb()

    # ── 判据 ──（C4 主口径 = 指控池非空语料；全探测到 ω 仅作语境）
    rho_old = spearman_from_contingency(cont_acc_old)
    rho_new = spearman_from_contingency(cont_acc_new)
    rho_all_old = spearman_from_contingency(cont_old)
    rho_all_new = spearman_from_contingency(cont_new)
    c2_pass = (c2_strict_bad == 0 and c2_loose_bad == 0)
    c3_rate_old = benign_ge70_old / benign_n if benign_n else None
    c3_rate_new = benign_ge70_new / benign_n if benign_n else None
    c3_pass = None if benign_n == 0 else (c3_rate_new <= c3_rate_old)
    c3_delta_pp = (None if c3_rate_old is None or c3_rate_new is None
                   else (c3_rate_new - c3_rate_old) * 100)
    c4_pass = None if (rho_old != rho_old or rho_new != rho_new) else (rho_new >= rho_old)
    # ── C5 判据(#543 §3.4)──
    only_shortens = all(v <= _lo.DEFAULT_HALF_LIFE_DAYS
                        for v in _lo.DECAY_OVERRIDES.values())
    c5_up_total = sum(st["up"] for st in c5_by_ctype.values())
    c5_delta_mean = (sum(st["delta_sum"] for st in c5_by_ctype.values())
                     / c5_n_pooled) if c5_n_pooled else None
    c5_nail_pass = c5_nail_bad == 0
    c5_benign_pass = (None if benign_n == 0
                      else c5_benign_ge70_cur <= c5_benign_ge70_empty)
    c5_up_pass = None if not only_shortens else (c5_up_total == 0)
    # 腿级合成(评审返工必改 2):三项分开判——任一 False → False(真
    # FAIL 优先于语料不足:良性语料空 + 判据①违例 → rc=1);判据①②
    # 任一 None → None(没测成);判据③ None = 放宽时不适用,不拉低
    c5_pass = c5_leg_pass(c5_nail_pass, c5_benign_pass, c5_up_pass)
    # rc 聚合(#193 C5):判据→退出码单源(0=全绿/1=真 FAIL/2=语料不足);
    # 空/半空语料=vacuous PASS 不得冒充绿(评审D P1-1 空语料下限护栏)
    # C3 豁免历史边车(ADR 0025 决策 5:「差值连续两轮 > 0.5pp」要历史;
    # 存报告同目录 replay-gate-c3-history.json,每次跑追加本轮差值;
    # 无 --report 时无边车 = 无历史判,单轮越线不触发。读写均 fail-soft,
    # 坏边车/写失败不挡门,读数仍在报告里)。代码侧不可机检的失效触发
    # (动跨组谱系去重 / 良性 provider 选角或阈值)见 c3_exempt_triggers
    # 注释,须人工对照 ADR 0025 决策 5。
    c3_history_path = (Path(args.report).resolve().parent
                       / "replay-gate-c3-history.json" if args.report else None)
    c3_history: list[dict] = []
    if c3_history_path is not None:
        try:
            loaded = json.loads(c3_history_path.read_text(encoding="utf-8"))
            c3_history = [{"ts": str(e.get("ts")), "delta_pp": float(e["delta_pp"])}
                          for e in loaded if isinstance(e, dict)]
        except (OSError, ValueError, TypeError, AttributeError):
            c3_history = []                       # 坏边车按无历史判
    c3_prev_delta_pps = [e["delta_pp"] for e in c3_history]
    rc, fail_legs, insufficient_legs, c3_tail = gate_rc_c3_exempt(
        c2_pass=c2_pass, c2_strict_n=c2_strict_n, c2_loose_n=c2_loose_n,
        c3_pass=c3_pass, c4_pass=c4_pass,
        c5_pass=c5_pass, c5_n=c5_n_pooled,
        c3_benign_n=benign_n, c3_delta_pp=c3_delta_pp,
        c3_down_crossings=n_movers_down, c3_prev_delta_pps=c3_prev_delta_pps)
    c3_state = c3_exempt_state(benign_n, c3_pass, c3_delta_pp,
                               n_movers_down, c3_prev_delta_pps)
    if c3_delta_pp is not None and c3_history_path is not None:
        try:
            c3_history.append({"ts": time.strftime("%Y-%m-%dT%H:%M:%S%z"),
                               "delta_pp": round(c3_delta_pp, 4)})
            c3_history_path.parent.mkdir(parents=True, exist_ok=True)
            c3_history_path.write_text(
                json.dumps(c3_history, ensure_ascii=False, indent=1),
                encoding="utf-8")
        except OSError:
            pass                                  # fail-soft:边车写失败不挡门

    def bucket(h: list[int]) -> list[int]:
        return [sum(h[b * 10:(b + 1) * 10]) for b in range(11)]  # 0-9,...,90-99,100

    import subprocess
    commit = subprocess.run(["git", "rev-parse", "--short", "HEAD"],
                            cwd=REPO_ROOT, capture_output=True, text=True
                            ).stdout.strip() or "?"
    summary = {
        "data_dir": str(data_dir),
        "code_commit": commit,
        "stride": args.stride, "limit": args.limit or None,
        "n_probe_union_starts": n_probe,
        "n_accused": n_accused, "n_err": n_err, "xcheck_bad": xcheck_bad,
        "runtime_sec": round(elapsed, 1), "vm_hwm_gb": round(hwm_kb / 1e6, 3),
        "rlimit": "RLIMIT_DATA=4GiB(匿名堆;LMDB 只读 mmap 豁免)",
        "C2": {"strict_n": c2_strict_n, "strict_bad": c2_strict_bad,
               "strict_timed_n": c2_strict_timed_n,
               "strict_timed_diff": c2_strict_timed_diff,
               "loose_n": c2_loose_n, "loose_bad": c2_loose_bad,
               "loose_timed_n": c2_loose_timed_n,
               "loose_timed_diff": c2_loose_timed_diff,
               "relaxed": c2_relaxed,
               "pass": c2_pass, "examples": c2_examples,
               "timed_examples": c2_timed_examples},
        "C3": {"benign_n": benign_n, "ge70_old": benign_ge70_old,
               "ge70_new": benign_ge70_new,
               "rate_old": c3_rate_old, "rate_new": c3_rate_new,
               "delta_pp": None if c3_delta_pp is None else round(c3_delta_pp, 4),
               "sampling": c3_state["sampling"],
               "exempted": c3_state["exempted"],
               "exempt_triggers": c3_state["triggers"],
               "ge90_old": benign_ge90_old, "ge90_new": benign_ge90_new,
               "pass": c3_pass},
        "C4": {"rho_old": None if rho_old != rho_old else round(rho_old, 6),
               "rho_new": None if rho_new != rho_new else round(rho_new, 6),
               "rho_all_old": None if rho_all_old != rho_all_old else round(rho_all_old, 6),
               "rho_all_new": None if rho_all_new != rho_all_new else round(rho_all_new, 6),
               "pass": c4_pass},
        "C5": {"table": decay_table,
               "only_shortens": only_shortens,
               "n_pooled": c5_n_pooled,
               "nail_n": c5_nail_n,
               "nail_bad": c5_nail_bad, "nail_pass": c5_nail_pass,
               "nail_examples": c5_nail_examples,
               "benign_ge70_empty": c5_benign_ge70_empty,
               "benign_ge70_cur": c5_benign_ge70_cur,
               "benign_pass": c5_benign_pass,
               "up_total": c5_up_total, "up_pass": c5_up_pass,
               "mean_delta": None if c5_delta_mean is None else round(c5_delta_mean, 4),
               "by_ctype": {t: {**st, "mean_delta": round(st["delta_sum"] / st["n"], 4) if st["n"] else None}
                            for t, st in sorted(c5_by_ctype.items())},
               "pass": c5_pass},
        "movement": {"up": moved_up, "same": moved_same, "down": moved_down,
                     "mean_delta": round(delta_sum / n_accused, 4) if n_accused else None},
        "movers70": {"n": n_movers70, "n_down": n_movers_down,
                     "dump": args.dump_movers or None},
        "k_hist_top": dict(sorted(k_hist.items(), key=lambda kv: -kv[1])[:8]),
        "gate": {"rc": rc, "fail_legs": fail_legs,
                 "insufficient_legs": insufficient_legs,
                 "c3_tail": c3_tail},
    }

    # ── Markdown 报告 ──
    def pct(x):
        return "N/A" if x is None else f"{x*100:.3f}%"

    lines = []
    lines.append("# 融合回放门报告(C2–C5 实证)")
    lines.append("")
    lines.append(f"- 生成: {time.strftime('%Y-%m-%d %H:%M:%S %z')} | 代码 commit `{commit}`")
    lines.append(f"- 数据镜像: `{data_dir}`(只读;IP_RADAR_POOL_CHILD=1,全程零写)")
    lines.append(f"- 命令: `{sys.executable} scripts/fusion_replay_gate.py --data {data_dir}"
                 + (f" --stride {args.stride}" if args.stride > 1 else "")
                 + (f" --limit {args.limit}" if args.limit else "") + "`")
    lines.append(f"- 耗时: {elapsed:,.0f}s | 内存峰值 VmHWM: {hwm_kb/1e6:.2f}GB | "
                 f"内存红线: RLIMIT_DATA=4GiB(RLIMIT_AS 与 6.94GB 只读 LMDB mmap 互斥,见脚本头注)")
    lines.append(f"- 语料: {len(accusing)} 指控源(malicious/suspicious)v4 键起点并集 "
                 f"k 路归并流式;stride={args.stride};v6 排除(指控源 v6 记录占比 <0.1%)")
    lines.append(f"- 探测 IP(去重后并集成员数): **{n_probe:,}**;lookup 异常 {n_err};"
                 f"指控池非空 {n_accused:,}")
    lines.append(f"- 脚本镜像池化 vs 生产 threat_summary 交叉核对失配: {xcheck_bad}"
                 f"(应≈0;>0 说明脚本镜像与实现漂移)")
    lines.append("")
    lines.append("## 判据")
    lines.append("")
    lines.append("### C2 单指控组新旧恒等 —— " + ("**PASS**" if c2_pass else "**FAIL**"))
    lines.append(f"- 严格口径(恰 1 detected 组且指控): {c2_strict_n:,} IP"
                 f"(带时间证据 {c2_strict_timed_n:,}),失配 {c2_strict_bad}"
                 f"(带时间档 {c2_strict_timed_diff},只报不判,#804)"
                 + (";C2 放宽:已启用(表非空)" if c2_relaxed else
                    ";C2 放宽:未启用(表空,严格口径含带时间地址)"))
    lines.append(f"- 宽口径(恰 1 指控组,可有 benign/存档组): {c2_loose_n:,} IP"
                 f"(带时间证据 {c2_loose_timed_n:,}),失配 {c2_loose_bad}"
                 f"(带时间档 {c2_loose_timed_diff},只报不判,#804)"
                 + (";C2 放宽:已启用(表非空)" if c2_relaxed else
                    ";C2 放宽:未启用(表空,严格口径含带时间地址)"))
    if c2_examples:
        lines.append(f"- 失配样例: {json.dumps(c2_examples, ensure_ascii=False)}")
    lines.append("")
    c3_head = ("**PASS**" if c3_pass else "**FAIL**" if c3_pass is not None
               else "**N/A(空语料)**")
    if c3_state["sampling"]:
        c3_head = (f"**抽样读数,不判定(n={benign_n:,} < {C3_SAMPLING_MIN_N:,};"
                   f"{C3_EXEMPT_ADR} 决策 4)**")
    lines.append(f"### C3 benign 语料 ≥70 占比 新≤旧 —— " + c3_head)
    lines.append(f"- benign 语料 = 指控 IP ∩ MISP warning lists 云/CDN/DNS provider "
                 f"（口径同 `_eval.benign`/`_eval/config.IP_WARNINGLISTS`，{len(providers)} 个 provider；")
    lines.append("  区间包含经折叠区间数组+bisect，与库 slow_search 对拍同语义）")
    lines.append(f"- 语料量: {benign_n:,};≥70:旧 {benign_ge70_old:,}({pct(c3_rate_old)})"
                 f" vs 新 {benign_ge70_new:,}({pct(c3_rate_new)})")
    lines.append(f"- 次级观察 ≥{C3_THRESHOLD_HI}:旧 {benign_ge90_old:,} vs 新 {benign_ge90_new:,}")
    lines.append(f"- 下行穿越(old ≥70 > new,退封方向;豁免失效触发线之一,{C3_EXEMPT_ADR} 决策 5): "
                 f"{n_movers_down:,}(应 0)")
    if benign_n:
        lines.append("- provider 分布: " + ", ".join(
            f"{p}={c:,}(新≥70: {benign_ge70_new_prov.get(p, 0):,})"
            for p, c in benign_prov.most_common()))
    lines.append("")
    lines.append("### C4 ρ(分数×独立源数) 新≥旧 —— "
                 + ("**PASS**" if c4_pass else "**FAIL**" if c4_pass is not None else "**N/A**"))
    lines.append(f"- Spearman ρ(列联表精确,并列中秩;k=dedup_lineage 后独立指控源数):")
    lines.append(f"  - 旧(选角): {summary['C4']['rho_old']}")
    lines.append(f"  - 新(融合): {summary['C4']['rho_new']}")
    lines.append(f"  - 语境(全探测到,含空指控池):旧 {summary['C4']['rho_all_old']} "
                 f"vs 新 {summary['C4']['rho_all_new']}")
    lines.append(f"- k 分布 top: {summary['k_hist_top']}")
    lines.append("")
    c5_head = ("**PASS**" if c5_pass else "**FAIL**" if c5_pass is not None
               else "**N/A**")
    lines.append(f"### C5 半衰期表位移(空表 vs 当前表;#543 票 B)—— {c5_head}")
    lines.append(f"- 当前表: {json.dumps(decay_table, ensure_ascii=False)};"
                 f"只缩短(所有值 ≤ {_lo.DEFAULT_HALF_LIFE_DAYS:g}d 缺省): {only_shortens}")
    lines.append(f"- 判据① 影响面钉子(池内无带时间证据的地址分数逐位不变):"
                 f"受检 {c5_nail_n:,}、违例 {c5_nail_bad}(应 0)—— "
                 f"{'PASS' if c5_nail_pass else 'FAIL'}"
                 + (f";样例 {json.dumps(c5_nail_examples, ensure_ascii=False)}" if c5_nail_examples else ""))
    lines.append(f"- 判据② 良性语料 ≥70 数量 当前表≤空表: "
                 f"空表 {c5_benign_ge70_empty:,} vs 当前表 {c5_benign_ge70_cur:,} —— "
                 + ("PASS" if c5_benign_pass else "FAIL" if c5_benign_pass is not None else "N/A(良性语料空,判据②没测成)"))
    lines.append(f"- 判据③ 当前表只缩短时「升」= 0:升合计 {c5_up_total:,} —— "
                 + ("PASS" if c5_up_pass else "FAIL" if c5_up_pass is not None else "N/A(表含放宽行,判据③不适用,不拉低腿)"))
    if c5_pass is None:
        lines.append("- 腿级 N/A 原因: 判据①② 有没测成的(见上;判据③不适用不拉低);"
                     "真 FAIL 优先于 N/A")
    lines.append(f"- 全语料:两表都算分 {c5_n_pooled:,} 地址;平均 Δ(当前−空表) = "
                 f"{None if c5_delta_mean is None else round(c5_delta_mean, 4)}")
    if c5_by_ctype:
        lines.append("- 按类型位移(类型归属 = 当前表下最强池条目的类型,"
                     "见 _logodds.strongest_ctype;平均Δ = 该型 Δ 之和/n;"
                     "⚠ n 随表动:表改了归属会翻,两次运行的 n 不是同一批地址):")
        lines.append("")
        lines.append("| 类型 | n | 升 | 平 | 降 | 平均Δ | 跨70上 | 跨70下 |")
        lines.append("|---|---:|---:|---:|---:|---:|---:|---:|")
        for t, st in sorted(c5_by_ctype.items()):
            lines.append(
                f"| {t} | {st['n']:,} | {st['up']:,} | {st['flat']:,} | "
                f"{st['down']:,} | "
                f"{round(st['delta_sum'] / st['n'], 4) if st['n'] else '—'} | "
                f"{st['cross70_up']:,} | {st['cross70_down']:,} |")
    lines.append("")
    lines.append("### 门裁决(#193 评审D P1-1 rc 机检化)")
    lines.append("")
    c3_line = c3_verdict_line(c3_state, benign_n)
    if c3_line:
        lines.append(c3_line)
    lines.append(f"- **rc={rc}**(0=全 PASS 且语料充分 / 1=真 FAIL / 2=语料不足)"
                 f";FAIL 腿: {fail_legs or '无'};语料不足腿: {insufficient_legs or '无'}"
                 ";真 FAIL 优先于语料不足"
                 + (f";尾行:{c3_tail}" if c3_tail else ""))
    lines.append("")
    lines.append("## 分数直方图(10 分桶,指控并集)")
    lines.append("")
    lines.append("| 分数段 | 旧(选角) | 新(融合) |")
    lines.append("|---|---:|---:|")
    bo, bn = bucket(hist_old), bucket(hist_new)
    for b in range(11):
        lo, hi = b * 10, b * 10 + (9 if b < 10 else 0)
        lines.append(f"| {lo}–{hi} | {bo[b]:,} | {bn[b]:,} |")
    lines.append("")
    lines.append(f"变动:升 {moved_up:,} | 平 {moved_same:,} | 降 {moved_down:,}"
                 f"| 平均 Δ(new−old) = {summary['movement']['mean_delta']}")
    lines.append("")
    lines.append("## 机器可读摘要")
    lines.append("")
    lines.append("```json")
    lines.append(json.dumps(summary, ensure_ascii=False, indent=1))
    lines.append("```")
    report = "\n".join(lines) + "\n"

    # 源指纹(复算锚点:各源 epoch)
    lines2 = ["", "## 附录:源 epoch 指纹", ""]
    lines2.append("| 源 | 类型 | verdict | LMDB epoch |")
    lines2.append("|---|---|---|---|")
    for m in sorted(src_meta, key=lambda x: x["name"]):
        lines2.append(f"| {m['name']} | {m['type']} | {m['verdict']} | {m['epoch']} |")
    report += "\n".join(lines2) + "\n"

    if movers_fh is not None:
        log(f"movers 落盘: {args.dump_movers}"
            f"(上行新晋 ≥70 {n_movers70:,} 条;下行跌出 ≥70 {n_movers_down:,} 条)")

    if args.report:
        Path(args.report).parent.mkdir(parents=True, exist_ok=True)
        Path(args.report).write_text(report)
        log(f"报告已写: {args.report}")
    else:
        print(report)
    why = ";".join(x for x in (
        ("真 FAIL: " + ",".join(fail_legs)) if fail_legs else "",
        ("语料不足: " + ",".join(insufficient_legs)) if insufficient_legs else "",
    ) if x)
    log(f"完成: {elapsed:,.0f}s | VmHWM {hwm_kb/1e6:.2f}GB | "
        f"C2={'PASS' if c2_pass else 'FAIL'} "
        f"C3={'PASS' if c3_pass else 'FAIL' if c3_pass is not None else 'N/A'}"
        + ("(抽样不判)" if c3_state["sampling"] else "") + " "
        f"C4={'PASS' if c4_pass else 'FAIL' if c4_pass is not None else 'N/A'} "
        f"C5={'PASS' if c5_pass else 'FAIL' if c5_pass is not None else 'N/A'} "
        f"| 门裁决 rc={rc}"
        + (f"({why})" if why else "")
        + (f" | {c3_tail}" if c3_tail else ""))
    return rc


if __name__ == "__main__":
    sys.exit(main())
