"""Consensus-share 试算腿(#544 C):合并成组后,在多票章上估
「每个组和别人一起说话时有多被大家共同认可」。

红线同 backend/ipdb/_eval/model.py:1-6:本模块估的是共识占比(工作名),
不是准确率,不进生产计分——不改 _logodds、融合、MODEL_N_FLOOR、网页;
输出只是并排读数件,F 码不改任何退出码(观测腿律)。

算法(设计草案 2026-11-29 §1,调研 541 §1.5,#544):
  1. 先按声明边合并成组:config.LINEAGE_CLUSTERS 同簇(值相同且非
     None)+ events.same_republish_chain 转载链(#464,含传递)。
  2. 只在「≥2 个组合都列了」的(地址, 分类类型)章(= 多票章)上跑
     Dawid-Skene 式 EM。缺席语义取中间档(设计草案 §1.2):单票章整个
     不进样本;多票章里没投票 = 一票反对。调研主档「缺席不进似然」在
     只记正票的数据上逐组参数一步全变 1(分子分母同),估不出逐组差异;
     对照档(全章二值化)是现有 dsem.py 的做法,覆盖窄的源被系统性压低
     ——本模块不碰 dsem.py 一个字。
  3. E 步 w_p = 1/(1+exp(L0−L1)),M 步更新 theta0/f/s_i,全在 log 域,
     参数夹 [0.02, 0.98](dsem.py:71-72 夹法);多次重启取对数似然最高
     当点估计,种子约定同 dsem.py:98(random.Random(100+k))。
  4. 读数 q_i = 组 i 投过票的章的后验平均(不用 s_i:s_i 的分母是全部
     共识真章,只覆盖窄类型的组会被压低——那是覆盖面不是投票质量)。
  5. 独立基线 loglik_independent(无潜在两类);2×对数似然增益 > 2
     才算「多票章里真有两类结构」(混合模型只多 theta0、f 两个参数,按 AIC)。

高重合披露(设计草案 §4:只披露不进模型;#544 评审 S3):合并只处理声明边,
未声明的高重叠对会让「缺席算反对」失真——两组原始 OC 极高时,一组没列某章
更可能是重叠而碰巧缺,不是真反对(真实读数 92.7% 多票章存在这种对)。这个
偏差的方向和大小没估,读数件只披露 oc_entangled_share;人裁把 q/s 的可信度
按这个数打折看,不要当精确读数用。

声明 r 与 θ 只当并排对比列,不进模型。「与声明排序相容」不等于
「能替代声明」(设计草案 §2.2;主会话裁决 2026-11-29 第 6 条)。
"""
from __future__ import annotations

import datetime as _dt
import hashlib
import json
import math
import random
import resource
import statistics
import time
from pathlib import Path

from . import config
from .events import same_republish_chain
from .pairwise import pairwise_oc
from .suite import avg_ranks, spearman
from .temporal import rounds_from_history

# ── 三条判定的线:#544 起步值,推断,看过真实读数可改(主会话裁决
#    2026-11-29 第 2 条:现在写死,「先写死再看数」的预先登记纪律)──
RANK_VS_DECLARED_MIN = 0.6         # 相容:Spearman(q, 声明 r) ≥ 0.6
STABILITY_TAU_MIN = 0.7            # 稳定·排序:相邻两轮 Kendall τ-b ≥ 0.7
STABILITY_MEDIAN_DELTA_MAX = 0.10  # 稳定·数值:逐组 |Δq| 中位 ≤ 0.10
SAMPLE_MIN_MULTI_VOTE = 300        # 样本:多票章 ≥ 300(调研 541 F1 原值)
SAMPLE_MIN_GROUPS = 10             # 样本:够样本的组 ≥ 10(再少秩相关没意义)
SAMPLE_MAX_RESTART_SPREAD = 0.20   # 样本:够样本组的重启极差 ≤ 0.20
STRUCTURE_GAIN_MIN = 2.0           # 结构:2·loglik_gain > 2(AIC)
# 样本下限:本模块自己的常量。与 config.MODEL_N_FLOOR 数值相同但不是同一
# 个量——这里的 n 是「投过票的多票章数」,θ 的 n 是断言数,不去读它(#544)。
N_FLOOR = 20

_STALE_H = 6.0        # 最新 model 件允许的最老 age(月轮 model 腿先跑,6h 富余)
_HISTORY_ROUNDS = 6   # 历史点估计轮数(设计草案 §4;首轮跑就有跨轮读数)
_RESTARTS = 20        # 重启次数(dsem.py:98 种子约定)
_ITERS = 200
_TOL = 1e-6
_SEED0 = 100
_CI_B = 200           # bootstrap 次数(设计草案 §4;只对当前轮算)
_CI_SEED = 20261129
_CI_HOT_ITERS = 50    # bootstrap 热启动步数(设计草案 §4)
_BUDGET_WALL_S = 300.0    # 预算:墙钟秒(超了只记 over_budget,不设硬闸)
_BUDGET_RSS_MB = 512.0
_CLAMP_LO, _CLAMP_HI = 0.02, 0.98   # 参数夹(dsem.py:71-72 同款)
_BASIN_L1_TOL = 0.5  # 同解判线:两次重启的 q 向量(够样本组逐组)L1 距离
# 小于它判同一解盆地。出处:实现时实测(设计稿 §1 只有「簇内极差六轮
# 全 0.000」,没有簇间 L1 的数;#807 修批 P2-4 改口并回算)——算法与
# 读数记 docs 仓 work-log-step1.md「_BASIN_L1_TOL 的实测出处」一节。
# 线取 0.5:比簇内噪声大两个量级、比簇间距离小数倍,两侧都留足余量。
# 只披露,不进任何判定。


class StaleModelInput(Exception):
    """坏输入族(最新 model 件缺席/过旧/坏 JSON/没有 pairs)。
    CLI 捕获后打印人话并退出码 2。"""


def _clamp(x: float) -> float:
    return min(max(x, _CLAMP_LO), _CLAMP_HI)


def _pair_sets(pairs_by_src: dict) -> dict[str, set]:
    # temporal.py:88-91 同款写法:model 件 pairs → {源: {(ip, ctype)}}
    return {s: {(ip, ctype) for ip, ctype, *_ in lst}
            for s, lst in pairs_by_src.items()}


# ── 1. 合并成组 ────────────────────────────────────────────────────────

def merge_groups(sources) -> dict[str, str]:
    """{源: 组名}:声明边并查集。两条边:两源 config.LINEAGE_CLUSTERS
    同簇(值相同且非 None);events.same_republish_chain 为真(转载链,
    沿声明边有向可达,#662 起)。所有源两两查一遍(44 源 946 对,很小)。
    并簇 OR 并链走同一个并查集,跨关系传递是有意的:链成员经转载者
    并入整个家族簇,方向是少算(宁可少计印证)。#662 起 spamhaus 链并入
    聚合器家族组即此结果(tests/eval/test_eval_consensus_share.py 钉)。
    组名 = "grp:" + 组内按字母序第一个源名。判式不抄,只 import
    (events.py:80-83 同律:抄一份漂移一份)。"""
    names = sorted(set(sources))
    parent = {n: n for n in names}

    def find(x: str) -> str:
        while parent[x] != x:
            parent[x] = parent[parent[x]]
            x = parent[x]
        return x

    for i, a in enumerate(names):
        for b in names[i + 1:]:
            ca = config.LINEAGE_CLUSTERS.get(a)
            cb = config.LINEAGE_CLUSTERS.get(b)
            if (ca is not None and ca == cb) or same_republish_chain(a, b):
                ra, rb = find(a), find(b)
                if ra != rb:
                    # 小名字当根(确定性;组名最后按成员重取,不靠根名)
                    parent[max(ra, rb)] = min(ra, rb)
    members: dict[str, list[str]] = {}
    for n in names:                       # names 已排序 → 组内成员有序
        members.setdefault(find(n), []).append(n)
    out: dict[str, str] = {}
    for root in sorted(members):
        g = "grp:" + members[root][0]
        for m in members[root]:
            out[m] = g
    return out


# ── 2. 建票 ────────────────────────────────────────────────────────────

def build_votes(pair_sets, groups):
    """多票章样本。每个 (ip, ctype) 章(设计草案 §0)的投票组集合 =
    {组名 | 源列了该章};只有 ≥2 个组的章进样本。
    返回 (votes, n_single_dropped, oc_entangled_share):
      votes              章列表,按 (ip, ctype) 排序,每项 = 投票组 frozenset
      n_single_dropped   合并后只剩 ≤1 个组而被丢的章数(含单源独列)
      oc_entangled_share 多票章里,存在任一对「分属不同组的投票源」原始源级
                         OC > config.OC_EXCLUSION 的占比(只披露,不进模型
                         ——合并组不该被个别源高重叠连坐,数供人看)
    """
    chapters = sorted({p for ps in pair_sets.values() for p in ps})
    votes: list[frozenset] = []
    n_dropped = 0
    chapter_srcs: dict[tuple, list[str]] = {}
    for p in chapters:
        srcs = sorted(s for s in pair_sets if p in pair_sets[s])
        gs = frozenset(groups[s] for s in srcs)
        if len(gs) >= 2:
            votes.append(gs)
            chapter_srcs[p] = srcs
        else:
            n_dropped += 1
    oc = pairwise_oc(pair_sets)
    entangled = 0
    for p in sorted(chapter_srcs):
        srcs = chapter_srcs[p]
        hit = any(oc.get(frozenset((a, b)), 0.0) > config.OC_EXCLUSION
                  for i, a in enumerate(srcs)
                  for b in srcs[i + 1:] if groups[a] != groups[b])
        entangled += 1 if hit else 0
    share = entangled / len(votes) if votes else 0.0
    return votes, n_dropped, share


# ── 3. EM(纯函数,测试直接调)────────────────────────────────────────

def _logaddexp(a: float, b: float) -> float:
    # scipy/numpy 都不在本仓依赖里(backend/requirements.txt 无),所以自写;
    # stdlib math 没有 logaddexp,max+log1p(exp(−|Δ|)) 同值且数值安全
    m = max(a, b)
    return m + math.log1p(math.exp(-abs(a - b)))


def _estep(votes, theta0, f, s):
    """E 步 + 全样本对数似然(log 域防下溢):
    L1 = lg(theta0) + Σ_{i∈A_p} lg(s_i) + Σ_{i∉A_p} lg(1−s_i)
    L0 = lg(1−theta0) + |A_p|·lg(f) + (K−|A_p|)·lg(1−f)
    参数恒在夹持域内(theta0/f/s 由调用方夹住),log 直接安全。"""
    K = len(s)
    w: list[float] = []
    ll = 0.0
    for A in votes:
        l1 = math.log(theta0)
        for g in s:
            l1 += math.log(s[g]) if g in A else math.log(1.0 - s[g])
        l0 = (math.log(1.0 - theta0) + len(A) * math.log(f)
              + (K - len(A)) * math.log(1.0 - f))
        w.append(1.0 / (1.0 + math.exp(l0 - l1)))
        ll += _logaddexp(l1, l0)
    return w, ll


def em_step(votes, theta0, f, s):
    """跑一步 EM(纯函数,#544 测试缝)。返回 (w, theta0', f', s'):
    w = 本章后验(由更新前参数算出);M 步更新后三个参数全夹 [0.02, 0.98]。
    M 步公式(设计草案 §1.1;主会话 2026-11-29 裁决:按公式文本实现,
    s_i 分母 = 后验「共识真」总质量 Σ_p w_p——设计草案手算例用 M(章总数)
    当分母是算错,它会让读数随多票章总数漂移,跨轮没法比;
    更正后测试 3 期望数 s_A=0.98(1.0 夹持)、s_B=0.596685、s_C=0.403315):
    theta0 = mean(w);
    s_i = Σ_{p: i∈A_p} w_p / Σ_p w_p;
    f = Σ_p (1−w_p)·|A_p| / (Σ_p (1−w_p)·K)。"""
    w, _ = _estep(votes, theta0, f, s)
    K = len(s)
    n = len(votes)
    mass = sum(w)
    theta0_n = _clamp(mass / n) if n else _clamp(theta0)
    s_n = {}
    for g in sorted(s):
        num = sum(w_p for w_p, A in zip(w, votes) if g in A)
        s_n[g] = _clamp(num / mass) if mass else _clamp(s[g])
    w_false = [1.0 - w_p for w_p in w]
    den = sum(w_false)
    if den:
        f_n = _clamp(sum(wf * len(A) for wf, A in zip(w_false, votes))
                     / (den * K))
    else:
        f_n = _clamp(f)
    return w, theta0_n, f_n, s_n


def loglik_independent(votes) -> float:
    """独立基线:没有潜在两类的对数似然。v_i = 组 i 的投票份额 n_i/M,
    ll = Σ_p [Σ_{i∈A_p} lg(v_i) + Σ_{i∉A_p} lg(1−v_i)]。与混合模型同组集
    (都取 votes 里出现过的组),混合模型只多 theta0、f 两个参数。"""
    M = len(votes)
    if not M:
        return 0.0
    groups = sorted({g for A in votes for g in A})
    v = {g: sum(1 for A in votes if g in A) / M for g in groups}
    ll = 0.0
    for A in votes:
        for g in groups:
            p = v[g] if g in A else 1.0 - v[g]
            ll += math.log(min(max(p, 1e-12), 1.0 - 1e-12))
    return ll


# ── 4. 拟合 ────────────────────────────────────────────────────────────

def fit(votes, restarts=_RESTARTS, iters=_ITERS, tol=_TOL, seed0=_SEED0):
    """多次重启 EM,取对数似然最高那次当点估计。每次重启
    rng = random.Random(seed0 + k)(dsem.py:98 种子约定);初值顺序固定:
    theta0 ~ U(0.3, 0.7),s_i ~ U(0.05, 0.95)(组按字母序,每个数一抽),
    f ~ U(0.05, 0.30);参数最大变化 < tol 停。
    q_i = 组 i 投过票的章的后验平均(共识占比,读数;不用 s_i 当读数
    的理由见模块头);
    n_multi = 组 i 投过票的多票章数;restart_spread = 各次重启 q 的极差;
    runs = 每次重启的 (k, theta0, f, loglik, n_at_clamp, s, q) 明细
    (n_at_clamp = 收敛时贴 0.02/0.98 夹值的参数个数;选解规则:取对数
    似然最高那次当点估计——落读数件让人能看出被选中的是不是退化解,
    #544 评审 S1)。返回 dict(groups/theta0/f/s/loglik/q/n_multi/
    restart_spread/max_restart_spread/runs)。"""
    groups = sorted({g for A in votes for g in A})
    runs = []
    for k in range(restarts):
        rng = random.Random(seed0 + k)
        theta0 = rng.uniform(0.3, 0.7)
        s = {g: rng.uniform(0.05, 0.95) for g in groups}
        f = rng.uniform(0.05, 0.30)
        for _ in range(iters):
            prev = (theta0, f, s)
            w, theta0, f, s = em_step(votes, theta0, f, s)
            change = max([abs(theta0 - prev[0]), abs(f - prev[1])]
                         + [abs(s[g] - prev[2][g]) for g in groups])
            if change < tol:
                break
        w, ll = _estep(votes, theta0, f, s)   # 收敛参数下重算后验与似然
        q = {}
        for g in groups:
            vals = [w_p for w_p, A in zip(w, votes) if g in A]
            q[g] = sum(vals) / len(vals) if vals else None
        runs.append({"k": k, "theta0": theta0, "f": f, "s": s,
                     "loglik": ll, "q": q,
                     "n_at_clamp": _n_at_clamp(theta0, f, s)})
    best = max(runs, key=lambda r: r["loglik"])
    n_multi = {g: sum(1 for A in votes if g in A) for g in groups}
    spread: dict[str, float | None] = {}
    for g in groups:
        qs = [r["q"][g] for r in runs if r["q"][g] is not None]
        spread[g] = (max(qs) - min(qs)) if qs else None
    elig_spreads = [v for g, v in spread.items() if n_multi[g] >= N_FLOOR
                    and v is not None]
    return {"groups": groups, "theta0": best["theta0"], "f": best["f"],
            "s": best["s"], "loglik": best["loglik"], "q": best["q"],
            "n_multi": n_multi, "restart_spread": spread,
            "max_restart_spread": max(elig_spreads, default=0.0),
            "runs": runs}


def _n_at_clamp(theta0: float, f: float, s: dict) -> int:
    """贴夹值参数个数:theta0/f/s 里恰等于 0.02 或 0.98 的个数
    (_clamp 返回精确端点,等值判定成立);退化解识别用(#544 评审 S1)。"""
    return sum(1 for v in [theta0, f, *s.values()]
               if v == _CLAMP_LO or v == _CLAMP_HI)


def _basins(runs, n_multi):
    """解盆地聚类(纯函数;#802 第一步,只披露不判定)。对每次重启的
    q 向量(够样本组逐组)做最近代表聚类:与已有簇代表的 L1 距离
    < _BASIN_L1_TOL 归该簇,否则自立新簇(按 k 序扫描,确定性)。
    簇号按簇大小降序重排(并列按首现 k 小者在前),簇 1 = 多数派。
    出处:#802 设计稿 §1——EM 簇内极差六轮全 0.000(收敛很准),
    J4 失败 100% 在「簇与簇之间」,所以逐重启比对 q 向量足以分开盆地;
    选解规则(取对数似然最高)一个字不动,这里只把「有两个解」摆出来。
    返回 (labels, clusters):labels[i] = runs[i] 的簇号;clusters = 簇
    摘要列表 {cluster, count, theta0, f, loglik, n_at_clamp, q,
    max_within_spread},代表 = 簇内对数似然最高的重启(簇内极差小时
    任取同值,取最高是确定性写法),q = 够样本组逐组,#807 修批 P2-1:
    max_within_spread = 簇内各次重启、够样本组 q 的 max − min(从本件
    数据算,不写死历史实测;S-5:restarts_detail 每条带 q,读数件可回算)。
    runs 空返回 ([], [])。"""
    if not runs:
        return [], []
    elig = _basin_q_groups(n_multi)
    reps: list[list[float]] = []
    raw: list[int] = []
    for r in runs:
        qv = [r["q"][g] for g in elig]
        for ci, rep in enumerate(reps):
            if sum(abs(a - b) for a, b in zip(qv, rep)) < _BASIN_L1_TOL:
                raw.append(ci)
                break
        else:
            reps.append(qv)
            raw.append(len(reps) - 1)
    first_k: dict[int, int] = {}
    for r, ci in zip(runs, raw):
        first_k.setdefault(ci, r["k"])
    order = sorted(range(len(reps)),
                   key=lambda ci: (-sum(1 for c in raw if c == ci),
                                   first_k[ci]))
    label = {ci: n + 1 for n, ci in enumerate(order)}
    labels = [label[ci] for ci in raw]
    clusters = []
    for ci in order:
        members = [r for r, c in zip(runs, raw) if c == ci]
        rep = max(members, key=lambda r: r["loglik"])
        # P2-1(#807 修批):簇内极差从本件数据算——够样本组逐组,
        # 簇内各次重启的 q max − min(elig 组在 n_multi 口径内,q 不会是
        # None;无组够样本退全组时同口径照算)。
        qvals = [r["q"][g] for r in members for g in elig]
        clusters.append({
            "cluster": label[ci], "count": len(members),
            "theta0": rep["theta0"], "f": rep["f"],
            "loglik": rep["loglik"], "n_at_clamp": rep["n_at_clamp"],
            "q": {g: rep["q"][g] for g in elig},
            "max_within_spread": (max(qvals) - min(qvals))
            if qvals else 0.0})
    return labels, clusters


def _basin_q_groups(n_multi):
    """盆地 q 向量(逐组对照)的组口径:够样本组;一组都不够样本时退到
    全组(宁披露不缺席)。_basins 与 restarts_detail(S-5 的逐轮 q)
    共用,口径一处。"""
    return sorted(g for g, n in n_multi.items() if n >= N_FLOOR) \
        or sorted(n_multi)


def bootstrap_ci(votes, fitted, B=_CI_B, seed=_CI_SEED):
    """区间:按章有放回重抽 M 个,从点估计热启动跑 EM(最多
    _CI_HOT_ITERS 步,不重启);每组 q 的 5%/95% 分位(最近秩)。
    只对当前轮算(设计草案 §4)。返回 {组: (lo, hi)}。"""
    M = len(votes)
    groups = fitted["groups"]
    rng = random.Random(seed)
    samples: dict[str, list[float]] = {g: [] for g in groups}
    for _ in range(B):
        idx = rng.choices(range(M), k=M)
        resampled = [votes[i] for i in idx]
        theta0, f, s = fitted["theta0"], fitted["f"], fitted["s"]
        for _ in range(_CI_HOT_ITERS):
            w, theta0, f, s = em_step(resampled, theta0, f, s)
        for g in groups:
            vals = [w_p for w_p, A in zip(w, resampled) if g in A]
            if vals:
                samples[g].append(sum(vals) / len(vals))
    out: dict[str, tuple] = {}
    for g in groups:
        vals = sorted(samples[g])
        out[g] = (_nearest_rank(vals, 0.05), _nearest_rank(vals, 0.95)) \
            if vals else (None, None)
    return out


def _nearest_rank(sorted_vals, p: float) -> float:
    k = max(1, math.ceil(p * len(sorted_vals)))
    return sorted_vals[k - 1]


# ── 5. kendall τ-b(仓里此前无现成实现,#544)─────────────────────────

def kendall_tau_b(xs, ys) -> float:
    """Kendall τ-b(含并列校正):τ = (C−D)/√((n0−Sx)(n0−Sy)),
    Sx/Sy = 各自并列对数。全并列(分母 0)→ 0.0。
    scipy 不在本仓依赖里(backend/requirements.txt 无 scipy/numpy),
    故自写(O(n²) 暴力,n≤几十没问题)。"""
    n = len(xs)
    if n < 2 or len(ys) != n:
        return 0.0
    n0 = n * (n - 1) / 2
    c = d = s_x = s_y = 0
    for i in range(n):
        for j in range(i + 1, n):
            dx, dy = xs[i] - xs[j], ys[i] - ys[j]
            if dx * dy > 0:
                c += 1
            elif dx * dy < 0:
                d += 1
            if dx == 0:
                s_x += 1
            if dy == 0:
                s_y += 1
    den = math.sqrt((n0 - s_x) * (n0 - s_y))
    if den <= 0:
        return 0.0
    return (c - d) / den


# ── 6. 三条判定 + F 码(纯函数,测试喂手造读数)───────────────────────

def evaluate(*, rho_declared, tau_declared, rank_n, rho_theta, tau_theta,
             theta_n, rho_size, stability, n_multi_vote, n_eligible_groups,
             max_restart_spread, structure_found,
             rho_precision_declared, tau_precision_declared, precision_n,
             rho_precision_theta, tau_precision_theta,
             precision_theta_n) -> dict:
    """三条判定 + F 码(调研 541 §1.5;线 = 模块顶部起步值,标注可改)。
    F 码只写读数,不改退出码;任何 F 码都不算红(观测腿律)。
    稳定·排序与数值两线都过才算该轮对 pass。
    rank_precision_vs_* 只报数不判定(源级 precision 与声明 r/θ 的秩相关,
    让人能分「s 与声明负相关」是共识语义还是规模效应;#544 评审 S2)。"""
    rank_pass = rho_declared >= RANK_VS_DECLARED_MIN
    st = []
    for e in stability:
        tau = e["kendall_tau_b"]
        med = e["median_abs_delta"]
        st.append({**e,
                   "pass": (tau is not None and med is not None
                            and tau >= STABILITY_TAU_MIN
                            and med <= STABILITY_MEDIAN_DELTA_MAX)})
    reasons = []
    if n_multi_vote < SAMPLE_MIN_MULTI_VOTE:
        reasons.append(f"多票章 {n_multi_vote} < {SAMPLE_MIN_MULTI_VOTE}")
    if n_eligible_groups < SAMPLE_MIN_GROUPS:
        reasons.append(
            f"够样本组 {n_eligible_groups} < {SAMPLE_MIN_GROUPS}")
    if max_restart_spread > SAMPLE_MAX_RESTART_SPREAD:
        reasons.append(
            f"重启极差最大 {max_restart_spread:.2f} > "
            f"{SAMPLE_MAX_RESTART_SPREAD}")
    if not structure_found:
        reasons.append("没看出结构(2×对数似然增益 ≤ AIC 线 2)")
    if reasons:
        code, msg = "F1", "撑不住(" + ";".join(reasons) + ")"
    elif tau_theta >= STABILITY_TAU_MIN:
        code = "F2"
        msg = ("没增量(与 θ 的排序 τ-b ≥ 0.7:新估的排序和 θ 说的是"
               "同一件事)")
    else:
        code = "F3-candidate"
        msg = "有增量候选(与 θ 排序 τ-b < 0.7,值得继续看)"
    return {
        "criteria": {
            "rank_vs_declared": {
                "spearman": rho_declared, "kendall_tau_b": tau_declared,
                "n": rank_n, "threshold": RANK_VS_DECLARED_MIN,
                "pass": rank_pass},
            "rank_vs_theta": {
                "spearman": rho_theta, "kendall_tau_b": tau_theta,
                "n": theta_n},
            "rank_vs_size": {"spearman": rho_size},
            "rank_precision_vs_declared": {
                "spearman": rho_precision_declared,
                "kendall_tau_b": tau_precision_declared, "n": precision_n},
            "rank_precision_vs_theta": {
                "spearman": rho_precision_theta,
                "kendall_tau_b": tau_precision_theta,
                "n": precision_theta_n},
            "stability": st,
            "sample": {
                "n_multi_vote": n_multi_vote,
                "n_eligible_groups": n_eligible_groups,
                "max_restart_spread": max_restart_spread,
                "structure_found": structure_found,
                "fail_reasons": reasons,
                "pass": not reasons},
        },
        "trial_verdict": {"code": code, "message": msg,
                          "survival_comparison": "未做"},
    }


# ── 7-9. 报告装配 ──────────────────────────────────────────────────────

def _load_current(model_dir) -> tuple[Path, dict]:
    """当前轮 = 最新的那件 model-*.json(文件名编码运行时间戳,stem 最大
    即最新;与 rounds_from_history「同日取 stem 最后」约定一致)。
    文件缺、mtime 超 _STALE_H、坏 JSON、没有 pairs → StaleModelInput
    (CLI 转退出码 2,人话「本轮 model 腿没落盘」)。"""
    files = sorted(Path(model_dir).glob("model-*.json"))
    if not files:
        raise StaleModelInput(
            "model 件缺席:本轮 model 腿没落盘(目录里没有 model-*.json)")
    f = files[-1]
    age_h = (time.time() - f.stat().st_mtime) / 3600.0
    if age_h > _STALE_H:
        raise StaleModelInput(
            f"最新 model 件是 {age_h:.1f} 小时前的:本轮 model 腿没落盘"
            f"({f.name})")
    try:
        doc = json.loads(f.read_text(encoding="utf-8"))
    except (json.JSONDecodeError, OSError) as e:
        raise StaleModelInput(
            f"最新 model 件读不了: {f.name}: {e}") from e
    if not isinstance(doc, dict) or doc.get("kind") != "model" \
            or not doc.get("pairs"):
        raise StaleModelInput(
            f"最新 model 件不是带 pairs 的 model 读数: {f.name}")
    return f, doc


def _history_file_index(model_dir) -> dict[str, tuple[str, str]]:
    """{date: (stem, sha256)}:rounds_from_history 同款同日折叠(同日取
    stem 最后一件),供读数件 inputs.history_files 记出处。坏件照
    rounds_from_history 静默跳过(只有当前轮的坏件才算 StaleModelInput)。"""
    by_date: dict[str, tuple[str, Path, dict]] = {}
    for f in sorted(Path(model_dir).glob("model-*.json")):
        try:
            r = json.loads(f.read_text(encoding="utf-8"))
        except (json.JSONDecodeError, OSError):
            continue
        if not isinstance(r, dict) or r.get("kind") != "model" \
                or not r.get("pairs"):
            continue
        date = str(r.get("generated_at") or "")
        if date not in by_date or f.stem > by_date[date][0]:
            by_date[date] = (f.stem, f, r)
    return {d: (v[0], _sha256_file(v[1])) for d, v in sorted(by_date.items())}


def _sha256_file(p: Path) -> str:
    return hashlib.sha256(Path(p).read_bytes()).hexdigest()


def _round_fit(pairs: dict) -> dict:
    """单轮点估计(无 bootstrap):建票 → fit → 独立基线/增益。
    另存章对齐表(chapters 与 votes 同序:按 (ip, ctype) 排序、只留多票章,
    与 build_votes 的章序一致)供源级 precision 用。"""
    ps = _pair_sets(pairs)
    groups_map = merge_groups(ps)
    votes, n_dropped, oc_share = build_votes(ps, groups_map)
    fitted = fit(votes)
    ll_ind = loglik_independent(votes)
    gain = fitted["loglik"] - ll_ind
    chapters = [p for p in sorted({p for lst in ps.values() for p in lst})
                if len({groups_map[s] for s in ps if p in ps[s]}) >= 2]
    return {"pair_sets": ps, "groups_map": groups_map, "votes": votes,
            "chapters": chapters,
            "n_dropped": n_dropped, "oc_share": oc_share, "fitted": fitted,
            "ll_ind": ll_ind, "gain": gain}


def consensus_share_report(model_dir) -> dict:
    """月轮只读试算读数(dict;不含 payload_sha256,write_artifacts 补)。
    只读 model-*.json 历史;不碰 LMDB/registry/生产文件。"""
    t0 = time.monotonic()
    cur_file, cur_doc = _load_current(model_dir)
    rounds = rounds_from_history(model_dir)[- _HISTORY_ROUNDS:]
    fits = [_round_fit(r["pairs"]) for r in rounds]

    # 相邻两轮 stability:两组都够样本(N_FLOOR)的组之间(设计草案 §2.2)。
    # 主会话 2026-11-29 裁决:稳定判定按 s(共识份额)算,precision 只披露。
    stability = []
    for a, fa, b, fb in zip(rounds, fits, rounds[1:], fits[1:]):
        sa, sb = fa["fitted"]["s"], fb["fitted"]["s"]
        na, nb = fa["fitted"]["n_multi"], fb["fitted"]["n_multi"]
        elig = sorted(g for g in set(sa) & set(sb)
                      if na[g] >= N_FLOOR and nb[g] >= N_FLOOR)
        qs_a = [sa[g] for g in elig]
        qs_b = [sb[g] for g in elig]
        stability.append({
            "from_date": a["date"], "to_date": b["date"],
            "kendall_tau_b": kendall_tau_b(qs_a, qs_b) if elig else None,
            "median_abs_delta": (statistics.median(
                [abs(x - y) for x, y in zip(qs_a, qs_b)]) if elig else None),
            "n": len(elig)})

    cur = fits[-1]
    fitted = cur["fitted"]
    votes = cur["votes"]
    groups_map = cur["groups_map"]
    ll_ind = cur["ll_ind"]
    gain = cur["gain"]
    structure_found = 2.0 * gain > STRUCTURE_GAIN_MIN
    ci = bootstrap_ci(votes, fitted)
    n_multi = fitted["n_multi"]
    q_by_group = fitted["q"]
    s_by_group = fitted["s"]
    # 源级 precision(主会话 2026-11-29 裁决新增披露列):
    # precision_i = Σ_{p: i 投过票} w_p / n_i(n_i = 该源投过票的多票章数)
    # = 「这条源说过的地址里,模型判为共识的比例」;只报数不判定。
    w_cur, _ = _estep(votes, fitted["theta0"], fitted["f"], fitted["s"])
    pos = {p: i for i, p in enumerate(cur["chapters"])}
    precision_by_src: dict[str, float | None] = {}
    for s in sorted(groups_map):
        idx = [pos[p] for p in sorted(cur["pair_sets"].get(s, set()))
               if p in pos]
        precision_by_src[s] = (sum(w_cur[i] for i in idx) / len(idx)
                               if idx else None)

    elig_groups = sorted(g for g in fitted["groups"]
                         if n_multi[g] >= N_FLOOR)
    theta_map = {s["source"]: s.get("theta") for s in cur_doc.get("scores") or []}
    declared_map = {s["source"]: s.get("declared_r")
                    for s in cur_doc.get("scores") or []}

    # 组行(全部合并组;样本不够的组 q 照出、区间 null,不编——设计草案 §4)
    group_rows = []
    for g in sorted(set(groups_map.values())):
        members = sorted(s for s in groups_map if groups_map[s] == g)
        nm = n_multi.get(g, 0)
        eligible = nm >= N_FLOOR
        lo, hi = ci.get(g, (None, None)) if eligible else (None, None)
        group_rows.append({
            "group": g, "members": members, "q": q_by_group.get(g),
            "s": s_by_group.get(g),
            "ci_lo": lo if eligible else None,
            "ci_hi": hi if eligible else None,
            "n_multi": nm,
            "restart_spread": fitted["restart_spread"].get(g),
            "eligible": eligible})

    # 源行 + 排名(只在「组够样本且 θ 非空」的源之间算,并列取平均秩;
    # rank_declared 再要 declared_r 非空——设计草案 §4)。
    # 主会话 2026-11-29 裁决:相容/稳定判定与排名列按 s(共识份额)算,
    # q(共识占比)与 precision 照出但只披露。rank_q 键名照任务书 schema
    # 不改名,值改按 s 排。
    # 源行 + 排名(只在「组够样本且 θ 非空」的源之间算,并列取平均秩;
    # rank_declared 再要 declared_r 非空——设计草案 §4)。
    # 主会话 2026-11-29 裁决:相容/稳定判定与排名列按 s(共识份额)算,
    # q(共识占比)与 precision 照出但只披露。rank_q 键名照任务书 schema
    # 不改名,值改按 s 排。
    eligible_sources = [s for s in sorted(groups_map)
                        if n_multi.get(groups_map[s], 0) >= N_FLOOR
                        and theta_map.get(s) is not None]
    rank_q = dict(zip(eligible_sources,
                      avg_ranks([s_by_group[groups_map[s]]
                                 for s in eligible_sources])))
    rank_theta = dict(zip(eligible_sources,
                          avg_ranks([theta_map[s] for s in eligible_sources])))
    part = [s for s in eligible_sources if declared_map.get(s) is not None]
    rank_declared = dict(zip(part, avg_ranks([declared_map[s] for s in part])))

    source_rows = []
    for s in sorted(groups_map):
        g = groups_map[s]
        nm = n_multi.get(g, 0)
        eligible = nm >= N_FLOOR
        lo, hi = ci.get(g, (None, None)) if eligible else (None, None)
        source_rows.append({
            "source": s, "group": g, "q": q_by_group.get(g),
            "s": s_by_group.get(g),
            "precision": precision_by_src.get(s),
            "ci_lo": lo if eligible else None,
            "ci_hi": hi if eligible else None,
            "n_multi": nm, "theta": theta_map.get(s),
            "declared_r": declared_map.get(s),
            "rank_q": rank_q.get(s), "rank_theta": rank_theta.get(s),
            "rank_declared": rank_declared.get(s)})

    qs_part = [s_by_group[groups_map[s]] for s in part]
    # M1(#544 评审):rank_vs_theta 的两个列表必须同一份源集合取数
    # (都取 eligible_sources);此前 qs 用 part、theta 用 eligible_sources,
    # declared_r 有空值时 zip 截断错位,会算错 F2 判据。
    qs_elig = [s_by_group[groups_map[s]] for s in eligible_sources]
    th_elig = [theta_map[s] for s in eligible_sources]
    # S2:precision 秩相关——两个列表同样同一集合取数;precision 为空的
    # 源不进该条(宁少算);只报数不判定。
    have_prec = [s for s in sorted(groups_map)
                 if precision_by_src.get(s) is not None]
    prec_decl = [s for s in have_prec if declared_map.get(s) is not None]
    prec_theta = [s for s in have_prec if theta_map.get(s) is not None]
    rho_size = spearman([s_by_group[g] for g in elig_groups],
                        [n_multi[g] for g in elig_groups])
    ev = evaluate(
        rho_declared=spearman(qs_part, [declared_map[s] for s in part]),
        tau_declared=kendall_tau_b(
            qs_part, [declared_map[s] for s in part]),
        rank_n=len(part),
        rho_theta=spearman(qs_elig, th_elig),
        tau_theta=kendall_tau_b(qs_elig, th_elig),
        theta_n=len(eligible_sources),
        rho_size=rho_size,
        stability=stability,
        n_multi_vote=len(votes),
        n_eligible_groups=len(elig_groups),
        max_restart_spread=fitted["max_restart_spread"],
        structure_found=structure_found,
        rho_precision_declared=spearman(
            [precision_by_src[s] for s in prec_decl],
            [declared_map[s] for s in prec_decl]),
        tau_precision_declared=kendall_tau_b(
            [precision_by_src[s] for s in prec_decl],
            [declared_map[s] for s in prec_decl]),
        precision_n=len(prec_decl),
        rho_precision_theta=spearman(
            [precision_by_src[s] for s in prec_theta],
            [theta_map[s] for s in prec_theta]),
        tau_precision_theta=kendall_tau_b(
            [precision_by_src[s] for s in prec_theta],
            [theta_map[s] for s in prec_theta]),
        precision_theta_n=len(prec_theta))

    # #802 第一步(只披露,不进 evaluate / quality_contract):20 次重启
    # 的解盆地计数与摘要,写盘 restarts_detail 每条带簇号。选解规则、
    # J4 线、EM 一个字不动;回滚 = 去掉 basin_count/modal_share/clusters
    # 与 restarts_detail 的 cluster 键。
    basin_labels, clusters = _basins(fitted["runs"], fitted["n_multi"])
    basin_groups = _basin_q_groups(fitted["n_multi"])   # S-5:逐轮 q 同口径

    hist_index = _history_file_index(model_dir)   # 出处一次算好,别逐轮重读
    from .__main__ import eval_env as _current_env   # S37 惰导入,免循环
    elapsed = time.monotonic() - t0
    peak_kb = resource.getrusage(resource.RUSAGE_SELF).ru_maxrss  # Linux=KB
    peak_mb = peak_kb / 1024.0
    return {
        "kind": "consensus-share",
        "eval_env": _current_env(),
        "generated_utc": _dt.datetime.now(
            _dt.timezone.utc).isoformat(timespec="seconds"),
        "nondeterministic_fields": ["generated_utc", "elapsed_s",
                                    "peak_rss_mb"],
        "inputs": {
            "model_file": cur_file.name,
            "model_sha256": _sha256_file(cur_file),
            "history_files": [{"file": hist_index[r["date"]][0],
                               "sha256": hist_index[r["date"]][1]}
                              for r in rounds],
            "corpus": cur_doc.get("corpus") or {},
        },
        "model": {
            "n_groups": len(set(groups_map.values())),
            "n_multi_vote": len(votes),
            "n_single_vote_dropped": cur["n_dropped"],
            "theta0": fitted["theta0"], "f": fitted["f"],
            "loglik": fitted["loglik"], "loglik_independent": ll_ind,
            "loglik_gain": gain, "structure_found": structure_found,
            "restarts": _RESTARTS,
            "max_restart_spread": fitted["max_restart_spread"],
            "basin_count": len(clusters),
            "modal_share": (max(c["count"] for c in clusters)
                            / len(fitted["runs"])) if clusters else None,
            "clusters": clusters,
            "restarts_detail": [
                {"k": r["k"], "cluster": basin_labels[i],
                 "theta0": r["theta0"], "f": r["f"],
                 "loglik": r["loglik"], "n_at_clamp": r["n_at_clamp"],
                 "q": {g: r["q"][g] for g in basin_groups}}
                for i, r in enumerate(fitted["runs"])],
            "oc_entangled_share": cur["oc_share"],
        },
        "groups": group_rows,
        "sources": source_rows,
        "criteria": ev["criteria"],
        "trial_verdict": ev["trial_verdict"],
        "budget": {"elapsed_s": round(elapsed, 3),
                   "peak_rss_mb": round(peak_mb, 1),
                   "over_budget": (elapsed > _BUDGET_WALL_S
                                   or peak_mb > _BUDGET_RSS_MB)},
    }


# ── 10. 落盘 ───────────────────────────────────────────────────────────

def _round_floats(x):
    """浮点先 round(x, 6) 再写(可复现三规矩之一;bool 不是 float,不动)。"""
    if isinstance(x, bool) or isinstance(x, int):
        return x
    if isinstance(x, float):
        return round(x, 6)
    if isinstance(x, dict):
        return {k: _round_floats(v) for k, v in x.items()}
    if isinstance(x, list):
        return [_round_floats(v) for v in x]
    return x


def write_artifacts(rep, out_dir) -> tuple[Path, Path]:
    """落 model/consensus-share-<UTC %Y%m%d-%H%M%S>.{json,md}(ts 形制同
    suite.py:277)。可复现三规矩(设计草案 §4):sort_keys=True+indent=1+
    ensure_ascii=False 加末尾换行;浮点先 round(x, 6);集合排序后迭代
    (章/组/成员/源,上游已排)。payload_sha256 = 去掉 generated_utc /
    budget.elapsed_s / budget.peak_rss_mb 三个非确定键后的规范化 JSON 的
    sha256。返回 (json_path, md_path)。rep 被原地补 payload_sha256 并
    换成 round 后的版本(CLI --json 打印的读数与文件一致)。"""
    d = Path(out_dir) / "model"
    d.mkdir(parents=True, exist_ok=True)
    doc = _round_floats(rep)
    rep.clear()
    rep.update(doc)
    core = {k: v for k, v in doc.items() if k != "generated_utc"}
    core["budget"] = {k: v for k, v in doc["budget"].items()
                      if k not in ("elapsed_s", "peak_rss_mb")}
    sha = hashlib.sha256(json.dumps(core, sort_keys=True,
                                    ensure_ascii=False,
                                    separators=(",", ":")).encode("utf-8")
                         ).hexdigest()
    rep["payload_sha256"] = sha
    ts = _dt.datetime.now(_dt.timezone.utc).strftime("%Y%m%d-%H%M%S")
    jpath = d / f"consensus-share-{ts}.json"
    mpath = d / f"consensus-share-{ts}.md"
    jpath.write_text(json.dumps(rep, sort_keys=True, indent=1,
                                ensure_ascii=False) + "\n",
                     encoding="utf-8")
    mpath.write_text(_render_md(rep), encoding="utf-8")
    return jpath, mpath


def _render_md(rep) -> str:
    """人读摘要,十来行,全中文;不用「准确率」「可靠度」当结论词
    (共识占比 = 「一起说时有多被大家认可」);结尾红线一句。"""
    v = rep["trial_verdict"]
    c = rep["criteria"]
    rank = c["rank_vs_declared"]
    sample = c["sample"]
    q_by_group = {g["group"]: g for g in rep["groups"] if g["eligible"]}
    theta_by_src = {s["source"]: s for s in rep["sources"]}
    prec = [s["precision"] for s in rep["sources"]
            if s["precision"] is not None]

    def _rf(x) -> str:
        return "—" if x is None else f"{x:.3f}"

    lines = [
        "# 源可靠度试算:共识占比(consensus-share)",
        "",
        f"- 结论:**{v['code']}** —— {v['message']}"
        f"(存活率对照:{v['survival_comparison']})",
    ]
    if c["stability"]:
        st = c["stability"][-1]   # 最后一个 = 上一轮到本轮
        med = st["median_abs_delta"]
        lines.append(
            f"- 跨轮稳定:{st['n']} 组,Kendall τ-b={st['kendall_tau_b']:.3f},"
            f"|Δs| 中位={med:.3f}(线:τ-b ≥ 0.7 且中位 ≤ 0.10;"
            f"{st['from_date']} → {st['to_date']},共 {len(c['stability'])} 对)"
            f" —— {'过' if st['pass'] else '不过'}"
            f"(F1 背景下稳定的不一定是真结构:可能是退化解每轮都胜出)")
    else:
        lines.append("- 跨轮稳定:只有一轮可算,未测")
    if prec:
        lines.append(f"- 源级披露:precision(说的里面是共识的比例)"
                     f"中位={statistics.median(prec):.3f}")
    else:
        lines.append("- 源级披露:precision 无可报值")
    pd_ = c["rank_precision_vs_declared"]
    pt_ = c["rank_precision_vs_theta"]
    lines.append(
        f"- precision 秩相关(只报数不判定):与声明 r Spearman"
        f" ρ={_rf(pd_['spearman'])} / τ-b={_rf(pd_['kendall_tau_b'])}"
        f"(n={pd_['n']});与 θ ρ={_rf(pt_['spearman'])} /"
        f" τ-b={_rf(pt_['kendall_tau_b'])}(n={pt_['n']})")
    oc = rep["model"]["oc_entangled_share"]
    lines.append(
        f"- 跨组高重合披露:多票章里 {oc:.1%} 存在分属不同组的投票源"
        f"原始 OC > {config.OC_EXCLUSION:.2f}(合并只处理声明边;未声明的"
        f"高重叠对的「缺席」未必是真反对,高到这个程度估计值要打折看;"
        f"只披露不进模型)")
    lines.append(
        f"- 与声明排序相容:Spearman ρ={rank['spearman']:.3f}"
        f"(线 ≥ {rank['threshold']},n={rank['n']} 个源)"
        f" —— {'过' if rank['pass'] else '不过'};相容 ≠ 能替代声明")
    lines.append(
        f"- 样本:多票章 {sample['n_multi_vote']}(线 ≥ "
        f"{SAMPLE_MIN_MULTI_VOTE}),够样本组 {sample['n_eligible_groups']}"
        f"(线 ≥ {SAMPLE_MIN_GROUPS}),重启极差最大 "
        f"{sample['max_restart_spread']:.3f}(线 ≤ "
        f"{SAMPLE_MAX_RESTART_SPREAD}),"
        f"{'看出结构' if sample['structure_found'] else '没看出结构'}"
        f" —— {'过' if sample['pass'] else '不过'}")
    lines.append("")
    lines.append("够样本的组(n_multi ≥ %d):" % N_FLOOR)
    lines.append("")
    lines.append("| 组 | 成员 | 共识份额 s | 共识占比 q | 90% 区间(q) | n_multi | θ(成员) | 声明 r(成员) |")
    lines.append("|---|---|---|---|---|---|---|---|")
    for g in sorted(q_by_group):
        row = q_by_group[g]
        ci = (f"[{row['ci_lo']:.3f}, {row['ci_hi']:.3f}]"
              if row["ci_lo"] is not None and row["ci_hi"] is not None else "—")
        lines.append(
            f"| {row['group']} | {', '.join(row['members'])} | "
            f"{row['s']:.3f} | {row['q']:.3f} | {ci} | {row['n_multi']} | "
            f"{', '.join(str(theta_by_src[m]['theta']) if theta_by_src[m]['theta'] is not None else '—' for m in row['members'])} | "
            f"{', '.join(str(theta_by_src[m]['declared_r']) if theta_by_src[m]['declared_r'] is not None else '—' for m in row['members'])} |")
    lines.append("")
    lines.append(
        f"重启明细(共 {rep['model']['restarts']} 次;选解规则:取对数似然"
        "最高那次当点估计;贴夹值参数数 = 收敛时恰等于 0.02/0.98 的参数个数,"
        "多个参数贴夹值说明该次重启落在了退化解上):")
    lines.append("")
    lines.append("| k | theta0 | f | loglik | 贴夹值参数数 | 簇 |")
    lines.append("|---|---|---|---|---|---|")
    for r in rep["model"]["restarts_detail"]:
        lines.append(f"| {r['k']} | {r['theta0']:.3f} | {r['f']:.3f} | "
                     f"{r['loglik']:.3f} | {r['n_at_clamp']} | "
                     f"{r['cluster']} |")
    # 解盆地对照(#802 第一步,只披露):重启表旁摆「两个解」,审查者
    # 不用复现脚本就能看见 EM 落了几个盆地、各多少次。
    clusters = rep["model"]["clusters"]
    lines.append("")
    if rep["model"]["basin_count"] <= 1:
        lines.append("解盆地:单解,basin_count=1(各次重启同一解,"
                     "无两簇对照;只披露不改判定)")
    else:
        # P2-1/P2-3(#807 修批):簇内极差从本件数据算、逐簇打印(不再
        # 写死历史实测句);被选解(loglik = 点估计 loglik)在簇号上显形。
        sel_ll = rep["model"].get("loglik")
        lines.append(
            f"解盆地对照(basin_count={rep['model']['basin_count']},"
            f"modal_share={rep['model']['modal_share']:.3f};"
            "簇号按次数降序,簇 1 = 最大簇;θ0/f/loglik 取簇内对数似然"
            "最高那次;簇内极差 = 簇内各次重启、够样本组 q 的最大 − 最小"
            "(逐簇实测见下表);选解规则不动):")
        lines.append("")
        lines.append("| 簇 | 次数 | theta0 | f | loglik | 贴夹值参数数 | 簇内极差 |")
        lines.append("|---|---|---|---|---|---|---|")
        for cl in clusters:
            chosen = (sel_ll is not None and cl["loglik"] == sel_ll)
            lines.append(f"| {cl['cluster']}{'(被选)' if chosen else ''} | "
                         f"{cl['count']} | "
                         f"{cl['theta0']:.3f} | {cl['f']:.3f} | "
                         f"{cl['loglik']:.3f} | {cl['n_at_clamp']} | "
                         f"{_rf(cl.get('max_within_spread'))} |")
        if clusters[0]["q"]:
            lines.append("")
            lines.append("够样本组逐组 q 对照(列 = 簇号):")
            lines.append("")
            lines.append("| 组 | "
                         + " | ".join(f"簇 {cl['cluster']} 的 q"
                                      for cl in clusters) + " |")
            lines.append("| " + " | ".join("---" for _ in
                                           range(len(clusters) + 1))
                         + " |")
            for g in clusters[0]["q"]:
                lines.append(f"| {g} | " + " | ".join(
                    f"{cl['q'][g]:.3f}" for cl in clusters) + " |")
    movers = []
    for g in sorted(q_by_group):
        row = q_by_group[g]
        diffs = [s["rank_q"] - s["rank_theta"] for s in rep["sources"]
                 if s["group"] == g and s["rank_q"] is not None]
        if diffs:
            movers.append((sum(diffs) / len(diffs), g))
    movers.sort(key=lambda t: (-abs(t[0]), t[1]))
    if movers:
        txt = "、".join(f"{g}({d:+.0f} 位)" for d, g in movers[:3])
        lines.append("")
        lines.append(f"与 θ 比排名升降最大的前三个组:{txt}"
                     "(正 = 共识份额排名比 θ 靠前;按 s 排,主会话 2026-11-29 裁决)")
    lines.append("")
    lines.append("试算读数,不进生产计分。")
    return "\n".join(lines) + "\n"
