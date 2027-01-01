# backend/ipdb/_eval/monthly.py
"""月轮报告 v2 组合器 (S28 记分卡 / S30 行动区块 / S24 锚对 OC / S34 偷泊
诊断 / S6 年度递减计数 / S12+S17 换版注记(共识代理层滚动豁免) /
Q22 诊断层统计)。

纯函数消费 dicts/file paths, 无引擎/DB 依赖: 四层读数(T8 layered_readout
输出)、R10 披露行(T9)、model-*.json 历史(suite.write_model_report 形状)、
keysets 快照目录(T5)。装配统计(池大小/贡献源/键集取不到的源数/脱同步/池竭
分子分母)由接线方(CLI wiring)以 readout["assembly_stats"] 注入, 本模块
不自行装配。F1 禁综合分: 报告恒为表+行向量, 无任何总分列; 声明 r:
文案不暗示自动动作, 趋势断言仅限指纹未变窗口(S12/S17)。
"""
from __future__ import annotations

import gzip
import json
import re
from dataclasses import dataclass
from datetime import date, datetime, timedelta, timezone
from pathlib import Path

from .. import _logodds  # 声明面真源(registry 灌装,禁手抄;经模块属性读、调用时查——setattr 整体换表对象与原位 clear/update 都生效,#896 评审 P2-4:from-import 绑定字典对象会在换对象后读旧表,与计分分叉)
from .layered import PRIORITY  # 层序真源, 勿手拼
from .truth_v2_parallel import _ROUND_MONTH_RE  # noqa: PLC2701  # 轮归属月正则单源(#550 评审必须改1 与 load_anchor_rounds 同律,禁两套拼法)

OPEN = "OPEN"
CARRIED = "CARRIED"
DONE = "DONE"

# S30: 规则生成项 deadline = today + 35 天(月轮节奏 + 一周缓冲)
DEADLINE_DAYS = 35
# S30: 诊断层池竭率 >10%(actual < 90% × expected_pool)→ 待办
POOL_EXHAUSTION = 0.10

# S12/S17 换版=趋势重置注记只辖稳定层(truth/infra/neutral); 共识代理层
# =滚动语料(Q22 诊断层裁决: 月月随键集自然更替, 不做趋势断言)→ 豁免
# 注记, 由 compose_monthly_md 的声明行显式交代(非静默省略)。
RESET_NOTE_KINDS = frozenset({"truth", "infra", "neutral"})

# S24 转载锚对 OC 监测(只监测不设门): OC = |A∩B|/min(|A|,|B|)
# 清单从 LINEAGE_ANCHORS 派生(#714,#665 评审「手抄清单未跟上声明账目」;
# 声明面真源 = 各源类 republishes 属性,_registry import 时灌装,
# import 期快照一次(生产 registry 只灌装一次,见 `_registry.py:1288`)
# ——#469 评审 B8「抄一份漂移一份」同律,本处不再手抄)。每对 = (转载者, 原创锚);
# 序 = 转载者名排序,同转载者内锚按声明序。清单漂移由
# test_eval_monthly.test_anchor_pairs_track_lineage_anchors 字面钉住。
ANCHOR_PAIRS: tuple[tuple[str, str], ...] = tuple(
    (republisher, anchor)
    for republisher, anchors in sorted(_logodds.LINEAGE_ANCHORS.items())
    for anchor in anchors)

# Q22 诊断层统计行: (stats 键, 中文标签)
_CONSENSUS_KEYS = (
    ("pool", "诊断层池大小"),
    ("contributing_sources", "贡献源数"),
    ("catalog_excluded", "键集取不到的源数"),
    ("desync", "脱同步(预期指控源不再指控)"),
)


@dataclass
class ActionItem:
    """S30 行动区块行项。status ∈ {OPEN, CARRIED, DONE}; DONE 永不再现,
    生成项 id = f"{slug}-{yyyy-mm}"(同月重跑幂等), 上轮携带项 id 保留。"""

    id: str
    title: str
    source: str
    deadline: str
    status: str


def load_dispositions(eval_dir: Path) -> dict[str, str]:
    """读人编 dispositions.json(项 id → "DONE"|"OPEN"|注记字符串; 顶层
    "last_annual_review": "YYYY-MM" 供 S6 递减计数), 缺文件 → {}(无话,
    不发明处置)。"""
    p = Path(eval_dir) / "dispositions.json"
    if not p.is_file():
        return {}
    data = json.loads(p.read_text())
    return {k: v for k, v in data.items() if isinstance(v, str)}


def _add(items: list[ActionItem], seen: set[str], item: ActionItem) -> None:
    if item.id not in seen:
        seen.add(item.id)
        items.append(item)


def compose_action_block(readout: dict, prev_items: list[ActionItem],
                         dispositions: dict[str, str],
                         today: date) -> list[ActionItem]:
    """S30 状态机 + 规则生成。上轮携带: DONE(项状态或 disposition)→ 消账
    不再现; disposition "OPEN"(人注记保持)→ 保持 OPEN; 其余(含无
    disposition)→ CARRIED, deadline 统一前移 today+35d。

    规则生成(id = slug-yyyy-mm, 同月幂等): 任一层 status != OK(缺层≠
    0 层, title 点名层)、诊断层池竭率 >10%(readout["assembly_stats"]
    {"expected_pool","actual"} 缺席即跳过该规则)、OK 层 k_nonhoneypot
    直方图全 0(有命中但零非蜜罐佐证; 空直方图=零命中, 非此信号)。
    """
    deadline = (today + timedelta(days=DEADLINE_DAYS)).isoformat()
    items: list[ActionItem] = []
    seen: set[str] = set()
    for it in prev_items:
        if it.status == DONE or dispositions.get(it.id) == DONE:
            seen.add(it.id)  # 记 id: 同月仍触发的规则不得复活 DONE 项
            continue
        status = OPEN if dispositions.get(it.id) == OPEN else CARRIED
        _add(items, seen, ActionItem(it.id, it.title, it.source,
                                     deadline, status))
    ym = today.strftime("%Y-%m")
    layers = readout.get("layers", {})
    for kind in PRIORITY:
        block = layers.get(kind) or {}
        if block.get("status") != "OK":
            _add(items, seen, ActionItem(
                f"{kind}-{ym}",
                f"{kind} 层 NO-LAYER(装配哨兵: 缺层≠0 层)", kind,
                deadline, OPEN))
            continue
        k_nh = block.get("k_nonhoneypot") or {}
        if k_nh and set(k_nh) == {0}:
            _add(items, seen, ActionItem(
                f"{kind}-k0-{ym}",
                f"{kind} 层 k_nonhoneypot 全 0(蜜罐外零佐证)", kind,
                deadline, OPEN))
    stats = readout.get("assembly_stats") or {}
    exp, act = stats.get("expected_pool"), stats.get("actual")
    if exp and act is not None and act < (1 - POOL_EXHAUSTION) * exp:
        _add(items, seen, ActionItem(
            f"consensus-pool-{ym}",
            f"诊断层池竭率 >{POOL_EXHAUSTION:.0%}: actual={act} "
            f"< 90%×expected={exp}(Q22)", "consensus", deadline, OPEN))
    return items


def render_scorecard(model_history: list[dict], sources, *,
                     oc_latest: dict[str, float] | None = None,
                     today: date | None = None,
                     keyed_counts: dict | None = None,
                     skip_private_names: list[str] | None = None) -> list[tuple]:
    """S28 记分卡行 (source, θ 档, 冗余度%, 90d 均分, IP 占比, provenance)。

    IP 占比(#1416 E3): keyed_counts(源名 → (ip_keys, key_index_rows),
    接线方从 keyed-scorecard 的 sources 段装配)在场才填 —— 公式
    ip_keys ÷ (ip_keys + key_index_rows),按条目数(#1419 ip_rows 语义);
    任一为 None、分母 0、源不在域名 / 网址 / 文件哈希的证据里 → "—",真 0 印 0.0%。

    θ 档: 最新报告(sources[].theta 按 generated_at 取最新)内 movers 按
    θ 降序、按位次四分位 "ABCD"[min(3, 4*i//n)]; 非 movers(pinned/缺席)
    → "—"。90d 均分: generated_at ≥ today-90d 各报告该源非 None θ 的均值
    (report.py 脚注纪律同款 .3f)。冗余度%: oc_latest(源名 → 该源最新
    --all verdict JSON metrics.oc.value, 接线方装配)缺 → "N/A"。
    评估禁用源(eval_excluded,spec 2026-11-02 §3):不进 θ/冗余度/均分
    行,单列一行「评估禁用源: <name>」(源清单含禁用行,验收 §6-5)。
    私源跳过源(#1835,skip_private_names 点名):同律单列一行
    「私源跳过: <name>」(评估基准不含,rulings Q27)。
    """
    today = today or date.today()
    hist = sorted(model_history, key=lambda r: r.get("generated_at", ""))
    latest = hist[-1] if hist else {}
    theta_latest = {s.get("source"): s.get("theta")
                    for s in latest.get("scores", [])}
    ranked = sorted(((n, theta_latest[n]) for n in latest.get("movers", [])
                     if theta_latest.get(n) is not None),
                    key=lambda t: (-t[1], t[0]))
    band = ({name: "ABCD"[min(3, 4 * i // len(ranked))]
             for i, (name, _) in enumerate(ranked)} if ranked else {})
    cutoff = (today - timedelta(days=90)).isoformat()
    skip_private = set(skip_private_names or ())
    rows = []
    for s in sources:
        if getattr(s, "eval_excluded", False):
            # 评估面恒禁用: 无任何 θ/消融/verdict 记录, 档位三列不适用;
            # provenance 列如实(自采 A/社区 B/聚合 C), 谱系信息不因禁用丢失
            rows.append((f"评估禁用源: {s.name}", "—", "—", "—", "—",
                         getattr(s, "provenance_tier", "—")))
            continue
        if s.name in skip_private:
            # 私源跳过(#1835): 无任何 θ/消融/verdict 记录, 三列不适用;
            # provenance 列如实, 谱系信息不因跳过丢失
            rows.append((f"私源跳过: {s.name}", "—", "—", "—", "—",
                         getattr(s, "provenance_tier", "—")))
            continue
        ths = [sc.get("theta")
               for r in hist if r.get("generated_at", "") >= cutoff
               for sc in r.get("scores", [])
               if sc.get("source") == s.name and sc.get("theta") is not None]
        oc = (oc_latest or {}).get(s.name)
        rows.append((
            s.name, band.get(s.name, "—"),
            "N/A" if oc is None else f"{oc * 100:.1f}%",
            f"{sum(ths) / len(ths):.3f}" if ths else "—",
            _ip_share_cell((keyed_counts or {}).get(s.name)),
            getattr(s, "provenance_tier", "—")))
    return rows


def render_consensus_diag(stats: dict) -> list[str]:
    """Q22 诊断层统计行: 池大小/贡献源数/键集取不到的源数/脱同步计数; 键缺席
    渲染 "N/A", 不虚构读数(无证据即无话)。review-1758 P1-1:catalog_
    excluded 的口径是「键集取不到的源数」(design §6 问题 5), 计数非 0 时
    附错名清单(stats["keyset_errors"], 取不到时写「源名未随件」不冒充)。"""
    stats = stats or {}
    lines = []
    for k, label in _CONSENSUS_KEYS:
        v = stats.get(k)
        line = f"- {label}: {v if v is not None else 'N/A'}"
        if k == "catalog_excluded" and v:
            errs = stats.get("keyset_errors") or {}
            names = ", ".join(sorted(errs)) if errs else "源名未随件"
            line += f"({names})"
        lines.append(line)
    return lines


def _sorted_runs(kd: Path) -> list[Path]:
    """keysets/<run_id>/ 全部轮按 meta.json date 升序(long_memory_ips
    同款口径; 同日平手按目录名, 确定性)。"""
    runs = []
    for rd in sorted(kd.iterdir()):
        meta_p = rd / "meta.json"
        if rd.is_dir() and meta_p.is_file():
            runs.append((json.loads(meta_p.read_text()).get("date", ""), rd))
    return [rd for _, rd in sorted(runs)]


def _latest_keyset_run(kd: Path) -> Path | None:
    """keysets/<run_id>/ 最新轮(按 meta.json date 排序, long_memory_ips
    同款口径); 无轮目录 → None(调用方渲染 N/A, 不炸报告)。"""
    runs = _sorted_runs(kd)
    return runs[-1] if runs else None


def _load_keyset(run_dir: Path, name: str) -> set[str] | None:
    p = run_dir / f"{name}.txt.gz"
    if not p.is_file():
        return None
    with gzip.open(p, "rt") as gz:
        ips = {ln for ln in gz.read().splitlines() if ln}
    return ips or None  # 空名单对锚对无信息量, 视同缺失


def render_anchor_oc(keyset_dir: Path) -> list[str]:
    """S24 转载锚对(清单 = ANCHOR_PAIRS,#714 起自 LINEAGE_ANCHORS 派生;
    只监测不设门)OC 行; 最新轮任一成员名单缺失 → "N/A(名单缺失)",
    恒不炸报告。全部 N/A 折一行(名单缺失),否则节首加计数行。"""
    run = _latest_keyset_run(Path(keyset_dir)) if Path(keyset_dir).is_dir() \
        else None
    lines = []
    n_na = 0
    for a, b in ANCHOR_PAIRS:
        ka = _load_keyset(run, a) if run else None
        kb = _load_keyset(run, b) if run else None
        if ka is None or kb is None:
            lines.append(f"锚对 OC: {a}×{b} = N/A(名单缺失)")
            n_na += 1
            continue
        oc = len(ka & kb) / min(len(ka), len(kb))
        lines.append(f"锚对 OC: {a}×{b} = {oc:.2f}(只监测不设门)")
    if n_na == len(ANCHOR_PAIRS):
        # 全部 N/A 时 15 行同文无信息量,折一行声明(不炸报告)
        return [f"锚对 OC:{len(ANCHOR_PAIRS)} 对全部 N/A(名单缺失)"]
    lines.insert(0, f"锚对 OC:{len(ANCHOR_PAIRS)} 对,"
                    f"有读数 {len(ANCHOR_PAIRS) - n_na} / N/A {n_na}")
    return lines


def render_steal_parking_diag(keyset_dir: Path) -> list[str]:
    """S34 内容偷泊诊断列: 取最新两轮, 双轮 meta.json counts 同在的源
    逐个比对 —— rc 恒定而键集 symmetric diff 非零 → 偷泊嫌疑行交人裁
    (哲学 5 测量建言, 人裁终局: 只报不判, 不自动触发任何动作)。<2 轮 →
    快照不足行; 成员 gz 缺席(空名单同锚对口径)逐源跳过不炸; 全无可
    比对 → 单行声明。rc 一手读 meta.json counts, 键集一手读 gz, 两手
    各述(证据原样, 不互相回算)。"""
    kd = Path(keyset_dir)
    runs = _sorted_runs(kd) if kd.is_dir() else []
    if len(runs) < 2:
        return ["偷泊诊断: 快照不足(<2 轮)"]
    prev_run, cur_run = runs[-2], runs[-1]
    prev_counts = json.loads(
        (prev_run / "meta.json").read_text()).get("counts", {})
    cur_counts = json.loads(
        (cur_run / "meta.json").read_text()).get("counts", {})
    lines: list[str] = []
    compared = False
    for name in sorted(set(prev_counts) & set(cur_counts)):
        prev_ks = _load_keyset(prev_run, name)
        cur_ks = _load_keyset(cur_run, name)
        if prev_ks is None or cur_ks is None:  # 成员缺席 → 跳过, 不炸
            continue
        compared = True
        if prev_counts[name] != cur_counts[name]:  # rc 已变 → 非偷泊
            continue
        added, removed = cur_ks - prev_ks, prev_ks - cur_ks
        if added or removed:
            lines.append(f"偷泊嫌疑: {name} (rc 恒定 {cur_counts[name]}, "
                         f"键集 +{len(added)}/-{len(removed)})→人裁")
    return lines if compared else ["偷泊诊断: 无可比对"]


# ── 能力轨北星观测件(#185;STANDARD.md E-5)──────────────────
# 只观测不持门: 北星 = 「整体情报更准」的可计算代理(v0 两腿 = 锚集全绿率
# + 谱系去重后 corroborated 精度月环比), 记录落 readout 腿工件, 不设阈值、
# 不进 CI、不拦月轮退出码 —— 与回归轨(anchors-*.json 失败 sys.exit(1)
# 判定门)双轨分立(ADR 0008 决策 2;E-2 阈值语义不同, 不得互相原谅)。
# 代理可换(换代理≠典章版本变更), 方向恒 = 整体情报更准。


def load_anchor_green(model_dir: Path) -> list[dict]:
    """anchors-*.json 按文件名 ts 升序 → 全绿率读数列表
    [{artifact, n_total, n_fail, rate}],轮粒度 = 月(#550 评审必须改1):
    同月多件按文件名序只取末件。成因: quality-contract 腿的
    fp-restraint-anchors 行起子进程跑 --anchors --json,每轮月轮会在
    model/ 多落第二份 anchors 件;不去重则「最后一件=本轮件、倒数第二
    件=腿自己那份」,月环比恒 0。「同月手跑两轮只算一轮」的语义变化
    经人裁接受;同律 = truth_v2_parallel.load_anchor_rounds(月键正则
    _ROUND_MONTH_RE 单源复用,非标名各自成轮)。坏 JSON/非 dict/缺
    n_total 形状跳过不炸(_oc_latest 同款宽容)。锚读数单一真源 =
    回归轨判定门工件(anchors_report 落件), 能力轨只读不复算 ——
    同轮月报两轨读数恒一致。"""
    by_month: dict[str, dict] = {}
    for p in sorted(Path(model_dir).glob("anchors-*.json")):
        try:
            d = json.loads(p.read_text(encoding="utf-8"))
        except (json.JSONDecodeError, OSError, ValueError):
            continue
        n_total = d.get("n_total") if isinstance(d, dict) else None
        if not isinstance(n_total, int) or isinstance(n_total, bool) \
                or n_total <= 0:
            continue
        n_fail = len(d.get("failures") or [])
        m = _ROUND_MONTH_RE.match(p.name)
        key = m.group(1) if m else p.name
        by_month[key] = {"artifact": p.name, "n_total": n_total,
                         "n_fail": n_fail,
                         "rate": (n_total - n_fail) / n_total}
    return list(by_month.values())   # dict 保插入序 = 文件名序(月序)


def _load_latest_json(directory: Path, pattern: str,
                      exclude_names: tuple[str, ...] = ()) -> dict | None:
    """取最新 JSON 工件 loader 单源(#353 折并; load_truth_v2_readout /
    load_prev_northstar / load_leg_status 家族同律归此)。三律:
    ① 坏件跳过不炸 —— JSONDecodeError/OSError/ValueError 逐件跳过,
       非 dict 形状同跳, 捕获面内永不抛;
    ② 无件 → None(缺件 ≠ 空数据, 不虚构);
    ③ 文件名升序扫描取末次 —— 末次合法 dict 即最新; 最新件坏/被
       exclude_names 排除 → 次新顶上(上轮件口径, 同 run 不喂自身)。"""
    latest = None
    for p in sorted(Path(directory).glob(pattern)):
        if p.name in exclude_names:
            continue
        try:
            d = json.loads(p.read_text(encoding="utf-8"))
        except (json.JSONDecodeError, OSError, ValueError):
            continue
        if isinstance(d, dict):
            latest = d  # 文件名升序扫描 → 末次赋值即最新
    return latest


def load_truth_v2_readout(model_dir: Path) -> dict | None:
    """v2 附录读数腿工件最新一件: truth-v2-readout-*.json(月轮真实序:
    --truth-v2-readout 腿先于 --readout 落 model/, 本轮件 = 最新一件;
    load_anchor_green 同律)。取最新三律 = _load_latest_json 单源
    (#353 折并);无件 → None(附录渲染 N/A 哨兵, 缺读数不静默省略,
    issue #261 验收线)。"""
    return _load_latest_json(model_dir, "truth-v2-readout-*.json")


def load_positive_recall(model_dir: Path) -> dict | None:
    """阳性锚召回读数件最新一件: positive-recall-*.json(#350;quality-
    contract recall-positive-anchors 腿先于 --readout 落 model/, 本轮件 =
    最新一件;load_truth_v2_readout 同律)。取最新三律 = _load_latest_json
    单源(#353 折并);无件 → None(召回节渲染 N/A 哨兵, 缺读数不静默
    省略)。"""
    return _load_latest_json(model_dir, "positive-recall-*.json")


def load_prev_northstar(out_dir: Path, run_id: str) -> dict | None:
    """上轮北星件: <out_dir>/northstar-*.json 排除本轮工件
    (northstar-{run_id}.json, 同 run 重跑不喂自身环比)后的最新一件;
    无 → None(首轮, 环比不虚构)。取最新三律 = _load_latest_json
    单源(#353 折并, 排除名以 exclude_names 注入)。"""
    return _load_latest_json(
        out_dir, "northstar-*.json",
        exclude_names=(f"northstar-{run_id}.json",))


# 发现轮候选行判式(#210 T4): 行形状 = T4 冻结 7 列, 判重键 action+source
# 与写面(_ops_store.append_queue / queue-lock.mjs appendQueueRowCore)同构;
# source 形状 ^[a-z0-9_]{1,32}$ 同写面 —— 严格行正则 = 宁少算: 表头/分隔
# 行/散文行不入读数。
_PROPOSE_ROW_RE = re.compile(
    r"^\|\s*\d{4}-\d{2}-\d{2}\s*\|[^|]+\|\s*PROPOSE\s*\|"
    r"\s*([a-z0-9_]{1,32})\s*\|")


def load_discover_proposals(ops_dir: Path) -> list[str] | None:
    """发现轮北星①分母: queue.md PROPOSE 候选行 source 读数。

    <ops_dir>/queue.md = node 写面同件(#139 flock 域); 只读永不写
    (ENQUEUE 只写不动作的读侧影子)。判重键 action+source 同写面 ——
    同 slug 跨轮多行只取一员(转化的分母是「提案过多少源」非行数);
    运营轮 ENQUEUE/REJECT 行不入(闭集分立, discover-candidate.mjs
    CANDIDATE_ACTION 注)。缺件或无 PROPOSE 行 → None(无提案记录 ≠
    零提案 ≠ 转化率 0%, 三态分立不虚构)。"""
    qpath = Path(ops_dir) / "queue.md"
    if not qpath.is_file():
        return None
    rows = []
    for line in qpath.read_text(encoding="utf-8").splitlines():
        m = _PROPOSE_ROW_RE.match(line)
        if m:
            rows.append(m.group(1))
    # 判重键 action+source 同写面: 同 slug 跨轮多行只取一员(首现序,
    # 人工维护面/历史行双保险; discover_conversion 内再独立去重一次)
    return list(dict.fromkeys(rows)) or None


def load_discover_exclusivity(ops_dir: Path) -> list[float]:
    """发现轮北星②输入: rounds/*-discover*/d3-measure.json 的
    results[].exclusivity_estimate 读数袋(逐件升序, 轮序稳定)。

    round-id 后缀 -discover(-rN)? 同 v1 轮型派生(#559 退役); 非发现轮
    目录不入(宁少算)。None/缺键/非数读数跳过(缺读数 ≠ 0); 坏件跳过
    不炸(同 load_prev_northstar 宽容律)。无 rounds/无件 → [](分布面
    N/A 哨兵)。只读永不写。"""
    rounds = Path(ops_dir) / "rounds"
    if not rounds.is_dir():
        return []
    xs: list[float] = []
    for mf in sorted(rounds.glob("*-discover*/d3-measure.json")):
        try:
            data = json.loads(mf.read_text(encoding="utf-8"))
        except (json.JSONDecodeError, OSError, ValueError):
            continue
        for r in (data.get("results") or []):
            v = r.get("exclusivity_estimate") if isinstance(r, dict) else None
            if isinstance(v, (int, float)) and not isinstance(v, bool):
                xs.append(float(v))
    return xs


def load_leg_status(out_dir: Path) -> dict | None:
    """腿级状态件(#193 C5): <out_dir>/leg-status-*.json 最新一件;
    月轮壳在 readout 腿前写入(腿名→rc, readout=null=本腿在飞),
    接线方渲染进月报头块 —— 腿级红随工件可见(_alerts 只认心跳
    mtime, 红态必须长在工件里, 评审D P1-3)。取最新三律 =
    _load_latest_json 单源(#353 折并);无件 → None(首轮/
    手工跑不虚构)。"""
    return _load_latest_json(out_dir, "leg-status-*.json")


def render_leg_status(leg: dict | None) -> list[str]:
    """月报腿级行(#193 C5): 全景一行(腿名=rcN, null→渲染中在飞)
    + 红腿单独点名行(仅有红时出)。红态外显主要靠月轮壳结尾聚合退出
    码, 本行只长在工件里供人/机读;行级失败腿(#550 quality-contract,
    腿状态记 1)的退出码不折算 —— 这类腿的红态只经本行与腿状态件显
    形, 人读以本行为准。"""
    if not leg:
        return []
    legs = leg.get("legs") or {}
    if not legs:
        return []
    cells = " | ".join(
        f"{name}=" + ("进行中(在飞)" if rc is None else f"rc{rc}")
        for name, rc in legs.items())
    lines = [f"- 腿级状态(#193 C5): {cells}"]
    red = [f"{k}(rc{v})" for k, v in legs.items() if v not in (0, None)]
    if red:
        lines.append(f"- 腿级红: {', '.join(red)} —— 红态记录≠管线中止"
                     "(机器可读件 leg-status-*.json)")
    return lines


def report_month(today: date) -> str:
    """报告月 = 运行日的前一个月(#803 评审 P1-1)。月轮 timer 每月 1 日
    02:00–02:10 UTC 跑(ops/agent-v2/bench/evolution/
    ipradar-monthly-eval.timer OnCalendar=*-01 10:00),而健康轮 cron 按
    服务器本地时区 03/11/19 UTC 拍(deploy/ops-cron.md),新月 1 日该时刻
    尚零个轮目录(镜像实证:11/12 月首轮都是 1 日 -0300-health)→ 月键
    取运行当月恒「巡检件缺」,故取前一个月。纯函数,越月/越年边界由
    replace(day=1)-1 天天然兜住(1 月 31 日 → 12 月)。"""
    prev = today.replace(day=1) - timedelta(days=1)
    return prev.strftime("%Y-%m")


def load_anchor_conflict(ops_dir: Path, month: str) -> dict | None:
    """报告月冲突记账聚合(#803 评审 P1-2,原末轮快照改为全月聚合):
    遍历 <ops_dir>/rounds/<month>-*-health*/08-anchor-sweep.json(磁盘名
    = ops/pipeline-core/artifacts.mjs ARTIFACTS.ANCHOR_SWEEP 单一真源),
    收 conflict is True 的 (基轮, ip)。行数口径 = 去重地址数(设计稿
    2026-12-threat-intel-quality-next-stage-design.md:136 问 9 要的是
    「记账」:冲突是瞬态,镜像实证 2026-11 三地址见于 7/91 轮、全在月中、
    末轮一条没有——快照写法会把有过冲突的月报成 0)。轮数按去 -rN 尾的
    基轮去重(回放轮是原轮审计,ops/pipeline-core/pipeline/gates.mjs
    「replay --dry 复制原件工件」,宁少算,哲学 3)。可用件 = dict 且
    results 为 list 且至少一行带 conflict 字段;坏件 / 降级信封(巡检面
    降级时 ANCHOR_SWEEP 步 skipGate 落 {ok:false}, steps.mjs)/ 无字段
    旧件 → 该轮计「无读数」不挡整月好件(缺证据 ≠ 清白,哲学 2)。
    整月无可用件 → None(渲染面出「巡检件缺」哨兵)。conflict 字段语义
    = anchors.py anchor_sweep(#188):该锚任一分类组 verdict_conflict=True
    (同时被说坏和说干净)。"""
    rounds = Path(ops_dir) / "rounds"
    if not rounds.is_dir():
        return None
    usable: set[str] = set()      # 基轮(去 -rN 尾)有可用读数
    bad: set[str] = set()         # 基轮只有不可用件(坏 JSON/信封/无字段)
    conflict_rounds: set[str] = set()  # 基轮里有 conflict=True 的
    ips: set[str] = set()
    for p in sorted(rounds.glob(f"{month}-*-health*/08-anchor-sweep.json")):
        base = re.sub(r"-r\d+$", "", p.parent.name)
        conflicts: list[str] = []
        try:
            d = json.loads(p.read_text(encoding="utf-8"))
        except (json.JSONDecodeError, OSError, ValueError):
            d = None
        results = d.get("results") if isinstance(d, dict) else None
        if isinstance(results, list) and any(
                isinstance(r, dict) and "conflict" in r for r in results):
            usable.add(base)
            conflicts = [str(r.get("ip")) for r in results
                         if isinstance(r, dict) and r.get("conflict") is True]
            if conflicts:
                conflict_rounds.add(base)
                ips.update(conflicts)
        else:
            bad.add(base)
    bad -= usable  # 同基轮回放一好一坏: 好件作数, 不计「无读数」(宁少算)
    if not usable:
        return None
    return {"month": month, "rounds": len(usable),
            "rounds_no_data": len(bad),
            "conflict_rounds": len(conflict_rounds), "ips": sorted(ips)}


def render_anchor_conflict(res: dict | None, month: str) -> list[str]:
    """月报冲突地址行(#803,判定门旁只观测不持门; 评审 P1-2 改按报告
    月聚合记账,行数 = 去重地址数、附出现轮数)。行内显形月份与轮数
    (评审 P2-1,#350 同律: 月报不带月份标签,1 月 1 日出的报告写「本月」
    会被读成 1 月)。res None(整月无可用件)→ 「巡检件缺」哨兵;部分轮
    不可用(坏件/降级信封/无字段)→ 照报但写「M 轮无读数」——有轮没
    证据只写「0 例」是把缺证据当清白(哲学 2)。"""
    if not isinstance(res, dict):
        return [f"- 冲突地址(锚巡检件 {month} 月): 巡检件缺"]
    ips = res.get("ips") or []
    rounds = res.get("rounds", 0)
    no_data = res.get("rounds_no_data", 0)
    no_data_note = f";{no_data} 轮无读数" if no_data else ""
    if not ips:
        count = f"0 例(0/{rounds} 轮{no_data_note}"
    else:
        count = (f"{len(ips)} 例({'、'.join(str(ip) for ip in ips)};"
                 f"出现于 {res.get('conflict_rounds', 0)}/{rounds} 轮"
                 f"{no_data_note}")
    return [f"- 冲突地址(锚巡检件 {month} 月): {count};"
            "同时被说坏和说干净,#188 只观测不持门)"]


def load_same_start_audit(audit_dir: Path) -> dict | None:
    """月轮「同起点审计」腿工件 loader(#755):报告根 same-start-audit/ 下
    same-start-audit-*.json 取最新。三律 = _load_latest_json 单源(#353
    折并);无件 → None(首轮/腿未跑不虚构——渲染面出 N/A 哨兵)。"""
    return _load_latest_json(audit_dir, "same-start-audit-*.json")


def render_same_start_section(res: dict | None) -> list[str]:
    """月报「同起点审计」节渲染(#755,纯函数,run_readout 与工件消费方
    同一真源)。None / 缺件 → N/A 哨兵,缺读数不静默省略(#261/#350 同律)。
    同起点组是信息性盘点(#575 步 2):只测量不持门,只进月报不开票
    (#1333)。"""
    header = "## 同起点审计(#755,信息性盘点只测量不持门)"
    if res is None:
        return [header, "",
                "- 同起点审计 N/A(无 same-start-audit 工件;月轮 "
                "same-start-audit 腿未跑或未产出——附录不虚构)"]
    lines = [header, "",
            f"- 同起点审计:{res.get('same_start_groups_total', 0)} 对碰撞 / "
            f"跳过 {res.get('skipped', 0)} 源"
            f"(审 {res.get('audited', 0)} 源 / immune {res.get('immune', 0)} / "
            f"errored {res.get('errored', 0)};同起点组是常态 #575 步 2,"
            "是否处置人裁终局;只进月报,不开票(#1333))"]
    # 跳过源名单(修批评审必改12):名单此前只在工件 sources[] 与腿日志,
    # 月报读者看不出「跳过了哪些源」;≤10 个逐个点名,更多时指路工件
    # (名单过长把月报节撑爆,证据面在 sources[],不丢)。
    # #986 评审 P1-1:no_member(目录型源缺成员文件)也计入顶层 skipped,
    # 名单不同步会比计数少一行。
    skipped_names = [str(s.get("name", "?")) for s in res.get("sources", [])
                     if s.get("status") in ("no_raw", "oversize", "no_member")]
    if skipped_names:
        shown = ("、".join(skipped_names) if len(skipped_names) <= 10
                 else f"{len(skipped_names)} 源(名单见工件 sources[])")
        lines.append(f"- 跳过源名单: {shown}")
    # 陈旧工件可见性(#350 评审建议 3 同律):读者要能看见本节读
    # 的是哪个件;腿崩了上轮件仍在,红态外显靠腿级状态行/AGG_RC。
    lines.append(
        f"- 读数源 {Path(res.get('artifact', '')).name if res.get('artifact') else '本件'}")
    return lines


def load_face_compare(out_dir: Path, not_before: float | None = None,
                      exact_path: str | None = None) -> dict | None:
    """月报「采样面口径」节工件 loader(#1674 PR-C):eval_dir()/compare/
    face-compare/ 下 face-compare-*.json 取最新(月轮壳 FACE_COMPARE=1
    显式对照腿产出;文件名 = 月轮壳 ROUND_TS)。评审-1761 P1-1:不按
    mtime 盲取「最新一件」冒充当轮——not_before(月轮壳 START_S)过
    滤,旧轮件不进本轮;exact_path(IP_RADAR_FACE_COMPARE_FILE,旧面
    补跑 readout 腿壳显式传本轮件路径)优先,按路径精确取,取不到
    返 None(哨兵)不回退读旧件。无件 → None(缺省不触发 = 月轮 cron
    常态;渲染面出哨兵不虚构);JSON 坏 → 不炸读数腿(观测件,同
    keyed_bad 思路),回 unreadable 信封让渲染面点名件路径。"""
    if exact_path:
        p = Path(exact_path)
        if not p.is_file():
            return None
        latest = p
    else:
        root = Path(out_dir).parent / "compare" / "face-compare"
        latest = None
        if root.is_dir():
            for p in sorted(root.glob("face-compare-*.json")):
                if not_before is not None and p.stat().st_mtime < not_before:
                    continue  # 旧轮件不冒充当轮(评审-1761 P1-1)
                if latest is None or p.stat().st_mtime > latest.stat().st_mtime:
                    latest = p
        if latest is None:
            return None
    try:
        return json.loads(latest.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return {"schema": "unreadable", "artifact": str(latest)}


def render_face_note(compare_doc: dict | None) -> list[str]:
    """月报「采样面口径」节渲染(#1674 PR-C,纯函数,run_readout 与
    工件消费方同一真源)。写明三件事:本轮用的面、翻面当月长记忆列表
    一次性变化的口径与识别法、对照期结束判据(所有者 2026-12-21 裁
    design §6 问题 6「接受并在月报写明」)。对照件缺/读不出 → 哨兵,
    缺读数不静默省略(同 same_start 节同律)。"""
    from .corpus import parser_face_enabled
    # 面名随开关派生(评审-1761 P2-6:不钉「缺省仍未翻」这类时点陈述,
    # 缺省已随 #1674 翻到解析器面;显式关写法,值如实)
    face = ("解析器面(member_networks;#1674 起为缺省;回旧面设 IP_RADAR_EVAL_PARSER_FACE=0)"
            if parser_face_enabled()
            else "旧面(正则全文;IP_RADAR_EVAL_PARSER_FACE=0 显式关)")
    header = "## 采样面口径(#1674)"
    lines = [header, "",
             f"- 本轮采样面: {face}"]
    if compare_doc is None:
        lines.append("- 本轮无双面对照件(月轮壳 FACE_COMPARE=1 才产出;"
                     "eval_dir()/compare/<run_id>/face-compare/)——长记忆"
                     "跨月读数按当前单面口径解读")
        return lines
    if compare_doc.get("schema") == "unreadable":
        lines.append(f"- 双面对照件读不出来({compare_doc.get('artifact')};"
                     "不冒充读数,明细看该文件)")
        return lines
    lines.append(f"- 双面对照件: {compare_doc.get('n_sources', 0)} 源 / "
                 f"SKIP {compare_doc.get('n_skip', 0)}"
                 "(解析器面 vs 正则面;逐源 other 分布与键集计数及集合差"
                 "规模见工件,不逐键列名)")
    lines.append("- 长记忆一次性变化口径: 翻面当月,旧面独有键(踩空)按"
                 "「缺席即断」出局、解析器面新键进场,长记忆列表跨月可比性"
                 "在该月断一次;识别 = 对照件逐源 keyset_regex_only(退出)"
                 "/ keyset_parser_only(进场)计数")
    # 对照期结束判据(评审-1761 P1-3:要可触发的判据与阈值,不再写
    # 「连续一轮归零」这种永不可满足的时点句):非 SKIP 源两侧差键均 0
    # 即可比(阈值 = 差键 0);全部非 SKIP 源可比后本节可撤,撤否所有
    # 者裁。差键是两面读法的结构差,不必预期归零——判据给的是定义,
    # 不是归零预期。
    srcs = compare_doc.get("sources") or {}
    non_skip = [r for r in srcs.values() if isinstance(r, dict)
                and not r.get("status")]
    comparable = [r for r in non_skip
                  if r.get("keyset_parser_only", 0) == 0
                  and r.get("keyset_regex_only", 0) == 0]
    if non_skip and len(comparable) == len(non_skip):
        lines.append(f"- 对照期结束判据: 本件非 SKIP {len(non_skip)} 源两侧"
                     "差键均为 0(全部已可比)——按判据本节可撤,撤否由"
                     "所有者看过同月对照后裁")
    else:
        lines.append("- 对照期结束判据: 非 SKIP 源两侧差键(keyset_parser_only"
                     " / keyset_regex_only)均为 0 即可比(阈值 = 差键 0;本件 "
                     f"{len(comparable)}/{len(non_skip)} 源可比);全部可比后"
                     "本节可撤,撤否由所有者看过同月对照后裁。差键是两面"
                     "读法的结构差,不必预期归零")
    return lines


def northstar_record(readout: dict, anchor_hist: list[dict],
                     prev_ns: dict | None, *, run_id: str, eval_env: str,
                     today: date, proposed: list[str] | None = None,
                     landed=None, exclusivity: list[float] | None = None) -> dict:
    """北星纯计算(接线方传 readout + 工件读数, 本函数不碰文件)。

    ①锚集全绿率 = anchor_hist 最新一件(回归轨工件直读);
    ②谱系去重后 corroborated 精度: OK 层 k_all 直方图 k≥2 桶求和
    (层经交集审计互斥, 求和无回声双计 = F6 同款裁决)为 corroborated
    总数, 派生簇独证(readout["derived_only_corroboration"], 114DNS
    事故面 = 聚合器互证假印证)折减 → precision = (n − derived_only)/n;
    n=0 → None(零读数≠精度 0, 无话不虚构)。月环比 = 本轮 − 前轮
    (百分点), 任一侧值缺席(首轮件无/N/A)→ None。直方图键 int 强转
    (str 键 JSON 往返同容), 非数键跳过。
    ③发现轨两腿(#210 T4, ADR 0010): proposed/landed/exclusivity 三读数
    由接线方注入(queue.md PROPOSE 行 / 源注册表 / d3-measure 工件),
    本函数只做 discover_conversion / exclusivity_distribution 纯计算;
    读数缺席 → 各腿 None(无话不虚构), 不设阈值不产退出码。
    只观测不持门: 本函数及调用方均不设阈值、不产退出码。"""
    kcorr = 0
    for block in (readout.get("layers") or {}).values():
        if block.get("status") != "OK":
            continue  # NO-LAYER 层无读数(缺层≠0 层)
        for k, n in (block.get("k_all") or {}).items():
            try:
                if int(k) >= 2:
                    kcorr += n
            except (TypeError, ValueError):
                continue
    derived_only = readout.get("derived_only_corroboration") or 0
    precision = (kcorr - derived_only) / kcorr if kcorr else None
    cur = anchor_hist[-1] if anchor_hist else None
    prev = anchor_hist[-2] if len(anchor_hist) >= 2 else None
    prev_prec = ((prev_ns or {}).get("corroborated") or {}).get("precision")
    return {
        "kind": "northstar",
        "run_id": run_id,
        "eval_env": eval_env,
        "generated_at": today.isoformat(),
        "anchor_green": cur,
        "anchor_prev": prev,
        "anchor_green_mom_pp":
            (cur["rate"] - prev["rate"]) * 100
            if cur and prev and cur.get("rate") is not None
            and prev.get("rate") is not None else None,
        "corroborated": {"n": kcorr, "derived_only": derived_only,
                         "precision": precision},
        "corroborated_precision_mom_pp":
            (precision - prev_prec) * 100
            if precision is not None and prev_prec is not None else None,
        "prev_northstar_present": prev_ns is not None,
        # #210 T4 发现轨两腿(ADR 0010): 零持门同 E-5 —— 只进观测件,
        # 不设阈值/不进回归族/CI 零改; 读数缺席 = None(N/A 哨兵)。
        "discover": {
            "conversion": discover_conversion(proposed, landed),
            "exclusivity": exclusivity_distribution(exclusivity),
        },
    }


# 发现轨北星①(#210 T4, ADR 0010 决策⑤): 入队→落地转化率 =
# queue.md PROPOSE 提案(去重 action+source)vs 源接入落地(注册表源名)。
# 提案 slug 与注册表模块名同名(如 blocklist_de)即算落地 —— 逐字匹配,
# 名不同 = 漏匹配(宁少算); 无提案记录 → None(无话不虚构, ≠ 0%)。
def discover_conversion(proposed, landed) -> dict | None:
    distinct = list(dict.fromkeys(proposed or []))
    if not distinct:
        return None
    landed_set = set(landed or ())
    hits = sum(1 for s in distinct if s in landed_set)
    return {"proposed": len(distinct), "landed": hits,
            "rate": hits / len(distinct)}


# 发现轨北星②(#210 T4, ADR 0010 决策⑤): 独占率分布 = 发现轮
# d3-measure 工件 results[].exclusivity_estimate 聚合; 桶沿含 ENQUEUE
# 门槛 0.25(steps.mjs ENQUEUE_EXCLUSIVITY_GATE 同值, 跨语言双抄形状
# = QUEUE_HEADER 判例; 判据常量, 改动需 ADR 0010 同批)。零读数 → None。
def exclusivity_distribution(values) -> dict | None:
    xs = [float(v) for v in (values or []) if v is not None]
    if not xs:
        return None
    buckets = {"[0,0.25)": 0, "[0.25,0.5)": 0, "[0.5,0.75)": 0, "[0.75,1]": 0}
    for x in xs:
        if x < 0.25:
            buckets["[0,0.25)"] += 1
        elif x < 0.5:
            buckets["[0.25,0.5)"] += 1
        elif x < 0.75:
            buckets["[0.5,0.75)"] += 1
        else:
            buckets["[0.75,1]"] += 1
    return {"n": len(xs), "mean": sum(xs) / len(xs), "buckets": buckets,
            "ge_gate": buckets["[0.25,0.5)"] + buckets["[0.5,0.75)"]
            + buckets["[0.75,1]"]}


def render_northstar(ns: dict) -> list[str]:
    """北星行(恒一行;「只观测不持门」写进行文)。N/A 哨兵分立:
    锚读数缺席 / 零 corroborated 读数 / 首轮 / 前轮 N/A 各自显式措辞,
    读者可区分「没算」「没件」「前轮无值」。"""
    if ns.get("anchor_green") is None:
        anchor = "锚集全绿率 N/A(无 anchors 工件)"
    else:
        g = ns["anchor_green"]
        if ns.get("anchor_green_mom_pp") is not None:
            mom = f"环比 {ns['anchor_green_mom_pp']:+.1f}pp"
        elif ns.get("anchor_prev") is None:
            mom = "环比 首轮"
        else:
            mom = "环比 前轮 N/A"
        anchor = (f"锚集全绿率 {g['n_total'] - g['n_fail']}/{g['n_total']}"
                  f"({g['rate'] * 100:.1f}%, {mom}, "
                  f"读数源 {g['artifact']})")
    corr = ns.get("corroborated") or {}
    if corr.get("precision") is None:
        prec = "corroborated 精度 N/A(零 corroborated 读数)"
    else:
        if ns.get("corroborated_precision_mom_pp") is not None:
            pmom = f"环比 {ns['corroborated_precision_mom_pp']:+.1f}pp"
        elif ns.get("prev_northstar_present") is False:
            pmom = "环比 首轮"
        else:
            pmom = "环比 前轮 N/A"
        prec = (f"corroborated 精度 {corr['precision'] * 100:.1f}%"
                f"(corroborated {corr['n']} 读数, 派生独证 "
                f"{corr['derived_only']}, {pmom})")
    # 发现轨行(#210 T4, ADR 0010): 两腿各自 N/A 哨兵 —— 转化率无提案记录
    # ≠ 0%; 分布零读数 ≠ 全零桶(无话不虚构, 与能力轨同律)。
    disc = ns.get("discover") or {}
    conv = disc.get("conversion")
    if conv is None:
        conv_s = "入队→落地转化率 N/A(无 PROPOSE 提案记录)"
    else:
        conv_s = (f"入队→落地转化率 {conv['landed']}/{conv['proposed']}"
                  f"({conv['rate'] * 100:.1f}%)")
    ex = disc.get("exclusivity")
    if ex is None:
        ex_s = "独占率分布 N/A(零 d3-measure 独占率读数)"
    else:
        b = ex["buckets"]
        ex_s = (f"独占率分布 n={ex['n']} mean={ex['mean']:.2f} "
                f"(0–0.25:{b['[0,0.25)']} 0.25–0.5:{b['[0.25,0.5)']} "
                f"0.5–0.75:{b['[0.5,0.75)']} 0.75–1:{b['[0.75,1]']} "
                f"≥gate(0.25){ex['ge_gate']}/{ex['n']})")
    return [f"- 爬坡轨主指标(E-5, 只观测不持门): {anchor}|{prec}",
            f"- 发现轨主指标(ADR 0010, 只观测不持门): {conv_s}|{ex_s}"]


def _fmt(v) -> str:
    return "—" if v is None else f"{v:.4f}" if isinstance(v, float) else str(v)


def _fmt_hist(h) -> str:
    return "—" if not h else ", ".join(f"{k}:{v}" for k, v in h.items())


# 待退役清单冗余度达标线(design-admission.md 第二部分·切片 3:
# 「记分卡冗余度 ≥0.9 的源」收进清单;只读不改权重,#2150-b3)
RETIRE_OC_FLOOR = 0.9

# 依据列中文注(error_signature 原文可 grep 条目文件 = 证据;注只帮读,
# 主会话裁决 2026-12-29 第 2 条)。来源 = _ops_detectors.run_retire_line_detector
# 与 _admission_probe._open_redundancy_item 的产条口径。
_RETIRE_SIG_NOTES = {
    "content_90d": "内容哈希 90 天未变",
    "stale_90d": "数据超自身过期线 90 天",
    "exclusive_rate_low": "连续 3 次独占率低于 25%",
}


def render_retire_lines(items: list[dict], probe_state: dict,
                        *, oc_latest: dict[str, float] | None = None,
                        include_snoozed: bool = False) -> list[str]:
    """待退役清单节正文(#2185,#2150-b3;design-admission 切片 3,
    checkpoint R3=a;只读汇总,不开/关条目、不改权重)。

    表1 = 在飞条目:probe_class == "retire_line" 或 cause_group ==
    "redundancy"(retire_line 的 cause_group 是 staleness,不能按族过滤);
    缺省只列 active,snoozed 只进节末「另有 N 条已缓期」计数一行
    (主会话裁决 2026-12-29 第 3 条;include_snoozed=True 逐条展开)。
    表2 = 被探测过的源(probe state.json 每源 history 最近一条的独占率
    与探测日期,独占率升序,接近线下的排前面)+ 记分卡冗余度 ≥
    RETIRE_OC_FLOOR 且不在表2主体的补充行(独占率格「—」;同源两处
    命中只出一行,主会话裁决 2026-12-29 第 2 条回执)。终态条目(done /
    dismissed)的源不再值得看,读数不展示但保留一行、独占率格「—」,
    兜底句才不假称「尚无探测读数」(备料道要点 10,#2185)。全部空 →
    兜底一句,不留空节。纯函数,零写盘。"""
    flagged = [it for it in items
               if it.get("dedup_key", {}).get("probe_class") == "retire_line"
               or it.get("cause_group") == "redundancy"]
    active = [it for it in flagged if it.get("status") == "active"]
    napped = sum(1 for it in flagged if it.get("status") == "snoozed")
    if include_snoozed:
        active = [it for it in flagged if it.get("status") in
                  ("active", "snoozed")]
    flagged_srcs = {it.get("dedup_key", {}).get("source") for it in flagged}
    inflight_srcs = {it.get("dedup_key", {}).get("source") for it in flagged
                     if it.get("status") in ("active", "snoozed")}
    # 只收「全部条目都终态」的源;同源仍有在飞条目时表1 已出,不进表2
    # (OCR-2186-1 增量轮:dedup_key 是三元组,同一源可同时有 done 与 active 条目)
    terminal_srcs = ({it.get("dedup_key", {}).get("source") for it in flagged
                      if it.get("status") not in ("active", "snoozed")}
                     - inflight_srcs)
    out = ["## 待退役清单", "",
           "被标记条目的「依据」是条目文件里的 error_signature 原文"
           "(可 grep);中文注只帮读。表2 的独占率来自准入探针读数"
           "(state.json),冗余度来自月轮记分卡,两处口径独立。", ""]
    if active:
        out += ["### 被标记条目", "",
                "| 源 | 依据 | 条目号 |", "|---|---|---|"]
        for it in active:
            sig = it.get("dedup_key", {}).get("error_signature", "—")
            note = _RETIRE_SIG_NOTES.get(sig, "")
            out.append(f"| {it['dedup_key']['source']} | {sig}"
                       + (f"({note})" if note else "")
                       + f" | {it['id']} |")
    probed = []
    for name, ent in (probe_state or {}).items():
        # history 只认 list(评审 R4:非空 dict 时 hist[-1] 会 KeyError 拖垮月报)
        hist = ent.get("history") if isinstance(ent, dict) else None
        hist = hist if isinstance(hist, list) else []
        if not (hist and isinstance(hist[-1], dict)):
            continue
        if name in flagged_srcs:
            if name not in terminal_srcs:
                continue   # 表2 主体 = 其余源;表1 在飞的源不重复出(#2185 裁决 1)
            # 终态(done/dismissed)的源保留一行但读数不给(要点 10):
            # rate 给 None → 独占率格「—」、排序沉底
            probed.append((name, None, hist[-1].get("ts", "—")))
        else:
            probed.append((name, hist[-1].get("rate"),
                           hist[-1].get("ts", "—")))
    probed.sort(key=lambda t: (t[1] if isinstance(t[1], (int, float))
                               else float("inf"), t[0]))
    extra = sorted((name, v) for name, v in (oc_latest or {}).items()
                   if isinstance(v, (int, float)) and v >= RETIRE_OC_FLOOR
                   and name not in {n for n, *_ in probed}
                   and name not in flagged_srcs)
    if not (active or probed or extra):
        tail = (f"(本轮无 active 待退役条目、无可展示的探测读数、无冗余度达标源;"
                f"另有 {napped} 条已缓期)" if napped else
                "(本轮无 active 待退役条目、无可展示的探测读数、无冗余度达标源)")
        return out + [tail]
    if probed or extra:
        out += ["", "### 被探测过的源(独占率从低到高;接近线下的排前面)", "",
                "| 源 | 最近独占率 | 探测日期 | 备注 |", "|---|---|---|---|"]
        for name, rate, ts in probed:
            # 备注先比达标线再标(OCR-2186-1):_oc_latest 返回所有有指标
            # 文件的源,绝大多数低于线,不比就几乎每行都带假达标标注
            v = (oc_latest or {}).get(name)
            note = (f"冗余度≥{RETIRE_OC_FLOOR:.0%}({v * 100:.1f}%)"
                    if isinstance(v, (int, float)) and v >= RETIRE_OC_FLOOR
                    else "")
            cell = f"{rate:.1%}" if isinstance(rate, (int, float)) else "—"
            out.append(f"| {name} | {cell} | {ts} | {note} |")
        for name, v in extra:
            out.append(f"| {name} | — | — | "
                       f"冗余度≥{RETIRE_OC_FLOOR:.0%}({v * 100:.1f}%) |")
    if napped and not include_snoozed:
        # include_snoozed=True 已逐条展开,缓期句自相矛盾(OCR-2186-2)
        out += ["", f"另有 {napped} 条已缓期(snoozed),未逐条展开。"]
    return out


def compose_monthly_md(readout: dict, disclosures_lines: list[str],
                       action_items: list[ActionItem],
                       scorecard_rows: list[tuple],
                       consensus_diag_lines: list[str],
                       header_meta: dict,
                       steal_parking_lines: list[str] | None = None,
                       north_star_lines: list[str] | None = None,
                       leg_status_lines: list[str] | None = None,
                       truth_v2_lines: list[str] | None = None,
                       recall_lines: list[str] | None = None,
                       same_start_lines: list[str] | None = None,
                       conflict_lines: list[str] | None = None,
                       conflict_event_lines: list[str] | None = None,
                       eval_excluded_names: list[str] | None = None,
                       skip_private_names: list[str] | None = None,
                       keyed_lines: list[str] | None = None,
                       face_lines: list[str] | None = None,
                       retire_lines: list[str] | None = None) -> str:
    """组装月轮报告 v2 markdown。头块 = 环境指纹 + 语料版本/指纹逐层 +
    S12/S17 换版注记(仅稳定层指纹实变才出, F2 趋势纪律; 共识代理层=
    滚动语料豁免, 声明行交代)+ S6 年度递减计数 +
    S30 处置状态汇总 + F7 ε 三档行; 正文 = 分层读数表(T8)/行动区块
    (S30)/R10 混杂披露/记分卡(S28)/诊断层统计(Q22, S24 锚对 OC 行由
    接线方并入 consensus_diag_lines;S34 偷泊行经 steal_parking_lines
    并入同节 Q22 行之后, 缺省 None 不出, schema-stable)/能力轨北星行
    (#185 E-5, north_star_lines 缺省 None 不出, schema-stable; 只观测
    不持门 —— 无阈值无门语义, 行文自带声明)/腿级状态行(#193 C5,
    leg_status_lines 缺省 None 不出, schema-stable; 腿级红随工件可见,
    红态外显靠月轮壳结尾聚合退出码)/真值语料 v2 附录节(#261 T2,
    truth_v2_lines 缺省 None 不出 schema-stable; run_readout 恒传——
    缺件/哨兵态渲染 N/A 哨兵不静默省略)/召回(阳性锚)节(#350,
    recall_lines 缺省 None 不出 schema-stable; run_readout 恒传——
    只测量不持门, 缺件渲染 N/A 哨兵)/同起点审计节(#755,
    same_start_lines 同 recall_lines 缺省 None 不出 schema-stable;
    run_readout 恒传——信息性盘点只测量不持门, 缺件渲染 N/A 哨兵)/冲突
    地址行(#803, conflict_lines 缺省 None 不出 schema-stable; 判定门旁
    只观测不持门, 缺件渲染「巡检件缺」哨兵)/域名 / 网址 / 文件哈希的证据节(#1416 E3,
    keyed_lines 缺省 None 不出 schema-stable; 标题在本组合器出,正文行
    由 render_keyed_evidence / render_keyed_r_compare / 脚注或哨兵句
    出,缺件不冒充读数)/采样面口径节(#1674 PR-C,face_lines 缺省
    None 不出 schema-stable;run_readout 恒传——本轮面、长记忆一次性
    变化口径与对照期结束判据,缺对照件渲染哨兵)/待退役清单节(#2185
    #2150-b3,retire_lines 缺省 None 不出 schema-stable;run_readout
    恒传——只读汇总在飞 retire_line/redundancy 条目与探针/记分卡冗余
    读数,不开/关条目不改权重)。F1: 无任何总分列。"""
    lines: list[str] = ["# 月轮读数报告 v2", ""]
    lines.append(f"- 环境指纹(eval_env): {header_meta.get('eval_env', '—')}")
    corpus = header_meta.get("corpus") or {}
    if corpus:
        cells = ", ".join(
            f"{k}={v['version']}/{v['fingerprint']}"
            if isinstance(v, dict) else f"{k}={v}"
            for k, v in corpus.items())
        lines.append(f"- 语料指纹: {cells}")
    prev = header_meta.get("prev_fingerprints") or {}
    changed = [k for k, v in prev.items()
               if k in RESET_NOTE_KINDS
               and isinstance(corpus.get(k), dict)
               and corpus[k].get("fingerprint") not in (None, v)]
    if changed:
        detail = ", ".join(f"{k}: {prev[k]} → {corpus[k]['fingerprint']}"
                           for k in changed)
        lines.append(f"- ⚠ 换版=趋势重置(S12/S17): {detail}"
                     "(趋势断言仅限指纹未变窗口)")
    # 共识滚动豁免声明行(替代静默省略): 读者须能区分「豁免」与「没变」
    lines.append("- 共识代理层=滚动语料(Q22), 豁免换版注记, 不做趋势断言")
    annual = header_meta.get("annual")
    if annual:
        y, m = (int(x) for x in annual.split("-")[:2])
        t = header_meta.get("today") or date.today()
        months = (t.year - y) * 12 + (t.month - m)
        lines.append(f"- 年度总检(S6): 距上次 {annual} 已 {months} 个月")
    else:
        lines.append("- 年度总检(S6): 未设")
    counts = {s: sum(1 for i in action_items if i.status == s)
              for s in (OPEN, CARRIED, DONE)}
    lines.append(f"- 处置状态(S30): OPEN {counts[OPEN]}"
                 f" / CARRIED {counts[CARRIED]} / DONE {counts[DONE]}")
    eps = header_meta.get("epsilon")
    if eps:
        cells = " / ".join(f"ε={e:.2f} → {v:.4f}"
                           for e, v in sorted(eps.items()))
        lines.append(f"- F7 ε 敏感性(真值层命中率三档): {cells}")
    elif "epsilon" in header_meta:
        # 真值层 NO-LAYER → ε 三档不算(缺层≠0 层, §2.3): 显式哨兵行,
        # 不静默省略 —— 读者须能区分「没算」与「没层」。
        lines.append("- F7 ε 敏感性(真值层命中率三档): 真值层缺(N/A)")

    if north_star_lines:  # 能力轨北星行(#185): 头块尾, 只观测不持门
        lines += north_star_lines
    if leg_status_lines:  # 腿级状态行(#193 C5): 北星行后, 同律只观测
        lines += leg_status_lines
    if conflict_lines:  # 冲突地址行(#803): 判定门(锚集全绿率)旁, 只观测
        lines += conflict_lines
    # 锚读数族可操纵面常驻注记(#233 交付块4 / ADR 0013 / HADES
    # NDSS'25): 锚/探针成员资格是公开知识, 读数可被针对性投毒操纵 →
    # 只测量不持门、eval 不回流权重(声明 r 人审)。静态披露行, 不随
    # 数据变、无专门可选参数(共识滚动豁免声明行同律), 落点=腿级行
    # 之后(头块尾);工件面同口径注记在 anchor_readouts.py
    # _HADES_NOTE / sinkhole_probe.py note。
    lines.append("- 锚读数族(锚误报/扫描召回/sinkhole 探针)可操纵面注记"
                 "(HADES NDSS'25 式投毒): 锚/探针成员资格是公开知识, "
                 "读数仅 advisory、人裁终局; 只测量不持门, eval 不回流权重"
                 "(声明 r; ADR 0013)")
    # 采样面换挡说明(#1674 T6 收尾, rulings-20261225 Q9; #2017): 缺省采样面翻到
    # 解析器面之后, 本轮读数的量级跨过一个口径台阶 —— 头块静态披露行(同上一条
    # HADES 注记: 不随数据变), 只在文末「采样面口径」节出现时出(调用方传了
    # face_lines), 那一节撤时一并撤。本轮实际用哪个面由那一节首行如实写
    # (render_face_note), 这里不重复 —— 回旧面的轮次读那一行; 这里只交代
    # 台阶与读法。数字出处与翻面提交不随月变, 所以写死并注明出处; 只写不变
    # 的历史事实, 不写「哪个月起用」这类会过期的时点陈述(评审-1761 P2-6 同律)
    # —— 哪个月真的用了哪个面, 看那一节首行。
    if face_lines:
        lines.append("- 采样面换挡(#1674 T6): 缺省采样面 2026-12-23 翻到解析器面"
                     "(master b23dbdd6), 此前各轮缺省旧面; 键集样本量级 1362 万 → "
                     "2071 万(+52%, 几乎全是 geo 类源, 旧面没采到; 读自 2026-12-24 "
                     "双面对照件, 出处 "
                     "docs/reports/2026-12-20-batch-1200/facts-1674-face-diff.md)")
        lines.append("  跨换挡点比键集规模这类由采样面派生的读数, 差的是采样口径、"
                     "不是回归; 本轮用的面与逐源对照件见文末「采样面口径」节")
    # 评估禁用源导语注脚(spec 2026-11-02 §3,honyport #272): 评估融合读数
    # 少一源 → 系统性低于线上, 口径差一次说明不做双列对照(grill 裁决);
    # 缺省 None/空 → 不出行(schema-stable, 既有调用零变化)。
    if eval_excluded_names:
        lines.append(f"- 注脚: 评估融合读数不含评估禁用源"
                     f"({', '.join(eval_excluded_names)}), 系统性低于线上;")
        lines.append(f"  逐源行见记分卡「评估禁用源」(查询面正常出证, "
                     "评估面恒禁用)")
    # 私源跳过导语注脚(#1835, rulings Q27): 数据目录源与私源不进评估
    # 基准;缺省 None/空 → 不出行(schema-stable)。
    if skip_private_names:
        lines.append(f"- 注脚: 评估基准不含私源/数据目录源"
                     f"({', '.join(skip_private_names)}), "
                     "查询面凭 admin key 点名集合访问;")
        lines.append("  逐源行见记分卡「私源跳过」")

    layers = readout.get("layers", {})
    lines += ["", "## 分层读数(T8)", "",
              "| 层 | 状态 | hits | rate | k_all | k_nonhoneypot |",
              "|---|---|---|---|---|---|"]
    for kind in PRIORITY:
        b = layers.get(kind) or {}
        lines.append(f"| {kind} | {b.get('status', '—')} "
                     f"| {_fmt(b.get('hits'))} | {_fmt(b.get('rate'))} "
                     f"| {_fmt_hist(b.get('k_all'))} "
                     f"| {_fmt_hist(b.get('k_nonhoneypot'))} |")
    lines.append(f"- 仅双派生佐证(F6): "
                 f"{readout.get('derived_only_corroboration', '—')} IP")
    audit = readout.get("intersection_audit") or {}
    if audit:
        cells = ", ".join(f"{k} 剔 {v.get('removed_overlap', 0)}"
                          for k, v in audit.items())
        lines.append(f"- 交集审计: {cells}")
    for kind in PRIORITY:
        b = layers.get(kind) or {}
        if b.get("status") == "OK" and b.get("ctype_mix"):
            lines.append(f"- {kind} ctype_mix: "
                         f"{_fmt_hist(b.get('ctype_mix'))}")
    # #543 票 B 月轮两列(#543 §3.3): 逐类型衰减因子 + 单源地址分数段转移。
    # 只测量不持门(锚读数族同律); 键缺席 = 旧工件, schema-stable 不出行;
    # 空块(无带时间证据/单源地址)也不行 —— 缺证据 ≠ 0 读数, 不冒充。
    for kind in PRIORITY:
        b = layers.get(kind) or {}
        dfb = b.get("decay_factor_by_ctype")
        if b.get("status") == "OK" and dfb:
            cells = ", ".join(
                f"{t}: mean {v['mean']:.3f} / median {v['median']:.3f} "
                f"(n={v['n']}条证据)" for t, v in dfb.items())
            if cells:
                lines.append(f"- {kind} 每类型平均衰减因子(#543, 2^(−age/h), "
                             f"只测量不持门; n=证据条数非地址数): {cells}")
        dsb = b.get("decay_shift_by_ctype")
        if b.get("status") == "OK" and dsb:
            cells = ", ".join(f"{t}: {_fmt_hist(v)}" for t, v in dsb.items())
            if cells:
                lines.append(f"- {kind} 单源地址分数段转移(不衰减→衰减后, "
                             f"10 分一档, 段=分数//10, 7->6 即跌破 70 线; "
                             f"#543, 只测量不持门): {cells}")
    # #804 半衰期表复评行(ADR 0023 决策 5:每 3 轮月轮看一次上面两列,
    # 载体 = 月轮两列本身,本行不另做机制,只把「表里有谁、本轮 consensus
    # 读数多少」摆上月报)。表空(方案甲现状,#804)不出行(schema-stable);
    # 表键在本轮 consensus 无读数时不编数,显式哨兵(缺证据 ≠ 0,同两列
    # 纪律)。注:第一列用当前表,填表前后两个月的均值不可直接比(填表
    # 与数据变旧混在一起);复评看回放门 C5 的「同一份语料、空表 vs
    # 当前表」位移。
    if _logodds.DECAY_OVERRIDES:
        cdf = (layers.get("consensus") or {}).get("decay_factor_by_ctype") or {}
        cells = []
        for t, days in sorted(_logodds.DECAY_OVERRIDES.items()):
            rd = cdf.get(t)
            cells.append(
                f"{t}={days:g} 天,本轮平均衰减因子 {rd['mean']:.3f}(n={rd['n']})"
                if rd else f"{t}={days:g} 天(本轮 consensus 无该类型读数)")
        # 指针按实况写(#896 评审 S7):consensus 层整层无读数(NO-LAYER
        # 或两列空)时不写「看上面两列」指向空处,改写「上方无共识读数」
        pointer = ("每 3 轮月轮看一次上面两列" if cdf else "上方无共识读数")
        lines.append(f"- 半衰期表复评(ADR 0023 决策 5,{pointer}): " + ";".join(cells))

    lines += ["", "## 行动区块(S30)", ""]
    if action_items:
        lines += ["| id | title | source | deadline | status |",
                  "|---|---|---|---|---|"]
        lines += [f"| {i.id} | {i.title} | {i.source} "
                  f"| {i.deadline} | {i.status} |" for i in action_items]
    else:
        lines.append("(无待办项)")

    lines += ["", "## R10 混杂披露(T9)", "", *disclosures_lines]

    # 记分卡六列(#1416 E3): IP 占比列在 90d 均分与 provenance 之间;
    # 任一格有数才出脚注(全「—」= 没有域名 / 网址 / 文件哈希的证据可讲, 不出一行空话)
    lines += ["", "## 记分卡(S28)", "",
              "| source | θ 档 | 冗余度% | 90d 均分 | IP 占比 | provenance |",
              "|---|---|---|---|---|---|"]
    lines += [f"| {r[0]} | {r[1]} | {r[2]} | {r[3]} | {r[4]} | {r[5]} |"
              for r in scorecard_rows] or ["| — | — | — | — | — | — |"]
    if any(r[4] != "—" for r in scorecard_rows):
        lines += ["",
                  "IP 占比 = 这个源的 IP 库条目数 ÷(IP 库条目数 + 证据索引行数),"
                  "只有 IP 那一侧去重;同一 IP 的多行只算一条,所以比按"
                  "原始文件行数算要低。它说明上面这张 IP 记分卡只看到这个"
                  "源的一部分,域名、网址、文件哈希在下面的『域名 / 网址 / 文件哈希的证据』一节。"]
    if keyed_lines:
        # 域名 / 网址 / 文件哈希的证据节(#1416 E3): 记分卡之后、诊断层统计之前;标题在本组合
        # 器出,正文行由 render_keyed_evidence / render_keyed_r_compare /
        # render_keyed_footnotes(或哨兵句)出,不冒充读数
        lines += ["", "## 域名 / 网址 / 文件哈希的证据", "", *keyed_lines]
    if retire_lines:
        # 待退役清单节(#2185,#2150-b3): 记分卡之后、诊断层统计之前;
        # 只读汇总(设计切片 3 / checkpoint R3=a,测量建言人裁终局);
        # 标题「## 待退役清单」由 render_retire_lines 自己出的第一行带出
        # (与 keyed 节不同,那节才是本组合器出标题)
        lines += ["", *retire_lines]

    lines += ["", "## 诊断层统计(Q22)+ 锚对 OC(S24)", "",
              *consensus_diag_lines]
    if steal_parking_lines:  # S34 偷泊列: Q22 行之后, 只报人裁
        lines += steal_parking_lines
    if truth_v2_lines:
        # 真值语料 v2 附录节(#261 T2, ADR 0017 §4): 只观测不持门,
        # 主判定权仍归 Hornet;run_readout 恒传(缺件/哨兵态渲染 N/A
        # 哨兵不静默省略), 直接调用方缺省 None 不出(schema-stable)
        lines += ["", *truth_v2_lines]
    if recall_lines:
        # 召回(阳性锚)节(#350, ADR 0013 v0 纪律 + ADR 0021 决策 4):
        # 只测量不持门——月轮 rc 不受它影响(verdict=score 腿), 行文
        # 自带声明;run_readout 恒传(缺件渲染 N/A 哨兵), 直接调用方
        # 缺省 None 不出(schema-stable)
        lines += ["", *recall_lines]
    if same_start_lines:
        # 同起点审计节(#755): 只测量不持门(同起点组是信息性盘点
        # #575 步 2);run_readout 恒传(缺件渲染 N/A 哨兵), 直接调用
        # 方缺省 None 不出(schema-stable)
        lines += ["", *same_start_lines]
    if conflict_event_lines:
        # 冲突事件节(#1593): verdict_conflict 读数件 NDJSON 的渲染面,
        # 数据只来自读数件(无件 → 「本轮无读数件」哨兵,不把缺证据
        # 写成 0,哲学②);只测量不持门,#803 冲突地址行同律。缺省
        # None 不出(schema-stable);run_readout 恒传
        lines += ["", *conflict_event_lines]
    if face_lines:
        # 采样面口径节(#1674 PR-C): 只观测不持门;run_readout 恒传
        # (缺对照件渲染哨兵), 直接调用方缺省 None 不出(schema-stable)
        lines += ["", *face_lines]

    # 声明 r(report.py 脚注纪律同款斜体行): 测量建言, 人裁终局
    lines += ["", "_声明 r: 本报告为测量建言,人裁终局;读数不自动触发任何"
              "接入/剔除/调权动作。_",
              "_F1: 读数为表+行向量,无综合总分;趋势仅在语料指纹未变窗口"
              "内解读(F2/S12/S17)。_", ""]
    return "\n".join(lines)


# ── 域名 / 网址 / 文件哈希的证据节(#1416 E3)────────────────────────────────────────
# 记分卡(带条目数)/ 去源对比(--keyed-ablation)/ 人工核对读数
# (--keyed-verdict-readout)三件工件嵌进月报;E5 声明 r 对照表只报数,
# 门槛全到才出「建议重看声明 r」,重看动作永远由人做(声明 r 人裁终局)。

_RECONCILE_WORDS = {
    "complete": "完整",
    "incomplete": "不完整",
    "raw_missing": "原始文件缺",
    "no_index": "没有证据索引",
    "unreadable": "读不了",
}
_KEYED_FOOTNOTE_4 = (
    "脚注④:对账不完整 = 原始文件按取键函数重算的行数和证据索引对不上;"
    "这一家的条目数、独占率、重合都偏低,读的时候记住这一点。")
_KEYED_FOOTNOTE_5 = (
    "脚注⑤:人工核对每月一格、每格 30 条(不够 30 的格全取),"
    "样本由所有者或授权代理判定;判恶意比例 = 判恶意数 ÷ 抽样数。")
# 哨兵四触发(评审 D P1-3: 红态长在读数里, 不静默省略不冒充 0):
# ① 腿 rc 非 0(接线方查腿级状态件拼,本模块只管②③④)
_KEYED_STALE = "没有本轮新写的成套产物"     # ② 产物缺件 / run_id 不齐
_KEYED_BAD = "产物读不出来"                 # ③ JSON 坏 / 顶层不是对象
_KEYED_INCOMPLETE = "产物不成套"            # ④ 记分卡+对比件没凑齐同 run_id
_KEYED_ARTIFACT_RE = re.compile(
    r"^keyed-(scorecard|ablation|verdict)-(\d{8}T\d{6}Z)\.json$")


def _ip_share_cell(counts):
    """IP 占比一格(#1416 E3): ip_keys ÷ (ip_keys + key_index_rows),
    按条目数(#1419 ip_rows 语义); counts 为 None(源不在域名 / 网址 / 文件哈希的证据里)、
    两侧任一 None、分母 0 → 「—」,真 0 印 0.0%。"""
    if counts is None:
        return "—"
    ip_keys, key_rows = counts
    if ip_keys is None or key_rows is None:
        return "—"
    denom = ip_keys + key_rows
    if denom == 0:
        return "—"
    return f"{ip_keys / denom * 100:.1f}%"


def load_keyed_evidence(model_dir, *, not_before=None):
    """域名 / 网址 / 文件哈希的证据三件工件 loader(#1416 E3)。返回 (成组件, 哨兵原因):
    成功 = ({"scorecard","ablation","verdict","run_id"}, None);
    失败 = (None, 原因),原因三句(_KEYED_STALE/_KEYED_BAD/
    _KEYED_INCOMPLETE;腿 rc 非 0 的第四触发由接线方查腿级状态件拼)。

    取法先例 _load_latest_json 三律(坏件跳过/无件回 None/文件名升序取
    末次)之上加两道:
    ① mtime 晚于 not_before(not_before=None 不设这道门——手工跑取
       最新一组,月轮传本轮起点只认本轮新件);
    ② 同一个 run_id 成套:记分卡件 + 去源对比件都在,verdict 件有就
       带上、没有就是 None(可选件坏 = 不带,不挡整组)。
    只考虑 run_id 最新的一组;那一组缺件、有坏件(JSON 解析失败或顶层
    不是对象)、或两件 run_id 对不上,都回「没出件」。"""
    model_dir = Path(model_dir)

    def _scan(kind) -> list[tuple[str, Path]]:
        out = []
        for p in sorted(model_dir.glob(f"keyed-{kind}-*.json")):
            m = _KEYED_ARTIFACT_RE.match(p.name)
            if not m:
                continue
            try:
                if not_before is not None:
                    if p.stat().st_mtime <= not_before:
                        continue
            except OSError:
                continue
            out.append((m.group(2), p))
        return out

    def _read(p) -> dict | None:
        try:
            d = json.loads(p.read_text(encoding="utf-8"))
        except (json.JSONDecodeError, OSError, ValueError):
            return None
        return d if isinstance(d, dict) else None

    cards = _scan("scorecard")
    if not cards:
        return None, _KEYED_STALE
    rid, card_path = cards[-1]
    card = _read(card_path)
    if card is None:
        return None, _KEYED_BAD
    abl = [p for r, p in _scan("ablation") if r == rid]
    if not abl:
        return None, _KEYED_INCOMPLETE
    ablation = _read(abl[0])
    if ablation is None:
        return None, _KEYED_BAD
    verdict = None
    vd = [p for r, p in _scan("verdict") if r == rid]
    if vd:
        verdict = _read(vd[0])
        if verdict is None:
            # 成套里任一件解析失败 = 没出件(任务书 §D / §4.4 触发③),
            # 不许坏件静默降级成「等人工核对」冒充合法没样本态
            return None, _KEYED_BAD
    return {"scorecard": card, "ablation": ablation,
            "verdict": verdict, "run_id": rid}, None


def _keyed_benign_cell(row):
    """良性清单命中一格:与 keyed_evidence.scorecard_text 同一拼法
    (any/checked (百分比; 仅经父级 N)),域名的「没量(可比 0)」
    同款;没量写「没量」。"""
    ben = row.get("benign")
    if ben is None:
        return "没量"
    if not ben.get("checked"):
        return "没量(可比 0)"
    pct = ben["any"] / ben["checked"]
    via = (f"; 仅经父级 {ben['any_via_parent']}"
           if row.get("kind") in ("domain", "url") else "")
    return (f"{ben['any']}/{ben['checked']} ({pct:.1%}{via})")


def _pct_cell(v):
    """一位小数百分数格;None = 没量,写「没量」不写 0%。"""
    if v is None:
        return "没量"
    return f"{v:.1%}"


def _num1_cell(v):
    """一位小数数字格(首见中位天数这类非百分数读数);None 写「没量」。"""
    if v is None:
        return "没量"
    return f"{v:.1f}"


def render_keyed_evidence(scorecard, ablation, verdict=None, *,
                          run_id=None):
    """月报「域名 / 网址 / 文件哈希的证据」节正文(#1416 E3 §4.3;纯函数,不查库不联网不写
    文件)。输入 = load_keyed_evidence 成组的三件工件(dict);输出 =
    节标题以下、脚注④⑤以前的行列表(对账句、三张表、caveats 两条
    原文;声明 r 对照与节末脚注由接线方续接)。任一格没量写「没量/
    —」,不写 0% 不冒充读数;试运行批(pilot)有行而主格零样本的格
    (threatfox×domain 现状,#1425 伴随事实)照写「等人工核对」。"""
    lines = []
    asof = scorecard.get("asof")
    moment = (datetime.fromtimestamp(asof, tz=timezone.utc)
              .strftime("%Y-%m-%dT%H:%M:%SZ") if asof is not None else "—")
    src_name = (f"keyed-scorecard-{run_id}.json" if run_id
                else "keyed-scorecard-<run_id>.json")
    lines.append(f"本轮读数来自 {src_name}(时刻 {moment})。")
    parts = []
    for s in scorecard.get("sources") or []:
        word = _RECONCILE_WORDS.get(
            s.get("reconcile"), str(s.get("reconcile")))
        if s.get("reconcile") != "complete" and s.get("reconcile_note"):
            parts.append(f"{s['source']} {word}({s['reconcile_note']})")
        else:
            parts.append(f"{s['source']} {word}")
    lines.append(f"对账:{'、'.join(parts)}。")

    cells = (verdict or {}).get("cells") or {}
    # 对账不完整批样本与 cells 并列(#1442 回修 P1-1):只剩不完整批
    # 样本的格不算「等人工核对」——样本在,只是不进对照表,月报这一面
    # 要和读数件、CHANGELOG 说法一致。
    inc_cells = (verdict or {}).get("incomplete_cells") or {}
    # 表 1: 域名 / 网址 / 文件哈希的证据读数(10 列 = scorecard_text 的 9 列 + 人工核对列;
    # 脚注落点 ① 总则 / ③ 同运营方常在,② 良性有数才标,⑤ 主格有
    # 人工核对的样本才标;#1425 伴随事实:试运行批有行而主格零样本 → 等人工核对)
    lines += ["", "| 源 | 条目类型 | 不同条目数 | 独占率 | 独占率(同运营方算一家) "
              "| 良性清单命中 | 首见中位天数 | 对账 | 人工核对 | 脚注 |",
              "|---|---|---|---|---|---|---|---|---|---|"]
    for r in scorecard.get("rows") or []:
        name = f"{r['source']}×{r['kind']}"
        if name in cells:
            human = (f"{cells[name]['n']} 抽,"
                     f"{cells[name]['malicious']} 判恶意")
        elif name in inc_cells:
            human = (f"对账不完整批 {inc_cells[name]['n']} 抽"
                     "(不进对照表)")
        else:
            human = "等人工核对"  # 主格零样本:人工核对的样本未到,不冒充读数
        marks = "①③"
        ben = r.get("benign")
        if ben is not None and ben.get("checked"):
            marks += "②"
        if name in cells:
            marks += "⑤"
        lines.append(
            f"| {r['source']} | {r['kind']} | {r['keys']} | "
            f"{_pct_cell(r.get('exclusive_rate'))} | "
            f"{_pct_cell(r.get('exclusive_rate_merged'))} | "
            f"{_keyed_benign_cell(r)} | "
            f"{_num1_cell((r.get('first_seen_days') or {}).get('median'))} | "
            f"{_RECONCILE_WORDS.get(_src_reconcile(scorecard, r['source']), '—')} | "
            f"{human} | {marks} |")

    # 表 2: 人工核对逐格(pilot=true 的试运行批单列一行,不进主读数)
    pilot_cells = (verdict or {}).get("pilot_cells") or {}
    lines += ["", "人工核对(每月一格、每格 30 条):", "",
              "| 格 | 抽样 | 判恶意 | 判良性 | 存疑(其中无出处) "
              "| 判恶意比例 | 95% 区间 | 判良性比例 | 可核率 | 分类对 |",
              "|---|---|---|---|---|---|---|---|---|---|"]
    if not cells and not inc_cells:
        lines.append("| 等人工核对 | — | — | — | — | — | — | — | — | — |")
    else:
        for name, c in cells.items():
            ben = c.get("benign_rate") or {}
            if ben.get("zero_event_upper_95") is not None:
                # benign=0 只印零事件双侧上界(E4a 同款),不印 0% 冒充
                ben_s = (f"0 判良性;双侧 95% 上界 "
                         f"{ben['zero_event_upper_95']:.1%}")
            else:
                lo = (ben.get("cp95") or {}).get("lo")
                hi = (ben.get("cp95") or {}).get("hi")
                if ben.get("value") is None:
                    ben_s = "没量"
                elif lo is not None and hi is not None:
                    ben_s = (f"{ben['value']:.1%}"
                             f"({lo:.1%}–{hi:.1%})")
                else:
                    ben_s = f"{ben['value']:.1%}"
            mr = c.get("malicious_rate_sampled") or {}
            lo = (mr.get("cp95") or {}).get("lo")
            hi = (mr.get("cp95") or {}).get("hi")
            ci = "—" if lo is None or hi is None else (
                f"{lo:.1%}–{hi:.1%}")
            judged = (c.get("ctype") or {}).get("judged")
            ctype_s = ("—" if judged is None else
                       f"{c['ctype'].get('ok', '—')} 对 / {judged}")
            lines.append(
                f"| {name} | {c['n']} | {c['malicious']} | "
                f"{c['benign']} | "
                f"{c['undetermined']}"
                f"({c.get('undetermined_no_reference', '—')}) | "
                f"{_pct_cell(mr.get('value'))} | {ci} | {ben_s} | "
                f"{_pct_cell(c.get('verifiable_rate'))} | {ctype_s} |")
    for name, c in pilot_cells.items():
        lines.append(f"| 试运行批(不入主读数):{name} | {c['n']} "
                     "| — | — | — | — | — | — | — | — |")
    # 对账不完整批样本单列留档(#1440):不进主格、不进对照表,但
    # 月报要看得见,不静默丢证据(设计稿 §3.1「照常出数但不进对照表」)
    for name, c in ((verdict or {}).get("incomplete_cells") or {}).items():
        lines.append(f"| 对账不完整批(不进对照表):{name} | {c['n']} "
                     "| — | — | — | — | — | — | — | — |")
    # index_reconcile 为 None 的非试核行按完整计(#1442 回修 P2-3),
    # 但要在月报面给计数,不许无声混进主格(无证据即无话)。
    if (verdict or {}).get("default_complete_rows"):
        lines.append(
            f"其中 {verdict['default_complete_rows']} 行无对账状态,"
            "按完整计。")
    lines.append(
        "可核率 = 抽样里不是「核不了(无出处)」的占比,按上界读"
        "——有出处不等于核得上(E0 的 10 条带链接样本只核上 4 条)。")

    # 表 3: 去源对比(--keyed-ablation);▲ = tweetfeed 脚注行,
    # 只挂 domain/url(哈希走 _hash_conclusion.conclude 不看声明 r)
    lines += ["", "去源对比(把一个源关掉再查一遍,看池子少了什么):", "",
              "| 关掉的源 | 条目类型 | 语料条目数 | 去源后少的对子(全部分类对) "
              "| 只有它点名的条目 "
              "| 印证增益 | 印证为真的比例(全开 / 关掉) | 对账 | 脚注 |",
              "|---|---|---|---|---|---|---|---|---|"]
    for cand in ablation.get("candidates") or []:
        src = cand["source"]
        for kind, rd in sorted((cand.get("kinds") or {}).items()):
            lo = rd.get("own_pairs_corroborated_open")
            off = rd.get("own_pairs_corroborated_off")
            # 比例 null 写「—」(任务书 §4.3 表 3;与百分数格的「没量」分立)
            ratio = ("— / —" if lo is None or off is None
                     else f"{lo:.1%} / {off:.1%}")
            # 对账列与表 1 同源:查同轮记分卡 sources 段(#1440,终审
            # §2.3 第 2 条;去源对比产物只做两方对账
            # collect_pool(recount_raw=False),原始文件比索引多的不完整
            # 它看不出来——设计稿 §1.3 规矩 3 以同轮记分卡为准,同一份
            # 月报表 1 与表 3 不许说法相反)。
            word = _RECONCILE_WORDS.get(
                _src_reconcile(scorecard, src), "—")
            marks = "①③"
            if src == "tweetfeed" and kind in ("domain", "url"):
                marks += "▲"
            lines.append(
                f"| {src} | {kind} | "
                f"{rd.get('n_keys', '—')} | "
                f"{rd.get('accusation_lost', '—')} | "
                f"{rd.get('only_key_named', '—')} | "
                f"{rd.get('corroboration_gain', '—')} | {ratio} | "
                f"{word} | {marks} |")
    caveats = ablation.get("caveats") or {}
    if caveats.get("uncalibrated"):
        lines.append(f"未校准:{caveats['uncalibrated']}")
    if caveats.get("tweetfeed_zero_weight"):
        lines.append(f"tweetfeed 脚注(▲ 行指此):"
                     f"{caveats['tweetfeed_zero_weight']}")
    return lines


def _src_reconcile(scorecard, source):
    """源名 → 对账状态(记分卡 sources 段查表;缺席回空串渲染「—」)。"""
    for s in scorecard.get("sources") or []:
        if s.get("source") == source:
            return s.get("reconcile")
    return ""


def render_keyed_footnotes(scorecard):
    """「域名 / 网址 / 文件哈希的证据」节末脚注(#1416 E3):①②③ 调 keyed_evidence
    ._footnote_lines(与 --keyed-scorecard 人读输出同一函数出,逐字
    相同);④⑤ = 月报本节常量(_KEYED_FOOTNOTE_4/5)。"""
    from .keyed_evidence import _footnote_lines
    return [*_footnote_lines(scorecard.get("caveats") or {}),
            _KEYED_FOOTNOTE_4,
            _KEYED_FOOTNOTE_5]


def render_keyed_r_compare(verdict, declared_r, n_monthly_rounds):
    """声明 r 对照表(E5 读取器,#1416 E3;纯函数,除返回文字外什么
    都不做——不写文件、不改源类、不降权任何源,声明 r 人裁终局)。

    verdict = E4a 读数件(keyed-verdict/1);declared_r = 各带域名 / 网址 / 哈希的源的
    声明 r(源名 → float|None,接线方从注册表取);n_monthly_rounds =
    model/ 里 keyed-verdict-*.json 的份数(本轮算一份,K2 分母)。

    读数件在等人工核对(缺件/空)→ 只出一行;有样本出两张表:
    上层按类型合并(几个源的格合起来)只报数——没有门槛状态列,整层
    不出现「建议」;下层每行一个「源 × 类型」。三条门槛(ADR 0024
    决策 5 搬到键上,Q32):K1 同格确认恶意 ≥ 100;K2 有域名 / 网址 / 文件哈希读数的月轮
    ≥ 3;K3 确认恶意 ≥ 20 且声明 r 落实测 95% 区间外、差超过 0.2。
    三条都到写「建议重看声明 r:只报数、由人判」(GATE_NOTE 口径),
    哪条没到写哪条;K3 只报数、不淘汰。K3 没到的原因分开写(#1440):
    确认恶意不足 20 条、源没有声明 r、区间没量都写「没比」;
    真比了在区间内(或差不超过 0.2)才写比过。对账不完整批次的样本
    在读数件里就不进 cells(#1440,key_verdicts.readout 单列
    incomplete_cells),本表照设计稿 §3.1「不完整的读数不进任何
    对照表」天然看不到它们。"""
    cells = (verdict or {}).get("cells") or {}
    if not cells:
        # 只剩不完整批样本的格不算等人工核对(#1442 回修 P1-1):样本在,
        # 只是不进对照表,读数件已单列,这里照实说。
        inc_cells = ((verdict or {}).get("incomplete_cells") or {})
        if inc_cells:
            return ["声明 r 对照:未校准;主格无完整批样本(对账不完整批 "
                    f"{len(inc_cells)} 格已单列,不进对照表)。"]
        return ["声明 r 对照:未校准;等人工核对(两层:类型合并层只报数)。"]
    from .key_verdicts import clopper_pearson

    def _ci(mal: int, n: int) -> str:
        lo, hi = clopper_pearson(mal, n)
        if lo is None or hi is None:
            return "—"
        return f"{lo:.1%}–{hi:.1%}"

    lines = ["声明 r 对照(类型合并层只报数;门槛状态只在下层):"]
    by_kind = {}
    for name, c in cells.items():
        kind = name.rsplit("×", 1)[-1]
        by_kind.setdefault(kind, []).append(c)
    lines += ["", "| 类型 | 抽样 | 判恶意比例 | 95% 区间 |",
              "|---|---|---|---|---|"]
    for kind in sorted(by_kind):
        n = sum(c["n"] for c in by_kind[kind])
        mal = sum(c["malicious"] for c in by_kind[kind])
        rate = mal / n if n else None
        lines.append(f"| {kind} | {n} | {_pct_cell(rate)} "
                     f"| {_ci(mal, n)} |")
    lines += ["", "| 源 | 条目类型 | 声明 r | 抽样 | 确认恶意 | 判恶意比例 "
              "| 95% 区间 | 门槛状态 |",
              "|---|---|---|---|---|---|---|---|"]
    for name, c in cells.items():
        source, kind = name.rsplit("×", 1)
        mal, n = c["malicious"], c["n"]
        r = declared_r.get(source)
        r_s = "—" if r is None else f"{r:.2f}"
        mr = c.get("malicious_rate_sampled") or {}
        lo = (mr.get("cp95") or {}).get("lo")
        hi = (mr.get("cp95") or {}).get("hi")
        unmet = []
        if mal < 100:
            unmet.append(f"样本不足(确认恶意 {mal}/100)")
        if n_monthly_rounds < 3:
            unmet.append(f"月轮不足(有域名 / 网址 / 文件哈希读数的月轮 {n_monthly_rounds}/3)")
        # K3 没到有几种原因,各写各的(#1440,终审 §2.3 第 5 条:
        # 「没比就不许说比过」——确认恶意不足、源没声明 r 都没比过,
        # 旧文案一律写「区间内或差不超过 0.2」冒充比过,无证据即无话)。
        if mal < 20:
            unmet.append("确认恶意不足 20 条,声明 r 没比")
        elif r is None:
            unmet.append("该源没有声明 r,没比")
        elif lo is None or hi is None:
            unmet.append("区间没量,声明 r 没比")
        elif not (r < lo - 0.2 or r > hi + 0.2):
            unmet.append("比了:在区间内或差不超过 0.2")
        gate = (";".join(unmet) if unmet else
                "建议重看声明 r:只报数、由人判,系统不自动调任何权重")
        lines.append(
            f"| {source} | {kind} | {r_s} | {n} | {mal} | "
            f"{_pct_cell(mr.get('value'))} | {_ci(mal, n)} | {gate} |")
    return lines
