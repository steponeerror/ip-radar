"""候选 feed 对池实测排他率探针(2026-10-18 malicious-ip 82.7%/ziyadnz
44.7% 两起翻案用的 /tmp 一次性探针产品化;GLOSSARY「独占贡献」锚)。

协议(逐字 = /tmp 探针,discover 治理日常可调用):
- 阳性对照闸:binarydefense 原始文件前 20 个 bare IP,池命中 ≥18 否则
  ABORT——数据面没信该信的东西,继续跑就是假零/回声(哲学 2 无证据即无话),
  不出任何数字;
- 指控口径:任一 classification detail 的 verdict ∈ _types._ACCUSING
  (单一真源,经 accusation.is_accusation 判定,#529 裁决:缺 verdict
  键不算指控——旧口径兑底 malicious);排他 = 池内无任何指控 detail;
- 采样:全量优先(doc/SOURCE-ADMISSION.md §1.7 独占率量法,2026-12-23
  所有者裁,#1886):候选键数 ≤ 2401 即全量逐点查池;超过才稳定 seed
  抽 2401(95% 置信误差 ≤ ±2 点的最坏情况样本数),同 seed 逐字节可复现;
- 单个 lookup 失败即抛,不 except-continue(2026-10-10 假零判例)。
"""
import math
import random
from collections import Counter
from pathlib import Path

from .corpus import _IP_RE
from .accusation import is_accusation

# §1.7:比例正态近似,95% 置信误差 ≤ ±2 点,最坏情况(比例 50%)
# 需 n = 1.96²/0.02² = 2401;候选键数不到这个数本身就等于全量。
# 2401 是缺省抽样帽,不是上限:实测全量冷读约 3.5–4.3 ms/点(#1886
# 工作日志 2026-12-23),几万键在分钟内,所以 §1.7 第 1 条「能算全量的
# 算全量」对更大的候选由 CLI --sample-n 0 逃生(全量逐点,#1905 评审
# P1-1);不许更高的问题不存在,只是缺省值。
SAMPLE_N = 2401
# method 口径字面量(#1905 评审 P2-5:三个文件共用,不散裸串)
METHOD_FULL = "full"
METHOD_SAMPLED = "sampled"
DEFAULT_SEED = 20261018             # 两起翻案探针同 seed,历史数字可逐位复算
CONTROL_N = 20
CONTROL_MIN_HITS = 18
SAMPLE_SHOW = 8


class ControlAbort(RuntimeError):
    """对照闸失败:DB 未正常加载或对照 raw 失位 —— 继续只会出假零。"""


def extract_feed_keys(text: str) -> list[str]:
    """候选键提取(口径同 corpus.sample_source_ips,文件版):_IP_RE 抓
    IP/CIDR token → 剥 mask → v4 → 去重保序。"""
    ips = [t.split("/")[0] for t in _IP_RE.findall(text)]
    ips = [ip for ip in ips if ip.count(".") == 3]
    return list(dict.fromkeys(ips))


def sample_keys(uniq: list[str], seed: int, n: int = SAMPLE_N) -> list[str]:
    """random.Random(seed).shuffle(uniq)[:n] —— 同 seed 同序,不触碰入参。"""
    out = list(uniq)
    random.Random(seed).shuffle(out)
    return out[:n]


def pick_sample(uniq: list[str], seed: int,
                n: int = SAMPLE_N) -> tuple[list[str], str]:
    """§1.7 全量优先:键数 ≤ n 全量返回(mode "full",无抽样误差);
    超过才稳定 seed 抽 n(mode "sampled")。返回 (键列表, 口径)。
    keyed_evidence 的 IP 腿共用本函数,保证两处口径一致。"""
    if len(uniq) <= n:
        return list(uniq), METHOD_FULL
    return sample_keys(uniq, seed, n), METHOD_SAMPLED


def rate_margin_95(rate: float, n: int) -> float:
    """抽样口径的 95% 置信半宽,正态近似 = 1.96·√(p(1−p)/n),下限取
    1.96·√(0.25/n):p 靠近 0/1 时 Wald 项塌成 0,不设下限会把
    「抽中 0 个独占」印成 ±0.0%、看起来像零误差(#1905 评审 P2-3)。
    全量口径误差为 0,不调本函数。"""
    if not n:
        return 0.0
    return max(1.96 * math.sqrt(rate * (1 - rate) / n),
               1.96 * math.sqrt(0.25 / n))


def margin_for(method: str, rate: float, n: int) -> float:
    """§1.7 口径半宽的单一出口:full 无抽样误差 = 0.0;sampled 走
    rate_margin_95。exclusive.run 与 keyed_evidence 共用,不各写一遍
    三元(#1905 评审 P2-5)。"""
    return 0.0 if method == METHOD_FULL else rate_margin_95(rate, n)


def flagged_sources(ip: str, lookup) -> set[str]:
    """池指控源集:任一 classification detail 的 verdict ∈ _ACCUSING,
    归因到 detail.source(缺 verdict 键不算指控,#529);
    lookup 失败原样上抛,绝不吞。"""
    payload = lookup(ip)
    out: set[str] = set()
    for ca in (payload.get("classifications") or {}).values():
        for d in ca.get("details") or ():
            if is_accusation(d) and d.get("source"):
                out.add(d["source"])
    return out


def control_file_ips(path, n: int = CONTROL_N) -> list[str]:
    """binarydefense 原始文件前 n 个 bare IP(探针同款:剥 # 注释/空行)。"""
    out: list[str] = []
    for ln in Path(path).read_text(errors="ignore").splitlines():
        ip = ln.strip()
        if ip and not ip.startswith("#") and ip.count(".") == 3:
            out.append(ip)
        if len(out) >= n:
            break
    return out


def run(feed_path, lookup, *, control_path, seed: int = DEFAULT_SEED,
        sample_n: int = SAMPLE_N) -> dict:
    """对照闸 → 全量优先(≤sample_n 全量,超过抽 sample_n;sample_n=0
    = 全量逐点,--sample-n 0 旗标逃生,P1-1)→ 逐点查池。
    人读/--json 共用此返回形状;对照失败 → ControlAbort;feed 提取零键
    → 炸(空分母不冒充 0)。"""
    ctrl = control_file_ips(control_path)
    hits = sum(1 for ip in ctrl if flagged_sources(ip, lookup))
    if hits < CONTROL_MIN_HITS:
        raise ControlAbort(
            "ABORT: control failed —— 对照源未获池覆盖,数据面未正常加载或"
            "对照 raw 失位;不打印独占率数字")
    uniq = extract_feed_keys(Path(feed_path).read_text(errors="ignore"))
    if not uniq:
        raise ValueError(f"feed 提取零个候选键: {feed_path}")
    n = len(uniq) if sample_n == 0 else sample_n
    sample, method = pick_sample(uniq, seed, n)
    exclusive: list[str] = []
    cover: Counter = Counter()
    for ip in sample:
        srcs = flagged_sources(ip, lookup)
        if srcs:
            cover.update(srcs)
        else:
            exclusive.append(ip)
    rate = len(exclusive) / len(sample)
    return {
        "feed": str(feed_path),
        "seed": seed,
        "feed_unique_keys": len(uniq),
        "method": method,
        "sampled": len(sample),
        "exclusive": len(exclusive),
        "covered": len(sample) - len(exclusive),
        "exclusive_rate": rate,
        # 抽样口径的 95% 置信半宽(全量 = 0.0,无抽样误差;§1.7 PR 要写
        # 「均值 ± 误差」即用本字段)
        "exclusive_rate_margin": margin_for(method, rate, len(sample)),
        "coverage_sources": dict(cover.most_common()),
        "exclusive_sample": exclusive[:SAMPLE_SHOW],
        "control": {"file": str(control_path), "n": len(ctrl),
                    "hits": hits, "required": CONTROL_MIN_HITS},
    }
