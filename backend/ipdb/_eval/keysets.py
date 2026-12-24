# backend/ipdb/_eval/keysets.py
"""月度逐源键集快照 + 长记忆列表推导(S23)。

长记忆列表 = 在任一在册源键集中持续在场 ≥min_days 的 IP(供真值层
描述性切分 S9/F5)。哲学 3「宁少算」: 段必须终止于最新快照, 缺席/断月
即断连, 不插值补月; 缺证据 ≠ 清白更 ≠ 连续。

键集枚举(#1673 起;#1674 翻缺省):缺省解析器面 = member_networks()
探测地址(corpus.member_probe_ips,每网段一个、去重、排序);开关关
(IP_RADAR_EVAL_PARSER_FACE=0 或参数 parser_face=False)回旧面全文正则
(corpus._fulltext_source_ips,原第二份读法逐字上收到 corpus,本模块删
拷贝)—— 与切了同面的 sample_source_ips 同源一致(design §9 键集
守卫用例)。member_probe_ips 缺省只取 v4 探测地址(review-1715
P2-c:与旧面同口径,T6 对照同口径比较)。
"""
from __future__ import annotations

import gzip
import json
import logging
from datetime import date, datetime, timezone
from pathlib import Path

from .corpus import (
    _fulltext_source_ips,
    FACE_UNAVAILABLE_EXC,
    member_probe_ips,
    parser_face_enabled,
)

logger = logging.getLogger(__name__)


def _source_ips(source, parser_face: bool | None = None,
                errors: list[str] | None = None) -> list[str]:
    """逐源当前键集: 旧面 = 原始文件 IP token 去重排序(正则全文提取,
    逐字行为见 corpus._fulltext_source_ips);新面 = member_networks()
    探测地址去重排序(#1673)。目录源(§3c)经 corpus._source_raw_text
    拼接全部常规文件——
    2026-11-22 评审 P1:此前 is_file() 守卫令目录源键集恒空,gate 候选
    键集排除对目录源静默未执行(echelon 0/0 判例);修复后月轮键集快照
    开始收录 firehol/blocklist_de/echelon 目录源(行为变化注记见
    CHANGELOG)。
    #949 票 4(2026-12-07):每个 token 过 ipaddress.ip_address 校验,
    非法丢弃——与 corpus.sample_source_ips 的 #747 守卫同律。判例:rir_org
    的 ARIN 腿原始文件 networks.csv 八位组带前导零("001.178.000.000",
    原生值留 raw 属证据保全,重建侧 _arin_ip 已归一化),无校验时哨兵
    coverage_check 把这类 token 直接喂 source.query → ip_to_int 严格
    ipaddress 解析抛 AddressValueError,`--sentinel rir_org` 整条炸(rc=1,
    物化编排 fail-closed 不进 gate)。键集的语义 = 引擎可被问到的地址,
    引擎 lookup 对这类串本就答 error,留在键集里只在消费侧炸。
    #1674 T6 PR-B(design §2②): 键集消费侧在这一层接缺件,一处盖五处
    (export_source_keysets / gate 两臂 / 月轮 source_keysets /
    哨兵 coverage_check / _resolver_ips 的 root_servers)。缺件返回空
    键集(与旧面缺件同口径),错误经可选 errors 列表带出去(哪个源、
    哪种错,FileNotFoundError/IsADirectoryError 类型保留);不接 errors
    的调用方行为逐字不变。裸桩(无 member_networks 方法)照旧返空
    (test_missing_path_keyset_empty 契约),同样留痕。
    """
    def _record(msg: str) -> None:
        if errors is not None:
            errors.append(f"{getattr(source, 'name', '?')}: {msg}")

    if parser_face_enabled(parser_face):
        # review-1758 P2-3:except AttributeError 收窄 —— 先判方法可调用,
        # 真 member_networks 内部的 AttributeError 不再被误记成 bare stub 吞掉。
        if not callable(getattr(source, "member_networks", None)):
            _record("no member_networks() (bare stub)")
            return []
        # review-1758 P1-3(评估侧消费,T4 四目录源 echelon/firehol/
        # blocklist_de/cn_isp 的 member_networks 对整目录缺席静默零产出、
        # 不抛——改它们会动生产 rebuild 行为,属 PR-C):评估侧在这里对
        # 根路径缺席先判,与 harvest 缺件同一契约(记 FileNotFoundError
        # 留痕 → gate 拒跑 / 月轮 keyset_errors / catalog_excluded 计入),
        # 不再「目录没了 = 键集真空 = 假绿」。
        p = getattr(source, "_path", None)
        if p is not None and not Path(p).exists():
            _record(f"FileNotFoundError: raw root missing: {p}")
            return []
        try:
            return sorted(member_probe_ips(source))
        except FACE_UNAVAILABLE_EXC as e:
            # 缺原始件(FileNotFoundError)/ 目录源未接解析器(IsADirectoryError)
            # #1974 补修:NotImplementedError = ASN join 三源(caida_asorg /
            # insightflare_asn_blocklist / vps_providers,#1672 审计
            # 「未对齐」,无 IP 成员面,基类 member_networks → 未覆写
            # harvest)原始件在场时的崩溃形状 —— 缺省自 #1674 T6 最后
            # 一步(2026-12-21 已合入)起已是解析器面,两个消费方对这
            # 三源今天就会崩;本条是补修。裸桩已在前置 callable 判拦
            # 下(review-1758 P2-3:真 member_networks 内部的
            # AttributeError 不吞),捕获集与 face-compare 探针同一对象
            # (FACE_UNAVAILABLE_EXC)。收进具名空面,带源名打日志不静默。
            logger.warning(
                "keyset face unavailable for %s (%s: %s) — named empty "
                "face (#1974)",
                getattr(source, "name", "?"), type(e).__name__, e)
            _record(f"{type(e).__name__}: {e}")
            return []
    ips = _fulltext_source_ips(source)
    if errors is not None:
        # 旧面缺件今天也是静默空集;给了 errors 的调用方(gate 拒跑)能
        # 看见(design §2② 门脚本领域「顺手补上」)。
        p = getattr(source, "_path", None)
        if p is not None and not Path(p).exists():
            _record(f"raw file missing: {p}")
    return ips


def export_source_keysets(sources, out_dir: Path, run_id: str,
                          corpus_fingerprint: str | None = None,
                          now: float | None = None,
                          parser_face: bool | None = None) -> Path:
    """落一轮快照到 <out_dir>/<run_id>/, 返回 run 目录。

    逐源 <source>.txt.gz(mtime=0 确定性 gzip: 同键集字节可复现, 冻结工件
    同款要求)+ meta.json: run_id/日期/corpus_version_fingerprint
    (S22 长记忆冻结时点绑语料版本, 缺省记 null)/逐源 count。
    parser_face(#1674 T6 PR-B):透传 _source_ips,缺省跟环境开关:不带 =
解析器面(#1674 翻缺省);IP_RADAR_EVAL_PARSER_FACE=0 = 旧面。缺件契约(design §2②
    月轮口径):键集取不到的源记 0 键、错名写进 meta.json 的
    keyset_errors(非空才加键,不炸轮、不补数;P2-7 口径统一:meta.json
    与月报 assembly_stats 同为「非空才加键」)。
    """
    run_dir = Path(out_dir) / run_id
    run_dir.mkdir(parents=True, exist_ok=True)
    counts: dict[str, int] = {}
    keyset_errors: dict[str, str] = {}
    for s in sources:
        errs: list[str] = []
        ips = _source_ips(s, parser_face=parser_face, errors=errs)
        if errs:
            keyset_errors[s.name] = errs[0]
        counts[s.name] = len(ips)
        data = ("\n".join(ips) + "\n").encode() if ips else b""
        with open(run_dir / f"{s.name}.txt.gz", "wb") as f:
            # filename="" 头部不嵌源文件名: 同键集字节可复现与源名无关
            with gzip.GzipFile(filename="", fileobj=f, mode="wb",
                               mtime=0) as gz:
                gz.write(data)
    ts = datetime.now(timezone.utc).timestamp() if now is None else now
    meta = {
        "run_id": run_id,
        "date": datetime.fromtimestamp(ts, tz=timezone.utc).strftime("%Y-%m-%d"),
        "corpus_version_fingerprint": corpus_fingerprint,
        # 快照自证采样面(review-1916 P2-8):回滚小节按目录区分两面,
        # meta 里带上 face 后单份快照自己说明是哪个面。
        "face": "parser" if parser_face_enabled(parser_face) else "regex",
        "counts": counts,
    }
    if keyset_errors:
        meta["keyset_errors"] = keyset_errors
    (run_dir / "meta.json").write_text(
        json.dumps(meta, indent=2, ensure_ascii=False), encoding="utf-8")
    return run_dir


def long_memory_ips(keyset_dir: Path, min_days: int = 90,
                    max_gap_days: int = 45) -> set[str]:
    """扫 <keyset_dir> 下全部 run(按各自 meta.json 日期排序)推导长记忆列表。

    保守三连: 段终止于最新快照日期 ∧ 末−首 ≥ min_days ∧ 段内相邻在场日
    间隔全 ≤ max_gap_days(缺席造成的缺口超限即断段)。在场 = 该轮任一源
    键集含此 IP(逐轮并集)。日历用天级差值, 不用自然月。
    """
    kd = Path(keyset_dir)
    if not kd.is_dir():
        return set()
    runs: list[tuple[int, set[str]]] = []
    for run_dir in sorted(kd.iterdir()):
        meta_p = run_dir / "meta.json"
        if not run_dir.is_dir() or not meta_p.is_file():
            continue
        meta = json.loads(meta_p.read_text())  # 坏 json → 直接炸, 不静默缩水
        ips: set[str] = set()
        for gz_p in run_dir.glob("*.txt.gz"):
            with gzip.open(gz_p, "rt") as gz:
                ips.update(line for line in gz.read().splitlines() if line)
        runs.append((date.fromisoformat(meta["date"]).toordinal(), ips))
    if not runs:
        return set()
    runs.sort(key=lambda r: r[0])
    latest = runs[-1][0]
    presence: dict[str, list[int]] = {}
    for d, ips in runs:                 # runs 已按日期升序 → 逐 IP 日期升序
        for ip in ips:
            presence.setdefault(ip, []).append(d)
    out: set[str] = set()
    for ip, days in presence.items():
        if days[-1] != latest:          # 末见 ≠ 最新快照 → 出局(宁少算)
            continue
        first = days[-1]
        for later, earlier in zip(reversed(days[1:]), reversed(days[:-1])):
            if later - earlier > max_gap_days:   # 断月缺口超限 → 段在此截断
                break
            first = earlier
        if latest - first >= min_days:
            out.add(ip)
    return out
