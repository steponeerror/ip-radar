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
import heapq
import json
import logging
from array import array
from datetime import date, datetime, timezone
from itertools import groupby, repeat
from operator import itemgetter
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


def _ipv4_int(line: str) -> int | None:
    """点分四段 → 32 位整数;否则 None(该行走字符串路径)。

    严格式(纯 ASCII 数字、无前导零、≤255)保证 int→点分重建与原行
    逐字相同;前导零/超界/带空白等异常串留在字符串路径,与旧实现
    (原行当 token)逐字一致(#2366 评审要点 2)。
    """
    parts = line.split(".")
    if len(parts) != 4:
        return None
    v = 0
    for p in parts:
        if not (p.isascii() and p.isdigit()):
            return None
        if len(p) > 1 and p[0] == "0":
            return None
        n = int(p)
        if n > 255:
            return None
        v = (v << 8) | n
    return v


def long_memory_ips(keyset_dir: Path, min_days: int = 90,
                    max_gap_days: int = 45) -> set[str]:
    """扫 <keyset_dir> 下全部 run(按各自 meta.json 日期排序)推导长记忆列表。

    保守三连: 段终止于最新快照日期 ∧ 末−首 ≥ min_days ∧ 段内相邻在场日
    间隔全 ≤ max_gap_days(缺席造成的缺口超限即断段)。在场 = 该轮任一源
    键集含此 IP(逐轮并集)。日历用天级差值, 不用自然月。

    实现注(#2366,design-2339 §7 C1):逐轮流式归并。每轮 IPv4 行打包
    进 array('I') 排序去重(4 字节/址),非点分四段行(IPv6、异常串)
    照旧走字符串路径;多轮 heapq.merge 按 (值, 日期) 归并、值内日期
    升序,边归并边套保守三连,不建全网 presence 表——月度轮真数据
    (3 轮 49,898,368 行)峰值 RSS 5,799 MB → 1,429 MB(1,462,984 kB),返回集合
    与旧实现相同(worklog-2339-T1.md 对拍读数)。
    """
    kd = Path(keyset_dir)
    if not kd.is_dir():
        return set()
    runs: list[tuple[int, Path]] = []
    for run_dir in sorted(kd.iterdir()):
        meta_p = run_dir / "meta.json"
        if not run_dir.is_dir() or not meta_p.is_file():
            continue
        meta = json.loads(meta_p.read_text())  # 坏 json → 直接炸, 不静默缩水
        runs.append((date.fromisoformat(meta["date"]).toordinal(), run_dir))
    if not runs:
        return set()
    runs.sort(key=lambda r: r[0])
    latest = runs[-1][0]

    # 每轮一次读盘(design-2339 §7 附录 B):IPv4 打包 array('I') 排序
    # 去重,其余行原样进字符串集——不建全网 presence 表
    packed: list[tuple[int, array, list[str]]] = []
    for d, run_dir in runs:
        arr = array("I")
        others: set[str] = set()
        for gz_p in run_dir.glob("*.txt.gz"):
            with gzip.open(gz_p, "rt") as gz:
                for line in gz.read().splitlines():
                    if not line:
                        continue
                    v = _ipv4_int(line)
                    if v is None:
                        others.add(line)
                    else:
                        arr.append(v)
        packed.append((d, array("I", sorted(set(arr))), sorted(others)))

    def _span_ok(days: list[int]) -> bool:
        # 保守三连(与旧实现逐 IP 判定一致):末见 ≠ 最新快照 → 出局;
        # 相邻间隔超限 → 段截断(宁少算);末−首 ≥ min_days → 入
        if days[-1] != latest:
            return False
        first = days[-1]
        for later, earlier in zip(reversed(days[1:]), reversed(days[:-1])):
            if later - earlier > max_gap_days:
                break
            first = earlier
        return latest - first >= min_days

    out: set[str] = set()
    v4_streams = [zip(arr, repeat(d)) for d, arr, _ in packed]
    for v, grp in groupby(heapq.merge(*v4_streams), key=itemgetter(0)):
        if _span_ok([day for _, day in grp]):
            out.add(f"{v >> 24}.{(v >> 16) & 255}.{(v >> 8) & 255}.{v & 255}")
    s_streams = [zip(others, repeat(d)) for d, _, others in packed if others]
    for s, grp in groupby(heapq.merge(*s_streams), key=itemgetter(0)):
        if _span_ok([day for _, day in grp]):
            out.add(s)
    return out
