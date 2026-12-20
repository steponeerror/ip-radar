# backend/ipdb/_eval/anchors.py
"""Anchor set: known-answer IPs used as a "not broken" gate for any
production-touching change (spec §5.2). Partial ground truth, curated.
Grow the lists, not knobs. A failure anywhere = the change rolls back.
"""
import datetime as _dt
import json
from pathlib import Path

from .._types import _ACCUSING   # 指控章单一口径(EV-F1 同款借道,A2 遗留收口)
from .accusation import is_accusation   # detail 级判定(#529 九处收成一处)

ANCHORS: list[tuple[str, str]] = [
    # public DNS/resolver infra — must stay clean
    ("8.8.8.8", "clean"), ("8.8.4.4", "clean"),
    ("1.1.1.1", "clean"), ("1.0.0.1", "clean"),
    ("9.9.9.9", "clean"), ("208.67.222.222", "clean"),
    # 公共解析器扩员(#182/#180 租户批,STANDARD.md 金标层 G-2 同批):
    # 114DNS=2026-10-24 事故面(cps+ziyadnz 聚合器假印证,ADR 0008);
    # 223.5.5.5=阿里公共 DNS。Quad9 未过滤腿(#439,2026-11-28)=官方
    # Unsecured 档 9.9.9.10 / 149.112.112.10(出处
    # https://quad9.net/service/service-addresses-and-features/,
    # 2026-11-28 核);原锚 9.9.9.4 不在该官方服务地址表里(无出处,
    # 裁决换员,票评在案),干净面须覆盖「不过滤」的公共解析器。
    ("114.114.114.114", "clean"), ("223.5.5.5", "clean"),
    ("9.9.9.10", "clean"), ("149.112.112.10", "clean"),
    # DNS 根服务器 13 letter 地址(#233 交付块1,ADR 0013 谓词限定锚:
    # 沦陷指控不得出现;infra_services 良性断言面同批扩员,两观测线独立
    # 合法两票)。取数:https://www.internic.net/domain/root.zone
    # 2026-10-28(24976 行,13 A 记录);季度随 root.zone 复核(仿 tor 锚
    # 刷新纪律)—— letter↔地址映射变更时逐条更新。
    ("198.41.0.4", "clean"), ("170.247.170.2", "clean"),
    ("192.33.4.12", "clean"), ("199.7.91.13", "clean"),
    ("192.203.230.10", "clean"), ("192.5.5.241", "clean"),
    ("192.112.36.4", "clean"), ("198.97.190.53", "clean"),
    ("192.36.148.17", "clean"), ("192.58.128.30", "clean"),
    ("193.0.14.129", "clean"), ("199.7.83.42", "clean"),
    ("202.12.27.33", "clean"),
    # reserved ranges — must return the reserved short-circuit
    ("10.0.0.1", "reserved"), ("127.0.0.1", "reserved"),
    ("192.168.1.1", "reserved"), ("172.16.0.1", "reserved"),
    # tor exits (torproject published list; refresh quarterly) — is_tor true
    # 2026-10-14 季度刷新:96.44.159.202 已离 danmeuk_tor 现役表(生产/镜像双
    # 口径一致),换入现役 F3 Netze 段 185.220.101.34(双源 is_tor=True)。
    ("185.220.101.1", "tor"), ("171.25.193.78", "tor"),
    ("185.220.101.34", "tor"),
    # public cloud edges — hosting flag true
    ("52.95.116.115", "hosting"),   # AWS
    ("20.36.253.52", "hosting"),    # Azure
    ("34.64.121.1", "hosting"),     # GCP
]


def _check(res: dict, expect: str) -> str | None:
    if expect == "clean":
        if res.get("is_reserved"):
            return "expected clean, got reserved"
        for ca in (res.get("classifications") or {}).values():
            if ca.get("verdict") in _ACCUSING:
                return f"expected clean, got {ca.get('verdict')}"
        return None
    if expect == "reserved":
        return None if res.get("is_reserved") else "expected reserved"
    if expect in ("tor", "hosting"):
        stmts = (res.get("attributes") or {}).get(
            "is_tor" if expect == "tor" else "is_hosting", [])
        ok = any(s.get("value") for s in stmts)
        return None if ok else f"expected is_{expect}=true"
    return f"unknown expectation {expect}"


def run_anchors(lookup_fn) -> list[dict]:
    failures = []
    for ip, expect in ANCHORS:
        why = _check(lookup_fn(ip), expect)
        if why:
            failures.append({"ip": ip, "expect": expect, "reason": why})
    return failures


def _accuser_entries(res: dict) -> list[dict]:
    """指控证人归因明细(#1258):每项 {source, first_seen, ref}。

    此前 accusers 只存源名,otx_subscribed 这类滚动订阅流的 pulse 翻页
    即逝,事后人裁无法回放「哪个 pulse 指控的」(#1221 实例)。ref 取
    detail.extra 里的条目标识(闭集:otx_subscribed 的 pulse 名
    /threatfox 的 ioc id/ransomware_live 的 indicator stix id),拿不到
    就 None 不猜(无证据即无话)。同一 source 多条 detail 归因不同时
    各留一项(去重键=(source, first_seen, ref),宁少算:逐字段重复
    记录不双计);first_seen/extra 缺席=null(旧载荷形状纯增量)。
    排序键防 None/str 混排 TypeError。"""
    entries = set()
    for ca in (res.get("classifications") or {}).values():
        for d in (ca.get("details") or []):
            if not (is_accusation(d) and d.get("source")):
                continue
            extra = d.get("extra") or {}
            ref = next((extra[k] for k in _ACCUSER_REF_KEYS
                        if extra.get(k)), None)
            entries.add((d["source"], d.get("first_seen"), ref))
    return [{"source": s, "first_seen": f, "ref": r}
            for s, f, r in sorted(entries, key=lambda t: tuple(
                x or "" for x in t))]


# ref 候选键闭集(#1258):各源在 extra 里写过的条目标识(grep 过
# backend/ipdb/_sources,2026-12-17);不在闭集的键不猜。
_ACCUSER_REF_KEYS = ("pulse", "threatfox_ioc", "indicator_stix_id")


def anchor_sweep(lookup_fn) -> dict:
    """逐锚详查求值核(ops 轮 ANCHOR-SWEEP 步,#182)。

    与 run_anchors/anchors_report(月轮判定门,失败 sys.exit(1) 持门)的
    分工 = 双轨分立(ADR 0008 决策 2):本函数产 ops 轮巡检件——锚
    expectation 失败 = finding(ok=False+reason+verdict/confidence/
    accusers 读数),不 raise 不设退出码;判断留给管线门(G_ANCHOR_SWEEP
    只验工件形状,finding 不持门)。锚集与判定核(_check 单源复用)
    同源,anchors 字段即 ANCHORS 全集投影(门以此验穷尽性,不另设真源)。
    accusers = 指控章证人去重(_ACCUSING 单一口径;票据判例面:
    8.8.8.8=[myip_ms] 单源、114DNS=[cps,ziyadnz] 假印证)。
    逐项形状(#1258):{source, first_seen, ref} 归因对象——first_seen/ref
    取不到就 null 不猜;旧轮工件仍是纯源名字符串,ops 两面都收。
    conflict(#188,2026-10-24):该锚任一分类组 verdict_conflict=True
    (良性断言×指控同场,benign②)。留痕不持门——finding 出口带标记
    人裁(宁少算:良性断言是判断面输入,不自动压制指控,锚仍
    finding;223.5.5.5 生产形状 = tweetfeed 指控 × infra_services 良性
    断言)。"""
    results, failures = [], []
    for ip, expect in ANCHORS:
        res = lookup_fn(ip)
        why = _check(res, expect)
        threat = res.get("threat") or {}
        accusers = _accuser_entries(res)
        conflict = any(ca.get("verdict_conflict")
                       for ca in (res.get("classifications") or {}).values())
        # benign 证人归因(#1593): 冲突事件读数件与待办的良性源证据;
        # 纯增量字段(旧轮工件无此键,replay 侧收 null 不猜)
        benign_sources = sorted(
            {d.get("source") for ca in (res.get("classifications") or {})
             .values() for d in (ca.get("details") or [])
             if d.get("verdict") == "benign" and d.get("source")})
        results.append({"ip": ip, "expect": expect, "ok": why is None,
                        "reason": why,
                        "verdict": threat.get("verdict", "unknown"),
                        "confidence": threat.get("confidence", 0),
                        "accusers": accusers, "conflict": conflict,
                        "benign_sources": benign_sources})
        if why:
            failures.append({"ip": ip, "expect": expect, "reason": why})
    return {"kind": "anchor_sweep", "anchors": [list(a) for a in ANCHORS],
            "n_total": len(ANCHORS), "n_fail": len(failures),
            "failures": failures, "results": results}


def anchors_report(lookup_fn, out_dir=None, *, eval_env: str | None = None
                   ) -> list[dict]:
    """run_anchors + 落盘（Phase 2 T8，清偿 Phase 1 终审 T14 缓议）。

    落 <out_dir>/model/anchors-<ts>.json（ts/序列化同 model-*.json 写法，
    dsem-*.json 同族）；件含 eval_env（S37 裁决①：None → call-time 读
    __main__.eval_env()）。失败也落盘（failures 原样留档，证据不灭）。
    位等价契约：返回值即 run_anchors 原样，CLI --anchors 的 stdout 与
    退出码（失败 sys.exit(1)）不因落盘变化（计算逻辑零改动）。"""
    fails = run_anchors(lookup_fn)
    if out_dir is not None:
        # eval_env 懒解析:仅落盘需要它才读 IP_RADAR_EVAL_ENV——纯读路径
        # (out_dir=None,docstring 契约零副作用)不得因无效 env 值 raise
        # (T8 复审②:裸 run_anchors 可成功则 anchors_report 也必须成功)
        if eval_env is None:
            from .__main__ import eval_env as _current_env
            eval_env = _current_env()
        d = Path(out_dir) / "model"
        d.mkdir(parents=True, exist_ok=True)
        ts = _dt.datetime.now(_dt.timezone.utc).strftime("%Y%m%d-%H%M%S")
        (d / f"anchors-{ts}.json").write_text(json.dumps(
            {"kind": "anchors", "eval_env": eval_env,
             "generated_at": _dt.datetime.now(
                 _dt.timezone.utc).date().isoformat(),
             "n_total": len(ANCHORS), "failures": fails},
            indent=1, default=str), encoding="utf-8")
    return fails
