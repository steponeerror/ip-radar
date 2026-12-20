# backend/ipdb/_eval/report.py
"""Markdown + JSON report. MD is tracked in git (findings); JSON is a machine
artifact (gitignored). Per spec §11."""
import datetime as _dt
from dataclasses import asdict
from pathlib import Path

from .corpus import Corpus
from .metrics import Metric
from .verdict import Verdict


def _metric_to_json(m: Metric) -> dict:
    out = {"value": m.value, "n": m.n}
    # ADR 0027 票 3:dict detail(DI 读数的命中数/共享分母等标量账)进
    # JSON;list detail(MC 的 pair 列表、dead_slot_fill 的类型清单)照旧
    # 不进 —— 工件体积守恒,旧键字节不变。getattr 兜底:测试替身
    # (test_report_timestamp 的 SimpleNamespace)不携 detail 属性。
    detail = getattr(m, "detail", None)
    if isinstance(detail, dict):
        out["detail"] = detail
    return out


def render_json(source: str, verdict: Verdict, metrics: dict[str, Metric],
                run_seed: int | None = None,
                sampling_fingerprint: str | None = None,
                candidate_n: int | None = None,
                eval_env: str | None = None,
                sampling_stats: dict[str, int] | None = None,
                candidate_touched_n: int | None = None) -> dict:
    return {
        "source": source,
        "generated_at": _dt.datetime.now(_dt.timezone.utc).date().isoformat(),
        # S36:run 级采样 seed + 被采键集指纹(存 metrics 旁)入报告 —— 防投伪证
        "run_seed": run_seed,
        "sampling_fingerprint": sampling_fingerprint,
        # #754 修批 G:候选个数记在指纹旁 —— 指纹是哈希,「非空」只证明 ≥1;
        # 读工件的人得知道该源采到的是 3 个还是 100 个
        "candidate_n": candidate_n,
        # #757:n-floor 分母真数(标量源 = (ip, 字段) 对,分类源 = (ip, 类型)
        # 对)。放顶层不进 verdict 块:verdict 8 键是 Verdict dataclass 镜像,
        # 这里和 run_seed/candidate_n 同类 = 测量条件;键恒在、缺省 null
        # (T2 schema 稳定同款,旧调用方不传 = None 不造 0)
        "candidate_touched_n": candidate_touched_n,
        # S37:环境标识(monthly|gate|dev);键恒在、缺省 null(T2 schema 稳定同款)
        "eval_env": eval_env,
        # #747:采样跳过统计(skipped_binary_files / invalid_ip_tokens;键恒在,
        # 未采样时 null)—— 跳过必须计数写进工件,不静默(哲学 3/6)
        "sampling_stats": sampling_stats,
        "verdict": {
            "state": verdict.state,
            "benefit_high": verdict.benefit_high,
            "cost_high": verdict.cost_high,
            "verified": verdict.verified,
            "insufficient": verdict.insufficient,
            "reason": verdict.reason,
            "suspicion_flags": verdict.suspicion_flags,
            "action": verdict.action,
        },
        "metrics": {k: _metric_to_json(v) for k, v in metrics.items()},
    }


def render_md(source: str, verdict: Verdict, metrics: dict[str, Metric],
              corpus: Corpus,
              sampling_stats: dict[str, int] | None = None,
              candidate_touched_n: int | None = None) -> str:
    lines = [
        f"# Net-Impact Eval: `{source}`",
        "",
        f"**Verdict: {verdict.state}**",
        "",
        f"> {verdict.action}",
        "",
        "## Metrics",
        "",
        "| Metric | Value | n |",
        "|---|---|---|",
    ]
    for name, m in metrics.items():
        lines.append(f"| {name} | {m.value:.4f} | {m.n} |")
    lines += ["", "## Verdict inputs",
              f"- benefit_high: {verdict.benefit_high}",
              f"- cost_high: {verdict.cost_high}",
              f"- verified (CG≥θ): {verdict.verified}",
              f"- insufficient (n<floor): {verdict.insufficient}",
              # #757:n-floor 分母真数同行出海(None = 旧调用方,不造 0)
              f"- candidate_touched_n (ip×field | ip×type): {candidate_touched_n}"]
    if verdict.suspicion_flags:
        lines += ["", "## Independence-suspicion FLAGS", ""]
        for pair, ocval in verdict.suspicion_flags:
            lines.append(f"- `{pair[0]}` × `{pair[1]}`: OC={ocval:.2f} (> threshold; probable shared upstream)")
    # #747/#754:人读工件带采样统计行(有跳过或有解压读取时占一行;数字
    # 永远在 JSON 件里;行文案 = 任务书钦定 + 修批 D/G 扩:解压失败单列、
    # 头部窗口写明 —— 读者看到「截断」要知道截的是头不是随机)
    st = sampling_stats or {}
    # #1506/#1515 评审 P2-2:开关加 non_ipv4_tokens(声明 False 的源哪天
    # 开始发网段 = 报警信号,不能只在 JSON 里);标签「非 IPv4/声明外
    # 网段」(#1515 评审 P3-4:声明 False 时 9.9.9.9/32 这类 v4 网段
    # token 也计进该键)
    if (st.get("skipped_binary_files", 0) or st.get("invalid_ip_tokens", 0)
            or st.get("gz_files_read", 0) or st.get("gz_truncated_files", 0)
            or st.get("gz_failed_decompress_files", 0)
            or st.get("non_ipv4_tokens", 0)):
        lines += ["", f"采样跳过: 二进制 {st.get('skipped_binary_files', 0)} 文件, "
                      f"非法 token {st.get('invalid_ip_tokens', 0)};"
                      f"解压读取 {st.get('gz_files_read', 0)} 文件"
                      f"(截断 {st.get('gz_truncated_files', 0)},"
                      f"解压失败 {st.get('gz_failed_decompress_files', 0)} 文件,"
                      f"只读解压体前 64 MiB 头部窗口);"
                      f"非 IPv4/声明外网段 {st.get('non_ipv4_tokens', 0)}"]
    lines += ["", "_Verdict gates are weight-invariant; SOURCE_RELIABILITY is not a verdict lever._",
              "_FP-proxy is a collateral-damage proxy, not absolute precision._"]
    return "\n".join(lines) + "\n"


def write_report(source: str, verdict: Verdict, metrics: dict[str, Metric],
                 corpus: Corpus, out_dir: Path, run_seed: int | None = None,
                 sampling_fingerprint: str | None = None,
                 eval_env: str | None = None,
                 sampling_stats: dict[str, int] | None = None,
                 candidate_touched_n: int | None = None) -> tuple[Path, Path]:
    out_dir = Path(out_dir); out_dir.mkdir(parents=True, exist_ok=True)
    # 秒级时间戳(spec §5.2 修正):同日重跑不再覆盖同名文件,历史自然累积
    ts = _dt.datetime.now(_dt.timezone.utc).strftime("%Y%m%d-%H%M%S")
    md = out_dir / f"{source}-{ts}.md"
    js = out_dir / f"{source}-{ts}.json"
    md.write_text(render_md(source, verdict, metrics, corpus,
                            sampling_stats=sampling_stats,
                            candidate_touched_n=candidate_touched_n))
    js.write_text(__import__("json").dumps(
        render_json(source, verdict, metrics, run_seed=run_seed,
                    sampling_fingerprint=sampling_fingerprint,
                    candidate_n=len(corpus.candidate_ips),
                    eval_env=eval_env, sampling_stats=sampling_stats,
                    candidate_touched_n=candidate_touched_n), indent=2))
    return md, js
