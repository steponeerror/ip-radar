# backend/test_eval_report.py
import json
from ipdb._eval.metrics import Metric
from ipdb._eval.verdict import Verdict
from ipdb._eval.corpus import Corpus
from ipdb._eval.report import render_md, render_json, write_report

def _verdict():
    return Verdict(state="POSITIVE-UNVERIFIED", benefit_high=True, cost_high=False,
                   verified=False, insufficient=False, suspicion_flags=[], action="keep")

def _metrics():
    return {"MC": Metric(0.05, 50), "CG": Metric(0, 50), "conflict": Metric(0, 50),
            "fp": Metric(0.0, 50), "other": Metric(0.1, 50)}

def test_render_md_contains_state_and_metrics():
    md = render_md("tweetfeed", _verdict(), _metrics(), Corpus())
    assert "POSITIVE-UNVERIFIED" in md
    assert "MC" in md and "0.05" in md
    assert "keep" in md.lower()   # the action text is rendered (> {action})

def test_render_json_roundtrips_structure():
    d = render_json("tweetfeed", _verdict(), _metrics())
    assert d["source"] == "tweetfeed"
    assert d["verdict"]["state"] == "POSITIVE-UNVERIFIED"
    assert d["metrics"]["MC"]["value"] == 0.05

def test_write_report_creates_md_and_json(tmp_path):
    md, js = write_report("tweetfeed", _verdict(), _metrics(), Corpus(), tmp_path)
    assert md.exists() and js.exists()
    assert md.suffix == ".md" and js.suffix == ".json"
    assert "tweetfeed" in md.name

def test_metric_to_json_carries_dict_detail_only():
    # ADR 0027 票 3:dict detail(DI 读数的命中数/共享分母标量账)进 JSON;
    # list detail(MC pair 清单等)照旧不进 —— 旧键字节不变,工件体积守恒。
    from ipdb._eval.report import _metric_to_json
    from ipdb._eval.metrics import Metric
    assert _metric_to_json(Metric(value=0.5, n=2,
                                  detail={"shared_denominator": 3})) == {
        "value": 0.5, "n": 2, "detail": {"shared_denominator": 3}}
    assert _metric_to_json(Metric(value=0.0, n=0, detail=["a", "b"])) == {
        "value": 0.0, "n": 0}


def test_render_md_sampling_skip_line_non_ipv4_tokens():
    """#1515 评审 P2-2:non_ipv4_tokens 进人读「采样跳过」行的开关与
    行尾(标签「非 IPv4/声明外网段」,P3-4 —— 声明 False 的源哪天开始
    发网段 = 报警信号,不能只在 JSON 里)。"""
    md = render_md("tweetfeed", _verdict(), _metrics(), Corpus(),
                   sampling_stats={"skipped_binary_files": 0,
                                   "invalid_ip_tokens": 0,
                                   "gz_files_read": 0,
                                   "gz_truncated_files": 0,
                                   "gz_failed_decompress_files": 0,
                                   "non_ipv4_tokens": 7})
    assert "采样跳过" in md
    assert "非 IPv4/声明外网段 7" in md
    # 全零(含 non_ipv4_tokens)不占行
    md0 = render_md("tweetfeed", _verdict(), _metrics(), Corpus(),
                    sampling_stats={"skipped_binary_files": 0,
                                    "invalid_ip_tokens": 0,
                                    "gz_files_read": 0,
                                    "gz_truncated_files": 0,
                                    "gz_failed_decompress_files": 0,
                                    "non_ipv4_tokens": 0})
    assert "采样跳过" not in md0
