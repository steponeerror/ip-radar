"""A2 合成样本 / 计时样本的按样本 id 寻址断言 + 整体结论四值门
(任务书 §5 留给 A2 的第四件;样本进 corpus.json 后这些用例才吃得到,
找不到该样本 = 红,防「语料里没这个形状所以不红」)。"""
import pytest

from tests.core.stix_corpus import cached_bundles, corpus_meta, load_corpus

try:
    import stix2 as _stix2  # noqa: F401
    _HAS_STIX2 = True
except ImportError:
    _HAS_STIX2 = False


def _bundle_by_id(corpus_id):
    """按样本 id 取 (case, bundle);找不到 = 红(防语料缺形状时静默)。"""
    for case, bundle in cached_bundles():
        if case.id == corpus_id:
            return case, bundle
    raise AssertionError(f"corpus has no sample {corpus_id!r}")


@pytest.mark.skipif(not _HAS_STIX2, reason="stix2 未安装")
def test_report_verdict_values_match_result_threat():
    """整体结论四值:report 的 x_ipradar_verdict / x_ipradar_confidence /
    x_ipradar_first_hand_source_count / x_ipradar_is_cdn 直接等于
    result["threat"] 的同名四个值(A1 评审 P2-4:任何一个改成恒写 False
    要让本用例红)。"""
    errors = []
    for case, bundle in cached_bundles():
        report = next(o for o in bundle["objects"]
                      if o.get("type") == "report")
        threat = case.key_out["result"].get("threat") or {}
        for attr, key in (("x_ipradar_verdict", "verdict"),
                          ("x_ipradar_confidence", "confidence"),
                          ("x_ipradar_first_hand_source_count",
                           "first_hand_source_count"),
                          ("x_ipradar_is_cdn", "is_cdn")):
            if report.get(attr) != threat.get(key):
                errors.append(
                    f"{case.id}: report.{attr} {report.get(attr)!r} != "
                    f"threat.{key} {threat.get(key)!r}")
    assert not errors, "\n".join(errors)
