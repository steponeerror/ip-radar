"""source_infra 测试目录共享钩子。

#1920 回修代裁③:内容守卫样本表(``test_default_download_guarantee``)
的镜像指纹 skip 必须**看得见**——测试结束在终端汇总打一行:跑了多少格、
skip 多少格、哪些源因镜像指纹变被剔了镜像派生样本、重冻命令原文。
skip 本身另有 ``logging.warning`` 与 ``-rs`` 可见的原因,这行是总账。
"""
import logging

_logger = logging.getLogger(__name__)


def pytest_terminal_summary(terminalreporter, exitstatus, config):
    try:
        import test_default_download_guarantee as _t
    except Exception:                    # 本目录其他收集形态下静默让路
        return
    rep = getattr(_t, "_MIRROR_SKIP_REPORT", None)
    if rep is None or (rep["cells_ran"] == 0 and rep["cells_skipped"] == 0
                       and not rep["changed_sources"]):
        return                          # 样本表用例没跑(如 -k 过滤),不添噪
    lines = [f"cells compared: {rep['cells_ran']}, "
             f"cells skipped (mirror fingerprint changed): "
             f"{rep['cells_skipped']}"]
    if rep["changed_sources"]:
        lines.append("sources with mirror-derived samples dropped: "
                     + ", ".join(sorted(rep["changed_sources"])))
    lines.append("re-freeze: python3 backend/tests/source_infra/"
                 "content_guard_samples.py --freeze")
    terminalreporter.section("content-guard sample table (#1920)",
                             "\n".join(lines))
