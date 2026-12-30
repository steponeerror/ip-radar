"""diag_query_counters 错误明细的行为钉子测试(OCR-2199-2)。

钉三件事:类型键的 *_reason 才进 key_type_reasons;*_reason /
key_source_errors 本身不再当键型产出 *_reason_reason 噪音;
key_source_errors 原样带出(运维要看到哪个源、什么异常)。

跑法:cwd=backend(repo_gates 的 `python -m pytest ../scripts`)。
"""
import importlib.util
import sys
from pathlib import Path

_SCRIPTS = Path(__file__).resolve().parent
_spec = importlib.util.spec_from_file_location(
    "diag_query_counters", _SCRIPTS / "diag_query_counters.py")
diag = importlib.util.module_from_spec(_spec)
sys.modules.setdefault("diag_query_counters", diag)
_spec.loader.exec_module(diag)


KT = {
    "IPv4": {"n": 0, "keys": []},
    "IPv4_reason": "无 IPv4 样本",
    "domain": None,
    "domain_reason": "键库抽样出错(见 key_type.source_errors)",
    "key_source_errors": [["firehol", "OSError: boom"]],
}


def test_error_doc_lists_type_reasons_only():
    doc = diag._key_error_doc(KT, "domain")
    assert doc["error"] == "no domain keys"
    assert doc["key_type_reasons"] == {"domain": "键库抽样出错(见 key_type.source_errors)"}


def test_error_doc_carries_source_errors_verbatim():
    doc = diag._key_error_doc(KT, "domain")
    assert doc["key_source_errors"] == [["firehol", "OSError: boom"]]


def test_error_doc_without_source_errors_omits_key():
    doc = diag._key_error_doc({"url": None, "url_reason": "库里没有这一型"}, "url")
    assert "key_source_errors" not in doc
