# backend/tests/sources/test_spamhaus.py
"""Spamhaus DROP 双 URL 源 — v4 挂时真因落卷(#922,票 S2-v4-failure-cause)。

evidence/rebuild/sibling 等其余面在 tests/evidence/test_spamhaus_evidence.py
与 tests/sources/test_sibling_files.py 等;本文件只钉 #922 新契约:v4 挂
(raise 路径)时 last_partial_errors["v4"] 尾摘非空且完整 URL 已脱敏
——#916/#920 起任务面对部分失败逐家落卷,全挂时单家行的 error_tail
不再恒 None。
"""
import pytest

from ipdb._sources.spamhaus import SpamhausSource


def test_v4_failure_records_redacted_error_tail(tmp_path, monkeypatch):
    src = SpamhausSource(data_dir=tmp_path)

    def fail_v4(url, *a, **k):
        raise RuntimeError(
            "HTTP Error 403: Forbidden "
            "https://www.spamhaus.org/drop/drop.txt?token=SECRET")

    monkeypatch.setattr(src, "_http_get", fail_v4)
    with pytest.raises(RuntimeError):
        src.download()
    assert src.last_partial_failure == ["v4"]
    tail = src.last_partial_errors["v4"]
    # 尾摘非空(#922 主体):没有这行断言即红(KeyError)。
    assert tail
    # 脱敏:token/query 不落,redact_url 保留 scheme+host+path。
    assert "SECRET" not in tail
    assert "drop.txt?token=SECRET" not in tail
    assert "?q=REDACTED" in tail
