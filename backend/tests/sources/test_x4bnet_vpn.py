# backend/tests/sources/test_x4bnet_vpn.py
"""X4BNet VPN 双 URL 源 — v4 挂时真因落卷(#922,票 S2-v4-failure-cause)。

拼接下载/取消/evidence 等其余面在 tests/evidence/test_x4bnet_vpn_evidence.py
与 tests/sources/test_sibling_files.py、test_download_cancel_token.py;
本文件只钉 #922 新契约:v4 挂(raise 路径)时 last_partial_errors["v4"]
尾摘非空且完整 URL 已脱敏——#916/#920 起任务面对部分失败逐家落卷,
全挂时单家行的 error_tail 不再恒 None。
"""
import pytest

from ipdb._sources.x4bnet_vpn import X4BNetVPNSource


def test_v4_failure_records_redacted_error_tail(tmp_path, monkeypatch):
    src = X4BNetVPNSource(data_dir=tmp_path)

    # #557 私名计数棘轮:不打桩 _http_get,改打公开名 urlopen 让真
    # _http_get 跑过;普通 OSError 不重试(_retry.is_retryable),
    # 立刻上抛,消息里带 token URL 供脱敏断言。
    def fail_urlopen(req, timeout=None):
        raise OSError(
            "fetch failed: "
            "https://raw.githubusercontent.com/X4BNet/lists_vpn/main/"
            "output/vpn/ipv4.txt?token=SECRET")

    # #925 评审 P2-2:预填上一轮残留(v6 键),钉 v4 分支整字典覆写、
    # 残键不回流(不另加 patch,免动 #557 私名计数)。
    src.last_partial_errors = {"v6": "stale"}
    src.last_partial_failure = ["v6"]
    monkeypatch.setattr("urllib.request.urlopen", fail_urlopen)
    with pytest.raises(OSError):
        src.download()
    assert src.last_partial_failure == ["v4"]
    assert list(src.last_partial_errors) == ["v4"]
    tail = src.last_partial_errors["v4"]
    # 尾摘非空(#922 主体):没有这行断言即红(KeyError)。
    assert tail
    # 脱敏:token/query 不落,redact_url 保留 scheme+host+path。
    assert "SECRET" not in tail
    assert "ipv4.txt?token=SECRET" not in tail
    assert "?q=REDACTED" in tail
