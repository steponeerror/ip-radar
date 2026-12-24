"""Offline tests for OtxSource.download() stream-end semantics (#1982).

尽头判定(#1982,口径照 otx_subscribed #1627/#1683 同族先例):

- 尽头 = 页内 ``next`` 为 null;``next`` 还在但 ``results`` 空 = 坏页,
  按坏页退避重试一次,仍坏则整次失败、游标不前进。
- 2xx 页缺 ``results`` 键 = 坏页,同上。
- ``count`` / ``next`` 字段缺席(老形状)降级为「连续两个空页才算尽头」。
- 收尾对账:实收 pulse 数少于 ``count`` 时记账 + 告警(otx_subscribed
  同款 dropped 口径,不冒充、不丢弃重试)。

harness(``_FakePages`` / ``_run`` / ``fixed_now`` / ``_iso`` / ``_pulse``)
复用 test_otx_accumulate.py 的同款(#557 私名 patch 基线只降不升:不在
本文件新增 patch 站点);假页页值用 dict 形状带 count/next 字段。
"""
import logging

import pytest

from ipdb._sources.otx import OtxSource
from tests.sources.test_otx_accumulate import (  # noqa: F401 (fixed_now 是 fixture)
    _iso,
    _pulse,
    _run,
    fixed_now,
)


def _pages_requested(fake) -> list[int]:
    return [int(u.split("page=")[1].split("&")[0]) for u in fake.requested]


class TestNextNullEnds:
    def test_next_null_is_stream_end(self, tmp_path, monkeypatch, fixed_now):
        """next 为 null → 正常收尾,后续页不再请求,游标照写。"""
        fake = _run(OtxSource(tmp_path), monkeypatch, {
            1: {"count": 2, "next": "https://x/api/v1/pulses/activity?limit=20&page=2",
                "results": [_pulse(_iso(1), "1.1.1.1")]},
            2: {"count": 2, "next": None,
                "results": [_pulse(_iso(2), "2.2.2.2")]},
        })
        OtxSource(tmp_path).download()
        assert _pages_requested(fake) == [1, 2]
        assert (tmp_path / "otx_last_fetch.txt").exists()
        assert (tmp_path / "otx_ips.csv").exists()


class TestBadPage:
    def test_mid_page_missing_results_fails_and_cursor_untouched(
            self, tmp_path, monkeypatch, fixed_now, caplog):
        """红样(#1982):第 2 页(共 5 页)回 200 + 缺 results 键 →
        期望:重试后整次失败、游标不前进、不写 CSV。
        修前实际:静默只收第 1 页并写游标。"""
        good = {"count": 100, "next": "https://x?page=2",
                "results": [_pulse(_iso(1), "1.1.1.1")]}
        bad = {"count": 100, "next": "https://x?page=3"}   # 缺 results 键
        fake = _run(OtxSource(tmp_path), monkeypatch, {
            1: good, 2: bad, 3: bad, 4: bad, 5: bad,
        })
        with caplog.at_level("DEBUG"):
            with pytest.raises(RuntimeError, match="results"):
                OtxSource(tmp_path).download()
        # 坏页重试过一次(同一页请求两次),且绝不前进到第 3 页。
        assert _pages_requested(fake) == [1, 2, 2]
        assert not (tmp_path / "otx_last_fetch.txt").exists()
        assert not (tmp_path / "otx_ips.csv").exists()

    def test_next_present_but_results_empty_is_bad_page(
            self, tmp_path, monkeypatch, fixed_now):
        """next 在、results 空 = 坏页,不当尽头。"""
        bad = {"count": 5, "next": "https://x?page=2", "results": []}
        fake = _run(OtxSource(tmp_path), monkeypatch, {
            1: {"count": 5, "next": "https://x?page=2",
                "results": [_pulse(_iso(1), "3.3.3.3")]},
            2: bad, 3: bad,
        })
        with pytest.raises(RuntimeError, match="results"):
            OtxSource(tmp_path).download()
        assert _pages_requested(fake) == [1, 2, 2]
        assert not (tmp_path / "otx_last_fetch.txt").exists()


class TestLegacyShapeFallback:
    def test_missing_count_next_two_empty_pages_end(
            self, tmp_path, monkeypatch, fixed_now):
        """count/next 字段缺席(老形状)→ 连续两个空页才算尽头。"""
        fake = _run(OtxSource(tmp_path), monkeypatch, {
            1: {"results": [_pulse(_iso(1), "4.4.4.4")]},
            2: {"results": []},
            3: {"results": []},
        })
        OtxSource(tmp_path).download()
        assert _pages_requested(fake) == [1, 2, 3]
        assert (tmp_path / "otx_last_fetch.txt").exists()


class TestCountReconcile:
    def test_taken_below_count_warns(
            self, tmp_path, monkeypatch, fixed_now, caplog):
        """实收 pulse 数 < count → 记账 + 告警(otx_subscribed 同款口径),
        不改收尾结果(游标照写)。"""
        _run(OtxSource(tmp_path), monkeypatch, {
            1: {"count": 10, "next": "https://x?page=2",
                "results": [_pulse(_iso(1), "5.5.5.5")]},
            2: {"count": 10, "next": None,
                "results": [_pulse(_iso(2), "6.6.6.6")]},
        })
        with caplog.at_level("WARNING"):
            OtxSource(tmp_path).download()
        assert any("dropped" in r.getMessage()
                   for r in caplog.records if r.levelno >= logging.WARNING)
        assert (tmp_path / "otx_last_fetch.txt").exists()

    def test_taken_matches_count_no_warning(
            self, tmp_path, monkeypatch, fixed_now, caplog):
        _run(OtxSource(tmp_path), monkeypatch, {
            1: {"count": 2, "next": "https://x?page=2",
                "results": [_pulse(_iso(1), "7.7.7.7")]},
            2: {"count": 2, "next": None,
                "results": [_pulse(_iso(2), "8.8.8.8")]},
        })
        with caplog.at_level("DEBUG"):
            OtxSource(tmp_path).download()
        assert not any(
            "dropped" in r.getMessage()
            for r in caplog.records if r.levelno >= logging.WARNING)


class TestFirstPageShapeLog:
    def test_first_page_debug_log_no_secrets(
            self, tmp_path, monkeypatch, fixed_now, caplog):
        _run(OtxSource(tmp_path), monkeypatch, {
            1: {"count": 3, "next": "https://x?page=2",
                "results": [_pulse(_iso(1), "9.9.9.9")]},
            2: {"count": 3, "next": None,
                "results": [_pulse(_iso(2), "9.9.9.8")]},
        })
        with caplog.at_level("DEBUG"):
            OtxSource(tmp_path).download()
        shape = [r.getMessage() for r in caplog.records
                 if "otx page shape" in r.getMessage()]
        assert len(shape) == 1
        msg = shape[0]
        assert "count=3" in msg
        assert "test-key" not in msg
        assert "X-OTX-API-KEY" not in msg
