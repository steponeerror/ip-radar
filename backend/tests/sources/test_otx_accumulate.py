"""Offline tests for OtxSource.download() accumulation (#447).

The REST transport itself is tested live (see test_otx.py header); here
``_fetch`` is monkeypatched to serve pre-written JSON pages and the clock
is injected via ``_merge_now``/``_cursor_now`` so the 14-day retention
window and the cursor date are pinned exactly. These are the first offline
tests of ``download()`` — previously it had none.
"""
import csv
import datetime
import json
import time

import pytest

from ipdb._sources import otx as otx_mod
from ipdb._sources.otx import OtxSource

# Fixed "now": 2026-12-01 12:00 UTC.
NOW = datetime.datetime(2026, 12, 1, 12, 0, 0,
                        tzinfo=datetime.timezone.utc)
NOW_ISO = "2026-12-01T12:00:00"


def _iso(days_ago: float) -> str:
    """Modified timestamp exactly ``days_ago`` days before NOW."""
    dt = NOW - datetime.timedelta(days=days_ago)
    return dt.strftime("%Y-%m-%dT%H:%M:%S")


def _pulse(modified, *indicators):
    return {
        "name": "IMMEDIATE THREAT: HTTP Intrusion from 1.2.3.4 identified by X",
        "modified": modified,
        "indicators": [
            {"type": "IPv4", "indicator": ip} for ip in indicators
        ],
    }


class _FakePages:
    """按页返回预写好的 JSON。

    页值是 list[pulse] → 包成老形状 `{"results": [...]}`(页号越界
    同样回空 results;#1982 起尽头不再由单个空 results 页表达:这些
    假页不带 count/next 字段,走「连续两个空页才算尽头」的降级路径——
    单页用例会实际请求到第 3 页(两连空确认)才收尾)。页值是 dict →
    原样返回(count/next 新形状,test_otx_stream_end.py 复用本类,
    patch 站点不新增,#557 基线只降不升)。"""

    def __init__(self, pages: dict[int, list[dict] | dict]):
        self.pages = pages
        self.requested: list[str] = []

    def __call__(self, url, headers, retries=3, token=None):
        self.requested.append(url)
        page = int(url.split("page=")[1].split("&")[0])
        body = self.pages.get(page, [])
        if isinstance(body, dict):
            return json.dumps(body).encode()
        return json.dumps({"results": body}).encode()

    def modified_since(self) -> str:
        assert self.requested, "no request captured"
        assert "modified_since=" in self.requested[0]
        return self.requested[0].split("modified_since=")[1]


@pytest.fixture
def fixed_now(monkeypatch):
    """钉住合并与游标两处的当前时间。"""
    monkeypatch.setattr(otx_mod, "_merge_now", lambda: NOW)
    monkeypatch.setattr(otx_mod, "_cursor_now", lambda: NOW)


@pytest.fixture
def tz_shanghai(monkeypatch):
    """把进程时区拨到 UTC+8,测完还原(还原后必须再 tzset)。"""
    monkeypatch.setenv("TZ", "Asia/Shanghai")
    time.tzset()
    # 前置断言(评审建议 4d,#447 返工):机器没装 tz 数据时 TZ=Asia/
    # Shanghai 会悄悄按 UTC 算,下面的时区测试会假绿——这里响亮地失败。
    utc_20 = datetime.datetime(
        2026, 11, 30, 20, 0, 0,
        tzinfo=datetime.timezone.utc).timestamp()
    assert time.localtime(utc_20).tm_hour == 4, (
        "TZ=Asia/Shanghai 未生效(缺 tz 数据?):时区测试会假绿")
    yield
    monkeypatch.delenv("TZ", raising=False)
    time.tzset()


def _write_csv(path, rows):
    with open(path, "w", newline="", encoding="utf-8") as f:
        csv.writer(f).writerows(rows)


def _read_csv(path) -> set[tuple[str, str, str, str]]:
    with open(path, "r", newline="", encoding="utf-8") as f:
        return {tuple(r) for r in csv.reader(f)}


def _run(src, monkeypatch, pages, budget=None, fake=None):
    """fake 可传入现成的假 _fetch(如 test_otx_stream_end.py 的有状态
    fake,review-1986 P2-4):传了就不建 _FakePages,patch 站点仍只有
    本文件这一处(#557 基线只降不升)。"""
    if fake is None:
        fake = _FakePages(pages)
    monkeypatch.setattr(OtxSource, "_fetch", fake)
    monkeypatch.setenv("OTX_API_KEY", "test-key")
    if budget is not None:
        monkeypatch.setenv("OTX_POLL_SECONDS", str(budget))
    return fake


class TestMerge:
    """合并规则:键 = (indicator, ctype, protocol),版本 = 第 4 列。"""

    def test_merge_updates_same_key_and_adds_new_key(
            self, tmp_path, monkeypatch, fixed_now):
        old_iso = _iso(5)
        new_iso = _iso(1)
        # 旧文件 3 行:1 行将被同键新版本更新,2 行不动。
        _write_csv(tmp_path / "otx_ips.csv", [
            ["9.9.9.1", "scanner", "http", old_iso],
            ["9.9.9.2", "scanner", "http", old_iso],
            ["9.9.9.3", "brute-force", "ssh", old_iso],
        ])
        # 抓到 2 行:1 行同键更新(9.9.9.1),1 行新键(8.8.8.8)。
        fake = _run(OtxSource(tmp_path), monkeypatch, {
            1: [_pulse(new_iso, "9.9.9.1", "8.8.8.8")],
        })

        src = OtxSource(tmp_path)
        src.download()
        rows = _read_csv(tmp_path / "otx_ips.csv")

        assert ("9.9.9.1", "scanner", "http", new_iso) in rows, \
            "同键行应整体替换成新版本"
        assert ("9.9.9.2", "scanner", "http", old_iso) in rows
        assert ("9.9.9.3", "brute-force", "ssh", old_iso) in rows
        assert ("8.8.8.8", "scanner", "http", new_iso) in rows
        assert len(rows) == 4, f"合并后应恰 4 行,实得 {sorted(rows)}"
        assert fake.requested[0].count("modified_since=") == 1

    def test_fetched_older_than_stored_does_not_overwrite(
            self, tmp_path, monkeypatch, fixed_now):
        stored_iso = _iso(1)
        fetched_iso = _iso(5)
        _write_csv(tmp_path / "otx_ips.csv", [
            ["9.9.9.1", "scanner", "http", stored_iso],
        ])
        _run(OtxSource(tmp_path), monkeypatch, {
            1: [_pulse(fetched_iso, "9.9.9.1")],
        })

        OtxSource(tmp_path).download()
        rows = _read_csv(tmp_path / "otx_ips.csv")

        assert ("9.9.9.1", "scanner", "http", stored_iso) in rows, \
            "抓到的比存着的旧,不应覆盖"
        assert len(rows) == 1

    def test_same_key_row_replaced_whole_not_stacked(
            self, tmp_path, monkeypatch, fixed_now):
        """整体替换:同键(同地址同分类同协议)来了新版本,存着的旧
        版本消失,不留两行;分类和协议就是键本身,跟着新版本走。
        (同地址换了分类/协议 = 键不同 → 各留各的,旧键由保留期自然
        刷掉,见 TestRetention。)"""
        _write_csv(tmp_path / "otx_ips.csv", [
            ["9.9.9.1", "scanner", "http", _iso(5)],
        ])
        _run(OtxSource(tmp_path), monkeypatch, {
            1: [_pulse(_iso(1), "9.9.9.1")],
        })

        OtxSource(tmp_path).download()
        rows = _read_csv(tmp_path / "otx_ips.csv")

        assert rows == {("9.9.9.1", "scanner", "http", _iso(1))}, \
            f"同键只应留新版本一行,实得 {rows}"

    def test_legacy_three_column_row_kept_then_upgraded(
            self, tmp_path, monkeypatch, fixed_now):
        """旧 3 列行(修改时间缺失):无同键新版时原样保留;来了带时间
        的同键新版时按新版本整体替换。"""
        _write_csv(tmp_path / "otx_ips.csv", [
            ["9.9.9.1", "scanner", "http"],          # 3 列,无 modified
            ["9.9.9.9", "brute-force", "ssh"],       # 3 列,无同键新版
        ])
        _run(OtxSource(tmp_path), monkeypatch, {
            1: [_pulse(_iso(1), "9.9.9.1")],
        })

        OtxSource(tmp_path).download()
        rows = _read_csv(tmp_path / "otx_ips.csv")

        assert ("9.9.9.9", "brute-force", "ssh", "") in rows, \
            "无同键新版的旧 3 列行应原样保留"
        assert ("9.9.9.1", "scanner", "http", _iso(1)) in rows


class TestRetention:
    def test_rolling_window_drops_15d_keeps_13d(
            self, tmp_path, monkeypatch, fixed_now):
        _write_csv(tmp_path / "otx_ips.csv", [
            ["9.9.9.15", "scanner", "http", _iso(15)],   # 超 14 天 → 删
            ["9.9.9.13", "scanner", "http", _iso(13)],   # 窗口内 → 留
            ["9.9.9.14", "scanner", "http", _iso(14)],   # 刀口当天 → 留
        ])
        _run(OtxSource(tmp_path), monkeypatch, {
            1: [_pulse(_iso(0), "8.8.8.8")],
        })

        OtxSource(tmp_path).download()
        rows = _read_csv(tmp_path / "otx_ips.csv")

        assert ("9.9.9.13", "scanner", "http", _iso(13)) in rows
        assert ("9.9.9.14", "scanner", "http", _iso(14)) in rows, \
            "恰好 14 天(= cutoff)不应删:规则是「早于 now−14d 才删」"
        assert not any(r[0] == "9.9.9.15" for r in rows), \
            f"超 14 天的行应删掉,实得 {sorted(rows)}"

    def test_retention_days_class_attr_changes_the_line(
            self, tmp_path, monkeypatch, fixed_now):
        _write_csv(tmp_path / "otx_ips.csv", [
            ["9.9.9.5", "scanner", "http", _iso(5)],
        ])
        _run(OtxSource(tmp_path), monkeypatch, {
            1: [_pulse(_iso(0), "8.8.8.8")],
        })
        monkeypatch.setattr(OtxSource, "retention_days", 3)

        OtxSource(tmp_path).download()
        rows = _read_csv(tmp_path / "otx_ips.csv")

        assert not any(r[0] == "9.9.9.5" for r in rows), \
            "retention_days=3 时 5 天前的行应删掉"

    def test_merge_left_empty_raises_and_keeps_old_file(
            self, tmp_path, monkeypatch, fixed_now):
        """存量行全部过期、抓到的行也全部过期 → 抛错不落盘。"""
        old_csv = (tmp_path / "otx_ips.csv")
        _write_csv(old_csv, [
            ["9.9.9.15", "scanner", "http", _iso(15)],
        ])
        before = old_csv.read_bytes()
        _run(OtxSource(tmp_path), monkeypatch, {
            1: [_pulse(_iso(20), "8.8.8.8")],
        })

        with pytest.raises(RuntimeError, match="merge left no rows"):
            OtxSource(tmp_path).download()
        assert old_csv.read_bytes() == before, "抛错时旧 CSV 逐字节不变"


class TestTimezoneAndCursor:
    def test_cursor_written_as_utc_date_under_utc_plus_8(
            self, tmp_path, monkeypatch, fixed_now, tz_shanghai):
        """NOW = UTC 11-30 20:00,+8 区本地已是 12-01 04:00。旧代码会写
        本地日期 12-01(时区盲窗:下次从 12-01 起抓,UTC 11-30 那段永远
        抓不回来);新代码必须写 UTC 日期 11-30。"""
        now_utc_evening = datetime.datetime(
            2026, 11, 30, 20, 0, 0, tzinfo=datetime.timezone.utc)
        monkeypatch.setattr(otx_mod, "_merge_now", lambda: now_utc_evening)
        monkeypatch.setattr(
            otx_mod, "_cursor_now", lambda: now_utc_evening)
        _write_csv(tmp_path / "otx_ips.csv", [
            ["9.9.9.1", "scanner", "http", "2026-11-20T00:00:00"],
        ])
        _run(OtxSource(tmp_path), monkeypatch, {
            1: [_pulse("2026-11-25T00:00:00", "8.8.8.8")],
        })

        OtxSource(tmp_path).download()
        cursor = (tmp_path / "otx_last_fetch.txt").read_text()

        assert cursor == "2026-11-30\n", \
            f"游标必须写 UTC 日期,实得 {cursor!r}"

    def test_modified_since_is_cursor_minus_one_day(
            self, tmp_path, monkeypatch, fixed_now):
        (tmp_path / "otx_last_fetch.txt").write_text("2026-11-25\n")
        _write_csv(tmp_path / "otx_ips.csv", [
            ["9.9.9.1", "scanner", "http", _iso(5)],
        ])
        fake = _run(OtxSource(tmp_path), monkeypatch, {
            1: [_pulse(_iso(1), "8.8.8.8")],
        })

        OtxSource(tmp_path).download()
        assert fake.modified_since() == "2026-11-24", \
            "回抓必须比游标多退 1 天重叠"

    def test_first_run_lookback_uses_utc_and_retention_days(
            self, tmp_path, monkeypatch, fixed_now, tz_shanghai):
        """无游标的首次运行:回看 = UTC 今天 − retention_days,再退 1 天
        重叠;本地时区(+8)不影响。NOW = 12-01 12:00 UTC。"""
        fake = _run(OtxSource(tmp_path), monkeypatch, {
            1: [_pulse(_iso(1), "8.8.8.8")],
        })

        OtxSource(tmp_path).download()
        # UTC 今天 12-01 − 14 天 = 11-17,退 1 天 → 11-16。
        assert fake.modified_since() == "2026-11-16"
        assert (tmp_path / "otx_last_fetch.txt").read_text() == \
            "2026-12-01\n"


class TestFailureContract:
    def test_first_page_error_leaves_files_byte_identical(
            self, tmp_path, monkeypatch, fixed_now):
        _write_csv(tmp_path / "otx_ips.csv", [
            ["9.9.9.1", "scanner", "http", _iso(5)],
        ])
        (tmp_path / "otx_last_fetch.txt").write_text("2026-11-25\n")
        csv_before = (tmp_path / "otx_ips.csv").read_bytes()
        cursor_before = (tmp_path / "otx_last_fetch.txt").read_bytes()

        def _boom(url, headers, retries=3, token=None):
            raise ConnectionError("network down")

        monkeypatch.setattr(OtxSource, "_fetch", _boom)
        monkeypatch.setenv("OTX_API_KEY", "test-key")

        with pytest.raises(RuntimeError, match="REST poll failed"):
            OtxSource(tmp_path).download()
        assert (tmp_path / "otx_ips.csv").read_bytes() == csv_before
        assert (tmp_path / "otx_last_fetch.txt").read_bytes() == cursor_before

    def test_empty_fetch_raises_and_leaves_files_byte_identical(
            self, tmp_path, monkeypatch, fixed_now):
        _write_csv(tmp_path / "otx_ips.csv", [
            ["9.9.9.1", "scanner", "http", _iso(5)],
        ])
        (tmp_path / "otx_last_fetch.txt").write_text("2026-11-25\n")
        csv_before = (tmp_path / "otx_ips.csv").read_bytes()
        cursor_before = (tmp_path / "otx_last_fetch.txt").read_bytes()
        _run(OtxSource(tmp_path), monkeypatch, {})   # 所有页都是空 results

        with pytest.raises(RuntimeError, match="no IPv4 indicators"):
            OtxSource(tmp_path).download()
        assert (tmp_path / "otx_ips.csv").read_bytes() == csv_before
        assert (tmp_path / "otx_last_fetch.txt").read_bytes() == cursor_before

    def test_budget_exhausted_raises_and_leaves_files_byte_identical(
            self, tmp_path, monkeypatch, fixed_now):
        """预算掐断(#447 追加裁决 2026-11-29,早停游标规则整个删掉):
        不合并、不落盘、不写游标,照旧抛错,下次重试从同一窗口重抓。
        假时钟:第 3 次读数跳到 1000s,预算 0 → 第 1 页抓完即停,
        第 2 页永不请求。"""
        _write_csv(tmp_path / "otx_ips.csv", [
            ["9.9.9.1", "scanner", "http", _iso(5)],
        ])
        (tmp_path / "otx_last_fetch.txt").write_text("2026-11-25\n")
        csv_before = (tmp_path / "otx_ips.csv").read_bytes()
        cursor_before = (tmp_path / "otx_last_fetch.txt").read_bytes()
        fake = _run(OtxSource(tmp_path), monkeypatch, {
            1: [_pulse(_iso(3), "8.8.8.1")],
            # 第 2 页若被请求即失败——预算掐断后不应发生。
            2: [{"name": "UNEXPECTED", "modified": _iso(0), "indicators": []}],
        }, budget=0)
        ticks = iter([0.0, 0.0, 1000.0])
        monkeypatch.setattr(
            otx_mod.time, "time", lambda: next(ticks, 1000.0))

        with pytest.raises(RuntimeError, match="budget"):
            OtxSource(tmp_path).download()

        assert (tmp_path / "otx_ips.csv").read_bytes() == csv_before, \
            "预算掐断不得合并落盘,旧 CSV 逐字节不变"
        assert (tmp_path / "otx_last_fetch.txt").read_bytes() == \
            cursor_before, "预算掐断不得写游标"
        assert len(fake.requested) == 1, "预算掐断后不应再翻页"

    def test_mid_pagination_error_leaves_files_byte_identical(
            self, tmp_path, monkeypatch, fixed_now):
        """第 1 页成功、第 2 页 _fetch 抛 ConnectionError(#447 追加裁决
        2026-11-29,早停游标规则删掉):不合并、两份文件逐字节不变,
        照旧抛错,下次重试从同一窗口重抓。"""
        _write_csv(tmp_path / "otx_ips.csv", [
            ["9.9.9.1", "scanner", "http", _iso(5)],
        ])
        (tmp_path / "otx_last_fetch.txt").write_text("2026-11-25\n")
        csv_before = (tmp_path / "otx_ips.csv").read_bytes()
        cursor_before = (tmp_path / "otx_last_fetch.txt").read_bytes()

        page1 = json.dumps(
            {"results": [_pulse(_iso(3), "8.8.8.1")]}).encode()

        class _DieOnPage2:
            """第 1 页返回预写 JSON,之后每次调用抛 ConnectionError
            (可调用实例,避免函数被当类属性后走描述符绑定)。"""

            def __init__(self, first_page: bytes):
                self.first_page = first_page
                self.calls = 0

            def __call__(self, url, headers, retries=3, token=None):
                self.calls += 1
                if self.calls == 1:
                    return self.first_page
                raise ConnectionError("network down mid-pagination")

        fake = _DieOnPage2(page1)
        monkeypatch.setattr(OtxSource, "_fetch", fake)
        monkeypatch.setenv("OTX_API_KEY", "test-key")

        with pytest.raises(RuntimeError, match="partial data"):
            OtxSource(tmp_path).download()
        assert fake.calls == 2, "第 2 页出错后不应继续翻页"

        assert (tmp_path / "otx_ips.csv").read_bytes() == csv_before, \
            "半路出错不得合并落盘,旧 CSV 逐字节不变"
        assert (tmp_path / "otx_last_fetch.txt").read_bytes() == \
            cursor_before, "半路出错不得写游标"


class TestMigration:
    def test_existing_prod_shape_first_run_merges(
            self, tmp_path, monkeypatch, fixed_now):
        """存量形状(4 列文件 + 旧游标)第一次跑 = 普通增量:游标退 1 天
        起抓、合并,不专门迁移。"""
        _write_csv(tmp_path / "otx_ips.csv", [
            ["9.9.9.1", "scanner", "http", "2026-11-24T08:00:00"],
            ["9.9.9.2", "scanner", "http", "2026-11-25T09:00:00"],
        ])
        (tmp_path / "otx_last_fetch.txt").write_text("2026-11-25\n")
        _run(OtxSource(tmp_path), monkeypatch, {
            1: [_pulse(_iso(1), "9.9.9.1", "8.8.8.8")],
        })

        OtxSource(tmp_path).download()
        rows = _read_csv(tmp_path / "otx_ips.csv")

        assert ("9.9.9.1", "scanner", "http", _iso(1)) in rows
        assert ("9.9.9.2", "scanner", "http", "2026-11-25T09:00:00") in rows
        assert ("8.8.8.8", "scanner", "http", _iso(1)) in rows
        assert len(rows) == 3
