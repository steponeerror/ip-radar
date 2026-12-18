"""#1044 H3:哈希留档查询并入(查询并入留档行、retention 块、超过 5 年)。

钉什么(设计稿 §9.2 用例 12/13/16/19、§9.3 变异 M3/M4/M8/M9/M10/M12;
任务书 §三 T1–T11):
- 源 query_key 落空、留档有 → 出一条留档行,extra.retention 带
  retained / first_seen / last_listed / rounds_listed / over_5y(T1);
- 源 query_key 命中 → 只有现在的行,同源恒一条,现在的行无 retention 标记,
  顶层无 retention 键(T2,M4 反面);
- allowed_sources 不含 / 源禁用 → 留档行不出现(T3,M9);
- 满 5 年四分支:首见 10 年前+末见 1 年前 → 假;末见 5 年多 → 真;
  无末见+last_listed 5 年多 → 真;还列着 → 假(T4,M10;M12 = 真∥仍在);
- 版本不认 → 查询照常、少留档行、WARNING(T5,用例 19);
- 留档指控行 → conclusion malicious、计入 reporting_source_count,
  不过期不衰减(T6,M3);
- 行内 last_seen 是源原生值,extra.retention.last_listed 另存(T7,M8);
- 顶层 retention 块形状与键序(设计稿 §4.4)(T9);
- 批量流与单键端点哈希行逐字节同形;域名行无 retention 键(T10);
- STIX 顶层不泄漏 retention 块(白名单键;留档行按举报行同形进 details,
  目标 4)(T11)。

夹具照 test_hashretention_hook.py / test_hash_conclusion.py:tmp_path 造源 +
RetentionStore.apply_round 播数据 + Registry 装 stub 源;零私名 patch;
时间用固定/相对日期,不 mock 时钟。
"""
import json
import logging
import os
import sys
from datetime import datetime, timedelta, timezone

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__)))))

import pytest
from fastapi.testclient import TestClient

try:
    import stix2 as _stix2  # noqa: F401
    _HAS_STIX2 = True
except ImportError:
    _HAS_STIX2 = False

import main
from conftest import SAME_ORIGIN
from ipdb import _registry
from ipdb._hashretention import RetentionStore
from ipdb._stix_export import to_stix_bundle_for_key
from ipdb._sources._base import CsvSource

NOW = datetime.now(timezone.utc)
ROUND_AT = datetime(2026, 12, 11, 4, 10, 0, tzinfo=timezone.utc)
ROUND_AT2 = datetime(2026, 12, 10, 4, 10, 0, tzinfo=timezone.utc)

KEY_RAW = "d41d8cd98f00b204e9800998ecf8427e"
KEY = "md5:" + KEY_RAW

CURRENT_EVIDENCE = {"classification_type": "c2-server", "verdict": "malicious",
                    "reliability": 0.8, "confidence": 90}

RETAINED_EVIDENCE = {"classification_type": "c2-server", "verdict": "malicious",
                     "malware_name": "fam", "confidence": 100,
                     "first_seen": "2026-10-01 17:39:09",
                     "last_seen": "2026-11-01T00:00:00Z"}


def _ev(**kw):
    e = dict(RETAINED_EVIDENCE)
    e.update(kw)
    return e


def _iso(dt: datetime) -> str:
    return dt.isoformat()


def _years_ago(n: float) -> datetime:
    return NOW - timedelta(days=365.25 * n)


class _KeySrc(CsvSource):
    """带键库证据面的假源(照 test_hash_conclusion._KeySrc)。"""

    name = "keysrc"
    filename = "keysrc.csv"
    fields = ("marker",)
    stale_days = 1
    reliability = 0.8
    has_keys = True
    key_types = ("domain", "url", "hash")  # #1371 守卫:has_keys=True 必须声明

    def __init__(self, data_dir, rows_by_key=None):
        super().__init__(data_dir)
        self.rows_by_key = rows_by_key or {}

    def parse_row(self, row):
        return {"_ip": row[0]}

    def query_key(self, key: str) -> list[dict]:
        return list(self.rows_by_key.get(key, []))


def _registry_with(tmp_path, *sources):
    return _registry.Registry(sources=list(sources))


def _seed(root, source, key, evs, round_at=ROUND_AT):
    """不经重建路径直接播一轮留档(照 test_hashretention_store 用法)。"""
    store = RetentionStore(root)
    return store.apply_round(source, round_at,
                             [{"k": key, "e": e} for e in evs], epoch=1)


@pytest.fixture()
def hr_root(tmp_path, monkeypatch):
    """IP_RADAR_DATA_DIR 指进 tmp_path → default_root() = tmp_path/hash-retention。"""
    monkeypatch.setenv("IP_RADAR_DATA_DIR", str(tmp_path))
    return tmp_path / "hash-retention"


def _retained_detail(res):
    for cls in res["classifications"].values():
        for d in cls["details"]:
            if d.get("extra", {}).get("retention", {}).get("retained"):
                return d
    return None


# ── T1(用例 12 前半):源不列、留档有 → 出一条留档行 ────────────────

def test_t1_source_absent_retention_row_emitted(hr_root, tmp_path):
    _seed(hr_root, "keysrc", KEY, [_ev()])
    src = _KeySrc(tmp_path, {})              # query_key 恒空
    res = _registry_with(tmp_path, src).lookup_key(KEY)
    assert res["conclusion"] == "malicious"
    d = _retained_detail(res)
    assert d is not None, "retained row missing from details"
    assert d["source"] == "keysrc"
    ret = d["extra"]["retention"]
    assert ret["retained"] is True
    assert ret["last_listed"] == "2026-12-11T04:10:00Z"
    assert ret["rounds_listed"] == 1
    assert ret["first_seen"] == "2026-10-01 17:39:09"
    assert "over_5y" in ret


# ── T2(用例 12 后半,M4 反面):源列着 → 只有现在的行 ───────────────

def test_t2_source_listed_no_retention_marker(hr_root, tmp_path):
    _seed(hr_root, "keysrc", KEY, [_ev()])
    src = _KeySrc(tmp_path, {KEY: [dict(CURRENT_EVIDENCE)]})
    res = _registry_with(tmp_path, src).lookup_key(KEY)
    assert res["conclusion"] == "malicious"
    details = res["classifications"]["c2-server"]["details"]
    assert [d["source"] for d in details] == ["keysrc"]   # 同源恒一条
    assert all("retention" not in d.get("extra", {}) for d in details)
    assert "retention" not in res             # 无留档行 → 顶层无块


# ── T3(用例 13,M9):范围外/禁用源不出留档行 ──────────────────────

def test_t3_allowed_sources_and_disabled_filter_retained_rows(hr_root, tmp_path):
    _seed(hr_root, "keysrc", KEY, [_ev()])
    src = _KeySrc(tmp_path, {})
    reg = _registry_with(tmp_path, src)
    res = reg.lookup_key(KEY, allowed_sources=frozenset({"other"}))
    assert _retained_detail(res) is None
    assert res["classifications"] == {}
    reg.set_disabled({"keysrc"})
    res2 = reg.lookup_key(KEY)
    assert _retained_detail(res2) is None
    assert res2["classifications"] == {}


# ── T4(用例 16,M10/M12):满 5 年四分支 ────────────────────────────

def test_t4_over_5y_first_seen_old_last_seen_recent(hr_root, tmp_path):
    # 首见 10 年前 + 末见 1 年前、末轮 8 年前 → 假:候选取末见与 last_listed
    # 较晚者(末见 1 年前胜出),按末见算不按首见;M10 的 365 天阈值会把
    # 1 年前误判成真
    _seed(hr_root, "keysrc", KEY,
          [_ev(first_seen=_iso(_years_ago(10)), last_seen=_iso(_years_ago(1)))],
          round_at=_years_ago(8))
    src = _KeySrc(tmp_path, {})
    d = _retained_detail(_registry_with(tmp_path, src).lookup_key(KEY))
    assert d["extra"]["retention"]["over_5y"] is False


def test_t4_over_5y_last_seen_over_five_years(hr_root, tmp_path):
    # 末见 5 年多(末轮更老,候选取末见)→ 真
    _seed(hr_root, "keysrc", KEY, [_ev(last_seen=_iso(_years_ago(5.2)))],
          round_at=_years_ago(8))
    src = _KeySrc(tmp_path, {})
    d = _retained_detail(_registry_with(tmp_path, src).lookup_key(KEY))
    assert d["extra"]["retention"]["over_5y"] is True


def test_t4_over_5y_no_last_seen_uses_last_listed(hr_root, tmp_path):
    # 无末见 + last_listed 5 年多(round_at 老)→ 真
    _seed(hr_root, "keysrc", KEY, [_ev(last_seen=None)],
          round_at=_years_ago(6))
    src = _KeySrc(tmp_path, {})
    d = _retained_detail(_registry_with(tmp_path, src).lookup_key(KEY))
    assert d["extra"]["retention"]["over_5y"] is True


def test_t4_over_5y_still_listed_never_marks(hr_root, tmp_path):
    # 还列着(末轮 = 现在;末见 10 年前也不标)→ 假
    _seed(hr_root, "keysrc", KEY,
          [_ev(last_seen=_iso(_years_ago(10)))], round_at=NOW)
    src = _KeySrc(tmp_path, {})
    d = _retained_detail(_registry_with(tmp_path, src).lookup_key(KEY))
    assert d["extra"]["retention"]["over_5y"] is False


def test_t8_over_5y_true_row_still_present(hr_root, tmp_path):
    # M12:over_5y 为真只标不删,行仍在 details
    _seed(hr_root, "keysrc", KEY, [_ev(last_seen=_iso(_years_ago(6)))],
          round_at=_years_ago(6))
    src = _KeySrc(tmp_path, {})
    res = _registry_with(tmp_path, src).lookup_key(KEY)
    details = res["classifications"]["c2-server"]["details"]
    assert len(details) == 1
    assert details[0]["extra"]["retention"]["over_5y"] is True


# ── T5(用例 19):版本不认 → 查询照常、少留档行、WARNING ───────────

def test_t5_unknown_version_query_still_works_with_warning(hr_root, tmp_path,
                                                           caplog):
    from ipdb._hashretention._layout import read_meta, write_meta
    _seed(hr_root, "keysrc", KEY, [_ev()])
    meta = read_meta(hr_root)
    meta["format"] = 99
    write_meta(hr_root, meta)
    src = _KeySrc(tmp_path, {})
    reg = _registry_with(tmp_path, src)
    with caplog.at_level(logging.WARNING, logger="ipdb._registry"):
        res = reg.lookup_key(KEY)
    assert _retained_detail(res) is None
    assert res["error"] is None
    # P2-6(评审 2026-12-15):断言收紧到确切文案 + 带键,不再只查 "retention"
    assert any("hash retention unavailable" in r.message and KEY in r.message
               for r in caplog.records)
    # 域名键照常(非哈希键根本不碰 reader)
    dsrc = _KeySrc(tmp_path, {"evil.example": [dict(CURRENT_EVIDENCE)]})
    reg2 = _registry_with(tmp_path, dsrc)
    res2 = reg2.lookup_key("evil.example")
    assert res2["classifications"]


def test_t5_missing_dir_query_still_works(hr_root, tmp_path):
    # 目录整个缺(首次启动前)→ 同样只降级
    src = _KeySrc(tmp_path, {})
    res = _registry_with(tmp_path, src).lookup_key(KEY)
    assert res["error"] is None
    assert res["conclusion"] == "not_found"


def test_t5_oserror_degrades_not_500(hr_root, tmp_path, monkeypatch):
    # P2-1(评审 2026-12-15):异常面并上 OSError——留档目录无权限
    # (epoch_dir.exists() 抛 PermissionError)等 OSError 不得把哈希查询
    # 打 500,照 RetentionUnavailable 同款降级:少留档行、查询照常。
    import ipdb._hashretention as _hr

    def _boom(root, key):
        raise PermissionError(13, "retention dir denied")

    monkeypatch.setattr(_hr, "lookup_all", _boom)
    _seed(hr_root, "keysrc", KEY, [_ev()])
    src = _KeySrc(tmp_path, {})
    res = _registry_with(tmp_path, src).lookup_key(KEY)
    assert _retained_detail(res) is None
    assert res["error"] is None
    assert res["conclusion"] == "not_found"


# ── T4 边界(P2-3,评审 2026-12-15):5 年边界逐秒钉死,纯函数用例 ────

def test_over_5y_boundary_exact_second():
    # _over_5y 纯函数、now_ts 固定:活动距今差 1 秒为假、正好为真、多 1 秒
    # 为真(实现是 >=,设计稿 §6「满 5 年」)。
    from ipdb._hashretention._layout import StatsValue, TS_EPOCH
    from ipdb._hashretention._query import FIVE_YEARS_SECONDS, _over_5y
    sv = StatsValue(first_seen_day=None, last_seen_day=None,
                    last_listed_ts=0, rounds=1, row_count=1,
                    raw_day=0, raw_line=0)      # 活动 = last_listed = TS_EPOCH
    now_ts = TS_EPOCH.timestamp() + FIVE_YEARS_SECONDS
    assert _over_5y([], sv, now_ts - 1) is False   # 差 1 秒:不满
    assert _over_5y([], sv, now_ts) is True        # 正好满 5 年
    assert _over_5y([], sv, now_ts + 1) is True    # 多 1 秒


# ── T6(M3):留档指控行计入结论,不过期不衰减 ──────────────────────

def test_t6_retained_accusation_counts(hr_root, tmp_path):
    _seed(hr_root, "keysrc", KEY,
          [_ev(first_seen=_iso(_years_ago(10)))])
    src = _KeySrc(tmp_path, {})
    res = _registry_with(tmp_path, src).lookup_key(KEY)
    assert res["conclusion"] == "malicious"
    assert res["reporting_source_count"] == 1


# ── T7(M8):last_seen 是源的话,last_listed 另存 ───────────────────

def test_t7_last_seen_native_last_listed_separate(hr_root, tmp_path):
    _seed(hr_root, "keysrc", KEY,
          [_ev(last_seen="2020-06-01T00:00:00Z")], round_at=ROUND_AT)
    src = _KeySrc(tmp_path, {})
    d = _retained_detail(_registry_with(tmp_path, src).lookup_key(KEY))
    assert d["last_seen"] == "2020-06-01T00:00:00Z"
    assert d["extra"]["retention"]["last_listed"] == "2026-12-11T04:10:00Z"
    assert d["last_seen"] != d["extra"]["retention"]["last_listed"]


# ── T9(结果块):顶层 retention 块形状、键序、跨源取值 ─────────────

def test_t9_top_level_block_shape_and_order(hr_root, tmp_path):
    _seed(hr_root, "keysrc", KEY, [_ev(first_seen="2020-01-01T00:00:00Z")],
          round_at=ROUND_AT2)
    b = _KeySrc(tmp_path, {})
    b.name = "keysrc-b"
    b.filename = "keysrc-b.csv"
    _seed(hr_root, "keysrc-b", KEY, [_ev(first_seen="2021-06-01T00:00:00Z")],
          round_at=ROUND_AT)
    res = _registry_with(tmp_path, _KeySrc(tmp_path, {}), b).lookup_key(KEY)
    assert list(res) == ["key", "key_type", "raw", "conclusion",
                         "reporting_source_count", "classifications",
                         "retention", "attributes", "error"]
    block = res["retention"]
    assert list(block) == ["retained_sources", "first_seen", "last_listed",
                           "over_5y"]
    assert block["retained_sources"] == ["keysrc", "keysrc-b"]
    assert block["first_seen"] == "2020-01-01T00:00:00Z"   # 跨源最早
    assert block["last_listed"] == "2026-12-11T04:10:00Z"  # 跨源最晚
    assert block["over_5y"] is False


def test_t9_over_5y_mixed_sources_takes_latest_activity(hr_root, tmp_path):
    # P2-4(评审 2026-12-15):跨源取最晚活动的混合用例——一源 6 年前、
    # 一源 1 年前,顶层 over_5y 必须为假(all = 跨源全过期才标;M9-反面:
    # any 变异在此红,纯新鲜双源 T9 原用例钉不住)。
    _seed(hr_root, "keysrc", KEY, [_ev()], round_at=_years_ago(6))
    b = _KeySrc(tmp_path, {})
    b.name = "keysrc-b"
    b.filename = "keysrc-b.csv"
    _seed(hr_root, "keysrc-b", KEY, [_ev()], round_at=_years_ago(1))
    res = _registry_with(tmp_path, _KeySrc(tmp_path, {}), b).lookup_key(KEY)
    assert res["retention"]["retained_sources"] == ["keysrc", "keysrc-b"]
    assert res["retention"]["over_5y"] is False   # 最晚活动 = 1 年前的源


# ── T10(同形):批量流与单键端点哈希行同形;域名行无 retention ─────

@pytest.fixture(autouse=True)
def _hermetic_gate(monkeypatch):
    monkeypatch.setattr(main._cold_gate, "coverage_building", lambda: False)


@pytest.fixture()
def client(tmp_path, tiny_db, monkeypatch):
    monkeypatch.setenv("IP_RADAR_DATA_DIR", str(tmp_path))
    _seed(tmp_path / "hash-retention", "keysrc", KEY, [_ev()])
    src = _KeySrc(tmp_path, {})              # query_key 空 → 走留档路
    _registry.install_sources(list(_registry.sources()) + [src])
    return TestClient(main.app, headers=SAME_ORIGIN)


def test_t10_stream_and_endpoint_retention_rows_identical(client):
    r = client.get("/api/lookup", params={"q": KEY_RAW})
    assert r.status_code == 200
    ep = r.json()["result"]
    assert ep["conclusion"] == "malicious"
    assert ep["retention"]["retained_sources"] == ["keysrc"]
    r2 = client.post("/api/query/stream", json={"ips": [KEY_RAW]})
    assert r2.status_code == 200
    events = [json.loads(l) for l in r2.text.splitlines() if l]
    rows = [e for e in events if e["type"] == "row" and "key_type" in e["result"]]
    assert len(rows) == 1
    assert rows[0]["result"] == ep           # 逐字节同形


def test_t10_domain_rows_have_no_retention_key(tmp_path, hr_root):
    dsrc = _KeySrc(tmp_path, {"evil.example": [dict(CURRENT_EVIDENCE)]})
    res = _registry_with(tmp_path, dsrc).lookup_key("evil.example")
    assert "retention" not in res


# ── T11:STIX 顶层无 retention 块(§2.4 核对结论:白名单键)──────────

@pytest.mark.skipif(not _HAS_STIX2, reason="stix2 not installed")
def test_t11_stix_no_top_level_retention_leak(hr_root, tmp_path):
    _seed(hr_root, "keysrc", KEY, [_ev()])
    src = _KeySrc(tmp_path, {})
    res = _registry_with(tmp_path, src).lookup_key(KEY)
    bundle = to_stix_bundle_for_key("hash", KEY, res, [])
    assert bundle is not None
    assert "retention" not in bundle          # bundle 顶层无
    inds = [o for o in bundle["objects"] if o["type"] == "indicator"]
    assert inds, "retained accusation row must produce an Indicator"
    ext = list(inds[0]["extensions"].values())[0]
    assert "retention" not in ext             # 扩展块顶层无
    # 留档行作为举报行同形进 details(目标 4:三处调用方自动同形);
    # 行内 extra.retention 随 details 透传,与现在的行 extra 透传同机制。
    assert any(d["source"] == "keysrc" for d in ext["details"])
