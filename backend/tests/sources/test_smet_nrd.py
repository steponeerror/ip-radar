"""smet.cz NRD attribute-only source tests (#1460; design.md §4 PR C leg).

Synthetic fixtures only — real upstream is NEVER touched by tests (the
live network is hit exactly once, by the materialization step outside
pytest). Covers: the two-file window producing each row's attribute from
its own file date, attribute-only rows yielding empty classifications
with a populated ``attributes`` slot at the Registry level, two files
listing the same domain yielding two statements in file-date order, the
three download/harvest guards (empty file / row count below 95% of the
manifest count / malformed date string), the ≥2 s request spacing and
default User-Agent on the wire, class attributes, and the
rebuild_with_keys + query_key end-to-end path.
"""
import logging
from datetime import datetime, timedelta, timezone
from pathlib import Path

import pytest

from ipdb._registry import Registry
from ipdb._sources._base import DEFAULT_USER_AGENT
from ipdb._sources._lmdb import count_path
from ipdb._sources.smet_nrd import (
    SmetNrdSource, _closed_days, _DATE_RE,
)
from ipdb._strkeys import rebuild_with_keys

D1, D2 = "2026-12-18", "2026-12-19"
BODY_D1 = "\n".join([
    "alpha.example",
    "beta.example",
    "localhost",          # normalize_domain rejects → counted, skipped
    "1.2.3.4",            # rejected too
]) + "\n"
BODY_D2 = "\n".join([
    "gamma.example",
    "dual.example",       # also in D1's file below (two-statement case)
    "xn--e1afmkfd.example",
]) + "\n"
BODY_D1_DUAL = BODY_D1 + "dual.example\n"


def _write_dir(tmp_path: Path, files: dict[str, str],
               manifest: dict | None = None, **kw) -> SmetNrdSource:
    d = tmp_path / "smet_nrd"
    d.mkdir(parents=True, exist_ok=True)
    for name, body in files.items():
        (d / name).write_text(body)
    if manifest is not None:
        (d / "manifest.json").write_text(manifest)
    return SmetNrdSource(data_dir=tmp_path, **kw)


def _today_from(days):
    """窗口注入锚:days 的最后一天 + 1(即「UTC 今天」),避免 monkeypatch
    私名(patch 计数闸 #557 基线只降不升;CI --base-ref 拦)。"""
    from datetime import datetime as _dt
    return _dt.strptime(days[-1], "%Y-%m-%d").replace(tzinfo=timezone.utc) + timedelta(days=1)


# ── 窗口语义 ─────────────────────────────────────────────────────

def test_closed_days_window_is_last_seven_closed_utc_days():
    got = _closed_days(datetime(2026, 12, 19, 23, 59, tzinfo=timezone.utc))
    assert got == [f"2026-12-{d:02d}" for d in range(12, 19)]
    # 收的是「已关闭」的日:不含今天(减 1 起)
    assert got[-1] == "2026-12-18"
    assert "2026-12-20" not in got
    assert _closed_days(datetime(2027, 1, 3, tzinfo=timezone.utc)) == [
        "2026-12-27", "2026-12-28", "2026-12-29", "2026-12-30",
        "2026-12-31", "2027-01-01", "2027-01-02"]


def test_date_regex_rejects_malformed_shapes():
    assert _DATE_RE.match("2026-12-18")
    assert not _DATE_RE.match("2026-12-5")
    assert not _DATE_RE.match("20261218")
    assert not _DATE_RE.match("")


# ── harvest_keys:两份日期不同的文件、逐字段、汇总日志 ────────────

def _collect(src) -> dict[str, list[dict]]:
    out: dict[str, list[dict]] = {}
    for k, ev in src.harvest_keys():
        out.setdefault(k, []).append(ev.to_dict())
    return out


def test_harvest_keys_attributes_from_file_dates(tmp_path, monkeypatch,
                                                 caplog):
    """两份日期不同的文件:每个域名的 domain_reg_date = 它所在文件的
    日期;verdict 恒空、无 classification_type(属性不是指控);
    归一失败行计数进汇总 INFO。"""
    caplog.set_level(logging.INFO, logger="ipdb._sources.smet_nrd")
    src = _write_dir(tmp_path, {f"{D1}.txt": BODY_D1,
                                f"{D2}.txt": BODY_D2}, today=_today_from([D1, D2]))
    rows = _collect(src)
    assert rows["alpha.example"][0]["domain_reg_date"] == D1
    assert rows["gamma.example"][0]["domain_reg_date"] == D2
    ev = rows["alpha.example"][0]
    assert ev["verdict"] == ""
    assert "classification_type" not in ev
    record = next(r for r in caplog.records if "keys harvest" in r.getMessage())
    msg = record.getMessage()
    assert "rows=7" in msg            # 4 + 3 行(含 2 个归一失败行)
    assert "accepted=5" in msg
    assert "rejected=2" in msg
    assert "domain-rejected=2" in msg
    assert "rejected_files=0" in msg


def test_same_domain_in_two_files_two_statements_in_date_order(tmp_path,
                                                               monkeypatch):
    """同一域名在两份文件里 → 两条陈述,按文件日期序(升序);上游
    跨日重复实测为 0(fact-pack §3),这条钉的是通道语义,不是上游行为。"""
    src = _write_dir(tmp_path, {f"{D1}.txt": BODY_D1_DUAL,
                                f"{D2}.txt": BODY_D2}, today=_today_from([D1, D2]))
    rows = _collect(src)
    dates = [ev["domain_reg_date"] for ev in rows["dual.example"]]
    assert dates == [D1, D2]


# ── 守卫三条:空文件 / 行数地板 / 日期格式 ────────────────────────

def test_guard_empty_file_rejected_others_proceed(tmp_path, monkeypatch,
                                                  caplog):
    """空文件:整份拒收(一行都不产)、计数 rejected_files,其余文件
    照常。"""
    caplog.set_level(logging.INFO, logger="ipdb._sources.smet_nrd")
    src = _write_dir(tmp_path, {f"{D1}.txt": "", f"{D2}.txt": BODY_D2}, today=_today_from([D1, D2]))
    rows = _collect(src)
    assert set(rows) == {"gamma.example", "dual.example",
                         "xn--e1afmkfd.example"}
    info = next(r for r in caplog.records if "keys harvest" in r.getMessage())
    assert "rejected_files=1" in info.getMessage()
    assert "empty-file=1" in info.getMessage()


def test_guard_row_count_below_manifest_floor(tmp_path, monkeypatch,
                                              caplog):
    """行数比 manifest count 少很多(>5% 缩水):整份拒收、其余照常;
    地板 = manifest count 的 95%。"""
    caplog.set_level(logging.INFO, logger="ipdb._sources.smet_nrd")
    manifest = '{"days": [{"date": "%s", "count": 100}, {"date": "%s", "count": 4}]}' % (D1, D2)
    src = _write_dir(tmp_path, {f"{D1}.txt": BODY_D1,   # 4 行 < 95(地板)
                                f"{D2}.txt": BODY_D2},  # 4 行 ≥ 3.8 → 收
                     manifest=manifest,
                     today=_today_from([D1, D2]))
    rows = _collect(src)
    assert set(rows) == {"gamma.example", "dual.example",
                         "xn--e1afmkfd.example"}
    info = next(r for r in caplog.records if "keys harvest" in r.getMessage())
    assert "rejected_files=1" in info.getMessage()
    assert "short-file=1" in info.getMessage()


def test_guard_missing_file_counted_not_raised(tmp_path, monkeypatch,
                                               caplog):
    """窗口里某天文件缺(上轮下载全挂过的残留态):计数跳过不抛,键收集
    先于 IP 重建不能带崩整轮。"""
    caplog.set_level(logging.INFO, logger="ipdb._sources.smet_nrd")
    src = _write_dir(tmp_path, {f"{D2}.txt": BODY_D2}, today=_today_from([D1, D2]))
    rows = _collect(src)
    assert set(rows) == {"gamma.example", "dual.example",
                         "xn--e1afmkfd.example"}
    info = next(r for r in caplog.records if "keys harvest" in r.getMessage())
    assert "file-missing=6" in info.getMessage()   # 窗口 7 天,只给了 D2


# ── download:守卫落地、请求间隔、UA、失败记账 ────────────────────

class _Resp:
    def __init__(self, b):
        self._b, self._done = b, False
        self.headers = {"Content-Length": str(len(b))}

    def read(self, n=-1):
        if self._done:
            return b""
        self._done = True
        return self._b

    def geturl(self):
        return "stub"

    def __enter__(self):
        return self

    def __exit__(self, *a):
        return False


def _patch_download(monkeypatch, bodies: dict[str, bytes], seen: dict):
    def fake(req, timeout=120):
        url = req.full_url if hasattr(req, "full_url") else str(req)
        seen.setdefault("urls", []).append(url)
        seen["headers"] = {"User-Agent": req.headers["User-agent"]}
        body = bodies.get(url)
        if body is None:
            raise AssertionError(f"unexpected URL requested: {url}")
        return _Resp(body)
    monkeypatch.setattr(
        "ipdb._sources._download.urllib.request.urlopen", fake)


def _bodies(counts: dict[str, int], dates, row_counts: dict[str, int] | None = None) -> dict[str, bytes]:
    bodies = {}
    rc = row_counts or {}
    for d in dates:
        rows = [f"d{i}.{d}.site" for i in range(rc.get(d, counts.get(d, 5)))]
        bodies[f"https://smet.cz/nrd/data/daily/{d}.txt"] = \
            ("\n".join(rows) + "\n").encode()
    bodies["https://smet.cz/nrd/data/manifest.json"] = (
        '{"days": [' + ", ".join(
            f'{{"date": "{d}", "count": {counts.get(d, 5)}}}' for d in dates)
        + ']}').encode()
    return bodies


def test_download_lands_window_files_and_spaces_requests(tmp_path,
                                                         monkeypatch):
    """manifest + 7 个逐日档都落地;相邻请求间隔 ≥2 秒;UA 是项目缺省
    (不含 smet.cz);窗口外旧文件被清。"""
    dates = _closed_days(datetime(2026, 12, 19, tzinfo=timezone.utc))
    old = tmp_path / "smet_nrd" / "2026-01-01.txt"
    old.parent.mkdir(parents=True)
    old.write_text("stale.example\n")
    seen: dict = {}
    sleeps: list[float] = []
    monkeypatch.setattr("ipdb._sources.smet_nrd.time.sleep",
                        lambda s: sleeps.append(s))
    _patch_download(monkeypatch, _bodies({}, dates), seen)
    src = SmetNrdSource(data_dir=tmp_path)
    src.download()
    assert src.last_partial_failure == []         # 全成功:空列表(P2-1)
    d = tmp_path / "smet_nrd"
    for date in dates:
        assert (d / f"{date}.txt").exists()
        assert (d / f"{date}.txt").read_text().startswith("d0.")
    assert (d / "manifest.json").exists()
    assert not old.exists()                       # 窗口外清理
    assert len(seen["urls"]) == 8                 # manifest + 7 天
    assert seen["headers"] == {"User-Agent": DEFAULT_USER_AGENT}
    # 七个逐日请求(第 2..8 个)之前各隔了 ≥2 秒
    assert len(sleeps) == 7
    assert all(s >= 2 for s in sleeps)


def test_download_partial_failure_recorded(tmp_path, monkeypatch):
    """#1460 评审 P2-1:部分下载失败进 last_partial_failure(任务台账
    与巡检探测器消费面);两档失败 → 按窗口序 [d1, d2]。"""
    dates = _closed_days(datetime(2026, 12, 19, tzinfo=timezone.utc))
    bodies = _bodies({}, dates)
    for d in dates[:2]:                      # 空体 → 守卫②拒收
        bodies[f"https://smet.cz/nrd/data/daily/{d}.txt"] = b"\n\n"
    seen: dict = {}
    monkeypatch.setattr("ipdb._sources.smet_nrd.time.sleep", lambda s: None)
    _patch_download(monkeypatch, bodies, seen)
    src = SmetNrdSource(data_dir=tmp_path)
    src.download()                           # 只两档失败,不 raise
    assert src.last_partial_failure == dates[:2]


def test_download_count_floor_rejects_file_keeps_old(tmp_path, monkeypatch,
                                                     caplog):
    """某天行数比 manifest count 的 95% 还少 → 该文件拒收、旧文件保留,
    其余日照常;只有一天失败不 raise。"""
    dates = _closed_days(datetime(2026, 12, 19, tzinfo=timezone.utc))
    d = tmp_path / "smet_nrd"
    d.mkdir(parents=True)
    old_body = "old.example\n"
    (d / f"{dates[3]}.txt").write_text(old_body)
    bodies = _bodies({dates[3]: 100}, dates,
                     row_counts={dates[3]: 5})   # manifest 报 100,实际只回 5 行
    seen: dict = {}
    monkeypatch.setattr("ipdb._sources.smet_nrd.time.sleep", lambda s: None)
    _patch_download(monkeypatch, bodies, seen)
    SmetNrdSource(data_dir=tmp_path).download()
    assert (d / f"{dates[3]}.txt").read_text() == old_body
    for date in dates:
        if date != dates[3]:
            assert (d / f"{date}.txt").exists()
    assert not list(d.glob("*.dl"))               # scratch 无残留


def test_download_empty_body_rejected(tmp_path, monkeypatch):
    """空体:该文件拒收(守卫②)。"""
    dates = _closed_days(datetime(2026, 12, 19, tzinfo=timezone.utc))
    bodies = _bodies({}, dates)
    bodies[f"https://smet.cz/nrd/data/daily/{dates[0]}.txt"] = b"\n\n"
    seen: dict = {}
    monkeypatch.setattr("ipdb._sources.smet_nrd.time.sleep", lambda s: None)
    _patch_download(monkeypatch, bodies, seen)
    SmetNrdSource(data_dir=tmp_path).download()
    assert not (tmp_path / "smet_nrd" / f"{dates[0]}.txt").exists()


def test_download_all_days_fail_raises(tmp_path, monkeypatch):
    """七天全挂 → raise(整轮下载失败照常上抛,调度器记账)。"""
    dates = _closed_days(datetime(2026, 12, 19, tzinfo=timezone.utc))

    def fake(req, timeout=120):
        url = req.full_url if hasattr(req, "full_url") else str(req)
        if "manifest" in url:
            return _Resp(b'{"days": []}')
        raise OSError("connection reset")
    monkeypatch.setattr(
        "ipdb._sources._download.urllib.request.urlopen", fake)
    monkeypatch.setattr("ipdb._sources.smet_nrd.time.sleep", lambda s: None)
    with pytest.raises(RuntimeError, match="failed to download"):
        SmetNrdSource(data_dir=tmp_path).download()


def test_validate_daily_bad_date_raises():
    import tempfile
    with tempfile.NamedTemporaryFile(suffix=".txt") as f:
        f.write(b"a.example\n")
        f.flush()
        with pytest.raises(RuntimeError, match="not YYYY-MM-DD"):
            SmetNrdSource._validate_daily(Path(f.name), "2026-12-5", None)


# ── 类属性钉面 ────────────────────────────────────────────────

def test_class_attributes_pinned():
    s = SmetNrdSource
    assert s.name == "smet_nrd"
    assert s.filename == "smet_nrd"                # 目录形(jp_mobile_carriers 同式)
    assert s.category == "asset"
    assert s.fields == ("domain_reg_date",)
    assert s.stale_days == 1
    assert s.refresh_period_h == 24
    assert s.reliability == 0.85
    assert s.provenance_tier == "A"
    assert s.honeypot_methodology is False
    assert s.infra_noise_filter is False           # 显式声明(#531 契约)
    assert s.authoritative_for == ()
    assert s.has_keys is True
    assert s.key_accusations is False           # #1460 评审 P1-1:不进反查面
    assert s.ip_rows is False
    assert s.key_types == ("domain",)
    assert s.url is None                           # 多端点滚动日期,展示面链 _DATA_BASE


def test_harvest_key_types_within_declaration(tmp_path, monkeypatch):
    """#1371 验收 2:harvest_keys 产出的键类型集合 ⊆ 类声明 key_types。"""
    from ipdb import _revindex
    src = _write_dir(tmp_path, {f"{D1}.txt": BODY_D1}, today=_today_from([D1, D2]))
    seen = {_revindex.key_type_of(k) for k, _ in src.harvest_keys()}
    seen.discard(None)
    assert seen, "harvest_keys returned no canonical keys"
    assert seen <= set(SmetNrdSource.key_types)


# ── 端到端:rebuild_with_keys 计数 + query_key 逐字段 + 注册表查询 ──

def test_end_to_end_rebuild_query_and_registry_attributes(tmp_path,
                                                          monkeypatch):
    """rebuild_with_keys 之后:IP 库恒 0 行、键库 count = 接受行数;
    query_key 逐字段(verdict 空、domain_reg_date = 文件日);
    Registry.lookup_key:classifications 为空(不产指控)、attributes 里
    domain_reg_date 槽带本源陈述三键形状。xn-- 域名照收。"""
    src = _write_dir(tmp_path, {f"{D1}.txt": BODY_D1,
                                f"{D2}.txt": BODY_D2}, today=_today_from([D1, D2]))
    ip_rows = rebuild_with_keys(src)
    assert ip_rows == 0
    assert int(count_path(tmp_path / "smet_nrd.lmdb").read_text()) == 0
    keys_base = tmp_path / "smet_nrd.strkeys.lmdb"
    assert int(count_path(keys_base).read_text()) == 5   # 2 + 3(localhost/1.2.3.4 已拒)
    got = src.query_key("alpha.example")
    assert len(got) == 1
    row = got[0]
    assert row["verdict"] == ""
    assert "classification_type" not in row
    assert row["domain_reg_date"] == D1
    assert src.query_key("xn--e1afmkfd.example")[0]["domain_reg_date"] == D2

    reg = Registry(sources=[SmetNrdSource(data_dir=tmp_path)])
    res = reg.lookup_key("alpha.example")
    assert res["error"] is None
    assert res["classifications"] == {}           # 只有属性,没有指控
    stmts = res["attributes"]["domain_reg_date"]
    assert stmts == [{"source": "smet_nrd", "value": D1,
                      "native_type": None}]
    # 域名不在清单里:属性缺席,classifications 也空
    res2 = reg.lookup_key("nobody.example")
    assert res2["classifications"] == {}
    assert "domain_reg_date" not in res2["attributes"]


def test_reverse_lookup_excludes_attribute_only_source(tmp_path, monkeypatch):
    """#1460 评审 P1-1:只出属性的源不进「被检举」反查面——domain 与
    family 模式 total 恒 0、items 空、sources 不含 smet_nrd(也不建反查
    索引,_strkeys 建库侧同律跳过);出指控的带键源行为不变,由
    tests/core/test_revlookup_registry.py 照常钉住。"""
    src = _write_dir(tmp_path, {f"{D1}.txt": BODY_D1},
                     today=_today_from([D1, D2]))
    rebuild_with_keys(src)
    assert src.query_key("alpha.example")       # 键库照样可查
    reg = Registry(sources=[SmetNrdSource(data_dir=tmp_path)])
    for mode, entry in (("domain", "alpha.example"),
                        ("family", "somefamily")):
        out = reg.reverse_lookup(mode, entry)
        assert out["total"] == 0
        assert out["items"] == []
        assert all(s["source"] != "smet_nrd" for s in out["sources"])


def test_registry_two_statements_same_domain_ordered(tmp_path, monkeypatch):
    """两份文件都列同一域名:查询回两条陈述,按文件日期序,两源值都在
    JSON 里(设计稿 §3.4:AssetStrip 只出第一枚,JSON 全保留)。"""
    src = _write_dir(tmp_path, {f"{D1}.txt": BODY_D1_DUAL,
                                f"{D2}.txt": BODY_D2}, today=_today_from([D1, D2]))
    rebuild_with_keys(src)
    reg = Registry(sources=[SmetNrdSource(data_dir=tmp_path)])
    res = reg.lookup_key("dual.example")
    values = [s["value"] for s in res["attributes"]["domain_reg_date"]]
    assert values == [D1, D2]
    assert {s["source"] for s in res["attributes"]["domain_reg_date"]} \
        == {"smet_nrd"}
