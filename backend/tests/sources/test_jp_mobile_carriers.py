"""jp_mobile_carriers:日本四大运营商移动网段(#1178,2026-12-18)。

四家 raw JSON(docomo/au/softbank/rakuten),顶层 ipv4/ipv6 CIDR 数组;
运营商身份靠「从哪个文件读的」→ carrier 显示名陈述 + native_types。
全部用合成夹具,禁打真上游(下载走 monkeypatch 的 download_file)。
"""
import json
from pathlib import Path

import pytest

from ipdb._evidence import ASSET_SLOTS, Evidence
from ipdb._sources import jp_mobile_carriers as jpm
from ipdb._sources.jp_mobile_carriers import JpMobileCarriersSource


def _carrier_doc(v4, v6=()):
    return json.dumps({"ipv4": list(v4), "ipv6": list(v6)}).encode("utf-8")


DISPLAY = {"docomo": "NTT docomo", "au": "au",
           "softbank": "SoftBank", "rakuten": "Rakuten Mobile"}

# 合成网段(文档示例 RFC1918 面,非上游真实数据);段数按生产 _FEEDS
# 下限放量(docomo 50 / au 15 / softbank 250 / rakuten 20),守卫类
# 测试再用 monkeypatch 调小下限。
DOCOMO = _carrier_doc([f"10.0.{i}.0/24" for i in range(50)],
                      ["2001:db8::/48"])
AU = _carrier_doc([f"10.1.{i}.0/24" for i in range(15)], ["2001:db8:1::/48"])
SOFTBANK = _carrier_doc([f"10.{i}.0.0/24" for i in range(100, 200)])
RAKUTEN = _carrier_doc([f"10.200.{i}.0/24" for i in range(20)])

SAMPLES = {
    "docomo": DOCOMO, "au": AU, "softbank": SOFTBANK, "rakuten": RAKUTEN,
}


def _make(tmp_path, samples=None):
    d = tmp_path / "jp_mobile_carriers"
    d.mkdir()
    for carrier, data in (SAMPLES if samples is None else samples).items():
        (d / f"{carrier}.json").write_bytes(data)
    return JpMobileCarriersSource(tmp_path)


@pytest.fixture()
def low_floors(monkeypatch):
    """把 _FEEDS 段数下限调小,守卫测试不必放量到生产下限。"""
    monkeypatch.setattr(
        jpm, "_FEEDS",
        tuple((k, d, f, u, 2) for k, d, f, u, _m in jpm._FEEDS))


@pytest.fixture()
def low_total(monkeypatch):
    monkeypatch.setattr(jpm, "_MIN_TOTAL_V4", 100)


# ── 声明契约 ──

def test_metadata_declared_in_file():
    s = JpMobileCarriersSource(Path("/tmp"))
    assert s.name == "jp_mobile_carriers"
    assert s.category == "asset"
    assert s.fields == ("is_mobile", "carrier")
    assert s.authoritative_for == ()          # 只提示不评分(vps_geofeeds 同口径)
    assert s.stale_days == 400
    assert s.refresh_period_h == 336
    assert s.reliability == 0.85
    assert s.infra_noise_filter is False
    assert "is_mobile" in ASSET_SLOTS


# ── harvest ──

@pytest.mark.usefixtures("low_total", "low_floors")
def test_harvest_yields_carrier_statements(tmp_path):
    s = _make(tmp_path)
    got = {cidr: ev for cidr, ev in s.harvest()}
    assert "10.0.0.0/24" in got and "2001:db8::/48" in got     # v4+v6 都收
    ev = got["10.0.0.0/24"]
    assert isinstance(ev, Evidence)
    assert ev.is_mobile is True
    assert ev.carrier == "NTT docomo"                          # carrier 显示名陈述
    assert ev.verdict == ""                                    # 弃权拼写(R17A-1)
    assert ev.native_types == {"is_mobile": "NTT docomo"}
    assert got["10.1.0.0/24"].carrier == "au"
    assert got["10.150.0.0/24"].carrier == "SoftBank"
    assert got["10.200.0.0/24"].native_types == {"is_mobile": "Rakuten Mobile"}


def test_harvest_total_below_floor_raises(tmp_path, low_total):
    d = {k: v for k, v in SAMPLES.items() if k in ("docomo", "au")}
    s = _make(tmp_path, d)
    with pytest.raises(RuntimeError, match="<100"):
        list(s.harvest())                                       # 合计低于下限,拒绝重建


@pytest.mark.usefixtures("low_total", "low_floors")
def test_harvest_skips_invalid_cidrs_with_warning(tmp_path, caplog):
    d = dict(SAMPLES)
    d["au"] = _carrier_doc([f"10.1.{i}.0/24" for i in range(9)]
                           + ["not-a-cidr", "10.1.9.0/24"])
    s = _make(tmp_path, d)
    got = {cidr for cidr, _ev in s.harvest()}
    assert "10.1.1.0/24" in got and "not-a-cidr" not in got    # 宁少算:非法跳过
    assert any("invalid CIDR" in r.message for r in caplog.records)


@pytest.mark.usefixtures("low_total", "low_floors")
def test_harvest_missing_intermediate_skipped(tmp_path, caplog):
    d = dict(SAMPLES)
    del d["rakuten"]
    s = _make(tmp_path, d)
    got = {cidr for cidr, _ev in s.harvest()}
    assert "10.200.0.0/24" not in got                          # 缺家容忍
    assert any("rakuten" in r.message for r in caplog.records)


# ── rebuild / 查询面(端到端,含 v6)──

@pytest.mark.usefixtures("low_total", "low_floors")
def test_rebuild_and_query_hit_is_mobile(tmp_path):
    s = _make(tmp_path)
    n = s.rebuild()
    assert n == 185                              # v4 计 50+15+100+20;v6 族由 commit_dual_family 另侧计数
    assert s.health().covered_v6_nets >= 2
    hit = s.query("10.0.0.5")
    assert hit and hit[0].get("is_mobile") is True
    assert hit[0].get("carrier") == "NTT docomo"               # carrier 陈述入 attributes
    assert hit[0].get("verdict") == ""                         # 资产位不指控
    assert hit[0].get("_native_types", {}).get("is_mobile") == "NTT docomo"
    assert s.query("10.150.0.1")[0].get("is_mobile") is True
    assert not s.query("8.8.8.8")


@pytest.mark.usefixtures("low_total", "low_floors")
def test_v6_query_hits(tmp_path):
    s = _make(tmp_path)
    s.rebuild()
    hit = s.query("2001:db8::1")
    assert hit and hit[0].get("is_mobile") is True
    assert hit[0].get("carrier") == "NTT docomo"
    assert hit[0].get("_native_types", {}).get("is_mobile") == "NTT docomo"


# ── 下载守卫(合成夹具,禁打真上游)──

@pytest.fixture()
def fake_net(monkeypatch):
    """把 download_file 换成内存投递:table[fname] → bytes | Exception。"""
    table = {}

    def _fake(url, dest, token=None, headers=None):
        fname = url.rsplit("/", 1)[-1]
        payload = table[fname]
        if isinstance(payload, Exception):
            raise payload
        dest.write_bytes(payload)

    monkeypatch.setattr(
        "ipdb._sources.jp_mobile_carriers.download_file", _fake)
    return table


@pytest.mark.usefixtures("low_total", "low_floors")
def test_download_lands_all_carriers(tmp_path, fake_net):
    fake_net.update({f"{k}.json": v for k, v in SAMPLES.items()})
    s = _make(tmp_path, samples={})
    s.download()
    assert s.last_partial_failure == []
    for carrier, data in SAMPLES.items():
        assert (s._path / f"{carrier}.json").read_bytes() == data


@pytest.mark.usefixtures("low_floors")
@pytest.mark.parametrize("badname,badbody,why", [
    ("au.json", b"{not json", "坏 JSON"),
    ("au.json", json.dumps(["ipv4"]).encode(), "非 JSON 对象"),
    ("au.json", json.dumps({"ipv6": []}).encode(), "缺 ipv4 键"),
    ("au.json", json.dumps({"ipv4": [], "ipv6": []}).encode(), "ipv4 空列表"),
    ("au.json", _carrier_doc(["not-a-cidr"]), "非 CIDR 字符串"),
    ("au.json", _carrier_doc(["2001:db8::/48"]), "v4 列表混入 v6"),
    ("au.json", json.dumps(
        {"ipv4": ["10.1.0.0/24"], "ipv6": ["10.1.1.0/24"]}).encode(), "v6 列表混入 v4"),
    ("au.json", _carrier_doc(["10.1.0.0/24"]), "段数低于下限"),
])
def test_download_guard_rejects_and_keeps_old_file(
        tmp_path, fake_net, badname, badbody, why):
    """守卫各坏体逐家拒绝,且旧文件原样保留(先放好文件再投坏体)。"""
    fake_net.update({f"{k}.json": v for k, v in SAMPLES.items()})
    s = _make(tmp_path)                        # 好文件已落地
    old = (s._path / badname).read_bytes()
    fake_net[badname] = badbody
    s.download()
    assert "au" in s.last_partial_failure, why
    assert (s._path / badname).read_bytes() == old


@pytest.mark.usefixtures("low_total", "low_floors")
def test_download_tolerates_single_carrier_failure(tmp_path, fake_net, caplog):
    fake_net.update({f"{k}.json": v for k, v in SAMPLES.items()})
    fake_net["softbank.json"] = RuntimeError("502 upstream")
    s = _make(tmp_path, samples={})
    s.download()
    assert s.last_partial_failure == ["softbank"]              # 逐家容忍
    assert "softbank" in s.last_partial_errors
    assert (s._path / "softbank.json").exists() is False       # 不落半份坏件
    assert (s._path / "docomo.json").exists()                  # 其余三家照常落地
    assert any("softbank" in r.message for r in caplog.records)


def test_download_all_failed_raises(tmp_path, fake_net):
    fake_net.update({f"{k}.json": RuntimeError("down") for k in SAMPLES})
    s = _make(tmp_path, samples={})
    with pytest.raises(RuntimeError, match="all jp_mobile_carriers feeds failed"):
        s.download()
    assert sorted(s.last_partial_failure) == sorted(SAMPLES)


def test_download_softbank_empty_v6_ok(tmp_path, fake_net, low_floors):
    """ipv6 可缺、可为空列表(softbank 现在 v6 为 0 条)。"""
    fake_net.update({f"{k}.json": v for k, v in SAMPLES.items()})
    fake_net["softbank.json"] = json.dumps(
        {"ipv4": [f"10.{i}.0.0/24" for i in range(100, 110)]}).encode()
    s = _make(tmp_path, samples={})
    s.download()
    assert s.last_partial_failure == []
