"""jp_mobile_carriers:日本四大运营商移动网段(#1178,2026-12-18)。

四家 raw JSON(docomo/au/softbank/rakuten),顶层 ipv4/ipv6 CIDR 数组;
运营商身份靠「从哪个文件读的」进 native_types。全部用合成夹具,
禁打真上游(下载走 monkeypatch 的 download_file)。
"""
import json

import pytest

from ipdb._evidence import ASSET_SLOTS, Evidence
from pathlib import Path

from ipdb._sources.jp_mobile_carriers import JpMobileCarriersSource


def _carrier_doc(v4, v6=()):
    return json.dumps({"ipv4": list(v4), "ipv6": list(v6)}).encode("utf-8")


# 合成网段(文档示例 RFC1918 面,非上游真实数据)
# 段数须过各家下载守卫下限(50/10/100/10),合成数据按此放量
DOCOMO = _carrier_doc([f"10.0.{i}.0/24" for i in range(50)],
                      ["2001:db8::/48"])
AU = _carrier_doc([f"10.1.{i}.0/24" for i in range(10)], ["2001:db8:1::/48"])
SOFTBANK = _carrier_doc([f"10.{i}.0.0/24" for i in range(100, 200)])
RAKUTEN = _carrier_doc([f"10.200.{i}.0/24" for i in range(10)])

SAMPLES = {
    "docomo": DOCOMO, "au": AU, "softbank": SOFTBANK, "rakuten": RAKUTEN,
}


def _make(tmp_path, samples=None):
    d = tmp_path / "jp_mobile_carriers"
    d.mkdir()
    for carrier, data in (SAMPLES if samples is None else samples).items():
        (d / f"{carrier}.json").write_bytes(data)
    return JpMobileCarriersSource(tmp_path)


# ── 声明契约 ──

def test_metadata_declared_in_file():
    s = JpMobileCarriersSource(Path("/tmp"))
    assert s.name == "jp_mobile_carriers"
    assert s.category == "asset"
    assert s.fields == ("is_mobile",)
    assert s.authoritative_for == ("is_mobile",)
    assert s.stale_days == 400
    assert s.reliability == 0.8
    assert s.infra_noise_filter is False
    assert "is_mobile" in ASSET_SLOTS


# ── harvest ──

def test_harvest_yields_carrier_native_types(tmp_path):
    s = _make(tmp_path)
    got = {cidr: ev for cidr, ev in s.harvest()}
    assert "10.0.0.0/24" in got and "2001:db8::/48" in got     # v4+v6 都收
    ev = got["10.0.0.0/24"]
    assert isinstance(ev, Evidence)
    assert ev.is_mobile is True
    assert ev.verdict == ""                                    # 弃权拼写(R17A-1)
    assert ev.native_types == {"is_mobile": "docomo"}
    assert got["10.1.0.0/24"].native_types == {"is_mobile": "au"}
    assert got["10.200.0.0/24"].native_types == {"is_mobile": "rakuten"}


def test_harvest_skips_invalid_cidrs_with_warning(tmp_path, caplog):
    d = dict(SAMPLES)
    d["au"] = _carrier_doc([f"10.1.{i}.0/24" for i in range(9)]
                           + ["not-a-cidr", "10.1.9.0/24"])
    s = _make(tmp_path, d)
    got = {cidr for cidr, _ev in s.harvest()}
    assert "10.1.1.0/24" in got and "not-a-cidr" not in got    # 宁少算:非法跳过
    assert any("invalid CIDR" in r.message for r in caplog.records)


def test_harvest_missing_intermediate_skipped(tmp_path, caplog):
    d = dict(SAMPLES)
    del d["rakuten"]
    s = _make(tmp_path, d)
    got = {cidr for cidr, _ev in s.harvest()}
    assert "10.200.0.0/24" not in got                          # 缺家容忍
    assert any("rakuten" in r.message for r in caplog.records)


# ── rebuild / 查询面 ──

def test_rebuild_and_query_hit_is_mobile(tmp_path):
    s = _make(tmp_path)
    n = s.rebuild()
    assert n == 170                              # v4 计 50+10+100+10;v6 族由 commit_dual_family 另侧计数
    assert s.health().covered_v6_nets >= 2
    hit = s.query("10.0.0.5")
    assert hit and hit[0].get("is_mobile") is True
    assert hit[0].get("verdict") == ""                         # 资产位不指控
    assert hit[0].get("_native_types", {}).get("is_mobile") == "docomo"
    assert s.query("10.150.0.1")[0].get("is_mobile") is True
    assert not s.query("8.8.8.8")


def test_v6_query_hits(tmp_path):
    s = _make(tmp_path)
    s.rebuild()
    hit = s.query("2001:db8::1")
    assert hit and hit[0].get("is_mobile") is True
    assert hit[0].get("_native_types", {}).get("is_mobile") == "docomo"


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


def test_download_lands_all_carriers(tmp_path, fake_net):
    fake_net.update({f"{k}.json": v for k, v in SAMPLES.items()})
    s = _make(tmp_path, samples={})
    s.download()
    assert s.last_partial_failure == []
    for carrier, data in SAMPLES.items():
        assert (s._path / f"{carrier}.json").read_bytes() == data


def test_download_tolerates_single_carrier_failure(tmp_path, fake_net, caplog):
    fake_net.update({f"{k}.json": v for k, v in SAMPLES.items()})
    fake_net["softbank.json"] = RuntimeError("502 upstream")
    s = _make(tmp_path, samples={})
    s.download()
    assert s.last_partial_failure == ["softbank"]              # 逐家容忍
    assert (s._path / "softbank.json").exists() is False       # 不落半份坏件
    assert (s._path / "docomo.json").exists()                  # 其余三家照常落地


def test_download_all_failed_raises(tmp_path, fake_net):
    fake_net.update({f"{k}.json": RuntimeError("down") for k in SAMPLES})
    s = _make(tmp_path, samples={})
    with pytest.raises(RuntimeError, match="all jp_mobile_carriers feeds failed"):
        s.download()
    assert sorted(s.last_partial_failure) == sorted(SAMPLES)


def test_download_rejects_shape_drift(tmp_path, fake_net):
    fake_net.update({f"{k}.json": v for k, v in SAMPLES.items()})
    fake_net["au.json"] = json.dumps(
        {"ipv4": ["10.1.0.0/24"]}).encode("utf-8")             # 缺 ipv6 键
    s = _make(tmp_path, samples={})
    s.download()
    assert s.last_partial_failure == ["au"]                    # 形状漂移 = 家级失败


def test_download_rejects_shrinkage_below_floor(tmp_path, fake_net):
    fake_net.update({f"{k}.json": v for k, v in SAMPLES.items()})
    fake_net["docomo.json"] = _carrier_doc(["10.0.0.0/24"])    # 1 段 < 50 下限
    s = _make(tmp_path, samples={})
    s.download()
    assert s.last_partial_failure == ["docomo"]


def test_download_unknown_json_not_landed(tmp_path, fake_net):
    fake_net.update({f"{k}.json": v for k, v in SAMPLES.items()})
    fake_net["rakuten.json"] = b"<html>rate limited</html>"
    s = _make(tmp_path, samples={})
    s.download()
    assert s.last_partial_failure == ["rakuten"]               # 200-OK 错误体不落地
