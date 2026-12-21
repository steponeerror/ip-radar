"""jp_mobile_carriers:日本四大运营商移动网段(#1178,2026-12-18)。

四家 raw JSON(docomo/au/softbank/rakuten),顶层 ipv4/ipv6 CIDR 数组;
运营商身份靠「从哪个文件读的」→ carrier 显示名陈述 + native_types。
全部用合成夹具,禁打真上游(下载走 monkeypatch 的 download_file)。
"""
import json
from pathlib import Path

import pytest

from ipdb._evidence import ASSET_SLOTS, Evidence
from ipdb._sources.jp_mobile_carriers import JpMobileCarriersSource


def _carrier_doc(v4, v6=()):
    return json.dumps({"ipv4": list(v4), "ipv6": list(v6)}).encode("utf-8")


DISPLAY = {"docomo": "NTT docomo", "au": "au",
           "softbank": "SoftBank", "rakuten": "Rakuten Mobile"}

# 合成网段(文档示例 RFC1918 面,非上游真实数据),段数按生产下限放量
# (docomo 50 / au 15 / softbank 360 / rakuten 20,合计 445 ≥ 全表 v4 下限
# 400);守卫类测试用真实下限判坏体(1 段 < au 下限 15),不打 patch
# (#557 私有名 patch 基线只能降,不新增)。
DOCOMO = _carrier_doc([f"10.0.{i}.0/24" for i in range(50)],
                      ["2001:db8::/48"])
AU = _carrier_doc([f"10.1.{i}.0/24" for i in range(15)], ["2001:db8:1::/48"])
SOFTBANK = _carrier_doc(
    [f"172.{16 + i // 256}.{i % 256}.0/24" for i in range(360)])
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


# ── 声明契约 ──

def test_metadata_declared_in_file():
    s = JpMobileCarriersSource(Path("/tmp"))
    assert s.name == "jp_mobile_carriers"
    assert s.category == "asset"
    assert s.fields == ("is_mobile", "carrier")
    assert s.authoritative_for == ()          # 只提示不评分(vps_geofeeds 同口径)
    assert s.stale_days == 28                 # 「漏两轮」(#1747,2026-12-21 所有者裁「按推荐」;原 400 档见模块头注)
    assert s.content_stall_days == 720        # 容忍窗口(#1747,2026-12-21 所有者裁「按推荐」;design-1747 §3.2(a))
    assert s.refresh_period_h == 336
    assert s.reliability == 0.85
    assert s.infra_noise_filter is False
    assert "is_mobile" in ASSET_SLOTS
    # B 家族声明契约钉直链(写错要到生产才发现):单源多端点 = url None +
    # filename 目录 + 四条 raw 直链逐字面钉住。
    assert s.url is None
    assert s.filename == "jp_mobile_carriers"
    from ipdb._sources.jp_mobile_carriers import _FEEDS, _RAW_BASE
    # 评审 N-3:把主机与路径钉死,仓库或分支写错时下面按 _RAW_BASE 拼的断言才会红
    assert _RAW_BASE == ("https://raw.githubusercontent.com/"
                         "chromsh/japan-mobile-career-ip-address/main/data")
    assert [f[3] for f in _FEEDS] == [
        f"{_RAW_BASE}/docomo.json", f"{_RAW_BASE}/au.json",
        f"{_RAW_BASE}/softbank.json", f"{_RAW_BASE}/rakuten.json"]


# ── harvest ──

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
    assert got["172.16.50.0/24"].carrier == "SoftBank"
    assert got["10.200.0.0/24"].native_types == {"is_mobile": "Rakuten Mobile"}


def test_harvest_total_below_floor_raises(tmp_path):
    d = {k: v for k, v in SAMPLES.items() if k == "au"}         # 仅 au 15 段 < 400
    s = _make(tmp_path, d)
    with pytest.raises(RuntimeError, match="<400"):
        list(s.harvest())                                       # 合计低于下限,拒绝重建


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


# ── rebuild / 查询面(端到端,含 v6)──

def test_rebuild_and_query_hit_is_mobile(tmp_path):
    s = _make(tmp_path)
    n = s.rebuild()
    assert n == 445                              # v4 计 50+15+360+20;v6 族由 commit_dual_family 另侧计数
    assert s.health().covered_v6_nets >= 2
    hit = s.query("10.0.0.5")
    assert hit and hit[0].get("is_mobile") is True
    assert hit[0].get("carrier") == "NTT docomo"               # carrier 陈述入 attributes
    assert hit[0].get("verdict") == ""                         # 资产位不指控
    assert hit[0].get("_native_types", {}).get("is_mobile") == "NTT docomo"
    assert s.query("172.16.50.1")[0].get("is_mobile") is True
    assert not s.query("8.8.8.8")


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


def test_download_lands_all_carriers(tmp_path, fake_net):
    fake_net.update({f"{k}.json": v for k, v in SAMPLES.items()})
    s = _make(tmp_path, samples={})
    s.download()
    assert s.last_partial_failure == []
    for carrier, data in SAMPLES.items():
        assert (s._path / f"{carrier}.json").read_bytes() == data


@pytest.mark.parametrize("badname,badbody,why", [
    ("au.json", b"{not json", "坏 JSON"),
    ("au.json", json.dumps(["ipv4"]).encode(), "非 JSON 对象"),
    ("au.json", json.dumps({"ipv6": []}).encode(), "缺 ipv4 键"),
    ("au.json", json.dumps({"ipv4": [], "ipv6": []}).encode(), "ipv4 空列表"),
    ("au.json", _carrier_doc(
        [f"10.1.{i}.0/24" for i in range(15)] + ["not-a-cidr"]),
     "非 CIDR 字符串(15 合法段 + 1 坏元素,过下限闸、撞 CIDR 闸)"),
    ("au.json", _carrier_doc(
        [f"10.1.{i}.0/24" for i in range(15)] + ["2001:db8::/48"]),
     "v4 列表混入 v6(过下限闸、撞混族闸)"),
    ("au.json", json.dumps(
        {"ipv4": [f"10.1.{i}.0/24" for i in range(15)],
         "ipv6": ["2001:db8::/48", "10.1.1.0/24"]}).encode(),
     "v6 列表混入 v4(过下限闸、撞混族闸)"),
    ("au.json", _carrier_doc(["10.1.0.0/24"]), "段数低于下限(1 < au 下限 15)"),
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


def test_download_retry_then_success_not_flagged(tmp_path, monkeypatch):
    """P2-2(#1374 评审):单家传输第一次失败(可重试判据)、经 with_retries
    重试成功 → 不计入 last_partial_failure(cn_isp 同式;变异靶:download
    去掉 with_retries 包裹时此用例红——只调一次、直拉即摊)。"""
    calls = []

    def _fake(url, dest, token=None, headers=None):
        calls.append(1)
        if "docomo" in str(url) and len(calls) == 1:
            raise ConnectionResetError("reset")
        dest.write_bytes(SAMPLES[url.rsplit("/", 1)[-1][:-5]])  # 剩 .json 去后缀 = 键

    monkeypatch.setattr("time.sleep", lambda s: None)
    monkeypatch.setattr(
        "ipdb._sources.jp_mobile_carriers.download_file", _fake)
    s = _make(tmp_path, samples={})
    s.download()
    assert len(calls) == 5                      # 四家各一次 + docomo 重试一次
    assert s.last_partial_failure == []
    assert s.last_partial_errors == {}          # 重试成功不记错误(只记一次失败的面)
    assert (s._path / "docomo.json").read_bytes() == SAMPLES["docomo"]


def test_download_softbank_empty_v6_ok(tmp_path, fake_net):
    """ipv6 可缺、可为空列表(softbank 现在 v6 为 0 条)。"""
    fake_net.update({f"{k}.json": v for k, v in SAMPLES.items()})
    fake_net["softbank.json"] = json.dumps(
        {"ipv4": [f"10.{i // 256}.{i % 256}.0/24" for i in range(260)]}).encode()
    s = _make(tmp_path, samples={})
    s.download()
    assert s.last_partial_failure == []
