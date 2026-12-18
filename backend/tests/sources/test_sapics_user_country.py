"""sapics_user_country:sapics/ip-location-db user-country 子库(#1355)。

目录两文件(user-country-ipv4.csv / user-country-ipv6.csv),range 三列
CSV → CIDR 展开 → country_code 标量证据。全部用合成夹具,禁打真上游
(下载走 monkeypatch 的 download_file);守卫类测试用真实下限判坏体,
不打 patch(#557 私有名 patch 基线只能降,不新增)。
"""
import ipaddress
from pathlib import Path

import pytest

from ipdb._evidence import SCALAR_SLOTS
from ipdb._sources.sapics_user_country import (
    _FEEDS,
    SapicsUserCountrySource,
    _v4_int,
    _v6_int,
)

V4_FLOOR = 150_000    # 生产守卫下限(2026-12-18 快照 307,512 的一半)
V6_FLOOR = 149_571    # = 299,142 // 2(2026-12-18 快照)


def _v4_str(a: int) -> str:
    return f"{a >> 24 & 255}.{a >> 16 & 255}.{a >> 8 & 255}.{a & 255}"


def _v4_row(i: int) -> str:
    """第 i 个对齐 /24 段(从 10.0.0.0 起连续编号,跨 10.x/11.x/12.x…)。"""
    base = 10 * 2**24 + i * 256
    return f"{_v4_str(base)},{_v4_str(base + 255)},US"


def _v6_row(i: int) -> str:
    """第 i 个对齐 /48 段(每个 32 位 hextex 上限 ffff,so 第二组递进:
    2001:db8:k:<hex i>::/48)。"""
    g2 = f"{0xdb8 + i // 65536:x}"
    h = f"{i % 65536:x}"
    return (f"2001:{g2}:{h}::,"
            f"2001:{g2}:{h}:ffff:ffff:ffff:ffff:ffff,JP")


def _v4_fixture(n: int = V4_FLOOR) -> bytes:
    return "".join(_v4_row(i) + "\n" for i in range(n)).encode()


def _v6_fixture(n: int = V6_FLOOR) -> bytes:
    return "".join(_v6_row(i) + "\n" for i in range(n)).encode()


SAMPLES = {"user-country-ipv4.csv": _v4_fixture(),
           "user-country-ipv6.csv": _v6_fixture()}


def _make(tmp_path, samples=None):
    d = tmp_path / "sapics_user_country"
    d.mkdir()
    for fname, data in (SAMPLES if samples is None else samples).items():
        (d / fname).write_bytes(data)
    return SapicsUserCountrySource(tmp_path)


# ── 声明契约 ──

def test_metadata_declared_in_file():
    s = SapicsUserCountrySource(Path("/tmp"))
    assert s.name == "sapics_user_country"
    assert s.category == "geo_asn"
    assert s.fields == ("country_code",)
    assert "country_code" in SCALAR_SLOTS
    assert s.authoritative_for == ()     # 多证人投票轴,展示层不设权威(裁决 3)
    assert s.stale_days == 7
    assert s.reliability == 0.80         # 裁决 3 签核
    assert s.infra_noise_filter is False  # 只产网段的地理类源(#531 契约显式关)
    assert s.single_evidence is True
    # B 家族声明契约钉直链:目录源 = url None + 两条 release 直链逐字面钉住。
    assert s.url is None
    assert s.filename == "sapics_user_country"
    base = "https://github.com/sapics/ip-location-db/releases/download/latest"
    assert [f[1] for f in _FEEDS] == [
        f"{base}/user-country-ipv4.csv", f"{base}/user-country-ipv6.csv"]
    assert [f[0] for f in _FEEDS] == ["user-country-ipv4.csv",
                                      "user-country-ipv6.csv"]
    assert [f[2] for f in _FEEDS] == [V4_FLOOR, V6_FLOOR]


# ── harvest(三种 range 形)──

def test_harvest_aligned_nonaligned_and_v6(tmp_path):
    """对齐段走位运算展开,非对齐段走 summarize,v6 段照收;结果与
    ipaddress 展开逐位一致。"""
    rows = [
        "1.0.0.0,1.0.0.255,AU",                    # 对齐 /24
        "1.0.1.0,1.0.3.255,CN",                    # 对齐 /22
        "1.0.4.0,1.0.4.128,DE",                    # 非对齐 → 2 个 CIDR
        "2001:200::,2001:200:ffff:ffff:ffff:ffff:ffff:ffff,JP",  # 对齐 /48
    ]
    s = _make(tmp_path, {"user-country-ipv4.csv": "\n".join(rows[:3]).encode(),
                         "user-country-ipv6.csv": rows[3].encode()})
    got = {cidr: ev for cidr, ev in s.harvest()}
    expect = set()
    for r in rows[:3]:
        a, b, cc = r.split(",")
        for c in ipaddress.summarize_address_range(
                ipaddress.IPv4Address(a), ipaddress.IPv4Address(b)):
            expect.add((str(c), cc))
    expect.add(("2001:200::/32", "JP"))   # 2001:200:: → ffff… = /32(低 96 位零)
    assert {(ipaddress.ip_network(c), ev.country_code)
            for c, ev in got.items()} == {
        (ipaddress.ip_network(c), cc) for c, cc in expect}
    # 无重复键(串形全展开差异用网络对象比)
    assert {ipaddress.ip_network(c) for c in got} == {
        ipaddress.ip_network(c) for c, _ in expect}


def test_harvest_drops_bad_rows_with_count(tmp_path, caplog):
    """坏行(start>end / 不可解析 / 国家码非法 / ZZ 空值)跳过计数,不抛。"""
    rows = [
        "1.0.0.0,1.0.0.255,AU",
        "1.0.1.0,1.0.0.255,CN",        # start > end
        "not-an-ip,1.0.2.255,FR",      # 不可解析
        "1.0.3.0,1.0.3.255,usa",       # 国家码非法
        "1.0.4.0,1.0.4.255,ZZ",        # ZZ = 上游未知标记,当空丢弃
        "1.0.5.0,1.0.5.255,GB",
    ]
    s = _make(tmp_path, {"user-country-ipv4.csv": "\n".join(rows).encode(),
                         "user-country-ipv6.csv": b""})
    got = {cidr: ev for cidr, ev in s.harvest()}
    assert sorted(got) == ["1.0.0.0/24", "1.0.5.0/24"]
    assert got["1.0.0.0/24"].country_code == "AU"
    assert got["1.0.5.0/24"].country_code == "GB"
    assert any("skipped 4" in r.message for r in caplog.records)


def test_harvest_missing_v6_only_v4(tmp_path, caplog):
    """v6 文件缺失 → 只出 v4,不冒充覆盖(brief §3.2)。"""
    s = _make(tmp_path, samples={"user-country-ipv4.csv": _v4_fixture()})
    got = {cidr: ev for cidr, ev in s.harvest()}
    assert len(got) == V4_FLOOR
    assert any("user-country-ipv6" in r.message for r in caplog.records)


# ── rebuild / 查询面(端到端,含 v6)──

def test_rebuild_and_query_country_code(tmp_path):
    rows_v4 = ["1.0.0.0,1.0.0.255,AU", "1.0.1.0,1.0.3.255,CN"]
    rows_v6 = ["2001:200::,2001:200:ffff:ffff:ffff:ffff:ffff:ffff,JP"]
    s = _make(tmp_path, {"user-country-ipv4.csv": "\n".join(rows_v4).encode(),
                         "user-country-ipv6.csv": "\n".join(rows_v6).encode()})
    n = s.rebuild()
    assert n == 3                      # v4:1(/24)+1(/22)=2 段;v6 族另侧 1 段
    hit = s.query("1.0.0.5")
    assert hit and hit[0].get("country_code") == "AU"
    assert s.query("1.0.2.7")[0].get("country_code") == "CN"
    hit6 = s.query("2001:200::1")
    assert hit6 and hit6[0].get("country_code") == "JP"
    assert not s.query("8.8.8.8")
    # convention 7:关掉旧 reader,全新实例 load() 纯 mmap 语义,不重建
    s._reader.close()
    s2 = SapicsUserCountrySource(tmp_path)
    assert s2.load() == 3
    assert s2.query("1.0.0.5")[0].get("country_code") == "AU"
    s2._reader.close()


# ── 下载守卫(合成夹具,禁打真上游)──

@pytest.fixture()
def fake_net(monkeypatch):
    """download_file 换成内存投递:table[fname] → bytes | Exception。"""
    table = {}

    def _fake(url, dest, token=None, headers=None):
        fname = url.rsplit("/", 1)[-1]
        payload = table[fname]
        if isinstance(payload, Exception):
            raise payload
        dest.write_bytes(payload)

    monkeypatch.setattr(
        "ipdb._sources.sapics_user_country.download_file", _fake)
    return table


@pytest.mark.parametrize("badname,badbody,why", [
    ("user-country-ipv4.csv", b"", "空体"),
    ("user-country-ipv4.csv", b"<html>error</html>", "HTML 错误页"),
    ("user-country-ipv4.csv", _v4_fixture(V4_FLOOR - 1),
     "行数低于下限(149,999 < 150,000)"),
    ("user-country-ipv4.csv",
     _v4_fixture(V4_FLOOR - 1) + b"2001:200::,2001:200:ffff:ffff:ffff:ffff:ffff:ffff,JP\n",
     "v4 文件混入 v6 range(过下限闸、撞混族闸)"),
    ("user-country-ipv4.csv",
     _v4_fixture(V4_FLOOR - 1) + b"1.0.2.0,1.0.1.255,CN\n",
     "start > end(过下限闸、撞 range 闸)"),
    ("user-country-ipv4.csv",
     _v4_fixture(V4_FLOOR - 1) + b"not-an-ip,1.0.2.255,FR\n",
     "不可解析 range(过下限闸、撞 range 闸)"),
    ("user-country-ipv4.csv",
     _v4_fixture(V4_FLOOR - 1) + b"1.0.2.0,1.0.2.255,usa\n",
     "国家码非法(过下限闸、撞 CC 闸)"),
    ("user-country-ipv6.csv", b"1.0.0.0,1.0.0.255,AU\n" + _v6_fixture(V6_FLOOR - 1),
     "v6 文件混入 v4 range(过下限闸、撞混族闸)"),
])
def test_download_guard_rejects_and_keeps_old_file(
        tmp_path, fake_net, badname, badbody, why):
    """守卫各坏体逐文件拒绝,且旧文件原样保留(先放好文件再投坏体)。"""
    fake_net.update(dict(SAMPLES))
    s = _make(tmp_path)                        # 好文件已落地
    old = (s._path / badname).read_bytes()
    fake_net[badname] = badbody
    s.download()
    assert badname in s.last_partial_failure, why
    assert (s._path / badname).read_bytes() == old


def test_download_lands_both_files(tmp_path, fake_net):
    fake_net.update(dict(SAMPLES))
    s = _make(tmp_path, samples={})
    s.download()
    assert s.last_partial_failure == []
    for fname, data in SAMPLES.items():
        assert (s._path / fname).read_bytes() == data


def test_download_tolerates_single_file_failure(tmp_path, fake_net, caplog):
    fake_net.update(dict(SAMPLES))
    fake_net["user-country-ipv6.csv"] = RuntimeError("502 upstream")
    s = _make(tmp_path, samples={})
    s.download()
    assert s.last_partial_failure == ["user-country-ipv6.csv"]   # 单文件容忍
    assert "user-country-ipv6.csv" in s.last_partial_errors
    assert (s._path / "user-country-ipv6.csv").exists() is False  # 不落半份坏件
    assert (s._path / "user-country-ipv4.csv").exists()           # 另一文件照常落地
    assert any("user-country-ipv6" in r.message for r in caplog.records)


def test_download_all_failed_raises(tmp_path, fake_net):
    fake_net.update({k: RuntimeError("down") for k in SAMPLES})
    s = _make(tmp_path, samples={})
    with pytest.raises(RuntimeError, match="all sapics_user_country feeds failed"):
        s.download()
    assert sorted(s.last_partial_failure) == sorted(SAMPLES)


def test_download_retry_then_success_not_flagged(tmp_path, monkeypatch):
    """单文件传输第一次失败、经 with_retries 重试成功 → 不计入
    last_partial_failure(变异靶:download 去掉 with_retries 包裹时此用例红)。"""
    calls = []

    def _fake(url, dest, token=None, headers=None):
        calls.append(1)
        if "ipv4" in str(url) and len(calls) == 1:
            raise ConnectionResetError("reset")
        dest.write_bytes(SAMPLES[url.rsplit("/", 1)[-1]])

    monkeypatch.setattr("time.sleep", lambda s: None)
    monkeypatch.setattr(
        "ipdb._sources.sapics_user_country.download_file", _fake)
    s = _make(tmp_path, samples={})
    s.download()
    assert len(calls) == 3                      # 两文件各一次 + v4 重试一次
    assert s.last_partial_failure == []
    assert s.last_partial_errors == {}
    assert (s._path / "user-country-ipv4.csv").read_bytes() == SAMPLES["user-country-ipv4.csv"]
