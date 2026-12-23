"""sapics_origin_asn:sapics/ip-location-db origin-asn 子库(#1803)。

合并单文件(origin-asn.csv,v4+v6),range 四列 CSV → CIDR 展开 →
asn / as_name / ip_range 标量证据(iptoasn 的替身,#1677 调研)。
全部用合成夹具,禁打真上游(下载走 monkeypatch 的 download_file);
守卫类测试用真实下限判坏体,不打 patch(#557 私有名 patch 基线只能降,
不新增)。
"""
import csv
import io
import ipaddress
from pathlib import Path

import pytest

from ipdb._evidence import SCALAR_SLOTS
from ipdb._sources._textlines import FileLines
from ipdb._sources.sapics_origin_asn import SapicsOriginAsnSource


def _lines(tmp_path, text: str) -> FileLines:
    """守卫直调测试的行序列包装(#1865 第③步 A3 起 validate_content
    收 FileLines;真下载路径由 download 用例覆盖)。"""
    f = tmp_path / "body.csv"
    f.write_text(text, encoding="utf-8")
    return FileLines(f)

ROW_FLOOR = 288_638    # 生产守卫下限(2026-12-22 快照 577,277 行的一半)


def _v4_str(a: int) -> str:
    return f"{a >> 24 & 255}.{a >> 16 & 255}.{a >> 8 & 255}.{a & 255}"


def _v4_row(i: int) -> str:
    """第 i 个对齐 /24 段(从 10.0.0.0 起连续编号)。"""
    base = 10 * 2**24 + i * 256
    return f"{_v4_str(base)},{_v4_str(base + 255)},64512,Org {i}"


def _v6_row(i: int) -> str:
    """第 i 个对齐 /48 段(2001:db8:<h1>:<h2>::/48;两段十六进制拆位,
    夹具要盖到快照量级的 128,920 行,单段 4 位十六进制只有 65,536 个)。"""
    h1, h2 = i >> 16, i & 0xFFFF
    start = f"2001:db8:{h1:x}:{h2:x}::"
    # end 不用 :: 拼接(「0:0::ffff:…」inet_pton 判非法,:: 必须 ≥1 组)
    end = f"2001:db8:{h1:x}:{h2:x}:ffff:ffff:ffff:ffff"
    return f"{start},{end},64513,Org6 {i}"


def _fixture(n: int = ROW_FLOOR) -> bytes:
    """n 行夹具:v6 行数按快照口径给足(生产 v6 族下限 = 64,460,见源
    文件 _V6_ROW_FLOOR;总量够下限的夹具必须同时够 v6 族下限才放行,
    P2-1 review-1816-r2)。n 不足 v4 下限 + v6 下限时 v6 行为零散、
    总量闸先红,坏体用例不受影响。"""
    v6 = min(128_920, max(0, n - 224_178))
    body = "".join(_v4_row(i) + "\n" for i in range(n - v6))
    body += "".join(_v6_row(i) + "\n" for i in range(v6))
    return body.encode()


def _make(tmp_path, data: bytes | None = None):
    (tmp_path / "sapics_origin_asn.csv").write_bytes(
        _fixture() if data is None else data)
    return SapicsOriginAsnSource(tmp_path)


# ── 声明契约 ──

def test_metadata_declared_in_file():
    s = SapicsOriginAsnSource(Path("/tmp"))
    assert s.name == "sapics_origin_asn"
    assert s.category == "geo_asn"
    assert s.fields == ("asn", "as_name", "ip_range")
    for f in s.fields:
        assert f in SCALAR_SLOTS
    # 照 iptoasn 声明口径:多证人投票轴(asn/as_name 池内 ipinfo_lite /
    # netapi / dataplane / mirage_feed 同投),展示层不设权威
    assert s.authoritative_for == ()
    assert s.stale_days == 3             # 日更上游(2026-12-22 commit 链实测)
    assert s.reliability == 0.60         # SOURCE-ADMISSION §1.4 新源起始档(例外提 0.90 待人裁)
    assert s.infra_noise_filter is False  # 只产网段的地理类源(#531 契约显式关)
    assert s.single_evidence is True     # 57 万段级 geo 大源流式惯例
    assert s.data_license == "PDDL-1.0"
    assert s.attribution == {"name": "sapics/ip-location-db",
                             "url": "https://github.com/sapics/ip-location-db"}
    # 单文件直链逐字面钉住(release latest 滚动 tag)
    assert s.url == ("https://github.com/sapics/ip-location-db/releases/"
                     "download/latest/origin-asn.csv")
    assert s.filename == "sapics_origin_asn.csv"


# ── harvest(三种 range 形 + csv 引号)──

def test_harvest_aligned_nonaligned_and_v6(tmp_path):
    """对齐段走位运算展开,非对齐段走 summarize,v6 段照收;结果与
    ipaddress 展开逐位一致。"""
    rows = [
        "1.0.0.0,1.0.0.255,13335,Cloudflare",        # 对齐 /24
        "1.0.1.0,1.0.3.255,38803,Gtelecom",          # 对齐 /22
        "1.0.4.0,1.0.4.128,2519,ARTERIA",            # 非对齐 → 2 个 CIDR
        "2001:200::,2001:200:ffff:ffff:ffff:ffff:ffff:ffff,23969,TOT",
    ]
    s = _make(tmp_path, ("\n".join(rows) + "\n").encode())
    got = {cidr: ev for cidr, ev in s.harvest()}
    expect = set()
    for r in rows:
        a, b, asn, org = r.split(",")
        cls = (ipaddress.IPv6Address if ":" in a else ipaddress.IPv4Address)
        for c in ipaddress.summarize_address_range(cls(a), cls(b)):
            expect.add((str(c), int(asn), org))
    assert {(ipaddress.ip_network(c), ev.asn, ev.as_name)
            for c, ev in got.items()} == {
        (ipaddress.ip_network(c), asn, org) for c, asn, org in expect}


def test_harvest_quoted_as_name_keeps_comma(tmp_path):
    """csv 引号字段(as_name 含逗号)不被 naive split 拆碎。"""
    s = _make(tmp_path,
              b'1.0.0.0,1.0.0.255,13335,"Cloudflare, Inc."\n')
    rows = list(s.harvest())
    assert len(rows) == 1
    assert rows[0][1].as_name == "Cloudflare, Inc."


def test_harvest_drops_bad_rows_with_count(tmp_path, caplog):
    """坏行(start>end / 不可解析 / asn 非数字 / asn=0 / 列数不足)跳过
    计数,不抛。"""
    rows = [
        "1.0.0.0,1.0.0.255,13335,Cloudflare",
        "1.0.1.0,1.0.0.255,38803,Bad range",     # start > end
        "not-an-ip,1.0.2.255,2519,Bad start",    # 不可解析
        "1.0.3.0,1.0.3.255,not-an-asn,Bad asn",  # asn 非数字
        "1.0.4.0,1.0.4.255,0,AS zero",           # asn=0(保留段,同 iptoasn)
        "1.0.5.0,1.0.5.255,23969",               # 只 3 列 → 不足
        "1.0.8.0,2001:200::,23969,Mixed",        # 混族对 → 两端都解不动
        "1.0.6.0,1.0.6.255,18144,",              # as_name 空 → None,保留
        "1.0.7.0,1.0.7.255,23974,Good",
    ]
    s = _make(tmp_path, ("\n".join(rows) + "\n").encode())
    got = {cidr: ev for cidr, ev in s.harvest()}
    assert sorted(got) == ["1.0.0.0/24", "1.0.6.0/24", "1.0.7.0/24"]
    assert got["1.0.6.0/24"].as_name is None
    assert got["1.0.7.0/24"].as_name == "Good"
    assert any("skipped 6" in r.message for r in caplog.records)


def test_harvest_missing_file_yields_nothing(tmp_path):
    """原始件缺失 → 空 harvest,不抛(rebuild 侧另有护栏)。"""
    s = SapicsOriginAsnSource(tmp_path)
    assert list(s.harvest()) == []


# ── rebuild / 查询面(端到端,含 v6)──

def test_rebuild_and_query_asn(tmp_path):
    rows = [
        "1.0.0.0,1.0.0.255,13335,Cloudflare",
        "1.0.1.0,1.0.3.255,38803,Gtelecom",
        "2001:200::,2001:200:ffff:ffff:ffff:ffff:ffff:ffff,23969,TOT",
    ]
    s = _make(tmp_path, ("\n".join(rows) + "\n").encode())
    n = s.rebuild()
    assert n == 3                      # v4:/24 + /22 = 2 段;v6 族 1 段
    hit = s.query("1.0.0.5")
    assert hit and hit[0].get("asn") == 13335
    assert hit[0].get("as_name") == "Cloudflare"
    assert hit[0].get("ip_range") == "1.0.0.0/24"
    assert s.query("1.0.2.7")[0].get("asn") == 38803
    hit6 = s.query("2001:200::1")
    assert hit6 and hit6[0].get("asn") == 23969
    assert not s.query("8.8.8.8")
    # convention 7:关掉旧 reader,全新实例 load() 纯 mmap 语义,不重建
    s._reader.close()
    s2 = SapicsOriginAsnSource(tmp_path)
    assert s2.load() == 3
    assert s2.query("1.0.0.5")[0].get("asn") == 13335
    s2._reader.close()


# ── 下载守卫(合成夹具,禁打真上游)──

@pytest.fixture()
def fake_net(monkeypatch):
    """基类 download 的 download_file 换成内存投递:table[url] → bytes |
    Exception。download_file 是公开名,不计 #557 私有名 patch 基线。"""
    table = {}

    def _fake(url, dest, token=None, headers=None, **kw):
        payload = table[url]
        if isinstance(payload, Exception):
            raise payload
        # 复刻真 download_file 的语义:写 scratch,validate 钩子过才原子
        # 换位;拒收时 scratch 被调用方清、旧文件字节不动
        scratch = dest.with_suffix(dest.suffix + ".dl")
        scratch.write_bytes(payload)
        try:
            validate = kw.get("validate")
            if validate is not None:
                validate(scratch)
            scratch.replace(dest)
        finally:
            scratch.unlink(missing_ok=True)

    monkeypatch.setattr(
        "ipdb._source_base.download_file", _fake)
    return table


URL = ("https://github.com/sapics/ip-location-db/releases/"
       "download/latest/origin-asn.csv")


def test_download_good_body_lands(fake_net, tmp_path):
    fake_net[URL] = _fixture(ROW_FLOOR)
    s = SapicsOriginAsnSource(tmp_path)
    s.download()
    assert (tmp_path / "sapics_origin_asn.csv").read_bytes() == fake_net[URL]


def test_validate_content_accepts_real_shape(tmp_path):
    """守卫放行真实形状:全量下限夹具 + v4/v6 混族、引号 org、空 org
    混在同份单文件里(守卫不设混族闸,合并单文件本身就是混族)。"""
    s = SapicsOriginAsnSource(tmp_path)
    extra = "\n".join([
        "2001:200::,2001:200:ffff:ffff:ffff:ffff:ffff:ffff,23969,TOT",
        '9.9.9.0,9.9.9.255,19281,"Quad9, org"',
        "8.8.8.0,8.8.8.255,15169,",
    ]) + "\n"
    assert s.validate_content(_lines(tmp_path, _fixture().decode() + extra)) is None


def test_validate_content_shrink_guard_rejects_half_loss(tmp_path):
    """缩水守卫(P2-4,offensive_agency 同式):旧文件在场时,新合形
    行数 × 2 < 旧行数 → 拒收;只拦 ≥ 50% 的总量缩水,「丢掉整个 v6
    部分」的形态不归它管、由 v6 族下限另行关掉(下一测试)。旧行数取
    快照同量级(577,277 行),新行数恰好贴下限 288,638:过下限闸、
    撞缩水闸。"""
    s = _make(tmp_path, _fixture(577_277))
    reason = s.validate_content(_lines(tmp_path, _fixture().decode()))
    assert reason is not None and "shrink guard" in reason
    # 多一行就过:2 × 288,639 = 577,278 ≥ 577,277,缩水闸不再触发
    ok = _fixture().decode() + _v4_row(ROW_FLOOR) + "\n"
    assert s.validate_content(_lines(tmp_path, ok)) is None


def test_validate_content_rejects_total_v6_loss(tmp_path):
    """P2-1(review-1816-r2)证红后守卫:丢掉整个 v6 部分(v6 占快照
    128,920/577,277 ≈ 22% 行)——总量 448,357 过全量下限 288,638、
    2 × 448,357 ≥ 577,277 过缩水闸,只钉总量时放行(改前证红);靠
    v6 族下限(快照 v6 行数 128,920 的一半 = 64,460)拒收。"""
    s = _make(tmp_path, _fixture(577_277))
    v4_only = "".join(_v4_row(i) + "\n" for i in range(448_357))
    reason = s.validate_content(_lines(tmp_path, v4_only))
    assert reason is not None and "v6 side" in reason


def test_unicode_digit_asn_is_bad_row(tmp_path):
    """"²".isdigit() 为真而 int("²") 抛 ValueError — isascii() 闸必须
    把它挡成坏行而不是炸掉整次重建(P2-5)。"""
    body = (b"1.0.0.0,1.0.0.255,\xc2\xb2,Bad\n"
            b"1.0.1.0,1.0.1.255,13335,Cloudflare\n")
    s = _make(tmp_path, body)
    rows = list(s.harvest())
    assert [(r[1].asn, r[1].as_name) for r in rows] == [(13335, "Cloudflare")]
    # 守卫同口径:含 Unicode 数字 asn 的行不计入合形行数
    guarded = _fixture(ROW_FLOOR - 1).decode() + "1.0.2.0,1.0.2.255,²,Bad\n"
    assert s.validate_content(_lines(tmp_path, guarded)) is not None


@pytest.mark.parametrize("badbody,why", [
    (b"", "空体"),
    (b"<html>error</html>", "HTML 错误页"),
    (_fixture(ROW_FLOOR - 1), "行数低于下限(288,637 < 288,638)"),
    (b"1.0.0.0,1.0.0.255,13335,Cloudflare\n", "远低于下限的合形行"),
    (_fixture(ROW_FLOOR - 1) + b"1.0.2.0,1.0.1.255,13335,Bad\n",
     "start > end(过下限闸、撞 range 闸)"),
    (_fixture(ROW_FLOOR - 1) + b"not-an-ip,1.0.2.255,13335,Bad\n",
     "不可解析 range(过下限闸、撞 range 闸)"),
    (_fixture(ROW_FLOOR - 1) + b"1.0.2.0,1.0.2.255,x,Bad\n",
     "asn 非数字(过下限闸、撞 asn 闸)"),
])
def test_download_rejects_bad_body_keeps_old(fake_net, tmp_path,
                                             badbody, why):
    """坏体拒收(基类 RuntimeError),旧文件字节不动(#1164 契约)。"""
    prior = tmp_path / "sapics_origin_asn.csv"
    prior.write_bytes(b"1.9.9.0,1.9.9.255,13335,Prior\n")
    fake_net[URL] = badbody
    s = SapicsOriginAsnSource(tmp_path)
    with pytest.raises(RuntimeError):
        s.download()
    assert prior.read_bytes() == b"1.9.9.0,1.9.9.255,13335,Prior\n"
