"""rir_org 源测试(#949 票 2+3:注册局登记组织名,只产 org_name,四条腿
RIPE/AFRINIC/APNIC/ARIN)。设计稿:docs/reports/2026-12-06-day-batch/
data-sources/rir-org-design.md §3(互斥准入)/ §5(守卫)。"""
import gzip
import json
from pathlib import Path

import pytest

from ipdb._sources import rir_org
from ipdb._sources._lmdb import representative_record
from ipdb._sources.rir_org import RirOrgSource


# ── 夹具 ──────────────────────────────────────────────────────────────

_RIPE_DB = """\
inetnum:        145.20.0.0 - 145.20.0.255
netname:        ORG-RESOLVABLE-NET
org:            ORG-A1-RIPE

inetnum:        145.21.0.0 - 145.21.0.255
netname:        COMPLEMENT-DROPPED-NET
org:            ORG-B1-RIPE
abuse-c:        AC1-RIPE

inetnum:        145.22.0.0 - 145.22.0.255
netname:        ORG-DANGLING-NET
org:            ORG-GHOST-RIPE

inetnum:        145.23.0.0 - 145.23.0.255
netname:        ABUSE-C-DANGLING-NET
org:            ORG-A1-RIPE
abuse-c:        NOBODY-RIPE

inetnum:        0.0.0.0 - 255.255.255.255
netname:        IANA-V4-DEFAULT
org:            ORG-IANA-RIPE

inet6num:       ::/0
netname:        IANA-V6-DEFAULT
org:            ORG-IANA-RIPE

inet6num:       2001:db8:aa::/48
netname:        V6-NET
org:            ORG-A1-RIPE

inetnum:        41.0.0.0 - 41.255.255.255
netname:        REGISTRY-OWNED-V4
org:            ORG-IANA-RIPE

inet6num:       2a00::/11
netname:        REGISTRY-OWNED-V6
org:            ORG-IANA-RIPE

organisation:   ORG-A1-RIPE
org-name:       Example Telecom BV

organisation:   ORG-B1-RIPE
org-name:       Has Abuse Desk Ltd

organisation:   ORG-IANA-RIPE
org-name:       Internet Assigned Numbers Authority

role:           Abuse Role One
nic-hdl:        AC1-RIPE
abuse-mailbox:  abuse@ripe.example
"""

_AFRINIC_DB = """\
inetnum:        196.10.0.0 - 196.10.0.255
netname:        AFR-ORG-NET
org:            ORG-A2-AFRINIC

inet6num:       2c0f:faa::/32
netname:        AFR-V6-NET
org:            ORG-A2-AFRINIC

organisation:   ORG-A2-AFRINIC
org-name:       AFR Registry Org
"""

# APNIC 腿:rir_abuse 没有 APNIC 腿(#944 守卫撤回),互斥判定不做——
# 本行带可解 abuse-c(RIPE 腿同形 145.21 被互斥准入排除),APNIC 腿照收。
_APNIC_INETNUM = """\
inetnum:        1.2.3.0 - 1.2.3.255
netname:        APNIC-ORG-NET
org:            ORG-A3-APNIC
abuse-c:        MASKED-AP

role:           Masked Role
nic-hdl:        MASKED-AP
abuse-mailbox:  noone@apnic.example
"""

_APNIC_INET6NUM = """\
inet6num:       2001:db8:11::/48
netname:        APNIC-V6-NET
org:            ORG-A3-APNIC
"""

_APNIC_ORGANISATION = """\
organisation:   ORG-A3-APNIC
org-name:       Asia Pacific Example Org
"""

_ARIN_CSV = (
    "Org Name,Org Handle,Network Handle,Start IP,End IP,Status\n"
    "Example ARIN Org,ARIN-ORG,NET-1,001.178.000.000,001.178.000.255,ASSIGNED\n"
    "V6 Org,ARIN-V6,NET6,2001:db8:ab::,2001:db8:ab:ffff:ffff:ffff:ffff:ffff,ASSIGNED\n"
)

# 四腿全收的键:v4 6(ripe×3 含 ❓5 /8 + afrinic×1 + apnic×1 + arin×1)
# / v6 5(ripe×2 含 ❓5 /11 + afrinic×1 + apnic×1 + arin×1)
_EXPECTED_V4 = 6
_EXPECTED_V6 = 5


def _write_raw(tmp_path: Path, payloads: dict[str, str]) -> Path:
    """键 = 腿名(_URLS 口径);文件名经 rir_org._FILES 派生。"""
    d = tmp_path / "rir_org"
    d.mkdir(exist_ok=True)
    for leg, text in payloads.items():
        fname = rir_org._FILES[leg]
        if fname.endswith(".csv"):
            (d / fname).write_text(text, encoding="utf-8")
        else:
            with gzip.open(d / fname, "wt", encoding="utf-8") as f:
                f.write(text)
    return d


_ALL_PAYLOADS = {
    "ripe": _RIPE_DB,
    "afrinic": _AFRINIC_DB,
    "apnic_inetnum": _APNIC_INETNUM,
    "apnic_inet6num": _APNIC_INET6NUM,
    "apnic_organisation": _APNIC_ORGANISATION,
    "arin": _ARIN_CSV,
}


def _write_source(tmp_path: Path) -> RirOrgSource:
    _write_raw(tmp_path, _ALL_PAYLOADS)
    return RirOrgSource(data_dir=tmp_path)


# ── harvest / rebuild / query ─────────────────────────────────────────


def test_rebuild_count_and_query_shapes(tmp_path):
    """四腿键数 + 逐腿查询形状:org_name 上槽、verdict 弃权、registry 标注。"""
    src = _write_source(tmp_path)
    assert src.rebuild() == _EXPECTED_V4
    assert src.health().record_count == _EXPECTED_V4
    assert src._count6 == _EXPECTED_V6

    def org(ip):
        # #575 步 2:代表记录帮手取证据 dict(不相交库返回 [dict]、嵌套
        # 库返回 [[dict,…]],帮手两种形状统一)
        return representative_record(src.query(ip))

    assert org("145.20.0.5")["org_name"] == "Example Telecom BV"
    assert org("145.20.0.5")["verdict"] == ""       # 弃权拼写(R17A-1 同族)
    assert org("145.20.0.5")["extra"]["registry"] == "ripe"
    assert org("196.10.0.9")["org_name"] == "AFR Registry Org"
    assert org("196.10.0.9")["extra"]["registry"] == "afrinic"
    assert org("1.2.3.1")["org_name"] == "Asia Pacific Example Org"
    assert org("1.2.3.1")["extra"]["registry"] == "apnic"
    assert org("2001:db8:ab::1")["org_name"] == "V6 Org"
    assert org("2001:db8:ab::1")["extra"]["registry"] == "arin"
    src._reader.close()
    src._reader6.close()


def test_complement_rule_ripe_leg(tmp_path):
    """互斥准入(设计稿 §3):RIPE/AFRINIC 腿只收「带组织名且 rir_abuse
    不会收」的行——abuse-c 解得出邮箱 → 同源重复计票,不收;无 abuse-c
    或 abuse-c 悬空 → 收;org 引用悬空 → 丢整行(org_name 无处放)。"""
    src = _write_source(tmp_path)
    src.rebuild()
    assert src.query("145.21.0.5") == {}    # abuse-c 可解 → rir_abuse 已收,互斥准入剔除
    assert src.query("145.22.0.5") == {}    # org 悬空 → 丢行
    # abuse-c 悬空(NOBODY-RIPE 无 role)→ admit_abuse_row=None → 照收
    assert representative_record(src.query("145.23.0.5"))["org_name"] == "Example Telecom BV"
    src._reader.close()
    src._reader6.close()


def test_cross_source_disjoint_admission(tmp_path):
    """跨源互斥(评审 P2-2):同一份 RPSL 夹具分别跑 rir_abuse.harvest()
    与 rir_org._harvest_rpsl_complement(),断言三件——①CIDR 集不相交;
    ②abuse-c 可解行只在 rir_abuse 键里;③abuse-c 悬空/缺席而 org 可解
    的行只在 rir_org 键里。handles 表两源各建,判定函数同源不保证喂进
    去的表同形,本用例钉的是端到端的准入集互斥。"""
    from ipdb._sources.rir_abuse import RirAbuseSource

    abuse_dir = tmp_path / "rir_abuse"
    abuse_dir.mkdir()
    with gzip.open(abuse_dir / "ripe.db.gz", "wt", encoding="utf-8") as f:
        f.write(_RIPE_DB)
    abuse_keys = {cidr for cidr, _ in RirAbuseSource(data_dir=tmp_path).harvest()}

    src = _write_source(tmp_path)
    org_keys = {cidr for cidr, _ in src._harvest_rpsl_complement(
        tmp_path / "rir_org" / "ripe.db.gz", "ripe")}

    assert abuse_keys, "rir_abuse 侧空集,夹具失效"
    assert org_keys, "rir_org 侧空集,夹具失效"
    assert not (abuse_keys & org_keys), (
        f"两源收了同一 CIDR = 同源重复计票: {abuse_keys & org_keys}")
    # abuse-c 可解(AC1-RIPE → abuse@ripe.example):只 rir_abuse 收
    assert "145.21.0.0/24" in abuse_keys
    assert "145.21.0.0/24" not in org_keys
    # abuse-c 缺席(145.20)/ 悬空(145.23,NOBODY-RIPE 解不出)且 org
    # 可解:只 rir_org 收
    for cidr in ("145.20.0.0/24", "145.23.0.0/24"):
        assert cidr in org_keys, cidr
        assert cidr not in abuse_keys, cidr


def test_rir_abuse_base_tripwire():
    """APNIC 腿互斥前提绊线(评审 P2-3):rir_org._harvest_apnic 不做互斥
    判定,前提是 rir_abuse 没有 APNIC 腿——给 rir_abuse 加 APNIC 腿前
    必须先补互斥判定,否则同一份 APNIC 登记文件被两源各收一遍
    (同源重复计票,哲学 3,量级约 4.3 万键)。"""
    from ipdb._sources import rir_abuse

    assert set(rir_abuse._BASE) == {"ripe", "afrinic"}, (
        "rir_org._harvest_apnic 不做互斥判定;"
        "给 rir_abuse 加 APNIC 腿前必须先补判定")


def test_apnic_leg_skips_complement(tmp_path):
    """APNIC 腿不做互斥判定(#949 裁点 ❓1:rir_abuse 无 APNIC 腿,打码
    行对 org_name 仍是有效登记)——同一行形状(abuse-c 可解出邮箱)在
    RIPE 腿被互斥准入排除、在 APNIC 腿被收。"""
    src = _write_source(tmp_path)
    src.rebuild()
    assert src.query("145.21.0.5") == {}                        # RIPE:互补排除
    assert representative_record(src.query("1.2.3.1"))["org_name"] == (
        "Asia Pacific Example Org")                             # APNIC:照收
    src._reader.close()
    src._reader6.close()


def test_default_route_rows_dropped(tmp_path):
    """/0 兜底行不进库(设计稿 §0 要点 2):0.0.0.0 与 :: 查不到
    org_name——否则无其它记录的地址全显示 IANA,覆盖率虚高。"""
    src = _write_source(tmp_path)
    src.rebuild()
    assert src.query("0.0.0.0") == {}
    assert src.query("::") == {}
    # 注册局自有大段保留(❓5,P2-6 钉用例):/8 与 /11 形照收
    assert representative_record(
        src.query("196.10.0.9"))["org_name"] == "AFR Registry Org"
    assert representative_record(
        src.query("41.0.0.1"))["org_name"] == (
        "Internet Assigned Numbers Authority")
    assert representative_record(
        src.query("2a00::1"))["org_name"] == (
        "Internet Assigned Numbers Authority")
    src._reader.close()
    src._reader6.close()


def test_arin_leading_zeros_parsed(tmp_path):
    """ARIN v4 地址去前导零(001.178.000.000 → 1.178.0.0):Python
    ipaddress 拒收补零八位组,不去零整行静默掉键(设计稿 §5 守卫表)。"""
    src = _write_source(tmp_path)
    src.rebuild()
    row = representative_record(src.query("1.178.0.7"))
    assert row["org_name"] == "Example ARIN Org"
    assert row["extra"]["registry"] == "arin"
    src._reader.close()
    src._reader6.close()


def test_arin_boundary_rows_dropped(tmp_path):
    """ARIN 边界行(评审 S-2):空 Org Name 行与 Start/End 解不出的行
    都丢,不产键也不抛(宁少算)。"""
    _write_raw(tmp_path, {"arin": (
        "Org Name,Org Handle,Network Handle,Start IP,End IP,Status\n"
        "Good Org,G-ORG,N-1,9.9.9.0,9.9.9.255,ASSIGNED\n"
        ",EMPTY-ORG,N-2,9.9.10.0,9.9.10.255,ASSIGNED\n"
        "Bad Range Org,B-ORG,N-3,not-an-ip,also-bad,ASSIGNED\n")})
    src = RirOrgSource(data_dir=tmp_path)
    assert src.rebuild() == 1
    assert representative_record(src.query("9.9.9.1"))["org_name"] == "Good Org"
    assert src.query("9.9.10.1") == {}     # 空 Org Name → 丢
    assert src.query("9.9.11.1") == {}     # Start/End 解不出 → 丢
    src._reader.close()
    src._reader6.close()


# ── download 守卫(monkeypatch download_file / MIN_NET_OBJECTS:公开名,
# 不入私名补丁闸)──夹具行数远小于真实守卫下限,download 测试统一把
# MIN_NET_OBJECTS 换成夹具级小值(下限方向的本真测试单独保留真实下限)。


def _url_payloads(drop: str | None = None,
                  payload: bytes | None = None) -> dict[str, bytes]:
    """夹具文本 → {下载 URL: 字节载荷};drop 指定腿用 payload 顶替。"""
    out = {rir_org._URLS[k]: (_gz_bytes(v) if k != "arin"
                              else v.encode("utf-8"))
           for k, v in _ALL_PAYLOADS.items()}
    if drop is not None:
        out[rir_org._URLS[drop]] = payload
    return out


def _fake_download(payloads: dict[str, bytes | Exception]):
    def fake(url, dest, token=None, timeout=300, headers=None):
        p = payloads[url]
        if isinstance(p, Exception):
            raise p
        Path(dest).write_bytes(p)
    return fake


def _gz_bytes(text: str) -> bytes:
    import io
    buf = io.BytesIO()
    with gzip.GzipFile(fileobj=buf, mode="wb") as f:
        f.write(text.encode("utf-8"))
    return buf.getvalue()


def _fixture_floors(**overrides):
    return {"ripe": 2, "afrinic": 1, "apnic_inetnum": 1,
            "apnic_inet6num": 1, "apnic_organisation": 1,
            **overrides}


def _fixture_arin_min():
    return 2   # 夹具 2 行数据;方向性(过少)测试单独保留真实 ARIN_MIN_ROWS


def test_download_ok_all_legs(monkeypatch, tmp_path):
    monkeypatch.setattr(rir_org, "download_file",
                        _fake_download(_url_payloads()))
    monkeypatch.setattr(rir_org, "MIN_NET_OBJECTS", _fixture_floors())
    monkeypatch.setattr(rir_org, "ARIN_MIN_ROWS", _fixture_arin_min())
    src = RirOrgSource(data_dir=tmp_path)
    src.download()
    assert src.last_partial_failure == []
    assert (tmp_path / "rir_org" / "ripe.db.gz").exists()
    assert (tmp_path / "rir_org" / "networks.csv").exists()


def test_download_arin_guards(monkeypatch, tmp_path):
    """ARIN 四守卫(设计稿 §5):表头钉死 6 列名 / 可解析行下限 / 末行
    完整 6 列且以换行结尾 / (补零解析在 harvest 侧测)。守卫失败 =
    保留旧文件、记部分失败。"""
    bad_header = "Name,Handle,Net,Start,End,Status\n" + _ARIN_CSV.split("\n", 1)[1]
    truncated = _ARIN_CSV + "Truncated Org,ORG,NET,1.2.3.4"   # 无换行 + 缺 2 列
    incomplete_last = _ARIN_CSV + "Truncated Org,ORG,NET,1.2.3.4\n"  # 有换行但末行缺 2 列(评审 P2-4:第二道守卫可达性)
    too_few = (_ARIN_CSV
               + "Another Org,A-ORG,N-1,9.9.9.0,9.9.9.255,ASSIGNED\n")  # 3 行 < 70,000
    # (文本, ARIN_MIN_ROWS 覆写);too_few 保留真实下限钉方向性,其余换
    # 夹具级小值——否则行数下限先红,盖住第二道守卫(末行不完整)的可达性
    cases = {
        "header": (bad_header, _fixture_arin_min()),
        "truncated": (truncated, _fixture_arin_min()),
        "incomplete_last": (incomplete_last, _fixture_arin_min()),
        "too_few": (too_few, rir_org.ARIN_MIN_ROWS),
    }
    for name, (csv_text, arin_min) in cases.items():
        monkeypatch.setattr(rir_org, "download_file", _fake_download(
            _url_payloads(drop="arin", payload=csv_text.encode("utf-8"))))
        monkeypatch.setattr(rir_org, "MIN_NET_OBJECTS", _fixture_floors())
        monkeypatch.setattr(rir_org, "ARIN_MIN_ROWS", arin_min)
        d = tmp_path / f"arin-{name}"
        d.mkdir()
        src = RirOrgSource(data_dir=d)
        src.download()   # 逐腿部分失败,不抛(其余五腿全好)
        assert src.last_partial_failure == ["arin"], name
        assert "arin" in src.last_partial_errors, name


def test_download_net_object_floor(monkeypatch, tmp_path):
    """RIPE/AFRINIC/APNIC 网段行数下限(fail-closed):网段对象数不足 →
    该腿失败、保留旧文件(200-OK 坏载荷不清源,rir_abuse 同口径)。"""
    monkeypatch.setattr(rir_org, "download_file", _fake_download(
        _url_payloads(drop="ripe",
                      payload=_gz_bytes("inetnum: 1.0.0.0 - 1.0.0.255\n"))))
    # 只有 ripe 腿保留真实下限(方向性:1 个网段对象 < 5,160,000)
    monkeypatch.setattr(rir_org, "MIN_NET_OBJECTS", _fixture_floors(
        ripe=rir_org.MIN_NET_OBJECTS["ripe"]))
    monkeypatch.setattr(rir_org, "ARIN_MIN_ROWS", _fixture_arin_min())
    src = RirOrgSource(data_dir=tmp_path)
    src.download()
    assert "ripe" in src.last_partial_failure
    assert not (tmp_path / "rir_org" / "ripe.db.gz").exists()


def test_download_partial_failure_keeps_good_legs(monkeypatch, tmp_path):
    """逐腿部分失败(设计稿 §1 失败域):ARIN 挂,RIPE/AFRINIC/APNIC
    照常落地、重建照出数;全败才抛。"""
    monkeypatch.setattr(rir_org, "download_file",
                        _fake_download(_url_payloads(drop="arin", payload=b"")))
    monkeypatch.setattr(rir_org, "MIN_NET_OBJECTS", _fixture_floors())
    monkeypatch.setattr(rir_org, "ARIN_MIN_ROWS", _fixture_arin_min())
    src = RirOrgSource(data_dir=tmp_path)
    src.download()
    assert src.last_partial_failure == ["arin"]
    n = src.rebuild()
    # ARIN 腿两键缺席(1.178/24 + 2001:db8:ab::/48)
    assert n == _EXPECTED_V4 - 1
    assert representative_record(src.query("145.20.0.5"))  # RIPE 腿照出数
    assert src.query("1.178.0.7") == {}      # ARIN 缺席
    src._reader.close()
    src._reader6.close()


def test_download_all_failed_raises(monkeypatch, tmp_path):
    monkeypatch.setattr(
        rir_org, "download_file", _fake_download(
            {u: RuntimeError("boom") for u in rir_org._URLS.values()}))
    src = RirOrgSource(data_dir=tmp_path)
    with pytest.raises(RuntimeError, match="all rir_org legs failed"):
        src.download()


def test_download_cancel_propagates(monkeypatch, tmp_path):
    """取消不是 feed 失败(#923 口径):CancelledError 原样上抛,
    不被吃进 last_partial_failure。"""
    from ipdb._sources._download import CancelledError

    class _Token:
        cancelled = True

    def fake(url, dest, token=None, timeout=300, headers=None):
        raise CancelledError()

    monkeypatch.setattr(rir_org, "download_file", fake)
    src = RirOrgSource(data_dir=tmp_path)
    with pytest.raises(CancelledError):
        src.download()


def test_guard_calibration_against_real_files():
    """守卫门槛与真文件实测校准(#949 热修 2026-12-07):每腿下限 ≤
    实测 ×0.9(真文件过得去——部署 l 后 RIPE/AFRINIC 两腿因门槛高于
    实测恒被拒的教训)且 ≥ 实测 ×0.5(守卫不形同虚设)。真文件对象
    数大变时本条红:改 MIN_NET_OBJECTS 必须同步改校准件(证据随改随
    留;读数出处见校准件 purpose 字段)。"""
    calib = json.loads(
        (Path(__file__).parent / "data"
         / "rir_org_guard_calibration.json").read_text(encoding="utf-8"))
    for leg, m in calib["legs"].items():
        if leg == "arin":
            continue   # 只钉 MIN_NET_OBJECTS 五腿(任务口径;ARIN 读数留档备查)
        floor = rir_org.MIN_NET_OBJECTS[leg]
        assert floor <= m["count"] * 0.9, \
            f"{leg}: floor {floor} above 90% of measured {m['count']}"
        assert floor >= m["count"] * 0.5, \
            f"{leg}: floor {floor} below 50% of measured {m['count']}"


# ── 加源门配套声明(权威矩阵/类目/可靠性由 test_source_decls 与
# test_metadata_derivation 钉;这里只钉本源类属性本体)─────────────────


def test_class_declarations():
    assert RirOrgSource.name == "rir_org"
    assert RirOrgSource.category == "geo_asn"
    assert RirOrgSource.fields == ("org_name",)
    assert RirOrgSource.authoritative_for == ("org_name",)
    assert RirOrgSource.url == ""   # 多端点目录源:download() 自己管(malicious_ip/firehol 同款)
    assert RirOrgSource.stale_days == 7
    assert RirOrgSource.reliability == 0.85
    assert RirOrgSource.single_evidence is True
    assert RirOrgSource.infra_noise_filter is False


def test_json_roundtrip_extra_registry(tmp_path):
    """载荷可 JSON 序列化(to_dict 出的 extra 只含 str)——下挂行/CSV 面
    的序列化前提。"""
    src = _write_source(tmp_path)
    src.rebuild()
    row = representative_record(src.query("145.20.0.5"))
    json.dumps(row)
    src._reader.close()
    src._reader6.close()
