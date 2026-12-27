# backend/tests/eval/test_eval_parser_face.py
"""#1673(design-1506 §5.2/§9 T5):采样面切 member_networks() 解析器面的
证红用例。逐条证旧正则面抓错(parser_face=False / 环境开关
IP_RADAR_EVAL_PARSER_FACE=0)、解析器面绿(parser_face=True / 缺省,
#1674 T6 已翻缺省,本文件含缺省态钉行为的用例)。行过滤 / 阈值过滤 / 地址写法 / 网段行 / URL 路径假象 /
键集快照同源一致。假源自带 member_networks()(T2 已落的契约面)。"""
import ipaddress
import random

import pytest

from ipdb._eval.corpus import (
    PARSER_FACE_ENV,
    member_probe_ips,
    parser_face_enabled,
    sample_source_ips,
)
from ipdb._eval.keysets import _source_ips


class _FakeNetSource:
    """假源:._path 原始文件(旧正则面读它)+ member_networks()(解析器面
    按入库行口径给网段;文件里不入库的行不出现在这里)。"""
    def __init__(self, name, path, nets):
        self.name = name
        self._path = path
        self._nets = list(nets)
        self.classification_type = "blacklist"

    def member_networks(self):
        yield from self._nets


def test_row_filter_url_lines_not_members(tmp_path):
    """行过滤(design §9):url 行主机是 IPv4 形但不是入库行。旧正则面把
    url 主机抽进采样面(红);解析器面只含真入库行(绿)。对标 threatfox
    url 行 2,714 条踩空。"""
    raw = tmp_path / "feed.txt"
    raw.write_text("1.2.3.4\nhttp://5.6.7.8/payload.bin\n")
    src = _FakeNetSource("rowfilter", raw, ["1.2.3.4/32"])
    old = sample_source_ips(src, n=10, rng=random.Random(0),
                            parser_face=False)
    assert "5.6.7.8" in old                       # 红:正则面抓错
    new = sample_source_ips(src, n=10, rng=random.Random(0), parser_face=True)
    assert set(new) == {"1.2.3.4"}                # 绿


def test_threshold_filter_dropped_rows_not_members(tmp_path):
    """阈值过滤(design §9):低于阈值的行 parse_row 丢,不入库。旧面把
    丢掉的地址当成员(红);解析器面不含(绿)。对标 ipsum 136,497。"""
    raw = tmp_path / "feed.txt"
    raw.write_text("1.2.3.4\n1.2.3.5\n1.2.3.6\n9.9.9.9\n")   # 9.9.9.9 只出现 1 次
    src = _FakeNetSource("thresh", raw,
                         ["1.2.3.4/32", "1.2.3.5/32", "1.2.3.6/32"])
    old = sample_source_ips(src, n=10, rng=random.Random(0),
                            parser_face=False)
    assert "9.9.9.9" in old                       # 红
    new = sample_source_ips(src, n=10, rng=random.Random(0), parser_face=True)
    assert "9.9.9.9" not in new                   # 绿
    assert set(new) == {"1.2.3.4", "1.2.3.5", "1.2.3.6"}


def test_integer_range_addresses_parser_face_nonempty(tmp_path):
    """地址写法(design §9,ip2proxy 判例):原始文件是整数区间,正则
    一个 token 都抽不到(旧面空 → 哨兵 NO-MEMBERS 红);解析器面把整数
    summarize 成网段,探测地址非空(绿)。"""
    raw = tmp_path / "ip2proxy.csv"
    ip_int = 16782178
    raw.write_text(f'"{ip_int}","{ip_int}","PUB"\n')
    expected_ip = str(ipaddress.ip_address(ip_int))
    src = _FakeNetSource("ip2proxyish", raw, [f"{expected_ip}/32"])
    old = sample_source_ips(src, n=10, rng=random.Random(0),
                            parser_face=False)
    assert old == []                              # 红:正则面空
    new = sample_source_ips(src, n=10, rng=random.Random(0), parser_face=True)
    assert new == [expected_ip]                   # 绿


def test_cidr_row_skipped_by_ingest_not_sampled(tmp_path):
    """网段行(design §9,threatdefence 判例):带 / 的行入库跳过并计
    cidr-range。旧正则面把剥掩码后的网络地址当成员采进去(红);解析器
    面不含该网段地址(绿)。"""
    raw = tmp_path / "feed.txt"
    raw.write_text("1.2.3.4\n92.255.57.0/24\n")
    src = _FakeNetSource("cidrrow", raw, ["1.2.3.4/32"])
    old = sample_source_ips(src, n=10, rng=random.Random(0),
                            parser_face=False)
    assert "92.255.57.0" in old                   # 红
    new = sample_source_ips(src, n=10, rng=random.Random(0), parser_face=True)
    assert set(new) == {"1.2.3.4"}                # 绿


def test_url_path_artifact_kept_as_member(tmp_path):
    """URL 路径假象(design §9,threatfox 判例):`http://45.86.68.64/1.ps1`
    是入库行。旧面把它抽成网段形 token `45.86.68.64/1`,声明 cidr_rows
    =False 的源会当噪声丢掉(红);解析器面按成员给出 45.86.68.64(绿,
    不被当成网段 token 丢)。"""
    raw = tmp_path / "feed.csv"
    raw.write_text("indicator,type\nhttp://45.86.68.64/1.ps1,url\n")
    src = _FakeNetSource("urlpath", raw, ["45.86.68.64/32"])
    src.cidr_rows = False
    old = sample_source_ips(src, n=10, rng=random.Random(0),
                            parser_face=False)
    assert old == []                              # 红:网段形 token 被声明丢掉
    new = sample_source_ips(src, n=10, rng=random.Random(0), parser_face=True)
    assert new == ["45.86.68.64"]                 # 绿


def test_member_probe_ips_network_address_deterministic():
    """探测地址确定性(design §5.2:/32 取自身,网段取网络地址;不做随机
    主机地址,采样可复算)。member_networks 产出可含重复 → 去重保序。"""
    class _S:
        name = "probe"
        def member_networks(self):
            yield "10.0.0.0/24"
            yield "10.0.0.5/32"
            yield "10.0.0.0/24"                   # 重复行
    assert member_probe_ips(_S()) == ["10.0.0.0", "10.0.0.5"]


def test_keyset_snapshot_same_source_agrees_with_sampling(tmp_path):
    """键集快照同源一致(design §9 守卫用例):第二份读法删掉后,
    keysets._source_ips(解析器面)与 sample_source_ips(解析器面)对同一
    假源给出同一成员集。"""
    raw = tmp_path / "feed.txt"
    raw.write_text("1.2.3.4\n5.6.7.8\n9.9.9.9\n")
    src = _FakeNetSource("keysnap", raw,
                         ["1.2.3.4/32", "5.6.7.8/32", "9.9.9.9/32"])
    ks = _source_ips(src, parser_face=True)
    sampled = sample_source_ips(src, n=100, rng=random.Random(0),
                                parser_face=True)
    assert ks == sorted(set(ks))
    assert set(ks) == set(sampled) == {"1.2.3.4", "5.6.7.8", "9.9.9.9"}


def test_keysets_default_face_flipped(monkeypatch, tmp_path):
    monkeypatch.delenv(PARSER_FACE_ENV, raising=False)  # 钉新缺省(门可能带 env)
    """开关缺省已翻(#1674 T6):不带变量 = 解析器面,url 行主机不进
    键集;显式 `0` / `false` = 旧面,url 主机按旧正则口径进键集;显式
    `1` = 解析器面(与缺省同)。"""
    raw = tmp_path / "feed.txt"
    raw.write_text("1.2.3.4\nhttp://5.6.7.8/payload.bin\n001.2.3.4\n")
    src = _FakeNetSource("ksdef", raw, ["1.2.3.4/32"])
    assert _source_ips(src) == _source_ips(src, parser_face=True)
    assert set(_source_ips(src)) == {"1.2.3.4"}
    monkeypatch.setenv(PARSER_FACE_ENV, "0")
    assert _source_ips(src) == _source_ips(src, parser_face=False)
    assert set(_source_ips(src)) == {"1.2.3.4", "5.6.7.8"}  # 001.2.3.4 非法丢弃
    monkeypatch.setenv(PARSER_FACE_ENV, "false")
    assert set(_source_ips(src)) == {"1.2.3.4", "5.6.7.8"}
    monkeypatch.setenv(PARSER_FACE_ENV, "1")
    assert set(_source_ips(src)) == {"1.2.3.4"}


def test_parser_face_switch_resolution(monkeypatch, tmp_path):
    """开关解析(#1674 T6 翻缺省后):显式参数 > 环境变量 > 缺省
    解析器面;环境变量 `0` / `false`(大小写、首尾空白不敏感)= 旧面;
    `1` / `true` = 解析器面;其他值(如写错的 `off`)走缺省解析器面
    ——与翻缺省前「写错的值也走缺省」镜像,不另加严格校验(design-1674
    §3 步骤 1;月报写明本轮实际用的面)。"""
    raw = tmp_path / "feed.txt"
    raw.write_text("1.2.3.4\n9.9.9.9\n")
    src = _FakeNetSource("switch", raw, ["1.2.3.4/32"])
    monkeypatch.delenv(PARSER_FACE_ENV, raising=False)
    assert parser_face_enabled() is True
    assert parser_face_enabled(False) is False
    assert parser_face_enabled(True) is True
    monkeypatch.setenv(PARSER_FACE_ENV, "1")
    assert parser_face_enabled() is True
    assert parser_face_enabled(None) is True
    assert parser_face_enabled(False) is False     # 显式参数压过环境变量
    # 采样面行为跟着开关走(环境变量开 = 缺省即解析器面)
    assert sample_source_ips(src, n=10, rng=random.Random(0)) == ["1.2.3.4"]
    # 显式参数 False 压回旧面
    assert sample_source_ips(src, n=10, rng=random.Random(0),
                             parser_face=False) == ["1.2.3.4", "9.9.9.9"]
    for off_value in ("0", "false", " FALSE "):
        monkeypatch.setenv(PARSER_FACE_ENV, off_value)
        assert parser_face_enabled() is False, off_value
        assert "9.9.9.9" in sample_source_ips(src, n=10, rng=random.Random(0))
    monkeypatch.setenv(PARSER_FACE_ENV, "off")     # 写错的值走缺省(解析器面)
    assert parser_face_enabled() is True
    assert sample_source_ips(src, n=10, rng=random.Random(0)) == ["1.2.3.4"]
    monkeypatch.setenv(PARSER_FACE_ENV, "true")
    assert sample_source_ips(src, n=10, rng=random.Random(0)) == ["1.2.3.4"]


def test_empty_member_networks_parser_face_empty(tmp_path):
    """member_networks 缺省空生成器(T3/T4 未接线)→ 解析器面空集:
    显式开新面时得空样本不炸。原始件缺失(review-1715 P2-b)与旧面
    缺件同口径:member_probe_ips 仍抛 OSError(契约),sample_source_ips
    / _with_stats 新面分支接住 → 空 + NO-MEMBERS 同款 fail-closed,
    stats 计 face_error 留痕不静默;工件带 face 标记(P2-d)。"""
    class _Bare:
        name = "bare"
        _path = None

        def member_networks(self):
            yield from ()      # SourceBase 缺省空生成器(T3/T4 未接线)
    assert member_probe_ips(_Bare()) == []
    assert sample_source_ips(_Bare(), n=10, parser_face=True) == []

    class _Missing:
        name = "missingraw"
        _path = tmp_path / "nope.txt"

        def member_networks(self):
            raise OSError(f"[Errno 2] {self._path} missing")
    with pytest.raises(OSError):
        member_probe_ips(_Missing())              # 契约:探测口仍抛
    assert sample_source_ips(_Missing(), n=10, parser_face=True) == []
    from ipdb._eval.corpus import sample_source_ips_with_stats
    ips, stats = sample_source_ips_with_stats(_Missing(), n=10,
                                              parser_face=True)
    assert ips == []
    assert stats["face_error"] == 1
    assert stats["face"] == "parser"
    ips2, stats2 = sample_source_ips_with_stats(_Bare(), n=10,
                                                parser_face=True)
    assert ips2 == [] and stats2["face_error"] == 0
    # 旧面工件标 regex 面且不记 face_error
    _, stats3 = sample_source_ips_with_stats(_Missing(), n=10,
                                             parser_face=False)
    assert stats3["face"] == "regex" and stats3["face_error"] == 0


def test_member_probe_ips_family_filter():
    """family 参数(review-1715 P2-c):缺省只取 v4(与旧面同口径,
    T6 对照同口径比较);"6" 只取 v6;"any" 两族都取。"""
    class _S:
        name = "fam"
        def member_networks(self):
            yield "10.0.0.0/24"
            yield "2001:db8::/32"
    assert member_probe_ips(_S()) == ["10.0.0.0"]
    assert member_probe_ips(_S(), family="6") == ["2001:db8::"]
    assert member_probe_ips(_S(), family="any") == ["10.0.0.0", "2001:db8::"]


def test_sampling_compare_source_rows(tmp_path):
    """#1673 比对工具(compare_source):CSV 行路径源给实测行(family
    csv-row,踩空数 = 正则面 − 解析器面)。#1921:T3/T4 已合入,
    harvest 家族同走实测路(SOURCE 直系 + harvest 覆写 = 实测数);
    量不了的行 SKIP 带原因(harvest 未覆写 = ASN join 源、自写
    rebuild 未接线 / 产出为空),不留「待」字。"""
    import ipdb._eval.sampling_compare as sc
    from ipdb._sources._base import CsvSource

    class _Shim(CsvSource):
        name = "shim"
        url = "http://example.invalid/feed.csv"
        url_exempt = False
        filename = "shim.csv"
        fields = ("x",)

        def parse_row(self, row):
            return {"_ip": row[0].strip()}

    d = tmp_path / "data"
    d.mkdir(exist_ok=True)   # 每测数据目录夹具已建(card4 U1)
    (d / "shim.csv").write_text(
        "ip,note\n1.2.3.4,seen near 9.9.9.9\n5.6.7.8,x\n")
    row = sc.compare_source(_Shim(d))
    assert row["family"] == "csv-row"
    # 正则面 = 现行旧面全量读法(review-1715 P2-e):CSV 列面只取指示
    # 符列 ip,备注列的 9.9.9.9 不进正则面(旧手拼全文正则会算踩空)。
    assert row["regex"] == 2                       # 1.2.3.4 / 5.6.7.8
    assert row["parser"] == 2
    assert row["missing"] == 0
    # harvest 家族(#1921:T3 已合):Source 直系 + harvest 覆写给
    # 网段 → 实测行;harvest 未覆写(audit-1674-flip §8.4 的 ASN join
    # 源形状)→ SKIP 带原因,解析器独有列不给数。
    from ipdb._source_base import Source as HarvestBase, Evidence

    class _HarvestShim(HarvestBase):
        name = "harvestish"
        filename = "harvestish.txt"

        def harvest(self):
            yield "10.0.0.0/24", Evidence(classification_type="blacklist")

    (tmp_path / "harvestish.txt").write_text("10.0.0.0/24\n")
    row3 = sc.compare_source(_HarvestShim(tmp_path))
    assert row3["family"] == "harvest"
    assert row3["parser"] == 1 and row3["missing"] == 0
    assert row3["status"] == ""

    class _AsnJoinShim(HarvestBase):
        name = "asnjoinish"
        filename = "asnjoinish.txt"

    (tmp_path / "asnjoinish.txt").write_text("x")
    row5 = sc.compare_source(_AsnJoinShim(tmp_path))
    assert row5["family"] == "harvest"
    assert row5["status"].startswith("SKIP(无 IP 成员面")
    assert row5["missing"] is None

    # 自写 rebuild 家族:member_networks 空产出 → SKIP 带原因
    # (本假源覆写了 member_networks,记「已接线但产出为空」)。
    row4 = sc.compare_source(_FakeNetSource("rebuildish", d / "shim.csv", []))
    assert row4["family"] == "rebuild"
    assert row4["status"] == "SKIP(已接线但产出为空,解析器面为空)"
    assert row4["missing"] is None

    # 键源(#1921 实跑口径:harvest 产出键非网段)→ 键源原因。
    # 判据 = ip_rows False(review-1932 P2-3:_base 声明键源必须伴随
    # ip_rows=False;has_keys 不作判据)。
    class _KeyShim(HarvestBase):
        name = "keyish"
        filename = "keyish.txt"
        key_types = ("domain",)
        has_keys = True
        ip_rows = False

        def harvest(self):
            yield from ()      # 键源:harvest 产空(真源同款,malwarebazaar)

    (tmp_path / "keyish.txt").write_text("evil.example\n")
    row7 = sc.compare_source(_KeyShim(tmp_path))
    assert row7["status"] == "SKIP(键源(harvest 产出键非 IP 网段),解析器面为空)"

    # review-1932 P2-3 反例钉:has_keys=True 但 ip_rows 缺省(即有 IP
    # 行的声明)产出为空 → 不得记键源,按 harvest 车道归因。
    class _KeyShimNoIpRows(HarvestBase):
        name = "keyishnorows"
        filename = "keyishnorows.txt"
        key_types = ("domain",)
        has_keys = True   # ip_rows 缺省 = 声明有 IP 行(_base 只查
                          # key_types 非空,不反向强制;review-1932 P2-3)

        def harvest(self):
            yield from ()

    (tmp_path / "keyishnorows.txt").write_text("x")
    row8 = sc.compare_source(_KeyShimNoIpRows(tmp_path))
    assert row8["status"] == ("SKIP(harvest 车道过闸后无网段,"
                              "解析器面为空)")

    # review-1932 P2-4 钉:覆写了 harvest 仍抛 NotImplementedError
    # → 不冒认「均未覆写」,退回通用文案。
    class _AsnJoinOverrideShim(HarvestBase):
        name = "asnjoinoverride"
        filename = "asnjoinoverride.txt"

        def harvest(self):
            raise NotImplementedError("custom")

    (tmp_path / "asnjoinoverride.txt").write_text("x")
    row9 = sc.compare_source(_AsnJoinOverrideShim(tmp_path))
    assert row9["status"] == "SKIP(member_networks 抛 NotImplementedError)"

    # 未接线 SourceBase 缺省空生成器 → 「未接线 member_networks」。
    from ipdb._sources._base import SourceBase

    class _Unwired(SourceBase):
        name = "unwiredish"
        filename = "unwiredish.txt"

    (d / "unwiredish.txt").write_text("1.2.3.4\n")
    row6 = sc.compare_source(_Unwired(d))
    assert row6["family"] == "rebuild"
    assert row6["status"] == ("SKIP(自写 rebuild 未接线 member_networks,"
                              "解析器面为空)")


def test_env_parser_face_sample_matches(monkeypatch, tmp_path):
    """PARSER_FACE_ENV=1 时 sample_source_ips 缺省即解析器面(不传参数)。"""
    raw = tmp_path / "feed.txt"
    raw.write_text("1.2.3.4\n9.9.9.9\n")
    src = _FakeNetSource("envface", raw, ["1.2.3.4/32"])
    monkeypatch.setenv(PARSER_FACE_ENV, "1")
    assert sample_source_ips(src, n=10, rng=random.Random(0)) == ["1.2.3.4"]
    monkeypatch.setenv(PARSER_FACE_ENV, "0")
    assert sample_source_ips(src, n=10, rng=random.Random(0)) == \
        ["1.2.3.4", "9.9.9.9"]   # 回退开关 = 旧正则面(#1674 T6)
