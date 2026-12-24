"""member_networks() 缺省实现钉子(#1670,#1506 T2,design-1506.md §5.2)。

口径:行路径(IpListSource)与 CSV 行路径(CsvSource)的重建读循环抽成
member_networks() 生成器后,rebuild 消费它再提交——本票只抽面,不切任何
调用方(调用方切换在 T3–T5),行为必须零变化:
- member_networks() 产出的网段序列与 rebuild 实际提交的 records 键一致;
- 对声明型源(行/CSV 行路径),成员网段的探测地址与现行采样面
  (corpus.sample_source_ips)读到的一致(design-1506 §4:这两族踩空 0)。
"""

from pathlib import Path

import pytest

from ipdb._sources._base import CsvSource, IpListSource, SourceBase
from ipdb._sources import _lmdb as _lmdb_mod


class _BareSrc(SourceBase):
    name = "mn-bare-fixture"
    filename = "mn-bare-fixture.txt"


class _ListSrc(IpListSource):
    name = "mn-list-fixture"
    filename = "mn-list-fixture.txt"
    url = ""
    fields = ("ip_list",)


class _CsvSrc(CsvSource):
    name = "mn-csv-fixture"
    filename = "mn-csv-fixture.csv"
    url = ""
    fields = ("ip_list",)
    skip_lines = 1

    def parse_row(self, row: list[str]) -> dict | None:
        if len(row) < 2:
            return None
        out = {"_ip": row[0].strip(),
               "classification_type": "phishing",
               "verdict": "malicious",
               "confidence": row[1].strip()}
        return out


def _spy_commit(monkeypatch) -> list:
    """拦截 commit_dual_family,截获 records 流(audit_same_start.py 同款
    提交期 spy 思路;不建 staging、不写盘)。echelon 在 rebuild 函数体内
    延迟 import(见 echelon.py rebuild 注释 why),patch _lmdb_mod 即可)。"""
    captured: list = []

    def _spy(source, records, cov4=0, cov6=0, progress=None, raw_sig0=None,
             **_kw):
        # 证据 = dict 列表(行车道 [dict(insert_data)],CSV 车道 acc 值;
        # review-1708 P2-7:逐条浅拷贝让证据内容能断言,不止键序列);
        # T4 自写 rebuild 源的证据载荷是单个 dict(不是列表),归一成
        # 单元素列表再拷贝
        recs = records() if callable(records) else records
        for net, ev in recs:
            if isinstance(ev, dict):
                captured.append((net, [dict(ev)]))
            else:
                captured.append((net, [dict(e) for e in ev]))
        return len(captured)

    monkeypatch.setattr(_lmdb_mod, "commit_dual_family", _spy)
    return captured


def test_base_default_member_networks_is_empty(tmp_path: Path):
    # 缺省 = 不给任何网段(design-1506 §5.1:harvest 家族在 T3 接线,
    # 自写 rebuild 家族在 T4;本票底座缺省只承诺「空」)
    assert list(_BareSrc(tmp_path).member_networks()) == []


def test_iplist_member_networks_matches_rebuild_records(
        tmp_path: Path, monkeypatch: pytest.MonkeyPatch):
    src = _ListSrc(tmp_path)
    src._path.write_text(
        "# header comment\n"
        "1.2.3.4\n"
        "5.6.7.0/24 ; trailing comment\n"
        "203.0.113.9 ; another\n"
        "2001:db8::1  # 行内 # 注释截断 + v6 补 /128(review-1708 P2-7)\n"
        "223.5.5.5        # curated infra noise → 噪声闸挡(#183)\n"
        "not-an-ip\n"
    )
    captured = _spy_commit(monkeypatch)
    assert src.rebuild() == 4
    rebuilt_nets = [net for net, _ev in captured]
    # 重建提交面与生成器面是同一份事实(零变化钉子)
    assert list(src.member_networks()) == rebuilt_nets
    assert rebuilt_nets == ["1.2.3.4/32", "5.6.7.0/24", "203.0.113.9/32",
                            "2001:db8::1/128"]


def test_csv_member_networks_matches_rebuild_records(
        tmp_path: Path, monkeypatch: pytest.MonkeyPatch):
    src = _CsvSrc(tmp_path)
    src._path.write_text(
        "ip,confidence\n"                      # skip_lines = 1
        "1.2.3.4,high\n"
        "1.2.3.4,high\n"                       # 全证据重复 → 去重(dedup #6)
        "9.10.11.0/24,high\n"                  # 网段行
        "10.0.0.1,high\n"
        "2001:db8::1,high\n"                   # v6 补 /128(review-1708 P2-7)
        "223.5.5.5,high\n"                     # curated infra noise → 闸挡
        "short-row\n"                          # parse_row 丢(len < 2)
    )
    captured = _spy_commit(monkeypatch)
    assert src.rebuild() == 4
    rebuilt_nets = sorted(net for net, _ev in captured)
    # 生成器面 = parse_row 之后、补 /32、过噪声闸的入库面(design §5.2)
    assert sorted(set(src.member_networks())) == rebuilt_nets
    assert rebuilt_nets == ["1.2.3.4/32", "10.0.0.1/32", "2001:db8::1/128",
                            "9.10.11.0/24"]
    # 证据字典内容钉子(review-1708 P2-7):_ip/_cidr 已 pop、confidence
    # 留存;重复行(1.2.3.4 两次)全证据去重后只入库一次。
    by_net = {net: ev for net, ev in captured}
    assert by_net["1.2.3.4/32"] == [{"classification_type": "phishing",
                                     "verdict": "malicious",
                                     "confidence": "high"}]
    assert all("_ip" not in e and "_cidr" not in e
               for ev in by_net.values() for e in ev)


def test_member_networks_matches_sampling_face(tmp_path: Path):
    """声明型源(行/CSV 行路径)的成员网段探测地址与现行采样面一致
    (任务书钉子;design-1506 §4:这两族踩空 0)。"""
    import ipaddress
    import random

    from ipdb._eval.corpus import sample_source_ips

    list_src = _ListSrc(tmp_path / "list")
    (tmp_path / "list").mkdir()
    list_src._path.write_text("1.2.3.4\n5.6.7.0/24\n")
    csv_src = _CsvSrc(tmp_path / "csv")
    (tmp_path / "csv").mkdir()
    csv_src._path.write_text("ip,confidence\n2.3.4.5,high\n8.9.0.0/24,high\n")

    for src in (list_src, csv_src):
        probe = {str(ipaddress.ip_network(n).network_address)
                 for n in src.member_networks()}
        face = set(sample_source_ips(src, n=10_000, rng=random.Random(0)))
        assert probe == face


# ── T4(#1672):自写 rebuild 的源逐个抽 member_networks() 的对齐钉子 ──
# 口径同上:每个抽了生成器的源,member_networks() 产出的网段序列必须与
# rebuild 实际提交的 records 键一致(design-1506 §5.2/§9;抽不出/委托的
# 源在工作日志审计表记录,不硬凑)。

import json as _json

from ipdb._sources.abuseipdb import AbuseIPDBSource
from ipdb._sources.blocklist_de import BlocklistDeSource
from ipdb._sources.cn_isp import ChineseISPSource
from ipdb._sources.echelon import EchelonSource
from ipdb._sources.firehol import FireholBlocklistSource
from ipdb._sources.ipinfo_lite import IPinfoLiteSource
from ipdb._sources.spamhaus import SpamhausSource
from ipdb._sources.tor_exits import TorExitSource


def test_t4_abuseipdb_member_networks_matches_rebuild(
        tmp_path: Path, monkeypatch: pytest.MonkeyPatch):
    src = AbuseIPDBSource(tmp_path)
    src._path.write_text(_json.dumps({"data": [
        {"ipAddress": "1.2.3.4",
         "lastReportedAt": "2026-12-20T00:00:00Z", "totalReports": 7},
        {"ipAddress": "", "lastReportedAt": "", "totalReports": 1},
        {"ipAddress": "not-an-ip", "lastReportedAt": "", "totalReports": 1},
    ]}))
    captured = _spy_commit(monkeypatch)
    assert src.rebuild() == 1
    rebuilt = [net for net, _ev in captured]
    assert list(src.member_networks()) == rebuilt == ["1.2.3.4/32"]
    ev = captured[0][1][0]
    assert ev["last_seen"] == "2026-12-20T00:00:00Z"
    assert ev["reporter_count"] == 7


def test_t4_spamhaus_member_networks_matches_rebuild(
        tmp_path: Path, monkeypatch: pytest.MonkeyPatch):
    src = SpamhausSource(tmp_path)
    src._path.write_text(
        "# comment\n"
        "1.2.3.4 ; SBL123 noise\n"
        "5.6.7.0/24\n"
        "not-an-ip\n"
    )
    captured = _spy_commit(monkeypatch)
    assert src.rebuild() == 2
    rebuilt = [net for net, _ev in captured]
    assert list(src.member_networks()) == rebuilt == [
        "1.2.3.4/32", "5.6.7.0/24"]
    assert captured[0][1][0]["extra"]["sbl_id"] == "SBL123"
    assert "extra" not in captured[1][1][0]   # 无 SBL 尾 → 无 extra 键


def test_t4_tor_exits_member_networks_matches_rebuild(
        tmp_path: Path, monkeypatch: pytest.MonkeyPatch):
    src = TorExitSource(tmp_path)
    src._path.write_text(
        "1.2.3.4,2026-12-01 10:00:00\n"
        "5.6.7.8\n"
        "bad-line\n"
    )
    captured = _spy_commit(monkeypatch)
    assert src.rebuild() == 2
    rebuilt = [net for net, _ev in captured]
    assert list(src.member_networks()) == rebuilt == [
        "1.2.3.4/32", "5.6.7.8/32"]
    ev = captured[0][1][0]
    assert ev["last_seen"] == "2026-12-01 10:00:00"   # per-row ts 保留
    assert "last_seen" not in captured[1][1][0]   # 无 ts 行不写 last_seen


def test_t4_blocklist_de_member_networks_matches_rebuild(
        tmp_path: Path, monkeypatch: pytest.MonkeyPatch):
    src = BlocklistDeSource(tmp_path, selected_lists=["ssh", "all"])
    src._path.mkdir(parents=True)
    (src._path / "ssh.txt").write_text("1.2.3.4\n")
    (src._path / "all.txt").write_text("1.2.3.4\n5.6.7.8\n")
    captured = _spy_commit(monkeypatch)
    assert src.rebuild() == 2
    rebuilt = sorted(net for net, _ev in captured)
    assert sorted(set(src.member_networks())) == rebuilt == [
        "1.2.3.4/32", "5.6.7.8/32"]
    by_net = {net: evs for net, evs in captured}
    assert by_net["1.2.3.4/32"][0]["classification_type"] == "brute-force"
    assert by_net["1.2.3.4/32"][0]["native_categories"] == ["ssh", "all"]
    assert by_net["5.6.7.8/32"][0]["classification_type"] == "blacklist"


def test_t4_echelon_member_networks_matches_rebuild(
        tmp_path: Path, monkeypatch: pytest.MonkeyPatch):
    src = EchelonSource(tmp_path, selected_tags=["port-scan", "tls"])
    src._path.mkdir(parents=True)
    (src._path / "port-scan.txt").write_text("1.2.3.4\n")
    (src._path / "tls.txt").write_text("1.2.3.4\n")
    captured = _spy_commit(monkeypatch)
    assert src.rebuild() == 1
    rebuilt = sorted(net for net, _ev in captured)
    assert sorted(set(src.member_networks())) == rebuilt == ["1.2.3.4/32"]
    ev = captured[0][1][0]
    assert ev["classification_type"] == "scanner"   # priority 裁决保留
    assert ev["native_categories"] == ["port-scan", "tls"]


def test_t4_firehol_member_networks_matches_rebuild(
        tmp_path: Path, monkeypatch: pytest.MonkeyPatch):
    src = FireholBlocklistSource(
        tmp_path, selected_lists=["firehol_level1", "firehol_proxies"])
    src._path.mkdir(parents=True)
    (src._path / "firehol_level1.netset").write_text("1.2.3.0/24\n")
    (src._path / "firehol_proxies.netset").write_text(
        "5.6.7.8\n1.2.3.0/24\n")
    captured = _spy_commit(monkeypatch)
    assert src.rebuild() == 2
    # 回修 P2-4:列表相等真钉顺序——流式列表(proxies)行级直吐先落、
    # 非流式 acc 合并的 1.2.3.0/24 在工厂收尾才吐(先物化后流式是
    # 正确性要求,顺序证据不只靠字节级门)
    rebuilt = [str(net) for net, _ev in captured]
    assert rebuilt == ["5.6.7.8/32", "1.2.3.0/24"]
    # 成员面含跨列表重复行,去重后 == 提交键
    assert sorted(set(src.member_networks())) == sorted(set(rebuilt))
    by_net = {str(net): evs for net, evs in captured}
    assert sorted(by_net["5.6.7.8/32"][0]["tags"]) == ["firehol_proxies"]
    tags_12 = sorted(e["tags"] for e in by_net["1.2.3.0/24"])
    assert ["firehol_level1"] in tags_12 and \
        ["firehol_proxies"] in tags_12   # 异模板各成一条(convention 3)


def test_t4_cn_isp_member_networks_matches_rebuild(
        tmp_path: Path, monkeypatch: pytest.MonkeyPatch):
    src = ChineseISPSource(tmp_path)
    (tmp_path / "isp").mkdir()
    (tmp_path / "isp" / "chinatelecom.txt").write_text("1.2.3.0/24\nbad\n")
    (tmp_path / "isp" / "othernet.txt").write_text("1.2.3.0/24\n5.6.7.8\n")
    captured = _spy_commit(monkeypatch)
    assert src.rebuild() == 2
    rebuilt = sorted(net for net, _ev in captured)
    # 成员面逐行流(含跨文件重复行),去重后 == 提交键(键 = 原始行,
    # 非 /32 规范化——旧 rebuild 口径);优先级裁决:先到的 chinatelecom
    # 压住 othernet 的「其他」
    assert sorted(set(src.member_networks())) == rebuilt == [
        "1.2.3.0/24", "5.6.7.8"]
    ev = captured[0][1][0]
    assert ev["isp"] == "中国电信"
    assert ev["_net"] == "1.2.3.0/24"


def test_t4_ipinfo_lite_member_networks_matches_rebuild(
        tmp_path: Path, monkeypatch: pytest.MonkeyPatch):
    src = IPinfoLiteSource(tmp_path)
    src._path.write_text(
        "network,country_name,country_code,na,continent,asn,as_name,"
        "as_domain\n"
        "1.2.3.0/24,China,CN,x,AS,AS4134,Chinanet,example.cn\n"
        "short-row\n"
        "bad-network,China,CN,x,AS,AS4134,Chinanet,example.cn\n"
    )
    captured = _spy_commit(monkeypatch)
    assert src.rebuild() == 1
    # ipinfo_lite 交出已解析网络对象(#658 PR3c),统一转串比对
    rebuilt = [str(net) for net, _ev in captured]
    assert list(src.member_networks()) == rebuilt == ["1.2.3.0/24"]
    ev = captured[0][1][0]
    assert ev["asn"] == 4134
    assert ev["_net"] == "1.2.3.0/24"


# ── 缺件契约统一抛 OSError(#1674 T6 PR-B;所有者 2026-12-21 裁
# design-1674 §6 问题 2)——四类家族各一条:行路径 / CSV 行路径 /
# harvest(test_member_networks_harvest.py)/ 自写 rebuild(abuseipdb)。

def test_iplist_member_networks_missing_file_raises_os_error(tmp_path: Path):
    """行路径:原始件缺失抛 OSError(与基类契约一致),rebuild 车道
    自己的 exists() 护栏不受影响(rebuild 消费前先查)。"""
    with pytest.raises(OSError):
        list(_ListSrc(tmp_path).member_networks())


def test_csv_member_networks_missing_file_raises_os_error(tmp_path: Path):
    """CSV 行路径:原始件缺失抛 OSError(open() 直接抛,#1670 起如此;
    本条把契约钉住,T6 统一后不许再改回「返空」。"""
    with pytest.raises(OSError):
        list(_CsvSrc(tmp_path).member_networks())


def test_t4_abuseipdb_missing_file_raises_os_error(tmp_path: Path):
    """自写 rebuild 家族(abuseipdb):原始件缺失抛 OSError ——
    member_networks 走 _load_payload,read_bytes 的 FileNotFoundError
    不被 ValueError 容错分支吞(design §2③:T4 四源本就属「抛」派,
    钉住防回归)。"""
    from ipdb._sources.abuseipdb import AbuseIPDBSource
    with pytest.raises(OSError):
        list(AbuseIPDBSource(tmp_path).member_networks())


def test_asn_join_named_empty_roster_closed_set():
    """名册级(#1974):「member_networks 与 harvest 双双沿用基类」的
    Source 直系类(原始件在场时 member_networks → 未覆写 harvest 抛
    NotImplementedError,即 #1974 补修所钉的崩溃形状:缺省自 #1674 T6
    最后一步(2026-12-21 已合入)起已是解析器面,两个消费方对这三源
    今天就会崩)闭集恰为三个 ASN join 源——caida_asorg /
    insightflare_asn_blocklist / vps_providers(无 IP 成员面,审计表
    判「具名空面」,消费方把 NotImplementedError 收进具名空面,异常
    消息经日志 / errors 列表留痕,可分辨「未覆写的 harvest」与别的
    NotImplementedError),出现第四个漏网就红。

    依赖(#1974 review P3-2):名册完整性靠先把 ipdb._sources 全部
    模块导入再 __subclasses__() 递归——与
    test_handwritten_ip_list_guard 的名册判定同款 pkgutil 循环显式
    做,不靠「先跑的测试恰好导入过谁」的副作用。"""
    import importlib
    import pkgutil

    import ipdb._sources as _pkg
    from ipdb._source_base import Source

    for _m in pkgutil.iter_modules(_pkg.__path__):
        importlib.import_module(f"{_pkg.__name__}.{_m.name}")

    def _walk(cls, seen):
        for sub in cls.__subclasses__():
            if sub not in seen:
                seen.add(sub)
                _walk(sub, seen)

    seen: set = set()
    _walk(Source, seen)
    offenders = []
    for cls in seen:
        if not cls.__module__.startswith("ipdb."):
            continue   # 测试桩 / 工具 shim 不在名册
        if (cls.member_networks is Source.member_networks
                and cls.harvest is Source.harvest):
            offenders.append(cls.name)
    assert sorted(offenders) == [
        "caida_asorg", "insightflare_asn_blocklist", "vps_providers"]
