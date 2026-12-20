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
    提交期 spy 思路;不建 staging、不写盘)。"""
    captured: list = []

    def _spy(source, records, cov4=0, cov6=0, progress=None, raw_sig0=None):
        # 证据 = dict 列表(行车道 [dict(insert_data)],CSV 车道 acc 值);
        # 逐条浅拷贝让证据内容能断言(review-1708 P2-7),不止键序列
        captured.extend((net, [dict(e) for e in ev])
                        for net, ev in records)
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
