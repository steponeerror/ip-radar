"""covered/六态回写的行为钉(#656 返工:变异 M5 补口 + 收口路由钉)。

两个关注点:
1. commit_dual_family 提交尾的五槽回写(_count/_count6/_covered_ips/
   _covered_v6_nets/_loaded_at)每条都有测试钉住——五槽全在盘上旁表或
   墙钟有可观测面,删任何一处回写即红(变异 M1–M5 的固化)。
2. 三条重建车道(Source harvest / firehol / ipinfo_lite)都经
   commit_dual_family 收口(monkeypatch 计数器钉「恰调一次」),源直调
   rebuild_dual_family 手写尾巴的旧模式回潮即红。
"""
from pathlib import Path

import pytest

from ipdb._sources.firehol import FireholBlocklistSource
from ipdb._sources._lmdb import count_path, cov_path
from ipdb._source_base import Source
from ipdb._sources.ipinfo_lite import IPinfoLiteSource

from ipdb._evidence import Evidence


class TinyList(Source):
    """Source harvest 车道最小夹具(物化;流式车道调用点同一,不另建)。"""

    name = "covered_tiny"
    category = "block"
    filename = "covered_tiny.txt"
    url = ""
    single_evidence = False

    def download(self, token=None):
        pass

    def harvest(self):
        ev = Evidence(classification_type="blacklist", verdict="malicious",
                      reliability="A")
        for cidr in ("1.2.3.0/24", "5.6.7.8/32", "2001:db8::/48"):
            yield cidr, ev


def _make_tiny(tmp_path: Path) -> Source:
    (tmp_path / "tiny").mkdir()
    s = TinyList(tmp_path / "tiny")
    s._path.write_text("ignored\n")          # 存在性检查用,内容不走 harvest
    return s


def _make_firehol(tmp_path: Path) -> FireholBlocklistSource:
    d = tmp_path / "firehol"
    d.mkdir()
    s = FireholBlocklistSource(d, selected_lists=["bogons"])
    s._path.mkdir()
    (s._path / "bogons.netset").write_text("# c\n9.9.9.0/24\n2001:db8:1::/48\n")
    return s


def _make_ipinfo_lite(tmp_path: Path) -> IPinfoLiteSource:
    d = tmp_path / "ipinfo_lite"
    d.mkdir()
    s = IPinfoLiteSource(d)
    s._path.write_text(
        "network,country,country_code,continent,continent_code,"
        "asn,as_name,as_domain\n"
        "1.0.0.0/24,Australia,AU,Oceania,OC,AS13335,Cloudflare,cloudflare.com\n")
    return s


def _assert_tail_matches_sidecars(src) -> None:
    """提交尾五槽回写逐项对盘上旁表(M5 补口:_loaded_at 原先无测试)。"""
    assert src._loaded_at > 0                              # 墙钟已落(初值 0.0)
    assert src._count == int(count_path(src._lmdb_base).read_text())
    assert src._count6 == int(count_path(src._lmdb6_base).read_text())
    assert src._covered_ips == int(cov_path(src._lmdb_base).read_text())
    assert src._covered_v6_nets == int(cov_path(src._lmdb6_base).read_text())


@pytest.mark.parametrize("make", [_make_tiny, _make_firehol, _make_ipinfo_lite],
                         ids=["source-harvest", "firehol", "ipinfo-lite"])
def test_commit_tail_five_slots_match_sidecars(tmp_path, make):
    """#656 变异 M5 补口:三车道重建后,提交尾回写的五槽逐项等于盘上
    .count/.cov 旁表、_loaded_at 非空——删任一回写即红(此前 _loaded_at
    无任何测试,删了不红)。"""
    src = make(tmp_path)
    n = src.rebuild()
    assert n == src._count > 0
    _assert_tail_matches_sidecars(src)


def test_three_lanes_route_through_commit_dual_family(tmp_path, monkeypatch):
    """#656 结构守卫的行为钉:三条车道各跑一次 rebuild,commit_dual_family
    恰被调一次(站点是函数内 import,patch 模块属性即生效)。源直调
    rebuild_dual_family 手写尾巴的旧模式回潮即红。"""
    import ipdb._sources._lmdb as lmdb_mod

    real = lmdb_mod.commit_dual_family
    calls = []

    def counting(*a, **kw):
        calls.append(1)
        return real(*a, **kw)

    monkeypatch.setattr(lmdb_mod, "commit_dual_family", counting)

    for make in (_make_tiny, _make_firehol, _make_ipinfo_lite):
        before = len(calls)
        src = make(tmp_path)
        assert src.rebuild() > 0
        assert len(calls) == before + 1, (
            f"{make.__name__}: rebuild() 后 commit_dual_family 调用数 "
            f"{len(calls) - before}(期望 1)——车道绕过了收口")
