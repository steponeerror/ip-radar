"""#1677:停更容忍窗口声明的钉住测试。

iptoasn=21 的值与消费机制已随 #1744 合入 master(那边另有一条钉);
本文件只钉「声明值不被误动」,每个值的出处(Last-Modified 实测日期、
调查编号)写在各源类旁注,调查全文见 docs 仓 research-1677-causes.md。
"""
from ipdb._sources.cdn_edges import CdnEdgesSource
from ipdb._sources.iptoasn import IPtoASNSource
from ipdb._sources.root_servers import RootServersSource


def test_iptoasn_content_stall_days_pinned():
    # 值由 #1744 钉(那边已有注释与测试);这里交叉钉住防误动。
    assert IPtoASNSource.content_stall_days == 21


def test_cdn_edges_content_stall_days_pinned():
    # Q20 所有者裁 2026-12-21:低频属正常(≥22 天组合 CSV 逐字节不变),60 天观察期起点。
    assert CdnEdgesSource.content_stall_days == 60


def test_root_servers_content_stall_days_pinned():
    # Q21 所有者裁 2026-12-21:IANA 一年改几次,180 天长线取代「永不」36500 原案。
    assert RootServersSource.content_stall_days == 180
