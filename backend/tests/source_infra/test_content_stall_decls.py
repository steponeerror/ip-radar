"""#1677(draft PR):停更容忍窗口声明的钉住测试。

master 尚无 `content_stall_days` 的消费机制(随 #1677 停更检测落地,
PRR #1744 在途);本文件只钉「声明值不被误动」,每个值的出处
(Last-Modified 实测日期、调查编号)写在各源类旁注,调查全文见
docs 仓 research-1677-causes.md。
"""
from ipdb._sources.cdn_edges import CdnEdgesSource
from ipdb._sources.iptoasn import IPtoASNSource
from ipdb._sources.root_servers import RootServersSource


def test_iptoasn_content_stall_days_pinned():
    # Q17 待裁:上游 2026-11-01 起真停更(实测 Last-Modified 2026-11-01
    # 09:38Z),21 天早报线;21 之外的值都要回所有者桌上。
    assert IPtoASNSource.content_stall_days == 21


def test_cdn_edges_content_stall_days_pinned():
    # Q20 待裁:低频属正常(≥22 天组合 CSV 逐字节不变),60 天观察期起点。
    assert CdnEdgesSource.content_stall_days == 60


def test_root_servers_content_stall_days_pinned():
    # Q21 待裁:IANA 一年改几次,180 天长线取代「永不」36500 原案。
    assert RootServersSource.content_stall_days == 180
