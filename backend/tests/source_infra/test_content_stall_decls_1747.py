"""#1747:盲区两源的停更容忍窗口声明钉住测试(2026-12-21 所有者裁「按推荐」)。

文件名带票号,避免与 #1765 的 test_content_stall_decls.py 撞名(design
-1747-blindspot 拆票建议里本可并进 #1765,实际独立成 PR)。每个值
的出处写在断言旁注;调查全文见 docs 仓 design-1747-blindspot.md。
"""
from ipdb._sources.infra_services import InfraServicesSource
from ipdb._sources.jp_mobile_carriers import JpMobileCarriersSource


def test_jp_mobile_carriers_content_stall_days_pinned():
    # design-1747-blindspot §3.2(a)/§4 问题 1 推荐(2026-12-21 所有者裁「按推荐」):上游实测
    # 21/22 个月一更(facts.md A2),720 ≈ 最长间隔 + 余量;#1744 缺省线
    # 42 天会在 2027-01-29 起常亮。
    assert JpMobileCarriersSource.content_stall_days == 720


def test_jp_mobile_carriers_stale_days_pinned():
    # design-1747-blindspot §3.2(b) 推荐(2026-12-21 所有者裁重开 2026-12-18 裁决):
    # 28 天 = 14 天排期周期「漏两轮」;原 400 天档 = 28.6 个周期,真盲区。
    assert JpMobileCarriersSource.stale_days == 28


def test_jp_mobile_carriers_refresh_period_unchanged():
    # stale_days 改档不得带动重拉节奏(#1169 旋钮分工;_scheduler._due_at
    # 有声明周期就用声明值)。
    assert JpMobileCarriersSource.refresh_period_h == 336


def test_infra_services_content_stall_days_pinned():
    # design-1747-blindspot §3.2(c) 推荐:表即代码,显式声明「永不按内容
    # 年龄告警」;零行为变化(今天靠周期 = 36500 天间接同效)。内容复查
    # 节拍 = 季度留存复查固定条目(doc/SOURCE-ADMISSION.md §3.4)。
    assert InfraServicesSource.content_stall_days == 36500
