"""GreenSnow — IpListSource subclass.

greensnow.co publishes a blocklist of malicious IPs (compromised machines
observed attacking). Migrated to an independent subdomain after the legacy
``/list`` path 404'd; plain IP list, no auth, daily cadence.

  https://blocklist.greensnow.co/greensnow.txt

#1747 许可停用·代码钉死(2026-12-21 所有者裁):上游主页脚注明文
「Reproduction or republication strictly prohibited.」,与本项目转载发布
相抵 —— 已按 doc/SOURCE-ADMISSION.md §3.3 停用(可逆,数据留
盘)的代码钉死变体进 _registry._LICENSE_DISABLED;撤源五步或书面豁免另行裁(2026-12-21 所有者裁第一步停用/摘除)。
条款摘录与查证过程见文档仓 facts-1741-licenses.md。

#1791(2026-12-22 所有者裁):上游条款要点 = 主页脚注「禁止转载」
(facts-1741-licenses.md);按 2026-12-22 所有者裁决,第二上游条款只记录不
采取动作。本源停用系其直接上游条款所致(#1747),维持不变。
"""
from ._base import IpListSource


class GreensnowSource(IpListSource):
    name = "greensnow"
    # #1622 数据许可声明;#1747:上游明文禁转载(冲突,2026-12-21 所有者裁),源已停用
    data_license = "unknown"
    attribution = {"name": "GreenSnow", "url": "https://blocklist.greensnow.co"}
    category = "threat"
    url = "https://blocklist.greensnow.co/greensnow.txt"
    filename = "greensnow.txt"
    fields = ("is_malicious",)
    classification_type = "blacklist"
    verdict = "malicious"
    stale_days = 1
    # #1169:上游 daily cadence 日更,声明刷新周期后一天只刷一次
    refresh_period_h = 24
    reliability = 0.60
    derived = True                        # 聚合器:谱系去重用(spec 2026-08-29 §3.3)
    provenance_tier = "C"                 # C=聚合派生(S21):OC=1.0 w/ firehol
    authoritative_for = ()
    infra_noise_filter = False         # 显式关:存量源行为不变(#531;基类默认已翻 True)
    cidr_rows = False                  # 纯单 IP 名单源(#1516 候选清单):静态 CIDR 扫描 0 token + sampling_compare --cidr-off 零漂移实测
