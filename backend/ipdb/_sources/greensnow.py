"""GreenSnow — IpListSource subclass.

greensnow.co publishes a blocklist of malicious IPs (compromised machines
observed attacking). Migrated to an independent subdomain after the legacy
``/list`` path 404'd; plain IP list, no auth, daily cadence.

  https://blocklist.greensnow.co/greensnow.txt
"""
from ._base import IpListSource


class GreensnowSource(IpListSource):
    name = "greensnow"
    # #1622 数据许可声明(上游无数据许可声明入档(#1622 待所有者补证))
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
