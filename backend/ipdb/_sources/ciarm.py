"""CIARM (CINS BadGuys) — IpListSource subclass.

CINS Score (cinsscore.com) publishes a passive-reputation list of IPs
observed attacking across a distributed sensor network; the BadGuys list
flags IPs with a high attack-reputation score. Plain IP list, no auth.
Not a fixed daily snapshot: a rolling 15,000-entry list with heavy churn
(measured 2026-11-29, two snapshots ~15h apart shared only 9,244 entries
— ~38% turnover; repo refetches every 12h, so the local copy always lags
the upstream list).

License note (2026-11-29): 主页称作为对社区的回馈共享("to give back to the
community by sharing valuable threat intelligence"),名单免密钥可直接下载;未见
明示许可条款(主页 https://www.cinsscore.com/,FAQ 404,2026-11-29 核)。

  https://cinsscore.com/list/ci-badguys.txt
"""
from ._base import IpListSource


class CiarmSource(IpListSource):
    name = "ciarm"
    # #1622 数据许可声明(主页无明示许可条款(2026-11-29 核,模块头注))
    data_license = "unknown"
    attribution = {"name": "CINS BadGuys (CINS Army)", "url": "https://cinsscore.com"}
    category = "threat"
    url = "https://cinsscore.com/list/ci-badguys.txt"
    filename = "ciarm_badguys.txt"
    fields = ("is_malicious",)
    classification_type = "blacklist"
    verdict = "malicious"
    stale_days = 1
    reliability = 0.60
    authoritative_for = ()
    infra_noise_filter = True          # 2026-11-29 翻开(#641);当日本地快照里名单 ∩ curated = 0,据此推得落库不变(未做带过滤重建的实测;生产存量若有 curated 地址靠 12 小时刷新重建自愈),故不 bump HARVEST_REV(先例 #450/#514/#439,账本见 _lmdb.py HARVEST_REV 注)
    cidr_rows = False                  # 纯单 IP 名单源(#1516 候选清单):静态 CIDR 扫描 0 token + sampling_compare --cidr-off 零漂移实测
    provenance_tier = "B"              # 社区传感器名单(#641:显式写出基类默认值)
