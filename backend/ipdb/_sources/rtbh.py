"""RTBH.com.tr national RTBH attacker list — IpListSource subclass.

Turkish RTBH project: 54 sensors in 50+ locations, algorithmic detection,
auto-blackholing DDoS-class malicious traffic sources via BGP
(list.rtbh.com.tr, updated intraday; methodology public). Publisher mission
is DDoS source isolation → dedicated ``ddos`` slot, this pool's first
dedicated ddos witness (tweetfeed tags were the only prior reach). No
explicit license on the feed endpoint — accepted for this self-hosted,
non-commercial OSS deployment by user ruling 2026-10-10 (discover FLAG
sign-off). Verified live 2026-10-10 (69.5k keys; Uniq 58.0%, N=300 vs pool;
not even in firehol's 342-feed catalog).
"""
from ._base import IpListSource


class RtbhSource(IpListSource):
    name = "rtbh"
    # #1622 数据许可声明(feed 端点无明示许可;自托管非商用部署经用户签核 2026-10-10(模块头注 + NEEDS))
    data_license = "LicenseRef-UserApproved-SelfHosted"
    attribution = {"name": "RTBH.com.tr", "url": "https://rtbh.com.tr"}
    category = "threat"
    url = "https://list.rtbh.com.tr/output.txt"
    filename = "rtbh.txt"
    fields = ("is_malicious",)
    classification_type = "ddos"
    verdict = "malicious"
    stale_days = 3                       # intraday updates; 3d silence = feed dead
    # #1612:refresh_period_h = 24(#1169 旋钮)——上游 intraday updates 而旧档
    # 3 天;账本 unchanged 0/10(explore-51,2026-12-20),提档代价 ~2.88s 重建/天。
    refresh_period_h = 24
    reliability = 0.70                   # 54-sensor algorithmic detection, no per-entry attribution
    authoritative_for = ()               # corroboration only (SM-F1)
    infra_noise_filter = False         # 显式关:存量源行为不变(#531;基类默认已翻 True)
