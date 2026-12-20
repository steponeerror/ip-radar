"""Knock-Knock honeypot attacker blocklist — IpListSource subclass.

First-party multi-protocol honeypot fleet (knock-knock.net; SSH/Telnet/FTP/RDP/
SMB/SIP/HTTP/SMTP, methodology + detection code public in repo = auditable
derivation). Month-window attacker IPs, regenerated hourly. Flat list carries
no per-protocol signal → undifferentiated honeypot attackers map to
``blacklist`` (binarydefense twin precedent; Convention 2: no force-fit).
Repo MIT, feed free, no auth. Verified live 2026-10-10 (37.7k month / 194k
year keys; Uniq 54.7%, N=300 vs pool).
"""
from ._base import IpListSource


class KnockKnockSource(IpListSource):
    name = "knock_knock"
    # #1622 数据许可声明(上游无数据许可声明入档(#1622 待所有者补证))
    data_license = "unknown"
    attribution = {"name": "Knock-Knock honeypot", "url": "https://knock-knock.net"}
    category = "threat"
    url = "https://knock-knock.net/static/ip-blocklist-month.txt"
    filename = "knock_knock.txt"
    fields = ("is_malicious",)
    classification_type = "blacklist"
    verdict = "malicious"
    stale_days = 3                       # hourly regen; 3d silence = feed dead
    # #1612:refresh_period_h = 24(#1169 旋钮)——上游 hourly regen 而旧档 3 天;
    # 账本 unchanged 0/10(explore-51,2026-12-20),提档代价 ~2.88s 重建/天。
    refresh_period_h = 24
    reliability = 0.70                   # measured attacks, single-network geo bias
    authoritative_for = ()               # corroboration only (SM-F1)
    honeypot_methodology = True          # 蜜罐法采集(S33):k_nonhoneypot 剔除
    infra_noise_filter = False         # 显式关:存量源行为不变(#531;基类默认已翻 True)
    cidr_rows = False                  # 纯单 IP 名单源,原始文件实测零网段 token(#1506 首批示范)
