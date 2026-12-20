"""Binary Defense banlist (ATIF) — IpListSource subclass.

Honeypot-network attacker IP banlist from Binary Defense Systems. Plain IPv4
list, '#' comments. License: public use only, no commercial resale (per feed
header) — accepted for non-commercial use. Undifferentiated honeypot attacks
map to the generic ``blacklist`` slot (Convention 2: no force-fit).
"""
from ._base import IpListSource


class BinaryDefenseSource(IpListSource):
    name = "binarydefense"
    # #1510 切片 1:ATIF feed header: may not be used for commercial resale or in products that charge fees (export-repo PR #12 verified 2026-12-19)
    data_license = "LicenseRef-BinaryDefense-Banlist-NC"
    # #1565(2026-12-20 实测):www 主域对 banlist.txt 回 301 → 裸域直连 200
    # (text/plain),去掉 www 前缀消掉下载层的重定向告警(feed URL rot 早期信号)。
    attribution = {"name": "Binary Defense", "url": "https://binarydefense.com/banlist.txt"}
    category = "threat"
    url = "https://binarydefense.com/banlist.txt"
    filename = "binarydefense_banlist.txt"
    fields = ("is_malicious",)          # decorative for typed sources; base uses classification_type
    classification_type = "blacklist"
    verdict = "malicious"
    stale_days = 1                       # continuously refreshed banlist
    reliability = 0.65                   # honeypot-sourced: automated but evidence-based
    authoritative_for = ()               # contributes to corroboration only (SM-F1:veto 机制不存在,措辞如实)
    honeypot_methodology = True          # 蜜罐法采集(S33):k_nonhoneypot 剔除
    infra_noise_filter = False         # 显式关:存量源行为不变(#531;基类默认已翻 True)
    cidr_rows = False                  # 纯单 IP 名单源(#1516 候选清单):静态 CIDR 扫描 0 token + sampling_compare --cidr-off 零漂移实测
