"""SiberKapan threat feed — IpListSource subclass.

Turkish honeypot network + FortiGate/nginx sensor blocklist (siberkapan.org,
official MISP default feed). Plain IPv4 list with '#' headers; regenerated
daily. Undifferentiated sensor abuse maps to the generic ``blacklist`` slot
(Convention 2: no force-fit). Turkish-infra focus biases the geo mix.
"""
from ._base import IpListSource


class SiberKapanSource(IpListSource):
    name = "siberkapan"
    # #1622 数据许可声明(上游无数据许可声明入档(#1622 待所有者补证))
    data_license = "unknown"
    attribution = {"name": "SiberKapan", "url": "https://siberkapan.org"}
    category = "threat"
    url = "https://siberkapan.org/api/v1/list/txt"
    filename = "siberkapan.txt"
    fields = ("is_malicious",)
    classification_type = "blacklist"
    verdict = "malicious"
    stale_days = 1
    # #1169:上游每天重新生成一次,声明刷新周期后一天只刷一次
    refresh_period_h = 24
    reliability = 0.60                   # sensor-sourced: automated but evidence-based
    authoritative_for = ()
    infra_noise_filter = False         # 显式关:存量源行为不变(#531;基类默认已翻 True)
    cidr_rows = False                  # 纯单 IP 名单源(#1516 候选清单):静态 CIDR 扫描 0 token + sampling_compare --cidr-off 零漂移实测
    # 蜜罐派生声明(#796 裁 2026-12-03):本源即传感器舰队(蜜罐网 +
    # FortiGate/nginx sensor)一手采集,派生成员不计入 k_nonhoneypot
    # 证人(宁少算)。阳性锚清单 v3 采样日(2026-11-29)尚未声明,其
    # 指控留在 2 条锚的 nonhoneypot_sources_at_sampling 历史记录里——
    # 记录不改,现行口径自本声明起剔除。
    honeypot_methodology = True
