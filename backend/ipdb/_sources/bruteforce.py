"""BruteForceBlocker — Source subclass (SSH brute-force attacker IPs).

danger.rulez.sk publishes IPs reported for SSH brute-force attacks across a
community sensor network, with last-reported timestamp and report count.
Format (tab-separated, ``#`` comment header):

    # IP\t# Last Reported\tCount\tID
    195.178.110.137\t\t# 2026-07-22 00:59:47\t\t30\t2836349

IP is the corroboration axis; ``first_seen`` (recency) drives time-decay and
``reporter_count`` carries the community report count. No auth, ~hourly
cadence.

  https://danger.rulez.sk/projects/bruteforceblocker/blist.php
"""
import ipaddress

from .._source_base import Source, _scan_until_record
from .._evidence import Evidence


def _is_record_line(line: str) -> bool:
    """bruteforce 探针谓词(#1281):合法 IPv4(# 后任意,与 harvest
    同口径)。"""
    s = line.strip()
    if not s or s.startswith("#"):
        return False
    try:
        ipaddress.IPv4Address(s.partition("#")[0].strip())
    except ValueError:
        return False
    return True


class BruteforceSource(Source):
    name = "bruteforce"
    # #1622 数据许可声明(BruteForceBlocker 无数据许可声明入档(#1622 待所有者补证))
    data_license = "unknown"
    attribution = {"name": "BruteForceBlocker (danger.rulez.sk)", "url": "https://danger.rulez.sk/projects/bruteforceblocker/"}
    category = "threat"
    url = "https://danger.rulez.sk/projects/bruteforceblocker/blist.php"
    filename = "bruteforce_blocker.txt"
    fields = ("is_malicious",)
    classification_type = "brute-force"
    verdict = "malicious"
    stale_days = 1
    reliability = 0.60
    authoritative_for = ()
    infra_noise_filter = False         # 显式关:存量源行为不变(#531;基类默认已翻 True)
    cidr_rows = False                  # 纯单 IP 名单源(#1516 候选清单):静态 CIDR 扫描 0 token + sampling_compare --cidr-off 零漂移实测
    # #667:载荷去重率 1.000(v4,2026-11-30 主检出真纪元量得,文档仓
    # docs/reports/2026-11-29-lookup-parallel/658/dev/ 下的 dedup_table.py
    # 同口径)≥ 0.9 → 证据内联,不字典化。读数出处(文档仓,不入主仓;数字记在工单 #667) docs/reports/2026-11-29-
    # lookup-parallel/667/work-log.md。
    intern_payloads = False
    # #704 PR3b':批量写法。内联源无描述符键,翻了安全:v4 51.5% 有序
    # (乱序,fact-pack-pr3bprime.md §2.1),不开 records_sorted(乱序
    # 无追加红利);本票读数:产物 159,744=159,744(±0)、逐键 SAME
    # (704-pr3bprime/work-log-impl.md 对拍表)。
    rebuild_write_mode = "batched"

    def validate_content(self, text: str) -> str | None:
        """#1164 形状守卫(#1281 起循环骨架收在
        ``_source_base._scan_until_record``):至少一行是「合法 IPv4
        (# 后任意)」——与本类 harvest() 的行口径一致,只扫一遍、
        认出首条即过,不重跑解析;探针谓词留在本源。"""
        reason = super().validate_content(text)
        if reason is not None:
            return reason
        return _scan_until_record(text.splitlines(), _is_record_line,
                                  "no record-shaped line")

    def harvest(self):
        with open(self._path, "r", encoding="utf-8") as f:
            for line in f:
                s = line.strip()
                if not s or s.startswith("#"):
                    continue
                ip_part, _, rest = s.partition("#")
                ip = ip_part.strip()
                try:
                    ipaddress.IPv4Address(ip)
                except ValueError:
                    continue
                toks = rest.split()
                first_seen = (toks[0] + "T" + toks[1]) if len(toks) >= 2 else None
                report_count: int | None = None
                if len(toks) >= 3 and toks[2].isdigit():
                    report_count = int(toks[2])
                yield ip, Evidence(
                    classification_type=self.classification_type,
                    verdict=self.verdict,
                    first_seen=first_seen,
                    reliability=self.reliability,
                    reporter_count=report_count,
                )
