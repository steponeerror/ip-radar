"""f3cSystems honeypot scanner blocklist — CsvSource subclass.

`f3cSystems/BlockList_IP` (GitHub) publishes a CSV of scanner IPs observed by
Sekoia.io honeypot sensors, auto-committed every ~30 min. Each row carries
first/last-seen, a scan count, country, and — the feed's distinctive metadata —
a `scanner_types` list naming the scanner (PaloAlto / Censys / ssh / email …).

All rows are aggressive scanners → a single ``scanner`` classification. The
``scanner_types`` column becomes ``native_categories`` (top-level — CsvSource
stores the parse_row dict verbatim), while ``scan_count`` and ``country`` are
feed-specific and ride in ``extra`` (country is left to the authoritative geo
axis, ipinfo_lite). Timestamps
match the threatfox/abuse.ch space-separated shape, so confidence decay parses.
"""
from ._base import CsvSource


class F3cSystemsSource(CsvSource):
    name = "f3csystems"
    # #1622 数据许可声明(上游无数据许可声明入档(#1622 待所有者补证))
    data_license = "unknown"
    attribution = {"name": "f3cSystems", "url": "https://github.com/f3cSystems"}
    category = "threat"
    url = ("https://raw.githubusercontent.com/f3cSystems/BlockList_IP/"
           "main/blacklist.csv")
    filename = "f3csystems.csv"
    fields = ("is_malicious",)
    classification_type = "scanner"
    verdict = "malicious"
    stale_days = 1
    reliability = 0.60
    authoritative_for = ()
    delimiter = ","
    skip_lines = 1   # header: ip,first_seen,last_seen,scan_count,country,scanner_types
    infra_noise_filter = False         # 显式关:存量源行为不变(#531;基类默认已翻 True)
    cidr_rows = False                  # 纯单 IP 名单源(#1516 候选清单):静态 CIDR 扫描 0 token + sampling_compare --cidr-off 零漂移实测
    # #667:载荷去重率 0.997(v4,2026-11-30 主检出真纪元量得,文档仓
    # docs/reports/2026-11-29-lookup-parallel/658/dev/ 下的 dedup_table.py
    # 同口径)≥ 0.9 → 证据内联,不字典化。读数出处(文档仓,不入主仓;数字记在工单 #667) docs/reports/2026-11-29-
    # lookup-parallel/667/work-log.md。
    intern_payloads = False
    # #704 PR3b':批量写法(no-writemap + 有序追加 + 不压实)。内联源
    # 无描述符键,输入 100% 有序(fact-pack-pr3bprime.md §2.1:v4 2,827
    # 行 100% 有序 dup 0)→ 追加全额生效,实测 append_fallback=0、产物
    # −5%、逐键 SAME(§2.2)。records_sorted 同开;声明不是正确性前提
    # (见 _base.py records_sorted 注释:声明错了退普通写并计数),
    # seal 日志 append_fallback>0 即复评信号。
    rebuild_write_mode = "batched"
    records_sorted = True

    def parse_row(self, row: list[str]) -> dict | None:
        if len(row) < 6:
            return None
        raw_types = row[5].strip()
        scanner_types = [s.strip() for s in raw_types.split(",") if s.strip()]
        extra: dict = {}
        try:
            scan_count = int(row[3])
            extra["scan_count"] = scan_count
        except ValueError:
            pass
        country = row[4].strip()
        if country:
            extra["country"] = country
        return {
            "_ip": row[0].strip(),
            "classification_type": self.classification_type,
            "verdict": self.verdict,
            "first_seen": row[1].strip(),
            "last_seen": row[2].strip(),
            "native_categories": scanner_types,   # top-level — CsvSource stores dict verbatim
            "extra": extra,
        }
