"""Turris Sentinel Greylist — CsvSource subclass.

CZ.NIC's distributed-router greylist: IPs that probed Turris Omnia sensors.
Format: ``Address,Tags`` with a quoted comma-list of observed protocols
(ftp/http/smtp/telnet...). Regenerated continuously; recommend daily refresh.

License: CC BY-NC-SA 4.0 (view.sentinel.turris.cz/greylist-data/LICENSE.txt)
— non-commercial; user-approved 2026-09-01 for this non-commercial tool.

All rows are protocol probes → single ``scanner`` classification,
``malicious`` verdict (2026-09-29 regrade: sensor-observation class aligned
with dshield/ciarm/dataplane — same epistemics, same word; the FP-risk
discount lives in reliability 0.60, the sole discount axis).
Protocols survive verbatim in ``native_categories`` (f3csystems precedent).
"""
from ._base import CsvSource


class TurrisGreylistSource(CsvSource):
    name = "turris_greylist"
    # #1510 切片 1:LICENSE.txt at view.sentinel.turris.cz/greylist-data (module note; user-approved 2026-09-01 for self-hosted use only)
    data_license = "CC-BY-NC-SA-4.0"
    attribution = {"name": "Turris Sentinel Greylist", "url": "https://view.sentinel.turris.cz/greylist-data/"}
    category = "threat"
    url = "https://view.sentinel.turris.cz/greylist-data/greylist-latest.csv"
    filename = "turris_greylist.csv"
    fields = ("is_malicious",)
    classification_type = "scanner"
    verdict = "malicious"
    stale_days = 1
    reliability = 0.60
    authoritative_for = ()
    skip_lines = 1   # header: Address,Tags
    infra_noise_filter = False         # 显式关:存量源行为不变(#531;基类默认已翻 True)
    cidr_rows = False                  # 纯单 IP 名单源(#1516 候选清单):静态 CIDR 扫描 0 token + sampling_compare --cidr-off 零漂移实测

    def parse_row(self, row: list[str]) -> dict | None:
        if len(row) < 2:
            return None
        tags = [t.strip() for t in row[1].split(",") if t.strip()]
        return {
            "_ip": row[0].strip(),
            "classification_type": self.classification_type,
            "verdict": self.verdict,
            "native_categories": tags,
        }
