"""drb-ra C2IntelFeeds — CsvSource subclass.

Aggregated C2 IP feed (github.com/drb-ra/C2IntelFeeds, IPC2s-30day.csv),
auto-committed daily from proactive Shodan-style hunts. Rows carry a
confidence label ("Possible Cobaltstrike C2 IP") — "Possible" grade, so the
verdict is ``suspicious`` and the label survives verbatim in
``native_categories``. Aggregator → derived=True (lineage dedup).

Format: ``#ip,ioc`` comment header, then ``<ip>,<label>`` rows.

License: CC BY-NC-SA 4.0 (upstream License.md; see class-body note).
"""
from ._base import CsvSource


class DrbRaSource(CsvSource):
    name = "drb_ra"
    # #1510 切片 1:CC BY-NC-SA 4.0,条款出处 = 仓内 License.md
    # (https://github.com/drb-ra/C2IntelFeeds/blob/master/License.md,
    # export-repo PR #12 记录 verified 2026-12-19)
    data_license = "CC-BY-NC-SA-4.0"
    attribution = {"name": "drb-ra C2IntelFeeds", "url": "https://github.com/drb-ra/C2IntelFeeds"}
    category = "threat"
    url = ("https://raw.githubusercontent.com/drb-ra/C2IntelFeeds/"
           "master/feeds/IPC2s-30day.csv")
    filename = "drb_ra.csv"
    fields = ("is_malicious",)
    classification_type = "c2-server"
    verdict = "suspicious"
    stale_days = 2
    reliability = 0.50                   # "Possible"-grade aggregator output
    derived = True                       # aggregator: lineage dedup (spec 2026-08-29 §3.3)
    provenance_tier = "C"                # C=聚合派生(S21):搜索衍生镜像 tracker
    authoritative_for = ()
    infra_noise_filter = False         # 显式关:存量源行为不变(#531;基类默认已翻 True)

    def parse_row(self, row: list[str]) -> dict | None:
        if not row or row[0].lstrip().startswith("#"):
            return None                  # "#ip,ioc" header comment
        out = {
            "_ip": row[0].strip(),
            "classification_type": self.classification_type,
            "verdict": self.verdict,
        }
        if len(row) > 1:
            label = row[1].strip()
            if label:
                out["native_categories"] = [label]
        return out
