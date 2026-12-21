"""IPsum source — CsvSource subclass."""
from ._base import CsvSource


class IPsumSource(CsvSource):
    name = "ipsum"
    # #1741 数据许可声明(Unlicense;证据 = stamparm/ipsum 仓 license=Unlicense(gh api
    # repos/stamparm/ipsum/license 实核,README badge「License: The_Unlicense」;数据文件
    # ipsum.txt 在仓内,repo 许可覆盖;facts-1741),查证 2026-12-21)
    data_license = "Unlicense"
    attribution = {"name": "stamparm/ipsum", "url": "https://github.com/stamparm/ipsum"}
    category = "threat"
    url = "https://raw.githubusercontent.com/stamparm/ipsum/master/ipsum.txt"
    filename = "ipsum.txt"
    fields = ("is_malicious",)
    classification_type = "blacklist"
    verdict = "malicious"
    stale_days = 1
    reliability = 0.55
    derived = True                        # 聚合器:谱系去重用(spec 2026-08-29 §3.3)
    provenance_tier = "C"                 # C=聚合派生(S21):多黑名单频次聚合
    authoritative_for = ()
    delimiter = "\t"          # IPsum is tab-separated: "<ip>\t<count>"
    _min_count: int = 3
    infra_noise_filter = False         # 显式关:存量源行为不变(#531;基类默认已翻 True)

    def __init__(self, data_dir, min_count: int = 3):
        self._min_count = min_count
        super().__init__(data_dir=data_dir)

    def parse_row(self, row: list[str]) -> dict | None:
        if not row:
            return None
        # IPsum format: <ip>,<appearances>
        out = {"_ip": row[0].strip(),
               "classification_type": self.classification_type,
               "verdict": self.verdict}
        if len(row) > 1:
            try:
                appearances = int(row[1].strip())
            except ValueError:
                return None
            if appearances < self._min_count:
                return None
            out["reporter_count"] = appearances
        return out
