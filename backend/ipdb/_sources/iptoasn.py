import gzip
import logging
import shutil
from pathlib import Path

from .._evidence import Evidence
from .._source_base import Source
from ._base import DEFAULT_USER_AGENT
from ._download import download_file, CancelToken

logger = logging.getLogger(__name__)

_TSV_URL = "https://iptoasn.com/data/ip2asn-combined.tsv.gz"


class IPtoASNSource(Source):
    name = "iptoasn"
    # #1622 数据许可声明(iptoasn.com 数据许可未入档(#1622 待所有者补证))
    data_license = "unknown"
    attribution = {"name": "iptoasn.com", "url": "https://iptoasn.com"}
    category = "geo_asn"
    filename = "ip-to-asn.tsv"
    url = _TSV_URL
    fields = ("country_code", "asn", "as_name", "ip_range")
    # 2026-12-17 (#1170): 7→14。上游 ip2asn-combined.tsv.gz 自 2026-11-01 起 45 天未动,
    # 每次重拉都 260 秒重建(rebuild_cost.json);stale 告警比的是本地文件 mtime,每次重拉
    # 成功即清零时钟,上游停更结构性不响(#1170 事实包)——降频不影响告警,只省下载/重建。
    # 约束:必须小于 28 天(dbip_city 同款)。
    stale_days = 14
    # #1677(design-1677 §6-5,所有者 2026-12-21 裁「按推荐」):上游
    # 2026-11-01 起真停更(#1170),14 天档缺省线 42 天要等到 2027-01-09
    # 前后才点名;容忍窗口收紧到 21 天(设计件推荐值),早报。宁少算的
    # 方向不受影响:首见仍是下界(账本 11-28 才第一次带哈希)。
    content_stall_days = 21
    reliability = 0.90
    single_evidence = True   # one evidence per CIDR → stream load() (OOM guard)
    infra_noise_filter = False         # 良性源用不上;显式声明是 #531 契约(基类默认已翻 True)

    def __init__(self, data_dir: Path):
        super().__init__(data_dir)

    def download(self, token: CancelToken | None = None) -> None:
        gz_path = self._data_dir / "ip-to-asn.tsv.gz"
        tmp = self._path.with_suffix(self._path.suffix + ".tmp")
        logger.info("Downloading IPtoASN...")
        try:
            download_file(_TSV_URL, gz_path, token=token,
                          headers={"User-Agent": DEFAULT_USER_AGENT})
            with gzip.open(gz_path, "rb") as f_in:
                with open(tmp, "wb") as f_out:
                    shutil.copyfileobj(f_in, f_out)
            # 空检在换位之前:空文件落地 _path 会被下次 rebuild 吃掉(清库族)
            with open(tmp, "r", encoding="utf-8") as f:
                line_count = sum(1 for _ in f)
            if line_count == 0:
                raise RuntimeError("Downloaded file is empty")
            tmp.replace(self._path)
            logger.info(f"Downloaded IPtoASN ({line_count} lines)")
        finally:
            gz_path.unlink(missing_ok=True)
            tmp.unlink(missing_ok=True)

    def harvest(self):
        import ipaddress as _ipa
        with open(self._path, "r", encoding="utf-8") as f:
            for line in f:
                line = line.strip()
                if not line:
                    continue
                parts = line.split("\t")
                if len(parts) < 5:
                    continue
                try:
                    start = _ipa.ip_address(parts[0])
                    end = _ipa.ip_address(parts[1])
                    asn = int(parts[2])
                except (_ipa.AddressValueError, ValueError):
                    continue
                if asn == 0:
                    continue
                if start.version != end.version:
                    continue
                for cidr in _ipa.summarize_address_range(start, end):
                    yield str(cidr), Evidence(
                        asn=asn,
                        country_code=parts[3] or None,
                        as_name=parts[4] or None,
                        ip_range=str(cidr),
                    )
