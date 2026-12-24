"""DShield recommended block list — Source subclass (top attacking /24s).

https://feeds.dshield.org/block.txt — tab-separated:
    start end prefix attacks as-name country abuse-mail
No last_seen upstream (attacks is a rolling count). Small feed (~20 rows,
top-20 attacking class C subnets). Direct source replaces what firehol's
aggregate drops (spec 2026-08-19 §4.5 D8/Q14-A).

License: CC BY-NC-SA 2.5 (feed header links creativecommons.org/licenses/
by-nc-sa/2.5/; see class-body note).
"""
import logging

from .._source_base import Source
from .._evidence import Evidence
from ._download import CancelToken, atomic_write_bytes, redact_url

logger = logging.getLogger(__name__)


class DshieldSource(Source):
    name = "dshield"
    # #1510 切片 1:CC BY-NC-SA **2.5** 由 feed 头注第 3 行的许可链接直接确立
    # (http://creativecommons.org/licenses/by-nc-sa/2.5/,2026-12-20 实读
    # https://feeds.dshield.org/block.txt 头注;export-repo PR #12 记录 verified
    # 2026-12-19)。PR #12 的记录只写 "some rights reserved",得不出版本号。
    data_license = "CC-BY-NC-SA-2.5"
    attribution = {"name": "DShield", "url": "https://feeds.dshield.org/block.txt"}
    category = "threat"
    url = "https://feeds.dshield.org/block.txt"
    filename = "dshield.txt"
    fields = ("is_malicious",)
    classification_type = "scanner"
    verdict = "malicious"
    stale_days = 1
    reliability = 0.70
    infra_noise_filter = False         # 显式关:存量源行为不变(#531;基类默认已翻 True)
    # #667:载荷去重率 0.900(v4,2026-11-30 主检出真纪元量得,文档仓
    # docs/reports/2026-11-29-lookup-parallel/658/dev/ 下的 dedup_table.py
    # 同口径)≥ 0.9 → 证据内联,不字典化。读数出处(文档仓,不入主仓;数字记在工单 #667) docs/reports/2026-11-29-
    # lookup-parallel/667/work-log.md。
    intern_payloads = False
    # #704 PR3b':批量写法。内联源无描述符键,翻了安全:v4 50% 有序
    # (乱序,fact-pack-pr3bprime.md §2.1),不开 records_sorted(乱序
    # 无追加红利);本票读数:时间 0.96×、产物 12,288=12,288(±0)、
    # 逐键 SAME(704-pr3bprime/work-log-impl.md 对拍表)。
    rebuild_write_mode = "batched"

    def download(self, token: CancelToken | None = None) -> None:
        self._data_dir.mkdir(parents=True, exist_ok=True)
        # #850:token 传进 _http_get(重试开跑前与退避期可取消,单次读体
        # 不中断 —— #497 合同边界;cloud_ranges #835 同款)。
        data = self._http_get(self.url, token=token)
        if not data.strip():
            raise RuntimeError(f"Empty response from {redact_url(self.url)}")
        # #1964 下载期内容守卫(#1956/#1962 同一把尺):HTTP 200 但坏体也
        # 可能是错误页;条目定义照 harvest 的列取法(非纯注释行、
        # ≥6 列、prefix 与 attacks 可 int),0 条 = 整次失败,
        # 不写盘、旧文件字节不动。
        from ._base import _pure_comment_line
        entries = 0
        for line in data.decode("utf-8", errors="ignore").splitlines():
            if not line.strip() or _pure_comment_line(line):
                continue
            cols = line.split("\t")
            if len(cols) < 6:
                continue
            try:
                int(cols[2])
                int(cols[3])
            except ValueError:
                continue
            entries += 1
        if not entries:
            raise RuntimeError(
                f"{self.name}: no entries parsed; likely an error page, "
                "existing data file kept")
        atomic_write_bytes(self._path, data)

    def harvest(self):
        with open(self._path, "r", encoding="utf-8", errors="ignore") as f:
            for line in f:
                line = line.strip()
                if not line or line.startswith("#"):
                    continue
                cols = line.split("\t")
                if len(cols) < 6:
                    continue
                start, _end, prefix, attacks, as_name, country = cols[:6]
                try:
                    attacks_n = int(attacks)
                    prefix_n = int(prefix)
                except ValueError:
                    continue
                # '-' is dshield's unknown-placeholder for as-name/country;
                # emit None rather than a literal '-' vote (final-review fix).
                as_name = as_name if as_name != "-" else None
                country = country if country != "-" else None
                yield f"{start}/{prefix_n}", Evidence(
                    classification_type=self.classification_type,
                    verdict=self.verdict,
                    reporter_count=attacks_n,
                    as_name=as_name,
                    country_code=country,
                )
