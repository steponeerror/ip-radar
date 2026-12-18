"""chromsh/japan-mobile-career-ip-address(日本四大运营商移动网段,#1178)。

数据 = GitHub 仓 main 分支四个 raw JSON(data/docomo.json / au.json /
softbank.json / rakuten.json),每份顶层 `ipv4` / `ipv6` 两键、各是 CIDR
字符串数组,别无字段——运营商身份只能靠「从哪个文件读的」携带,接入侧
放进 Evidence.native_types。2026-12-18 实测:IPv4 765 段 / IPv6 49 段,
四家之间零重叠(facts.md A1/A3)。

上游是维护者对运营商官方页面的**人工整理**(docomo/au 官方页;SoftBank
本次核对轮抓取失败全量维持旧值;Rakuten 段来自第三方 ASN 表且上游自陈
「ASN 归属不构成移动专网证据」,README/SOURCES.md 2026-12-18 读)——
非官方机读源,reliability 0.8(官方页人工整理档)。仓库无 LICENSE
(license 字段 null、无 LICENSE 文件),「无许可证但公开发布」,
2026-12-18 所有者裁接(#1178)。

两旋钮分开(#1169):stale_days=400 是过期判据——上游更新稀疏(实测
2023-04 → 2025-01 → 2026-10,间隔 21/22 个月,facts.md A2),400 天
免常年琥珀;refresh_period_h=336(14 天,12h 倍数且 ≥24h 合约)管重拉
节奏,上游真更新后两周内跟进,不必等一个 stale_days 周期(facts.md B4;
2026-12-18 监工裁决采纳)。stale_days 长的代价:「源冻结」告警对本源
基本静音(接受,所有者知情)。

is_mobile 走 asset 槽、弃权拼写 verdict=""(R17A-1:信息位不指控);
carrier 不发陈述,只留在 native_types 给详情面板看(#1178 任务书「可选
三项不做」)。v4/v6 两族都收,commit_dual_family 自动分流。只覆盖日本
网段(手册附录行文字注明;cn_isp「仅大陆+港澳台」先例)。
"""
import json
import logging
import os
from pathlib import Path

from .._evidence import Evidence
from .._source_base import Source
from ._base import DEFAULT_USER_AGENT
from ._download import CancelToken, CancelledError, download_file

logger = logging.getLogger(__name__)

_REPO = "https://github.com/chromsh/japan-mobile-career-ip-address"
_RAW_BASE = ("https://raw.githubusercontent.com/"
             "chromsh/japan-mobile-career-ip-address/main/data")

# (家名, 文件名, 段数下限)。下限按 2026-12-18 实测段数(v4+v6 合计)
# 留收缩余量:docomo 133、au 52、softbank 585(全 v4)、rakuten 44——
# 掉破下限 = 上游内容漂移,保留旧文件不落地(fail-closed,
# anycast_census._MIN_ROWS 同式)。
_CARRIERS = (
    ("docomo", "docomo.json", 50),
    ("au", "au.json", 10),
    ("softbank", "softbank.json", 100),
    ("rakuten", "rakuten.json", 10),
)


class JpMobileCarriersSource(Source):
    name = "jp_mobile_carriers"
    category = "asset"             # 基础设施角色(is_mobile 移动运营商网段)
    filename = "jp_mobile_carriers"  # 目录,四家各一份 JSON(cloud_ranges 同式)
    url = _REPO                    # 无单一权威下载端点;展示面链仓库页
    fields = ("is_mobile",)
    authoritative_for = ("is_mobile",)
    stale_days = 400               # 过期判据:上游实测 21/22 个月一更(facts.md A2/B4)
    refresh_period_h = 336         # 14 天重拉跟进上游更新(#1169 旋钮;2026-12-18 监工裁决)
    reliability = 0.8              # 对官方页面的人工整理,非官方机读源
    infra_noise_filter = False     # 良性源用不上;显式声明是 #531 契约(基类默认已翻 True)

    def download(self, token: CancelToken | None = None) -> None:
        """逐家拉 raw JSON → scratch `<file>.dl` → os.replace 原子落地。

        单家失败 logger.warning 计数且保留旧中间文件,家名记
        self.last_partial_failure(scheduler 据此对 done-但-部分失败走
        backoff 封顶重试);全挂才 raise(cloud_ranges.download 同式,
        #1178 任务书定稿)。CancelledError 在记账前原样上抛(折进
        failed 会吞取消,#497 cn_isp/cloud_ranges 判例)。落盘前过形状
        守卫:顶层恰 ipv4/ipv6 两键、各是列表、CIDR 总数 ≥ 家下限
        (#1164 精神:200-OK 错误体当失败,自管 download 在此自守)。"""
        self._path.mkdir(parents=True, exist_ok=True)
        failed: list[str] = []
        self.last_partial_errors = {}
        for carrier, fname, min_rows in _CARRIERS:
            if token is not None and token.is_cancelled():
                raise CancelledError(f"{self.name} download cancelled")
            dest = self._path / fname
            scratch = dest.with_name(dest.name + ".dl")
            try:
                url = f"{_RAW_BASE}/{fname}"
                download_file(url, scratch, token=token,
                              headers={"User-Agent": DEFAULT_USER_AGENT})
                n = self._count_cidrs(carrier, scratch.read_bytes(), min_rows)
                os.replace(scratch, dest)
                logger.info(f"jp_mobile_carriers: downloaded {carrier} ({n} CIDRs)")
            except CancelledError:
                raise
            except Exception as e:
                failed.append(carrier)
                self.last_partial_errors[carrier] = str(e)[:200]
                logger.warning(
                    f"jp_mobile_carriers: {carrier} download failed "
                    f"({fname}): {e} — keeping existing intermediate")
            finally:
                scratch.unlink(missing_ok=True)
        self.last_partial_failure = failed
        if len(failed) == len(_CARRIERS):
            raise RuntimeError(
                f"all jp_mobile_carriers feeds failed to download: "
                f"{[c[0] for c in _CARRIERS]}")

    @staticmethod
    def _count_cidrs(carrier: str, data: bytes, min_rows: int) -> int:
        """形状守卫 + 段数下限;过则返回段数,不过 raise(旧文件保留)。"""
        try:
            doc = json.loads(data.decode("utf-8"))
        except (UnicodeDecodeError, ValueError) as e:
            raise RuntimeError(f"{carrier}: not valid JSON: {e}") from e
        if (not isinstance(doc, dict)
                or set(doc.keys()) != {"ipv4", "ipv6"}
                or not isinstance(doc["ipv4"], list)
                or not isinstance(doc["ipv6"], list)):
            raise RuntimeError(
                f"{carrier}: shape drift — expected top-level ipv4/ipv6 "
                f"lists, got {type(doc).__name__}")
        n = len(doc["ipv4"]) + len(doc["ipv6"])
        if n < min_rows:
            raise RuntimeError(
                f"{carrier}: only {n} CIDRs (<{min_rows}) — existing file kept")
        return n

    def _data_files(self) -> list[Path]:
        # 四家文件清单:rebuild 签名守卫(raw_signature)与 health 的
        # 数据文件输入集统一走这里(cloud_ranges._data_files 同式,#465)。
        return [self._path / fname for _c, fname, _m in _CARRIERS]

    def harvest(self):
        if not self._path.exists():
            return
        import ipaddress
        for carrier, fname, _min in _CARRIERS:
            p = self._path / fname
            if not p.exists():
                logger.warning(f"jp_mobile_carriers: missing {carrier} "
                               f"intermediate ({fname}) — skipped")
                continue
            doc = json.loads(p.read_bytes().decode("utf-8"))
            bad = 0
            for key in ("ipv4", "ipv6"):
                for cidr in doc[key]:
                    try:
                        ipaddress.ip_network(cidr)
                    except ValueError:
                        # 宁少算:非法 CIDR 计数跳过,不进库;逐家一行汇总
                        # WARNING(#1178 任务书:计数跳过 + 一行 WARNING)。
                        bad += 1
                        continue
                    yield cidr, Evidence(
                        is_mobile=True,
                        verdict="",     # 弃权拼写(R17A-1:信息位不指控)
                        native_types={"is_mobile": carrier},
                    )
            if bad:
                logger.warning(
                    f"jp_mobile_carriers: {carrier} skipped {bad} invalid CIDR(s)")
