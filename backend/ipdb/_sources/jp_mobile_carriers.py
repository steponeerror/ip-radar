"""chromsh/japan-mobile-career-ip-address(日本四大运营商移动网段,#1178)。

数据 = GitHub 仓 main 分支四个 raw JSON(data/docomo.json / au.json /
softbank.json / rakuten.json),每份顶层 `ipv4` / `ipv6` 两键、各是 CIDR
字符串数组,别无字段——运营商身份只能靠「从哪个文件读的」携带。2026-10-24
快照实测:IPv4 765 段 / IPv6 49 段,四家之间零重叠(facts.md A1/A3)。

来源与取证口径(上游 README.md / SOURCES.md,2026-12-18 读):
- docomo 官方页 https://www.docomo.ne.jp/service/developer/smart_phone/spmode/index.html
- au 官方页 https://www.au.com/mobile/charge/internet-connection/network/
- softbank 官方页 https://s4.itc.softbank.jp/partner/home_tech1/index.cfm
  (本次核对轮全部抓取失败,旧数据全量维持、不认证为最新)
- rakuten 官方站无移动网段清单,现数据来自第三方 ASN 表(ipinfo.io
  AS138384 / AS23720 / AS10012)——上游自陈「ASN 归属不构成移动专网
  证据,固定回线误检风险残留」
- 总确认日 IPv4 2026-10-24 (UTC);`ipv6` 本轮未更新(旧值维持)。

许可:仓库无 LICENSE 文件(license 字段 null),「无许可证但公开发布」,
2026-12-18 所有者裁接(#1178);无署名义务,不进 CSV_ATTRIBUTION。

reliability 0.85:docomo / au 官方清单(人工整理);softbank 旧值维持;
rakuten 为 ASN 归属、有固定线路误检风险残留——取官档偏上、扣 rakuten
不确定性。

旋钮分开(#1169):refresh_period_h=336(14 天,12h 倍数且 ≥24h 合约)
管重拉节奏,上游真更新后两周内跟进(facts.md B4;2026-12-18 监工裁决
采纳)。stale_days=28 是过期判据(「漏两轮」,design-1747-blindspot
§3.2(b) 推荐,2026-12-21 所有者裁「按推荐」;原 400 天档是重拉跟着 stale_days 走的年代定的,
#1169 把节奏交给 refresh_period_h 后文件年龄平常不超 14 天,400 天线
= 28.6 个排期周期,停摆要 400 天才有人知道)。

content_stall_days=720:上游「源冻结」告警的容忍窗口(design-1747
-blindspot §3.2(a)/§4 问题 1 推荐,2026-12-21 所有者裁「按推荐」)——上游实测 2023-04 →
2025-01 → 2026-10,间隔 21/22 个月(≈640–670 天,facts.md A2),窗口
不短于最长间隔留一个月余量,否则每个周期都会有两百多天误报;#1744
合入后不声明则缺省线 42 天,最早 2027-01-29 起常亮。四地址都在
raw.githubusercontent.com,不回 Last-Modified,按上游时间戳判停更走
不通(design-1677 §3 实测)。代价:上游真停摆要 720 天才报,更早发现
靠季度留存复查人工看上游。

只提示不评分:authoritative_for=()(vps_geofeeds 同口径)——本源只覆盖
日本,且 rakuten 段来自第三方 ASN 表;将来来了全球移动数据源,不让一个
地区源在展示层压它。is_mobile 与 carrier 都发陈述(同一份数据既知「是
移动网段」也知道运营商名),弃权拼写 verdict=""(R17A-1:信息位不指控),
显示名进 native_types 给详情面板。v4/v6 两族都收,commit_dual_family
自动分流。只覆盖日本网段——查不到不代表不是移动网络(手册附录行文字
注明;cn_isp「仅大陆+港澳台」先例)。
"""
import ipaddress
import json
import logging
import os
from pathlib import Path

from .._evidence import Evidence
from .._source_base import Source
from ._base import DEFAULT_USER_AGENT, error_tail
from ._download import CancelToken, CancelledError, download_file
from ._retry import with_retries

logger = logging.getLogger(__name__)

_REPO = "https://github.com/chromsh/japan-mobile-career-ip-address"
_RAW_BASE = ("https://raw.githubusercontent.com/"
             "chromsh/japan-mobile-career-ip-address/main/data")

# (键, 显示名, 文件名, raw 直链, ipv4 段数下限)。显示名是 carrier 陈述
# 与详情面板的对外拼写(任务书 §2 定稿)。下限 ≈ 2026-10-24 快照段数
# (108 / 31 / 585 / 41)的一半,防截断 / 防端点换成别的内容;掉破下限 =
# 上游内容漂移,保留旧文件不落地(fail-closed,anycast_census._MIN_ROWS
# 同式)。
_FEEDS = (
    ("docomo", "NTT docomo", "docomo.json",
     f"{_RAW_BASE}/docomo.json", 50),
    ("au", "au", "au.json", f"{_RAW_BASE}/au.json", 15),
    ("softbank", "SoftBank", "softbank.json",
     f"{_RAW_BASE}/softbank.json", 250),
    ("rakuten", "Rakuten Mobile", "rakuten.json",
     f"{_RAW_BASE}/rakuten.json", 20),
)

# harvest 全表 v4 段合计下限:2026-10-24 快照 765;低于说明数据面变了,
# 宁可重建失败、旧纪元不动(宁少算,勿多算)。
_MIN_TOTAL_V4 = 400


class JpMobileCarriersSource(Source):
    name = "jp_mobile_carriers"
    # #1622 数据许可声明(仓库无 LICENSE 文件(手册源表 + 模块头注,2026-12-18 所有者裁接))
    data_license = "unknown"
    attribution = {"name": "chromsh/japan-mobile-career-ip-address", "url": "https://github.com/chromsh/japan-mobile-career-ip-address"}
    category = "asset"             # 基础设施角色(is_mobile 移动运营商网段)
    filename = "jp_mobile_carriers"  # 目录,四家各一份 JSON(vps_geofeeds 同式)
    url = None                     # 单源多端点(cn_isp/cloud_ranges/vps_geofeeds 先例);展示面链 _REPO
    fields = ("is_mobile", "carrier")
    authoritative_for = ()         # 只提示不评分:地区源不在展示层压全球源(vps_geofeeds 同口径)
    stale_days = 28                # 过期判据「漏两轮」(design-1747-blindspot §3.2(b) 推荐,2026-12-21 所有者裁「按推荐」;原 400 档见模块头注)
    refresh_period_h = 336         # 14 天重拉跟进上游更新(#1169 旋钮;2026-12-18 监工裁决)
    # 「源冻结」容忍窗口:上游 21/22 个月一更(facts.md A2),720 ≈ 最长
    # 间隔 + 余量(design-1747-blindspot §3.2(a) 推荐,2026-12-21 所有者裁「按推荐」;#1744 缺省线 42 天会常亮)
    content_stall_days = 720
    reliability = 0.85             # docomo/au 官方清单;softbank 旧值维持;rakuten ASN 归属有误检风险
    infra_noise_filter = False     # 良性源用不上;显式声明是 #531 契约(基类默认已翻 True)

    def download(self, token: CancelToken | None = None) -> None:
        """逐家拉 raw JSON → 内容守卫 → scratch `<file>.dl` → os.replace
        原子落地。

        单家失败 logger.warning 计数且保留旧中间文件,家名记
        self.last_partial_failure(scheduler 据此对 done-但-部分失败走
        backoff 封顶重试);四家全挂才 raise(cloud_ranges.download 同式,
        #1178 任务书定稿)。CancelledError 在记账前原样上抛(折进
        failed 会吞取消,#497 cn_isp/cloud_ranges 判例)。落盘前过内容
        守卫 _validate_feed(#1164 精神:200-OK 错误体当失败,自管
        download 在此自守)。传输经 with_retries(cn_isp 同式,#497:GitHub
        raw 单次抖一下不该直接记成部分失败)。注意 fail-closed 叠加:
        softbank 单家抓取失败时,其余三家 v4 合计仅 180 < _MIN_TOTAL_V4
        400,首建会被 harvest 下限拦下(任务书两数字叠加的结果;
        逐家失败容忍只在已有旧数据的重拉轮兑现)。"""
        self._path.mkdir(parents=True, exist_ok=True)
        failed: list[str] = []
        self.last_partial_errors = {}
        for key, _display, fname, url, min_v4 in _FEEDS:
            if token is not None and token.is_cancelled():
                raise CancelledError(f"{self.name} download cancelled")
            dest = self._path / fname
            scratch = dest.with_name(dest.name + ".dl")
            try:
                with_retries(
                    lambda: download_file(
                        url, scratch, token=token,
                        headers={"User-Agent": DEFAULT_USER_AGENT}),
                    what=f"{self.name}:{key}", token=token, log=logger)
                self._validate_feed(key, scratch.read_bytes(), min_v4)
                os.replace(scratch, dest)
                logger.info(f"jp_mobile_carriers: downloaded {key} ({fname})")
            except CancelledError:
                raise
            except Exception as e:
                failed.append(key)
                self.last_partial_errors[key] = error_tail(e)
                logger.warning(
                    f"jp_mobile_carriers: {key} download failed "
                    f"({fname}): {e} — keeping existing intermediate")
            finally:
                scratch.unlink(missing_ok=True)
        self.last_partial_failure = failed
        if len(failed) == len(_FEEDS):
            raise RuntimeError(
                f"all jp_mobile_carriers feeds failed to download: "
                f"{[f[0] for f in _FEEDS]}")

    @staticmethod
    def _validate_feed(key: str, data: bytes, min_v4: int) -> None:
        """内容守卫(#1178 任务书 §2.1 三条);不过 raise,旧文件保留。

        1. JSON 对象,`ipv4` 键存在且为非空列表;`ipv6` 可缺、可为空列表
           (softbank 现在 v6 为 0 条)。
        2. 每个元素是合法 CIDR(`ip_network(strict=False)` 不抛错);
           ipv4 列表不许混 v6,反之同理。
        3. ipv4 段数 ≥ min_v4(下限见 _FEEDS 注释)。
        """
        try:
            doc = json.loads(data.decode("utf-8"))
        except (UnicodeDecodeError, ValueError) as e:
            raise RuntimeError(f"{key}: not valid JSON: {e}") from e
        if not isinstance(doc, dict):
            raise RuntimeError(f"{key}: not a JSON object: {type(doc).__name__}")
        v4 = doc.get("ipv4")
        if not isinstance(v4, list) or not v4:
            raise RuntimeError(f"{key}: 'ipv4' missing or empty")
        v6 = doc.get("ipv6", [])
        if not isinstance(v6, list):
            raise RuntimeError(f"{key}: 'ipv6' not a list")
        for s in v4:
            try:
                net = ipaddress.ip_network(s, strict=False)
            except (ValueError, TypeError) as e:
                raise RuntimeError(f"{key}: invalid CIDR in ipv4: {s!r}") from e
            if net.version != 4:
                raise RuntimeError(f"{key}: v6 CIDR mixed into ipv4: {s!r}")
        for s in v6:
            try:
                net = ipaddress.ip_network(s, strict=False)
            except (ValueError, TypeError) as e:
                raise RuntimeError(f"{key}: invalid CIDR in ipv6: {s!r}") from e
            if net.version != 6:
                raise RuntimeError(f"{key}: v4 CIDR mixed into ipv6: {s!r}")
        if len(v4) < min_v4:
            raise RuntimeError(
                f"{key}: only {len(v4)} ipv4 CIDRs (<{min_v4}) — "
                f"existing file kept")

    def _data_files(self) -> list[Path]:
        # 四家文件清单:rebuild 签名守卫(raw_signature)与 health 的
        # 数据文件输入集统一走这里(cloud_ranges._data_files 同式,#465)。
        return [self._path / fname for _k, _d, fname, _u, _m in _FEEDS]

    def harvest(self):
        if not self._path.exists():
            return
        total_v4 = 0
        for _key, _display, fname, _u, _m in _FEEDS:
            p = self._path / fname
            if p.exists():
                total_v4 += len(json.loads(
                    p.read_bytes().decode("utf-8")).get("ipv4") or [])
        if total_v4 < _MIN_TOTAL_V4:
            raise RuntimeError(
                f"jp_mobile_carriers: harvest total {total_v4} ipv4 CIDRs "
                f"<{_MIN_TOTAL_V4} — data surface changed, refusing rebuild")

        for key, display, fname, _u, _m in _FEEDS:
            p = self._path / fname
            if not p.exists():
                logger.warning(f"jp_mobile_carriers: missing {key} "
                               f"intermediate ({fname}) — skipped")
                continue
            doc = json.loads(p.read_bytes().decode("utf-8"))
            bad = 0
            for cidr in (doc.get("ipv4") or []) + (doc.get("ipv6") or []):
                try:
                    ipaddress.ip_network(cidr, strict=False)
                except (ValueError, TypeError):
                    # 宁少算:非法 CIDR 计数跳过,不进库;逐家一行汇总 WARNING。
                    bad += 1
                    continue
                yield cidr, Evidence(
                    is_mobile=True,
                    carrier=display,
                    verdict="",     # 弃权拼写(R17A-1:信息位不指控)
                    native_types={"is_mobile": display},
                )
            if bad:
                logger.warning(
                    f"jp_mobile_carriers: {key} skipped {bad} invalid CIDR(s)")
