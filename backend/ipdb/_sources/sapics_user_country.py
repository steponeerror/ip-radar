"""sapics/ip-location-db — user-country 子库(#1355)。

上游构成:五家 RIR delegated 统计 + Route Views/RIPE RIS BGP 数据 + 全网
运营商 geofeed(RFC 8805/9632)的**独立编译**,日更;user = 终端用户所在国
(server = 物理服务器/中继点,README 自注两者大多一致——2026-12-18 实测
600 样本 100% 同值,故不收 server-country)。

许可:PDDL(README 逐子库声明,原句 "free use without attribution");
repo 级无 LICENSE,接的是 user-country 子库的 PDDL 条款,不进
CSV_ATTRIBUTION。

节奏与覆盖(均 2026-12-18 实测):近 100 commit 间隔中位 1.00 天、最大
1.34 天 → stale_days 7(7 倍余量);IPv4 307,512 段 / 250 国 / IPv4 覆盖
85.86%;IPv6 299,142 行(首日接入实测)。滚动 release tag `latest`
(2026-06-18 起改版),release 时间戳不反映节奏,节奏看 commits。

与现役参照的一致率 98.1%(556/567,600 样本,参照 P3TERX
GeoLite2-City.mmdb 即 geolite_city 的实际上游,2026-12-18;口径 = 双答
样本一致)——价值在约 2% 分歧行上的 geofeed/BGP 层修正,不在覆盖。

聚合器身份(裁决 2026-12-18):当独立证人——republishes=()、不声明
derived。它与 geolite_city 是两批不同原始数据(RIR+BGP+geofeed vs
MaxMind 自有)各自独立编译,非转载;国家级结论天然高度一致(98.1%),
分歧行才是第二证人的价值。分歧行读数另一口径:按段均匀采样
3000 段,与 geolite_city、dbip_city 两个参照都不同的占 341 段
(11.4%)(2026-12-18,本地;与 98.1% 口径不同——98.1% 出自 600
地址样本,其中 400 个自共同覆盖区间按长度加权、200 个全域均匀随机)。

不收同仓其他子库的理由(宁少算,勿多算):geolite2-*/dbip-*/iptoasn-*
是已接上游的回打(一致率 100% / 96.8% / 94.3%,2026-12-18),server-
country 与 user 同值;同仓多子库 ≠ 多源。origin-asn 子库裁决不接
(需要时另提)。

routing:country_code 是现成标量槽(SCALAR_SLOTS,FactualVoting,
geolite_city 第 6 票、dbip_city 第 7 票,本源第 8 票);无
classification_type(地理证据走标量合并,不进威胁评估);不编
first_seen(无逐行时间戳,dbip_city / anycast_census 惯例)。
"""
import csv
import ipaddress
import logging
import os
import socket
import struct
from pathlib import Path

from .._evidence import Evidence
from .._source_base import Source
from ._base import DEFAULT_USER_AGENT, error_tail
from ._download import CancelToken, CancelledError, download_file
from ._retry import with_retries

logger = logging.getLogger(__name__)

_RELEASE_BASE = ("https://github.com/sapics/ip-location-db/releases/"
                 "download/latest")

# (文件名, raw 直链, 合形行数下限)。下限 = 2026-12-18 快照行数的一半
# (v4 307,512 / v6 299,142),防截断 / 防端点换成别的内容;掉破下限 =
# 上游内容漂移,保留旧文件不落地(fail-closed,jp_mobile_carriers 同式)。
_FEEDS = (
    ("user-country-ipv4.csv", f"{_RELEASE_BASE}/user-country-ipv4.csv", 150_000),
    ("user-country-ipv6.csv", f"{_RELEASE_BASE}/user-country-ipv6.csv", 149_571),
)


def _v4_int(s: str) -> int | None:
    """严格 dotted-quad 解析(dbip_city 同式,differential-tested)。"""
    try:
        return struct.unpack("!I", socket.inet_pton(socket.AF_INET, s))[0]
    except (OSError, ValueError):
        return None


def _v6_int(s: str) -> int | None:
    try:
        return int.from_bytes(socket.inet_pton(socket.AF_INET6, s), "big")
    except (OSError, ValueError):
        return None


def _fmt_v4(a: int, plen: int) -> str:
    return f"{a >> 24 & 255}.{a >> 16 & 255}.{a >> 8 & 255}.{a & 255}/{plen}"


def _fmt_v6(a: int, plen: int) -> str:
    # 全展开 hex(合法 IPv6Network 输入;串是瞬态,rebuild_lmdb 重解为整数键)
    h = f"{a:032x}"
    return (f"{h[0:4]}:{h[4:8]}:{h[8:12]}:{h[12:16]}:"
            f"{h[16:20]}:{h[20:24]}:{h[24:28]}:{h[28:32]}/{plen}")


class SapicsUserCountrySource(Source):
    # 扁平读开关(#2195 N2 原型):富化 v4 查询经 FlatReader(LMDB 纪元
    # 不动;ptr 不同纪元/缺件一律退 LMDB,纯优化件)。
    flat_array = ("v4",)
    name = "sapics_user_country"
    # #1622 数据许可声明;#1651 复核原文(2026-12-21,核对人 = #1651 实现者):
    # 上游 README user-country 行逐字 "[PDDL](https://opendatacommons.org/
    # licenses/pddl/1-0/)"(逐子库声明);repo 根无 LICENSE 文件(当天核对),
    # 接的是 user-country 子库的 PDDL 条款;2026-12-18 模块头注原句
    # "free use without attribution" 口径一致。
    data_license = "PDDL-1.0"
    attribution = {"name": "sapics/ip-location-db", "url": "https://github.com/sapics/ip-location-db"}
    # 同发布者显式声明(#1059;与 sapics_origin_asn 同家,#1803 签核裁 2026-12-23)
    publisher = "sapics"
    category = "geo_asn"
    filename = "sapics_user_country"   # 目录,v4 / v6 各一份 CSV(目录形照 jp_mobile_carriers)
    url = None                         # 双端点先例 jp_mobile_carriers;展示面链上游 repo
    fields = ("country_code",)
    authoritative_for = ()             # 多证人投票轴,展示层不设权威(dbip_city 同口径)
    stale_days = 7                     # 日更上游(近 100 commit 中位 1.00 天,2026-12-18),基类缺省显式写
    reliability = 0.80                 # 聚合源(自报 geofeed + BGP 推导),裁决 3 签核
    single_evidence = True             # 30 万段级 geo 大源流式惯例(geolite_city / dbip_city 同款)
    infra_noise_filter = False         # 只产网段的地理类源;显式声明是 #531 契约(基类默认已翻 True)

    def download(self, token: CancelToken | None = None) -> None:
        """逐文件拉 release 直链 → 内容守卫 → scratch `<file>.dl` →
        os.replace 原子落地(jp_mobile_carriers 同式)。

        单文件失败 logger.warning 计数且保留旧文件,文件名记
        self.last_partial_failure;两文件全挂才 raise。CancelledError 在
        记账前原样上抛(#497 判例)。落盘前过内容守卫 _validate_feed
        (#1164 精神:200-OK 错误体当失败);传输经 with_retries(GitHub
        release 直链单次抖动不该直接记成部分失败)。"""
        self._path.mkdir(parents=True, exist_ok=True)
        failed: list[str] = []
        self.last_partial_errors = {}
        for fname, url, min_rows in _FEEDS:
            if token is not None and token.is_cancelled():
                raise CancelledError(f"{self.name} download cancelled")
            dest = self._path / fname
            scratch = dest.with_name(dest.name + ".dl")
            try:
                with_retries(
                    lambda: download_file(
                        url, scratch, token=token,
                        headers={"User-Agent": DEFAULT_USER_AGENT}),
                    what=f"{self.name}:{fname}", token=token, log=logger)
                self._validate_feed(fname, scratch.read_bytes(), min_rows)
                os.replace(scratch, dest)
                logger.info(f"sapics_user_country: downloaded {fname}")
            except CancelledError:
                raise
            except Exception as e:
                failed.append(fname)
                self.last_partial_errors[fname] = error_tail(e)
                logger.warning(
                    f"sapics_user_country: {fname} download failed: {e} "
                    f"— keeping existing intermediate")
            finally:
                scratch.unlink(missing_ok=True)
        self.last_partial_failure = failed
        if len(failed) == len(_FEEDS):
            raise RuntimeError(
                f"all sapics_user_country feeds failed to download: "
                f"{[f[0] for f in _FEEDS]}")

    @staticmethod
    def _validate_feed(fname: str, data: bytes, min_rows: int) -> None:
        """内容守卫(brief §3.2);不过 raise,旧文件保留。

        1. UTF-8 解码后合形行(range 两端可解析 + 国家码合法的三列行)
           数 ≥ min_rows;
        2. v4 文件不许混 v6 range,反之同理(jp_mobile_carriers 分流校验)。
        """
        try:
            text = data.decode("utf-8")
        except UnicodeDecodeError as e:
            raise RuntimeError(f"{fname}: not valid UTF-8: {e}") from e
        is_v6_file = "ipv6" in fname
        good = 0
        for line in text.splitlines():
            if not line:
                continue
            parts = line.split(",")
            if len(parts) != 3:
                continue
            s, e, cc = (x.strip() for x in parts)
            parse = _v6_int if is_v6_file else _v4_int
            other = _v4_int if is_v6_file else _v6_int
            a, b = parse(s), parse(e)
            if a is None or b is None or other(s) is not None \
                    or other(e) is not None:
                continue
            if a > b:                      # start > end:坏 range
                continue
            if not (len(cc) == 2 and cc.isalpha() and cc.isupper()):
                continue
            good += 1
        if good < min_rows:
            raise RuntimeError(
                f"{fname}: only {good} well-formed rows (<{min_rows}) — "
                f"existing file kept")

    def _data_files(self) -> list[Path]:
        # 两文件清单:rebuild 签名守卫与 health 的数据文件输入集统一走这里
        # (jp_mobile_carriers._data_files 同式,convention 4)
        return [self._path / fname for fname, _u, _m in _FEEDS]

    def harvest(self):
        if not self._path.exists():
            return
        for fname, _u, _m in _FEEDS:
            p = self._path / fname
            if not p.exists():
                logger.warning(
                    f"sapics_user_country: missing intermediate ({fname}) "
                    f"— skipped, not counted as coverage")
                continue
            bad = 0
            with p.open("rt", encoding="utf-8", errors="replace") as f:
                for row in csv.reader(f):
                    if len(row) != 3:
                        bad += 1
                        continue
                    start, end, cc = (x.strip() for x in row)
                    if cc == "ZZ":
                        cc = ""                # 上游未知标记,当空(dbip_city 惯例)
                    if not (len(cc) == 2 and cc.isalpha() and cc.isupper()):
                        bad += 1
                        continue
                    if ":" in start or ":" in end:
                        # 混族对(start/end 一端带冒号)在错误的一族解不动 → None
                        a, b, bits, fmt = _v6_int(start), _v6_int(end), 128, _fmt_v6
                    else:
                        a, b, bits, fmt = _v4_int(start), _v4_int(end), 32, _fmt_v4
                    if a is None or b is None or a > b:
                        bad += 1
                        continue
                    ev = Evidence(country_code=cc)
                    span = b - a + 1
                    if span & (span - 1) == 0 and a & (span - 1) == 0:
                        # 对齐段 — 整数位运算,不建 ipaddress 对象(dbip_city 同式)
                        yield fmt(a, (bits + 1) - span.bit_length()), ev
                    else:
                        # 罕见非对齐段 → stdlib summarize 兜底
                        cls = (ipaddress.IPv6Address if bits == 128
                               else ipaddress.IPv4Address)
                        for cidr in ipaddress.summarize_address_range(
                                cls(a), cls(b)):
                            yield str(cidr), ev
            if bad:
                # 宁少算:不合形行计数跳过,不进库;逐文件一行汇总 WARNING。
                logger.warning(
                    f"sapics_user_country: {fname} skipped {bad} malformed row(s)")


