"""RFC 8805 geofeed 共享解析器(cloud_ranges / vps_geofeeds 两源共用,不拷贝)。

#829 抽取:四个函数原样自 cloud_ranges.py 搬入(2026-12-04,#829 实施时
函数体零改写),cloud_ranges 改为别名导入(`from ._geofeed import
iplist_lines as _iplist_lines` 等)——test_cloud_ranges.py 按
`cloud_ranges._xxx` 打桩/引用的测试一行不改、原样绿。新源 vps_geofeeds
用公开名。

- iplist_lines:CIDR-per-line 文本 → 行列表(去空白、跳 # 注释与空行,
  不做逐行校验——校验在 validate_geofeed/parse_geofeed);
- geofeed_cidr:geofeed 行「前缀,国,省,市,邮」→ 归一化 CIDR 串
  (首列,strict=False 规范拼写;非 CIDR 行 None;首列成对引号剥除 +
  引号内空白 strip 的容错——Limestone 全文引号 CSV 实抓,#830);
- validate_geofeed:content guard,要求 ≥1 行首列 ipaddress 可接受
  (geofeed 行整行喂 ip_network 必败,故取逗号前第一列)——200-HTML
  错误页不得换掉好中间文件;
- parse_geofeed:中间文件字节 → CIDR 迭代器(只取首列并归一化,yield
  str(net);# 注释与空行走 iplist_lines,首列非 CIDR 的坏行丢弃)。

validate 与 parse 共用同一解析器 geofeed_cidr(#825 评审 S-5:让「同一
解析器」字面成立,杜绝校验面与解析面漂移)。
"""
import ipaddress
from typing import Iterator


def iplist_lines(raw: bytes) -> list[str]:
    """CIDR-per-line 文本 → 行列表(IpListSource.parse_raw 移植:去空白、
    跳过 # 注释与空行;不做逐行校验 — 校验在 _validate_raw/_parse_alibaba/
    validate_geofeed/parse_geofeed)。"""
    return [
        line.strip()
        for line in raw.decode(errors="ignore").splitlines()
        if line.strip() and not line.strip().startswith("#")
    ]


def geofeed_cidr(line: str) -> str | None:
    """geofeed 行「前缀,国,省,市,邮」→ 归一化 CIDR 串(首列,strict=False
    规范拼写,同 _parse_alibaba 的 yield str(net) 口径;非 CIDR 行 None)。
    validate_geofeed 与 parse_geofeed 共用同一解析器(#825 评审 S-5:
    让「同一解析器」字面成立,杜绝校验面与解析面漂移)。"""
    first = line.partition(",")[0]
    # RFC 8805 geofeed 是 CSV,首列可带引号——Limestone Networks 实抓
    # 全文 "前缀","国",… 形(#830,2026-12-04 原件 selfprefix-files/):
    # 不剥引号则 0 行可解析,download 内容守卫会永久拒收。剥引号纯容错,
    # 现役 cloud_ranges/vps_geofeeds 各 feed 均无引号字段,零行为变化。
    if len(first) >= 2 and first[0] == '"' and first[-1] == '"':
        # 引号内可能带尾空白(如 "64.31.5.0/24 ")——剥引号后 strip,
        # 否则整行喂 ip_network 败、被当坏行丢弃(少报,#830 修批 S-4)
        first = first[1:-1].strip()
    try:
        return str(ipaddress.ip_network(first, strict=False))
    except ValueError:
        return None


def validate_geofeed(raw: bytes) -> None:
    """Content guard(geofeed 三家,#823):要求 ≥1 行首列 ipaddress 可接受
    (与 parse_geofeed 同一解析器 geofeed_cidr);geofeed 行是
    「CIDR,国,省,市,邮」,整行喂 ip_network 必败,故取逗号前第一列——
    alibaba _validate_raw 的 geofeed 变体,200-HTML 错误页不得换掉好中间文件。"""
    for line in iplist_lines(raw):
        if geofeed_cidr(line) is not None:
            return
    raise RuntimeError(
        "no geofeed CIDR rows in response — likely an HTML error/maintenance page")


def parse_geofeed(data: bytes) -> Iterator[str]:
    """RFC 8805 geofeed CSV 通用解析(cloud_ranges(七家)+
    vps_geofeeds(二十一家)共用,不拷贝):每行
    「前缀,国家,省,市,邮编」只取第一列并归一化(#825 评审 S-5:yield
    str(net),非规范拼写不另立 acc 键);# 注释与空行走 iplist_lines,
    首列非 CIDR 的坏行丢弃(容错不炸,vultr/linode/digitalocean 同构)。"""
    for line in iplist_lines(data):
        cidr = geofeed_cidr(line)
        if cidr is not None:
            yield cidr
