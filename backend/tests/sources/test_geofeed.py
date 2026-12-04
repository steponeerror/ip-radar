"""_geofeed 共享解析器直测(cloud_ranges / vps_geofeeds 两源共用)。

#830 引入:首列引号字段容错——Limestone Networks 官方 geofeed 实抓
(docs/research/2026-12-04-vps-provider-sources/selfprefix-files/
limestone-geofeed.csv)是全引号 CSV(`"64.31.5.0/24","US",…`),
不剥引号则 0 行可解析、download 内容守卫永久拒收。剥引号纯容错:
现役各 feed 均无引号字段,零行为变化(test_cloud_ranges.py 原样绿)。
"""
from ipdb._sources._geofeed import (
    geofeed_cidr,
    parse_geofeed,
    validate_geofeed,
)


def test_geofeed_cidr_plain_row():
    assert geofeed_cidr("64.31.5.0/24,US,US-TX,Dallas,") == "64.31.5.0/24"


def test_geofeed_cidr_quoted_first_column():
    """引号首列(实抓 Limestone 形):剥引号后归一化,逐字同值。"""
    assert geofeed_cidr('"64.31.5.0/24","US","US-TX","Dallas",""') == \
        "64.31.5.0/24"
    # 引号内非 CIDR(列名头行)仍丢弃
    assert geofeed_cidr('"ip_range","country_code","region"') is None
    # 引号内带尾空格:剥引号后 strip(#830 修批 S-4)——否则非 CIDR 被丢弃
    assert geofeed_cidr('"64.31.5.0/24 ","US","US-TX","Dallas",""') == \
        "64.31.5.0/24"


def test_geofeed_cidr_bad_rows():
    assert geofeed_cidr("# comment") is None          # 注释行(iplist_lines 已滤,直喂也安全)
    assert geofeed_cidr("not-a-cidr,US") is None
    assert geofeed_cidr("") is None


def test_parse_geofeed_quoted_file_round_trip():
    raw = (b'"# ip_range","country_code","region","city","postal_code"\n'
           b'"64.31.5.0/24","","","",""\n'
           b'"216.245.192.0/19","US","US-TX","Dallas",""\n')
    assert list(parse_geofeed(raw)) == ["64.31.5.0/24", "216.245.192.0/19"]
    validate_geofeed(raw)  # 引号文件过内容守卫,不 raise


def test_parse_geofeed_normalization_strict_false():
    """strict=False 归一化(既有口径):非规范拼写归一到规范网段。"""
    assert list(parse_geofeed(b"185.186.146.1/23,US,US-CA,Los Angeles,\n")) \
        == ["185.186.146.0/23"]
