"""GeoLite2-City via P3TERX/GeoLite.mmdb — first .mmdb-input source.

Download GeoLite2-City.mmdb (~66MB), harvest via maxminddb mmap iteration,
rebuild into LMDB streaming (single_evidence). The .mmdb is feedstock only —
queries go through the same LMDB mmap as every other source.

Routing (spec 2026-08-16): city.names.en → canonical `city` (English keeps
FactualVoting vote-coherent with proxyscrape); zh-CN → extra.city_zh;
location.latitude/longitude[/accuracy_radius] → extra.lat/lon/accuracy_radius
(spec 2026-08-25 §4.2, display-only);
country.iso_code → canonical `country_code` (6th vote). Networks carrying
neither signal are skipped; IPv6 networks are harvested too (dual-family
storage, spec 2026-08-23);
registered_country is deliberately never read (registration ≠ location).

Data: MaxMind GeoLite2 (GeoLite2 EULA / CC BY 4.0), rehosted by
github.com/P3TERX/GeoLite.mmdb, refreshed every 2-4 days.
"""
from .._evidence import Evidence
from .._source_base import Source
from ._base import DEFAULT_USER_AGENT

# node_count 下限(#2015):量纲 = mmdb 元数据的 node_count(不是网络数;
# 网络数是 3.6M + 2.0M)。2026-12-19 件实测 4,126,388
# (docs/reports/2026-12-25-batch-day2/facts-2015.md §5.1),留约 27% 余量。
_MIN_NODE_COUNT = 3_000_000


class GeoLiteCitySource(Source):
    # 扁平读原型(#2195 N2)代码已合、按 2026-12-30 裁决(docs/reports/
    # 2026-12-29-scale-1000/rulings-2026-12-30-1021.md Q4=(a))暂不勾选:
    # 冷查真实收益须在服务器机械盘上量到才启用。勾选 = 加
    # `flat_array = ("v4",)` 属性,勾选源每次 LMDB 纪元换 ptr 后自动派生
    # 扁平件并改读它(ptr 不同纪元/缺件一律退 LMDB,纯优化件)。
    name = "geolite_city"
    # #1622 数据许可声明(模块头注「GeoLite2 EULA / CC BY 4.0, rehosted by P3TERX」——现行 GeoLite2 走 EULA;两说法并存,待所有者终裁)
    data_license = "LicenseRef-MaxMind-GeoLite2-EULA"
    attribution = {"name": "MaxMind GeoLite2", "url": "https://www.maxmind.com"}
    category = "geo_asn"
    fields = ("city", "country_code")
    url = ("https://github.com/P3TERX/GeoLite.mmdb/releases/latest/download/"
           "GeoLite2-City.mmdb")
    filename = "geolite_city.mmdb"
    stale_days = 7
    reliability = 0.85
    authoritative_for = ()
    single_evidence = True
    infra_noise_filter = False         # 良性源用不上;显式声明是 #531 契约(基类默认已翻 True)

    def download(self, token=None, *, min_node_count: int | None = None) -> None:
        from ._download import download_file

        # min_node_count 只给测试用的参数缝(缺省 None = 生产行为不变,
        # #557 私名 patch 基线门):真库样件 node_count=200 过不了生产
        # 下限,正常件落盘替换一路的测试用小下限走同一个闭包。
        floor = _MIN_NODE_COUNT if min_node_count is None else min_node_count
        def _validate(path):
            # #2015 落盘前校验(在 scratch 上,经 download_file 的 validate=
            # 钩子):开不了库拒收,node_count 低于 _MIN_NODE_COUNT 拒收。
            # 此前是先 os.replace 落盘、后试开、坏了 unlink——那时旧件已被
            # 顶掉,坏件一来旧件也没了;现在旧件只在新件验过后才被替换。
            # 单发原子(无内置重试):失败→任务失败→下轮调度重试
            # (同 ip2proxy/firehol)。
            import maxminddb
            reader = None
            try:
                reader = maxminddb.open_database(path)
                node_count = reader.metadata().node_count
                # #2033:再试读第一条网络。头部被截的件开得开、node_count
                # 也对(2026-12-26 实测真件截 1/16 字节:开得开、
                # node_count 4,126,388,迭代第 0 条抛),但搜索树坏,
                # harvest 第一条就抛——落盘前拦下。在 try 里读,finally
                # 关 reader 前完成。
                next(iter(reader), None)
            except (maxminddb.InvalidDatabaseError, OSError, EOFError) as exc:
                # 包库打不开(坏魔数/空件/mmap 读失败)和搜索树坏
                # (#2033 试读第一条网络抛 InvalidDatabaseError);其余异常原样
                # 上抛,账本才能记成 disk / memory 而不是 parse。
                raise RuntimeError(
                    f"geolite_city: cannot open mmdb ({exc}); "
                    f"existing data file kept") from exc
            finally:
                if reader is not None:
                    reader.close()
            if node_count < floor:
                raise RuntimeError(
                    f"geolite_city: only {node_count} mmdb nodes "
                    f"(<{floor}) — existing data file kept")

        download_file(self.url, self._path, token=token,
                      headers={"User-Agent": DEFAULT_USER_AGENT},
                      validate=_validate)

    def harvest(self):
        import maxminddb
        with maxminddb.open_database(self._path) as reader:
            for network, record in reader:
                names = (record.get("city") or {}).get("names") or {}
                city_en = names.get("en")
                city_zh = names.get("zh-CN")
                cc = (record.get("country") or {}).get("iso_code")
                if not city_en and not cc:
                    continue
                extra = {"city_zh": city_zh} if city_zh else {}
                loc = record.get("location") or {}
                tz = loc.get("time_zone")
                if tz:
                    extra["time_zone"] = tz
                lat, lon = loc.get("latitude"), loc.get("longitude")
                if lat is not None and lon is not None:
                    extra["lat"] = lat
                    extra["lon"] = lon
                    if loc.get("accuracy_radius") is not None:
                        extra["accuracy_radius"] = loc["accuracy_radius"]
                yield str(network), Evidence(
                    city=city_en or None,
                    country_code=cc or None,
                    extra=extra,
                )
