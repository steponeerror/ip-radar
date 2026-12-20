"""vps_geofeeds — VPS 商家官方自发布 geofeed 融合源(前缀键,票 #829)。

数据:20 份商家自己发布的 RFC 8805 geofeed(前缀,国,省,市,邮;只消费
首列前缀,共享解析器 _geofeed.parse_geofeed,cloud_ranges 同款),逐家
核对 2026-12-04(docs/research/2026-12-04-vps-provider-sources/,40 家
里 23 家自己发布 + 1 家上游覆盖;首版(#829)收 13 份,第二批(#830)加
Hetzner / FlokiNET / UpCloud / Limestone Networks / IT7 / Namecheap /
Spartan Host / HostEONS 8 份;#879 移除 InterServer,见 _FEEDS 表旁注释,
21→20);Scaleway 只有文档页、Veesp 发布主体待
确认、Alexhost 被反爬挡、Servarica 文件 404、HostSailor 只有租家的
表——五家核实后再加,宁少算)。
DMIT 响应是 text/plain、Enzu 是 octet-stream——content-type 不可信,
守卫只看内容(合法 CIDR 行数)。

语义:只提示不评分——service="vps" 资产陈述,native_types={"service":
商家名},不带 classification_type、不发 is_hosting(#824 同口径:
ASN 表 + 前缀表都不产指控面)、authoritative_for=()。reliability
0.90(商家官方自发布,比云厂商官方 0.95 低一档:小商家更新无承诺);
stale_days 7。

商家名冻结 = native_types.service 现值;与 vps_providers._PROVIDERS
重合的商家名必须字面相同(test_vps_geofeeds.py 钉死)——同一 IP 同时
命中前缀表和 ASN 表时,前端「同角色只出一条、商家一致才显示商家名」
(foldServiceStatements,#821)自然折叠。QuickPacket 的文件里混着上游
客户 VirMach 的前缀:不推断,行归发布方 QuickPacket——这类 IP 前端只
显「VPS」不带商家(两家不一致);Contabo 这类两家一致的显「VPS ·
Contabo」。两个源都是 service="vps" 的 AssetStatement,同一 IP 两条
陈述是正常的(与 insightflare 的机房陈述 + vps_geofeeds 的 vps 陈述
同形),前端 foldServiceStatements 负责折叠,后端不去重。

结构:目录中间件 <data_dir>/vps_geofeeds/<file>,每家一文件
(cloud_ranges 多文件形态);download 逐家 scratch → os.replace 原子
落地,单家失败 logger.warning + 保留旧中间文件 + 记
last_partial_failure(scheduler backoff 信号),全挂才 raise
(cn_isp 部分容忍先例);health() 逐家 _freshness.feed_health
(cloud_ranges 同式);harvest() 逐家 yield,v4/v6 双族自然进
(parse_geofeed 按 ip_network 归一化,AEZA 的 v6 行混在同一文件靠这个进)。
"""
import logging
import os
import time
from pathlib import Path

from .._evidence import Evidence
from .._source_base import Source, error_tail
from .._types import SourceHealth
from ._download import CancelToken, CancelledError
from ._freshness import feed_health, newest_mtime
from ._geofeed import geofeed_cidr, iplist_lines, parse_geofeed

logger = logging.getLogger(__name__)

# (商家名, URL, 中间文件名, ASN);商家名冻结 = native_types.service 现值,
# 与 vps_providers._PROVIDERS 重合者字面相同(测试钉死)。第 4 列 asn =
# 身份锚(#829 修批 S-6):商家名在 _PROVIDERS.values() 内填其主 ASN
# (多 ASN 商家填主 ASN,DMIT 906 / xTom 3214),不在表内的 HostDare 等
# 填 None——堵「两侧同时新增同家但拼写漂移」盲区(交集棘轮抓不住,
# 测试断 _PROVIDERS[asn] == 商家名);#830 第二批 8 家已按同规则填。
# DMIT 用 https 形(登记为 http;2026-12-04 主会话实测 https 200 且与
# http 字节一致:10728B,与 ops feeds.txt 同形;InterServer 同款记录因
# #879 移除不再适用)。
# AdvinServers raw 路径 2026-12-04 实测(main 分支);DMIT 响应
# text/plain、Enzu # Last Updated 注释头、AEZA v6 行混排、xTom # 日期头、
# Kamatera # 列名头 + 城市注释行——全走同一解析器,# 注释/坏行容错。
# InterServer 曾在表内(2026-12-04 上线 #829/#830),2026-12-05 由 #879
# 移除:其 URL https://my.interserver.net/geofeed.csv 自上线起被
# Cloudflare JS 质询拦(HTTP/2 403,响应头 cf-mitigated: challenge;
# 对外身份串、Chrome、curl 三种 UA 实测同 403,换 UA 不解决),
# 上线至今从未下载成功(interserver.csv 从未落卷)→ health 聚合语义
# 「任一家无文件 = 整源 stale」把全源永久钉在 stale(读数出处:
# docs/notes/20261201-explore/23-源过期与刷新失败现状.md 发现 1)。
# 何时可再加:上游撤质询或换发布地址后,先 curl 验证 200 再加回
# (vps_providers._PROVIDERS 的 ASN 19318 身份锚不受影响,保留)。
_FEEDS = (
    ("Contabo", "https://geofeed.contabo.de/geofeed.csv", "contabo.csv", 51167),
    ("BlueVPS", "https://geofeed.bluevps.com/geofeed.csv", "bluevps.csv", 62005),
    ("HostHatch", "https://hosthatch.com/geofeed", "hosthatch.csv", 63473),
    ("WebHorizon", "https://webhorizon.net/geofeed", "webhorizon.csv", 149020),
    ("HostDare", "https://hostdare.com/geofeed.csv", "hostdare.csv", None),
    ("AdvinServers",
     "https://raw.githubusercontent.com/Advin-Servers/geofeed/main/geofeed.csv",
     "advinservers.csv", 206216),
    ("DMIT", "https://noc.dmit.com/dns/ipgeo", "dmit.csv", 906),
    ("QuickPacket", "https://as46261.net/geofeed.txt", "quickpacket.txt", 46261),
    ("Enzu", "https://portal.enzu.com/geofeed/geofeed.csv", "enzu.csv", 18978),
    ("AEZA", "https://aeza.net/static/ipv4_f.csv", "aeza.csv", 210644),
    ("xTom", "https://geofeed.xtom.de/files/as-xtom.csv", "xtom.csv", 3214),
    ("Kamatera", "https://www.kamatera.com/geofeed.csv", "kamatera.csv", 36007),
    # 第二批 8 家(#830,2026-12-04 逐家核对,证据原件
    # selfprefix-files/;商家名/主 ASN 与 _PROVIDERS 字面一致,测试钉):
    # Limestone 全文引号 CSV(geofeed_cidr 剥引号容错,同票修),
    # UpCloud 有 ##AU-SYD1## 分区注释头(# 开头,iplist_lines 自然滤)。
    # 子集注明(方向是少报,不改行为,#830 修批 S-2):Namecheap 24 行疑
    # 为子集(335 条公告前缀里 133 条登记指向它);Spartan Host 60 行同
    # 记为子集(82 条前缀、指向自家文件的登记仅 1 条,自报为子集)。
    ("Hetzner", "https://www.hetzner.com/geofeed.csv", "hetzner.csv", 24940),
    ("FlokiNET", "https://flokinet.is/geofeed.csv", "flokinet.csv", 200651),
    ("UpCloud", "https://upcloud.com/geofeed.csv", "upcloud.csv", 202053),
    ("Limestone Networks",
     "https://geofeed.limestonenetworks.com/geofeed.csv", "limestone.csv",
     46475),
    ("IT7", "https://deploy.sioru.net/geofeed/feed.csv", "it7.csv", 25820),
    ("Namecheap", "https://geofeed.web-hosting.com/geofeed.csv",
     "namecheap.csv", 22612),
    ("Spartan Host", "https://spartanhost.org/includes/spartanhost-geofeed.csv",
     "spartanhost.csv", 50131),
    ("HostEONS", "https://hosteons.com/hosteons.geofeed.txt", "hosteons.txt",
     142036),
)

_BY_FILE = {entry[2]: entry for entry in _FEEDS}

# 内容守卫下限:合法 CIDR 行数 ≥ 10 才收。今天最少的三家是 WebHorizon 40、
# AdvinServers 41、HostDare 57(2026-12-04 实抓),10 是安全下限——HTML
# 错误页/截断响应(0 行或个位数行)不得换掉好中间文件。地板,不检测缩水
# (#829 修批 S-4);缩水靠 health 的 stale_days 与月报。放在共享
# _geofeed.validate_geofeed(≥1 行)之外、本源专用:20 家体量远大于三家
# 云商 geofeed,门槛按本源体量定。
_MIN_ROWS = 10


def _validate_feed(raw: bytes, url: str) -> None:
    """Content guard(vps_geofeeds 专用):合法 CIDR 行 ≥ _MIN_ROWS 否则
    raise——raise 由 download 计入单家失败,走部分容忍路径(旧文件保留)。
    只看内容不看 content-type(DMIT text/plain / Enzu octet-stream 实测)。"""
    n = sum(1 for line in iplist_lines(raw) if geofeed_cidr(line) is not None)
    if n < _MIN_ROWS:
        raise RuntimeError(
            f"only {n} geofeed CIDR rows in response from "
            f"{url} (min {_MIN_ROWS}) — likely an error/truncated page")


class VpsGeofeedsSource(Source):
    """20 家 VPS 商家官方自报 geofeed 融合(见模块 docstring;#829+#830
    上线 21 家,#879 移除 InterServer)。
    rebuild 用基类 Source.rebuild(吃 harvest 累积,cloud_ranges 同式)。"""

    name = "vps_geofeeds"
    # #1622 数据许可声明(各 VPS 商家官方 geofeed,条款不一且未入档(#1622 待所有者补证))
    data_license = "unknown"
    attribution = {"name": "VPS providers' official geofeeds (see module docstring)", "url": "https://datatracker.ietf.org/doc/rfc8805/"}
    category = "asset"
    filename = "vps_geofeeds"     # → _path 为目录,cloud_ranges 同式
    fields = ("service",)
    authoritative_for = ()        # 只提示不评分,不作任何字段权威(#824 同口径)
    reliability = 0.90            # 商家官方自发布,小商家更新无承诺(见 docstring)
    url = None                    # 单源多 host(cn_isp / cloud_ranges 先例)
    stale_days = 7                # scheduler due 节奏消费此值;逐家阈值同此表
    # 良性资产源用不上过滤;显式声明是 #531 契约(基类默认已翻 True)
    infra_noise_filter = False

    def __init__(self, data_dir: Path):
        super().__init__(data_dir)
        self._path = data_dir / "vps_geofeeds"   # directory, not file
        # 最近一次 download 的失败家(商家名;空列表 = 全绿)——scheduler
        # 消费:非空 = done 但部分失败 → backoff 重试而非 +stale_days
        # (cloud_ranges 同款信号,_source_base SA-F1)。#880:错误尾摘随
        # 家名记入 last_partial_errors(每轮 download 覆写,同轮语义)。
        self.last_partial_failure: list[str] = []

    def download(self, token: CancelToken | None = None) -> None:
        """逐家:fetch → 内容守卫 → scratch `<file>.dl` → os.replace 原子
        落地。单家失败 logger.warning 计数且保留旧中间文件(harvest 容忍
        缺家,旧数据继续可用),失败家名记入 self.last_partial_failure;
        全挂才 raise。os.replace 落地新目录项,目录 mtime 随之前进 —
        needs_convert 语义保持(cloud_ranges 同式)。

        #835:token 传进 Source._http_get(重试开跑前与退避期可取消,单次
        读体不中断 —— #497 合同边界);预取消
        在首次请求前抛(cn_isp/malicious_ip 同款),CancelledError 不折进
        failed 记账(cn_isp 同判例:折进去 = 吞取消)。"""
        self._path.mkdir(parents=True, exist_ok=True)
        failed: list[str] = []
        self.last_partial_errors = {}
        for provider, url, filename, _asn in _FEEDS:
            if token is not None and token.is_cancelled():
                raise CancelledError(f"{self.name} download cancelled")
            dest = self._path / filename
            scratch = dest.with_name(dest.name + ".dl")
            try:
                data = Source._http_get(url, token=token)
                _validate_feed(data, url)
                scratch.write_bytes(data)
                os.replace(scratch, dest)
                logger.info(f"vps_geofeeds: downloaded {provider} ({filename})")
            except CancelledError:
                raise
            except Exception as e:
                failed.append(provider)
                self.last_partial_errors[provider] = error_tail(e)
                logger.warning(
                    f"vps_geofeeds: {provider} download failed "
                    f"({filename}): {e} — keeping existing intermediate")
            finally:
                scratch.unlink(missing_ok=True)
        self.last_partial_failure = failed
        if len(failed) == len(_FEEDS):
            raise RuntimeError(
                f"all vps_geofeeds feeds failed to download: "
                f"{[f[0] for f in _FEEDS]}")

    def _data_files(self) -> list[Path]:
        # 数据文件清单 = _FEEDS 表各家文件;health() 逐家循环与
        # /api/sources content_age_h 同走本清单(#465 卡16 入口统一)。
        return [self._path / filename for _p, _u, filename, _a in _FEEDS]

    def health(self) -> SourceHealth:
        """目录形覆写(cloud_ranges/rir_* 同式):逐家 mtime → FeedHealth,
        阈值查源级 stale_days(全表同节奏,不硬编码);任一家超期或无任何
        文件即源级 stale;last_updated = max-mtime;其余字段沿基类语义。"""
        paths = self._data_files()
        specs = [(provider, path, self.stale_days)
                 for (provider, _url, _filename, _a), path in zip(_FEEDS, paths)]
        feeds = feed_health(specs)
        file_mtime = newest_mtime(paths)
        return SourceHealth(
            name=self.name,
            loaded=self._reader is not None,
            record_count=self._count,
            last_updated=(time.strftime("%Y-%m-%dT%H:%M:%SZ",
                                        time.gmtime(file_mtime))
                          if file_mtime else None),
            is_stale=file_mtime is None or any(f.is_stale for f in feeds),
            covered_ips=self._covered_ips,
            covered_v6_nets=self._covered_v6_nets,
            feeds=feeds,
        )

    def harvest(self):
        if not self._path.exists():
            return
        for provider, _url, filename, _a in _FEEDS:
            p = self._path / filename
            if not p.exists():
                logger.warning(f"vps_geofeeds: missing {provider} "
                               f"intermediate ({filename}) — skipped")
                continue
            ev = Evidence(
                service="vps",
                # 不发 is_hosting(#824 同口径:只提示不评分,前端出
                # 「VPS · 商家」时不再叠「机房」)
                native_types={"service": provider},
                # 弃权拼写:由 to_dict 特判保留,读回按 "" 处理不兑底(R17A-1)
                verdict="",
                reliability=self.reliability,
            )
            for cidr in parse_geofeed(p.read_bytes()):
                yield cidr, ev
