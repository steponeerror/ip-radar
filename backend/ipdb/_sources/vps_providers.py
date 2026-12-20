"""vps_providers — 自建 VPS 商家 → ASN 小表(ASN 键,查询期 join;票 #824)。
数据:自建策展表(模块级 _PROVIDERS),41 个 ASN,每个 ASN 均为「商家自持
公告 ASN」且经 RIPEstat as-overview holder 字段逐行核证(核证日 2026-12-04;
种子清单 docs/research/2026-12-04-vps-provider-sources/vps-providers-seed.csv,
40 行 → 去 4 行 + 补 5 个同商家兄弟 ASN)。宁少算口径:挂在上游机房 ASN 上
的、归属靠推测的一律不收——被去掉的 4 行:AS36352 RackNerd(前缀挂上游
ColoCrossing)、AS18450 GreenCloudVPS(挂上游 WebNX)、AS17561 HostDare
(holder=LARUS Limited,品牌归属推测)、AS214902 HostBrr(holder 为个人
PFWeb,归属推测)。
语义:只提示不评分——service="vps" 资产陈述,native_type=商家品牌名;
不带 classification_type、不产分类组、不计威胁票、authoritative_for=()
(insightflare_asn_blocklist 全弃权样板)。表内品牌与 cloud_ranges._FEEDS
厂商互斥(回声守卫,tests/sources/test_vps_providers.py 钉):同一证据
不许算两遍。
生命周期:insightflare_asn_blocklist 同款无 LMDB 面(rebuild=load、
query() 恒 None),但**无数据文件**——表即代码,download() 不下载;
health() 覆写 is_stale=False(无文件源走 _freshness 默认会 (None, True)
假报过期);refresh_exempt=True(#824 主会话裁定):_scheduler.scan() 对
mtime None 源走「立即到期」车道,不豁免会每 30min 空入队一次刷新任务
(生产开子进程车道还白起进程);手动重建仍可走(rebuild=load)。
join:_registry 在 asn 胜者解出后经 service_for_asn 钩子注入
AssetStatement(source="vps_providers", value="vps", native_type=品牌名)
到 attributes["service"](hosting_for_asn join 同款合同,allowed_sources
照常过滤,同源同值去重)。
"""
import time

from .._source_base import Source
from .._types import SourceHealth

# 主品牌(ASCII,CSV 商家名主品牌)→ 键 = 整数 ASN。注释 = RIPEstat
# as-overview holder 原文(2026-12-04 核证)。五处「兄弟 ASN」(同商家
# 第二公告腿)在行尾注明主 ASN。
_PROVIDERS: dict[int, str] = {
    906: "DMIT",           # holder=DMIT Cloud Services / DMIT Inc(两腿入表 AS906 / AS32519,AS132110 未收;主 ASN 906;2026-12-04 核证)
    3214: "xTom",          # holder=XTOM xTom GmbH(主 ASN 3214;2026-12-04 核证)
    7489: "HostUS",        # holder=HOSTUS-GLOBAL-AS - HostUS(2026-12-04 核证)
    8560: "IONOS",         # holder=IONOS-AS IONOS SE(2026-12-04 核证)
    8888: "xTom",          # holder=xTom Pty Ltd(xTom 兄弟腿;主 ASN 3214;2026-12-04 核证)
    12876: "Scaleway",     # holder=AS12876 Scaleway SAS(2026-12-04 核证)
    16276: "OVH",          # holder=OVH OVH SAS(Kimsufi/SoYouStart/OneProvider 共用;2026-12-04 核证)
    19318: "InterServer",  # holder=IS-AS-1 - Interserver Inc(2026-12-04 核证)
    202053: "UpCloud",     # holder=UpCloud Ltd(主 ASN 202053;2026-12-04 核证)
    206216: "AdvinServers",  # holder=ADVIN-AS Advin Services LLC(2026-12-04 核证)
    210644: "AEZA",        # holder=AEZA-AS AEZA GROUP LLC(2026-12-04 核证)
    22612: "Namecheap",    # holder=NAMECHEAP-NET - Namecheap Inc.(2026-12-04 核证)
    24940: "Hetzner",      # holder=HETZNER-AS Hetzner Online GmbH(2026-12-04 核证)
    25693: "VirMach",      # holder=VIRMACH - Virtual Machine Solutions LLC(2026-12-04 核证)
    25697: "UpCloud",      # holder=UpCloud USA Inc(UpCloud 兄弟腿;主 ASN 202053;2026-12-04 核证)
    25820: "IT7",          # holder=IT7NET - IT7 Networks Inc(BandwagonHost/搬瓦工;2026-12-04 核证)
    26832: "Servarica",    # holder=RICAWEBSERVICES - Rica Web Services(2026-12-04 核证)
    32519: "DMIT",         # holder=DMIT-SERVICES - DMIT Cloud Services(DMIT 兄弟腿;主 ASN 906;2026-12-04 核证)
    36007: "Kamatera",     # holder=KAMATERA - Kamatera Inc.(2026-12-04 核证)
    42532: "Veesp",        # holder=SIA VEESP(主 ASN 42532;2026-12-04 核证)
    43317: "Veesp",        # holder=SIA VEESP(Veesp 兄弟腿;主 ASN 42532;2026-12-04 核证)
    44925: "1984 Hosting",  # holder=THE-1984-AS 1984 ehf(2026-12-04 核证)
    46261: "QuickPacket",  # holder=QUICKPACKET - QuickPacket LLC(2026-12-04 核证)
    46475: "Limestone Networks",  # holder=LIMESTONENETWORKS - Limestone Networks Inc.(2026-12-04 核证)
    49981: "WorldStream",  # holder=WorldStream B.V.(2026-12-04 核证)
    50131: "Spartan Host",  # holder=Spartan Host Ltd(主 ASN 50131;2026-12-04 核证)
    51167: "Contabo",      # holder=CONTABO Contabo GmbH(2026-12-04 核证)
    53667: "BuyVM",        # holder=PONYNET - FranTech Solutions(含 BuyShared;2026-12-04 核证)
    53755: "IOFLOOD",      # holder=IOFLOOD - Input Output Flood LLC(2026-12-04 核证)
    56630: "Melbicom",     # holder=MELBICOM-EU-AS Melbikomas UAB(2026-12-04 核证)
    60117: "HostSailor",   # holder=HS Host Sailor Ltd(2026-12-04 核证)
    62005: "BlueVPS",      # holder=BV-EU-AS BlueVPS OU(2026-12-04 核证)
    63473: "HostHatch",    # holder=HOSTHATCH - HostHatch LLC(2026-12-04 核证)
    142036: "HostEONS",    # holder=HOSTEONS-AS-AP - Hosteons Pte. Ltd.(2026-12-04 核证)
    149020: "WebHorizon",  # holder=WEBHORIZON-AS-AP - WebHorizon Internet Services(2026-12-04 核证)
    18978: "Enzu",         # holder=ENZUINC-US - Enzu Inc(BudgetVM 零售品牌;2026-12-04 核证)
    197540: "netcup",      # holder=netcup-AS netcup GmbH(2026-12-04 核证)
    200019: "Alexhost",    # holder=AlexHost ALEXHOST S.R.L.(2026-12-04 核证)
    200651: "FlokiNET",    # holder=FlokiNET ehf(2026-12-04 核证)
    201106: "Spartan Host",  # holder=Spartan Host Ltd(Spartan 兄弟腿;主 ASN 50131;2026-12-04 核证)
    205502: "Inception Hosting",  # holder=Inception Hosting Limited(2026-12-04 核证)
}


class VpsProvidersSource(Source):
    name = "vps_providers"
    # #1622 数据许可声明(自建策展表(票 #824),项目自有)
    data_license = "LicenseRef-IPRadar-Curated"
    attribution = {"name": "IP Radar curated", "url": "https://github.com/steponeerror/ip-radar"}
    category = "asset"             # 基础设施角色(自建 VPS 商家表)
    # 身份锚(test_lmdb_base_uniqueness 钉 _lmdb_base 带源身份);文件永不落盘
    # ——表即代码,_path 只作派生 _lmdb_base/ptr 名字的锚,无读写面。
    filename = "vps_providers.table"
    url = ""                       # 自建表,无取源地址(A 家族不查,B1 裁决面外)
    fields = ("service",)
    authoritative_for = ()         # 只提示不评分,不作任何字段权威
    reliability = 0.80             # 自建表,数据来自公开注册库(RIPEstat holder)
    provenance_tier = "B"          # 自建/注册库派生(insightflare 社区镜像同档)
    # curated 静态表永不过期(infra_services.py:57 同款):缺省 7 天会把源页
    # 刷新周期显成 168h,而本源永不刷新——36500×24h 落前端 NEVER_H=24000
    # 「从不」档(SourcesPage.tsx fmtDetailHours/periodStr 判定)。
    stale_days = 36500
    # 无 per-IP LMDB 面:rebuild=load,内存表即持久层(query 恒 None,join 走
    # service_for_asn 钩子)→ 豁免 needs_rebuild(caida_asorg/insightflare 先例)
    lmdb_backed = False
    # 表即代码,download() 无事可做;refresh_exempt 见模块 docstring(#824)
    refresh_exempt = True
    # 本源覆写 rebuild(=load),infra_noise_filter 开关不生效(#567);
    # 显式关:存量源行为不变(#531)
    infra_noise_filter = False

    def __init__(self, data_dir):
        super().__init__(data_dir)
        self._table: dict[int, str] | None = None   # None = 未加载

    def download(self, token=None) -> None:
        """no-op:表即代码,无远端可取(refresh_exempt=True 保证调度器
        不会因此源的 mtime None 反复入队本任务;手动刷新走 rebuild=load)。"""

    # ── 无 LMDB 无文件生命周期:内存表即持久层(insightflare 同款形状,
    #    少掉文件层)──

    def load(self) -> int:
        self._table = dict(_PROVIDERS)
        self._loaded_at = time.time()
        return len(self._table)

    def rebuild(self, progress=None) -> int:
        # 无 LMDB 无文件:重建 = 重读内存表(UpdateManager 队列照常调用)
        return self.load()

    def query(self, ip: str):
        return None                # 无 per-IP 面;join 走 service_for_asn 钩子

    def service_for_asn(self, asn) -> str | None:
        """ASN 在商家表内 → 品牌名;表外/坏入参 → None。
        _registry 查询期 join 钩子(hosting_for_asn/org_for_asn 同款合同)。"""
        if self._table is None:
            return None
        try:
            return self._table.get(int(asn))
        except (TypeError, ValueError):
            return None

    def _data_files(self) -> list:
        # 无数据文件:返回空清单,_freshness.newest_mtime([]) → None,
        # /api/sources content_age_h 出 null(不拿 data 目录自身 mtime 冒充)
        return []

    def health(self) -> SourceHealth:
        # 无数据文件源不走基类 health()(走 _freshness 会因「一个存在的
        # 文件都没有」假报 (None, True) 过期);表即代码,鲜度 = 代码发布
        # 节奏,不是文件 mtime——is_stale 恒 False(#824 任务书钉住)。
        return SourceHealth(
            name=self.name,
            loaded=self._table is not None,
            record_count=len(self._table or ()),
            last_updated=None,
            is_stale=False,
        )


# ── 装载约定(PEP 562):缩写全大写形 VPSProvidersSource → 别名;
# 机械形 VpsProvidersSource(主)照 globals() 直取。注册表 dir() 枚举
# 不会双注册(变体不进 dir(),insightflare 同款)。
_IMPORT_ALIASES = {
    "VPSProvidersSource": "VpsProvidersSource",
}


def __getattr__(name):
    if name in _IMPORT_ALIASES:
        return globals()[_IMPORT_ALIASES[name]]
    raise AttributeError(
        f"module {__name__!r} has no attribute {name!r}")
