"""RIR 注册库 abuse contact(类 3 所有权与联系;2026-10-18 重扫批第 1 名,
docs/research/2026-10-18-rdns-abuse-contact-rescan.md)。

RIPE NCC / AFRINIC 注册库全量 dump(RPSL 文本 gz,夜更免费免登录):
    ripe    https://ftp.ripe.net/ripe/dbase/ripe.db.gz       377MB(2026-12-05
            实测 377,330,027B;重扫档 352MB 系 10-18 旧值),22:19 UTC
    afrinic https://ftp.afrinic.net/pub/dbase/afrinic.db.gz  10.5MB,00:05 UTC
字段链(一遍流式解压,#902 合一原两遍):inetnum/inet6num(网段→CIDR 键:v4 范围形 +
v6 前缀形 RFC 4012)→ abuse-c →
role → abuse-mailbox(邮箱本体);country 弃(caida_asorg 判例:注册属性
≠ IP 属性)。
License:注册局 whois 数据使用姿态见 ADR 0026(docs/adr/
0026-rir-whois-data-usage-posture.md;所有者 2026-12-06 裁:以项目功能
为主,条款事实记录在案——现行各家条款均无署名条款,2026-10-18 重扫
报告的「署名义务/再分发条款需过目」挂起标记由 ADR 0026 关闭)。
四家来源:RIPE / APNIC / AFRINIC 本源已并入(APNIC 分片经 ftp.apnic.net
匿名发布,无登录无点击同意);ARIN(networks.csv 只产 org_name)另票。
APNIC(2026-12-06 并入,#744 C7;旧结论「APNIC 无公开全量」不成立):
whois 四分片(https://ftp.apnic.net/apnic/whois/ 下 apnic.db.role /
organisation / inetnum / inet6num 各 .gz)匿名每日可下,RPSL 与 RIPE
同构;带 abuse-c 网段 881,452 个(c7-rir-fact-pack.md §3a 实测,
docs/reports/2026-12-06-day-batch/data-sources/)。harvest 两段式:先扫
contact 分片(role/organisation)建句柄表,再扫 net 分片(inetnum/
inet6num)产键——扫描序固定,与文件到达序无关。
非扩展边界:ARIN 正牌 Bulk Whois 要协议且明文禁止再分发(bulkwhois
readme 原文「Redistributing bulk ARIN Whois data is explicitly
forbidden」,与 STIX 导出/衍生数据红线直接冲突);匿名 networks.csv
只有组织名、许可未核,本源不接;LACNIC 404——
三家已覆盖约全球 v4 六成(RIPE+AFRINIC 四成 + APNIC 两成,事实包
§3b delegated 口径);同机构不同数据集于 rir_delegated(delegated
分配台账),不并入:后者 fields=() 零投票纪律与单证人语义不同,混库即
回声。纯信息位:verdict="" 弃权(R17A-1 同款,永不进观测/指控)。
占位 role 实测存在("Placeholder Role Object",重扫报告 quality 扣 1)
→ reliability 0.85 而非官方发布档。
org_name 扩展(rir-abuse-org,2026-10-18):同 dump 增收 inetnum org:
→ organisation.org-name(Evidence.org_name 槽)+ descr(extra 无损随
行,不设槽)。边界:organisation 对象仅存在于全量 dump——NRTM 镜像/
增量文件剥除之,勿换 feed;org: 悬空引用只丢 org_name 不丢行(宁少算),
键空间准入仍由 abuse-c 解析驱动(descr/org 不独立产键)。
登记属性增收(abuse-context 批,2026-10-18,词汇表 CONTEXT.md「登记
声明/登记新鲜度/下挂行」):notify/created/last-modified/mnt-by 自
inetnum、contact_name 自 role 对象名,均入 extra 乘客(投诉工作流用
料);融合层 abuse_contact 下挂行白名单透传 contact_name/notify/
created/last_modified,mnt_by 留 evidence extra(存储/证据层,不进下挂行)。
"""
import gzip
import logging
import os
import time
from pathlib import Path
from typing import Any, Iterator

import orjson

import ipaddress

from .._evidence import Evidence
from .._source_base import Source, error_tail
from ._base import DEFAULT_USER_AGENT
from ._download import CancelledError, download_file
# dbip_city 的整数解析/格式化助手(差分实测过,tests/sources/test_dbip_fastpath
# 钉死):本源 range→CIDR 与之同构(对齐位运算快速路),复用不另抄一份
from .dbip_city import _v4_int, _v6_int, _fmt_v4, _fmt_v6

logger = logging.getLogger(__name__)

# 键 = 落盘文件名(与上游同名;ripe/afrinic 沿用旧 {reg}.db.gz 命名法,
# apnic 四分片照上游对象类型分片名,同一命名法)
_BASE = {
    "ripe.db.gz": "https://ftp.ripe.net/ripe/dbase/ripe.db.gz",
    "afrinic.db.gz": "https://ftp.afrinic.net/pub/dbase/afrinic.db.gz",
    # APNIC whois 四分片(2026-12-06 并入,#744 C7;事实包 §3a 实测:
    # 匿名每日可下,gz 合计 ~60MB)
    "apnic.db.role.gz": "https://ftp.apnic.net/apnic/whois/apnic.db.role.gz",
    "apnic.db.organisation.gz": "https://ftp.apnic.net/apnic/whois/apnic.db.organisation.gz",
    "apnic.db.inetnum.gz": "https://ftp.apnic.net/apnic/whois/apnic.db.inetnum.gz",
    "apnic.db.inet6num.gz": "https://ftp.apnic.net/apnic/whois/apnic.db.inet6num.gz",
}
# APNIC 两段式扫描序(harvest 钉死,与下载到达序无关):contact 分片
# (role/organisation)先扫建句柄表,net 分片(inetnum/inet6num)后扫
# 产键;ripe/afrinic 单文件自含(role 表在同文件内),原序在前
_APNIC_CONTACT = ("apnic.db.role.gz", "apnic.db.organisation.gz")
_APNIC_NET = ("apnic.db.inetnum.gz", "apnic.db.inet6num.gz")


def _feed_label(name: str) -> str:
    """落盘名 → 日志/落卷标签:单文件 dump 沿用旧注册局短名("ripe"/
    "afrinic",#924 落卷用例契约不变),apnic 分片用上游对象类型分片名
    ("apnic.db.inetnum" 等)。"""
    return name[:-6] if name.endswith(".db.gz") else name[:-3]
# fail-closed 网段对象下限(重扫报告实测口径,余量 ≥2×;AFRINIC 最小
# 实测全库;apnic 网段分片按事实包 §3a 实测量级取整留余量:inetnum
# 1,256,301 实测 → 500,000、inet6num 158,249 → 50,000;联系人分片不设
# 网段下限,取 0)
_MIN_NET_OBJECTS = {
    "ripe": 100_000, "afrinic": 1_000,
    "apnic.db.inetnum": 500_000, "apnic.db.inet6num": 50_000,
}
# fail-closed 联系人对象下限:值 = (roles 下限, orgs 下限)。role 分片
# 41,667 实测 → 20,000、organisation 分片 21,898 实测 → 10,000;
# ripe/afrinic 沿用旧守卫口径(roles ≥1,不设 orgs)
_MIN_CONTACT_OBJECTS = {
    "ripe": (1, 0), "afrinic": (1, 0),
    "apnic.db.role": (20_000, 0),
    "apnic.db.organisation": (0, 10_000),
}

# 缓冲绊线(#902 修批 P2-2):ripe 现状带 abuse-c 网段 723,305(2026-12-05
# 实测),缓冲随该行数线性增长(约 450–520B/行)。超线说明行数大涨,缓冲
# 内存随之超出既测档,fail-loud 留一条 warning 供运维复核,不阻断产键。
_MAX_NET_BUFFER = 1_500_000

# 网段行落盘兑底阈值(C7 实测,2026-12-06):内存缓冲行数超此值改写
# self._path 临时文件(JSON lines)、产键段流式读回。实测依据:ripe
# (723k 行)+ apnic inetnum(778k 行)双文件缓冲与写库段 payloads
# 字典叠加,峰值 RSS 2.05GB(/usr/bin/time -v,dev/c7 隔离重跑),超
# C7 预算门 1.0GB;落盘后重测读数见 CHANGELOG/work-log。orjson 往返
# 字节不变,yield 序与内存缓冲全同(行为逐字节不变)。
_NET_SPILL_ROWS = 100_000

# 本源消费的 RPSL 属性;过滤后对象 dict 有界(其余属性首值丢弃即足)。
# org_name 扩展(rir-abuse-org,2026-10-18):org/inetnum 侧引用,
# organisation/org-name 组织对象侧锚(全量 dump 专有,见模块 docstring)
# 登记属性增收(abuse-context 批,2026-10-18):notify/created/
# last-modified 单值首见非空;mnt-by 多值属性全收为 list(无损红线)
_KEY_ATTRS = frozenset({
    "inetnum", "inet6num", "netname", "abuse-c",
    "role", "nic-hdl", "abuse-mailbox",
    "org", "descr", "organisation", "org-name",
    "notify", "created", "last-modified", "mnt-by",
})


def _iter_objects(f) -> Iterator[dict[str, Any]]:
    """RPSL 流 → 逐对象 attr dict(对象以空行分隔;%/# 注释行与续行首字符
    空白/+/`)跳过——关心的属性都是单行值,宁少算;多值取首见非空,
    唯一例外 mnt-by 全值累积为 list(多值属性,无损红线)。"""
    obj: dict[str, Any] = {}
    # shortcut: 仅空行分对象,两对象只隔 % 注释行(无空行)会并卷(首值胜保网段但可吸收对侧 abuse-c),RIPE/AFRINIC 官方 dump 恒空行分隔;真源出现注释分隔再升结构
    for line in f:
        line = line.rstrip("\n")
        if not line.strip():
            if obj:
                yield obj
                obj = {}
            continue
        c = line[0]
        if c in "%#" or c in " \t+*" or ":" not in line:
            continue
        attr, _, val = line.partition(":")
        if attr in _KEY_ATTRS:
            val = val.strip()
            if not val:
                continue
            if attr == "mnt-by":
                obj.setdefault("mnt-by", []).append(val)
            elif attr not in obj:
                obj[attr] = val
    if obj:
        yield obj


def _range_to_cidrs(range_str: str) -> list[str]:
    """RPSL 网段值 → CIDR 列表。前缀形(RFC 4012/RPSLng,现行 inet6num
    标准形如 `inet6num: 2001:db8::/32`)直取 ip_network;范围形 "a - b"
    (inetnum 传统形)对齐位运算快速路 + stdlib summarize 兜底(dbip_city
    同款;非 2 幂长范围可能展开多网,全返回防覆盖缺口);解不出 →
    [](丢该对象,不造槽)。v6 地址不含 '-',split 安全。"""
    if "/" in range_str and "-" not in range_str:
        # 前缀形(RFC 4012):真实 inet6num dump 的现行标准形;走范围
        # split 会把 "2001:db8::/32" 当单地址解析失败静默丢——v6 全族
        # 零键(评审 F1,2026-10-18)
        try:
            return [str(ipaddress.ip_network(range_str, strict=False))]
        except ValueError:
            return []
    parts = [p.strip() for p in range_str.split("-")]
    if len(parts) == 1:        # 旧式单地址 inetnum(a==b → /32 或 /128)
        parts = [parts[0], parts[0]]
    if len(parts) != 2:
        return []
    start, end = parts
    v6 = ":" in start or ":" in end
    if v6:
        a, b, bits = _v6_int(start), _v6_int(end), 128
    else:
        a, b, bits = _v4_int(start), _v4_int(end), 32
    if a is None or b is None or a > b:
        return []
    span = b - a + 1
    if span & (span - 1) == 0 and a & (span - 1) == 0:
        # exact aligned CIDR — integer bit-math, no ipaddress objects
        plen = (bits + 1) - span.bit_length()
        return [_fmt_v6(a, plen) if v6 else _fmt_v4(a, plen)]
    cls = ipaddress.IPv6Address if v6 else ipaddress.IPv4Address
    return [str(n) for n in ipaddress.summarize_address_range(cls(a), cls(b))]


def _count_objects(p: Path) -> tuple[int, int, int]:
    """流式解压计数(不整文件进内存,377MB gz,2026-12-05 实测):
    (inetnum/inet6num 对象数,带 abuse-mailbox 的 role 数,
    organisation 对象数)。守卫与 harvest 同解析结构;三计数独立
    if(RPSL 对象不会同持三类属性,apnic 分片制下各分片各中一类)。"""
    nets = roles = orgs = 0
    with gzip.open(p, "rt", encoding="utf-8", errors="replace") as f:
        for obj in _iter_objects(f):
            if "inetnum" in obj or "inet6num" in obj:
                nets += 1
            if obj.get("nic-hdl") and obj.get("abuse-mailbox"):
                roles += 1
            if obj.get("organisation") and obj.get("org-name"):
                orgs += 1
    return nets, roles, orgs


class RirAbuseSource(Source):
    name = "rir_abuse"
    category = "geo_asn"          # 路由与分配族(类 3 槽位挂 geo_asn 族,caida_asorg 同例)
    filename = "rir_abuse"        # 目录名;基类靠 filename 推 _lmdb_base(P1 热修教训,rir_delegated 同款声明)
    fields = ("abuse_contact", "org_name")
    authoritative_for = ("abuse_contact", "org_name")   # 双槽单证人(NamingAuthority conf=r 公理,as_org 同族);descr 只随 extra 不入槽
    url = None                    # 多 feed 目录形(ripe/afrinic/apnic 四分片,rir_delegated 同款)
    stale_days = 7                # 夜更,一周余量(重扫档案)
    reliability = 0.85            # 注册局一手,但占位 role 实测存在(重扫 quality 扣 1)
    single_evidence = True        # 数 M CIDR → stream load(OOM 守卫)
    infra_noise_filter = False         # 显式关:存量源行为不变(#531;基类默认已翻 True)

    def download(self, token=None) -> None:
        """逐 feed(ripe/afrinic 单文件 + apnic 四分片):fetch → scratch →
        流式解压守卫 → os.replace 原子落地(rir_delegated 同款)。部分
        失败:保留旧文件记 last_partial_failure;全败 raise。守卫 fail-
        closed:对象计数不足(net/role/org 各自下限)→ RuntimeError
        保留旧文件(200-OK 坏载荷不清源)。取消原样上抛(#923)。"""
        self._path.mkdir(parents=True, exist_ok=True)
        self.last_partial_failure = []
        self.last_partial_errors = {}   # #880 修批 P2-1:同轮覆写(同轮语义)
        for name, url in _BASE.items():
            dest = self._path / name
            feed = _feed_label(name)   # 日志/落卷标签("ripe"/"apnic.db.inetnum" 等)
            scratch = dest.with_name(dest.name + ".dl")
            try:
                download_file(url, scratch, token=token, timeout=300,
                              headers={"User-Agent": DEFAULT_USER_AGENT})
                nets, roles, orgs = _count_objects(scratch)
                net_floor = _MIN_NET_OBJECTS.get(feed, 0)
                role_floor, org_floor = _MIN_CONTACT_OBJECTS.get(feed, (0, 0))
                if nets < net_floor or roles < role_floor or orgs < org_floor:
                    raise RuntimeError(
                        f"rir_abuse/{feed}: only {nets} net objects / "
                        f"{roles} abuse roles / {orgs} org objects "
                        f"(<{net_floor}/{role_floor}/{org_floor}) — "
                        f"existing file kept")
                os.replace(scratch, dest)
                logger.info(f"rir_abuse/{feed}: ok "
                            f"({nets} net, {roles} abuse role, "
                            f"{orgs} org objects)")
            except CancelledError:
                # #923:取消不是 feed 失败——cancel 必须原样传播给任务面,
                # 否则被 except Exception 吃进 last_partial_failure 后,
                # 单家取消变成「部分失败退避」,全停取消变成全败 RuntimeError
                # (cn_isp.py:99-100 同款)
                raise
            except Exception as e:
                scratch.unlink(missing_ok=True)
                self.last_partial_failure.append(feed)
                self.last_partial_errors[feed] = error_tail(e)   # #880 修批 P2-1
                logger.warning(f"rir_abuse/{feed} download failed: {e}")
        if len(self.last_partial_failure) == len(_BASE):
            raise RuntimeError(
                f"all rir_abuse feeds failed: {self.last_partial_failure}")

    def _data_files(self) -> list[Path]:
        # #465 卡16 返工(主会话改判任务书第 6 条):数据文件清单 = 两个
        # 单文件 dump + apnic 四分片;health() 逐家循环与 /api/sources
        # content_age_h 同走本清单,目录型源「数据文件清单」入口统一
        # (调度器 _read_mtime 对目录早是这么做的)。
        return [self._path / name for name in _BASE]

    def health(self):
        """目录形覆写(rir_delegated 同式):逐 RIR mtime → FeedHealth。
        #465 卡16:逐家新鲜度收 _freshness.feed_health 单源点;源级规则
        不变(last_updated = 最新文件;任一家过期或无任何文件 → 源级
        过期);文件清单走 _data_files() 返工入口。"""
        from . import _freshness
        from .._types import SourceHealth
        paths = self._data_files()
        specs = [(_feed_label(name), p, self.stale_days)
                 for name, p in zip(_BASE, paths)]
        feeds = _freshness.feed_health(specs)
        file_mtime = _freshness.newest_mtime(paths)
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
        """目录内六文件(ripe/afrinic 单文件自含 + apnic 四分片)→
        (cidr, Evidence),逐文件一遍流式 gzip(#902 合一)。扫描序固定、
        与下载到达序无关:ripe/afrinic 原序在前(单文件自含,行为逐字节
        不变)→ apnic contact 分片(role/organisation,建句柄表)→
        apnic net 分片(inetnum/inet6num,产键)——APNIC 的句柄表在
        独立文件,先建表后产键(两段式);重复 nic-hdl 后写覆盖语义
        不变(表终值在分片扫完时已定)。每文件单遍双产物:①解析表
        {nic-hdl: (abuse-mailbox, role-name)}(nic-hdl+abuse-mailbox
        双非空即收,role 对象名缺席为 None——真实 dump 存在无名 role;
        irt/person 不带 abuse-mailbox 自然不收,宁少算)与
        {organisation: org-name}(organisation 对象,org-name 非空才收);
        ②inetnum/inet6num 且带 abuse-c 的行先缓冲(#902:role/organisation
        在 dump 内可在网段任意位置之后,nic-hdl 未读到时解不出邮箱,故
        网段只缓存登记属性、扫完再产键,行为同改前两遍制;表是共享
        传入,ripe/afrinic 在本文件内补齐,apnic net 分片用 contact
        分片段建好的全量表;_MAX_NET_BUFFER 是 per-file 绊线,不动),
        解析邮箱(解不出丢对象不造槽)→ 网段值 → CIDR(范围形/前缀形两路)。
        缓冲内存实测(2026-12-05,ripe.db.gz 377MB gz → 6.23GB 文本,带
        abuse-c 网段 723,305 个):去重池后 tracemalloc 峰值 276MB(rng
        值逐行唯一、池命中率 0.000,修批 S-5 实测读数后不池;全量池化
        形态 325MB RSS / 不池化 532MB)——换掉的是每周期整整一遍 62s
        解压+解析,生产机 avail 63% 档位下可容纳;重建子进程独占期短。
        缓冲随 abuse-c 行数线性增长(约 450–520B/行,超 1,500,000 行有
        warning 绊线);重建内存阀门不覆盖扫描段,写库段检查点读数含
        缓冲,起跑 avail 12%–27% 时可能压到 8% 线等窗口(修批 P2-2)。
        org: 解析成功 → Evidence.org_name,悬空引用只丢 org_name 不丢行
        (宁少算);descr 非空 → extra["descr"] 原样无损(不设槽);登记
        属性增收(abuse-context 批,2026-10-18):contact_name(role 名)/
        notify(首个非空)/created/last_modified(原样 ISO 串,展示截断归
        前端)/mnt_by(全值列表)均入 extra 乘客,不设槽不进融合数学;
        键空间准入不变——仍由 abuse-c 解析驱动(宁少算/no-bloat);
        apnic 行 extra["registry"]="apnic",org: 悬空/abuse-c 坏句柄
        同一规则。v6 由写入侧按 ':' 双族分派。"""
        if not self._path.exists():
            return
        # 扫描序 = 单文件两家原序 → apnic contact 分片 → apnic net 分片;
        # 从 _BASE 派生(删 apnic 条目的变异直接失效,APNIC 用例红),
        # 与文件在磁盘上的到达/落盘顺序无关
        apnic_shards = _APNIC_CONTACT + _APNIC_NET
        order = ([n for n in _BASE if n not in apnic_shards]
                 + [n for n in apnic_shards if n in _BASE])
        # 句柄/组织表跨文件共享:ripe/afrinic 单文件自含(表仅被本文件
        # 填充,行为同旧版 per-file 局部表);apnic 两段式靠共享表把
        # contact 分片的表带进 net 分片
        handles: dict[str, tuple[str, str | None]] = {}
        orgs: dict[str, str] = {}    # {organisation-id: org-name}(org: 引用解析表)
        for name in order:
            p = self._path / name
            if not p.exists():
                logger.warning(f"rir_abuse: missing {name} file — skipped")
                continue
            yield from self._scan_file(p, name.split(".", 1)[0], handles, orgs)

    def _scan_file(self, p: Path, reg: str,
                   handles: dict[str, tuple[str, str | None]],
                   orgs: dict[str, str]):
        """单文件一遍流式(#902 合一):收句柄/组织解析表(表跨文件共享,
        由调用方传入)+ 缓冲带 abuse-c 网段行,扫完解析产键。产键与
        extra 乘客规则见 harvest docstring。"""
        # #902 单遍合一的字符串去重池(池存活一个文件,nets 缓冲引用它;
        # created/last-modified/notify/abuse-c/org/netname/descr 重复度
        # 高,池化实测命中 0.71–0.99;rng 逐行唯一、命中 0.000(修批
        # S-5 实测读数,dev/902/pool_hit.py),独值入池只添 dict 条目
        # 开销不省字节,不池;全量池化形态峰值 325MB→不池化 532MB)
        pool: dict[str, str] = {}

        def _sh(v: str | None) -> str | None:
            return None if v is None else pool.setdefault(v, v)

        # 带 abuse-c 的网段行缓冲(9 元组,恰为产键所需字段;文件序 =
        # 改前第 2 遍产出序,重复 nic-hdl 后写覆盖语义也与改前一致——
        # 缓冲行在扫描完成后才解析邮箱,用的必是全表终值)。行数超
        # _NET_SPILL_ROWS 改落盘(_NET_SPILL_ROWS 注释里的实测依据):
        # 临时文件不在 _BASE 清单 → #675 目录签名不受扰;try/finally
        # 删除,异常/半途弃流(GeneratorExit)同样清理。
        nets: list[tuple[str, str, str | None, str | None, str | None,
                         str | None, list[str] | None, str | None,
                         str | None]] = []
        n_nets = 0
        spill_path: Path | None = None
        spill_f = None
        with gzip.open(p, "rt", encoding="utf-8", errors="replace") as f:
            for obj in _iter_objects(f):
                hdl, mbox = obj.get("nic-hdl"), obj.get("abuse-mailbox")
                if hdl and mbox:
                    # 名缺席 None:contact_name 透传层不造名(宁少算)
                    handles[hdl] = (mbox, obj.get("role"))
                else:
                    org_id, oname = (obj.get("organisation"),
                                     obj.get("org-name"))
                    if org_id and oname:
                        orgs[org_id] = oname
                rng = obj.get("inetnum") or obj.get("inet6num")
                if rng and obj.get("abuse-c"):
                    n_nets += 1
                    row = (rng, _sh(obj["abuse-c"]),
                           _sh(obj.get("org")), _sh(obj.get("notify")),
                           _sh(obj.get("created")),
                           _sh(obj.get("last-modified")),
                           obj.get("mnt-by"), _sh(obj.get("netname")),
                           _sh(obj.get("descr")))
                    if spill_f is None and len(nets) >= _NET_SPILL_ROWS:
                        spill_path = p.with_name(p.name + ".nets.tmp")
                        spill_f = open(spill_path, "wb")
                    if spill_f is not None:
                        spill_f.write(orjson.dumps(row))
                        spill_f.write(b"\n")
                    else:
                        nets.append(row)
        if spill_f is not None:
            spill_f.close()
        if n_nets > _MAX_NET_BUFFER:
            logger.warning(
                f"rir_abuse/{reg}: buffered {n_nets} abuse-c rows "
                f"(>{_MAX_NET_BUFFER}) — buffer memory grows linearly "
                f"(~0.5KB/row), re-check headroom before next refresh")
        def _all_rows():
            # 缓冲行全集 = 内存头部(超限前已缓冲的)+ 落盘尾部,拼接序
            # = 扫描序(漏掉头部会把 yield 序改变——首跑实测抓到过)
            yield from nets
            if spill_path is not None:
                yield from _spilled_rows(spill_path)

        try:
            yield from self._rows_to_evidence(
                _all_rows(), handles, orgs, reg)
        finally:
            # 落盘兑底临时文件清理:正常扫完/半途弃流(GeneratorExit)/
            # 异常,三路都到这
            if spill_path is not None:
                spill_path.unlink(missing_ok=True)

    def _rows_to_evidence(self, rows, handles,
                          orgs: dict[str, str], reg: str):
        """缓冲网段行(内存 nets 或 _spilled_rows 落盘流)→ 逐行产
        (cidr, Evidence)。产键与 extra 乘客规则见 harvest docstring。"""
        for (rng, hdl, org, notify, created, last_mod, mnt_by,
             netname, descr) in rows:
            mbox, cname = handles.get(hdl, (None, None))
            if not mbox:
                continue
            extra = {"registry": reg, "abuse_c": hdl}
            if cname:
                extra["contact_name"] = cname
            if notify:
                extra["notify"] = notify
            if created:
                # 登记声明原样 ISO 串入库,展示截断归前端(无损)
                extra["created"] = created
            if last_mod:
                extra["last_modified"] = last_mod
            if mnt_by:
                # 多值属性全值列表(无损红线:不截断不取首)
                extra["mnt_by"] = list(mnt_by)
            if netname:
                extra["netname"] = netname
            if descr:
                # descr 无损随行(红线:超长原样不截断,展示层自理)
                extra["descr"] = descr
            # 宁少算:org: 悬空引用只丢 org_name(None 槽被 to_dict
            # 丢),行内 abuse_contact/descr 不受牵连
            org_name = orgs.get(org) if org else None
            for cidr in _range_to_cidrs(rng):
                yield cidr, Evidence(
                    verdict="",       # 弃权拼写(R17A-1):信息位不指控
                    abuse_contact=mbox,
                    org_name=org_name,
                    extra=dict(extra),
                )


def _spilled_rows(p: Path) -> Iterator[tuple]:
    """落盘缓冲行(JSON lines,orjson 往返字节不变)→ 逐行流式读回;
    行序 = 写入序,与内存缓冲路径 yield 序全同(行为逐字节不变)。"""
    with open(p, "rb") as f:
        for line in f:
            if line.strip():
                yield orjson.loads(line)
