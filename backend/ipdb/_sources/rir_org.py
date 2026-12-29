"""RIR 注册库登记组织名(#949 票 2+3 新源,只产 org_name,四条腿)。

设计稿:docs/reports/2026-12-06-day-batch/data-sources/rir-org-design.md
(所有者 2026-12-07 裁五裁点:❓1 加 APNIC 腿、❓2 更窄记录留后续票、
❓3 CSV 加 org_name 末列、❓4 不做下载共享、❓5 注册局自有大段保留)。
License:注册局 whois 数据使用姿态见 ADR 0026(所有者 2026-12-06 裁:
以项目功能为主,条款事实记录在案;ARIN 匿名 networks.csv 决策 4 明文
可接,只产 org_name;APNIC 张力已记录)。

四条腿(各下各的,❓4 不做共享机制,同一源同一次重建写一个纪元;
理由见设计稿 §1:同族同节拍同语义,拆源只多加源清单不增信息):

互斥判定是对两份各自下载的文件分别做的(❓4):两源刷新槽不同,
abuse-c 在两次刷新之间变化的行,存在不超过 stale_days(7 天)的
同源重复计票窗或空白窗;平局规则(rir_abuse 胜)保显示稳定。
    ripe       https://ftp.ripe.net/ripe/dbase/ripe.db.gz        inetnum 4,160,036
    afrinic    https://ftp.afrinic.net/pub/dbase/afrinic.db.gz   inetnum 178,716
    apnic×3    https://ftp.apnic.net/apnic/whois/apnic.db.{inetnum,inet6num,organisation}.gz
               inetnum 1,256,302 / inet6num 158,263 / organisation 21,898
    arin       https://ftp.arin.net/pub/resource_registry_service/networks.csv
               可解析行 81,029

计数口径(#949 热修 2026-12-07 注明):上行数字 = `_count_objects`
对主检出真文件实测的单类对象数(inetnum 或 inet6num 或
organisation),出处 `tests/sources/data/rir_org_guard_calibration.json`。
设计稿原写「网段对象 5,742,944 / 211,538」不是本守卫口径——那是
rir_abuse._count_objects 的 net 对象数(inetnum+inet6num 合计,本次
实测逐字节复现),按它的九成定门槛会让真文件永远过不了(部署 l 后
演示站 RIPE/AFRINIC 两腿恒被拒,每 30 分钟白下约 390MB)。

准入规则(设计稿 §3 互斥准入 + 裁点 ❓1):
- RIPE/AFRINIC 腿:只收「带 org: 能解出组织名、且 admit_abuse_row()
  返回 None(解不出邮箱)」的行——判定与 rir_abuse 共用同一段代码
  (模块级公开函数,票 1 抽出):任一方改准入而另一方不跟,就会出现
  同源重复计票(两边都收,同一份登记文件在详情页装成两家印证,
  哲学 3)或空白(两边都不收),且不会有测试变红。实测互斥准入把
  RIPE 的 63.9 万行同源重复计票剔除(rir_abuse 已收的行不再进本源),
  实收 450,324 行 → 466,883 键。
- APNIC 腿:**不做互斥判定**——rir_abuse 没有 APNIC 腿(#944:公开
  镜像 abuse-mailbox 全量打码,并入即往权威槽灌假值,C7 撤回),打码
  行对 org_name 仍是有效登记。凡带 org: 且能在 apnic.db.organisation.gz
  解出 org-name 的网段行都收(test_rir_org 钉了同形行 RIPE 排除 /
  APNIC 照收的对比例)。
- ARIN 腿:全部收(注册系统导出的法务实体名,没有滥用联系人概念)。
- org: 悬空引用:丢整行(org_name 无处放,宁少算),不进 done;
  计数见各腿收尾日志。
- 所有腿:CIDR 前缀长度 0 的行不进库(AFRINIC 有 0.0.0.0/0 与 ::/0
  兜底行,组织名 IANA;不丢则无其它记录的地址全显示 IANA,覆盖率
  虚高——设计稿 §0 要点 2);注册局自有大段(/8、/11 等)保留(❓5:
  真实登记事实,抽样 6,421 命中仅 8 个落在这类行)。

合并规则不动(org_name 仍是 NamingAuthority,两证人 reliability 均
0.85,平局按源名 rir_abuse 胜——今天已显示的组织名一个不变,哲学 7;
「按登记层级取更窄记录」留后续票 ❓2)。纯信息位:verdict="" 弃权
(R17A-1 同款),不进威胁判定/投票/观测。

内存与节拍(独立扫描、独立纪元,不与 rir_abuse 共享任何内存结构;
两源靠 _memory_valve 串行,演示站单车道):原型三腿实测 115.5 秒 /
峰值 RSS 616MB / 纪元 54.2MB / 键 571,974(设计稿 §4);四腿落地实测
见本票 work-log。缓冲行(网段 rng/org/abuse-c 三元组)随 RIPE 带
org 行数(约 109 万)线性增长,org/abuse-c 走字符串去重池。
"""
import csv
import gzip
import logging
import os
import time
from pathlib import Path
from typing import Iterator

from .._evidence import Evidence
from .._source_base import Source, error_tail, harvest_quiet
from ._base import DEFAULT_USER_AGENT
from ._download import CancelledError, download_file
# 互斥准入共用面(设计稿 §3):三件全 import rir_abuse 的公开名,不复制
from .rir_abuse import admit_abuse_row, iter_objects, range_to_cidrs

logger = logging.getLogger(__name__)

# 腿 → (下载 URL, 目录内文件名);_URLS 键 = 腿名(rebuild-log 逐腿失败行用)
_URLS = {
    "ripe": "https://ftp.ripe.net/ripe/dbase/ripe.db.gz",
    "afrinic": "https://ftp.afrinic.net/pub/dbase/afrinic.db.gz",
    "apnic_inetnum": "https://ftp.apnic.net/apnic/whois/apnic.db.inetnum.gz",
    "apnic_inet6num": "https://ftp.apnic.net/apnic/whois/apnic.db.inet6num.gz",
    "apnic_organisation": "https://ftp.apnic.net/apnic/whois/apnic.db.organisation.gz",
    "arin": "https://ftp.arin.net/pub/resource_registry_service/networks.csv",
}
_FILES = {
    "ripe": "ripe.db.gz",
    "afrinic": "afrinic.db.gz",
    "apnic_inetnum": "apnic.db.inetnum.gz",
    "apnic_inet6num": "apnic.db.inet6num.gz",
    "apnic_organisation": "apnic.db.organisation.gz",
    "arin": "networks.csv",
}
# RPSL 腿下载守卫:网段(或组织)对象数下限,fail-closed 保留旧文件
# (200-OK 坏载荷不清源,rir_abuse._MIN_NET_OBJECTS 同做法)。
# 基数 = _count_objects 对主检出真文件的实测(#949 热修 2026-12-07
# 校准,逐腿字节数/读数见 tests/sources/data/
# rir_org_guard_calibration.json;下限取约九成):
#   ripe 377,330,027B inetnum 4,160,036 → 3,740,000
#   afrinic 10,562,274B inetnum 178,716 → 160,000
#   apnic_inetnum 53,711,856B inetnum 1,256,302 → 1,130,000(不变)
#   apnic_inet6num 3,568,233B inet6num 158,263 → 142,000(不变)
#   apnic_organisation 559,559B organisation 21,898 → 19,700(不变)
MIN_NET_OBJECTS = {
    "ripe": 3_740_000,
    "afrinic": 160_000,
    "apnic_inetnum": 1_130_000,
    "apnic_inet6num": 142_000,
    "apnic_organisation": 19_700,
}
# ARIN 下载守卫:可解析行 ≥70,000(基数 = 主检出 networks.csv
# 9,902,414B 实测 81,029 行,2026-12-07,约 86%;2026-12-06 原测
# 78,606 同过线,门槛不动)
ARIN_MIN_ROWS = 70_000
ARIN_HEADER = ["Org Name", "Org Handle", "Network Handle",
               "Start IP", "End IP", "Status"]

# 缓冲绊线(同 rir_abuse 曾用的 _MAX_NET_BUFFER 做法,#1978 后那边已删):带
# org: 的网段行缓冲
# 随行数线性增长(约 0.3KB/行)。超线 fail-loud 出 warning 不阻断产键。
_MAX_NET_BUFFER = 2_000_000


def _count_objects(p: Path, kind: str) -> int:
    """RPSL 流式解压计数(不整文件进内存):带 kind 属性(inetnum/
    inet6num/organisation)的对象数。守卫与 harvest 同解析结构
    (iter_objects 共用)。"""
    n = 0
    with gzip.open(p, "rt", encoding="utf-8", errors="replace") as f:
        for obj in iter_objects(f):
            if kind in obj:
                n += 1
    return n


def _arin_ip(s: str) -> str:
    """ARIN v4 地址去前导零(001.178.000.000 → 1.178.0.0):ipaddress
    拒收补零八位组,不去零整行静默掉键(设计稿 §5 守卫表,原型第一版
    因此只进了 9,245 个 v6 键)。v6 行按 ':' 识别原样返回;解不出
    (非点分十进制形状)原样返回,交给 range_to_cidrs 丢行。"""
    s = s.strip()
    if ":" not in s and "." in s:
        try:
            s = ".".join(str(int(o)) for o in s.split("."))
        except ValueError:
            pass
    return s


def _arin_guard(scratch: Path) -> int:
    """ARIN 下载守卫(设计稿 §5):表头钉死 6 列名;可解析行 ≥
    ARIN_MIN_ROWS;末行必须完整 6 列且以换行结尾(截断 = 传输完整性
    信号,报失败保留旧文件,不悄悄少一行)。返回可解析行数。"""
    raw = scratch.read_bytes()
    if not raw.endswith(b"\n"):
        raise RuntimeError(
            "rir_org/arin: file does not end with newline — "
            "truncated transfer, existing file kept")
    text = raw.decode("utf-8", errors="replace")
    lines = text.splitlines()
    # 尾部空行不是截断产物(评审 S-1):剔掉再验末行——以 \n\n 结尾的
    # 文件 splitlines() 末元素是空串,csv.reader 给 [],会误判成「末行
    # 不完整」整腿 fail-closed
    while lines and not lines[-1].strip():
        lines.pop()
    header = next(csv.reader([lines[0]]), [])
    if [h.strip() for h in header] != ARIN_HEADER:
        raise RuntimeError(
                f"rir_org/arin: unexpected header {header!r} "
            f"(want {ARIN_HEADER!r}) — existing file kept")
    rows = list(csv.reader(lines[1:]))
    if not rows or len(rows[-1]) != len(ARIN_HEADER):
        raise RuntimeError(
            "rir_org/arin: last row incomplete — truncated transfer, "
            "existing file kept")
    ok = 0
    for r in rows:
        if len(r) == len(ARIN_HEADER) and range_to_cidrs(
                f"{_arin_ip(r[3])} - {_arin_ip(r[4])}"):
            ok += 1
    if ok < ARIN_MIN_ROWS:
        raise RuntimeError(
                f"rir_org/arin: only {ok} parseable rows (<{ARIN_MIN_ROWS}) — "
            "existing file kept")
    return ok


def _yield_row(rng: str, org_name: str, registry: str,
               stats: dict[str, int]) -> Iterator[tuple[str, Evidence]]:
    """/0 兜底行过滤(设计稿 §0 要点 2,全腿通用)后逐 CIDR 产证据。
    纯信息位:verdict="" 弃权(R17A-1 同款,永不进观测/指控)。
    丢行计数进 stats(评审 P2-5:被剔行不进 done,运行期读数靠各腿
    收尾 logger.info)。"""
    for cidr in range_to_cidrs(rng):
        if int(cidr.rsplit("/", 1)[1]) == 0:
            stats["dropped_default_route"] += 1
            continue
        stats["yielded"] += 1
        yield cidr, Evidence(
            verdict="",
            org_name=org_name,
            extra={"registry": registry},
        )


class RirOrgSource(Source):
    # 扁平读开关(#2195 N2 原型):富化 v4 查询经 FlatReader(LMDB 纪元
    # 不动;ptr 不同纪元/缺件一律退 LMDB,纯优化件)。
    flat_array = ("v4",)
    name = "rir_org"
    # #1622 数据许可声明(注册局 whois 数据使用姿态见 docs/adr/0026(2026-12-06 所有者裁))
    data_license = "LicenseRef-RIR-Whois-Terms"
    attribution = {"name": "Regional Internet Registries (NRO)", "url": "https://www.nro.net"}
    category = "geo_asn"          # 路由与分配族(rir_abuse 同族挂法)
    filename = "rir_org"          # 目录名;基类靠 filename 推 _lmdb_base(rir_abuse 同款声明)
    fields = ("org_name",)
    authoritative_for = ("org_name",)   # 与 rir_abuse 双证人(NamingAuthority 平局 rir_abuse 胜,展示层权威同声明)
    url = ""                      # 六腿五 host,目录形,download() 自己管(malicious_ip/firehol 同款);download_host 给主腿 host 供调度面/考题 url 面
    stale_days = 7                # 全腿日更发布,一周余量(设计稿 §1 节拍一致)
    reliability = 0.85            # 与 rir_abuse 同一份登记文本的原样转录(设计稿 §3)
    single_evidence = True        # 数 M CIDR → stream load(OOM 守卫)
    infra_noise_filter = False         # 显式关:同族信息位源(rir_abuse 同例,#531)

    @property
    def download_host(self) -> str | None:
        # 主腿 host(malicious_ip 多端点同款):调度面与考题 url 面(gen-universe
        # 字面量兜底扫同 host 字面量)用;实际下载六腿各自连各自 host。
        from urllib.parse import urlparse
        return urlparse(_URLS["ripe"]).hostname

    def download(self, token=None) -> None:
        """六腿逐个:fetch → scratch → 逐腿守卫 → os.replace 原子落地
        (rir_abuse.download 同骨架)。部分失败:保留旧文件记
        last_partial_failure / last_partial_errors(#880 同轮覆写语义);
        全败才 raise;取消(CancelledError)原样上抛(#923 口径)。"""
        self._path.mkdir(parents=True, exist_ok=True)
        self.last_partial_failure = []
        self.last_partial_errors = {}
        for leg, url in _URLS.items():
            dest = self._path / _FILES[leg]
            scratch = dest.with_name(dest.name + ".dl")
            try:
                download_file(url, scratch, token=token, timeout=300,
                              headers={"User-Agent": DEFAULT_USER_AGENT})
                if leg == "arin":
                    _arin_guard(scratch)
                else:
                    kind = ("organisation" if leg == "apnic_organisation"
                            else "inet6num" if leg == "apnic_inet6num"
                            else "inetnum")
                    n = _count_objects(scratch, kind)
                    if n < MIN_NET_OBJECTS[leg]:
                        raise RuntimeError(
                f"rir_org/{leg}: only {n} {kind} objects "
                            f"(<{MIN_NET_OBJECTS[leg]}) — "
                            "existing file kept")
                os.replace(scratch, dest)
                logger.info(f"rir_org/{leg}: ok")
            except CancelledError:
                # #923:取消不是 feed 失败——原样传播给任务面(rir_abuse 同款)
                raise
            except Exception as e:
                scratch.unlink(missing_ok=True)
                self.last_partial_failure.append(leg)
                self.last_partial_errors[leg] = error_tail(e)
                logger.warning(f"rir_org/{leg} download failed: {e}")
        if len(self.last_partial_failure) == len(_URLS):
            raise RuntimeError(
                f"all rir_org legs failed: {self.last_partial_failure}")

    def _data_files(self) -> list[Path]:
        # 数据文件清单 = 六腿文件;health() 逐腿循环与 /api/sources
        # content_age_h 同走本清单(rir_abuse #465 卡16 同款)
        return [self._path / _FILES[leg] for leg in _URLS]

    def health(self):
        """目录形覆写(rir_abuse 同式):逐腿 mtime → FeedHealth;
        last_updated = 最新文件;任一腿过期或无任何文件 → 源级过期。"""
        from . import _freshness
        from .._types import SourceHealth
        paths = self._data_files()
        specs = [(leg, p, self.stale_days) for leg, p in zip(_URLS, paths)]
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

    def _harvest_rpsl_complement(self, p: Path, registry: str):
        """RIPE/AFRINIC 腿:一遍流式 gzip → (cidr, Evidence)。

        互斥准入(设计稿 §3,两源准入集互斥):带 org: 的网段行缓冲
        (对象排布无序,organisation/role 可在网段任意位置之后),扫完
        判定:org 引用能解出组织名 **且** admit_abuse_row(abuse_c,
        roles) 返回 None(解不出邮箱)才收——admit 放行(解出邮箱)
        说明 rir_abuse 已收该行,再收就是同一份文件的同源重复计票
        (哲学 3);悬空 org 丢行(宁少算)。互斥判定是对本源与
        rir_abuse 各自下载的两份文件分别做的(❓4,刷新错窗见模块
        docstring)。被剔行计数见收尾 logger.info(P2-5:不进 done,
        规则静默失效时键数翻倍而无日志可查,不可接受)。"""
        stats = {"buffered": 0, "excluded_by_admission": 0,
                 "dangling_org": 0, "yielded": 0,
                 "dropped_default_route": 0}
        handles: dict[str, tuple[str, str | None]] = {}
        orgs: dict[str, str] = {}
        pool: dict[str, str] = {}

        def _sh(v: str | None) -> str | None:
            return None if v is None else pool.setdefault(v, v)

        nets: list[tuple[str, str | None, str | None]] = []
        with gzip.open(p, "rt", encoding="utf-8", errors="replace") as f:
            for obj in iter_objects(f):
                hdl, mbox = obj.get("nic-hdl"), obj.get("abuse-mailbox")
                if hdl and mbox:
                    handles[hdl] = (mbox, obj.get("role"))
                elif obj.get("organisation") and obj.get("org-name"):
                    orgs[obj["organisation"]] = obj["org-name"]
                rng = obj.get("inetnum") or obj.get("inet6num")
                if rng and obj.get("org"):
                    nets.append((rng, _sh(obj["org"]), _sh(obj.get("abuse-c"))))
        if len(nets) > _MAX_NET_BUFFER:
            logger.warning(
                f"rir_org/{registry}: buffered {len(nets)} org rows "
                f"(>{_MAX_NET_BUFFER}) — buffer memory grows linearly, "
                "re-check headroom before next refresh")
        stats["buffered"] = len(nets)
        for rng, org, abuse_c in nets:
            if abuse_c and admit_abuse_row(abuse_c=abuse_c, roles=handles):
                stats["excluded_by_admission"] += 1
                continue    # rir_abuse 已收该行(解出邮箱)→ 互斥准入剔除
            org_name = orgs.get(org) if org else None
            if not org_name:
                stats["dangling_org"] += 1
                continue    # org 悬空:丢整行,不进 done;计数见收尾日志
            yield from _yield_row(rng, org_name, registry, stats)
        if not harvest_quiet():   # 采样面静音(#1671;名单出处 review-1723:
            # harvest 路径里的 logger.info 清点,本源三腿各一条)
            logger.info(
                f"rir_org/{registry}: buffered={stats['buffered']} "
                f"excluded_by_admission={stats['excluded_by_admission']} "
                f"dangling_org={stats['dangling_org']} yielded={stats['yielded']} "
                f"dropped_default_route={stats['dropped_default_route']}")

    def _harvest_apnic(self, orgp: Path, paths: list[tuple[Path, str]]):
        """APNIC 腿:organisation 分片先建 {organisation-id: org-name},
        inetnum/inet6num 分片逐行收——**不做互斥判定**(rir_abuse 无
        APNIC 腿,#944 打码守卫撤回;打码 abuse-c 行对 org_name 仍是
        有效登记,见模块 docstring;前提由 test_rir_org 的
        rir_abuse._BASE 绊线钉住,P2-3)。悬空 org 丢行。"""
        stats = {"buffered": 0, "excluded_by_admission": 0,
                 "dangling_org": 0, "yielded": 0,
                 "dropped_default_route": 0}
        orgs: dict[str, str] = {}
        with gzip.open(orgp, "rt", encoding="utf-8", errors="replace") as f:
            for obj in iter_objects(f):
                oid, oname = obj.get("organisation"), obj.get("org-name")
                if oid and oname:
                    orgs[oid] = oname
        for p, kind in paths:
            nets: list[tuple[str, str]] = []
            with gzip.open(p, "rt", encoding="utf-8", errors="replace") as f:
                for obj in iter_objects(f):
                    rng = obj.get(kind)
                    org = obj.get("org")
                    if rng and org:
                        nets.append((rng, org))
            if len(nets) > _MAX_NET_BUFFER:
                logger.warning(
                f"rir_org/apnic_{kind}: buffered {len(nets)} org rows "
                    f"(>{_MAX_NET_BUFFER}) — re-check headroom")
            stats["buffered"] += len(nets)
            for rng, org in nets:
                org_name = orgs.get(org)
                if not org_name:
                    stats["dangling_org"] += 1
                    continue    # org 悬空:丢整行,不进 done;计数见收尾日志
                yield from _yield_row(rng, org_name, "apnic", stats)
        # APNIC 无互斥判定面,excluded_by_admission 恒 0(照实报 0,不省键)
        if not harvest_quiet():   # 采样面静音(#1671,review-1723 清点)
            logger.info(
                f"rir_org/apnic: buffered={stats['buffered']} "
                f"excluded_by_admission={stats['excluded_by_admission']} "
                f"dangling_org={stats['dangling_org']} yielded={stats['yielded']} "
                f"dropped_default_route={stats['dropped_default_route']}")

    def _harvest_arin(self, p: Path):
        """ARIN 腿:CSV 6 列(Org Name,Org Handle,Network Handle,
        Start IP,End IP,Status),全部收(没有滥用联系人概念,互斥
        判定无从谈起,excluded_by_admission 恒 0);v4 去前导零
        (_arin_ip),Start–End 范围折 CIDR 用 rir_abuse.range_to_cidrs
        (同一实现)。"""
        stats = {"buffered": 0, "excluded_by_admission": 0,
                 "dangling_org": 0, "yielded": 0,
                 "dropped_default_route": 0, "unparseable_range": 0}
        with p.open(newline="", encoding="utf-8", errors="replace") as f:
            reader = csv.reader(f)
            next(reader, None)      # 表头(download 侧已钉死形状)
            for row in reader:
                if len(row) != len(ARIN_HEADER):
                    continue
                stats["buffered"] += 1
                org_name = row[0].strip()
                if not org_name:
                    stats["dangling_org"] += 1
                    continue    # 空 Org Name:丢整行(宁少算)
                rng = f"{_arin_ip(row[3])} - {_arin_ip(row[4])}"
                if not range_to_cidrs(rng):
                    stats["unparseable_range"] += 1
                    continue    # Start/End 解不出:丢整行(宁少算)
                yield from _yield_row(rng, org_name, "arin", stats)
        if not harvest_quiet():   # 采样面静音(#1671,review-1723 清点)
            logger.info(
                f"rir_org/arin: buffered={stats['buffered']} "
                f"excluded_by_admission={stats['excluded_by_admission']} "
                f"dangling_org={stats['dangling_org']} yielded={stats['yielded']} "
                f"dropped_default_route={stats['dropped_default_route']} "
                f"unparseable_range={stats['unparseable_range']}")

    def harvest(self):
        """六腿 × 各一遍流式解析 → (cidr, Evidence);缺文件腿 warning
        跳过(rir_abuse 同口径,部分失败不影响其余腿出数)。"""
        if not self._path.exists():
            return
        for leg in ("ripe", "afrinic"):
            p = self._path / _FILES[leg]
            if not p.exists():
                logger.warning(f"rir_org: missing {leg} file — skipped")
                continue
            yield from self._harvest_rpsl_complement(p, leg)
        orgp = self._path / _FILES["apnic_organisation"]
        net_paths = [
            (self._path / _FILES[k], "inetnum" if k == "apnic_inetnum"
             else "inet6num")
            for k in ("apnic_inetnum", "apnic_inet6num")
            if (self._path / _FILES[k]).exists()
        ]
        if orgp.exists() and net_paths:
            yield from self._harvest_apnic(orgp, net_paths)
        else:
            logger.warning("rir_org: missing apnic files — apnic leg skipped")
        arinp = self._path / _FILES["arin"]
        if arinp.exists():
            yield from self._harvest_arin(arinp)
        else:
            logger.warning("rir_org: missing arin file — arin leg skipped")
