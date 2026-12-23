"""ARTEX IOC Feed (#1458) — Defensive Networks 聚合器源,IP 行与键行一段映射。

仓库 `https://github.com/Defensive-Networks/ARTEX_IOC_FEED`(Defensive
Networks,defensive.com):CrowdStrike Falcon Intelligence + Shodan 每 6 小时
机采 → 开 PR 人工合并,近每日更新(README Last update 2026-12-18,repo
pushed_at 2026-12-18,last_seen 最大 2026-12-18)。

只下载 `data/iocs.csv` 一个文件(任务书裁定;所有者 2026-12-20 裁 #1458 维持),共 5,675 数据行
× 12 列 `indicator,type,tier,category,ports,last_seen,slash24,announced_prefix,
asn,as_name,source,notes`。`notes` 里有逗号和引号,必须 `csv.DictReader`。
`firewall/` 与 `edr/` 的六个成品文件当第一阶段对账尺不下载(它们是纯列表,
没有 category / last_seen / source / notes,映射表写不出来;2026-12-19 实测
六个文件与 iocs.csv 对账零差异,唯 ip_monitor.txt 多 2 条 /24 段——本源不收)。

许可(双许可,GitHub license API 报 NOASSERTION):代码 MIT;数据 CC BY-NC 4.0,
LICENSE-DATA.md 逐字要求署名 **"Defensive Networks ARTEX IOC Feed"** 并链回
仓库;另许可「用本数据保护自家系统、网络与用户」不算商用,转售或并入付费
威胁情报产品需书面许可。CSV 导出署名表(`frontend/src/components/csvExport.ts`
`CSV_ATTRIBUTION`,license="by-nc")、来源页详情层、手册附录三处照 ut1_ddos
(#1453)落法。

出处构成(2026-12-19 实测):block 档 ipv4+domain 共 4,827 行,其中 source
恰为「Partner threat intel」3,977 行(另有 58 行 derived 变体)——八成以上
来自 CrowdStrike 一家,无法独立复核,按发布方许可与声明采信(所有者
2026-12-20 裁 #1458 9.14 附录)。

入库面(所有者 2026-12-20 裁 #1458:14 条全按推荐,#1–#5 即下述现状):
- ipv4/ipv6 block → IP 库 malicious;monitor → suspicious,但 cloud-shared /
  shared-egress / isp-dynamic / vpn-exit / historical 五类不收(出版方 notes
  「reassignment likely」「NEVER hard block」「high collateral」「verify
  against current telemetry」),计数 `category:<名>`。
- domain/url/sha256/md5 只取 block 档 → 键库;domain monitor(199 行,含
  low-confidence 181)计数 `tier:monitor`。
- /24 段(type=cidr,27 行)不收:一段 256 个地址全判恶意与「一台主机一个
  观测」不符(宁少算),计数 `type:cidr`。
- 受害主机段(tier=compromised,530 行)计数 `tier:compromised`。
- llm-reseller(2 行,xcai.pro / direct.xcai.pro):LLM API 转售端点,与
  threatdefence 模型 API 域同一条线,推荐排除,计数 `shared-service:llm-reseller`
  (所有者 2026-12-20 裁 #1458 9.8:排除)。

`category` → 词表映射(30 个取值逐项,任务书表;词表归一后未映射取值不硬塞
`other`,整行计数丢弃——宁少算,netapi_domains 先例):

=========================== ======================
category                    classification_type
=========================== ======================
artex-infrastructure        blacklist(运营者基础设施不是暴露实例,不占
                            offensive-ai-agent 词条;所有者 2026-12-20 裁
                            #1458 9.1:不扩词条,维持挂 blacklist)
artex-console               offensive-ai-agent + 标签 exposed-instance(暴露
                            的控制台实例;判定按源自己的档:block → malicious、
                            monitor → suspicious,所有者 2026-12-20 裁
                            #1458 9.2)
artex-host                  blacklist(同 infrastructure)
artex-operator-service      blacklist(同 infrastructure)
artex-image-registry        blacklist(同 infrastructure)
artex-c2                    c2-server
c2                          c2-server
payload-host                malware-distribution
payload                     malware-distribution
artex-payload-url           malware-distribution
malware                     malware
backdoored-binary           malware
proxy                       proxy(monitor,suspicious)
scanner                     scanner(monitor,suspicious)
attacker-vps                brute-force(所有者 2026-12-20 裁 #1458 9.3;
                            notes「Stolen credentials + wide probing/
                            spraying」)
lure                        blacklist(所有者 2026-12-20 裁 #1458 9.4;
                            招聘诱饵域,词表无社会工程一类)
=========================== ======================

其余 15 个取值全在丢弃面:abuse-segment / artex-console-range(cidr)、
victim-compromised-registry / -service、artex-low-confidence、callback-service /
exfil-service / possible-trojanized-build(domain monitor)、cloud-shared /
shared-egress / isp-dynamic / vpn-exit / historical(monitor 不收)、llm-reseller。

一行 → 证据只写一段(`_evidence`):IP 行(`harvest`)与键行(`harvest_keys`)
共用。`classification_type` 按上表;`verdict` 按档(block→malicious,
monitor→suspicious);`last_seen` 语义是「末见」→ 声明
`single_timestamp_means = "last_seen"`(reportedip 先例:只写 last_seen,
时钟按它算,分数与旧双填同值),空则不填;
`native_categories = [category 原值]`;`extra` 收 tier / source / notes /
ports / asn / as_name / announced_prefix(网络位置只进 extra,offensive_agency
同款;slash24 是派生统计且 /24 段本票不收,不进)。
tags:artex-console 行挂 exposed-instance(threatfox / threatbook_aiagent /
offensive_agency 同款;评审回修 2026-12-20 主会话裁,所有者
2026-12-20 裁 #1458 9.2 确认),
其余行不带。哈希 `normalize_hash` 后核声明算法前缀,不符计入
`hash-algo-mismatch`。网址行主机是域名时再出一个域名键共用证据(urlhaus
同款);主机是 IP 字面量时只出网址键,不拆 IP 产 IP 行(该 IP 本就在
ipv4 行里)。
"""

import csv
import ipaddress
import logging
import re
from collections import Counter
from urllib.parse import urlparse

from .._source_base import Source, harvest_quiet
from .._evidence import Evidence
from .._keys import normalize_domain, normalize_hash, normalize_url

logger = logging.getLogger(__name__)

# category → 词表(classification_type)。逐项表见模块 docstring(#1458 任务书,
# 取值闭集 2026-12-19 实测 30 个;未在此表且非丢弃特判的取值整行丢弃计数,
# 宁少算不落 other)。四个基础设施类挂 blacklist 是评审回修 2026-12-20 主会话
# 裁(P1-2:offensive-ai-agent 词条只指「暴露的攻击工具实例」,运营者基础设施
# 不占;所有者 2026-12-20 裁 #1458 9.1:不扩词条,维持挂 blacklist)。
ARTEX_CATEGORY_MAP = {
    "artex-infrastructure": "blacklist",
    "artex-console": "offensive-ai-agent",
    "artex-host": "blacklist",
    "artex-operator-service": "blacklist",
    "artex-image-registry": "blacklist",
    "artex-c2": "c2-server",
    "c2": "c2-server",
    "payload-host": "malware-distribution",
    "payload": "malware-distribution",
    "artex-payload-url": "malware-distribution",
    "malware": "malware",
    "backdoored-binary": "malware",
    "proxy": "proxy",
    "scanner": "scanner",
    "attacker-vps": "brute-force",       # 所有者 2026-12-20 裁 #1458 9.3
    "lure": "blacklist",                 # 所有者 2026-12-20 裁 #1458 9.4
}

# monitor 档不收的五类(所有者 2026-12-20 裁 #1458 9.9):出版方自己的
# notes 说别封(wave2-questions #24)。
_MONITOR_SKIP_CATEGORIES = frozenset({
    "cloud-shared", "shared-egress", "isp-dynamic", "vpn-exit", "historical",
})

# LLM API 转售端点:排除,按共享服务端点口径计数(所有者 2026-12-20
# 裁 #1458 9.8)。
_LLM_RESELLER_CATEGORY = "llm-reseller"

_IP_TYPES = frozenset({"ipv4", "ipv6"})
_KEY_DOMAIN_TYPES = frozenset({"domain", "url"})
# type 列 → 声明哈希算法前缀;其余类型不在入库面。
_HASH_TYPE_ALGOS = {"sha256": "sha256", "md5": "md5"}

_HEX_RE = re.compile(r"[0-9a-fA-F]+\Z")

# offensive-ai-agent 行统一打 exposed-instance(词条契约:_classification.py
# 「标签 exposed-instance」;threatfox._EXPOSED_INSTANCE_TAG 同款)。
_EXPOSED_INSTANCE_TAG = "exposed-instance"


def _probe_kind(value: str) -> str | None:
    """validate_content 形状探针:indicator 能解析成什么(None = 不可解析)。
    哈希 = 纯十六进制(长度定算法交给 normalize_hash);网址 = http(s) 前缀;
    域名 = 含点且含字母。"""
    v = value.strip().lower()
    if not v:
        return None
    try:
        ipaddress.ip_address(v)
        return "ip"
    except ValueError:
        pass
    if v.startswith(("http://", "https://")):
        return "url"
    if _HEX_RE.fullmatch(v) and len(v) in (32, 40, 64):
        return "hash"
    if "." in v and any(c.isalpha() for c in v):
        return "domain"
    return None


class ArtexIocFeedSource(Source):
    name = "artex_ioc_feed"
    # #1510 切片 1:LICENSE-DATA.md: CC BY-NC 4.0, verbatim attribution + link back to repo required (module note 2026-12-19)
    data_license = "CC-BY-NC-4.0"
    attribution = {"name": "Defensive Networks ARTEX IOC Feed", "url": "https://github.com/Defensive-Networks/ARTEX_IOC_FEED",
                  "text": "Defensive Networks ARTEX IOC Feed"}
    category = "threat"
    url = ("https://raw.githubusercontent.com/Defensive-Networks/"
           "ARTEX_IOC_FEED/main/data/iocs.csv")
    filename = "artex_ioc_feed.csv"
    fields = ("is_malicious",)
    classification_type = "blacklist"   # 类级缺省(入库面主体);逐行映射
    verdict = "malicious"
    stale_days = 1                      # 近每日更新(6 小时机采 + 人工合并)
    reliability = 0.6                   # 所有者 2026-12-20 裁 #1458 9.13;
                                        # 出处八成以上是 CrowdStrike 一家
                                        # (见 docstring,按发布方许可与声明采信)
    authoritative_for = ()
    provenance_tier = "C"               # 聚合器登记(Q16):机采 + 伙伴转述
    derived = True                      # 聚合器:不计印证票、不进第一手来源数
    honeypot_methodology = False
    infra_noise_filter = True           # 显式声明(#531 契约);monitor 五类
                                        # 共享面已在源侧丢弃,载入期过滤再兜底
    indicator_columns = ("indicator",)  # #1516:指示符列只有 indicator;
                                        # slash24 / announced_prefix 是派生
                                        # 网段列,harvest 刻意不收(#1458
                                        # type=cidr 计数弃行),采了就是把
                                        # 非成员地址喂给 IP 哨兵(#1492 判例)
    cidr_rows = False                   # 指示符列里的 type=cidr 行不收(#1458
                                        # 宁少算);声明后采样面 6700 → 4418
                                        # 键(--cidr-off 实测,冻结镜像
                                        # dev/measure-1516/frozen;开 4445 /
                                        # 关 4418,差 = 27 条 cidr 行,
                                        # #1516,#1528 评审订正读数)
    publisher = "artex_ioc_feed"
    # 采样面行排除(#1536,所有者 2026-12-20 裁「做」;评审 P1-1 补
    # category 列):_select 会丢但可枚举的档全进声明 —— tier:compromised
    # (受害主机段,原因串 tier:compromised)与 category 五类 monitor 不收
    # + llm-reseller(这两类 _select 不看 tier 就丢,语义等价),评估采样
    # 面同口径不采 —— 考题只取会入库的档,否则哨兵抽到不入库的行必然
    # not-accused(实发:抽 20 期望落不入库行 ≈2.4 条,17/20、18/20 红
    # 即此因)。声明式过滤,不按源名硬编码;只影响采样面,入库与查询路
    # 径零变化(证据永不灭失,原始文件原样)。
    # _select 剩余丢弃原因不在声明里,两侧对钉测试
    # test_sampling_pool_iff_ingest_accepts 只对夹具 ipv4 行全等:
    # type:cidr(网段形状,cidr_rows=False 已在采样面挡)、tier 空或
    # monitor/block 之外的其他档、category-unmapped(闭集外的类目是开
    # 集,枚举不尽 —— (列, 值集) 声明表达不了;实文件里这三类合计是
    # 少数,残余混入风险记在这里,不静默)。
    exclude_rows = {
        "tier": frozenset({"compromised"}),
        "category": _MONITOR_SKIP_CATEGORIES | {_LLM_RESELLER_CATEGORY},
    }
    # 所有者 2026-12-20 裁 #1458 9.14:声明出版方 "Defensive Networks"
    # (照 threatfox / netapi 的声明方式,#1059 起「代码记录自己的决策」)。
    # 但 #1059 的 _apply_publishers 守卫要求单成员组的声明必须 = 源名
    # (池里暂无第二家 Defensive Networks 源,单独声明会启动即炸),
    # threatdefence 先例同款;待同出版方第二面接入时改
    # "Defensive Networks" 并登记成组。与 offensive_agency(ONYPHE)
    # 不算同一家(Q16)。
    # IP 面与其快照相交 815/3,815 ≈ 21.3%(2026-12-18 档案)是同题独立来源
    # 的自然重合,不声明 republishes。
    # last_seen 语义是「末见」→ 只写 last_seen(reportedip 先例,分数与
    # 旧双填 first_seen 同值);#523 单时间戳声明契约。
    single_timestamp_means = "last_seen"
    has_keys = True
    # #1371(decisions.md D2):域名 / 网址 / 哈希三类都产(顺序 domain→url→hash)。
    key_types = ("domain", "url", "hash")

    def validate_content(self, lines: "FileLines") -> str | None:
        """下载守卫(#1164 / #1281 规则 1:走基类默认下载,探针只写这里):
        先基类空白体 / HTML;再表头须含 indicator / type / tier / category
        四列;再须有一行 indicator 能解析成 IP / 域名 / 网址 / 哈希;盘上有
        旧文件时加缩水守卫(offensive_agency / ransomware_live 先例:
        新数据行数 × 2 < 旧数据行数 → 拒收,旧文件一字节不动)。"""
        if (reason := super().validate_content(lines)):
            return reason
        reader = csv.DictReader(lines)
        header = reader.fieldnames or []
        if not {"indicator", "type", "tier", "category"} <= set(header):
            return (f"{self.name}: CSV header missing required columns "
                    "indicator/type/tier/category")
        n = parseable = 0
        for row in reader:
            n += 1
            if _probe_kind(str(row.get("indicator") or "")):
                parseable = 1
        if not parseable:
            return (f"{self.name}: no parseable indicator rows "
                    "(likely a 200-OK error page; existing data file kept)")
        # 缩水守卫:上游换面 / 200-OK 空壳时行数腰斩,宁少算不整库清空
        # (#1870:逐行数非空行,旧文件不整读进内存;codelake_hashes #1821
        # 同类先例。口径不变:数的仍是非空行,与 splitlines 后过滤一致)
        if self._path.exists():
            try:
                old_lines = sum(
                    1 for line in open(self._path, "r", encoding="utf-8",
                                       errors="replace") if line.strip())
            except OSError:
                old_lines = 0
            old = max(old_lines - 1, 0)         # 减表头行
            if old and n * 2 < old:
                return (f"{self.name}: {n} rows is less than half the "
                        f"existing {old} rows (shrink guard) — refusing to "
                        f"overwrite existing data")
        return None

    def _select(self, row: dict) -> tuple[str | None, str | None, str | None]:
        """一行 → (classification_type, verdict, 丢弃原因)。原因非 None =
        整行丢弃计数,不抛(任务书 §11:计数进汇总日志,原因串可对账)。"""
        typ = (row.get("type") or "").strip()
        tier = (row.get("tier") or "").strip()
        cat = (row.get("category") or "").strip()
        if typ == "cidr":                       # /24 段,宁少算
            return None, None, "type:cidr"
        if tier == "compromised":               # 受害主机段
            return None, None, "tier:compromised"
        if typ in _IP_TYPES:
            if tier == "block":
                verdict = "malicious"
            elif tier == "monitor":
                verdict = "suspicious"
            else:
                return None, None, f"tier:{tier or 'empty'}"
        else:
            # domain / url / 哈希只取 block 档(domain monitor 199 行丢弃)
            if tier != "block":
                return None, None, f"tier:{tier or 'empty'}"
            verdict = "malicious"
        if cat in _MONITOR_SKIP_CATEGORIES:
            return None, None, f"category:{cat}"
        if cat == _LLM_RESELLER_CATEGORY:
            return None, None, f"shared-service:{cat}"
        ctype = ARTEX_CATEGORY_MAP.get(cat)
        if ctype is None:                       # 闭集外:整行丢弃,不落 other
            return None, None, f"category-unmapped:{cat or 'empty'}"
        return ctype, verdict, None

    def _evidence(self, row: dict, ctype: str,
                  verdict: str) -> Evidence:
        """一行 → Evidence(IP 行与键行共用这一段,#982 切法一)。extra 键
        插入序 tier, source, notes, ports, asn, as_name, announced_prefix
        (orjson 按插入序落盘);last_seen「末见」只写 last_seen(空则不填);
        offensive-ai-agent 行打 exposed-instance(词条契约,threatfox 同款)。"""
        last_seen = (row.get("last_seen") or "").strip()
        extra: dict = {}
        for key in ("tier", "source", "notes", "ports", "asn", "as_name",
                    "announced_prefix"):
            value = (row.get(key) or "").strip()
            if value:
                extra[key] = value
        return Evidence(
            classification_type=ctype,
            verdict=verdict,
            last_seen=last_seen or None,
            native_categories=[(row.get("category") or "").strip()],
            tags=[_EXPOSED_INSTANCE_TAG] if ctype == "offensive-ai-agent" else [],
            extra=extra,
        )

    def _iter_rows(self):
        """DictReader 逐行,短行(缺列 / 多列)返回 None 由调用方计数跳过。"""
        with open(self._path, newline="", encoding="utf-8") as f:
            for row in csv.DictReader(f):
                if None in row or any(v is None for v in row.values()):
                    yield None, row             # 短行 / 乱行:整行字典仍带出
                else:
                    yield row, row

    def harvest(self):
        """IP 面:type ∈ {ipv4, ipv6} 且 _select 收下的行,yield
        (规范 IP, Evidence)。跑完发一条聚合 INFO(行数 / 接受 / 拒绝 /
        前三名原因),threatfox / urlhaus 同款。"""
        reasons: Counter[str] = Counter()
        rows = accepted = 0
        for data_row, raw_row in self._iter_rows():
            rows += 1
            if data_row is None:
                reasons["short-row"] += 1
                continue
            ctype, verdict, drop = self._select(data_row)
            typ = (data_row.get("type") or "").strip()
            if typ not in _IP_TYPES:
                # 非 IP 类型由键遍计数(同因不双计),IP 遍直接略过
                continue
            if drop is not None:
                reasons[drop] += 1
                continue
            accepted += 1
            yield str(ipaddress.ip_address(data_row["indicator"].strip())), \
                self._evidence(data_row, ctype, verdict)
        # dropped = 原因串合计(评审 P2-2:与 top 原因串可对账;rows 含非 IP
        # 行,由键遍计数,这里不把rows-accepted当 dropped,否则对不上账)
        if not harvest_quiet():   # 采样面静音(#1671,design-1506 §7)
            logger.info(
                "artex_ioc_feed ip harvest: rows=%d accepted=%d dropped=%d top=%s",
                rows, accepted, sum(reasons.values()),
                ", ".join(f"{k}={v}" for k, v in reasons.most_common(3)) or "-")

    def harvest_keys(self):
        """键面:domain / url / sha256 / md5 block 档行。域名行
        normalize_domain;网址行 normalize_url 收下后主机是域名的再出一个
        域名键共用同一份证据(urlhaus 同款;主机是 IP 字面量的只出网址键,
        不拆 IP 产 IP 行);哈希行 normalize_hash 后核声明算法前缀,不符
        计 hash-algo-mismatch(宁少算,threatfox / tweetfeed 同款)。跑完
        发一条聚合 INFO。"""
        reasons: Counter[str] = Counter()
        host_ip_urls = 0
        rows = accepted = 0
        for data_row, raw_row in self._iter_rows():
            rows += 1
            if data_row is None:
                # 短行只在 IP 遍计数一次(评审 P2-3:两遍各计会双计)
                continue
            typ = (data_row.get("type") or "").strip()
            if typ in _IP_TYPES:
                # IP 行由 IP 遍收,键遍不计数(与 IP 遍对称,评审 P2-3:此判断
                # 必须在 _select 之前,否则 IP 遍已拒的 IP 行会在键遍再计一次,
                # dropped 双计对不上账)
                continue
            ctype, verdict, drop = self._select(data_row)
            if drop is not None:
                reasons[drop] += 1
                continue
            value = data_row["indicator"].strip()
            ev = None
            if typ == "domain":
                canonical = normalize_domain(value)
                if canonical is None:
                    reasons["domain-rejected"] += 1
                    continue
            elif typ == "url":
                canonical = normalize_url(value)
                if canonical is None:
                    reasons["url-rejected"] += 1
                    continue
            elif typ in _HASH_TYPE_ALGOS:
                canonical = normalize_hash(value)
                if canonical is not None and not canonical.startswith(
                        f"{_HASH_TYPE_ALGOS[typ]}:"):
                    reasons["hash-algo-mismatch"] += 1
                    continue
                if canonical is None:
                    reasons["hash-rejected"] += 1
                    continue
            else:                               # 不在入库面的 type
                reasons[f"type:{typ or 'empty'}"] += 1
                continue
            accepted += 1
            ev = self._evidence(data_row, ctype, verdict)
            yield canonical, ev
            if typ == "url":
                try:
                    host = urlparse(value).hostname
                except ValueError:
                    host = None
                if host and _probe_kind(host) == "ip":
                    # 只出网址键,不拆 IP 产 IP 行;该行已收下,不进 dropped
                    # (评审 P2-3 对账:dropped = 真实被拒行数,url-host-ip
                    # 是信息计数,单列在行尾——strkeys 日志 ip_host 同数)
                    host_ip_urls += 1
                else:
                    domain_key = normalize_domain(host) if host else None
                    if domain_key is not None:
                        yield domain_key, ev      # 同一份证据,第二个键
                    else:
                        reasons["domain-rejected"] += 1
        logger.info(
            "artex_ioc_feed keys harvest: rows=%d accepted=%d dropped=%d "
            "url-host-ip=%d top=%s", rows, accepted, sum(reasons.values()),
            host_ip_urls,
            ", ".join(f"{k}={v}" for k, v in reasons.most_common(3)) or "-")
