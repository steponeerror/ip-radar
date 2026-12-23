"""Unit42 timely-threat-intel(#1805)— Palo Alto Networks Unit 42 逐活动
IOC 文本档,IP 行与域名 / 网址 / 哈希键行一段解析。

仓库 `https://github.com/PaloAltoNetworks/Unit42-timely-threat-intel`
(厂商研究团队官方仓,GPL-3.0):每篇研究活动一个 UTF-8 文本文件,文件名
`YYYY-MM-DD-<活动名>.txt`,正文为自由文本(标题 / AUTHORS / REFERENCES /
NOTES / DETAILS / INDICATORS 分节),非机读表。下载 = 整仓 tarball
(codeload),解包根级 `*.txt` 落成本地目录(jp_mobile_carriers / smet_nrd
同为目录型;差异:本源每日无条件整包重下,不逐日增量——smet_nrd 按窗口
逐日拉;tarball 本身与根级 `.md` 活动档不留存,证据可随时重下,依赖上游
`main` 分支名);原始文件逐字节保真。

解析口径(宁少算):只收**子弹行**(`- ` / `-- ` 开头)首 token 严格形如
①32/40/64 位十六进制(哈希)、②`http(s)://` 或 defang scheme(hxxp /
hxxp[:] 任意混斜杠数,#1823 评审 P1-1)开头的网址、③defang 或裸 IPv4
(含 ip:port 形)、④defang 或裸域名(域名键;末段纯字母,可执行文件扩
展名排除);另收三种实档变形:哈希标签行(`- SHA256 hash: <hex>`)、
日期前缀子弹(`- YYYY-MM-DD: <token>`)、ip:port(端口进 extra.port)。
散文行(Received 头、时间线、注册表路径)不匹配即跳过计数,不抛;整仓
477 个 .txt 活动档,入库面实测(修后口径;上游逐日加档,数字只对
计量时刻负责,2026-12-22 实测,r4 评审 P1-1 参照节闸扩 + 闭集 31 家补后):域名 4,484 /
网址 2,906 / 哈希 2,850(键行 10,240)/ IP 行 1,621(含 ip:port)。键级差集
(r5 头 a2c9bd542 → r6):dropped 45 distinct / 49 行 / added 0,全部为
发布方出处(p0-derived-domain-diff-1805.txt r6 键级差集节);修后节外
残量出处行复查 = 0(census-ref-links-1805-r6.md 普查件)。整仓根级文件 488 个
(2026-12-22 tarball 实测),其中 477 个 .txt 活动档 + 6 个 .md 活动档 +
1 个无扩展名活动档(这两类被 `*.txt` 过滤丢弃,已裁维持不收,2026-12-23;#1823 评审
P2-4;清单:2022-05-15-IOCs-for-Deadbolt-Ransomware.md 等 6 份 +
2026-02-27-IOCs-for-Alloy-Taurus-infrastructure)+ 1 个 png + LICENSE /
README / SUPPORT 3 个仓文件;476 个 .txt 档名带 YYYY-MM-DD 日期前缀,
1 个只有年份(`2024-Boggy-…`)last_seen 不填,衰减关闭。

三道参照面排除(r3 评审 P1-1 起三道;实测 2026-12-22,见上方计数):
- 参照分节闸(分节闸复用):节标题含 reference / more info(rmation) /
  resources / background 即跳——REFERENCES / ORIGINAL REFERENCES /
  MORE INFORMATION / ADDITIONAL RESOURCES / BACKGROUND 节下的
  是发布方的出处链接,不是攻击者基础设施(修前这些节的子弹行照分类
  口径入库,#1823 评审 r3 P1-1:修前 116 行参照网址键(distinct 37 键),
  修后 0;r4 评审 P1-1 补 ADDITIONAL RESOURCES / BACKGROUND 后节外
  残量降至 37 行 / 31 家;评审曾提的第三道「嵌套子弹行紧跟散文子弹行
  时网址不出键」被整仓普查否决:全仓嵌套网址子弹 196 行 / 129 host,
  出处与指标同构(Matanbuchus / Obfuscated-JS 档 C2 网址同样嵌在
  散文子弹下),按结构切必误拒指标,不采,见 census-ref-links-1805-r6.md);
- 网址参照主机闭集(linkedin / x / twitter / t.me / github / google docs /
  unit42 自站 / malware-traffic-analysis / jsdelivr / loldrivers 等 14 家
  + r3 评审 P1-1 补的发布方出处域 nvd.nist.gov / www.proofpoint.com /
  malpedia / bazaar.abuse.ch / msrc.microsoft.com 等 25 家
  + r4 评审 P1-1 补的节外残量出处主机(sentinelone / fortinet / zscaler /
  virustotal / threatfox.abuse.ch / infosec.exchange 等)31 家,逐个对过
  原档上下文,普查与逐家归类件 census-ref-links-1805-r6.md):
  文内出处型参照链接(不在参照节内的),挡不住的按 host 拒收网址键本身。
  闭集连带拒掉 t.me / github.com / docs.google.com 这类也常见作攻击者
  基础设施(telegram 频道 / 恶意仓库 / Docs 钓鱼)的域,属宁少算,所有者
  知情;反向判例 tinyurl.com / psee.io / api.telegram.org / api.groq.com
  实档里是载荷托管或 C2 端点,不进闭集照收;
- 可执行文件扩展名闭集(exe / dll / vbs / jar / ps1 / bat 等,非可注册
  gTLD):老档的防御建议节列工具名(`regsvr32.exe`、`javaw.exe`),不是
  域名。`.zip` / `.cfd` 是真实 gTLD,不排除(攻击者确实在用);`.one`
  虽也是 gTLD,但实档里首 token 是 OneNote 附件名形状(`doc_0322.one`),
  按扩展名闭集排除(见 _FILE_EXTS 注)。

一行 → 证据只写一段(`_evidence`):IP 行(`harvest`)与键行
(`harvest_keys`)共用。`classification_type`:哈希行 malware(threatcluster
同款:哈希 = 恶意软件样本 / 载荷),域名 / 网址 / IP 行 blacklist(上游无
类别列,不发明分类;threatcluster 同款)。`verdict` = malicious。
`last_seen` = 文件名日期(活动发布日;`single_timestamp_means = "last_seen"`
— 发布日即末见,reportedip / artex_ioc_feed 先例);文件名无日期不填。
`extra`:activity(文件名 stem,日期前缀剥掉;家族 / 活动标注就在活动名里,
本源的核心价值 = 「按家族 / 活动标注的域名」格)+ description(子弹行行尾
括注,原样保留,≤200 字符)。
网址行只出网址键,**不派生域名键**(#1823 评审 P0:语料实证大量网址
把载荷放在良性共享基建上——www.facebook.com / mega.nz / discord.com /
api.telegram.org / raw.githubusercontent.com / www.youtube.com /
drive.google.com / www.dropbox.com / storage.googleapis.com 均被旧实现
派生成 malicious 域名键,宁少算被打破);域名键只在条目本身是域名类
指标(域名子弹行)时出,threatfox 先例(#678 切法:键遍只对 ioc_type
domain 行产域名键,url 行不派生)。
"""

import logging
import re
import shutil
import tarfile
from collections import Counter
from pathlib import Path
from urllib.parse import urlparse

from .._source_base import Source, harvest_quiet
from .._evidence import Evidence
from .._keys import normalize_domain, normalize_hash, normalize_url
from ._base import DEFAULT_USER_AGENT
from ._download import CancelToken, CancelledError, download_file
from ._retry import with_retries

logger = logging.getLogger(__name__)

_TARBALL_URL = ("https://codeload.github.com/PaloAltoNetworks/"
                "Unit42-timely-threat-intel/tar.gz/refs/heads/main")

# 下载守卫:解包出的活动档数下限(2026-12-22 实测 488;上游清仓 / 换面
# 腰斩时拒收,旧目录一字节不动)。条目数掉一半守卫用同一数:现有档数
# × 2 < 旧档数 → 拒。
_MIN_ACTIVITY_FILES = 300

# 全库至少要能解析出这么多条 IOC(200-OK 换成错误页 / 空壳档时拒收)。
_MIN_IOC_ROWS = 100

# 文件名日期前缀:`YYYY-MM-DD-<活动名>`;last_seen 数据源。
_DATE_PREFIX_RE = re.compile(r"^(\d{4}-\d{2}-\d{2})-(.+)$")

# 子弹行:`- ` / `-- ` 开头;首 token 与余文分开。
_BULLET_RE = re.compile(r"^\s*-{1,2}\s+(\S+)(.*)$")

# 哈希首 token:32 / 40 / 64 位十六进制(算法按长度定,normalize_hash)。
_HEX_TOKEN_RE = re.compile(
    r"^(?:[0-9a-f]{32}|[0-9a-f]{40}|[0-9a-f]{64})$", re.IGNORECASE)

# 网址首 token:defang 或裸 scheme + 斜杠。斜杠数与 defang 混用形式都收
# (#1823 评审 P1-1:语料 815 条 `hxxps://…`(scheme defang、斜杠裸)与
# `hxxps[:]///…`(三斜杠)旧正则全漏);`[:]?` / `/+` 各自放宽,解码后
# 统一坍缩多斜杠(见 _undefang)。
_URL_TOKEN_RE = re.compile(r"^(?:https?://|h(?:xx|x)?p(?:s)?(?:\[:\]|:)/+)",
                           re.IGNORECASE)

# IPv4:defang(`96.62[.]217[.]74`)或裸,分隔符可逐个混用(实档里常见只
# defang 末段);八位组逐个核(999 拒)。带端口形(`82.221.136.26:443`,
# Emotet 档实测)也收:IP 入库,端口进 extra(#1823 评审 P2-2)。
_DEFANG_IP_RE = re.compile(r"^(\d{1,3}(?:(?:\[\.\]|\.)\d{1,3}){3})(?::(\d{1,5}))?\.?$")
_PLAIN_IP_RE = re.compile(r"^(\d{1,3}(?:\.\d{1,3}){3})(?::(\d{1,5}))?\.?$")

# 域名首 token:每个标签首尾字母数字,标签间分隔符逐个混用 `[.]`(defang)
# 或 `.`;末标签须纯字母(挡 IP 串与版本号;TLD 是可注册域的前提)。
_DEFANG_DOMAIN_RE = re.compile(
    r"^[A-Za-z0-9](?:[A-Za-z0-9-]*[A-Za-z0-9])?"
    r"(?:(?:\[\.\]|\.)[A-Za-z0-9](?:[A-Za-z0-9-]*[A-Za-z0-9])?)+\.?$")
_PLAIN_DOMAIN_RE = re.compile(
    r"^[A-Za-z0-9](?:[A-Za-z0-9-]*[A-Za-z0-9])?"
    r"(?:\.[A-Za-z0-9](?:[A-Za-z0-9-]*[A-Za-z0-9])?)+\.?$")

# 哈希标签行(`- SHA256 hash: <64hex>`,GootLoader / IcedID 档实测
# #1823 评审 P2-2):首 token 是算法名,值在行内找。
_HASH_LABEL_RE = re.compile(r"^(?:SHA-?(?:256|1)|MD5)$", re.IGNORECASE)
_HEX_FIND_RE = re.compile(
    r"(?:[0-9a-f]{64}|[0-9a-f]{40}|[0-9a-f]{32})", re.IGNORECASE)
# 交替按长度降序:32 位在前会把 64 位值截成前 32(2026-12-22 实测踩)。

# 日期前缀子弹(`- 2024-06-29: <token>`,guide-orientation 档实测
# #1823 评审 P2-2):首 token 是日期,IOC 在冒号后。
_DATE_TOKEN_RE = re.compile(r"^\d{4}-\d{2}-\d{2}:?$")
# 可执行文件扩展名闭集(非可注册 gTLD):老档防御建议节列的工具名。
_FILE_EXTS = frozenset({
    "exe", "dll", "vbs", "ps1", "bat", "hta", "lnk", "chm", "jar", "dat",
    "bin", "sys", "ocx", "msi", "iso", "rar", "7z", "doc", "docx", "one",
    "jsp", "asp", "aspx", "tmp", "txt", "log", "json", "xml", "ini", "cfg",
})
# one/doc/docx:OneNote / Word 附件样本名(`doc_0322.one`);one 虽是
# gTLD,但首 token 是文件名形状时宁可少算——`03.22.2023.one` 的首标签
# 以数字开头,已被域名标签规则挡;`x.one` 形状的裸名误收风险接受。
# txt/log/json/...:报告附件名(`k-15b4ea.txt` MITM kit 档名,2026-12-22
# 实测误收判例)。

# Tor .onion:不可注册的特殊用途 TLD,查询面也解析不了;宁少算不收。
_ONION_TLD = "onion"

# Android 包名反向域(`com.android.docks`、`com.st.stub.app`,LORIKAZZ 档
# 2026-12-22 实测误收判例):首标签是包名命名空间且 ≥3 段 → 不是可注册域。
_PACKAGE_FIRST_LABELS = frozenset({"com", "org", "edu", "net"})

# 参照链接主机闭集:REFERENCES / 文内出处的发布方链接,不是攻击者基础
# 设施(docstring 排除段;2026-12-22 整仓实测 host 计数取前 14 家;只管
# 网址键本身,#1823 评审 P0 起网址不再派生域名键)。后半是 r3 评审
# P1-1 补的发布方出处域(分节闸漏网的:不在 REFERENCES 节内的文内
# 出处、或节标题不匹配的;逐个对过原档上下文,全是厂商博客 / 权威
# 参考 / 政府通告页)。
# r4 评审 P1-1(r6):再补 31 家节外残量出处主机(逐家对原档上下文
# 核过,全是厂商博客 / 权威通告 / 社区参照;普查与逐家归类件:
# docs 仓 reports/2026-12-20-batch-1200/census-ref-links-1805-r6.md)。
# 闭集连带拒掉 t.me / github.com / docs.google.com 这类也是常见攻击者
# 基础设施的域(telegram 频道 / 恶意仓库 / Docs 钓鱼):2026-12-22 语料
# 实测约 103 行被连带拒收(其中带 defang 指标形状 95 行,逐行清单 docs
# 仓 reports/2026-12-20-batch-1200/refhost-dropped-1805-r7.txt),代价与
# 「defang 行不按出处拒」取舍待人裁(PR #1823 问题 6);反向判例也在普查件里:tinyurl.com / psee.io / api.telegram.org /
# api.groq.com / feedproxy.google.com / drive.google.com 等实档里是载荷
# 托管或 C2 端点,不进闭集,照收。
_REF_HOSTS = frozenset({
    "www.linkedin.com", "linkedin.com", "x.com", "twitter.com", "t.me",
    "github.com", "docs.google.com", "sites.google.com",
    "unit42.paloaltonetworks.com", "www.malware-traffic-analysis.net",
    "malware-traffic-analysis.net", "cdn.jsdelivr.net",
    "www.loldrivers.io", "loldrivers.io",
    # r3 评审 P1-1 频次表 + 整仓残量实测(每家 ≤7 行,详见差集重算):nvd.nist.gov 7 / www.proofpoint.com 7 /
    # malpedia 6 / bazaar.abuse.ch 5 / www.microsoft.com 5 / msrc.microsoft.com 5 / www.google.com 5 /
    # www.bleepingcomputer.com 4 / research.checkpoint.com 4 / attack.mitre.org 3;
    # 残量单行判例:isc.sans.edu / krebsonsecurity.com / www.justice.gov / www.ftb.ca.gov / www.cisa.gov /
    # blogs.microsoft.com / www.trendmicro.com / www.recordedfuture.com / www.resecurity.com /
    # www.welivesecurity.com / securelist.com / blogs.infoblox.com / live.paloaltonetworks.com /
    # support.mozilla.org / www.security.com / accounts.google.com
    "nvd.nist.gov", "www.proofpoint.com",
    "malpedia.caad.fkie.fraunhofer.de", "bazaar.abuse.ch",
    "www.microsoft.com", "msrc.microsoft.com", "www.google.com",
    "www.bleepingcomputer.com", "research.checkpoint.com",
    "attack.mitre.org", "isc.sans.edu", "krebsonsecurity.com",
    "www.justice.gov", "www.ftb.ca.gov", "www.cisa.gov",
    "blogs.microsoft.com", "www.trendmicro.com", "www.recordedfuture.com",
    "www.resecurity.com", "www.welivesecurity.com", "securelist.com",
    "blogs.infoblox.com", "live.paloaltonetworks.com",
    "support.mozilla.org", "www.security.com", "accounts.google.com",
    # r4 评审 P1-1(r6)残量出处主机:分节闸(ADDITIONAL RESOURCES /
    # BACKGROUND)修后仍在键面的 37 行 / 31 家,逐家核过原档上下文
    # (census-ref-links-1805-r6.md 普查件):厂商博客 / 权威参考
    # (virustotal / threatfox.abuse.ch / spamhaus / cloud.google /
    # nj.gov) / 社区参照(reddit / infosec.exchange) / 产品文档
    # (cloudflare / localxpose / ngrok / adaptix gitbook) / 新闻
    # (cybernews / npr)。无一是攻击者指标。
    "threatfox.abuse.ch", "www.sentinelone.com", "about.gitlab.com",
    "www.fortinet.com", "www.zscaler.com", "www.virustotal.com",
    "blog.talosintelligence.com", "cyble.com", "www.npr.org",
    "cloud.google.com", "www.malwarebytes.com", "hoxhunt.com",
    "appomni.com", "blog.nviso.eu", "cybernews.com",
    "developers.cloudflare.com", "it.lbl.gov", "localxpose.io",
    "ngrok.com", "redcanary.com", "www.cyber.nj.gov",
    "www.cybervergent.com", "www.invictus-ir.com", "www.netresec.com",
    "www.reddit.com", "www.spamhaus.com", "infosec.exchange",
    "reaqta.com", "labs.guard.io", "www.acronis.com",
    "adaptix-framework.gitbook.io",
})

# 行尾描述长度帽:散文注记截断(证据在原始文件里,可回算)。
_DESC_MAX = 200

# 「合法域名」分节跳过:BB08 Qakbot 档实测(2026-12-22),正文有
# 「QAKBOT TRAFFIC TO LEGITIMATE DOMAINS:」之类的节,下面列的是观察到的
# 良性流量(cisco.com / microsoft.com 一类),当 IOC 收入会指控 benign;
# 还有「…not malicious themselves:」型节(#1823 评审 P0:Vote_to_list
# 档的 Visitor fingerprinting APIs 节,ipapi.co / ipwho.is 是被滥用做侦
# 察的第三方 API,不是恶意基础设施)。
# 规则(#1823 评审 P2-1 收紧后):非子弹行以冒号结尾视为节标题;标题含
# legitimate 或 not malicious → 默认跳,除非标题含 impersonat(「…
# IMPERSONATING LEGITIMATE SERVICES:」下是被冒充的恶意钓鱼页,Lumma 档
# 实测误杀判例)或含 malicious(去掉 not malicious 字样后)——2 例
# MALICIOUS URLS HOSTED ON LEGITIMATE DOMAINS / MALICIOUS DLL … SIDE-LOADED
# BY THE ABOVE LEGITIMATE EXE(NetSupport 档实测误杀判例)不跳。宁少算。
_LEGIT_RE = re.compile(r"legitimate", re.IGNORECASE)
_NOT_MAL_RE = re.compile(r"not\s+malicious", re.IGNORECASE)
_KEEP_IMPERSONATE_RE = re.compile(r"impersonat", re.IGNORECASE)
_MAL_RE = re.compile(r"malicious", re.IGNORECASE)

# 参照分节跳过(r3 评审 P1-1;r4 评审 P1-1 扩):标题含 reference /
# more info / resources / background 的节是发布方的出处链接节
# (REFERENCES: 347 / REFERENCE: 134 / ORIGINAL REFERENCES: 15 /
# MORE INFORMATION…: 4 / ADDITIONAL RESOURCES: 2 / BACKGROUND: 8 +
# BACKGROUND INFORMATION…: 1,整仓实档普查;普查无一处此类节下列
# 攻击者指标),分节闸此前只认 legitimate / not malicious 挡不住。
# 无条件跳——参照节里不会出现被冒充类误杀面(IMPERSONATE 覆盖只
# 属于 legitimate 判定)。
# 注:bullet 行 `- Reference: <url>` 不受影响(首 token 不成形,本就 no-match)。
# 注:r4 评审曾提「嵌套子弹行紧跟散文子弹行时网址不出键」的第三道
# 规则,整仓普查否决(census-ref-links-1805-r6.md):全仓嵌套网址子弹
# 196 行 / 129 host,出处与指标同构(Matanbuchus / Obfuscated-JS 档的
# C2 网址同样嵌在散文子弹下),按结构切必误拒指标,不采;残量出处
# 主机改走闭集。
_REF_SECTION_RE = re.compile(
    r"reference|more\s+info|resources?|background", re.IGNORECASE)


def _undefang(s: str) -> str:
    """defang 解码:`[.]` / `(.)` → `.`,`[:]` → `:`,`hxxp(s)` → `http(s)`;
    scheme 后多斜杠坍缩为一(`hxxps[:]///…` 语料实测形,#1823 评审 P1-1
    ——urlparse 对空 netloc 会把路径当主机,坍缩后与浏览器口径一致)。"""
    s = re.sub(r"\[\.\]|\(\.\)", ".", s)
    s = re.sub(r"\[:\]", ":", s)
    s = re.sub(r"^h(?:xx|x)?p(s)?",
               lambda m: "http" + ("s" if m.group(1) else ""), s,
               flags=re.IGNORECASE)
    s = re.sub(r"^(https?)://+", r"\1://", s, flags=re.IGNORECASE)
    return s


def _octets_ok(ip: str) -> bool:
    try:
        return all(0 <= int(o) <= 255 for o in ip.split("."))
    except ValueError:
        return False


def _classify(token: str) -> tuple[str | None, str, str | None]:
    """子弹行首 token → (类型, 解码值, 端口)。类型 ∈ ip / domain / url /
    hash / None;顺序 = 哈希 → 网址 → IP → 域名(互斥形状,序无歧义)。
    返回值已 defang 解码并剥尾部标点;None = 不收(调用方计数);端口仅
    ip:port 形非空(#1823 评审 P2-2)。"""
    first = token.rstrip(".")
    if _HEX_TOKEN_RE.fullmatch(first):
        return "hash", first.lower(), None
    if _URL_TOKEN_RE.match(first):
        return "url", _undefang(first), None
    m = _DEFANG_IP_RE.fullmatch(token)
    if m:
        ip = _undefang(m.group(1))
        if _octets_ok(ip):
            return "ip", ip, m.group(2)
        return None, first, None
    m = _PLAIN_IP_RE.fullmatch(first)
    if m and _octets_ok(m.group(1)):
        return "ip", m.group(1), m.group(2)
    if _DEFANG_DOMAIN_RE.fullmatch(token):
        dom = _undefang(first)
        kind, dom = _domain_gate(dom)
        return kind, dom, None
    if _PLAIN_DOMAIN_RE.fullmatch(first):
        kind, dom = _domain_gate(first)
        return kind, dom, None
    return None, first, None


def _domain_gate(dom: str) -> tuple[str | None, str]:
    """域名形状通过后的三道闭集闸(2026-12-22 整仓实测误收判例,
    docstring 排除段):可执行 / 附件扩展名、.onion、Android 包名反向域。"""
    labels = dom.rstrip(".").split(".")
    tld = labels[-1].lower()
    if not tld.isalpha():
        return None, dom
    if tld in _FILE_EXTS:
        return None, dom
    if tld == _ONION_TLD:
        return None, dom
    if len(labels) >= 3 and labels[0].lower() in _PACKAGE_FIRST_LABELS:
        return None, dom
    return "domain", dom


def _description(remainder: str) -> str:
    """子弹行余文 → 描述:剥首尾括注 / ` - ` 分隔,截到 _DESC_MAX。"""
    s = remainder.strip()
    if s.startswith("(") and s.endswith(")"):
        s = s[1:-1].strip()
    elif s.startswith("- "):
        s = s[2:].strip()
    return s[:_DESC_MAX]


class Unit42TimelyIocsSource(Source):
    name = "unit42_timely_iocs"
    # #1651 许可证据:GitHub repos API license.spdx_id = "GPL-3.0" 逐字
    # (2026-12-22 实测,gh api repos/PaloAltoNetworks/Unit42-timely-threat-intel);
    # LICENSE 文件在仓根(GPL-3.0 全文)。核对人 = #1805 实现者。
    # 传染性口径对逐条域名的影响由人裁(PR 待人裁项)。
    data_license = "GPL-3.0"
    attribution = {
        "name": "Palo Alto Networks Unit 42",
        "url": "https://github.com/PaloAltoNetworks/Unit42-timely-threat-intel",
    }
    category = "threat"
    url = _TARBALL_URL              # codeload 整仓 tarball(下载真实端点)
    filename = "unit42_timely_iocs"  # 目录:477 个逐活动 .txt 档(整仓根级
    # 文件 488,6 个 .md 与 1 个无扩展名活动档被 *.txt 过滤丢弃;476 个
    # 档名带日期、1 个只有年份——后者的 last_seen 不填,见 docstring)
    fields = ("is_malicious",)
    classification_type = "blacklist"  # 类级缺省(域名 / 网址 / IP 行);哈希行逐行 malware
    verdict = "malicious"
    stale_days = 14                 # 研究发布不定期(近每周数篇);容忍连续 14 天下载失败才判停更(#1823 评审 r2 P2 注释失实改正)
    refresh_period_h = 24           # #1169:每日一轮下载 + 重建
    reliability = 0.60              # 所有者 2026-12-23 裁:新源一律 0.60 起步,不批 0.8 例外(rulings-add-sources-20261223 Q4)
    authoritative_for = ()
    provenance_tier = "A"           # A = 官方一手:厂商研究团队直接发布自己的分析
    honeypot_methodology = False
    infra_noise_filter = True       # 显式声明(#531 契约);IP 行 1,621(2026-12-22
                                    # 整仓修后实测,#1823 评审 P2-7 改正旧注释
                                    # 「57 条」)仍是指控,载入期过滤兜底
    # #523 单时间戳声明:文件名日期是活动发布日 = 末见语义(reportedip /
    # artex_ioc_feed 先例:只写 last_seen,时钟按它算)。
    single_timestamp_means = "last_seen"
    has_keys = True
    # #1371 闭集,顺序 domain → url → hash(全库实测三类都有,2026-12-22:
    # 4,484 / 2,906 / 2,850;上游逐日加档,见模块 docstring 计量时刻注)
    key_types = ("domain", "url", "hash")
    publisher = ""                  # 缺省 = 源名(#1059):Unit42 无同运营方第二面;
                                    # 单独声明会撞 _apply_publishers 独名 fail-loud
    # 重合面:r2 keyed-overlap 探针只有 17 条样本(domain 12 / url 2 /
    # sha256 3,docs 仓 2026-12-21-1431-discover-rerun/domain/dossiers),
    # 独占比例对这个量级没有统计意义,不能当「独占均 100%」的证据
    # (#1823 评审 r2 P2 注释说过头改正);republishes 未量、不声明,
    # 疑似回声要不要另量待所有者裁(PR 正文问题 8)。所有者 2026-12-23 裁
    # (Q7):不声明转载,此处记一笔疑似回声——与 ransomware_live 的关系量不了
    # (RANSOMWARE_LIVE_API_KEY 空无法量),拿不准不声明。另(同日签核):
    # 取舍待人裁的 .md / 无扩展名档维持不收(Q7 问答维持只收根级 .txt);
    # reliability 0.8 → 0.60(Q4,新源一律 0.60 起步);闭集连带拒收维持(6a 甲)。

    def _data_files(self) -> list[Path]:
        """目录型源:活动档清单 = 新鲜度输入(#465 卡16 钩子)。"""
        if self._path.is_dir():
            return sorted(self._path.glob("*.txt"))
        return []

    def download(self, token: CancelToken | None = None) -> None:
        """整仓 tarball → 解包根级 `*.txt` 到暂存目录 → 守卫 → 原子换目录。

        三层守卫(#1164 精神,自管 download 自守):非 gzip(tarfile 打不开)
        / 活动档数 < _MIN_ACTIVITY_FILES / 全库可解析 IOC 行 < _MIN_IOC_ROWS,
        任一触发拒收,旧目录与旧键库一字节不动。现有库腰斩(档数 ×2 < 旧
        或解析行数 ×2 < 旧,#1823 评审 r2 P2 补行数面)同拒。数据目录不
        存在(冷启动)直接把暂存换入,#1823 评审 r2 P0。
        解包失败不留半个目录:暂存目录整建整换。"""
        self._data_dir.mkdir(parents=True, exist_ok=True)
        if token is not None and token.is_cancelled():
            raise CancelledError(f"{self.name} download cancelled")
        scratch = self._data_dir / f"{self.filename}.tar.gz.dl"
        staging = self._data_dir / f"{self.filename}.staging"
        old: Path | None = None
        try:
            with_retries(
                lambda: download_file(
                    _TARBALL_URL, scratch, token=token,
                    headers={"User-Agent": DEFAULT_USER_AGENT}),
                what=f"{self.name}:tarball", token=token, log=logger)
            if staging.exists():
                shutil.rmtree(staging)
            staging.mkdir(parents=True)
            total_parseable = 0
            with tarfile.open(scratch, "r:gz") as tar:
                members = [m for m in tar.getmembers()
                           if m.isfile() and m.name.endswith(".txt")
                           and m.name.count("/") == 1]
                if len(members) < _MIN_ACTIVITY_FILES:
                    raise RuntimeError(
                        f"{self.name}: tarball has {len(members)} activity "
                        f"files, want >= {_MIN_ACTIVITY_FILES} (upstream "
                        "reset or wrong payload; existing data kept)")
                for m in members:
                    data = tar.extractfile(m).read()
                    if not data.strip():
                        continue          # 空档不落(不挡整体)
                    (staging / Path(m.name).name).write_bytes(data)
                    total_parseable += _count_parseable(data)
            if total_parseable < _MIN_IOC_ROWS:
                raise RuntimeError(
                    f"{self.name}: only {total_parseable} parseable IOC "
                    f"rows in tarball, want >= {_MIN_IOC_ROWS} (200-OK "
                    "error payload; existing data kept)")
            new_n = len(list(staging.glob("*.txt")))
            if self._path.is_dir():
                old_n = len(list(self._path.glob("*.txt")))
                if old_n and new_n * 2 < old_n:
                    raise RuntimeError(
                        f"{self.name}: {new_n} activity files is less than "
                        f"half the existing {old_n} (shrink guard) — "
                        "refusing to overwrite existing data")
                # 行数腰斩守卫(#1823 评审 r2 P2:_MIN_IOC_ROWS 只是绝对地板,
                # 上游换格式后行数掉到几百而档数守卫照过——旧库用同一探针
                # _count_parseable 计行,新库不足一半拒收,旧目录一字节不动)
                old_parseable = sum(
                    _count_parseable(p.read_bytes())
                    for p in self._path.glob("*.txt"))
                if old_parseable and total_parseable * 2 < old_parseable:
                    raise RuntimeError(
                        f"{self.name}: only {total_parseable} parseable IOC "
                        f"rows vs {old_parseable} existing (row shrink "
                        "guard) — refusing to overwrite existing data")
                old = self._data_dir / f"{self.filename}.old"
                if old.exists():
                    shutil.rmtree(old)
                try:
                    self._path.rename(old)
                    staging.rename(self._path)
                except OSError:
                    # 两次 rename 之间的回滚(#1823 评审 P2-9):换入失败
                    # 把旧目录还原,不留半个目录。
                    if not self._path.exists() and old.exists():
                        old.rename(self._path)
                    raise
                shutil.rmtree(old, ignore_errors=True)
            else:
                # 冷启动:数据目录不存在(SourceBase.__init__ 只设 _path 不建
                # 目录,#1823 评审 r2 P0:原实现无 else 分支——解包与守卫照
                # 跑、换入被跳过、finally 删暂存、日志照报成功,源在首次
                # 启动(演示站数据卷 / 自托管 / 撤源清盘后重加)永远为空且
                # health() 显示新鲜。目录不存在就地换入(smet_nrd /
                # jp_mobile_carriers 目录型先例:不存在就 mkdir 建目录)。
                staging.rename(self._path)
            logger.info("unit42_timely_iocs: downloaded tarball, %d activity "
                        "files, %d parseable IOC rows", new_n, total_parseable)
        finally:
            scratch.unlink(missing_ok=True)
            if staging.exists():
                shutil.rmtree(staging, ignore_errors=True)

    # ── 解析单源点:全部行经 _iter_iocs,harvest / harvest_keys 各取所需 ──

    def _iter_iocs(self):
        """逐档逐子弹行 yield (类型, 值, 活动, 日期, 描述, 拒因, 端口)。
        类型 None = 不收(拒因串可对账);散文行(非子弹)跳过不计数
        (研究正文主体,不是 IOC 列)。端口仅 ip:port 形非空(#1823 评审
        P2-2)。哈希标签行(`- SHA256 hash: <hex>`)与日期前缀子弹
        (`- YYYY-MM-DD: <token>`)同段处理,复用 _classify 门。"""
        for path in self._data_files():
            stem = path.stem
            m = _DATE_PREFIX_RE.match(stem)
            date, activity = (m.group(1), m.group(2)) if m else ("", stem)
            skip_section = False
            with open(path, "r", encoding="utf-8", errors="replace") as f:
                for line in f:
                    m = _BULLET_RE.match(line)
                    if m is None:
                        # 节标题:非子弹行以冒号结尾;「合法 / not malicious」
                        # 分节判定见 _LEGIT_RE 注(#1823 评审 P0+P2-1)。
                        stripped = line.strip()
                        if stripped.endswith(":"):
                            # 参照节先行(r3 评审 P1-1):标题含 reference /
                            # more info 无条件跳,再走 legitimate / not
                            # malicious 判定(带 impersonate / malicious
                            # 覆盖;两套判据语义独立)。
                            skip_section = (
                                bool(_REF_SECTION_RE.search(stripped))
                                or (
                                    bool(_LEGIT_RE.search(stripped))
                                    or bool(_NOT_MAL_RE.search(stripped))
                                ) and not _KEEP_IMPERSONATE_RE.search(stripped)
                                and not _MAL_RE.search(
                                    _NOT_MAL_RE.sub("", stripped)))
                        continue
                    if skip_section:
                        yield None, m.group(1), activity, date, "", \
                            "legit-section", None
                        continue
                    # 首 token 分型(_bullet_ioc:哈希标签行 / 日期前缀子弹
                    # 两种实档变形同段处理,与下载守卫 _count_parseable 共用)
                    kind, value, desc, port = _bullet_ioc(
                        m.group(1), m.group(2))
                    if kind is None:
                        yield None, m.group(1), activity, date, "", \
                            "no-match", None
                        continue
                    yield kind, value, activity, date, desc, None, port

    def _evidence(self, activity: str, date: str, desc: str,
                  ctype: str, port: str | None = None) -> Evidence:
        """一行 → Evidence(IP 行与键行共用,#982 切法)。extra 键插入序
        activity, description, port(orjson 按插入序落盘);日期 / 端口空不
        填。"""
        extra: dict = {"activity": activity}
        if desc:
            extra["description"] = desc
        if port:
            extra["port"] = port
        return Evidence(
            classification_type=ctype,
            verdict=self.verdict,
            last_seen=date or None,
            extra=extra,
        )

    def harvest(self):
        """IP 面:defang 解码后的 IPv4 子弹行(含 ip:port 形,端口进
        extra.port)。跑完发一条聚合 INFO。"""
        reasons: Counter[str] = Counter()
        rows = accepted = 0
        for kind, value, activity, date, desc, reason, port in \
                self._iter_iocs():
            rows += 1
            if kind == "ip":
                accepted += 1
                yield value, self._evidence(activity, date, desc,
                                            self.classification_type, port)
            elif reason:
                reasons[reason] += 1
        if not harvest_quiet():   # 采样面静音(#1671,design-1506 §7)
            logger.info(
                "unit42_timely_iocs ip harvest: rows=%d accepted=%d "
                "dropped=%d top=%s", rows, accepted, sum(reasons.values()),
                ", ".join(f"{k}={v}" for k, v in reasons.most_common(3)) or "-")

    def harvest_keys(self):
        """键面:域名 / 网址 / 哈希子弹行。域名 normalize_domain;网址
        normalize_url 只出网址键,主机不派生域名键(#1823 评审 P0,见
        模块 docstring;参照链接主机闭集仍拒收网址键本身);哈希
        normalize_hash(算法按长度定,返回 None 计 hash-rejected)。归一失败
        计数跳过不抛——收集证据索引先于 IP 重建,这里一抛整轮 IP 刷新跟着
        失败。跑完发一条聚合 INFO(行数 / 接受 / 拒绝 / 前三名原因)。"""
        reasons: Counter[str] = Counter()
        rows = accepted = 0
        shapes: Counter[str] = Counter()   # no-match 首 token 形状直方图
        for kind, value, activity, date, desc, reason, _port in \
                self._iter_iocs():
            rows += 1
            if kind is None:
                # 不收行只在键遍计数一次(IP 遍对 kind=None 同样跳过不双计)
                if reason:
                    reasons[reason] += 1
                    if reason == "no-match":
                        shapes[value.lower()[:40]] += 1
                continue
            if kind == "ip":
                continue               # IP 行由 IP 遍收,键遍不计数
            ctype = "malware" if kind == "hash" else self.classification_type
            ev = self._evidence(activity, date, desc, ctype)
            if kind == "domain":
                canonical = normalize_domain(value)
                if canonical is None:
                    reasons["domain-rejected"] += 1
                    continue
            elif kind == "hash":
                canonical = normalize_hash(value)
                if canonical is None:
                    reasons["hash-rejected"] += 1
                    continue
            else:                      # url:参照主机先拒,yield 之前
                try:
                    host = urlparse(value).hostname
                except ValueError:
                    host = None
                if host and host.lower() in _REF_HOSTS:
                    reasons["ref-host"] += 1
                    continue
                canonical = normalize_url(value)
                if canonical is None:
                    reasons["url-rejected"] += 1
                    continue
            accepted += 1
            yield canonical, ev
            # 网址行不再派生域名键(#1823 评审 P0,threatfox 同款):主机
            # 变量仅用于参照链接拒收;不拆 IP 主机产 IP 行。
        logger.info(
            "unit42_timely_iocs keys harvest: rows=%d accepted=%d "
            "rejected=%d top=%s", rows, accepted, sum(reasons.values()),
            ", ".join(f"{k}={v}" for k, v in reasons.most_common(3)) or "-")
        # no-match 残留形状直方图(#1823 评审 P2-2):漏收形状的对账面。
        if shapes:
            logger.info(
                "unit42_timely_iocs no-match shapes: distinct=%d top=%s",
                len(shapes),
                ", ".join(f"{k}={v}" for k, v in shapes.most_common(5)))


def _bullet_ioc(first_tok: str, rest: str) -> tuple[str | None, str, str, str | None]:
    """子弹行(首 token, 余文)→ (类型, 值, 描述, 端口);类型 None = 不收。
    哈希标签行(`- SHA256 hash: <hex>`)与日期前缀子弹(`- YYYY-MM-DD:
    <token>`)两种实档变形同段处理——解析遍(_iter_iocs)与下载守卫探针
    (_count_parseable)共用本函数,加形状只改一处(#1823 评审 r2 P2:
    两处分支抄两遍,加形状容易漏一半)。"""
    if _HASH_LABEL_RE.fullmatch(first_tok):
        # `- SHA256 hash: <hex>` 形:值在行内找(#1823 P2-2)
        hm = _HEX_FIND_RE.search(rest)
        if hm is None:
            return None, first_tok, "", None
        return "hash", hm.group(0).lower(), _description(rest), None
    if _DATE_TOKEN_RE.fullmatch(first_tok):
        # `- YYYY-MM-DD: <token>` 形:IOC 在冒号后(#1823 评审 P2-2);
        # 冒号后再套 _classify 门。
        inner = rest.strip()
        if inner.startswith(":"):
            inner = inner[1:].strip()
        im = re.match(r"\S+", inner)
        if im is None:
            return None, first_tok, "", None
        kind, value, port = _classify(im.group(0))
        if kind is None:
            return None, first_tok, "", None
        return kind, value, _description(inner[im.end():]), port
    kind, value, port = _classify(first_tok)
    if kind is None:
        return None, first_tok, "", None
    return kind, value, _description(rest), port


def _count_parseable(data: bytes) -> int:
    """下载守卫的形状探针:一档里能解析出多少条 IOC 子弹行(与解析遍
    同一段 _bullet_ioc 门,守卫口径 = 解析口径的超集:分节跳过与参照
    主机拒收都发生在 _bullet_ioc 之后,#1823 评审 r3 P2)。"""
    n = 0
    for line in data.decode("utf-8", errors="replace").splitlines():
        m = _BULLET_RE.match(line)
        if m is not None and _bullet_ioc(m.group(1), m.group(2))[0] is not None:
            n += 1
    return n
