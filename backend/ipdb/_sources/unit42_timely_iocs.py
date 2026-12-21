"""Unit42 timely-threat-intel(#1805)— Palo Alto Networks Unit 42 逐活动
IOC 文本档,IP 行与域名 / 网址 / 哈希键行一段解析。

仓库 `https://github.com/PaloAltoNetworks/Unit42-timely-threat-intel`
(厂商研究团队官方仓,GPL-3.0):每篇研究活动一个 UTF-8 文本文件,文件名
`YYYY-MM-DD-<活动名>.txt`,正文为自由文本(标题 / AUTHORS / REFERENCES /
NOTES / DETAILS / INDICATORS 分节),非机读表。下载 = 整仓 tarball
(codeload),解包根级 `*.txt` 落成本地目录(jp_mobile_carriers / smet_nrd
的目录型源同式);原始文件逐字节保真,可随时重下(证据永不灭失)。

解析口径(宁少算):只收**子弹行**(`- ` / `-- ` 开头)首 token 严格形如
①32/40/64 位十六进制(哈希)、②`hxxp[:][:]//` 或 `http(s)://` 开头(网址,
defang 解码)、③defang 或裸 IPv4(IP 行)、④defang 或裸域名(域名键;
末段纯字母,可执行文件扩展名排除)。散文行(Received 头、时间线、注册表
路径)不匹配即跳过计数,不抛;全库 488 个活动档 2026-12-22 实测:域名
4,108 / 网址 3,246 / 哈希 1,987 / IP 57(原型脚本 /tmp/1805-unit42/proto.py
对整仓 tarball 实测,后收参照链接与可执行名排除后入库面更小)。

两道参照面排除(实测 2026-12-22,见上方计数):
- 网址参照主机闭集(linkedin / x / twitter / t.me / github / google docs /
  unit42 自站 / malware-traffic-analysis / jsdelivr / loldrivers):研究
  文章的 REFERENCES 节是发布方的出处链接,不是攻击者基础设施;
- 可执行文件扩展名闭集(exe / dll / vbs / jar / ps1 / bat 等,非可注册
  gTLD):老档的防御建议节列工具名(`regsvr32.exe`、`javaw.exe`),不是
  域名。`.zip` / `.one` / `.cfd` 是真实 gTLD,不排除(攻击者确实在用)。

一行 → 证据只写一段(`_evidence`):IP 行(`harvest`)与键行
(`harvest_keys`)共用。`classification_type`:哈希行 malware(threatcluster
同款:哈希 = 恶意软件样本 / 载荷),域名 / 网址 / IP 行 blacklist(上游无
类别列,不发明分类;威胁cluster 同款)。`verdict` = malicious。
`last_seen` = 文件名日期(活动发布日;`single_timestamp_means = "last_seen"`
— 发布日即末见,reportedip / artex_ioc_feed 先例);文件名无日期不填。
`extra`:activity(文件名 stem,日期前缀剥掉;家族 / 活动标注就在活动名里,
本源的核心价值 = 「按家族 / 活动标注的域名」格)+ description(子弹行行尾
括注,原样保留,≤200 字符)。
网址行主机是域名时再出一个域名键共用同一份证据(urlhaus / artex 同款);
主机是 IP 字面量时只出网址键,不拆 IP 产 IP 行。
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

# 网址首 token:defang(hxxp/hxxp[:]//)或裸 http(s)://。
_URL_TOKEN_RE = re.compile(r"^(?:h(?:xx|x)?p(?:s)?\[:\]//|https?://)",
                           re.IGNORECASE)

# IPv4:defang(`96.62[.]217[.]74`)或裸,分隔符可逐个混用(实档里常见只
# defang 末段);八位组逐个核(999 拒)。
_DEFANG_IP_RE = re.compile(r"^(\d{1,3}(?:(?:\[\.\]|\.)\d{1,3}){3})\.?$")
_PLAIN_IP_RE = re.compile(r"^(\d{1,3}(?:\.\d{1,3}){3})\.?$")

# 域名首 token:每个标签首尾字母数字,标签间分隔符逐个混用 `[.]`(defang)
# 或 `.`;末标签须纯字母(挡 IP 串与版本号;TLD 是可注册域的前提)。
_DEFANG_DOMAIN_RE = re.compile(
    r"^[A-Za-z0-9](?:[A-Za-z0-9-]*[A-Za-z0-9])?"
    r"(?:(?:\[\.\]|\.)[A-Za-z0-9](?:[A-Za-z0-9-]*[A-Za-z0-9])?)+\.?$")
_PLAIN_DOMAIN_RE = re.compile(
    r"^[A-Za-z0-9](?:[A-Za-z0-9-]*[A-Za-z0-9])?"
    r"(?:\.[A-Za-z0-9](?:[A-Za-z0-9-]*[A-Za-z0-9])?)+\.?$")

# 可执行文件扩展名闭集(非可注册 gTLD):老档防御建议节列的工具名。
# `.zip` / `.one` / `.cfd` 是真实 gTLD,刻意不在表里(攻击者在用,
# docstring 排除段)。
_FILE_EXTS = frozenset({
    "exe", "dll", "vbs", "ps1", "bat", "hta", "lnk", "chm", "jar", "dat",
    "bin", "sys", "ocx", "msi", "iso", "rar", "7z", "doc", "docx", "one",
    "jsp", "asp", "aspx", "tmp", "txt", "log", "json", "xml", "ini", "cfg",
})
# one/doc/docx:OneNote / Word 附件样本名(`doc_0322.one`);它们虽也是
# gTLD(one),但首 token 是文件名形状时宁可少算——`03.22.2023.one` 的
# 首标签以数字开头,已被域名标签规则挡;`x.one` 形状的裸名误收风险接受。
# txt/log/json/...:报告附件名(`k-15b4ea.txt` MITM kit 档名,2026-12-22
# 实测误收判例)。

# Tor .onion:不可注册的特殊用途 TLD,查询面也解析不了;宁少算不收。
_ONION_TLD = "onion"

# Android 包名反向域(`com.android.docks`、`com.st.stub.app`,LORIKAZZ 档
# 2026-12-22 实测误收判例):首标签是包名命名空间且 ≥3 段 → 不是可注册域。
_PACKAGE_FIRST_LABELS = frozenset({"com", "org", "edu", "net"})

# 参照链接主机闭集:REFERENCES / 文内出处的发布方链接,不是攻击者基础
# 设施(docstring 排除段;2026-12-22 整仓实测 host 计数取前 13 家)。
_REF_HOSTS = frozenset({
    "www.linkedin.com", "linkedin.com", "x.com", "twitter.com", "t.me",
    "github.com", "docs.google.com", "sites.google.com",
    "unit42.paloaltonetworks.com", "www.malware-traffic-analysis.net",
    "malware-traffic-analysis.net", "cdn.jsdelivr.net",
    "www.loldrivers.io", "loldrivers.io",
})

# 行尾描述长度帽:散文注记截断(证据在原始文件里,可回算)。
_DESC_MAX = 200

# 「合法域名」分节跳过:BB08 Qakbot 档实测(2026-12-22),正文有
# 「QAKBOT TRAFFIC TO LEGITIMATE DOMAINS:」之类的节,下面列的是观察到的
# 良性流量(cisco.com / microsoft.com 一类),当 IOC 收入会指控 benign。
# 规则:非子弹行以冒号结尾视为节标题;标题含 legitimate 且不含
# 「malicious url」(该标题下的网址才是恶意:2 例 LEGITIMATE SERVICE USED
# FOR REDIRECT / QAKBOT(C2)TRAFFIC TO LEGITIMATE DOMAINS 跳,1 例
# MALICIOUS URLS HOSTED ON LEGITIMATE DOMAINS 不跳)→ 该节直到下个标题
# 的子弹行全部丢弃计数。宁少算。
_LEGIT_RE = re.compile(r"legitimate", re.IGNORECASE)
_MALICIOUS_URL_RE = re.compile(r"malicious\s+url", re.IGNORECASE)


def _undefang(s: str) -> str:
    """defang 解码:`[.]` / `(.)` → `.`,`[:]` → `:`,`hxxp(s)` → `http(s)`。"""
    s = re.sub(r"\[\.\]|\(\.\)", ".", s)
    s = re.sub(r"\[:\]", ":", s)
    s = re.sub(r"^h(?:xx|x)?p(s)?",
               lambda m: "http" + ("s" if m.group(1) else ""), s,
               flags=re.IGNORECASE)
    return s


def _octets_ok(ip: str) -> bool:
    try:
        return all(0 <= int(o) <= 255 for o in ip.split("."))
    except ValueError:
        return False


def _classify(token: str) -> tuple[str | None, str]:
    """子弹行首 token → (类型, 解码值)。类型 ∈ ip / domain / url / hash /
    None;顺序 = 哈希 → 网址 → IP → 域名(互斥形状,序无歧义)。返回值已
    defang 解码并剥尾部标点;None = 不收(调用方计数)。"""
    first = token.rstrip(".")
    if _HEX_TOKEN_RE.fullmatch(first):
        return "hash", first.lower()
    if _URL_TOKEN_RE.match(first):
        return "url", _undefang(first)
    if _DEFANG_IP_RE.fullmatch(token):
        ip = _undefang(first)
        if _octets_ok(ip):
            return "ip", ip
        return None, first
    if _PLAIN_IP_RE.fullmatch(first) and _octets_ok(first):
        return "ip", first
    if _DEFANG_DOMAIN_RE.fullmatch(token):
        dom = _undefang(first)
        return _domain_gate(dom)
    if _PLAIN_DOMAIN_RE.fullmatch(first):
        return _domain_gate(first)
    return None, first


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
    filename = "unit42_timely_iocs"  # 目录:488 个逐活动 .txt 档(smet_nrd 同式)
    fields = ("is_malicious",)
    classification_type = "blacklist"  # 类级缺省(域名 / 网址 / IP 行);哈希行逐行 malware
    verdict = "malicious"
    stale_days = 14                 # 研究发布不定期(近每周数篇);两周不见新档才算停更
    refresh_period_h = 24           # #1169:每日一轮下载 + 重建
    reliability = 0.8               # 原型档案推荐(#1805 dossier);PR 四值节待人裁
    authoritative_for = ()
    provenance_tier = "A"           # A = 官方一手:厂商研究团队直接发布自己的分析
    honeypot_methodology = False
    infra_noise_filter = True       # 显式声明(#531 契约);IP 行少(57 条实测)但仍是
                                    # 指控,载入期过滤兜底
    # #523 单时间戳声明:文件名日期是活动发布日 = 末见语义(reportedip /
    # artex_ioc_feed 先例:只写 last_seen,时钟按它算)。
    single_timestamp_means = "last_seen"
    has_keys = True
    # #1371 闭集,顺序 domain → url → hash(全库实测三类都有:4,108 / 3,246 / 1,987)
    key_types = ("domain", "url", "hash")
    publisher = ""                  # 缺省 = 源名(#1059):Unit42 无同运营方第二面;
                                    # 单独声明会撞 _apply_publishers 独名 fail-loud
    # 重合面:r2 keyed-overlap 探针 domain/url/sha256 独占均 100%(池 0 覆盖,
    # docs 仓 2026-12-21-1431-discover-rerun/domain/dossiers),不声明
    # republishes(被转载方向不成立)。

    def _data_files(self) -> list[Path]:
        """目录型源:活动档清单 = 新鲜度输入(#465 卡16 钩子)。"""
        if self._path.is_dir():
            return sorted(self._path.glob("*.txt"))
        return []

    def download(self, token: CancelToken | None = None) -> None:
        """整仓 tarball → 解包根级 `*.txt` 到暂存目录 → 守卫 → 原子换目录。

        三层守卫(#1164 精神,自管 download 自守):非 gzip(tarfile 打不开)
        / 活动档数 < _MIN_ACTIVITY_FILES / 全库可解析 IOC 行 < _MIN_IOC_ROWS,
        任一触发拒收,旧目录与旧键库一字节不动。现有档数腰斩(×2 < 旧)同拒。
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
                old = self._data_dir / f"{self.filename}.old"
                if old.exists():
                    shutil.rmtree(old)
                self._path.rename(old)
            staging.rename(self._path)
            if old is not None:
                shutil.rmtree(old, ignore_errors=True)
            logger.info("unit42_timely_iocs: downloaded tarball, %d activity "
                        "files, %d parseable IOC rows", new_n, total_parseable)
        finally:
            scratch.unlink(missing_ok=True)
            if staging.exists():
                shutil.rmtree(staging, ignore_errors=True)

    # ── 解析单源点:全部行经 _iter_iocs,harvest / harvest_keys 各取所需 ──

    def _iter_iocs(self):
        """逐档逐子弹行 yield (类型, 值, 活动, 日期, 描述, 拒因)。
        类型 None = 不收(拒因串可对账);散文行(非子弹)跳过不计数
        (研究正文主体,不是 IOC 列)。"""
        for path in self._data_files():
            stem = path.stem
            m = _DATE_PREFIX_RE.match(stem)
            date, activity = (m.group(1), m.group(2)) if m else ("", stem)
            skip_section = False
            with open(path, "r", encoding="utf-8", errors="replace") as f:
                for line in f:
                    m = _BULLET_RE.match(line)
                    if m is None:
                        # 节标题:非子弹行以冒号结尾;「合法」分节判定见
                        # _LEGIT_RE 注。
                        stripped = line.strip()
                        if stripped.endswith(":"):
                            skip_section = bool(_LEGIT_RE.search(stripped)) \
                                and not _MALICIOUS_URL_RE.search(stripped)
                        continue
                    if skip_section:
                        yield None, m.group(1), activity, date, "", \
                            "legit-section"
                        continue
                    kind, value = _classify(m.group(1))
                    if kind is None:
                        yield None, m.group(1), activity, date, "", "no-match"
                        continue
                    yield kind, value, activity, date, \
                        _description(m.group(2)), None

    def _evidence(self, activity: str, date: str, desc: str,
                  ctype: str) -> Evidence:
        """一行 → Evidence(IP 行与键行共用,#982 切法)。extra 键插入序
        activity, description(orjson 按插入序落盘);日期空不填。"""
        extra: dict = {"activity": activity}
        if desc:
            extra["description"] = desc
        return Evidence(
            classification_type=ctype,
            verdict=self.verdict,
            last_seen=date or None,
            extra=extra,
        )

    def harvest(self):
        """IP 面:defang 解码后的 IPv4 子弹行。跑完发一条聚合 INFO。"""
        reasons: Counter[str] = Counter()
        rows = accepted = 0
        for kind, value, activity, date, desc, reason in self._iter_iocs():
            rows += 1
            if kind == "ip":
                accepted += 1
                yield value, self._evidence(activity, date, desc,
                                            self.classification_type)
            elif reason:
                reasons[reason] += 1
        if not harvest_quiet():   # 采样面静音(#1671,design-1506 §7)
            logger.info(
                "unit42_timely_iocs ip harvest: rows=%d accepted=%d "
                "dropped=%d top=%s", rows, accepted, sum(reasons.values()),
                ", ".join(f"{k}={v}" for k, v in reasons.most_common(3)) or "-")

    def harvest_keys(self):
        """键面:域名 / 网址 / 哈希子弹行。域名 normalize_domain;网址
        normalize_url 收下后主机是域名的再出一个域名键共用证据(urlhaus /
        artex 同款;参照链接主机闭集拒收);哈希 normalize_hash(算法按
        长度定,返回 None 计 hash-rejected)。归一失败计数跳过不抛——收集
        证据索引先于 IP 重建,这里一抛整轮 IP 刷新跟着失败。跑完发一条
        聚合 INFO(行数 / 接受 / 拒绝 / 前三名原因)。"""
        reasons: Counter[str] = Counter()
        rows = accepted = 0
        for kind, value, activity, date, desc, reason in self._iter_iocs():
            rows += 1
            if kind is None:
                # 不收行只在键遍计数一次(IP 遍对 kind=None 同样跳过不双计)
                if reason:
                    reasons[reason] += 1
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
            if kind == "url":
                domain_key = normalize_domain(host) if host else None
                if domain_key is not None:
                    yield domain_key, ev       # 同一份证据,第二个键
                # 主机是 IP 字面量或归一失败:只出网址键(artex 同款,
                # 不拆 IP 产 IP 行)
        logger.info(
            "unit42_timely_iocs keys harvest: rows=%d accepted=%d "
            "rejected=%d top=%s", rows, accepted, sum(reasons.values()),
            ", ".join(f"{k}={v}" for k, v in reasons.most_common(3)) or "-")


def _count_parseable(data: bytes) -> int:
    """下载守卫的形状探针:一档里能解析出多少条 IOC 子弹行。"""
    n = 0
    for line in data.decode("utf-8", errors="replace").splitlines():
        m = _BULLET_RE.match(line)
        if m is not None and _classify(m.group(1))[0] is not None:
            n += 1
    return n
