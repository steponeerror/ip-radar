"""URLhaus — Source subclass (CSV, URL→IP extraction + per-row classification).

abuse.ch URLhaus is a malware-distribution URL feed, served since the
v2 认证迁移(票 #159,2026-10-23)by
`https://urlhaus-api.abuse.ch/v2/files/exports/<KEY>/online.csv`(旧匿名
出口 `/downloads/csv_online/` 已 410;online = 旧 csv_online 语义,
active only;Auth-Key 在 URL 路径段,由 env `ABUSECH_AUTH_KEY` 注入,
keyed URL 只在 download() 内拼)。Columns (after a ``#``
comment block): ``id, dateadded, url, url_status, last_online, threat, tags,
urlhaus_link, reporter``. B2b(#982)每行两个去向:``url`` 主机是 **IP 字面量**
的行(~45%)经 ``harvest()`` 进 IP 库;**每条**数据行经 ``harvest_keys()``
进键库(可归一化的 URL 产 URL 键;域名主机行在 URL 键被收下时另产一条
由主机派生的域名键,P2-1 评审裁)。The
``threat`` column is the upstream's explicit classification field and takes
priority over ``tags`` mapping; unmappable threat values (e.g., malware_download)
fall back to ``tags`` for classification. The ``tags`` column is a
comma-separated mix of malware-family names and file/arch noise
(``32-bit,elf,mips,Mozi``); IoT-botnet families (mirai/Mozi/hajime) map
to ``infected-system`` (botnet drones — infected hosts, P1 2026-09-05
migrated from the dialect type ``botnet``), every other row falls to
``malware-distribution``
(the base classification — every URLhaus URL serves malware). Native tags
are extracted from tags, filtered for arch noise, exclude the matched
malware family (already in ``malware_name``), and stored in the ``tags``
slot (migrated from ``extra.tags_raw``). Reporter and url_status are
preserved in ``extra``; the ``threat`` raw value is stored in ``native_categories``.

Overlap note (#1036, 2026-12-17 owner ruling): 与 threatfox 的同型键交集按
事实包口径 = url 键 1,169 + 域名键 79;按 url 键口径占 threatfox 非哈希
键 5.5–8.5%(单日漂),按合计口径约 2.5%;量小且漂,不声明转载关系
(读数:docs 仓 docs/reports/2026-12-17-1036-overlap/facts.md)。

Domain-feed caveat (FLAG, user-approved): URLhaus URLs expire fast (taken down
within hours/days), so the extracted IP set churns; mitigated by ``stale_days=1``
+ the tool's time-decay on ``first_seen``/``last_online``.

License: abuse.ch Terms of Use — same as threatfox (see class-body note).
"""
import csv
import ipaddress
import logging
import os
from collections import Counter
from urllib.parse import urlparse

from .._source_base import Source
from .._keys import normalize_domain, normalize_url
from ._base import DEFAULT_USER_AGENT
from .._evidence import Evidence
from .._classification import normalize_counted, unmapped_summary
from ._download import (
    CancelToken, atomic_write_bytes, download_file, redact_url)

logger = logging.getLogger(__name__)

# File/arch tokens that appear in nearly every IoT-malware sample — structural
# noise, not signal. Tunable; see spec "Per-source open calls".
URLHAUS_ARCH_NOISE = {
    "32-bit", "64-bit", "x86", "x64", "elf", "pe", "mips", "arm",
    "mips64", "arm64", "exe", "dll",
}

# URLhaus (abuse.ch) malware-distribution-URL feed. The `tags` column is a
# comma-separated list mixing malware-family names with file/arch noise
# (``32-bit,elf,mips,Mozi``). urlhaus.harvest splits on ``,`` and applies the
# first mappable tag. Only IoT-botnet families map to ``infected-system``
# (P1 2026-09-05 迁自方言 botnet:mirai/Mozi/hajime 的宿主 = 已感染
# drone,非 C2);every other row falls to ``malware-distribution``
# (the base classification — every URLhaus URL serves malware), so ``other``%
# stays near 0. Raw tags + reporter are preserved in ``extra``.
URLHAUS_MAP = {
    "mirai": "infected-system",
    "mozi": "infected-system",
    "hajime": "infected-system",
}

# urlhaus `threat` 列（row[5]）原值 → IntelMQ。threat 是上游显式定性字段，
# 优先于 tags 映射；不在本表且不在免计名单的值，落 tags 兜底链路。
URLHAUS_THREAT_MAP = {
    "credential_phishing": "phishing",
}

# #1565(2026-12-20 所有者裁「按事实包推荐」;facts-1565 §4/§6-5):threat 列
# 已知不映射值的免计名单——纯观测面改动,分类零变化(键仍不走 threat 覆盖,
# 照旧落 tags 兜底链路)。malware_download 每行恰一次(镜像实测 209,792 次
# 占未映射 hits 的 23%),显式映射进 URLHAUS_THREAT_MAP 会因 threat 优先把
# 「首个可映射 tag=mirai → infected-system」的行掀回 malware-distribution,
# 是真行为变化,故只免计不免分类。
URLHAUS_KNOWN_UNMAPPED = frozenset({"malware_download"})


def _host_ip(url: str) -> str | None:
    """Return the URL's host iff it is an IPv4 literal; else None (domain)."""
    try:
        host = urlparse(url).hostname
    except Exception:
        return None
    if not host:
        return None
    try:
        ipaddress.IPv4Address(host)
    except ValueError:
        return None
    return host


def _classify(tags_raw: str, unknown: Counter) -> tuple[str, str | None]:
    """Return (classification, malware_name). First mappable tag wins
    (mirai/Mozi/hajime → infected-system, with the matched family as malware_name);
    otherwise the ``malware-distribution`` base — every URLhaus row serves
    malware by definition, so nothing lands in ``other``.

    #254(接 #241 tweetfeed 模式,经共享 normalize_counted 下沉):未映射
    token(含 32-bit/elf/mips 等文件噪声)不再逐键 WARN(生产重建窗口实
    测 296 条),改计入 ``unknown``,harvest 末发一条聚合摘要;计数集与
    旧绊线触发集一致(键非空、非 none、mapping 无此键)。返回值与旧逐
    token 调 normalize() 位等价(测试镜像钉住)。"""
    for tag in (tags_raw or "").split(","):
        tok = tag.strip()
        key = tok.lower()
        if not key or key == "none":
            continue
        ctype = normalize_counted(key, URLHAUS_MAP, unknown,
                                  logger=logger, label="urlhaus", hits="tag")
        if ctype != "other":
            return ctype, tok          # original-case family name for display
    return "malware-distribution", None


class URLhausSource(Source):
    name = "urlhaus"
    # #1510 切片 1:同一份 abuse.ch Terms of Use,口径同 threatfox
    # (export-repo PR #12 记录 verified 2026-12-19;条款专页 URL 没核到,
    # 同 threatfox 注释)
    data_license = "LicenseRef-Abusech-Nonprofit"
    attribution = {"name": "abuse.ch URLhaus", "url": "https://urlhaus.abuse.ch"}
    category = "threat"
    # 无 key 占位形状(票 #159):v2 真实端点把 Auth-Key 作路径段插在文件名前
    # (…/v2/files/exports/<KEY>/online.csv),keyed URL 只在 download() 内拼。
    url = "https://urlhaus-api.abuse.ch/v2/files/exports/online.csv"
    filename = "urlhaus.csv"
    fields = ("is_malicious",)
    classification_type = "malware-distribution"   # default; per-row overrides
    verdict = "malicious"
    stale_days = 1
    reliability = 0.55            # abuse.ch — curated/confirmed malware URLs
    # B2b(#982,#678 切法一):每行产 URL 键;域名主机行在 URL 键被收下时
    # 另产一条域名键(同一份证据,两个键;P2-1 评审裁:URL 被拒说明解析器
    # 和浏览器看法不一,拆出的主机不可信,宁少算);IP 行路径(harvest)
    # 零变化。
    has_keys = True
    # #1371(decisions.md D2):harvest_keys 每行先产 URL 键、收下才派生
    # 域名键(P2-1 评审,宁少算),不产哈希键。
    key_types = ("domain", "url")
    # 与 threatfox 同一把密钥(_tokens.py ABUSECH_AUTH_KEY)、同一运营方:
    # 键侧打分算一个证人(#1059)。
    publisher = "abuse.ch"
    authoritative_for = ()
    infra_noise_filter = False         # 显式关:存量源行为不变(#531;基类默认已翻 True)

    def download(self, token: CancelToken | None = None) -> None:
        """v2 认证端点(票 #159):keyed URL → scratch 下载 → 200-OK-坏体守卫
        → 原子落地;坏体不替换旧证据(danmeuk_tor 的 scratch 先例同构)。"""
        # 使用点读取(T1 裁决基线「源侧一律使用点读取」;票 #276 B 裁决
        # 2026-11-02:__init__ 期捕获使 web 面填值到不了 download()——实例
        # 先于 _tokens.load() 构造,热更即断,重启也救不回)。未配置在
        # download() 报错(票 #159:不在 import/注册时炸,源仍可离线加载旧证据)。
        # 对齐 otx/ip2proxy 多数模式:粘贴尾空白不再拼进 keyed URL;
        # 纯空白视同未设 → 走「须设」报错(更对)。
        auth_key = os.environ.get("ABUSECH_AUTH_KEY", "").strip()
        if not auth_key:
            raise RuntimeError(
                "urlhaus: abuse.ch 已迁 Auth-Key(旧匿名出口 410,票 #159)"
                "——须设 ABUSECH_AUTH_KEY 环境变量")
        self._data_dir.mkdir(parents=True, exist_ok=True)
        prefix, _, fname = self.url.rpartition("/")
        keyed_url = f"{prefix}/{auth_key}/{fname}"
        scratch = self._path.with_name(self._path.name + ".dl")
        try:
            download_file(keyed_url, scratch, token=token,
                          headers={"User-Agent": DEFAULT_USER_AGENT},
                          secret=auth_key)
            data = scratch.read_bytes()
            if not data.strip():
                raise RuntimeError(f"Empty response from {redact_url(self.url)}")
            # 200-OK-坏体守卫(票 #159;Phase 3 step 8 惯例):v2 错误页也回
            # 200,坏体不得替换旧证据——须 # 注释块开头或含 id,dateadded 列头。
            if not (data.startswith(b"#") or b"id,dateadded" in data):
                raise RuntimeError(
                    f"unexpected urlhaus payload (no # header, no id,dateadded "
                    f"columns) from {redact_url(self.url)}")
            atomic_write_bytes(self._path, data)
        finally:
            scratch.unlink(missing_ok=True)

    def harvest(self):
        """Yield (ip, Evidence) per IP-host row. Domain-host rows are dropped
        here — their evidence reaches the key DB via ``harvest_keys`` (B2b
        #982). The ``threat`` column takes priority over ``tags``
        for classification; unmappable threat values fall back to ``tags``.
        Native tags are extracted from ``tags``, filtered for arch noise,
        exclude the matched malware family, and stored in the ``tags`` slot.
        The raw ``threat`` value is stored in ``native_categories``; reporter
        and url_status are preserved in ``extra``.

        #254:本遍解析的未映射键(tags token + 无可映射 threat 值,且不在
        URLHAUS_KNOWN_UNMAPPED 免计名单里;#1565 起 malware_download 免计,
        原值仍存 ``native_categories``)累积进 ``unknown`` 计数器,解析正常跑完(生成器
        被完整消费)后发一条聚合摘要 WARN(总命中数 + distinct + Top-N);
        逐键 WARN 绊线不再走(消费方中途弃置生成器 = 本遍未完成,不发
        摘要,#241 契约同款)。分类返回值逐键位等价。"""
        unknown: Counter = Counter()
        with open(self._path, "r", encoding="utf-8") as f:
            for row in csv.reader(f):
                if not row or row[0].startswith("#"):     # comment / header block
                    continue
                if len(row) < 9:
                    continue
                ip = _host_ip(row[2].strip().strip('"'))
                if ip is None:
                    continue                               # domain host → filter
                yield ip, self._evidence(row, unknown)
        unmapped_summary(unknown, logger=logger, label="urlhaus",
                         hits="tag", item="tag")

    def _evidence(self, row: list[str], unknown: Counter) -> Evidence:
        """一行 → Evidence(B2b #982 从 harvest() 循环体提取;IP 行与键行
        共用同一段列映射,不许抄第二份)。classification 计数进调用方传入
        的 ``unknown``:调用方末尾各自发摘要(P1-2 评审改口——两遍看的行
        并不全相交,IP 遍看不到域名主机行;urlhaus 键遍对 IP 主机行传
        丢弃计数器、只对域名主机行传真计数器,label 带 -keys 后缀)。
        """
        threat = row[5].strip().strip('"')
        tags_raw = row[6].strip().strip('"')
        tag_ctype, malware_name = _classify(tags_raw, unknown)
        # threat 是上游显式定性字段，优先于 tags 映射；免计名单内的已知
        # 不映射值(#1565 URLHAUS_KNOWN_UNMAPPED)不计数不覆盖,走 tags 兜底。
        ctype = tag_ctype
        if threat and threat.lower() not in URLHAUS_KNOWN_UNMAPPED:
            threat_ctype = normalize_counted(
                threat, URLHAUS_THREAT_MAP, unknown,
                logger=logger, label="urlhaus", hits="tag")
            if threat_ctype != "other":
                ctype = threat_ctype
        # Split tags, filter noise, exclude matched family
        tags = [t.strip() for t in (tags_raw or "").split(",")
                if t.strip() and t.strip().lower() != "none"]
        meaningful = [t for t in tags if t.lower() not in URLHAUS_ARCH_NOISE]
        native_tags = [t for t in meaningful if t != (malware_name or "")]
        return Evidence(
            classification_type=ctype,
            verdict="malicious",
            first_seen=row[1].strip().strip('"').replace(" ", "T"),
            last_seen=row[4].strip().strip('"').replace(" ", "T"),  # recency
            malware_name=malware_name,            # mirai/Mozi/hajime
            native_categories=[threat] if threat else [],
            tags=native_tags,
            extra={
                "reporter": row[8].strip().strip('"'),
                "url_status": row[3].strip().strip('"'),
                **({"urlhaus_link": row[7].strip().strip('"')}
                   if len(row) > 7 and row[7].strip().strip('"') else {}),
            },
        )

    def harvest_keys(self):
        """B2b(#982):每条数据行产 URL 键;P2-1 评审后语义——域名主机行的
        域名键**只在 URL 键被收下时派生**(URL 被拒说明解析器和浏览器对
        它看法不一,拆出来的主机不可信,宁少算,2026-12-08 主会话裁);
        URL 键和域名键共用同一份 _evidence(每行只建一次)。短行(len<9)
        计 short-row 拒绝、进日志(不再静默跳过)。键库 .count 数的是键
        行数:一行产两个键(URL+域名)时算 2,accepted_rows 才是数据行
        口径。行守卫与 harvest() 同款(# 注释块 + len<9)。跑完发一条聚合
        INFO(行数 / 接受行 / 拒绝行 / 前三名原因);域名主机行的未映射
        标签经 label="urlhaus-keys" 发摘要(P1-2 评审:IP 遍在建证据前就
        跳过这些行,~53% 从未见其标签)。已知限制(评审 P2-5):键库不代
        戳代码版本;新拒绝原因只打 INFO。
        """
        unknown: Counter = Counter()          # 只收域名主机行(P1-2),末尾发摘要
        unknown_ip: Counter = Counter()       # IP 主机行:IP 遍已报,丢弃
        reasons: Counter[str] = Counter()
        rows = accepted_rows = 0
        with open(self._path, "r", encoding="utf-8") as f:
            for row in csv.reader(f):
                if not row or row[0].startswith("#"):
                    continue
                rows += 1                  # 短行也算数据行,拒绝数才对得上
                if len(row) < 9:
                    reasons["short-row"] += 1
                    continue
                url = row[2].strip().strip('"')
                host_ip = _host_ip(url)
                url_key = normalize_url(url)
                if url_key is None:
                    if url:
                        reasons["url-rejected"] += 1
                    # 域名键只在 URL 键被收下时派生(见 docstring):
                    # URL 被拒的行不产任何键。
                    continue
                ev = self._evidence(
                    row, unknown if host_ip is None else unknown_ip)
                yield url_key, ev
                accepted_rows += 1
                if host_ip is None:
                    try:
                        host = urlparse(url).hostname
                    except ValueError:
                        host = None
                    domain_key = normalize_domain(host) if host else None
                    if domain_key is not None:
                        yield domain_key, ev      # 同一份证据,第二个键
                    else:
                        reasons["domain-rejected"] += 1
        unmapped_summary(unknown, logger=logger, label="urlhaus-keys",
                         hits="tag", item="tag")
        logger.info(
            "urlhaus keys harvest: rows=%d accepted_rows=%d rejected_rows=%d "
            "top=%s", rows, accepted_rows, rows - accepted_rows,
            ", ".join(f"{k}={v}" for k, v in reasons.most_common(3)) or "-")
