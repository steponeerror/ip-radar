"""codelake Research malicious-hashes feed — Source subclass (plain txt,
sha256 rows only, no IP rows; #1806, from the #1431 discover-rerun hash lane).

codelake Research (research.codelake.dev, supply-chain security research;
same publisher as the domain-face ``codelake`` source, #1455) publishes a
single-column sha256 feed from its corpus of attributed supply-chain IOCs.
File shape: ``#`` comment header — line 1 ``# codelake research —
malicious-hashes (sha256)`` is the format probe, and the ``# generated
<ISO-8601>Z · <N> indicators`` line is both the freshness evidence (logged
once per harvest, domain-face same contract) and the count used by the
half-drop guard. Then one bare 64-hex sha256 per row. 2026-12-22 measured
sample: 3,284,216 indicators, 213 MB; the count grows across fetches
(3,182,576 on 2026-12-21 → 3,284,216 on 2026-12-22, freshness gate).

Terms (research.codelake.dev/feeds page, verbatim 2026-12-19 intake and
re-confirmed 2026-12-21, dossier ``codelake_hashes.md``): "Free to use" /
"No key, no quota, no catch. The feeds are published as a defensive
resource for the ecosystem — use them in commercial and non-commercial
systems alike. Attribution to codelake Research is appreciated but not
required." — attribution NOT required, so this source does NOT join
CSV_ATTRIBUTION (same call as the domain face).

Classification: ``blacklist`` (first source in the hash × blacklist cell —
no existing hash-key source lands in ``blacklist``; the domain face is
blacklist with the same reasoning: generic curated blocklist, upstream
gives no per-row category and its methodology is unpublished, the feed's
own name is the only label). ``verdict = "malicious"`` (every row is an
accusation). ``reliability = 0.5`` floor: coefficient 0, "listed but not
endorsed" — below 0.5 would be a negative coefficient dragging
accusations backwards (``_logodds.coefficient``; same call as the domain
face, #1455). Methodology is unpublished and the hash rows carry no
attribution column (that lives in the upstream STIX package, not this
feed), so provenance_tier = "B" — same FLAG reasoning as the domain face.

Bad-source three-layer checks (#1806 ticket): ① zero-entry — the
``validate_content`` probe requires the header line plus
``MIN_DATA_ROWS`` parsable sha256 rows (an upstream half-written
regeneration cannot replace the old file), and ``_strkeys``' zero-row
guard backstops the rebuild path; ② half-count-drop — the new body's
parsable row count is checked two ways against declared/previous counts:
header-vs-body mismatch (a truncated transfer keeps its intact header
declaring the full count while the body stops early — counted in full,
reject; strict inequality, so an upstream bookkeeping off-by-one also
rejects — same escape: delete the old raw file on disk; an off-format
count line logs a WARN and degrades the guard to the prev-file check
only) and the previous-file shrink guard (a drop below half of the old
header's declared count is rejected; hourly feed only grows in the
measured window; a halved count is a truncated transfer, not churn;
misfire escape = delete the old raw file on disk, phishdestroy same
note); ③ 200-but-HTML
— the base HTML rejection plus the header probe (an error page has no
``# codelake research`` line).

This source has NO IP rows: ``ip_rows=False`` + ``has_keys=True`` (the
``__init_subclass__`` guard requires the pair). ``harvest()`` yields
nothing — the evidence lives in the key store built by ``harvest_keys()``
(one ``(sha256, Evidence)`` per row, no pre-merge, certsi_hashes /
netapi_domains same contract). ``infra_noise_filter = True`` declared
explicitly per the #531 contract (no IP rows means nothing to filter in
the IP load path, but the declaration itself is the contract; domain-face
same value).

Publisher: declared ``publisher = "codelake"`` on both faces — the
same-operator group ``(codelake, codelake_hashes)`` exists from this PR
on, and its ``SAME_OPERATOR_META`` entry records the ruling as pending
(owner nod, default counts-as-one, malwarebazaar #1461 same posture).
"""
import logging
import re
from collections import Counter

from .._source_base import Source
from .._evidence import Evidence
from .._keys import normalize_hash

logger = logging.getLogger(__name__)

# 形状探针 / 逐行口径:恰 64 位 hex(certsi_hashes 同谓词;上游全量实测
# 即此形状,2026-12-21 / 12-22 两批样本)。
_SHA256_RE = re.compile(r"^[0-9a-fA-F]{64}$")

# 头注计数行:`# generated 2026-12-22T02:08:47Z · 3284216 indicators`
# (2026-12-22 实抓逐字;N 同时是活性与半量守卫的输入)。
_GENERATED_RE = re.compile(
    r"^# generated (\S+) · (\d+) indicators$")

# 活性守卫的数据行下限(codelake 域名面同规,review-1501 P3-2):抓到
# 只有头注的半成品再生文件不能过守卫替换旧文件。常态 318 万行,地板
# 取 5(远低于常态,挡得住半成品)。
MIN_DATA_ROWS = 5


def _header_count(text: str) -> int | None:
    """文本里 ``# generated … · N indicators`` 行的 N;没有该行回 None。"""
    for line in text.splitlines():
        m = _GENERATED_RE.match(line.strip())
        if m:
            return int(m.group(2))
    return None


class CodelakeHashesSource(Source):
    name = "codelake_hashes"
    # #1622 数据许可声明(feeds 页逐字(2026-12-19 intake、2026-12-21 档案复核、
    # 2026-12-22 #1821 r2 回修核对:核对人 = impl 回修会话,#1806):
    # 「Free to use … commercial and non-commercial alike. Attribution …
    # appreciated but not required」;非标准条款故用 LicenseRef;与 codelake
    # 域名面同一份条款、同一出处)
    data_license = "LicenseRef-Codelake-FreeUse"
    attribution = {"name": "codelake Research", "url": "https://feeds.codelake.dev"}
    category = "threat"
    url = "https://feeds.codelake.dev/malicious-hashes.txt"
    filename = "codelake_hashes.txt"
    fields = ("is_malicious",)
    classification_type = "blacklist"   # 哈希 × blacklist 零源格第一个源
                                        # (#1806):上游不给逐行类别、方法学
                                        # 未公开,feed 自己的名字是唯一标签
                                        # ——codelake 域名面同裁(#1455)
    verdict = "malicious"
    stale_days = 1                      # 上游自述 hourly;beta「expect occasional
                                        # gaps of a few hours」(档案逐字)
    refresh_period_h = 24               # 日拉一次足够(213 MB;beta 节奏下小时级
                                        # 拉取无红利;codelake 域名面同值)
    reliability = 0.5                   # 地板:系数 0,列了但不背书(档案 0.4 会成
                                        # 负系数反向拉低指控;同域名面 #1455;
                                        # _logodds.coefficient)
    has_keys = True
    ip_rows = False                     # 零 IP 行源(netapi_domains / certsi 同款)
    key_types = ("hash",)               # 纯 sha256(2026-12-21/22 实测两批样本)
    publisher = "codelake"              # 同站第二面:与 codelake(域名面)成
                                        # 同运营方组,SAME_OPERATOR_META 登记
                                        # 待裁、缺省算一家(#1461 malwarebazaar
                                        # 同口径;PR 四值节待人裁)
    authoritative_for = ()
    provenance_tier = "B"               # 出版方自产情报(自库派生 feed),但派生
                                        # 方法学未公开、哈希行无归因列(归因在
                                        # STIX 包,不在本 txt;档案 FLAG)
    honeypot_methodology = False        # 蜜罐/沙盒回调不写入;数据自称出自
                                        # confirmed-malicious 包的归因
    infra_noise_filter = True           # #531 契约:显式声明;无 IP 行,IP 载入
                                        # 面无物可滤(域名面同值)
    derived = False

    def validate_content(self, lines: "FileLines") -> str | None:
        """#1281 形状守卫 + 坏源三层检查(200-OK 错误页拒交;
        codelake 域名面 / certsi_hashes 同形):活性探针 = 存在
        ``# codelake research`` 头注行,且数据行(恰 64 位 hex)不少于
        ``MIN_DATA_ROWS``(零条目层:上游半成品 / 写了一半的再生文件在
        这里挡下,不替换旧文件;HTML 错误页没有头注,同关挡下——
        第三层)。

        半量层两道(#1821 r2 P1-2 订正:只比头注声明数拦不住截断——
        传输半截时头注完好、声明数不变):
        ① 头注对账:头注 ``# generated … · N indicators`` 声明数与
        正文实际可解析行数不等 → 拒(截断传输的形状:头注声明全量、
        正文提前断;voipbl「解析数 ≠ 声明总数 = 截断防线」同规);
        严格不等即拒——上游簿记差一行(如自删重复项)也会拒,误拒
        解脱同 ②:删盘上旧原始文件,下轮重建即过;头注计数行格式
        漂移(正则不匹配)时本道自动跳过并打 WARN,半量层只剩 ②);
        ② 缩水守卫:可解析行数低于旧文件头注声明数的一半 → 拒
        (实测窗口内上游只增不减,2026-12-21→12-22
        3,182,576→3,284,216;腰斩 = 截断传输,不是更新;误拒解脱 =
        删盘上旧原始文件,phishdestroy 同款旁注)。

        逐行流式数完(#1865 第③步 A3 起,行序列由调用方给、分块读不整读;
        历史:#1821 r2 P2-2:213 MB 文本
        ``splitlines()`` 会物化约 328 万元素 / 400 MB 的列表,演示站
        1975 MB 内存下不可接受;改前曾用 ``io.StringIO`` 迭代,但整读
        解码仍在内存,#1865 A3 连整读也去掉——codelake_hashes 214 MB
        守卫段匿名页峰 1246 MB → <100 MB)。先自判、最后 ``super()``,原因同
        certsi_hashes(测试钉的是本源理由串,HTML 体不落到基类的
        "HTML error page")。"""
        has_header = False
        parsable = 0
        new_count: int | None = None
        for raw_line in lines:
            stripped = raw_line.strip()
            if stripped.startswith("#"):
                if stripped.startswith("# codelake research"):
                    has_header = True
                m = _GENERATED_RE.match(stripped)
                if m:
                    new_count = int(m.group(2))
                continue
            if has_header and _SHA256_RE.match(stripped):
                parsable += 1
        if not has_header or parsable < MIN_DATA_ROWS:
            return (f"{self.name}: no codelake research header with at "
                    f"least {MIN_DATA_ROWS} parsable sha256 rows in "
                    "response (likely a 200-OK error page, a truncated "
                    "regeneration, or a format change; existing data "
                    "file kept)")
        if new_count is None and has_header:
            # #1821 r2 P2-9:头注计数行格式漂移(正则不匹配)时两道
            # 半量层都失效,打一行 WARN 不静默(拒收面退回单道半量层)。
            logger.warning(
                "%s: header count line missing or off-format "
                "(expected '# generated <ISO> · <N> indicators'); "
                "half-count guard degrades to prev-file check only",
                self.name)
        if new_count is not None and parsable != new_count:
            return (f"{self.name}: header declares {new_count} indicators "
                    f"but body has {parsable} parsable sha256 rows "
                    "(header/body mismatch — likely a truncated transfer "
                    "or an upstream reset; existing data file kept)")
        if new_count is not None:
            try:
                # 只读旧文件头部取声明数(#1821 r2 P2-2:旧文件同样
                # 213 MB,read_text 整读只为第 3 行不可接受;头注在前
                # 4 KB 内,窗口取 64 KB 留足余量)。
                with open(self._path, "r", encoding="utf-8",
                          errors="replace") as f:
                    prev_count = _header_count(f.read(65536))
            except OSError:
                prev_count = None          # 首建无旧文件,半量层无事可做
            if prev_count and parsable * 2 < prev_count:
                return (f"{self.name}: parsable row count dropped from "
                        f"{prev_count} to {parsable} (below half — "
                        "likely a truncated transfer or an upstream "
                        "reset; existing data file kept; misfire escape "
                        "= delete the old raw file on disk)")
        return super().validate_content(lines)

    def harvest(self):
        """No IP rows: this source only carries hash keys (ip_rows=False,
        #1806). Evidence reaches the query path exclusively through
        ``harvest_keys()`` — see there."""
        return iter(())

    def _row_evidence(self) -> Evidence:
        """一行 → Evidence(唯一定义点;上游单列哈希,没有类别 / 家族 /
        时间列可路由——分类与判定是源级常量,时间槽不写,衰减按缺
        first_seen factor 1.0 跳过;native_categories 留 feed 自己的
        标签原值)。"""
        return Evidence(
            classification_type=self.classification_type,
            verdict=self.verdict,
            native_categories=["malicious-hashes"],
        )

    def harvest_keys(self):
        """每行产 (规范 sha256 键, Evidence) 一份,一行一个库键(不预
        合并,certsi_hashes / netapi_domains 同款契约)。``#`` 头注跳过,
        带 ``generated`` 的头注打一行 INFO 留新鲜度痕(域名面同规)。
        坏行(长度不是 64 位 / 非 hex)一律计数跳过、不抛异常——收集
        证据索引先于 IP 重建跑(_strkeys.rebuild_with_keys),这里一抛
        整轮刷新跟着失败。长度不是 64 位:normalize_hash 按长度定出的
        算法与声明 sha256 不符 → 丢(宁少算,threatfox / tweetfeed
        同规)。重复行不预合并:一行 = 一条证据。跑完发一条聚合 INFO
        (行数 / 接受 / 拒绝 / 前三名原因;字段名 dropped 同 threatfox
        #1198 口径)。"""
        reasons: Counter[str] = Counter()
        rows = accepted = 0
        header_logged = False
        # errors="replace":基类守卫同口径;213 MB 里出一个坏字节不该
        # 让整轮刷新失败(#1821 r2 P2-3,caida_asorg 同款)。
        with open(self._path, "r", encoding="utf-8", errors="replace") as f:
            for line in f:
                stripped = line.strip()
                if not stripped:
                    continue
                if stripped.startswith("#"):
                    if not header_logged and "generated" in stripped:
                        header_logged = True
                        logger.info("%s feed header: %s", self.name, stripped)
                    continue
                rows += 1
                canonical = normalize_hash(stripped)
                if canonical is None:
                    reasons["hash-rejected"] += 1
                    continue
                if not canonical.startswith("sha256:"):
                    reasons["hash-length"] += 1
                    continue
                accepted += 1
                yield canonical, self._row_evidence()
        logger.info(
            "codelake_hashes keys harvest: rows=%d accepted=%d dropped=%d "
            "top=%s", rows, accepted, rows - accepted,
            ", ".join(f"{k}={v}" for k, v in reasons.most_common(3)) or "-")
