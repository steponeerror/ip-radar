"""TweetFeed — Source subclass (CSV, per-row hashtag classification).

`0xDanielLopez/TweetFeed` is a crowd-sourced IOC feed aggregated from infosec
X/Twitter. Columns (no header): ``date, author, type, value, tag, link`` where
``type`` ∈ {ip, domain, url, md5, sha256}. ``type == "ip"`` rows feed the IP
DB via ``harvest()``; ``domain`` / ``url`` / hash rows feed the key DB via
``harvest_keys()`` (B2b #982,不再当噪声丢);其余 type 照旧丢弃。The ``tag`` field is a
space-separated hashtag list (e.g. ``"#C2 #CobaltStrike"``) mapped per-row via
``TWEETFEED_MAP``; the hashtag list is preserved in ``tags`` (space-split) and
the reporter handle in ``extra`` (Convention 1 + the preserve-signal Principle).
"""
import csv
import logging
from collections import Counter

from .._source_base import Source, _scan_until_record
from .._evidence import Evidence
from .._keys import normalize_domain, normalize_hash, normalize_url
from .._classification import normalize_counted, unmapped_summary

logger = logging.getLogger(__name__)


# TweetFeed (0xDanielLopez/TweetFeed) — infosec-X IOC feed. The `tag` field is a
# space-separated hashtag list (e.g. "#C2 #CobaltStrike"); tweetfeed.harvest
# splits it and applies the FIRST mappable hashtag. C2/RAT-infra tags collapse
# to c2-server; malware-family tags without a vocab slot (#ransomware, #APT…)
# fall to "other" with the raw tag preserved in extra.native_type (Convention 2).
TWEETFEED_MAP = {
    "#phishing": "phishing",
    "#c2": "c2-server",
    "#cobaltstrike": "c2-server",
    "#remcos": "c2-server",
    "#sliver": "c2-server",
    "#interactsh": "c2-server",
    "#deimos": "c2-server",
    "#asyncrat": "c2-server",
    "#rat": "c2-server",       # #1307:RAT 即远程访问木马,与 #asyncrat 同族
    "#stealer": "c2-server",   # #1307:窃密木马,先例 #formbook(窃密族)已在此
    "#formbook": "c2-server",
    "#quasar": "c2-server",
    "#malware": "malware",
    "#botnet": "infected-system",
    "#mirai": "infected-system",
    "#mozi": "infected-system",
    "#ddos": "ddos",
}


def _classify_tag(raw_tag: str, unknown: Counter) -> str:
    """First mappable hashtag wins; empty / all-unmappable → ``other``.

    Convention 2 (don't force-fit): an unmappable tag (#ransomware, #APT…) falls
    to ``other`` with the raw tag preserved in ``tags``. An *empty* tag is an
    uncategorized-but-flagged IP → also ``other`` (the IP's signal is
    preserved; it is not dropped).

    映射判定与计数走共享 normalize_counted(#254 下沉,与
    ``_classification.normalize()`` 同语义:strip().lower() →
    TWEETFEED_MAP → 词表成员校验,分类结果位等价,测试钉住),不走它的
    逐键 WARN 绊线:#241 重建期 unknown hashtag 逐键 WARN 刷屏(全量语料
    实测 54 条/次重建),改计数进调用方传入的 ``unknown`` Counter,harvest
    结束发一条聚合摘要(unmapped_summary)。计数只含本函数实际扫过的
    前缀未映射 tag——与旧绊线触发集一致(首个可映射 tag 之后的 tag
    本就不被检查,不计入)。
    """
    for tag in (raw_tag or "").split():
        ctype = normalize_counted(tag, TWEETFEED_MAP, unknown,
                                  logger=logger, label="tweetfeed",
                                  hits="hashtag")
        if ctype != "other":
            return ctype
    return "other"


def _is_ip_record_row(row: list[str]) -> bool:
    """tweetfeed 探针谓词(#1281):≥5 列、第 3 列 == 'ip'、第 4 列是
    合法 IP(与 harvest() 的行口径一致)。"""
    import ipaddress as _ipa
    if len(row) < 5 or row[2].strip() != "ip":
        return False
    try:
        _ipa.ip_address(row[3].strip())
    except ValueError:
        return False
    return True


class TweetFeedSource(Source):
    name = "tweetfeed"
    # #1622 数据许可声明(上游仓无数据许可声明入档(#1622 待所有者补证))
    data_license = "unknown"
    attribution = {"name": "0xDanielLopez/TweetFeed", "url": "https://github.com/0xDanielLopez/TweetFeed"}
    category = "threat"
    url = "https://raw.githubusercontent.com/0xDanielLopez/TweetFeed/master/year.csv"
    filename = "tweetfeed.csv"
    fields = ("is_malicious",)
    classification_type = "other"   # default; overridden per-row in harvest
    verdict = "malicious"
    stale_days = 1
    reliability = 0.50              # 收源红线 r≥0.5(spec §3.4);校准阶段重估 — crowd-sourced researcher reports
    authoritative_for = ()
    # 载入期排除 infra_services curated 单址集(issue #183/ADR 0008 同族;
    # 2026-10-29 人裁真误列整改:223.5.5.5(AliDNS)被单推误列——Winos/
    # ValleyRat 推文的 URL 主机被抽成 ip 型 IOC,实测本地 data/tweetfeed.csv
    # 全量 curated 命中恰此 1 行:2026-02-09 reporter skocherhan
    # x.com/skocherhan/status/2020854107163037900;无 NTP/根服务器等其他
    # 命中。数据文件零改写,关 IP_RADAR_INFRA_NOISE_FILTER 重建即复原)。
    infra_noise_filter = True
    # B2b(#982,#678 切法一):domain / url / hash 行不再丢,harvest_keys()
    # 经 _strkeys 键库存证;IP 行路径(harvest)零变化。
    has_keys = True
    # #1371(decisions.md D2):harvest_keys 按 type 列产 domain / url /
    # md5·sha1·sha256(哈希),三类都产。
    key_types = ("domain", "url", "hash")
    # #1449 评审 P1-1:与 phishunt 同一 GitHub 账号 0xDanielLopez,先按
    # 同一家算(宁少算);是否真同源待所有者裁(SAME_OPERATOR_META 记状态)。
    publisher = "0xdaniellopez"

    # B2b(#982):type 列声明的哈希算法(md5/sha1/sha256)与值长度对不上
    # 就跳过(宁少算;normalize_hash 按长度定算法,回填的算法前缀与声明
    # 不一致即不符)。
    _HASH_TYPES = ("md5", "sha1", "sha256")

    def validate_content(self, text: str) -> str | None:
        """#1164 形状守卫(#1281 起循环骨架收在
        ``_source_base._scan_until_record``):至少一行是「≥5 列、
        第 3 列 == 'ip'、第 4 列是合法 IP」的 tweetfeed 行(csv.reader
        扫一遍,与 harvest() 的行口径一致;键行/URL 行不算记录),探针
        谓词留在本源。"""
        import csv as _csv
        reason = super().validate_content(text)
        if reason is not None:
            return reason
        return _scan_until_record(_csv.reader(text.splitlines()),
                                  _is_ip_record_row,
                                  "no record-shaped row")

    def harvest(self):
        """Yield (ip, Evidence) per IP-type row. Non-IP rows are dropped here —
        they feed the key DB via ``harvest_keys`` (B2b #982). Tag →
        classification via ``_classify_tag``; hashtag list in ``tags`` +
        reporter preserved in ``extra``.

        #241:本遍解析的 unmapped hashtag 累积进 ``unknown`` 计数器,解析
        正常跑完(生成器被完整消费)后发一条聚合摘要 WARN(总命中数 +
        distinct + Top-N 及各自计数);逐键 WARN 绊线不再走。消费方中途
        弃置生成器 = 本遍未完成,不发摘要。摘要文案/Top-N(#254 下沉)
        由共享 unmapped_summary 持有(N=10 = #241 票面口径)。"""
        unknown: Counter = Counter()
        with open(self._path, "r", encoding="utf-8") as f:
            for row in csv.reader(f):
                if len(row) < 5:
                    continue
                if row[2].strip() != "ip":
                    continue
                yield row[3].strip(), self._evidence(row, unknown)
        unmapped_summary(unknown, logger=logger, label="tweetfeed",
                         hits="hashtag", item="tag")

    def _evidence(self, row: list[str], unknown: Counter) -> Evidence:
        """一行 → Evidence(B2b #982 从 harvest() 循环体提取;IP 行与键行
        共用同一段列映射,不许抄第二份)。hashtag 分类计数进调用方传入的
        ``unknown``:调用方末尾各自发摘要(P1-2 评审改口——两遍看的行
        不相交,harvest() 在分类前就跳过非 IP 行,键遍的 hashtag IP 遍
        从未见过;键遍 label 带 -keys 后缀)。"""
        raw_tag = row[4].strip()
        first_seen = row[0].strip().replace(" ", "T")  # → ISO for decay parse
        tweet_url = row[5].strip() if len(row) > 5 else ""
        tags = raw_tag.split() if raw_tag else []
        return Evidence(
            classification_type=_classify_tag(raw_tag, unknown),
            verdict="malicious",
            first_seen=first_seen,
            tags=tags,
            extra={
                "reporter": row[1].strip(),
                "tweet_url": tweet_url,
            },
        )

    def harvest_keys(self):
        """B2b(#982):yield (规范键, Evidence) per domain/url/hash 行。
        type(row[2])∈ {domain, url, md5, sha1, sha256} 按任务书 §1 产键,
        证据 = 同一份 ``_evidence``(与 IP 行同一段列映射);ip 型及其余
        类型照旧丢弃。跑完发一条聚合 INFO(行数 / 接受 / 拒绝 / 前三名
        原因);末尾经 label="tweetfeed-keys" 发未映射 hashtag 摘要(P1-2
        评审:两遍看的行不相交——harvest() 在分类前就跳过非 IP 行
        (tweetfeed 92% 的行),键行的 hashtag IP 遍从未见过,不是重发)。
        已知限制(评审 P2-5):键库不代戳代码版本;新拒绝原因只打 INFO。
        """
        unknown: Counter = Counter()          # 只计数,不发摘要
        reasons: Counter[str] = Counter()
        rows = accepted = 0
        with open(self._path, "r", encoding="utf-8") as f:
            for row in csv.reader(f):
                rows += 1
                if len(row) < 5:
                    reasons["short-row"] += 1
                    continue
                typ = row[2].strip()
                value = row[3].strip()
                if typ == "domain":
                    canonical = normalize_domain(value)
                elif typ == "url":
                    # P2-3 评审:type=url 的行必须恰好 6 列——值列含逗号而
                    # 上游没加引号时 csv 会拆多列,URL 被截成半截、照样归一
                    # 化成一个没被举报过的键。镜像实测 52,711 条 type=url
                    # 行 len!=6 为 0,读数为零也实现守卫(2026-12-08 主会话
                    # 裁:防的是将来的坏行);IP 行路径不动。
                    if len(row) != 6:
                        reasons["url-column-count"] += 1
                        continue
                    canonical = normalize_url(value)
                elif typ in self._HASH_TYPES:
                    canonical = normalize_hash(value)
                    # 声明与长度对不上 = 算法前缀不符 → 跳过(宁少算)
                    if canonical is not None \
                            and not canonical.startswith(f"{typ}:"):
                        reasons["hash-algo-mismatch"] += 1
                        continue
                else:
                    reasons[f"type:{typ or 'empty'}"] += 1
                    continue
                if canonical is None:
                    reasons[f"{typ}-rejected"] += 1
                    continue
                accepted += 1
                yield canonical, self._evidence(row, unknown)
        unmapped_summary(unknown, logger=logger, label="tweetfeed-keys",
                         hits="hashtag", item="tag")
        logger.info(
            "tweetfeed keys harvest: rows=%d accepted=%d rejected=%d top=%s",
            rows, accepted, sum(reasons.values()),
            ", ".join(f"{k}={v}" for k, v in reasons.most_common(3)) or "-")
