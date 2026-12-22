"""Phishing.Database — Source subclass (keyed-only URL feed, one URL per
line; #1452).

mitchellkrogza / funilrys' community-crowdsourced phishing list (running
since 2018, repo actively auto-updating — "Update Feeds [skip ci]" commits
daily, last seen 2026-12-18). This source consumes ONLY the URL face
``phishing-links-ACTIVE.txt`` (#1431 first wave): the companion
domains-ACTIVE.txt is not loaded separately — the follow-up measurement
(2026-12-19, docs-repo dossier) found the domain face overlaps the URL
file's hosts at 99.8%, so each URL row yields TWO query objects (the
canonical URL key plus a domain key derived from its host, sharing one
evidence — urlhaus precedent, 宁少算: the domain key is only derived when
the URL key is accepted).

License: MIT (README License section, fetched verbatim 2026-12-19;
corrects #1011's "CC BY 4.0 (unverified)"). MIT requires no attribution,
so this source has no CSV/STIX attribution entry — the manual appendix
row carries the provider link.

Line triage (all by the `_keys` normalizers' verdicts, counted into the
end-of-run summary log, never silently rewritten — #1452 brief):
- ``://`` lines → ``normalize_url``: accepted URLs yield the url key, and
  a domain key from the host unless the host is an IP literal (one-key
  row). ftp:// credential lines and over-long / control-char URLs are
  url-rejects, counted per scheme.
- bare hex tokens of length 32/40/64/128 (md5/sha256-shaped) → dropped
  and counted (``key_types`` declares no hash face).
- other non-URL lines → path-like lines (contain ``/``) dropped; bare
  tokens go through ``normalize_domain`` and are kept or counted as
  rejects.

No timestamps upstream → no ``first_seen`` / ``last_seen`` (no decay,
pure-list precedent voipbl). No per-row category → no
``native_categories``. ``ip_rows=False`` + ``has_keys=True`` (the
``__init_subclass__`` guard requires the pair); ``infra_noise_filter``
stays at the new-source default ``True`` — inert here (no IP rows to
filter), declared explicitly per #531.

Freshness: the file carries no internal timestamp, so the freshness gate
rests on publisher liveness (daily auto-commits) plus a next-day content
comparison to be appended after kickoff (2026-12-19 sample: 104,996 lines,
see PR body; 补法 documented there).
"""
import ipaddress
import itertools
import logging
from collections import Counter
from urllib.parse import urlparse

from .._evidence import Evidence
from .._keys import normalize_domain, normalize_hash, normalize_url
from .._source_base import Source

logger = logging.getLogger(__name__)


class PhishingDatabaseSource(Source):
    name = "phishing_database"
    # #1622 数据许可声明;#1651 复核原文(2026-12-21,核对人 = #1651 实现者):
    # GitHub license API repos/mitchellkrogza/Phishing.Database/license →
    # "MIT License"(LICENSE 文件 https://github.com/mitchellkrogza/
    # Phishing.Database/blob/HEAD/LICENSE;#1622 期 README 口径一致)。
    data_license = "MIT"
    attribution = {"name": "Phishing.Database", "url": "https://github.com/mitchellkrogza/Phishing.Database"}
    category = "threat"
    url = ("https://raw.githubusercontent.com/mitchellkrogza/"
           "Phishing.Database/master/phishing-links-ACTIVE.txt")
    filename = "phishing_database.txt"
    fields = ("is_malicious",)
    classification_type = "phishing"
    verdict = "malicious"
    stale_days = 1                       # 仓日更(Update Feeds 自动提交)
    refresh_period_h = 24                # #1169:声明周期后一天只刷一次
    reliability = 0.5                    # 众包大面积、质量混杂(#1011 建议 0.4,
                                         # 但仓内硬线 r≥0.5(test_source_decls);
                                         # 0.5 = 地板,融合零权重(logit=0),键证据
                                         # 照收;四值等所有者点头,PR 列出这个差)
    provenance_tier = "B"                # B=社区(S21):社区众包上报汇总,非自家蜜罐
    honeypot_methodology = False         # 社区提交,非蜜罐采集
    has_keys = True
    ip_rows = False                      # 只键源(#1452;接入关评不了,PR 写明)
    # #1371(decisions.md D2):url 键收下才派生域名键(P2-1 评审,宁少算);
    # 哈希形行按归一函数结果计数丢弃,不声明哈希面。
    key_types = ("domain", "url")
    # 无同家第二面(Phishing.Database 只有这一个源进池):SAME_OPERATOR_META
    # 无需登记;#1059 契约——单源出版方 publisher 只能写源名自身,故与 name
    # 同值(显式声明,不靠缺省)。
    publisher = "phishing_database"
    authoritative_for = ()
    infra_noise_filter = True            # #531 新源显式声明;无 IP 行,实际惰性

    def validate_content(self, lines: "FileLines") -> str | None:
        """#1281 形状守卫:活体探针 = 至少一行以 http:// 或 https:// 开头
        (本源无表头、无列,首行就是数据)。先自判、最后 ``super()``,
        理由同 voipbl / netapi_domains:测试钉的是本源理由串。"""
        # 惰性取前若干行(#1472 评审 P2-2;#1865 第③步 A3 起行序列由
        # FileLines 分块读,连整读也去掉——65 MB 原始件不再进内存):
        # islice(lines, 65) 只消费前 65 行,探测窗口同 _jsonl.has_row
        # 的「前若干行」口径,不建全量行列表。
        for line in itertools.islice(lines, 65):
            line = line.strip()
            if line.startswith("http://") or line.startswith("https://"):
                break
        else:
            return (f"phishing_database: no http(s) URL line found "
                    "(likely a 200-OK error page; existing data file kept)")
        return super().validate_content(lines)

    def harvest(self):
        """No IP rows (#1452): this source only carries url/domain keys.
        Evidence reaches the query path exclusively through
        ``harvest_keys()`` — see there."""
        return iter(())

    def _evidence(self) -> Evidence:
        """一行 → Evidence(唯一定义点;url 键与派生域名键共用同一份)。
        名单无逐行类别 → 不写 native_categories;无时间戳 → 不写
        first_seen / last_seen(不衰减,voipbl 同款);不写 extra
        (to_dict 丢空值),不产 extra.native_type(死约定)。"""
        return Evidence(
            classification_type=self.classification_type,
            verdict=self.verdict,
            reliability=self.reliability,
        )

    def harvest_keys(self):
        """逐行产 (规范键, Evidence),流式单遍(十万行级,不整读内存)。
        三分档(#1452 任务书):网址 + 主机两个键 / 只出一个键(IP 字面量
        主机)/ 丢弃(按归一函数结果计数:ftp 等非 http(s) scheme、坏主机、
        哈希形 token、路径形行、裸标签归一失败)。域名键只在 URL 键被收下
        时派生(urlhaus P2-1 评审同款,宁少算)。坏行只计数不抛——收集证据
        索引先于 IP 重建跑,这里一抛整轮刷新跟着失败。跑完发一条聚合 INFO
        (行数 / 接受行 / 两键行 / 单键行 / 拒绝行 / 前三名原因)。"""
        reasons: Counter[str] = Counter()
        rows = accepted_rows = two_key_rows = one_key_rows = 0
        with open(self._path, "r", encoding="utf-8") as f:
            for raw in f:
                line = raw.strip()
                if not line:
                    continue
                rows += 1
                ev = None                # 证据每行最多建一次(懒建)
                if "://" in line:
                    scheme = line.split("://", 1)[0].lower()
                    url_key = normalize_url(line)
                    if url_key is None:
                        reasons[f"url-rejected:{scheme or 'empty'}"] += 1
                        continue
                    ev = self._evidence()
                    yield url_key, ev
                    accepted_rows += 1
                    try:
                        host = urlparse(line).hostname
                    except ValueError:
                        host = None
                    if host is not None:
                        try:
                            ipaddress.ip_address(host)
                        except ValueError:
                            domain_key = normalize_domain(host)
                            if domain_key is not None:
                                yield domain_key, ev      # 同一份证据
                                two_key_rows += 1
                            else:
                                reasons["domain-rejected"] += 1
                                one_key_rows += 1
                        else:
                            one_key_rows += 1             # IP 字面量主机
                    else:
                        one_key_rows += 1                 # 无主机(URL 裸形)
                    continue
                if "/" in line:
                    reasons["path-like"] += 1
                    continue
                if normalize_hash(line) is not None:
                    # key_types 不含 hash:md5/sha256 形 token 计数丢弃
                    reasons["hash-shape"] += 1
                    continue
                domain_key = normalize_domain(line)
                if domain_key is None:
                    reasons["bare-rejected"] += 1
                    continue
                yield domain_key, self._evidence()
                accepted_rows += 1
                one_key_rows += 1
        logger.info(
            "phishing_database keys harvest: rows=%d accepted_rows=%d "
            "two_key_rows=%d one_key_rows=%d rejected_rows=%d top=%s",
            rows, accepted_rows, two_key_rows, one_key_rows,
            rows - accepted_rows,
            ", ".join(f"{k}={v}" for k, v in reasons.most_common(3)) or "-")
