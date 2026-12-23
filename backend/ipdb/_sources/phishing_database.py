"""Phishing.Database — Source subclass (keyed-only URL feed, one URL per
line; #1452).

Phishing-Database org's community-crowdsourced phishing list (founded by
mitchellkrogza / funilrys in 2018; the repo moved orgs on 2026-12-21 —
#1894). This source consumes ONLY the URL face (#1431 first wave): the
companion domains face is not loaded separately — the follow-up
measurement (2026-12-19, docs-repo dossier) found the domain face
overlaps the URL file's hosts at 99.8%, so each URL row yields TWO query
objects (the canonical URL key plus a domain key derived from its host,
sharing one evidence — urlhaus precedent, 宁少算: the domain key is only
derived when the URL key is accepted).

#1894 换址记录(2026-12-23):上游仓库 2026-12-21 迁到 Phishing-Database
org 并重构布局,旧单文件 phishing-links-ACTIVE.txt 删除(raw 对跨 org
迁移不跟 301,旧 URL 直接 404,自 2026-12-21 起零成功下载)。新布局:
ACTIVE 清单放进目录 ``phishing-links-ACTIVE/``,拆成编号分片
``phishing-links-ACTIVE1.txt``、``ACTIVE2.txt``…(目录另有
``.manifest.txt`` 列分片名;上游 README「File Sources」节原文:"The links
below will direct you to the latest data files for this project." 表内
还提供 phish.co.za 官方镜像单文件)。本源逐分片顺序拉取到首个 404 为止
(上限 _MAX_CHUNKS),合并去重后落单个原始件(filename 不变,rebuild 与
harvest_keys 的单文件契约零改动)。行数对照:旧单文件 2026-12-19 采样
104,996 行;新分片 2026-12-23 实拉 ACTIVE1 = 60,665 行——差额不是拆到
别处,是上游 PyFunceble 复测后把下线链接移去 INACTIVE 面(同日
phishing-links-INACTIVE/ 也有自己的分片),按线 triage 属上游口径变化,
不挡换址。

License: MIT (README License section, fetched verbatim 2026-12-19;
corrects #1011's "CC BY 4.0 (unverified)"). MIT requires no attribution,
so this source has no CSV/STIX attribution entry — the manual appendix
row carries the provider link. #1894 换址复核(2026-12-23):GitHub
license API repos/Phishing-Database/Phishing.Database/license → spdx
"MIT" 不变,README License 节逐字 "MIT License / Copyright (c) 2018-2025
Mitchell Krog - @mitchellkrogza / Copyright (c) 2018-2025 Nissar
Chababy - @funilrys"——org 迁移未带来许可变化。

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
import os
import urllib.error
from collections import Counter
from urllib.parse import urlparse

from .._evidence import Evidence
from .._keys import normalize_domain, normalize_hash, normalize_url
from .._source_base import DEFAULT_USER_AGENT, Source
from ._download import download_file, redact_url
from ._retry import with_retries
from ._textlines import FileLines

logger = logging.getLogger(__name__)

# #1894 换址(2026-12-23):上游 ACTIVE 清单目录与分片命名(见模块
# docstring);分片上限防上游异常无限循环(现网只有 ACTIVE1 一个分片,
# 上游 README 分片是「清单大时拆档」的形态,16 已远超现量)。
_LINKS_DIR = ("https://raw.githubusercontent.com/Phishing-Database/"
              "Phishing.Database/master/phishing-links-ACTIVE")
_MAX_CHUNKS = 16


class PhishingDatabaseSource(Source):
    name = "phishing_database"
    # #1622 数据许可声明;#1651 复核原文(2026-12-21,核对人 = #1651 实现者);
    # #1894 换址复核(2026-12-23):GitHub license API repos/Phishing-Database/
    # Phishing.Database/license → spdx "MIT" 不变(README License 节逐字见
    # 模块 docstring 换址记录;org 迁移未带来许可变化)。
    data_license = "MIT"
    attribution = {"name": "Phishing.Database", "url": "https://github.com/Phishing-Database/Phishing.Database"}
    category = "threat"
    # #1894:url 指首个分片(声明面:download_host 派生、日志脱敏、源表
    # 展示都吃它);实际下载在覆写的 download() 里逐分片拉。
    url = ("https://raw.githubusercontent.com/Phishing-Database/"
           "Phishing.Database/master/phishing-links-ACTIVE/"
           "phishing-links-ACTIVE1.txt")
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

    def download(self, token=None) -> None:
        """#1894(2026-12-23):逐分片拉取 + 合并去重 + 内容守卫 + 原子落地。

        上游 ACTIVE 清单拆成 ``phishing-links-ACTIVE<N>.txt`` 编号分片
        (见模块 docstring 换址记录)。从 1 号顺序拉到首个 404 为止
        (上限 _MAX_CHUNKS;404 是 urllib 的确定性 4xx,with_retries 不
        重试,直接进这里当分片终点)。1 号分片就 404 = 布局又变了,按
        内容守卫同款契约抛 RuntimeError、旧原始件一字不动。分片间逐行
        去重(证据索引不去重——test_duplicate_rows_are_separate_evidence
        钉死——重复行会翻倍计证据;宁少算)。合并件先过 validate_content
        再 os.replace,旧文件契约与基类 download 一致:任何拒绝都保旧。
        每个分片的行数记一条 INFO(任务书要求「记每个文件的行数」)。
        """
        self._data_dir.mkdir(parents=True, exist_ok=True)
        merged = self._path.with_name(self._path.name + ".dl")
        chunks: list[str] = []       # 已落盘分片 scratch 路径
        try:
            for i in range(1, _MAX_CHUNKS + 1):
                chunk_url = f"{_LINKS_DIR}/phishing-links-ACTIVE{i}.txt"
                scratch = merged.with_name(f"{merged.name}.c{i}")
                try:
                    with_retries(
                        lambda u=chunk_url, s=scratch: download_file(
                            u, s, token=token, timeout=120,
                            headers={"User-Agent": DEFAULT_USER_AGENT}),
                        what=f"{self.name}:chunk{i}", token=token, log=logger)
                except urllib.error.HTTPError as e:
                    scratch.unlink(missing_ok=True)
                    if e.code == 404 and i > 1:
                        break            # 编号分片耗尽 = 正常收尾
                    if e.code == 404:
                        raise RuntimeError(
                            f"phishing_database: first chunk 404 "
                            f"({redact_url(chunk_url)}); upstream layout "
                            "changed again? existing data file kept")
                    raise
                chunks.append(str(scratch))
            if not chunks:
                raise RuntimeError(
                    "phishing_database: no chunks downloaded; "
                    "existing data file kept")
            seen: set[str] = set()
            total_rows = 0
            with open(merged, "w", encoding="utf-8", newline="\n") as out:
                for c in chunks:
                    n = 0
                    with open(c, "r", encoding="utf-8", errors="replace") as f:
                        for raw in f:
                            line = raw.strip()
                            if not line or line in seen:
                                continue
                            seen.add(line)
                            out.write(line + "\n")
                            n += 1
                    total_rows += n
                    logger.info("phishing_database chunk %s: %d unique rows "
                                "(cumulative %d)", os.path.basename(c), n,
                                total_rows)
            lines = FileLines(merged)
            reason = self.validate_content(lines)
            if reason is not None:
                logger.warning(
                    "content guard rejected download for %s (%d bytes): %s",
                    self.name, lines.size, reason)
                raise RuntimeError(
                    f"{reason} from {redact_url(self.url)}")
            os.replace(str(merged), str(self._path))
            logger.info("phishing_database: %d chunk(s) merged, %d unique "
                        "rows", len(chunks), total_rows)
        finally:
            merged.unlink(missing_ok=True)
            for i in range(1, _MAX_CHUNKS + 1):
                (self._data_dir / f"{self.filename}.dl.c{i}").unlink(
                    missing_ok=True)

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
