"""LOLDrivers feed — Source subclass (CSV, hash-only keyed source, #1451).

magicsword-io/LOLDrivers publishes a curated catalog of Windows drivers
with known-vulnerable / malicious sample hashes
(https://www.loldrivers.io/api/drivers.csv; repo mirror of the site,
Apache-2.0, named curators + per-entry research links). Sample 2026-12-19:
md5 d31d79a5a48aeb45440633b5593ae741, 720 data rows, 29 columns.

Key face (#1451 工单「决定」段): only the three sample-hash columns
``KnownVulnerableSamples_MD5/SHA1/SHA256`` become keys — one hash one key,
all keys of a row share one evidence record (multi-hash cells are
comma-separated upstream). The Authentihash columns are NOT keys (not the
accused sample itself). This source has NO IP rows: ``ip_rows=False`` +
``has_keys=True``; ``harvest()`` yields nothing.

Category mapping (owner sign-off pending, #1451 PR):
``malicious`` → malware / malicious;``vulnerable driver`` →
vulnerable-system / suspicious(词表里最接近的现成词,工单建议)。实测
2026-12-19 取值就这两个(125 / 595 行),未见过取值整行跳过并计数
(宁少算,不落 other —— netapi_domains 同判例)。

Signer columns ``KnownVulnerableSamples_Publisher/_Company`` ride in
``extra`` when non-empty(档案要求的零源属性格;2026-12-19 样本三列
全空,通道保留待上游回填)。``Created``(YYYY-MM-DD)是条目创建日期,
作 ``first_seen`` 原样入库。

``stale_days = 7``:repo 2026-12-18 仍在推(档案 pushed_at;条目级
``Created`` 最新 2026-12-14)。
"""
import ast
import csv
import logging
from collections import Counter

from .._source_base import Source
from .._evidence import Evidence
from .._classification import normalize
from .._keys import normalize_hash

logger = logging.getLogger(__name__)

# Category 原文 → (classification_type, verdict)。实测闭集
# {malicious, vulnerable driver}(2026-12-19,720 行);键全小写,
# normalize() 查表前自小写。「vulnerable driver → vulnerable-system /
# suspicious」是工单建议,等所有者在 PR 点头。
LOLDRIVERS_MAP = {
    "malicious": "malware",
    "vulnerable driver": "vulnerable-system",
}

LOLDRIVERS_VERDICTS = {
    "malicious": "malicious",
    "vulnerable driver": "suspicious",
}

# 列名 → normalize_hash 声明算法前缀(前缀与值长度互证:声明 sha256、
# 值 32 位是矛盾声明,宁少算 —— ransomware_live / threatfox 同规)。
_HASH_COLUMNS = {
    "KnownVulnerableSamples_MD5": "md5",
    "KnownVulnerableSamples_SHA1": "sha1",
    "KnownVulnerableSamples_SHA256": "sha256",
}


class LOLDriversSource(Source):
    """LOLDrivers 已知漏洞 / 恶意驱动样本哈希源(纯键,无 IP 行,#1451)。"""

    name = "loldrivers"
    # #1622/#1741 数据许可声明(Q26 第二组,2026-12-21 所有者裁「加」):宽松许可,
    # 注意 NOTICE 义务。证据:gh api repos/magicsword-io/LOLDrivers
    # license = Apache-2.0(查证 2026-12-21,见 facts-1741-licenses.md)
    data_license = "Apache-2.0"
    attribution = {"name": "LOLDrivers", "url": "https://www.loldrivers.io"}
    category = "threat"
    fields = ("is_malicious",)
    classification_type = "malware"     # 类级缺省,逐行覆盖
    verdict = "malicious"
    url = "https://www.loldrivers.io/api/drivers.csv"
    filename = "loldrivers.csv"
    stale_days = 7                      # 仓连续更新(pushed_at 2026-12-18)
    # 档案建议 0.85(具名策展人 + 每条研究链接 + Verified 列;LOLBAS 生态
    # 同类项目口碑好)——声明值无排序含义(#544),等所有者点头。
    reliability = 0.85
    infra_noise_filter = True           # #531 契约:新威胁源显式声明
    has_keys = True
    key_types = ("hash",)               # 只产哈希键(工单「键面:只有哈希」)
    ip_rows = False                     # 纯键源:接入关独占率探针评不了
    provenance_tier = "A"               # 项目自采策展目录,非聚合
                                        # (ransomware_live 同档;待人裁)
    honeypot_methodology = False        # 社区策展目录,非蜜罐采集
    authoritative_for = ()
    # publisher 不声明:registry 对单成员发布方组 fail-loud(#1451 实证
    # RuntimeError)——magicsword-io 在池内没有第二面,「无」由缺省
    # (publisher 回落源名)表达,SAME_OPERATOR_META 无条目(PR 写明)。

    def validate_content(self, text: str) -> str | None:
        """#1281 形状守卫(200-OK 错误页拒交;netapi_domains 同形):表头
        探针 = 首行同时含 ``Category`` 与 ``KnownVulnerableSamples_SHA256``
        两列名。先自判、最后 ``super()``(测试钉本源理由串,HTML 体不落
        基类的 "HTML error page")。"""
        head = text.split("\n", 1)[0] if text else ""
        if not ("Category" in head
                and "KnownVulnerableSamples_SHA256" in head):
            return (f"{self.name}: no drivers.csv header in response "
                    "(likely a 200-OK error page; existing data file kept)")
        return super().validate_content(text)

    def harvest(self):
        """No IP rows: this source only carries hash keys (ip_rows=False,
        #1451). Evidence reaches the query path exclusively through
        ``harvest_keys()`` — see there."""
        return iter(())

    def _row_evidence(self, row: dict, category: str) -> Evidence:
        """一行 → Evidence(categories / verdict / tags / extra 的唯一定义点;
        一行的全部哈希键共用这一份,harvest_keys 只建一次)。``Created``
        原样入库(YYYY-MM-DD,parse_ts 按当天零点算);签名者 / 研究出处
        非空才进 extra(上游今天全空,通道保留)。"""
        extra: dict = {"driver_id": (row.get("Id") or "").strip()}
        mitre = (row.get("MitreID") or "").strip()
        if mitre:
            extra["mitre_id"] = mitre
        pub = (row.get("KnownVulnerableSamples_Publisher") or "").strip()
        if pub:
            # 名字用 signer_publisher 而非 publisher:全仓 publisher 一律
            # 指情报源发布方,详情里并排易读错(#1451 评审 P3;改名前 rg
            # 全仓确认无 extra.publisher 读点)。
            extra["signer_publisher"] = pub
        company = (row.get("KnownVulnerableSamples_Company") or "").strip()
        if company:
            extra["company"] = company
        research = (row.get("Resources") or "").strip()
        if research:
            # 上游 Resources 列原文是 Python 列表字面量的字符串(如
            # "['https://…', '', 'Internal Research']"):解成列表、去空
            # 串;解不开(非列表字面量)退回原字符串(#1451 评审 P2-3)。
            links: list[str] | None = None
            try:
                parsed = ast.literal_eval(research)
                if isinstance(parsed, (list, tuple)):
                    links = [s.strip() for s in parsed
                             if isinstance(s, str) and s.strip()]
            except (ValueError, SyntaxError, MemoryError):
                links = None
            extra["research"] = links if links else research
        verified = (row.get("Verified") or "").strip().lower()
        if verified:
            # 逐行 Verified 列(TRUE/FALSE;样本 636/83/1)进 extra:
            # 「未核实」的行在证据里要能和已核实区分(#1451 评审 P2-3,
            # reliability 0.85 的理由之一)。
            extra["verified"] = verified == "true"
        return Evidence(
            classification_type=normalize(category, LOLDRIVERS_MAP),
            verdict=LOLDRIVERS_VERDICTS[category],
            first_seen=(row.get("Created") or "").strip() or None,
            native_categories=[category],
            tags=[t.strip() for t in [(row.get("Tags") or "").strip()] if t],
            extra=extra,
        )

    def harvest_keys(self):
        """每行产若干 (规范哈希键, Evidence):三列各按声明算法前缀过
        ``normalize_hash``(前缀与长度互证),格内逗号拆分(2026-12-19
        实测唯一分隔符)。坏行(短行 / 未知 Category / 算法长度矛盾 /
        三列全空)计数跳过、不抛异常 —— 收集证据索引先于 IP 重建跑
        (_strkeys.rebuild_with_keys),这里一抛整轮刷新跟着失败。跑完发
        一条聚合 INFO(行数 / 接受 / 拒绝 / 前三名原因),threatfox /
        netapi_domains 同款。"""
        reasons: Counter[str] = Counter()
        rows = accepted = 0
        with open(self._path, "r", encoding="utf-8", newline="") as f:
            for row in csv.DictReader(f):
                rows += 1
                # 短行守卫:DictReader 把缺列填 None、多列挂 restkey
                # None——两者都算短行,计数跳过不抛(stage_keys 先于 IP
                # 重建,异常上抛会带掉整轮 IP 刷新)。
                if None in row or any(
                        row.get(c) is None for c in _HASH_COLUMNS) \
                        or row.get("Category") is None:
                    reasons["short-row"] += 1
                    continue
                category = row["Category"].strip()
                if category not in LOLDRIVERS_MAP:
                    # 没见过的 Category:整行跳过计数(宁少算,不落 other)
                    reasons[f"category:{category or 'empty'}"] += 1
                    continue
                keys: list[str] = []
                had_value = False
                row_mismatch = False
                for col, algo in _HASH_COLUMNS.items():
                    for part in row[col].split(","):
                        part = part.strip()
                        if not part:
                            continue
                        had_value = True
                        canonical = normalize_hash(f"{algo}:{part}")
                        if canonical is None:
                            row_mismatch = True
                            continue
                        keys.append(canonical)
                # hash-algo-mismatch 按行记、不按哈希记:其余原因桶都是
                # 行级,口径统一(#1451 评审 P3);只记仍被收的行(部分
                # 不符、行内还有别的哈希);整行全对不上的拒行另记行级
                # 原因 hash-algo-mismatch-row,不与 no-hash 混。
                if not keys:
                    if row_mismatch:
                        reasons["hash-algo-mismatch-row"] += 1
                    elif not had_value:
                        reasons["no-hash"] += 1
                    continue
                if row_mismatch:
                    reasons["hash-algo-mismatch"] += 1
                # 格内同一哈希写两遍只收一次(保序去重,#1451 评审
                # P1-2):上游一格里同一文件的多张签名各列一次,不去重
                # 会重复入库、查键时同一条证据回多遍。跨行的同一哈希是
                # 不同证据,各占一键,不去(实测样本:行内重复 12 对,
                # 跨行 255 对,后者是真实的一哈希多证据)。
                keys = list(dict.fromkeys(keys))
                accepted += 1
                evidence = self._row_evidence(row, category)
                for key in keys:
                    yield key, evidence
        logger.info(
            "loldrivers keys harvest: rows=%d accepted=%d rejected=%d top=%s",
            rows, accepted, rows - accepted,
            ", ".join(f"{k}={v}" for k, v in reasons.most_common(3)) or "-")
