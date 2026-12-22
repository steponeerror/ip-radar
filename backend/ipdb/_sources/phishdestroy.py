"""PhishDestroy community blocklist — Source subclass (plain domain list,
domain rows only; #1454, Part of #1431 wave 2).

PhishDestroy (phishdestroy.io) publishes a community-curated phishing
blocklist, one entry per line, refreshed daily (dataset page: "Updated
Daily"; repo pushes observed 2026-12-18). No key. Data license CC0 1.0
(dataset page verbatim: "License: Released under CC0 1.0 Universal — no
restrictions, no attribution required.") — no attribution table entry, the
manual's source table row carries the CC0 note.

Full-file shape (2026-12-19, upstream push 14:52Z, 27,870,702 bytes,
1,231,006 non-empty lines, md5 1ce1283e097b79f793bf6bc103b01b58): zero
byte-identical duplicates, 13,686 rows (1.11%) are ``host/path`` forms,
110 rows carry ``@`` only inside the path/query part, 2 rows carry
``://`` only inside the path/query part, no bare ``host:port`` rows, no
IP-literal hosts, no non-ASCII names in this snapshot (the guards below
still handle them — the feed is community-fed and the shape is not
contractual).

Row shape → disposition (brief-phishdestroy table, one definition point in
``harvest_keys``): a bare domain (case folded / trailing dot stripped by
``normalize_domain``) lands as a domain key; a ``host/path`` row (or a
scheme / port form, should one appear) contributes its host part and the
verbatim original line rides in ``extra["listed_as"]``; an IP-literal
host is skipped and counted ``ip-literal-host`` (a domain-key store has
no place for it; 宁少算); anything ``normalize_domain`` rejects counts
``domain-rejected``; blank and ``#`` lines count ``blank`` / ``comment``;
byte-identical duplicates keep one record and count ``duplicate-line``
(same-row dedupe only — distinct rows resolving to the same normalized
domain stay separate evidence records, the no-pre-merge design).

No per-row timestamps upstream → ``first_seen`` / ``last_seen`` stay unset
and evidence does not decay (factor 1.0); the file mtime is NOT passed off
as a first-seen. No native categories, no tags — upstream provides none
and none are invented.

This source has NO IP rows: ``ip_rows=False`` + ``has_keys=True`` (the
``__init_subclass__`` guard requires the pair). ``harvest()`` yields
nothing — evidence reaches the query path exclusively through
``harvest_keys()``.
"""
import ipaddress
import logging
from collections import Counter

from .._evidence import Evidence
from .._keys import normalize_domain
from .._source_base import Source

logger = logging.getLogger(__name__)


class PhishdestroySource(Source):
    name = "phishdestroy"
    # #1622 数据许可声明(dataset 页逐字:「Released under CC0 1.0 Universal」(模块头注,2026-12-18))
    data_license = "CC0-1.0"
    attribution = {"name": "PhishDestroy", "url": "https://github.com/phishdestroy/destroylist"}
    category = "threat"
    # raw.githubusercontent.com 直连在开发机间歇 reset(2026-12-19 实测
    # rc=35 连发;全档当日经演示站中转取得);基类重试循环天然覆盖瞬时
    # reset,备选通道(jsDelivr 单文件有体积上限,本档 27 MB 超限)写进
    # PR 正文,不改 url。
    url = ("https://raw.githubusercontent.com/phishdestroy/destroylist"
           "/main/community/blocklist.txt")
    filename = "phishdestroy.txt"
    fields = ("is_malicious",)
    classification_type = "phishing"
    verdict = "malicious"               # 整源一类(netapi_domains 同款类属性写法)
    stale_days = 1                      # dataset 页「Updated Daily」;2 = 48h 刷新
    # #1169:上游每日更新,声明刷新周期后一天只刷一次
    refresh_period_h = 24
    reliability = 0.5                   # 档案值(社区 + 自动混合,txt 面看不到逐条
                                        # 核验);0.5 = 系数 0 不计票(_logodds),
                                        # 等所有者点头
    has_keys = True
    ip_rows = False                     # 纯域名键源,#1454
    key_types = ("domain",)
    authoritative_for = ()
    provenance_tier = "B"               # 社区(wave2 共用任务书 §10;phishing 类
                                        # 域名清单,非第一手观测)
    honeypot_methodology = False        # 上游未声明蜜罐方法学
    # #531 契约:显式声明。无 IP 行 → 门对 IP 证据生效,此处无物可滤、
    # 也交不出「∩ curated = 0」读数;与同形态先例 netapi_domains /
    # ut1_ddos(无 IP 行显式 False)一致(评审 P2-3,2026-12-20;原按
    # wave2 任务书写 True,统一口径待人裁)。
    infra_noise_filter = False
    # 无同一家第二面 → 不声明 publisher(SOURCE_PUBLISHERS 缺省落源名),
    # SAME_OPERATOR_META 无本源条目(PR 正文写「无」)。

    def validate_content(self, lines: "FileLines") -> str | None:
        """#1164 形状守卫 + 缩水守卫(#1454;ransomware_live 先例):
        ①活性探针 = 第一条非空行取主机后能过 ``normalize_domain``,不过
        拒(``no record-shaped line``;空白体 / HTML 也落这条,自判先于
        ``super()``,netapi_domains 同序);②过了探针再查缩水守卫 = 盘上
        有旧文件且 新字节数 < 旧字节数 × 20% → 拒收(阈值 0.2:本源日更
        重建、「指标只增不减」的 ransomware_live 前提不成立——同一天实测
        14,078,200 → 27,870,702 字节、比值 0.505,0.5 阈会永久拒收合法
        回落;评审 P2-1,2026-12-20);最后 ``super()`` 收口(#1164 契约
        顺序:探针 → 源守卫 → 基底)。探针逐行惰性读(#1865 第③步 A3
        起,行序列由调用方给、分块读连整读也去掉;历史:评审 P3-1,
        2026-12-20,曾由 splitlines 改 StringIO 迭代,不物化 123 万行
        列表)。"""
        shaped = False
        for line in lines:
            line = line.strip()
            if not line or line.startswith("#"):
                continue
            shaped = normalize_domain(self._host_of(line)) is not None
            break
        if not shaped:
            # 空白体 / HTML / 首条非空行不成形状都落这条(自判先于
            # super(),netapi_domains 同序;真正的空白体文案由 super()
            # 兜底的合同只属于「探针过了再查空白」,本源探针在先)。
            return f"{self.name}: no record-shaped line in response"
        old = self._path.stat().st_size if self._path.exists() else 0
        if old and lines.size * 5 < old:
            # 缩水守卫(阈值 0.2,评审 P2-1:日更重建源不是「只增不减」,
            # 同日实测翻倍后回落不该被永久拒):形状对但体量蒸发八成以上
            # = 上游坏了,不是「变好了」。误拒解脱 = 删盘上旧原始文件,
            # 下一轮刷新自动重建(证据无时间戳不衰减,旧文件无留任理由)。
            # #1865 第③步 A3:量纲从字符数改为字节数(D2,裁决 R1 路 A
            # 接受)——旧口径 len(text) 按字符数,非 ASCII 正文时偏小、
            # 更易拒;新口径 lines.size = 文件字节数,与守卫日志口径
            # 「bytes」一致(实测镜像 0 非 ASCII 行,真实数据等价)。
            return (f"{self.name}: content shrink guard: {lines.size} bytes "
                    f"vs existing {old} — refusing to replace "
                    f"(suspected truncated / broken upstream)")
        return super().validate_content(lines)

    @staticmethod
    def _host_of(line: str) -> str:
        """行 → 主机部分(唯一定义点):剥 scheme、取第一个「/」之前、
        剥端口。路径 / query 里的 ``@`` ``:`` 不碰(实测 110 + 2 行全在
        路径侧);IP 字面量主机不在这里拦,由调用方计数区分。"""
        host = line
        if "://" in host:                    # 仅当 scheme 在行头语义上成立才
            head, _, rest = host.partition("://")
            if "/" not in head:              # 会剥到;query 里夹的 ://(实测
                host = rest                  # 2 行)不剥,保持 listed_as 原样
        host = host.split("/", 1)[0]
        host = host.split(":", 1)[0]
        return host

    def harvest(self):
        """No IP rows: this source only carries domain keys (ip_rows=False,
        #1454). Evidence reaches the query path exclusively through
        ``harvest_keys()`` — see there."""
        return iter(())

    def harvest_keys(self):
        """每行产 (规范域名, Evidence),一行一个库键(逐字节相同的重复行
        只留一条,见模块 docstring;不同行归一到同域名的照存,不预合并)。
        坏行一律计数跳过、不抛异常 —— 收集证据索引先于 IP 重建跑
        (_strkeys.rebuild_with_keys),这里一抛整轮刷新跟着失败。
        文件按 errors="replace" 打开(评审 P2-2:社区投稿形状不是契约,
        一个非 UTF-8 字节不该让整轮刷新失败;坏字节行交
        ``normalize_domain`` 拒收计数)。
        跑完发一条聚合 INFO(行数 / 接受 / 拒绝 / 前三名原因),
        netapi_domains / threatfox 同款。"""
        reasons: Counter[str] = Counter()
        seen: set[str] = set()
        rows = accepted = 0
        with open(self._path, "r", encoding="utf-8", errors="replace") as f:
            for line in f:
                line = line.strip()
                if not line:
                    reasons["blank"] += 1
                    continue
                if line.startswith("#"):
                    reasons["comment"] += 1
                    continue
                rows += 1
                if line in seen:
                    reasons["duplicate-line"] += 1
                    continue
                seen.add(line)
                host = self._host_of(line)
                if host != line:
                    # 行被改写过(带路径 / scheme / 端口):原串整行留
                    # extra.listed_as,路径不丢(不猜 scheme 拼网址键,
                    # wave2 待人裁 #13 推荐落法)
                    listed_as = line
                else:
                    listed_as = None
                try:
                    ipaddress.ip_address(host)
                    reasons["ip-literal-host"] += 1
                    continue
                except ValueError:
                    pass
                domain = normalize_domain(host)
                if domain is None:
                    reasons["domain-rejected"] += 1
                    continue
                accepted += 1
                yield domain, Evidence(
                    classification_type=self.classification_type,
                    verdict=self.verdict,
                    first_seen=None,         # 上游无时间戳 → 不衰减
                    last_seen=None,
                    native_categories=[],    # 上游没给类别,不造(#1454 任务书)
                    tags=[],
                    extra={"listed_as": listed_as} if listed_as else {},
                )
        logger.info(
            "phishdestroy keys harvest: rows=%d accepted=%d rejected=%d "
            "top=%s", rows, accepted, rows - accepted,
            ", ".join(f"{k}={v}" for k, v in reasons.most_common(3)) or "-")
