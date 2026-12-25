"""Validin phish feed — Mikhail Kasimov 的钓鱼域名清单(#1804,
Source 子类,纯域名键源;ip_rows=False + has_keys=True)。

Mikhail Kasimov(个人研究者,用 Validin 威胁情报平台做发现)在
GitHub 发布的 phish 域名 feed,一个主 feed 文件(validin-phish-feed.txt)
外加 19+ 个分面文件;本源只接主 feed(分面文件是 DNS 记录上下文面,
已裁不收、不立项:所有者 2026-12-23,rulings-add-sources-20261223
Q13)。更新节奏 = 突发批量(清单文件自身 100 次提交——可能是 gh
api 单页上限;161 天只是这 100 次里的批间最长——
2024-12-16..2026-10-13,gh api commits?path 实测 2026-12-22、
2026-12-23 复核:间隔中位数 0.1 天 = 批内日更,90/99 个间隔
≤14 天,批间静默最长 161 天,末次 2026-10-13 起静默 71 天
(2026-12-23 读数);仓级 pushed_at 2026-12-20 属别的文件,不作数——
SOURCE-ADMISSION §1.3 新鲜度看清单文件自身)。隔天两次抓取比对
未做(软线)。hagezi / IPFire DBL 已在消费——README「Third-party
usage/integrations」原文)。Data license **MIT**(仓 LICENSE 逐字:「MIT License /
Copyright (c) 2024 Mikhail Kasimov」,2026-12-22 gh api license
spdx_id=MIT 复核;边界:平台方 Validin 对「经平台发现的域名清单」
本身无独立条款字据——按 #1791(许可只看直接上游)只记录在源注,
不拦收;PR 正文同步记录)。

Full-file shape(2026-12-22 gh api raw 全量实测:2,119,050 字节,
93,599 行,1,497 条 ``#`` 注释行——头部品牌块 + 1,480 条按块出现的
``# Reference:`` 出处行(一块域名后跟一条,非逐条;抽样前 70 条:
Validin 自家 18 条、第三方 52 条——x.com 研究者推文 / cert.gov.ua /
Unit42 / Qurium / VirusTotal 等),89,459 数据行,其中 1,434 行重复
(口径:stripped 后逐字节相同,聚合 harvest 计数);133 行含大写;
行形态横跨:裸域名(主体)、``host/path``、``http://IP/`` scheme+IP
字面量、IDN 非 ASCII 同形字(如 mētamask.net,``normalize_domain``
的 UTS-46 腿转 punycode 入键,#1001)、行尾空白)。

Row shape → disposition(唯一定义点在 ``harvest_keys``,phishdestroy
同款表,#1454 判例):裸域名(大小写折并 / 末尾点剥除 / punycode 由
``normalize_domain`` 完成)落域名键;``host/path`` 或 scheme / 端口
形态取主机部分,原串整行进 ``extra["listed_as"]``;IP 字面量主机
计数 ``ip-literal-host`` 跳过(域名键库没有它的位置,宁少算);
``normalize_domain`` 拒收计数 ``domain-rejected``;空白与 ``#`` 行计数
跳过;逐字节重复行只留一条计数 ``duplicate-line``(不同行归一到同一
域名的照存,不预合并)。

No per-row timestamps upstream → ``first_seen`` / ``last_seen`` stay
unset and evidence does not decay (factor 1.0);the file mtime is NOT
passed off as a first-seen. No native categories, no tags — upstream
provides none and none are invented.

This source has NO IP rows: ``ip_rows=False`` + ``has_keys=True``(the
``__init_subclass__`` guard requires the pair)。``harvest()`` yields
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


class ValidinPhishFeedSource(Source):
    name = "validin_phish_feed"
    # #1622/#1651 数据许可声明;仓 LICENSE 逐字(gh api 直取,2026-12-22,
    # 核对人 = #1804 实现者):「MIT License / Copyright (c) 2024
    # Mikhail Kasimov」(https://github.com/MikhailKasimov/validin-phish-feed
    # 的 LICENSE 文件)。平台方(Validin)对清单数据本身无独立条款字据
    # ——按 #1791 只记录,不拦收(PR 正文同步记录)。
    data_license = "MIT"
    attribution = {"name": "Mikhail Kasimov (Validin phish feed)",
                   "url": "https://github.com/MikhailKasimov/validin-phish-feed"}
    category = "threat"
    # raw.githubusercontent.com 直连在开发机间歇 reset(2026-12-22 实测
    # rc=35 连发,phishdestroy #1454 同款现象);基类重试循环天然覆盖
    # 瞬时 reset,备选通道(jsDelivr 单文件有体积上限,本档 2.1 MB 在
    # 限内可用)写进 PR 正文,不改 url。
    url = ("https://raw.githubusercontent.com/MikhailKasimov/validin-phish-feed"
           "/main/validin-phish-feed.txt")
    filename = "validin_phish_feed.txt"
    fields = ("is_malicious",)
    classification_type = "phishing"
    verdict = "malicious"               # 整源一类(phishdestroy 同款类属性写法)
    # stale_days=14 的真实含义 = 容忍连续 14 天下载失败(开发机到
    # raw.githubusercontent.com 间歇 reset 正是这种情形):过期线是
    # max(stale_days×86400, 2×refresh_period_h×3600),而 download_file
    # 每次成功重下都 os.replace 刷 mtime,静默期每天重下成功一次就不
    # 会标 stale——上游静默(末次 2026-10-13,读数 2026-12-22,已 70
    # 天)不由这个值承担;#1169 的逐日重刷由 refresh_period_h=24 承担
    # (便宜:静默期原样重下,缩水守卫不会误拒)。要不要调已裁:维持
    # 14(所有者 2026-12-23,rulings-add-sources-20261223 Q13)。
    stale_days = 14                     # 清单文件提交间隔实测(见上,gh api 2026-12-22)
    refresh_period_h = 24               # 逐日尝试重刷(#1169);上游静默期原样重下
    reliability = 0.6                   # 档案值(dossier 2026-12-21:个人研究者
                                        # 策展的来源混合、按块 Reference 出处纪律,无机构
                                        # 背书;phishing 面已有 7 源,本源按质量
                                        # 锚定位;四声明值已裁 0.6(所有者
                                        # 2026-12-23,rulings-add-sources-20261223 Q4))
    has_keys = True
    ip_rows = False                     # 纯域名键源,#1804
    key_types = ("domain",)             # 每行一个域名键(#1371 闭集)
    authoritative_for = ()
    # provenance_tier 已裁(所有者 2026-12-23,rulings-add-sources-20261223):
    # B 档。按 SOURCE-ADMISSION §1.4 判据(不是「个人 vs 机构」):B = 来源
    # 混合/转载方。实测形状 = 作者策展的来源混合:出处按块挂(1,480 条
    # Reference 对 89,459 数据行),抽样前 70 条里 Validin 自家 18 / 第三方
    # 52;部分块(如 Unit42 CSV)不按 §1.5 记转载——Q7 裁不声明「转载」
    # (疑似回声记一笔)。
    provenance_tier = "B"               # 已裁 B:作者策展的来源混合(出处按块;
                                        # README Contributing 逐字「A verifiable
                                        # source under a `# Reference:` header」)
    honeypot_methodology = False        # 非蜜罐:被动 DNS 历史发现
    # #531 契约:显式声明。无 IP 行 → 门对 IP 证据生效,此处无物可滤、
    # 也交不出「∩ curated = 0」读数;与同形态先例 netapi_domains /
    # phishdestroy(无 IP 行显式 False)一致。
    infra_noise_filter = False
    # 无同一家第二面 → 不声明 publisher(SOURCE_PUBLISHERS 缺省落源名)。

    def validate_content(self, lines: "FileLines") -> str | None:
        """#1164 形状守卫 + 缩水守卫(phishdestroy #1454 同款两关):
        ①活性探针 = 第一条非空非注释行取主机后能过 ``normalize_domain``,
        不过拒(``no record-shaped line``;空白体 / HTML 也落这条,自判
        先于 ``super()``);②过了探针再查缩水守卫 = 盘上有旧文件且
        新字节数 < 旧字节数 × 20% → 拒收(阈值 0.2:#1454 评审 P2-1——
        本源日更重建、「指标只增不减」前提不成立,合法回落不该被永久
        拒);最后 ``super()`` 收口(#1164 契约顺序)。探针逐行惰性读
        (#1865 第③步 A3 起行序列由调用方给,不物化 9 万行列表)。"""
        shaped = False
        for line in lines:
            line = line.strip()
            if not line or line.startswith("#"):
                continue
            shaped = normalize_domain(self._host_of(line)) is not None
            break
        if not shaped:
            # 空白体 / HTML / 首条非空行不成形状都落这条(自判先于
            # super(),phishdestroy 同序)。
            return f"{self.name}: no record-shaped line in response"
        old = self._path.stat().st_size if self._path.exists() else 0
        if old and lines.size * 5 < old:
            # 缩水守卫(阈值 0.2):形状对但体量蒸发八成以上 = 上游坏了。
            # 量纲(#1865 第③步 A3,同 phishdestroy):lines.size = 文件
            # 字节数,与守卫日志口径「bytes」一致;旧口径 len(text) 按字
            # 符数、本源有 IDN 非 ASCII 行会偏小更易拒,该问题随流式化
            # 消失。
            # 误拒解脱 = 删盘上旧原始文件,下一轮刷新自动重建(证据无
            # 时间戳不衰减,旧文件无留任理由)。
            return (f"{self.name}: content shrink guard: {lines.size} bytes "
                    f"vs existing {old} — refusing to replace "
                    f"(suspected truncated / broken upstream)")
        return super().validate_content(lines)

    @staticmethod
    def _host_of(line: str) -> str:
        """行 → 主机部分(唯一定义点):剥 scheme、取第一个「/」之前、
        剥端口。路径 / query 里的 ``@`` ``:`` 不碰;IP 字面量主机不在
        这里拦,由调用方计数区分(phishdestroy 同款)。"""
        host = line
        if "://" in host:                    # 仅当 scheme 在行头语义上成立才
            head, _, rest = host.partition("://")
            if "/" not in head:              # 会剥到;query 里夹的 :// 不剥,
                host = rest                  # 保持 listed_as 原样
        host = host.split("/", 1)[0]
        host = host.split(":", 1)[0]
        return host

    def harvest(self):
        """No IP rows: this source only carries domain keys (ip_rows=False,
        #1804). Evidence reaches the query path exclusively through
        ``harvest_keys()`` — see there."""
        return iter(())

    def harvest_keys(self):
        """每行产 (规范域名, Evidence),一行一个库键(逐字节相同的重复行
        只留一条;不同行归一到同域名的照存,不预合并)。坏行一律计数跳过、
        不抛异常 —— 收集证据索引先于 IP 重建跑(_strkeys.rebuild_with_keys),
        这里一抛整轮刷新跟着失败。文件按 errors="replace" 打开(上游
        人工维护形状不是契约,一个非 UTF-8 字节不该让整轮刷新失败;
        坏字节行交 ``normalize_domain`` 拒收计数)。跑完发一条聚合 INFO
        (行数 / 接受 / 拒绝 / 前三名原因),phishdestroy / netapi_domains
        同款。"""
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
                    # extra.listed_as,路径不丢(phishdestroy 同款)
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
                    native_categories=[],    # 上游没给类别,不造
                    tags=[],
                    extra={"listed_as": listed_as} if listed_as else {},
                )
        logger.info(
            "validin_phish_feed keys harvest: rows=%d accepted=%d rejected=%d "
            "top=%s", rows, accepted, rows - accepted,
            ", ".join(f"{k}={v}" for k, v in reasons.most_common(3)) or "-")
