# backend/ipdb/_sources/threatdefence.py
"""ThreatDefence agentic-attack-detections — Source subclass (10-column CSV
carrying IP, domain, URL and file-hash rows; #1456, part of #1431 wave 2).

ThreatDefence publishes IOC rows aggregated from public reporting on
offensive-AI-agent frameworks (ARTEX, CyberStrikeAI, CLPZ, Cairn, ...) plus
rows derived from reading the frameworks' own source code; every row names
its upstream (``source`` / ``source_url`` columns). Repo license: MIT
(GitHub license API ``spdx_id: MIT``; README verbatim: "MIT. See LICENSE.
Each indicator names its source in ``iocs/indicators.csv``. Use them in
your own products and feeds.") — attribution NOT required, so this source
does NOT join CSV_ATTRIBUTION / the detail-layer license line; the manual
appendix row carries the acknowledgment.

File shape: one header line (``type,value,confidence,context,actor,source,
source_url,reported,review_by,framework``), then one CSV row per indicator
(sample 2026-12-19: 2,017 rows, 16 ``type`` values, event-driven updates —
``reported`` spans 2025-06-24 ~ 2026-12-15, repo pushed 2026-12-18).

Row disposition (the source's central decision — the ``confidence`` column
cannot tell the three classes apart: of the 26 shared-service domain rows
24 are ``low`` and 2 ``medium`` while 15 further ``low`` rows are genuine
infrastructure, so the line is a host list, wave-2 question #7):

- (a) attacker/operator infrastructure (payload, C2, VPN exits, ...) —
  collected: ``classification_type = "offensive-ai-agent"`` (the IP/_vocab_
  gloss comment: 攻击型 AI 智能体相关地址), ``verdict = "malicious"``.
- (b) legitimate third-party shared service endpoints (model APIs, code
  hosting, package indexes, telemetry SaaS, request-capture services) —
  SKIPPED AND COUNTED (``shared-service:<host>``). Filing an
  informational/archive sighting on ``api.openai.com`` would hang a
  yellow light on a benign vendor domain for everyone who queries it —
  "an attacker called this API" is not "this domain is malicious"
  (哲学 3: 宁少算). The upstream's own ``context`` for these rows reads
  "Legitimate … service" / "AI model API" / "Shared by every Bedrock
  user". The exclusion is reversible: the list is one module constant
  below, the upstream CSV is untouched. Coverage check against the
  upstream's own service list (``feeds/suricata/td-services.lst``, pulled
  2026-12-19): that file lists the FRAMEWORKS' own update/telemetry
  backends (15 hosts, base64-encoded lines — README §"What is on the
  lists": "The update, telemetry, licence, package and model gateway
  hosts of the frameworks themselves ... are in ``td-services.lst``,
  matched ... by two Low ``policy-violation`` rules") and does NOT cover
  the third-party shared services — so this module list is the measured
  2026-12-19 set from the wave-2 brief, not a copy of td-services.lst.
- (c) grey zone: the offensive tools' own backends
  (``update.pentagi.com``, ``telemetry.pentestai.xyz``, ...) — collected
  (wave-2 question #10, recommendation adopted): calling the host means
  running the tool, same semantics as artex's operator-service. Upstream
  files them as Low ``policy-violation`` alerts ("a hit there says
  someone runs the tool, often your own security team") — the verdict
  stays per-owner nod, flagged 待人裁 in the PR.

``type`` routing (16 values, measured 2026-12-19; the ten non-key types
carry 0 IP-shaped values — skipping them loses no IP, 逐值核过):

    ipv4  283 (282 single + 1 /24) → IP rows; the /24 (92.255.57.0/24,
          ARTEX-associated per its source row) is SKIPPED AND COUNTED
          (``cidr-range``): offensive-ai-agent is one observation per
          host, a 256-address block all verdicted malicious contradicts
          that semantics (宁少算; wave-2 question #11, recommendation
          adopted)
    ipv6  1   → IP rows (dual-family store, wave-2 brief §6)
    domain 90 → domain keys (``normalize_domain``)
    url   58  → URL key + derived host-domain key, one evidence shared
          (urlhaus derivation rule: the host domain only when the URL key
          itself is accepted)
    sha256 49 / md5 20 → hash keys (``normalize_hash`` + declared-algo
          prefix check; mismatch → ``hash-algo-mismatch``, 宁少算)
    string / file_path / user_agent / file_name / uri_string /
    docker_image / port / favicon_mmh3 / http_header / account_name
          (1,516 rows; #1456 review P3-1 correction, was 1,438) →
          skipped and counted (``type:<value>``)

Evidence mapping (one segment shared by the IP pass and the key pass):
``first_seen = reported``; ``native_categories = [framework verbatim]``
(a multi-value cell like ``cairn strix hermes`` is copied as ONE token,
not split); ``extra`` carries ``source`` / ``source_url`` / ``context`` /
``confidence`` (the raw low/medium/high word — the three words are NOT
mapped to a number, a per-row reliability would be invented), ``review_by``
(the upstream review deadline — a deadline is not a sighting, so it is
NOT ``last_seen``) and ``actor``. Hash rows classify as ``malware``; no
``exposed-instance`` tag (these rows are attacker infrastructure, not
exposed instances — that tag is the threatfox-AI / offensive_agency
line), no ``extra.native_type``.

Registry declarations: ``derived = True`` + ``provenance_tier = "C"`` —
of the 431 candidate IP/domain/URL rows (283 + 90 + 58), 370 land in
the store after shared-service skipping (#1456 review P1-1 + integration
review P1-1: 5 more upstream "context only" third-party services); ~211 of the
candidates quote other research institutions and vendors and ~107 quote
FBI FLASH; ThreatDefence's own (~113, read-from-source-code rows) are
about a quarter, so the source sits at aggregator tier C (wave-2 question #8, recommendation adopted). Consequence: no
corroboration vote (echo with artex_ioc_feed — measured 2026-12-19: 57 of
283 IPs, 10 of 90 domains, 1 of 69 hashes overlap — is thereby muted
without a ``republishes`` claim; the two aggregators independently cite
the same upstreams, which is not republication). ``reliability = 0.5`` is
the floor: coefficient 0, "listed but not endorsed" — below 0.5 would be
a negative coefficient that drags accusations backwards
(``_logodds.coefficient``; wave-2 question #27).

``stale_days = 7`` (dossier said 30): the upstream updated repeatedly
inside 2026-12 and the file is ~750 KB — a 30-day cadence would miss most
updates (wave-2 question #12, recommendation adopted).

Shared-infrastructure skipping goes through ``_shared_infra`` (wave-2
brief §7: the suffix/service-host table lives there ONCE — codelake
#1455 ships it, this module imports it and adds its own third-party
service-host list).
"""
import csv
import ipaddress
import logging
from collections import Counter
from urllib.parse import urlparse

from .._evidence import Evidence
from .._keys import normalize_domain, normalize_hash, normalize_url
from .._source_base import Source
from ._popular_hosts import (
    TENANT_PLATFORM_SUFFIXES,
    popular_host_reason,
    popular_hosts_enabled,
    tranco_snapshot,
)
from ._shared_infra import shared_infra_reason

logger = logging.getLogger(__name__)

# 哈希行 → malware;其余入库行(IP/域名/网址)→ offensive-ai-agent。
_CTYPE_HOST = "offensive-ai-agent"
_CTYPE_MALWARE = "malware"

# 合法第三方共享服务端点(2026-12-19 第二波事实包 + 本会话实测;上游
# td-services.lst 不盖这些——见模块 docstring(b) 段的覆盖核对)。匹配 =
# 主机等于表项,或以「.表项」结尾(父域后缀匹配,任务书口径)。
# 维护纪律:只收实测到的主机,新主机出现时按计数与 context 原文补;
# 原始 CSV 永不改写(排除可逆:名单在此,收回即改一行)。
# 命名辨析(#1456 评审 P3-3):与本源 imports 的
# _shared_infra.SHARED_SERVICE_HOSTS 同名异义——那份是 codelake 的
# 「工具自家后端」表、整串相等匹配;本表是第三方共享服务、父域后缀
# 匹配。两份名单合源后应统一到一处或改名(挂账,见工作日志)。
_SHARED_SERVICE_HOSTS = frozenset({
    # 模型 API / 推理网关
    "api.anthropic.com",
    "api.openai.com",
    "api.deepseek.com",
    "api.perplexity.ai",
    "api.x.ai",
    "open.bigmodel.cn",
    "openrouter.ai",
    "integrate.api.nvidia.com",
    "api.minimaxi.com",                    # CHYing-agent 的模型端点(实测补)
    "api.lkeap.cloud.tencent.com",         # 同上(实测补)
    "api.whatai.cc",                       # 公共服务(整合复审 P1-1 实测补;
                                           # context「A public service many tools use, so only context」)
    "api.uberllm.dev",                     # 模型市场(整合复审 P1-1 实测补;
                                           # context「Model marketplace … context only」)
    "api.infistar.cc",                     # 模型网关(整合复审 P1-1 实测补;
                                           # context「Model gateway … context only」)
    "api.keenable.ai",                     # 可选联网搜索后端(评审 P1-1 实测补;
                                           # context「Optional web search backend")
    "chatgpt.com",
    "huggingface.co",                      # 公共模型托管(评审 P1-1 实测补;
                                           # context「A popular public model, so not specific")
    # 代码托管 / 包源 / 代理镜像
    "github.com",
    "api.github.com",
    "raw.githubusercontent.com",
    "codeload.github.com",
    "gitee.com",
    "pypi.org",
    "registry.npmjs.org",
    "gh-proxy.org",
    "ghfast.top",                          # GitHub 下载镜像(整合复审 P1-1 实测补;
                                           # context「GitHub download mirror … context only」)
    "xget-cfw.fireline.fun",               # GitHub 下载加速(整合复审 P1-1 实测补;
                                           # context「GitHub download accelerator … context only」)
    # 遥测 / 请求收集 / 工具站
    "models.dev",
    "bedrock-runtime.us-east-1.amazonaws.com",
    "cloud.langfuse.com",
    "us.cloud.langfuse.com",
    "eu.i.posthog.com",
    "router.requesty.ai",
    "api.db-ip.com",
    "mirrors.ustc.edu.cn",
    "dnslog.cn",                           # 合法 DNS 回调平台(评审 P1-1 实测补;
                                           # context「Legitimate DNS callback service")
    "webhook.site",
    "api.typesafe.ai",
    "html.duckduckgo.com",
    "httpbin.org",
    "opencode.ai",
})

# CSV 列名(表头驱动的列号映射;上游调列序不破读法)。
_COLUMNS = ("type", "value", "confidence", "context", "actor", "source",
            "source_url", "reported", "review_by", "framework")


def _shared_service_reason(host: str) -> str | None:
    """主机在本源第三方共享服务名单里(等于表项或「.表项」结尾)→
    可对账的跳过原因串 ``shared-service:<主机>``;不在 → None。"""
    h = host.strip().lower().rstrip(".")
    if not h:
        return None
    for entry in _SHARED_SERVICE_HOSTS:
        if h == entry or h.endswith("." + entry):
            return f"shared-service:{h}"
    return None


class ThreatdefenceSource(Source):
    name = "threatdefence"
    category = "threat"
    url = ("https://raw.githubusercontent.com/ThreatDefence/"
           "agentic-attack-detections/main/iocs/indicators.csv")
    filename = "threatdefence.csv"
    fields = ("is_malicious",)
    classification_type = _CTYPE_HOST  # class-level default; hash rows override
    verdict = "malicious"
    stale_days = 7                     # 事件驱动更新(2026-12 内多次 push);
                                       # 30 天一拉会漏大半更新(待人裁 #12)
    reliability = 0.5                  # 地板:系数 0,列了但不背书(档案值;
                                       # _logodds.coefficient)
    has_keys = True                    # IP 面 + 键面双有(wave-2 brief §5)
    key_types = ("domain", "url", "hash")
    publisher = "threatdefence"        # 无同家第二面(与 artex_ioc_feed 的
                                       # 出版方 Defensive Networks 不是一家,
                                       # 不进 SAME_OPERATOR_META);单成员组的
                                       # 声明必须与源名相同(_apply_publishers
                                       # 守卫),故用源名小写
    authoritative_for = ()
    derived = True                     # 聚合器登记(待人裁 #8,推荐已采):
                                       # 入库面约四分之三是转述别家指标
    provenance_tier = "C"              # 聚合派生档(同上);不计印证票
    honeypot_methodology = False       # 无蜜罐自采面
    infra_noise_filter = True          # #531 契约:显式声明
    cidr_rows = False                  # #1570(design-1506 §3 清点唯一漏网):
                                       # harvest 刻意不收 /24 段(cidr-range
                                       # 跳过,宁少算),声明只改采样面列选
                                       # 择,入库面行为不变
    popular_hosts = "reject"           # #1511 T3:联络型源,甲/丙热门
                                       # 域行不出键(乙租户子域照收)

    def validate_content(self, text: str) -> str | None:
        """#1281 形状守卫(200-OK 错误页拒交):空白体 / HTML 错误页先走
        ``super()``(基类文案原样保留);然后表头须含 ``type`` 与 ``value``
        两列,且要有一行 ``value`` 能解析成 IP、域名或网址(一行都没有 =
        空壳/格式变更)。短行列数不够由各遍计数跳过,这里不拦。"""
        base = super().validate_content(text)
        if base is not None:
            return base
        reader = csv.DictReader(text.splitlines())
        if reader.fieldnames is None \
                or "type" not in reader.fieldnames \
                or "value" not in reader.fieldnames:
            return (f"{self.name}: no type/value columns in header "
                    f"(likely a 200-OK error page or a format change; "
                    f"existing data file kept)")
        for row in reader:
            value = (row.get("value") or "").strip()
            if not value:
                continue
            if self._parsable(value):
                return None
        return (f"{self.name}: no record-shaped row in response "
                f"(likely a 200-OK error page or a format change; "
                f"existing data file kept)")

    @staticmethod
    def _parsable(value: str) -> bool:
        """"value 能解析成 IP、域名或网址"——下载守卫与类型路由共用。"""
        try:
            ipaddress.ip_address(value)
            return True
        except ValueError:
            pass
        if normalize_domain(value) is not None:
            return True
        return normalize_url(value) is not None

    def _iter_rows(self, reasons: Counter):
        """表头驱动的行遍历(共享件:harvest / harvest_keys 两个调用方,
        列映射只此一份)。首行 = 表头,建列名 → 列号映射;数据行列数少于
        表头列数 = short-row,计数进 reasons、跳过不抛(stage_keys 先于
        IP 重建跑,这里一抛整轮刷新跟着失败)。调用方的行总数 =
        accepted + sum(reasons.values())(短行只进分账,不走 yield)。"""
        with open(self._path, "r", encoding="utf-8", newline="") as f:
            reader = csv.reader(f)
            header = next((r for r in reader if r), None)
            if header is None \
                    or "type" not in header or "value" not in header:
                logger.warning("%s: CSV header missing type/value columns "
                               "— no rows read", self.name)
                return
            idx = {name: i for i, name in enumerate(header)}
            width = len(header)
            for row in reader:
                if not row:
                    continue
                if len(row) < width:
                    reasons["short-row"] += 1
                    continue
                yield {name: row[idx[name]] for name in idx}

    def _evidence(self, cells: dict, ctype: str) -> Evidence:
        """一行 → Evidence(唯一一段列映射,IP 行与键行共用,#982 纪律:
        不许抄第二份)。三个置信度词不映射数字(confidence 原词进
        extra);review_by 是复核期限,进 extra 不当 last_seen;framework
        一格多值照抄不拆。"""
        extra: dict = {}
        # cells.get 而非下标(评审 P2-6):validate_content 只守 type/value
        # 两列,上游删改其余列时守卫仍放行,若这里直取会 KeyError——重建
        # 每次报错、源卡旧纪元而 health() 报新鲜;缺列按空串处理,宁少算。
        for key in ("source", "source_url", "context", "confidence",
                    "review_by", "actor"):
            value = cells.get(key, "").strip()
            if value:
                extra[key] = value
        framework = cells.get("framework", "").strip()
        return Evidence(
            classification_type=ctype,
            verdict=self.verdict,
            first_seen=cells.get("reported", "").strip() or None,
            native_categories=[framework] if framework else [],
            extra=extra,
        )

    def harvest(self):
        """IP 面:``type`` ∈ {ipv4, ipv6} 的单地址行 yield (地址, Evidence);
        /24 段计 ``cidr-range`` 跳过(宁少算,wave-2 brief §6);其余类型
        计数跳过。跑完发一条聚合 INFO(行数 / 接受 / 丢弃 / 前三名原因),
        threatfox 同款。"""
        reasons: Counter[str] = Counter()
        accepted = 0
        for cells in self._iter_rows(reasons):
            typ = cells["type"].strip()
            value = cells["value"].strip()
            if typ not in ("ipv4", "ipv6"):
                reasons[f"type:{typ or 'empty'}"] += 1
                continue
            if "/" in value:
                # 一段 256 个地址全判恶意与 offensive-ai-agent「一台主机
                # 一个观测」语义不符(宁少算;待人裁 #11,推荐已采)
                reasons["cidr-range"] += 1
                continue
            try:
                addr = ipaddress.ip_address(value)
            except ValueError:
                reasons[f"{typ}-rejected"] += 1
                continue
            accepted += 1
            yield str(addr), self._evidence(cells, _CTYPE_HOST)
        dropped = sum(reasons.values())
        logger.info(
            "threatdefence ip harvest: rows=%d accepted=%d dropped=%d top=%s",
            accepted + dropped, accepted, dropped,
            ", ".join(f"{k}={v}" for k, v in reasons.most_common(3)) or "-")

    def harvest_keys(self):
        """键面:domain → 域名键;url → 网址键 + 派生主机域键(共用同一份
        证据,urlhaus 派生规:URL 键被拒的行不产任何键);sha256 / md5 →
        哈希键,声明算法与值长度不符(前缀不符)计 ``hash-algo-mismatch``
        跳过;其余类型计数跳过。域名 / 网址行先过两道共享基础设施线
        (``_shared_infra`` 的后缀表 + 本源第三方共享服务名单)+ 热门域
        线(声明 ``reject`` 的联络型源,#1511 T3),命中的行两个键都不出、
        原因串进分账。跑完发一条聚合 INFO(行数 / 接受 /
        丢弃 / 前三名原因),threatfox / netapi_domains 同款。

        已知限制(评审口径同 threatfox):键库不代戳代码版本;新拒绝原因
        只打本模块 INFO 聚合行,无独立指标面。"""
        reasons: Counter[str] = Counter()
        accepted = 0
        for cells in self._iter_rows(reasons):
            typ = cells["type"].strip()
            value = cells["value"].strip()
            if typ in ("ipv4", "ipv6") and "/" in value:
                # /24 段与 IP 遍同一原因串(cidr-range),两遍分账可对账
                reasons["cidr-range"] += 1
                continue
            if typ == "domain":
                host = value
            elif typ == "url":
                try:
                    host = urlparse(value).hostname or ""
                except ValueError:
                    host = ""
            else:
                host = None
            if host is not None:
                # 两道共享基础设施线(_shared_infra 后缀表在先,任务书
                # §7:表只写一份)+ 热门域线(#1511 T3:声明 reject 的
                # 联络型源,主域名在 Tranco 前 100 万的甲/丙形态行
                # url 与派生域都不出,乙租户子域照收);命中的行
                # 都不产键、原因串进分账。与 T1(共享排除表合一)在
                # skip 那一行会有一行冲突,主会话合并时解。注意并集表
                # 不能当行过滤器套指控型源(#1511 实测:urlhaus 九成
                # 网址行会被连坐)——指控型源缺省 tag,不走这段。
                skip = shared_infra_reason(host) or _shared_service_reason(host)
                if skip is None and self.popular_hosts == "reject":
                    skip = popular_host_reason(host)
                if skip is not None:
                    reasons[skip] += 1
                    continue
            if typ == "domain":
                key = normalize_domain(value)
                if key is None:
                    reasons["domain-rejected"] += 1
                    continue
                accepted += 1
                yield key, self._evidence(cells, _CTYPE_HOST)
            elif typ == "url":
                url_key = normalize_url(value)
                if url_key is None:
                    # URL 被拒说明解析器和浏览器对它看法不一,派生主机域
                    # 不可信(宁少算,urlhaus 同判)——两个键都不出
                    reasons["url-rejected"] += 1
                    continue
                ev = self._evidence(cells, _CTYPE_HOST)
                accepted += 1
                yield url_key, ev
                domain_key = normalize_domain(host) if host else None
                if domain_key is not None:
                    yield domain_key, ev      # 同一份证据,第二个键
                else:
                    # 已知口径偏差(#1456 评审 P3-5):URL 键已 accepted 又
                    # 计一次 domain-rejected,rows= 会比行数多 1;当前数据
                    # 未触发(164+1853=2017;P1-1 修后 161+1856=2017)。
                    reasons["domain-rejected"] += 1
            elif typ in ("sha256", "md5"):
                key = normalize_hash(value)
                # 声明与长度对不上 = 算法前缀不符 → 跳过(宁少算,
                # threatfox / tweetfeed 同规)
                if key is not None and not key.startswith(f"{typ}:"):
                    reasons["hash-algo-mismatch"] += 1
                    continue
                if key is None:
                    reasons[f"{typ}-rejected"] += 1
                    continue
                accepted += 1
                yield key, self._evidence(cells, _CTYPE_MALWARE)
            else:
                reasons[f"type:{typ or 'empty'}"] += 1
        dropped = sum(reasons.values())
        # 收尾行只在本源真走热门域线时才报 tranco 版本(P3-1:开关关
        # 或声明非 reject 时不为打一个版本串把 131 MB 载进进程,也
        # 不让对账的人误以为排除在生效)。
        if self.popular_hosts == "reject" and popular_hosts_enabled():
            tranco_ver = tranco_snapshot()[1] or "none"
        else:
            tranco_ver = "off"
        logger.info(
            "threatdefence keys harvest: rows=%d accepted=%d dropped=%d "
            "top=%s tranco=%s tenant-suffixes=%d",
            accepted + dropped, accepted, dropped,
            ", ".join(f"{k}={v}" for k, v in reasons.most_common(3)) or "-",
            tranco_ver, len(TENANT_PLATFORM_SUFFIXES))
        # 全量分账落 DEBUG(#1511 设计稿 §2.6,评审 P3-C:top=3 之外的
        # 拒绝原因也能对账,不用翻代码)。
        if reasons:
            logger.debug(
                "threatdefence keys harvest full breakdown: %s",
                ", ".join(f"{k}={v}" for k, v in sorted(reasons.items())))
