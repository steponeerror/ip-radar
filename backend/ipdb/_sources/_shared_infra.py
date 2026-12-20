# backend/ipdb/_sources/_shared_infra.py
"""Shared-infrastructure exclusion table — ONE file, three zones (#1511 T1;
absorbs the threatdefence own-table #1456/#1503 and the codelake worktree
entries #1455, so the add/add conflict on this filename goes away when
codelake lands and deletes its copy — see design §3 migration step 1).

Unified match semantics for zones 1 and 2 (#1511 brief, owner sign-off
2026-12-20 "接着干"): host equals the entry OR ends with ``"." + entry``
(suffix match). This deliberately WIDENS the old exact-only semantics of
SHARED_SERVICE_HOSTS on master: same site, same verdict regardless of
subdomain spelling (review-1501 P1-A: ``api.hyperbolic.xyz`` excluded while
``hyperbolic.xyz`` collected was the old inconsistency). Measured cost on
the live feed (review-1526 P2-1 offline diff, 2026-12-20, per-row verdict
master-old ``shared_infra_reason or _shared_service_reason`` vs this
function over every domain/URL host in threatdefence.csv, 2,017 data
rows (``wc -l`` 2018 incl. header), 107 distinct hosts): ZERO rows
change disposition AND the reason strings are byte-identical — the
merge is verdict-neutral for threatdefence (review-1526-r2 P1: an
earlier "reason-string namespace changes" claim was an artifact of the
diff script hand-copying the old table; master's
``_shared_service_reason`` already returns ``shared-service:<host>``).
The earlier "drops exactly one more key
(``ghfast.top``, 184→183)" claim (review-1503 P2-1, pre-union table)
did not reproduce and is retired.

Subdomains now hit too — known, accepted (owner sign-off 2026-12-20,
design §3 / §6 item 8): tenant subdomains of zone-2 entries such as
``<bucket>.s3.amazonaws.com``, ``<uuid>.webhook.site``,
``cdn.discordapp.com`` and other user content under ``discordapp.com``,
``pastebin.com`` pastes, and ``cloud.langfuse.com`` tenant projects all
match and stay OUT of the store. This replaces master's written
per-tenant S3 guarantee ("S3 buckets are attacker-deployed content and
stay in as evidence"): under the unified rule they no longer stay in.
The wider surface is covered by the accusation-source constraint below
(a row that only "contacted" the host is liaison; an accusation row is
the indictment itself).

KEY CONSTRAINT (design §3, pinned by test): this union table must NEVER be
wired as a row filter into accusation-type sources (urlhaus / threatfox /
tweetfeed / phishing_database / …). Measured 2026-12-20: the 40-entry
threatdefence table alone applied to urlhaus URL rows would hit 400,140
rows (>90% of the feed — ``raw.githubusercontent.com`` ×295,750). Liaison
semantics ("a package contacted this endpoint") is only true for
tool-observation feeds; for an accusation feed the row IS the indictment.
Consumers today: threatdefence only (see the AST contract test that keeps
it that way until a source declares liaison semantics in T3).

What gets skipped, and why (counts land in each source's harvest summary;
nothing is filtered silently):

- Zone 1 ``SHARED_INFRA_SUFFIXES`` — shared-infrastructure SUFFIXES: Burp
  Collaborator out-of-band-testing family (``oast.*`` — the 2026-12-19
  codelake sample rows carry packages like ``chess-sec-ssrf1``, i.e.
  install-time security-test callbacks, most likely researcher artifacts),
  ephemeral tunnels (``ngrok-free.*`` / ``ngrok.app`` — attacker OR
  researcher, never evidence that the host itself is malicious), and
  public-chain node-operator / validator / official API zones (2026-12-19
  codelake P1-1 audit: every row on these zones came from chain SDK /
  node tooling packages such as ``htps-provider`` or the ``ccxt`` exchange
  library — "a package contacted a public RPC endpoint" does not indict
  the endpoint).
- Zone 2 ``SHARED_SERVICE_HOSTS`` — vendor-owned / shared-service
  endpoints any server may call. "A package contacted this endpoint" is
  not evidence the endpoint is malicious (#1455 PR lists the vetting;
  threatdefence additions carry the upstream ``context`` quotes). Zone 3
  ``TENANT_PLATFORM_SUFFIXES`` below is deliberately NOT consulted here:
  tenant subdomains on those platforms are per-tenant content (often
  attacker-deployed), they stay in as evidence.
- Zone 3 ``TENANT_PLATFORM_SUFFIXES`` — tenant platforms missing from the
  public suffix list PRIVATE section (design §2.1 audit, 2026-12-20). Not
  a rejection table: it feeds the §2.1 (乙) tenant-vs-vendor classification
  of the popular-hosts mechanism (T2/T3); an accusation against
  ``someone.weebly.com`` is about that tenant, not about weebly the
  platform. Table only collects measured platforms; add new ones by count.
"""
from typing import Optional

# ── 第 1 区:共享基础设施后缀 ─────────────────────────────────────
# 后缀比法:主机等于表项,或以「.表项」结尾。
# 逐条计数与出处:review-1501 P1-1 全量审计(docs 仓相对路径
# reports/2026-12-19-1431-add-wave1/review/review-1501.md 的 P1-1 段)
# 与 design §2.1(reports/2026-12-20-1511-popular-domain-negative-list/
# design.md);本文件只留分组级
# 出处,逐条行数不在此复制(单一事实源)。
# 条目与出处:master 原 7 条全部含于 codelake 工作树版 35 条(#1455
# review-1501 P1-1 全量审计),并集即 35 条;每组的实测出处见组内注释。
SHARED_INFRA_SUFFIXES = (
    # Burp Collaborator out-of-band 家族(oast.*;2026-12-19 codelake 样本
    # 实测六个后缀有行,oast.site / oast.link 等同族无行也不预放——表只收
    # 实测到的,新后缀出现时按计数补)
    "oast.live",
    "oastify.com",
    "oast.fun",
    "oast.pro",
    "oast.me",
    "oast.online",
    # 临时隧道(ngrok 三个后缀都实测有行:free.app / free.dev / .app;
    # review-1501 P1-1——「ngrok 整族是否一律排除」待人裁,推荐一律;
    # trycloudflare.com 同族,样本 1 行,一并待人裁)
    "ngrok-free.app",
    "ngrok-free.dev",
    "ngrok.app",
    # 公有链节点运营商 / 多链 RPC 聚合域(2026-12-19 样本全量审计:这些
    # 域上的每一行都来自链 SDK / 节点工具包——htps-provider 一家包就贡献
    # 了全部 vinjan / onenov / sr20de 行,ccxt 联系交易所官方 API 是库的
    # 本职;「包联系过公共 RPC 端点」不构成对端点的指控)
    "vinjan.xyz",
    "onenov.xyz",
    "sr20de.xyz",
    "konsortech.xyz",
    "roomit.xyz",
    "polypore.xyz",
    "shazoes.xyz",
    "node39.top",
    "nodestake.top",
    "quantnode.xyz",
    "numia.xyz",
    "limonata.xyz",
    "maouam.xyz",
    "sxlzptprjkt.xyz",
    "selfchain.xyz",
    # 公有链官方域(官方 RPC / 浏览器 / 文档主机,任何客户端都可能调;
    # hyperliquid-testnet.xyz 单列——测试网域与主网域同判)
    "seda.xyz",
    "initia.xyz",
    "hyperliquid.xyz",
    "hyperliquid-testnet.xyz",
    "tempo.xyz",
    "mantle.xyz",
    "abs.xyz",
    "farcaster.xyz",
    "derive.xyz",
    "hibachi.xyz",
    "lorenzo-protocol.xyz",
)

# ── 第 2 区:共享服务端点 ────────────────────────────────────────
# 云厂商 / 共享服务端点:逐条核过的厂商自有主机(任何服务器都可能调;
# 「某个包/某台工具联系过它」不构成对端点的指控)。统一口径后与后缀
# 表同法:主机等于表项或以「.表项」结尾(子域外溢是 #1511 明示接受的
# 口径,见模块 docstring;威胁面由「并集表不进指控型源」契约钉住)。
# 并集 = codelake 版 222 条(review-1501 P1-1 全量审计 1,231 行)+ master
# 原 8 条(全部含于 codelake 版)+ threatdefence 自有表 40 条(#1456,
# 其中 10 条与 codelake 版重合)→ 252 条。逐条计数与出处:review-1501
# P1-1 报告(docs 仓相对路径 reports/2026-12-19-1431-add-wave1/review/
# review-1501.md 的 P1-1 段)与 design §2.1(reports/2026-12-20-1511-
# popular-domain-negative-list/design.md);本文件只留
# 分组级出处,逐条行数不在此复制(单一事实源)。分组注释 = 当初的归
# 类与出处。
SHARED_SERVICE_HOSTS = frozenset({
    # ── 原 8 条(wave-2 事实包逐条核;#1503 入 master 版)──
    "checkip.amazonaws.com",
    "cloudflare-dns.com",
    "s3.amazonaws.com",
    "api.githubcopilot.com",
    "api.individual.githubcopilot.com",
    "api-edge.cognitive.microsofttranslator.com",
    "login.microsoftonline.com",
    "translate.yandex.net",
    # ── AI 服务端点(codelake review-1501 P1-1 审计;含 threatdefence
    #    并入的模型 API 网关)──
    "api.anthropic.com", "console.anthropic.com", "www.anthropic.com",
    "claude.ai", "chatgpt.com", "api.openai.com", "auth.openai.com",
    "api.deepseek.com", "api.groq.com", "openrouter.ai", "ollama.com",
    "grok.com", "api.hyperbolic.xyz", "app.hyperbolic.xyz",
    "docs.hyperbolic.xyz", "google.serper.dev", "api.together.xyz",
    "api.novita.ai", "www.perplexity.ai", "ideogram.ai", "www.meta.ai",
    "api.wit.ai", "serpapi.com", "api.deepl.com", "api.deepgram.com",
    "api.zerogpt.com",
    # 模型 API / 推理网关(threatdefence 自有表并入,#1456;上游 context
    # 原文见 threatdefence.py 的历史注释,git blame 可查)
    "api.perplexity.ai",
    "api.x.ai",
    "open.bigmodel.cn",
    "integrate.api.nvidia.com",
    "api.minimaxi.com",                    # CHYing-agent 的模型端点(实测补)
    "api.lkeap.cloud.tencent.com",         # 同上(实测补)
    "api.whatai.cc",                       # 公共服务(整合复审 P1-1 实测补)
    "api.uberllm.dev",                     # 模型市场(整合复审 P1-1 实测补)
    "api.infistar.cc",                     # 模型网关(整合复审 P1-1 实测补)
    "api.keenable.ai",                     # 可选联网搜索后端(评审 P1-1 实测补)
    # ── 通讯 / 社交 / webhook 端点(codelake 审计 + threatdefence 并入)──
    "api.telegram.org", "core.telegram.org", "discord.com",
    "discordapp.com", "canary.discord.com", "cdn.discordapp.com", "wa.me",
    "web.whatsapp.com", "hooks.slack.com", "twitter.com", "www.twitter.com",
    "api.twitter.com", "publish.twitter.com", "x.com",
    "cdn.syndication.twimg.com", "api.fxtwitter.com", "graph.facebook.com",
    "www.facebook.com", "www.messenger.com", "graph.instagram.com",
    "www.instagram.com", "www.linkedin.com", "gql.twitch.tv",
    "api.frankerfacez.com", "kick.com", "soundcloud.com", "vimeo.com",
    "player.vimeo.com", "www.tiktok.com", "ntfy.sh", "api.web3forms.com",
    "webhook.site",                        # threatdefence 并入(重合条)
    # ── 粘贴 / 请求桶 ──
    "pastebin.com", "httpbin.org", "rentry.co", "hastebin.com",
    # ── 回连探测 / IP echo(含本项目自己的数据提供方)──
    "api.ipify.org", "icanhazip.com", "api.myip.com", "ip-api.com",
    "ipapi.co", "ipinfo.io", "ipwho.is", "api.ip.sb", "get.geojs.io",
    "freegeoip.app", "api.bigdatacloud.net", "api.exchangerate-api.com",
    "api.db-ip.com",                       # threatdefence 并入(遥测分账实测补)
    # ── 大厂公开端点 / 公共 CDN ──
    "dns.google", "www.bing.com", "adservice.google.cf",
    "adservice.google.ga", "adservice.google.ml", "www.youtube.com",
    "img.youtube.com", "i.ytimg.com", "api.amazon.com", "www.amazon.com",
    "api.dropboxapi.com", "content.dropboxapi.com", "www.dropbox.com",
    "archive.org", "web.archive.org", "en.wikipedia.org",
    "en.wiktionary.org", "api.wikitree.com",
    "html.duckduckgo.com",                 # threatdefence 并入(工具站)
    "yandex.com", "suggest.yandex.com", "dict.youdao.com",
    "dict-mobile.iciba.com", "apiv3.shanbay.com", "music.163.com",
    "api.bilibili.com", "graph.baidu.com", "suggestion.baidu.com",
    "restapi.amap.com", "push2.eastmoney.com", "push2his.eastmoney.com",
    "q.qq.com", "transmart.qq.com", "maplebolo.feishu.cn",
    "openapi.wolai.com", "metadata.tencentyun.com",
    "models.inference.ai.azure.com", "az793023.vo.msecnd.net",
    "apis.naver.com", "kauth.kakao.com", "schemas.android.com",
    "schemas.openxmlformats.org", "schemas.wp.org", "specs.openid.net",
    "experience.adobe.com", "www.adobe.com", "developer.api.autodesk.com",
    "developer.spotify.com", "open.spotify.com", "api.datamuse.com",
    "api.dictionaryapi.dev", "api.giphy.com", "media.giphy.com",
    "api.unsplash.com", "pixabay.com", "www.7-zip.org",
    # ── 代码托管 / 包源 / 代理镜像(codelake 审计 + threatdefence 并入)──
    # threatdefence 并入条目(api.github.com / raw.githubusercontent.com 同并;
    # raw. 与 codeload.github.com 是独立条目,不靠 github.com 后缀命中——非点分界不外溢)
    "github.com", "api.github.com", "raw.githubusercontent.com", "codeload.github.com",
    "gitee.com", "codeberg.org",
    "gitcode.com", "hub.fastgit.xyz", "ghproxy.net", "ghfast.top",
    "kkgithub.com", "github.moeyy.xyz", "bun.sh", "deno.land",
    "get.docker.com", "www.apple.com", "api.appstoreconnect.apple.com",
    "cdn.sheetjs.com", "cdn.tailwindcss.com", "cdn.statically.io",
    "pypi.org", "registry.npmjs.org",      # threatdefence 并入(包源)
    "gh-proxy.org",                        # threatdefence 并入(GitHub 代理)
    "xget-cfw.fireline.fun",               # GitHub 下载加速(整合复审 P1-1)
    "mirrors.ustc.edu.cn",                 # threatdefence 并入(镜像站)
    # ── 云厂商 / 商户 / SaaS API ──
    "api.digitalocean.com", "api.linode.com", "api.vultr.com",
    "api.stripe.com", "dashboard.stripe.com", "api.coingecko.com",
    "api.hubapi.com", "cdp.customer.io", "us.i.posthog.com",
    "eu.i.posthog.com", "us.cloud.langfuse.com", "cloud.langfuse.com",
    "huggingface.co",
    "api.freemius.com", "api.emailjs.com", "api.lemonsqueezy.com",
    "api.gumroad.com", "api.moonpay.com", "ko-fi.com", "api.paystack.co",
    "boards-api.greenhouse.io", "rest.gohighlevel.com",
    "api.dexscreener.com", "api.openchain.xyz", "api.notion.com",
    "app.notion.com", "www.notion.so",
    "api.smith.langchain.com", "docs.langchain.com", "mui.com",
    "reactjs.org", "astral.sh", "brew.sh", "sh.rustup.rs",
    "rpm.nodesource.com", "curl.se", "semgrep.dev", "cal.com", "bsky.app",
    "api.iconify.design", "wttr.in", "www.random.org",
    "api.openweathermap.org", "geocoding-api.open-meteo.com",
    "nominatim.openstreetmap.org", "overpass-api.de", "api.opencagedata.com",
    # ── 遥测 / 请求收集 / 工具站(threatdefence 并入为主)──
    "models.dev",                          # threatdefence 并入
    "bedrock-runtime.us-east-1.amazonaws.com",   # AWS Bedrock 运行面端点
    "router.requesty.ai",                  # LLM 路由(threatdefence 并入)
    "dnslog.cn",                           # 合法 DNS 回调平台(评审 P1-1)
    "api.typesafe.ai",                     # threatdefence 并入
    "opencode.ai",                         # threatdefence 并入
    # ── 公共证据 / 学术 / 政务 / 时间戳 ──
    "urlhaus-api.abuse.ch", "api.pwnedpasswords.com", "freetsa.org",
    "timestamp.digicert.com", "services.nvd.nist.gov",
    "eutils.ncbi.nlm.nih.gov", "www.ncbi.nlm.nih.gov", "rdap.org",
    "rdap.nic.ml", "doi.org", "api.crossref.org", "export.arxiv.org",
    "crt.sh", "www.ebi.ac.uk", "oid-info.com", "timetravel.mementoweb.org",
    # ── 公有链官方 RPC(整串;不进后缀表——这些域的其它子域没有实测行,
    #    不预放)──
    "api.trongrid.io", "api.mainnet-beta.solana.com",
    # ── 文档示例 / 截断主机名(样本里照收过的例子域;www.amazon 注:.amazon
    #    实为真实 gTLD(PSL 在册),但「www.amazon」是家喻户晓的截断示例
    #    主机名,按示例域整串排除——review-1501 P1-1 待人裁已写明)──
    "example.co", "collect.example.net", "cdn.example.top",
    "cdn-assets.example.top", "stats.example.top", "u.example.top",
    "www.amazon",
})

# ── 第 3 区:租户平台补充表(#1511 T1 新增;只给 §2.1 (乙) 分类用)──
# 公共后缀列表 PRIVATE 段没收的「按子域分租户」平台(design §2.1 逐个对
# 数据文件核过,2026-12-20)。不是拒收表:指控落在具体租户子域上照收;
# 本表供热门域机制的「厂商主机 vs 租户子域」分类消费(T2/T3)。初版收
# 实测量出的行数最多的一批,计数出处(design §2.1,2026-12-20 只读量测):
# phishing_database 000webhostapp.com×7,341 / weebly.com×5,509 /
# glitch.me×5,045 / godaddysites.com×2,388;phishdestroy godaddysites×3,438
# / weebly×3,237 / teachable×818;sgitf_ai_agents sslip.io×333;
# artex_ioc_feed sslip.io×57 / nip.io×11。其余条目 = PSL 缺口核对清单
# (行数未单列)。表只收实测到的,新平台按计数补(design §6 第 7 条:
# 不让规则随数据自动认定租户)。
TENANT_PLATFORM_SUFFIXES = (
    "weebly.com",
    "godaddysites.com",
    "wordpress.com",
    "000webhostapp.com",
    "teachable.com",
    "glitch.me",
    "mybluehost.me",
    "webcindario.com",
    "ghost.io",
    "zapier.app",
    "readme.io",
    "mystrikingly.com",
    "backblazeb2.com",
    "sslip.io",        # 通配 DNS 服务(sgitf_ai_agents 333 行全是攻击者 C2,
    "nip.io",          # 但那是 (乙) 租户子域:指控照收,分类不拒——见上)
)


# RFC 2606 / RFC 6761/6762 保留域(review-1501 P1-1 ③):整串相等,或以
# 「.保留后缀」结尾一律拒收并按类计数——保留域上的行不可能是真实指控。
RESERVED_DOMAINS_EXACT = frozenset({
    "example.com",
    "example.net",
    "example.org",
})
RESERVED_DOMAIN_SUFFIXES = (
    ".test",        # RFC 6761 §6
    ".invalid",     # RFC 6761 §7
    ".localhost",   # RFC 6761 §8
    ".example",     # RFC 2606 §2 + RFC 6761 §5
)


def _match_suffix(host: str, table) -> Optional[str]:
    for entry in table:
        if host == entry or host.endswith("." + entry):
            return entry
    return None


def shared_infra_reason(host: str) -> Optional[str]:
    """Host 在共享基础设施后缀表或共享服务端点表里 → 返回可对账的跳过
    原因串(``shared-infrastructure:<后缀>`` / ``shared-service:<主机>``
    ——原因串进各源 harvest_keys 的拒绝分账,可数、可对账,波内跳行
    留痕口径,wave-2 brief §11);不在 → None。

    两区统一后缀比法(主机等于表项或以「.表项」结尾,#1511 T1)。
    本函数只供「联络型」语义的源调用(某行只是「联系过该主机」);
    指控型源一律不得把它当行过滤器(模块 docstring 关键约束,AST
    契约测试钉住)。"""
    h = host.strip().lower().rstrip(".")
    if not h:
        return None
    for suffix in SHARED_INFRA_SUFFIXES:
        if h == suffix or h.endswith("." + suffix):
            return f"shared-infrastructure:{suffix}"
    for entry in SHARED_SERVICE_HOSTS:
        if h == entry or h.endswith("." + entry):
            return f"shared-service:{h}"
    return None


def reserved_domain_reason(host: str) -> Optional[str]:
    """RFC 2606 / 6761/6762 保留域(review-1501 P1-1 ③):``example.*``
    整串或 ``.test`` / ``.invalid`` / ``.localhost`` / ``.example`` 后缀
    → ``reserved-domain:<条目>``(按类计数,进各源拒绝分账);不在 →
    None。evil.com / malicious.com 这类「长得像测试但实为注册域」的名字
    不在这里——它们随热门域线(主域名在 Tranco 前 100 万,甲/丙形态)
    拒收(#1511 T5 起,review-1501 P2-B 裁定:包里的测试串不是恶意
    证据,裁决前拒收);本函数只管 RFC 保留域。"""
    h = host.strip().lower().rstrip(".")
    if not h:
        return None
    for entry in RESERVED_DOMAINS_EXACT:
        if h == entry or h.endswith("." + entry):
            return f"reserved-domain:{entry}"
    for suffix in RESERVED_DOMAIN_SUFFIXES:
        if h.endswith(suffix):
            return f"reserved-domain:{suffix}"
    return None


def no_tld_reason(host: str) -> Optional[str]:
    """无有效顶级域的名字(review-1501 P1-1 ③:归一函数只要求 ≥2 个标签,
    「shop.nosuchtld」照样收)→ ``no-tld``。判定用 PSL
    (``ipdb._psl.registrable_domain``):落不出注册域(section=None 的
    默认规则,或主机本身就是公共后缀、``registrable_domain`` 返回 None)
    → 无 TLD。注意 www.amazon 不落这里——.amazon 是真实 gTLD,那条走
    SHARED_SERVICE_HOSTS 的示例域整串排除。"""
    from .._psl import registrable_domain
    h = host.strip().lower().rstrip(".")
    if not h:
        return None
    reg = registrable_domain(h)
    if reg is None or reg.section is None:
        return "no-tld"
    return None
