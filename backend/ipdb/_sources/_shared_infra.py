# backend/ipdb/_sources/_shared_infra.py
"""Shared-infrastructure suffix table + shared cloud-vendor service endpoint
hosts (#1455; wave-2 brief §7 — the table lives here ONCE and is imported by
every source that needs the "is this host on shared infrastructure?" call;
threatdefence (#1456) joins later, do not copy a second table).

What gets skipped, and why (wave-2 questions #5, recommendation adopted with
owner sign-off pending — counts land in each source's harvest summary and
the PR lists every skipped value, nothing is filtered silently):

- Shared-infrastructure SUFFIXES (match = host equals the entry or ends with
  "." + entry): Burp Collaborator out-of-band-testing family (``oast.*`` —
  the 2026-12-19 codelake sample rows carry packages like
  ``chess-sec-ssrf1``, i.e. install-time security-test callbacks, most
  likely researcher artifacts) and ephemeral tunnels (``ngrok-free.*`` /
  ``ngrok.app`` — attacker OR researcher, never evidence that the host
  itself is malicious). Plus public-chain node-operator / validator zones
  and official public-chain API zones (2026-12-19 codelake P1-1 audit:
  every row on these zones came from chain SDK / node tooling packages such
  as ``htps-provider`` or the ``ccxt`` exchange library — "a package
  contacted a public RPC endpoint" does not indict the endpoint).
- Shared cloud-vendor SERVICE endpoints (EXACT host match — deliberately
  narrower than the wave-2 brief's substring heuristic: per-tenant deploys
  on shared platforms such as ``*.workers.dev`` / ``*.pages.dev`` /
  ``*.onrender.com`` / ``*.supabase.co`` / S3 buckets are attacker-deployed
  content and stay in as evidence; only vendor-owned endpoints that any
  server may call are excluded). "A package contacted this endpoint" is not
  evidence the endpoint is malicious. The full 1,231-row audit of the
  2026-12-19 codelake sample (review-1501 P1-1) extended the original 8
  entries to the full vendor / public-service table below, grouped by
  category in code.
"""
from typing import Optional

# 后缀比法:主机等于表项,或以「.表项」结尾。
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
    # 临时隧道(ngrok 免费档三个后缀都实测有行:free.app / free.dev /
    # .app;review-1501 P1-1——「ngrok 整族是否一律排除」待人裁,推荐一律;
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

# 云厂商 / 共享服务端点:逐条核过的厂商自有主机(任何服务器都可能调;
# 「某个包联系过它」不构成对端点的指控)。与后缀表不同,这里整串相等
# 才命中——子域不外溢。分组注释 = review-1501 P1-1 全量审计(1,231 行)
# 的归类,类别即当初的排除标准。
SHARED_SERVICE_HOSTS = frozenset({
    # ── 原 8 条(wave-2 事实包逐条核)──
    "checkip.amazonaws.com",
    "cloudflare-dns.com",
    "s3.amazonaws.com",
    "api.githubcopilot.com",
    "api.individual.githubcopilot.com",
    "api-edge.cognitive.microsofttranslator.com",
    "login.microsoftonline.com",
    "translate.yandex.net",
    # ── AI 服务端点 ──
    "api.anthropic.com", "console.anthropic.com", "www.anthropic.com",
    "claude.ai", "chatgpt.com", "api.openai.com", "auth.openai.com",
    "api.deepseek.com", "api.groq.com", "openrouter.ai", "ollama.com",
    "grok.com", "api.hyperbolic.xyz", "app.hyperbolic.xyz",
    "docs.hyperbolic.xyz", "google.serper.dev", "api.together.xyz",
    "api.novita.ai", "www.perplexity.ai", "ideogram.ai", "www.meta.ai",
    "api.wit.ai", "serpapi.com", "api.deepl.com", "api.deepgram.com",
    "api.zerogpt.com",
    # ── 通讯 / 社交 / webhook 端点 ──
    "api.telegram.org", "core.telegram.org", "discord.com",
    "discordapp.com", "canary.discord.com", "cdn.discordapp.com", "wa.me",
    "web.whatsapp.com", "hooks.slack.com", "twitter.com", "www.twitter.com",
    "api.twitter.com", "publish.twitter.com", "x.com",
    "cdn.syndication.twimg.com", "api.fxtwitter.com", "graph.facebook.com",
    "www.facebook.com", "www.messenger.com", "graph.instagram.com",
    "www.instagram.com", "www.linkedin.com", "gql.twitch.tv",
    "api.frankerfacez.com", "kick.com", "soundcloud.com", "vimeo.com",
    "player.vimeo.com", "www.tiktok.com", "ntfy.sh", "api.web3forms.com",
    # ── 粘贴 / 请求桶 ──
    "pastebin.com", "webhook.site", "httpbin.org", "rentry.co",
    "hastebin.com",
    # ── 回连探测 / IP echo(含本项目自己的数据提供方)──
    "api.ipify.org", "icanhazip.com", "api.myip.com", "ip-api.com",
    "ipapi.co", "ipinfo.io", "ipwho.is", "api.ip.sb", "get.geojs.io",
    "freegeoip.app", "api.bigdatacloud.net", "api.exchangerate-api.com",
    # ── 大厂公开端点 / 公共 CDN ──
    "dns.google", "www.bing.com", "adservice.google.cf",
    "adservice.google.ga", "adservice.google.ml", "www.youtube.com",
    "img.youtube.com", "i.ytimg.com", "api.amazon.com", "www.amazon.com",
    "api.dropboxapi.com", "content.dropboxapi.com", "www.dropbox.com",
    "archive.org", "web.archive.org", "en.wikipedia.org",
    "en.wiktionary.org", "api.wikitree.com", "gitee.com", "codeberg.org",
    "gitcode.com", "hub.fastgit.xyz", "ghproxy.net", "ghfast.top",
    "kkgithub.com", "github.moeyy.xyz", "bun.sh", "deno.land",
    "get.docker.com", "www.apple.com", "api.appstoreconnect.apple.com",
    "cdn.sheetjs.com", "cdn.tailwindcss.com", "cdn.statically.io",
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
    # ── 云厂商 / 商户 / SaaS API ──
    "api.digitalocean.com", "api.linode.com", "api.vultr.com",
    "api.stripe.com", "dashboard.stripe.com", "api.coingecko.com",
    "api.hubapi.com", "cdp.customer.io", "us.i.posthog.com",
    "api.freemius.com", "api.emailjs.com", "api.lemonsqueezy.com",
    "api.gumroad.com", "api.moonpay.com", "ko-fi.com", "api.paystack.co",
    "boards-api.greenhouse.io", "rest.gohighlevel.com",
    "api.dexscreener.com", "api.openchain.xyz", "api.notion.com",
    "app.notion.com", "www.notion.so", "huggingface.co",
    "api.smith.langchain.com", "docs.langchain.com", "mui.com",
    "reactjs.org", "astral.sh", "brew.sh", "sh.rustup.rs",
    "rpm.nodesource.com", "curl.se", "semgrep.dev", "cal.com", "bsky.app",
    "api.iconify.design", "wttr.in", "www.random.org",
    "api.openweathermap.org", "geocoding-api.open-meteo.com",
    "nominatim.openstreetmap.org", "overpass-api.de", "api.opencagedata.com",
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
    留痕口径,wave-2 brief §11);不在 → None。"""
    h = host.strip().lower().rstrip(".")
    if not h:
        return None
    suffix = _match_suffix(h, SHARED_INFRA_SUFFIXES)
    if suffix is not None:
        return f"shared-infrastructure:{suffix}"
    if h in SHARED_SERVICE_HOSTS:
        return f"shared-service:{h}"
    return None


def reserved_domain_reason(host: str) -> Optional[str]:
    """RFC 2606 / 6761/6762 保留域(review-1501 P1-1 ③):``example.*``
    整串或 ``.test`` / ``.invalid`` / ``.localhost`` / ``.example`` 后缀
    → ``reserved-domain:<条目>``(按类计数,进各源拒绝分账);不在 →
    None。evil.com / malicious.com 这类「长得像测试但实为注册域」的名字
    不在这里——照收为证据,待人裁(review-1501 P1-1)。"""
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
