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
  likely researcher artifacts) and ephemeral tunnels (``ngrok-free.app`` —
  attacker OR researcher, never evidence that the host itself is malicious).
- Shared cloud-vendor SERVICE endpoints (EXACT host match — deliberately
  narrower than the wave-2 brief's substring heuristic: per-tenant deploys
  on shared platforms such as ``*.workers.dev`` / ``*.pages.dev`` /
  ``*.onrender.com`` / S3 buckets are attacker-deployed content and stay in
  as evidence; only vendor-owned endpoints that any server may call are
  excluded). "A package contacted this endpoint" is not evidence the
  endpoint is malicious (#1455 PR lists the vetting).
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
    # 临时隧道(ngrok 免费档;同族 trycloudflare.com 未入表,#1455 待人裁)
    "ngrok-free.app",
)

# 云厂商 / 共享服务端点:逐条核过的厂商自有主机(任何服务器都可能调;
# 「某个包联系过它」不构成对端点的指控)。与后缀表不同,这里整串相等
# 才命中——子域不外溢。
SHARED_SERVICE_HOSTS = frozenset({
    "checkip.amazonaws.com",
    "cloudflare-dns.com",
    "s3.amazonaws.com",
    "api.githubcopilot.com",
    "api.individual.githubcopilot.com",
    "api-edge.cognitive.microsofttranslator.com",
    "login.microsoftonline.com",
    "translate.yandex.net",
})


def shared_infra_reason(host: str) -> Optional[str]:
    """Host 在共享基础设施后缀表或共享服务端点表里 → 返回可对账的跳过
    原因串(``shared-infrastructure:<后缀>`` / ``shared-service:<主机>``
    ——原因串进各源 harvest_keys 的拒绝分账,可数、可对账,波内跳行
    留痕口径,wave-2 brief §11);不在 → None。"""
    h = host.strip().lower().rstrip(".")
    if not h:
        return None
    for suffix in SHARED_INFRA_SUFFIXES:
        if h == suffix or h.endswith("." + suffix):
            return f"shared-infrastructure:{suffix}"
    if h in SHARED_SERVICE_HOSTS:
        return f"shared-service:{h}"
    return None
