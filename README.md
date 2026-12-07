# <img src="assets/logo.svg" width="28" alt="logo" style="vertical-align: -6px"> IP Radar

**English** | [简体中文](README.zh-CN.md)

![IP Radar — self-hosted IP intelligence](assets/social-preview.png)

**Pull 73 public sources into your own box — a full IP profile, not just a threat verdict.** Every lookup comes back with a plain-words verdict — evidence, confidence, geo · city · ASN, cloud/hosting, proxy · VPN · Tor, service identity, all at once. One command, self-hosted.

[![License: AGPL v3](https://img.shields.io/badge/License-AGPL_v3-blue.svg)](LICENSE)
![Docker](https://img.shields.io/badge/Docker-one%20container-2496ED?logo=docker&logoColor=white)
![Python 3.12+](https://img.shields.io/badge/Python-3.12%2B-3776AB?logo=python&logoColor=white)
![FastAPI](https://img.shields.io/badge/FastAPI-009688?logo=fastapi&logoColor=white)
![React 19](https://img.shields.io/badge/React-19-61DAFB?logo=react&logoColor=white)

[![Live Demo](https://img.shields.io/badge/%F0%9F%93%A1_Live_Demo-ipradar.huxiao0207.dpdns.org-FF6B35?style=for-the-badge)](https://ipradar.huxiao0207.dpdns.org)

> The live demo runs in read-only mode (sources & updates disabled; queries fully working). Self-host to unlock everything.
>
> **Can't reach the demo?** If it fails on only one network (e.g. your home network), your router's DNS filter may be blocking `dpdns.org`, a free shared domain — reported with eero Plus "Advanced Security". How it shows up and what to do: [#281](https://github.com/steponeerror/ip-radar/discussions/281).

<p align="center">
<table>
  <tr>
    <td width="50%" align="center"><img src="assets/hero-malicious.png" alt="Malicious IP lookup result"><br><sub>☠️ Malicious IP — per-source evidence + confidence-scored verdict</sub></td>
    <td width="50%" align="center"><img src="assets/feature-geo.png" alt="Clean IP geo enrichment"><br><sub>🌱 Clean IP — geo · city · ASN enrichment</sub></td>
  </tr>
</table>
</p>

<p align="center">
<sub>🚀 Try it in the <a href="https://ipradar.huxiao0207.dpdns.org">live demo</a> — click a sample:</sub><br>
<b><a href="https://ipradar.huxiao0207.dpdns.org/?ip=45.148.10.238">☠️ Malicious IP</a> · <a href="https://ipradar.huxiao0207.dpdns.org/?ip=185.220.101.1">🕵️ Tor/VPN exit</a> · <a href="https://ipradar.huxiao0207.dpdns.org/?ip=1.12.0.72">🌱 Clean IP</a></b>
</p>

## Quick Start

The whole stack — FastAPI backend + built frontend — runs in one container. Docker Compose v2.24+ required (`docker compose version` to check).

```bash
git clone https://github.com/steponeerror/ip-radar.git
cd ip-radar
docker compose up -d --build
```

Open http://127.0.0.1:8000. The container is reachable within seconds — a banner at the top tracks the keyless feeds' download/build progress live (all but the 7 keyed sources, including geo/city/ASN, the major blocklists and cloud ranges), and queries unlock automatically once the build settles. Subsequent starts load from the `ipradar-data` volume in seconds.

**All but 7 feeds need zero API keys.** To light up the 7 keyed sources (they share 5 keys — OTX across two feeds, abuse.ch across two), drop the keys into `.env.local` (gitignored, overrides `.env`) — or paste them into the admin console's Sources-tab key fields (a key filled on the web page takes effect on the next refresh, no restart):

```bash
cp .env .env.local   # then open .env.local in any editor, fill keys
docker compose up -d
```

| Source | Variable | Get a key |
|---|---|---|
| ipinfo_lite | `IPINFO_TOKEN` | <https://ipinfo.io/account/token> |
| abuseipdb | `ABUSEIPDB_API_KEY` | <https://www.abuseipdb.com/account> |
| otx | `OTX_API_KEY` | <https://otx.alienvault.com/settings> |
| otx_subscribed | `OTX_API_KEY`（与 otx 共用） | <https://otx.alienvault.com/settings> |
| ip2proxy | `IP2PROXY_TOKEN` | <https://www.ip2location.com/> |
| threatfox / urlhaus | `ABUSECH_AUTH_KEY`（两源共用） | <https://auth.abuse.ch/> 注册 Auth-Key;钥在导出 URL 路径内,日志已打码 |

Slow npm/pip downloads (common on CN networks)? Pass mirror build-args:

```bash
docker compose build --build-arg PIP_INDEX_URL=https://pypi.tuna.tsinghua.edu.cn/simple \
                      --build-arg NPM_REGISTRY=https://registry.npmmirror.com
```

Notes:

- The port binds to `127.0.0.1` by default; to go LAN/public, edit `ports` in `docker-compose.yml` — same-origin web use needs no key; programmatic/API access requires an API key issued from `/admin` (unlock it via the admin env block in `docker-compose.yml`).
- Behind a reverse proxy set `IP_RADAR_PROXY_HEADERS=1` (trusted proxies default `172.16.0.0/12`, override via `IP_RADAR_FORWARDED_ALLOW_IPS`, see `docker-compose.yml`) — otherwise per-IP rate limits only see the proxy IP.
- Each feed has its own usage terms; commercial use is your responsibility (this repo's AGPL-3.0 covers code only).
- Upgrade: `git pull && docker compose up -d --build` — the data volume stays in place. **One-time exception for upgrades to the non-root release**: stop the container and chown the existing volume once — `docker run --rm -v ip-lookup-tool_ipradar-data:/mnt alpine chown -R 10001:10001 /mnt` — before `up -d`; see [Updating](#updating).
- Disk: budget ≥6 GB for the data volume.

Everything after `docker compose up` — reading the results page, the admin console, the full API surface, backup/upgrade/alert runbooks — lives in the **[User Manual](MANUAL.md)** ([简体中文](MANUAL.zh-CN.md)).

## Desktop Companion

<p align="center">
  <img src="assets/desktop-hero.png" alt="IP Radar Desktop — tray companion"><br>
  <sub>🖥️ Tray-resident companion — hotkey → clipboard IPs → side-by-side verdicts, batch included</sub>
</p>

[IP Radar Desktop](https://github.com/steponeerror/ip-radar-desktop) takes the same lookups to your desktop: a tray-resident app where one global hotkey looks up whatever IP is on your clipboard — every source's verdict side by side, whole lists in one shot. Installers for Linux / macOS / Windows live on the [Releases page](https://github.com/steponeerror/ip-radar-desktop/releases).

## Features

- **Works out of the box** — first start downloads and builds every keyless feed into millions of records (live count: `/api/db-status`).
- **Cold start doesn't block** — the container opens within seconds; queries unlock only when the keyless feeds are fully built. Never a verdict on half a dataset.
- **A verdict, not a pile of lists** — one line of conclusion per IP, per-source evidence on the table, 0-100 confidence (log-odds Bayesian fusion: source reliability → logit coefficients, 60-day half-life decay on threat assertions, cross-source corroboration; 0 = no evidence, not innocence; scalar fields don't decay).
- **Geo · City · ASN** — dual city sources (GeoLite2 + DB-IP), iptoasn for the ASN, plus CN ISP classification incl. HK/MO/TW.
- **Proxy · VPN · Tor · CDN · cloud, spotted at a glance** — live-checked proxy lists, VPN ranges (incl. NordVPN & ProtonVPN), Tor exits, the big three CDNs' edges, and eight cloud publishers' hosting ranges (AWS · Google · Azure · Oracle · Alibaba · Vultr · Linode · DigitalOcean — one fused source, per-feed health), all labeled; known infra also shows its service identity (8.8.8.8 → DNS · Google Public DNS).
- **IPv6 lookups too** — bare v6 and small v6 CIDRs resolve with geo · city · ASN · VPN · CDN · DROP ranges; geo/city/ASN, cloud-provider ranges, CDN edges and DROPv6 all carry v6; most threat lists have no v6 upstream — shown honestly as no-records.
- **Day/night theme toggle** — light and dark themes one click apart; your choice is remembered and restored before first paint, so no flash of the wrong theme.
- **One container, memory that behaves** — concurrency bends to host RAM; background refresh staggered per source: daily feeds 2×/day, weekly 1×/week, each at a fixed offset time.
- **STIX 2.1 export** — `/api/lookup/{ip}/stix`; the image ships with `stix2` pre-installed (requirements.txt), so the export works out of the box.

## Architecture

```mermaid
flowchart TD
    A["Public sources<br/>(keyless auto + 7 keyed)"] --> B["Cold-start download /<br/>30-min scan · per-source 12h staggered refresh slots"]
    B --> C["Per-source parsers<br/>(classification pipeline)"]
    C --> D["LMDB store<br/>(named volume · mmap)"]
    D --> E["Fusion at query time<br/>(log-odds · corroboration · decay)"]
    E --> F["FastAPI"]
    F --> G["React UI"]
```

Stored, fused, and queried on your own machine — your lookups never leave it.

## API

Open http://127.0.0.1:8000 and type any IP: verdict, per-source evidence, and geo/ASN come back together. The API works directly too. Programmatic calls need an API key — first unlock the commented-out admin env block in `docker-compose.yml` and restart, then issue a key at `/admin`; the same-origin web page needs none (send it as `-H "Authorization: Bearer <key>"`).

```bash
# core lookup (needs a key — see above)
curl -s http://127.0.0.1:8000/api/lookup/1.12.0.1
# → {"ip":"1.12.0.1","country":{"value":"CN",..},"city":{"value":"Guangzhou",..},"asn":{"value":132203,..},"classifications":{..},"attributes":{..}}

# record count & status
curl -s http://127.0.0.1:8000/api/db-status
```

The other management endpoints (sources / eval / update-db / tasks / events, …) are cataloged end-to-end in the [User Manual → API reference](MANUAL.md#7-api-reference); the UI triggers refreshes with one click too. Don't expose the port to untrusted networks.

### Security notes

- The same-origin web tier is browser convenience, not an auth boundary: a raw HTTP client can claim any `Host`/`Origin`. If the port is reachable from an untrusted network, the real fence is API keys (`/admin`) or a `Host`-validating reverse proxy (Caddy/Nginx site match).
- Source catalog (`/api/sources`) and eval report cards (`/api/eval*`) are admin-only — sign in at `/admin`.
- `/docs` / `/redoc` / `/openapi.json` are disabled by default; set `IP_RADAR_ENABLE_DOCS=1` to enable (dev convenience — keep off on public deployments).

### Public-demo guard (opt-in)

For any instance exposed to the public internet, an opt-in guard middleware hides the write/internal surface from anonymous visitors. Three knobs, all off by default (zero behavior change for self-hosting): `IP_RADAR_PUBLIC_DEMO=1` enables it; `IP_RADAR_DEMO_ADMIN_IPS` and `IP_RADAR_DEMO_TRUST_XFF=1` control the maintainer exemption. Full endpoint semantics, exemptions, and the XFF-trust security premise: [`deploy/README.md`](deploy/README.md).

### Fail2ban integration: ask before you ban

`scripts/fail2ban/ipradar.conf` is a fail2ban action that triages every ban against your local IP Radar verdict first: confirmed-malicious IPs (confidence ≥ 70, tunable) go on a persistent long-ban list; CDN/infra edges skip the ban entirely with a loud log line — no more banning Cloudflare. Install & options: [`scripts/fail2ban/README.md`](scripts/fail2ban/README.md).

### Graylog integration: log enrichment

Use Graylog's built-in Lookup Tables (HTTP JSONPath adapter) to turn source IPs into country, ASN, and a fused threat verdict (`threat.verdict` / `threat.confidence`) — no plugin, unlimited local lookups, nothing leaves the machine. Step-by-step config + pipeline rules: [`integrations/graylog/README.md`](integrations/graylog/README.md).

### Wazuh integration: alert enrichment (local alternative to the VirusTotal integration)

`integrations/wazuh/custom-ipradar` enriches every IP-bearing Wazuh alert into an ECS `threat.indicator` follow-up alert — unlimited local lookups, your alert IPs never leave the machine. Install, ossec.conf snippet, and sample alert: [`integrations/wazuh/README.md`](integrations/wazuh/README.md).

## Adding Sources with AI

The repo ships three AI agent skills (`.pi/skills/`) — with an agent that loads project-level skills (e.g. [pi](https://github.com/earendil-works/pi)), one sentence lets AI wire the source in for you:

| Skill | When | Example |
|---|---|---|
| `discover-intel-sources` | No source picked yet; want an evaluated shortlist | "Find me a few threat-intel sources worth adding" |
| `add-intel-source` | A specific source is chosen; wire it in end-to-end | "Add GreyNoise" |
| `manage-intel-source` | Manage existing sources: health-check, update, replace | "Check the health of all sources" |

## Data Sources & Acknowledgments

Every dataset below belongs to its provider — thank you for keeping them open and maintained. 🔑 = needs a free/paid API key (where to put it: [Quick Start](#quick-start)); `*` = aggregator, credit flows to the upstream list maintainers.

### Threat Reputation

| Source | Provider | Contributes | 🔑 |
|---|---|---|---|
| abuseipdb | [AbuseIPDB](https://www.abuseipdb.com/) | Most-reported attacker IPs | 🔑 |
| otx | [AlienVault OTX](https://otx.alienvault.com/) | Community threat pulses (IPv4 indicators) | 🔑 |
| otx_subscribed | [AlienVault OTX](https://otx.alienvault.com/) | Subscribed pulse library (curated honeypots / C2 lists) | 🔑 |
| spamhaus | [Spamhaus](https://www.spamhaus.org/drop/) | DROP/EDROP hijacked ranges | |
| stopforumspam | [StopForumSpam](https://www.stopforumspam.com/) | Forum-spammer IPs (365-day window, report counts) | |
| threatfox | [abuse.ch](https://threatfox.abuse.ch/) | Malware IOC feed (CSV/ZIP; v2 认证导出) | 🔑 |
| urlhaus | [abuse.ch](https://urlhaus.abuse.ch/) | Malicious URLs → IPs (v2 认证导出) | 🔑 |
| tweetfeed `*` | [TweetFeed](https://github.com/0xDanielLopez/TweetFeed) | Crowd-sourced IOCs from X/Twitter | |
| ipsum `*` | [IPsum](https://github.com/stamparm/ipsum) | Daily compile of many public blocklists | |
| firehol `*` | [FireHOL](https://github.com/firehol/blocklist-ipsets) | Level1/2 + abusers/proxies/webserver sublists | |
| blocklist_de `*` | [Blocklist.de](https://www.blocklist.de/) | 10 attack-type sublists + aggregate | |
| emerging_threats | [Proofpoint ET](https://rules.emergingthreats.net/) | Provenance-curated firewall blocklist | |
| binarydefense | [Binary Defense](https://www.binarydefense.com/banlist.txt) | Honeypot attacker banlist | |
| bruteforce | [BruteForceBlocker](https://danger.rulez.sk/) | SSH brute-force attacker IPs | |
| ciarm | [CINS Army](https://cinsscore.com/) | Passive-reputation bad-guys list | |
| greensnow | [GreenSnow](https://greensnow.co/) | Compromised-host blocklist | |
| dataplane | [Dataplane.org](https://dataplane.org/) | Rolling 7-day sensor signals (merged) | |
| dshield | [DShield](https://feeds.dshield.org/block.txt) | Top-attacker /24 blocks (attack counts) | |
| f3csystems | [f3cSystems](https://github.com/f3cSystems/BlockList_IP) | Honeypot scanner blocklist (Sekoia sensors) | |
| reportedip | [ReportedIP](https://github.com/reportedip/reportedip-blacklist) | WordPress-honeypot community reputation | |
| siberkapan | [SiberKapan](https://siberkapan.org/) | Turkish honeypot-network sensor blocklist | |
| threatcluster | [ThreatCluster](https://threatcluster.io/) | Curated high-confidence malicious IPs | |
| turris_greylist | [Turris Sentinel](https://view.sentinel.turris.cz/greylist-data/) | Distributed-router greylist (protocol probes) | |
| drb_ra `*` | [C2IntelFeeds](https://github.com/drb-ra/C2IntelFeeds) | Aggregated C2 IPs (30-day hunts) | |
| knock_knock | [Knock-Knock](https://knock-knock.net/blocklist) | 13-protocol honeypot attacker blocklist (month window) | |
| rtbh | [RTBH.com.tr](https://www.rtbh.com.tr/) | Turkish 54-sensor DDoS-source RTBH list | |
| scanner_ranges | [MISP warninglists](https://github.com/MISP/misp-warninglists) · [Palo Alto Xpanse](https://cortex-docs.paloaltonetworks.com/cortex-xpanse/reference/scanning-activity) | Scanner vendors' self-reported ranges — 66 MISP `*-scanning` lists + Xpanse's official page | |
| sw_scanners | [ShadowWhisperer/IPs](https://github.com/ShadowWhisperer/IPs) | Self-collected scanner IP list (vendor-tagged rows, daily) | |
| sw_threats | [ShadowWhisperer/IPs](https://github.com/ShadowWhisperer/IPs) | Self-collected threat IP list (per-row category / first-seen) | |
| myip_ms | [myip.ms](https://myip.ms/) | Active blacklist from own web crawlers + user abuse reports (10-day rolling window) | |
| cps_collected_iocs `*` | [CriticalPathSecurity](https://github.com/CriticalPathSecurity/Public-Intelligence-Feeds) | CPS's own collected-IOC aggregate (bare IPs) | |
| malicious_ip `*` | [romainmarcoux/malicious-ip](https://github.com/romainmarcoux/malicious-ip) | Five-shard union blocklist (~1M distinct IPs, regenerated hourly) | |
| ustc_blackip | [USTC](https://blackip.ustc.edu.cn/) | Campus self-protection blacklist (~15 years running; unban needs human review) | |
| mirage_feed | [OffSeq Mirage](https://github.com/offseq/mirage-feed) | Multi-sensor honeypot attacker records (7-day window, tags / ATT&CK / CVE-KEV / confidence) | |
| honeypot_fyi | [honeypot.fyi](https://honeypot.fyi/) | Multi-protocol honeypot-fleet attacker blocklist (rolling since 2024, per-IP hit counts) | |
| gorkemgun_sgb_blocklist | [gorkemgun/sgb-blocklist](https://raw.githubusercontent.com/gorkemgun/sgb-blocklist/main/ipv4.txt) | plain text 行式清单:文件头为 4 行 `#` 注释(标题/Source/Records/Last change),随后每行一个裸 IPv4 地址(数值排序)。无 CSV… (fleet-lifted #366) | |
| blocklist_netua | [blocklist.net.ua](https://blocklist.net.ua/) | Ukrainian community ban list (WAF and abuse bans; a row leaves the list once its unban date passes) | |
| echelon | [Echelon Labs](https://echelonlabs.co/) | Per-tag blocklists from a honeypot sensor network (61 behaviour tags) | |
| nerd_medconf | [CESNET NERD](https://nerd.cesnet.cz/) | Medium-confidence reputation IPs (computed upstream from several public lists) | |
| voipbl | [voipbl.org](https://www.voipbl.org/) | VoIP/SIP scanning and registration brute-force list (mostly single addresses, some netblocks) | |
| maltrail_mass_scanner | [maltrail](https://github.com/stamparm/maltrail) | Curated list of mass-scanner addresses (research and commercial scanners), with the operator name on most rows | |

### Geo & ASN

| Source | Provider | Contributes | 🔑 |
|---|---|---|---|
| geolite_city | [MaxMind GeoLite2](https://github.com/P3TERX/GeoLite.mmdb) | City / geo per IP | |
| dbip_city | [DB-IP](https://db-ip.com/db/lite.php) | City-lite — 2nd city voting source | |
| iptoasn | [IPtoASN](https://iptoasn.com/) | ASN + AS-name ranges | |
| cn_isp | [clang.cn ISP ranges](https://ispip.clang.cn/) | China ISP classification (mainland + HK/MO/TW) | |
| ipinfo_lite | [IPinfo](https://ipinfo.io/) | Country / ASN / ranges enrichment | 🔑 |
| rir_delegated | [AFRINIC](https://ftp.afrinic.net/pub/stats/afrinic/) · [APNIC](https://ftp.apnic.net/stats/apnic/) · [ARIN](https://ftp.arin.net/pub/stats/arin/) · [LACNIC](https://ftp.lacnic.net/pub/stats/lacnic/) · [RIPE NCC](https://ftp.ripe.net/pub/stats/ripencc/) | Delegated-extended registry files — allocation date / registry country / status per range | |
| rir_abuse | [RIPE NCC](https://ftp.ripe.net/ripe/dbase/) · [AFRINIC](https://ftp.afrinic.net/pub/dbase/) | Registry abuse-mailbox contacts per netblock (RPSL full dumps) | |
| rir_org | [RIPE NCC](https://ftp.ripe.net/ripe/dbase/) · [AFRINIC](https://ftp.afrinic.net/pub/dbase/) · [APNIC](https://ftp.apnic.net/apnic/whois/) · [ARIN](https://ftp.arin.net/pub/resource_registry_service/) | Registered organization name per netblock (RPSL full dumps + ARIN networks.csv) | |
| caida_asorg | [CAIDA](https://www.caida.org/catalog/datasets/as-organizations/) | AS-to-organization mapping (monthly snapshots, joined at query time) | |
| metowolf_iplist | [metowolf/iplist](https://raw.githubusercontent.com/metowolf/iplist/master/data/special/china.txt(姊妹清单同仓 data/country/<CC>.txt 与 data/isp/<name>.txt)) | 纯文本行式 CIDR 清单,每行一条 IPv4 CIDR,无表头无注释,UTF-8,LF;special/china.txt 共约 5569 行 (fleet-lifted #366) | |
| misakaio_chnroutes2 | [misakaio/chnroutes2](https://raw.githubusercontent.com/misakaio/chnroutes2/master/chnroutes.txt) | plain text 行式 CIDR 清单:首两行为 # 注释头(含 dump 时间戳与聚合统计),随后每行一条 IPv4 CIDR,共约 3904 条前缀(含 IPv4 段;该 … (fleet-lifted #366) | |
| gaoyifan_china_operator_ip | [gaoyifan/china-operator-ip](https://raw.githubusercontent.com/gaoyifan/china-operator-ip/ip-lists/china.txt) | plain text 行式 CIDR 清单，每行一个 CIDR（IPv4: china.txt；IPv6: china6.txt；合并: china46.txt；另有 chinan… (fleet-lifted #366) | |

### Network Assets

| Source | Provider | Contributes | 🔑 |
|---|---|---|---|
| ip2proxy | [IP2Location](https://www.ip2location.com/) | PX2 LITE proxy ranges | 🔑 |
| proxyscrape | [ProxyScrape](https://github.com/proxyscrape/free-proxy-list) | Open proxy IPs | |
| tor_exits | [Tor Project](https://check.torproject.org/exit-addresses) | Tor exit node addresses | |
| danmeuk_tor | [dan.me.uk](https://www.dan.me.uk/torlist/) | Full Tor relay list (~11k nodes) — second `is_tor` witness | |
| x4bnet_vpn | [X4BNet](https://github.com/X4BNet/lists_vpn) | VPN ranges | |
| nordvpn | [NordVPN](https://github.com/mthcht/awesome-lists) | NordVPN server ranges (mirror) | |
| protonvpn | [ProtonVPN](https://github.com/mthcht/awesome-lists) | ProtonVPN server ranges (mirror) | |
| hookzof | [hookzof](https://github.com/hookzof/socks5_list) | Live-checked SOCKS5 proxies | |
| thespeedx | [TheSpeedX](https://github.com/TheSpeedX/PROXY-List) | Live-checked HTTP proxies | |
| cdn_edges | [CloudFront](https://ip-ranges.amazonaws.com/ip-ranges.json) · [Cloudflare](https://www.cloudflare.com/ips-v4) · [Fastly](https://api.fastly.com/public-ip-list) | CDN edge ranges | |
| cloud_ranges | [AWS](https://ip-ranges.amazonaws.com/ip-ranges.json) · [Google](https://www.gstatic.com/ipranges/goog.json) · [Azure](https://www.microsoft.com/en-us/download/details.aspx?id=56519) · [Oracle](https://docs.oracle.com/iaas/tools/public_ip_ranges.json) · [Alibaba](https://cloud-ip-ranges.com/) · [Vultr](https://geofeed.constant.com/) · [Linode](https://geoip.linode.com/) · [DigitalOcean](https://www.digitalocean.com/geo/google.csv) | Cloud / hosting ranges — eight publisher feeds behind one source; partial-failure tolerant (a failed feed keeps its last snapshot) | |
| infra_services | curated | Public DNS resolvers / NTP infrastructure (root servers moved to `root_servers`) | |
| root_servers | [IANA](https://www.internic.net/domain/named.root) | IANA root hints (named.root) | |
| dns_public | [DNSCrypt](https://github.com/DNSCrypt/dnscrypt-resolvers) | Community public DNS resolver endpoints (public-resolvers.md, sdns stamps decoded) | |
| cloudzy | [Cloudzy (CPS mirror)](https://github.com/CriticalPathSecurity/Public-Intelligence-Feeds) | Cloudzy VPS / hosting ranges (asset statement, no accusation) | |
| anycast_census | [UT-Dallas Anycast Census](https://manycast.net/) | Measured anycast /24 prefixes (~41k; partial prefixes excluded) | |
| insightflare_asn_blocklist | [InsightFlare/asn-blocklist](https://raw.githubusercontent.com/InsightFlare/asn-blocklist/main/dist/hosting.txt) | 纯文本行式 ASN 清单:每行一个 `AS<编号>`(裸整数 ASN 带 AS 前缀,无 CIDR、无注释、无表头,行尾 \n)。同一 dist/ 目录还按 PeeringDB 网… (fleet-lifted #366) | |
| vps_providers | curated | Self-built VPS vendor → ASN table (41 ASNs, each RIPEstat holder-verified 2026-12-04); `service=vps` advisory only, no scoring (#824) | |
| vps_geofeeds | [Contabo](https://geofeed.contabo.de/geofeed.csv) · [BlueVPS](https://geofeed.bluevps.com/geofeed.csv) · [HostHatch](https://hosthatch.com/geofeed) · [WebHorizon](https://webhorizon.net/geofeed) · [InterServer](https://my.interserver.net/geofeed.csv) · [HostDare](https://hostdare.com/geofeed.csv) · [AdvinServers](https://raw.githubusercontent.com/Advin-Servers/geofeed/main/geofeed.csv) · [DMIT](https://noc.dmit.com/dns/ipgeo) · [QuickPacket](https://as46261.net/geofeed.txt) · [Enzu](https://portal.enzu.com/geofeed/geofeed.csv) · [AEZA](https://aeza.net/static/ipv4_f.csv) · [xTom](https://geofeed.xtom.de/files/as-xtom.csv) · [Kamatera](https://www.kamatera.com/geofeed.csv) · [Hetzner](https://www.hetzner.com/geofeed.csv) · [FlokiNET](https://flokinet.is/geofeed.csv) · [UpCloud](https://upcloud.com/geofeed.csv) · [Limestone Networks](https://geofeed.limestonenetworks.com/geofeed.csv) · [IT7](https://deploy.sioru.net/geofeed/feed.csv) · [Namecheap](https://geofeed.web-hosting.com/geofeed.csv) · [Spartan Host](https://spartanhost.org/includes/spartanhost-geofeed.csv) · [HostEONS](https://hosteons.com/hosteons.geofeed.txt) | VPS vendor self-published geofeed prefixes (RFC 8805) — 21 official vendor feeds behind one source, per-vendor identity on each prefix; partial-failure tolerant; `service=vps` advisory only, no scoring (#829+#830) | |
| az0_vpn_ip | [az0/vpn_ip](http://az0-vpnip-public.oooninja.com/ip.txt) | 纯文本行式:首行内部时间戳注释(# 2026-11-20T12:28:15Z),其后每行一个 IPv4 地址,行内 # 后缀标注来源供应商(如 ' # windscribe'),非… (fleet-lifted #366) | |

## Development

**Dev mode** (frontend hot-reload on :5173, backend API on :8000):

```bash
./dev.sh
```

**Or run each side yourself** (mind: `--host 0.0.0.0` exposes the API to your LAN/public network — web visitors query keylessly, programmatic callers need a key; use only if you know what you're doing):

```bash
# backend (first run: python3 -m venv .venv && .venv/bin/pip install -c constraints.txt -r requirements-dev.txt)
cd backend && source .venv/bin/activate
uvicorn main:app --reload --host 0.0.0.0 --port 8000

# frontend
cd frontend && npm run dev
```

**Production-style** (builds frontend, serves everything on :8000):

```bash
./start.sh
```

### Eval layer

The eval layer emits two kinds of reliability numbers side by side: the
declared `r` (hand-set per source, production-authoritative) and measured
cross-source consistency (θ) — a reliability estimate derived from how much independent sources corroborate each other (advisory). It is never an accuracy
claim and never feeds the production weights automatically — adopting a
measured value requires a human-reviewed PR referencing the eval report.

Run it from `backend/` via `python -m ipdb._eval`: `--audit` (source-overlap audit —
copying-direction verdicts over persisted model history, advisory),
`--anchors` (known-answer regression gate; exit 1 on any failure), and
`--dsem` (DS-EM fair fight: market vs declared vs π̂, advisory; π̂ = the
underlying truth-rate estimate computed by the eval harness). The
admin console's Sources tab shows the same two numbers side by side — measured cross-source consistency (θ)
(90% CI) beside each source's declared `r`.

## Tests

```bash
# backend
cd backend
[ -d .venv ] || python3 -m venv .venv
.venv/bin/pip install -c constraints.txt -r requirements-dev.txt
.venv/bin/python -m pytest -q

# frontend
cd frontend && npm test
```

## Updating

```bash
git pull && docker compose up -d --build
```

The data volume stays in place — no data migration on upgrades, **with a one-time exception**: upgrading to the non-root release (container runs as uid 10001) requires a one-time chown of the existing volume first, in order — `git pull` → `docker compose build` → `docker compose stop ipradar` → `docker run --rm -v ip-lookup-tool_ipradar-data:/mnt alpine chown -R 10001:10001 /mnt` → `docker compose up -d`. Skipping the chown does not crash anything: reads keep working and the healthcheck stays green while every write (rebuilds, alerts, auth) silently fails — the entrypoint now fails loud on this (`FATAL` in `docker logs`, exit 1), so upgrade before the fix-up release only via the order above.

The banner at the top tells you when a new release lands (hit "Check for updates" to refresh) with this exact command; an in-page "Update now" button can be enabled via the self-update mounts. **Note: under the non-root container the self-update mounts are non-functional** — uid 10001 can write neither the docker socket nor the root-owned `/app/repo`, so the button silently disappears. If you need one-click updates, override `user: "0:0"` in compose (abandoning the non-root hardening) or add the container to the docker group and chown the repo dir to 10001. The opt-in setup, its security caveats (docker.sock), and the maintainer release traps: [User Manual → Operations](MANUAL.md#9-operations).

### Backup & restore

All state lives in a single named volume (`ipradar-data` → `/app/data`): per-source raw downloads, LMDB epoch dirs with their sidecars, and the SQLite pair `auth.db`/`alerts.db` — rebuilds never write in place, so a volume copy taken with the container stopped is a complete, consistent backup. Stopped-copy recipe, hot-copy rules, restore verification, and what is (ir)replaceable: [User Manual → Operations](MANUAL.md#backup--restore).

### Source alerts (optional)

Notifications are **silent by default**. Set `IP_RADAR_ALERT_URLS` (any `environment` block, or `.env.local`) to a comma-separated list of [apprise](https://github.com/caronc/apprise)-style URLs — `mailto:`, Discord/Telegram/Lark webhooks — and you'll get one combined message when a source stops updating, keeps failing, or fails to load. Details: [User Manual → Operations](MANUAL.md#source-alerts-optional-silent-by-default).

## License

© 2026 steponeerror, licensed under [AGPL-3.0](LICENSE); each intelligence feed keeps its own terms.

If you cite, build on, or fork this project, please follow AGPL-3.0: keep this license and the copyright notice, and mark what you changed; if you offer a network service built on it, its source must also be released under AGPL-3.0. If this project helps your research, writing, or product, a citation is appreciated: `https://github.com/steponeerror/ip-radar`.

## About This Code

This project was written by vibe coding. It surely has its quirks and rough edges; please be understanding, and file an [issue](https://github.com/steponeerror/ip-radar/issues) when you spot one.

## Epilogue

My previous employer — a certain TJ threat-intelligence company: the atmosphere was friendly, the pace was gentle; they simply owed me over half a year of wages, and after labor arbitration, still did not pay.

To be honest, I hold no grudge against them — as a worker, we simply stand on different sides. That said, the way the company handled it was not right.

And banning my account — a perfectly normal one, using nothing but their free basic services? That was a bit much.

This project is dedicated to the legitimate rights of every worker — and to one simple belief: basic IP intelligence should be available to everyone.

## 404Starlink

<img src="assets/404starlink-logo.png" width="30%">

IP Radar has joined [404Starlink](https://github.com/knownsec/404StarLink)

## Friendly Links

- [LINUX DO — Developer Community](https://linux.do)
