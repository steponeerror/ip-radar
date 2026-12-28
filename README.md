# <img src="assets/logo.svg" width="28" alt="logo" style="vertical-align: -6px"> IP Radar

**English** | [简体中文](README.zh-CN.md)

![IP Radar — self-hosted IP intelligence](assets/social-preview.png)

**Pull 97 public sources into your own box — a full IP profile, not just a threat verdict.** Every lookup comes back with a plain-words verdict — evidence, confidence, geo · city · ASN, cloud/hosting, proxy · VPN · Tor, service identity, all at once. One command, self-hosted.

[![License: AGPL v3](https://img.shields.io/badge/License-AGPL_v3-blue.svg)](LICENSE)
![Docker](https://img.shields.io/badge/Docker-one%20container-2496ED?logo=docker&logoColor=white)
![Python 3.12+](https://img.shields.io/badge/Python-3.12%2B-3776AB?logo=python&logoColor=white)
![FastAPI](https://img.shields.io/badge/FastAPI-009688?logo=fastapi&logoColor=white)
![React 19](https://img.shields.io/badge/React-19-61DAFB?logo=react&logoColor=white)

[![Live Demo](https://img.shields.io/badge/%F0%9F%93%A1_Live_Demo-ipradar.huxiao0207.dpdns.org-FF6B35?style=for-the-badge)](https://ipradar.huxiao0207.dpdns.org)

> The live demo runs in read-only mode (sources & updates disabled; queries fully working). Self-host to unlock everything.
>
> **Can't reach the demo?** If it fails on only one network (e.g. your home network, while a phone hotspot works), your router's DNS filter may be blocking `dpdns.org`, a free shared domain suffix — reported with eero Plus "Advanced Security". Turning that filter off fixes it right away: full report in [#281](https://github.com/steponeerror/ip-radar/discussions/281). Other causes: the manual's [Troubleshooting](doc/MANUAL.md#8-troubleshooting).

**Privacy and outbound traffic**: IP Radar never fetches intelligence from online services and never hands your queries to a third party. The only outbound traffic is DNS: the recursive resolver bundled with this instance looks up, once a day, the domain names and URL hosts listed by your intel sources. Every resolution record carries the time it was observed, the resolver that answered, and the answer itself; the raw records are kept unchanged and can be replayed.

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

## What you get

- **One verdict, plus the evidence behind it** — every IP gets a plain-words verdict and a 0–100 confidence, with each source's say laid out; 0 means "no evidence", not innocence. How the confidence is computed: the manual's [Reading results](doc/MANUAL.md#3-reading-results).
- **Geo and ASN** — country, city, autonomous system (ASN), and the organization registered with the RIR; China's ISP classification (incl. HK/MO/TW) is recognized too.
- **Proxy · VPN · Tor · cloud, spotted at a glance** — live-checked proxy lists, VPN ranges (incl. NordVPN), Tor exits, three CDNs' edges (Cloudflare, Fastly, CloudFront), and eight cloud publishers' hosting ranges, all labeled; known infra also shows its service identity (8.8.8.8 → DNS · Google Public DNS).
- **IPv6 lookups too** — bare addresses and small CIDRs resolve directly; threat lists whose upstream has no v6 data say so honestly.
- **One container, the whole stack** — all but the 9 keyed sources need zero keys and build themselves on first start; concurrency bends to host RAM, refreshes are staggered per source, and every source has a 500 MB materialization memory budget; offline builds whose peak exceeds it are rejected; a few long-standing sources are already over 500 MB and each carries a higher limit of its own — rejected only past that limit. Light/dark themes are one click apart.

## Quick start

The whole stack — FastAPI backend + built frontend — runs in one container. Docker Compose v2.24+ required (`docker compose version` to check).

```bash
git clone https://github.com/steponeerror/ip-radar.git
cd ip-radar
docker compose up -d --build
```

Open http://127.0.0.1:8000. The container is reachable within seconds — a banner at the top tracks the keyless feeds' download/build progress live (all but the 9 keyed sources), and queries unlock automatically once the build settles. Subsequent starts load from the `ipradar-data` volume in seconds.

**All but 9 feeds need zero API keys.** To light up the 9 keyed sources (they share 6 keys — OTX across two feeds, abuse.ch across three), drop the keys into `.env.local` (gitignored, overrides `.env`) — or paste them into the admin console's Sources-tab key fields (a key filled on the web page takes effect on the next refresh, no restart):

```bash
cp .env .env.local   # then open .env.local in any editor, fill keys
docker compose up -d
```

| Source | Variable | Get a key |
|---|---|---|
| ipinfo_lite | `IPINFO_TOKEN` | <https://ipinfo.io/account/token> |
| abuseipdb | `ABUSEIPDB_API_KEY` | <https://www.abuseipdb.com/account> |
| otx | `OTX_API_KEY` | <https://otx.alienvault.com/settings> |
| otx_subscribed | `OTX_API_KEY` (shared with otx) | <https://otx.alienvault.com/settings> |
| ip2proxy | `IP2PROXY_TOKEN` | <https://www.ip2location.com/> |
| threatfox / urlhaus / malwarebazaar | `ABUSECH_AUTH_KEY` (shared by all three) | <https://auth.abuse.ch/> — register an Auth-Key; the key sits inside the export URL path and is masked in logs |
| ransomware_live | `RANSOMWARE_LIVE_API_KEY` | <https://www.ransomware.live/my/> — free key; the key travels in a request header, never in the URL |

Adding or retiring a source? The hand-written closing checklist (13 items) lives in the `add-intel-source` skill's「加/撤源收尾人写清单」section; derived numbers are written by `python3 scripts/check_source_counts.py --fix`.

Slow npm/pip downloads (common on CN networks)? Pass mirror build-args:

```bash
docker compose build --build-arg PIP_INDEX_URL=https://pypi.tuna.tsinghua.edu.cn/simple \
                      --build-arg NPM_REGISTRY=https://registry.npmmirror.com
```

Notes:

- The port binds to `127.0.0.1` by default; to go LAN/public, edit `ports` in `docker-compose.yml` — same-origin web use needs no key; programmatic/API access requires an API key issued from `/admin`.
- Behind a reverse proxy set `IP_RADAR_PROXY_HEADERS=1` (trusted proxies default `172.16.0.0/12`, override via `IP_RADAR_FORWARDED_ALLOW_IPS`, see `docker-compose.yml`) — otherwise per-IP rate limits only see the proxy IP.
- Each feed has its own usage terms; commercial use is your responsibility (this repo's AGPL-3.0 covers code only).
- Disk: budget ≥6 GB for the data volume. Upgrades: `git pull && docker compose up -d --build` — the data volume stays in place.

Day-to-day operations — upgrading, backups, alert notifications — live in the manual's [Operations](doc/MANUAL.md#9-operations) chapter.

Prefer it on your desktop? [IP Radar Desktop](https://github.com/steponeerror/ip-radar-desktop) is a tray-resident companion: one global hotkey looks up whatever IP is on your clipboard with every source's verdict side by side, and whole lists in one shot (Linux / macOS / Windows installers on the [Releases page](https://github.com/steponeerror/ip-radar-desktop/releases)).

## Using it

Open http://127.0.0.1:8000 and type any IP: verdict, per-source evidence, and geo/ASN come back together. Paste a list of IPs for a batch lookup; results export to CSV and STIX 2.1. The same-origin web page needs no key; programmatic calls need an API key — unlock the admin env block in `docker-compose.yml`, restart, then issue a key at `/admin`:

```bash
curl -s http://127.0.0.1:8000/api/lookup/1.12.0.1
# → {"ip":"1.12.0.1","country":{"value":"CN",..},"city":{"value":"Guangzhou",..},"asn":{"value":132203,..},"classifications":{..},"attributes":{..}}

curl -s http://127.0.0.1:8000/api/db-status     # record count & status
```

(Send the key as `-H "Authorization: Bearer <key>"`.) Every other endpoint is cataloged in the [User Manual → API reference](doc/MANUAL.md#7-api-reference).

Three ready-made integrations — all of them query your own instance and never send IPs to a third party:

- **fail2ban** — ask before you ban: confirmed-malicious IPs go on a persistent long-ban list; CDN/infra edges skip the ban. See [`scripts/fail2ban/README.md`](scripts/fail2ban/README.md).
- **Graylog** — turn source IPs in your logs into country, ASN, and a threat verdict with built-in Lookup Tables, no plugin. See [`integrations/graylog/README.md`](integrations/graylog/README.md).
- **Wazuh** — enrich every IP-bearing alert into an ECS `threat.indicator`; a local alternative to the VirusTotal integration. See [`integrations/wazuh/README.md`](integrations/wazuh/README.md).

### Security notes

- The same-origin web tier is browser convenience, not an auth boundary: a raw HTTP client can claim any `Host`/`Origin`. If the port is reachable from an untrusted network, the real fence is API keys (`/admin`) or a `Host`-validating reverse proxy (Caddy/Nginx site match).
- Source catalog (`/api/sources`) and eval report cards (`/api/eval*`) are admin-only — sign in at `/admin`.
- `/docs` / `/redoc` / `/openapi.json` are disabled by default; set `IP_RADAR_ENABLE_DOCS=1` to enable (dev convenience — keep off on public deployments).

### Public-demo guard (opt-in)

For any instance exposed to the public internet, an opt-in guard middleware hides the write/internal surface from anonymous visitors. Three knobs, all off by default (zero behavior change for self-hosting): `IP_RADAR_PUBLIC_DEMO=1` enables it; `IP_RADAR_DEMO_ADMIN_IPS` and `IP_RADAR_DEMO_TRUST_XFF=1` control the maintainer exemption. Full endpoint semantics, exemptions, and the XFF-trust security premise: [`deploy/README.md`](deploy/README.md).

## How the intelligence is kept running

The data doesn't sit still after install. The project ships an automated loop that keeps its 97 sources alive — and slowly grows the list:

- **Sources refresh on their own schedule** — daily feeds 2×/day, weekly 1×/week, each at a fixed offset so nothing fights for resources.
- **A health round checks every source** (every 8 hours on the demo site) — it probes each source; sources with a problem found by the check land in the admin console's "pending" list with two choices for you (disable / keep watching), and lookups that disagree with known answers automatically open a ticket (a GitHub issue), plus an alert push if a notification URL is configured. What each round did and spent is reported on the admin console's "Ops" page.
- **A discovery round hunts for new sources daily** — candidates first, then hands-on measurement; those that pass get a ticket opened automatically (labeled `needs-triage`). Adding them is your call.
- **Spending is capped** — model calls are budgeted per round and per month: the monthly cap defaults to ¥30, and the discovery round has its own separate ¥20 cap. Hit the cap and it stops; nothing burns money quietly.
- **Add a source yourself** — the three-step "add → evaluate → tune" path ([manual chapter 6](doc/MANUAL.md#6-source-lifecycle-add--evaluate--tune)), or the three source-lifecycle skills in `.pi/skills/` (`discover-intel-sources`, `add-intel-source`, `manage-intel-source`) that let an agent wire a source in for you in one sentence.
- **Add a source without writing code** — a plain IP/CIDR list, a fixed-column CSV (a table with a fixed number of cells per row and fixed column meanings), a one-entry-per-line list of domains / URLs / file hashes, or a CSV with a key column needs no Python: write one declaration file into `sources.d/` in the data volume, then click "Rescan" on the Sources page ([manual chapter 6, "Add a source with a declaration file"](doc/MANUAL.md#6-source-lifecycle-add--evaluate--tune)).

On a self-hosted instance, enter model credentials under the admin console's "Settings" first, then trigger rounds by hand from the "Ops" page; to run them on a schedule, set up cron as described in [`deploy/ops-cron.md`](deploy/ops-cron.md).

![Ops loop: ① sources refresh on schedule → ② health round every 8h → ③ discovery round daily → ④ you decide → ⑤ add, evaluate, tune → back to ①; every round reports what it did and spent, and spending is capped](assets/diagrams/ops-loop.svg)

## Data sources

- **Threat reputation** — blocklists and abuse lists (Spamhaus, DShield, Blocklist.de, FireHOL, AbuseIPDB), honeypot sensor networks (honeypot.fyi, Echelon Labs, Knock-Knock), C2 and malware intel (abuse.ch's ThreatFox / URLhaus, AlienVault OTX), and more.
- **Geo and ASN** — city and autonomous-system data (MaxMind GeoLite2, DB-IP, IPtoASN, IPinfo), registry records (the five RIRs' delegation files, abuse contacts and org names; CAIDA's ASN mapping), and more.
- **Network assets** — proxy / VPN / Tor (ProxyScrape, NordVPN, the Tor exit list), cloud publishers and CDN edges (AWS, Google, Azure, Oracle, Alibaba Cloud, Cloudflare, Fastly, …), public DNS and the root servers.

The complete list, with acknowledgements, is in the manual's [appendix](doc/MANUAL.md#appendix-data-sources-and-acknowledgements).

## Architecture and red lines

In one line: public sources download automatically → per-source parsers classify and load them into LMDB → queries fuse many sources with weights → FastAPI + React UI.

![Data pipeline in three rows — ingest: 97 public sources → download on schedule → per-source parsers; filter & store: load-time filter → LMDB store → lineage dedup; fuse & answer: time decay → log-odds fusion → verdict with confidence, served by FastAPI and the React UI](assets/diagrams/pipeline.svg)

Stored, fused, and queried on your own machine. The only outbound traffic is the optional self-hosted resolver's daily DNS round — see **Privacy and outbound traffic** above.

## Documentation

- [User manual](doc/MANUAL.md) ([简体中文](doc/MANUAL.zh-CN.md)) — querying, reading results, exports, the admin console, API reference, operations; [data sources and acknowledgements](doc/MANUAL.md#appendix-data-sources-and-acknowledgements) in the appendix
- [Changelog](doc/CHANGELOG.md)
- [Glossary](doc/GLOSSARY.md)
- [Source admission](doc/SOURCE-ADMISSION.md) — what a feed must pass to enter the source pool, and how it is monitored and retired
- [Declaration files](backend/ipdb/sources.d/README.md) — field table, samples, row-by-row parsing rules
- [License](LICENSE)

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
