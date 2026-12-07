# IP Radar — User Manual

**English** | [简体中文](MANUAL.zh-CN.md)

This is the manual for people who have deployed IP Radar (or are about to): how to query, how to read what comes back, how to run the admin console, the full API surface, and how to operate the box day to day. For installation, the source catalog, and the project pitch, see the [README](README.md) — this manual is the deep reference it links to.

All examples below assume the default deployment: one container on `http://127.0.0.1:8000`, data in the `ipradar-data` volume. Screenshots were taken from the English dark theme; the UI also ships Simplified Chinese, Traditional Chinese, and a light theme (toggle in the top-right corner).

## Contents

- [1. First run](#1-first-run)
- [2. Querying](#2-querying)
- [3. Reading results](#3-reading-results)
- [4. Exports](#4-exports)
- [5. The admin console](#5-the-admin-console)
- [6. Source lifecycle: add → evaluate → tune](#6-source-lifecycle-add--evaluate--tune)
- [7. API reference](#7-api-reference)
- [8. Troubleshooting](#8-troubleshooting)
- [9. Operations](#9-operations)
- [10. Around the project](#10-around-the-project)

## 1. First run

After `docker compose up -d --build`, the container is reachable within seconds — but it is not finished yet. On first start it downloads and builds every keyless feed (66 of the 73 sources) into millions of records. What you will see:

- **A progress banner at the top** tracks the download/build progress of the keyless feeds, live. It disappears (or goes quiet) once the build settles.
- **Queries hold until the keyless build settles.** Until then, lookups answer `503` with `X-IPRadar-Reason: warming` — the tool refuses to serve verdicts on a half-built dataset. This is deliberate: never a verdict on partial evidence.
- **A safety window, tiered by RAM** (30 min under 6 GB, 20 min under 12 GB, 15 min above), guarantees a stalled build can't lock queries forever — after the window, the container serves whatever coverage exists. Override with `IP_RADAR_COLD_START_TIMEOUT` (seconds) if you need to.
- **Subsequent starts load from the `ipradar-data` volume in seconds.** The cold start happens once.

**Spinning-disk deployments (optional switch).** If the `ipradar-data` volume lives on a spinning disk behind an SSD cache layer, random 4 K cold reads are the bottleneck; set `IP_RADAR_DISK_CACHE_TIER=1` to turn on parallel batch lookups (thread count via `IPRADAR_LOOKUP_THREADS`, default 16). A batch is first queried sequentially; only when one lookup takes 10 ms or more does the remainder go to the thread pool — when every address is already in memory, the thread-pool overhead is skipped entirely. The same switch also turns on disk-cache warming (see **Disk-cache warming** below). Leave it unset on SSD/RAM-cached machines — it only pays off when first reads are slow and the disk can serve deep queues. To measure your disk before flipping it on: `docker compose exec ipradar python -m ipdb._disk_tier` It is most accurate right after the machine boots, before the databases get their first full read; when they were fully read recently, most sampled blocks sit in cache and the command answers "判断不了" (inconclusive) or "不用开" (not needed), each with a hint to measure again..

**Verifying the `.plens` sidecar tables.** Nested (non-disjoint) sources built with the new-format LMDB keep a one-line `.plens` sidecar listing the prefix lengths that actually occur in the store; lookups only probe those lengths. The read side falls back to probing all lengths when the table is missing or unreadable, but a table that parses yet misses a layer would silently hide whole networks — so after deploying a new version, **once the background rebuilds have finished**, or whenever a source seems to return fewer results than expected, run the offline auditor (read-only, compares a full store scan against the sidecar; its output is in Chinese):

    docker compose exec -w /app/backend ipradar python scripts/plens_audit.py

Exit code 1 means at least one source's table is missing a layer, its epoch stamp is stale, its store could not be opened, or its key width is unrecognized; exit code 2 means no family could be audited at all (usually a wrong `--data-dir`). Do not run it while background rebuilds are still in progress: run at the moment a rebuild commits, a family being swapped over shows up as a stamp mismatch (exit 1) — rerun once the rebuilds are done. `--json` gives machine-readable output and `--data-dir DIR` audits a copy instead of the live volume.

Expect the first build to take a while and to consume disk: budget **≥ 6 GB** for the data volume. RAM-wise the build bends its concurrency to what the host has; on small boxes it will grind swap but recover. The seven keyed sources (AbuseIPDB, OTX ×2, IP2Proxy, IPinfo, ThreatFox, URLhaus — five keys: the OTX and abuse.ch pairs share one each) stay dark until you add keys to `.env.local` or paste them into the admin console's Sources-tab key fields — see the README [Quick Start](README.md#quick-start) table.

The status bar at the bottom of the page shows the live state of the store:

```
22,843,201 records | 12,449,804 scalar · 6,885,171 threat · 3,508,226 asset | Updated 2026-12-05T02:49:35Z | 1 stale source (vps_geofeeds)
```

Total records split into scalar (geo/ASN/range facts), threat (per-type evidence), and asset (proxy/VPN/Tor/service attributes). `7 stale sources (…)` means at least one source's data file is past its own freshness window (or the file is missing) — routine during staggered refreshes; hover the entry for the names (at most the first 5, plus the total). Backends older than #860 show the legacy `(stale)` marker instead. See [Sources tab](#5-the-admin-console).

## 2. Querying

![The query page: input area and empty results](assets/manual/01-lookup-input.png)

The main page is one screen: an input area on top, results below.

**Input modes** (tabs at the top of the input card):

- **Text Input** — one entry per line. Each line can be a bare IPv4 (`1.1.1.1`), a bare IPv6 (`2001:db8::1`), or a CIDR range (`1.2.3.0/24`). Ranges are expanded server-side; small ranges stream back row by row, large ones arrive as a CSV download (see below). Invalid lines are counted and reported, not silently dropped.
- **File Upload** — same format expectations, one IP/range per line, uploaded as a file.

**Deep links**: `?ip=<address>` runs a single lookup automatically when the page opens — this is what the README's sample links use. Book one per report template if you paste IPs into documents all day.

**Results table**: one row per expanded address, columns `IP · ASN · Country · City · Operator · Verdict · Tags · Range`. Every column header sorts. The small numbers in parentheses next to values are per-field consensus confidences — see the next chapter for how to read them. The filter box above the table narrows by IP, org, country, or range; pagination is 20/50/100/200 per page.

**Row capacity**: tables render up to **50,000** expanded rows. Above that the UI switches modes and streams the results straight into a CSV download instead of a table — the same query, zero DOM cost. (React state memory is the real ceiling, roughly ~50k rows × ~2 KB.)

**Disagreement tooling** (buttons above the table): **Disagreements first** re-sorts so rows where sources contradict each other (different countries, different ASNs) float to the top; **Expand disagreements** opens the per-source evidence for exactly those fields inline. For triage workflows this is the fast lane: the rows that need a human are the rows where machines disagreed.

**Theme & language**: the ☀/🌙 toggle switches light/dark and is remembered across visits (restored before first paint — no flash of the wrong theme). EN / 简体 / 繁體 switch the interface language.

## 3. Reading results

### The verdict line

Every lookup returns one fused verdict — `benign`, `suspicious`, `malicious`, or `informational` — with a 0–100 confidence. `informational` appears only when every record on the address is archive-style (a sighting report that accuses nothing): any accusing or benign assertion outranks it. The fusion is a log-odds (Bayesian) model over per-source evidence: each source carries a hand-set reliability, threat assertions decay with a 60-day half-life (yesterday's sighting weighs more than last quarter's; scalar facts like geo don't decay), and independent corroboration multiplies up. Two honest caveats are built into the semantics:

- **0 means "no evidence", not "innocent".** A clean verdict on an address no list has ever seen is weak evidence of innocence, and the UI and API both treat it that way (`threat.verdict: "benign", confidence: 0`).
- **Confidence is per-field, not just per-verdict.** The same IP can be `Country NL (88)` and `City Amsterdam (52)` — the table shows each field's own consensus.

![A malicious lookup: verdict, per-type tags, per-field confidences](assets/manual/02-result-malicious.png)

The **Tags** cell carries the classification types that fired (`Abuse reports · Spam · Blacklist · Scanner · … · C2·cobalt_strike`), the number of distinct first-hand accusing sources (`14src` — derived aggregators that republish other feeds are not double-counted), whether any classification group holds archive-style sightings (`incl. archive` = what that group holds is informational records — sightings that accuse nothing, displayed but not scored, whatever their age), and malware families where a source named one.

![A clean lookup: benign verdict, geo/ASN enrichment](assets/manual/03-result-clean.png)

A clean IP still comes back rich: country/city/ASN with per-field confidence, registration data (registry, registering country, allocation date), ISP classification for CN networks (`is_isp`), and asset attributes — anycast (`is_anycast`), carrier, the AS's domain (`as_domain`). Known infrastructure also shows its service identity: `8.8.8.8` comes back labeled DNS · Google Public DNS.

### Per-field consensus

Click any row to expand its detail panel — every field's fusion is laid out there (the API exposes the same structure; trimmed):

```json
"country": {
  "value": "NL", "confidence": 88, "algorithm": "logodds",
  "sources": [
    {"source": "dbip_city",     "value": "AD", "reliability": 0.80},
    {"source": "geolite_city",  "value": "NL", "reliability": 0.85},
    {"source": "ipinfo_lite",   "value": "NL", "reliability": 0.95},
    {"source": "iptoasn",       "value": "GB", "reliability": 0.90}
  ],
  "alternatives": [
    {"value": "NL", "probability": 88.5},
    {"value": "GB", "probability": 7.4},
    {"value": "AD", "probability": 3.3}
  ]
}
```

Four fusion algorithms exist, and every fused value badges which one produced it:

| Badge | Algorithm | Used for | Meaning |
|---|---|---|---|
| σ P | `logodds` | country, ASN, per-type threat | posterior probability via log-odds Bayesian fusion |
| ▮ share | `voting` | city (and other multi-option votes) | weighted vote share across sources |
| ★ r | `authority` | AS org, AS name | single trusted source; confidence = its reliability |
| ◇ fixed | `specificity` | IP range | fixed reference ranges — most specific covering range wins |

The `sources[]` breakdown is the full evidence for that field — who said what, at what reliability. `alternatives[]` are the losing candidates with their probabilities, which is how you notice a contested field without expanding anything.

### Per-type threat evidence

Each classification type (IntelMQ vocabulary: `blacklist`, `c2-server`, `malware-distribution`, `malware`, `scanner`, `brute-force`, `phishing`, `infected-system`, `exploit`, `proxy`, `tor`, `vulnerable-system`, `misconfiguration`, `abuse-reports`, `spam`, `ddos`, `dns`, `ntp`, `other`) carries its own fused verdict plus the lossless per-source detail.
`dns` and `ntp` are facet labels for benign service-role assertions (resolver and time-service identities), not threat words — they appear only on benign assessments.

```json
"spam": {
  "verdict": "malicious", "detected": true, "confidence": 82,
  "algorithm": "logodds", "corroborated": true, "reporter_total": 9,
  "details": [
    {"source": "blocklist_de",  "verdict": "malicious", "native_categories": ["bots", "all"]},
    {"source": "reportedip",    "verdict": "malicious", "native_confidence": 87,
     "first_seen": "2026-10-13T01:04:28", "native_categories": ["Email Spam", "WP Fake SEO Bot"]},
    {"source": "stopforumspam", "verdict": "suspicious", "native_confidence": 62, "reporter_count": 9},
    {"source": "firehol",       "verdict": "informational", "tags": ["firehol_abusers_30d"]}
  ]
}
```

The fields worth knowing: `corroborated` (at least two independent non-aggregator sources with positive score contribution agree; aggregators and reliability-0.5 sources do not count as votes), `reporter_total` (how many human reporters, where a source counts them), `verdict_conflict` (sources actively disagree on direction — e.g. one says malicious, another benign), `malware_names` (families, e.g. `win.cobalt_strike`), `native_confidence` / `native_categories` / `tags` / `extra` (the upstream's own labels, preserved verbatim — nothing is lost in translation to the shared vocabulary). A summary line above the per-source rows merges what the sources said without repetition — unique malware families (normalized tokens), earliest first seen, latest last seen (`detail_families` / `detail_first_seen` / `detail_last_seen`); the per-source rows below stay complete.

### Attributes & short-circuits

`attributes` collects asset signals: `is_proxy`, `is_vpn` (incl. NordVPN/ProtonVPN ranges), `is_tor`, `is_hosting`/cloud (AWS · Google · Azure · Oracle · Alibaba · Vultr · Linode · DigitalOcean — one fused source, per-feed health), `is_cdn` (CloudFront/Cloudflare/Fastly edges), `is_anycast`, `carrier`, `service` (DNS/NTP/root-server identities). Private and reserved addresses (`10/8`, `127/8`, …) never hit the threat sources at all — they're short-circuited and marked `is_reserved: true`, so RFC1918 space can't come back "malicious" because some blocklist sloppy-ranged over it.

## 4. Exports

**CSV** — the `Export CSV` button above the table exports every row currently in results with the full evidence depth: 29 columns including fused verdict + confidence, per-type tags with malware families, the deduplicated family tokens (`detail_families`), the registry organization name (`org_name`, RIPE/AFRINIC/APNIC/ARIN registration data), aggregated `reporter_total` / `corroborated` / `verdict_conflict`, earliest `first_seen` / latest `last_seen` across sources, top source reliability, and the asset attribute set. Values that could execute as spreadsheet formulas are prefixed so hostile feed data stays text. Above 50,000 expanded rows the export happens automatically (table mode switches off — see [Querying](#2-querying)).

**STIX 2.1** — `GET /api/lookup/{ip}/stix` returns a STIX 2.1 bundle for the address: an Identity per contributing source, the address itself as an IPv4 or IPv6 address object (family-dispatched), its Location and Autonomous System when they resolve, the Relationships binding them together, and an Indicator per accusing classification — carrying the same per-source evidence the API carries, plus the merged malware families as `labels` and an `ipradar-detail-summary` external reference (families, first seen, last seen, computed from the accusing rows only) (archive-only evidence accuses nothing, so it produces no Indicator). The `stix2` library ships in the image, so this works out of the box — handy for feeding SIEMs that speak STIX natively. The UI's **Export STIX** button (above the results table) produces the same bundle from the current selection.

## 5. The admin console

Point your browser at `/admin` (a separate page from the public lookup). Unlock it by setting `IP_RADAR_ADMIN_EMAIL` (default `admin@ipradar.local`) and `IP_RADAR_ADMIN_PASSWORD` in the `environment` block of `docker-compose.yml` — the account is created on next start. The login is brute-force guarded (5 attempts/minute).

After sign-in you get three tabs (plus a floating task-progress pill that mirrors the Tasks tab — click it to jump there):

### Sources (default tab)

![The admin Sources tab: 74 sources (73 public + 1 private honeypot), health, r/consistency (θ) side by side, toggles (screenshot pending update)](assets/manual/04-admin-sources.png)

Every source in one list, grouped into **Geo & ASN data / Threat intel / Asset attributes**, with columns:

- **Field** — what the source contributes (`is_malicious`, `city`, `is_tor`, `service`, …).
- **Covered IPs** — how much address space the loaded snapshot covers.
- **Updated** — wall-clock age of the last refresh, with content age and refresh cadence on hover (`26h · every 12h` — content age is the upstream data's internal timestamp, which is the honest one).
- **Status** — `fresh` / `stale` / `off`. `stale` means the refresh slot is due or overdue — watch it across many sources to spot a stuck scheduler or a dead feed.
- **Eval / r / cross-source consistency (θ)** — the dual reliability track. **r** is the declared, production-authoritative weight (hand-set, changed only by human-reviewed PR). **Cross-source consistency (θ)** is the *measured* corroboration estimate from the eval layer — advisory, never auto-fed into fusion. A source whose score sits far below its r is over-claiming; see [the lifecycle chapter](#6-source-lifecycle-add--evaluate--tune).
- **Actions** — the toggle enables/disables the source (disabled sources keep their data but stop refreshing and stop contributing); the **Update** button forces an immediate single-source refresh (its state is a live button label: `Queued`, `Downloading… 42%`, `Loading…`).
- **Refresh all** at the top enqueues a batch refresh of every enabled source — same thing `POST /api/update-db` does.

**Keyed-source tokens** — the five source keys (AbuseIPDB, IPinfo, IP2Proxy, OTX ×2 sharing one key, ThreatFox + URLhaus sharing one abuse.ch key) can be filled right here: a source whose token is unset shows a key field in its row. A pasted key takes effect from the next refresh — no restart — and is stored on the data volume (`tokens.json`, which takes precedence over `.env.local`). Stored keys are never echoed back: the UI only ever shows *configured* plus the last 4 characters, and clearing a key falls back to the startup `.env` value (or is removed outright when there was none).

### API Keys

![Creating an API key: one-time token reveal](assets/manual/05-admin-keys.png)

Programmatic access needs a key (the same-origin web page doesn't). **Create key** asks for a name, an optional expiry in days, and a scope — the *All sources* switch, or a per-source allowlist via **Edit sources** on an existing key (use this to hand a script access to, say, only the geo sources). The token is shown **exactly once** — copy it then; afterwards the list only shows name/created/last-used/status and the **Revoke** (disable) / **Delete** actions. Last-used timestamps make dormant keys easy to spot and clean up.

Keys are JWTs signed with `IP_RADAR_API_JWT_SECRET`; send as `Authorization: Bearer <key>`. Rate limits differ per identity — see the [API reference](#7-api-reference).

### Tasks

![The Tasks tab: a live batch with per-source progress, failures, and controls](assets/manual/06-admin-tasks.png)

The task feed for all downloads/builds: each row is one source refresh with live state (`Queued → Downloading → Loading → Done/Failed`), byte/percent progress where the upstream reports it, and — the useful part — the **failure reason in plain text**: `OTX_API_KEY not set — register at … and add the key to .env` tells you exactly which knob is missing; `urlopen error … Connection reset by peer` is upstream flakiness and will retry on the backoff ladder. Each running task can be **canceled** (✕); a batch has **Pause / Abort / Collapse** controls at the top. This tab updates over SSE in real time — no refresh.

### The update banner (public page)

The public page's top banner includes a **Check for updates** button and, when a new release exists, a copy-paste upgrade command. If you enable the self-update mounts in `docker-compose.yml` (docker.sock + repo dir + `IP_RADAR_UPDATE_TOKEN`), an **Update now** button appears instead — the full mechanics and caveats live in [Operations](#9-operations).

## 6. Source lifecycle: add → evaluate → tune

The 73 shipped sources aren't a ceiling. The whole loop — grow the pool, measure whether a source actually helps, adjust or retire it — is designed to be run by the self-hoster, with a human deciding at every step that matters.

### Add

Four paths, in order of effort:

1. **Flip a toggle.** Sources you've disabled (or want to quiet) are one switch on the [Sources tab](#5-the-admin-console). No code, no restart.
2. **Light up a keyed source.** The seven keyed feeds activate by adding their API keys to `.env.local` and restarting — table with key names and signup links in the README [Quick Start](README.md#quick-start).
3. **Let an AI agent wire in a new source.** The repo ships three agent skills (`.pi/skills/`, loaded by agents that read project-level skills, e.g. [pi](https://github.com/earendil-works/pi)). One sentence each: *"Find me threat-intel sources worth adding"* (discover → scored shortlist), *"Add GreyNoise"* (implements one named source end-to-end), *"Check the health of all sources"* (manage/tune loop).

   The discover round automatically opens a needs-triage GitHub issue for each qualifying candidate at enqueue time; humans triage. The GitHub token it needs lives in [the admin console → Settings → Providers → Other credentials](#5-the-admin-console); without it the round only writes the candidate list file, and the issues are opened automatically on the next round after you fill it in. To turn auto-issuing off, set the environment variable `OPS_DISCOVER_AUTO_ISSUE=0` (back to candidate-list-only plus the selected.txt nod sweep; clearing the token in the console does not disable it — a token in the container environment still applies as a fallback).
4. **Hand-write a source module.** A source is one Python file in `backend/ipdb/_sources/` implementing a small contract — map-first parsing into the lossless evidence record, a registry entry, tests. Reading one small existing module (e.g. [`backend/ipdb/_sources/bruteforce.py`](backend/ipdb/_sources/bruteforce.py) plus its test) is the whole onboarding; mirror the shape and the guards.

### Evaluate

Two consumers of evaluation, same numbers:

- **The admin console** shows each source's measured cross-source consistency (θ) (90% CI) beside its declared r, and `/api/eval*` serves the report cards behind it (admin-only; see [API reference](#7-api-reference)).
- **The eval CLI**, run from `backend/` of your clone:

```bash
python -m ipdb._eval --model          # corroboration-contrast model over the pool (= all other enabled sources) + acceptance suite
python -m ipdb._eval --all            # evaluate every source
python -m ipdb._eval --audit          # source-overlap audit over persisted model history (advisory)
python -m ipdb._eval --anchors        # known-answer regression gate; exit 1 on any failure
python -m ipdb._eval --dsem           # DS-EM fair fight: market vs declared vs π̂ (advisory; π̂ = truth-rate estimate from the eval harness)
python -m ipdb._eval --help           # full flag list (temporal, demand, readout, …)
```

The philosophy the flags encode: **measurements advise, humans decide.** Cross-source consistency (θ) is a corroboration measure — it measures independent agreement, not correctness. Nothing measured ever flows into production weights automatically; adopting a measured value is a human-reviewed PR referencing the eval report. The `--anchors` gate is the one hard failure mode — it pins known answers so refactors can't silently drift the fusion.

### Tune

- **A source over-claims** (cross-source consistency (θ) persistently below its r): lower the declared r in a PR referencing the eval report, or disable it from the Sources tab while you decide.
- **A source is redundant or harmful** (net-impact eval says removing it improves the pool): disable, then delete the module if you're sure.
- **A source went quiet upstream**: the sunset detection story — feeds freeze, content age grows while wall-clock refreshes "succeed". The admission gate (`--gate`/sentinel machinery, maintainer-grade — see the module help) exists so a frozen feed can't be re-admitted by accident; the `Updated` column's content-age number is your user-level signal.

### Retire

Disabling keeps the data (re-enable is instant); deleting the module removes the source from the registry on next start. Either way, re-run `--anchors` and a `--model` pass after retiring anything that carried weight — the source pool's corroboration structure changed, and the gate is cheap.

## 7. API reference

The same-origin web page needs no key. Programmatic access needs an API key ([admin console → API Keys](#5-the-admin-console)) sent as `Authorization: Bearer <key>`. Errors come in one envelope, `{"error": {"code": "...", "message": "..."}}`, with machine codes (`unauthorized`, `bad_request`, `rate_limited`, `source_not_found`, `internal`, …); rate-limited responses add `retry_after` seconds. While warming, query endpoints answer `503` with header `X-IPRadar-Reason: warming`.

The interactive schema lives at `/docs` / `/redoc` / `/openapi.json`, disabled by default — set `IP_RADAR_ENABLE_DOCS=1` (restart) to enable; keep it off on public deployments.

### Rate limits

| Identity | Bucket | Limit |
|---|---|---|
| anonymous (per IP) | batch queries (`query/stream`, `upload/stream`) | 12 / minute |
| anonymous (per IP) | single lookups (`lookup/{ip}`, `…/stix`) | 30 / minute |
| API key (per key) | all query endpoints, one shared bucket | 60 / minute |
| anyone (per IP) | admin login attempts | 5 / minute |

Disable entirely with `IP_RADAR_RATELIMIT=0` (not recommended on anything reachable).

### Endpoints

| Method & path | What it does | Auth |
|---|---|---|
| `GET /api/lookup/{ip}` | Single lookup — full fused result | key |
| `GET /api/lookup/{ip}/stix` | Same, as a STIX 2.1 bundle | key |
| `POST /api/query/stream` | Batch lookup, NDJSON stream | key |
| `POST /api/upload/stream` | Batch lookup from uploaded file, NDJSON stream | key |
| `GET /api/db-status` | Record counts, staleness, warming flag, auto-refresh state | key |
| `GET /api/sources` | Source catalog + health | admin |
| `PATCH /api/sources/{name}` | Enable/disable a source (`{"enabled": false}`) | admin |
| `POST /api/sources/{name}/update` | Force single-source refresh → `task_id` | admin |
| `POST /api/update-db` | Enqueue batch refresh of all enabled sources | admin |
| `POST /api/update-db/pause` / `resume` / `cancel` | Batch lifecycle control | admin |
| `GET /api/tasks` | Task snapshot (states, progress, errors) | admin |
| `POST /api/tasks/{task_id}/cancel` | Cancel one task | admin |
| `GET /api/events` | SSE stream of task/batch events | admin |
| `GET /api/eval` · `/api/eval/model` · `/api/eval/{source}` | Eval overview / pool model / per-source report | admin |
| `POST /api/eval/{source}/run` | Trigger an eval run (202 Accepted) | admin |
| `POST /api/admin/keys` · `GET` · `PATCH /{sub}` · `DELETE /{sub}` | API key CRUD | admin |
| `POST /api/auth/jwt/login` / `logout` | Admin session (HTTP-only cookie) | — |
| `GET/PATCH /api/users/me` | Admin account management (fastapi-users) | admin |
| `GET /api/version` | Current vs latest release, update flag | key |
| `POST /api/update` · `GET /api/update/status` | In-page self-update (opt-in mounts) | admin + token |

### Examples

Single lookup (response trimmed — the full shape is documented in [Reading results](#3-reading-results)):

```bash
curl -s -H "Authorization: Bearer $KEY" http://127.0.0.1:8000/api/lookup/1.12.0.1
# → {"ip":"1.12.0.1","country":{"value":"CN","confidence":100,...},"city":{...},
#     "asn":{...},"as_name":{...},"threat":{"verdict":"benign","confidence":0,...},
#     "classifications":{...},"attributes":{...},"is_reserved":false}
```

Batch stream — NDJSON, one JSON object per line; `row` events arrive in chunk-completion order, each carrying its input `idx` (re-sort by `idx` on arrival), `progress` events let you render live counts:

```bash
curl -s -H "Authorization: Bearer $KEY" -H "Content-Type: application/json" \
     -d '{"ips":["1.12.0.1","45.148.10.238"]}' \
     -X POST http://127.0.0.1:8000/api/query/stream
# → {"type":"start","total":2}
#   {"type":"progress","done":0,"total":2}
#   {"type":"row","idx":0,"result":{...}}
#   {"type":"row","idx":1,"result":{...}}
#   {"type":"progress","done":2,"total":2}
#   {"type":"done","invalid_lines":0,"ipv6_unsupported":0}
```

Admin session — login sets an HTTP-only cookie (204, no body); keep a cookie jar:

```bash
curl -s -c jar.txt -X POST http://127.0.0.1:8000/api/auth/jwt/login \
     -H "Content-Type: application/x-www-form-urlencoded" \
     --data "username=admin@ipradar.local&password=<yours>"
curl -s -b jar.txt -X POST http://127.0.0.1:8000/api/sources/blocklist_de/update
# → {"task_id":"0d125a7b..."}
```

Task events over SSE — first event is always a full snapshot (safe reconnects), then one event per lifecycle change:

```bash
curl -s -b jar.txt -N http://127.0.0.1:8000/api/events
# → data: {"type":"snapshot","data":{"tasks":[...],"batch":{...}}}
#   data: {"type":"task","source":"bruteforce","state":"downloading","pct":42,...}
```

## 8. Troubleshooting

**Lookups answer 503 "database is warming up"** — normal during first build; the banner tracks progress. If it persists past the RAM-tiered window (15–30 min), check `docker logs` for a source stuck in retry loops, and check disk — a full volume stalls builds. `503 no-sources` means every source is disabled: re-enable on the Sources tab.

**Keyed sources keep failing** — the Tasks tab failure text names the missing env (`OTX_API_KEY not set…`). Keys go in `.env.local` (gitignored), then `docker compose up -d` to apply.

**A source shows `stale` for days** — look at its row's content age vs refresh period. Content age growing while refreshes "succeed" = the upstream froze (see [retire](#6-source-lifecycle-add--evaluate--tune)). Wall-clock age growing with failures = check the failure text; transient network errors retry on a backoff ladder (three consecutive real failures trip an alert if configured — [Operations](#9-operations)).

**Disk filling up** — every refresh builds a fresh epoch dir before flipping a pointer, so during big rebuilds both old and new copies exist. 6 GB is the floor; give it more if you enable everything including the big geo feeds on a busy box.

**Behind a reverse proxy, rate limits bite everyone at once** — the limiter sees the proxy's IP. Set `IP_RADAR_PROXY_HEADERS=1` (and `IP_RADAR_FORWARDED_ALLOW_IPS` to your proxy's range) so per-IP buckets see real clients.

**Admin page 404s or looks locked down** — on instances with `IP_RADAR_PUBLIC_DEMO=1`, the write/internal surface is hidden from anonymous visitors (`POST /api/auth/jwt/login` stays reachable on every address, so the owner can always log in); the maintainer exemption is `IP_RADAR_DEMO_ADMIN_IPS` — full semantics in [`deploy/README.md`](deploy/README.md). On normal self-hosts, make sure the admin env block is uncommented.

**Update banner claims an update that isn't there** — that's the deploy-side tag cache: on the server, `git fetch --tags` before build, else `git describe` falls back to an older baseline (v1.4.2 field note).

**Firefox/other client gets repeated 429s** — you're hitting the anonymous buckets from one IP; move to an API key (60/min shared) or spread batches.

## 9. Operations

### Upgrading

```bash
git pull && docker compose up -d --build
```

The `ipradar-data` volume stays put — no data migration on upgrades, **with a one-time exception for upgrades to the non-root release** (container runs as uid 10001): legacy volume files are root-owned, so before `up -d` run once — `docker run --rm -v ip-lookup-tool_ipradar-data:/mnt alpine chown -R 10001:10001 /mnt` (after `docker compose stop ipradar`). Without it the app starts half-broken: reads work and the healthcheck stays green while every write (rebuilds, alerts, admin login) silently fails; the entrypoint now fails loud on this (`FATAL` in `docker logs`, exit 1). The public page's banner tells you when a new release lands and shows the command ("Check for updates" refreshes the check).

**In-page self-update (optional)**: uncomment the self-update mounts in `docker-compose.yml` (docker.sock + repo dir + `IP_RADAR_UPDATE_TOKEN`), restart, and an "Update now" button appears on the banner. Three caveats worth their bullets:

- The repo-dir mount must be an **absolute host path** (`/home/you/ip-radar:/app/repo`) — a `./` relative path breaks the in-container compose replay.
- Mounting docker.sock grants the container host-level root control — this mode is for LAN self-hosting, not public boxes.
- Files written by in-container git pull are owned by root (host-side operations may need `sudo` / `git safe.directory`), and if you edit tracked files like `.env`, `git pull --ff-only` refuses by design — put local overrides in `.env.local`.
- **Non-root containers (this release onward): the in-page self-update is non-functional** — uid 10001 can write neither the docker socket nor the root-owned `/app/repo`, so the "Update now" button never appears. To keep it, override `user: "0:0"` in compose (abandoning the non-root hardening) or add the container to the docker group and chown the repo dir to 10001.

### Backup & restore

All state lives in one named volume (`ipradar-data` → `/app/data`): per-source raw downloads, LMDB epoch dirs with their `.ptr/.count/.cov/.disjoint/.rev/.plens` sidecars, and the SQLite pair `auth.db`/`alerts.db`. Rebuilds never write in place — a fresh epoch lands, then the pointer flips atomically.

The dev machine also keeps a monthly auto-synced mirror of the production volume (pushed by the monthly eval round). It is declared as the only automatic offsite copy (LMDB source data only) and its restore path is rehearsed via `scripts/backup_rehearsal.py` — see the "备份 = 月轮镜像同步" section in `deploy/ops-cron.md`.

**Stopped copy (simplest, always consistent):**

```bash
docker compose stop ipradar
docker run --rm -v ipradar-data:/data -v "$PWD:/backup" alpine \
     tar czf /backup/ipradar-data-$(date +%F).tgz -C /data .
docker compose start ipradar      # never `down -v` — that deletes the volume
```

**Hot copy (per source, if you can't stop):** copy the epoch dir first and the sidecars last, then re-check `.ptr` didn't flip mid-copy (if it did, redo that source). For the SQLite pair use `sqlite3 <db> ".backup /target"` — a mid-write `-journal` sibling makes naive copies torn.

**Restore:** copy the volume back, `docker compose up -d`, then verify the startup line `Loaded <count> <source> + …` matches `/api/db-status` from before the backup.

Only `auth.db`/`alerts.db` are irreplaceable (keys, alert history); a `_calibrated.json` calibration override, if you keep one, joins that set (hand-declared reliabilities are never regenerated). Every data file re-downloads from its public feed — worst case, a lost volume costs a cold start, not your setup.

### Source alerts (optional, silent by default)

The scheduler tracks every source's liveness but says nothing unless you wire a sink. Set `IP_RADAR_ALERT_URLS` (any `environment` block, or `.env.local`) to a comma-separated list of [apprise](https://github.com/caronc/apprise)-style URLs — `mailto:you@example.com`, a Discord/Telegram/Lark webhook — and you'll get one combined message when a source stops updating, keeps failing downloads, its database fails to load (e.g. a corrupted epoch), the data directory's disk drops below the `IP_RADAR_DISK_FREE_ALERT_PCT` free-ratio line (%, default 10; non-numeric falls back; 0 = never alert, >100 = always; not checked at all when `IPRADAR_AUTO_REFRESH=0`; at most one per 24 hours), or the container restarts (first boot / previous run ended cleanly / previous run did not exit cleanly). Takes effect on restart. Per-source health stays visible under `/api/sources` regardless.

### Disk-cache warming (off by default)

The same switch as for parallel lookups (see **Spinning-disk deployments** above), `IP_RADAR_DISK_CACHE_TIER`, also turns on warming of the v4 databases: after startup, after each source rebuild, and on a timer (`IP_RADAR_WARM_INTERVAL_H`, hours, default 2), the app reads them fully via O_DIRECT so the hot data stays pinned in the cache layer. On any other machine leave it off — it changes nothing when disabled (no thread, no reads, no hooks).

- **Should you enable it?** Same decision as for parallel lookups: run `docker compose exec ipradar python -m ipdb._disk_tier` (reads 32 random blocks twice and prints a recommendation).
- **How to measure it?** Each round logs one INFO line like `ssd-cache warm: 70 files, 1793 MiB in 25.0 s (72 MiB/s)` — watch the MiB/s and the wall time per round.

### Rebuild IO priority (best-effort lowest)

Why: on a spinning-disk box (production, 2026-11-30: 2 GB RAM + rotational disk + `mq-deadline`) a big source's child-process rebuild saturated the disk and starved the service's reads and log writes — even `/api/version` timed out at 20 s. What: the rebuild child of the subprocess lane (`IP_RADAR_REBUILD_SUBPROCESS=1`) sets its own IO priority to best-effort lowest at startup — `ioprio_set(IOPRIO_CLASS_BE, 7)`, the same as `ionice -c2 -n7` (disable with `IP_RADAR_REBUILD_IONICE=0`). On schedulers that ignore IO priorities (`mq-deadline`, `none`) this is a no-op; on `bfq` it takes effect, and under contention the rebuild gets only a small share (bfq shares by weight; the lowest level has the smallest weight) while it gets the whole disk when nothing else wants it. The idle class (`ionice -c3`) was deliberately rejected: it only grants bandwidth when the disk is otherwise unused; by that semantics, on a box with steady query traffic a big rebuild would barely progress and would be killed by the stall watchdog (`IP_RADAR_REBUILD_QUIET_MAX_MIN`, 60 minutes without child output counts as hung) and retried in a loop — this is inferred from the semantics, not measured. **On a spinning-disk machine set the disk's scheduler to `bfq`, otherwise the IO priority has no effect**: two files make it survive reboots — `/etc/modules-load.d/bfq.conf` (one line, `bfq`) and a udev rule `/etc/udev/rules.d/60-io-scheduler.rules` (one line, `ACTION=="add|change", KERNEL=="sd[a-z]", ATTR{queue/rotational}=="1", ATTR{queue/scheduler}="bfq"`); without a reboot, `echo bfq > /sys/block/<disk>/queue/scheduler` works until reboot. Check the current scheduler with `cat /sys/block/<disk>/queue/scheduler` (the bracketed one is active). How to confirm it works: on the host `ionice -p <child pid>` answers `best-effort: prio 7`; after a rebuild finishes the container log carries `rebuild child: IO priority set to best-effort lowest` (with the read-back value). If rebuilds get slow enough to approach the 60-minute silence line and log a stall, raise `IP_RADAR_REBUILD_QUIET_MAX_MIN`. This only covers the priority; the rebuild's own memory-map thrashing (a big source took seven hours and never finished on such a box) is #658.

### Maintainer notes

Two traps when cutting a release: the release commit must include at least one non-markdown file change (CI's `paths-ignore` skips `**.md`-only pushes, so an md-only release commit never triggers the tag↔CHANGELOG↔GitHub Release consistency gate); and on the deploy server `git fetch --tags` before build, or the version endpoint falls back to an older baseline and the banner false-announces.

## 10. Around the project

- **[IP Radar Desktop](https://github.com/steponeerror/ip-radar-desktop)** — tray-resident companion app: one global hotkey looks up whatever IP is on your clipboard, every source's verdict side by side, whole lists in one shot. Installers for Linux/macOS/Windows on its Releases page.
- **Integrations** — each ships its own README: [fail2ban](scripts/fail2ban/README.md) (triage every ban against the local verdict first; CDN edges skip the ban, confirmed-malicious go long-ban), [Graylog](integrations/graylog/README.md) (lookup tables turning source IPs into country/ASN/fused verdict, no plugin), [Wazuh](integrations/wazuh/README.md) (enrich every IP-bearing alert into an ECS `threat.indicator` follow-up).
- **AI skills** — the three source-lifecycle skills live in `.pi/skills/` (`discover-intel-sources`, `add-intel-source`, `manage-intel-source`); see [the lifecycle chapter](#6-source-lifecycle-add--evaluate--tune) and the README table.
- **Eval report cards** — every source's cross-source consistency (θ) history and report cards are served in the admin console (`/api/eval*`), no separate artifacts to keep.
- **Live demo** — [ipradar.huxiao0207.dpdns.org](https://ipradar.huxiao0207.dpdns.org), read-only mode (queries fully working).
