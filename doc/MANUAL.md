# IP Radar — User Manual

**English** | [简体中文](MANUAL.zh-CN.md)

This is the manual for people who have deployed IP Radar (or are about to): how to query, how to read what comes back, how to run the admin console, the full API surface, and how to operate the box day to day. For installation and the project pitch, see the [README](../README.md); the source catalog is in [this manual's appendix](#appendix-data-sources-and-acknowledgements) — this manual is the deep reference the README links to.

IP Radar never fetches intelligence from online services and never hands your queries to a third party. The only outbound traffic is DNS: the recursive resolver bundled with this instance looks up, once a day, the domain names and URL hosts listed by your intel sources. Every resolution record carries the time it was observed, the resolver that answered, and the answer itself; the raw records are kept unchanged and can be replayed.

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
- [Appendix: Data sources and acknowledgements](#appendix-data-sources-and-acknowledgements)

## 1. First run

After `docker compose up -d --build`, the container is reachable within seconds — but it is not finished yet. On first start it downloads and builds every keyless feed (88 of the 97 sources) into millions of records. What you will see:

- **A progress banner at the top** tracks the download/build progress of the keyless feeds, live. It disappears (or goes quiet) once the build settles.
- **Queries hold until the keyless build settles.** Until then, lookups answer `503` with `X-IPRadar-Reason: warming` — the tool refuses to serve verdicts on a half-built dataset. This is deliberate: never a verdict on partial evidence.
- **A safety window, tiered by RAM** (30 min under 6 GB, 20 min under 12 GB, 15 min above), guarantees a stalled build can't lock queries forever — after the window, the container serves whatever coverage exists. Override with `IP_RADAR_COLD_START_TIMEOUT` (seconds) if you need to.
- **Subsequent starts load from the `ipradar-data` volume in seconds.** The cold start happens once.

**Hash-retention catch-up (optional switch).** After a file-hash-keyed source's evidence-index epoch advances, the backend automatically replays the hash-retention archive (on by default). Set `IP_RADAR_RETENTION_CATCHUP=0` to make it report-only — the status endpoint still reports "retention behind", and epoch-based catch-up replays stop; archiving instead happens inline right after each rebuild commit (#2327), just without a separate catch-up round. For the first deployment, keep it off: deal with any historically interrupted archive rounds (R1) first, then switch it on during a low-traffic window. While catch-up runs, other hash-keyed sources' archives may wait on the retention lock for up to 10 minutes and report a self-healing RetentionBusy — hence pick a quiet window. The archive round itself yields the lock at every batch commit (`IP_RADAR_RETENTION_YIELD=0` reverts to holding it for the whole round): a waiting archive cuts in first, and the round re-acquires the lock and resumes with committed batches never recomputed; during such a yield window the status endpoint marks the source as "yielding" (让渡中,「让人,等锁」) — neither stuck nor behind. Archive rounds can also move to a subprocess (prototype, #2195): with `IP_RADAR_RETENTION_ARCHIVE_SUBPROCESS=1` (exactly 1 to enable, off by default, default flip pending owner ruling), each catch-up source runs in a `python -m ipdb._hashretention archive` subprocess supervised by the parent; the parent no longer opens the retention write env during archiving, so archive rows are no longer silently dropped; `archive` is an internal command of the archive subprocess lane, not for hand use. Since #2327 the archive round no longer runs inside the rebuild lane (it used to occupy the sole rebuild slot for its whole duration): `rebuild_with_keys` only archives inline when catch-up is off (`IP_RADAR_RETENTION_CATCHUP=0` keeps the old report-only-era behavior verbatim); with catch-up on, freshly committed key stores are archived by the seed lane instead, and before each archive round the seed lane waits for the disk to go quiet — a rebuild task in flight or a 1-second `/proc/stat` iowait window above 25% makes it wait, re-checking every 5 s (thresholds in `ipdb/_hashretention/_hook.py` `TUNING`; the iowait half is calibrated for small-core hosts — the ratio is all-CPU iowait jiffies / total jiffies, and a single thread waiting on disk tops out around 1/nCPU, so on hosts with 5+ cores it rarely fires even under load and the rebuild-in-flight signal does the yielding; an already-running round still yields to rebuilds via the retention yield lock). Between a rebuild commit and the seed lane catching up, the source is briefly "retention behind"; past the 30-minute grace period the status endpoint's warnings list it — an expected window since the #2327 handoff, not a stall.

**Spinning-disk deployments (optional switch).** If the `ipradar-data` volume lives on a spinning disk behind an SSD cache layer, random 4 K cold reads are the bottleneck; set `IP_RADAR_DISK_CACHE_TIER=1` to turn on parallel batch lookups (thread count via `IPRADAR_LOOKUP_THREADS`, default 16). A batch is first queried sequentially; only when one lookup takes 10 ms or more does the remainder go to the thread pool — when every address is already in memory, the thread-pool overhead is skipped entirely. The same switch also turns on disk-cache warming (see **Disk-cache warming** below). Leave it unset on SSD/RAM-cached machines — it only pays off when first reads are slow and the disk can serve deep queues. To measure your disk before flipping it on: `docker compose exec ipradar python -m ipdb._disk_tier` It is most accurate right after the machine boots, before the databases get their first full read; when they were fully read recently, most sampled blocks sit in cache and the command answers "判断不了" (inconclusive) or "不用开" (not needed), each with a hint to measure again..

**Verifying the `.plens` sidecar tables.** Nested (non-disjoint) sources built with the new-format LMDB keep a one-line `.plens` sidecar listing the prefix lengths that actually occur in the store; lookups only probe those lengths. The read side falls back to probing all lengths when the table is missing or unreadable, but a table that parses yet misses a layer would silently hide whole networks — so after deploying a new version, **once the background rebuilds have finished**, or whenever a source seems to return fewer results than expected, run the offline auditor (read-only, compares a full store scan against the sidecar; its output is in Chinese):

    docker compose exec -w /app/backend ipradar python scripts/plens_audit.py

Exit code 1 means at least one source's table is missing a layer, its epoch stamp is stale, its store could not be opened, or its key width is unrecognized; exit code 2 means no family could be audited at all (usually a wrong `--data-dir`). Do not run it while background rebuilds are still in progress: run at the moment a rebuild commits, a family being swapped over shows up as a stamp mismatch (exit 1) — rerun once the rebuilds are done. `--json` gives machine-readable output and `--data-dir DIR` audits a copy instead of the live volume.

Expect the first build to take a while and to consume disk: budget **≥ 6 GB** for the data volume. RAM-wise the build bends its concurrency to what the host has; on small boxes it will grind swap but recover. Each source also carries a materialization memory budget of **500 MB** applied by the offline materialization script (`scripts/materialize_source.sh`; offline builds over the line are rejected; a few sources each carry a higher limit of their own in the limit table — rejected only past their own limit; criteria in `doc/SOURCE-ADMISSION.md` §1.7, #1864). The nine keyed sources (AbuseIPDB, OTX ×2, IP2Proxy, IPinfo, ThreatFox, URLhaus, MalwareBazaar, Ransomware.live — six keys: the OTX pair and the abuse.ch trio share one each) stay dark until you add keys to `.env.local` or paste them into the admin console's Sources-tab key fields — see the README [Quick start](../README.md#quick-start) table.

The status bar at the bottom of the page shows the live state of the store:

```
22,843,201 records | 12,449,804 scalar · 6,885,171 threat · 3,508,226 asset | Updated 2026-12-05T02:49:35Z | 1 stale source (vps_geofeeds)
```

Total records split into scalar (geo/ASN/range facts), threat (per-type evidence), and asset (proxy/VPN/Tor/service attributes). `7 stale sources (…)` means at least one source's data file is past its own freshness window (or the file is missing) — routine during staggered refreshes; hover the entry for the names (at most the first 5, plus the total). Backends older than #860 show the legacy `(stale)` marker instead. See [Sources tab](#5-the-admin-console).

`Reload failed, still serving the previous epoch: …` means a source's new store was committed but the backend failed to load it, so queries keep using the previous generation; it clears itself when that source's next rebuild succeeds, or click the source's Update button in the admin console to retry now.

## 2. Querying

![The query page: input area and empty results](../assets/manual/01-lookup-input.png)

The main page is one screen: an input area on top, results below.

**Input modes** (tabs at the top of the input card):

- **Text Input** — one entry per line. Each line can be a bare IPv4 (`1.1.1.1`), a bare IPv6 (`2001:db8::1`), or a CIDR range (`1.2.3.0/24`). Ranges are expanded server-side; small ranges stream back row by row, large ones arrive as a CSV download (see below). Invalid lines are counted and reported, not silently dropped. A batch may also mix in domains (`example.com`, `a.b.example.com`), URLs (`https://example.com/path`) and file hashes (`sha256:…`, or a bare 32 / 40 / 64 / 128-digit hex string). Each line is parsed as an IP first and as a key only if that fails; lines that are neither still count as invalid. A recognized key gets its own row with an extra **Type** column: the IP cell holds the key, followed by the verdict and tags cells; which sources reported it, and first / last seen, live in the expanded details panel. A single-word name, or a name whose last label is all digits, is not a domain.
- **File Upload** — same format expectations, one IP/range per line, uploaded as a file. A `.csv` upload reads the first column of each row by standard CSV rules (a BOM and an uppercase `.CSV` suffix are both accepted): put a URL inside a quoted field and its commas are preserved. Non-empty columns after the first are ignored, and the number of such rows is reported in the `csv_truncated_lines` field of the done event. Do not include a header row — there is no header detection, and a header like `ip,comment` is counted as an invalid line.

**Deep links**: `?ip=<address>` runs a single lookup automatically when the page opens — this is what the README's sample links use. Book one per report template if you paste IPs into documents all day.

**Results table**: one row per expanded address, columns `IP · ASN · Country · City · Operator · Verdict · Tags · Range`. In the IP view every column header sorts; the Domain · URL and File hash views sort only by Key / Verdict / Tags (the added columns don't sort). The small numbers in parentheses next to values are per-field consensus confidences — see the next chapter for how to read them. The filter box above the table narrows by IP, org, country, or range; pagination is 20/50/100/200 per page. When a batch contains two or more kinds of content (IPs, domains / URLs, file hashes — any combination), a row of view tabs appears above the table (IP n / Domain · URL n / File hash n, only kinds that have rows; no tabs when there is just one kind); domains and URLs share one view, grouped (domains first, URLs after — never interleaved), URL rows gain Host / Path / Query-string columns, hash rows gain an Algorithm column, and non-IP views gain First seen / Last seen. The filter box only narrows the current view.

**Row capacity**: tables render up to **50,000** expanded rows. Above that the UI switches modes and streams the results straight into a CSV download instead of a table — the same query, zero DOM cost. (React state memory is the real ceiling, roughly ~50k rows × ~2 KB.)

**Key-row batch capacity**: key rows (domains / URLs / file hashes) in a batch are looked up in the main process, so a large key batch shares the box with every other request. Measured on the demo box (2 cores / 2 GB RAM, spinning disk behind an SSD cache layer; #995, 2026-12-16 readings in the docs repo at `docs/reports/2026-12-16-995-keyrow-capacity/readings.md`): while a key batch runs, single-IP lookups on the same machine degrade about 5–8× at the median (idle 0.03–0.15 s → 0.5–1.2 s, occasional 3–12 s outliers), measurable from 1,000-key batches up while the page cache is cold; once it is warm the effect shrinks; main-process memory climbs during the batch and does not come back down afterwards (about 800 MB RSS after a 100,000-key batch, 1.18 GB measured peak). The first key batch after a restart is fixed-cost slow and adds roughly 400 MB (public suffix list and key-index lazy load; the key indexes are not in the disk-warming list). A 100,000-key batch — the per-request API limit — is minutes-scale. In practice keep interactive batches to about 1,000 keys, leave 10,000-key batches to off-peak or programmatic callers, and avoid 100,000-key batches during production hours.
**Subprocess execution for large key batches (#1197).** The degradation measured above comes from key rows being looked up in main-process threads. Batches over 200 total rows now run their key-row chunks in a process pool (machines with 3+ cores share the lookup pool; 2-core machines build a dedicated single-worker key pool at startup); the main process no longer pays the key-batch memory and thread cost, and if the pool dies the request falls back to threads automatically with no rows lost. Revert switch: `IP_RADAR_KEY_ROWS_INLINE=1` (docker compose env) puts everything back on main-process threads — recommended if you enable new sources at runtime, since a subprocess only knows the key stores that existed when it was first spawned (workers hatch lazily, just before the first large batch). Also: when the log shows `key rows pool broke mid-batch` with `BrokenProcessPool`, the 2-core key pool does not recover on its own — every subsequent large batch falls back to threads until the container is restarted (a one-off non-crash pool error logs the same line but does not poison the pool; the next large batch goes back to the pool).

**Query-stream total time cap (#2243)**: a single `/api/query/stream` stream is timed end to end from its first chunk; past 10 minutes (default 600 s, override with the `IP_RADAR_STREAM_TOTAL_CAP_S` env var; an invalid value falls back to the default with a WARNING) the server emits a closing chunk carrying the new `total_deadline` code and closes the stream — the page shows a dedicated banner sentence (not the request-timeout one). Normal batch queries never come close (10,000 rows measured at 25–27 s); this is the bottom line for streams that never end. The capped close logs one `total_deadline` line (query id, chunks emitted, elapsed time) that ops rounds can grep and count. Only the query stream is capped — `/api/upload/stream` is not.

**Disagreement tooling** (buttons above the table): **Disagreements first** re-sorts so rows where sources contradict each other (different countries, different ASNs) float to the top; **Expand disagreements** opens the per-source evidence for exactly those fields inline. For triage workflows this is the fast lane: the rows that need a human are the rows where machines disagreed.

**Theme & language**: the ☀/🌙 toggle switches light/dark and is remembered across visits (restored before first paint — no flash of the wrong theme). EN / 简体 / 繁體 switch the interface language.

## 3. Reading results

### The verdict line

Every lookup returns one fused verdict — `benign`, `suspicious`, `malicious`, or `informational` — with a 0–100 confidence. `informational` appears only when every record on the address is archive-style (a sighting report that accuses nothing): any accusing or benign assertion outranks it. The fusion is a log-odds (Bayesian) model over per-source evidence: each source carries a hand-set reliability, threat assertions decay with a 60-day half-life (yesterday's sighting weighs more than last quarter's; scalar facts like geo don't decay), and independent corroboration multiplies up. Two honest caveats are built into the semantics:

- **0 means "no evidence", not "innocent".** A clean verdict on an address no list has ever seen is weak evidence of innocence, and the UI and API both treat it that way (`threat.verdict: "benign", confidence: 0`).
- **Confidence is per-field, not just per-verdict.** The same IP can be `Country NL (88)` and `City Amsterdam (52)` — the table shows each field's own consensus.

![A malicious lookup: verdict, per-type tags, per-field confidences](../assets/manual/02-result-malicious.png)

The **Tags** cell carries the classification types that fired (`Abuse reports · Spam · Blacklist · Scanner · … · C2·cobalt_strike`), the number of distinct first-hand accusing sources (`14src` — derived aggregators that republish other feeds are not double-counted; several sources from the same publisher also count as one vote — currently abuse.ch's ThreatFox, URLhaus and MalwareBazaar, and only for domain, URL and file-hash lookups), whether any classification group holds archive-style sightings (`incl. archive` = what that group holds is informational records — sightings that accuse nothing, displayed but not scored, whatever their age), and malware families where a source named one.

![A clean lookup: benign verdict, geo/ASN enrichment](../assets/manual/03-result-clean.png)

A clean IP still comes back rich: country/city/ASN with per-field confidence, registration data (registry, registering country, allocation date), ISP classification for CN networks (`is_isp`), and asset attributes — anycast (`is_anycast`), mobile carrier (`is_mobile`), carrier, the AS's domain (`as_domain`). Known infrastructure also shows its service identity: `8.8.8.8` comes back labeled DNS · Google Public DNS.

### Per-field consensus

Click any row to expand its detail panel — every field's fusion is laid out there (the API exposes the same structure; trimmed):

```json
"country": {
  "value": "NL", "confidence": 88, "algorithm": "logodds",
  "sources": [
    {"source": "dbip_city",     "value": "AD", "reliability": 0.80},
    {"source": "geolite_city",  "value": "NL", "reliability": 0.85},
    {"source": "ipinfo_lite",   "value": "NL", "reliability": 0.95}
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

### Domains, URLs and file hashes

Click a key's row to expand its details panel. It runs, in order: the key's own info, intelligence evidence, resolution records, relations; related objects add one more part; domain and URL rows also get a registrable-domain reverse section, and opening a family name adds one more:

- **Key info**: type, the canonical form (click to copy), and a button that exports STIX (the button calls `GET /api/stix/bundle?q=` and downloads the full STIX 2.1 bundle).
- **Intelligence evidence**: one block per source that reported the key, in the same shape as for IPs — verdict, confidence, tags, malware families, first and last seen. File hash rows are the exception: no group-level confidence number, only a conclusion.
- **Resolution**: with the resolver on (`IP_RADAR_RESOLVER` set), this section lists what this instance's resolver recently answered for this domain — addresses, aliases, and "name does not exist" all count, each row with the query time and TTL. Answer values are clickable: click one to query that address or alias. Answers are grouped into "Current" (from the latest round) and "History" (earlier rounds, up to 50 rows, with a note when more exist). These records are an archive written by the daily resolution round, not live queries: if a domain just changed addresses, the list may still show the old ones. When the resolver is off, has not run yet, or this observable is not in the daily resolution scope, the status line says why. File hash rows have no resolution records and do not show this section.
- **Relations**: other objects linked to this one, grouped by kind — the registrable domain it sits under (`a.b.example.com` → `example.com`; for a URL, the host name is used), file hashes in the same family, domains resolving to it, and so on. Domain and URL rows only. Three possible looks: entries listed normally, each clickable to query that object (whether it has evidence of its own depends on whether a source filed a row for it; the "sits under" relation itself carries no first seen / last seen / observation count); when this instance's domain resolver is off, the status line says "Resolver not configured"; and when data of this kind exists but nothing points here, the rows uniformly read "No related data found"; the section footer states: "Relations are observed association clues, not a conclusion of maliciousness; judge the object by its own evidence."

A few boundaries:

- Evidence comes only from sources that carry domain / URL / hash rows (today ThreatFox, tweetfeed, URLhaus, ransomware_live, netapi_domains, spamdomains, loldrivers, phishunt, aprensec_malware, phishing_database, smet_nrd, threatdefence, threatcluster, artex_ioc_feed, sgitf_ai_agents, certsi_hashes, malwarebazaar, phishdestroy, codelake, codelake_hashes, validin_phish_feed, unit42_timely_iocs and dnsbunker_cti — twenty-three in total; threatdefence, threatcluster, artex_ioc_feed and unit42_timely_iocs also carry IP rows, the other nineteen carry none: netapi_domains, spamdomains, sgitf_ai_agents, codelake, phishdestroy, dnsbunker_cti and validin_phish_feed only domain rows, loldrivers, aprensec_malware, certsi_hashes, malwarebazaar and codelake_hashes only hash rows, phishunt and phishing_database only URL rows, smet_nrd is attribute-only (registration dates, never votes), and unit42_timely_iocs all three key faces (domain, URL and hash) alongside its IP rows; threatdefence's key rows and IP rows are two separate evidence segments, so its IP evidence behaves exactly like any other source's); their IP evidence is unchanged.
- A key that is not in a key store comes back with no evidence, exactly like an IP: no evidence is not innocence.
- Querying a file hash produces no score and no confidence number — only one of four conclusions: Malicious (at least one intel source has a malicious row for it), Suspicious (no malicious row, but at least one source lists it as suspicious — the top level keeps the accusation tier, #1667), Not found (no intel source lists it — that is "no record", not "clean"), or Not malicious (only benign intel sources said so). The STIX export emits an indicator for any hash with an accusing (malicious or suspicious) classification row, without confidence; the CSV export writes one of the four conclusion words (`malicious` / `suspicious` / `not_found` / `benign`) in the `verdict` column and leaves the `verdict_confidence` column empty.
- **Retention**: rows for file hashes an intel source once listed but no longer does — we keep our own copy and keep answering queries with it (file hashes only; code name `retention`). Rows served from retention carry a "retention" mark and a "last listed" date in the details panel, and are listed after the rows from current evidence. A hash is flagged **over 5 years** when its most recent activity is at least 5 × 365.25 days ago — per source, the later of last-seen and last-listed; across sources, the latest; a hash still listed by any source is never flagged. The flag only marks the row: nothing is deleted, and a row flagged **over 5 years** still counts as an accusing row — all four conclusions can still be reached with it.
- Sources differ in how URL evidence is filed: URLhaus, phishunt and threatdefence file it under both the URL key and the host's domain; ThreatFox and tweetfeed file it under the URL key only.
- The query API neither resolves nor leaves the network; in a batch, key rows arrive after the IP rows, so the tail is slower when there are many keys.

**Related objects (ransomware group attribution)**: when Ransomware.live evidence is present, the details panel of a domain / URL / file-hash row also shows a **Related objects** section: which ransomware group the key is attributed to (name links to the group's page on ransomware.live, with aliases, first-seen year and an ATT&CK group number when available), the attack techniques and tools that group uses (each linked to its ATT&CK page; more than 12 are behind a "show all" toggle), and rename/succession relations between groups. IP rows do not get this section: their Ransomware.live evidence carries a `Group: <name> · Source: Ransomware.live` attribution line in the evidence block instead (and an evidence row whose group was filtered out still shows the `Source: Ransomware.live` attribution link). These relations are background context only: they never take part in verdicts or confidence. Both the page's STIX export (`GET /api/stix/bundle?q=`) and the legacy key endpoint (`GET /api/stix?q=`) include these objects together with the attribution.

### Per-type threat evidence

Each classification type (IntelMQ vocabulary plus project extensions: `blacklist`, `c2-server`, `malware-distribution`, `malware`, `offensive-ai-agent`, `scanner`, `brute-force`, `phishing`, `infected-system`, `exploit`, `proxy`, `tor`, `vulnerable-system`, `misconfiguration`, `abuse-reports`, `spam`, `ddos`, `dns`, `ntp`, `other`) carries its own fused verdict plus the lossless per-source detail.
`dns` and `ntp` are facet labels for benign service-role assertions (resolver and time-service identities), not threat words — they appear only on benign assessments.
`offensive-ai-agent` asserts a host role: a publicly reachable offensive AI agent instance runs on this address (an exposed tool console with no access control; who it attacked and who operates it are not asserted). Verdicts follow each source row's own tier (block → malicious, monitor → suspicious), and rows are tagged `exposed-instance`; sources reporting it today include `threatbook_aiagent` (ThreatBook's ARTEX / CSAI feeds), the AI rows of `threatfox` (rows tagged `AOF` or `offensive-agency`), `offensive_agency`, and the console rows of `artex_ioc_feed` (a fourth source; verdicts follow each row's tier: block → malicious, monitor → suspicious — owner ruling 2026-12-20, #1458 9.2).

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

The fields worth knowing:

- `corroborated`: at least two independent non-aggregator sources with positive score contribution agree. Aggregators and reliability-0.5 sources do not count as votes. Sources from the same publisher count as one. The publisher merge applies only to domain, URL and file-hash lookups. When such a merge actually happens, the result row carries `same_publisher` naming which sources share which publisher.
- `reporter_total`: how many human reporters, where a source counts them.
- `verdict_conflict`: sources actively disagree on direction — e.g. one says malicious, another benign.
- `malware_names`: families, e.g. `win.cobalt_strike`.
- `native_confidence` / `native_categories` / `tags` / `extra`: the upstream's own labels, preserved verbatim — nothing is lost in translation to the shared vocabulary.

A summary line above the per-source rows merges what the sources said without repetition — unique malware families (normalized tokens), earliest first seen, latest last seen (`detail_families` / `detail_first_seen` / `detail_last_seen`); the per-source rows below stay complete.

### Attributes & short-circuits

`attributes` collects asset signals: `is_proxy`, `is_vpn` (incl. NordVPN ranges), `is_tor`, `is_hosting`/cloud (AWS · Google · Azure · Oracle · Alibaba · Vultr · Linode · DigitalOcean — one fused source, per-feed health), `is_cdn` (CloudFront/Cloudflare/Fastly edges), `is_anycast`, `is_mobile` (Japan's four major mobile carriers' mobile ranges), `carrier`, `service` (DNS/NTP/root-server identities). Non-IP keys carry attribute slots too: `domain_reg_date` (Registered). The registration date comes from a newly registered domain list. It says how new the domain is; it is not an accusation. The expanded detail panel shows it in a dedicated "Domain attributes" block, with the source on hover. Two more signals are not accusations: CDN/cloud edges (`is_cdn`, `service=cdn`) mean traffic passes a shared edge — CDNs can be abused, accusations still count, but banning the whole edge is not recommended; and when a domain/URL query hits a popular registrable domain (e.g. nike.com) or one of its vendor subdomains, the result carries a "Popular service host" tag. Popular service host: it appears in intel because samples contacted it or a feed listed it — that does not mean the host itself is malicious. Set `IP_RADAR_POPULAR_HOST_POLICY=0` to turn the tag off. Private and reserved addresses (`10/8`, `127/8`, …) never hit the threat sources at all — they're short-circuited and marked `is_reserved: true`, so RFC1918 space can't come back "malicious" because some blocklist sloppy-ranged over it.

## 4. Exports

**CSV** — the `Export CSV` button above the table exports every row currently in results with the full evidence depth: 29 columns including fused verdict + confidence, per-type tags with malware families, the deduplicated family tokens (`detail_families`), the registry organization name (`org_name`, RIPE/AFRINIC/APNIC/ARIN registration data), aggregated `reporter_total` / `corroborated` / `verdict_conflict`, earliest `first_seen` / latest `last_seen` across sources, top source reliability, and the asset attribute set. Values that could execute as spreadsheet formulas are prefixed so hostile feed data stays text. Above 50,000 expanded rows the export happens automatically (table mode switches off — see [Querying](#2-querying)). Key rows are exported too: the key goes in the IP column, plus one Type column; the evidence columns match the table. A mixed batch also carries a trailing `popular_host` column holding the popular-service-host reason string (empty on IP rows, which never carry that statement); the pure-IP export is unchanged. When the export includes sources that require attribution (`ransomware_live`, `netapi`, `netapi_domains`, `sgitf_ai_agents`, `threatcluster`, `artex_ioc_feed`; `offensive_agency` is a #1350 leftover, still pending), the file carries one group of `Source: <name>,<url>,…` attribution lines right after the header, before the data rows, and an identical group after the last data row — each line padded with empty cells to the header's column count, so the provenance is visible as soon as the file is opened (the table export and the over-50,000-row download behave the same; re-uploading the file counts each attribution line as one invalid row). CC BY-NC sources (`artex_ioc_feed`) add one extra cell after the URL — `CC BY-NC 4.0 (non-commercial)` — so downstream consumers get the non-commercial notice inline, not just a bare link.

**STIX 2.1 (bundle endpoint — default for UI export)** — `GET /api/stix/bundle?q=<key>` returns the new-model bundle for any key type (IP / domain / URL / file hash). The UI's **Export STIX** button above the results table (one row at a time, IP rows included) and the non-IP details-panel button all produce this same shape (with several rows the top button is disabled: export a domain / URL / hash row from its details panel; query an IP on its own to export it). Object kinds: `identity` (one per contributing source), the key itself as an `ipv4` / `ipv6` address, `domain-name`, `url`, or `file` object, its `location` and `autonomous system` when they resolve, the `relationship` objects binding them together, and an `indicator` per accusing classification (merged family names as `labels`, same as the legacy endpoints) — plus four new-model kinds: a `report` summary object (carrying the verbatim single-lookup response `x_ipradar_lookup` — the JSON of `GET /api/lookup?q=` is its source — and the raw evidence rows `x_ipradar_evidence`), `observed-data` for non-accusing evidence rows, `opinion` for benign classification groups, and `malware` for the malware families named in accusing evidence. Object ids are deterministic (same input, same ids); the bundle `id` and the timestamp fields (`created`, `modified`, `published`, `x_ipradar_asof`) differ on every request. The batch endpoints (`/api/query/stream`, `/api/upload/stream`) produce no STIX — export per key through this endpoint. The `stix2` library ships in the image, so this works out of the box.

**STIX 2.1 (legacy endpoints)** — `GET /api/lookup/{ip}/stix` returns a STIX 2.1 bundle for the address: an Identity per contributing source, the address itself as an IPv4 or IPv6 address object (family-dispatched), its Location and Autonomous System when they resolve, the Relationships binding them together, and an Indicator per accusing classification — carrying the same per-source evidence the API carries, plus the merged family names as `labels` and an `ipradar-detail-summary` external reference (families, first seen, last seen, computed from the accusing rows only) (archive-only evidence accuses nothing, so it produces no Indicator). Non-IP keys export through `GET /api/stix?q=<key>`: the key itself as a domain-name, url, or file object (hash keys carry a `hashes` map), an Indicator per accusing classification in the same shape, and a `related-to` relationship to the registrable domain when the key is a subdomain, or the URL's host is a subdomain. When `q` is an IP, `GET /api/stix?q=` returns the same bundle as `/api/lookup/{ip}/stix` as long as the IP carries no Ransomware.live evidence; with Ransomware.live evidence, the group and relationship objects are appended after the original objects. Both legacy endpoints are kept unchanged for existing plugins and integrations; the UI no longer calls them.

## 5. The admin console

Point your browser at `/admin` (a separate page from the public lookup). Unlock it by setting `IP_RADAR_ADMIN_EMAIL` (default `admin@ipradar.local`) and `IP_RADAR_ADMIN_PASSWORD` in the `environment` block of `docker-compose.yml` — the account is created on next start. The login is brute-force guarded (5 attempts/minute).

After sign-in you get five tabs — Sources, API Keys, Tasks, Operations and Settings (plus a floating task-progress pill that mirrors the Tasks tab — click it to jump there):

### Sources (default tab)

![The admin Sources tab: 98 sources (97 public + 1 private honeypot), health, r/consistency (θ) side by side, toggles (screenshot pending update)](../assets/manual/04-admin-sources.png)

Every source in one list, grouped into **Geo & ASN data / Threat intel / Asset attributes**, with columns:

- **Field** — what the source contributes (`is_malicious`, `city`, `is_tor`, `service`, …).
- **Covered IPs** — how much address space the loaded snapshot covers.
- **Key-only sources** — some sources contribute only domain / URL / file-hash evidence and no IP rows: their covered address space and record count read 0, and their evidence row count is reported separately in the source status (`key_rows` in `/api/sources`). They refresh on the same schedule as every other source.
- **Evidence index** — every source that carries domain / URL / file-hash rows shows its evidence-index three-type counts and build epoch when expanded in the list; when the raw data has updated since the index was built, the main row and the detail layer show a `1 round behind` badge.
- **Updated** — wall-clock age of the last refresh, with content age and refresh cadence on hover (`26h · every 12h` — this "content age" is the age of the local data file's last successful refresh (its modification time), not the upstream data's internal timestamp; whether the upstream bytes actually changed is shown by the detail layer's **Unchanged** row (#1677): time since the current content was first seen, with the consecutive same-fetch count when ≥ 2).
- **Status** — `fresh` / `stale` / `off`. `stale` means the refresh slot is due or overdue — watch it across many sources to spot a stuck scheduler or a dead feed.
- **Eval / r / cross-source consistency (θ)** — the dual reliability track. **r** is the declared, production-authoritative weight (hand-set, changed only by human-reviewed PR). **Cross-source consistency (θ)** is the *measured* corroboration estimate from the eval layer — advisory, never auto-fed into fusion. A source whose score sits far below its r is over-claiming; see [the lifecycle chapter](#6-source-lifecycle-add--evaluate--tune).
- **Actions** — the toggle enables/disables the source (disabled sources keep their data but stop refreshing and stop contributing); the **Update** button forces an immediate single-source refresh (its state is a live button label: `Queued`, `Downloading… 42%`, `Loading…`).
- **Per-type query switches (#1371/#1372)** — each of the Domain / URL / File hash tabs carries a site-wide switch in its page header (the IP tab has none). Turning a type off makes the whole site refuse that kind of query: single-key endpoints return 403 `key_type_disabled`, batch rows of that type are only counted and never emit results (the `key_type_disabled` field on the `done` event) — single lookups and batches explicitly answer "this query type is disabled", never a misleading "no evidence"; sources and evidence indexes keep refreshing, and turning the switch back on restores queries immediately, no rebuild needed. While off, a neutral banner shows in the header and the tab label carries an "off" mark, and the sources in the tab remain fully operable (enable / update untouched). The switches only govern key-based queries (single lookup / batch / key STIX / reverse lookup by domain / relations); listing by family name (`GET /api/lookup/by-family`) is unaffected.
- **Refresh all** at the top enqueues a batch refresh of every enabled source — same thing `POST /api/update-db` does.
- **Rescan** — re-reads the declaration files and `.py` sources in the data directory `sources.d/`, with one result-panel line per file; same thing `POST /api/sources/rescan` does. Details under ["Runtime: rescan, remove, purge"](#runtime-rescan-remove-purge) below.
- Sources added from the data directory get a **Remove** button at the end of their row: the first click turns it into a two-step "Confirm removal / Cancel"; only confirming actually moves the file. Details as above.
- The page-bottom "data left behind by removed sources" section and the **Purge** button — explicitly delete a removed source's raw files and library-family files left on disk.

**Sub-tabs by query type** — the Sources tab has four sub-tabs at the top: **IP / Domain / URL / File hash**. The IP tab lists sources with IP rows (default); the other three list sources that declare rows of that type, each still grouped by category; those three tab labels show their source count (with "· N anomalies" appended when any), the IP tab label carries no count. Deep-linkable: `admin.html?tab=sources&sub=url` opens the URL tab directly (no `sub` means the IP tab).

Sources with a backend attribution declaration whose license requires attribution (#1808) carry a "Data source" line in their detail layer (the name links back); when the license ID has dedicated copy (CC BY 4.0, CC BY-NC 4.0, ThreatCluster, SGITF/ONYPHE), a license phrase follows; other licenses render name + link only (the license text itself sits in the same detail layer's "Data license" line). Sources under attribution-free licenses (CC0-1.0, MIT, Unlicense, PDDL-1.0) get no such line.

**Keyed-source tokens** — the six source keys (AbuseIPDB, IPinfo, IP2Proxy, OTX ×2 sharing one key, ThreatFox + URLhaus + MalwareBazaar sharing one abuse.ch key, Ransomware.live) can be filled right here: a source whose token is unset shows a key field in its row. A pasted key takes effect from the next refresh — no restart — and is stored on the data volume (`tokens.json`, which takes precedence over `.env.local`). Stored keys are never echoed back: the UI only ever shows *configured* plus the last 4 characters, and clearing a key falls back to the startup `.env` value (or is removed outright when there was none).

### API Keys

![Creating an API key: one-time token reveal](../assets/manual/05-admin-keys.png)

Programmatic access needs a key (the same-origin web page doesn't). **Create key** asks for a name, an optional expiry in days, and a scope — the "All sources" switch, or a per-source allowlist via **Edit sources** on an existing key (use this to hand a script access to, say, only the geo sources). The picker is grouped into four query-type groups (IP / Domain / URL / File hash): picking a source lets this key query every type it provides; a source with several row types appears in each of its groups, and one check covers them all. The token is shown **exactly once** — copy it then; afterwards the list only shows name/created/last-used/status and the **Revoke** (disable) / **Delete** actions. Last-used timestamps make dormant keys easy to spot and clean up.

Keys are JWTs signed with `IP_RADAR_API_JWT_SECRET`; send as `Authorization: Bearer <key>`. Rate limits differ per identity — see the [API reference](#7-api-reference).

### Tasks

![The Tasks tab: a live batch with per-source progress, failures, and controls](../assets/manual/06-admin-tasks.png)

The task feed for all downloads/builds: each row is one source refresh with live state (`Queued → Downloading → Loading → Done/Failed`), byte/percent progress where the upstream reports it, and — the useful part — the **failure reason in plain text**: `OTX_API_KEY not set — register at … and add the key to .env` tells you exactly which knob is missing; `urlopen error … Connection reset by peer` is upstream flakiness and will retry on the backoff ladder. Each running task can be **canceled** (✕); a batch has **Pause / Abort / Collapse** controls at the top. This tab updates over SSE in real time — no refresh.

### Operations (Ops)

The maintenance cockpit for the built-in ops agent (health checks, source discovery, healing rounds — see [Operations](#9-operations) for the server-side knobs). Three sub-tabs: **Rounds** — a cockpit card with the current round's state, a trigger button, and the table of past rounds; **Pending** — items the agent flagged for a human decision, each approvable or rejectable in place (decided items land in the precedent library); **Archive** — round reports, the run ledger (every recorded step), and the precedent library with keyword search and a ZIP export. An ops round in flight shows a red dot on the tab. With Lark configured (see Settings below), pending-review cards arrive in your chat and can be acted on there via the signed callback endpoint.

### Settings

Configuration for the ops agent and its notifications, in three sub-tabs: **Providers** — which AI provider and model the agent runs on, the provider's API keys, and other credentials (the GitHub token that lets discover rounds auto-open triage issues lives here); **Models** — the model picker for the agent; **Notifications** — alert channels: named webhook rows plus the Lark app credentials, each channel testable with one click. Stored values live on the data volume and secrets are never echoed back — the UI shows only "configured" plus a hint.

### The update banner (public page)

The public page's top banner includes a **Check for updates** button and, when a new release exists, a copy-paste upgrade command. If you enable the self-update mounts in `docker-compose.yml` (docker.sock + repo dir + `IP_RADAR_UPDATE_TOKEN`), an **Update now** button appears instead — the full mechanics and caveats live in [Operations](#9-operations).

## 6. Source lifecycle: add → evaluate → tune

The 97 shipped sources aren't a ceiling. The whole loop — grow the pool, measure whether a source actually helps, adjust or retire it — is designed to be run by the self-hoster, with a human deciding at every step that matters.

### Add

Five paths, in order of effort:

1. **Flip a toggle.** Sources you've disabled (or want to quiet) are one switch on the [Sources tab](#5-the-admin-console). No code, no restart.
2. **Light up a keyed source.** The nine keyed feeds activate by adding their API keys to `.env.local` and restarting — table with key names and signup links in the README [Quick start](../README.md#quick-start).
3. **Write a declaration file.** A plain IP/CIDR list or fixed-column CSV (a table with a fixed number of cells per row and fixed column meanings) needs no code — one YAML file into the data directory `sources.d/`, then "Rescan" on the Sources page; see "Add a source with a declaration file" below. Complex formats still go through the next two paths.
4. **Let an AI agent wire in a new source.** The repo ships three source-lifecycle agent skills (`.pi/skills/`, loaded by agents that read project-level skills, e.g. [pi](https://github.com/earendil-works/pi)). One sentence each: *"Find me threat-intel sources worth adding"* (discover → scored shortlist), *"Add GreyNoise"* (implements one named source end-to-end), *"Check the health of all sources"* (manage/tune loop). The add-source flow includes a mandatory data_license check: if the upstream license text cannot be verified, that alone is no longer a reason to reject (owner ruling 2026-12-28); the source still passes the remaining gates, and when admitted the value is `unknown` plus a follow-up evidence ticket (#1651).

   The discover round automatically opens a needs-triage GitHub issue for each qualifying candidate at enqueue time; humans triage. The GitHub token it needs lives in [the admin console → Settings → Providers → Other credentials](#5-the-admin-console); without it the round only writes the candidate list file, and the issues are opened automatically on the next round after you fill it in. To turn auto-issuing off, set the environment variable `OPS_DISCOVER_AUTO_ISSUE=0` (back to candidate-list-only plus the selected.txt nod sweep; clearing the token in the console does not disable it — a token in the container environment still applies as a fallback).
5. **Hand-write a source module.** A source is one Python file in `backend/ipdb/_sources/` implementing a small contract — map-first parsing into the lossless evidence record, a registry entry, tests. Reading one small existing module (e.g. [`backend/ipdb/_sources/bruteforce.py`](../backend/ipdb/_sources/bruteforce.py) plus its test) is the whole onboarding; mirror the shape and the guards. Self-hosting without going through a PR? The `.py` file can also live in the data directory `sources.d/` (see "The safety boundary of `.py` sources" below).

### Add a source with a declaration file (no code)

**Two directories, two identities.** The in-repo `backend/ipdb/sources.d/` holds public sources, goes through PRs, and any file failing validation = the service refuses to start; the data directory `sources.d/` holds a self-hosted deployment's own sources — a single bad file is logged and skipped without blocking startup (except for cross-file constraints that still span files — today data-directory `.py` sources — which do block; a wrong `publisher` or `republishes` in a YAML declaration has been a per-file error, skipped without blocking startup, since #1842 / #1846), and such sources are private (invisible to anonymous queries, usable only by explicitly named keys). Where is the data directory: in containers, `/app/data/sources.d/` inside the `ipradar-data` volume (the `Dockerfile` sets `IP_RADAR_DATA_DIR=/app/data`; the directory does not create itself — make it yourself and keep it writable by container user uid 10001, or the Sources page "Remove" cannot move files; on a docker-only machine, the commands for creating the directory and copying files in are in step ① of the five-step recipe below); on a dev machine without docker it is `backend/data/sources.d/`. The data directory is additive, not a replacement for in-repo sources; existing Python sources are not migrated to YAML.

**Five steps to add one source.** ①Write one YAML (one file per source) into the data directory `sources.d/` — the file must use a `.yaml` or `.yml` suffix (both accepted, case-insensitive); files with any other suffix are skipped with a WARN line at scan time; ②(recommended) self-check with `docker compose exec ipradar python -m ipdb._declarations --validate` — one `OK` or `ERR <path>:<line>: <reason>` line per file, exit code 1 on any `ERR`; ③click "Rescan" on the Sources page — when the file's row in the result panel reads "Added", the source is in; ④data-directory sources are private: for a key to see one, go to the admin console's API Keys and first turn off that key's "All sources" switch — only then do the per-source checkboxes appear — then tick that source (anonymous queries never see them). Note that once the switch is off, the key's source list is frozen; sources added later must be ticked again; ⑤from there it behaves like any other source — wait for the download/rebuild, then "Evaluate → Tune". A keyed declaration (top-level `key_types`) owes one more action **only when you intend to submit it to the repo** (a self-hosted private source may skip it): after its first build, run `docker compose exec ipradar python -m ipdb._eval --keyed-overlap /app/data/<data file>` for the key-overlap readings (report-only, a human decides; the probe exits 2 when its control gate fails) and attach them to the PR. Want it in the repo for everyone: put the same file into the in-repo `sources.d/` via a PR (in-repo accepts `.yaml` only — rename a `.yml` first) through the usual source admission (license evidence, freshness gate, sign-off). On a docker-only machine, step ① is these two commands (run in the compose project directory, i.e. the one holding docker-compose.yml; tested on abc5ef3a, #1837):

    docker compose exec ipradar mkdir -p /app/data/sources.d
    docker compose cp /path/on/host/your-source.yaml ipradar:/app/data/sources.d/your-source.yaml

For the self-check use the `--validate` command from step ②.

**A complete example (list-type, already validated).**

```yaml
name: corp_blocklist            # 小写字母、数字、下划线;不与现有源重名
description: 内网自维护的封禁名单
url: https://lists.example.internal/corp.txt   # 只许 http(s)
filename: corp_blocklist.txt    # 原始数据文件名,不含路径,全仓唯一
stale_days: 1                   # 几天没刷新算过期
category: threat                # threat / asset / geo_asn / other
reliability: 0.55               # 必须是现有源已经用过的档位
provenance_tier: C              # A / B / C
publisher: corp_blocklist
attribution:
  name: 内网安全组
  url: https://wiki.example.internal/blocklist
data_license: CC-BY-4.0         # 许可闭集
fields: ["is_malicious"]
classification_type: blacklist  # 词表里的值或 "other"
verdict: malicious              # malicious / suspicious / informational
parser: ip_list
ip_list:
  strip_inline_comment: ["#"]
sample:
  input: |
    # internal blocklist
    203.0.113.7
    198.51.100.9 # tagged
  expect: ["203.0.113.7", "198.51.100.9"]
```

Three notes: `reliability` must be a tier some existing source already uses; `data_license` must come from the license closed set (`scripts/check_data_license.py`); `sample` is mandatory — at load time it is checked against the parsed output, and a mismatch = validation failure.

**How to write `publisher` (a wrong value keeps that file from loading — and, in-repo, the service from starting).** Rule: a `publisher` different from the source name must be used by at least two sources; with a single source, write `publisher` identical to `name` and put the organization in `attribution.name`. For a data-directory declaration `--validate` reports a per-file `ERR` and loading skips that file — the service still starts (#1842); for an in-repo declaration `--validate` does not check this and the service blows up at startup — eyeball it before opening the PR. What the failure looks like: the matching entry in [chapter 8](#8-troubleshooting).

**How to write field mappings.**

```yaml
name: corp_scanners
description: 内网蜜罐汇总的扫描源
url: https://lists.example.internal/scanners.csv
filename: corp_scanners.csv
stale_days: 1
category: threat
reliability: 0.55
provenance_tier: C
publisher: corp_scanners
attribution: {name: 内网安全组, url: "https://wiki.example.internal/scanners"}
data_license: CC0-1.0
fields: ["is_scanner"]
classification_type: blacklist
verdict: suspicious
parser: csv
csv:
  header: true
  ip_column: ip
  columns:
    extra:
      score: {from: score, type: int}
    native_categories: {from: tag, split: "|"}
    last_seen:
      from: first_seen
      date: "%Y-%m-%d"
  empty_values: ["", "N/A"]
  unmapped: keep
"sample":
  "input": "ip,score,tag,first_seen\n203.0.113.7,85,\"ssh|telnet\",2026-12-01\n198.51.100.9,3,web,2026-12-02\nnot-an-ip,70,ssh,N/A\n"
  "expect":
  - "_ip": "203.0.113.7"
    "classification_type": "blacklist"
    "verdict": "suspicious"
    "native_categories":
    - "ssh"
    - "telnet"
    "last_seen": "2026-12-01T00:00:00"
    "extra":
      "score": 85
  - "_ip": "198.51.100.9"
    "classification_type": "blacklist"
    "verdict": "suspicious"
    "native_categories":
    - "web"
    "last_seen": "2026-12-02T00:00:00"
    "extra":
      "score": 3
```

Seven rules: ①`ip_column` is mandatory — it names the IP column (optional when the declaration carries `csv.keys`; omitting it means the source has no IP rows); ②each `columns` entry is "target: column" or "target: {from: column, options}"; a target is the field name of the evidence record (`Evidence`) (e.g. `last_seen`, `native_categories`) or a custom key under `extra:`; `reliability` may not be a target; ③at most one additional option: `type` (extra: only), `split` (native list fields only), `values` (verdict / classification_type only), `date` (three timestamp fields only), `min` (integer threshold); ④unmapped columns land in `extra` under their original names with string values by default — `unmapped: drop` discards them; ⑤empty cells write nothing, so add strings like `N/A` to `empty_values`; ⑥`sample` is mandatory — hand-write the expected output following the example, then generate it with `--expect-for`; ⑦the full field table and row-by-row parsing rules live in [`backend/ipdb/sources.d/README.md`](../backend/ipdb/sources.d/README.md); this manual does not repeat them.

**Declarations with domain / URL / file-hash rows (#1859).** Two shapes are expressible: one key per line (`parser: ip_list` + `key_types`, a single type only, the IP store stays empty) and a CSV with a key column (the `csv.keys` section: `column` plus either a whole-column `type` or `type_column` + `type_values`; with it, `ip_column` becomes optional; a row whose IP cell and key cell are both non-empty is recorded in both stores). Top-level `key_types` is a subset of domain / url / hash in fixed order; a file hash's algorithm follows the value's length, the declaration does not verify it. The worked example (a mixed CSV with `sample.input` and the full per-row `sample.expect`) lives once, in the sources.d README section "带域名 / URL / 文件哈希行的声明" — this manual deliberately does not repeat the YAML so the two cannot drift; read it there before hand-writing your own.

A key-row `expect` entry carries `_key` (the canonical form) and no underscore-prefixed internal keys; after a keyed declaration builds, run `python -m ipdb._eval --keyed-overlap <data file>` (in the container: `docker compose exec ipradar python -m ipdb._eval --keyed-overlap /app/data/<data file>`) for the key-overlap readings (report-only, a human decides) — the materialization script's `1b/3` step runs it automatically.

**Draft first: `--draft`.** `python -m ipdb._declarations --draft <sample file> [--rows N]` (reads the first N rows, default 200; read-only, prints only, no downloads, no writes) prints an annotated draft to the screen. Only `delimiter`, `header`, `ip_column`, and `sample.input` are auto-filled; when no column looks like IPs it stays empty and offers candidates (`TODO(人填) ip_column: … 候选:col_0(2/3 格像地址)`); governance fields are all `# TODO(人填)` comment lines — saving the draft as-is gets it rejected by the validator. It works in the container too (`docker compose exec ipradar python -m ipdb._declarations --draft /app/data/<sample file>`); the sample file must already be inside the data volume.

**Recompute the sample after editing mappings: `--expect-for`.** After you edit the `csv` section, `verdict`, or `classification_type`, `python -m ipdb._declarations --expect-for <draft file>` recomputes `sample.expect` from them and prints only the `sample:` block (double-quoted style; generic YAML output would drop all your comments, hence only this block) for you to paste back into the draft. The draft must already contain `sample.input`; if any of `csv` / `verdict` / `classification_type` / `sample.input` is missing it prints which one and exits 1. Sample rows with invalid IPs count as dropped and never enter `expect`. Keyed declarations (`key_types` or `csv.keys`) are not recomputed today: it exits 1 and asks you to hand-write the key rows (see the sources.d README section "带域名 / URL / 文件哈希行的声明").

**Reading the dropped-row statistics.** After a csv declaration source downloads, three INFO lines are logged: `declared csv rows: source=… kept=… dropped=… field_omitted=…` (rows kept, rows dropped, field omissions), `declared csv drops: … ip_empty=… ip_bad=… min=…` (why rows were dropped), `declared csv omissions: … <target>=<empty cells>/convert=<unconvertible>` (omitted when there are none); dropped rows additionally get WARNING detail lines `declared csv row issue: … line=… column=… value=… problem=…`, up to 20, with `listed=20` appended to the omissions line beyond that. How to use: when `kept` is far smaller than `dropped`, check drops for `ip_bad` vs `min`; when one target field is omitted a lot, check omissions for empty cells vs unconvertible values. `kept` is the parse-kept count, not the stored count (rebuilds still apply the noise gate — the filter that drops pure-noise rows — and dedup). Keyed declarations (`csv.keys`) count differently: the `rows` line gains `key_rows=` (key-row count; `kept` counts IP rows only), and the `drops` line switches to five counters `row_empty / ip_bad / key_bad / key_type_unknown / min` (an empty IP cell no longer drops anything — the key row stays; the five counters can add up to more than `dropped`, because a row can lose only its key while its IP row survives; `dropped` counts rows that entered neither the IP store nor the evidence index). Reading logs: see "Reading container logs" in [chapter 8](#8-troubleshooting).

**Real-header check.** Every read first reads the real file's header and converts declared column names to column numbers against it; a changed upstream header, a missing column name, or duplicate header cells → that download does not take effect, the previous file on disk is untouched byte-for-byte, and the log line starts with `declared csv source <name>: …`. When the header looks like data, switch to `header: false` plus `names`.

**Self-check: `--validate`.** Step ② of the five steps already gave the command; one addition — it scans both directories (in-repo and data directory), read-only.

**Not yet supported.** Sources that need an API key, sources read from local files, rejecting a source whose entry count dropped by half since last time, directory auto-watching.

Declarations with domain / URL / file-hash rows are supported since #1859 — the two expressible shapes are described above; more complex key rows (a line recorded as both URL and host domain, algorithm verified against the value's length, complex per-row classification) still go the Python-source route.

### Runtime: rescan, remove, purge

**What a rescan shows.** No file watching: a file you drop in waits until you click "Rescan" or the next restart; rescans do not run concurrently, and an unchanged list does nothing. The result panel is one line per file, seven statuses:

| Panel status (en) | Meaning | What to do |
|---|---|---|
| Added (新增) | A newly added file, validation passed, source is in the list | Wait for the download/rebuild; tick it for a key in API Keys if a key needs to see it |
| Updated (已更新) | Same file, changed content, enable/disable state kept | A changed `url` or `filename` triggers a full re-download, otherwise only a rebuild |
| Unchanged (未变) | File content unchanged | Nothing |
| Error, not applied (有错，未生效) | This file failed validation; the parentheses hold the reason — the line number is in the `line` field of the API response, not shown on the page; run `--validate` if you need it; the previous good definition keeps running (if any) | Fix the file per the reason, then rescan |
| Removed (已移除) | The file was moved away or deleted, source is off the list, data stays on disk | To free space see "Purge" below |
| Superseded by a same-name source (被同名源顶替) | Another file holds a legal source with the same name; this file's yields | Keep only one, or rename |
| Skipped (已跳过) | Not participating: a `.py` file is not loaded in public demo mode or when the switch is off | Read the reason on that line |

The panel header carries a "Changed sources:" list; an empty data directory renders "No source files were found (the data directory is empty)".

**The panel reads "This scan did not take effect:" — what now.** The whole batch was held: most likely two files constrain each other (one's `republishes` still names a file you deleted, or the publisher declarations are inconsistent). The registry, derived tables, and query pools are all untouched; fix the file per the reason or move it out of `sources.d/`, then rescan. The panel also warns: this on-disk state will not survive a restart either — don't bypass the panel and restart directly; fix first.

**Remove = move the file, not destroy it.** After "Remove" → "Confirm removal", the backend moves the file into `sources.d.removed/<UTC timestamp YYYYMMDDTHHMMSSZ>-<first 8 hex of the sha256>-<original name>` (plus a sequence number for same-second same-content moves), then rescans; queries stop seeing the source immediately, data stays on disk. One `.py` file holding several sources: removing one of them moves the whole file. The source's "disabled" state is cleared too (otherwise a same-name source re-added later would be silently disabled). Left untouched after removal: the hash-retention archive `hash-retention/raw/<name>/`, historical rows in `alerts.db`, the operations ledger, and eval history. To add it back: move the file from `sources.d.removed/` back into `sources.d/` and rescan.

**Data left behind by removed sources, and the purge.** A removed source's raw files and library-family files are cleared explicitly via two admin routes: `GET /api/sources/residue` lists without deleting (the page only lists residue that still has library-family files beside it); `POST /api/sources/residue/<source filename>/purge` deletes only with request body `{"apply": true}`, list-only by default; four rejections: the object is still in the registry, only a bare raw file with no library-family files beside it, an invalid name, or the switch is off. Switch `IP_RADAR_SOURCE_PURGE_ENABLED`: exactly `0` off everywhere, exactly `1` on everywhere, unset means off in public demo mode and on elsewhere. The purge keeps four kinds of evidence: `hash-retention/raw/<name>/`, `alerts.db` history rows, the operations ledger, and eval history. Bare-raw-file-only residue is left to the command line `python -m ipdb._purge_removed_source <source filename>` (dry-run first, then `--apply`).

**The safety boundary of `.py` sources.** Loading a `.py` file is running code from the data directory, with the same permissions as the service process; a file you drop in waits for a rescan or a restart; every process that imports `ipdb` (batch-query worker processes, rebuild subprocesses, eval scripts, `--validate`) loads it too. Switch `IP_RADAR_DATA_PY_SOURCES`: only the exact value `0` turns it off, any other value or unset keeps it on; `IP_RADAR_PUBLIC_DEMO` exactly `1` (public demo mode) never loads them. Both switches go into the `environment` block of `docker-compose.yml`.

**Data-directory sources are private — how a key sees one.** Anonymous queries and keys' default sets never include them; tick the source for that key in the admin console's API Keys (turn off the "All sources" switch first — see step ④ above).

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

**A source with an evidence index: a missing key store does not count as misalignment.** The twenty-three sources with an evidence index (threatfox, tweetfeed, netapi_domains, ransomware_live, urlhaus, spamdomains, loldrivers, phishunt, aprensec_malware, phishing_database, smet_nrd, threatdefence, threatcluster, artex_ioc_feed, sgitf_ai_agents, certsi_hashes, malwarebazaar, phishdestroy, codelake, codelake_hashes, validin_phish_feed, unit42_timely_iocs, dnsbunker_cti) also build a key store alongside their main data table, with a filename ending in `.strkeys.lmdb.ptr`. When the measurement alignment check (the measuring data directory's per-source epochs against the production mirror snapshot) finds a key store present in the mirror snapshot but never built in the measuring data directory, it lets it through — no misalignment. Three boundaries on that pass-through: when both sides have the key store, they are still compared value by value, and a key-store epoch drift is still rejected; an extra key-store pointer on the data-directory side is still rejected too (the exemption does not leak); and every key-store pointer that was let through is named in the check's `detail`. This applies only to the measurement alignment step: the mirror-versus-production alignment check has no such exemption — a leftover key-store pointer of a since-revoked source with an evidence index in the mirror is still a misalignment.

### Tune

- **A source over-claims** (cross-source consistency (θ) persistently below its r): lower the declared r in a PR referencing the eval report, or disable it from the Sources tab while you decide.
- **A source is redundant or harmful** (net-impact eval says removing it improves the pool): disable, then delete the module if you're sure.
- **A source went quiet upstream**: the sunset detection story — feeds freeze and the upstream stops publishing, yet every refresh still rewrites the local file, so the `Updated` column keeps reading "fresh". The admission gate (`--gate`/sentinel machinery, maintainer-grade — see the module help) exists so a frozen feed can't be re-admitted by accident; the page's content age is only the local file's age; an upstream freeze is now surfaced as a frozen alert (Lark line = max(3 × refresh period, 72h), overridable per source via `content_stall_days`, #1677) and is visible on the page in the detail layer's **Unchanged** row.

### Retire

Disabling keeps the data (re-enable is instant); deleting the module removes the source from the registry on next start. A data-directory source goes through the page's "Remove" (the file is moved away, data stays on disk) — see ["Runtime: rescan, remove, purge"](#runtime-rescan-remove-purge) above: retiring it is two steps, remove + purge, and only the purge frees the space. Either way, re-run `--anchors` and a `--model` pass after retiring anything that carried weight — the source pool's corroboration structure changed, and the gate is cheap.

## 7. API reference

The same-origin web page needs no key. Programmatic access needs an API key ([admin console → API Keys](#5-the-admin-console)) sent as `Authorization: Bearer <key>`. Errors come in one envelope, `{"error": {"code": "...", "message": "..."}}`, with machine codes (`unauthorized`, `bad_request`, `rate_limited`, `source_not_found`, `internal`, …); rate-limited responses add `retry_after` seconds. While warming, query endpoints answer `503` with header `X-IPRadar-Reason: warming`. On the public demo deployment, anonymous web reads stay key-free but must carry the browser header `x-ipradar-client: web` — requests without it are answered `403`, and `GET /api/db-status` is readable anonymously with that header alone (anonymous rate-limit buckets still apply). The header semantics live in [`deploy/README.md`](../deploy/README.md).

The interactive schema lives at `/docs` / `/redoc` / `/openapi.json`, disabled by default — set `IP_RADAR_ENABLE_DOCS=1` (restart) to enable; keep it off on public deployments.

### Rate limits

| Identity | Bucket | Limit |
|---|---|---|
| anonymous (per IP) | batch queries (`query/stream`, `upload/stream`) | 12 / minute |
| anonymous (per IP) | single lookups (`lookup/{ip}`, `…/stix`, `stix/bundle`) | 30 / minute |
| anonymous (per IP) | reverse lookups (`lookup/by-family`, `lookup/by-domain`, `lookup/related`) | 6 / minute, 50 keys per page |
| API key (per key) | all query endpoints (including reverse lookups), one shared bucket | 60 / minute |
| anyone (per IP) | admin login attempts | 5 / minute |

Disable entirely with `IP_RADAR_RATELIMIT=0` (not recommended on anything reachable).

### Endpoints

| Method & path | What it does | Auth |
|---|---|---|
| `GET /api/lookup/{ip}` | Single lookup — full fused result | key |
| `GET /api/lookup/{ip}/stix` | Same, as a STIX 2.1 bundle (legacy shape, kept for existing plugins) | key |
| `GET /api/lookup?q=<key>` | Single-key lookup — domain / URL / file hash; an IP works too. Returns `key` / `result` / `related` / `resolver`. `related` / `related_objects` are just the two small sections riding along in a single lookup; the full relation list lives at `GET /api/lookup/related`. Its response JSON is also the source of the `report.x_ipradar_lookup` block in `GET /api/stix/bundle?q=` | key |
| `GET /api/lookup/related?q=<key>` | Unified relations for any query object (IP / domain / URL / hash) — one group per applicable relation kind, each with a status and one page of entries; paginate one kind with `kind=`, `offset`, `limit` (≤ 200; anonymous callers are capped at 50 per page — see [Rate limits](#rate-limits)). Entries carry direction + relation + target + source, no verdicts; every `target` can be fed straight into `GET /api/lookup?q=` | key |
| `GET /api/stix?q=` | STIX 2.1 bundle for any key (IP / domain / URL / hash; legacy shape, kept for existing plugins; object kinds under [Exports](#4-exports)) | key |
| `GET /api/stix/bundle?q=<key>` | STIX 2.1 bundle in the new model — the default for the UI's export, any key type (object kinds under [Exports](#4-exports)) | key |
| `GET /api/lookup/by-domain?q=<domain or URL>` | Reverse lookup — every reported key under the registrable domain of `q`. Returns keys only; no verdicts. Paginated (`offset`, `limit` ≤ 200 — anonymous callers are capped at 50 per page; `exclude` omits the key you started from) | key |
| `GET /api/lookup/by-family?name=<family>` | Reverse lookup — every reported key that carries this malware family name, matched exactly as written. Same response shape and pagination caps (anonymous 50 per page) | key |
| `POST /api/query/stream` | Batch lookup, NDJSON stream (produces no STIX) | key |
| `POST /api/upload/stream` | Batch lookup from uploaded file, NDJSON stream (produces no STIX) | key |
| `GET /api/db-status` | Record counts, staleness, warming flag, auto-refresh state | key |
| `GET /api/sources` | Source catalog + health; sources that carry domain / URL / hash rows also carry `reverse_index` (`built` / `not_built`) and a `keys` block (status `ok` / `lagging` / `not_built` / `unknown`, epoch, build time, total, and three-type counts). Data-directory sources carry two extra keys, `declared_in: "data"` and `declaration_path`; in-repo sources don't; every source also carries `private` (`true` for private sources, which the sources page marks with a Private chip)| admin |
| `GET /api/sources/key-types` | Per-type query switch state (`{"enabled":{"domain":…,"url":…,"hash":…}}`) | admin |
| `PATCH /api/sources/key-types` | Flip a per-type query switch (`{"type":"url","enabled":false}`); takes effect immediately, no rebuild | admin |
| `PATCH /api/sources/{name}` | Enable/disable a source (`{"enabled": false}`) | admin |
| `POST /api/sources/{name}/update` | Force single-source refresh → `task_id` | admin |
| `POST /api/sources/rescan` | Rescan the data directory → `RescanResultOut` (file errors still answer 200, reported in the result; unchanged list answers `applied=false`) | admin |
| `DELETE /api/sources/{name}` | Remove a data-directory source (moves the file away, then rescans) → `RescanResultOut`; 404 `source_not_found`, 409 `source_not_removable` (not a data-directory source, or cross-file checks failed after the move and the file was put back) | admin |
| `GET /api/sources/residue` | List residue left on disk by removed sources (list only; with the purge switch off answers `enabled:false` with an empty list) | admin |
| `POST /api/sources/residue/<source filename>/purge` | Purge one removed source's residue (request body `{"apply": true}` to actually delete, list-only by default); 403 purge switch off, 400 invalid source filename, 404 no such residue, 409 source still registered | admin |
| `POST /api/update-db` | Enqueue batch refresh of all enabled sources | admin |
| `POST /api/update-db/pause` / `resume` / `cancel` | Batch lifecycle control | admin |
| `GET /api/tasks` | Task snapshot (states, progress, errors) | admin |
| `POST /api/tasks/{task_id}/cancel` | Cancel one task | admin |
| `GET /api/events` | SSE stream of task/batch events | admin |
| `GET /api/eval` · `/api/eval/model` · `/api/eval/{source}` | Eval overview / pool model / per-source report | admin |
| `POST /api/eval/{source}/run` | Trigger an eval run (202 Accepted) | admin |
| `POST /api/eval/jobs/{job_id}/cancel` | Cancel a running eval job | admin |
| `POST /api/ops/rounds` · `GET /api/ops/rounds/summary` | Trigger an ops round / per-round status summaries | admin |
| `GET /api/ops/items` · `/api/ops/items/by-source` · `GET /api/ops/items/{item_id}` | Pending review items — list / by source / detail | admin |
| `POST /api/ops/items/{item_id}/review` · `/decide` · `POST /api/ops/items/close-recovered` | Review / decide a pending item; bulk-close auto-recovered ones | admin |
| `GET /api/ops/ledger` · `/api/ops/ledger/records` | Ops run ledger (every recorded step) | admin |
| `GET /api/ops/packages` · `/api/ops/packages/{name}` | Round reports — list / one report | admin |
| `GET /api/ops/precedents` · `/api/ops/precedents/{name}` · `/api/ops/precedents/export.zip` | Precedent library — keyword search / one entry / ZIP export | admin |
| `POST /api/ops/ruling` | Record a ruling on a precedent | admin |
| `GET /api/ops/agent-config` · `PUT` | Ops agent model / provider configuration | admin |
| `DELETE /api/ops/agent-config/keys/{kind}/{key_id}` | Remove a stored agent credential | admin |
| `POST /api/ops/lark/callback` | Lark card action callback (signature-verified) | Lark signature |
| `GET /api/admin/alert-channels` · `PUT` | Alert channel list / whole-table replace (Lark app credentials ride the same PUT) | admin |
| `PUT /api/admin/alert-channels/lark-app` · `DELETE` · `POST /api/admin/alert-channels/lark-app/test` | Lark app credentials — set / clear / test | admin |
| `DELETE /api/admin/alert-channels/{cid}` · `POST /api/admin/alert-channels/{cid}/test` | Delete a channel / send a test message | admin |
| `GET /api/admin/tokens` · `PUT /api/admin/tokens/{env_var}` · `DELETE /api/admin/tokens/{env_var}` | Source-key token storage — list / set / clear (values never echoed) | admin |
| `POST /api/admin/keys` · `GET` · `PATCH /{sub}` · `DELETE /{sub}` | API key CRUD | admin |
| `POST /api/auth/jwt/login` / `logout` | Admin session (HTTP-only cookie) | — |
| `GET/PATCH /api/users/me` · `GET/PATCH/DELETE /api/users/{id}` | Admin account management (fastapi-users) | admin |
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

When the batch mixes in keys, the `done` event carries one extra field, `recognized` (the number of key rows); a key row's `result` has the key shape:

```bash
curl -s -H "Authorization: Bearer $KEY" -H "Content-Type: application/json" \
     -d '{"ips":["1.1.1.1","example.com"]}' \
     -X POST http://127.0.0.1:8000/api/query/stream
# → {"type":"row","idx":0,"result":{"ip":"1.1.1.1",...}}
#   {"type":"row","idx":1,"result":{"key":"example.com","key_type":"domain","raw":"example.com",
#                                   "classifications":{...},"attributes":{...},"threat":{...},"error":null}}
#   {"type":"done","invalid_lines":0,"ipv6_unsupported":0,"recognized":1}
```

When a key type has been turned off by the site administrator (see the per-type query switches under the admin Sources page), those rows emit no `row` events and are not counted in `total`; the `done` event carries one extra `key_type_disabled` count (omitted when 0):

```bash
# With URL lookups disabled by the administrator:
#   {"type":"done","invalid_lines":0,"ipv6_unsupported":0,"recognized":1,"key_type_disabled":2}
```

A single-key lookup and its STIX:

```bash
curl -s -H "Authorization: Bearer $KEY" "http://127.0.0.1:8000/api/lookup?q=a.b.example.com"
# → {"key":{"type":"domain","value":"a.b.example.com","raw":"a.b.example.com"},
#     "result":{...the same fused result shape as for an IP...},
#     "related":[{"relation":"subdomain-of","type":"domain","value":"example.com"}],
#     "resolver":{"configured":false,"reachable":null}}
curl -s -H "Authorization: Bearer $KEY" "http://127.0.0.1:8000/api/stix/bundle?q=a.b.example.com"
# → new shape, identical to what the page's Export STIX downloads (see §4)
curl -s -H "Authorization: Bearer $KEY" "http://127.0.0.1:8000/api/stix?q=a.b.example.com"
# → legacy shape, kept for compatibility
```

An unrecognized `q` (including an empty one) returns 400 with error code `invalid_key`. When the site administrator has turned off a query type (per-type switches), single-key lookups of that type — including key STIX, reverse lookup by domain, and relations — return 403 with error code `key_type_disabled`, with the disabled type in `detail`; IP lookups and by-family listing are unaffected.

Reverse lookup by registrable domain — lists the keys reported under the domain, not their verdicts (open one with `GET /api/lookup?q=`):

```bash
curl -s -H "Authorization: Bearer $KEY" "http://127.0.0.1:8000/api/lookup/by-domain?q=a.b.example.com&exclude=a.b.example.com"
```

```json
{
  "mode": "registrable_domain",
  "group": {"name": "example.com"},
  "status": "partial",
  "total": 153,
  "offset": 0,
  "limit": 200,
  "returned": 152,
  "items": [
    {"key_type": "url", "key": "http://cdn.example.org/x.bin", "source": "urlhaus", "last_seen": "2026-12-09T00:00:00Z"}
  ],
  "sources": [
    {"source": "threatfox", "indexed": true, "count": 3, "psl_version": "2026-12-07_19-49-44_UTC"},
    {"source": "urlhaus", "indexed": true, "count": 150, "psl_version": "2026-12-07_19-49-44_UTC"},
    {"source": "tweetfeed", "indexed": false, "reason": "not_built"}
  ],
  "psl_version": {"current": "2026-12-07_19-49-44_UTC", "index_matches_current": true}
}
```

`status` is `ok` (every source in scope has a reverse index), `partial` (some source has not built one yet, entries were dropped on re-check, or an index was built with a different public suffix list), `not_built` (none has; each source with an evidence index builds its index at its next refresh), `blocked` (a registrable domain with more than 5,000 keys — shared hosting such as `raw.githubusercontent.com`; only `total` is returned), `excluded` (`unknown` / `unknown_loader` are not families), or `no_domain` (`q` has no registrable domain). `total` is the number of indexed keys and still counts the excluded key. In a domain response each built source carries `psl_version`, the public suffix list its index was built with; `psl_version.index_matches_current` is `true` when every built source in scope used the list shipped with this build. When it is `false`, those indexes were grouped under another list (or their version is unknown), so some keys may be filed under a different registrable domain until that source is rebuilt. IP addresses are not accepted (`400 invalid_key`). Anonymous callers get 6 requests per minute and at most 50 keys per page.

Reverse lookup in the web UI (#1033): in the details panel, family names on the evidence lines are clickable — clicking one lists the other keys carrying that family name, clicking again collapses it (`unknown` / `unknown_loader` are not families and are not clickable); domain and URL rows also get a section that lists the other reported keys under the same registrable domain, loaded only when you click "Show". A registrable domain with more than 5,000 keys shows only the total; until a source has built its reverse index nothing can be listed — update the source once on the Sources page. Each section shows at most 50 keys per page (the web is anonymous); click "Load the next page" for more. Clicking an entry in the list puts that key into the input box and starts a new single lookup. Anonymous reverse lookups are limited to 6 requests per minute; when you hit the limit the page tells you how long to wait before retrying.

All relations of one query object in a single call — the unified relations endpoint answers with one group per applicable relation kind (an IP gets `resolved-by` / `urls-at` / `family`; a domain gets `subdomain-of` / `resolves-to` / `alias` / `subdomains` / `aliased-by` / `family`; a URL and a file hash get their own subsets). Relations are observed association clues, not a conclusion of maliciousness; judge the object by its own evidence. Paginate one kind with `kind=`, `offset` and `limit`:

```bash
curl -s -H "Authorization: Bearer $KEY" "http://127.0.0.1:8000/api/lookup/related?q=203.0.113.7"
```

```json
{
  "key": {"type": "ipv4", "value": "203.0.113.7", "raw": "203.0.113.7"},
  "groups": [
    {"kind": "resolved-by", "status": "off", "source_kind": "dns",
     "returned": 0, "items": []},
    {"kind": "urls-at", "status": "ok", "source_kind": "revindex",
     "total": 1, "offset": 0, "limit": 20, "returned": 1,
     "items": [{"direction": "in", "relation": "hosted-on",
                "target": {"type": "url", "value": "http://203.0.113.7/p.exe"},
                "source": "urlhaus", "last_seen": "2026-12-09T00:00:00Z"}]},
    {"kind": "family", "status": "not_built", "source_kind": "revindex", "returned": 0, "items": []}
  ]
}
```

Besides the reverse-lookup statuses above, the per-group `status` here adds five values: `off` (the built-in recursive resolver is not configured, so DNS relations are unavailable), `invalid` (the resolver configuration is broken — different from not configured; details under `/api/db-status`), `loading` (the resolver's in-memory index is still being folded, try again shortly), `pending` (the resolver is configured and reachable but has not finished its first resolution round yet), and `not_applicable` (the question does not apply to this object, for example `resolves-to` on a URL whose host is already an IP, or `subdomains` on a public suffix such as `co.uk`). Empty fields are omitted: a group with no page carries no `total` / `offset` / `limit`, and a derived relation (such as `subdomain-of`) carries no timestamps.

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

**Reading container logs** — every log line carries an application-level UTC timestamp (in-line asctime; trust it for clock correlation). The json-file driver has no timestamp option; to read docker's own RFC3339 timestamps use `docker logs --timestamps` (the prefix uses the daemon's local timezone — Europe/Berlin on the production host). The compose healthcheck hits `GET /api/db-status` every 30 seconds from inside the container (127.0.0.1); those hits do not produce access-log lines (4xx/5xx are still kept), while `/api/db-status` requests from humans through the gateway are logged as usual.

**Keyed sources keep failing** — the Tasks tab failure text names the missing env (`OTX_API_KEY not set…`). Keys go in `.env.local` (gitignored), then `docker compose up -d` to apply.

**A source shows `stale` for days** — look at its row's content age vs refresh period. Note that a "successful" refresh does not mean the upstream actually published new data: content age is only the age of the local file's last successful refresh, so an upstream freeze still reads "fresh" in that column — the detail layer's **Unchanged** row (#1677) and the frozen alert are what surface it (the backstop for upstream freezes is the admission gate and eval, see [retire](#6-source-lifecycle-add--evaluate--tune)). Wall-clock age growing with failures = check the failure text; transient network errors retry on a backoff ladder (two consecutive real failures trip an alert if configured — [Operations](#9-operations)).

**Disk filling up** — every refresh builds a fresh epoch dir before flipping a pointer, so during big rebuilds both old and new copies exist. 6 GB is the floor; give it more if you enable everything including the big geo feeds on a busy box.

**Behind a reverse proxy, rate limits bite everyone at once** — the limiter sees the proxy's IP. Set `IP_RADAR_PROXY_HEADERS=1` (and `IP_RADAR_FORWARDED_ALLOW_IPS` to your proxy's range) so per-IP buckets see real clients.

**Admin page 404s or looks locked down** — on instances with `IP_RADAR_PUBLIC_DEMO=1`, the write/internal surface is hidden from anonymous visitors (`POST /api/auth/jwt/login` stays reachable on every address, so the owner can always log in); the maintainer exemption is `IP_RADAR_DEMO_ADMIN_IPS` — full semantics in [`deploy/README.md`](../deploy/README.md). On normal self-hosts, make sure the admin env block is uncommented.

**Update banner claims an update that isn't there** — that's the deploy-side tag cache: on the server, `git fetch --tags` before build, else `git describe` falls back to an older baseline (v1.4.2 field note).

**The demo won't open on one particular network** — e.g. your home network can't reach `ipradar.huxiao0207.dpdns.org` but a phone hotspot can: your router's DNS filter may be blocking `dpdns.org`, a free shared domain suffix — reported with eero Plus "Advanced Security". How it shows up and what to do: [#281](https://github.com/steponeerror/ip-radar/discussions/281).

**A refresh comes back 200 but the body is wrong** — a feed can answer HTTP 200 with an HTML error page or an empty body; that round is treated as a failure: the previous data file stays untouched, and the task and log carry a one-line rejection reason (e.g. `Empty response from …`, `HTML error page`). Consecutive rejections keep the normal retry ladder.

**Firefox/other client gets repeated 429s** — you're hitting the anonymous buckets from one IP; move to an API key (60/min shared) or spread batches.

**The service won't start after adding an in-repo declaration** — the log carries `发布者声明违规(source …)`: a `publisher` different from the source name must be used by at least two sources; with a single source, make `publisher` identical to `name`. Move the file out of the in-repo `sources.d/` first, fix it, put it back; for in-repo declarations `--validate` does not check this one and throws the traceback at the same spot instead. A data-directory declaration never gets here: since #1842 both `--validate` and loading report it per file and skip that file, and the service still starts.

**A declaration sits in the data directory but the Sources list doesn't show it** — click "Rescan" and read that file's row in the result panel: "Error, not applied" is followed by the reason (e.g. the filename without extension isn't a valid identifier); `.py` files each show "Skipped" one by one — the reason is that public demo mode doesn't load them or the switch is off. Self-check inside the container with `docker compose exec ipradar python -m ipdb._declarations --validate`.

**The panel reads "This scan did not take effect:" after a rescan** — see [chapter 6](#6-source-lifecycle-add--evaluate--tune); the gist: when two files constrain each other the whole batch is held back — fix per the reason or move the file away, then rescan.

**A newly added source answers single lookups but not batch queries** — after a rescan the panel reads "The batch-query worker pool was not swapped for the new one; newly added sources only become queryable in batch mode after the next restart: " plus the backend reason; restart the container once and the source joins batch mode.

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

All state lives in one named volume (`ipradar-data` → `/app/data`): per-source raw downloads, LMDB epoch dirs with their `.ptr/.count/.cov/.disjoint/.rev/.plens` sidecars, and the SQLite pair `auth.db`/`alerts.db`. The volume also carries the hash-retention directory (`hash-retention/`: the `index.lmdb` index epoch family, the `raw/` original evidence files, and the `index.lmdb.meta`/`sources.json` sidecars). Rebuilds never write in place — a fresh epoch lands, then the pointer flips atomically. At startup the backend checks the entries directly under the data directory (epoch dirs and their `.ptr/.count/.cov/.disjoint/.rev/.plens` sidecars) against the live-source guard set and logs one WARNING for entries no source claims (`orphan stores: …`; report-only, nothing is deleted — the typical case is an old store left behind by a removed source, and stores of license-disabled sources (greensnow / ip2proxy) are also listed as unclaimed, since they will not be rebuilt — deleting any of it is your call) — it means old evidence is still on disk, not that something is broken.

The dev machine also keeps a monthly auto-synced mirror of the production volume (pushed by the monthly eval round). It is declared as the only automatic offsite copy (LMDB source data only) and its restore path is rehearsed via `scripts/backup_rehearsal.py` — the retention directory moves with the volume, is synced by the monthly mirror, and the rehearsal script checks it as its own family (excluded from the random address sampling) — see the "备份 = 月轮镜像同步" section in `deploy/ops-cron.md`.

**Stopped copy (simplest, always consistent):**

```bash
docker compose stop ipradar
docker run --rm -v ipradar-data:/data -v "$PWD:/backup" alpine \
     tar czf /backup/ipradar-data-$(date +%F).tgz -C /data .
docker compose start ipradar      # never `down -v` — that deletes the volume
```

**Hot copy (per source, if you can't stop):** copy the epoch dir first and the sidecars last, then re-check `.ptr` didn't flip mid-copy (if it did, redo that source). For the SQLite pair use `sqlite3 <db> ".backup /target"` — a mid-write `-journal` sibling makes naive copies torn.

**Restore:** copy the volume back, `docker compose up -d`, then verify the startup line `Loaded <count> <source> + …` matches `/api/db-status` from before the backup.

Only `auth.db`/`alerts.db` are irreplaceable (keys, alert history), together with the data directory's `sources.d/` (your own declaration files and `.py` sources) and `sources.d.removed/` — the last two are hand-made files you'd have to rewrite; they live in the data volume and back up with it. A `_calibrated.json` calibration override, if you keep one, joins that set (hand-declared reliabilities are never regenerated). Every data file re-downloads from its public feed — worst case, a lost volume costs a cold start, not your setup.

### Source alerts (optional, silent by default)

The scheduler tracks every source's liveness but says nothing unless you wire a sink. Set `IP_RADAR_ALERT_URLS` (any `environment` block, or `.env.local`) to a comma-separated list of [apprise](https://github.com/caronc/apprise)-style URLs — `mailto:you@example.com`, a Discord/Telegram/Lark webhook. You get one combined message when any of these triggers:

- a source stops updating;
- downloads keep failing;
- a source database fails to load (e.g. a corrupted epoch);
- the data directory's disk drops below the `IP_RADAR_DISK_FREE_ALERT_PCT` free-ratio line (%, default 10; non-numeric falls back; 0 = never alert; >100 = always; not checked at all when `IPRADAR_AUTO_REFRESH=0`; at most one per 24 hours per episode, the window restarts after recovery);
- the container restarts (first boot, previous run ended cleanly, or previous run did not exit cleanly).

Alerts take effect on restart. Per-source health stays visible under `/api/sources` regardless.

One more voice: when the cron-lane ops health round (`deploy/ops-cron-v2.sh`) fails to close, the round wrapper (`ops/agent-v2/round-fail-alert.mjs`, #1578) deduplicates by round id — appends one `round_failed` ledger row and sends a single apprise alert (body carries the exit code and the log tail); one more voice beyond the failure alert: since #1580 the cron success path feeds itemize rulings through a tail step (`python3 -m ipdb._ops_cron_feed`, one log line into the cron log, failures only noted without failing the cron), and an apprise failure is only logged, never failing the cron.

### Disk-cache warming (off by default)

The same switch as for parallel lookups (see **Spinning-disk deployments** above), `IP_RADAR_DISK_CACHE_TIER`, also turns on warming of the v4 databases: after startup (when sources need refreshing it first waits for the refresh to settle, at most `IP_RADAR_WARM_STARTUP_WAIT_MAX_S` seconds, default 180; set 0 = don't wait), after each source rebuild, and on a timer (`IP_RADAR_WARM_INTERVAL_H`, hours, default 2), the app reads them fully via O_DIRECT so the hot data stays pinned in the cache layer. On any other machine leave it off — it changes nothing when disabled (no thread, no reads, no hooks). While a round runs, it yields to live queries file by file: before reading each file it checks the in-flight query count and waits (at most 2 seconds per file, then reads anyway), and one round is capped at 30 minutes — files not reached before the cap are left to the next round.

- **Should you enable it?** Same decision as for parallel lookups: run `docker compose exec ipradar python -m ipdb._disk_tier` (reads 32 random blocks twice and prints a recommendation).
- **How to measure it?** Each round logs one INFO line like `ssd-cache warm: 70 files, 1793 MiB in 25.0 s (72 MiB/s)` — watch the MiB/s and the wall time per round.
- **The first round after a deploy, in log order**: first `ssd-cache warm thread started`; when a startup refresh is running there's an extra line `startup round waiting for startup refresh (max 180.0 s)`; before reading you get `startup round starting after N s (refresh busy=False)` — `False` means the refresh had settled before the read, `True` means the cap elapsed with the refresh still running (that line is a WARNING: the full read contends with the refresh for disk, queries may slow down). The seconds from `thread started` to the round-complete line are the cold window.

### Rebuild IO priority (best-effort lowest)

Why: on a spinning-disk box (production, 2026-11-30: 2 GB RAM + rotational disk + `mq-deadline`) a big source's child-process rebuild saturated the disk and starved the service's reads and log writes — even `/api/version` timed out at 20 s. What: the rebuild child of the subprocess lane (`IP_RADAR_REBUILD_SUBPROCESS=1`) sets its own IO priority to best-effort lowest at startup — `ioprio_set(IOPRIO_CLASS_BE, 7)`, the same as `ionice -c2 -n7` (disable with `IP_RADAR_REBUILD_IONICE=0`). On schedulers that ignore IO priorities (`mq-deadline`, `none`) this is a no-op; on `bfq` it takes effect, and under contention the rebuild gets only a small share (bfq shares by weight; the lowest level has the smallest weight) while it gets the whole disk when nothing else wants it. The idle class (`ionice -c3`) was deliberately rejected: it only grants bandwidth when the disk is otherwise unused; by that semantics, on a box with steady query traffic a big rebuild would barely progress and would be killed by the stall watchdog (`IP_RADAR_REBUILD_QUIET_MAX_MIN`, 60 minutes without child output counts as hung) and retried in a loop — this is inferred from the semantics, not measured. **On a spinning-disk machine set the disk's scheduler to `bfq`, otherwise the IO priority has no effect**: two files make it survive reboots — `/etc/modules-load.d/bfq.conf` (one line, `bfq`) and a udev rule `/etc/udev/rules.d/60-io-scheduler.rules` (one line, `ACTION=="add|change", KERNEL=="sd[a-z]", ATTR{queue/rotational}=="1", ATTR{queue/scheduler}="bfq"`); without a reboot, `echo bfq > /sys/block/<disk>/queue/scheduler` works until reboot. Check the current scheduler with `cat /sys/block/<disk>/queue/scheduler` (the bracketed one is active). How to confirm it works: on the host `ionice -p <child pid>` answers `best-effort: prio 7`; after a rebuild finishes the container log carries `rebuild child: IO priority set to best-effort lowest` (with the read-back value). If rebuilds get slow enough to approach the 60-minute silence line and log a stall, raise `IP_RADAR_REBUILD_QUIET_MAX_MIN`. This only covers the priority; the rebuild's own memory-map thrashing (a big source took seven hours and never finished on such a box) is #658.

### Optional: built-in recursive resolver (off by default)

The repo ships an optional recursive DNS resolver (Unbound) as a compose service. It is off unless you turn it on — a default deployment neither builds nor starts it, and the app ignores it.

IP Radar never fetches intelligence from online services and never hands your queries to a third party. The only outbound traffic is DNS: the recursive resolver bundled with this instance looks up, once a day, the domain names and URL hosts listed by your intel sources. Every resolution record carries the time it was observed, the resolver that answered, and the answer itself; the raw records are kept unchanged and can be replayed.

- `IP_RADAR_RESOLVER=unbound:5053` — the app's switch. Put it in `.env.local` (or your deployment's `.env`); empty or unset means resolution stays off.
- `COMPOSE_PROFILES=resolver` — starts the resolver container. This one is compose's own variable: the command line or the project `.env` count; `.env.local` does not count for it.

To enable both:

```bash
printf '\nIP_RADAR_RESOLVER=unbound:5053\n' >> .env.local
COMPOSE_PROFILES=resolver docker compose up -d --build unbound
docker compose up -d ipradar
```

Use `printf`, not `echo`: if `.env.local`'s last line has no trailing newline, `echo` appends onto it and corrupts the previous variable's value.

The resolver publishes no ports — only containers on the compose default network can reach it. Its image is only built when you upgrade the pinned version (the Alpine repository keeps only the newest package release, so when upstream ships a new Unbound the old pin turns red at build time — bump the apk version in `docker/unbound/Dockerfile` and the image tag in `docker-compose.yml`, two places):

```bash
COMPOSE_PROFILES=resolver docker compose build unbound
```

Day-to-day upgrades (while the profile is on — given on the command line as `COMPOSE_PROFILES=resolver`, or set in `.env` — do not run a bare `up -d --build`: it rebuilds the resolver image too, and turns red as soon as upstream ships a new version):

```bash
docker compose up -d --build ipradar
```

Once the resolver is on, the app also runs a daily resolve round (a background scheduler thread): every day at `IP_RADAR_RESOLVE_AT` (default `07:10` UTC) it re-probes the resolver, takes the serial ops lane (yielding to source tasks that are actually downloading / rebuilding — queued ones keep waiting), then resolves every domain and domain-host URL found in the evidence indexes of the enabled sources that carry one. Four knobs, defaults defined in one place (the manual and changelog cite the same numbers): `IP_RADAR_RESOLVE_AT` (`07:10`, `HH:MM` UTC), `IP_RADAR_RESOLVE_ROUND_MAX_MIN` (`20` minutes per round), `IP_RADAR_RESOLVE_MAX_NAMES` (`150000` names per round), `IP_RADAR_RESOLVE_WINDOW_DAYS` (`30` days kept in the rolling index). If the lane is busy or the probe fails, it retries after 30 minutes, up to 4 retries, and records a `skipped` round when all attempts are exhausted; the first deployment after enabling runs one catch-up round within minutes of a successful probe. A round stops at its budget (`partial`), stops early on cancellation, and trips a breaker after 100 consecutive timeouts plus a failed re-probe. Rows land under `<data_dir>/dns-obs/` in the same format as manual writes — nothing here sends queries unless you enabled the resolver.

### Maintainer notes

Two traps when cutting a release: the release commit must include at least one non-markdown file change (CI's `paths-ignore` skips `**.md`-only pushes, so an md-only release commit never triggers the tag↔CHANGELOG↔GitHub Release consistency gate); and on the deploy server `git fetch --tags` before build, or the version endpoint falls back to an older baseline and the banner false-announces.

## 10. Around the project

- **[IP Radar Desktop](https://github.com/steponeerror/ip-radar-desktop)** — tray-resident companion app: one global hotkey looks up whatever IP is on your clipboard, every source's verdict side by side, whole lists in one shot. Installers for Linux/macOS/Windows on its Releases page.
- **Integrations** — each ships its own README: [fail2ban](../scripts/fail2ban/README.md) (triage every ban against the local verdict first; CDN edges skip the ban, confirmed-malicious go long-ban), [Graylog](../integrations/graylog/README.md) (lookup tables turning source IPs into country/ASN/fused verdict, no plugin), [Wazuh](../integrations/wazuh/README.md) (enrich every IP-bearing alert into an ECS `threat.indicator` follow-up).
- **AI skills** — the three source-lifecycle skills live in `.pi/skills/` (`discover-intel-sources`, `add-intel-source`, `manage-intel-source`); see [the lifecycle chapter](#6-source-lifecycle-add--evaluate--tune).
- **Eval report cards** — every source's cross-source consistency (θ) history and report cards are served in the admin console (`/api/eval*`), no separate artifacts to keep.
- **Live demo** — [ipradar.huxiao0207.dpdns.org](https://ipradar.huxiao0207.dpdns.org), read-only mode (queries fully working).

## Appendix: Data sources and acknowledgements

Every dataset below belongs to its provider — thank you for keeping them open and maintained. 🔑 = needs a free/paid API key (where to put it: the README's [Quick start](../README.md#quick-start)); `*` = aggregator, credit flows to the upstream list maintainers.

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
| ransomware_live | [Ransomware.live](https://www.ransomware.live/) | Ransomware group attribution: hash / IP / URL / domain → group, plus the group's ATT&CK techniques and tools. Non-commercial use; commercial deployments need written permission from Ransomware.live | 🔑 |
| ipsum `*` | [IPsum](https://github.com/stamparm/ipsum) | Daily compile of many public blocklists | |
| firehol `*` | [FireHOL](https://github.com/firehol/blocklist-ipsets) | Level1/2 + abusers/proxies/webserver sublists | |
| blocklist_de `*` | [Blocklist.de](https://www.blocklist.de/) | 10 attack-type sublists + aggregate | |
| emerging_threats | [Proofpoint ET](https://rules.emergingthreats.net/) | Provenance-curated firewall blocklist | |
| binarydefense | [Binary Defense](https://binarydefense.com/banlist.txt) | Honeypot attacker banlist | |
| bruteforce | [BruteForceBlocker](https://danger.rulez.sk/) | SSH brute-force attacker IPs | |
| ciarm | [CINS Army](https://cinsscore.com/) | Passive-reputation bad-guys list | |
| greensnow | [GreenSnow](https://greensnow.co/) | Compromised-host blocklist | |
| dataplane | [Dataplane.org](https://dataplane.org/) | Rolling 7-day sensor signals (merged) | |
| dshield | [DShield](https://feeds.dshield.org/block.txt) | Top-attacker /24 blocks (attack counts) | |
| f3csystems | [f3cSystems](https://github.com/f3cSystems/BlockList_IP) | Honeypot scanner blocklist (Sekoia sensors) | |
| reportedip | [ReportedIP](https://github.com/reportedip/reportedip-blacklist) | WordPress-honeypot community reputation | |
| siberkapan | [SiberKapan](https://siberkapan.org/) | Turkish honeypot-network sensor blocklist | |
| threatbook_aiagent | [ThreatBook Artex FAQ](https://threatbook.cn/ArtexFAQ.txt) | Vendor-curated Artex / CyberStrikeAI AI-agent host feeds (daily IP:port lists; publisher notes hits aid correlation, not a standalone attack verdict) | |
| threatcluster | [ThreatCluster](https://threatcluster.io/) | Malicious IPs, domains and file hashes over a 30-day window; the publisher notes entries are generated by AI without human review before publication. Free for your own environment and non-commercial community defense work with attribution to ThreatCluster; redistribution as part of a commercial product or service requires a license | |
| turris_greylist | [Turris Sentinel](https://view.sentinel.turris.cz/greylist-data/) | Distributed-router greylist (protocol probes) | |
| drb_ra `*` | [C2IntelFeeds](https://github.com/drb-ra/C2IntelFeeds) | Aggregated C2 IPs (30-day hunts) | |
| knock_knock | [Knock-Knock](https://knock-knock.net/blocklist) | 13-protocol honeypot attacker blocklist (month window) | |
| rtbh | [RTBH.com.tr](https://www.rtbh.com.tr/) | Turkish 54-sensor DDoS-source RTBH list | |
| scanner_ranges | [MISP warninglists](https://github.com/MISP/misp-warninglists) · [Palo Alto Xpanse](https://cortex-docs.paloaltonetworks.com/cortex-xpanse/reference/scanning-activity) | Scanner vendors' self-reported ranges — 66 MISP `*-scanning` lists + Xpanse's official page | |
| sw_scanners | [ShadowWhisperer/IPs](https://github.com/ShadowWhisperer/IPs) | Self-collected scanner IP list (vendor-tagged rows, daily) | |
| sw_threats | [ShadowWhisperer/IPs](https://github.com/ShadowWhisperer/IPs) | Self-collected threat IP list (per-row category / first-seen) | |
| cps_collected_iocs `*` | [CriticalPathSecurity](https://github.com/CriticalPathSecurity/Public-Intelligence-Feeds) | CPS's own collected-IOC aggregate (bare IPs) | |
| malicious_ip `*` | [romainmarcoux/malicious-ip](https://github.com/romainmarcoux/malicious-ip) | Five-shard union blocklist (~1M distinct IPs, regenerated hourly) | |
| ustc_blackip | [USTC](https://blackip.ustc.edu.cn/) | Campus self-protection blacklist (~15 years running; unban needs human review) | |
| mirage_feed | [OffSeq Mirage](https://github.com/offseq/mirage-feed) | Multi-sensor honeypot attacker records (7-day window, tags / ATT&CK / CVE-KEV / confidence) | |
| netapi | [NetAPI](https://netapi.com/compromised-ips/) | Honeypot attacker records (48-hour window, attack types / ATT&CK / CVE; CC BY 4.0) | |
| netapi_domains | [NetAPI](https://netapi.com/compromised-urls/) | Compromised-domain list (sinkhole and phishing, three threat_type classes, domain rows only; CC BY 4.0) | |
| codelake | [codelake Research](https://research.codelake.dev/feeds/) | C2 / exfil domains from confirmed-malicious packages, with package + version + first-seen per row (domain rows only; free to use, attribution appreciated but not required) | |
| codelake_hashes | [codelake Research](https://research.codelake.dev/feeds/) | Malicious sha256 hashes from the same confirmed-malicious package corpus, hourly regenerated (hash rows only; free to use, attribution appreciated but not required) | |
| spamdomains | [tsirolnik/spam-domains-list](https://github.com/tsirolnik/spam-domains-list) | Spam / temporary-email domain list (domain rows only, no IP rows; MIT) | |
| loldrivers | [LOLDrivers](https://www.loldrivers.io/) | Known-vulnerable / malicious Windows driver sample hashes (MD5/SHA1/SHA256, hash rows only, no IP rows; vulnerable drivers flagged suspicious; Apache-2.0) | |
| phishunt | [phishunt.io](https://phishunt.io/feed.txt) | Real-time suspicious phishing / scam-site URL feed (URL + derived-domain rows, no IP rows; publisher marks entries "suspicious", confidence not always 100%; CC0 1.0) | |
| phishing_database | [Phishing.Database](https://github.com/Phishing-Database/Phishing.Database) | Community-crowdsourced phishing URLs (ACTIVE list; URL key + derived host-domain key per row, no timestamps; MIT) | |
| smet_nrd | [smet.cz](https://smet.cz/nrd/) | Newly registered domains, one file per closed UTC day (7-day window): attribute only — each row states the domain's registration date, never an accusation (CC BY 4.0) | |
| netlas_free_iocs | [Netlas Free IOCs](https://github.com/netlas-io/netlas-free-iocs) | Netlas scan cross of the abuse.ch SSLBL cert blacklist — live hosts serving known-malicious certs (C2 family labels, daily, CSV + md5; CC0 1.0) | |
| honeypot_fyi | [honeypot.fyi](https://honeypot.fyi/) | Multi-protocol honeypot-fleet attacker blocklist (rolling since 2024, per-IP hit counts) | |
| gorkemgun_sgb_blocklist | [gorkemgun/sgb-blocklist](https://raw.githubusercontent.com/gorkemgun/sgb-blocklist/main/ipv4.txt) | plain text 行式清单:文件头为 4 行 `#` 注释(标题/Source/Records/Last change),随后每行一个裸 IPv4 地址(数值排序)。无 CSV… (fleet-lifted #366) | |
| blocklist_netua | [blocklist.net.ua](https://blocklist.net.ua/) | Ukrainian community ban list (WAF and abuse bans; a row leaves the list once its unban date passes) | |
| echelon | [Echelon Labs](https://echelonlabs.co/) | Per-tag blocklists from a honeypot sensor network (61 behaviour tags) | |
| nerd_medconf | [CESNET NERD](https://nerd.cesnet.cz/) | Medium-confidence reputation IPs (computed upstream from several public lists) | |
| second_edge_intel | [Second Edge](https://www.second-edge.com/intel.html) | Honeypot attacker IPs, hourly (bruteforce / portscan / webattack, weight + last-seen); CC BY 4.0 — "Threat data from Second Edge (https://www.second-edge.com/intel.html), licensed under CC BY 4.0" | |
| aprensec_malware | [Aprensec](https://www.aprensec.com/threat-intel-feeds/) | Malware sample hashes (sha256/sha1/md5 per row, family + file type, some rows carry a named research source; nightly rebuild; CC0-1.0 declared only in the sibling plain-sha256 .txt header — the CSV itself has no headers) | |
| voipbl | [voipbl.org](https://www.voipbl.org/) | VoIP/SIP scanning and registration brute-force list (mostly single addresses, some netblocks) | |
| maltrail_mass_scanner | [maltrail](https://github.com/stamparm/maltrail) | Curated list of mass-scanner addresses (research and commercial scanners), with the operator name on most rows | |
| offensive_agency | [offensive.agency](https://www.offensive.agency/) | Exposed offensive-AI-agent consoles (ARTEX, HexStrike AI, PentAGI and 30 more; one row per agent with detection level, ports, fingerprint families, first/last seen; listing ≠ attacking, operator unknown; data by [ONYPHE](https://onyphe.io); daily NDJSON; CC BY 4.0) | |
| phishdestroy | [PhishDestroy](https://phishdestroy.io/) | Community phishing blocklist, one domain per line (daily rebuild; ~1.23M rows 2026-12-19; ~1.1% of rows are host/path forms — the host is keyed and the verbatim line kept in `listed_as`; domain rows only; data CC0 1.0 — no attribution required) | |
| validin_phish_feed | [Mikhail Kasimov / Validin phish feed](https://github.com/MikhailKasimov/validin-phish-feed) | Phishing-domain feed curated by the author from Validin-platform discoveries, one domain per line (updated in bursts — daily within bursts, historically 90/99 commit gaps ≤14 days; ~89.5k data rows 2026-12-22; block-level `# Reference:` provenance lines; host/path rows keyed by host with the verbatim line in `listed_as`; domain rows only; data MIT) | |
| sgitf_ai_agents | [SGITF AI agents](https://sgitf.org/agents/) | Offensive-AI-agent host domains (ONYPHE scan data, daily copy; one domain per line, no timestamps; 35% under sslip.io — single hosts, kept as domains; publisher: "a reason to look, not a verdict" → suspicious; data by ONYPHE, redistribution must credit ONYPHE; license text not obtained, owner ruled direct admission with no email / no takedown (#1457 ③), no confirmation in flight, value is a status marker only; domain rows only) | |
| threatdefence | [ThreatDefence agentic-attack-detections](https://github.com/ThreatDefence/agentic-attack-detections) | Offensive-AI-agent IOC rows — IP (282 v4 + 1 v6 single addresses) + domain + URL + file-hash faces in one CSV; attacker infrastructure collected as `offensive-ai-agent` (hash rows `malware`), legitimate third-party shared-service endpoints excluded and counted, /24 ranges skipped (one observation per host); aggregator registration, MIT, no attribution required | |
| artex_ioc_feed `*` | [Defensive Networks ARTEX IOC Feed](https://github.com/Defensive-Networks/ARTEX_IOC_FEED) | Aggregated offensive-infrastructure IOCs (machine-collected by CrowdStrike Falcon Intelligence + Shodan, human-merged 12-column CSV; operator-infrastructure categories land as `blacklist`, exposed console rows as `offensive-ai-agent` tagged `exposed-instance`; IP malicious/suspicious, domain, URL and file-hash key faces; CC BY-NC 4.0, requires attribution "Defensive Networks ARTEX IOC Feed"; non-commercial — defending your own systems is not commercial use) | |
| certsi_hashes | [SI-CERT](https://www.cert.si/misp/sha256/list.txt) | SI-CERT (Slovenian national CERT) MISP rolling export — malware sample hashes (one sha256 per line, no headers/timestamps/categories; hash rows only, no IP rows; every row an accusation → malicious; license text not obtained — added on owner's call, no confirmation in flight (#1457 ③); value is a status marker only) | |
| malwarebazaar | [abuse.ch MalwareBazaar](https://bazaar.abuse.ch/) | Malware sample hashes — abuse.ch MalwareBazaar recent export (48h rolling window; sha256/md5/sha1 per row, family → malware_name, first_seen kept; hash rows only, no IP rows; header lives in a `#` comment line, parsed by explicit column names; free for non-commercial use, fair-use limits, commercial use may require a paid subscription — no CC0; shares the abuse.ch Auth-Key with ThreatFox/URLhaus) | 🔑 |
| dnsbunker_cti | [DNSBunker/CTI](https://github.com/DNSBunker/CTI) | Broad-spectrum malicious-domain list from the DNSBunker CTI platform — phishing / malware / scams / fraud mixed undifferentiated (refreshed several times per hour, domain rows only, no IP rows; verdict methodology not public — informed FLAG; GPL-3.0-or-later) | |
| unit42_timely_iocs | [Palo Alto Networks Unit 42](https://github.com/PaloAltoNetworks/Unit42-timely-threat-intel) | Per-activity IOC reports from Unit 42 research (one free-text file per activity, family / campaign name from the file title carried into `extra.activity`; strict bullet-line parsing — defanged or plain domain / URL / hash / IPv4 bullets harvested (mixed defanged scheme with bare slashes, ip:port, `SHA256 hash:` label lines and date-prefixed bullets also recognized), publisher reference links, legitimate-traffic sections (including not-malicious sections; impersonating / malicious headings kept), Tor .onion and Android package names excluded; URLs yield only URL keys, no derived domain keys; IP + domain + URL + hash key faces; GPL-3.0) | |

### Geo & ASN

| Source | Provider | Contributes | 🔑 |
|---|---|---|---|
| geolite_city | [MaxMind GeoLite2](https://github.com/P3TERX/GeoLite.mmdb) | City / geo per IP | |
| dbip_city | [DB-IP](https://db-ip.com/db/lite.php) | City-lite — 2nd city voting source | |
| sapics_user_country | [sapics/ip-location-db](https://github.com/sapics/ip-location-db) | user-country sub-library — independently compiled user country (five RIR delegated + Route Views/RIPE RIS BGP + operator geofeeds; IPv4 307,512 ranges / IPv6 299,142 rows, 2026-12-18 snapshot), fills `country_code`; PDDL (no attribution required) | |
| sapics_origin_asn | [sapics/ip-location-db](https://github.com/sapics/ip-location-db) | origin-asn sub-library — independently compiled origin ASN + AS-name (five RIR delegated + Route Views/RIPE RIS BGP; combined v4+v6 CSV, 577,277 rows, 2026-12-22 snapshot), fills `asn` / `as_name` / `ip_range`; PDDL (no attribution required) | |
| cn_isp | [clang.cn ISP ranges](https://ispip.clang.cn/) | China ISP classification (mainland + HK/MO/TW) | |
| jp_mobile_carriers | [chromsh/japan-mobile-career-ip-address](https://github.com/chromsh/japan-mobile-career-ip-address) | Japan's four major mobile carriers' mobile ranges (docomo / au / SoftBank / Rakuten; Japan-only coverage; IPv4 765 and IPv6 49 ranges, 2026-10-24 snapshot), fills `is_mobile` and `carrier`; No license file; accepted by owner ruling 2026-12-18 (public release, unlicensed) | |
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



### Domain Suffixes

- **Public Suffix List** — [publicsuffix.org](https://publicsuffix.org/list/public_suffix_list.dat), used for registrable-domain calculation. The bundled file (`backend/ipdb/_data/public_suffix_list.dat`) is distributed verbatim under the [Mozilla Public License 2.0](https://www.mozilla.org/en-US/MPL/2.0/) with its license header intact, and is only ever fetched from publicsuffix.org. To review a newer list before deciding to update, run `python scripts/psl_update_check.py` — it prints old/new version lines, rule-count deltas and added/removed rules without touching the repository file (#994). The same check also runs automatically in the production health-round cron (`deploy/ops-cron-v2.sh`, 04:30 / 12:30 / 20:30 daily, server local time Europe/Berlin), logged to the round log (`/var/log/ipradar-ops-cron.log`): an "PSL update check failed" line usually means container egress or parsing trouble — it is report-only and never blocks the round; a rule-count delta is likewise **reported, not applied**. Swapping the file is always a deliberate single commit (copy the new list into the repo + update the version and rule-count pins in `backend/tests/core/test_psl.py`); no automated PRs (#994).
