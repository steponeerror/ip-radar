# Public Deployment Notes

Operational knobs for instances exposed to untrusted networks, expanded from [the README's summary](../README.md#public-demo-guard-opt-in). Applies to the app container in any deployment shape (direct port exposure, reverse proxy, Cloudflare→Caddy chain).

## Public-demo guard (opt-in)

For any instance exposed to the public internet, an opt-in guard middleware hides the write/internal surface from anonymous visitors. Three knobs, all off by default — unset means zero behavior change for self-hosted deployments:

- `IP_RADAR_PUBLIC_DEMO=1` — enable the guard: every route whose dependency tree carries an admin dependency (`require_admin_configured` or `current_superuser`) is derived from the route table on first use and answers **404 as if it doesn't exist** to anonymous visitors — this covers the write/internal surface (`/api/update-db*`, `/api/sources`, `/api/eval*`, `/api/tasks`, `/api/events`, `/api/ops*`, `/api/admin/*`, `/api/users/*`, `/api/auth/jwt/logout`, …) with no hand-maintained list to drift; the two explicit exceptions are `/api/update` (token check lives in the handler body, invisible to the dependency tree — stays hidden) and `POST /api/auth/jwt/login` (the owner must be able to log in from non-allowlisted addresses — stays reachable). Read/query endpoints (`/api/lookup*`, `/api/query/stream`, `/api/upload/stream`, `/api/db-status`) require the `x-ipradar-client: web` header. CORS preflights (OPTIONS carrying both `Origin` and `Access-Control-Request-Method`) pass through for visible routes so browser negotiation is unaffected; on hidden or nonexistent paths the guard itself answers the 404 envelope — hidden and nonexistent are indistinguishable. Loopback (docker healthcheck) and `/api/version` are exempt — bare OPTIONS falls through to the same checks; requests carrying an admin cookie or `Authorization` header are handed to the real auth dependencies (superuser / API-key) — forged credentials get 401/403 there, no bypass. `/api/update/status` requires admin authentication in every deployment (superuser only).
- `IP_RADAR_DEMO_ADMIN_IPS` — maintainer exemption: a comma-separated **direct-peer** allowlist. Only fits deployments where the app port is exposed directly; behind a reverse proxy the peer is always the proxy IP, and `X-Forwarded-For` is client-forgeable (verified to pierce a CF→Caddy chain) — do not trust it by default.
- `IP_RADAR_DEMO_TRUST_XFF=1` — explicitly opt in to first-hop `X-Forwarded-For` matching for the admin exemption. Must be paired with a gateway guarantee (a reverse proxy that strips/overwrites XFF); otherwise a client can forge it.

Security premise of the `IP_RADAR_DEMO_ADMIN_IPS` + `IP_RADAR_DEMO_TRUST_XFF=1` combination: `X-Forwarded-For` is client-forgeable, so trusting the first hop is safe **only** when your gateway (Caddy/Cloudflare chain) is guaranteed to strip/overwrite that header on ingress — by default no header is trusted. Also set `IP_RADAR_PUBLIC_DEMO` to exactly `1`: any other non-empty value enables nothing (the guard stays silently off) and just logs a warning at startup — it never blocks startup.

## Hiding sources from anonymous identities

See [the README](../README.md)'s API section for the key model.

`IP_RADAR_PRIVATE_SOURCES` (comma-separated, read at startup) hides the listed sources from web/anonymous identities and from null-scope keys; an admin can still grant one explicitly to a regular key, but never to the web seed row.

## Optional recursive resolver

An optional Unbound resolver ships as a compose service under the `resolver` profile — off by default, no ports published, unreachable from the host. Enable steps and the version-upgrade note (the Alpine package pin turns red when upstream ships a new release): [the manual](../doc/MANUAL.md#optional-built-in-recursive-resolver-off-by-default).

## Post-deploy verification (#1892)

Every deploy ends with `scripts/verify_deploy.sh [--resolve] <domain> <expected-sha>` run on the server, read-only, one PASS/FAIL line per check, non-zero exit on any FAIL (exit 2 = usage error). Run it right after `docker compose up -d`: the script first waits for startup itself (polling until container health = `healthy` **and** `/api/version` answers, up to 240 s — startup seeding takes ~2–3 minutes and 502/`starting` during that window is normal; on timeout it still runs the six checks so real failures go red). Pass `--resolve` to skip Cloudflare and hit the host Caddy directly (curl pins the domain to 127.0.0.1 on port 443 and adds `-k` for the self-signed cert; exact argv in the script header). It pins the 2026-12-23 incident face (a deploy subagent passed an explicit `-f` to compose, so `docker-compose.override.yml` was never loaded and the container lost `IP_RADAR_API_JWT_SECRET` — API keys answered 503 for 2h17m with no automated signal):

1. compose config-files label lists **two** files, comma-separated (production reading 2026-12-23: `"/opt/ip-lookup-tool/docker-compose.yml,/opt/ip-lookup-tool/docker-compose.override.yml"`; one = the override never loaded, the incident root cause; colon-joined values still accepted as a fallback);
2. `IP_RADAR_API_JWT_SECRET` count inside the container = 1 (counted, never printed);
3. `/api/version`'s `current` tail sha matches the expected deploy sha (argument);
4. `GET /api/lookup/1.1.1.1` with `x-ipradar-client: web` + `Authorization: Bearer deploy-verify` answers **401** (the junk key fails to decode = the auth gate is up) — 503 means API keys are disabled (`api_key_dep` admin_disabled) and is a hard FAIL. (There is no `/api/keys` route — management lives at `/api/admin/keys`, so an anonymous 404 check proved nothing; production reading 2026-12-23: key present → 401 `unauthorized/DecodeError`, key missing → 503.);
5. `docker logs` traceback count = 0;
6. container health = `healthy`.

The health-round probe (ops `01-probe-summary.json` `api_keys` reading, surfaced in the round report's "这轮查了什么" and, on 503, in "要你看的事" with the round conclusion downgraded to at least 看一眼) keeps watching between deploys with the same auth probe: 401 = normal, 503 = disabled → flagged; anything else / unreachable is reported but never judged "disabled" (under-count, never over). `OPS_HEALTH_SITE_URL` overrides the probed site (the cron script sets the demo-domain default itself — `docker exec` does not forward host env, so the knob is only changeable in `deploy/ops-cron-v2.sh`); the JWT count reads PID 1's environ count-only (the cron env deliberately unsets admin secrets, so the process env cannot see it). Note the cadence: the health round runs **3×/day** (04:30 / 12:30 / 20:30 CET), so worst case a disabled-API-keys state is surfaced up to ~8 hours after the deploy — the verify script above, not the round, is the same-deploy check.

The same PROBE step also reads hash-retention status via `python -m ipdb._hashretention status --json` inside the container and writes it to `01-probe-summary.json` as `retention_status` (#2000, same backend classifier `lag_kind` as db-status warnings and `/api/sources`). The `archive` subcommand is internal to the archive subprocess lane (#2195 prototype, switch `IP_RADAR_RETENTION_ARCHIVE_SUBPROCESS`, off by default); ops rounds never use it, only `status --json`. A source that is behind by more than 30 minutes, interrupted (in-progress registration with no live archiver process), or whose archive round has been running longer than 2 hours downgrades the round conclusion to at least 看一眼 and gets one line per source in "要你看的事"; in-flight and within-grace states are not flagged. Report-only — nothing is replayed or restarted. If the CLI cannot be read (spawn failure / timeout / non-JSON output / retention dir unavailable), the report just gains one "读不了" line under "这轮查了什么" and the conclusion is unchanged.

## Container logging (#1626)

The ipradar service rotates its json-file logs via compose (`50m` × `3`, see `docker-compose.yml`). The json-file driver has **no timestamp log-opt** — an earlier attempt (`timestamps: "true"`, merge 825c18696) was rejected by the daemon on the production host (`unknown log opt 'timestamps' for json-file log driver`) and was removed in the #1626 hotfix. To read logs with timestamps use `docker logs --timestamps` (RFC3339 prefix in the daemon's local timezone); application lines carry an in-line asctime in UTC — trust that for clock correlation. Deployment notes:

- **Pre-check before the upgrade window** — an invalid log-opt prevents the container from being created, and the standard flow is stop-then-up (direct downtime). After changing **any** `logging.options` entry in compose, validate the key on the target host first: `docker run --rm --log-driver json-file --log-opt <key>=<value> alpine echo ok` — only proceed if it prints `ok`. (Legal json-file opts: `max-size`, `max-file`, `compress`, `labels`, `env`, `env-regex`, `tag`.)
- **Archive old logs first** — recreating the container discards the previous container's json-file logs (capped at 50m × 3). Before recreating, `docker logs ipradar > /root/ipradar-logs-<date>.log 2>&1` if you may need them.
- **Rollback** — images behave identically under the current logging options; the only visible difference from an older image is the absence of in-line asctime in the application lines (add it back with `docker logs --timestamps` if needed). No compose revert is required.

## Caddy edge template (`Caddyfile.template`)

The authoritative ipradar site-block template lives in [`Caddyfile.template`](./Caddyfile.template); the live config is the host systemd Caddy's `/etc/caddy/Caddyfile` (server-local untracked file). As of #1706 the template carries back the 2026-12-06 B8 edits (7 extra IPv6 ranges in `@from_cf`, the `@not_cf … respond 403` guard; see `docs/reports/2026-12-06-day-batch/744-tier2/apply-log.md`), so **the template and the live config differ only where the template uses the two placeholders** `{$IPRADAR_EGRESS_IP}` (server egress IP) and `{$IPRADAR_ADMIN_IPS}` (demo admin allowlist, space-separated). The real values stay out of the repo. `scripts/test_caddyfile_headers.py` pins the header block textually; `scripts/caddy_template_diff.py --check-no-secrets` (run in CI via `scripts/test_caddyfile_template.py`) fails if any non-Cloudflare, non-loopback literal IPv4 or IPv6 address appears in the template — comment lines included.

### Syncing the template to the server (post-deploy manual step)

Run on the server as root. `{$VAR}` is expanded at config-parse time from the systemd environment. Measured behavior when a variable is unset: in the `redir` directive it expands to an **empty string and `caddy validate` still passes** (a silently narrower allowlist); in the `remote_ip` matcher the unset `{$IPRADAR_EGRESS_IP}/32` half was **not measured** — it likely hard-errors instead, but do not rely on either direction, so always do step (a).

(a) One-time: create `/etc/systemd/system/caddy.service.d/ipradar.conf` (mode 600) with the real values (never commit them). A value that contains a space must be quoted, or systemd splits it into separate assignments:
   ```
   [Service]
   Environment=IPRADAR_EGRESS_IP=<server egress IP>
   Environment="IPRADAR_ADMIN_IPS=<allowlist addr 1> <allowlist addr 2 …>"
   ```
   Then `systemctl daemon-reload` and check the names (not values) are visible: `systemctl show caddy -p Environment`.
(b) Back up the live file: `cp /etc/caddy/Caddyfile /etc/caddy/Caddyfile.bak-$(date -u +%Y%m%dT%H%M%SZ)`.
(c) Build the new file — **it is the backup copy, not the template**: `cp <backup file> /etc/caddy/Caddyfile.new`, then edit **only** the `@not_cf not remote_ip …` line in the ipradar 443 site block, replacing its two trailing real values with `{$IPRADAR_EGRESS_IP}/32` and `{$IPRADAR_ADMIN_IPS}`; every other byte stays untouched. **Do not copy `Caddyfile.template` over `/etc/caddy/Caddyfile`** — the template has no openGym site blocks and no migration comments, and a whole-file overwrite would take them offline at restart.
(d) Prove behavior equivalence — **hard gate, never skip it** (this is the "config mechanism changed, behavior did not" evidence, and it is what catches a whole-file overwrite or an unset variable). First materialize the variables into a tmpfs file; steps (d), (e) and the template comparison all read it, and step (f) deletes it (`umask 077` keeps it owner-only):
   ```
   umask 077
   sed -n 's/^Environment=//p' /etc/systemd/system/caddy.service.d/ipradar.conf > /run/ipradar-caddy.env
   ```
   Then adapt the backup and the new file in a subshell that sources it (do not use `env $(systemctl show …)`: word-splitting breaks the quoted multi-address value):
   ```
   ( set -a; . /run/ipradar-caddy.env; set +a
     caddy adapt --config <backup file> --adapter caddyfile > /run/caddy.bak.json
     caddy adapt --config /etc/caddy/Caddyfile.new --adapter caddyfile > /run/caddy.new.json )
   ```
   Normalize (sort/strip) and diff the two JSONs — the diff must be empty.
(e) Validate `/etc/caddy/Caddyfile.new` with the variables set: `( set -a; . /run/ipradar-caddy.env; set +a; caddy validate --config /etc/caddy/Caddyfile.new --adapter caddyfile )` → `Valid configuration`. Then prove **"what is about to go live equals the template"** by running the comparison script against the candidate, on the server (the server checkout must already contain the script — do these steps only after the merge that ships it has been deployed):
   ```
   python3 /opt/ip-lookup-tool/scripts/caddy_template_diff.py \
     --server-file /etc/caddy/Caddyfile.new \
     --template /opt/ip-lookup-tool/deploy/Caddyfile.template \
     --env-file /run/ipradar-caddy.env; echo "rc=$?"
   ```
   `rc` must be 0. This compares the ipradar site block line by line with both sides' values masked back to placeholders; real-value equivalence is step (d)'s job. Then `mv /etc/caddy/Caddyfile.new /etc/caddy/Caddyfile`.

   Not yet measured on the server: the commands in (d)/(e) were written from the script's interface and systemd's documented quoting rules; the first real run follows the actual output — if one of them fails, fix the README in the same PR that reports it.
(f) `systemctl restart caddy` (admin off, reload is a no-op; ~1s interruption). Verify: on the server `curl --resolve ipradar.huxiao0207.dpdns.org:443:127.0.0.1 -k -o /dev/null -w '%{http_code}' https://ipradar.huxiao0207.dpdns.org/api/version` → 401 or 200 (demo mode); from a dev machine, a direct hit on the origin IP → 403 (non-CF guard); and a hit **from an address inside the admin allowlist → anything but 403** (the only user-visible symptom of an unset variable). Then remove the tmpfs files: `rm -f /run/ipradar-caddy.env /run/caddy.bak.json /run/caddy.new.json`.
(g) Diff template vs live (dev machine, structural check): pull the live file `ssh root@203.88.116.84 'cat /etc/caddy/Caddyfile' > dev/Caddyfile.server-<date>` (untracked) and prepare the `--env-file` (KEY=VALUE, local, chmod 600). Where the values come from: **before** the switch they are the two trailing tokens of the live (or backup) `@not_cf` line; **after** the switch the live line already holds placeholders, so take them from the systemd drop-in instead — `ssh root@203.88.116.84 "sed -n 's/^Environment=//p' /etc/systemd/system/caddy.service.d/ipradar.conf" > dev/caddy-env.local` (quoted values are accepted by the script) — and note that after the switch this step only re-checks structure, since the real values now live only in the drop-in. Run `python3 scripts/caddy_template_diff.py --server-file dev/Caddyfile.server-<date> --env-file <env file>` → exit 0. The script masks placeholder values and redacts any other non-whitelisted literal address as `<REDACTED>`; a diff never prints real addresses.

### Site access log to file (#1749, filter added in #1763-fix)

Problem this solves: `journalctl -u caddy` used to give a ~30-day access-log window for reading measurements (#1735, #1740). After journald was capped at `SystemMaxUse=200M` for #1735, the same window shrank to about **6 days** — too short for upload-size / request-rate / path-distribution readings. The template therefore replaces the bare `log` directive in the 443 site block with a file output: `/var/log/caddy/access.log`, JSON format wrapped in a `format filter` encoder that **deletes** `request>headers>Cookie`, `request>headers>Authorization`, `request>headers>X-Api-Key` and `response>headers>Set-Cookie` (the #1763 first cut used a bare `format json`, logged those headers verbatim — admin cookies and api keys reached the file — and was rolled back the same day), `roll_size 50MiB`, `roll_keep 8` (≈450 MiB disk ceiling — `roll_keep 8` counts only already-rolled files, so with the active file there are 9 on disk). Caddy's runtime **error log still goes to journald** (the `log` directive only covers access logs; stderr is untouched), so the 200M journald cap can **stay as-is** — no journald change is part of this.

How to know which field holds the client IP when reading the JSON: Cloudflare-fronted requests carry the real client address in the `CF-Connecting-IP` request header (the same field the `reverse_proxy` lines trust); direct (non-CF) requests have it in `request->remote_ip`. Do not treat the CF edge address as the client. Header names in the JSON are Go canonical-cased (`Cf-Connecting-Ip`, not `CF-Connecting-IP`), so search case-insensitively (`grep -i`) when reading; confirm the actual casing on the first landed line.

Applying it on the server (follows the same discipline as the template-sync section above; do these only after the owner approves and after telling them the restart time — the restart is ~1 second of downtime):

1. `mkdir -p /var/log/caddy && chown caddy:caddy /var/log/caddy && chmod 750 /var/log/caddy` — the packaged systemd Caddy runs as the `caddy` user; without this the file output fails at config load. (`roll_keep_for` is not set on purpose: `roll_keep 8` already bounds the file count.)
2. Back up: `cp /etc/caddy/Caddyfile /etc/caddy/Caddyfile.bak-$(date -u +%Y%m%dT%H%M%SZ)` (keep the literal backup path for rollback).
3. Edit **in place on `/etc/caddy/Caddyfile`** — the step-2 backup file itself stays untouched (it is the rollback artifact): change the bare `log` line at the end of the ipradar 443 site block into the `log { … }` block (file output **plus the `format filter` block**) exactly as it appears in `deploy/Caddyfile.template`; touch nothing else. The filter block is not optional — a file output without it logs sensitive headers verbatim and must not go live.
4. Validate before switching, with the environment variables set (same as step (e) above): `( set -a; . /run/ipradar-caddy.env; set +a; caddy validate --config /etc/caddy/Caddyfile --adapter caddyfile )` → `Valid configuration`.
5. `systemctl restart caddy` (admin off, reload is a no-op; ~1s interruption; the openGym sites on the same instance blink with it).
6. Verify:
   - `ls -la /var/log/caddy` — `access.log` exists, owned by `caddy`, size grows after traffic.
   - After a request (e.g. the step-(f) `/api/version` curl), `wc -l /var/log/caddy/access.log` — line count ≥ 1 and each line parses as JSON with a `request` object.
   - `journalctl -u caddy --since '5 minutes ago'` has no `error` lines about the log file.
   - **Sensitive-header check (hard gate — the runbook is NOT complete until it passes):** immediately after the restart, fire **one probe request per header** — three inbound (each with a recognizable fake value) plus one real login whose response carries `Set-Cookie` — then read the newest landed lines (`tail -n 4 /var/log/caddy/access.log`, one per probe) and search each line case-insensitively for the **probe value** `PROBE-1749`, not the key names: a wrong field path could still log the value under a different key, and a key-name search misses that. Inbound probes:

     ```
     curl --resolve ipradar.huxiao0207.dpdns.org:443:127.0.0.1 -k -s -o /dev/null \
       -H 'Cookie: ipradar_admin=PROBE-1749' -H 'Authorization: Bearer PROBE-1749' \
       -H 'X-Api-Key: PROBE-1749' \
       'https://ipradar.huxiao0207.dpdns.org/api/version?probe=1749'
     tail -n 4 /var/log/caddy/access.log | grep -ci PROBE-1749   # must print 0
     ```

     Then log in once as admin (the login response carries `Set-Cookie`); grep the log for the returned cookie **value** — any hit is a failure. Pass criterion: on the request side the three headers disappear as whole keys (the filter's `delete`); on the response side `Set-Cookie` keeps its key but its value is the constant `REDACTED` (measured on the live server, Caddy v2.11.9, stage 2i on 2026-12-21 — `delete` does not remove a response header from the log). Neither the probe value nor the real cookie value may appear anywhere; a literal `REDACTED` on disk is the Caddy placeholder, not a leak. On failure: roll back (step 8), keep the traffic window closed, and report to the owner. Do not let more than the probe requests land before this check passes.
7. After applying, run the comparison script against the live file to prove the template equals what went live (same invocation as step (e) above, with `--server-file /etc/caddy/Caddyfile`): `python3 /opt/ip-lookup-tool/scripts/caddy_template_diff.py --server-file /etc/caddy/Caddyfile --template /opt/ip-lookup-tool/deploy/Caddyfile.template --env-file /run/ipradar-caddy.env` → `rc=0`.
8. Rollback if anything fails: restore the backup file from step 2 and `systemctl restart caddy`. Log files under `/var/log/caddy/` are not touched by a rollback — never delete them by a glob; if removal is genuinely needed, `ls -l` first and name literal paths. After a rollback that followed a failed gate, the access-log file may contain credentials captured during the failed window (admin session cookies, api key values): report the file's path, size and line count (`ls -l /var/log/caddy/access.log && wc -l /var/log/caddy/access.log`) to the owner — whether to shred it, and whether to rotate affected api keys / invalidate admin sessions, is the owner's call; do not delete or truncate it automatically.

Not yet measured on the server: the runbook above is written from the template and Caddy's documented `format filter` encoder (caddyserver.com/docs/caddyfile/directives/log, verified against real `caddy adapt` output — see `scripts/test_caddyfile_template.py`); the first real run follows the actual output — if a step fails, fix this README in the same PR that reports it. On the first live run, record the server's Caddy version (`caddy version`) into this README section — the `format filter` encoder requires Caddy ≥ 2.6, and the version has not yet been confirmed on the server. The step-6 probe exists because the #1763 incident proved documentation assumptions are not evidence: the gate fires on real traffic, not on config text.
