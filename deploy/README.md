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

## Container logging (#1626)

The ipradar service rotates its json-file logs via compose (`50m` × `3`, see `docker-compose.yml`). The json-file driver has **no timestamp log-opt** — an earlier attempt (`timestamps: "true"`, merge 825c18696) was rejected by the daemon on the production host (`unknown log opt 'timestamps' for json-file log driver`) and was removed in the #1626 hotfix. To read logs with timestamps use `docker logs --timestamps` (RFC3339 prefix in the daemon's local timezone); application lines carry an in-line asctime in UTC — trust that for clock correlation. Deployment notes:

- **Pre-check before the upgrade window** — an invalid log-opt prevents the container from being created, and the standard flow is stop-then-up (direct downtime). After changing **any** `logging.options` entry in compose, validate the key on the target host first: `docker run --rm --log-driver json-file --log-opt <key>=<value> alpine echo ok` — only proceed if it prints `ok`. (Legal json-file opts: `max-size`, `max-file`, `compress`, `labels`, `env`, `env-regex`, `tag`.)
- **Archive old logs first** — recreating the container discards the previous container's json-file logs (capped at 50m × 3). Before recreating, `docker logs ipradar > /root/ipradar-logs-<date>.log 2>&1` if you may need them.
- **Rollback** — images behave identically under the current logging options; the only visible difference from an older image is the absence of in-line asctime in the application lines (add it back with `docker logs --timestamps` if needed). No compose revert is required.

## Caddy edge template (`Caddyfile.template`)

The authoritative ipradar site-block template lives in [`Caddyfile.template`](./Caddyfile.template); the live config is the host systemd Caddy's `/etc/caddy/Caddyfile` (server-local untracked file). As of #1706 the template carries back the 2026-12-06 B8 edits (7 extra IPv6 ranges in `@from_cf`, the `@not_cf … respond 403` guard; see `docs/reports/2026-12-06-day-batch/744-tier2/apply-log.md`), so **the template and the live config differ only where the template uses the two placeholders** `{$IPRADAR_EGRESS_IP}` (server egress IP) and `{$IPRADAR_ADMIN_IPS}` (demo admin allowlist, space-separated). The real values stay out of the repo. `scripts/test_caddyfile_headers.py` pins the header block textually; `scripts/caddy_template_diff.py --check-no-secrets` (run in CI via `scripts/test_caddyfile_template.py`) fails if any non-Cloudflare, non-loopback literal IPv4 or IPv6 address appears in the template — comment lines included.

### Syncing the template to the server (post-deploy manual step)

Run on the server as root. `{$VAR}` is expanded at config-parse time from the systemd environment. Measured behavior when a variable is unset: in the `redir` directive it expands to an **empty string and `caddy validate` still passes** (a silently narrower allowlist); in the `remote_ip` matcher the unset `{$IPRADAR_EGRESS_IP}/32` half was **not measured** — it likely hard-errors instead, but do not rely on either direction, so always do step (a).

(a) One-time: create `/etc/systemd/system/caddy.service.d/ipradar.conf` (mode 600) with the real values (never commit them):
   ```
   [Service]
   Environment=IPRADAR_EGRESS_IP=<server egress IP>
   Environment=IPRADAR_ADMIN_IPS=<allowlist addr 1> <allowlist addr 2 …>
   ```
   Then `systemctl daemon-reload` and check the names (not values) are visible: `systemctl show caddy -p Environment`.
(b) Back up the live file: `cp /etc/caddy/Caddyfile /etc/caddy/Caddyfile.bak-$(date -u +%Y%m%dT%H%M%SZ)`.
(c) Build the new file — **it is the backup copy, not the template**: `cp <backup file> /etc/caddy/Caddyfile.new`, then edit **only** the `@not_cf not remote_ip …` line in the ipradar 443 site block, replacing its two trailing real values with `{$IPRADAR_EGRESS_IP}/32` and `{$IPRADAR_ADMIN_IPS}`; every other byte stays untouched. **Do not copy `Caddyfile.template` over `/etc/caddy/Caddyfile`** — the template has no openGym site blocks and no migration comments, and a whole-file overwrite would take them offline at restart.
(d) Prove behavior equivalence — **hard gate, never skip it** (this is the "config mechanism changed, behavior did not" evidence, and it is what catches a whole-file overwrite or an unset variable): run `caddy adapt --config <file> --adapter caddyfile > out.json` on the backup and on `/etc/caddy/Caddyfile.new`; the new file must be adapted in a shell that has the variables (`env $(systemctl show caddy -p Environment --value) caddy adapt …`). Normalize (sort/strip) and diff the two JSONs — the diff must be empty.
(e) Validate `/etc/caddy/Caddyfile.new` with the variables set: `env $(systemctl show caddy -p Environment --value) caddy validate --config /etc/caddy/Caddyfile.new --adapter caddyfile` → `Valid configuration`. Before restarting, also run the comparison script (step (g)) against `/etc/caddy/Caddyfile.new` — it must exit 0 on the candidate. Then `mv /etc/caddy/Caddyfile.new /etc/caddy/Caddyfile`.
(f) `systemctl restart caddy` (admin off, reload is a no-op; ~1s interruption). Verify: on the server `curl --resolve ipradar.huxiao0207.dpdns.org:443:127.0.0.1 -k -o /dev/null -w '%{http_code}' https://ipradar.huxiao0207.dpdns.org/api/version` → 401 or 200 (demo mode); from a dev machine, a direct hit on the origin IP → 403 (non-CF guard); and a hit **from an address inside the admin allowlist → anything but 403** (the only user-visible symptom of an unset variable).
(g) Diff template vs live (dev machine): pull the live file `ssh root@203.88.116.84 'cat /etc/caddy/Caddyfile' > dev/Caddyfile.server-<date>` (untracked), prepare the `--env-file` (KEY=VALUE, local, chmod 600 — the values are the two trailing tokens of the live `@not_cf` line), and run `python3 scripts/caddy_template_diff.py --server-file dev/Caddyfile.server-<date> --env-file <env file>` → exit 0 (run it on the candidate `/etc/caddy/Caddyfile.new` before the restart too, per step (e)). The script masks placeholder values and redacts any other non-whitelisted literal address as `<REDACTED>`; a diff never prints real addresses.
