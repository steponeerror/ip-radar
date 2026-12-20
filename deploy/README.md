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

The authoritative ipradar site-block template lives in [`Caddyfile.template`](./Caddyfile.template); the live config is the host systemd Caddy's `/etc/caddy/Caddyfile` (server-local untracked file). Known differences from the live config (checked 2026-12-20, #1696 review A-1): (1) the security response headers in the 443 `header` block — HSTS (#761/#19) plus, since #1617, `X-Frame-Options: DENY`, `X-Content-Type-Options: nosniff`, and `Referrer-Policy: strict-origin-when-cross-origin` (rationale in the template header comment); (2) two 2026-12-06 B8 edits made directly on the live Caddyfile that the template does not yet carry back — 7 extra IPv6 ranges appended to `@from_cf` (22 total) and an `@not_cf … respond 403` block before the catch-all (see `docs/reports/2026-12-06-day-batch/744-tier2/apply-log.md`; back-porting is tracked as a separate ticket, allowlist addresses stay out of the repo). Adding or changing headers is a post-deploy manual step: sync the header block into `/etc/caddy/Caddyfile`, `caddy validate --config /etc/caddy/Caddyfile --adapter caddyfile`, then `systemctl restart caddy` (admin off, reload is a no-op; ~1s interruption). `scripts/test_caddyfile_headers.py` pins the header block textually.
