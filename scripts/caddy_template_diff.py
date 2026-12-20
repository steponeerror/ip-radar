#!/usr/bin/env python3
"""Compare the ipradar site section of the live server Caddyfile with the repo template (#1706).

Runs on a dev machine (not CI — CI has no SSH precedent; see facts-1706 §3):

    ssh root@203.88.116.84 'cat /etc/caddy/Caddyfile' > dev/Caddyfile.server-YYYYMMDD
    python3 scripts/caddy_template_diff.py \
        --server-file dev/Caddyfile.server-YYYYMMDD \
        --env-file dev/caddy-env.local   # KEY=VALUE, local only, never committed

Rendering expands Caddy's native {$VAR} placeholders from --env-file. The env
file is read in memory only; rendered output masks values back to {$VAR} so a
diff never prints real addresses. Comparison rule: inside the ipradar 443 site
block only, drop comment lines and blank lines, rstrip each line, then compare
line by line (matcher-definition order matters — the live file order is
authoritative). Exit 0 = identical, 1 = differs / error.

--check-no-secrets scans the template statically: any literal IP other than the
public Cloudflare ranges or loopback is a red flag that a real address was
copied back into the repo. Exit 0 clean, 1 flagged.
"""

from __future__ import annotations

import argparse
import difflib
import ipaddress
import re
import sys
from pathlib import Path

REPO = Path(__file__).resolve().parent.parent
DEFAULT_TEMPLATE = REPO / "deploy" / "Caddyfile.template"

SITE_HEADER = "https://ipradar.huxiao0207.dpdns.org:443 {"

PLACEHOLDER_RE = re.compile(r"\{\$([A-Za-z_][A-Za-z0-9_]*)\}")
IP_TOKEN_RE = re.compile(r"(?<![\w.])(\d{1,3}(?:\.\d{1,3}){3}(?:/\d{1,2})?)(?![\w.])")

# Literal IPs allowed in the template: public Cloudflare ranges (both the
# @from_cf/@not_cf lists) and loopback. Anything else = a real address leaked
# into the repo.
ALLOWED_V4 = [
    "173.245.48.0/20", "103.21.244.0/22", "103.22.200.0/22", "103.31.4.0/22",
    "141.101.64.0/18", "108.162.192.0/18", "190.93.240.0/20", "188.114.96.0/20",
    "197.234.240.0/22", "198.41.128.0/17", "162.158.0.0/15", "104.16.0.0/13",
    "104.24.0.0/14", "172.64.0.0/13", "131.0.72.0/22", "127.0.0.0/8",
]


def extract_site_section(text: str) -> list[str]:
    """Return the lines of the ipradar 443 site block (braces balanced).

    Everything outside it — gym site blocks, migration comments, the global
    admin-off block — is declared out of scope by the template header and
    ignored here.
    """
    lines = text.splitlines()
    start = next(i for i, l in enumerate(lines) if l.strip() == SITE_HEADER)
    depth = 0
    for i in range(start, len(lines)):
        depth += lines[i].count("{") - lines[i].count("}")
        if depth == 0:
            return lines[start : i + 1]
    raise SystemExit(f"error: unbalanced braces after {SITE_HEADER!r} in server file")


def load_env(path: Path) -> dict[str, str]:
    env: dict[str, str] = {}
    for raw in path.read_text(encoding="utf-8").splitlines():
        line = raw.strip()
        if not line or line.startswith("#") or "=" not in line:
            continue
        key, _, value = line.partition("=")
        env[key.strip()] = value.strip()
    return env


def render(lines: list[str], env: dict[str, str]) -> tuple[list[str], set[str]]:
    """Expand {$VAR} placeholders. Returns rendered lines + names of missing vars."""
    missing: set[str] = set()

    def sub(m: re.Match) -> str:
        name = m.group(1)
        if name not in env:
            missing.add(name)
            return m.group(0)
        return env[name]

    return [PLACEHOLDER_RE.sub(sub, line) for line in lines], missing


def mask(rendered: list[str], env: dict[str, str]) -> list[str]:
    """Substitute env values back to {$VAR} so diffs never print real values."""
    by_value = {v: k for k, v in env.items()}
    out = []
    for line in rendered:
        for value, key in by_value.items():
            if value:
                line = line.replace(value, "{$" + key + "}")
        out.append(line)
    return out


def normalize(lines: list[str]) -> list[str]:
    """Drop comments and blanks, rstrip the rest — the comparison form."""
    out = []
    for line in lines:
        stripped = line.rstrip()
        if not stripped.strip() or stripped.strip().startswith("#"):
            continue
        out.append(stripped)
    return out


def check_no_secrets(template_text: str) -> list[str]:
    allowed = [ipaddress.ip_network(c) for c in ALLOWED_V4]
    flagged = []
    for line_no, line in enumerate(template_text.splitlines(), 1):
        if line.strip().startswith("#"):
            continue
        for tok in IP_TOKEN_RE.findall(line):
            addr = ipaddress.ip_network(tok, strict=False)
            if not any(addr.subnet_of(a) for a in allowed):
                flagged.append(f"template line with literal non-CF/loopback IP: {tok}")
    return flagged


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    parser.add_argument("--server-file", type=Path, default=None,
                        help="local copy of /etc/caddy/Caddyfile pulled via ssh")
    parser.add_argument("--template", type=Path, default=DEFAULT_TEMPLATE)
    parser.add_argument("--env-file", type=Path, default=None,
                        help="KEY=VALUE file with IPRADAR_EGRESS_IP / IPRADAR_ADMIN_IPS (local, chmod 600)")
    parser.add_argument("--check-no-secrets", action="store_true",
                        help="only scan the template for leaked literal IPs")
    args = parser.parse_args()

    template_text = args.template.read_text(encoding="utf-8")

    if args.check_no_secrets:
        flagged = check_no_secrets(template_text)
        for item in flagged:
            print(f"SECRET LEAK: {item}", file=sys.stderr)
        print("check-no-secrets: " + ("FAIL" if flagged else "ok"))
        return 1 if flagged else 0

    if args.server_file is None:
        parser.error("--server-file is required unless --check-no-secrets")

    env = load_env(args.env_file) if args.env_file else {}
    server_section = extract_site_section(args.server_file.read_text(encoding="utf-8"))
    template_section = extract_site_section(template_text)

    rendered, missing = render(template_section, env)
    if missing:
        print(f"error: env file does not define: {', '.join(sorted(missing))}", file=sys.stderr)
        return 1

    server_norm = normalize(mask(server_section, env))
    template_norm = normalize(mask(rendered, env))

    if server_norm == template_norm:
        print("caddy template vs server: identical "
              f"({len(server_norm)} compared lines, comments/blanks ignored)")
        return 0

    diff = difflib.unified_diff(template_norm, server_norm,
                                fromfile="template", tofile="server", lineterm="")
    print("\n".join(diff), file=sys.stderr)
    print("caddy template vs server: DIFFERS", file=sys.stderr)
    return 1


if __name__ == "__main__":
    sys.exit(main())
