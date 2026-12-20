# Static pins for the Caddyfile template's B8 guard block (#1706).
# caddy validate is not available on dev machines (see test_caddyfile_headers.py
# for the same rationale), so these tests pin textually: the 22-range CF list,
# the @not_cf 403 block with exactly the two {$…} placeholders, the render /
# normalization rules of scripts/caddy_template_diff.py, and the
# --check-no-secrets leak guard. CI runs only these static pins; comparing
# against the live server file stays a dev-machine manual step.
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))

import caddy_template_diff as ctd

TEMPLATE = Path(__file__).resolve().parent.parent / "deploy" / "Caddyfile.template"

CF_V6 = [
    "2400:cb00::/32", "2606:4700::/32", "2803:f800::/32", "2405:b500::/32",
    "2405:8100::/32", "2a06:98c0::/29", "2c0f:f248::/32",
]


def _template_text() -> str:
    return TEMPLATE.read_text(encoding="utf-8")


def _directive_lines() -> list[str]:
    """Comment-free, rstripped directive lines of the template (comparison form)."""
    return ctd.normalize(_template_text().splitlines())


def _line_with(prefix: str) -> str:
    matches = [l for l in _directive_lines() if l.lstrip().startswith(prefix)]
    assert len(matches) == 1, f"expected exactly one {prefix!r} line, got {len(matches)}"
    return matches[0]


CF_V4 = [
    "173.245.48.0/20", "103.21.244.0/22", "103.22.200.0/22", "103.31.4.0/22",
    "141.101.64.0/18", "108.162.192.0/18", "190.93.240.0/20", "188.114.96.0/20",
    "197.234.240.0/22", "198.41.128.0/17", "162.158.0.0/15", "104.16.0.0/13",
    "104.24.0.0/14", "172.64.0.0/13", "131.0.72.0/22",
]


def test_from_cf_has_22_cf_ranges():
    tokens = _line_with("@from_cf remote_ip").split()[2:]
    assert len(tokens) == len(CF_V4) + len(CF_V6)
    assert tokens[: len(CF_V4)] == CF_V4
    assert tokens[len(CF_V4):] == CF_V6


def test_not_cf_block_exists_with_403():
    not_cf = _line_with("@not_cf not remote_ip")
    tokens = not_cf.split()[3:]
    # 22 CF ranges + loopback + the two placeholder slots.
    assert tokens[len(CF_V4) : len(CF_V4) + len(CF_V6)] == CF_V6
    assert tokens[22] == "127.0.0.1/32"
    assert "{$IPRADAR_EGRESS_IP}/32" in tokens
    assert "{$IPRADAR_ADMIN_IPS" in not_cf
    lines = _directive_lines()
    idx = lines.index(not_cf)
    assert lines[idx + 1].lstrip() == "@login path /api/auth/jwt/login"
    assert lines[idx + 2].lstrip() == "handle @not_cf {"
    assert lines[idx + 3].lstrip() == "respond 403"
    assert lines[idx + 4].lstrip() == "}"


def test_exactly_two_distinct_placeholders():
    import re
    names = set(re.findall(r"\{\$([A-Za-z_][A-Za-z0-9_]*)\}", _template_text()))
    assert names == {"IPRADAR_EGRESS_IP", "IPRADAR_ADMIN_IPS"}


def test_render_and_normalize_rules():
    template = [
        "https://site {",
        "\t# a comment that must be ignored",
        "\t@not_cf not remote_ip {$IPRADAR_ADMIN_IPS}",
        "\t",  # blank line must be ignored
        "\thandle @not_cf {  ",
        "\t\trespond 403",
        "\t}",
        "}",
    ]
    server = [
        "https://site {",
        "\t@not_cf not remote_ip 203.0.113.7",
        "\thandle @not_cf {",
        "\t\trespond 403",
        "\t}",
        "}",
    ]
    env = {"IPRADAR_ADMIN_IPS": "203.0.113.7"}
    rendered, missing = ctd.render(template, env)
    assert missing == set()
    assert ctd.normalize(rendered) == ctd.normalize(server)
    # masked output keeps the placeholder, never the value
    assert "203.0.113.7" not in "\n".join(ctd.mask(rendered, env))
    assert "{$IPRADAR_ADMIN_IPS}" in "\n".join(ctd.mask(rendered, env))


def test_render_missing_env_reports_name():
    rendered, missing = ctd.render(["x {$NOPE}"], {})
    assert missing == {"NOPE"}
    assert rendered == ["x {$NOPE}"]


def test_check_no_secrets_flags_private_ip(tmp_path):
    base = TEMPLATE.read_text(encoding="utf-8")
    leaked = base.replace("{$IPRADAR_EGRESS_IP}/32", "192.0.2.123/32")
    f = tmp_path / "leaked.template"
    f.write_text(leaked, encoding="utf-8")
    assert ctd.check_no_secrets(leaked)
    assert not ctd.check_no_secrets(base)
