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


def test_from_cf_has_22_cf_ranges():
    tokens = _line_with("@from_cf remote_ip").split()[2:]
    assert len(tokens) == 22
    assert all(t not in CF_V6 for t in tokens[:15])  # first 15 are v4
    assert tokens[15:] == CF_V6


def test_not_cf_block_exists_with_403():
    not_cf = _line_with("@not_cf not remote_ip")
    tokens = not_cf.split()[3:]
    # 22 CF ranges + loopback + the two placeholder slots.
    assert tokens[:22][-7:] == CF_V6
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
