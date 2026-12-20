# Pin the security response headers of the Caddy edge template (#1617).
# caddy validate is not available on dev machines (caddy binary not installed),
# so this test pins the header block textually instead: the three #1617 headers
# must be present in the 443 site block's `header {` section, and the pre-existing
# HSTS line (#761/#19) must stay byte-identical.
from pathlib import Path

TEMPLATE = Path(__file__).resolve().parent.parent / "deploy" / "Caddyfile.template"

# Exact HSTS line as shipped by #761/#19 — must not drift.
HSTS_LINE = 'Strict-Transport-Security "max-age=31536000; includeSubDomains"'

EXPECTED_HEADERS = [
    'X-Frame-Options "DENY"',
    'X-Content-Type-Options "nosniff"',
    'Referrer-Policy "strict-origin-when-cross-origin"',
]


def _header_block(text: str) -> str:
    """Return the header { ... } block inside the https (443) site section."""
    start = text.index("https://ipradar.huxiao0207.dpdns.org:443 {")
    block_start = text.index("\theader {", start)
    depth = 0
    for i in range(block_start, len(text)):
        if text[i] == "{":
            depth += 1
        elif text[i] == "}":
            depth -= 1
            if depth == 0:
                return text[block_start : i + 1]
    raise AssertionError("unbalanced header block")


def test_template_exists():
    assert TEMPLATE.is_file()


def test_three_hardening_headers_present():
    block = _header_block(TEMPLATE.read_text(encoding="utf-8"))
    for line in EXPECTED_HEADERS:
        assert line in block, f"missing header line: {line}"


def test_hsts_unchanged():
    block = _header_block(TEMPLATE.read_text(encoding="utf-8"))
    assert HSTS_LINE in block


def test_no_extra_x_frame_options_elsewhere():
    # X-Frame-Options must only live in the 443 header block (no stray copies).
    text = TEMPLATE.read_text(encoding="utf-8")
    outside = text.replace(_header_block(text), "")
    assert 'X-Frame-Options "DENY"' not in outside
