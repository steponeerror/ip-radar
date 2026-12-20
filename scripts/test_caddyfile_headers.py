# Pin the security response headers of the Caddy edge template (#1617).
# caddy validate is not available on dev machines (caddy binary not installed),
# so this test pins the header block textually instead: the 443 site block's
# `header {` section must be exactly the pre-existing HSTS line (#761/#19, byte-identical)
# plus the three #1617 headers — compared as a stripped directive-line set
# (#1696 review A-2: substring matching survived a commented-out header line).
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


def _directive_lines(block: str) -> list[str]:
    """Directive lines inside the header block: stripped, no comments, no braces.

    Line-set comparison (#1696 review A-2): substring matching could not catch a
    commented-out header line or a second HSTS line with a drifted value.
    """
    return [
        line.strip()
        for line in block.splitlines()
        if line.strip() and not line.strip().startswith("#") and line.strip() not in ("header {", "}")
    ]


def test_header_block_is_exactly_expected_lines():
    # The whole block must equal HSTS + the three #1617 headers, one per line.
    block = _header_block(TEMPLATE.read_text(encoding="utf-8"))
    assert _directive_lines(block) == [HSTS_LINE, *EXPECTED_HEADERS]


def test_login_body_cap_present():
    # #1710:443 站点块必须带 @login 匹配器 + 两个转发块里各一个
    # request_body @login { max_size 64KiB }(与服务器实况同形,
    # docs/reports/2026-12-20-batch-1200/server-change-1710.md)。
    # 回修 P2②(评审 #1716):子串计数改行集相等——注释行骗不过;
    # 把 @login 匹配器行与两个 request_body 块的行逐行比。
    text = TEMPLATE.read_text(encoding="utf-8")
    lines = [ln.strip() for ln in text.splitlines()
             if ln.strip() and not ln.strip().startswith("#")]
    # @login 匹配器行恰好一次
    matcher = "@login path /api/auth/jwt/login"
    assert lines.count(matcher) == 1
    # 两个 request_body 块逐行相等(多一行少一行、值漂移、注释行骗过都红)
    expected_block = ["request_body @login {", "max_size 64KiB", "}"]
    blocks = []
    for i, line in enumerate(lines):
        if line == expected_block[0]:
            blocks.append(lines[i:i + 3])
    assert blocks == [expected_block, expected_block]


def test_no_extra_x_frame_options_elsewhere():
    # X-Frame-Options must only live in the 443 header block (no stray copies);
    # comments are prose, not config, so only non-comment lines count.
    text = TEMPLATE.read_text(encoding="utf-8")
    outside = text.replace(_header_block(text), "")
    assert not any(
        "X-Frame-Options" in line for line in outside.splitlines() if line.strip() and not line.strip().startswith("#")
    )
