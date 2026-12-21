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
    # v4 (15) + v6 (7) + loopback + the two placeholder slots = 25 tokens.
    assert tokens[: len(CF_V4)] == CF_V4
    assert tokens[len(CF_V4) : len(CF_V4) + len(CF_V6)] == CF_V6
    assert len(tokens) == 25
    assert tokens[22] == "127.0.0.1/32"
    assert tokens[23] == "{$IPRADAR_EGRESS_IP}/32"
    assert tokens[24] == "{$IPRADAR_ADMIN_IPS}"
    lines = _directive_lines()
    idx = lines.index(not_cf)
    # 现网顺序(#1710 服务器直改,dev/Caddyfile.server-20261221 拉回件):@login
    # 匹配器全文件恰好一次,紧跟 @not_cf 行之后、@not_cf 自己的 handle 块之前。
    # 比对脚本按行序比、现网顺序为准,模板挪动位置必须跟着改这里。
    matcher = "@login path /api/auth/jwt/login"
    matcher_rows = [i for i, ln in enumerate(lines) if ln.strip() == matcher]
    assert len(matcher_rows) == 1
    assert matcher_rows[0] == idx + 1
    assert lines[idx + 2].lstrip() == "handle @not_cf {"
    assert lines[idx + 3].lstrip() == "respond 403"
    assert lines[idx + 4].lstrip() == "}"
    # 再往后是 catch-all 的 handle(#1710 的 request_body 帽在其中)。
    assert lines[idx + 5].lstrip() == "handle {"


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


def test_load_env_accepts_systemd_drop_in_quoting(tmp_path):
    # #1706 回修 3:服务器上没有现成 env 文件时,README 让运维从 systemd
    # drop-in 抽 Environment= 行当 env 文件;systemd 里带空格的值必须加引号,
    # 两种写法(值加引号 / 整行加引号)都要读成同一个值。
    env_file = tmp_path / "caddy.env"
    env_file.write_text(
        "IPRADAR_EGRESS_IP=203.0.113.7\n"
        "\"IPRADAR_ADMIN_IPS=203.0.113.7 203.0.113.99\"\n"
        "IPRADAR_SPARE='198.51.100.1'\n",
        encoding="utf-8",
    )
    env = ctd.load_env(env_file)
    assert env == {
        "IPRADAR_EGRESS_IP": "203.0.113.7",
        "IPRADAR_ADMIN_IPS": "203.0.113.7 203.0.113.99",
        "IPRADAR_SPARE": "198.51.100.1",
    }


def test_check_no_secrets_flags_non_cf_literal_ip(tmp_path):
    base = TEMPLATE.read_text(encoding="utf-8")
    leaked = base.replace("{$IPRADAR_EGRESS_IP}/32", "192.0.2.123/32")
    f = tmp_path / "leaked.template"
    f.write_text(leaked, encoding="utf-8")
    flagged = ctd.check_no_secrets(leaked)
    assert flagged
    # fix2: the flagged token itself is scrubbed before it can reach stdout/stderr
    assert "192.0.2.123" not in flagged[0]
    assert "<REDACTED>" in flagged[0]
    assert not ctd.check_no_secrets(base)


def test_check_no_secrets_flags_address_in_comment_line(tmp_path):
    # review P1-2b red proof: comment lines are scanned too (a real address
    # pasted into a comment is the same leak).
    base = TEMPLATE.read_text(encoding="utf-8")
    leaked = base + "# migration note: old admin addr was 192.0.2.123\n"
    assert ctd.check_no_secrets(leaked)


def test_check_no_secrets_flags_non_cf_ipv6(tmp_path):
    # review P1-2b: the scan covers IPv6 literals, not just IPv4.
    base = TEMPLATE.read_text(encoding="utf-8")
    leaked = base.replace("2c0f:f248::/32", "2001:db8::/32")
    assert ctd.check_no_secrets(leaked)


GYM_BLOCK_A = [
    "https://gym-one.example:443 {",
    "\troot * /srv/gym",
    "}",
]
GYM_BLOCK_B = [
    "https://gym-two.example:443 {",
    "\troot * /srv/gym2",
    "}",
]
IPRADAR_BLOCK = [
    "https://ipradar.huxiao0207.dpdns.org:443 {",
    "\ttls internal",
    "\t@not_cf not remote_ip 192.0.2.10/32 {$IPRADAR_ADMIN_IPS}",
    "\thandle @not_cf {",
    "\t\trespond 403",
    "\t}",
    "}",
]


def _ipradar_section_with_values(egress: str, admin: str) -> list[str]:
    """The real template site section with the two placeholders filled by the
    synthetic doc-address truths — so the e2e compare exercises the true line
    set, not a hand-sketched block."""
    section = ctd.extract_site_section(TEMPLATE.read_text(encoding="utf-8"))
    return [
        l.replace("{$IPRADAR_EGRESS_IP}/32", f"{egress}/32").replace("{$IPRADAR_ADMIN_IPS}", admin)
        for l in section
    ]


def test_extract_site_section_with_gym_blocks_before_and_after():
    text = "\n".join(GYM_BLOCK_A + IPRADAR_BLOCK + GYM_BLOCK_B)
    assert ctd.extract_site_section(text) == IPRADAR_BLOCK
    text_rev = "\n".join(GYM_BLOCK_B + IPRADAR_BLOCK + GYM_BLOCK_A)
    assert ctd.extract_site_section(text_rev) == IPRADAR_BLOCK


def test_extract_site_section_brace_in_comment_does_not_count():
    # review P2-1 pinned behavior: comment tails are stripped before brace
    # counting, so a lone } inside a comment does not close the block early.
    with_comment = [
        IPRADAR_BLOCK[0],
        "\t# legacy rule ended here }",
        *IPRADAR_BLOCK[1:],
    ]
    assert ctd.extract_site_section("\n".join(GYM_BLOCK_A + with_comment)) == with_comment


def test_extract_site_section_missing_header_is_clean_error():
    # review P2-2: no traceback, a clean SystemExit message.
    try:
        ctd.extract_site_section("https://other.example:443 {\n}\n")
    except SystemExit as e:
        assert "site block not found" in str(e)
    else:
        raise AssertionError("expected SystemExit")


def test_extract_site_section_unbalanced_braces_message():
    unclosed = IPRADAR_BLOCK[:-1]  # drop the closing brace
    try:
        ctd.extract_site_section("\n".join(unclosed))
    except SystemExit as e:
        assert "unbalanced braces" in str(e)
    else:
        raise AssertionError("expected SystemExit")


def test_scrub_literals_redacts_unknown_literals():
    # review P1-2a red proof: a literal not in the env file and outside the
    # whitelist is redacted; CF/loopback literals and the placeholder survive.
    assert "203.0.113.99" not in ctd.scrub_literals("remote_ip 203.0.113.99 2400:cb00::/32")
    assert "<REDACTED>" in ctd.scrub_literals("remote_ip 203.0.113.99")
    assert "2400:cb00::/32" in ctd.scrub_literals("remote_ip 2400:cb00::/32")
    assert "2001:db8::/32" not in ctd.scrub_literals("remote_ip 2001:db8::/32")
    assert "127.0.0.1/32" in ctd.scrub_literals("remote_ip 127.0.0.1/32")


def _live_and_env_files(tmp_path):
    """A synthetic 'live file' (gym blocks + migration comments + doc-address
    truths at the two placeholder positions) and a matching env file."""
    egress = "203.0.113.7"
    admin = "192.0.2.123"
    live = [
        "# migrated 2026-11-29 from old host; admin off below is global",
        "{",
        "\tadmin off",
        "}",
        *GYM_BLOCK_A,
        "# ipradar block below",
        *_ipradar_section_with_values(egress, admin),
        *GYM_BLOCK_B,
    ]
    server_file = tmp_path / "Caddyfile.server"
    server_file.write_text("\n".join(live), encoding="utf-8")
    env_file = tmp_path / "caddy-env.local"
    env_file.write_text(f"IPRADAR_EGRESS_IP={egress}\nIPRADAR_ADMIN_IPS={admin}\n", encoding="utf-8")
    return server_file, env_file, egress, admin


def test_main_end_to_end_identical_then_corrupted(tmp_path, monkeypatch, capsys):
    import pytest

    server_file, env_file, egress, admin = _live_and_env_files(tmp_path)

    template_tail = "127.0.0.1/32 {$IPRADAR_EGRESS_IP}/32 {$IPRADAR_ADMIN_IPS}"
    assert template_tail in TEMPLATE.read_text(encoding="utf-8")

    argv = [
        "caddy_template_diff.py",
        "--server-file", str(server_file),
        "--env-file", str(env_file),
    ]
    monkeypatch.setattr(sys, "argv", argv)
    assert ctd.main() == 0
    out = capsys.readouterr()
    assert egress not in out.out + out.err
    assert admin not in out.out + out.err

    # Corrupt one directive on the server side → exit 1, and the diff output
    # still never prints a real address (pytest import kept for parity with
    # the tmp_path fixture; both fixtures are plain pytest builtins).
    corrupt = server_file.read_text(encoding="utf-8").replace("respond 403", "respond 404")
    server_file.write_text(corrupt, encoding="utf-8")
    monkeypatch.setattr(sys, "argv", argv)
    assert ctd.main() == 1
    out2 = capsys.readouterr()
    assert egress not in out2.out + out2.err
    assert admin not in out2.out + out2.err


def test_main_redacts_address_absent_from_env_file(tmp_path, monkeypatch, capsys):
    # review P1-2a end-to-end red proof: the server file carries an extra
    # allowlist address that the env file does not know about — it must never
    # reach the diff output.
    server_file, env_file, egress, admin = _live_and_env_files(tmp_path)
    extra = server_file.read_text(encoding="utf-8").replace(
        "tls internal", "tls internal\n\t@extra not remote_ip 198.51.100.9"
    )
    server_file.write_text(extra, encoding="utf-8")
    monkeypatch.setattr(
        sys, "argv",
        ["caddy_template_diff.py", "--server-file", str(server_file), "--env-file", str(env_file)],
    )
    assert ctd.main() == 1
    out = capsys.readouterr()
    combined = out.out + out.err
    assert "198.51.100.9" not in combined
    assert "<REDACTED>" in combined


def test_main_two_diff_non_whitelist_literals_exit_1(tmp_path, monkeypatch, capsys):
    # fix2 red proof: the scrub used to run BEFORE the comparison, so two lines
    # differing only in non-whitelisted literals both collapsed to <REDACTED>
    # and the fake-green exit 0 hid a stale env file. Reproduced through the
    # mask-substring interaction: the admin whitelist list contains the egress
    # value, so mask() fails to restore the second member and the template side
    # also keeps a literal that scrubbed to <REDACTED>. Old code: exit 0.
    # Comparison is now on masked-but-unscrubbed lines, so this must exit 1.
    server_file, env_file, egress, admin = _live_and_env_files(tmp_path)
    env_file.write_text(
        f"IPRADAR_EGRESS_IP={egress}\nIPRADAR_ADMIN_IPS={egress} 203.0.113.99\n",
        encoding="utf-8",
    )
    server_file.write_text(
        server_file.read_text(encoding="utf-8").replace(admin, f"{egress} 203.0.113.98"),
        encoding="utf-8",
    )
    monkeypatch.setattr(
        sys, "argv",
        ["caddy_template_diff.py", "--server-file", str(server_file), "--env-file", str(env_file)],
    )
    assert ctd.main() == 1
    out = capsys.readouterr()
    combined = out.out + out.err
    assert "203.0.113.98" not in combined
    assert "203.0.113.99" not in combined
    assert "<REDACTED>" in combined


def test_site_block_logs_access_to_file_1749():
    # #1749 方向 1(待人裁)443 站点块的 `log` 从裸指令改成 file 输出,
    # 访问日志不受 journald SystemMaxUse=200M 的 ~6 天窗口限制;错误日志仍走
    # journald(log 指令只管访问日志,Caddy 运行错误走 stderr 缺省)。
    section_lines = ctd.normalize(ctd.extract_site_section(_template_text()))
    log_block = [l for l in section_lines if l.lstrip() == "log {"]
    assert len(log_block) == 1, "expected exactly one log { block inside the ipradar 443 site section"
    assert _line_with("output file /var/log/caddy/access.log {") is not None
    assert _line_with("roll_size").lstrip() == "roll_size 50MiB"
    assert _line_with("roll_keep").lstrip() == "roll_keep 8"
    # 裸 `log` 行不得再出现(否则访问日志仍进 journald,改动无效)。
    bare = [l for l in section_lines if l.lstrip() == "log"]
    assert bare == [], f"bare `log` directive still present: {bare}"


def test_log_block_redacts_sensitive_headers_1749():
    # #1763 回修:format filter(Caddy ≥2.6),wrap json 单独一行,字段路径
    # 用 > 分层、delete 是跟在路径后面的过滤器名(文档
    # caddyserver.com/docs/caddyfile/directives/log 的 filter 段,并经真
    # caddy adapt 定案,见下方 docker 用例)。Cookie / Authorization 入站
    # 鉴权真实在用(api_key_dep 走 Authorization Bearer;admin 会话走
    # Cookie);X-Api-Key 本仓后端入站不用、列作纵深防御;Set-Cookie 是
    # 响应侧对应件。
    section_lines = ctd.normalize(ctd.extract_site_section(_template_text()))
    idx = section_lines.index(next(l for l in section_lines if l.lstrip() == "log {"))
    assert section_lines[idx + 1].lstrip() == "output file /var/log/caddy/access.log {"
    filter_idx = section_lines.index(next(l for l in section_lines if l.lstrip() == "format filter {"))
    assert section_lines[filter_idx + 1].lstrip() == "wrap json", \
        "`wrap json` must be a standalone line (no inline block) — the delete " \
        "filters belong in a `fields` block, not in the wrap encoder"
    assert any(l.lstrip() == "fields {" for l in section_lines)
    assert not any(l.lstrip() == "format json" for l in section_lines), \
        "bare format json still present — sensitive headers would be logged verbatim"
    for header in (
        "request>headers>Cookie",
        "request>headers>Authorization",
        "request>headers>X-Api-Key",
        "response>headers>Set-Cookie",
    ):
        matches = [l.strip() for l in section_lines if l.strip() == f"{header} delete"]
        assert matches == [f"{header} delete"], f"expected exactly one `{header} delete` line, got {matches}"


def test_caddy_adapt_accepts_template_and_deletes_four_headers_1749():
    """Text pins cannot prove Caddy parses the config: the #1763 first cut had
    a textually pinned but syntactically wrong filter block. When a docker
    engine is available, run real `caddy adapt` on the template and assert the
    adapted logging block carries format filter / wrap json and the four
    field paths with the delete filter."""
    import json
    import shutil
    import subprocess

    if shutil.which("docker") is None:
        import pytest

        pytest.skip("docker not available on this machine — textual pins only")
    cmd = [
        "docker", "run", "--rm",
        "-e", "IPRADAR_EGRESS_IP=127.0.0.2",
        "-e", "IPRADAR_ADMIN_IPS=127.0.0.3",
        "-v", f"{TEMPLATE.parent}:/t:ro",
        "caddy:2", "caddy", "adapt",
        "--config", "/t/Caddyfile.template", "--adapter", "caddyfile",
    ]
    try:
        proc = subprocess.run(cmd, capture_output=True, text=True, timeout=300)
    except subprocess.TimeoutExpired:
        import pytest

        pytest.skip("docker run caddy:2 timed out (image pull too slow?)")
    assert proc.returncode == 0, f"caddy adapt failed:\n{proc.stderr}"
    adapted = json.loads(proc.stdout)
    encoders = []

    def _collect(node):
        if isinstance(node, dict):
            if node.get("format") == "filter":
                encoders.append(node)
            for v in node.values():
                _collect(v)
        elif isinstance(node, list):
            for v in node:
                _collect(v)

    _collect(adapted)
    assert encoders, "no format-filter encoder found in adapted config (logging section)"
    expected = {
        "request>headers>Cookie": "delete",
        "request>headers>Authorization": "delete",
        "request>headers>X-Api-Key": "delete",
        "response>headers>Set-Cookie": "delete",
    }
    for enc in encoders:
        assert enc.get("wrap", {}).get("format") == "json", enc
        fields = {k: v.get("filter") for k, v in enc.get("fields", {}).items()}
        assert fields == expected, f"unexpected fields in filter encoder: {fields}"
