# Tests for scripts/check_locale_keys.py (#1630, review-1647 P2.3).
# Each leak channel pinned by its own case:
#   test_short_key_not_saved_by_longer_key  — substring without right boundary
#   test_template_prefix_and_boundary       — dynamic prefix family
#   test_gate_does_not_scan_itself          — gate's own docstring quoting prefixes
#   test_concat_prefix / test_allowlist_exact_keys — supporting rules
import json
import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parent))
import check_locale_keys as gate


@pytest.fixture
def mini_repo(tmp_path, monkeypatch):
    """A tiny locale file + one scanned source file."""
    locales = tmp_path / "locales"
    locales.mkdir()
    src = tmp_path / "src"
    src.mkdir()
    monkeypatch.setattr(gate, "LOCALES", locales)
    monkeypatch.setattr(gate, "SCAN_ROOTS", [src])
    return locales, src


def write_locale(locales, keys):
    (locales / "en.json").write_text(json.dumps(keys), encoding="utf-8")


def run_gate(locales, src, source_text, keys=None):
    write_locale(locales, keys or {"admin.login": "x", "admin.loginBadCredentials": "y"})
    (src / "a.ts").write_text(source_text, encoding="utf-8")
    keys = gate.load_keys()
    blob, prefixes = gate.collect_usage()
    return gate.find_dead(keys, blob, prefixes)


def test_short_key_not_saved_by_longer_key(mini_repo):
    # review-1647 P2.1: bare `k in blob` would treat admin.login as referenced
    # because admin.loginBadCredentials appears; the right-boundary regex must
    # NOT.
    locales, src = mini_repo
    dead = run_gate(locales, src, 'const m = t("admin.loginBadCredentials");')
    assert dead == ["admin.login"]


def test_exact_reference_passes(mini_repo):
    locales, src = mini_repo
    dead = run_gate(locales, src, 'const m = t("admin.login");', keys={"admin.login": "x"})
    assert dead == []


def test_template_prefix_covers_family(mini_repo):
    # Dynamic prefix t(`admin.${code}`) keeps both keys alive.
    locales, src = mini_repo
    dead = run_gate(locales, src, "const m = t(`admin.${code}`);")
    assert dead == []


def test_concat_prefix_covers_family(mini_repo):
    locales, src = mini_repo
    dead = run_gate(locales, src, 'const m = t("admin." + code);')
    assert dead == []


def test_gate_does_not_scan_itself(tmp_path, monkeypatch):
    # review-1647 P2.2: the gate's own docstring quotes template prefixes for
    # documentation; those quotes must not feed the prefix set. Point
    # SCAN_ROOTS at the gate file itself only.
    locales = tmp_path / "locales"
    locales.mkdir()
    monkeypatch.setattr(gate, "LOCALES", locales)
    monkeypatch.setattr(gate, "SCAN_ROOTS", [Path(gate.__file__).resolve()])
    write_locale(locales, {"verdict.nonexistentCode": "x"})
    assert gate.collect_usage()[1] == set()
    keys = gate.load_keys()
    blob, prefixes = gate.collect_usage()
    assert gate.find_dead(keys, blob, prefixes) == ["verdict.nonexistentCode"]


def test_allowlist_is_exact_keys(mini_repo, monkeypatch):
    # review-1647 P2.5: allowlist is per exact key, not a prefix — a new
    # ops.note.breaker.<anything> key must still be reported dead.
    monkeypatch.setattr(
        gate, "ALLOWLIST_KEYS", frozenset({"ops.note.breaker.ok"})
    )
    locales, src = mini_repo
    write_locale(
        locales,
        {"ops.note.breaker.ok": "x", "ops.note.breaker.somethingNew": "y"},
    )
    (src / "a.ts").write_text("nothing here", encoding="utf-8")
    keys = gate.load_keys()
    blob, prefixes = gate.collect_usage()
    assert gate.find_dead(keys, blob, prefixes) == ["ops.note.breaker.somethingNew"]


def test_main_exit_codes(mini_repo, monkeypatch, capsys):
    locales, src = mini_repo
    write_locale(locales, {"admin.login": "x"})
    (src / "a.ts").write_text('t("admin.login")', encoding="utf-8")
    assert gate.main() == 0
    write_locale(locales, {"admin.login": "x", "dead.key": "y"})
    assert gate.main() == 1
    assert "dead.key" in capsys.readouterr().out
