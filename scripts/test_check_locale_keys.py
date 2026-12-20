# Tests for scripts/check_locale_keys.py (#1630, review-1647 P2.3; r2 P1-A/P1-B/P2.1).
# Each leak channel pinned by its own case:
#   test_short_key_not_saved_by_longer_key  — substring without right boundary
#   test_template_prefix_and_boundary       — dynamic prefix family
#   test_gate_does_not_scan_itself          — gate's own docstring quoting prefixes
#   test_scan_files_skips_self_test         — self-test file's fixture prefixes (r2 P1-B)
#   test_single_segment_template_no_prefix  — `d${i}` is not a key path (r2 P1-A a)
#   test_idle_prefix_elided                 — `en.${k}` idle prefix dropped (r2 P1-A b)
#   test_concat_no_tail_dot_still_prefix    — ops.ledger.filter${Cap} kept (r2 P2.1)
#   test_single_seg_trailing_dot_families   — verdict./service. pins (r2 P1-A ruling)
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


def test_scan_files_skips_self_test(monkeypatch):
    # review-1647-r2 P1-B: the self-test quotes fixture prefixes
    # (t(`admin.${code}`), t("admin." + code)); scanned as a plain
    # scripts/*.py file it resurrects whole families. Both scan branches must
    # honor SKIP_FILES. Mutation: dropping the self-test from SKIP_FILES
    # turns this red (its name reappears).
    monkeypatch.setattr(gate, "SCAN_ROOTS", [Path(gate.__file__).parent])
    names = {p.name for p in gate.scan_files()}
    assert "check_locale_keys.py" not in names
    assert "test_check_locale_keys.py" not in names
    assert names  # other scripts are still scanned


def test_single_segment_template_yields_no_prefix(mini_repo):
    # review-1647-r2 P1-A filter (a): `d${i}` has no dot and no trailing dot —
    # not a key path, must not yield a prefix (else keys under d./r./h. are
    # waved through; the pre-fix gate stayed green on a "r.deadKey" probe).
    locales, src = mini_repo
    dead = run_gate(
        locales, src, "const s = `d${i}.example.com`;", keys={"d.deadKey": "x"}
    )
    assert dead == ["d.deadKey"]


def test_idle_prefix_elided(mini_repo):
    # review-1647-r2 P1-A filter (b): `en.${k}` (parity.test.ts) is
    # structurally identical to the real single-segment families
    # (verdict.${code}), so the regex must still match it — but no locale key
    # starts with "en", the idle prefix is a no-op by construction and is
    # elided (owner ruling 2026-12-20).
    locales, src = mini_repo
    (src / "a.ts").write_text("expect(v, `en.${k}`).not.toBe('');", encoding="utf-8")
    assert gate.collect_usage()[1] == set()


def test_concat_no_tail_dot_still_prefix(mini_repo):
    # review-1647-r2 P2.1: a bare prefix with no trailing dot keeps working —
    # keys append directly onto it (OpsPage.tsx `ops.ledger.filter${Cap}`).
    locales, src = mini_repo
    # the idle-prefix elision keeps a prefix only when its family exists in
    # the locales — mirror the real repo shape first
    write_locale(locales, {"ops.ledger.filterAll": "x"})
    (src / "a.ts").write_text(
        "const m = t(`ops.ledger.filter${Cap(f)}`);", encoding="utf-8"
    )
    assert "ops.ledger.filter" in gate.collect_usage()[1]
    dead = run_gate(
        locales,
        src,
        "const m = t(`ops.ledger.filter${Cap(f)}`);",
        keys={"ops.ledger.filterAll": "x"},
    )
    assert dead == []


def test_single_seg_trailing_dot_families_kept(mini_repo):
    # review-1647-r2 P1-A ruling pin: the real single-segment families must
    # survive both filters — losing `verdict.` / `service.` here is what the
    # literal "* → +" regex change did (gate red on verdict.benign,
    # hashConclusion.benign, service.ntp). Anyone regressing the regex reds
    # this case.
    locales, src = mini_repo
    text = (
        "const a = t(`verdict.${code}`);\n"
        "const b = t(`service.${role}`);\n"
        "const c = t(`hashConclusion.${code}`);"
    )
    write_locale(
        locales,
        {"verdict.benign": "x", "service.ntp": "y", "hashConclusion.benign": "z"},
    )
    (src / "a.ts").write_text(text, encoding="utf-8")
    prefixes = gate.collect_usage()[1]
    assert {"verdict", "service", "hashConclusion"} <= prefixes
    dead = run_gate(
        locales,
        src,
        text,
        keys={"verdict.benign": "x", "service.ntp": "y", "hashConclusion.benign": "z"},
    )
    assert dead == []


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
