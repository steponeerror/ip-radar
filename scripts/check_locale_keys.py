#!/usr/bin/env python3
"""Locale dead-key gate: every key in frontend locale JSONs must be referenced.

Why (#1630): en.json / zh-CN.json are statically imported by translate.ts and
ship in the first-screen shared chunk; unreferenced keys are pure payload.
This gate replaces the explore-40 one-off count (162 "dead keys"), which was a
false positive: that scan missed the dynamic key families below, several of
which are live runtime lookups.

A key counts as REFERENCED if any of the following hold (conservative — 宁少
算, avoid false deletions):

  1. the key string appears in any scanned source file followed by a
     non-identifier character (right boundary — review-1647 P2.1: a bare
     substring hit would let a short key like `admin.login` pass whenever a
     longer key like `admin.loginBadCredentials` appears anywhere).
     Whole-file text, deliberately NOT a quoted-literal extraction: naive
     quote-pairing regexes mis-pair adjacent empty strings (`${x ?? ""}`
     followed by t("key") on one line) and drop real references — #1630
     tripped this on OpsReportView.tsx (t("ops.pkgs.unknownTitle") inside a
     template-literal className line).
  2. the key starts with a dynamic prefix — a template literal like
     t(`ops.col.${k}`) yields prefix "ops.col.", or a string concatenation
     like t("sources.eval." + verdict) yields prefix "sources.eval.".
     Every key under a seen prefix is presumed used (variable-suffix lookups).
     The template regex only accepts identifier-shaped prefixes
     (review-1647 P2.2) — anything else is not a key path. Two further
     conservative filters (review-1647-r2 P1-A, owner ruling 2026-12-20; the
     literal "dotted segment `*` → `+`" was measured to kill the real
     single-segment families and red five keys):
     (a) a dotless segment with no trailing dot (`h${level}`, `r${i}`) is
         never a prefix;
     (b) an idle prefix that no locale key starts with (`en.${k}` in
         parity.test.ts) is a no-op by construction and is elided.

Dynamic key families found during #1630 triage (covered automatically by rule
2; listed as documentation with their build sites):
  - verdict.* / hashConclusion.* — threatDisplay.ts verdictLabelKey() /
    hashConclusionLabelKey(): `verdict.${code}` / `hashConclusion.${code}`
  - service.* / service.provider.* — assetChips.ts assetChips():
    t(`service.${role}`), t(`service.provider.${pkey}`)
  - sources.eval.* — SourcesPage.tsx: t("sources.eval." + verdict)
  - ops.col.* — OpsLedgerTable.tsx; ops.note.code.* / codeHint.* /
    channel.* — OpsLedgerTable.tsx (`ops.note.channel.${rec.channel}`);
    ops.ledger.filter* — OpsPage.tsx; ops.err.* / ops.round.err.* —
    OpsPage.tsx; ops.notify.{kind,encoding,larkApp,smtpMode.mode}.* —
    OpsNotifySection.tsx / OpsChannelForm.tsx / OpsLarkAppCard.tsx;
    settings.sub.* — SettingsPage.tsx; sources.{sub,cat,status}.* —
    SourcesPage.tsx / KeysSection.tsx.
  Additionally ops.note.breaker.* is a 词汇表 contract: its key set is pinned
  to BREAKER_COUNTED_CODES ∪ {"ok"} by frontend/src/__tests__/ops_vocab.test.ts
  (T3 词表名单一致性, design §2.4) — do not delete without amending that test.

Scanned roots: frontend/src (including tests — deleting a key a test asserts
on would break the suite), frontend/index.html, backend/ipdb, backend/main.py,
ops/src, ops/e2e, scripts/ — anything that might build or consume a key string
(backend 下发 strings, ops scripts). The gate's own file and its self-test are skipped
(review-1647 P2.2 + r2 P1-B): their docstrings/fixtures quote dynamic
prefixes like `verdict.${code}` for documentation, and those quotes would
otherwise keep whole families alive after their real build sites are
refactored away.
Comment text in other scanned files is still counted (deliberately
conservative; 宁少算).

Exit codes: 0 = all keys referenced; 1 = dead keys found (listed on stdout).
"""
from __future__ import annotations

import json
import re
import sys
from pathlib import Path

REPO = Path(__file__).resolve().parent.parent
LOCALES = REPO / "frontend/src/i18n/locales"
SCAN_ROOTS = [
    REPO / "frontend/src",
    REPO / "frontend/index.html",
    REPO / "backend/ipdb",
    REPO / "backend/main.py",
    REPO / "ops/src",
    REPO / "ops/e2e",
    REPO / "scripts",
]
SKIP_PARTS = {"locales", "node_modules", ".venv", "__pycache__", "dist"}
# review-1647-r2 P1-B: the gate's own self-test quotes template/concat prefix
# shapes (t(`admin.${code}`), t("admin." + code)) as fixtures; scanned as a
# plain scripts/*.py file they would resurrect whole families — skip both.
SKIP_FILES = {
    Path(__file__).resolve(),
    Path(__file__).resolve().parent / "test_check_locale_keys.py",
}
# ops.note.breaker.*: 零代码引用但是词汇表契约键 — key set pinned to
# BREAKER_COUNTED_CODES ∪ {"ok"} by frontend/src/__tests__/ops_vocab.test.ts
# (T3 词表名单一致性, design §2.4); deleting them would require amending that
# owner-approved contract, so they are exempted here (#1630, 宁少删).
# Exact key names, not a prefix (review-1647 P2.5): a prefix would let any
# future ops.note.breaker.<anything> key skip the gate silently.
ALLOWLIST_KEYS = frozenset(
    {
        "ops.note.breaker.channel_auth",
        "ops.note.breaker.channel_missing",
        "ops.note.breaker.ok",
        "ops.note.breaker.quota",
    }
)
TEXT_SUFFIXES = {".ts", ".tsx", ".js", ".jsx", ".py", ".html", ".sh", ".json"}


def flatten(d: dict) -> set[str]:
    out: set[str] = set()
    stack = [(k, v) for k, v in d.items()]
    while stack:
        k, v = stack.pop()
        if isinstance(v, dict):
            stack.extend((f"{k}.{sk}", sv) for sk, sv in v.items())
        else:
            out.add(k)
    return out


def load_keys() -> set[str]:
    keys: set[str] = set()
    for f in LOCALES.glob("*.json"):
        keys |= flatten(json.loads(f.read_text(encoding="utf-8")))
    return keys


def scan_files():
    self_path = Path(__file__).resolve()
    for root in SCAN_ROOTS:
        if root.is_file() and root.resolve() in SKIP_FILES:
            continue
        if root.is_file():
            yield root
            continue
        if not root.exists():
            continue
        for p in root.rglob("*"):
            if p.suffix not in TEXT_SUFFIXES or not p.is_file():
                continue
            if any(part in SKIP_PARTS for part in p.parts):
                continue
            if p.resolve() in SKIP_FILES:
                continue
            yield p


def collect_usage() -> tuple[str, set[str]]:
    """Returns (concatenated source text, dynamic prefixes seen)."""
    chunks: list[str] = []
    prefixes: set[str] = set()
    for p in scan_files():
        text = p.read_text(encoding="utf-8", errors="replace")
        chunks.append(text)
        # template-literal prefixes: t(`a.b.${k}`) and t(`a.b${K}`) — only
        # identifier-shaped paths count as key prefixes (review-1647 P2.2);
        # keys append directly onto a bare prefix (OpsPage.tsx
        # `ops.ledger.filter${Cap(f)}` → filterAll).
        # review-1647-r2 P1-A (修法经所有者裁定 2026-12-20):字面「点段 * 改
        # +」实测会把三个单段真前缀族一并杀死(verdict.${code} /
        # hashConclusion.${code} / service.${role} 与 parity.test.ts 的
        # en.${k} 结构全同,正则无法区分;实跑门红 verdict.benign /
        # verdict.clean / verdict.informational / hashConclusion.benign /
        # service.ntp 五键)。改为两条保守过滤:
        #   (a) 无点段且无尾点(h${level} / r${i} / d${i})不是键路径,不收;
        #   (b) 空转前缀剔除——没有任何 locale 键以它开头的前缀按构造是
        #       no-op(en.${k}:无键以 "en" 开头 → 剔除;宁少算)。
        for m in re.finditer(
            r"`([A-Za-z_][A-Za-z0-9_]*(?:\.[A-Za-z0-9_]+)*)(\.?)\$\{", text
        ):
            seg, tail_dot = m.group(1), m.group(2)
            if "." not in seg and not tail_dot:
                continue
            prefixes.add(seg)
        # string-concatenation prefixes: "a.b." + variable
        for _q, pre in re.findall(r"(['\"])([\w./\-]+)\1\s*\+", text):
            if pre.endswith("."):
                prefixes.add(pre)
    blob = "\n".join(chunks)
    # (b) continuation: elide idle prefixes against the real key set (see the
    # template comment above).
    keys = load_keys()
    prefixes = {p for p in prefixes if any(k.startswith(p) for k in keys)}
    return blob, prefixes


def find_dead(keys: set[str], blob: str, prefixes: set[str]) -> list[str]:
    dead = []
    for k in sorted(keys):
        # right boundary (review-1647 P2.1): admin.login must not be saved by
        # admin.loginBadCredentials appearing in the same file
        if re.search(re.escape(k) + r"(?![A-Za-z0-9_])", blob):
            continue
        if any(k.startswith(p) for p in prefixes if p):
            continue
        if k in ALLOWLIST_KEYS:
            continue
        dead.append(k)
    return dead


def main() -> int:
    keys = load_keys()
    blob, prefixes = collect_usage()
    dead = find_dead(keys, blob, prefixes)
    if dead:
        print(f"locale dead keys: {len(dead)}")
        for k in dead:
            print(f"  {k}")
        return 1
    print(f"ok: {len(keys)} locale keys, all referenced")
    return 0


if __name__ == "__main__":
    sys.exit(main())
