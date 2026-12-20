#!/usr/bin/env python3
"""Locale dead-key gate: every key in frontend locale JSONs must be referenced.

Why (#1630): en.json / zh-CN.json are statically imported by translate.ts and
ship in the first-screen shared chunk; unreferenced keys are pure payload.
This gate replaces the explore-40 one-off count (162 "dead keys"), which was a
false positive: that scan missed the dynamic key families below, several of
which are live runtime lookups.

A key counts as REFERENCED if any of the following hold (conservative — 宁少
算, avoid false deletions):

  1. the key string appears as a plain substring of any scanned source file.
     Substring containment on the whole file text, deliberately NOT a
     quoted-literal extraction: naive quote-pairing regexes mis-pair adjacent
     empty strings (`${x ?? ""}` followed by t("key") on one line) and drop
     real references — #1630 tripped this on OpsReportView.tsx
     (t("ops.pkgs.unknownTitle") inside a template-literal className line).
  2. the key starts with a dynamic prefix — a template literal like
     t(`ops.col.${k}`) yields prefix "ops.col.", or a string concatenation
     like t("sources.eval." + verdict) yields prefix "sources.eval.".
     Every key under a seen prefix is presumed used (variable-suffix lookups).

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
  Additionally ops.note.breaker.* is a词汇表 contract: its key set is pinned
  to BREAKER_COUNTED_CODES ∪ {"ok"} by frontend/src/__tests__/ops_vocab.test.ts
  (T3 词表名单一致性, design §2.4) — do not delete without amending that test.

Scanned roots: frontend/src (including tests — deleting a key a test asserts
on would break the suite), frontend/index.html, backend/ipdb, backend/main.py,
ops/src, ops/e2e, scripts/ — anything that might build or consume a key string
(backend 下发 strings, ops scripts).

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
# ops.note.breaker.*: 零代码引用但是词汇表契约键 — key set pinned to
# BREAKER_COUNTED_CODES ∪ {"ok"} by frontend/src/__tests__/ops_vocab.test.ts
# (T3 词表名单一致性, design §2.4); deleting them would require amending that
# owner-approved contract, so they are exempted here (#1630, 宁少删).
ALLOWLIST_PREFIXES = ("ops.note.breaker.",)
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
    for root in SCAN_ROOTS:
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
            yield p


def collect_usage() -> tuple[str, set[str]]:
    """Returns (concatenated source text, dynamic prefixes seen)."""
    chunks: list[str] = []
    prefixes: set[str] = set()
    for p in scan_files():
        text = p.read_text(encoding="utf-8", errors="replace")
        chunks.append(text)
        for tl in re.findall(r"`([^`]*)`", text):
            if "${" in tl:
                prefixes.add(tl.split("${", 1)[0])
        # string-concatenation prefixes: "a.b." + variable
        for _q, pre in re.findall(r"(['\"])([\w./\-]+)\1\s*\+", text):
            if pre.endswith("."):
                prefixes.add(pre)
    return "\n".join(chunks), prefixes


def main() -> int:
    keys = load_keys()
    blob, prefixes = collect_usage()
    dead = []
    for k in sorted(keys):
        if k in blob:
            continue
        if any(k.startswith(p) for p in prefixes if p):
            continue
        if any(k.startswith(p) for p in ALLOWLIST_PREFIXES):
            continue
        dead.append(k)
    if dead:
        print(f"locale dead keys: {len(dead)}")
        for k in dead:
            print(f"  {k}")
        return 1
    print(f"ok: {len(keys)} locale keys, all referenced")
    return 0


if __name__ == "__main__":
    sys.exit(main())
