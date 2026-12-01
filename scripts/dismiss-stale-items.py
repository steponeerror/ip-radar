#!/usr/bin/env python3
"""一次性迁移:陈旧运营条目批量忽略(#741;design #739 §6)。

对象 = status==active ∧ action==retry_download ∧ 距产条 >7 天的条目(防把
刚产的也批量忽略);动作 = POST /api/ops/items/{id}/review
{"verdict":"ignore","reason":"改由调度器 + 通知中心覆盖"}(ignore 分支落
判例 overruled + dismissed——正是所有者裁的「标忽略」,判例留痕,证据不灭失)。

年龄真源(P1-5 修批):条目十字段没有 created_at;id 前缀 = 产条日期
(YYYY-MM-DD-item-…,_ops_items._ITEM_FILENAME_RE 同形),取 id[:10] 解析,
缺/坏形回退 modified(ISO 字符串)。修批前的 created_at 过滤恒真
(键不存在),等价无差别 dismiss——本版修掉。

不开新后端入口:走既有 review API,要管理员 Bearer(--token 或环境变量
IP_RADAR_ADMIN_TOKEN)。dry-run 缺省打清单不动作(附将被忽略的条数与
最老/最新产条日期);--apply 真发。

用法:
  python scripts/dismiss-stale-items.py --base http://127.0.0.1:8000 \
      [--token <管理员 Bearer>]        # dry-run 清单(缺 token 读环境变量)
  ... --apply                            # 真打
"""
import argparse
import json
import os
import sys
import time
import urllib.error
import urllib.request
from datetime import datetime, timezone

REASON = "改由调度器 + 通知中心覆盖"
AGE_S = 7 * 86400


def _age_s(it: dict, now: float) -> float | None:
    """条目年龄秒;产条日期不可解析 → None(不选,宁少算)。"""
    raw = (it.get("id") or "")[:10]
    try:
        born = datetime.strptime(raw, "%Y-%m-%d").replace(tzinfo=timezone.utc)
    except ValueError:
        try:
            born = datetime.fromisoformat(str(it.get("modified")))
        except (TypeError, ValueError):
            return None
    return now - born.timestamp()


def _select_stale(items: list, now: float) -> tuple[list, list]:
    """(命中, 被忽略) 二元组:命中 = active ∧ retry_download ∧ 年龄 >7 天;
    其余进被忽略清单(dry-run 报数)。年龄不可解析的条目按被忽略计
    (无证据不动作)。"""
    stale, ignored = [], []
    for it in items:
        if it.get("status") != "active" or it.get("action") != "retry_download":
            ignored.append(it)
            continue
        age = _age_s(it, now)
        if age is None or age <= AGE_S:
            ignored.append(it)
            continue
        stale.append(it)
    return stale, ignored


def _request(base: str, path: str, token: str, payload: dict | None = None) -> tuple[int, dict]:
    req = urllib.request.Request(
        base.rstrip("/") + path,
        data=json.dumps(payload).encode() if payload is not None else None,
        method="POST" if payload is not None else "GET",
        headers={"Authorization": f"Bearer {token}",
                 "Content-Type": "application/json"})
    try:
        with urllib.request.urlopen(req, timeout=30) as resp:
            return resp.status, json.loads(resp.read().decode())
    except urllib.error.HTTPError as e:
        try:
            return e.code, json.loads(e.read().decode())
        except Exception:
            return e.code, {}


def _label(it: dict) -> str:
    """条目标签(P1-5 修批:source/error_signature 在 dedup_key 里,不在顶层)。"""
    dk = it.get("dedup_key") or {}
    return f"{it['id']} {dk.get('source')}({dk.get('error_signature')})"


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__,
                                 formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--base", default="http://127.0.0.1:8000")
    ap.add_argument("--token", default=None,
                    help="管理员 Bearer(缺省读 IP_RADAR_ADMIN_TOKEN)")
    ap.add_argument("--apply", action="store_true",
                    help="真发(缺省 dry-run 只打清单)")
    args = ap.parse_args()
    token = args.token or os.environ.get("IP_RADAR_ADMIN_TOKEN", "")
    if not token:
        print("缺 --token / IP_RADAR_ADMIN_TOKEN(review 面要管理员)",
              file=sys.stderr)
        return 2

    status, body = _request(args.base, "/api/ops/items", token)
    if status != 200:
        print(f"GET /api/ops/items 失败: {status} {body}", file=sys.stderr)
        return 1
    items = body.get("items") or []
    now = time.time()
    stale, ignored = _select_stale(items, now)
    dates = sorted((it.get("id") or "")[:10] for it in stale)
    oldest = dates[0] if dates else "-"
    newest = dates[-1] if dates else "-"
    print(f"active 条目 {len(items)} 条;命中(>7 天 retry_download)"
          f" {len(stale)} 条;将忽略 {len(ignored)} 条"
          f"(含 7 天内/非 retry_download/日期不可解析);"
          f"命中最老 {oldest} 最新 {newest}"
          f":{'APPLY' if args.apply else 'DRY-RUN(不动作)'}")
    failed = 0
    for it in stale:
        label = _label(it)
        if not args.apply:
            print(f"  [dry] {label}")
            continue
        s, r = _request(args.base, f"/api/ops/items/{it['id']}/review", token,
                        {"verdict": "ignore", "reason": REASON})
        if s == 200:
            print(f"  [done] {label} → 判例 {r.get('precedent')}")
        else:
            failed += 1
            print(f"  [FAIL {s}] {label}: {r}", file=sys.stderr)
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main())
