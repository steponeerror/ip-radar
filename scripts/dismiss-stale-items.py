#!/usr/bin/env python3
"""一次性迁移:陈旧运营条目批量忽略(#741;design #739 §6)。

对象 = status==active ∧ action==retry_download ∧ 距产条 >7 天的条目(防把
刚产的也批量忽略);动作 = POST /api/ops/items/{id}/review
{"verdict":"ignore","reason":"改由调度器 + 通知中心覆盖"}(ignore 分支落
判例 overruled + dismissed——正是所有者裁的「标忽略」,判例留痕,证据不灭失)。

不开新后端入口:走既有 review API,要管理员 Bearer(--token 或环境变量
IP_RADAR_ADMIN_TOKEN)。dry-run 缺省打清单不动作;--apply 真发。

用法:
  python scripts/dismiss-stale-items.py --base http://127.0.0.1:8000 \
      --token <管理员 Bearer>            # dry-run 清单
  ... --apply                            # 真打
"""
import argparse
import json
import sys
import time
import urllib.error
import urllib.request

REASON = "改由调度器 + 通知中心覆盖"
AGE_S = 7 * 86400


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


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__,
                                 formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--base", default="http://127.0.0.1:8000")
    ap.add_argument("--token", default=None,
                    help="管理员 Bearer(缺省读 IP_RADAR_ADMIN_TOKEN)")
    ap.add_argument("--apply", action="store_true",
                    help="真发(缺省 dry-run 只打清单)")
    args = ap.parse_args()
    token = args.token or ""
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
    stale = [it for it in items
             if it.get("status") == "active"
             and it.get("action") == "retry_download"
             and now - float(it.get("created_at") or 0) > AGE_S]
    print(f"active 条目 {len(items)} 条;命中(>7 天 retry_download)"
          f" {len(stale)} 条:{'APPLY' if args.apply else 'DRY-RUN(不动作)'}")
    failed = 0
    for it in stale:
        label = f"{it['id']} {it.get('source')}({it.get('error_signature')})"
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
