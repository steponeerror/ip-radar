"""Post-deploy / post-rollback smoke check for #1866 e.

Checks EVIDENCE, not status codes: when rolling back to the pre-1866 image,
the old code reads new-format key stores without error but treats every row
as a bad row (ADR 0031「上线与回滚」第 1 点), and reads new-format IP
families only after per-source exception swallow — every query still answers
HTTP 200. Only looking at the status code misses "key queries all empty",
which is exactly the failure mode of forgetting to drop the .ptr files
(rollback negative rehearsal, F6). Which side goes empty depends on the
rollback target: rolling back to an image that already contains T1866-b
leaves IP queries empty while keyed queries stay intact (E-1 measured on
d096b7b6c), and the pre-b target (7798d8e9) is the other way round — so
both sides are checked and any single [FAIL] means the rollback is
incomplete. The three key families each contribute one
key because key-store format 2 treats the three families uniformly, but the
three sources' stores are rebuilt separately — one empty store must be
visible.

HTTP mode is read-only. The in-process mode DOES touch the data dir:
Source.load() runs cleanup_stale first (_sources/_lmdb.py), which deletes
`<base>.<epoch>.new.<pid>` staging dirs and non-active epoch dirs — it can
remove another process's in-flight rebuild staging. Only run in-process
mode when sources_needing_rebuild() is empty and no rebuild is running
(review-1959 P1-1).

Two modes:
- in-process (default): --data-dir DIR (default $IP_RADAR_DATA_DIR) —
  loads the registry and queries it directly (used inside the new image's
  container);
- HTTP: --base-url URL [--header 'Name: value' ...] — talks to a running
  backend (used through Caddy for the demo site, and after a rollback when
  the old image no longer ships this script; the runbook pins the keys).

Exit 0 = every check found evidence, 1 = at least one check failed.
"""
import argparse
import json
import os
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

# 进程内模式按名字点名的四个 IP 族源(#1866 e 任务书 §3.1):少一个源
# (没启用)按「该源不计」处理,四个里至少 3 个有证据才算过。
# iptoasn 已从注册表移除,替身是 sapics_origin_asn(该文件类注释写明)。
IP_SOURCE_NAMES = ("ipinfo_lite", "sapics_origin_asn", "dbip_city",
                   "geolite_city")

# 三类键各取一个源:域名 / URL / 文件哈希(源名以 _registry 现名为准)。
KEY_SOURCES = (
    ("domain", "phishing_database"),
    ("url", "urlhaus"),
    ("hash", "malwarebazaar"),
)


def _evidence_count(payload: dict) -> int:
    cls = payload.get("classifications") or {}
    attrs = payload.get("attributes") or {}
    n = len(cls)
    for v in attrs.values():
        n += len(v)
    return n


def _fmt_key(key: str) -> str:
    if len(key) > 40:
        return key[:37] + "…"
    return key


# ── 进程内模式 ──────────────────────────────────────────────

def _check_ip_in_process(registry, ip: str) -> tuple[bool, str]:
    by_name = {s.name: s for s in registry.enabled_sources()}
    counted, hit = 0, 0
    missing, silent = [], []
    for name in IP_SOURCE_NAMES:
        src = by_name.get(name)
        if src is None:
            missing.append(name)
            continue
        counted += 1
        try:
            src.load()
            raw = src.query(ip)
        except Exception as e:  # 单源读不出 = 该源缺席,不炸整个检查
            raw = None
            print(f"  note: {name} query raised: {type(e).__name__}: {e}")
        if raw:
            hit += 1
        else:
            silent.append(name)
    for name in missing:
        print(f"  note: {name} 未启用,该源不计")
    if counted == 0:
        return False, "IP 无源:点名四个源一个都没启用"
    # 哪一族没证据要点名(review-1959-r2 N-8):3/4 过线时健康数据已
    # 占掉一格余量,操作者得知道是哪一族空的。
    absent = ",".join(missing + silent)
    detail_absent = f"(缺席: {absent})" if absent else ""
    if hit >= 3:
        return True, f"ok({hit}/{counted} 源有证据{detail_absent})"
    return False, (f"IP 无源:只有 {hit}/{counted} 个源返回证据"
                   f"{detail_absent}")


def _pick_key_source(registry, key_type: str, preferred: str,
                     scan_keys) -> tuple[object | None, str | None]:
    """首选源没有键库(扫不出键)时,换同类里键数最多的那个。

    scan_keys 的入参是键库 base Path(源对象经 keys_base 属性换算;
    review-1959 P0-1:scan_canonical_keys 要 Path,传源对象必抛
    AttributeError)。"""
    by_name = {s.name: s for s in registry.enabled_sources()}
    src = by_name.get(preferred)
    if src is not None and getattr(src, "has_keys", False):
        try:
            if scan_keys(src.keys_base):
                return src, None
        except Exception as e:
            print(f"  note: {preferred} 扫键库抛了异常 "
                  f"{type(e).__name__}: {e} — 换同类里键数最多的源")
            src = None
        else:
            print(f"  note: {preferred} 在数据目录里没有键库,"
                  f"换同类里键数最多的源")
    best, best_n = None, -1
    saw_typed = False
    for cand in registry.enabled_sources():
        if not getattr(cand, "has_keys", False):
            continue
        if key_type not in tuple(getattr(cand, "key_types", ()) or ()):
            continue
        saw_typed = True
        try:
            n = len(scan_keys(cand.keys_base))
        except Exception as e:
            # 候选循环不再静默吞异常(review-1959-r2 N-6):打 note 留痕
            # 后该源不计,别让「库读不出」伪装成「库里没键」。
            print(f"  note: {cand.name} 扫键库抛了异常 "
                  f"{type(e).__name__}: {e} — 该源不计")
            n = -1
        if n > best_n:
            best, best_n = cand, n
    # 两种落空分开说(N-6):没有带该型的启用源 vs 有但键库扫不出键。
    if not saw_typed or best is None:
        return None, f"没有启用带 {key_type} 型键的源"
    if best_n <= 0:
        return None, (f"按键查询({key_type}):带该型键的源键库"
                      "都扫不出键")
    return best, None


def _run_in_process(args, registry, scan_keys) -> tuple[list, int, int]:
    checks: list[dict] = []
    failed = 0
    for ip in args.ip:
        try:
            ok, detail = _check_ip_in_process(registry, ip)
        except Exception as e:
            ok, detail = False, f"IP 检查异常 {type(e).__name__}: {e}"
        tag = "ok" if ok else "FAIL"
        print(f"[{tag}] IP {ip}: {detail}")
        checks.append({"kind": "ip", "target": ip, "ok": ok,
                       "detail": detail})
        failed += 0 if ok else 1
    for key_type, preferred in KEY_SOURCES:
        try:
            src, err = _pick_key_source(registry, key_type, preferred,
                                        scan_keys)
            if src is None:
                ok, detail = False, err
            else:
                # 挑一个过了 recognize 且键型对得上的键(review-1959
                # P3-3:字典序最小键可能是路径串等 recognize 不认的写法,
                # 假 FAIL;review-1959-r2 N-1:urlhaus 是 ("domain",
                # "url") 混合型,不过滤键型会让 url 行查到域名键,
                # 「域名 / URL 各一」名不副实)。
                from ipdb import _keys
                key = None
                for k in sorted(scan_keys(src.keys_base)):
                    rk = _keys.recognize(k)
                    if rk is not None and rk.type == key_type:
                        key = k
                        break
                if key is None:
                    ok = False
                    detail = (f"按键查询({key_type}):"
                              f"键库里没有 {key_type} 型键")
                else:
                    payload = registry.lookup_key(key)
                    n = _evidence_count(payload)
                    if n >= 1:
                        ok = True
                        detail = f"ok(键 {_fmt_key(key)},{n} 条证据)"
                    else:
                        ok = False
                        detail = (f"按键查询({key_type})键 "
                                  f"{_fmt_key(key)}:0 条证据")
        except Exception as e:
            ok = False
            detail = f"按键查询({key_type})异常 {type(e).__name__}: {e}"
        tag = "ok" if ok else "FAIL"
        print(f"[{tag}] {key_type}: {detail}")
        checks.append({"kind": "key", "target": key_type, "ok": ok,
                       "detail": detail})
        failed += 0 if ok else 1
    return checks, failed, len(args.ip) + len(KEY_SOURCES)


# ── HTTP 模式 ───────────────────────────────────────────────

def _http_get(url: str, headers: dict, timeout: float):
    from urllib.request import Request, urlopen
    req = Request(url, headers=headers)
    try:
        resp = urlopen(req, timeout=timeout)
        return resp.status, dict(resp.headers), json.loads(resp.read())
    except Exception as e:
        status = getattr(e, "code", None)
        hdrs = getattr(e, "headers", None)
        if status is not None:
            try:
                body = json.loads(e.read())
            except Exception:
                body = {}
            return status, dict(hdrs or {}), body
        raise


def _warming(headers: dict, body: dict | None = None) -> bool:
    # review-1959 P2-1:dict(resp.headers) 丢了 HTTPMessage 的大小写
    # 不敏感,经 Caddy 头名可能规范化成 X-Ipradar-Reason;改走
    # resp.headers.get(大小写不敏感),并加响应体 error.code 兜底。
    if any(v == "warming"
           for k, v in headers.items() if k.lower() == "x-ipradar-reason"):
        return True
    if isinstance(body, dict):
        err = body.get("error") or body.get("detail")
        if isinstance(err, dict) and err.get("code") == "warming":
            return True
    return False


def _field_ok(field) -> bool:
    if not isinstance(field, dict):
        return False
    return bool(field.get("value")) and len(field.get("sources") or []) >= 1


def _fetch_ok(url: str, headers: dict, timeout) \
        -> tuple[bool, dict, dict | None, str]:
    """请求 → warming 判定 → 状态码判定(review-1959-r2 N-9:从
    _check_ip_http / _check_key_http 抽出的共用段,两处只留各自的
    证据判法)。返回 (是否过, 头, 体, 失败文案)。"""
    status, hdrs, body = _http_get(url, headers, timeout)
    if status == 503 and _warming(hdrs, body):
        return False, hdrs, body, "查询门未开(warming)"
    if status != 200:
        return False, hdrs, body, f"HTTP {status}(预期 200)"
    return True, hdrs, body, ""


def _check_ip_http(url: str, headers: dict, ip: str, timeout) \
        -> tuple[bool, str]:
    try:
        ok, _hdrs, body, detail = _fetch_ok(
            f"{url}/api/lookup/{ip}", headers, timeout)
    except Exception as e:
        return False, f"IP 请求异常 {type(e).__name__}: {e}"
    if not ok:
        return False, detail
    bad = [name for name in ("ip_range", "asn", "country")
           if not _field_ok(body.get(name))]
    if bad:
        return False, f"IP 证据缺失字段: {','.join(bad)}"
    return True, "ok(ip_range/asn/country 三条都有源)"


def _check_key_http(url: str, headers: dict, key: str, key_type: str,
                    timeout) -> tuple[bool, str]:
    # GET /api/lookup 新旧代码都只读 q(review-1959 P0-2;旧代码另有
    # type 参数但缺省即 domain,key_type 只留在输出文案里)。
    from urllib.parse import urlencode
    qs = urlencode({"q": key})
    try:
        ok, _hdrs, body, detail = _fetch_ok(
            f"{url}/api/lookup?{qs}", headers, timeout)
    except Exception as e:
        return False, f"按键请求异常 {type(e).__name__}: {e}"
    if not ok:
        return False, detail
    result = body.get("result") or {}
    n = _evidence_count(result)
    if n >= 1:
        return True, f"ok(键 {_fmt_key(key)},{n} 条证据)"
    return False, f"按键查询({key_type})键 {_fmt_key(key)}:0 条证据"


def _run_http(args) -> tuple[list, int, int]:
    headers = {}
    for h in args.header or ():
        name, _, value = h.partition(":")
        headers[name.strip()] = value.strip()
    checks: list[dict] = []
    failed = 0
    for ip in args.ip:
        ok, detail = _check_ip_http(args.base_url, headers, ip,
                                    args.timeout)
        tag = "ok" if ok else "FAIL"
        print(f"[{tag}] IP {ip}: {detail}")
        checks.append({"kind": "ip", "target": ip, "ok": ok,
                       "detail": detail})
        failed += 0 if ok else 1
    http_keys = (("domain", args.domain), ("url", args.url),
                 ("hash", args.hash))
    for key_type, key in http_keys:
        if not key:
            ok = False
            detail = f"按键查询({key_type}):未给 --{key_type} 键"
        else:
            ok, detail = _check_key_http(args.base_url, headers, key,
                                         key_type, args.timeout)
        tag = "ok" if ok else "FAIL"
        print(f"[{tag}] {key_type}: {detail}")
        checks.append({"kind": "key", "target": key_type, "ok": ok,
                       "detail": detail})
        failed += 0 if ok else 1
    return checks, failed, len(args.ip) + len(http_keys)


def main(argv: list[str] | None = None, *, registry=None,
         scan_keys=None) -> int:
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("--data-dir", default=None,
                   help="进程内模式:数据目录(缺省 $IP_RADAR_DATA_DIR)")
    p.add_argument("--base-url", default=None, help="HTTP 模式:后端地址")
    p.add_argument("--header", action="append", default=[],
                   help="HTTP 模式附加请求头,可重复,'名: 值'")
    p.add_argument("--ip", action="append", default=None,
                   help="要检查的 IP,可重复(缺省 8.8.8.8 与 "
                        "2001:4860:4860::8888)")
    p.add_argument("--domain", default=None, help="HTTP 模式:域名键")
    p.add_argument("--url", default=None, help="HTTP 模式:URL 键")
    p.add_argument("--hash", default=None, help="HTTP 模式:文件哈希键")
    p.add_argument("--timeout", type=float, default=30.0,
                   help="HTTP 请求超时秒数")
    p.add_argument("--json", action="store_true",
                   help="末尾另出一行机器可读 JSON")
    args = p.parse_args(argv)

    if args.ip is None:
        args.ip = ["8.8.8.8", "2001:4860:4860::8888"]
    if args.base_url:
        checks, failed, total = _run_http(args)
    else:
        data_dir = args.data_dir or os.environ.get("IP_RADAR_DATA_DIR")
        if not data_dir:
            print("[FAIL] 未给 --data-dir 也未设 IP_RADAR_DATA_DIR")
            print("smoke: FAIL (1/1)")
            return 1
        # registry / scan_keys 走关键字 seams(#557:测试注假件不 patch
        # 私名);注入时不动进程环境,避免污染同进程的真注册表用例。
        if registry is None or scan_keys is None:
            os.environ["IP_RADAR_DATA_DIR"] = data_dir
            from ipdb import _registry as reg
            from ipdb import _strkeys
            registry = registry if registry is not None else reg
            scan_keys = (scan_keys if scan_keys is not None
                         else _strkeys.scan_canonical_keys)
        checks, failed, total = _run_in_process(args, registry, scan_keys)
    if failed == 0:
        print("smoke: PASS")
    else:
        print(f"smoke: FAIL ({failed}/{total})")
    if args.json:
        print(json.dumps({"failed": failed, "total": total,
                          "checks": checks}, ensure_ascii=False))
    return 0 if failed == 0 else 1


if __name__ == "__main__":
    sys.exit(main())
