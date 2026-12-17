#!/usr/bin/env python3
"""#1224 第二刀:蜜罐观测 → OTX pulse(真发缺省关,dry-run 缺省开)。

任务书 docs/reports/2026-12-17-batch3/brief-1224-second-cut.md;八条口径
按所有者 2026-12-18 00:20 裁决以推荐值写死(数值都是有名字的常量)。

四个词(任务书开头,全文照此用):
  dry-run  只把将要发出的请求体存盘给人看,零网络调用。
  宁少算   拿不准的不发,同一份证据只算一次。
  pulse    OTX 上一只情报包,本票指标只有攻击源 IP。
  台账     sent-ledger.jsonl,唯一能回答「我们发过什么」的文件。

一轮(run_round)顺序(任务书 6 节第 6 步):查输入 → 清理上一轮
unknown(仅 --send)→ 删到期 pulse(仅 --send)→ 挑指标 → 上限闸 →
无新指标即停 → 三道闸(仅 --send)→ 写清单 → 发 → 读回对账。

红线:出口不发待查名单,发的是自家蜜罐第一手观测;键只有 IP;每次
外发留台账;OTX 上 30 天自动删。ADR 0029 另由设计代理起草。
"""
from __future__ import annotations

import argparse
import hashlib
import ipaddress
import json
import os
import re
import sys
import time
import urllib.error
import urllib.parse
import urllib.request
from datetime import datetime, timedelta, timezone
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
import threatfox_share as ts  # noqa: E402  (复用取数/排除/台账单源)

# ── 裁决常量(所有者 2026-12-18 00:20,八条全按推荐值写死)────────
MIN_EVENTS_INTERACTION = 5        # 第 3 条:中档事件数门槛 >= 5
DELETE_AFTER_DAYS = 30            # 第 4 条口径配套:OTX 上 30 天自动删
MAX_INDICATORS_PER_PULSE = 200    # 第 6 条:单轮上限,超过拒发
CDN_FRESH_DAYS = 7                # 第 7 条:真发时 CDN 段文件 7 天内更新
# 第 1 条:恶意载荷按蜜罐自己的判定(event.kind == alert 且 tags 含此标签)
HIGH_TIER_TAG = "exploit.code_in_request"

PLATFORM = "otx"
OTX_BASE = "https://otx.alienvault.com/api/v1"
HTTP_TIMEOUT_SECONDS = 30
PULSE_TAGS = ["honeypot", "ipradar"]
PULSE_PUBLIC = True               # 任务书 6 节第 5 步:公开 pulse
LEDGER_ACTIONS = {"dry-run", "sent", "deleted", "deleted_automatic",
                  "reconciled"}

# 网络只经这一处;测试把它整个换掉,并把 _urlopen 换成一调用就抛错的桩,
# 谁不小心发了真请求测试就红(任务书 6 节第 10 步)。
_urlopen = urllib.request.urlopen


class OTXNetworkError(RuntimeError):
    """超时 / 5xx / 连接失败:建不建成未知 → 本轮 unknown,不重试。"""


def http_request(method: str, url: str, api_key: str | None,
                 body: dict | None = None,
                 timeout: int = HTTP_TIMEOUT_SECONDS) -> tuple[int, object,
                                                                str]:
    """唯一网络函数:发一个 OTX 请求,返回 (状态码, 解析后 JSON 或 None,
    截短后的响应体)。网络层异常抛 OTXNetworkError。key 只进请求头,
    不进任何返回值。"""
    data = json.dumps(body).encode("utf-8") if body is not None else None
    req = urllib.request.Request(url, data=data, method=method)
    req.add_header("X-OTX-API-KEY", api_key or "")
    if data is not None:
        req.add_header("Content-Type", "application/json")
    try:
        with _urlopen(req, timeout=timeout) as resp:
            status = resp.status
            raw = resp.read().decode("utf-8", "replace")
    except urllib.error.HTTPError as e:
        # urlopen 对所有非 2xx 抛 HTTPError(P1-1,#1314 评审):状态码与
        # 响应体原样带回,429 重试 / 4xx 拒绝 / 404 already_gone 才走得到
        status = e.code
        try:
            raw = e.read().decode("utf-8", "replace")
        except Exception:
            raw = ""
    except Exception as e:  # URLError / TimeoutError / socket.timeout
        raise OTXNetworkError(f"{method} {url} failed: "
                              f"{e.__class__.__name__}") from e
    parsed = None
    try:
        parsed = json.loads(raw)
    except ValueError:
        pass
    return status, parsed, raw[:500]


# ── 挑指标(两档 + 排除 + 台账去重)────────────────────────────

def select_indicators(rows: list[dict], techniques: dict[str, dict],
                      payload_events: list[dict], ledger: list[dict],
                      curated: frozenset, cdn_nets: list) -> tuple[
                      list[dict], dict[str, int]]:
    """返回 (本轮新 IP 的指标描述列表, 各阶段计数)。

    两档(任务书 6 节第 3 步,裁决第 1/2/3 条):
      高档 payload     事件里 kind==alert 且 tags 含 exploit.code_in_request
                       的源 IP(按蜜罐自己的判定);
      中档 interaction 聚合件 techniques 的 cves 非空且
                       total_events >= MIN_EVENTS_INTERACTION 的 IP;
      同 IP 两档命中只出一条,档位记高档(裁决第 1 条配套)。
    排除面复用 threatfox_share.classify_reject(保留段 / curated / 蜜罐
    本机 / CDN 段),按 IP 计数不按事件计数;台账去重只认 platform==otx
    且 action==sent 的行(dry-run 行不拦)。"""
    stats: dict[str, int] = {
        "high_tier": 0, "mid_tier": 0, "both_tiers": 0,
        "rejected_reserved": 0, "rejected_curated_infra": 0,
        "rejected_honeypot_self": 0, "rejected_cdn_range": 0,
        "rejected_sent_dedup": 0, "new_ips": 0,
    }
    high = {ev["ip"] for ev in payload_events
            if ev["kind"] == "alert" and HIGH_TIER_TAG in ev["tags"]}
    mid = {r["ip"] for r in rows
           if int(r["total_events"]) >= MIN_EVENTS_INTERACTION
           and techniques.get(r["ip"], {}).get("cves")}
    stats["high_tier"], stats["mid_tier"] = len(high), len(mid)
    stats["both_tiers"] = len(high & mid)
    candidates = sorted(high | mid)
    by_ip = {r["ip"]: r for r in rows}
    tier_of = {ip: ("payload" if ip in high else "interaction")
               for ip in candidates}
    rejected: dict[str, str] = {}
    kept: list[dict] = []
    for ip in candidates:
        reason = ts.classify_reject(ip, curated, cdn_nets)
        if reason:
            stats[f"rejected_{reason}"] += 1
            rejected[ip] = reason
            continue
        if any(e.get("platform") == PLATFORM and e.get("ioc") == ip
               and e.get("action") == "sent" for e in ledger):
            stats["rejected_sent_dedup"] += 1
            continue
        kept.append(ip)
    stats["new_ips"] = len(kept)
    indicators = [build_indicator(ip, tier_of[ip], by_ip.get(ip),
                                  techniques.get(ip, {}).get("cves", []),
                                  payload_events) for ip in kept]
    return indicators, stats


def build_indicator(ip: str, tier: str, row: dict | None, cves: list[str],
                    payload_events: list[dict]) -> dict:
    """一个 IP → OTX indicator 对象。description 白名单字段:tier /
    port / cves / events / first_seen / last_seen(任务书 6 节第 5 步;
    载荷哈希、URL、样本路径一律不进请求体)。port 只在高档事件里有;
    cves 只来自中档(techniques 提取,高档不重复数 —— 宁少算)。"""
    parts = [f"tier={tier}"]
    if tier == "payload":
        ports = sorted({ev["port"] for ev in payload_events
                        if ev["ip"] == ip and ev["port"] is not None})
        if ports:
            parts.append(f"port={','.join(str(p) for p in ports)}")
    if row is not None:
        if cves:
            parts.append(f"cves={','.join(cves)}")
        parts.append(f"events={row['total_events']}")
        parts.append(f"first_seen={row['first_seen']}")
        parts.append(f"last_seen={row['last_seen']}")
    version = ipaddress.ip_address(ip).version
    return {"type": "IPv6" if version == 6 else "IPv4", "indicator": ip,
            "description": "; ".join(parts)}


# ── pulse 请求体(顶层键只许五个,白名单)─────────────────────

def pulse_name(aggregate_date: str) -> str:
    return f"ipradar-honeypot-{aggregate_date}"


def build_pulse_body(name: str, indicators: list[dict],
                     high: int, mid: int) -> dict:
    """POST /pulses/create 的请求体;顶层键正好五个(任务书 6 节第 5 步;
    不发 references,不发 TLP 字段 —— API 认不认没测过,等演练记录)。"""
    return {
        "name": name,
        "public": PULSE_PUBLIC,
        "tags": list(PULSE_TAGS),
        "description": (
            "Attack source IPs observed by our own honeypot "
            "(first-party observations, IP keys only). "
            f"payload-tier: {high}; interaction-tier: {mid}."),
        "indicators": indicators,
    }


# ── 台账与轮次账本 ────────────────────────────────────────────

def ledger_row(now: datetime, ioc: str, fingerprint: str, action: str,
               response_id: str | None, round_id: str) -> dict:
    return {"ts": now.isoformat(), "platform": PLATFORM, "ioc": ioc,
            "fingerprint": fingerprint, "action": action,
            "response_id": response_id, "round_id": round_id}


def append_ledger(path: Path, rows: list[dict]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    with path.open("a", encoding="utf-8") as f:
        for r in rows:
            f.write(json.dumps(r, ensure_ascii=False) + "\n")


def load_rounds(path: Path) -> list[dict]:
    if not path.exists():
        return []
    out = []
    for lineno, line in enumerate(
            path.read_text(encoding="utf-8").splitlines(), 1):
        if not line.strip():
            continue
        try:
            out.append(json.loads(line))
        except ValueError as e:
            raise ts.ShareError(f"{path.name}:{lineno}: bad rounds line: {e}")
    return out


def save_rounds(path: Path, rounds: list[dict]) -> None:
    # 原子写(P2-8,#1314 评审;哲学第 1 条):写临时文件再改名,写到
    # 一半被杀不会留下坏 rounds.jsonl 卡死后续每轮
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.with_suffix(".jsonl.tmp")
    with tmp.open("w", encoding="utf-8") as f:
        for r in rounds:
            f.write(json.dumps(r, ensure_ascii=False) + "\n")
    os.replace(tmp, path)


def sha256_file(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


# ── OTX 操作(发送 / 读回 / 删除 / 搜索)─────────────────────

def create_pulse(body: dict, api_key: str, http=http_request,
                 sleep_fn=time.sleep) -> tuple[str, int | None]:
    """POST /pulses/create,任务书 6 节第 7 步四类结果:
    返回 ("sent", pulse_id) / ("rejected", None) / ("unknown", None)。
    429 等待 30/120 秒重试(确定没被处理才重试);超时 / 5xx / 2xx 读不出
    id 一律 unknown 不重试(建超时后再建可能多出重复的公开 pulse)。"""
    delays = (30, 120)
    for attempt, wait in enumerate((0,) + delays):
        if wait:
            sleep_fn(wait)
        try:
            status, parsed, _ = http(
                "POST", f"{OTX_BASE}/pulses/create", api_key, body)
        except OTXNetworkError:
            return "unknown", None
        if status == 429:
            if attempt < len(delays):
                continue
            return "unknown", None  # 429 三次后仍不确定是否入库
        if 200 <= status < 300 and isinstance(parsed, dict) and parsed.get("id"):
            return "sent", str(parsed["id"])
        if 200 <= status < 300:
            return "unknown", None
        if 400 <= status < 500:
            return "rejected", None
        return "unknown", None  # 5xx
    return "unknown", None


def read_pulse_indicators(pulse_id: str, api_key: str,
                          http=http_request) -> list[dict]:
    """读回一只 pulse 的全部指标:先 GET /pulses/{id};若响应提示指标没
    给全(more_indicators 为真,或 indicator_count 大于已取数),再用
    /pulses/{id}/indicators 分页取全(字段名以演练记录为准,这里两形态
    都兼容)。失败抛 OTXNetworkError。"""
    status, detail, _ = http(
        "GET", f"{OTX_BASE}/pulses/{pulse_id}", api_key)
    if not (200 <= status < 300):
        raise OTXNetworkError(f"GET pulse {pulse_id}: HTTP {status}")
    items = list((detail or {}).get("indicators") or [])
    count = (detail or {}).get("indicator_count")
    more = (detail or {}).get("more_indicators")
    if more or (isinstance(count, int) and count > len(items)):
        offset = 0
        seen: list[dict] = []
        # 页数封顶(P2-1,#1314 评审):有 indicator_count 用它的页数 + 2,
        # 没有就 20 页 —— 上游不认 offset 时不会无限连发 GET
        max_pages = (count // 100 + 2) if isinstance(count, int) else 20
        pages = 0
        while pages < max_pages:
            pages += 1
            s2, page, _ = http(
                "GET", f"{OTX_BASE}/pulses/{pulse_id}/indicators"
                       f"?limit=100&offset={offset}", api_key)
            if not (200 <= s2 < 300):
                raise OTXNetworkError(
                    f"GET pulse {pulse_id} indicators: HTTP {s2}")
            batch = (page or {}).get("results") or []
            seen.extend(batch)
            if len(batch) < 100:
                break
            if isinstance(count, int) and len(seen) >= count:
                break
            offset += 100
        return seen
    return items


def delete_pulse(pulse_id: str, api_key: str,
                 http=http_request) -> tuple[bool, str]:
    """DELETE /pulses/{id};(True, "deleted") 2xx、(True, "already_gone")
    404、(False, "HTTP <n>") 其他。"""
    try:
        status, _, _ = http(
            "DELETE", f"{OTX_BASE}/pulses/{pulse_id}", api_key)
    except OTXNetworkError:
        return False, "network_error"
    if 200 <= status < 300:
        return True, "deleted"
    if status == 404:
        return True, "already_gone"
    return False, f"HTTP {status}"


def find_pulse_by_name(name: str, api_key: str,
                       http=http_request) -> str | None:
    """GET /search/pulses?q=<完整名字>(调查报告 4.1 实测带 key 可用);
    结果里有名字完全相同的返回其 id,没有返回 None;查询失败抛
    OTXNetworkError(调用方停在这一步,本轮不发)。"""
    q = urllib.parse.quote(name)
    status, parsed, _ = http(
        "GET", f"{OTX_BASE}/search/pulses?q={q}", api_key)
    if not (200 <= status < 300):
        raise OTXNetworkError(f"search pulses: HTTP {status}")
    for hit in (parsed or {}).get("results") or []:
        if hit.get("name") == name and hit.get("id"):
            return str(hit["id"])
    return None


# ── 三道闸(仅 --send;任务书 6 节第 7 步)────────────────────

def check_send_gates(ledger_path: Path, cdn_path: Path, now: datetime,
                     ledger_existed: bool | None = None) -> None:
    """真发三道闸:台账文件必须在(dry-run 阶段就会写,不在说明丢了,
    丢了会重发);CDN 段文件必须在、非空、修改时间在 CDN_FRESH_DAYS 内。
    ledger_existed = 进 run_round 时的台账状态(P2-5,#1314 评审:本轮
    搜索认领会当场建台账,不能用 exists() 现查)。违反抛 ShareError
    (拒发,只出清单)。dry-run 不查。"""
    if not (ledger_path.exists()
            if ledger_existed is None else ledger_existed):
        raise ts.ShareError(
            f"send gate: ledger missing at {ledger_path} — 丢台账会重发,"
            f"先补账再开真发")
    try:
        st = cdn_path.stat()
        mtime = datetime.fromtimestamp(st.st_mtime, tz=timezone.utc)
        size = st.st_size
    except OSError as e:
        raise ts.ShareError(
            f"send gate: cdn ranges file unreadable: {cdn_path}: {e}") \
            from e
    age = now - mtime
    if size == 0:
        raise ts.ShareError(f"send gate: cdn ranges file empty: {cdn_path}")
    if age > timedelta(days=CDN_FRESH_DAYS):
        raise ts.ShareError(
            f"send gate: cdn ranges file stale (mtime {mtime.isoformat()}, "
            f"older than {CDN_FRESH_DAYS} days): {cdn_path}")


# ── 一轮(任务书 6 节第 6 步顺序)────────────────────────────

def run_round(aggregate_dir: Path, php2shell_events: Path, state_dir: Path,
              cdn_ranges_path: Path, send: bool = False,
              api_key: str | None = None, now: datetime | None = None,
              sleep_fn=time.sleep, http=http_request) -> dict:
    """一轮:返回轮次账本行(rounds.jsonl 一行)。dry-run 模式零网络
    调用(A4 验收)。退出码由 main 按 outcome 决定。"""
    if now is None:
        now = datetime.now(timezone.utc)
    aggregate_dir, php2shell_events = (
        Path(aggregate_dir), Path(php2shell_events))
    state_dir, cdn_ranges_path = Path(state_dir), Path(cdn_ranges_path)
    ledger_path = state_dir / "sent-ledger.jsonl"
    rounds_path = state_dir / "rounds.jsonl"
    # 台账闸用进轮时的状态(P2-5,#1314 评审):本轮搜索认领会当场建台账,
    # 不能算「台账在」
    ledger_existed = ledger_path.exists()
    round_id = now.astimezone(timezone.utc).strftime("%Y%m%dT%H%M%SZ")

    # 1. 查输入:两件都在;最新聚合件日期 == 运行日(宿主本地日期;
    #    聚合 cron 在 03:20 Europe/Berlin,文件名日期按宿主时区)
    if not aggregate_dir.is_dir():
        raise ts.ShareError(f"aggregate dir missing: {aggregate_dir}")
    if not php2shell_events.is_file():
        raise ts.ShareError(
            f"php2shell events file missing: {php2shell_events} — 高档证据"
            f"悄悄消失正是第一刀 3.1 节那种事故,必填即拒跑")
    csv_path = ts.latest_named(aggregate_dir, ts._AGGREGATE_NAME_RE)
    tech_path = ts.latest_named(aggregate_dir, ts._TECHNIQUES_NAME_RE)
    agg_date = ts._AGGREGATE_NAME_RE.match(csv_path.name).group(1)
    host_today = now.astimezone().strftime("%Y-%m-%d")
    name = pulse_name(agg_date)

    rounds = load_rounds(rounds_path)
    round_row: dict = {
        "round_id": round_id, "ts": now.isoformat(),
        "mode": "send" if send else "dry-run",
        "aggregate_csv": csv_path.name,
        "aggregate_sha256": sha256_file(csv_path),
        "events_sha256": sha256_file(php2shell_events),
        "pulse_name": name, "indicators": [], "counts": {},
        "pulse_id": None, "deleted": [], "error": None,
        "outcome": None, "warnings": [],
    }

    def fail(outcome: str, error: str | None = None) -> dict:
        round_row["outcome"] = outcome
        round_row["error"] = error
        rounds.append(round_row)
        save_rounds(rounds_path, rounds)
        return round_row

    if agg_date != host_today:
        return fail("stale_aggregate",
                    f"latest aggregate {agg_date} != run date {host_today} "
                    f"— 聚合没写完或断供,本轮不跑")

    # 2. 清理上一轮的未知结果(仅 --send;dry-run 零网络)
    if send:
        for prev in rounds:
            if prev.get("outcome") != "unknown":
                continue
            try:
                found = find_pulse_by_name(prev["pulse_name"], api_key, http)
            except OTXNetworkError as e:
                return fail("search_failed",
                            f"unknown 轮 {prev['round_id']} 判不了:{e} — "
                            f"停在这一步,本轮不发")
            if found:
                ledger = ts.load_ledger(ledger_path) \
                    if ledger_path.exists() else []
                now2 = datetime.now(timezone.utc)
                append_ledger(ledger_path, [
                    ledger_row(now2, ip,
                               ts.content_fingerprint(
                                   {"ioc": ip, "platform": PLATFORM}),
                               "sent", found, prev["round_id"])
                    for ip in prev.get("indicators", [])
                    if not any(e.get("platform") == PLATFORM
                               and e.get("ioc") == ip
                               and e.get("action") == "sent"
                               for e in ledger)])
                prev["outcome"] = "sent"
                prev["pulse_id"] = found
                prev["note"] = "backfilled from search (previous unknown)"
                save_rounds(rounds_path, rounds)
            # 没找到 = 那只 pulse 没建成,那批 IP 自然回到待发,不改账

    # 3. 删到期的 pulse。挂台账不挂真发标记(ADR 0029 起草时发现的任务
    #    书矛盾,所有者 2026-12-18 裁定):只有台账里记着我们已经发出去的
    #    pulse 才跑删除请求;台账为空(从没真发过的实例)就是零次网络
    #    请求。标记文件只管「能不能发新 pulse」。只从台账找,绝不从 API 列。
    #    只认 platform == otx 的行(P2-6,#1314 评审:台账与第一刀共用)。
    ledger = ts.load_ledger(ledger_path) if ledger_path.exists() else []
    deleted_ids = {e["ioc"] for e in ledger
                   if e.get("platform") == PLATFORM
                   and e.get("action") in ("deleted", "deleted_automatic")
                   and e.get("ioc")}
    # delete_pending(删除失败记的行,P1-2 #1314 评审)不看天数直接重试
    pending_ids = {e["response_id"] for e in ledger
                   if e.get("platform") == PLATFORM
                   and e.get("action") == "delete_pending"
                   and e.get("response_id")}
    first_sent: dict[str, str] = {}
    for e in ledger:
        if (e.get("platform") == PLATFORM and e.get("action") == "sent"
                and e.get("response_id")
                and e["response_id"] not in first_sent
                and e["ts"] < first_sent.get(e["response_id"], "9999")):
            first_sent[e["response_id"]] = e["ts"]
    cutoff = now - timedelta(days=DELETE_AFTER_DAYS)
    expired = {pid for pid, first_ts in first_sent.items()
               if datetime.fromisoformat(first_ts) < cutoff}
    to_delete = sorted((pending_ids | expired) - deleted_ids)
    if to_delete and not api_key:
        return fail("delete_failed",
                    "OTX_API_KEY missing — 台账里有待删 pulse,删除需要"
                    " key")
    for pid in to_delete:
        ok, note = delete_pulse(pid, api_key, http)
        round_row["deleted"].append({"pulse_id": pid, "note": note})
        if ok:
            append_ledger(ledger_path, [ledger_row(
                datetime.now(timezone.utc), pid,
                ts.content_fingerprint(
                    {"pulse": pid, "platform": PLATFORM}),
                "deleted", pid, round_id)])
        else:
            # 失败不写「已删」(P1-2):记 delete_pending,下一轮不看天数
            # 直接重试;每轮每只最多一次请求
            append_ledger(ledger_path, [ledger_row(
                datetime.now(timezone.utc), pid,
                ts.content_fingerprint(
                    {"pulse": pid, "platform": PLATFORM}),
                "delete_pending", pid, round_id)])
            return fail("delete_failed",
                        f"delete pulse {pid}: {note} — 已记 "
                        f"delete_pending,下一轮重试")

    # 4. 挑指标(两档 + 排除 + 台账去重)
    rows = ts.load_aggregate(csv_path)
    techniques = ts.load_techniques(tech_path)
    payload_events = ts.load_php2shell_events(php2shell_events)
    ledger = ts.load_ledger(ledger_path) if ledger_path.exists() else []
    curated = ts.curated_networks()
    if cdn_ranges_path and not Path(cdn_ranges_path).exists():
        # P2-7(#1314 评审):裁决是「dry-run 只告警」,告警落在每轮记录
        round_row["warnings"].append(
            "cdn ranges file missing — 排除面 cdn_range 计 0,真发会被闸拦")
    cdn_nets = (ts.load_cdn_ranges(cdn_ranges_path)
                if cdn_ranges_path and Path(cdn_ranges_path).exists()
                else [])
    indicators, stats = select_indicators(
        rows, techniques, payload_events, ledger, curated, cdn_nets)
    round_row["counts"] = stats
    round_row["indicators"] = [i["indicator"] for i in indicators]
    high = stats["high_tier"]
    mid = stats["mid_tier"] - stats["both_tiers"]
    body = build_pulse_body(name, indicators, high, mid)

    # 5. 一道上限:超过 MAX_INDICATORS_PER_PULSE 拒发(过滤面坏了)
    if len(indicators) > MAX_INDICATORS_PER_PULSE:
        write_manifest(state_dir, round_id, body)
        return fail("limit_exceeded",
                    f"{len(indicators)} new IPs > "
                    f"{MAX_INDICATORS_PER_PULSE} — 过滤面坏了,不发")

    # 6. 没有新指标:不发,记 no_new,零网络,退出码 0
    if not indicators:
        return fail("no_new")

    # 8. 写清单:将要 POST 的请求体一字不差(两种模式都写,dry-run 的
    #    全部目的就在这份文件)
    write_manifest(state_dir, round_id, body)

    # 7. 真发三道闸(在清单之后查,清单永远先落盘给人看)
    if send:
        try:
            check_send_gates(ledger_path, cdn_ranges_path, now,
                             ledger_existed)
        except ts.ShareError as e:
            return fail("gate_refused", str(e))
        if not api_key:
            return fail("gate_refused", "OTX_API_KEY missing — 拒发")

        # 9. 发:一轮只有这一个写请求;四类结果(第 7 步表)
        outcome, pulse_id = create_pulse(body, api_key, http, sleep_fn)
        round_row["pulse_id"] = pulse_id
        if outcome == "sent":
            now2 = datetime.now(timezone.utc)
            append_ledger(ledger_path, [
                ledger_row(now2, i["indicator"],
                           ts.content_fingerprint(
                               {"ioc": i["indicator"],
                                "platform": PLATFORM}),
                           "sent", pulse_id, round_id)
                for i in indicators])
            # 10. 读回对账
            try:
                got = read_pulse_indicators(pulse_id, api_key, http)
            except OTXNetworkError as e:
                return fail("reconcile_failed",
                            f"read-back {pulse_id}: {e}")
            got_ips = sorted(str(g.get("indicator") or g.get("indicators"))
                             for g in got)
            want_ips = sorted(i["indicator"] for i in indicators)
            if got_ips == want_ips:
                append_ledger(ledger_path, [ledger_row(
                    datetime.now(timezone.utc), pulse_id,
                    ts.content_fingerprint(
                        {"pulse": pulse_id, "platform": PLATFORM}),
                    "reconciled", pulse_id, round_id)])
                round_row["outcome"] = "sent"
                round_row["reconcile"] = "equal"
                rounds.append(round_row)
                save_rounds(rounds_path, rounds)
                return round_row
            if set(got_ips) - set(want_ips):
                ok, note = delete_pulse(pulse_id, api_key, http)
                if ok:
                    append_ledger(ledger_path, [ledger_row(
                        datetime.now(timezone.utc), pulse_id,
                        ts.content_fingerprint(
                            {"pulse": pulse_id, "platform": PLATFORM}),
                        "deleted_automatic", pulse_id, round_id)])
                    return fail("reconcile_extra_deleted",
                                f"read-back had extra indicators "
                                f"{set(got_ips) - set(want_ips)}; "
                                f"delete={note} — 发了没打算发的东西,"
                                f"自动删")
                # 删除失败不写「已删」(P1-2,#1314 评审):记
                # delete_pending,下一轮第三步不看天数直接重试
                append_ledger(ledger_path, [ledger_row(
                    datetime.now(timezone.utc), pulse_id,
                    ts.content_fingerprint(
                        {"pulse": pulse_id, "platform": PLATFORM}),
                    "delete_pending", pulse_id, round_id)])
                return fail("reconcile_extra_delete_failed",
                            f"read-back had extra indicators "
                            f"{set(got_ips) - set(want_ips)}; delete="
                            f"{note} — 已记 delete_pending,下一轮重试")
            return fail("reconcile_missing",
                        f"read-back fewer than manifest: missing "
                        f"{set(want_ips) - set(got_ips)} — 不删,报警")
        if outcome == "rejected":
            return fail("rejected",
                        "OTX 明确拒绝(4xx),不重试,那批 IP 留在待发")
        round_row["outcome"] = "unknown"
        rounds.append(round_row)
        save_rounds(rounds_path, rounds)
        return round_row

    # dry-run:清单已写,零网络调用,台账记 dry-run 行(不拦后续轮)
    append_ledger(ledger_path, [
        ledger_row(now, i["indicator"],
                   ts.content_fingerprint({"ioc": i["indicator"],
                                           "platform": PLATFORM}),
                   "dry-run", None, round_id)
        for i in indicators])
    round_row["outcome"] = "dry-run"
    rounds.append(round_row)
    save_rounds(rounds_path, rounds)
    return round_row


def write_manifest(state_dir: Path, round_id: str, body: dict) -> Path:
    state_dir.mkdir(parents=True, exist_ok=True)
    p = state_dir / f"manifest-{round_id}.json"
    p.write_text(json.dumps(body, ensure_ascii=False, indent=2) + "\n",
                 encoding="utf-8")
    return p


# ── 误发处置:--delete-pulse(只认台账里 sent 过的 id)─────────

def delete_recorded_pulse(state_dir: Path, pulse_id: str,
                          api_key: str | None) -> int:
    ledger_path = state_dir / "sent-ledger.jsonl"
    ledger = ts.load_ledger(ledger_path) if ledger_path.exists() else []
    if not any(e.get("platform") == PLATFORM and e.get("action") == "sent"
               and e.get("response_id") == pulse_id for e in ledger):
        print(f"ERROR: pulse {pulse_id} not recorded as sent in "
              f"{ledger_path} — 拒删", file=sys.stderr)
        return 1
    ok, note = delete_pulse(pulse_id, api_key)
    if not ok:
        print(f"ERROR: delete pulse {pulse_id}: {note}", file=sys.stderr)
        return 1
    append_ledger(ledger_path, [ledger_row(
        datetime.now(timezone.utc), pulse_id,
        ts.content_fingerprint({"pulse": pulse_id, "platform": PLATFORM}),
        "deleted", pulse_id, "manual")])
    print(f"deleted pulse {pulse_id} ({note})")
    return 0


# ── 命令行(任务书 6 节第 9 步)───────────────────────────────

def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(
        description="#1224 蜜罐 → OTX pulse(真发缺省关,dry-run 缺省开)")
    ap.add_argument("--aggregate-dir", required=True,
                    help="蜜罐聚合件目录(/opt/honyport/aggregate)")
    ap.add_argument("--php2shell-events", type=Path, required=True,
                    help=("php2shell events.jsonl(必填:文件不在就报错,"
                          "高档证据悄悄消失要响,不静默)"))
    ap.add_argument("--state-dir", type=Path, required=True,
                    help="状态目录(/opt/ipradar-share)")
    ap.add_argument("--cdn-ranges", type=Path, required=True,
                    help="CDN 段文件(cdn_edges.csv 同构)")
    ap.add_argument("--send", action="store_true",
                    help="真发(缺省关;还需 /opt/ipradar-share/SEND_ENABLED"
                         " 在场,由包装脚本决定)")
    ap.add_argument("--delete-pulse", default=None,
                    help="只删台账里记为 sent 的 pulse id(误发处置)")
    args = ap.parse_args(argv)

    api_key = __import__("os").environ.get("OTX_API_KEY")
    if args.delete_pulse:
        return delete_recorded_pulse(args.state_dir, args.delete_pulse,
                                     api_key)
    try:
        row = run_round(args.aggregate_dir, args.php2shell_events,
                        args.state_dir, args.cdn_ranges, send=args.send,
                        api_key=api_key)
    except ts.ShareError as e:
        print(f"ERROR: {e}", file=sys.stderr)
        return 1
    except OTXNetworkError as e:
        print(f"ERROR: {e}", file=sys.stderr)
        return 1
    print(json.dumps(row, ensure_ascii=False, indent=2))
    if row["outcome"] in ("no_new", "dry-run", "sent"):
        return 0
    return 1


if __name__ == "__main__":
    sys.exit(main())
