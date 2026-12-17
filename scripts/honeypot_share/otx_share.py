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
                  "delete_pending", "reconciled"}  # #1318 第 6 条:补
                  # delete_pending(删除失败记的动作,P1-2 #1314 评审引入)

# #1318 第 3 条(一审 P2-10):事件文件新鲜度阈值 48 小时,出处 = 服务器
# 上那份事件文件十来天没更新(2026-12-07 mtime),高档读的一直是旧数据
EVENTS_STALE_HOURS = 48
# #1318 第 5 条(二审小尾巴 5):轮记录里「gate_refused 且台账缺失」的
# 判定字样,与 check_send_gates 的台账闸错误信息保持同一措辞
LEDGER_LOSS_MARK = "ledger missing"
# 裁决第 8 条:健康轮里上一轮超过 30 小时没跑打异常(不新开通知渠道)
HEALTH_ROUND_MAX_AGE_HOURS = 30
# 健康轮要告警的上一轮异常结果(#1325,brief-1325;一审 P2-1,裁决
# 第 8 条的另一半):未知 / 对账失败 / 被拒都要人知道;
# reconcile_mismatch 由主会话按评审 P2-1 裁定加入 —— 健康摘要给人看,
# 对账不一致要在当天的健康轮里响一次,不能只响发生那一轮
HEALTH_BAD_OUTCOMES = {"unknown", "reconcile_failed", "rejected",
                       "reconcile_mismatch"}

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

def parse_agg_ts(value: object) -> str:
    """聚合件首末时间两列(#1318 第 9 条,一审 P2-15):ISO 解析后按
    UTC 回格式化;解析不了抛 ValueError,调用方按坏行处理,不静默。"""
    dt = datetime.fromisoformat(str(value).replace("Z", "+00:00"))
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=timezone.utc)
    return dt.astimezone(timezone.utc).isoformat().replace("+00:00", "Z")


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
        "rejected_sent_dedup": 0, "rejected_bad_timestamp": 0,
        "new_ips": 0,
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
        row = by_ip.get(ip)
        if row is not None:
            # 首末时间两列解析不了就按坏行处理(#1318 第 9 条):计数、
            # 不静默丢,该 IP 本轮不发
            try:
                parse_agg_ts(row["first_seen"])
                parse_agg_ts(row["last_seen"])
            except ValueError:
                stats["rejected_bad_timestamp"] += 1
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
        # 首末时间解析成时间再格式化(#1318 第 9 条);select_indicators
        # 已校验过,这里解析不会抛
        parts.append(f"first_seen={parse_agg_ts(row['first_seen'])}")
        parts.append(f"last_seen={parse_agg_ts(row['last_seen'])}")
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

def unacknowledged_ledger_loss(rounds: list[dict]) -> bool:
    """台账缺失拒发的未确认判定(P1-1,#1318 评审):轮记录里出现过
    gate_refused 且理由是台账缺失(丢台账会重发,#1318 第 5 条)时,人工
    补账核对后带 --ack-ledger-loss 真发通过的那轮会在轮记录里留确认标记
    (ack_ledger_loss);判定只看「最近一次确认之后还有没有未确认的台账
    缺失拒发」——确认一次后历史放行,确认之后再丢台账重新拦。"""
    last_ack = -1
    for i, r in enumerate(rounds):
        if r.get("ack_ledger_loss"):
            last_ack = i
    return any(r.get("outcome") == "gate_refused"
               and LEDGER_LOSS_MARK in str(r.get("error") or "")
               for r in rounds[last_ack + 1:])


# ── 健康轮只读检查(#1318 第 4 条,一审 P2-11 / 裁决第 8 条第三样)──

def health_check(state_dir: Path, events_path: Path,
                 now: datetime | None = None) -> tuple[list[str], int]:
    """零网络、零写入的只读摘要:台账、轮记录、事件文件新鲜度、真发标记、
    key 有无(只报「有 / 无」,不打印 key)。返回 (摘要行, 告警数);
    全部正常告警 0,有告警项退出码非零(由 main 决定)。"""
    if now is None:
        now = datetime.now(timezone.utc)
    state_dir, events_path = Path(state_dir), Path(events_path)
    lines: list[str] = []
    warns = 0

    def warn(msg: str) -> None:
        nonlocal warns
        warns += 1
        lines.append(f"WARN: {msg}")

    # 1) 台账
    ledger_path = state_dir / "sent-ledger.jsonl"
    if ledger_path.exists():
        try:
            ledger = ts.load_ledger(ledger_path)
            counts: dict[str, int] = {}
            for e in ledger:
                a = str(e.get("action"))
                counts[a] = counts.get(a, 0) + 1
            lines.append(f"ledger: {len(ledger)} rows, actions={counts}")
        except ts.ShareError as e:
            warn(f"ledger unreadable: {e}")
    else:
        warn(f"ledger missing: {ledger_path} — 丢台账会重发,先人工核对")
    # 2) 轮记录(含台账缺失历史,单列,配合第 5 条)
    rounds_path = state_dir / "rounds.jsonl"
    rounds: list[dict] = []
    if rounds_path.exists():
        try:
            rounds = load_rounds(rounds_path)
        except ts.ShareError as e:
            warn(f"rounds unreadable: {e}")
    lines.append(f"rounds: {len(rounds)} recorded")
    if rounds:
        last = rounds[-1]
        lines.append(f"last round: {last.get('round_id')} "
                     f"outcome={last.get('outcome')}")
        if last.get("outcome") in HEALTH_BAD_OUTCOMES:
            # #1325(brief-1325;一审 P2-1):上一轮未知 / 对账失败 /
            # 被拒 → 单列告警 + 退出码非零
            warn(f"last round outcome={last.get('outcome')} — 上一轮结果"
                 f"异常,先查轮记录再决定发不发")
        try:
            age_h = (now - datetime.fromisoformat(
                str(last.get("ts")))).total_seconds() / 3600
            if age_h > HEALTH_ROUND_MAX_AGE_HOURS:
                warn(f"last round is {age_h:.0f}h old (over "
                     f"{HEALTH_ROUND_MAX_AGE_HOURS}h) — 轮可能停了")
        except ValueError:
            warn("last round ts unparseable")
    if unacknowledged_ledger_loss(rounds):
        warn("rounds history has a " + LEDGER_LOSS_MARK + " gate_refused "
             "— 台账丢过的实例,人工补账核对后真发需 --ack-ledger-loss")
    # 3) 事件文件新鲜度(同一阈值 EVENTS_STALE_HOURS,出处见常量注释)
    if events_path.is_file():
        mtime = datetime.fromtimestamp(events_path.stat().st_mtime,
                                       tz=timezone.utc)
        age_h = (now - mtime).total_seconds() / 3600
        lines.append(f"events: mtime={mtime.isoformat()} age={age_h:.1f}h")
        if age_h > EVENTS_STALE_HOURS:
            warn(f"events file stale (older than {EVENTS_STALE_HOURS}h) — "
                 f"高档证据可能断了")
    else:
        warn(f"events file missing: {events_path}")
    # 4) 真发标记
    if (state_dir / "SEND_ENABLED").exists():
        lines.append("send marker: present (--send 会真发)")
    else:
        lines.append("send marker: absent (dry-run)")
    # 5) key 只报有无
    lines.append("OTX_API_KEY: set" if os.environ.get("OTX_API_KEY")
                 else "OTX_API_KEY: not set")
    return lines, warns


def run_round(aggregate_dir: Path, php2shell_events: Path, state_dir: Path,
              cdn_ranges_path: Path, send: bool = False,
              api_key: str | None = None, now: datetime | None = None,
              sleep_fn=time.sleep, http=http_request,
              ack_ledger_loss: bool = False) -> dict:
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
    # 事件文件修改时间记进每轮记录(#1318 第 3 条,一审 P2-10):超龄
    # 只告警 + 退出码,仍按现有逻辑决定发不发,不自动停发
    events_mtime = datetime.fromtimestamp(
        php2shell_events.stat().st_mtime, tz=timezone.utc)
    events_stale = (now - events_mtime
                    > timedelta(hours=EVENTS_STALE_HOURS))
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
        "events_mtime": events_mtime.isoformat(),
        "events_stale": events_stale,
    }
    if events_stale:
        round_row["warnings"].append(
            f"events file stale (mtime {events_mtime.isoformat()}, older "
            f"than {EVENTS_STALE_HOURS}h) — 高档证据可能断了,发不发仍按"
            f"现有逻辑,退出码会响")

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

    # 2. 清理上一轮的未知结果与补对账(仅 --send;dry-run 零网络)
    if send:
        # 2-0. 台账缺失闸(P2-2,#1318 评审:挪到真发分支最前面,未确认
        #      的实例不再搜索认领、不再写台账行):
        #      - 未确认的历史拒发 → 拒发(信息不含台账缺失字样,P2-7:
        #        否则每次被拒都新添一条台账缺失轮记录,历史越攒越乱);
        #      - 带 --ack-ledger-loss 通过 → 轮记录留确认标记(P1-1),
        #        之后不带参数也放行,直到确认之后再丢一次台账
        if unacknowledged_ledger_loss(rounds):
            if not ack_ledger_loss:
                return fail("gate_refused",
                            "rounds history has an unacknowledged "
                            "ledger-loss refusal — 台账丢过的实例要先人工"
                            "补账核对,带 --ack-ledger-loss 重跑才解除")
            round_row["ack_ledger_loss"] = True
        # 2a. reconcile_failed 的轮下一轮补读(#1318 第 2 条,一审 P2-3):
        #     读回一致转 reconciled 并补台账;不一致写轮记录 + 非零退出码;
        #     再遇网络错保持 reconcile_failed,下一轮继续补
        for prev in rounds:
            if prev.get("outcome") != "reconcile_failed":
                continue
            pid = prev.get("pulse_id")
            if not pid:
                continue
            try:
                got = read_pulse_indicators(pid, api_key, http)
            except OTXNetworkError as e:
                return fail("reconcile_failed",
                            f"read-back {pid}: {e} — 下一轮继续补读")
            got_ips = sorted(str(g.get("indicator") or g.get("indicators"))
                             for g in got)
            if got_ips != sorted(prev.get("indicators", [])):
                # 补读不一致两路统一(#1325,brief-1325;一审 P2-3):
                # 那条轮记录标成 reconcile_mismatch,本轮退出码非零;
                # 对账不一致是数据问题,由人看轮记录处理,不卡住后面
                # 正常的轮 —— 下一轮两个补读循环都不认这个 outcome,
                # 照常继续发新指标
                prev["outcome"] = "reconcile_mismatch"
                prev["note"] = f"{prev.get('note')}; backfill read-back mismatch (#1325)"
                return fail("reconcile_mismatch",
                            f"read-back {pid} != manifest: missing "
                            f"{set(prev.get('indicators', [])) - set(got_ips)}"
                            f" extra {set(got_ips) - set(prev.get('indicators', []))}"
                            f" — 补读不一致,人工核对")
            prev["outcome"] = "reconciled"
            prev["note"] = "reconciled by backfill read-back (#1318)"
            save_rounds(rounds_path, rounds)
            ledger = ts.load_ledger(ledger_path) \
                if ledger_path.exists() else []
            if not any(e.get("platform") == PLATFORM
                       and e.get("action") == "reconciled"
                       and e.get("response_id") == pid for e in ledger):
                append_ledger(ledger_path, [ledger_row(
                    datetime.now(timezone.utc), pid,
                    ts.content_fingerprint(
                        {"pulse": pid, "platform": PLATFORM}),
                    "reconciled", pid, round_id)])
        # 2b. unknown 轮搜索认领(#1224 原有逻辑):
        #     - 搜到:认领、补 sent 台账,然后读回对账(#1318 第 2 条):
        #       一致补 reconciled;不一致写轮记录 + 非零退出码;
        #     - 搜不到:标 not_found 并保存(#1318 第 1 条,一审 P2-2),
        #       之后不再每轮重搜;那批 IP 回到待发
        for prev in rounds:
            if prev.get("outcome") != "unknown":
                continue
            try:
                found = find_pulse_by_name(prev["pulse_name"], api_key, http)
            except OTXNetworkError as e:
                return fail("search_failed",
                            f"unknown 轮 {prev['round_id']} 判不了:{e} — "
                            f"停在这一步,本轮不发")
            if not found:
                prev["outcome"] = "not_found"
                prev["note"] = "search came back empty; pulse not created"
                save_rounds(rounds_path, rounds)
                continue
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
            # 读回对账(#1318 第 2 条):认领回来的 pulse 与本地记录比对
            try:
                got = read_pulse_indicators(found, api_key, http)
            except OTXNetworkError as e:
                # P1-2(#1318 评审):上一轮已标 sent,若不保留 pulse id,
                # 下一轮补读循环会跳过,永远不补 —— 改标 reconcile_failed
                # 并保留 id 落盘,下一轮现有补读循环接上
                prev["outcome"] = "reconcile_failed"
                prev["pulse_id"] = found
                prev["note"] = ("read-back failed at claim time; "
                                "backfill read next round")
                save_rounds(rounds_path, rounds)
                return fail("reconcile_failed",
                            f"read-back {found}: {e} — 下一轮补读")
            got_ips = sorted(str(g.get("indicator") or g.get("indicators"))
                             for g in got)
            if got_ips != sorted(prev.get("indicators", [])):
                # 认领路读回不一致同样标 reconcile_mismatch(#1325,
                # brief-1325;一审 P2-3):与补读路同口径,本轮非零
                # 退出码,下一轮照常(why 见 2a 分支注释)
                prev["outcome"] = "reconcile_mismatch"
                prev["note"] = f"{prev.get('note')}; claim read-back mismatch (#1325)"
                return fail("reconcile_mismatch",
                            f"read-back {found} != local record: missing "
                            f"{set(prev.get('indicators', [])) - set(got_ips)}"
                            f" extra {set(got_ips) - set(prev.get('indicators', []))}"
                            f" — 读回不一致,人工核对")
            if not any(e.get("platform") == PLATFORM
                       and e.get("action") == "reconciled"
                       and e.get("response_id") == found for e in ledger):
                append_ledger(ledger_path, [ledger_row(
                    datetime.now(timezone.utc), found,
                    ts.content_fingerprint(
                        {"pulse": found, "platform": PLATFORM}),
                    "reconciled", found, round_id)])
            # 没找到的那批 IP 自然回到待发,不改账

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
    if stats["rejected_bad_timestamp"]:
        round_row["warnings"].append(
            f"{stats['rejected_bad_timestamp']} aggregate row(s) with "
            f"bad timestamp columns — 按坏行计,本轮不发")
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

    # 7. 真发三道闸(在清单之后查,清单永远先落盘给人看;台账缺失闸已
    #    挪到真发分支最前面,见第 2-0 步)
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
    ap.add_argument("--aggregate-dir", default=None,
                    help="蜜罐聚合件目录(/opt/honyport/aggregate);"
                         "--health 模式下不需要")
    ap.add_argument("--php2shell-events", type=Path, required=True,
                    help=("php2shell events.jsonl(必填:文件不在就报错,"
                          "高档证据悄悄消失要响,不静默)"))
    ap.add_argument("--state-dir", type=Path, required=True,
                    help="状态目录(/opt/ipradar-share)")
    ap.add_argument("--cdn-ranges", type=Path, default=None,
                    help="CDN 段文件(cdn_edges.csv 同构);--health 模式下"
                         "不需要")
    ap.add_argument("--send", action="store_true",
                    help="真发(缺省关;还需 /opt/ipradar-share/SEND_ENABLED"
                         " 在场,由包装脚本决定)")
    ap.add_argument("--delete-pulse", default=None,
                    help="只删台账里记为 sent 的 pulse id(误发处置)")
    ap.add_argument("--health", action="store_true",
                    help=("健康轮只读检查(#1318 第 4 条):零网络、零写入,"
                          "输出台账 / 轮记录 / 事件新鲜度 / 真发标记 / key "
                          "有无的摘要;全部正常退出码 0,有告警非零"))
    ap.add_argument("--ack-ledger-loss", action="store_true",
                    help=("显式解除台账缺失历史(#1318 第 5 条):轮记录里有 "
                          "gate_refused(台账缺失)时,人工补账核对后带本参数"
                          "才允许真发"))
    args = ap.parse_args(argv)

    api_key = os.environ.get("OTX_API_KEY")
    if args.delete_pulse:
        return delete_recorded_pulse(args.state_dir, args.delete_pulse,
                                     api_key)
    if args.health:
        lines, warns = health_check(args.state_dir, args.php2shell_events)
        print("\n".join(lines))
        return 1 if warns else 0
    if not args.aggregate_dir or not args.cdn_ranges:
        ap.error("--aggregate-dir and --cdn-ranges are required "
                 "(unless --health)")
    try:
        row = run_round(args.aggregate_dir, args.php2shell_events,
                        args.state_dir, args.cdn_ranges, send=args.send,
                        api_key=api_key,
                        ack_ledger_loss=args.ack_ledger_loss)
    except ts.ShareError as e:
        print(f"ERROR: {e}", file=sys.stderr)
        return 1
    except OTXNetworkError as e:
        print(f"ERROR: {e}", file=sys.stderr)
        return 1
    print(json.dumps(row, ensure_ascii=False, indent=2))
    if row["outcome"] in ("no_new", "dry-run", "sent"):
        # 事件文件超龄(#1318 第 3 条):不拦发、不自动停发,但退出码要响
        if row.get("events_stale"):
            return 1
        # 坏时间计数(P2-6,#1318 评审):坏行被计不发,退出码也要响
        if (row.get("counts") or {}).get("rejected_bad_timestamp"):
            return 1
        return 0
    return 1


if __name__ == "__main__":
    sys.exit(main())
