#!/usr/bin/env python3
"""#1224 第一刀:ThreatFox dry-run 管线(零外部动作)。

设计稿 docs/reports/2026-12-16-honeypot-share/design-1224.md ③ 六段的
(1)-(5) 段,平台只 ThreatFox。红线:纯本地,不注册、不取 key、不发任何
POST;submit_threatfox() 只留接口,无 key 直接拒跑。

六段映射:
  取数      load_aggregate / load_techniques(读新机蜜罐聚合 CSV + techniques
            JSON,只读;冻结契约逐字断言,坏件 fail-loud,与
            backend/ipdb/_sources/honyport.py 的载入侧契约同源)
            + load_payload_events(php2shell events.jsonl,只读,唯一带
            文件哈希证据的源)
  置信过滤  蜜罐 CSV 交互 IP 本刀默认不进 ThreatFox(设计稿 ④-1:第二档
            「可进 OTX 不进 ThreatFox」待裁;ThreatFox "Confirmed IOCs
            only" 是硬约束)。只有 php2shell 落盘载荷哈希级证据的 IP 进。
            显式给 --min-events N 才把交互 IP 以待裁档带出(needs_owner
            标注,数值口径仍归所有者)。
  去重      发送台账 sent-ledger.jsonl(平台+IOC+内容指纹);只认
            action=="sent" 的行(dry-run 行不拦,P1-1 裁决),同指纹
            跳过、内容变化允许重发(设计稿 ③-(2));同一轮内完全相同
            事件只出一条(P1-2)。
  排除      curated 单址(复用 backend/ipdb/_curated_infra.py 单源点,
            #1222 教训)+ 保留段(复用 backend/ipdb/_reserved.py 闸)+
            蜜罐本机 IP + 可选 CDN 段文件(cdn_edges.csv 同构
            cidr,provider;离线零外部动作,缺省无此文件计数 0)。
  格式化    format_threatfox:submit_ioc 请求体;malware 必填但对不上
            Malpedia 词表 → 置 null 并标 needs_owner(④-2 待裁,不擅自
            定值);threat_type 只用 payload_delivery。
  dry-run   缺省把「将要提交的事件」逐行写 JSONL 供人过目 + 拦截面统计;
            不实现 --yes,submit_threatfox 无 THREATFOX_AUTH_KEY 拒跑。

跑法(新机宿主,只读聚合件):
  python3 scripts/honeypot_share/threatfox_share.py \
      --aggregate-dir /opt/honyport/aggregate \
      --out dryrun-<日期>.jsonl --ledger sent-ledger.jsonl
"""
from __future__ import annotations

import argparse
import csv
import gzip
import hashlib
import importlib.util
import ipaddress
import json
import re
import sys
from datetime import datetime, timezone
from functools import lru_cache
from pathlib import Path

# ── 与 backend/ipdb/_sources/honyport.py 的冻结契约同源(单源点纪律:
#    字面量在此复制 + test 钉住与源文件逐字一致,漂移即红)───────
_COLUMNS = "ip,first_seen,last_seen,services,total_events"
_TECHNIQUES_IP_KEYS = frozenset({
    "events", "first_seen", "last_seen", "services", "protocols",
    "commands", "statuses", "actions", "stages", "paths",
    "user_agents"})
_CVE_RE = re.compile(r"^CVE-\d{4}-\d{4,}$")
_DATE_RE = re.compile(r"^\d{4}-\d{2}-\d{2}$")
_AGGREGATE_NAME_RE = re.compile(r"^honeypot-observed-(\d{4}-\d{2}-\d{2})\.csv$")
_TECHNIQUES_NAME_RE = re.compile(
    r"^honeypot_techniques-(\d{4}-\d{2}-\d{2})\.json$")

# 设计稿 ③ 排除段:蜜罐本机 IP(两台机器及端口,事实清单)
HONEYPOT_SELF_IPS = frozenset({"203.88.124.85", "203.88.116.84"})

PLATFORM = "threatfox"

# 载荷落盘证据档的 confidence_level。数值是本刀实现者定的,不在设计稿
# 六条待裁里 —— 待所有者裁(#1224 票待裁清单第 7 条),当前值 100 不变。
CONFIDENCE_LEVEL_CONFIRMED = 100


class ShareError(RuntimeError):
    """fail-loud 契约:取数/格式化/发送面的一切坏件与拒跑。"""


# ── backend 单源点复用(不走 ipdb 包 __init__,直接按文件路径装载)──
#    P2-3:lru_cache 保证每进程只装载一次(几千行 CSV 不再逐事件 exec)

@lru_cache(maxsize=None)
def load_backend_module(name: str) -> object:
    """按路径装载 backend/ipdb/<name>.py,绕开 ipdb 包导入副作用。

    单源点纪律:curated 名单只住在 _curated_infra.CURATED_CSV、保留段闸
    只住在 _reserved.py,这里复用不复制。路径 = 本脚本 ../../backend/
    ipdb/<name>.py;环境变量 IP_RADAR_BACKEND_IPDB_DIR 可覆写(部署形态
    仓库不在脚本相对位置时用)。"""
    base = Path(__file__).resolve().parent
    env = __import__("os").environ.get("IP_RADAR_BACKEND_IPDB_DIR", "")
    ipdb_dir = Path(env) if env else (
        base.parent.parent / "backend" / "ipdb")
    path = ipdb_dir / f"{name}.py"
    if not path.is_file():
        raise ShareError(
            f"backend module not found: {path} — curated/reserved 排除面 "
            f"必须复用 backend 单源点,不接受内嵌副本")
    spec = importlib.util.spec_from_file_location(f"_share_{name}", path)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


@lru_cache(maxsize=1)
def curated_networks() -> frozenset:
    """curated 单址网络集(真源 _curated_infra.addresses(),#466/#1222)。"""
    return load_backend_module("_curated_infra").addresses()


@lru_cache(maxsize=None)
def is_reserved_ip(ip: str) -> bool:
    """保留段闸(真源 _reserved.is_reserved,RFC1918/bogon;仅 IPv4 —
    IPv6 的兜底在 classify_reject,_reserved.py 只认 v4)。"""
    return bool(load_backend_module("_reserved").is_reserved(ip))


# ── 取数段(只读)────────────────────────────────────────────

def latest_named(src_dir: Path, name_re: re.Pattern) -> Path:
    """目录内最新合法件(文件名日期最大,同 HonyportSource._latest_named);
    无合法件 fail-loud(断供可见)。"""
    latest, latest_key = None, None
    for entry in sorted(src_dir.iterdir()):
        m = name_re.match(entry.name)
        if not m or not entry.is_file():
            continue
        key = (m.group(1), entry.name)
        if latest_key is None or key > latest_key:
            latest, latest_key = entry, key
    if latest is None:
        raise ShareError(
            f"no matching file for {name_re.pattern} in {src_dir} — "
            f"aggregate cron broken?")
    return latest


def load_aggregate(csv_path: Path) -> list[dict]:
    """冻结契约 CSV(5 注释头 + 列头)→ [{ip, first_seen, last_seen,
    services, total_events}];列头逐字断言,结构坏行 fail-loud。"""
    rows: list[dict] = []
    header_seen = False
    with csv_path.open(encoding="utf-8", newline="") as f:
        reader = csv.reader(f)
        for row in reader:
            if not row or (row[0].startswith("#") and not header_seen):
                continue
            if not header_seen:
                header = ",".join(c.strip() for c in row)
                if header != _COLUMNS:
                    raise ShareError(
                        f"{csv_path.name}: bad column header {header!r} — "
                        f"expected {_COLUMNS!r} (frozen format)")
                header_seen = True
                continue
            if len(row) != 5:
                raise ShareError(
                    f"{csv_path.name}: bad row — want 5 columns, got "
                    f"{len(row)}: {row!r}")
            ip, first_seen, last_seen, services, total_events = (
                c.strip() for c in row)
            try:
                ipaddress.ip_address(ip)
            except ValueError as e:
                raise ShareError(f"{csv_path.name}: bad ip {ip!r}: {e}")
            try:
                total = int(total_events)
            except ValueError as e:
                raise ShareError(
                    f"{csv_path.name}: bad total_events {total_events!r}: {e}")
            rows.append({
                "ip": ip, "first_seen": first_seen, "last_seen": last_seen,
                "services": services, "total_events": total})
    if not header_seen:
        raise ShareError(f"{csv_path.name}: missing column header {_COLUMNS!r}")
    if not rows:
        raise ShareError(f"{csv_path.name}: zero rows — fail-loud,不静默缩水")
    return rows


def load_techniques(json_path: Path) -> dict[str, dict]:
    """techniques JSON → {ip: {cves, commands, ...}}(坏件 fail-loud,
    校验面同 HonyportSource._load_techniques;cves 由 services 提取,
    回声禁令)。"""
    try:
        data = json.loads(json_path.read_text(encoding="utf-8"))
    except (OSError, ValueError) as e:
        raise ShareError(f"{json_path.name}: cannot parse: {e}") from e
    if not isinstance(data, dict) or "date" not in data or "ips" not in data:
        raise ShareError(
            f"{json_path.name}: missing date/ips key (frozen format)")
    if not _DATE_RE.fullmatch(str(data["date"])):
        raise ShareError(
            f"{json_path.name}: bad date {data['date']!r} — want YYYY-MM-DD")
    ips = data["ips"]
    if not isinstance(ips, dict):
        raise ShareError(f"{json_path.name}: 'ips' not an object")
    out: dict[str, dict] = {}
    for ip, entry in ips.items():
        if not isinstance(entry, dict) or set(entry) != _TECHNIQUES_IP_KEYS:
            raise ShareError(
                f"{json_path.name}: per-IP key set mismatch for {ip} — "
                f"want exactly {sorted(_TECHNIQUES_IP_KEYS)} (frozen)")
        cves: list[str] = []
        for item in entry["services"]:
            _, _, rest = str(item).partition("/")
            for token in rest.split(","):
                cve = token.strip()
                if _CVE_RE.fullmatch(cve) and cve not in cves:
                    cves.append(cve)
        out[ip] = {"cves": cves, "commands": list(entry["commands"])}
    return out


def load_php2shell_events(jsonl_path: Path) -> list[dict]:
    """php2shell events.jsonl(只读)→ 解析后的事件列表(不过滤):
    [{ip, port, url, sha256, sample_path, kind, action, tags, ts}]。

    第二刀(#1224)修正:真实事件把动作放在 event.action 下(顶层 action
    是第一刀对旧格式镜像的误读,见任务书 3.1 节),每行必须有 event 对象
    且含 event.action 与 event.kind,缺了报 ShareError(格式变了要响,
    不静默返回空)。没有 source.ip 的行(例如 sensor_started)跳过。
    sha256 取 http.request.body.stored.sha256,不在场置 None。
    port 取 url.original 的端口,无端口置 None。tags 取 event.tags,
    不在场置空列表。tags 在真实事件里是顶层 `tags` 键(event 下无
    tags;以新机样本为准),event.tags 作为兜底。ts 取 event.ts /
    @timestamp,取不到置 None。"""
    out: list[dict] = []
    opener = gzip.open if str(jsonl_path).endswith(".gz") else open
    with opener(jsonl_path, "rt", encoding="utf-8") as f:  # 新机落盘 .gz
        for lineno, line in enumerate(f, 1):
            if not line.strip():
                continue
            try:
                rec = json.loads(line)
            except ValueError as e:
                raise ShareError(
                    f"{jsonl_path.name}:{lineno}: bad JSON: {e}") from e
            if not isinstance(rec, dict):
                raise ShareError(
                    f"{jsonl_path.name}:{lineno}: not an object")
            event = rec.get("event")
            if not isinstance(event, dict) or "action" not in event \
                    or "kind" not in event:
                raise ShareError(
                    f"{jsonl_path.name}:{lineno}: missing event.action or "
                    f"event.kind — php2shell event format changed?")
            url = rec.get("url", {}).get("original")
            src_ip = rec.get("source", {}).get("ip")
            if not src_ip:
                continue  # sensor_started 等无源行
            stored = (rec.get("http", {}).get("request", {})
                      .get("body", {}).get("stored") or {})
            sha = stored.get("sha256")
            port = None
            if url:
                m = re.match(r"^[a-z]+://[^/]+:(\d+)", str(url))
                if m:
                    port = int(m.group(1))
            out.append({
                "ip": str(src_ip), "port": port, "url": url,
                "sha256": str(sha) if sha else None,
                "sample_path": stored.get("path"),
                "kind": str(event["kind"]), "action": str(event["action"]),
                "tags": [str(t) for t in
                         (rec.get("tags") or event.get("tags") or [])],
                "ts": event.get("ts") or rec.get("@timestamp")})
    return out


def load_payload_events(jsonl_path: Path) -> list[dict]:
    """php2shell events.jsonl(只读)→ 落盘载荷事件:
    [{ip, port, url, sha256, sample_path}]。

    第二刀起在 load_php2shell_events 的解析结果上过滤:只收
    action=="http_request" 且带落盘 sha256 的行(真实载荷投递 =
    最高档证据,设计稿 ④-1 第一级)。签名与返回形状不变。"""
    out: list[dict] = []
    for ev in load_php2shell_events(jsonl_path):
        if ev["action"] != "http_request" or not ev["sha256"]:
            continue
        out.append({k: ev[k] for k in
                    ("ip", "port", "url", "sha256", "sample_path")})
    return out


# ── 去重段(发送台账,落盘本地)─────────────────────────────

def content_fingerprint(payload: dict) -> str:
    """事件内容指纹 = 规范 JSON 的 sha256(内容变 = 指纹变 = 允许重发)。"""
    canon = json.dumps(payload, sort_keys=True, ensure_ascii=False)
    return hashlib.sha256(canon.encode("utf-8")).hexdigest()


def fingerprint_event(ev: dict) -> str:
    """按事件类分规则(P2-1/P2-6 裁决):

    - hash_file:指纹含全部内容(sha256/sample/url)——新载荷 = 新证据,
      允许重发;
    - ip:port(含聚合件占位档):指纹只按 IOC 字符串 —— 发出去的 IOC
      就是 ip:port 本身,新载荷不改变指控,指纹跟着载荷走会天天重发
      (聚合件 30 天滚动窗同理)。"""
    if ev["kind"] == "hash_file":
        return content_fingerprint(ev)
    return content_fingerprint({"ioc": ioc_of(ev), "platform": PLATFORM})


def load_ledger(path: Path) -> list[dict]:
    if not path.exists():
        return []
    out = []
    for lineno, line in enumerate(path.read_text(encoding="utf-8").splitlines(), 1):
        if not line.strip():
            continue
        try:
            out.append(json.loads(line))
        except ValueError as e:
            raise ShareError(f"{path.name}:{lineno}: bad ledger line: {e}")
    return out


def ledger_has(ledger: list[dict], platform: str, ioc: str,
               fingerprint: str) -> bool:
    """只认 action=="sent" 的行(P1-1 裁决:dry-run 不算「发过」——
    台账里只有 dry-run 行时同指纹必须放行,否则第三刀真发会被整批跳掉)。"""
    return any(e.get("platform") == platform and e.get("ioc") == ioc
               and e.get("fingerprint") == fingerprint
               and e.get("action") == "sent" for e in ledger)


# ── 排除段 ───────────────────────────────────────────────────

def load_cdn_ranges(path: Path) -> list:
    """可选 CDN 段文件(cdn_edges.csv 下载件同构:每行 cidr,provider)。
    缺省无文件 → 空面计数 0(离线零外部动作)。"""
    nets = []
    for line in path.read_text(encoding="utf-8").splitlines():
        if not line.strip():
            continue
        nets.append(ipaddress.ip_network(line.split(",", 1)[0].strip(),
                                         strict=False))
    return nets


def classify_reject(ip: str, curated: frozenset,
                    cdn_nets: list) -> str | None:
    """返回拒收理由,通过返回 None。顺序即统计归账顺序。

    IPv6 兜底(P2-2):_reserved.py 只认 v4,对 v6 直接用 stdlib
    is_global 闸(::1/fc00::/7/fe80::/10 等一律拦)。"""
    addr = ipaddress.ip_address(ip)
    if addr.version == 6:
        if not addr.is_global:
            return "reserved"
    elif is_reserved_ip(ip):
        return "reserved"
    if any(addr in n for n in curated):
        return "curated_infra"
    if ip in HONEYPOT_SELF_IPS:
        return "honeypot_self"
    if any(addr in n for n in cdn_nets):
        return "cdn_range"
    return None


# ── 格式化段(ThreatFox submit_ioc)─────────────────────────

def ioc_of(ev: dict) -> str:
    """事件 → IOC 键(台账与格式化共用同一条规则,防双轨漂移)。"""
    if ev["kind"] == "hash_file":
        return ev["sha256"]
    if ev["port"] is not None:
        return f"{ev['ip']}:{ev['port']}"
    return ev["ip"]  # 待裁档:聚合 CSV 无端口,记裸 IP 供人过目


def format_threatfox(events: list[dict]) -> list[dict]:
    """事件 → ThreatFox dry-run 记录(逐条,含完整请求体预览)。

    malware 是 ThreatFox 必填,但 Malpedia 词表比对(④-2)待所有者裁,
    本刀一律置 null 并标 needs_owner;reference 是否用公开 URL 同属
    ④-2,不擅自定值,不发 reference 字段。"""
    out = []
    for ev in events:
        ioc = ioc_of(ev)
        body = None
        if ev["kind"] == "hash_file" or ev["port"] is not None:
            body = {
                "query": "submit_ioc",
                "threat_type": "payload_delivery",
                "ioc_type": ev["kind"],
                "malware": None,          # ④-2 待所有者裁,不擅自定值
                # 待所有者裁(待裁清单第 7 条):数值见 CONFIDENCE_LEVEL_CONFIRMED
                "confidence_level": CONFIDENCE_LEVEL_CONFIRMED,
                "iocs": [ioc],
            }
        out.append({
            "platform": PLATFORM,
            "ioc": ioc,
            "ioc_type": ev["kind"],
            "threat_type": "payload_delivery",
            "malware": None,
            "needs_owner": [
                "malware(④-2:Malpedia 词表比对,对不上词不发)",
                "reference(④-2:是否用公开 URL)",
            ] + (["port(聚合 CSV 无端口,ip:port 键型待裁)"]
                 if ev["kind"] != "hash_file" and ev["port"] is None else []),
            "evidence": {
                "attacker_ip": ev["ip"],
                "attacker_port": ev.get("port"),
                "url": ev.get("url"),
                "payload_sha256": ev.get("sha256"),
                "sample_path": ev.get("sample_path"),
                "source": ev.get("source"),
            },
            "fingerprint": ev["fingerprint"],
            "request_body": body,
        })
    return out


# ── 发送段(接口在场,本刀无 key 拒跑)───────────────────────

def submit_threatfox(body: dict, auth_key: str | None) -> dict:
    """ThreatFox 提交接口(POST https://threatfox-api.abuse.ch/api/v1/)。

    第一刀:无 THREATFOX_AUTH_KEY 直接拒跑;有 key 也只在本函数留桩,
    CLI 不暴露 --yes,管线不会走到这里。"""
    if not auth_key:
        raise ShareError(
            "THREATFOX_AUTH_KEY 未配置 — ThreatFox 提交需要 abuse.ch "
            "Authentication Portal 的 key(注册动作必须所有者亲手做,"
            "设计稿 ④-5);本刀为 dry-run,零外部动作,不发任何 POST")
    raise ShareError(
        "第一刀不实现真发(--yes 未提供);ThreatFox 真发属第三刀")


# ── 管线 ─────────────────────────────────────────────────────

def run_pipeline(aggregate_dir: Path, out_path: Path, ledger_path: Path,
                 php2shell_events: Path | None = None,
                 cdn_ranges_path: Path | None = None,
                 min_events: int | None = None) -> dict:
    """六段(1)-(5)。返回统计;dry-run JSONL 落 out_path(人过目)。"""
    stats: dict[str, int] = {
        "aggregate_rows": 0, "payload_events": 0,
        "rejected_reserved": 0, "rejected_curated_infra": 0,
        "rejected_honeypot_self": 0, "rejected_cdn_range": 0,
        "rejected_ledger_dedup": 0, "rejected_same_run": 0, "emitted": 0,
    }

    csv_path = latest_named(aggregate_dir, _AGGREGATE_NAME_RE)
    tech_path = latest_named(aggregate_dir, _TECHNIQUES_NAME_RE)
    rows = load_aggregate(csv_path)
    techniques = load_techniques(tech_path)
    stats["aggregate_rows"] = len(rows)
    by_ip = {r["ip"]: r for r in rows}

    payloads = (load_payload_events(php2shell_events)
                if php2shell_events else [])
    stats["payload_events"] = len(payloads)

    curated = curated_networks()
    cdn_nets = load_cdn_ranges(cdn_ranges_path) if cdn_ranges_path else []
    ledger = load_ledger(ledger_path)

    # 组事件:hash_file(载荷哈希)+ ip:port(攻击源,端口在场才造)
    events: list[dict] = []
    for p in payloads:
        base = {
            "ip": p["ip"], "port": p["port"], "url": p["url"],
            "sha256": p["sha256"], "sample_path": p["sample_path"],
            "source": "php2shell-payload",
        }
        events.append({**base, "kind": "hash_file"})
        if p["port"] is not None:
            events.append({**base, "kind": "ip:port"})

    # 待裁档:CSV 交互 IP 显式 --min-events 才带出(数值口径归所有者)。
    # P2-5 收窄回设计稿 ④-1 第二档口径:techniques 里有 CVE 的交互 IP
    # 才进待裁档(CVE 空的行不进 —— 设计稿原话「techniques 里有 CVE
    # 提取的交互 IP」)。
    if min_events is not None:
        for r in rows:
            if int(r["total_events"]) < min_events:
                continue
            if not techniques.get(r["ip"], {}).get("cves"):
                continue
            base = {
                "ip": r["ip"], "port": None, "url": None, "sha256": None,
                "sample_path": None, "source": "honeypot-aggregate",
                "cves": techniques.get(r["ip"], {}).get("cves", []),
            }
            events.append({**base, "kind": "ip:port_placeholder"})

    # 排除段(curated / reserved / 蜜罐本机 / CDN)按 IP 归账;分类结果
    # 两个方向都缓存(P2-3:被拒与通过各一份,不重复分类)
    rejected_by_ip: dict[str, str] = {}
    passed_ips: set[str] = set()
    for ev in events:
        if ev["ip"] in rejected_by_ip or ev["ip"] in passed_ips:
            continue
        reason = classify_reject(ev["ip"], curated, cdn_nets)
        if reason:
            rejected_by_ip[ev["ip"]] = reason
        else:
            passed_ips.add(ev["ip"])

    kept, dedup_skipped, same_run = [], 0, 0
    seen_fps: set[str] = set()
    for ev in events:
        reason = rejected_by_ip.get(ev["ip"])
        if reason:
            stats[f"rejected_{reason}"] += 1
            continue
        fp = fingerprint_event(ev)
        ev["fingerprint"] = fp
        # 同轮内完全相同事件只出一条(P1-2 裁决:单开 rejected_same_run)
        if fp in seen_fps:
            same_run += 1
            continue
        seen_fps.add(fp)
        if ledger_has(ledger, PLATFORM, ioc_of(ev), fp):
            dedup_skipped += 1
            continue
        kept.append(ev)
    stats["rejected_ledger_dedup"] = dedup_skipped
    stats["rejected_same_run"] = same_run

    records = format_threatfox(kept)
    stats["emitted"] = len(records)

    out_path.parent.mkdir(parents=True, exist_ok=True)
    with out_path.open("w", encoding="utf-8") as f:
        for rec in records:
            f.write(json.dumps(rec, sort_keys=True, ensure_ascii=False) + "\n")

    # 台账落盘(设计稿 ③-(2):台账必须落盘,丢台账 = 不知道发过什么)。
    # dry-run 行记 action="dry-run",不拦后续轮(P1-1:ledger_has 只认
    # sent);第三刀真发沿用同一文件,写 action="sent" 才算「发过」。
    ledger_path.parent.mkdir(parents=True, exist_ok=True)
    with ledger_path.open("a", encoding="utf-8") as f:
        now = datetime.now(timezone.utc).isoformat()
        for rec in records:
            f.write(json.dumps({
                "ts": now, "platform": rec["platform"], "ioc": rec["ioc"],
                "fingerprint": rec["fingerprint"],
                "action": "dry-run", "response_id": None,
            }, ensure_ascii=False) + "\n")

    summary = {
        "generated_at": datetime.now(timezone.utc).isoformat(),
        "aggregate_csv": csv_path.name,
        "techniques_json": tech_path.name,
        "dry_run": True,
        "platform": PLATFORM,
        "stats": stats,
        "by_ip_rejections": rejected_by_ip,
        "note": ("dry-run 仅供人过目,零外部动作;malware/reference 为 "
                 "④-2 待所有者裁项"),
    }
    print(json.dumps(summary, ensure_ascii=False, indent=2))
    return summary


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(
        description="#1224 ThreatFox dry-run(零外部动作)")
    ap.add_argument("--aggregate-dir", required=True,
                    help="蜜罐聚合件目录(/opt/honyport/aggregate)")
    ap.add_argument("--out", required=True, help="dry-run JSONL 输出路径")
    ap.add_argument("--ledger", required=True, help="发送台账 JSONL 路径")
    ap.add_argument("--php2shell-events", type=Path, default=None,
                    help="php2shell events.jsonl(可选,载荷哈希证据源)")
    ap.add_argument("--cdn-ranges", type=Path, default=None,
                    help="CDN 段文件(cdn_edges.csv 同构,可选)")
    ap.add_argument("--min-events", type=int, default=None,
                    help=("(④-1 待裁)交互 IP 进 ThreatFox 的 total_events "
                          "阈值;不给 = 交互 IP 一律不进(只发载荷级);"
                          "带出范围 = techniques 里有 CVE 且 events ≥ N 的"
                          "交互 IP。注意:设计稿 ④-1 对这一档的原话是进 OTX、"
                          "不进 ThreatFox——这里列进 ThreatFox 清单仅供过目,"
                          "request_body 恒为 None,真发去留归第二刀任务书"))
    args = ap.parse_args(argv)
    if args.min_events is not None and args.min_events < 0:
        ap.error("--min-events 必须非负")
    try:
        run_pipeline(Path(args.aggregate_dir), Path(args.out),
                     Path(args.ledger), args.php2shell_events,
                     args.cdn_ranges, args.min_events)
    except ShareError as e:
        print(f"ERROR: {e}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
