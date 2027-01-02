"""解析轮执行引擎(#678 切法二 D3,工单 #1049)。

职责面(design.md §3.4–§3.6,D3 任务书 §1.5):
- 名字收集:扫全部带证据索引的启用源的现役指针(_strkeys.scan_canonical_keys),
  域名键照收、URL 键取域名主机、主机是 IP 字面量的丢弃(裁决第 7 条)、
  哈希键跳过,按规范主机名去重;
- 四段排序(design.md §3.5):没查过的最前 → 上轮没轮到的 → 其余 →
  上轮两次都超时/SERVFAIL 的排最后;段内按名字 sha256 排,让不同顶级域
  交错;顺序状态跨重启落 round-order-state.json(原子写);
- 单名解析 query_one_name:先问 A;A 超时/NXDOMAIN/SERVFAIL 绝不问
  AAAA(design.md §3.3,省 5 秒);NODATA 直接拿 rrset is None
  (dnspython 2.9.2 统一传 raise_on_no_answer=False,避开 NoAnswer.response
  是方法的坑,D3 任务书坑 5);
- 单轮编排 execute_resolve_round:单分发线程 + ThreadPoolExecutor 纯查询
  工人池;工人只跑 query_one_name 返回不可变结果,绝不碰文件与共享计数;
  分发线程独占计数、RoundRowWriter、重试队列与熔断器,零锁争用;
- 自有车道保护 _resolve_lane_guard:仿 _ops_rounds.ops_lane_guard 的结构
  保证,但绝不碰 _ops_store.append_ledger——解析轮不进「历史执行」表
  (D3 任务书坑 2,裁决第 8 条)。

词汇/静态守卫(D3 任务书 §1 两道全仓静态守卫):
- 禁 ``<obj>.state = ...`` 属性赋值——轮状态一律走局部变量与字典键;
- 本模块绝不构造 dns.resolver.Resolver,一律调 _dns_round.build_resolver。
"""
from __future__ import annotations

import contextlib
import hashlib
import heapq
import ipaddress
import json
import logging
import os
import time
import concurrent.futures as cf
from collections.abc import Callable, Iterable, Mapping
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path
from typing import Any
from urllib.parse import urlsplit

import dns.exception
import dns.resolver

from ipdb import _keys, _strkeys
from ipdb import _dns as _dns_obs
from ._round import (
    DEFAULT_CONCURRENCY,
    DEFAULT_CONSECUTIVE_TIMEOUT_ABORT,
    DEFAULT_EDNS_PAYLOAD,
    DEFAULT_MAX_NAMES,
    DEFAULT_MAX_RETRIES,
    DEFAULT_PROGRESS_EVERY,
    DEFAULT_QUERY_LIFETIME_S,
    DEFAULT_RESOLVER_NAME,
    DEFAULT_RETRY_DELAY_S,
    DEFAULT_ROUND_MAX_MIN,
    build_resolver,
    max_names_from_env,
    probe_resolver,
    round_max_min_from_env,
)

logger = logging.getLogger(__name__)

# 顺序状态文件(design.md §3.5:跨重启持久化「上轮失败 / 上轮没轮到」;
# 文件名不匹配 D2 任何正则,不影响首次部署判定与折盘)。
ORDER_STATE_FILENAME = "round-order-state.json"

_URL_PREFIXES = ("http://", "https://")

KIND_ANSWERED = "answered"
KIND_NXDOMAIN = "nxdomain"
KIND_NODATA = "nodata"
KIND_TIMEOUT = "timeout"
KIND_SERVFAIL = "servfail"

_FINAL_FAILED_KINDS = frozenset({KIND_TIMEOUT, KIND_SERVFAIL})


def _fmt_ts(now: datetime) -> str:
    if now.tzinfo is None:
        now = now.replace(tzinfo=timezone.utc)
    else:
        now = now.astimezone(timezone.utc)
    return now.strftime("%Y-%m-%dT%H:%M:%SZ")


# ── A. 名字收集(design.md §3.4)───────────────────────────────


def extract_resolvable_names(raw_keys: Iterable[str]) -> set[str]:
    """规范键 → 可解析名字集合:URL 键取域名主机(主机是 IP 字面量的
    丢弃,裁决第 7 条);哈希键(含 ``:``)跳过;其余按域名规则归一,
    非 None 即收录(天然兼容 #1001 的 xn-- 回退)。"""
    out: set[str] = set()
    for k in raw_keys:
        if not isinstance(k, str) or not k:
            continue
        if k.startswith(_URL_PREFIXES):
            try:
                host = urlsplit(k).hostname
            except ValueError:
                continue
            if not host:
                continue
            try:
                ipaddress.ip_address(host)
                continue  # IP 字面量主机:不走解析(裁决第 7 条)
            except ValueError:
                pass
            name = _keys.normalize_domain(host)
        elif ":" in k:
            continue  # 哈希键 sha256:… / md5:… 等
        else:
            name = _keys.normalize_domain(k)
        if name is not None:
            out.add(name)
    return out


def collect_target_names(sources: Iterable[Any]) -> set[str]:
    """扫全部带证据索引的启用源(has_keys=True)的现役指针,返回去重
    后的名字集合。指针缺失 / 追不上纪元的源本轮流空(scan_canonical_keys
    返回空集并打 WARNING,#989 管指针何时跟上,这里只读指针)。"""
    names: set[str] = set()
    for s in sources:
        if not getattr(s, "has_keys", False):
            continue
        names |= extract_resolvable_names(
            _strkeys.scan_canonical_keys(s.keys_base))
    return names


# ── B. 四段排序与顺序状态文件(design.md §3.5)─────────────────


def order_names_for_round(
    current_names: Iterable[str],
    *,
    known_names: Iterable[str],
    prev_unreached: Iterable[str],
    prev_failed: Iterable[str],
) -> list[str]:
    """严格四段排序(判序先后:先 prev_failed,再 prev_unreached,再
    not in known_names,其余归第 3 段);段内按名字 sha256 升序,让不同
    顶级域交错(design.md §3.5):
      1. 从没查过的名字;
      2. 上轮因上限没轮到的名字;
      3. 其余名字;
      4. 上轮两次都超时或 SERVFAIL 的名字(排最后)。"""
    known = frozenset(known_names)
    unreached = frozenset(prev_unreached)
    failed = frozenset(prev_failed)
    seg1: list[str] = []
    seg2: list[str] = []
    seg3: list[str] = []
    seg4: list[str] = []
    for name in current_names:
        if name in failed:
            seg4.append(name)
        elif name in unreached:
            seg2.append(name)
        elif name not in known:
            seg1.append(name)
        else:
            seg3.append(name)

    def _hash(name: str) -> bytes:
        return hashlib.sha256(name.encode("utf-8")).digest()

    return (sorted(seg1, key=_hash) + sorted(seg2, key=_hash)
            + sorted(seg3, key=_hash) + sorted(seg4, key=_hash))


def read_order_state(obs_root: Path) -> dict[str, Any]:
    """读顺序状态文件;缺失 / 损坏返回空态并打 WARNING(不炸轮)。"""
    path = obs_root / ORDER_STATE_FILENAME
    try:
        with open(path, "rb") as fh:
            obj = json.loads(fh.read().decode("utf-8"))
    except FileNotFoundError:
        return {"round_id": None, "failed": [], "unreached": []}
    except (OSError, ValueError, UnicodeDecodeError) as exc:
        logger.warning("dns-resolve: corrupt %s ignored: %s",
                       path, exc)
        return {"round_id": None, "failed": [], "unreached": []}
    if not isinstance(obj, dict):
        logger.warning("dns-resolve: %s is not an object; ignored", path)
        return {"round_id": None, "failed": [], "unreached": []}
    return {
        "round_id": obj.get("round_id"),
        "failed": [n for n in (obj.get("failed") or []) if isinstance(n, str)],
        "unreached": [n for n in (obj.get("unreached") or [])
                      if isinstance(n, str)],
    }


def advance_order_state(
    prev: Mapping[str, Any],
    *,
    this_failed: Iterable[str],
    this_unreached: Iterable[str],
    round_id: str,
) -> dict[str, Any]:
    """截断规则(design.md §3.5,D3 任务书 §1.5):
      next_failed   = this_failed | (this_unreached & prev_failed)
      next_unreached = this_unreached - prev_failed
    被截掉的上轮失败名字继续留第 4 段,绝不跳回第 2 段;上轮失败本轮
    查到了答案的名字离开 failed 集(它已有证据,不必再罚)。"""
    prev_failed = set(prev.get("failed") or [])
    failed_set = set(this_failed)
    unreached_set = set(this_unreached)
    return {
        "round_id": round_id,
        "failed": sorted(failed_set | (unreached_set & prev_failed)),
        "unreached": sorted(unreached_set - prev_failed),
    }


def write_order_state(obs_root: Path, state_obj: Mapping[str, Any]) -> None:
    """原子写顺序状态文件(同目录 .tmp + fsync + os.replace;临时文件名
    不匹配 D2 任何正则,不影响首次部署与折盘)。"""
    obs_root.mkdir(parents=True, exist_ok=True)
    final = obs_root / ORDER_STATE_FILENAME
    tmp = obs_root / (ORDER_STATE_FILENAME + ".tmp")
    payload = json.dumps(dict(state_obj), ensure_ascii=False,
                         sort_keys=True, separators=(",", ":")).encode("utf-8")
    with open(tmp, "wb") as fh:
        fh.write(payload)
        fh.flush()
        os.fsync(fh.fileno())
    os.replace(tmp, final)


# ── C. 单名解析(design.md §3.3,D3 任务书 §1.5-3)──────────────


@dataclass(frozen=True)
class NameQueryOutcome:
    """单名查询结果(不可变;工人线程只产出它,不碰共享状态)。"""

    name: str
    kind: str  # "answered" | "nxdomain" | "nodata" | "timeout" | "servfail"
    rows: tuple[dict[str, Any], ...]


def _cname_rows_from_messages(
    messages: Iterable[Any],
    name: str,
    ts: str,
    resolver_name: str,
    seen: set[str],
) -> list[dict[str, Any]]:
    """从响应消息的 CNAME 链逐跳提取行;所有跳的 name 均记被问名字
    (证据按「这一轮问了谁」记账),目标经 normalize_domain 过滤非法值,
    按 seen 去重(seen 由调用方跨 A/AAAA 两次查询携带,避免同一 CNAME
    在 A 与 AAAA 之间重复记行)。"""
    rows: list[dict[str, Any]] = []
    for msg in messages:
        try:
            chain = msg.resolve_chaining().cnames
        except Exception:
            continue  # 链解析不了就不记,宁少算
        for rrset in chain:
            for rd in rrset:
                target = _keys.normalize_domain(str(rd.target))
                if target is None or target == name or target in seen:
                    continue
                seen.add(target)
                rows.append({
                    "ts": ts, "name": name, "rtype": "CNAME",
                    "value": target, "ttl": rrset.ttl, "rcode": 0,
                    "resolver": resolver_name,
                })
    return rows


def query_one_name(
    resolver: dns.resolver.Resolver,
    name: str,
    *,
    now_fn: Callable[[], datetime],
    resolver_name: str = DEFAULT_RESOLVER_NAME,
) -> NameQueryOutcome:
    """单名解析:先问 A(带尾点 FQDN,raise_on_no_answer=False);A 超时
    / NXDOMAIN / SERVFAIL 一律不问 AAAA(design.md §3.3);仅当 A 收到
    rcode==0 才再问 AAAA(保留已拿到的 A/CNAME 行,不丢证据)。终判
    kind:至少 1 条带非空 value 的 A/AAAA/CNAME 行 → answered,否则
    nodata(全 NODATA 且无 CNAME)。"""
    ts = _fmt_ts(now_fn())
    fqdn = name if name.endswith(".") else name + "."
    seen_cnames: set[str] = {name}
    rows: list[dict[str, Any]] = []
    try:
        ans_a = resolver.resolve(fqdn, "A", raise_on_no_answer=False)
    except dns.resolver.NXDOMAIN as exc:
        # 悬空 CNAME 跳也记(证据永不灭失);NXDOMAIN 行本身 value/ttl
        # 都为 None(validate_row:rcode 3 强制)。
        rows.extend(_cname_rows_from_messages(
            (exc.responses() or {}).values(), name, ts, resolver_name,
            seen_cnames))
        rows.append({"ts": ts, "name": name, "rtype": "A", "value": None,
                     "ttl": None, "rcode": 3, "resolver": resolver_name})
        return NameQueryOutcome(name=name, kind=KIND_NXDOMAIN, rows=tuple(rows))
    except dns.exception.Timeout:
        # 不问 AAAA(design.md §3.3:同一个域的服务器不应答,两类记录
        # 都一样,省 5 秒),零行。
        return NameQueryOutcome(name=name, kind=KIND_TIMEOUT, rows=())
    except (dns.exception.DNSException, OSError):
        # 含 NoNameservers(SERVFORM/SERVFAIL)与网络层错误:零行,
        # 同样不问 AAAA。
        return NameQueryOutcome(name=name, kind=KIND_SERVFAIL, rows=())

    # A 收到 rcode==0:CNAME 链逐跳 + A 地址(或 NODATA 一行)。
    rows.extend(_cname_rows_from_messages([ans_a.response], name, ts,
                                          resolver_name, seen_cnames))
    if ans_a.rrset is not None and len(ans_a.rrset) > 0:
        for rd in ans_a.rrset:
            rows.append({"ts": ts, "name": name, "rtype": "A",
                         "value": str(rd), "ttl": ans_a.rrset.ttl,
                         "rcode": 0, "resolver": resolver_name})
    else:
        rows.append({"ts": ts, "name": name, "rtype": "A", "value": None,
                     "ttl": None, "rcode": 0, "resolver": resolver_name})

    # 仅当 A 正常应答才问 AAAA;AAAA 的任何失败都不丢已拿到的 A/CNAME
    # 行,也不把该名判失败。
    try:
        ans_aaaa = resolver.resolve(fqdn, "AAAA", raise_on_no_answer=False)
    except dns.resolver.NXDOMAIN as exc:
        rows.extend(_cname_rows_from_messages(
            (exc.responses() or {}).values(), name, ts, resolver_name,
            seen_cnames))
    except (dns.exception.DNSException, OSError):
        pass
    else:
        rows.extend(_cname_rows_from_messages([ans_aaaa.response], name, ts,
                                              resolver_name, seen_cnames))
        if ans_aaaa.rrset is not None and len(ans_aaaa.rrset) > 0:
            for rd in ans_aaaa.rrset:
                rows.append({"ts": ts, "name": name, "rtype": "AAAA",
                             "value": str(rd), "ttl": ans_aaaa.rrset.ttl,
                             "rcode": 0, "resolver": resolver_name})
        else:
            rows.append({"ts": ts, "name": name, "rtype": "AAAA",
                         "value": None, "ttl": None, "rcode": 0,
                         "resolver": resolver_name})

    answered = any(r["value"] is not None for r in rows)
    return NameQueryOutcome(
        name=name, kind=KIND_ANSWERED if answered else KIND_NODATA,
        rows=tuple(rows))


# ── D. 自有车道保护(D3 任务书坑 2:绝不碰 _ops_store)─────────


@contextlib.contextmanager
def _resolve_lane_guard(
    manager: Any,
    task: Any,
    *,
    obs_root: Path,
    round_id: str,
    started_at: str,
    now_fn: Callable[[], datetime],
    config_summary: Mapping[str, Any],
    resolver_name: str,
    flags: dict[str, bool],
    counters: Mapping[str, Any] | None = None,
):
    """轮体任意退出路径(正常 return / Exception / BaseException / 漏
    收口)都保证:rounds.ndjson 补一条 failed 记账行 + finish_ops_round
    释放车道。仿 _ops_rounds.ops_lane_guard 的结构,但绝不碰
    _ops_store.append_ledger(解析轮不进「历史执行」表,D3 任务书坑 2);
    failed 兜底行只补一条(flags['record_written'] 防回声,哲学 3)。

    flags 由轮体维护:record_written(记账行已落盘)/ finished(车道
    已收口),供兜底面判重。"""

    def _fail(reason: str) -> None:
        if not flags["record_written"]:
            try:
                now = _fmt_ts(now_fn())
                record = _dns_obs.make_round_record(
                    round_id=round_id, started_at=started_at,
                    finished_at=now, state="failed", duration_s=0,
                    resolver_name=resolver_name, resolver_version=None,
                    config_summary=dict(config_summary),
                    names_total=int((counters or {}).get("names_total", 0)),
                    names_reached=int((counters or {}).get("reached", 0)),
                    names_unreached=int(
                        (counters or {}).get("names_total", 0))
                    - int((counters or {}).get("reached", 0)),
                    rows=int((counters or {}).get("rows", 0)),
                )
                _dns_obs.append_round_record(obs_root, record)
                flags["record_written"] = True
            except Exception:
                logger.exception(
                    "resolve lane guard: failed to append failed record "
                    "(round %s)", round_id)
        if not flags["finished"]:
            try:
                manager.finish_ops_round(task.id, "failed", reason, "infra")
            except Exception:
                logger.exception(
                    "resolve lane guard: finish_ops_round failed (task %s) "
                    "— 车道释放链断,需人工介入", task.id)
            else:
                flags["finished"] = True

    try:
        yield
    except Exception as e:
        logger.exception("解析轮未捕获异常(task %s, round %s)",
                         task.id, round_id)
        _fail(f"resolve round crashed: {type(e).__name__}: {e}")
    except BaseException as e:
        _fail(f"resolve round crashed: {type(e).__name__}: {e}")
        raise
    finally:
        # 保险丝(预期不可达):轮体退出但车道仍被本 task 持有 = 任何
        # 收口路径都没走到。
        try:
            leaked = manager.ops_lane_owner() == task.id
        except Exception:
            leaked = False
        if leaked:
            _fail("结构性车道收口:轮体退出未收口(保险丝)")


# ── E. 单轮编排(design.md §3.6)───────────────────────────────

# 轮状态 → 任务终态映射:partial 也以任务终态 done 释放车道(partial-ness
# 只进记账行;TerminalTaskState 闭集 done/failed/cancelled 没有 partial)。
_TASK_STATE_BY_ROUND = {
    "done": "done", "partial": "done",
    "cancelled": "cancelled", "failed": "failed",
}


def execute_resolve_round(
    manager: Any,
    task: Any,
    *,
    index: _dns_obs.DnsObsIndex,
    sources: Iterable[Any],
    spec: Any,
    resolver_state: Any,
    obs_root: Path | None = None,
    round_id: str | None = None,
    now_fn: Callable[[], datetime] | None = None,
    clock_fn: Callable[[], float] | None = None,
    env: Mapping[str, str] | None = None,
    concurrency: int | None = None,
    max_names: int | None = None,
    round_max_min: int | None = None,
    query_lifetime_s: float = DEFAULT_QUERY_LIFETIME_S,
    edns_payload: int = DEFAULT_EDNS_PAYLOAD,
    retry_delay_s: int = DEFAULT_RETRY_DELAY_S,
    max_retries: int = DEFAULT_MAX_RETRIES,
    consecutive_timeout_abort: int = DEFAULT_CONSECUTIVE_TIMEOUT_ABORT,
    progress_every: int | None = None,
    probe_fn: Callable[[Any], tuple[bool, str | None]] | None = None,
    build_fn: Callable[..., dns.resolver.Resolver] | None = None,
    resolver_name: str = DEFAULT_RESOLVER_NAME,
) -> dict[str, Any]:
    """跑一轮解析并收口,返回写入 rounds.ndjson 的记账字典(21 键)。

    占车道由调用方(调度器 / 测试)负责;本函数负责轮体全程与收口:
    名字收集 → 四段排序 → 名单文件 → 32 工人池分发(重试队列满
    retry_delay_s 才重发,最多 max_retries 次)→ 收尾(临时文件压成独立
    gzip 成员接进当天按天文件、记账行落盘、索引提交、半截轮不覆写顺序
    状态文件)→ finish_ops_round 放车道。任何异常经 _resolve_lane_guard
    结构化收口。

    A 超时不问 AAAA 与连续超时熔断在 query_one_name / 分发循环内实现
    (熔断:连续 consecutive_timeout_abort 个名字最终超时且重探失败 →
    本轮 failed,车道释放,ResolverState 翻回 unreachable 并重启退避
    重探线程,D2 评审备忘 2;重探成功则清零继续跑)。"""
    now_fn = now_fn if now_fn is not None \
        else (lambda: datetime.now(timezone.utc))
    clock_fn = clock_fn if clock_fn is not None else time.monotonic
    obs_root = obs_root if obs_root is not None else _dns_obs.obs_dir()
    concurrency = DEFAULT_CONCURRENCY if concurrency is None else concurrency
    progress_every = DEFAULT_PROGRESS_EVERY if progress_every is None \
        else progress_every
    if max_names is None:
        max_names = max_names_from_env(env)
    if round_max_min is None:
        round_max_min = round_max_min_from_env(env)
    probe_fn = probe_fn if probe_fn is not None else probe_resolver
    build_fn = build_fn if build_fn is not None else build_resolver

    started_dt = now_fn()
    started_at = _fmt_ts(started_dt)
    if round_id is None:
        round_id = started_dt.strftime("%Y%m%d-%H%M%S")
    day_ymd = started_dt.strftime("%Y%m%d")
    config_summary = {
        "resolver": spec.raw,
        "round_max_min": round_max_min,
        "max_names": max_names,
        "concurrency": concurrency,
        "query_lifetime_s": query_lifetime_s,
        "edns_payload": edns_payload,
        "retry_delay_s": retry_delay_s,
        "max_retries": max_retries,
        "consecutive_timeout_abort": consecutive_timeout_abort,
    }

    flags = {"record_written": False, "finished": False}
    counters: dict[str, Any] = {"names_total": 0, "reached": 0, "rows": 0}

    with _resolve_lane_guard(
        manager, task, obs_root=obs_root, round_id=round_id,
        started_at=started_at, now_fn=now_fn, config_summary=config_summary,
        resolver_name=resolver_name, flags=flags, counters=counters,
    ):
        return _run_round_body(
            manager, task, index=index, sources=sources, spec=spec,
            resolver_state=resolver_state, obs_root=obs_root,
            round_id=round_id, started_dt=started_dt, day_ymd=day_ymd,
            now_fn=now_fn, clock_fn=clock_fn, concurrency=concurrency,
            max_names=max_names, round_max_min=round_max_min,
            query_lifetime_s=query_lifetime_s, edns_payload=edns_payload,
            retry_delay_s=retry_delay_s, max_retries=max_retries,
            consecutive_timeout_abort=consecutive_timeout_abort,
            progress_every=progress_every, probe_fn=probe_fn,
            build_fn=build_fn, resolver_name=resolver_name,
            config_summary=config_summary, flags=flags, counters=counters,
        )


def _run_round_body(
    manager: Any,
    task: Any,
    *,
    index: _dns_obs.DnsObsIndex,
    sources: Iterable[Any],
    spec: Any,
    resolver_state: Any,
    obs_root: Path,
    round_id: str,
    started_dt: datetime,
    day_ymd: str,
    now_fn: Callable[[], datetime],
    clock_fn: Callable[[], float],
    concurrency: int,
    max_names: int,
    round_max_min: int,
    query_lifetime_s: float,
    edns_payload: int,
    retry_delay_s: int,
    max_retries: int,
    consecutive_timeout_abort: int,
    progress_every: int,
    probe_fn: Callable[[Any], tuple[bool, str | None]],
    build_fn: Callable[..., dns.resolver.Resolver],
    resolver_name: str,
    config_summary: Mapping[str, Any],
    flags: dict[str, bool],
    counters: dict[str, Any],
) -> dict[str, Any]:
    # 1. 扫名字 → 读顺序状态 → 排四段序 → 全量范围写名单文件
    current_names = collect_target_names(sources)
    prev = read_order_state(obs_root)
    ordered = order_names_for_round(
        current_names, known_names=index.known_names(),
        prev_unreached=prev.get("unreached") or [],
        prev_failed=prev.get("failed") or [])
    names_total = len(ordered)
    counters["names_total"] = names_total
    _dns_obs.write_names_file(obs_root, round_id, ordered)
    to_process = list(ordered[:max_names]) if max_names is not None \
        else list(ordered)

    # 2. 预算从第一个查询起算(design.md §3.3)
    t0 = clock_fn()
    deadline = t0 + round_max_min * 60

    # 3. 唯一共享 Resolver + 轮写手
    resolver = build_fn(spec.host, spec.port, lifetime=query_lifetime_s,
                        edns_payload=edns_payload)
    writer = _dns_obs.RoundRowWriter(obs_root, day_ymd, round_id)

    kind_counts = {KIND_ANSWERED: 0, KIND_NXDOMAIN: 0, KIND_NODATA: 0,
                   KIND_SERVFAIL: 0, KIND_TIMEOUT: 0}
    reached = 0
    reached_names: set[str] = set()
    this_failed_names: set[str] = set()
    consecutive_timeouts = 0
    abort_reason: str | None = None
    state = "done"
    retry_heap: list[tuple[float, int, str, int]] = []  # (due, seq, name, attempt)
    seq = 0
    next_idx = 0
    inflight: dict[cf.Future, tuple[str, int]] = {}

    def _progress() -> None:
        manager.ops_log(
            task.id,
            f"[resolve] done={reached}/{names_total} "
            f"nxdomain={kind_counts[KIND_NXDOMAIN]} "
            f"servfail={kind_counts[KIND_SERVFAIL]} "
            f"timeout={kind_counts[KIND_TIMEOUT]}")

    def _handle(f: cf.Future) -> None:
        nonlocal reached, consecutive_timeouts, seq, abort_reason, state
        name, attempt = inflight.pop(f)
        outcome = f.result()
        kind = outcome.kind
        if kind == KIND_TIMEOUT:
            consecutive_timeouts += 1
        else:
            consecutive_timeouts = 0
        if kind in _FINAL_FAILED_KINDS and attempt < max_retries:
            # 不写行、不入最终计数;满 retry_delay_s 才重发
            seq += 1
            heapq.heappush(retry_heap,
                           (clock_fn() + retry_delay_s, seq, name, attempt + 1))
        else:
            reached += 1
            counters["reached"] = reached
            reached_names.add(name)
            kind_counts[kind] += 1
            if kind in _FINAL_FAILED_KINDS:
                this_failed_names.add(name)
            for row in outcome.rows:
                writer.write_row(row)
                counters["rows"] = writer.row_count
            if progress_every > 0 and reached % progress_every == 0:
                _progress()
        # 连续超时熔断(design.md §3.6 / D3 任务书 §1.5-4):达到阈值时
        # 重探;失败 → 翻回 unreachable + 重启退避线程(D2 评审备忘 2,
        # 必须在同一 ResolverState 实例上重启)并判本轮失败;成功 → 清零
        if kind == KIND_TIMEOUT \
                and consecutive_timeouts >= consecutive_timeout_abort:
            ok, err = probe_fn(spec)
            if ok:
                consecutive_timeouts = 0
            else:
                resolver_state.record_probe(False, err)
                abort_reason = (
                    f"consecutive timeout abort: {consecutive_timeouts} "
                    f"names timed out and probe failed ({err})")
                state = "failed"

    # 分发主循环:本线程独占计数 / 写手 / 重试队列 / 熔断器;工人只跑
    # query_one_name 返回不可变结果。在飞 future 数 ≤ concurrency,
    # executor 队列无积压,收尾 shutdown 等待 ≤ 一次查询预算。
    with cf.ThreadPoolExecutor(max_workers=concurrency) as pool:
        while True:
            if task.token.is_cancelled():
                state = "cancelled"
                break
            if state == "failed":
                break
            # 收割已完成的 future(完成顺序无关;计数全在分发线程)
            for f in [f for f in inflight if f.done()]:
                _handle(f)
            if state == "failed":
                break
            # 「全部做完退出」与预算到线都排在派发之前(D3b 修批复审
            # P2-1):等待期间越过预算线时,这一轮收割完一个新查询都
            # 不派,直接 partial——旧顺序先派发后检查,到线瞬间还会
            # 按空闲槽位再多派最多一轮
            if not inflight and next_idx >= len(to_process) \
                    and not retry_heap:
                break  # 全部处理完
            if clock_fn() >= deadline:
                state = "partial"
                break
            # 派发:优先派发已满 retry_delay_s 的重试项,再派新名字
            now_c = clock_fn()
            while len(inflight) < concurrency:
                if retry_heap and retry_heap[0][0] <= now_c:
                    _due, _s, rname, rattempt = heapq.heappop(retry_heap)
                    nxt, nattempt = rname, rattempt
                elif next_idx < len(to_process):
                    nxt, nattempt = to_process[next_idx], 0
                    next_idx += 1
                else:
                    break
                fut = pool.submit(query_one_name, resolver, nxt,
                                  now_fn=now_fn, resolver_name=resolver_name)
                inflight[fut] = (nxt, nattempt)
                now_c = clock_fn()
            if not inflight:
                # 只剩未到期重试项:可取消等到最近到期点(预算到线
                # 已在派发前拦下,这里 budget 必为正)
                budget = deadline - clock_fn()
                wait_due = retry_heap[0][0] - clock_fn()
                wait_for = min(max(wait_due, 0.05), max(budget, 0.05), 0.5)
                if task.token.wait(wait_for):
                    state = "cancelled"
                    break
                continue
            # 等任一完成 / 重试到期 / 取消 / 死线(短窗轮询,取消及时)
            next_retry_due = retry_heap[0][0] - clock_fn() if retry_heap \
                else None
            budget = deadline - clock_fn()
            timeout_s = min(budget, 0.5)
            if next_retry_due is not None:
                timeout_s = min(timeout_s, max(next_retry_due, 0.05))
            cf.wait(list(inflight.keys()), timeout=max(timeout_s, 0.02),
                    return_when=cf.FIRST_COMPLETED)

    # 线程池收尾的 shutdown 已等在飞线程跑完(D3b 评审 P2-1):退出
    # 后对没抛异常的 future 补收一次——重试额度没用完的失败例外
    # (见循环内注释),其余写行、计 reached;不再往重试队列塞新项
    # (已到退出点,重试没有下一次了);抛异常的结果丢弃
    # (query_one_name 自身兜异常,此处只是保险)。
    for f in [f for f in inflight if f.done()]:
        name, _attempt = inflight.pop(f)
        try:
            outcome = f.result()
        except Exception:
            continue
        if outcome.kind in _FINAL_FAILED_KINDS and _attempt < max_retries:
            # 重试额度没用完的超时/SERVFAIL:不算已应答、不写行,与
            # 主循环里进重试队列的同类名字同口径归「没轮到」(D3b 修批
            # 复审 P2-2,记账/日志/排序状态三处对齐)——自然落进
            # set(ordered) - reached_names,下轮第 2 段优先补查
            continue
        reached += 1
        counters["reached"] = reached
        reached_names.add(name)
        kind_counts[outcome.kind] += 1
        if outcome.kind in _FINAL_FAILED_KINDS:
            # 能进这里的最终失败只剩重试耗尽的(额度没用完的上面已挡),
            # 进第 4 段
            this_failed_names.add(name)
        for row in outcome.rows:
            writer.write_row(row)
            counters["rows"] = writer.row_count

    # 全做完且受 max_names 截断 → partial(design.md §3.5:没轮到的
    # 下轮排第 2 段)
    if state == "done" and max_names is not None \
            and len(ordered) > len(to_process):
        state = "partial"

    # ── 收尾(design.md §3.6 第 6 步)──────────────────────────
    finished_dt = now_fn()
    finished_at = _fmt_ts(finished_dt)
    duration_s = max(0.0, clock_fn() - t0)

    writer.flush()
    raw_lines: list[bytes] = []
    if writer.row_count > 0:
        raw_lines = [ln for ln in writer.tmp_path.read_bytes().split(b"\n")
                     if ln.strip()]
    # 先压盘再提交索引:记账行要带 file/file_bytes,索引行从临时文件
    # 逐行解出喂给 commit_round(行字典不在本轮常驻;commit_round 内部
    # 自行校验,坏行计 skipped,宁少算)
    daily_path, gzip_bytes = writer.commit()
    record = _dns_obs.make_round_record(
        round_id=round_id, started_at=_fmt_ts(started_dt),
        finished_at=finished_at, state=state, duration_s=duration_s,
        resolver_name=resolver_name, resolver_version=None,
        config_summary=dict(config_summary),
        names_total=names_total, names_reached=reached,
        names_unreached=names_total - reached,
        answered=kind_counts[KIND_ANSWERED],
        nxdomain=kind_counts[KIND_NXDOMAIN],
        nodata=kind_counts[KIND_NODATA],
        servfail=kind_counts[KIND_SERVFAIL],
        timeout=kind_counts[KIND_TIMEOUT],
        rows=len(raw_lines),
        file=daily_path.name if gzip_bytes else None,
        file_bytes=gzip_bytes)
    _dns_obs.append_round_record(obs_root, record)
    flags["record_written"] = True
    index.commit_round(
        (_dns_obs.parse_row_line(ln) for ln in raw_lines),
        round_record=record, names_in_round=ordered,
        now_utc=finished_dt)
    if state in _dns_obs.FINISHED_ROUND_STATES:
        write_order_state(obs_root, advance_order_state(
            prev, this_failed=this_failed_names,
            this_unreached=set(ordered) - reached_names,
            round_id=round_id))
    logger.info(
        "resolve round %s: state=%s names=%d reached=%d answered=%d "
        "nxdomain=%d nodata=%d servfail=%d timeout=%d rows=%d duration=%.1fs",
        round_id, state, names_total, reached, kind_counts[KIND_ANSWERED],
        kind_counts[KIND_NXDOMAIN], kind_counts[KIND_NODATA],
        kind_counts[KIND_SERVFAIL], kind_counts[KIND_TIMEOUT],
        len(raw_lines), duration_s)
    manager.ops_log(
        task.id,
        f"[resolve] round {round_id} {state}: done={reached}/{names_total} "
        f"answered={kind_counts[KIND_ANSWERED]} rows={len(raw_lines)}")
    manager.finish_ops_round(
        task.id, _TASK_STATE_BY_ROUND[state],
        error=abort_reason if state == "failed" else None,
        error_code="infra" if state == "failed" else None)
    flags["finished"] = True
    return record
