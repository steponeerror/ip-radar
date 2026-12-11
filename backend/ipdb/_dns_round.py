"""解析轮配置、解析器构造口、探活与退避重探(#678 切法二 D2,#1048)。

职责面(design.md §4.3):
- IP_RADAR_RESOLVER / IP_RADAR_RESOLVE_AT 配置解析与校验;
- **全后端唯一**的 dns.resolver.Resolver(configure=False) 构造口
  build_resolver(踩坑 2:dnspython 2.9.2 的 nameservers setter 拒绝
  主机名字符串,先 resolve_resolver_host 转成 IP 字面量再喂);
- 根域 NS 探活 probe_resolver 与指数退避重探守护线程 ``dns-probe``
  (ResolverState);
- next_round_at 纯函数与 /api/db-status 的 resolver 内存状态快照。

红线:本模块不在 HTTP 请求线程里扫磁盘或发网络包
(status_snapshot 纯读内存);探活只问解析器自己('.' 根域 NS),
绝不拿任何情报域名来查;零配置(off)时不起任何线程、不发任何包。

词汇守卫(test_vocab_contract):禁 ``<obj>.state = ...`` 属性赋值
——解析器态一律叫 ``self._resolver_status``,配置判定叫 ``spec.kind``。

静态守卫(tests/core/test_dns_round.py):dnspython 解析器在全仓只许
本模块的 build_resolver 一处以 configure=False 构造;碰系统默认
resolv.conf 的三个 dnspython 捷径(默认解析器 getter、make_resolver_at
式构造、模块级 resolve 函数)全仓禁用——它们违反纯本地与确定性。
"""
from __future__ import annotations

import ipaddress
import logging
import os
import re
import socket
import threading
from collections.abc import Callable, Mapping
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from typing import Any

import dns.exception
import dns.resolver

from ipdb import _dns_obs

logger = logging.getLogger(__name__)

# ── A. 常量(供 D2 与未来 D3 共用)────────────────────────────

ENV_RESOLVER = "IP_RADAR_RESOLVER"
ENV_RESOLVE_AT = "IP_RADAR_RESOLVE_AT"

DEFAULT_RESOLVE_AT = "07:10"
DEFAULT_ROUND_MAX_MIN = 20
DEFAULT_MAX_NAMES = 150_000
DEFAULT_WINDOW_DAYS = 30
DEFAULT_RESOLVER_PORT = 53
DEFAULT_RESOLVER_NAME = "unbound"
DEFAULT_QUERY_LIFETIME_S = 5.0
DEFAULT_EDNS_PAYLOAD = 1232
DEFAULT_RETRY_DELAY_S = 60
DEFAULT_MAX_RETRIES = 1
DEFAULT_CONSECUTIVE_TIMEOUT_ABORT = 100
DEFAULT_LANE_RETRY_INTERVAL_S = 1800
DEFAULT_LANE_MAX_ATTEMPTS = 4
PROBE_BACKOFF_INITIAL_S = 60.0
PROBE_BACKOFF_MAX_S = 600.0

_BRACKET_RESOLVER_RE = re.compile(r"^\[([^\]]+)\](?::([0-9]+))?$")
_HOST_LABEL_RE = re.compile(r"^[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?$")
_RESOLVE_AT_RE = re.compile(r"^([0-9]{2}):([0-9]{2})$")
_ASCII_DIGITS_RE = re.compile(r"^[0-9]+$")


# ── B. 配置解析 ───────────────────────────────────────────────


@dataclass(frozen=True)
class ResolverSpec:
    """解析器配置判定结果(kind 不叫 state:词汇守卫 + 与 API 输出
    字典里的 "state" 一个拼写一个概念)。"""

    kind: str            # "off" | "configured" | "invalid"
    host: str | None
    port: int | None
    raw: str = ""


def _valid_host(host: str) -> bool:
    """IPv4 字面量,或合法主机名(全长 1..253、允许去一个尾点、每段
    满足通常标签规则;允许单标签容器服务名如 ``unbound``;整串全是
    数字标签不收,防误把端口当主机)。"""
    try:
        ipaddress.IPv4Address(host)
        return True
    except ValueError:
        pass
    name = host[:-1] if host.endswith(".") else host
    if not (1 <= len(name) <= 253):
        return False
    labels = name.split(".")
    for label in labels:
        if _HOST_LABEL_RE.fullmatch(label) is None:
            return False
    if all(label.isdigit() for label in labels):
        return False
    return True


def parse_resolver_spec(raw: str | None) -> ResolverSpec:
    """IP_RADAR_RESOLVER 判定:未设/空白 → off(注意 .env 写
    ``IP_RADAR_RESOLVER=`` 透传进来是空串,必须判 off 不是 invalid);
    可解析 → configured;写错 → invalid。"""
    if raw is None or raw.strip() == "":
        return ResolverSpec(kind="off", host=None, port=None, raw="")
    s = raw.strip()
    if any(ch.isspace() or ord(ch) < 0x20 or ch in "/@" for ch in s):
        return ResolverSpec(kind="invalid", host=None, port=None, raw=s)
    m = _BRACKET_RESOLVER_RE.fullmatch(s)
    if m is not None:  # IPv6 方括号形式
        addr, port_s = m.group(1), m.group(2)
        try:
            ipaddress.IPv6Address(addr)
        except ValueError:
            return ResolverSpec(kind="invalid", host=None, port=None, raw=s)
        port = int(port_s) if port_s is not None else DEFAULT_RESOLVER_PORT
        if not (1 <= port <= 65535):
            return ResolverSpec(kind="invalid", host=None, port=None, raw=s)
        return ResolverSpec(kind="configured", host=addr, port=port, raw=s)
    if s.count(":") >= 2:
        # 裸 IPv6 无方括号:主机与端口有歧义
        return ResolverSpec(kind="invalid", host=None, port=None, raw=s)
    if ":" in s:
        host, port_s = s.rsplit(":", 1)
        if _ASCII_DIGITS_RE.fullmatch(port_s) is None:
            return ResolverSpec(kind="invalid", host=None, port=None, raw=s)
        port = int(port_s)
        if not (1 <= port <= 65535):
            return ResolverSpec(kind="invalid", host=None, port=None, raw=s)
    else:
        host, port = s, DEFAULT_RESOLVER_PORT
    if host == "" or not _valid_host(host):
        return ResolverSpec(kind="invalid", host=None, port=None, raw=s)
    return ResolverSpec(kind="configured", host=host, port=port, raw=s)


def parse_resolve_at(raw: str | None) -> tuple[int, int]:
    """HH:MM → (hh, mm);未设或空串 → (7, 10);写错打 WARNING 回落
    (7, 10)。"""
    if raw is None or raw.strip() == "":
        return 7, 10
    m = _RESOLVE_AT_RE.fullmatch(raw.strip())
    if m is None:
        logger.warning("%s=%r is not HH:MM; using default %s",
                       ENV_RESOLVE_AT, raw, DEFAULT_RESOLVE_AT)
        return 7, 10
    hh, mm = int(m.group(1)), int(m.group(2))
    if hh > 23 or mm > 59:
        logger.warning("%s=%r out of range; using default %s",
                       ENV_RESOLVE_AT, raw, DEFAULT_RESOLVE_AT)
        return 7, 10
    return hh, mm


def compute_next_round_at(resolve_at: str | None, now_utc: datetime) -> str:
    """纯函数:给定 now_utc(UTC 或无时区按 UTC 解释)与 HH:MM,先构造
    当天该时刻;已过则加 1 天;返回 YYYY-MM-DDTHH:MM:SSZ。"""
    hh, mm = parse_resolve_at(resolve_at)
    if now_utc.tzinfo is None:
        now_utc = now_utc.replace(tzinfo=timezone.utc)
    else:
        now_utc = now_utc.astimezone(timezone.utc)
    candidate = now_utc.replace(hour=hh, minute=mm, second=0, microsecond=0)
    if candidate <= now_utc:
        candidate += timedelta(days=1)
    return candidate.strftime("%Y-%m-%dT%H:%M:%SZ")


# ── C. 全后端唯一的解析器构造口与根域 NS 探活 ─────────────────


def resolve_resolver_host(host: str, port: int) -> str:
    """把解析器自己的地址转成 IP 字面量:IPv4/IPv6 字面量直接返回压缩
    形;容器内网服务名(如 'unbound')用 socket.getaddrinfo(SOCK_DGRAM)
    取解析器容器自己的 IP(优先 AF_INET,次选 AF_INET6)。只找解析器
    自己的地址,绝不拿任何情报域名来查。"""
    for cls in (ipaddress.IPv4Address, ipaddress.IPv6Address):
        try:
            return str(cls(host))
        except ValueError:
            continue
    infos = socket.getaddrinfo(host, port, type=socket.SOCK_DGRAM)
    fallback: str | None = None
    for family, _type, _proto, _canonname, sockaddr in infos:
        ip = sockaddr[0]
        if family == socket.AF_INET:
            return ip
        if family == socket.AF_INET6 and fallback is None:
            fallback = ip
    if fallback is not None:
        return fallback
    raise OSError(f"cannot resolve resolver host {host!r}")


def build_resolver(
    host: str,
    port: int,
    *,
    lifetime: float = DEFAULT_QUERY_LIFETIME_S,
    edns_payload: int = DEFAULT_EDNS_PAYLOAD,
    resolve_host_fn: Callable[[str, int], str] = resolve_resolver_host,
) -> dns.resolver.Resolver:
    """全后端唯一的 dns.resolver.Resolver 构造点!严禁 configure=True,
    严禁走 dnspython 的任何系统默认解析器捷径(模块头静态守卫注);
    dnspython 2.9.2 的 nameservers setter 拒绝主机名字符串,所以必须
    先把解析器主机名转成 IP 字面量(测试在
    tests/core/test_dns_round.py 钉死这一点)。"""
    ip = resolve_host_fn(host, port)
    res = dns.resolver.Resolver(configure=False)
    res.nameserver_ports = {ip: port}
    res.nameservers = [ip]
    res.use_edns(edns=0, payload=edns_payload)
    res.lifetime = lifetime
    res.timeout = min(2.0, lifetime)
    return res


def probe_resolver(
    spec: ResolverSpec,
    *,
    lifetime: float = DEFAULT_QUERY_LIFETIME_S,
    build_fn: Callable[..., dns.resolver.Resolver] = build_resolver,
) -> tuple[bool, str | None]:
    """发一次根域 NS('.')查询探活;收到至少 1 条记录返回 (True, None);
    任何异常(超时/无路由/解析器名找不到/DNSException/OSError)捕获并
    返回 (False, 错因)。"""
    if spec.kind != "configured" or spec.host is None or spec.port is None:
        return False, f"resolver not configured (kind={spec.kind})"
    try:
        res = build_fn(spec.host, spec.port, lifetime=lifetime)
        answer = res.resolve(".", "NS")
        if len(answer) >= 1:
            return True, None
        return False, "empty NS answer for root zone"
    except (dns.exception.DNSException, OSError, socket.gaierror) as exc:
        return False, f"{type(exc).__name__}: {exc}"


# ── D. ResolverState 状态器与后台退避重探线程(dns-probe)──────


def _format_now_utc(now: datetime) -> str:
    if now.tzinfo is None:
        now = now.replace(tzinfo=timezone.utc)
    else:
        now = now.astimezone(timezone.utc)
    return now.strftime("%Y-%m-%dT%H:%M:%SZ")


class ResolverState:
    """解析器可达性状态器:配置判定 + 探活结果 + 下轮时刻。
    configured 在探活通过之前绝不冒充 ok(初始即 unreachable)。"""

    def __init__(
        self,
        *,
        spec: ResolverSpec,
        resolve_at: str | None = None,
        probe_fn: Callable[[ResolverSpec], tuple[bool, str | None]] | None = None,
        now_fn: Callable[[], datetime] | None = None,
        wait_fn: Callable[[threading.Event, float], bool] | None = None,
        backoff_initial_s: float = PROBE_BACKOFF_INITIAL_S,
        backoff_max_s: float = PROBE_BACKOFF_MAX_S,
    ) -> None:
        self._spec = spec
        # 环境变量只在 from_env 一处读:这里再回落读 os.environ 会把
        # from_env(自定义字典) 的隔离击穿——字典里没写 IP_RADAR_RESOLVE_AT
        # 传进来的是 None,全局设了 23:45 时 next_round_at 就被污染
        # (评审 P1-5 实测)
        self._resolve_at = resolve_at
        self._probe_fn = probe_fn if probe_fn is not None else probe_resolver
        self._now_fn = now_fn if now_fn is not None \
            else (lambda: datetime.now(timezone.utc))
        self._wait_fn = wait_fn if wait_fn is not None \
            else (lambda ev, t: ev.wait(t))
        self._backoff_initial_s = backoff_initial_s
        self._backoff_max_s = backoff_max_s
        self._lock = threading.RLock()
        self._stop_event: threading.Event | None = None
        self._thread: threading.Thread | None = None
        if spec.kind == "off":
            self._resolver_status = "off"
        elif spec.kind == "invalid":
            logger.warning("IP_RADAR_RESOLVER=%r failed to parse; "
                           "resolver feature marked invalid (no probing)",
                           spec.raw)
            self._resolver_status = "invalid"
        else:
            self._resolver_status = "unreachable"
        self._checked_at: str | None = None

    @classmethod
    def from_env(
        cls,
        env: Mapping[str, str] | None = None,
        **kwargs: Any,
    ) -> "ResolverState":
        src = os.environ if env is None else env
        kwargs.setdefault("resolve_at", src.get(ENV_RESOLVE_AT))
        return cls(spec=parse_resolver_spec(src.get(ENV_RESOLVER)), **kwargs)

    # ── 读侧 ──

    @property
    def status(self) -> str:
        with self._lock:
            return self._resolver_status

    @property
    def checked_at(self) -> str | None:
        with self._lock:
            return self._checked_at

    @property
    def spec(self) -> ResolverSpec:
        return self._spec

    # ── 后台退避重探线程 ──

    def start_background(self) -> bool:
        """仅 configured 起线程;off/invalid 直接 False、零线程零包。"""
        if self._spec.kind != "configured":
            return False
        if self._thread is not None and self._thread.is_alive():
            return True
        stop_event = threading.Event()
        self._stop_event = stop_event
        self._thread = threading.Thread(
            target=self._probe_loop, args=(stop_event,),
            daemon=True, name="dns-probe")
        self._thread.start()
        return True

    def _probe_loop(self, stop_event: threading.Event) -> None:
        # 指数退避序列 60 → 120 → 240 → 480 → 600 → 600 …;探活通过即
        # 收线程(成功是稳态,不需要持续探测);线程体全兜异常。
        try:
            delay = self._backoff_initial_s
            while True:
                if stop_event.is_set():
                    return
                try:
                    ok, err = self._probe_fn(self._spec)
                except Exception as exc:  # 探针自身意外抛错按失败计
                    ok, err = False, f"probe crashed: {exc}"
                with self._lock:
                    self._checked_at = _format_now_utc(self._now_fn())
                    if ok:
                        self._resolver_status = "ok"
                        return
                    self._resolver_status = "unreachable"
                logger.warning(
                    "dns-probe: resolver %r unreachable (%s); retry in %ss",
                    self._spec.raw, err, delay)
                if self._wait_fn(stop_event, delay):
                    return  # 被叫停
                delay = min(delay * 2.0, self._backoff_max_s)
        except Exception:
            logger.exception("dns-probe: probe loop crashed")

    def stop(self) -> None:
        """只 set 不 join。"""
        if self._stop_event is not None:
            self._stop_event.set()

    def join_for_test(self, timeout: float = 5.0) -> None:
        if self._thread is not None and self._thread.is_alive():
            self._thread.join(timeout=timeout)

    # ── 时刻与快照 ──

    def next_round_at(self, *, now_utc: datetime | None = None) -> str | None:
        """下轮计划时刻;未配置(off/invalid)返回 None。"""
        if self._spec.kind != "configured":
            return None
        return compute_next_round_at(
            self._resolve_at, now_utc if now_utc is not None else self._now_fn())

    def status_snapshot(self, index: _dns_obs.DnsObsIndex, *,
                        now_utc: datetime | None = None) -> dict[str, Any]:
        """/api/db-status 的 resolver 块(键名逐字对齐 design.md §4.3);
        纯读内存,绝不在请求线程扫盘或发包。state 与 checked_at 在同一
        次加锁里取,避免探活线程刚切换状态的一瞬读到旧状态配新时刻
        (评审 P2-7)。"""
        with self._lock:
            status = self._resolver_status
            checked_at = self._checked_at
        return {
            "state": status,
            "checked_at": checked_at,
            "next_round_at": self.next_round_at(now_utc=now_utc),
            "index": index.stats(),
            "last_round": index.last_round_summary(),
        }


# ── 模块级默认单例(公有函数名,测试免私名 patch)──────────────

_default_lock = threading.Lock()
_default_state: ResolverState | None = None


def get_default_state() -> ResolverState:
    """取(或按当前 env 惰性构造,不起线程)默认状态器。"""
    global _default_state
    with _default_lock:
        if _default_state is None:
            _default_state = ResolverState.from_env()
        return _default_state


def start_background(*, env: Mapping[str, str] | None = None) -> ResolverState:
    """先停旧实例,按当前 env 重建并仅在 configured 时起探活线程。"""
    global _default_state
    with _default_lock:
        if _default_state is not None:
            _default_state.stop()
            # 生产首次启动旧实例为 None 不触发;只在同一进程反复起停
            # (测试反复起 lifespan)时等到旧线程退出,防线程累积
            _default_state.join_for_test(1.0)
        state = ResolverState.from_env(env)
        state.start_background()
        _default_state = state
        return state


def stop() -> None:
    global _default_state
    with _default_lock:
        if _default_state is not None:
            _default_state.stop()


def reset_default() -> None:
    """停线程并清空默认单例(测试清理用)。"""
    global _default_state
    with _default_lock:
        if _default_state is not None:
            _default_state.stop()
            _default_state.join_for_test(1.0)
        _default_state = None


def current_status_snapshot(index: _dns_obs.DnsObsIndex | None = None
                            ) -> dict[str, Any]:
    """/api/db-status 调:默认实例未启动时按当前 env 构造一个不起线程
    的只读状态器 + 默认折索引,返回快照。"""
    with _default_lock:
        state = _default_state
    if state is None:
        state = ResolverState.from_env()
    idx = index if index is not None else _dns_obs.get_default_index()
    return state.status_snapshot(idx)
