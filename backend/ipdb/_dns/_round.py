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
import time
from collections.abc import Callable, Mapping
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any

from ipdb import _background

import dns.exception
import dns.resolver

from ipdb import _dns as _dns_obs

logger = logging.getLogger(__name__)

# ── A. 常量(供 D2/D3 与手册、更新日志共用;缺省值只写这一处,#1049
#    D3 主会话补充第 3 条)────────────────────────────

ENV_RESOLVER = "IP_RADAR_RESOLVER"
ENV_RESOLVE_AT = "IP_RADAR_RESOLVE_AT"
ENV_ROUND_MAX_MIN = "IP_RADAR_RESOLVE_ROUND_MAX_MIN"
ENV_MAX_NAMES = "IP_RADAR_RESOLVE_MAX_NAMES"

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
DEFAULT_CONCURRENCY = 32
DEFAULT_PROGRESS_EVERY = 500
DEFAULT_FIRST_DEPLOY_POLL_S = 60.0
DEFAULT_FIRST_DEPLOY_POLL_MAX = 10
MAX_ROUND_MAX_MIN = 1440
MAX_MAX_NAMES = 5_000_000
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


def round_max_min_from_env(env: Mapping[str, str] | None = None) -> int:
    """IP_RADAR_RESOLVE_ROUND_MAX_MIN:未设/空串 → 20;合法 1..1440;
    写错打 WARNING 回落 20(#1049 D3,缺省值出处 = 本模块常量)。"""
    raw = (os.environ if env is None else env).get(ENV_ROUND_MAX_MIN)
    if raw is None or raw.strip() == "":
        return DEFAULT_ROUND_MAX_MIN
    try:
        n = int(raw.strip())
    except ValueError:
        logger.warning("%s=%r is not an integer; using default %s",
                       ENV_ROUND_MAX_MIN, raw, DEFAULT_ROUND_MAX_MIN)
        return DEFAULT_ROUND_MAX_MIN
    if not (1 <= n <= MAX_ROUND_MAX_MIN):
        logger.warning("%s=%r out of range 1..%d; using default %s",
                       ENV_ROUND_MAX_MIN, raw, MAX_ROUND_MAX_MIN,
                       DEFAULT_ROUND_MAX_MIN)
        return DEFAULT_ROUND_MAX_MIN
    return n


def max_names_from_env(env: Mapping[str, str] | None = None) -> int:
    """IP_RADAR_RESOLVE_MAX_NAMES:未设/空串 → 150000;合法
    1..5000000;写错打 WARNING 回落 150000(#1049 D3)。"""
    raw = (os.environ if env is None else env).get(ENV_MAX_NAMES)
    if raw is None or raw.strip() == "":
        return DEFAULT_MAX_NAMES
    try:
        n = int(raw.strip())
    except ValueError:
        logger.warning("%s=%r is not an integer; using default %s",
                       ENV_MAX_NAMES, raw, DEFAULT_MAX_NAMES)
        return DEFAULT_MAX_NAMES
    if not (1 <= n <= MAX_MAX_NAMES):
        logger.warning("%s=%r out of range 1..%d; using default %s",
                       ENV_MAX_NAMES, raw, MAX_MAX_NAMES, DEFAULT_MAX_NAMES)
        return DEFAULT_MAX_NAMES
    return n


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
        backoff_initial_s: float | None = None,
        backoff_max_s: float | None = None,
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
        # 缺省值在构造时才取模块常量(不写进参数缺省):测试可以把
        # PROBE_BACKOFF_INITIAL_S 换小,让首探失败的重试马上就来
        # (test_lifespan_configured_starts_scheduler_thread,#1097 CI 偶红)
        self._backoff_initial_s = (PROBE_BACKOFF_INITIAL_S if backoff_initial_s is None
                                   else backoff_initial_s)
        self._backoff_max_s = (PROBE_BACKOFF_MAX_S if backoff_max_s is None
                               else backoff_max_s)
        self._lock = threading.RLock()
        self._stop_event: threading.Event | None = None
        self._thread: threading.Thread | None = None
        # stop() 后置 True(#1049 D3):record_probe(False) 只在未叫停时
        # 才自动重启退避重探线程;start_background() 置回 False。
        self._stopped: bool = False
        # 重试窗口内的「下轮」覆盖值(design.md §4.1:下一次重试时刻比
        # 定时点更近时,db-status 的 next_round_at 优先显示它;
        # set_next_retry_at 写,轮真正起跑 / 周期结束清空回落定时点)
        self._next_retry_at: str | None = None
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
        with self._lock:
            if self._thread is not None and self._thread.is_alive():
                return True
            self._stopped = False
            return self._spawn_probe_thread_locked()

    def _spawn_probe_thread_locked(self) -> bool:
        """须持 self._lock 调用:置新 stop_event 并起探活线程。「判没
        停过 + 起线程」同一把锁(D3b 评审 P2-2):record_probe 的自动
        重启与 stop() 并发时,不会在 stop() 之后又起一个线程。"""
        stop_event = threading.Event()
        self._stop_event = stop_event
        # 每起一个登记一次(U4):探活自动重启会换线程对象,老条目等的
        # 必须是老线程,所以等待动作闭包抓本次起的 t。
        name = _background.unique_name("dns-probe")
        t = threading.Thread(
            target=self._probe_loop, args=(stop_event, name),
            daemon=True, name="dns-probe")
        _background.register(name, self.stop,
                             lambda limit: _background.join_thread(t, limit))
        self._thread = t
        t.start()
        return True

    def _probe_loop(self, stop_event: threading.Event,
                    registry_name: str) -> None:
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
        finally:
            # 正常返回、抛异常、被叫停三种退出都注销(U4)。
            _background.unregister(registry_name)

    def stop(self) -> None:
        """只 set 不 join。与起线程同一把锁(D3b 修批复审 P1-1):
        record_probe 的自动重启正持锁走进起线程时,stop() 在锁外等到
        它出来才置停,不会出现「stop() 已返回、新探活线程才挂上去」
        的竞态;所有持锁块只做内存读写和起线程,这里等锁不会死锁。"""
        with self._lock:
            self._stopped = True
            if self._stop_event is not None:
                self._stop_event.set()

    # ── 公有更新口(#1049 D3,D2 评审备忘 2 + design.md §4.1)──

    def record_probe(self, ok: bool, err: str | None = None) -> None:
        """把一次探活结果写回同一实例(轮前重探与连续超时熔断用)。
        调度器和 /api/db-status 拿着本实例——重建实例会让它们读到僵尸
        状态,所以探活失败后在本实例上重启退避重探线程,绝不调会重建
        实例的入口(D3 主会话补充第 1 条)。ok=True 置 ok;ok=False 且
        configured 置 unreachable 并在未叫停且线程已退出时自动重启
        start_background()(与 _probe_loop 的成功即收线程配套:熔断
        时探活线程多半已退出,重启让它继续盯)。"""
        with self._lock:
            self._checked_at = _format_now_utc(self._now_fn())
            if ok:
                self._resolver_status = "ok"
            elif self._spec.kind == "configured":
                self._resolver_status = "unreachable"
                if err:
                    logger.warning("dns-probe: resolver %r unreachable (%s)",
                                   self._spec.raw, err)
                if not self._stopped and (
                        self._thread is None or not self._thread.is_alive()):
                    # 同一实例重启:判「没停过」与起线程在同一把锁里
                    # 走持锁内部版(D3b 评审 P2-2),不再释放锁后才
                    # start_background——旧行为与 stop() 并发时会在
                    # stop() 之后又起一个线程
                    self._spawn_probe_thread_locked()

    def set_next_retry_at(self, iso_utc: str | None) -> None:
        """写/清重试窗口覆盖值(design.md §4.1);清空后 next_round_at
        回落 compute_next_round_at。"""
        with self._lock:
            self._next_retry_at = iso_utc

    def join(self, timeout: float = 5.0) -> bool:
        # 持锁取引用、锁外 join:join 等线程退出,线程体里会拿锁,
        # 持锁 join 会自等(U4 由旧测试名改正式名字,回「已不在跑」)
        with self._lock:
            thread = self._thread
        return _background.join_thread(thread, timeout)

    # ── 时刻与快照 ──

    def next_round_at(self, *, now_utc: datetime | None = None) -> str | None:
        """下轮计划时刻;未配置(off/invalid)返回 None。重试窗口内
        (set_next_retry_at 写入未清)优先返回重试时刻(design.md §4.1)。"""
        if self._spec.kind != "configured":
            return None
        with self._lock:
            override = self._next_retry_at
        if override is not None:
            return override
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
            _default_state.join(1.0)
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
    """停线程并清空默认单例(测试清理用);#1049 D3 起连带停并清理
    dns-round 调度器单例(任务书 §1.6:reset_default 连带停调度器)。"""
    global _default_state
    stop_scheduler()
    reset_scheduler_default()
    with _default_lock:
        if _default_state is not None:
            _default_state.stop()
            _default_state.join(1.0)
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


# ── E. 每天一轮的应用内调度线程 dns-round(#1049 D3,design.md §3.2)──


def _parse_iso_utc(s: str) -> datetime:
    return datetime.strptime(s, "%Y-%m-%dT%H:%M:%SZ").replace(
        tzinfo=timezone.utc)


def is_first_deploy(obs_root: Path) -> bool:
    """dns-obs/ 下没有任何按天文件且没有记账文件 = 首次部署
    (design.md §3.8;recover_orphan_tmps 对 0 行孤儿不凭空写空 .gz,
    D2 评审 P1-2,「目录无按天文件 = 首次部署」判据因此成立)。"""
    if not obs_root.is_dir():
        return True
    for name in os.listdir(obs_root):
        if _dns_obs.DAILY_FILE_RE.fullmatch(name) is not None:
            return False
        if name == _dns_obs.ROUNDS_FILENAME:
            return False
    return True


class DnsRoundScheduler:
    """每天一轮解析的应用内调度线程(线程名 ``dns-round``)。

    到点 → 重探 → 占串行车道(start_ops_round("resolve"))→ 跑一轮 →
    收口;占不上或探活失败隔 30 分钟再试,最多再试 4 次(含首次共 5 次:
    07:10、07:40、08:10、08:40、09:10 UTC),全失败写一条 state="skipped"
    记账行(design.md §3.2)。首次部署分支见 _first_deploy_phase。

    依赖全部构造注入(manager/index/resolver_state/sources_fn/
    run_round_fn/now_fn/wait_fn/clock_fn/重试间隔/首次部署轮询参数),
    测试免私名 patch。run_round_fn 契约:占道后执行一轮并负责
    finish_ops_round 收口,返回记账 dict(至少含 "state");缺省经惰性
    import 落到 _dns_resolve.execute_resolve_round(避免本模块 ↔
    _dns_resolve 循环 import)。线程体最外层兜 Exception(conftest
    no_thread_exception_leaks:后台线程漏异常会打红无关用例)。

    stop() 只置 stop_event 并取消当前在飞解析任务的 CancelToken,不阻塞
    join(测试清场用 join)。
    """

    def __init__(
        self,
        *,
        manager: Any,
        index: _dns_obs.DnsObsIndex,
        resolver_state: "ResolverState",
        sources_fn: Callable[[], list],
        run_round_fn: Callable[..., dict[str, Any] | None] | None = None,
        resolve_at: str | None = None,
        obs_root: Path | None = None,
        now_fn: Callable[[], datetime] | None = None,
        wait_fn: Callable[[threading.Event, float], bool] | None = None,
        clock_fn: Callable[[], float] | None = None,
        lane_retry_interval_s: float = DEFAULT_LANE_RETRY_INTERVAL_S,
        lane_max_attempts: int = DEFAULT_LANE_MAX_ATTEMPTS,
        first_deploy_poll_s: float = DEFAULT_FIRST_DEPLOY_POLL_S,
        first_deploy_poll_max: int = DEFAULT_FIRST_DEPLOY_POLL_MAX,
        probe_fn: Callable[[ResolverSpec], tuple[bool, str | None]] | None = None,
    ) -> None:
        self._manager = manager
        self._index = index
        self._state = resolver_state
        self._sources_fn = sources_fn
        self._run_round_fn = run_round_fn
        self._resolve_at = resolve_at
        self._obs_root = obs_root if obs_root is not None \
            else _dns_obs.obs_dir()
        self._now_fn = now_fn if now_fn is not None \
            else (lambda: datetime.now(timezone.utc))
        self._wait_fn = wait_fn if wait_fn is not None \
            else (lambda ev, t: ev.wait(t))
        self._clock_fn = clock_fn if clock_fn is not None \
            else time.monotonic
        self._lane_retry_interval_s = lane_retry_interval_s
        self._lane_max_attempts = lane_max_attempts
        self._first_deploy_poll_s = first_deploy_poll_s
        self._first_deploy_poll_max = first_deploy_poll_max
        self._probe_fn = probe_fn if probe_fn is not None else probe_resolver
        self._stop_event = threading.Event()
        self._thread: threading.Thread | None = None
        self._current_task: Any = None
        self._task_lock = threading.Lock()

    # ── 生命周期 ──

    def start_background(self) -> bool:
        """仅 configured 起线程(与 ResolverState.start_background 同形;
        main 侧 start_scheduler_background 也只对 configured 调)。"""
        if self._state.spec.kind != "configured":
            return False
        if self._thread is not None and self._thread.is_alive():
            return True
        name = _background.unique_name("dns-round")
        t = threading.Thread(
            target=self._run_registered, args=(name,), daemon=True,
            name="dns-round")
        # 先登记再 start(U4 §11-1)。
        _background.register(name, self.stop,
                             lambda limit: _background.join_thread(t, limit))
        self._thread = t
        t.start()
        return True

    def _run_registered(self, registry_name: str) -> None:
        """线程体小包装(U4):_body 本身名被占用(收 task 的 _run),
        三种退出(正常/异常/被叫停)在这里注销。"""
        try:
            self._body()
        finally:
            _background.unregister(registry_name)

    def stop(self) -> None:
        """置停事件并取消当前在飞解析任务(不阻塞 join)。"""
        self._stop_event.set()
        with self._task_lock:
            task = self._current_task
        if task is not None:
            try:
                task.token.cancel()
            except Exception:
                logger.exception("dns-round: cancel of in-flight round failed")

    def join(self, timeout: float = 5.0) -> bool:
        """等调度线程退出,回「已不在跑」(U4 改正式名字)。"""
        return _background.join_thread(self._thread, timeout)

    # ── 线程体 ──

    def _body(self) -> None:
        try:
            # 第 0 步(D2 评审备忘 2 写手次序):等启动孤儿回收完成,
            # 防止首轮写手刚建 .tmp 就被启动回收当孤儿收走。折盘异常也
            # 会置位(wait_orphan_recovery_done 的 finally),不会永等。
            while not self._stop_event.is_set():
                if self._index.wait_orphan_recovery_done(timeout=0.5):
                    break
            if self._stop_event.is_set():
                return
            if is_first_deploy(self._obs_root):
                self._first_deploy_phase()
            while not self._stop_event.is_set():
                self._wait_until_due_and_run()
        except Exception:
            logger.exception("dns-round: scheduler crashed")

    def _wait_until_due_and_run(self) -> None:
        next_at = compute_next_round_at(self._resolve_at, self._now_fn())
        due = _parse_iso_utc(next_at)
        while not self._stop_event.is_set():
            remaining = (due - self._now_fn()).total_seconds()
            if remaining <= 0:
                break
            # 可被 stop 唤醒(wait_fn 收 stop_event);睡足到点
            if self._wait_fn(self._stop_event, min(remaining, 3600.0)):
                return
        if self._stop_event.is_set():
            return
        self._attempt_cycle()

    def _first_deploy_phase(self) -> None:
        """首次部署(design.md §3.8):先等探活通过或到点(按
        first_deploy_poll_s 轮询);通了后每 first_deploy_poll_s 尝试占道
        最多 first_deploy_poll_max 次(热启动几分钟内起跑),仍占不上则
        转入 30 分钟 × 4 次标准重试,全失败写 skipped 记账行(冷启动兜底;
        skipped 行落盘后 rounds.ndjson 存在,重启后不再反复判首次部署);
        首跑判 failed 也转入标准重试周期(D3b 评审 P2-3),不白等到明天。"""
        due = _parse_iso_utc(
            compute_next_round_at(self._resolve_at, self._now_fn()))
        while not self._stop_event.is_set() and self._state.status != "ok":
            if self._now_fn() >= due:
                break
            if self._wait_fn(self._stop_event, self._first_deploy_poll_s):
                return
        if self._stop_event.is_set():
            return
        if self._state.status == "ok":
            for _ in range(self._first_deploy_poll_max):
                task, _reason = self._manager.start_ops_round("resolve")
                if task is not None:
                    # 跑完 done / partial / cancelled 才算今天有交代
                    # (D3b 评审 P2-3):failed(或轮体崩了拿不到记账)
                    # 落入标准重试周期,不等到明天
                    state = (self._run(task) or {}).get("state")
                    if state in ("done", "partial", "cancelled"):
                        return
                    break
                if self._wait_fn(self._stop_event, self._first_deploy_poll_s):
                    return
        # 探活始终未通(到点了)或轮询占道用尽:标准重试周期接手
        self._attempt_cycle()

    def _attempt_cycle(self) -> None:
        """一次尝试周期:最多 1 次首试 + lane_max_attempts 次重试,间隔
        lane_retry_interval_s;每次先重探并经 record_probe 写回同一
        ResolverState 实例(D3 主会话补充第 1 条),探活过再占道;跑完
        failed(如 100 超时熔断)且还有剩余次数则继续重试;全失败写
        skipped 记账行(design.md §3.2)。"""
        spec = self._state.spec
        attempts: list[dict[str, Any]] = []
        total = self._lane_max_attempts + 1
        for i in range(total):
            if self._stop_event.is_set():
                return
            ok, err = self._probe_fn(spec)
            self._state.record_probe(ok, err)
            if not ok:
                attempts.append({"at": _format_now_utc(self._now_fn()),
                                 "reason": f"probe failed: {err}"})
            else:
                self._state.set_next_retry_at(None)
                task, reason = self._manager.start_ops_round("resolve")
                if task is None:
                    attempts.append({"at": _format_now_utc(self._now_fn()),
                                     "reason": f"lane busy: {reason}"})
                else:
                    record = self._run(task)
                    state = (record or {}).get("state")
                    if state in ("done", "partial", "cancelled"):
                        return
                    attempts.append({
                        "at": _format_now_utc(self._now_fn()),
                        "reason": f"round failed ({state or 'crashed'})"})
            # 首试 + 重试共用一条 30 分钟间隔(design.md §3.2)
            if i < total - 1:
                self._state.set_next_retry_at(_format_now_utc(
                    self._now_fn()
                    + timedelta(seconds=self._lane_retry_interval_s)))
                if self._wait_fn(self._stop_event, self._lane_retry_interval_s):
                    return
        self._state.set_next_retry_at(None)
        self._write_skipped(attempts)

    def _run(self, task: Any) -> dict[str, Any] | None:
        with self._task_lock:
            self._current_task = task
        try:
            run_round_fn = self._run_round_fn
            if run_round_fn is None:
                from ipdb._dns import _resolve as _dns_resolve
                run_round_fn = _dns_resolve.execute_resolve_round
            return run_round_fn(
                self._manager, task, index=self._index,
                sources=self._sources_fn(), spec=self._state.spec,
                resolver_state=self._state, obs_root=self._obs_root)
        except Exception:
            logger.exception("dns-round: run_round_fn crashed (task %s)",
                             task.id)
            return None
        finally:
            with self._task_lock:
                self._current_task = None

    def _write_skipped(self, attempts: list[dict[str, Any]]) -> None:
        now = self._now_fn()
        try:
            record = _dns_obs.make_round_record(
                round_id=now.strftime("%Y%m%d-%H%M%S"),
                started_at=_format_now_utc(now),
                finished_at=_format_now_utc(now),
                state="skipped",
                duration_s=0,
                skip_reason="resolver unreachable or lane busy after all "
                            "retry attempts",
                attempts=attempts,
                resolver_name=DEFAULT_RESOLVER_NAME,
                resolver_version=None,
                config_summary={
                    "resolve_at": self._resolve_at,
                    "lane_retry_interval_s": self._lane_retry_interval_s,
                    "lane_max_attempts": self._lane_max_attempts,
                })
            _dns_obs.append_round_record(self._obs_root, record)
            self._index.commit_round([], round_record=record)
            logger.warning("dns-round: resolve round skipped today "
                           "(%d attempt(s))", len(attempts))
        except Exception:
            logger.exception("dns-round: failed to write skipped record")


def _default_sources_fn() -> list:
    """生产接线:解析轮名字收集的源列表(只读;活对象副本)。只收
    「启用且不是私源」的带证据索引的源,和 /api/lookup?q= 判断「在不在每天
    解析的名单里」时问的那批源同一口径(D4 复审建议改第 4 条,
    2026-12-12):被禁用的源不解析;私源的名字不拿去发 DNS 查询。
    惰性 import 避免模块级依赖环。"""
    from ipdb import _registry
    private = _registry.private_source_names()
    return [s for s in _registry.sources()
            if _registry.is_enabled(s.name) and s.name not in private]


# ── 模块级调度器单例(公有函数名,测试免私名 patch)──────────────

_scheduler_lock = threading.Lock()
_default_scheduler: DnsRoundScheduler | None = None


def start_scheduler_background(
    *, manager: Any, index: _dns_obs.DnsObsIndex,
    state: ResolverState, env: Mapping[str, str] | None = None,
) -> DnsRoundScheduler | None:
    """起默认调度器单例;仅 configured 真起 dns-round 线程(off/invalid
    零线程,#1049 D3)。同进程反复起停(测试 lifespan)先停旧实例。"""
    global _default_scheduler
    src = os.environ if env is None else env
    with _scheduler_lock:
        if _default_scheduler is not None:
            _default_scheduler.stop()
            _default_scheduler.join(1.0)
            _default_scheduler = None
        if state.spec.kind != "configured":
            return None
        sched = DnsRoundScheduler(
            manager=manager, index=index, resolver_state=state,
            sources_fn=_default_sources_fn,
            resolve_at=src.get(ENV_RESOLVE_AT))
        sched.start_background()
        _default_scheduler = sched
        return sched


def stop_scheduler() -> None:
    """停默认调度器:置停事件并取消在飞解析任务,不阻塞 join
    (lifespan 关停顺序:先调度器 → 探活 → 折索引)。"""
    global _default_scheduler
    with _scheduler_lock:
        if _default_scheduler is not None:
            _default_scheduler.stop()


def reset_scheduler_default() -> None:
    """停线程并清空调度器单例(测试清理用)。"""
    global _default_scheduler
    with _scheduler_lock:
        if _default_scheduler is not None:
            _default_scheduler.stop()
            _default_scheduler.join(1.0)
        _default_scheduler = None
