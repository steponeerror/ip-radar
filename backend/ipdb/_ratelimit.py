"""slowapi 限流(spec 2026-09-21 §8;Task 7,Q1-B 修正案口径)。

五个桶:
- ANON_BATCH 12/min —— 按远程地址,批量端点(query/upload stream),持合法
  key 时豁免。(#933:原 6/min 演示者连查即挡,2026-12-06 所有者裁松到
  12/min;每 3 秒查一次连查 12 次落在同一固定窗内全放行,第 13 次起 429。)
- LOOKUP_GET 30/min —— 按远程地址,单查(lookup + stix 共一个预算),持
  key 时豁免。
- REVERSE_ANON 6/min —— 按远程地址,反查(by-family / by-domain)单独
  的桶(#1032,2026-12-10 裁决第四轮第 7 条:匿名每分钟 6 次、每页最
  多 50 条;与单查桶互不计入),持 key 时豁免(带 key 走 keyed 统一桶)。
- KEYED_BATCH 60/min —— 按 api_key_sub,**一个统一桶**横跨全部查询
  端点(spec §8 修正案;#1032 起含反查两端点);无 key 时豁免。
- LOGIN 5/min —— 按远程地址。计**所有**尝试而非只计失败:对暴力破解的
  阻尼,计尝试严格优于计失败(失败计数可被"探测性成功登录"绕过),而
  单管理员的交互式登录节奏远碰不到 5/min,语义上无副作用。

双向互斥(exempt_when)机制:四查询端点的 dependencies(api_key_dep,
Task 6)先于端点函数体执行,而 slowapi 包装的就是端点函数本身 ——
exempt_when/_sub_key 读 request.state.api_key_sub 时它已就绪。

三个查询桶用 shared_limit + 固定 scope 字符串:slowapi 默认 key_style="url"
按**具体请求路径**分桶(/api/lookup/1.1.1.1 与 /api/lookup/8.8.8.8 是两个
桶),路径轮换会架空"单查 30/min";固定 scope 使预算按地址/按 key 横跨
路径与端点,才是 spec §8(单查 30、批量 12、每 key 60)的语义。

灭火开关:IP_RADAR_RATELIMIT=0 关闭(默认开)。测试套件经 conftest 的
rate_limit_off autouse fixture 默认关闭;test_ratelimit.py 逐用例重开。
"""
import os

from slowapi import Limiter
from slowapi.util import get_remote_address

# 12/min = #933(2026-12-06 所有者裁「约 10 次/分钟」的可实现档:每 3 秒
# 一次连查 12 次 0 个 429,10 秒内打 30 次仍拦;防爬面保留)。
ANON_BATCH = "12/minute"   # 匿名批量查询:按 IP
KEYED_BATCH = "60/minute"  # keyed 统一桶:批量 + 单查 + stix + 反查
LOOKUP_GET = "30/minute"   # 匿名单查(lookup + stix):按 IP
REVERSE_ANON = "6/minute"  # 匿名反查(by-family / by-domain):按 IP,单独的桶(2026-12-10 裁决第四轮第 7 条)
LOGIN = "5/minute"         # 登录爆破:按 IP,计所有尝试
VERSION_REFRESH = "6/minute"  # /api/version?refresh(#1615):按 IP,桶只计带 refresh 的请求

limiter = Limiter(
    key_func=get_remote_address,
    enabled=os.environ.get("IP_RADAR_RATELIMIT", "1") != "0",
)


def _has_sub(request) -> bool:
    """有效 API key 已通过(Task 6 api_key_dep 设置;匿名请求无该属性)。"""
    return getattr(request.state, "api_key_sub", None) is not None


def _no_sub(request) -> bool:
    """keyed 桶的豁免条件:无 key(与 _has_sub 互斥的另一向)。"""
    return not _has_sub(request)


def _sub_key(request) -> str:
    """keyed 桶的 key = API key subject;常量哨兵防空 key(slowapi 对空
    key 值跳过该 limit 而不报错)。"""
    return getattr(request.state, "api_key_sub", None) or "__anon__"


def anon_batch_limit():
    """匿名批量桶:12/min 按 IP(#933,原 6/min);持合法 key 豁免(双向
    互斥)。"""
    return limiter.shared_limit(ANON_BATCH, scope="anon_batch",
                                key_func=get_remote_address,
                                exempt_when=_has_sub)


def anon_lookup_limit():
    """匿名单查桶:30/min 按 IP(lookup 与 stix 同一预算);持 key 豁免。"""
    return limiter.shared_limit(LOOKUP_GET, scope="anon_lookup",
                                key_func=get_remote_address,
                                exempt_when=_has_sub)


def anon_reverse_limit():
    """匿名反查桶(#1032,裁决第四轮第 7 条):6/min 按 IP,和单查桶
    分开(调反查不占单查的 30 次,调单查也不占反查的 6 次);持合法
    key 豁免(带 key 走 keyed 统一桶)。"""
    return limiter.shared_limit(REVERSE_ANON, scope="anon_reverse",
                                key_func=get_remote_address,
                                exempt_when=_has_sub)


def keyed_query_limit():
    """keyed 统一桶:60/min 按 key,横跨四个查询端点;无 key 豁免。"""
    return limiter.shared_limit(KEYED_BATCH, scope="keyed_query",
                                key_func=_sub_key, exempt_when=_no_sub)


def login_limit():
    """登录爆破守卫:5/min 按 IP,计所有尝试(包装在 authenticate 之前)。"""
    return limiter.limit(LOGIN)


# 评审回修(#1635 P1-2,2026-12-20):fail-closed——pydantic 布尔的接受面
# 含 t/y 等白名单外的真值(venv 实跑 TypeAdapter(bool).validate_python('t')
# == True),若只认显式真值集,?refresh=t 会绕开本桶逐次 force。改为只有
# 缺参、或值落在明确的假集时才豁免;其余一律按要刷新计桶(宁少算,勿多算)。
_REFRESH_FALSE = frozenset(("0", "false", "no", "off", "f", "n"))


def _wants_refresh(request) -> bool:
    """请求在要强制刷新(#1615;fail-closed:仅缺参或值 ∈ 假集 0/false/
    no/off/f/n 视为常规读,白名单外任何值都按要刷新计桶)。"""
    v = request.query_params.get("refresh")
    if v is None:
        return False
    return v.lower() not in _REFRESH_FALSE


def version_refresh_limit():
    """#1615:/api/version 的 refresh 守卫。桶只计带 refresh 的请求
    (exempt_when 豁免常规读——票面验收 2「不带 refresh 的正常读不受
    影响」;匿名 refresh 由路由层忽略 force 后仍计入本桶,高频打者
    6/min 后吃 429);limiter.limit 按端点路径 + 远程地址分桶,不与
    其它桶共享预算。"""
    return limiter.limit(VERSION_REFRESH,
                         exempt_when=lambda r: not _wants_refresh(r))
