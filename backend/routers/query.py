"""查询端点:单查、批量、关系、反查、键与 STIX 导出等 /api 查询面。从 backend/main.py 原样搬来(架构评审卡 6);路径、依赖、响应声明都不变。"""
import asyncio
import dataclasses
import ipaddress
import json
import logging
import time

from fastapi import HTTPException, Request

from ipdb import _batch_pool
from ipdb import _dns_obs as _ipdb_dns_obs     # #1048 D2:折索引线程 dns-index
from ipdb import _dns_round as _ipdb_dns_round  # #1048 D2:探活线程 dns-probe
from ipdb import _keys as _ipdb_keys   # #678 B3:单键识别
from ipdb import _psl as _ipdb_psl     # #678 B3:公共后缀表预热(B1 评审 E)
from ipdb import _ratelimit as _ipdb_ratelimit  # noqa: F401  (Task 7 限流;装饰器引用见各查询端点)
from ipdb import _registry as _ipdb_registry
from ipdb import _related as _ipdb_related  # #1054 R2:统一关系查询层
from ipdb import _revindex as _ipdb_revindex   # #1032:反查读侧入口名归类判定
from ipdb._api_models import (
    ErrorEnvelope,
    KeyRefOut, LookupKeyOut, LookupResultOut, PslVersionOut,
    RelatedLookupOut, ResolutionsOut, ResolverOut,
    ReverseGroupOut, ReverseLookupOut,
)
from ipdb._errors import ApiError, ErrorCode

from fastapi import APIRouter

from .deps import _ERRS_READY, _QUERY_AUTH_DEPS, _scope_fset

router = APIRouter()


def _ensure_key_type_enabled(key_type: str) -> None:
    """按类型总开关拦截面(#1371,decisions.md D8):单查五路由在 recognize
    之后路由层判;Registry 抛出的 KeyTypeDisabled(直调方防线,以及
    路由层判过之后、执行期才拨开关的竞态)由 _key_type_disabled_handler
    转成同一款信封,这里不重复转换。关着 → 403 key_type_disabled 信封,
    detail 带 {"key_type": ...} 供前端横幅翻类型名。"""
    if not _ipdb_registry.is_key_type_enabled(key_type):
        raise ApiError(
            ErrorCode.key_type_disabled,
            f"{key_type} queries are disabled by the site administrator",
            detail={"key_type": key_type})

# ── 反查(#1032 K2)─────────────────────────────────────────────
# 两个路由必须写在 /api/lookup/{ip} 之前:Starlette 按声明顺序匹配,
# 写在后面会被动态段吃掉(by-family 被当 IP,回 400 invalid_ip)。

def _paging_window(request: Request) -> tuple[int, int]:
    """统一关系端点与反查两路由共用的 offset / limit 解析(#1054 R2
    抽出;_reverse_paging 在它上面加 exclude,不复制)。
    每页上限按「这次请求带没带 key」在路由层夹:匿名 50、带 key 200
    (2026-12-10 裁决第四轮第 7 条);Registry.reverse_lookup 只守硬上
    限 200。limit 超上限夹到上限不报错;<1 / 非整数 400 invalid_key;
    offset 缺省 0,<0 / 非整数 400 invalid_key。回应里的 limit 恒为夹
    后的值。"""
    cap = 50 if getattr(request.state, "api_key_sub", None) is None else 200
    raw = request.query_params.get("limit")
    if raw is None:
        limit = cap
    else:
        try:
            limit = int(raw, 10)
        except ValueError:
            raise ApiError(ErrorCode.invalid_key,
                           f"invalid limit: {raw}") from None
        if limit < 1:
            raise ApiError(ErrorCode.invalid_key,
                           f"invalid limit: {raw}")
        limit = min(limit, cap)
    raw = request.query_params.get("offset")
    if raw is None:
        offset = 0
    else:
        try:
            offset = int(raw, 10)
        except ValueError:
            raise ApiError(ErrorCode.invalid_key,
                           f"invalid offset: {raw}") from None
        if offset < 0:
            raise ApiError(ErrorCode.invalid_key,
                           f"invalid offset: {raw}")
    return offset, limit


def _reverse_paging(request: Request) -> tuple[int, int, str | None]:
    """反查两个路由共用的 offset / limit / exclude 解析(#1032 §6.5;
    #1054 起分页半段抽到 _paging_window 与统一关系端点共用)。exclude
    必须是规范键(recognize 后 value 原样回来)。"""
    offset, limit = _paging_window(request)
    raw = request.query_params.get("exclude")
    if raw is None:
        return offset, limit, None
    k = _ipdb_keys.recognize(raw)
    if k is None or k.value != raw:
        raise ApiError(ErrorCode.invalid_key,
                       f"exclude must be a canonical key: {raw}")
    return offset, limit, k.value


@router.get("/api/lookup/by-family", response_model=ReverseLookupOut,
          response_model_exclude_none=True,
          dependencies=[*_QUERY_AUTH_DEPS],
          responses={"400": {"model": ErrorEnvelope,
                             "description": "missing or invalid name / "
                                            "offset / limit / exclude"},
                     "429": {"model": ErrorEnvelope,
                             "description": "rate limit exceeded"},
                     **_ERRS_READY})
@_ipdb_ratelimit.keyed_query_limit()
@_ipdb_ratelimit.anon_reverse_limit()
async def lookup_by_family(request: Request):
    """按家族名反查(#1032):列出带这个恶意软件家族名的键。入口名 =
    请求原串一字不差(不去空白、不改大小写,规则一);只回键、键型、
    来源、末见,不带判定。数据来自各带证据索引的源的反查索引(K1,#1031)。"""
    name = request.query_params.get("name")
    if not name:
        raise ApiError(ErrorCode.invalid_key,
                       "missing or empty name parameter")
    # 这两种名字建索引时就没收(规则十措施一),提前 400,不碰库。
    if "\x00" in name or len(name.encode("utf-8")) > \
            _ipdb_revindex._MAX_NAME_BYTES:
        raise ApiError(ErrorCode.invalid_key,
                       "name contains NUL or exceeds 65535 bytes")
    offset, limit, exclude = _reverse_paging(request)
    # 键库读走线程(与 lookup_by_key 同款,不堵事件循环)
    result = await asyncio.to_thread(
        _ipdb_registry.reverse_lookup, "family", name,
        offset=offset, limit=limit,
        allowed_sources=_scope_fset(request), exclude=exclude)
    result.pop("dropped", None)     # 只写日志,不进回应(#1032 §4.1)
    result["mode"] = "family"
    result["group"] = {"name": name}
    return result


@router.get("/api/lookup/by-domain", response_model=ReverseLookupOut,
          response_model_exclude_none=True,
          dependencies=[*_QUERY_AUTH_DEPS],
          responses={"400": {"model": ErrorEnvelope,
                             "description": "q is not a domain or URL, or "
                                            "invalid offset / limit / exclude"},
                     "429": {"model": ErrorEnvelope,
                             "description": "rate limit exceeded"},
                     **_ERRS_READY})
@_ipdb_ratelimit.keyed_query_limit()
@_ipdb_ratelimit.anon_reverse_limit()
async def lookup_by_domain(request: Request):
    """按主域名反查(#1032):列出 q 的主域名名下被检举过的全部键。
    两个端点都不接受 IP 地址(设计稿 §3.1);q 算不出主域名回 200
    no_domain(不碰库)。算主域名只此一处调 host_registrable(规则四:
    算主域名的函数只此一份),结果原样传给 Registry。"""
    q = (request.query_params.get("q") or "").strip()
    if not q:
        raise ApiError(ErrorCode.invalid_key,
                       "missing or empty q parameter")
    try:
        ipaddress.ip_address(q)
    except ValueError:
        pass
    else:
        raise ApiError(ErrorCode.invalid_key,
                       "IP addresses are not accepted for reverse lookup")
    key = _ipdb_keys.recognize(q)
    if key is None:
        raise ApiError(ErrorCode.invalid_key, f"unrecognized key: {q}")
    if key.type == "hash":
        raise ApiError(ErrorCode.invalid_key,
                       "hash keys have no hostname")
    # #1371:按类型总开关——by-domain 按域名类型判(decisions.md 接口约定
    # 4:输入是 URL 也算域名查询),输入不判 url 开关。
    _ensure_key_type_enabled("domain")
    offset, limit, exclude = _reverse_paging(request)
    domain, why = _ipdb_revindex.host_registrable(key.type, key.value)
    if why != "ok" or domain is None:
        # 入口名算不出来:告诉调用方「查的是这个键」(q 的规范形),
        # 不碰任何库(#1032 §6.2 第 4 步)。
        return ReverseLookupOut(
            mode="registrable_domain",
            group=ReverseGroupOut(name=key.value),
            status="no_domain",
            total=0, offset=offset, limit=limit, returned=0,
            items=[], sources=[],
            psl_version=PslVersionOut(current=_ipdb_psl.PSL_VERSION))
    result = await asyncio.to_thread(
        _ipdb_registry.reverse_lookup, "domain", domain,
        offset=offset, limit=limit,
        allowed_sources=_scope_fset(request), exclude=exclude)
    result.pop("dropped", None)
    result["mode"] = "registrable_domain"
    result["group"] = {"name": domain}
    return result


@router.get("/api/lookup/related", response_model=RelatedLookupOut,
          response_model_exclude_none=True,
          dependencies=[*_QUERY_AUTH_DEPS],
          responses={"400": {"model": ErrorEnvelope,
                             "description": "missing or invalid q / kind / "
                                            "offset / limit"},
                     "429": {"model": ErrorEnvelope,
                             "description": "rate limit exceeded"},
                     **_ERRS_READY})
@_ipdb_ratelimit.keyed_query_limit()
@_ipdb_ratelimit.anon_reverse_limit()
async def lookup_related(request: Request):
    """统一关系端点(#678 关系层 R2,#1054;设计
    docs/reports/2026-12-11-678-design-backlog/relations/design.md §4,
    查询层 ipdb/_related.py)。四种查询对象同一个入口,一次回所有适用的
    关系种类(各带状态与一页条目);要翻某一种的后续页带 kind=/offset=/
    limit=。关系不传判决,条目上的对象都能直接喂给 GET /api/lookup?q=;
    限流与两个反查端点共用桶(匿名 6/min、带 key 60/min),不新开。
    路由必须声明在 /api/lookup/{ip} 之前(Starlette 按声明序匹配,
    写在后面会被动态段吃掉,同 by-family / by-domain 两路由的注释)。"""
    q = request.query_params.get("q")
    target = _ipdb_related.recognize_target(q)
    if target is None:
        raise ApiError(ErrorCode.invalid_key, f"unrecognized key: {q}")
    # #1371:按类型总开关——按识别出的目标类型判;ipv4/ipv6 永不拦
    # (decisions.md 接口约定 4)。
    if target.type not in ("ipv4", "ipv6"):
        _ensure_key_type_enabled(target.type)
    kind = request.query_params.get("kind")
    if kind is None:
        # 概览模式不带翻页参数(每组固定回一页前 20 条);带了就拒,
        # 免得调用方误以为翻的是全部种类的合并清单。
        if "offset" in request.query_params or "limit" in request.query_params:
            raise ApiError(ErrorCode.invalid_key,
                           "offset and limit require kind")
        offset, limit = 0, _ipdb_related.DEFAULT_GROUP_LIMIT
    else:
        kind = kind.strip()
        if not kind or kind not in _ipdb_related.applicable_kinds(target):
            raise ApiError(ErrorCode.invalid_key,
                           f"kind not applicable: {kind}")
        offset, limit = _paging_window(request)
    return await asyncio.to_thread(
        _ipdb_related.query_related, target, kind=kind, offset=offset,
        limit=limit, allowed_sources=_scope_fset(request))


@router.get("/api/lookup/{ip}", response_model=LookupResultOut,
          dependencies=[*_QUERY_AUTH_DEPS],
          responses={"400": {"model": ErrorEnvelope,
                            "description": "invalid IP address"},
                     "429": {"model": ErrorEnvelope,
                             "description": "rate limit exceeded"},
                     **_ERRS_READY})
@_ipdb_ratelimit.keyed_query_limit()
@_ipdb_ratelimit.anon_lookup_limit()
async def lookup_single(request: Request, ip: str):
    """Single IP lookup — same shape as POST /api/query results[0].

    confidence (0-100) is a log-odds posterior: per-source reliability becomes a
    symmetric logit coefficient, decays with a 60-day half-life, and coefficients
    fuse additively within each classification_type group
    (design: docs/superpowers/specs/2026-08-29-scoring-fusion-design.md §3).
    confidence == 0 on a field means no source reported it — absence of
    evidence, not proof of innocence. Qualifiers: scalar fields (country/asn)
    have no first_seen → no decay and fuse per candidate value with a
    background mass; city/ip_range keep legacy semantics.
    """
    try:
        ipaddress.ip_address(ip)
    except ValueError:
        raise ApiError(ErrorCode.invalid_ip, f"invalid IP address: {ip}")
    # #934:GET 单查走批次同一个缓存入口 _batch_pool.single_lookup(同一份
    # LRU、同一套键与新鲜度语义);owner 裁 2026-12-06:单查允许返回缓存值。
    result = await asyncio.to_thread(_batch_pool.single_lookup, ip,
                                     _scope_fset(request))
    # #940:缓存键已归一化(见 single_lookup),缓存对象的 ip 是首次算出时
    # 的规范形式;对外回显保留请求原串(owner 裁 ①)。
    out = result.to_dict()
    out["ip"] = ip
    return out


def _key_related(key) -> list[dict]:
    """related 列表(#678 契约 §3,切法一只有 0 或 1 条):键是域名
    → 取键本身当主机名;键是 URL → 取 URL 的主机名。文件哈希恒 []。
    主机名 / IP / 各段全数字的排除与主域名计算在 _related.subdomain_parent
    (规则四「算主域名的函数只此一份」;#1054 R2 起本函数只是把判定
    抽到 _related.py,与统一关系端点的 subdomain-of 组共用同一份,
    test_parity_with_key_related 照旧钉着两处一致);那里也管「注册域
    等于主机名本身就是没有关系」这一条。"""
    parent = _ipdb_related.subdomain_parent(key.type, key.value)
    if parent is None:
        return []
    # 时间/观察数/触发器切法一恒 null(关系层存储是切法二)
    return [{"type": "domain", "value": parent,
             "relation": "subdomain-of", "first_seen": None,
             "last_seen": None, "observations": None, "trigger": None}]


def build_lookup_key_out(*, key_type: str, key_value: str, raw: str,
                         result: dict, related: list[dict],
                         related_objects: list[dict],
                         resolver: ResolverOut | None = None,
                         resolutions: ResolutionsOut | None = None,
                         ) -> LookupKeyOut:
    """GET /api/lookup?q= 的响应体(#678 B3);老端点和新端点共用(设计 6.6,
    A2 抽出,任务书 §4.4)。result:IP 键 = LookupResult.to_dict() 且已把
    ip 换成请求原串;非 IP 键 = lookup_key 返回的字典且已填 key_type / raw。
    resolver(#1048 D4 并入时加):GET /api/lookup?q= 传真状态(_resolver_out);
    不传 = 解析器没接入时的占位(off 态七键,见 _resolver_off_placeholder;
    两个端点现在都传真状态,走 _lookup_key_out)。resolutions:只对
    域名 / URL 传;None = 不带这个键(路由上 exclude_unset,传 None 会出
    "resolutions": null)。"""
    fields = dict(
        key=KeyRefOut(type=key_type, value=key_value, raw=raw),
        result=result,
        related=related,
        related_objects=related_objects,
        resolver=(resolver if resolver is not None
                  else _resolver_off_placeholder()),
    )
    if resolutions is not None:
        fields["resolutions"] = resolutions
    return LookupKeyOut(**fields)


def _lookup_key_out(key_type: str, key_value: str, raw: str, result: dict,
                     related: list[dict], related_objects: list[dict],
                     key=None,
                     allowed_sources: frozenset[str] | None = None
                     ) -> LookupKeyOut:
    """GET /api/lookup?q= 与 GET /api/stix/bundle 共用的装配(#1048 D4 并入
    master 时定,设计 6.6「原样块 = 接口 JSON 整份」):解析器状态取同一份
    快照;resolutions 只在给了识别出的查询对象(域名 / URL)时构造,IP 键
    与文件哈希不带这个键。快照与名单查询纯读内存;resolutions 落到
    not_in_scope 时慢路可能问键库(修批2 建议改1),调用方一律放
    asyncio.to_thread,不堵事件循环;allowed_sources 传请求的源范围
    (_scope_fset),盖满匿名可见源时慢路直接不问(同修批2)。"""
    snap = _ipdb_dns_round.current_status_snapshot()
    resolutions = None if key is None else _key_resolutions(
        key, result, snap, allowed_sources)
    return build_lookup_key_out(
        key_type=key_type, key_value=key_value, raw=raw, result=result,
        related=related, related_objects=related_objects,
        resolver=_resolver_out(snap), resolutions=resolutions)


def lookup_key_out_dict(out: LookupKeyOut) -> dict:
    """LookupKeyOut → JSON 形状的字典;值与 FastAPI 的响应体相等(门 6a
    钉),键序同模型字段序。路由上是 response_model_exclude_unset=True
    (#1048 D4:没构造的键不出),这里也按「只输出赋过值的字段」转——否则
    IP 键会多出一个 "resolutions": null,原样块就和接口 JSON 不相等了。"""
    return json.loads(out.model_dump_json(exclude_unset=True))


def _resolver_out(snap: dict) -> ResolverOut:
    """解析器状态快照 → GET /api/lookup?q= 的 resolver 块(#1048 D4,
    主会话裁定①):旧两键由 state 推出(configured = state 不属
    {off, invalid};reachable 仅 ok→true、unreachable→false,其余
    null),后五键原样透传——去掉前两键后与 /api/db-status 的
    resolver 逐键相等(同源,不另算一份)。纯读内存。"""
    state = snap.get("state", "off")
    reachable = {"ok": True, "unreachable": False}.get(state)
    return ResolverOut(
        configured=state not in ("off", "invalid"),
        reachable=reachable,
        state=state,
        checked_at=snap.get("checked_at"),
        next_round_at=snap.get("next_round_at"),
        index=snap.get("index"),
        last_round=snap.get("last_round"),
    )


def _resolver_off_placeholder() -> ResolverOut:
    """解析器没接入时 build_lookup_key_out 的占位(修批2 建议改3;
    #1100 建议改1,2026-12-15):off 态七键。index 必须给合法字典——
    ResolverOut.index 是必填的 ResolverIndexOut,传 None 构造就抛
    ValidationError(评审人实测,修批2 建议改3)。index 与 last_round
    取自同一个折索引的实时值,和 _dns_round.status_snapshot 取这两样
    的两行写法一致,所以同一部署下与 /api/db-status 的 off 态逐键
    相同;以前 last_round 写死 None,盘上有旧轮记录时两处对不上
    (D4 复审 review-report-D4-fix2 §8 建议改1)。索引还没读完就
    照实报 loading,不冒充 ready。纯读内存(stats / last_round_summary
    都是 O(1)),不读盘。"""
    idx = _ipdb_dns_obs.get_default_index()
    return _resolver_out({"state": "off", "checked_at": None,
                          "next_round_at": None,
                          "index": idx.stats(),
                          "last_round": idx.last_round_summary()})


def _result_has_evidence(result: dict) -> bool:
    """单查结果里有没有证据(#1048 D4)。任务书 §3.2 写
    result.get("evidence"),但单查结果的证据键是 classifications(没有
    顶层 evidence 键)——按前端证据段的同一判据(detected / details /
    malware_names 任一非空)算;「证据命中但不在上轮名单 → pending」
    由变异 M3 的用例钉住。注意:这个结果已按调用方密钥的源范围过滤,
    resolutions 的 pending 判据不能直接用它(修批 P1-2,见
    _key_in_evidence)。"""
    for ca in (result.get("classifications") or {}).values():
        if ca.get("detected") or ca.get("details") or ca.get("malware_names"):
            return True
    return False


def _key_in_evidence(key, result: dict, host: str | None,
                     allowed_sources: frozenset[str] | None = None) -> bool:
    """「证据在不在」存在性检查(#1048 D4 修批 P1-2):resolutions 的
    pending 判据只问证据在不在,不走打分融合,也不看按调用方密钥源
    范围过滤后的结果——解析轮收集名单扫的是「启用且不是私源」的带证据索引的源(_dns_round._default_sources_fn,D3b 7e4979b3 起两边同口径;
    对齐出处 = D4 复审建议改第 4 条,2026-12-12),不按某把密钥的
    范围裁剪;只授权了部分源的密钥,查别的公开源有证据的名字也该报
    pending(而不是 not_in_scope)。源集合 = 匿名访客能看到的源
    (resolve_allowed(None),自然不含私源——私源的名字不会经 pending
    泄露)里 has_keys 为真的,逐个 query_key,任一返回非空即在。URL
    用原 URL 和提取出的主机域名各问一遍(源可能只记了域名没记完整
    URL)。调用方 result 里已有证据时直接算在,省一遍源循环;只有没有
    证据时才走这条慢路。

    修批2(D4 复审,2026-12-12)两处加固:①query_key 抛异常记
    warning、当这个源没命中,继续问下一个——与主结果路
    (_registry.lookup_key_with_input)同待遇,展示用的附加块不能弄丢
    整份响应;②调用方源范围已盖满全部匿名可见源时(allowed_sources
    ⊇ resolve_allowed(None),即无范围限制的匿名访客)不再问——主结果
    已把同一批源问过一遍,没证据时慢路只可能回「不在」,白跑。例外:
    URL 键且主机与原串不同——主路只拿 URL 原串问过,慢路还要拿主机
    域名问一遍(修批 P1-2② 的钉子用例 test_pending_via_url_host_
    evidence 就是这条),这种情况照旧问——只问主机域名,范围盖满时
    主路已拿原串问过同一批源;范围受限的调用方原串照旧问
    (#1100 建议改2)。allowed_sources=None =
    旧调用方(不跳过,照旧问)。"""
    if _result_has_evidence(result):
        return True
    anon_visible = _ipdb_registry.resolve_allowed(None)
    url_host_extra = (key.type == "url" and host is not None
                      and host != key.value)
    full_scope = (allowed_sources is not None
                  and anon_visible <= allowed_sources)
    if full_scope and not url_host_extra:
        return False
    # 范围盖满时主路已拿原键问过下面这批源里的每一个
    # (_registry.lookup_key_with_input 用同一个过滤),再问是同一个
    # 查询,只补主机名;范围受限或 allowed_sources=None 的调用方,
    # 主路可能没问过带证据的源,原键照旧问(#1100 建议改2)
    keys = [] if full_scope else [key.value]
    if url_host_extra:
        keys.append(host)
    for s in _ipdb_registry.enabled_sources():
        if not getattr(s, "has_keys", False) or s.name not in anon_visible:
            continue
        for k in keys:
            try:
                hit = s.query_key(k)
            except Exception as e:
                logging.getLogger(__name__).warning(
                    f"{s.name} query_key failed for {k}: {e}")
                continue
            if hit:
                return True
    return False


def _key_resolutions(key, result: dict, resolver_snap: dict,
                     allowed_sources: frozenset[str] | None = None
                     ) -> ResolutionsOut | None:
    """域名 / URL 的 resolutions 块(#1048 D4,任务书 §3.2):读逻辑
    直接调 DnsObsIndex.query_name,不新写一份。文件哈希与 IP 返回 None
    (响应不带 resolutions 键)。URL 主机取不出(IP 字面量等)→
    not_applicable,照原键问;问得到的七态原样透传(含第七态 error),
    next_round_at 从解析器状态快照插到 last_round_at 之后,拼定死
    九键序。pending 判据(证据在不在)走 _key_in_evidence(修批
    P1-2:不看调用方源范围过滤后的结果;URL 主机域名一并问)。

    慢路惰性(D4 修批2 建议改1,2026-12-12):in_evidence_store 只在
    七态落到 not_in_scope 时才可能改判 pending(有记录 / loading /
    error / not_applicable / 名单命中都不看它),所以先不带它判一遍,
    只有真落到 not_in_scope 才去问源——那四种情况一次都不问。"""
    if key.type not in ("domain", "url"):
        return None
    not_applicable = False
    host = None
    if key.type == "domain":
        target = key.value
    else:
        host, _why = _ipdb_revindex.host_of("url", key.value)
        if host is None:                  # 主机直接是 IP 字面量等
            target = key.value
            not_applicable = True
        else:
            target = host
    idx = _ipdb_dns_obs.get_default_index()
    q = idx.query_name(target, not_applicable=not_applicable,
                       history_limit=50)
    if q["state"] == "not_in_scope" and _key_in_evidence(
            key, result, host, allowed_sources):
        q = idx.query_name(target, in_evidence_store=True,
                           not_applicable=not_applicable, history_limit=50)
    return ResolutionsOut(
        name=q["name"],
        state=q["state"],
        last_round_at=q.get("last_round_at"),
        next_round_at=resolver_snap.get("next_round_at"),
        window_days=q["window_days"],
        total=q["total"],
        history_total=q["history_total"],
        records=q["records"],
        # 显式传参:exclude_unset 下 None 也恒输出第九键 "resolver": null
        # (与 last_round_at / next_round_at 同口径;#1051 D5)
        resolver=q.get("resolver"),
    )


@router.get("/api/lookup", response_model=LookupKeyOut,
          response_model_exclude_unset=True,
          dependencies=[*_QUERY_AUTH_DEPS],
          responses={"400": {"model": ErrorEnvelope,
                            "description": "unrecognized key"},
                     "429": {"model": ErrorEnvelope,
                             "description": "rate limit exceeded"},
                     **_ERRS_READY})
@_ipdb_ratelimit.keyed_query_limit()
@_ipdb_ratelimit.anon_lookup_limit()
async def lookup_by_key(request: Request):
    """单键查询(#678 切法一 B3,契约 cut1/api-contract.md §3):通吃
    ipv4/ipv6/domain/url/hash 五种键。IP 键 result 与 GET /api/lookup/{ip}
    同形(同一条 _batch_pool.single_lookup 路,#940 同款回显原串);
    其他键走 Registry.lookup_key(B2),key_type/raw 由本层填。鉴权、
    限流、演示站前缀(/api/lookup 已在 _DEMO_HEADER_PREFIXES)与老单查
    端点相同。"""
    q = (request.query_params.get("q") or "").strip()
    if not q:
        raise ApiError(ErrorCode.invalid_key, "missing or empty q parameter")
    scope = _scope_fset(request)   # 只算一次,后面处处用它(#1100 建议改3)
    try:
        addr = ipaddress.ip_address(q)
    except ValueError:
        key = _ipdb_keys.recognize(q)
        if key is None:
            raise ApiError(ErrorCode.invalid_key, f"unrecognized key: {q}")
        _ensure_key_type_enabled(key.type)   # #1371:按类型总开关(403)
        # 键库读走线程(与 IP 单查同款,不堵事件循环)
        result = await asyncio.to_thread(_ipdb_registry.lookup_key, key.value,
                                         allowed_sources=scope)
        result["key_type"] = key.type
        result["raw"] = key.raw
        # 关系对象同样走线程(#1017 B2):首次调用要读一份原始文件建内存
        # 索引,不能堵事件循环;related_objects 恒在,没有就是 []。
        rel_objects = await asyncio.to_thread(_ipdb_registry.related_objects,
                                              result,
                                              allowed_sources=scope)
        # 解析器状态与解析记录(#1048 D4)走 _lookup_key_out(与新端点同一份);
        # 慢路可能读键库,放线程(同上,不堵事件循环;修批2 建议改1)
        return await asyncio.to_thread(
            _lookup_key_out, key.type, key.value, key.raw, result,
            _key_related(key), rel_objects, key=key,
            allowed_sources=scope)
    key_type = "ipv6" if addr.version == 6 else "ipv4"
    result = await asyncio.to_thread(_batch_pool.single_lookup, q, scope)
    out = result.to_dict()
    out["ip"] = q   # #940 同款:回显请求原串
    rel_objects = await asyncio.to_thread(_ipdb_registry.related_objects, out,
                                          allowed_sources=scope)
    # IP 键不带 resolutions(慢路不存在),装配同样放线程(同函数内其他
    # 键库读取同待遇;修批2 建议改1)
    return await asyncio.to_thread(_lookup_key_out, key_type, addr.compressed,
                                   q, out, [], rel_objects)


def _related_stix_fetcher(
        allowed_sources: frozenset[str] | None = None):
    """STIX 导出追加对象用的取数回调(#1017 B2):合成声明了
    has_related_objects 的启用源的 stix_objects(ids);allowed_sources
    限定本次请求的源范围(fix-B2 ③:取数不越过请求范围,与查询同口径);
    端点不认识 extra.group_stix_id 这类键名,键名只存在于源模块里(设计
    §5)。"""
    srcs = [s for s in _ipdb_registry.enabled_sources()
            if getattr(s, "has_related_objects", False)
            and (allowed_sources is None or s.name in allowed_sources)]

    def fetch(ids):
        out: dict[str, dict] = {}
        for s in srcs:
            for oid, obj in s.stix_objects(ids).items():
                out.setdefault(oid, obj)
        return out

    return fetch


async def _stix_by_ip(ip: str, request: Request) -> dict:
    """IP 键 STIX 导出主体(#678 B4:从 lookup_stix 提出的无装饰器内部
    函数,老端点与 GET /api/stix 的 IP 分支共用;行为与原函数体逐字
    相同,老端点对外不变)。"""
    try:
        ipaddress.ip_address(ip)
    except ValueError:
        raise ApiError(ErrorCode.invalid_ip, f"invalid IP address: {ip}")
    from ipdb._stix_export import to_stix_bundle

    # #934:同 lookup_single —— 走批次缓存入口(STIX 需要 typed result 的
    # .error/.is_reserved,缓存对象即 LookupResult)。
    result = await asyncio.to_thread(_batch_pool.single_lookup, ip,
                                     _scope_fset(request))
    # #940:同 lookup_single —— 缓存键归一化、导出回显本次请求串;
    # dataclasses.replace 浅拷贝,不碰共享缓存对象。
    result = dataclasses.replace(result, ip=ip)
    if result.error:
        raise HTTPException(400, result.error)
    if result.is_reserved:
        raise HTTPException(400, "reserved address: no threat intel")

    bundle = to_stix_bundle(result)
    if bundle is None:
        raise HTTPException(
            501,
            "STIX export unavailable: stix2 missing from this trimmed build "
            "(the image ships it pre-installed)",
        )
    return bundle


@router.get("/api/lookup/{ip}/stix", response_model=dict,
          dependencies=[*_QUERY_AUTH_DEPS],
          responses={"400": {"model": ErrorEnvelope,
                            "description": "invalid/reserved IP"},
                     "429": {"model": ErrorEnvelope,
                             "description": "rate limit exceeded"},
                     "501": {"model": ErrorEnvelope,
                             "description": "stix2 missing from a trimmed build "
                                            "(the image ships it pre-installed)"},
                     **_ERRS_READY})
@_ipdb_ratelimit.keyed_query_limit()
@_ipdb_ratelimit.anon_lookup_limit()
async def lookup_stix(request: Request, ip: str):
    """Single IP STIX 2.1 Bundle export."""
    return await _stix_by_ip(ip, request)


@router.get("/api/stix", response_model=dict,
          dependencies=[*_QUERY_AUTH_DEPS],
          responses={"400": {"model": ErrorEnvelope,
                            "description": "missing or unrecognized key / "
                                           "reserved IP"},
                     "429": {"model": ErrorEnvelope,
                             "description": "rate limit exceeded"},
                     "501": {"model": ErrorEnvelope,
                             "description": "stix2 missing from a trimmed build "
                                            "(the image ships it pre-installed)"},
                     **_ERRS_READY})
@_ipdb_ratelimit.keyed_query_limit()
@_ipdb_ratelimit.anon_lookup_limit()
async def stix_by_key(request: Request):
    """键 STIX 2.1 Bundle 导出(#678 B4,契约 cut1/api-contract.md §4):
    IP 键 = 老端点 GET /api/lookup/{ip}/stix 的输出,再在有 Ransomware.live
    证据时追加发布者对象与我们产的关系(B2);域名 / URL / 文件哈希走
    Registry.lookup_key(B2)+ to_stix_bundle_for_key(键对象用库规范
    确定性 id;注册域关系一条 related-to),同样追加。鉴权、限流、
    演示站前缀与老 STIX 端点同构。"""
    q = (request.query_params.get("q") or "").strip()
    if not q:
        raise ApiError(ErrorCode.invalid_key, "missing or empty q parameter")
    try:
        addr = ipaddress.ip_address(q)
    except ValueError:
        addr = None
    else:
        # IP 键:老结果字典拿到后再追加(#1017 B2)。_stix_by_ip 本身不动
        #(老端点 GET /api/lookup/{ip}/stix 字节不变;非法 / 保留地址仍由
        # 它先执 400),这里单独再取一次 result —— 走同一份 LRU 缓存,只
        # 是 to_dict 现造一份;related_objects 为空时 append 原样返回,
        # 输出与老端点相同。
        bundle = await _stix_by_ip(q, request)
        result = await asyncio.to_thread(_batch_pool.single_lookup, q,
                                         _scope_fset(request))
        out = result.to_dict()   # fix-B2 ⑩:to_dict 只算一次
        rel_objects = await asyncio.to_thread(
            _ipdb_registry.related_objects, out,
            allowed_sources=_scope_fset(request))
        if rel_objects:
            from ipdb._stix_export import append_related_objects
            # 整个追加(含取数)放进线程(fix-B2 ⑦ 裁定:bundle 是本次
            # 请求独有的,放线程安全);关系 id 种子用 addr.compressed
            # (fix-B2 ④:与 lookup_by_key 的 IP 键一致,同一地址两种
            # 写法导出同一关系 id)。
            try:
                await asyncio.to_thread(
                    append_related_objects,
                    bundle, "ipv6" if addr.version == 6 else "ipv4",
                    addr.compressed, out, rel_objects,
                    _related_stix_fetcher(_scope_fset(request)))
            except Exception as e:
                # fix-B2 ⑨:导出不因为关系查不出来而失败(宁少算):
                # 记 warning,原样返回没追加的 bundle。
                logging.getLogger(__name__).warning(
                    f"append_related_objects failed for {q}: {e}")
        return bundle
    key = _ipdb_keys.recognize(q)
    if key is None:
        raise ApiError(ErrorCode.invalid_key, f"unrecognized key: {q}")
    _ensure_key_type_enabled(key.type)   # #1371:按类型总开关(403)
    # 键库读走线程(与 lookup_by_key 同款,不堵事件循环)
    result = await asyncio.to_thread(_ipdb_registry.lookup_key, key.value,
                                     allowed_sources=_scope_fset(request))
    from ipdb._stix_export import to_stix_bundle_for_key, append_related_objects
    bundle = to_stix_bundle_for_key(key.type, key.value, result,
                                    _key_related(key))
    if bundle is None:
        raise HTTPException(
            501,
            "STIX export unavailable: stix2 missing from this trimmed build "
            "(the image ships it pre-installed)",
        )
    # 发布者对象与关系追加(#1017 B2):无证据时 append 原样返回,输出
    # 与改前相同;整个追加(含取数与关系查)都走线程,不堵事件循环
    # (fix-B2 ⑦ 裁定);出错 warning 后原样返回(fix-B2 ⑨,宁少算)。
    rel_objects = await asyncio.to_thread(_ipdb_registry.related_objects,
                                          result,
                                          allowed_sources=_scope_fset(request))
    if rel_objects:
        try:
            await asyncio.to_thread(
                append_related_objects, bundle, key.type, key.value, result,
                rel_objects, _related_stix_fetcher(_scope_fset(request)))
        except Exception as e:
            logging.getLogger(__name__).warning(
                f"append_related_objects failed for {key.value}: {e}")
    return bundle


def _bundle_endpoint_payload(key_out, inp, groups, rel_objects, scope,
                             asof: float) -> dict:
    """新端点 GET /api/stix/bundle 的整个装配(A2,任务书 §4.5 第 7 步):
    在线程里跑。source_updated 只对本次证据行出现过的源各 stat 一次(设计
    6.8);republishes 取源类声明;发布者对象 + 我们产的关系各自可失败
    (记 warning、当空,宁少算 —— 照 stix_by_key 追加段的做法)。"""
    from ipdb._stix_build import bundle_for, publisher_indicates
    from ipdb._stix_model import publisher_objects
    present = {row.source for row in inp.observations}
    source_updated = {s.name: s.health().last_updated
                      for s in _ipdb_registry.enabled_sources()
                      if s.name in present}
    republishes = {s.name: tuple(s.republishes)
                   for s in _ipdb_registry.enabled_sources()
                   if getattr(s, "republishes", ())}
    raw = {}
    publisher_relations = []
    try:
        raw = publisher_objects(rel_objects, inp.observations,
                                _related_stix_fetcher(scope))
        publisher_relations = publisher_indicates(
            key_out["key"]["type"], key_out["key"]["value"],
            key_out["result"]["classifications"], inp.observations,
            rel_objects, raw, asof=asof)
    except Exception as e:
        # 导出不因为发布者对象 / 关系查不出来而失败(宁少算)
        logging.getLogger(__name__).warning(
            f"publisher objects/relations failed for "
            f"{key_out['key']['value']}: {e}")
        raw, publisher_relations = {}, []
    return bundle_for(key_out, inp.observations, groups, source_updated,
                      asof=asof, republishes=republishes,
                      raw_objects=raw,
                      publisher_relations=publisher_relations)


@router.get("/api/stix/bundle", response_model=dict,
          dependencies=[*_QUERY_AUTH_DEPS],
          responses={"400": {"model": ErrorEnvelope,
                            "description": "missing or unrecognized key / "
                                           "reserved IP"},
                     "429": {"model": ErrorEnvelope,
                             "description": "rate limit exceeded"},
                     "501": {"model": ErrorEnvelope,
                             "description": "stix2 missing from a trimmed build "
                                            "(the image ships it pre-installed)"},
                     **_ERRS_READY})
@_ipdb_ratelimit.keyed_query_limit()
@_ipdb_ratelimit.anon_lookup_limit()
async def stix_bundle_by_key(request: Request):
    """新模型 STIX 2.1 Bundle 导出(A2,任务书 §4.5,设计 6.6):一次
    lookup_with_input / lookup_key_with_input 拿对象 + 原样块 + 分组(不走
    _batch_pool —— 进程池缓存的是 LookupResult,没有证据行),related_objects
    与发布者对象同用请求的源范围;bundle_for 装配(确定性 id、时间锚)。
    鉴权、限流(与 /api/stix 同桶)、演示站前缀(/api/stix 前缀覆盖)
    与老端点同构。"""
    q = (request.query_params.get("q") or "").strip()
    if not q:
        raise ApiError(ErrorCode.invalid_key, "missing or empty q parameter")
    scope = _scope_fset(request)          # 只算一次,后面处处用它
    asof = time.time()                    # 每请求一次(设计 6.6;不收时间锚参数)
    try:
        addr = ipaddress.ip_address(q)
    except ValueError:
        addr = None
    if addr is not None:
        # IP 键:不走 _batch_pool(坑 4);短路结果不出 bundle
        result, inp, groups = await asyncio.to_thread(
            _ipdb_registry.lookup_with_input, addr.compressed, scope)
        if result.error:
            raise HTTPException(400, result.error)
        if result.is_reserved:
            raise HTTPException(400, "reserved address: no threat intel")
        out = result.to_dict()
        out["ip"] = q                     # #940 同款:回显请求原串
        key_type = "ipv6" if addr.version == 6 else "ipv4"
        key_value = addr.compressed
        raw_input = q
        related = []
        result_dict = out
        res_key = None
    else:
        key = _ipdb_keys.recognize(q)
        if key is None:
            raise ApiError(ErrorCode.invalid_key, f"unrecognized key: {q}")
        _ensure_key_type_enabled(key.type)   # #1371:按类型总开关(403)
        result, inp, groups = await asyncio.to_thread(
            _ipdb_registry.lookup_key_with_input, key.value,
            allowed_sources=scope)
        result["key_type"] = key.type
        result["raw"] = key.raw
        key_type = key.type
        key_value = key.value
        raw_input = key.raw
        related = _key_related(key)
        result_dict = result
        res_key = key
    rel_objects = await asyncio.to_thread(_ipdb_registry.related_objects,
                                          result_dict, allowed_sources=scope)
    # 原样块 = 接口 JSON 整份(设计 6.6):和 GET /api/lookup?q= 同一份装配,
    # 解析器状态与解析记录一并带上(#1048 D4);慢路可能读键库,放线程
    # (不堵事件循环;修批2 建议改1)
    key_out = lookup_key_out_dict(await asyncio.to_thread(
        _lookup_key_out, key_type, key_value, raw_input, result_dict,
        related, rel_objects, key=res_key, allowed_sources=scope))
    try:
        bundle = await asyncio.to_thread(_bundle_endpoint_payload, key_out,
                                         inp, groups, rel_objects, scope,
                                         asof)
    except RuntimeError as e:
        if "stix2 not installed" in str(e):
            raise HTTPException(
                501,
                "STIX export unavailable: stix2 missing from this trimmed "
                "build (the image ships it pre-installed)",
            )
        raise      # 别的 RuntimeError(例如库没加载)原样往上抛,不吞成 501
    return bundle

