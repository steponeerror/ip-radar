"""统一关系端点的查询层(工单 #1054,关系层 R2)。

设计出处:docs/reports/2026-12-11-678-design-backlog/relations/design.md
§4(接口)、§5.3–5.5;路由在 backend/routers/query.py `lookup_related`。本模块不做
HTTP、不认识请求对象——路由只做参数解析与鉴权限流,查询逻辑全在这里,
给测试留公有函数面(T4 经 monkeypatch 公有 `dns_readiness` 打状态)。

两条边界(设计稿 §1「不传判决」;R2 任务书 §0 已定事项 4):
- 关系不传判决:本模块严禁 import `_merge`(测试
  test_related_does_not_import_merge 用 AST 钉死);条目上不写
  confidence / verdict。
- 解析器就绪态唯一适配函数是 `dns_readiness()`:R1b(读解析表)与
  D3(切法二)合并时只改它和本模块内的解析组读分支;其他模块不许
  绕过它直接碰 `_dns_round` 或 `_dns_obs` 的内部状态。
"""
from __future__ import annotations

import ipaddress
from dataclasses import dataclass

from . import _batch_pool
from . import _keys
from . import _registry
from . import _revindex
from . import _strkeys

# 概览模式(不带 kind)每组最多返回条数(设计稿 §4.2:第一版每种最多 20 条)。
DEFAULT_GROUP_LIMIT: int = 20
# 多家族合并跨全家族的原始扫描条数上限(§1.5;防大热门家族组合撑爆单次
# 请求内存)。触顶回 partial,绝不静默截断冒充 ok。
FAMILY_MERGE_CAP: int = 2000
# 多家族合并逐家族翻页的步长;与 Registry.reverse_lookup 的单页硬上限
# 200 一致(_registry.py reverse_lookup:1 ≤ limit ≤ 200)。
FAMILY_SCAN_PAGE: int = 200

# 九种关系种类的固定集合(设计稿 §1 关系清单;导出时现造的两种与
# 发布者团伙 / 技术对象不进本端点——target 必须能直接喂给
# GET /api/lookup?q=,所有者 2026-12-10 第三轮第 7 条)。
VALID_KINDS: tuple[str, ...] = (
    "subdomain-of", "hosted-on", "resolves-to", "alias", "subdomains",
    "resolved-by", "aliased-by", "urls-at", "family")
# 解析相关的四种;就绪态一律经 dns_readiness() 拿(R2 任务书 §0 已定事项 4)。
DNS_KINDS: frozenset[str] = frozenset(
    {"resolves-to", "resolved-by", "alias", "aliased-by"})


@dataclass(frozen=True)
class TargetKey:
    """识别后的查询对象:type ∈ ipv4|ipv6|domain|url|hash;value = 规范键;
    raw = 用户原串(回显用,不进查表)。"""

    type: str
    value: str
    raw: str


def recognize_target(raw: str) -> TargetKey | None:
    """识别输入 q(先去首尾空白):IP 先试(带链路作用域的 IPv6 不收——
    本机接口后缀进不了关系查表,reverse_lookup("ip_host", …) 也会因
    地址非法炸);非 IP 走 _keys.recognize(域名 / URL / 文件哈希)。
    认不出回 None。"""
    if not isinstance(raw, str):
        return None
    s = raw.strip()
    if not s:
        return None
    try:
        addr = ipaddress.ip_address(s)
    except ValueError:
        pass
    else:
        if getattr(addr, "scope_id", None) is not None:
            return None
        return TargetKey("ipv6" if addr.version == 6 else "ipv4",
                         addr.compressed, s)
    k = _keys.recognize(s)
    if k is None:
        return None
    return TargetKey(k.type, k.value, k.raw)


def applicable_kinds(target: TargetKey) -> tuple[str, ...]:
    """按对象类型返回适用的关系种类(固定顺序:out 组在前,in 组在后,
    family 垫底;不适用的种类不出组,设计稿 §4.2)。IP 主机 URL 不出
    subdomain-of(主机不是域名);resolves-to 保留,好诚实回
    not_applicable 而不是静默缺席。"""
    if target.type in ("ipv4", "ipv6"):
        return ("resolved-by", "urls-at", "family")
    if target.type == "domain":
        return ("subdomain-of", "resolves-to", "alias", "subdomains",
                "aliased-by", "family")
    if target.type == "url":
        _host, why = _revindex.host_of("url", target.value)
        if why == "ip_host":
            return ("hosted-on", "resolves-to", "family")
        return ("hosted-on", "subdomain-of", "resolves-to", "family")
    return ("family",)      # hash:只有同家族


def subdomain_parent(key_type: str, canonical: str) -> str | None:
    """`subdomain-of` 的单源点(#678 R2 抽出;routers/query.py `_key_related`
    改调它,两处永不漂移):主机名排除与主域名计算在 _revindex.host_of
    + registrable_of(规则四「算主域名的函数只此一份」);注册域等于
    主机名本身就是没有关系,算不出也回 None,不猜(规则九)。"""
    host, _why = _revindex.host_of(key_type, canonical)
    if host is None:          # 哈希、取不到主机、主机是 IP、各段全数字
        return None
    registrable, why = _revindex.registrable_of(host)
    canon = _keys.normalize_domain(host)
    if (why != "ok" or registrable is None or canon is None
            or registrable == canon):
        return None
    return registrable


def hosted_on_target(canonical: str) -> tuple[str, str] | None:
    """`hosted-on` 的目标:先试 IP 主机入口(_revindex.ip_host_of,R1a
    #1052;入口名 = 地址标准写法,带链路作用域的 IPv6 回 None),再试
    域名主机(归一化)。无合法目标回 None(路由回 not_applicable,
    不猜)。"""
    ip_str = _revindex.ip_host_of("url", canonical)
    if ip_str:
        addr = ipaddress.ip_address(ip_str)
        return ("ipv6" if addr.version == 6 else "ipv4", ip_str)
    host, _why = _revindex.host_of("url", canonical)
    if host:
        norm = _keys.normalize_domain(host)
        if norm:
            return ("domain", norm)
    return None


def dns_readiness(*, snapshot: dict | None = None) -> str:
    """解析器就绪态唯一适配函数(R1b / D3 接入点,R2 任务书 §1.3)。

    snapshot 缺省时尝试 import `_dns_round`(切法二 D2)取
    current_status_snapshot();ImportError = D2 未并入,直接回 "off"
    ——这是 R2 当前基线。不许发网络包、不许扫盘、不许读
    `_dns_round._default_state` 或 `_dns_obs.DnsObsIndex._index_state`
    这类私有符号;R1b 合并后只改本函数与 _related.py 内的解析组读分支。

    状态映射(R2 任务书 §1.3 表;"invalid" 单独一档是主会话裁定:
    配置写错 ≠ 没配置,错误详情看 /api/db-status):
    - state "off" → "off"(解析器未配置)
    - state "invalid" → "invalid"(配置写错)
    - index "loading" → "loading"(后台折索引未完)
    - index "error" → "not_built"(折索引失败,暂无可用表)
    - index "ready" + state "unreachable" → "pending"(曾跑完轮但
      当前不可达:暂不能查,不是没建表)
    - index "ready" + last_round None → "pending"(已连通,首轮未完)
    - index "ready" + last_round 非 None → "not_built"(R2 尚未接 R1b
      读函数;R1b 并入后此处改回 "ok" 并放行查表)
    - index 状态未知 / 缺席 → "not_built"(按「无可用表」诚实上报)
    """
    if snapshot is None:
        try:
            from ipdb._dns import _round as _dns_round
        except ImportError:
            return "off"
        snapshot = _dns_round.current_status_snapshot()
    state = snapshot.get("state")
    if state == "off":
        return "off"
    if state == "invalid":
        return "invalid"
    index = snapshot.get("index") or {}
    idx_state = index.get("state")
    if idx_state == "loading":
        return "loading"
    if idx_state == "error":
        return "not_built"
    if idx_state == "ready":
        # unreachable 单独判:曾跑完轮但当前不可达 = 暂不能查,不是没建
        # 表(2026-12-12 评审 P1-2:漏判时掉进 last_round 判断误回
        # not_built)。
        if state == "unreachable" or snapshot.get("last_round") is None:
            return "pending"
        # R2 基线:R1b 的读函数还没并,不能装作有表;合并后改 "ok"。
        return "not_built"
    return "not_built"


# ── 查询主体 ──────────────────────────────────────────────────────

def query_related(target: TargetKey, *, kind: str | None = None,
                  offset: int = 0,
                  limit: int = DEFAULT_GROUP_LIMIT,
                  allowed_sources: frozenset[str] | None = None,
                  registry=None) -> dict:
    """统一查询入口:回 {"key": {type, value, raw}, "groups": [...]}。

    kind 缺省 = 概览:按 applicable_kinds 逐组各回一页
    (offset=0, limit=DEFAULT_GROUP_LIMIT);kind 非空 = 只查该组一页
    (offset, limit),组不适用抛 ValueError(路由层转 400 invalid_key,
    校验在路由先做,这里是给直调方守的同一道门)。"""
    if registry is None:
        registry = _registry.default
    kinds = applicable_kinds(target)
    if kind is not None:
        if kind not in kinds:
            raise ValueError(
                f"kind {kind!r} is not applicable to a {target.type} target")
        wanted = [(kind, offset, limit)]
    else:
        wanted = [(k, 0, DEFAULT_GROUP_LIMIT) for k in kinds]
    groups = [_query_one(target, k, off, lim, allowed_sources, registry)
              for k, off, lim in wanted]
    return {"key": {"type": target.type, "value": target.value,
                    "raw": target.raw},
            "groups": groups}


def _query_one(target: TargetKey, kind: str, offset: int, limit: int,
               allowed_sources: frozenset[str] | None, registry) -> dict:
    if kind == "subdomain-of":
        return _group_subdomain_of(target, offset, limit)
    if kind == "hosted-on":
        return _group_hosted_on(target, offset, limit)
    if kind == "subdomains":
        return _group_subdomains(target, offset, limit,
                                 allowed_sources, registry)
    if kind == "urls-at":
        res = registry.reverse_lookup(
            "ip_host", target.value, offset=offset, limit=limit,
            allowed_sources=allowed_sources)
        return _rev_group({"kind": "urls-at"}, "in", "hosted-on", res)
    if kind == "family":
        return _group_family(target, offset, limit,
                             allowed_sources, registry)
    # 剩下四种都是解析组(DNS_KINDS);IP 主机 URL 的 resolves-to 在
    # 调 dns_readiness() 之前先判 not_applicable(任务书坑 5)。
    if kind == "resolves-to" and target.type == "url" and \
            _revindex.host_of("url", target.value)[1] == "ip_host":
        return _dns_group("resolves-to", "not_applicable")
    return _dns_group(kind, dns_readiness())


# ── 组的形状(键序 = RelatedGroupOut 字段声明序;空键靠路由的
# response_model_exclude_none=True 省略,不在模型内写包装序列化器)──

def _dns_group(kind: str, status: str) -> dict:
    """解析组 R2 阶段的形状:只有状态,没有条目(R1b 合并后在这里放行
    查表,R2 任务书 §0 已定事项 4)。"""
    return {"kind": kind, "status": status, "source_kind": "dns",
            "total": None, "offset": None, "limit": None,
            "returned": 0, "window_days": None, "items": []}


def _rev_item(direction: str, relation: str, it: dict) -> dict:
    """反查条目 → 关系条目;last_seen 空串归 None(exclude_none 省略)。"""
    return {"direction": direction, "relation": relation,
            "target": {"type": it["key_type"], "value": it["key"]},
            "source": it["source"],
            "first_seen": None, "last_seen": it["last_seen"] or None,
            "observations": None, "current": None}


def _rev_group(kind_fields: dict, direction: str, relation: str,
               res: dict) -> dict:
    """反查结果状态 → 组状态统一规则(R2 任务书 §1.4):ok / partial
    保留原状态带页;blocked 只带总数不给条目;not_built(以及其余
    无表状态)全空。sources / dropped 只写日志语义,不进组。"""
    st = res["status"]
    if st in ("ok", "partial"):
        items = [_rev_item(direction, relation, it) for it in res["items"]]
        return {**kind_fields, "source_kind": "revindex", "status": st,
                "total": res["total"], "offset": res["offset"],
                "limit": res["limit"], "returned": len(items),
                "window_days": None, "items": items}
    if st == "blocked":
        return {**kind_fields, "source_kind": "revindex", "status": "blocked",
                "total": res["total"], "offset": res["offset"],
                "limit": res["limit"], "returned": 0,
                "window_days": None, "items": []}
    return {**kind_fields, "source_kind": "revindex", "status": "not_built",
            "total": None, "offset": None, "limit": None,
            "returned": 0, "window_days": None, "items": []}


def _derived_item(relation: str, tgt: tuple[str, str]) -> dict:
    """写法现算条目:不是一次观测,时间字段恒 None(exclude_none 省略)。"""
    return {"direction": "out", "relation": relation,
            "target": {"type": tgt[0], "value": tgt[1]},
            "source": "ip-radar:psl" if relation == "subdomain-of"
                      else "ip-radar:url",
            "first_seen": None, "last_seen": None,
            "observations": None, "current": None}


def _group_subdomain_of(target: TargetKey, offset: int, limit: int) -> dict:
    parent = subdomain_parent(target.type, target.value)
    items = [_derived_item("subdomain-of", ("domain", parent))] \
        if parent is not None else []
    page = items[offset:offset + limit]
    return {"kind": "subdomain-of", "status": "ok",
            "source_kind": "derived", "total": len(items),
            "offset": offset, "limit": limit, "returned": len(page),
            "window_days": None, "items": page}


def _group_hosted_on(target: TargetKey, offset: int, limit: int) -> dict:
    tgt = hosted_on_target(target.value)
    if tgt is None:
        # 如带链路作用域的 IPv6 URL:目标算不出来,不猜(诚实回
        # not_applicable,设计稿 §4.2 status 表)。
        return {"kind": "hosted-on", "status": "not_applicable",
                "source_kind": "derived", "total": None,
                "offset": None, "limit": None, "returned": 0,
                "window_days": None, "items": []}
    items = [_derived_item("hosted-on", tgt)]
    page = items[offset:offset + limit]
    return {"kind": "hosted-on", "status": "ok",
            "source_kind": "derived", "total": len(items),
            "offset": offset, "limit": limit, "returned": len(page),
            "window_days": None, "items": page}


def _group_subdomains(target: TargetKey, offset: int, limit: int,
                      allowed_sources: frozenset[str] | None,
                      registry) -> dict:
    kf = {"kind": "subdomains"}
    reg, why = _revindex.registrable_of(target.value)
    if why != "ok" or reg is None:
        # 算不出主域名(如 co.uk 这类公共后缀本身):不适用,不猜(规则九)。
        return {"kind": "subdomains", "status": "not_applicable",
                "source_kind": "revindex", "total": None,
                "offset": None, "limit": None, "returned": 0,
                "window_days": None, "items": []}
    res = registry.reverse_lookup(
        "domain", reg, offset=offset, limit=limit,
        allowed_sources=allowed_sources, exclude=target.value)
    return _rev_group(kf, "in", "subdomain-of", res)


# ── family 组(§1.5:取家族名 → 逐个家族查反查索引 → 合并去重)──

def _family_names(target: TargetKey,
                  allowed_sources: frozenset[str] | None,
                  registry) -> list[str]:
    """对象自己的证据行给出家族名。严格传 allowed_sources(三处贯通的
    第①处);single_lookup 回的 LookupResult 是 LRU 共享只读对象,
    只读遍历,严禁修改(任务书坑 6)。"""
    if target.type in ("ipv4", "ipv6"):
        res = _batch_pool.single_lookup(target.value, allowed_sources)
        buckets = [ca.malware_names
                   for _k, ca in sorted(res.classifications.items())]
    else:
        res = registry.lookup_key(target.value,
                                  allowed_sources=allowed_sources)
        buckets = [c.get("malware_names") or []
                   for _k, c in sorted(res["classifications"].items())]
    names: set[str] = set()
    for bucket in buckets:
        for n in bucket or []:
            if not isinstance(n, str) or not n:
                continue
            if n in _revindex.FAMILY_EXCLUDED:
                continue      # 规则三:unknown / unknown_loader 不是家族
            if "\x00" in n or len(n.encode("utf-8")) > _revindex._MAX_NAME_BYTES:
                continue      # 规则十措施一:建索引时不收的名字不查表
            names.add(n)
    return sorted(names)


def _any_built_reverse_index(registry,
                             allowed_sources: frozenset[str] | None) -> bool:
    """范围内带证据索引的源是否至少一家建了反查索引(§1.5 第 2 步);读异常按
    未建处理(reverse_index_state 内部已兜 lmdb/OSError,这里再兜
    其余意外,口径 = 缺席)。"""
    for s in registry.enabled_sources():
        if not getattr(s, "has_keys", False):
            continue
        if allowed_sources is not None and s.name not in allowed_sources:
            continue
        try:
            if _strkeys.reverse_index_state(s.keys_base) == "built":
                return True
        except Exception:
            continue
    return False


def _group_family(target: TargetKey, offset: int, limit: int,
                  allowed_sources: frozenset[str] | None, registry) -> dict:
    families = _family_names(target, allowed_sources, registry)
    # IP 对象不在反查索引里(索引只收 domain / url / hash),不排自己;
    # 非 IP 对象排除自身键(算在 total 里,切窗口后去掉,与 by-domain
    # 的 exclude 同语义)。
    self_key = None if target.type in ("ipv4", "ipv6") else target.value
    if not families:
        if _any_built_reverse_index(registry, allowed_sources):
            return {"kind": "family", "status": "ok",
                    "source_kind": "revindex", "total": 0,
                    "offset": offset, "limit": limit, "returned": 0,
                    "window_days": None, "items": []}
        return {"kind": "family", "status": "not_built",
                "source_kind": "revindex", "total": None,
                "offset": None, "limit": None, "returned": 0,
                "window_days": None, "items": []}
    if len(families) == 1:
        # 单家族直查:单次 O(limit),不扫全表;直接继承 reverse_lookup
        # 的丢条窗口翻页稳定性(§1.5 第 3 步)。
        res = registry.reverse_lookup(
            "family", families[0], offset=offset, limit=limit,
            allowed_sources=allowed_sources, exclude=self_key)
        return _rev_group({"kind": "family"}, "in", "same-family", res)
    return _family_merged(families, self_key, offset, limit,
                          allowed_sources, registry)


def _family_merged(families: list[str], self_key: str | None,
                   offset: int, limit: int,
                   allowed_sources: frozenset[str] | None, registry) -> dict:
    """多家族合并(§1.5 第 4 步):按家族名字典序逐家族、每家族步长
    FAMILY_SCAN_PAGE 翻页,跨家族原始扫描总数 ≤ FAMILY_MERGE_CAP;
    按 item["key"] 去重(首次见到保留,原配 source / last_seen 不拼凑);
    触顶回 partial,绝不静默截断冒充 ok。"""
    merged: dict[str, dict] = {}
    scanned = 0
    touched_cap = False
    any_partial = False
    any_built = False
    raw_total_sum = 0
    for fam in families:
        cur = 0
        while True:
            if scanned >= FAMILY_MERGE_CAP:
                touched_cap = True
                break
            res = registry.reverse_lookup(
                "family", fam, offset=cur, limit=FAMILY_SCAN_PAGE,
                allowed_sources=allowed_sources, exclude=self_key)
            st = res["status"]
            if st == "not_built":
                break
            any_built = True
            if st == "partial":
                any_partial = True
            if cur == 0:
                # 各家族原始 total(含被 exclude 掉的自条)只在触顶时用;
                # total 对同一家族的每一页恒定,只在本家族第一页累加一次
                # ——放进翻页循环会按页数重复累加(2026-12-12 评审 P1-1:
                # 两个 1,500 条家族被算成 16,500,真实 3,000)。
                raw_total_sum += res["total"]
            for it in res["items"]:
                k = it["key"]
                if self_key is not None and k == self_key:
                    continue      # 再次确认排除自己(exclude 之后再守一道)
                if k not in merged:
                    merged[k] = it
            scanned += min(cur + FAMILY_SCAN_PAGE, res["total"]) - cur
            cur += FAMILY_SCAN_PAGE
            if cur >= res["total"]:
                break
        if touched_cap:
            break
    if not any_built:
        return {"kind": "family", "status": "not_built",
                "source_kind": "revindex", "total": None,
                "offset": None, "limit": None, "returned": 0,
                "window_days": None, "items": []}
    if touched_cap:
        status, total = "partial", raw_total_sum
    else:
        status = "partial" if any_partial else "ok"
        total = len(merged)
    page = list(merged.values())[offset:offset + limit]
    return {"kind": "family", "status": status,
            "source_kind": "revindex", "total": total,
            "offset": offset, "limit": limit, "returned": len(page),
            "window_days": None,
            "items": [_rev_item("in", "same-family", it) for it in page]}
