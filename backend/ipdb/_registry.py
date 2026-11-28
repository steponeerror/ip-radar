"""Source registry — composition root for sources, strategies, public API."""

import importlib
import ipaddress
import logging
import os
import threading
import time
from collections import defaultdict
from dataclasses import asdict, dataclass
from pathlib import Path
from typing import Any, Callable, NamedTuple

from ipdb._source_state import load_disabled, save_disabled
from ._evidence import route_record, SCALAR_SLOTS, ASSET_SLOTS
from ._reserved import is_reserved_addr
from ._sources._lmdb import representative_record
from . import _logodds as _lo
from . import _paths
from ._types import SourceHealth, LookupResult, MergedField, ClassificationAssessment, AssetStatement
from ._merge import (
    FactualVoting,
    LogOddsVoting,
    NamingAuthority,
    RangeSpecificity,
    _to_attributions,
    to_observation,
    _assess_classification,
    effective_reliability,   # 有效 r 单一解析入口(#317);表本体只经 _merge_mod 填装
)

logger = logging.getLogger(__name__)

# 路径解析(data_dir/source_state/兄弟 db)唯一真源 = _paths(#406 折并):
# 本模块在导入期对源发现/禁用态取一次快照(与折并前的落地时机相同),
# 其余调用点经 _paths 惰性解析(测试 monkeypatch env 免 reload)。


def _load_private_names() -> frozenset[str]:
    raw = os.environ.get("IP_RADAR_PRIVATE_SOURCES", "")
    return frozenset(s.strip() for s in raw.split(",") if s.strip())
_PRIVATE = _load_private_names()   # spec §4:registry 加载时读一次


def private_source_names() -> frozenset[str]:
    return frozenset(_PRIVATE)


def resolve_allowed(requested: list[str] | None) -> frozenset[str]:
    """None → 全部启用源减私源(null 永不含私源,spec 2026-09-21 §4 Q10-A);
    显式 list → 原样(私源=授权动作;disabled 成员由
    lookup 循环自然跳过)。"""
    if requested is None:
        return frozenset(s.name for s in enabled_sources()
                         if s.name not in _PRIVATE)
    return frozenset(requested)


def known_source_names() -> list[str]:
    """admin keys 校验对照:发现序全源名。"""
    return [s.name for s in _sources]


def _discover_sources(data_dir: Path) -> list:
    """Auto-discover source classes in _sources/ directory.

    Each .py file (not starting with _) is imported; classes with
    name+fields attributes are instantiated with data_dir.
    """
    sources = []
    sources_dir = Path(__file__).parent / "_sources"
    for module_path in sorted(sources_dir.glob("*.py")):
        stem = module_path.stem
        if stem.startswith("_"):
            continue
        mod = importlib.import_module(
            f"._sources.{stem}", "ipdb")
        for attr_name in dir(mod):
            obj = getattr(mod, attr_name)
            if (isinstance(obj, type)
                    and hasattr(obj, "name")
                    and hasattr(obj, "fields")
                    and obj.__module__ == mod.__name__):
                try:
                    instances = [obj(data_dir=data_dir)]
                except Exception as e:
                    logger.warning(
                        f"Failed to instantiate {obj.__name__}: {e}")
                    continue
                from ._validate import validate_source, metadata_problems
                for inst in instances:
                    # 元数据契约违规 = 启动即炸(spec §5.1,SWE-agent 式护栏);
                    # 语法类检查(classification/field_map)维持 warning。
                    probs = metadata_problems(inst)
                    if probs:
                        raise RuntimeError(
                            f"元数据契约违规(source {inst.name}): {probs} —— "
                            f"修复源类属性(category/reliability/authoritative_for/"
                            f"url/filename,见 _validate.metadata_problems)")
                    for prob in validate_source(inst):
                        logger.warning(f"source {inst.name}: {prob}")
                sources.extend(instances)
    return sources




_sources = _discover_sources(_paths.data_dir())

# ── 元数据唯一真相(spec 2026-08-28 §5.1):源 class attr。──
# 中央名保留兼容(下游零改);_merge 两 dict 为 fill-in-place(对象身份
# 不变,严禁重新赋值——ipdb/__init__ 的 re-export 靠同对象)。
SOURCE_CATEGORIES = {s.name: s.category for s in _sources}

import ipdb._merge as _merge_mod
_merge_mod.SOURCE_RELIABILITY.clear()
_merge_mod.SOURCE_RELIABILITY.update(
    {s.name: s.reliability for s in _sources})


def _apply_derived_sources():
    """R1-F1:DERIVED_SOURCES 改由源 class attr 灌装(fill-in-place,
    同 SOURCE_RELIABILITY 模式——_eval/audit.py 值绑定该集合对象身份,
    严禁重新赋值);种子字面量仅为无 registry 导入时的兜底。"""
    _lo.DERIVED_SOURCES.clear()
    _lo.DERIVED_SOURCES.update(
        {s.name for s in _sources if getattr(s, "derived", False)})


_apply_derived_sources()  # 模块导入时灌装一次;测试可重跑验证同步


def _apply_lineage_anchors():
    """#464(卡2上半):LINEAGE_ANCHORS 改由源 class attr republishes
    灌装(fill-in-place,与 _apply_derived_sources 同一种灌装写法;
    _logodds 处只留空字典占名字——旧字面量种子在任何 import 后不可见,
    评审 A2 已删)。一个转载者可声明多锚(值 = tuple);声明面 = 各源类
    旁注实测同场共现率与口径(2026-11-26 全库扫描,归档 docs/reports/
    2026-11-26-arch-r4-landing/#451-卡2-转载关系/verify/)。锚源名必须是
    已登记源名,拼错/已撤/发现期实例化失败(发现期只告警跳过,见本文件
    _discover_sources)都启动即炸(元数据契约同款 fail-loud:
    _validate.metadata_problems 先例;宁少算的反面是不许静默漏)。"""
    names = {s.name for s in _sources}
    anchors: dict[str, tuple[str, ...]] = {}
    for s in _sources:
        declared = getattr(s, "republishes", ())
        if isinstance(declared, str):
            # B7(#469 评审):裸字符串会被 tuple() 逐字符拆开,报出来的
            # 名字面目全非——拆之前直接报写法错
            raise RuntimeError(
                f"转载声明违规(source {s.name}): republishes 要写成源名"
                f"元组,拿到字符串 {declared!r}")
        declared = tuple(declared or ())
        if not declared:
            continue
        for a in declared:
            if a not in names:
                raise RuntimeError(
                    f"转载声明违规(source {s.name}): republishes 引用未登记"
                    f"源名 {a!r} —— 拼错、源已撤、或锚源发现期实例化失败"
                    f"(发现期只告警跳过,见本文件 _discover_sources);"
                    f"声明面见 _sources/_base.SourceBase.republishes")
        anchors[s.name] = declared
    _lo.LINEAGE_ANCHORS.clear()
    _lo.LINEAGE_ANCHORS.update(anchors)


_apply_lineage_anchors()  # 模块导入时灌装一次;测试可重跑验证同步


def _apply_calibrated(path=None):
    """校准覆盖(spec 2026-08-29 §8):data/_calibrated.json 的 default 域
    覆盖 class attr 先验;其余域(country/asset key/classification type)
    为 Phase-2 Dawid-Skene 校准预留,本期不消费。"""
    import json as _json
    p = Path(path) if path else (_paths.data_dir() / "_calibrated.json")
    if not p.exists():
        return
    try:
        data = _json.loads(p.read_text())
    except ValueError:
        logger.warning(f"malformed {p.name}, ignored")
        return
    for src, domains in data.items():
        r = domains.get("default") if isinstance(domains, dict) else None
        # 信任边界:仅接受 (0,1] 的有限数值(1.0 钳到 0.98 与 logit 钳一致);
        # 越界/非法(含 NaN/Inf/bool)跳过并告警,绝不写入、绝不抛出。
        if isinstance(r, bool) or not isinstance(r, (int, float)) or not (0 < r <= 1):
            if r is not None:
                logger.warning(f"calibrated {src}.default={r!r} out of (0,1], skipped")
            continue
        _merge_mod.SOURCE_RELIABILITY[src] = min(float(r), 0.98)


_apply_calibrated()  # 模块导入时跑一次:文件存在则套用,缺省 noop
_inv: dict[str, list[str]] = {}
for s in _sources:
    for f in (s.authoritative_for or ()):
        _inv.setdefault(f, []).append(s.name)
_merge_mod.AUTHORITATIVE_SOURCES.clear()
_merge_mod.AUTHORITATIVE_SOURCES.update(_inv)
_disabled = load_disabled(_paths.source_state_path())
_state_lock = threading.Lock()
# Cache of lookup()'s "is DB loaded" guard, keyed by the identities of _sources
# and _disabled. The guard (any enabled source has a loaded reader) is stable
# across lookups and only changes when the source set or enabled-state changes,
# so caching avoids re-stat'ing source files on every lookup (health() does
# self._path.stat() — up to 16 stats for multi-file sources like cn_isp).
# PR-2 #111 终审 P2-3:键存强引用并以 is 比对,非 id()——旧对象被替换回收后
# 地址可复用,id 相等误中 stale True(同款修见 _enabled_cache/_org_hooks_cache)。
_loaded_cache: dict = {"entry": None}
_update_locks: dict[str, threading.Lock] = {}
_update_locks_guard = threading.Lock()


def _update_lock_for(name: str) -> threading.Lock:
    """Per-source lock so concurrent UpdateManager._run_task calls on the SAME
    source serialize. IpListSource.download() writes its data file in place,
    so overlapping updates (or download racing another thread's load) corrupt
    it. Different sources still update in parallel."""
    with _update_locks_guard:
        lock = _update_locks.get(name)
        if lock is None:
            lock = threading.Lock()
            _update_locks[name] = lock
        return lock

# --- Strategy map (scalar fields only; threats use _assess_boolean) ---

_strategies = {
    "country_code": LogOddsVoting(default="N/A"),
    "asn": LogOddsVoting(default=0),
    "as_name": NamingAuthority(),
    "as_org": NamingAuthority(field="as_org"),   # 单证人 conf=r 公理(b/asorg-anycast 2026-10-10)
    "abuse_contact": NamingAuthority(
        field="abuse_contact",   # 同公理;类 3 滥用联系(rir_abuse,2026-10-18)
        # 下挂行白名单(abuse-context 批,2026-10-18):登记声明透传不进
        # conf;mnt_by 留 evidence extra(存储/证据层),不进融合下挂行
        context_fields=("contact_name", "notify", "created", "last_modified")),
    "org_name": NamingAuthority(field="org_name"),   # 同公理;注册组织名(rir_abuse 同 dump 扩展,2026-10-18)
    "ip_range": RangeSpecificity(),
    "city": FactualVoting(default="N/A"),   # 保留(spec §4:品质阶梯语义)
}

# 登记声明下挂行槽位(abuse-context 批,2026-10-18):仅带 context_fields
# 的策略需要证人 extra 透传;预计算避免热路径逐槽 getattr
_CTX_SLOTS = frozenset(
    f for f, s in _strategies.items() if getattr(s, "context_fields", ()))

_LOOKUP_SLOTS = SCALAR_SLOTS | {"is_isp"}

# Asset attributes collected into LookupResult.attributes (pure陈述, no scoring).
# Schema-driven via ASSET_SLOTS (imported from ._evidence) — sources emitting
# keys not in ASSET_SLOTS fold into `extra` via route_record.


# --- Source categories(运行时从源 attr 派生,见上方元数据唯一真相块)---


# ── 正门(#555 9a,裁决 #526):运行时状态的公开读/写入口 ──────────
# 9a 只在原地开门,状态仍是模块级全局(9b/#556 才收进可构造实例)。
# 写门(install_sources/set_disabled/set_private_names/swap_strategies)
# 替代测试对私名的 setattr:整表重绑 + 显式失效全部身份键控缓存
# (_enabled_cache/_org_hooks_cache/_asset_hooks_cache/_loaded_cache),
# 失效语义与今天「patch 换对象 → is 比对失配 → 重算」逐点等价。
# 读门返回的是活对象本体(非拷贝):_batch_pool._fp_cache(#556 改键前)
# 依赖对表对象做 is 身份比对,拷贝会恒失配致指纹每查重算。
# 注:SOURCE_CATEGORIES/SOURCE_RELIABILITY 等 import 期灌装表不随
# install_sources 重导——与今天 patch _sources 的语义逐点一致
# (灌装表搬家属 9b,设计草案 §2.4)。


def sources() -> list:
    """读源实例表(活对象,不得 mutate)。"""
    return _sources


def disabled_names() -> frozenset[str]:
    """读禁用表(活对象;成员判定另见 is_enabled)。"""
    return _disabled


def strategies() -> dict:
    """读融合策略表(活对象;键 = 标量槽位)。"""
    return _strategies


def install_sources(sources: list) -> None:
    """整表替换源实例表并失效全部身份键控缓存(正门写,#555)。

    生产路径不经此门(源表只在 import 期发现);测试与工具用。"""
    global _sources
    _sources = sources
    _invalidate_caches()


def set_disabled(names) -> None:
    """设禁用集(整表替换语义,同 set_source_enabled 的重绑写法)并失效
    缓存。测试口径不落盘;要落盘走 set_source_enabled(#555 评审 S2:
    原 persist 参数无人传过,删)。与 set_source_enabled 的三个差别:
    不校验源名、不入队重建、重绑在 _state_lock 外。"""
    global _disabled
    _disabled = frozenset(names)
    _invalidate_caches()


def set_private_names(names) -> None:
    """设私源名单(整表替换;无缓存键控,重绑即可,#555)。"""
    global _PRIVATE
    _PRIVATE = frozenset(names)


def swap_strategies(table: dict) -> None:
    """整表替换融合策略表(#555)。_CTX_SLOTS 是 import 期从原表派生的
    预计算,不随本门重算——与今天 patch _strategies 的语义逐点一致。
    坑(#555 评审 S2):换进带 context_fields 的策略不会生效
    (_CTX_SLOTS 不重算,证人 extra 透传不到);要换带 context_fields
    的策略需连派生表一起重算,归 9b/#556。"""
    global _strategies
    _strategies = table


def _invalidate_caches() -> None:
    """写门共用的缓存失效:四只身份键控缓存全部置空(下次读重算)。
    管两件事(#555 评审 S2):①同一张表对象装回时,身份比对命不中失效,
    只有显式清空才重算;②不让缓存抓着旧表对象的引用(强引用键控下,
    缓存条目会延迟旧对象回收)。"""
    _enabled_cache["entry"] = None
    _org_hooks_cache["entry"] = None
    _asset_hooks_cache["entry"] = None
    _loaded_cache["entry"] = None


def discover_sources(data_dir: Path) -> list:
    """按 data_dir 跑源发现(公开委托;生产只在 import 期调一次,#555)。"""
    return _discover_sources(data_dir)


def needs_rebuild_of(source) -> bool:
    """单源要不要重建(公开委托;main 管理路由借道由此入,#555)。"""
    return _needs_rebuild_of(source)


def _category(name: str) -> str:
    return SOURCE_CATEGORIES.get(name, "other")


def is_enabled(name: str) -> bool:
    return name not in _disabled


# Task 4(grill 候选5,2026-10-11 剖析):enabled_sources memo——lookup
# 热路径每查重建 list comprehension ×2 实测 2.73µs×2。失效键持有
# (_sources, _disabled) 强引用后用 is 比对(非 id():被替换对象因缓存
# 存活不可能被地址复用,测试换桩零误中;PATCH enable/disable 在
# set_source_enabled 重新赋值换对象 → 即刻失效)。返回共享 list,
# 现行调用方全为迭代/推导,只读不得 mutate。
_enabled_cache: dict = {"entry": None}


def enabled_sources() -> list:
    entry = _enabled_cache["entry"]
    if entry is not None and entry[0] is _sources and entry[1] is _disabled:
        return entry[2]
    value = [s for s in _sources if is_enabled(s.name)]
    _enabled_cache["entry"] = (_sources, _disabled, value)
    return value


# Task 4(grill 候选5):as_org join 钩子源预计算——热路径逐源
# getattr(org_for_asn) 实测 2.33µs×49 源,现役仅 caida_asorg 有钩子;
# enabled 过滤烘进缓存构造(禁用源不得旁路 join)。键含 enabled_sources
# 函数本体引用:测试以函数桩注入假钩子源时(源集合未动)缓存随函数
# 身份失配而重算,桩语义不受损。
_org_hooks_cache: dict = {"entry": None}


def _org_hook_sources() -> list:
    entry = _org_hooks_cache["entry"]
    if (entry is not None and entry[0] is enabled_sources
            and entry[1] is _sources and entry[2] is _disabled):
        return entry[3]
    value = [
        (s, fn) for s in enabled_sources()
        if (fn := getattr(s, "org_for_asn", None)) is not None]
    _org_hooks_cache["entry"] = (enabled_sources, _sources, _disabled, value)
    return value


# hosting-ASN join 钩子源预计算(票 #332,insightflare_asn_blocklist):
# 与 _org_hook_sources 同款缓存合同(enabled 过滤烘进缓存、键身份失配即
# 重算;禁用源不得旁路 join)。现役仅 insightflare_asn_blocklist 有钩子。
_asset_hooks_cache: dict = {"entry": None}


def _asset_hook_sources() -> list:
    entry = _asset_hooks_cache["entry"]
    if (entry is not None and entry[0] is enabled_sources
            and entry[1] is _sources and entry[2] is _disabled):
        return entry[3]
    value = [
        (s, fn) for s in enabled_sources()
        if (fn := getattr(s, "hosting_for_asn", None)) is not None]
    _asset_hooks_cache["entry"] = (enabled_sources, _sources, _disabled, value)
    return value


def db_loaded() -> bool:
    """True if any enabled source has a loaded reader.

    Caches only a True result. A False result is never cached, so callers
    that probe pre-ready — db_status()'s warming_up poll, which runs through a
    cold-start build — cannot freeze a False into a later ready-state query.
    Once True it fast-paths until the source set or enabled-state changes
    (then it re-evaluates, and if briefly False it re-evaluates each call
    until loaded again — correct, and negligible cost at the poll cadence).

    Callers: lookup() and main.require_ready (reached only when ready), and
    main.db_status() (reached pre-ready to report warming_up — safe because a
    False result is never cached, so pre-ready polls cannot freeze a ready-state
    query).
    """
    entry = _loaded_cache["entry"]
    if entry is not None and entry[0] is _sources and entry[1] is _disabled \
            and entry[2]:
        return True
    value = any(s.health().loaded for s in enabled_sources())
    _loaded_cache["entry"] = (_sources, _disabled, value)
    return value


def source_info(source) -> dict:
    health = asdict(source.health())
    # Task 5:实测节奏并入 health 输出(plan Interfaces"health 扩展"行)。
    # content_age_h = now - 数据文件最新 mtime;输入集与 health() 同走
    # _data_files 钩子(#465 卡16——此前直接 stat source._path,对 _path
    # 为目录的源取到目录自身 mtime(重写目录内文件不动目录 mtime),
    # 页面「几小时前更新」失真,注释却声称与 health() 同源;现真正同源,
    # 目录型源读数允许变化,其余源不变);无文件/无 _path → None。
    # observed_interval_h 出 _alerts 近 90 天间隔中位数。任何读失败 →
    # 两键 None(logger.warning),/api/sources 不得 500。_alerts 惰性
    # import(它在模块顶引用本模块,顶层互导成环);合并发生在本层,
    # SourceHealth dataclass 不动(plan 钉死此分层,SourceHealthOut
    # extra=allow 透传)。
    now = time.time()
    # stale_days 缺省按 Source/IpListSource 基类 7(→ 168h);observed 的
    # 最小间隔下限(#455)与下方 refresh_period_h 档位同源取值;payload
    # 顶层同名键仍按属性缺失诚实出 None
    stale_days = getattr(source, "stale_days", None)
    try:
        path = getattr(source, "_path", None)
        # 鸭子型兜底:无 _data_files 的自定义/桩源退回旧口径(单 _path)。
        data_files = (source._data_files() if hasattr(source, "_data_files")
                      else ([path] if path is not None else []))
        from ._sources import _freshness
        newest = _freshness.newest_mtime(data_files)
        content_age_h = (now - newest) / 3600.0 if newest is not None else None
        from . import _alerts
        # #455:与告警同一口径——中位数不计短于声明周期 1/4 的间隔
        observed_interval_h = _alerts.observed_interval_h(
            source.name, now,
            min_interval_s=(stale_days if stale_days is not None else 7)
            * 86400 / 4)
    except Exception as e:
        logger.warning(f"{source.name} health 扩展读取失败: {e}")
        content_age_h = None
        observed_interval_h = None
    health["content_age_h"] = content_age_h
    health["observed_interval_h"] = observed_interval_h
    # refresh_period_h = 配置刷新周期(scheduler 真实用的档位),口径复用
    # _scheduler._period_of(stale_days<=1 → 12h;否则 stale_days×24h)。2026-10-15
    # 裁决:更新列第二段改显此配置值——实测中位数被十月初重抓风暴的事件拉小
    # 且数周不收敛,en "every {v}" 读作承诺周期属误导;实测 observed_interval_h
    # 保留在 payload 供告警/诊断,前端不再渲染。_period_of 函数内 import:
    # _scheduler 顶层引 _alerts 而 _alerts 顶层引本模块,顶层 import 成环(同上
    # _alerts 惰性 import 缘由)。与 _alerts 读失败无关 → 不进上方 try(配置值
    # 永不为 None)。
    from ._scheduler import _period_of
    health["refresh_period_h"] = _period_of(
        stale_days if stale_days is not None else 7) / 3600.0
    # OL-4:load_db 抓到的加载异常(如 epoch 损坏)并入既有 error 字段
    # ——仅在未加载时合并(重建成功 reader 恢复后旧错误自然退场);
    # SourceHealth dataclass 不动的分层约定同上。
    if not health.get("loaded"):
        health["error"] = health.get("error") \
            or getattr(source, "load_error", None)
    return {
        "name": source.name,
        "enabled": is_enabled(source.name),
        "category": _category(source.name),
        # 全源 offline(enricher 已删, spec 2026-08-19 §4.1 D1);前端 api.ts 类型为字面量 "offline"
        "archetype": "offline",
        "fields": list(getattr(source, "fields", ())),
        "reliability": getattr(source, "reliability", 0.5),
        "authoritative_for": list(getattr(source, "authoritative_for", [])),
        "classification_type": getattr(source, "classification_type", None),
        "url": getattr(source, "url", None),
        "stale_days": stale_days,
        "health": health,
    }


def list_sources() -> list[dict]:
    """Metadata + health + enabled flag for every discovered source."""
    return [source_info(s) for s in _sources]


def find_source(name: str):
    for s in _sources:
        if s.name == name:
            return s
    return None


# --- UpdateManager (Task 7) ---
# Placed after find_source / _update_lock_for / enabled_sources
# so direct references resolve at import time. _tasks.py imports only from
# _sources._download (not _registry), so no circular import.
from ._tasks import UpdateManager
from ._memory_valve import MemoryValve, initial_capacity
import psutil as _psutil

_total_gb = _psutil.virtual_memory().total / 1e9
_ceiling = initial_capacity(_total_gb)
valve = MemoryValve(ceiling=_ceiling)

_concurrency = int(os.environ.get("IP_RADAR_UPDATE_CONCURRENCY", "3"))
manager = UpdateManager(
    resolve_source=find_source,
    lock_for=_update_lock_for,
    concurrency=max(1, _concurrency),
    valve=valve,
)


def stale_source_names() -> list[str]:
    """Names of enabled offline sources whose data file is stale/missing.

    Used by lifespan at startup to seed manager.enqueue_stale().
    """
    return [s.name for s in enabled_sources()
            if s.health().is_stale]


def sources_needing_rebuild() -> list[str]:
    """Enabled offline sources whose MMDB is missing or older than raw data,
    or whose v6 ptr sidecar is missing (warm-restart upgrade ignition, spec §8).

    Distinct from stale_source_names (which is download-freshness based):
    this keys off needs_convert via _needs_rebuild_of (shared with the
    scheduler), so a freshly-downloaded file whose MMDB has not been rebuilt
    yet — or a v6-aware-code rebuild that never ran on this data dir — is
    flagged here."""
    return [s.name for s in enabled_sources()
            if _needs_rebuild_of(s)]


def enabled_offline_sources() -> list:
    """Enabled offline Source objects (not names). Used by RefreshScheduler.

    Mirrors the offline+enabled filter that stale_source_names and
    _offline_enabled_names apply, but returns the Source objects so the
    scheduler can read _path/_mmdb_path and health() directly.
    """
    return [s for s in enabled_sources()]


def _needs_rebuild_of(source) -> bool:
    """Per-source: True if any family env (v4/v6) is missing, older than
    the raw file, or stamped with a stale harvest code revision (.rev,
    ADR 0009).

    Single-source form of sources_needing_rebuild, using the same
    needs_convert check. Returns False for sources lacking _path/_lmdb_base
    (defensive; real offline sources always set them) and for by-design
    LMDB-less sources (lmdb_backed=False; ptr 永不存在 ≠ 需重建)."""
    if not getattr(source, "lmdb_backed", True):
        # 2026-10-14 demo 幻影环:caida_asorg 等无 LMDB 源 ptr 永不存在,
        # needs_convert 恒 True → 调度器绕过 12h 槽位每 30min 全量重抓
        return False
    from ._sources._lmdb import needs_convert
    raw_path = getattr(source, "_path", None)
    lmdb_base = getattr(source, "_lmdb_base", None)
    if raw_path is None or lmdb_base is None:
        return False
    raw = Path(raw_path)
    base = Path(lmdb_base)
    if not raw.exists():
        return False
    v6_base = getattr(source, "_lmdb6_base", None)
    if v6_base is not None:
        # Q3(spec §8): v6 ptr 缺失 ⇒ v6-aware 代码从未重建过此源 → 触发。
        # rebuild 必写 v6 ptr(空数据=空 env),故不会对 C 类源反复触发。
        # (C2/ADR 0009:比较对象从 ptr 改为族 base —— ptr mtime + .rev
        # harvest 版本戳双腿,与 _converged_count 跳过判定恒一致不变。)
        if needs_convert(raw, Path(v6_base)):
            return True
    return needs_convert(raw, base)


def set_source_enabled(name: str, enabled: bool) -> dict:
    """Toggle a source on/off, persist the choice, and queue a rebuild when enabling.

    Returns the updated source info dict. Raises ValueError for unknown names.
    Enabling is non-blocking: the rebuild runs asynchronously through the
    UpdateManager (memory-valve gated), so the source is not queryable until
    the task reaches `done`.
    """
    global _disabled
    source = find_source(name)
    if source is None:
        raise ValueError(f"unknown source: {name}")
    with _state_lock:
        _disabled = (_disabled - {name}) if enabled else (_disabled | {name})
        save_disabled(set(_disabled), _paths.source_state_path())
    if enabled:
        try:
            manager.enqueue_one(name)
        except Exception as e:
            logger.warning(f"{name} enqueue-on-enable failed: {e}")
    return source_info(source)


# --- Public API ---

def load_db() -> None:
    enabled = enabled_sources()
    for source in enabled:
        try:
            source.load()
        except Exception as e:
            # OL-4:epoch 损坏(open_env_read 抛)不再静默缺席——ERROR 级
            # 可见 + load_error 记入源状态(source_info 并入 health.error,
            # 告警快照查 loaded 态)。不自动 rebuild:数据面安全(宁少算),
            # rebuild 仍人裁不变。
            logger.error(f"{source.name} load failed: {e}")
            setattr(source, "load_error", str(e) or type(e).__name__)
    counts = " + ".join(f"{s.health().record_count} {s.name}" for s in enabled)
    logger.info(f"Loaded {counts} records")


def _order_asset_stmts(stmts: list) -> list:
    """asset 布林后验排序(spec 2026-08-29 §4):True 源 +logit(r)、False 源
    −logit(r),MAP 方向前置,同方向按 r 降序;非全布尔键原序返回。
    conf 本期不输出(仅排序语义),CSV/STIX/前端零改动。"""
    if not stmts or not all(isinstance(s.value, bool) for s in stmts):
        return stmts

    def _coeff(s):
        sign = 1 if s.value else -1
        return sign * _lo.logit(effective_reliability(s.source))

    p_true = _lo.assertion_confidence([_coeff(s) for s in stmts])
    map_value = p_true >= 50
    return sorted(stmts, key=lambda s: (
        0 if s.value is map_value else 1,
        -effective_reliability(s.source),
    ))


# ── lookup() 旁路登记表(#315;裁决链 ADR 0019(#289 裁③)→ #290 形状四问全批)──
# 收编对象 = 收集环里三对按源名/按键写死的旁路(2026-08-16 city_zh 别名
# → 08-25 geolite_city 坐标 → 10-10 rir_delegated 注册块三份同形拷贝,
# 配对病 = 每对「收集 if + 组装读出」两处人肉对齐)。读出语义逐字保留
# (冻结规格 §1 表第三列);改语义另立票过字节级门。
# 新增旁路合同(规格 §2.3,精确版):源名字面量只许活在表项 trigger
# 里(守门测试钉);复用既有出海字段的新旁路 = 仅在本表加一项;需新
# 出海字段 = 另加 _types.py 的 LookupResult 字段 + lookup() 出海 kwarg
# 一行。守门测试(tests/lookup/test_bypass_registry.py)钉的是源名字面
# 量缺席 + 表形/表序/key⊆出海字段,钉不了未来改动次数。
# as_org 查询期 join(_org_hook_sources 接线,见 lookup 内)与本表是同一
# 模式(查询期收集→胜者解出后读出的旁路注入)的两个实例;#290 Q3 裁定
# 不并入:join 的输入是 ASN 键(键源无 CIDR 面,进不了 per-IP 收集环),
# 只能在 asn 胜者解出后钩入,形状不同。


class _BypassSpec(NamedTuple):
    """旁路声明表项(四要素,规格 §2.1 冻结):
    key     — LookupResult 出海字段名(city_zh/location/registration);
    trigger — 收集环内判断本条要不要抓(source/item/extra 三参,签名冻结);
    collect — 抓什么入 stash[key][source.name](city_zh 抓 zh 字符串,
              另两对抓整个 extra dict);
    resolve — 组装段读出(stash = 本旁路「源名→值」dict,插入序保留;
              city = 融合后的 city MergedField,仅 city_zh/location 用到,
              签名统一带)。"""

    key: str
    trigger: Callable[[Any, dict[str, Any], dict[str, Any]], bool]
    collect: Callable[[Any, dict[str, Any], dict[str, Any]], Any]
    resolve: Callable[[dict, MergedField], Any]


def _city_zh_trigger(source, item, extra) -> bool:
    # 原形:if "city" in item → zh = extra.get("city_zh");任意源可贡献
    # 别名,不限城市源。
    return "city" in item and bool(extra.get("city_zh"))


def _city_zh_collect(source, item, extra):
    return extra.get("city_zh")


def _city_zh_resolve(stash: dict, city: MergedField):
    # 读出语义(逐字保留,spec 2026-08-16):display-only;city.value
    # 非 None 非 N/A 且 stash 非空时,候选 = city.sources 中值==胜值且
    # 在 stash 的源,按 (-reliability, 源名) 排序取首的 zh;否则 None。
    if city.value in (None, "N/A") or not stash:
        return None
    winners = [s for s in city.sources
               if s.value == city.value and s.source in stash]
    if not winners:
        return None
    best = sorted(winners, key=lambda s: (-s.reliability, s.source))[0]
    return stash[best.source]


def _location_trigger(source, item, extra) -> bool:
    # 原形:坐标仅 geolite 产;按源名收集,胜者匹配时读出(同 city_zh 旁路点)。
    return source.name == "geolite_city" and bool(extra)


def _whole_extra_collect(source, item, extra):
    # location/registration 两旁路共用(#315 评审 P2):原 _location_collect
    # 与 _registration_collect 函数体同为 return extra,收编一个可调用对象,
    # _BYPASS_SPECS 两表项同引;整块 extra 原样入 stash。
    return extra


def _location_resolve(stash: dict, city: MergedField):
    # 读出语义(逐字保留,spec 2026-08-25 §4.2):扫 city.sources,首个
    # 「geolite_city 源且值==胜值」即 break——不管该源 extra 在不在、
    # lat/lon 全不全都 break(匹配了就不看后续);extra 有 lat+lon 才建
    # 块;accuracy_radius/time_zone 缺键即省略(time_zone 仅在块成立时
    # 捎带:无定位即无时区语义,信息维度批 2026-10-10)。
    for s in city.sources:
        if s.source == "geolite_city" and s.value == city.value:
            ex = stash.get(s.source) or {}
            if ex.get("lat") is not None and ex.get("lon") is not None:
                location = {"lat": ex["lat"], "lon": ex["lon"]}
                if ex.get("accuracy_radius") is not None:
                    location["accuracy_radius"] = ex["accuracy_radius"]
                if ex.get("time_zone") is not None:
                    location["time_zone"] = ex["time_zone"]
                return location
            return None
    return None


def _registration_trigger(source, item, extra) -> bool:
    # 原形:注册分配元数据单证人,不进任何合并策略
    # (reg_country ≠ 地理国,绝不进 country 融合)。
    return source.name == "rir_delegated" and bool(extra)


def _registration_resolve(stash: dict, city: MergedField):
    # 读出语义(逐字保留,信息维度批 2026-10-10):stash 非空 →
    # next(iter()) 首插入值(dict 保序);投影 (registry, reg_country,
    # alloc_date, status) 在场键,键缺席即省略;全缺 → None。
    # city 参数本旁路用不到,签名统一带(规格 §2.1 要素4)。
    if not stash:
        return None
    ex = next(iter(stash.values()))
    return {k: ex[k] for k in
            ("registry", "reg_country", "alloc_date", "status")
            if k in ex} or None


# 表序 = (city_zh, location, registration),与原组装顺序一致(to_dict 键序
# 由 LookupResult 自身构造决定,字节输出不依赖表序,保序只为可读)。
_BYPASS_SPECS: tuple[_BypassSpec, ...] = (
    _BypassSpec(key="city_zh",
                trigger=_city_zh_trigger, collect=_city_zh_collect,
                resolve=_city_zh_resolve),
    _BypassSpec(key="location",
                trigger=_location_trigger, collect=_whole_extra_collect,
                resolve=_location_resolve),
    _BypassSpec(key="registration",
                trigger=_registration_trigger, collect=_whole_extra_collect,
                resolve=_registration_resolve),
)


# ── lookup() 拆分(#444,规格 §4.1)──────────────────────────────
# 拆分动机:黑名单导出改按键序扫描(工单 #444),扫描侧要把「各源给的
# 原始证据条目」不经 source.query() 直接喂进同一套融合代码,扫描的判定
# 字段因此与查询接口走同一份代码(规格 §4.2)。取数
# (collect/ingest)与只融合(fuse)由此分家;lookup() 本体=守卫 →
# collect → fuse,对外形状逐字节不变(门 = bench_lookup.py --compare)。
# 以下各函数体全部是拆分前 lookup() 内联代码的剪切粘贴(含注释),
# 只有容器引用改经 LookupInput。


@dataclass
class LookupInput:
    """lookup() 拆分(#444,规格 §4.1)的取数面容器:逐源收条目的全部
    中间态原样装进一个数据类。「逐源查询」(collect)与「按键序扫描」
    (_scan.py → fuse_items)两条路喂进来的条目走同一份 ingest 代码。
    容器类型与拆分前 lookup() 内建的局部变量逐字相同。"""

    ip: str
    addr: "ipaddress.IPv4Address | ipaddress.IPv6Address"
    allowed_sources: "frozenset[str] | None"
    # Collect scalar fields + evidence observations from all sources.
    field_values: dict[str, dict[str, Any]]
    # 下挂行证人 extra(abuse-context 批):slot → {source: extra},仅
    # _CTX_SLOTS 槽收集(引用不拷贝,热路径成本 = 一次集合交)
    field_extras: dict[str, dict[str, dict]]
    observations: list
    attributes: dict[str, list]
    # 旁路 stash(#315):{旁路key: {源名: 值}},插入序保留;替代原三个
    # 局部 dict(city_zh_map/geolite_extras/rir_extras),每查一次分配
    stash: dict[str, dict]


def new_input(ip: str, addr,
              allowed_sources: frozenset[str] | None = None) -> LookupInput:
    """建 LookupInput(#444 拆分):五个容器的建法与拆分前 lookup() 的
    局部建法逐字相同(该是 defaultdict 的还是 defaultdict)。"""
    field_values: dict[str, dict[str, Any]] = defaultdict(dict)
    field_extras: dict[str, dict[str, dict]] = {}
    observations = []
    attributes: dict[str, list] = defaultdict(list)
    stash: dict[str, dict] = {spec.key: {} for spec in _BYPASS_SPECS}
    return LookupInput(ip=ip, addr=addr, allowed_sources=allowed_sources,
                       field_values=field_values, field_extras=field_extras,
                       observations=observations, attributes=attributes,
                       stash=stash)


def _expand_payloads(records: list) -> list:
    """记录列表 → 证据 dict 平铺列表。载荷两态:证据 dict,或多证据源
    (CsvSource 同 CIDR 合并键)的证据 dict 列表;#575 步 2 起 source.query
    返回的是记录列表(每元素 = 一个载荷),展开后与旧格式「载荷直接就是
    证据列表」的 ingest 输入逐字同形。"""
    out: list = []
    for rec in records:
        if isinstance(rec, list):
            out.extend(rec)
        else:
            out.append(rec)
    return out


def ingest(inp: LookupInput, source, raw) -> None:
    """吃一个源对查询接口返回的东西(source.query(ip) 的返回值,字典或
    字典列表,#444 拆分):从 items 展开到 attributes 收条目,与拆分前
    lookup() 循环体逐字相同。两条取数路(逐源查询/按键序扫描)共用这
    一份收条代码,扫描侧证据面因此与查询接口一致(规格 §4.1)。"""
    field_values = inp.field_values
    field_extras = inp.field_extras
    observations = inp.observations
    attributes = inp.attributes
    stash = inp.stash
    records = raw if isinstance(raw, list) else [raw]
    if not records:
        return
    items = _expand_payloads(records)
    # #575 步 2 裁决 A(主会话 2026-11-29 05:05):同起点两条并存时,
    # 描述地址的字段(ip_range / country_code / asn / as_name / city /
    # abuse_contact / org_name 及下挂行、旁路 stash)只从代表记录收——
    # 记录列表第一条 = 最窄那条(lookup 契约窄在前;帮手
    # _lmdb.representative_record,与 cn_isp / ipinfo_lite 三处共用,
    # 不许各抄一份「取哪条」)。同源同字段「先到的赢」成立前提 = 列表
    # 窄在前;代表记录展开后仍按原「逐条收、后者覆盖」吃满(多证据
    # 载荷同一 CIDR 的既有语义),裁决只作用在记录之间。
    # 形状歧义声明:旧格式「多证据载荷直接暴露为顶层 dict 列表」与新
    # 格式「多条记录各带 dict 载荷」无法按键形区分 —— 一律按新格式
    # 解释(rebuild 后新格式是唯一落库形态,HARVEST_REV=3;旧格式仅
    # 回滚窗口存在,该窗口内同源多证据 dict 列表的字段从「后者覆盖」
    # 变「先到的赢」,与裁决 A 字面一致)。观测、资产陈述逐条全收:
    # 同源多观测不复合(_merge.py:300-310),details 双条都展示。
    donor = _expand_payloads([representative_record(records)])
    for d in donor:
        d = route_record(d)
        for key in _LOOKUP_SLOTS:
            if key in d:
                field_values[key][source.name] = d[key]
        extra = d.get("extra") or {}
        if extra:
            for key in _CTX_SLOTS & d.keys():
                field_extras.setdefault(key, {})[source.name] = extra
        # 旁路收集(表驱动,#315):三段按源名/按键写死的 if 收编为
        # _BYPASS_SPECS 逐项 trigger→collect,仍在 allowed_sources
        # 过滤之后的循环内(白名单语义不变);#575 步 2 起只对代表记录
        # 触发(裁决 A:stash 每源一份,先到的赢)。
        for spec in _BYPASS_SPECS:
            if spec.trigger(source, d, extra):
                stash[spec.key][source.name] = spec.collect(source, d, extra)
    for item in items:
        item = route_record(item)          # map-first: unknown → extra
        if "classification_type" in item:
            # DM-1 声明 r 生效:表优先(SOURCE_RELIABILITY 含
            # _calibrated.json 运行时覆盖,表优先 → 后校准即真生效,
            # threat details.r 与融合权重即时反映);表未收录(测试假源
            # 等未注册名)回落 payload/class attr 旧链,无校准文件零漂移。
            # 不变式:payload 的 reliability 键恒 == class attr(全 threat
            # 源以 self.reliability 构造 Evidence;唯一 per-row r 生产者
            # cloud_ranges 无 classification_type,永不入观测)——表优先
            # 因此零漂移;未来源若 per-row r≠attr 且带 classification_type,
            # 将被表静默覆盖,须先扩 _calibrated 语义再引入。
            # 优先序本体在 _merge.effective_reliability docstring(#317)。
            observations.append(to_observation(
                source.name, item,
                classification_type=item["classification_type"],
                # 缺键兑底 malicious = 旧快照兼容(重建前的存量无此键);
                # 显式 ""(弃权拼写)已由 Evidence.to_dict 特判保留,
                # 读回按 "" 处理不兑底(R17A-1)。
                verdict=item.get("verdict", "malicious"),
                reliability=effective_reliability(
                    source.name,
                    payload_r=item.get("reliability"),
                    attr_r=getattr(source, "reliability", None))))
        native_types = item.get("_native_types") or {}
        for akey in ASSET_SLOTS:            # schema-driven, was _ASSET_KEYS
            if akey in item:
                stmt = AssetStatement(
                    source=source.name, value=item[akey],
                    native_type=native_types.get(akey))
                # Dedup by (source, value, native_type)
                if not any(s.source == stmt.source and s.value == stmt.value
                           and s.native_type == stmt.native_type
                           for s in attributes[akey]):
                    attributes[akey].append(stmt)


def collect(ip: str, addr=None, *,
            allowed_sources: frozenset[str] | None = None) -> LookupInput:
    """逐源取数段(#444 拆分):对 ip 逐启用源 source.query(ip),条目经
    ingest 收进 LookupInput;循环之后做 asset 陈述排序。try/except 告警
    (单源抛错=该源缺席)、allowed_sources 过滤、空返回跳过,均与拆分前
    lookup() 内联循环逐字相同。addr 缺省时自行解析(fuse 的 context 要
    用地址对象;lookup() 已解析好就直接传入,省一次解析)。"""
    if addr is None:
        addr = ipaddress.ip_address(ip)
    inp = new_input(ip, addr, allowed_sources)
    for source in enabled_sources():
        if allowed_sources is not None and source.name not in allowed_sources:
            continue
        try:
            raw = source.query(ip)
        except Exception as e:
            logger.warning(f"{source.name} query failed for {ip}: {e}")
            continue
        if not raw:
            continue
        ingest(inp, source, raw)

    for akey in list(inp.attributes.keys()):
        inp.attributes[akey] = _order_asset_stmts(inp.attributes[akey])
    return inp


def fuse(inp: LookupInput, *, asof: float | None = None) -> LookupResult:
    """只融合段(#444 拆分):吃取数面容器,产出与拆分前 lookup() 逐字节
    相同的 LookupResult。函数体自 context 组装到 return 原样搬自
    lookup();开头把容器别名回局部名,搬来的代码零改动。asof 语义同
    lookup()(None = 墙钟);扫描侧钉同一时刻与查询接口比对(规格 §4.1)。"""
    ip = inp.ip
    addr = inp.addr
    field_values = inp.field_values
    field_extras = inp.field_extras
    observations = inp.observations
    attributes = inp.attributes
    stash = inp.stash
    allowed_sources = inp.allowed_sources

    context = {"ip": ip, "addr": addr,
               "country": field_values.get("country_code", {}),
               "field_extras": field_extras}

    country = _strategies["country_code"].merge(
        field_values.get("country_code", {}), context)
    city = _strategies["city"].merge(
        field_values.get("city", {}), context)
    asn = _strategies["asn"].merge(
        field_values.get("asn", {}), context)

    # as_org 查询期 join(b/asorg-anycast 批,2026-10-10):ASN 键源(caida_asorg)
    # 无 CIDR 面,无法走 per-IP 收集——在 asn 胜者解出后经 org_for_asn 钩子
    # 注入 as_org 值,再走 as_org 策略;allowed_sources(per-key 白名单)照常
    # 过滤,join 不得旁路。钩子源列表预计算(Task 4,grill 候选5)。
    as_org = None
    if asn.value:
        for s, fn in _org_hook_sources():
            if allowed_sources is not None and s.name not in allowed_sources:
                continue
            org = fn(asn.value)
            if org:
                field_values["as_org"][s.name] = org
        if field_values.get("as_org"):
            as_org = _strategies["as_org"].merge(
                field_values["as_org"], context)

    # hosting-ASN join(票 #332,insightflare_asn_blocklist):ASN 键资产源
    # (hosting ASN 集合)无 CIDR 面,无法走 per-IP 收集——在 asn 胜者解出
    # 后经 hosting_for_asn 钩子注入 is_hosting=True 资产陈述(native label
    # = 钩子返回值),随后走 _order_asset_stmts 布尔后验排序;
    # allowed_sources 白名单照常过滤,join 不得旁路(as_org join 同款合同)。
    if asn.value:
        for s, fn in _asset_hook_sources():
            if allowed_sources is not None and s.name not in allowed_sources:
                continue
            label = fn(asn.value)
            if label:
                _stmt = AssetStatement(
                    source=s.name, value=True, native_type=label)
                _stmts = attributes.setdefault("is_hosting", [])
                if not any(x.source == _stmt.source and x.value == _stmt.value
                           and x.native_type == _stmt.native_type
                           for x in _stmts):
                    _stmts.append(_stmt)
        if attributes.get("is_hosting"):
            attributes["is_hosting"] = _order_asset_stmts(
                attributes["is_hosting"])
    as_name = _strategies["as_name"].merge(
        field_values.get("as_name", {}), context)
    ip_range = _strategies["ip_range"].merge(
        field_values.get("ip_range", {}), context)
    # abuse_contact:per-IP 标量,同 country_code 收集路径(无 join 钩子,无特判);
    # 无证人时 None(同 as_org 缺席语义,to_dict 出 null);
    # 有证人走 NamingAuthority 单源 conf=r 公理(rir_abuse,2026-10-18)。
    abuse_contact = None
    if field_values.get("abuse_contact"):
        abuse_contact = _strategies["abuse_contact"].merge(
            field_values["abuse_contact"], context)
    # org_name:同收集路径同门控(rir_abuse 同 dump 扩展,2026-10-18):
    # 无证人 None(to_dict 出 null),有证人 NamingAuthority 单源 conf=r 公理。
    org_name = None
    if field_values.get("org_name"):
        org_name = _strategies["org_name"].merge(
            field_values["org_name"], context)

    is_isp = any(field_values.get("is_isp", {}).values())

    # Group observations by classification_type and assess each group.
    #
    # benign② 良性断言注入(#188,2026-10-24):verdict=="benign" 的观测
    # 不按自身 ctype 独立分组,而是 type-agnostic 注入每个指控组同场 ——
    # 任意指控类型 × 良性断言 = 真对立,由 _assess_classification 既有
    # benign×指控逻辑产 verdict_conflict(spec 2026-09-06 设计的机制面,
    # 本票只接线;固定 ctype(如 other)方案否决:223.5.5.5 的 tweetfeed
    # 指控恰好是 other,但 blacklist 型指控会漏接,任意性不可接受)。
    # 宁少算不变式自动成立:良性证人不在 _ACCUSING → 不投票(组 conf 与
    # 顶层重融合池逐位不变)、corroborated 仅指控源;precedence 恒指控胜
    # (良性不压制指控)。无指控组时良性断言以自身 ctype 成组 = 纯良性面
    # (verdict=benign, conf≈r)——区别于①无证据弃权(顶层恒
    # benign/0);纯良性组不产 STIX Indicator(_stix_export 仅指控章)。
    # 注(#188 评审A P2 缓议):未来第二个良性源异 ctype 时会全部并入首源
    # ctype 组、组标签失真——今日单良性源不可达,扩源时须改分组键。
    benign_obs = [o for o in observations if o.verdict == "benign"]
    groups: dict[str, list] = defaultdict(list)
    for o in observations:
        if o.verdict == "benign":
            continue
        groups[o.classification_type].append(o)
    if benign_obs:
        if groups:
            for grp in groups.values():
                grp.extend(benign_obs)
        else:
            groups[benign_obs[0].classification_type].extend(benign_obs)
    classifications = {
        ctype: _assess_classification(grp, asof=asof)
        for ctype, grp in groups.items()
    }

    # 旁路读出(表驱动,#315):三段读出收编为逐项 resolve,赋给同名
    # LookupResult 字段;读出语义逐字保留在各表项 resolve 内(city =
    # 融合后的 city MergedField,仅别名/坐标两项用到)。
    bypass_values = {spec.key: spec.resolve(stash[spec.key], city)
                     for spec in _BYPASS_SPECS}

    return LookupResult(
        ip=ip,
        country=country,
        city=city,
        city_zh=bypass_values["city_zh"],
        location=bypass_values["location"],
        asn=asn,
        as_name=as_name,
        as_org=as_org,
        abuse_contact=abuse_contact,
        org_name=org_name,
        ip_range=ip_range,
        is_isp=is_isp,
        registration=bypass_values["registration"],
        classifications=classifications,
        attributes=dict(attributes),
        asof=asof,
    )


def fuse_items(ip: str, items, *,
               asof: float | None = None) -> LookupResult:
    """扫描入口(#444 拆分,规格 §4.2):items 是 (source, raw) 的序列,
    按序列顺序 ingest 后融合。守卫与 lookup() 的地址守卫相同(解析错 →
    _error_result;v6 非全球或组播、v4 保留地址 → _reserved_result),
    但不走 db_loaded() 门——扫描自己开只读句柄,不依赖 load_db()
    (规格 §3 末:导出器数据卷只读挂载,cleanup_stale 面不可用)。
    排序段与 collect 尾同款:融合前 asset 陈述必须排好序,否则 to_dict
    与查询接口不逐字节相等。"""
    try:
        addr = ipaddress.ip_address(ip)
    except (ipaddress.AddressValueError, ValueError):
        return _error_result(ip)
    if addr.version == 6:
        if not addr.is_global or addr.is_multicast:
            return _reserved_result(ip)
    elif is_reserved_addr(addr):
        return _reserved_result(ip)
    inp = new_input(ip, addr)
    for source, raw in items:
        if not raw:
            continue
        ingest(inp, source, raw)
    for akey in list(inp.attributes.keys()):
        inp.attributes[akey] = _order_asset_stmts(inp.attributes[akey])
    return fuse(inp, asof=asof)


def lookup(ip: str, allowed_sources: frozenset[str] | None = None, *,
          asof: float | None = None) -> LookupResult:
    """Look up an IP address and return a typed LookupResult.

    allowed_sources 非 None 时仅聚合该集合内的源(per-key 集合,Task 2)。
    asof(F2/S37 时钟锚,仅限关键字):epoch 秒,非空时证据衰减按锚刻
    而非墙钟(eval 月度读数可复现);None 默认 = 墙钟,现网行为逐位不变。

    #444 拆分(规格 §4.1):本函数 = 守卫(库加载门/地址解析/保留地址
    短路)→ collect 逐源取数 → fuse 只融合。对外形状与拆分前逐字节
    不变,门 = backend/scripts/bench_lookup.py --compare 零差异。
    """
    if not db_loaded():
        raise RuntimeError("Database not loaded")
    try:
        addr = ipaddress.ip_address(ip)
    except (ipaddress.AddressValueError, ValueError):
        return _error_result(ip)
    if addr.version == 6:
        # v6 bogon 纯 stdlib(spec 2026-08-23 §2 Q6):IANA 特殊用途表驱动,与 v4 同构。
        # quirk(spec 2026-08-23 §4.2):v4-mapped(::ffff:x)is_global=True→当公网 v6 查,
        # 各源 miss 显示 clean;6to4(2002::/16)is_global=False→reserved。
        if not addr.is_global or addr.is_multicast:
            return _reserved_result(ip)
    elif is_reserved_addr(addr):
        return _reserved_result(ip)

    return fuse(collect(ip, addr, allowed_sources=allowed_sources),
                asof=asof)


def _error_result(ip: str) -> LookupResult:
    return LookupResult(
        ip=ip,
        country=MergedField("N/A", 0, "voting", []),
        city=MergedField("N/A", 0, "voting", []),
        asn=MergedField(0, 0, "voting", []),
        as_name=MergedField("N/A", 0, "voting", []),
        ip_range=MergedField("N/A", 0, "voting", []),
        is_isp=False,
        registration=None,
        classifications={},
        attributes={},
        error="invalid IP format",
    )


def _reserved_result(ip: str) -> LookupResult:
    return LookupResult(
        ip=ip,
        country=MergedField("N/A", 0, "voting", []),
        city=MergedField("N/A", 0, "voting", []),
        asn=MergedField(0, 0, "voting", []),
        as_name=MergedField("N/A", 0, "voting", []),
        ip_range=MergedField("N/A", 0, "voting", []),
        is_isp=False,
        classifications={},
        attributes={},
        is_reserved=True,
    )


def get_status(allowed: frozenset[str] | None = None) -> dict:
    enabled = [s for s in enabled_sources()
               if allowed is None or s.name in allowed]
    healths = [s.health() for s in enabled]
    mtimes = [h.last_updated for h in healths if h.last_updated]
    last_updated = max(mtimes) if mtimes else "N/A"
    total_count = sum(h.record_count for h in healths)
    scalar_total = sum(h.record_count for h in healths if _category(h.name) == "geo_asn")
    threat_total = sum(h.record_count for h in healths if _category(h.name) == "threat")
    asset_total = sum(h.record_count for h in healths if _category(h.name) == "asset")
    return {
        "last_updated": last_updated,
        "total_records": total_count,
        "scalar_records": scalar_total,
        "threat_records": threat_total,
        "asset_records": asset_total,
        "is_stale": any(h.is_stale for h in healths),
        "covered_v6_nets": sum(h.covered_v6_nets for h in healths),
    }


# ── 源名册(加源流程强制对照,dataplane 前例 2026-09-05)──
# 发现/新增源之前必须粘贴本输出做候选域名对照:同名出版方的信号被当成
# 新源调研了一整轮(telnetlogin 在库却当新发现)。固定格式,不允许临时
# 脚本自选列——那正是选择偏差的入口。

def roster() -> list[str]:
    """全源名册,每源一行:name | category | download_host | fields [| 子列表]。

    子列表 = 多文件源的 SIGNALS/_LISTS/_LIST_SPEC 键(如 dataplane 的
    telnetlogin、blocklist_de 的 ssh)——候选信号必须先在这里对过。
    """
    lines = []
    from urllib.parse import urlparse
    for s in _sources:
        subs: list[str] = []
        for attr in ("SIGNALS", "_LISTS", "_LIST_SPEC"):
            v = getattr(s, attr, None)
            if isinstance(v, (dict, list, frozenset, set)):
                subs.extend(sorted(v))
        host = getattr(s, "download_host", None)
        if not host:
            host = (urlparse(getattr(s, "url", "") or "").hostname
                    or "-")
        parts = [s.name, s.category, host or "-",
                 ",".join(getattr(s, "fields", ())) or "-"]
        if subs:
            parts.append(",".join(subs))
        lines.append(" | ".join(parts))
    return lines


if __name__ == "__main__":
    print("\n".join(roster()))


