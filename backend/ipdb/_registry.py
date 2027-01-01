"""Source registry — composition root for sources, strategies, public API.

#556 9b:运行时状态(源表/禁用集/私源名单/策略表/派生槽位/3 把锁/4 只
缓存)搬进可构造的 Registry 实例;模块层缺省实例 default 在 import 末尾
经 build_default_registry() 显式造好,原有模块函数保留同名同签名、一行
转发到 default(生产调用方零改动)。构造函数零副作用:测试自建的
Registry(...) 不发现源、不读盘、不碰 _merge/_logodds 共享表。
"""

import importlib
import ipaddress
import logging
import os
import re
import threading
import time
from contextlib import contextmanager
from collections import defaultdict
from urllib.parse import urlsplit
from dataclasses import asdict, dataclass
from pathlib import Path
from typing import Any, Callable, NamedTuple

from ipdb._source_state import KEY_TYPES, load_state, save_state
from ._evidence import route_record, SCALAR_SLOTS, ASSET_SLOTS
from ._sources._lmdb import count_path, representative_record
from ._reserved import is_reserved_addr
from . import _logodds as _lo
from . import _paths
from . import _keys           # 只认键型(recognize),#1041 哈希分叉用;_keys 不回 import 本模块
from . import _hash_conclusion  # 哈希结论(#1041);纯函数,不回 import 本模块
from . import _segtable       # a2(#2188)查询接表;_segtable 顶部不回 import 本模块(其 _registry 引用都在函数内惰性)
from . import _keytable       # T27(#2221)键查询接键表;其 _registry 引用(_find_key_source)在函数内惰性
# 热门域判定(#1511 T4)不走顶部 import:ipdb.__init__ 先导 _registry,
# 再导 ipdb._sources.__init__ 会经源模块回撞半初始化的 _registry
# (circular import,首跑实测);打标惰性导入,照 _hashretention 先例。
from ._types import SourceHealth, LookupResult, MergedField, ClassificationAssessment, AssetStatement
from ._merge import (
    FactualVoting,
    LogOddsVoting,
    NamingAuthority,
    RangeSpecificity,
    _to_attributions,
    to_observation,
    _assess_classification,
    # 分组单一真源是 _merge.group_observations(#1041):这里不裸导入了——
    # 模块级 group_observations 是它的下标形派生(A2 证据行出口用),见下文。
    effective_reliability,   # 有效 r 单一解析入口(#317);表本体只经 _merge_mod 填装
)

logger = logging.getLogger(__name__)

# #515 观测入口拒绝的去重旁表(照 _scan 旁表 plens 的「查集合再副作用」写法):
# 带 classification_type + 空裁决(弃权拼写)的记录每源每进程只告警一次。
# 今天弃权源(rir_delegated/cloud_ranges/infra_services 家族)都不带分类类型,
# 永不触发;这是对将来「带类型 + 空裁决」新源的可视化拒收。
_verdictless_warned: set[str] = set()

_retention_unavailable_warned: set[str] = set()
"""已打过「留档不可用」WARNING 的留档根目录(P2-2,评审 2026-12-15):
稳态(首次播种前目录缺、或版本不认)每个落空的哈希查询都命中同一原因,
照 _verdictless_warned 先例每进程同一根目录只打一次,后续查询静默降级
(retention_broken 的本查降级语义不变)。按根目录键控而不是按查询键:
键集会随查询无界增长,而根目录数天然有界(单数据目录部署 = 每进程一次)。"""

# 查询在飞计数(#2221 T30,design-scale-1000 §7 第 3 条):模块级整数 +
# 锁,两个查询入口(lookup_with_input / lookup_key_with_input)整段
# try/finally 加一减一,给保温轮(T31)逐文件让路当读数。放模块级不放
# Registry 实例:保温轮拿到的是模块,不是实例;批池 worker 是 spawn 子进程
# (_batch_pool 用 multiprocessing.get_context("spawn")),不在本进程计数内
# (任务书 §8 口径 2)。
_in_flight_lock = threading.Lock()
_in_flight = 0


def queries_in_flight() -> int:
    """本进程此刻两个查询入口里的调用数(在飞查询)。

    早退(保留地址 / 解析失败)也算一次;批池 worker 是独立进程,不在
    内。给 T31 保温轮让路用,不改任何查询返回值。"""
    with _in_flight_lock:
        return _in_flight


@contextmanager
def _count_query():
    """入口整段包裹:进入加一、finally 减一(异常路径也减,任务书 §4)。"""
    global _in_flight
    with _in_flight_lock:
        _in_flight += 1
    try:
        yield
    finally:
        with _in_flight_lock:
            _in_flight -= 1


# 路径解析(data_dir/source_state/兄弟 db)唯一真源 = _paths(#406 折并):
# 本模块在导入期对源发现/禁用态取一次快照(与折并前的落地时机相同,
# 9b 起该快照发生在 build_default_registry() 里,时机不变),
# 其余调用点经 _paths 惰性解析(测试 monkeypatch env 免 reload)。


def _load_private_names() -> frozenset[str]:
    raw = os.environ.get("IP_RADAR_PRIVATE_SOURCES", "")
    return frozenset(s.strip() for s in raw.split(",") if s.strip())


def _private_names_with_data_decls(base, sources) -> frozenset[str]:
    """#1795 评审 P1-5:私源并集的单一公式——env 私源 ∪ 数据目录声明
    源(rulings Q4)。build_default_registry 与测试调同一个,公式不抄两份。"""
    return frozenset(base) | {s.name for s in sources
                              if getattr(s, "declared_in", None) == "data"}


def _discover_sources(data_dir: Path) -> list:
    """Auto-discover source classes in _sources/ directory, plus data-dir
    .py sources (#1797 T4a-2) and declaration files (#1795).

    Repo modules and data-dir .py modules go through ONE counting loop
    (class filter, instantiation, metadata gate all live here); classes
    with name+fields attributes are instantiated with data_dir.
    """
    from ._declarations import (data_python_modules, record_data_error,
                                scan_data_sources, _data_source_classes)
    from ._validate import validate_source, metadata_problems
    sources = []
    sources_dir = Path(__file__).parent / "_sources"
    repo_mods = []
    for module_path in sorted(sources_dir.glob("*.py")):
        stem = module_path.stem
        if stem.startswith("_"):
            continue
        repo_mods.append(importlib.import_module(
            f"._sources.{stem}", "ipdb"))

    # 类筛选共用 _declarations._data_source_classes(P2-10,
    # review-1797-t4a-2:三份同形拷贝收成一份,口径不再各写各的)。
    repo_names = {c.name for m in repo_mods
                  for c in _data_source_classes(m)}
    # 数据目录 .py 源(T4a-2):加载与打标记在 data_python_modules;
    # 返回的错误/跳过清单不在这里记——scan_data_sources 开头会清错误
    # 清单,加载期错误随 python_modules 传给它记,循环期攒的错误在它
    # 返回后补记(评审要点 4:.py 错误不得被 YAML 那段冲掉)。
    py_mods, py_errs, py_skips = data_python_modules(data_dir, repo_names)
    # P2-1(#1797 评审):跳过的(演示模式/开关关闭)逐条打 warning,与
    # YAML 记错跳过同律——运营从启动日志直接看见为什么源没加载。
    for skip in py_skips:
        logger.warning("data .py source skipped %s: %s",
                       skip["file"], skip["reason"])
    py_errs_late: list[dict] = []
    # 唯一一个清点循环:仓内模块与数据目录 .py 模块同循环,不为 .py
    # 复制一份(T4a-2 评审要点 2)。数据目录侧:实例化失败、元数据
    # 契约不过、名字和已收的重复 → 记进 _declarations 错误清单并跳过;
    # 仓内侧行为不变(契约不过就抛)。
    for mod, is_data in ([(m, False) for m in repo_mods]
                         + [(m, True) for m in py_mods]):
        for obj in _data_source_classes(mod):
            if is_data and getattr(obj, "declared_in", None) != "data":
                # 重名被 data_python_modules 拒打标记 → 不进名单
                # (错误已在它的返回清单里)。
                continue
            try:
                instances = [obj(data_dir=data_dir)]
            except Exception as e:
                if is_data:
                    py_errs_late.append({
                        "file": getattr(obj, "declaration_path", "?"),
                        "line": 1,
                        "reason": f"实例化失败: {type(e).__name__}: {e}"})
                    continue
                logger.warning(
                    f"Failed to instantiate {obj.__name__}: {e}")
                continue
            ok = True
            for inst in instances:
                # 元数据契约违规 = 启动即炸(spec §5.1,SWE-agent 式护栏);
                # 语法类检查(classification/field_map)维持 warning。
                probs = metadata_problems(inst)
                if probs:
                    if is_data:
                        py_errs_late.append({
                            "file": getattr(inst, "declaration_path", "?"),
                            "line": 1,
                            "reason": f"metadata_problems: {probs}"})
                        ok = False
                        break
                    raise RuntimeError(
                        f"元数据契约违规(source {inst.name}): {probs} —— "
                        f"修复源类属性(category/reliability/authoritative_for/"
                        f"url/filename,见 _validate.metadata_problems)")
                for prob in validate_source(inst):
                    logger.warning(f"source {inst.name}: {prob}")
            if not ok:
                continue
            if is_data and obj.name in {s.name for s in sources}:
                py_errs_late.append({
                    "file": getattr(obj, "declaration_path", "?"), "line": 1,
                    "reason": f"源名 {obj.name!r} 与已加载源重名,不进名单"})
                continue
            sources.extend(instances)
    # 声明源(#1795)+ 数据目录 .py 加载期错误(T4a-2)统一经
    # scan_data_sources:仓内 sources.d 失败 → 启动即炸(收集齐再抛);
    # 数据目录 sources.d 失败 → 记错跳过(declaration_errors()),
    # 源 = 私源(build_default_registry 的 private_names 并上)。
    # python_modules 传已加载模块,避免数据目录 .py 在启动路径执行两遍。
    scan = scan_data_sources(
        data_dir, python_modules=(py_mods, py_errs, py_skips))
    # P2-3(#1795 评审):声明实例并进同一条元数据契约门,不另抄一份
    # raise;数据目录侧的元数据问题记进 declaration_errors(),同
    # 「坏文件跳过不拦启动」语义。
    from ._validate import metadata_problems as _metadata_problems
    for inst in scan.instances:
        probs = _metadata_problems(inst)
        if probs:
            if getattr(inst, "declared_in", None) == "repo":
                raise RuntimeError(
                    f"元数据契约违规(source {inst.name}): {probs} —— "
                    f"修复声明文件 {getattr(inst, 'declaration_path', '?')}")
            record_data_error({
                "file": getattr(inst, "declaration_path", "?"), "line": 1,
                "reason": f"metadata_problems: {probs}"})
            continue
        sources.append(inst)
    # 循环期攒下的数据目录 .py 错误最后补记(scan 已记过加载期的)。
    for e in py_errs_late:
        record_data_error(e)
    return sources


def _apply_derived_sources(sources):
    """R1-F1:DERIVED_SOURCES 改由源 class attr 灌装(fill-in-place,
    同 SOURCE_RELIABILITY 模式——_eval/audit.py 值绑定该集合对象身份,
    严禁重新赋值);种子字面量仅为无 registry 导入时的兜底。
    #556 9b:状态进实例,本函数改为收 sources 参数的模块级纯函数;
    唯一调用方 = build_default_registry(测试 test_source_decls 重跑验证
    同步时传 reg.sources())。"""
    # P2-9 残留(review-1797-t4a-3-r2):不整表 clear——并发读者任何
    # 时刻都不该看到空集;先删多余键再 update(与 _refill_map 同口径)。
    names = {s.name for s in sources if getattr(s, "derived", False)}
    _lo.DERIVED_SOURCES.difference_update(
        k for k in set(_lo.DERIVED_SOURCES) - names)
    _lo.DERIVED_SOURCES.update(names)


def _lineage_anchor_table(sources) -> dict[str, tuple[str, ...]]:
    """只算不写(T4a-3):返回转载关系锚表;引用未登记源名时抛
    RuntimeError,不碰任何共享表。约束见 _apply_lineage_anchors 注。"""
    names = {s.name for s in sources}
    anchors: dict[str, tuple[str, ...]] = {}
    for s in sources:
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
    return anchors


def _apply_lineage_anchors(sources):
    """#464(卡2上半):LINEAGE_ANCHORS 改由源 class attr republishes
    灌装(fill-in-place,与 _apply_derived_sources 同一种灌装写法;
    _logodds 处只留空字典占名字——旧字面量种子在任何 import 后不可见,
    评审 A2 已删)。一个转载者可声明多锚(值 = tuple);声明面 = 各源类
    旁注实测同场共现率与口径(2026-11-26 全库扫描,归档 docs/reports/
    2026-11-26-arch-r4-landing/#451-卡2-转载关系/verify/)。锚源名必须是
    已登记源名,拼错/已撤/发现期实例化失败(发现期只告警跳过,见本文件
    _discover_sources)都启动即炸(元数据契约同款 fail-loud:
    _validate.metadata_problems 先例;宁少算的反面是不许静默漏)。
    #556 9b:状态进实例,本函数改为收 sources 参数的模块级纯函数。
    T4a-3:计算半边拆到 _lineage_anchor_table(运行期重扫先算后写);
    本函数仍是先算后清后灌,失败路径不动表(既有断言)。"""
    anchors = _lineage_anchor_table(sources)   # 会抛,抛了表不动
    _lo.LINEAGE_ANCHORS.clear()
    _lo.LINEAGE_ANCHORS.update(anchors)


def _publisher_table(sources) -> dict[str, str]:
    """只算不写(T4a-3):返回发布者表;声明违规抛 RuntimeError,不碰
    任何共享表。声明面约束(#1059)见 _apply_publishers 注。"""
    table: dict[str, str] = {}
    for s in sources:
        # 只把「没写」(空串)落回源名;()、0、None 这类假值是写岔了,要炸
        # (评审 P2-3:`or s.name` 会把它们静默放行,`publisher = ()` 是现成的笔误形状)。
        declared = getattr(s, "publisher", "")
        if declared == "":
            declared = s.name
        if (not isinstance(declared, str) or not declared
                or declared != declared.strip()):
            raise RuntimeError(
                f"发布者声明违规(source {s.name}): publisher 要写成不带"
                f"首尾空白的非空字符串,拿到 {declared!r}")
        table[s.name] = declared
    users: dict[str, list[str]] = {}
    for name, pub in table.items():
        users.setdefault(pub, []).append(name)
    for pub, names in sorted(users.items()):
        if len(names) == 1 and pub != names[0]:
            raise RuntimeError(
                f"发布者声明违规(source {names[0]}): publisher {pub!r} "
                f"只有它自己在用——同属一家的另一个源没写或写岔了;"
                f"声明面见 _sources/_base.SourceBase.publisher")
    return table


def _apply_publishers(sources):
    """#1059:SOURCE_PUBLISHERS 由源 class attr publisher 灌装(fill-in-place,
    同 _apply_lineage_anchors)。每个已登记源都有一项:声明了用声明,没
    声明用源名。写法错启动即炸(元数据契约同款 fail-loud;宁少算的反面
    是不许静默漏):①非字符串 / 空 / 带首尾空白;②与源名不同的值只有
    它自己一个源在用——同属一家的另一家没写或写岔了,这条声明不起任何
    作用。不设运营方名单(中央抄一份会漂,同 DERIVED_SOURCES 的理由)。
    失败路径不动表。T4a-3:计算半边拆到 _publisher_table(先算后清后
    灌,失败路径不动表)。"""
    publishers = _publisher_table(sources)   # 会抛,抛了表不动
    _lo.SOURCE_PUBLISHERS.clear()
    _lo.SOURCE_PUBLISHERS.update(publishers)


def _calibrated_overrides(path=None) -> dict[str, float]:
    """只读文件只算值(T4a-3):返回校准覆盖字典(default 域,1.0 钳
    0.98);含非源名条目——启动路径今天就这样写进可靠度表,重算保持
    同一行为(哲学:保留的行为不顺手修)。文件缺/坏 → 空表。"""
    import json as _json
    p = Path(path) if path else (_paths.data_dir() / "_calibrated.json")
    out: dict[str, float] = {}
    if not p.exists():
        return out
    try:
        data = _json.loads(p.read_text())
    except ValueError:
        logger.warning(f"malformed {p.name}, ignored")
        return out
    for src, domains in data.items():
        r = domains.get("default") if isinstance(domains, dict) else None
        # 信任边界:仅接受 (0,1] 的有限数值(1.0 钳到 0.98 与 logit 钳一致);
        # 越界/非法(含 NaN/Inf/bool)跳过并告警,绝不写入、绝不抛出。
        if isinstance(r, bool) or not isinstance(r, (int, float)) or not (0 < r <= 1):
            if r is not None:
                logger.warning(f"calibrated {src}.default={r!r} out of (0,1], skipped")
            continue
        out[src] = min(float(r), 0.98)
    return out


def _apply_calibrated(path=None):
    """校准覆盖(spec 2026-08-29 §8):data/_calibrated.json 的 default 域
    覆盖 class attr 先验;其余域(country/asset key/classification type)
    为 Phase-2 Dawid-Skene 校准预留,本期不消费。T4a-3:读取半边拆到
    _calibrated_overrides。"""
    for src, value in _calibrated_overrides(path).items():
        _merge_mod.SOURCE_RELIABILITY[src] = value


def _refill_derived_tables(sources):
    """按源名单重算七张派生表(T4a-3):启动(build_default_registry)
    与运行期重新扫描共用这一个函数,公式不抄两份。顺序固定:先算会抛
    的两张表(转载关系、发布者——任何一道抛错,下面的表一个都不写,
    运行期扫描据此整批不生效);都过了再依次写分类表、可靠度表(基础值
    先并上校准覆盖得到完整字典再 clear+update,灌完即含校准叠加,与
    启动的「先灌基础值再叠加」终态相同)、派生源表、转载表、发布者表、
    权威字段表。全部 fill-in-place,对象身份不变(_eval/audit.py 值
    绑定,严禁重新赋值)。"""
    anchors = _lineage_anchor_table(sources)   # 先算,会抛
    publishers = _publisher_table(sources)     # 先算,会抛
    # 校准文件也先读(P2-3,review-1797-t4a-3):读盘会抛 OSError,
    # 提到最前保证「任何一道会抛的都过了才写表」。
    overrides = _calibrated_overrides()

    def _refill_map(table, new):
        # 运行期重算有并发读者,不整表 clear(P2-9,review-1797-t4a-3):
        # 先删多余键再 update,任何时刻表都非空,只是新旧混见(与 Q14
        # 接受的「前后半批名单不同」同级);启动期空表直灌,行为不变。
        for k in [k for k in table if k not in new]:
            del table[k]
        table.update(new)

    _refill_map(SOURCE_CATEGORIES,
                {s.name: s.category for s in sources})
    reliability = {s.name: s.reliability for s in sources}
    reliability.update(overrides)
    _refill_map(_merge_mod.SOURCE_RELIABILITY, reliability)
    _apply_derived_sources(sources)
    _refill_map(_lo.LINEAGE_ANCHORS, anchors)
    _refill_map(_lo.SOURCE_PUBLISHERS, publishers)
    inv: dict[str, list[str]] = {}
    for s in sources:
        for f in (s.authoritative_for or ()):
            inv.setdefault(f, []).append(s.name)
    _refill_map(_merge_mod.AUTHORITATIVE_SOURCES, inv)


# --- Strategy map (scalar fields only; threats use _assess_boolean) ---

def _default_strategies() -> dict:
    """缺省融合策略表工厂(#556 9b):每次调用新建 8 个策略对象。
    _merge 四个策略类只在 __init__ 存配置属性(field/default/
    context_fields,2026-11-29 逐一核过),无运行期可变状态;新建而非
    共用同一张表,是为了实例之间不共享策略对象。"""
    return {
        "country_code": LogOddsVoting(default="N/A"),
        "asn": LogOddsVoting(default=0),
        "as_name": NamingAuthority(),
        "as_org": NamingAuthority(field="as_org"),   # 单证人 conf=r 公理(b/asorg-anycast 2026-10-10)
        "abuse_contact": NamingAuthority(
            field="abuse_contact",   # 同公理;类 3 滥用联系(rir_abuse,2026-10-18)
            # 下挂行白名单(abuse-context 批,2026-10-18):登记声明透传不进
            # conf;mnt_by 留 evidence extra(存储/证据层),不进融合下挂行
            # descr 加入(详情增量 1,2026-12-06,brief-t1):网段注册描述,
            # 与 contact_name/notify 同类登记声明
            context_fields=("contact_name", "notify", "descr",
                            "created", "last_modified")),
        "org_name": NamingAuthority(field="org_name"),   # 同公理;注册组织名(rir_abuse 2026-10-18;rir_org 第二证人 #949 票 2,0.85 平局按源名 rir_abuse 胜——现有显示零变化)
        "ip_range": RangeSpecificity(),
        "city": FactualVoting(default="N/A"),   # 保留(spec §4:品质阶梯语义)
    }


_LOOKUP_SLOTS = SCALAR_SLOTS | {"is_isp"}

# ── 元数据唯一真相(spec 2026-08-28 §5.1):源 class attr。──
# SOURCE_CATEGORIES 空表在此声明、由 build_default_registry() 灌装
# (#556 9b:fill-in-place,对象身份不变,严禁重新赋值——
# _eval/__main__.py:363 按值取该表,重灌不切断绑定)。
SOURCE_CATEGORIES: dict[str, str] = {}

import ipdb._merge as _merge_mod


# ── 不读实例状态的模块级纯函数(函数体与 9a 逐字相同)──────────


def discover_sources(data_dir: Path) -> list:
    """按 data_dir 跑源发现(公开委托;生产只在 import 期调一次,#555)。"""
    return _discover_sources(data_dir)


def _category(name: str) -> str:
    return SOURCE_CATEGORIES.get(name, "other")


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


def keys_rebuild_reason(source) -> str | None:
    """Per-source key-store lag signal (#989, B2c): "missing_ptr" when the
    key-store pointer file (<raw>.strkeys.lmdb.ptr) is absent, "stale_ptr"
    when its mtime is older than the raw file, "stale_rev" (ADR 0031)
    when the key-store's own code-revision stamp (<base>.rev, written by
    StagedKeys.commit between .count and .ptr) is missing or not equal to
    KEYS_FORMAT_REV — existing stores without a stamp rebuild once on
    first startup after deploy — else None.

    只读判定,与 IP 族的 _needs_rebuild_of 并行不改它(mtime 比较与
    needs_convert 的 ptr 腿同口径)。三道防线沿用:不带证据索引的源(has_keys
    缺省 False)、无 LMDB 源(lmdb_backed=False,防幻影重抓)、属性缺失
    或原始文件不存在(OSError)一律 None。半截暂存目录
    (<base>.<epoch>.new.<pid>)不算信号——下次重建入口的 cleanup_stale
    会清,这里绝不扫它。"""
    if not getattr(source, "has_keys", False):
        return None
    if not getattr(source, "lmdb_backed", True):
        return None
    raw_path = getattr(source, "_path", None)
    data_dir = getattr(source, "_data_dir", None)
    filename = getattr(source, "filename", None)
    if not raw_path or not data_dir or not filename:
        return None
    raw = Path(raw_path)
    try:
        raw_mtime = raw.stat().st_mtime
    except OSError:
        return None
    # 惰性导入防环:_registry ← _strkeys/_lmdb 只在调用期需要。
    from ._sources._lmdb import ptr_path
    from ._strkeys import keys_base
    ptr = ptr_path(keys_base(source))
    try:
        ptr_mtime = ptr.stat().st_mtime
    except FileNotFoundError:
        return "missing_ptr"
    except OSError:
        return None
    if ptr_mtime < raw_mtime:
        return "stale_ptr"
    # 第三腿(ADR 0031):键库自己的代码代戳。存量库没有 .rev(读出
    # None)或代号不等于现行 KEYS_FORMAT_REV → 下次启动排一次后台重建。
    from ._strkeys import KEYS_FORMAT_REV, read_keys_rev
    if read_keys_rev(keys_base(source)) != KEYS_FORMAT_REV:
        return "stale_rev"
    return None


def keys_need_rebuild_of(source) -> bool:
    """布尔包装(keys_rebuild_reason != None),给调度器/暖启动当判定位。"""
    return keys_rebuild_reason(source) is not None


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
    # 实例的 _ctx_slots 槽收集(引用不拷贝,热路径成本 = 一次集合交)
    field_extras: dict[str, dict[str, dict]]
    observations: list
    attributes: dict[str, list]
    # 旁路 stash(#315):{旁路key: {源名: 值}},插入序保留;替代原三个
    # 局部 dict(city_zh_map/geolite_extras/rir_extras),每查一次分配
    stash: dict[str, dict]


# ── #1511 T4 查询期打标(设计稿 §2.4 / §2.7)──────────────────────────
# 指控型源命中热门域(甲/丙)不拒收,查询时补一条「公共服务主机」陈述;
# 评分不动(与 #1490「CDN 可以走攻击流量,指控照算」同口径),打标在
# 查询期算、不在载入期存,存量源零重建,开关 IP_RADAR_POPULAR_HOST_POLICY
# 即时生效。陈述走 attributes 通道(纯陈述,不进威胁判定面);字段名
# popular_host 与陈述 source「popular-host」沿用 T2/T3 原因串词根
# (popular-host: / popular-vendor-subdomain:),待命名裁决(#1511 §6.9)。
_POPULAR_HOST_ATTR = "popular_host"

# 评审 1540 P3-1:fail-open WARNING 每进程只打一次(照
# _retention_unavailable_warned 先例;判定持续抛错时每个域名查询一条
# WARNING 会刷爆健康轮的 warning 计数)。
_popular_host_statement_warned = False


def _popular_host_statement(key: str, key_info, res, inp) -> None:
    """域名 / 网址键命中热门域 → 往 res.attributes 补一条陈述(IP 键与
    哈希键不调:哈希在 lookup_key_with_input 更早分叉,本函数只被非哈希
    键路径调到;key_info=None(认不出的串)同样跳过)。零证据不打标
    (评审 1540 P1-1,项目哲学 2「无证据即无话」:判据与 routers/query.py 的
    _result_has_evidence 同源——本查没有证据行时,说明句「它出现在
    情报里」就是假话,CSV 也会带非空 threat_tags + 空 verdict):
    inp.observations 为空直接 return。失败 fail-open:判定抛错 → 不打
    标、WARNING 每进程只打一条(设计稿硬约束 ③ + 评审 1540 P3-1)。"""
    global _popular_host_statement_warned
    try:
        if key_info is None or key_info.type not in ("domain", "url"):
            return
        if not inp.observations:
            return
        from ._sources import _popular_hosts   # 惰性:见模块顶部 import 处注
        # URL 键取主机:键已是 normalize_url 规范形,hostname 已小写、
        # IPv6 不带方括号——popular_host_reason 内部再做一遍归一,不依赖
        # 这里的写法。
        host = urlsplit(key).hostname if key_info.type == "url" else key
        reason = _popular_hosts.popular_host_reason(host)
        if reason is None:
            return
        # 评审 1540 P3-2:甲 / 丙悬停可分辨——native_type 放原因串前缀
        # (popular-host / popular-vendor-subdomain),CSV 仍读 value,
        # 前端 assetChips 的 `· {native_type}` 细节尾注原样显示。
        res.attributes[_POPULAR_HOST_ATTR] = [AssetStatement(
            source="popular-host", value=reason,
            native_type=reason.split(":", 1)[0])]
    except Exception as e:   # fail-open:打标永不打断查询
        if not _popular_host_statement_warned:
            _popular_host_statement_warned = True
            logger.warning(f"popular host tagging failed for {key}: "
                           f"{type(e).__name__}: {e}")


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

def expand_payloads(records: list) -> list:
    """记录列表 → 证据 dict 平铺列表。载荷两态:证据 dict,或多证据源
    (CsvSource 同 CIDR 合并键)的证据 dict 列表;#575 步 2 起 source.query
    返回的是记录列表(每元素 = 一个载荷),展开后与旧格式「载荷直接就是
    证据列表」的 ingest 输入逐字同形。
    #654 起公开(原名 _expand_payloads):评测 other% 的类型分布
    (_eval/metrics.compute_other_distribution)与查询接口吃的是同一批
    载荷形状,平铺只此一份,评测侧改调这里不再自抄循环。"""
    out: list = []
    for rec in records:
        if isinstance(rec, list):
            out.extend(rec)
        else:
            out.append(rec)
    return out



Group = tuple[str, tuple[int, ...]]
"""一个分类组:(分类类型, 组内证据行在 observations 里的下标,升序)。
A2 证据行出口(任务书 §4.1,#1024):fuse 内部分组那一段抽成纯函数,
fuse / lookup_with_input / lookup_key_with_input 三处共用这一份规则,
导出面不再复算一遍。"""


def group_observations(observations) -> list[Group]:
    """证据行出口用的下标形分组(A2,设计 6.10):规则只有一份 ——
    _merge.group_observations(#1041 起的单一真源,良性观测并进每个指控组、
    没有指控组时自成一组);这里只把「分类类型 → 观测对象列表」换成
    「分类类型 → 下标元组」,好拿行去 observations 里取证据。返回顺序 =
    各组首次出现的顺序;组内下标升序,良性观测排在本组非良性观测之后
    (与 _merge 那份的列表顺序逐项对应)。同一实例在 observations 里出现
    两次按第一次出现的下标算(正常调用方不会这样传)。"""
    first_index: dict[int, int] = {}
    for i, o in enumerate(observations):
        first_index.setdefault(id(o), i)
    return [(ctype, tuple(first_index[id(o)] for o in grp))
            for ctype, grp in
            _merge_mod.group_observations(observations).items()]


class KeyTypeDisabled(Exception):
    """按类型总开关关掉了该键类型(#1371 decisions.md D8):带 key_type
    属性(路由层转成 403 key_type_disabled 信封,detail 带 {"key_type":
    ...} 供前端横幅翻类型名)。单查五路由在 recognize 之后路由层判,本
    异常是 Registry 直调方的拦截面(enforce_key_types=False 时跳过)。"""

    def __init__(self, key_type: str):
        super().__init__(key_type)
        self.key_type = key_type


class LicenseDisabledError(ValueError):
    """许可停用·代码钉死源被尝试启用(#1747 评审 P1-2)。继承 ValueError
    (老调用方 except ValueError 的语义不变),路由层单独捕获换语义错误码
    (ErrorCode.source_license_disabled,403 + 原因文案)。"""


class Registry:
    """注册表实例(#556 9b):源表/禁用集/私源名单/策略表 + 锁与缓存。

    构造零副作用:不发现源、不读禁用文件、不读环境变量、不碰
    _merge/_logodds 的 import 期共享表——那些只属于模块级工厂
    build_default_registry()。构造出来的实例只对直接调它方法的代码
    可见;经 HTTP 路由、批查询池、ipdb.lookup 走的代码看的是模块层
    缺省实例 default。要让那些路径看到你的实例,得
    monkeypatch.setattr(ipdb._registry, "default", inst);换了 default
    之后 manager/valve/SOURCE_CATEGORIES 仍是 import 期那套——与
    install_sources 换表的既有语义一致,不多不少。

    state_path/enqueue 是 set_source_enabled 两个副作用(落盘/入队)的
    注入口:None 时回落到生产行为(_paths.source_state_path() 惰性解析、
    模块级 manager.enqueue_one);测试实例传自己的以隔离副作用。

    「没初始化就读」不是一种状态:Registry() 构造出来就是空表,lookup
    走 db_loaded() → False → 抛 Database not loaded(现成 fail-closed),
    不做惰性初始化。
    """

    def __init__(self, sources=(), disabled=frozenset(),
                 private_names=frozenset(), strategies=None,
                 state_path=None, enqueue=None,
                 key_types_enabled=None, pinned_disabled=frozenset()):
        self._sources = list(sources)
        self._disabled = frozenset(disabled)
        # 许可停用·代码钉死(#1747):运行期禁止启用的源名;落盘禁用集剔除
        # 本表成员(可逆性:豁免 = 摘常量,状态文件不残留)。测试自建实例
        # 缺省空表 = 零行为变化。
        self._PINNED_DISABLED = frozenset(pinned_disabled)
        # 按类型总开关(#1371,decisions.md D4/D8):None = 全开(状态文件
        # 块缺失同语义);dict 缺某类型键 = 该类型开。内存态是查询拦截的
        # 唯一真源(单查路由与批量展开都在父进程,拨动即生效;池 worker
        # 不重复判,见 _stream._lookup_key_chunk 的 enforce_key_types=False)。
        self._key_types_enabled = (
            {t: bool(key_types_enabled.get(t, True)) for t in KEY_TYPES}
            if key_types_enabled is not None
            else {t: True for t in KEY_TYPES})
        self._PRIVATE = frozenset(private_names)
        self._strategies = (_default_strategies()
                            if strategies is None else strategies)
        # 登记声明下挂行槽位(abuse-context 批,2026-10-18):仅带
        # context_fields 的策略需要证人 extra 透传;预计算避免热路径逐槽
        # getattr。swap_strategies 时重算(9a 评审 S2 的坑,9b 填)。
        self._ctx_slots = frozenset(
            f for f, s in self._strategies.items()
            if getattr(s, "context_fields", ()))
        self._state_lock = threading.Lock()
        self._update_locks: dict[str, threading.Lock] = {}
        self._update_locks_guard = threading.Lock()
        # Cache of lookup()'s "is DB loaded" guard, keyed by the identities of
        # _sources and _disabled. The guard (any enabled source has a loaded
        # reader) is stable across lookups and only changes when the source set
        # or enabled-state changes, so caching avoids re-stat'ing source files
        # on every lookup (health() does self._path.stat() — up to 16 stats for
        # multi-file sources like cn_isp).
        # PR-2 #111 终审 P2-3:键存强引用并以 is 比对,非 id()——旧对象被替换
        # 回收后地址可复用,id 相等误中 stale True(同款修见 _enabled_cache/
        # _org_hooks_cache)。
        self._loaded_cache: dict = {"entry": None}
        self._enabled_cache: dict = {"entry": None}
        self._org_hooks_cache: dict = {"entry": None}
        self._asset_hooks_cache: dict = {"entry": None}
        self._service_hooks_cache: dict = {"entry": None}
        self._state_path = state_path
        self._enqueue = enqueue
        # 实例内版本号:写门每失效一次加一(_batch_pool._fp_cache 的
        # 指纹键配料,#556 提交 2;只比版本号会撞「换 default 后碰巧
        # 同号」,那边键 = 实例身份 + 版本号)。
        self._version = 0

    # ── 9a 的公开读写入口(签名不变,状态改读实例)──────────

    def sources(self) -> tuple:
        """读源实例表。返回副本(tuple):改它不影响注册表(#556 提交 2,
        堵 9a 评审 S1 的「读门交活对象、reg.sources().append(x) 绕门」洞);
        成员判定另见 enabled_sources()。"""
        return tuple(self._sources)

    def disabled_names(self) -> frozenset[str]:
        """读禁用表(活对象;成员判定另见 is_enabled)。"""
        return self._disabled

    def strategies(self) -> dict:
        """读融合策略表(活对象;键 = 标量槽位)。"""
        return self._strategies

    def install_sources(self, sources: list) -> None:
        """整表替换源实例表并失效全部身份键控缓存(正门写,#555;
        #556 9b 起状态在实例上)。生产路径不经此门(源表只在 import 期
        发现);测试与工具用。"""
        self._sources = sources
        self._invalidate_caches()

    def set_disabled(self, names) -> None:
        """设禁用集(整表替换语义,同 set_source_enabled 的重绑写法)并失效
        缓存。测试口径不落盘;要落盘走 set_source_enabled(#555 评审 S2:
        原 persist 参数无人传过,删)。与 set_source_enabled 的三个差别:
        不校验源名、不入队重建、重绑在 _state_lock 外。"""
        self._disabled = frozenset(names)
        self._invalidate_caches()

    def set_private_names(self, names) -> None:
        """设私源名单(整表替换;#556 9b 起顺带失效缓存,写门口径一致)。"""
        self._PRIVATE = frozenset(names)
        self._invalidate_caches()

    def apply_data_sources(self, new_data: list,
                           dropped: set[str]) -> dict:
        """运行期切换数据目录源名单(T4a-3):换源表 + 清禁用残留 +
        换私源名单,一次调用完成整次切换的注册表半边(派生表由调用方
        先经 _refill_derived_tables 重算,池由接口层 recycle_pools)。
        dropped = 这次从注册表消失的名字(removed / superseded):从
        _disabled 里拿掉并落盘(拿 _state_lock,写法照 set_source_enabled,
        落盘剔除 _PINNED_DISABLED)——否则同名源以后重新加进来会被静默
        禁用。enabled/disabled 状态对 updated 源保留:_disabled 不碰。
        私源名单 = env 私源 ∪ new_data 全部名字(#1795 单一公式)。
        运行期加进来的源一律是私源:private_source_names() 含它、
        resolve_allowed(None) 不含它。返回 dropped_disabled 清单。"""
        cleared: list[str] = []
        with self._state_lock:
            cleared = sorted(n for n in dropped if n in self._disabled)
            if cleared:
                prev_disabled = self._disabled
                self._disabled = self._disabled - set(cleared)
                try:
                    save_state(self._state_path if self._state_path is not None
                               else _paths.source_state_path(),
                               disabled=set(self._disabled) - self._PINNED_DISABLED,
                               key_types=self._key_types_enabled)
                except BaseException:
                    # P2-4 残留二(review-1797-t4a-3-r2):落盘失败回滚内存
                    # 禁用集——否则源在内存里变成启用而状态文件仍是禁用。
                    self._disabled = prev_disabled
                    raise
        # 整表替换(install_sources 同款写门):非数据目录旧源原样保留,
        # 数据目录半边换成新名单(unchanged 的旧对象由调用方续用)。
        # 私源名单先换、源表后换(P2-4,review-1797-t4a-3):反过来
        # 先换源表会让新私源有一瞬出现在 resolve_allowed(None) 里
        # (碰私源保密);私源集先多出几个名字无害。
        self.set_private_names(_private_names_with_data_decls(
            _load_private_names(), new_data))
        self._sources = ([s for s in self._sources
                          if getattr(s, "declared_in", None) != "data"]
                         + list(new_data))
        # 第 5 节(review-1797-t4a-3-r2):换表后再失效一次。上面
        # set_private_names 已 bump 过 _version,但那在源表替换之前——
        # 换表与失效之间读者可能拿旧版本号配新表算指纹,补一次收窄窗口。
        self._invalidate_caches()
        return {"dropped_disabled": cleared}

    def swap_strategies(self, table: dict) -> None:
        """整表替换融合策略表并重算 _ctx_slots(#556 9b:9a 评审 S2 记的
        「换进带 context_fields 的策略不生效」的坑在此填——派生槽位随表
        重算,证人 extra 透传即时生效),并失效全部身份键控缓存。"""
        self._strategies = table
        self._ctx_slots = frozenset(
            f for f, s in self._strategies.items()
            if getattr(s, "context_fields", ()))
        self._invalidate_caches()

    def _invalidate_caches(self) -> None:
        """写门共用的缓存失效:四只身份键控缓存全部置空(下次读重算)。
        管两件事(#555 评审 S2):①同一张表对象装回时,身份比对命不中失效,
        只有显式清空才重算;②不让缓存抓着旧表对象的引用(强引用键控下,
        缓存条目会延迟旧对象回收)。末尾 _version 加一,给
        _batch_pool._fp_cache 的指纹键用(#556 提交 2)。"""
        self._enabled_cache["entry"] = None
        self._org_hooks_cache["entry"] = None
        self._asset_hooks_cache["entry"] = None
        self._service_hooks_cache["entry"] = None
        self._loaded_cache["entry"] = None
        self._version += 1

    def version(self) -> int:
        """实例内版本号:每次写门失效加一(#556 提交 2)。消费方 =
        _batch_pool._fp_cache 的指纹键(实例身份 + 版本号,只比版本号会
        在换 default 后碰巧同号);不承诺连续,只承诺写后必变。"""
        return self._version

    # ── 状态读取面(函数体与 9a 的模块函数逐字相同,只加 self.)──

    def private_source_names(self) -> frozenset[str]:
        return frozenset(self._PRIVATE)

    def resolve_allowed(self, requested: list[str] | None) -> frozenset[str]:
        """None → 全部启用源减私源(null 永不含私源,spec 2026-09-21 §4 Q10-A);
        显式 list → 原样(私源=授权动作;disabled 成员由
        lookup 循环自然跳过)。"""
        if requested is None:
            return frozenset(s.name for s in self.enabled_sources()
                             if s.name not in self._PRIVATE)
        return frozenset(requested)

    def known_source_names(self) -> list[str]:
        """admin keys 校验对照:发现序全源名。"""
        return [s.name for s in self._sources]

    def is_enabled(self, name: str) -> bool:
        return name not in self._disabled

    # Task 4(grill 候选5,2026-10-11 剖析):enabled_sources memo——lookup
    # 热路径每查重建 list comprehension ×2 实测 2.73µs×2。失效键持有
    # (_sources, _disabled) 强引用后用 is 比对(非 id():被替换对象因缓存
    # 存活不可能被地址复用,测试换桩零误中;PATCH enable/disable 在
    # set_source_enabled 重新赋值换对象 → 即刻失效)。返回共享 list,
    # 现行调用方全为迭代/推导,只读不得 mutate。
    def enabled_sources(self) -> list:
        entry = self._enabled_cache["entry"]
        if entry is not None and entry[0] is self._sources \
                and entry[1] is self._disabled:
            return entry[2]
        value = [s for s in self._sources if self.is_enabled(s.name)]
        self._enabled_cache["entry"] = (self._sources, self._disabled, value)
        return value

    # Task 4(grill 候选5):as_org join 钩子源预计算——热路径逐源
    # getattr(org_for_asn) 实测 2.33µs×49 源,现役仅 caida_asorg 有钩子;
    # enabled 过滤烘进缓存构造(禁用源不得旁路 join)。键 = (源表, 禁用集)
    # 身份(#556 9b:原键含 enabled_sources 函数本体,为测试桩注入设计;
    # 进实例后绑定方法每次取得都是新对象,is 比对恒失配、缓存等于没有,
    # 该键分量删除——#526 裁决②「只删为测试桩设计的那一半,保留防 id
    # 复用的强引用」。现役测试先经写门改状态再读钩子(写门清缓存),
    # 无 stale 面)。
    def _org_hook_sources(self) -> list:
        entry = self._org_hooks_cache["entry"]
        if (entry is not None and entry[0] is self._sources
                and entry[1] is self._disabled):
            return entry[2]
        value = [
            (s, fn) for s in self.enabled_sources()
            if (fn := getattr(s, "org_for_asn", None)) is not None]
        self._org_hooks_cache["entry"] = (self._sources, self._disabled, value)
        return value

    # hosting-ASN join 钩子源预计算(票 #332,insightflare_asn_blocklist):
    # 与 _org_hook_sources 同款缓存合同(enabled 过滤烘进缓存、键身份失配即
    # 重算;禁用源不得旁路 join)。现役仅 insightflare_asn_blocklist 有钩子。
    # 键口径同上(#556 9b 删函数身份分量,#526 裁决②)。
    def _asset_hook_sources(self) -> list:
        entry = self._asset_hooks_cache["entry"]
        if (entry is not None and entry[0] is self._sources
                and entry[1] is self._disabled):
            return entry[2]
        value = [
            (s, fn) for s in self.enabled_sources()
            if (fn := getattr(s, "hosting_for_asn", None)) is not None]
        self._asset_hooks_cache["entry"] = (self._sources, self._disabled, value)
        return value

    # service-ASN join 钩子源预计算(票 #824,vps_providers):与
    # _asset_hook_sources 同款缓存合同(enabled 过滤烘进缓存、键身份失配即
    # 重算;禁用源不得旁路 join)。现役仅 vps_providers 有钩子。
    # 键口径同上(#556 9b 删函数身份分量,#526 裁决②)。
    def _service_hook_sources(self) -> list:
        entry = self._service_hooks_cache["entry"]
        if (entry is not None and entry[0] is self._sources
                and entry[1] is self._disabled):
            return entry[2]
        value = [
            (s, fn) for s in self.enabled_sources()
            if (fn := getattr(s, "service_for_asn", None)) is not None]
        self._service_hooks_cache["entry"] = (self._sources, self._disabled, value)
        return value

    def db_loaded(self) -> bool:
        """True if any enabled source has a loaded reader.

        Caches only a True result. A False result is never cached, so callers
        that probe pre-ready — db_status()'s warming_up poll, which runs through a
        cold-start build — cannot freeze a False into a later ready-state query.
        Once True it fast-paths until the source set or enabled-state changes
        (then it re-evaluates, and if briefly False it re-evaluates each call
        until loaded again — correct, and negligible cost at the poll cadence).

        Callers: lookup() and deps.require_ready (routers/deps.py; called whenever
        a route depends on it, ready or not), and
        main.db_status() (reached pre-ready to report warming_up — safe because a
        False result is never cached, so pre-ready polls cannot freeze a ready-state
        query).
        """
        entry = self._loaded_cache["entry"]
        if entry is not None and entry[0] is self._sources \
                and entry[1] is self._disabled and entry[2]:
            return True
        value = any(s.health().loaded for s in self.enabled_sources())
        self._loaded_cache["entry"] = (self._sources, self._disabled, value)
        return value

    def source_info(self, source) -> dict:
        health = asdict(source.health())
        # Task 5:实测节奏并入 health 输出(plan Interfaces"health 扩展"行)。
        # 取数与判定都走 _sources/_freshness(见该模块 docstring;#2054 卡 7:
        # content_age_h 的输入集与 health() 同走 _data_files 钩子,#465 卡16——
        # 此前直接 stat source._path,对 _path 为目录的源取到目录自身 mtime,
        # 页面「几小时前更新」失真);合并发生在本层,SourceHealth dataclass
        # 不动(plan 钉死此分层,SourceHealthOut extra=allow 透传)。库读失败
        # → 相应键出未知(logger.warning),/api/sources 不得 500;#1677 起
        # 内容未变三键同一出处。refresh_period_h 是纯算术不查库,照常出
        # (2026-10-15 裁决:更新列第二段显配置周期,实测中位数只留给告警/诊断)。
        now = time.time()
        from ._sources import _freshness
        base = _freshness.observe(source, now)      # 只读文件和源属性;读不到 → mtime 为 None,不抛
        # 有效周期是纯算术、不查库:库读失败时也照常出
        # (test_refresh_period_present_even_when_alerts_reads_fail 钉着)
        health["refresh_period_h"] = _freshness.judge(base).period_h
        try:
            obs = _freshness.observe_history(base)  # 查库:实测节奏 + 内容未变状态
        except Exception as e:                      # 读不到 = 未知;/api/sources 不得 500
            logger.warning(f"{source.name} health 扩展读取失败: {e}")
            obs = None
        verdict = None if obs is None else _freshness.judge(obs)
        health["content_age_h"] = None if obs is None else obs.age_h
        health["observed_interval_h"] = None if obs is None else obs.observed_h
        health["content_unchanged_h"] = None if obs is None else obs.unchanged_h
        health["content_same_fetches"] = 0 if obs is None else obs.same_fetches
        health["content_stalled"] = bool(verdict and verdict.frozen)
        # payload 顶层同名键仍按属性缺失诚实出 None(与 _freshness.observe
        # 内部的缺省 7 口径不同:那一口径只供判定算线,这里不换算)
        stale_days = getattr(source, "stale_days", None)
        # 只键源状态面(#1069 前置,#1071):key_rows = 键库证据行数
        # (库内一行一条记录,n_keys == n_rows,.count 写的就是这个数;
        # #1071 评审 P2-2);没有键库(has_keys False 或 .count 缺失/
        # 不可解析)→ None。ip_rows 一并带出(True = 源产出 IP 行;
        # False = 只有键行)。展示面归前端(#1002);读不到回 None,
        # 不打日志,不得 500。
        health["ip_rows"] = bool(getattr(source, "ip_rows", True))
        health["key_rows"] = None
        if getattr(source, "has_keys", False):
            try:
                from ._strkeys import keys_base
                cp = count_path(keys_base(source))
                health["key_rows"] = int(cp.read_text().strip())
            except (OSError, ValueError):
                health["key_rows"] = None
        # OL-4:load_db 抓到的加载异常(如 epoch 损坏)并入既有 error 字段
        # ——仅在未加载时合并(重建成功 reader 恢复后旧错误自然退场);
        # SourceHealth dataclass 不动的分层约定同上。
        if not health.get("loaded"):
            health["error"] = health.get("error") \
                or getattr(source, "load_error", None)
        info = {
            "name": source.name,
            "enabled": self.is_enabled(source.name),
            # #1857:私源标记——成员判定读 self._PRIVATE(单一公式
            # _private_names_with_data_decls 灌装的同一集合,不抄第二份;
            # env 私源与数据目录声明源都为真,公开源 False)。
            "private": source.name in self._PRIVATE,
            # #1747 评审 P1-2:停用原因(代码钉死的许可停用源才有;其余源
            # 缺席,响应形状零变化红线同 reverse_index 的缺席纪律)。
            **({"disabled_reason": "license"}
               if source.name in self._PINNED_DISABLED else {}),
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
            # #1622:数据许可/署名结构化声明透出(此前是 _sources 死元数据,
            # 没有任何消费点;消费链从本端点起)。unknown ≠ 清白(#1622):
            # 上游未声明或仓内无证据,前端展示层据此出「待核对」文案。
            "data_license": getattr(source, "data_license", None),
            "attribution": getattr(source, "attribution", None),
        }
        # T4a-3:数据目录声明源透出声明出处(声明来源与文件路径);仓内
        # 源不写这两个键——响应一字节不变(#1069 缺席纪律同款)。数据目录
        # 为空时没有这种源,响应不变。
        if getattr(source, "declared_in", None) == "data":
            info["declared_in"] = source.declared_in
            info["declaration_path"] = getattr(source, "declaration_path", None)
        # 反查索引一格(#1032 §8):只有带证据索引的源才有这个键(其余 ~70 个源
        # 的回应一个字节不变);放顶层不进 health——health 每格都是 IP
        # 库读数,告警侧(_alerts)在读它,不混。读不了按缺席
        # (reverse_index_state 恒回词,不抛),/api/sources 不得 500。
        if getattr(source, "has_keys", False):
            from . import _strkeys
            info["reverse_index"] = _strkeys.reverse_index_state(
                source.keys_base)
            # 证据索引三型条数与状态(#1002):写在 reverse_index 之后,
            # 远离下方 reverse_lookup 与 health 组装段;keys_status 恒回
            # 词不抛,/api/sources 不得 500 的约定同上。
            info["keys"] = _strkeys.keys_status(source)
            # 键类型声明(#1371,decisions.md 接口约定 2):顶层键,按声明
            # 顺序的 list;前端子页签成员按声明出(没建库也在)。只带证据索引的源
            # 有,其余源回应字节不变。
            info["key_types"] = list(getattr(source, "key_types", ()))  # #1371 评审 P3:声明值不会是 None,去无依据 or ()
        return info

    def list_sources(self) -> list[dict]:
        """Metadata + health + enabled flag for every discovered source."""
        return [self.source_info(s) for s in self._sources]

    def find_source(self, name: str):
        for s in self._sources:
            if s.name == name:
                return s
        return None

    def _update_lock_for(self, name: str) -> threading.Lock:
        """Per-source lock so concurrent UpdateManager._run_task calls on the SAME
        source serialize. IpListSource.download() writes its data file in place,
        so overlapping updates (or download racing another thread's load) corrupt
        it. Different sources still update in parallel."""
        with self._update_locks_guard:
            lock = self._update_locks.get(name)
            if lock is None:
                lock = threading.Lock()
                self._update_locks[name] = lock
            return lock

    def stale_source_names(self) -> list[str]:
        """Names of enabled offline sources whose data file is stale/missing.

        Used by lifespan at startup to seed manager.enqueue_stale().
        """
        return [s.name for s in self.enabled_sources()
                if s.health().is_stale]

    def sources_needing_rebuild(self) -> list[str]:
        """Enabled offline sources whose MMDB is missing or older than raw data,
        or whose v6 ptr sidecar is missing (warm-restart upgrade ignition, spec §8).

        Distinct from stale_source_names (which is download-freshness based):
        this keys off needs_convert via _needs_rebuild_of (shared with the
        scheduler), so a freshly-downloaded file whose MMDB has not been rebuilt
        yet — or a v6-aware-code rebuild that never ran on this data dir — is
        flagged here."""
        return [s.name for s in self.enabled_sources()
                if _needs_rebuild_of(s)]

    def enabled_offline_sources(self) -> list:
        """Enabled offline Source objects (not names). Used by RefreshScheduler.

        Mirrors the offline+enabled filter that stale_source_names and
        _offline_enabled_names apply, but returns the Source objects so the
        scheduler can read _path/_mmdb_path and health() directly.
        """
        return [s for s in self.enabled_sources()]

    def needs_rebuild_of(self, source) -> bool:
        """单源要不要重建(公开委托;main 管理路由借道由此入,#555)。"""
        return _needs_rebuild_of(source)

    def set_source_enabled(self, name: str, enabled: bool) -> dict:
        """Toggle a source on/off, persist the choice, and queue a rebuild when enabling.

        Returns the updated source info dict. Raises ValueError for unknown names.
        Raises LicenseDisabledError for code-pinned license-disabled sources
        (#1747 评审 P1-2):启用被拒,不落盘、不入队 —— 此前会落盘「启用」并
        入队下载,重启后又被并集盖回(静默回弹)。
        Enabling is non-blocking: the rebuild runs asynchronously through the
        UpdateManager (memory-valve gated), so the source is not queryable until
        the task reaches `done`.

        #556 9b:落盘路径/入队回调经构造参数 state_path/enqueue 注入
        (None = 生产回落:_paths.source_state_path() 惰性解析、模块级
        manager.enqueue_one——保持 env monkeypatch 与 manager patch 的
        测试语义不变)。
        """
        source = self.find_source(name)
        if source is None:
            raise ValueError(f"unknown source: {name}")
        if enabled and name in self._PINNED_DISABLED:
            raise LicenseDisabledError(
                f"source {name} is license-disabled (code-pinned, #1747, "
                f"owner-ruled 2026-12-21); enabling is refused")
        with self._state_lock:
            self._disabled = ((self._disabled - {name}) if enabled
                              else (self._disabled | {name}))
            # #1371 评审 P2-4(判例,#1393 出清后守此口径):直接 save_state
            # 带内存态 key_types,不做磁盘回读——内存态才是唯一真源,盘坏/
            # 不可读时回读会把关着的类型静默写回全开。
            # #1747 评审 P2-5(可逆性陷阱):落盘禁用集剔除代码钉死表成员
            # ——否则任何别的源拨开关都会把两源写进状态文件,豁免时摘常量
            # 一行不够,还得手工清状态文件。
            save_state(self._state_path if self._state_path is not None
                       else _paths.source_state_path(),
                       disabled=set(self._disabled) - self._PINNED_DISABLED,
                       key_types=self._key_types_enabled)
        # #556 返工:重绑 _disabled 也走写门失效。指纹键 = 实例身份 +
        # _version(#556 提交 2),本方法只换 _disabled 不换表对象,漏这行
        # 则管理页 PATCH 源开关 / ops 轮暂停源之后的 5s TTL 窗里,
        # inline 批查询和池 worker 沿用旧指纹的 LRU 结果(master 上此路
        # 经 set_disabled 的写门即时失效)。对四只缓存是空操作,只补
        # _version 加一。
        self._invalidate_caches()
        if enabled:
            try:
                (self._enqueue if self._enqueue is not None
                 else manager.enqueue_one)(name)
            except Exception as e:
                logger.warning(f"{name} enqueue-on-enable failed: {e}")
        return self.source_info(source)

    # ── 按类型总开关(#1371,decisions.md D4/D7/D8)──────────────

    def key_types_state(self) -> dict:
        """三类型开关内存态快照(测试恢复门与 GET 路由用)。"""
        with self._state_lock:
            return dict(self._key_types_enabled)

    def is_key_type_enabled(self, key_type: str) -> bool:
        """该键类型当前是否可查(未知类型视为开:只拦 domain/url/hash
        三个声明值,IP 查询永不进这里)。"""
        with self._state_lock:
            return self._key_types_enabled.get(key_type, True)

    def set_key_type_enabled(self, key_type: str, enabled: bool) -> dict:
        """拨按类型总开关:改内存态 → 整文件落盘(与 disabled 块互不
        抹除,save_state 原子替换)→ 写门失效。不排重建(#1371 D4:
        开关只拦查询,数据、证据索引、刷新都不动;打开立刻恢复)。
        与 set_source_enabled 同一把 _state_lock、同一个 state_path
        回落。返回拨动后的完整三键状态(路由直接回给前端)。"""
        if key_type not in KEY_TYPES:
            raise ValueError(f"unknown key type: {key_type}")
        path = (self._state_path if self._state_path is not None
                else _paths.source_state_path())
        with self._state_lock:
            self._key_types_enabled[key_type] = bool(enabled)
            # #1747 评审 P2-5:落盘禁用集剔除代码钉死表成员(同
            # set_source_enabled;拨按类型开关同样会整文件落盘)。
            save_state(path, disabled=set(self._disabled) - self._PINNED_DISABLED,
                       key_types=self._key_types_enabled)
        self._invalidate_caches()
        return self.key_types_state()

    # --- Public API ---

    def load_db(self) -> None:
        enabled = self.enabled_sources()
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

    def ingest(self, inp: LookupInput, source, raw) -> None:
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
        items = expand_payloads(records)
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
        # 解释(rebuild 后新格式是唯一落库形态,HARVEST_REV=4(#1866
        # PR-3 起);旧格式仅
        # 回滚窗口存在,该窗口内同源多证据 dict 列表的字段从「后者覆盖」
        # 变「先到的赢」,与裁决 A 字面一致)。观测、资产陈述逐条全收:
        # 同源多观测不复合(_merge.py:300-310),details 双条都展示。
        donor = expand_payloads([representative_record(records)])
        for d in donor:
            d = route_record(d)
            for key in _LOOKUP_SLOTS:
                if key in d:
                    field_values[key][source.name] = d[key]
            extra = d.get("extra") or {}
            if extra:
                for key in self._ctx_slots & d.keys():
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
                # 例外(票 #1349,裁决 Q15,2026-12-18 所有者):源声明了
                # 按行可靠度(per_row_reliability,缺省关,现役只有
                # threatfox 打开)且行内显式写了 reliability 时,行内值
                # 优先于表与校准(AI 行 0.50/0.60 不被整源 0.85 盖);
                # payload 缺键的行仍走表——声明开关 ≠ 关校准。旧「payload
                # reliability 键恒 == class attr」不变式随开关引入作废:
                # 开关关着的源仍受它约束(零漂移),开着的源以行内为准。
                # 优先序本体在 _merge.effective_reliability docstring(#317)。
                # #515 观测入口:带类型 + 空裁决(弃权拼写 R17A-1)的记录不进
                # 观测——组判定 min(..., key=VERDICT_PRECEDENCE.get(v, 99)) 会
                # 因 99 兕底落到 sorted()[0] 的集合序歧义,顶层判定可能出空串;
                # 拒收 + 每源每进程一条 WARNING(_verdictless_warned 旁表)。
                # 弃权源今天都不带类型,零漂移;将来新源这样写 = 入口先红。
                verdict = item.get("verdict", "malicious")
                if verdict:
                    observations.append(to_observation(
                        source.name, item,
                        classification_type=item["classification_type"],
                        # 缺键兑底 malicious = 旧快照兼容(重建前的存量无此键);
                        # 显式 ""(弃权拼写)已由 Evidence.to_dict 特判保留,
                        # 读回按 "" 处理不兑底(R17A-1)——但带了分类类型的
                        # 空裁决在上面的入口检查就被拒了,进不到这里。
                        verdict=verdict,
                        reliability=effective_reliability(
                            source.name,
                            payload_r=item.get("reliability"),
                            attr_r=getattr(source, "reliability", None),
                            # getattr 取:测试里的鸭子类型假源没有这个属性
                            per_row=getattr(source, "per_row_reliability", False))))
                elif source.name not in _verdictless_warned:
                    _verdictless_warned.add(source.name)
                    logger.warning(
                        f"source {source.name}: record with classification_type "
                        f"{item['classification_type']!r} but empty verdict "
                        "rejected at the observation entry (#515); declare a "
                        "verdict or drop classification_type")
            native_types = item.get("_native_types") or {}
            # 按 sorted(ASSET_SLOTS) 迭代,不按集合序(#1316):frozenset
            # 迭代序随 PYTHONHASHSEED 变,键插入序随进程漂 → attributes
            # 键序跨进程不稳定,字节级对拍与 STIX 导出假红(事实包
            # docs/reports/2026-12-18-1316-drift/facts-1316.md,实测
            # 4310 行 889 行漂、全在 attributes 键序)。与工单 1062 给
            # 源列表排序是同一先例:键序固定,值不变。
            for akey in sorted(ASSET_SLOTS):
                if akey in item:
                    stmt = AssetStatement(
                        source=source.name, value=item[akey],
                        native_type=native_types.get(akey))
                    # Dedup by (source, value, native_type)
                    if not any(s.source == stmt.source and s.value == stmt.value
                               and s.native_type == stmt.native_type
                               for s in attributes[akey]):
                        attributes[akey].append(stmt)

    def collect(self, ip: str, addr=None, *,
                allowed_sources: frozenset[str] | None = None) -> LookupInput:
        """逐源取数段(#444 拆分):对 ip 逐启用源 source.query(ip),条目经
        ingest 收进 LookupInput;循环之后做 asset 陈述排序。try/except 告警
        (单源抛错=该源缺席)、allowed_sources 过滤、空返回跳过,均与拆分前
        lookup() 内联循环逐字相同。addr 缺省时自行解析(fuse 的 context 要
        用地址对象;lookup() 已解析好就直接传入,省一次解析)。"""
        if addr is None:
            addr = ipaddress.ip_address(ip)
        inp = new_input(ip, addr, allowed_sources)
        # a2(#2188):开关开时先在段表定位一次,只问成员源 + 待刷新源
        # (stale 集)+ 不在表里的源;跳过必须等价于「问了也空」,逐字节
        # 门兑住(设计 §7 步骤 2)。seg_skip 盖住表内全部源 = 地址无任何
        # 源覆盖的合法全跳,照跳不退直问;段表侧自己记连续计数、达阈值
        # 探针一次,有命中才降级(None,#2337 r2)。开关关时
        # segtable_enabled() 短路在最前面,下面的循环与接线前逐字相同。
        seg_skip = None
        if _segtable.segtable_enabled():
            seg_skip = _segtable.query_skip_names(
                addr, allowed_sources=allowed_sources)  # 探针源集授权求交(OCR-2336-2)
        for source in self.enabled_sources():
            if allowed_sources is not None and source.name not in allowed_sources:
                continue
            if seg_skip and source.name in seg_skip:
                continue
            try:
                raw = source.query(ip)
            except Exception as e:
                logger.warning(f"{source.name} query failed for {ip}: {e}")
                continue
            if not raw:
                continue
            self.ingest(inp, source, raw)

        for akey in list(inp.attributes.keys()):
            inp.attributes[akey] = _order_asset_stmts(inp.attributes[akey])
        return inp

    def lookup_key_with_input(self, key: str, *,
                              allowed_sources: frozenset[str] | None = None,
                              asof: float | None = None,
                              enforce_key_types: bool = True) -> tuple[dict, LookupInput, list[Group]]:
        """非 IP 键查询的证据行出口(A2,任务书 §4.1 b):lookup_key 的
        方法体原样,只改两处 —— fuse 接收 asof(薄包装 lookup_key 不传,
        衰减仍按墙钟);返回 (原字典, inp, group_observations(inp
        .observations))。非 IP 键没有守卫短路线,后两项恒有值。返回字典
        形状不变(key / key_type=None / raw=None / classifications /
        attributes / threat / error 键序照旧)。"""
        with _count_query():   # 在飞计数整段包(#2221 T30):早退 / 抛错路径也在内
            inp = new_input(key, None, allowed_sources)
            # H3(#1044):哈希键才碰留档(设计稿 §4.2:只对 enabled_sources ∩
            # allowed_sources 内的源取留档;非哈希键绝不调 reader,省一次 LMDB
            # 环境开销——H1 门 8 实测:命中均值 0.007ms、未命中 p50 0.007ms,
            # 非哈希键查询不白付这两笔)。键型在这里先认一次,下方哈希分叉
            # 复用同一结果。
            key_info = _keys.recognize(key)
            # 按类型总开关拦截(#1371,decisions.md D8):认出类型且开关关着
            # → 抛 KeyTypeDisabled(路由层转 403 信封)。enforce_key_types=
            # False 只给池 worker 的键行片用(worker 的注册表是 fork 时旧快照
            # 且 load_db 不重读状态文件,拦截面在父进程 LazyExpansion,不重复
            # 判;改 _batch_pool 指纹会影响别的调用方,不动)。IP 键不经本方法。
            if (enforce_key_types and key_info is not None
                    and not self.is_key_type_enabled(key_info.type)):
                raise KeyTypeDisabled(key_info.type)
            is_hash = key_info is not None and key_info.type == "hash"
            now_ts = time.time() if is_hash else None
            # 键表读侧一行(scale-1000 H3,#2221):键表开关开、表带留档摘要、
            # 布隆说该哈希不在表里 → 留档库也必没有,本查不调 lookup_all。
            # 判法全在 _keytable.retention_skip(开关关 / 无表 / covered=false /
            # 布隆说有 → False,今天路径原样,设计稿 D3、裁决 2 与 Q1)。
            skip_retention = False
            if is_hash:
                # 模块级已 import _keytable(T27 并入);开关关时 retention_skip
                # 自己回 False,零开销语义同段表。
                skip_retention = _keytable.retention_skip(key_info)
            retention_pairs: list = []      # [(源名, 证据行, StatsValue)] 出海过的留档源
            retention_hits: list | None = None   # P1-1:每查只 lookup_all 一次,命中缓存
            retention_broken = False        # 留档不可用:本查只告警一次、不再重试
            # T27(#2221,design-scale-1000 §4.2 ①③):键表读面接线——开关开
            # 且键表视图在时,布隆说「不在」的键跳过表里有且没过期的源(跳过
            # 必须等价于「问了也空」;R11 甲的收窄版:命中源不在跳过集,照旧
            # 各走一次 query_key,sources() 不替代 read_rows)。开关关 / 无表 /
            # 降级 / 认不出的键 → None,循环与接线前逐字相同。接法与 collect
            # 的 seg_skip(段表)同形状:循环前算一次,循环里一行判断。
            key_skip = None
            if _keytable.keytable_enabled():
                key_skip = _keytable.skip_sources(key_info)
            # T27(review-T27-r1 P2-1):哈希键且接线生效时,留档行不在循环
            # 内挂点拼——部分跳时被跳源的行会排到未跳源之后,两臂顺序不同。
            # 改记空源,循环后按源序一次拼完(全跳 / 部分跳同一形状;无跳时
            # defer 只把拼行挪到循环后,顺序不变,两臂仍逐字节相同)。
            defer_retention = is_hash and key_skip is not None
            deferred_empty: set[str] = set()   # 循环内问过但回空的哈希源名
            hash_skipped = False           # 有哈希源被跳 → 循环后补一次留档
            for source in self.enabled_sources():
                if allowed_sources is not None and source.name not in allowed_sources:
                    continue
                if not getattr(source, "has_keys", False):
                    continue      # 没有键库的源不参与,也不计数
                # 注意键名:skip_sources 回的是数据文件名(meta.names =
                # ``source.filename``,T25 契约),与段表那条链回源名不同——
                # 比对键必须用 source.filename(R11 甲;接错成 source.name
                # 会一个都跳不掉,宁跳错为零也不丢证据)。
                if key_skip and source.filename in key_skip:
                    if is_hash:
                        hash_skipped = True
                    continue      # 布隆说本键不在该源;哈希键的留档补调在循环后
                try:
                    raw = source.query_key(key)
                except Exception as e:
                    logger.warning(f"{source.name} query_key failed for {key}: {e}")
                    continue
                if not raw:
                    if defer_retention:
                        deferred_empty.add(source.name)   # 拼行推迟到循环后(P2-1)
                    elif is_hash and not retention_broken and not skip_retention:
                        # 留档行挂点(#1044 H3,设计稿 §4.2 表):源现在不列、
                        # 留档里有 → 由留档证据拼一条行 ingest 进观测(结论自
                        # 动计入举报)。读路径 = lookup_all 一次性帮手(P1-1,
                        # 评审 2026-12-15):持模块锁「开 reader → 范围扫描 →
                        # 关」,每查只开一次环境、只扫一遍(P2-5),命中缓存在
                        # retention_hits,循环内用 source_retention 挑本源;
                        # reader 不再跨源持有。常驻 reader 会与 H2 主进程播种
                        # 线程撞 py-lmdb 双开,查询线程彼此也会(_hook.py 169-171
                        # / cffi.py 759-762 先例)。留档不可用只降级:一行
                        # WARNING、本查不再重试,查询照常(设计稿 §4.2;
                        # RetentionUnavailable / RetentionError / OSError 都接住
                        # ——目录无权限等 OSError 也绝不把查询打 500,P2-1;
                        # WARNING 每进程同一根目录只打一次,P2-2)。
                        if retention_hits is None:
                            from . import _hashretention   # 惰性:import 零副作用
                            try:
                                retention_hits = _hashretention.lookup_all(
                                    _hashretention.default_root(), key)
                            except (_hashretention.RetentionUnavailable,
                                    _hashretention.RetentionError,
                                    OSError) as e:
                                _root = str(_hashretention.default_root())
                                if _root not in _retention_unavailable_warned:
                                    _retention_unavailable_warned.add(_root)
                                    logger.warning(
                                        f"hash retention unavailable for {key}: "
                                        f"{type(e).__name__}: {e}")
                                retention_broken = True
                        if retention_hits is not None:
                            hit = _hashretention.source_retention(
                                retention_hits, source.name)
                            if hit is not None:
                                sv, ev = hit
                                self.ingest(
                                    inp, source,
                                    _hashretention.apply_retention(ev, sv, now_ts))
                                retention_pairs.append((source.name, ev, sv))
                    continue
                self.ingest(inp, source, raw)
            # (review-T27-r2 P1-2:此处 retention_broken 恒为初值 False——
            # defer_retention 为真时循环内挂点走不到,置位点在本块内)
            if defer_retention and (hash_skipped or deferred_empty):
                # T27 留档补调(design-scale-1000 §4.2 ③):被跳过的哈希源不
                # 进循环内 `if not raw` 挂点,全部被跳时 lookup_all 一次都不
                # 会调、retention 块会消失。D3 免调口径:covered 且布隆说「不
                # 在」= 留档也没有,不调是对的——建表后新归档的哈希视为已
                # 覆盖、不核留档头锚(宽松口径,归档窗口归 H5;docs/reports
                # /2026-12-29-scale-1000/rulings-2026-12-31-1502.md 第 3 条,
                # 主会话 review-T27-r1
                # P1-1 的头锚要求据此撤销)。循环内问空但没被跳的源也在这
                # 里按源序一起拼(P2-1:两臂逐字节相同);get_view 失败按
                # 降级处理(view = None → 补调),异常语义 / 告警去重与循
                # 环内挂点同款。
                try:
                    view = _keytable.get_view()
                except Exception as err:   # 键表读侧降级,同 T25 读面口径
                    _keytable._note_degrade(err)
                    view = None
                if not (view is not None and view.retention_covered
                        and _keytable.bloom_miss(key_info) is True):
                    if retention_hits is None:
                        from . import _hashretention   # 惰性:import 零副作用
                        try:
                            retention_hits = _hashretention.lookup_all(
                                _hashretention.default_root(), key)
                        except (_hashretention.RetentionUnavailable,
                                _hashretention.RetentionError,
                                OSError) as e:
                            _root = str(_hashretention.default_root())
                            if _root not in _retention_unavailable_warned:
                                _retention_unavailable_warned.add(_root)
                                logger.warning(
                                    f"hash retention unavailable for {key}: "
                                    f"{type(e).__name__}: {e}")
                            retention_broken = True
                    if retention_hits is not None:
                        for source in self.enabled_sources():
                            if (allowed_sources is not None
                                    and source.name not in allowed_sources):
                                continue
                            if not getattr(source, "has_keys", False):
                                continue
                            # 跳过集按数据文件名比(T25 契约);问空名单按源名。
                            skipped = bool(key_skip
                                           and source.filename in key_skip)
                            if not (skipped or source.name in deferred_empty):
                                continue
                            hit = _hashretention.source_retention(
                                retention_hits, source.name)
                            if hit is not None:
                                sv, ev = hit
                                self.ingest(
                                    inp, source,
                                    _hashretention.apply_retention(ev, sv, now_ts))
                                retention_pairs.append((source.name, ev, sv))
                # P2-1 收尾:被跳源 + 循环后拼行时,观测顺序会与关臂不同(未
                # 跳源的 raw 行在循环内 ingest,留档行在循环后)——按 enabled_
                # sources 源序重排一次(稳定排序,同源相对顺序不变;关臂每源
                # 至多一行、天然按源序),两臂逐字节相同。
                order = {s.name: i
                         for i, s in enumerate(self.enabled_sources())}
                inp.observations.sort(
                    key=lambda o: order.get(getattr(o, "source", None),
                                            len(order)))
            for akey in list(inp.attributes.keys()):
                inp.attributes[akey] = _order_asset_stmts(inp.attributes[akey])
            # 哈希键不打分(#1041,所有者 2026-12-11 裁:不出 0–100 数字,#1667 起
            # 只动词不动计票):在 fuse 之前分叉走 _hash_conclusion.conclude,出
            # malicious / suspicious / not_found / benign 四档结论之一 + 证据部分
            # (档位映射见 _hash_conclusion.conclusion_of)。键型在上面已认(is_hash,即 key_info 的哈希
            # 判定,_keys.recognize 单一真源),不加参数——三个调用方(routers/query.py
            # 单键/STIX、_stream.py 批量)一个不动;key_info 为 None(认不出的
            # 串)时照旧走 fuse 老路,行为与今日相同。P2-7:去掉 info = key_info
            # 多余别名,分叉直接用 is_hash。
            if is_hash:
                result = _hash_conclusion.conclude(key, inp.observations,
                                                   inp.attributes)
                if retention_pairs:
                    # 顶层 retention 块(#1044,设计稿 §4.4):classifications 之后、
                    # attributes 之前;在调用方拼,conclude 保持纯函数。只在本查
                    # 确有留档行时出键——空块会破 test_hash_conclusion 钉死的
                    # HASH_KEY_ORDER 键序断言(T12:既有断言不动)。
                    block = _hashretention.retention_block(retention_pairs, now_ts)
                    result = {
                        "key": result["key"], "key_type": result["key_type"],
                        "raw": result["raw"],
                        "conclusion": result["conclusion"],
                        "reporting_source_count": result["reporting_source_count"],
                        "classifications": result["classifications"],
                        "retention": block,
                        "attributes": result["attributes"],
                        "error": result["error"],
                    }
                return (result, inp, group_observations(inp.observations))
            res = self.fuse(inp, asof=asof)
            # #1511 T4 查询期打标(设计稿 §2.4):评分/位序已定,陈述在 fuse
            # 之后注入,不进任何判定面。
            _popular_host_statement(key, key_info, res, inp)
            # #1059:键侧载荷带同发布者三新键(只在真归并时写出,见
            # classification_to_dict);走到这行的只有非哈希键(哈希在上方
            # 已分叉走 _hash_conclusion.conclude,自己的序列化面另传)。
            payload = res.to_dict(by_publisher=True)
            return ({"key": key, "key_type": None, "raw": None,
                     "classifications": payload["classifications"],
                     "attributes": payload["attributes"],
                     "threat": payload["threat"],
                     "error": None},
                    inp, group_observations(inp.observations))

    def lookup_key(self, key: str, *,
                   allowed_sources: frozenset[str] | None = None,
                   enforce_key_types: bool = True) -> dict:
        """非 IP 键查询(伞票 #678 切法一 B2,#981):镜像 collect + fuse
        的两段式,只问有键库(has_keys)的源。没有键库的源不参与、也不
        计数。inp.addr 传 None:非 IP 键没有地址对象,fuse 的 context 走
        _merge.RangeSpecificity.merge 的 None 分支(证人带 ip_range 才碰
        地址;test_lookup_key.py 用测试证明 addr=None 跑得通)。

        哈希键从 #1041 起走 _hash_conclusion.conclude,不打分、不带 threat
        (分叉在 lookup_key_with_input 里,三个调用方不用各判一次)。

        A2 薄包装:守卫/取数在 lookup_key_with_input 里,本方法不传 asof
        (衰减仍按墙钟,与拆出前逐字节相同)。"""
        payload, _, _ = self.lookup_key_with_input(
            key, allowed_sources=allowed_sources,
            enforce_key_types=enforce_key_types)
        return payload

    def related_objects(self, result: dict, *,
                        allowed_sources: frozenset[str] | None = None) -> list[dict]:
        """关联对象查询(#1017 B2,镜像 lookup_key 的形状):把 result
        ["classifications"] 里每个分类的 details 摊平成证据行表,只问声明了
        has_related_objects 的源(和 lookup_key 只问 has_keys 同一形状),
        且只把 source 等于该源名字的行交给 source.related_objects;各源
        结果接在总列表后面。allowed_sources 语义与 lookup_key 相同(None =
        全部启用源,集合 = 白名单)。某源抛异常记 warning 跳过不抛 ——
        查询不能因为关系查不出来而失败;计分路径(collect/fuse/ingest)
        不经过这里,关系只展示、不参与判定(所有者已定)。"""
        out: list[dict] = []
        for source in self.enabled_sources():
            if allowed_sources is not None and source.name not in allowed_sources:
                continue
            if not getattr(source, "has_related_objects", False):
                continue
            details = [d
                       for ca in (result.get("classifications") or {}).values()
                       for d in (ca.get("details") or [])
                       if d.get("source") == source.name]
            if not details:
                continue      # 没有本源证据行不白调(省一次函数调用)
            try:
                out.extend(source.related_objects(details))
            except Exception as e:
                logger.warning(f"{source.name} related_objects failed: {e}")
                continue
        return out

    def reverse_lookup(self, mode: str, entry: str, *,
                       offset: int = 0, limit: int = 200,
                       allowed_sources: frozenset[str] | None = None,
                       exclude: str | None = None) -> dict:
        """反查(#1032 K2):按入口名(家族名 / 主域名 / IP 主机地址)
        从各带证据索引的源的反查索引里取总数与一页条目,多源合并。规则出处:
        设计稿 §1.2 / §3.2、#1032 任务书 §4;IP 主机模式出自关系层
        设计稿 §2.1(#1052 R1a)。

        入参:mode "family" / "domain" / "ip_host";entry = 入口名原串
        (家族)、已算好的主域名(主域名模式,算主域名是路由的事,本
        方法不算,规则四「算主域名的函数只此一份」)或 IP 地址
        (IP 主机模式;本方法先过 ipaddress 规范化成压缩小写再查,
        非法地址抛 ValueError,带链路作用域的不支持)。offset ≥ 0;
        1 ≤ limit ≤ 200(每页上限匿名 50 / 带 key 200 由路由夹,这里只
        守硬上限 200);越界 ValueError。exclude = 要排掉的规范键
        (total 不变,items 里去掉那一条——设计稿 §3.2「算在 total 里」)。

        全局顺序 = 先按源(-enabled_sources() 顺序),源内按规范键;每个
        源贡献它那段连续区间。读到的条目按当前公共后缀列表复核(规则
        八,只主域名模式;IP 主机模式不走 PSL、不带 psl_version);
        复核丢的与结构核对丢的都进 dropped(只写日志语义,路由不回
        传)。主域名与 IP 主机模式沿用规则六上限:跨源总和超 5,000 →
        blocked 且不读页。返回 dict 键序 = status, total, offset,
        limit, returned, items, sources, dropped(, psl_version——只有
        主域名模式走到读页那一步才有;excluded / not_built / blocked
        提前结束,不带)。"""
        from . import _psl, _revindex, _strkeys
        import lmdb
        if mode not in ("family", "domain", "ip_host"):
            raise ValueError(f"unknown reverse lookup mode: {mode!r}")
        if offset < 0:
            raise ValueError("offset must be >= 0")
        if not 1 <= limit <= 200:
            raise ValueError("limit must be within 1..200")
        # R1a(#1052,关系层设计稿 §2.1):IP 主机模式的入口先过
        # ipaddress 规范化(压缩小写),和 IP 查询端点回显的规范地址
        # 同一写法;非法地址 / 带链路作用域的不收。
        if mode == "ip_host":
            try:
                addr = ipaddress.ip_address(entry)
            except (TypeError, ValueError):
                raise ValueError(
                    f"invalid ip_host entry: {entry!r}") from None
            if getattr(addr, "scope_id", None) is not None:
                raise ValueError(
                    f"scoped ip_host entry not supported: {entry!r}")
            entry = addr.compressed
        if allowed_sources is None:
            # None = 全部公开源(私源必须显式点名),与路由 _scope_fset
            # 同一 resolve_allowed 口径(规则用例表第 21 行);
            allowed_sources = self.resolve_allowed(None)
        out = {"status": "ok", "total": 0, "offset": offset,
               "limit": limit, "returned": 0, "items": [], "sources": [],
               "dropped": 0}
        # 规则三:unknown / unknown_loader 不是家族,精确比较,不碰库。
        if mode == "family" and entry in _revindex.FAMILY_EXCLUDED:
            out["status"] = "excluded"
            return out
        # 范围内带证据索引的源清单只算一次(#1032 §4.2):后面取总数、切窗口、
        # 状态判定都用这同一份。
        in_scope = [s for s in self.enabled_sources()
                    if allowed_sources is None
                    or s.name in allowed_sources]
        in_scope = [s for s in in_scope
                    if getattr(s, "has_keys", False)
                    # 只出属性的源不进「被检举」反查面(#1460 评审 P1-1):
                    # 它的键行没有指控,列出来就是无证据有话。
                    if getattr(s, "key_accusations", True)]
        digest = _revindex.entry_digest(mode, entry)
        # 逐源取总数;count_entry 抛别的异常按 read_rows 先例:本次缺席,
        # 与「无键库」同形状,不炸查询链(#1032 §4.3 第 2 步)。
        counts = []          # (source, count, meta_psl or None) 仅已建
        for source in in_scope:
            base = source.keys_base
            try:
                n = _strkeys.count_entry(base, digest)
            except (lmdb.Error, OSError) as e:
                logger.warning(
                    "reverse_lookup %s: count failed for %s (%s: %s) — "
                    "treating as not_built", entry, source.name,
                    type(e).__name__, str(e)[-200:])
                n = None
            if n is None:
                out["sources"].append({"source": source.name,
                                       "indexed": False,
                                       "reason": "not_built"})
                continue
            meta_psl = None
            if mode == "domain":
                try:
                    meta = _strkeys.index_meta(base)
                except (lmdb.Error, OSError) as e:
                    logger.warning(
                        "reverse_lookup %s: index_meta failed for %s "
                        "(%s: %s) — treating as no record", entry,
                        source.name, type(e).__name__, str(e)[-200:])
                    meta = None
                if meta is not None:
                    meta_psl = meta.get("psl_version")
            counts.append((source, n, meta_psl))
            rec = {"source": source.name, "indexed": True, "count": n}
            if meta_psl is not None:
                rec["psl_version"] = meta_psl
            out["sources"].append(rec)
        out["total"] = sum(n for _s, n, _p in counts)
        if not counts:
            # 「所有带证据索引的源都未建」和「范围内没有带证据索引的源」都是这个结果;
            # 后者 sources 是空列表(#1032 §4.3 第 4 步)。
            out["status"] = "not_built"
            return out
        # 规则六(主域名;R1a:IP 主机入口沿用同一上限,关系层设计稿
        # §2.1、§9 第 5 条):按各源条数之和判断,超上限一页都不读
        # (第 5 步在第 6 步之前;恰好 5000 不算超)。
        if mode == "domain":
            cap = _revindex.DOMAIN_ENTRY_CAP
        elif mode == "ip_host":
            cap = _revindex.IP_HOST_ENTRY_CAP
        else:
            cap = None
        if cap is not None and out["total"] > cap:
            out["status"] = "blocked"
            out["returned"] = 0
            return out
        # 读这一页:全局窗口 [offset, offset+limit) 落到各源自己的连续
        # 区间上,有交集的源读它那段。
        items = out["items"]
        dropped = 0
        recheck_cache: dict = {}      # 规则八记忆化:函数内,不跨调用(#1032 §4.3 第 7 步)
        cursor = 0
        for source, n, _meta_psl in counts:
            start, end = cursor, cursor + n
            cursor = end
            lo = max(offset, start)
            hi = min(offset + limit, end)
            if lo >= hi:
                continue
            try:
                page = _strkeys.read_entry_page(
                    source.keys_base, digest, lo - start, hi - lo)
            except (lmdb.Error, OSError) as e:
                logger.warning(
                    "reverse_lookup %s: page read failed for %s (%s: %s)",
                    entry, source.name, type(e).__name__, str(e)[-200:])
                dropped += 1
                continue
            if page is None:          # 取总数后纪元被换:按缺席(宁少算)
                dropped += 1
                continue
            dropped += page.dropped
            if page.stop_reason is not None:
                dropped += 1          # 异停按「至少丢了一条」算(§4.3 第 8 步)
            for it in page.items:
                if mode == "domain" and not self._revindex_recheck(
                        _revindex, recheck_cache, it, entry):
                    dropped += 1
                    continue
                items.append({"key_type": it.key_type, "key": it.key,
                              "source": source.name,
                              "last_seen": it.last_seen})
        out["dropped"] = dropped
        # 排除自己(total 不变;切窗口之后做,翻页偏移稳定——含着它的
        # 那一页会少回一条,设计稿 §3.2)。
        if exclude is not None:
            out["items"] = [x for x in items if x["key"] != exclude]
        out["returned"] = len(out["items"])
        # 状态判定(先后序,#1032 §4.3 第 11 步;not_built / blocked 已
        # 提前结束):有源未建或丢了条 → partial;主域名再核列表版本。
        if len(out["sources"]) != len(counts) or dropped > 0:
            out["status"] = "partial"
        elif mode == "domain":
            if any(p is None or p != _psl.PSL_VERSION
                   for _s, _n, p in counts):
                out["status"] = "partial"
        if mode == "domain":
            if any(p is None for _s, _n, p in counts):
                matches = False
            else:
                matches = all(p == _psl.PSL_VERSION
                              for _s, _n, p in counts)
            out["psl_version"] = {"current": _psl.PSL_VERSION,
                                  "index_matches_current": matches}
        return out

    @staticmethod
    def _revindex_recheck(_revindex, cache, item, entry) -> bool:
        """规则八(读的时候复核,只主域名模式):条目现在算出的主域名
        必须还是入口本身,否则丢。按 (键型, 主机名) 函数内记忆化
        (host_of 便宜仍每条算,贵的 registrable_of 同主机只算一次;
        做法 K1 修批 classify_rows 同款,#1032 §4.3 第 7 步)。"""
        host, _why = _revindex.host_of(item.key_type, item.key)
        if host is None:
            return False
        ck = (item.key_type, host)
        hit = cache.get(ck)
        if hit is None:
            hit = _revindex.registrable_of(host)
            cache[ck] = hit
        return hit[0] == entry

    def fuse(self, inp: LookupInput, *, asof: float | None = None) -> LookupResult:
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
        # #1059:inp.addr 为 None 即键侧(lookup_key_with_input 用
        # new_input(key, None) 建输入),同发布者去重只对键侧开;IP 侧
        # (addr 非 None)恒 False,输出逐字节不变。
        by_publisher = addr is None

        country = self._strategies["country_code"].merge(
            field_values.get("country_code", {}), context)
        city = self._strategies["city"].merge(
            field_values.get("city", {}), context)
        asn = self._strategies["asn"].merge(
            field_values.get("asn", {}), context)

        # as_org 查询期 join(b/asorg-anycast 批,2026-10-10):ASN 键源(caida_asorg)
        # 无 CIDR 面,无法走 per-IP 收集——在 asn 胜者解出后经 org_for_asn 钩子
        # 注入 as_org 值,再走 as_org 策略;allowed_sources(per-key 白名单)照常
        # 过滤,join 不得旁路。钩子源列表预计算(Task 4,grill 候选5)。
        as_org = None
        if asn.value:
            for s, fn in self._org_hook_sources():
                if allowed_sources is not None and s.name not in allowed_sources:
                    continue
                org = fn(asn.value)
                if org:
                    field_values["as_org"][s.name] = org
            if field_values.get("as_org"):
                as_org = self._strategies["as_org"].merge(
                    field_values["as_org"], context)

        # hosting-ASN join(票 #332,insightflare_asn_blocklist):ASN 键资产源
        # (hosting ASN 集合)无 CIDR 面,无法走 per-IP 收集——在 asn 胜者解出
        # 后经 hosting_for_asn 钩子注入 is_hosting=True 资产陈述(native label
        # = 钩子返回值),随后走 _order_asset_stmts 布尔后验排序;
        # allowed_sources 白名单照常过滤,join 不得旁路(as_org join 同款合同)。
        if asn.value:
            for s, fn in self._asset_hook_sources():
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

        # service-ASN join(票 #824,vps_providers):ASN 键资产源(自建 VPS
        # 商家表)无 CIDR 面,无法走 per-IP 收集——在 asn 胜者解出后经
        # service_for_asn 钩子注入 service="vps" 资产陈述(native_type = 商家
        # 品牌名;只提示不评分,无分类组无威胁票);allowed_sources 白名单照常
        # 过滤,同源同值去重(join 不旁路,hosting join 同款合同)。排序:
        # service 值为字符串,_order_asset_stmts 对非全布尔键原序返回——不重排,
        # cloud_ranges 等既有 service 陈述顺序不受扰(收集环已排过,原序即
        # 排序后序)。
        if asn.value:
            for s, fn in self._service_hook_sources():
                if allowed_sources is not None and s.name not in allowed_sources:
                    continue
                brand = fn(asn.value)
                if brand:
                    _stmt = AssetStatement(
                        source=s.name, value="vps", native_type=brand)
                    _stmts = attributes.setdefault("service", [])
                    if not any(x.source == _stmt.source and x.value == _stmt.value
                               and x.native_type == _stmt.native_type
                               for x in _stmts):
                        _stmts.append(_stmt)
        as_name = self._strategies["as_name"].merge(
            field_values.get("as_name", {}), context)
        ip_range = self._strategies["ip_range"].merge(
            field_values.get("ip_range", {}), context)
        # abuse_contact:per-IP 标量,同 country_code 收集路径(无 join 钩子,无特判);
        # 无证人时 None(同 as_org 缺席语义,to_dict 出 null);
        # 有证人走 NamingAuthority 单源 conf=r 公理(rir_abuse,2026-10-18)。
        abuse_contact = None
        if field_values.get("abuse_contact"):
            abuse_contact = self._strategies["abuse_contact"].merge(
                field_values["abuse_contact"], context)
        # org_name:同收集路径同门控(rir_abuse 2026-10-18;rir_org 第二证人
        # #949 票 2):无证人 None(to_dict 出 null),有证人 NamingAuthority
        # conf=r 公理;两证人平局按源名 rir_abuse 胜(现役输出零变化)。
        org_name = None
        if field_values.get("org_name"):
            org_name = self._strategies["org_name"].merge(
                field_values["org_name"], context)

        is_isp = any(field_values.get("is_isp", {}).values())

        # Group observations by classification_type and assess each group.
        # 分组段原样搬出为 _merge.group_observations(#1041:哈希汇总要用
        # 一模一样的分组,搬比抄好);分组语义与判例的完整注释随函数走。
        # (A2 的证据行出口要的是下标形,由模块级 group_observations 在
        # 这一份上派生;fuse 自己不再调它,分组规则只有 _merge 这一份。)
        groups = _merge_mod.group_observations(observations)
        classifications = {
            ctype: _assess_classification(grp, asof=asof,
                                          by_publisher=by_publisher)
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

    def fuse_items(self, ip: str, items, *,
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
            self.ingest(inp, source, raw)
        for akey in list(inp.attributes.keys()):
            inp.attributes[akey] = _order_asset_stmts(inp.attributes[akey])
        return self.fuse(inp, asof=asof)

    def lookup_with_input(self, ip: str,
                          allowed_sources: frozenset[str] | None = None, *,
                          asof: float | None = None) \
            -> tuple[LookupResult, LookupInput | None, list[Group] | None]:
        """IP 单查的证据行出口(A2,任务书 §4.1 b):lookup 的方法体原样
        (三处守卫原样、不复刻),正常路径额外返回 (inp, groups)。
        库没加载照旧抛 RuntimeError(端点的 503 由路由依赖 require_ready
        给);地址解析失败 / 保留地址 → (短路线结果, None, None)。
        allowed_sources 必须传给 collect(漏传即越过调用方被允许的范围)。"""
        with _count_query():   # 在飞计数整段包(#2221 T30):早退 / 抛错路径也在内
            if not self.db_loaded():
                raise RuntimeError("Database not loaded")
            try:
                addr = ipaddress.ip_address(ip)
            except (ipaddress.AddressValueError, ValueError):
                return _error_result(ip), None, None
            if addr.version == 6:
                # v6 bogon 纯 stdlib(spec 2026-08-23 §2 Q6):IANA 特殊用途表驱动,与 v4 同构。
                # quirk(spec 2026-08-23 §4.2):v4-mapped(::ffff:x)is_global=True→当公网 v6 查,
                # 各源 miss 显示 clean;6to4(2002::/16)is_global=False→reserved。
                if not addr.is_global or addr.is_multicast:
                    return _reserved_result(ip), None, None
            elif is_reserved_addr(addr):
                return _reserved_result(ip), None, None

            inp = self.collect(ip, addr, allowed_sources=allowed_sources)
            res = self.fuse(inp, asof=asof)
            return res, inp, group_observations(inp.observations)

    def lookup(self, ip: str, allowed_sources: frozenset[str] | None = None, *,
               asof: float | None = None) -> LookupResult:
        """Look up an IP address and return a typed LookupResult.

        allowed_sources 非 None 时仅聚合该集合内的源(per-key 集合,Task 2)。
        asof(F2/S37 时钟锚,仅限关键字):epoch 秒,非空时证据衰减按锚刻
        而非墙钟(eval 月度读数可复现);None 默认 = 墙钟,现网行为逐位不变。

        A2 薄包装:守卫/取数在 lookup_with_input 里,对外形状与拆分前
        逐字节不变,门 = backend/scripts/bench_lookup.py --compare 零差异。"""
        res, _, _ = self.lookup_with_input(ip, allowed_sources, asof=asof)
        return res

    def get_status(self, allowed: frozenset[str] | None = None) -> dict:
        enabled = [s for s in self.enabled_sources()
                   if allowed is None or s.name in allowed]
        healths = [s.health() for s in enabled]
        mtimes = [h.last_updated for h in healths if h.last_updated]
        last_updated = max(mtimes) if mtimes else "N/A"
        total_count = sum(h.record_count for h in healths)
        scalar_total = sum(h.record_count for h in healths if _category(h.name) == "geo_asn")
        threat_total = sum(h.record_count for h in healths if _category(h.name) == "threat")
        asset_total = sum(h.record_count for h in healths if _category(h.name) == "asset")
        # #860 修批(P2-3):过期名单与 is_stale 同一趟 health() 顺手算出,
        # 在 allowed 集合内收窄、不截断 —— 截断([:5])与计数归路由
        # (main.py /api/db-status)。不要改用 stale_source_names():它不收窄,
        # 私源名会向未点名者泄露。
        stale_sources = [s.name for s, h in zip(enabled, healths) if h.is_stale]
        # #1043 H2:哈希留档落后警告。名单直接从按 allowed 收窄后的 enabled
        # 取(与 stale_sources 同一道隔离线,私源名不向未点名者泄露);
        # lag_warning_line 自带异常兑底,db-status 绝不 500。
        # #1989:传源对象(纪元等式要 keys_base 源定位,名字串定位不了);
        # 函数内部按对象名收窄,私源名仍不出海。
        from . import _hashretention
        lag_warn = _hashretention.lag_warning_line(enabled)
        # #2116:重建提交后主进程加载新库失败(仍在用上一纪元)的照实
        # 报;名单同从 allowed 收窄后的 enabled 取(私源名不向未点名者
        # 泄露);reload_failed_warning_line 自带异常兜底,db-status
        # 绝不 500。留档句仍排最前(lag_warn 在前)。
        reload_warn = reload_failed_warning_line(enabled)
        warnings = [w for w in (lag_warn, reload_warn) if w]
        return {
            "last_updated": last_updated,
            "total_records": total_count,
            "scalar_records": scalar_total,
            "threat_records": threat_total,
            "asset_records": asset_total,
            "is_stale": any(h.is_stale for h in healths),
            "stale_sources": stale_sources,
            "covered_v6_nets": sum(h.covered_v6_nets for h in healths),
            "warnings": warnings,
        }

    def roster(self) -> list[str]:
        """全源名册,每源一行:name | category | download_host | fields [| 子列表]。

        子列表 = 多文件源的 SIGNALS/_LISTS/_LIST_SPEC 键(如 dataplane 的
        telnetlogin、blocklist_de 的 ssh)——候选信号必须先在这里对过。
        """
        lines = []
        from urllib.parse import urlparse
        for s in self._sources:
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


# 许可停用·代码钉死(#1747,2026-12-21 所有者裁「按推荐」;评审 P1-1:措辞走规范 §3.3 的
# 「停用」词族,不造「隔离」新词):greensnow(站点明文「Reproduction or
# republication strictly prohibited」,与转载发布相抵)与 ip2proxy(LITE
# Agreement 禁 CSV/文本格式再分发 + 禁第三方 raw/bulk 查询,与公开演示站
# 查询面直接相抵)。处置走 doc/SOURCE-ADMISSION.md §3.3 停用(可逆,
# 数据留盘)的代码钉死变体:每次 build_default_registry 都并进禁用集,
# 重启后仍停用;运行期 set_source_enabled 拒绝启用(带原因错误码,评审
# P1-2),来源页经 source_info 的 disabled_reason 显示原因。落盘禁用集
# 剔除本表成员(评审 P2-5 可逆性陷阱:别的源拨开关不会把两源写进状态
# 文件,豁免 = 摘常量一行即恢复)。所有者裁决后要么摘名转撤源五步、
# 要么摘名转书面豁免,动本常量。ipinfo_lite 不在此表(展示允许,只在
# 导出面摘,见 _stix_export._EXPORT_EXCLUDED_SOURCES)。
_LICENSE_DISABLED = frozenset({"greensnow", "ip2proxy"})


def build_default_registry() -> Registry:
    """显式初始化(#556 9b):构造缺省实例并灌装共享表。只在模块 import
    末尾调一次;测试自建的 Registry(...) 不经此工厂(不发现源、不碰
    _merge/_logodds 共享表)。步骤与 9a 前的 import 期逐字对应:发现源 →
    读禁用态 → 读私源 env → 灌装共享表。共享表全部 fill-in-place
    (对象身份不变——ipdb/__init__ 的 re-export 与 _eval/audit.py 值绑定
    靠同对象,严禁重新赋值)。"""
    sources = _discover_sources(_paths.data_dir())
    state = load_state(_paths.source_state_path())
    # #1747:许可停用(代码钉死)并进禁用集(见 _LICENSE_DISABLED 注)
    inst = Registry(sources=sources,
                    disabled=state["disabled"] | _LICENSE_DISABLED,
                    private_names=_private_names_with_data_decls(
                        _load_private_names(), sources),   # spec §4 + #1795:数据目录声明源 = 私源(单一公式,P1-5 评审)
                    key_types_enabled=state["key_types"],  # #1371:按类型总开关同源读入
                    pinned_disabled=_LICENSE_DISABLED)     # #1747:拒绝启用 + 落盘剔除
    # T4a-3:七张派生表的灌装序列收口到 _refill_derived_tables(与运行期
    # 重扫共用,公式不抄两份;终态与原先的内联序列逐项相同)。
    _refill_derived_tables(sources)
    return inst


# ── 运行期重新扫描(T4a-3)──────────────────────────────────────

# 两次扫描不交错的模块级锁(阻塞等):扫描 + 切换不是原子的,两个并
# 发重扫会互踩合并结果。池由接口层换(applied 为真才调),不在本锁内。
_rescan_lock = threading.Lock()


def _rescan_rel_path(p, data_dir: Path) -> str:
    """声明文件路径转相对数据目录的展示路径(如 sources.d/foo.yaml);
    不在数据目录下(异常路径)原样返回,不让展示层炸。"""
    try:
        return str(Path(p).relative_to(data_dir))
    except (ValueError, TypeError):
        return str(p)


def rescan_data_sources() -> dict:
    """运行期重新扫描数据目录并切换注册表(#1797 T4a-3;接口触发在
    T4a-4 接线)。合并算法(design-T4 §B):

    旧数据源 = 注册表里 declared_in == "data" 的源(按名、按路径索引)
    新合法源 = scan_data_sources 的实例(名字互不相同)
      旧名单没这个名字        → added
      同名同路径哈希同        → unchanged(保留旧对象:在跑的任务、
                                  缓存都攥着旧对象,不动最省事)
      同名同路径哈希不同      → updated(换对象;url/filename 变 →
                                  全量重建,否则 rebuild_only——LMDB
                                  按旧定义解析,定义改了必须重建)
      同名不同路径            → added,旧文件记 superseded
    剩下的旧数据源:文件还在但不合法了 → error(旧定义继续跑,裁决 Q5);
                      文件不在了       → removed

    坏文件按文件生效(记错不进名单,上一版好的照跑);跨文件约束不过
    (转载关系/发布者声明炸)时整批不生效:注册表、派生表、池都不动,
    applied=False 并带原因。在飞任务先取消(manager.cancel)再摘源;
    状态还在飞的(取消是打标记,要等任务到检查点才停)不自动入队刷新,
    原因里请人在该行点更新。禁用残留只清这次被摘的名字。返回字典形状
    与 T4a-4 的 RescanResultOut 一致(pool 块由 backend/routers/sources.py 的 _rescan_and_recycle_locked 填)。
    """
    from ._declarations import scan_data_sources
    from ._task_state import TASK_STATES_IN_FLIGHT
    with _rescan_lock:
        data_dir = _paths.data_dir()
        scan = scan_data_sources(data_dir)
        old = [s for s in default.sources()
               if getattr(s, "declared_in", None) == "data"]
        old_by_name = {s.name: s for s in old}
        files: list[dict] = []
        new_data: list = []
        changed: list[str] = []
        dropped: set[str] = set()
        superseded_paths: set[str] = set()
        touched_names: set[str] = set()
        enqueue_plan: list[tuple[str, bool | None]] = []   # (名, rebuild_only|None=added)

        def _kind(path: str) -> str:
            return "py" if str(path).endswith(".py") else "yaml"

        for inst in scan.instances:
            # P1-3(review-1797-t4a-3):仓内声明的源(declared_in ==
            # "repo")不在重算范围——只重算数据目录半边,不过滤会把仓内
            # 源当成新增,每次重扫入队一次全量下载、注册表同名两份。
            if getattr(inst, "declared_in", None) != "data":
                continue
            path = str(getattr(inst, "declaration_path", "?"))
            rel = _rescan_rel_path(path, data_dir)
            prev = old_by_name.get(inst.name)
            if prev is not None and \
                    getattr(prev, "declaration_path", "") == path:
                if getattr(prev, "declaration_sha256", None) == \
                        getattr(inst, "declaration_sha256", None):
                    files.append({"file": rel, "kind": _kind(path),
                                  "name": inst.name, "status": "unchanged",
                                  "line": 1, "reason": None})
                    # unchanged 连源对象都不换:旧对象续用(在跑的任务、
                    # 缓存都攥着它),照常进新名单与派生表候选。
                    new_data.append(prev)
                    continue
                # 同名同路径哈希不同 = 文件改了:换对象,保留启停状态
                status = "updated"
                new_data.append(inst)
                changed.append(inst.name)
                touched_names.add(inst.name)
                url_changed = (
                    getattr(prev, "url", None) != getattr(inst, "url", None)
                    or getattr(prev, "filename", None)
                    != getattr(inst, "filename", None))
                enqueue_plan.append((inst.name, False if url_changed else True))
            else:
                status = "added"
                new_data.append(inst)
                changed.append(inst.name)
                # P2-6 残留(review-1797-t4a-3-r2):added 名字也要进取消/
                # 在飞判定——跨两次扫描「删了又加」时旧任务不被取消,
                # 入队会被同源去重吞掉;全新名字在 manager 任务表查不到,自然空转。
                touched_names.add(inst.name)
                enqueue_plan.append((inst.name, None))
                if prev is not None:
                    # 同名顶替:新文件顶掉旧文件,旧路径记 superseded
                    old_path = str(getattr(prev, "declaration_path", ""))
                    superseded_paths.add(old_path)
                    dropped.add(prev.name)
                    changed.append(prev.name)
                    files.append({
                        "file": _rescan_rel_path(old_path, data_dir),
                        "kind": _kind(old_path), "name": prev.name,
                        "status": "superseded", "line": 1,
                        "reason": f"被 {rel} 的同名源顶替"})
            files.append({"file": rel, "kind": _kind(path), "name": inst.name,
                          "status": status, "line": 1, "reason": None})

        err_by_file: dict[str, list[dict]] = {}
        for e in scan.errors:
            err_by_file.setdefault(e["file"], []).append(e)
        # 错误按文件列(校验不过 / .py 导入失败 / 元数据门);被顶替的
        # 旧文件错误并进那条 superseded 条目的 reason,不另开 error 条。
        for efile, errs in err_by_file.items():
            sup = next((f for f in files if f["status"] == "superseded"
                        and _rescan_rel_path(efile, data_dir) == f["file"]),
                       None)
            first = errs[0]
            if sup is not None:
                sup["reason"] = (f"{sup['reason']};校验错误: "
                                 f"{first['reason']}")
                continue
            files.append({"file": _rescan_rel_path(efile, data_dir),
                          "kind": _kind(efile),
                          "name": None, "status": "error",
                          "line": first.get("line", 1),
                          "reason": first["reason"]})

        # 剩下的旧数据源:文件还在但不合法 → error 并续用上一版好的
        # 对象(P1-1,裁决 Q5;错误循环已按文件写了一行 error,P2-5
        # 只回填名字不另开一行);文件还在但已不再声明它(同文件改名 /
        # 多类 .py 删了一个类)→ removed(P1-2);文件不在 → removed。
        carried = {s.name for s in new_data}
        for prev in old:
            path = str(getattr(prev, "declaration_path", ""))
            if prev.name in carried or path in superseded_paths:
                continue
            rel = _rescan_rel_path(path, data_dir)
            if not Path(path).exists():
                files.append({"file": rel, "kind": _kind(path),
                              "name": prev.name, "status": "removed",
                              "line": 1, "reason": None})
                dropped.add(prev.name)
                changed.append(prev.name)
                continue
            errs = err_by_file.get(path)
            if not errs:
                files.append({"file": rel, "kind": _kind(path),
                              "name": prev.name, "status": "removed",
                              "line": 1,
                              "reason": "文件里已无此源的定义"})
                dropped.add(prev.name)
                changed.append(prev.name)
                continue
            first = errs[0]
            existing = next((f for f in files
                             if f["file"] == rel
                             and f["status"] == "error"), None)
            if existing is not None:
                # 第 5 节(review-1797-t4a-3-r2):多类 .py 整文件变坏时
                # 多个续用旧源共用这一行,name 只填一次,不互相覆盖;
                # reason 从 first['reason'] 重建,后缀天然不重复追加。
                if existing["name"] is None:
                    existing["name"] = prev.name
                existing["reason"] = (f"{first['reason']};沿用上一版"
                                      f"好的定义继续跑")
            else:
                files.append({"file": rel, "kind": _kind(path),
                              "name": prev.name, "status": "error",
                              "line": first.get("line", 1),
                              "reason": (f"{first['reason']};沿用上一版"
                                         f"好的定义继续跑")})
            new_data.append(prev)   # 旧对象续用,进候选与注册表(P1-1)

        for sk in scan.skipped:
            files.append({"file": _rescan_rel_path(sk.get("file", "?"),
                                                    data_dir),
                          "kind": "py", "name": None,
                          "status": "skipped", "line": 1,
                          "reason": sk.get("reason")})

        changed = list(dict.fromkeys(changed))   # 去重保序(同名顶替同现)
        if not changed:
            return {"applied": False, "changed": [],
                    "not_applied_reason": None, "files": files}

        # 先算后写:派生表重算抛错(转载关系/发布者声明自洽不过)→
        # 整批不生效,注册表与七张表一个都不动,在飞任务也不取消
        # (P2-1,review-1797-t4a-3:取消块在提交之前会白杀任务)。
        candidates = ([s for s in default.sources()
                       if getattr(s, "declared_in", None) != "data"]
                      + new_data)
        try:
            _refill_derived_tables(candidates)
        except RuntimeError as e:
            return {"applied": False, "changed": [],
                    "not_applied_reason":
                        f"{e} —— 盘上这个状态下次重启也起不来,"
                        f"重启前请修复或移走相干声明文件",
                    "files": files}

        # P2-8(review-1797-t4a-2,二审 P2 挪位):已不在盘上的 .py 文件
        # 对应模块回收(sys.modules 与 _OUR_DATA_MODULES 去除),重扫不留
        # 常驻旧模块。放在派生表重算成功之后:整批不生效时旧实例的
        # 模块还要继续用,不能提前 pop。
        import sys as _sys
        from ._declarations import _OUR_DATA_MODULES
        for prev in old:
            path = str(getattr(prev, "declaration_path", ""))
            if path.endswith(".py") and not Path(path).exists():
                modname = "ipdb._sources._data_" + Path(path).stem
                _sys.modules.pop(modname, None)
                _OUR_DATA_MODULES.discard(modname)

        # 在飞任务先取消(打标记,任务到自己检查点才停)。以取消之后的
        # 状态为准(P1-4,review-1797-t4a-3):已派发未翻态的任务取消前
        # 读到的也是 queued,取消后仍在在飞四态 = 取消只是打了标记,
        # 不自动入队刷新(入队会被同源去重吞掉)。
        in_flight_running: set[str] = set()
        for name in sorted(touched_names | dropped):
            tid = manager.active_task_id(name)
            if not tid:
                continue
            manager.cancel(tid)
            try:
                state = manager.task_state(tid)
            except Exception:
                state = None
            if state is not None and state in TASK_STATES_IN_FLIGHT:
                in_flight_running.add(name)

        old_candidates = list(default.sources())
        try:
            default.apply_data_sources(new_data, dropped)
        except Exception:
            # 落盘禁用态失败等(P2-4,review-1797-t4a-3):内存半边可能
            # 已变,用切换前的旧名单回灌一次派生表,保持表与注册表一致
            # 再抛。
            _refill_derived_tables(old_candidates)
            raise
        for name, rebuild_only in enqueue_plan:
            if name in in_flight_running:
                # P2-6:顶替 / 删了又加同样可能撞上在跑任务,一样写原因
                for f in files:
                    if f["name"] == name and f["status"] in ("added",
                                                             "updated"):
                        f["reason"] = ("已请求取消在跑的任务,"
                                       "请稍后在该行点更新")
                continue
            # P2-7:逐名兜底,入队失败写进该行 reason,不拖累后面的源
            try:
                if rebuild_only is None:
                    manager.enqueue_one_detached(name)
                else:
                    manager.enqueue_one_detached(name,
                                                 rebuild_only=rebuild_only)
            except Exception as e:
                for f in files:
                    if f["name"] == name and f["status"] in ("added",
                                                             "updated"):
                        f["reason"] = f"入队失败: {type(e).__name__}: {e}"
        return {"applied": True, "changed": changed,
                "not_applied_reason": None, "files": files}


# --- UpdateManager 组装处 ---
# UpdateManager 类在 _tasks.py;本模块下方用它组装 manager 单例
# (resolve_source / lock_for 绑缺省实例 default),顺带可供
# `from ipdb._registry import UpdateManager` 使用(仓内无此调用方)。
# _tasks.py 的导入链不经 _registry,无循环导入。
from ._tasks import UpdateManager
from ._memory_valve import MemoryValve, initial_capacity
import psutil as _psutil

_total_gb = _psutil.virtual_memory().total / 1e9
_ceiling = initial_capacity(_total_gb)
valve = MemoryValve(ceiling=_ceiling)

# 显式初始化(#556 9b):import 期造好缺省实例——发现源、读禁用态、读
# 私源 env、灌装共享表,时序与 9a 前 import 期逐字相同。manager 在其后
# 组装,绑定 default 的绑定方法。
default = build_default_registry()

_concurrency = int(os.environ.get("IP_RADAR_UPDATE_CONCURRENCY", "3"))
manager = UpdateManager(
    resolve_source=default.find_source,
    lock_for=default._update_lock_for,
    concurrency=max(1, _concurrency),
    valve=valve,
)


# ── 模块层转发(#556 9b)────────────────────────────────────────
# 下列每个函数与 Registry 的同名方法同签名,函数体一行转发到缺省实例
# default。转发里的 default 是模块全局、每次调用重新解析——测试
# monkeypatch.setattr(ipdb._registry, "default", inst) 即对所有经模块名
# 的调用方生效;模块名本身被 patch 时(如 pin load_db)同样只在
# 「调用时按模块属性取」的调用方生效,与 9a 前的模块全局语义逐点一致。
# 生产调用方(main.py/ipdb.__init__/_batch_pool/_scan/_eval/子进程脚本)
# 零改动。


def sources() -> tuple:
    return default.sources()


def version() -> int:
    return default.version()


def disabled_names() -> frozenset[str]:
    return default.disabled_names()


def strategies() -> dict:
    return default.strategies()


def install_sources(sources: list) -> None:
    default.install_sources(sources)


def set_disabled(names) -> None:
    default.set_disabled(names)


def set_private_names(names) -> None:
    default.set_private_names(names)


def swap_strategies(table: dict) -> None:
    default.swap_strategies(table)


def _invalidate_caches() -> None:
    default._invalidate_caches()


def private_source_names() -> frozenset[str]:
    return default.private_source_names()


def resolve_allowed(requested: list[str] | None) -> frozenset[str]:
    return default.resolve_allowed(requested)


def known_source_names() -> list[str]:
    return default.known_source_names()


def is_enabled(name: str) -> bool:
    return default.is_enabled(name)


def enabled_sources() -> list:
    return default.enabled_sources()


def _org_hook_sources() -> list:
    return default._org_hook_sources()


def _asset_hook_sources() -> list:
    return default._asset_hook_sources()


def _service_hook_sources() -> list:
    return default._service_hook_sources()


def db_loaded() -> bool:
    return default.db_loaded()


def source_info(source) -> dict:
    return default.source_info(source)


def list_sources() -> list[dict]:
    return default.list_sources()


def find_source(name: str):
    return default.find_source(name)


def _update_lock_for(name: str) -> threading.Lock:
    return default._update_lock_for(name)


def stale_source_names() -> list[str]:
    return default.stale_source_names()


def sources_needing_rebuild() -> list[str]:
    return default.sources_needing_rebuild()


# ── 孤儿库可见性(只报不删,#1970,#1968 裁决 B)──────────────────

def orphan_store_dirs(data_dir: Path | None = None,
                      sources: list | None = None) -> list[tuple[str, int]]:
    """数据目录一层直下没有源认领的库条目清单 [(源文件名, 字节)]。

    条目名 → filename 的逆推用 `_purge_removed_source.
    _reverse_residue_entry`(#1799 的同一判法,review-1976 P0-1:自写
    正则把 `known.txt.lmdb.ptr` 判成 base `known.txt.lmdb`,现役源每个
    指针都成假孤儿):按最长族后缀(`.strkeys.lmdb` / `.v6.lmdb` /
    `.lmdb`)取最右出现,尾巴只许空或以点开头,返回 filename——
    纪元目录、`.ptr` / `.rev` / `.count` 等散件全部归并进同一
    filename。暂存 `.new.<pid>` 形态逆推不出(#1799 口径),不认。

    认领集合(键就是 filename,v6 / strkeys 族已被逆推折回):显式传
    `sources` 时用各源 filename;缺省走 `_purge_removed_source.
    guard_filenames()`(注册表 ∪ 仓内源静态解析 ∪ 数据目录 sources.d
    静态解析,接住实例化失败的源,review-1976 P2-2;`LiveSetEmpty`
    回落 = 仓内源静态解析 ∪ `registered_filenames()`,review-1976
    P3-1:LiveSetEmpty 只从数据目录声明那一路抛,仓内源静态解析本来
    拿得到,整条回落反而会多报实例化失败的仓内源)。缺省路径认领集合
    为空时拒报(review-1976 P3-2:空集 = 源发现整批出问题,「不在
    集合里」不再证明「已撤源」,宁拒勿报,与 #1799 清盘同一立场;
    显式传 sources 的路径不受影响,由调用方负责)。许可停用源
    (`_LICENSE_DISABLED` = greensnow / ip2proxy)的 filename 从认领
    集合里排除——它们不会被重建,"will not be rebuilt or cleaned"
    对它们成立,库也列为无源认领(review-1976 P2-1 口径,所有者
    #1968 删除清单就是 8 个纪元目录 = 4 族 × v4/v6,含这两族)。
    撤源残留(#1845 撤出 iptoasn)旧库因此被判孤儿,正是本判定要抓
    的典型。

    字节数 = 逐文件 apparent size 之和(不含目录项;符号链接不跟;
    会小于 du 的块计数口径,LMDB 稀疏文件尤其明显——与
    `_purge_removed_source` 的说法同一口径,review-1976 P3-6)。
    只读，不删不改任何条目(#1970:所有者亲手按清单删)。缺省路径实测
    118.6 ms / 生产镜像 1565 项、出孤儿 4 族(2026-12-25,
    .eval-prod-data 只读计时，含 guard_filenames 静态解析;哲学 6:
    性能结论带实测数字)。"""
    if data_dir is None:
        data_dir = _paths.data_dir()
    from ._purge_removed_source import (
        LiveSetEmpty,
        _reverse_residue_entry,
        guard_filenames,
        live_source_filenames,
        registered_filenames,
    )
    if sources is None:
        try:
            claimed: set[str] = set(guard_filenames())
        except LiveSetEmpty:
            # review-1976 P3-1:只丢数据目录声明那一路,仓内源静态
            # 解析与注册表都保留(见 docstring)。
            claimed = set(live_source_filenames(
                Path(__file__).resolve().parent / "_sources")) \
                | set(registered_filenames())
        if not claimed:
            raise ValueError(
                "orphan store check: claim set is empty; refusing to "
                "report (an empty claim set would flag every store as "
                "orphan) — review-1976 P3-2")
        sources = default.sources()
    else:
        claimed = {fn for s in sources
                   if (fn := getattr(s, "filename", None))}
    lic_disabled = {s.filename for s in sources
                    if getattr(s, "name", None) in _LICENSE_DISABLED
                    and getattr(s, "filename", None)}
    claimed -= lic_disabled
    # 同一 filename 的多条目(纪元目录 + 散件)并成一条,字节数合并:
    # 报告按「库族」计,不把一个旧源的各碎片数成几个孤儿。
    sizes: dict[str, int] = {}
    try:
        entries = sorted(os.scandir(data_dir), key=lambda e: e.name)
    except OSError:
        return []
    for e in entries:
        base = _reverse_residue_entry(e.name)
        if base is None or base in claimed:
            continue
        size = 0
        try:
            if e.is_dir(follow_symlinks=False):
                for dirpath, _dirs, files in os.walk(e.path):
                    for fn2 in files:
                        p = os.path.join(dirpath, fn2)
                        if not os.path.islink(p):
                            size += os.lstat(p).st_size
            elif e.is_file(follow_symlinks=False):
                size = e.stat(follow_symlinks=False).st_size
        except OSError:
            pass
        sizes[base] = sizes.get(base, 0) + size
    return sorted(sizes.items())


def warn_orphan_stores(data_dir: Path | None = None,
                       sources: list | None = None) -> None:
    """孤儿库一行 WARNING(只报不删;#1970,#1968 裁决 B 的代码部分)。

    无孤儿时静默(空目录/全部认领不发声)。超 10 个列前 10 个
    文件名 + `+K more`,一行讲完,不做多行狂轰。整个检查套在
    try/except Exception 里记一行 warning 不阻塞启动(review-1976
    P3-1,照 `_log_eval_dir_startup` 的契约:`lifespan` 里 `_startup`
    不在 try 内,这里不能往外抛)。"""
    try:
        found = orphan_store_dirs(data_dir, sources)
        if not found:
            return
        names = [n for n, _ in found]
        total = sum(b for _, b in found)
        shown = names[:10]
        listing = ", ".join(shown)
        more = len(names) - len(shown)
        if more:
            listing += f", +{more} more"
        logger.warning(
            "orphan stores: %d stores (~%d MiB) have no source that will "
            "rebuild them (removed source or license-disabled) and will "
            "not be rebuilt or cleaned: %s",
            len(names), total // (1024 * 1024), listing)
    except Exception as e:   # noqa: BLE001 - 提示性检查绝不挡启动
        logger.warning("orphan store check skipped: %r", e)


def enabled_offline_sources() -> list:
    return default.enabled_offline_sources()


def needs_rebuild_of(source) -> bool:
    return default.needs_rebuild_of(source)


def set_source_enabled(name: str, enabled: bool) -> dict:
    return default.set_source_enabled(name, enabled)


def set_key_type_enabled(key_type: str, enabled: bool) -> dict:
    """按类型总开关(#1371):模块级转发,照上方 set_source_enabled。"""
    return default.set_key_type_enabled(key_type, enabled)


def key_types_state() -> dict:
    return default.key_types_state()


def is_key_type_enabled(key_type: str) -> bool:
    return default.is_key_type_enabled(key_type)


def load_db() -> None:
    default.load_db()


def ingest(inp: LookupInput, source, raw) -> None:
    default.ingest(inp, source, raw)


def collect(ip: str, addr=None, *,
            allowed_sources: frozenset[str] | None = None) -> LookupInput:
    return default.collect(ip, addr, allowed_sources=allowed_sources)


def lookup_key(key: str, *,
               allowed_sources: frozenset[str] | None = None,
               enforce_key_types: bool = True) -> dict:
    return default.lookup_key(key, allowed_sources=allowed_sources,
                              enforce_key_types=enforce_key_types)


def lookup_key_with_input(key: str, *,
                          allowed_sources: frozenset[str] | None = None,
                          asof: float | None = None,
                          enforce_key_types: bool = True) -> tuple[dict, LookupInput, list[Group]]:
    """模块级转发(照上方 lookup_key):给端点用,不另建注册表实例。"""
    return default.lookup_key_with_input(key, allowed_sources=allowed_sources,
                                         asof=asof,
                                         enforce_key_types=enforce_key_types)


def lookup_with_input(ip: str, allowed_sources: frozenset[str] | None = None, *,
                      asof: float | None = None) \
        -> tuple[LookupResult, LookupInput | None, list[Group] | None]:
    """模块级转发(照上方 lookup_key):给端点用,不另建注册表实例。"""
    return default.lookup_with_input(ip, allowed_sources, asof=asof)


def reverse_lookup(mode: str, entry: str, **kwargs) -> dict:
    return default.reverse_lookup(mode, entry, **kwargs)

def related_objects(result: dict, *,
                    allowed_sources: frozenset[str] | None = None) -> list[dict]:
    """模块级转发(照上方 lookup_key):给端点用,不另建注册表实例。"""
    return default.related_objects(result, allowed_sources=allowed_sources)


def fuse(inp: LookupInput, *, asof: float | None = None) -> LookupResult:
    return default.fuse(inp, asof=asof)


def fuse_items(ip: str, items, *,
               asof: float | None = None) -> LookupResult:
    return default.fuse_items(ip, items, asof=asof)


def lookup(ip: str, allowed_sources: frozenset[str] | None = None, *,
           asof: float | None = None) -> LookupResult:
    return default.lookup(ip, allowed_sources, asof=asof)


def get_status(allowed: frozenset[str] | None = None) -> dict:
    return default.get_status(allowed)


# #2116:重建提交后新库加载失败的照实报。半角逗号/冒号/括号;行式 =
# 前缀 + ": " + 逐源「名(已 X.X 小时)」,最旧的排最前;全部经
# reload_failed_warning_line 出,db-status 绝不 500。
RELOAD_FAILED_WARN_PREFIX = "新库加载失败,仍在用上一纪元"


def reload_failed_warning_line(sources, *, now=None) -> "str | None":
    """把 reload_failed 状态非空的源拼成一行告警;无人失败返回 None。
    异常兜底(fail-soft):任何异常只记日志返回 None —— 调用方只有
    Registry.get_status 一处,告警组件不许反向拖垮 db-status。源名来自调用方
    已按 allowed 收窄的名单(与 stale_sources 同一道隔离线,私源名
    不向未点名者泄露)。reload_failed_at 只记第一次失败时刻,行内
    「已 X.X 小时」因此不随连续失败刷新(照实报首次故障距今)。"""
    try:
        now = time.time() if now is None else now
        rows = [(s.reload_failed_at, s.name) for s in sources
                if getattr(s, "reload_error", None)
                and getattr(s, "reload_failed_at", None) is not None]
        if not rows:
            return None
        rows.sort()                              # 最旧的排最前
        parts = [f"{name}(已 {(now - at) / 3600.0:.1f} 小时)"
                 for at, name in rows]
        return f"{RELOAD_FAILED_WARN_PREFIX}: " + ", ".join(parts)
    except Exception:                            # noqa: BLE001 — fail-soft
        logger.exception("reload_failed_warning_line failed")
        return None


def roster() -> list[str]:
    return default.roster()


if __name__ == "__main__":
    print("\n".join(roster()))
