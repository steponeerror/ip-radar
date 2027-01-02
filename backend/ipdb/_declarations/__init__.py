"""声明文件与数据目录源的唯一主人(原 ``ipdb/_declarations.py``,#1795 T1 起)。

- 职责:读 YAML 声明文件(一源一文件),校验后编译成与 Python 源类同构的
  IpListSource / CsvSource 动态类实例,并入发现期;只读,不下载、不重建、不写文件。
- 入口:包外只用 ``__all__`` 里的名字;命令行自检 ``python -m ipdb._declarations
  --validate [--data-dir <路径>]`` 照旧(不依赖注册表,任一文件有错退出码 1)。
- 改它先读:``tests/source_infra/test_declarations.py`` 与 ``doc/SOURCE-ADMISSION.md``。
- 不要放:源类实现(在 ``ipdb/_sources/``)、许可闭集的消费方(``scripts/check_data_license.py``,
  它按 AST 读本文件的 ``ALLOWED_LICENSES``)。

词汇表 v1 与逐行解析规则的用户文档 = ``ipdb/sources.d/README.md``;
未知字段 = 校验失败(打错字不能静默通过)。
"""
from __future__ import annotations

import csv as _csv
import hashlib as _hashlib
import logging as _logging
import importlib as _importlib
import importlib.machinery as _importlib_machinery
import importlib.util as _importlib_util
import os as _os
import re as _re
import sys as _sys
import threading as _threading
from datetime import datetime as _dt
from datetime import timezone as _tz
from pathlib import Path as _Path
from types import ModuleType as _ModuleType
from typing import NamedTuple as _NamedTuple

import yaml as _yaml

# #1814:下载期丢行统计与表头核对的日志走模块 logger。
_log = _logging.getLogger(__name__)

from .._classification import CLASSIFICATION_TYPES
from .._evidence import ALL_KNOWN
# 键归一函数(#1859 票 A):声明键名单的归一与基类同源,不抄第二份。
from .._keys import normalize_domain, normalize_hash, normalize_url
from .._sources._base import (
    CsvSource, IpListSource, _list_line_is_ip, _parseable_ip,
    _reject_non_ip_tokens)
from .._source_state import KEY_TYPES   # 闭集只写一处(#1371 decisions D2)
from .._validate import metadata_problems as _metadata_problems

# 声明键类型 → 归一函数(#1859 票 A;键名单逐行取词后按声明的唯一
# 类型归一,不按值的长相猜——add-intel-source 技能键规则第 4 条)。
_KEY_NORMALIZERS = {"domain": normalize_domain, "url": normalize_url,
                    "hash": normalize_hash}

# ── 闭集 ────────────────────────────────────────────────────────────

# 许可闭集唯一主人(#1795 T1 引入第二份、#2181 收口):
# scripts/check_data_license.py 从这里 ast 读取(它自己那份手抄镜像已删;
# 两侧相等仍由测试钉住 tests/source_infra/test_declarations.py,防读取口
# 坏掉)。加值先补证据再改这里,只改这一处。
ALLOWED_LICENSES = {
    # SPDX 标准标识
    "CC-BY-4.0", "CC-BY-NC-4.0", "CC-BY-NC-SA-4.0", "CC-BY-NC-SA-2.5",
    "CC0-1.0", "MIT", "Unlicense", "MPL-2.0", "PDDL-1.0", "GPL-3.0",
    # #1741 第二组(Q26,2026-12-21 所有者裁「加」):证据见 facts-1741-licenses.md
    # (docs 仓 reports/2026-12-20-batch-1200/,2026-12-21 查证)
    "BSD-3-Clause",   # emerging_threats:数据文件头自带 BSD-3 全文
    "Apache-2.0",     # loldrivers:gh api magicsword-io/LOLDrivers license
    "CC-BY-SA-4.0",   # misakaio_chnroutes2:gh api misakaio/chnroutes2 license
    # 非标准条款:LicenseRef-<短名>(证据见 scripts/check_data_license.py 注)
    "LicenseRef-Abusech-Nonprofit",
    "LicenseRef-Spamhaus-Drop",
    "LicenseRef-StopForumSpam-NC",
    "LicenseRef-Dataplane-NC-Only",
    "LicenseRef-BinaryDefense-Banlist-NC",
    "LicenseRef-ThreatCluster-Community",
    "LicenseRef-EchelonLabs-ResearchFree",
    "LicenseRef-MyipMs-Copyright-Only",
    "LicenseRef-CAIDA-AUA",
    "LicenseRef-Codelake-FreeUse",
    "LicenseRef-MaxMind-GeoLite2-EULA",
    "LicenseRef-RIR-Whois-Terms",
    "LicenseRef-UserApproved-SelfHosted",
    "LicenseRef-Sgitf-Attribution-Pending",
    "LicenseRef-IPRadar-SelfCollected",
    "LicenseRef-IPRadar-Curated",
    # 未声明/无证据:不是清白,待所有者补证(#1622 工作日志)
    "unknown",
}

_CATEGORIES = ("geo_asn", "threat", "asset", "other")
_TIERS = ("A", "B", "C")
# verdict 空串(R4,字段映射方案 report.md 2026-12-22 推荐)= 只陈述
# 属性、不指控(弃权);拼写与 _evidence.py get_insert_data 里
# 「verdict="" 特判保留」的头注口径一致(R17A-1)。
_VERDICTS = ("malicious", "suspicious", "informational", "")
_PARSERS = ("ip_list", "csv")
_NAME_RE = _re.compile(r"^[a-z][a-z0-9_]*$")
# single_timestamp_means 合法值 = SourceBase 契约(tests/source_infra/
# test_single_timestamp_contract.py 同口径)。
_TS_MEANS = ("first_seen", "last_seen")

# 声明里会变成源类属性的键,以及每个键怎么从声明值变成类属性(#2138,所有者
# 2026-12-28 访谈 Q2c / Q3)。校验器查「未知键」用的 _TOP_KEYS 和 _compile
# 取值都只看这一张表;加一个声明键 = 这里加一行 + validate 里加它的规则。
# 取值方式:
#   value          原样
#   tuple          tuple(v)
#   dict           dict(v)
#   tuple_or_empty tuple(v or ());键没写也落成空元组
#   base_default   键没写时取 base 同名类属性(手写源那层的默认值,所有者 Q3)
#   if_present     写了就设(显式 null 也设),没写不设 → 继承基类
#   if_not_null    写了且非 null 才设(null 不盖基类缺省)
#   tuple_if_not_null  同 if_not_null,设时套 tuple
# 可选字段显式写 null 时「值非 None 才设」(评审 r2 P2-5:
# single_timestamp_means: null 会盖掉基类缺省 "first_seen",
# republishes: null 会在 tuple(None) 抛 TypeError)。
_DECL_ATTR_MODES: tuple[tuple[str, str], ...] = (
    ("name", "value"), ("url", "value"), ("filename", "value"),
    ("stale_days", "value"), ("category", "value"), ("reliability", "value"),
    ("provenance_tier", "value"), ("publisher", "value"),
    ("attribution", "dict"), ("data_license", "value"),
    ("authoritative_for", "tuple_or_empty"),
    ("infra_noise_filter", "base_default"),
    ("fields", "tuple"), ("classification_type", "value"),
    ("verdict", "value"),
    ("description", "if_present"), ("derived", "if_present"),
    ("republishes", "tuple_if_not_null"),
    ("refresh_period_h", "if_present"),
    ("honeypot_methodology", "if_present"),
    ("single_timestamp_means", "if_not_null"),
    ("cidr_rows", "if_present"),
)
# 不直接变成类属性、由 _compile 与样例校验按各自规则消费的声明键
# (形状键):parser / ip_list / csv / sample / evidence / key_types。
# #1859 票 A:key_types 是键类型声明(#1371
# KEY_TYPES 的子集,固定序;写了 = 这个源有键行)。词汇是公开接口
# (ADR 0030),拼写与取值不许自创。
_DECL_SHAPE_KEYS = frozenset({"parser", "ip_list", "csv", "sample",
                              "evidence", "key_types"})
# 顶层词汇表 v1(#1795 任务书 §3;不增不减,加字段走所有者裁决)
_TOP_KEYS = _DECL_SHAPE_KEYS | {k for k, _ in _DECL_ATTR_MODES}

_UNSET = object()


def _decl_attr(key: str, mode: str, doc: dict, base) -> object:
    """按 _DECL_ATTR_MODES 取一个键的类属性值;_UNSET = 这个键不设(继承基类)。"""
    if mode == "base_default":
        return doc[key] if key in doc else getattr(base, key)
    if mode == "tuple_or_empty":
        # 键没写也落成空元组(旧行为:attrs 里恒有 authoritative_for)。
        return tuple(doc.get(key) or ())
    if key not in doc:
        return _UNSET
    v = doc[key]
    if mode in ("if_not_null", "tuple_if_not_null") and v is None:
        return _UNSET
    if mode in ("tuple", "tuple_if_not_null"):
        return tuple(v)
    if mode == "dict":
        return dict(v)
    return v


_IP_LIST_KEYS = {"prefix", "split_on", "column", "strip_inline_comment",
                 "skip_lines"}
# csv 段词汇表 v2(#1813 M1):列映射只写在 columns 一个地方;T1 的
# min_count / category_column / extra_columns 三个键删除,分别由
# columns 里的 min / split / extra: 分组顶替——写成旧键 = 校验失败。
_CSV_KEYS = {"delimiter", "header", "skip_lines", "names", "ip_column",
             "keys", "columns", "empty_values", "unmapped",
             "include_reliability"}
# csv.keys 小节的子键(#1859 票 B,task-1859 §4.2):column 必填;
# type 与 type_column + type_values 二选一。
_CSV_KEYS_SECTION_KEYS = ("column", "type", "type_column", "type_values")
# extra 分组的保留键(STIX 导出与前端按名字读,#1813 §3):声明成
# 映射目标或列名都会撞读取方,一律校验失败。
_RESERVED_EXTRA_KEYS = ("indicator_stix_id", "group_stix_id", "retention")
# values 值表只许这两个目标(列原文不许直接当判定存,#1813 §3);
# date 选项只许这三个时间槽。下划线开头(native_types 同理)与
# reliability 一律不许当 columns 的目标——后者按行可靠度要源类
# per_row_reliability,声明词汇没有这个开关,存进去也不生效。
_VALUES_TARGETS = frozenset({"verdict", "classification_type"})
_DATE_TARGETS = frozenset({"first_seen", "last_seen", "domain_reg_date"})
_BOOL_TRUE = frozenset({"1", "true", "yes", "y", "t"})
_BOOL_FALSE = frozenset({"0", "false", "no", "n", "f"})
_INT_RE = _re.compile(r"^-?[0-9]+$")          # 严格整数:1_0 / +7 / 全角不认
_FLOAT_RE = _re.compile(r"^-?[0-9]+(\.[0-9]+)?$")   # 不带指数


def _csv_opts(opts: dict) -> dict:
    """csv 选项缺省值唯一出处(#1813 §4.9):校验器、编译器、表头名
    三处都经这里取,不许各自 opts.get("header", True)。"""
    o = dict(opts)
    o.setdefault("delimiter", ",")
    o.setdefault("header", True)     # T1 的 False 翻过来
    o.setdefault("skip_lines", 0)
    o.setdefault("empty_values", [""])
    o.setdefault("unmapped", "keep")
    o.setdefault("include_reliability", False)
    return o


def _csv_header_names(doc: dict) -> tuple[str, ...]:
    """csv 列名全集出处之一(header 为真取 sample.input 里第
    skip_lines 行 = 文件表头,review-1795-r2 P2-1:按 skip_lines 当
    下标,不是永远首行;否则取 names;都没有 → 空元组)。切格与
    去 BOM 与运行时同走 _header_cells(P2-4:样例带 BOM 时校验期和
    运行期不再对列名各说各话)。"""
    opts = _csv_opts(doc.get("csv") or {})
    if opts["header"]:
        lines = (doc.get("sample") or {}).get("input", "").splitlines()
        skip = opts["skip_lines"]
        if skip >= len(lines):
            return ()
        return tuple(_header_cells(lines[skip], opts["delimiter"]))
    names = opts.get("names") or ()
    return tuple(names)


def _csv_col_refs(opts: dict) -> tuple:
    """声明里全部列引用(#1814):ip_column + 每条映射的 from(顶层
    与 extra 分组)。名字引用在每次读文件时对真表头核对缺失;列号
    引用在下载期查「所有行里都不存在」。"""
    refs: list = []
    o = _csv_opts(opts)
    if "ip_column" in o:
        refs.append(o["ip_column"])
    keys_sec = opts.get("keys")
    if isinstance(keys_sec, dict):
        if keys_sec.get("column") is not None:
            refs.append(keys_sec["column"])
        if keys_sec.get("type_column") is not None:
            refs.append(keys_sec["type_column"])
    cols = opts.get("columns") or {}
    extra_group = cols.get("extra") if isinstance(cols.get("extra"), dict) \
        else {}
    for f, c in list(cols.items()) + list(extra_group.items()):
        if f == "extra":
            continue
        src = c if isinstance(c, (str, int)) else \
            (c.get("from") if isinstance(c, dict) else None)
        if src is not None:
            refs.append(src)
    return tuple(refs)


def _header_cells(header_line: str, delim: str) -> list[str]:
    """表头行文本 → 干净格子(#1814 §3.2 的输入一步):csv 切格、
    每格去首尾空白、第一格再去开头的 BOM——基类用 utf-8 打开,BOM
    会粘在第一个列名上。"""
    cells = [c.strip()
             for c in next(_csv.reader([header_line], delimiter=delim), [])]
    if cells:
        cells[0] = cells[0].lstrip("\ufeff")
    return cells


def _bind_header(cells: list[str],
                 declared_names: tuple,
                 *, from_names: bool = False) -> dict[str, int]:
    """表头格子 → 列名→列号对照(#1814 §3.2 纯函数,不依赖实例)。
    三种错收集齐一次抛 RuntimeError:格子重复列名、格子像地址或网段、
    声明的名字引用不在表头里。空格子不入对照也不查重(P2-9:报
    「重复列名 ''」看不出是无名列)。from_names 为真时格子来自声明
    的 names 而不是文件表头,地址样文案不再劝人改 header: false。"""
    bind: dict[str, int] = {}
    errs: list[str] = []
    for i, c in enumerate(cells):
        if not c:
            continue
        if c in bind:
            errs.append(f"表头重复列名 {c!r}(第 {bind[c] + 1} 列与"
                        f"第 {i + 1} 列)")
            continue
        if _parseable_ip(c):
            if from_names:
                errs.append(f"names 第 {i + 1} 格 {c!r} 像地址或网段")
            else:
                errs.append(f"表头第 {i + 1} 列 {c!r} 像地址或网段——"
                            "文件可能没有表头,改 header: false")
            continue
        bind[c] = i
    missing = [n for n in declared_names if n not in bind]
    if missing:
        errs.append(f"声明的列名不在表头里: {missing}(表头 = {cells})")
    if errs:
        raise RuntimeError("; ".join(errs))
    return bind


def _sample_bind(doc: dict) -> dict[str, int]:
    """样例首行(或 names)→ 列名对照(#1814):校验期 _sample_errors
    与直接喂 parse_row 的测试共用的对照表出处(校验期用样例,和
    #1813 一致);运行时对照来自真文件表头,不经过这里。"""
    opts = doc.get("csv") or {}
    o = _csv_opts(opts)
    # header:false 无 names 时声明里的引用全是列号,名字缺失核对只对
    # 名字引用做(列号由下载期的 int_refs 全程存在检查负责,#1814)。
    name_refs = tuple(r for r in _csv_col_refs(opts) if isinstance(r, str))
    if o["header"]:
        lines = (doc.get("sample") or {}).get("input", "").splitlines()
        line = lines[o["skip_lines"]] if o["skip_lines"] < len(lines) else ""
        return _bind_from_source(line, o.get("names") or (),
                                 o["delimiter"], name_refs)
    return _bind_from_source(None, o.get("names") or (),
                             o["delimiter"], name_refs)


def _bind_from_source(header_line: str | None, names: tuple, delim: str,
                      name_refs: tuple) -> dict[str, int]:
    """表头对照唯一入口(P2-4:切格 → 查重的口径只有一份,样例对照、
    真文件对照、下载期对照都经这里)。header 为真传 header_line
    (第 skip_lines 行文本);为假传 None,用声明的 names。"""
    if header_line is not None:
        cells = _header_cells(header_line, delim)
        return _bind_header(cells, name_refs)
    return _bind_header(list(names or ()), name_refs, from_names=True)


def _col_index(c, hdr: dict):
    """列引用(列名或 0 起列号)→ 列号(P2-2:校验器、编译器、样例覆盖
    检查共用,不许各算一遍——否则按列号写 values 时撞名校验漏报,
    运行时后写盖先写)。对照表 hdr 每次从当前文档的表头/names 算出
    传入,不冻结列号(M2 评审的 M1 接缝:M2 的 _decl_bind 换表后直
    接复用);列名不在表里取 None。"""
    if isinstance(c, str):
        return hdr.get(c)
    if isinstance(c, int):
        return c
    return None


def _col_keep_name(c, header_names: tuple[str, ...]) -> str | None:
    """列引用 → 留档名(进 extra / 报错文案用的名字):表头名,越界时
    col_<列号>(review-1813 P2-2 三处共用口径)。"""
    if isinstance(c, str):
        return c
    if isinstance(c, int):
        return header_names[c] if c < len(header_names) else f"col_{c}"
    return None


class _DeclCols:
    """一次读文件建一次的列对照小记录(#1814 P2-3):对照表、列号 → 名、
    名元组、已用列号集、min 门槛列号、逐映射换算结果——随对照表建一次,
    parse_row 每行只查不再造。引用换算不了当场抛(校验期已挡,这里是
    防线)。"""

    __slots__ = ("bind", "inv", "names", "used", "min_idx", "plan",
                 "ip_idx")

    def __init__(self, name: str, bind: dict, ip_ref, maps, min_refs):
        self.bind = bind
        self.inv = {i: n for n, i in bind.items()}
        self.names = tuple(n for _, n in sorted(bind.items()))
        miss = [r for r in (ip_ref, *min_refs)
                if r is not None and _col_index(r, bind) is None]
        if miss:
            raise RuntimeError(
                f"declared csv source {name}: 列引用 {miss} 不在表头对照里")
        self.ip_idx = _col_index(ip_ref, bind) \
            if ip_ref is not None else None
        plan = []
        used = {self.ip_idx} if self.ip_idx is not None else set()
        self.min_idx = {_col_index(r, bind) for r in min_refs}
        for f, ref, run in maps:
            idx = _col_index(ref, bind)
            if idx is None:
                raise RuntimeError(
                    f"declared csv source {name}: 列引用 {ref!r} "
                    "不在表头对照里")
            plan.append((f, run, idx))
            used.add(idx)
        self.plan = tuple(plan)
        self.used = frozenset(used)


def _evidence_field_kinds() -> dict[str, str]:
    """Evidence 每个字段的类型类别("int"/"float"/"bool"/"list"/"str")。

    类型出处只有这一处(读 Evidence 的类型标注,经 get_type_hints 解
    字符串注解),不另抄表;列映射的字段目标自动按它转换。"""
    import typing
    from dataclasses import fields
    from .._evidence import Evidence
    hints = typing.get_type_hints(Evidence)
    out: dict[str, str] = {}
    for f in fields(Evidence):
        t = hints[f.name]
        args = typing.get_args(t)
        base = next((a for a in args if a is not type(None)),
                    args[0] if args else t)
        if base is bool:
            kind = "bool"
        elif base is int:
            kind = "int"
        elif base is float:
            kind = "float"
        elif base in (list, tuple):
            kind = "list"
        else:
            kind = "str"
        out[f.name] = kind
    return out


# 布尔 / 列表字段从同一张 kinds 表推(P2-5:不另抄表)。
_FIELD_KINDS = _evidence_field_kinds()
_BOOL_FIELDS = frozenset(f for f, k in _FIELD_KINDS.items() if k == "bool")
_LIST_FIELDS = frozenset(f for f, k in _FIELD_KINDS.items() if k == "list")


def _evidence_field_names() -> frozenset[str]:
    from dataclasses import fields
    from .._evidence import Evidence
    return frozenset(f.name for f in fields(Evidence))


# ── 错误记账 ────────────────────────────────────────────────────────

# 数据目录声明文件的错误清单(模块级线程安全;T4 接口读)。
_ERR_LOCK = _threading.Lock()
_DATA_ERRORS: list[dict] = []


def record_data_error(err: dict) -> None:
    """追加一条数据目录声明错误(发现期之外的门用:_registry 的元数据
    契约门对数据目录声明源不炸、只记错,#1795 评审 P2-3)。"""
    with _ERR_LOCK:
        _DATA_ERRORS.append(err)


def declaration_errors() -> list[dict]:
    """数据目录声明文件的最近一次加载错误清单(文件/行号/原因)。"""
    with _ERR_LOCK:
        return list(_DATA_ERRORS)


def _record_errors(errors: list[dict]) -> None:
    with _ERR_LOCK:
        _DATA_ERRORS.clear()
        _DATA_ERRORS.extend(errors)


def repo_decl_dir() -> _Path:
    """仓内声明目录(ipdb/sources.d)。"""
    return _Path(__file__).parents[1] / "sources.d"


def data_decl_dir(data_dir: _Path) -> _Path:
    """数据目录声明目录($DATA_DIR/sources.d)。"""
    return _Path(data_dir) / "sources.d"


# ── 数据目录 .py 源(#1797 T4a-2)────────────────────────────────────

# 模块名前缀:下划线开头,仓内的清点循环(glob 后按 stem 跳过下划线)
# 不会把它当仓内源再扫一遍,也不会和仓内模块名撞。
_DATA_MOD_PREFIX = "ipdb._sources._data_"
_DATA_MOD_IDENT_RE = _re.compile(r"[A-Za-z_][A-Za-z0-9_]*\Z")
# 我们自己放进 sys.modules 的数据目录模块名(占用检查用:同名但不是
# 我们放的 = 真冲突,记错跳过;我们自己放的旧版 = 重载前先删)。
_OUR_DATA_MODULES: set[str] = set()


def _public_demo_active() -> bool:
    """公开演示模式开关:恰好等于 "1" 才算开,与 main.public_demo_enabled
    同一判法(那里在 FastAPI 层,这里 import 不到,两处相等由
    tests/source_infra/test_data_py_sources.py 的判法一致性用例钉住)。"""
    return _os.environ.get("IP_RADAR_PUBLIC_DEMO") == "1"


def data_py_sources_enabled() -> bool:
    """数据目录 .py 源开关(R1):IP_RADAR_DATA_PY_SOURCES 恰好等于 "0"
    才关,缺省与其余值都开;公开演示模式一律不加载——加载 .py 就是运行
    数据目录里的代码,权限和服务进程一样(演示站不扩大信任面)。"""
    if _public_demo_active():
        return False
    return _os.environ.get("IP_RADAR_DATA_PY_SOURCES") != "0"


class _NoCacheSourceFileLoader(_importlib_machinery.SourceFileLoader):
    """不写字节码缓存的加载器(P2-5,#1797 评审):exec_module 经
    SourceLoader.set_data 写 <数据目录>/sources.d/__pycache__,数据目录
    不是我们该写文件的地方(本模块「只读」红线);覆写 set_data 为
    no-op,每次加载都重新编译(加载只在启动期发生一次,编译开销可
    接受)。"""

    def set_data(self, path, data, *, _mode=0o666):
        pass


def _load_py_module(path: _Path,
                    errors: list[dict] | None = None) -> _ModuleType | None:
    """按模块名 ipdb._sources._data_<stem> 加载一个数据目录 .py 文件。

    返回模块对象;失败返回 None,错误 dict(文件/行号/原因)追加进
    errors(缺省记进 declaration_errors())。要点:
    - 先 import 命名空间包 ipdb._sources,保证相对导入的锚点在
      sys.modules(目录没有 __init__.py,仓内 102 个文件 21 种相对
      导入写法全靠 __package__ == "ipdb._sources" 成立,源文件不改);
    - 模块对象**先放进 sys.modules 再执行**(类定义里的 __module__、
      dataclass 查找都靠它);
    - exec_module 包 try/except BaseException:语法错误、类定义期抛的
      任何异常(含 SourceBase.__init_subclass__ 守卫的 TypeError)都在
      这里接住;手动执行不像正常 import 会自动回滚 sys.modules,必须
      自己 pop,否则留半截模块;
    - sys.modules 里已有不是我们放的同名模块 → 不执行,记错跳过。
    """
    stem = path.stem
    name = _DATA_MOD_PREFIX + stem
    if not _DATA_MOD_IDENT_RE.match(stem):
        return None   # 正路在 data_python_modules 先查并记错;这里兜底
    if name in _sys.modules and name not in _OUR_DATA_MODULES:
        err = {"file": str(path), "line": 1,
               "reason": f"模块名 {name} 已被其他模块占用,不加载"}
        if errors is None:
            record_data_error(err)
        else:
            errors.append(err)
        return None
    _importlib.import_module("ipdb._sources")
    if name in _sys.modules:
        # 上次加载或改文件后的重载:先删旧版再执行
        del _sys.modules[name]
    spec = _importlib_util.spec_from_file_location(
        name, path,
        loader=_NoCacheSourceFileLoader(name, str(path)))
    if spec is None or spec.loader is None:
        return None
    mod = _importlib_util.module_from_spec(spec)
    _sys.modules[name] = mod
    _OUR_DATA_MODULES.add(name)
    try:
        spec.loader.exec_module(mod)
    except BaseException as e:
        _sys.modules.pop(name, None)
        # P2-2(review-1797-t4a-3):执行失败的模块名也从我们的集合去除,
        # 集合只增不减会让占用检查的语义漂移。
        _OUR_DATA_MODULES.discard(name)
        line = 1
        tb = e.__traceback__
        while tb is not None:
            if tb.tb_frame.f_code.co_filename == str(path):
                line = tb.tb_lineno   # 取最里层命中帧的行号
            tb = tb.tb_next
        err = {"file": str(path), "line": line,
               "reason": f".py 源模块执行失败: {type(e).__name__}: {e}"}
        if errors is None:
            record_data_error(err)
        else:
            errors.append(err)
        return None
    return mod


def _data_source_classes(mod) -> list:
    """模块里「带 name 和 fields、__module__ 等于本模块名」的源类
    (与 _registry 清点循环同一筛选口径)。"""
    out = []
    for attr_name in dir(mod):
        obj = getattr(mod, attr_name)
        if (isinstance(obj, type) and hasattr(obj, "name")
                and hasattr(obj, "fields")
                and obj.__module__ == mod.__name__):
            out.append(obj)
    return out


def data_python_modules(
        data_dir: _Path, taken_names,
) -> tuple[list, list[dict], list[dict]]:
    """扫描并加载 $DATA_DIR/sources.d/*.py(T4a-2)。

    返回 (模块列表, 错误清单, 跳过清单);不直接写 declaration_errors()
    ——记录时机由调用方定(_discover_sources 的 .py 错误要等
    scan_data_sources 记完 YAML 错误后并入的由 scan 自己做;循环期
    攒的错在 scan 返回后补记,避免被它开头的清空冲掉)。

    每个模块里「带 name 和 fields、__module__ 等于本模块名」的类打三个
    类属性:declared_in="data"、declaration_path、declaration_sha256
    (文件字节的 sha256 十六进制);源名在 taken_names(仓内 Python 源
    名)里的 → 记错、不打标记,清点循环靠 declared_in 缺席跳过它。
    一个文件多个源类全部认,增、改、删都以文件为单位。
    """
    errors: list[dict] = []
    skipped: list[dict] = []
    py_dir = data_decl_dir(data_dir)
    if not py_dir.is_dir():
        return [], errors, skipped
    # 跳过清单按文件各一条(P2-2,#1797 评审):先 glob 出每个 .py
    # 文件,逐文件记 {file, kind, status, reason},不再整目录一条——
    # 运营按文件核对着陆面(哪些文件没被加载)比按目录一眼可读。
    if not data_py_sources_enabled():
        reason = ("公开演示模式不加载 .py 源文件" if _public_demo_active()
                  else "开关关闭(IP_RADAR_DATA_PY_SOURCES=0)")
        for p in sorted(py_dir.glob("*.py")):
            skipped.append({"file": str(p), "kind": "py",
                            "status": "skipped", "reason": reason})
        return [], errors, skipped
    mods: list = []
    for p in sorted(py_dir.glob("*.py")):
        if not _DATA_MOD_IDENT_RE.match(p.stem):
            errors.append({
                "file": str(p), "line": 1,
                "reason": f"文件名去扩展名后不是合法 Python 标识符: "
                          f"{p.stem!r}"})
            continue
        errs: list[dict] = []
        mod = _load_py_module(p, errs)
        errors.extend(errs)
        if mod is None:
            continue
        mods.append(mod)
        sha = _hashlib.sha256(p.read_bytes()).hexdigest()
        for cls in _data_source_classes(mod):
            if cls.name in taken_names:
                errors.append({
                    "file": str(p), "line": 1,
                    "reason": f"源名 {cls.name!r} 与已加载源重名,不进名单"})
                continue
            cls.declared_in = "data"
            cls.declaration_path = str(p)
            cls.declaration_sha256 = sha
    return mods, errors, skipped


def _py_data_instances(mods, data_dir) -> tuple[list, list[dict]]:
    """独立扫描入口(scan_data_sources 不带 python_modules)的 .py 类
    实例化 + 元数据门,口径同 _registry._discover_sources 单循环的数据
    目录分支:实例化失败、契约不过、彼此重名都记错跳过,不炸。发现期
    不走这里——实例化在 _registry 的清点循环里做,同一份类不实例化
    两遍。"""
    instances, errs = [], []
    seen: set[str] = set()
    for mod in mods:
        for cls in _data_source_classes(mod):
            if getattr(cls, "declared_in", None) != "data":
                continue   # 重名被拒打标记 → 不进名单
            if cls.name in seen:
                errs.append({"file": getattr(cls, "declaration_path", "?"),
                             "line": 1,
                             "reason": f"源名 {cls.name!r} 与数据目录 .py "
                                       f"源重名,不进名单"})
                continue
            try:
                inst = cls(data_dir=data_dir)
            except Exception as e:
                errs.append({"file": getattr(cls, "declaration_path", "?"),
                             "line": 1,
                             "reason": f"实例化失败: {type(e).__name__}: {e}"})
                continue
            probs = _metadata_problems(inst)
            if probs:
                errs.append({"file": getattr(inst, "declaration_path", "?"),
                             "line": 1,
                             "reason": f"metadata_problems: {probs}"})
                continue
            seen.add(cls.name)
            instances.append(inst)
    return instances, errs


def move_data_source_aside(path, data_dir: _Path, *, now=None) -> _Path:
    """把数据目录里的一份源文件搬进 sources.d.removed/(R2;调它的接口
    在 T4a-4)。目标名 = `<UTC 时间戳>-<内容短哈希前 8 位>-<原文件名>`,
    同一文件名多次移除不互撞;同秒同内容再加序号兜底。注意:
    一个 .py 文件里有多个源时,移除其中一个等于搬走整个文件,同文件的
    其余源一并移除。now:只给测试用的时钟缝(无参可调用,返回 aware
    datetime),缺省 None = 生产 UTC now;测试据此冻结时钟,不 patch
    模块私名(#557 私名 patch 基线门,review-1797-t4a-3 接续)。"""
    removed = _Path(data_dir) / "sources.d.removed"
    removed.mkdir(parents=True, exist_ok=True)
    stamp_dt = now() if now is not None else _dt.now(_tz.utc)
    stamp = stamp_dt.strftime("%Y%m%dT%H%M%SZ")
    # P2-7(review-1797-t4a-2):秒级时间戳同秒同名会互相覆盖(os.replace
    # 静默盖掉备份),目标名再加文件内容短哈希;同内容同秒极端重入再加
    # 序号兜底,反复加删不互相覆盖(design D 节)。
    digest = _hashlib.sha256(_Path(path).read_bytes()).hexdigest()[:8]
    target = removed / f"{stamp}-{digest}-{_Path(path).name}"
    seq = 1
    while target.exists():
        target = removed / f"{stamp}-{digest}-{seq}-{_Path(path).name}"
        seq += 1
    _os.replace(path, target)
    return target


# ── 行号定位 ────────────────────────────────────────────────────────

def _line_index(text: str) -> dict[str, int]:
    """YAML 键路径 → 首次出现的 1 起行号(顶层键与二层键如 ``csv.ip_column``)。

    校验错误要带行号(启动即炸消息与 --validate 输出同款);yaml.safe_load
    不回行号,这里按缩进栈自扫一遍,只认 ``key:`` 形状的首个出现。"""
    idx: dict[str, int] = {}
    stack: list[tuple[int, str]] = []
    for no, line in enumerate(text.splitlines(), 1):
        m = _re.match(r"^(\s*)([A-Za-z_][A-Za-z0-9_]*):", line)
        if not m:
            continue
        indent = len(m.group(1))
        key = m.group(2)
        while stack and stack[-1][0] >= indent:
            stack.pop()
        path = ".".join(k for _, k in stack + [(indent, key)])
        idx.setdefault(path, no)
        stack.append((indent, key))
    return idx


def _is_int(v) -> bool:
    return isinstance(v, int) and not isinstance(v, bool)


def _cell(row: list[str], idx) -> str:
    """取格子,列号缺失 / 越界给空串(#1859 票 B 键列与走查共用)。"""
    return row[idx] if idx is not None and idx < len(row) else ""


def _is_num(v) -> bool:
    return isinstance(v, (int, float)) and not isinstance(v, bool)


# ── 校验(纯函数,不依赖注册表)──────────────────────────────────────

def _key_types_problems(value) -> list[str]:
    """key_types 取值规则(#1859 票 A),与 SourceBase.__init_subclass__
    的守卫同款(对拍钉在 test_declarations_keys_list.py):必须是非空
    列表、取值在 KEY_TYPES 里、不重复、等于它在 domain → url → hash
    固定序上的子序列。返回原因清单(空 = 合法);文案每条规则一行,
    带字段名由 validate_declaration 的 err 统一拼。"""
    if not isinstance(value, list):
        return [f"要键类型列表,拿到 {value!r}"]
    if not value:
        return ["键类型列表不能为空(不声明键就整个键删掉)"]
    out: list[str] = []
    unknown = [t for t in value if t not in KEY_TYPES]
    if unknown:
        out.append("键类型取值越界(只许 domain/url/hash),"
                   f"拿到 {unknown!r}")
    if not unknown:
        # 重复与顺序检查只在元素全是闭集里的字符串时做(可哈希、可排序)。
        # 越界的元素(嵌套列表、整数)进集合或 sorted 会抛 TypeError,而
        # _scan_data_yaml 不包异常——数据目录里别人的一份文件就能把启动
        # 炸掉(#1859 评审 P1-1;同函数里 data_license / classification_type
        # 修过同类问题)。越界已在上面报过,这里不再算。
        dups = sorted({t for t in value if value.count(t) > 1})
        if dups:
            out.append(f"键类型重复: {', '.join(dups)}")
        ordered = tuple(t for t in KEY_TYPES if t in value)
        if not dups and tuple(value) != ordered:
            out.append("键类型要按 domain → url → hash 固定序声明"
                       f"(必须是其子序列),拿到 {value!r}")
    return out


def validate_declaration(doc, path, *, known_names: frozenset[str] = frozenset(),
                         known_filenames: frozenset[str] = frozenset(),
                         reliability_tiers: frozenset = frozenset(),
                         other_decl_names: frozenset[str] = frozenset(),
                         other_decl_filenames: frozenset[str] = frozenset(),
                         text: str | None = None) -> list[dict]:
    """校验一份声明文档,返回错误清单 [{file, line, reason}](空 = 合法)。

    纯函数:_discover_sources 与 ``--validate`` 命令行都调它。行号取自
    文件文本里键的首个出现(取不到落 1)。
    """
    errs: list[str] = []
    lines = _line_index(text if text is not None else _Path(path).read_text(encoding="utf-8"))

    def err(key: str, reason: str) -> None:
        errs.append(f"{key}: {reason}")

    def line_of(key: str) -> int:
        return lines.get(key, 1)

    if not isinstance(doc, dict):
        return [{"file": str(path), "line": line_of(""),
                 "reason": "顶层必须是 YAML 映射,拿到 "
                           f"{type(doc).__name__}"}]
    for k in doc:
        if k not in _TOP_KEYS:
            err(str(k), "未知字段(词汇表 v1 之外的键一律拒绝,打错字不能静默通过)")

    def req_str(key: str, *, nonempty: bool = True) -> None:
        v = doc.get(key)
        if v is None:
            err(key, "必填字段缺失")
            return
        if not isinstance(v, str) or (nonempty and not v.strip()):
            err(key, f"要非空字符串,拿到 {v!r}")

    req_str("name")
    name = doc.get("name")
    if isinstance(name, str):
        if not _NAME_RE.match(name):
            err("name", f"要匹配 ^[a-z][a-z0-9_]*$,拿到 {name!r}")
        if name in known_names:
            err("name", f"与 Python 源重名 {name!r}")
        if name in other_decl_names:
            err("name", f"与另一份声明重名 {name!r}")
    if "description" in doc and not isinstance(doc["description"], str):
        err("description", f"要字符串,拿到 {doc['description']!r}")
    url = doc.get("url")
    if url is None:
        err("url", "必填字段缺失")
    elif not isinstance(url, str) or not url.strip():
        err("url", f"要非空字符串,拿到 {url!r}")
    elif not (url.startswith("http://") or url.startswith("https://")):
        err("url", f"只许 http:// 或 https:// 开头,拿到 {url!r}")
    fn = doc.get("filename")
    if fn is None:
        err("filename", "必填字段缺失")
    elif not isinstance(fn, str) or not fn or "/" in fn or "\\" in fn:
        err("filename", f"要不含 / 或 \\ 的文件名,拿到 {fn!r}")
    elif fn in known_filenames:
        err("filename", f"与 Python 源的数据文件重名 {fn!r}")
    elif fn in other_decl_filenames:
        err("filename", f"与另一份声明的数据文件重名 {fn!r}")
    sd = doc.get("stale_days")
    if sd is None:
        err("stale_days", "必填字段缺失")
    elif not _is_int(sd) or sd < 1:
        err("stale_days", f"要整数 ≥1,拿到 {sd!r}")
    cat = doc.get("category")
    if cat is None:
        err("category", "必填字段缺失")
    elif cat not in _CATEGORIES:
        err("category", f"要 {'/'.join(_CATEGORIES)} 之一,拿到 {cat!r}")
    rel = doc.get("reliability")
    if rel is None:
        err("reliability", "必填字段缺失")
    elif not _is_num(rel):
        err("reliability", f"要数值,拿到 {rel!r}")
    elif reliability_tiers and not any(rel == t for t in reliability_tiers):
        err("reliability",
            f"{rel!r} 不是现有 Python 源已用的档位(现有:"
            f"{sorted(reliability_tiers)})——闭集口径,新档位走评审加源")
    pt = doc.get("provenance_tier")
    if pt is None:
        err("provenance_tier", "必填字段缺失")
    elif pt not in _TIERS:
        err("provenance_tier", f"要 {'/'.join(_TIERS)},拿到 {pt!r}")
    req_str("publisher")
    att = doc.get("attribution")
    if att is None:
        err("attribution", "必填字段缺失")
    elif not isinstance(att, dict):
        err("attribution", f"要 {{name, url}} 映射,拿到 {att!r}")
    else:
        for k in att:
            if k not in ("name", "url"):
                err(f"attribution.{k}", "未知键(只许 name / url)")
        for k in ("name", "url"):
            v = att.get(k)
            if not isinstance(v, str) or not v.strip():
                err(f"attribution.{k}", f"要非空字符串,拿到 {v!r}")
    dl = doc.get("data_license")
    if dl is None:
        err("data_license", "必填字段缺失")
    elif not isinstance(dl, str) or dl not in ALLOWED_LICENSES:
        # 先 isinstance 再查集合:闭集是 frozenset,list/dict 直接 in 会
        # 抛 unhashable TypeError(不在错误清单路上,数据目录会炸启动)。
        err("data_license",
            f"{dl!r} 不在许可闭集里(加值走评审,见 scripts/check_data_license.py)")
    af = doc.get("authoritative_for", [])
    if af is None:
        af = []
    if not isinstance(af, list) or not all(isinstance(x, str) for x in af):
        err("authoritative_for", f"要字符串列表,拿到 {af!r}")
    else:
        for f in af:
            if f not in ALL_KNOWN and not f.startswith("extra"):
                err("authoritative_for",
                    f"{f!r} 不是已知字段(须在 _evidence.ALL_KNOWN 里或以 extra 开头)")
    infra_noise = doc.get("infra_noise_filter", True)
    if not isinstance(infra_noise, bool):
        err("infra_noise_filter", f"要布尔(缺省 True),拿到 {infra_noise!r}")
    if "derived" in doc and not isinstance(doc["derived"], bool):
        err("derived", f"要布尔,拿到 {doc['derived']!r}")
    # cidr_rows(2026-12-22 事实包补):布尔可选,缺省同 SourceBase 现缺省
    # (不声明就不设类属性,基类缺省起作用)。
    if "cidr_rows" in doc and not isinstance(doc["cidr_rows"], bool):
        err("cidr_rows", f"要布尔,拿到 {doc['cidr_rows']!r}")
    # evidence(#1813 放开给 csv):常量字典;键必须是 Evidence 的字段名
    # (试构造来查),verdict / classification_type 已在顶层声明不许重写,
    # reliability 由顶层 reliability 与 csv.include_reliability 负责。
    ev = doc.get("evidence")
    if ev is not None:
        if not isinstance(ev, dict):
            err("evidence", f"要常量字典,拿到 {ev!r}")
        else:
            from .._evidence import Evidence as _Ev
            try:
                _Ev(**ev)
            except TypeError as e:
                err("evidence", f"含 Evidence 不认识的键或形状不对({e})")
            if not all(isinstance(k, str) and k for k in ev):
                err("evidence", "键要非空字符串")
            for k in ("classification_type", "verdict"):
                if k in ev:
                    err(f"evidence.{k}", "已在顶层声明,不许再写进 evidence")
            if "reliability" in ev:
                err("evidence.reliability",
                    "常量可靠度用顶层 reliability;csv 按行可靠度用 "
                    "csv.include_reliability")
    rp = doc.get("republishes", [])
    if rp is None:
        rp = []
    if not isinstance(rp, list) or not all(isinstance(x, str) for x in rp):
        err("republishes", f"要字符串列表,拿到 {rp!r}")
    rph = doc.get("refresh_period_h")
    if rph is not None and (not _is_int(rph) or rph < 1):
        err("refresh_period_h", f"要正整数,拿到 {rph!r}")
    if "honeypot_methodology" in doc and not isinstance(
            doc["honeypot_methodology"], bool):
        err("honeypot_methodology",
            f"要布尔,拿到 {doc['honeypot_methodology']!r}")
    stm = doc.get("single_timestamp_means")
    if stm is not None and stm not in _TS_MEANS:
        err("single_timestamp_means",
            f"要 {'/'.join(_TS_MEANS)},拿到 {stm!r}")
    fields = doc.get("fields")
    if fields is None:
        err("fields", "必填字段缺失")
    elif (not isinstance(fields, list) or not fields
          or not all(isinstance(x, str) and x for x in fields)):
        err("fields", f"要非空字符串列表,拿到 {fields!r}")
    ct = doc.get("classification_type")
    if ct is None:
        err("classification_type", "必填字段缺失")
    elif ct == "other":
        pass
    elif not isinstance(ct, str) or ct not in CLASSIFICATION_TYPES:
        # 同 data_license:先 isinstance 再查 frozenset,P2-1。
        err("classification_type",
            f"{ct!r} 不在 CLASSIFICATION_TYPES 词表里(注册走 _classification)")
    vd = doc.get("verdict")
    if vd is None:
        err("verdict", "必填字段缺失")
    elif vd not in _VERDICTS:
        err("verdict",
            "要 malicious/suspicious/informational 或空串(只陈述属性、"
            f"不指控,弃权拼写同 _evidence.py),拿到 {vd!r}")
    parser = doc.get("parser")
    if parser is None:
        err("parser", "必填字段缺失")
    elif parser not in _PARSERS:
        err("parser", f"要 {'/'.join(_PARSERS)},拿到 {parser!r}")

    # key_types(#1859 票 A):取值规则先报;再按解析器形状报:
    # ip_list 键名单一次只许一个类型;csv 的键列规则在 csv.keys 小节
    # (票 B 落地):有 csv.keys 必有 key_types,带 key_types 必写 keys。
    csv_has_keys = isinstance(doc.get("csv"), dict) \
        and doc["csv"].get("keys") is not None
    if "key_types" in doc:
        for p in _key_types_problems(doc["key_types"]):
            err("key_types", p)
        kt = doc["key_types"]
        if isinstance(kt, list) and kt:
            if parser == "ip_list" and len(kt) > 1:
                err("key_types", f"parser=ip_list 的键名单一次只许一个"
                                 f"类型,拿到 {kt!r}")
            if parser == "csv" and not csv_has_keys:
                err("key_types", "parser=csv 的键行要写 csv.keys 小节"
                                 "(键列的 column 与类型规则都在那里)")

    # 解析器选项
    ip_opts = doc.get("ip_list")
    csv_opts = doc.get("csv")
    if parser == "csv":
        if csv_opts is None:
            err("csv", "parser=csv 时 csv 段必填")
        elif isinstance(csv_opts, dict):
            ev_keys = frozenset(doc["evidence"]) if isinstance(ev, dict) \
                else frozenset()
            if csv_has_keys and "key_types" not in doc:
                err("csv.keys", "csv.keys 要配顶层 key_types(没有键类型"
                    "就没法归一键列,两边必须同时写)")
            _validate_csv_opts(csv_opts, lines, err,
                               _csv_header_names(doc), ev_keys,
                               key_types=doc.get("key_types"))
            # P2-3:csv 下顶层 evidence 里的 extra 会被 parse_row 每行
            # 整袋覆盖(比照 native_types 的存合约形,常量路径不放行)。
            if isinstance(ev, dict) and "extra" in ev:
                err("evidence.extra",
                    "csv 下每行的 extra 由 columns 产出并整袋覆盖,"
                    "常量 extra 会被静默盖掉,不许写")
        else:
            err("csv", f"要映射,拿到 {csv_opts!r}")
    if ip_opts is not None and parser != "ip_list":
        err("ip_list", "只在 parser=ip_list 时可用")
    if ip_opts is not None:
        if not isinstance(ip_opts, dict):
            err("ip_list", f"要映射,拿到 {ip_opts!r}")
        else:
            for k in ip_opts:
                if k not in _IP_LIST_KEYS:
                    err(f"ip_list.{k}", "未知 ip_list 选项")
            pre = ip_opts.get("prefix")
            if pre is not None and not isinstance(pre, str):
                err("ip_list.prefix", f"要字符串,拿到 {pre!r}")
            sl = ip_opts.get("skip_lines")
            if sl is not None and (not _is_int(sl) or sl < 0):
                err("ip_list.skip_lines", f"要整数 ≥0,拿到 {sl!r}")
            so = ip_opts.get("split_on")
            if so is not None and (not isinstance(so, str) or not so):
                err("ip_list.split_on", f"要非空字符串,拿到 {so!r}")
            col = ip_opts.get("column")
            if col is not None and (not _is_int(col) or col < 0):
                err("ip_list.column", f"要 0 起列号(整数 ≥0),拿到 {col!r}")
            sic = ip_opts.get("strip_inline_comment")
            if sic is not None and (not isinstance(sic, list)
                                    or not all(isinstance(x, str) and x
                                               for x in sic)):
                err("ip_list.strip_inline_comment",
                    f"要非空字符串列表,拿到 {sic!r}")
            if col is not None and so is None:
                err("ip_list.column", "column 要与 split_on 配对使用")
    if csv_opts is not None and parser != "csv":
        err("csv", "只在 parser=csv 时可用")

    # 样例
    sample = doc.get("sample")
    if sample is None:
        err("sample", "必填字段缺失")
    elif not isinstance(sample, dict):
        err("sample",
            f"要 {{input: 多行字符串, expect: 逐行证据}},拿到 {sample!r}")
    else:
        for k in sample:
            if k not in ("input", "expect"):
                err(f"sample.{k}", "未知键(只许 input / expect)")
        if not isinstance(sample.get("input"), str):
            err("sample", "sample.input 要多行字符串")
        expect = sample.get("expect")
        if parser == "csv":
            # #1813 §5:csv 的 expect = 每保留行一个证据字典。
            if not isinstance(expect, list) or \
                    not all(isinstance(x, dict) for x in expect or []):
                err("sample",
                    f"csv 的 expect 要映射列表(每保留行一个证据字典),"
                    f"拿到 {expect!r}")
            else:
                _expect_trap_errors(expect, doc, err)
        elif not isinstance(expect, list) or \
                not all(isinstance(x, str) for x in expect or []):
            err("sample",
                f"要 {{input: 多行字符串, expect: [IP/CIDR 串]}},"
                f"拿到 {sample!r}")

    return [{"file": str(path), "line": line_of(e.split(":", 1)[0]),
             "reason": e} for e in errs]


def _expect_trap_errors(expect: list, doc: dict, err) -> None:
    """expect 里的类型陷阱(#1813 §5):YAML 读出来的 datetime / date
    对象一律报错并提示加引号;布尔只许出现在六个 is_* 字段上,或
    extra 分组里声明了 type: bool 的键上(yes/no/on/off 不加引号会被
    YAML 读成布尔,静默变语义)。小数和整数合法,不报。"""
    opts = _csv_opts(doc.get("csv") or {})
    cols = opts.get("columns") or {}
    extra_group = cols.get("extra") if isinstance(cols.get("extra"), dict) \
        else {}
    bool_extra_keys = {k for k, c in extra_group.items()
                       if isinstance(c, dict) and c.get("type") == "bool"}
    import datetime as _dt
    for i, row in enumerate(expect):
        if not isinstance(row, dict):
            continue
        for k, v in row.items():
            if k == "extra" and isinstance(v, dict):
                for ek, ev in v.items():
                    if isinstance(ev, (_dt.datetime, _dt.date)):
                        err(f"sample.expect[{i}].extra.{ek}",
                            f"要字符串,拿到时间对象 {ev!r}——给这个值加引号")
                    elif isinstance(ev, bool) and ek not in bool_extra_keys:
                        err(f"sample.expect[{i}].extra.{ek}",
                            f"布尔只许出现在布尔类型的键上,拿到 {ev!r}"
                            "——给这个值加引号")
                continue
            if isinstance(v, (_dt.datetime, _dt.date)):
                err(f"sample.expect[{i}].{k}",
                    f"要字符串,拿到时间对象 {v!r}——给这个值加引号")
                continue
            if isinstance(v, bool) and k not in _BOOL_FIELDS:
                err(f"sample.expect[{i}].{k}",
                    f"布尔只许出现在布尔类型的键上,拿到 {v!r}——给这个值加引号")


def _validate_csv_opts(opts: dict, lines: dict, err,
                       header_names: tuple[str, ...],
                       evidence_keys: frozenset,
                       key_types=None) -> None:
    """csv 段校验(#1813 §3,按新词汇重写)。

    header_names = 列名全集(_csv_header_names 的产出):声明里每个字符
    串列名必须在这里面(拼错列名不再静默丢字段);names / unmapped /
    extra 分组撞名也在这里挡。

    key_types(#1859 票 B):顶层声明值,与 csv.keys 能产出的类型集合
    做一致性对账(规则 (b) 第四条:两边要相等)。
    keys 小节规则(task-1859 §4.2):
    ① 有 keys 时 ip_column 可省;② column 必填且是合法列引用;
    ③ type 与 type_column + type_values 二选一;④ keys.column /
    type_column 不得与 ip_column 同列;⑤ key_types 与 keys 的类型
    集合一致。"""
    def cerr(key: str, reason: str) -> None:
        err(f"csv.{key}", reason)

    for k in opts:
        if k not in _CSV_KEYS:
            cerr(k, "未知 csv 选项")
    o = _csv_opts(opts)   # 缺省唯一出处(§4.9)
    if not isinstance(o["delimiter"], str) or len(o["delimiter"]) != 1:
        cerr("delimiter", f"要单字符分隔符,拿到 {o['delimiter']!r}")
    if not isinstance(o["header"], bool):
        cerr("header", f"要布尔(缺省 true),拿到 {o['header']!r}")
    if not _is_int(o["skip_lines"]) or o["skip_lines"] < 0:
        cerr("skip_lines", f"要整数 ≥0,拿到 {o['skip_lines']!r}")
    ev = o["empty_values"]
    if not isinstance(ev, list) or not all(isinstance(x, str) for x in ev):
        cerr("empty_values", f"要字符串列表,拿到 {ev!r}")
    if o["unmapped"] not in ("keep", "drop"):
        cerr("unmapped", f"要 keep 或 drop,拿到 {o['unmapped']!r}")
    if not isinstance(o["include_reliability"], bool):
        cerr("include_reliability", f"要布尔(缺省 false),"
             f"拿到 {o['include_reliability']!r}")

    names = opts.get("names")
    if names is not None:
        if o["header"]:
            cerr("names", "names 与 header: true 不能同时写(header 缺省即 true;"
                 "无表头文件要写 header: false + names)")
        elif not isinstance(names, list) or \
                not all(isinstance(x, str) and x.strip() for x in names):
            cerr("names", f"要非空字符串列表,拿到 {names!r}")
        elif len(set(names)) != len(names):
            cerr("names", f"各项要互不相同,拿到 {names!r}")

    def col_ok(key_path: str, v, *, required: bool = False):
        """列引用 = 非空字符串(必须在列名全集里)或 0 起列号。"""
        if v is None:
            if required:
                err(key_path, "必填字段缺失")
            return None
        if isinstance(v, str):
            if not v.strip():
                err(key_path, f"列名要非空,拿到 {v!r}")
            elif v not in header_names:
                err(key_path, f"列名 {v!r} 不在表头/名字全集 "
                    f"{list(header_names)!r} 里(拼错会静默丢字段)")
            return v
        if _is_int(v) and v >= 0:
            return v
        err(key_path, f"要 0 起列号或列名,拿到 {v!r}")
        return None

    hdr = {n: i for i, n in enumerate(header_names)}
    keys_sec = opts.get("keys")
    if keys_sec is not None and not isinstance(keys_sec, dict):
        cerr("keys", f"要 {{column, type/type_column+type_values}} 映射,"
             f"拿到 {keys_sec!r}")
        keys_sec = None
    if keys_sec is not None:
        for k in keys_sec:
            if k not in _CSV_KEYS_SECTION_KEYS:
                err(f"csv.keys.{k}",
                    "未知 keys 子键(只许 column / type / "
                    "type_column / type_values)")
        kcol = col_ok("csv.keys.column", keys_sec.get("column"),
                      required=True)
        has_type = keys_sec.get("type") is not None
        has_tc = keys_sec.get("type_column") is not None
        has_tv = keys_sec.get("type_values") is not None
        if has_type and (has_tc or has_tv):
            err("csv.keys.type",
                "type 与 type_column + type_values 二选一,不许同写")
        elif not has_type and not has_tc and not has_tv:
            err("csv.keys.type",
                "type 与 type_column + type_values 二选一,必须写一样")
        if has_type and (not isinstance(keys_sec["type"], str)
                         or keys_sec["type"] not in KEY_TYPES):
            err("csv.keys.type",
                f"要 {'/'.join(KEY_TYPES)} 之一,拿到 "
                f"{keys_sec['type']!r}")
        if has_tc != has_tv:
            err("csv.keys.type_column" if has_tc else "csv.keys.type_values",
                "type_column 与 type_values 必须一起写")
        tcol = col_ok("csv.keys.type_column", keys_sec.get("type_column")) \
            if has_tc else None
        tv = keys_sec.get("type_values")
        if has_tv and (not isinstance(tv, dict) or not tv):
            err("csv.keys.type_values",
                f"要非空 {{源值: 键类型}} 映射,拿到 {tv!r}")
            tv = None
        elif isinstance(tv, dict) and tv:
            # 坏值收集只把字符串放进集合(可哈希、可排序);非字符串
            # (嵌套列表等)单独收集——否则 set / sorted 抛 TypeError,
            # 而 _scan_data_yaml 不包异常,数据目录里别人的一份文件就能
            # 把启动炸掉(#1859 评审 P1-1,与 _key_types_problems 同款)。
            bad_vals = sorted({t for t in tv.values()
                               if isinstance(t, str) and t not in KEY_TYPES})
            bad_vals += [t for t in tv.values() if not isinstance(t, str)]
            if bad_vals:
                err("csv.keys.type_values",
                    f"目标键类型 {bad_vals!r} 不在 "
                    f"{'/'.join(KEY_TYPES)} 闭集里")
            for sv in tv:
                if not isinstance(sv, str) or not sv:
                    err("csv.keys.type_values",
                        f"源值要非空字符串,拿到 {sv!r}")
        ipc_ref = opts.get("ip_column")
        for label, ref in (("csv.keys.column", kcol),
                           ("csv.keys.type_column", tcol)):
            if ref is not None and ipc_ref is not None:
                ri, pi = _col_index(ref, hdr), _col_index(ipc_ref, hdr)
                if (ri is not None and pi is not None and ri == pi) \
                        or ref == ipc_ref:
                    err(label,
                        "与 ip_column 同一列(同一格不能既是 IP 又是键)")
        # key_types 与 keys 能产出的类型集合一致(规则 (b) 第四条)
        want: set | None = None
        if has_type and isinstance(keys_sec.get("type"), str) \
                and keys_sec["type"] in KEY_TYPES:
            want = {keys_sec["type"]}
        elif isinstance(tv, dict) and tv and \
                all(t in KEY_TYPES for t in tv.values()):
            want = set(tv.values())
        # 一致性对账只在 key_types 元素全是闭集字符串时做(可哈希、可
        # 排序);越界元素 _key_types_problems 已报过,这里不再算,否则
        # sorted 抛 TypeError(#1859 评审 P1-1,review-1901 同款修法)。
        if isinstance(key_types, list) and key_types and want is not None \
                and all(isinstance(t, str) and t in KEY_TYPES
                        for t in key_types) \
                and set(key_types) != want:
            err("key_types",
                f"顶层 key_types {sorted(key_types)} 与 csv.keys 能产出的"
                f"类型 {sorted(want)} 不一致(两边要相等)")
    ipc = col_ok("csv.ip_column", opts.get("ip_column"),
                 required=keys_sec is None)
    # 显式 null 的 ip_column 配 keys 会编出半态(#1859 评审 P2-1)——
    # _compile 按 "ip_column" in opts 推 ip_rows=True,解析侧拿 None
    # 永远不产 IP 行,零键守卫失效。要么删掉这一行,要么给列引用。
    if keys_sec is not None and "ip_column" in opts \
            and opts["ip_column"] is None:
        cerr("ip_column", "显式空值:要么删掉这一行(ip_column 可省),"
             "要么给列引用")
    ipc_idx = _col_index(ipc, hdr) if ipc is not None else None

    field_names = _evidence_field_names()
    kinds = _evidence_field_kinds()
    used_cols: set = set()          # 已被映射消耗的列(统一按列号,P2-2)
    extra_keys: dict[str, dict] = {}
    value_maps: list[tuple] = []    # (orig_key, table) 给 values 原值留档撞名检查

    cols = opts.get("columns")
    if cols is not None and (not isinstance(cols, dict)):
        cerr("columns", f"要 {{字段: 列或选项}} 映射,拿到 {cols!r}")
        cols = None

    def check_spec(where: str, f: str, c, *, is_extra: bool) -> None:
        """一条映射的形状与选项合法性(顶层目标与 extra 分组共用)。"""
        if not isinstance(f, str) or not f:
            err(f"csv.columns.{where}.{f}", "目标键要非空字符串")
            return
        if is_extra:
            if f in _RESERVED_EXTRA_KEYS:
                err(f"csv.columns.extra.{f}",
                    f"保留键(STIX 导出/前端按名字读),不许当 extra 目标")
        else:
            if f.startswith("_"):
                err(f"csv.columns.{f}",
                    "下划线开头的内部键不许当映射目标")
                return
            if f == "reliability":
                err("csv.columns.reliability",
                    "不许当映射目标:按行可靠度要源类 per_row_reliability,"
                    "声明词汇没有这个开关,存进去也不生效")
                return
            if f == "native_types":
                err("csv.columns.native_types",
                    "不许当映射目标(要写就写进顶层 evidence)")
                return
            if not is_extra and f in _VALUES_TARGETS:
                if not (isinstance(c, dict) and "values" in c):
                    err(f"csv.columns.{f}",
                        f"列原文不许直接当 {f} 存:只许带 values 值表")
                    return
            elif not is_extra and f not in field_names:
                err(f"csv.columns.{f}",
                    f"{f!r} 不是 Evidence 字段(目标必须是已知字段或 extra: 分组)")
                return
            if f in evidence_keys:
                err(f"csv.columns.{f}",
                    "与顶层 evidence 的键撞名(同一条证据写两次)")
        # 选项形状
        if isinstance(c, str):
            if c in _RESERVED_EXTRA_KEYS:
                err(f"csv.columns.{where}.{f}",
                    f"列名撞保留键 {_RESERVED_EXTRA_KEYS}")
            col_ok(f"csv.columns.{where}.{f}", c, required=True)
            if not is_extra and kinds.get(f) == "list":
                err(f"csv.columns.{where}.{f}",
                    f"列表字段 {f} 必须写 split 拆分,不许整串存进列表槽")
                return
            used_cols.add(_col_index(c, hdr))
            return
        if isinstance(c, int):
            col_ok(f"csv.columns.{where}.{f}", c, required=True)
            if not is_extra and kinds.get(f) == "list":
                err(f"csv.columns.{where}.{f}",
                    f"列表字段 {f} 必须写 split 拆分,不许整串存进列表槽")
                return
            used_cols.add(_col_index(c, hdr))
            return
        if not isinstance(c, dict):
            err(f"csv.columns.{where}.{f}",
                f"要列(名字或序号)或选项映射,拿到 {c!r}")
            return
        unknown = set(c) - {"from", "type", "split", "values", "date", "min"}
        if unknown:
            err(f"csv.columns.{where}.{f}",
                f"未知映射选项 {sorted(unknown)}")
            return
        src = col_ok(f"csv.columns.{where}.{f}.from", c.get("from"),
                     required=True)
        src_idx = _col_index(src, hdr) if src is not None else None
        src_name = _col_keep_name(src, header_names) \
            if src is not None else None
        if src_idx is not None and ipc_idx is not None \
                and src_idx == ipc_idx:
            err(f"csv.columns.{where}.{f}.from",
                "ip_column 的列不许再当映射来源(同一格写两次)")
        extras = [k for k in c if k != "from"]
        if len(extras) > 1:
            err(f"csv.columns.{where}.{f}",
                f"from 之外最多再写一个选项,拿到 {extras}")
            return
        opt = extras[0] if extras else None
        if not is_extra and opt != "split" and kinds.get(f) == "list":
            err(f"csv.columns.{where}.{f}",
                f"列表字段 {f} 必须写 split 拆分,不许整串存进列表槽")
            return
        if opt == "type":
            if not is_extra:
                err(f"csv.columns.{where}.{f}.type",
                    "type 只给 extra 分组的目标用(字段类型自动取自 Evidence)")
            elif c["type"] not in ("int", "float", "bool"):
                err(f"csv.columns.{where}.{f}.type",
                    f"要 int/float/bool,拿到 {c['type']!r}")
        elif opt == "split":
            if not is_extra and kinds.get(f) != "list":
                err(f"csv.columns.{where}.{f}.split",
                    f"split 只用于列表字段({sorted(_LIST_FIELDS)})或 extra 键")
            if not isinstance(c["split"], str) or not c["split"]:
                err(f"csv.columns.{where}.{f}.split",
                    f"要非空字符串分隔符,拿到 {c['split']!r}")
        elif opt == "values":
            if is_extra:
                err(f"csv.columns.{where}.{f}.values",
                    "values 只用于顶层 verdict / classification_type,"
                    "不许写在 extra 分组键上")
            elif f not in _VALUES_TARGETS:
                err(f"csv.columns.{where}.{f}.values",
                    f"values 只用于 {'/'.join(sorted(_VALUES_TARGETS))}")
            table = c["values"]
            if not isinstance(table, dict) or not table:
                err(f"csv.columns.{where}.{f}.values",
                    f"要非空 {{源值: 目标值}} 值表,拿到 {table!r}")
                return
            closed = _VERDICTS if f == "verdict" else CLASSIFICATION_TYPES
            for sv, tv in table.items():
                if not isinstance(sv, str) or not sv:
                    err(f"csv.columns.{where}.{f}.values",
                        f"源值要非空字符串,拿到 {sv!r}")
                if not isinstance(tv, str) or tv not in closed:
                    err(f"csv.columns.{where}.{f}.values",
                        f"目标值 {tv!r} 不在 {f} 的闭集里")
            if src_idx is not None:
                value_maps.append((src_name, set(table)))
        elif opt == "date":
            if is_extra:
                err(f"csv.columns.{where}.{f}.date",
                    "date 只用于顶层 first_seen / last_seen / "
                    "domain_reg_date,不许写在 extra 分组键上")
            elif f not in _DATE_TARGETS:
                err(f"csv.columns.{where}.{f}.date",
                    f"date 只用于 {'/'.join(sorted(_DATE_TARGETS))}")
            if not isinstance(c["date"], str) or not c["date"]:
                err(f"csv.columns.{where}.{f}.date",
                    f"要 strptime 格式串或 epoch/epoch_ms,拿到 {c['date']!r}")
        elif opt == "min":
            if is_extra:
                pass   # extra 数值键也可设门槛,执行器写 extra 袋
            elif kinds.get(f) != "int":
                err(f"csv.columns.{where}.{f}.min",
                    f"min 只用于整数目标,拿到 {f!r}")
            if not _is_int(c["min"]):
                err(f"csv.columns.{where}.{f}.min",
                    f"要整数门槛,拿到 {c['min']!r}")
        if src_idx is not None:
            used_cols.add(src_idx)

    if isinstance(cols, dict):
        for f, c in cols.items():
            if f == "extra":
                if not isinstance(c, dict):
                    cerr("columns.extra",
                         f"extra 是分组:要 {{键: 列或选项}} 映射,拿到 {c!r}")
                    continue
                for ek, ec in c.items():
                    check_spec("extra", ek, ec, is_extra=True)
                    if isinstance(ek, str):
                        extra_keys[ek] = ec if isinstance(ec, dict) else {}
                        if ek in evidence_keys:
                            err(f"csv.columns.extra.{ek}",
                                "与顶层 evidence 的键撞名(同一条证据写两次)")
            else:
                check_spec(f, f, c, is_extra=False)

    # 用了 values 的映射自动把原文留在 extra.<原列名>;与显式 extra 键
    # 撞名 = 校验失败(#1813 §3)。
    for orig, _table in value_maps:
        if orig in extra_keys:
            err(f"csv.columns.extra.{orig}",
                f"values 映射会自动把列原文留到 extra.{orig},与显式 extra 键撞名")

    # values 映射不受 unmapped 影响、keep 缺省下没映射的列也进 extra:
    # 两路的列名都撞保留键一律报错(P2-2 顺带:不挂在 unmapped 之下)。
    for hn in header_names:
        if hn in _RESERVED_EXTRA_KEYS:
            err("csv.columns",
                f"列名 {hn!r} 撞 extra 保留键 {_RESERVED_EXTRA_KEYS}")
    # 没映射的列(unmapped: keep 缺省)按原列名进 extra:与显式 extra
    # 键撞名报错(按列号比,P2-2)。
    if o["unmapped"] == "keep":
        for hn in header_names:
            i = hdr.get(hn)
            if i is not None and i not in used_cols and i != ipc_idx \
                    and hn in extra_keys:
                err(f"csv.columns.extra.{hn}",
                    f"没映射的列 {hn!r} 会按原列名进 extra,与显式 extra 键撞名")


# ── 编译 ────────────────────────────────────────────────────────────

class _IpListParsePlan(_NamedTuple):
    """_compile_ip_list_parse 的返回形状(#1859 票 A):token_of_line
    = 一行取一个词(五步规则),parse_raw = 下载期整段解析,
    harvest_keys = 建库期流式收割键行(仅带键名单编译)。
    #1925 起不带键的名单也返回计划(parse_raw 末尾带下载期守卫),
    本函数不再返回 None。"""
    token_of_line: object
    parse_raw: object
    harvest_keys: object


def _compile_ip_list_parse(opts: dict | None,
                           key_type: str | None = None,
                           guard: bool = True):
    """按 ip_list 选项生成解析件。#1925 起不带键的名单也编译:取词
    与 IpListSource.parse_raw 基类缺省逐字相同,末尾多一道下载期守卫
    (_reject_non_ip_tokens)——取出的词必须全部是 IP 或网段,否则整份
    不落盘、旧文件一字不动、下载任务失败。guard 参数只给测试用
    (T3 守卫开 / 关对拍要修前行为;缺省 True = 生产行为)。

    带键名单(#1859 票 A:key_type 非 None)时三个闭包共享同一份
    token_of_line——download 把取出的原词逐行落盘(IpListSource 契约
    不变),harvest_keys 读回同一份文件再归一,样例对拍(
    _sample_errors)用同一把尺,三处规则只写一份。键名单的 parse_raw
    保留 csv 那条现成规则的名单版:一个词都归一不了 = 错误页,抛
    RuntimeError,旧文件一字不动;#1925 守卫不加在带键名单上(键归一
    已有自己的零键拒落盘)。"""
    prefix = (opts or {}).get("prefix")
    split_on = (opts or {}).get("split_on")
    column = (opts or {}).get("column", 0)
    inline_syms = tuple((opts or {}).get("strip_inline_comment") or ())
    skip = (opts or {}).get("skip_lines", 0)

    def token_of_line(line: str):
        line = line.strip()
        if not line or line.startswith("#"):
            return None
        if prefix is not None:
            if not line.startswith(prefix):
                return None
            line = line[len(prefix):].strip()
        if split_on is not None:
            parts = line.split(split_on)
            if column >= len(parts):
                return None
            line = parts[column].strip()
        for sym in inline_syms:
            if sym in line:
                line = line.split(sym, 1)[0].strip()
        return line or None

    def parse_raw(self, raw: bytes) -> list[str]:
        out: list[str] = []
        kept = 0
        normalize = _KEY_NORMALIZERS[key_type] if key_type else None
        for line in raw.decode(errors="ignore").splitlines()[skip:]:
            tok = token_of_line(line)
            if tok is None:
                continue
            if normalize is not None and normalize(tok) is not None:
                kept += 1
            out.append(tok)
        if key_type is None and guard:
            # #1925 下载期守卫:200-OK 的报错页 / 半好半坏页不再顶掉好
            # 文件。抛错发生在基类 download 落盘之前(atomic_write_bytes
            # 之前),旧数据文件一个字节不动。
            _reject_non_ip_tokens(self.name, out)
        if normalize is not None and kept == 0:
            # 与 csv 的「zero rows kept」同一契约搬到名单这一路(#1859
            # 票 A 细节 3):一个词都归一不了 = 错误页,不落盘。
            raise RuntimeError(
                f"{self.name}: zero keys kept from response (likely an "
                "error page), not installing")
        return out

    if key_type is None:
        # 不带键:取词逐字相同,末尾多守卫;token_of_line / harvest_keys
        # 对 IP 名单无意义。
        return _IpListParsePlan(token_of_line, parse_raw, None)

    normalize = _KEY_NORMALIZERS[key_type]

    def harvest_keys(self):
        """流式读盘上文件(不调 parse_raw——那份带着零键拒落盘的判断,
        那是下载期的事,#1859 票 A 细节 2);逐行取词 → 按声明的唯一
        类型归一,归一失败的行计数 key_bad 后跳过,不抛;汇总日志放
        finally,调用方提前止住也不丢。"""
        accepted = key_bad = 0
        try:
            with open(self._path, "r", encoding="utf-8") as f:
                for _ in range(skip):
                    if not f.readline():
                        break
                for line in f:
                    tok = token_of_line(line)
                    if tok is None:
                        continue
                    canonical = normalize(tok)
                    if canonical is None:
                        key_bad += 1
                        continue
                    accepted += 1
                    yield canonical, self._decl_key_evidence()
        finally:
            _log.info("declared key list harvest: source=%s accepted=%d "
                      "key_bad=%d", self.name, accepted, key_bad)

    return _IpListParsePlan(token_of_line, parse_raw, harvest_keys)


def _compile_csv_parse(opts: dict):
    """按 csv 选项生成 parse_row(#1813 §4,按 columns 字段映射重写;
    #1814 起列名 → 列号不在编译时换算:parse_row 每次查实例上的
    _decl_bind 对照表,对照来自每次读文件时读出的真表头)。

    每行拼字典顺序:_ip/classification_type/verdict → evidence 常量 →
    reliability → columns 各条映射 → extra 分组与没映射的列。同一条
    映射只写一个键,不会两次写;校验器已挡撞名。"""
    o = _csv_opts(opts)   # 缺省唯一出处(§4.9)
    if "ip_column" not in opts and "keys" not in opts:
        # 与校验器同一条规则(#1859 票 B ②:没有 csv.keys 时 ip_column
        # 必填)。--draft / --expect-for 不经校验器直接调这里,坏形状
        # 要继续走「跑不起来」出口(P1-2 钉着),不能静默当无 IP 源。
        raise RuntimeError("缺 ip_column(没有 csv.keys 时必填)")
    delim = o["delimiter"]
    empty = set(o["empty_values"])
    keep_unmapped = o["unmapped"] == "keep"
    inc_rel = o["include_reliability"]
    kinds = _evidence_field_kinds()
    ip_ref = opts.get("ip_column")   # 有 csv.keys 时可省(#1859 票 B)

    def omit_conv(self, f):
        """字段省略计数(#1814 §3.5):格子非空但转不了 → convert。
        _decl_stats 为 None(不在下载期全文走查里)时不记。"""
        st = self._decl_stats
        if st is not None:
            st.setdefault(f, [0, 0])[1] += 1

    cols = opts.get("columns") or {}
    extra_group = cols.get("extra") if isinstance(cols.get("extra"), dict) \
        else {}

    def conv(kind: str, v: str):
        """严格类型转换;转不了返回 None(= 省略字段,不丢行,#1813 §4)。

        整数只认 ^-?[0-9]+$(int("1_0")=10 / int("007")=7 的坑由此避开);
        小数不带指数;布尔拼写固定(附录「和报告不一样」)。"""
        s = v.strip()
        if kind == "int":
            return int(s) if _INT_RE.match(s) else None
        if kind == "float":
            return float(s) if _FLOAT_RE.match(s) else None
        if kind == "bool":
            low = s.lower()
            if low in _BOOL_TRUE:
                return True
            if low in _BOOL_FALSE:
                return False
            return None
        return s

    def conv_date(fmt: str, v: str):
        """date 选项:strptime 格式串输出 isoformat;epoch/epoch_ms 按 UTC
        换算输出 ...Z(blocklist_netua 先例)。不替源补时区;解析不了
        → None(省略字段)。"""
        import datetime as _dt
        s = v.strip()
        try:
            if fmt == "epoch":
                if not _INT_RE.match(s):
                    return None
                return _dt.datetime.fromtimestamp(
                    int(s), tz=_dt.timezone.utc).strftime(
                    "%Y-%m-%dT%H:%M:%SZ")
            if fmt == "epoch_ms":
                if not _INT_RE.match(s):
                    return None
                return _dt.datetime.fromtimestamp(
                    int(s) / 1000, tz=_dt.timezone.utc).strftime(
                    "%Y-%m-%dT%H:%M:%SZ")
            return _dt.datetime.strptime(s, fmt).isoformat()
        except (ValueError, TypeError, OverflowError, OSError):
            return None

    # 编译期只把每条映射定死成 (目标, 列引用, 执行器)(M2 形状,评审
    # M1 接缝:列号不冻结);列引用在每次读文件对照建好时由 parse_row
    # 经 _col_index 换算(P2-3:每对照换算一次,不每行重算)。执行器
    # 签名 run(self, v, out, xout):out 收顶层键对，xout 收 extra 键对；
    # 返回 "DROP_ROW" = 丢行(只有 min)。
    maps: list = []
    used_refs: set = set()
    min_refs: set = set()   # min 执行器的列引用:空格子也要过门槛(P1-1)

    def build_exec(f: str, c, *, is_extra: bool):
        src = c if isinstance(c, (str, int)) else c.get("from")
        used_refs.add(src)
        if isinstance(c, (str, int)):
            if is_extra:
                def run_extra_raw(self, v, out, xout):
                    xout.append((f, v))
                return (f, src, run_extra_raw)
            kind = kinds.get(f, "str")
            if kind in ("int", "float", "bool"):
                def run_field_typed(self, v, out, xout):
                    got = conv(kind, v)
                    if got is not None:
                        out.append((f, got))
                    else:
                        omit_conv(self, f)
                return (f, src, run_field_typed)
            if f in _DATE_TARGETS:
                # 日期槽不写 date: 时,能被 _logodds.parse_ts 读出来才原样
                # 存,读不出来省略(#1813 §4);不替源补时区。
                from .._logodds import parse_ts as _parse_ts

                def run_field_date(self, v, out, xout):
                    if _parse_ts(v) is not None:
                        out.append((f, v))
                    else:
                        omit_conv(self, f)
                return (f, src, run_field_date)

            def run_field_raw(self, v, out, xout):
                out.append((f, v))
            return (f, src, run_field_raw)
        opt = next((k for k in c if k != "from"), None)
        if opt == "split":
            sep = c["split"]
            extra = is_extra

            def run_split(self, v, out, xout, _extra=extra):
                items = [t.strip() for t in v.split(sep) if t.strip()]
                if items:
                    (xout if _extra else out).append((f, items))
                else:
                    omit_conv(self, f)
            return (f, src, run_split)
        if opt == "values":
            table = c["values"]
            # 用了 values 的映射自动把原文留在 extra.<原列名>;按列号写
            # 且没有 names 时留到 extra.col_<列号>(#1813 §3);留档名
            # 在运行时按真表头对照查(#1814,口径同 _col_keep_name)。
            is_verdict = f == "verdict"
            extra = is_extra   # P2-1:extra 键写 extra 袋

            def run_values(self, v, out, xout, _extra=extra):
                bag = xout if _extra else out
                if v in table:
                    bag.append((f, table[v]))
                else:
                    # 表外回落到顶层声明值(#1813 §4);原文留档。
                    bag.append((f, self.verdict if is_verdict
                                else self.classification_type))
                xout.append((_col_keep_name(
                    src, self._decl_cols.names), v))
            return (f, src, run_values)
        if opt == "date":
            fmt = c["date"]
            extra = is_extra   # P2-1:extra 键写 extra 袋

            def run_date(self, v, out, xout, _extra=extra):
                got = conv_date(fmt, v)
                if got is not None:
                    (xout if _extra else out).append((f, got))
                else:
                    omit_conv(self, f)
            return (f, src, run_date)
        if opt == "min":
            gate = c["min"]
            min_refs.add(src)   # 空格子也要过门槛(P1-1)
            extra = is_extra

            def run_min(self, v, out, xout, _extra=extra):
                n = conv("int", v)
                if n is None or n < gate:
                    return "DROP_ROW"   # 存在但转不了整数或小于门槛 → 丢行
                (xout if _extra else out).append((f, n))
            return (f, src, run_min)
        # type: int/float/bool(只 extra 分组),或无选项的 extra 键
        kind = c.get("type", "raw") if is_extra else "raw"
        if kind in ("int", "float", "bool"):
            def run_extra_typed(self, v, out, xout):
                got = conv(kind, v)
                if got is not None:
                    xout.append((f, got))
                else:
                    omit_conv(self, f)
            return (f, src, run_extra_typed)

        def run_extra_raw(self, v, out, xout):
            xout.append((f, v))
        return (f, src, run_extra_raw)

    for f, c in cols.items():
        if f == "extra":
            continue
        e = build_exec(f, c, is_extra=False)
        if e is not None:
            maps.append(e)
    for f, c in extra_group.items():
        e = build_exec(f, c, is_extra=True)
        if e is not None:
            maps.append(e)

    def map_row(self, row: list[str]) -> dict | None:
        """一行 → 完整字段字典(#1859 票 B 从 parse_row 抽出:IP 行与
        键行走同一份列映射,一份解析知识);min 不达标回 None。含
        _ip(可能为空串——键行可以没有 IP)。"""
        bind = self._decl_bind
        if bind is None:
            # #1814 §3.3:对照表不存在(没经过读表头那步)直接抛,
            # 不退回样例首行去猜。
            raise RuntimeError(
                f"declared csv source {self.name}: 列名对照未建立"
                "(先经 parse_raw / _member_rows 读真表头再喂行)")
        cols = getattr(self, "_decl_cols", None)
        if cols is None or cols.bind is not bind:
            # P2-3:随对照表换算一次(列号、留档名、已用列号、min 门槛),
            # 换了文件换了对照才重建;直接被测试喂对照的实例也走到这里。
            cols = _DeclCols(self.name, bind, ip_ref, maps, min_refs)
            self._decl_cols = cols
        raw_ip = row[cols.ip_idx] if cols.ip_idx is not None \
            and cols.ip_idx < len(row) else None
        out = {"_ip": "" if raw_ip is None or not raw_ip.strip()
               else raw_ip.strip(),
               "classification_type": self.classification_type,
               "verdict": self.verdict}
        # 顶层 evidence 常量(编译期已过 Evidence(...).to_dict() 存合约形)。
        out.update(self._declared_evidence_constants)
        if inc_rel:
            out["reliability"] = self.reliability
        top: list = []
        xtra: list = []
        n = len(row)
        for f, run, idx in cols.plan:
            if idx >= n:
                # 行太短:格子不存在 → 省略字段;min 门槛不设(#1813 §4
                # min 三情形之一,与 T1 订正后的行太短语义一致)。
                continue
            v = row[idx].strip()
            if v in empty:
                if idx in cols.min_idx:
                    # 空格子过不了 min 门槛 → 丢行(P1-1,宁少算);
                    # 判在计数之前,丢掉的行不记省略。
                    return None
                st = self._decl_stats
                if st is not None:
                    st.setdefault(f, [0, 0])[0] += 1   # 空格子省略(#1814)
                continue   # 空格子:对应字段不写(无证据即无话)
            if run(self, v, top, xtra) == "DROP_ROW":
                return None
        for k, val in top:
            out[k] = val
        extra_out: dict = {}
        for k, val in xtra:
            extra_out[k] = val
        if keep_unmapped:
            for i, v in enumerate(row):
                if i in cols.used:
                    continue
                v = v.strip()
                if v in empty:
                    continue
                extra_out[cols.inv.get(i, f"col_{i}")] = v
        if extra_out:
            out["extra"] = extra_out
        return out

    def parse_row(self, row: list[str]) -> dict | None:
        """IP 行:map_row 之后要求 IP 格子非空(#1859 票 B:键行由
        parse_key_row 负责,这里继续回 None,防键行字典漏进 IP 腿)。"""
        d = map_row(self, row)
        if d is None or not d["_ip"]:
            return None
        return d

    keys_sec = opts.get("keys")
    if keys_sec is None:
        parse_key_row = None
    else:
        key_ref = keys_sec["column"]
        if keys_sec.get("type") is not None:
            _single_type = keys_sec["type"]
            _type_ref = None
            _type_values = None
        else:
            _single_type = None
            _type_ref = keys_sec["type_column"]
            _type_values = dict(keys_sec["type_values"])

        def parse_key_row(self, row: list[str]):
            """键行(#1859 票 B):返回 (状态, 标准写法, 证据字典)。
            状态 = key / none(键格子空)/ key_bad(归一失败)/
            key_type_unknown(类型格子的值不在 type_values)/ min
            (map_row 门槛不达标,整行丢)。证据字典 = map_row 结果
            去掉 _ip 与一切下划线开头的内部键。"""
            d = map_row(self, row)
            if d is None:
                return ("min", None, None)
            b = self._decl_bind
            # 列号换算只按对照缓存一次(#1859 评审 P2-9):bind 是
            # 走查 / 收割各建一次的对象,身份变就重算。
            if _bind_cache.get("bind") is not b:
                _bind_cache["bind"] = b
                _bind_cache["kidx"] = _col_index(key_ref, b)
                _bind_cache["tidx"] = _col_index(_type_ref, b) \
                    if _type_ref is not None else None
            kidx = _bind_cache["kidx"]
            raw = row[kidx] if kidx is not None and kidx < len(row) \
                else None
            if raw is None or not raw.strip():
                return ("none", None, None)
            if _single_type is not None:
                ktype = _single_type
            else:
                tval = _cell(row, _bind_cache["tidx"]).strip()
                ktype = _type_values.get(tval)
                if ktype is None:
                    return ("key_type_unknown", None, None)
            canonical = _KEY_NORMALIZERS[ktype](raw.strip())
            if canonical is None:
                return ("key_bad", None, None)
            ev = {k: v for k, v in d.items() if not k.startswith("_")}
            return ("key", canonical, ev)

    key_refs: tuple = ()
    if keys_sec is not None:
        key_refs = tuple(
            r for r in (keys_sec.get("column"), keys_sec.get("type_column"))
            if r is not None)
        _bind_cache: dict = {}   # parse_key_row 的列号缓存(按 bind 身份)

    # 真表头核对名单并上 ip_column(P1-1 二修):ip_ref 不经 build_exec,
    # used_refs 从不含它——上游把 IP 列改名时表头核对放行、走查第一行
    # 才抛不带列名的 TypeError;并进名单后与其它声明列同一句式一次抛齐。
    return (parse_row, parse_key_row, o["delimiter"], o["skip_lines"],
            o["header"], (ip_ref, *used_refs, *key_refs))


def _compile(doc: dict, declared_in: str, path):
    """把一份已通过校验的声明编译成动态源类(§4:type() 建类,
    SourceBase.__init_subclass__ 守卫照过,不绕过;#1814 起不再收
    header_names——列名对照改在每次读文件时按真表头建)。"""
    base = CsvSource if doc["parser"] == "csv" else IpListSource
    attrs: dict = {}
    for key, mode in _DECL_ATTR_MODES:
        v = _decl_attr(key, mode, doc, base)
        if v is not _UNSET:
            attrs[key] = v
    attrs.update({
        # T4/T5 消费:这份源出自哪个目录、声明文件在哪。
        "declared_in": declared_in,
        "declaration_path": str(path),
        # T4a-2:声明来源文件的字节指纹(YAML 与数据目录 .py 同款;
        # .py 源的由 data_python_modules 打,这里是 YAML 路径的字节)。
        "declaration_sha256": _hashlib.sha256(
            _Path(path).read_bytes()).hexdigest(),
        "__doc__": f"Declared source {doc['name']} (#1795 declaration "
                   f"{declared_in}: {path})",
    })
    # evidence 常量(#1813:csv 也生效):编译期过 Evidence(...).to_dict()
    # 存合约形(native_types → _native_types),parse_row 并进每一行;
    # to_dict 里的 verdict 缺省 malicious / classification_type / reliability
    # 不算常量——三者由声明顶层与 include_reliability 负责,去掉免得
    # 污染每一行。
    # 常量口径抽成 _evidence_constants(#1815 P1-3),与 --expect-for
    # 共用;to_dict 里的 verdict 缺省 malicious / classification_type /
    # reliability 不算常量——三者由声明顶层与 include_reliability 负责。
    if "evidence" in doc:
        attrs["_declared_evidence_constants"] = _evidence_constants(doc)
    if doc["parser"] == "csv":
        attrs.setdefault("_declared_evidence_constants", {})
    if doc["parser"] == "ip_list" and "evidence" in doc:
        # 常量字典原样作额外关键字参数传 get_insert_data 里的 Evidence(...)。
        attrs["_declared_evidence"] = dict(doc["evidence"])

        def get_insert_data(self) -> dict:
            from .._evidence import Evidence
            return Evidence(
                classification_type=self.classification_type,
                verdict=self.verdict,
                reliability=self.reliability,
                **self._declared_evidence,
            ).to_dict()

        attrs["get_insert_data"] = get_insert_data
    if doc["parser"] == "ip_list":
        kt = doc.get("key_types") or []
        # #1925:ip_list 一律编译(parse_raw 末尾带下载期守卫;带键名单
        # 的守卫不在这条路上),不再回落基类缺省。
        plan = _compile_ip_list_parse(doc.get("ip_list"), kt[0] if kt else None)
        attrs["parse_raw"] = plan.parse_raw
        if kt:
            # 带键名单(#1859 票 A):整份文件都是键,IP 库恒空 ——
            # member_networks 覆写成空迭代(IP 腿 rebuild 零记录提交,
            # 只键源守卫见 _strkeys.rebuild_with_keys)。
            attrs["has_keys"] = True
            attrs["key_types"] = (kt[0],)
            attrs["ip_rows"] = False

            def _keyed_no_ip_guard(self, entries) -> None:
                # #1931(review-1944 P0-1):带键名单的 parse_raw 产出
                # 域名 / URL / 哈希原词,entry 不是 IP 词,基类下载期
                # IP 守卫不查;错误页由零键拒落盘(kept == 0 抛
                # RuntimeError,#1859 票 A)拦。按源的类型声明,不是
                # 开关:无声明键、无环境变量、无运行期参数。
                return None

            attrs["_guard_entries"] = _keyed_no_ip_guard

            def member_networks(self):
                return iter(())

            attrs["member_networks"] = member_networks

            def _decl_key_evidence(self) -> dict:
                # 与 get_insert_data 里那次 Evidence(...) 调用逐字同参;
                # 不写 Evidence(**self.get_insert_data()):to_dict 会把
                # native_types 改名成 _native_types,反过来喂构造函数
                # 会炸(#1859 票 A 细节 1)。
                from .._evidence import Evidence
                return Evidence(
                    classification_type=self.classification_type,
                    verdict=self.verdict,
                    reliability=self.reliability,
                    **getattr(self, "_declared_evidence", {}),
                ).to_dict()

            attrs["_decl_key_evidence"] = _decl_key_evidence
            attrs["harvest_keys"] = plan.harvest_keys
            # 样例对拍的缝(_sample_errors 同一把尺,不经私有状态);
            # staticmethod:token_of_line 不吃 self,别让它变绑方法。
            attrs["_decl_token_of_line"] = staticmethod(plan.token_of_line)
            attrs["_decl_key_normalize"] = staticmethod(_KEY_NORMALIZERS[kt[0]])
    else:
        opts = doc["csv"]
        parse_row, parse_key_row, delim, skip_lines, header, col_refs = \
            _compile_csv_parse(opts)
        keys_sec = opts.get("keys")
        attrs["parse_row"] = parse_row
        # delimiter / skip_lines 用 CsvSource 同名类属性口径;
        # header 行本身不是数据,并入 skip_lines 交给 _member_rows 跳。
        attrs["delimiter"] = delim
        attrs["skip_lines"] = skip_lines + (1 if header else 0)

        def _csv_declared_no_sample_guard(self, entries) -> None:
            # #1954:声明式 csv 显式覆写回不查——本编译分支的
            # parse_raw 已整份走查(表头核对 + 逐行统计 + 零行门槛,
            # #1814),抽样属重复校验;也排掉「前 K 行全坏、K+1 行起
            # 才有好行」的理论误拒面(facts-1954 §4 方案 A 第 2 点)。
            return None

        attrs["_guard_entries"] = _csv_declared_no_sample_guard
        # #1814:真表头核对与丢行统计的实例状态。_decl_skip_lines 是
        # 声明原值(不含表头行);_decl_bind / _decl_stats 在读文件时设。
        attrs["_decl_header"] = header
        attrs["_decl_skip_lines"] = skip_lines
        attrs["_decl_names"] = tuple(opts.get("names") or ())
        attrs["_decl_name_refs"] = tuple(
            r for r in col_refs if isinstance(r, str))
        attrs["_decl_int_refs"] = tuple(
            r for r in col_refs if isinstance(r, int))
        attrs["_decl_bind"] = None
        attrs["_decl_stats"] = None
        attrs["_decl_cols"] = None   # 随对照表的换算记录(P2-3,_DeclCols)

        def _bind_real_header(self) -> dict[str, int]:
            """读真表头、建列名 → 列号对照(#1814 §3.2):header 为真
            打开 self._path 跳过声明的 skip_lines 读一行;header 为假
            用声明的 names。出错抛 RuntimeError = 这次读文件不生效。"""
            if not self._decl_header:
                return _bind_from_source(None, self._decl_names,
                                         self.delimiter, self._decl_name_refs)
            with open(self._path, "r", encoding="utf-8") as f:
                for _ in range(self._decl_skip_lines):
                    if f.readline() == "":
                        break
                line = f.readline()
            if not line.strip():
                raise RuntimeError(
                    f"declared csv source {self.name}: "
                    f"{self._path} 读不到表头行(文件不够一行)")
            return _bind_from_source(line, self._decl_names,
                                     self.delimiter, self._decl_name_refs)

        def _member_rows(self):
            # #1814 §3.1:member_networks 与 rebuild 都经基类
            # _member_rows 进来,两条读路径在开读前先把真表头对照建
            # 好;覆写不是生成器,出错当场抛,不用等到迭代;基类行读取
            # 逻辑一字不改。限制(P2-10):对照表是实例级可变状态——
            # 同一实例上先开的采样/迭代句柄读的是旧列序,对照表却已是
            # 新的;`header` 为假时 _bind_real_header 不读文件,对照只
            # 由声明的 names 和 delimiter 算出,同一实例每次算的内容恒
            # 等,P2-10 描述的「先开的句柄读到新对照」没有新内容可读
            # (ipsum 自 #1798 T2 批 2 起就是这种源);`header` 为真的
            # 声明式 csv 源进场之前仍必须改成按迭代传对照。
            self._decl_bind = _bind_real_header(self)
            return CsvSource._member_rows(self)

        attrs["_bind_real_header"] = _bind_real_header
        attrs["_member_rows"] = _member_rows

        if keys_sec is not None:
            # 带键 csv(#1859 票 B,task-1859 §4.2 接点三):键属性放对
            # 位置,下游全是 getattr 读法。ip_rows 只看有没有 ip_column,
            # 一处推导。
            attrs["has_keys"] = True
            attrs["key_types"] = tuple(doc["key_types"])
            attrs["ip_rows"] = "ip_column" in opts
            attrs["parse_key_row"] = parse_key_row

            def harvest_keys(self):
                """(#1859 票 B)流式收割键行:先建真表头对照(上游改
                了表头在这里抛,整轮重建失败、什么都不提交);一个
                reader 读到底(行号 reader.line_num,与走查同口径);
                逐行 parse_key_row,状态 key 才出 (标准写法, Evidence);
                其余状态只计数;明细 WARNING 最多 20 行,且只收真键问题
                (key_bad / key_type_unknown / min;none = 键格子空,是
                混合源里正常的纯 IP 行,#1859 评审 P1-2:进明细会占满
                名额把真问题挤出去);汇总放 finally,调用方提前止住也
                不丢。"""
                from .._evidence import Evidence as _Ev
                self._decl_bind = _bind_real_header(self)
                bind_names = tuple(
                    n for _, n in sorted(self._decl_bind.items()))
                kcol = _col_keep_name(keys_sec["column"], bind_names)
                tcol = _col_keep_name(keys_sec["type_column"], bind_names) \
                    if keys_sec.get("type_column") is not None else None
                rows = accepted = key_bad = unknown = min_d = none = 0
                issues: list[tuple] = []
                try:
                    with open(self._path, "r", encoding="utf-8") as f:
                        for _ in range(self.skip_lines):
                            if not f.readline():
                                break
                        reader = _csv.reader(f, delimiter=self.delimiter)
                        for row in reader:
                            rows += 1
                            if not row or (len(row) == 1
                                           and not row[0].strip()):
                                continue
                            state, canon, ev = self.parse_key_row(row)
                            if state == "key":
                                accepted += 1
                                yield canon, _Ev(**ev)
                                continue
                            if state == "key_bad":
                                key_bad += 1
                            elif state == "key_type_unknown":
                                unknown += 1
                            elif state == "min":
                                min_d += 1
                            else:
                                none += 1
                            # none(键格子空)= 混合源里正常的纯 IP 行,
                            # 不是键问题:只进汇总计数,不进明细
                            # (#1859 评审 P1-2:进明细会占满 20 行名额,
                            # 把真 key_bad / key_type_unknown 挤出去)。
                            if state != "none" and len(issues) < 20:
                                b = self._decl_bind
                                if state == "key_type_unknown":
                                    idx = _col_index(
                                        keys_sec["type_column"], b)
                                    col, val = tcol, _cell(row, idx)
                                else:
                                    idx = _col_index(
                                        keys_sec["column"], b)
                                    col, val = kcol, _cell(row, idx)
                                issues.append(
                                    (reader.line_num, col, val, state))
                finally:
                    _log.info(
                        "declared csv keys harvest: source=%s rows=%d "
                        "accepted=%d key_bad=%d key_type_unknown=%d "
                        "min=%d none=%d", self.name, rows, accepted,
                        key_bad, unknown, min_d, none)
                    for lineno, col, val, state in issues:
                        _log.warning(
                            "declared csv key issue: source=%s line=%d "
                            "column=%s value=%s problem=%s",
                            self.name, lineno, col, val, state)

            attrs["harvest_keys"] = harvest_keys

        def parse_raw(self, raw: bytes) -> list[str]:
            # #1814 §3.4:下载期把整个文件走一遍。先按真表头建列名对照
            # (出错 = 这次下载不生效——原始字节还在内存,拋错时旧文件
            # 一字不动);再逐行统计保留/丢弃/字段省略,最后判该抛错的
            # 情况收集齐一次抛;对得上才照 CsvSource.parse_raw 原样返回
            # (原始字节落盘契约不变)。
            text = raw.decode(errors="ignore")
            lines = text.splitlines()
            skip = self._decl_skip_lines
            if self._decl_header:
                line = lines[skip] if skip < len(lines) else ""
                if not line.strip():
                    raise RuntimeError(
                        f"declared csv source {self.name}: 响应里读不到"
                        "表头行(文件不够一行)")
                bind = _bind_from_source(line, self._decl_names,
                                         self.delimiter,
                                         self._decl_name_refs)
            else:
                bind = _bind_from_source(None, self._decl_names,
                                         self.delimiter,
                                         self._decl_name_refs)
            self._decl_bind = bind
            omit: dict[str, list[int]] = {}
            self._decl_stats = omit
            try:
                keyed = parse_key_row is not None
                if keyed:
                    drops = {"row_empty": 0, "ip_bad": 0, "key_bad": 0,
                             "key_type_unknown": 0, "min": 0}
                else:
                    drops = {"ip_empty": 0, "ip_bad": 0, "min": 0}
                issues: list[tuple] = []
                issue_total = 0
                kept = 0
                key_rows = 0
                dropped = 0
                names = tuple(n for _, n in sorted(bind.items()))
                ip_ref = opts.get("ip_column")
                ip_idx = _col_index(ip_ref, bind)
                ip_name = _col_keep_name(ip_ref, names)
                if keyed:
                    key_idx = _col_index(keys_sec["column"], bind)
                    key_name = _col_keep_name(keys_sec["column"], names)
                    type_idx = _col_index(keys_sec["type_column"], bind) \
                        if keys_sec.get("type_column") is not None else None
                    type_name = _col_keep_name(keys_sec["type_column"],
                                               names) \
                        if type_idx is not None else None
                int_seen = {c: False for c in self._decl_int_refs}
                start = skip + (1 if self._decl_header else 0)
                # 一个 reader 走到底(P2-1):带引号的跨行字段算一格,
                # 行号用 reader.line_num(与基类 _member_rows 同切行口
                # 径,逐行单独喂 reader 会把跨行字段切成两段、丢行数
                # 虚高)。
                reader = _csv.reader(lines[start:], delimiter=self.delimiter)
                for row in reader:
                    lineno = reader.line_num + start
                    # 整行空白不算丢行(P2-8):真空白行 reader 产 [],
                    # 只剩空白格的单格行也不计,不白占明细名额。
                    if not row or (len(row) == 1 and not row[0].strip()):
                        continue
                    for c in int_seen:
                        if len(row) > c:
                            int_seen[c] = True
                    if keyed:
                        # 带键走查(#1859 票 B):每行同时记 IP 和键两类
                        # 账;IP 格子空不算丢(键行照常保留),所以没有
                        # ip_empty 这个计数;五个计数加起来可以大于
                        # dropped(一行可以只丢键、IP 行照留)。
                        state, _canon, _ev = self.parse_key_row(row)
                        raw_ip = row[ip_idx] if ip_idx is not None \
                            and ip_idx < len(row) else None
                        ip_empty = raw_ip is None or not raw_ip.strip()
                        if state == "min":
                            # 整行丢:IP 与键两腿都进不去。
                            drops["min"] += 1
                            dropped += 1
                            issue_total += 1
                            if len(issues) < 20:
                                issues.append(
                                    (lineno, ip_name, raw_ip or "", "min"))
                            continue
                        ip_kept = key_kept = False
                        if not ip_empty:
                            if not _parseable_ip(raw_ip.strip()):
                                drops["ip_bad"] += 1
                                issue_total += 1
                                if len(issues) < 20:
                                    issues.append(
                                        (lineno, ip_name, raw_ip.strip(),
                                         "ip_bad"))
                            else:
                                kept += 1
                                ip_kept = True
                        if state == "key":
                            key_rows += 1
                            key_kept = True
                        elif state in ("key_bad", "key_type_unknown"):
                            drops[state] += 1
                            issue_total += 1
                            if len(issues) < 20:
                                if state == "key_type_unknown":
                                    cell = _cell(row, type_idx)
                                    issues.append(
                                        (lineno, type_name, cell, state))
                                else:
                                    cell = _cell(row, key_idx)
                                    issues.append(
                                        (lineno, key_name, cell, state))
                        elif state == "none" and ip_empty:
                            drops["row_empty"] += 1
                        if not ip_kept and not key_kept:
                            dropped += 1
                        continue
                    raw_ip = row[ip_idx] if ip_idx < len(row) else None
                    if raw_ip is None or not raw_ip.strip():
                        drops["ip_empty"] += 1
                        problem = "ip_empty"
                    elif not _parseable_ip(raw_ip.strip()):
                        drops["ip_bad"] += 1
                        problem = "ip_bad"
                    elif self.parse_row(row) is None:
                        drops["min"] += 1
                        problem = "min"
                    else:
                        kept += 1
                        continue
                    issue_total += 1
                    if len(issues) < 20:
                        issues.append((lineno, ip_name,
                                       raw_ip.strip() if raw_ip is not None
                                       else "", problem))
                errs: list[str] = []
                # 两条「zero rows kept」文案相同,并成一句条件(#1859 评审
                # P2-9):带键看 kept+key_rows,纯 IP 只看 kept。
                if kept == 0 and (not keyed or key_rows == 0):
                    errs.append(
                        "zero rows kept from response (likely an error page "
                        "or a header mismatch), not installing")
                missing_int = [c for c, seen in int_seen.items() if not seen]
                if missing_int:
                    errs.append(
                        f"按列号声明的列在所有行里都不存在: {missing_int}")
                if errs:
                    raise RuntimeError(
                        f"declared csv source {self.name}: " + "; ".join(errs))
                field_omitted = sum(e + c for e, c in omit.values())
                if keyed:
                    _log.info(
                        "declared csv rows: source=%s kept=%d key_rows=%d "
                        "dropped=%d field_omitted=%d", self.name, kept,
                        key_rows, dropped, field_omitted)
                    _log.info(
                        "declared csv drops: source=%s row_empty=%d "
                        "ip_bad=%d key_bad=%d key_type_unknown=%d min=%d",
                        self.name, drops["row_empty"], drops["ip_bad"],
                        drops["key_bad"], drops["key_type_unknown"],
                        drops["min"])
                else:
                    dropped = drops["ip_empty"] + drops["ip_bad"] \
                        + drops["min"]
                    _log.info(
                        "declared csv rows: source=%s kept=%d dropped=%d "
                        "field_omitted=%d", self.name, kept, dropped,
                        field_omitted)
                    _log.info(
                        "declared csv drops: source=%s ip_empty=%d ip_bad=%d "
                        "min=%d", self.name, drops["ip_empty"], drops["ip_bad"],
                        drops["min"])
                if omit:
                    # 没有省略就不打(P2-8,§3.5);丢了超 20 条明细时
                    # 在这行带 listed=20 提醒。kept 是解析保留数,不等于
                    # 入库数(噪声闸与去重在重建期)。
                    pairs = " ".join(
                        f"{t}={e}/convert={c}"
                        for t, (e, c) in sorted(omit.items()))
                    listed = " listed=20" if issue_total > 20 else ""
                    _log.info("declared csv omissions: source=%s %s%s",
                              self.name, pairs, listed)
                for lineno, col, value, problem in issues:
                    _log.warning(
                        "declared csv row issue: source=%s line=%d column=%s "
                        "value=%s problem=%s",
                        self.name, lineno, col, value, problem)
            except Exception:
                # 失败路径复原实例状态(P2-2):被拒文件的对照与计数不
                # 留在实例上。
                self._decl_bind = None
                self._decl_stats = None
                raise
            self._decl_stats = None
            return CsvSource.parse_raw(self, raw)

        attrs["parse_raw"] = parse_raw
    return type("Declared_" + doc["name"], (base,), attrs)


def _sample_errors(doc: dict, path, cls) -> list[str]:
    """§5 sample 校验:喂 sample.input 给编译后的类,结果必须与
    sample.expect 完全相等(顺序也算)。"""
    sample = doc["sample"]
    data_dir = _Path(path).parent   # 只读用途;实例化不碰盘内容
    inst = cls(data_dir=data_dir)
    if doc["parser"] == "ip_list" and doc.get("key_types"):
        # 带键名单(#1859 票 A):逐行走 token_of_line + 同一个归一函数,
        # 产出标准写法列表与 expect 整份比(顺序也算)。expect 每项必须
        # 是字符串(校验器已拦非字符串,这里再对拍一次)。
        skip = (doc.get("ip_list") or {}).get("skip_lines", 0)
        got: list[str] = []
        for line in sample["input"].splitlines()[skip:]:
            tok = inst._decl_token_of_line(line)
            if tok is None:
                continue
            canonical = inst._decl_key_normalize(tok)
            if canonical is not None:
                got.append(canonical)
        want = sample["expect"]
        if got != want:
            return [f"sample: 键名单产出 {got!r} != expect {want!r}"]
        return []
    if doc["parser"] == "ip_list":
        got = inst.parse_raw(sample["input"].encode("utf-8"))
        want = sample["expect"]
        if got != want:
            return [f"sample: parse_raw 产出 {got!r} != expect {want!r}"]
        return []
    # csv:先按样例首行(names)建列名对照(#1814:校验期用样例),
    # 再逐行喂 parse_row(#1813 §5):保留行按顺序排成证据字典列表,
    # 与 expect 整份比;IP 无效的行算丢弃(与 _member_rows 同口径)。
    inst._decl_bind = _sample_bind(doc)
    lines = sample["input"].splitlines()
    rows = _csv.reader(lines[inst.skip_lines:], delimiter=inst.delimiter)
    got = []
    keyed = inst.has_keys and inst.parse_key_row is not None
    for row in rows:
        if not row:
            continue
        kst = kcanon = kev = None
        if keyed:
            kst, kcanon, kev = inst.parse_key_row(row)
            if kst == "min":
                # 整行丢(IP 腿同样进不去,parse_row 也会回 None)
                continue
        parsed = inst.parse_row(row)
        if parsed is not None and _parseable_ip(parsed["_ip"]):
            got.append(parsed)
        if kst == "key":
            # 带键 csv(#1859 票 B):同一行两样都有时 IP 在前;键行条目
            # = {_key: 标准写法, **证据字典}。
            e = {"_key": kcanon}
            e.update(kev)
            got.append(e)
    want = sample["expect"]
    if got != want:
        detail = ""
        for i, (g, w) in enumerate(zip(got, want)):
            if g != w:
                detail = f"第 {i} 行:实际 {g!r} != 期望 {w!r}"
                break
        else:
            detail = (f"保留行数 {len(got)} != expect 行数 {len(want)};"
                      f"实际 {got!r} vs 期望 {want!r}")
        return [f"sample: parse_row 产出与 expect 不符({detail})"]

    # 每条映射都要被样例盖到(#1813 §5):目标在某个 expect 行里产出
    # 过值,否则 = 这条映射永远不生效,报错。带 values 的另算:至少
    # 一行该列的原文在值表里(原文留档在 extra.<原列名>)。
    values_covered: set = set()
    for row in want:
        if isinstance(row.get("extra"), dict):
            for ek, ev in row["extra"].items():
                # split 产出的值是列表,不能直接进 set(Q23/task-T6 R3):
                # 先规范成可哈希(列表/元组转 tuple),否则 --validate 在
                # 「编译/样例执行」阶段炸 TypeError 而不是报样例错误。
                values_covered.add((f"extra.{ek}",
                                    tuple(ev) if isinstance(ev, (list, tuple))
                                    else ev))
    errs: list[str] = []
    o = _csv_opts(doc.get("csv") or {})
    cols = o.get("columns") or {}
    extra_group = cols.get("extra") if isinstance(cols.get("extra"), dict) else {}
    hdr_names = _csv_header_names(doc)

    def expect_has(target: str) -> bool:
        for row in want:
            if target in row:
                return True
            if target.startswith("extra.") and \
                    isinstance(row.get("extra"), dict) and \
                    target[len("extra."):] in row["extra"]:
                return True
        return False

    for f, c in cols.items():
        if f == "extra":
            for ek, ec in extra_group.items():
                if not expect_has(f"extra.{ek}"):
                    errs.append(f"csv.columns.extra.{ek}: 样例盖不到这条映射"
                                f"(没有任何 expect 行产出 extra.{ek})")
            continue
        spec = c if isinstance(c, dict) else {"from": c}
        if "values" in spec:
            orig = _col_keep_name(
                spec.get("from") if isinstance(spec, dict) else spec,
                hdr_names)
            table = spec["values"]
            hit = any(ev in table
                      for t, ev in values_covered if t == f"extra.{orig}")
            if not hit:
                errs.append(
                    f"csv.columns.{f}: 样例盖不到 values 值表(没有任何 "
                    f"expect 行的 {orig} 列原文在值表里)")
            continue
        if not expect_has(f):
            errs.append(f"csv.columns.{f}: 样例盖不到这条映射"
                        f"(没有任何 expect 行产出 {f})")
    return errs


# #2232:有 libyaml(C 解析器)就用它——每条后端测试的自动夹具都会把仓内
# 全部声明重新解析一遍,纯 Python 解析约 22 毫秒、C 解析约 2 毫秒;没有
# libyaml 时回落 SafeLoader,行为同旧。重复键 / 合并键规则见 _construct_mapping。
class _NoDupLoader(getattr(_yaml, "CSafeLoader", _yaml.SafeLoader)):
    """加载器拒绝重复键(#1813 §5):yaml.safe_load 里后一个键悄悄盖掉
    前一个(columns 里两列写同一字段就是静默丢映射),改成构造映射时
    发现同键第二次出现就抛 ConstructorError,problem_mark 指向第二个
    键,由现有「YAML 解析失败」带行号那条路折错。

    合并键(P2-9):`<<: *anchor` 之后再写同名覆盖键也会被拒——
    flatten_mapping 把合并来的键放在前面,覆盖键成第二个同名键。
    拒绝比静默合并保守,可接受;要覆盖就不用锚点,直接写全。"""


def _construct_mapping(loader, node, deep=False):
    loader.flatten_mapping(node)
    mapping = {}
    for key_node, value_node in node.value:
        key = loader.construct_object(key_node, deep=deep)
        try:
            hash(key)
        except TypeError:
            raise _yaml.constructor.ConstructorError(
                "while constructing a mapping", node.start_mark,
                f"found unhashable key {key!r}", key_node.start_mark)
        if key in mapping:
            raise _yaml.constructor.ConstructorError(
                "while constructing a mapping", node.start_mark,
                f"found duplicate key {key!r}", key_node.start_mark)
        mapping[key] = loader.construct_object(value_node, deep=deep)
    return mapping


_NoDupLoader.add_constructor(
    _yaml.resolver.BaseResolver.DEFAULT_MAPPING_TAG, _construct_mapping)


def _load_yaml(path: _Path):
    """读 + safe_load 一份声明文件;异常折成统一错误 dict。"""
    try:
        text = path.read_text(encoding="utf-8")
    except (OSError, UnicodeDecodeError) as e:
        # UnicodeDecodeError 是 ValueError 的子类,不在 OSError 里(评审 r3
        # P1):数据目录里一份非 UTF-8 的文件不能炸启动,走记错跳过。
        return None, None, [{"file": str(path), "line": 1,
                             "reason": f"读不了(不是合法 UTF-8 或 IO 错误): {e}"}]
    try:
        doc = _yaml.load(text, Loader=_NoDupLoader)
    except _yaml.YAMLError as e:
        mark = getattr(e, "problem_mark", None)
        line = mark.line + 1 if mark else 1
        return None, text, [{"file": str(path), "line": line,
                             "reason": f"YAML 解析失败: "
                                       f"{getattr(e, 'problem', None) or e}"}]
    if doc is None:
        # 空文件 / 纯注释文件:两个目录都记错,不静默跳过(评审 r2 P2-6;
        # 「无证据即无话」,静默跳过会让 --validate 对它打 OK)。
        return None, text, [{"file": str(path), "line": 1,
                             "reason": "文件为空或 YAML 文档为 null"}]
    return doc, text, []


def _python_source_profile() -> tuple[frozenset, frozenset, frozenset]:
    """现有 Python 源的 (源名集, 数据文件名集, reliability 档位集)。

    只读类属性,不实例化、不建注册表。调用方(2026-12-22 P2-9,
    review-1797-t4a-2 更正):启动路径经 scan_data_sources 每次都调
    (毫秒级实测可接受);``--validate`` 命令行也走它。类筛选共用
    _data_source_classes(P2-10:三份同形拷贝收成一份)。"""
    import importlib
    names, filenames, tiers = set(), set(), set()
    sources_dir = _Path(__file__).parents[1] / "_sources"
    for module_path in sorted(sources_dir.glob("*.py")):
        stem = module_path.stem
        if stem.startswith("_"):
            continue
        mod = importlib.import_module(f"._sources.{stem}", "ipdb")
        for cls in _data_source_classes(mod):
            names.add(cls.name)
            fn = getattr(cls, "filename", None)
            if fn:
                filenames.add(fn)
            rel = getattr(cls, "reliability", None)
            if rel is not None:
                tiers.add(rel)
    return frozenset(names), frozenset(filenames), frozenset(tiers)


def _python_publishers() -> dict[str, str]:
    """现有 Python 源的 {源名: publisher(声明了用声明,空串回落源名)}
    (#1834/Q22):数据目录声明的单人 publisher 判定要连 Python 源一起
    数——数据声明共用某 Python 源的 publisher 不算单人,不数会误报。
    只读类属性,模块已缓存,毫秒级。"""
    import importlib
    out: dict[str, str] = {}
    sources_dir = _Path(__file__).parents[1] / "_sources"
    for module_path in sorted(sources_dir.glob("*.py")):
        stem = module_path.stem
        if stem.startswith("_"):
            continue
        mod = importlib.import_module(f"._sources.{stem}", "ipdb")
        for cls in _data_source_classes(mod):
            pub = getattr(cls, "publisher", "")
            out[cls.name] = pub if isinstance(pub, str) and pub else cls.name
    return out


# 声明文件认可的扩展名(YAML 官方两种;#1917:此前只扫 *.yaml,.yml
# 声明文件被静默跳过)。scripts/check_data_license.py 持有同一份清单
# (该脚本刻意不 import ipdb——import 会建注册表),两侧一致性由
# test_declarations.py 的对拍测试钉住。
DECL_SUFFIXES = (".yaml", ".yml")
# P1-2(评审 r2,方案 b 收窄):仓内半边只认 .yaml。源数闸
# (scripts/check_source_counts.py)、feeds 清单(scripts/feeds_manifest.py)
# 与 ops 发现轮等仓内扫描点仍只认 .yaml;仓内放 .yml 会造成「服务加载了、
# 登记面看不见」的口径分裂(#1798 P1-1 修过同类病)。仓内遇 .yml 返回装载
# 错误 fail-loud 提示改名;`.yml` 只对数据目录开放。
REPO_DECL_SUFFIXES = (".yaml",)
# P1-1(评审 r2):仓内声明目录自带的说明文件(sources.d/README.md,
# Dockerfile 的 COPY backend/ 会带进镜像)是文档、不是写错后缀的声明,
# 不打异后缀 WARN——否则生产每次启动 / 重扫 / --validate 都打一条假
# WARN,告警信号变常驻噪声。数据目录不豁免:那里出现 .md 属异常,照打。
REPO_IGNORED_SUFFIXES = (".md",)


def _scan_dir(d: _Path, suffixes: tuple[str, ...] = DECL_SUFFIXES,
              ignored_suffixes: tuple[str, ...] = (),
              warn_skipped: bool = True,
              skipped_out: list[dict] | None = None):
    """目录里每份声明文件(*.yaml / *.yml,#1917)→
    (path, doc, text, load_errors)。其它扩展名的普通文件(排除 .py
    源、ignored_suffixes 与点开头的隐藏件)打一行 WARN「声明文件要用
    .yaml / .yml 后缀,已跳过」——静默跳过就是 #1917 的病灶,提示但不
    炸扫描;skipped_out 给了的话把跳过文件按错误 dict 形状记进去
    (--validate 据此给每个跳过文件打一行 ERR,不打重复 WARN,P2-4)。
    suffixes 传 REPO_DECL_SUFFIXES 时仓内只认 .yaml,遇 .yml 返回装载
    错误 fail-loud 提示改名(P1-2b)。按文件名字典序;同名 .yaml / .yml
    并存时两份都进校验,源名/文件名查重按现有失败语义裁决(先到的
    留下,后到的报重名:仓内炸 / 数据目录记错跳过)——顺序即裁决,
    不做键级合并(本加载器没有按文件合并键的语义,半个声明不如明确
    报错)。扩展名大小写不敏感(.YAML 同认)。先后缀、再判 is_file:
    名字带声明后缀的悬空符号链接 / 目录照旧交 _load_yaml 折成
    「读不了」错,不静默(P2-2)。"""
    out = []
    if not d.is_dir():
        return out
    for p in sorted(d.iterdir(), key=lambda p: p.name):
        suffix = p.suffix.lower()
        if suffix in suffixes:
            doc, text, errs = _load_yaml(p)
            out.append((p, doc, text, errs))
        elif suffix in DECL_SUFFIXES:
            # 只在仓内口径(suffixes 不含它)走到这里:.yml 按错误
            # dict 形状返回,走各目录半边既有的失败语义。
            out.append((p, None, "", [{"file": str(p), "line": 1,
                "reason": "声明文件要用 .yaml 后缀(仓内目录不收 "
                          ".yml,请改名;.yml 只对数据目录开放)"}]))
        elif (warn_skipped or skipped_out is not None) and p.is_file() \
                and suffix != ".py" and suffix not in ignored_suffixes \
                and not p.name.startswith("."):
            if warn_skipped:
                _log.warning(
                    "declaration skipped %s: 声明文件要用 .yaml / .yml 后缀,"
                    "已跳过", p)
            if skipped_out is not None:
                skipped_out.append(
                    {"file": str(p), "line": 1,
                     "reason": "声明文件要用 .yaml / .yml 后缀,已跳过"})
    return out


def _build_decl(doc, p, text, declared_in: str) -> tuple[list[dict], object]:
    """编译 + P1-3 表头列名检查 + 样例校验(P2-2:仓内错误收集齐、
    循环完再抛,不是第一个坏文件就断;样例失败与校验失败同待遇)。
    返回 (该文件的错误 dict 清单, 编译类或 None)。
    (原 declared_instances 内部闭包,抽出供仓内/数据目录两半共用。)"""
    errs: list[str] = []
    cls = None
    lines = _line_index(text)
    # 旧 P1-3 列名检查收进 _validate_csv_opts(#1813):列名不在
    # 表头/names 全集在校验期报错,这里不再重复。#1814:_compile 不再
    # 收 header_names,运行时列名对照来自真文件表头。
    if not errs:
        try:
            cls = _compile(doc, declared_in, p)
            errs.extend(_sample_errors(doc, p, cls))
        except Exception as e:
            cls = None
            errs.append(f"编译/样例执行失败: {type(e).__name__}: {e}")
    out = [{"file": str(p), "line": lines.get(e.split(":", 1)[0], 1),
            "reason": e} for e in errs]
    return out, cls


def _scan_repo_yaml(data_dir: _Path, known_names, known_filenames,
                    tiers) -> tuple[list, set[str], set[str]]:
    """仓内声明目录(ipdb/sources.d)半边:校验 + 编译,fail-loud——任何
    失败(校验/编译/样例)收集齐后抛一个 RuntimeError(每个文件一段:
    路径+行号+原因,与元数据契约违规同级)。P1-1:filename 也在声明间
    查重。返回 (实例, 仓内声明源名集, 仓内声明文件名集)——后两者给
    数据目录半边当已占用名字(P1-1 接线,test_filename_repo_vs_data_
    same_wiring 钉)。"""
    repo_dir = repo_decl_dir()
    # P1-2b:仓内只认 .yaml、.md 说明文件不告警(见 REPO_* 常量注释)。
    repo_scanned = (_scan_dir(repo_dir, suffixes=REPO_DECL_SUFFIXES,
                              ignored_suffixes=REPO_IGNORED_SUFFIXES)
                    if repo_dir.is_dir() else [])
    repo_errs: list[dict] = []
    repo_ok: list[tuple[dict, _Path, str]] = []
    repo_names: set[str] = set()
    repo_filenames: set[str] = set()
    for p, doc, text, load_errs in repo_scanned:
        repo_errs.extend(load_errs)
        if doc is None:
            continue
        file_errs = validate_declaration(
            doc, p, known_names=known_names, known_filenames=known_filenames,
            reliability_tiers=tiers,
            other_decl_names=frozenset(repo_names),
            other_decl_filenames=frozenset(repo_filenames), text=text)
        if file_errs:
            repo_errs.extend(file_errs)
            continue
        if isinstance(doc.get("name"), str):
            repo_names.add(doc["name"])
        if isinstance(doc.get("filename"), str):
            repo_filenames.add(doc["filename"])
        repo_ok.append((doc, p, text))
    if repo_errs:
        raise RuntimeError(
            "仓内声明文件校验失败(与元数据契约违规同级,启动即炸;"
            f"{len(repo_errs)} 处):\n"
            + "\n".join(f"  {e['file']}:{e['line']}: {e['reason']}"
                         for e in repo_errs))
    repo_build_errs: list[dict] = []
    repo_cls: list = []
    for doc, p, text in repo_ok:
        build_errs, cls = _build_decl(doc, p, text, "repo")
        if build_errs:
            repo_build_errs.extend(build_errs)
        else:
            repo_cls.append(cls)
    if repo_build_errs:
        raise RuntimeError(
            "仓内声明文件编译/样例失败(启动即炸):\n"
            + "\n".join(f"  {e['file']}:{e['line']}: {e['reason']}"
                         for e in repo_build_errs))
    # #1834/Q22:仓内声明的 publisher 表交给数据目录半边当计数底册
    # (判定口径见 _scan_data_yaml 的单人 publisher 检查);仓内自己的
    # 单人 publisher 仍由 _registry._publisher_table 启动即炸,不在这里
    # 预判(不放松仓内源校验)。
    repo_pubs: dict[str, str] = {}
    for doc, _p, _text in repo_ok:
        pub = doc.get("publisher")
        name = doc.get("name")
        if isinstance(name, str):
            repo_pubs[name] = (pub if isinstance(pub, str) and pub
                               else name)
    return ([cls(data_dir=data_dir) for cls in repo_cls],
            repo_names, repo_filenames, repo_pubs)


def _scan_data_yaml(data_dir: _Path, known_names, known_filenames, tiers,
                    other_decl_names=frozenset(),
                    other_decl_filenames=frozenset(),
                    other_pubs=None,
                    ) -> tuple[list, list[dict]]:
    """数据目录声明目录($DATA_DIR/sources.d)的 YAML 半边:记错跳过;
    返回 (实例, 错误清单),错误由调用方记录(记录时机见
    scan_data_sources)。other_decl_* = 已占用的源名/文件名(数据目录
    .py 源),与它们互斥;与仓内 Python 源的互斥走 known_names/
    known_filenames。other_pubs = 注册表其余成员的 {源名: publisher}
    (Python 源 + 仓内声明 + 数据目录 .py 源,#1834/Q22)。

    #1834/Q22:单人 publisher(声明值与源名不同、且全注册表只有它一个
    源在用)在这里按文件记 ERR 跳过,而不是留到 _registry._publisher_table
    抛 RuntimeError——数据目录的语义是「单文件失败记错跳过、启动不挂」
    (task-T1.md §5),留到注册表层一个坏声明会让整个服务起不来。仓内
    声明与 Python 源不受影响(仍是启动即炸,不放松校验)。带首尾空白
    的 publisher 是 _publisher_table 的另一条抛错形状,同类问题同待遇。"""
    data_dir_p = data_decl_dir(data_dir)
    data_scanned = _scan_dir(data_dir_p) if data_dir_p.is_dir() else []
    data_errs: list[dict] = []
    data_ok: list[tuple[dict, _Path, str]] = []
    data_names: set[str] = set()
    data_filenames: set[str] = set()
    for p, doc, text, load_errs in data_scanned:
        data_errs.extend(load_errs)
        if doc is None:
            continue
        if not isinstance(doc, dict):
            # P1-1(评审 r2):顶层不是映射(list/str/int 等)在
            # validate_declaration 有专门错误;不判它,下面的 doc.get
            # 会 AttributeError 炸启动,违背任务书 §5「单文件失败 →
            # 记错、跳过、继续启动」。
            data_errs.extend(validate_declaration(doc, p, text=text))
            continue
        name = doc.get("name")
        if isinstance(name, str) and (name in known_names
                                      or name in other_decl_names):
            data_errs.append(
                {"file": str(p), "line": _line_index(text).get("name", 1),
                 "reason": f"源名 {name!r} 与已登记源(Python 源 / "
                           f"仓内声明)或先扫到的另一份声明重名"})
            continue
        file_errs = validate_declaration(
            doc, p, known_names=known_names, known_filenames=known_filenames,
            reliability_tiers=tiers,
            other_decl_names=frozenset(other_decl_names)
            | frozenset(data_names),
            other_decl_filenames=frozenset(other_decl_filenames)
            | frozenset(data_filenames), text=text)
        if file_errs:
            data_errs.extend(file_errs)
            continue
        if isinstance(name, str):
            data_names.add(name)
        if isinstance(doc.get("filename"), str):
            data_filenames.add(doc["filename"])
        data_ok.append((doc, p, text))
    # 先编译/样例(具体原因优先),单人 publisher 检查只对编译成功的
    # 候选做——校验或样例已红的文件报它自己的原因,不被 publisher
    # 检查抢掉(#1834/Q22;编译失败的文件本来就不进注册表,不计数)。
    built: list[tuple[object, dict, _Path, str, object, object]] = []
    for doc, p, text in data_ok:
        build_errs, cls = _build_decl(doc, p, text, "data")
        if build_errs:
            data_errs.extend(build_errs)
            continue
        pub = doc.get("publisher")
        name = doc.get("name")
        if not (isinstance(pub, str) and pub):
            pub = name   # 校验已过,publisher 是非空字符串、name 是合法标识符
        built.append((cls, doc, p, text, name, pub))
    # #1834/Q22 单人 publisher 检查:其余成员(other_pubs)每个
    # publisher 先记 1 个用户,编译成功的候选再各 +1;候选的 publisher
    # 与源名不同且总用户数 == 1 → 该文件记 ERR 跳过(跨文件计数,两份
    # 声明共用同一 publisher = 2 个用户 = 放行)。带首尾空白的 publisher
    # 是 _publisher_table 的另一条抛错形状,同类问题同待遇。
    if other_pubs is None:
        other_pubs = {}
    from collections import Counter
    pub_counts: Counter = Counter(other_pubs.values())
    for _cls, _doc, _p, _text, _name, pub in built:
        pub_counts[pub] += 1
    accepted: list[tuple[object, dict, _Path, str, str]] = []
    for cls, doc, p, text, name, pub in built:
        if pub == name:
            accepted.append((cls, doc, p, text, name))
            continue
        if not isinstance(pub, str) or not pub or pub != pub.strip():
            data_errs.append(
                {"file": str(p),
                 "line": _line_index(text).get("publisher", 1),
                 "reason": f"发布者声明违规: publisher 要写成不带首尾"
                           f"空白的非空字符串,拿到 {pub!r}"
                           f"(口径同 _registry._publisher_table,#1834/Q22)"})
            continue
        if pub_counts.get(pub, 0) <= 1:
            data_errs.append(
                {"file": str(p),
                 "line": _line_index(text).get("publisher", 1),
                 "reason": f"发布者声明违规: publisher {pub!r} 只有它自己"
                           f"一个源在用——同属一家的另一个源没写或写岔了"
                           f"(数据目录按文件记错跳过,口径同 "
                           f"_registry._publisher_table,#1834/Q22)"})
            continue
        accepted.append((cls, doc, p, text, name))
    # #1846 republishes(转载关系)同款待遇:引用未登记源名在注册表层
    # 是 _registry._lineage_anchor_table 的 RuntimeError(启动即炸,
    # import ipdb / --validate 全 traceback),数据目录的语义是单文件
    # 失败记错跳过、启动不挂。计数底册 = Python 源 + 仓内声明 + 数据
    # 目录 .py 源 + 本批通过各项检查的声明名——本批内部互引(含循环
    # 引用)都在底册里,放行;引用底册外的名字 → 该文件记 ERR 跳过,
    # 其余源照常进注册表。publisher 检查被跳过的文件不进底册(它本
    # 来就不会注册,引用它同模型)。校验已过 ⇒ republishes 是字符串
    # 列表,直接比对即可。
    roster = (frozenset(known_names)
              | frozenset(other_decl_names or ())
              | {name for _c, _d, _p, _t, name in accepted})
    instances = []
    for cls, doc, p, text, name in accepted:
        bad = [a for a in (doc.get("republishes") or [])
               if a not in roster]
        if bad:
            data_errs.append(
                {"file": str(p),
                 "line": _line_index(text).get("republishes", 1),
                 "reason": f"转载声明违规: republishes 引用未登记源名 "
                           f"{bad[0]!r} —— 拼错、源已撤、或锚源在本批"
                           f"其他检查里被跳过(数据目录按文件记错跳过,"
                           f"口径同 _registry._lineage_anchor_table,#1846)"})
            continue
        instances.append(cls(data_dir=data_dir))
    return instances, data_errs


class DataScan(_NamedTuple):
    """scan_data_sources 的返回:实例列表、错误清单、跳过清单(T4a-2)。"""
    instances: list
    errors: list[dict]
    skipped: list[dict]


def scan_data_sources(data_dir: _Path,
                      python_modules: tuple | None = None,
                      python_pubs: dict | None = None) -> DataScan:
    """统一扫描入口(T4a-2):先清错误清单 → 加载 .py → 加载 YAML。

    两个目录的 YAML(仓内 fail-loud / 数据目录记错跳过)与数据目录
    .py 源都从这里走;_registry._discover_sources 与第 3 张的重新扫描
    只调它。python_modules:发现期已经 data_python_modules 加载好的
    (模块, 错误, 跳过) 三元组——传进来就不再重新加载(数据目录里的
    代码不在启动路径执行两遍),实例化也交给 _registry 的清点循环,
    这里只并 YAML 实例;缺省(命令行自检 / 第 3 张重新扫描)自己加载
    并实例化 + 过元数据门,instances 里含 .py 源实例。

    失败语义:仓内任何失败 → 收集齐抛 RuntimeError(启动即炸);数据
    目录失败 → 记入 declaration_errors() 并跳过;错误清单同时回到
    DataScan.errors。python_pubs:Python 源 publisher 表的注入缝(#557
    私名 patch 基线只许降,测试改参数缝;缺省 None = 现扫
    _python_publishers(),生产行为不变)。
    """
    _record_errors([])
    known_names, known_filenames, tiers = _python_source_profile()
    if python_modules is None:
        mods, py_errs, py_skips = data_python_modules(data_dir, known_names)
        py_instances, py_inst_errs = _py_data_instances(mods, data_dir)
    else:
        mods, py_errs, py_skips = python_modules
        py_instances, py_inst_errs = [], []
    # .py 侧错误先记:仓内 YAML 半边可能 raise,数据目录的错不跟它陪葬。
    _record_errors(py_errs + py_inst_errs)
    instances = list(py_instances)
    repo_insts, repo_decl_names, repo_decl_filenames, repo_pubs = \
        _scan_repo_yaml(data_dir, known_names, known_filenames, tiers)
    instances.extend(repo_insts)
    # 数据目录 YAML 的已占用名字并上 .py 源的名字/文件名(互斥;
    # .py 先扫、YAML 后扫,重名记到后扫到的 YAML 头上)。
    marked = [c for m in mods for c in _data_source_classes(m)
              if getattr(c, "declared_in", None) == "data"]
    py_names = {c.name for c in marked}
    py_filenames = {getattr(c, "filename", None) for c in marked} - {None}
    # 数据目录 .py 源的 publisher 表(#1834/Q22):同一口径,空串回落源名。
    py_data_pubs: dict[str, str] = {}
    for c in marked:
        pub = getattr(c, "publisher", "")
        py_data_pubs[c.name] = (pub if isinstance(pub, str) and pub
                                else c.name)
    data_insts, data_errs = _scan_data_yaml(
        data_dir, known_names, known_filenames, tiers,
        other_decl_names=py_names | repo_decl_names,
        other_decl_filenames=py_filenames | repo_decl_filenames,
        # #1834/Q22:单人 publisher 判定的计数底册 = Python 源 + 仓内
        # 声明 + 数据目录 .py 源的 {源名: publisher}。
        other_pubs={**(python_pubs if python_pubs is not None
                      else _python_publishers()),
                    **repo_pubs, **py_data_pubs})
    if data_errs:
        with _ERR_LOCK:
            _DATA_ERRORS.extend(data_errs)
        import logging
        for e in data_errs:
            logging.getLogger(__name__).warning(
                "declaration skipped %s:%s: %s",
                e["file"], e["line"], e["reason"])
    instances.extend(data_insts)
    return DataScan(instances=instances, errors=declaration_errors(),
                    skipped=py_skips)


def declared_instances(data_dir: _Path,
                       python_sources: list | None = None) -> list:
    """发现期入口(薄壳,T4a-2 起主体抽到 scan_data_sources):返回源
    实例列表。python_sources 参数保留(#1795 对外签名不变,``--validate``
    命令行不改);名字参照系改由 _python_source_profile() 现扫,本参数
    不再消费。

    失败语义不变:仓内任何失败 → 收集齐抛 RuntimeError;数据目录失败
    → 记入 declaration_errors() 并跳过。
    """
    return scan_data_sources(data_dir).instances


# ── 草稿(--draft / --expect-for,#1815)─────────────────────────
# 只读本地样例文件、只打印到屏幕(字段映射方案 report R7):存不存、
# 改不改由人决定,草稿永远不自动生效、不写任何文件;治理字段全部以
# TODO 注释给出——原样存盘会被校验器拦下,不会出现一份 publisher: TODO
# 的声明悄悄通过。能自动填的只有分隔符、有没有表头、IP 列和样例段;
# 语义判断(哪列是分类、哪列进 extra、值表怎么写)一律留给人。

_DRAFT_DELIMS = (",", ";", "|", "\t")
# 表头判据里「只含字母数字和 _ . - / ( ) :」的格子形状。
_DRAFT_HEADER_CHARS = _re.compile(r"^[A-Za-z0-9_.\-/():]+$")
_DRAFT_DATA_ROWS = 5          # sample.input 带的数据行数(任务 §3.1)
_DRAFT_DEFAULT_ROWS = 200


class _DraftDumper(_yaml.SafeDumper):
    """字符串一律双引号(任务 §3.3):last_seen: 2026-12-01 08:12:31
    不加引号会被 YAML 读成时间对象,yes / no / on / off 会被读成布尔;
    M1 的校验器会报这些错,但草稿自己不制造它们。"""


_DraftDumper.add_representer(
    str,
    lambda dumper, data: dumper.represent_scalar(
        "tag:yaml.org,2002:str", data, style='"'))


def _draft_dump(data) -> str:
    return _yaml.dump(data, Dumper=_DraftDumper, allow_unicode=True,
                      sort_keys=False, default_flow_style=False,
                      width=10 ** 6)


def _infer_delimiter(lines: list[str]) -> tuple[str, str | None]:
    """在逗号/分号/竖线/制表符里选「每行格数相同且不少于 2」占非空行
    95% 以上的那个;几个都行取格数最多的(任务 §4)。判不出来 →
    留逗号 + 原因。"""
    import collections
    nonempty = [ln for ln in lines if ln.strip()]
    best: tuple[str, int] | None = None
    for d in _DRAFT_DELIMS:
        counts = [len(next(_csv.reader([ln], delimiter=d)))
                  for ln in nonempty]
        if not counts:
            continue
        mode, freq = collections.Counter(counts).most_common(1)[0]
        if mode >= 2 and freq / len(counts) >= 0.95:
            if best is None or mode > best[1]:
                best = (d, mode)
    if best is None:
        return ",", "分隔符没认出来,请核对(候选拿不准时逐个试)"
    return best[0], None


def _infer_header(rows: list[list[str]]) -> bool:
    """任务 §4 表头判据:首行没有任何一格是地址、各格互不相同、
    至少一半的格子只含字母数字和 _ . - / ( ) :,且后面某行同一列里
    有地址 → true;否则 false。"""
    if not rows:
        return False
    first = [c.strip() for c in rows[0]]
    if any(c and _parseable_ip(c) for c in first):
        return False
    if len(set(first)) != len(first):
        return False
    if sum(1 for c in first if _DRAFT_HEADER_CHARS.match(c)) * 2 < len(first):
        return False
    n = len(first)
    for row in rows[1:]:
        for c in row[:n]:
            if c.strip() and _parseable_ip(c.strip()):
                return True
    return False


def _infer_ip_column(rows: list[list[str]],
                     header: bool) -> tuple[int | None, str | None]:
    """任务 §4 IP 列判据:非空格子 100% 能被 ipaddress 解析的列才算;
    多列都行取空格最少的(并列取最左)。判不出来 → (None, 列出
    候选列的说明)。"""
    data = rows[1:] if header else rows
    n = len(rows[0]) if rows else 0
    best: tuple[int, int] | None = None   # (空格数, 列号)
    cands: list[tuple[int, int, int]] = []  # (列号, 像地址格数, 非空格数)
    for i in range(n):
        nonempty = parse_ok = 0
        for row in data:
            c = row[i].strip() if i < len(row) else ""
            if not c:
                continue
            nonempty += 1
            if _parseable_ip(c):
                parse_ok += 1
        if nonempty == 0:
            continue
        cands.append((i, parse_ok, nonempty))
        if parse_ok == nonempty:
            empties = len(data) - nonempty
            if best is None or empties < best[0]:
                best = (empties, i)
    if best is not None:
        return best[1], None
    ranked = sorted(cands,
                    key=lambda t: (-t[1] / t[2], t[0]))[:3]
    hint = ", ".join(f"col_{i}({ok}/{nn} 格像地址)"
                     for i, ok, nn in ranked) or "没有像地址的格子"
    return None, f"没有认出全地址列;候选:{hint}"


def _draft_governance_comments() -> list[str]:
    """治理字段 scaffold:每个必填顶层字段一行 TODO 注释(任务 §3.1
    第 2 条)。是注释不是键,原样存盘会被校验器拦下。"""
    return [
        "# TODO(人填) name: ^[a-z][a-z0-9_]*$,全仓唯一",
        "# TODO(人填) url: 只许 http:// 或 https:// 开头",
        "# TODO(人填) filename: 不含路径分隔符,全仓唯一",
        "# TODO(人填) stale_days: 整数 ≥1",
        "# TODO(人填) category: threat|asset|geo_asn|other",
        "# TODO(人填) reliability: 须等于现有 Python 源已用的档位",
        "# TODO(人填) provenance_tier: A|B|C",
        "# TODO(人填) publisher: 非空字符串",
        "# TODO(人填) attribution: {name, url} 都非空字符串",
        "# TODO(人填) data_license: 许可闭集成员(sources.d/README.md)",
        "# TODO(人填) fields: 非空字符串列表",
    ]


def _draft_document(path: str, n: int,
                    sample_bind=None) -> tuple[str | None, str]:
    """读样例文件前 n 行,生成带注释的声明草稿(任务 §3.1);
    返回 (草稿文本, 错误)——成功时错误为空串,失败时草稿为 None。
    sample_bind:只给测试用的参数缝(#557 私名 patch 基线不许升;
    缺省 None = 用模块级 _sample_bind,生产行为不变)。"""
    import io
    import types
    try:
        text = _Path(path).read_text(encoding="utf-8")
    except (OSError, UnicodeDecodeError) as e:
        return None, f"读不了 {path}(IO 错误或不是合法 UTF-8): {e}"
    lines = text.splitlines()[:max(n, 1)]
    # P1-1(#1815 评审):utf-8 不去 BOM,Excel「CSV UTF-8」导出的样例
    # 首列会带 \ufeff;str.strip() 不去 U+FEFF,ip_column 会被写成
    # "\ufeffip" 再让 _sample_bind 报「列名不在表头里」。M2 专门支持了
    # BOM,这里同口径去一次。
    if lines:
        lines[0] = lines[0].lstrip("\ufeff")
    delim, delim_reason = _infer_delimiter(lines)
    rows = [r for r in _csv.reader(lines, delimiter=delim) if r]
    header = _infer_header(rows)
    ip_idx, ip_reason = _infer_ip_column(rows, header)

    take = rows[:_DRAFT_DATA_ROWS + (1 if header else 0)]
    buf = io.StringIO()
    # lineterminator 固定 \n:csv.writer 缺省 \r\n,会把 \r 带进
    # sample.input(草稿示例里出现 ^M,人看着像脏数据)。
    writer = _csv.writer(buf, delimiter=delim, lineterminator="\n")
    for r in take:
        writer.writerow(r)
    sample_input = buf.getvalue().rstrip("\n")

    csv_sec: dict = {"delimiter": delim, "header": header}
    if ip_idx is not None:
        # header 为真时用列名(与校验器的列名全集一致),为假用 0 起列号
        # (无 names 时列名没进全集,编译期只认列号)。
        csv_sec["ip_column"] = (rows[0][ip_idx].strip()
                                if header else ip_idx)
    else:
        csv_sec["ip_column"] = ""
    expect: list[dict] = []
    if ip_idx is not None and len(take) > (1 if header else 0):
        # P1-2(#1815 评审):坏形状草稿(列名不在表头等)这里会抛
        # RuntimeError/KeyError,没人接就是一屏 traceback;包住换成
        # 退出码 1 + 原因。
        bind = sample_bind or _sample_bind
        try:
            parse_row = _compile_csv_parse(csv_sec)[0]
            # M2 起 parse_row 每次查实例上的 _decl_bind;对照不走真文件,
            # 用样例首行现算(口径同校验期 _sample_bind,任务 §3.4「复用
            # M1/M2 的解析规则,不抄第二份」)。
            fake = types.SimpleNamespace(
                name="(draft)",   # parse_row 建对照用 _DeclCols(self.name,…)
                classification_type="other", verdict="informational",
                reliability=0.5,   # 草稿算 expect 用的临时声明值(任务 §3.4)
                _declared_evidence_constants={},
                _decl_bind=bind({"csv": csv_sec,
                                 "sample": {"input": sample_input}}),
                _decl_stats=None)
            for row in take[(1 if header else 0):]:
                parsed = parse_row(fake, row)
                if parsed is None or not _parseable_ip(parsed["_ip"]):
                    continue
                expect.append(parsed)
        except (RuntimeError, KeyError, TypeError, ValueError) as e:
            return None, f"草稿 csv 段跑不起来: {e}"

    doc = {
        "parser": "csv",
        # 临时值:算 expect 要有这两个值;人改了就跑 --expect-for 重算
        # 样例(任务 §3.1 第 3 条)。
        "classification_type": "other",
        "verdict": "informational",
        "csv": csv_sec,
        "sample": {"input": sample_input, "expect": expect},
    }
    out = [
        "# 草稿由 --draft 自动生成(只读样例文件,不下载、不写任何文件)。",
        "# 存不存、改不改由人决定;存进声明目录前必须过 --validate。",
        *_draft_governance_comments(),
    ]
    if delim_reason:
        out.append(f"# TODO(人填) {delim_reason}")
    if ip_reason:
        out.append(f"# TODO(人填) ip_column: {ip_reason}")
    if not header:
        names_hint = ", ".join(f"col_{i}" for i in range(len(rows[0]))) \
            if rows else "(没有行)"
        out.append(f"# TODO(人填) names: [{names_hint}](无表头文件给每列起名)")
    out.append("# TODO(人填) classification_type / verdict 上面临时值,"
               "改了就跑 --expect-for 重算样例。")
    return "\n".join(out) + "\n" + _draft_dump(doc), ""


def _evidence_constants(doc: dict) -> dict:
    """顶层 evidence 键 → 常量字典(#1815 P1-3:--expect-for 与校验期
    _compile 共用同一口径)。Evidence(...).to_dict() 的 verdict 缺省
    malicious / classification_type / reliability 不算常量——三者由声明
    顶层与 include_reliability 负责,去掉免得污染每一行;native_types
    序列化成 _native_types、空值被 to_dict 丢掉也在这里统一发生。"""
    if "evidence" not in doc:
        return {}
    from .._evidence import Evidence as _Ev
    consts = _Ev(**doc["evidence"]).to_dict()
    for k in ("classification_type", "verdict", "reliability"):
        consts.pop(k, None)
    return consts


def _recompute_sample(doc: dict) -> tuple[str | None, str]:
    """--expect-for:按人改过的 csv 段 / verdict / classification_type
    重算 sample.expect,只打印 sample 段(任务 §3.2)——通用的 YAML
    输出会把人写的注释全丢掉,所以不整份重打。返回 (文本, 错误)。"""
    import types
    if doc.get("key_types") or (isinstance(doc.get("csv"), dict)
                                and doc["csv"].get("keys") is not None):
        # R4 路 a(#1859 票 A,评审 P2-7 扩到 csv.keys):带键草稿的
        # expect 还不会重算,硬算会缺键行,贴回去 --validate 必红。
        # 拒绝并指路,可逆。
        return None, ("带键声明的 sample.expect 还不会重算,键行请手写,"
                      "写法见 README「带域名 / URL / 文件哈希行的声明」")
    for key in ("csv", "verdict", "classification_type", "sample"):
        if key not in doc:
            return None, f"缺 {key} 段/键(补上再跑 --expect-for)"
    if not isinstance(doc["csv"], dict) or not isinstance(doc["sample"], dict) \
            or "input" not in doc["sample"]:
        return None, "csv / sample 段形状不对(要映射,sample 里要有 input)"
    opts = doc["csv"]
    # P1-2(#1815 评审):ip_column 列名写错 / 键被删 / 留空(--draft 判
    # 不出时的原样输出,人忘填就跑 --expect-for)都会抛异常;包住换
    # 成退出码 1 + 原因,与 README「退出码 1」承诺一致。
    try:
        parse_row = _compile_csv_parse(opts)[0]
        fake = types.SimpleNamespace(
            name="(expect-for)",   # parse_row 建对照用 _DeclCols(self.name,…)
            classification_type=doc["classification_type"],
            verdict=doc["verdict"],
            reliability=doc.get("reliability"),
            # P1-3(#1815 评审):常量口径同校验期 _evidence_constants
            # (Evidence(...).to_dict() 加三键 pop),否则带顶层 evidence
            # 的草稿重算出的 expect 贴回去 --validate 会报「实际 != 期望」。
            _declared_evidence_constants=_evidence_constants(doc),
            # M2:对照表在实例上;csv/sample 段已在上方核对过存在,
            # 样例对照直接由 _sample_bind 现算(口径同校验期)。
            _decl_bind=_sample_bind(doc),
            _decl_stats=None)
        o = _csv_opts(opts)
        skip = o["skip_lines"] + (1 if o["header"] else 0)
        rows = _csv.reader(doc["sample"]["input"].splitlines()[skip:],
                           delimiter=o["delimiter"])
        expect: list[dict] = []
        for row in rows:
            if not row:
                continue
            parsed = parse_row(fake, row)
            if parsed is None or not _parseable_ip(parsed["_ip"]):
                continue   # 与样例对拍同口径:无效 IP 行算丢弃
            expect.append(parsed)
    except (RuntimeError, KeyError, TypeError, ValueError) as e:
        return None, f"草稿 csv 段跑不起来: {e}"
    return _draft_dump({"sample": {"input": doc["sample"]["input"],
                                   "expect": expect}}), ""


# ── 命令行 ──────────────────────────────────────────────────────────

def main(argv: list[str] | None = None) -> int:
    import argparse
    ap = argparse.ArgumentParser(
        prog="python -m ipdb._declarations",
        description="校验源声明文件(两个目录都扫;只读,不下载不重建)")
    ap.add_argument("--validate", action="store_true",
                    help="逐文件校验并打印 OK/ERR")
    ap.add_argument("--data-dir", default=None,
                    help="覆盖 $IP_RADAR_DATA_DIR(默认走 _paths)")
    ap.add_argument("--draft", metavar="样例文件",
                    help="读本地样例文件生成声明草稿(只读只打印,"
                         "不下载、不写任何文件;存不存由人决定)")
    ap.add_argument("--rows", type=int, default=_DRAFT_DEFAULT_ROWS,
                    help="--draft 只读前 N 行(缺省 200)")
    ap.add_argument("--expect-for", metavar="草稿文件",
                    help="按草稿的 csv/verdict/classification_type 重算"
                         "样例段,只打印 sample 段(不丢人写的注释)")
    args = ap.parse_args(argv)
    if args.draft:
        doc, err = _draft_document(args.draft, args.rows)
        if doc is None:
            print(err)
            return 1
        print(doc, end="")
        return 0
    if args.expect_for:
        doc, _text, errs = _load_yaml(_Path(args.expect_for))
        if errs:
            for e in errs:
                print(f"{e['file']}:{e['line']}: {e['reason']}")
            return 1
        out, err = _recompute_sample(doc)
        if out is None:
            print(err)
            return 1
        print(out, end="")   # _draft_dump 自带尾换行
        return 0
    if not args.validate:
        ap.print_help()
        return 2
    from .._paths import data_dir as _data_dir
    data_root = _Path(args.data_dir) if args.data_dir else _data_dir()
    # P1-2(#1795 评审):--validate 走真实发现路径 declared_instances
    # (真编译 + 真对拍 sample),接住仓内启动即炸的 RuntimeError,把
    # 里面 "  <file>:<line>: <reason>" 段解析回 ERR 行;数据目录的错
    # 在 declaration_errors()。没进错误清单的文件打 OK。
    # 已知边界:仓内文件有错时 RuntimeError 先抛,数据目录没轮到扫,
    # 侧的错要修完仓内再看(自检命令,先修第一个红)。
    errors: list[dict] = []
    try:
        declared_instances(data_root)
    except RuntimeError as e:
        for m in _re.finditer(r"^ {2}(.+):(\d+): (.*)$", str(e), _re.M):
            errors.append({"file": m.group(1), "line": int(m.group(2)),
                           "reason": m.group(3)})
    errors.extend(declaration_errors())
    scanned = []
    skipped: list[dict] = []
    if repo_decl_dir().is_dir():
        # P1-2b / P1-1:仓内半边同启动口径(.yaml、README.md 不告警);
        # P2-4:这里不重打 WARN,由 skipped_out 收集后统一打行。
        scanned.extend(_scan_dir(repo_decl_dir(),
                                 suffixes=REPO_DECL_SUFFIXES,
                                 ignored_suffixes=REPO_IGNORED_SUFFIXES,
                                 warn_skipped=False, skipped_out=skipped))
    d = data_decl_dir(data_root)
    if d.is_dir():
        scanned.extend(_scan_dir(d, warn_skipped=False,
                                 skipped_out=skipped))
    seen_bad = {e["file"] for e in errors}
    for e in sorted(errors, key=lambda x: (x["file"], x["line"])):
        print(f"ERR {e['file']}:{e['line']}: {e['reason']}")
    # P2-3:被跳过的异后缀文件也有一行(退出码仍按现有口径:只有
    # 校验失败才 1,跳过不算失败)。
    for e in skipped:
        print(f"ERR {e['file']}:{e['line']}: {e['reason']}")
    for p, _doc, _t, _e in scanned:
        if _e:
            continue   # .yml 改名错误等已由 errors 或 skipped 打过行
        if str(p) not in seen_bad:
            print(f"OK {p}")
    return 1 if errors else 0


# 包外出口(种子 = 生产调用方今天实际用的名字,#2388 波7,design-revised §2.3):
# 门 --suggest _declarations 进 master 后可复核。main 不进 __all__
#(-m 走 __main__.py 壳,不经属性)。
__all__ = [
    "move_data_source_aside",      # routers/sources.py(#2388 波7)
    "data_decl_dir",               # ipdb/_purge_removed_source.py(#2388 波7)
    "declaration_errors",          # ipdb/_purge_removed_source.py(#2388 波7)
    "data_python_modules",         # ipdb/_registry.py(#2388 波7)
    "record_data_error",           # ipdb/_registry.py(#2388 波7)
    "scan_data_sources",           # ipdb/_registry.py(#2388 波7)
    "_data_source_classes",        # ipdb/_registry.py(#2388 波7)
    "_OUR_DATA_MODULES",           # ipdb/_registry.py(#2388 波7)
    # validate_source / metadata_problems 不在种子:生产调用方(_registry)是
    # 从 ipdb._validate import 的,不是从本包(任务书 §4 清单笔误,现量改正)。
    "repo_decl_dir",               # ipdb/_source_categories.py 经 import_module 取属性(#2388 波7)
    "_python_source_profile",      # ipdb/_source_categories.py 同上(#2388 波7)
    "_scan_repo_yaml",             # ipdb/_source_categories.py 同上(#2388 波7)
]
