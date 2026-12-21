"""源声明文件加载器(#1795,T1)。

读 YAML 声明文件(一源一文件),校验后编译成与 Python 源类同构的
IpListSource / CsvSource 动态类实例,并入发现期(_registry._discover_sources)。

两个目录(裁决 Q3,docs/research/2026-12-21-config-driven-sources/rulings.md):
- 仓内目录  = ``ipdb/sources.d/``(公开源,走 PR):任一文件校验失败
  → 启动即炸(错误收集齐再抛一个 RuntimeError,与元数据契约违规同级)。
- 数据目录  = ``$DATA_DIR/sources.d/``(部署者自己的源):单文件失败
  → 记错、跳过、继续启动;错误清单在 :func:`declaration_errors`(T4 接口读)。
- 数据目录声明的源 = 私源(rulings Q4):build_default_registry 的
  private_names 并上它们的源名,不进匿名缺省集。

词汇表 v1 与逐行解析规则的用户文档 = ``ipdb/sources.d/README.md``
(出处:本票任务书 §3);未知字段 = 校验失败(打错字不能静默通过)。
本模块只读:不下载、不重建、不写任何文件。

命令行自检(不依赖注册表)::

    python -m ipdb._declarations --validate [--data-dir <路径>]

逐文件打印 ``OK <路径>`` / ``ERR <路径>:<行号>: <原因>``,任一文件有错
退出码 1。``import ipdb`` 本来就会在导入期建一次内存注册表,那是既有
行为,本命令不改 ``ipdb/__init__.py``。
"""
from __future__ import annotations

import csv as _csv
import re as _re
import threading as _threading
from pathlib import Path as _Path

import yaml as _yaml

from ._classification import CLASSIFICATION_TYPES
from ._evidence import ALL_KNOWN
from ._sources._base import CsvSource, IpListSource

# ── 闭集 ────────────────────────────────────────────────────────────

# 许可闭集(#1795 T1):逐字照抄 scripts/check_data_license.py 的
# ALLOWED_LICENSES。两处相等由测试钉住
# (tests/source_infra/test_declarations.py,T3 #1796 之后脚本改从这里
# 导入,漂移面收口)。加值先补证据进脚本表,再镜像到这里。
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

# 顶层词汇表 v1(#1795 任务书 §3;不增不减,加字段走所有者裁决)
_TOP_KEYS = {
    "name", "description", "url", "filename", "stale_days", "category",
    "reliability", "provenance_tier", "publisher", "attribution",
    "data_license", "authoritative_for", "infra_noise_filter", "derived",
    "cidr_rows", "evidence", "republishes", "refresh_period_h",
    "honeypot_methodology", "single_timestamp_means", "fields",
    "classification_type", "verdict", "parser", "ip_list", "csv", "sample",
}
_IP_LIST_KEYS = {"prefix", "split_on", "column", "strip_inline_comment",
                 "skip_lines"}
_CSV_KEYS = {"delimiter", "header", "skip_lines", "ip_column", "min_count",
             "category_column", "columns", "extra_columns",
             "include_reliability"}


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
    return _Path(__file__).parent / "sources.d"


def data_decl_dir(data_dir: _Path) -> _Path:
    """数据目录声明目录($DATA_DIR/sources.d)。"""
    return _Path(data_dir) / "sources.d"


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


def _is_num(v) -> bool:
    return isinstance(v, (int, float)) and not isinstance(v, bool)


# ── 校验(纯函数,不依赖注册表)──────────────────────────────────────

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
    # evidence(2026-12-22 事实包补):只许 parser=ip_list;常量字典原样
    # 作额外关键字参数传给 get_insert_data 里的 Evidence(...)。
    if "evidence" in doc:
        if doc.get("parser") == "csv":
            err("evidence", "只许 parser: ip_list 时声明(parser=csv 出现 = 校验失败)")
        elif not isinstance(doc["evidence"], dict):
            err("evidence", f"要常量字典,拿到 {doc['evidence']!r}")
        elif not all(isinstance(k, str) and k for k in doc["evidence"]):
            err("evidence", "键要非空字符串")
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

    # 解析器选项
    ip_opts = doc.get("ip_list")
    csv_opts = doc.get("csv")
    if parser == "csv":
        if csv_opts is None:
            err("csv", "parser=csv 时 csv 段必填")
        elif isinstance(csv_opts, dict):
            _validate_csv_opts(csv_opts, lines, err)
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
            f"要 {{input: 多行字符串, expect: [IP/CIDR 串]}},拿到 {sample!r}")
    else:
        for k in sample:
            if k not in ("input", "expect"):
                err(f"sample.{k}", "未知键(只许 input / expect)")
        if not isinstance(sample.get("input"), str) \
                or not isinstance(sample.get("expect"), list) \
                or not all(isinstance(x, str) for x in sample["expect"]):
            err("sample",
                f"要 {{input: 多行字符串, expect: [IP/CIDR 串]}},拿到 {sample!r}")

    return [{"file": str(path), "line": line_of(e.split(":", 1)[0]),
             "reason": e} for e in errs]


def _validate_csv_opts(opts: dict, lines: dict, err) -> None:
    def cerr(key: str, reason: str) -> None:
        err(f"csv.{key}", reason)

    for k in opts:
        if k not in _CSV_KEYS:
            cerr(k, "未知 csv 选项")
    delim = opts.get("delimiter", ",")
    if not isinstance(delim, str) or len(delim) != 1:
        cerr("delimiter", f"要单字符分隔符,拿到 {delim!r}")
    header = opts.get("header", False)
    if not isinstance(header, bool):
        cerr("header", f"要布尔(缺省 False),拿到 {header!r}")
    sl = opts.get("skip_lines", 0)
    if not _is_int(sl) or sl < 0:
        cerr("skip_lines", f"要整数 ≥0,拿到 {sl!r}")

    def col_key(key: str) -> None:
        v = opts.get(key)
        if v is None:
            cerr(key, "必填字段缺失")
            return None
        if isinstance(v, str):
            if not v.strip():
                cerr(key, f"列名要非空,拿到 {v!r}")
            elif not header:
                cerr(key, f"用列名 {v!r} 必须 header: true")
            return v
        if _is_int(v) and v >= 0:
            return v
        cerr(key, f"要 0 起列号或列名(列名须 header: true),拿到 {v!r}")
        return None

    col_key("ip_column")   # 只做形状校验(评审 r2 P2-5:返回值无人用)
    mc = opts.get("min_count")
    if mc is not None:
        if not isinstance(mc, dict):
            cerr("min_count", f"要 {{column, value, store_as}},拿到 {mc!r}")
        else:
            for k in mc:
                if k not in ("column", "value", "store_as"):
                    err(f"csv.min_count.{k}", "未知 min_count 键")
            mc_col = mc.get("column")
            if isinstance(mc_col, str) and not header:
                cerr("min_count.column", "用列名须 header: true")
            elif not isinstance(mc_col, str) and \
                    (not _is_int(mc_col) or mc_col < 0):
                err("csv.min_count.column",
                    f"要 0 起列号或列名,拿到 {mc_col!r}")
            mv = mc.get("value")
            if not _is_int(mv):
                err("csv.min_count.value", f"要整数,拿到 {mv!r}")
            msa = mc.get("store_as")
            if not isinstance(msa, str) or not msa:
                err("csv.min_count.store_as", f"要非空字符串,拿到 {msa!r}")
    cc = opts.get("category_column")
    if cc is not None:
        if isinstance(cc, str) and not header:
            cerr("category_column", "用列名须 header: true")
        elif not isinstance(cc, str) and (not _is_int(cc) or cc < 0):
            cerr("category_column", f"要 0 起列号或列名,拿到 {cc!r}")
    for key in ("columns", "extra_columns"):
        m = opts.get(key)
        if m is None:
            continue
        if not isinstance(m, dict) or not m:
            cerr(key, f"要非空 {{字段: 列}} 映射,拿到 {m!r}")
            continue
        for f, c in m.items():
            if not isinstance(f, str) or not f:
                err(f"csv.{key}.{f}", "字段名要非空字符串")
            if isinstance(c, str) and not header:
                err(f"csv.{key}.{f}", f"用列名须 header: true")
            elif not isinstance(c, str) and (not _is_int(c) or c < 0):
                err(f"csv.{key}.{f}", f"列要 0 起列号或列名,拿到 {c!r}")
    ir = opts.get("include_reliability", False)
    if not isinstance(ir, bool):
        cerr("include_reliability", f"要布尔(缺省 false),拿到 {ir!r}")


def _csv_header_name_errors(doc: dict, header_names: tuple[str, ...],
                            lines: dict) -> list[str]:
    """P1-3(#1795 评审):header: true 时,声明里所有字符串列名
    (ip_column、min_count.column、category_column、columns 与
    extra_columns 的值)必须出现在样例首行(= 文件表头)里;拼错的名字
    编译期 ``hdr.get`` 取不到 = 静默丢字段/丢门槛(min_count.column 拼错
    会让门槛对所有行失效 = 多算,撞哲学 3),这里在校验期抓成显式错。"""
    errs: list[str] = []

    def chk(key_path: str, v) -> None:
        if isinstance(v, str) and v not in header_names:
            errs.append(f"{key_path}: 列名 {v!r} 不在表头 {list(header_names)!r} 里"
                        "(header: true 时列名拼错会静默丢字段)")

    opts = doc.get("csv") or {}
    chk("csv.ip_column", opts.get("ip_column"))
    mc = opts.get("min_count")
    if isinstance(mc, dict):
        chk("csv.min_count.column", mc.get("column"))
    chk("csv.category_column", opts.get("category_column"))
    for key in ("columns", "extra_columns"):
        m = opts.get(key)
        if isinstance(m, dict):
            for f, c in m.items():
                chk(f"csv.{key}.{f}", c)
    return errs


# ── 编译 ────────────────────────────────────────────────────────────

def _compile_ip_list_parse(opts: dict | None):
    """按 ip_list 选项生成 parse_raw;不设任何选项时返回 None =
    沿用 IpListSource.parse_raw 缺省(逐字相同)。"""
    if not opts:
        return None
    prefix = opts.get("prefix")
    split_on = opts.get("split_on")
    column = opts.get("column", 0)
    inline_syms = tuple(opts.get("strip_inline_comment") or ())
    skip = opts.get("skip_lines", 0)

    def parse_raw(self, raw: bytes) -> list[str]:
        out: list[str] = []
        for line in raw.decode(errors="ignore").splitlines()[skip:]:
            line = line.strip()
            if not line or line.startswith("#"):
                continue
            if prefix is not None:
                if not line.startswith(prefix):
                    continue
                line = line[len(prefix):].strip()
            if split_on is not None:
                parts = line.split(split_on)
                if column >= len(parts):
                    continue
                line = parts[column].strip()
            for sym in inline_syms:
                if sym in line:
                    line = line.split(sym, 1)[0].strip()
            if line:
                out.append(line)
        return out

    return parse_raw


def _compile_csv_parse(opts: dict, header_names: tuple[str, ...]):
    """按 csv 选项生成 parse_row。header=true 时列名→列号按
    declaration sample 首行(= 文件头)解析,单一出处。"""
    delim = opts.get("delimiter", ",")
    header = opts.get("header", False)
    skip_lines = opts.get("skip_lines", 0)
    hdr = {n: i for i, n in enumerate(header_names)} if header else None

    def col(v):
        if isinstance(v, str):
            return hdr.get(v) if hdr is not None else None
        return v

    ip_col = col(opts["ip_column"])
    mc = opts.get("min_count")
    mc_col = col(mc["column"]) if mc else None
    mc_val = mc["value"] if mc else None
    mc_as = mc["store_as"] if mc else None
    inc_rel = opts.get("include_reliability", False)
    cc_col = col(opts["category_column"]) if "category_column" in opts else None
    cols = {f: col(c) for f, c in (opts.get("columns") or {}).items()}
    extra = {f: col(c) for f, c in (opts.get("extra_columns") or {}).items()}

    def cell(row: list[str], i):
        if i is None or i >= len(row):
            return None
        return row[i]

    def parse_row(self, row: list[str]) -> dict | None:
        raw_ip = cell(row, ip_col)
        if raw_ip is None or not raw_ip.strip():
            return None
        out = {"_ip": raw_ip.strip(),
               "classification_type": self.classification_type,
               "verdict": self.verdict}
        if mc is not None:
            v = cell(row, mc_col)
            if v is None:
                # 2026-12-22 事实包订正:该列不存在(行太短)= 不做门槛,
                # 照收该行,不写 store_as(与 ipsum 单列行语义一致)。
                pass
            else:
                try:
                    n = int(v.strip())
                except (ValueError, TypeError):
                    return None
                if n < mc_val:
                    return None
                out[mc_as] = n
        if inc_rel:
            out["reliability"] = self.reliability
        if cc_col is not None:
            cats = [t.strip() for t in (cell(row, cc_col) or "").split(",")
                    if t.strip()]
            if cats:
                out["native_categories"] = cats
        for f, i in cols.items():
            v = cell(row, i)
            if v is not None:
                out[f] = v.strip()
        extra_out: dict = {}
        for f, i in extra.items():
            v = cell(row, i)
            if v is None:
                continue
            v = v.strip()
            try:
                extra_out[f] = int(v)   # 值像整数就转成整数存
            except ValueError:
                extra_out[f] = v
        if extra_out:
            out["extra"] = extra_out
        return out

    return parse_row, delim, skip_lines, header


def _compile(doc: dict, declared_in: str, path, header_names: tuple[str, ...]):
    """把一份已通过校验的声明编译成动态源类(§4:type() 建类,
    SourceBase.__init_subclass__ 守卫照过,不绕过)。"""
    base = CsvSource if doc["parser"] == "csv" else IpListSource
    attrs: dict = {
        "name": doc["name"],
        "url": doc["url"],
        "filename": doc["filename"],
        "stale_days": doc["stale_days"],
        "category": doc["category"],
        "reliability": doc["reliability"],
        "provenance_tier": doc["provenance_tier"],
        "publisher": doc["publisher"],
        "attribution": dict(doc["attribution"]),
        "data_license": doc["data_license"],
        "authoritative_for": tuple(doc.get("authoritative_for") or ()),
        "infra_noise_filter": doc.get("infra_noise_filter", True),
        "fields": tuple(doc["fields"]),
        "classification_type": doc["classification_type"],
        "verdict": doc["verdict"],
        # T4/T5 消费:这份源出自哪个目录、声明文件在哪。
        "declared_in": declared_in,
        "declaration_path": str(path),
        "__doc__": f"Declared source {doc['name']} (#1795 declaration "
                   f"{declared_in}: {path})",
    }
    if "description" in doc:
        attrs["description"] = doc["description"]
    if "derived" in doc:
        attrs["derived"] = doc["derived"]
    # 可选字段显式写 null 时「值非 None 才设」(评审 r2 P2-5:
    # single_timestamp_means: null 会盖掉基类缺省 "first_seen",
    # republishes: null 会在 tuple(None) 抛 TypeError)。
    if doc.get("republishes") is not None:
        attrs["republishes"] = tuple(doc["republishes"])
    if "refresh_period_h" in doc:
        attrs["refresh_period_h"] = doc["refresh_period_h"]
    if "honeypot_methodology" in doc:
        attrs["honeypot_methodology"] = doc["honeypot_methodology"]
    if doc.get("single_timestamp_means") is not None:
        attrs["single_timestamp_means"] = doc["single_timestamp_means"]
    if "cidr_rows" in doc:
        attrs["cidr_rows"] = doc["cidr_rows"]
    if doc["parser"] == "ip_list" and "evidence" in doc:
        # 2026-12-22 事实包补:常量字典原样作额外关键字参数传 Evidence(...)。
        attrs["_declared_evidence"] = dict(doc["evidence"])

        def get_insert_data(self) -> dict:
            from ._evidence import Evidence
            return Evidence(
                classification_type=self.classification_type,
                verdict=self.verdict,
                reliability=self.reliability,
                **self._declared_evidence,
            ).to_dict()

        attrs["get_insert_data"] = get_insert_data
    if doc["parser"] == "ip_list":
        fn = _compile_ip_list_parse(doc.get("ip_list"))
        if fn is not None:
            attrs["parse_raw"] = fn
    else:
        opts = doc["csv"]
        parse_row, delim, skip_lines, header = _compile_csv_parse(
            opts, header_names)
        attrs["parse_row"] = parse_row
        # delimiter / skip_lines 用 CsvSource 同名类属性口径;
        # header 行本身不是数据,并入 skip_lines 交给 _member_rows 跳。
        attrs["delimiter"] = opts.get("delimiter", ",")
        attrs["skip_lines"] = skip_lines + (1 if header else 0)

        def parse_raw(self, raw: bytes) -> list[str]:
            # 一行都没解析出来就抛(rulings 定死规则 5;解析得动则照
            # CsvSource.parse_raw 原样返回,原始字节落盘契约不变)。
            # 边界(P2-4,#1795 评审):这个零行门槛只挡得住「整页没有一个
            # 可解析行」的单行报错页;多行 HTML 每行都会产出 _ip 字典、
            # 不抛,错误页会落盘、重建时静默空库——多行报错页的收缩保护
            # (如至少一行 _ip 能被 ipaddress 解析)已裁给另一张票,这里
            # 不扩行为。
            text = raw.decode(errors="ignore")
            parsed_any = False
            lines = text.splitlines()
            skip = self.skip_lines
            for row in _csv.reader(lines[skip:], delimiter=self.delimiter):
                if not row:
                    continue
                if self.parse_row(row) is not None:
                    parsed_any = True
                    break
            if not parsed_any:
                raise RuntimeError(
                    f"declared csv source {self.name}: zero rows parsed from "
                    f"response (likely an error page), not installing")
            return CsvSource.parse_raw(self, raw)

        attrs["parse_raw"] = parse_raw
    return type("Declared_" + doc["name"], (base,), attrs)


def _sample_errors(doc: dict, path, cls) -> list[str]:
    """§5 sample 校验:喂 sample.input 给编译后的类,结果必须与
    sample.expect 完全相等(顺序也算)。"""
    sample = doc["sample"]
    data_dir = _Path(path).parent   # 只读用途;实例化不碰盘内容
    inst = cls(data_dir=data_dir)
    if doc["parser"] == "ip_list":
        got = inst.parse_raw(sample["input"].encode("utf-8"))
        want = sample["expect"]
        if got != want:
            return [f"sample: parse_raw 产出 {got!r} != expect {want!r}"]
        return []
    # csv:逐行喂 parse_row,比 _ip 列表(header 行已由 skip_lines 跳)
    lines = sample["input"].splitlines()
    rows = _csv.reader(lines[inst.skip_lines:], delimiter=inst.delimiter)
    got = []
    for row in rows:
        if not row:
            continue
        parsed = inst.parse_row(row)
        if parsed is not None:
            got.append(parsed["_ip"])
    want = sample["expect"]
    if got != want:
        return [f"sample: parse_row 产出 _ip {got!r} != expect {want!r}"]
    return []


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
        doc = _yaml.safe_load(text)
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

    只读类属性(dir 扫描同 _discover_sources 口径),不实例化、不建
    注册表——仅供 ``--validate`` 命令行用(启动路径不扫:发现期已有
    Python 源实例,declared_instances 直接收它们算同一参照系,
    P2-7 第三份拷贝由此收掉)。"""
    import importlib
    names, filenames, tiers = set(), set(), set()
    sources_dir = _Path(__file__).parent / "_sources"
    for module_path in sorted(sources_dir.glob("*.py")):
        stem = module_path.stem
        if stem.startswith("_"):
            continue
        mod = importlib.import_module(f"._sources.{stem}", "ipdb")
        for attr_name in dir(mod):
            obj = getattr(mod, attr_name)
            if (isinstance(obj, type) and hasattr(obj, "name")
                    and hasattr(obj, "fields")
                    and obj.__module__ == mod.__name__):
                names.add(obj.name)
                fn = getattr(obj, "filename", None)
                if fn:
                    filenames.add(fn)
                rel = getattr(obj, "reliability", None)
                if rel is not None:
                    tiers.add(rel)
    return frozenset(names), frozenset(filenames), frozenset(tiers)


def _profile_from_sources(sources) -> tuple[frozenset, frozenset, frozenset]:
    """同 _python_source_profile 的三元组,但从发现期手里已有的 Python
    源实例取(P2-7,#1795 评审:isinstance/name/fields 筛选的第三份拷贝
    由此收掉)——启动路径用这个;扫描版只留给 ``--validate`` 命令行。"""
    names = {s.name for s in sources}
    filenames = {s.filename for s in sources
                 if getattr(s, "filename", None)}
    tiers = {s.reliability for s in sources
             if getattr(s, "reliability", None) is not None}
    return frozenset(names), frozenset(filenames), frozenset(tiers)


def _scan_dir(d: _Path):
    """目录里每份 *.yaml → (path, doc, text, load_errors)。"""
    out = []
    for p in sorted(d.glob("*.yaml")):
        doc, text, errs = _load_yaml(p)
        out.append((p, doc, text, errs))
    return out


def declared_instances(data_dir: _Path,
                       python_sources: list | None = None) -> list:
    """发现期入口:编译两个目录的声明,返回 (源实例列表)。

    python_sources(P2-7,#1795 评审):发现期手里已有的 Python 源实例;
    传入则重名/档位参照系直接由它们算。``--validate`` 命令行不传,
    走 _python_source_profile() 扫描。

    仓内文件任何失败(校验/编译/样例)→ 收集齐后抛一个 RuntimeError
    (每个文件一段:路径+行号+原因,与元数据契约违规同级);
    数据目录文件失败 → 记入 declaration_errors() 并跳过。
    仓内 vs 数据目录、声明之间的名字/文件名冲突(P1-1):
    数据目录侧记错跳过。
    """
    _record_errors([])
    if python_sources is None:
        known_names, known_filenames, tiers = _python_source_profile()
    else:
        known_names, known_filenames, tiers = _profile_from_sources(
            python_sources)

    def fmt(errs: list[dict]) -> str:
        return "\n".join(f"  {e['file']}:{e['line']}: {e['reason']}"
                         for e in errs)

    # ① 仓内:fail-loud,错误收集齐再抛(P1-1:filename 也在声明间查重)
    repo_dir = repo_decl_dir()
    repo_scanned = _scan_dir(repo_dir) if repo_dir.is_dir() else []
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
            f"{len(repo_errs)} 处):\n{fmt(repo_errs)}")

    # ② 数据目录:记错跳过;与仓内、彼此之间查名字与文件名重名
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
            # P1-1(评审 r2):顶层不是映射(list/str/int 等)在 validate_declaration
            # 有专门错误;不判它,下面的 doc.get("name") 会 AttributeError
            # 炸启动,违背任务书 §5「单文件失败 → 记错、跳过、继续启动」。
            data_errs.extend(validate_declaration(doc, p, text=text))
            continue
        name = doc.get("name")
        if isinstance(name, str) and (name in known_names
                                      or name in repo_names):
            data_errs.append(
                {"file": str(p), "line": _line_index(text).get("name", 1),
                 "reason": f"源名 {name!r} 与 Python 源或仓内声明重名"})
            continue
        file_errs = validate_declaration(
            doc, p, known_names=known_names, known_filenames=known_filenames,
            reliability_tiers=tiers,
            other_decl_names=frozenset(repo_names) | frozenset(data_names),
            other_decl_filenames=frozenset(repo_filenames)
            | frozenset(data_filenames), text=text)
        if file_errs:
            data_errs.extend(file_errs)
            continue
        if isinstance(name, str):
            data_names.add(name)
        if isinstance(doc.get("filename"), str):
            data_filenames.add(doc["filename"])
        data_ok.append((doc, p, text))
    if data_errs:
        _record_errors(data_errs)
        import logging
        for e in data_errs:
            logging.getLogger(__name__).warning(
                "declaration skipped %s:%s: %s",
                e["file"], e["line"], e["reason"])

    # ③ 编译 + P1-3 表头列名检查 + 样例校验(P2-2:仓内错误收集齐、
    #    循环完再抛,不是第一个坏文件就断;样例失败与校验失败同待遇)
    instances = []

    def build(doc, p, text, declared_in: str) -> tuple[list[dict], object]:
        """编译 + 样例对拍;返回 (该文件的错误 dict 清单, 编译类或 None)。"""
        errs: list[str] = []
        cls = None
        header_names: tuple[str, ...] = ()
        if doc["parser"] == "csv" and doc["csv"].get("header"):
            sample_lines = doc["sample"]["input"].splitlines()
            # P2-1(评审 r2):skip_lines ≥ 1 时表头在第 skip_lines 行,
            # 不是第 0 行(编译出的类同样跳 skip_lines + 1 行,口径一致)。
            skip = doc["csv"].get("skip_lines", 0)
            # P1-2(评审 r2):样例为空 / 行数不够时取空串,让列名检查
            # 报「列名不在表头里」,而不是 splitlines()[0] 抛 IndexError。
            first = sample_lines[skip] if len(sample_lines) > skip else ""
            rows = _csv.reader([first],
                                delimiter=doc["csv"].get("delimiter", ","))
            header_names = tuple(c.strip() for c in next(rows, []) or [])
        lines = _line_index(text)
        # P1-3:header: true 时声明里的字符串列名拼错,编译期 hdr.get
        # 会静默丢字段/丢门槛,在校验期显式抓成错。
        errs.extend(_csv_header_name_errors(doc, header_names, lines))
        if not errs:
            try:
                cls = _compile(doc, declared_in, p, header_names)
                errs.extend(_sample_errors(doc, p, cls))
            except Exception as e:
                cls = None
                errs.append(f"编译/样例执行失败: {type(e).__name__}: {e}")
        out = [{"file": str(p), "line": lines.get(e.split(":", 1)[0], 1),
                "reason": e} for e in errs]
        return out, cls

    repo_build_errs: list[dict] = []
    repo_cls: list = []
    for doc, p, text in repo_ok:
        build_errs, cls = build(doc, p, text, "repo")
        if build_errs:
            repo_build_errs.extend(build_errs)
        else:
            repo_cls.append(cls)
    if repo_build_errs:
        raise RuntimeError(
            "仓内声明文件编译/样例失败(启动即炸):\n"
            + fmt(repo_build_errs))
    instances.extend(cls(data_dir=data_dir) for cls in repo_cls)
    for doc, p, text in data_ok:
        build_errs, cls = build(doc, p, text, "data")
        if build_errs:
            with _ERR_LOCK:
                _DATA_ERRORS.extend(build_errs)
        else:
            instances.append(cls(data_dir=data_dir))
    return instances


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
    args = ap.parse_args(argv)
    if not args.validate:
        ap.print_help()
        return 2
    from ._paths import data_dir as _data_dir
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
    scanned = _scan_dir(repo_decl_dir()) if repo_decl_dir().is_dir() else []
    d = data_decl_dir(data_root)
    if d.is_dir():
        scanned.extend(_scan_dir(d))
    seen_bad = {e["file"] for e in errors}
    for e in sorted(errors, key=lambda x: (x["file"], x["line"])):
        print(f"ERR {e['file']}:{e['line']}: {e['reason']}")
    for p, _doc, _t, _e in scanned:
        if str(p) not in seen_bad:
            print(f"OK {p}")
    return 1 if errors else 0


if __name__ == "__main__":
    raise SystemExit(main())
