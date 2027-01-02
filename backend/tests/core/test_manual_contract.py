"""消费端文档 ↔ 实现对拍(#510,第四轮架构评审卡 32)。

手册与集成说明的四处说法曾与实现漂移且无测试管:判定值漏
`informational`、分类词表手抄 10/19、STIX 段写了不产出的
observed-data、graylog 顶层置信度写成「最差组选角」。本文件钉四条腿:

1. 判定值集:两份 MANUAL 判定行「破折号夹住的取值段」反引号词集
   == VERDICT_PRECEDENCE 全部键(唯一真源 = backend/ipdb/_types.py
   VERDICT_PRECEDENCE,#515 收口,直接 import;只认取值段不数整行——
   同段解释文字里的 `informational` 提及不算数)。
2. 分类词表:两份 MANUAL 的「IntelMQ 词表/vocabulary」行反引号词集
   == ipdb._classification.CLASSIFICATION_TYPES(全集等值,多漏都红)。
3. STIX 对象清单:backend/ipdb/_stix_model/_stix_export.py(老端点,10 类)与
   backend/ipdb/_stix_model/_stix_build.py(新端点 #1025 A2,全集 14 类)实际构造的
   stix2 对象类型 ↔ 本文件固定清单——以后新增对象类型而手册没跟,先在
   构造侧红,清单更新后手册提及腿接着钉文档侧;两份 MANUAL 的 STIX 段
   按新老端点分段(#1027 刀 A3)逐类提到(按手册自己的叫法):老端点段
   禁现新模型 4 类的任何写法,新端点段提及全集 14 类。
4. graylog README:verdict 行反引号词集 ⊇ VERDICT_PRECEDENCE 键;旧说法
   "worst classification by precedence" 禁现(顶层置信度是全部指控组
   证人明细池化重算的后验,_types.LookupResult.threat_summary
   2026-10-04 refusion;「最差组选角」只剩空池边界兜底)。

句式锚点照真文档写(test_vocab_contract.py 先例;正则命中失败时断言
消息带文件与期望形状,不许提取器空转绿)。前端文件一律读仓内源码,
路径锚 __file__,worktree/主检出各自自洽。
"""
import ast
import re
import sys
from pathlib import Path

from ipdb._classification import CLASSIFICATION_TYPES
from ipdb._types import VERDICT_PRECEDENCE

REPO = Path(__file__).resolve().parents[3]  # 仓库根(先例 test_vocab_contract.py)

MANUAL_EN = REPO / "doc/MANUAL.md"
MANUAL_ZH = REPO / "doc/MANUAL.zh-CN.md"
GRAYLOG_README = REPO / "integrations/graylog/README.md"
STIX_EXPORT_PY = REPO / "backend/ipdb/_stix_model/_stix_export.py"
STIX_BUILD_PY = REPO / "backend/ipdb/_stix_model/_stix_build.py"
MERGE_PY = REPO / "backend/ipdb/_merge.py"

# _stix_model/_stix_export.py 实际构造的 stix2 对象类型(2026-11-27 #510 逐类核对;
# 2026-12-08 #678 B4 +DomainName/URL/File,键导出函数 to_stix_bundle_for_key):
# Bundle 是容器不算对象类型;UUID/ValueError 是 stdlib 调用(后者 = 键型
# 不支持时的 raise ValueError,非 stix2 构造)。
# #1027 刀 A3:清单拆两层——老端点模块(_stix_export.py)仍只产 10 类;
# 新端点构建模块(_stix_build.py,#1025 A2)多产 4 类,全集 14 类。
_STIX_LEGACY_OBJECT_TYPES = {
    "Identity", "Indicator", "Relationship",
    "IPv4Address", "IPv6Address", "AutonomousSystem", "Location",
    "DomainName", "URL", "File",
}
_STIX_BUNDLE_EXTRA_TYPES = {"ObservedData", "Opinion", "Malware", "Report"}
_STIX_OBJECT_TYPES = _STIX_LEGACY_OBJECT_TYPES | _STIX_BUNDLE_EXTRA_TYPES
_STIX_SANCTIONED_NON_OBJECT_CALLS = {"Bundle", "UUID", "ValueError"}
# 手册 STIX 段对每个对象类型的提及词(按手册自己的叫法,不硬套 STIX
# 类型名;两份手册都用英文词,大小写不敏感、整词比对——免得 geolocation、
# service identity 这类词误满足)。
_STIX_MANUAL_MENTIONS = {
    "Identity": "identity",
    "Indicator": "indicator",
    "Relationship": "relationship",
    "IPv4Address": "ipv4",
    "IPv6Address": "ipv6",
    "AutonomousSystem": "autonomous system",
    "Location": "location",
    # #678 B4:键导出的三种对象(手册按 STIX 类型名提及)
    "DomainName": "domain-name",
    "URL": "url",
    "File": "file",
    # #1025 A2:#678 刀 A 新模型的 4 种对象(手册按 STIX 类型名提及)
    "ObservedData": "observed-data",
    "Opinion": "opinion",
    "Malware": "malware",
    "Report": "report",
}

# 老端点段禁词:4 种新模型对象在 _stix_export.py 老端点里不产出,手册
# 老端点段一个字都不能出现(#1027 刀 A3;正则同时拦连字符、空格与驼峰写法)。
_STIX_LEGACY_FORBIDDEN_PATTERNS = {
    "ObservedData": r"observed[- ]?data",
    "Opinion": r"\bopinions?\b",
    "Malware": r"\bmalware\b",
    "Report": r"\breports?\b",
}

# 手册第 4 节 STIX 两段的开头前缀(#1027 刀 A3 改版;提取器按这些前缀
# 精确取段,0 处或多于 1 处都红——避免句式漂移时漏检)。
_STIX_BUNDLE_PREFIX_EN = "**STIX 2.1 (bundle endpoint"
_STIX_BUNDLE_PREFIX_ZH = "**STIX 2.1（新端点"
_STIX_LEGACY_PREFIX_EN = "**STIX 2.1 (legacy endpoints"
_STIX_LEGACY_PREFIX_ZH = "**STIX 2.1（旧端点"


def _precedence_keys() -> set[str]:
    """判定值集唯一真源 = backend/ipdb/_types.py VERDICT_PRECEDENCE
    (#515 收口后直接 import;#510 时代的 _merge.py 局部 dict ast 解析
    已随收口删除)。"""
    return set(VERDICT_PRECEDENCE)


def _manual_section(text: str, header: str) -> str:
    """取 `header` 小节(到下一个 # 标题)的正文。"""
    lines = text.splitlines()
    start = next((i for i, ln in enumerate(lines) if ln.strip() == header), None)
    assert start is not None, (
        f"找不到小节 {header!r}(手册结构变了,测试选择器要跟着改)")
    end = next((i for i in range(start + 1, len(lines))
                if lines[i].startswith("#")), len(lines))
    return "\n".join(lines[start + 1:end])


def _contract_line(section: str, phrase: str, path: Path) -> str:
    line = next((ln for ln in section.splitlines() if phrase in ln), None)
    assert line is not None, (
        f"{path.name}: 小节里找不到含 {phrase!r} 的行(句式漂了,测试选择器"
        "要照真文档改,不照想象写)")
    return line


def _verdict_enum_segment(line: str, path: Path) -> str:
    """判定句里破折号夹住的取值段(照真文档句式:EN「— `a`, … —」、
    ZH「——`a`…——」)。只认取值段,不数整行——句内解释文字(如
    「`informational` 只在…」)同段同行,整行数会把「取值列表被改回
    三值但解释仍在场」的漂移放过(#510 变异 M1 实测)。"""
    for sep in ("——", " — "):
        parts = line.split(sep)
        if len(parts) >= 3:
            return parts[1]
    raise AssertionError(
        f"{path.name}: 判定行没有破折号夹住的取值段(句式漂了,测试选择器"
        "要照真文档改,不照想象写)")


def _paragraph_starting(section: str, prefix: str, path: Path) -> str:
    """段 = `prefix` 开头的行起到第一个空行为止的连续块(#1027 刀 A3:
    取代单段版 _stix_paragraph,按明确前缀取新老端点段;恰好 1 处才过,
    0 处或多于 1 处都报红——避免漏检)。"""
    lines = section.splitlines()
    starts = [i for i, ln in enumerate(lines) if ln.lstrip().startswith(prefix)]
    assert len(starts) == 1, (
        f"{path.name}: 前缀 {prefix!r} 命中 {len(starts)} 处(应恰好 1 处;"
        "句式漂了测试选择器要跟着改,不许静默放过)")
    body = []
    for ln in lines[starts[0]:]:
        if not ln.strip() and body:
            break
        body.append(ln)
    return "\n".join(body)


def _extract_stix_build_object_types(path: Path) -> set[str]:
    """扫 _stix_build.py 全部 `_make(arg0, …)` 调用的类型名(#1027 刀 A3:
    新模型对象全部经 _make 构造,test_stix_model_valid.py 已钉不绕过)。
    arg0 是字符串字面量直接取;是局部变量则回函数体内 `var = "Lit"` 或
    `var = "LitA" if cond else "LitB"` 的简单赋值(覆盖 :141→:164 的
    IPv4Address/IPv6Address 条件式);解不出的动态参数直接断言失败,
    绝不静默放过。"""
    tree = ast.parse(path.read_text(encoding="utf-8"))
    found: set[str] = set()
    for node in ast.walk(tree):
        if not isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
            continue
        # 函数体内局部变量的简单字符串映射(含条件表达式两端)
        var_strings: dict[str, set[str]] = {}
        for stmt in ast.walk(node):
            if isinstance(stmt, ast.Assign) and len(stmt.targets) == 1 \
                    and isinstance(stmt.targets[0], ast.Name):
                value = stmt.value
                lits: set[str] = set()
                if isinstance(value, ast.Constant) and isinstance(value.value, str):
                    lits = {value.value}
                elif isinstance(value, ast.IfExp) \
                        and isinstance(value.body, ast.Constant) \
                        and isinstance(value.body.value, str) \
                        and isinstance(value.orelse, ast.Constant) \
                        and isinstance(value.orelse.value, str):
                    lits = {value.body.value, value.orelse.value}
                if lits:
                    var_strings.setdefault(stmt.targets[0].id, set()).update(lits)
        for call in ast.walk(node):
            if not (isinstance(call, ast.Call) and isinstance(call.func, ast.Name)
                    and call.func.id == "_make"):
                continue
            assert call.args, f"{path.name}: _make( 调用缺第一个参数(结构漂了)"
            arg0 = call.args[0]
            if isinstance(arg0, ast.Constant) and isinstance(arg0.value, str):
                found.add(arg0.value)
            elif isinstance(arg0, ast.Name) and arg0.id in var_strings:
                found.update(var_strings[arg0.id])
            else:
                raise AssertionError(
                    f"{path.name}: _make( 的类型名参数无法静态确定"
                    f"(ast.{type(arg0).__name__},行 {call.lineno})——新增动态"
                    "类型名要把提取器跟着扩,不许静默放过")
    return found


# --- 1. 判定值集 ----------------------------------------------------------

def test_manual_verdict_line_covers_all_precedence_values():
    keys = _precedence_keys()
    for path, header, phrase in (
            (MANUAL_EN, "### The verdict line", "fused verdict"),
            (MANUAL_ZH, "### 判定行", "融合判定")):
        line = _contract_line(_manual_section(path.read_text(encoding="utf-8"),
                                              header), phrase, path)
        enum = _verdict_enum_segment(line, path)
        listed = set(re.findall(r"`([^`]+)`", enum))
        assert listed == keys, (
            f"{path.name}:{header} 判定行取值段 {sorted(listed)} ≠ "
            f"PRECEDENCE 键 {sorted(keys)}"
            f"(缺 {sorted(keys - listed)} / 多 {sorted(listed - keys)};"
            "实现真源 backend/ipdb/_types.py VERDICT_PRECEDENCE;informational "
            "只在纯存档证据在场、无指控证据时出现)")


# --- 2. 分类词表 ----------------------------------------------------------

def test_manual_intelmq_vocab_line_equals_classification_types():
    for path, header, phrase in (
            (MANUAL_EN, "### Per-type threat evidence", "IntelMQ vocabulary"),
            (MANUAL_ZH, "### 逐类型威胁证据", "IntelMQ 词表")):
        line = _contract_line(_manual_section(path.read_text(encoding="utf-8"),
                                              header), phrase, path)
        listed = set(re.findall(r"`([^`]+)`", line))
        assert listed == set(CLASSIFICATION_TYPES), (
            f"{path.name}:{header} 的 IntelMQ 词表行与 CLASSIFICATION_TYPES"
            f" 不等值:手册多写 {sorted(listed - set(CLASSIFICATION_TYPES))},"
            f"手册漏写 {sorted(set(CLASSIFICATION_TYPES) - listed)}"
            "(真源 backend/ipdb/_classification.py;dns/ntp 是良性断言的"
            "面标签,非威胁词汇)")


# --- 3. STIX 对象清单 -----------------------------------------------------

def test_stix_export_constructs_exactly_documented_object_types():
    called = set()
    for node in ast.walk(ast.parse(STIX_EXPORT_PY.read_text(encoding="utf-8"))):
        if isinstance(node, ast.Call) and isinstance(node.func, ast.Name) \
                and node.func.id[:1].isupper():
            # 只认大写开头的调用(stix2 对象构造形态);set/dict/list 等
            # 内建小写调用不入榜
            called.add(node.func.id)
    assert "Bundle" in called, (
        "backend/ipdb/_stix_model/_stix_export.py 里扫不到 Bundle( 构造——扫描空转,"
        "文件换结构了要改选择器")
    objects = called - _STIX_SANCTIONED_NON_OBJECT_CALLS
    assert objects == _STIX_LEGACY_OBJECT_TYPES, (
        f"_stix_model/_stix_export.py 实际构造的对象类型 {sorted(objects)} ≠ 老端点固定清单 "
        f"{sorted(_STIX_LEGACY_OBJECT_TYPES)}(多出的类型 = 新增了手册没跟的对象;"
        "少了 = 有对象类型被删)。两边一起改:先更本清单,手册 STIX 段"
        "跟着提及,test_manual_stix_sections_* 会钉文档侧;新模型 4 类只在 "
        "_stix_build.py 产(#1025 A2),不回填老端点)")


def test_stix_export_imports_match_object_types():
    """按导入名再对拍一次:别名导入、导入后经变量间接构造、导入了却没构造,
    三种情况构造扫描都看不出,这里挡住(#510 评审建议 3b)。"""
    imported = set()
    for node in ast.walk(ast.parse(STIX_EXPORT_PY.read_text(encoding="utf-8"))):
        if isinstance(node, ast.ImportFrom) and (node.module or "").startswith("stix2"):
            imported.update(alias.name for alias in node.names)
    assert imported, "backend/ipdb/_stix_model/_stix_export.py 扫不到 from stix2 import …(文件换写法了)"
    assert imported == _STIX_LEGACY_OBJECT_TYPES | {"Bundle"}, (
        f"_stix_model/_stix_export.py 从 stix2 导入的名字 {sorted(imported)} ≠ 老端点对象类型清单"
        f"加 Bundle {sorted(_STIX_LEGACY_OBJECT_TYPES | {'Bundle'})}(导入了没构造,或构造的没在这里导入)")


def test_stix_build_constructs_exactly_documented_object_types():
    """新端点构建模块(#1025 A2)构造的 stix2 对象类型全集 = 14 类
    (#1027 刀 A3;全部经 _make,test_stix_model_valid.py 已钉不绕过)。
    对象类型非空断言防扫描空转(文件换结构时立刻红)。"""
    found = _extract_stix_build_object_types(STIX_BUILD_PY)
    assert found, (
        "backend/ipdb/_stix_model/_stix_build.py 扫不到任何 _make( 构造——扫描空转,"
        "文件换结构了要改选择器")
    assert found == _STIX_OBJECT_TYPES, (
        f"_stix_model/_stix_build.py 实际构造的对象类型 {sorted(found)} ≠ 全集清单 "
        f"{sorted(_STIX_OBJECT_TYPES)}(多出 {sorted(found - _STIX_OBJECT_TYPES)} / "
        f"缺 {sorted(_STIX_OBJECT_TYPES - found)};多出的类型 = 新增了手册没跟的对象,"
        "少了 = 有对象类型被删。先更本清单,手册新端点段跟着提及)")


def test_verdict_precedence_single_home():
    """判定优先级表唯一真身 = backend/ipdb/_types.py VERDICT_PRECEDENCE
    (#515 收口,取代 #510 评审建议 3c 的「两份相等」对拍:表只剩一份,
    相等性无从谈起,改钉「只有一份」)。三层守卫:
    ① _merge.py 不再有局部 PRECEDENCE dict(ast 扫描,回抄即红——
       组判定必须 import 真身);
    ② backend/ipdb 正文里,四键优先级 dict 字面量只在 _types.py 出现
       (文本级扫描;抓的是照抄字面量的常见写法——双引号、固定键序、
       值 0–3;单引号、换序、元组形不在范围;测试文件自用不扫);
    ③ scripts/fusion_replay_gate.py 的手抄(该脚本模块级只许 stdlib,
       tests/core/test_fusion_replay_gate_import.py 钉这个约束,不能
       import 真身)与真源键值仍相等——#513 给前两份加的同款对拍,
       收口后只剩这一份 sanctioned 手抄要拍。"""
    local = [n for n in ast.walk(ast.parse(MERGE_PY.read_text(encoding="utf-8")))
             if isinstance(n, ast.Assign)
             and any(isinstance(t, ast.Name) and t.id == "PRECEDENCE"
                     for t in n.targets)]
    assert not local, (
        "backend/ipdb/_merge.py 又出现了局部 PRECEDENCE(#515 收口后判定"
        "优先级唯一真身 = backend/ipdb/_types.py VERDICT_PRECEDENCE,"
        "组判定请 import 它)")

    literal = (r'"malicious"\s*:\s*0\s*,\s*"suspicious"\s*:\s*1'
               r'\s*,\s*"benign"\s*:\s*2\s*,\s*"informational"\s*:\s*3')

    def _literal_hits(root: Path) -> list[str]:
        hits = []
        for py in sorted(root.rglob("*.py")):
            rel = py.relative_to(REPO).as_posix()
            if ".venv" in py.parts or py.name.startswith("test_"):
                continue
            if re.search(literal, py.read_text(encoding="utf-8")):
                hits.append(rel)
        return hits

    backend_hits = _literal_hits(REPO / "backend/ipdb")
    assert backend_hits == ["backend/ipdb/_types.py"], (
        f"判定优先级 dict 字面量出现在 {backend_hits},只许在 "
        "backend/ipdb/_types.py(VERDICT_PRECEDENCE 单一真身,#515)")
    scripts_hits = _literal_hits(REPO / "scripts")
    assert scripts_hits == ["scripts/fusion_replay_gate.py"], (
        f"scripts/ 下判定优先级手抄出现在 {scripts_hits},只许 "
        "fusion_replay_gate.py(stdlib-only 约束下 sanctioned 的那份)")

    sys.path.insert(0, str(REPO / "scripts"))
    import fusion_replay_gate  # noqa: E402  (路径注入后函数内导入)
    assert fusion_replay_gate._PRECEDENCE == VERDICT_PRECEDENCE, (
        f"scripts/fusion_replay_gate.py 手抄 {fusion_replay_gate._PRECEDENCE} "
        f"≠ 真源 backend/ipdb/_types.py VERDICT_PRECEDENCE "
        f"{VERDICT_PRECEDENCE}(旧规则镜像漂了)")


def test_manual_stix_legacy_section_mentions_legacy_types_and_forbids_bundle_extras():
    """老端点段(#1027 刀 A3 改版):老 10 类逐类提及,4 种新模型对象
    (observed-data / opinion / malware / report)任何写法都禁现——
    _stix_export.py 老端点不产它们。"""
    for path, header, prefix in (
            (MANUAL_EN, "## 4. Exports", _STIX_LEGACY_PREFIX_EN),
            (MANUAL_ZH, "## 4. 导出", _STIX_LEGACY_PREFIX_ZH)):
        para = _paragraph_starting(
            _manual_section(path.read_text(encoding="utf-8"), header), prefix, path)
        for obj, pattern in _STIX_LEGACY_FORBIDDEN_PATTERNS.items():
            assert not re.search(pattern, para, re.IGNORECASE), (
                f"{path.name}: 老端点段禁现 {obj} 的任何写法——"
                "_stix_export.py 老端点不产该对象(新模型 4 类只在 "
                "_stix_build.py 新端点产,写进新端点段)")
        missing = [obj for obj in _STIX_LEGACY_OBJECT_TYPES
                   if not re.search(
                       rf"\b{re.escape(_STIX_MANUAL_MENTIONS[obj])}s?\b",
                       para, re.IGNORECASE)]
        assert not missing, (
            f"{path.name}: 老端点段缺对象类型提及 {missing}(老端点固定清单见 "
            "test_stix_export_constructs_exactly_documented_object_types)")


def test_manual_stix_bundle_section_mentions_all_object_types():
    """新端点段(#1027 刀 A3 改版):全部 14 类逐类提及(含 ObservedData、
    Opinion、Malware、Report 四种新模型对象)。"""
    for path, header, prefix in (
            (MANUAL_EN, "## 4. Exports", _STIX_BUNDLE_PREFIX_EN),
            (MANUAL_ZH, "## 4. 导出", _STIX_BUNDLE_PREFIX_ZH)):
        para = _paragraph_starting(
            _manual_section(path.read_text(encoding="utf-8"), header), prefix, path)
        missing = [obj for obj, mention in _STIX_MANUAL_MENTIONS.items()
                   if not re.search(rf"\b{re.escape(mention)}s?\b", para, re.IGNORECASE)]
        assert not missing, (
            f"{path.name}: 新端点段缺对象类型提及 {missing}(全集清单见 "
            "test_stix_build_constructs_exactly_documented_object_types)")


# --- 4. graylog README ----------------------------------------------------

def test_graylog_verdict_values_and_no_worst_pick_phrase():
    text = GRAYLOG_README.read_text(encoding="utf-8")
    row = next((ln for ln in text.splitlines() if "Threat verdict" in ln), None)
    assert row is not None, "graylog README 找不到 Threat verdict 行(漂了改名)"
    paren = re.search(r"\(([^()]*)\)\s*\|?\s*$", row)
    assert paren is not None, "graylog README Threat verdict 行的括号取值段漂了"
    backticked = set(re.findall(r"`([^`]+)`", paren.group(1)))
    keys = _precedence_keys()
    assert backticked == keys, (
        f"integrations/graylog/README.md verdict 行取值 {sorted(backticked)} ≠ "
        f"{sorted(keys)}(实现真源 backend/ipdb/_types.py VERDICT_PRECEDENCE 四值)")
    assert not re.search(r"worst\s+classification\s+by\s+precedence", text,
                         re.IGNORECASE), (
        "graylog README 禁现旧说法 worst classification by precedence——"
        "顶层置信度是全部指控组证人明细池化重算的后验(_types.py "
        "threat_summary,2026-10-04 refusion),不是最差组自己的置信度;"
        "单指控组时数字才恰好等于该组 confidence")
