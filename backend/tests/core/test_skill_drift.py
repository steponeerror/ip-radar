# backend/tests/core/test_skill_drift.py
"""Skills drift guard (one-way): every code reference a skill makes must
resolve in the codebase. Skills state facts about code; when code moves or
dies, this turns the silent lie into a red test.

Extraction domain (三类断言 + 白名单):
  a) backtick tokens containing ".py" -> file must exist under repo root
  b) backtick CamelCase tokens       -> must appear in backend/ipdb sources
  c) UPPER_SNAKE tokens              -> must appear in backend/ipdb sources
  d) everything else (concepts/env vars/shell snippets) -> ALLOWLIST
"""
import re
from pathlib import Path

REPO = Path(__file__).resolve().parents[3]          # 仓库根 (.pi/ 在根)
SKILLS = REPO / ".pi" / "skills"
IPDB = REPO / "backend" / "ipdb"

# d) 类台账: skill 合法的非代码引用, 逐条注明理由
ALLOWLIST = frozenset({
    "ApiSource",        # SKILL.md 墓碑有意提及已删基类 (PR #13 决策, spec §1)
    "myip_ms.py",       # 撤源墓碑有意提及已删范例 (add-intel-source 撤源 #1802, 2026-12-28)
    # --- 概念词/占位符 (c) 类: 非代码引用, 永久豁免 ---
    ".py",            # 扩展名提法 (SKILL.md "imports every .py"), 非文件路径
    ".mmdb",          # 扩展名提法 (archetypes 灰区表), 非文件路径
    "Generated",      # feed 时间戳栏位词 (freshness gate), 非代码符号
    "REJECT",         # discover rubric 判定词, 非代码符号
    "Fields",         # discover dossier 槽位词, 非代码符号
    "Cadence",        # discover dossier 槽位词, 非代码符号
    "backend/ipdb/_sources/<name>.py",  # Phase 3 "创建你的源文件" 占位符, 读取时天然不存在
    "ALLOWED_LICENSES",  # 许可闭集唯一主人 = backend/ipdb/_declarations/__init__.py(#2181 起
                         # scripts/check_data_license.py ast 读取,不再有第二份)
})

_BT = re.compile(r"`([^`\n]+)`")                    # 反引号标记
_IS_FILE = lambda t: ".py" in t or t.endswith((".env", ".lmdb", ".mmdb"))
_IS_CAMEL = re.compile(r"^_?[A-Z][A-Za-z0-9]*$")
_IS_SNAKE = re.compile(r"^[A-Z][A-Z0-9_]{2,}$")


def _ipdb_blob() -> str:
    parts = [p.read_text(encoding="utf-8", errors="replace")
             for p in IPDB.rglob("*.py")]
    return "\n".join(parts)


def _skill_source_blob(skill_dir: Path) -> str:
    """技能自带规约/脚本的源码 blob (*.tla/*.cfg/*.sh/*.py).

    单向漂移守卫的对称面: SKILL.md 引用本技能目录内 TLA+ 规约符号
    (TypeOK/ValveCeiling/…) 或脚本符号 (KNOWN_FAIL/PASSING_GROUP) 时,
    以技能源码为准判存在; 改了 .tla 符号没改 SKILL.md 同样会红.
    """
    parts = [p.read_text(encoding="utf-8", errors="replace")
             for pat in ("*.tla", "*.cfg", "*.sh", "*.py")
             for p in sorted(skill_dir.rglob(pat))]
    return "\n".join(parts)


_LINE_SUFFIX = re.compile(r":\d+(?:[-,]\d+)*$")     # 行号/范围后缀 (:178 / :715,734 / :432-464)


def _skill_tokens():
    for md in sorted(SKILLS.rglob("*.md")):
        for tok in _BT.findall(md.read_text(encoding="utf-8")):
            yield md, tok.strip()


def test_guard_infrastructure_finds_references():
    """守卫自身健全性: 提取器必须抓到已知存在的引用(否则守卫空转)."""
    toks = {t for _, t in _skill_tokens()}
    assert any(".py" in t for t in toks), "no .py references found — extractor broken"
    assert any(_IS_CAMEL.match(t) for t in toks), "no CamelCase refs — extractor broken"


def test_add_skill_states_both_addition_routes():
    """#1841: add-intel-source SKILL.md 必须并列「声明文件」与「Python 源」
    两条加源路线,并写明治理流程(许可、唯一性、去源对比)两路线同责。
    删任一路线段、删声明文件工具链(--validate / --expect-for)或删治理
    对等句 → 这里红。文本守卫,做法同本文件一族的漂移守卫。"""
    text = (SKILLS / "add-intel-source" / "SKILL.md").read_text(
        encoding="utf-8")
    assert "Route A — declaration file" in text, \
        "SKILL.md 丢了声明文件路线(#1841)"
    assert "Route B — Python source" in text, \
        "SKILL.md 丢了 Python 源路线(#1841)"
    assert "backend/ipdb/sources.d/README.md" in text, \
        "SKILL.md 丢了声明词汇表出处(#1841)"
    assert "--validate" in text and "--expect-for" in text, \
        "SKILL.md 丢了声明文件工具链(--validate / --expect-for)(#1841)"
    assert "Governance parity (NOT weakened)" in text, \
        "SKILL.md 丢了「治理流程两路线同责,不许弱化」句(#1841)"
    # P2-5(#1844 评审):再钉三个事实,防回退。
    assert "Route B trigger" in text, \
        "SKILL.md 丢了「Route B trigger」字样(#1844;#1859 后两种简单键形状已归 Route A,复杂键行仍是触发)"
    assert "do not enter the" in text and "public source count" in text, \
        "SKILL.md 丢了「数据目录声明不计公开源数」(#1844)"
    assert "they are private sources" in text, \
        "SKILL.md 丢了「数据目录声明是私源」(#1844)"


def test_add_skill_defaults_to_declaration_route():
    """#1860:流程 = 声明文件优先、Python 兜底,并带进 #1431 的三样。
    钉句子事实:路线缺省句、Phase 2 把纯名单指回 Route A、Phase 3 属性清单
    含 has_keys / key_types、范本点齐两个新名字、合入后五处的文件名都在
    SKILL.md 正文(不只躲在 reference 里)。"""
    text = (SKILLS / "add-intel-source" / "SKILL.md").read_text(
        encoding="utf-8")
    assert "A new source starts as a declaration file; Python is the fallback" \
        in text, "SKILL.md 丢了「声明文件优先、Python 兜底」缺省句(#1860)"
    assert "NOT HERE — that is Route A" in text, \
        "SKILL.md 的 Phase 2 决策树没把纯名单 / 定列 CSV 指回 Route A(#1860)"
    assert "`has_keys` / `key_types`" in text, \
        "SKILL.md 的 Phase 3 属性清单没列 has_keys / key_types(#1431 三样之一)"
    for name in ("ransomware_live.py", "netapi_domains.py", "threatcluster.py"):
        assert name in text, f"SKILL.md 正文范本缺 {name}(#1431 三样之二)"
    for surface in ("keyless-rules.json", "keyed_control.json",
                    "key_verdicts.jsonl", "SAME_OPERATOR_META",
                    "check_copy_sync.py"):
        assert surface in text, \
            f"SKILL.md 正文合入后五处清单缺 {surface}(#1431 三样之三)"


def test_add_skill_keyed_rows_go_route_a():
    """#1859 票 D:键行的词汇已落地,SKILL.md 不得再把键行整体列为只能
    走 Python;Route A 一节要提到 key_types 与 --keyed-overlap(票 C 接的
    1b/3 步)。「Route B trigger」字样仍要在(复杂键行仍是触发),由
    test_add_skill_states_both_addition_routes 钉住。"""
    text = (SKILLS / "add-intel-source" / "SKILL.md").read_text(
        encoding="utf-8")
    assert "NO declaration vocabulary yet" not in text, \
        "SKILL.md 仍说键行没有声明词汇(#1859 已落地)"
    route_a = text.split("## Route A")[1].split("## Phase 2")[0]
    assert "key_types" in route_a, "SKILL.md 的 Route A 一节没提 key_types(#1859)"
    assert "--keyed-overlap" in route_a, \
        "SKILL.md 的 Route A 一节没提键级重合探针(#1859 票 C)"
    assert "csv.keys" in route_a, "SKILL.md 的 Route A 一节没提 csv.keys(#1859)"


def test_sources_d_readme_vocabulary_matches_top_keys():
    """#1859 票 D(review-1901 P2-4):sources.d/README.md 的「词汇表 v1」
    表必须盖住编译器词汇闭集的每个顶层键,csv 选项表要盖住 `_CSV_KEYS`、
    keys 小节子键表盖住 `_CSV_KEYS_SECTION_KEYS`,防词汇加键、文档漏行
    (review-1913 P2-7 收紧:只认表格行,样例与行文里的反引号名不算)。"""
    from ipdb import _declarations
    readme = (IPDB / "sources.d" / "README.md").read_text(encoding="utf-8")

    def _cell_keys(table_text):
        found = set()
        for ln in table_text.splitlines():
            if not ln.startswith("| `"):
                continue
            cell = ln.split("|")[1]
            for token in cell.split("/"):
                token = token.strip()
                if token.startswith("`") and token.endswith("`"):
                    found.add(token.strip("`"))
        return found

    table = readme.split("## 词汇表 v1")[1].split("## ")[0]
    missing = [k for k in _declarations._TOP_KEYS
               if k not in _cell_keys(table)]
    assert not missing, f"词汇表 v1 缺顶层键: {missing}"
    csv_table = readme.split("## csv 选项")[1].split("## ")[0]
    miss_csv = [k for k in _declarations._CSV_KEYS
                if k not in _cell_keys(csv_table)]
    assert not miss_csv, f"csv 选项表缺键: {miss_csv}"
    keys_row = next(ln for ln in csv_table.splitlines()
                    if ln.startswith("| `keys`"))
    miss_sub = [k for k in _declarations._CSV_KEYS_SECTION_KEYS
                if f"`{k}`" not in keys_row]
    assert not miss_sub, f"csv 选项表 keys 行缺子键: {miss_sub}"


def test_skill_code_references_resolve():
    blob = _ipdb_blob()
    problems = []
    for md, tok in _skill_tokens():
        if tok in ALLOWLIST or " " in tok or "/" in tok and ".py" not in tok:
            continue                                   # 白名单/自然语言/shell 片段
        if _IS_FILE(tok):
            # 剥离末尾行号/范围后缀得到纯路径 (SKILL.md 引用 `_tasks.py:715,734` 类带行号锚点)
            clean = _LINE_SUFFIX.sub("", tok)
            # 四类候选: 根相对路径 / backend/ipdb 直下或 ipdb 相对路径 / _sources 裸文件名 /
            # 技能目录相对路径 (如 scripts/repro_findings.py)
            # (triage (b): _source_base.py、_sources/_base.py 等真实文件曾因缺第二候选误报)
            cands = [clean] if tok.startswith("backend/") else \
                [f"backend/ipdb/{clean}", f"backend/ipdb/_sources/{clean}", clean]
            if not any((REPO / c).exists() for c in cands) and \
                    not (md.parent / clean).exists():
                problems.append(f"{md.relative_to(REPO)}: file not found: {tok}")
        elif _IS_CAMEL.match(tok) or _IS_SNAKE.match(tok):
            if tok not in blob and tok not in _skill_source_blob(md.parent):
                problems.append(f"{md.relative_to(REPO)}: symbol not in backend/ipdb: {tok}")
    assert not problems, "\n".join(problems)


def test_add_skill_closing_checklist_section():
    """#2187(#2150 堆三):SKILL.md 必须有「加/撤源收尾人写清单」节,与
    设计稿堆三表(12 条)+ 名册节(堆一 #2180 过渡说明的下游,#2190 起
    数字归 --fix)逐条对上(R1 补的 PR 正文签核段与 README keyed 表两条编号
    28/29 是清单自加,不回设计稿);doc/SOURCE-ADMISSION.md 恰好两处引用(§3.3 撤源
    视角、§1 准入流程尾加源视角)都指回这一节,不各抄一份(单一主人 =
    SKILL.md;主会话裁决 2026-12-29 三条)。"""
    text = (SKILLS / "add-intel-source" / "SKILL.md").read_text(encoding="utf-8")
    assert "## 加/撤源收尾人写清单" in text, "#2187:SKILL.md 缺收尾人写清单节"
    section = text.split("## 加/撤源收尾人写清单")[1].split("\n## ")[0]
    for anchor in (
        "源本体与声明",                                        # 设计 #1
        "数字由 `--fix` 写,行和理由仍人写",                   # 名册节(堆一 #25 前身)
        "backend/tests/source_infra/test_registry_roster.py",  # 设计 #2
        "incident_replay.py",                                  # 设计 #7
        "_LICENSE_DISABLED",                                   # 设计 #8
        "_EXPORT_EXCLUDED_SOURCES",                            # 设计 #9 → 清单条 8(条 8 并了设计稿 8+9)
        "ops/pipeline-core/feeds.txt",                         # 设计 #13
        "refreeze.mjs",                                        # 设计 #14
        "keyless-rules.json",                                  # 设计 #15
        "社交预览",                                            # 设计 #18
        "auth.db",                                             # 设计 #23
        "说法级例外",                                          # 设计 #26
        "doc/CHANGELOG.md",                                    # 设计 #27
        "五处手工登记",                                        # Phase 4 ☐ 块指路
        "四旋钮签核段",                                        # R1:PR 正文签核段(指路 Route A 第 5 步)
        "key 共享关系",                                        # R1:README keyed 表
    ):
        assert anchor in section, f"#2187:收尾清单节缺条目锚:{anchor}"
    for n in (1, 2, 7, 8, 9, 13, 14, 15, 18, 23, 25, 26, 27, 28, 29):
        assert re.search(rf"^{n}\. ", section, re.M), \
            f"#2187:清单缺设计稿编号 {n} 的条目"
    doc = (REPO / "doc" / "SOURCE-ADMISSION.md").read_text(encoding="utf-8")
    assert doc.count("加/撤源收尾人写清单") == 2, \
        "#2187:SOURCE-ADMISSION 应恰好两处引用清单节(§3.3 + §1 准入流程尾),各一句"


def test_add_skill_registration_tail_splits_machine_and_hand():
    """卡 2 U5(#2029):Route A 第 5 步的登记尾巴必须分成「一条命令机器写」和
    「人写」两列;Phase 4 命令块要先跑 --fix(收尾自带重出示意图)再跑默认门。"""
    text = (SKILLS / "add-intel-source" / "SKILL.md").read_text(encoding="utf-8")
    route_a = text.split("## Route A")[1].split("## Phase 2")[0]
    for needle in (
        "`python3 scripts/check_source_counts.py --fix` writes the README / GLOSSARY / social-preview SVG source counts",
        "then re-checks and prints the hand list",
        "the metadata snapshot rows",
        "the `infra_noise_filter` declarer row",
        "*Hand-done, each one:*",
        "Three kinds of pin",
        "the ticket note on a declarer row",
    ):
        assert needle in route_a, f"卡 2 U5(#2029):Route A 第 5 步缺这句:{needle}"
    assert "it writes no `🔑` / `*` either — add both by hand" in text, \
        "卡 2 U5(#2029):SKILL 缺 --fix 写的声明源手册行同样缺 🔑 / * 的提示(review-2098 P2-1)"
    assert "the roster test + metadata" not in route_a, \
        "卡 2 U5(#2029):Route A 第 5 步还留着旧的一串手写清单(the roster test + metadata …)"
    phase4 = text.split("## Phase 4")[1]
    fix_at = phase4.find("python3 ../scripts/check_source_counts.py --fix")
    gate_at = phase4.find("python3 ../scripts/check_source_counts.py &&")
    assert 0 <= fix_at < gate_at, "卡 2 U5(#2029):Phase 4 命令块要先跑 --fix 再跑默认门"
    assert "node ../scripts/render_readme_diagrams.mjs" not in phase4, \
        "卡 2 U5(#2029)/review-2184 R1:--fix 收尾自己重出两张管线示意图,Phase 4 不留单独的生成器行"
    assert "the three pinned test files go red first" in phase4, \
        "卡 2 U5(#2029):Phase 4 全量行注释要说明加源后钉测试先红、--fix 后重跑(review-2098 P2-3)"
