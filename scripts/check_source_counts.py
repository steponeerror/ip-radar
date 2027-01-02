#!/usr/bin/env python3
"""check_source_counts.py — CI 源数字闸(ADR 0018 的机器比对腿,issue retro-batch/t1)。

裁决要点(ADR 0018,docs 仓):登记表是唯一事实源,文档数字由 CI 机器比对。
- 事实源 = backend/ipdb/_sources/ 目录自动发现的源类(镜像 _registry._discover_sources
  的判定:非 _ 前缀模块内、自带 name+fields 类属性赋值的类);
- roster 断言里的发现冒烟计数钉、两张 metadata 快照和 infra_noise_filter
  申报名单从本单元起归默认门比、--fix 才写
  (卡 2 U2b #2029);ops ln 计数和 selftest manifest 计数仍不归本闸管也不改动
  —— 它们是防误删源的绊线,本闸只管「文档宣称数 vs 派生实数」;
- GitHub About 是仓外对象,不做机器闸;合并后由 scripts/sync_github_about.py 尽力同步,失败只提示不挡合并(merge_pr.py 调用)。(#1378)

口径(与文档实际使用数对齐,口径矛盾的展开与全批决策记录见 docs 仓
reports/retro-p0-batch-2026-11-03.md):
- 公开源总数 = 登记实例数 − eval_excluded=True 的实例数。eval_excluded 是
  honyport 一类「本地自建观测、非公网拉取源」今天唯一的机器可读标记
  (backend/ipdb/_sources/honyport.py:116,行号随二期改动漂移过、以文件内 eval_excluded 实文为准);该标记语义是「评估面恒禁用」,
  与「非公开源」当前恰好 1:1——若未来出现「评估禁用但仍算公开源」的源,
  本闸会在此处先红,提示拆口径。
- 带钥源数/密钥变量数 = backend/ipdb/_tokens.py 的 MANAGED 冻结映射
  (env var → 消费源名)展平;免钥公开源数 = 公开总数 − 带钥(带钥源全公开)。

实现纪律:除声明文件读法用 PyYAML(backend/requirements.txt 已带)外 stdlib-only
(ast/re/os,秒级);静态解析不导入
ipdb(导入即实例化全部源并加载 .env,非幂等且慢)。已知镜像边界(两向漂移
均朝红、fail-loud,不违宁少算;评审 P2 记录):静态只认类体自有赋值,registry
用 hasattr 含继承——继承其体源类不重写 name/fields 的新增会少算误红;registry
实例化失败即跳过而静态照计——会多算误红。两情形出现时先红,提示拆机制。模式匹配是「宁少算」面:
文档改写后某句不再命中正则 = 该句退出比对(不红);命中而数字错 = 红。
通扫层(#457,2026-11-26):逐句腿只认手点名文档,换种说法就漏(「29 fused
public feeds」判例)——故在逐句腿之上加一层全面扫:--root 下按后缀(含无后缀
shebang 脚本)收受管文本文件,凡「N sources/feeds / N 个源」字面量,数字必须
等于登记表派生集合 {public_total, registered 总数, keyed, keyless_public,
key_envs 个数} 之一;前缀 ~ / 约 / approximately 的近似数不算。范围不依赖
git(夹具树不是 git 仓),按目录名/路径排除历史记录、夹具与第三方安装面;
例外按「文件+原因」(整档跳过)或「说法+原因」(该说法匹配段从行里剔掉再扫,
同行其余字面量照红)登记,每条必须带原因(卫生闸钉死,防「待查」混入)。
措辞约定:说「这次新增了几个源」别写成「补 12 个源」——会被当成源总数而红
(增量数登记表派生不出来,闸验不了),写成「为 12 源补…」(2026-11-26 试合并撞过一次)。
源表层(2026-11-26 收尾):逐句腿管数字,通扫管别处写的数字,这一层管名单——两份手册
附录「数据源清单与致谢」三张源表里出现的源名集合,必须等于公开源集合
(2026-12-07 README 重构:表原在两份 README「数据源与致谢」节,整节原文搬进手册附录,
本层跟着搬家;口径不变)。起因:2026-11-25 量出三批
进来的五个源计数句全对、源表合计缺 8 行——数字对、名单缺,上面两层都看不见。只量不改:
致谢文案(提供方、贡献一句)人写,机器只核名单。
出版商数腿(#883,2026-12-05):「N cloud publishers/providers / N 家云厂商 /
N publisher feeds / N 家各一份订阅文件」是源数闸维度之外的另一类数字——事实源 =
cloud_ranges._FEEDS 表(#823 把 cloud_ranges 扩到八家后四处文档仍写五家的判例,
docs 主题 24 / PR #878 改文字收尾)。派生数与 derive_counts 同一条 ast 静态解析路,
不手写 8。盲区(宁少算面):本腿只扫 README*/MANUAL*/CONTEXT* 四类「数字+出版商词」
字面量;「the big three CDNs」这类非数字指称、GLOSSARY/svg/子目录面、未来新的
出版商措辞(命中才比对,文档改写脱靶 = 静默退出)、MANUAL 双语 :142 自 #878 起
只列家名不写数(不在本腿比对面,加出版商不更新名单闸不红)都不在范围。另
(修批 P2-2):紧贴 cloud publishers/providers / publisher feeds 前的那个词被当
数词槽,通用行文(「a cloud provider」「major cloud providers」)会被拦——
fail-loud 取向:表过十家时「eleven cloud publishers」也红逼人扩数词表,而不是
静默放过。
跑法(仓根):python3 scripts/check_source_counts.py   # 退出码 0=绿,1=红并列 file:line
      python3 scripts/check_source_counts.py --json   # 多一个 pins 键(卡 2 U2a #2029:
      # 钉文件现值 smoke_count/old_categories/old_reliability/declarers/
      # missing_files/unparsed,只读不判定;老键与绿门行为一字不变)
      python3 scripts/check_source_counts.py --fix   # 补计数与缺的成员行;值的
      # 变化、撤源多出的行只报不改([人手]),人核后手改(卡 2 U2b #2029);
      # 尾部再追加打印固定人写收尾清单(#2187,提醒不是判定;完整清单单一
      # 主人在 .pi/skills/add-intel-source/SKILL.md 的收尾清单节)
"""
from __future__ import annotations

import argparse
import ast
import os
import re
import sys
from pathlib import Path

import yaml   # 声明文件读法(#1796);PyYAML 在 CI(backend job 装 requirements-dev)与本机都有

REPO = Path(__file__).resolve().parent.parent
SOURCES_DIR = REPO / "backend" / "ipdb" / "_sources"
TOKENS_PATH = REPO / "backend" / "ipdb" / "_tokens.py"
# 仓内声明目录(#1796):每份 *.yaml 算一个已登记源;目录不存在 = 空集
# (本票合入时仓里还没有 YAML,所有门的结果不变)。
DECLARATIONS_DIR = REPO / "backend" / "ipdb" / "sources.d"
DOC_FILES = (
    "README.md",
    "README.zh-CN.md",
    "doc/MANUAL.md",
    "doc/MANUAL.zh-CN.md",
    "doc/CONTEXT.md",
    "doc/GLOSSARY.md",   # 评审 P2-2:源底座条的活计数(登记总数口径)同属漂移面,入闸
    "assets/social-preview.svg",   # #451:图字里的公开源总数(旧 29 漂移判例)
    "assets/diagrams/pipeline.svg",   # #972:README 管线图(静态 SVG,生成物);原钉 Mermaid 标签的带钥数腿改指这里
    "assets/diagrams/pipeline.zh-CN.svg",  # #972:同上，中文版
    # 三个集成件（wazuh README / custom-ipradar / fail2ban conf）2026-12-25 删数字出列
    # （卡 2 U1，所有者裁决 Q6：直接删数字不做生成件；再写回由测试钉住）。
)

# 英文/中文数词(文档里 keyed/keys 有拼写数词形态,如 "The seven keyed sources";
# #2013 起手册证据句出现两位数词 "twenty-two"/"二十二",补 teens/tens 与中文
# 「N十M」形——解析与写回都覆盖 1–99)
_WORD_NUM_EN = {"one": 1, "two": 2, "three": 3, "four": 4, "five": 5,
                "six": 6, "seven": 7, "eight": 8, "nine": 9, "ten": 10,
                "eleven": 11, "twelve": 12, "thirteen": 13, "fourteen": 14,
                "fifteen": 15, "sixteen": 16, "seventeen": 17, "eighteen": 18,
                "nineteen": 19}
_WORD_NUM_TENS = {"twenty": 20, "thirty": 30, "forty": 40, "fifty": 50,
                  "sixty": 60, "seventy": 70, "eighty": 80, "ninety": 90}
_WORD_NUM_ZH = {"一": 1, "二": 2, "三": 3, "四": 4, "五": 5,
                "六": 6, "七": 7, "八": 8, "九": 9, "十": 10}


def _en_num_word(actual: int) -> str | None:
    """int → 英文数词(1–99);范围外 None。21–99 非整十写连字符复合形
    ("twenty-two",手册现形态)。"""
    if 1 <= actual <= 19:
        return next(k for k, v in _WORD_NUM_EN.items() if v == actual)
    if 20 <= actual <= 90 and actual % 10 == 0:
        return next(k for k, v in _WORD_NUM_TENS.items() if v == actual)
    if 21 <= actual <= 99:
        tens, ones = divmod(actual, 10)
        return (next(k for k, v in _WORD_NUM_TENS.items() if v == tens * 10)
                + "-" + next(k for k, v in _WORD_NUM_EN.items() if v == ones))
    return None


def _zh_num_word(actual: int) -> str | None:
    """int → 中文数词(1–99);范围外 None。11–19 写「十N」、21–99 写
    「N十M」(手册现形态:十八 / 二十二)。"""
    if 1 <= actual <= 10:
        return next(k for k, v in _WORD_NUM_ZH.items() if v == actual)
    tens, ones = divmod(actual, 10)
    if tens == 1 and 1 <= ones <= 9:
        return "十" + next(k for k, v in _WORD_NUM_ZH.items() if v == ones)
    if not (2 <= tens <= 9 and 1 <= ones <= 9):
        return None
    return (next(k for k, v in _WORD_NUM_ZH.items() if v == tens)
            + "十"
            + next(k for k, v in _WORD_NUM_ZH.items() if v == ones))


def _assigned_attrs(cls_node: ast.ClassDef) -> dict[str, object]:
    """类体内直接赋值的字面量属性(镜像 registry 的 hasattr 判定:类体自有
    name+fields 赋值;经继承拿到的属性由基类模块(_ 前缀,不入册)提供)。"""
    out: dict[str, object] = {}
    for stmt in cls_node.body:
        targets: list[ast.expr] = []
        if isinstance(stmt, ast.Assign):
            targets = stmt.targets
        elif isinstance(stmt, ast.AnnAssign) and stmt.value is not None:
            targets = [stmt.target]
        for tgt in targets:
            if isinstance(tgt, ast.Name):
                try:
                    out[tgt.id] = ast.literal_eval(stmt.value)
                except ValueError:
                    out[tgt.id] = None   # 非字面量(如 url property 引用)按未知处理
    return out


def derive_declarations(declarations_dir: Path,
                        python_names: set[str]) -> dict[str, dict]:
    """读仓内声明目录 sources.d/*.yaml(#1796):每份声明算一个已登记源,
    名字 = name;声明没有 eval_excluded 字段,恒按 False。目录不存在 = 空集。
    fail-loud(#1796):YAML 语法错、缺 name、与 Python 源重名、两份声明重名
    → raise(文案带文件名)——静默漏算会让源数闸与许可闸同时失明。"""
    decls: dict[str, dict] = {}
    decl_paths: dict[str, str] = {}   # name → 文件名(重名报错两边都点名,评审 P2-4)
    if not declarations_dir.is_dir():
        return decls
    for path in sorted(declarations_dir.glob("*.yaml")):
        try:
            doc = yaml.safe_load(path.read_text(encoding="utf-8"))
        except yaml.YAMLError as e:
            raise ValueError(f"{path.name}: YAML 语法错误: {e}")
        if not isinstance(doc, dict):
            raise ValueError(f"{path.name}: 顶层不是映射,无法当源声明读")
        name = doc.get("name")
        if not isinstance(name, str) or not name:
            raise ValueError(f"{path.name}: 缺 name 或非字符串")
        if name in decls:
            raise ValueError(
                f"声明源名重复: {name}({decl_paths[name]} 与 {path.name})")
        if name in python_names:
            raise ValueError(f"声明与 Python 源重名: {name}({path.name})")
        decls[name] = doc
        decl_paths[name] = path.name
    return decls


def derive_counts(sources_dir: Path = SOURCES_DIR,
                  tokens_path: Path = TOKENS_PATH,
                  declarations_dir: Path = DECLARATIONS_DIR) -> dict:
    """从登记表静态派生源计数。返回 registered/eval_excluded/public_names/keyed/key_envs/
    public_total/keyless_public/keyed_names(排序后)。声明原文不进 counts
    (评审 P2-3:--json 输出不多键;--fix 补行腿自己在 _run_fix 里重读声明)。"""
    registered: dict[str, bool] = {}   # name -> eval_excluded
    for mod_path in sorted(sources_dir.glob("*.py")):
        if mod_path.stem.startswith("_"):
            continue
        tree = ast.parse(mod_path.read_text(encoding="utf-8"))
        for node in tree.body:
            if not isinstance(node, ast.ClassDef):
                continue
            attrs = _assigned_attrs(node)
            if "name" in attrs and "fields" in attrs:
                name = attrs["name"]
                if not isinstance(name, str) or not name:
                    raise ValueError(
                        f"{mod_path.name}:{node.name}: name 非字符串字面量")
                if name in registered:
                    raise ValueError(f"源名重复注册: {name}")
                registered[name] = bool(attrs.get("eval_excluded", False))
    if not registered:
        raise ValueError(f"{sources_dir} 未发现任何源类(自动发现面为空?)")

    # 仓内声明源并入登记口径(#1796):eval_excluded 恒 False(声明词汇表没有
    # 这个字段,声明源都是公开源)。重名/语法错在 derive_declarations 里 fail-loud。
    decls = derive_declarations(declarations_dir, set(registered))
    for name in decls:
        registered[name] = False

    # MANAGED 冻结映射(Assign 或 AnnAssign 两种形态都收)
    managed: dict[str, list[str]] = {}
    tok_tree = ast.parse(tokens_path.read_text(encoding="utf-8"))
    for node in tok_tree.body:
        tgt = None
        if isinstance(node, ast.Assign):
            tgt = node.targets[0]
        elif isinstance(node, ast.AnnAssign):
            tgt = node.target
        if isinstance(tgt, ast.Name) and tgt.id == "MANAGED":
            managed = ast.literal_eval(node.value)
    if not managed:
        raise ValueError(f"{tokens_path}: 未找到 MANAGED 字面量映射")

    keyed_names = sorted({s for consumers in managed.values() for s in consumers})
    ghosts = [s for s in keyed_names if s not in registered]
    if ghosts:
        raise ValueError(f"MANAGED 指向未注册源(映射过期?): {ghosts}")

    eval_excluded = sorted(n for n, v in registered.items() if v)
    public_names = set(registered) - set(eval_excluded)
    keyed_public = [n for n in keyed_names if n in public_names]
    return {
        "registered": sorted(registered),
        "eval_excluded": eval_excluded,
        "public_names": sorted(public_names),
        "public_total": len(public_names),
        "keyed": len(keyed_names),
        "key_envs": sorted(managed),
        "keyed_names": keyed_names,
        "keyless_public": len(public_names) - len(keyed_public),
        "managed": {v: list(s) for v, s in managed.items()},
    }


def derive_evidence_index(sources_dir: Path = SOURCES_DIR,
                          declarations_dir: Path = DECLARATIONS_DIR) -> dict:
    """静态派生「带证据索引的源」(#2013):has_keys=True 的登记源名单,与其中
    仍带 IP 行(ip_rows 非 False)的子名单。沿用 derive_counts 的 ast 静态路
    (不导入 ipdb);ip_rows 在基类缺省 True(backend/ipdb/_sources/_base.py
    ::SourceBase 的 ip_rows: bool = True),只有类体显式 False 才算无 IP 行。
    供手册 §证据来源(带行源总数/无 IP 行家数/IP 行名单)与 §测量对齐
    (带证据索引源数)两面的数字与名单比对。"""
    names: list[str] = []
    ip_rows_names: list[str] = []
    for mod_path in sorted(sources_dir.glob("*.py")):
        if mod_path.stem.startswith("_"):
            continue
        tree = ast.parse(mod_path.read_text(encoding="utf-8"))
        for node in tree.body:
            if not isinstance(node, ast.ClassDef):
                continue
            attrs = _assigned_attrs(node)
            if "name" not in attrs or "fields" not in attrs:
                continue
            if attrs.get("has_keys") is not True:
                continue
            names.append(attrs["name"])
            if attrs.get("ip_rows", True) is not False:
                ip_rows_names.append(attrs["name"])
    for doc in derive_declarations(declarations_dir, set()).values():
        if doc.get("has_keys") is not True:
            continue
        names.append(doc["name"])
        if doc.get("ip_rows", True) is not False:
            ip_rows_names.append(doc["name"])
    return {"evidence_index": sorted(names),
            "evidence_index_ip_rows": sorted(ip_rows_names)}


def derive_infra_filter(sources_dir: Path = SOURCES_DIR,
                        declarations_dir: Path = DECLARATIONS_DIR) -> dict:
    """静态派生「载入期基础设施过滤」声明面读数(#2013):类体显式 False/True
    与声明 YAML 顶层 False/True 四个数。GLOSSARY 词条的两段读数由这四个数
    钉住;总和不等于登记源总数时 main() 不 fail-loud,而是 stderr 提示一行
    后照常出 GREEN、退 0,GREEN 行追加「GLOSSARY 四数腿跳过」(review-2020
    P2);缺声明契约本身由 test_infra_noise_filter_contract 的 YAML 腿红(#531 裁决:每源必须
    恰好显式声明一次,缺声明由本闸红)。"""
    class_false = class_true = decl_false = decl_true = 0
    for mod_path in sorted(sources_dir.glob("*.py")):
        if mod_path.stem.startswith("_"):
            continue
        tree = ast.parse(mod_path.read_text(encoding="utf-8"))
        for node in tree.body:
            if not isinstance(node, ast.ClassDef):
                continue
            attrs = _assigned_attrs(node)
            if "name" not in attrs or "fields" not in attrs:
                continue
            value = attrs.get("infra_noise_filter")
            if value is True:
                class_true += 1
            elif value is False:
                class_false += 1
    for doc in derive_declarations(declarations_dir, set()).values():
        value = doc.get("infra_noise_filter")
        if value is True:
            decl_true += 1
        elif value is False:
            decl_false += 1
    return {"infra_class_false": class_false, "infra_class_true": class_true,
            "infra_decl_false": decl_false, "infra_decl_true": decl_true}


# ── 钉面只读底座(卡 2 U2a,#2029)─────────────────────────
# 三个「钉」文件:加/撤源时要人手同步的写死值。本节只读不比不写
# (比对与改写是 U2b/U3 的 check_pins/fix_pins);认锚与将来写盘用同一
# 一定位(冒烟计数一条正则、快照 ast 顶层 Assign、名单 ast.Assert 的集合字面量)。
PIN_FILES = (
    "backend/tests/sources/test_b_family_url_filename_guard.py",   # 冒烟计数钉
    "backend/tests/core/test_metadata_derivation.py",              # OLD_CATEGORIES / OLD_RELIABILITY 快照
    "backend/tests/sources/test_infra_noise_filter.py",             # infra_noise_filter 申报名单(U3 起归默认门比、--fix 插名)
)

# 与 ops/agent-v2/add-lift.mjs 的 collectPinLocations 同一条正则(不依赖
# 行尾注释文案,两种语言认同一行);卡 2 U2a 设计 §现成实现。
_SMOKE_PIN_RE = re.compile(r"assert len\(sources\) == (\d+)")

# 文档仓受管面(#2181 #20,#2150 堆二):与 SCAN_DOC_REPO_INCLUDE 同域但用途
# 不同——那边是「存在才扫」的通扫穿透,这边是逐句比对与 --fix 写集;存在才
# 查/写,CI 与工作树没有 docs 目录时不红(_docs_is_repo 口径)。
DOCS_REPO_FILES = ("docs/CODEMAP.md",)

# 前端夹具第四写形状(#2181 #21):DbStatusBar 中文用例的派生集数字。mock 与
# 断言必须用派生集成员值(通扫闸拦「N 个源等待重建」数字面量);keyless_public
# 变了由 fix 换数,认锚与写盘同一定位:断言一条正则(恰 1 处才写)、mock 取
# 断言前最近一处 rebuild_pending_count、注释派生集清单一条正则。
FRONTEND_FIXTURE_REL = "frontend/src/components/__tests__/DbStatusBar.test.tsx"
_FRONTEND_ZH_ASSERT_RE = re.compile(r"findByText\(/(\d+) 个源等待重建/\)")
_FRONTEND_MOCK_RE = re.compile(r"rebuild_pending_count: (\d+),")
_FRONTEND_SETLIST_RE = re.compile(r"派生集成员 \[[0-9, ]+\]")


def derive_roster_attrs(root: Path = REPO) -> dict[str, dict[str, object]]:
    """名 → {"category": …, "reliability": …, "infra_noise_filter": …}
    (卡 2 U2a,#2029)。入册判定与 derive_counts 同一句:类体自有 name+fields
    赋值、跳过 _ 前缀模块;声明源取 YAML 顶层键。自己遍历一遍登记表
    (实测多约 0.1 秒),不重构卡 1 的三个派生函数。类体/声明文件里没写
    这个字面量的记 None(继承来的缺省值静态读不到)——不在这里补缺省,
    缺了由后面的检查报「钉面无法派生」。"""
    out: dict[str, dict[str, object]] = {}
    sources_dir = root / "backend" / "ipdb" / "_sources"
    declarations_dir = root / "backend" / "ipdb" / "sources.d"
    for mod_path in sorted(sources_dir.glob("*.py")):
        if mod_path.stem.startswith("_"):
            continue
        tree = ast.parse(mod_path.read_text(encoding="utf-8"))
        for node in tree.body:
            if not isinstance(node, ast.ClassDef):
                continue
            attrs = _assigned_attrs(node)
            if "name" not in attrs or "fields" not in attrs:
                continue
            name = attrs["name"]
            # 坏名册口径与 derive_counts 对齐(raise,不静默):非字面量 name
            # 不许以 None 为键入册,重名不许静默覆盖(#2038 P3-5)。
            if not isinstance(name, str) or not name:
                raise ValueError(
                    f"{mod_path.name}:{node.name}: name 非字符串字面量")
            if name in out:
                raise ValueError(f"源名重复注册: {name}")
            out[name] = {
                "category": attrs.get("category"),
                "reliability": attrs.get("reliability"),
                "infra_noise_filter": attrs.get("infra_noise_filter"),
            }
    for name, doc in derive_declarations(declarations_dir, set(out)).items():
        out[name] = {
            "category": doc.get("category"),
            "reliability": doc.get("reliability"),
            "infra_noise_filter": doc.get("infra_noise_filter"),
        }
    return out


def _read_snapshot_pin(root: Path, rel: str, var_name: str,
                       unparsed: list[str]) -> dict:
    """读 OLD_CATEGORIES / OLD_RELIABILITY 一张快照(只读;U2b 写盘用同一
    认锚):模块顶层 ast.Assign、目标恰一个 Name 且 id 等于变量名,
    ast.literal_eval 取值(行尾/中间注释不干扰);end_lineno 那一行去掉
    空白后必须单独一个 `}`(U2b 要在这一行前面插行)。任何认不出的形状
    记进 unparsed 且返回空 dict,不抛异常。"""
    path = root / rel
    if not path.is_file():
        return {}
    try:
        # 只读一遍;按 \n 切行(不用 splitlines():它还会在 \x0c / \u2028 等
        # 处断行,与 Python 行号口径不一致,end_lineno 会错位,#2038 P3-1)。
        text = path.read_text(encoding="utf-8")
        tree = ast.parse(text)
        lines = text.split("\n")
    except (OSError, ValueError, SyntaxError):
        # ValueError:非 UTF-8(UnicodeDecodeError)或含 NUL(ast.parse),
        # 都是 ValueError 子类/直系,不接会穿出 read_pins 的「不抛」契约(#2038 P2-1)。
        unparsed.append(f"{rel} 的 {var_name}(文件读不了或语法错)")
        return {}
    hits = [n for n in tree.body
            if isinstance(n, ast.Assign)
            and len(n.targets) == 1 and isinstance(n.targets[0], ast.Name)
            and n.targets[0].id == var_name]
    if len(hits) != 1:
        unparsed.append(
            f"{rel} 的 {var_name}(顶层赋值认出 {len(hits)} 处,需恰 1 处)")
        return {}
    node = hits[0]
    end_line = lines[node.end_lineno - 1].strip()  # 3.8 起 end_lineno 恒有值(#2038 P3-6)
    if end_line != "}" or not isinstance(node.value, ast.Dict):
        unparsed.append(
            f"{rel} 的 {var_name}(赋值收尾行不是单独一个 }})")
        return {}
    try:
        value = ast.literal_eval(node.value)
    except (ValueError, SyntaxError):
        unparsed.append(f"{rel} 的 {var_name}(值不是字面量)")
        return {}
    return value  # 走到这里 node.value 已验过是 ast.Dict,分支恒真(#2038 P3-6)


def _find_declarers_asserts(tree: ast.Module) -> list[ast.Assert]:
    """申报名单认锚(只读与写盘共用一份;卡 2 U3 #2029):ast.Assert、
    test 是 ast.Compare、运算符恰一个 ast.Eq、比较对象恰一个且是 ast.Set——
    左边是什么表达式不管(`assert got == {…}` 这种比较,真仓恰 1 处)。"""
    return [n for n in ast.walk(tree)
            if isinstance(n, ast.Assert)
            and isinstance(n.test, ast.Compare)
            and len(n.test.ops) == 1 and isinstance(n.test.ops[0], ast.Eq)
            and len(n.test.comparators) == 1
            and isinstance(n.test.comparators[0], ast.Set)]


def _read_declarers_pin(root: Path, rel: str,
                        unparsed: list[str]) -> list[str]:
    """读 infra_noise_filter 申报名单(只读;fix_pins 写盘用同一认锚,
    卡 2 U3 #2029)。任何认不出的形状记进 unparsed 且返回空列表,不抛
    异常(契约同 _read_snapshot_pin)。认得出返回集合里全部名字,按名排序。"""
    path = root / rel
    try:
        # 只读一遍;按 \n 切行(理由同 _read_snapshot_pin:splitlines 会在
        # \x0c 等处断行,与 Python 行号口径不一致,end_lineno 会错位,#2038 P3-1)。
        text = path.read_text(encoding="utf-8")
        tree = ast.parse(text)
        lines = text.split("\n")
    except (OSError, ValueError, SyntaxError):
        # ValueError:非 UTF-8 或含 NUL(同 #2038 P2-1,不接会穿出「不抛」契约)
        unparsed.append(
            f"{rel} 的 infra_noise_filter 申报名单(文件读不了或语法错)")
        return []
    hits = _find_declarers_asserts(tree)
    if len(hits) != 1:
        unparsed.append(f"{rel} 的 infra_noise_filter 申报名单"
                        f"(断言认出 {len(hits)} 处,需恰 1 处)")
        return []
    node = hits[0]
    names: list[str] = []
    for elt in node.test.comparators[0].elts:
        if not (isinstance(elt, ast.Constant) and isinstance(elt.value, str)):
            unparsed.append(f"{rel} 的 infra_noise_filter 申报名单"
                            f"(集合里有不是字符串字面量的元素)")
            return []
        names.append(elt.value)
    if lines[node.end_lineno - 1].strip() != "}":
        unparsed.append(f"{rel} 的 infra_noise_filter 申报名单"
                        f"(集合收尾行不是单独一个 }})")
        return []
    return sorted(names)


def read_pins(root: Path = REPO) -> dict:
    """读钉文件里三个钉的现值(只读;卡 2 U2a/U3,#2029)。任何情况下
    不抛异常:文件缺 → missing_files;锚点认不出 → unparsed 且对应读数
    留空。--json 不因钉文件缺失退非 0(只报告,不判定)。"""
    missing: list[str] = []
    unparsed: list[str] = []
    smoke_count: int | None = None
    old_categories: dict = {}
    old_reliability: dict = {}
    smoke_rel, snap_rel, declarers_rel = PIN_FILES
    declarers: list[str] = []

    smoke_path = root / smoke_rel
    if not smoke_path.is_file():
        missing.append(smoke_rel)
    else:
        try:
            hits = _SMOKE_PIN_RE.findall(smoke_path.read_text(encoding="utf-8"))
        except (OSError, ValueError):  # ValueError:非 UTF-8 同 #2038 P2-1
            hits = []
        if len(hits) == 1:
            smoke_count = int(hits[0])
        else:
            unparsed.append(
                f"{smoke_rel} 的冒烟计数钉(命中 {len(hits)} 处,需恰 1 处)")

    for var_name in ("OLD_CATEGORIES", "OLD_RELIABILITY"):
        if not (root / snap_rel).is_file():
            if snap_rel not in missing:
                missing.append(snap_rel)
            continue
        value = _read_snapshot_pin(root, snap_rel, var_name, unparsed)
        if var_name == "OLD_CATEGORIES":
            old_categories = value
        else:
            old_reliability = value

    if not (root / declarers_rel).is_file():
        missing.append(declarers_rel)
    else:
        declarers = _read_declarers_pin(root, declarers_rel, unparsed)
    return {"smoke_count": smoke_count,
            "old_categories": old_categories,
            "old_reliability": old_reliability,
            "declarers": declarers,
            "missing_files": missing,
            "unparsed": unparsed}


# 快照变量 → 它代表的登记属性(卡 2 U2b,#2029;比对与 --fix 共用一份口径)
_SNAP_ATTRS = (("OLD_CATEGORIES", "category"), ("OLD_RELIABILITY", "reliability"))


def check_pins(root: Path, counts: dict, attrs: dict, pins: dict) -> tuple[list[str], int]:
    """钉面比对(只比不写;卡 2 U2b,#2029)。返回(红句列表, 真比过的钉文件数)。

    - 缺文件/锚点认不出:对应文件一处不比,红句照出(措辞附录 B)。
    - 冒烟计数对登记表派生;快照成员行与申报名单对登记表派生属性
      (申报名单比对派生集合 = 开关字面量为 True 的源;卡 2 U3 #2029)。
    - 属性派生为 None 的源(类体/声明没写字面量):那一行不比缺不缺
      (写不了也不写),红句照出,进 --fix 的人手清单;申报名单里该源
      两头都不比(静态读不到继承来的缺省,猜哪边都可能错,代裁 C9)。
    - 值不同、快照多行、名单多名字:只报不改(--fix 也不动,人手确认后
      改;裁决 Q24:撤源后登记表已读不到它,自动删会把评审历史一起抹掉)。
    """
    reds: list[str] = []
    compared = 0
    registered = set(counts["registered"])
    smoke_rel, snap_rel, decl_rel = PIN_FILES
    for rel in pins["missing_files"]:
        reds.append(f"钉面文件缺失:{rel}(比对面收缩须同步改本闸)")
    for u in pins["unparsed"]:
        reds.append(f"钉面认不出:{u}")
    smoke_ok = (smoke_rel not in pins["missing_files"]
                and pins["smoke_count"] is not None)
    snap_compared = False
    if smoke_ok:
        compared += 1
        if pins["smoke_count"] != len(registered):
            reds.append(f"发现冒烟计数钉 {smoke_rel} 写 {pins['smoke_count']},"
                        f"登记表派生 {len(registered)}")
    for var_name, attr in _SNAP_ATTRS:
        snap = pins["old_categories" if var_name == "OLD_CATEGORIES"
                    else "old_reliability"]
        anchor_bad = (snap_rel in pins["missing_files"]
                      or any(u.startswith(f"{snap_rel} 的 {var_name}(")
                             for u in pins["unparsed"]))
        if anchor_bad:
            continue  # 该锚认不出:已在 missing/unparsed 红过,这里不比
        snap_compared = True  # 快照两锚共用一份文件:文件数只计 1
        underivable = sorted(n for n in registered
                             if attrs.get(n, {}).get(attr) is None)
        for n in underivable:
            reds.append(f"钉面无法派生:{n} 的 {attr} 不是类体或声明顶层的"
                        f"字面量(继承来的缺省读不到;写成显式字面量再跑)")
        comparable = registered - set(underivable)
        missing = sorted(comparable - set(snap))
        if missing:
            names = ", ".join(missing)
            reds.append(f"metadata 快照 {var_name} 缺 {len(missing)} 行:{names}")
        extra = sorted(set(snap) - registered)
        if extra:
            names = ", ".join(extra)
            reds.append(f"metadata 快照 {var_name} 多 {len(extra)} 行:{names}"
                        f"(源已不在登记表;撤源后手改)")
        for n in sorted(set(snap) & comparable):
            a, b = snap[n], attrs[n][attr]
            if attr == "reliability":
                try:
                    same = float(a) == float(b)   # 数值比(0.9 与 0.90 同值)
                except (TypeError, ValueError):
                    same = a == b                 # 写成非数字字面量:退回字面比
            else:
                same = a == b                     # 类别字符串比
            if not same:
                reds.append(f"metadata 快照 {var_name} 值不同:{n} 快照 {a} / "
                            f"声明 {b}(值的变化由人手确认后改)")
    if snap_compared:
        compared += 1
    # 申报名单(卡 2 U3 #2029):只比不写;多出来的名字只报(Q24)。
    decl_compared = False
    decl_anchor_bad = (decl_rel in pins["missing_files"]
                       or any(u.startswith(
                           f"{decl_rel} 的 infra_noise_filter 申报名单(")
                           for u in pins["unparsed"]))
    if not decl_anchor_bad:
        decl_compared = True
        underivable = sorted(n for n in registered
                             if attrs.get(n, {}).get("infra_noise_filter") is None)
        for n in underivable:
            reds.append(f"钉面无法派生:{n} 的 infra_noise_filter 不是类体或声明顶层的"
                        f"字面量(继承来的缺省读不到;写成显式字面量再跑)")
        want = {n for n in registered - set(underivable)
                if attrs[n]["infra_noise_filter"] is True}
        have = set(pins["declarers"])
        missing_names = sorted(want - have)
        if missing_names:
            reds.append(f"infra_noise_filter 申报名单 {decl_rel} "
                        f"缺 {len(missing_names)} 名:{', '.join(missing_names)}")
        # 派生 None 的源两头都不比:它既不进 want,也不算「多出来的」(C9)
        extra_names = sorted(have - want - set(underivable))
        if extra_names:
            reds.append(f"infra_noise_filter 申报名单 {decl_rel} "
                        f"多 {len(extra_names)} 名:{', '.join(extra_names)}"
                        f"(源已不在登记表,或开关已改成 False;撤源、关开关后手改)")
    if decl_compared:
        compared += 1
    return reds, compared


def _insert_snap_rows(path: Path,
                      plan: list[tuple[str, list[tuple[str, str]]]]) -> list[str]:
    """把各快照的补行插进收尾 `}` 行之前(plan = (变量名, [(名字, 行)] 列表),
    按 end_lineno 降序应用避免前面的插入让后面的行号位移;整个文件只写一次。
    换行符沿用原文件(\r\n 文件补行也带 \r)。返回 FIX 行文本。"""
    # 读写都 newline=""(修批2:CRLF 文件 read_text 会先把 \r\n 翻成 \n,
    # "\r\n" in text 恒假、写回整份变 LF;newline="" 字节面原进原出)
    with path.open(encoding="utf-8", newline="") as f:
        text = f.read()
    pad = "\r" if "\r\n" in text else ""
    tree = ast.parse(text)
    lines = text.split("\n")
    fixed: list[str] = []
    ops: list[tuple[int, str, list[tuple[str, str]]]] = []
    for var_name, entries in plan:
        hits = [n for n in tree.body
                if isinstance(n, ast.Assign)
                and len(n.targets) == 1 and isinstance(n.targets[0], ast.Name)
                and n.targets[0].id == var_name]
        if len(hits) != 1:
            raise ValueError(f"{path} 的 {var_name} 顶层赋值认出 {len(hits)} 处")
        ops.append((hits[0].end_lineno - 1, var_name, entries))
    for lineno, var_name, entries in sorted(ops, key=lambda o: -o[0]):
        lines[lineno:lineno] = [ln + pad for _, ln in entries]
        for name, _ln in entries:
            fixed.append(f"metadata 快照 {var_name} 插入 {name}({path})")
    with path.open("w", encoding="utf-8", newline="") as f:
        f.write("\n".join(lines))
    return fixed


def _pin_literal(val: object) -> str:
    """快照补行的值字面量(附录 B 格式):字符串用双引号(与快照现行一致),
    数字用 repr()(0.9,非 0.90000001)。"""
    import json
    return json.dumps(val, ensure_ascii=False) if isinstance(val, str) else repr(val)


def _insert_declarers_rows(path: Path, names: list[str]) -> list[str]:
    """申报名单补名(卡 2 U3 #2029):插在集合最后一个实体行之后、收尾
    纯注释行之前——从收尾 `}` 的上一行往上跳过空行与纯注释行,停在第一行
    实体行后面(代裁 C8:收尾那段注释讲的是出列的源,新名字不能插到它
    后面);停的位置越出集合范围当锚点坏处理(raise,一处不写)。名字
    由调用点 fix_pins 排好序,一次落盘;行尾票号写「待补」,由人在同一 PR 补(Q27)。换行符
    沿用原文件。返回 FIX 行文本。"""
    with path.open(encoding="utf-8", newline="") as f:
        text = f.read()
    pad = "\r" if "\r\n" in text else ""
    tree = ast.parse(text)
    lines = text.split("\n")
    hits = _find_declarers_asserts(tree)
    if len(hits) != 1:
        raise ValueError(f"{path} 的申报名单断言认出 {len(hits)} 处,需恰 1 处")
    node = hits[0]
    idx = node.end_lineno - 2   # 收尾 `}` 的上一行(0 基)
    while idx >= 0 and (not lines[idx].strip()
                        or lines[idx].lstrip().startswith("#")):
        idx -= 1
    if idx < node.lineno - 1 or idx >= node.end_lineno - 1:
        raise ValueError(f"{path} 的申报名单插入位置越出集合范围")
    new_lines = [
        f'        "{n}",   # 待补评审票号'
        f"(由 scripts/check_source_counts.py --fix 插入;写上日期和一句为什么开)"
        + pad
        for n in names]
    lines[idx + 1:idx + 1] = new_lines
    with path.open("w", encoding="utf-8", newline="") as f:
        f.write("\n".join(lines))
    return [f"infra_noise_filter 申报名单 插入 {n}({path})" for n in names]


def fix_pins(root: Path, counts: dict, attrs: dict,
             pins: dict) -> tuple[list[str], list[str], list[str]]:
    """钉面改写(--fix 才调;卡 2 U2b/U3,#2029)。补三形状:冒烟计数换数
    (只换 _SMOKE_PIN_RE 捕的数字,行内注释逐字不动)、快照缺的成员行
    (插在收尾 `}` 行之前,名字排序,格式 `    "名": "类别",` / `    "名": 0.95,`)、
    申报名单缺的名字(插在集合最后一个实体行之后,票号写「待补」由人补,
    裁决 Q27)。值不同、快照多行、名单多名字(裁决 Q24:撤源后登记表
    已读不到它,自动删会把评审历史一起抹掉)、属性派生 None(申报名单
    两头都不比,代裁 C9)→ 人手清单;缺文件/锚点认不出 →
    blocked(整次一处不写——开头已早退,下面不再判)。返回(FIX 行, 人手行, blocked 红句)。措辞
    与 check_pins 逐字同源(附录 B),改一处要改两处。"""
    fixed: list[str] = []
    manual: list[str] = []
    blocked: list[str] = []
    registered = set(counts["registered"])
    smoke_rel, snap_rel, decl_rel = PIN_FILES
    for rel in pins["missing_files"]:
        blocked.append(f"钉面文件缺失:{rel}(比对面收缩须同步改本闸)")
    for u in pins["unparsed"]:
        blocked.append(f"钉面认不出:{u}")
    if blocked:
        # 缺文件/锚点认不出 → 钉面一处都不写(附录 B 测 5:锚坏连冒烟计数
        # 也不写——读数不可信时宁可不改,等锚修好再跑一轮 --fix)。
        return [], [], blocked
    # 走到这里 missing_files/unparsed 必空、smoke_count 必非 None(修批2:
    # 删掉恒假的 smoke_bad/anchor_bad 守卫——blocked 非空在上面整次早退)。

    # 冒烟计数:数不对只换数字
    want = len(registered)
    if pins["smoke_count"] != want:
        path = root / smoke_rel
        # 读写都 newline="":只换 _SMOKE_PIN_RE 捕的数字,\r\n 行尾字节面不动
        with path.open(encoding="utf-8", newline="") as f:
            text = f.read()
        m = _SMOKE_PIN_RE.search(text)  # read_pins 已保证恰 1 处才给数
        with path.open("w", encoding="utf-8", newline="") as f:
            f.write(text[:m.start(1)] + str(want) + text[m.end(1):])
        fixed.append(f"发现冒烟计数钉 {pins['smoke_count']}→{want}({smoke_rel})")

    snap_path = root / snap_rel
    insert_plan: list[tuple[str, list[tuple[str, str]]]] = []
    for var_name, attr in _SNAP_ATTRS:
        snap = pins["old_categories" if var_name == "OLD_CATEGORIES"
                    else "old_reliability"]
        underivable = sorted(n for n in registered
                             if attrs.get(n, {}).get(attr) is None)
        for n in underivable:
            manual.append(f"钉面无法派生:{n} 的 {attr} 不是类体或声明顶层的"
                          f"字面量(继承来的缺省读不到;写成显式字面量再跑)")
        comparable = registered - set(underivable)
        missing = sorted(comparable - set(snap))
        if missing:
            # 名字排序;格式 `    "名": "类别",` / `    "名": 0.95,`(repr())
            insert_plan.append(
                (var_name,
                 [(n, f'    "{n}": {_pin_literal(attrs[n][attr])},')
                  for n in missing]))
        extra = sorted(set(snap) - registered)
        if extra:
            names = ", ".join(extra)
            manual.append(f"metadata 快照 {var_name} 多 {len(extra)} 行:{names}"
                          f"(源已不在登记表;撤源后手改)")
        for n in sorted(set(snap) & comparable):
            a, b = snap[n], attrs[n][attr]
            if attr == "reliability":
                try:
                    same = float(a) == float(b)
                except (TypeError, ValueError):
                    same = a == b
            else:
                same = a == b
            if not same:
                manual.append(f"metadata 快照 {var_name} 值不同:{n} 快照 {a} / "
                              f"声明 {b}(值的变化由人手确认后改)")
    if insert_plan and snap_path.is_file():
        fixed += _insert_snap_rows(snap_path, insert_plan)

    # 申报名单补名(卡 2 U3 #2029):缺的名字由登记表派生插进名单,行尾
    # 票号写「待补」(Q27),只这一次进人手清单;之后的门不盯「待补」(C10,
    # 加盯防=新增红条件,裁决没说,留给所有者)。多出来的名字只报不删(Q24)、
    # 派生 None 的源两头都不比(C9)——都只进人手清单。
    underivable = sorted(n for n in registered
                         if attrs.get(n, {}).get("infra_noise_filter") is None)
    for n in underivable:
        manual.append(f"钉面无法派生:{n} 的 infra_noise_filter 不是类体或声明顶层的"
                      f"字面量(继承来的缺省读不到;写成显式字面量再跑)")
    want = {n for n in registered - set(underivable)
            if attrs[n]["infra_noise_filter"] is True}
    have = set(pins["declarers"])
    missing_names = sorted(want - have)
    extra_names = sorted(have - want - set(underivable))
    if extra_names:
        manual.append(f"infra_noise_filter 申报名单 {decl_rel} "
                      f"多 {len(extra_names)} 名:{', '.join(extra_names)}"
                      f"(源已不在登记表,或开关已改成 False;撤源、关开关后手改)")
    if missing_names:
        fixed += _insert_declarers_rows(root / decl_rel, missing_names)
        for n in missing_names:
            manual.append(f"infra_noise_filter 申报名单新增 {n}:行尾评审票号待补")
    return fixed, manual, blocked


def augment_counts(root: Path, counts: dict) -> bool:
    """把 #2013 新派生面并入 counts(证据索引名单 / 基础设施过滤四数 /
    无 IP 行家数);报告与修复路径共用。--json 不走这里:输出形状钉在
    derive_counts 键 + cloud_publishers + pins(test_main_json_real_repo)。
    基础设施过滤声明总数 ≠ 登记源总数 = 有源漏声明或双声明(#531:每源
    恰好显式声明一次)——该契约由 test_infra_noise_filter_contract 的 YAML
    腿钉住,这里不硬退(fixture 树 sources.d 是测试自管的局部子集,硬退会
    炸既有报告/修复夹具测试):回 False 并跳过 infra 四数,check_doc 对
    缺键的腿整条跳过(真仓不一致时 GLOSSARY 四数腿本轮不核,报表提示)。
    返回 True=四数已并入。"""
    sources_dir = root / "backend" / "ipdb" / "_sources"
    declarations_dir = root / "backend" / "ipdb" / "sources.d"
    ev = derive_evidence_index(sources_dir, declarations_dir)
    counts.update(ev)
    counts["evidence_index_no_ip"] = (len(ev["evidence_index"])
                                      - len(ev["evidence_index_ip_rows"]))
    infra = derive_infra_filter(sources_dir, declarations_dir)
    declared_total = sum(infra.values())
    if declared_total != len(counts["registered"]):
        return False
    counts.update(infra)
    return True


def derive_all(root: Path = REPO) -> dict:
    """derive_counts + augment_counts 一次取齐(报告路径与测试用)。"""
    counts = derive_counts(root / "backend" / "ipdb" / "_sources",
                           root / "backend" / "ipdb" / "_tokens.py",
                           root / "backend" / "ipdb" / "sources.d")
    augment_counts(root, counts)
    return counts


def _num(tok: str) -> int | None:
    """'60'/'seven'/'七' → int;认不得返回 None(调用方报「无法解析」。
    英数词不分大小写(#883 出版商腿正则 IGNORECASE,句首「Eight」同句中
    「eight」;既有腿的捕获组本就只收 [a-z]+,不受影响)。"""
    tok = tok.strip()
    if tok.isdigit():
        return int(tok)
    low = tok.lower()
    if low in _WORD_NUM_EN:
        return _WORD_NUM_EN[low]
    if tok in _WORD_NUM_ZH:
        return _WORD_NUM_ZH[tok]
    m10 = re.fullmatch(r"([a-z]+)[-\s]([a-z]+)", low)
    # review-2020 P2:复合尾数只认个位 1–9(ten~nineteen 是独立数词不接
    # tens 后,「twenty-ten」这类笔误要解析不了回 None)。与 check_copy_sync
    # 的 _doc_number 是两份拷贝,这类修必须两边各改一次。
    if (m10 and m10.group(1) in _WORD_NUM_TENS
            and m10.group(2) in _WORD_NUM_EN and _WORD_NUM_EN[m10.group(2)] <= 9):
        return _WORD_NUM_TENS[m10.group(1)] + _WORD_NUM_EN[m10.group(2)]
    mzh = re.fullmatch(r"([一二三四五六七八九]?)十([一二三四五六七八九]?)", tok)
    if mzh:
        tens = _WORD_NUM_ZH[mzh.group(1)] if mzh.group(1) else 1
        ones = _WORD_NUM_ZH[mzh.group(2)] if mzh.group(2) else 0
        return tens * 10 + ones
    return None


def _expected_var(name: str, managed: dict[str, list[str]]) -> str | None:
    for var, consumers in managed.items():
        if name in consumers:
            return var
    return None


def _keyed_table_errors(lines: list[str], anchor_re: re.Pattern,
                        counts: dict, label: str) -> list[str]:
    """锚句之后的第一个表格 = 带钥源表;核对源名集合与逐源 env var 映射。
    合并行(threatfox / urlhaus)按 '/' 拆开对集合。label=报错前缀(仓根相对路径)。"""
    errors: list[str] = []
    anchor = next((i for i, ln in enumerate(lines) if anchor_re.search(ln)), None)
    if anchor is None:
        return errors   # 锚句改写 = 本子闸退出比对(宁少算)
    table: list[tuple[int, list[str]]] = []
    for i in range(anchor + 1, min(anchor + 40, len(lines))):
        ln = lines[i]
        if ln.startswith("|"):
            cells = [c.strip() for c in ln.strip().strip("|").split("|")]
            if len(cells) >= 2 and not set(cells[0]) <= {"-", ":"} and cells[0] not in ("Source", "源"):
                table.append((i + 1, cells))
        elif table:
            break   # 表格已结束
        elif ln.strip() and not ln.startswith("|"):
            # 锚句与表格间的代码块/正文跳过,继续往后找表
            continue
    got_names: set[str] = set()
    for lineno, cells in table:
        for nm in cells[0].split("/"):
            nm = nm.strip().strip("`*")
            if not nm:
                continue
            got_names.add(nm)
            m = re.match(r"`([A-Z][A-Z0-9_]+)`", cells[1])
            want = _expected_var(nm, counts["managed"])
            if m and want and m.group(1) != want:
                errors.append(
                    f"{label}:{lineno}: 带钥源 {nm} 的变量应为 `{want}`,"
                    f"表格写的是 `{m.group(1)}`")
            elif not m:
                errors.append(f"{label}:{lineno}: 带钥源 {nm} 行缺 env var 反引号列")
    if got_names != set(counts["keyed_names"]):
        miss = set(counts["keyed_names"]) - got_names
        extra = got_names - set(counts["keyed_names"])
        errors.append(
            f"{label}: 带钥源表名集不符(缺 {sorted(miss) or '无'} /"
            f" 多 {sorted(extra) or '无'};期望 {counts['keyed']}:"
            f" {counts['keyed_names']})")
    return errors


# 比对面:每条 = (编译正则, 期望值元组名元组, 错误描述模板)
# 元组名引用 derive_counts() 键;捕获组与元组名一一对应。
_CHECKS: tuple[tuple[str, re.Pattern, tuple[str, ...], str], ...] = (
    # README.md
    ("README.md", re.compile(r"Pull (\d+) public sources"), ("public_total",),
     "公开源总数"),
    ("README.md", re.compile(r"all but the (\d+) keyed sources"), ("keyed",),
     "带钥源数"),
    ("README.md", re.compile(r"All but (\d+) feeds need zero API keys"), ("keyed",),
     "带钥源数"),
    ("README.md", re.compile(r"keeps its (\d+) sources alive"), ("public_total",),
     "公开源总数(README 行文句,#1075 修批 P1-2:加源轮 --fix 前无人改,登记成槽位)"),
    ("README.md", re.compile(r"ingest: (\d+) public sources"), ("public_total",),
     "公开源总数(README 管线图 alt 行文,#1075 修批2:加源轮第一次 --fix 就能过,免人手预改)"),
    ("README.md", re.compile(r"the (\d+) keyed sources \(they share (\d+) keys"),
     ("keyed", "key_envs"), "带钥源数/密钥变量数"),
    # README.zh-CN.md
    ("README.zh-CN.md", re.compile(r"把 (\d+) 个公开情报源"), ("public_total",),
     "公开源总数"),
    ("README.zh-CN.md", re.compile(r"这 (\d+) 个源一直可用"), ("public_total",),
     "公开源总数(README.zh 行文句,#1075 修批 P1-2:同 README.md 行文句入槽)"),
    ("README.zh-CN.md", re.compile(r"公开情报源 (\d+) 个 →"), ("public_total",),
     "公开源总数(README.zh 管线图 alt 行文,#1075 修批2:同英文 alt 入槽)"),
    ("README.zh-CN.md", re.compile(r"除 (\d+) 个密钥源"), ("keyed",),
     "带钥源数"),
    ("README.zh-CN.md", re.compile(r"想开 (\d+) 个密钥源（([^，）]+)，共 (\d+) 个密钥"),
     ("keyed", None, "key_envs"), "带钥源数/密钥变量数"),
    ("README.zh-CN.md", re.compile(r"剩下 (\d+) 个 🔑 源"), ("keyed",),
     "带钥源数(尾句,评审 P2-1)"),
    ("README.zh-CN.md", re.compile(r"([0-9一二三四五六七八九十]+)\s*个变量"),
     ("key_envs",), "密钥变量数(数词,评审 P2-1)"),
    ("README.zh-CN.md", re.compile(r"公开情报源 (\d+) 个 →"), ("public_total",),
     "公开源总数(管线图替代文字,#1075 漏网判例)"),
    # MANUAL.md
    ("doc/MANUAL.md", re.compile(r"\((\d+) of the (\d+) sources\)"),
     ("keyless_public", "public_total"), "免钥公开源数/公开源总数"),
    ("doc/MANUAL.md", re.compile(r"The ([a-z]+) keyed sources \(.*?([a-z]+) keys"),
     ("keyed", "key_envs"), "带钥源数/密钥变量数(数词)"),
    ("doc/MANUAL.md", re.compile(r"the ([a-z]+) source keys"), ("key_envs",),
     "密钥变量数(数词,评审 P2-1)"),
    ("doc/MANUAL.md", re.compile(r"tab: (\d+) sources \((\d+) public"),
     ("registered", "public_total"),
     "注册源总数/公开源总数(截图 alt;2026-11-03 修订:Sources 页显示的是注册口径——"
     "公开 + eval_excluded 蜜罐,与 §首启 53-of-60 公开口径并存,ADR 0018 修订;"
     "括号内公开数=#1075 修批 P1-1,旧 bumpManualImageAlt 覆盖面)"),
    ("doc/MANUAL.md", re.compile(r"The (\d+) shipped sources"), ("public_total",),
     "公开源总数"),
    ("doc/MANUAL.md", re.compile(r"The ([a-z]+) keyed feeds"), ("keyed",),
     "带钥源数(数词)"),
    # MANUAL.zh-CN.md
    ("doc/MANUAL.zh-CN.md", re.compile(r"（(\d+) 个源中的 (\d+) 个）"),
     ("public_total", "keyless_public"), "公开源总数/免钥公开源数"),
    ("doc/MANUAL.zh-CN.md", re.compile(r"([0-9一二三四五六七八九十]+)\s*个?\s*key\s*源"),
     ("keyed",), "带钥源数(数词)"),
    ("doc/MANUAL.zh-CN.md", re.compile(r"共 (\d+) 个 key[:：]"), ("key_envs",),
     "密钥变量数"),
    ("doc/MANUAL.zh-CN.md", re.compile(r"([0-9一二三四五六七八九十]+)\s*个源密钥"),
     ("key_envs",), "密钥变量数(数词,评审 P2-1)"),
    ("doc/MANUAL.zh-CN.md", re.compile(r"tab[:：](\d+) 源（(\d+) 公开"),
     ("registered", "public_total"),
     "注册源总数/公开源总数(截图 alt;2026-11-03 口径同英文版修订;"
     "括号内公开数=#1075 修批 P1-1)"),
    ("doc/MANUAL.zh-CN.md", re.compile(r"自带的 (\d+) 个源"), ("public_total",),
     "公开源总数"),
    # MANUAL 证据句(#1450 P1-1 名单句入闸;#2013 起数字槽由登记表派生钉住:
    # 带行源 22 = evidence_index。「无 IP 行家数」腿与本句「四家带 IP 行」名单
    # 暂不钉:登记表派生 ip_rows 非 False 的是 8 家(另含 threatfox / urlhaus /
    # tweetfeed / ransomware_live 四个带钥双面源)而非手册写的 4 家/十八家——
    # 文档↔登记表冲突(#1450 漏了四个带钥双面源),改句动名单语义超出本票授权
    # 面「MANUAL 仅数字不一致」,冲突另开票待所有者裁决后再补腿。
    ("doc/MANUAL.md", re.compile(r"dnsbunker_cti — ([a-z-]+) in total"),
     ("evidence_index",), "带行源总数(数词,#2013)"),
    ("doc/MANUAL.md", re.compile(r"The ([a-z-]+) sources with an evidence index"),
     ("evidence_index",), "带证据索引源数(数词,#2013)"),
    ("doc/MANUAL.zh-CN.md", re.compile(r"dnsbunker_cti ([0-9一二三四五六七八九十]+)个"),
     ("evidence_index",), "带行源总数(#2013)"),
    ("doc/MANUAL.zh-CN.md", re.compile(r"([0-9一二三四五六七八九十]+)个带证据索引的源"),
     ("evidence_index",), "带证据索引源数(#2013)"),
    # CONTEXT.md(词汇表「token 源」条的活计数)
    ("doc/CONTEXT.md", re.compile(r"共 (\d+) key (\d+) 行"),
     ("key_envs", "keyed"), "密钥变量数/带钥源数"),
    # GLOSSARY.md(源底座条的活计数,登记总数口径=含私有源,评审 P2-2)
    ("doc/GLOSSARY.md", re.compile(r"全部 (\d+) 个源"), ("registered",),
     "登记源总数"),
    # GLOSSARY 基础设施过滤条读数(#2013:四个数由 derive_infra_filter 派生钉住,
    # 词条不再手抄沿革链)
    ("doc/GLOSSARY.md", re.compile(r"类体显式 False (\d+) / True (\d+)"),
     ("infra_class_false", "infra_class_true"), "基础设施过滤类体 False/True(#2013)"),
    ("doc/GLOSSARY.md", re.compile(r"声明 YAML 顶层 False (\d+) / True (\d+)"),
     ("infra_decl_false", "infra_decl_true"), "基础设施过滤声明 YAML False/True(#2013)"),
    # 子目录文档(fname=仓根相对路径;check_doc 按 rel 匹配,评审 P2 激活钉同读真档)
    ("assets/social-preview.svg", re.compile(r"(\d+) sources, one verdict"),
     ("public_total",), "公开源总数(social preview 图字,#451)"),
    # README 管线图 2026-12-08(#972)由 Mermaid 换成静态 SVG:原钉在 Mermaid 标签
    # 「keyless auto + 7 keyed」上的两条腿(评审 P2-1)改指图文件,免钥数一并钉上。
    # 图是 scripts/render_readme_diagrams.mjs 的生成物:SPEC 里把数写错,--check 照过,这里红。
    ("assets/diagrams/pipeline.svg", re.compile(r"(\d+) keyless, (\d+) keyed"),
     ("keyless_public", "keyed"), "免钥公开源数/带钥源数(README 管线图,#972)"),
    ("assets/diagrams/pipeline.zh-CN.svg", re.compile(r"(\d+) 个免密钥，(\d+) 个要密钥"),
     ("keyless_public", "keyed"), "免钥公开源数/带钥源数(README 管线图,#972)"),
    # docs/CODEMAP.md 头句(#2181 #20,#2150 堆二):文档仓现值文档的源数字并入
    # 机器写集(--fix 改写;通扫层本来就穿透扫它,数字漂了两种红都有)。头数用
    # public_total——「聚合…公开情报源」指后端实际加载的公开源,不是登记总数。
    ("docs/CODEMAP.md",
     re.compile(r"聚合 \*\*(\d+) 个公开情报源\*\*\(免钥 (\d+) / 带钥 (\d+)"),
     ("public_total", "keyless_public", "keyed"),
     "公开源总数/免钥/带钥(CODEMAP 一句话架构头句,#2181)"),
    ("docs/CODEMAP.md", re.compile(r"密钥变量 (\d+)"), ("key_envs",),
     "密钥变量数(CODEMAP 一句话架构头句,#2181)"),
)


def _derived(counts: dict, key: str) -> int:
    """期望键 → 派生值(名单键取长度,其余直取)。"""
    return (len(counts[key]) if key in ("key_envs", "registered",
                                        "evidence_index", "evidence_index_ip_rows")
            else counts[key])


def _render_number(orig: str, actual: int) -> str | None:
    """--fix 改写:捕获组原文 → 派生值的同形态写回。阿拉伯数字照写;数词
    (英/中)在 1–99 范围内写回同语言数词(大小写保留,#2013 起手册出现
    两位数词 "twenty-two"/"二十二"),超出范围或认不得 → None(不动,
    留给报告红,不造假改写)。"""
    if orig.isdigit():
        return str(actual)
    low = orig.lower()
    if low in _WORD_NUM_EN or re.fullmatch(r"[a-z]+-[a-z]+", low):
        w = _en_num_word(actual)
        if w is not None:
            return w.capitalize() if orig[0].isupper() else w
        return None
    if orig in _WORD_NUM_ZH or "十" in orig:
        return _zh_num_word(actual)
    return None


def fix_doc(path: Path, counts: dict, rel: str) -> list[str]:
    """--fix 改写(#1075 步骤 3):对 rel 的逐句数字腿,把捕获组数字改写为
    登记表派生值。与 check_doc 走同一张 _CHECKS;替换只动数字那几个字符
    (按 m.start(g)/m.end(g) 切片,不重建整行),同组从右往左替换免得偏移漂。
    名单腿(expects 里的 None 组)与带钥源表/行内名单不改写 —— 名单是语义
    内容,机器只核不造(「只量不改」同源表层口径),留 [人手] 报告。
    生成物 assets/diagrams/*.svg 也不改写(#1075 修批 P2-1):位数一变,手改出来的
    排版和生成器的不一致——腿留着只做核对(不一致=复检红),改数走
    scripts/render_readme_diagrams.mjs 重出。
    返回改动说明列表(rel:行号: 腿说明: 旧→新);不改文件时返回空表。"""
    changes: list[str] = []
    # 读写都 newline=""(修批2:CRLF 文档改一处数字,其余行的 \r\n 原样保留;
    # 修批 P2-2 的 read_text 会先把 \r\n 翻成 \n,写回整份变 LF——只在字节面改数)
    with open(path, encoding="utf-8", newline="") as f:
        lines = f.read().split("\n")
    touched = False
    for fname, pattern, expects, what in _CHECKS:
        if fname != rel:
            continue
        if fname.startswith("assets/diagrams/"):
            continue   # 生成物只核不改(修批 P2-1;核对在 check_doc 与收尾复检)
        for i, ln in enumerate(lines):
            m = pattern.search(ln)
            if not m:
                continue
            reps: list[tuple[int, int, str, str]] = []
            for g in range(1, len(m.groups()) + 1):
                key = expects[g - 1]
                if key is None:
                    continue   # 名单组:机器不改,报告层 [人手]
                if key not in counts:
                    continue   # augment 降级路径缺键,该腿本轮不改写(#2013)
                new = _render_number(m.group(g), _derived(counts, key))
                if new is not None and new != m.group(g):
                    reps.append((m.start(g), m.end(g), m.group(g), new))
            if not reps:
                continue
            for start, end, old, new in sorted(reps, reverse=True):
                ln = ln[:start] + new + ln[end:]
            lines[i] = ln
            touched = True
            changes.append(f"{rel}:{i + 1}: {what}: "
                           + ", ".join(f"{o}→{n}" for _s, _e, o, n in sorted(reps)))
    if touched:
        # split("\n")↔join("\n") 逐字符还原(修批2:newline="" 读进来的 \r\n 随行尾 \r 原样写回)
        with open(path, "w", encoding="utf-8", newline="") as f:
            f.write("\n".join(lines))
    return changes


def check_doc(path: Path, counts: dict, rel: str | None = None) -> list[str]:
    """单文档比对;返回错误串列表(file:line 前缀)。rel=仓根相对路径,供
    子目录文档的按路径比对腿(fname 存「/」时只按 rel 匹配,不按文件名——
    免得根级同名文档(README.md)误吃子目录腿或缺腿;缺省按文件名,兼容根级
    旧腿与只传两参的旧调用面)。"""
    errors: list[str] = []
    rel = rel or path.name
    lines = path.read_text(encoding="utf-8").splitlines()
    for fname, pattern, expects, what in _CHECKS:
        if fname != rel:
            continue
        # 期望键缺席 = 该腿本轮派生不出来(augment 降级路径,#2013),整条跳过
        # 而非 KeyError 炸报告——旧腿的键永远在,只有 infra 四数可能缺席
        if any(k is not None and k not in counts for k in expects):
            continue
        for i, ln in enumerate(lines, 1):
            m = pattern.search(ln)
            if not m:
                continue
            for g in range(1, len(m.groups()) + 1):
                key = expects[g - 1]
                if key is None:
                    continue   # 名单组(keyed name list),后面单独核
                actual = _derived(counts, key)
                got = _num(m.group(g))
                if got is None:
                    errors.append(f"{rel}:{i}: {what}: 数词「{m.group(g)}」无法解析")
                elif got != actual:
                    errors.append(
                        f"{rel}:{i}: {what}: 登记表派生 {actual},文档写 {got}"
                        f" —— 原句: {ln.strip()}")
        # 带钥源名集(README 双语的密钥源表 + zh 行内名单)。只认仓根那两份
        # README(rel 全等):子目录里将来再有同名 README 也不误吃这两条腿。
        if rel == "README.md":
            errors += _keyed_table_errors(
                lines, re.compile(r"All but (\d+) feeds need zero API keys"),
                counts, rel)
        if rel == "README.zh-CN.md":
            errors += _keyed_table_errors(
                lines, re.compile(r"想开 (\d+) 个密钥源"), counts, rel)
            m = re.search(r"想开 (\d+) 个密钥源（([^，）]+)，", "\n".join(lines))
            if m:
                names = {n.strip() for n in m.group(2).split("/") if n.strip()}
                if names != set(counts["keyed_names"]):
                    errors.append(
                        f"{rel}: 行内带钥源名单不符(期望 {counts['keyed_names']},"
                        f"文档 {sorted(names)})")
    # 手册「…自己也有 IP 行 / also carry IP rows」四家名单比对暂不钉(#2013):
    # 登记表派生带 IP 行的是 8 家(另含 threatfox / urlhaus / tweetfeed /
    # ransomware_live 四个带钥双面源)而非手册写的 4 家——文档↔登记表冲突
    # (#1450 漏了四个带钥双面源),改句动名单语义超出本票授权面,另开票裁决。
    return errors


# ── 源表层(2026-11-26 收尾)──两份手册附录的源表名单对登记表 ──
# 范围 = 二级标题起到下一个二级标题止,中间分几个三级小节都收;三反引号围栏里的行不算表。
# 表头只认「Source / 源」:这一节里的表必须都是源表,别的表(图例之类)挪到节外。
SOURCE_TABLE_SECTIONS = (
    ("doc/MANUAL.md", "## Appendix: Data sources and acknowledgements"),
    ("doc/MANUAL.zh-CN.md", "## 附录:数据源清单与致谢"),
)
_TABLE_HEAD_FIRST_CELL = {"Source", "源"}
# 源名形状:登记表本身不校验名字(_discover_sources 只认有 name+fields),这个形状是加源
# 流程钉的(ops/agent-v2/add-lift.mjs 的 SOURCE_SHAPE);2026-11-26 的 71 个登记名都符合。
# 登记表将来收了别的形状的名字,这里会先红——届时两边一起放宽。
_SOURCE_NAME_RE = re.compile(r"[a-z0-9_]{1,32}")
_FENCE_RE = re.compile(r"^\s*```")


def source_table_names(lines: list[str], heading: str) -> list[tuple[int, str]]:
    """二级标题 heading 到下一个二级标题之间,全部源表数据行的 (行号, 首格源名)。
    行首缩进几个空格的表行照收;三反引号围栏里的行跳过。聚合源行尾的 `*` 记号与
    反引号不算名字。标题找不到、表头不认识、首格为空或不像源名都抛 ValueError——
    这一层不做「宁少算退出」:名单比对一旦静默退出,缺行就再也看不见。"""
    start = next((i for i, ln in enumerate(lines) if ln.strip() == heading), None)
    if start is None:
        raise ValueError(
            f"找不到二级标题「{heading}」——标题改写后要同步改 SOURCE_TABLE_SECTIONS")
    rows: list[tuple[int, str]] = []
    in_table = False
    in_fence = False
    for i in range(start + 1, len(lines)):
        ln = lines[i]
        if _FENCE_RE.match(ln):
            in_fence = not in_fence
            in_table = False
            continue
        if in_fence:
            continue
        stripped = ln.strip()
        if not stripped:
            in_table = False   # 空行 = 上一张表结束
            continue
        if ln.startswith("## "):
            break
        if not stripped.startswith("|"):
            in_table = False   # 正文 = 上一张表结束
            continue
        cells = [c.strip() for c in stripped.strip("|").split("|")]
        first = cells[0] if cells else ""
        if not in_table:
            if first not in _TABLE_HEAD_FIRST_CELL:
                raise ValueError(
                    f"第 {i + 1} 行所在的表表头不是「Source / 源」(读到「{first}」)"
                    "——源表层的表必须都是源表")
            in_table = True
            continue
        if first and set(first) <= {"-", ":"}:
            continue   # 表头下的分隔行(空首格不走这里:下面按源名形状报错)
        name = first.strip().strip("`*").strip()
        if not _SOURCE_NAME_RE.fullmatch(name):
            raise ValueError(
                f"第 {i + 1} 行首格「{first}」不是源名形状([a-z0-9_]{{1,32}};"
                "登记表不校验名字形状,本层只认这一种)")
        rows.append((i + 1, name))
    return rows


def check_source_tables(root: Path, counts: dict) -> list[str]:
    """两份手册附录的源表名单对公开源集合(登记 − eval_excluded;名单取 derive_counts 的
    public_names,口径只写一处);返回错误串列表。缺、多、重复各报一条,「多」带行号
    (表里多出来的名字要去那一行改)。手册缺失或读不了也在这里报,不往上抛——
    抛出去 main() 的 RED 清单就打不出来。"""
    errors: list[str] = []
    public = set(counts["public_names"])
    for rel, heading in SOURCE_TABLE_SECTIONS:
        try:
            rows = source_table_names(
                (root / rel).read_text(encoding="utf-8").splitlines(), heading)
        except (ValueError, OSError) as e:
            errors.append(f"{rel}: 源表层退出比对失败——{e}")
            continue
        seen: set[str] = set()
        dup: set[str] = set()
        for _lineno, name in rows:
            if name in seen:
                dup.add(name)
            seen.add(name)
        if dup:
            errors.append(f"{rel}: 源表里重复出现的源 {sorted(dup)}")
        miss = sorted(public - seen)
        extra = sorted(f"{name}(第 {lineno} 行)" for lineno, name in rows
                       if name not in public)
        if miss or extra:
            errors.append(
                f"{rel}: 源表名单与登记表不符——缺 {miss or '无'} / 多 {extra or '无'}"
                f"(公开源 {len(public)},源表 {len(seen)} 个)")
    return errors


# ── 通扫层(#457)──逐句腿之上的第二层:全部受管文本文件里的源数字面量 ──

# 收刮后缀(文本面);.json 天然受下面 2MB 单文件帽约束:
SCAN_SUFFIXES = frozenset({".md", ".py", ".sh", ".mjs", ".js", ".cjs", ".ts",
                           ".tsx", ".svg", ".conf", ".yml", ".yaml", ".toml",
                           ".txt", ".json"})
SCAN_MAX_BYTES = 2 * 1024 * 1024   # 单文件超过 2MB 跳过并计数(不读大产物)
# 目录排除(名字,任意深度)——逐项原因:
SCAN_EXCLUDE_DIRS = frozenset({
    ".git",             # git 元数据
    "node_modules",     # 第三方依赖安装面
    ".worktrees",       # 并行工作树(其他分支的检出副本)
    "dev",              # 本地 eval 输入/输出(gitignore 兜底,非受管)
    ".full-gate-data",   # 本地全量门过程数据(untracked,门自己的中间产物;#1807)
    ".venv",             # 本地虚拟环境(第三方库代码)
    "__pycache__",      # 字节码缓存
    ".playwright-mcp",   # 本地浏览器会话快照(gitignore 兜底)
    ".pytest_cache",     # pytest 缓存(实测其自带 README.md 会被当文本收进来)
    ".ruff_cache",       # ruff linter 缓存(生成物,版本号文件会变形状)
    "dist",             # 构建产物(.gitignore dist/);本地 build 后 frontend/dist 在;#1225 起 CI
                          # 跑本门的 backend job 不再下载 dist(contrast job 下载但它不跑本门)——第三方
                          # 打包结果不是本仓文档，依赖升级后 bundle 里的字面量不该让本门红
})
# 路径排除(仓根相对,精确匹配)——逐项原因:
SCAN_EXCLUDE_PATHS = frozenset({
    "backend/data",   # LMDB 数据存储(生产数据)
    "docs",           # 嵌套私有仓(自己的 git:历史/评审/规格笔记,非本仓受管面);
                      # 两份现值文档经 SCAN_DOC_REPO_INCLUDE 白名单穿透(#1418),见下
    # 以下五项是本地件(.gitignore 兜底 / 文件放置规范「默认不入库」):只在本机出现,CI 没有;
    # 不排除的话本机 pytest scripts 会因草稿变红而 CI 是绿。按仓根相对路径精确排除,
    # 不按目录名——免得别处同名的受管目录被连带跳过。
    "reports",         # 交付报告草稿(.gitignore /reports/;正式件进嵌套 docs 仓)
    "notes",           # 研究笔记草稿(.gitignore /notes/;正式件进嵌套 docs 仓)
    ".superpowers",    # 设计草稿(.gitignore)
    "misp-docker",     # 本地集成环境检出(.gitignore)
    "assets/verification",  # 验收截屏与截屏脚本(文件放置规范:默认不入库,报告引用时再入)
})
SCAN_EVAL_DIR_PREFIX = ".eval-"   # eval 数据卷映射目录(.eval-prod-data / .eval-gate-mirror)

# 嵌套文档仓穿透白名单(#1418,2026-12-19):docs/ 整目录排除是对的(上千份历史
# 报告/评审/规格笔记,数字随当时纪元冻结、永不回改),但这两份是现值文档——
# docs/CODEMAP.md 的源数自述「照主仓 check_source_counts.py 现跑输出手工对盘」,
# 人工对盘会忘(docs 曾写 80、真树已 81 的判例),tech-debt-index 是挂账索引,
# 同属漂移面;显式列路径穿透,只这两份,docs 其余照旧排除。docs 是嵌套仓,
# CI 检出里没有它:扫描面按「存在才扫」处理,缺档不红。
SCAN_DOC_REPO_INCLUDE = ("docs/CODEMAP.md", "docs/tech-debt-index.md")

# 无后缀文件只收 shebang 开头的脚本(integrations/wazuh/custom-ipradar 判例:
# #451 漏网过的集成脚本头注,无扩展名但受管且写源数)。

# 文件级例外:整档跳过。例外之外出现新的字面量即红;卫生闸(exception_table_problems)
# 钉死每条必须带原因、不许「待查」。
SCAN_FILE_EXCEPTIONS: dict[str, str] = {
    "doc/CHANGELOG.md":
        "历史记录:条目数字随当时纪元冻结、永不回改(2026-11-26 通扫实测 20 余处历史口径,"
        "每条新记录还会再写当时的数)。",
    "scripts/check_source_counts.py":
        "本闸自身:注释引用旧错句(「29 fused public feeds」「fuses 29 public feeds」)作判例样例。",
    "scripts/test_check_source_counts.py":
        "本闸测试:夹具引用旧错句与改坏句式(「the 6 keyed sources (they share 4 keys」)。",
    "ops/agent-v2/tests/add-lift.test.mjs":
        "ops 加源模板测试:重冻钉样例串(split/rrsi 断言里的 63/64,#1075 步骤 6 起"
        "五个 bump* 改数函数已退役)与 --fix 夹具测试的假源计数,数字任意,非源数宣称。",
    "scripts/test_render_readme_diagrams.mjs":
        "#1075 步骤 4 单测:--counts 假派生数(99/91)的占位符替换断言样例,"
        "验的是替换机制不是源数宣称,非登记表口径。",
}

# 说法级例外:该文件内匹配段从行里剔掉再扫(该说法放行,同行其余字面量照红)。
SCAN_PHRASE_EXCEPTIONS: dict[str, tuple[tuple[str, str], ...]] = {
    # (#1045 评审 P2-1)曾有 scripts/contrast_scan.py 的「N 个情报源举报」例外;
    # 自检串改成从夹具取数(f"{OBS_HASH['reporting_source_count']} 个情报源举报")
    # 后源码里不再有阿拉伯数字字面量命中,例外已删,免得它悄悄放过以后新写的句子。
    "doc/GLOSSARY.md": (
        (r"≥2 个源被它包含比例",
         "eval「疑似共同上游」算法定义(≥2 是包含比例阈值),非源总数。"),
    ),
    "backend/ipdb/_eval/model.py": (
        (r"2 sources ~fully contained",
         "fountain_suspect 字段注释里的算法阈值(疑似共同上游 ≥2 源),非源总数。"),
    ),
    "frontend/src/pages/__tests__/SourcesPage.test.tsx": (
        (r"getByText\(/2 sources/\)",
         "前端单测迷你注册表 fixture(2 源 mock)的 UI 文案断言,非登记表口径。"),
    ),
    "ops/agent-v2/bench/add-domain/SKILL.md": (
        (r"43 个源接入题",
         "加源基准冻结宇宙口径(43 钉死在冻结件 universe.jsonl),非登记表现值。"),
    ),
    "backend/ipdb/_eval/config.py": (
        (r"5 个源\(gorkemgun_sgb_blocklist n=11",
         "eval #544 裁决(2026-11-28)注释里的历史实测口径:当时 n∈[10,20) 的 5 个 mover 源"
         "逐个点名,数字随当时纪元冻结,不随登记表漂移;源名单变了此句照改,失活钉会红逼更新。"),
    ),
    "scripts/positive_anchors/build_candidates.py": (
        (r"1–5 个源",
         "positive_anchors 文档字符串里的历史实测口径(2026-11-29 两种口径实测:"
         "段级源逐 IP 归属漏掉只被段覆盖的指控,实测差 1–5 个源),数字随当时实测冻结,非登记表现值。"),
    ),
    "scripts/test_sync_github_about.py": (
        (r"\d+ public intel sources",
         "GitHub About 同步测试(#1378)的夹具字面量:DESC 里的 79 是夹具现值、"
         "80 是 rewrite 注入值,测的是 sync_github_about.rewrite 的换数机制,"
         "非登记表口径宣称;真值口径由本闸 --json 读数供给。"),
    ),
    "doc/MANUAL.zh-CN.md": (
        (r"21 家各一份订阅文件",
         "手册附录 vps_geofeeds 源表行(2026-12-07 前在 README.zh-CN.md 源表):"
         "「N 家各一份订阅文件」两表共用——此处 21 是 VPS 商家数(vps_geofeeds._FEEDS),"
         "不是云出版商数(cloud_ranges._FEEDS 的 8);出版商腿只管 8 那处(#883 修批)。"
         "VPS 家数变更时此句照改,失活钉会红逼更新本条。"),
    ),
}

# (?<!\d-):挡住「日期-连字复合词」——「2026-10-17 sources-redesign」不被读成「17 sources」
# (本仓按日期给事件命名是常态;副作用是「60-70 sources」的尾数不再当精确数查,这更对)。
# 两条都不分大小写(「70 Sources」同样算)。
BROAD_EN = re.compile(
    r"(?<![\w.])(?<!\d-)(?<!#)(\d+)\s+(?:(?:public|fused|fuses|keyed|keyless|registered|shipped)\s+)*"
    r"(?:(?:intel|data)\s+)?(?:sources|feeds)\b",
    re.IGNORECASE)
# 名词修饰槽(intel / data,#1418,2026-12-19):判例 = GitHub About 文案
# 「79 public intel sources」——旧正则形容词槽后直跳 sources/feeds,intel 卡在中间
# 整句零命中 = 静默脱靶(宁少算不许脱靶面静默,同 #1410 中文「纯本地」判例);
# scripts/test_sync_github_about.py 的夹具字面量按说法级例外放行(测的是换数机制,
# 非登记表口径)。中文侧「情报/数据」本就有槽(BROAD_ZH),这里是补齐英文侧。
# (?<!#)两条都有(#1336,2026-12-18):票号 / PR 号紧跟数词不算源数——
# 「#1062 sources」(5423b58a5 案底)被旧正则当文档源数红,实现者被迫改成
# 「工单 1062 给源列表排序」;修门本身,票号照写。
# 后顾只挡 ASCII 词字符/点/数词/「第」(#883 修批 P1-1,存量 S-7 同病一并改):Python
# str 模式的 \w 是 Unicode 词字符(汉字算 \w),旧 (?<![\w.]) 把「共72个源」这类
# 汉字直贴数词的整句挡掉 = 命中失败 = 静默脱靶(「宁少算」不许脱靶面静默)。
BROAD_ZH = re.compile(
    r"(?<![0-9A-Za-z_.一二三四五六七八九十第])(?<!#)(\d+)\s*个\s*(?:公开\s*|纯本地\s*)?(?:情报\s*)?(?:密钥\s*|key\s*|数据\s*)?源",
    re.IGNORECASE)   # N 个源 / N 个公开情报源 / N 个纯本地情报源 / N 个密钥源 / N 个 key 源 / N 个数据源
    # 「纯本地」一档(#1410,2026-12-19):盘点件 survey-docs-repo.md §4.1 发现的句式盲区
    # ——「N 个纯本地情报源」旧正则零命中 = 该句一直静默脱靶(宁少算不许脱靶面静默,
    # 同 #883 修批 P1-1 判例)。docs/CODEMAP.md 在嵌套文档仓、被 SCAN_EXCLUDE_PATHS 整目录
    # 排除,本次只补主仓受管面的句式(#1418 起 docs/CODEMAP.md 与 docs/tech-debt-index.md
    # 经 SCAN_DOC_REPO_INCLUDE 穿透入扫描面,见上);英文侧缺口另见 #1418。
# 近似数前缀(~ / 约 / approximately 直贴数字)不算命中:
APPROX_PREFIX = re.compile(r"(?:~|约|approximately)\s*$")


# ── 出版商数腿(#883,2026-12-05)── cloud_ranges._FEEDS 派生的「云出版商数」
# 对 README*/MANUAL*/CONTEXT*。四类措辞:判例里仍带数字的措辞已覆盖
# (「eight cloud publishers'」「eight publisher feeds」「八家云厂商」「八家各一份
# 订阅文件(feed)」= MANUAL.zh-CN.md 附录 vps_geofeeds 行,修批 P1-2;单复数 publishers/providers
# 都收;MANUAL 双语 :142 自 #878 起只列家名不写数,不在本腿比对面),近似数前缀
# 照通扫层口径放行,例外机制照通扫层(文件级整档跳过、说法级剔段)——同一张
# 例外表,不另立一套。中文正则后顾只挡 ASCII 词字符/点/数词/「第」(修批 P1-1):
# 旧 (?<![\w.]) 因 \w 含汉字,「内置八家云厂商」这类句中位置整句脱靶。
PUBLISHER_DOC_FILES = (
    "README.md",
    "README.zh-CN.md",
    "doc/MANUAL.md",
    "doc/MANUAL.zh-CN.md",
    "doc/CONTEXT.md",
)
PUBLISHER_PATTERNS = (
    re.compile(r"(?<![\w.])([A-Za-z]+|\d+)\s+cloud\s+(?:publishers?|providers?)\b",
               re.IGNORECASE),
    re.compile(r"(?<![\w.])([A-Za-z]+|\d+)\s+publisher\s+feeds\b", re.IGNORECASE),
    re.compile(r"(?<![0-9A-Za-z_.一二三四五六七八九十第])([0-9一二三四五六七八九十]+)\s*家\s*云\s*厂商"),
    re.compile(r"(?<![0-9A-Za-z_.一二三四五六七八九十第])([0-9一二三四五六七八九十]+)\s*家\s*各\s*一?\s*份"),
)


def derive_cloud_publishers(sources_dir: Path = SOURCES_DIR) -> int:
    """从 cloud_ranges._FEEDS 静态派生云出版商数(出版商措辞的唯一事实源;与
    derive_counts 同一条 ast 静态解析路、不导入 ipdb、不手写 8——加出版商改表
    即改派生)。_FEEDS 条目含函数引用(fetch/parse),不是字面量,所以不能
    literal_eval:按结构数顶层元组元素,每条首格必须是 provider 名字符串常量。
    fail-loud(#883 修批 S-1):_FEEDS 只认模块体第一处绑定,见到第二处(_FEEDS +=
    或二次赋值)即 raise——否则会被静默漏算;provider 名重复即 raise——重名时
    len(_FEEDS) 是 feed 数不是出版商数。"""
    path = sources_dir / "cloud_ranges.py"
    tree = ast.parse(path.read_text(encoding="utf-8"))
    count: int | None = None
    for node in tree.body:
        tgt = None
        aug = False
        if isinstance(node, ast.Assign):
            tgt = node.targets[0]
        elif isinstance(node, ast.AnnAssign):
            tgt = node.target
        elif isinstance(node, ast.AugAssign):   # _FEEDS += …(修批 S-1 用例的形状)
            tgt = node.target
            aug = True
        if not (isinstance(tgt, ast.Name) and tgt.id == "_FEEDS"):
            continue
        if aug:
            raise ValueError(
                f"{path.name}: _FEEDS 增量赋值(_FEEDS += …会被本闸静默漏算,"
                "改表形态要同步改本闸)")
        if count is not None:
            raise ValueError(
                f"{path.name}: _FEEDS 第二处绑定(_FEEDS 二次赋值会被本闸"
                "静默漏算,改表形态要同步改本闸)")
        if not isinstance(node.value, ast.Tuple) or not node.value.elts:
            raise ValueError(f"{path.name}: _FEEDS 不是非空元组(表改形态要同步改本闸)")
        names: list[str] = []
        for elt in node.value.elts:
            first = elt.elts[0] if isinstance(elt, ast.Tuple) and elt.elts else None
            if not (isinstance(first, ast.Constant)
                    and isinstance(first.value, str) and first.value):
                raise ValueError(
                    f"{path.name}: _FEEDS 条目首格必须是 provider 名字符串常量"
                    "(派生按首格计数,读不出名字即 fail-loud)")
            names.append(first.value)
        if len(set(names)) != len(names):
            raise ValueError(
                f"{path.name}: _FEEDS provider 名重复({names})——重名时"
                "len(_FEEDS) 是 feed 数不是出版商数")
        count = len(node.value.elts)
    if count is None:
        raise ValueError(f"{path.name}: 未找到 _FEEDS 元组赋值(表改名要同步改本闸)")
    return count


# ── 声明源 --fix 补行腿(#1796)──仓内声明缺手册附录行就补 ──
# 节映射与行格式照 ops/agent-v2/add-lift.mjs 的 MANUAL_SOURCE_SECTION_OF /
# MANUAL_SOURCE_ZH_SECTION_OF / insertSourceRow(同款交互,不是自创);
# other 类在现有手册里没有对应节,不自造,报红留给人手。
DECL_MANUAL_SECTION_OF = {
    "threat": ("Threat Reputation", "威胁信誉"),
    "geo_asn": ("Geo & ASN", "地理与 ASN"),
    "asset": ("Network Assets", "网络资产"),
}
# 格式文字:声明有 description 就用它;没有就按 parser 给固定文案
# (英文表/中文表;同 add-lift 轮 dossier 缺失时的兜底口径)。
_DECL_FORMAT_TEXT = {
    "ip_list": ("plain IP/CIDR list", "纯 IP/CIDR 名单"),
    "csv": ("CSV", "CSV"),
}


def insert_source_row(text: str, section_title: str, row: str) -> str:
    """python 移植 ops/agent-v2/add-lift.mjs 的 insertSourceRow(同语义):
    在 ### <section_title> 节的表尾插一行;节内已有同名首格行 = 原样返回
    (幂等,#1075 修批 P1-2 同律);节缺席或节内无表格行 → 抛错(不自造节)。"""
    lines = text.split("\n")
    h = next((i for i, ln in enumerate(lines)
              if ln.strip() == f"### {section_title}"), None)
    if h is None:
        raise ValueError(f"源表节缺席:### {section_title}")
    stem = row.split("|")[1].strip() if row.count("|") >= 2 else ""
    last = -1
    for i in range(h + 1, len(lines)):
        ln = lines[i]
        if ln.startswith("###"):
            break
        if ln.startswith("|"):
            cells = ln.split("|")
            # 首格同名判定剥 `` `*` `` 之类尾注(#1798 T2 批 1:存量源迁声明
            # 后,手册行还带着 python 时代的脚注星号;首格写成 `` `名` `*` ``
            # 形时取第一个反引号段里的裸名(评审 P2-9:split("`")[0] 对
            # 开头就是反引号的首格取到空串),无反引号按裸名比对)才幂等;
            # stem(待插行的源名)恒为裸名,不另处理
            raw = cells[1].strip() if len(cells) > 1 else ""
            m = re.match(r"`([^`]+)`", raw)
            cell = m.group(1).strip() if m else raw.split("`")[0].strip()
            if stem and cell == stem:
                return text   # 已在节内 = 不重复插(幂等)
            last = i
    if last < 0:
        raise ValueError(f"源表节 ### {section_title} 无表格行")
    lines.insert(last + 1, row)
    return "\n".join(lines)


def _decl_manual_row(name: str, doc: dict, lang: str) -> str:
    """声明 → 手册源表行:add-lift 的 `| <stem> | [<dossier.name>](<dossier.url>)
    | <format> | |` 同款。lang = "en"/"zh":parser 兜底文案分表取
    _DECL_FORMAT_TEXT 的对应值(评审 P1-1:中文手册不得写英文兜底);
    有 description 时两表同文案(同 add-lift:两表行同形)。attribution 缺
    name/url、格式文字无来源、源名不合形状(评审 P2-5:_SOURCE_NAME_RE,
    收尾复检红之前先拒)→ 抛错(无证据即无话,不造署名)。description 里
    的 `|` 转义免得撑破表格列,超 90 字符截断(同 add-lift 的 clip 口径)。"""
    if not _SOURCE_NAME_RE.fullmatch(name):
        raise ValueError(
            f"声明源 {name}: 源名不合形状([a-z0-9_]{{1,32}}),补不了手册行")
    attribution = doc.get("attribution")
    if not (isinstance(attribution, dict)
            and isinstance(attribution.get("name"), str) and attribution["name"]
            and isinstance(attribution.get("url"), str) and attribution["url"]):
        raise ValueError(
            f"声明源 {name}: attribution 缺非空 name/url,补不了手册署名列")
    desc = doc.get("description")
    parser = doc.get("parser")
    if not (isinstance(desc, str) and desc) and doc.get("key_types"):
        # #1859 票 A:带键声明不是「纯 IP/CIDR 名单」,格式列兜底文案会
        # 写错——留给人手。
        raise ValueError(
            f"声明源 {name}: 带键声明无 description,格式列留给人手")
    if isinstance(desc, str) and desc:
        # 换行压空格(#1819:YAML | 块的 description 直接写会一行变两行);
        # 转义在截断之前(#1796 口径),截断后去掉行尾孤立反斜杠(#1819:
        # 边界落在 \| 中间时行尾留半个转义)。
        fmt = desc.strip().replace("\r\n", " ").replace("\n", " ").replace("\r", " ")
        fmt = fmt.replace("|", "\\|")[:90]
        if fmt.endswith("\\") and not fmt.endswith("\\\\"):
            fmt = fmt[:-1]
    elif parser in _DECL_FORMAT_TEXT and lang in ("en", "zh"):
        fmt = _DECL_FORMAT_TEXT[parser][0 if lang == "en" else 1]
    else:
        raise ValueError(
            f"声明源 {name}: 无 description 且 parser={parser!r} 无固定文案,"
            "补不了格式列")
    # 署名两格的 | 与 ] 同样转义(#1819),不撑破表格列/链接括号
    att_name = attribution["name"].replace("|", "\\|").replace("]", "\\]")
    att_url = attribution["url"].replace("|", "\\|").replace("]", "\\]")
    return f"| {name} | [{att_name}]({att_url}) | {fmt} | |"


def fix_declared_manual_rows(root: Path,
                             decls: dict[str, dict]) -> tuple[list[str], list[str]]:
    """--fix 声明源补行腿(#1796):对每份仓内声明(都是公开源),category 对应
    小节在 doc/MANUAL.md 与 doc/MANUAL.zh-CN.md 缺该源名的行就各补一行(表尾)。
    返回 (改动说明, 人手待办)。other 类无对应节 → 只报人手,不自造节。"""
    fixed: list[str] = []
    manual: list[str] = []
    for name in sorted(decls):
        doc = decls[name]
        cat = doc.get("category")
        if cat not in DECL_MANUAL_SECTION_OF:
            manual.append(
                f"声明源 {name}: category={cat!r} 在两份手册里没有对应小节,"
                "补行留给人手(不自造节)")
            continue
        try:
            row_en = _decl_manual_row(name, doc, "en")
            row_zh = _decl_manual_row(name, doc, "zh")
        except ValueError as e:
            manual.append(str(e))
            continue
        en_title, zh_title = DECL_MANUAL_SECTION_OF[cat]
        # 两份手册先都只算不写(#1819):任一边报错则两边都不写盘、两份都进人手
        # 清单——英文先写盘中文抛错会留半截改动(评审 P2-2 遗留)。读写都
        # newline=""(同 fix_doc:CRLF 文档原有行的 \r\n 字节面原样保留)。
        planned: list[tuple[Path, str, str]] = []   # (路径, rel, 新文本)
        ok = True
        for rel, title, row in (("doc/MANUAL.md", en_title, row_en),
                                ("doc/MANUAL.zh-CN.md", zh_title, row_zh)):
            p = root / rel
            if not p.is_file():
                manual.append(f"{rel}: 文件缺席,声明源 {name} 补不了行")
                ok = False
                continue
            with open(p, encoding="utf-8", newline="") as f:
                old = f.read()
            # CRLF 文件里新行也按 CRLF 落,不跟原文件混行尾
            if "\r\n" in old:
                row = row + "\r"
            try:
                new = insert_source_row(old, title, row)
            except ValueError as e:
                # 节缺席/节内无表:报人手,不崩;两边一起放弃(#1819)
                manual.append(f"{rel}: {e}(声明源 {name})")
                ok = False
                continue
            if new != old:
                planned.append((p, rel, new))
        if not ok:
            # 成功的那份也改报人手(#1819):两份手册要一起补,不写半边
            done_rels = {r for _p, r, _n in planned}
            for rel in ("doc/MANUAL.md", "doc/MANUAL.zh-CN.md"):
                if rel in done_rels:
                    manual.append(
                        f"{rel}: 另一份手册补行报错,声明源 {name} 两份一起留人手")
            continue
        for p, rel, new in planned:
            with open(p, "w", encoding="utf-8", newline="") as f:
                f.write(new)
            fixed.append(f"{rel}: 补声明源行 {name}")
    return fixed, manual


def check_publisher_docs(root: Path, pub_total: int) -> list[str]:
    """出版商数腿:README*/MANUAL*/CONTEXT* 里「N cloud publishers/providers /
    N 家云厂商 / N publisher feeds / N 家各一份订阅文件」字面量的数字必须等于
    cloud_ranges._FEEDS 派生数;报 file:line + 原句(与现有腿同格式)。缺档不在这里报——这五个
    文件都在 DOC_FILES 里,main 的存在性检查已覆盖,双报是噪音。"""
    errors: list[str] = []
    for rel in PUBLISHER_DOC_FILES:
        if rel in SCAN_FILE_EXCEPTIONS:
            continue
        p = root / rel
        if not p.exists():
            continue
        phrase_res = [re.compile(pat)
                      for pat, _reason in SCAN_PHRASE_EXCEPTIONS.get(rel, ())]
        for i, raw in enumerate(p.read_text(encoding="utf-8").splitlines(), 1):
            line = raw
            for rx in phrase_res:
                line = rx.sub("", line)   # 说法级例外:剔匹配段,其余照扫
            for rx in PUBLISHER_PATTERNS:
                for m in rx.finditer(line):
                    got = _num(m.group(1))
                    if APPROX_PREFIX.search(line[: m.start(1)]):
                        continue   # 近似数放行(通扫层同口径)
                    if got is None:
                        errors.append(
                            f"{rel}:{i}: 云出版商数: 「{m.group(1)}」不是数词——本腿把"
                            f"紧贴 cloud publishers/providers / publisher feeds 前"
                            f"的那个词当数词槽,通用行文会被拦;请改写或登记说法级例外"
                            f" —— 原句: {raw.strip()[:200]}")
                    elif got != pub_total:
                        errors.append(
                            f"{rel}:{i}: 云出版商数: _FEEDS 表派生 {pub_total},"
                            f"文档写 {got} —— 原句: {raw.strip()[:200]}")
    return errors


def exception_table_problems() -> list[str]:
    """例外表卫生闸:每条必须带非空原因、不许「待查」;说法正则必须可编译。"""
    problems: list[str] = []
    for rel, reason in SCAN_FILE_EXCEPTIONS.items():
        if not reason.strip():
            problems.append(f"通扫例外表: {rel} 缺原因(每条例外必须写明为什么放行)")
        elif "待查" in reason:
            problems.append(f"通扫例外表: {rel} 原因含「待查」——例外表不许挂未决条目")
    for rel, entries in SCAN_PHRASE_EXCEPTIONS.items():
        for pat, reason in entries:
            if not reason.strip():
                problems.append(f"通扫例外表: {rel} 说法 {pat!r} 缺原因(每条例外必须写明为什么放行)")
            elif "待查" in reason:
                problems.append(f"通扫例外表: {rel} 说法 {pat!r} 原因含「待查」——例外表不许挂未决条目")
            try:
                re.compile(pat)
            except re.error as e:
                problems.append(f"通扫例外表: {rel} 说法正则编译失败: {e}")
    return problems


def _docs_is_repo(root: Path) -> bool:
    """docs/ 是否真嵌套文档仓:docs/.git 存在才认(#1474,2026-12-20)。
    特性工作树跑 ops 测试会凭空写出一个未跟踪的 docs/(台账/轮工件),那不是
    文档仓——按 docs 在场就通电穿透腿会把工作树假红(#1450/#1452 回修两踩);
    主检出与 CI(CI 没有 docs)行为不变。"""
    return (root / "docs" / ".git").exists()


def scan_repo(root: Path, counts: dict, *, verbose: bool = False) -> tuple[list[str], dict]:
    """通扫层:--root 下按后缀收受管文本文件,「N sources/feeds / N 个源」字面量的
    数字必须 ∈ 登记表派生集合;近似数与例外表命中放行。返回 (错误列表, 统计)。
    统计键:scanned/skipped_big/skipped_binary/excepted_files/hits/ok/approx/
    doc_repo_penetrated(文档仓穿透扫到的白名单文件数,缺档=0 可见)。
    verbose=True 时逐条命中打印到 stdout(归类 ok/approx/BAD),供人工对账。"""
    allowed = {counts["public_total"], len(counts["registered"]),
               counts["keyed"], counts["keyless_public"], len(counts["key_envs"])}
    errors: list[str] = []
    stats = {"scanned": 0, "skipped_big": 0, "skipped_binary": 0, "unreadable": 0,
             "excepted_files": 0, "excised": 0, "hits": 0, "ok": 0, "approx": 0,
             "doc_repo_penetrated": 0}
    # 文档仓穿透可见性(#1428 评审 P2-4):主检出场景(docs/.git 在场,_docs_is_repo,#1474)白名单文件缺席 =
    # 比对面悄悄收缩 = 红(CI 与工作树没有 docs 目录,不触发);缺档时 GREEN 行的
    # 穿透计数 N=0 照样看得见,不再静默。
    if _docs_is_repo(root):
        for rel in SCAN_DOC_REPO_INCLUDE:
            if not (root / rel).is_file():
                errors.append(f"{rel}: 白名单文件缺失(文档仓穿透比对面收缩须同步改本闸)")
    phrase_res = {rel: [(re.compile(pat), reason) for pat, reason in entries]
                  for rel, entries in SCAN_PHRASE_EXCEPTIONS.items()}
    for dirpath, dirnames, filenames in os.walk(root):
        rel_dir = os.path.relpath(dirpath, root).replace(os.sep, "/")
        if rel_dir == ".":
            rel_dir = ""
        keep: list[str] = []
        for d in sorted(dirnames):
            rp = f"{rel_dir}/{d}" if rel_dir else d
            if d in SCAN_EXCLUDE_DIRS or d.startswith(SCAN_EVAL_DIR_PREFIX):
                continue
            if rp in SCAN_EXCLUDE_PATHS:
                if rp == "docs":
                    # 文档仓穿透(#1418):docs 本身不剪(白名单文件在顶层),
                    # 下降后子目录照旧排除(见下方 rel_dir == "docs" 分支)
                    keep.append(d)
                continue
            keep.append(d)
        if rel_dir == "docs":
            dirnames[:] = []   # 文档仓穿透只到顶层(白名单文件在顶层),子目录照旧排除
        dirnames[:] = keep
        for fn in sorted(filenames):
            p = Path(dirpath) / fn
            rel = f"{rel_dir}/{fn}" if rel_dir else fn
            if rel.startswith("docs/") and rel not in SCAN_DOC_REPO_INCLUDE:
                continue   # 文档仓整目录排除,只放行穿透白名单(#1418)
            if rel in SCAN_DOC_REPO_INCLUDE:
                stats["doc_repo_penetrated"] += 1
            suffix = p.suffix.lower()
            if suffix not in SCAN_SUFFIXES:
                if suffix:
                    continue   # 非收刮后缀(图片/二进制产物等,出范围)
                try:           # 无后缀:仅收 shebang 脚本(custom-ipradar 判例)
                    with p.open("rb") as fh:
                        if fh.read(2) != b"#!":
                            continue
                except OSError:
                    continue
            if rel in SCAN_FILE_EXCEPTIONS:
                stats["excepted_files"] += 1
                continue
            try:
                if p.stat().st_size > SCAN_MAX_BYTES:
                    stats["skipped_big"] += 1
                    continue
                text = p.read_text(encoding="utf-8")
            except UnicodeDecodeError:
                stats["skipped_binary"] += 1
                continue
            except OSError as e:   # 读不了(权限/断链等):单列计数,不混进「非文本」
                stats["unreadable"] += 1
                if verbose:
                    print(f"[scan] UNREADABLE {rel}: {e}")
                continue
            stats["scanned"] += 1
            excs = phrase_res.get(rel, ())
            for lineno, raw in enumerate(text.splitlines(), 1):
                line = raw
                for rx, _reason in excs:
                    line, n_cut = rx.subn("", line)   # 说法级例外:剔匹配段,其余照扫
                    stats["excised"] += n_cut
                for rx in (BROAD_EN, BROAD_ZH):
                    for m in rx.finditer(line):
                        num = int(m.group(1))
                        stats["hits"] += 1
                        where = f"{rel}:{lineno}"
                        if APPROX_PREFIX.search(line[: m.start(1)]):
                            stats["approx"] += 1
                            if verbose:
                                print(f"[scan] approx {where} N={num} | {raw.strip()[:160]}")
                            continue
                        if num in allowed:
                            stats["ok"] += 1
                            if verbose:
                                print(f"[scan] ok     {where} N={num} | {raw.strip()[:160]}")
                            continue
                        errors.append(
                            f"{where}: 源数字面量(通扫): 登记表派生 {sorted(allowed)},"
                            f"文档写 {num} —— 原句: {raw.strip()[:200]}")
                        if verbose:
                            print(f"[scan] BAD    {where} N={num} | {raw.strip()[:160]}")
    return errors, stats


def fix_frontend_fixture(root: Path, counts: dict) -> tuple[list[str], list[str]]:
    """前端夹具第四写形状(#2181 #21):DbStatusBar.test.tsx 中文用例的
    keyless_public 数字换现值(断言 + 断言前最近一处 mock + 注释里的派生集
    清单)。断言锚认出不是恰 1 处 → 一处不写、记人手;文件缺失 → 人手跳过
    (夹具树没拷前端属常态)。返回(FIX 行, 人手行)。"""
    fixed: list[str] = []
    path = root / FRONTEND_FIXTURE_REL
    if not path.is_file():
        return [], [f"{FRONTEND_FIXTURE_REL}: 夹具文件缺失(写面跳过)"]
    with open(path, encoding="utf-8", newline="") as f:
        text = f.read()
    asserts = list(_FRONTEND_ZH_ASSERT_RE.finditer(text))
    if len(asserts) != 1:
        return [], [f"{FRONTEND_FIXTURE_REL}: 「N 个源等待重建」断言锚 "
                    f"{len(asserts)} 处(须恰 1),夹具没写"]
    want = counts["keyless_public"]
    reps: list[tuple[int, int, str]] = []
    m = asserts[0]
    if int(m.group(1)) != want:
        reps.append((m.start(1), m.end(1), str(want)))
    mock = None
    for cand in _FRONTEND_MOCK_RE.finditer(text, 0, m.start()):
        mock = cand
    if mock is None:
        return [], [f"{FRONTEND_FIXTURE_REL}: 断言前没找到 rebuild_pending_count"
                    " mock 行,夹具没写"]
    if int(mock.group(1)) != want:
        reps.append((mock.start(1), mock.end(1), str(want)))
    derived = sorted({counts["public_total"], len(counts["registered"]),
                      counts["keyed"], counts["keyless_public"],
                      len(counts["key_envs"])})
    setlist = "派生集成员 [" + ", ".join(str(n) for n in derived) + "]"
    sm = _FRONTEND_SETLIST_RE.search(text)
    if sm and sm.group(0) != setlist:
        reps.append((sm.start(), sm.end(), setlist))
    if not reps:
        return fixed, []
    for start, end, new in sorted(reps, reverse=True):
        text = text[:start] + new + text[end:]
    with open(path, "w", encoding="utf-8", newline="") as f:
        f.write(text)
    for _s, _e, new in reps:
        fixed.append(f"{FRONTEND_FIXTURE_REL}: 派生集数字 → {new}")
    return fixed, []


# ---- 名册节写面(#2190,Refs #2150)----
# 「存量源留代码名册」节(#1798 收尾,堆一 #2180 加)的 8 处手写数字:登记表
# 分不出谁可迁(留代码 84 个里的人判子集),唯一现算来源 = 节内三张小表的源名
# 个数(「永远留代码」表的合并行按顿号拆名);登记表只做名字核对(∈ registered
# 且 ∉ declared,发现已迁/已退 → 报人手、数字不写,行仍由人手摘,设计 R5:
# 命令不删行)。认锚与写盘同一定位(fix_pins 先例),锚认不出整节不写。
_ROSTER_REL = "backend/ipdb/sources.d/README.md"
_ROSTER_HEADING = "## 存量源留代码名册"
_ROSTER_SUBTITLES = (
    ("no_word", re.compile(r"^\*\*不缺词汇,等所有者一句话\((\d+)\)\*\*", re.M)),
    ("wait_word", re.compile(r"^\*\*等词汇加一项\((\d+)\)\*\*", re.M)),
    ("forever", re.compile(r"^\*\*永远留代码\((\d+)\)\*\*", re.M)),
)
# 标签用中文小节名(review-2191 R5),红行直读,不再出英文键
_ROSTER_SUBTITLE_LABEL_MAP = {
    "no_word": "不缺词汇",
    "wait_word": "等词汇加一项",
    "forever": "永远留代码",
}
_ROSTER_HEADER_NOTE_RE = re.compile(
    r"^> (\d+) 个存量源全部迁移/退役那天整节删掉", re.M)
_ROSTER_BODY_RE = re.compile(
    r"还剩 (\d+) 个:(\d+) 个永远留代码,(\d+) 个等声明词汇加一项,"
    r"\s*(\d+) 个不缺词汇")
_ROSTER_ROW_RE = re.compile(r"^\| ([a-z0-9_,、 ]+?) \|", re.M)


def _roster_section_span(text: str):
    """名册节切片定位(写面与比对面共用):节标题起至下一个行首 `## `。
    节不存在 → None。"""
    i = text.find(_ROSTER_HEADING)
    if i < 0:
        return None
    j = text.find("\n## ", i)
    if j < 0:
        j = len(text)
    return i, j


def _parse_roster(section: str):
    """认锚:三个小节标题(各恰 1 处)+ 各自表行源名(合并行按顿号拆;
    `| 源 |` 表头与 `|---|` 分隔行不匹配行正则)。表行落在小节标题之前、
    源名全节重复(同源重复计违反「宁少算」)→ None,调用方整节不写。
    返回 {key: [源名...]}。
    (标题写的数字不在这里取——写面与比对面都用 _roster_number_spans 的
    同一段定位重新取,标题当前值只在写位区间里读。)认不出表行 → None
    (review-2191 R1,不许静默少算)。
    """
    spans = []
    for key, rx in _ROSTER_SUBTITLES:
        ms = list(rx.finditer(section))
        if len(ms) != 1:
            return None
        spans.append((ms[0].start(), key))
    spans.sort()
    parsed = {key: [] for _s, key in spans}
    # 任何「看起来是表数据行」却认不出的行(名字格含字符类以外的字符,如
    # 括注、反引号,或行首多空格)→ None 整节不写,不许静默少算(review-2191 R1)。
    for line in section.splitlines():
        s = line.lstrip(" ")
        if not s.startswith("|"):
            continue
        if s != line:
            return None  # 行首多空格:finditer 的 ^ 认不出这行,会静默少算(OCR-2191-1 增量)
        if s.startswith("| 源 ") or s.startswith("|---"):
            continue  # 表头 / 分隔行,本来就不该计数
        if _ROSTER_ROW_RE.match(s) is None:
            return None
    for m in _ROSTER_ROW_RE.finditer(section):
        owner = None
        for start, key in spans:
            if m.start() > start:
                owner = key
        if owner is None:
            return None
        parsed[owner].extend(
            n.strip() for n in m.group(1).split("、") if n.strip())
    all_names = [n for names in parsed.values() for n in names]
    if len(all_names) != len(set(all_names)):
        return None
    return parsed


def _roster_problems(root: Path, counts: dict, parsed: dict) -> list[str]:
    """表内名字对登记表核对(只核对,不出数):同名声明出现 = 已迁移,
    不在 registered = 已退役或拼错。返回人手可读的问题行。"""
    declared = set(derive_declarations(root / "backend/ipdb/sources.d", set()))
    registered = set(counts["registered"])
    problems = []
    for names in parsed.values():
        for n in names:
            if n in declared:
                problems.append(f"名册节表内源名 {n} 已有同名声明(已迁移),行该由人手摘")
            elif n not in registered:
                problems.append(f"名册节表内源名 {n} 不在登记表(已退役或拼错),行该由人手摘")
    return problems


def _roster_number_spans(section: str, parsed: dict):
    """8 处写位(写面与比对面同一定位):头注 1 + 正文句 4 + 三小节标题 3。
    每项 (start, end, 期望值, 标签);锚缺 → None。期望值 = 小表源名个数,
    总数 = 三者之和。"""
    want = {key: len(names) for key, names in parsed.items()}
    total = sum(want.values())
    specs = []
    m = _ROSTER_HEADER_NOTE_RE.search(section)
    if not m:
        return None
    specs.append((m.start(1), m.end(1), total, "头注总数"))
    m = _ROSTER_BODY_RE.search(section)
    if not m:
        return None
    specs += [
        (m.start(1), m.end(1), total, "正文还剩"),
        (m.start(2), m.end(2), want["forever"], "正文永远留代码"),
        (m.start(3), m.end(3), want["wait_word"], "正文等词汇加一项"),
        (m.start(4), m.end(4), want["no_word"], "正文不缺词汇"),
    ]
    for key, rx in _ROSTER_SUBTITLES:
        ms = rx.search(section)
        specs.append((ms.start(1), ms.end(1), want[key],
                      f"标题 {_ROSTER_SUBTITLE_LABEL_MAP[key]}"))
    return specs


def check_roster(root: Path, counts: dict) -> tuple[list[str], int]:
    """名册节比对面(#2190):八处数字对三张小表现算值,表名对登记表。
    节缺失 = 静默(整节删除是合法终态,--fix 侧才报人手提醒);锚认不出 = 红
    (节在场却变形,闸不松)。返回(错误, 核了几份)。"""
    path = root / _ROSTER_REL
    if not path.is_file():
        return [], 0
    text = path.read_text(encoding="utf-8")
    span = _roster_section_span(text)
    if span is None:
        return [], 0
    parsed = _parse_roster(text[span[0]:span[1]])
    if parsed is None:
        return [f"{_ROSTER_REL}: 名册节锚认不出(标题/表格形状变了、源名重复"
                "或表行认不出),数字没核"], 1
    section = text[span[0]:span[1]]
    errors = [f"{_ROSTER_REL}: {p}" for p in _roster_problems(root, counts, parsed)]
    specs = _roster_number_spans(section, parsed)
    if specs is None:
        errors.append(f"{_ROSTER_REL}: 名册节锚认不出(头注/正文句形状变了),数字没核")
        return errors, 1
    for s, e, want, label in specs:
        cur = section[s:e]
        if cur != str(want):
            errors.append(f"{_ROSTER_REL}: 名册节 {label} 写 {cur},"
                          f"小表现算 {want}")
    return errors, 1


def fix_roster_section(root: Path, counts: dict) -> tuple[list[str], list[str]]:
    """名册节写腿(#2190,照 fix_frontend_fixture 的二元形状):--fix 按名册
    三张小表的源名个数把节内 8 处数字写回(写位与 check_roster 同一定位)。
    锚认不出 → 整节不写 + 人手;节缺失 → 人手提醒(整节删除是合法终态,
    「可忽略」措辞)、不建节、零写入;表内名字已迁/已退 → 数字不被改写
    (设计 R5:行由人手摘)。返回(FIX 行, 人手行)。"""
    path = root / _ROSTER_REL
    if not path.is_file():
        return [], [f"{_ROSTER_REL}: 名册节整节不存在(若为有意整节删除可忽略)"]
    with open(path, encoding="utf-8", newline="") as f:
        text = f.read()
    span = _roster_section_span(text)
    if span is None:
        return [], [f"{_ROSTER_REL}: 名册节整节不存在(若为有意整节删除可忽略)"]
    i, j = span
    section = text[i:j]
    parsed = _parse_roster(section)
    if parsed is None:
        return [], [f"{_ROSTER_REL}: 名册节锚认不出(标题/表格形状变了、源名重复"
                    "或表行认不出),数字没写"]
    problems = _roster_problems(root, counts, parsed)
    if problems:
        return [], [f"{_ROSTER_REL}: 名册节名字核对不过,数字没写"] + \
            [f"{_ROSTER_REL}: {p}" for p in problems]
    specs = _roster_number_spans(section, parsed)
    if specs is None:
        return [], [f"{_ROSTER_REL}: 名册节锚认不出,数字没写"]
    reps = [(s, e, str(w), label) for s, e, w, label in specs
            if section[s:e] != str(w)]
    if not reps:
        return [], []
    for s, e, new, _label in sorted(reps, reverse=True):
        section = section[:s] + new + section[e:]
    with open(path, "w", encoding="utf-8", newline="") as f:
        f.write(text[:i] + section + text[j:])
    return [f"{_ROSTER_REL}: 名册节 {label} → {new}"
            for _s, _e, new, label in reps], []


def _render_readme_diagrams(root: Path, counts: dict) -> list[str]:
    """--fix 收尾重出 README 两张管线图(#2181 #17):README 数字腿被 fix_doc
    改写后,assets/diagrams/*.svg 是 render_readme_diagrams.mjs 的生成物
    (fix_doc 刻意只核不改),调生成器重出。数走 --counts 临时文件(内含
    --json 键形),不让生成器再 exec 一遍 python3。node/脚本不在(测试夹具树、
    无 node 环境)→ 跳过返回空表——SVG 数字腿若真漂了,收尾复检照红,闸不松。
    生成器失败 → 人手行,不改判。"""
    script = root / "scripts" / "render_readme_diagrams.mjs"
    if not script.is_file():
        return []
    import json
    import os
    import shutil
    import subprocess
    import tempfile
    node = shutil.which("node")
    if node is None:
        return ["render_readme_diagrams: node 不在 PATH,SVG 没重出——"
                "装 node 后重跑 --fix"]
    payload = {"public_total": counts["public_total"],
               "keyless_public": counts["keyless_public"],
               "keyed": counts["keyed"],
               "key_envs": counts["key_envs"],
               "registered": counts["registered"]}
    fd, counts_path = tempfile.mkstemp(suffix=".json")
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as f:
            json.dump(payload, f)
        env = {**os.environ,
               "IPRADAR_DIAGRAMS_OUT": str(root / "assets" / "diagrams")}
        try:
            r = subprocess.run([node, str(script), "--counts", counts_path],
                               cwd=root, env=env, capture_output=True,
                               text=True, timeout=60)
        except (subprocess.TimeoutExpired, OSError) as e:
            # OCR-2184-3 / review-2184 R2:生成器起不来或超时转人手行,不让
            # 异常把 _run_fix 后面的 FIX 循环和已落盘改写清单吞掉(同 docstring
            # 「生成器失败 → 人手行」口径)。
            return [f"render_readme_diagrams 起不来"
                    f"({type(e).__name__}: {str(e)[:120]})——SVG 没重出,"
                    "修好后重跑 --fix"]
    finally:
        os.unlink(counts_path)
    if r.returncode != 0:
        return [f"render_readme_diagrams 失败(rc={r.returncode}):"
                f"{(r.stderr or r.stdout).strip()[:200]}——SVG 没重出,"
                "修好后重跑 --fix"]
    return []


def _report(root: Path, counts: dict, pub_total: int, *, attrs: dict,
            scan_verbose: bool = False,
            infra_skipped: bool = False) -> int:
    """比对报告模式(报告层唯一出口;--fix 收尾也走这里复检)。infra_skipped
    = GLOSSARY 四数腿因「声明总数 ≠ 登记源总数」跳过(review-2020 P2:GREEN
    行要留痕,不只 stderr)。attrs = 登记表属性派生(卡 2 U2b:钉面比对
    要用,必填 kwarg;派生失败在 main 统一退 1)。"""
    errors: list[str] = []
    for rel in DOC_FILES:
        p = root / rel
        if not p.exists():
            errors.append(f"{rel}: 扫描面文件缺失(比对面收缩须同步改本闸)")
            continue
        errors += check_doc(p, counts, rel)
    # 文档仓受管面(#2181 #20):存在才查(docs 目录不在场不红,_docs_is_repo
    # 口径);在场却缺档 = 红四字同通扫白名单口径。
    for rel in DOCS_REPO_FILES:
        p = root / rel
        if p.is_file():
            errors += check_doc(p, counts, rel)
    # (review-2184 R4:缺档红已由 scan_repo 对 SCAN_DOC_REPO_INCLUDE 的同句
    # 覆盖,这里不再重复报。)
    # 源表层:两份手册附录的源表名单对登记表(数字对、名单缺是上面两层看不见的形状)
    errors += check_source_tables(root, counts)
    errors += check_publisher_docs(root, pub_total)
    scan_errors, scan_stats = scan_repo(root, counts, verbose=scan_verbose)
    errors += scan_errors
    # 钉面(卡 2 U2b,#2029):冒烟计数钉 + 两张 metadata 快照并入默认比对;
    # U3 起 infra_noise_filter 申报名单同比、--fix 插名。
    pin_reds, pins_compared = check_pins(root, counts, attrs, read_pins(root))
    errors += pin_reds
    # 名册节比对面(#2190):八处数字对三张小表现算值;节缺失静默。
    roster_errors, roster_checked = check_roster(root, counts)
    errors += roster_errors
    # 文档仓受管面可见性(review-2184 R5):GREEN 行要留痕核了几份。
    doc_repo_checked = sum(1 for rel in DOCS_REPO_FILES if (root / rel).is_file())
    hygiene = exception_table_problems()
    if errors or hygiene:
        if errors:
            print(f"[source-counts] RED — 文档源数字与登记表不符({len(errors)} 处):")
            for e in errors:
                print(f"  {e}")
        if hygiene:
            print(f"[source-counts] RED — 通扫例外表卫生问题({len(hygiene)} 处):")
            for e in hygiene:
                print(f"  {e}")
        if pin_reds:
            # 附录 B:红时提示只打一次,不算进红句条数。
            print("[source-counts] 跑 python3 scripts/check_source_counts.py"
                  " --fix 可补计数与成员行;值的变化、撤源行要手改")
        return 1
    print(f"[source-counts] GREEN — 公开源 {counts['public_total']}"
          f"(免钥 {counts['keyless_public']} / 带钥 {counts['keyed']},"
          f"密钥变量 {len(counts['key_envs'])});云出版商 {pub_total}"
          f"(_FEEDS);eval_excluded"
          f" {counts['eval_excluded']};已核 {len(DOC_FILES)} 份文档、手册附录源表"
          f" {len(SOURCE_TABLE_SECTIONS)} 份、钉 {pins_compared} 份、文档仓受管面"
          f" 核 {doc_repo_checked} 份、名册节 核 {roster_checked} 份;通扫"
          f" {scan_stats['scanned']} 份文本文件(整档例外 {scan_stats['excepted_files']}"
          f" / 超大跳过 {scan_stats['skipped_big']} / 非文本跳过"
          f" {scan_stats['skipped_binary']} / 读不了 {scan_stats['unreadable']}),"
          f"说法级例外剔掉 {scan_stats['excised']} 处,源数字面量 {scan_stats['hits']} 处"
          f"(合规 {scan_stats['ok']} / 近似 {scan_stats['approx']}),"
          f"文档仓穿透 {scan_stats['doc_repo_penetrated']} 份"
          + ("(GLOSSARY 四数腿跳过:声明总数 ≠ 登记源总数)" if infra_skipped else ""))
    return 0


# 通扫层报错附带的指引(--fix 模式下逐条缀上):通扫命中的句子不在逐句槽位里,
# 机器改不了,得人把它接进比对面才从此自动同步。
_SCAN_HINT = ("—— 这句不在登记槽位里;如属应同步的源数,在 `_CHECKS` 加一条"
              " (文件, 正则, 期望键, 说明),或在例外表登记说法级例外")

# --fix 尾部追加打印的固定人写收尾清单(#2150 堆三 / #2187,主会话裁决 1)。
# 边界:这里只列动态 [人手] 行覆盖不到的面——DOC_FILES / DOCS_REPO_FILES /
# PIN_FILES / 前端夹具 / 说法表脚本自身的比对错会走 [人手] 与通扫层报告,
# 不重复列(同源重复计违反「宁少算」);完整清单与每条「什么时候要碰它」的
# 单一主人在 .pi/skills/add-intel-source/SKILL.md 的「加/撤源收尾人写清单」
# 节,这里只是提醒,不是判定。
_HAND_CHECKLIST = (
    "ops/pipeline-core/feeds.txt 行或豁免表(免钥源进考题宇宙时;"
    "source_infra 测试兜底)",
    "ops 冻结面:免钥源要跑 ops/agent-v2/refreeze.mjs 重冻 + 三份钉测试;"
    "带钥源只在 ops/agent-v2/bench/add-domain/keyless-rules.json 登记一行"
    "(不重冻,所有者 2026-12-10 裁)",
    "许可裁决面:backend/ipdb/_registry.py 的 _LICENSE_DISABLED 与 "
    "backend/ipdb/_stix_model/_stix_export.py 的 _EXPORT_EXCLUDED_SOURCES"
    "(撤源时顺手摘名)",
    "backend/ipdb/_eval/incident_replay.py 与 "
    "backend/ipdb/_eval/quality_contract.json(撤到它点名的源时才改)",
    "仓外对象:GitHub 社交预览 PNG 重出 + Settings 手工上传;GitHub About "
    "由 scripts/merge_pr.py 收尾尽力同步",
    "auth.db 各 API key 的源集合(管理员按 key 勾选,不自动扩)",
    "名册节 backend/ipdb/sources.d/README.md 的行和理由(数字由 --fix 写)",
    "doc/CHANGELOG.md 条目与 doc/NEEDS.md 记录行(记录性文字;GLOSSARY "
    "活计数归本闸,历史句是纪元冻结事实)",
)


def _run_fix(root: Path, counts: dict, pub_total: int, *, attrs: dict,
             scan_verbose: bool = False,
             infra_skipped: bool = False) -> int:
    """--fix 改写模式(#1075 步骤 3):逐句数字腿机器改写(同形态写回),
    名单/表格/出版商腿与通扫层只报不改([人手]);收尾重跑报告模式,红=退出 1
    ——改写永远不改判,比对是唯一裁决。不碰 git(不 add 不 commit)。"""
    fixed: list[str] = []
    skipped_legs: list[str] = []
    for rel in DOC_FILES:
        p = root / rel
        if p.exists():
            fixed += fix_doc(p, counts, rel)
    # 文档仓受管面写集(#2181 #20):CODEMAP 头句数字腿同 fix_doc 机器改写;
    # 不在场打跳过行(review-2184 R5),汇总列出。
    for rel in DOCS_REPO_FILES:
        p = root / rel
        if p.is_file():
            fixed += fix_doc(p, counts, rel)
        else:
            skipped_legs.append(rel)
            # OCR-2184-r1-1:docs/.git 在场而文件缺档时,「无文档仓」与事实
            # 相反(真缺档红在 scan_repo 同句),按 _docs_is_repo 分开措辞。
            why = "文档仓在场却缺档" if _docs_is_repo(root) else "无文档仓"
            print(f"[source-counts] 跳过({why}) {rel}")
    # 声明源补行腿(#1796):仓内声明缺手册附录行就补;other 类/署名缺 → 人手。
    # 声明原文这里自己读(评审 P2-3:不进 counts,免得 --json 多键);python_names
    # 传空集——与 Python 源的重名 derive_counts 已经 fail-loud 拦过,这里再拦会
    # 拿声明自己比声明(counts["registered"] 已含声明源)假红。
    decl_fixed, decl_manual = fix_declared_manual_rows(
        root, derive_declarations(root / "backend/ipdb/sources.d", set()))
    fixed += decl_fixed
    # 钉面改写(卡 2 U2b,#2029):计数与缺的成员行机器补;值不同/多行/派生
    # None → 人手;缺文件/锚认不出 → blocked(整次一处不写)。fixed 先并进
    # 上面那批,一起打 FIX 行、一起进汇总「改写 N 处」。
    fixed_pins, manual_pins, blocked_pins = fix_pins(
        root, counts, attrs, read_pins(root))
    fixed += fixed_pins
    # 前端夹具第四写形状(#2181 #21):DbStatusBar 派生集数字,FIX/人手同汇总。
    fixed_ff, manual_ff = fix_frontend_fixture(root, counts)
    fixed += fixed_ff
    # 名册节写腿(#2190):三张小表源名个数 → 8 处数字写回;行和理由仍人写。
    fixed_roster, manual_roster = fix_roster_section(root, counts)
    fixed += fixed_roster
    # SVG 重出(#2181 #17):README 数字改写后调生成器重出管线图;失败/无 node
    # 进人手行,SVG 数字腿漂了由收尾复检红,闸不松。
    manual_svg = _render_readme_diagrams(root, counts)
    for line in fixed:
        print(f"[source-counts] FIX {line}")
    if any(c.startswith("assets/social-preview.svg:") for c in fixed):
        print("[source-counts] PNG 需重出:"
              "python3 scripts/render_social_preview.py(需 cairosvg)")
    # 人手腿:改写后仍红的比对错(名单/表格/出版商/数词超范围),只报不改。
    manual: list[str] = list(decl_manual)
    manual += manual_pins  # 钉面人手项算进汇总「人手待办 N 处」
    manual += manual_ff    # 前端夹具人手项(#2181 #21)
    manual += manual_roster   # 名册节人手项(#2190:节缺失/锚认不出/名字对不上)
    manual += manual_svg   # SVG 重出失败/无 node(#2181 #17)
    for rel in DOC_FILES:
        p = root / rel
        if p.exists():
            manual += [f"{rel}: {e}" if not e.startswith(rel) else e
                       for e in check_doc(p, counts, rel)]
    manual += check_source_tables(root, counts)
    manual += check_publisher_docs(root, pub_total)
    scan_errors, _stats = scan_repo(root, counts, verbose=scan_verbose)
    print(f"[source-counts] FIX — 改写 {len(fixed)} 处;"
          f"人手待办 {len(manual) + len(scan_errors)} 处"
          + (f";跳过 {len(skipped_legs)} 腿({', '.join(skipped_legs)}"
             f"——文件不在场)" if skipped_legs else ""))
    for e in manual:
        print(f"[source-counts] [人手] {e}")
    for e in scan_errors:
        print(f"[source-counts] [人手] {e}{_SCAN_HINT}")
    for e in blocked_pins:
        print(f"[source-counts] 钉面无法改写,钉文件一处没写:{e}")
    # 固定人写收尾清单(#2150 堆三 / #2187):动态 [人手] 行之后的追加提醒,
    # 不进写集、不参与判定;完整清单单一主人在 SKILL.md 收尾清单节。
    print(f"[source-counts] 人写收尾清单 {len(_HAND_CHECKLIST)} 条"
          "(完整清单与每条「什么时候要碰它」见 "
          ".pi/skills/add-intel-source/SKILL.md 的「加/撤源收尾人写清单」节;"
          "这里是提醒,不是判定):")
    for e in _HAND_CHECKLIST:
        print(f"[source-counts] [人写] {e}")
    # 收尾复检:报告模式重跑,红=退出 1(--fix 不吞错)。
    return _report(root, counts, pub_total, attrs=attrs,
                   scan_verbose=scan_verbose, infra_skipped=infra_skipped)


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description="CI 源数字闸(ADR 0018 机器比对腿)")
    ap.add_argument("--root", type=Path, default=REPO,
                    help="仓根(默认:脚本所在仓;测试指向 fixture 树)")
    ap.add_argument("--scan-verbose", action="store_true",
                    help="通扫层逐条命中打印(文件:行号、数字、归类),供人工对账")
    ap.add_argument("--json", action="store_true",
                    help="只出数不比对:derive_counts 派生数 + cloud_publishers + pins"
                         " 打成一行 JSON 到 stdout,退出 0(给 render_readme_diagrams.mjs"
                         " --counts 吃)")
    ap.add_argument("--fix", action="store_true",
                    help="改写模式:逐句数字腿按登记表派生值同形态写回,含钉面"
                         "(冒烟计数钉、metadata 快照、infra_noise_filter 申报名单;"
                         "卡 2 U2b/U3 #2029);手册名单/表格腿"
                         "与通扫层只报不改([人手]);收尾重跑报告模式,红=退出 1")
    args = ap.parse_args(argv)
    if args.json and args.fix:
        print("[source-counts] --json 与 --fix 互斥:--json 只出数,--fix 改文件,"
              "同时给语义不明。分开跑。", file=sys.stderr)   # 修批 P2-7:旧实现静默 --json 赢
        return 2
    root = args.root.resolve()
    try:
        counts = derive_counts(root / "backend" / "ipdb" / "_sources",
                               root / "backend" / "ipdb" / "_tokens.py",
                               root / "backend" / "ipdb" / "sources.d")
    except (OSError, ValueError, SyntaxError) as e:
        print(f"[source-counts] 登记表派生失败: {e}", file=sys.stderr)
        return 1
    # 出版商数(#883):派生失败 = 表被改形态,fail-loud 同登记表(三模式共用)
    try:
        pub_total = derive_cloud_publishers(root / "backend" / "ipdb" / "_sources")
    except (OSError, ValueError, SyntaxError) as e:
        print(f"[source-counts] 出版商表派生失败: {e}", file=sys.stderr)
        return 1
    if args.json:
        import json
        # 卡 2 U2a(#2029):--json 多一个 pins 键(钉面现值,只读);老键
        # 不动,三个消费方都按键取值。read_pins 任何情况不抛,不因钉文件
        # 缺失退非 0。登记表派生失败照旧在上面退 1、不出 JSON。
        print(json.dumps({**counts, "cloud_publishers": pub_total,
                          "pins": read_pins(root)}))
        return 0
    # #2013 新派生面(证据索引 / 基础设施过滤):报告与修复前并入;声明总数
    # 不一致时 infra 四数缺席(GLOSSARY 两腿本轮跳过,契约由
    # test_infra_noise_filter_contract 钉),其余派生面照常
    augment_ok = augment_counts(root, counts)
    if not augment_ok:
        print("[source-counts] 基础设施过滤声明总数 ≠ 登记源总数(#531);"
              "GLOSSARY 四数腿本轮跳过", file=sys.stderr)
    infra_skipped = not augment_ok
    # 钉面比对的属性派生(卡 2 U2b):在 --json 分支之后、--fix/默认门之前算
    # 一次;坏名册 raise → 统一报「登记表属性派生失败」退 1。
    try:
        attrs = derive_roster_attrs(root)
    except (OSError, ValueError, SyntaxError) as e:
        print(f"[source-counts] 登记表属性派生失败: {e}", file=sys.stderr)
        return 1
    if args.fix:
        return _run_fix(root, counts, pub_total, attrs=attrs,
                        scan_verbose=args.scan_verbose,
                        infra_skipped=infra_skipped)
    return _report(root, counts, pub_total, attrs=attrs,
                   scan_verbose=args.scan_verbose, infra_skipped=infra_skipped)


if __name__ == "__main__":
    sys.exit(main())
