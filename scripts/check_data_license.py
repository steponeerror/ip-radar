#!/usr/bin/env python3
"""数据许可声明闸(#1622,#744 探索 46)。

对 backend/ipdb/_sources/*.py 的每个源类做静态检查(stdlib ast + 声明文件读法
PyYAML(backend/requirements.txt 已带),秒级,check_source_counts.py 同款工作法):
  1. 每个源类必须声明 `data_license`(非空 str)与 `attribution`
     (dict,含非空 name/url;条款给出逐字署名串时另有 text)。
  2. `data_license` 取值必须在闭集内(下表;新值 = 有据可查的许可名,
     走评审加入本表,不许旁路)。
  3. `unknown` 是合法值但不是清白:表示「上游未声明或仓内无证据」,
     待所有者逐源补证(工作日志见 docs 仓 reports/2026-12-20-batch-1200/
     work-log-1622.md);新增源写 `unknown` 须走 add-intel-source
     license gate 的所有者例外(#1651),本脚本不拦新增(机器闸冻结
     现有名单未做,待人裁)。

闭集维护纪律:每项要么是合法 SPDX 表达式,要么是 LicenseRef-<短名>
(自拟非标准条款,合法 SPDX 语法);LicenseRef- 值的出处证据在各源模块
类属性旁的注释里。
"""
import ast
import sys
from pathlib import Path

import yaml   # 声明文件读法(#1796);PyYAML 在 CI 与本机都有

# 闭集(#1622;新增取值先补证据再进表)
ALLOWED_LICENSES = {
    # SPDX 标准标识
    "CC-BY-4.0", "CC-BY-NC-4.0", "CC-BY-NC-SA-4.0", "CC-BY-NC-SA-2.5",
    "CC0-1.0", "MIT", "Unlicense", "MPL-2.0", "PDDL-1.0", "GPL-3.0",
    # #1741 第二组(Q26,2026-12-21 所有者裁「加」):证据见 facts-1741-licenses.md
    # (docs 仓 reports/2026-12-20-batch-1200/,2026-12-21 查证)
    "BSD-3-Clause",   # emerging_threats:数据文件头自带 BSD-3 全文
    "Apache-2.0",     # loldrivers:gh api magicsword-io/LOLDrivers license
    "CC-BY-SA-4.0",   # misakaio_chnroutes2:gh api misakaio/chnroutes2 license
    # 非标准条款:LicenseRef-<短名>(证据见各源模块注释)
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


def _literal_str(node: ast.AST):
    """类级赋值右值的 str 字面量;非字面量(拼接/常量引用)回 None。"""
    if isinstance(node, ast.Constant) and isinstance(node.value, str):
        return node.value
    return None


def source_classes(path: Path):
    """yield (class_name, {attr: value_node});识别 = 类体里有 name 赋值。

    同谓词差异(review-1646 P3):静态腿要求 name 与 fields 都写在类体
    里(继承来的不算);运行时 _discover_sources 用 hasattr(继承也算)。
    继承 fields 的子类会绕过这里的闭集校验——现仓无此类,若将来出现
    要么把声明提到基类、要么在此加显式豁免。"""
    tree = ast.parse(path.read_text(encoding="utf-8"))
    for node in ast.walk(tree):
        if not isinstance(node, ast.ClassDef):
            continue
        attrs: dict[str, ast.AST] = {}
        has_name = False
        for stmt in node.body:
            if isinstance(stmt, ast.Assign):
                for tgt in stmt.targets:
                    if isinstance(tgt, ast.Name):
                        attrs[tgt.id] = stmt.value
                        if tgt.id == "name":
                            has_name = has_name or isinstance(
                                stmt.value, ast.Constant)
            elif isinstance(stmt, ast.AnnAssign) and isinstance(
                    stmt.target, ast.Name) and stmt.value is not None:
                attrs[stmt.target.id] = stmt.value
                if stmt.target.id == "name":
                    has_name = isinstance(stmt.value, ast.Constant)
        if has_name and "fields" in attrs:
            yield node.name, attrs


# 声明文件扩展名清单:与 backend/ipdb/_declarations.py 的 DECL_SUFFIXES
# 同一份口径(#1917:.yml 此前被静默跳过)。本脚本刻意不 import ipdb
# (import 会建注册表),一致性由对拍测试钉住。
DECL_SUFFIXES = (".yaml", ".yml")
# P1-2(评审 r2,方案 b):本脚本只查仓内声明目录,仓内只收 .yaml
# (与加载器仓内半边的 REPO_DECL_SUFFIXES 同口径);仓内遇 .yml 显式
# 报错提示改名,不静默跳过。`.yml` 只对数据目录开放。
REPO_DECL_SUFFIXES = (".yaml",)


def _declaration_files(d: Path,
                       suffixes: tuple[str, ...] = DECL_SUFFIXES
                       ) -> list[Path]:
    """声明目录里的声明文件清单(与加载器 _scan_dir 同口径:按文件名
    字典序、扩展名大小写不敏感;#1917 起 .yml 也算)。"""
    return [p for p in sorted(d.iterdir(), key=lambda p: p.name)
            if p.is_file() and p.suffix.lower() in suffixes]


def check_declarations(declarations_dir: Path) -> list[str]:
    """仓内声明目录 sources.d/ 声明文件(*.yaml;仓内 .yml 报错提示改名,
#1917/P1-2b)的许可与署名检查(#1796):data_license
    必须在 ALLOWED_LICENSES 闭集内,attribution 必须含非空 name 与 url。
    失败文案沿用 Python 侧格式,路径换成 YAML 的。目录不存在 = 空集
    (本票合入时仓里没有 YAML,结果不变)。闭集仍是本脚本这一份
    (T1 在 _declarations.py 放了第二份;刻意不从后端 import——本脚本只用
    标准库+PyYAML,import ipdb 会建注册表)。"""
    errors: list[str] = []
    if not declarations_dir.is_dir():
        return errors
    # P1-2b:仓内 .yml 显式报错(与加载器仓内半边的改名错误同口径),
    # 不静默跳过。
    for path in _declaration_files(declarations_dir,
                                   tuple(s for s in DECL_SUFFIXES
                                         if s not in REPO_DECL_SUFFIXES)):
        errors.append(f"{path}: 声明文件要用 .yaml 后缀(仓内目录不收 "
                      ".yml,请改名;.yml 只对数据目录开放)")
    for path in _declaration_files(declarations_dir, REPO_DECL_SUFFIXES):
        try:
            doc = yaml.safe_load(path.read_text(encoding="utf-8"))
        except yaml.YAMLError as e:
            errors.append(f"{path}: YAML 语法错误: {e}")
            continue
        if not isinstance(doc, dict):
            errors.append(f"{path}: 顶层不是映射,无法当源声明读")
            continue
        lic = doc.get("data_license")
        if not isinstance(lic, str) or not lic:
            errors.append(f"{path}: data_license 未声明或非字面量")
            continue
        if lic not in ALLOWED_LICENSES:
            errors.append(
                f"{path}: data_license={lic!r} 不在闭集内"
                "(新值先补证据进 ALLOWED_LICENSES)")
        attr = doc.get("attribution")
        if not isinstance(attr, dict):
            errors.append(f"{path}: attribution 未声明")
            continue
        for key in ("name", "url"):
            if not isinstance(attr.get(key), str) or not attr.get(key):
                errors.append(f"{path}: attribution.{key} 缺失或空")
    return errors


def check(sources_dir: Path, declarations_dir: Path | None = None) -> list[str]:
    if declarations_dir is None:
        declarations_dir = sources_dir.parent / "sources.d"   # #1796:与 _sources 同级的仓内声明目录
    errors = check_declarations(declarations_dir)
    for path in sorted(sources_dir.glob("*.py")):
        if path.name.startswith("_"):
            continue
        for cls, attrs in source_classes(path):
            lic = _literal_str(attrs.get("data_license")) \
                if "data_license" in attrs else None
            if lic is None:
                errors.append(f"{path}:{cls}: data_license 未声明或非字面量")
                continue
            if lic not in ALLOWED_LICENSES:
                errors.append(
                    f"{path}:{cls}: data_license={lic!r} 不在闭集内"
                    "(新值先补证据进 ALLOWED_LICENSES)")
            attr = attrs.get("attribution")
            if attr is None:
                errors.append(f"{path}:{cls}: attribution 未声明")
                continue
            if not (isinstance(attr, ast.Dict) and all(
                    isinstance(k, ast.Constant) for k in attr.keys)):
                errors.append(f"{path}:{cls}: attribution 不是字面量 dict")
                continue
            kv = {k.value: _literal_str(v) for k, v in
                  zip(attr.keys, attr.values)}
            for key in ("name", "url"):
                if not kv.get(key):
                    errors.append(f"{path}:{cls}: attribution.{key} 缺失或空")
    return errors


def main(argv: list[str] | None = None) -> int:
    default = Path(__file__).resolve().parent.parent / "backend/ipdb/_sources"
    argv = sys.argv if argv is None else argv
    sources_dir = Path(argv[1]) if len(argv) > 1 else default
    if not sources_dir.is_dir():
        print(f"sources dir not found: {sources_dir}", file=sys.stderr)
        return 2
    errors = check(sources_dir)
    decl_dir = sources_dir.parent / "sources.d"
    decl_count = (len(_declaration_files(decl_dir))
                  if decl_dir.is_dir() else 0)   # #1796:绿尾行报声明文件份数(#1917 起 .yml 也计)
    if errors:
        print(f"data license gate: {len(errors)} 缺陷")
        for e in errors:
            print(f"  - {e}")
        return 1
    print("data license gate: OK(全部源类已声明 data_license + attribution,"
          f"取值在闭集内;含声明文件 {decl_count} 份)")
    return 0


if __name__ == "__main__":
    sys.exit(main())
