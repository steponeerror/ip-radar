#!/usr/bin/env python3
"""数据许可声明闸(#1622,#744 探索 46)。

对 backend/ipdb/_sources/*.py 的每个源类做静态检查(stdlib ast,秒级,
零新依赖,check_source_counts.py 同款工作法):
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


def check(sources_dir: Path) -> list[str]:
    errors: list[str] = []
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


def main() -> int:
    default = Path(__file__).resolve().parent.parent / "backend/ipdb/_sources"
    sources_dir = Path(sys.argv[1]) if len(sys.argv) > 1 else default
    if not sources_dir.is_dir():
        print(f"sources dir not found: {sources_dir}", file=sys.stderr)
        return 2
    errors = check(sources_dir)
    if errors:
        print(f"data license gate: {len(errors)} 缺陷")
        for e in errors:
            print(f"  - {e}")
        return 1
    print("data license gate: OK(全部源类已声明 data_license + attribution,"
          "取值在闭集内)")
    return 0


if __name__ == "__main__":
    sys.exit(main())
