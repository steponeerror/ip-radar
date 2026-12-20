#!/usr/bin/env python3
"""生成 doc/THIRD-PARTY-NOTICES.md(工单 #1625,来源 #744 探索 46)。

三面软件依赖清单,全部 stdlib,零新依赖:
- frontend:frontend/package-lock.json 的 license 字段(lockfileVersion 3)
- ops:ops/package-lock.json 同上
- backend:backend/constraints.txt 的 71 个精确钉版,逐个从当前环境
  importlib.metadata 取(缺包即红)。不枚举全环境:本地 venv 与 CI 的非钉版
  杂包不同(首跑实测本地 102 vs CI 91,逐字节比对必红),钉版集才是跨环境
  确定的口径;未钉的传递依赖不进清单是已知已知欠账(宁少算,勿多算)。
  venv 残留工具包(decompyle3/xdis 等,#1623)不在钉版集,天然不入清单。

确定性:输出不含时间戳,按 (name, version) 排序;同数据重跑逐字节一致
(项目哲学 6「一切声明可证伪」→ scripts/check_third_party_notices.py 闸)。

确定性的口径来自 constraints 钉版集;venv 里不在钉版的残留工具包
(decompyle3/xdis/spark-parser/pytricia,#1623 待裁)天然不入清单。

用法:
  python scripts/generate_third_party_notices.py            # 写 doc/THIRD-PARTY-NOTICES.md
  python scripts/generate_third_party_notices.py --check    # 只比对,不一致 exit 1(闸用)
"""
from __future__ import annotations

import argparse
import importlib.metadata as importlib_metadata
import json
import sys
from pathlib import Path
from typing import Iterable

REPO_ROOT = Path(__file__).resolve().parent.parent
OUTPUT = REPO_ROOT / "doc" / "THIRD-PARTY-NOTICES.md"

# backend 面只取 constraints.txt 的精确钉版(见模块 docstring:全环境枚举
# 本地/CI 杂包集不同,首跑实测 102 vs 91,逐字节必红;#1623 残留包不在钉版集,
# 天然排除)。
def _backend_constraints() -> list[str]:
    pins: list[str] = []
    for line in (REPO_ROOT / "backend" / "constraints.txt").read_text(encoding="utf-8").splitlines():
        line = line.split("#", 1)[0].strip()
        if not line or line.startswith(("-", ".")):
            continue
        if "==" not in line:
            sys.exit(f"backend/constraints.txt 含非精确钉版行,拒绝生成:{line}")
        pins.append(line)
    return pins


def _backend_packages() -> list[tuple[str, str, str]]:
    by_name = {d.metadata["Name"].lower(): (d.metadata["Name"], d) for d in importlib_metadata.distributions()}
    rows: list[tuple[str, str, str]] = []
    unknown: list[str] = []
    for pin in _backend_constraints():
        name, pinned = pin.split("==", 1)
        hit = by_name.get(name.lower())
        if hit is None:
            sys.exit(f"constraints 钉版 {pin} 不在当前环境,拒绝生成(请用装齐 backend 依赖的解释器跑)")
        dist = hit[1]
        if dist.version != pinned:
            sys.exit(f"constraints 钉版 {pin} 与环境实际版本 {dist.version} 不一致,拒绝生成")
        license_ = _python_license(dist)
        if license_ == "UNKNOWN":
            unknown.append(f"{name}=={dist.version}")
        rows.append((name, dist.version, license_))
    if unknown:
        sys.exit(
            "backend 钉版依赖有未声明许可的发行版,拒绝生成(无证据即无话):\n  "
            + "\n  ".join(sorted(unknown))
        )
    return sorted(rows, key=lambda r: (r[0].lower(), r[1]))


def _lock_packages(lock_path: Path) -> list[tuple[str, str, str]]:
    """解析 npm package-lock.json(lockfileVersion 3),返回 (name, version, license)。

    license 缺失的包直接报错退出——宁红不放 UNKNOWN 进入库件。
    """
    data = json.loads(lock_path.read_text(encoding="utf-8"))
    rows: list[tuple[str, str, str]] = []
    missing: list[str] = []
    for key, pkg in data.get("packages", {}).items():
        if not key:  # 根包(workspace 自身)不算第三方
            continue
        name = pkg.get("name") or key.rsplit("node_modules/", 1)[-1]
        version = pkg.get("version", "?")
        license_ = pkg.get("license")
        if not license_:
            missing.append(f"{name}@{version}")
            continue
        rows.append((name, version, license_))
    if missing:
        sys.exit(
            f"{lock_path}: {len(missing)} 个包无 license 字段,拒绝生成(宁少算,勿多算):"
            f"\n  " + "\n  ".join(sorted(missing))
        )
    return sorted(rows, key=lambda r: (r[0].lower(), r[1]))


def _python_license(dist: importlib_metadata.Distribution) -> str:
    """取发行版许可声明:License-Expression > License > License classifier。"""
    md = dist.metadata
    for field in ("License-Expression", "License"):
        value = (md.get(field) or "").strip()
        if value:
            return value
    classifiers = [
        c.split("::", 1)[1].strip()
        for c in md.get_all("Classifier", [])
        if c.startswith("License ::")
    ]
    if classifiers:
        return " / ".join(classifiers)
    return "UNKNOWN"


def _face_table(title: str, source_note: str, rows: Iterable[tuple[str, str, str]]) -> str:
    lines = [
        f"## {title}",
        "",
        f"来源:{source_note}",
        "",
        "| 包 | 版本 | 许可 |",
        "|---|---|---|",
    ]
    for name, version, license_ in rows:
        license_md = license_.replace("|", "\\|")
        lines.append(f"| {name} | {version} | {license_md} |")
    lines.append("")
    return "\n".join(lines)


def build_notices() -> str:
    fe = _lock_packages(REPO_ROOT / "frontend" / "package-lock.json")
    ops = _lock_packages(REPO_ROOT / "ops" / "package-lock.json")
    be = _backend_packages()
    header = f"""# THIRD-PARTY-NOTICES

本文件由 `scripts/generate_third_party_notices.py` 生成(**勿手改**;改动锁文件 /
requirements 后重跑该脚本,CI 闸 `scripts/check_third_party_notices.py` 会把入库件与
重新生成的结果逐字节比对)。三面合计 {len(fe)} + {len(ops)} + {len(be)} 个第三方包,
经盘点(#744 探索 46,2026-12-20)全部为宽松许可,无 GPL/AGPL/LGPL/SSPL/商用限制条款;
义务以保留声明与 NOTICE 为主。backend 面只列 constraints.txt 钉版(未钉的传递依赖
不进清单,是已知欠账;venv 残留工具包待 #1623 裁决,不在钉版集天然排除)。本项目
自身为 AGPL-3.0(见 LICENSE)。

"""
    parts = [header]
    parts.append(_face_table(
        "frontend(npm 依赖)",
        "`frontend/package-lock.json` 的 license 字段",
        fe))
    parts.append(_face_table(
        "ops(npm 依赖)",
        "`ops/package-lock.json` 的 license 字段",
        ops))
    parts.append(_face_table(
        "backend(Python 依赖)",
        "安装环境的 `importlib.metadata`,取 backend/constraints.txt 精确钉版(跨环境确定;未钉传递依赖不列)",
        be))
    return "\n".join(parts)


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--check", action="store_true", help="只比对不写,不一致 exit 1")
    args = parser.parse_args()
    content = build_notices()
    if not args.check:
        OUTPUT.write_text(content, encoding="utf-8")
        print(f"written: {OUTPUT.relative_to(REPO_ROOT)}")
        return
    if not OUTPUT.exists():
        sys.exit(f"THIRD-PARTY-NOTICES gate: {OUTPUT.relative_to(REPO_ROOT)} 不存在,先跑生成脚本并入库")
    committed = OUTPUT.read_text(encoding="utf-8")
    if committed == content:
        print("THIRD-PARTY-NOTICES gate: ok(入库件与重新生成逐字节一致)")
        return
    gen_lines, com_lines = content.splitlines(), committed.splitlines()
    for i, (g, c) in enumerate(zip(gen_lines, com_lines), 1):
        if g != c:
            sys.exit(
                f"THIRD-PARTY-NOTICES gate: 与重新生成不一致(入库件第 {i} 行)。"
                f"重跑 python scripts/generate_third_party_notices.py 后入库新件。\n"
                f"  生成: {g[:120]}\n  入库: {c[:120]}"
            )
    sys.exit(
        "THIRD-PARTY-NOTICES gate: 与重新生成不一致(行数 "
        f"{len(com_lines)} vs {len(gen_lines)})。重跑 python scripts/generate_third_party_notices.py 后入库新件。"
    )


if __name__ == "__main__":
    main()
