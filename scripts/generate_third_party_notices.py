#!/usr/bin/env python3
"""生成 doc/THIRD-PARTY-NOTICES.md(工单 #1625,来源 #744 探索 46)。

三面软件依赖清单,全部 stdlib,零新依赖:
- frontend:frontend/package-lock.json 的 license 字段(lockfileVersion 3)
- ops:ops/package-lock.json 同上
- backend:当前解释器的 importlib.metadata(须装了 backend/requirements-dev.txt
  的环境,本地 = backend/.venv,CI = repo_gates job 的 pip install)

确定性:输出不含时间戳,按 (name, version) 排序;同数据重跑逐字节一致
(项目哲学 6「一切声明可证伪」→ scripts/check_third_party_notices.py 闸)。

排除表(#1623 待裁):backend/.venv 里有 4 个不在 requirements 的 GPL/LGPL
残留包(decompyle3/xdis/spark-parser/pytricia,曾核实 backend/scripts/ops 零
import、不进生产镜像),枚举时剔除,否则本地生成件与 CI 比对必不一致。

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

# 见模块 docstring:#1623 待裁的 venv 残留包,不属生产依赖,不进清单。
BACKEND_EXCLUDED = {"decompyle3", "xdis", "spark-parser", "pytricia"}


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


def _backend_packages() -> list[tuple[str, str, str]]:
    rows: list[tuple[str, str, str]] = []
    unknown: list[str] = []
    for dist in importlib_metadata.distributions():
        name = dist.metadata["Name"] or "?"
        if name.lower() in BACKEND_EXCLUDED:
            continue
        license_ = _python_license(dist)
        if license_ == "UNKNOWN":
            unknown.append(f"{name}=={dist.version}")
        rows.append((name, version := dist.version, license_))
    if unknown:
        sys.exit(
            "backend 依赖有未声明许可的发行版,拒绝生成(无证据即无话):\n  "
            + "\n  ".join(sorted(unknown))
        )
    return sorted(rows, key=lambda r: (r[0].lower(), r[1]))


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
义务以保留声明与 NOTICE 为主。backend 面排除 {len(BACKEND_EXCLUDED)} 个不在
requirements 的 venv 残留工具包(待 #1623 裁决)。本项目自身为 AGPL-3.0(见 LICENSE)。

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
        "安装环境的 `importlib.metadata`(本地 = backend/.venv;CI = requirements-dev 安装,版本由 constraints.txt 锁定)",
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
