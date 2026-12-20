#!/usr/bin/env python3
"""生成 doc/THIRD-PARTY-NOTICES.md(工单 #1625,来源 #744 探索 46)。

三面软件依赖清单,全部 stdlib,零新依赖:
- frontend:frontend/package-lock.json 的 license 字段(lockfileVersion 3)
- ops:ops/package-lock.json 同上
- backend:backend/constraints.txt 的精确钉版,许可取当前环境 importlib.metadata
  (License-Expression > License > License classifier)。

确定性口径(两轮 CI 实跑换来的):
1. backend 只列 constraints.txt 的钉版(生产镜像安装集的冻版;个别钉版如 cabby
   不在 requirements 闭包内,随钉版列出)——首跑全环境枚举本地 venv 102 个发行版
   vs CI 91 个,杂包集不同逐字节必红;钉版集跨环境确定,未钉传递依赖不进清单
   (宁少算,勿多算);曾残留 venv 的工具包(decompyle3/xdis/spark-parser/pytricia,
   已于 #1623 卸载)不在钉版集天然排除,入库件头部声明其不在清单也不在「零强
   copyleft」声明范围内。
2. 生成(写文件)要求钉版全在当前环境(本地 venv 齐 71 个),输出与环境无关;
   校验(--check / check_third_party_notices.py)放宽:环境缺某钉版(如 CI 没有
   cabby),或同名包版本与钉版不符(#1659)时,该行只核名与版本,许可串以
   入库件为准,其余照常逐字节比对。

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

HEADER_HEAD = "# THIRD-PARTY-NOTICES"
SECTION_FRONTEND = "## frontend(npm 依赖)"
SECTION_OPS = "## ops(npm 依赖)"
SECTION_BACKEND = "## backend(Python 依赖)"


def _lock_packages(lock_path: Path) -> list[tuple[str, str, str]]:
    """解析 npm package-lock.json(lockfileVersion 3),返回 (name, version, license)。

    license 缺失的包直接报错退出——宁红不放 UNKNOWN 进入库件。
    """
    data = json.loads(lock_path.read_text(encoding="utf-8"))
    if not data.get("packages"):
        # review-1640 P2-4:lockfile 降版或键改名时静默出「0 + 0 + N」清单且闸照样绿,
        # 宁红不放空表进入库件。
        sys.exit(f"{lock_path}: packages 键缺失或为空,拒绝生成(疑似 lockfile 格式变更)")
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
    # review-1640 P2-1:同一 name@version 的嵌套安装副本各占一行,按去重后的包计
    # (宁少算,勿多算);清单本就按 (name, version) 排序,同一包多副本行完全相同。
    return sorted(set(rows), key=lambda r: (r[0].lower(), r[1]))


def _python_license(dist: importlib_metadata.Distribution) -> str:
    """取发行版许可声明:License-Expression > License > License classifier。"""
    md = dist.metadata
    for field in ("License-Expression", "License"):
        value = (md.get(field) or "").strip()
        if value:
            return value
    classifiers = []
    for c in md.get_all("Classifier", []):
        if c.startswith("License ::"):
            value = c.split("::", 1)[1].strip()
            # review-1640 P2-3:剥掉「OSI Approved :: 」 trove 前缀,与 SPDX 写法对齐。
            if value.startswith("OSI Approved :: "):
                value = value[len("OSI Approved :: "):]
            classifiers.append(value)
    if classifiers:
        return " / ".join(classifiers)
    return "UNKNOWN"


def _backend_constraints() -> list[tuple[str, str]]:
    """constraints.txt 的精确钉版 (name, version);非精确钉版行直接拒。"""
    pins: list[tuple[str, str]] = []
    for line in (REPO_ROOT / "backend" / "constraints.txt").read_text(encoding="utf-8").splitlines():
        line = line.split("#", 1)[0].strip()
        if not line or line.startswith(("-", ".")):
            continue
        if "==" not in line:
            sys.exit(f"backend/constraints.txt 含非精确钉版行,拒绝生成:{line}")
        name, version = line.split("==", 1)
        pins.append((name, version))
    return pins


def _backend_packages(
    require_full_env: bool, relaxed_out: list[str] | None = None
) -> list[tuple[str, str, str]]:
    """backend 面行:constraints 钉版 × 当前环境许可元数据。

    require_full_env=True(生成写文件):钉版必须全在环境,否则拒绝——
    保证输出字节只由 constraints 与钉版元数据决定。
    require_full_env=False(闸校验):环境缺的钉版,或环境装了同名包但版本
    与钉版不符(#1659:本地 venv 装 packaging 24.2 模拟同名包版本不符的假红;修前证红 rc=1、修后 rc=0;
    runner 上预装哪些同名包、什么版本没有量过,#1686 的 CI 只证 frontend 腿在 runner 上过),
    许可串一律置 None,由闸按「名+版本必核(版本取钉版)、许可以入库件为准」
    处理——闸不依赖环境装的是哪一版。放宽发生的包名(带原因与环境/钉版版本)
    经 relaxed_out 带出,
    供 --check 尾行打印,让跑的人知道这次许可串验得弱。
    """
    by_name = {
        d.metadata["Name"].lower(): d for d in importlib_metadata.distributions()
    }
    rows: list[tuple[str, str, str | None]] = []
    unknown: list[str] = []
    for name, pinned in _backend_constraints():
        dist = by_name.get(name.lower())
        if dist is None:
            if require_full_env:
                sys.exit(
                    f"constraints 钉版 {name}=={pinned} 不在当前环境,拒绝生成"
                    "(生成请用装齐 backend 依赖的解释器跑;CI 校验走 --check,缺钉版按放宽口径)"
                )
            if relaxed_out is not None:
                relaxed_out.append(f"{name}(环境缺钉版)")
            rows.append((name, pinned, None))
            continue
        if dist.version != pinned:
            if require_full_env:
                sys.exit(
                    f"constraints 钉版 {name}=={pinned} 与环境实际版本 {dist.version} 不一致,拒绝生成"
                )
            # 闸校验(#1659):环境同名包版本与钉版不符按缺钉版同口径放宽——
            # 版本取钉版,许可串以入库件为准。
            if relaxed_out is not None:
                relaxed_out.append(f"{name}(环境 {dist.version}≠钉版 {pinned})")
            rows.append((name, pinned, None))
            continue
        license_ = _python_license(dist)
        if license_ == "UNKNOWN":
            unknown.append(f"{name}=={dist.version}")
        rows.append((name, dist.version, license_))
    if unknown:
        sys.exit(
            "backend 钉版依赖有未声明许可的发行版,拒绝生成(无证据即无话):\n  "
            + "\n  ".join(sorted(unknown))
        )
    return sorted(rows, key=lambda r: (r[0].lower(), r[1]))  # type: ignore[arg-type,return-value]


def _face_table(title: str, source_note: str, rows: Iterable[tuple[str, str, str | None]]) -> str:
    lines = [
        f"## {title}",
        "",
        f"来源:{source_note}",
        "",
        "| 包 | 版本 | 许可 |",
        "|---|---|---|",
    ]
    for name, version, license_ in rows:
        license_md = (license_ or "(本环境未装,许可以生成环境为准)").replace("|", "\\|")
        lines.append(f"| {name} | {version} | {license_md} |")
    lines.append("")
    return "\n".join(lines)


def _counts(fe: int, ops: int, be: int) -> str:
    # 头部口径(review-1640 P1-4 改写;review-1640-r2 N-1/N-5):backend 面只列
    # constraints.txt 钉版——生产镜像安装集的冻版,个别钉版如 cabby 不在
    # requirements 闭包内(Dockerfile 只装 requirements),也随钉版列出;开发依赖
    # 与 venv 残留 4 个 GPL/LGPL 包(#1623)不在清单、也不在下面的「零强 copyleft」
    # 声明范围内——这才是该声明唯一的罩外之物,必须点名。
    return f"""# THIRD-PARTY-NOTICES

本文件由 `scripts/generate_third_party_notices.py` 生成(**勿手改**;改动锁文件 /
constraints 后重跑该脚本,CI 闸 `scripts/check_third_party_notices.py` 会把入库件与
重新生成的结果比对)。三面合计 {fe} + {ops} + {be} 个第三方包(去重后的包名×版本;
frontend/ops 面含 devDependencies,backend 面只列 constraints.txt 的钉版(生产
镜像安装集的冻版;个别钉版如 cabby 不在 requirements 闭包内,随钉版列出),
口径不对称是有意的——backend 清单对应生产镜像分发面)。经盘点
(#744 探索 46,2026-12-20)无
GPL/AGPL/LGPL/SSPL/商用限制条款——该声明只覆盖本清单;清单之外 backend venv 里的
4 个 GPL/LGPL 残留包(decompyle3/xdis/spark-parser/pytricia)已于 #1623 从 backend/.venv 卸载,不在清单,
也不在此声明范围内。弱 copyleft 仅 MPL-2.0(lightningcss / certifi / orjson,文件级,
本项目未改其源码,义务为保留声明与源码可得);其余为宽松许可,义务以保留声明与
NOTICE 为主;lmdb 为 OLDAP-2.8、caniuse-lite 为 CC-BY-4.0,均含署名或保留名
义务。本项目自身为 AGPL-3.0(见 LICENSE)。

"""


def build_notices(require_full_env: bool = True) -> str:
    fe = _lock_packages(REPO_ROOT / "frontend" / "package-lock.json")
    ops = _lock_packages(REPO_ROOT / "ops" / "package-lock.json")
    be = _backend_packages(require_full_env=require_full_env)
    parts = [
        _counts(len(fe), len(ops), len(be)),
        _face_table(
            "frontend(npm 依赖)",
            "`frontend/package-lock.json` 的 license 字段",
            fe,
        ),
        _face_table(
            "ops(npm 依赖)",
            "`ops/package-lock.json` 的 license 字段",
            ops,
        ),
        _face_table(
            "backend(Python 依赖)",
            "backend/constraints.txt 精确钉版 × 环境许可元数据(跨环境确定;未钉传递依赖不列)",
            be,
        ),
    ]
    return "\n".join(parts)


def _split_sections(text: str) -> dict[str, str]:
    """按四个小节标题切块(键 = 标题行,值含标题行到下一标题前)。"""
    markers = [HEADER_HEAD, SECTION_FRONTEND, SECTION_OPS, SECTION_BACKEND]
    sections: dict[str, str] = {}
    for i, marker in enumerate(markers):
        start = text.index(marker)
        end = text.index(markers[i + 1]) if i + 1 < len(markers) else len(text)
        sections[marker] = text[start:end]
    return sections


def check_committed(committed: str) -> None:
    """闸核心:分段比对。frontend/ops/头部逐字节;backend 钉版行名+版本必核,
    许可串仅当环境装了该钉版才重验(CI 可能缺个别钉版,如 cabby)。不一致 exit 1。
    """
    try:
        committed_sections = _split_sections(committed)
    except ValueError:
        sys.exit("THIRD-PARTY-NOTICES gate: 入库件小节标题缺失或次序不对,重跑生成脚本再入库")

    expected_header = _counts(
        len(_lock_packages(REPO_ROOT / "frontend" / "package-lock.json")),
        len(_lock_packages(REPO_ROOT / "ops" / "package-lock.json")),
        len(_backend_packages(require_full_env=False)),
    )
    # 小节切片含 build_notices 的 joiner("\n".join 各 part),比对侧补回同一 joiner。
    if committed_sections[HEADER_HEAD] != expected_header + "\n":
        sys.exit("THIRD-PARTY-NOTICES gate: 头部(含三面合计数)与重新生成不一致,重跑 python scripts/generate_third_party_notices.py 后入库新件")

    for marker, lock_rel in (
        (SECTION_FRONTEND, "frontend/package-lock.json"),
        (SECTION_OPS, "ops/package-lock.json"),
    ):
        expected = _face_table(
            marker.removeprefix("## "),
            f"`{lock_rel}` 的 license 字段",
            _lock_packages(REPO_ROOT / lock_rel),
        )
        if committed_sections[marker] != expected + "\n":
            sys.exit(
                f"THIRD-PARTY-NOTICES gate: {lock_rel} 面与重新生成不一致,"
                "重跑 python scripts/generate_third_party_notices.py 后入库新件"
            )

    expected_rows = _backend_packages(require_full_env=False)
    got = committed_sections[SECTION_BACKEND].splitlines()
    table = [ln for ln in got if ln.startswith("| ") and not ln.startswith("| 包") and not ln.startswith("|---")]
    if len(table) != len(expected_rows):
        sys.exit(
            f"THIRD-PARTY-NOTICES gate: backend 面行数 {len(table)} ≠ constraints 钉版数 {len(expected_rows)},"
            "重跑 python scripts/generate_third_party_notices.py 后入库新件"
        )
    # 环境缺的钉版:许可单元以入库件为准,名+版本仍必核;重建整节后逐字节比对,
    # 连尾部空白/多余行也能拆住。
    missing_license = dict()
    for row, (name, pinned, license_) in zip(table, expected_rows):
        cells = [c.strip() for c in row.strip("|").split("|")]
        if cells[0] != name or cells[1] != pinned:
            sys.exit(
                f"THIRD-PARTY-NOTICES gate: backend 行「{cells[0]}=={cells[1]}」≠ constraints 钉版「{name}=={pinned}」"
            )
        if license_ is None:
            missing_license[name] = cells[2]
        elif cells[2] != license_.replace("|", "\\|"):
            sys.exit(
                f"THIRD-PARTY-NOTICES gate: backend {name}=={pinned} 许可串与当前环境不一致"
                f"(入库「{cells[2]}」vs 环境「{license_}」),重跑生成脚本后入库新件"
            )
    rebuilt_rows = [
        (n, v, missing_license.get(n, lic)) for n, v, lic in expected_rows
    ]
    expected_backend = _face_table(
        SECTION_BACKEND.removeprefix("## "),
        "backend/constraints.txt 精确钉版 × 环境许可元数据(跨环境确定;未钉传递依赖不列)",
        rebuilt_rows,
    )
    if committed_sections[SECTION_BACKEND] != expected_backend:
        sys.exit(
            "THIRD-PARTY-NOTICES gate: backend 面与重新生成不一致(含钉版行或空白差异),"
            "重跑 python scripts/generate_third_party_notices.py 后入库新件"
        )


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--check", action="store_true", help="只比对不写,不一致 exit 1(闸用)")
    args = parser.parse_args()
    if not args.check:
        content = build_notices(require_full_env=True)
        OUTPUT.write_text(content, encoding="utf-8", newline="\n")  # review-1640 P2-6:钉死 LF
        print(f"written: {OUTPUT.relative_to(REPO_ROOT)}")
        return
    if not OUTPUT.exists():
        sys.exit(f"THIRD-PARTY-NOTICES gate: {OUTPUT.relative_to(REPO_ROOT)} 不存在,先跑生成脚本并入库")
    if build_notices(require_full_env=False) == OUTPUT.read_text(encoding="utf-8"):
        print("THIRD-PARTY-NOTICES gate: ok(环境齐全,整件逐字节一致)")
        return
    check_committed(OUTPUT.read_text(encoding="utf-8"))
    relaxed: list[str] = []
    _backend_packages(require_full_env=False, relaxed_out=relaxed)
    detail = (
        "环境齐全"
        if not relaxed
        else f"{len(relaxed)} 行按放宽口径只打名+版本(许可串以入库件为准): {', '.join(sorted(relaxed))}"
    )
    print(f"THIRD-PARTY-NOTICES gate: ok(分段比对通过;{detail})")


if __name__ == "__main__":
    main()
