# backend/ipdb/_eval/sampling_compare.py
"""#1500 逐文件旧/新采样面比对(#1509 评审 F2:可复核证据件)。

对一个原始文件镜像目录逐文件算两种采样面:
- 旧面(#1500 之前):全文 `_IP_RE` 抽 token → `_ips_from_tokens` 校验;
- 新面(#1500):逐文件 `_csv_indicator_cells` 认 CSV 指示符列,认不出
  回退旧全文抽取。

输出 markdown 表(文件 / 旧面独键数 / 新面独键数 / 是否一致),结论行
汇总变化文件数。放在 `ipdb/_eval/` 而非 `scripts/`:直接 import 同包
corpus 内部件(`_read_source_file` / `_csv_indicator_cells` /
`_ips_from_tokens`),出包就要 import-path hack;scripts/ 留给跨面工具。

用法(解释器任一,cwd 任意):
    python -m ipdb._eval.sampling_compare <mirror-dir> [--out table.md]
    python -m ipdb._eval.sampling_compare <mirror-dir> --check
        (全部一致才退 0 —— 供后续票复核「唯一变化 = artex」类结论)
    python -m ipdb._eval.sampling_compare <mirror-dir> --cidr-off <文件名> ...
        (#1515 评审 P2-3:点名的文件按源级声明 cidr_rows=False 算新面 ——
        候选源写 False 前先这样比对,声明写对与否不再对工具不可见)
"""
import argparse
from pathlib import Path

from .corpus import (
    _IP_RE,
    _csv_indicator_cells,
    _ips_from_tokens,
    _read_source_file,
)


def _old_face(path: Path) -> set[str]:
    """#1500 之前的采样面:全文正则抽取(含 gz 解压与二进制守卫,
    守卫与采样同一份代码,保证比对只量「CSV 列面」这一个差异)。"""
    text = _read_source_file(path, None)
    return set(_ips_from_tokens(_IP_RE.findall(text), None))


def _new_face(path: Path, cidr_rows: bool = True) -> set[str]:
    """#1500 采样面:单文件 CSV 判定,认不出回退全文抽取。#1515 评审
    P2-3:cidr_rows=False 时网段形 token 计噪声(与声明 False 的源同面)。"""
    text = _read_source_file(path, None)
    cells = _csv_indicator_cells(text)
    tokens = cells if cells is not None else _IP_RE.findall(text)
    return set(_ips_from_tokens(tokens, None, cidr_rows=cidr_rows))


def compare_dir(mirror: Path, cidr_off: frozenset[str] = frozenset()) -> list[dict]:
    """比对口径 = 镜像顶层全部常规文件(与 #1500 首轮 1162 文件读数
    同口径;近日新源侧车使顶层文件数微涨,表头写实数)。目录源
    (cloud_ranges / firehol / echelon 等)不在此口径内,#1500 对目录
    源逐文件判定 CSV 面的行为由 test_eval_corpus 的 mixed-dir 用例钉;
    LMDB 侧车文件是二进制/无 IP 形文本,旧新两面均为空集,照实入表。"""
    rows = []
    for path in sorted(p for p in mirror.iterdir() if p.is_file()):
        old = _old_face(path)
        new = _new_face(path, cidr_rows=path.name not in cidr_off)
        rows.append({
            "file": path.name,
            "old": len(old),
            "new": len(new),
            "same": old == new,
        })
    return rows


def render(rows: list[dict], mirror: Path) -> str:
    changed = [r for r in rows if not r["same"]]
    lines = [
        "# #1500 逐文件旧/新采样面比对表",
        "",
        f"- 镜像目录:`{mirror}`,比对口径 = 顶层全部常规文件({len(rows)} 个;" 
        "目录源不在此口径,逐文件 CSV 判定由 mixed-dir 测试钉)",
        f"- 旧面 = 全文正则抽取(#1500 之前);新面 = 逐文件 CSV 指示符列,",
        f"  认不出回退全文(`ipdb._eval.sampling_compare` 实算,机器可复核)。",
        f"- 采样面变化的文件:**{len(changed)}**",
        "",
        "| 文件 | 旧面独键数 | 新面独键数 | 一致 |",
        "|---|---|---|---|",
    ]
    for r in changed:
        lines.append(f"| {r['file']} | {r['old']} | {r['new']} | 否 |")
    same_n = len(rows) - len(changed)
    lines.append(f"| (其余 {same_n} 个文件) | — | — | 是 |")
    return "\n".join(lines) + "\n"


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("mirror", type=Path)
    ap.add_argument("--out", type=Path, default=None,
                    help="markdown 表输出路径(缺省打印 stdout)")
    ap.add_argument("--check", action="store_true",
                    help="全部文件一致才退 0,否则退 1")
    ap.add_argument("--cidr-off", action="append", default=[], metavar="文件名",
                    help="#1515 P2-3:点名文件按 cidr_rows=False 算新面,可重复")
    args = ap.parse_args()
    rows = compare_dir(args.mirror, cidr_off=frozenset(args.cidr_off))
    table = render(rows, args.mirror)
    if args.out:
        args.out.write_text(table)
    else:
        print(table)
    if args.check:
        changed = [r["file"] for r in rows if not r["same"]]
        if changed:
            print(f"CHECK-FAIL: {len(changed)} files changed: "
                  + ", ".join(changed[:10]))
            return 1
        print("CHECK-OK: all faces unchanged")
        return 0
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
