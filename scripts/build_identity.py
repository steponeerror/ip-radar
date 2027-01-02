"""建表产物字节一致性门(#2388,结构整理 design-revised §5.1 G-B)。

dev/2221-T41-ocrfix/bytecheck.py 的参数化版:不写新算法,只把硬编码的
两个 backend 路径改成 --pre / --post 参数,复用 backend/tests/lookup 的
真建表夹具(test_segtable_format3 的 _DENSE/_INTERVALS/_NAMES、
test_segtable_v4._build_small_table/_build_table、test_segtable_v6._v6_build)
在两侧各建一份 v4 + v6 格式 3 合成表,逐文件 sha256 对比;数据文件全同
退 0,否则列出不同文件退 1。对比只认数据文件:产物里 3 个
meta.json 带 build_seconds 计时(墙上钟,两次运行本就不定),
不入对比;余下 25 个 = G-B 判据的 25 个数据文件(先例:
docs/reports/2026-12-29-scale-1000/review-2346-r2.md 字节一致段)。两个 backend 目录只读:产物一律写 --out 下的
pre/ 与 post/ 两个子目录,源 LMDB 建在各自产物目录里(父目录名带
lmdb 的文件是建表输入,不进对比——LMDB 元数据两次运行本就不定)。

每侧建表各起一个子进程(sys.path[0] = 该侧 backend),保证两侧各自
用自己的 ipdb 与夹具互不串模块;夹具与解释器:用 backend/.venv 的
解释器跑(需要 lmdb),子进程继承 sys.executable。

用法:
  backend/.venv/bin/python scripts/build_identity.py \
      --pre <backend 目录> --post <backend 目录> --out <目录>
"""
from __future__ import annotations

import argparse
import hashlib
import os
import subprocess
import sys
from pathlib import Path


def build_side(backend: Path, out: Path) -> None:
    """子进程建一侧:v4a(三源)+ v4b(五源)+ v6,产物落 out。"""
    cmd = [sys.executable, str(Path(__file__).resolve()),
           "--_side-build", str(backend), str(out)]
    # PYTHONPATH 也钉到该侧:即使建表中途起了孙进程,ipdb 仍取同一侧
    env = dict(os.environ)
    env["PYTHONPATH"] = str(backend) + os.pathsep + env.get("PYTHONPATH", "")
    r = subprocess.run(cmd, capture_output=True, text=True, env=env)
    if r.returncode != 0:
        sys.stderr.write(r.stderr)
        raise SystemExit(f"side build failed ({backend}): exit {r.returncode}")


def _side_build(backend: Path, out: Path) -> None:
    # sys.path[0] = 该侧 backend:ipdb 与 tests/lookup 夹具都取自这一侧
    # (各侧用自己的代码建自己的表;夹具数据若被改动会如实表现为差异)。
    sys.path.insert(0, str(backend))
    from tests.lookup.test_segtable_format3 import _DENSE, _INTERVALS, _NAMES
    from tests.lookup.test_segtable_v4 import _build_small_table, _build_table
    from tests.lookup.test_segtable_v6 import _v6_build

    out.mkdir(parents=True, exist_ok=True)
    # v4a:三源表(test_segtable_format3 夹具,一密两稀)
    blocks: dict[str, list] = {n: [] for n in _NAMES}
    for name, s, e in _INTERVALS:
        blocks[name].append((s, e))
    _build_table(out / "v4a", _NAMES, blocks, _DENSE)
    # v4b:五源小表(test_segtable_v4._build_small_table)
    _build_small_table(out / "v4b")
    # v6:两源表,一密(test_segtable_v6._v6_build)
    _v6_build(out / "v6", {
        "asrc": ["2001:db8::/32", "2001:db8:1::/48", "2001:db9::/32"],
        "bsrc": ["2001:db8::/48", "fd00::/8"],
    }, dense_names=("asrc",))


def sha_map(root: Path) -> dict[str, str]:
    """产物目录 → {相对路径: sha256};跳过建表输入(父目录名带 lmdb)
    与 meta.json(带 build_seconds 计时,非确定性;见文件头)。"""
    out: dict[str, str] = {}
    for p in sorted(root.rglob("*")):
        if (p.is_file() and "lmdb" not in p.parent.name
                and p.name != "meta.json"):
            out[p.relative_to(root).as_posix()] = (
                hashlib.sha256(p.read_bytes()).hexdigest())
    return out


def compare(pre_root: Path, post_root: Path) -> list[str]:
    """两侧产物逐文件 sha256 对比,回差异清单(空 = 全同)。"""
    a, b = sha_map(pre_root), sha_map(post_root)
    diffs: list[str] = []
    for k in sorted(set(a) | set(b)):
        if k not in a:
            diffs.append(f"只在 post 有: {k}")
        elif k not in b:
            diffs.append(f"只在 pre 有: {k}")
        elif a[k] != b[k]:
            diffs.append(f"sha256 不同: {k}")
    return diffs


def report(diffs: list[str]) -> int:
    """打印差异,回退出码(有差异 1,全同 0)。"""
    for d in diffs:
        print(d)
    return 1 if diffs else 0


def main(argv: list[str]) -> int:
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--pre", type=Path, help="pre 侧 backend 目录(只读)")
    ap.add_argument("--post", type=Path, help="post 侧 backend 目录(只读)")
    ap.add_argument("--out", type=Path, help="产物目录(建 pre/ 与 post/ 两个子目录)")
    ap.add_argument("--_side-build", nargs=2, type=Path, metavar=("BACKEND", "OUT"),
                    help=argparse.SUPPRESS)  # 内部:子进程单侧建表入口
    args = ap.parse_args(argv)

    if args._side_build:
        _side_build(args._side_build[0], args._side_build[1])
        return 0
    if not (args.pre and args.post and args.out):
        ap.error("--pre、--post、--out 三者必填")

    pre_out, post_out = args.out / "pre", args.out / "post"
    build_side(args.pre, pre_out)
    build_side(args.post, post_out)
    diffs = compare(pre_out, post_out)
    n = len(sha_map(pre_out))
    if diffs:
        print(f"共 {n} 个数据文件,{len(diffs)} 处不一致:")
    else:
        print(f"{n} 个数据文件 sha256 全同")
    return report(diffs)


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
