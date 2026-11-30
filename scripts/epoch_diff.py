#!/usr/bin/env python3
"""纪元目录逐键对拍(#682,#658 第三张的前置)。

给两个「纪元目录对」(每族 = v4 腿一个 LMDB 目录 + v6 腿一个 LMDB 目录),
自动认出每条腿是内联布局还是字典化布局,按键并排比,输出差异与 SAME / DIFF,
退出码 0 = SAME、1 = DIFF。只读,不改任何库。

目录拼法(backend/ipdb/_sources/_base.py `_lmdb_base` / `_lmdb6_base` +
backend/ipdb/_sources/_lmdb.py `env_dir`/`rebuild_lmdb`):
    v4 纪元目录 = <data_dir>/<filename>.lmdb.<epoch>
    v6 纪元目录 = <data_dir>/<filename>.v6.lmdb.<epoch>
  staging 目录 <…>.new.<pid> 建完 os.rename 成上面的纪元目录;现行纪元号在
  <…>.lmdb.ptr / <…>.v6.lmdb.ptr 里(read_ptr)。

布局事实(#658;写侧 _sources/_lmdb.py rebuild_lmdb):
  内联产物:主库值 [end, evidence](orjson),没有 payloads/pidx 命名库。
    只读 env 上 open_db(b"payloads") 会抛异常——本机 py-lmdb 2.3.0 实测抛
    lmdb.ReadonlyError(mdb_dci_open: Permission denied),旧版可能是
    lmdb.NotFoundError,某些平台是内建 PermissionError;三种一律当「没有」。
  字典化产物:主库值 [end, ref_id],证据在 payloads 命名库(ref_id 8 字节
    大端 → orjson payload);pidx 提交前已 drop,主库描述符键通常只剩
    b"payloads"(防御性两个都跳,不比对)。

比什么:只比主库的数据键和值。旁表(.count/.cov/.disjoint/.rev/.plens/.ptr)
不比——旁表走逐字节那条路(#658 第三张的 cmp_products.py);读侧端到端
dump 走 lookup_dump.py(文档仓 658/dev/,也不在本票范围)。

值比较口径(照 #658 三件套 compare_main.py / deref_compare.py 统一):
  内联对内联:原始字节全等。
  字典化对字典化 / 字典化对内联:两侧解引用后比 (end, evidence)——不比
    ref_id:两库各自编号,编号不同而证据相同必须判 SAME(同库同键重复
    payload 复用同一 ref_id,跨库编号顺序由插入顺序决定)。

用法:
    python3 scripts/epoch_diff.py --v4 <目录A> <目录B> \
        [--v6 <目录A> <目录B>] [--max-diffs 20] [--json <输出文件>]

输出:每族一行摘要
    <族>: A=<键数> B=<键数> only_A=<n> only_B=<n> value_diff=<n> layout=A<inline|interned>/B<…>
再输出至多 --max-diffs 行差异(键、类型、两侧值前 80 字节),末行 SAME/DIFF。
大库流式并走(compare_main.py 同款,不整库进内存)。
"""
from __future__ import annotations

import argparse
import json
import sys

import lmdb
import orjson

# 命名库描述符键(落在主库键空间,不是数据;#658 G1 口径:各侧独立跳过,
# 只计数不比对、不进对齐)。pidx 提交前 drop,正常产物只有 payloads;
# 两个都防御性跳过。
DESC_KEYS = frozenset({b"payloads", b"pidx"})

# 「没有 payloads 命名库」的三种抛法(见模块 docstring 布局事实;本机
# py-lmdb 2.3.0 实测 lmdb.ReadonlyError,2026-11-30)。
_NO_NAMED_DB = (lmdb.NotFoundError, PermissionError, lmdb.ReadonlyError)

_INLINE = "inline"
_INTERNED = "interned"


def detect_layout(env) -> str:
    """内联 = payloads 命名库不存在;字典化 = open_db 成功。只读探测。"""
    try:
        env.open_db(b"payloads")
    except _NO_NAMED_DB:
        return _INLINE
    return _INTERNED


def _resolve(txn, raw: bytes, interned: bool, pay_db) -> tuple[int, object]:
    """(end, evidence):内联值直接解 [end, evidence];字典化值 [end, ref_id]
    经 payloads 库解引用(deref_compare.py 同款,ref 缺失按 None 计差异)。"""
    end, ev = orjson.loads(raw)
    if interned:
        raw_pay = txn.get(int(ev).to_bytes(8, "big"), db=pay_db)
        ev = orjson.loads(raw_pay) if raw_pay is not None else None
    return int(end), ev


def compare_family(dir_a: str, dir_b: str, max_diffs: int) -> dict:
    """按键序流式并走两库,返回摘要 dict(含 diff 明细,截到 max_diffs)。"""
    a_env = lmdb.open(dir_a, readonly=True, lock=False, subdir=True, max_dbs=8)
    b_env = lmdb.open(dir_b, readonly=True, lock=False, subdir=True, max_dbs=8)
    try:
        lay_a = detect_layout(a_env)
        lay_b = detect_layout(b_env)
        pay_a = a_env.open_db(b"payloads") if lay_a == _INTERNED else None
        pay_b = b_env.open_db(b"payloads") if lay_b == _INTERNED else None
        raw_compare = lay_a == _INLINE and lay_b == _INLINE
        a_txn, b_txn = a_env.begin(), b_env.begin()
        ca, cb = a_txn.cursor(), b_txn.cursor()
        ka, va = ca.item() if ca.first() else (None, None)
        kb, vb = cb.item() if cb.first() else (None, None)
        a_keys = b_keys = only_a = only_b = value_diff = 0
        diffs: list[dict] = []

        def _record(kind: str, key: bytes, va_: bytes | None, vb_: bytes | None):
            if len(diffs) < max_diffs:
                diffs.append({
                    "key": key.hex(),
                    "type": kind,
                    "a": (va_ or b"")[:80].decode("utf-8", "replace"),
                    "b": (vb_ or b"")[:80].decode("utf-8", "replace"),
                })

        while ka is not None or kb is not None:
            if ka in DESC_KEYS:          # 描述符键:各侧独立跳过,不进对齐
                ka, va = ca.item() if ca.next() else (None, None)
                continue
            if kb in DESC_KEYS:
                kb, vb = cb.item() if cb.next() else (None, None)
                continue
            if ka == kb:
                a_keys += 1
                b_keys += 1
                if raw_compare:
                    equal = va == vb
                else:
                    equal = (_resolve(a_txn, va, lay_a == _INTERNED, pay_a)
                             == _resolve(b_txn, vb, lay_b == _INTERNED, pay_b))
                if not equal:
                    value_diff += 1
                    _record("value_diff", ka, va, vb)
                ka, va = ca.item() if ca.next() else (None, None)
                kb, vb = cb.item() if cb.next() else (None, None)
            elif kb is None or (ka is not None and ka < kb):
                only_a += 1
                a_keys += 1
                _record("only_A", ka, va, None)
                ka, va = ca.item() if ca.next() else (None, None)
            else:
                only_b += 1
                b_keys += 1
                _record("only_B", kb, None, vb)
                kb, vb = cb.item() if cb.next() else (None, None)
        same = only_a == 0 and only_b == 0 and value_diff == 0
        return {
            "a_dir": dir_a, "b_dir": dir_b,
            "a_keys": a_keys, "b_keys": b_keys,
            "only_a": only_a, "only_b": only_b, "value_diff": value_diff,
            "layout_a": lay_a, "layout_b": lay_b,
            "same": same, "diffs": diffs,
        }
    finally:
        a_env.close()
        b_env.close()


def _fmt_summary(label: str, s: dict) -> str:
    return (f"{label}: A={s['a_keys']} B={s['b_keys']} only_A={s['only_a']} "
            f"only_B={s['only_b']} value_diff={s['value_diff']} "
            f"layout=A{s['layout_a']}/B{s['layout_b']}")


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description="纪元目录逐键对拍(只读;#682)")
    ap.add_argument("--v4", nargs=2, metavar=("DIR_A", "DIR_B"),
                    help="v4 腿两侧纪元目录(<filename>.lmdb.<epoch>)")
    ap.add_argument("--v6", nargs=2, metavar=("DIR_A", "DIR_B"),
                    help="v6 腿两侧纪元目录(<filename>.v6.lmdb.<epoch>)")
    ap.add_argument("--max-diffs", type=int, default=20,
                    help="每族最多打印的差异行数(计数不受影响)")
    ap.add_argument("--json", metavar="FILE",
                    help="把各族摘要写成机器可读 JSON(给以后的门用)")
    args = ap.parse_args(argv)
    if not args.v4 and not args.v6:
        ap.error("至少给一族:--v4 或 --v6")

    families = []
    if args.v4:
        families.append(("v4", compare_family(args.v4[0], args.v4[1],
                                              args.max_diffs)))
    if args.v6:
        families.append(("v6", compare_family(args.v6[0], args.v6[1],
                                              args.max_diffs)))

    all_same = True
    for label, s in families:
        print(_fmt_summary(label, s))
        for d in s["diffs"]:
            print(f"  {d['type']} key={d['key']} A={d['a']!r} B={d['b']!r}")
        verdict = "SAME" if s["same"] else "DIFF"
        print(verdict)
        all_same = all_same and s["same"]

    if args.json:
        payload = {label: s for label, s in families}
        with open(args.json, "w", encoding="utf-8") as f:
            json.dump(payload, f, ensure_ascii=False, indent=2)
    return 0 if all_same else 1


if __name__ == "__main__":
    sys.exit(main())
