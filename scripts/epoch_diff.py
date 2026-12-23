#!/usr/bin/env python3
"""纪元目录逐键对拍(#682,#658 第三张的前置)。

给「纪元目录对」(IP 族:每族 = v4 腿一个 LMDB 目录 + v6 腿一个 LMDB
目录;键库族 --strkeys,#1865 第②步:主库 37 字节证据行键逐键逐值 +
revindex 子库),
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
    只读 env 上 open_db(b"payloads", create=False) 抛 lmdb.NotFoundError
    ——与读侧 _payloads_db(_sources/_lmdb.py)同款探测;其余异常
    (旧版/平台差异,见 _NO_NAMED_DB)留着当保险,也一律当「没有」。
  字典化产物:主库值 [end, ref_id],证据在 payloads 命名库(ref_id 8 字节
    大端 → orjson payload);pidx 提交前已 drop,主库描述符键通常只剩
    b"payloads";描述符跳过条件 = 键名命中且宽度 ∉ {4,5,16,17}
    (pidx 4 字节与旧格式 v4 数据键同宽,读侧 _prev_record 同款按宽度
    放行;两侧各计数进摘要,能看出 pidx 残留)。

比什么:只比主库的数据键和值。旁表(.count/.cov/.disjoint/.rev/.plens/.ptr)
不比——旁表走逐字节那条路(#658 第三张的 cmp_products.py;脚本在文档仓
docs/reports/2026-11-29-lookup-parallel/658/dev/pr3a/cmp_products.py,未入仓,
默认连 data.mdb 一起比,PR3b 起需加跳过开关);读侧端到端
dump 走 lookup_dump.py(文档仓 658/dev/,也不在本票范围)。

值比较口径(照 #658 三件套 compare_main.py / deref_compare.py 统一):
  内联对内联:原始字节全等。
  字典化对字典化 / 字典化对内联:两侧解引用后比 (end, evidence)——不比
    ref_id:两库各自编号,编号不同而证据相同必须判 SAME(同库同键重复
    payload 复用同一 ref_id,跨库编号顺序由插入顺序决定)。

时钟依赖源(逐键门须冻结时钟或排除,否则 DIFF 不是回归;出处:PR3a 评审
建议改 6):stopforumspam(_sources/stopforumspam.py:49,age 用建库时刻
datetime.now() 算,confidence/verdict 随建库日变,值级)、blocklist_netua
(_sources/blocklist_netua.py:119,UNBAN 到期即出库,键集随建库时刻变,
键级)。冻结时钟建库脚本在文档仓
docs/reports/2026-11-29-lookup-parallel/658/dev/pr3a/gate/frozen_rebuild_child.py。

用法:
    backend/.venv/bin/python scripts/epoch_diff.py --v4 <目录A> <目录B> \
        [--v6 <目录A> <目录B>] [--strkeys <目录A> <目录B>] \
        [--max-diffs 20] [--json <输出文件>]

输出:每族一行摘要
    <族>: A=<键数> B=<键数> only_A=<n> only_B=<n> value_diff=<n> \
        layout=A<inline|interned>/B<…> desc=A<n>/B<n> key_width=A<n>/B<n>
两侧键宽不等时追加一行「键格式错配」提示(旧格式 4/16 vs 新格式 5/17,
所有键都会错位;口径照 backend/scripts/plens_audit.py 的
_NEW_WIDTH/_OLD_WIDTH)。差异明细 --max-diffs 每类各截 N 行(键打 CIDR、
hex 备查;字典化一侧打解引用后的值前 80 字节,不打 [end, ref_id]),
末行 SAME/DIFF。
内存:Python 堆 O(1)(游标流式并走);LMDB 走 mmap,全量扫描会把两库
的页摸成驻留页,RSS ≈ 两库文件之和(干净文件页,可回收;实测
ipinfo_lite 双腿 131 万 + 199 万键约 1.0 GB)——2 GB 生产机别对
ipinfo_lite 跑。
退出码:0 = SAME,1 = DIFF,2 = 用法错(argparse)/目录打不开(lmdb 或
OS 错误)/两侧同一目录(realpath 相等,拒绝假 SAME)/JSON 写失败;
两侧双 0 键打 stderr 提示(合法情形:v4-only 源的 v6 腿;也可能是目录
填错)。路径含 .new./.cmp(staging)打 stderr 提示——门只比已提交纪元。
"""
from __future__ import annotations

import argparse
import ipaddress
import json
import os
import sys

import lmdb
import orjson

# 命名库描述符键(落在主库键空间,不是数据;#658 G1 口径:各侧独立跳过,
# 计数进摘要、不进对齐)。pidx 提交前 drop,正常产物只有 payloads;
# pidx 4 字节与旧格式 v4 数据键同宽,故跳过要加宽度护栏(_is_desc)。
DESC_KEYS = frozenset({b"payloads", b"pidx"})

# 数据键宽度(口径照 backend/scripts/plens_audit.py:_NEW_WIDTH/_OLD_WIDTH):
# 新格式 = 起点 4/16B + 前缀长尾字节 = 5/17;旧格式 = 4/16。
_DATA_WIDTHS = (4, 5, 16, 17)

# 键库(#1865 第②步给 --strkeys 加的族):证据行键 = sha256 摘要 32B +
# NUL + >I 序号 = 37 字节(backend/ipdb/_strkeys.py 头注「键的编码」);
# 建了反查索引的源主库里另有一条子库名登记项(宽度不是 37),过滤掉。
_STRKEYS_ROW_WIDTH = 37
_STRKEYS_INDEX_DB = b"revindex"

# 「没有 payloads 命名库」的抛法(create=False 本机实测 NotFoundError;
# PermissionError / ReadonlyError 是旧探测写法(create=True 被只读 env
# 拒)的抛法,留着当旧版/平台差异的保险,2026-11-30 py-lmdb 2.3.0)。
_NO_NAMED_DB = (lmdb.NotFoundError, PermissionError, lmdb.ReadonlyError)

_INLINE = "inline"
_INTERNED = "interned"


def _is_desc(key: bytes) -> bool:
    """描述符键 = 键名命中且宽度不像数据键(4/5/16/17 字节);读侧
    _prev_record(_sources/_lmdb.py)同款按宽度放行 pidx 同宽假阳性。"""
    return key in DESC_KEYS and len(key) not in _DATA_WIDTHS


def detect_layout(env) -> tuple[str, object]:
    """内联 = payloads 命名库不存在;字典化 = open_db(create=False) 成功。
    返回 (布局, payloads 句柄或 None):句柄复用,compare_family 不再
    重复 open_db。只读探测。"""
    try:
        return _INTERNED, env.open_db(b"payloads", create=False)
    except _NO_NAMED_DB:
        return _INLINE, None


def _resolve(txn, raw: bytes, interned: bool, pay_db) -> tuple[int, object]:
    """(end, evidence):内联值直接解 [end, evidence];字典化值 [end, ref_id]
    经 payloads 库解引用(deref_compare.py 同款)。ref 缺失按 None 计差异、
    不抛——读侧 resolve_evidence 此处抛 ValueError(_sources/_lmdb.py),
    对拍工具记差异不中断:坏库要能报完。"""
    end, ev = orjson.loads(raw)
    if interned:
        raw_pay = txn.get(int(ev).to_bytes(8, "big"), db=pay_db)
        ev = orjson.loads(raw_pay) if raw_pay is not None else None
    return int(end), ev


def _key_str(key: bytes) -> str:
    """数据键 → CIDR:4/5 字节 v4、16/17 字节 v6(末字节是前缀长;旧格式
    无前缀长字节,按主机路由 /32、/128);其余宽度退回 hex。"""
    n = len(key)
    if n in (4, 5):
        v = int.from_bytes(key[:4], "big")
        plen = key[4] if n == 5 else 32
        return (f"{(v >> 24) & 255}.{(v >> 16) & 255}.{(v >> 8) & 255}."
                f"{v & 255}/{plen}")
    if n in (16, 17):
        plen = key[16] if n == 17 else 128
        return f"{ipaddress.IPv6Address(int.from_bytes(key[:16], 'big')).compressed}/{plen}"
    return key.hex()


def _display(raw: bytes | None, resolved, raw_compare: bool) -> bytes:
    """差异明细里的值:内联对内联打原始字节;解引用路径打解引用后的
    (end, evidence),不打 [end, ref_id](ref_id 编号无对比意义)。"""
    if raw_compare or resolved is None:
        return (raw or b"")[:80]
    end, ev = resolved
    return orjson.dumps([end, ev])[:80]


def compare_family(dir_a: str, dir_b: str, max_diffs: int) -> dict:
    """按键序流式并走两库,返回摘要 dict(含 diff 明细,每类截到 max_diffs)。"""
    a_env = lmdb.open(dir_a, readonly=True, lock=False, subdir=True, max_dbs=8)
    b_env = lmdb.open(dir_b, readonly=True, lock=False, subdir=True, max_dbs=8)
    try:
        lay_a, pay_a = detect_layout(a_env)
        lay_b, pay_b = detect_layout(b_env)
        raw_compare = lay_a == _INLINE and lay_b == _INLINE
        a_txn, b_txn = a_env.begin(), b_env.begin()
        ca, cb = a_txn.cursor(), b_txn.cursor()
        ka, va = ca.item() if ca.first() else (None, None)
        kb, vb = cb.item() if cb.first() else (None, None)
        a_keys = b_keys = only_a = only_b = value_diff = 0
        key_width_a = key_width_b = None   # 首条数据键宽度(判格式错配)
        desc_a = desc_b = 0
        shown = {"only_A": 0, "only_B": 0, "value_diff": 0}
        diffs: list[dict] = []

        def _record(kind: str, key: bytes, da_: bytes, db_: bytes):
            if shown[kind] < max_diffs:   # 每类各截 max_diffs,不共池
                shown[kind] += 1
                diffs.append({
                    "key": key.hex(),
                    "key_str": _key_str(key),
                    "type": kind,
                    "a": da_.decode("utf-8", "replace"),
                    "b": db_.decode("utf-8", "replace"),
                })

        while ka is not None or kb is not None:
            if _is_desc(ka):              # 描述符键:各侧独立跳过,只计数
                desc_a += 1
                ka, va = ca.item() if ca.next() else (None, None)
                continue
            if _is_desc(kb):
                desc_b += 1
                kb, vb = cb.item() if cb.next() else (None, None)
                continue
            if ka == kb:
                a_keys += 1
                b_keys += 1
                if key_width_a is None:
                    key_width_a = len(ka)
                    key_width_b = len(kb)
                if raw_compare:
                    ra = rb = None
                    equal = va == vb
                else:
                    ra = _resolve(a_txn, va, lay_a == _INTERNED, pay_a)
                    rb = _resolve(b_txn, vb, lay_b == _INTERNED, pay_b)
                    equal = ra == rb
                if not equal:
                    value_diff += 1
                    _record("value_diff", ka,
                            _display(va, ra, raw_compare),
                            _display(vb, rb, raw_compare))
                ka, va = ca.item() if ca.next() else (None, None)
                kb, vb = cb.item() if cb.next() else (None, None)
            elif kb is None or (ka is not None and ka < kb):
                only_a += 1
                a_keys += 1
                if key_width_a is None:
                    key_width_a = len(ka)
                _record("only_A", ka, _display(va, None, True), b"")
                ka, va = ca.item() if ca.next() else (None, None)
            else:
                only_b += 1
                b_keys += 1
                if key_width_b is None:
                    key_width_b = len(kb)
                _record("only_B", kb, b"", _display(vb, None, True))
                kb, vb = cb.item() if cb.next() else (None, None)
        same = only_a == 0 and only_b == 0 and value_diff == 0
        return {
            "a_dir": dir_a, "b_dir": dir_b,
            "a_keys": a_keys, "b_keys": b_keys,
            "only_a": only_a, "only_b": only_b, "value_diff": value_diff,
            "layout_a": lay_a, "layout_b": lay_b,
            "key_width_a": key_width_a, "key_width_b": key_width_b,
            "desc_a": desc_a, "desc_b": desc_b,
            "same": same, "diffs": diffs,
        }
    finally:
        a_env.close()
        b_env.close()


def compare_strkeys(dir_a: str, dir_b: str, max_diffs: int) -> dict:
    """键库纪元目录逐键对拍(#1865 第②步,裁决 Q3:逐键逐值字节相同;
    data.mdb 文件字节不作判据)。比两段:主库只认 37 字节证据行键、值
    原始字节全等(子库名登记项天然被宽度过滤);再比 revindex 子库
    (键值字节全等),一侧没有子库 = DIFF 并说明哪侧(建库代码版本或
    反查开关不同,不是数据差异)。流式并走,内存 O(1)。"""
    a_env = lmdb.open(dir_a, readonly=True, lock=False, subdir=True, max_dbs=2)
    b_env = lmdb.open(dir_b, readonly=True, lock=False, subdir=True, max_dbs=2)
    try:
        a_txn, b_txn = a_env.begin(), b_env.begin()

        def _index_db(env, txn):
            try:
                return env.open_db(_STRKEYS_INDEX_DB, txn=txn, create=False)
            except _NO_NAMED_DB:
                return None

        idx_a = _index_db(a_env, a_txn)
        idx_b = _index_db(b_env, b_txn)
        diffs: list[dict] = []

        def _walk_main(txn):
            for k, v in txn.cursor():
                if len(k) != _STRKEYS_ROW_WIDTH or k[32:33] != b"\x00":
                    continue          # 子库登记项等非证据行键
                yield k, v

        only_a = only_b = value_diff = 0
        a_keys = b_keys = 0
        ga, gb = _walk_main(a_txn), _walk_main(b_txn)
        ka_va, kb_vb = next(ga, None), next(gb, None)
        while ka_va is not None or kb_vb is not None:
            if kb_vb is None or (ka_va is not None and ka_va[0] < kb_vb[0]):
                only_a += 1
                a_keys += 1
                if len(diffs) < max_diffs:
                    diffs.append({"type": "only_A", "key": ka_va[0].hex(),
                                  "a": ka_va[1][:80].decode("utf-8", "replace"),
                                  "b": ""})
                ka_va = next(ga, None)
            elif ka_va is None or ka_va[0] > kb_vb[0]:
                only_b += 1
                b_keys += 1
                if len(diffs) < max_diffs:
                    diffs.append({"type": "only_B", "key": kb_vb[0].hex(),
                                  "a": "",
                                  "b": kb_vb[1][:80].decode("utf-8", "replace")})
                kb_vb = next(gb, None)
            else:
                a_keys += 1
                b_keys += 1
                if ka_va[1] != kb_vb[1]:
                    value_diff += 1
                    if len(diffs) < max_diffs:
                        diffs.append({"type": "value_diff", "key": ka_va[0].hex(),
                                      "a": ka_va[1][:80].decode("utf-8", "replace"),
                                      "b": kb_vb[1][:80].decode("utf-8", "replace")})
                ka_va = next(ga, None)
                kb_vb = next(gb, None)

        index_a = index_b = index_diff = 0
        if idx_a is None and idx_b is None:
            index_side_missing = None
        elif idx_a is None:
            index_side_missing = "A"
        elif idx_b is None:
            index_side_missing = "B"
        else:
            index_side_missing = None
            ca, cb = a_txn.cursor(idx_a), b_txn.cursor(idx_b)
            ia = ca.item() if ca.first() else None
            ib = cb.item() if cb.first() else None
            while ia is not None or ib is not None:
                if ib is None or (ia is not None and ia[0] < ib[0]):
                    index_a += 1
                    index_diff += 1
                    if len(diffs) < max_diffs:
                        diffs.append({"type": "index_only_A", "key": ia[0].hex(),
                                      "a": "", "b": ""})
                    ia = ca.item() if ca.next() else None
                elif ia is None or ia[0] > ib[0]:
                    index_b += 1
                    index_diff += 1
                    if len(diffs) < max_diffs:
                        diffs.append({"type": "index_only_B", "key": ib[0].hex(),
                                      "a": "", "b": ""})
                    ib = cb.item() if cb.next() else None
                else:
                    index_a += 1
                    index_b += 1
                    if ia[1] != ib[1]:
                        index_diff += 1
                        if len(diffs) < max_diffs:
                            diffs.append({"type": "index_value_diff",
                                          "key": ia[0].hex(), "a": "", "b": ""})
                    ia = ca.item() if ca.next() else None
                    ib = cb.item() if cb.next() else None
        same = (only_a == 0 and only_b == 0 and value_diff == 0
                and index_side_missing is None and index_diff == 0)
        return {"a_dir": dir_a, "b_dir": dir_b,
                "a_keys": a_keys, "b_keys": b_keys,
                "only_a": only_a, "only_b": only_b, "value_diff": value_diff,
                "index_a": index_a, "index_b": index_b,
                "index_diff": index_diff,
                "index_side_missing": index_side_missing,
                "same": same, "diffs": diffs}
    finally:
        a_env.close()
        b_env.close()


def _fmt_strkeys_summary(s: dict) -> str:
    line = (f"strkeys: A={s['a_keys']} B={s['b_keys']} only_A={s['only_a']} "
            f"only_B={s['only_b']} value_diff={s['value_diff']} "
            f"index_A={s['index_a']} index_B={s['index_b']} "
            f"index_diff={s['index_diff']}")
    if s["index_side_missing"]:
        line += f"  子库缺失侧={s['index_side_missing']}(一侧没建 revindex)"
    return line


def _fmt_summary(label: str, s: dict) -> str:
    line = (f"{label}: A={s['a_keys']} B={s['b_keys']} only_A={s['only_a']} "
            f"only_B={s['only_b']} value_diff={s['value_diff']} "
            f"layout=A{s['layout_a']}/B{s['layout_b']} "
            f"desc=A{s['desc_a']}/B{s['desc_b']} "
            f"key_width=A{s['key_width_a']}/B{s['key_width_b']}")
    if s["key_width_a"] != s["key_width_b"]:
        line += "  键格式错配(旧 4/16 vs 新 5/17),所有键都会错位"
    return line


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description="纪元目录逐键对拍(只读;#682)")
    ap.add_argument("--v4", nargs=2, metavar=("DIR_A", "DIR_B"),
                    help="v4 腿两侧纪元目录(<filename>.lmdb.<epoch>)")
    ap.add_argument("--v6", nargs=2, metavar=("DIR_A", "DIR_B"),
                    help="v6 腿两侧纪元目录(<filename>.v6.lmdb.<epoch>)")
    ap.add_argument("--strkeys", nargs=2, metavar=("DIR_A", "DIR_B"),
                    help="键库两侧纪元目录(#1865 第②步;<file>.strkeys.lmdb.<epoch>)")
    ap.add_argument("--max-diffs", type=int, default=20,
                    help="每族最多打印的差异行数(计数不受影响)")
    ap.add_argument("--json", metavar="FILE",
                    help="把各族摘要写成机器可读 JSON(给以后的门用)")
    args = ap.parse_args(argv)
    if not args.v4 and not args.v6 and not args.strkeys:
        ap.error("至少给一族:--v4 / --v6 / --strkeys")

    pairs = []
    if args.v4:
        pairs.append(("v4", args.v4))
    if args.v6:
        pairs.append(("v6", args.v6))

    errored = False
    families = []
    strkeys_summary = None
    if args.strkeys:
        da, db = args.strkeys
        if os.path.realpath(da) == os.path.realpath(db):
            print(f"ERROR strkeys: 两侧目录 realpath 相同({da}),"
                  f"拒绝比对", file=sys.stderr)
            errored = True
        elif any(t in d for d in (da, db) for t in (".new.", ".cmp")):
            print("提示 strkeys: 路径含 .new./.cmp(staging 目录);"
                  "门只比已提交纪元", file=sys.stderr)
        else:
            try:
                strkeys_summary = compare_strkeys(da, db, args.max_diffs)
            except (lmdb.Error, OSError) as e:
                print(f"ERROR strkeys: {e}", file=sys.stderr)
                errored = True
    for label, (da, db) in pairs:
        if os.path.realpath(da) == os.path.realpath(db):
            # 假 SAME 守卫:同一份库(或软链到同一处)自己比自己恒 SAME。
            print(f"ERROR {label}: 两侧目录 realpath 相同({da}),"
                  f"拒绝比对", file=sys.stderr)
            errored = True
            continue
        if any(t in d for d in (da, db) for t in (".new.", ".cmp")):
            print(f"提示 {label}: 路径含 .new./.cmp(staging 目录);"
                  f"门只比已提交纪元", file=sys.stderr)
        try:
            families.append((label, compare_family(da, db, args.max_diffs)))
        except (lmdb.Error, OSError) as e:
            # 与 keyset_snapshot.py / plens_audit.py 同码:错误 = 2,
            # 不与 DIFF(1)混,人不再把「路径写错」当「产物不同」查。
            print(f"ERROR {label}: {e}", file=sys.stderr)
            errored = True

    all_same = strkeys_summary["same"] if strkeys_summary else True
    if strkeys_summary:
        if strkeys_summary["a_keys"] == 0 and strkeys_summary["b_keys"] == 0:
            print("提示 strkeys: 两侧都 0 键(双空),核对目录", file=sys.stderr)
        print(_fmt_strkeys_summary(strkeys_summary))
        for d in strkeys_summary["diffs"]:
            print(f"  {d['type']} key={d['key']} A={d['a']!r} B={d['b']!r}")
        verdict = "SAME" if strkeys_summary["same"] else "DIFF"
        print(verdict)
    for label, s in families:
        if s["a_keys"] == 0 and s["b_keys"] == 0:
            # 双空多半合法(v4-only 源的 v6 腿),但也可能是目录填错——
            # 提示不拒绝(keyset_snapshot.py 的「拒绝空快照」守卫在这里
            # 不可用:真 v4-only 源的 v6 腿本来就双空)。
            print(f"提示 {label}: 两侧都 0 键(双空),核对目录", file=sys.stderr)
        print(_fmt_summary(label, s))
        for d in s["diffs"]:
            print(f"  {d['type']} key={d['key_str']}({d['key']}) "
                  f"A={d['a']!r} B={d['b']!r}")
        verdict = "SAME" if s["same"] else "DIFF"
        print(verdict)
        all_same = all_same and s["same"]

    if args.json:
        payload = {"same": all_same and not errored}
        if strkeys_summary:
            payload["strkeys"] = strkeys_summary
        payload.update({label: s for label, s in families})
        try:
            with open(args.json, "w", encoding="utf-8") as f:
                json.dump(payload, f, ensure_ascii=False, indent=2)
        except OSError as e:
            print(f"ERROR json: {e}", file=sys.stderr)
            return 2
    if errored:
        return 2
    return 0 if all_same else 1


if __name__ == "__main__":
    sys.exit(main())
