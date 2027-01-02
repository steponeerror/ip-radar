#!/usr/bin/env python3
"""纪元目录逐键对拍(#682,#658 第三张的前置)。

给「纪元目录对」(IP 族:每族 = v4 腿一个 LMDB 目录 + v6 腿一个 LMDB
目录;键库族 --strkeys,#1865 第②步:主库 37 字节证据行键逐键逐值 +
revindex 子库),
自动认出每条腿是内联布局还是字典化布局,按键并排比,输出差异与 SAME / DIFF,
退出码 0 = SAME、1 = DIFF。只读,不改任何库。

两种行值格式各自解码(#1866 第二阶段 a;ADR 0031):
  字节捷径只在「两侧同格式且字节 = 逻辑值本身」的行上成立(IP = 内联;
  键库 = 格式 1 JSON 整行;回修评审 P1-1:格式 2 行字节只有模板号 +
  规范键,证据在 templates 子库,字节相等不代表证据相等);其余行两侧
  各按行值首字节独立解码后比逻辑值——键库格式 1 是 JSON(0x7B 起)、格式 2 是「模板号 u32 +
  规范键」(0x01 起,证据在该侧 templates 子库);IP 行值 0x5B 走现行
  JSON、0x01/0x02 走二进制(设计稿 §3.3 字节布局)。解码器是本脚本
  自带的独立实现,不调产品 _strkeys/_lmdb 的解码函数——「写的人和读
  的人不是同一份代码」才是交叉验证(裁决 R-A2 路 A;产品里当时也还
  没有这些函数)。可推导字段尾部按键还原:字段名来自源类属性
  derivable_fields(裁决 R-A1 路 A,调用方传字段名;今天的产品还没
  有该属性,取到空元组 = 不还原,行里真有尾部时退出码 2,不静默解错)。

迁移口径:#1866 各票的验收都靠「逻辑相同、文件不同」——同格式两侧
原始字节相等的路就是今天的严格口径,格式迁移那一次才走两侧各自解码。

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
所以对拍的参照库要由起点提交现建,不要直接拿镜像里的现役库(哪版代码
建的不知道);两侧背靠背现建,差异才只可能来自被测的改动。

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
import struct
import sys
from pathlib import Path

import lmdb
import orjson

# 命名库描述符键(落在主库键空间,不是数据;#658 G1 口径:各侧独立跳过,
# 计数进摘要、不进对齐)。pidx 提交前 drop,正常产物只有 payloads;
# pidx 4 字节与旧格式 v4 数据键同宽,故跳过要加宽度护栏(_is_desc)。
DESC_KEYS = frozenset({b"payloads", b"pidx"})

# 行值格式首字节(#1866 a;键库 = 设计稿 §2.1,IP = 设计稿 §3.3):
_KEYS_FMT1_FIRST = 0x7B    # 键库格式 1:JSON {"e":…,"k":…}
_KEYS_FMT2_FIRST = 0x01    # 键库格式 2:模板号 u32 大端 + 规范键 UTF-8
TEMPLATES_DB = b"templates"  # 键库格式 2 的证据模板子库(键 = 模板号 u32)
_IP_JSON_FIRST = 0x5B      # IP 行值:JSON("[" 起)
_IP_BIN_V4 = 0x01          # IP 行值:二进制 v4(end 4B 大端)
_IP_BIN_V6 = 0x02          # IP 行值:二进制 v6(end 16B 大端)

# 数据键宽度(口径照 backend/scripts/plens_audit.py:_NEW_WIDTH/_OLD_WIDTH):
# 新格式 = 起点 4/16B + 前缀长尾字节 = 5/17;旧格式 = 4/16。
_DATA_WIDTHS = (4, 5, 16, 17)

# 键库(#1865 第②步给 --strkeys 加的族):证据行键 = sha256 摘要 32B +
# NUL + >I 序号 = 37 字节(backend/ipdb/_strkeys/__init__.py 头注「键的编码」);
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


def _canonical_net(key: bytes) -> str:
    """数据键 → 规范网段串 str(ip_network((起点, 前缀长)))(设计稿 §3.3
    「被剥字段按键算规范串原位填回」用的就是它);旧格式键宽 4/16(无
    前缀长字节)按 /32、/128。其余宽度 = 键不是数据键,抛给上层记差异。"""
    n = len(key)
    # strict=False(回修评审 P2:写侧 d 票 §3.3 公式同款;键带主机位时
    # strict 会抛 ValueError 被记成 decode error 假 DIFF,不静默解错但
    # 也没必要——写侧本来就按非严格归一)。
    if n == 5:
        return str(ipaddress.IPv4Network(
            (int.from_bytes(key[:4], "big"), key[4]), strict=False))
    if n == 17:
        return str(ipaddress.IPv6Network(
            (int.from_bytes(key[:16], "big"), key[16]), strict=False))
    if n == 4:
        return str(ipaddress.IPv4Network(
            (int.from_bytes(key, "big"), 32), strict=False))
    if n == 16:
        return str(ipaddress.IPv6Network(
            (int.from_bytes(key, "big"), 128), strict=False))
    raise ValueError(f"unknown data key width {n}")


def _restore_derivable(ev, rest: bytes, key: bytes,
                       derivable: tuple):
    """把「可推导字段尾部」(掩码 u16 第 i 位 = 第 i 个可推导字段带了原
    串,其后按置位顺序 [长度 u8 + 原串];设计稿 §3.3)还原进证据:置位
    用原串,没置位而证据里是 None 的填按键算的规范串。只做 ev[名] = 值
    的赋值,不删键、不重建 dict——键序才是原来的。rest 非空而 derivable
    为空 = 字段名未知(注册表没命中或没这属性),抛 ValueError,由
    main 打一行退 2——静默按无尾部解会解错,不行。掩码里超出
    len(derivable) 的位、或尾部字节没读完 = 字节布局对不上,同样抛。
    ev 为「恰一个 dict 的 list」(A 家族存盘形状,与产品写侧
    _strip_derivable 对偶,#1866 PR-3 I-P3)= 还原里面那个 dict,外层
    形状不变;其余非 dict 形 = 原样返回(没有 named 字段可填)。"""
    if isinstance(ev, list):
        if len(ev) == 1 and isinstance(ev[0], dict):
            ev[0] = _restore_derivable(ev[0], rest, key, derivable)
        elif rest and derivable:
            raise ValueError(
                "row has derivable tail but evidence is not a single object")
        return ev
    if not rest:
        if derivable:
            for name in derivable:
                if ev.get(name) is None:
                    ev[name] = _canonical_net(key)
        return ev
    if not derivable:
        raise ValueError("row has derivable tail but field names unknown")
    mask = struct.unpack_from(">H", rest, 0)[0]
    if mask >> len(derivable):
        raise ValueError(f"derivable tail mask {mask:#06x} has bits beyond "
                         f"{len(derivable)} known fields")
    cur = 2
    for i, name in enumerate(derivable):
        if mask & (1 << i):
            if cur >= len(rest):
                raise ValueError("derivable tail truncated (length byte)")
            n = rest[cur]
            chunk = rest[cur + 1:cur + 1 + n]
            if len(chunk) != n:
                raise ValueError("derivable tail truncated (string bytes)")
            ev[name] = chunk.decode("utf-8")
            cur += 1 + n
        elif ev.get(name) is None:
            ev[name] = _canonical_net(key)
    if cur != len(rest):
        raise ValueError(f"derivable tail has {len(rest) - cur} unread bytes")
    return ev


def _decode_ip_row(txn, raw: bytes, interned: bool, pay_db, key: bytes,
                   derivable: tuple) -> tuple[int, object]:
    """单行 IP 行值解码(独立实现,不调产品 _lmdb.decode_value;裁决
    R-A2 路 A):JSON 行(首字节 0x5B)走现行 _resolve(无尾部);二进制
    行(首字节 0x01/0x02)= end(4/16B 大端)+ 载荷(字典化 = 引用号 u32(载荷子库键
    8B 大端的低 4 字节,d 票钉死后两边同读)/内联 = 长度 u16 + orjson
    字节)+ 可选可推导字段尾部。引用缺失照 _resolve 记 None 不抛。"""
    if not raw:
        raise ValueError("empty row value")
    first = raw[0]
    if first == _IP_JSON_FIRST:
        return _resolve(txn, raw, interned, pay_db)
    if first == _IP_BIN_V4:
        end, pos = int.from_bytes(raw[1:5], "big"), 5
    elif first == _IP_BIN_V6:
        end, pos = int.from_bytes(raw[1:17], "big"), 17
    else:
        raise ValueError(f"unknown row format {first:#04x}")
    if interned:
        if pos + 4 > len(raw):
            raise ValueError("interned row truncated (payload ref)")
        ref = struct.unpack_from(">I", raw, pos)[0]
        pos += 4
        raw_pay = txn.get(ref.to_bytes(8, "big"), db=pay_db)
        ev = orjson.loads(raw_pay) if raw_pay is not None else None
        rest = raw[pos:]
    else:
        if pos + 2 > len(raw):
            raise ValueError("inline row truncated (payload length)")
        n = struct.unpack_from(">H", raw, pos)[0]
        pos += 2
        payload = raw[pos:pos + n]
        if len(payload) != n:
            raise ValueError("inline row truncated (payload bytes)")
        ev = orjson.loads(payload)
        rest = raw[pos + n:]
    if ev is not None:
        ev = _restore_derivable(ev, rest, key, derivable)
    return end, ev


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


def _fmt_of_row(raw: bytes) -> str:
    """摘要里 fmt=A…/B… 用的行值格式名(首行首字节;#1866 a)。空值
    返回 "empty"(坏字节照实进摘要,不让摘要本身崩)。"""
    if not raw:
        return "empty"
    first = raw[0]
    if first == _IP_JSON_FIRST:
        return "json"
    if first == _IP_BIN_V4:
        return "bin4"
    if first == _IP_BIN_V6:
        return "bin6"
    return f"{first:#04x}"


def compare_family(dir_a: str, dir_b: str, max_diffs: int,
                   derivable: tuple = ()) -> dict:
    """按键序流式并走两库,返回摘要 dict(含 diff 明细,每类截到 max_diffs)。
    derivable = 该族源的可推导字段名元组(R-A1 路 A:调用方按纪元目录
    名到注册表里查源取 derivable_fields;产品还没有该属性时为空元组)。"""
    a_env = lmdb.open(dir_a, readonly=True, lock=False, subdir=True, max_dbs=8)
    b_env = lmdb.open(dir_b, readonly=True, lock=False, subdir=True, max_dbs=8)
    try:
        lay_a, pay_a = detect_layout(a_env)
        lay_b, pay_b = detect_layout(b_env)
        a_txn, b_txn = a_env.begin(), b_env.begin()
        ca, cb = a_txn.cursor(), b_txn.cursor()
        ka, va = ca.item() if ca.first() else (None, None)
        kb, vb = cb.item() if cb.first() else (None, None)
        a_keys = b_keys = only_a = only_b = value_diff = 0
        key_width_a = key_width_b = None   # 首条数据键宽度(判格式错配)
        fmt_a: str | None = None           # 首行行值格式(json/bin4/bin6)
        fmt_b: str | None = None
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
                if fmt_a is None:
                    fmt_a, fmt_b = _fmt_of_row(va), _fmt_of_row(vb)
                if va == vb and lay_a == _INLINE and lay_b == _INLINE:
                    # 原始字节全等且两侧都是内联(字节 = 逻辑值本身)即过;
                    # 字典化行的字节是 [end, ref_id],ref_id 是各库自己的
                    # 编号——字节相等而载荷不同、字节不等而证据相同都可能。
                    equal = True
                else:
                    # 各侧独立解码后比逻辑值(end + 证据序列化字节 = 键序
                    # 也在内;Python 字典 == 不看键序,所以比 dumps 字节)。
                    err_a = err_b = None
                    ra = rb = None
                    try:
                        ra = _decode_ip_row(a_txn, va, lay_a == _INTERNED,
                                            pay_a, ka, derivable)
                    except (ValueError, struct.error) as e:
                        if "field names unknown" in str(e):
                            raise   # 尾部非空而字段名未知:不静默,退 2(main 接)
                        ra = None
                        err_a = f"decode error (A): {e}"
                    try:
                        rb = _decode_ip_row(b_txn, vb, lay_b == _INTERNED,
                                            pay_b, kb, derivable)
                    except (ValueError, struct.error) as e:
                        if "field names unknown" in str(e):
                            raise
                        rb = None
                        err_b = f"decode error (B): {e}"
                    if err_a or err_b:
                        equal = False
                    else:
                        equal = (ra[0] == rb[0]
                                 and orjson.dumps(ra[1]) == orjson.dumps(rb[1]))
                if not equal:
                    value_diff += 1
                    da_ = (err_a.encode() if err_a else
                           (orjson.dumps([ra[0], ra[1]]) if ra else va))[:80]
                    db_ = (err_b.encode() if err_b else
                           (orjson.dumps([rb[0], rb[1]]) if rb else vb))[:80]
                    _record("value_diff", ka, da_, db_)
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
            "fmt_a": fmt_a, "fmt_b": fmt_b,
            "same": same, "diffs": diffs,
        }
    finally:
        a_env.close()
        b_env.close()


def _open_templates(env, txn=None):
    """键库格式 2 的证据模板子库句柄(设计稿 §2.1);没有 = 格式 1 库,
    返回 None(与 _index_db 同款:带 txn 打开)。"""
    try:
        return env.open_db(TEMPLATES_DB, txn=txn, create=False)
    except _NO_NAMED_DB:
        return None


def _decode_strkeys_row(txn, raw: bytes, tpl_db) -> tuple[str, dict]:
    """键库行值解码(独立实现,不调产品 _strkeys.decode_row;裁决 R-A2
    路 A):格式 1 首字节 0x7B = JSON {"e":…,"k":…};格式 2 首字节 0x01
    = 模板号 u32 大端 + 规范键 UTF-8,证据在该侧 templates 子库(值 =
    json.dumps(evidence, sort_keys=True, ensure_ascii=False,
    separators=(",", ":")),读回键序与格式 1 一致)。模板号查不到 =
    抛 ValueError(对拍记差异不中断,照 _resolve 对缺引用的处理)。其他
    首字节 = 未知格式,同样抛——回滚到旧镜像时旧代码读新格式不报错、
    只是查不到(ADR 0031「上线与回滚」第 1 点),量具必须把这种行报
    UNREADABLE,不能当成没事。"""
    if not raw:
        raise ValueError("empty row value")
    first = raw[0]
    if first == _KEYS_FMT1_FIRST:
        row = json.loads(raw)
        return row["k"], row["e"]
    if first == _KEYS_FMT2_FIRST:
        if len(raw) < 5:
            raise ValueError("fmt2 row truncated (template id)")
        tpl_id = struct.unpack_from(">I", raw, 1)[0]
        canonical = raw[5:].decode("utf-8")
        raw_tpl = txn.get(struct.pack(">I", tpl_id), db=tpl_db) if tpl_db is not None else None
        if raw_tpl is None:
            raise ValueError(f"template {tpl_id} missing in templates db")
        return canonical, json.loads(raw_tpl)
    raise ValueError(f"unknown row format {first:#04x}")


def compare_strkeys(dir_a: str, dir_b: str, max_diffs: int) -> dict:
    """键库纪元目录逐键对拍(#1865 第②步,裁决 Q3:逐键逐值;
    data.mdb 文件字节不作判据)。比两段:主库只认 37 字节证据行键;两侧
    同为格式 1(JSON 整行)且字节全等 = 捷径直过,其余(含两侧字节相等
    但都是格式 2)一律两侧各按首字节解码后比规范键与证据序列化字节
    (键序在内;#1866 a,格式 1 对格式 2 的迁移口径);再比 revindex 子库
    (键值字节全等),一侧没有子库 = DIFF 并说明哪侧。流式并走,内存
    O(1)。「空」与「读不出来」分开报:解不出来的行报 UNREADABLE(退
    出码 1),37 字节行键 0 条报 EMPTY(双空照旧 SAME 但必须打出来)。"""
    a_env = lmdb.open(dir_a, readonly=True, lock=False, subdir=True, max_dbs=2)
    b_env = lmdb.open(dir_b, readonly=True, lock=False, subdir=True, max_dbs=2)
    try:
        a_txn, b_txn = a_env.begin(), b_env.begin()
        tpl_a, tpl_b = _open_templates(a_env, a_txn), _open_templates(b_env, b_txn)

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
        decode_errors_a = decode_errors_b = 0   # 解不出来的行数(各侧独立)
        fmt_a = fmt_b = None                    # 首行的行值格式(1 / 2;空库 None)
        ga, gb = _walk_main(a_txn), _walk_main(b_txn)
        ka_va, kb_vb = next(ga, None), next(gb, None)
        while ka_va is not None or kb_vb is not None:
            if kb_vb is None or (ka_va is not None and ka_va[0] < kb_vb[0]):
                only_a += 1
                a_keys += 1
                if fmt_a is None:
                    fmt_a = _fmt_of_strkeys_row(ka_va[1])
                if not ka_va[1] or ka_va[1][0] not in (_KEYS_FMT1_FIRST, _KEYS_FMT2_FIRST):
                    decode_errors_a += 1   # 未知首字节 = UNREADABLE(各侧独立)
                if len(diffs) < max_diffs:
                    diffs.append({"type": "only_A", "key": ka_va[0].hex(),
                                  "a": ka_va[1][:80].decode("utf-8", "replace"),
                                  "b": ""})
                ka_va = next(ga, None)
            elif ka_va is None or ka_va[0] > kb_vb[0]:
                only_b += 1
                b_keys += 1
                if fmt_b is None:
                    fmt_b = _fmt_of_strkeys_row(kb_vb[1])
                if not kb_vb[1] or kb_vb[1][0] not in (_KEYS_FMT1_FIRST, _KEYS_FMT2_FIRST):
                    decode_errors_b += 1
                if len(diffs) < max_diffs:
                    diffs.append({"type": "only_B", "key": kb_vb[0].hex(),
                                  "a": "",
                                  "b": kb_vb[1][:80].decode("utf-8", "replace")})
                kb_vb = next(gb, None)
            else:
                a_keys += 1
                b_keys += 1
                if fmt_a is None:
                    fmt_a = _fmt_of_strkeys_row(ka_va[1])
                    fmt_b = _fmt_of_strkeys_row(kb_vb[1])
                if ka_va[1] == kb_vb[1] and ka_va[1][:1] == b"{":
                    # 字节捷径只留给格式 1(JSON 整行,字节 = 逻辑值本身;
                    # 回修评审 P1-1:格式 2 行字节只有模板号 + 规范键,证据
                    # 在各侧 templates 子库,字节相等不代表模板内容相等,必须
                    # 走下面的解码比较)。首字节谁也不认的行也走解码路:两侧
                    # 都解不出,decode_errors 各计一次、判 DIFF,不能因为
                    # 「字节一样」就把读不出来的库当成没事。
                    pass
                else:
                    # 原始字节不等:两侧各解码后比规范键 + 证据序列化字节
                    # (Python 字典 == 不看键序,所以比 dumps 字节;键序在
                    # 内是验收口径的一部分)。解码不出(未知格式/模板缺)
                    # = UNREADABLE,计进 decode_errors 并判 DIFF,不当
                    # 成没事(ADR 0031 回滚坑:旧代码读新库不报错只是查不到)。
                    err_a = err_b = None
                    dec_a = dec_b = None
                    try:
                        dec_a = _decode_strkeys_row(a_txn, ka_va[1], tpl_a)
                    except (ValueError, KeyError, UnicodeDecodeError,
                            struct.error, IndexError) as e:
                        err_a = f"decode error (A): {e}"
                        decode_errors_a += 1
                    try:
                        dec_b = _decode_strkeys_row(b_txn, kb_vb[1], tpl_b)
                    except (ValueError, KeyError, UnicodeDecodeError,
                            struct.error, IndexError) as e:
                        err_b = f"decode error (B): {e}"
                        decode_errors_b += 1
                    if err_a or err_b:
                        equal = False
                        da_ = (err_a.encode() if err_a else
                               orjson.dumps([dec_a[0], dec_a[1]])[:80])
                        db_ = (err_b.encode() if err_b else
                               orjson.dumps([dec_b[0], dec_b[1]])[:80])
                    else:
                        equal = (dec_a[0] == dec_b[0] and
                                 orjson.dumps(dec_a[1]) == orjson.dumps(dec_b[1]))
                        # 差异明细打解码后的 [规范键, 证据] 前 80 字节,
                        # 不打原始字节(格式 2 的模板号无对比意义)。
                        da_ = orjson.dumps([dec_a[0], dec_a[1]])[:80]
                        db_ = orjson.dumps([dec_b[0], dec_b[1]])[:80]
                    if not equal:
                        value_diff += 1
                        if len(diffs) < max_diffs:
                            diffs.append({"type": "value_diff", "key": ka_va[0].hex(),
                                          "a": da_.decode("utf-8", "replace"),
                                          "b": db_.decode("utf-8", "replace")})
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
                and index_side_missing is None and index_diff == 0
                and decode_errors_a == 0 and decode_errors_b == 0)
        return {"a_dir": dir_a, "b_dir": dir_b,
                "a_keys": a_keys, "b_keys": b_keys,
                "only_a": only_a, "only_b": only_b, "value_diff": value_diff,
                "fmt_a": fmt_a, "fmt_b": fmt_b,
                "templates_a": (a_txn.stat(db=tpl_a)["entries"]
                                if tpl_a is not None else 0),
                "templates_b": (b_txn.stat(db=tpl_b)["entries"]
                                if tpl_b is not None else 0),
                "decode_errors_a": decode_errors_a,
                "decode_errors_b": decode_errors_b,
                "index_a": index_a, "index_b": index_b,
                "index_diff": index_diff,
                "index_side_missing": index_side_missing,
                "same": same, "diffs": diffs}
    finally:
        a_env.close()
        b_env.close()


def _fmt_of_strkeys_row(raw: bytes) -> int | None:
    """键库行值格式号(首字节;1 = JSON、2 = 模板行;其他含空值 = None,
    #1866 a)。"""
    if not raw:
        return None
    first = raw[0]
    if first == _KEYS_FMT1_FIRST:
        return 1
    if first == _KEYS_FMT2_FIRST:
        return 2
    return None


def _compare_strkeys_sidecars(dir_a: str, dir_b: str) -> dict:
    """键库旁表比较(#1866 a;回修评审 P1-2 按真实布局定位):.count 是
    每 base 一份,落在 base 的父目录(_lmdb.count_path;<base>.count,
    base 不含纪元号);keys_meta.json / revindex.json 在纪元目录里面
    (_strkeys.write_keys_meta / write_index_meta 都写 Path(env_dir) /
    名字;头注明写「每纪元一份」)。keys_meta.json 全字段 = format /
    counts / total / built_at / raw_sig,revindex.json = format / source /
    psl_version / built_at / entries——随重建必变而必须剥的只有 built_at
    (时刻)与 raw_sig(raw_files_signature 带 mtime_ns,同数据重跑也不同);
    counts / total / entries / psl_version 都是数据派生,该参与判定。
    value_format / templates 是 b 票加的展示字段,两侧本来就不同(1 对
    2),只打印不判。两侧都没有某个文件 = skipped 不判;一侧有一侧没有
    = DIFF。两个纪元在同一父目录下时 .count 是同一份文件,打一行
    「同一份文件,未比」。"""
    names = (".count", "keys_meta.json", "revindex.json")
    base_a = Path(dir_a).name.rsplit(".", 1)[0]
    base_b = Path(dir_b).name.rsplit(".", 1)[0]
    parent_a = Path(dir_a).parent
    parent_b = Path(dir_b).parent
    same = True
    skipped: list[str] = []
    details: list[str] = []
    for suffix in names:
        if suffix == ".count":
            pa = parent_a / (base_a + suffix)
            pb = parent_b / (base_b + suffix)
            if pa.exists() and pb.exists() and os.path.realpath(pa) == os.path.realpath(pb):
                details.append(f"{suffix}: 同一父目录同一 base,两侧是同一份文件,未比")
                continue
        else:
            pa = Path(dir_a) / suffix
            pb = Path(dir_b) / suffix
        ea, eb = pa.exists(), pb.exists()
        if not ea and not eb:
            skipped.append(suffix)
            continue
        if ea != eb:
            same = False
            details.append(f"{suffix}: 一侧有一侧没有(A={ea} B={eb})")
            continue
        if suffix == ".count":
            ba = pa.read_bytes()
            bb = pb.read_bytes()
            if ba != bb:
                same = False
                details.append(f"{suffix}: 字节不同(A={ba!r} B={bb!r})")
        else:
            ja = json.loads(pa.read_text(encoding="utf-8"))
            jb = json.loads(pb.read_text(encoding="utf-8"))
            # 旧纪元(本票 b 之前)keys_meta 没有 value_format:缺 = 格式 1。
            def _kv(j, k):
                return j.get(k, 1 if k == "value_format" else 0)

            disp = [k for k in ("value_format", "templates")
                    if _kv(ja, k) != _kv(jb, k)]
            if disp:
                da_disp = {k: ja.get(k) for k in disp}
                db_disp = {k: jb.get(k) for k in disp}
                details.append(
                    f"{suffix}: 展示字段不同(不判): {disp} A={da_disp} B={db_disp}")
            for k in ("built_at", "raw_sig", "value_format", "templates"):
                ja.pop(k, None)
                jb.pop(k, None)
            if ja != jb:
                same = False
                details.append(f"{suffix}: 去掉时刻/签名/展示字段后 JSON 不同")
    return {"same": same, "skipped": skipped, "details": details}


def _fmt_strkeys_summary(s: dict) -> str:
    line = (f"strkeys: A={s['a_keys']} B={s['b_keys']} only_A={s['only_a']} "
            f"only_B={s['only_b']} value_diff={s['value_diff']} "
            f"index_A={s['index_a']} index_B={s['index_b']} "
            f"index_diff={s['index_diff']} fmt=A{s['fmt_a']}/B{s['fmt_b']}")
    if s["a_keys"] == 0:
        line += " EMPTY A"
    if s["b_keys"] == 0:
        line += " EMPTY B"
    if s["decode_errors_a"] or s["decode_errors_b"]:
        line += (f" UNREADABLE A={s['decode_errors_a']}"
                 f"/B={s['decode_errors_b']}")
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
    line += f" fmt=A{s['fmt_a']}/B{s['fmt_b']}"
    return line


_BACKEND = Path(__file__).resolve().parent.parent / "backend"


def _derivable_for(dirpath: str) -> tuple:
    """按纪元目录名到注册表里找源,取 derivable_fields(R-A1 路 A:
    源类属性是字段名唯一的主人;懒加载注册表,照 bench_lookup_gate.py
    头部把 backend/ 加进 sys.path)。今天的产品还没有该属性,取到空
    元组 = 不还原;import 失败或没命中打 WARNING 按空元组继续——行里
    真有尾部时 _restore_derivable 会抛,退 2,不会静默解错。"""
    base = Path(dirpath).name.rsplit(".", 1)[0]
    try:
        if str(_BACKEND) not in sys.path:
            sys.path.insert(0, str(_BACKEND))
        from ipdb import _registry
    except Exception as e:
        print(f"WARNING: derivable fields unknown for {dirpath} "
              f"(registry import failed: {e}); decoding rows without "
              f"tail restore", file=sys.stderr)
        return ()
    out: list[str] = []
    for src in _registry.sources():
        for attr in ("_lmdb_base", "_lmdb6_base"):
            fam = getattr(src, attr, None)
            if fam is not None and fam.name == base:
                out.extend(getattr(src, "derivable_fields", ()) or ())
    if not out:
        print(f"WARNING: derivable fields unknown for {dirpath}; "
              f"decoding rows without tail restore", file=sys.stderr)
        return ()
    return tuple(dict.fromkeys(out))   # 去重保序(A 侧字段在前)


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
            else:
                try:
                    sidecars = _compare_strkeys_sidecars(da, db)
                except (OSError, ValueError, json.JSONDecodeError) as e:
                    print(f"ERROR strkeys sidecars: {e}", file=sys.stderr)
                    errored = True
                    sidecars = None
                if sidecars is not None:
                    if sidecars["skipped"]:
                        print(f"sidecars=skipped(缺:{','.join(sidecars['skipped'])})")
                    for d_ in sidecars["details"]:
                        print(f"sidecars: {d_}")
                    strkeys_summary["sidecars_same"] = sidecars["same"]
                    strkeys_summary["sidecars_skipped"] = sidecars["skipped"]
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
            deriv_a = _derivable_for(da)
            deriv_b = _derivable_for(db)
            if deriv_a != deriv_b:
                print(f"提示 {label}: 两侧 derivable 字段不同 "
                      f"(A={deriv_a} B={deriv_b}),取并序", file=sys.stderr)
            deriv = tuple(dict.fromkeys(deriv_a + deriv_b))
            families.append((label, compare_family(da, db, args.max_diffs,
                                                   derivable=deriv)))
        except (lmdb.Error, OSError) as e:
            # 与 keyset_snapshot.py / plens_audit.py 同码:错误 = 2,
            # 不与 DIFF(1)混,人不再把「路径写错」当「产物不同」查。
            print(f"ERROR {label}: {e}", file=sys.stderr)
            errored = True
        except ValueError as e:
            # 尾部非空而字段名未知等解码硬错 = 用法/环境问题,退 2,
            # 不静默按无尾部解(_restore_derivable 的契约)。
            print(f"ERROR {label}: {e}", file=sys.stderr)
            errored = True

    all_same = strkeys_summary["same"] if strkeys_summary else True
    if strkeys_summary and not strkeys_summary.get("sidecars_same", True):
        all_same = False   # 旁表不同 → 退 1(任务书 §3.1 main 节)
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
