# backend/tests/core/test_lmdb_binary_codec.py
"""#1866 PR-3 I-P1(读侧认二进制行值)的一致性钉。

行值布局的唯一权威注释在 ``ipdb._sources._lmdb`` 的 ``ROW_JSON_FIRST`` /
``ROW_BIN_V4`` / ``ROW_BIN_V6`` 常量组;本文件只消费,不另抄一份布局说明。

判别裁决(2026-12-24 主会话裁决 A):二进制行是引用行还是内联行从纪元
推导——该纪元有 payloads 子库(``_payloads_db`` 不为 None)⇒ 按引用号解;
没有 ⇒ 按内联解。**不许**「先试内联再回退引用」的启发式:ref_id 是顺序
分配的,162683 = 0x00027B7B 后两字节恰是 ``{}``、154973 = 0x00025D5D 恰是
``[]``,启发式会把这两行静默解成空证据(test_binary_ref_collision_ids_…
钉死)。前提「一个纪元里行格式均匀」由 test_epoch_uniformity… 钉住。
"""
import ipaddress
import struct
from pathlib import Path

import lmdb
import orjson
import pytest

from ipdb._scan import open_unit_scanner
from ipdb._sources._lmdb import (
    HARVEST_REV,
    ROW_BIN_V4,
    ROW_BIN_V6,
    ROW_JSON_FIRST,
    _end_int,
    _payloads_db,
    decode_value,
    detect_disjoint,
    encode_key,
    encode_key6,
    encode_row_inline,
    encode_row_ref,
    encode_value,
    lookup,
    open_env_read,
    read_ptr,
    read_row,
    rebuild_lmdb,
)


# ── 手工拼字节帮手(任务书 §5.3:帮手放测试文件里)────────────

def _first(ver):
    return ROW_BIN_V6 if ver == 6 else ROW_BIN_V4


def _end_bytes(end, ver):
    return int(end).to_bytes(16 if ver == 6 else 4, "big")


def _bin_ref(end, ver, ref, tail=b""):
    """引用行:首字节 + end + 引用号 u32 大端 + 可推导字段尾部。"""
    return (bytes([_first(ver)]) + _end_bytes(end, ver)
            + struct.pack(">I", ref) + tail)


def _bin_inline(end, ver, payload, tail=b""):
    """内联行:首字节 + end + 载荷长度 u16 + orjson 载荷 + 尾部。"""
    return (bytes([_first(ver)]) + _end_bytes(end, ver)
            + struct.pack(">H", len(payload)) + payload + tail)


def _tail(pairs, derivable):
    """可推导字段尾部:掩码 u16(第 i 位 = 第 i 个字段带原串)+ 按置位
    顺序 [长度 u8 + 原串 UTF-8]。"""
    mask = 0
    chunks = b""
    for name, raw in pairs:
        i = derivable.index(name)
        mask |= 1 << i
        b = raw.encode("utf-8")
        chunks += bytes([len(b)]) + b
    return struct.pack(">H", mask) + chunks


# ── 手搭库帮手 ──────────────────────────────────────────────

def _write_env(path, main_items, pay_items=()):
    """手搭一个 env 目录:main_items = [(键, 行值)];pay_items 非空时
    打开 payloads 子库并写入(= 纪元字典化)。"""
    d = Path(path)
    d.mkdir(parents=True)
    env = lmdb.open(str(d), map_size=1 << 24, max_dbs=2, subdir=True)
    pay = env.open_db(b"payloads") if pay_items else None
    with env.begin(write=True) as txn:
        for k, v in main_items:
            txn.put(k, v)
        for k, v in pay_items:
            txn.put(k, v, db=pay)
    env.close()
    return d


def _open(path):
    return lmdb.open(str(path), map_size=1 << 24, max_dbs=2, subdir=True,
                     readonly=True, lock=False)


def _int4(ip):
    return int(ipaddress.IPv4Address(ip))


def _key4(ip, plen=None):
    return encode_key(_int4(ip)) if plen is None else encode_key(_int4(ip), plen)


def _end_of(cidr):
    n = ipaddress.ip_network(cidr, strict=False)
    return int(n.broadcast_address)


# ── T1 二进制内联行解码 ─────────────────────────────────────

def test_binary_inline_roundtrip_v4_v6():
    ev = {"verdict": "malicious", "reliability": 0.9}
    raw4 = _bin_inline(_end_of("1.2.3.0/24"), 4, orjson.dumps(ev))
    assert raw4[0] == ROW_BIN_V4
    assert _end_int(raw4) == _end_of("1.2.3.0/24")
    end, got = decode_value(raw4, interned=False)
    assert end == _end_of("1.2.3.0/24") and got == ev
    # v6:end 超过 2^64−1 也对
    end6 = (1 << 96) + 5
    raw6 = _bin_inline(end6, 6, orjson.dumps(ev))
    assert raw6[0] == ROW_BIN_V6
    assert _end_int(raw6) == end6
    assert decode_value(raw6, interned=False) == (end6, ev)


# ── T2 二进制引用行解码与解引用 ─────────────────────────────

def test_binary_ref_roundtrip_resolves_via_payloads(tmp_path):
    ev = {"verdict": "bad"}
    ref = 7
    raw = _bin_ref(_end_of("9.9.9.0/24"), 4, ref)
    end, got = decode_value(raw, interned=True)
    assert end == _end_of("9.9.9.0/24") and got == ref   # 引用号 int
    d = _write_env(tmp_path / "ref.lmdb",
                   [(_key4("9.9.9.0", 24), raw)],
                   pay_items=[(ref.to_bytes(8, "big"), orjson.dumps(ev))])
    env = _open(d)
    with env.begin() as txn:
        key = _key4("9.9.9.0", 24)
        end2, ev2 = read_row(txn, key, txn.get(key),
                             derivable=(), pay_db=_payloads_db(env, txn))
    assert end2 == _end_of("9.9.9.0/24") and ev2 == ev
    env.close()
    # 引用行查不到对应载荷必须抛错,不许静默返回空证据(裁决硬要求①)
    d2 = _write_env(tmp_path / "ref-miss.lmdb",
                    [(_key4("9.9.9.0", 24), raw)])
    env2 = _open(d2)
    with env2.begin() as txn:
        key = _key4("9.9.9.0", 24)
        with pytest.raises(ValueError):
            read_row(txn, key, txn.get(key),
                     derivable=(), pay_db=_payloads_db(env2, txn))
    env2.close()


def test_binary_ref_collision_ids_decode_as_refs(tmp_path):
    """裁决硬要求②:顺序 ref_id 里 162683(0x00027B7B,后两字节恰是
    ``{}``)与 154973(0x00025D5D,``[]``)在字典化纪元必须解成各自真正
    的载荷——钉死「不许先试内联再回退引用」的启发式。"""
    pay_items = []
    main_items = []
    for cidr, ref in (("1.0.0.0/24", 162683), ("2.0.0.0/24", 154973)):
        ev = {"verdict": f"real-{ref}"}
        pay_items.append((ref.to_bytes(8, "big"), orjson.dumps(ev)))
        main_items.append((_key4(cidr.rsplit("/", 1)[0], 24),
                           _bin_ref(_end_of(cidr), 4, ref)))
    d = _write_env(tmp_path / "collide.lmdb", main_items, pay_items=pay_items)
    env = _open(d)
    with env.begin() as txn:
        for (key, _), ref in zip(main_items, (162683, 154973)):
            end, ev = read_row(txn, key, txn.get(key),
                               derivable=(), pay_db=_payloads_db(env, txn))
            assert ev == {"verdict": f"real-{ref}"}
    env.close()


# ── T3 老 JSON 行读出来一个字节不变 ─────────────────────────

def test_json_row_still_decodes(tmp_path):
    ev4 = {"v": "a"}
    raw4 = encode_value(_end_of("1.2.3.0/24"), ev4)
    assert raw4[0] == ROW_JSON_FIRST
    assert _end_int(raw4) == _end_of("1.2.3.0/24")
    assert decode_value(raw4) == (_end_of("1.2.3.0/24"), ev4)
    # v6 带引号的 end(>64-bit)
    end6 = (1 << 96) + 5
    raw6 = encode_value(end6, {"v": "b"})
    assert decode_value(raw6) == (end6, {"v": "b"})
    # JSON 行里可推导字段的值是 None 时读回来还是 None(不还原)
    raw_none = encode_value(_end_of("1.2.3.0/24"),
                            {"_net": None, "v": "c"})
    d = _write_env(tmp_path / "json.lmdb",
                   [(_key4("1.2.3.0", 24), raw_none)])
    env = _open(d)
    with env.begin() as txn:
        key = _key4("1.2.3.0", 24)
        end, ev = read_row(txn, key, txn.get(key),
                           derivable=("_net",),
                           pay_db=_payloads_db(env, txn))
    assert end == _end_of("1.2.3.0/24")
    assert ev == {"_net": None, "v": "c"}      # None 不被填成规范串
    env.close()


# ── T4 两种格式下 lookup 输出逐字节相同 ─────────────────────

NESTED = [("10.0.0.0/8", {"v": "parent"}),
          ("10.1.0.0/16", {"v": "mid"}),
          ("10.1.2.0/24", {"v": "leaf"}),
          ("20.0.0.0/16", {"v": "other"})]
DISJOINT = [("10.0.0.0/24", {"v": "a"}), ("10.1.0.0/24", {"v": "b"}),
            ("20.0.0.0/16", {"v": "c"})]


def _binary_env(tmp_path, records, name):
    """records 逐条手工写成新格式键 + 二进制内联行的库(逻辑值与 JSON
    库同源)。"""
    items = []
    for cidr, ev in records:
        net = ipaddress.ip_network(cidr, strict=False)
        start = int(net.network_address)
        plen = net.prefixlen
        items.append((encode_key(start, plen),
                      _bin_inline(_end_of(cidr), 4, orjson.dumps(ev))))
    return _write_env(tmp_path / f"{name}-bin.lmdb", items)


def test_lookup_disjoint_and_nested_paths_identical_across_formats(
        tmp_path):
    for records, name, flag in ((NESTED, "nested", False),
                                (DISJOINT, "disjoint", True)):
        base = tmp_path / f"{name}.lmdb"
        rebuild_lmdb(iter(records), base, on_commit=lambda e, d: None)
        env_json = open_env_read(
            base.parent / f"{base.name}.{read_ptr(base)}")
        env_bin = _open(_binary_env(tmp_path, records, name))
        for ip, hit in (("10.1.2.9", True), ("10.1.9.9", True),
                        ("10.9.9.9", True), ("20.0.0.5", True),
                        ("11.0.0.1", False), ("21.0.0.1", False)):
            ip_int = _int4(ip)
            a = lookup(env_json, ip_int, disjoint=flag)
            b = lookup(env_bin, ip_int, disjoint=flag)
            if not hit:
                assert a is None and b is None
            else:
                assert orjson.dumps(a) == orjson.dumps(b), (ip, name)
        env_json.close()
        env_bin.close()


# ── T5 JSON 行混在二进制库里照读 ────────────────────────────

def test_json_row_mixed_in_binary_env(tmp_path):
    """内联行超长回落 JSON(写侧 I-P2)产出的 ``[`` 开头行,混在二进制
    行里必须照读(读侧不区分同库混排)。"""
    ev_bin = {"v": "bin"}
    ev_json = {"v": "json", "big": "x" * 70000}
    items = [(_key4("1.0.0.1"),
              _bin_inline(_int4("1.0.0.1"), 4, orjson.dumps(ev_bin))),
             (_key4("1.0.0.2"),
              encode_value(_int4("1.0.0.2"), ev_json))]
    d = _write_env(tmp_path / "mixed.lmdb", items)
    env = _open(d)
    with env.begin() as txn:
        for ip, ev in (("1.0.0.1", ev_bin), ("1.0.0.2", ev_json)):
            key = _key4(ip)
            end, got = read_row(txn, key, txn.get(key),
                                derivable=(), pay_db=_payloads_db(env, txn))
            assert end == _int4(ip) and got == ev
    env.close()


# ── T6 全规范串、无尾部还原 ─────────────────────────────────

def test_restore_all_canonical_no_tail(tmp_path):
    derivable = ("_net",)
    payload = orjson.dumps({"country_code": "US", "_net": None})
    raw = _bin_inline(_end_of("1.2.3.0/24"), 4, payload)
    d = _write_env(tmp_path / "canon.lmdb",
                   [(_key4("1.2.3.0", 24), raw)])
    env = _open(d)
    with env.begin() as txn:
        key = _key4("1.2.3.0", 24)
        _, ev = read_row(txn, key, txn.get(key), derivable=derivable,
                         pay_db=None)
    env.close()
    assert ev == {"country_code": "US", "_net": "1.2.3.0/24"}
    # 键序和未剥时逐字节相同(只赋值、不重建 dict)
    assert orjson.dumps(ev) == \
        orjson.dumps({"country_code": "US", "_net": "1.2.3.0/24"})


# ── T7 尾部原串还原 ─────────────────────────────────────────

def test_restore_raw_string_tail(tmp_path):
    derivable = ("_net",)
    payload = orjson.dumps({"_net": None})
    raw = _bin_inline(_end_of("1.2.3.4"), 4, payload,
                      tail=_tail([("_net", "1.2.3.4")], derivable))
    d = _write_env(tmp_path / "rawtail.lmdb", [(_key4("1.2.3.4"), raw)])
    env = _open(d)
    with env.begin() as txn:
        key = _key4("1.2.3.4")
        _, ev = read_row(txn, key, txn.get(key), derivable=derivable,
                         pay_db=None)
    env.close()
    assert ev == {"_net": "1.2.3.4"}
    # 两位掩码:一个字段带原串、另一个 None 填规范串
    derivable2 = ("ip_range", "_net")
    payload2 = orjson.dumps({"ip_range": None, "_net": None})
    raw2 = _bin_inline(_end_of("5.6.7.0/24"), 4, payload2,
                       tail=_tail([("ip_range", "5.6.7.4/24")], derivable2))
    d2 = _write_env(tmp_path / "rawtail2.lmdb",
                    [(_key4("5.6.7.0", 24), raw2)])
    env2 = _open(d2)
    with env2.begin() as txn:
        key = _key4("5.6.7.0", 24)
        _, ev2 = read_row(txn, key, txn.get(key), derivable=derivable2,
                          pay_db=None)
    env2.close()
    assert ev2 == {"ip_range": "5.6.7.4/24", "_net": "5.6.7.0/24"}


# ── T8 尾部无字段名抛错 / 普通None字段不动 ──────────────────

def test_tail_without_names_raises(tmp_path):
    raw = _bin_inline(_end_of("1.2.3.0/24"), 4,
                      orjson.dumps({"_net": None}),
                      tail=_tail([("_net", "1.2.3.4")], ("_net",)))
    d = _write_env(tmp_path / "nonames.lmdb", [(_key4("1.2.3.0", 24), raw)])
    env = _open(d)
    with env.begin() as txn:
        key = _key4("1.2.3.0", 24)
        with pytest.raises(ValueError):
            read_row(txn, key, txn.get(key), derivable=(), pay_db=None)
    env.close()


def test_ordinary_none_field_untouched(tmp_path):
    """derivable=() 且载荷里有别的 None 字段 → 不动。"""
    raw = _bin_inline(_end_of("1.2.3.0/24"), 4,
                      orjson.dumps({"other": None, "v": 1}))
    d = _write_env(tmp_path / "plain.lmdb", [(_key4("1.2.3.0", 24), raw)])
    env = _open(d)
    with env.begin() as txn:
        key = _key4("1.2.3.0", 24)
        _, ev = read_row(txn, key, txn.get(key), derivable=(), pay_db=None)
    env.close()
    assert ev == {"other": None, "v": 1}


# ── 纪元均匀性(裁决附加:前提钉住)─────────────────────────

def test_epoch_uniformity_interned_vs_inline(tmp_path):
    """裁决前提「一个纪元里行格式均匀」的读侧钉:字典化纪元(payloads
    子库在)里引用行解成载荷;非字典化纪元里内联行解成内联证据。写侧
    「intern_payloads=True 时零内联行 / False 时零引用行」的全量钉在
    I-P2 落地后补(test_lmdb_binary_codec 同文件的写侧段)。"""
    ref = 1
    ev = {"v": "interned"}
    interned_items = [(_key4("3.3.3.3"),
                       _bin_ref(_int4("3.3.3.3"), 4, ref))]
    d1 = _write_env(tmp_path / "unif-in.lmdb", interned_items,
                    pay_items=[(ref.to_bytes(8, "big"), orjson.dumps(ev))])
    env1 = _open(d1)
    assert _payloads_db(env1, env1.begin()) is not None
    with env1.begin() as txn:
        key = _key4("3.3.3.3")
        _, got = read_row(txn, key, txn.get(key), derivable=(),
                          pay_db=_payloads_db(env1, txn))
    env1.close()
    assert got == ev
    # 非字典化纪元:无 payloads 子库 → 内联
    inline_items = [(_key4("4.4.4.4"),
                     _bin_inline(_int4("4.4.4.4"), 4, orjson.dumps(ev)))]
    d2 = _write_env(tmp_path / "unif-ex.lmdb", inline_items)
    env2 = _open(d2)
    assert _payloads_db(env2, env2.begin()) is None
    with env2.begin() as txn:
        key = _key4("4.4.4.4")
        _, got2 = read_row(txn, key, txn.get(key), derivable=(),
                           pay_db=_payloads_db(env2, txn))
    env2.close()
    assert got2 == ev


# ── T19 不相交路径还原可推导字段 ────────────────────────────

def test_lookup_disjoint_path_restores_derivable(tmp_path):
    derivable = ("ip_range",)
    items = []
    for cidr in ("10.0.0.0/24", "10.1.0.0/24", "20.0.0.0/16"):
        payload = orjson.dumps({"ip_range": None, "v": "x"})
        net = ipaddress.ip_network(cidr)
        items.append((encode_key(int(net.network_address), net.prefixlen),
                      _bin_inline(_end_of(cidr), 4, payload)))
    d = _write_env(tmp_path / "disj-der.lmdb", items)
    env = _open(d)
    ip_int = _int4("10.0.0.9")
    got = lookup(env, ip_int, disjoint=True, derivable_fields=derivable)
    assert got["ip_range"] == "10.0.0.0/24"
    # 不传 derivable_fields → None(钉住「调用方必须传字段名」)
    got2 = lookup(env, ip_int, disjoint=True)
    assert got2["ip_range"] is None
    env.close()


# ── T22 旧 JSON 纪元的可推导源读侧不变 ──────────────────────

def test_old_json_epoch_of_derivable_source_unchanged(tmp_path):
    """同一个源类(derivable_fields 非空)读 .rev = "3" 的旧 JSON 纪元:
    query 证据里 ip_range 原样(含裸地址原串、None 恒 None),不按规范
    串改写(I-P2 起 rebuild 产物是二进制行,旧 JSON 纪元改手搭)。"""
    derivable = ("ip_range",)
    records = [("1.2.3.0/24", {"ip_range": "1.2.3.0/24", "v": 1}),
               ("1.2.3.4", {"ip_range": "1.2.3.4", "v": 2}),
               ("5.6.7.0/24", {"ip_range": None, "v": 3})]
    from ipdb._sources._lmdb import encode_value
    items = []
    for cidr, ev in records:
        net = ipaddress.ip_network(cidr, strict=False)
        items.append((encode_key(int(net.network_address), net.prefixlen),
                      encode_value(int(net.broadcast_address), ev)))
    base = tmp_path / "oldjson.lmdb"
    _write_env(tmp_path / "oldjson.lmdb.1", items)
    (base.parent / f"{base.name}.ptr").write_text("1")
    (base.parent / f"{base.name}.count").write_text(str(len(items)))
    (base.parent / f"{base.name}.rev").write_text("3")   # 旧纪元版本戳
    env = _open(tmp_path / "oldjson.lmdb.1")
    try:
        for cidr, expect in (("1.2.3.9", "1.2.3.0/24"), ("1.2.3.4", "1.2.3.4"),
                             ("5.6.7.8", None)):
            ip_int = _int4(cidr)
            got = lookup(env, ip_int, derivable_fields=derivable)
            got = got[0] if isinstance(got, list) else got
            assert got["ip_range"] == expect, cidr
    finally:
        env.close()


# ── T9 扫描溢写路径还原 ─────────────────────────────────────

class _FakeDerivableSource:
    """带 derivable_fields 的最小源壳(只给扫描器用;显式成员表,
    不做私名 patch)。"""
    name = "bin_codec_fake"
    category = "threat"
    classification_type = "blacklist"     # _is_threat_source 要它才产单元
    intern_payloads = False
    derivable_fields = ("ip_range",)

    def __init__(self, root: Path):
        self._lmdb_base = root / "bin_codec_fake.lmdb"
        self._lmdb6_base = root / "bin_codec_fake.v6.lmdb"


def _hand_build_binary_lib(inst, records):
    """手搭新格式键 + 二进制内联行(带可推导字段尾部)的不相交库;
    ptr/.count/.disjoint/.rev sidecar 手写(照 test_scan_units 做法)。
    records = [(cidr, verdict, ip_range 原串或 None)]。"""
    base = inst._lmdb_base
    d = base.parent / f"{base.name}.1"
    d.mkdir(parents=True)
    env = lmdb.open(str(d), map_size=1 << 20, max_dbs=2, subdir=True)
    n = 0
    with env.begin(write=True) as txn:
        for cidr, verdict, raw_range in records:
            net = ipaddress.ip_network(cidr, strict=False)
            ev = {"verdict": verdict}
            # 剥字段后的形状:载荷里 ip_range 恒 None;原串进尾部
            # (I-P3 剥法;这里尾部原串 = 记录里声明的原串)。
            raw = raw_range
            payload = orjson.dumps({"ip_range": None, "verdict": verdict})
            tail = _tail([("ip_range", raw)], ("ip_range",)) if raw else b""
            txn.put(encode_key(int(net.network_address), net.prefixlen),
                    _bin_inline(_end_of(cidr), 4, payload, tail=tail))
            n += 1
    disjoint = detect_disjoint(env)
    env.close()
    (base.parent / f"{base.name}.ptr").write_text("1")
    (base.parent / f"{base.name}.count").write_text(str(n))
    (base.parent / f"{base.name}.disjoint").write_text(
        f"1 {1 if disjoint else 0}")
    (base.parent / f"{base.name}.rev").write_text(str(HARVEST_REV))


def test_scan_restores_spilled_rows(tmp_path):
    """_scan 走溢写路径(网段记录全落 sqlite)后,扫描单元证据里的
    ip_range = 尾部原串(置位)或按键算的规范串(未置位而 None)。"""
    inst = _FakeDerivableSource(tmp_path)
    _hand_build_binary_lib(inst, [
        ("1.0.1.0/24", "bad", None),        # 无尾部 → 按键算规范串
        ("2.0.0.0/16", "worse", "2.0.3.7/24"),  # 尾部原串(主机位没清零)
    ])
    with open_unit_scanner(sources=[inst]) as sc:
        units = {u.ip: u.result.to_dict() for u in sc}
    # ip_range 经融合层包装(本壳源没有可信度背书,fused value 判 N/A);
    # 还原效果看 sources 观测:无尾部记录 = 按键算的规范串;带尾部记录 =
    # 尾部原串(不是键的规范串)
    got = units["1.0.1.0/24"]["ip_range"]["sources"][0]["value"]
    assert got == "1.0.1.0/24"
    got2 = units["2.0.0.0/16"]["ip_range"]["sources"][0]["value"]
    assert got2 == "2.0.3.7/24", got2


# ── I-P2 写侧(T10 / T11 / T18;任务书 §5.2 / §5.3)──────────────

def _product_rows(env_dir):
    """纪元目录主库数据行 [(键, 行值)](跳过子库登记键,按键序)。"""
    env = _open(env_dir)
    try:
        with env.begin() as txn:
            return [(k, v) for k, v in txn.cursor() if len(k) in (5, 17)]
    finally:
        env.close()


def test_rebuild_writes_binary_rows(tmp_path):
    """T10:rebuild_lmdb 建完读首行,首字节 0x01(v4)/ 0x02(v6);.count
    与改前同口径(键数);同一批记录的手工 JSON 库(字典化形态)与产物
    经 read_row 逐键逻辑值相同(两侧字节本来就不一样)。"""
    records = [("1.2.3.0/24", {"v": "a"}), ("5.6.7.0/24", {"v": "a"}),
               ("9.10.11.0/24", {"v": "b"})]
    base = tmp_path / "t.lmdb"
    n = rebuild_lmdb(list(records), base, lambda env, d: None)
    rows = _product_rows(Path(f"{base}.1"))
    assert rows, "empty product"
    assert all(raw[0] == ROW_BIN_V4 for _k, raw in rows)
    assert n == 3
    assert int(Path(f"{base}.count").read_text()) == 3

    # v6 腿:首字节 0x02
    base6 = tmp_path / "t.lmdb6"
    rebuild_lmdb([("2001:db8::/32", {"v": 1})], base6,
                 lambda env, d: None, ip_version=6)
    rows6 = _product_rows(Path(f"{base6}.1"))
    assert rows6[0][1][0] == ROW_BIN_V6

    # 手工 JSON 库(字典化形态:encode_value_ref + payloads 子库)对拍:
    # 逐键 read_row 比逻辑值。载荷去重照写侧语义:同 payload 共享 ref_id。
    from ipdb._sources._lmdb import encode_value_ref
    json_dir = _write_env(
        tmp_path / "j.lmdb.1",
        [(encode_key(_int4(cidr.split("/")[0]), int(cidr.split("/")[1])),
          encode_value_ref(_end_of(cidr), 1 if v == "a" else 2))
         for cidr, v in [(c, e["v"]) for c, e in records]],
        pay_items=[(1 .to_bytes(8, "big"), orjson.dumps({"v": "a"})),
                   (2 .to_bytes(8, "big"), orjson.dumps({"v": "b"}))])
    jenv = open_env_read(json_dir)
    benv = open_env_read(Path(f"{base}.1"))
    try:
        jpay = jenv.open_db(b"payloads", create=False)
        bpay = benv.open_db(b"payloads", create=False)
        with jenv.begin() as jt, benv.begin() as bt:
            for k, bv in rows:
                jv = jt.get(k)
                assert jv is not None, k
                _je, jev = read_row(jt, k, jv, pay_db=jpay)
                _be, bev = read_row(bt, k, bv, pay_db=bpay)
                assert _je == _be
                assert orjson.dumps(jev) == orjson.dumps(bev), k
    finally:
        jenv.close()
        benv.close()


def test_harvest_rev_bump_rebuilds_rev3_epoch(tmp_path):
    """T11:`.rev` = "3" 的纪元 needs_convert 为真、"4" 为假;
    HARVEST_REV == 4(行值改二进制,ADR 0031 决策二;#450/#514/#641
    挂账兑付)。"""
    from ipdb._sources._lmdb import needs_convert, ptr_path, rev_path
    assert HARVEST_REV == 4
    raw = tmp_path / "raw.csv"
    raw.write_text("1.2.3.0/24\n")
    base = tmp_path / "t.lmdb"
    base.mkdir()
    ptr_path(base).write_text("1")      # ptr 在,mtime 新于 raw
    rev_path(base).write_text("3")
    assert needs_convert(raw, base) is True
    rev_path(base).write_text("4")
    assert needs_convert(raw, base) is False


def test_rewrite_putmulti_out_of_order_raises_on_binary_rows(tmp_path):
    """T18(a):二进制行的乱序批喂 _rewrite_put_batch → RuntimeError,
    消息带三个数(消费/新增/期望;与 JSON 行同门槛,值格式无关)。
    (b)一座二进制纪元收尾按键序重写后,主库行数 = .count =
    scripts/backup_rehearsal.py 的对账数(所有者门槛在 PR-3 上的硬验收)。"""
    import sys
    from ipdb._sources._lmdb import _rewrite_put_batch, encode_row_ref

    class _Cur:
        def putmulti(self, batch, append=False, **kw):
            assert append
            return (3, 2)               # 乱序静默丢一行

    class _Txn:
        def cursor(self, db=None):
            return _Cur()

        def __enter__(self):
            return self

        def __exit__(self, *a):
            return False

    class _Env:
        def begin(self, write=False):
            return _Txn()

    batch = [(encode_key(i), encode_row_ref(i + 10, 1, ip_version=4))
             for i in range(3)]
    with pytest.raises(RuntimeError) as ei:
        _rewrite_put_batch(_Env(), batch, None,
                           what="main", base_name="t.lmdb", batch_no=1)
    msg = str(ei.value)
    assert "consumed=3" in msg and "added=2" in msg
    assert "expected=(3, 3)" in msg

    # (b) 二进制纪元:rebuild 的收尾即按键序重写(_seal_sorted_rewrite),
    # backup_rehearsal.check_envs 零失败 = 主库实键数 = .count。
    records = [(f"10.{i}.0.0/24", {"v": f"p{i}"}) for i in range(5)]
    n = rebuild_lmdb(records, tmp_path / "t.lmdb", lambda env, d: None)
    script_dir = Path(__file__).resolve().parents[3] / "scripts"
    sys_path = list(sys.path)
    sys.path.insert(0, str(script_dir))
    try:
        import backup_rehearsal as br
    finally:
        sys.path[:] = sys_path
    opened, fails = br.check_envs(tmp_path)
    assert fails == [], fails
    assert opened[0]["entries"] == 5 == n


def _canon_ref(start_int: int, prefix: int, ver: int) -> str:
    cls = ipaddress.IPv4Network if ver == 4 else ipaddress.IPv6Network
    return str(cls((start_int, prefix), strict=False))


def test_canonical_net_differential_vs_ipaddress():
    """F5 修后钉(2026-12-24 裁决 A):_canonical_net 逐字节等于
    ipaddress 参考实现。随机 ≥1 万 v4 + ≥1 万 v6,外加边角:/32、/128、
    主机位非零起点(strict=False 语义 = _canonical_net 自己负责掩码)、
    v4 映射 v6、零段压缩、全零地址。"""
    import random

    from ipdb._sources._lmdb import _canonical_net

    rng = random.Random(1866)
    for _ in range(12000):
        start = rng.getrandbits(32)
        prefix = rng.randint(0, 32)
        assert _canonical_net(start.to_bytes(4, "big") + bytes([prefix])) == \
            _canon_ref(start, prefix, 4)
    for _ in range(12000):
        start = rng.getrandbits(128)
        prefix = rng.randint(0, 128)
        assert _canonical_net(start.to_bytes(16, "big") + bytes([prefix])) == \
            _canon_ref(start, prefix, 6)
    # 边角:含主机位非零起点(CSV 裸地址/未清零网段落成带前缀键的形状)
    for start, prefix in [(0, 0), (0xFFFFFFFF, 0), (0x01020304, 24),
                          (0x01020307, 24), (0xFFFFFFFF, 32), (0x01020304, 32),
                          (0xC0A80101, 16)]:
        assert _canonical_net(start.to_bytes(4, "big") + bytes([prefix])) == \
            _canon_ref(start, prefix, 4)
    v6_edges = [0,
                2**128 - 1,
                int.from_bytes(b"\x00" * 10 + b"\xff" * 2 + bytes([1, 2, 3, 4]),
                               "big")]
    for start in v6_edges:
        for prefix in (0, 64, 96, 128):
            assert _canonical_net(start.to_bytes(16, "big") + bytes([prefix])) == \
                _canon_ref(start, prefix, 6)


# ── 写侧回落与引用号上限(回修 P2-S1;任务书 T5 写侧半条 + T2)──────

def test_encode_row_inline_overflow_falls_back_to_json():
    """载荷 70,000 字节(> u16 上限)→ encode_row_inline 回落 JSON 行:
    行首字节是 ``[``(写侧回落);回落行经 decode_value 照读。"""
    payload = orjson.dumps({"v": "x" * 70000})
    raw = encode_row_inline(_end_of("1.2.3.0/24"), payload, ip_version=4,
                            tail=struct.pack(">H", 0))
    assert raw[0] == ROW_JSON_FIRST
    end, ev = decode_value(raw)
    assert end == _end_of("1.2.3.0/24") and ev == {"v": "x" * 70000}


def test_encode_row_ref_rejects_ref_beyond_u32():
    """引用号 ≥ 2**32 抛 RuntimeError(u32 行编码装不下;现最大字典
    dbip_city v4 418,860 条,到不了)。"""
    with pytest.raises(RuntimeError):
        encode_row_ref(_end_of("1.2.3.0/24"), 2 ** 32, ip_version=4)


def test_interned_epoch_fallback_json_row_survives_seal_rewrite(tmp_path):
    """字典化纪元(intern_payloads=True)里的回落 JSON 行:可推导字段值
    非字符串(full == payload 回落标记)→ 整行写 JSON、载荷原样、不进
    字典;过收尾按键序重写(rewrite)后读回仍是 JSON 行、unstripped
    载荷原样(读侧不还原)。"""
    ev = {"ip_range": 7, "country": "US"}
    base = tmp_path / "fb.lmdb"
    envs = []
    rebuild_lmdb([("1.2.3.4/32", ev)], base, lambda e, d: envs.append(e),
                 derivable_fields=("ip_range",))
    env = envs[0]
    try:
        with env.begin() as chk:                        # 事务随 with 关
            assert _payloads_db(env, chk) is not None   # 字典化纪元
        with env.begin() as txn:
            # 按键宽过滤(_product_rows 同法):payloads 描述符键、
            # 子库登记键都不能混进来。
            rows = [(k, v) for k, v in txn.cursor() if len(k) in (5, 17)]
            assert rows
            key, raw = rows[0]
        assert raw[0] == ROW_JSON_FIRST                     # 回落 JSON 行
        end, out = read_row(txn, key, raw, derivable=("ip_range",),
                            pay_db=_payloads_db(env, txn))
        assert out == ev                                    # 原串原样
    finally:
        env.close()


def test_legacy_inline_nonstr_derivable_falls_back_to_json(tmp_path):
    """review-1942-r2 N1:Legacy 写法 intern_payloads=False 的内联分支
    同样要判 full == payload 回落标记——可推导字段值非字符串(显式
    None)时整行写 JSON 行(行首字节 ``[``)、载荷原样,不写二进制行
    (二进制行读侧会把 None 占位填成规范串,原值被静默改写)。与
    BatchedWriteMode 两分支(test_batched_*)同规则。"""
    ev = {"ip_range": None, "country": "US"}
    base = tmp_path / "lgi.lmdb"
    rebuild_lmdb([("1.2.3.4/32", ev)], base, lambda e, d: None,
                 intern_payloads=False, derivable_fields=("ip_range",))
    rows = _product_rows(Path(f"{base}.1"))
    assert rows, "empty product"
    assert all(raw[0] == ROW_JSON_FIRST for _k, raw in rows)


def test_batched_interned_nonstr_derivable_falls_back_to_json(tmp_path):
    """P3-5(a):BatchedWriteMode 字典化分支的 full == payload 回落——
    可推导字段值非字符串 → JSON 行、载荷原样、不进字典。"""
    from ipdb._sources._lmdb import BatchedWriteMode
    ev = {"ip_range": None, "country": "US"}
    base = tmp_path / "bgi.lmdb"
    envs = []
    rebuild_lmdb([("1.2.3.4/32", ev)], base, lambda e, d: envs.append(e),
                 write_mode=BatchedWriteMode(),
                 derivable_fields=("ip_range",))
    env = envs[0]
    try:
        with env.begin() as txn:
            # 按键宽过滤(_product_rows 同法):payloads 描述符键、
            # 子库登记键不能混进来;env 已被 conftest 守卫跟踪,不开第二把。
            rows = [(k, v) for k, v in txn.cursor() if len(k) in (5, 17)]
            assert rows
            assert all(raw[0] == ROW_JSON_FIRST for _k, raw in rows)
            key, raw = rows[0]
            _end, out = read_row(txn, key, raw,
                                 derivable=("ip_range",),
                                 pay_db=_payloads_db(env, txn))
            assert out == ev
    finally:
        env.close()


def test_batched_inline_nonstr_derivable_falls_back_to_json(tmp_path):
    """P3-5(b):BatchedWriteMode 内联分支(intern_payloads=False)的
    full == payload 回落——同 Legacy 内联分支(N1)规则。"""
    from ipdb._sources._lmdb import BatchedWriteMode
    ev = {"ip_range": None, "country": "US"}
    base = tmp_path / "bli.lmdb"
    rebuild_lmdb([("1.2.3.4/32", ev)], base, lambda e, d: None,
                 write_mode=BatchedWriteMode(), intern_payloads=False,
                 derivable_fields=("ip_range",))
    rows = _product_rows(Path(f"{base}.1"))
    assert rows
    assert all(raw[0] == ROW_JSON_FIRST for _k, raw in rows)
