"""#575 步 2:写侧同起点两条都存(键尾带前缀长度字节)+ 代表记录裁决。

任务书纪律:全走 rebuild_lmdb / lookup 公开面和 registry.ingest 公开面,
不 patch 私有符号;手搭库直接 lmdb.open。验收口径(设计稿 §6 步 2 + 决策
备忘 §4 裁决 A):
- 同起点 /16+/24 任意顺序 → 两键两记录;同起点同长重复行仍一条后写胜;
- 交叠区查询两条证据、窄在前、顺序稳定;
- v6 同起点对(17 字节键,含超 2⁶⁴−1 字符串端点);
- 碰撞组跨 batch(拆 _flush)仍两键;
- 非碰撞地址证据内容不变(形状按新契约 = 单条 list);
- 真数据小夹具(#480 工作树 2026-11-28 快照亲核的原始行)钉「两条都存」;
- 裁决 A:ingest 同源两条窄在前 → 字段取第一条、观测两条都在;
  cn_isp / ipinfo_lite 在新格式手搭库上 query 返回窄条整形的字典。
"""
import ipaddress
from types import SimpleNamespace

import lmdb
import orjson

from ipdb import _registry as reg
from ipdb._sources._lmdb import (
    detect_disjoint,
    encode_key,
    encode_key6,
    encode_value,
    key_start,
    lookup,
    open_env_read,
    read_ptr,
    rebuild_lmdb,
    representative_record,
)
from ipdb._sources.cn_isp import ChineseISPSource
from ipdb._sources.ipinfo_lite import IPinfoLiteSource

W16 = {"v": "wide16"}
N24 = {"v": "narrow24"}
EV = [{"v": "ev"}]


def _rebuild(tmp_path, cidrs, name="t", **kw):
    base = tmp_path / f"{name}.txt.lmdb"
    n = rebuild_lmdb(iter(cidrs), base, on_commit=lambda e, d: None, **kw)
    epoch = read_ptr(base)
    env = open_env_read(tmp_path / f"{base.name}.{epoch}")
    return base, env, n


def _data_keys(env):
    """主库数据键(去 payloads 描述符),含键长自证。"""
    with env.begin() as txn:
        return [k for k, _ in txn.cursor()
                if k != b"payloads" and k != b"pidx"]


# ── 写侧:同起点两条都存 ────────────────────────────────────────

def test_same_start_v4_any_order_two_keys_two_records(tmp_path):
    """同起点 /16+/24 任意写入顺序 → 两键两记录,键 = 起点+plen 尾字节;
    detect_disjoint 判 False(真嵌套)。"""
    for i, order in enumerate((["10.0.0.0/16", "10.0.0.0/24"],
                               ["10.0.0.0/24", "10.0.0.0/16"])):
        _, env, n = _rebuild(tmp_path, [(c, EV) for c in order], name=f"o{i}")
        keys = sorted(_data_keys(env))
        assert n == 2
        assert keys == [b"\x0a\x00\x00\x00\x10", b"\x0a\x00\x00\x00\x18"]
        assert all(len(k) == 5 for k in keys)
        assert all(key_start(k) == b"\x0a\x00\x00\x00" for k in keys)
        assert detect_disjoint(env) is False
        env.close()


def test_same_start_same_length_duplicate_still_last_write_wins(tmp_path):
    """同起点同长重复行:键相等仍后写胜,一条记录;单键平凡 disjoint,
    快路径语义不回归(行为面不扩大)。"""
    _, env, n = _rebuild(tmp_path, [("10.0.0.0/24", [{"v": "first"}]),
                                    ("10.0.0.0/24", [{"v": "second"}])])
    assert n == 1
    assert len(_data_keys(env)) == 1
    assert detect_disjoint(env) is True
    assert lookup(env, 0x0A000005, disjoint=True) == [{"v": "second"}]
    env.close()


def test_same_start_overlap_query_both_narrow_first_stable(tmp_path):
    """交叠区地址:两条证据、窄在前、顺序稳定(rebuild 公开面落库)。"""
    _, env, _ = _rebuild(tmp_path, [("10.0.0.0/16", W16), ("10.0.0.0/24", N24)])
    assert lookup(env, 0x0A000007) == [N24, W16]
    assert lookup(env, 0x0A000007) == [N24, W16]      # 同库同地址重查同序
    assert lookup(env, 0x0A0001FF) == [W16]           # 只落宽条范围
    env.close()


def test_same_start_v6_17byte_keys_string_endpoints(tmp_path):
    """v6 同起点 /48+/64:17 字节键(16B 起点+plen 尾字节),端点均超
    2⁶⁴−1(encode_value 字符串分支),交叠区窄在前。"""
    start = 0x20010DB8000000000000000000000000
    _, env, n = _rebuild(
        tmp_path,
        [("2001:db8::/48", {"v": "w48"}), ("2001:db8::/64", {"v": "n64"})],
        name="v6", ip_version=6)
    keys = sorted(_data_keys(env))
    assert n == 2
    assert all(len(k) == 17 for k in keys)
    assert [k[-1] for k in keys] == [0x30, 0x40]      # plen 48, 64
    assert lookup(env, start + 1, ip_version=6) == [{"v": "n64"}, {"v": "w48"}]
    env.close()


def test_same_start_pair_survives_batch_boundary(tmp_path):
    """碰撞组跨 batch(拆 _flush)仍两键:/24 在第 1 批,/16 落第 2 批
    (BATCH_SIZE=100_000,filler 把 pair 隔到边界两侧)。"""
    # 10.1.0.0-10.1.255.255 ∪ 10.2.0.0-10.2.211.255 共 100,000 个不同 /32
    filler_cidrs = [f"10.{1 + i // 65536}.{(i % 65536) // 256}.{i % 256}"
                    for i in range(100_000)]
    records = ([("10.0.0.0/24", EV)]
               + [(c, EV) for c in filler_cidrs]
               + [("10.0.0.0/16", EV)])
    assert len(records) > 100_000
    _, env, n = _rebuild(tmp_path, records, name="cross")
    assert n == 100_002
    same_start = [k for k in _data_keys(env)
                  if key_start(k) == b"\x0a\x00\x00\x00"]
    assert sorted(same_start) == [b"\x0a\x00\x00\x00\x10",
                                  b"\x0a\x00\x00\x00\x18"]
    assert lookup(env, 0x0A000007) == [EV, EV]        # 两条都在,窄(/24)在前
    env.close()


def test_noncollision_address_evidence_content_unchanged(tmp_path):
    """非碰撞地址:新格式证据内容与旧格式库逐字节同值(形状按新契约 =
    单条 list;store 侧不改变命中语义)。"""
    old = lmdb.open(str(tmp_path / "old.lmdb"), map_size=1 << 20)
    with old.begin(write=True) as txn:
        txn.put(encode_key(0xC6336400), encode_value(0xC63364FF, EV))
    _, env_new, _ = _rebuild(tmp_path, [("198.51.100.0/24", EV)], name="new")
    assert lookup(old, 0xC6336407) == EV
    assert lookup(env_new, 0xC6336407) == [EV]
    assert lookup(env_new, 0xC6336507) is None        # 段外照常 miss
    old.close()
    env_new.close()


# ── 真数据小夹具(#480 工作树 test_same_start_keep_longest.py:225-240
#    列的四组原始行,只取原文;钉「两条都存」的已接受行为)────────────

_TRUE_GROUPS = {
    "cloud_ranges/alibaba.txt:2-3":
        ["8.128.4.0/22", "8.128.4.0/23"],
    "emerging_threats/emerging-block-ips.txt:201-202":
        ["45.144.212.0/24", "45.144.212.0/22"],
    # 语义不同的两条主张(RTBH attacker /32 vs Spamhaus infrastructure /24)
    # 也两条都存 —— #575 相对 #480 的立票理由(设计稿 §8 问 1)。
    "ziyadnz.csv:47819-47820":
        ["2.57.122.0", "2.57.122.0/24"],
    # 跨文件冲突主张(chinatelecom vs othernet),嵌套是巧合不是层级。
    "cn_isp isp/chinatelecom.txt:6 vs isp/othernet.txt:11":
        ["1.119.192.0/21", "1.119.192.0/20"],
}


def test_true_data_groups_store_both(tmp_path):
    for i, (origin, cidrs) in enumerate(_TRUE_GROUPS.items()):
        _, env, n = _rebuild(tmp_path, [(c, EV) for c in cidrs], name=f"g{i}")
        assert n == 2, origin
        addr = int(ipaddress.ip_network(cidrs[0]).network_address)
        hits = lookup(env, addr)
        assert isinstance(hits, list) and len(hits) == 2, origin
        env.close()


# ── 裁决 A:同源同字段「先到的赢」(代表记录 = 列表第一条)──────────

_SRC = SimpleNamespace(name="fake_src", reliability=0.5)


def test_ingest_fields_from_representative_first_of_list():
    """ingest 喂同源两条(窄在前):field_values 每个字段是第一条的值,
    观测两条都在(同源多观测不复合由融合层兜,ingest 只管收)。"""
    narrow = {"ip_range": "1.119.192.0/21", "country_code": "CN",
              "abuse_contact": "narrow@example.invalid",
              "classification_type": "blacklist", "verdict": "malicious"}
    wide = {"ip_range": "1.119.192.0/20", "country_code": "CN",
            "abuse_contact": "wide@example.invalid",
            "classification_type": "blacklist", "verdict": "malicious"}
    addr = ipaddress.ip_address("1.119.199.7")
    inp = reg.new_input("1.119.199.7", addr)
    reg.ingest(inp, _SRC, [narrow, wide])
    assert inp.field_values["ip_range"]["fake_src"] == "1.119.192.0/21"
    assert (inp.field_values["abuse_contact"]["fake_src"]
            == "narrow@example.invalid")
    assert inp.field_values["country_code"]["fake_src"] == "CN"
    assert len(inp.observations) == 2                 # 观测逐条全收
    # 单条 dict 原样(旧格式形状)行为不变
    inp2 = reg.new_input("1.119.199.7", addr)
    reg.ingest(inp2, _SRC, dict(wide))
    assert inp2.field_values["ip_range"]["fake_src"] == "1.119.192.0/20"
    assert len(inp2.observations) == 1


def test_cn_isp_query_on_new_width_lib_returns_narrow_shaped(tmp_path):
    """cn_isp 在 5 字节键手搭库上 query:返回窄条整形的字典(裁决 A 的
    直调消费面;不适配 = 碰撞地址 TypeError 被 collect 吃掉 = 静默缺源)。
    写入顺序颠倒结果不变(窄在前由 lookup 契约保证,不靠文件顺序)。"""
    for i, order in enumerate((
            [("1.119.192.0/21", "中国电信", "1.119.192.0/21"),
             ("1.119.192.0/20", "其他", "1.119.192.0/20")],
            [("1.119.192.0/20", "其他", "1.119.192.0/20"),
             ("1.119.192.0/21", "中国电信", "1.119.192.0/21")])):
        env = lmdb.open(str(tmp_path / f"cn{i}.lmdb"), map_size=1 << 20)
        with env.begin(write=True) as txn:
            for cidr, isp, net in order:
                net_obj = ipaddress.ip_network(cidr)
                txn.put(
                    encode_key(int(net_obj.network_address),
                               net_obj.prefixlen),
                    encode_value(int(net_obj.broadcast_address),
                                 {"country_code": "CN", "isp": isp,
                                  "_net": net}))
        src = ChineseISPSource(tmp_path / f"cn{i}_data")
        src._set_reader4(env, detect_disjoint(env))   # False → 嵌套探测路径
        assert src.query("1.119.199.7") == {
            "country_code": "CN", "is_isp": True,
            "carrier": "中国电信", "ip_range": "1.119.192.0/21"}
        env.close()


def test_ipinfo_lite_query_and_query6_on_new_width_lib(tmp_path):
    """ipinfo_lite v4(5B 键)与 _query6(17B 键)手搭库:query 返回窄条
    整形的字典(代表记录),asn/as_name 来自窄那条。"""
    env4 = lmdb.open(str(tmp_path / "ip4.lmdb"), map_size=1 << 20)
    with env4.begin(write=True) as txn:
        for plen, asn in ((16, 100), (24, 200)):
            net = ipaddress.ip_network(f"198.51.100.0/{plen}",
                                       strict=False)
            txn.put(encode_key(int(net.network_address), plen),
                    encode_value(int(net.broadcast_address),
                                 {"country_code": "US", "_net": str(net),
                                  "has_asn": True, "asn": asn,
                                  "as_name": f"AS{asn}"}))
    start6 = 0x20010DB8000000000000000000000000
    env6 = lmdb.open(str(tmp_path / "ip6.lmdb"), map_size=1 << 20)
    with env6.begin(write=True) as txn:
        for plen, asn in ((48, 300), (64, 400)):
            net = ipaddress.IPv6Network((start6, plen))
            txn.put(encode_key6(int(net.network_address), plen),
                    encode_value(int(net.broadcast_address),
                                 {"country_code": "US", "_net": str(net),
                                  "has_asn": True, "asn": asn,
                                  "as_name": f"AS{asn}"}))
    src = IPinfoLiteSource(tmp_path / "ip_data")
    src._set_reader4(env4, False)
    assert src.query("198.51.100.7") == {
        "country_code": "US", "ip_range": "198.51.100.0/24",
        "asn": 200, "as_name": "AS200"}
    src._set_reader6(env6, False)
    assert src.query("2001:db8::1") == {
        "country_code": "US", "ip_range": "2001:db8::/64",
        "asn": 400, "as_name": "AS400"}
    env4.close()
    env6.close()


def test_representative_record_helper_shapes():
    """帮手本体:列表第一条 / 单条 dict / None / 空列表四形态。"""
    assert representative_record([{"a": 1}, {"a": 2}]) == {"a": 1}
    assert representative_record({"a": 1}) == {"a": 1}
    assert representative_record(None) is None
    assert representative_record([]) is None


def test_payload_refs_resolved_in_rebuilt_same_start_pair(tmp_path):
    """真实 rebuild 的值是载荷编号(encode_value_ref):新格式交叠区两条
    都要解引用成原始证据,不能把整数当证据漏出去(评审 M7 场景落库形态)。"""
    _, env, _ = _rebuild(tmp_path, [("10.0.0.0/16", W16), ("10.0.0.0/24", N24)])
    assert lookup(env, 0x0A000007) == [N24, W16]
    with env.begin() as txn:                          # 落盘值确为 ref 编码
        # #1866 PR-3:字典化产物是二进制引用行,按 interned=True 解
        from ipdb._sources._lmdb import decode_value
        end, ref = decode_value(txn.get(b"\x0a\x00\x00\x00\x18"),
                                interned=True)
        assert ref == 2 and isinstance(ref, int)   # /16 先收 ref1,/24 后收 ref2
    env.close()


def test_plens_sidecar_content_ascending_dedup(tmp_path):
    """#575 步 3:rebuild 写出 .plens 旁表——首 token 纪元戳(#617 评审
    必改 2 加戳)、升序、去重、尾换行;同键重复行与同起点异长对都只算
    一种前缀长。"""
    from ipdb._sources._lmdb import plens_path
    _, env, _ = _rebuild(tmp_path, [
        ("10.0.0.0/24", N24), ("10.0.0.0/16", W16),
        ("10.0.0.0/24", [{"v": "dup"}]),      # 同键重复行,不去重前缀长
        ("10.0.2.0/24", N24),
    ], name="plc")
    assert plens_path(tmp_path / "plc.txt.lmdb").read_text() \
        == f"{read_ptr(tmp_path / 'plc.txt.lmdb')} 16 24\n"
    env.close()
