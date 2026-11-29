"""#575 步 1:读侧双形态(键长 4/16 旧格式 ∪ 5/17 新格式)单元测试。

任务书纪律:测试内直接 lmdb.open 手搭小库,不经 rebuild —— 测的是读侧
接口面,不 patch 私有符号。断言口径(设计稿 §6 步 1):
- 旧键库(4/16B)结果与改前相同(单条 dict 早退语义逐字保持);
- 新键库(5/17B = 起点 + plen 尾字节)交叠区地址返回两条证据、窄在前、
  顺序稳定;单地址(plen 32/128)照常命中;
- v6 含超 2⁶⁴−1 的字符串端点形态(encode_value 的 str 分支)。
"""
import lmdb
import orjson

from ipdb._sources._lmdb import (
    detect_disjoint,
    encode_value,
    encode_value_ref,
    lookup,
)


def _hand_env(tmp_path, rows, name):
    """手搭小库:rows = [(key_bytes, end_int, evidence)]。值走 encode_value
    (含 >2⁶⁴−1 字符串端点分支),证据 inline dict —— 不涉 payloads 字典。"""
    env = lmdb.open(str(tmp_path / f"{name}.lmdb"), map_size=1 << 20)
    with env.begin(write=True) as txn:
        for k, end, ev in rows:
            txn.put(k, encode_value(end, ev))
    return env


W16 = {"v": "wide16"}
N24 = {"v": "narrow24"}
S32 = {"v": "single32"}


# ── 旧格式 4B 键:行为零变化 ────────────────────────────────────

def test_old_width_v4_results_unchanged(tmp_path):
    """旧键库逐字保持改前语义:嵌套探测首个命中早退返回单条 dict。"""
    env = _hand_env(tmp_path, [
        (b"\x01\x00\x00\x00", 0x0100FFFF, W16),      # 1.0.0.0/16
        (b"\x01\x02\x03\x04", 0x01020304, S32),      # 单地址记录
        (b"\x14\x00\x00\x00", 0x1400FFFF, {"v": "other16"}),
    ], "old4")
    assert lookup(env, 0x01000007) == W16            # /16 容器命中
    assert lookup(env, 0x01020304) == S32            # /32 精确命中
    assert lookup(env, 0x01000107) == W16            # /16 内、/32 外
    assert lookup(env, 0x15000001) is None           # 真 miss(跑满 33 层)


def test_old_width_v6_results_unchanged(tmp_path):
    """v6 旧键 16B:字符串端点(>2⁶⁴−1)形态下行为不变。"""
    start = 0x20010DB8000000000000000000000000
    env = _hand_env(tmp_path, [
        (start.to_bytes(16, "big"), start + 2**80 - 1, {"v": "v6w48"}),
    ], "old16")
    assert lookup(env, start + 1, ip_version=6) == {"v": "v6w48"}
    assert lookup(env, start + (1 << 80), ip_version=6) is None


def test_old_width_disjoint_fastpath_unchanged(tmp_path):
    """disjoint 库快路径(回扫)在旧键库上原样:greatest start ≤ ip。"""
    env = _hand_env(tmp_path, [
        (b"\x0a\x00\x00\x00", 0x0A0000FF, {"v": "a"}),
        (b"\x14\x00\x00\x00", 0x1400FFFF, {"v": "c"}),
    ], "oldd")
    assert detect_disjoint(env) is True
    assert lookup(env, 0x0A000005, disjoint=True) == {"v": "a"}
    assert lookup(env, 0x0A0F0000, disjoint=True) is None


# ── 新格式 5B 键(v4) ──────────────────────────────────────────

NEW_V4 = [
    # 同起点 1.0.0.0:/16(宽)与 /24(窄)两条都存 —— 键尾 plen 字节
    (b"\x01\x00\x00\x00\x10", 0x0100FFFF, W16),
    (b"\x01\x00\x00\x00\x18", 0x010000FF, N24),
    (b"\x01\x02\x03\x04\x20", 0x01020304, S32),      # 单地址 = plen 32
]


def test_new_width_v4_overlap_returns_both_narrow_first(tmp_path):
    """交叠区地址:两条证据、窄在前、顺序稳定(设计稿 §4.1 定死拼接序)。"""
    env = _hand_env(tmp_path, NEW_V4, "new4")
    assert lookup(env, 0x01000007) == [N24, W16]
    # 顺序稳定:同库同地址重复查询逐字节同序
    assert lookup(env, 0x01000007) == [N24, W16]


def test_new_width_v4_wide_only_returns_single_item_list(tmp_path):
    """只落宽条范围(/16 内、/24 外):单条证据,list 形态(新格式恒 list)。"""
    env = _hand_env(tmp_path, NEW_V4, "new4b")
    assert lookup(env, 0x01000107) == [W16]


def test_new_width_v4_bare_ip_plen32_hits(tmp_path):
    """单地址(裸 IP)= plen 32 记录照常命中;旁邻地址不误收。"""
    env = _hand_env(tmp_path, NEW_V4, "new4c")
    assert lookup(env, 0x01020304) == [S32]
    assert lookup(env, 0x01020305) is None


def test_new_width_v4_miss_returns_none(tmp_path):
    env = _hand_env(tmp_path, NEW_V4, "new4d")
    assert lookup(env, 0x15000001) is None


def test_new_width_v4_disjoint_fastpath(tmp_path):
    """新格式 disjoint 库(无嵌套)快路径:5B 键起点段相等即 exact start。"""
    env = _hand_env(tmp_path, [
        (b"\x0a\x00\x00\x00\x18", 0x0A0000FF, {"v": "a"}),
        (b"\x14\x00\x00\x00\x10", 0x1400FFFF, {"v": "c"}),
    ], "newd")
    assert detect_disjoint(env) is True
    assert lookup(env, 0x0A000005, disjoint=True) == {"v": "a"}
    assert lookup(env, 0x0A0F0000, disjoint=True) is None
    assert lookup(env, 0x14000001, disjoint=True) == {"v": "c"}


def test_new_width_same_start_flips_detect_disjoint_to_false(tmp_path):
    """同起点两条共存 = 真嵌套:detect_disjoint 判 False(设计稿 §3,.disjoint
    翻 0 的机制,步 2 重建后 8 个碰撞源预期走这条)。"""
    env = _hand_env(tmp_path, NEW_V4[:2], "new4e")
    assert detect_disjoint(env) is False


# ── 新格式 17B 键(v6,含字符串端点) ──────────────────────────

V6_START = 0x20010DB8000000000000000000000000
V6_W48 = {"v": "v6wide48"}
V6_N64 = {"v": "v6narrow64"}
V6_S128 = {"v": "v6single128"}


def test_new_width_v6_overlap_and_string_endpoints(tmp_path):
    """v6 新键 17B:同起点 /48+/64 两条,端点均超 2⁶⁴−1(encode_value 字符串
    分支),_end_int 快路径对带引号形式透明;交叠区窄在前。再钉三层嵌套:
    /128 单地址叠在 /48+/64 之上 → 三条证据、窄在前。"""
    env = _hand_env(tmp_path, [
        (V6_START.to_bytes(16, "big") + b"\x30",
         V6_START + 2**80 - 1, V6_W48),
        (V6_START.to_bytes(16, "big") + b"\x40",
         V6_START + 2**64 - 1, V6_N64),
        ((V6_START + 1).to_bytes(16, "big") + b"\x80",
         V6_START + 1, V6_S128),                   # 单地址 = plen 128
    ], "new16")
    assert lookup(env, V6_START + 1, ip_version=6) == [V6_S128, V6_N64, V6_W48]
    # 只落 /48(/64 之外):单条
    assert lookup(env, V6_START + 2**64, ip_version=6) == [V6_W48]
    # /48 之外:真 miss
    assert lookup(env, V6_START + 2**80, ip_version=6) is None


def test_old_width_v6_detect_disjoint_true_still(tmp_path):
    """旧 v6 库(16B 键)disjoint 判定不受双形态改动影响。"""
    env = _hand_env(tmp_path, [
        (b"\x20\x01\x0d\xb8" + b"\x00" * 12, 2**128 - 1, {"v": "x"}),
    ], "old16d")
    assert detect_disjoint(env) is True


# ── 步 2 补钉:第一步评审「建议改 2」三条用例(review-report.md §四,
#    变异 M5/M6/M7;采纳前实跑并对着做一次变异)───────────────────


def test_new_width_disjoint_stepback_skips_payloads_descriptor(tmp_path):
    """钉 M5(_DATA_KEY_WIDTHS 少了 5):新格式不相交库,回退一步踩在
    payloads 描述符上要继续退到 5 字节数据键。"""
    env = lmdb.open(str(tmp_path / "newd2.lmdb"), map_size=1 << 20, max_dbs=2)
    pay = env.open_db(b"payloads", create=True)      # 主库出现 8B 描述符键
    with env.begin(write=True) as txn:
        txn.put(b"\x00" * 8, b"{}", db=pay)
        txn.put(b"\x70\x00\x00\x00\x08",
                encode_value(0x70FFFFFF, {"v": "a"}))   # 112.0.0.0/8
        txn.put(b"\x71\x00\x00\x00\x08",
                encode_value(0x71FFFFFF, {"v": "b"}))   # 113.0.0.0/8
    with env.begin() as txn:
        assert b"payloads" in [k for k, _ in txn.cursor()]   # 夹具自证
    # 112.97.121.112(0x70617970,"payp")在 112/8 内又 > 描述符前 4 字节:
    # set_range 越过描述符停在 113 段,回退一步是描述符,再退才是 5B 数据键
    assert lookup(env, 0x70617970, disjoint=True) == {"v": "a"}
    env.close()


def test_new_width_resolves_payload_ref(tmp_path):
    """钉 M7(新格式分支漏解引用):真实 rebuild 的值是载荷编号,嵌套
    路径命中要解引用成原始证据,不能把整数当证据漏出去。"""
    env = lmdb.open(str(tmp_path / "newref.lmdb"), map_size=1 << 20, max_dbs=2)
    pay = env.open_db(b"payloads", create=True)
    with env.begin(write=True) as txn:
        txn.put((1).to_bytes(8, "big"), orjson.dumps(N24), db=pay)
        txn.put(b"\x01\x00\x00\x00\x18",
                encode_value_ref(0x010000FF, 1))          # /24 证据 = 编号 1
    assert lookup(env, 0x01000007) == [N24]
    env.close()


def test_new_width_v6_detect_disjoint(tmp_path):
    """钉 M6(key_start 删 17 字节分支):17 字节键库的 detect_disjoint。"""
    s = V6_START.to_bytes(16, "big")
    nested = _hand_env(tmp_path, [
        (s + b"\x30", V6_START + 2**80 - 1, V6_W48),
        (s + b"\x40", V6_START + 2**64 - 1, V6_N64)], "m6n")
    assert detect_disjoint(nested) is False
    other = V6_START + (1 << 81)
    apart = _hand_env(tmp_path, [
        (s + b"\x30", V6_START + 2**80 - 1, V6_W48),
        (other.to_bytes(16, "big") + b"\x30", other + 2**80 - 1, V6_W48)],
        "m6d")
    assert detect_disjoint(apart) is True


# ── #575 步 3:.plens 旁表(加速件,永远不承担正确性) ──────────


def test_plens_sidecar_narrows_probe_same_results(tmp_path):
    """旁表在:只探列出的前缀长,结果与全范围探测相同、窄在前。
    首 token 是纪元戳占位(手搭库路径尾段非数字,读侧跳过比对)。"""
    env = _hand_env(tmp_path, NEW_V4, "pl4a")
    (tmp_path / "pl4a.lmdb.plens").write_text("1 32 24 16\n")
    assert lookup(env, 0x01000007) == [N24, W16]
    assert lookup(env, 0x01020304) == [S32]
    assert lookup(env, 0x01000107) == [W16]
    assert lookup(env, 0x15000001) is None
    env.close()


def test_plens_trusted_subset_drops_wide_layer(tmp_path):
    """MUT-E 靶(#617 评审建议 4):旁表写成真子集(漏 /16)时,lookup
    只回窄的那条——旁表被信任是受测行为:表里没有的层不补探,宽条不
    再出现在结果里。这条钉住「信任」不是恰好无害,而是读侧的真实契约;
    越界/失配防护在另两条用例(corrupt / epoch-mismatch)。"""
    env = _hand_env(tmp_path, NEW_V4, "pl4f")
    (tmp_path / "pl4f.lmdb.plens").write_text("1 32 24\n")   # 漏 16
    assert lookup(env, 0x01000007) == [N24]                  # 非 [N24, W16]
    env.close()


def test_plens_missing_full_range_same_results(tmp_path, caplog):
    """旁表缺失(旧格式 epoch 恒如此):退回全范围探测,结果不变;
    新格式库缺表告警一次(#617 评审建议 3 钉住)。"""
    import logging
    env = _hand_env(tmp_path, NEW_V4, "pl4b")        # 不写旁表
    with caplog.at_level(logging.WARNING):
        assert lookup(env, 0x01000007) == [N24, W16]
        assert lookup(env, 0x01020304) == [S32]
        assert lookup(env, 0x15000001) is None
    assert ".plens sidecar missing" in caplog.text
    env.close()


def test_plens_corrupt_falls_back_and_warns(tmp_path, caplog):
    """D.4 变异 (d) 靶:坏表(非整数 / 越界 / 空)必须退回全范围、结果
    不变、打 WARNING——把「读成空集合 = 库里什么都没有」就是变异 (d)
    本身,三条断言全部会红(加速件错当正确性件的典型错法)。加戳后
    "99\n" = 只有纪元 token 的空集,同样按坏表退全范围。"""
    import logging
    for name, text in (("pl4c", "abc\n"), ("pl4d", "99\n"), ("pl4e", "\n")):
        env = _hand_env(tmp_path, NEW_V4, name)
        (tmp_path / f"{name}.lmdb.plens").write_text(text)
        with caplog.at_level(logging.WARNING):
            assert lookup(env, 0x01000007) == [N24, W16], name
            assert lookup(env, 0x01020304) == [S32], name
        assert any(".plens" in r.message for r in caplog.records), name
        env.close()
        caplog.clear()


def test_plens_epoch_advance_rereads(tmp_path):
    """ptr 纪元前进 = 换 env 路径 = 重读旁表(缓存按 env 路径键控,
    epoch 建后不可变,无需失效钩子);顺带钉 rebuild 写出的旁表内容。"""
    from ipdb._sources._lmdb import (
        open_env_read, plens_path, read_ptr, rebuild_lmdb)
    base = tmp_path / "pl.txt.lmdb"
    rebuild_lmdb(iter([("1.0.0.0/16", W16)]), base,
                 reader_setter=lambda e: None)
    epoch1 = read_ptr(base)
    assert plens_path(base).read_text() == f"{epoch1} 16\n"
    env1 = open_env_read(tmp_path / f"{base.name}.{epoch1}")
    assert lookup(env1, 0x01000007) == [W16]
    env1.close()
    rebuild_lmdb(iter([("1.0.0.0/16", W16), ("1.0.0.0/24", N24)]), base,
                 reader_setter=lambda e: None)
    epoch2 = read_ptr(base)
    assert epoch2 != epoch1
    assert plens_path(base).read_text() == f"{epoch2} 16 24\n"
    env2 = open_env_read(tmp_path / f"{base.name}.{epoch2}")
    assert lookup(env2, 0x01000007) == [N24, W16]
    env2.close()


def test_plens_epoch_mismatch_treated_as_missing(tmp_path, caplog):
    """纪元戳失配 → 当缺表(#617 评审必改 2 的崩溃窗口:ptr=N、表是
    N+1 内容,重启后 cleanup_stale 删 N+1 目录,无戳表会继续给纪元 N
    服务、前缀长集合收缩时静默漏层)。手搭一个路径尾段是数字的 env
    (真走纪元比对支),.plens 首 token 写别的纪元:结果与无旁表时相同
    (全范围),WARNING 恰一次、文字是失配口径。"""
    import logging
    d = tmp_path / "stale.lmdb.7"
    env = lmdb.open(str(d), map_size=1 << 20)
    with env.begin(write=True) as txn:
        for k, end, ev in NEW_V4:
            txn.put(k, encode_value(end, ev))
    (tmp_path / "stale.lmdb.plens").write_text("99 24 16\n")   # 纪元 99 ≠ 7
    with caplog.at_level(logging.WARNING):
        assert lookup(env, 0x01000007) == [N24, W16]
        assert lookup(env, 0x01020304) == [S32]
        assert lookup(env, 0x15000001) is None
    assert sum("纪元戳和库不一致" in r.message for r in caplog.records) == 1
    env.close()
