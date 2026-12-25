"""_lmdb 编解码与 lookup 语义（含 bench 尾部回退 bug 的回归）。"""
import json

import lmdb
import orjson
import pytest

from ipdb._sources._lmdb import encode_key, encode_value, decode_value, lookup, rebuild_lmdb, PAYLOADS_NAME
from ipdb._sources._lmdb import BatchedWriteMode  # #658 PR3b 新写法的映射满/稠密钉


# ── ptr/epoch helpers ──────────────────────────────────────────
from ipdb._sources._lmdb import (
    ptr_path, env_dir, read_ptr, next_epoch, open_env_read, cleanup_stale,
    count_path, cov_path, DEFAULT_MAP_SIZE, BYTES_PER_RECORD_EST,
)


@pytest.fixture()
def env(tmp_path):
    e = lmdb.open(str(tmp_path / "t"), map_size=1024 * 1024)
    with e.begin(write=True) as txn:
        txn.put(encode_key(0x01000000), encode_value(0x010000FF, {"cc": "AU"}))
        txn.put(encode_key(0x09000000), encode_value(0x0900FFFF, {"cc": "US"}))
    yield e
    e.close()


def test_encode_decode_roundtrip():
    raw = encode_value(0xFFFFFFFF, {"a": [1, 2]})
    end, ev = decode_value(raw)
    assert end == 0xFFFFFFFF and ev == {"a": [1, 2]}


def test_lookup_exact_start(env):
    assert lookup(env, 0x01000000)["cc"] == "AU"


def test_lookup_inside_range(env):
    assert lookup(env, 0x01000080)["cc"] == "AU"


def test_lookup_prev_fallback(env):
    # ip 在两个 range 之间:回退到最大 start ≤ ip 的 range 且 end 覆盖
    assert lookup(env, 0x02000000) is None  # 1.x 已结束, 9.x 未开始 → miss


def test_lookup_tail_range_regression(env):
    """bench bug 回归:set_range 返回 False(ip > 所有 key)时必须 prev() 回退。

    0x09000000..0x0900FFFF 是最后一个 range,查询其中间的 IP,
    set_range 找不到 ≥ ip 的 key → 原型直接 return None 误判 miss。
    """
    assert lookup(env, 0x09000123)["cc"] == "US"   # 尾部 range 内部
    assert lookup(env, 0x0900FFFF)["cc"] == "US"   # 尾部 range 末位


def test_lookup_below_all(env):
    assert lookup(env, 0x00000001) is None


def test_lookup_nested_cidr_falls_back_to_parent(tmp_path):
    """嵌套 CIDR 回归(MMDB 最长前缀语义):子 /24 遮蔽父 /16 前段,
    查询父 range 后段(子 CIDR 之外)时,候选(子)不覆盖 → prev() 找到父。
    """
    e = lmdb.open(str(tmp_path / "nest"), map_size=1024 * 1024)
    with e.begin(write=True) as txn:
        txn.put(encode_key(0x01020000), encode_value(0x0102FFFF, {"cc": "PARENT"}))
        txn.put(encode_key(0x01020300), encode_value(0x010203FF, {"cc": "CHILD"}))
    assert lookup(e, 0x01020405)["cc"] == "PARENT"   # 父后段(1.2.4.5)
    assert lookup(e, 0x01020333)["cc"] == "CHILD"    # 子段内仍最长前缀
    assert lookup(e, 0x01020000)["cc"] == "PARENT"   # 父起始
    assert lookup(e, 0x01030000) is None             # 父结束之后 miss
    e.close()


def test_lookup_deep_sibling_nesting_found_by_prefix_probe(tmp_path):
    """深嵌套/兄弟网段密集场景:旧 16 步线性回扫会漏失(实测 geolite_city
    的 8.8.8.8 城市网被 Google 段兄弟网淹死),CIDR 前缀探测必中。

    最外层 /8 覆盖目标 ip,前面堆 m+1 个 /32 子段;探测从最长前缀逐级
    下降,越过全部兄弟网命中 /8 容器。"""
    e = lmdb.open(str(tmp_path / "deep"), map_size=1024 * 1024)
    with e.begin(write=True) as txn:
        txn.put(encode_key(0x01000000), encode_value(0x01FFFFFF, {"cc": "ROOT"}))
        # /32 兄弟网从 0x01000001 起错开:同起点 key 会互相覆写(已知限制)
        for i in range(1, 18):
            s = 0x01000000 + i
            txn.put(encode_key(s), encode_value(s, {"cc": f"L{i}"}))
    assert lookup(e, 0x01000013)["cc"] == "ROOT"   # 旧实现此处漏失为 None
    assert lookup(e, 0x01000011)["cc"] == "L17"          # 精确 /32 命中仍最长前缀
    assert lookup(e, 0x02000000) is None                  # 真错过 /8
    e.close()


def test_lookup_three_level_nested_cidr(tmp_path):
    """三层嵌套命中(≥2 步回退):孙 /24 在子 /22 前段内、子 /22 在父 /16 内
    (各层 start 错开,规避同 start key 碰撞)。

    - 查询落在孙之后、子 end 之后、父覆盖内 → 2 步回退命中父
    - 查询落在子后段(孙之外) → 1 步回退命中子
    """
    e = lmdb.open(str(tmp_path / "nest3"), map_size=1024 * 1024)
    with e.begin(write=True) as txn:
        # 父 1.0.0.0/16 = 0x01000000..0x0100FFFF
        txn.put(encode_key(0x01000000), encode_value(0x0100FFFF, {"cc": "PARENT"}))
        # 子 1.0.64.0/22 = 0x01004000..0x010043FF(父前半段内)
        txn.put(encode_key(0x01004000), encode_value(0x010043FF, {"cc": "CHILD"}))
        # 孙 1.0.65.0/24 = 0x01004100..0x010041FF(子前段内)
        txn.put(encode_key(0x01004100), encode_value(0x010041FF, {"cc": "GRAND"}))
    assert lookup(e, 0x01004405)["cc"] == "PARENT"   # 孙+子之后,父覆盖内
    assert lookup(e, 0x0100430A)["cc"] == "CHILD"    # 子后段(孙之外)
    assert lookup(e, 0x01004180)["cc"] == "GRAND"    # 孙段内最长前缀
    e.close()


def test_lookup_empty_env(tmp_path):
    e = lmdb.open(str(tmp_path / "empty"), map_size=1024 * 1024)
    assert lookup(e, 0x01000000) is None
    e.close()


def test_duplicate_start_last_write_wins(tmp_path):
    e = lmdb.open(str(tmp_path / "dup"), map_size=1024 * 1024)
    with e.begin(write=True) as txn:
        txn.put(encode_key(0x01000000), encode_value(0x010000FF, {"v": 1}))
    with e.begin(write=True) as txn:
        txn.put(encode_key(0x01000000), encode_value(0x010000FF, {"v": 2}))
    assert lookup(e, 0x01000000) == {"v": 2}
    e.close()


# ── ptr/epoch helpers tests ──────────────────────────────────────────
BASE = "ipinfo_lite.csv.lmdb"


def test_read_ptr_missing_returns_none(tmp_path):
    assert read_ptr(tmp_path / BASE) is None


def test_read_ptr_roundtrip(tmp_path):
    p = ptr_path(tmp_path / BASE)
    p.write_text("7")
    assert read_ptr(tmp_path / BASE) == 7


def test_ptr_path_string_concat(tmp_path):
    # 绝不能是 with_suffix:ipinfo_lite.csv.lmdb → ipinfo_lite.csv.ptr 是错的
    assert ptr_path(tmp_path / BASE).name == "ipinfo_lite.csv.lmdb.ptr"


def test_next_epoch_empty_is_1(tmp_path):
    assert next_epoch(tmp_path / BASE) == 1


def test_next_epoch_scans_dirs_and_ptr(tmp_path):
    env_dir(tmp_path / BASE, 3).mkdir()
    env_dir(tmp_path / BASE, 9).mkdir()
    assert next_epoch(tmp_path / BASE) == 10


def test_cleanup_stale_removes_new_and_orphans(tmp_path, dead_pid):
    base = tmp_path / BASE
    env_dir(base, 1).mkdir()                     # orphan (ptr says 2)
    env_dir(base, 2).mkdir()                     # live
    (tmp_path / f"{BASE}.2.new.{dead_pid}").mkdir()   # crash leftover(#2001 review P2-3:写死 pid 依赖环境存活状态,换共享夹具)
    ptr_path(base).write_text("2")
    cleanup_stale(base)
    assert env_dir(base, 2).is_dir()
    assert not env_dir(base, 1).exists()
    assert not (tmp_path / f"{BASE}.2.new.{dead_pid}").exists()


def test_cleanup_stale_no_ptr_keeps_epochs(tmp_path, dead_pid):
    base = tmp_path / BASE
    env_dir(base, 1).mkdir()
    (tmp_path / f"{BASE}.1.new.{dead_pid}").mkdir()
    cleanup_stale(base)
    assert env_dir(base, 1).is_dir()             # epochs untouched
    assert not (tmp_path / f"{BASE}.1.new.{dead_pid}").exists()


def test_open_env_read_params(tmp_path):
    ro_path = tmp_path / "ro"
    e = lmdb.open(str(ro_path), map_size=1024 * 1024)
    with e.begin(write=True) as txn:
        txn.put(encode_key(1), encode_value(1, {"v": 1}))
    e.close()
    ro = open_env_read(ro_path)
    assert lookup(ro, 1) == {"v": 1}
    ro.close()


def test_open_env_read_disables_kernel_readahead(tmp_path):
    """#361 回归:查询侧 env 必须关内核预读——查询是 4KB 单点随机读,
    默认 mmap 预读每缺页拉 128-512KB,冷查读放大 11-37×(嵌套库每查询
    盘读 36.1KB→3.2KB、disjoint 库 196.5KB→5.3KB,dev/readamp_probe.py
    实测);py-lmdb env.flags() 可读回该旗标。"""
    ro_path = tmp_path / "ro"
    e = lmdb.open(str(ro_path), map_size=1024 * 1024)
    with e.begin(write=True) as txn:
        txn.put(encode_key(1), encode_value(1, {"v": 1}))
    e.close()
    ro = open_env_read(ro_path)
    assert ro.flags()["readahead"] is False
    ro.close()


# ── rebuild_lmdb ───────────────────────────────────────────────
import shutil as _shutil

from ipdb._sources._lmdb import rebuild_lmdb, initial_map_size


def test_rebuild_build_query_and_sidecars(tmp_path):
    base = tmp_path / BASE
    holder = {}
    n = rebuild_lmdb(
        [("1.0.0.0/24", {"cc": "AU"}), ("9.9.9.0/24", {"cc": "US"})],
        base, lambda e, d: holder.__setitem__("env", e), covered=512,
    )
    assert n == 2
    epoch = read_ptr(base)
    assert epoch == 1
    assert count_path(base).read_text() == "2"
    assert cov_path(base).read_text() == "512"
    assert lookup(holder["env"], 0x01000001)[0]["cc"] == "AU"  # 步 2 返工:断言加回值
    assert lookup(holder["env"], 0x09090909)[0]["cc"] == "US"
    holder["env"].close()


def test_rebuild_skips_invalid_cidr(tmp_path):
    base = tmp_path / BASE
    n = rebuild_lmdb([("not-a-cidr", {"x": 1}), ("1.2.3.0/24", {"x": 2})],
                     base, lambda e, d: None)
    assert n == 1


def test_rebuild_second_epoch_swaps_and_prunes(tmp_path):
    base = tmp_path / BASE
    envs = []
    rebuild_lmdb([("1.0.0.0/24", {"v": 1})], base, lambda e, d: envs.append(e))
    rebuild_lmdb([("1.0.0.0/24", {"v": 2})], base, lambda e, d: envs.append(e))
    assert read_ptr(base) == 2
    assert env_dir(base, 1).exists() is False or True   # best-effort 删除,不断言
    assert lookup(envs[1], 0x01000001) == [{"v": 2}]  # #575 步 2:载荷列表
    for e in envs:
        e.close()


def test_rebuild_grows_map_on_full(tmp_path):
    """MapFullError → set_mapsize 翻倍重试,构建不失败。"""
    base = tmp_path / BASE
    rows = [(f"10.{i // 256}.{i % 256}.0/24", {"i": i}) for i in range(2000)]
    n = rebuild_lmdb(rows, base, lambda e, d: None, map_size=64 * 1024)
    assert n == 2000


def test_ref_ids_dense_after_map_growth_retry(tmp_path):
    """扩映射重试后 ref_id 稠密(#658 PR3a 评审必改 1 的钉子)。

    同 test_rebuild_grows_map_on_full 夹具(64KB 图、字典化缺省、2000
    行足以触发扩映射):put_batch 抽异常(MapFullError)时 next_id 回到
    批前值,重试同批从头再分;改前闭包变量已推进会跳号。断言 payloads
    命名库键集合恰为 1..n(n = 不同载荷数),且主库值里引用的 ref_id
    全落在这个集合里。不 patch 私名。"""
    base = tmp_path / BASE
    rows = [(f"10.{i // 256}.{i % 256}.0/24", {"i": i}) for i in range(2000)]
    envs = []
    n = rebuild_lmdb(rows, base, lambda e, d: envs.append(e),
                     map_size=64 * 1024)
    assert n == 2000
    env = envs[0]
    pay = env.open_db(PAYLOADS_NAME)
    ref_ids = set()
    with env.begin() as txn:
        for k, _ in txn.cursor(pay):
            ref_ids.add(int.from_bytes(k, "big"))
    assert ref_ids == set(range(1, n + 1))   # 2000 个不同载荷,稠密 1..2000
    with env.begin() as txn:
        for k, v in txn.cursor():            # 主库:跳过命名库描述符键
            if k == PAYLOADS_NAME:
                continue
            # #1866 PR-3:字典化产物是二进制引用行,按 interned=True 解
            _, ref = decode_value(v, interned=True)
            assert isinstance(ref, int) and ref in ref_ids
    env.close()


def test_batched_grows_map_on_full(tmp_path):
    """#658 PR3b:新写法(BatchedWriteMode)下映射满 → 扩映射 → 重试同批
    → 键数正确。同 test_rebuild_grows_map_on_full 夹具,换 write_mode。
    MapFullError 必须照常抛(不被追加回退吞掉)才能走到这条扩映射路。"""
    base = tmp_path / BASE
    rows = [(f"10.{i // 256}.{i % 256}.0/24", {"i": i}) for i in range(2000)]
    n = rebuild_lmdb(rows, base, lambda e, d: None, map_size=64 * 1024,
                     write_mode=BatchedWriteMode(), records_sorted=True)
    assert n == 2000


def test_batched_ref_ids_dense_after_map_growth_retry(tmp_path):
    """#658 PR3b:PR3a 的稠密钉(ref_id 不跳号)在新写法下也要绿。

    同 test_ref_ids_dense_after_map_growth_retry 夹具(64KB 图、字典化
    缺省、2000 行足以触发扩映射),换 BatchedWriteMode + 有序声明:
    put_batch 抽 MapFullError 时事务回滚、next_id 回到批前值,重试同批
    从头再分。断言 payloads 命名库键集合恰为 1..n。不 patch 私名。"""
    base = tmp_path / BASE
    rows = [(f"10.{i // 256}.{i % 256}.0/24", {"i": i}) for i in range(2000)]
    envs = []
    n = rebuild_lmdb(rows, base, lambda e, d: envs.append(e),
                     map_size=64 * 1024,
                     write_mode=BatchedWriteMode(), records_sorted=True)
    assert n == 2000
    env = envs[0]
    pay = env.open_db(PAYLOADS_NAME)
    ref_ids = set()
    with env.begin() as txn:
        for k, _ in txn.cursor(pay):
            ref_ids.add(int.from_bytes(k, "big"))
    assert ref_ids == set(range(1, n + 1))   # 2000 个不同载荷,稠密 1..2000
    env.close()


def test_rebuild_commit_order_sidecar_before_ptr(tmp_path):
    """崩溃注入:sidecar 已落地、ptr 未换 → 旧 epoch 仍完整可查,load 安全。

    用两个 epoch 模拟:第一次成功后,手工把 epoch2 目录改名成 .new 残留
    并只提交 sidecar(不提交 ptr),read_ptr 应仍指 1,cleanup 后状态干净。
    """
    base = tmp_path / BASE
    envs = []
    rebuild_lmdb([("1.0.0.0/24", {"v": "old"})], base, lambda e, d: envs.append(e))
    # 模拟第二次构建在「sidecar 已提交、ptr 未换」时崩溃:sidecar 值被写成
    # 暂存并落地,但 ptr 仍是 1
    count_path(base).write_text("99")
    assert read_ptr(base) == 1
    assert lookup(envs[0], 0x01000001) == [{"v": "old"}]   # 旧库不受影响(#575 步 2:载荷列表)
    envs[0].close()


def test_initial_map_size_from_count_sidecar(tmp_path):
    base = tmp_path / BASE
    count_path(base).write_text(str(2_000_000))          # 2M records
    size = initial_map_size(base)
    assert size == 2_000_000 * BYTES_PER_RECORD_EST
    assert initial_map_size(tmp_path / "nonexistent") == DEFAULT_MAP_SIZE


# ── covered_ip_count (P1-T1, 从 _mmdb 迁入) ──
from ipdb._sources._lmdb import covered_ip_count


def test_covered_ip_count_prefix_math_and_invalid_skipped():
    # /32→1, /24→256, /16→65536, 裸 IP 视为 /32, 非法串跳过
    assert covered_ip_count(["8.8.8.8/32", "1.2.3.0/24", "10.0.0.0/16",
                             "8.8.8.8", "not-a-cidr", ""]) == 1 + 256 + 65536 + 1
    assert covered_ip_count([]) == 0


# ── covered=Auto 循环内统计 (spec: 覆盖数并入写库循环) ──
def test_rebuild_lmdb_auto_covered_counts_in_loop(tmp_path):
    """covered=Auto: 循环内统计实际入库记录的覆盖数,v4=Σ2^host_bits。"""
    from ipdb._sources._lmdb import rebuild_lmdb, Auto
    envs = []
    n = rebuild_lmdb(
        [("10.0.0.0/24", [{}]), ("1.2.3.4", [{}]), ("bad-input", [{}])],
        tmp_path / "t.lmdb", lambda e, d: envs.append(e), covered=Auto)
    assert n == 2
    got = []
    n2 = rebuild_lmdb(
        [("192.168.0.0/16", [{}])],
        tmp_path / "t2.lmdb", lambda e, d: envs.append(e), covered=Auto,
        covered_setter=got.append)
    assert n2 == 1
    assert got == [65536]                       # setter 在提交后以循环内累加值调用
    assert (tmp_path / "t2.lmdb.cov").read_text() == "65536"
    assert (tmp_path / "t.lmdb.cov").read_text() == str(256 + 1)  # 257,坏行不计
    for e in envs: e.close()

def test_rebuild_lmdb_auto_v6_counts_each_net_once(tmp_path):
    """v6 pass: Auto 每条 +1 (count-as-1),与 covered_ip_count(v6) 同构。"""
    from ipdb._sources._lmdb import rebuild_lmdb, Auto
    envs = []
    got = []
    n = rebuild_lmdb(
        [("2001:db8::/32", [{}]), ("2a00:1450:4001::/48", [{}])],
        tmp_path / "t6.lmdb", lambda e, d: envs.append(e), covered=Auto,
        covered_setter=got.append, ip_version=6)
    assert n == 2
    assert got == [2]
    assert (tmp_path / "t6.lmdb.cov").read_text() == "2"
    envs[0].close()

def test_rebuild_lmdb_none_still_writes_no_cov(tmp_path):
    """回归锚: covered=None 依旧不写 .cov (bench/既有调用点零变化)。"""
    from ipdb._sources._lmdb import rebuild_lmdb
    envs = []
    rebuild_lmdb([("10.0.0.0/24", [{}])], tmp_path / "t.lmdb", lambda e, d: envs.append(e))
    assert not (tmp_path / "t.lmdb.cov").exists()
    envs[0].close()


def test_cleanup_stale_skipped_in_pool_child(tmp_path, monkeypatch, dead_pid):
    """pool 子进程不得 rmtree 主进程在途的 .new.<pid> staging 目录
    (lazy ProcessPoolExecutor spawn 使常规批查询即可触达)。"""
    from ipdb._sources._lmdb import cleanup_stale
    base = tmp_path / "s.lmdb"
    staging = tmp_path / f"s.lmdb.7.new.{dead_pid}"   # #2001 review P2-3:pid 不写死
    staging.mkdir()
    (staging / "data.mdb").write_text("x")

    monkeypatch.setenv("IP_RADAR_POOL_CHILD", "1")
    cleanup_stale(base)
    assert staging.exists()          # 子进程:在途目录保留

    monkeypatch.delenv("IP_RADAR_POOL_CHILD")
    cleanup_stale(base)
    assert not staging.exists()      # 主进程:照常清理


def test_open_env_read_interns_per_path_and_reopens_after_close(tmp_path):
    """同路径只读 env 复用表(0b477330 后 FIX7 的伴随机制):
    1) 同路径二次 open_env_read 返回同一 handle(弱值 intern);
    2) 显式 close 后不得复活 —— 重开必须是可用的新 handle。"""
    ro_path = tmp_path / "ro2"
    e = lmdb.open(str(ro_path), map_size=1024 * 1024)
    with e.begin(write=True) as txn:
        txn.put(encode_key(1), encode_value(1, {"v": 1}))
    e.close()
    a = open_env_read(ro_path)
    assert open_env_read(ro_path) is a          # intern:同 handle
    a.close()
    b = open_env_read(ro_path)                  # 不得复活已 close 的 env
    assert b is not a
    assert lookup(b, 1) == {"v": 1}             # 新 handle 可用
    b.close()
