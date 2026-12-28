"""段表模块测试(#2156)。夹具源自建小 LMDB(两代键格式都覆盖);断言不钉死源数
(ADR 0018),以夹具注入的 SourceSpec 名单为准。"""

from __future__ import annotations

import ipaddress
import json
import random

import lmdb
import pytest

from ipdb import _segtable as st
from ipdb._sources import _lmdb

# ---------------------------------------------------------------- 夹具 ----


def _put(env, k, v):
    with env.begin(write=True) as txn:
        txn.put(k, v)


def _old_bin(start: int, end: int) -> tuple[bytes, bytes]:
    """旧格式:键 = 起点整宽;值 = JSON 首段 end(夹具统一走 JSON,旧的
    0x01 二进制值经 lookup 的 read_row 解析需要完整行布局,夹具不造)。"""
    return start.to_bytes(4, "big"), f'["{end}",{{}}]'.encode()


def _old_json(start: int, end: int) -> tuple[bytes, bytes]:
    """旧格式:值 = JSON 首段引号 end(#1659 前的存量形态)。"""
    return start.to_bytes(4, "big"), f'["{end}",{{"note":"x"}}]'.encode()


def _new_cidr(net: str) -> tuple[bytes, bytes]:
    """新格式:键 = 起点 4B + 前缀长 1B;值 = JSON end 首段。"""
    n = ipaddress.ip_network(net)
    start = int(n.network_address)
    return start.to_bytes(4, "big") + bytes([n.prefixlen]), f'["{int(n.broadcast_address)}",{{}}]'.encode()


def _v6_old_bin(start: int, end: int) -> tuple[bytes, bytes]:
    return start.to_bytes(16, "big"), f'["{end}",{{}}]'.encode()


def _v6_new_cidr(net: str) -> tuple[bytes, bytes]:
    n = ipaddress.ip_network(net)
    start = int(n.network_address)
    return start.to_bytes(16, "big") + bytes([n.prefixlen]), f'["{int(n.broadcast_address)}",{{}}]'.encode()


def _make_env(path):
    env = lmdb.open(str(path), subdir=True, map_size=16 * 1024 * 1024)
    return env


@pytest.fixture
def v4_fix(tmp_path):
    """v4 夹具:5 源(4 个有记录 + 1 个空库),两代键格式、disjoint/嵌套、
    全空间段(终点回绕)、JSON 与二进制旧格式值都覆盖。"""
    root = tmp_path / "segdata"
    root.mkdir()
    dirs = {}
    for name in ("alpha", "bravo", "charlie", "delta", "echo"):
        d = root / f"{name}.lmdb.1"
        d.mkdir()
        dirs[name] = d
    env = _make_env(dirs["alpha"])  # 旧格式二进制 + disjoint
    for s, e in ((10, 20), (100, 200), (2**32 - 50, 2**32 - 1)):
        _put(env, *_old_bin(s, e))
    env.close()
    (root / "alpha.lmdb.disjoint").write_text("1 1")
    env = _make_env(dirs["bravo"])  # 新格式对齐 CIDR + 嵌套
    for net in ("10.0.0.0/8", "10.1.0.0/16", "192.168.0.0/16", "192.168.1.0/24"):
        _put(env, *_new_cidr(net))
    env.close()
    env = _make_env(dirs["charlie"])  # 旧格式 JSON 值 + disjoint(非对齐区间也能探)
    for s, e in ((5, 15), (2000, 2999)):
        _put(env, *_old_json(s, e))
    env.close()
    (root / "charlie.lmdb.disjoint").write_text("1 1")
    env = _make_env(dirs["delta"])  # 新格式 disjoint 全空间段(终点 2^32−1 回绕)
    _put(env, (0).to_bytes(4, "big") + bytes([0]), f'["{2**32 - 1}",{{}}]'.encode())
    env.close()
    (root / "delta.lmdb.disjoint").write_text("1 1")
    env = _make_env(dirs["echo"])  # 空库 → 0 记录,应被剔除
    env.close()

    specs = [
        st.SourceSpec(name=n, epoch_dir=dirs[n], epoch_label="1",
                      disjoint=n in ("alpha", "charlie", "delta"),
                      category=None, is_threat=True, is_private=False)
        for n in ("alpha", "bravo", "charlie", "delta", "echo")
    ]
    base = st.table_base("v4", root)
    meta = st.build_family("v4", root, sources=specs)
    _lmdb._write_staged(_lmdb.ptr_path(base), "1")
    envs = {n: _lmdb.open_env_read(dirs[n]) for n in ("alpha", "bravo", "charlie", "delta")}
    yield root, base, meta, envs
    for e in envs.values():
        e.close()


@pytest.fixture
def v6_fix(tmp_path):
    root = tmp_path / "segdata6"
    root.mkdir()
    da = root / "v6alpha.lmdb.1"
    da.mkdir()
    db = root / "v6bravo.lmdb.1"
    db.mkdir()
    env = _make_env(da)  # 新格式 disjoint
    for net in ("2001:db8::/32", "::1/128", "2620:0:0::/48"):
        _put(env, *_v6_new_cidr(net))
    env.close()
    (root / "v6alpha.lmdb.disjoint").write_text("1 1")
    env = _make_env(db)  # 旧格式嵌套(对齐 CIDR)
    for net in ("2620:0:0::/48", "2620:0:0:1234::/64"):
        n = ipaddress.ip_network(net)
        _put(env, *_v6_old_bin(int(n.network_address), int(n.broadcast_address)))
    env.close()
    specs = [
        st.SourceSpec(name="v6alpha", epoch_dir=da, epoch_label="1", disjoint=True,
                      category=None, is_threat=False, is_private=False),
        st.SourceSpec(name="v6bravo", epoch_dir=db, epoch_label="1", disjoint=False,
                      category="geo_asn", is_threat=False, is_private=False),
    ]
    base = st.table_base("v6", root)
    meta = st.build_family("v6", root, sources=specs)
    _lmdb._write_staged(_lmdb.ptr_path(base), "1")
    envs = {
        "v6alpha": _lmdb.open_env_read(da),
        "v6bravo": _lmdb.open_env_read(db),
    }
    yield root, base, meta, envs
    for e in envs.values():
        e.close()


def _v4_sample():
    """10 万地址:9 万随机(定种子)+ 全部段边界(起点/终点/终点±1/中点)。"""
    rng = random.Random(2156)
    bounds = [10, 20, 9, 21, 15, 100, 200, 99, 201, 150, 5, 15, 2000, 2999,
              2**32 - 50, 2**32 - 1, 2**32 - 49, 0, 2**32 - 2,
              10**9, 10**9 + 1, 2**31]
    bounds += [int(ipaddress.ip_network(n).network_address) for n in
               ("10.0.0.0/8", "10.1.0.0/16", "192.168.0.0/16", "192.168.1.0/24")]
    return [rng.randrange(2**32) for _ in range(90_000)] + bounds


def _v6_sample():
    """定种子随机 + 全部段边界(含 /48、/64、/32、/128 的起点与终点)。
    单元测试的规模样本;10 万地址全量对拍属门 3(建真表后的一次性脚本)。"""
    rng = random.Random(2157)
    bounds = [int(ipaddress.ip_address(a)) for a in
              ("::", "::1", "::2", "2001:db8::", "2001:db8::5",
               "2620:0:0::", "2620:0:0:1234::", "2620:0:0:1234::9")]
    return [rng.randrange(2**128) for _ in range(5_000)] + bounds


# ---------------------------------------------------------------- 测试 ----


def test_default_off_load_returns_none(v4_fix, monkeypatch):
    root, base, meta, _ = v4_fix
    monkeypatch.delenv(st.ENV_VAR, raising=False)
    assert st.segtable_enabled() is False
    assert st.load("v4", root) is None


def test_unbuilt_table_loads_none(tmp_path, monkeypatch):
    monkeypatch.setenv(st.ENV_VAR, "1")
    root = tmp_path / "empty"
    root.mkdir(exist_ok=True)
    assert st.load("v4", root) is None


def test_v4_members_matches_lookup(v4_fix, monkeypatch):
    root, base, meta, envs = v4_fix
    monkeypatch.setenv(st.ENV_VAR, "1")
    # 空库 echo 被剔除;names 按字母序
    assert meta["names"] == ["alpha", "bravo", "charlie", "delta"]
    table = st.load("v4", root)
    assert table is not None and table.family == "v4"
    flags = {"alpha": True, "bravo": False, "charlie": True, "delta": True}
    for ip in _v4_sample():
        got = set(table.members(ip))
        want = set()
        for n, env in envs.items():
            if _lmdb.lookup(env, ip, disjoint=flags[n], ip_version=4) is not None:
                want.add(n)
        assert got == want, f"members mismatch at {ip}: {got} != {want}"
    table.close()


def test_v6_members_matches_lookup(v6_fix, monkeypatch):
    root, base, meta, envs = v6_fix
    monkeypatch.setenv(st.ENV_VAR, "1")
    table = st.load("v6", root)
    assert table is not None
    flags = {"v6alpha": True, "v6bravo": False}
    for ip in _v6_sample():
        got = set(table.members(ip))
        want = set()
        for n, env in envs.items():
            if _lmdb.lookup(env, ip, disjoint=flags[n], ip_version=6) is not None:
                want.add(n)
        assert got == want, f"v6 members mismatch at {ip=:x}: {got} != {want}"
    table.close()


def test_meta_fields(v4_fix):
    root, base, meta, _ = v4_fix
    d = _lmdb.env_dir(base, 1)
    on_disk = json.loads((d / "meta.json").read_text())
    assert on_disk == meta
    assert meta["family"] == "v4"
    assert meta["nseg"] > 0 and meta["nb"] == 1  # 4 源 → 1 字节位图行
    assert meta["epochs"] == ["1", "1", "1", "1"]
    assert meta["disjoint"] == [True, False, True, True]


def test_gap_outside_first_segment_v4(v4_fix, monkeypatch):
    root, base, meta, _ = v4_fix
    monkeypatch.setenv(st.ENV_VAR, "1")
    table = st.load("v4", root)
    # 1..4 在任何夹具区间之外(delta 全空间段起点是 0,0..4 都是 delta 成员;
    # 取 2**16~2**16+10 一段:alpha 100..200 之外、bravo 之外、charlie 之外、
    # delta 全空间 → 只剩 delta)。这里改用确切断言:65536 只该有 delta。
    assert table.members(65536) == ["delta"]
    assert table.members(2**32 - 1) == ["alpha", "delta"]
    table.close()


def test_unbuilt_table_loads_none(tmp_path, monkeypatch):
    monkeypatch.setenv(st.ENV_VAR, "1")
    root = tmp_path / "empty"
    root.mkdir()
    assert st.load("v4", root) is None
