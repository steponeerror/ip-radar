"""段表模块测试(#2156)。夹具源自建小 LMDB(两代键格式都覆盖);断言不钉死源数
(ADR 0018),以夹具注入的 SourceSpec 名单为准。"""

from __future__ import annotations

import ipaddress
import json
import random
import shutil
import types

import lmdb
import pytest

from ipdb import _segtable as st
from ipdb._sources import _lmdb

# ---------------------------------------------------------------- 夹具 ----


def _put(env, k, v):
    with env.begin(write=True) as txn:
        txn.put(k, v)


def _old_bin(start: int, end: int) -> tuple[bytes, bytes]:
    """旧格式二进制行值:首字节 0x01(ROW_BIN_V4)+ end(4B 大端),照
    ``_lmdb._end_int`` 的二进制分支。只保证建表侧可解(_end_int 读首 5 字节);
    完整 lookup 解析需要 interned payload 引用行,夹具不造,带二进制行的
    源不参与 lookup 对拍(见 foxtrot)。"""
    return start.to_bytes(4, "big"), bytes([0x01]) + end.to_bytes(4, "big")


def _bad_row(start: int) -> tuple[bytes, bytes]:
    """旧格式坏值:首字节 0xFF 不认识 → ``_end_int`` 抛 ValueError →
    建表计异常跳过(bad += 1),不中断整表。"""
    return start.to_bytes(4, "big"), b"\xff\x00bad"


def _old_json(start: int, end: int) -> tuple[bytes, bytes]:
    """旧格式:值 = JSON 首段引号 end(#1659 前的存量形态)。"""
    return start.to_bytes(4, "big"), f'["{end}",{{"note":"x"}}]'.encode()


def _new_cidr(net: str) -> tuple[bytes, bytes]:
    """新格式:键 = 起点 4B + 前缀长 1B;值 = JSON end 首段。"""
    n = ipaddress.ip_network(net)
    start = int(n.network_address)
    return start.to_bytes(4, "big") + bytes([n.prefixlen]), f'["{int(n.broadcast_address)}",{{}}]'.encode()


def _v6_old_json(start: int, end: int) -> tuple[bytes, bytes]:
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
    for name in ("alpha", "bravo", "charlie", "delta", "echo", "foxtrot"):
        d = root / f"{name}.lmdb.1"
        d.mkdir()
        dirs[name] = d
    env = _make_env(dirs["alpha"])  # 旧格式 JSON 值 + disjoint
    for s, e in ((10, 20), (100, 200), (2**32 - 50, 2**32 - 1)):
        _put(env, *_old_json(s, e))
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
    env = _make_env(dirs["foxtrot"])  # 旧格式二进制行值 + 一条坏值(不参与 lookup 对拍)
    _put(env, *_old_bin(30, 40))
    _put(env, *_bad_row(500))
    env.close()

    specs = [
        st.SourceSpec(name=n, epoch_dir=dirs[n], epoch_label="1",
                      disjoint=n in ("alpha", "charlie", "delta"),
                      category=None, is_threat=True, is_private=False)
        for n in ("alpha", "bravo", "charlie", "delta", "echo", "foxtrot")
    ]
    base = st.table_base("v4", root)
    meta = st.build_family("v4", root, sources=specs)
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
    env = _make_env(da)  # 新格式 disjoint(8000::/1 = 终点 2^128−1 的整尾段,F1)
    for net in ("2001:db8::/32", "::1/128", "2620:0:0::/48", "8000::/1"):
        _put(env, *_v6_new_cidr(net))
    env.close()
    (root / "v6alpha.lmdb.disjoint").write_text("1 1")
    env = _make_env(db)  # 旧格式 JSON 值嵌套(对齐 CIDR)
    for net in ("2620:0:0::/48", "2620:0:0:1234::/64"):
        n = ipaddress.ip_network(net)
        _put(env, *_v6_old_json(int(n.network_address), int(n.broadcast_address)))
    env.close()
    specs = [
        st.SourceSpec(name="v6alpha", epoch_dir=da, epoch_label="1", disjoint=True,
                      category=None, is_threat=False, is_private=False),
        st.SourceSpec(name="v6bravo", epoch_dir=db, epoch_label="1", disjoint=False,
                      category="geo_asn", is_threat=False, is_private=False),
    ]
    base = st.table_base("v6", root)
    meta = st.build_family("v6", root, sources=specs)
    envs = {
        "v6alpha": _lmdb.open_env_read(da),
        "v6bravo": _lmdb.open_env_read(db),
    }
    yield root, base, meta, envs
    for e in envs.values():
        e.close()


def _v4_sample():
    """10 万地址:10 万随机(定种子)+ 全部段边界(起点/终点/终点±1/中点,
    含 bravo 嵌套源的右端)。"""
    rng = random.Random(2156)
    bounds = [10, 20, 9, 21, 15, 100, 200, 99, 201, 150, 5, 15, 2000, 2999,
              2**32 - 50, 2**32 - 1, 2**32 - 49, 0, 2**32 - 2,
              10**9, 10**9 + 1, 2**31]
    bounds += [int(ipaddress.ip_network(n).network_address) for n in
               ("10.0.0.0/8", "10.1.0.0/16", "192.168.0.0/16", "192.168.1.0/24")]
    bounds += [int(ipaddress.ip_interface(n).ip) for n in
               ("10.1.255.255/16", "10.2.0.0/8", "192.168.1.255/24",
                "192.168.2.0/16", "11.0.0.0/8")]
    return [rng.randrange(2**32) for _ in range(100_000)] + bounds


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
    root.mkdir()
    assert st.load("v4", root) is None


# ---------------------------------------------------------------- F1–F9 回修新增 ----


def test_v6_full_tail_record_kept(v6_fix, monkeypatch):
    """F1:终点 = 2^128−1 的记录(8000::/1)不再整条丢:涂到轴尾。"""
    root, base, meta, _ = v6_fix
    monkeypatch.setenv(st.ENV_VAR, "1")
    table = st.load("v6", root)
    assert "v6alpha" in table.members(2**127)
    assert "v6alpha" in table.members(2**128 - 1)
    table.close()


def test_binary_old_format_source_members(v4_fix, monkeypatch):
    """F6:_old_bin 真造二进制旧格式行值后,该源正常入表、成员正确;
    坏值(首字节不认识)计异常跳过、不影响同源其余记录。"""
    root, base, meta, _ = v4_fix
    monkeypatch.setenv(st.ENV_VAR, "1")
    starts, ends, bad = st._read_records(root / "foxtrot.lmdb.1", 4)
    assert bad == 1  # 坏值计数 +1 分支被走到
    assert list(starts) == [30] and list(ends) == [40]
    table = st.load("v4", root)
    assert "foxtrot" in table.members(35)
    assert "foxtrot" not in table.members(45)
    table.close()


def test_starts_length_mismatch_raises(v4_fix, monkeypatch):
    """F2 加载侧防线:starts 长度与 meta 不符(模拟断电零长/全零产物)明确抛。"""
    root, base, meta, _ = v4_fix
    monkeypatch.setenv(st.ENV_VAR, "1")
    p = _lmdb.env_dir(base, 1) / "starts.u32"
    with open(p, "r+b") as f:
        f.truncate(p.stat().st_size - 4)
    with pytest.raises(ValueError, match="starts count mismatch"):
        st.load("v4", root)


def test_no_records_raises_and_cleans_dir(tmp_path):
    """F3:没有任何有记录的源时在合并前明确报错,不留空纪元目录。"""
    root = tmp_path / "segempty"
    root.mkdir()
    d = root / "only.lmdb.1"
    d.mkdir()
    env = _make_env(d)
    env.close()
    specs = [st.SourceSpec(name="only", epoch_dir=d, epoch_label="1",
                           disjoint=False, category=None, is_threat=False,
                           is_private=False)]
    with pytest.raises(ValueError, match="no enabled source has records"):
        st.build_family("v4", root, sources=specs)
    assert not list(root.glob("segtable.v4.*"))
    assert not (root / "segtable.v4.ptr").exists()


def test_members_negative_address_raises(v4_fix, monkeypatch):
    """备注:members() 对负数地址抛 ValueError,不再落最后一行。"""
    root, base, meta, _ = v4_fix
    monkeypatch.setenv(st.ENV_VAR, "1")
    table = st.load("v4", root)
    with pytest.raises(ValueError, match="negative address"):
        table.members(-1)
    table.close()


def test_load_missing_epoch_dir_raises(v4_fix, monkeypatch):
    """备注:load() 契约与 docstring 对齐:ptr 在而纪元目录缺 = 抛,不是 None。"""
    root, base, meta, _ = v4_fix
    monkeypatch.setenv(st.ENV_VAR, "1")
    shutil.rmtree(_lmdb.env_dir(base, 1))
    with pytest.raises(FileNotFoundError):
        st.load("v4", root)


def test_collect_sources_v6_filters_geo_and_empty(tmp_path, monkeypatch):
    """备注:collect_sources 的 v6 过滤:geo_asn 剔、无 v6 库剔、读不到 ptr(0 记录)剔。"""
    from ipdb import _registry
    from ipdb._sources import _lmdb as src_lmdb

    def fake(name, category, base):
        return types.SimpleNamespace(name=name, category=category, _lmdb6_base=base)

    sources = [
        fake("zz_geo", "geo_asn", tmp_path / "g"),      # v6 过滤:geo_asn 剔
        fake("b_empty", None, tmp_path / "empty"),      # read_ptr None(0 记录)剔
        fake("a_good", None, tmp_path / "a"),            # 保留
        types.SimpleNamespace(name="v4_only", category=None, _lmdb6_base=None),  # 无 v6 库剔
    ]
    monkeypatch.setattr(_registry, "enabled_sources", lambda: sources)
    monkeypatch.setattr(_registry, "private_source_names", set)
    monkeypatch.setattr(src_lmdb, "read_ptr", lambda p: None if p.name == "empty" else 1)
    monkeypatch.setattr(src_lmdb, "env_dir", lambda base, epoch: base)
    monkeypatch.setattr(src_lmdb, "read_disjoint_flag", lambda base, epoch: False)
    out = st.collect_sources("v6")
    assert [s.name for s in out] == ["a_good"]


def test_v4_members_matches_lookup(v4_fix, monkeypatch):
    root, base, meta, envs = v4_fix
    monkeypatch.setenv(st.ENV_VAR, "1")
    # 空库 echo 被剔除;names 按字母序;foxtrot(二进制行)在建但不参与 lookup 对拍
    assert meta["names"] == ["alpha", "bravo", "charlie", "delta", "foxtrot"]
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
    assert meta["nseg"] > 0 and meta["format"] == 2
    assert meta["epochs"] == ["1", "1", "1", "1", "1"]
    assert meta["disjoint"] == [True, False, True, True, False]
    # 写侧换格式 2(#2221):v4 夹具源名都不在 DENSE_SOURCE_NAMES →
    # 全稀疏,位图行宽不存在(nb == 0);format == 2 由读侧 needs_rebuild
    # 三态测试另钉,这里只钉 meta 字段本身
    assert meta["format"] == 2
    assert meta["nb_dense"] == 0 and meta["n_dense"] == 0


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



def test_post_commit_failure_keeps_epoch(tmp_path, monkeypatch):
    """P1-1:提交(.ptr 写入)之后的步骤抛错,不得删掉已提交的新纪元目录,
    也不得把指针弄悬空 —— 清理分支只对提交之前生效。"""
    root = tmp_path / "segdata-postcommit"
    root.mkdir()
    d = root / "alpha.lmdb.1"
    d.mkdir()
    env = _make_env(d)
    _put(env, *_old_json(10, 20))
    env.close()
    specs = [st.SourceSpec(name="alpha", epoch_dir=d, epoch_label="1",
                           disjoint=False, category=None, is_threat=False,
                           is_private=False)]
    base = st.table_base("v4", root)

    def _boom():
        raise RuntimeError("simulated failure after commit")

    monkeypatch.setattr(st, "peak_rss_mb", _boom)
    with pytest.raises(RuntimeError, match="simulated failure after commit"):
        st.build_family("v4", root, sources=specs)
    epoch = _lmdb.read_ptr(base)
    target = _lmdb.env_dir(base, epoch)
    assert target.is_dir()  # 新纪元目录还在
    monkeypatch.setenv(st.ENV_VAR, "1")
    table = st.load("v4", root)
    assert table is not None and table.names == ["alpha"]
    table.close()
