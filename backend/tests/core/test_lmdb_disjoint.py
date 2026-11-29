import pytest

from ipdb._sources._lmdb import (
    rebuild_lmdb, detect_disjoint, disjoint_path, read_disjoint_flag, read_ptr)

def _build(tmp_path, records, name="t"):
    base = tmp_path / f"{name}.lmdb"
    n = rebuild_lmdb(iter(records), base, on_commit=lambda e, d: None)
    return base, n

DISJOINT = [("10.0.0.0/8", {"a": 1}), ("20.0.0.0/16", {"a": 2}), ("30.0.0.0/24", {"a": 3})]
NESTED   = [("10.0.0.0/8", {"a": 1}), ("10.1.0.0/16", {"a": 2}), ("10.1.2.0/24", {"a": 3})]
SAME_START = [("10.0.0.0/8", {"a": 1}), ("10.0.0.0/16", {"a": 2})]   # #575 步 2:同起点异长两条都存,各占一键

def test_detect_disjoint_true(tmp_path):
    base, _ = _build(tmp_path, DISJOINT)
    import lmdb
    from ipdb._sources._lmdb import open_env_read, read_ptr
    env = open_env_read(base.parent / f"{base.name}.{read_ptr(base)}")
    assert detect_disjoint(env) is True

def test_detect_disjoint_nested(tmp_path):
    base, _ = _build(tmp_path, NESTED)
    from ipdb._sources._lmdb import open_env_read, read_ptr
    env = open_env_read(base.parent / f"{base.name}.{read_ptr(base)}")
    assert detect_disjoint(env) is False

def test_detect_disjoint_same_start_two_keys_nested(tmp_path):
    # #575 步 2:键尾带前缀长度字节,同起点异长两条各占一键、都存
    # (取代旧「同键后写覆盖坍缩为单记录」不变量,模块 docstring 已改写)。
    # detect_disjoint 扫描落盘数据,同起点真嵌套判 False —— 8 个碰撞源
    # 重建后预期走这条(.disjoint 翻 0,镜像亲核今天已是 0)。
    base, n = _build(tmp_path, SAME_START)
    from ipdb._sources._lmdb import PAYLOADS_NAME, open_env_read, read_ptr
    env = open_env_read(base.parent / f"{base.name}.{read_ptr(base)}")
    with env.begin() as txn:
        # 字典化后主库多 1 条 payloads 命名库描述符(键=b"payloads",
        # 非数据记录);排除后钉住两条都存本身
        data = [k for k, _ in txn.cursor() if k != PAYLOADS_NAME]
        assert len(data) == 2
        assert all(len(k) == 5 for k in data)     # 新格式 5B 键(起点+plen)
    assert detect_disjoint(env) is False
    assert n == 2                                 # rebuild 返回键数

def test_sidecar_written_by_rebuild_and_epoch_bound(tmp_path):
    base, _ = _build(tmp_path, DISJOINT)
    epoch = read_ptr(base)
    assert epoch is not None
    assert disjoint_path(base).exists()
    assert read_disjoint_flag(base, epoch) is True
    assert read_disjoint_flag(base, epoch + 99) is False   # epoch 失配 → 保守

def test_sidecar_missing_or_corrupt_is_conservative(tmp_path):
    base, _ = _build(tmp_path, DISJOINT)
    epoch = read_ptr(base)
    assert epoch is not None
    disjoint_path(base).unlink()
    assert read_disjoint_flag(base, epoch) is False
    disjoint_path(base).write_text("garbage")
    assert read_disjoint_flag(base, epoch) is False


def test_sidecar_invalid_flag_token_is_untrusted(tmp_path):
    # 终审 C2:flag 位非 0/1(如 "3 2")不是可信 False — parse 返回 None,
    # read_disjoint_flag 保守按嵌套(False)处理
    from ipdb._sources._lmdb import parse_disjoint_sidecar
    base, _ = _build(tmp_path, DISJOINT)
    epoch = read_ptr(base)
    assert epoch is not None
    disjoint_path(base).write_text(f"{epoch} 2")
    assert parse_disjoint_sidecar(base, epoch) is None
    assert read_disjoint_flag(base, epoch) is False


@pytest.mark.parametrize(
    "ip_version,first_cidrs,next_cidrs,query_ip,flag_attr",
    [
        pytest.param(4, ["10.0.0.0/24", "20.0.0.0/24"],
                     ["10.0.0.0/8", "10.1.0.0/16"], "10.255.0.9",
                     "_disjoint", id="v4"),
        pytest.param(6, ["2001:db8::/32", "2001:db9::/32"],
                     ["2001:db8::/32", "2001:db8:1::/48"], "2001:db8:ff::1",
                     "_disjoint6", id="v6"),
    ])
def test_rebuild_refreshes_in_memory_disjoint_flag(tmp_path, ip_version,
                                                   first_cidrs, next_cidrs,
                                                   query_ip, flag_attr):
    """终审 C1 回归: load(disjoint) → rebuild(nested) 后,内存 flag 必须跟随新 epoch,
    否则 disjoint 快路径在嵌套数据上静默漏报父段命中直到进程重启。

    走真实 IpListSource.rebuild() 站点(非直调 rebuild_lmdb):同时钉住
    基类把 on_commit4/6 接到 _set_reader4/6 的接线;漏接则本测试退化为
    修复前的陈旧 flag 行为。生产触发链:进程启动 load() 读 sidecar →
    RefreshScheduler 进程内 rebuild()(无后续 load)→ query()。
    注:首个 epoch 由 rebuild_lmdb 直建(on_commit 不持句柄)而非先 s.rebuild()
    ——load() 与 rebuild() 各开一次同 epoch env 会触 LMDB "already open in this
    process";生产中 load() 先于进程内 rebuild,无此叠加。"""
    from ipdb._sources._base import IpListSource
    from ipdb._sources._lmdb import rebuild_lmdb

    class _S(IpListSource):
        name, filename, url, fields = "t", "t.csv", "http://x", ("country_code",)

    s = _S(tmp_path)
    stage1 = "\n".join(first_cidrs) + "\n"
    stage2 = "\n".join(next_cidrs) + "\n"
    if ip_version == 6:
        # v4 腿需非空 records(零记录守卫);v4 内容两阶段恒定,不干扰断言
        stage1 += "10.0.0.0/24\n"
        stage2 += "10.0.0.0/24\n"
    build_base = s._lmdb_base if ip_version == 4 else s._lmdb6_base
    (tmp_path / "t.csv").write_text(stage1)                        # 不相交
    rebuild_lmdb(iter([(c, [{"country_code": True}]) for c in first_cidrs]),
                 build_base, lambda *a: None,
                 ip_version=ip_version)         # 盘上 disjoint epoch(回调不持句柄;
    # 位置传参 + *a:master=reader_setter 收 1 参、分支=on_commit 收 2 参都兼容)
    s.load()                                    # 生产形态:启动时 load 读 sidecar
    assert getattr(s, flag_attr) is True
    (tmp_path / "t.csv").write_text(stage2)                        # 嵌套换代
    s.rebuild()                                 # 进程内 refresh:无后续 load
    assert getattr(s, flag_attr) is False       # ← 修复前这里 True(陈旧)
    # query_ip 仅父段覆盖(被下一级起点遮蔽):陈旧 disjoint=True 时
    # 首候选不覆盖即判 miss → query() 返回 {}(静默漏报);
    # #575 步 2:新格式嵌套库恒返回 list(命中载荷列表,窄在前),载荷
    # 本身仍是 [evidence] 形状 → 外层 list 包载荷 list。
    assert s.query(query_ip) == [[{"country_code": True}]]

