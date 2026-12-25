"""Payload interning write path: dedup, ref layout, compact, guards."""
import subprocess
import sys
import traceback

import orjson
import pytest


from tests._declared_helpers import declared_cls

# #1798 T2 批 1:原类文件已删;类属性面钉在声明编译类上,
# 取法收进 tests/_declared_helpers.declared_cls(P2-6 单点同律)。
GreensnowSource = declared_cls("greensnow")
lmdb = pytest.importorskip("lmdb")

def test_rebuild_interns_duplicate_payloads(tmp_path):
    from ipdb._sources._lmdb import rebuild_lmdb, lookup, ip_to_int, PAYLOADS_NAME
    ev_a = {"classification_type": "scanner", "verdict": "malicious"}
    ev_b = {"classification_type": "proxy", "verdict": "suspicious"}
    recs = [(f"10.{i}.0.0/16", [ev_a]) for i in range(1, 200)] + \
           [(f"172.16.{i}.0/24", [ev_b]) for i in range(1, 50)]
    envs = []
    n = rebuild_lmdb(recs, tmp_path / "t.lmdb", lambda e, d: envs.append(e))
    assert n == len(recs)
    env = envs[0]
    for i in (1, 42, 199):
        assert lookup(env, ip_to_int(f"10.{i}.0.5"), disjoint=True) == [ev_a]
    assert lookup(env, ip_to_int("172.16.5.5"), disjoint=True) == [ev_b]
    # 字典只有 2 个条目(去重生效),pidx 已 drop
    with env.begin() as txn:
        pay = env.open_db(PAYLOADS_NAME)
        assert txn.stat(db=pay)["entries"] == 2
        with pytest.raises(lmdb.NotFoundError):
            env.open_db(b"pidx", create=False)
    env.close()

def test_rebuild_inline_no_intern_dbs_and_count_exact(tmp_path):
    """#658 不字典化形态(intern_payloads=False):pidx/payloads 两个命名库
    一个都不存在(open_db 即留主库描述符键,entries/对拍都要为它特判);
    主库值第二元素是内联证据(dict,非 int ref);.count 与主库键数精确
    相等(无描述符键,entries 不再减 1)。"""
    from ipdb._sources._lmdb import (rebuild_lmdb, lookup, ip_to_int,
                                     count_path, read_row)
    recs = [(f"10.{i}.0.0/24", [{"u": i}]) for i in range(1, 20)]
    envs = []
    n = rebuild_lmdb(recs, tmp_path / "i.lmdb", lambda e, d: envs.append(e),
                     intern_payloads=False)
    assert n == len(recs)
    env = envs[0]
    with pytest.raises(lmdb.NotFoundError):
        env.open_db(b"payloads", create=False)
    with pytest.raises(lmdb.NotFoundError):
        env.open_db(b"pidx", create=False)
    assert env.stat()["entries"] == len(recs)   # 无描述符键:entries 即键数
    with env.begin() as txn:
        for k, v in txn.cursor():
            # #1866 PR-3 起产物是二进制行:经 read_row 读(双格式兼容),
            # 不再直接 orjson.loads 行值字节
            end, ev = read_row(txn, k, v)
            assert isinstance(ev, list) and isinstance(ev[0], dict)
            assert isinstance(end, int)
    assert int(count_path(tmp_path / "i.lmdb").read_text()) == len(recs)
    # 读侧对内联值零改动即可用:disjoint 回扫命中,证据原样返回
    assert lookup(env, ip_to_int("10.5.0.1"), disjoint=True) == [{"u": 5}]
    env.close()


def test_rebuild_inline_v6_wide_endpoint_roundtrip(tmp_path):
    """#658 不字典化 + v6 端点(>64-bit)往返:内联拼接的值与 encode_value
    同构(端点字符串形式),_end_int 回扫快路径与 decode_value 读回正确。"""
    import ipaddress
    from ipdb._sources._lmdb import (rebuild_lmdb, lookup, ip_to_int6,
                                     _end_int, decode_value)
    ev = {"v": "inline6"}
    envs = []
    rebuild_lmdb([("2001:db8::/32", [ev])], tmp_path / "i.v6.lmdb",
                 lambda e, d: envs.append(e), ip_version=6,
                 intern_payloads=False)
    env = envs[0]
    want_end = int(ipaddress.IPv6Network("2001:db8::/32").broadcast_address)
    assert want_end > 2**64            # 端点超 orjson 整数上限,须字符串形式
    with env.begin() as txn:
        cur = txn.cursor()
        assert cur.first()
        raw = cur.value()
    assert _end_int(raw) == want_end          # 回扫快路径(JSON 行剥离字符串端点引号;二进制行定宽大端直切)
    # #1866 PR-3:产物是二进制内联行,interned=False 解码(读侧双格式兼容)
    assert decode_value(raw, interned=False) == (want_end, [ev])
    assert lookup(env, ip_to_int6("2001:db8::5"), disjoint=True,
                  ip_version=6) == [ev]
    env.close()

# (尺寸缩减不在合成数据上断言:writemap 预分配使小 env 文件尺寸失真,
# 去重效果由上一测试的 entries==2 钉死,真实缩比由 Task 4 SC-1 实测)

def test_rebuild_mapfull_grows_with_interning(tmp_path):
    from ipdb._sources._lmdb import rebuild_lmdb, lookup, ip_to_int
    # 唯一 payload(每条不同)迫使 pidx+payloads 双写体积真实增长,
    # 256KB 初始 map 必然溢出 → 验证增长循环在字典化写路径下仍正确
    # (brief 原 fixture f"10.{i}.0.0/24" 对 i≥256 非法 IPv4,改双八位组展开)
    recs = [(f"10.{i // 256}.{i % 256}.0/24", [{"k": i, "pad": "y" * 200}])
            for i in range(1, 900)]
    envs = []
    n = rebuild_lmdb(recs, tmp_path / "g.lmdb", lambda e, d: envs.append(e), map_size=1 << 18)
    assert n == 899
    assert lookup(envs[0], ip_to_int("10.1.244.1"), disjoint=True) \
        == [{"k": 500, "pad": "y" * 200}]   # 500 = 1*256+244 → 10.1.244.0/24
    envs[0].close()

def test_rebuild_zero_guard_cleans_staging_and_cmp(tmp_path):
    from ipdb._sources._lmdb import (rebuild_lmdb, read_ptr, count_path,
                                     cleanup_stale)
    base = tmp_path / "z.lmdb"
    envs = []
    stale_cmp = tmp_path / "z.lmdb.0.new.123.cmp"
    stale_cmp.mkdir()      # 崩溃残留 .cmp:成功 rebuild 的 prune 兜底(head<新 epoch)
    rebuild_lmdb([("10.0.0.0/24", [{"a": 1}])], base, lambda e, d: envs.append(e))
    envs[0].close()
    assert not stale_cmp.exists()
    count_path(base).write_text("1")
    with pytest.raises(RuntimeError, match="zero records"):
        rebuild_lmdb([], base, lambda e, d: envs.append(e))
    boot_cmp = tmp_path / "z.lmdb.1.new.999.cmp"
    boot_cmp.mkdir()       # 启动残留 .cmp:属主暂存不在 → cleanup_stale 清
    # 属主 pid 用确定已死的(#2001 起 cleanup_stale 探活,活 pid 的暂存
    # 不删;.cmp 目录走 .cmp 分支,不探活——末段不是数字)。起一个立即
    # 退出的子进程拿死 pid(tests/conftest.py dead_pid 共享夹具同式)。
    p = subprocess.Popen([sys.executable, "-c", "pass"])
    p.wait()
    dead_owner = tmp_path / f"z.lmdb.1.new.{p.pid}"
    dead_owner.mkdir()     # 属主已死的重写残留
    dead_owner_cmp = tmp_path / f"z.lmdb.1.new.{p.pid}.cmp"
    dead_owner_cmp.mkdir() # 它的 .cmp:本轮快照里属主暂存还在 → 不碰(#1866 评审 P2-6)
    cleanup_stale(base)
    assert not boot_cmp.exists()
    assert dead_owner_cmp.exists()    # 属主本轮快照里还在 → 保留
    assert not dead_owner.exists()    # 属主已死 → 照删(#2001 探活后死 pid 才删)
    cleanup_stale(base)
    assert not dead_owner_cmp.exists()  # 下一轮属主已不在 → 按 crash 残留清
    leftovers = [p.name for p in tmp_path.iterdir()
                 if ".new." in p.name or ".cmp" in p.name]
    assert leftovers == []

def test_rebuild_empty_env_compact_writes_ptr(tmp_path):
    from ipdb._sources._lmdb import rebuild_lmdb, read_ptr
    envs = []
    n = rebuild_lmdb([], tmp_path / "e.lmdb", lambda e, d: envs.append(e))
    assert n == 0
    assert read_ptr(tmp_path / "e.lmdb") is not None
    envs[0].close()

def test_rebuild_v6_interned_roundtrip(tmp_path):
    from ipdb._sources._lmdb import rebuild_lmdb, lookup, ip_to_int6
    ev = {"classification_type": "scanner"}
    envs = []
    rebuild_lmdb([("2001:db8::/32", [ev]), ("2001:db9::/48", [ev])],
                 tmp_path / "t.v6.lmdb", lambda e, d: envs.append(e), ip_version=6)
    assert lookup(envs[0], ip_to_int6("2001:db8::1"), disjoint=True,
                  ip_version=6) == [ev]
    envs[0].close()

def test_interned_descriptor_key_does_not_poison_scans(tmp_path):
    """命名库描述符键(LMDB 把 sub-db 注册项落在主库键空间,键=b"payloads"、
    值=二进制描述符)不得毒化回扫/全序扫描:v6 env 描述符是末键,past-end
    miss 曾在 prev() 后 _end_int 直接崩;乱序插入触发 detect_disjoint 曾在
    描述符上崩(修复前本测试两处均 ValueError)。"""
    from ipdb._sources._lmdb import (rebuild_lmdb, lookup, ip_to_int6,
                                     read_ptr, read_disjoint_flag)
    envs = []
    rebuild_lmdb([("2a00::/32", [{"v": 1}]), ("2001:db8::/32", [{"v": 2}])],
                 tmp_path / "d.v6.lmdb", lambda e, d: envs.append(e), ip_version=6)
    env = envs[0]
    assert lookup(env, ip_to_int6("8000::1"), disjoint=True,
                  ip_version=6) is None      # past-end miss:回扫跨过描述符
    assert lookup(env, ip_to_int6("2a00::1"), disjoint=True,
                  ip_version=6) == [{"v": 1}]  # 命中不经描述符
    env.close()
    base = tmp_path / "d.v6.lmdb"
    # 乱序插入(2a00 先于 2001)触发 detect_disjoint 全序扫描:描述符被跳过,
    # 判定结果为真不相交
    assert read_disjoint_flag(base, read_ptr(base)) is True


def test_compact_fallback_rename_failure_chains_both_exceptions(tmp_path):
    """F1(#658):compact 段任一步失败、回退 rename 也失败时,最终异常的
    格式化 traceback 里两个异常文本都必须可见(raise … from 显式成链;
    原写法只有隐式 __context__,且日志层面原始异常被整个吞掉——2026-11-29
    线上第一次重建 FileNotFoundError 根因因此不可考)。复现事故形状:
    注入两次 rename 都抛——第一次 os.rename(cmp_dir, target) 抛(重写
    段),回退 os.rename(staging, target) 也注入抛 → FileNotFoundError
    (r2 评审 P2-2:收尾删暂存已挪到改名成功之后,回退改名失败不再
    依赖「暂存先被删」,原「staging 已被 rmtree」的说法过时)。
    注:显式链断言(__cause__ is not None)是本用例对 M5 变异的真正刀口
    ——隐式 __context__ 在旧写法下也会让两段文本出现在 traceback 里。"""
    import os as _os
    from ipdb._sources._lmdb import rebuild_lmdb
    calls = {"n": 0}

    def always_raise_rename(src, dst):
        calls["n"] += 1
        if calls["n"] == 1:
            raise OSError(2, "compact boom: cmp rename failed")
        raise FileNotFoundError(2, "rename boom")

    envs = []
    import os
    monkey = pytest.MonkeyPatch()
    monkey.setattr(os, "rename", always_raise_rename)
    try:
        with pytest.raises(Exception) as ei:
            rebuild_lmdb([("10.0.0.0/24", [{"a": 1}])],
                         tmp_path / "f.lmdb", lambda e, d: envs.append(e))
    finally:
        monkey.undo()
    assert calls["n"] == 2                        # compact 腿 + 回退腿都试过
    tb = "".join(traceback.format_exception(
        type(ei.value), ei.value, ei.value.__traceback__))
    assert "compact boom" in tb and "rename boom" in tb
    assert ei.value.__cause__ is not None        # 显式链(compact 段异常)
    assert "compact boom" in str(ei.value.__cause__)
    for e in envs:
        e.close()


def test_compact_fallback_success_logs_compact_error(tmp_path, caplog):
    """F1(#658)回退成功腿:compact 段失败但回退 rename 成功时,warning
    日志必须带 compact 异常全文(原写法静默吞掉,只少回收盘不伤正确性
    不等于可以不留痕)。让只读重开失败(lmdb.open 的 readonly 调用)在
    rmtree(staging) 之前抛,回退 rename 自然成功——事故当晚正是
    「compact 段失败 → 回退 rename」的形状。"""
    import logging
    import lmdb
    from ipdb._sources._lmdb import rebuild_lmdb
    real_open = lmdb.open

    def readonly_open_boom(path, *a, **k):
        # 只炸 compact 段的只读重开(staging 目录名带 .new.);提交后的
        # open_env_read(target) 是另一处 readonly open,不能误伤。
        if k.get("readonly") and ".new." in str(path):
            raise RuntimeError("compact boom: readonly reopen failed")
        return real_open(path, *a, **k)

    envs = []
    with caplog.at_level(logging.WARNING, logger="ipdb._sources._lmdb"):
        with pytest.MonkeyPatch().context() as m:
            m.setattr(lmdb, "open", readonly_open_boom)
            rebuild_lmdb([("10.0.0.0/24", [{"a": 1}])],
                         tmp_path / "g.lmdb", lambda e, d: envs.append(e))
    assert any("compact boom" in r.getMessage() for r in caplog.records)
    for e in envs:
        e.close()

# ── #478 返工必须改 5:drop_staging 定点暂存清扫 ──

def test_drop_staging_narrow_deletes_only_temp_dirs(tmp_path, monkeypatch):
    """_lmdb.drop_staging 只删 .new.<pid> 暂存与 .cmp 临时目录(只
    .new.<pid> 一段与 cleanup_stale 同判定,.cmp 这里无条件删、与
    cleanup_stale 的「属主暂存在则留」有意不同),永不动纪元目录、
    ptr、sidecar;返回
    真删掉的目录数;IP_RADAR_POOL_CHILD 下不做(同 cleanup_stale:pool
    worker 看到的暂存可能是主进程在途重建)。"""
    import os
    from ipdb._sources._lmdb import drop_staging
    base = tmp_path / "t.lmdb"
    staging4 = tmp_path / "t.lmdb.7.new.424242"
    staging6 = tmp_path / "t.v6.lmdb.3.new.777"
    cmp_tmp = tmp_path / "t.lmdb.7.new.424242.cmp"
    for d in (staging4, staging6, cmp_tmp):
        d.mkdir()
        (d / "data.mdb").write_bytes(b"x")
    epoch = tmp_path / "t.lmdb.7"
    epoch.mkdir()
    (epoch / "data.mdb").write_bytes(b"x")
    (tmp_path / "t.lmdb.ptr").write_text("7")
    (tmp_path / "t.lmdb.count").write_text("5")
    # pool 旗标下不做:全留
    monkeypatch.setenv("IP_RADAR_POOL_CHILD", "1")
    assert drop_staging(base) == 0
    assert staging4.exists() and staging6.exists() and cmp_tmp.exists()
    monkeypatch.delenv("IP_RADAR_POOL_CHILD")
    n = drop_staging(base)
    assert n == 2                       # v4 base 名下:.new.<pid> + .cmp
    assert not staging4.exists() and not cmp_tmp.exists()
    assert staging6.exists()            # v6 base 名下的不归 v4 base 管
    assert epoch.exists()               # 纪元目录不动
    assert (tmp_path / "t.lmdb.ptr").exists()
    assert (tmp_path / "t.lmdb.count").exists()
    assert drop_staging(base) == 0      # 再扫一遍:无可清,计数 0
    assert drop_staging(tmp_path / "t.v6.lmdb") == 1   # 换 base 再清 v6 侧
    assert not staging6.exists()


def test_source_base_drop_staging_spans_both_families(tmp_path):
    """SourceBase.drop_staging 两族 base 各清一遍(v4 + v6),返回总数;
    车道经此公开方法清暂存,不得摸 source 私有名(返工裁决)。"""
    src = GreensnowSource(tmp_path)
    s4 = tmp_path / "greensnow.txt.lmdb.9.new.111"
    s6 = tmp_path / "greensnow.txt.v6.lmdb.4.new.222"
    for d in (s4, s6):
        d.mkdir()
    assert src.drop_staging() == 2
    assert not s4.exists() and not s6.exists()
