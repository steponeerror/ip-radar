"""收尾按键序重写(#1866,R9 / ADR 0031 决策三):_seal_sorted_rewrite
统一两种写法(legacy / batched)的收尾。

- T1 页布局与写序无关:同一批记录正序 / 逆序 / 随机序各建一次,三个
  纪元主库与 payloads 子库的 env.stat()(entries / depth /
  branch_pages / leaf_pages / overflow_pages)逐字段相同、data.mdb
  大小相等——游标给出按键序,追加写落新环境叶页是满的,乱序插入
  留下的半满叶页不再被「压实拷贝按页原样搬」保留。
- T2 乱序纪元 = 参照模型:随机序建的纪元与正序参照逐键逐值相同
  (防回归;实现前本就相同,证红靠 T1)。
- T3 两种写法收尾后布局相同:同一批字典化记录,legacy 与 batched
  (records_sorted=True)各建一次 → stat() 相同。
- T4/T5 两道断言有效(audit-lmdb-writes.md 门槛):putmulti 返回值
  (n, n-1) 抛、行数核对不等抛——断言删掉就不红。
- T6 重写失败退路(R-C1 路 A):_seal_sorted_rewrite 抛 → 两个 seal
  都退回直接改名,产物可读、WARNING 带异常文本、.cmp 不残留。
  seal 的 rewrite 参数 = 测试缝(#1754 先例),不用私有名 patch
  (补丁基线总数不升)。
- T9–T12 重写函数自身的失败分支(评审 P2-5):暂存带 pidx 抛、
  键宽不认识抛、中途异常后 .cmp 被清、改名失败时暂存仍在且旧纪元
  不坏(P1-1:删暂存挪到改名成功之后,#658 F1 同形)。
"""
import lmdb
import pytest

from pathlib import Path
import random

from ipdb._sources._lmdb import (
    PAYLOADS_NAME, Auto, LegacyWriteMode, BatchedWriteMode, rebuild_lmdb,
    open_env_read, env_dir, ptr_path, read_ptr,
)

# 固定种子:随机序可复现,断言「三个纪元完全相同」不失随机性。
_RNG = random.Random(42)


def _make_records() -> list:
    """v4 记录集:含同一起点不同前缀长的嵌套、同载荷去重、少量超大
    证据——覆盖重写收尾的三种形态(嵌套共存键、字典化、大行值)。"""
    recs = []
    for i in range(120):
        a = 10 + (i % 100)
        recs.append((f"{a}.{i % 256}.0.0/16", {"v": i, "c": "AU"}))
        recs.append((f"{a}.{i % 256}.{i % 256}.0/24", {"v": i, "sub": 1}))
    for i in range(0, 40, 4):          # 同载荷:字典化应去重成同一 ref_id
        recs.append((f"172.16.{i}.0/24", {"shared": True}))
    recs.append(("192.168.0.0/16", {"big": "x" * 5000}))   # 超大证据一行
    return recs


def _build(root: Path, records, mode, *, intern: bool = True) -> Path:
    """经 rebuild_lmdb 完整提交段建库(收尾是真的收尾),返回纪元目录。"""
    root.mkdir(parents=True, exist_ok=True)
    n = rebuild_lmdb(records, root / "x.lmdb", lambda e, d: None,
                     covered=Auto,
                     write_mode=mode, intern_payloads=intern,
                     records_sorted=True, map_size=1 << 24)
    assert n == len({r[0] for r in records})   # 逐键共存:每个唯一 CIDR 一键
    return env_dir(root / "x.lmdb", int(read_ptr(root / "x.lmdb")))


def _epoch_stats(epoch: Path) -> tuple:
    """(主库 stat, payloads 子库 stat 或 None)。"""
    env = open_env_read(epoch)
    try:
        main = dict(env.stat())
        try:
            pay = env.open_db(PAYLOADS_NAME, create=False)
        except lmdb.NotFoundError:
            return main, None
        with env.begin() as txn:
            return main, dict(txn.stat(db=pay))
    finally:
        env.close()


def _resolved_rows(epoch: Path) -> dict:
    """纪元内容读回:主库每键 → (end_int, payload 字节)。字典化的
    ref_id 是按首见顺序分配的纪元内部量,乱序建的纪元 ref_id 编号与
    正序不同是预期,不能逐字节比——比解出的载荷内容。"""
    env = open_env_read(epoch)
    try:
        pay = env.open_db(PAYLOADS_NAME, create=False)
        with env.begin() as txn:
            rows = {}
            cur = txn.cursor()
            k = cur.first()
            while k:
                if cur.key() != PAYLOADS_NAME:
                    v = cur.value()
                    payload = txn.get(v[4:12], db=pay)
                    rows[cur.key()] = (v[:4], payload)
                k = cur.next()
        return rows
    finally:
        env.close()


_STAT_FIELDS = ("entries", "depth", "branch_pages", "leaf_pages",
                "overflow_pages")


def test_order_independence_same_page_layout(tmp_path):
    """T1:正序 / 逆序 / 随机序各建一次(legacy、字典化)→ 三个纪元
    主库与 payloads 的 stat() 五字段逐个相等、data.mdb 大小相等。
    证红:实现前逆序、随机序的叶页数更多(压实拷贝按页原样搬)。"""
    records = _make_records()
    orders = {
        "sorted": records,
        "reversed": list(reversed(records)),
        "shuffled": records[:],
    }
    _RNG.shuffle(orders["shuffled"])
    epochs = {}
    for name, recs in orders.items():
        epochs[name] = _build(tmp_path / name, recs, LegacyWriteMode())
    stats = {name: _epoch_stats(ep) for name, ep in epochs.items()}
    ref_main, ref_pay = stats["sorted"]
    for name in ("reversed", "shuffled"):
        main, pay = stats[name]
        for f in _STAT_FIELDS:
            assert main[f] == ref_main[f], (name, f)
        assert pay is not None
        for f in _STAT_FIELDS:
            assert pay[f] == ref_pay[f], (name, f, "payloads")
    sizes = {name: (ep / "data.mdb").stat().st_size
             for name, ep in epochs.items()}
    assert len(set(sizes.values())) == 1, sizes


def test_unsorted_epoch_equals_reference_model(tmp_path):
    """T2:随机序建的纪元与正序参照逐键逐值相同(ref_id 解出后比)、
    .count 相同(防回归;证红靠 T1 的页布局差)。ref_id 是按首见顺序
    分配的纪元内部量,乱序建编号不同是预期,不比原字节(证红时
    _compare_epochs 因此报 value 差,与布局无关)。"""
    records = _make_records()
    shuffled = records[:]
    _RNG.shuffle(shuffled)
    _build(tmp_path / "ref", records, LegacyWriteMode())
    _build(tmp_path / "unsorted", shuffled, LegacyWriteMode())
    assert _resolved_rows(_epoch_dir(tmp_path / "ref")) == \
        _resolved_rows(_epoch_dir(tmp_path / "unsorted"))
    a = sorted((tmp_path / "ref").glob("x.lmdb*.count"))[-1]
    b = sorted((tmp_path / "unsorted").glob("x.lmdb*.count"))[-1]
    assert a.read_bytes() == b.read_bytes()


def test_batched_and_legacy_seal_same_layout(tmp_path):
    """T3:同一批字典化记录,legacy 与 batched(records_sorted=True)
    各建一次 → 收尾后主库与 payloads 的 stat() 逐字段相同。"""
    records = _make_records()
    ep_l = _build(tmp_path / "legacy", records, LegacyWriteMode())
    ep_b = _build(tmp_path / "batched", records, BatchedWriteMode())
    main_l, pay_l = _epoch_stats(ep_l)
    main_b, pay_b = _epoch_stats(ep_b)
    for f in _STAT_FIELDS:
        assert main_l[f] == main_b[f], f
        assert pay_l[f] == pay_b[f], (f, "payloads")


def test_putmulti_return_value_asserted():
    """T4(audit-lmdb-writes.md 门槛):putmulti 返回 (n, n-1) → 抛
    RuntimeError,消息带三个数。py-lmdb 的 Cursor 是不可变 C 类型,
    无法 monkeypatch(litmus:TypeError cannot set 'putmulti' attribute),
    改用假 env 直测真函数 _rewrite_put_batch——断言删掉就不红。"""
    from ipdb._sources._lmdb import _rewrite_put_batch

    class _Cur:
        def __init__(self, returns):
            self._returns = list(returns)
            self.written = []

        def putmulti(self, batch, append=False, **kw):
            assert append          # 生产调用恒 append=True
            self.written.append(tuple(batch))
            r = self._returns.pop(0)
            if isinstance(r, Exception):
                raise r
            return r

    class _Txn:
        def __init__(self, cur):
            self._cur = cur

        def cursor(self, db=None):
            return self._cur

        def __enter__(self):
            return self

        def __exit__(self, *a):
            return False

    class _Env:
        def __init__(self, cur):
            self._cur = cur

        def begin(self, write=False):
            return _Txn(self._cur)

    cur = _Cur([(3, 2)])           # 乱序静默丢一行:consumed=3, added=2
    batch = [(b"k1", b"v"), (b"k2", b"v"), (b"k3", b"v")]
    with pytest.raises(RuntimeError) as ei:
        _rewrite_put_batch(_Env(cur), batch, None,
                           what="main", base_name="t.lmdb", batch_no=1)
    msg = str(ei.value)
    assert "consumed=3" in msg and "added=2" in msg
    assert "expected=(3, 3)" in msg
    assert "t.lmdb" in msg and "batch #1" in msg


class _FakePayTxn:
    def __init__(self, entries):
        self._entries = entries

    def stat(self, db=None):
        return {"entries": self._entries}

    def __enter__(self):
        return self

    def __exit__(self, *a):
        return False


class _FakeCountEnv:
    def __init__(self, entries, pay_entries=None):
        self._entries = entries
        self._pay = pay_entries

    def stat(self):
        return {"entries": self._entries}

    def begin(self):
        assert self._pay is not None
        return _FakePayTxn(self._pay)


def test_entry_count_mismatch_raises():
    """T5:行数核对(主库 entries、payloads entries)不等 → 抛;
    断言删掉就不红。直测真函数 _assert_entry_counts(假 env)。"""
    from ipdb._sources._lmdb import _assert_entry_counts
    with pytest.raises(RuntimeError) as ei:
        _assert_entry_counts(_FakeCountEnv(5), _FakeCountEnv(6),
                             None, None, "t.lmdb")
    assert "entry count mismatch" in str(ei.value)
    with pytest.raises(RuntimeError) as ei:
        _assert_entry_counts(_FakeCountEnv(6, pay_entries=3),
                             _FakeCountEnv(6, pay_entries=2),
                             object(), object(), "t.lmdb")
    assert "payloads count mismatch" in str(ei.value)


def _epoch_dir(root: Path) -> Path:
    return env_dir(root / "x.lmdb", int(read_ptr(root / "x.lmdb")))


def _make_staging(tmp_path: Path) -> tuple:
    """手搭一个暂存环境(两行数据,字典化布局),返回 (staging, target)。"""
    tmp_path.mkdir(parents=True, exist_ok=True)
    staging = tmp_path / "x.lmdb.new.1"
    staging.mkdir()
    env = lmdb.open(str(staging), map_size=1 << 20, subdir=True,
                    sync=False, max_dbs=2)
    pay = env.open_db(PAYLOADS_NAME)
    with env.begin(write=True) as txn:
        txn.put(b"\x0a\x00\x00\x00", b"\x00" * 4 + b"\x00" * 8)   # ref 形
        txn.put((0).to_bytes(8, "big"), b'{"v":1}', db=pay)
    env.close()
    return staging, tmp_path / "x.lmdb.9"


def test_rewrite_failure_falls_back_to_rename(tmp_path, caplog):
    """T6(R-C1 路 A):重写抛 → Legacy / Batched 两个 seal 都退回直接
    改名:target 存在、能只读打开、行数对;caplog 有 WARNING 与异常
    文本;.cmp 目录不残留。"""
    import logging

    def boom(staging, target, stage):
        raise RuntimeError("rewrite exploded on purpose")

    for mode in (LegacyWriteMode(), BatchedWriteMode()):
        staging, target = _make_staging(tmp_path / type(mode).__name__)
        caplog.clear()
        with caplog.at_level(logging.WARNING, logger="ipdb._sources._lmdb"):
            mode.seal(staging, target, None, rewrite=boom)
        assert target.is_dir()
        env = open_env_read(target)
        try:
            assert env.stat()["entries"] == 2   # 主库 1 + payloads 描述符 1
        finally:
            env.close()
        assert "sorted rewrite failed" in caplog.text
        assert "rewrite exploded on purpose" in caplog.text
        assert not list(tmp_path.glob("x.lmdb.new.1.cmp"))


def test_rewrite_raises_when_pidx_still_present(tmp_path):
    """T9(评审 P2-5):暂存里 pidx 子库还在(drop 没生效)→ 抛,
    半成品 .cmp 被清。直测 _seal_sorted_rewrite(不经 seal 回退,
    否则回退改名把失败掩住)。"""
    from ipdb._sources._lmdb import PIDX_NAME, _seal_sorted_rewrite
    staging, target = _make_staging(tmp_path)
    env = lmdb.open(str(staging), map_size=1 << 20, subdir=True,
                    sync=False, max_dbs=3)
    pidx = env.open_db(PIDX_NAME)
    with env.begin(write=True) as txn:
        txn.put(b"payload", (0).to_bytes(8, "big") + b"{}", db=pidx)
    env.close()
    with pytest.raises(RuntimeError) as ei:
        _seal_sorted_rewrite(staging, target, None)
    assert PIDX_NAME.decode() in str(ei.value)
    assert not list(tmp_path.glob("x.lmdb.new.1.cmp"))
    assert staging.is_dir()          # 暂存未被提前删(评审 P2-3)
    assert not target.exists()       # target 未生成(评审 P2-3)


def test_rewrite_raises_on_unknown_key_width(tmp_path):
    """T10(评审 P2-5):主库里有键宽不在 _DATA_KEY_WIDTHS 的行 → 抛
    (库里有不认识的东西,不能静默拷)。"""
    from ipdb._sources._lmdb import _seal_sorted_rewrite, _DATA_KEY_WIDTHS
    staging, target = _make_staging(tmp_path)
    env = lmdb.open(str(staging), map_size=1 << 20, subdir=True,
                    sync=False, max_dbs=2)
    with env.begin(write=True) as txn:
        bad_width = next(w for w in (5, 6, 8, 12, 20)
                         if w not in _DATA_KEY_WIDTHS)
        txn.put(bytes(range(bad_width)), b"junk")
    env.close()
    with pytest.raises(RuntimeError) as ei:
        _seal_sorted_rewrite(staging, target, None)
    assert "key width" in str(ei.value)
    assert not list(tmp_path.glob("x.lmdb.new.1.cmp"))
    assert staging.is_dir()          # 暂存未被提前删(评审 P2-3)
    assert not target.exists()       # target 未生成(评审 P2-3)


def test_rewrite_midway_failure_cleans_cmp_keeps_staging(tmp_path):
    """T11(评审 P2-5,r2):写完数据之后再抛——r1 版在 stage("rewrite")
    就炸,第一批还没写;本版改在 stage("rename") 段抛(主库与载荷各
    批都已写进 .cmp,严格在第一批之后;批与批之间无 stage 回调缝,
    不为测试加生产参数)→ 写了内容的 .cmp 被清、暂存原样保留(回退
    改名靠它)、target 未生成。"""
    from ipdb._sources._lmdb import _seal_sorted_rewrite
    staging, target = _make_staging(tmp_path)
    calls = []

    def explode(name):
        calls.append(name)
        if name == "rename":
            raise RuntimeError("stage sink exploded on purpose")

    with pytest.raises(RuntimeError, match="stage sink exploded"):
        _seal_sorted_rewrite(staging, target, explode)
    assert calls == ["rewrite", "rename"]   # 数据已写完(过第一批)才炸
    assert not list(tmp_path.glob("x.lmdb.new.1.cmp"))
    assert staging.is_dir()          # 暂存未被提前删:回退改名仍可用
    assert not target.exists()


def test_rename_failure_keeps_staging_and_old_epoch(tmp_path, monkeypatch):
    """T12(评审 P1-1,r2):.cmp → target 改名失败(注入:只拒 .cmp
    源的改名,staging → target 的回退那次放行)→ 真走一遍
    _seal_sorted_rewrite(不走 rewrite 测试缝),seal 回退
    os.rename(staging, target) 成功:target 就是旧暂存那份内容、旧
    纪元与 ptr 不动、.cmp 不残留。自证钉顺序:回退改名发生的那一刻
    staging 还在(成功后自然被换名走)——把 rmtree(staging) 挪回改名
    之前时,回退改名必然 FileNotFoundError(#658 F1 同形),本测试红。"""
    import os as _os
    real_rename = _os.rename
    fallback_saw_staging = []

    def fail_cmp_rename(src, dst, **kw):
        if str(src).endswith(".cmp"):
            raise OSError("cmp rename failed on purpose")
        if str(src).endswith(".new.1"):
            fallback_saw_staging.append(_os.path.exists(src))
        return real_rename(src, dst, **kw)

    monkeypatch.setattr(_os, "rename", fail_cmp_rename)
    # 旁边一个「旧纪元」+ ptr:改名失败不能伤到它们。
    old = tmp_path / "x.lmdb.8"
    old.mkdir()
    (old / "marker").write_bytes(b"old")
    (tmp_path / "x.lmdb.ptr").write_text("8")
    staging, target = _make_staging(tmp_path)
    LegacyWriteMode().seal(staging, target, None)
    assert fallback_saw_staging == [True]   # 回退时暂存还在(顺序钉死)
    assert target.is_dir()           # 回退改名成功 = 暂存被换名成 target
    env = open_env_read(target)
    try:
        assert env.stat()["entries"] == 2   # 主库 1 + payloads 描述符 1
    finally:
        env.close()
    assert (target / "data.mdb").exists()
    assert old.is_dir() and (old / "marker").read_bytes() == b"old"
    assert (tmp_path / "x.lmdb.ptr").read_text() == "8"   # 旧纪元 ptr 没动
    assert not list(tmp_path.glob("*.cmp"))
    assert not staging.exists()
