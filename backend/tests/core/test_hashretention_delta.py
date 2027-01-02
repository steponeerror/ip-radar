"""哈希留档两版清单比对(S1 票 #2356:清单环境帮手 `_list`;S2a 票 #2357:`_delta.Plan` 归并器)。

钉什么(设计稿 docs/reports/2026-12-29-hash-retention-scale/
design-hashret-delta-2027-01-02.md;任务书 task-S1-list.md / task-S2a-merge.md):
- L1 写读回环:临时目录开写 → bulk_put 乱序喂 → seal → publish →
  open_list_read 重开,条数 / 键序 / 逐条值 / data.mdb 全对;
- L2 publish 原子换名:旧 tmp 路径消失、新路径能开;fsync_dir 对目录
  不抛、对不存在的路径抛 OSError;
- L3 open_list_read 共享句柄:同路径同对象(is)、异路径异对象;
- L4 prune 留两版(删 ≤ keep_latest−2)与 clear_orphan_tmp 属主判定
  (own 留、同 pid 非 own 删、别的活 pid 留、死 pid 删);
- T-D1 空基线全放行且产清单;T-D3 指纹与 _store._decide 同字节串、只有
  内容变的组放行;T-D7 顺序守卫(摘要倒退 / 同摘要重复)全程放行、不产清单。

全部 tmp_path,零网络;重命令过 memlock。
"""
import hashlib
import logging
import os
import random
import shutil
from datetime import datetime, timezone
from pathlib import Path

import lmdb
import pytest

from ipdb._hashretention import _delta, _index, _list
from ipdb._hashretention._layout import (
    RetentionError,
    RetentionUnavailable,
    canonical_json,
    decode_stats,
    fmt_round,
    hash_key,
    hash_prefix,
    index_base,
    raw_path,
    read_meta,
    read_sources,
    ts_number,
    write_meta,
)
from ipdb._hashretention._raw import read_raw
from ipdb._hashretention._store import (
    RetentionReader,
    RetentionStore,
    rebuild_from_raw,
)
from ipdb._sources import _lmdb

S = "s1"

# 测试缝:门在 prlimit --as=1.5 GB 下跑,4 GiB 虚拟预留开不了;生产走
# 缺省 LIST_MAP_SIZE(见 open_list_write docstring)。
TEST_MAP_SIZE = 16 << 20


def _pairs(n: int) -> list[tuple[bytes, bytes]]:
    """清单记录形状(设计稿 §3.1):键 = 32 字节 sha256(标准写法),
    值 = 16 字节内容指纹 ‖ hash_prefix(算法号 1 字节 + 原始摘要)。"""
    rng = random.Random(7)
    out = []
    for i in range(n):
        canon = f"sha256:{hashlib.sha256(str(i).encode()).hexdigest()}"
        key = hashlib.sha256(canon.encode()).digest()
        val = hashlib.sha256(f"fp{i}".encode()).digest()[:16] + hash_prefix(canon)
        out.append((key, val))
    rng.shuffle(out)
    return out


def test_list_write_readback(tmp_path):
    tmp = _list.tmp_dir(tmp_path, S)
    env = _list.open_list_write(tmp, map_size=TEST_MAP_SIZE)
    pairs = _pairs(10_005)
    assert _list.bulk_put(env, pairs) == 10_005
    _list.seal(env)
    target = _list.list_dir(tmp_path, S, 1)
    _list.publish(tmp, target)
    assert (target / "data.mdb").exists()

    renv = _list.open_list_read(target)
    with renv.begin() as txn:
        assert txn.stat()["entries"] == 10_005
        cur = txn.cursor()
        keys = []
        ok = cur.first()
        while ok:
            keys.append(cur.key())
            ok = cur.next()
        assert keys == sorted(keys)                      # 游标键序单调
        assert len(set(keys)) == len(keys)                   # 无重复
        by_key = dict(pairs)
        for k in keys:                                   # 逐条值相等
            assert txn.get(k) == by_key[k]


def test_publish_renames_atomically(tmp_path):
    tmp = _list.tmp_dir(tmp_path, S)
    env = _list.open_list_write(tmp, map_size=TEST_MAP_SIZE)
    _list.bulk_put(env, _pairs(3))
    _list.seal(env)
    target = _list.list_dir(tmp_path, S, 2)
    _list.publish(tmp, target)
    assert not tmp.exists()                              # 旧 tmp 路径不存在
    renv = _list.open_list_read(target)                  # 新路径能开
    with renv.begin() as txn:
        assert txn.stat()["entries"] == 3

    _list.fsync_dir(target)                              # 目录不抛
    with pytest.raises(OSError):
        _list.fsync_dir(target / "no-such-path")         # 缺路径抛 OSError


def test_open_list_read_shares_handle(tmp_path):
    a = _list.list_dir(tmp_path, S, 1)
    b = _list.list_dir(tmp_path, S, 2)
    for d in (a, b):                                     # 真环境:空目录开不了
        tmp = _list.tmp_dir(tmp_path, S)
        env = _list.open_list_write(tmp, map_size=TEST_MAP_SIZE)
        _list.bulk_put(env, _pairs(1))
        _list.seal(env)
        _list.publish(tmp, d)
    env_a1 = _list.open_list_read(a)
    env_a2 = _list.open_list_read(a)
    assert env_a1 is env_a2                              # 同路径同对象
    assert _list.open_list_read(b) is not env_a1         # 异路径异对象


def test_prune_and_clear_orphan_tmp(tmp_path):
    for seq in range(1, 5):
        d = _list.list_dir(tmp_path, S, seq)
        d.mkdir(parents=True)
        (d / "data.mdb").write_bytes(b"")

    removed = _list.prune(tmp_path, S, keep_latest=4)
    assert {p.name for p in removed} == {f"{S}.lmdb.1", f"{S}.lmdb.2"}
    assert _list.max_seq(tmp_path, S) == 4
    assert not _list.list_dir(tmp_path, S, 1).exists()
    assert not _list.list_dir(tmp_path, S, 2).exists()
    assert _list.list_dir(tmp_path, S, 3).exists()
    assert _list.list_dir(tmp_path, S, 4).exists()
    assert _list.seq_of(_list.list_dir(tmp_path, S, 3)) == 3

    own = _list.tmp_dir(tmp_path, S)                     # 本进程本轮的
    sibling = tmp_path / "lists" / f"{S}.tmp.{os.getpid()}.xyz"
    sibling.mkdir()                                      # 本进程别的失败残留:只留 own → 删
    alive = tmp_path / "lists" / f"{S}.tmp.1.alive"
    alive.mkdir()                                        # 别的活进程(pid 1 恒在):留
    dead = tmp_path / "lists" / f"{S}.tmp.999999999.dead"
    dead.mkdir()                                         # pid 必不存在的孤儿:删
    assert _list.clear_orphan_tmp(tmp_path, S, own=own) == 2
    assert own.exists()                                  # own 留
    assert alive.exists()                                # 活 pid 留
    assert not sibling.exists()                          # 同 pid 非 own 删
    assert not dead.exists()                             # 死 pid 删


def test_max_seq_and_prune_skip_unparseable_seq(tmp_path):
    """序号解不出的目录名:跳过不炸,与 clear_orphan_tmp 口径一致。"""
    for seq in (1, 3):
        _list.list_dir(tmp_path, S, seq).mkdir(parents=True)
    junk = _list.lists_dir(tmp_path) / f"{S}.lmdb.notanum"
    junk.mkdir()
    assert _list.max_seq(tmp_path, S) == 3
    removed = _list.prune(tmp_path, S, keep_latest=3)
    assert [p.name for p in removed] == [f"{S}.lmdb.1"]
    assert junk.exists()                                 # 坏名字不动


def test_tmp_dir_fsyncs_root_on_first_lists_creation(tmp_path, monkeypatch):
    """首次建 lists/ 时 fsync 留档根;已在时不重复。"""
    calls = []
    monkeypatch.setattr(_list, "fsync_dir", lambda p: calls.append(Path(p)))
    _list.tmp_dir(tmp_path, S)
    assert calls == [tmp_path]
    calls.clear()
    _list.tmp_dir(tmp_path, S)                           # lists/ 已在
    assert calls == []


def test_clear_orphan_tmp_own_matched_by_name(tmp_path):
    """own 按目录名比对:root 含符号链接 / 相对段时本轮自己的目录不被误删。"""
    own = _list.tmp_dir(tmp_path, S)
    link = tmp_path / "root-link"
    link.symlink_to(tmp_path, target_is_directory=True)
    assert _list.clear_orphan_tmp(link, S, own=own) == 0
    assert own.exists()                                  # 拼写不同、名字相同 → 留
    assert _list.clear_orphan_tmp(tmp_path, S, own=own.relative_to(tmp_path)) == 0
    assert own.exists()                                  # 相对段同理


def test_seal_closes_env_when_sync_raises():
    """sync 抛异常也要关环境(try/finally)。"""
    class _Boom:
        closed = False

        def sync(self, force):
            raise RuntimeError("sync boom")

        def close(self):
            self.closed = True

    env = _Boom()
    with pytest.raises(RuntimeError):
        _list.seal(env)
    assert env.closed


def test_bulk_put_nondefault_batch_and_abort(tmp_path):
    """非缺省 batch 逐批 commit;异常路径 abort 已提交的批保留、句柄仍可用。"""
    tmp = _list.tmp_dir(tmp_path, S)
    env = _list.open_list_write(tmp, map_size=TEST_MAP_SIZE)
    pairs9 = _pairs(9)                                   # 同表内键互异;取尾两条做新键
    assert _list.bulk_put(env, pairs9[:7], batch=3) == 7
    with env.begin() as txn:
        assert txn.stat()["entries"] == 7
    extra = pairs9[7:]

    def _boom():
        yield extra[0]
        yield (b"", b"x")                                # 空键:中途 lmdb.BadValsizeError

    with pytest.raises(lmdb.Error):
        _list.bulk_put(env, _boom(), batch=1)
    with env.begin() as txn:                             # 提交过的批在,炸掉的批没进
        assert txn.stat()["entries"] == 8
    assert _list.bulk_put(env, extra[1:], batch=1) == 1
    with env.begin() as txn:
        assert txn.stat()["entries"] == 9


def test_clear_orphan_tmp_skips_unparseable(tmp_path):
    """名字解不出 pid 的 tmp 目录:不动(宁留不删)。"""
    keep1 = _list.lists_dir(tmp_path) / f"{S}.tmp.onlyone"       # 段数不够
    keep2 = _list.lists_dir(tmp_path) / f"{S}.tmp.notanint.x"    # pid 非数字
    keep1.mkdir(parents=True)
    keep2.mkdir()
    assert _list.clear_orphan_tmp(tmp_path, S) == 0
    assert keep1.exists() and keep2.exists()


def test_tmp_dir_rejects_bad_source_name(tmp_path):
    # 校验器(check_source_name)拦:空名、"."、".."、含 / 、含 NUL;点号不拦。
    for bad in ("a/b", "..", ".", "", "a\x00b"):
        with pytest.raises(RetentionError):
            _list.tmp_dir(tmp_path, bad)


def test_empty_states(tmp_path):
    """空态:lists/ 不存在或为空时 max_seq None、prune []、clear_orphan 0。"""
    assert _list.max_seq(tmp_path, S) is None
    assert _list.prune(tmp_path, S, keep_latest=1) == []
    assert _list.clear_orphan_tmp(tmp_path, S) == 0
    _list.lists_dir(tmp_path).mkdir()                    # lists/ 存在但为空
    assert _list.max_seq(tmp_path, S) is None
    assert _list.prune(tmp_path, S, keep_latest=1) == []
    assert _list.clear_orphan_tmp(tmp_path, S) == 0


def test_default_batch_pinned():
    """DEFAULT_BATCH 一变,M1(batch 边界相关)就测不出,钉住。"""
    assert _list.DEFAULT_BATCH == 2000


# ── S2a(票 #2357):`_delta.Plan` 归并器 ─────────────────────────────
# 钉什么(任务书 task-S2a-merge.md;设计稿 §4.1/§4.2、§8.3 T-D1/D3/D7):
# T-D1 空基线全放行且产清单;T-D3 指纹与 _store._decide 同字节串、只有
# 内容变的组放行;T-D7 顺序守卫(摘要倒退 / 同摘要重复)全程放行、不产清单。


def _canon(i: int) -> str:
    return f"sha256:{hashlib.sha256(str(i).encode()).hexdigest()}"


def _row(i: int, **ev_extra) -> dict:
    e = {"src": "t", "id": i}
    e.update(ev_extra)
    return {"k": _canon(i), "e": e}


def _digest(canon: str) -> bytes:
    return hashlib.sha256(canon.encode()).digest()


def _expect_fp(rows: list[dict]) -> bytes:
    """与 `_store._decide` 同款字节串的指纹:组内按每行标准 JSON 排序,
    整组的 canonical_json 再 sha256 截 16 字节。"""
    ordered = sorted(rows, key=lambda r: canonical_json(r["e"]))
    ev_bytes = canonical_json([r["e"] for r in ordered])
    return hashlib.sha256(ev_bytes).digest()[:16]


def _make_list(tmp_path, rows: list[dict], seq: int):
    """空基线扫一遍并 publish 成第 seq 版清单,返回清单目录路径。"""
    plan = _delta.Plan(tmp_path, S, map_size=TEST_MAP_SIZE)
    list(plan.scan(lambda: iter(rows)))
    target = _list.list_dir(tmp_path, S, seq)
    _list.publish(plan.tmp_dir, target)
    plan.close()
    return target


def _list_value(path, canon: str) -> bytes:
    renv = _list.open_list_read(path)
    with renv.begin() as txn:
        return txn.get(_digest(canon))


def _no_tmp_left(tmp_path) -> bool:
    return not any(".tmp." in p.name for p in (tmp_path / "lists").iterdir())


def test_delta_empty_baseline_writes_list(tmp_path):
    rows = [_row(1), _row(2), _row(3)]
    plan = _delta.Plan(tmp_path, S, map_size=TEST_MAP_SIZE)
    assert plan.baseline == "empty"
    actions = list(plan.scan(lambda: iter(rows)))
    assert [a for a, _, _, _ in actions] == ["pass", "pass", "pass"]
    assert (plan.untouched, plan.gone, plan.fell_back) == (0, 0, False)
    assert plan.passed == 3
    assert plan.tmp_dir is not None                     # 清单产在临时目录
    with _list.open_list_read(plan.tmp_dir).begin() as txn:
        assert txn.stat()["entries"] == 3
        for r in rows:                                  # 值 = 指纹 ‖ hash_prefix
            assert txn.get(_digest(r["k"])) == _expect_fp([r]) + hash_prefix(r["k"])
    plan.close()
    assert _no_tmp_left(tmp_path)                       # close 清掉未发布目录


def test_delta_changed_evidence_passes_one_group(tmp_path):
    target = _make_list(tmp_path, [_row(1), _row(2), _row(3)], seq=1)
    old_v3 = _list_value(target, _canon(3))
    rows = [_row(1), _row(2), _row(3, extra="changed")]   # 只改键 3 的证据
    plan = _delta.Plan(tmp_path, S, old_list=target, map_size=TEST_MAP_SIZE)
    assert plan.baseline == "list"
    actions = list(plan.scan(lambda: iter(rows)))
    kinds = [a for a, _, _, _ in actions]
    assert kinds.count("pass") == 1 and kinds.count("untouched") == 2
    assert (plan.untouched, plan.gone, plan.fell_back) == (2, 0, False)
    assert plan.passed == 1
    with _list.open_list_read(plan.tmp_dir).begin() as txn:
        assert txn.stat()["entries"] == 3
        v3 = txn.get(_digest(_canon(3)))
        assert v3[:16] == _expect_fp([rows[2]])         # == _decide 同款字节串指纹
        assert v3[:16] != old_v3[:16]                   # 变了
        assert v3[16:] == hash_prefix(_canon(3))
        assert txn.get(_digest(_canon(1))) == _list_value(target, _canon(1))
    plan.close()


@pytest.mark.parametrize("mode", ["reverse", "duplicate"])
def test_delta_feed_out_of_order_falls_back(tmp_path, caplog, mode):
    target = _make_list(tmp_path, [_row(1), _row(2), _row(3)], seq=1)
    rows = [_row(3), _row(2), _row(1)] if mode == "reverse" \
        else [_row(1), _row(2), _row(1)]                # 倒退 / 摘要重复两发
        # (相邻重复的键会被 _GroupFeed 合并成一组、不算乱序;重复要
        # 隔着别的键才会在守卫处露出 d == prev_d。)
    plan = _delta.Plan(tmp_path, S, old_list=target, map_size=TEST_MAP_SIZE)
    with caplog.at_level(logging.ERROR):
        actions = list(plan.scan(lambda: iter(rows)))
    assert plan.fell_back is True
    assert plan.passed == 3                             # 全部组都放行(计数清零后)
    assert plan.untouched == 0 and plan.gone == 0
    assert [a for a, _, _, _ in actions[-3:]] == ["pass", "pass", "pass"]
    assert plan.tmp_dir is None and _no_tmp_left(tmp_path)   # 半截临时目录已删
    assert "feed order violated" in caplog.text


# ── 接口面(filter / build_list):评审件 PR #2376 P1 补盖 ─────────


def test_delta_filter_yields_only_pass_rows(tmp_path):
    """OCR-2376-1:filter 只放 pass 组的行;untouched / gone 不 yield。
    全未变轮产出 0 行。"""
    target = _make_list(tmp_path, [_row(1), _row(2), _row(3)], seq=1)
    rows = [_row(1), _row(2), _row(3, extra="changed")]   # 只键 3 变
    plan = _delta.Plan(tmp_path, S, old_list=target, map_size=TEST_MAP_SIZE)
    out = list(plan.filter(lambda: iter(rows), stop_requested=lambda: False))
    assert out == [rows[2]]                             # 只有 pass 组的行出来
    plan.close()

    plan2 = _delta.Plan(tmp_path, S, old_list=target, map_size=TEST_MAP_SIZE)
    assert list(plan2.filter(lambda: iter([_row(1), _row(2), _row(3)]),
                             stop_requested=lambda: False)) == []   # 全未变 → 0 行
    plan2.close()


def test_delta_fallback_does_not_reemit_passed_rows(tmp_path, caplog):
    """评审件 P1 第三条:顺序守卫回退时,违规前已以 pass 放出的组
    (键 1)不再放第二遍;其余键各恰好一遍。"""
    target = _make_list(tmp_path, [_row(1), _row(2), _row(3)], seq=1)
    rows = [_row(1, extra="changed"), _row(3), _row(2)]   # 键 1 先 pass 放行,再失序
    plan = _delta.Plan(tmp_path, S, old_list=target, map_size=TEST_MAP_SIZE)
    with caplog.at_level(logging.ERROR):
        out = list(plan.filter(lambda: iter(rows), stop_requested=lambda: False))
    assert plan.fell_back is True
    ids = [r["e"]["id"] for r in out]
    assert ids.count(1) == 1                            # 违规前已放行的键 1 不重复
    assert sorted(ids) == [1, 2, 3]                     # 全量轮其余键各一遍
    assert plan.passed == 3                             # passed 全程计数 = 组数(P2-A)
    plan.close()


def test_delta_build_list_empty_baseline(tmp_path):
    """OCR-2376-2:空基线 3 组(键 2 是两行同键组)→ 返回 3、tmp_dir 里
    3 条、值 = 指纹 ‖ hash_prefix(写环境初始化由 scan 路径带上);
    条数按组数、不按行数(评审件 P2-D)。"""
    g1, g2, g3 = [_row(1)], [_row(2, side="a"), _row(2, side="b")], [_row(3)]
    rows = g1 + g2 + g3
    plan = _delta.Plan(tmp_path, S, map_size=TEST_MAP_SIZE)
    assert plan.build_list(lambda: iter(rows),
                           stop_requested=lambda: False) == 3
    assert plan.tmp_dir is not None
    with _list.open_list_read(plan.tmp_dir).begin() as txn:
        assert txn.stat()["entries"] == 3
        for g in (g1, g2, g3):                          # 组值 = 整组指纹 ‖ hash_prefix
            assert txn.get(_digest(g[0]["k"])) == _expect_fp(g) + hash_prefix(g[0]["k"])
    plan.close()
    assert _no_tmp_left(tmp_path)


def test_delta_build_list_out_of_order_raises(tmp_path, caplog):
    """M1(OCR-2376-1r2):空基线喂入失序 → build_list 抛 RetentionError
    (没有清单可发布,不能静默返回正数条数)、fell_back 置位、半截
    临时目录已删、日志有 feed order violated。"""
    plan = _delta.Plan(tmp_path, S, map_size=TEST_MAP_SIZE)
    with caplog.at_level(logging.ERROR), pytest.raises(RetentionError):
        plan.build_list(lambda: iter([_row(2), _row(1)]),
                        stop_requested=lambda: False)
    assert plan.fell_back is True
    assert plan.tmp_dir is None and _no_tmp_left(tmp_path)
    assert "feed order violated" in caplog.text
    plan.close()


def test_delta_stop_requested_cleans_up(tmp_path):
    """中途停:filter / build_list 都抛 SystemExit、tmp_dir 置 None、
    lists/ 下无 .tmp. 残留。"""
    target = _make_list(tmp_path, [_row(1), _row(2), _row(3)], seq=1)

    calls = {"n": 0}

    def stop_after_first() -> bool:
        calls["n"] += 1
        return calls["n"] > 1

    plan = _delta.Plan(tmp_path, S, old_list=target, map_size=TEST_MAP_SIZE)
    with pytest.raises(SystemExit):
        list(plan.filter(lambda: iter([_row(1), _row(2), _row(3)]),
                         stop_requested=stop_after_first))
    assert plan.tmp_dir is None
    assert _no_tmp_left(tmp_path)

    calls2 = {"n": 0}

    def stop_after_first2() -> bool:
        calls2["n"] += 1
        return calls2["n"] > 1

    plan2 = _delta.Plan(tmp_path, S, map_size=TEST_MAP_SIZE)
    with pytest.raises(SystemExit):
        plan2.build_list(lambda: iter([_row(1), _row(2), _row(3)]),
                         stop_requested=stop_after_first2)
    assert plan2.tmp_dir is None
    assert _no_tmp_left(tmp_path)


# ── S2b(票 #2358):基线判定(Plan.open)+ 两道守卫(bind / 抽样 / 条数)──

T_R1 = datetime(2026, 12, 11, 4, 10, 0, tzinfo=timezone.utc)
T_R2 = datetime(2026, 12, 12, 4, 10, 0, tzinfo=timezone.utc)


def _publish_list(root, feed):
    """S2b 台面(任务书测试帮手):空基线 build_list → publish 成第 1 版
    清单,meta 记 sources[S]["list"] = 1 与 stats_count = int(.count)
    (生产由轮末落位写,S3;这里测试代劳)。"""
    plan = _delta.Plan(root, S, map_size=TEST_MAP_SIZE)
    plan.build_list(feed, stop_requested=lambda: False)
    target = _list.list_dir(root, S, 1)
    _list.publish(plan.tmp_dir, target)
    plan.close()
    meta = read_meta(root)
    meta["sources"][S]["list"] = 1
    meta["stats_count"] = int(_lmdb.count_path(index_base(root)).read_text())
    write_meta(root, meta)


def _probes(root):
    """真索引读探针(生产 bind 的实参同款:读当前纪元的统计行与证据行,
    自己不开写环境;用完关)。返回 (read_stats, read_evidence, env)。"""
    base = index_base(root)
    env, sdb, edb = _index.open_env_read(_lmdb.env_dir(base, _lmdb.read_ptr(base)))

    def read_stats(skey: bytes):
        with env.begin() as txn:
            return txn.get(skey, db=sdb)

    def read_evidence(skey: bytes):
        with env.begin() as txn:
            return txn.get(skey, db=edb)

    return read_stats, read_evidence, env


def _sid(root) -> int:
    return read_sources(root)["ids"][S]


def test_delta_guard_sample_detects_missing_stats_row(tmp_path, caplog):
    """T-D5 守卫①:清单里的键在留档索引里少了统计行 → 打一条
    "guard sample failed"、基线改判空(全放行、清单照产),不是硬失败;
    ① 挂了 ② 不必跑(日志里没有 count failed)。"""
    rows = [_row(1), _row(2), _row(3)]
    root = tmp_path / "hr"
    store = RetentionStore(root)
    store.apply_round(S, T_R1, rows, epoch=5)          # 两轮:stats 行在、
    store.apply_round(S, T_R2, rows, epoch=5)          # last_listed 推过一轮
    _publish_list(root, lambda: iter(rows))

    epoch_dir = _lmdb.env_dir(index_base(root), _lmdb.read_ptr(index_base(root)))
    wenv, sdb, _edb = _index.open_env_write(epoch_dir, 64 * 1024 * 1024)
    try:
        with wenv.begin(write=True) as txn:
            txn.delete(hash_key(_canon(2), _sid(root)), db=sdb)
    finally:
        wenv.close()

    plan = _delta.Plan.open(root, S, map_size=TEST_MAP_SIZE)
    assert plan.baseline == "list"                     # 开轮时只看目录,看不出坏
    r_stats, r_ev, penv = _probes(root)
    plan.bind(read_stats=r_stats, read_evidence=r_ev)
    try:
        with caplog.at_level(logging.ERROR):
            out = list(plan.filter(lambda: iter(rows),
                                   stop_requested=lambda: False))
    finally:
        penv.close()
    assert plan.baseline == "empty" and plan.old_list is None
    assert plan.fell_back is False
    assert [r["e"]["id"] for r in out] == [1, 2, 3]    # 全放行
    assert plan.passed == 3 and plan.untouched == 0
    assert "guard sample failed" in caplog.text
    assert "guard count failed" not in caplog.text
    plan.close()


def test_delta_guard_count_detects_swapped_index(tmp_path, caplog):
    """T-D6 守卫②:索引被整体换过(别的根的纪元目录 + .count 搬进来)
    → 抽样守卫过(清单 3 个键的统计行都在、指纹都对)、条数守卫挂
    (.count = 4 ≠ meta 记的 3)→ 基线改判空、日志含 "guard count failed"。
    (设计稿原文「改 .count 一个字节」在现码不红:apply_round 入口
    _reconcile_count_sidecar 会自愈;所以钉「索引被整体换过」。)"""
    rows = [_row(1), _row(2), _row(3)]
    root = tmp_path / "hr"
    store = RetentionStore(root)
    store.apply_round(S, T_R1, rows, epoch=5)
    _publish_list(root, lambda: iter(rows))

    rows_b = rows + [_row(4)]                          # 多一个不在 A 清单里的键
    other = tmp_path / "other"
    RetentionStore(other).apply_round(S, T_R1, rows_b, epoch=5)
    epoch_dir = _lmdb.env_dir(index_base(root), _lmdb.read_ptr(index_base(root)))
    epoch_b = _lmdb.env_dir(index_base(other), _lmdb.read_ptr(index_base(other)))
    for name in ("data.mdb", "lock.mdb"):
        shutil.copyfile(epoch_b / name, epoch_dir / name)
    shutil.copyfile(_lmdb.count_path(index_base(other)),
                    _lmdb.count_path(index_base(root)))

    plan = _delta.Plan.open(root, S, map_size=TEST_MAP_SIZE)
    assert plan.baseline == "list"
    r_stats, r_ev, penv = _probes(root)
    plan.bind(read_stats=r_stats, read_evidence=r_ev)
    try:
        with caplog.at_level(logging.ERROR):
            out = list(plan.filter(lambda: iter(rows),
                                   stop_requested=lambda: False))
    finally:
        penv.close()
    assert plan.baseline == "empty" and plan.old_list is None
    assert [r["e"]["id"] for r in out] == [1, 2, 3]    # 全放行
    assert "guard count failed" in caplog.text
    assert "guard sample failed" not in caplog.text    # ① 同轮是过的
    plan.close()


def test_delta_bind_failure_keeps_plan_unbound(tmp_path):
    """评审件 PR #2390 P2-1:bind 里 sources 读坏抛错时,plan 必须仍是
    未绑定态——拉行得 RetentionError("plan not bound"),不许落进守卫
    宽兜底、把「没绑好」吞成「改判空基线」。"""
    rows = [_row(1), _row(2), _row(3)]
    root = tmp_path / "hr"
    RetentionStore(root).apply_round(S, T_R1, rows, epoch=5)
    _publish_list(root, lambda: iter(rows))

    (root / "sources.json").write_text("{ not json", encoding="utf-8")
    plan = _delta.Plan.open(root, S, map_size=TEST_MAP_SIZE)
    assert plan.baseline == "list"
    r_stats, r_ev, penv = _probes(root)
    try:
        with pytest.raises(RetentionUnavailable):
            plan.bind(read_stats=r_stats, read_evidence=r_ev)
        with pytest.raises(RetentionError, match="plan not bound"):
            list(plan.filter(lambda: iter(rows),
                             stop_requested=lambda: False))
        assert plan.tmp_dir is None
    finally:
        penv.close()


def test_delta_gone_bin_roundtrip(tmp_path):
    """评审件 PR #2390 P2-2:gone.bin 是 S3 要读的落盘契约——消失键逐条
    (hash_prefix, prev_round_ts=上一轮 round_at 秒数);prev_round_ts
    为 None 的 plan 写 0(「从未列过」);空基线轮与顺序回退轮没有
    gone.bin;close 删临时目录,iter_gone 须在 close 前调。"""
    rows = [_row(1), _row(2), _row(3)]
    root = tmp_path / "hr"
    RetentionStore(root).apply_round(S, T_R1, rows, epoch=5)
    _publish_list(root, lambda: iter(rows))

    plan = _delta.Plan.open(root, S, map_size=TEST_MAP_SIZE)
    assert plan.prev_round_ts == ts_number(T_R1)
    r_stats, r_ev, penv = _probes(root)
    plan.bind(read_stats=r_stats, read_evidence=r_ev)
    try:
        out = list(plan.filter(lambda: iter([_row(1), _row(2)]),
                               stop_requested=lambda: False))
    finally:
        penv.close()
    assert out == []                                   # 1、2 指纹同:untouched 不 yield
    assert (plan.untouched, plan.gone) == (2, 1)
    assert list(plan.iter_gone()) == [
        (hash_prefix(_canon(3)), ts_number(T_R1))]
    plan.close()
    assert _no_tmp_left(root)
    assert list(plan.iter_gone()) == []                # close 删了 gone.bin

    target = _list.list_dir(root, S, 1)
    plan2 = _delta.Plan(root, S, old_list=target,
                        map_size=TEST_MAP_SIZE)        # prev_round_ts=None
    list(plan2.filter(lambda: iter([_row(1)]),
                      stop_requested=lambda: False))
    assert list(plan2.iter_gone()) == [(hash_prefix(_canon(2)), 0),
                                       (hash_prefix(_canon(3)), 0)]
    plan2.close()

    plan3 = _delta.Plan(root, S, map_size=TEST_MAP_SIZE)   # 空基线
    list(plan3.scan(lambda: iter(rows)))
    assert list(plan3.iter_gone()) == []
    plan3.close()

    plan4 = _delta.Plan(root, S, old_list=target,
                        map_size=TEST_MAP_SIZE)        # 顺序守卫回退
    list(plan4.filter(lambda: iter([_row(3), _row(2), _row(1)]),
                      stop_requested=lambda: False))
    assert plan4.fell_back is True
    assert list(plan4.iter_gone()) == []
    plan4.close()


def test_delta_guard_sample_detects_fingerprint_mismatch(tmp_path, caplog):
    """评审件 PR #2390 P2-2:守卫①的指纹不符分支——清单里的键证据行
    还在但内容变了(清单记的还是旧指纹)→ 判不过、基线改判空、日志含
    fingerprint mismatch。"""
    rows = [_row(1), _row(2), _row(3)]
    root = tmp_path / "hr"
    store = RetentionStore(root)
    store.apply_round(S, T_R1, rows, epoch=5)
    # 先把键 3 的新证据落进索引(apply_round 会整体重写 sources[S],
    # 抹掉 list 序号——所以必须在 publish 之前做),再发布旧指纹清单:
    # 清单里的键 3 指纹 ≠ 索引里的指纹。
    store.apply_round(S, T_R2, [_row(1), _row(2), _row(3, extra="changed")],
                      epoch=6)                         # 新纪元:同纪元去重会整轮跳过
    _publish_list(root, lambda: iter(rows))

    plan = _delta.Plan.open(root, S, map_size=TEST_MAP_SIZE)
    assert plan.baseline == "list"
    r_stats, r_ev, penv = _probes(root)
    plan.bind(read_stats=r_stats, read_evidence=r_ev)
    try:
        with caplog.at_level(logging.ERROR):
            out = list(plan.filter(lambda: iter(rows),
                                   stop_requested=lambda: False))
    finally:
        penv.close()
    assert plan.baseline == "empty" and plan.old_list is None
    assert plan.fell_back is False
    assert [r["e"]["id"] for r in out] == [1, 2, 3]    # 全放行(改判空)
    assert "fingerprint mismatch" in caplog.text
    plan.close()


def test_delta_unbound_plan_raises(tmp_path):
    """评审件 PR #2390 P2-2:「不许静默跳过守卫」——经 open() 建、基线
    是 list 的 plan 没 bind 就拉行 → RetentionError("plan not bound"),
    不是静默改全量放行。"""
    rows = [_row(1), _row(2), _row(3)]
    root = tmp_path / "hr"
    RetentionStore(root).apply_round(S, T_R1, rows, epoch=5)
    _publish_list(root, lambda: iter(rows))

    plan = _delta.Plan.open(root, S, map_size=TEST_MAP_SIZE)
    assert plan.baseline == "list"
    with pytest.raises(RetentionError, match="plan not bound"):
        list(plan.filter(lambda: iter(rows),
                         stop_requested=lambda: False))
    assert plan.tmp_dir is None
    plan.close()
    assert _no_tmp_left(root)


def test_delta_open_falls_back_to_prev_list(tmp_path):
    """评审件 PR #2390 P2-2:meta 记的序号 N 的清单打不开 → 试 N−1
    (任务书接口面);N 与 N−1 都打不开 → 空基线。"""
    rows = [_row(1), _row(2), _row(3)]
    root = tmp_path / "hr"
    RetentionStore(root).apply_round(S, T_R1, rows, epoch=5)
    _publish_list(root, lambda: iter(rows))            # 第 1 版,meta list=1
    d1 = _list.list_dir(root, S, 1)
    d2 = _list.list_dir(root, S, 2)
    plan = _delta.Plan(root, S, map_size=TEST_MAP_SIZE)
    plan.build_list(lambda: iter(rows), stop_requested=lambda: False)
    _list.publish(plan.tmp_dir, d2)                    # 第 2 版
    plan.close()
    meta = read_meta(root)
    meta["sources"][S]["list"] = 2
    write_meta(root, meta)

    (d2 / "data.mdb").write_bytes(b"junk")             # N 坏(还没开过)
    plan2 = _delta.Plan.open(root, S, map_size=TEST_MAP_SIZE)
    assert plan2.old_list == d1 and plan2.baseline == "list"
    assert plan2.prev_round_ts == ts_number(T_R1)
    plan2.close()

    d3 = _list.list_dir(root, S, 3)                    # 再产第 3 版并弄坏,
    plan3 = _delta.Plan(root, S, map_size=TEST_MAP_SIZE)   # meta 指到 3:
    plan3.build_list(lambda: iter(rows), stop_requested=lambda: False)
    _list.publish(plan3.tmp_dir, d3)
    plan3.close()
    meta["sources"][S]["list"] = 3
    write_meta(root, meta)
    (d3 / "data.mdb").write_bytes(b"junk")
    plan4 = _delta.Plan.open(root, S, map_size=TEST_MAP_SIZE)
    assert plan4.baseline == "empty" and plan4.old_list is None
    plan4.close()


def test_delta_guard_samples_large_list(tmp_path, caplog):
    """评审件 PR #2390 P3-2:>256 条清单走随机抽样分支(生产 450 万条
    走的就是这条):探针全返回 None → 守卫①判不过,样本数在 1..256
    之间,日志的 why 以 "stats row missing" 开头。"""
    rows = [_row(1)]
    root = tmp_path / "hr"
    RetentionStore(root).apply_round(S, T_R1, rows, epoch=5)  # 建纪元与 sources
    target = _list.list_dir(root, S, 1)
    tmp = _list.tmp_dir(root, S)
    wenv = _list.open_list_write(tmp, map_size=TEST_MAP_SIZE)
    _list.bulk_put(wenv, _pairs(300))                  # 直灌清单,不经 apply_round
    _list.seal(wenv)
    _list.publish(tmp, target)
    meta = read_meta(root)
    meta["sources"][S]["list"] = 1
    write_meta(root, meta)

    plan = _delta.Plan.open(root, S, map_size=TEST_MAP_SIZE)
    assert plan.baseline == "list"
    stat_calls = []

    def read_stats(skey):
        stat_calls.append(skey)
        return None

    plan.bind(read_stats=read_stats, read_evidence=lambda skey: None)
    with caplog.at_level(logging.ERROR):
        out = list(plan.filter(lambda: iter(rows),
                               stop_requested=lambda: False))
    assert plan.baseline == "empty" and plan.old_list is None
    assert [r["e"]["id"] for r in out] == [1]
    assert 1 <= len(stat_calls) <= 256                 # 抽样分支:样本数 ≤ 上限
    assert "guard sample failed (stats row missing" in caplog.text
    plan.close()


# ── S3(票 #2359):轮末三步(消失键回写 → 清单落位 → meta)──────────
# 钉什么(任务书 task-S3-round-end.md;设计稿 §4.2/§4.3、§8.3
# T-D2/D4/D8/D9/D10):带 plan 的轮在轮末多做三步;不带 plan 的轮 meta
# 整条重建,天然没有 list / last_delta。R1 重开(2027-01-03):带 plan
# 的轮 untouched 组不经 _apply_group,消失键与 untouched 的锚时间唯一
# 来源是轮末回写(冻结在上一轮 round_at)。

T_R3 = datetime(2026, 12, 13, 4, 10, 0, tzinfo=timezone.utc)
T_R4 = datetime(2026, 12, 14, 4, 10, 0, tzinfo=timezone.utc)


def _round_plan(root):
    """S3 台面:只 Plan.open;bind 由 apply_round 自己接本轮写事务
    (探针 = w.txn.get,不另开读环境——同进程同路径二次 open,py-lmdb
    直接拒)。"""
    return _delta.Plan.open(root, S, map_size=TEST_MAP_SIZE)


def _stats_snapshot(root) -> dict:
    base = index_base(root)
    env, sdb, _edb = _index.open_env_read(_lmdb.env_dir(base, _lmdb.read_ptr(base)))
    try:
        with env.begin() as txn:
            return {k: txn.get(k, db=sdb) for k, _ in txn.cursor(db=sdb)}
    finally:
        env.close()


def _evidence_get(root, skey: bytes):
    base = index_base(root)
    env, _sdb, edb = _index.open_env_read(_lmdb.env_dir(base, _lmdb.read_ptr(base)))
    try:
        with env.begin() as txn:
            return txn.get(skey, db=edb)
    finally:
        env.close()


def test_round_end_publishes_list_and_freezes_untouched(tmp_path):
    """T-D2 轮末三步(二轮同内容):untouched == n、原始文件零行、统计
    行逐字节不动(锚时间冻在上一轮)、清单落位第 2 版(report.list_seq)、
    meta list / last_delta / stats_count 同一次 write_meta、tmp 无残留、
    第 1 版还在(保当版 + 上一版,所有者 R6)。"""
    rows = [_row(1), _row(2), _row(3)]
    root = tmp_path / "hr"
    store = RetentionStore(root)
    store.apply_round(S, T_R1, rows, epoch=5)
    _publish_list(root, lambda: iter(rows))            # 第 1 版(meta list=1)

    before = _stats_snapshot(root)
    plan = _round_plan(root)
    report = store.apply_round(
        S, T_R2,
        plan.filter(lambda: iter(rows), stop_requested=lambda: False),
        epoch=6, plan=plan)
    assert (report.untouched, report.gone) == (3, 0)
    assert (report.list_seq, report.baseline) == (2, "list")
    assert report.raw_lines == 0
    assert _stats_snapshot(root) == before             # 逐字节:锚时间不推
    rr = read_raw(raw_path(root, S, T_R2.date()))
    assert rr.rows == [] and rr.bad_lines == 0     # 原始文件零行
    meta = read_meta(root)
    rec = meta["sources"][S]
    assert rec["list"] == 2
    assert rec["last_delta"] == {"baseline": "list",
                                 "untouched": 3, "gone": 0}
    assert meta["stats_count"] == len(before)
    with _list.open_list_read(_list.list_dir(root, S, 2)).begin() as txn:
        assert txn.stat()["entries"] == 3
        for r in rows:                                 # 新版清单值同款字节串
            assert txn.get(_digest(r["k"])) == _expect_fp([r]) + hash_prefix(r["k"])
    assert _list.list_dir(root, S, 1).exists()         # 上一版保留
    assert _no_tmp_left(root)


def test_round_end_gone_key_frozen_at_prev_round(tmp_path, caplog):
    """T-D4 消失键回写(评审件 PR #2396 P1-2:冻回要有真实改写才钉得住):
    R1 归档(v1,锚时间 T_R1)→ R2 带 plan 同喂入全 untouched(统计行
    仍停在 T_R1)→ R3 删一键——gone == 1、无 missing WARNING、该键统计
    行被真改写:锚时间冻回上一轮 T_R2(不是本轮 T_R3,也不是更早的
    T_R1)、rounds 不动、证据行仍在,meta 记 last_delta.gone == 1;
    R4 键回来了 gone == 0。变异(只数 gone.bin 不回写)红在锚时间断言。"""
    rows = [_row(1), _row(2), _row(3)]
    root = tmp_path / "hr"
    store = RetentionStore(root)
    store.apply_round(S, T_R1, rows, epoch=5)
    _publish_list(root, lambda: iter(rows))

    plan0 = _round_plan(root)                          # R2:全 untouched,
    store.apply_round(                                 # 统计行仍停在 T_R1
        S, T_R2,
        plan0.filter(lambda: iter(rows), stop_requested=lambda: False),
        epoch=6, plan=plan0)
    skey3 = hash_key(_canon(3), _sid(root))
    stats_frozen = _stats_snapshot(root)
    assert decode_stats(stats_frozen[skey3]).last_listed_ts == ts_number(T_R1)
    ev_before = _evidence_get(root, skey3)

    plan = _round_plan(root)
    with caplog.at_level(logging.WARNING):
        report = store.apply_round(
            S, T_R3,
            plan.filter(lambda: iter([_row(1), _row(2)]),
                        stop_requested=lambda: False),
            epoch=7, plan=plan)
    assert (report.gone, report.untouched) == (1, 2)
    assert "gone key has no stats row" not in caplog.text
    stats_after = _stats_snapshot(root)
    assert stats_after[skey3] != stats_frozen[skey3]   # 回写真改写了这一行
    assert decode_stats(stats_after[skey3]).last_listed_ts == ts_number(T_R2)
    assert decode_stats(stats_after[skey3]).rounds \
        == decode_stats(stats_frozen[skey3]).rounds    # rounds 不动
    assert _evidence_get(root, skey3) == ev_before     # 证据行仍在
    meta = read_meta(root)
    assert meta["sources"][S]["list"] == 3
    assert meta["sources"][S]["last_delta"] == {"baseline": "list",
                                                "untouched": 2, "gone": 1}

    plan2 = _round_plan(root)
    report4 = store.apply_round(
        S, T_R4,
        plan2.filter(lambda: iter(rows), stop_requested=lambda: False),
        epoch=8, plan=plan2)
    assert report4.gone == 0                           # 清单已更新,不再报消失
    assert report4.untouched == 2                      # 键 3 回来了:走 pass 进索引


def test_round_end_no_plan_round_leaves_no_list(tmp_path, monkeypatch):
    """T-D9 不带 plan 的归档轮(_hook 关闭开关路径):meta 的 sources[S]
    整条重建,无 list / last_delta——下一轮带 plan 以空基线开。"""
    from ipdb import _strkeys
    from ipdb._hashretention import _hook
    from tests.core.test_strkeys import _Ev, _FakeSrc

    rows = [_row(1), _row(2), _row(3)]
    root = tmp_path / "hr"
    store = RetentionStore(root)
    store.apply_round(S, T_R1, rows, epoch=5)
    _publish_list(root, lambda: iter(rows))        # 第 1 版(meta list=1)
    plan = _round_plan(root)
    store.apply_round(
        S, T_R2,
        plan.filter(lambda: iter(rows), stop_requested=lambda: False),
        epoch=6, plan=plan)
    assert read_meta(root)["sources"][S]["list"] == 2

    monkeypatch.setenv("IP_RADAR_RETENTION_SORTED_FEED", "0")
    src_dir = tmp_path / "src"
    src_dir.mkdir()
    src = _FakeSrc(src_dir,
                   [("md5:" + "a" * 32,
                     _Ev({"classification_type": "c2-server",
                          "verdict": "malicious", "reliability": 0.7}))])
    _strkeys.stage_keys(src).commit()
    _hook.archive_keys_base(S, _strkeys.keys_base(src),
                            root=root, round_at=T_R3, store=store)

    rec = read_meta(root)["sources"][S]
    assert "list" not in rec and "last_delta" not in rec
    assert rec["round_at"] == fmt_round(T_R3)

    plan2 = _delta.Plan.open(root, S, map_size=TEST_MAP_SIZE)
    assert plan2.baseline == "empty"                   # 下一轮空基线
    plan2.close()


def test_round_end_rebuild_from_raw_leaves_no_list(tmp_path):
    """T-D10 重建路径:rebuild_from_raw 后 meta sources[S] 无 list /
    last_delta,下一轮带 plan 以空基线开(清单是派生件,不进重建面)。"""
    rows = [_row(1), _row(2), _row(3)]
    root = tmp_path / "hr"
    store = RetentionStore(root)
    store.apply_round(S, T_R1, rows, epoch=5)
    _publish_list(root, lambda: iter(rows))        # 第 1 版(meta list=1)
    plan = _round_plan(root)
    store.apply_round(
        S, T_R2,
        plan.filter(lambda: iter(rows), stop_requested=lambda: False),
        epoch=6, plan=plan)
    assert read_meta(root)["sources"][S]["list"] == 2

    rebuild_from_raw(root)

    rec = read_meta(root)["sources"][S]
    assert "list" not in rec and "last_delta" not in rec
    plan2 = _delta.Plan.open(root, S, map_size=TEST_MAP_SIZE)
    assert plan2.baseline == "empty"
    plan2.close()


@pytest.mark.parametrize("when", ["before", "after", "meta"])
def test_round_end_crash_windows_converge(when, tmp_path, monkeypatch):
    """T-D8 三处崩溃窗(设计稿 §3.2 崩溃表):①rename 前抛 ②rename 真做
    后抛 ③write_meta 真做后抛——异常一路抛出(用例接住);盘上处于无害
    一侧(meta 指旧版,或新版完整)、每键查询不抛;同一喂入再跑一轮收敛:
    清单发布、untouched == n、tmp 清掉;②窗钉「目标已存在且 meta 不引用
    → 先删再 rename」(崩溃窗留下的目录被整目录换掉)。替身只打公开名
    (os.rename 按 dst 名只拦清单落位那一次;write_meta 崩在真做后)。"""
    from ipdb._hashretention import _store as store_mod

    rows = [_row(1), _row(2), _row(3)]
    root = tmp_path / "hr"
    store = RetentionStore(root)
    store.apply_round(S, T_R1, rows, epoch=5)
    _publish_list(root, lambda: iter(rows))

    armed = {"on": True}
    real_rename = os.rename

    def fake_rename(src, dst):
        hit = armed["on"] and f"{S}.lmdb.2" in str(dst)
        armed["on"] = False
        if hit and when == "before":
            raise RuntimeError("crash")
        real_rename(src, dst)
        if hit and when == "after":
            raise RuntimeError("crash")

    monkeypatch.setattr(os, "rename", fake_rename)
    if when == "meta":
        real_write_meta = store_mod.write_meta
        fired = {"n": 0}

        def fake_write_meta(r, m):
            real_write_meta(r, m)
            rec2 = m.get("sources", {}).get(S)
            if fired["n"] == 0 and isinstance(rec2, dict) \
                    and rec2.get("list") == 2:
                fired["n"] += 1
                raise RuntimeError("crash")

        monkeypatch.setattr(store_mod, "write_meta", fake_write_meta)

    plan = _round_plan(root)
    with pytest.raises(RuntimeError, match="crash"):
        store.apply_round(
            S, T_R2,
            plan.filter(lambda: iter(rows), stop_requested=lambda: False),
            epoch=6, plan=plan)

    rec = read_meta(root)["sources"][S]
    assert rec["list"] == (2 if when == "meta" else 1)
    with _list.open_list_read(
            _list.list_dir(root, S, rec["list"])).begin() as txn:
        assert txn.stat()["entries"] == 3              # 目录打得开、键都在
    with RetentionReader.open(root) as rd:
        for r in rows:
            rd.lookup(r["k"])                          # 查询不受崩溃影响
    if when == "after":
        (_list.list_dir(root, S, 2) / "stale.marker").write_bytes(b"")

    plan2 = _round_plan(root)
    report = store.apply_round(
        S, T_R3,
        plan2.filter(lambda: iter(rows), stop_requested=lambda: False),
        epoch=7, plan=plan2)
    assert report.list_seq == _list.max_seq(root, S)
    assert (report.untouched, report.gone) == (3, 0)
    assert _no_tmp_left(root)
    meta = read_meta(root)
    assert meta["sources"][S]["list"] == report.list_seq
    assert meta["sources"][S]["last_delta"] == {"baseline": "list",
                                                "untouched": 3, "gone": 0}
    if when == "after":
        assert not (_list.list_dir(root, S, 2)
                    / "stale.marker").exists()         # 先删整目录再 rename
    # 轮末 prune 钉住(评审件 PR #2396 P2-1:删掉 prune 调用的变异要红):
    # 收敛轮发第 3 版后删 ≤ N−2(第 1 版消失),另两窗只发第 2 版、保两版。
    if when == "meta":
        assert report.list_seq == 3
        assert not _list.list_dir(root, S, 1).exists()  # prune 删 ≤ N−2
        assert _list.list_dir(root, S, 2).exists()      # 保上一版
    else:
        assert _list.list_dir(root, S, 1).exists()      # 保两版(所有者 R6)


def test_round_end_publish_deletes_referenced_broken_target(tmp_path):
    """OCR-2396-1(评审件 PR #2396 P1-1):meta 引用着的清单 N 坏了,
    Plan.open 退 N−1、落位 seq 回到 N——target 正是那份坏目录(非空)。
    修前只认引用不认打得开:不删,os.rename 对非空目录抛 ENOTEMPTY,
    meta 仍指 N,每轮在 publish 撞同一堵墙。修后「被引用且打得开的
    才留」:坏目录整目录删掉再 rename,一轮自愈(§5.4 当版打不开退
    一版的路不再被 S3 堵死)。"""
    rows = [_row(1), _row(2), _row(3)]
    root = tmp_path / "hr"
    store = RetentionStore(root)
    store.apply_round(S, T_R1, rows, epoch=5)
    _publish_list(root, lambda: iter(rows))            # 第 1 版(meta list=1)
    plan = _round_plan(root)
    store.apply_round(
        S, T_R2,
        plan.filter(lambda: iter(rows), stop_requested=lambda: False),
        epoch=6, plan=plan)                            # 第 2 版(meta list=2)
    d2 = _list.list_dir(root, S, 2)
    (d2 / "data.mdb").write_bytes(b"junk")             # 第 2 版库坏(非空目录)
    assert read_meta(root)["sources"][S]["list"] == 2

    plan2 = _round_plan(root)
    assert plan2.old_list == _list.list_dir(root, S, 1)  # 退 N−1
    assert plan2.baseline == "list"
    report = store.apply_round(
        S, T_R3,
        plan2.filter(lambda: iter(rows), stop_requested=lambda: False),
        epoch=7, plan=plan2)
    assert (report.list_seq, report.baseline) == (2, "list")
    assert read_meta(root)["sources"][S]["list"] == 2  # meta 跟着落位推进
    with _list.open_list_read(d2).begin() as txn:      # 坏目录被整目录换新
        assert txn.stat()["entries"] == 3
    assert _list.list_dir(root, S, 1).exists()         # 上一版保留
    assert _no_tmp_left(root)


def test_round_end_plan_tmp_cleaned_when_round_raises(tmp_path):
    """评审件 PR #2396 P2-2:带 plan 的轮主循环异常——喂入中途抛错传进
    filter 生成器,except BaseException 当场收摊(删 tmp、关环境),
    异常一路抛出;lists/ 下无 .tmp. 残留(不等 GC 终结生成器,也不欠
    下一轮 Plan.open 的 clear_orphan_tmp)。先放一个新键把临时清单
    真写起来,再抛。"""
    rows = [_row(1), _row(2), _row(3)]
    root = tmp_path / "hr"
    store = RetentionStore(root)
    store.apply_round(S, T_R1, rows, epoch=5)
    _publish_list(root, lambda: iter(rows))

    def boom_feed():
        yield _row(9)                                  # 新键:先把临时清单写起来
        raise RuntimeError("boom")

    plan = _round_plan(root)
    with pytest.raises(RuntimeError, match="boom"):
        store.apply_round(
            S, T_R2,
            plan.filter(boom_feed, stop_requested=lambda: False),
            epoch=6, plan=plan)
    assert plan.tmp_dir is None
    assert _no_tmp_left(root)
