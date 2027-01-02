"""RetentionStore:每轮更新、重建、状态、校验、命令行(H1 用例 2–6、9、11–14、
19–22;任务书 §9;修批 1 用例 23–37)。全用 tmp_path,时间当参数传,不读系统时钟。"""
import gzip
import hashlib
import json
import logging
import os
import shutil
import struct
import time
import tracemalloc
from pathlib import Path
from datetime import datetime, timezone

import psutil
import pytest

from ipdb._hashretention import _store as store_mod
from ipdb._hashretention import _index as index_mod
from ipdb._hashretention._index import _page_counts, open_env_read, open_env_write
from ipdb._hashretention._layout import (
    MAP_SIZE_START,
    fmt_round,
    hash_key,
    index_base,
    read_meta,
    ts_number,
    write_meta,
)
from ipdb._hashretention._raw import raw_line, read_raw, scan_raw
from ipdb._hashretention._store import (
    RetentionError,
    RetentionReader,
    RetentionStore,
    check_rebuilt,
    rebuild_from_raw,
    status,
    verify,
)
from ipdb._sources import _lmdb

T1 = datetime(2026, 12, 11, 4, 10, 0, tzinfo=timezone.utc)
T2 = datetime(2026, 12, 11, 16, 10, 0, tzinfo=timezone.utc)
T3 = datetime(2026, 12, 12, 4, 10, 0, tzinfo=timezone.utc)


def _ev(i, **extra):
    e = {"classification_type": "malware", "verdict": "malicious",
         "malware_name": f"fam{i}", "confidence": 100,
         "first_seen": "2026-10-01 17:39:09"}
    e.update(extra)
    return e


def _k(i):
    return "sha256:" + f"{i:064x}"


def _counts(root):
    base = index_base(root)
    env, sdb, edb = open_env_read(_lmdb.env_dir(base, _lmdb.read_ptr(base)))
    try:
        with env.begin() as txn:                    # lmdb 2.3.0:per-db 统计走 txn.stat
            return txn.stat(sdb)["entries"], txn.stat(edb)["entries"]
    finally:
        env.close()


def _raw_rows(root, source, day="2026-12-11"):
    return read_raw(root / "raw" / source / f"{day}.jsonl.gz").rows


def _page_stats(epoch_dir):
    """(文件页数, 在用页数, 文件字节):#2347 双条件夹具的前提断言用;
    页数两元直接取 _index._page_counts(与被测判据同一份统计,
    review-2350 P1-2:不再手抄第二份)。"""
    env, sdb, edb = open_env_read(epoch_dir)
    try:
        file_pages, used = _page_counts(env, sdb, edb)
        return file_pages, used, os.path.getsize(
            os.path.join(env.path(), "data.mdb"))
    finally:
        env.close()


def _delete_evidence(root, n_del, blob_rows=120):
    """散布局夹具的半步:直接在当前纪元证据表删前 n_del 条(测试台面,
    生产删除走过期;只删证据不碰统计,后续轮不重列这批键就不见它们)。"""
    base = index_base(root)
    epoch_dir = _lmdb.env_dir(base, _lmdb.read_ptr(base))
    env, sdb, edb = open_env_write(epoch_dir, 64 * 1024 * 1024)
    try:
        with env.begin(write=True) as txn:
            before = txn.stat(edb)["entries"]
            for i in range(n_del):
                txn.delete(hash_key(_k(i), 1), db=edb)
            assert txn.stat(edb)["entries"] == before - n_del
    finally:
        env.close()
    return epoch_dir


# ── 用例 2/3/4:首轮新哈希;内容没变只推 last_listed(守所有者 11:07 更正)──

def test_case2_first_round_three_new_hashes(tmp_path):
    root = tmp_path / "hr"
    store = RetentionStore(root)
    rows = [{"k": _k(i), "e": _ev(i)} for i in range(3)]
    rep = store.apply_round("s", T1, rows, epoch=5)            # epoch 当参数传
    assert (rep.new, rep.changed, rep.unchanged, rep.rows) == (3, 0, 0, 3)
    assert rep.raw_lines == 3
    assert len(_raw_rows(root, "s")) == 3                      # 原始文件 3 行
    assert _counts(root) == (3, 3)                             # 统计表 3 条、证据表 3 条
    # 修批 P2-8:epoch 存进 meta 的值做值级断言(原来没有任何断言)
    assert read_meta(root)["sources"]["s"]["epoch"] == 5
    with RetentionReader.open(root) as rd:
        (name, sv, ev) = rd.lookup(_k(1))[0]
    assert name == "s"
    assert sv.last_listed_ts == ts_number(T1)                  # last_listed = 本轮时间
    assert sv.rounds == 1 and sv.row_count == 1


def test_naive_round_at_treated_as_utc(tmp_path, monkeypatch):
    """review-2173 R2-P2-1(即 OCR-2173-2):naive round_at 按 UTC 解释
    (docstring 承诺);直接 astimezone 会按本机时区解释。本用例把本机
    时区拨到 +14,naive 04:10 若被当地解释会落到 12-10,只有按 UTC 才
    落到 12-11。"""
    root = tmp_path / "hr"
    store = RetentionStore(root)
    monkeypatch.setenv("TZ", "Etc/GMT-14")
    time.tzset()
    try:
        rep = store.apply_round("s", datetime(2026, 12, 11, 4, 10, 0),
                                [{"k": _k(1), "e": _ev(1)}], epoch=5)
    finally:
        monkeypatch.undo()          # 恢复原 TZ 环境变量
        time.tzset()                # 让 libc 重新读时区(undo 不会自己做)
    assert (root / "raw" / "s" / "2026-12-11.jsonl.gz").exists()
    assert rep.round_at.date().isoformat() == "2026-12-11"


def test_case3_second_round_unchanged_updates_last_listed(tmp_path):
    root = tmp_path / "hr"
    store = RetentionStore(root)
    rows = [{"k": _k(i), "e": _ev(i)} for i in range(3)]
    store.apply_round("s", T1, rows)
    rep = store.apply_round("s", T2, rows)                     # 内容没变,另一时间
    assert (rep.new, rep.changed, rep.unchanged) == (0, 0, 3)
    assert len(_raw_rows(root, "s")) == 3                      # 原始文件还是 3 行
    with RetentionReader.open(root) as rd:
        sv = rd.lookup(_k(2))[0][1]
    assert sv.rounds == 2
    assert sv.last_listed_ts == ts_number(T2)                  # 变成第二轮的时间


def test_case4_third_round_still_updates_last_listed(tmp_path):
    """漏更新 last_listed 会红(M15):第三轮内容没变,断言等于第三轮时间。"""
    root = tmp_path / "hr"
    store = RetentionStore(root)
    rows = [{"k": _k(1), "e": _ev(1)}]
    store.apply_round("s", T1, rows)
    store.apply_round("s", T2, rows)
    store.apply_round("s", T3, rows)
    with RetentionReader.open(root) as rd:
        sv = rd.lookup(_k(1))[0][1]
    assert sv.last_listed_ts == ts_number(T3)
    assert sv.rounds == 3


def test_case5_changed_content_merges_first_last(tmp_path):
    root = tmp_path / "hr"
    store = RetentionStore(root)
    store.apply_round("s", T1, [{"k": _k(1), "e": _ev(1)}])
    rep = store.apply_round("s", T2, [{"k": _k(1), "e": _ev(1,
        first_seen="2025-01-01 00:00:00", last_seen="2026-12-01 08:00:00")}])
    assert (rep.new, rep.changed) == (0, 1)
    assert len(_raw_rows(root, "s")) == 2                      # 原始文件多一行
    with RetentionReader.open(root) as rd:
        (name, sv, ev) = rd.lookup(_k(1))[0]
    assert ev[0]["last_seen"] == "2026-12-01 08:00:00"         # 证据表换新
    # 首见取更早的、末见取更晚的
    assert sv.first_seen_day == (datetime(2025, 1, 1).date()
                                 - datetime(2020, 1, 1).date()).days
    assert sv.last_seen_day == (datetime(2026, 12, 1).date()
                                - datetime(2020, 1, 1).date()).days


def test_case6_multi_row_group_sorted_list_unchanged_when_shuffled(tmp_path):
    root = tmp_path / "hr"
    store = RetentionStore(root)
    evs = [_ev(1, malware_name=f"fam{i}") for i in range(3)]
    rows = [{"k": _k(1), "e": e} for e in evs]
    rep = store.apply_round("s", T1, rows)
    assert rep.new == 1 and rep.rows == 3
    assert len(_raw_rows(root, "s")) == 3                      # 每个证据行一行
    with RetentionReader.open(root) as rd:
        (name, sv, ev_list) = rd.lookup(_k(1))[0]
    assert sv.row_count == 3
    assert isinstance(ev_list, list) and len(ev_list) == 3
    # 证据表的值是按每行标准 JSON 排好序的列表
    from ipdb._hashretention._layout import canonical_json
    assert canonical_json(ev_list) == canonical_json(sorted(evs, key=canonical_json))
    # 行序打乱后内容算「没变」:原始文件不再追加
    rep2 = store.apply_round("s", T2, [{"k": _k(1), "e": e} for e in reversed(evs)])
    assert rep2.unchanged == 1 and rep2.raw_lines == 0
    assert len(_raw_rows(root, "s")) == 3


def test_case9_two_sources_same_hash_adjacent_ids(tmp_path):
    root = tmp_path / "hr"
    store = RetentionStore(root)
    # 源名故意让字母序 ≠ 分配序(zoo 先建 = 编号 1):M18「按名字重排编号」要红在这
    store.apply_round("zoo", T1, [{"k": _k(1), "e": _ev(1)}])
    store.apply_round("ant", T1, [{"k": _k(1), "e": _ev(1, malware_name="famB")}])
    with RetentionReader.open(root) as rd:
        hits = rd.lookup(_k(1))                                # 一次前缀扫描取全
    assert [h[0] for h in hits] == ["zoo", "ant"]
    # 修批 P2-8:round_at 存进 meta 的值做值级断言(原来是 is not None)
    assert read_meta(root)["sources"]["zoo"]["round_at"] == fmt_round(T1)
    assert json.loads((root / "sources.json").read_text())["ids"] == \
        {"zoo": 1, "ant": 2}


# ── 用例 11/12:从原始文件重建 ──

def _dump(root):
    base = index_base(root)
    env, sdb, edb = open_env_read(_lmdb.env_dir(base, _lmdb.read_ptr(base)))
    out = {}
    try:
        with env.begin() as txn:
            for key, _ in txn.cursor(db=sdb):
                out[key] = (txn.get(key, db=sdb), txn.get(key, db=edb))
    finally:
        env.close()
    return out

def _seed_three_rounds(root):
    store = RetentionStore(root)
    store.apply_round("s", T1, [{"k": _k(1), "e": _ev(1)},
                                {"k": _k(2), "e": _ev(2)}])
    store.apply_round("s", T2, [{"k": _k(1), "e": _ev(1)},       # 内容没变
                                {"k": _k(2), "e": _ev(2)}])
    store.apply_round("s", T3, [{"k": _k(1), "e": _ev(1, last_seen="2026-12-01 08:00:00")},
                                {"k": _k(2), "e": _ev(2)}])


def test_case11_rebuild_from_raw_matches(tmp_path):
    root = tmp_path / "hr"
    _seed_three_rounds(root)
    before = _dump(root)
    before_meta = read_meta(root)
    lines = rebuild_from_raw(root)
    assert any("rebuild ok" in ln for ln in lines)
    after = _dump(root)
    base = index_base(root)
    assert read_meta(root)["rebuilt"] is True
    ptr = _lmdb.read_ptr(base)
    dirs = sorted(int(p.name.split(".")[-1]) for p in base.parent.iterdir()
                  if p.is_dir() and p.name.startswith(base.name + "."))
    assert dirs == [ptr]                                       # 旧纪元目录删掉
    assert set(after) == set(before)                           # 统计表条数、键相同
    for key in before:
        old_sv = store_mod.decode_stats(before[key][0])
        new_sv = store_mod.decode_stats(after[key][0])
        assert after[key][1] == before[key][1]                 # 证据内容逐条相同
        assert new_sv.first_seen_day == old_sv.first_seen_day  # 首见相同
        assert new_sv.last_seen_day == old_sv.last_seen_day    # 末见相同
        # 轮数和 last_listed 不晚于原值(下界:原始文件没有「内容没变」的轮)
        assert new_sv.rounds <= old_sv.rounds
        assert new_sv.last_listed_ts <= old_sv.last_listed_ts
    # 修批 P2-8:值级断言(原来是 is not None);三段种子的最后一轮是 T3
    assert before_meta["sources"]["s"]["round_at"] == fmt_round(T3)


def test_case12_rebuild_check_failure_keeps_ptr(tmp_path):
    check_rebuilt_unit()
    root = tmp_path / "hr"
    _seed_three_rounds(root)
    base = index_base(root)
    ptr_before = _lmdb.read_ptr(base)
    dirs_before = sorted(p.name for p in base.parent.iterdir()
                         if p.is_dir() and p.name.startswith(base.name + "."))
    # monkeypatch 公开名(不带下划线,补丁计数闸不管):核对强制回假
    with pytest.MonkeyPatch.context() as mp:
        mp.setattr(store_mod, "check_rebuilt", lambda a, b: False)
        with pytest.raises(RetentionError):
            rebuild_from_raw(root)
    assert _lmdb.read_ptr(base) == ptr_before                  # .ptr 没动
    dirs_after = sorted(p.name for p in base.parent.iterdir()
                        if p.is_dir() and p.name.startswith(base.name + "."))
    assert dirs_after == dirs_before                           # 新纪元删掉、旧纪元还在
    assert list(base.parent.glob("*.rebuild.*")) == []
    # 真实不一致:原始文件里一行 k 不是哈希 → 回放跳过,核对报「原始行 N、索引 N−1」
    w_root = tmp_path / "hr2"
    _seed_three_rounds(w_root)
    w_base = index_base(w_root)
    w_ptr = _lmdb.read_ptr(w_base)
    f = w_root / "raw" / "s" / "2026-12-12.jsonl.gz"
    with open(f, "ab") as g:
        g.write(gzip.compress(raw_line("example.com", _ev(9), "2026-12-12T04:10:00Z")))
    with pytest.raises(RetentionError) as ei:
        rebuild_from_raw(w_root)
    assert "raw pairs=" in str(ei.value) and "pointer not switched" in str(ei.value)
    assert _lmdb.read_ptr(w_base) == w_ptr                     # 不切指针
    assert list(w_base.parent.glob("*.rebuild.*")) == []


def check_rebuilt_unit():
    assert check_rebuilt(3, 3) is True
    assert check_rebuilt(3, 4) is False


def test_case13_verify_flags_tail_then_next_round_truncates(tmp_path):
    root = tmp_path / "hr"
    store = RetentionStore(root)
    store.apply_round("s", T1, [{"k": _k(1), "e": _ev(1)},
                                {"k": _k(2), "e": _ev(2)}])
    f = root / "raw" / "s" / "2026-12-11.jsonl.gz"
    # 修批 P2-5 口径:尾段要能当「进程被杀留下的合法前缀」才许自动截——这里
    # 追加一个真成员的前 40 字节(gzip 头 + 半截 deflate;旧写法的垃圾字节
    # 是真损坏,新口径下会在 test_case30 里走「不截、抛错」那条路)
    tail = gzip.compress(raw_line(_k(3), _ev(3), "2026-12-11T16:00:00Z"))[:40]
    with open(f, "ab") as g:
        g.write(tail)
    code, lines = verify(root)
    assert code == 1
    assert any("tail" in ln for ln in lines)                   # 写明半段
    # 再跑一轮:半段被截掉、新成员能读、旧行一个不少
    rep = store.apply_round("s", T2, [{"k": _k(1), "e": _ev(1, last_seen="2026-12-11T16:00:00Z")}])
    assert rep.truncated_tail_bytes == 40
    rows = _raw_rows(root, "s")
    assert len(rows) == 3                                      # 旧行 2 + 新行 1
    assert [r["k"] for r in rows[:2]] == [_k(1), _k(2)]
    code, _lines = verify(root)
    assert code == 0


def test_case14_unknown_version_unavailable_no_writes(tmp_path):
    root = tmp_path / "hr"
    _seed_three_rounds(root)
    data_mdb = _lmdb.env_dir(index_base(root), _lmdb.read_ptr(index_base(root))) / "data.mdb"
    before = hashlib.sha256(data_mdb.read_bytes()).hexdigest()
    meta = read_meta(root)
    meta["format"] = 99
    write_meta(root, meta)
    with pytest.raises(store_mod.RetentionUnavailable):
        RetentionReader.open(root)
    code, lines = status(root)
    assert code == 2
    assert any("format" in ln for ln in lines)
    assert hashlib.sha256(data_mdb.read_bytes()).hexdigest() == before  # 一字节没改


# ── 用例 19/20/21:内存、半路崩、跳过 ──

def test_case19a_first_round_seen_set_under_32mb(tmp_path):
    """P2-9(修批 3,拆 1/2):首轮量 _seen ——9 万行,阈值 32 MiB。
    实测口径(P2-9 修批 3):15 万行实测峰值 21.5 MiB,32 MiB 只剩 1.49 倍
    余量,不满足「≥2 倍」——降到 9 万行(10 万行实测 16.2 MiB 只有 1.98 倍,9 万 ≈14.6 MiB → 2.2 倍;旧
    case19 的 64 MiB / 1.5 倍余量在别的 Python 版本上会抖)。整理阈值调大:
    本用例量的是「一轮处理」的内存,别把缺省阈值的整理混进来。"""
    root = tmp_path / "hr"
    store = RetentionStore(root, compaction_min_bytes=1 << 40)

    def gen(n, start=0):
        for i in range(start, start + n):
            yield {"k": _k(i), "e": _ev(i)}

    tracemalloc.start()
    base0 = tracemalloc.get_traced_memory()[0]
    rep = store.apply_round("s", T1, gen(90_000))             # 生成器,不落列表
    peak = tracemalloc.get_traced_memory()[1]
    tracemalloc.stop()
    assert rep.rows == 90_000 and rep.new == 90_000
    growth = peak - base0
    print(f"case19a: peak-base={growth/1048576:.1f} MiB, elapsed={rep.elapsed_s:.1f}s")
    assert growth < 32 * 1024 * 1024
    assert _counts(root) == (90_000, 90_000)


def test_case19b_second_round_streaming_scan_under_32mb(tmp_path):
    """P2-9(修批 3,拆 2/2):第二轮(当天原始文件已 9 万行)开头的
    「找没写完的末段 + 数行」要一遍流式扫描(scan_raw:不 json.loads、
    不攒行;整文件解两遍的旧写法在这体量上峰值 50–85 MB → 红;阈值
    32 MiB,余量 ≥2 倍)。"""
    root = tmp_path / "hr"
    store = RetentionStore(root, compaction_min_bytes=1 << 40)

    def gen(n, start=0):
        for i in range(start, start + n):
            yield {"k": _k(i), "e": _ev(i)}

    store.apply_round("s", T1, gen(90_000))                   # 造大文件(不量)
    tracemalloc.start()
    base0 = tracemalloc.get_traced_memory()[0]
    rep2 = store.apply_round("s", T2, gen(1000, start=90_000))
    peak = tracemalloc.get_traced_memory()[1]
    tracemalloc.stop()
    assert rep2.rows == 1000 and rep2.new == 1000
    growth2 = peak - base0
    print(f"case19b: peak-base={growth2/1048576:.1f} MiB, elapsed={rep2.elapsed_s:.1f}s")
    assert growth2 < 32 * 1024 * 1024
    assert scan_raw(root / "raw" / "s" / "2026-12-11.jsonl.gz").lines == 91_000


def test_case20_crash_midway_raw_persists_next_round_works(tmp_path):
    root = tmp_path / "hr"
    store = RetentionStore(root)
    store.apply_round("s", T1, [{"k": _k(1), "e": _ev(1)}])

    def gen():
        yield {"k": _k(2), "e": _ev(2)}
        yield {"k": _k(3), "e": _ev(3)}
        raise RuntimeError("boom")                             # 第 2 组之后崩

    with pytest.raises(RuntimeError):
        store.apply_round("s", T2, gen())
    # 锁已放:再拿锁立即成功
    from ipdb._hashretention._index import exclusive
    with exclusive(root, wait_s=1.0):
        pass
    # 下一轮照常
    store.apply_round("s", T3, [{"k": _k(2), "e": _ev(2)}, {"k": _k(3), "e": _ev(3)}])
    # 原始文件已落盘的行都在(同一日期文件:T1 的 k1 + T2 崩溃前已落的 k2;
    # k3 那组还没被取到组就撞上异常,所以不在——原始行(2)多于索引里的本轮(0))
    rows_t2 = read_raw(root / "raw" / "s" / "2026-12-11.jsonl.gz").rows
    assert [r["k"] for r in rows_t2] == [_k(1), _k(2)]
    with RetentionReader.open(root) as rd:
        assert len(rd.lookup(_k(2))) == 1 and len(rd.lookup(_k(3))) == 1


def test_case20b_batch_boundary_raw_flushes_before_index_commit(tmp_path, monkeypatch):
    """批界顺序:原始文件先 flush、索引后提交。flush 中途崩 → 本批事务未提交,
    索引里没有这些哈希(M20 把顺序反过来时提交已发生,lookup 非空 → 红)。"""
    real_writer = store_mod.RawWriter
    state = {"n": 0}

    class BoomWriter(real_writer):
        def flush(self):
            state["n"] += 1
            if state["n"] == 1:
                raise RuntimeError("flush boom")
            super().flush()

    monkeypatch.setattr(store_mod, "RawWriter", BoomWriter)   # 公开名,不进补丁闸
    root = tmp_path / "hr"
    store = RetentionStore(root, batch_rows=1)

    def gen():
        yield {"k": _k(1), "e": _ev(1)}                        # 第 1 组触发批界 flush → 崩

    with pytest.raises(RuntimeError):
        store.apply_round("s", T1, gen())
    # 索引里没有本批(事务未提交)
    with RetentionReader.open(root) as rd:
        assert rd.lookup(_k(1)) == []
    # 原始文件崩前写的行都在(except 收尾 close 落盘)
    rows = read_raw(root / "raw" / "s" / "2026-12-11.jsonl.gz").rows
    assert [r["k"] for r in rows] == [_k(1)]


def test_case21_skipped_rows_counted(tmp_path):
    root = tmp_path / "hr"
    store = RetentionStore(root)
    rows = [
        {"k": "example.com", "e": _ev(1)},                     # 域名 → 跳过
        {"k": _k(1), "e": "not-a-dict"},                       # e 非字典 → 跳过
        {"k": _k(1), "e": _ev(1)},                             # 有效
    ]
    rep = store.apply_round("s", T1, rows)
    assert rep.skipped == 2 and rep.rows == 1 and rep.new == 1
    assert len(_raw_rows(root, "s")) == 1
    with RetentionReader.open(root) as rd:
        assert len(rd.lookup(_k(1))) == 1
        assert rd.lookup("example.com") == []


# ── 用例 22:命令行 ──

def test_case22_cli_exit_codes(tmp_path, capsys):
    from ipdb._hashretention.__main__ import main
    root = str(tmp_path / "hr")
    # 空目录:status / verify / rebuild 都不可用 = 2
    assert main(["--root", root, "status"]) == 2
    assert main(["--root", root, "verify"]) == 2
    assert main(["--root", root, "rebuild", "--from", "raw"]) == 2
    # 建数据后:status 0、verify 0、rebuild(dry-run 与真跑)0
    RetentionStore(root).apply_round("s", T1, [{"k": _k(1), "e": _ev(1)}])
    assert main(["--root", root, "status"]) == 0
    assert main(["--root", root, "verify"]) == 0
    assert main(["--root", root, "rebuild", "--from", "raw", "--dry-run"]) == 0
    assert main(["--root", root, "rebuild", "--from", "raw"]) == 0
    assert main(["--root", root, "status"]) == 0
    # 失败登记(_lag.json)在 → status 退出 1 并列出内容
    (tmp_path / "hr" / "_lag.json").write_text('{"s": "boom"}', encoding="utf-8")
    assert main(["--root", root, "status"]) == 1
    assert "boom" in capsys.readouterr().out
    # 用法错:argparse 退出 2
    with pytest.raises(SystemExit) as ei:
        main(["--root", root, "rebuild"])
    assert ei.value.code == 2


# ── 修批 1(评审 P1/P2):23 硬杀批界后、24 verify 行序、25–27 读者跟纪元、
#    28 verify 接 struct.error、29–30 尾段边角、31–35 重建、36–37 崩溃矩阵 ──

def _switch_ptr_to_fresh_epoch(root):
    """把指针切到空的新纪元(绕开 compact/apply_round:它们内部要再开当前
    纪元目录的读环境,与进程内已开的读者句柄相撞——_store 模块注释里 P2-3
    记的跨票约束)。返回新纪元号。"""
    base = index_base(root)
    epoch = _lmdb.next_epoch(base)
    _lmdb.env_dir(base, epoch).mkdir(parents=True)
    ptr = _lmdb.ptr_path(base)
    _lmdb._write_staged(ptr, str(epoch))
    return epoch


def _corrupt_stats_value(root, k):
    """把统计表里 k 的值写坏成 3 字节(decode_stats 的 17 字节结构解不开)。"""
    epoch_dir = _lmdb.env_dir(index_base(root), _lmdb.read_ptr(index_base(root)))
    import lmdb
    env = lmdb.open(str(epoch_dir), subdir=True, max_dbs=2, map_size=MAP_SIZE_START)
    sdb = env.open_db(b"stats")
    try:
        with env.begin(write=True) as txn:
            txn.put(hash_key(k, 1), b"\x00\x01\x02", db=sdb)
    finally:
        env.close()


def test_case23_hard_kill_after_batch_commit_next_round_keeps_committed_raw(tmp_path, monkeypatch):
    """P1-1:硬杀落在第一个批界提交之后(成员还没收尾)。flush 结束当前成员后,
    「没结尾的尾段」恰好是还没提交的那一批——下一轮同一天只截它,已提交批次的
    原始行必须在、统计值不变、verify 全过。flush 改回不结束成员(M-P1-1)→ 红。"""
    real_writer = store_mod.RawWriter

    class Killed(real_writer):
        def close(self):
            raise RuntimeError("simulated SIGKILL")

    monkeypatch.setattr(store_mod, "RawWriter", Killed)        # 公开名,不进补丁闸
    root = tmp_path / "hr"
    store = RetentionStore(root, batch_rows=1)

    def gen():
        yield {"k": _k(1), "e": _ev(1)}          # 第 1 组完整走完 → 批界:flush(结束成员)+ 提交
        yield {"k": _k(2), "e": _ev(2)}          # 第 2 组的行被取走(还没落任何东西)
        raise RuntimeError("kill")               # 硬杀:第 1 批已提交、第 2 组未处理

    with pytest.raises(RuntimeError):
        store.apply_round("s", T1, gen())
    monkeypatch.undo()
    f = root / "raw" / "s" / "2026-12-11.jsonl.gz"
    rows = read_raw(f).rows
    assert [r["k"] for r in rows] == [_k(1)]                   # 已提交批次的原始行还在
    store.apply_round("s", T2, [{"k": _k(2), "e": _ev(2)}])    # 第二轮:另一个哈希
    rows = read_raw(f).rows
    assert [r["k"] for r in rows] == [_k(1), _k(2)]
    with RetentionReader.open(root) as rd:
        sv = rd.lookup(_k(1))[0][1]
        assert sv.rounds == 1 and sv.row_count == 1            # 统计值没变
        assert len(rd.lookup(_k(2))) == 1
    code, lines = verify(root)
    assert code == 0, lines


def test_case24_verify_multi_row_group_reversed_order_ok(tmp_path):
    """P1-2:证据表存的是排序后的组、原始文件按来序写——逆序输入的健康数据
    verify 必须全过(比较去掉 sorted,M-P1-2 → 本条红)。"""
    root = tmp_path / "hr"
    store = RetentionStore(root)
    evs = [_ev(1, malware_name="famB"), _ev(1, malware_name="famA")]   # 来序 ≠ 排序序
    store.apply_round("s", T1, [{"k": _k(1), "e": e} for e in evs])
    code, lines = verify(root)
    assert code == 0, lines


def test_case25_reader_follows_ptr_switch(tmp_path):
    """P2-2:读者打开后指针被切(压缩整理/重建),下一次查询读到新纪元的行
    (照 _strkeys.read_rows 的跟指针写法;不跟时查的是被换掉的旧纪元 → 红)。"""
    root = tmp_path / "hr"
    store = RetentionStore(root)
    store.apply_round("s", T1, [{"k": _k(1), "e": _ev(1)}])
    with RetentionReader.open(root) as rd:
        assert len(rd.lookup(_k(1))) == 1
        _switch_ptr_to_fresh_epoch(root)
        store.apply_round("s", T2, [{"k": _k(2), "e": _ev(2)}])   # 落在新纪元
        hits = rd.lookup(_k(2))
        assert len(hits) == 1 and hits[0][0] == "s"


def test_case26_reader_sees_new_source_without_reopen(tmp_path):
    """P2-2:sources.json 不快照——读者打开后新源首次归档,下一次查询读得到
    它的行(旧行为:编号不在打开时的快照里被 continue 跳掉 → 红)。"""
    root = tmp_path / "hr"
    store = RetentionStore(root)
    store.apply_round("s", T1, [{"k": _k(1), "e": _ev(1)}])
    with RetentionReader.open(root) as rd:
        _switch_ptr_to_fresh_epoch(root)
        store.apply_round("bee", T2, [{"k": _k(2), "e": _ev(2, malware_name="bee")}])
        hits = rd.lookup(_k(2))
        assert [h[0] for h in hits] == ["bee"]
        assert hits[0][2][0]["malware_name"] == "bee"
        # sources() 也反映新的 meta(meta 每次调用重读,不缓存)
        assert set(rd.sources()) == {"s", "bee"}


def test_case27_reader_corrupt_stats_raises_retention_error(tmp_path):
    """P2-2:统计值字节坏了解不出(struct.error)→ 转 RetentionError(带
    __cause__),不让 struct.error 裸冒进 H3 的查询路径(M-P2-2 去掉转换 → 红)。"""
    root = tmp_path / "hr"
    store = RetentionStore(root)
    store.apply_round("s", T1, [{"k": _k(1), "e": _ev(1)}])
    _corrupt_stats_value(root, _k(1))
    with RetentionReader.open(root) as rd:
        with pytest.raises(store_mod.RetentionError) as ei:
            rd.lookup(_k(1))
        assert isinstance(ei.value.__cause__, struct.error)


def test_case28_verify_survives_corrupt_stats_value(tmp_path):
    """P2-9:verify 同时接 struct.error(17 字节值坏了是 struct.error 不是
    ValueError)——报「undecodable」退出 1,不裸崩。"""
    root = tmp_path / "hr"
    store = RetentionStore(root)
    store.apply_round("s", T1, [{"k": _k(1), "e": _ev(1)}])
    _corrupt_stats_value(root, _k(1))
    code, lines = verify(root)
    assert code == 1
    assert any("undecodable" in ln for ln in lines)


def test_case29_prior_day_tail_truncated_by_next_round(tmp_path):
    """P2-5(崩溃矩阵①''):跨日半段——前一天文件带尾段,只查当天会把它永远
    留着(verify 长期假红);本轮之后必须 verify == 0。P1-1 成立后尾段只含
    没提交的行,截掉不丢证据。"""
    root = tmp_path / "hr"
    store = RetentionStore(root)
    t_prev = datetime(2026, 12, 10, 20, 0, 0, tzinfo=timezone.utc)
    store.apply_round("s", t_prev, [{"k": _k(1), "e": _ev(1)}])
    f_prev = root / "raw" / "s" / "2026-12-10.jsonl.gz"
    with open(f_prev, "ab") as g:
        g.write(gzip.compress(raw_line(_k(3), _ev(3), "2026-12-10T20:00:00Z"))[:12])
    rep = store.apply_round("s", T1, [{"k": _k(2), "e": _ev(2)}])
    assert rep.truncated_tail_bytes == 12
    code, lines = verify(root)
    assert code == 0, lines


def test_case30_mid_member_corruption_raises_and_keeps_bytes(tmp_path):
    """P2-5:zlib.error(文件中间真损坏)不截——截了会连带删掉后面的好成员;
    抛 RetentionError(消息带文件名与成员序号),文件一个字节不动。
    损坏造法:把第一个成员的压缩方法字节(CM,第 3 字节)翻成非法值
    (8|0x20=40),zlib 稳定报「unknown compression method」(备注 3 修批 3:
    docstring 旧写法误作 gzip 头 FLG 保留位;deflate 体翻字节不保证出错,
    可能仍在合法前缀内)。"""
    root = tmp_path / "hr"
    store = RetentionStore(root)
    store.apply_round("s", T1, [{"k": _k(1), "e": _ev(1)}])
    f = root / "raw" / "s" / "2026-12-11.jsonl.gz"
    data = bytearray(f.read_bytes())
    data[2] |= 0x20                               # 成员头第 2 字节(压缩方法字节
                                                  # CM,不是 FLG)翻坏(8|0x20=40
                                                  # 非法,zlib 必报错)
    f.write_bytes(bytes(data))
    before = f.read_bytes()
    with pytest.raises(store_mod.RetentionError) as ei:
        store.apply_round("s", T2, [{"k": _k(2), "e": _ev(2)}])
    assert "2026-12-11.jsonl.gz" in str(ei.value)
    assert "member" in str(ei.value)
    assert f.read_bytes() == before               # 一个字节没动


def test_case31_rebuild_rejects_raw_dir_not_in_sources(tmp_path):
    """P2-7①:原始目录不在 sources.json → 抛 RetentionError(列出目录名),
    不切指针(旧行为:跳过该目录、核对照过、指针照切、退出 0 → 红)。"""
    root = tmp_path / "hr"
    _seed_three_rounds(root)
    (root / "raw" / "ghost").mkdir()
    base = index_base(root)
    ptr_before = _lmdb.read_ptr(base)
    with pytest.raises(RetentionError) as ei:
        rebuild_from_raw(root)
    assert "ghost" in str(ei.value)
    assert _lmdb.read_ptr(base) == ptr_before
    assert list(base.parent.glob("*.rebuild.*")) == []


def test_case32_rebuild_dry_run_does_not_write_meta(tmp_path):
    """P2-7②:dry-run 回放撞 MapFull 翻倍也不写 meta(_Writer
    persist_meta=False;旧行为把翻倍写回 meta → 红)。"""
    root = tmp_path / "hr"
    store = RetentionStore(root)
    big = [{"k": _k(i), "e": _ev(i, blob="x" * 2000)} for i in range(200)]
    store.apply_round("s", T1, iter(big))
    meta = read_meta(root)
    meta["map_size"] = 64 * 1024                  # 故意给小的回放映射:必撞 MapFull
    write_meta(root, meta)
    rebuild_from_raw(root, dry_run=True)
    assert read_meta(root)["map_size"] == 64 * 1024   # 没被翻倍值覆写


def test_case33_rebuild_cleans_stale_replay_dirs(tmp_path):
    """P2-7③:别的 pid 留下的 index.lmdb.rebuild.* 也在重建开始时删掉
    (cleanup_stale 只认数字尾段;旧行为永远没人清 → 红)。"""
    root = tmp_path / "hr"
    _seed_three_rounds(root)
    base = index_base(root)
    stale = base.parent / (base.name + ".rebuild.999")
    stale.mkdir()
    lines = rebuild_from_raw(root)
    assert any("cleaned stale rebuild dirs" in ln for ln in lines)
    assert list(base.parent.glob("*.rebuild.*")) == []


def test_case34_rebuild_unreadable_meta_uses_defaults(tmp_path):
    """P2-7④:meta 读不出来 → 用缺省值重建,不拒绝(WARNING 留痕;旧行为
    直接 RetentionUnavailable → 红)。重建后写回好 meta。"""
    root = tmp_path / "hr"
    _seed_three_rounds(root)
    (root / "index.lmdb.meta").write_text("not json", encoding="utf-8")
    lines = rebuild_from_raw(root)
    assert any("rebuild ok" in ln for ln in lines)
    assert read_meta(root)["rebuilt"] is True
    code, _lines = verify(root)
    assert code == 0


def test_case35_rebuild_reports_old_to_new_counts(tmp_path):
    """P2-7⑤:输出加「旧索引条数 → 新索引条数」(每源 + 合计;掉条看得出)。"""
    root = tmp_path / "hr"
    _seed_three_rounds(root)
    RetentionStore(root).apply_round("bee", T1, [{"k": _k(9), "e": _ev(9, malware_name="bee")}])
    lines = rebuild_from_raw(root)
    assert "entries s: 2 -> 2" in lines
    assert "entries bee: 1 -> 1" in lines
    assert "entries total: 3 -> 3" in lines


def test_case36_count_stale_self_heals_next_round(tmp_path):
    """崩溃矩阵③:meta 已写、.count 没重写(崩在两者之间)——verify 报条数
    不符退出 1,下一轮末尾重写 .count 自愈。"""
    root = tmp_path / "hr"
    store = RetentionStore(root)
    store.apply_round("s", T1, [{"k": _k(1), "e": _ev(1)}])
    _lmdb.count_path(index_base(root)).write_text("999")
    assert verify(root)[0] == 1
    store.apply_round("s", T2, [{"k": _k(1), "e": _ev(1)}])    # 内容没变的一轮
    code, _lines = verify(root)
    assert code == 0


def _rehearsal_check_envs(data_dir):
    """跑 scripts/backup_rehearsal.py 的 check_envs(月轮 rehearsal 同口径;
    #1930 证红/证绿都走这条真断言,不重写一个假的对账)。"""
    import sys
    script_dir = Path(store_mod.__file__).resolve().parents[3] / "scripts"
    sys_path = list(sys.path)
    sys.path.insert(0, str(script_dir))
    try:
        import backup_rehearsal as br
    finally:
        sys.path[:] = sys_path
    return br.check_envs(data_dir)


def test_case38_stale_count_sidecar_selfheals_at_locked_entry(tmp_path, caplog):
    """#1930:.count 旁证滞后(崩溃窗:提交后、补写旁证前进程被杀)——
    手工把 .count 改小后月轮 rehearsal 的 check_envs 断言红;下一次
    apply_round 持锁入口按 stats 实数自愈、rehearsal 绿、恰一行 WARNING
    (带 prev/actual)。断言不放宽,红→绿全走真 rehearsal 口径。"""
    import logging
    # rehearsal 认留档族是双判据:base 名 index.lmdb + 目录名 hash-retention
    root = tmp_path / "hash-retention"
    store = RetentionStore(root)
    store.apply_round("s", T1, [{"k": _k(1), "e": _ev(1)}])
    cp = _lmdb.count_path(index_base(root))
    real = int(cp.read_text().strip())
    cp.write_text(str(real - 1))               # 模拟崩溃窗留下的旧旁证
    _opened, fails = _rehearsal_check_envs(tmp_path)
    assert any("≠ env entries" in f for f in fails)
    with caplog.at_level(logging.WARNING, logger="ipdb._hashretention._store"):
        store.apply_round("s", T2, [{"k": _k(1), "e": _ev(1)}])    # 内容没变的一轮
    warns = [r for r in caplog.records
             if r.levelno == logging.WARNING and "reconciled" in r.getMessage()]
    assert len(warns) == 1
    assert f"prev={real - 1}, actual={real}" in warns[0].getMessage()
    assert str(cp) in warns[0].getMessage()          # P2-5(评审 #1938):带路径
    _opened2, fails2 = _rehearsal_check_envs(tmp_path)
    assert fails2 == []


def test_case39_readonly_paths_do_not_heal_count_sidecar(tmp_path, caplog):
    """#1930:自愈只在持锁入口(apply_round)发生;只读路径(status / verify /
    RetentionReader / rehearsal 的 check_envs)发现旁证旧也不写盘——.count
    保持旧字节,零 WARNING;rehearsal 照旧报红。"""
    import logging
    # rehearsal 认留档族是双判据:base 名 index.lmdb + 目录名 hash-retention
    root = tmp_path / "hash-retention"
    store = RetentionStore(root)
    store.apply_round("s", T1, [{"k": _k(1), "e": _ev(1)}])
    cp = _lmdb.count_path(index_base(root))
    cp.write_text("999")
    stale = cp.read_bytes()
    with caplog.at_level(logging.WARNING, logger="ipdb._hashretention._store"):
        _opened, fails = _rehearsal_check_envs(tmp_path)   # P2-4(评审 #1938)
        assert any("≠ env entries" in f for f in fails)    # rehearsal 照旧报红
        assert status(root)[0] == 1            # 条数对不上照旧报红
        assert verify(root)[0] == 1
        with RetentionReader(root) as reader:
            assert reader.lookup(_k(1)) != []
    assert cp.read_bytes() == stale
    assert caplog.records == []


@pytest.mark.parametrize("mode", [
    "sidecar-missing", "sidecar-unparseable", "ptr-missing", "epoch-lib-missing",
])
def test_case42_reconcile_exits_without_guessing(tmp_path, caplog, mode):
    """P2-1(评审 #1938):_reconcile_count_sidecar 四种「原样退出不猜」各造
    一次——apply_round 正常返回、零 WARNING;.count 不被对账猜写(轮末本就
    按实数重写,可解析旁证之外的状态落在轮末实数上,与 #1031 既有行为一致)。"""
    import logging
    root = tmp_path / "hr"
    store = RetentionStore(root)
    store.apply_round("s", T1, [{"k": _k(1), "e": _ev(1)}])
    base = index_base(root)
    cp = _lmdb.count_path(base)
    assert cp.read_bytes() == b"1"
    if mode == "sidecar-missing":
        cp.unlink()
    elif mode == "sidecar-unparseable":
        cp.write_text("garbage", encoding="utf-8")
    elif mode == "ptr-missing":
        _lmdb.ptr_path(base).unlink()
    else:   # epoch-lib-missing:崩溃窗「目录在、库文件或 stats 子库还没落」
        epoch_no = _lmdb.next_epoch(base)
        _lmdb.env_dir(base, epoch_no).mkdir(parents=True)
        _lmdb.ptr_path(base).write_text(str(epoch_no), encoding="utf-8")
    with caplog.at_level(logging.WARNING, logger="ipdb._hashretention._store"):
        store.apply_round("s", T2, [{"k": _k(1), "e": _ev(1)}])    # 内容没变的一轮
    assert [r for r in caplog.records
            if "reconciled" in r.getMessage()] == []
    assert cp.read_bytes() == b"1"    # 轮末实数,对账没猜


def test_case37_compaction_mismatch_keeps_ptr(tmp_path):
    """崩溃矩阵⑤:整理中途两表条数对不上 → 不切指针(RetentionError),
    指针留在旧纪元。手工换入 spy(私名补丁进 check_patch_baseline 闸,
    只降不升,这里用赋值 + try/finally 还原)。"""
    import ipdb._hashretention._index as index_mod
    root = tmp_path / "hr"
    _seed_three_rounds(root)
    base = index_base(root)
    ptr_before = _lmdb.read_ptr(base)
    real_put = index_mod._put_batch
    seen = {"n": 0}

    def drop_one(env, db, batch):
        seen["n"] += 1
        if seen["n"] == 2:                 # 第二个拷的表丢一条 → 两表核对不过
            batch = batch[:-1]
        return real_put(env, db, batch)

    index_mod._put_batch = drop_one
    try:
        with pytest.raises(store_mod.RetentionError,
                           match="count mismatch"):
            with index_mod.exclusive(root, wait_s=5.0):
                index_mod.compact(root, map_size=64 * 1024 * 1024)
    finally:
        index_mod._put_batch = real_put
    assert _lmdb.read_ptr(base) == ptr_before


# ── 修批 2(P0/P1/应改;评审报告 review-report-H1-fix1.md)──

def test_case38_scan_counts_lines_across_compressed_chunks(tmp_path):
    """P0:当天文件压缩后 > 1 MiB(scan 按 1 MiB 压缩块读)——成员跨块时,
    scan_raw 的行数要把每次 decompress 输出的换行累起来,不能只在 eof 那次
    数 out(旧行为漏数前面块,lines < rows → 本轮 writer 起始行号偏小、新行
    raw_line 错位、第二轮 verify 假红)。M(修批 2 ①去掉累加)→ 红。"""
    root = tmp_path / "hr"
    store = RetentionStore(root)

    def gen(n):
        for i in range(n):
            blob = "".join(hashlib.sha256(f"{i}:{j}".encode()).hexdigest()
                           for j in range(20))       # 高熵,压缩后仍 > 1 MiB
            yield {"k": _k(i), "e": _ev(i, blob=blob)}

    store.apply_round("s", T1, gen(2500))
    f = root / "raw" / "s" / "2026-12-11.jsonl.gz"
    assert f.stat().st_size > (1 << 20)               # 前提:确实跨压缩块
    assert scan_raw(f).lines == len(read_raw(f).rows) == 2500
    rep2 = store.apply_round("s", T2, [{"k": _k(9999), "e": _ev(9999)}])
    assert rep2.rows == 1 and rep2.new == 1
    rows = read_raw(f).rows
    assert len(rows) == 2501 and rows[2500]["k"] == _k(9999)
    code, lines = verify(root)
    assert code == 0, lines                           # 新行 raw_line == 2500(第一轮行数)


def test_case39_reader_failed_refresh_raises_unavailable(tmp_path):
    """P2-3(修批 3):指针被切到空纪元目录、追不上两次 → lookup 抛
    RetentionUnavailable(旧口径回 [] 与「查无此键」同形,M 改回回 [] → 红);
    with 退出不得 AttributeError(旧 close 直接 self._env.close(),_env 已
    是 None,盖掉真正的异常类型)。"""
    root = tmp_path / "hr"
    store = RetentionStore(root)
    store.apply_round("s", T1, [{"k": _k(1), "e": _ev(1)}])
    with RetentionReader.open(root) as rd:
        _switch_ptr_to_fresh_epoch(root)              # 切到空的新纪元目录
        with pytest.raises(store_mod.RetentionUnavailable):
            rd.lookup(_k(1))
    # 退出已过 __exit__ / close():没抛 AttributeError 即绿


def test_case40_rebuild_survives_missing_current_epoch_dir(tmp_path):
    """P1:「索引读不出」正是要重建的场景(status/verify 都认的状态)——
    当前纪元目录没了(指针留着)时,_stats_counts_by_source 的 lmdb.Error
    要接住回 {},重建照常成功、核对过、退出 0(修批 1 带进来的回归;
    M 修批 2 ③去掉 except → 红)。"""
    root = tmp_path / "hr"
    _seed_three_rounds(root)
    base = index_base(root)
    shutil.rmtree(_lmdb.env_dir(base, _lmdb.read_ptr(base)))
    lines = rebuild_from_raw(root)
    assert any("old index unreadable" in ln for ln in lines)
    assert any("rebuild ok" in ln for ln in lines)
    code, vlines = verify(root)
    assert code == 0, vlines


def test_case41_latest_prior_raw_ignores_stray_files(tmp_path):
    """应改:_latest_prior_raw 只认 YYYY-MM-DD.jsonl.gz 形制的文件名,杂文件
    (notes.txt、2026-12-10.jsonl.gz.part)不算——否则 apply_round 会把
    字典序在当天之前的杂文件当「前一天的原始文件」拿去截尾。M(修批 2 ④
    去掉文件名过滤)→ 红。"""
    root = tmp_path / "hr"
    sdir = root / "raw" / "s"
    sdir.mkdir(parents=True)
    (sdir / "notes.txt").write_bytes(b"not a raw file")
    (sdir / "2026-12-10.jsonl.gz.part").write_bytes(b"junk")
    real = sdir / "2026-12-10.jsonl.gz"
    real.write_bytes(gzip.compress(raw_line(_k(1), _ev(1), "2026-12-10T00:00:00Z")))
    assert store_mod._latest_prior_raw(root, "s", T1.date()) == real


def test_case43_lookup_bad_evidence_json_raises_retention_error(tmp_path):
    """应改(评审「三条没做完」①):证据表值写成坏 JSON → lookup 转
    RetentionError,__cause__ 是 ValueError(json.JSONDecodeError 的基类),
    不让 ValueError 裸冒进 H3 的查询路径。"""
    root = tmp_path / "hr"
    store = RetentionStore(root)
    store.apply_round("s", T1, [{"k": _k(1), "e": _ev(1)}])
    epoch_dir = _lmdb.env_dir(index_base(root), _lmdb.read_ptr(index_base(root)))
    import lmdb
    env = lmdb.open(str(epoch_dir), subdir=True, max_dbs=2, map_size=MAP_SIZE_START)
    edb = env.open_db(b"evidence")
    try:
        with env.begin(write=True) as txn:
            txn.put(hash_key(_k(1), 1), b"{not json", db=edb)
    finally:
        env.close()
    with RetentionReader.open(root) as rd:
        with pytest.raises(store_mod.RetentionError) as ei:
            rd.lookup(_k(1))
        assert isinstance(ei.value.__cause__, ValueError)


# ── 修批 3(终审 P2 清账,#1042)──

def _corrupt_member_head(f):
    """把文件第一个成员的压缩方法字节(CM)翻成非法值 → zlib 稳定报错
    (中间真损坏;test_case30 同款手法)。"""
    data = bytearray(f.read_bytes())
    data[2] |= 0x20
    f.write_bytes(bytes(data))


def test_p2_1_verify_ignores_stray_files_and_counts_non_hash_rows(tmp_path):
    """P2-1:verify 与 rebuild 同一把尺(_is_raw_name)——目录里
    .jsonl.gz.part 之类杂文件不再被报成 corrupt member;k 不是哈希的行计入
    problems 退出 1(旧行为既不计也不报,同一份数据 verify 绿 rebuild 红)。"""
    root = tmp_path / "hr"
    store = RetentionStore(root)
    store.apply_round("s", T1, [{"k": _k(1), "e": _ev(1)}])
    sdir = root / "raw" / "s"
    (sdir / "2026-12-10.jsonl.gz.part").write_bytes(b"junk not gzip")
    (sdir / "notes.txt").write_bytes(b"meow")
    code, lines = verify(root)
    assert code == 0, lines                       # 杂文件不算原始文件
    f = sdir / "2026-12-11.jsonl.gz"
    with open(f, "ab") as g:
        g.write(gzip.compress(raw_line("example.com", _ev(9),
                                       "2026-12-11T04:10:00Z")))
    code, lines = verify(root)
    assert code == 1
    assert any("k not a hash" in ln for ln in lines)


def test_p2_1_verify_source_filters_raw_and_index(tmp_path):
    """P2-1 + 8b:verify(root, "<源>") 只扫这一个源——另一源的原始文件有
    真损坏时,指定干净源 → 0,不指定 → 1。备注 2:不存在的源回 2 且
    lines 以 unavailable: 开头。"""
    root = tmp_path / "hr"
    store = RetentionStore(root)
    store.apply_round("clean", T1, [{"k": _k(1), "e": _ev(1)}])
    store.apply_round("dirty", T1, [{"k": _k(2), "e": _ev(2)}])
    _corrupt_member_head(root / "raw" / "dirty" / "2026-12-11.jsonl.gz")
    code, lines = verify(root, "clean")
    assert code == 0, lines
    code, _lines = verify(root)
    assert code == 1
    code, lines = verify(root, "ghost")
    assert code == 2
    assert lines[0].startswith("unavailable:")
    assert "ghost" in lines[0]


def test_p2_2_rebuild_corrupt_file_refuses_and_dry_run_lists(tmp_path):
    """P2-2:rebuild 遇中间真损坏的原始文件不回放、不切指针、旧纪元不删
    (旧行为只打一行 note、指针照切 → M 去掉拒绝 → 红);dry-run 不抛,
    lines 里有 corrupt member,命令层回 1。"""
    from ipdb._hashretention.__main__ import main
    root = tmp_path / "hr"
    _seed_three_rounds(root)
    base = index_base(root)
    ptr_before = _lmdb.read_ptr(base)
    dirs_before = sorted(p.name for p in base.parent.iterdir()
                         if p.is_dir() and p.name.startswith(base.name + "."))
    _corrupt_member_head(root / "raw" / "s" / "2026-12-11.jsonl.gz")
    with pytest.raises(RetentionError) as ei:
        rebuild_from_raw(root)
    assert "2026-12-11.jsonl.gz" in str(ei.value)
    assert "corrupt member" in str(ei.value)
    assert "pointer not switched" in str(ei.value)
    assert _lmdb.read_ptr(base) == ptr_before
    dirs_after = sorted(p.name for p in base.parent.iterdir()
                        if p.is_dir() and p.name.startswith(base.name + "."))
    assert dirs_after == dirs_before
    lines = rebuild_from_raw(root, dry_run=True)
    assert any("corrupt member" in ln for ln in lines)
    assert _lmdb.read_ptr(base) == ptr_before
    assert main(["--root", str(root),
                 "rebuild", "--from", "raw", "--dry-run"]) == 1


def test_p2_4_sources_json_corrupt_reports_unavailable(tmp_path):
    """P2-4:sources.json 半截 → RetentionUnavailable(旧写法裸冒
    ValueError);verify 回 2 且 lines 以 unavailable: 开头;apply_round 抛
    同类型。"""
    from ipdb._hashretention.__main__ import main
    root = tmp_path / "hr"
    store = RetentionStore(root)
    store.apply_round("s", T1, [{"k": _k(1), "e": _ev(1)}])
    p = root / "sources.json"
    good = p.read_bytes()
    p.write_bytes(good[: len(good) // 2])         # 半截 JSON
    with pytest.raises(store_mod.RetentionUnavailable):
        store.apply_round("s", T2, [{"k": _k(1), "e": _ev(1)}])
    code, lines = verify(root)
    assert code == 2
    assert lines[0].startswith("unavailable:")
    assert main(["--root", str(root), "verify"]) == 2


def test_case22b_cli_root_after_subcommand_and_rebuild_error_exit(tmp_path):
    """备注 1 + P2-2:--root 放在子命令之后也生效;rebuild 遇真损坏 →
    error: + 退出 3(旧写法 RetentionError 统一退出 1)。"""
    from ipdb._hashretention.__main__ import main
    root = str(tmp_path / "hr")
    RetentionStore(root).apply_round("s", T1, [{"k": _k(1), "e": _ev(1)}])
    assert main(["status", "--root", root]) == 0
    assert main(["verify", "--source", "s", "--root", root]) == 0
    _corrupt_member_head(tmp_path / "hr" / "raw" / "s" / "2026-12-11.jsonl.gz")
    assert main(["--root", root, "rebuild", "--from", "raw"]) == 3


def test_p2_3_lookup_missing_stats_entry_raises_retention_error(tmp_path):
    """P2-3:证据表有、统计表缺一行 → RetentionError(旧写法
    decode_stats(None) 裸冒 TypeError,except struct.error 接不住;修批 1
    P2-2 只修了坏字节那一半;M 去掉 None 分支 → 红)。"""
    import lmdb
    root = tmp_path / "hr"
    RetentionStore(root).apply_round("s", T1, [{"k": _k(1), "e": _ev(1)}])
    epoch_dir = _lmdb.env_dir(index_base(root), _lmdb.read_ptr(index_base(root)))
    env = lmdb.open(str(epoch_dir), subdir=True, max_dbs=2, map_size=MAP_SIZE_START)
    sdb = env.open_db(b"stats")
    try:
        with env.begin(write=True) as txn:
            txn.delete(hash_key(_k(1), 1), db=sdb)
    finally:
        env.close()
    with RetentionReader.open(root) as rd:
        with pytest.raises(store_mod.RetentionError) as ei:
            rd.lookup(_k(1))
        assert "missing" in str(ei.value)


def test_p2_3_lookup_non_string_key_returns_empty(tmp_path):
    """P2-3:键不是 str → [](旧写法 hash_prefix 冒 AttributeError → 红)。"""
    root = tmp_path / "hr"
    RetentionStore(root).apply_round("s", T1, [{"k": _k(1), "e": _ev(1)}])
    with RetentionReader.open(root) as rd:
        assert rd.lookup(123) == []
        assert rd.lookup(None) == []


def test_p2_3_open_db_failure_closes_env(tmp_path, monkeypatch):
    """P2-3:open_db 失败先 env.close() 再抛——否则同进程此后对同一路径恒
    「already open」(M 去掉 close → 第二次 lmdb.open 报 already open → 红)。"""
    import lmdb as lmdb_mod
    import ipdb._hashretention._index as index_mod
    d = tmp_path / "env"
    seed = lmdb_mod.open(str(d), subdir=True, max_dbs=2,
                         map_size=MAP_SIZE_START, lock=False)
    seed.open_db(b"stats")
    seed.open_db(b"evidence")
    seed.close()
    real_open = lmdb_mod.open
    kept = []                     # 抓住失败环境的引用:不让 GC 替实现者关句柄

    class FakeEnv:
        """代理环境:open_db 模拟失败,close 透传(真 Environment 不许赋属性)。"""

        def __init__(self, real):
            self._real = real

        def open_db(self, name, **kw):
            raise lmdb_mod.Error("simulated open_db failure")

        def close(self):
            self._real.close()

        def __getattr__(self, item):
            return getattr(self._real, item)

    def open_boom_db(path, **kw):
        env = FakeEnv(real_open(path, **kw))
        kept.append(env)
        return env

    monkeypatch.setattr(index_mod.lmdb, "open", open_boom_db)
    with pytest.raises(lmdb_mod.Error):
        index_mod.open_env_write(d, MAP_SIZE_START)
    monkeypatch.undo()
    env2 = lmdb_mod.open(str(d), subdir=True, max_dbs=2,
                         map_size=MAP_SIZE_START)   # 不报 already open 即绿
    env2.close()


def test_p2_5_compaction_failure_does_not_fail_the_round(tmp_path, monkeypatch):
    """P2-5:整理阶段(needs_compaction/compact)抛错 → 报告记
    compaction_failed、不抛(旧写法整轮抛 → M 去掉 try → 红)。轮其实已
    提交:meta.sources 已是这一轮、verify 0、_lag.json 语义不变。"""
    root = tmp_path / "hr"
    store = RetentionStore(root)
    store.apply_round("s", T1, [{"k": _k(1), "e": _ev(1)}])
    monkeypatch.setattr(store_mod, "needs_compaction", lambda *a, **k: True)

    def boom(*a, **kw):
        raise RuntimeError("compact boom")

    monkeypatch.setattr(store_mod, "compact", boom)
    rep = store.apply_round(
        "s", T2, [{"k": _k(1), "e": _ev(1, last_seen="2026-12-11T16:00:00Z")}])
    monkeypatch.undo()
    assert rep.compaction_failed is True
    assert rep.compacted is False
    assert rep.elapsed_s > 0
    assert read_meta(root)["sources"]["s"]["round_at"] == fmt_round(T2)
    code, lines = verify(root)
    assert code == 0, lines


def test_p2_6_status_lists_epoch_dirs_when_ptr_missing(tmp_path):
    """P2-6:.ptr 缺失时 status 也列出纪元目录(旧行为直接回 2 不列,
    设计稿 §2.5「指针坏了但纪元目录还在」正是要看目录的时候 → 红)。"""
    root = tmp_path / "hr"
    RetentionStore(root).apply_round("s", T1, [{"k": _k(1), "e": _ev(1)}])
    base = index_base(root)
    _lmdb.ptr_path(base).unlink()
    code, lines = status(root)
    assert code == 2
    assert any(ln.startswith("epoch dirs: ") and "index.lmdb.1" in ln
               for ln in lines)
    assert any("no index pointer" in ln for ln in lines)


def test_case_a_non_contiguous_at_batch_boundary(tmp_path):
    """8a:两批之间同一哈希第二次出现(不连续)→ 照常按「变了」处理、原始行
    不丢(#1865 L2:_seen/non_contiguous 计数已删,本条只钉行为;把「组已结束
    又来同一哈希」分支改成跳过不处理 → 本条红)。batch_rows=1:每组一批,A|B|A。"""
    root = tmp_path / "hr"
    store = RetentionStore(root, batch_rows=1)
    rows = [{"k": _k(1), "e": _ev(1)},
            {"k": _k(2), "e": _ev(2)},
            {"k": _k(1), "e": _ev(1, last_seen="2026-12-11T16:00:00Z")}]
    rep = store.apply_round("s", T1, rows)
    assert (rep.new, rep.changed) == (2, 1)     # 第二次遇到 A 按「变了」处理
    assert rep.rows == 3                        # 第二次遇到的那行也计入


def test_case_c_orphan_rows_reclaimed_by_rebuild(tmp_path, monkeypatch):
    """8c:崩在两批之间 flush 与索引提交之间 → 原始行成孤儿,verify 1;
    rebuild 收回孤儿行、指针切到新纪元、verify 0(case20b 手法;崩溃矩阵
    ①唯一的收尾路径)。"""
    root = tmp_path / "hr"
    store = RetentionStore(root, batch_rows=1)
    real_writer = store_mod.RawWriter

    class BoomWriter(real_writer):
        def flush(self):
            raise RuntimeError("flush boom")

    monkeypatch.setattr(store_mod, "RawWriter", BoomWriter)   # 公开名,不进补丁闸
    with pytest.raises(RuntimeError):
        store.apply_round("s", T1, [{"k": _k(1), "e": _ev(1)}])
    monkeypatch.undo()
    assert verify(root)[0] == 1                  # 原始行在、索引里没有
    lines = rebuild_from_raw(root)
    assert any("rebuild ok" in ln for ln in lines)
    base = index_base(root)
    assert _lmdb.read_ptr(base) == 2             # 指向新纪元(旧纪元 1 已删)
    assert verify(root)[0] == 0


def test_case_d_dry_run_leaves_disk_untouched(tmp_path):
    """8d:dry-run 只回 lines——.ptr / .count 字节不变、旧纪元目录还在、
    meta 不变(case22/32 原来只看退出码与 meta 的一个字段)。"""
    root = tmp_path / "hr"
    _seed_three_rounds(root)
    base = index_base(root)
    ptr_before = _lmdb.ptr_path(base).read_bytes()
    count_before = _lmdb.count_path(base).read_bytes()
    meta_before = read_meta(root)
    dirs_before = sorted(p.name for p in base.parent.iterdir()
                         if p.is_dir() and p.name.startswith(base.name + "."))
    lines = rebuild_from_raw(root, dry_run=True)
    assert any("dry-run ok" in ln for ln in lines)
    assert _lmdb.ptr_path(base).read_bytes() == ptr_before
    assert _lmdb.count_path(base).read_bytes() == count_before
    assert read_meta(root) == meta_before
    dirs_after = sorted(p.name for p in base.parent.iterdir()
                        if p.is_dir() and p.name.startswith(base.name + "."))
    assert dirs_after == dirs_before


# ── #1989:进行中登记 + 续做 + 持锁复核(红样先行,任务书硬要求 1)────

def test_same_epoch_apply_round_under_lock_is_noop(tmp_path):
    """#1989 持锁复核:同 (源, 纪元) 连调两次 apply_round,第二次
    skipped_same_epoch 为真、轮数与 meta 都不变(修前第二次多算一轮)。"""
    root = tmp_path / "hr"
    store = RetentionStore(root)
    rows = [{"k": _k(1), "e": _ev(1)}]
    rep1 = store.apply_round("s", T1, rows, epoch=5)
    assert rep1.new == 1
    rep2 = store.apply_round("s", T2, rows, epoch=5)
    assert rep2.skipped_same_epoch is True
    assert rep2.rows == 0
    with RetentionReader.open(root) as rd:
        sv = rd.lookup(_k(1))[0][1]
    assert sv.rounds == 1
    assert sv.last_listed_ts == ts_number(T1)
    assert read_meta(root)["sources"]["s"]["epoch"] == 5


class _RowsThenRaise:
    """迭代器缝:交出 rows 里前 n 组(每组 1 行)后抛 exc。"""

    def __init__(self, rows, n, exc):
        self._rows = rows
        self._n = n
        self._exc = exc

    def __iter__(self):
        for r in self._rows[:self._n]:
            yield r
        raise self._exc


def test_interrupted_round_resume_skips_already_applied_groups(tmp_path):
    """#1989 续做:batch_rows=2、6 个哈希,第一次交出 5 组后 KeyboardInterrupt;
    再来一轮给全 6 组 → 每个哈希轮数都是 1、meta 纪元写上、登记清掉、
    already_applied 等于第一次已提交的组数(修前已提交的组变 2 轮)。"""
    root = tmp_path / "hr"
    store = RetentionStore(root, batch_rows=2)
    rows = [{"k": _k(i), "e": _ev(i)} for i in range(6)]
    with pytest.raises(KeyboardInterrupt):
        store.apply_round("s", T1, _RowsThenRaise(rows, 5, KeyboardInterrupt),
                          epoch=5)
    # 第一次:4 组已提交(第 2、4 组各提交一次);第 5 行还在分组缓冲里
    # (第 5 组从未被处理,不是「在事务里被回滚」);进程内报错 → 登记属主
    # 已被改成死哨兵(review-1995 P1-2),续做照用 epoch / round_at。
    meta = read_meta(root)
    assert meta["in_progress"]["s"]["epoch"] == 5
    assert meta["in_progress"]["s"]["pid"] == 0
    rep = store.apply_round("s", T2, rows, epoch=5)
    assert rep.already_applied == 4
    assert (rep.new, rep.changed, rep.unchanged) == (2, 0, 0)
    meta = read_meta(root)
    assert meta["sources"]["s"]["epoch"] == 5
    assert "s" not in meta.get("in_progress", {})
    with RetentionReader.open(root) as rd:
        for i in range(6):
            assert rd.lookup(_k(i))[0][1].rounds == 1


def test_failed_round_keeps_journal_and_resumes(tmp_path):
    """#1989:迭代器抛 RuntimeError 后登记还在;同纪元再来一轮不重复计轮
    (P1-2 后异常路径已把属主改成死哨兵、登记保留,轮数不重复计)。"""
    root = tmp_path / "hr"
    store = RetentionStore(root, batch_rows=2)
    rows = [{"k": _k(i), "e": _ev(i)} for i in range(4)]
    with pytest.raises(RuntimeError):
        store.apply_round("s", T1, _RowsThenRaise(rows, 3, RuntimeError("boom")),
                          epoch=1)
    assert "s" in read_meta(root).get("in_progress", {})
    rep = store.apply_round("s", T2, rows, epoch=1)
    assert rep.already_applied == 2          # 第一次已提交的 2 组
    with RetentionReader.open(root) as rd:
        for i in range(4):
            assert rd.lookup(_k(i))[0][1].rounds == 1


def test_resume_ignores_journal_for_older_epoch(tmp_path):
    """#1989:登记是纪元 E、新轮是 E+1(同一批行)→ 全部 +1 轮,
    登记被新轮覆盖后再清掉。"""
    root = tmp_path / "hr"
    meta = {"format": 1, "rebuilt": False, "map_size": MAP_SIZE_START,
            "sources": {}, "in_progress": {"s": {"epoch": 1,
                                                 "round_at": fmt_round(T1),
                                                 "pid": 0,
                                                 "pid_created": 0.0}}}
    write_meta(root, meta)
    store = RetentionStore(root)
    rows = [{"k": _k(1), "e": _ev(1)}]
    rep = store.apply_round("s", T2, rows, epoch=2)
    assert rep.already_applied == 0          # 旧纪元登记不拦新轮
    with RetentionReader.open(root) as rd:
        assert rd.lookup(_k(1))[0][1].rounds == 1
    final = read_meta(root)
    assert final["sources"]["s"]["epoch"] == 2
    assert "s" not in final.get("in_progress", {})


def test_journal_recorded_before_first_batch(tmp_path):
    """#1989:迭代器第一次交行时读 meta,in_progress 里已有本源、pid 是自己
    (修前 KeyError——登记根本不存在)。"""
    root = tmp_path / "hr"

    rows_seen = {}

    def rows():
        rows_seen["meta"] = read_meta(root)
        yield {"k": _k(1), "e": _ev(1)}

    store = RetentionStore(root)
    store.apply_round("s", T1, rows(), epoch=3)
    rec = rows_seen["meta"]["in_progress"]["s"]
    assert rec["epoch"] == 3
    assert rec["pid"] == os.getpid()


def test_round_owner_alive_helper():
    """#1989:round_owner_alive——自己的 pid + 真实启动时刻 → True;
    pid 0 / 死进程 → False;缺字段 / 非 dict → None。"""
    import psutil
    from ipdb._hashretention._layout import round_owner_alive
    assert round_owner_alive({"pid": os.getpid(),
                              "pid_created": psutil.Process().create_time()}) is True
    assert round_owner_alive({"pid": 0, "pid_created": 0.0}) is False
    assert round_owner_alive({"pid": 99999999, "pid_created": 1.0}) is False
    assert round_owner_alive({"pid": os.getpid()}) is None
    assert round_owner_alive("junk") is None


def test_rebuild_from_raw_clears_journal(tmp_path):
    """#1989:rebuild_from_raw 收尾写 meta 时清掉该源登记。"""
    root = tmp_path / "hr"
    _seed_three_rounds(root)
    meta = read_meta(root)
    meta["in_progress"] = {"s": {"epoch": 9, "round_at": fmt_round(T1),
                                 "pid": 0, "pid_created": 0.0}}
    write_meta(root, meta)
    rebuild_from_raw(root)
    assert "s" not in read_meta(root).get("in_progress", {})


def test_resume_twice_interrupted_rounds_stay_at_one(tmp_path):
    """review-1995 P1-1:同纪元中断两次(杀 → 杀 → 续做),每个哈希轮数
    仍为 1(修前第二次中断后登记只剩第二轮时间,续做把第一轮已计的组
    又算一轮)。生产用墙钟,两次时间必不同;登记带已计时间列表才拦得住。"""
    root = tmp_path / "hr"
    store = RetentionStore(root, batch_rows=2)
    rows = [{"k": _k(i), "e": _ev(i)} for i in range(6)]
    with pytest.raises(KeyboardInterrupt):
        store.apply_round("s", T1, _RowsThenRaise(rows, 5, KeyboardInterrupt),
                          epoch=5)
    with pytest.raises(KeyboardInterrupt):
        store.apply_round("s", T2, _RowsThenRaise(rows, 3, KeyboardInterrupt),
                          epoch=5)
    rep = store.apply_round("s", T3, rows, epoch=5)
    assert rep.already_applied == 4           # 第一轮已提交的 4 组
    with RetentionReader.open(root) as rd:
        for i in range(6):
            assert rd.lookup(_k(i))[0][1].rounds == 1
    final = read_meta(root)
    assert final["sources"]["s"]["epoch"] == 5
    assert "s" not in final.get("in_progress", {})


def test_catchup_round_output_identical_to_uninterrupted_round(tmp_path):
    """#1989 硬要求 3(字节级):中断后续做补播产出的留档与「一次不停做完整
    轮」逐字节相同——两张表全部 (键, 值) 对、原始文件字节都相等。范围
    注记(review-1995 P2-1):本用例钉的是「恰好在批边界被杀」——4 组
    已提交、第 5 行还在分组缓冲里,原始文件没有未 flush 的尾巴,字节才
    相同;批中途被杀(组已进事务未提交)的情形见
    test_catchup_mid_batch_kill_keeps_rounds_at_one,那边的不变量是
    rounds 不变、原始文件合法地不同。时间戳口径:两条路都注入同一
    round_at(T1),last_listed_ts / raw round 字段由同一时钟构造相等;
    生产补播续做轮用当前时刻,last_listed 与原始行落点按设计合法地不同
    (设计稿 §3.1(4)),不属于本对照面。"""
    rows = [{"k": _k(i), "e": _ev(i)} for i in range(6)]

    # 路 A:一次不停做完整轮
    root_a = tmp_path / "a"
    RetentionStore(root_a, batch_rows=2).apply_round("s", T1, rows, epoch=5)

    # 路 B:第一次 5 组后被杀,第二次续做全 6 组(同一 round_at)
    root_b = tmp_path / "b"
    store_b = RetentionStore(root_b, batch_rows=2)
    with pytest.raises(KeyboardInterrupt):
        store_b.apply_round("s", T1, _RowsThenRaise(rows, 5, KeyboardInterrupt),
                            epoch=5)
    store_b.apply_round("s", T1, rows, epoch=5)

    assert _dump(root_a) == _dump(root_b)
    assert (root_a / "raw" / "s" / "2026-12-11.jsonl.gz").read_bytes() \
        == (root_b / "raw" / "s" / "2026-12-11.jsonl.gz").read_bytes()


def test_catchup_mid_batch_kill_keeps_rounds_at_one(tmp_path):
    """review-1995 P2-1:批中途被杀的变体——迭代器交完全部 6 行、第 7 次
    取行才抛,此时第 5 组已进索引事务、原始行已写未 flush;续做后全部
    rounds == 1(第 5 组索引事务回滚,续做重算;第 1–4 组按已计轮列表
    跳过)。此情形下 raw_line 与原始文件字节同「一次不停做完整轮」合法
    地不同:第 5 组的行在异常路径 writer.close() 时落成一个短成员,续做
    把该组重写一遍——不变量是 rounds 不变,不是字节相同。"""
    root = tmp_path / "hr"
    store = RetentionStore(root, batch_rows=2)
    rows = [{"k": _k(i), "e": _ev(i)} for i in range(6)]
    with pytest.raises(KeyboardInterrupt):
        store.apply_round("s", T1, _RowsThenRaise(rows, 7, KeyboardInterrupt),
                          epoch=5)
    rep = store.apply_round("s", T2, rows, epoch=5)
    assert rep.already_applied == 4
    with RetentionReader.open(root) as rd:
        for i in range(6):
            assert rd.lookup(_k(i))[0][1].rounds == 1


# ── #2347:自动压实双条件(#2164 R1)/ 缺省系数 1.5 / 跳过纪元记账(R5)──

# unchanged 轮 COW 会涨几页(写时复制),fp/used 会略超 1——这个容忍与两个
# 判据系数(COMPACTION_FACTOR = 1.5)只是数值相同,语义无关(review-2350 P2-6)。
DENSE_COW_TOLERANCE = 1.5

def test_read_criterion_triggers_compaction(tmp_path, monkeypatch):
    """#2347 读盘判据(design-2164 §13 测试 1):轮尾
    want = needs_compaction(...) or apply_read_bytes >
    compact_read_factor ×(文件字节 + 在用字节)。比例半边不触发的小稠密
    夹具上注入本轮落库段读盘 = 1 GiB → compacted is True、切新纪元、
    条数不变;读盘差值进 RoundReport.apply_read_bytes。比例半边
    (needs_compaction)钉死 False,单测读盘半边(钉法照 test_p2_5 的
    store_mod monkeypatch 先例;小夹具不用 min_bytes=1 —— 那会让比例
    半边每轮都自己触发,变异摘 or 分支也红不了)。
    变异:摘掉轮尾的 or 分支 → compacted is False → 红。"""
    root = tmp_path / "hr"
    store = RetentionStore(root)
    rows = [{"k": _k(i), "e": _ev(i)} for i in range(3)]
    store.apply_round("s", T1, rows, epoch=1)
    calls = {"n": 0}

    def fake_probe():
        calls["n"] += 1
        return 0 if calls["n"] == 1 else 1 << 30   # 起点真实值不重要,差值大即可

    monkeypatch.setattr(store_mod, "read_bytes_probe", fake_probe)
    monkeypatch.setattr(store_mod, "needs_compaction", lambda *a, **k: False)
    rep = store.apply_round("s", T2, rows, epoch=2)
    monkeypatch.undo()
    assert rep.compacted is True
    assert rep.apply_read_bytes == (1 << 30)       # 起止差值进报告
    assert _counts(root) == (3, 3)                 # 压实不丢条目
    assert _lmdb.read_ptr(index_base(root)) == 2   # 切了新纪元


def test_read_criterion_idle_when_read_bytes_small(tmp_path, monkeypatch):
    """#2347 读盘判据负半边(design-2164 §13 测试 1 后半):本轮读盘
    差值 ≈ 0 → 不触发。比例半边同样钉死 False,只剩读盘半边在判 ——
    两发分别守判据的两个方向。"""
    root = tmp_path / "hr"
    store = RetentionStore(root)
    rows = [{"k": _k(i), "e": _ev(i)} for i in range(3)]
    store.apply_round("s", T1, rows, epoch=1)
    monkeypatch.setattr(store_mod, "read_bytes_probe", lambda: 42)
    monkeypatch.setattr(store_mod, "needs_compaction", lambda *a, **k: False)
    rep = store.apply_round("s", T2, rows, epoch=2)
    monkeypatch.undo()
    assert rep.compacted is False
    assert rep.apply_read_bytes == 0
    assert _lmdb.read_ptr(index_base(root)) == 1   # 没切纪元


def test_compaction_factor_default_1_5_triggers_on_sparse_layout(tmp_path):
    """#2347 缺省系数 2.0 → 1.5(design-2164 §13 测试 2):120 条带 blob
    的证据手工删 45 条 → 文件页数 / 在用页数 ≈ 1.7,落在 (1.5, 2.0] 带
    ——旧缺省不触发、新缺省触发。把缺省改回 2.0(变异)→ 红。
    (手工删证据是测试台面;生产删除走过期清理,页数效果相同。)"""
    root = tmp_path / "hr"
    store = RetentionStore(root, compaction_min_bytes=1)
    rows = [{"k": _k(i), "e": _ev(i, blob="x" * 2000)} for i in range(120)]
    store.apply_round("s", T1, rows, epoch=1)
    epoch_dir = _delete_evidence(root, 45)
    fp, used, _bytes = _page_stats(epoch_dir)
    assert 1.5 < fp / used <= 2.0, (fp, used)      # 前提:确实在判据带内
    rep = store.apply_round("s", T2, rows[45:], epoch=2)
    assert rep.compacted is True
    assert _counts(root) == (120, 75)              # 压实只重排在用页:统计表 120 条全在,证据表 75(手工删了 45)


def test_unchanged_round_on_dense_layout_does_not_compact(tmp_path, monkeypatch):
    """#2347 误触发守卫(design-2164 §13 测试 3):稠密(压实后)布局上
    跑整轮全部 unchanged,探针注入「(文件字节 + 在用字节)× 1.0」(读盘
    阈值以下)替掉真实 io_counters → compacted is False、不切纪元、文件
    页数不减。review-2350 P2-6:真实探针在页缓存热的开发机 / CI 上读盘
    恒 ≈0,守不住「阈值以下但不为零也不误触发」这个方向,注入探针才确定。
    比例半边由前提断言 fp <= 1.2 × used 钉在判据带外。"""
    root = tmp_path / "hr"
    store = RetentionStore(root, compaction_min_bytes=1)
    rows = [{"k": _k(i), "e": _ev(i, blob="x" * 2000)} for i in range(120)]
    store.apply_round("s", T1, rows, epoch=1)
    base = index_base(root)
    epoch_dir = _lmdb.env_dir(base, _lmdb.read_ptr(base))
    fp_before, used_before, size_before = _page_stats(epoch_dir)
    assert fp_before <= 1.2 * used_before          # 前提:稠密布局
    env, _sdb, _edb = open_env_read(epoch_dir)
    try:
        psize = env.stat()["psize"]
    finally:
        env.close()
    injected = int((size_before + used_before * psize) * 1.0)
    # 两次采样(轮首 0 / 轮尾 injected)→ apply_read_bytes = injected,
    # 严格低于阈值 1.5 × (size + used):读盘半边由构造保证 False。
    samples = [0, injected]
    monkeypatch.setattr(store_mod, "read_bytes_probe", lambda: samples.pop(0))
    rep = store.apply_round("s", T2, rows, epoch=2)
    monkeypatch.undo()
    assert samples == []                           # 两次采样都被消费
    assert rep.compacted is False
    assert rep.apply_read_bytes == injected        # 注入值确实进了判据
    assert _lmdb.read_ptr(base) == 1               # 没切纪元
    fp_after, used_after, _ = _page_stats(epoch_dir)
    assert fp_after >= fp_before                   # 文件页数不减(= 没压实重写)
    assert fp_after <= DENSE_COW_TOLERANCE * used_after   # 布局仍不落判据带


def test_read_bytes_probe_access_denied_fails_open(tmp_path, monkeypatch, caplog):
    """review-2350 P1-1:探针读 /proc/<pid>/io 被拒(psutil.AccessDenied,
    OSError / psutil.Error 同族)→ 回 0(fail-open,先例
    _hook._rebuild_in_flight「探针绝不挡播种」),整轮照常提交、
    apply_read_bytes == 0、in_progress 清空。旧实现只兜 AttributeError,
    受影响主机上「永不触发」变「永不归档」,这里先红。另钉:探针不可用
    打一行 WARNING(review-2350 P3,不静默)。"""
    root = tmp_path / "hr"
    store = RetentionStore(root)
    rows = [{"k": _k(i), "e": _ev(i)} for i in range(3)]

    class _IoDenied:
        def create_time(self):
            return 0.0

        def io_counters(self):
            raise psutil.AccessDenied(os.getpid())

    store_mod.read_bytes_probe_reset_warning()   # 公开缝,免 patch 私名(基线 #557)
    monkeypatch.setattr(store_mod.psutil, "Process", lambda *a, **k: _IoDenied())
    with caplog.at_level(logging.WARNING, logger="ipdb._hashretention._store"):
        rep = store.apply_round("s", T1, rows, epoch=1)
    monkeypatch.undo()
    assert rep.compacted is False
    assert rep.apply_read_bytes == 0
    assert _lmdb.read_ptr(index_base(root)) == 1   # 整轮照常提交
    assert read_meta(root).get("in_progress", {}) == {}   # 登记清空
    assert any("read_bytes_probe unavailable" in r.message for r in caplog.records)


def test_read_bytes_over_factor_formula_strictly_greater_with_used_bytes(tmp_path):
    """review-2350 P2-2:read_bytes_over_factor 公式钉子(design-2164 §12):
    判 True 当且仅当 read_bytes 严格大于 factor ×(data.mdb 字节 + 在用
    页字节)。稀疏布局上取 floor(1.5 × (size + used)) 判 False(严格大于,
    恰到阈值不判)、加 1 判 True;再取介于 1.5 × size 与
    1.5 × (size + used) 之间的值判 False——分母含在用字节时它在阈值下;
    若实现漏掉在用字节(阈值变 1.5 × size),同一值会翻 True,本条红。
    (review-2350 P2-2 原文把这一发写成「判 True」,按公式只有
    「漏在用字节」的错误实现才会对它判 True;钉子按公式本义钉 False,
    变异照红,已在交卷报告里记偏离。)"""
    root = tmp_path / "hr"
    store = RetentionStore(root, compaction_min_bytes=1)
    rows = [{"k": _k(i), "e": _ev(i, blob="x" * 2000)} for i in range(120)]
    store.apply_round("s", T1, rows, epoch=1)
    epoch_dir = _delete_evidence(root, 45)
    env, sdb, edb = open_env_read(epoch_dir)
    try:
        file_pages, used = _page_counts(env, sdb, edb)
        size = os.path.getsize(os.path.join(env.path(), "data.mdb"))
        psize = env.stat()["psize"]
        assert file_pages > used                   # 前提:稀疏布局
        used_bytes = used * psize
        threshold = int(1.5 * (size + used_bytes)) # = floor(1.5 × (size + used))
        at = index_mod.read_bytes_over_factor(
            env, sdb, edb, read_bytes=threshold)
        assert at is False                         # 恰到阈值:严格大于才判
        assert index_mod.read_bytes_over_factor(
            env, sdb, edb, read_bytes=threshold + 1) is True
        below_used_half = (int(1.5 * size)
                           + int(1.5 * (size + used_bytes))) // 2
        assert int(1.5 * size) < below_used_half < threshold  # 前提:确实在两阈值之间
        assert index_mod.read_bytes_over_factor(
            env, sdb, edb, read_bytes=below_used_half) is False
    finally:
        env.close()


def test_round_records_skipped_epochs_and_status_line(tmp_path):
    """#2347 R5(a)(design-2164 §13 测试 5):键库纪元比留档纪元大 3 →
    轮尾 meta.sources[s] 记 skipped_epochs=3,status 每源行带「跳过 3
    纪元」;健康轮(差 1)不记键,meta 形状与旧库存一致(36 处含
    "round_at" 的逐字断言契约不动)。rebuild_from_raw 重写记录时保留。"""
    root = tmp_path / "hr"
    store = RetentionStore(root)
    rows = [{"k": _k(i), "e": _ev(i)} for i in range(3)]
    store.apply_round("s", T1, rows, epoch=5)
    assert read_meta(root)["sources"]["s"] == {"epoch": 5, "round_at": fmt_round(T1)}
    # 第二轮证据变了(才会写进 raw,rebuild 的 round_at 才到 T2;
    # 全 unchanged 的行不进 raw,重建只能看到 T1)
    rows2 = [{"k": _k(i), "e": _ev(i, confidence=99)} for i in range(3)]
    store.apply_round("s", T2, rows2, epoch=8)     # 键库纪元 5 → 8,跳 3
    meta = read_meta(root)
    assert meta["sources"]["s"]["skipped_epochs"] == 3
    code, lines = status(root)
    assert code == 0
    assert any("source s:" in ln and "跳过 3 纪元" in ln for ln in lines)
    rebuild_from_raw(root)                         # 重建重写记录时保留
    assert read_meta(root)["sources"]["s"] == {
        "epoch": 8, "round_at": fmt_round(T2), "skipped_epochs": 3}
    store.apply_round("s", T3, rows, epoch=9)      # 健康轮:差 1 不记
    assert read_meta(root)["sources"]["s"] == {"epoch": 9, "round_at": fmt_round(T3)}
    code, lines = status(root)
    assert not any("跳过" in ln for ln in lines)
