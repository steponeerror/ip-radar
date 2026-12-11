"""RetentionStore:每轮更新、重建、状态、校验、命令行(H1 用例 2–6、9、11–14、
19–22;任务书 §9)。全用 tmp_path,时间当参数传,不读系统时钟。"""
import gzip
import hashlib
import json
import tracemalloc
from datetime import datetime, timezone

import pytest

from ipdb._hashretention import _store as store_mod
from ipdb._hashretention._index import open_env_read
from ipdb._hashretention._layout import (
    index_base,
    read_meta,
    ts_number,
    write_meta,
)
from ipdb._hashretention._raw import raw_line, read_raw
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


# ── 用例 2/3/4:首轮新哈希;内容没变只推 last_listed(守所有者 11:07 更正)──

def test_case2_first_round_three_new_hashes(tmp_path):
    root = tmp_path / "hr"
    store = RetentionStore(root)
    rows = [{"k": _k(i), "e": _ev(i)} for i in range(3)]
    rep = store.apply_round("s", T1, rows)
    assert (rep.new, rep.changed, rep.unchanged, rep.rows) == (3, 0, 0, 3)
    assert rep.raw_lines == 3
    assert len(_raw_rows(root, "s")) == 3                      # 原始文件 3 行
    assert _counts(root) == (3, 3)                             # 统计表 3 条、证据表 3 条
    with RetentionReader.open(root) as rd:
        (name, sv, ev) = rd.lookup(_k(1))[0]
    assert name == "s"
    assert sv.last_listed_ts == ts_number(T1)                  # last_listed = 本轮时间
    assert sv.rounds == 1 and sv.row_count == 1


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
    assert read_meta(root)["sources"]["zoo"]["round_at"] is not None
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
    assert before_meta["sources"]["s"]["round_at"] is not None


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
    with open(f, "ab") as g:
        g.write(b"\x1f\x8b" + b"garbage" * 14)                 # 100 个垃圾字节
    code, lines = verify(root)
    assert code == 1
    assert any("tail" in ln for ln in lines)                   # 写明半段
    # 再跑一轮:半段被截掉、新成员能读、旧行一个不少
    rep = store.apply_round("s", T2, [{"k": _k(1), "e": _ev(1, last_seen="2026-12-11T16:00:00Z")}])
    assert rep.truncated_tail_bytes == 100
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

def test_case19_streaming_memory_under_64mb(tmp_path):
    root = tmp_path / "hr"
    store = RetentionStore(root)

    def gen(n):
        for i in range(n):
            yield {"k": _k(i), "e": _ev(i)}

    tracemalloc.start()
    base0 = tracemalloc.get_traced_memory()[0]
    rep = store.apply_round("s", T1, gen(300_000))             # 生成器,不落列表
    peak = tracemalloc.get_traced_memory()[1]
    tracemalloc.stop()
    assert rep.rows == 300_000 and rep.new == 300_000
    growth = peak - base0
    print(f"case19: peak-base={growth/1048576:.1f} MiB, elapsed={rep.elapsed_s:.1f}s")
    assert growth < 64 * 1024 * 1024
    assert _counts(root) == (300_000, 300_000)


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
    # k3 那组还没被取到组就撞上异常,所以不在——原始行(3)多于索引里的本轮(0))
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
