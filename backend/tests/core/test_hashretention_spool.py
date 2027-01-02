"""#2195 原型 P1:归档轮按留档键排序后再写入(IP_RADAR_RETENTION_SORTED_FEED)。

钉什么:
- sorted_rows 外排:产出按 hash_prefix 升序、不丢行不改行(多重集相等);
- 非哈希行 / 坏键行原样透传到末尾、相对顺序不变(P2 要靠这个喂坏行);
- 空 / 单行;暂存目录生命周期(消费完删、半途 close 删、残目录开头清);
- 两遍心跳阶段名(spill / sort-read)经 set_stage_sink 公开出口;
- 开关:恰好 "1" 才开,缺省关;
- 端到端:开关开与关同输入各归档一轮,计数、原始文件行集合、证据表、
  统计表(除 raw_line 随行序变)相等,verify 都过;
- 10,000 行排序 tracemalloc 峰值增量 < 96 MB(裁定 A,2026-12-29 23:49)。

零私名 patch(测试缝走公开参数 heartbeat_interval_s,先例
_lmdb.heartbeat_stage 的 interval_s);全部 tmp_path,零网络。
"""
import gzip
import random
import tracemalloc
from datetime import datetime, timezone
from pathlib import Path

import pytest

from ipdb import _strkeys
from ipdb._hashretention import (
    RetentionReader,
    RetentionStore,
    archive_source_keys,
    verify,
)
from ipdb._hashretention import _spool
from ipdb._hashretention._layout import decode_stats, hash_prefix
from ipdb._sources import _lmdb as _db
from tests.core.test_strkeys import _Ev, _FakeSrc

FIXED_NOW = datetime(2026, 12, 29, 12, 0, 0, tzinfo=timezone.utc)

ALGO_KEYS = ["md5", "sha1", "sha256", "sha512"]


def _hash_key(i: int) -> str:
    algo = ALGO_KEYS[i % len(ALGO_KEYS)]
    width = {"md5": 32, "sha1": 40, "sha256": 64, "sha512": 128}[algo]
    return f"{algo}:{i:0{width}x}"


def _random_rows(n: int, seed: int = 7) -> list[dict]:
    rng = random.Random(seed)
    rows = [{"k": _hash_key(i), "e": {"classification_type": "c2-server",
                                      "verdict": "malicious", "i": i}}
            for i in range(n)]
    rng.shuffle(rows)
    return rows


def _canon(row) -> str:
    # repr(row) 而不是只取 k(review-2202 R1-6):e 被改掉也要红。
    return repr(row)


# ── T1 顺序 + 不丢不改 ─────────────────────────────────────────

def test_sorted_rows_orders_by_hash_prefix_and_keeps_rows(tmp_path):
    rows = _random_rows(2_000)
    out = list(_spool.sorted_rows(iter(rows), tmp_path / "spool"))
    prefixes = [hash_prefix(r["k"]) for r in out]
    assert prefixes == sorted(prefixes)
    assert sorted(map(_canon, rows)) == sorted(map(_canon, out))


def test_smaller_bucket_count_still_global_ascending(tmp_path):
    # review-2202 R1-2:buckets 真参与桶号映射,64 桶产出仍全局升序。
    rows = _random_rows(2_000)
    out = list(_spool.sorted_rows(iter(rows), tmp_path / "spool",
                                  buckets=64))
    prefixes = [hash_prefix(r["k"]) for r in out]
    assert prefixes == sorted(prefixes)
    assert sorted(map(_canon, rows)) == sorted(map(_canon, out))


@pytest.mark.parametrize("bad", [0, 3, 12, 20, -4, 1028])
def test_invalid_bucket_count_rejected(tmp_path, bad):
    # review-2202 R2-2:校验 = 映射真正依赖的条件——正的 4 的倍数、
    # 每算法桶数整除 256;0(ZeroDivisionError)、12/20(sha512 段
    # IndexError)、-4(负步长回绕)、1028(每算法 257 > 256)都拒。
    with pytest.raises(ValueError):
        list(_spool.sorted_rows(iter([]), tmp_path / "spool", buckets=bad))


# ── T2 透传 ────────────────────────────────────────────────────

def test_unsortable_rows_pass_through_at_tail_in_order(tmp_path):
    good = _random_rows(50)
    bad = [
        {"e": {"v": 1}},                                    # 缺 k
        {"k": "evil.example", "e": {"v": 2}},               # 域名键
        {"k": 123, "e": {"v": 3}},                          # k 非字符串
        ("not", "a", "dict"),                               # 非 dict
    ]
    out = list(_spool.sorted_rows(iter(good + bad), tmp_path / "spool"))
    assert out[:len(good)] != good          # 好行被重排了
    assert out[len(out) - len(bad):] == bad  # 坏行原样在末尾、相对顺序不变
    assert sorted(map(_canon, good + bad)) == sorted(map(_canon, out))


# ── T3 空与单行 ────────────────────────────────────────────────

def test_empty_and_single_row(tmp_path):
    d = tmp_path / "spool"
    assert list(_spool.sorted_rows(iter([]), d)) == []
    assert [p for p in tmp_path.iterdir() if p.name.startswith("spool")] == []   # 本轮独有目录消费完删净
    rows = _random_rows(1)
    out = list(_spool.sorted_rows(iter(rows), d))
    assert out == rows
    assert [p for p in tmp_path.iterdir() if p.name.startswith("spool")] == []


# ── T4 清理 ────────────────────────────────────────────────────

def test_half_consumed_close_removes_spool_dir(tmp_path):
    gen = _spool.sorted_rows(iter(_random_rows(500)), tmp_path / "spool")
    next(gen)
    round_dirs = [p for p in tmp_path.iterdir() if p.name.startswith("spool")]
    assert len(round_dirs) == 1             # 中途本轮独有目录在(R3-1)
    gen.close()
    assert [p for p in tmp_path.iterdir() if p.name.startswith("spool")] == []    # close 走 finally 删


def test_same_source_overlapping_rounds_kept_apart(tmp_path):
    # review-2202 R3-1(OCR-2202-1):同源前后两轮重叠(旧轮批间让渡、
    # 新轮拿到锁),暂存目录按轮独有,互不删除。in_progress 里同源
    # 登记已被新轮覆盖(apply_round 在拉取前写),清兄弟按源名部分
    # 查到活属主 → 跳过旧轮目录;旧轮 close 只删自己那份。
    root = tmp_path
    spool_root = _spool.spool_dir(root, "dup")
    rows = _random_rows(500)
    old = _spool.sorted_rows(iter(rows), spool_root)
    next(old)
    _write_meta_in_progress(root, "dup", _alive_round_rec())
    new = _spool.sorted_rows(iter(rows), spool_root)
    first = next(new)
    dirs = sorted(p.name for p in (root / "spool").iterdir())
    assert len(dirs) == 2 and all(d.startswith("dup~") for d in dirs), dirs
    old.close()
    out = [first] + list(new)
    assert sorted(map(_canon, out)) == sorted(map(_canon, rows))
    assert list((root / "spool").iterdir()) == []   # 两个目录都删净


def test_sibling_spool_dirs_cleared_at_start(tmp_path):
    # review-2202 R1-7:别的源留下的暂存目录,轮首一并清;meta 里
    # 没有在途登记的都清(review-2202 R2-1)。
    root = tmp_path / "ret"
    sibling = _spool.spool_dir(root, "gone_source")
    sibling.mkdir(parents=True)
    (sibling / "00.jsonl.gz").write_bytes(b"junk")
    rows = _random_rows(10)
    out = list(_spool.sorted_rows(
        iter(rows), _spool.spool_dir(root, "live_source")))
    assert sorted(map(_canon, out)) == sorted(map(_canon, rows))
    assert not sibling.exists()
    assert list((root / "spool").iterdir()) == []   # 只剩空父目录


def _alive_round_rec() -> dict:
    import os

    import psutil
    return {"pid": os.getpid(),
            "pid_created": psutil.Process().create_time()}


def _write_meta_in_progress(root: Path, source: str, rec: dict) -> None:
    from ipdb._hashretention import _layout
    meta = _layout.read_meta(root)
    meta.setdefault("in_progress", {})[source] = rec
    _layout.write_meta(root, meta)


def test_sibling_with_live_in_progress_round_kept(tmp_path):
    # review-2202 R2-1:apply_round 批间让渡窗口(#2170 yield_lock)
    # 里别的进程可能开着在途轮,活属主的兄弟目录不能清——清了它
    # 下一桶读回就 FileNotFoundError,整轮白跑。
    root = tmp_path / "ret"
    sibling = _spool.spool_dir(root, "in_flight")
    sibling.mkdir(parents=True)
    (sibling / "00.jsonl.gz").write_bytes(b"junk")
    _write_meta_in_progress(root, "in_flight", _alive_round_rec())
    rows = _random_rows(10)
    out = list(_spool.sorted_rows(
        iter(rows), _spool.spool_dir(root, "live_source")))
    assert sorted(map(_canon, out)) == sorted(map(_canon, rows))
    assert sibling.exists()


def test_sibling_with_dead_owner_in_progress_cleared(tmp_path):
    # 登记在但属主已死(pid/启动时刻不匹配 = round_owner_alive False)
    # → 崩溃残留,照清。
    root = tmp_path / "ret"
    sibling = _spool.spool_dir(root, "dead_round")
    sibling.mkdir(parents=True)
    rec = _alive_round_rec()
    rec["pid_created"] += 1.0
    _write_meta_in_progress(root, "dead_round", rec)
    rows = _random_rows(10)
    list(_spool.sorted_rows(
        iter(rows), _spool.spool_dir(root, "live_source")))
    assert not sibling.exists()


def test_unreadable_meta_skips_sibling_clear(tmp_path):
    # review-2202 R2-1:读 meta 抛异常这一轮什么都不清也不抛——
    # 宁可留目录给下一轮,不能让清目录毁掉本轮。
    from ipdb._hashretention import _layout
    root = tmp_path / "ret"
    sibling = _spool.spool_dir(root, "anyone")
    sibling.mkdir(parents=True)
    _layout.meta_path(root).write_text("not json", encoding="utf-8")
    rows = _random_rows(10)
    out = list(_spool.sorted_rows(
        iter(rows), _spool.spool_dir(root, "live_source")))
    assert sorted(map(_canon, out)) == sorted(map(_canon, rows))
    assert sibling.exists()


# ── T5 心跳 ──────────────────────────────────────────────────

def test_seed_heartbeat_sink_passes_spill_and_sort_read(tmp_path, caplog):
    # review-2202 R1-3:播种出口放行 spill / sort-read,否则开关开时
    # 播种线程里第一遍整段零进度日志。
    import logging

    from ipdb._hashretention._hook import _seed_heartbeat_sink
    with caplog.at_level(logging.INFO, logger="ipdb._hashretention._hook"):
        _seed_heartbeat_sink("spill 10000", root=tmp_path)
        _seed_heartbeat_sink("sort-read 20000", root=tmp_path)
        _seed_heartbeat_sink("plan 10000", root=tmp_path)   # S2a:plan 扫描段放行(#2357)
        _seed_heartbeat_sink("compact 5", root=tmp_path)   # 别的车道仍拦
    msgs = [r.getMessage() for r in caplog.records]
    assert any("spill 10000" in m for m in msgs)
    assert any("sort-read 20000" in m for m in msgs)
    assert any("plan 10000" in m for m in msgs)
    assert not any("compact" in m for m in msgs)

def test_both_stage_heartbeats_emitted(tmp_path, monkeypatch):
    seen: list[str] = []
    prev = _db.set_stage_sink(seen.append)
    try:
        out = list(_spool.sorted_rows(iter(_random_rows(20_000)),
                                      tmp_path / "spool",
                                      heartbeat_interval_s=0))
    finally:
        _db.set_stage_sink(prev)
    assert len(out) == 20_000
    stages = {s.split()[0] for s in seen}
    assert "spill" in stages
    assert "sort-read" in stages


# ── T7 开关缺省 ────────────────────────────────────────────────

def test_sorted_feed_switch(tmp_path, monkeypatch):
    # #2267:缺省改为开(所有者 2027-01-01 裁,rulings Q2);`=0` 仍是回退口。
    from ipdb._hashretention._hook import sorted_feed_enabled
    monkeypatch.delenv("IP_RADAR_RETENTION_SORTED_FEED", raising=False)
    assert sorted_feed_enabled() is True
    for v in ("1", "yes", "true", "on"):
        monkeypatch.setenv("IP_RADAR_RETENTION_SORTED_FEED", v)
        assert sorted_feed_enabled() is True, v
    for v in ("0", "false", "no", "off", ""):
        monkeypatch.setenv("IP_RADAR_RETENTION_SORTED_FEED", v)
        assert sorted_feed_enabled() is False, v


# ── T6 端到端:开与关同输入各归档一轮 ──────────────────────────

def _dump_tables(root: Path):
    r = RetentionReader(root)
    try:
        stats: dict = {}
        ev: dict = {}
        with r._env.begin() as txn:
            for k, v in txn.cursor(db=r._stats_db):
                stats[k] = decode_stats(bytes(v))
            for k, v in txn.cursor(db=r._ev_db):
                ev[k] = bytes(v)
        return stats, ev
    finally:
        r.close()


def _raw_lines(root: Path, source: str) -> list[str]:
    raw_dir = root / "raw" / source
    lines: list[str] = []
    for p in sorted(raw_dir.glob("*.jsonl.gz")):
        with gzip.open(p, "rt", encoding="utf-8") as fh:
            lines.extend(fh)
    return lines


def _archive_round(src, root: Path, monkeypatch, env_value: str):
    # #2267:未设 = 缺省开,「关」的那轮必须显式 setenv("0")。
    monkeypatch.setenv("IP_RADAR_RETENTION_SORTED_FEED", env_value)
    store = RetentionStore(root, compaction_min_bytes=1 << 40)
    rep = archive_source_keys(src, root=root, round_at=FIXED_NOW, store=store)
    assert rep is not None
    return rep


def test_end_to_end_sorted_feed_matches_unsorted(tmp_path, monkeypatch):
    # 关的那轮先跑:保证「关」就是改动前行为
    rows_hash = [(f"md5:{i:032x}", _Ev({"classification_type": "c2-server",
                                        "verdict": "malicious", "i": i}))
                 for i in range(200)]
    rows_hash += [(f"sha256:{i:064x}", _Ev({"classification_type": "c2-server",
                                            "verdict": "malicious",
                                            "i": 1_000 + i}))
                  for i in range(200)]
    (tmp_path / "off").mkdir(parents=True)
    src_off = _FakeSrc(tmp_path / "off", rows_hash)
    staged = _strkeys.stage_keys(src_off)
    assert staged is not None
    staged.commit()

    root_off = tmp_path / "off" / "hash-retention"
    rep_off = _archive_round(src_off, root_off, monkeypatch, "0")

    # 开的那轮:同一批键,另一个源的键库
    (tmp_path / "on").mkdir(parents=True)
    src_on = _FakeSrc(tmp_path / "on", rows_hash)
    staged = _strkeys.stage_keys(src_on)
    assert staged is not None
    staged.commit()
    root_on = tmp_path / "on" / "hash-retention"
    rep_on = _archive_round(src_on, root_on, monkeypatch, "1")

    # 计数字段相等
    for f in ("new", "changed", "unchanged", "rows", "skipped"):
        assert getattr(rep_off, f) == getattr(rep_on, f), f

    # 原始文件解压后逐行排序比较(行序允许变)
    off_lines_in_order = _raw_lines(root_off, src_off.name)
    on_lines_in_order = _raw_lines(root_on, src_on.name)   # 写入序,给 raw_line 用
    # #2267 r2 评审 P2-N1:等价断言比的是排序后的行,对顺序不敏感,补一条对顺序敏感的断言钉住「关轮确实没排」
    assert off_lines_in_order != on_lines_in_order
    off_lines = sorted(off_lines_in_order)
    on_lines = sorted(on_lines_in_order)
    assert off_lines == on_lines
    assert off_lines                          # 确实写了行

    # 两边 verify 都退 0
    for root in (root_off, root_on):
        rc, lines = verify(root)
        assert rc == 0 and all("0 missing" in ln for ln in lines), (rc, lines)

    # 证据表逐键逐值相等;统计表除 raw_line 外逐字段相等
    stats_off, ev_off = _dump_tables(root_off)
    stats_on, ev_on = _dump_tables(root_on)
    assert ev_off == ev_on
    assert set(stats_off) == set(stats_on)
    for k, s0 in stats_off.items():
        s1 = stats_on[k]
        d0 = s0._replace(raw_line=0)
        d1 = s1._replace(raw_line=0)
        assert d0 == d1, k
        # raw_line 只随行序变:指向的那一行确实是该哈希的行
        key_text = _decode_stats_key(k)
        assert key_text in on_lines_in_order[s1.raw_line], \
            (key_text, s1.raw_line)


def _decode_stats_key(raw: bytes) -> str:
    from ipdb._hashretention._layout import decode_hash_key
    algo_key, sid = decode_hash_key(raw)
    return algo_key


# ── T8 内存 ────────────────────────────────────────────────────

def test_sorted_rows_memory_under_96mb(tmp_path):
    # 每行塞一个约 12.5 KB 的字段(review-2202 R2-4/R3-2):整轮常驻的
    # 变异(第二遍把各桶 keyed 全攒住)实测峰值 156 MB(攒的是解压后、
    # 未 JSON 解码的 payload 切片,10,000 行 × 约 12.9 KB ≈ 123 MiB
    # 四桶 payload + 当前桶瞬时 data ≈ 31 MiB)而红;逐桶版实测峰值
    # 75 MB,余量 21 MB。评审原提的 filler 32768 实测不成立:好路径
    # 自己就 165 MB 红——_read_bucket 整桶读回(data + payload 切片各
    # 一份,桶 00 有 2500 行 × 约 34 KB ≈ 165 MB 瞬时),好路径峰值
    # ≈ 2 × 最大桶、变异峰值 ≈ 4 × 最大桶(4 是这份夹具的非空桶数:
    # 四算法各一桶,非通用常数),故 filler 取两界间最远的 12800
    # (2026-12-30 实测,阈值 96 MB 不动)。行在 tracemalloc.start()
    # 之前建好,不计入;产出逐条消费不攒列表。第一遍多压,CI 多一两秒。
    filler = "x" * 12800
    rows = _random_rows(10_000)
    for row in rows:
        row["e"]["note"] = filler
    tracemalloc.start()
    _base, _ = tracemalloc.get_traced_memory()
    n = 0
    for _row in _spool.sorted_rows(iter(rows), tmp_path / "spool"):
        n += 1
    _cur, peak = tracemalloc.get_traced_memory()
    tracemalloc.stop()
    assert n == len(rows)
    # 阈值 96 MB 而非原任务书的 32 MB:256 个 gzip 句柄各带一份 zlib
    # 压缩器状态,隔离测 256 个 zlib.compressobj = +65 MB、256 个普通
    # open 句柄只有 +1.2 MB,本测试实测约 75 MB(handle 地板主导),
    # 与任务书附录 B 的「匿名内存 +80 MB」一致;任务书内两处要求互斥,
    # 按所有者裁定 A 收(2026-12-29 23:49)。
    assert peak - _base < 96 * 1024 * 1024


def test_map_size_max_is_32gib():
    """#2158 裁决 Q8(2026-12-29 23:50):留档库映射上限 8→32 GiB。

    32 GiB 是所有者裁的值(设计稿早稿的 64 GiB 作废);不改会在约
    3-6 个月后 apply_round 翻倍到顶抛 RetentionError 整轮失败。钉死
    常量,有人改回去这条就红。
    """
    from ipdb._hashretention import _layout

    assert _layout.MAP_SIZE_MAX == 32 * 1024 * 1024 * 1024
    assert _layout.MAP_SIZE_START < _layout.MAP_SIZE_MAX
