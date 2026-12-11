"""_raw:多段 gzip 追加、读、尾部半段识别与截掉;两轮跨 UTC 午夜
(H1 用例 13 前半、7;任务书 §9)。用例 13 的 verify / 再跑一轮半段在
test_hashretention_store.py。"""
import gzip
from datetime import date, datetime, timezone

from ipdb._hashretention._raw import RawWriter, count_lines, raw_line, read_raw, truncate_partial_tail
from ipdb._hashretention._store import RetentionStore
from ipdb._hashretention._layout import day_number, read_meta


def _ev(i, **extra):
    e = {"classification_type": "malware", "verdict": "malicious",
         "malware_name": f"fam{i}", "confidence": 100,
         "first_seen": "2026-10-01 17:39:09"}
    e.update(extra)
    return e


def _k(i):
    return "sha256:" + f"{i:064x}"


def test_case13_read_reports_partial_tail_keeps_prior_rows(tmp_path):
    f = tmp_path / "r.jsonl.gz"
    w = RawWriter(f)
    w.write(_k(1), _ev(1), "2026-12-11T00:00:00Z")
    w.write(_k(2), _ev(2), "2026-12-11T00:00:00Z")
    w.close()
    # 追加一个只写了一半的成员(模拟进程被杀)
    member = gzip.compress(raw_line(_k(3), _ev(3), "2026-12-11T00:00:00Z"))
    with open(f, "ab") as g:
        g.write(member[:12])
    size = f.stat().st_size
    rr = read_raw(f)
    assert len(rr.rows) == 2                                   # 前面的行照常给出
    assert rr.rows[0]["k"] == _k(1) and rr.rows[1]["k"] == _k(2)
    assert rr.tail is not None
    off, n = rr.tail
    assert n == 12 and off == size - 12                        # 从哪个字节起、多少字节
    assert rr.bad_lines == 0
    # 截掉半段
    assert truncate_partial_tail(f) == 12
    rr = read_raw(f)
    assert len(rr.rows) == 2 and rr.tail is None and rr.bad_lines == 0


def test_case13_truncate_noop_on_clean_file(tmp_path):
    f = tmp_path / "clean.jsonl.gz"
    w = RawWriter(f)
    w.write(_k(1), _ev(1), "2026-12-11T00:00:00Z")
    w.close()
    assert truncate_partial_tail(f) == 0
    assert truncate_partial_tail(tmp_path / "nope.jsonl.gz") == 0


def test_case13_two_members_append_then_read(tmp_path):
    """gzip 多段拼接:两个成员一次读出;行号计数器连续。"""
    f = tmp_path / "m.jsonl.gz"
    w = RawWriter(f, start_line=7)          # 模拟文件里已有 7 行
    assert w.write(_k(1), _ev(1), "2026-12-11T00:00:00Z") == 7
    w.flush()                               # 修批 P1-1:flush 结束当前成员(一批一段)
    rr = read_raw(f)
    assert len(rr.rows) == 1 and rr.tail is None    # 成员已完整可读(旧口径不结束成员 → 红)
    assert w.write(_k(2), _ev(2), "2026-12-11T00:00:00Z") == 8   # 下一行惰性开新成员
    w.close()
    rr = read_raw(f)
    assert len(rr.rows) == 2 and rr.tail is None
    assert count_lines(f) == 2


def test_case7_rounds_across_utc_midnight_hit_two_files(tmp_path):
    root = tmp_path / "hr"
    store = RetentionStore(root)
    t1 = datetime(2026, 12, 10, 23, 59, 30, tzinfo=timezone.utc)
    t2 = datetime(2026, 12, 11, 0, 1, 0, tzinfo=timezone.utc)
    rep1 = store.apply_round("s", t1, [{"k": _k(1), "e": _ev(1)}])
    rep2 = store.apply_round("s", t2, [{"k": _k(1), "e": _ev(1, last_seen="2026-12-11 00:00:30Z")}])
    f1 = root / "raw" / "s" / "2026-12-10.jsonl.gz"
    f2 = root / "raw" / "s" / "2026-12-11.jsonl.gz"
    assert f1.exists() and f2.exists()       # 落在两个日期文件里
    assert len(read_raw(f1).rows) == 1
    assert len(read_raw(f2).rows) == 1
    # raw_day / raw_line 各指各的(统计表存的是最新一组的位置)
    from ipdb._hashretention._store import RetentionReader
    with RetentionReader.open(root) as rd:
        (name, sv, ev) = rd.lookup(_k(1))[0]
    assert name == "s"
    assert sv.raw_day == day_number(date(2026, 12, 11))
    assert sv.raw_line == 0
    assert rep1.raw_lines == 1 and rep2.raw_lines == 1
    # 修批 P2-8:值级断言(原来是 len > 0)
    assert read_meta(root)["sources"]["s"]["round_at"] == "2026-12-11T00:01:00Z"
