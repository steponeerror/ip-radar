"""#2016 compact 子命令:--dry-run 判定、真压实换纪元、锁忙退 3、在途活退 4。

退码契约:0 成功 / 1 失败(JSON ok:false)/ 3 锁等不到(RetentionBusy)/
4 有活着的在途归档轮拒绝。先红后绿:实现前本文件整组红(子命令不存在,
argparse 退出 2 被当作失败证据)。
"""
import fcntl
import json
import os
import pytest
from datetime import datetime, timezone

from ipdb._sources import _lmdb
from ipdb._hashretention._layout import index_base, read_meta
from ipdb._hashretention._store import RetentionStore

T1 = datetime(2026, 12, 11, 4, 10, 0, tzinfo=timezone.utc)


def _ev(i, **extra):
    e = {"classification_type": "malware", "verdict": "malicious",
         "malware_name": f"fam{i}", "confidence": 100,
         "first_seen": "2026-10-01 17:39:09"}
    e.update(extra)
    return e


def _k(i):
    return "sha256:" + f"{i:064x}"


def _run(capsys, argv):
    """跑 CLI,回 (退码, 解析后的 stdout 末行 JSON)。"""
    from ipdb._hashretention.__main__ import main
    code = main(argv)
    res = capsys.readouterr()
    out = res.out.strip().splitlines()
    # 退 3(RetentionBusy)走与 rebuild 同口径的 stderr busy: 行,无 JSON
    if not out:
        return code, None, res.err
    return code, json.loads(out[-1]), res.err


def _epoch_dirs(root):
    base = index_base(root)
    return sorted(int(p.name.split(".")[-1]) for p in base.parent.iterdir()
                  if p.is_dir() and p.name.startswith(base.name + "."))


def test_compact_dry_run_reports_needs_false(tmp_path, capsys):
    """(a) 不需要压实的库:--dry-run 打 needs:false、退 0、不换纪元。"""
    root = tmp_path / "hr"
    RetentionStore(root).apply_round(
        "s", T1, [{"k": _k(1), "e": _ev(1)}])
    code, payload, _err = _run(capsys, ["compact", "--root", str(root),
                                    "--dry-run"])
    assert code == 0
    assert payload["ok"] is True and payload["dry_run"] is True
    assert payload["needs"] is False
    assert payload["epoch"] == 1
    assert payload["file_pages"] > 0 and payload["used_pages"] > 0
    assert _epoch_dirs(root) == [1]          # 干跑不动纪元


def test_compact_switches_epoch_and_keeps_count(tmp_path, capsys):
    """(b) 对照 test_case18 的钉法:压完 ptr 指向新纪元、旧纪元目录删掉、
    条数不变、数据可查。构造「需要压实但自动触发没跑」的库:阈值抬到
    永不命中(不动 apply_round 自动触发逻辑一行)。"""
    root = tmp_path / "hr"
    # compaction_min_bytes 抬到天文数字:自动触发永不命中,人工 CLI 才压
    store = RetentionStore(root, compaction_min_bytes=10 ** 15)
    big = [{"k": _k(i), "e": _ev(i, blob="y" * 900)} for i in range(4000)]
    store.apply_round("s", T1, iter(big))
    small = [{"k": _k(i), "e": _ev(i, blob="z")} for i in range(4000)]
    store.apply_round("s", T1, iter(small))
    assert _epoch_dirs(root) == [1]          # 前提:自动触发没跑
    code, payload, _err = _run(capsys, ["compact", "--root", str(root)])
    assert code == 0
    assert payload["ok"] is True
    assert payload["old_epoch"] == 1 and payload["new_epoch"] > 1
    assert payload["before_bytes"] > 0 and payload["after_bytes"] > 0
    assert payload["elapsed_s"] >= 0
    ptr = _lmdb.read_ptr(index_base(root))
    assert ptr == payload["new_epoch"]
    assert _epoch_dirs(root) == [ptr]        # 旧纪元目录删掉
    cp = _lmdb.count_path(index_base(root))
    assert int(cp.read_text().strip()) == 4000
    from ipdb._hashretention._store import RetentionReader
    with RetentionReader.open(root) as rd:
        hits = rd.lookup(_k(5))
        assert len(hits) == 1 and hits[0][2][0]["blob"] == "z"


def test_compact_lock_busy_exits_3(tmp_path, capsys):
    """(c) 锁被外部持有:等不到退 3,不换纪元。"""
    root = tmp_path / "hr"
    RetentionStore(root).apply_round(
        "s", T1, [{"k": _k(1), "e": _ev(1)}])
    root.mkdir(parents=True, exist_ok=True)
    fd = os.open(root / "lock", os.O_CREAT | os.O_RDWR, 0o644)
    try:
        fcntl.flock(fd, fcntl.LOCK_EX)       # 外部持有者不放手
        code, _payload, err = _run(capsys, ["compact", "--root", str(root),
                                            "--wait-s", "0.2"])
        assert code == 3
        assert "busy:" in err                        # 与 rebuild 同口径
        assert _epoch_dirs(root) == [1]
    finally:
        fcntl.flock(fd, fcntl.LOCK_UN)
        os.close(fd)


def test_compact_refuses_alive_in_flight_round(tmp_path, capsys):
    """(d) meta 里有活着的在途归档登记(pid 是自己、启动时刻一致):
    拒绝并退 4,不换纪元。"""
    import psutil
    from ipdb._hashretention._layout import write_meta
    root = tmp_path / "hr"
    RetentionStore(root).apply_round(
        "s", T1, [{"k": _k(1), "e": _ev(1)}])
    meta = read_meta(root)
    meta["in_progress"] = {"s": {"epoch": 1, "round_at": "2026-12-11T04:10:00Z",
                                 "pid": os.getpid(),
                                 "pid_created": psutil.Process().create_time()}}
    write_meta(root, meta)
    code, payload, _err = _run(capsys, ["compact", "--root", str(root),
                                    "--wait-s", "0.2"])
    assert code == 4
    assert payload["ok"] is False and "s" in payload["error"]
    assert _epoch_dirs(root) == [1]


def test_compact_dry_run_does_not_take_lock(tmp_path, capsys):
    """(#2042 评审 P2-2) 锁被外部持有时 dry-run 照常跑:不持 exclusive、
    退 0、不动纪元与 ptr。照用例 c 的写法占住 <root>/lock。"""
    root = tmp_path / "hr"
    RetentionStore(root).apply_round(
        "s", T1, [{"k": _k(1), "e": _ev(1)}])
    ptr_before = _lmdb.read_ptr(index_base(root))
    fd = os.open(root / "lock", os.O_CREAT | os.O_RDWR, 0o644)
    try:
        fcntl.flock(fd, fcntl.LOCK_EX)       # 外部持有者不放手
        code, payload, _err = _run(capsys, ["compact", "--root", str(root),
                                            "--dry-run", "--wait-s", "0"])
        assert code == 0
        assert payload["ok"] is True and payload["dry_run"] is True
        assert _epoch_dirs(root) == [1]
        assert _lmdb.read_ptr(index_base(root)) == ptr_before
    finally:
        fcntl.flock(fd, fcntl.LOCK_UN)
        os.close(fd)


def test_compact_dry_run_derived_fields(tmp_path, capsys):
    """(#2042 评审 P2-1) dry-run 打 page_size / fill_ratio / est_after_bytes
    三个派生字段(只读不写)。"""
    root = tmp_path / "hr"
    RetentionStore(root).apply_round(
        "s", T1, [{"k": _k(1), "e": _ev(1)}])
    code, payload, _err = _run(capsys, ["compact", "--root", str(root),
                                    "--dry-run"])
    assert code == 0
    assert payload["page_size"] > 0
    assert 0 < payload["fill_ratio"] <= 1
    assert payload["est_after_bytes"] == payload["used_pages"] * payload["page_size"]


def test_compact_dry_run_on_empty_root_exits_1(tmp_path, capsys):
    """(#2042 评审 P3-1) 空目录 dry-run:退 1,stdout 末行 ok:false。"""
    root = tmp_path / "hr"
    root.mkdir()
    code, payload, _err = _run(capsys, ["compact", "--root", str(root),
                                    "--dry-run"])
    assert code == 1
    assert payload["ok"] is False


def test_compact_dry_run_needs_true_when_monkeypatched(tmp_path, capsys,
                                                       monkeypatch):
    """(#2042 评审 P3-1) needs_compaction 回 True 时 dry-run 打 needs:true
    (钉住 needs 不是硬编码 False)。"""
    from ipdb._hashretention import __main__ as cli_mod
    root = tmp_path / "hr"
    RetentionStore(root).apply_round(
        "s", T1, [{"k": _k(1), "e": _ev(1)}])
    monkeypatch.setattr(cli_mod, "needs_compaction",
                        lambda env, sdb, ev, **k: True)   # **k: dry-run 现传 factor=(review-2350 P2-1)
    code, payload, _err = _run(capsys, ["compact", "--root", str(root),
                                    "--dry-run"])
    assert code == 0
    assert payload["needs"] is True


def test_compact_wait_s_rejects_non_finite_and_out_of_range(tmp_path, capsys):
    """(#2042 评审 P3-2) --wait-s 拒 nan / inf / 负数 / 超 3600:
    argparse 退 2。"""
    root = tmp_path / "hr"
    RetentionStore(root).apply_round(
        "s", T1, [{"k": _k(1), "e": _ev(1)}])
    for bad in ("nan", "inf", "-1", "3601"):
        with pytest.raises(SystemExit) as ei:
            _run(capsys, ["compact", "--root", str(root),
                          "--dry-run", "--wait-s", bad])
        assert ei.value.code == 2, bad


def test_compact_no_index_leaves_no_lock_file(tmp_path, capsys):
    """(#2042 评审 P3-3) 路径写错(no index)在拿锁之前报:退 1,且
    --root 目录里没有 lock 文件(也不建目录)。"""
    root = tmp_path / "hr"
    code, payload, _err = _run(capsys, ["compact", "--root", str(root)])
    assert code == 1
    assert payload["ok"] is False
    assert not (root / "lock").exists()
