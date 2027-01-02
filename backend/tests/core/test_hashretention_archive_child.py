"""#2195 原型 P3:归档轮挪到子进程车道(开关 IP_RADAR_RETENTION_ARCHIVE_SUBPROCESS,
缺省关)。钉三层:
- C1 对照:主进程开着留档写环境时,同进程 lookup_all 抛 RetentionUnavailable
  (改动前每次归档期间都发生、留档行被静默丢的病);
- C2–C5 / C9:子进程监督协议(假命令测 OK / 非 0 退 / stop 终止 / 停顿线 / stop_seed);
- C6 / C7 / C10:真子进程端到端(一轮跑完可查、SIGTERM 写死哨兵后下一轮续做;
  C10 走生产接线的 stop_seed 双 SIGTERM 路);
- C8:开关缺省关 = 走进程内 archive_source_keys,行为不变;
- C11(#2344):SIGTERM 恰落在 GzipFile._write_raw 写入临界区时,处理器只置
  停止旗标不抛,归档文件仍严格可读、下一轮不再 RetentionError。

私源、证据桩与建库写法照 tests/core/test_strkeys.py 与
test_hashretention_hook.py 的 test_streaming_archive_memory_growth_under_64mb。
"""
import gzip
import logging
import os
import signal
import subprocess
import sys
import threading
import time
from datetime import datetime, timezone
from pathlib import Path

import psutil
import pytest

from ipdb import _revindex, _strkeys, _tasks
from ipdb._hashretention import _hook, _raw
from ipdb._hashretention._layout import (MAP_SIZE_START, RetentionUnavailable,
                                         default_root, index_base, lag_path,
                                         progress_path, read_meta)
from ipdb._hashretention._query import lookup_all
from ipdb._hashretention._store import RetentionStore, verify

from tests.core.test_strkeys import _Ev, _FakeSrc

FIXED_NOW = datetime(2026, 12, 29, 12, 0, tzinfo=timezone.utc)
SWITCH = "IP_RADAR_RETENTION_ARCHIVE_SUBPROCESS"


def _hash_rows(n):
    return [(f"md5:{i:032x}", _Ev({"classification_type": "c2-server",
                                   "verdict": "malicious"}))
            for i in range(n)]


def _stage(tmp_path, rows):
    monkey_src = _FakeSrc(tmp_path, rows)
    staged = _strkeys.stage_keys(monkey_src)
    assert staged is not None
    staged.commit()
    return monkey_src


@pytest.fixture(autouse=True)
def _no_revindex(monkeypatch):
    monkeypatch.setenv(_revindex.SWITCH_ENV, "0")   # 照 64MB 用例口径,关反查索引


def _wait_registered(deadline_s):
    """#2340(评审 review-2345 抽取):轮询等子进程登记进 _archive_children
    (锁内查非空,步 0.05 秒)。到 deadline 直接返回;调用方自行决定登记
    没出现怎么处置。只服务本 diff 新增的等待;存量两份(c4 下半段、c9)
    写法不同,不动(评审候选清单)。"""
    deadline = time.monotonic() + deadline_s
    while time.monotonic() < deadline:
        with _hook._archive_children_lock:
            if _hook._archive_children:
                return
        time.sleep(0.05)


def test_c1_write_env_blocks_same_process_lookup(tmp_path):
    """对照:写环境开着时同进程 lookup_all 抛 RetentionUnavailable;关了再查成功。"""
    src = _stage(tmp_path, _hash_rows(5))
    root = tmp_path / "hash-retention"
    rep = _hook.archive_source_keys(src, root=root, round_at=FIXED_NOW,
                                    store=RetentionStore(root))
    assert rep is not None
    key = _hash_rows(1)[0][0]
    from ipdb._sources import _lmdb as _db
    ep_dir = _db.env_dir(index_base(root), 1)
    from ipdb._hashretention._index import open_env_write
    env, _sdb, _edb = open_env_write(ep_dir, MAP_SIZE_START)
    try:
        with pytest.raises(RetentionUnavailable):
            lookup_all(root, key)
    finally:
        env.close()
    assert lookup_all(root, key)        # 关掉写环境后照常可查


def test_c2_protocol_ok_line(tmp_path):
    src = _stage(tmp_path, _hash_rows(1))
    argv = [sys.executable, "-c", "print('OK {}')"]
    rep = _hook.archive_in_subprocess(
        src, root=tmp_path / "rr", argv=argv)
    assert rep == {}


def test_c3_protocol_failure_nonzero_exit(tmp_path, caplog):
    src = _stage(tmp_path, _hash_rows(1))
    argv = [sys.executable, "-c",
            "import sys; sys.stderr.write('Traceback (most recent call "
            "last):\\nboom\\n'); sys.exit(3)"]
    with caplog.at_level(logging.ERROR,
                         logger="ipdb._hashretention._hook"):
        rep = _hook.archive_in_subprocess(
            src, root=tmp_path / "rr", argv=argv)
    assert rep is None
    assert any(r.levelno == logging.ERROR and "boom" in r.getMessage()
               for r in caplog.records)


def test_c4_stop_event_terminates_child(tmp_path):
    src = _stage(tmp_path, _hash_rows(1))
    argv = [sys.executable, "-c", "import time; time.sleep(60)"]
    stop_event = threading.Event()

    # #2340:停发不再用 Timer(0.5) 赌固定冷启时长;停发等登记 = 与生产
    # 关停同前提(生产 stop_seed 只 terminate 登记过的子进程)。改等子进程
    # 登记进 _archive_children 再停——与下半段同一明确信号;deadline
    # 10 秒防挂死(登记没出现照样置停,用例红在 rep is None,暴露的
    # 正是「登记没发生」)。
    def _stop_when_registered():
        _wait_registered(10)
        stop_event.set()

    threading.Thread(target=_stop_when_registered, daemon=True).start()
    t0 = time.monotonic()
    rep = _hook.archive_in_subprocess(
        src, root=tmp_path / "rr", argv=argv, stop_event=stop_event)
    elapsed = time.monotonic() - t0
    assert rep is None
    assert elapsed < 5.0
    # R1-7:断言要在子进程还活着时抓 pid(同步返回后 finally 已摘登记,
    # 事后看 _archive_children 恒为空,断言空转)。
    t = threading.Thread(
        target=lambda: _hook.archive_in_subprocess(
            src, root=tmp_path / "rr", argv=argv, stop_event=stop_event))
    t.start()
    deadline = time.monotonic() + 5
    with _hook._archive_children_lock:
        while not _hook._archive_children and time.monotonic() < deadline:
            _hook._archive_children_lock.release()
            time.sleep(0.05)
            _hook._archive_children_lock.acquire()
        pids = list(_hook._archive_children)
    assert pids
    t.join(timeout=10)
    assert not t.is_alive()
    assert all(not psutil.pid_exists(p) for p in pids)


def test_c5_quiet_line_kills_silent_child(tmp_path, monkeypatch, caplog):
    monkeypatch.setenv("IP_RADAR_REBUILD_QUIET_MAX_MIN", "0.02")  # ≈1.2 秒
    src = _stage(tmp_path, _hash_rows(1))
    argv = [sys.executable, "-c",
            "print('hi', flush=True); import time; time.sleep(60)"]
    with caplog.at_level(logging.ERROR,
                         logger="ipdb._hashretention._hook"):
        t0 = time.monotonic()
        rep = _hook.archive_in_subprocess(
            src, root=tmp_path / "rr", argv=argv)
        elapsed = time.monotonic() - t0
    assert rep is None
    assert elapsed < 15.0
    assert any("静默" in r.getMessage() for r in caplog.records)


def test_c6_end_to_end_subprocess_round(tmp_path, monkeypatch):
    """开关开 + 真子进程:一轮跑完、父进程查得到、verify 过、无残留登记。"""
    monkeypatch.setenv(SWITCH, "1")
    src = _stage(tmp_path, _hash_rows(20))
    root = tmp_path / "hash-retention"
    seeded = _hook.seed_unarchived_sources([src], root=root)
    assert seeded == [src.name]
    key = _hash_rows(1)[0][0]
    assert lookup_all(root, key)
    code, _lines = verify(root)
    assert code == 0
    assert not lag_path(root).exists()
    meta = read_meta(root)
    assert not meta.get("in_progress")


def test_c7_sigterm_writes_dead_sentinel_then_resume(tmp_path, monkeypatch):
    """慢轮对子进程发 stop(SIGTERM):登记写成死哨兵(pid 0)或已清,
    下一轮能续做完。"""
    monkeypatch.setenv(SWITCH, "1")
    rows = _hash_rows(200_000)
    src = _stage(tmp_path, rows)
    root = tmp_path / "hash-retention"
    stop_event = threading.Event()
    result: dict = {}

    def _run():
        result["rep"] = _hook.archive_in_subprocess(
            src, root=root, stop_event=stop_event)

    t = threading.Thread(target=_run, daemon=True)
    t.start()
    # 等子进程真的进了 apply_round 的归档循环再停:进度旁证(第一组处理
    # 完才写)落盘 = 稳在 try: 里。20 万组离轮尾还剩数秒,远长于
    # 「stop_event 置位 → 监督轮询 ≤1s → terminate」的延迟(3 万组时
    # CI 快机整轮抢在 terminate 之前跑完,成功轮清了登记,下一轮无事
    # 可续做,CI #557 实红 seeded == []);不取 30 万组是 backend job
    # 20 分钟超时帽下留余量(master 头 18 分钟,3 万→30 万把 job 顶到
    # 20:15 被取消)。
    deadline = time.monotonic() + 120
    while time.monotonic() < deadline:
        try:
            meta = read_meta(root)
        except Exception:                # noqa: BLE001 — meta 还没落盘
            meta = {}
        if isinstance(meta.get("in_progress"), dict) \
                and src.name in meta["in_progress"] \
                and progress_path(root).exists():
            break
        time.sleep(0.05)   # #2340:轮询步压到 0.05(信号本身已确定性)
    else:
        pytest.fail(f"child never wrote in_progress journal + progress file; meta={meta} pf={progress_path(root).exists()}")
    stop_event.set()
    t.join(timeout=120)
    assert not t.is_alive()
    assert result["rep"] is None
    meta = read_meta(root)
    rec = (meta.get("in_progress") or {}).get(src.name)
    assert rec is None or rec.get("pid") == 0
    # 下一轮续做完:verify 过,登记清掉。
    seeded = _hook.seed_unarchived_sources([src], root=root)
    assert seeded == [src.name]
    code, _lines = verify(root)
    assert code == 0
    assert not (read_meta(root).get("in_progress") or {})


def test_c10_stop_seed_sigterm_writes_dead_sentinel_then_resume(tmp_path,
                                                                monkeypatch,
                                                                caplog):
    """N3(#2203 四轮):生产接线 = stop_seed 先置事件再 terminate,
    监督线程最迟 1 秒后在轮询路径再 terminate 一次——子进程吃到两次
    SIGTERM。#2344 起处理器(_signal_to_stop_flag)只置停止旗标、置旗幂等,
    第二次 SIGTERM 再置一次无害;登记写成死哨兵(pid 0)或已清,下一轮能
    续做完。"""
    monkeypatch.setenv(SWITCH, "1")
    rows = _hash_rows(30_000)
    src = _stage(tmp_path, rows)
    root = tmp_path / "hash-retention"
    stop_event = threading.Event()
    result: dict = {}

    def _run():
        result["rep"] = _hook.archive_in_subprocess(
            src, root=root, stop_event=stop_event)

    t = threading.Thread(target=_run, daemon=True)
    t.start()
    # 等子进程真的进了 apply_round 的归档循环再停:in_progress 登记落盘
    # 只证明进了锁内,stop_seed 立刻 terminate 可能还打在登记写完之后、
    # try: 入口之前(那段没有哨兵补写,登记留活 pid 是设计内行为)——
    # 再等进度旁证(第一组处理完才写)就稳在 try: 里了。
    deadline = time.monotonic() + 60
    while time.monotonic() < deadline:
        try:
            meta = read_meta(root)
        except Exception:                # noqa: BLE001 — meta 还没落盘
            meta = {}
        if isinstance(meta.get("in_progress"), dict) \
                and src.name in meta["in_progress"] \
                and progress_path(root).exists():
            break
        time.sleep(0.05)   # #2340:轮询步压到 0.05(信号本身已确定性)
    else:
        pytest.fail(f"child never wrote in_progress journal + progress file; meta={meta} pf={progress_path(root).exists()}")
    # 生产关停路:stop_seed 先置 _seed_stop(此处同一 Event)再 terminate
    # 子进程;第二次 terminate 来自监督线程的轮询检查点。
    stop_t0 = time.monotonic()
    with caplog.at_level(logging.INFO,
                         logger="ipdb._hashretention._hook"):
        stop_event.set()
        _hook.stop_seed()
        t.join(timeout=120)
    join_elapsed = time.monotonic() - stop_t0
    assert not t.is_alive()
    # review-2349 P2-2:停发到收尸完成必须在 SIGTERM 宽限期内——超期说明
    # 安全点没起作用(子进程卡死在写临界区被 SIGKILL,走 truncate 而非
    # 干净退出)。
    assert join_elapsed < _tasks._TERM_GRACE_S
    assert result["rep"] is None
    # review-2349 P2-2:取消终态信息行要带子进程真实 rc=1——安全点
    # SystemExit(1) 退出(不是 terminate 的 -15),证明 SIGTERM 确实
    # 打进子进程并被处理器转成了干净退出。
    assert any("cancelled (stop_event set) rc=1" in r.getMessage()
               for r in caplog.records)
    meta = read_meta(root)
    rec = (meta.get("in_progress") or {}).get(src.name)
    assert rec is None or rec.get("pid") == 0
    # 下一轮续做完:verify 过,登记清掉。
    seeded = _hook.seed_unarchived_sources([src], root=root)
    assert seeded == [src.name]
    code, _lines = verify(root)
    assert code == 0
    assert not (read_meta(root).get("in_progress") or {})


def test_c8_switch_default_off_uses_inprocess_runner(tmp_path, monkeypatch):
    """开关不设 → seed 走进程内 archive_source_keys(公开名 spy 截获);
    开关开 + runner 显式传 → runner 被调(公开关键字缝)。"""
    src = _stage(tmp_path, _hash_rows(3))
    root = tmp_path / "rr"
    calls: list = []
    real = _hook.archive_source_keys

    def _spy(s, **kw):
        calls.append(s)
        return real(s, **kw)

    monkeypatch.setattr(_hook, "archive_source_keys", _spy)
    assert _hook.seed_unarchived_sources([src], root=root) == [src.name]
    assert calls == [src]               # 走了进程内入口,没起子进程

    calls.clear()
    monkeypatch.setenv(SWITCH, "1")

    def _runner(s, *, root, round_at=None):
        calls.append(s)
        return None

    root2 = tmp_path / "rr2"
    assert _hook.seed_unarchived_sources([src], root=root2,
                                         runner=_runner) == []
    assert calls == [src]


def test_c9_stop_seed_terminates_child(tmp_path, caplog):
    src = _stage(tmp_path, _hash_rows(1))
    argv = [sys.executable, "-c", "import time; time.sleep(60)"]
    result: dict = {}
    # OCR-2203-1:取消判据 = stop_event 置位。生产里 runner 把 _seed_stop
    # 作为 stop_event 接进 archive_in_subprocess(_hook.py runner 闭包),
    # stop_seed 先置它再 terminate;这里用公开 Event 复现同一接线。
    stop_event = threading.Event()

    def _run():
        result["rep"] = _hook.archive_in_subprocess(
            src, root=tmp_path / "rr", argv=argv, stop_event=stop_event)

    with caplog.at_level(logging.INFO,
                         logger="ipdb._hashretention._hook"):
        t = threading.Thread(target=_run, daemon=True)
        t.start()
        deadline = time.monotonic() + 5
        with _hook._archive_children_lock:
            while not _hook._archive_children and time.monotonic() < deadline:
                _hook._archive_children_lock.release()
                time.sleep(0.05)
                _hook._archive_children_lock.acquire()
            pids = list(_hook._archive_children)
        assert pids
        stop_event.set()
        _hook.stop_seed()
        t.join(timeout=30)
    assert not t.is_alive()
    assert result["rep"] is None
    assert all(not psutil.pid_exists(p) for p in pids)
    # R2-1(#2203 评审)+ OCR-2203-1/N1(#2203 四轮):关停走取消终态
    # (事件置位判取消)——不记「failed rc=」,只留「cancelled」的信息行。
    assert not any("failed rc=" in r.getMessage() for r in caplog.records)
    assert any("cancelled (stop_event set)" in r.getMessage()
               for r in caplog.records)


def test_r11_stderr_heartbeat_does_not_hit_quiet_line(tmp_path, monkeypatch,
                                                     caplog):
    """R1-1:子进程心跳经 _child_sink 同时落一行 STAGE 到 stdout——父进程
    静默线只认 stdout,长轮心跳只走 stderr 会在 QUIET_MAX_MIN 后被误杀。
    假子进程每 0.3 秒经真出口打一次心跳(stderr 日志 + stdout STAGE),
    静默线 0.02 分钟(≈1.2 秒),断言不被判停顿、由 stop_event 收尾。"""
    monkeypatch.setenv("IP_RADAR_REBUILD_QUIET_MAX_MIN", "0.02")
    src = _stage(tmp_path, _hash_rows(1))
    root = tmp_path / "rr"
    argv = [sys.executable, "-c",
            "import sys, time\n"
            "from ipdb._hashretention.__main__ import _child_sink\n"
            "sink = _child_sink(sys.argv[1])\n"
            "end = time.monotonic() + 10\n"
            "while time.monotonic() < end:\n"
            "    sink('archive heartbeat')\n"
            "    time.sleep(0.3)\n",
            str(root)]
    stop_event = threading.Event()
    # #2340:停发不再用 Timer(3.0) 与断言 elapsed>=2.5 赛跑(余量只有
    # 0.5 秒,CI 2 核高载下 terminate+收尸可吃掉余量 = 假红)。改 deadline
    # 轮询(步 0.05 秒)到 3×静默线才置 stop_event:「活过静默线」由构造
    # 保证(停发不早于 3.6 秒),断言只钉真性质(无静默误杀 + stop 收尾)。
    stop_after_s = 0.02 * 60 * 3

    def _stop_later():
        deadline = time.monotonic() + stop_after_s
        while time.monotonic() < deadline:
            time.sleep(0.05)
        stop_event.set()

    threading.Thread(target=_stop_later, daemon=True).start()
    with caplog.at_level(logging.ERROR,
                         logger="ipdb._hashretention._hook"):
        t0 = time.monotonic()
        rep = _hook.archive_in_subprocess(
            src, root=root, argv=argv, stop_event=stop_event)
        elapsed = time.monotonic() - t0
    assert rep is None
    assert elapsed >= 2.5            # 活过了静默线(≈1.2 秒),由 stop 收尾
    assert not any("静默" in r.getMessage() for r in caplog.records)


def test_r13_relative_paths_resolved_for_child(tmp_path, monkeypatch):
    """R1-3:argv 里的 keys_base 与 root 都要 resolve——子进程 cwd 定在
    backend/,相对 IP_RADAR_DATA_DIR / 相对 root 若原样透传会在子进程里
    错位(ptr 不在 → RetentionUnavailable 退 2 → 永不归档)。"""
    monkeypatch.chdir(tmp_path)
    monkeypatch.setenv(SWITCH, "1")
    src = _FakeSrc("data", _hash_rows(5))     # 相对 _data_dir
    staged = _strkeys.stage_keys(src)
    assert staged is not None
    staged.commit()
    seeded = _hook.seed_unarchived_sources([src], root="hr")   # 相对 root
    assert seeded == [src.name]
    key = _hash_rows(1)[0][0]
    assert lookup_all(Path("hr"), key)


def test_r14_stderr_error_lines_forwarded_as_error(tmp_path, caplog):
    """R1-4:子进程 stderr 行首级别词定级转发——ERROR: 开头的行按 ERROR
    记(改前降成 INFO,归档失败在容器日志层面像「跳过」)。"""
    src = _stage(tmp_path, _hash_rows(1))
    argv = [sys.executable, "-c",
            "import sys\n"
            "sys.stderr.write('ERROR:ipdb: hash retention apply failed "
            "for x\\n')\n"
            "sys.stderr.flush()\n"
            "print('DONE none')\n"]
    with caplog.at_level(logging.ERROR,
                         logger="ipdb._hashretention._hook"):
        rep = _hook.archive_in_subprocess(
            src, root=tmp_path / "rr", argv=argv)
    assert rep is None
    assert any(r.levelno == logging.ERROR
               and "apply failed" in r.getMessage() for r in caplog.records)


def test_r15_spawn_failure_does_not_break_seed_loop(tmp_path, monkeypatch,
                                                    caplog):
    """R1-5:起不了子进程(spawn 抛 OSError)→ 记 ERROR、该源当失败,
    播种 loop 继续跑后面的源,不向上抛。"""
    src_a = _stage(tmp_path, _hash_rows(1))
    (tmp_path / "b").mkdir()
    src_b = _FakeSrc(tmp_path / "b", _hash_rows(1))
    monkeypatch.setenv(SWITCH, "1")          # 走子进程车道,spawn 才会被调
    staged = _strkeys.stage_keys(src_b)
    staged.commit()

    def _boom(*a, **kw):
        raise OSError("no process slots")

    monkeypatch.setattr(subprocess, "Popen", _boom)
    with caplog.at_level(logging.ERROR,
                         logger="ipdb._hashretention._hook"):
        seeded = _hook.seed_unarchived_sources([src_a, src_b],
                                               root=tmp_path / "rr")
    assert seeded == []
    # R2-2 顺手条:数错误记录条数 = 源个数(每源一条 spawn failed)——
    # 钉「循环继续」,分得清「每源都试过」与「第一个失败就停」。
    assert sum(1 for r in caplog.records
               if r.levelno == logging.ERROR
               and "spawn failed" in r.getMessage()) == 2


def test_r16_stop_event_eof_not_logged_failed(tmp_path, caplog):
    """R2-1:stop_event 已置位时 EOF 先到(子进程 0.2 秒后以 1 自退)→
    走取消终态,不记「archive child failed rc=」——正常关停不留失败证据
    (照 _rebuild_via_subprocess 对取消不记 failed 的口径)。"""
    src = _stage(tmp_path, _hash_rows(1))
    argv = [sys.executable, "-c",
            "import time, sys; time.sleep(0.2); sys.exit(1)"]
    stop_event = threading.Event()
    stop_event.set()                     # 预先置位:关停意图先于 EOF
    with caplog.at_level(logging.ERROR,
                         logger="ipdb._hashretention._hook"):
        rep = _hook.archive_in_subprocess(
            src, root=tmp_path / "rr", argv=argv, stop_event=stop_event)
    assert rep is None
    assert not any("failed rc=" in r.getMessage() for r in caplog.records)


def test_r18_neg_rc_without_stop_event_logged_failed(tmp_path, caplog):
    """OCR-2203-1 + N2(#2203 四轮):stop_event 未置位、子进程被
    SIGKILL(-9)自终 → 负 rc 是没人发过的信号(OOM-kill / 外部 kill),
    按失败留尾记「failed rc=」,不当「cancelled」INFO 降级 —— 取消判据
    统一为「监督循环没看到 stop」(不靠 else 分支的 is_set() 检查)。"""
    src = _stage(tmp_path, _hash_rows(1))
    argv = [sys.executable, "-c",
            "import os, signal; os.kill(os.getpid(), signal.SIGKILL)"]
    with caplog.at_level(logging.INFO,
                         logger="ipdb._hashretention._hook"):
        rep = _hook.archive_in_subprocess(
            src, root=tmp_path / "rr", argv=argv)   # 不传 stop_event
    assert rep is None
    assert any("failed rc=" in r.getMessage() for r in caplog.records)
    assert not any("cancelled" in r.getMessage()
                   for r in caplog.records)


def test_r17_archive_cli_wires_stage_sink(tmp_path, monkeypatch, capsys):
    """R2-2:_archive_cli 真的把 _child_sink 接进 set_stage_sink —— 心跳
    经它落一行 STAGE 到 stdout(去掉 set_stage_sink(sink) 那行本测试红,
    变异见工作日志)。"""
    from ipdb._hashretention import __main__ as _cli
    from ipdb._sources import _lmdb as _db

    # r17 只钉 sink 接线:进程内调 _archive_cli 会真降 nice(+10,污染
    # 本 pytest 进程后面的 ionice 用例),用现成开关缝关掉;SIGTERM
    # handler 换掉也封住(monkeypatch 自动还原)。
    import signal as _signal_mod
    monkeypatch.setenv("IP_RADAR_REBUILD_IONICE", "0")
    monkeypatch.setenv("IP_RADAR_REBUILD_NICE", "0")
    monkeypatch.setattr(_signal_mod, "signal", lambda *a, **k: None)

    src = _stage(tmp_path, _hash_rows(1))
    root = tmp_path / "rr"

    def _fake_archive(source_name, keys_base, *, root, round_at=None):
        _db.heartbeat_stage("archive", 1, interval_s=0)
        return None

    monkeypatch.setattr(_hook, "archive_keys_base", _fake_archive)
    rc = _cli._archive_cli(root, src.name, _strkeys.keys_base(src))
    assert rc == 0
    assert "STAGE archive 1" in capsys.readouterr().out


def test_sigterm_handler_sets_flag_without_raising():
    """#2344:_signal_to_stop_flag 只置停止旗标、不抛(旧口径当场抛
    SystemExit 会落进 GzipFile 写入临界区);置旗幂等,clear_stop 复位;
    SIGINT 与 SIGTERM 同接(OCR-2349-3,review-2349 P2-5)。"""
    from ipdb._hashretention import _store
    from ipdb._hashretention import __main__ as _arch_main
    _store.clear_stop()
    try:
        _arch_main._signal_to_stop_flag(signal.SIGTERM, None)
        assert _store.stop_requested()
        _arch_main._signal_to_stop_flag(signal.SIGTERM, None)   # 幂等
        assert _store.stop_requested()
        _arch_main._signal_to_stop_flag(signal.SIGINT, None)    # SIGINT 同路
        assert _store.stop_requested()
    finally:
        _store.clear_stop()
    assert not _store.stop_requested()


def test_c11_sigterm_in_write_raw_keeps_member_strict_readable(tmp_path,
                                                               monkeypatch):
    """#2344 回归(毒化文件根因):SIGTERM 恰落在 GzipFile._write_raw 的
    compress 之后、crc/size 更新之前——旧口径处理器当场抛 SystemExit,清理
    路径 writer.close() 经 self._buffer.flush() 把挂起缓冲重放进压缩器第二
    遍,写出「带完整 trailer 的毒化成员」(trailer 记的是前缀 C 的 crc/size,
    deflate 流解出来是 C+B),该源下一轮永久 RetentionError corrupt gzip
    member(#2244 CI 间歇红的根因;现场 dev/2340-sigterm/bt/failed-r{17,19})。
    新口径:处理器只置停止旗标(_signal_to_stop_flag),apply_round 在组循
    环体开头的安全点抛 SystemExit,清理路径把已写行落成完整成员。断言四件事——
    SystemExit 从安全点抛出、归档文件 gzip 严格读通过(读尾校验
    crc32/isize,毒化即 BadGzipFile)、登记成死哨兵、同源下一轮续做完且
    verify 全绿。"""
    from ipdb._hashretention import _store
    from ipdb._hashretention import __main__ as _arch_main
    src = _stage(tmp_path, _hash_rows(1200))   # >2 个 32KB 写缓冲,火点成员写之后轮还在中途
    root = tmp_path / "hash-retention"
    fired = {"n": 0}

    class _KillAfterCompress:
        """compress 吃掉 data 之后再发 SIGTERM:处理器在下一个字节码边界
        执行,必落 _write_raw 里「compress 已消耗 data、crc/size 还没更新」
        的生产毒化临界区(直接在成员写之前发会赶在 compress 之前跑,
        打不进临界区,变异测不出毒化)。"""

        def __init__(self, inner):
            self._inner = inner

        def compress(self, data):
            out = self._inner.compress(data)
            os.kill(os.getpid(), signal.SIGTERM)
            return out

        def flush(self, *args):
            return self._inner.flush(*args)

    real_open = _raw.open_member

    def _armed_open(path):
        # 公开缝 _raw.open_member(#2344)只换实例、不 patch 私名(私名
        # patch 基线只降不升,#557);武装只认原始证据文件(spool 桶同为
        # .jsonl.gz,按路径段区分),SIGTERM 由 _KillAfterCompress 在
        # compress 之后发出。
        gzf = real_open(path)
        if fired["n"] == 0 and "raw" in Path(path).parts:
            fired["n"] += 1
            gzf.compress = _KillAfterCompress(gzf.compress)
        return gzf

    monkeypatch.setattr(_raw, "open_member", _armed_open)
    old_handler = signal.signal(signal.SIGTERM, _arch_main._signal_to_stop_flag)
    _store.clear_stop()
    try:
        with pytest.raises(SystemExit):
            _hook.archive_source_keys(src, root=root, round_at=FIXED_NOW,
                                      store=RetentionStore(root))
    finally:
        signal.signal(signal.SIGTERM, old_handler)
        _store.clear_stop()
    assert fired["n"] == 1              # 火点确实武装进了原始成员写
    raw_files = sorted((root / "raw").rglob("*.jsonl.gz"))
    assert len(raw_files) == 1
    with gzip.open(raw_files[0], "rb") as fh:
        fh.read()                        # 严格读:读尾校验 crc32/isize,毒化即 BadGzipFile
    meta = read_meta(root)
    assert meta["in_progress"][src.name]["pid"] == 0    # 死哨兵,续做轮按跳过集接上
    rep2 = _hook.archive_source_keys(src, root=root, round_at=FIXED_NOW,
                                     store=RetentionStore(root))
    assert rep2 is not None
    code, _lines = verify(root)
    assert code == 0
    assert not (read_meta(root).get("in_progress") or {})
