"""哈希留档归档轮的锁让渡(#2170,父票 #2158;设计 §4/§6 步骤 1)。

用例 a–i(a 让渡后别的源插队完成,本源统计/证据/原始文件与不让渡
逐字节相同;b 让渡中被杀,续做轮不重算已提交组;c 让渡期间本源键库
纪元推进,旧轮拿回后收工不覆盖新记录;d 让渡期间别人压实,旧轮重开
落新纪元目录;e–h 评审 2170 补:纪元守卫、拿回失败不无锁回写、同进程
两线程按 token 排除、1800 秒兜底让渡;i 让渡拿回后登记被外来改脏(round_at 对不上本轮)就收工,不碰它)。

全用 tmp_path,时间当参数传,不读系统时钟;并发用真锁(flock)+
fork/线程,不私名 patch 被测代码。
"""
import gzip
import multiprocessing
import os
import threading
import time
from pathlib import Path
from datetime import datetime, timezone


from ipdb._hashretention._index import _write_want, exclusive, open_env_read
from ipdb._hashretention._index import compact as hr_compact
from ipdb._hashretention._layout import (
    index_base, lag_kind, progress_path, read_meta, read_sources,
    round_owner_alive, write_meta, write_progress,
)
from ipdb._hashretention._store import RetentionStore, source_id_for
from ipdb._sources import _lmdb
from ipdb._hashretention import catchup_candidates
from tests.core.test_strkeys import _Ev
from tests.core.test_hashretention_hook import _commit_store, _seed_src

T1 = datetime(2026, 12, 11, 4, 10, 0, tzinfo=timezone.utc)

BATCH = 2            # 批大小:每 2 个键提交一次 → 让渡点固定落在批边界
N_GROUPS = 6         # 6 个键 × 每键 1 行 → 3 个批、2 个让渡点


def _k(i):
    return "sha256:" + f"{i:064x}"


def _ev(i):
    return {"classification_type": "malware", "verdict": "malicious",
            "malware_name": f"fam{i}", "confidence": 100,
            "first_seen": "2026-10-01 17:39:09"}


def _rows(ids, gate=None, pace=0.0):
    """行生成器:每个键一个组;gate 非空时在产出首个键后等门(把被测轮
    停在第一个批提交点,不靠 sleep 赌时序);pace > 0 时每键步进——holder
    子进程靠它把整轮拉长到秒级,保证让渡判断点落在 waiter 的 want 登记
    之后(确定性序,见用例间公共编排一节)。"""
    first = True
    for i in ids:
        if gate is not None and first:
            first = False
            gate.wait(30)
            assert gate.is_set(), "测试协调门 30 秒没开"
        if pace:
            time.sleep(pace)
        yield {"k": _k(i), "e": _ev(i)}


def _snapshot(root, source=None):
    """统计表 + 证据表快照(值字节),跨库比对用。source 给定时只留该源
    的键(键尾 2 字节 = 源编号,hash_key 的布局)——让渡用例里插队方源 b
    也写同一套表,逐字节比对只对本源的工件。"""
    base = index_base(root)
    env, sdb, edb = open_env_read(_lmdb.env_dir(base, _lmdb.read_ptr(base)))
    try:
        out = {}
        with env.begin() as txn:
            for name, db in (("stats", sdb), ("evidence", edb)):
                out[name] = {}
                cur = txn.cursor(db)
                ok = cur.first()
                while ok:
                    k = bytes(cur.key())
                    if source is None \
                            or k[-2:] == source_id_for(read_sources(root), source)[0].to_bytes(2, "big"):
                        out[name][k] = bytes(cur.value())
                    ok = cur.next()
        return out
    finally:
        env.close()


def _raw_bytes(root, source):
    """原始文件解压后的字节(证据原文逐字节;gzip 成员时间戳为 0,压缩
    字节也确定,但比对解压面更稳)。"""
    p = root / "raw" / source / "2026-12-11.jsonl.gz"
    return gzip.decompress(p.read_bytes())


def _reference(root):
    """不让渡基线:关开关跑完一轮(只影响这一轮),回三样工件。"""
    store = RetentionStore(root, batch_rows=BATCH)
    os.environ["IP_RADAR_RETENTION_YIELD"] = "0"
    try:
        rep = store.apply_round("a", T1, _rows(range(N_GROUPS)), epoch=5)
    finally:
        del os.environ["IP_RADAR_RETENTION_YIELD"]
    assert (rep.new, rep.rows) == (N_GROUPS, N_GROUPS)
    return _snapshot(root), _raw_bytes(root, "a")


# ── 用例间公共编排 ──
# 确定序硬约束:holder 必须先持锁、waiter 的 want 登记必须出现在 holder
# 的让渡判断点之前。_waiter_waiting 按 token 排除自身(holder 不能看见
# 自己重拿回时的登记),所以 holder 放 fork 子进程(不同 token),waiter
# 留在父进程;父进程先等「锁文件里出现持锁登记」再起 waiter,holder 的行
# 生成器按 _PACE_S 步进,保证第一个让渡判断点落在登记之后。所有等待
# 都有显式上界(wait_s=10 / join 上限),失败红而不是挂死。

_PACE_S = 0.2       # holder 子进程每个键的步进:6 键 ≈1.2s,首让渡点 ≈0.4s
_WAIT_S = 10        # 测试内所有等锁上界;失败必须红而不是挂死

PROBE_FILE = "epoch_probe"   # 用例 c:跨进程纪元探针桩——探针读文件里的整数


def _wait_owner(root, who):
    """等到有人持锁(锁文件里出现持锁登记;exclusive 拿到 flock 后立刻写)。"""
    p = Path(root) / "lock"
    deadline = time.monotonic() + _WAIT_S
    while time.monotonic() < deadline:
        try:
            if p.read_text().strip():
                return
        except OSError:
            pass
        time.sleep(0.02)
    raise AssertionError(f"{who}: {_WAIT_S}s 内没等到持锁登记")


def _holder_env_fds(pid, root):
    """子进程还开着的本库数据文件 fd 目标列表(让渡契约:放锁前写环境
    已关;变异「不关写环境就放锁」在这里现形)。"""
    bad = []
    fd_dir = Path(f"/proc/{pid}/fd")
    for entry in fd_dir.iterdir():
        try:
            tgt = entry.readlink()
        except OSError:
            continue
        tgt = str(tgt)
        if str(root) in tgt and tgt.endswith((".mdb", ".jsonl.gz")):
            bad.append(tgt)
    return bad


def _probe_from_file(root):
    """用例 c 的 epoch_probe 桩:读 <root>/epoch_probe 里的整数;父进程在
    让渡窗口改写它,子进程拿回后重探读到新值(fork 后内存不共享,只能
    走文件)。"""
    return int((Path(root) / PROBE_FILE).read_text())


# ── 用例 a:让渡后别的源插队完成,本源三样工件与不让渡逐字节相同 ──

def _child_a(root, ids, gate):
    store = RetentionStore(root, batch_rows=BATCH, wait_s=_WAIT_S)
    rep = store.apply_round("a", T1, _rows(ids, pace=_PACE_S), epoch=5)
    assert (rep.new, rep.rows) == (N_GROUPS, N_GROUPS)
    assert rep.yield_stopped is False
    if gate is not None:
        gate.wait(30)


def test_case_a_yield_interleave_byte_identical(tmp_path, monkeypatch):
    monkeypatch.delenv("IP_RADAR_RETENTION_YIELD", raising=False)   # 缺省开
    ref_stats, ref_raw = _reference(tmp_path / "ref")

    root = tmp_path / "hr"
    ctx = multiprocessing.get_context("fork")
    proc = ctx.Process(target=_child_a, args=(root, list(range(N_GROUPS)), None))
    proc.start()
    _wait_owner(root, "用例a:holder 子进程")

    acquired = threading.Event()
    b_done = threading.Event()

    def waiter():
        # 插队方:holder 让渡放锁后拿到锁、还回去;然后在锁外跑完一整轮
        # 源 b(apply_round 要自己拿锁,不能抱着 exclusive 调——同线程
        # 二次 flock 会自锁)。b 轮和续跑的 a 轮谁先谁后不钉死,都合法:
        # 本用例钉的是「插队发生过 + 三样工件逐字节不变」。
        with exclusive(root, wait_s=_WAIT_S, owner="test-waiter"):
            acquired.set()
            assert proc.is_alive(), "插队方拿到锁时归档进程已死(不算让渡)"
        rep = RetentionStore(root).apply_round("b", T1, _rows([100, 101]), epoch=5)
        assert (rep.new, rep.rows) == (2, 2)
        b_done.set()

    th = threading.Thread(target=waiter)
    th.start()
    proc.join(30)
    assert proc.exitcode == 0, f"holder 子进程退出码 {proc.exitcode}"
    th.join(30)
    assert acquired.is_set(), "插队方没拿到过锁(没发生让渡)"
    assert b_done.is_set(), "插队方没跑完自己的轮"
    assert _snapshot(root, source="a") == ref_stats, "统计/证据表与不让渡基线不一致"
    assert _raw_bytes(root, "a") == ref_raw, "原始文件与不让渡基线不一致"
    meta = read_meta(root)
    assert set(meta["sources"]) == {"a", "b"}


# ── 用例 b:让渡中被杀,续做轮不重算已提交组 ──

def _child_b(root, ids, batch):
    store = RetentionStore(root, batch_rows=batch, wait_s=_WAIT_S)
    store.apply_round("a", T1, _rows(ids, pace=_PACE_S), epoch=5)


def test_case_b_killed_during_yield_resume_no_recount(tmp_path, monkeypatch):
    monkeypatch.delenv("IP_RADAR_RETENTION_YIELD", raising=False)
    ctx = multiprocessing.get_context("fork")
    root = tmp_path / "hr"
    proc = ctx.Process(target=_child_b, args=(root, list(range(N_GROUPS)), BATCH))
    proc.start()
    _wait_owner(root, "用例b:holder 子进程")

    acquired = threading.Event()

    def waiter():
        with exclusive(root, wait_s=_WAIT_S, owner="test-waiter"):
            acquired.set()
            proc.kill()               # 杀在让渡窗口:锁已放、写环境已关
            proc.join(10)

    th = threading.Thread(target=waiter)
    th.start()
    assert acquired.wait(30), "插队方没拿到锁(子进程没让渡)"
    th.join(30)
    assert proc.exitcode == -9, f"子进程退出码 {proc.exitcode},没死在让渡窗口"

    # 续做轮:同一批行全量重跑。已提交的批(前 BATCH 个键)必须落在
    # already_applied(同纪元持锁复核 + 跳过集),不重算。
    store = RetentionStore(root, batch_rows=BATCH, wait_s=_WAIT_S)
    rep = store.apply_round("a", T1, _rows(range(N_GROUPS)), epoch=5)
    assert rep.already_applied == BATCH, "已提交组被重算"
    assert (rep.new, rep.rows) == (N_GROUPS - BATCH, N_GROUPS - BATCH)
    assert rep.skipped_same_epoch is False
    ref_stats, ref_raw = _reference(tmp_path / "ref")
    assert _snapshot(root) == ref_stats
    assert _raw_bytes(root, "a") == ref_raw


# ── 用例 c:让渡期间键库纪元推进,拿回后收工不覆盖 ──

def _child_c(root, ids):
    store = RetentionStore(root, batch_rows=BATCH, wait_s=_WAIT_S)
    rep = store.apply_round("a", T1, _rows(ids, pace=_PACE_S), epoch=5,
                            epoch_probe=lambda: _probe_from_file(root))
    assert rep.yield_stopped is True, "纪元变了还继续写(应收工)"
    assert rep.rows < N_GROUPS, "收工轮不该把整轮写完"


def test_case_c_epoch_advanced_during_yield_stop_not_overwrite(tmp_path, monkeypatch):
    monkeypatch.delenv("IP_RADAR_RETENTION_YIELD", raising=False)
    root = tmp_path / "hr"
    root.mkdir(parents=True, exist_ok=True)
    (root / PROBE_FILE).write_text("5")   # 探针桩初值 = 本轮纪元
    ctx = multiprocessing.get_context("fork")
    proc = ctx.Process(target=_child_c, args=(root, list(range(N_GROUPS))))
    proc.start()
    _wait_owner(root, "用例c:holder 子进程")

    acquired = threading.Event()

    def waiter():
        with exclusive(root, wait_s=_WAIT_S, owner="test-waiter"):
            acquired.set()
            (root / PROBE_FILE).write_text("6")   # 插队方推进键库纪元
            time.sleep(0.05)

    th = threading.Thread(target=waiter)
    th.start()
    proc.join(30)
    th.join(30)
    assert acquired.is_set(), "没发生让渡,用例前提不成立"
    assert proc.exitcode == 0, f"holder 子进程退出码 {proc.exitcode}"
    assert rep_meta_ok(root), "收工轮写了「已归档」记录"
    # 已提交的批留在索引里,续做轮靠同纪元复核 + 跳过集接上
    stats = _snapshot(root)["stats"]
    committed = sum(1 for v in stats.values() if v)
    assert committed >= BATCH


def rep_meta_ok(root):
    """收工轮的登记面:「已归档」没写、死哨兵、跳过集接上。"""
    meta = read_meta(root)
    if "a" in meta["sources"]:
        return False
    rec = meta["in_progress"]["a"]
    return (rec["pid"] == 0
            and bool(rec["applied_rounds"]))


# ── 用例 d:让渡期间别人压实,旧轮重开落新纪元目录 ──

def _child_d(root, ids):
    store = RetentionStore(root, batch_rows=BATCH, wait_s=_WAIT_S)
    rep = store.apply_round("a", T1, _rows(ids, pace=_PACE_S), epoch=5)
    assert rep.yield_stopped is False
    assert (rep.new, rep.rows) == (N_GROUPS, N_GROUPS)


def test_case_d_compaction_during_yield_reopen_new_epoch(tmp_path, monkeypatch):
    monkeypatch.delenv("IP_RADAR_RETENTION_YIELD", raising=False)
    ref_stats, ref_raw = _reference(tmp_path / "ref")

    root = tmp_path / "hr"
    ctx = multiprocessing.get_context("fork")
    proc = ctx.Process(target=_child_d, args=(root, list(range(N_GROUPS))))
    proc.start()
    _wait_owner(root, "用例d:holder 子进程")
    ptr_before = _lmdb.read_ptr(index_base(root))

    acquired = threading.Event()
    waiter_failed = []

    def waiter():
        try:
            with exclusive(root, wait_s=_WAIT_S, owner="test-waiter"):
                acquired.set()
                # 契约前置断言:让渡放锁时持锁方写环境必须已关(设计 §4
                # 步骤②)——直接看子进程的 /proc fd:还有本库 .mdb / 原始
                # .jsonl.gz 开着就是没关(跨进程压实压不出错,只能这样钉)。
                open_fds = _holder_env_fds(proc.pid, root)
                assert not open_fds, f"放锁时写环境还开着: {open_fds}"
                assert proc.is_alive(), "插队方拿到锁时归档进程已死(评审 P2-3:不算让渡)"
                # 插队方压实:旧轮拿回后必须落新纪元目录重开。
                hr_compact(root, map_size=1 << 26)
        except Exception as exc:      # noqa: BLE001 — 测试要把失败上报
            waiter_failed.append(exc)

    th = threading.Thread(target=waiter)
    th.start()
    proc.join(30)
    th.join(30)
    assert acquired.is_set(), "没发生让渡,用例前提不成立"
    assert not waiter_failed, f"插队方压实失败(写环境没关?): {waiter_failed}"
    assert proc.exitcode == 0, f"holder 子进程退出码 {proc.exitcode}"
    base = index_base(root)
    new_epoch = _lmdb.read_ptr(base)
    assert new_epoch != ptr_before, f"压实没切纪元: ptr={new_epoch}"
    assert _snapshot(root, source="a") == ref_stats, "压实后统计/证据与基线不一致"
    assert _raw_bytes(root, "a") == ref_raw


# ── 用例 e(评审 2170 P1-1):旧纪元归档记录在场,让渡一次不误收工 ──
# 增量归档常态:上一轮归档的是旧纪元,sources 里的记录一直在。让渡块
# 的「别轮已归档」判定必须比当前纪元,不能只看有没有记录(旧行为:
# isinstance 判 dict → 第一次让渡必收工 yield_stopped=True)。

def _child_e(root, ids):
    store = RetentionStore(root, batch_rows=BATCH, wait_s=_WAIT_S)
    rep = store.apply_round("a", T1, _rows(ids, pace=_PACE_S), epoch=5)
    assert rep.yield_stopped is False, "旧纪元记录在场,不该判别轮已归档"
    assert (rep.new, rep.rows) == (N_GROUPS, N_GROUPS)


def test_case_e_stale_epoch_record_not_done_elsewhere(tmp_path, monkeypatch):
    monkeypatch.delenv("IP_RADAR_RETENTION_YIELD", raising=False)
    root = tmp_path / "hr"
    # 预置旧纪元(4)的归档记录:先跑完一轮 epoch=4
    store = RetentionStore(root, batch_rows=BATCH)
    rep = store.apply_round("a", T1, _rows(range(N_GROUPS)), epoch=4)
    assert (rep.new, rep.rows) == (N_GROUPS, N_GROUPS)
    assert read_meta(root)["sources"]["a"].get("epoch") == 4

    ctx = multiprocessing.get_context("fork")
    proc = ctx.Process(target=_child_e, args=(root, list(range(10, 10 + N_GROUPS))))
    proc.start()
    _wait_owner(root, "用例e:holder 子进程")

    acquired = threading.Event()

    def waiter():
        with exclusive(root, wait_s=_WAIT_S, owner="test-waiter"):
            acquired.set()

    th = threading.Thread(target=waiter)
    th.start()
    proc.join(30)
    th.join(30)
    assert acquired.is_set(), "没发生让渡,用例前提不成立"
    assert proc.exitcode == 0, f"holder 子进程退出码 {proc.exitcode}"
    meta = read_meta(root)
    assert meta["sources"]["a"].get("epoch") == 5, "轮没跑完(记录还停在旧纪元)"
    assert "a" not in meta["in_progress"], "轮跑完该清掉自己的在途登记"


# ── 用例 f(评审 2170 P1-2):插队方持锁超过让渡方 wait_s → 拿回失败,
# 无锁不回写元数据、不清锁文件 ──

def _child_f(root, ids):
    store = RetentionStore(root, batch_rows=BATCH, wait_s=1.0)
    store.apply_round("a", T1, _rows(ids, pace=_PACE_S), epoch=5)


def test_case_f_reacquire_timeout_no_clobber(tmp_path, monkeypatch):
    monkeypatch.delenv("IP_RADAR_RETENTION_YIELD", raising=False)
    root = tmp_path / "hr"
    # review-2173 R2-P1:catchup 断言要一个已提交键库的源 a(照
    # test_hashretention_hook 的「在途跳过」用例形状);IP_RADAR_DATA_DIR
    # 指 tmp,键库与让渡的 hr root 互不相干。
    monkeypatch.setenv("IP_RADAR_DATA_DIR", str(tmp_path))
    src = _seed_src(tmp_path, "a",
                    [("md5:" + "a" * 32, _Ev({"classification_type": "c2-server",
                                              "verdict": "malicious"}))])
    _commit_store(src)
    _commit_store(src)                    # 键库纪元 2,从未归档
    ctx = multiprocessing.get_context("fork")
    proc = ctx.Process(target=_child_f, args=(root, list(range(N_GROUPS))))
    proc.start()
    _wait_owner(root, "用例f:holder 子进程")

    got = threading.Event()
    marker_ok = []

    def waiter():
        _write_want(root)          # 先登记等锁,holder 才会让渡
        with exclusive(root, wait_s=_WAIT_S, owner="test-waiter") as lk:
            got.set()
            assert proc.is_alive(), "插队方拿到锁时归档进程已死(不算让渡)"
            # review-2173 R2-P2-2:waiter 持锁期间先写自己的进度文件——
            # holder 约在 1s 后走异常收尾,若它不持锁也清,这里写的就被删
            write_progress(root, {"source": "a", "rows": 1})
            # 持锁超过 holder 的 wait_s=1s → holder 拿回超时 RetentionBusy
            time.sleep(2.5)
            # review-2173 R2-P1 行为级断言:holder 退出后登记 yielding 仍在,
            # 截止未到时读面是 yielding。断言必须在收尸(proc.is_alive /
            # exitcode)之前做——此时 holder 子进程已退但未 waitpid,zombie
            # 对 psutil 仍可探活,让 round_owner_alive 走「活属主 + yielding」
            # 这条真路。
            m2 = read_meta(root)
            r2 = m2["in_progress"]["a"]
            assert r2.get("yielding") is True, "让渡后登记没写 yielding"
            assert isinstance(r2.get("yield_until"), float), "登记没写截止时刻"
            alive = round_owner_alive(r2)
            assert alive is True, "holder 子进程已被收尸,探不了活(测试编排问题)"
            assert lag_kind(keys_epoch=2, archived_epoch=None, lag_age_s=0.0,
                            in_progress=r2, owner_alive=alive) == "yielding"
            # 截止已过 → 过期判死:读面 interrupted、补播名单把 a 排回
            r2["yield_until"] = time.time() - 1.0
            write_meta(root, m2)
            assert lag_kind(keys_epoch=2, archived_epoch=None, lag_age_s=0.0,
                            in_progress=r2,
                            owner_alive=round_owner_alive(r2)) == "interrupted"
            assert catchup_candidates([src], root=root) == [src]
            assert proc.is_alive() is False, "holder 该在 wait_s 内超时退出"
            assert lk.held is True
            # holder 失败收尾不得清插队方(自己)的持锁登记
            assert "test-waiter" in (root / "lock").read_text(), \
                "拿回失败方把插队方的持锁登记清了"
            # holder 失败收尾不得无锁回写元数据:插队方在锁内写的标记必须还在
            meta = read_meta(root)
            meta["in_progress"]["a"]["marker"] = "waiter"
            write_meta(root, meta)
            marker_ok.append(True)

    th = threading.Thread(target=waiter)
    th.start()
    th.join(30)
    assert got.is_set(), "插队方没拿到锁(没发生让渡)"
    assert marker_ok, "waiter 没走到断言段"
    assert proc.exitcode != 0, "holder 没有因拿回超时失败(exitcode=0)"
    # 插队方放锁后,锁内写的标记还在 = holder 从没用旧 meta 覆盖过
    meta = read_meta(root)
    assert meta["in_progress"]["a"].get("marker") == "waiter", \
        "无锁回写发生了:插队方锁内写的元数据被旧 meta 覆盖"
    # review-2173 R2-P2-2:waiter 持锁期间写的进度文件还在 = holder 的
    # 异常收尾没有不持锁清别人的进度文件
    assert progress_path(root).exists(), "holder 收尾把插队方的进度文件清了"


# ── 用例 g(评审 2170 P1-3):同进程两线程,等锁登记按 token 不被
# 整个屏蔽,持锁方让渡 ──

def test_case_g_same_process_two_threads_yield(tmp_path, monkeypatch):
    monkeypatch.delenv("IP_RADAR_RETENTION_YIELD", raising=False)
    root = tmp_path / "hr"
    rep_box = []

    def holder():
        store = RetentionStore(root, batch_rows=BATCH, wait_s=_WAIT_S)
        rep = store.apply_round("a", T1, _rows(list(range(N_GROUPS)),
                                               pace=_PACE_S), epoch=5)
        rep_box.append(rep)

    ht = threading.Thread(target=holder)
    ht.start()
    _wait_owner(root, "用例g:holder 线程")

    got = threading.Event()

    def waiter():
        _write_want(root)
        with exclusive(root, wait_s=_WAIT_S, owner="test-waiter"):
            got.set()
            assert ht.is_alive(), "插队方拿到锁时归档线程已死(不算让渡)"

    wt = threading.Thread(target=waiter)
    wt.start()
    ht.join(30)
    wt.join(30)
    assert got.is_set(), "同进程等锁方没拿到锁(holder 没让渡,P1-3)"
    assert rep_box and rep_box[0].yield_stopped is False
    assert (rep_box[0].new, rep_box[0].rows) == (N_GROUPS, N_GROUPS)


# ── 用例 h(评审 2170 P2-1/P2-3):1800 秒兜底——没人等也让一次 ──
# YIELD_IDLE_MAX_S 打成 0,第一个批提交必走兜底分支。观察面:epoch_probe
# 只在让渡块内被调(拿回后重探纪元),无人等时放锁空窗只有微秒级,锁文件
# 轮询抓不住(实测)——探针自带调用计数(跨进程落文件),次数 ≥ 1 =
# 兜底让渡发生过,且是确定性的事后证据。

def _child_h(root, ids):
    import ipdb._hashretention._store as store_mod
    store_mod.YIELD_IDLE_MAX_S = 0.0
    counter = root / "yield_probe_counter"

    def probe():
        # 让渡块专用探针:每次调用 +1(跨进程落文件),顺带回当前纪元
        n = int(counter.read_text()) + 1
        counter.write_text(str(n))
        return 5

    store = RetentionStore(root, batch_rows=BATCH, wait_s=_WAIT_S)
    rep = store.apply_round("a", T1, _rows(ids, pace=_PACE_S), epoch=5,
                            epoch_probe=probe)
    assert rep.yield_stopped is False
    assert (rep.new, rep.rows) == (N_GROUPS, N_GROUPS)


def test_case_h_idle_fallback_yield_without_waiter(tmp_path, monkeypatch):
    monkeypatch.delenv("IP_RADAR_RETENTION_YIELD", raising=False)
    root = tmp_path / "hr"
    ctx = multiprocessing.get_context("fork")
    root.mkdir(parents=True, exist_ok=True)
    (root / "yield_probe_counter").write_text("0")
    proc = ctx.Process(target=_child_h, args=(root, list(range(N_GROUPS))))
    proc.start()
    proc.join(30)
    assert proc.exitcode == 0, f"holder 子进程退出码 {proc.exitcode}"
    n_probe = int((root / "yield_probe_counter").read_text())
    assert n_probe >= 1, f"兜底让渡没发生:epoch_probe 被调 {n_probe} 次(没人等也让过才算)"


# ── 用例 i(评审 2170 P2-3):让渡窗口内登记被改(journal_ok=False)→ 收工 ──

def _child_i(root, ids):
    store = RetentionStore(root, batch_rows=BATCH, wait_s=_WAIT_S)
    rep = store.apply_round("a", T1, _rows(ids, pace=_PACE_S), epoch=5)
    assert rep.yield_stopped is True, "登记被改了还继续写(应收工)"


def test_case_i_journal_registration_lost_stops_round(tmp_path, monkeypatch):
    monkeypatch.delenv("IP_RADAR_RETENTION_YIELD", raising=False)
    root = tmp_path / "hr"
    ctx = multiprocessing.get_context("fork")
    proc = ctx.Process(target=_child_i, args=(root, list(range(N_GROUPS))))
    proc.start()
    _wait_owner(root, "用例i:holder 子进程")

    acquired = threading.Event()

    def waiter():
        with exclusive(root, wait_s=_WAIT_S, owner="test-waiter"):
            acquired.set()
            assert proc.is_alive(), "插队方拿到锁时归档进程已死(不算让渡)"
            meta = read_meta(root)
            meta["in_progress"]["a"]["round_at"] = 0     # 登记被外来改掉
            write_meta(root, meta)

    th = threading.Thread(target=waiter)
    th.start()
    proc.join(30)
    th.join(30)
    assert acquired.is_set(), "没发生让渡,用例前提不成立"
    assert proc.exitcode == 0, f"holder 子进程退出码 {proc.exitcode}"
    # review-2173 R2-P3-1:登记是别轮的(journal_ok=False)时收工分支不碰
    # 它——死哨兵不再写,登记保持 yield 点写下的 yielding 态,靠
    # yield_until 截止时刻自愈。
    meta = read_meta(root)
    assert "a" not in meta["sources"], "收工轮写了「已归档」记录"
    rec = meta["in_progress"]["a"]
    assert rec.get("yielding") is True, "别轮登记被收工轮改写(P3-1:不碰)"
    assert rec["round_at"] == 0, "外来改动被收工轮覆盖"


# ── 用例 j(review-2173 R3-P2-1):不持锁分支的死哨兵补写 ──
# apply_round 异常收尾在锁被让渡拿走(wait_s=0 重拿失败)时,靠
# _mark_dead_sentinel_if_unlocked 持锁再试一次。三条分支直接单测:
# ①锁空且登记是本轮的 → 写成 pid=0;②锁空但登记是别轮的 → 原样不动
# (OCR-2173-1 的 round_at 守卫);③锁被别人持有 → 原样不动。

def test_j_mark_dead_sentinel_if_unlocked(tmp_path):
    from ipdb._hashretention._store import _mark_dead_sentinel_if_unlocked

    root = tmp_path / "hr"
    round_s = int(T1.timestamp())
    live = {"pid": 123, "pid_created": 1.0}

    def _meta(rec):
        # 从新态起写,带上 format 等必需键(read_meta 对缺 format 的文件拒读)
        meta = read_meta(root)
        meta["in_progress"] = rec
        return meta

    # ① 锁空 + 登记是本轮的 → 写成死哨兵
    write_meta(root, _meta({"a": {**live, "round_at": round_s}}))
    assert _mark_dead_sentinel_if_unlocked(root, "a", round_s) is True
    rec = read_meta(root)["in_progress"]["a"]
    assert rec["pid"] == 0 and rec["pid_created"] == 0.0, \
        "本轮登记没被改成死哨兵"

    # ② 锁空 + 登记的 round_at 是别轮的 → 原样不动
    write_meta(root, _meta({"a": {**live, "round_at": round_s - 86400}}))
    assert _mark_dead_sentinel_if_unlocked(root, "a", round_s) is False
    rec = read_meta(root)["in_progress"]["a"]
    assert rec["pid"] == 123 and rec["pid_created"] == 1.0 \
        and rec["round_at"] == round_s - 86400, "别轮登记被死哨兵补写改了"

    # ③ 锁被别人持有 → 原样不动(同进程两 fd 也互斥,见 exclusive docstring)
    release = threading.Event()
    holder_ready = threading.Event()

    def hold():
        with exclusive(root, wait_s=_WAIT_S, owner="test-holder"):
            holder_ready.set()
            release.wait(30)

    th = threading.Thread(target=hold)
    th.start()
    assert holder_ready.wait(30), "holder 没拿到锁"
    try:
        write_meta(root, _meta({"a": {**live, "round_at": round_s}}))
        assert _mark_dead_sentinel_if_unlocked(root, "a", round_s) is False
        rec = read_meta(root)["in_progress"]["a"]
        assert rec["pid"] == 123, "锁被别人持有时登记被改"
    finally:
        release.set()
        th.join(30)
