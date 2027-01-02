"""#1043 H2:哈希留档接入层——共用归档入口、失败语义、启动播种、
/api/db-status 警告句。存储层在 _store(H1);本模块只做接线:
- archive_source_keys:rebuild_with_keys 的 staged.commit() 之后与
  启动播种共用的一段(设计稿 §3.4);失败不挡源重建,三痕迹
  (日志 ERROR / _lag.json / db-status warnings);
- seed_unarchived_sources + start_seed_background:启动播种(用例 15);
- lag_warning_line:/api/db-status 的警告句拼接:「哈希留档上次归档失败」
  只列名字(读 _lag.json);「哈希留档落后」逐源带纪元和小时数(纪元落后)。

依赖纪律:对 _strkeys / _revindex / _registry 全部函数内惰性导入,
import ipdb._hashretention 保持零副作用、无循环依赖(导入无副作用门)。
"""
import json
import logging
import queue
import subprocess
import sys
import threading
import time
from collections import deque
from datetime import datetime, timezone
from pathlib import Path
from typing import NamedTuple

from ipdb._hashretention._layout import (
    RetentionUnavailable,
    clear_lag,
    default_root,
    fmt_round,
    lag_kind,
    lag_path,
    progress_suffix,
    read_lag,
    read_meta,
    read_progress,
    record_lag,
    round_age_s,
    round_owner_alive,
)
from ipdb._hashretention._store import RetentionStore
from ipdb._sources import _lmdb
from ipdb import _background

_log = logging.getLogger(__name__)

HASH_PREFIXES = ("md5:", "sha1:", "sha256:", "sha512:")


def _skips_hash_archive(source) -> bool:
    """A5(#1865 设计稿 §2.2)豁免谓词:不声明 hash 键型的源,证据索引里
    不可能有 HASH_PREFIXES 开头的键,归档必空。归档入口、lag_state、
    status()、补播名单四处共用(review-1995 P0-1:lag_state 漏了这道
    豁免,把 urlhaus / smet_nrd 这类只有域名 / URL 键的源永久判「落后」)。
    未声明 key_types 的鸭子型桩源不跳(getattr None = 保持旧行为)。"""
    declared = getattr(source, "key_types", None)
    return declared is not None and "hash" not in declared


def _iter_hash_rows(base: Path):
    """流式过滤证据索引里的文件哈希行:先做等价前缀快筛(免把几十万
    条 URL 送进 normalize_url 白跑 urlsplit),再调 key_type_of 复核。
    前缀快筛 + key_type_of 数学上与直接调 key_type_of 完全等价
    (md5:/sha1:/sha256:/sha512: 之外的键 recognize 不可能返回 hash 型,
    §0.2(b) 已核实三处判定差异);存储层 _store._hash_value 复核原样
    保留,这里只是省 CPU。"""
    from ipdb import _revindex, _strkeys

    for canonical, ev in _strkeys.iter_rows(base):
        if not canonical.startswith(HASH_PREFIXES):
            continue
        if _revindex.key_type_of(canonical) != "hash":
            continue
        yield {"k": canonical, "e": ev}


def _retention_root(source, root) -> Path:
    """留档根目录:显式 root 优先;否则 <源._data_dir>/hash-retention
    (生产里 source._data_dir == ipdb._paths.data_dir(),与 default_root()
    同一路径;单测 tmp_path 造源时留档自动落 tmp,不污染全局目录);
    都没有才 default_root()。"""
    if root is not None:
        return Path(root)
    data_dir = getattr(source, "_data_dir", None)
    if data_dir:
        return Path(data_dir) / "hash-retention"
    return default_root()


# #2195 原型 P1:排序喂入开关。缺省开(#2267,所有者 2027-01-01 裁,
# reports/2027-01-01-sortedfeed-restore/rulings-2027-01-01-0224.md Q2):
# 12-31 部署 #2239 时服务器 override 里那行 `IP_RADAR_RETENTION_SORTED_FEED:
# "1"` 被顺手摘掉,生产回到旧路径 38 行/秒、占着唯一重建名额;开关不该靠
# 一行环境变量撑着,改成代码缺省开,`=0` 留作回退口。
_SORTED_FEED_ENV = "IP_RADAR_RETENTION_SORTED_FEED"

# 显式写成 off 的取值(含空串);未设按缺省开,其余取值一律按开处理。
_SORTED_FEED_OFF = {"", "0", "false", "no", "off"}


def sorted_feed_enabled() -> bool:
    """#2195 原型 P1:归档轮按留档键排序后再写入。缺省开,`=0` 可关(#2267)。"""
    import os
    return os.environ.get(_SORTED_FEED_ENV, "1").strip().lower() \
        not in _SORTED_FEED_OFF


def archive_source_keys(source, *, root=None, round_at=None,
                        store=None):
    """共用单源归档入口(设计稿 §9.2 用例 10/14):把 source 证据索引
    现役纪元的文件哈希行交给 RetentionStore.apply_round 更新留档。

    返回 RoundReport(成功)或 None(无已提交纪元 / 同纪元已归档 /
    失败)。任何失败不向上抛(留档失败不挡源重建),三痕迹:
    ① 日志 ERROR;② _lag.json(record_lag,独立短锁,主锁忙也落得进);
    ③ /api/db-status warnings(lag_warning_line 消费 _lag.json)。
    """
    from ipdb import _strkeys

    source_name = getattr(source, "name", None) \
        or getattr(source, "filename", str(source))
    # A5(#1865 设计稿 §2.2):谓词见 _skips_hash_archive(共用,不重复写)。
    if _skips_hash_archive(source):
        declared = getattr(source, "key_types", None)
        _log.info("hash retention: %s declares no hash key types %s — "
                  "skipping archive round", source_name, list(declared))
        return None
    target_root = _retention_root(source, root)
    base = _strkeys.keys_base(source)
    # #2195 原型 P3:源对象 → 路径的换算只在本函数(父进程有源对象,
    # 子进程只有路径);跑一轮的逻辑在 archive_keys_base,两层各一个主人。
    return archive_keys_base(source_name, base, root=target_root,
                             round_at=round_at, store=store)


def archive_keys_base(source_name, keys_base, *, root, round_at=None,
                      store=None):
    """跑一轮:读 keys_base(键库路径,不带纪元后缀)的哈希行,写 root
    下的留档索引;失败记 _lag.json。

    #2195 原型 P3 从 archive_source_keys 拆出:子进程拿不到父进程内存里的
    源对象,但拿得到路径;函数体与拆出前逐字一致(只有参数来源变了)。
    返回值与失败语义同 archive_source_keys。
    """
    target_root = Path(root)
    base = Path(keys_base)
    epoch = _lmdb.read_ptr(base)
    if epoch is None:
        return None                  # 没有已提交纪元,不动留档
    prev_epoch = None
    try:
        meta = read_meta(target_root)   # 纯 JSON 读,不开 LMDB
        sources_map = meta.get("sources")
        prev_rec = sources_map.get(source_name) \
            if isinstance(sources_map, dict) else None
        if isinstance(prev_rec, dict):
            prev_epoch = prev_rec.get("epoch")
    except Exception:                # noqa: BLE001 — meta 坏(含非对象 JSON,
        # RetentionUnavailable 之外的 AttributeError 等)一律不外抛挡重建,
        # 继续进 apply_round 按失败语义统一留痕(修批 P1-4)
        prev_epoch = None
    # #1989:锁外同纪元门已删(原修批 P2-4 的窄并发窗口,由 apply_round
    # 持锁复核取代;prev_epoch 只剩跨纪元告警在用)。
    st = store if store is not None else RetentionStore(target_root)
    now = round_at if round_at is not None else datetime.now(timezone.utc)
    try:
        # #2170:键库纪元探针——让渡拿回后重探,纪元推进就收工不覆盖
        # 新轮的记录(设计 §4 步骤④的守卫;probe 只读 ptr,便宜)。
        # #2195 原型 P1:开关开时行先过外部排序(分桶落盘、两遍,见
        # _spool 模块头);开关关 = 惰性导入都不发生,零改动。
        rows = _iter_hash_rows(base)
        if sorted_feed_enabled():
            from ipdb._hashretention import _spool
            rows = _spool.sorted_rows(rows, _spool.spool_dir(target_root,
                                                             source_name))
        report = st.apply_round(source_name, now, rows,
                                epoch=epoch,
                                epoch_probe=lambda: _lmdb.read_ptr(base))
    except Exception as exc:         # noqa: BLE001 — 接住一切运行时异常,
        # 不挡源重建(KeyboardInterrupt / SystemExit 是 BaseException,不吞)
        err_tail = f"{type(exc).__name__}: {exc}"[-300:]
        _log.error("hash retention apply failed for %s epoch=%s: %s",
                   source_name, epoch, err_tail)
        try:
            record_lag(target_root, source_name, epoch, err_tail, at=now)
        except Exception:            # noqa: BLE001 — 登记失败只加日志,绝不外抛
            _log.error("hash retention record_lag failed for %s (disk?)",
                       source_name, exc_info=True)
        return None
    # 轮已提交(compaction_failed = True 也是已提交,不算「这轮没做」,
    # H1 修批 P2-5 的语义,不记 _lag.json)。#1989:同纪元被持锁复核拦下
    # = 已归档过,与旧锁外门同义返回 None,顺手清残留 _lag.json。
    if report.skipped_same_epoch:
        try:
            clear_lag(target_root, source_name)
        except OSError as exc:
            _log.warning("hash retention clear_lag failed for %s: %s",
                         source_name, exc)
        return None
    try:
        clear_lag(target_root, source_name)
    except OSError as exc:
        _log.warning("hash retention clear_lag failed for %s: %s",
                     source_name, exc)
    if isinstance(prev_epoch, int) and not isinstance(prev_epoch, bool) \
            and epoch - prev_epoch > 1:
        _log.warning(
            "hash retention skipped epochs for %s: previous=%d current=%d "
            "(intermediate exports not archived)",
            source_name, prev_epoch, epoch)
    return report


# ── #2195 原型 P3:归档子进程车道(开关缺省关;先例 _tasks._rebuild_via_subprocess
#    + _rebuild_child,ADR 0012 定案 5「运营轮是短命进程」)─────────────

# 开关登记:恰好 1 才开,缺省关(翻缺省等所有者裁,R3)。
_ARCHIVE_SUBPROCESS_ENV = "IP_RADAR_RETENTION_ARCHIVE_SUBPROCESS"

# 在跑的归档子进程登记(pid → Popen):stop_seed 关停时逐个 terminate;
# archive_in_subprocess 起子进程登记、收尾摘除。
_archive_children: dict = {}
_archive_children_lock = threading.Lock()


def archive_subprocess_enabled() -> bool:
    """#2195 原型 P3:归档子进程车道开关(写法照 catchup_enabled)。
    恰好 "1" 才真,缺省关。"""
    import os
    return os.environ.get(_ARCHIVE_SUBPROCESS_ENV, "") == "1"


def archive_in_subprocess(source, *, root, round_at=None,
                          stop_event=None, argv=None):
    """起子进程 `python -m ipdb._hashretention archive …` 跑一轮,父进程
    只做监督(#2195 原型 P3;归档期间主进程不再开留档写环境,哈希查询的
    留档读取不再撞 py-lmdb 同进程双开,design-hashret-scale.md Q2b)。

    子进程退出协议(stdout 一行):`OK <json>` = 成功,解析成摘要 dict
    返回;`DONE none` = 跳过 / 键库没纪元,返回 None;非 0 退 / stop /
    停顿 / 读事故都返回 None 并记日志。argv 是给测试传假命令的公开缝;
    stop_event 置位后终止子进程(宽限后 kill,照 _tasks._TERM_GRACE_S);
    距上一行输出超过 IP_RADAR_REBUILD_QUIET_MAX_MIN 判停顿,终止。
    返回前子进程必已被回收,不留僵尸。
    """
    from ipdb import _strkeys, _tasks

    source_name = getattr(source, "name", None) \
        or getattr(source, "filename", str(source))
    keys_base = _strkeys.keys_base(source)
    if argv is None:
        # R1-3(#2195 评审):argv 里的路径都 resolve——子进程 cwd 定在
        # backend/,keys_base(_strkeys)与 root 相对 IP_RADAR_DATA_DIR 时
        # 会相对不同目录解析,子进程判 ptr 不在 → 永不归档。
        argv = [sys.executable, "-m", "ipdb._hashretention", "archive",
                "--source", source_name,
                "--keys-base", str(Path(keys_base).resolve()),
                "--root", str(Path(root).resolve())]
        if round_at is not None:
            argv += ["--round-at", round_at.isoformat()
                     if isinstance(round_at, datetime) else str(round_at)]
    # cwd 定到 backend/:python -m ipdb… 在任何启动目录下都能导入
    # (__file__ = backend/ipdb/_hashretention/_hook.py,parents[2] = backend/)。
    # R1-5(#2195 评审):spawn 失败(2 GB 机器 fork 失败不是空想)记 ERROR、
    # 当该源失败,播种 loop 继续——进程内路径的契约是「任何失败不向上抛、
    # 不挡」;炸出去会被 _seed_worker 兜住,但后面排队的源这一轮全不跑。
    try:
        proc = subprocess.Popen(
            argv, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True,
            encoding="utf-8", errors="replace",
            cwd=str(Path(__file__).resolve().parents[2]))
    except Exception as exc:         # noqa: BLE001 — spawn 失败 ≠ 崩溃,不外抛
        _log.error("hash-retention archive child spawn failed (source=%s): %s",
                   source_name, exc)
        return None
    with _archive_children_lock:
        _archive_children[proc.pid] = proc
    try:
        return _supervise_archive_child(proc, source_name,
                                        stop_event=stop_event,
                                        quiet_max_s=_tasks._rebuild_quiet_max_s())
    finally:
        with _archive_children_lock:
            _archive_children.pop(proc.pid, None)


def _supervise_archive_child(proc, source_name, *, stop_event,
                             quiet_max_s):
    """archive_in_subprocess 的监督循环(结构照 _tasks._rebuild_via_subprocess:
    stdout / stderr 各一个读线程 + 队列轮询,不阻塞读)。"""
    from ipdb import _tasks

    # R1-6(#2195 评审):尾部有界 deque,长轮不涨内存;失败时拼进 ERROR。
    stderr_tail: deque[str] = deque(maxlen=40)
    in_traceback = False

    def _drain_stderr() -> None:
        # 逐行转发:行首级别词定级(basicConfig 缺省格式是 LEVEL:name: msg)——
        # ERROR: 开头 → error、WARNING: 开头 → warning,其余 INFO;
        # Traceback 段(到空行为止)整段 WARNING。子进程日志行与主进程跑时
        # 同格式,可能带源名:两条 ERROR(「归档子进程静默超过…」
        # 「archive child failed rc=…」)与 argv --source 都带源名(进程内
        # archive_keys_base 的 apply failed 行本来就带);
        # test_catchup_private_source_not_leaked 钉的只是 db-status 面。
        nonlocal in_traceback
        try:
            for ln in proc.stderr:
                text = ln.rstrip()
                if text:
                    stderr_tail.append(text)
                if text.startswith("Traceback"):
                    in_traceback = True
                elif in_traceback and not text.strip():
                    in_traceback = False
                if in_traceback and text:
                    _log.warning("hash-retention archive child: %s", text)
                elif text.startswith("ERROR:"):
                    _log.error("hash-retention archive child: %s", text)
                elif text.startswith("WARNING:"):
                    _log.warning("hash-retention archive child: %s", text)
                elif text:
                    _log.info("hash-retention archive child: %s", text)
        finally:
            stderr_tail.append(None)         # 结束标记

    stderr_thread = threading.Thread(target=_drain_stderr, daemon=True)
    stderr_thread.start()

    stdout_q: queue.Queue = queue.Queue()

    def _drain_stdout() -> None:
        try:
            for ln in proc.stdout:
                stdout_q.put(ln)
        except BaseException as exc:         # noqa: BLE001 — 读事故随队列递回
            stdout_q.put(exc)
        finally:
            stdout_q.put(None)               # 结束信号必达

    stdout_thread = threading.Thread(target=_drain_stdout, daemon=True)
    stdout_thread.start()

    def _terminate_and_wait() -> None:
        proc.terminate()
        try:
            proc.wait(timeout=_tasks._TERM_GRACE_S)
        except subprocess.TimeoutExpired:
            proc.kill()
            proc.wait()

    last_line: str | None = None
    reason: str | None = None
    last_output = time.monotonic()           # 停顿线基线 = 车道起点
    try:
        while True:
            try:
                item = stdout_q.get(timeout=_tasks._STDOUT_POLL_S)
            except queue.Empty:
                if stop_event is not None and stop_event.is_set():
                    reason = "stop"
                elif quiet_max_s is not None and \
                        time.monotonic() - last_output >= quiet_max_s:
                    reason = "quiet"
                if reason:
                    break
                continue
            if isinstance(item, BaseException):
                reason = "read_error"
                _log.error("hash-retention archive child stdout read "
                           "failed: %s", item)
                break
            if item is None:
                # R2-1(#2203 评审):stop_seed 先置事件再 terminate,EOF
                # 常先于空转轮询到达——事件已置位时按取消终态收尾(照
                # _rebuild_via_subprocess 对取消不记 failed 的口径),否则
                # 正常关停会被记成「archive child failed rc=…」。
                if stop_event is not None and stop_event.is_set():
                    reason = "stop"
                break                        # stdout EOF:子进程退出中
            text = item.strip()
            if text:
                last_output = time.monotonic()
                last_line = text
            if stop_event is not None and stop_event.is_set():
                reason = "stop"
                break
        if reason:
            _terminate_and_wait()
            if reason == "quiet":
                _log.error("hash retention: 归档子进程静默超过 %g 分钟,已终止"
                           " (source=%s)", quiet_max_s / 60.0, source_name)
            elif reason == "stop":
                # OCR-2203-1(#2203 三轮)+ N1(#2203 四轮):取消判据 =
                # stop_event 置位,信息行跟着取消终态走。措辞不写「signal」
                # ——事件置位只证明「父进程想取消」,不证明子进程死于信号
                # (r16:没人发过信号,rc=1 也是这条路径;「无证据即无话」)。
                # 正常关停留信息行、不留 failed rc=。
                _log.info("hash-retention archive child cancelled "
                          "(stop_event set) rc=%s (source=%s)",
                          proc.returncode, source_name)
        else:
            # R1-6(#2195 评审,照 _rebuild_child 先例):EOF 后的 wait 留
            # 上限兜底(子进程关了 stdout 却卡在收尾时不无限期挂住;
            # quiet_max_s 为 None = 不设上限),超时 kill。
            try:
                rc = proc.wait(timeout=quiet_max_s)
            except subprocess.TimeoutExpired:
                proc.kill()
                proc.wait()
                _log.error("hash-retention archive child hung after stdout "
                           "EOF (source=%s), killed", source_name)
                return None
            stderr_thread.join(timeout=5.0)
            if rc == 0 and last_line is not None \
                    and last_line.startswith("OK "):
                try:
                    return json.loads(last_line[3:])
                except ValueError:
                    _log.error("hash-retention archive child OK line not "
                               "JSON: %.200s", last_line)
                    return None
            if rc != 0:
                # N2(#2203 四轮):判据统一成「监督循环没看到 stop 就是
                # 失败」。走到这里说明读到 EOF 时事件还没置位,stop_seed
                # 没 terminate 过它,非 0 退出码只能来自子进程自身失败或
                # 外部 kill(OOM-kill -9 等)——按失败留尾,不当取消降成
                # INFO(「无证据即无话」)。EOF 后事件才置位的窄窗也按失败
                # 记:stderr 已被 _drain_stderr 逐行实时转发,证据没有丢。
                tail = "\n".join(
                    ln for ln in stderr_tail if ln is not None)[-2000:]
                _log.error("hash-retention archive child failed rc=%s "
                           "(source=%s): %s", rc, source_name, tail)
            # rc == 0 且 DONE none / 没有协议行 → 返回 None(跳过语义)
            return None
    finally:
        stdout_thread.join(timeout=5.0)
        stderr_thread.join(timeout=1.0)
    return None


# ── 盘忙让路(#2327,裁决 rulings-2027-01-02-0126 Q1;facts-archive-
# codelake.md §3 候选 1)────────────────────────────────────────
# 归档挪出重建名额后,播种车道与重建车道在盘上正面相遇:重建在写时
# 归档每行一次统计表 4K 冷读(facts §2 实测:apply 期宿主 sda %util
# 95.6%、系统 %iowait 52.8%),双方一起掉速。所以开一轮归档前先看:
# 重建在途(父进程任务表有非终态任务)或短窗 iowait 高于阈值 → 等
# busy_poll_s 重看。归档已在跑时重建进来不抢沿用现有让渡锁
# yield_lock(_index.py,#2170),本组函数只管「开轮前」这一个方向。
TUNING = {"iowait_threshold": 0.25,
          "iowait_window_s": 1.0,
          "busy_poll_s": 5.0,
          "max_wait_s": 6 * 3600.0}
# 阈值依据:慢盘宿主重建/归档期实测 %iowait ~50%+(facts §5),空闲
# 基线 <5%,0.25 取中留余量;窗口 1 秒 = /proc/stat 两次采样的最小
# 可用粒度;轮询 5 秒与调度扫描节奏同量级,探针本身便宜。max_wait_s 6 小时
# = 让路截止(#2347,#2164 R4(a);#2341 E6:生产最长连续让路 2.8 小时,无截止
# = 一轮被无限期摸走)。TUNING 是
# 公开测试缝(照 _segtable.TUNING 口径:测试 setattr,生产只读)。
# 口径(review-2327-r1 P2-A 最小裁):iowait 半边按小核宿主标定——
# 比值 = 全 CPU iowait jiffies / 总 jiffies,单线程等盘的上限 ≈ 1/nCPU
# (生产 2 核实测 52.8% 可达;≥5 核宿主即使盘忙也基本不触发),多核
# 宿主主要靠「重建在途」信号让路。按 cpu_count 归一进候选清单,等
# 所有者裁,本票不改阈值关系。
LAST_QUIET_AT = 0.0        # 上次「盘闲」判定的 monotonic 时刻(wait_disk_quiet 用;
                            # 公开名,测试直接复位,#557 私名 patch 基线只许降)


def _iowait_sample(path="/proc/stat"):
    """读 path 的 cpu 行,回 (总 jiffies, iowait jiffies);非 Linux
    / 读坏回 None(探针 best-effort,拿不到读数 = 不让路)。
    列序(review-2327-r1 P0-A):user nice system idle iowait irq softirq
    steal — iowait 是第 5 列(vals[4]);分母只取前 8 列,guest /
    guest_nice 已含在 user 里,算进总和会重复计(review P3-1)。"""
    try:
        with open(path, "rb") as f:
            for line in f:
                if line.startswith(b"cpu "):
                    vals = [int(v) for v in line.split()[1:]]
                    return (sum(vals[0:8]), vals[4])    # 第 5 列 = iowait
    except (OSError, ValueError, IndexError):
        return None
    return None


def _rebuild_in_flight() -> bool:
    """父进程任务表里有非终态任务(state 不在 TASK_STATES_TERMINAL:
    排队 / 运营轮 running / 下载 / 重建都算)→ 盘上有人在写。终态词表
    只认 ipdb._task_state 的单一来源(#2335 一审 P1-D,不手抄元组)。
    盲区(#2335 一审 P2-D):段表 / 键表整表重建直接抢建表阀门、不进
    任务表,这个信号看不见它们——那类盘忙只靠 iowait 半边兜(且按
    P2-A 口径仅小核宿主有效);阀门缝并入忙信号进候选清单。
    导入失败(归档子进程里没有任务表)回 False(fail-open,探针绝不
    挡播种;留一行 DEBUG 可证伪)。"""
    try:
        from ipdb import _registry
        snap = _registry.manager.snapshot()
    except Exception:            # noqa: BLE001 — 探针绝不挡播种
        _log.debug("_rebuild_in_flight: snapshot unavailable, fail-open",
                   exc_info=True)
        return False
    from ipdb._task_state import TASK_STATES_TERMINAL
    for t in snap.get("tasks", []):
        st = t.get("state")
        if st is not None and st not in TASK_STATES_TERMINAL:
            return True
    return False


def _disk_busy(*, probe=None, rebuild_in_flight=None) -> bool:
    """重建在途,或 iowait_window_s 短窗里 iowait 占比高于阈值 → 盘忙。
    probe / rebuild_in_flight:测试缝(缺省 None = 真探针/真任务表)。
    盲区(P2-D):段表 / 键表整表重建不进任务表,重建在途信号看不见,
    只剩 iowait 半边兜(仅小核宿主有效,见 TUNING 注释)。"""
    rif = rebuild_in_flight if rebuild_in_flight is not None \
        else _rebuild_in_flight
    prb = probe if probe is not None else _iowait_sample
    if rif():
        return True
    window = TUNING["iowait_window_s"]
    a = prb()
    if a is None or window <= 0:
        return False
    time.sleep(window)
    b = prb()
    if b is None:
        return False
    dtot, dio = b[0] - a[0], b[1] - a[1]
    return dtot > 0 and dio / dtot > TUNING["iowait_threshold"]


def wait_disk_quiet(stop_event=None, *, probe=None,
                    rebuild_in_flight=None) -> None:
    """盘忙就让路(#2327):每 busy_poll_s 重看,直到盘闲或 stop 置位。
    只在播种开轮前调。让路有截止 TUNING["max_wait_s"](缺省 6 小时,
    #2347 R4(a);review-2350 P3:截止按源各算——放弃后不盖 LAST_QUIET_AT,
    盘一直忙时名单里 N 个源各等满 6 小时、各打一条 WARNING,不是整次补播
    共享一份):超时 WARNING 后不再等——让路是建言,落库是正业,
    补播名单下次扫描会重算。距上一次「盘闲」判定不到 busy_poll_s 时直接回(判定还
    新鲜,免得小源名单逐源重付 iowait 窗口)。probe /
    rebuild_in_flight 是只给测试用的参数缝(#557:缺省 None =
    生产行为不变,用真探针/真任务表)。"""
    global LAST_QUIET_AT
    rif = rebuild_in_flight if rebuild_in_flight is not None \
        else _rebuild_in_flight
    prb = probe if probe is not None else _iowait_sample
    if time.monotonic() - LAST_QUIET_AT < TUNING["busy_poll_s"]:
        return
    waited_from = time.monotonic()
    deadline = waited_from + TUNING["max_wait_s"]   # #2347:让路截止
    n_polls = 0
    while True:
        if stop_event is not None and stop_event.is_set():
            # stop 出口不盖「盘闲」章(#2335 一审 P1-B):换了手的新线程
            # 不能拿旧线程的判定短路掉开轮前的盘检。
            return
        if not _disk_busy(probe=prb, rebuild_in_flight=rif):
            break
        if time.monotonic() >= deadline:
            # #2347 R4(a):截止到点不无限等;WARNING 后直接开轮——盘忙
            # 照开,慢一轮总比永远不落强。不盖「盘闲」章、不发 resumed
            # INFO(与 stop 出口同口径:没等到盘闲就不留判定)。
            _log.warning("seed lane gave up waiting for quiet disk after "
                         "%.0fs (max_wait_s); starting round on busy disk",
                         time.monotonic() - waited_from)
            return
        if n_polls == 0:
            busy_reason = ("rebuild in flight" if rif()
                           else "iowait window above threshold")
            _log.info("seed lane yielding: %s; re-check every %.0fs",
                      busy_reason, TUNING["busy_poll_s"])
        time.sleep(TUNING["busy_poll_s"])
        n_polls += 1
    # 让路起点 / 恢复各一行 INFO(#2335 一审 P2-B):运营看到「留档落后」
    # 要能分清是在让路还是卡死(先例 #1992 / #2163 大源归档零日志)。
    LAST_QUIET_AT = time.monotonic()   # 因盘闲退出才盖「盘闲」章
    if n_polls:
        _log.info("seed lane resumed after %.1fs (%d re-checks)",
                  time.monotonic() - waited_from, n_polls)


def seed_unarchived_sources(sources=None, *, root=None, now_fn=None,
                            stop_event=None, runner=None) -> list[str]:
    """启动播种(设计稿 §9.2 用例 15,#1989 改判):对启用且声明 has_keys、
    证据索引已有提交纪元的源,按「留档 meta 纪元 ≠ 键库 ptr 纪元」补播
    (开关 IP_RADAR_RETENTION_CATCHUP 缺省开;设为 0 回旧语义——只补
    首建,纪元推进不补)。补播先小后大(键库 .count 升序,免得大源一轮
    一小时挡住其余源);在途活进程(登记属主 pid 活着)跳过。返回本轮
    新归档的源名列表。

    无可播源时零写盘立刻返回(不建 hash-retention/ 目录)——冷启动与
    空数据目录无副作用。RetentionUnavailable 不猜着写盘,等下一轮重建
    补课。"""
    from ipdb import _registry, _strkeys

    src_list = list(sources) if sources is not None \
        else list(_registry.enabled_sources())
    ready = [s for s in src_list
             if getattr(s, "has_keys", False)
             and not _skips_hash_archive(s)
             and _lmdb.read_ptr(_strkeys.keys_base(s)) is not None]
    if not ready:
        return []
    target_root = Path(root) if root is not None else default_root()
    try:
        # #1989:读记录从开 RetentionReader 换成纯 JSON 的 read_meta——
        # 纪元等式只需要 meta 里的 sources 块;一次读入,两个分支与
        # catchup_candidates 共用(review-1995 P3)。
        meta = read_meta(target_root) if target_root.exists() \
            else {"sources": {}}
    except RetentionUnavailable as exc:
        _log.warning(
            "hash retention startup seed skipped: retention store "
            "unavailable (%s)", exc)
        return []                # 不猜着写盘,等下一轮重建补课
    meta_sources = meta.get("sources", {})
    if catchup_enabled():
        # #1989 R2:按纪元等式算补播名单(留档旧于键库 / 无记录;留档
        # 新于键库 = 异常不补只告警;在途活进程跳过),小源先。
        todo = catchup_candidates(ready, root=target_root, meta=meta)
    else:
        # 旧语义(#1989 R5 开关关):只补「留档里没有记录」的源,
        # 纪元推进不重播(H2 设计件第 d 条,开关关时逐字保留)。
        todo = [s for s in ready
                if (getattr(s, "name", None)
                    or getattr(s, "filename", str(s))) not in meta_sources]
    # #2195 原型 P3:「怎么跑一轮」只在这一处决定(没传 runner 才读开关);
    # _seed_worker 与其余调用方不用改。
    if runner is None:
        if archive_subprocess_enabled():
            def runner(s, *, root, round_at=None):
                return archive_in_subprocess(
                    s, root=root, round_at=round_at, stop_event=stop_event)
        else:
            runner = archive_source_keys
    seeded: list[str] = []
    for s in todo:
        if stop_event is not None and stop_event.is_set():
            break
        # #2327 盘忙让路:每个源开轮前看一眼(名单小源先,探针便宜);
        # 忙时逐 poll 重看直到盘闲。已在跑的轮让不让由 yield_lock 管。
        wait_disk_quiet(stop_event)
        if stop_event is not None and stop_event.is_set():
            break    # 让路期间收到 stop:别再开轮(#2327,等完重看再干)
        rep = runner(
            s, root=target_root,
            round_at=(now_fn() if now_fn is not None else None))
        if rep is not None:
            seeded.append(getattr(s, "name", None)
                          or getattr(s, "filename", str(s)))
    return seeded


# ── 启动播种后台线程(照 ipdb/_dns_obs.py 的模块级单例模式;公开名,
#    测试免私名 patch)────────────────────────────────────────────

_seed_lock = threading.Lock()
_seed_stop: threading.Event | None = None
_seed_thread: threading.Thread | None = None


def _seed_heartbeat_sink(msg: str, root: Path | str) -> None:
    """#2163:播种线程的 heartbeat_stage 日志出口——无出口时它整个是
    no-op(#1992 缺口:大源归档十几小时零日志零进度)。review-2168 P2-1:
    只认本车道的心跳(archive / spill / sort-read / plan 开头;plan =
    差量比对扫描,#2357),#2195 原型 P1
    把后两个加进放行名单——开关开时播种车道里第一遍整段不能零进度
    日志；P3 子进程车道的心跳另落一行 STAGE 到 stdout 喂父进程静默线,
    但放行名单仍只归本函数),别的车道(keys-spill / compact /
    rev-harvest 等)直接返回，恢复成以前的无出口 no-op；进度读
    _seed_worker 传入的 root，与 apply_round 写进度的 _retention_root
    同一个目录。
    子进程车道(__main__._child_sink)包住本函数,心跳另落一行 STAGE 到
    stdout 喂父进程静默线(#2195 原型 P3 评审 R1-1);本函数自己只走
    stderr,日志面不变。"""
    if not msg.startswith(("archive ", "spill ", "sort-read ", "plan ")):
        return
    try:
        rec = read_progress(Path(root))
    except Exception:                # noqa: BLE001 — 读坏了退裸行
        rec = None
    if rec is not None:
        _log.info("hash retention archive progress: source=%s archived=%s "
                  "skipped=%s", rec.get("source"), rec.get("archived_rows"),
                  rec.get("skipped_rows"))
    else:
        _log.info("hash retention archive heartbeat: %s", msg)


def _seed_worker(name, stop_event: threading.Event, sources, root) -> None:
    target_root = Path(root) if root is not None else default_root()

    def sink(msg: str) -> None:
        # P2-1:闭包把本轮 root 带进出口,出口读的与写的是同一个目录。
        _seed_heartbeat_sink(msg, root=target_root)

    prev_sink = _lmdb.set_stage_sink(sink)
    try:
        seed_unarchived_sources(sources=sources, root=root,
                                stop_event=stop_event)
    except Exception:
        # 线程体全兜:conftest 的 no_thread_exception_leaks 会让任何漏出
        # 的未捕获异常打红无关用例;播种失败不挡启动,下轮重建补课。
        _log.exception("hash-retention startup seed failed")
    finally:
        # P3:先比当前出口还是不是自己的再恢复——start_seed_background 只
        # 等旧线程 1 秒，旧线程晚一步退出尽量不顶掉新线程刚注册的出口。
        if _lmdb._STAGE_SINK is sink:
            _lmdb.set_stage_sink(prev_sink)
        _background.unregister(name)


def start_seed_background(*, sources=None, root=None) -> threading.Thread:
    """起名为 hash-retention-seed 的守护线程跑播种。持锁先给旧 stop 置位
    并等旧线程至多 1 秒退出(测试反复起停 lifespan 不累积线程),再建
    新 Event 起新线程。先登记再 start(U4 §11-1):空表线程几微秒就跑完,
    退出方的注销不会跑在登记之前。"""
    global _seed_stop, _seed_thread
    with _seed_lock:
        if _seed_stop is not None:
            _seed_stop.set()
        if _seed_thread is not None and _seed_thread.is_alive():
            _seed_thread.join(timeout=1.0)
        stop_event = threading.Event()
        _seed_stop = stop_event
        name = _background.unique_name("hash-retention-seed")
        t = threading.Thread(
            target=_seed_worker, args=(name, stop_event, sources, root),
            daemon=True, name="hash-retention-seed")
        _background.register(name, stop_seed,
                             lambda limit: _background.join_thread(t, limit))
        _seed_thread = t
        t.start()
        return _seed_thread


def seed_thread_alive() -> bool:
    """#1989 R4:播种线程是否在跑(调度器重拉前看一眼,线程在跑就不重复
    起,也不打断在途播种;公开名,测试免私名 patch)。"""
    t = _seed_thread
    return t is not None and t.is_alive()      # R2 触发点(调度器重拉前看)


def stop_seed() -> None:
    """只 set 不 join(_warm.stop() 惯例;守护线程,进程退出自收)。
    #2195 原型 P3:在跑的归档子进程一并 terminate(监督线程走自己的
    stop / EOF 路径收尾回收)。"""
    with _seed_lock:
        if _seed_stop is not None:
            _seed_stop.set()
    with _archive_children_lock:
        children = list(_archive_children.values())
    for proc in children:
        try:
            proc.terminate()
        except Exception:                # noqa: BLE001 — 已退的进程 terminate 会抛,不管
            pass


def join_seed(timeout: float = 5.0) -> bool:
    """优雅等播种线程结束(判定「播种已完成」的同步缝;卡 4 U4 由
    U4 改正式名字,回「已不在跑」)。"""
    with _seed_lock:
        t = _seed_thread
    return _background.join_thread(t, timeout)


# ── #1989:落后判据(纪元等式)+ db-status 三句 + 补播名单 ─────────

# R4 阈值(裁决 2026-12-25 04:45 条):定义与注释放 _layout(接入层与
# status() 读数面共用同一把尺,review-1995 P2-4)。

# R5 环境开关:缺省开补播,设 0 一键关(分步上线:第一次部署可关着只看
# 可见性读数)。开关关时播种保持旧语义(只补首建),warnings 照报(只报
# 不补)。
_CATCHUP_ENV = "IP_RADAR_RETENTION_CATCHUP"

# 「留档纪元新于键库」已打过 WARNING 的源名(进程级;见 catchup_candidates)
_ahead_warned: set[str] = set()


def catchup_enabled() -> bool:
    """#1989 R5:补播开关。缺省开;IP_RADAR_RETENTION_CATCHUP=0 关。"""
    import os
    return os.environ.get(_CATCHUP_ENV, "") != "0"


class LagState(NamedTuple):
    """#1989:一个源的留档落后态(lag_state 产出;纯读,字段全可缺)。"""
    source: str
    keys_epoch: int | None
    archived_epoch: int | None
    lag_age_s: float | None          # 键库 .ptr 的 mtime 距今(= 落后时长)
    in_progress: dict | None         # meta.in_progress[源] 原样
    owner_alive: bool | None         # round_owner_alive(登记)


def lag_state(source, *, root=None, now=None, meta=None) -> LagState | None:
    """#1989:一个源的留档落后态,纯读(read_ptr / read_meta / .ptr 文件
    mtime),任何异常都不外抛——db-status 不 500 的底线(沿用 #1990 容错
    写法)。键库无已提交纪元(.ptr 缺)→ 返回 None(不判落后,没得比)。
    meta:调用方已读的 index.lmdb.meta(review-1995 P3:一次 db-status
    健康检查读一次,不每源重读;不传则自读)。"""
    try:
        if _skips_hash_archive(source):
            return None             # 不声明 hash 键型的源没有留档可比(P0-1)
        from ipdb import _strkeys
        name = getattr(source, "name", None) \
            or getattr(source, "filename", str(source))
        base = _strkeys.keys_base(source)
        keys_epoch = _lmdb.read_ptr(base)
        if keys_epoch is None:
            return None
        ptr_file = _lmdb.ptr_path(base)
        now_dt = now if now is not None else datetime.now(timezone.utc)
        lag_age = None
        if ptr_file.exists():
            lag_age = max(0.0, now_dt.timestamp() - ptr_file.stat().st_mtime)
        archived = None
        journal = None
        target_root = Path(root) if root is not None else default_root()
        try:
            if meta is None:
                meta = read_meta(target_root)
            rec = meta.get("sources", {}).get(name)
            if isinstance(rec, dict):
                e = rec.get("epoch")
                if isinstance(e, int) and not isinstance(e, bool):
                    archived = e
            ip = meta.get("in_progress")
            if isinstance(ip, dict) and isinstance(ip.get(name), dict):
                journal = ip[name]
        except Exception:            # noqa: BLE001 — meta 坏照「无记录」处理
            pass                     # archived 保持 None(落后)
        owner = round_owner_alive(journal) if journal else None
        return LagState(name, keys_epoch, archived, lag_age, journal, owner)
    except Exception:                # noqa: BLE001 — 源桩缺 _data_dir 等一律吞
        return None


def _fmt_hours(seconds: float) -> str:
    return f"{seconds / 3600.0:.1f}"


def _lag_warning_line_impl(sources, *, root, now) -> str | None:
    # 生产唯一调用点 _registry.get_status 不传 root(root=None)。下面三个
    # 消费方只有 read_lag 自己兜底 None,read_meta(root=None) 会在
    # meta_path 里 Path(None) 抛 TypeError 被吞成空 meta → 所有源被误判
    # 「留档纪元 None」(#2093,事实包 §3)。开头统一解析一次,三处共用。
    target_root = Path(root) if root is not None else default_root()
    names = [getattr(s, "name", None) or getattr(s, "filename", str(s))
             for s in sources]
    parts: list[str] = []
    # 现有的 _lag.json 那句原样保留(真失败带不了错误文本,排最前)
    lag = read_lag(target_root)
    failed = [n for n in names if n in lag]
    if failed:
        parts.append(f"哈希留档上次归档失败:{', '.join(failed)}")
    # #1989 三句:中断(立即)> 进行过久(2 小时)> 落后(30 分钟宽限);
    # 留档纪元新于键库 = 异常只报不补。每源至多一句。
    # meta 一次读入、全名单共用(review-1995 P3:健康检查 30 秒一打,
    # 别每源各读一遍);读坏了照「无记录」处理。
    try:
        meta = read_meta(target_root)
    except Exception:                # noqa: BLE001 — meta 坏不 500
        meta = {}
    interrupted: list[str] = []
    too_long: list[str] = []
    behind: list[str] = []
    anomaly: list[str] = []
    now_dt = now if now is not None else datetime.now(timezone.utc)
    for s in sources:
        st = lag_state(s, root=target_root, now=now_dt, meta=meta)
        if st is None:
            continue
        # #1999 单元 A:判定次序抽进 _layout.lag_kind(逐源细分状态,
        # /api/sources 与命令行 status 共用);本函数只按返回值分桶,
        # 拼句逐字不变。
        kind = lag_kind(keys_epoch=st.keys_epoch,
                        archived_epoch=st.archived_epoch,
                        lag_age_s=st.lag_age_s,
                        in_progress=st.in_progress,
                        owner_alive=st.owner_alive, now=now_dt)
        if kind == "interrupted":
            journal = st.in_progress
            interrupted.append(
                f"{st.source}(纪元 {journal.get('epoch')}, "
                f"始于 {journal.get('round_at')})")
        elif kind == "long_running":
            age = round_age_s(st.in_progress, now_dt)
            line = f"{st.source}(已 {_fmt_hours(age)} 小时)"
            # #2163:进度段(无进度文件 = 空串,行与改动前逐字相同)。
            line += progress_suffix(target_root, st.source)
            too_long.append(line)
        elif kind == "anomaly":
            anomaly.append(
                f"{st.source}(键库 {st.keys_epoch}, 留档 {st.archived_epoch})")
        elif kind == "behind":
            behind.append(
                f"{st.source}(键库纪元 {st.keys_epoch}, "
                f"留档纪元 {st.archived_epoch}, "
                f"已落后 {_fmt_hours(st.lag_age_s)} 小时)")
    if interrupted:
        parts.append("哈希留档归档中断:" + ", ".join(interrupted))
    if too_long:
        parts.append("哈希留档归档进行过久:" + ", ".join(too_long))
    if behind:
        parts.append("哈希留档落后:" + ", ".join(behind))
    if anomaly:
        parts.append("哈希留档纪元异常:" + ", ".join(anomaly))
    if not parts:
        return None
    return "; ".join(parts)


def lag_warning_line(allowed_sources, *, root=None, now=None) -> str | None:
    """/api/db-status 警告句(#1989 R4):allowed 名单内的源对象按态拼句——
    _lag.json 失败句(原样保留)+ 中断 / 进行过久 / 落后 / 纪元异常。
    名单由调用方(_registry.get_status)按 allowed 收窄后才传进来,
    私源名不出海——本函数只做拼装,不再过滤(纯名字串的兼容分支已删,
    review-1995 P3:只被空测试用过)。本函数绝不抛(演示守卫
    端点兼健康检查地址,#1990 容错写法)。"""
    try:
        return _lag_warning_line_impl(allowed_sources, root=root, now=now)
    except Exception:                # noqa: BLE001 — 兜底,绝不 500
        _log.exception("hash retention lag_warning_line failed; returning None")
        return None


# #1999:细分状态 → /api/sources 行上的粗态词。in_flight 归 ok(正在
# 归档,不等人处理);anomaly(R1 裁决通过,2026-12-26 所有者裁:作为
# 第五种可见状态)原样透传,不再并入 ok。
_COARSE = {"synced": "ok", "grace": "ok", "in_flight": "ok",
           "yielding": "ok",
           "behind": "behind", "interrupted": "interrupted",
           "long_running": "long_running", "anomaly": "anomaly"}
# yielding 归 ok(#2170 评审 P1-4):让渡窗口是正常态(在等锁拿回,与
# in_flight 同义)。lag_rows 直接查本表,缺键会 KeyError 被外层 except
# 吞成空表——任一源让渡时 /api/sources 全部留档行变 null。


def lag_rows(sources, *, root=None, now=None) -> dict[str, dict | None]:
    """每个源一行留档状态,给 /api/sources 用(#1999)。返回
    {源名: 行 或 None};行 = {"state", "archived_epoch", "keys_epoch",
    "age_s"} 四键。不参与哈希留档的源(没有键库,或声明了键型且不含
    hash)→ None。now 只取一次整批共用(同一响应里「距今」同一时刻);
    meta 也只读一次整批共用(照 _lag_warning_line_impl:读坏照无记录)。
    age_s 按状态取:interrupted / long_running = 这一轮归档开始至今
    (round_age_s);其余 = 键库 .ptr 提交至今(st.lag_age_s,可 None)。
    永不抛(照 lag_state / lag_warning_line 的兜错)。"""
    try:
        now_dt = now if now is not None else datetime.now(timezone.utc)
        target_root = Path(root) if root is not None else default_root()
        try:
            meta = read_meta(target_root)
        except Exception:            # noqa: BLE001 — meta 坏照「无记录」处理
            meta = {}
        rows: dict[str, dict | None] = {}
        for s in sources:
            st = lag_state(s, root=root, now=now_dt, meta=meta)
            if st is None:
                name = getattr(s, "name", None) \
                    or getattr(s, "filename", str(s))
                rows[name] = None
                continue
            kind = lag_kind(keys_epoch=st.keys_epoch,
                            archived_epoch=st.archived_epoch,
                            lag_age_s=st.lag_age_s,
                            in_progress=st.in_progress,
                            owner_alive=st.owner_alive, now=now_dt)
            if kind in ("interrupted", "long_running"):
                age_s = round_age_s(st.in_progress, now_dt)
            else:
                age_s = st.lag_age_s
            rows[st.source] = {
                "state": _COARSE[kind],
                "archived_epoch": st.archived_epoch,
                "keys_epoch": st.keys_epoch,
                "age_s": age_s,
            }
        return rows
    except Exception:                # noqa: BLE001 — 兜底,绝不 500
        _log.exception("hash retention lag_rows failed; returning empty")
        return {}


def catchup_candidates(sources, *, root=None, now=None, meta=None) -> list:
    """#1989 R2:补播名单——留档纪元旧于键库(含无记录)、且没有活着的
    在途归档的源,按键库 .count 升序(没有 .count 当 0,小源先,免得
    codelake 一轮一小时挡住其余源)。留档新于键库 = 异常不补。meta:
    调用方已读的 index.lmdb.meta(与 lag_state 同缝,避免重复读盘)。"""
    global _ahead_warned

    def _count(s):
        from ipdb import _strkeys
        try:
            cp = _lmdb.count_path(_strkeys.keys_base(s))
            return int(cp.read_text().strip())
        except (OSError, ValueError):
            return 0

    todo = []
    for s in sources:
        st = lag_state(s, root=root, now=now, meta=meta)
        if st is None:
            continue
        if st.archived_epoch is not None \
                and st.archived_epoch > st.keys_epoch:
            # 状态变化时才打(review-1995 P3:同一异常每 30 分钟扫描
            # 重复刷 WARNING 是噪声;每个源名只报第一遭)。
            if st.source not in _ahead_warned:
                _ahead_warned.add(st.source)
                _log.warning(
                    "hash retention: %s archived epoch %s ahead of keys epoch "
                    "%s — not re-archiving (keys store rolled back or data dir "
                    "swapped?)", st.source, st.archived_epoch, st.keys_epoch)
            continue
        if st.archived_epoch == st.keys_epoch:
            continue                 # 追平(含同纪元已归档)
        if st.in_progress is not None and st.owner_alive is True:
            continue                 # 在途活进程,播种不碰(设计稿 §3.1(5))
        todo.append(s)
    return sorted(todo, key=_count)
