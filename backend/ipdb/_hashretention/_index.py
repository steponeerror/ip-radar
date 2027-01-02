"""哈希留存存储层:索引环境、文件锁、提交与索引压实(H1,任务书 §6)。

两张子库(stats / evidence)在同一个 LMDB 环境;不复用 _lmdb.open_env_read
——它给 IP 库量身做,固定 max_dbs=2 还预热 payloads 子库占名额(任务书 §6
「复用哪些、自己写哪些」)。文件级帮手(ptr/纪元/count/staged 写/crash 清理)
复用 _lmdb。py-lmdb 规矩:同一路径一个进程里只开一个环境,env.close() 之后
才许重开——所以每个操作「开 → 用 → 关」,写环境只在拿锁期间开。
"""
import errno
import logging
import os
import re
import shutil
import threading
import time
from contextlib import contextmanager
from datetime import datetime, timezone
from pathlib import Path

import lmdb
import psutil

from ipdb._hashretention._layout import (
    MAP_SIZE_MAX,
    MAP_SIZE_START,
    RetentionBusy,
    RetentionError,
    RetentionUnavailable,
    index_base,
    round_owner_alive,
)
from ipdb._sources import _lmdb

DB_STATS = b"stats"        # 统计表:键同证据表,值定长 17 字节(_layout._STATS_STRUCT)
DB_EVIDENCE = b"evidence"  # 证据表:值 = 该「哈希 × 源」最新一组证据行的标准 JSON(恒列表)
_log = logging.getLogger(__name__)

# 等锁上限(#1891,2026-12-23)由 120 秒提到 600 秒。52 分钟级积压(codelake_hashes
# 一轮约 52 分钟)靠归档本身串行排队自愈,下一轮 clear_lag 的 fails=1 代价
# 已证明可接受,不值得为极端夜把缺省拉到小时级;600 秒覆盖部署夜「启动播种
# + 几个中源连串归档」的重叠窗。不加环境变量旋钮(真需要时再立票)。
# 等锁上限 600 秒仍远小于子进程车道 60 分钟静默停顿线(评审 1898 P2-3):
# 子进程最后一条 STAGE 之后的「等锁 + 归档」静默段吃同一根停顿线,600 秒
# 只是它的一小部分,不会把正常轮推进停顿判杀区。
LOCK_WAIT_S = 600.0
LOCK_POLL_S = 0.2
BATCH_COMMIT = 50_000      # 索引压实拷贝批大小
WANT_FILE = "lock.want"    # 等锁登记(#2170):等锁方轮询前写,持锁方在批提交点看它决定让不让


def _want_path(root: Path) -> Path:
    return Path(root) / WANT_FILE


def _self_token() -> str:
    """等锁/持锁方身份(#2170 评审 P1-3):pid:原生线程号。同进程另一
    个线程的等锁登记 pid 相同,只看 pid 会把缺省车道(进程内 3 worker +
    播种线程)的让渡整个屏蔽——线程号才分得开;psutil 启动时刻
    (created=)防 pid 复用(评审 P2-2),探活比对复用
    _layout.round_owner_alive,不另写一套 os.kill。"""
    return f"{os.getpid()}:{threading.get_native_id()}"


def _self_created() -> float:
    """本进程启动时刻(psutil;评审 P2-2,pid 复用防护)。"""
    return psutil.Process().create_time()


def _write_want(root: Path) -> None:
    """等锁登记(#2170):等锁方在每次重试前把自己的 token(pid:线程号)
    + 进程启动时刻 + 时间写进 <root>/lock.want,拿到锁(含让渡后拿回)或
    等超时删掉。best-effort(同 _write_lock_owner 的 P2-1 口径):写失败
    只影响让渡判断的灵敏度,持锁方看不到登记就不让,不多等不少等。
    进程死登记残留——_waiter_waiting 探活兜住,不另做 stale 清理。"""
    try:
        _want_path(root).write_text(
            f"pid={os.getpid()} token={_self_token()} "
            f"thread={threading.current_thread().name} "
            f"created={_self_created()} "
            f"since={datetime.now(timezone.utc).strftime('%Y-%m-%dT%H:%M:%SZ')}",
            encoding="utf-8")
    except OSError as exc:
        _log.debug("hash-retention want-file write failed on %s: %s", root, exc)


def _clear_want(root: Path) -> None:
    """清等锁登记(#2170):拿到锁 / 等超时时调;best-effort。"""
    try:
        _want_path(root).unlink()
    except OSError:
        pass


def _waiter_waiting(root: Path, own_token: str | None = None) -> bool:
    """有人等锁吗(#2170)?want 文件里有活进程的登记才算——登记进程
    已死(被杀在等锁路上)当没有人等,持锁方不为幽灵让渡。登记里是
    自己的 token(pid:线程号,评审 P1-3)时返回 False(持锁方自己刚清掉
    登记的窗口内误读;只排除自己,同进程其他线程的登记算数)。探活按
    round_owner_alive 的口径(pid + psutil 启动时刻,评审 P2-2:pid 被
    复用 = 别家进程 = 没人等);判不了(created 缺 / 权限)按没人等,
    宁少让不白让。旧格式(无 token/created)登记解不出 → 没人等。"""
    try:
        raw = _want_path(root).read_text(encoding="utf-8", errors="replace")
    except OSError:
        return False
    fields = {}
    for part in raw.split():
        if "=" in part:
            k, v = part.split("=", 1)
            fields[k] = v
    token = fields.get("token")
    if not token:
        return False
    if own_token is not None and token == own_token:
        return False
    try:
        rec = {"pid": int(fields["pid"]),
               "pid_created": float(fields["created"])}
    except (KeyError, ValueError):
        return False
    return round_owner_alive(rec) is True


class LockHandle:
    """exclusive 交给持锁方的中途放锁手柄(#2170):归档轮在批提交点用
    waiter_waiting() 探等锁方、yield_lock() 放锁再拿回。不用它的调用方
    行为与旧版逐字节相同(exclusive 照旧整段持锁)。"""

    def __init__(self, root: Path, fd: int, owner: str | None, wait_s: float):
        self._root = root
        self._fd = fd
        self._owner = owner
        self._wait_s = wait_s
        # 持锁方的 token(pid:线程号,评审 P1-3):_waiter_waiting 只排除
        # 它自己;exclusive 在拿到锁的线程里构造本手柄,token 即持锁线程。
        self.token = _self_token()
        # held(评审 P1-2):现在还持着 flock 吗。放锁(UN)后 False、拿回
        # 后 True——yield_lock 等满 wait_s 抛 RetentionBusy 时它停在
        # False,调用方的异常收尾据此判断「不持锁不回写元数据、不清锁
        # 文件」。初始 True(exclusive 拿到锁才构造本手柄)。
        self.held = True

    def waiter_waiting(self) -> bool:
        return _waiter_waiting(self._root, own_token=self.token)

    @contextmanager
    def yield_lock(self):
        """放锁再拿回(#2170 设计 §4 步骤③):先 best-effort ftruncate 清
        掉锁文件里的持锁登记(评审 P1-3 / 设计 §4 风险③:先清登记再放,
        0.4 秒窗口内超时的第三方读到「锁文件空」而不是陈旧属主),然后
        flock UN 放锁(放锁前须已关写环境,这是调用方的契约),再照
        exclusive 的口径不带等待地试拿回、被抢走就轮询等,最多 wait_s,
        等不到 RetentionBusy(此时 held 停在 False——评审 P1-2:调用方
        异常收尾不得无锁回写元数据、不得清锁文件)。拿回后 held 回 True
        并重写持锁登记。等待期间自己也写 want 登记(拿回窗口内我们确实
        是等锁方;探活按 token 排除自己)。fd 归 exclusive 所有,本手柄
        只 flock UN / LOCK_EX,不 close。"""
        import fcntl
        try:
            os.ftruncate(self._fd, 0)   # 先清持锁登记再放(设计 §4 风险③)
        except OSError:
            pass
        try:
            fcntl.flock(self._fd, fcntl.LOCK_UN)
        except OSError:
            pass
        self.held = False
        # 让渡要有意义:UN 后立刻 NB 重拿,空窗只有微秒级,等锁方 0.2s
        # 轮询永远赶不上——让渡形同虚设。先给已经在等的方一个真实窗口:
        # 等 want 登记消失(拿到锁的方会清)或 2×LOCK_POLL_S 兜底。
        give_deadline = time.monotonic() + 2 * LOCK_POLL_S
        while _waiter_waiting(self._root) and time.monotonic() < give_deadline:
            time.sleep(0.02)
        deadline = time.monotonic() + self._wait_s
        while True:
            try:
                fcntl.flock(self._fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
                break
            except OSError as exc:
                if exc.errno not in (errno.EAGAIN, errno.EWOULDBLOCK):
                    raise RetentionError(
                        f"lock {self._root / 'lock'} re-acquire failed: "
                        f"errno {exc.errno}") from exc
                if time.monotonic() >= deadline:
                    _clear_want(self._root)
                    elapsed = self._wait_s - (deadline - time.monotonic())
                    raise RetentionBusy(
                        f"hash-retention lock busy after yield + {elapsed:.1f}s: "
                        f"{self._root} (held by {_lock_owner_desc(self._root)})") from None
                _write_want(self._root)
                time.sleep(LOCK_POLL_S)
        _clear_want(self._root)
        _write_lock_owner(self._fd, self._owner)
        self.held = True
        yield


def _write_lock_owner(fd: int, owner: str | None = None) -> str:
    """持锁登记(#1891):flock 成功后、yield 前把持锁者写进锁文件内容。

    flock 只管 fd,文件内容是自由区——文本写文件与 flock 互斥不冲突。登记
    写与清都在持锁临界区内,超时方读到半截文本的概率极低且读侧有「解不出
    → 未知」兜底。同进程多线程也互斥(用例 15),登记里 pid 相同、靠线程
    名区分;进程死锁自动释放,残留文本会被下一个持锁者覆盖,无需 stale
    清理。owner 是调用方可识别的身份(源名 / 归档轮名,评审 1898 P2-2;
    拿不到传 None,登记只落 pid / 线程名)。写入是 best-effort(评审 1898
    P2-1):ftruncate / write 的 OSError 只吞掉打 debug——登记写失败只影响
    超时文本的可读性,不许让拿锁本身失败。返回写下的登记串(测试用;
    写失败返回 "")。"""
    owner_part = f"pid={os.getpid()} thread={threading.current_thread().name}"
    if owner:
        owner_part += f" owner={owner}"
    since = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())
    text = f"owner {owner_part} since={since}"
    try:
        os.ftruncate(fd, 0)
        os.lseek(fd, 0, os.SEEK_SET)
        n = os.write(fd, text.encode("utf-8"))
        if n != len(text.encode("utf-8")):
            _log.debug("lock owner registration short write: %r", text)
    except OSError as exc:
        _log.debug("lock owner registration write failed: %s", exc)
        return ""
    return text


def _lock_owner_desc(root: Path) -> str:
    """超时方 best-effort 读持锁登记(#1891):读不到 / 解不出 → 写「未知」,
    不许因登记缺失抛错掩盖真正的 lock busy。已持时长由 since 与 now 现算,
    不落盘第二个时间戳。"""
    lp = Path(root) / "lock"
    try:
        raw = lp.read_bytes()[:200].decode("utf-8", errors="replace").strip()
    except OSError:
        return "未知(登记读不到)"
    m = re.search(r"since=(\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}Z)", raw)
    if not m:
        return f"未知(登记解不出: {raw[:80]!r})" if raw else "未知(锁文件空)"
    owner_part = raw.split("since=")[0].strip().removeprefix("owner ").strip()
    try:
        since = datetime.strptime(m.group(1), "%Y-%m-%dT%H:%M:%SZ")\
            .replace(tzinfo=timezone.utc)
        held = max(0, int(time.time() - since.timestamp()))
        return f"{owner_part or '未知'} since={m.group(1)}, 已持 {held}s"
    except ValueError:
        return f"{owner_part or '未知'} since={m.group(1)}, 已持未知"


@contextmanager
def exclusive(root: Path, wait_s: float = LOCK_WAIT_S,
              owner: str | None = None):
    """<root>/lock 跨进程排它锁(fcntl.flock(2),LOCK_EX|非阻塞轮询)。

    为什么 flock 不用 O_EXCL 判龄:锁挂在 open file description 上,进程死
    即自动释放,无 stale 判龄协议的误杀竞态;锁文件 O_CREAT 常驻不删(空
    文件无害)——同 backend/ipdb/_ops_store.py:120-151 的形制与理由。
    flock 挂在「打开的文件描述」上:同进程两个线程各自 open() 也互斥
    (用例 15 靠这个;不要两线程共用一个 fd)。等不到 → RetentionBusy。
    P2-7(修批 3):只有「忙」(EAGAIN / EWOULDBLOCK)值得重试;ENOLCK /
    ENOSYS 这类重试到超时也白等,还把真因报成 lock busy——直接抛
    RetentionError(带 errno 与路径)。fcntl 在函数内导入(备注 10,修批 3,
    同 _ops_store.py 先例)。"""
    import fcntl

    root = Path(root)
    root.mkdir(parents=True, exist_ok=True)
    fd = os.open(root / "lock", os.O_CREAT | os.O_RDWR, 0o644)
    deadline = time.monotonic() + wait_s
    acquired = False   # P1-1:置 True 才许在 finally 里清锁文件内容
    handle = None      # #2170 P1-2:拿到锁才有手柄;finally 里要判 held
    try:
        while True:
            try:
                fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
                break
            except OSError as exc:
                if exc.errno not in (errno.EAGAIN, errno.EWOULDBLOCK):
                    _clear_want(root)   # #2170:不重试的失败也摘登记
                    raise RetentionError(
                        f"lock {root / 'lock'} failed: errno {exc.errno} "
                        f"({os.strerror(exc.errno) if exc.errno is not None else 'unknown'})"
                    ) from exc
                if time.monotonic() >= deadline:
                    # 评审 1898 P2-5:「等了多少秒」报实测,且全文只出现一次
                    elapsed = wait_s - (deadline - time.monotonic())
                    _clear_want(root)   # #2170:等超时方清自己的等锁登记
                    raise RetentionBusy(
                        f"hash-retention lock busy after {elapsed:.1f}s: {root}"
                        f" (held by {_lock_owner_desc(root)})") from None
                _write_want(root)   # #2170:等锁方每次重试前登记「我要锁」
                time.sleep(LOCK_POLL_S)
        acquired = True
        _clear_want(root)       # #2170:拿到锁就摘等锁登记
        _write_lock_owner(fd, owner)
        handle = LockHandle(root, fd, owner, wait_s)
        yield handle
    finally:
        # 评审 1898 P1-1:只有真正拿到锁的一方才许清登记。超时方(RetentionBusy)
        # 的 fd 与持锁者指向同一 inode,ftruncate 不需要持锁也能清——若无条件清,
        # 第二个及之后的超时者会把持锁者的登记抹成空文件,运维与后续超时方
        # 全读到「锁文件空」,票面场景(#1891 双等待者)恰恰是这条。
        if acquired and (handle is None or handle.held):
            # 评审 2170 P1-2:让渡拿回失败(RetentionBusy)时 handle.held
            # 是 False——锁在插队方手里,ftruncate 会抹掉插队方的持锁登记
            # (违反评审 1898 P1-1「只有持锁方才许清登记」),只清自己
            # 真还持着的。handle 为 None = 旧调用方(拿锁后没经手柄的
            # 路径不存在,防御)按拿到过锁处理。
            try:
                os.ftruncate(fd, 0)    # 释放前清持锁登记(#1891):空文件 = 无人持锁
            except OSError:
                pass
        try:
            fcntl.flock(fd, fcntl.LOCK_UN)
        except OSError:
            pass
        os.close(fd)


READAHEAD_ENV = "IP_RADAR_RETENTION_WRITE_READAHEAD"


def write_readahead_enabled() -> bool:
    """写环境预读开关(#2341 C5,#2347):恰好 "0" = 关预读,其余(含未设)
    = 开预读(现状)。只喂 lmdb.open 的 readahead 参数,不改变任何字节;
    供 #2348 在服务器做关预读 A/B(慢盘预读把一轮读盘放大 8 倍,
    design-2341 §8)。键库读环境早就是 readahead=False(见
    ipdb/_sources/_lmdb.py 的 open_env:4KB 单点随机读),本开关只管写
    环境;留档读环境 open_env_read 未动。"""
    return os.environ.get(READAHEAD_ENV, "") != "0"


def open_env_write(epoch_dir: Path, map_size: int, *,
                   readahead: bool | None = None):
    """写环境(调用方必须已持锁;用完 close)。返回 (env, stats_db, evidence_db)。
    open_db 失败先 env.close() 再抛(P2-3 修批 3):py-lmdb 同路径同进程
    只许一个句柄,不关的话这个目录在本进程里此后恒「already open」。
    readahead(#2341 C5):None = 读 IP_RADAR_RETENTION_WRITE_READAHEAD
    (缺省开,现状);显式 True/False 覆盖环境(测试用)。"""
    if readahead is None:
        readahead = write_readahead_enabled()
    env = lmdb.open(str(epoch_dir), subdir=True, max_dbs=2,
                    map_size=map_size or MAP_SIZE_START, readahead=readahead)
    try:
        return env, env.open_db(DB_STATS), env.open_db(DB_EVIDENCE)
    except BaseException:
        env.close()
        raise


def open_env_read(epoch_dir: Path):
    """读环境:readonly + 带锁(修批 P2-1:哈希留存索引每轮原地提交,读者要登记
    读槽——lock=False 时写者可能复用读者还在读的页,读到撕页的值;只读+
    带锁并不挡写者)。只读介质上开不了锁文件(lmdb.Error / PermissionError)
    才退回 lock=False 并打 WARNING。目录缺 / 库坏由调用方转成
    RetentionUnavailable。"""
    try:
        env = lmdb.open(str(epoch_dir), subdir=True, max_dbs=2, readonly=True)
    except (lmdb.Error, PermissionError) as first_exc:
        # 修批 2:回退只在 lock=False 那次成功时才告警——目录缺 / 库坏也走
        # 到这里,打「read-only medium」是误导;真只读介质 lock=False 能开成,
        # 那时才确实是没有可写锁文件。两次都败:把第一次的异常原样抛(调用
        # 方转 RetentionUnavailable,报缺目录/库坏,不报只读介质)
        try:
            env = lmdb.open(str(epoch_dir), subdir=True, max_dbs=2,
                            readonly=True, lock=False)
        except (lmdb.Error, PermissionError):
            raise first_exc from None
        _log.warning("open_env_read %s: lock file unavailable (read-only "
                     "medium?) — falling back to lock=False", epoch_dir)
    try:
        return env, env.open_db(DB_STATS), env.open_db(DB_EVIDENCE)
    except BaseException:
        # P2-3(修批 3):open_db 失败先放手,理由同 open_env_write
        env.close()
        raise


def _data_mdb_size(env) -> int | None:
    """索引库文件 data.mdb 的实际大小。env.path() 在 subdir=True 下是目录
    (评审探针 3:目录项恒几千字节 ≠ 库文件大小,P1-3 的错根)。"""
    try:
        return os.path.getsize(os.path.join(env.path(), "data.mdb"))
    except OSError:
        return None


def _page_counts(env, stats_db, ev_db) -> tuple[int, int]:
    """(文件页数, 在用页数):自动压实两个判据共用的唯一一份页数统计
    (#2347,#2164 §12)——needs_compaction 的比例半边与 read_bytes_over_factor
    的读盘半边必须同口径,否则「双条件」各说各话。"""
    used = 0
    with env.begin() as txn:                      # lmdb 2.3.0:per-db 统计走 txn.stat
        for db in (stats_db, ev_db):
            st = txn.stat(db)
            used += st["branch_pages"] + st["leaf_pages"] + st["overflow_pages"]
    return env.info()["last_pgno"] + 1, used


# #2347 自动压实双阈值(#2164 R1(c);design-2164 §16 要点 2「两阈值只
# 一处定义」):比例半边(页数散)与读盘半边的系数。常量落在 _index
# (两个判据函数旁边)——_store 已 import _index,反向会循环。
# RetentionStore __init__ 缺省与 __main__._compact_cli 的 dry-run 判定都
# 引这里的同一份;判据函数的缺省也引常量,不让裸调缺省和生产系数漂移
# (review-2350-r2 P2-2)。
COMPACTION_FACTOR = 1.5
COMPACT_READ_FACTOR = 1.5


def needs_compaction(env, stats_db, ev_db, *, factor: float = COMPACTION_FACTOR,
                     min_file_bytes: int = 64 * 1024 * 1024) -> bool:
    """文件的页数(last_pgno+1)超过在用页数(两表 branch+leaf+overflow)的
    factor 倍,且文件不小于 min_file_bytes(小时不折腾)。阈值经参数传,
    测试把 min_file_bytes 调小来触发(用例 18),不 monkeypatch。
    #2347:页数统计抽 _page_counts,与新读盘判据共用;缺省引
    COMPACTION_FACTOR(生产系数 1.5)。"""
    file_pages, used = _page_counts(env, stats_db, ev_db)
    if file_pages <= 0:
        return False
    if file_pages <= factor * used:
        return False
    size = _data_mdb_size(env)
    return size is not None and size >= min_file_bytes


def read_bytes_over_factor(env, stats_db, ev_db, *, read_bytes: int,
                           factor: float = COMPACT_READ_FACTOR) -> bool:
    """自动压实双条件的读盘半边(#2347,#2164 R1(c);#2341 独立同结论):
    开轮登记后到提交后本进程累计读盘字节(read_bytes_probe 两次采样差;
    rows 是惰性迭代器,分桶段读键库与桶回读都落在窗口内;io_counters 是
    整进程含其它线程)超过 factor ×(索引文件字节 + 在用页字节)→ 布局
    散了,该压实。与 needs_compaction(比例半边)在轮尾 or 起来;不带
    min_file_bytes 门(设计 §12 公式原文)。
    不误触发的口径:比例 1 的布局阈值 ≈ 3 × 文件;成本模型最坏估计散布局
    一轮读盘 ≈ 2.3 × 文件(design-2164 §11,是估计不是实测),生产实测
    比值 1.261(§3.1)、压实后 1.19–1.22 × 文件。余量估算(未实测):
    压实后 codelake 一轮读盘约 2.2 GB,阈值约 3.24 GB。公式钉子
    test_read_bytes_over_factor_formula_strictly_greater_with_used_bytes,
    误触发守卫见 test_unchanged_round_on_dense_layout_does_not_compact。"""
    file_pages, used = _page_counts(env, stats_db, ev_db)
    if file_pages <= 0:
        return False
    size = _data_mdb_size(env)
    if size is None:
        return False
    used_bytes = used * env.stat()["psize"]
    return read_bytes > factor * (size + used_bytes)


def switch_ptr(base: Path, epoch: int, count: int) -> None:
    """提交新纪元:写 .count → .ptr 最后 → 删旧纪元目录。

    顺序照 backend/ipdb/_strkeys.py commit():先 .count(_write_staged
    自换名),.ptr 最后;然后删 < epoch 的旧纪元目录。读的一方不受影响
    (旧环境还开着,Unix 下删目录不影响已打开的文件)。"""
    cp = _lmdb.count_path(base)
    _lmdb._write_staged(cp, str(count))
    ptr = _lmdb.ptr_path(base)
    _lmdb._write_staged(ptr, str(epoch))   # .ptr LAST
    parent = base.parent
    if parent.exists():
        prefix = base.name + "."
        for child in parent.iterdir():
            name = child.name
            if child.is_dir() and name.startswith(prefix):
                head = name[len(prefix):].split(".")[0]
                if head.isdigit() and int(head) < epoch:
                    shutil.rmtree(child, ignore_errors=True)


def _put_batch(env, db, batch: list) -> None:
    with env.begin(write=True) as txn:
        for k, v in batch:
            txn.put(k, v, db=db)


def _n_stats(env, sdb) -> int:
    with env.begin() as txn:
        return txn.stat(sdb)["entries"]


def compact(root: Path, *, map_size: int) -> int:
    """索引压实:全部内容写进新纪元目录 → 核对两张表条数 → 写 .count →
    切 .ptr → 删旧纪元。调用方必须已持锁,且当前写环境已关(同路径不能开
    两个环境)。返回新纪元号。(review-2350 P3:形参 factor /
    min_file_bytes 函数体内从未使用,删;CLI 非 dry-run 与自动触发都是
    无条件压实,判据只决定「要不要调」,不在这里。 )"""
    base = index_base(root)
    old_epoch = _lmdb.read_ptr(base)
    if old_epoch is None:
        raise RetentionUnavailable(f"no index to compact under {root}")
    renv, rstats, rev = open_env_read(_lmdb.env_dir(base, old_epoch))
    try:
        new_epoch = _lmdb.next_epoch(base)
        target = _lmdb.env_dir(base, new_epoch)
        if target.exists():
            shutil.rmtree(target)
        # 目标映射给足:不低于 meta 记账,也不低于旧库文件实际大小两倍
        # (P1-3:取 data.mdb 本体,不是目录项)
        size = max(map_size, (_data_mdb_size(renv) or 0) * 2)
        wenv, wstats, wev = open_env_write(target, size)
        try:
            for rdb, wdb in ((rstats, wstats), (rev, wev)):
                batch = []
                copied = 0
                with renv.begin() as rtxn:
                    cur = rtxn.cursor(db=rdb)
                    ok = cur.first()
                    while ok:
                        batch.append((cur.key(), cur.value()))
                        if len(batch) >= BATCH_COMMIT:
                            _put_batch(wenv, wdb, batch)
                            copied += len(batch)
                            # #1993:压实逐批心跳(授权面经主会话 06:57 扩到
                            # 本文件,仅此一处):归档后压实在重建子进程里是
                            # 静默长段,节流在 heartbeat_stage 内部,无 sink
                            # (父进程车道)时纯 no-op。
                            _lmdb.heartbeat_stage("compact", copied)
                            batch = []
                        ok = cur.next()
                if batch:
                    _put_batch(wenv, wdb, batch)
                    copied += len(batch)
                    _lmdb.heartbeat_stage("compact", copied)
            # 核对:两张表条数相等,不等不切指针(lmdb 2.3.0 per-db 统计走 txn.stat)
            with renv.begin() as rtxn, wenv.begin() as wtxn:
                if rtxn.stat(rstats)["entries"] != wtxn.stat(wstats)["entries"] \
                        or rtxn.stat(rev)["entries"] != wtxn.stat(wev)["entries"]:
                    raise RetentionError("compaction count mismatch: stats/evidence "
                                         "entries differ between old and new epoch")
            n_stats = _n_stats(wenv, wstats)
        finally:
            wenv.close()
    finally:
        renv.close()
    switch_ptr(base, new_epoch, n_stats)
    return new_epoch
