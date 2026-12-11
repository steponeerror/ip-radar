"""每源非 IP 键小 LMDB(伞票 #678 切法一,B2,工单 #981)。

三个威胁源(threatfox / urlhaus / tweetfeed)现在把域名 / URL / 哈希行
直接丢掉;本模块搭「每个源多一个小库存这些行的证据」的存储、重建接线
(rebuild_with_keys)与查询函数(read_rows)。真正把三个源接上是下一票
(B2b),本模块只用测试假源验证。

库名与 IP 库同一套布局(方便现有清理 / 演练脚本认得):
base = `<数据文件名>.strkeys.lmdb`,纪元目录 `<base>.<epoch>`、`<base>.ptr`、
`<base>.count`、暂存 `<base>.<epoch>.new.<pid>`;路径 / 纪元函数全部复用
_sources._lmdb(只 import,一个字不改它)。

键的编码(为什么不是直接放规范键):URL 规范键最长 2048 字符,超过 LMDB
单键上限 511 字节;dupsort 库的值也限 511 字节。所以用「摘要 + 序号」当
库键,证据原样放值里:

    库键 = sha256(规范键 UTF-8).digest() (32B) + b"\x00" + ">I" 序号  # 37B
    库值 = JSON {"k": 规范键, "e": 证据 dict}(sort_keys,紧凑,UTF-8)

序号 = 同一规范键内按写入顺序 0、1、2…。读时按前缀(摘要 + NUL)扫描,
取出 JSON 后必须核对 row["k"] == 规范键 才算数(防摘要碰撞,宁少算)。

.count = env 主库 entries = 证据行数(每行一条证据;同一键多条证据算多行),
scripts/backup_rehearsal.py 的「entries 对 .count」对账天然成立。

已知限制(不在本票解决,已记需求台账):键库没有自己的「代码代」戳
(.rev):源的 harvest_keys() 以后改了归一化规则,只能靠删 <base>.ptr 或
数据文件更新来触发重建。键库提交不写 rebuild-log.ndjson(它的行以 IP 族
4/6 为字段前提),只进容器日志。
"""
import hashlib
import json
import logging
import os
import shutil
import struct
import threading
from pathlib import Path

import lmdb

from ._sources import _lmdb

logger = logging.getLogger(__name__)

# 写侧 env 初始 map 与上限(任务书 §1:初始 64 MiB,MapFull 翻倍、上限 2 GiB)。
MAP_SIZE_START = 64 * 1024 * 1024
MAP_SIZE_MAX = 2 * 1024 * 1024 * 1024
# 每个事务最多 2 万行(任务书 §1)。
BATCH_ROWS = 20_000
# 规范键长度上限(URL 规范键的档;超限 = 编程错误,stage_keys 抛)。
MAX_KEY_CHARS = 2048


def keys_base(source) -> Path:
    """源的非 IP 键库 base:`<数据文件名>.strkeys.lmdb`(与 IP 库
    `<数据文件名>.lmdb` 同目录同名族,演练 / 清理脚本按同一套布局认)。"""
    return Path(source._data_dir) / f"{source.filename}.strkeys.lmdb"


def _digest(canonical: str) -> bytes:
    return hashlib.sha256(canonical.encode("utf-8")).digest()


def _db_key(canonical: str, seq: int) -> bytes:
    return _digest(canonical) + b"\x00" + struct.pack(">I", seq)


def _db_value(canonical: str, evidence: dict) -> bytes:
    return json.dumps(
        {"k": canonical, "e": evidence},
        sort_keys=True, ensure_ascii=False, separators=(",", ":"),
    ).encode("utf-8")


class StagedKeys:
    """暂存好的键库(未提交)。commit / abort 二选一,均恰好一次。

    n_keys 与 n_rows 恒等:一行证据 = 一个库键(dupsort 不用,同一规范
    键的多条证据按序号各占一个库键),所以提交日志只打 keys=(#981 评审
    G:n_rows 字段保留——调用方在用,但日志两数恒等易误读成键 ≠ 行)。
    """

    def __init__(self, base: Path, epoch: int, target: Path, staging: Path,
                 n_keys: int, n_rows: int, raw_sig):
        self.base = base
        self.epoch = epoch
        self.target = target
        self.staging = staging
        self.n_keys = n_keys      # env 主库 entries = 证据行数(恒等,见类注)
        self.n_rows = n_rows
        self.raw_sig = raw_sig    # stage_keys 入口记的原始文件签名(rebuild_with_keys 第 4 步二取比对用)

    def commit(self) -> None:
        """提交:rename 暂存 → .count → .ptr LAST → prune 旧纪元。

        提交顺序与 _lmdb._commit_lane 同律:先 .count(_write_staged +
        os.replace),.ptr 最后;然后删 < epoch 的旧纪元目录(照
        _commit_lane:1662-1669 那段循环)。两次 rename 级操作,窗口毫秒级。
        """
        # 不用 _lmdb 的 compact:非 writemap 的 env 文件就是真实数据量,
        # os.rename 暂存目录即提交。
        os.rename(self.staging, self.target)
        count = _lmdb.count_path(self.base)
        os.replace(_lmdb._write_staged(count, str(self.n_keys)), count)
        ptr = _lmdb.ptr_path(self.base)
        os.replace(_lmdb._write_staged(ptr, str(self.epoch)), ptr)   # ptr LAST
        if self.base.parent.exists():                                # best-effort prune older epochs
            for child in self.base.parent.iterdir():
                name = child.name
                if child.is_dir() and name.startswith(self.base.name + "."):
                    head = name[len(self.base.name) + 1:].split(".")[0]
                    if head.isdigit() and int(head) < self.epoch:
                        shutil.rmtree(child, ignore_errors=True)
        # 只打 keys=:n_rows 恒等(一行证据 = 一个库键,类注释),两数并
        # 打易被读成「键 ≠ 行」的 IP 库语义(#981 评审 G)。
        logger.info("rebuild %s keys committed: epoch=%d keys=%d",
                    self.base.name, self.epoch, self.n_keys)

    def abort(self) -> None:
        """弃提交:删暂存;旧 ptr / 旧纪元 / .count 原样。"""
        shutil.rmtree(self.staging, ignore_errors=True)


def _write_batches(env, rows) -> tuple[int, dict]:
    """把 [(规范键, 证据 dict), …] 写进暂存 env。每事务最多 BATCH_ROWS 行;
    lmdb.MapFullError → set_map_size(当前×2, 上限 2 GiB) 后重试同一批。
    序号按「同一规范键内写入顺序」在成功事务后记账(失败事务回滚不污染)。
    返回 (行数, 各键序号终值)。"""
    seqs: dict[str, int] = {}
    written = 0
    i = 0
    while i < len(rows):
        batch = rows[i:i + BATCH_ROWS]
        i += len(batch)
        while True:
            local: dict[str, int] = {}
            try:
                with env.begin(write=True) as txn:
                    for canonical, ev in batch:
                        seq = seqs.get(canonical, 0) + local.get(canonical, 0)
                        txn.put(_db_key(canonical, seq), _db_value(canonical, ev))
                        local[canonical] = local.get(canonical, 0) + 1
            except lmdb.MapFullError:
                size = env.info()["map_size"]
                new_size = min(size * 2, MAP_SIZE_MAX)
                if new_size <= size:
                    raise RuntimeError(
                        f"strkeys staging map exhausted at cap {MAP_SIZE_MAX}")
                # lmdb 2.x(cffi)方法名 set_mapsize,新别名 set_map_size
                # (任务书原文);两版都在时优先新名,仅老名时退老名。
                setter = getattr(env, "set_map_size", None)
                if setter is None:
                    setter = env.set_mapsize
                setter(new_size)
                continue        # 重试同一批(事务已整体回滚)
            for k, v in local.items():
                seqs[k] = seqs.get(k, 0) + v
            written += len(batch)
            break
    return written, seqs


def stage_keys(source) -> "StagedKeys | None":
    """读 source.harvest_keys(),写键库暂存;不提交。0 行返回 None。

    ⓪原始数据文件不存在 → 不建暂存、打一行 WARNING、返回 None(与
    「零行」同一出口;#982 评审 P2-2:Source.rebuild 对缺文件返回 0,
    本函数原先会在 harvest 开文件时抛 FileNotFoundError,两车道对
    「缺文件 = 空源」的口径不一致);①入口先记原始文件签名,暂存写完
    后再取一次,不同 → 删暂存 +
    raise RuntimeError(文案照 _lmdb._commit_lane,防「解析期与 IP 库
    读到的是不同版数据」);②规范键为空串 / 含 NUL / 超 2048 字符直接
    抛 ValueError(编程错误,不吞);③零行:历史上 .count 存在且 > 0、
    这次 0 行 → 不提交、删暂存、打一行 WARNING(保留旧键库)、返回 None。
    不抛异常:此时 IP 库多半已经或即将提交成功,键库为空不该把整个源的
    刷新判失败(无证据≠清白,但这是「上游这版真没有键行」的情形)。
    """
    base = keys_base(source)
    if not source._path.exists():        # ⓪缺文件 = 空源,同 Source.rebuild 口径(#982 评审 P2-2)
        logger.warning(
            "rebuild %s: raw data file missing (%s) — skipping key store "
            "staging", base.name, source._path)
        return None
    # 入口先扫一遍残渣(#981 修批 P2-5):键库暂存此前没人清——上一次
    # 崩溃留下的 <base>.<epoch>.new.<pid> 会永远躺着。同源重建被源锁
    # 串行化(评审 E),不会误删在途暂存;pool 子进程自动跳过
    # (_lmdb.cleanup_stale 的 IP_RADAR_POOL_CHILD 豁免,同 IP 库)。
    _lmdb.cleanup_stale(base)
    raw_sig = _lmdb.raw_signature(source._path, source._data_files)
    rows: list[tuple[str, dict]] = []
    for canonical, ev in source.harvest_keys():
        if not canonical or "\x00" in canonical or len(canonical) > MAX_KEY_CHARS:
            raise ValueError(
                f"{getattr(source, 'name', source)}: invalid canonical key "
                f"{canonical!r} (empty / NUL / > {MAX_KEY_CHARS} chars)")
        # 证据与该源 IP 行用的 Evidence 同构:to_dict() 落库;裸 dict 也收
        # (测试假源形状),证据不丢。
        d = ev.to_dict() if hasattr(ev, "to_dict") else dict(ev)
        rows.append((canonical, d))
    if not rows:
        cp = _lmdb.count_path(base)
        try:
            prev = int(cp.read_text().strip()) if cp.exists() else 0
        except (OSError, ValueError):
            # .count 在而读不出整数 = 按「有历史」处理(#1071 P2-5,
            # _lmdb._zero_records_guard grill Q1 同律);本处不判失败,
            # 只影响打不打 WARNING —— 守死在 rebuild_with_keys 键车道守卫。
            logger.warning(
                "rebuild %s: keys harvest produced 0 rows and .count "
                "unreadable — treating as having history, keeping old "
                "key store", base.name)
            return None
        if prev > 0:
            logger.warning(
                "rebuild %s: keys harvest produced 0 rows (previous store "
                "has %d rows) — keeping old key store", base.name, prev)
        return None
    epoch = _lmdb.next_epoch(base)
    target = _lmdb.env_dir(base, epoch)
    staging = base.parent / f"{target.name}.new.{os.getpid()}"
    if staging.exists():
        shutil.rmtree(staging)
    if target.exists():
        shutil.rmtree(target)      # orphan of an aborted prior run
    env = lmdb.open(str(staging), map_size=MAP_SIZE_START, subdir=True,
                    writemap=False, sync=False, metasync=False, max_dbs=1)
    try:
        n_rows, _seqs = _write_batches(env, rows)
        env.sync(True)
        n_keys = env.stat()["entries"]
    finally:
        env.close()
    # 暂存写完后原始文件签名二取:中途被换 = 解析期证据与落盘不配套,
    # 弃暂存(旧 ptr 原样),让本轮整体失败退避重试。
    changed, new_sig = _lmdb._raw_sig_mismatch(raw_sig, source._path,
                                               source._data_files)
    if changed:
        shutil.rmtree(staging, ignore_errors=True)
        logger.warning(
            "rebuild %s: raw file changed during rebuild — dropping keys "
            "staging (ptr untouched): %s %s -> %s",
            base.name, source._path, raw_sig, new_sig)
        raise RuntimeError(
            f"raw file changed during rebuild: {source._path} "
            f"{raw_sig} -> {new_sig}")
    return StagedKeys(base=base, epoch=epoch, target=target, staging=staging,
                      n_keys=n_keys, n_rows=n_rows, raw_sig=raw_sig)


def read_rows(base: Path, key: str) -> list[dict]:
    """查询侧:按规范键取证据 dict 列表(写入顺序;同源 query(ip) 的返回
    形状)。每次先 read_ptr(一个小文件读,换纪元自动跟上,不依赖 load());
    ptr 缺失 → []。取出的 JSON 必须核对 row["k"] == key 才算数(防摘要
    碰撞,宁少算)。

    env 走 _key_env 的进程内强引用表(见下);换纪元重试照
    Source._reopen_after_fault(_sources/_base.py)的写法:读 ptr → 取
    env → 开事务前再读一次 ptr,变了 / env 开不了就按新 ptr 重来,上限
    2 次;仍追不上返回 [] 并打 WARNING(该源本次缺席,与「无键库」同
    形状,不炸查询链)。
    """
    epoch = _lmdb.read_ptr(base)
    for _ in range(2):
        if epoch is None:
            return []
        try:
            env = _key_env(_lmdb.env_dir(base, epoch))
        except (lmdb.Error, OSError):
            # 目录被 prune / 打不开(与 _reopen_after_fault 的「open 落空」
            # 同一缝):重读 ptr 换纪元再试。
            epoch = _lmdb.read_ptr(base)
            continue
        if _lmdb.read_ptr(base) != epoch:
            # 开到死纪元(ptr 在取 env 之后被换):丢引用即释放,不显式
            # close(仓内约定,强引用表探活复用);按新 ptr 重来。
            epoch = _lmdb.read_ptr(base)
            continue
        prefix = _digest(key) + b"\x00"
        out: list[dict] = []
        with env.begin() as txn:
            cur = txn.cursor()
            if not cur.set_range(prefix):
                return out
            for k, v in cur:
                if not k.startswith(prefix):
                    break
                try:
                    row = json.loads(v.decode("utf-8"))
                except (ValueError, UnicodeDecodeError):
                    continue
                if row.get("k") != key:
                    continue
                out.append(row["e"])
        return out
    logger.warning(
        "read_rows %s: ptr kept changing (last=%s) — key store skipped "
        "for this lookup", base.name, epoch)
    return []


# 查询侧 env 强引用表(#981 修批 P2-2):_lmdb.open_env_read 的进程内复用
# 表是弱值表(_OPEN_ENVS),没人持强引用时 env 随时被回收关闭,下一次同
# 路径重开会撞 py-lmdb「already open in this process」的注册表竞态
# (tests/source_infra/test_reader_pair.py:146-149 载)。表键是纪元目录
# 路径(<base>.<epoch>):每个带键库的源只留现役纪元一把;旧纪元被
# 逐出后随引用计数关闭,磁盘才能回收——否则 StagedKeys.commit() 删了
# 旧纪元目录,句柄仍指着已删的 data.mdb,每个被查过的纪元留 24–102 MB
# (终审 P1-1,#678 切法一,2026-12-08)。不显式 close(仓内约定,
# _base.py _reopen_after_fault 注),pop 后在途读者持局部强引用,返回
# 后随引用计数回收。表锁只护表读写,事务不持锁(env 本身线程安全)。
_KEY_ENVS: dict = {}
_KEY_ENVS_LOCK = threading.Lock()


def _key_env(path: Path):
    """按路径取(或开)键库只读 env:命中强引用表且 env.info() 探活
    就复用;否则经 _lmdb.open_env_read 开(它负责只读 / lock=False /
    readahead=False 与 payloads 句柄预热)并存入强引用表。打不开的
    异常向外抛,由 read_rows 的换纪元重试接。"""
    key = str(path)
    with _KEY_ENVS_LOCK:
        env = _KEY_ENVS.get(key)
        if env is not None:
            try:
                env.info()                     # 已 close 的 env 在此报错
                return env
            except lmdb.Error:
                pass                            # 复活路径:重开新 handle
        env = _lmdb.open_env_read(path)
        _KEY_ENVS[key] = env
        # 终审 P1-1(#678 切法一):换纪元后逐出同 base 的旧纪元句柄,
        # 只 pop 不 close——在途读者持局部强引用,返回后随引用计数回收。
        stem = key.rsplit(".", 1)[0]
        for old in [k for k in _KEY_ENVS if k != key and k.rsplit(".", 1)[0] == stem]:
            _KEY_ENVS.pop(old)
        return env


def rebuild_with_keys(source, **kwargs) -> int:
    """重建接线:键库与 IP 库一起换新。协议顺序是本票的核心(#981 任务书
    §3,顺序注释写清为什么):

    ① has_keys 为 False → 直接 source.rebuild(**kwargs):所有 IP 源走
       这条,行为与改前完全一样;
    ② stage_keys 先写键库暂存(不提交);
    ③ source.rebuild(**kwargs)(三个 rebuild 函数体一字不改);任何异常
       → staged.abort() 后原样抛出(含 RebuildAborted、CancelledError):
       IP 库未提交,键库也不许提交;
    ④ IP 库提交完之后再核一次原始文件签名:变了 → staged.abort() + 抛。
       此时 IP 库已是新文件的数据、键库还是旧版——键库就此落后于原始
       文件,要等该源下一次因任何原因重建才会追上(失败任务进既有退避
       梯,但期满重排只看 IP 族与到期槽位,不认键库落后——如实账;排程
       补腿「键库 ptr 缺失或旧于 raw 进重建队列」在另一张票,#981 评审
       P2-1 主会话裁定);
    ⑤ staged.commit()(两次 rename 级操作,窗口毫秒级)。

    任何一步失败键库都不提交(旧 ptr 原样)。staged is None(零行)时
    跳过 ②④⑤,IP 重建照走。

    只键源(#1069 前置,#1071,ip_rows=False)在 ② 之后多一道对称严格守卫:
    stage_keys 零行返回 None(暂存未建,无需 abort)而旧键库 .count > 0
    → 抛 RuntimeError,IP 腿还未提交,两族都停旧纪元 —— 这类源的下载
    损坏到一行键都产不出时,闸就在这里(IP 腿不用开关:首建和上一轮
    0 行本来就放行,见 _lmdb._zero_records_guard;复证读数见 #1071
    修批任务书第 0 节)。首建(无旧键库)0 键行 → 放行 + WARNING
    (ip_rows=True 混源不走这段,保持 stage_keys「零行 → WARNING +
    保留旧键库」的口径,一字不变)。
    """
    if not getattr(source, "has_keys", False):
        return source.rebuild(**kwargs)
    staged = stage_keys(source)
    if staged is None:
        if getattr(source, "ip_rows", True) is False:
            # 只键源键车道守卫(#1069 前置,#1071)。缺原始文件那条出口
            # (stage_keys 已打 WARNING)不在此判:Source.rebuild 对缺文
            # 件返回 0,什么都不动,无丢失面;这里只拦「文件在而一行键
            # 都没产出」。
            if source._path.exists():
                cp = _lmdb.count_path(keys_base(source))
                prev = 0
                if cp.exists():
                    try:
                        prev = int(cp.read_text().strip())
                    except (OSError, ValueError):
                        # .count 在而读不出整数 = 按有历史守死(grill Q1
                        # 同律,#1071 P2-5;与 _lmdb._zero_records_guard
                        # 同口径)
                        raise RuntimeError(
                            f"{source.name}: key store .count unreadable "
                            f"({cp}); keeping old epochs")
                if prev > 0:
                    raise RuntimeError(
                        f"{source.name}: keys harvest produced 0 rows but "
                        f"previous key store has {prev}; keeping old epochs")
                logger.warning(
                    "rebuild %s: keys harvest produced 0 rows (first build "
                    "or empty history) — nothing to commit, continuing",
                    keys_base(source).name)
        return source.rebuild(**kwargs)
    try:
        n = source.rebuild(**kwargs)
    except BaseException:
        staged.abort()
        raise
    changed, new_sig = _lmdb._raw_sig_mismatch(staged.raw_sig, source._path,
                                               source._data_files)
    if changed:
        staged.abort()
        logger.warning(
            "rebuild %s: raw file changed during rebuild — IP epoch already "
            "committed, keys commit aborted (old key store kept; keys lag "
            "until the source rebuilds again for any reason — retry "
            "scheduling does not track key-store lag yet, tracked in a "
            "separate ticket): %s %s -> %s",
            staged.base.name, source._path, staged.raw_sig, new_sig)
        raise RuntimeError(
            f"raw file changed during rebuild: {source._path} "
            f"{staged.raw_sig} -> {new_sig}")
    staged.commit()
    return n
