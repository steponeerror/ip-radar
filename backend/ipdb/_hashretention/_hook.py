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
import logging
import threading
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


# #2195 原型 P1:排序喂入开关(恰好 "1" 才开,缺省关;写法照
# catchup_enabled,原型期缺省不动,等所有者 R3 裁)。
_SORTED_FEED_ENV = "IP_RADAR_RETENTION_SORTED_FEED"


def sorted_feed_enabled() -> bool:
    """#2195 原型 P1:归档轮按留档键排序后再写入。缺省关。"""
    import os
    return os.environ.get(_SORTED_FEED_ENV, "") == "1"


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


def seed_unarchived_sources(sources=None, *, root=None, now_fn=None,
                            stop_event=None) -> list[str]:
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
    seeded: list[str] = []
    for s in todo:
        if stop_event is not None and stop_event.is_set():
            break
        rep = archive_source_keys(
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
    只认本车道的心跳(archive / spill / sort-read 开头,#2195 原型 P1
    把后两个加进放行名单——开关开时播种车道里第一遍整段不能零进度
    日志)，别的车道(keys-spill / compact / rev-harvest 等)直接返回，
    恢复成以前的无出口 no-op；进度读 _seed_worker 传入的 root，与
    apply_round 写进度的 _retention_root 同一个目录。
    子进程车道自己在 set_stage_sink 覆盖，行为不变。"""
    if not msg.startswith(("archive ", "spill ", "sort-read ")):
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
    """只 set 不 join(_warm.stop() 惯例;守护线程,进程退出自收)。"""
    with _seed_lock:
        if _seed_stop is not None:
            _seed_stop.set()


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
