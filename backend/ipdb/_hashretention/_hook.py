"""#1043 H2:哈希留档接入层——共用归档入口、失败语义、启动播种、
/api/db-status 警告句。存储层在 _store(H1);本模块只做接线:
- archive_source_keys:rebuild_with_keys 的 staged.commit() 之后与
  启动播种共用的一段(设计稿 §3.4);失败不挡源重建,三痕迹
  (日志 ERROR / _lag.json / db-status warnings);
- seed_unarchived_sources + start_seed_background:启动播种(用例 15);
- lag_warning_line:/api/db-status 的「哈希留档落后:…」一句。

依赖纪律:对 _strkeys / _revindex / _registry 全部函数内惰性导入,
import ipdb._hashretention 保持零副作用、无循环依赖(导入无副作用门)。
"""
import logging
import threading
from datetime import datetime, timezone
from pathlib import Path

from ipdb._hashretention._layout import (
    RetentionUnavailable,
    clear_lag,
    default_root,
    index_base,
    lag_path,
    read_lag,
    read_meta,
    record_lag,
)
from ipdb._hashretention._store import RetentionReader, RetentionStore
from ipdb._sources import _lmdb

_log = logging.getLogger(__name__)

HASH_PREFIXES = ("md5:", "sha1:", "sha256:", "sha512:")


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
    # A5(#1865 设计稿 §2.2):不声明 hash 键型的源,证据索引里不可能有
    # HASH_PREFIXES 开头的键,归档全表扫描必空,整段不启动。未声明
    # key_types 的鸭子型桩源不跳(getattr None = 保持旧行为)。
    declared = getattr(source, "key_types", None)
    if declared is not None and "hash" not in declared:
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
        # 布尔守卫(修批 P1-4):isinstance(True, int) 为真,坏 meta 写
        # "epoch": true 不能误判成纪元 1 已归档直接跳过。
        # 同纪元幂等判断在主锁之外存在窄并发窗口(修批 P2-4):启动播种与
        # 源重建并发处理同一 (源,纪元) 时,后到者拿锁后仍会多算一轮
        # rounds;留待后续把该判断挪进 apply_round 持锁区——本票不动
        # _store.py 执行语句。
        if isinstance(prev_epoch, int) and not isinstance(prev_epoch, bool) \
                and prev_epoch == epoch:
            # 同一源同一纪元已成功归档过:清残留登记后跳过,防重入把
            # rounds 多算一次(启动播种与重建临界的幂等门)
            try:
                clear_lag(target_root, source_name)
            except OSError as exc:
                _log.warning("hash retention clear_lag failed for %s: %s",
                             source_name, exc)
            return None
    except Exception:                # noqa: BLE001 — meta 坏(含非对象 JSON,
        # RetentionUnavailable 之外的 AttributeError 等)一律不外抛挡重建,
        # 继续进 apply_round 按失败语义统一留痕(修批 P1-4)
        prev_epoch = None
    st = store if store is not None else RetentionStore(target_root)
    now = round_at if round_at is not None else datetime.now(timezone.utc)
    try:
        report = st.apply_round(source_name, now, _iter_hash_rows(base),
                                epoch=epoch)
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
    # H1 修批 P2-5 的语义,不记 _lag.json)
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
    """启动播种(设计稿 §9.2 用例 15):对启用且声明 has_keys、证据索引
    已有提交纪元、而留档 meta 里没有归档记录的源,各跑一次
    archive_source_keys。返回本轮新归档的源名列表。

    无可播源时零写盘立刻返回(不建 hash-retention/ 目录)——冷启动与
    空数据目录无副作用。RetentionReader 用完必须先 close 再进写循环
    (py-lmdb 同进程同路径双开句柄会撞 already open)。"""
    from ipdb import _registry, _strkeys

    src_list = list(sources) if sources is not None \
        else list(_registry.enabled_sources())
    ready = [s for s in src_list
             if getattr(s, "has_keys", False)
             and _lmdb.read_ptr(_strkeys.keys_base(s)) is not None]
    if not ready:
        return []
    target_root = Path(root) if root is not None else default_root()
    archived: dict = {}
    if not target_root.exists() \
            or _lmdb.read_ptr(index_base(target_root)) is None:
        archived = {}                # 首次启动还没有留档库
    else:
        try:
            with RetentionReader.open(target_root) as rd:
                archived = rd.sources()   # dict(源名 → {epoch, round_at})
        except RetentionUnavailable as exc:
            _log.warning(
                "hash retention startup seed skipped: retention store "
                "unavailable (%s)", exc)
            return []                # 不猜着写盘,等下一轮重建补课
    seeded: list[str] = []
    for s in ready:
        if stop_event is not None and stop_event.is_set():
            break
        name = getattr(s, "name", None) or getattr(s, "filename", str(s))
        if name in archived:
            continue                 # 已有归档记录,不重播(meta 只增不减,
            # 纪元推进也不重播——追赶归 H2 重建接入点)。同纪元并发去重
            # 由 archive_source_keys 入口的 prev_epoch == epoch 兜底
            # (修批 P1-2:删掉了循环内重复的 read_meta 二次核对——meta
            # 只增不减,留着的旧核对曾掩蔽 M-H2-4 变异)
        rep = archive_source_keys(
            s, root=target_root,
            round_at=(now_fn() if now_fn is not None else None))
        if rep is not None:
            seeded.append(name)
    return seeded


# ── 启动播种后台线程(照 ipdb/_dns_obs.py 的模块级单例模式;公开名,
#    测试免私名 patch)────────────────────────────────────────────

_seed_lock = threading.Lock()
_seed_stop: threading.Event | None = None
_seed_thread: threading.Thread | None = None


def _seed_worker(stop_event: threading.Event, sources, root) -> None:
    try:
        seed_unarchived_sources(sources=sources, root=root,
                                stop_event=stop_event)
    except Exception:
        # 线程体全兜:conftest 的 no_thread_exception_leaks 会让任何漏出
        # 的未捕获异常打红无关用例;播种失败不挡启动,下轮重建补课。
        _log.exception("hash-retention startup seed failed")


def start_seed_background(*, sources=None, root=None) -> threading.Thread:
    """起名为 hash-retention-seed 的守护线程跑播种。持锁先给旧 stop 置位
    并等旧线程至多 1 秒退出(测试反复起停 lifespan 不累积线程),再建
    新 Event 起新线程。"""
    global _seed_stop, _seed_thread
    with _seed_lock:
        if _seed_stop is not None:
            _seed_stop.set()
        if _seed_thread is not None and _seed_thread.is_alive():
            _seed_thread.join(timeout=1.0)
        stop_event = threading.Event()
        _seed_stop = stop_event
        _seed_thread = threading.Thread(
            target=_seed_worker, args=(stop_event, sources, root),
            daemon=True, name="hash-retention-seed")
        _seed_thread.start()
        return _seed_thread


def stop_seed() -> None:
    """只 set 不 join(_warm.stop() 惯例;守护线程,进程退出自收)。"""
    with _seed_lock:
        if _seed_stop is not None:
            _seed_stop.set()


def join_seed_for_test(timeout: float = 5.0) -> None:
    """测试优雅等播种线程结束(判定「播种已完成」的同步缝)。"""
    with _seed_lock:
        t = _seed_thread
    if t is not None and t.is_alive():
        t.join(timeout=timeout)


def lag_warning_line(allowed_names, *, root=None) -> str | None:
    """/api/db-status 警告句:allowed 名单内的落后源一句逗号分隔
    (「哈希留档落后:threatfox, urlhaus」);无落后源返回 None。
    名单由调用方(_registry.get_status)按 allowed 收窄后才传进来,
    私源名不出海——本函数只做拼装,不再过滤。"""
    lag = read_lag(root)
    if not lag:
        return None
    lagged = [n for n in allowed_names if n in lag]
    if not lagged:
        return None
    return f"哈希留档落后:{', '.join(lagged)}"
