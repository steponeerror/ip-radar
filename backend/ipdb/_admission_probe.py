"""独占率准入探针常驻线程(#2176,父票 #2150 乙2;design-admission 第二部分
切片 2,checkpoint-2150.md 末节 R2=a 所有者裁:缺省开)。

一次性探针(ipdb/_eval/exclusive.py,2026-10-18 两起翻案产品化)常驻化:
源重建 done 后终态钩子入队(单槽,新到顶旧),守护线程逐个跑 exclusive.run,
读数落盘 <ops_root>/artifacts/admission-probe/;连续 3 次独占率 < 25% 的源
自动开 cause_group=redundancy 待审条目并走现成告警链(_ops_notify.
item_created)。机器只开条目 + 告警,永不自动停用源(R1 所有者裁,
2026-12-28);redundancy 也不进 _ops_autoclose 的自动关闭集(该模块有注释
钉住)。阈值 25% 与 ops/pipeline-core 的 ENQUEUE_EXCLUSIVITY_GATE 同值
(月轮记分卡注释引用),后端侧自定义常量,不跨包 import。

复用面(不复制探针算法):exclusive.run / SAMPLE_N / ControlAbort;
_tasks.register_terminal_hook;_background.register(线程起停登记,照
_warm.py 模式);create_item 幂等产条。
"""
import hashlib
import json
import logging
import os
import queue
import threading
import time
from pathlib import Path

logger = logging.getLogger(__name__)

# 与 ops/pipeline-core ENQUEUE_EXCLUSIVITY_GATE 同值(2026-12-28 查)。
EXCLUSIVE_RATE_FLOOR = 0.25
LOW_STREAK_N = 3
# 读数文件保留期(R7 首轮全量评审 2026-12-29:artifacts/ 无统一清理
# (rg 全 ipdb 核过,只有 init_ops_tree 建目录),每次读数一个小 JSON,
# 按日源一年几万个):保留期 90 天,写新读数前顺手清本目录过期文件。
READING_RETENTION_DAYS = 90
# 控制对照源(CLI 先例同款:binarydefense 原始文件前 20 IP,池命中 ≥18)。
CONTROL_SOURCE = "binarydefense"
PROBE_CLASS = "exclusive_probe"
SIG_EXCLUSIVE_LOW = "exclusive_rate_low"
NAME = "admission-probe"

# 单槽队列:同一时刻至多一个探针在跑(纪律门);钩子只 put,线程只 get。
_queue: "queue.Queue[str]" = queue.Queue(maxsize=1)
_stop_ev: threading.Event | None = None
_thread: threading.Thread | None = None


def enabled() -> bool:
    """总开关:IP_RADAR_ADMISSION_PROBE=0 关,缺省开(所有者 R2=a)。"""
    return os.environ.get("IP_RADAR_ADMISSION_PROBE", "1") != "0"


def artifacts_dir():
    from . import _ops_store
    d = _ops_store.ops_root() / "artifacts" / "admission-probe"
    d.mkdir(parents=True, exist_ok=True)   # init_ops_tree 已保证 artifacts/,子目录自建幂等
    return d


def on_task_terminal(task: dict) -> None:
    """终态钩子(_tasks._settle → to_dict() 快照):state=done 的源任务入队。
    failed/cancelled 不入队(纪律门:没到 done 不探测);非源任务(无
    source 键)不入队。异常由 register_terminal_hook 逐条隔离,本函数
    自身也不外抛。"""
    try:
        if not enabled():
            return
        if task.get("state") != "done":
            return
        name = task.get("source")
        if not name:
            return
        enqueue(str(name))
    except Exception:
        logger.warning("admission probe enqueue failed", exc_info=True)


def enqueue(name: str) -> None:
    """单槽入队:槽空直接放;槽满 = 有未跑的旧者,新到者顶掉(最新读数
    最有价值,被顶掉的源下次重建 done 会再入队)。"""
    try:
        _queue.put_nowait(name)
    except queue.Full:
        try:
            _queue.get_nowait()
        except queue.Empty:
            pass
        try:
            _queue.put_nowait(name)
        except queue.Full:   # 理论不可达(刚取空);保守不抛
            pass


# ── 状态与读数落盘 ─────────────────────────────────────────────

def _state_path() -> Path:
    return artifacts_dir() / "state.json"


def _load_state() -> dict:
    try:
        data = json.loads(_state_path().read_text(encoding="utf-8"))
        return data if isinstance(data, dict) else {}
    except FileNotFoundError:
        return {}
    except Exception:
        logger.warning("admission probe state 不可读(当无历史)", exc_info=True)
        return {}


def _save_state(state: dict) -> None:
    from . import _ops_store
    _ops_store.atomic_write_text(
        _state_path(),
        json.dumps(state, ensure_ascii=False, sort_keys=True, indent=1))


def _feed_digest(feed: Path) -> str:
    # 分块读(R1 评审:整份 read_bytes 对 mmdb 类几十 MB 白耗一份堆;
    # exclusive.run 自己还要 read_text 一遍)。
    h = hashlib.sha256()
    with feed.open("rb") as f:
        for chunk in iter(lambda: f.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def _utc_ts() -> str:
    return time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())


def _reading_stamp() -> str:
    return time.strftime("%Y%m%dT%H%M%SZ", time.gmtime()) \
        + f"-{time.time_ns() % 1_000_000_000:09d}"


def _purge_expired_readings() -> None:
    """R7:写新读数前清本目录过期读数(保留期 READING_RETENTION_DAYS 天)。
    只删匹配自己命名形状 <源>-<UTC时间戳>-<纳秒段>.json 的文件;
    state.json 与其它异物不动;mtime 为准(文件名里的源名可含连字符,
    不从名字解析时间)。"""
    import re
    pat = re.compile(r"^.+-\d{8}T\d{6}Z-\d{9}\.json$")
    cutoff = time.time() - READING_RETENTION_DAYS * 86400
    for p in artifacts_dir().iterdir():
        if not pat.match(p.name):
            continue
        try:
            if p.stat().st_mtime < cutoff:
                p.unlink()
        except OSError:
            logger.warning("admission probe: 过期读数清理失败 %s", p.name,
                           exc_info=True)


def _as_payload_lookup(raw_lookup):
    """exclusive.flagged_sources 吃 dict payload;真库 lookup 返回
    LookupResult(#2176 真数据首跑撞 AttributeError: 'LookupResult'
    object has no attribute 'get')。包一层:dict 原样透传,结果对象
    走 to_dict()(classifications[*]["details"] 同形,ipdb/_types.py
    classification_to_dict)。"""
    def lookup(ip):
        res = raw_lookup(ip)
        return res if isinstance(res, dict) else res.to_dict()
    return lookup


def pool_lookup(excluded: str, *, lookup, enabled_names):
    """探针取池 = 启用源减被测源(评审 OCR-2178-1:独占率判定是
    「池内零指控」,被测源留在池里会把自己指控的每个候选覆盖掉,
    rate 恒≈0,任何内容变化的源都会被误开 redundancy 条目;
    _registry.lookup 的 allowed_sources 白名单参数按名过滤源)。
    bench_query_speed --probe-impact 共用本函数,两处口径不分叉。"""
    allowed = frozenset(enabled_names) - {excluded}
    return _as_payload_lookup(
        lambda ip: lookup(ip, allowed_sources=allowed))


# ── 单源探测(线程体逐个调;测试可独立驱动)──────────────────────

def probe_source(name: str, *, lookup=None, sources=None) -> dict | None:
    """对一个源跑一次独占率探针并记账。返回读数摘要或 None(跳过)。

    纪律门:①feed 缺失 / 控制源 raw 缺失 → 跳过不计数(无证据不计数);
    ②数据内容没变(hash 相同)不重跑;③ControlAbort(对照闸失败)不
    计数不产条。连续 LOW_STREAK_N 次独占率 < EXCLUSIVE_RATE_FLOOR →
    create_item(redundancy,幂等)+ item_created 告警;机器不停用源。
    """
    from . import _ops_store
    _ops_store.init_ops_tree()
    if sources is None:
        from . import _registry as _r
        sources = _r.sources()
    if name == CONTROL_SOURCE:
        # 对照源自查:池减去它自己后对照闸必失败(ControlAbort),
        # 提前跳过免得日志里留一条假「对照闸失败」告警。
        logger.info("admission probe: %s 是对照源本身,跳过自查", name)
        return None
    if lookup is None:
        from . import _registry as _r
        # OCR-2178-r1-1:取池与查询缺省池同口径——enabled 减私源
        # (_registry.resolve_allowed(None)),显式 allowed_sources 会被注册表
        # 视为授权动作把私源带进池,与 CLI --exclusive 的实测池不可比。
        lookup = pool_lookup(
            name, lookup=_r.lookup,
            enabled_names=_r.resolve_allowed(None))
    else:
        # pool_lookup 已包过 _as_payload_lookup(R6 评审:不多包一层);
        # 显式传入的测试/外部 lookup 在这里包。
        lookup = _as_payload_lookup(lookup)
    src = next((s for s in sources
                if getattr(s, "name", None) == name), None)
    feed = getattr(src, "_path", None) if src is not None else None
    if not feed or not Path(feed).is_file():
        logger.info("admission probe: %s feed 缺失,跳过", name)
        return None
    ctrl = next((s for s in sources
                 if getattr(s, "name", None) == CONTROL_SOURCE), None)
    cpath = getattr(ctrl, "_path", None) if ctrl is not None else None
    if not cpath or not Path(cpath).is_file():
        logger.warning("admission probe: 对照源 %s raw 缺失,跳过(%s)",
                       CONTROL_SOURCE, name)
        return None
    digest = _feed_digest(Path(feed))
    state = _load_state()
    ent = state.get(name) if isinstance(state.get(name), dict) else {}
    if ent.get("hash") == digest:
        return {"source": name, "skipped": "unchanged"}
    from ._eval.exclusive import run as exclusive_run, ControlAbort
    try:
        res = exclusive_run(feed, lookup, control_path=cpath)
    except ControlAbort as e:
        logger.warning("admission probe: %s 对照闸失败不计数: %s", name, e)
        return None
    except ValueError as e:
        # R1 首轮全量评审:非 IPv4 名单的单文件源(geolite_city.mmdb、
        # dbip_city.csv.gz、spamdomains.txt、as-org2info.txt 等)抽不出
        # 候选键,exclusive.run 抛 ValueError——设计处置表「未知」行:
        # info 级不带栈(生产口径「容器日志无 traceback」),原因写进
        # state 的「上次失败原因」,读数文件记未知与原因;hash 落盘,
        # 内容不变不重探。不计入 low_streak(未知不是低率证据,宁少算)。
        reason = f"feed 提取零个候选键(源不是 IPv4 名单?): {e}"
        logger.info("admission probe: %s 记未知不计数: %s", name, e)
        stamp = _reading_stamp()
        _purge_expired_readings()
        _ops_store.atomic_write_text(
            artifacts_dir() / f"{name}-{stamp}.json",
            json.dumps({"ts": _utc_ts(), "hash": digest, "unknown": True,
                        "reason": reason},
                       ensure_ascii=False, sort_keys=True, indent=1))
        ent = state.get(name) if isinstance(state.get(name), dict) else {}
        ent.update({"hash": digest, "last_ts": _utc_ts(),
                    "last_error": reason})
        state[name] = ent
        _save_state(state)
        return {"source": name, "unknown": reason}
    record = {
        "ts": _utc_ts(),
        "hash": digest,
        "rate": res["exclusive_rate"],
        "margin": res["exclusive_rate_margin"],
        "method": res["method"],
        "sampled": res["sampled"],
        "exclusive": res["exclusive"],
    }
    # 读数原文落盘(证据永不灭失:全量 exclusive.run 返回值逐字节保留);
    # 文件名带纳秒段防同秒互相覆写(证据一份都不能丢)。
    stamp = _reading_stamp()
    _purge_expired_readings()
    _ops_store.atomic_write_text(
        artifacts_dir() / f"{name}-{stamp}.json",
        json.dumps(res, ensure_ascii=False, sort_keys=True, indent=1))
    # 先追加再取尾:恰好最近 LOW_STREAK_N 次(先取再追加会让窗口第
    # 4 次起饱和成 4 条,实际要求连续 4 次低,与裁定口径差一;
    # 评审 OCR-2178-2)。
    hist = ((ent.get("history") or []) + [record])[-LOW_STREAK_N:]
    ent.update({"hash": digest, "last_ts": record["ts"], "history": hist})
    state[name] = ent
    lows = sum(1 for r in hist if r["rate"] < EXCLUSIVE_RATE_FLOOR)
    out = {"source": name, "rate": record["rate"],
           "low_streak": lows if len(hist) >= LOW_STREAK_N else 0}
    # R2 评审:先存 state 再开条——create_item 遇待裁目录坏文件会抛
    # ValueError,先存保证这次读数不丢;开条失败只记异常不反噬。
    _save_state(state)
    if lows == len(hist) and len(hist) >= LOW_STREAK_N:
        try:
            out["item"] = _open_redundancy_item(name, hist)
        except Exception:
            logger.exception(
                "admission probe: %s 开 redundancy 条目失败(读数已落盘)",
                name)
    return out


def _open_redundancy_item(name: str, hist: list) -> str | None:
    """连续 LOW_STREAK_N 次低于线 → 开 redundancy 待审条目(幂等由
    create_item 保证:同 key 在飞零写)+ 现成告警链。返回条目 stem 或
    None(去重未新建也算开了条,这里都回 stem 便于测试断言)。"""
    from . import _ops_items, _ops_notify, _ops_detectors
    rates = ", ".join(f"{r['rate']:.1%}" for r in hist)
    evidence = {
        "runs": [{k: r[k] for k in ("ts", "rate", "margin", "method",
                                    "sampled", "exclusive")} for r in hist],
        "threshold": EXCLUSIVE_RATE_FLOOR,
        "observed_at": _utc_ts(),
    }
    res = _ops_items.create_item(
        source=name,
        probe_class=PROBE_CLASS,
        error_signature=SIG_EXCLUSIVE_LOW,
        action="review_source",
        args={"source": name},
        evidence=evidence,
        impact=f"{name} 连续 {LOW_STREAK_N} 次独占率低于 "
               f"{EXCLUSIVE_RATE_FLOOR:.0%}({rates}),证据对池的独立贡献存疑",
        rollback="独占率回升后条目可关;无不可逆变更(机器不停用源)",
        severity="medium",
        cause_group=_ops_detectors.CAUSE_REDUNDANCY,
        summary=(
            f"# 待审:源 {name} 连续 {LOW_STREAK_N} 次独占率低于 "
            f"{EXCLUSIVE_RATE_FLOOR:.0%}\n\n"
            f"{LOW_STREAK_N} 次读数:{rates}。建议动作 review_source,由所有者裁定去留;"
            f"机器不自动停用(裁决 R1)。逐次读数原文见 "
            f"artifacts/admission-probe/。\n"
        ),
    )
    _ops_notify.item_created(res, {
        "dedup_key": {"source": name, "probe_class": PROBE_CLASS,
                      "error_signature": SIG_EXCLUSIVE_LOW}})
    return res.get("item")


# ── 后台线程(照 _warm.py 模式)───────────────────────────────

def start_background() -> bool:
    """开关未开 = False,不起线程;已起 = True(幂等)。"""
    global _stop_ev, _thread
    if not enabled():
        return False
    if _thread is not None and _thread.is_alive():
        return True
    from . import _background
    _stop_ev = threading.Event()
    name = _background.unique_name(NAME)
    t = threading.Thread(target=_run_worker, args=(name,), name=NAME,
                         daemon=True)
    # 先登记再 start(U4 §11-1,同采样器/保温线程)。
    _background.register(name, stop,
                         lambda limit: _background.join_thread(t, limit))
    _thread = t
    t.start()
    logger.info("admission probe thread started")
    return True


def _run_worker(name) -> None:
    """线程体小包装(卡 4 U4):退出(正常/异常/被叫停)都注销。"""
    from . import _background
    try:
        while _stop_ev is not None and not _stop_ev.is_set():
            try:
                src = _queue.get(timeout=0.5)
            except queue.Empty:
                continue
            try:
                probe_source(src)
            except Exception:
                logger.exception("admission probe run failed (source %s)", src)
    finally:
        _background.unregister(name)


def stop() -> None:
    """叫停后台线程(测试与进程关停用;幂等)。"""
    if _stop_ev is not None:
        _stop_ev.set()
