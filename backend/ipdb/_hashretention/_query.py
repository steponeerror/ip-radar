"""哈希留档查询侧帮手(H3,工单 #1044)。

纯函数,不持有 reader:reader 生命周期 = 每查惰性开/关(任务书 §0.3-1 已定稿
推荐案;H1 实测点查 1000 次 3–6 毫秒、页缓存热;常驻 reader 会与 H2 的主进程
播种线程撞 py-lmdb 同进程双开,_hook.py:169-171 有先例记录)。本模块只消费
RetentionReader.lookup 的返回,不改存储层执行语句(H1 红线遗留:_layout.py
的执行语句不许动,日子解码 day_from_number 已是公开版;秒→时刻只有编码侧
ts_number,这里用 TS_EPOCH 本地补一段)。

形状依据:设计稿 §4.2(逐源 extra.retention)、§4.4(结果行顶层 retention
块)、§6(超过 5 年现算:逐源取源给末见与 last_listed 较晚者,跨源取最晚,
距今 ≥ 5×365.25 天才标;还列着的 last_listed 每轮前推,永不标;查询时现算,
索引里不存标记)。
"""
from datetime import timedelta
import threading
from pathlib import Path

from ipdb._logodds import parse_ts
from ipdb._hashretention._layout import StatsValue, TS_EPOCH

FIVE_YEARS_SECONDS = int(5 * 365.25 * 86400)   # 设计稿 §6:5 × 365.25 天


def _fmt_ts(ts: int) -> str:
    """u32 秒(自 TS_EPOCH)→ 设计稿 §4.2 示例格式「2026-12-09T04:10:00Z」。"""
    return (TS_EPOCH + timedelta(seconds=ts)).strftime("%Y-%m-%dT%H:%M:%SZ")


def source_retention(hits: list, source_name: str):
    """RetentionReader.lookup(key) 的返回([(源名, StatsValue, 证据行), …])里
    取指定源的 (StatsValue, 证据行列表);该源无留档 → None。"""
    for name, sv, ev in hits:
        if name == source_name:
            return sv, ev
    return None


_lookup_lock = threading.Lock()
"""串行化同进程的留档读环境「开 → 查 → 关」(P1-1,评审 2026-12-15):
py-lmdb 按 realpath 记「本进程已开环境」(cffi.py:759-762),两个查询线程
同时各开一次 reader 会撞 Error("The environment … is already open in this
process."),被查询侧当「留档不可用」静默丢掉整查留档行(哲学 2)。锁粒度
= 一次 lookup(微秒级,H1 门 8 实测命中均值 0.007ms),不串整条取数环;
与 H2 播种线程写者之间的微秒级竞态仍在(H3 不许改 _hook.py),写者侧
archive_source_keys 记 _lag.json(_hook.py:116-127)下一轮自愈。"""


def lookup_all(root: Path | str, key: str) -> list:
    """持 _lookup_lock 做一次「开 reader → lookup(key) → 关」,返回该哈希
    全部源的留档命中(RetentionReader.lookup 的返回原样;P1-1,评审
    2026-12-15)。一次性帮手:每查只开一次环境、只扫一遍范围(P2-5:旧法
    每个落空源各开一次环境、各扫一遍),命中缓存在调用方局部变量,循环内
    用 source_retention(hits, source.name) 挑本源。异常语义与
    RetentionReader.lookup 一致:读不到 → RetentionUnavailable、库字节坏
    → RetentionError,由查询侧接住降级。RetentionReader 惰性导入(在
    函数体内):_query 在包 __init__ 里先于 _store 被导入,顶层导入会循环。"""
    from ipdb._hashretention._store import RetentionReader   # 惰性导入,防循环
    with _lookup_lock:
        reader = RetentionReader.open(root)
        try:
            return reader.lookup(key)
        finally:
            reader.close()


def _earliest_first_seen(ev_rows: list) -> str | None:
    """这一源留档里最早的首见。取值口径 = 任务书 §0.3-2 已定稿推荐:直接取
    证据行里源给的 first_seen 完整时间戳字符串(与行内 last_seen 同形,不造
    第二种格式;统计表 first_seen_day 只有日粒度);「最早」的比较走 parse_ts
    (与打分期/重建绊线同一解析口径,免得两边判法漂移)。都没给/解不出 → None。"""
    best, best_dt = None, None
    for r in ev_rows:
        fs = r.get("first_seen")
        dt = parse_ts(fs)
        if dt is not None and (best_dt is None or dt < best_dt):
            best, best_dt = fs, dt
    return best


def _min_first_seen(per_source: list) -> str | None:
    """跨源取最早的首见字符串(比较走 parse_ts;全 None → None)。"""
    best, best_dt = None, None
    for fs in per_source:
        dt = parse_ts(fs)
        if dt is not None and (best_dt is None or dt < best_dt):
            best, best_dt = fs, dt
    return best


def _last_activity(ev_rows: list, stats: StatsValue):
    """这一源最近一次有活动(设计稿 §6):源给的末见(证据行 last_seen)与
    留档 last_listed_ts 较晚者。last_listed 每轮必写(H1 用例钉着,漏更 =
    还列着的哈希会被误判过期),所以这里恒有底,不需要 §6 的「两者都无退回
    首见」兜底支(现状无此类行)。"""
    latest = TS_EPOCH + timedelta(seconds=stats.last_listed_ts)
    for r in ev_rows:
        dt = parse_ts(r.get("last_seen"))
        if dt is not None and dt > latest:
            latest = dt
    return latest


def _over_5y(ev_rows: list, stats: StatsValue, now_ts: float) -> bool:
    """逐源「超过 5 年」:最近活动距今 ≥ 5 × 365.25 天(设计稿 §6)。还列着
    的源 last_listed 随每轮前推,候选恒新,永不标——由本式自然成立,无需
    特判;查询时现算,索引里不存标记。"""
    return (now_ts - _last_activity(ev_rows, stats).timestamp()) \
        >= FIVE_YEARS_SECONDS


def apply_retention(ev_rows: list, stats: StatsValue, now_ts: float) -> list:
    """给这一源的留档证据行逐条塞 extra.retention(设计稿 §4.2 形状),返回
    新行列表(浅拷贝 + 新 extra,谁也别 alias 证据表里的行;存储层字节不动)。
    行内原有字段(classification_type / verdict / first_seen / last_seen /
    extra 等)原样带,只往 extra 里加一块。"""
    over5 = _over_5y(ev_rows, stats, now_ts)
    first_seen = _earliest_first_seen(ev_rows)
    out = []
    for r in ev_rows:
        row = dict(r)
        extra = dict(row.get("extra") or {})
        extra["retention"] = {
            "retained": True,
            "first_seen": first_seen,
            "last_listed": _fmt_ts(stats.last_listed_ts),
            "rounds_listed": stats.rounds,
            "over_5y": over5,
        }
        row["extra"] = extra
        out.append(row)
    return out


def retention_block(pairs: list, now_ts: float) -> dict:
    """结果行顶层 retention 块(设计稿 §4.4,键序照示例)。pairs =
    [(源名, 证据行列表, StatsValue), …],只收真正出海了留档行的源(调用方
    按 ingest 顺序收集)。first_seen = 跨源最早的首见(证据行字符串口径);
    last_listed = 跨源最晚;over_5y 按 §6 跨源取最晚活动再判——等价于
    逐源全为真(还列着的源候选恒新,整块不标)。"""
    return {
        "retained_sources": [name for name, _ev, _sv in pairs],
        "first_seen": _min_first_seen(
            [_earliest_first_seen(ev) for _n, ev, _sv in pairs]),
        "last_listed": _fmt_ts(
            max(sv.last_listed_ts for _n, _ev, sv in pairs)),
        "over_5y": all(_over_5y(ev, sv, now_ts) for _n, ev, sv in pairs),
    }
