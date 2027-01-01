"""S1 batch process-pool: auto-sized fan-out for big batch queries.

compute_layout() apportions a total process budget P between N uvicorn workers
(parallelism across requests) and M pool workers per uvicorn worker
(parallelism within one big batch). Constants are measurement-calibrated; see
docs/superpowers/specs/2026-08-06-batch-process-pool-design.md.
"""
import ipaddress
import json
import logging
import os
import threading
import time
from pathlib import Path
from concurrent.futures import ProcessPoolExecutor, ThreadPoolExecutor
import functools
from typing import TYPE_CHECKING, NamedTuple

if TYPE_CHECKING:
    from ipdb._types import LookupResult

_log = logging.getLogger(__name__)

# ── Measurement-calibrated constants (do NOT change without re-measuring) ──
PER_PROC_MB = 90        # private RSS per process (Pss_Anon ~87 MB + headroom)
RESERVE_MB = 512        # OS + app + shared-mmap headroom
M_CAP = 6              # K>6 diminishing (measured K=8 slower than K=6)
INLINE_THRESHOLD = 200  # <= this many IPs -> inline, no IPC
CHUNK = 200            # fan-out task granularity
# #1302 池化批查在途窗口(_stream._stream_lookup 用):在飞片数上界。
# K ≥ 池 worker 数(M_CAP 6)即可打满吞吐,2 倍给流水线余量(worker 在
# 算第 i+1 片时父进程在序列化发第 i 片);M_CAP 变了这里要跟着看。
# 常数,不做环境变量(ProcessPoolExecutor 没有公开的 worker 数读取口,
# 所有者裁 2026-12-18);窗对 inline 路与键行路(_finish_key_rows,窗口
# 本来就是 1)无效,它们天然有界。
STREAM_WINDOW = 12


def _split_budget(P: int) -> tuple[int, int]:
    """Split total process budget P into (N uvicorn workers, M pool per worker)."""
    # 恒 N=1(grill Q4 裁决 2026-10-11,P1-2):N=2 时每个 uvicorn worker
    # 进程各起一个 refresh-scheduler 双开互踩;加锁防重=加机械被否,
    # 预算全给批内池。
    # IPRADAR_WORKERS≥2 手动 env 覆写(resolve_layout :89-90 直接采纳)
    # 会复活双开 scheduler 竞态(P1-2),勿覆写。
    if P >= 3:
        M = min(M_CAP, P - 1)
    else:
        M = 1
    return 1, M


def compute_layout(cpu: int, ram_avail_mb: int) -> tuple[int, int]:
    """Return (N uvicorn workers, M pool workers per uvicorn worker) for the host."""
    P = min(cpu, max(2, (ram_avail_mb - RESERVE_MB) // PER_PROC_MB))
    return _split_budget(P)


def detect_host() -> tuple[int, int]:
    """Return (cpu_count, ram_available_mb). psutil 是硬依赖(requirements)."""
    cpu = os.cpu_count() or 2
    import psutil
    return cpu, psutil.virtual_memory().available // (1024 * 1024)


def _env_int(env: dict, key: str, default: int) -> int:
    """Parse env var as int. Returns ``default`` on missing/non-numeric; logs a
    warning on non-numeric so typos surface without crashing startup."""
    raw = env.get(key)
    if not raw:
        return default
    try:
        return int(raw)
    except (TypeError, ValueError):
        _log.warning(
            "ignoring non-integer env %s=%r (using default %d)", key, raw, default)
        return default


def resolve_layout(cpu: int, ram_avail_mb: int, env: dict) -> tuple[int, int]:
    """Compute (N, M) layout with precedence: env var > auto formula.
    (The 2026-08-06 batch-pool spec's perf_config.json tier — its D8 — was
    never implemented; env vars + auto formula are the only inputs.)

    Precedence order:
    1. IPRADAR_TOTAL_PROCS env var (re-splits budget via _split_budget)
    2. Otherwise compute_layout(cpu, ram_avail_mb) formula
    3. IPRADAR_WORKERS/IPRADAR_BATCH_POOL env overrides (if present)
    4. Final values floored at 1 (minimum 1 worker, 1 pool per worker)

    Env overrides tolerate non-numeric values (e.g. IPRADAR_WORKERS=foo)
    by falling back to the value that would have been used without the override;
    a warning is logged so typos are visible. Missing/empty values are ignored.
    """
    auto_n, auto_m = compute_layout(cpu, ram_avail_mb)
    if "IPRADAR_TOTAL_PROCS" in env and env["IPRADAR_TOTAL_PROCS"]:
        P = _env_int(env, "IPRADAR_TOTAL_PROCS", 0)
        if P >= 2:
            N, M = _split_budget(P)
        else:
            N, M = auto_n, auto_m
    else:
        N, M = auto_n, auto_m
    if env.get("IPRADAR_WORKERS"):
        N = _env_int(env, "IPRADAR_WORKERS", N)
    if env.get("IPRADAR_BATCH_POOL"):
        M = _env_int(env, "IPRADAR_BATCH_POOL", M)
    return max(1, N), max(1, M)


# ── Process pool worker functions (spawn-safe: module-level, not under __main__) ──
def _init_worker():
    """ProcessPoolExecutor initializer: load the DB once per worker process.
    Spawn-safe: this module is imported as ipdb._batch_pool in the child."""
    global _IN_POOL_WORKER, LOOKUP_EXECUTOR
    _IN_POOL_WORKER = True
    # 防将来换 fork 上下文:spawn 子进程本不继承主进程线程池,但若有人改成
    # fork,继承到的执行器线程对象在子进程里不存在,submit 后永不执行——
    # 显式置 None 让子进程懒建自己的池(S6,#619 评审)。零成本保险。
    LOOKUP_EXECUTOR = None
    # 子进程永不跑启动清理(cleanup_stale 见此旗标即退):懒孵化的 worker
    # 首次批查询就会 load_db,不得 rmtree 主进程在途的 .new.<pid> staging。
    os.environ["IP_RADAR_POOL_CHILD"] = "1"
    from ipdb import _registry
    _registry.load_db()


# Task 4(grill 候选3,2026-10-11 剖析):指纹 5s TTL——每 inline 批前对
# 每启用源 read_ptr 的系统调用串实测 1,164µs/次,小批占比骤增。
# 失效面:①后台换 epoch 后 ≤5s 内 LRU 键/池 worker 重载判定用旧指纹
# (最终一致;300s 桶本就整桶冻结,语义同向,grill 候选3 已裁可接受);
# ②PATCH enable/disable(set_source_enabled,#556 返工:只重绑 _disabled
# 也走写门 _invalidate_caches)与换表/换实例 → 写门 _invalidate_caches 使
# _version 加一 → 指纹重算(#556 提交 2:键从「sources()/disabled_names()
# 对象 is 比对」改「default 实例身份 + _version」——sources() 改返副本后
# 表身份比对不再可行;只比版本号会在换 default 后碰巧同号,故带实例身份);
# ③桶跨越延迟 ≤5s。单键整体替换(元组一次赋值,线程竞争最坏多算一次)。
# 与 _org_hooks_cache 不对称(不键 enabled_sources 函数身份):生产永不
# 换函数本体,唯测试 stub 它——凡 stub 处必配本缓存清理/时钟推进
# (test_batch_dedup autouse),故无 stale 面(终审 Minor,2026-10-11)。
_FP_TTL_S = 5.0
_fp_cache: dict = {"entry": None}   # (ts, registry_ref, version, fp);测试清理 = 置 None


def _epoch_fingerprint():
    """离线源 epoch 指纹 + 5 分钟时间桶。

    指纹: 任一源后台刷新换 epoch → 失效。时间桶: 瞬态降质(mid-reload 空贡献)
    结果的冻结窗口从 epoch 长度(≤30min+)封顶到 ≤5min, 在线源数据时效同封顶。
    只含离线源(有 _lmdb_base 者)——全部源均为离线(在线 enricher 已删, spec 2026-08-19 §4.1 D1)。
    """
    from ipdb import _registry
    from ipdb._sources._lmdb import read_ptr
    now = time.time()
    entry = _fp_cache["entry"]
    if (entry is not None
            and entry[1] is _registry.default
            and entry[2] == _registry.default.version()
            and now - entry[0] < _FP_TTL_S):
        return entry[3]
    fp = tuple(
        (s.name, read_ptr(s._lmdb_base))
        for s in _registry.enabled_sources()
        if hasattr(s, "_lmdb_base")
    )
    # #2175 a1b:段表纪元入指纹——表只裁「该问谁」,换表后成员名单可能变,
    # 批池缓存的查询结果须随换表失效。开关关 / 没建过(ptr 缺)不入键,
    # 指纹与旧口径逐字相同,也不多付 ptr 读(见 test_epoch_fingerprint_ttl_cache)。
    from ipdb import _segtable
    if _segtable.segtable_enabled():
        for fam, epoch in sorted(_segtable.ptrs().items()):
            if epoch is not None:
                fp = fp + ((f"__segtable_{fam}__", str(epoch)),)
    # #2221 T28:键表纪元入指纹——同段表口径(换表后成员名单可能变,
    # 批池缓存须随换表失效)。开关关 / 没建过(ptr 缺)不入键,
    # 指纹与旧口径逐字相同,也不多付 ptr 读。
    from ipdb import _keytable
    if _keytable.keytable_enabled():
        epoch = _keytable.current_epoch()
        if epoch is not None:
            fp = fp + (("__keytable__", str(epoch)),)
    fp = fp + (int(now) // 300,)
    _fp_cache["entry"] = (now, _registry.default, _registry.default.version(), fp)
    return fp


@functools.lru_cache(maxsize=2048)
def _cached_lookup(ip: str, epoch_fp: tuple,
                   allowed: frozenset | None = None) -> "LookupResult":
    """有界 LRU: 只读契约 —— 返回共享 LookupResult,调用方不得 mutate
    (dict 面各自 .to_dict() 现造,批查流式行与 GET 单查响应互不共享 dict)。
    epoch_fp 进键保时效;allowed 进键防同 IP 跨 key 集合共享条目
    (审计 I2 泄露面)。

    #934:缓存对象从 dict 改为 LookupResult —— GET 单查(STIX 导出需要
    typed result 的 .error/.is_reserved)与批次走同一份 LRU、同一套键,
    不另起一份缓存;批次路径在 _dedup_lookup 里补 to_dict(),对外 dict
    逐字节不变。"""
    from ipdb import _registry
    return _registry.lookup(ip, allowed_sources=allowed)


def single_lookup(ip: str,
                  allowed: frozenset[str] | None = None) -> "LookupResult":
    """GET 单查入口(#934):与批次共用同一份 LRU(_cached_lookup)、同一
    套键 (ip, epoch_fp, allowed) 与新鲜度语义。纪元失效无显式「变了就清」
    调用点 —— 批次路径本就靠 epoch_fp 进键失效(_epoch_fingerprint:任一
    离线源换纪元 / 注册表版本变化 / 5 分钟时间桶滚动 → 新键,旧条目在
    LRU 里自然不可达);单查每次现算指纹传入,即自动继承同一失效语义。

    #940:缓存键归一化 —— 同一地址的不同写法(大小写/补零/:: 位置)共占
    一条,与批次侧 expand_inputs 的归一口径对齐;路由层已用同一个解析器
    (ipaddress.ip_address)校验过,这里不会抛。带 scope-id 的形式如
    fe80::1%eth0:Python ≥3.9 的 ip_address 能解析,compressed 保留 %eth0。
    响应里的 ip 回显由路由保留请求原串(owner 裁 2026-12-06,#940 裁①:
    只归一化键,回显不变)—— 缓存对象的 ip 字段是「首次算出时的规范形式」,
    不能直接当回显。"""
    key_ip = ipaddress.ip_address(ip).compressed
    return _cached_lookup(key_ip, _epoch_fingerprint(), allowed)


# ── 查询路径并行(#619,任务书 docs/reports/2026-11-29-lookup-parallel)──
# 新机数据盘 = 机械盘 + 服务商 SSD 缓存层:冷块随机 4K 单队列 25 IOPS,
# 32 队列 21100、128 队列 35500(fio 只读 O_DIRECT 实测)——并发能力一直在
# 盘那头,慢的只有第一次读到的块。顺序逐 IP 查每次只发一个读请求喂不满。
# 并发度 = 线程数:n ≥ T 时自适应(#624)——先顺序逐个查并计时,遇到
# 慢的才把余下交池;n < T 时先按源分组并行预取(只暖页缓存,不改任何
# 结果),正式查走与顺序版完全相同的 _get。LMDB 侧 _sources/_lmdb.py:260 lookup 每查询自开只读事务
# (with env.begin() as txn),多线程读同一 env 安全(容器内 16 线程实测)。
LOOKUP_THREADS_DEFAULT = 16

# #624:自适应并行的分界(秒)。一次查询耗时达到它才把余下地址交给线程池。
# 阈值出处(新机 203.88.116.84,2026-11-29 实测):数据都在内存里的热地址
# 单次查 1–2 毫秒,过线程池反而多花 ~5 毫秒(容器内同进程对拍 par_ab.py:
# dev/migration/,未入库;数字见
# docs/reports/2026-11-29-lookup-parallel/measure-20261129.md §二——
# 200 个热地址顺序 0.242 秒、并行 1.043 秒);数据落在服务商 SSD 缓存层、
# 不在内存的地址约 18 毫秒(数十次缺页 × 0.3 毫秒);完全没缓存的冷源
# 300–800 毫秒。10 毫秒把后两档划给并行,内存档留在顺序路径。
# 改值同步 MANUAL 两份(test_adaptive_threshold_constant_pinned 钉)。
PARALLEL_AFTER_S = 0.010

# 与 ipdb/_disk_tier.py 的 SWITCH_ENV 同值;开关未设时不 import 那个模块,
# 所以这里复写字面量,由 test_lookup_parallel.py 钉两处相等(#619 M1)。
_DISK_TIER_SWITCH = "IP_RADAR_DISK_CACHE_TIER"

# 旋钮写错值 → 每进程只告警一次:解析结果按原值缓存(S4,#619 评审;
# 50 万地址批 = 2500 chunk,不缓存会打 2500 条同样的 warning)。键 = 原始
# 串(坏值缓存默认值,好值缓存解析结果),环境变量本身仍每次现读。
_THREADS_PARSED: dict[str, int] = {}

LOOKUP_EXECUTOR: ThreadPoolExecutor | None = None
LOOKUP_EXECUTOR_LOCK = threading.Lock()


def _lookup_threads() -> int:
    """IPRADAR_LOOKUP_THREADS 旋钮:正整数,缺省 16;设 1 = 顺序(不起线程
    池)。每次调用现读环境变量(测试 monkeypatch.setenv 用,不 import 期
    读死)。写错(非整数、≤0)= 用默认值并打 warning(每进程每原值只打
    一次,见 _THREADS_PARSED)——比 _env_int 多这一步告警:≤0 对
    IPRADAR_WORKERS 是合法关池语义,对这里是写错,要说话。"""
    raw = os.environ.get("IPRADAR_LOOKUP_THREADS")
    if not raw:
        return LOOKUP_THREADS_DEFAULT
    hit = _THREADS_PARSED.get(raw)
    if hit is not None:
        return hit
    try:
        v = int(raw)
    except (TypeError, ValueError):
        _log.warning(
            "ignoring non-integer env IPRADAR_LOOKUP_THREADS=%r (using default %d)",
            raw, LOOKUP_THREADS_DEFAULT)
        v = LOOKUP_THREADS_DEFAULT
    else:
        if v <= 0:
            _log.warning(
                "ignoring non-positive env IPRADAR_LOOKUP_THREADS=%r (using default %d)",
                raw, LOOKUP_THREADS_DEFAULT)
            v = LOOKUP_THREADS_DEFAULT
    _THREADS_PARSED[raw] = v
    return v


def lookup_executor(max_workers: int) -> ThreadPoolExecutor:
    """线程池入口;测试替换它来换掉线程池,是公开的测试缝(#633:原私名
    _lookup_executor,测试里对私有名字打补丁的总数进基线只降不升,
    scripts/check_patch_baseline.py)。模块级共享 lookup 线程池:懒创建,
    双检锁;线程名前缀 lookup-par。
    主进程与每个池 worker 进程各孵一个(模块态每进程一份),不要求关停。
    max_workers 取创建时的旋钮值——生产进程内 IPRADAR_LOOKUP_THREADS 恒定,
    并发上限 = 线程数。"""
    global LOOKUP_EXECUTOR
    if LOOKUP_EXECUTOR is None:
        with LOOKUP_EXECUTOR_LOCK:
            if LOOKUP_EXECUTOR is None:
                LOOKUP_EXECUTOR = ThreadPoolExecutor(
                    max_workers=max_workers, thread_name_prefix="lookup-par")
    return LOOKUP_EXECUTOR


def _source_size(source) -> int:
    """源的数据文件总字节数(预取分箱权重)。文件清单走 _data_files 钩子
    (#465 卡16 同款口径;registry.source_info 一致),无钩子的源退回单
    _path。取大小出错按 0 算——分箱只是均衡启发,不许让查询失败。"""
    try:
        files = (source._data_files() if hasattr(source, "_data_files")
                 else [source._path])
    except Exception:
        return 0
    total = 0
    for p in files:
        try:
            total += p.stat().st_size
        except Exception:
            pass
    return total


def _prefetch(ips: list[str], allowed: frozenset[str] | None,
              threads: int) -> None:
    """小批预取(#619 §3.3-3):n < T 时每个地址把启用源按数据文件字节数
    从大到小轮转分 g = T//n 组(至少 1,大件先放让各箱总量接近),并行
    reg.lookup 暖冷块;返回值与异常全部丢弃(正式查阶段原样重算/重抛,
    对外异常与顺序版一致)。allowed 非 None 时每组先与 allowed 求交,交集
    空的组跳过——预取永不碰 allowed 之外的源。等全部预取落地再进正式查
    (对外只观察到顺序版语义,测试得以区分预取/正式两阶段调用)。"""
    from ipdb import _registry
    g = max(1, threads // len(ips))
    if g == 1:
        # n ∈ [T/2, T) 时 g=1:预取 = 每地址完整查一遍再正式查一遍,没收益
        # (评审 N3),跳过。
        return
    sized = sorted(
        ((_source_size(s), s.name) for s in _registry.enabled_sources()),
        reverse=True)
    bins: list[frozenset[str]] = []
    for i in range(g):
        names = frozenset(name for _, name in sized[i::g])
        if allowed is not None:
            names &= allowed
        if names:
            bins.append(names)
    if not bins:
        return
    ex = lookup_executor(threads)
    futs = [ex.submit(_registry.lookup, ip, allowed_sources=grp)
            for ip in ips for grp in bins]
    for f in futs:
        f.exception()   # 吞掉:正式查会原样再抛一次


def _run_in_pool(get, ips: list[str], threads: int,
                 warmup=None) -> list[dict]:
    """「建池 → 提交 → RuntimeError 退回顺序 → 按序 result()」(#619 小批
    路径与 #624 自适应并行段两处逐字同构,S2 抽成一份,行为不变)。起不了
    线程(RuntimeError: can't start new thread)退回顺序——顺序路径本可
    成功的查询不许整体失败(S5,#619 评审);退回前对已入队的 future 逐个
    cancel()(N7,#626 评审:只读查询重查一遍本无害,取消省的是池 worker
    的多余读)。warmup:小批路径先跑 _prefetch 再提交,与提交同一个
    try——预取阶段就 RuntimeError 也走同一份退回(原行为,
    test_runtime_error_falls_back_to_sequential 钉)。按输入序取 result():
    输入序第一个抛错地址的异常原样外抛,其余丢弃,与顺序版一致(#619
    §3.3-7)。"""
    futs: list = []
    try:
        if warmup is not None:
            warmup()
        ex = lookup_executor(threads)
        for ip in ips:
            # 逐个 append(不是一次列表推导):中途 RuntimeError 时已入队的
            # future 还握在手里,except 里才 cancel 得到(N7)。
            futs.append(ex.submit(get, ip))
    except RuntimeError as e:
        for f in futs:
            f.cancel()
        _log.warning("lookup thread pool unavailable (%s); sequential fallback", e)
        return [get(ip) for ip in ips]
    return [f.result() for f in futs]


def _dedup_lookup(ips: list[str],
                  allowed: frozenset[str] | None = None) -> list[dict]:
    """Chunk 级去重:唯一 IP 只走一次全管线,结果按输入顺序展开。
    返回长度 == 输入长度(协议不变)。主进程 inline 路径(无池全量 + 有池
    ≤200 小批,顺序 chunk)走 LRU;池 worker(_IN_POOL_WORKER)直查零驻留。
    allowed 贯穿到 lookup(spec §5,审计 I2:scope 到最后一米)。

    #619:总开关 IP_RADAR_DISK_CACHE_TIER=1(机械盘+缓存层这类特殊机才开,
    见 ipdb/_disk_tier.py;未设 = 关 = 顺序原路径,不建线程池不预取)时,
    唯一 IP 并行跑 _get(IPRADAR_LOOKUP_THREADS 旋钮,1 = 顺序);n < T 的小批
    先并行预取暖冷块再正式查。n ≥ T 的批 #624 起改自适应:先按输入序一个
    一个查并计时,遇到第一个耗时 ≥ PARALLEL_AFTER_S 的地址才把余下的一次
    交给线程池;整批都很快(数据全在内存,单查 1–2 毫秒)就一路顺序查完,
    不碰线程池。返回值与异常语义和顺序版逐字节相同——顺序段第一个错就地
    外抛(它前面的都已成功,即输入序第一个错);并行段按输入序取
    future.result(),第一个抛错地址的异常原样外抛(顺序版也是第一个错的
    往外抛)。"""
    from ipdb import _registry
    if _IN_POOL_WORKER:
        _ensure_fresh_registry()
        def _get(ip):
            return _registry.lookup(ip, allowed_sources=allowed).to_dict()
    else:
        epoch_fp = _epoch_fingerprint()
        def _get(ip):
            # #934:_cached_lookup 缓存对象改存 LookupResult(STIX 导出需要
            # typed result),dict 面在此现造,批查对外 dict 逐字节不变。
            return _cached_lookup(ip, epoch_fp, allowed).to_dict()
    unique: list[str] = []
    seen: dict[str, int] = {}
    for ip in ips:
        if ip not in seen:
            seen[ip] = len(unique)
            unique.append(ip)
    # 总开关未设 = 只多一次 os.environ.get(M1,#619 评审修后口径):不 import
    # _disk_tier、不读线程旋钮、不建池、不预取,原路径一个字不变。开关字面量
    # 复写在模块常量 _DISK_TIER_SWITCH,测试钉与 SWITCH_ENV 相等。
    threads = 1
    if os.environ.get(_DISK_TIER_SWITCH) == "1":
        from ipdb import _disk_tier   # 开关已设才导入(未设时不读该模块)
        if _disk_tier.enabled(os.environ):
            threads = _lookup_threads()
    if threads > 1 and unique:
        if len(unique) < threads:
            # 小批(n < T)照旧 #619 口径:先并行预取暖冷块,再整批进池。
            results = _run_in_pool(
                _get, unique, threads,
                warmup=lambda: _prefetch(unique, allowed, threads))
        else:
            # #624 自适应:先顺序逐个查、每个计时(perf_counter 只测这一查),
            # 遇到第一个慢地址(≥ PARALLEL_AFTER_S)就把「余下」的一次交给
            # 线程池;整批都快就永不调 lookup_executor。顺序段的 _get 抛错
            # 就地外抛——前面的都已成功,它就是输入序第一个错,与顺序版一致。
            results: list[dict] = []
            split = len(unique)   # 顺序段查到第 split 个(不含);全快 = len
            for idx, ip in enumerate(unique):
                t0 = time.perf_counter()
                results.append(_get(ip))
                if time.perf_counter() - t0 >= PARALLEL_AFTER_S:
                    split = idx + 1
                    break
            if split < len(unique):
                # 进池时机打 debug(S1,#626 评审):生产开 debug 日志才能分
                # 辨自适应有没有在热批上误触发(单次读数分不清噪声)。
                _log.debug("lookup adaptive: %d sequential, %d to pool",
                           split, len(unique) - split)
                results.extend(_run_in_pool(_get, unique[split:], threads))
    else:
        results = [_get(ip) for ip in unique]
    return [results[seen[ip]] for ip in ips]


def _ensure_fresh_registry():
    """池 worker 进 chunk 前跟随纪元轮转:P1-1(grill 2026-10-11)worker
    孵化后主进程 rebuild 换代并 prune 旧 epoch,子进程 mmap 挂未链接 inode
    仍可读、不报错、永不触发 _base 的重开重试——不主动比对就恒读旧代直到
    重启。进 chunk 前比对指纹,变化即 load_db 跟随 + 段表全源对账(r2 修,
    review-2192-r1 ②,两步不许拆——拆开则指纹锚已更新,对账失败后不会
    再补)(load_db 幂等,
    open_env_read 按路径缓存,仅真换代源开新 env;主进程 inline 路径另有
    LRU 指纹键护着,单查/批查从此同代)。#1197 修批起键行片
    (_stream._lookup_key_chunk)开头同样调用,键行批查不再停在旧代。"""
    from ipdb import _registry
    from ipdb import _segtable
    from ipdb import _keytable
    global _POOL_EPOCH_FP
    fp = _epoch_fingerprint()
    if fp != _POOL_EPOCH_FP:
        _registry.load_db()
        # r2 修(review-2192-r1 ②):worker spawn 不跑 UpdateManager,
        # 终态钩子不触发,load_db 也不碰段表视图/stale 集——换代后重建过
        # 的源若只走 worker 路径就永远不入集,跳过名单会漏问新覆盖。同一
        # 分支内做一次全源对账,再更新指纹锚(失败则下次变化重试)。
        if _segtable.segtable_enabled():
            _segtable.reconcile_all_sources()
        # #2221 T28:键表同一分支一并对账(两步不许拆,注释同上);
        # reconcile_all_sources 内部异常只日志,不拖累调用方。
        if _keytable.keytable_enabled():
            _keytable.reconcile_all_sources()
        _POOL_EPOCH_FP = fp


def _work_chunk(ips: list[str],
                allowed: frozenset[str] | None = None) -> list[dict]:
    """Worker: lookup + to_dict for a chunk of IPs (deduped). Returns plain dicts."""
    return _dedup_lookup(ips, allowed)


# ── Module-level pool handle (managed by lifespan) ──
_POOL: ProcessPoolExecutor | None = None
_IN_POOL_WORKER = False
_POOL_EPOCH_FP: tuple | None = None  # 池 worker 已装载的 epoch 指纹(None=未锚定)


def set_pool(pool: ProcessPoolExecutor | None) -> None:
    global _POOL
    _POOL = pool


def get_pool() -> ProcessPoolExecutor | None:
    return _POOL


# ── #1197:键行批专用池(2 核机共享池 M=1 建不出来时的兜底)──
# 背景:演示站 2 核,_split_budget 在 P<3 时 M=1,build_pools 在共享池
# M=1 时不建池 → 键行批只能留在主进程线程,批期间拖慢同进程单查(#995 实测
# 5–8 倍)。本池 max_workers=1,只给键行批用;IP 行批行为不变。
_KEY_POOL: ProcessPoolExecutor | None = None

KEY_ROWS_INLINE_ENV = "IP_RADAR_KEY_ROWS_INLINE"


def key_rows_inline(env: dict) -> bool:
    """退路开关:恰好等于 "1" 才算开(判法照 IP_RADAR_DISK_CACHE_TIER,
    _disk_tier.py 同口径)。开 = 键行批留在主进程线程,且不建键行池。"""
    return env.get(KEY_ROWS_INLINE_ENV) == "1"


def set_key_pool(pool: ProcessPoolExecutor | None) -> None:
    global _KEY_POOL
    _KEY_POOL = pool


def get_key_pool() -> ProcessPoolExecutor | None:
    return _KEY_POOL


def maybe_key_pool(cpu: int, ram_avail_mb: int,
                   env: dict) -> tuple[ProcessPoolExecutor | None, str]:
    """按主机形态决定要不要建键行池,返回 (pool 或 None, 原因串)。
    build_pools 负责调用它 + set_key_pool + 打日志。建池出错只告警,
    返回 (None, ...)——服务照常,键行批退回线程(startup._startup_warm 建池同款)。"""
    if key_rows_inline(env):
        return None, f"{KEY_ROWS_INLINE_ENV}=1"
    if cpu < 2:
        return None, "single cpu, key rows stay inline"
    if ram_avail_mb - RESERVE_MB < PER_PROC_MB:
        return None, "not enough memory, key rows stay inline"
    try:
        import multiprocessing
        ctx = multiprocessing.get_context("spawn")
        pool = ProcessPoolExecutor(max_workers=1, initializer=_init_worker,
                                   mp_context=ctx)
        return pool, f"key pool on {cpu}-core host (shared pool M=1)"
    except Exception as e:
        _log.warning("key rows pool init failed: %s; inline mode", e)
        return None, "init failed"


# ── #1797 T4a-1:建池提成函数 + 运行期换池 ──
# 原 main.py lifespan 启动段的布局计算与建池逻辑原样搬进 build_pools
# (lifespan 只调它 + set_pool/set_key_pool + set_active_layout)。
class PoolSet(NamedTuple):
    """一次建池的全部产物:两个执行器 + 布局数字。"""

    pool: ProcessPoolExecutor | None
    key_pool: ProcessPoolExecutor | None
    key_reason: str
    n: int
    m: int
    layout_source: str


def build_pools(cpu: int, ram_avail_mb: int, env: dict) -> PoolSet:
    """按主机形态建共享池(M>1,失败退 None)与键行池(共享池没有时
    maybe_key_pool)。lifespan 启动与 recycle_pools 共用同一入口:#1797
    设计要点——worker 是 spawn 的,新池启动时自己把注册表建全,换池即
    让子进程看到新源,无需新逻辑。"""
    n, m = resolve_layout(cpu, ram_avail_mb, env)
    source = ("env" if (env.get("IPRADAR_WORKERS") or env.get("IPRADAR_BATCH_POOL")
                        or env.get("IPRADAR_TOTAL_PROCS")) else "auto")
    pool = None
    if m > 1:
        try:
            import multiprocessing
            ctx = multiprocessing.get_context("spawn")
            pool = ProcessPoolExecutor(max_workers=m,
                                       initializer=_init_worker,
                                       mp_context=ctx)
        except Exception as e:  # spawn failure -> inline mode, server still serves
            _log.warning("batch pool init failed: %s; inline mode", e)
            pool = None
    if pool is not None:
        key_pool, key_reason = None, "shared pool in use"
    else:
        key_pool, key_reason = maybe_key_pool(cpu, ram_avail_mb, env)
    return PoolSet(pool=pool, key_pool=key_pool, key_reason=key_reason,
                   n=n, m=m, layout_source=source)


def _pools_mode(pool, key_pool) -> str:
    if pool is not None and key_pool is not None:
        return "both"
    if pool is not None:
        return "shared"
    if key_pool is not None:
        return "key"
    return "none"


def recycle_pools() -> dict:
    """#1797 T4a-1 换池:先建新池,成功才换指针,再对旧池
    shutdown(wait=False)。旧池上已提交的分片照常算完;关池后再往它
    提交会抛 RuntimeError(is_shutdown_error 钉),_stream 走崩池退路。
    build_pools 抛任何异常都不换指针、不关旧池,返回 rebuilt=False 带
    原因(与启动建池失败退回主进程同一条退路)。两个池都没有时返回
    mode="none"。布局字典住本模块(_ACTIVE_LAYOUT),
    routers/sources.py 经 set_active_layout 更新。第 4 张的接口调本函数,返回形状勿改。"""
    old_pool = get_pool()
    old_key_pool = get_key_pool()
    if old_pool is None and old_key_pool is None:
        return {"attempted": False, "rebuilt": False, "mode": "none",
                "reason": "no pools to recycle",
                "n": None, "m": None, "layout_source": None}
    cpu, ram = detect_host()
    try:
        fresh = build_pools(cpu, ram, os.environ)
    except Exception as e:
        return {"attempted": True, "rebuilt": False,
                "mode": _pools_mode(old_pool, old_key_pool),
                "reason": str(e),
                "n": None, "m": None, "layout_source": None}
    set_pool(fresh.pool)
    set_key_pool(fresh.key_pool)
    if old_pool is not None:
        old_pool.shutdown(wait=False)
    if old_key_pool is not None:
        old_key_pool.shutdown(wait=False)
    return {"attempted": True, "rebuilt": True,
            "mode": _pools_mode(fresh.pool, fresh.key_pool),
            "reason": None,
            "n": fresh.n, "m": fresh.m, "layout_source": fresh.layout_source}


def is_shutdown_error(exc: BaseException) -> bool:
    """concurrent.futures 的 Executor.submit 在 shutdown 后抛
    RuntimeError("cannot schedule new futures after shutdown")——按这句
    原话钉匹配(测试 25 用真 ThreadPoolExecutor 的真异常;标准库改话
    该测试先红),不手抄字符串构造异常。"""
    return isinstance(exc, RuntimeError) and "after shutdown" in str(exc)


# 进程池布局状态(#1797 T4a-1;原住 backend/main.py,#2111 收进本模块:
# 库层不许 import 应用层,应用层(main lifespan)与路由层(routers/sources)
# 都经 set_active_layout 原地更新同一个字典)。从创建到终局只原地 .update,
# 不重新赋值——别的持引用方读到的始终是同一个字典。
_ACTIVE_LAYOUT: dict = {"n_workers": 1, "m_pool": 1, "source": "auto"}


def get_active_layout() -> dict:
    return dict(_ACTIVE_LAYOUT)


def set_active_layout(*, n_workers: int, m_pool: int, source: str) -> None:
    _ACTIVE_LAYOUT.update(n_workers=n_workers, m_pool=m_pool, source=source)


# fan_out_lookup 已删(grill Q7 裁决 2026-10-11:零生产调用 + 签名丢 allowed
# 的 I2 per-key scope 陷阱)。池入口必须带 allowed —— 现行示范 = main.py
# 直调 _work_chunk(ips, allowed)(inline: asyncio.to_thread;pooled:
# loop.run_in_executor)。


def _cli(argv: list[str]) -> None:
    """CLI entry for start scripts: `python -m ipdb._batch_pool n-workers`."""
    cpu, ram = detect_host()
    N, M = resolve_layout(cpu, ram, os.environ)
    if argv and argv[0] == "n-workers":
        print(N)
    elif argv and argv[0] == "m-pool":
        print(M)
    else:
        print(f"n_workers={N} m_pool={M}")


if __name__ == "__main__":
    import sys
    _cli(sys.argv[1:])
