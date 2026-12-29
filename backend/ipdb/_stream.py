"""流式 NDJSON 协议面(#533 自 main.py 迁入,#495 定形状)。

协议面:start{total} → row{idx,result} × N → progress{done,total}
→ done{invalid_lines, ipv6_unsupported[, recognized][, csv_truncated_lines][, error, code]}
(recognized = 非 IP 键行数,#678 契约 §2;csv_truncated_lines = CSV 上传
首列之外被忽略的行数,#991;纯 IP 批恒不带这两键)。前端对侧声明是
frontend/src/api.ts 的 `type StreamEvent`;两边键集由机读契约对拍
(backend/tests/core/test_stream_contract.py),改形状先改这里再改前端。
已知例外:start 无构造函数(全仓单点发射,_stream_lookup 入口一处,
仍手写字面量);出错变体的两个实参(error=str(e) or type(e).__name__、
code=ErrorCode.internal.value)在 4 个调用点各写一遍,实参值写错键集
守卫抓不到。
"""
import asyncio
import itertools
import logging
import os
from concurrent.futures.process import BrokenProcessPool

import orjson

from ipdb import _batch_pool
from ipdb import _registry
from ipdb._errors import ErrorCode


def _row_event(idx, result):
    return {"type": "row", "idx": idx, "result": result}


def _progress_event(done, total):
    return {"type": "progress", "done": done, "total": total}


def _exp_key_type_disabled(expansion):
    # #1371: LazyExpansion 用 __slots__ 声明了 key_type_disabled,真对象必有
    # 该属性,直读即可;不加 getattr 缺省兜底(任务书 §3 禁死兜底分支)。
    return expansion.key_type_disabled or None


def _done_event(invalid_lines, ipv6_unsupported, *, recognized=None,
                error=None, code=None, csv_truncated_lines=None,
                key_type_disabled=None):
    """done 终态事件:无错只带三个基础键;出错追 error(裸字符串)与
    code(语义码),两者必须同给或同不给。键插入顺序与旧手写字面量
    一致,orjson 输出字节不变。recognized 不为 None 时插在
    ipv6_unsupported 之后、error/code 之前(#678 契约 §2;纯 IP 批次
    恒 None,字节不变)。csv_truncated_lines(#991)同模式:仅 CSV
    上传且有余列被忽略的行时非 None,插在 recognized 之后。
    key_type_disabled(#1371,decisions.md D8)同模式:仅批量里有被按
    类型总开关关掉的键行时非 None,插在 csv_truncated_lines 之后、
    error/code 之前;纯 IP 批恒 None,字节不变。"""
    if (error is None) != (code is None):
        raise ValueError("done 事件:error 与 code 必须同时给或同时不给")
    evt = {"type": "done", "invalid_lines": invalid_lines,
           "ipv6_unsupported": ipv6_unsupported}
    if recognized is not None:
        evt["recognized"] = recognized
    if csv_truncated_lines is not None:
        evt["csv_truncated_lines"] = csv_truncated_lines
    if key_type_disabled is not None:
        evt["key_type_disabled"] = key_type_disabled
    if error is not None:
        evt["error"] = error
        evt["code"] = code
    return evt


# 心跳间隔(秒):前端 api.ts 的 streamFetchTimeout 空闲守卫 120 秒(每收到
# 一个事件重置),Cloudflare 到源站的响应空闲上限 100 秒(超时报 524)——
# 冷态下一片算得比 120 秒久时,流上长时间无字节,批量查询被前端掐成 0 行
# (事实包 facts-frontend-trace.md「失败格与守卫触发」节有 2 格冷态
# 域名/哈希批量 125 s、122 s 0 行)。三处等计算的 await 各自每过该间隔
# 发一条 done 不变的 progress 心跳。出处:前端设计稿 design-frontend-stream.md ⑤ R1(所有者裁 (a))。
STREAM_HEARTBEAT_SECONDS = 20.0


async def _wait_step_with_heartbeat(fut):
    """心跳等待步:等 fut 至多一个 STREAM_HEARTBEAT_SECONDS;到期未完
    返回 False(调用方发一条 done 不变的 progress 心跳后继续等),完成
    返回 True(调用方拿 fut.result(),异常照常抛出,现有 try/except 原样
    接住)。为什么不在 helper 里攒心跳、结果到了再一起发:心跳必须在
    等待期间逐条到流上才重置前端 120 秒空闲守卫(判据 1:流上每间隔
    出一条),结果到齐时补发只是终点的一串、空闲间隔原封不动;而调用方
    都是异步生成器,yield 交不进 helper 的 await,所以把等待拆成步、
    心跳由调用方在自己的 yield 点发。片在间隔内算完时调用方一次都不
    进循环体,流上一个字节不多发(逐字节一致门)。生成器被取消/关闭时
    由调用方的 finally 取消未完成的 future(fut.cancel()),不留悬空任务。"""
    done, _pending = await asyncio.wait(
        {fut}, timeout=STREAM_HEARTBEAT_SECONDS)
    return bool(done)


def _log_internal(where: str, route: str | None) -> None:
    """internal done-error 发射点的结构化一行(#1187):ops 健康轮靠
    docker logs grep 'code":"internal' 计流内 internal 事件数,行内只放
    字段;traceback 由各发射点原有的 logging.exception 行承载,这里不
    重复。route = 打到本流的 HTTP 路由(query / upload),由
    backend/routers/stream.py 的调用点传入;where = 本仓内发射点短名,区分五条退路。"""
    logging.getLogger(__name__).error(
        'stream internal event: {"code":"internal", "route": "%s", "where": "%s"}',
        route, where)


def _lookup_key_chunk(keys, allowed):
    """键行片查询体:查一片键(至多 INLINE_THRESHOLD 个),
    产出 [(idx, ObservableResult)]。#1197 起片既可能在主进程线程跑,
    也可能在键行池的子进程跑(子进程 _init_worker 自己 load_db,键库
    同样可见);池子崩了由 _finish_key_rows 退回线程重查当前片。
    key_type / raw 由本层填(Registry.lookup_key 恒
    None,契约 §2 由调用方填)。
    #996:片内按规范键(key.value)去重(一片至多 INLINE_THRESHOLD=200
    键)——同键多行只查一次,结果按输入行展开(照
    _batch_pool._dedup_lookup 的 seen dict 模式);
    allowed 本函数签名即单批单值,不进去重键。每行浅拷贝结果再填
    key_type / raw(同键不同行的 type/raw 可不同),row 按输入 idx
    发,行数与顺序不变——对外 NDJSON 字节流不受影响(对照测试
    test_dedup_batch_rows_byte_identical_to_single_row_queries)。"""
    seen = {}
    out = []
    # #1197 修批(终审 P1 2026-12-16):键行片在子进程跑时,mmap 挂着已
    # 删除的旧库不报错,源重建后必须比对纪元指纹跟随重载(IP 行
    # _work_chunk 同一护法),否则键行批查恒旧代直到重启。
    _batch_pool._ensure_fresh_registry()
    for idx, key in keys:
        if key.value not in seen:
            # #1371:enforce_key_types=False——池 worker 的注册表是 fork 时
            # 旧快照,load_db 也不重读状态文件,拦截面在父进程
            # LazyExpansion,这里不重复判(开关状态以父进程为唯一真源)。
            seen[key.value] = _registry.lookup_key(
                key.value, allowed_sources=allowed,
                enforce_key_types=False)
        d = dict(seen[key.value])
        d["key_type"] = key.type
        d["raw"] = key.raw
        out.append((idx, d))
    return out


async def _finish_key_rows(expansion, allowed, chunk_size=None,
                           csv_truncated_lines=None, executor=None,
                           route: str | None = None, *, chunk_fn=None,
                           done_start=0):
    """键行收尾 helper(#983 任务书 §2;#983 修批 P1-2/P2-3/P2-4 重写):
    键行按片查——每片 chunk_size 个(缺省 INLINE_THRESHOLD;公开缝,
    测试可调片大小,不碰私名),一片经 loop.run_in_executor 算完就发
    这一片的 row 事件再查下一片(P2-3:不再整批攒结果——大键批内存
    有片上界,流上不再长时间无字节)。executor(#1197):提交片的执行器,
    None = 缺省线程池(行为与 #1197 之前逐字相同);进程池时单片出任何
    异常(不止 BrokenProcessPool——修批 P2-2:结果在子进程打包失败等
    非 BPP 异常同样退线程)都先退线程重查:本请求余下片改走线程、当前
    片用线程重查一次(行要等整片返回才发,重查不重发不漏发);重查再
    失败落回下方 done-error(线程路自己的错 executor is None 不重查)。
    不做全局清池——坏池后续提交会立刻再抛异常,被同一处
    接住(比 IP 行批的退路更宽——`_stream_lookup` 里 IP 行批那一处
    现在崩池与关池异常都走退路;复核 P2-4)。每片的 await 包
    try/except——出错照现有出错收尾发一条带 recognized/error/code 的
    done 后 return,不再查剩余片(P1-2:流必有终态事件,不静默截断;
    P2-4:出错后不再占线程把剩余键查完)。全部片发完 → progress{total,
    total}(IP 路径进度计数不动,这里补齐到满格)→ done(recognized)。
    done_start(OCR-2206-1):混合批里 IP 路已发 done = total − recognized,
    键行阶段的心跳与逐片进度以该数为基数续数,前端进度单调不回跳;
    纯键批 total − recognized = 0,缺省 0 字节不变。三处正常收尾共用。
    csv_truncated_lines(#991)按原样透传给 done 事件:
    CSV 上传首列之外被忽略的行数,仅 CSV 上传且有余列被忽略的行时非 None,
    纯键批恒 None。"""
    if chunk_size is None:
        chunk_size = _batch_pool.INLINE_THRESHOLD
    # chunk_fn:测试缝(心跳测试注入慢片,不 patch 私名;#557 patch 基线
    # 只许降),缺省 None = 生产用 _lookup_key_chunk,行为不变。
    if chunk_fn is None:
        chunk_fn = _lookup_key_chunk
    loop = asyncio.get_running_loop()
    it = expansion.iter_keys()
    emitted_rows = 0   # 本阶段已发行数(日志口径);进度 = done_start + 之
    while True:
        batch = list(itertools.islice(it, chunk_size))
        if not batch:
            break
        try:
            try:
                fut = asyncio.ensure_future(loop.run_in_executor(
                    executor, chunk_fn, batch, allowed))
                try:
                    while not await _wait_step_with_heartbeat(fut):
                        # 心跳:done 不变(emitted_rows 未涨)
                        yield orjson.dumps(_progress_event(
                            done_start + emitted_rows,
                            expansion.total)) + b"\n"
                    rows = fut.result()
                finally:
                    if not fut.done():
                        fut.cancel()
            except Exception as pool_exc:
                # P2-2(#1197 修批):进程池路出的任何异常(不止 BPP)都
                # 先退线程重查当前片;线程路自己的错(executor is None)
                # 不重查,落下方 done-error。
                if executor is None:
                    raise
                # 复核 P2-1(#1197):warning 带上异常类型与消息,崩池
                # (BrokenProcessPool)与非崩池异常在日志里分得开;exc 文本
                # 是单条异常的消息,不是大片数据。
                logging.getLogger(__name__).warning(
                    "key rows pool broke mid-batch "
                    "(%s: %s; chunk %d rows, %d rows already emitted); "
                    "re-querying inline",
                    type(pool_exc).__name__, pool_exc,
                    len(batch), emitted_rows)
                executor = None   # 本请求余下片不再送坏池
                fut = asyncio.ensure_future(loop.run_in_executor(
                    None, chunk_fn, batch, allowed))
                try:
                    while not await _wait_step_with_heartbeat(fut):
                        yield orjson.dumps(_progress_event(
                            done_start + emitted_rows,
                            expansion.total)) + b"\n"
                    rows = fut.result()
                finally:
                    if not fut.done():
                        fut.cancel()
        except Exception as e:            # done-error 不静默 (spec §4)
            logging.getLogger(__name__).exception("key rows lookup error")
            _log_internal("key-rows", route)
            yield (orjson.dumps(_done_event(
                expansion.invalid, expansion.ipv6,
                recognized=expansion.recognized or None,
                key_type_disabled=_exp_key_type_disabled(expansion),
                error=str(e) or type(e).__name__,
                code=ErrorCode.internal.value)) + b"\n")
            return
        for idx, d in rows:
            yield orjson.dumps(_row_event(idx, d)) + b"\n"
        emitted_rows += len(rows)
    if expansion.recognized:
        yield (orjson.dumps(_progress_event(expansion.total, expansion.total))
               + b"\n")
    yield (orjson.dumps(_done_event(expansion.invalid, expansion.ipv6,
                                    recognized=expansion.recognized,
                                    csv_truncated_lines=csv_truncated_lines,
                                    key_type_disabled=_exp_key_type_disabled(expansion)))
           + b"\n")


async def _emit_chunks(src, total, done_start=0, allowed=None, *,
                       work_chunk=None):
    """src: 产出 (idx, ip) 的可迭代对象; 低层流式吐行 helper。

    islice 按 CHUNK 分片(不整体物化), 逐片 asyncio.to_thread 计算,
    片完成即吐 row + progress。整批一个 try —— 异常向上抛, 由调用方终止。
    allowed: per-key 源集合, 贯穿到 lookup(Task 5, 审计 I2)。
    work_chunk:测试缝(#557 patch 基线只许降),缺省 None = 生产用
    _batch_pool._work_chunk,行为不变。"""
    if work_chunk is None:
        work_chunk = _batch_pool._work_chunk
    it = iter(src)
    done = done_start
    while True:
        batch = list(itertools.islice(it, _batch_pool.CHUNK))
        if not batch:
            break
        ips = [ip for _, ip in batch]
        fut = asyncio.ensure_future(
            asyncio.to_thread(work_chunk, ips, allowed))
        try:
            while not await _wait_step_with_heartbeat(fut):
                # 心跳:done 与前一条 progress 相同
                yield orjson.dumps(_progress_event(min(done, total), total)) + b"\n"
            dicts = fut.result()
        finally:
            if not fut.done():
                fut.cancel()
        # 修批 P1-1:每个 IP 项用自己的输入行号——混合批里键行占号不
        # 产出,「片首行号 + 序号」会让键行后面的 IP 行错号(与键行重复,
        # 前端按 idx 放格子互相覆盖)。纯 IP 批行号连续,输出字节不变。
        for (idx, _ip), d in zip(batch, dicts):
            yield orjson.dumps(_row_event(idx, d)) + b"\n"
        done += len(dicts)
        yield orjson.dumps(_progress_event(min(done, total), total)) + b"\n"
        await asyncio.sleep(0)


async def _stream_lookup(expansion, allowed: frozenset[str] | None = None,
                         csv_truncated_lines: int | None = None,
                         route: str | None = None, *, work_chunk=None,
                         key_chunk_fn=None):
    """Stream lookup results row-by-row as NDJSON (protocol v2).

    allowed: per-key 源集合, 贯穿全部回退路径(Task 5, 审计 I2)。
    csv_truncated_lines: CSV 上传首列之外被忽略的行数(#991),经 done
    事件透出;仅 CSV 上传且有余列被忽略的行时非 None,纯 IP 批恒 None。

    Emits: start{total} → row{idx,result} × N → progress{done,total} → done{...}.
    Rows are emitted in chunk-completion order (not input order); each row
    carries its input ``idx`` so the frontend can re-sort. The expansion is
    lazy — IPs are never fully materialized; peak backend memory is input-side
    ≈30MB (all row numbers + IP strings for the 500k-address cap) plus the
    in-flight results of at most STREAM_WINDOW chunks (#1302 在途窗口:发完
    一片才补交下一片,慢客户端不再让算完的结果无界堆在父进程)。
    """
    total = expansion.total
    # work_chunk:测试缝(#557 patch 基线只许降),只用于池路的
    # run_in_executor;inline 退路仍走 _emit_chunks 自己的缝(调用时
    # 才取 _batch_pool._work_chunk,旧测试 patch bp._work_chunk 照旧生效)。
    if work_chunk is None:
        work_chunk = _batch_pool._work_chunk
    # key_chunk_fn:测试缝(同 work_chunk,#557 patch 基线只许降),透传给
    # _finish_key_rows 的 chunk_fn;缺省 None = 生产用 _lookup_key_chunk。
    yield orjson.dumps({"type": "start", "total": total}) + b"\n"

    if total == 0:
        yield orjson.dumps(
            _done_event(expansion.invalid, expansion.ipv6,
                        csv_truncated_lines=csv_truncated_lines,
                        key_type_disabled=_exp_key_type_disabled(expansion))) + b"\n"
        return

    pool = _batch_pool.get_pool()
    chunk_size = _batch_pool.CHUNK
    # #1197:键行批用哪个执行器——总行数 ≤200 → None(缺省线程池);
    # 开关 IP_RADAR_KEY_ROWS_INLINE=1 → None(整体退回线程,含 3 核以上
    # 机器共用的池子);否则有 IP 行批的池子共用之,没有就用键行专用池
    # (get_key_pool,2 核机的 1 worker 池)。节拍照旧:一片算完发完再
    # 提交下一片(客户端断开最多浪费在飞的一片)。
    key_executor = None
    if (total > _batch_pool.INLINE_THRESHOLD
            and not _batch_pool.key_rows_inline(os.environ)):
        key_executor = pool if pool is not None else _batch_pool.get_key_pool()

    # Inline path: small batches or no pool — stream chunk-by-chunk.
    if total <= _batch_pool.INLINE_THRESHOLD or pool is None:
        yield (orjson.dumps(_progress_event(0, total)) + b"\n")
        try:
            async for evt in _emit_chunks(expansion, total, allowed=allowed):
                yield evt
        except Exception as e:            # done-error 不静默 (spec §4)
            logging.getLogger(__name__).exception("inline stream error")
            _log_internal("inline", route)
            yield (orjson.dumps(_done_event(
                expansion.invalid, expansion.ipv6,
                recognized=expansion.recognized or None,
                key_type_disabled=_exp_key_type_disabled(expansion),
                error=str(e) or type(e).__name__,
                code=ErrorCode.internal.value)) + b"\n")
            return
        if expansion.recognized:
            async for evt in _finish_key_rows(
                    expansion, allowed,
                    csv_truncated_lines=csv_truncated_lines,
                    executor=key_executor, route=route,
                    chunk_fn=key_chunk_fn,
                    done_start=expansion.total - expansion.recognized):
                yield evt
            return
        yield (orjson.dumps(
            _done_event(expansion.invalid, expansion.ipv6,
                        csv_truncated_lines=csv_truncated_lines,
                        key_type_disabled=_exp_key_type_disabled(expansion))) + b"\n")
        return

    # Pooled path: chunk the lazy generator with an in-flight window of at
    # most STREAM_WINDOW chunks (#1302);emit rows as they finish. Formerly
    # ALL chunks were submitted up-front, so a slow client let every finished
    # result pile up in this process without bound (measured ≈7.7 KB/row of
    # dict residency; 500k addresses ⇒ gigabytes).
    yield (orjson.dumps(_progress_event(0, total)) + b"\n")
    loop = asyncio.get_running_loop()
    it = iter(expansion)
    fut_to_chunk: dict = {}  # {future: (idxs, ips)} — 修批 P1-1:存各自行号;
    # #1302 起 = 在飞窗口本体,一片的行发完才出窗(dict 里剩下的全是没发完的片)
    pool_broken = False
    done_count = 0
    cur_batch: list | None = None   # 正在提交、尚未入窗的片(#1302:崩在
    # submit 上时这片已从迭代器取出,退路必须把它的行也补查,不能丢)
    try:
        # (#1797 T4a-1)换池后旧池 shutdown 再提交抛 RuntimeError
        # (is_shutdown_error 钉 concurrent.futures 原话)——与崩池同走
        # 这一条退路。内层 try 只接 BPP 与关池异常;其余 RuntimeError
        # 从内层 except re-raise,由外层 except Exception 接成
        # done-error(与改动前同一语义;嵌套一层 re-raise 才能被外层接住)。
        try:
            exhausted = False
            while fut_to_chunk or not exhausted:
                # 在途窗口:在飞片数不足 K 且迭代器还有余量才补交。提交期与
                # 等待期合并成一个循环——发完任意一片(row 事件已 yield)后
                # 才从迭代器补下一片,K ≥ 池 worker 数即打满吞吐。
                while len(fut_to_chunk) < _batch_pool.STREAM_WINDOW and not exhausted:
                    batch = list(itertools.islice(it, chunk_size))
                    if not batch:
                        exhausted = True
                        break
                    cur_batch = batch
                    idxs = [idx for idx, _ in batch]
                    ips = [ip for _, ip in batch]
                    fut = loop.run_in_executor(pool, work_chunk, ips, allowed)
                    cur_batch = None
                    fut_to_chunk[fut] = (idxs, ips)
                if not fut_to_chunk:
                    break
                wait_fut = asyncio.ensure_future(asyncio.wait(
                    set(fut_to_chunk),
                    return_when=asyncio.FIRST_COMPLETED))
                try:
                    while not await _wait_step_with_heartbeat(wait_fut):
                        # 心跳:done 与前一条 progress 相同
                        yield orjson.dumps(_progress_event(
                            min(done_count, total), total)) + b"\n"
                    finished, _pending = wait_fut.result()
                finally:
                    if not wait_fut.done():
                        wait_fut.cancel()
                for fut in finished:
                    idxs, _ = fut_to_chunk[fut]
                    dicts = fut.result()
                    for idx, d in zip(idxs, dicts):
                        yield orjson.dumps(_row_event(idx, d)) + b"\n"
                    del fut_to_chunk[fut]   # 行发完出窗,输入侧引用随释
                    done_count += len(dicts)
                    yield orjson.dumps(
                            _progress_event(min(done_count, total), total)) + b"\n"
                await asyncio.sleep(0)
        except BrokenProcessPool:
            pool_broken = True
            logging.getLogger(__name__).warning(
                "stream batch pool broke; re-querying un-emitted chunks inline")
        except RuntimeError as pool_exc:
            # BrokenProcessPool 是 BrokenExecutor(RuntimeError) 子类,
            # 已被上一条接走;这里只剩关池异常(走崩池退路)与非崩池
            # RuntimeError(re-raise 给外层 done-error,原语义)。
            if not _batch_pool.is_shutdown_error(pool_exc):
                raise
            pool_broken = True
            logging.getLogger(__name__).warning(
                "stream batch pool broke (%s); re-querying un-emitted chunks inline",
                type(pool_exc).__name__)
        if pool_broken:
            # (#1302)提交/等待两期崩池统一成一条退路:fut_to_chunk 里此刻
            # 全是没发完的片(行发完的已出窗),加上迭代器里还没提交的尾部,拼成流
            # 走 inline 补查。done_start = 已吐计数 = done_count(残局续发,
            # 进度不回跳;旧提交期退路的「进度归零从头重流」随之消失——
            # 所有者裁 2026-12-18 接受)。LazyExpansion.__iter__ 每次返回新
            # 生成器,重 iter(expansion) 会从 idx 0 重查、重复已发行,所以
            # 未提交尾部必须沿同一个 it 继续 islice。
            def _un_emitted():
                if cur_batch is not None:
                    yield from cur_batch
                for idxs, ips in fut_to_chunk.values():
                    for idx, ip in zip(idxs, ips):
                        yield (idx, ip)
                while True:
                    batch = list(itertools.islice(it, chunk_size))
                    if not batch:
                        return
                    yield from batch
            try:
                async for evt in _emit_chunks(
                        _un_emitted(), total, done_start=done_count,
                        allowed=allowed):
                    yield evt
            except Exception as e:
                logging.getLogger(__name__).exception(
                    "pool-fallback stream error")
                _log_internal("pool-fallback", route)
                yield (orjson.dumps(_done_event(
                    expansion.invalid, expansion.ipv6,
                    recognized=expansion.recognized or None,
                    key_type_disabled=_exp_key_type_disabled(expansion),
                    error=str(e) or type(e).__name__,
                    code=ErrorCode.internal.value)) + b"\n")
                return
    except Exception as e:            # 非 BPP 异常: done-error 终态, 不静默截断
        logging.getLogger(__name__).exception("stream lookup error")
        _log_internal("pooled", route)
        yield (orjson.dumps(_done_event(
            expansion.invalid, expansion.ipv6,
            recognized=expansion.recognized or None,
            key_type_disabled=_exp_key_type_disabled(expansion),
            error=str(e) or type(e).__name__,
            code=ErrorCode.internal.value)) + b"\n")
        return

    if expansion.recognized:
        # #1197:IP 行已在池里算完,键行收尾共用 key_executor——开关关、
        # 批够大时就是同一个池子;开关 IP_RADAR_KEY_ROWS_INLINE=1 时是
        # None(键行整体退回线程,承诺的退路)。#1302 起崩过池
        # (pool_broken)统一不传——池已坏,键行不再往里送(旧提交期退路
        # 口径;等待期旧口径是照传、单片异常由 _finish_key_rows 自己的
        # 线程退路接住,BPP 后池必坏,不传是更准的同一语义)。
        async for evt in _finish_key_rows(
                expansion, allowed,
                csv_truncated_lines=csv_truncated_lines,
                executor=None if pool_broken else key_executor,
                route=route, chunk_fn=key_chunk_fn,
                done_start=expansion.total - expansion.recognized):
            yield evt
        return
    yield orjson.dumps(
        _done_event(expansion.invalid, expansion.ipv6,
                        csv_truncated_lines=csv_truncated_lines,
                        key_type_disabled=_exp_key_type_disabled(expansion))) + b"\n"
