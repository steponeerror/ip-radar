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


def _done_event(invalid_lines, ipv6_unsupported, *, recognized=None,
                error=None, code=None, csv_truncated_lines=None):
    """done 终态事件:无错只带三个基础键;出错追 error(裸字符串)与
    code(语义码),两者必须同给或同不给。键插入顺序与旧手写字面量
    一致,orjson 输出字节不变。recognized 不为 None 时插在
    ipv6_unsupported 之后、error/code 之前(#678 契约 §2;纯 IP 批次
    恒 None,字节不变)。csv_truncated_lines(#991)同模式:仅 CSV
    上传且有余列被忽略的行时非 None,插在 recognized 之后。"""
    if (error is None) != (code is None):
        raise ValueError("done 事件:error 与 code 必须同时给或同时不给")
    evt = {"type": "done", "invalid_lines": invalid_lines,
           "ipv6_unsupported": ipv6_unsupported}
    if recognized is not None:
        evt["recognized"] = recognized
    if csv_truncated_lines is not None:
        evt["csv_truncated_lines"] = csv_truncated_lines
    if error is not None:
        evt["error"] = error
        evt["code"] = code
    return evt


def _log_internal(where: str, route: str | None) -> None:
    """internal done-error 发射点的结构化一行(#1187):ops 健康轮靠
    docker logs grep 'code":"internal' 计流内 internal 事件数,行内只放
    字段;traceback 由各发射点原有的 logging.exception 行承载,这里不
    重复。route = 打到本流的 HTTP 路由(query / upload),由 main.py
    调用点传入;where = 本仓内发射点短名,区分五条退路。"""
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
            seen[key.value] = _registry.lookup_key(
                key.value, allowed_sources=allowed)
        d = dict(seen[key.value])
        d["key_type"] = key.type
        d["raw"] = key.raw
        out.append((idx, d))
    return out


async def _finish_key_rows(expansion, allowed, chunk_size=None,
                           csv_truncated_lines=None, executor=None,
                           route: str | None = None):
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
    接住(比 IP 行批的退路更宽——`_stream_lookup` 里 IP 行批那两处
    `except BrokenProcessPool` 只接崩池;复核 P2-4)。每片的 await 包
    try/except——出错照现有出错收尾发一条带 recognized/error/code 的
    done 后 return,不再查剩余片(P1-2:流必有终态事件,不静默截断;
    P2-4:出错后不再占线程把剩余键查完)。全部片发完 → progress{total,
    total}(IP 路径进度计数不动,这里补齐到满格)→ done(recognized)。
    三处正常收尾共用。csv_truncated_lines(#991)按原样透传给 done 事件:
    CSV 上传首列之外被忽略的行数,仅 CSV 上传且有余列被忽略的行时非 None,
    纯键批恒 None。"""
    if chunk_size is None:
        chunk_size = _batch_pool.INLINE_THRESHOLD
    loop = asyncio.get_running_loop()
    it = expansion.iter_keys()
    emitted_rows = 0
    while True:
        batch = list(itertools.islice(it, chunk_size))
        if not batch:
            break
        try:
            try:
                rows = await loop.run_in_executor(
                    executor, _lookup_key_chunk, batch, allowed)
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
                rows = await loop.run_in_executor(
                    None, _lookup_key_chunk, batch, allowed)
        except Exception as e:            # done-error 不静默 (spec §4)
            logging.getLogger(__name__).exception("key rows lookup error")
            _log_internal("key-rows", route)
            yield (orjson.dumps(_done_event(
                expansion.invalid, expansion.ipv6,
                recognized=expansion.recognized or None,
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
                                    csv_truncated_lines=csv_truncated_lines))
           + b"\n")


async def _emit_chunks(src, total, done_start=0, allowed=None):
    """src: 产出 (idx, ip) 的可迭代对象; 低层流式吐行 helper。

    islice 按 CHUNK 分片(不整体物化), 逐片 asyncio.to_thread 计算,
    片完成即吐 row + progress。整批一个 try —— 异常向上抛, 由调用方终止。
    allowed: per-key 源集合, 贯穿到 lookup(Task 5, 审计 I2)。"""
    it = iter(src)
    done = done_start
    while True:
        batch = list(itertools.islice(it, _batch_pool.CHUNK))
        if not batch:
            break
        ips = [ip for _, ip in batch]
        dicts = await asyncio.to_thread(_batch_pool._work_chunk, ips, allowed)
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
                         route: str | None = None):
    """Stream lookup results row-by-row as NDJSON (protocol v2).

    allowed: per-key 源集合, 贯穿全部回退路径(Task 5, 审计 I2)。
    csv_truncated_lines: CSV 上传首列之外被忽略的行数(#991),经 done
    事件透出;仅 CSV 上传且有余列被忽略的行时非 None,纯 IP 批恒 None。

    Emits: start{total} → row{idx,result} × N → progress{done,total} → done{...}.
    Rows are emitted in chunk-completion order (not input order); each row
    carries its input ``idx`` so the frontend can re-sort. The expansion is
    lazy — IPs are never fully materialized; peak backend memory is bounded
    by the chunk list (≈30MB at 500k IPs).
    """
    total = expansion.total
    yield orjson.dumps({"type": "start", "total": total}) + b"\n"

    if total == 0:
        yield orjson.dumps(
            _done_event(expansion.invalid, expansion.ipv6,
                        csv_truncated_lines=csv_truncated_lines)) + b"\n"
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
                error=str(e) or type(e).__name__,
                code=ErrorCode.internal.value)) + b"\n")
            return
        if expansion.recognized:
            async for evt in _finish_key_rows(expansion, allowed, csv_truncated_lines=csv_truncated_lines,
                                              executor=key_executor, route=route):
                yield evt
            return
        yield (orjson.dumps(
            _done_event(expansion.invalid, expansion.ipv6,
                        csv_truncated_lines=csv_truncated_lines)) + b"\n")
        return

    # Pooled path: chunk the lazy generator, submit all, emit rows as they finish.
    yield (orjson.dumps(_progress_event(0, total)) + b"\n")
    loop = asyncio.get_running_loop()
    it = iter(expansion)
    fut_to_chunk: dict = {}  # {future: (idxs, ips)} — 修批 P1-1:存各自行号
    try:
        while True:
            batch = list(itertools.islice(it, chunk_size))
            if not batch:
                break
            idxs = [idx for idx, _ in batch]
            ips = [ip for _, ip in batch]
            fut = loop.run_in_executor(pool, _batch_pool._work_chunk, ips, allowed)
            fut_to_chunk[fut] = (idxs, ips)
    except BrokenProcessPool:
        logging.getLogger(__name__).warning(
            "stream batch pool broke during submit; streaming inline")
        yield (orjson.dumps(_progress_event(0, total))
               + b"\n")   # 提交期一行未吐, 从头流式
        try:
            async for evt in _emit_chunks(expansion, total, allowed=allowed):
                yield evt
        except Exception as e:
            logging.getLogger(__name__).exception("submit-fallback stream error")
            _log_internal("submit-fallback", route)
            yield (orjson.dumps(_done_event(
                expansion.invalid, expansion.ipv6,
                recognized=expansion.recognized or None,
                error=str(e) or type(e).__name__,
                code=ErrorCode.internal.value)) + b"\n")
            return
        if expansion.recognized:
            async for evt in _finish_key_rows(expansion, allowed, csv_truncated_lines=csv_truncated_lines,
                                              route=route):
                yield evt
            return
        yield (orjson.dumps(
            _done_event(expansion.invalid, expansion.ipv6,
                        csv_truncated_lines=csv_truncated_lines)) + b"\n")
        return

    emitted: set = set()
    pending = set(fut_to_chunk)
    done_count = 0
    try:
        while pending:
            finished, pending = await asyncio.wait(
                pending, return_when=asyncio.FIRST_COMPLETED)
            for fut in finished:
                idxs, _ = fut_to_chunk[fut]
                dicts = fut.result()
                for idx, d in zip(idxs, dicts):
                    yield orjson.dumps(_row_event(idx, d)) + b"\n"
                emitted.add(fut)
                done_count += len(dicts)
                yield orjson.dumps(
                    _progress_event(min(done_count, total), total)) + b"\n"
            await asyncio.sleep(0)
    except BrokenProcessPool:
        logging.getLogger(__name__).warning(
            "stream batch pool broke mid-wait; re-querying un-emitted chunks inline")
        # The broken future "completed" with an exception → it's in `finished`,
        # NOT `pending`. Use the `emitted` set to find ALL chunks that never had
        # their rows yielded: pending futures, the broken future, and any good
        # futures in the same `finished` batch iterated after the broken one.
        # LazyExpansion.__iter__ returns a fresh generator on each iter() call,
        # so re-iterating `expansion` would re-query from idx 0 — would
        # duplicate already-emitted rows. We track per-future instead.
        un_emitted = [(idxs, ips)
                      for fut, (idxs, ips) in fut_to_chunk.items()
                      if fut not in emitted]
        if un_emitted:
            # done_start = 已吐计数 = done_count (残局续发, 进度不回跳)
            un_emitted_stream = (
                (idx, ip) for idxs, ips in un_emitted for idx, ip in zip(idxs, ips))
            try:
                async for evt in _emit_chunks(
                        un_emitted_stream, total, done_start=done_count,
                        allowed=allowed):
                    yield evt
            except Exception as e:
                logging.getLogger(__name__).exception(
                    "wait-fallback stream error")
                _log_internal("wait-fallback", route)
                yield (orjson.dumps(_done_event(
                    expansion.invalid, expansion.ipv6,
                    recognized=expansion.recognized or None,
                    error=str(e) or type(e).__name__,
                    code=ErrorCode.internal.value)) + b"\n")
                return
    except Exception as e:            # 非 BPP 异常: done-error 终态, 不静默截断
        logging.getLogger(__name__).exception("stream lookup error")
        _log_internal("pooled", route)
        yield (orjson.dumps(_done_event(
            expansion.invalid, expansion.ipv6,
            recognized=expansion.recognized or None,
            error=str(e) or type(e).__name__,
            code=ErrorCode.internal.value)) + b"\n")
        return

    if expansion.recognized:
        # #1197:IP 行已在池里算完,键行收尾共用 key_executor——开关关、
        # 批够大时就是同一个池子;开关 IP_RADAR_KEY_ROWS_INLINE=1 时是
        # None(键行整体退回线程,承诺的退路)。池子此刻未必没坏:等待
        # 阶段坏掉也是这个执行器,单片异常由 _finish_key_rows 的退路接住
        # (线程重查当前片)。提交期回退的那一处不传——池已坏,键行不再
        # 往里送。
        async for evt in _finish_key_rows(expansion, allowed, csv_truncated_lines=csv_truncated_lines,
                                          executor=key_executor, route=route):
            yield evt
        return
    yield orjson.dumps(
        _done_event(expansion.invalid, expansion.ipv6,
                        csv_truncated_lines=csv_truncated_lines)) + b"\n"
