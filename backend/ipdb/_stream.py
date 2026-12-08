"""流式 NDJSON 协议面(#533 自 main.py 迁入,#495 定形状)。

协议面:start{total} → row{idx,result} × N → progress{done,total}
→ done{invalid_lines, ipv6_unsupported[, error, code]}。前端对侧声明是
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
                error=None, code=None):
    """done 终态事件:无错只带三个基础键;出错追 error(裸字符串)与
    code(语义码),两者必须同给或同不给。键插入顺序与旧手写字面量
    一致,orjson 输出字节不变。recognized 不为 None 时插在
    ipv6_unsupported 之后、error/code 之前(#678 契约 §2;纯 IP 批次
    恒 None,字节不变)。"""
    if (error is None) != (code is None):
        raise ValueError("done 事件:error 与 code 必须同时给或同时不给")
    evt = {"type": "done", "invalid_lines": invalid_lines,
           "ipv6_unsupported": ipv6_unsupported}
    if recognized is not None:
        evt["recognized"] = recognized
    if error is not None:
        evt["error"] = error
        evt["code"] = code
    return evt


def _lookup_key_rows(expansion, allowed):
    """后台线程体(#983):查全部非 IP 键行,产出 [(idx, ObservableResult)]。
    键查找只在主进程线程做——进程池里的进程没有键库。key_type / raw 由
    本层填(Registry.lookup_key 恒 None,契约 §2 由调用方填)。"""
    out = []
    for idx, key in expansion.iter_keys():
        d = _registry.lookup_key(key.value, allowed_sources=allowed)
        d["key_type"] = key.type
        d["raw"] = key.raw
        out.append((idx, d))
    return out


async def _finish_key_rows(expansion, key_task):
    """键行收尾 helper(#983 任务书 §2):等后台键查找,逐行发 row,
    有键行再发 progress{total,total}(IP 路径进度计数不动,这里补齐到
    满格),最后发带 recognized 的 done。三处正常收尾共用。"""
    rows = await key_task
    for idx, d in rows:
        yield orjson.dumps(_row_event(idx, d)) + b"\n"
    if expansion.recognized:
        yield (orjson.dumps(_progress_event(expansion.total, expansion.total))
               + b"\n")
    yield (orjson.dumps(_done_event(expansion.invalid, expansion.ipv6,
                                    recognized=expansion.recognized))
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
        start_idx = batch[0][0]
        dicts = await asyncio.to_thread(_batch_pool._work_chunk, ips, allowed)
        for i, d in enumerate(dicts):
            yield orjson.dumps(_row_event(start_idx + i, d)) + b"\n"
        done += len(dicts)
        yield orjson.dumps(_progress_event(min(done, total), total)) + b"\n"
        await asyncio.sleep(0)


async def _stream_lookup(expansion, allowed: frozenset[str] | None = None):
    """Stream lookup results row-by-row as NDJSON (protocol v2).

    allowed: per-key 源集合, 贯穿全部回退路径(Task 5, 审计 I2)。

    Emits: start{total} → row{idx,result} × N → progress{done,total} → done{...}.
    Rows are emitted in chunk-completion order (not input order); each row
    carries its input ``idx`` so the frontend can re-sort. The expansion is
    lazy — IPs are never fully materialized; peak backend memory is bounded
    by the chunk list (≈30MB at 500k IPs).
    """
    total = expansion.total
    yield orjson.dumps({"type": "start", "total": total}) + b"\n"

    # 非 IP 键行后台查找(#983):主进程默认线程池,不进进程池(池子进程
    # 没有键库)。纯 IP 批次不起任务,事件字节与改前逐字节相同。
    key_task = None
    if expansion.recognized:
        loop = asyncio.get_running_loop()
        key_task = loop.run_in_executor(None, _lookup_key_rows,
                                        expansion, allowed)

    if total == 0:
        yield orjson.dumps(
            _done_event(expansion.invalid, expansion.ipv6)) + b"\n"
        return

    pool = _batch_pool.get_pool()
    chunk_size = _batch_pool.CHUNK

    # Inline path: small batches or no pool — stream chunk-by-chunk.
    if total <= _batch_pool.INLINE_THRESHOLD or pool is None:
        yield (orjson.dumps(_progress_event(0, total)) + b"\n")
        try:
            async for evt in _emit_chunks(expansion, total, allowed=allowed):
                yield evt
        except Exception as e:            # done-error 不静默 (spec §4)
            logging.getLogger(__name__).exception("inline stream error")
            yield (orjson.dumps(_done_event(
                expansion.invalid, expansion.ipv6,
                recognized=expansion.recognized or None,
                error=str(e) or type(e).__name__,
                code=ErrorCode.internal.value)) + b"\n")
            return
        if key_task is not None:
            async for evt in _finish_key_rows(expansion, key_task):
                yield evt
            return
        yield (orjson.dumps(
            _done_event(expansion.invalid, expansion.ipv6)) + b"\n")
        return

    # Pooled path: chunk the lazy generator, submit all, emit rows as they finish.
    yield (orjson.dumps(_progress_event(0, total)) + b"\n")
    loop = asyncio.get_running_loop()
    it = iter(expansion)
    fut_to_chunk: dict = {}  # {future: (start_idx, ips)}
    try:
        while True:
            batch = list(itertools.islice(it, chunk_size))
            if not batch:
                break
            start_idx = batch[0][0]
            ips = [ip for _, ip in batch]
            fut = loop.run_in_executor(pool, _batch_pool._work_chunk, ips, allowed)
            fut_to_chunk[fut] = (start_idx, ips)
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
            yield (orjson.dumps(_done_event(
                expansion.invalid, expansion.ipv6,
                recognized=expansion.recognized or None,
                error=str(e) or type(e).__name__,
                code=ErrorCode.internal.value)) + b"\n")
            return
        if key_task is not None:
            async for evt in _finish_key_rows(expansion, key_task):
                yield evt
            return
        yield (orjson.dumps(
            _done_event(expansion.invalid, expansion.ipv6)) + b"\n")
        return

    emitted: set = set()
    pending = set(fut_to_chunk)
    done_count = 0
    try:
        while pending:
            finished, pending = await asyncio.wait(
                pending, return_when=asyncio.FIRST_COMPLETED)
            for fut in finished:
                start_idx, _ = fut_to_chunk[fut]
                dicts = fut.result()
                for i, d in enumerate(dicts):
                    yield orjson.dumps(
                        _row_event(start_idx + i, d)) + b"\n"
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
        un_emitted = [(start_idx, ips)
                      for fut, (start_idx, ips) in fut_to_chunk.items()
                      if fut not in emitted]
        if un_emitted:
            # done_start = 已吐计数 = done_count (残局续发, 进度不回跳)
            un_emitted_stream = (
                (si + i, ip) for si, ips in un_emitted for i, ip in enumerate(ips))
            try:
                async for evt in _emit_chunks(
                        un_emitted_stream, total, done_start=done_count,
                        allowed=allowed):
                    yield evt
            except Exception as e:
                logging.getLogger(__name__).exception(
                    "wait-fallback stream error")
                yield (orjson.dumps(_done_event(
                    expansion.invalid, expansion.ipv6,
                    recognized=expansion.recognized or None,
                    error=str(e) or type(e).__name__,
                    code=ErrorCode.internal.value)) + b"\n")
                return
    except Exception as e:            # 非 BPP 异常: done-error 终态, 不静默截断
        logging.getLogger(__name__).exception("stream lookup error")
        yield (orjson.dumps(_done_event(
            expansion.invalid, expansion.ipv6,
            recognized=expansion.recognized or None,
            error=str(e) or type(e).__name__,
            code=ErrorCode.internal.value)) + b"\n")
        return

    if key_task is not None:
        async for evt in _finish_key_rows(expansion, key_task):
            yield evt
        return
    yield orjson.dumps(
        _done_event(expansion.invalid, expansion.ipv6)) + b"\n"
