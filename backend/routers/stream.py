"""查询与上传的流式端点(/api/query/stream、/api/upload/stream)。"""
import asyncio
import csv
import io
import jiter
import logging
import os
import time
import uuid

from fastapi import APIRouter, File, HTTPException, Request, UploadFile
from fastapi.responses import StreamingResponse
from ipdb import _stream
from ipdb._cidr import expand_inputs
from ipdb import _ratelimit as _ipdb_ratelimit
from ipdb._api_models import ErrorEnvelope
from ipdb._errors import ErrorCode

from .deps import _ERRS_READY, _QUERY_AUTH_DEPS, _scope_fset, MAX_UPLOAD_BYTES

router = APIRouter()

# ── 整条流总时长帽(#2243)─
# 只罩 /api/query/stream;POST /api/upload/stream 共用 _stream_lookup 但
# 票面只点名 query 流,不罩。10 分钟是上限不是目标:万行实测 25–27 秒,
# 正常查询碰不到;这是对永不结束的流的兜底。


STREAM_TOTAL_CAP_ENV = "IP_RADAR_STREAM_TOTAL_CAP_S"
STREAM_TOTAL_CAP_S_DEFAULT = 600


def _cap_from_env() -> int:
    """env 覆盖帽秒数;缺 600;非整数或 ≤0 回缺省并记 WARNING(带 env 名,
    #823 同款口径:配置错不 startup 也不静默)。"""
    raw = os.environ.get(STREAM_TOTAL_CAP_ENV)
    if raw is None:
        return STREAM_TOTAL_CAP_S_DEFAULT
    try:
        val = int(raw)
    except ValueError:
        val = 0
    if val <= 0:
        logging.getLogger(__name__).warning(
            "invalid %s=%r, falling back to default %ds",
            STREAM_TOTAL_CAP_ENV, raw, STREAM_TOTAL_CAP_S_DEFAULT)
        return STREAM_TOTAL_CAP_S_DEFAULT
    return val


# 公开测试缝(模块级名,测试 setattr,#557 口径不走私名 patch);
# env 只在进程启动读一次,运行期改 env 不回头。
STREAM_TOTAL_CAP_S = _cap_from_env()


async def total_cap_guard(inner, expansion):
    """整条流总时长帽(#2243):罩住 _stream_lookup 的迭代,墙钟超过
    STREAM_TOTAL_CAP_S 就收尾 —— 发一片带 total_deadline 码的 done-error
    后关闭流。实现:每步 anext 用 asyncio.timeout(剩余预算)罩住;心跳
    (_wait_step_with_heartbeat)让内层每 ≤20 秒让出一次,帽在两拍内生效;
    内层挂在永不完成的 await 上时,超时取消直接打断那个 await(其 finally
    自会收掉在飞 future)。done-error 键口径与 _stream.py 四处内层异常发
    射点一致(带 recognized / key_type_disabled,[OCR-2342-1]),复用
    _done_error_line——本模块被 AST 闸禁 orjson,序列化住在 _stream.py。
    客户端断开走 GeneratorExit/CancelledError,原样穿出,不算帽触发、
    不打日志。到点日志一行带查询 id、已发出片数、总时长三要素(#2212),
    ops 健康轮 grep 'code":"total_deadline' 计数(与 _log_internal 同款)。"""
    query_id = uuid.uuid4().hex[:12]
    started = time.monotonic()
    deadline = started + STREAM_TOTAL_CAP_S
    events = 0
    try:
        while True:
            try:
                async with asyncio.timeout(deadline - time.monotonic()):
                    evt = await inner.__anext__()
            except StopAsyncIteration:
                return
            except TimeoutError:
                break
            events += 1
            yield evt
        # 只剩帽到点会落到这:内层 await 已被取消、生成器随之关闭。
        logging.getLogger(__name__).warning(
            'stream total deadline: {"code":"total_deadline", '
            '"route": "/api/query/stream", "query_id": "%s", '
            '"events": %d, "elapsed_s": %.1f}',
            query_id, events, time.monotonic() - started)
        yield _stream._done_error_line(
            expansion, error="stream exceeded total time cap",
            code=ErrorCode.total_deadline.value)
    finally:
        # 正常结束 = 已耗尽,幂等;帽到点 = 已取消关闭,幂等;
        # 客户端断开 = 在此收掉未关的内层,GeneratorExit 原样穿出。
        await inner.aclose()


async def _read_upload_capped(file: UploadFile, cap: int) -> bytes:
    """分块读上传体,累计超 cap 立即 413(#1769,原 400;chunked 传输不带
    Content-Length,中间件挡不到这条路)。"""
    chunks = []
    size = 0
    while True:
        chunk = await file.read(8 * 1024 * 1024)
        if not chunk:
            break
        size += len(chunk)
        if size > cap:
            raise HTTPException(
                413, f"File exceeds {cap // (1024*1024)}MB limit")
        chunks.append(chunk)
    return b"".join(chunks)


async def _read_body_capped(request: Request, cap: int) -> bytes:
    """流式读 JSON body 并封顶:chunked 传输无 Content-Length,中间件挡不到,
    这里逐块累计、超 cap 即 413(#1769,与 _read_upload_capped 同剖面)。"""
    chunks = []
    size = 0
    async for chunk in request.stream():
        if not chunk:
            continue
        size += len(chunk)
        if size > cap:
            raise HTTPException(
                413, f"Request body exceeds {cap // (1024*1024)}MB limit")
        chunks.append(chunk)
    return b"".join(chunks)


# Task 7 限流装饰器注:装饰器必须在路由装饰器**之下**(最靠近函数):
# @router.post 返回原函数,若 limit 放在路由装饰器之上,路由持有的是未包装
# 函数,限流永不生效(实证见 task-7-report)。两个 limit 装饰器叠放均生效
# (同名函数名下 slowapi 注册两套 Limit,最外层包装器一次检查全部);依赖先于
# 端点体执行,exempt_when/_sub_key 读 api_key_sub 时 api_key_dep 已设置完。
@router.post("/api/query/stream", dependencies=[*_QUERY_AUTH_DEPS],
          responses={"429": {"model": ErrorEnvelope,
                             "description": "rate limit exceeded"},
                     **_ERRS_READY},
          summary="Batch IP lookup (NDJSON stream)",
          description="Streaming NDJSON: one JSON object per input IP or "
          "recognized non-IP key line (domain/URL/hash, #678 B3), same "
          "shape as GET /api/lookup/{ip} (fields: ip/country/city/asn/as_name/"
          "ip_range/is_isp/threat/classifications/attributes/is_reserved,"
          "merged fields carry value+confidence+algorithm+sources). Each line "
          "is a complete lookup event; malformed input lines count as error "
          "events (error field set). HTTP-level errors (400/413/503) return the "
          "JSON error envelope instead of a stream. Terminal done events that "
          "carry an error string also carry a machine-readable code field "
          "(e.g. \"internal\").")
@_ipdb_ratelimit.keyed_query_limit()
@_ipdb_ratelimit.anon_batch_limit()
async def query_ips_stream(request: Request):
    # body 不走 FastAPI 自动解析(dict 形参会整包缓冲,chunked 无 CL 时
    # 中间件也挡不到)——流式封顶读完后自行解析,语义与原 body:dict 一致。
    body = await _read_body_capped(request, MAX_UPLOAD_BYTES)
    try:
        # jiter.from_json,不用 orjson:此路由曾是唯一用 orjson.loads 解析
        # 不可信输入(JSON 请求体)的点,PYSEC-2026-4403(loads 键哈希碰撞
        # 可绕鉴权)与 4405(loads 已释放 memoryview)当时在此成立;#1409(#1286 Q23 所有者
        # 裁:loads 面局部换 jiter、dumps 面保持 orjson;读数 docs/reports/
        # 2026-12-18-1286-serializer-bench/report.md)。jiter 0.20.1 pip-audit
        # 0 条公告;4403/4405 豁免保留(orjson 仍在依赖里,loads 面已不解析
        # 不可信输入)。体量小(≤ MAX_UPLOAD_BYTES 且只取 ips 字段),解析器
        # 速度差异可忽略;其余 orjson.dumps 出口(_stream/_lmdb)不在本票范围。
        # 语义对齐(#1409 工作日志逐项实测,2026-12-19,jiter 0.20.1):
        # NaN/Infinity 两边缺省都收、大整数都精确、非 str 键都拒——与
        # 上一版标准库 json.loads 一致;差异:无效 JSON/深嵌套/非法 UTF-8
        # 尾字节/孤立代理对转义,标准库抛 JSONDecodeError/UnicodeDecode
        # Error/RecursionError,jiter 统一抛 ValueError(嵌套上限 ~200 层
        # 即拒,比标准库早),都在下面的 except 里回 400,对外状态与文案
        # 不变。
        parsed = jiter.from_json(body)
    # jiter 各种坏输入统一 ValueError(含上一版 JSONDecodeError 覆盖的
    # 情形与深嵌套);UnicodeDecodeError/RecursionError 保留接 #1154 时代的
    # 路径,全部回 400。
    except (ValueError, UnicodeDecodeError, RecursionError):
        raise HTTPException(400, "Request body must be valid JSON")
    if not isinstance(parsed, dict):
        raise HTTPException(400, "Request body must be a JSON object")
    raw = parsed.get("ips", [])
    if not isinstance(raw, list):
        raise HTTPException(400, "'ips' must be a list")
    if not raw:
        raise HTTPException(400, "No IPs provided")
    if len(raw) > 100000:
        raise HTTPException(400, "Max 100,000 input lines per request")
    expansion = expand_inputs([str(x) for x in raw])
    if expansion.total > 500_000:
        raise HTTPException(
            400, f"Expanded size {expansion.total:,} exceeds 500,000 limit")
    return StreamingResponse(
        total_cap_guard(
            _stream._stream_lookup(expansion, _scope_fset(request),
                                   route="/api/query/stream"),
            expansion,
        ),
        media_type="application/x-ndjson",
    )


def _decode_upload_text(content: bytes) -> str:
    """utf-8-sig = utf-8 并去掉开头 BOM(#1152:带 BOM 的 CSV 首键曾被判
    无效)。errors="ignore" 与原行为一致。
    (#1175 评审 P2-3:upload 路由只解码一次,text 同时喂行数检查和
    _upload_first_cols,不再解两遍。)"""
    return content.decode("utf-8-sig", errors="ignore")


def _decode_upload_lines(content: bytes) -> list[str]:
    return _decode_upload_text(content).strip().splitlines()


def _upload_first_cols(text: str, filename: str | None) -> tuple[list[str], int]:
    """take first CSV column if .csv (suffix compare case-insensitive,
    #1152:大写 .CSV 曾走整行路径), else whole line.
    返回 (首列或整行, csv_truncated_lines)。
    #991:.csv 用标准库 csv.reader 逐行解析(引号字段内的逗号不截断),
    不再 .split(",")[0] 硬切;首列之外仍有非空列的行计数,经 done 事件
    的可选字段 csv_truncated_lines 下发(纯单列批次 None,字节不变)。"""
    is_csv = bool(filename) and filename.lower().endswith(".csv")
    first_cols: list[str] = []
    csv_truncated_lines = 0
    if is_csv:
        # #991 评审 P1 引入;实测(#1175 收尾,2026-12-16,本仓 venv
        # Python 3.12)去掉 replace("\0", "") 后 NUL 用例仍 200——csv.reader
        # 已不再抛 NUL 错。去掉 NUL 仍保留:NUL 会混进键值,去掉后行为
        # 与旧逗号硬切时代一致;「NUL 不混进键值」由
        # test_upload_csv_nul_stripped_from_first_key 钉住。
        csv_content = text.replace("\0", "")
        try:
            # 直接迭代,不 list() 物化(#1175 修批 P1):16MB 匿名上传
            # 上限内全打逗号的 CSV 物化成列表会撑爆 2GB 内存;逐行处理,
            # csv.Error 抛出时已累计的计数丢弃、整单回 400。
            # 异常接住范围(#1175):csv.Error 含单字段超 131072 字符上限
            # 与未加引号字段里出现换行(裸 \r 二进制体,#1186 同族)等
            # 解析失败,原先没人接、匿名上传接口变 500。
            for row in csv.reader(io.StringIO(csv_content)):
                if not row:
                    continue
                key = row[0].strip()
                # #991 评审 P2-b:首列为空、余列非空的行也计数,
                # 与手册「第一列之后还有非空列的行随 csv_truncated_lines 报告」一致,
                # 不能先 continue 跳过导致漏计。
                if any(col.strip() for col in row[1:]):
                    csv_truncated_lines += 1
                if not key:
                    continue
                first_cols.append(key)
        except csv.Error:
            # 不带原因的通用文案(#1175 修批 P2):csv.Error 既含字段超长
            # 也含「未加引号字段里出现换行」(裸 \r 二进制体),指引缩短
            # 字段解决不了后者。
            raise HTTPException(
                400, "CSV could not be parsed: field too large or "
                "malformed line") from None
    else:
        for line in text.strip().splitlines():
            line = line.strip()
            if line:
                first_cols.append(line)
    return first_cols, csv_truncated_lines


@router.post("/api/upload/stream", dependencies=[*_QUERY_AUTH_DEPS],
          responses={"429": {"model": ErrorEnvelope,
                             "description": "rate limit exceeded"},
                     **_ERRS_READY},
          summary="Batch IP lookup from uploaded file (NDJSON stream)",
          description="Streaming NDJSON: same per-line lookup event shape as "
          "POST /api/query/stream (one JSON object per extracted IP or "
          "recognized non-IP key line, #678 B3). "
          "HTTP-level errors (400/413/503) return the JSON error envelope. "
          "Terminal done events that carry an error string also carry a "
          "machine-readable code field (e.g. \"internal\").")
@_ipdb_ratelimit.keyed_query_limit()
@_ipdb_ratelimit.anon_batch_limit()
async def upload_file_stream(request: Request, file: UploadFile = File(...)):
    content = await _read_upload_capped(file, MAX_UPLOAD_BYTES)
    text = _decode_upload_text(content)
    if len(text.strip().splitlines()) > 100000:
        raise HTTPException(400, "File exceeds 100,000 lines")
    # 首列 / 整行的解析在 _upload_first_cols(#991 + #1152 合流):
    # .csv 走标准库 csv.reader 取首列并计 csv_truncated_lines,其余取整行。
    first_cols, csv_truncated_lines = _upload_first_cols(text, file.filename)
    expansion = expand_inputs(first_cols)
    if expansion.total > 500_000:
        raise HTTPException(
            400, f"Expanded size {expansion.total:,} exceeds 500,000 limit")
    return StreamingResponse(
        _stream._stream_lookup(expansion, _scope_fset(request),
                               csv_truncated_lines=csv_truncated_lines or None,
                               route="/api/upload/stream"),
        media_type="application/x-ndjson",
    )
