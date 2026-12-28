"""管理后台按需导出(#2135 U2):四个只给超管用的 GET 端点。

路由层只做参数校验和转交,表形状、筛选转 SQL、流式读、文件头署名
全在 `ipdb._units_export`(#2135 U1a)。请求值只以 params 进 SQL
(U1a `build_ip_query` 参数绑定);类别名 / 来源名在这里对照引擎现用
词表核,不认识的回 422 并列出合法值。

单飞:同一进程同一时刻只跑一个导出(设计稿 6.5,两核机),拿不到
互斥槽回 429 + Retry-After。释放走 `_SlotRelease`(幂等,一把锁
保证只调一次),两条路都到它:流生成器的 finally(流开始后断开 /
异常 / 跑完)和 `_SlotStreamingResponse.__call__` 的 finally——
客户端在响应开始前断开时 Starlette 取消流任务、生成器没启动,
生成器的 finally 不会执行,只有响应对象的 __call__ 一定被调。
"""
import csv
import io
import re
import threading
from datetime import datetime, timezone

from fastapi import APIRouter, Depends, HTTPException, Query
from fastapi.responses import StreamingResponse

from ipdb import _units_export as ue
from ipdb._api_models import ErrorEnvelope, ExportCountOut, ExportStatusOut
from ipdb._errors import ApiError, ErrorCode

from .deps import _ADMIN_DEPS, _ERRS_422_500

router = APIRouter(dependencies=[*_ADMIN_DEPS])

# csv 列顺序照设计稿 6.3(与表存储列序不同:先人读字段,后旗标)。
CSV_COLUMNS = ("ip", "asn", "country", "verdict", "confidence", "classes",
               "sources", "source_count", "first_seen", "last_seen",
               "is_v6", "is_cidr")
# 表存储列序(UNITS_COLUMNS)→ 上面列序的下标映射。
_CSV_IDX = tuple(ue.UNITS_COLUMNS.index(c) for c in CSV_COLUMNS)

_NO_TABLE_MSG = "还没有扫描出来的表"
_GEO_GATE_MSG = ("这份表的国家 / ASN 列不完整(状态 partial / skipped),"
                 "不能按它筛")
_BUSY_MSG = "已有一个导出在进行,稍后再试"

# 下载响应头(纯 ASCII 文件名;nosniff + no-store 照任务书)
_DOWNLOAD_HEADERS = {"X-Content-Type-Options": "nosniff",
                     "Cache-Control": "no-store"}


def _csv_response(fmt):
    if fmt == "csv":
        return "text/csv; charset=utf-8", ".csv"
    return "text/plain; charset=utf-8", ".txt"


# ── 表与状态解析 ──────────────────────────────────────────

def _current_table():
    """(status, 表日期)。当前表以 status.json 的 table.date 为准,
    没有就取目录里最新一份;两者皆无回 (status, None)。"""
    status = ue.read_status()
    date = (status.get("table") or {}).get("date")
    if not date:
        dates = ue.list_tables()
        date = dates[0] if dates else None
    return status, date


def _require_table():
    status, date = _current_table()
    if date is None:
        raise ApiError(ErrorCode.not_found, _NO_TABLE_MSG)
    path = ue.table_path(date)
    if not path.is_file():   # 状态说有、文件不在 → 404(不是打开时的 500)
        raise ApiError(ErrorCode.not_found, _NO_TABLE_MSG)
    return status, path, date


def _geo_gate(status, filters):
    """带了 country / asn 而地理列不完整(partial / skipped)→ 422。"""
    if not filters.get("countries") and not filters.get("asns"):
        return
    geo_state = ((status.get("table") or {}).get("geo") or {}).get("state")
    if geo_state != "filled":
        raise HTTPException(422, _GEO_GATE_MSG)


# ── 共用筛选参数(/ips 与 /ips/count 共用,两端点不会漂)──────

def _check_vocab(name, values, valid, label):
    bad = sorted(set(values) - set(valid))
    if bad:
        raise HTTPException(
            422, f"{name} must be a subset of: {', '.join(valid)}; "
                 f"unknown: {', '.join(bad)} ({label})")


def ip_filters(
    classes: list[str] = Query(default=None),
    min_confidence: int = Query(default=0, ge=0, le=100),
    min_sources: int = Query(default=1, ge=1),
    sources: list[str] = Query(default=None),
    country: list[str] = Query(default=None),
    asn: list[str] = Query(default=None),
    family: str = Query(default="all", pattern=r"^(all|4|6)$"),
    include_cidr: bool = Query(default=False),
):
    """整理成 U1a 的 filters 字典;类别 / 来源名在这里核词表。"""
    classes = classes or []
    sources = sources or []
    country = country or []
    asn = asn or []
    valid_classes = ue.valid_classes()
    if valid_classes:
        _check_vocab("classes", classes, valid_classes, "类别名")
    threat_sources = ue.threat_source_names()
    if threat_sources:
        _check_vocab("sources", sources, threat_sources, "来源名")
    # 列表参数的逐项形状(pydantic 的 pattern 不吃 list):两位 ASCII
    # 字母转大写、ASCII 纯数字(isalpha / isdigit 会放行中文 / ² 这类,
    # 带进 U1a 会被 ValueError 打成 500,必须在门口 422)
    for c in country:
        if not re.fullmatch(r"[A-Za-z]{2}", c):
            raise HTTPException(422, f"country must be two letters, got {c!r}")
    for a in asn:
        if not (a.isascii() and a.isdigit()):
            raise HTTPException(422, f"asn must be digits, got {a!r}")
    return {
        "classes": sorted(set(classes)) or None,
        "min_confidence": min_confidence,
        "min_sources": min_sources,
        "sources": sorted(set(sources)) or None,
        "countries": sorted({c.upper() for c in country}) or None,
        "asns": sorted(set(asn)) or None,
        "family": family,
        "include_cidr": include_cidr,
    }


def _filters_text(filters):
    # 没设的(None)不写,设了的原样写——include_cidr=False 这类
    # 「设了但等于关」也要上头,同一份文件头能回算当时怎么筛的(6.4)
    return ",".join(f"{k}={filters[k]}" for k in sorted(filters)
                    if filters[k] is not None)


def _generated_at():
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def _count_rows(path, filters):
    where, _order, params = ue.build_ip_query(filters)
    conn = ue.open_table_ro(path)
    try:
        return conn.execute(
            f"SELECT COUNT(*) FROM units WHERE {where}", params).fetchone()[0]
    finally:
        conn.close()


# ── 流生成器(同步;Starlette 放线程池跑)──────────────────

def _iter_txt(header_lines, lines):
    """文件头加 # 前缀,正文攒 5000 行一包(IPs 与 keys 两端点共用)。"""
    for line in header_lines:
        yield f"# {line}\n"
    batch: list[str] = []
    for line in lines:
        batch.append(line)
        if len(batch) >= 5000:
            yield "\n".join(batch) + "\n"
            batch = []
    if batch:
        yield "\n".join(batch) + "\n"


def _iter_csv(header_lines, path, filters):
    buf = io.StringIO()
    writer = csv.writer(buf, lineterminator="\n", quoting=csv.QUOTE_MINIMAL)
    writer.writerow(CSV_COLUMNS)
    writer.writerows(ue.csv_header_rows(header_lines, len(CSV_COLUMNS)))
    yield buf.getvalue()
    # 同 txt 攒 5000 行一包:逐行 yield 是每个 chunk 一次线程往返
    batch: list[str] = []
    for row in ue.iter_ip_rows(path, filters):
        buf.seek(0)
        buf.truncate()
        writer.writerow([row[i] if row[i] is not None else " "
                         for i in _CSV_IDX])
        batch.append(buf.getvalue())
        if len(batch) >= 5000:
            yield "".join(batch)
            batch = []
    if batch:
        yield "".join(batch)


class _SlotRelease:
    """互斥槽的幂等释放器:生成器 finally 与响应 __call__ finally 两条
    路都到它,谁先到谁放,第二遍空操作(threading.Lock 防双进)。"""

    def __init__(self, slot_cm):
        self._slot_cm = slot_cm
        self._lock = threading.Lock()
        self._done = False

    def acquire(self):
        self._slot_cm.__enter__()

    def release(self):
        with self._lock:
            if self._done:
                return
            self._done = True
        self._slot_cm.__exit__(None, None, None)


def _run_locked(rel, gen):
    """流生成器收尾释放槽:跑完、异常、流开始后断开都到 finally。"""
    try:
        yield from gen
    finally:
        rel.release()


class _SlotStreamingResponse(StreamingResponse):
    """带槽释放的流响应:客户端在响应开始前断开时,请求在第一个检查点
    就被取消,生成器没启动、finally 不执行,靠 __call__ 的 finally 兜底
    (uvicorn 2.3 的 receive() 已断开时直接返回 disconnect)。"""

    def __init__(self, rel, *args, **kwargs):
        self._rel = rel
        super().__init__(*args, **kwargs)

    async def __call__(self, scope, receive, send):
        try:
            await super().__call__(scope, receive, send)
        finally:
            self._rel.release()


def _acquire_slot():
    """拿导出互斥槽,返回幂等释放器;拿不到回 429(rate_limited)+
    Retry-After 头。Retry-After 走 HTTPException headers:全局 handler
    会把头透传并把秒数收进信封 retry_after(main.py _http_error_handler
    的 429 分支)。"""
    rel = _SlotRelease(ue.export_slot())
    try:
        rel.acquire()
    except ue.ExportBusy:
        raise HTTPException(429, _BUSY_MSG, headers={"Retry-After": "30"})
    return rel


def _stream_response(rel, gen, *, media_type, filename):
    headers = dict(_DOWNLOAD_HEADERS)
    headers["Content-Disposition"] = f'attachment; filename="{filename}"'
    return _SlotStreamingResponse(rel, _run_locked(rel, gen),
                                  media_type=media_type, headers=headers)


def _scan_window(status):
    la = status.get("last_attempt") or {}
    sw = (la.get("started_at"), la.get("finished_at"))
    return sw if all(sw) else None


def _ip_stream(path, filters, table_date, fmt, scan_window=None):
    """构造 IP 清单流;互斥槽由调用方拿和放。"""
    names = ue.result_source_names(path, filters)
    header_lines = ue.header_lines(
        kind="ips", table_date=table_date,
        generated_at=_generated_at(), filters_text=_filters_text(filters),
        names=names, scan_window=scan_window)
    media_type, ext = _csv_response(fmt)
    if fmt == "csv":
        gen = _iter_csv(header_lines, path, filters)
    else:
        gen = _iter_txt(
            header_lines,
            (row[0] for row in ue.iter_ip_rows(path, filters)))
    return media_type, f"ipradar-ips-{table_date}{ext}", gen


# ── 端点 ──────────────────────────────────────────────────

@router.get("/api/admin/export/status", response_model=ExportStatusOut,
            responses={**_ERRS_422_500})
def export_status():
    status = ue.read_status()
    dates = ue.list_tables()
    return {**status, "available": bool(status.get("available")),
            "retained": dates}


@router.get("/api/admin/export/ips/count", response_model=ExportCountOut,
            responses={**_ERRS_422_500,
                       "404": {"model": ErrorEnvelope,
                               "description": _NO_TABLE_MSG}})
def export_ips_count(filters: dict = Depends(ip_filters)):
    # R3-8:与 /keys 不同,/ips 与 /ips/count 的查询参数在进 handler 体
    # 之前由 FastAPI 解析,所以无表 + 非法参数先回 422 再轮到这里的 404
    # (三个端点先后不一致是已知例外,与 PR 正文 Tradeoffs 对齐)
    status, path, date = _require_table()
    _geo_gate(status, filters)
    return {"table_date": date, "rows": _count_rows(path, filters)}


@router.get("/api/admin/export/ips", responses={
    **_ERRS_422_500,
    "404": {"model": ErrorEnvelope, "description": _NO_TABLE_MSG},
    "429": {"model": ErrorEnvelope, "description": _BUSY_MSG},
    "200": {"description": "IP 清单文件流(txt / csv)",
            "content": {"text/plain": {"schema": {"type": "string",
                                                  "format": "binary"}},
                        "text/csv": {"schema": {"type": "string",
                                                "format": "binary"}}}},
})
def export_ips(filters: dict = Depends(ip_filters),
               format: str = Query(default="txt",
                                   pattern=r"^(txt|csv)$")):
    # R3-8:同 /ips/count——参数先被 FastAPI 解析,无表 + 非法参数先 422
    status, path, date = _require_table()
    _geo_gate(status, filters)
    rel = _acquire_slot()
    try:   # 拿到槽之后的同步工作、响应构造抛异常也必须放槽(P1-1 第 1 条路)
        media_type, filename, gen = _ip_stream(path, filters, date, format,
                                               scan_window=_scan_window(status))
        return _stream_response(rel, gen, media_type=media_type,
                                filename=filename)
    except BaseException:
        rel.release()
        raise


@router.get("/api/admin/export/keys", responses={
    **_ERRS_422_500,
    "404": {"model": ErrorEnvelope, "description": _NO_TABLE_MSG},
    "429": {"model": ErrorEnvelope, "description": _BUSY_MSG},
    "200": {"description": "原始键清单文件流(txt)",
            "content": {"text/plain": {"schema": {"type": "string",
                                                  "format": "binary"}}}},
})
def export_keys(
    key_type: str = Query(default=""),
    sources: list[str] = Query(default=None),
):
    sources = sources or []
    _require_table()   # 任务书:没有表时四个端点里除 /status 外都回 404
    # 键型闭集在 handler 里核(不交给 Query 枚举):无表 404 要先于参数 422
    if key_type not in ("domain", "url", "hash"):
        raise HTTPException(422, "key_type must be one of: domain, url, hash")
    valid = ue.key_source_names(key_type)
    if not sources:
        raise HTTPException(422, "sources is required (at least one)")
    _check_vocab("sources", sources, valid, "键清单来源名")
    rel = _acquire_slot()
    try:   # 同 export_ips:拿到槽后的同步工作、响应构造抛异常也放槽
        names = sorted(set(sources))   # 算一遍,文件头与遍历共用
        # R3-4:文件头的来源串用去重排序后的 names,与实际遍历一致
        filters_text = f"key_type={key_type},sources={','.join(names)}"
        # R3-5:取一次 now 复用三处,避免跨 UTC 零点时表日期 / 生成时刻 /
        # 文件名各差一天
        now = datetime.now(timezone.utc)
        header_lines = ue.header_lines(
            kind="keys", table_date=now.strftime("%Y-%m-%d"),
            generated_at=now.strftime("%Y-%m-%dT%H:%M:%SZ"),
            filters_text=filters_text,
            names=names)
        gen = _iter_txt(header_lines, ue.iter_keys(key_type, names))
        return _stream_response(rel, gen, media_type="text/plain; charset=utf-8",
                                filename=f"ipradar-{key_type}-{now.strftime('%Y%m%d')}.txt")
    except BaseException:
        rel.release()
        raise
