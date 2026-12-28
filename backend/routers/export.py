"""管理后台按需导出(#2135 U2):四个只给超管用的 GET 端点。

路由层只做参数校验和转交,表形状、筛选转 SQL、流式读、文件头署名
全在 `ipdb._units_export`(#2135 U1a)。请求值只以 params 进 SQL
(U1a `build_ip_query` 参数绑定);类别名 / 来源名在这里对照引擎现用
词表核,不认识的回 422 并列出合法值。

单飞:同一进程同一时刻只跑一个导出(设计稿 6.5,两核机),拿不到
互斥槽回 429 + Retry-After。槽在生成器的 finally 里释放,客户端
断开时 Starlette 关掉生成器,锁跟着放。
"""
import csv
import io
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
    return status, ue.table_path(date), date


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
    classes: list[str] = Query(default=[]),
    min_confidence: int = Query(default=0, ge=0, le=100),
    min_sources: int = Query(default=1, ge=1),
    sources: list[str] = Query(default=[]),
    country: list[str] = Query(default=[]),
    asn: list[str] = Query(default=[]),
    family: str = Query(default="all", pattern=r"^(all|4|6)$"),
    include_cidr: bool = Query(default=False),
):
    """整理成 U1a 的 filters 字典;类别 / 来源名在这里核词表。"""
    valid_classes = ue.valid_classes()
    if valid_classes:
        _check_vocab("classes", classes, valid_classes, "类别名")
    threat_sources = ue.threat_source_names()
    if threat_sources:
        _check_vocab("sources", sources, threat_sources, "来源名")
    # 列表参数的逐项形状(pydantic 的 pattern 不吃 list):两位字母转大写、ASN 纯数字
    for c in country:
        if not (len(c) == 2 and c.isalpha()):
            raise HTTPException(422, f"country must be two letters, got {c!r}")
    for a in asn:
        if not a.isdigit():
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
    return ",".join(f"{k}={filters[k]}" for k in sorted(filters)
                    if filters[k] not in (None, False))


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

def _iter_txt(header_lines, path, filters):
    for line in header_lines:
        yield f"# {line}\n"
    batch: list[str] = []
    for row in ue.iter_ip_rows(path, filters):
        batch.append(row[0])
        if len(batch) >= 5000:
            yield "\n".join(batch) + "\n"
            batch = []
    if batch:
        yield "\n".join(batch) + "\n"


def _iter_csv(header_lines, path, filters):
    buf = io.StringIO()
    writer = csv.writer(buf, lineterminator="\n", quoting=csv.QUOTE_MINIMAL)
    writer.writerow(CSV_COLUMNS)
    for line in header_lines:
        writer.writerow([line] + [""] * (len(CSV_COLUMNS) - 1))
    yield buf.getvalue()
    for row in ue.iter_ip_rows(path, filters):
        buf.seek(0)
        buf.truncate()
        writer.writerow([row[i] if row[i] is not None else " "
                         for i in _CSV_IDX])
        yield buf.getvalue()


def _run_locked(slot_cm, gen):
    """生成器收尾释放互斥槽:正常跑完、异常、客户端断开三条路都到 finally。"""
    try:
        yield from gen
    finally:
        slot_cm.__exit__(None, None, None)


def _acquire_slot():
    """拿导出互斥槽;拿不到回 429(rate_limited)+ Retry-After 头。
    Retry-After 走 HTTPException headers:全局 handler 会把头透传并把
    秒数收进信封 retry_after(main.py _http_error_handler 的 429 分支)。"""
    slot_cm = ue.export_slot()
    try:
        slot_cm.__enter__()
    except ue.ExportBusy:
        raise HTTPException(429, _BUSY_MSG, headers={"Retry-After": "30"})
    return slot_cm


def _stream_response(slot_cm, gen, *, media_type, filename):
    headers = dict(_DOWNLOAD_HEADERS)
    headers["Content-Disposition"] = f'attachment; filename="{filename}"'
    return StreamingResponse(_run_locked(slot_cm, gen),
                             media_type=media_type, headers=headers)


def _ip_stream(path, filters, table_date, fmt):
    """构造 IP 清单流;互斥槽拿不到回 429,拿到后由流收尾释放。"""
    names = ue.result_source_names(path, filters)
    header_lines = ue.header_lines(
        kind="ips", table_date=table_date,
        generated_at=_generated_at(), filters_text=_filters_text(filters),
        names=names)
    media_type, ext = _csv_response(fmt)
    gen = (_iter_csv if fmt == "csv" else _iter_txt)(header_lines, path,
                                                     filters)
    return media_type, f"ipradar-ips-{table_date}{ext}", gen


# ── 端点 ──────────────────────────────────────────────────

@router.get("/api/admin/export/status", response_model=ExportStatusOut,
            responses={**_ERRS_422_500})
async def export_status():
    status = ue.read_status()
    dates = ue.list_tables()
    return {**status, "available": bool(status.get("available")),
            "retained": dates}


@router.get("/api/admin/export/ips/count", response_model=ExportCountOut,
            responses={**_ERRS_422_500,
                       "404": {"model": ErrorEnvelope,
                               "description": _NO_TABLE_MSG}})
async def export_ips_count(filters: dict = Depends(ip_filters)):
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
async def export_ips(filters: dict = Depends(ip_filters),
                     format: str = Query(default="txt",
                                         pattern=r"^(txt|csv)$")):
    status, path, date = _require_table()
    _geo_gate(status, filters)
    slot_cm = _acquire_slot()
    media_type, filename, gen = _ip_stream(path, filters, date, format)
    return _stream_response(slot_cm, gen, media_type=media_type,
                            filename=filename)


@router.get("/api/admin/export/keys", responses={
    **_ERRS_422_500,
    "404": {"model": ErrorEnvelope, "description": _NO_TABLE_MSG},
    "429": {"model": ErrorEnvelope, "description": _BUSY_MSG},
    "200": {"description": "原始键清单文件流(txt)",
            "content": {"text/plain": {"schema": {"type": "string",
                                                  "format": "binary"}}}},
})
async def export_keys(
    key_type: str = Query(default=""),
    sources: list[str] = Query(default=[]),
):
    _require_table()   # 任务书:没有表时四个端点里除 /status 外都回 404
    # 键型闭集在 handler 里核(不交给 Query 枚举):无表 404 要先于参数 422
    if key_type not in ("domain", "url", "hash"):
        raise HTTPException(422, "key_type must be one of: domain, url, hash")
    valid = ue.key_source_names(key_type)
    if not sources:
        raise HTTPException(422, "sources is required (at least one)")
    _check_vocab("sources", sources, valid, "键清单来源名")
    slot_cm = _acquire_slot()
    filters_text = f"key_type={key_type},sources={','.join(sources)}"
    header_lines = ue.header_lines(
        kind="keys", table_date=_generated_at()[:10],
        generated_at=_generated_at(), filters_text=filters_text,
        names=sorted(set(sources)))
    today = datetime.now(timezone.utc).strftime("%Y%m%d")

    def _gen():
        for line in header_lines:
            yield f"# {line}\n"
        batch: list[str] = []
        for key in ue.iter_keys(key_type, sorted(set(sources))):
            batch.append(key)
            if len(batch) >= 5000:
                yield "\n".join(batch) + "\n"
                batch = []
        if batch:
            yield "\n".join(batch) + "\n"

    return _stream_response(slot_cm, _gen(), media_type="text/plain; charset=utf-8",
                            filename=f"ipradar-{key_type}-{today}.txt")
