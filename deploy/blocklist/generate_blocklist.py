#!/usr/bin/env python3
"""CLI 编排器 — nightly 单元表全管线(#2135 U1b):

    pre → staging → scan → geo → verify → index → publish → retention → status

    python generate_blocklist.py \
        --engine-path /app/backend --data-dir /app/data \
        --units-dir /out/blocklist-units [--max-rss-mb 256] [--asof <epoch>]

- scan:scan_units.py 调引擎 open_unit_scanner(引擎镜像必须含 #444)把
  每个单元一行写进暂存 sqlite;每批提交后量一次匿名内存,超 --max-rss-mb
  即停。扫出 0 个单元报错(照旧,#444 评审 P2-1)。
- geo:给全部恶意单地址行补 asn/country。名单 = ipdb._units_export.
  geo_source_names()(按字段算,不写死);查询只问名单里的源,融合值与
  完整查询一致(没有非地理源声明这两个字段)。先探速度(--geo-probe N,
  先空跑 50 个热身),预计分钟数超 --geo-budget-min → 整份不补,
  status.json 记 skipped/over_budget;补的途中同一道时间闸到点就停,
  记 partial。网段行、可疑行这两列保持空(2026-12-28 裁定)。
- verify:抽前 10000 个恶意单地址行,用完整查询逐列核对判定五列,
  不一致就停(GeoMismatchError;扫描之后有源被重建的地址按观测比、
  只核对没被重建的源,逻辑原样保留 —— 守「扫描器算出来的和网页查出来
  的一样」,与出不出档位文件无关)。
- index:建 units_rank 部分索引(下载排序:命中源多 → 置信度高 → 地址),
  记秒数与文件大小差。
- publish:关库,暂存文件 os.replace 成正式表,目录 fsync。
- retention:保留 --keep-days 份、总字节 ≤ 上限(缺省公式:最新一份 ×
  保留数 × 1.25 向上取整到 GiB;--max-bytes 覆盖);最新两份永不删;
  删到只剩两份还超 → retention_over_cap=true。只删 units-YYYY-MM-DD.db
  形状的文件。
- status:组装 status.json 用 ipdb._units_export 的原子写原语落盘;
  stdout 打一行 JSON 摘要(systemd 日志里看)。

拿掉的(公开导出仓退役,#2135):档位文件(emit_tiers)、manifest.json、
GitHub Release、「只测不发布」模式(--measure-only 及配套参数)。

Failure contract:ANY 阶段异常 → 关库、删本轮暂存、status.json 记
last_attempt.ok=false 与「[阶段] 错误」、table 沿用上一份、已发布的表
一个不动、退出 1。stdout 永远只有成功轮的一行摘要;进度走 stderr。

给测试留的缝:主体 run_pipeline(args, *, scan_fn=None, lookup_fn=None,
disk_usage_fn=None, clock=None),main(argv) 只解析和调用;三个 fn 缺省
就是真的,不靠打补丁。
"""
from __future__ import annotations

import argparse
import ipaddress
import json
import math
import os
import re
import shutil
import sqlite3
import sys
import time
from datetime import datetime, timezone
from pathlib import Path

sys.path[:0] = [str(Path(__file__).resolve().parent)]

import scan_units  # noqa: E402

DEFAULT_ENGINE_PATH = Path("/app/backend")

# geo 阶段核对的不一致例子上限(错误信息里带前 10 个例子)
_MISMATCH_EXAMPLES = 10
# 核对抽样的行数(设计稿 5.3:抽前 10000 个恶意单地址行,约 209 秒实测)
_VERIFY_SAMPLE = 10000
_FILL_BATCH_ROWS = 2000
_GEO_WARMUP = 50
TABLE_RE = re.compile(r"^units-(\d{4}-\d{2}-\d{2})\.db$")
GIB = 1024 ** 3


def _now_iso() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


def _ip_sort_key(ip: str) -> tuple:
    """IP 数值排序键(v4 全部在前、v6 在后;族内按数值)。"""
    addr = ipaddress.ip_address(ip)
    return (addr.version, int(addr))


class PreflightError(RuntimeError):
    """pre 阶段空间保护触发:清到只剩两份旧表仍不够放下本轮新表。"""


def _names(text: str | None) -> set[str]:
    """分号连接的源名/分类名串 → 集合(空串、NULL → 空集)。"""
    return set(text.split(";")) - {""} if text else set()


def _short(value, limit: int = 200) -> str:
    """例子里的值:repr 之后截到 limit 个字符(错误信息一行别太长)。"""
    text = repr(value)
    return text if len(text) <= limit else text[:limit] + "…"


def _sources_changed_since_scan(epochs: dict, sources) -> set[str]:
    """扫描开跑之后被重建过的源名集合。

    epochs = 扫描时钉住的各库纪元号(scan_stats.epochs,来自扫描器
    open_unit_scanner);现在的纪元号读 ptr 文件。两边不同 = 这个源在扫描
    开跑之后换过纪元,或者已经不在启用名单里 —— 下文统称「被重建过的
    源」。epochs 为空(调用方没给)→ 空集,核对保持逐列严格。"""
    from ipdb._sources._lmdb import read_ptr
    by_name = {s.name: s for s in sources}
    changed: set[str] = set()
    for name, pinned in epochs.items():
        src = by_name.get(name)
        now = ([None, None] if src is None else
               [read_ptr(src._lmdb_base), read_ptr(src._lmdb6_base)])
        if now != list(pinned):
            changed.add(name)
    return changed


class GeoMismatchError(RuntimeError):
    """verify 阶段判定核对失败。失败信息里带上:looked_up = 停下之前
    查过的 IP 数;examples = 不一致的例子(最多 _MISMATCH_EXAMPLES 条,
    每条带两边的值);verified = 其中逐列核对过的 IP 数(其余是被跳过的
    和这些不一致的);peak_rss_anon_mb = 这一段到停下时的匿名内存峰值;
    changed_sources = 扫描之后纪元变了的源;drift_skipped / drift_examples
    = 因为证据涉及这些源而只核对了一部分(或没核对)的地址数和例子。"""

    def __init__(self, message: str, *, looked_up: int,
                 examples: list[str], verified: int = 0,
                 peak_rss_anon_mb: float = 0.0,
                 changed_sources: list[str] | None = None,
                 drift_skipped: int = 0,
                 drift_examples: list[str] | None = None):
        super().__init__(message)
        self.looked_up = looked_up
        self.examples = list(examples)
        self.verified = verified
        self.peak_rss_anon_mb = peak_rss_anon_mb
        self.changed_sources = list(changed_sources or [])
        self.drift_skipped = drift_skipped
        self.drift_examples = list(drift_examples or [])


def _list_tables(units_dir: Path) -> list[tuple[str, Path, int]]:
    """表目录里的正式表,新日期在前:[(date, path, bytes), ...]。
    只认 units-YYYY-MM-DD.db 形状(临时/别的文件不碰)。"""
    out = []
    for p in units_dir.glob("units-*.db"):
        m = TABLE_RE.match(p.name)
        if m:
            try:
                out.append((m.group(1), p, p.stat().st_size))
            except OSError:
                continue
    out.sort(key=lambda t: t[0], reverse=True)
    return out


def _prune_tables(units_dir: Path, *, keep_days: int, max_bytes: int | None
                  ) -> tuple[list[str], int, bool]:
    """retention / 空间保护共用的删表逻辑。保留数 = keep_days;上限 =
    max_bytes(None = 只按份数删)。从最旧开始删,直到份数 ≤ keep_days
    且总字节 ≤ max_bytes;最新两份永不删;删到只剩两份还超 → over_cap。
    返回 (保留的日期列表(新在前), 保留合计字节数, over_cap)。"""
    tables = _list_tables(units_dir)
    over_cap = False
    while tables:
        total = sum(t[2] for t in tables)
        if len(tables) <= keep_days and (max_bytes is None
                                         or total <= max_bytes):
            break
        if len(tables) <= 2:              # 最新两份永不删
            over_cap = max_bytes is not None and total > max_bytes
            break
        tables[-1][1].unlink()            # 最旧的一份
        tables.pop()
    dates = [t[0] for t in tables]
    return dates, sum(t[2] for t in tables), over_cap


def _default_disk_free(path: Path) -> int:
    return shutil.disk_usage(path).free


def _resolve_max_bytes(args, newest_bytes: int | None) -> int | None:
    """--max-bytes 显式给就用它;否则公式:最新一份 × keep_days × 1.25
    向上取整到 GiB。没有最新一份(首跑,表还没发布)→ None(本轮先不
    按字节删,下一轮公式就有输入了)。

    出处:设计稿 §4「保留 7 份怎么清」步 2;裁决 Q6 按实测大小定
    (不拍脑袋固定一个总上限)。"""
    if args.max_bytes is not None:
        return int(args.max_bytes)
    if newest_bytes is None:
        return None
    return math.ceil(newest_bytes * args.keep_days * 1.25 / GIB) * GIB


def _schema_const() -> int:
    """status schema 版本号:优先读 _units_export.SCHEMA;引擎导入不到
    时用同一个数字的字面量(两处必须一致,#2135 U1a 契约)。"""
    try:
        from ipdb import _units_export
        return _units_export.SCHEMA
    except ImportError:
        return 1                 # 与 ipdb._units_export.SCHEMA 保持一致


def _write_status_file(units_dir: Path, status: dict) -> None:
    """原子写 status.json:优先复用 ipdb._units_export.write_status 同一
    款原语(_lmdb._write_staged:暂存 + fsync + os.replace);引擎导入
    不到(如 staging 失败、管线开跑尚未 import_engine)时回退标准库
    原子写——失败路径也得把失败写上盘(review-2145 F5)。

    不直接调 write_status(data_dir, …):它按「<数据目录>/blocklist-units」
    拼路径,而编排器的表目录是显式 --units-dir(容器里数据卷只读挂了一
    份、表经可写的 /out 进)—— 路径必须落在 --units-dir。
    ensure_ascii=True:status 只有机器和页面读(U1a read_status 固定
    utf-8 读,ASCII 转义两边都安全)。
    """
    payload = json.dumps(status, ensure_ascii=True) + "\n"
    try:
        from ipdb import _units_export
        _units_export._lmdb._write_staged(
            units_dir / "status.json", payload)
    except ImportError:
        tmp = units_dir / f"status.json.new.{os.getpid()}"
        with open(tmp, "w", encoding="utf-8") as fh:
            fh.write(payload)
            fh.flush()
            os.fsync(fh.fileno())
        os.replace(tmp, units_dir / "status.json")


def _read_prev_status(units_dir: Path) -> dict | None:
    try:
        doc = json.loads(
            (units_dir / "status.json").read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return None
    # review-2145-r2 R3:盘上不是对象(手改 / 外来文件)就当没有上一份,
    # 免得失败收尾自己在这里再炸一次、状态不更新
    return doc if isinstance(doc, dict) else None


# ── geo 阶段 ──────────────────────────────────────────────

def _geo_fill(db: sqlite3.Connection, *, asof: float, budget_min: float,
              probe_n: int, max_rss_mb: int, lookup_fn, clock,
              log=None) -> dict:
    """给全部恶意单地址行补 asn/country(设计稿 5.2、任务书 R1)。

    名单 = geo_source_names()(fields 含 asn/country_code 的启用非私源);
    空 → skipped/no_geo_sources。先探速度(空跑 50 热身 + 计时 probe_n
    个),预计分钟 > 预算 → skipped/over_budget;补值按 rowid 顺序分批
    (extract_fields 取融合后的 asn/country),每 2000 行 executemany +
    提交 + 量内存,每 20 批打一行进度(log;设计稿 5.2「每隔几批打一行」);
    时间闸到点停 → partial,跑完 → filled。
    网段行、可疑行不补(两列保持空)。"""
    started = clock()
    stats = {"state": "skipped", "reason": None, "filled": 0,
             "rows_per_second": 0.0, "projected_minutes": None,
             "seconds": 0.0}

    os.environ["IP_RADAR_POOL_CHILD"] = "1"   # 防 load_db 清旧纪元目录
    from ipdb import _units_export, load_db
    load_db()
    names = _units_export.geo_source_names()
    if not names:
        stats["reason"] = "no_geo_sources"
        return stats
    allowed = frozenset(names)
    total = db.execute(
        "SELECT COUNT(*) FROM units WHERE verdict = 'malicious'"
        " AND is_cidr = 0").fetchone()[0]
    if total == 0:
        stats["state"] = "filled"
        return stats

    def look(ip):
        return lookup_fn(ip, allowed_sources=allowed, asof=asof)

    # 探速度:前 probe_n 行,先空跑 50 个热身再计时(缓存/首查开销不进
    # 分母);预计分钟 = 总行数 ÷ 每秒行数 ÷ 60。
    probe_rows = [r[0] for r in db.execute(
        "SELECT ip FROM units WHERE verdict = 'malicious' AND is_cidr = 0"
        " ORDER BY rowid LIMIT ?", (min(probe_n, total),))]
    for ip in probe_rows[:_GEO_WARMUP]:
        look(ip)
    t0 = clock()
    for ip in probe_rows:
        look(ip)
    dt = clock() - t0
    stats["rows_per_second"] = round(len(probe_rows) / dt, 3) if dt > 0 \
        else float("inf")
    projected = total / stats["rows_per_second"] / 60 \
        if stats["rows_per_second"] else None
    # 预算比较用未取整的预计值(状态里展示的取整到 1 位小数)
    stats["projected_minutes"] = round(projected, 1) \
        if projected is not None else None
    budget_s = budget_min * 60
    if projected is not None and projected > budget_min:
        stats["reason"] = "over_budget"
        return stats

    # 补值:按 rowid 顺序分批;每批 executemany + commit + 内存自检;
    # 开跑后超过预算就停(partial),跑完是 filled。
    deadline = started + budget_s
    state = "filled"
    batches = 0
    cur = db.execute(
        "SELECT ip, rowid FROM units WHERE verdict = 'malicious'"
        " AND is_cidr = 0 ORDER BY rowid")
    peak = scan_units._current_anon_rss_mb()
    while True:
        rows = cur.fetchmany(_FILL_BATCH_ROWS)
        if not rows:
            break
        updates = []
        for ip, _rowid in rows:
            _, _, _, _, _, asn, country = \
                scan_units.extract_fields(look(ip))
            updates.append((asn, country, ip))
        db.executemany(
            "UPDATE units SET asn = ?, country = ? WHERE ip = ?", updates)
        db.commit()
        stats["filled"] += len(updates)
        batches += 1
        if log is not None and batches % 20 == 0:
            log(f"[geo] filled={stats['filled']}"
                f" elapsed_s={clock() - started:.0f}")
        peak = max(peak, scan_units._current_anon_rss_mb())
        if peak > max_rss_mb:
            raise scan_units.MemoryBudgetExceeded(
                f"geo 阶段匿名内存 {peak:.1f}MB 超过预算 {max_rss_mb}MB"
                "(load_db 之后的引擎常驻数据)")
        if len(rows) == _FILL_BATCH_ROWS and clock() > deadline:
            state = "partial"          # 已补的留着,其余不再补
            break
    stats["state"] = state
    stats["seconds"] = round(clock() - started, 3)
    return stats


def _verify(db: sqlite3.Connection, *, asof: float, max_rss_mb: int,
            epochs: dict | None, lookup_fn) -> dict:
    """verify 阶段(设计稿 5.3;原 _geo_fill_and_verify 的核对半边原样
    保留):抽前 _VERIFY_SAMPLE 个恶意单地址行(下载排序:命中源多 →
    置信度高 → 地址,与 units_rank 同链),用完整查询(allowed = enabled
    减私源)逐列核对判定五列,不一致就停 GeoMismatchError。

    扫描期间源被重建(#444 生产试跑 2026-11-25):扫描读的是开跑时钉住
    的纪元,这里 lookup() 读的是现在的纪元。对不上的地址分两种:
      - 证据(入库的 sources ∪ 查询接口的 sources)里有被重建过的源:
        按观测比,不按五列比(评审 P2-1):把被重建的源从两边去掉 ——
        没重建的指控者须都在入库 sources 里、入库 sources(去掉重建的)
        不得多出查询接口看不到的源、恶意观测的分类须都在入库 classes、
        扫描时进过恶意组的证人(良性断言或分类在入库 classes)须在
        入库 sources。满足 = 只核对了没被重建的源,计入 drift_skipped,
        不中止;入库 sources 全来自被重建源 = 本轮没有核对。
      - 其余对不上:扫描器或入库有问题,停。
    返回 {"looked_up", "verified", "drift_skipped", "drift_examples",
    "changed_sources", "elapsed_s", "peak_rss_anon_mb"}。"""
    started = time.monotonic()
    candidates = [row[0] for row in db.execute(
        "SELECT ip FROM units WHERE verdict = 'malicious' AND is_cidr = 0"
        " ORDER BY source_count DESC, confidence DESC, ip"
        f" LIMIT {_VERIFY_SAMPLE}")]
    candidates.sort(key=_ip_sort_key)     # 补查按 IP 数值序(随机读局部性)

    from ipdb import _registry
    enabled = list(_registry.enabled_sources())
    allowed = frozenset(s.name for s in enabled
                        if s.name not in _registry.private_source_names())
    # 只在 verify 开头读一次 ptr:lookup() 读的是 load_db() 这一刻开的
    # 纪元,途中再被重建也读不到新数据(复评 P3-5)。
    changed = _sources_changed_since_scan(epochs or {}, enabled)

    columns = ("verdict", "confidence", "classes", "sources", "source_count")
    mismatches: list[str] = []
    drift_examples: list[str] = []
    drift_skipped = 0
    peak_anon = scan_units._current_anon_rss_mb()
    looked_up = 0
    for ip in candidates:
        if looked_up % 500 == 0 and looked_up:
            peak_anon = max(peak_anon, scan_units._current_anon_rss_mb())
            if peak_anon > max_rss_mb:
                raise scan_units.MemoryBudgetExceeded(
                    f"verify 阶段匿名内存 {peak_anon:.1f}MB 超过预算 "
                    f"{max_rss_mb}MB")
        looked_up += 1
        result = lookup_fn(ip, allowed_sources=allowed, asof=asof)
        computed = scan_units.extract_fields(result)[:5]
        stored = db.execute(
            "SELECT verdict, confidence, classes, sources, source_count"
            " FROM units WHERE ip = ?", (ip,)).fetchone()
        parts = [f"{name} 入库={_short(old)} 查询接口={_short(new)}"
                 for name, old, new in zip(columns, stored, computed)
                 if old != new]
        if parts:
            stored_sources = _names(stored[3])
            stored_classes = _names(stored[2])
            rebuilt = (stored_sources | _names(computed[3])) & changed
            if rebuilt:
                # 证据里有被重建过的源:只核对没被重建的那部分(按观测比)
                kept = _registry.collect(ip,
                                         allowed_sources=allowed - changed)
                accusers = {o.source for o in kept.observations
                            if o.verdict == "malicious"}
                witnesses = {o.source for o in kept.observations
                             if o.verdict != "malicious"}
                kept_types = {o.classification_type
                              for o in kept.observations
                              if o.verdict == "malicious"
                              and o.classification_type}
                # 扫描时进过恶意组的证人(复评 P3-1):良性断言会注进每个
                # 指控组;分类在入库 classes 里的证人,所在的组扫描时是
                # 恶意组 —— 这两种证人扫描时都该进入库 sources
                missing = {
                    o.source for o in kept.observations
                    if o.verdict != "malicious"
                    and (o.verdict == "benign"
                         or o.classification_type in stored_classes)
                    and o.source not in stored_sources - changed}
                if (accusers <= stored_sources - changed
                        and stored_sources - changed <= accusers | witnesses
                        and kept_types <= stored_classes
                        and not missing):
                    drift_skipped += 1
                    note = ("入库证据全部来自被重建的源,本轮没有核对"
                            if not stored_sources - changed
                            else "只核对了没被重建的源")
                    drift_examples.append(
                        f"{ip}: {'; '.join(parts)}"
                        f"(涉及被重建的源: {', '.join(sorted(rebuilt))};{note})")
                    continue
            mismatches.append(f"{ip}: {'; '.join(parts)}")
            if len(mismatches) >= _MISMATCH_EXAMPLES:
                break
    peak_anon = max(peak_anon, scan_units._current_anon_rss_mb())
    if mismatches:
        raise GeoMismatchError(
            "verify 阶段判定核对失败:扫描入库值与查询接口不一致(停下前查了"
            f"{looked_up} 个,列出前 {len(mismatches)} 例)—— "
            + "; ".join(mismatches),
            looked_up=looked_up, examples=mismatches,
            verified=looked_up - drift_skipped - len(mismatches),
            peak_rss_anon_mb=peak_anon,
            changed_sources=sorted(changed), drift_skipped=drift_skipped,
            drift_examples=drift_examples[:_MISMATCH_EXAMPLES])
    return {"looked_up": looked_up,
            "verified": looked_up - drift_skipped,
            "drift_skipped": drift_skipped,
            "drift_examples": drift_examples[:_MISMATCH_EXAMPLES],
            "changed_sources": sorted(changed),
            "elapsed_s": time.monotonic() - started,
            "peak_rss_anon_mb": peak_anon}


# ── 探速开关(--geo-probe-only)────────────────────────────

def _probe_only(args, clock=time.monotonic) -> int:
    """只量速度不建表:--probe-ips 文件一行一个地址,打印每秒行数,退出 0;
    表目录里一个文件都不碰(上线前在服务器单独量 R1 用)。"""
    ips = [line.strip() for line in
           Path(args.probe_ips).read_text(encoding="utf-8").splitlines()
           if line.strip() and not line.startswith("#")]
    os.environ["IP_RADAR_DATA_DIR"] = str(args.data_dir)
    scan_units.import_engine(args.data_dir, Path(args.engine_path))
    os.environ["IP_RADAR_POOL_CHILD"] = "1"
    from ipdb import _units_export, load_db
    load_db()
    names = _units_export.geo_source_names()
    if not names or not ips:
        print(json.dumps({"probe_only": True, "ips": 0,
                          "rows_per_second": 0.0,
                          "reason": "no_geo_sources" if not names
                          else None}))
        return 0
    allowed = frozenset(names)
    from ipdb import lookup

    def look2(ip):
        return lookup(ip, allowed_sources=allowed,
                      asof=float(args.asof) if args.asof is not None
                      else time.time()).to_dict()

    for ip in ips[:_GEO_WARMUP]:
        look2(ip)
    t0 = clock()
    for ip in ips:
        look2(ip)
    dt = clock() - t0
    rps = len(ips) / dt if dt > 0 else float("inf")
    print(json.dumps({"probe_only": True, "ips": len(ips),
                      "rows_per_second": round(rps, 3),
                      "seconds": round(dt, 3)}))
    return 0


# ── 九阶段主体 ────────────────────────────────────────────

def run_pipeline(args, *, scan_fn=None, lookup_fn=None, disk_usage_fn=None,
                 clock=None) -> int:
    """跑一遍九阶段;返回退出码。scan_fn/lookup_fn/disk_usage_fn/clock
    缺省就是真的(测试注入缝,不靠打补丁)。

    - scan_fn(data_dir, db, *, asof, log, max_rss_mb) → stats dict
    - lookup_fn(ip, *, allowed_sources, asof) → dict(lookup 结果已 to_dict)
    - disk_usage_fn(path) → 该路径所在盘的剩余字节
    - clock() → 单调秒(geo 预算闸用;asof 不走它,--asof 或 time.time())
    """
    scan_fn = scan_fn or (lambda data_dir, db, **kw:
                          scan_units.scan_units(data_dir, db, **kw))
    if lookup_fn is None:
        # 惰性导入:真 lookup 要等 import_engine 把 backend 挂进 sys.path
        # (staging 阶段);在这里提前 import 会让独立子进程直接炸。
        def _default_lookup(ip, **kw):
            from ipdb import lookup as _ipdb_lookup
            return _ipdb_lookup(ip, **kw).to_dict()
        lookup_fn = _default_lookup
    disk_usage_fn = disk_usage_fn or _default_disk_free
    clock = clock or time.monotonic

    units_dir = Path(args.units_dir)
    staging = units_dir / ".staging"
    started = time.monotonic()
    started_at = _now_iso()
    asof = float(args.asof) if args.asof is not None else time.time()
    # 表名日期 = 开跑那一刻的 UTC 日期(墙钟;--asof 只是判定钟锚,
    # 不是日期 —— 补跑旧钟锚的表也落在今晚的名字里)。
    run_date = _utc_date(time.time())
    stage = "pre"
    stage_s: dict = {}
    stage_started = started
    scan_stats: dict | None = None
    verify_stats: dict | None = None
    geo_stats: dict | None = None
    db: sqlite3.Connection | None = None
    staging_db = staging / f"units-{run_date}.db"

    def _log(msg: str) -> None:
        print(msg, file=sys.stderr, flush=True)

    # 开跑即写一次「正在扫」状态(review-2145 F4,主会话选 a):
    # finished_at 空 = 正在扫;table/available/retained/max_bytes 沿用
    # 上一份文件,没有上一份就 table=null、available=false。写失败只
    # 告警,不拦本轮(scan timer 8h 超时被杀时,读者至少知道开跑过)。
    try:
        units_dir.mkdir(parents=True, exist_ok=True)
        prev = _read_prev_status(units_dir) or {}
        prev_avail = prev.get("available")
        _write_status_file(units_dir, {
            "schema": _schema_const(),
            "generated_at": _now_iso(),
            "available": prev_avail if isinstance(prev_avail, bool)
            else False,
            "error": None,
            "last_attempt": {"started_at": started_at,
                             "finished_at": None, "ok": None,
                             "stage": "scan", "error": None},
            "table": prev.get("table"),
            "retained": prev.get("retained", []),
            "counts": prev.get("counts"),   # 沿上一份:失败路径还要引用
            "keep_days": args.keep_days,
            "max_bytes": prev.get("max_bytes"),
            "retention_over_cap": bool(prev.get("retention_over_cap")),
        })
    except Exception as exc0:
        _log(f"[status] WARNING: 开跑状态没写上: {exc0}")

    try:
        # pre:表目录建好;清陈旧暂存;空间保护(剩余 < 上一份 × 2 → 先
        # 清到剩 2 份再看,仍不够记失败、不扫)。
        units_dir.mkdir(parents=True, exist_ok=True)
        shutil.rmtree(staging, ignore_errors=True)
        tables = _list_tables(units_dir)
        prev_bytes = tables[0][2] if tables else GIB
        if disk_usage_fn(units_dir) < prev_bytes * 2:
            _prune_tables(units_dir, keep_days=2, max_bytes=None)
            tables = _list_tables(units_dir)
            if disk_usage_fn(units_dir) < prev_bytes * 2:
                raise PreflightError(
                    f"磁盘剩余空间不足(需要上一份表的 2 倍 ≈ "
                    f"{prev_bytes * 2 / GIB:.1f} GiB,清到只剩两份旧表后"
                    f"仍不够),本轮不扫")
        stage_s["pre"] = round(time.monotonic() - stage_started, 3)
        stage_started = time.monotonic()

        # staging:日期 = 开跑那一刻的 UTC 日期;暂存库执行 UNITS_DDL
        # (从 ipdb._units_export 导入,不抄一份)。
        stage = "staging"
        staging.mkdir(parents=True, exist_ok=True)
        if staging_db.exists():
            staging_db.unlink()           # 同晚重跑覆盖
        # 旗标即真相:显式 --data-dir 覆盖任何继承的 IP_RADAR_DATA_DIR。
        os.environ["IP_RADAR_DATA_DIR"] = str(args.data_dir)
        scan_units.import_engine(args.data_dir, Path(args.engine_path))
        from ipdb import _units_export
        db = sqlite3.connect(staging_db)
        db.execute(_units_export.UNITS_DDL)
        db.commit()
        stage_s["staging"] = round(time.monotonic() - stage_started, 3)
        stage_started = time.monotonic()

        # scan:照旧;预算是整轮的(扫描段与补值段同一个 --max-rss-mb,
        # #1513)。
        stage = "scan"
        scan_stats = scan_fn(args.data_dir, db, asof=asof, log=_log,
                             max_rss_mb=args.max_rss_mb)
        if scan_stats["units_total"] == 0:
            raise scan_units.ScanUnitsError(
                "扫描出 0 个单元,不出表——先查数据卷有没有挂对、"
                "引擎数据目录是不是空的(生产约 553 万个单元)")
        stage_s["scan"] = round(time.monotonic() - stage_started, 3)
        stage_started = time.monotonic()
        _log(f"[scan] units_total={scan_stats['units_total']}"
             f" malicious={scan_stats['malicious']}"
             f" records_total={scan_stats['records_total']}"
             f" peak_rss_anon_mb={scan_stats['peak_rss_anon_mb']:.1f}"
             f" elapsed_s={scan_stats['elapsed_s']:.1f}")

        # geo:全部恶意单地址行补国家 / ASN(有预算,超了整份不补)。
        stage = "geo"
        geo_stats = _geo_fill(db, asof=asof, budget_min=args.geo_budget_min,
                              probe_n=args.geo_probe,
                              max_rss_mb=args.max_rss_mb,
                              lookup_fn=lookup_fn, clock=clock, log=_log)
        stage_s["geo"] = round(time.monotonic() - stage_started, 3)
        stage_started = time.monotonic()
        _log(f"[geo] state={geo_stats['state']}"
             f" reason={geo_stats['reason']}"
             f" filled={geo_stats['filled']}"
             f" rows_per_second={geo_stats['rows_per_second']}"
             f" projected_minutes={geo_stats['projected_minutes']}")

        # verify:抽前 10000 恶意单地址行,完整查询逐列核对判定五列。
        stage = "verify"
        verify_stats = _verify(db, asof=asof, max_rss_mb=args.max_rss_mb,
                               epochs=scan_stats["epochs"],
                               lookup_fn=lookup_fn)
        stage_s["verify"] = round(time.monotonic() - stage_started, 3)
        stage_started = time.monotonic()
        _log(f"[verify] looked_up={verify_stats['looked_up']}"
             f" verified={verify_stats['verified']}"
             f" drift_skipped={verify_stats['drift_skipped']}"
             f" changed_sources="
             f"{','.join(verify_stats['changed_sources']) or '-'}")

        # index:下载排序的部分索引;记秒数与文件大小差(index_bytes)。
        stage = "index"
        size_before = staging_db.stat().st_size
        db.execute(_units_export.UNITS_INDEX_DDL)
        db.commit()
        index_bytes = staging_db.stat().st_size - size_before
        stage_s["index"] = round(time.monotonic() - stage_started, 3)
        stage_started = time.monotonic()
        _log(f"[index] index_bytes={index_bytes}"
             f" elapsed_s={stage_s['index']}")

        # publish:关库 → os.replace 暂存成正式表 → 目录 fsync。
        stage = "publish"
        counts = {
            "units": db.execute(
                "SELECT COUNT(*) FROM units").fetchone()[0],
            "malicious": db.execute(
                "SELECT COUNT(*) FROM units WHERE verdict = 'malicious'"
            ).fetchone()[0],
            "malicious_single_ip": db.execute(
                "SELECT COUNT(*) FROM units WHERE verdict = 'malicious'"
                " AND is_cidr = 0").fetchone()[0],
            "cidr_units": db.execute(
                "SELECT COUNT(*) FROM units WHERE is_cidr = 1").fetchone()[0],
            "units_v6": db.execute(
                "SELECT COUNT(*) FROM units WHERE is_v6 = 1").fetchone()[0],
        }
        db.close()
        db = None
        final_db = units_dir / staging_db.name
        os.replace(staging_db, final_db)
        fd = os.open(units_dir, os.O_RDONLY)
        try:
            os.fsync(fd)
        finally:
            os.close(fd)
        stage_s["publish"] = round(time.monotonic() - stage_started, 3)
        stage_started = time.monotonic()

        # retention(只在成功轮跑):份数 ≤ keep_days 且总字节 ≤ 上限;
        # 最新两份永不删。
        stage = "retention"
        max_bytes = _resolve_max_bytes(args, final_db.stat().st_size)
        retained, retained_bytes, over_cap = _prune_tables(
            units_dir, keep_days=args.keep_days, max_bytes=max_bytes)
        stage_s["retention"] = round(time.monotonic() - stage_started, 3)
        if over_cap:
            _log(f"[retention] WARNING: 表目录总字节 {retained_bytes} 超过"
                 f"上限 {max_bytes},已删到只剩最新两份仍超"
                 "(retention_over_cap=true)")

        # status:组装 status.json 原子写;stdout 打一行 JSON 摘要。
        stage = "status"
        table_date = staging_db.name[len("units-"):-len(".db")]
        status = {
            "schema": _units_export.SCHEMA,
            "generated_at": _now_iso(),
            "available": True,
            "error": None,
            "last_attempt": {"started_at": started_at,
                             "finished_at": _now_iso(), "ok": True,
                             "stage": "status", "error": None},
            "table": {"date": table_date, "file": staging_db.name,
                      "bytes": final_db.stat().st_size,
                      "index_bytes": index_bytes,
                      "geo": {k: geo_stats[k] for k in
                              ("state", "reason", "filled",
                               "rows_per_second", "projected_minutes",
                               "seconds")}},
            "retained": retained,
            "retained_bytes": retained_bytes,
            "keep_days": args.keep_days,
            "max_bytes": max_bytes,
            "retention_over_cap": over_cap,
            "counts": counts,
            "asof": asof,
            "epochs": scan_stats["epochs"],
            "scan_stats": scan_stats,
            "elapsed_s": {"scan": stage_s.get("scan"),
                          "geo": stage_s.get("geo"),
                          "verify": stage_s.get("verify"),
                          "index": stage_s.get("index"),
                          "total": round(time.monotonic() - started, 3)},
            "peak_rss_mb": round(scan_units._current_rss_mb(), 1),
        }
        _write_status_file(units_dir, status)
        print(json.dumps({
            "table": status["table"]["file"],
            "bytes": status["table"]["bytes"],
            "geo": status["table"]["geo"],
            "counts": counts,
            "retained": retained,
            "retention_over_cap": over_cap,
        }, ensure_ascii=False))
        return 0
    except Exception as exc:              # 任何阶段:响亮失败,不碰已发布表
        if db is not None:
            try:
                db.close()
            except Exception:
                pass
        shutil.rmtree(staging, ignore_errors=True)   # 本轮暂存,删干净
        error = f"[{stage}] {type(exc).__name__}: {exc}"
        prev = _read_prev_status(units_dir) or {}
        prev_table = prev.get("table")
        if not isinstance(prev_table, dict):    # review-2145-r2 R3
            prev_table = None
        prev_file = prev_table.get("file") if prev_table else None
        if prev_table and (not prev_file
                           or not (units_dir / prev_file).exists()):
            prev_table = None    # 旧文件没了(或键为空)→ 不留空壳 table
        tables = _list_tables(units_dir)
        status = {
            "schema": _schema_const(),
            "generated_at": _now_iso(),
            "available": bool(tables),
            "error": error,
            "last_attempt": {"started_at": started_at,
                             "finished_at": _now_iso(), "ok": False,
                             "stage": stage, "error": error},
            "table": prev_table,
            "retained": [t[0] for t in tables],
            "retained_bytes": sum(t[2] for t in tables),
            "keep_days": args.keep_days,
            "max_bytes": prev.get("max_bytes"),   # 沿上一份,不随失败夜跳 None
            "retention_over_cap": bool(prev.get("retention_over_cap")),
            "counts": prev.get("counts") if prev_table else None,
            "asof": asof,
            "epochs": (scan_stats or {}).get("epochs", {}),
            "scan_stats": scan_stats,
            "elapsed_s": {"scan": stage_s.get("scan"),
                          "geo": stage_s.get("geo"),
                          "verify": stage_s.get("verify"),
                          "index": stage_s.get("index"),
                          "total": round(time.monotonic() - started, 3)},
            "peak_rss_mb": round(scan_units._current_rss_mb(), 1),
        }
        try:
            _write_status_file(units_dir, status)
        except Exception as exc2:         # 连状态文件都写不下去了
            _log(f"[status] WARNING: status.json write failed: {exc2}")
        _log(f"[error] {error}")
        return 1


def _utc_date(epoch: float) -> str:
    return datetime.fromtimestamp(epoch, tz=timezone.utc).strftime("%Y-%m-%d")


def _parse_args(argv: list[str] | None = None) -> argparse.Namespace:
    p = argparse.ArgumentParser(
        description="Nightly ip-radar units table: scan engine LMDB shards "
                    "in key order → fill asn/country for all malicious "
                    "single-address rows within a time budget → verify → "
                    "index → publish units-<date>.db → prune old tables → "
                    "write status.json.")
    p.add_argument("--engine-path", type=Path, default=DEFAULT_ENGINE_PATH,
                   help=f"ip-radar backend repo path (default: "
                        f"{DEFAULT_ENGINE_PATH}); imported read-only; the "
                        f"engine must contain #444 (ipdb._scan)")
    p.add_argument("--data-dir", type=Path, required=True,
                   help="engine LMDB data dir (IP_RADAR_DATA_DIR), mounted "
                        "read-only")
    p.add_argument("--units-dir", type=Path, default=None,
                   help="units-table directory (units-<date>.db + "
                        "status.json live here), writable; not needed "
                        "for --geo-probe-only")
    p.add_argument("--asof", type=float, default=None,
                   help="verdict time anchor in epoch seconds (default: "
                        "now at startup); pinned once, used by the scan "
                        "fusion, the geo lookups AND the verify lookups")
    p.add_argument("--max-rss-mb", type=int, default=256,
                   help="anonymous-RSS budget in MB for the scan and geo "
                        "stages (smaps_rollup `Anonymous:` line; unreadable"
                        " -> ru_maxrss fallback with a warning); exceeding "
                        "aborts the run (default: 256)")
    p.add_argument("--keep-days", type=int, default=7,
                   help="how many nightly tables to keep (default: 7); "
                        "the newest two are never deleted")
    p.add_argument("--max-bytes", type=int, default=None,
                   help="retention cap in bytes (default: newest table "
                        "bytes x keep-days x 1.25, rounded up to GiB)")
    p.add_argument("--geo-probe", type=int, default=2000,
                   help="geo stage speed probe size in rows (default: "
                        "2000; 50 warm-up lookups excluded)")
    p.add_argument("--geo-budget-min", type=float, default=90,
                   help="time budget in minutes for filling asn/country "
                        "(default: 90); projected > budget -> the whole "
                        "table ships without geo (status geo.state="
                        "skipped); running out mid-fill -> partial")
    p.add_argument("--geo-probe-only", action="store_true",
                   help="measure geo lookup speed only: requires "
                        "--probe-ips <file> (one address per line); prints "
                        "rows_per_second as JSON, writes no files, exits 0")
    p.add_argument("--probe-ips", type=Path, default=None,
                   help="address list for --geo-probe-only")
    args = p.parse_args(argv)
    if args.geo_probe_only:
        if not args.probe_ips:
            p.error("--geo-probe-only 需要 --probe-ips <文件>")
    elif args.units_dir is None:
        p.error("--units-dir 是必填(探速模式 --geo-probe-only 除外)")
    return args


def main(argv: list[str] | None = None) -> int:
    args = _parse_args(argv)
    if args.geo_probe_only:
        return _probe_only(args)
    return run_pipeline(args)


if __name__ == "__main__":
    raise SystemExit(main())
