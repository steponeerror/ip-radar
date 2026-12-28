"""#2135 U1b 集成测试 —— 编排器九阶段(pre → staging → scan → geo →
verify → index → publish → retention → status)。

夹具(conftest):三个真源类(dataplane / turris_greylist 威胁类 +
danmeuk_tor 资产类)在临时目录写原始文件 + rebuild() → 正版纪元/ptr
LMDB 分片。子进程用例(sys.executable generate_blocklist.py)从外面
观察退出码、stdout/stderr、落盘产物 —— systemd 看到什么就测什么;
进程内用例走 run_pipeline 的注入缝(scan_fn / lookup_fn /
disk_usage_fn / clock),不靠打补丁。

拿掉的东西随档位文件一起删(#2135):档位文件、manifest.json、
「只测不发布」模式不再有任何测试面。
"""
import json
import os
import sqlite3
import subprocess
import sys
from pathlib import Path

import pytest

import generate_blocklist as gb      # noqa: E402
import scan_units as su              # noqa: E402

from conftest import (ASOF, BLOCKLIST_DIR, ENGINE_BACKEND,  # noqa: E402
                      MALICIOUS_TOTAL, SINGLE_MALICIOUS_POOL, TURRIS_ROWS,
                      UNIVERSE_TOTAL, _args)

CLI = BLOCKLIST_DIR / "generate_blocklist.py"


def _utc_today() -> str:
    from datetime import datetime, timezone
    return datetime.now(tz=timezone.utc).strftime("%Y-%m-%d")


def _run_cli(*flags: str, timeout: int = 180,
             extra_env: dict | None = None) -> subprocess.CompletedProcess:
    # 真实 sys.executable;环境不泄漏 IP_RADAR_DATA_DIR(旗标即真相)
    env = {k: v for k, v in os.environ.items()
           if k not in ("IP_RADAR_DATA_DIR", "IPRADAR_API_KEY")}
    env.update(extra_env or {})
    return subprocess.run(
        [sys.executable, str(CLI), *map(str, flags)],
        capture_output=True, text=True, cwd=BLOCKLIST_DIR, env=env,
        timeout=timeout)


# ── 进程内注入缝的素材 ────────────────────────────────────

_MERGE = {"value": None, "confidence": 0, "algorithm": "voting",
          "sources": []}


def _canned_row(row, asn=None, country=None):
    """LookupResult.to_dict() 形状的假行(geo 补值 / verify 对拍用)。
    row = _fake_scan 的行元组;判定五列与入库值一致,asn/country 可覆盖
    (不覆盖时走 merged 字段缺省)。"""
    ip, _v6, _cidr, verdict, confidence, classes, sources, source_count = row
    def merge(value):
        return {**_MERGE, "value": value}
    threat = {"verdict": verdict, "confidence": confidence, "types": [],
              "is_cdn": False, "first_hand_source_count": source_count}
    cls = {classes: {"type": classes, "verdict": "malicious",
                     "detected": verdict == "malicious",
                     "confidence": confidence, "algorithm": "logodds",
                     "corroborated": False, "reporter_total": source_count,
                     "verdict_conflict": False, "has_archive": False,
                     "malware_names": [], "details": [],
                     "sources": [{"source": s, "value": True,
                                  "reliability": 0.9,
                                  "authoritative": False}
                                 for s in sources.split(";")]}}
    return {"ip": ip, "country": merge(country or "US"),
            "city": merge(None),
            "city_zh": None, "location": None, "asn": merge(asn or "64512"),
            "as_name": merge("TEST AS"), "ip_range": merge(None),
            "is_isp": False, "threat": threat,
            "classifications": cls, "attributes": {}, "is_reserved": False}


def _fake_scan(rows):
    """假扫描段:把行写进 caller 已建好的 units 表,返回真形状的 stats。
    rows = [(ip, is_v6, is_cidr, verdict, confidence, classes, sources,
    source_count), ...](asn/country 由 geo 阶段补)。"""
    def scan_fn(data_dir, db, *, asof, log, max_rss_mb):
        db.executemany(
            "INSERT INTO units(ip, is_v6, is_cidr, last_seen, first_seen,"
            " verdict, confidence, classes, sources, source_count, asn,"
            " country) VALUES (?, ?, ?, NULL, NULL, ?, ?, ?, ?, ?, NULL,"
            " NULL)", rows)
        db.commit()
        malicious = sum(1 for r in rows if r[3] == "malicious")
        return {"units_total": len(rows), "units_v4": 0, "units_v6": 0,
                "units_single": 0, "units_cidr": 0, "scanner_units": {},
                "malicious": malicious, "records_total": 0,
                "skipped_anomalies": 0, "anomalous_records": 0,
                "skipped_geo_sources": [], "elapsed_s": 0.1,
                "peak_rss_anon_mb": 1.0, "epochs": {}, "asof": asof}
    return scan_fn


def _fake_lookup(rows_by_ip):
    """假补值段:按 ip 返回罐头行(allowed_sources / asof 照收)。"""
    calls = {"n": 0}

    def lookup_fn(ip, *, allowed_sources, asof):
        calls["n"] += 1
        return rows_by_ip[ip]
    lookup_fn.calls = calls
    return lookup_fn


class _StepClock:
    """按调用次序吐预设值的假单调钟(geo 预算闸的注入缝)。"""

    def __init__(self, values):
        self.values = list(values)
        self.calls = 0

    def __call__(self):
        self.calls += 1
        return self.values[min(self.calls - 1, len(self.values) - 1)]


def _geo_source_registered(engine_env):
    """注册一个声明了 asn/country_code 字段的空源,让
    geo_source_names() 非空(补值走注入的 lookup_fn,这个源不用有数据)。
    装载/恢复走正门 install_sources(engine_env 夹具收尾恢复)。"""
    from ipdb import _registry
    from ipdb._sources._base import IpListSource

    class _GeoFake(IpListSource):
        name = "geo_fake"
        category = "threat"
        url = ""
        filename = "geo_fake.txt"
        fields = ("asn", "country_code")
        classification_type = "geo"
        verdict = "malicious"
        reliability = 0.6
        stale_days = 1

    inst = _GeoFake(engine_env["data_dir"])
    (engine_env["data_dir"] / "geo_fake.txt").write_text(
        "", encoding="utf-8")
    inst.rebuild()
    inst._set_reader4(None, False)
    inst._set_reader6(None, False)
    _registry.install_sources(engine_env["insts"] + [inst])
    return inst


def _status(units_dir):
    return json.loads(
        (Path(units_dir) / "status.json").read_text(encoding="utf-8"))


# ── 测试 3:子进程端到端一轮 ──

def test_cli_end_to_end_publishes_table_and_status(engine_env, tmp_path):
    units_dir = tmp_path / "blocklist-units"
    proc = _run_cli("--engine-path", ENGINE_BACKEND,
                    "--data-dir", engine_env["data_dir"],
                    "--units-dir", units_dir, "--asof", str(int(ASOF)))

    assert proc.returncode == 0, f"stderr:\n{proc.stderr[-4000:]}"
    date = _utc_today()
    final = units_dir / f"units-{date}.db"
    assert final.exists()
    # 暂存目录收尾成空(publish 后 .staging 留空目录,内容已换名出去)
    assert not any((units_dir / ".staging").iterdir())
    # stdout 最后一行是 JSON 摘要
    summary = json.loads(proc.stdout.strip().splitlines()[-1])
    assert summary["table"] == final.name

    status = _status(units_dir)
    assert status["schema"] == 1
    assert status["available"] is True and status["error"] is None
    assert status["last_attempt"]["ok"] is True
    assert status["retained"] == [date]
    counts = status["counts"]
    assert counts["malicious"] == MALICIOUS_TOTAL == 6
    assert counts["malicious_single_ip"] == SINGLE_MALICIOUS_POOL == 4
    assert counts["cidr_units"] == 2
    assert counts["units_v6"] == 2
    assert counts["units"] == UNIVERSE_TOTAL == 7
    # 子进程里 registry 装的是全部源类(引擎导入即注册,不看数据目录
    # 有没有文件),geo 名单非空 → 补值段真跑:这些夹具 IP 在空引擎里
    # 查不到任何东西,判定核对走「证据全部来自被重建源」的观测比,
    # asn/country 保持空。4 行计 filled,值是空。
    geo = status["table"]["geo"]
    assert geo["state"] == "filled"
    assert geo["filled"] == counts["malicious_single_ip"]
    assert status["table"]["date"] == date
    assert status["table"]["bytes"] > 0
    assert status["table"]["index_bytes"] > 0
    for key in ("scan", "verify", "index", "total"):
        assert status["elapsed_s"][key] > 0
    assert status["peak_rss_mb"] > 0
    assert status["asof"] == ASOF


def test_cli_local_anchor_data_dir_flag_drives_registry(engine_env, tmp_path):
    """--data-dir 旗标是引擎 registry 的唯一数据来源:父进程即便泄漏了
    别的 IP_RADAR_DATA_DIR,子进程也按旗标走(7 单元宇宙,而非别的)。"""
    units_dir = tmp_path / "out2"
    env = {"IP_RADAR_DATA_DIR": "/nonexistent-data-dir"}
    proc = _run_cli("--engine-path", ENGINE_BACKEND,
                    "--data-dir", engine_env["data_dir"],
                    "--units-dir", units_dir, "--asof", str(int(ASOF)),
                    extra_env=env)
    assert proc.returncode == 0, f"stderr:\n{proc.stderr[-4000:]}"
    assert _status(units_dir)["counts"]["units"] == UNIVERSE_TOTAL


# ── 测试 4:保留 7 份 ──

def test_retention_keeps_seven_tables(engine_env, tmp_path):
    units_dir = tmp_path / "blocklist-units"
    units_dir.mkdir()
    for i in range(1, 10):                    # 9 份假旧表(2020-01-01 起)
        (units_dir / f"units-2020-01-{i:02d}.db").write_bytes(b"x" * 1024)
    (units_dir / "status.json").write_text("{}", encoding="utf-8")

    rc = gb.run_pipeline(_args(units_dir, engine_env["data_dir"]))

    assert rc == 0
    status = _status(units_dir)
    assert len(status["retained"]) == 7
    today = _utc_today()
    assert status["retained"][0] == today          # 新表在最前
    # 最新两份永不删:今晚的 + 最新的假旧表(2020-01-09)
    assert "2020-01-09" in status["retained"]
    # 最旧三份的文件没了
    for gone in ("2020-01-01", "2020-01-02", "2020-01-03"):
        assert not (units_dir / f"units-{gone}.db").exists()
    assert len(list(units_dir.glob("units-*.db"))) == 7


# ── 测试 5:字节上限 ──

def test_retention_cap_drops_to_two_and_flags_over_cap(engine_env, tmp_path):
    units_dir = tmp_path / "blocklist-units"
    units_dir.mkdir()
    for i in range(1, 6):                     # 5 份各 1 KiB 的假旧表
        (units_dir / f"units-2020-02-{i:02d}.db").write_bytes(b"x" * 1024)

    rc = gb.run_pipeline(_args(units_dir, engine_env["data_dir"],
                               max_bytes=2048))

    assert rc == 0
    status = _status(units_dir)
    assert status["retention_over_cap"] is True
    assert len(status["retained"]) == 2       # 只剩最新两份
    assert len(list(units_dir.glob("units-*.db"))) == 2


# ── 测试 6:失败轮不碰已发布的表 ──

def test_failed_round_keeps_published_table(engine_env, tmp_path):
    units_dir = tmp_path / "blocklist-units"
    units_dir.mkdir()
    good = units_dir / "units-2020-01-01.db"
    good.write_bytes(b"x" * 1024)
    (units_dir / "status.json").write_text(json.dumps({
        "table": {"date": "2020-01-01", "file": good.name,
                  "bytes": 1024, "index_bytes": 0,
                  "geo": {"state": "skipped", "reason": "no_geo_sources",
                          "filled": 0, "rows_per_second": 0.0,
                          "projected_minutes": None, "seconds": 0.0}},
        "counts": {"units": 1},
    }), encoding="utf-8")

    def boom(data_dir, db, **kwargs):
        raise su.ScanUnitsError("炸了")

    rc = gb.run_pipeline(_args(units_dir, "unused"), scan_fn=boom)

    assert rc == 1
    status = _status(units_dir)
    assert status["last_attempt"]["ok"] is False
    assert status["error"].startswith("[scan]")
    assert "炸了" in status["error"]
    assert status["table"]["date"] == "2020-01-01"     # 沿用上一份
    assert good.exists()                               # 好表还在
    assert not (units_dir / ".staging").exists()       # 暂存清空
    assert status["retained"] == ["2020-01-01"]
    assert status["counts"] == {"units": 1}


def test_failed_round_survives_non_dict_prev_status(engine_env, tmp_path):
    """review-2145-r2 R3:盘上 status.json 不是对象(手改 / 外来文件)时,
    失败收尾自己不能再炸——头注承诺「任何阶段异常 → status.json 记
    last_attempt.ok=false」。"""
    units_dir = tmp_path / "blocklist-units"
    units_dir.mkdir()
    (units_dir / "status.json").write_text("[1]", encoding="utf-8")

    def boom(data_dir, db, **kwargs):
        raise su.ScanUnitsError("炸了")

    rc = gb.run_pipeline(_args(units_dir, "unused"), scan_fn=boom)

    assert rc == 1
    status = _status(units_dir)
    assert status["last_attempt"]["ok"] is False
    assert status["error"].startswith("[scan]")
    assert status["table"] is None


# ── 测试 7:空间保护 ──

def test_space_guard_single_table_no_room_fails_without_deleting(
        engine_env, tmp_path):
    units_dir = tmp_path / "blocklist-units"
    units_dir.mkdir()
    (units_dir / "units-2020-01-01.db").write_bytes(b"x" * 1024)

    rc = gb.run_pipeline(_args(units_dir, engine_env["data_dir"]),
                         disk_usage_fn=lambda path: 0)

    assert rc == 1
    status = _status(units_dir)
    assert status["error"].startswith("[pre]")
    assert "剩余空间" in status["error"]
    # 只有那份表,不因空间不足被删
    assert (units_dir / "units-2020-01-01.db").exists()
    assert status["retained"] == ["2020-01-01"]


def test_space_guard_prunes_to_two_then_proceeds(engine_env, tmp_path):
    units_dir = tmp_path / "blocklist-units"
    units_dir.mkdir()
    for i in range(1, 6):
        (units_dir / f"units-2020-03-{i:02d}.db").write_bytes(b"x" * 1024)
    calls = {"n": 0}

    def disk_usage_fn(path):
        calls["n"] += 1
        return 0 if calls["n"] == 1 else 1 << 40    # 第一次不够,清完够

    rc = gb.run_pipeline(_args(units_dir, engine_env["data_dir"]),
                         disk_usage_fn=disk_usage_fn)

    assert rc == 0
    status = _status(units_dir)
    # 清完还够 → 只清到 2 份(2020-03-05 + 03-04)就继续扫,新表落地共 3 份
    assert sorted(status["retained"]) == \
        sorted([_utc_today(), "2020-03-05", "2020-03-04"])
    assert len(list(units_dir.glob("units-*.db"))) == 3


# ── 测试 8:零单元不出表 ──

def test_zero_units_refuses_to_publish(tmp_path):
    units_dir = tmp_path / "blocklist-units"

    def zero(data_dir, db, **kwargs):
        return {"units_total": 0, "malicious": 0, "epochs": {},
                "peak_rss_anon_mb": 0.0, "elapsed_s": 0.0}

    rc = gb.run_pipeline(_args(units_dir, "unused"), scan_fn=zero)

    assert rc == 1
    status = _status(units_dir)
    assert "0 个单元" in status["error"]
    assert status["error"].startswith("[scan]")
    assert status["last_attempt"]["ok"] is False
    # 目录里没有新表,也没有可用的旧表
    assert status["available"] is False
    assert status["table"] is None
    assert not list(units_dir.glob("units-*.db"))


# ── 测试 8b:开跑即写「正在扫」状态(review-2145 F4,主会话选 a)──

def test_second_round_writes_started_status_before_scan(engine_env,
                                                        tmp_path,
                                                        monkeypatch):
    units_dir = tmp_path / "blocklist-units"
    assert _run_geo_round(units_dir, engine_env) == 0
    first = _status(units_dir)
    assert first["last_attempt"]["finished_at"] is not None

    def boom(data_dir, db, **kwargs):
        raise su.ScanUnitsError("第二轮炸了")

    # 失败轮收尾还会再写一份失败状态,盘上只剩它;开跑那份要从写缝里抓
    real = gb._write_status_file
    writes = []

    def spy(units_dir_, payload, **kw):
        writes.append(json.loads(json.dumps(payload)))
        return real(units_dir_, payload, **kw)

    monkeypatch.setattr(gb, "_write_status_file", spy)
    rc = gb.run_pipeline(_args(units_dir, engine_env["data_dir"]),
                         scan_fn=boom)
    assert rc == 1
    # 第一份 = 开跑即写:finished_at 空、ok 空、卡在 scan 阶段、表沿上一轮
    started = writes[0]["last_attempt"]
    assert started["finished_at"] is None
    assert started["ok"] is None
    assert started["stage"] == "scan"
    assert started["error"] is None
    assert writes[0]["table"] == first["table"]
    # 收尾那份失败状态:第二轮的 started_at、表仍是第一轮的
    status = _status(units_dir)
    last = status["last_attempt"]
    assert last["started_at"] >= first["last_attempt"]["started_at"]
    assert last["ok"] is False
    assert status["table"] == first["table"]      # 沿用第一轮的表


# ── 测试 8c:staging 失败(引擎导入不到)也把状态写上盘(F5)──

def test_failed_staging_writes_status_without_engine(engine_env, tmp_path):
    units_dir = tmp_path / "blocklist-units"
    empty = tmp_path / "empty-engine"
    empty.mkdir()
    proc = _run_cli("--engine-path", str(empty),
                    "--data-dir", engine_env["data_dir"],
                    "--units-dir", units_dir, "--asof", str(int(ASOF)))
    assert proc.returncode == 1, f"stderr:\n{proc.stderr[-4000:]}"
    status = _status(units_dir)
    assert status["error"].startswith("[staging]")
    assert status["last_attempt"]["ok"] is False


# ── 测试 9:地理探测与预算(进程内,lookup_fn 注入)──

_MALICIOUS_SINGLE = [
    ("1.2.3.5", 0, 0, "malicious", 95, "scanner", "dataplane", 3),
    ("1.2.3.7", 0, 0, "malicious", 70, "brute-force", "dataplane", 1),
    ("5.6.7.9", 0, 0, "malicious", 78, "scanner", "dataplane", 2),
    ("2606:4700::1", 1, 0, "malicious", 70, "brute-force", "dataplane", 1),
]
_CIDR_AND_SUSPICIOUS = [
    ("5.6.7.0/24", 0, 1, "malicious", 70, "smtp", "turris_greylist", 1),
    ("198.51.100.5", 0, 0, "suspicious", None, "scanner", "dataplane", 1),
]


def _run_geo_round(units_dir, engine_env, lookup_fn=None, **overrides):
    rows = [tuple(r) for r in _MALICIOUS_SINGLE + _CIDR_AND_SUSPICIOUS]
    rows_by_ip = {
        r[0]: _canned_row(r, asn=f"AS{i}", country=f"C{i}")
        for i, r in enumerate(_MALICIOUS_SINGLE)}
    _geo_source_registered(engine_env)
    overrides.setdefault("geo_probe", 2)     # 探速只取 2 行,快
    return gb.run_pipeline(
        _args(units_dir, engine_env["data_dir"], **overrides),
        scan_fn=_fake_scan(rows),
        lookup_fn=lookup_fn or _fake_lookup(rows_by_ip))


def test_geo_over_budget_skips_the_whole_fill(engine_env, tmp_path):
    import time as _time
    units_dir = tmp_path / "blocklist-units"
    rows_by_ip = {
        r[0]: _canned_row(r, asn=f"AS{i}", country=f"C{i}")
        for i, r in enumerate(_MALICIOUS_SINGLE)}
    base = _fake_lookup(rows_by_ip)

    def slow_lookup(ip, *, allowed_sources, asof):
        _time.sleep(0.02)      # 探速段拖慢:预计分钟 > 预算 → 整份不补
        return base(ip, allowed_sources=allowed_sources, asof=asof)

    rc = _run_geo_round(units_dir, engine_env, lookup_fn=slow_lookup,
                        geo_budget_min=0.001)
    assert rc == 0
    status = _status(units_dir)
    geo = status["table"]["geo"]
    assert geo["state"] == "skipped"
    assert geo["reason"] == "over_budget"
    assert geo["filled"] == 0
    assert geo["projected_minutes"] is not None   # 展示值取整到 1 位小数
    # 整份不补:全部恶意单地址行的 asn/country 还是空
    db = sqlite3.connect(units_dir / status["table"]["file"])
    try:
        assert db.execute(
            "SELECT COUNT(*) FROM units WHERE verdict = 'malicious'"
            " AND is_cidr = 0 AND asn IS NOT NULL").fetchone()[0] == 0
    finally:
        db.close()


def test_geo_within_budget_fills_all_malicious_single_rows(
        engine_env, tmp_path):
    units_dir = tmp_path / "blocklist-units"

    rc = _run_geo_round(units_dir, engine_env, geo_budget_min=90)

    assert rc == 0
    status = _status(units_dir)
    geo = status["table"]["geo"]
    assert geo["state"] == "filled"
    assert geo["filled"] == len(_MALICIOUS_SINGLE)
    assert geo["rows_per_second"] > 0
    db = sqlite3.connect(units_dir / status["table"]["file"])
    try:
        # 每个恶意单地址行的 asn/country 等于假函数给的(融合值直取)
        for i, r in enumerate(_MALICIOUS_SINGLE):
            got = db.execute(
                "SELECT asn, country FROM units WHERE ip = ?",
                (r[0],)).fetchone()
            assert got == (f"AS{i}", f"C{i}"), r[0]
        # 网段行和可疑行保持空
        assert db.execute(
            "SELECT asn, country FROM units WHERE ip = '5.6.7.0/24'"
        ).fetchone() == (None, None)
        assert db.execute(
            "SELECT asn, country FROM units WHERE ip = '198.51.100.5'"
        ).fetchone() == (None, None)
    finally:
        db.close()


# ── 测试 10:补值途中的时间闸 ──

def test_geo_time_gate_stops_mid_fill_as_partial(engine_env, tmp_path):
    units_dir = tmp_path / "blocklist-units"
    total = 4000
    rows = [(f"10.{i // 256}.{i % 256}.1", 0, 0, "malicious", 70,
             "scanner", "dataplane", 1) for i in range(total)]
    rows_by_ip = {r[0]: _canned_row(r) for r in rows}
    _geo_source_registered(engine_env)
    # 钟的次序:geo started → 探速 t0 → 探速 dt → 每批闸检查。
    # 第 4 次起拨到 1e9(过了预算):探速用前 3 次照常走完,第一批补完
    # 就撞闸 → partial。
    clock = _StepClock([0.0, 0.0, 0.01, 1e9])

    rc = gb.run_pipeline(
        _args(units_dir, engine_env["data_dir"], geo_probe=5),
        scan_fn=_fake_scan(rows), lookup_fn=_fake_lookup(rows_by_ip),
        clock=clock)

    assert rc == 0
    status = _status(units_dir)
    geo = status["table"]["geo"]
    assert geo["state"] == "partial"
    assert 0 < geo["filled"] < total
    db = sqlite3.connect(units_dir / status["table"]["file"])
    try:
        filled = db.execute(
            "SELECT COUNT(*) FROM units WHERE asn IS NOT NULL"
        ).fetchone()[0]
        assert filled == geo["filled"]
    finally:
        db.close()


# ── 测试 11:--geo-probe-only ──

def test_probe_only_mode_does_not_require_units_dir():
    # review-2145 F3 / OCR-2145-3:探速模式不碰表目录,--units-dir 不该挡路
    args = gb._parse_args(["--data-dir", "x", "--geo-probe-only",
                           "--probe-ips", "ips.txt"])
    assert args.units_dir is None


def test_non_probe_mode_still_requires_units_dir(capsys):
    with pytest.raises(SystemExit) as ei:
        gb._parse_args(["--data-dir", "x"])
    assert ei.value.code == 2          # argparse 用法错


def test_geo_probe_only_measures_without_writing(engine_env, tmp_path,
                                                 capsys):
    ips_file = tmp_path / "ips.txt"
    ips_file.write_text("1.2.3.5\n1.2.3.7\n5.6.7.9\n", encoding="utf-8")
    units_dir = tmp_path / "blocklist-units"
    units_dir.mkdir()
    _geo_source_registered(engine_env)

    args = _args(units_dir, engine_env["data_dir"], geo_probe_only=True,
                 probe_ips=ips_file)
    rc = gb._probe_only(args)

    assert rc == 0
    out = json.loads(capsys.readouterr().out.strip().splitlines()[-1])
    assert out["probe_only"] is True
    assert out["ips"] == 3
    assert out["rows_per_second"] > 0
    assert list(units_dir.iterdir()) == []    # 表目录里没多任何文件


# ── 测试 12:索引 ──

def test_index_units_rank_exists_and_serves_download_order(
        engine_env, tmp_path):
    units_dir = tmp_path / "blocklist-units"

    rc = gb.run_pipeline(_args(units_dir, engine_env["data_dir"]))

    assert rc == 0
    status = _status(units_dir)
    assert status["table"]["index_bytes"] > 0
    db = sqlite3.connect(f"file:{units_dir / status['table']['file']}?mode=ro",
                         uri=True)
    try:
        indexes = {r[1] for r in db.execute("PRAGMA index_list(units)")}
        assert "units_rank" in indexes
        plan = "\n".join(str(r[-1]) for r in db.execute(
            "EXPLAIN QUERY PLAN SELECT ip FROM units"
            " WHERE verdict = 'malicious' AND is_cidr = 0"
            " ORDER BY source_count DESC, confidence DESC, ip"))
        assert "TEMP B-TREE" not in plan      # 索引伺服下载排序,无临时排序
    finally:
        db.close()
