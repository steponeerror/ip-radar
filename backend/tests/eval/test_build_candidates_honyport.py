# backend/tests/eval/test_build_candidates_honyport.py
"""load_honyport 末份快照口径钉(#716):honyport 日 CSV 是累计快照,
跨日文件累加 events 会把同一份证据重复计入、按文件份数数 days 不是
观测天数(#713 评审必改 2,#716 修)。夹具两份日 CSV:第二份是第一份
的超集 + 新 IP——events_total 取末份快照累计值,IP 只在更早快照出现
时取它出现的最后一份;days → observation_span_days(首末见时距按天
向上取整,首末同刻 = 0)。

被测脚本在 scripts/positive_anchors/(非 backend 包,#716 入仓),
用 importlib 按文件位置载入。
"""
import importlib.util
import math
from pathlib import Path

SCRIPT = (Path(__file__).resolve().parents[3]
          / "scripts/positive_anchors/build_candidates.py")
spec = importlib.util.spec_from_file_location("build_candidates", SCRIPT)
bc = importlib.util.module_from_spec(spec)
spec.loader.exec_module(bc)

HP_HEADER = ["ip", "service", "protocol", "events", "first_seen", "last_seen"]


def _write_day(path, rows):
    lines = [",".join(HP_HEADER)]
    lines += [",".join(str(c) for c in r) for r in rows]
    path.write_text("\n".join(lines) + "\n", encoding="utf-8")


def test_events_from_last_cumulative_snapshot(tmp_path):
    # 第一份快照:a=100 次、b=5 次;第二份是累计快照:a=150 次(超集,
    # 不是增量)、b 已掉出;c 是第二份新出现的 IP
    _write_day(tmp_path / "honeypot_attackers-2026-11-01.csv", [
        ("9.9.9.1", "beelzebub/ssh", "", 100,
         "2026-11-01T10:00:00Z", "2026-11-01T12:00:00Z"),
        ("9.9.9.2", "beelzebub/ssh", "", 5,
         "2026-11-01T08:00:00Z", "2026-11-01T08:00:00Z"),
    ])
    _write_day(tmp_path / "honeypot_attackers-2026-11-02.csv", [
        ("9.9.9.1", "beelzebub/ssh", "", 150,
         "2026-11-01T10:00:00Z", "2026-11-02T09:00:00Z"),
        ("9.9.9.3", "beelzebub/http", "", 7,
         "2026-11-02T11:00:00Z", "2026-11-02T11:00:10Z"),
    ])
    hp, files = bc.load_honyport(tmp_path)
    assert [p.name for p in files] == [
        "honeypot_attackers-2026-11-01.csv", "honeypot_attackers-2026-11-02.csv"]
    # a:取末份(11-02)累计值 150,不与 11-01 的 100 累加成 250;
    # 跨度 10:00→次日 09:00 < 24h → ceil = 1 天
    assert hp["9.9.9.1"]["events_total"] == 150
    assert hp["9.9.9.1"]["observation_span_days"] == 1
    assert hp["9.9.9.1"]["first"] == "2026-11-01T10:00:00Z"
    assert hp["9.9.9.1"]["last"] == "2026-11-02T09:00:00Z"
    # b:只在更早快照出现 → 取它出现的最后一份(11-01),不被 11-02 清零
    assert hp["9.9.9.2"]["events_total"] == 5
    assert hp["9.9.9.2"]["observation_span_days"] == 0   # 首末同刻
    # c:末份新 IP,原样
    assert hp["9.9.9.3"]["events_total"] == 7
    assert hp["9.9.9.3"]["services"] == {"beelzebub/http"}
    # 没有「days = 文件份数」这个字段了(#716:那不是观测天数)
    for rec in hp.values():
        assert "days" not in rec
        assert set(rec) == {"services", "events_total", "first", "last",
                            "observation_span_days"}


def test_span_ceil_across_day_boundary(tmp_path):
    # 26 小时 → ceil = 2 天;同刻 → 0 天(#716:不再按文件份数计)
    _write_day(tmp_path / "honeypot_attackers-2026-11-01.csv", [
        ("9.9.9.4", "beelzebub/ssh", "", 3,
         "2026-11-01T23:00:00Z", "2026-11-03T01:00:00Z"),
    ])
    hp, _ = bc.load_honyport(tmp_path)
    assert hp["9.9.9.4"]["observation_span_days"] == math.ceil(26 * 3600 / 86400) == 2


def test_bad_header_fails_loud(tmp_path):
    (tmp_path / "honeypot_attackers-2026-11-01.csv").write_text(
        "ip,service\n", encoding="utf-8")
    try:
        bc.load_honyport(tmp_path)
    except ValueError as e:
        assert "bad header" in str(e)
    else:
        raise AssertionError("坏表头必须 fail-loud")
