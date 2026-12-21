"""bench_lmdb.judge() 判定格钉子测试(#1648)。

build.rss 格自 #1648 起为相对帽:cur.peak_rss_mb ≤ 基线 peak_rss_mb × 1.3
(旧绝对帽 500MB 对新基线峰值 ~1.1GB 恒红,门失效)。基线缺 peak_rss 字段
(旧格式基线)时该格记 SKIP——不猜数,宁少算(项目哲学 3),该格不判 FAIL。

跑法:`pytest ../scripts -q`(cwd=backend,与仓根 scripts 闸一致)。
"""
import importlib.util
import io
import json
import sys
from contextlib import redirect_stdout
from pathlib import Path

import pytest

_SCRIPTS = Path(__file__).resolve().parent
_spec = importlib.util.spec_from_file_location(
    "bench_lmdb", _SCRIPTS / "bench_lmdb.py")
bench_lmdb = importlib.util.module_from_spec(_spec)
sys.modules.setdefault("bench_lmdb", bench_lmdb)
_spec.loader.exec_module(bench_lmdb)  # 导入侧只做 sys.path 拼接,无副作用


def _run(cur, base):
    """judge(cur, base) → (returned, stdout)"""
    buf = io.StringIO()
    with redirect_stdout(buf):
        ret = bench_lmdb.judge(cur, base)
    return ret, buf.getvalue()


def _cur(rss):
    return {
        "build": {"seconds": 60.0, "peak_rss_mb": rss, "size_mb": 265},
        "query": {"hit": {"p50": 1.0, "p99": 2.0},
                  "miss": {"p50": 1.0, "p99": 2.0},
                  "mix": {"p50": 1.0, "p99": 2.0}},
    }


def _base(rss, seconds=20.0):
    cur = _cur(rss)
    cur["build"]["seconds"] = seconds
    return cur


def test_rss_relative_cap_pass():
    # 1.2× 基线:超旧绝对帽 500MB,但 ≤ 相对帽 1.3× → 必须过(#1648 的核心诉求)
    ret, out = _run(_cur(600), _base(500))
    assert ret is True
    assert "OK  build.rss" in out
    assert "1.20x" in out and "≤1.3" in out


def test_rss_relative_cap_fail():
    # 1.4× 基线:超相对帽 → 判红
    ret, out = _run(_cur(700), _base(500))
    assert ret is False
    assert "FAIL build.rss" in out


def test_rss_baseline_missing_field_skip():
    # 旧格式基线无 peak_rss 字段:SKIP,不判 FAIL、不猜数,整体不因该格红
    base = _base(0)
    del base["build"]["peak_rss_mb"]
    ret, out = _run(_cur(99999), base)
    assert ret is True
    assert "SKIP build.rss" in out
    assert "无法判定" in out
    assert "FAIL build.rss" not in out


def test_gate_constant_has_no_absolute_rss_cap():
    # 防回滑:GATE 不得再出现绝对帽 rss_mb
    assert "rss_mb" not in json.dumps(bench_lmdb.GATE)
    assert bench_lmdb.GATE["rss_x"] == 1.3


@pytest.mark.parametrize("kind,stat", [
    ("hit", "p50"), ("hit", "p99"), ("miss", "p50"), ("miss", "p99"),
    ("mix", "p50"), ("mix", "p99"),
])
def test_query_ratio_gate_unchanged(kind, stat):
    # 查询格照旧 ≤1.5×,本票不碰
    cur = _cur(100)
    base = _cur(100)
    cur["query"][kind][stat] = base["query"][kind][stat] * 1.6
    ret, out = _run(cur, base)
    assert ret is False
    assert f"FAIL query.{kind}.{stat}" in out
