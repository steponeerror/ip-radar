"""eval CLI --json 模式与 REPORT_DIR 迁移测试(spec 2026-08-28 §5.2)。

失败路径(nosuchsrc)不依赖本地数据;happy-path 依赖 backend/data 已构建的
binarydefense 库 + corpus.json + pymispwarninglists,缺失则跳过并注明。
"""
import json
import os
import subprocess
import sys
from pathlib import Path

import pytest

BACKEND = Path(__file__).resolve().parents[2]          # backend/

_ERROR_HINT = "确认 DB 已 load"


def _run_cli(args, env_extra=None, timeout=600):
    env = {**os.environ, **(env_extra or {})}
    return subprocess.run(
        [sys.executable, "-m", "ipdb._eval", *args],
        cwd=str(BACKEND), env=env, capture_output=True, text=True, timeout=timeout)


def _benign_ok() -> bool:
    try:
        import pymispwarninglists  # noqa: F401
        return True
    except Exception:
        return False


def test_cli_json_failure_path_is_valid_json(tmp_path):
    """nosuchsrc --json → stdout 合法 JSON 错误体(source_not_found + hint),退出非 0。"""
    p = _run_cli(["nosuchsrc", "--json"], {"IP_RADAR_EVAL_DIR": str(tmp_path)})
    out = json.loads(p.stdout)              # --json 下错误体也必须是合法 JSON
    assert out["error"]["code"] == "source_not_found"
    assert "hint" in out["error"]
    assert p.returncode != 0
    assert "Traceback" not in p.stderr      # 不许未处理异常漏栈


def test_report_dir_respects_env(tmp_path):
    """REPORT_DIR 尊重 IP_RADAR_EVAL_DIR(导入期读取)+ S37 env 后缀(默认 dev)。"""
    p = subprocess.run(
        [sys.executable, "-c", "import ipdb._eval.__main__ as m; print(m.REPORT_DIR)"],
        cwd=str(BACKEND), env={**os.environ, "IP_RADAR_EVAL_DIR": str(tmp_path)},
        capture_output=True, text=True, timeout=120)
    assert Path(p.stdout.strip()) == tmp_path / "dev"


def test_report_dir_default_follows_data_dir():
    """缺省随 data_dir 派生 → <data_dir>/eval/dev(#1700 起;S37 环境隔离,
    dev 默认,不再平铺)。期望值走被测函数同源 _paths.data_dir()(#1754
    评审 P2-6:重写公式 `or` 与实现的缺省型 get 在空串档不等,不算对拍;
    pytest 进程与子进程同 env、同 dotenv)。"""
    from ipdb import _paths
    data_root = _paths.data_dir()
    p = subprocess.run(
        [sys.executable, "-c", "import ipdb._eval.__main__ as m; print(m.REPORT_DIR)"],
        cwd=str(BACKEND), capture_output=True, text=True, timeout=120)
    assert Path(p.stdout.strip()) == (data_root / "eval" / "dev").resolve()


def test_gate_report_in_mirror_warns(monkeypatch, caplog):
    """#1754 回修评审 P1-1 防线:gate 报告落点随 IP_RADAR_DATA_DIR 落进
    镜像目录(名字含 mirror 或路径在 .eval-* 下)时启动打 WARNING
    (不改行为,只提醒显式设 IP_RADAR_EVAL_DIR)。"""
    import logging
    import ipdb._eval.__main__ as m
    from ipdb import _paths
    data = tmp_mirror = Path("/tmp/x/.eval-gate-mirror")
    rd = tmp_mirror / "eval" / "gate"
    monkeypatch.setattr(m, "report_dir", lambda: rd)
    # 函数内 call-time `from .._paths import data_dir`(cli_config 同律),
    # patch 真源 _paths.data_dir 而不是 __main__ 名字
    monkeypatch.setattr(_paths, "data_dir", lambda: data)
    with caplog.at_level(logging.WARNING, logger="ipdb._eval.__main__"):
        m._warn_gate_report_in_mirror()
    assert any("IP_RADAR_EVAL_DIR" in r.getMessage() for r in caplog.records)
    # 非镜像 data_dir 下不告警
    caplog.clear()
    data2 = Path("/tmp/x/plain-data")
    monkeypatch.setattr(_paths, "data_dir", lambda: data2)
    monkeypatch.setattr(m, "report_dir", lambda: data2 / "eval" / "gate")
    m._warn_gate_report_in_mirror()
    assert not any("IP_RADAR_EVAL_DIR" in r.getMessage() for r in caplog.records)
    # 报告落点不在 data_dir 之下也不告警
    caplog.clear()
    monkeypatch.setattr(m, "report_dir", lambda: Path("/elsewhere/eval"))
    monkeypatch.setattr(_paths, "data_dir", lambda: tmp_mirror)
    m._warn_gate_report_in_mirror()
    assert not any("IP_RADAR_EVAL_DIR" in r.getMessage() for r in caplog.records)
def _declared_data_dir() -> Path:
    """happy path 显式声明的真数据目录(#606·取证发现 2)。

    旧写法是模块级常量 `_BD_PTR = BACKEND/"data"/...ptr`:skip 判据钉死
    checkout 路径,与运行期 env 解耦 —— 外层把 IP_RADAR_DATA_DIR 指到空
    tmp(CI 口径/会话兑底)时守卫照旧放行,子进程却在空目录上撞墙。
    现在守卫与子进程 env 用同一条路径:ambient 已指到有真库的目录就尊重
    它(会话兑底的空 tmp 被 ptr 探测淘汰),否则回落 checkout 真数据树;
    用例体内再把这个目录显式 setenv 给子进程。函数内现算,不再是导入期
    冻结常量。"""
    env_dir = os.environ.get("IP_RADAR_DATA_DIR")
    if env_dir and (Path(env_dir) / "binarydefense_banlist.txt.lmdb.ptr").exists():
        return Path(env_dir)
    return BACKEND / "data"


def test_json_load_db_failure_is_envelope(monkeypatch, capsys):
    """P2 修正:--json 下 load_db 失败走 stdout JSON 信封,不许 stderr 裸栈。"""
    import ipdb._registry as reg
    from ipdb._eval.__main__ import main

    def _boom():
        raise RuntimeError("db not built")

    monkeypatch.setattr(reg, "load_db", _boom)
    with pytest.raises(SystemExit) as ei:
        main(["spamhaus", "--json"])
    assert ei.value.code == 1
    out = json.loads(capsys.readouterr().out)
    assert out["error"]["code"] == "internal"
    assert "hint" in out["error"]


def test_json_missing_source_arg_is_envelope(monkeypatch, capsys):
    """P2 修正:--json 且缺 source → JSON bad_request,替代 argparse p.error 裸退出。"""
    import ipdb._registry as reg
    from ipdb._eval.__main__ import main

    monkeypatch.setattr(reg, "load_db", lambda: None)   # 不依赖本地数据
    with pytest.raises(SystemExit) as ei:
        main(["--json"])
    assert ei.value.code == 1
    out = json.loads(capsys.readouterr().out)
    assert out["error"]["code"] == "bad_request"
    assert "hint" in out["error"]


@pytest.mark.skipif(
    not (_declared_data_dir() / "binarydefense_banlist.txt.lmdb.ptr").exists()
    or not (_benign_ok() and (BACKEND / "ipdb" / "_eval" / "corpus.json").exists()),
    reason="声明的数据目录(_declared_data_dir)缺 binarydefense 已构建库 / corpus / pymispwarninglists,happy-path 无法实跑")
def test_cli_json_happy_path_binarydefense(tmp_path, monkeypatch):
    """真实源 --json:stdout 为 write_report 同 schema + source,报告落 env 目录。"""
    # 显式声明(#606 任务书项 2):本用例读真 binarydefense 库,把声明的
    # 目录 setenv 给子进程 —— 守卫与运行环境同源,不再依赖 ambient。
    monkeypatch.setenv("IP_RADAR_DATA_DIR", str(_declared_data_dir()))
    # 默认目录是本机运行时状态(跑过 eval 即非空)——只断言「没有新掉落」,
    # 不得假设其始终于净(隔离修复 2026-08-31:全量数据本地跑挂过它)。
    _default = BACKEND / "data" / "eval"
    _before = set(_default.glob("binarydefense-*.json")) if _default.exists() else set()
    p = _run_cli(["binarydefense", "--json"], {"IP_RADAR_EVAL_DIR": str(tmp_path)})
    assert p.returncode == 0, p.stderr[-500:]
    out = json.loads(p.stdout)
    # schema 以 report.render_json 为准:source/generated_at/verdict{state,...}/metrics
    assert out["source"] == "binarydefense"
    assert out["verdict"]["state"]                      # POSITIVE-*/INSUFFICIENT-* 非空
    assert isinstance(out["metrics"], dict) and out["metrics"]
    assert out["generated_at"]                          # date 串
    assert list(tmp_path.glob("dev/binarydefense-*.json")), "报告应落 IP_RADAR_EVAL_DIR/dev(S37 默认 dev)"
    _after = set(_default.glob("binarydefense-*.json")) if _default.exists() else set()
    assert not (_after - _before), "不得回落默认目录"
