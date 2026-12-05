# backend/tests/core/test_startup_service_state.py — #900 A6 容器重启通知
"""service-state.json 三形态文案 + 启动写 started_at / 优雅停机写 stopped_at。

直调 lifespan 装配的两个单点函数(main._notify_service_restart /
main._mark_service_stopped),数据目录经 IP_RADAR_DATA_DIR 指 tmp;
推送出口经 monkeypatch ipdb._alerts.push 记录(目标名 push 是公有名,
不计 patch 基线;真门 = IP_RADAR_ALERT_URLS 未配时 _alerts.push 纯
no-op,见 alerts/test_push.py)。lifespan 挂点钉子(修批 P2-2)另起
一条:TestClient 进/出真跑 lifespan 装配,不走 monkeypatch 出口。
"""
import json

import pytest
from fastapi.testclient import TestClient

from ipdb import _alerts
import main

H = 3600.0


@pytest.fixture()
def service_env(tmp_path, monkeypatch):
    """数据目录指 tmp + 推送记录器。返回 (state_path, pushes)。"""
    monkeypatch.setenv("IP_RADAR_DATA_DIR", str(tmp_path))
    pushes: list = []
    monkeypatch.setattr(_alerts, "push",
                        lambda t, b: pushes.append((t, b)) or True)
    return tmp_path / main._SERVICE_STATE_NAME, pushes


def _write_state(path, **kv):
    path.write_text(json.dumps(kv), encoding="utf-8")


def test_restart_first_boot_no_record(service_env):
    """无状态文件 → 「首次启动」文案;启动写本次 started_at(无 stopped_at)。"""
    path, pushes = service_env
    main._notify_service_restart()
    assert len(pushes) == 1
    title, body = pushes[0]
    assert "服务已重启" in title
    assert "版本" in title                          # 「服务已重启(版本 V,…)」
    assert "首次启动/无上次运行记录" in body
    st = json.loads(path.read_text())
    assert isinstance(st["started_at"], float)
    assert "last_stopped_at" not in st              # 清 stopped_at


def test_restart_after_graceful_exit(service_env):
    """有 started_at + last_stopped_at → 「上次运行 X,正常退出」。"""
    path, pushes = service_env
    now = 3_000_000.0
    _write_state(path, started_at=now - 5 * H, last_stopped_at=now)
    main._notify_service_restart()
    assert len(pushes) == 1
    assert "上次运行 5h,正常退出" in pushes[0][1]   # _fmt_hours <48h 取整档
    st = json.loads(path.read_text())
    assert "last_stopped_at" not in st              # 本次 started_at 覆写旧文件


def test_restart_after_abnormal_exit(service_env):
    """有 started_at 无 last_stopped_at → 「上次未正常退出(启动于 X 前)」。"""
    path, pushes = service_env
    now = 3_000_000.0
    _write_state(path, started_at=now - 60 * H)   # >48h 走 _fmt_hours 天档
    main._notify_service_restart(now_fn=lambda: now)
    assert len(pushes) == 1
    assert "上次未正常退出(启动于 2.5d前)" in pushes[0][1]


def test_shutdown_writes_last_stopped_at(service_env):
    """优雅停机:保留 started_at、补写 last_stopped_at;再停更新之。"""
    path, _pushes = service_env
    main._notify_service_restart()                  # 启动写 started_at
    started = json.loads(path.read_text())["started_at"]
    main._mark_service_stopped()                    # 优雅停机
    st = json.loads(path.read_text())
    assert st["started_at"] == started              # 不动 started_at
    assert st["last_stopped_at"] >= started
    main._mark_service_stopped()                    # 再停(异常退出后重启场景)更新时间戳
    assert json.loads(path.read_text())["last_stopped_at"] >= st["last_stopped_at"]


def test_shutdown_without_started_at_is_noop(service_env):
    """无本次 started_at(旧版升级首停)不写悬空 stopped_at。"""
    path, _pushes = service_env
    main._mark_service_stopped()
    assert not path.exists()


def test_non_dict_state_file_treated_as_first_boot(service_env):
    """修批 S-1:合法 JSON 但非对象(null/[]/数字)→ 当无记录;否则
    prev.get 抛 AttributeError 被吞、状态文件永不重写,每次启动都这样。"""
    path, pushes = service_env
    path.write_text("[]", encoding="utf-8")
    main._notify_service_restart()
    assert "首次启动/无上次运行记录" in pushes[0][1]
    assert isinstance(json.loads(path.read_text())["started_at"], float)


def test_restart_minutes_shaping(service_env):
    """修批 S-7:<1h 走分钟档(20 分钟前),不再向上取整显「1h」;
    距上次启动 >10 分钟不标「短时间内反复重启」。"""
    path, pushes = service_env
    now = 3_000_000.0
    _write_state(path, started_at=now - 20 * 60.0)
    main._notify_service_restart(now_fn=lambda: now)
    assert "上次未正常退出(启动于 20 分钟前)" in pushes[0][1]
    assert "短时间内反复重启" not in pushes[0][1]


def test_restart_crash_loop_flagged_within_10min(service_env):
    """修批 S-6+S-7:上次启动 <10 分钟且无 last_stopped_at → 文案前标
    「短时间内反复重启;」;不足 1 分钟显「不到 1 分钟」而非「1h」。"""
    path, pushes = service_env
    now = 3_000_000.0
    _write_state(path, started_at=now - 40.0)
    main._notify_service_restart(now_fn=lambda: now)
    body = pushes[0][1]
    assert body.startswith("短时间内反复重启;")
    assert "上次未正常退出(启动于 不到 1 分钟前)" in body


def test_lifespan_startup_shutdown_hooks_fire(monkeypatch, tmp_path):
    """修批 P2-2 挂点钉:ASGI lifespan 进/出真调启动写/停机写——删
    lifespan 里 _notify_service_restart() 或 finally 里
    _mark_service_stopped() 任一行本用例红。推送走真装配门
    (URL 未配 = no-op,不出网);调度器在 lifespan 里装配但首轮扫描
    要等 interval,测试窗口内不触发。"""
    monkeypatch.setenv("IP_RADAR_DATA_DIR", str(tmp_path))
    monkeypatch.delenv("IP_RADAR_ALERT_URLS", raising=False)
    path = tmp_path / main._SERVICE_STATE_NAME
    with TestClient(main.app):
        st = json.loads(path.read_text())
        assert isinstance(st["started_at"], float)
        assert "last_stopped_at" not in st
    st = json.loads(path.read_text())
    assert st["last_stopped_at"] >= st["started_at"]


def test_corrupt_state_file_treated_as_first_boot(service_env):
    """坏 JSON → 当无记录(半截文件不挡启动);随后的原子写修复它。"""
    path, pushes = service_env
    path.write_text("{not json", encoding="utf-8")
    main._notify_service_restart()
    assert "首次启动/无上次运行记录" in pushes[0][1]
    assert isinstance(json.loads(path.read_text())["started_at"], float)
