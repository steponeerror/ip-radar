"""EvalManager 单槽状态机测试(spec 2026-08-28 §5.2):done/busy/failed/timeout/cancelled。

cancellation 用例(#778):假评测脚本再起一个睡 60s 的孙进程并把 pid 落盘;
取消后验证 job=cancelled 且整棵进程树(子+孙)都已不在 —— 钉住
start_new_session + killpg 的整树杀语义,不只直接子进程。

monkeypatch 目标是 ipdb._eval_manager.subprocess.Popen(模块内引用);假脚本
经临时 .py 文件 + [sys.executable, str(path)] 命令替换执行。
"""
import os
import sys
import textwrap
import time
from pathlib import Path

import pytest

from ipdb._eval_manager import EvalManager, EvalBusyError


def _pid_gone(pid: int) -> bool:
    """进程已不在 = kill(pid,0) 报 ProcessLookupError(不自收的隔代 pid 也适用)。"""
    try:
        os.kill(pid, 0)
    except ProcessLookupError:
        return True
    except PermissionError:
        return False  # 在但非我子(不该出现在本测试) — 视为未消亡
    return False


def _fake_script(tmp_path: Path, name: str, body: str) -> list:
    s = tmp_path / name
    s.write_text(textwrap.dedent(body))
    return [sys.executable, str(s)]


def _patch_popen(monkeypatch, cmd: list) -> None:
    """把 _eval_manager 内的 subprocess.Popen 换成跑假脚本的真 Popen。

    必须先捕获真 Popen 再替换——否则 lambda 在调用期引用到已被替换的
    subprocess.Popen 名字,无限递归。
    """
    import ipdb._eval_manager as em
    real = em.subprocess.Popen
    monkeypatch.setattr(
        em.subprocess, "Popen",
        lambda *a, **k: real(cmd, stdout=k.get("stdout"),
                             stderr=k.get("stderr"), text=k.get("text"),
                             start_new_session=k.get("start_new_session")))
    # start_new_session 必须透传(#778):eval manager 靠独立进程组 killpg 整树杀;
    # 丢了这个 kwargs,假子进程留在 pytest 自己的进程组,killpg 会连测试进程一起杀。


def _wait_terminal(m: EvalManager, seconds: float = 15.0) -> dict:
    """轮询至终态;超时即 fail(防止测试悬挂吞掉断言)。"""
    for _ in range(int(seconds / 0.05)):
        if m.current is not None and m.current["state"] != "running":
            return m.current
        time.sleep(0.05)
    pytest.fail(f"job 未在 {seconds}s 内到达终态: {m.current}")


def test_initial_idle():
    assert EvalManager().current is None


def test_run_done(tmp_path, monkeypatch):
    _patch_popen(monkeypatch, _fake_script(tmp_path, "fake_ok.py", "print('{}')\n"))
    m = EvalManager()
    job = m.run("spamhaus")
    assert job["state"] == "running"
    assert job["source"] == "spamhaus"
    assert job["job_id"]
    assert job["started_at"].endswith("Z")        # UTC ISO
    assert job["error"] is None
    final = _wait_terminal(m)
    assert final["state"] == "done"
    assert final["error"] is None


def test_busy(tmp_path, monkeypatch):
    _patch_popen(monkeypatch, _fake_script(
        tmp_path, "fake_slow.py", "import time; time.sleep(30)\n"))
    m = EvalManager(timeout_s=0.3)   # 短超时:测试尾部自动清槽,不留活进程
    m.run("spamhaus")
    with pytest.raises(EvalBusyError) as ei:
        m.run("otx")
    assert ei.value.running_source == "spamhaus"
    _wait_terminal(m)                # 超时清理路径,验证槽位释放


def test_failed_exit_nonzero(tmp_path, monkeypatch):
    _patch_popen(monkeypatch, _fake_script(
        tmp_path, "fake_fail.py",
        "import sys; print('boom', file=sys.stderr); sys.exit(3)\n"))
    m = EvalManager()
    m.run("spamhaus")
    final = _wait_terminal(m)
    assert final["state"] == "failed"
    assert "boom" in final["error"]


def test_timeout(tmp_path, monkeypatch):
    _patch_popen(monkeypatch, _fake_script(
        tmp_path, "fake_hang.py", "import time; time.sleep(30)\n"))
    m = EvalManager(timeout_s=0.2)
    m.run("spamhaus")
    final = _wait_terminal(m)
    assert final["state"] == "failed"
    assert final["error"] == "timeout"


def test_cancel_kills_tree_and_marks_cancelled(tmp_path, monkeypatch):
    """#778:取消 → job 落 cancelled(非 failed)且整棵进程树消亡(2s 内)。
    孙进程 pid 经临时文件回传:killpg 若只杀直接子进程,孙进程仍活 → 红。"""
    grandpid_file = tmp_path / "grandpid.txt"
    body = textwrap.dedent(f"""
        import subprocess, sys, time
        p = subprocess.Popen([sys.executable, "-c", "import time; time.sleep(60)"])
        Path = __import__("pathlib").Path
        Path({str(grandpid_file)!r}).write_text(str(p.pid))
        time.sleep(60)
    """)
    _patch_popen(monkeypatch, _fake_script(tmp_path, "fake_spawning.py", body))
    m = EvalManager()
    job = m.run("spamhaus")
    # 等孙进程 pid 落盘(子进程确已在跑),再取消
    for _ in range(100):
        if grandpid_file.exists():
            break
        time.sleep(0.05)
    assert grandpid_file.exists(), "假评测子进程未在预期窗口内起孙进程"
    grandpid = int(grandpid_file.read_text())

    assert m.cancel(job["job_id"]) is True
    child_pid = m._proc.pid if m._proc else None  # cancel 后 communicate 收尾前的窄窗;None 则跳过(孙进程断言才是承重墙)

    deadline = time.monotonic() + 2.0
    while time.monotonic() < deadline:
        if m.current and m.current["state"] != "running":
            break
        time.sleep(0.05)
    assert m.current["state"] == "cancelled"
    assert m.current["error"] is None
    # 整树消亡:直接子进程与孙进程都已不在
    assert _pid_gone(grandpid), "孙进程未死:killpg 整树杀未生效"
    if child_pid:
        assert _pid_gone(child_pid), "直接子进程未死"


def test_eval_wait_thread_registered_and_self_unregisters(tmp_path, monkeypatch):
    """卡 4 U5(#2055):评估等待线程登记进后台登记处,取消后自己注销。"""
    from ipdb import _background
    _patch_popen(monkeypatch, _fake_script(
        tmp_path, "fake_sleep60.py", "import time; time.sleep(60)\n"))
    m = EvalManager()
    job = m.run("spamhaus")
    prefix = f"eval-wait-{job['job_id']}"
    name = next(n for n in _background.names() if n.startswith(prefix))
    # 不手动 cancel(#2067 评审 P2-4):让登记的停止动作(lambda 调
    # self.cancel)真被登记处触发一次,才测到「停」而不只是「等」。
    unfinished = _background.stop_all_and_wait(5.0)
    assert name not in unfinished
    assert name not in _background.names()
    assert job["state"] == "cancelled"
    assert m.cancel(job["job_id"]) is False  # 停止动作已把 job 打成取消


def test_cancel_unknown_or_finished_job_is_false(tmp_path, monkeypatch):
    """非在跑 job_id 取消 → False(幂等安全面,路由层统一 ack 不区分)。"""
    _patch_popen(monkeypatch, _fake_script(tmp_path, "fake_ok.py", "print('{}')\n"))
    m = EvalManager()
    assert m.cancel("nonexistent") is False
    job = m.run("spamhaus")
    _wait_terminal(m)
    assert m.cancel(job["job_id"]) is False
