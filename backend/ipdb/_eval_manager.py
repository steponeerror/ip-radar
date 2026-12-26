"""eval 子进程单槽管理器(spec 2026-08-28 §5.2)。
eval 消融会改内存 _disabled——必须子进程隔离,永不触碰主进程状态。"""
import os
import signal
import subprocess
import sys
import threading
import uuid
from datetime import datetime, timezone
from pathlib import Path

from ipdb import _background   # 卡 4 U5:关停时等评估等待线程(#2055)
_BACKEND_DIR = Path(__file__).resolve().parent.parent   # backend/


class EvalBusyError(RuntimeError):
    def __init__(self, running_source):
        super().__init__(f"eval already running: {running_source}")
        self.running_source = running_source


def _now():
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def _kill_tree(p: subprocess.Popen) -> None:
    """杀整个进程组(SIGKILL,#778):评测 CLI 可能再起子进程,只 kill 直接
    子进程会留孤儿继续烧 CPU。子进程经 start_new_session 独立成组,组灭即
    全树灭;组已散(进程恰好刚退)或无权时退回 p.kill 兜底。"""
    try:
        os.killpg(os.getpgid(p.pid), signal.SIGKILL)
    except (ProcessLookupError, PermissionError):
        p.kill()


class EvalManager:
    def __init__(self, timeout_s: int = 1800):
        self._lock = threading.Lock()
        self._current: dict | None = None
        self._timeout = timeout_s
        self._proc: subprocess.Popen | None = None  # 在跑子进程(cancel 面)
        self._cancel = False                        # 取消旗:killpg 与 communicate 收尾之间的交接

    @property
    def current(self) -> dict | None:
        return self._current

    def run(self, source: str) -> dict:
        with self._lock:
            if self._current and self._current["state"] == "running":
                raise EvalBusyError(self._current["source"])
            job = {"job_id": uuid.uuid4().hex[:12], "source": source,
                   "state": "running", "started_at": _now(), "error": None}
            self._current = job
            self._cancel = False  # 新槽清残留旗(单槽:上一 job 已终态才进来)
        # kind 带 job_id(而非固定 "eval-wait"):关停超时的「没等完」名单
        # 里要能看到是哪个 job 没收场,代价是 _name_counters 每个 job 多一个
        # 不回收的键(#2067 评审 P3-1,接受)。
        name = _background.unique_name(f"eval-wait-{job['job_id']}")
        t = threading.Thread(target=self._wait, args=(job, name), daemon=True)
        _background.register(name, lambda: self.cancel(job["job_id"]),
                             lambda limit: _background.join_thread(t, limit))
        t.start()
        return job

    def cancel(self, job_id: str) -> bool:
        """取消在跑的 job(#778):SIGKILL 进程组,job 落 cancelled 终态。
        communicate 收尾由 _wait 线程做(PIPE 不堵)。job_id 不匹配或已终态
        → False;路由层不区分,统一 ack(tasks cancel 同款幂等语义)。"""
        with self._lock:
            cur = self._current
            if not (cur and cur["state"] == "running" and cur["job_id"] == job_id):
                return False
            self._cancel = True
            p = self._proc
        if p is not None and p.pid:
            _kill_tree(p)
        return True

    def _wait(self, job: dict, name: str) -> None:
        p: subprocess.Popen | None = None
        try:
            p = subprocess.Popen(
                [sys.executable, "-m", "ipdb._eval", job["source"], "--json"],
                cwd=str(_BACKEND_DIR),
                stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True,
                start_new_session=True)  # #778:独立进程组,cancel 才能整树杀
            with self._lock:
                self._proc = p
                cancelled_early = self._cancel  # cancel 撞在 Popen 与登记之间的窄窗
            if cancelled_early:
                _kill_tree(p)
                p.communicate()
                job["state"] = "cancelled"
                return
            try:
                out, err = p.communicate(timeout=self._timeout)
            except subprocess.TimeoutExpired:
                _kill_tree(p)
                p.communicate()
                job["state"], job["error"] = "failed", "timeout"
                return
            with self._lock:
                cancelled = self._cancel
            if cancelled:
                # killpg 后 communicate 返回(SIGKILL → returncode<0);
                # 用户取消不算失败,落 cancelled 终态(#778)。
                job["state"] = "cancelled"
                return
            if p.returncode == 0:
                job["state"] = "done"
            else:
                job["state"] = "failed"
                job["error"] = (err or out or "").strip()[-500:] or f"exit {p.returncode}"
        except Exception as e:
            job["state"], job["error"] = "failed", str(e)[:500]
        finally:
            _background.unregister(name)
            with self._lock:
                if self._proc is p:
                    self._proc = None
