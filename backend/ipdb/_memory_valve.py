"""Memory valve: 按可用内存动态调控重建并发。"""
import threading
import logging

import psutil

from ipdb import _background

logger = logging.getLogger(__name__)

# 滞回阈值(百分比 of total)
THROTTLE_RATIO = 0.25     # available < 25% → target=1
RELAX_RATIO = 0.40        # available ≥ 40% 连续2次 → target+1
CRITICAL_RATIO = 0.12     # available < 12% → target=0


class MemoryValve:
    """重建并发阀门。所有状态在 self._lock 下读写。"""

    def __init__(self, ceiling: int):
        self.ceiling = ceiling
        self.target_capacity = ceiling
        self.active_rebuilds = 0
        self._lock = threading.Lock()
        self._high_count = 0
        self._low_count = 0

    def can_run(self) -> bool:
        with self._lock:
            return self.active_rebuilds < self.target_capacity

    def on_start(self) -> None:
        with self._lock:
            self.active_rebuilds += 1

    def on_finish(self) -> None:
        with self._lock:
            self.active_rebuilds = max(0, self.active_rebuilds - 1)

    def try_acquire(self) -> bool:
        """原子取槽:有容量则 active_rebuilds + 1 并返回 True,否则 False
        (不等待)。can_run() + on_start() 两步之间无锁,外部持槽方并发时用
        这个单步原语(2026-12-29 主会话批,第一轮评审 F2;段表建表用)。"""
        with self._lock:
            if self.active_rebuilds < self.target_capacity:
                self.active_rebuilds += 1
                return True
            return False

    def update_from_sample(self) -> None:
        """采样线程调:按滞回调 target_capacity。"""
        vmem = psutil.virtual_memory()
        ratio = vmem.available / vmem.total
        with self._lock:
            prev = self.target_capacity
            if ratio < CRITICAL_RATIO:
                # 滞回(2026-10-11 demo 机实测:avail 11.9↔12.1% 每 2s 横跳
                # 0↔1,日志刷屏且 worker 反复唤醒):单次跌破不归零,连续 2
                # 采样才停新启动——镜像 RELAX 档的 _high_count≥2 模式。
                self._low_count += 1
                self._high_count = 0
                if self._low_count >= 2:
                    self.target_capacity = 0
            elif ratio < THROTTLE_RATIO:
                self.target_capacity = 1
                self._high_count = 0
                self._low_count = 0
            elif ratio >= RELAX_RATIO:
                self._low_count = 0
                self._high_count += 1
                if self._high_count >= 2 and self.target_capacity < self.ceiling:
                    self.target_capacity += 1
                    self._high_count = 0
            else:
                self._high_count = 0
                self._low_count = 0
                if self.target_capacity < 1:
                    self.target_capacity = 1
            if self.target_capacity != prev:
                logger.info("memory valve: avail %.0f%%, target %d→%d (cap %d)",
                            ratio * 100, prev, self.target_capacity, self.ceiling)

    def start_sampler(self, cv: threading.Condition,
                      stop_event: threading.Event, interval: float = 2.0) -> None:
        """启动 daemon 采样线程。target 变化时 cv.notify_all(唤醒 _worker)。"""
        name = _background.unique_name("memory-valve-sampler")

        def _loop():
            try:
                while not stop_event.is_set():
                    prev = self.target_capacity
                    try:
                        self.update_from_sample()
                    except Exception:
                        logger.exception("memory valve sampler error; keeping last target")
                    if self.target_capacity != prev:
                        with cv:
                            cv.notify_all()
                    stop_event.wait(interval)
            finally:
                _background.unregister(name)

        t = threading.Thread(target=_loop, daemon=True, name="memory-valve-sampler")
        # 先登记再 start(U4 §11-1):线程几微秒就干完时,退出方的注销
        # 不会跑在登记之前。start() 抛异常留下的登记无害——等待动作对
        # 没起过的线程直接回「已结束」。
        _background.register(name, stop_event.set,
                             lambda limit: _background.join_thread(t, limit))
        t.start()


def initial_capacity(total_gb: float) -> int:
    """启动容量分档(D2)。"""
    if total_gb < 6:
        return 1
    if total_gb < 12:
        return 2
    return 3
