"""段表建表子进程桩(test_segtable_rebuild 与 test_segtable_long_rebuild
共用,review-T21-r1 P3:两文件同名类去重)。"""

from __future__ import annotations

import io
import subprocess
import threading


class _FakeProc:
    """建表子进程桩:poll / terminate / wait / stdout 齐全(评审 F4)。"""

    def __init__(self, rc=0, out=b"ok", hang=False):
        self._rc, self._out = rc, out
        self.returncode = None
        self.terminated = False
        self._done = threading.Event()
        if not hang:
            self._done.set()

    def poll(self):
        if self._done.is_set() and self.returncode is None:
            self.returncode = self._rc
        return self.returncode

    def terminate(self):
        self.terminated = True
        self._done.set()
        self.returncode = -15

    def kill(self):
        self.terminated = True
        self._done.set()
        self.returncode = -9

    def wait(self, timeout=None):
        self._done.wait(timeout)
        return self.returncode

    def communicate(self, timeout=None):
        """与真 Popen 同形状:没跑完抛 TimeoutExpired,跑完返回 (stdout, stderr)。"""
        if not self._done.wait(timeout):
            raise subprocess.TimeoutExpired(cmd="fake-proc", timeout=timeout)
        if self.returncode is None:
            self.returncode = self._rc   # 真 Popen 的 communicate 收尾会置 rc
        return (self._out, None)

    @property
    def stdout(self):
        return io.BytesIO(self._out)
