"""等条件的公共帮手(卡 4 U7 引入;设计件 §4.4:只用标准库)。

只导出 wait_until:谓词为真即回 True;到时限抛 AssertionError,
消息带调用方给的 msg 与实际等待时长。不 import 项目内任何模块。
"""
import time

__all__ = ["wait_until"]


def wait_until(predicate, timeout=5.0, step=0.02, msg=""):
    """轮询 predicate 直到为真;超过 timeout 秒抛 AssertionError。

    替代「先 sleep 一段固定时间再看」:等的对象是谓词描述的那件事,
    事件来得早就早回,不来就在时限处给出带 msg 的红。
    """
    deadline = time.monotonic() + timeout
    while True:
        if predicate():
            return True
        if time.monotonic() >= deadline:
            raise AssertionError(
                f"{msg}: 条件在 {timeout:g}s 内未满足(wait_until 超时)")
        time.sleep(step)
