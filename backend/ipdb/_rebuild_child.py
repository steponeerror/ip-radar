"""一次性重建子进程入口(`IP_RADAR_REBUILD_SUBPROCESS=1` 车道)。

Why(2026-10 小机 RSS 棘轮根修):964MB 演示机上大源 rebuild 在进程内
worker 线程执行,acc dicts + LMDB 写缓冲把堆高水位推上去后 glibc/pymalloc
永不归还 —— app 进程 anon 内存棘轮到 ~540MB(RSS 222 + swap 318)。重建
挪进一次性子进程,进程退出即把全部内存归还 OS。

协议(父进程 `ipdb._tasks.UpdateManager._rebuild_via_subprocess` 逐行解析,
格式勿改):
    stdout  "PROG <received> <total>"   进度(时间节流 ≥0.15s 或终值)
    stdout  "STAGE <name>"              提交段阶段心跳(#658:drop-pidx/
                                        sync/compact/rename,任何一行都会
                                        重置父进程停顿计时并落任务记录)
    stdout  "STAGE <name> <rows>"       #1987:重建静默长段的时间节流心跳
                                        (keys-spill / keys-sort /
                                        rev-harvest / rev-index / archive;
                                        第三词 = 累计行数,同样重置停顿计时
                                        并落阶段名;#1993 补 rev-index)
    stdout  "OK <count>"                成功,随后 exit 0
    stderr  人类可读诊断(traceback / 未知名),失败时父进程取尾部入 error
    rc      0 成功 | 1 rebuild 异常(traceback 已落 stderr)| 2 源名未找到
"""
import inspect
import os
import platform
import sys
import time

# 与父进程 _emit_progress 同款节流间隔:SSE 侧已有自己的节流,这里防的
# 是 rebuild 逐行高频回调把 stdout 管道淹没。
_PROG_INTERVAL_S = 0.15

# ── #657:重建子进程 IO 优先级设 best-effort 最低档 ──
# 现象(2026-11-30 线上实测,2 GB 内存 + 机械盘机器):大源子进程重建
# 把磁盘读写占满,服务进程的读和日志写排不上队,/api/version 20 秒
# 超时。设 best-effort 最低档(ioprio_set(IOPRIO_CLASS_BE, 7),等同
# ionice -c2 -n7);不用空闲档(IOPRIO_CLASS_IDLE):空闲档只在盘完全
# 没人用时才给带宽;按这个语义推断,站点一直有查询时重建几乎不走,
# 最后被停顿线(IP_RADAR_REBUILD_QUIET_MAX_MIN)杀掉再重试——这条是
# 从空闲档语义推出来的,没有线上实测;BE 最低档最忙时也分一小份
# (bfq 按权重分,最低档权重最小),没人用时照样独占。在 mq-deadline/none 这类
# 不理 ioprio 的调度器下是空操作,bfq/cfq 下生效(手册运维节:机械盘
# 机器建议 udev 规则设 bfq)。
_IOPRIO_CLASS_BE = 2           # linux/ioprio.h IOPRIO_CLASS_BE
_IOPRIO_BE_LEVEL = 7           # BE 层内最低档(权重最小)
_IOPRIO_WHO_PROCESS = 1        # linux/ioprio.h IOPRIO_WHO_PROCESS
_IOPRIO_CLASS_SHIFT = 13       # 高 3 位 = class,低 13 位 = 层内数据
# ioprio_set/ioprio_get 无统一 glibc 包装的旧发行版直接走 syscall;
# 编号按机器架构(x86_64: unistd_64.h 251/252;aarch64: unistd.h 30/31)。
_IOPRIO_SYSCALLS = {           # (nr_ioprio_set, nr_ioprio_get)
    "x86_64": (251, 252),
    "aarch64": (30, 31),
}


def set_io_low_priority() -> bool:
    """把本进程 IO 优先级设成 best-effort 最低档(公开名 = 测试缝:#557/#633 起
    测试只打桩公开名,私名补丁闸不升;ioprio_set
    IOPRIO_CLASS_BE + 数据 7,等同 ionice -c2 -n7;ctypes 直调 syscall)。
    返回是否设置成功;非 Linux、架构编号表外、syscall 失败一律 False,
    调用方记一行日志后照常跑(不许为优先级挂掉重建)。降到 BE 最低档
    不需要 CAP_SYS_NICE。变异面:删掉下面的 ioprio_set 调用,
    test_rebuild_child_ionice.py 读回断言红。"""
    if platform.system() != "Linux":
        return False
    nr_set, nr_get = _IOPRIO_SYSCALLS.get(platform.machine(), (None, None))
    if nr_set is None:
        return False
    value = (_IOPRIO_CLASS_BE << _IOPRIO_CLASS_SHIFT) | _IOPRIO_BE_LEVEL
    return _set_io_priority_raw(nr_set, value) is True


def _set_io_priority_raw(nr_set: int, value: int) -> bool:
    """按 syscall 编号直接 ioprio_set 本进程(pid 0)。返回是否成功;
    任何异常(取不到 libc/syscall 属性等)一律 False——契约是「任何
    失败都不挡重建」(#657 评审 S3)。测试也用它把进程优先级还原。"""
    try:
        import ctypes
        libc = ctypes.CDLL(None, use_errno=True)
        libc.syscall.restype = ctypes.c_long
        rc = libc.syscall(ctypes.c_long(nr_set),
                          ctypes.c_int(_IOPRIO_WHO_PROCESS),
                          ctypes.c_int(0),              # pid 0 = 本进程
                          ctypes.c_uint(value))
        return rc == 0
    except Exception:
        return False


def _get_io_priority() -> int | None:
    """ioprio_get 读回本进程当前 IO 优先级原始值(高 3 位 class:
    0=None/1=RT/2=BE/3=IDLE;低 13 位层内数据);读不到(非 Linux/
    架构表外/syscall 失败)返回 None。测试面(#657):
    set_io_low_priority 后读回断言 BE+7;生产路径不用它。"""
    if platform.system() != "Linux":
        return None
    nr_set, nr_get = _IOPRIO_SYSCALLS.get(platform.machine(), (None, None))
    if nr_get is None:
        return None
    import ctypes
    libc = ctypes.CDLL(None, use_errno=True)
    libc.syscall.restype = ctypes.c_long
    rc = libc.syscall(ctypes.c_long(nr_get),
                      ctypes.c_int(_IOPRIO_WHO_PROCESS),
                      ctypes.c_int(0))              # pid 0 = 本进程
    if rc < 0:
        return None
    return int(rc)


def _maybe_set_io_low_priority() -> None:
    """_main 开头的接线:开关 IP_RADAR_REBUILD_IONICE 缺省开,设 0 关;
    设置失败记一行 INFO 后照常跑。日志经 _main 已 basicConfig(INFO)。"""
    import logging
    if os.environ.get("IP_RADAR_REBUILD_IONICE", "1") == "0":
        logging.info("rebuild child: IP_RADAR_REBUILD_IONICE=0, "
                     "skip low IO priority")
        return
    if set_io_low_priority():
        import ctypes
        got = _get_io_priority()
        logging.info("rebuild child: IO priority set to best-effort "
                     "lowest (ioprio_set IOPRIO_CLASS_BE, 7; read back "
                     f"{got:#x}; effective only under bfq/cfq "
                     "schedulers)")
    else:
        import ctypes
        logging.info("rebuild child: low IO priority not applied "
                     f"(platform={platform.system()}/{platform.machine()}, "
                     f"errno={ctypes.get_errno()}: non-Linux, arch not in "
                     "table, or ioprio_set failed); continuing")


# ── #932(#744 候选 C5):重建子进程 CPU 优先级(nice)──
# 现象(#744 候选清点):新机 2 核,最坏 4 个角色(重建子进程、查询进程池、
# 保温线程、Caddy/系统)抢 2 个核,查询被重建挤卡。#657 的 ioprio 只管盘
# 不管 CPU,此处补 os.nice。契约与 ioprio 同:任何失败不挡重建。
_REBUILD_NICE_DEFAULT = 10   # 缺省 +10(所有者 2026-12-06 裁);调低优先级(升高 nice)无需特权


def set_cpu_low_priority(nice: int) -> bool:
    """把本进程 CPU 优先级降 nice 档(公开名 = 测试缝,同 set_io_low_priority;
    升高 nice = 降优先级,对非特权进程恒合法,重建子进程让出 CPU 给查询
    进程池)。返回是否设置成功;任何异常(OSError 等)一律 False,
    调用方记一行日志后照常跑(不许为优先级挂掉重建)。变异面:删掉下面的
    os.nice 调用,test_rebuild_child_ionice.py 的 nice 读回断言红。"""
    try:
        os.nice(nice)
        return True
    except OSError:
        return False


def _maybe_set_cpu_low_priority() -> None:
    """_main 开头的接线(#932):开关 IP_RADAR_REBUILD_NICE 缺省 10;
    设 0 或负数或非整数 → 不调 nice,记一行日志说明忽略;设置失败
    fail-soft(同 _maybe_set_io_low_priority 契约)。日志经 _main 已
    basicConfig(INFO)。"""
    import logging
    raw = os.environ.get("IP_RADAR_REBUILD_NICE")
    if raw is None:
        nice = _REBUILD_NICE_DEFAULT
    else:
        try:
            nice = int(raw)
        except ValueError:
            logging.info(f"rebuild child: IP_RADAR_REBUILD_NICE={raw!r} "
                         "not an integer, skip CPU nice")
            return
        if nice <= 0:
            logging.info(f"rebuild child: IP_RADAR_REBUILD_NICE={nice} <= 0, "
                         "skip CPU nice")
            return
    if set_cpu_low_priority(nice):
        logging.info(f"rebuild child: CPU nice +{nice} applied "
                     f"(nice={os.nice(0)})")
    else:
        logging.info("rebuild child: CPU nice not applied (os.nice failed); "
                     "continuing")


def _main(argv: list[str]) -> int:
    if len(argv) != 1:
        print("usage: python -m ipdb._rebuild_child <source_name>",
              file=sys.stderr, flush=True)
        return 2
    # stderr 除 traceback 外也是人类可读日志面:载入期排除留痕
    # (issue #183 infra noise filter 计数)是 INFO 级,不配置会落
    # lastResort(WARNING+)之下不可见;父进程成功路径会把 stderr 行转发
    # 到容器日志(见 _tasks._rebuild_via_subprocess)。
    import logging
    logging.basicConfig(level=logging.INFO)
    # IO 优先级(#657)在动磁盘之前设好;失败不挡重建,见 _maybe_set_io_low_priority。
    _maybe_set_io_low_priority()
    # CPU 优先级(#932)同点同契约:失败不挡重建,见 _maybe_set_cpu_low_priority。
    _maybe_set_cpu_low_priority()
    # registry 导入只构源对象元数据,不开 LMDB reader;数据目录经继承的
    # IP_RADAR_DATA_DIR 在本进程导入期解析,与父进程同源。
    import ipdb._registry as _registry
    src = _registry.find_source(argv[0])
    if src is None:
        print(f"source not found: {argv[0]}", file=sys.stderr, flush=True)
        return 2

    last_emit = 0.0

    def _progress(received: int, total: int) -> None:
        nonlocal last_emit
        now = time.monotonic()
        finished = total > 0 and received >= total
        if not (finished or now - last_emit >= _PROG_INTERVAL_S):
            return
        last_emit = now
        print(f"PROG {received} {total}", flush=True)

    def _stage(name: str) -> None:
        # 提交段阶段心跳(#658):sync/compact 拷贝天然无 PROG,停顿线
        # 60 分钟一视同仁曾把静默提交段的 v6 腿整条杀掉。任何一行 stdout
        # 都会重置父进程停顿计时,阶段名由父进程落任务记录 + 日志。
        # 任何源的提交段都发——注册口在 _lmdb.set_stage_sink(#658 PR3a),
        # 不再依赖源签名带不带 stage。
        print(f"STAGE {name}", flush=True)

    try:
        # 预检而非 try/except TypeError 回退(同 _run_task:后者会吞 rebuild
        # 内部真实 TypeError)。
        from ipdb._sources._lmdb import set_stage_sink
        set_stage_sink(_stage)
        # #913:物化段起点时钟,在 src.rebuild() 之前交底(接缝先例
        # set_stage_sink 同点);用与 mat_s 计算同一个时钟 time.monotonic
        # ——mat_s = 本点 → 提交机入口打点,即「子进程入口 → 进提交机」。
        from ipdb._sources._lmdb import set_rebuild_origin
        set_rebuild_origin(time.monotonic())
        params = inspect.signature(src.rebuild).parameters
        kwargs = {}
        if "progress" in params:
            kwargs["progress"] = _progress
        # #981 B2 接线:有键库(has_keys)的源走 rebuild_with_keys
        # (键库暂存 → IP 重建 → 二次签名核对 → 键库提交);无键库源逐字
        # 等价 src.rebuild(**kwargs),行为与改前完全一样。
        from ipdb import _strkeys
        count = (_strkeys.rebuild_with_keys(src, **kwargs) if kwargs
                 else _strkeys.rebuild_with_keys(src))
    except Exception:
        import traceback
        traceback.print_exc()
        return 1
    print(f"OK {count}", flush=True)
    return 0


if __name__ == "__main__":
    sys.exit(_main(sys.argv[1:]))
