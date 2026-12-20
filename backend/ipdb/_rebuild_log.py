"""重建 committed 事件落卷(#898,A12)。

容器 stdout 日志此前无轮转上限(现由 compose logging max-size 管住),
committed 行(每条腿提交点的 epoch/键数/行数/计时,#670 落的 info 行)
只活在容器日志里。本模块把每条 committed 事件追加一行 NDJSON 到
<data_dir>/rebuild-log.ndjson(数据卷内,随卷持久;主镜像面 rsync 卷根
--delete-after 天然覆盖,无需另加备份清单;异地副本 RPO = 镜像节拍,
镜像 rsync 撞上追加中的文件时尾部可能半行,读侧按忽略末尾坏行处理)。

范围口径(修批 P1-1 写实,2026-12-06;#916 扩):持久化 committed、
下载**任务级**最终失败、部分容忍源**单家**失败三类事件(下段)。#905 只落 committed;下载最终失败行
(「证据永不灭失」动机案例 #744 主题 23)此前仍只在容器日志(容器
recreate 即失、150MB 轮转后也失),#910 起经 append_download_failed
同卷落 download_failed 事件,每行带 "event" 字段(committed 行补
"event": "committed";读取端无 event 字段按 committed 处理——向后
兼容)。#916 起范围扩到两类 download_failed 行:①任务级最终失败
(download() 整体抛到任务面,挂点 _tasks._run_task 下载 except);
②部分容忍源(13 家聚合源,如 vps_geofeeds InterServer 403 那类
单家 feed 失败)的**单家失败**——download 正常返回、失败只记
last_partial_failure,#916 起逐家落卷,行带 "partial": true 与
"feed": 家名(host/status 为 null)、无 "partial" 键 = 任务级行,
读取端可据此区分;②同形也覆盖**全挂路径**——部分容忍源全部
feed 失败整体 raise 时,#920 起任务级行之后同样逐家落单家行
(真因清单 = 源侧 last_partial_failure;读端分全挂轮/部分成功轮
靠同轮任务级行)。InterServer 403 案例是两类行的共同动机。
#1628 起范围扩到第四类:建库/解析**终态失败**(rebuild 抛到任务面
或子进程车道非零退出/读事故/停顿/spawn/管道/提交后 load 失败)落
rebuild_failed 事件(挂点 _tasks._run_task 进程内车道 except 与
_rebuild_via_subprocess 各失败终态;cancelled 不落行——用户动作,
同下载车道口径),行带 status(异常类名)与 exit_code(子进程退出
码,进程内为 null)——解析崩溃不再只活在容器日志(部署 recreate
即失,#744 探索 52 F2)。既有 committed/download_failed 行的键序与
字节输出不变(哲学 7「变起来不塌」)。

字段(任务书 #898 最少集 + 提交点在手的证据面):ts(wall clock)、
source(注册源名,如 tor_exits;直调 rebuild_lmdb 的脚本/测试没透传
源名时回落库名)、store(库名 <filename>.lmdb / <filename>.v6.lmdb)、
run(build 起点单调钟值,同一次重建的两族行同值可配对;跨进程/重启
不可比)、family、epoch、records(流式行数)、keys(实际键数)、
elapsed_s(进 rebuild 起到本腿提交点)、build_s / commit_s(与容器
日志 committed 行同口径;双族一遍路径两行 build_s 量同一段交错窗口、
不可相加,#670 注释同口径)、commit(代码版本,取 _version.VERSION ——
/api/version current 同源)。

写失败只记一行 warning,不影响重建(契约同 #657 的 set_io_low_priority:
任何失败都不挡重建)。文件追加写,每行一个 JSON 对象;每次追加 flush
+ fsync(对比同仓 _write_staged 对每张 sidecar 都 fsync 的口径——ptr
已 fsync,掉电不应丢已提交事件的行;commit 频率下 fsync 代价可忽略)。
"""
from __future__ import annotations

import json
import logging
import os
import threading
import time
from pathlib import Path

from . import _paths

LOG_NAME = "rebuild-log.ndjson"

# 下载/建库失败节流(#910;#916 键位扩;#1628 评审回修 P2 键前加 event
# 位、status 后加 exit_code 位):同一 (event, source, host 或 feed,
# status, exit_code) 10 分钟内只落一行,避免 403 持续时每轮刷新都写
# 一行;event 位保证 download_failed 与 rebuild_failed 互不吞行,
# exit_code 位保证 rc≠0 行不同退出码各自留一行。状态纯内存,重启清零
# (票体明示)。
_THROTTLE_S = 600
_throttle_lock = threading.Lock()
_recent_failures: dict[tuple[str, str, str, str, str], float] = {}


def rebuild_log_path() -> Path:
    """$IP_RADAR_DATA_DIR/rebuild-log.ndjson(路径解析走 _paths 单一真源,
    测试 monkeypatch env 即生效,与 _ops_store.ops_root 同款惰性)。"""
    return _paths.data_dir() / LOG_NAME


def append_committed(entry: dict) -> bool:
    """追加一行 JSON(调用方组字段,证据语义留在提交点 _commit_lane)。
    返回是否写成功;任何异常降级为 warning + False,绝不 raise。
    #910:无 event 字段的行在此补 "event": "committed"(setdefault——
    download_failed 路径已带自己的 event,不被覆盖;读取端对无 event
    的历史行按 committed 处理)。"""
    entry.setdefault("event", "committed")   # #910
    try:
        with open(rebuild_log_path(), "a", encoding="utf-8") as f:
            f.write(json.dumps(entry, ensure_ascii=False) + "\n")
            f.flush()
            os.fsync(f.fileno())   # 修批 S-5:ptr 已 fsync,行不落后于提交
        return True
    except Exception as e:            # noqa: BLE001 — 契约:任何失败不挡重建
        logging.getLogger(__name__).warning("rebuild-log append failed: %s", e)
        return False


def _append_throttled_event(entry: dict, event: str) -> bool:
    """#1628 从 append_download_failed 提纯的共用写面(节流 + event 标 +
    append_committed + 记账/清扫;#910/#916 契约逐字保留,两事件型共用
    节流键公式与 _recent_failures 表)。评审回修 P2(2026-12-20):键
    前加 event 位——原键 (source, host|feed, status) 不含 event,同源
    10 分钟内先落 download_failed 再出 rebuild_failed 会互相吞行(证据
    不灭失);status 后加 exit_code 位——rc≠0 行 status 恒 null,不同
    退出码(如 1 与 -9)原只留第一行。download_failed 行 exit_code
    恒无(None),键多一位不改变其行为。"""
    # #916:节流键 host 位可被 feed 占位——单家失败行不带 host/status
    # (host/status 恒 null),带 feed(家名短标签,如 "china6.txt"/"v6"
    # /云厂商名);任务级行照旧 host/status。同源同家 10 分钟一轮只落
    # 一行;同轮两家各自成键、各落一行。
    key = (event,
           str(entry.get("source")),
           str(entry.get("host") or entry.get("feed")),
           str(entry.get("status")),
           str(entry.get("exit_code")))
    with _throttle_lock:
        last = _recent_failures.get(key)
        if last is not None and time.monotonic() - last < _THROTTLE_S:
            return False
    entry["event"] = event
    if not append_committed(entry):
        return False
    with _throttle_lock:
        _recent_failures[key] = time.monotonic()
        # 顺手清窗外旧键:源数 × 状态数有界,但仍不积累陈账(方向有钉:
        # 修批 P2-1 用例回拨陈键验证新落行 + 陌生陈键被清)。
        now = time.monotonic()
        stale = [k for k, t in _recent_failures.items()
                 if now - t >= _THROTTLE_S]
        for k in stale:
            del _recent_failures[k]
    return True


def append_download_failed(entry: dict) -> bool:
    """下载失败事件落卷(#910 任务级最终失败;#916 扩部分容忍源单家
    失败——entry 带 feed 字段、partial: true,见模块头范围口径)。
    契约同 append_committed(同一文件、每行一 JSON、fail-soft 写失败
    只 warning),外加节流:同一 (event, source, host|feed, status,
    exit_code) 在
    _THROTTLE_S 窗口内只落一行,重复调用直接返回 False(节流返回值
    与写失败同形,调用方只用于留痕不分支)。本函数内部 fail-soft(经
    append_committed),调用方无需再包一层写异常处理;但 import 本身
    可能炸(#905 修批 P2-2 同款),调用点仍应整段 try。

    记账在写成功之后(修批 S-4):写失败的键不入账,下轮同键失败立刻
    重试落卷(证据永不灭失;宁可窗内多试写,不丢行)。检查与记账两段
    各自持锁,中间窗口并发同键可能双写一行——最坏多一行重复证据,
    不做写中占位(YAGNI,fsync 不持锁)。"""
    return _append_throttled_event(entry, "download_failed")


def append_rebuild_failed(entry: dict) -> bool:
    """建库/解析终态失败事件落卷(#1628;挂点 _tasks 的进程内车道
    except 与 _rebuild_via_subprocess 失败终态)。行型字段:既有
    download_failed 族字段 + status(异常类名,子进程 rc!=0 路径为
    null)+ exit_code(子进程退出码,进程内路径为 null)+ error_tail
    (异常文本/stderr 尾摘,调用方先脱敏截 200)。节流键与
    download_failed 同公式(source, host|feed, status)——建库失败行
    host 恒 null,同源同 status 10 分钟一轮只落一行。契约与记账语义
    同 append_download_failed(S-4 写成功后才记账)。"""
    return _append_throttled_event(entry, "rebuild_failed")
