"""重建 committed 事件落卷(#898,A12)。

容器 stdout 日志此前无轮转上限(现由 compose logging max-size 管住),
committed 行(每条腿提交点的 epoch/键数/行数/计时,#670 落的 info 行)
只活在容器日志里。本模块把每条 committed 事件追加一行 NDJSON 到
<data_dir>/rebuild-log.ndjson(数据卷内,随卷持久;主镜像面 rsync 卷根
--delete-after 天然覆盖,无需另加备份清单;异地副本 RPO = 镜像节拍,
镜像 rsync 撞上追加中的文件时尾部可能半行,读侧按忽略末尾坏行处理)。

范围口径(修批 P1-1 写实,2026-12-05 评审):本票只持久化 committed
事件;下载失败类行(如 vps_geofeeds InterServer 403,「证据永不灭失」
动机案例 #744 主题 23)仍只在容器日志,容器 recreate 即失、150MB 轮转
后也失——下载失败落卷另票做,不在本票范围。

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
from pathlib import Path

from . import _paths

LOG_NAME = "rebuild-log.ndjson"


def rebuild_log_path() -> Path:
    """$IP_RADAR_DATA_DIR/rebuild-log.ndjson(路径解析走 _paths 单一真源,
    测试 monkeypatch env 即生效,与 _ops_store.ops_root 同款惰性)。"""
    return _paths.data_dir() / LOG_NAME


def append_committed(entry: dict) -> bool:
    """追加一行 JSON(调用方组字段,证据语义留在提交点 _commit_lane)。
    返回是否写成功;任何异常降级为 warning + False,绝不 raise。"""
    try:
        with open(rebuild_log_path(), "a", encoding="utf-8") as f:
            f.write(json.dumps(entry, ensure_ascii=False) + "\n")
            f.flush()
            os.fsync(f.fileno())   # 修批 S-5:ptr 已 fsync,行不落后于提交
        return True
    except Exception as e:            # noqa: BLE001 — 契约:任何失败不挡重建
        logging.getLogger(__name__).warning("rebuild-log append failed: %s", e)
        return False
