"""哈希留存存储层(H1,工单 #1042)。只做再导出,不执行任何代码
(导入无副作用门:`python -c "import ipdb._hashretention"` 零输出、不建文件)。

「哈希留存」= 文件哈希被情报源列过、源以后不再列出、我们自己继续保留的那份记录
(只给文件哈希做;代码一律用 retention,避开仓里已指「存档证据」的
archive / has_archive,设计稿 §2.6)。接入点(rebuild_with_keys)是 H2,
查询并入是 H3;本包提供存储层与运维命令(python -m ipdb._hashretention)。
"""
from ipdb._hashretention._layout import (
    FORMAT_VERSION,
    RetentionBusy,
    RetentionError,
    RetentionUnavailable,
    StatsValue,
    default_root,
)
from ipdb._hashretention._store import (
    RetentionReader,
    RetentionStore,
    RoundReport,
    rebuild_from_raw,
    status,
    verify,
)
from ipdb._hashretention._layout import (
    clear_lag,
    read_lag,
    record_lag,
)
from ipdb._hashretention._query import (
    apply_retention,
    lookup_all,
    retention_block,
    source_retention,
)
from ipdb._hashretention._hook import (
    LagState,
    archive_source_keys,
    catchup_candidates,
    catchup_enabled,
    join_seed,
    lag_rows,               # #1999:/api/sources 每行留档状态
    lag_state,
    lag_warning_line,
    seed_thread_alive,
    seed_unarchived_sources,
    start_seed_background,
    stop_seed,
    TUNING,                 # #2327:盘忙让路阈值(公开测试缝)
    wait_disk_quiet,        # #2327:播种开轮前盘忙让路
)

__all__ = [
    "FORMAT_VERSION",
    "RetentionBusy",
    "RetentionError",
    "RetentionUnavailable",
    "RetentionReader",
    "RetentionStore",
    "RoundReport",
    "StatsValue",
    "default_root",           # 备注 8(修批 3):缺省根目录进包面(给 H2/运维)
    "rebuild_from_raw",      # 修批 P2-10:运维三件上包面(给 H2/运维脚本)
    "status",
    "verify",
    # ── H2(#1043)接入面 ──
    "clear_lag",
    "read_lag",
    "record_lag",
    "archive_source_keys",
    "seed_unarchived_sources",
    "start_seed_background",
    "stop_seed",
    "join_seed",
    "lag_warning_line",
    "lag_rows",               # #1999:逐源留档状态行表(/api/sources 用)
    "lag_state",              # #1989:落后态(纪元等式)读面
    "catchup_candidates",     # #1989:补播名单(纪元等式,.count 升序)
    "catchup_enabled",        # #1989 R5:补播开关读数
    "seed_thread_alive",      # #1989:播种线程在跑与否(调度器重拉前看)
    "TUNING",                # #2327:盘忙让路阈值
    "wait_disk_quiet",       # #2327:播种开轮前盘忙让路
    "LagState",
    # ── H3(#1044)查询面 ──
    "apply_retention",
    "lookup_all",            # P1-1(评审 2026-12-15):持锁一次性「开→查→关」帮手
    "retention_block",
    "source_retention",
]
