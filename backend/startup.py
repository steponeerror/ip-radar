"""应用启动与关停的接线(卡 6 R3,#2075)。

本文件是 main.py 里「启动接线段」的原样搬家:启动前检查、冷启动分流、
探测器与调度器装配、lifespan 的起停顺序、服务状态文件与重启通知。
main.py 只从这里拿两个名字:lifespan(app 的寿命期)和 auto_refresh_status
(/api/db-status 读)。其余名字保持搬来时的私有名,测试仍打私有名补丁。

import 方向只有一条:main → startup → routers.deps → ipdb。本文件顶层和
函数体内都不许 import main(布局守卫 test_routers_layout.py 盯着)。
启动顺序、收尾顺序、后台线程登记处的裁决见文档仓
docs/adr/0032-background-registry.md(决策四);在这里改顺序要回去改那条 ADR。
"""
import json
import logging
import math
import os
import threading
import time
from contextlib import asynccontextmanager
from pathlib import Path

from fastapi import FastAPI

from ipdb import (
    load_db, manager, stale_source_names,
)
from ipdb import _batch_pool
from ipdb import _background   # 卡 4:关停时 stop_all_and_wait(#2055 / ADR 0032)
from ipdb import _coldstart
from ipdb import _warm as _ipdb_warm  # lifespan 起/停保温线程(#620)
from ipdb import _dns_obs as _ipdb_dns_obs     # #1048 D2:折索引线程 dns-index
from ipdb import _dns_round as _ipdb_dns_round  # #1048 D2:探活线程 dns-probe
from ipdb import _registry as _ipdb_registry
from ipdb import _psl as _ipdb_psl     # #678 B3:公共后缀表预热(B1 评审 E)
from ipdb._sources import _lmdb as _ipdb_src_lmdb   # #909 读者句柄关闭口(lifespan shutdown 调)
from ipdb import _auth as _ipdb_auth
from ipdb import _apikeys as _ipdb_apikeys
from ipdb import _tokens as _ipdb_tokens
from ipdb import _alert_channels as _ipdb_alert_channels   # 通知渠道读写口(#741)
from ipdb import _alerts as _ipdb_alerts   # lark_events 幂等读/写(#741 回调)
from ipdb import _update as _ipdb_update
from ipdb import _paths as _ipdb_paths
from ipdb import _version as _ipdb_version
from routers.deps import _cold_gate, _offline_enabled_names


def _cleanup_orphan_tmp(data_dir: Path) -> None:
    """lifespan 最早期:删 OOM kill / SIGKILL 残留。此时无 worker 在跑。

    LMDB 时代:_write_staged 的暂存文件(``<name>.lmdb.{count,cov,ptr,disjoint}.new.<pid>``,
    换名前被 SIGKILL/OOM 杀掉则永留 —— 异常路径由 _write_staged 自清、
    cleanup_stale 也按 *.new.<纯数字> 形制补扫(#1939),这里照旧多兜一层)。
    一次性迁移清洁工:MMDB 时代的 ``*.mmdb.*.tmp`` / ``*.mmdb.new.*`` 旧文件
    还在用户机器上,一并清掉。
    """
    orphans = list(data_dir.glob("*.lmdb.count.new.*")) \
        + list(data_dir.glob("*.lmdb.cov.new.*")) \
        + list(data_dir.glob("*.lmdb.ptr.new.*")) \
        + list(data_dir.glob("*.lmdb.disjoint.new.*"))
    orphans += list(data_dir.glob("*.mmdb.*.tmp")) + list(data_dir.glob("*.mmdb.new.*"))
    orphans += list(data_dir.glob("*.mmdb.count.new.*")) + list(data_dir.glob("*.mmdb.cov.new.*"))
    for tmp in orphans:
        try:
            tmp.unlink()
        except OSError:
            pass


_valve_stop: threading.Event | None = None

# 卡 4 / ADR 0032:关停时 stop_all_and_wait 的总时限。5 秒的来历:docker
# 缺省宽限 10 秒,一半给登记处的停+等,一半留给进程自然退出(所有者
# 2026-12-26 Q18;登记处内部按剩余条数均分这条时限)。
_SHUTDOWN_WAIT_S = 5.0


def _ensure_valve_sampler() -> None:
    """Start the memory-valve sampler thread once per process (#2014:
    采样线程经 manager.start_valve_sampler 起,cv 由 manager 自带,
    本处不再直摸队列条件变量)。"""
    global _valve_stop
    if _valve_stop is not None:
        return
    _valve_stop = threading.Event()
    manager.start_valve_sampler(_valve_stop, interval=2.0)


_refresh_scheduler = None


def auto_refresh_status() -> dict:
    """「服务会不会自动刷新」查询口(#478:/api/db-status 响应的
    auto_refresh 段)。

    enabled = 配置上开没开:IPRADAR_AUTO_REFRESH=0 时调度器根本不装配
    (见 _ensure_refresh_scheduler)→ False;装配了的四项经
    RefreshScheduler.auto_refresh_status() 公开方法出,本函数不碰
    调度器的私有名。"""
    if _refresh_scheduler is None:
        return {"enabled": False, "running": False,
                "interval_s": None, "last_scan_age_s": None,
                "scheduler_age_s": None}
    return _refresh_scheduler.auto_refresh_status()


_ops_detectors_installed = False
_admission_probe_installed = False


def _ensure_ops_detectors(manager=None, *, _reset_flag: bool = False) -> None:
    """P1 T2 确定性探测器装配(票 #154,spec #152 §2;生产启动单点,幂等)。

    下载失败探测器 → manager.register_terminal_hook(_tasks._settle 终态缝,
    只读旁挂:异常全吞,任务状态机零语义变化,#2014 注册制取代单槽属性
    ——make_download_fail_detector() 每调产生新闭包,幂等靠本模块旗标);
    超龄探测器 → RefreshScheduler 的 on_scan(在 _ensure_refresh_scheduler
    构造时装配,扫描节律即探测节律)。装配在 lifespan 而非 import 侧效应:
    测试进程 import main/_registry 零激活,既有套件位等价;探测面故障经
    挂点独立兑错,不碰查询门/串行车道。注册顺序在 _ensure_warm_hooks 之前
    (lifespan 装配序),终态钩子按注册序调用 = 探测器先于保温,行为不变。
    manager / _reset_flag 是只给测试用的参数缝(私名 patch 基线只许降,
    #557):manager 缺省取注册表单例;_reset_flag 仅供测试复位旗标。
    """
    global _ops_detectors_installed
    if _reset_flag:
        _ops_detectors_installed = False
        return
    if _ops_detectors_installed:
        return
    from ipdb import _ops_detectors
    if manager is None:
        from ipdb._registry import manager as _registry_manager
        manager = _registry_manager
    manager.register_terminal_hook(_ops_detectors.make_download_fail_detector())
    _ops_detectors_installed = True


def _ensure_admission_probe(manager=None, *, _reset_flag: bool = False) -> None:
    """#2176 乙2:独占率准入探针装配(lifespan 单点,幂等;照
    _ensure_ops_detectors 模式)。开关 IP_RADAR_ADMISSION_PROBE 缺省开
    (所有者裁 R2=a);设 0 时本函数早退——不装钩子、不起线程,启动
    路径与本功能未装时逐字一致。产条只开条目 + 告警,机器不自动停用
    源(R1)。终态钩子与探测器/保温并存(register_terminal_hook 逐条
    调、异常各自隔离);注册序在探测器之后、保温之前(lifespan 装配
    序)。manager / _reset_flag 是只给测试用的参数缝(同 #557)。"""
    global _admission_probe_installed
    if _reset_flag:
        _admission_probe_installed = False
        return
    if _admission_probe_installed:
        return
    from ipdb import _admission_probe
    if not _admission_probe.enabled():
        return
    if manager is None:
        from ipdb._registry import manager as _registry_manager
        manager = _registry_manager
    manager.register_terminal_hook(_admission_probe.on_task_terminal)
    _admission_probe.start_background()
    _admission_probe_installed = True


def _ensure_ssd_cache_warm() -> None:
    """#620 缓存盘保温接线(lifespan 单点;2026-11-29)。

    总开关 IP_RADAR_DISK_CACHE_TIER 恰好 =1 才起后台线程和钩子(默认关:
    不起线程、不装钩子、不读任何文件,与未装本功能完全一样;总开关的
    读数函数 ipdb._disk_tier.enabled 归并行工单 #619,本处只经
    _ipdb_warm.enabled() 间接调)。
    三个触发点:①暖启动在 _startup() 的 load_db() 之后线程首跑整读;
    冷启动在整批 done 后经批完成钩子整读;②单源重建 done 后经终态钩子
    只读该源;③定期 IP_RADAR_WARM_INTERVAL_H 整读。
    装配在 lifespan 而非 import 侧效应(与探测器同模式,测试进程
    import 零激活)。"""
    _ensure_warm_hooks()
    _ipdb_warm.start_background()


_segtable_installed = False


def _ensure_segtable(*, _reset_flag: bool = False) -> None:
    """段表终态触发装配(#2175 / #2150 a1b;生产启动单点,幂等,照
    _ensure_ops_detectors 模式)。

    开关 IP_RADAR_SEGTABLE 代码缺省关:不注册钩子,与未装本功能完全一样
    (compose 生效行缺省开,#2221 T24;import 零激活,测试进程位等价)。
    开着时注册一个终态钩子:源任务 done → mark_source_stale(过期集;
    读侧守卫,不受写侧建表开关控制,review-T16-writer-r2 P0)→ 登记待
    刷新集合 + 去抖计时(10 分钟去抖、最长 30 分钟,R2=a)→ 计时线程
    到点串行建两族(等内存阀门 → 子进程建表 python -m ipdb._segtable)
    → .ptr 两段提交 = 原子换表 → 进程内视图换新(全在 _segtable.
    on_task_terminal / _timer_loop;查询读面已由 a2 (#2188) 的
    query_skip_names 接上,worker 侧对账见 _batch_pool._ensure_fresh_registry)。
    写侧建表开关 IP_RADAR_SEGTABLE_BUILD 缺省关时,钩子仍记过期集、但不
    排建表,schedule_upgrade_rebuild 同样回 False(表不随源刷新重建;
    开关口径见 _segtable.BUILD_ENV_VAR)。装配在 lifespan 的 ssd_cache_warm
    之后、不在 _ensure_warm_hooks 里——那函数被 IP_RADAR_DISK_CACHE_TIER
    包住,段表开关独立于它。注册序在保温钩子之后,终态钩子按注册序调用,
    互不影响(各自异常隔离)。
    """
    global _segtable_installed
    if _reset_flag:
        _segtable_installed = False
        return
    if _segtable_installed:
        return
    from ipdb import _segtable
    if not _segtable.segtable_enabled():
        return
    # 启动孤儿清扫(设计 §5.4;T22):建表链路接起来之前先清一次段表
    # 孤儿(非现役纪元目录 / buckets-tmp / 死 pid 暂存 ptr;命名规则认不
    # 出的一律不碰,宁少删)。只在装配时调一次,幂等靠 _segtable_installed。
    removed = _segtable.cleanup_stale()
    if removed:
        logging.getLogger(__name__).info(
            "segtable: startup cleanup removed %d orphan path(s): %s",
            len(removed), ", ".join(removed))
    from ipdb._registry import manager
    manager.register_terminal_hook(_segtable.on_task_terminal)
    # 格式 2 升级重建(#2221 §4.2):注册钩子后按 needs_rebuild 排一次
    # (schedule_upgrade_rebuild 内部自查格式、异常自吞,不拖累启动;
    # 受写侧建表开关 IP_RADAR_SEGTABLE_BUILD 门控,缺省关时回 False)。
    # 只排 v4:v6 的格式 2 写侧归 T17,现在接上等于每次启动白建一次格式 1。
    _segtable.schedule_upgrade_rebuild("v4")
    _segtable_installed = True


_keytable_installed = False


def _ensure_keytable(*, _reset_flag: bool = False) -> None:
    """键表终态触发装配(#2221 T26;照 _ensure_segtable 模式,幂等)。

    开关 IP_RADAR_KEYTABLE 缺省关:不注册钩子,与未装本功能完全一样
    (import 零激活)。开着时注册一个终态钩子:源任务 done → 该源入过期
    直问集 + 去抖计时 → 计时线程到点等内存阀门 → 子进程建表
    (python -m ipdb._keytable build,任务书 T26 §4)→ ptr 两段提交 =
    原子换表 → get_view() 换视图。needs_rebuild 为真(ptr 缺 / 格式不符)
    时启动即排一次建表(request_build("__startup__"),任务书 §8 R2:
    不拿假任务字典骗钩子;__startup__ 不在表 meta.names 里,无副作用)。
    装配在 lifespan 的 _ensure_segtable 之后;注册序在段表钩子之后,
    终态钩子按注册序调用、互不影响(各自异常隔离)。
    """
    global _keytable_installed
    if _reset_flag:
        _keytable_installed = False
        return
    if _keytable_installed:
        return
    from ipdb import _keytable
    if not _keytable.keytable_enabled():
        return
    from ipdb._registry import manager
    manager.register_terminal_hook(_keytable.on_task_terminal)
    if _keytable.needs_startup_build():
        _keytable.request_build("__startup__")
    _keytable_installed = True


def _ensure_hash_retention_seed() -> None:
    """#1043 H2:启动加载完成后起后台守护线程,对未归档且已有证据索引纪元的
    启用带证据索引的源做一次首次播种(设计稿 §3.4 用例 15)。空数据目录 / 冷启动
    无已提交键库时线程零写盘秒退;放在启动段末尾,不挡任何启动步骤。"""
    from ipdb import _hashretention
    from ipdb._hashretention._layout import default_root
    # #1995 二审:目录在这里(起线程的线程)解析一次定死,线程内不再
    # 运行期重读环境变量。
    _hashretention.start_seed_background(root=default_root())


def _ensure_dns_obs() -> None:
    """#1048 切法二 D2:lifespan 末尾起折索引线程 dns-index;
    仅在 IP_RADAR_RESOLVER 配置合法时再起探活线程 dns-probe;
    #1049 D3:configured 时最后起 dns-round 调度线程(顺序固定:
    dns-index → dns-probe → dns-round,调度器起跑前先等孤儿回收完成)。
    默认未配置(或空串)时零线程零 DNS 包,resolver.state 报 "off";
    磁盘上有旧解析记录时 dns-index 照常把最近窗口折进内存供后续
    D4 / D5 读取。放在启动段末尾,不挡任何启动步骤。"""
    idx = _ipdb_dns_obs.start_background()
    st = _ipdb_dns_round.start_background()
    _ipdb_dns_round.start_scheduler_background(manager=manager, index=idx,
                                               state=st)


def _ensure_warm_hooks() -> None:
    """#620 触发点 1/2 的任务系统接线(总开关关着时整个不装,brief §2.4)。

    #2014 注册制:保温腿直接 register_terminal_hook / register_batch_done_hook
    (_tasks._settle / _maybe_finish_batch 锁外消费,按注册序调用、异常各自
    隔离)。探测器在 lifespan 更早装配(#154),注册序即调用序——探测器
    先于保温,与旧链式包装行为一致,35 行链式包装删除。开关未开时早退,
    manager 一个钩子都不注册——与未装本功能完全一样。幂等:register_*
    对同一函数对象去重,同进程 lifespan 跑两次(测试里多个 TestClient)
    不叠加。"""
    if not _ipdb_warm.enabled():
        return
    from ipdb._registry import manager
    manager.register_terminal_hook(_ipdb_warm.on_task_terminal)
    manager.register_batch_done_hook(_ipdb_warm.on_batch_done)


def _recover_ops_rounds() -> None:
    """boot 孤儿扫描(lifespan 单点;#558 切桥;v1 恢复面已随 #559 票 B 删)。

    新引擎(agent-v2)孤儿轮的只读扫描与台账留痕(如实显示,不判死不续跑)
    全在 ipdb/_ops_rounds.recover_inflight_rounds;此处只接线 + 失败不阻塞
    启动(扫描自身失败当没有孤儿,下次启动再扫)。
    """
    from ipdb import _ops_rounds
    from ipdb._registry import manager
    try:
        _ops_rounds.recover_inflight_rounds(manager)
    except Exception:
        logging.getLogger(__name__).warning(
            "ops boot 孤儿扫描接线失败(当没有孤儿,下次启动再扫)", exc_info=True)


def _materialize_ops_derived_files() -> None:
    """boot 派生文件物化(lifespan 单点;#977,2026-12-08)。

    web-search.json/auth.json 的写口原本只有 spawn(_ops_rounds._round_env)
    一条路,而生产定时轮(#364 起)cron 脚本 docker exec 直跑引擎不经后端——
    后端长期不拉轮时页面配置的搜索链/key 对定时轮不生效、删掉的 key 留旧
    auth.json 继续生效。启动时与配置写后(routers/ops.py 两个 handler)同调
    materialize_derived_files 补齐写口;safe 版吞异常只告警不阻塞启动
    (与 _recover_ops_rounds 同模式)。"""
    from ipdb import _ops_rounds
    _ops_rounds.materialize_derived_files_safe(logging.getLogger(__name__))


def _ensure_refresh_scheduler(_thread_start=None) -> None:
    """Start the background auto-refresh scheduler once per process.

    Mirrors _ensure_valve_sampler. Disabled entirely when
    IPRADAR_AUTO_REFRESH=0 (/api/db-status 的 auto_refresh 段如实报
    enabled=False,#478;本函数旧注释指向的 /api/scheduler/status 端点
    已不存在,查询口就是 db-status).
    """
    global _refresh_scheduler
    if os.environ.get("IPRADAR_AUTO_REFRESH", "1") == "0":
        return
    if _refresh_scheduler is not None:
        return
    from ipdb._scheduler import RefreshScheduler
    from ipdb._registry import (
        enabled_offline_sources, keys_rebuild_reason, _needs_rebuild_of)
    # P1 T2(票 #154):超龄探测器搭 scheduler 扫描节律(on_scan 只读旁挂,
    # 扫描尾独立兑错);探测器装配统一见 _ensure_ops_detectors。
    # #2157:同一节律并排挂退役线探测器(只读 + 开条目,不自动停用);
    # 经模块属性调用,既有测试 patch run_staleness_detector 名字不受影响。
    from ipdb import _ops_detectors

    def _on_scan(sources, now=None):
        _ops_detectors.run_staleness_detector(sources, now=now)
        _ops_detectors.run_retire_line_detector(sources, now=now)
        # #2221 T35:盘账本探测器(只报)同一节律并排;不取 sources
        #(量的是数据目录,与源清单无关),经模块属性调用,同上。
        _ops_detectors.run_disk_detector()

    interval = int(os.environ.get("IPRADAR_REFRESH_INTERVAL_SEC", "1800"))
    _refresh_scheduler = RefreshScheduler(
        manager=manager,
        enabled_offline_sources=enabled_offline_sources,
        needs_rebuild_of=_needs_rebuild_of,
        interval=interval,
        on_scan=_on_scan,
        keys_rebuild_reason_of=keys_rebuild_reason)
    # _thread_start:只给测试用的参数缝(私名 patch 基线只许降,#557);
    # 缺省 None = 生产行为不变。
    (_thread_start or _start_refresh_scheduler_thread)(
        _refresh_scheduler, threading.Event())
    logging.getLogger(__name__).info(
        "auto-refresh scheduler started (interval=%ds)", interval)


def _start_refresh_scheduler_thread(sched, stop_ev) -> None:
    """起 refresh-scheduler 线程并登记进登记处(卡 4 U4,#2055)。
    线程创建和登记不读模块全局,测试可拿假调度器直接调。"""
    name = _background.unique_name("refresh-scheduler")
    t = threading.Thread(target=_run_refresh_scheduler, args=(name, sched, stop_ev),
                         daemon=True, name="refresh-scheduler")
    # 先登记再 start(U4 §11-1):start() 抛异常留下的登记无害,等待
    # 动作对没起过的线程直接回「已结束」。
    _background.register(name, stop_ev.set,
                         lambda limit: _background.join_thread(t, limit))
    t.start()


def _run_refresh_scheduler(name, sched, stop_ev) -> None:
    """线程体小包装:正常返回、抛异常、被叫停三种退出都注销(U4)。"""
    try:
        sched.start(stop_ev)
    finally:
        _background.unregister(name)


def _is_cold_start() -> bool:
    """True if NO enabled offline source has an existing data file on disk.

    All sources are offline file-backed (online enrichers removed, spec 2026-08-19 §4.1 D1).
    A source missing the ``_path`` attribute entirely is treated as having no
    data (defensive; real offline sources always set it in IpListSource.__init__).
    """
    from ipdb._registry import enabled_sources
    return not any(getattr(s, "_path", None) and Path(s._path).exists()
                   for s in enabled_sources())


def _cold_start_background():
    """Cold start reduced to enqueueing the build batch: the integral gate
    (_cold_gate.db_ready) is driven by live task state, so this thread needs no
    blocking waits — settle and deadline handling live in the gate itself.
    An exception here only abandons the build attempt: zero sources loaded
    → gate holds → WarmupBanner shows failure/retry, with a log record."""
    try:
        _ensure_valve_sampler()
        names = _offline_enabled_names()
        if not names:
            return  # 全在线源部署:db_loaded() 恒 True,require_ready 直放行
        manager.enqueue_batch(names)
    except Exception:
        logging.getLogger(__name__).exception(
            "cold-start background thread failed")


def _startup_warm():
    """Warm path: load all sources from disk immediately, then refresh any stale
    ones in the background (non-blocking — the whole point of the warm branch)."""
    from ipdb._registry import keys_rebuild_reason, sources_needing_rebuild
    load_db()
    _ensure_valve_sampler()
    needs_rebuild = sources_needing_rebuild()
    stale = stale_source_names()
    # 键库补建(#989):指针缺失/旧于原始文件的带证据索引的源并入补账批,首次
    # 部署多源同判时靠现有串行源锁与内存阀门逐个推进,不新写并发控制。
    enabled = _ipdb_registry.enabled_sources()
    keys_rebuild = []
    for s in enabled:
        reason = keys_rebuild_reason(s)
        if reason is not None:
            keys_rebuild.append(s.name)
            logging.getLogger(__name__).info(
                "startup_warm: enqueueing %s for key-store rebuild (reason=%s)",
                s.name, reason)
    merge = list(dict.fromkeys(needs_rebuild + keys_rebuild + stale))
    if merge:
        by_name = {s.name: s for s in enabled}
        merge.sort(key=lambda n: _coldstart.catchup_footprint(by_name.get(n)))
        manager.enqueue_stale(merge)


def _run_cold_start(name: str) -> None:
    try:
        _cold_start_background()
    finally:
        _background.unregister(name)


def _startup():
    _ipdb_update.reconcile_on_startup()  # F2:启动对账上次更新结果
    # 孤儿库一行 WARNING(只报不删,#1970,#1968 裁决 B)。挂在启动处:
    # warm / 冷启两条路的 pending 统计(sources_needing_rebuild 等)都只
    # 按注册表源逐个查,从不列数据目录一层,孤儿库在任何 pending 读数
    # 里都不可见;这里一次一层扫描补上可见性(缺省路径实测 118.6 ms /
    # 生产镜像,含 guard_filenames 静态解析,2026-12-25 只读计时),不另
    # 设常驻扫描。冷启分支也要报(冷启恰是孤儿库最多见的场景之一)。
    _ipdb_registry.warn_orphan_stores()
    if _is_cold_start():
        _cold_gate.arm_from_now()  # 冷启预臂:窗锚进程起点(慢启动兜底)
        name = _background.unique_name("cold-start")
        t = threading.Thread(target=_run_cold_start, args=(name,),
                             daemon=True, name="cold-start")
        # 没有停止动作:它只往 manager 排活,排进去的活由 manager 那条的停法叫停。
        _background.register(name, None,
                             lambda limit: _background.join_thread(t, limit))
        t.start()
    else:
        _startup_warm()


def _warn_unknown_private_sources() -> None:
    """R2 修波 F2：env 私源名单拼错/大小写不匹配时 exact-match 静默失效
    （该源照常公开，零信号）——启动点名告警；不 fail-fast（错配不该
    brick 启动）。已知对照集 = known_source_names。"""
    unknown = (_ipdb_registry.private_source_names()
               - set(_ipdb_registry.known_source_names()))
    if unknown:
        logging.getLogger(__name__).warning(
            "IP_RADAR_PRIVATE_SOURCES has unknown source names "
            "(exact match, check spelling/case): %s", ", ".join(sorted(unknown)))


# A6(#900):重启通知状态文件(在 <data_dir> 下,与 source_state.json 同层)
_SERVICE_STATE_NAME = "service-state.json"


def _read_service_state(path: Path) -> dict:
    """读 service-state.json(#900 A6)。文件缺 → {};坏 JSON → {} +
    warning(状态文件损坏不该挡启动,与 _recover_ops_rounds 同律);
    合法 JSON 但非对象(null/[]/数字,修批 S-1)→ {}:否则 prev.get 在
    调用方抛 AttributeError 被吞,永不自愈。"""
    try:
        state = json.loads(path.read_text(encoding="utf-8"))
    except FileNotFoundError:
        return {}
    except Exception:
        logging.getLogger(__name__).warning(
            "service-state.json 不可读(当无上次记录)", exc_info=True)
        return {}
    return state if isinstance(state, dict) else {}


def _write_service_state(path: Path, state: dict) -> None:
    """原子写(先 tmp 后 replace;半截 JSON 会被 _read_service_state 当 {})。"""
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.with_name(path.name + ".tmp")
    tmp.write_text(json.dumps(state, ensure_ascii=False), encoding="utf-8")
    tmp.replace(path)


def _fmt_duration_h(hours: float) -> str:
    """重启通知时长档(修批 S-7):<1h 走「N 分钟」(不足 1 分钟
    「不到 1 分钟」),≥1h 沿用 _alerts._fmt_hours(小时/天档不动)——
    40 秒的抖动重启不再显成「启动于 1h前」。"""
    if hours < 1.0:
        minutes = hours * 60.0
        if minutes < 1.0:
            return "不到 1 分钟"
        return f"{math.ceil(minutes)} 分钟"
    return _ipdb_alerts._fmt_hours(hours)


def _notify_service_restart(now_fn=time.time) -> None:
    """A6 容器重启通知(#900;lifespan 启动单点)。

    读 <data_dir>/service-state.json:无记录 → 「首次启动/无上次运行
    记录」;有 started_at + last_stopped_at → 「上次运行 X,正常退出」;
    有 started_at 无 last_stopped_at → 「上次未正常退出(启动于 X 前)」。
    推一条「服务已重启(版本 V,…)」后写本次 started_at(清 stopped_at)。
    推送出口沿用 _alerts.push 的装配门(IP_RADAR_ALERT_URLS 未配 = 纯
    no-op,False;pytest 里不会真发);状态文件照写(数据目录本就是运行
    态面,顶层 conftest 已把它兑到 pytest tmp)。时长经 _fmt_duration_h
    (一个拼写;≥1h 档转 _alerts._fmt_hours)。now_fn:测试缝(钉死
    「X 前」的算术;本次 started_at 同用它,修批 S-8)。任何异常只 log
    不阻塞启动。
    """
    try:
        path = _ipdb_paths.data_dir() / _SERVICE_STATE_NAME
        prev = _read_service_state(path)
        started = prev.get("started_at")
        stopped = prev.get("last_stopped_at")
        now = now_fn()
        if not isinstance(started, (int, float)):
            detail = "首次启动/无上次运行记录。"
        elif isinstance(stopped, (int, float)) and stopped >= started:
            detail = (f"上次运行 {_fmt_duration_h((stopped - started) / 3600.0)},"
                      "正常退出。")
        else:
            # 修批 S-6:崩溃循环节流轻做——上次启动距今 <10 分钟且无
            # last_stopped_at(docker restart 退避封顶 1 分钟,稳态可达
            # 1 条/分钟)文案前标「短时间内反复重启」,仍每启动推一条
            # (是否抑制推送达本身归人裁,本票不做)。
            loop = ("短时间内反复重启;"
                    if not isinstance(stopped, (int, float))
                    and now - started < 600 else "")
            detail = (f"{loop}上次未正常退出(启动于 "
                      f"{_fmt_duration_h(max(0.0, now - started) / 3600.0)}前)。")
        _ipdb_alerts.push(
            f"ipradar: 服务已重启(版本 {_ipdb_version.VERSION})", detail)
        _write_service_state(path, {"started_at": now})
    except Exception:
        logging.getLogger(__name__).warning(
            "服务重启通知失败(不阻塞启动)", exc_info=True)


def _mark_service_stopped() -> None:
    """A6 优雅停机(#900):lifespan shutdown 写 last_stopped_at。
    没有本次 started_at(如旧版升级后的首次停机)不写悬空 stopped_at;
    失败只 log——停机路径不可被告警状态卡住。"""
    try:
        path = _ipdb_paths.data_dir() / _SERVICE_STATE_NAME
        state = _read_service_state(path)
        if not isinstance(state.get("started_at"), (int, float)):
            return
        state["last_stopped_at"] = time.time()
        _write_service_state(path, state)
    except Exception:
        logging.getLogger(__name__).warning(
            "service-state.json 停机写失败", exc_info=True)


def _log_eval_dir_startup(legacy_eval_dir: Path | None = None) -> None:
    """#1700:启动打实际评估目录路径;旧缺省目录有内容且与新缺省不同址时
    提示一次(不自动搬家,口径见 _paths.legacy_eval_dir_hint)。失败只
    log 不阻塞启动。独立函数(#1754 评审 P2-5:原来内联在 lifespan 里,
    拆出后 caplog 才有缝可钉;行为不变)。legacy_eval_dir 是测试参数缝
    (#1754 追加:私名 patch 计数门 #557,透传 legacy_eval_dir_hint,
    缺省 None = 生产行为不变)。"""
    _log = logging.getLogger(__name__)
    _log.info("eval report dir: %s", _ipdb_paths.eval_dir())
    if (hint := _ipdb_paths.legacy_eval_dir_hint(legacy_eval_dir)) is not None:
        _log.warning(hint)


def _warn_public_demo_misconfig() -> None:
    # 唯一生效值是 "1"(public_demo_enabled 精确比对)。"true"/"yes" 看似开了
    # 实则没开——守卫沉默、内部接口裸奔。启动时告警一次;绝不阻断启动。
    raw = os.environ.get("IP_RADAR_PUBLIC_DEMO")
    if raw and raw != "1":
        logging.warning(
            'IP_RADAR_PUBLIC_DEMO=%s has no effect; the only value that '
            'enables public demo mode is exactly "1"', raw)


@asynccontextmanager
async def lifespan(app: FastAPI):
    _warn_unknown_private_sources()
    _warn_public_demo_misconfig()
    _cleanup_orphan_tmp(_ipdb_paths.data_dir())
    # #1700:启动打实际评估目录路径;旧缺省目录有内容且与新缺省不同址时
    # 提示一次(不自动搬家,口径见 _paths.legacy_eval_dir_hint)。失败只
    # log 不阻塞启动。
    _log_eval_dir_startup()
    _ipdb_tokens.load()   # tokens.json → env(UI 优先裁决;须先于任何下载任务)
    _ipdb_alert_channels.load()   # 渠道列表 → IP_RADAR_ALERT_URLS(UI 优先;#741)
    _startup()
    _notify_service_restart()   # A6 容器重启通知(#900;读旧状态→推→写本次 started_at)
    _ensure_ops_detectors()
    _ensure_admission_probe()   # #2176 乙2:缺省开;设 0 时零装配
    _recover_ops_rounds()
    _materialize_ops_derived_files()
    _ensure_refresh_scheduler()
    _ensure_ssd_cache_warm()
    _ensure_segtable()
    _ensure_keytable()
    cpu, ram = _batch_pool.detect_host()
    env = os.environ
    # 公共后缀表预热(#678 B3,B1 评审 E):首次用表约 20ms 加载窗,
    # 别让它落在 fork 之前(池子是 spawn,这是零成本保险),第一个带
    # 域名的请求也不付这笔钱。数据文件缺了在 import 期就炸(_psl.py
    # 模块级 _read_version 直读文件,修批 P2-6 更正旧注「related 自然
    # 为空」);查询期加载失败 _load() 会重试并抛成 500。告警不挡启动。
    try:
        _ipdb_psl._load()
    except Exception as e:
        logging.getLogger(__name__).warning(f"public suffix list preload failed: {e}")
    # #1797 T4a-1:建池逻辑提成 _batch_pool.build_pools(recycle_pools 共用
    # 同一入口;换池后 worker 是 spawn 的,新池自己把注册表建全)。这里只
    # 调用 + set_pool/set_key_pool + set_active_layout + 打日志。
    pools = _batch_pool.build_pools(cpu, ram, env)
    _batch_pool.set_active_layout(n_workers=pools.n, m_pool=pools.m,
                                  source=pools.layout_source)
    _batch_pool.set_pool(pools.pool)
    # #1197:键行批执行器。共享池没建出来(M=1,如演示站 2 核)时,
    # build_pools 内部按主机形态补一个 1 worker 的键行专用池。
    _batch_pool.set_key_pool(pools.key_pool)
    logging.getLogger(__name__).info(
        "key rows executor: %s (%s)",
        "process pool" if pools.key_pool is not None else "inline threads",
        pools.key_reason)
    # admin 认证层(spec 2026-09-21 §6):幂等建表 + 引导 admin(无密码环境变量
    # 则不建,路由层 fail-closed 503)。放在启动段末尾,不阻塞查询门。
    await _ipdb_auth.init_auth_db()
    await _ipdb_apikeys.migrate_sources_column()
    await _ipdb_apikeys.ensure_demo_row()
    await _ipdb_auth.bootstrap_admin()
    _ensure_dns_obs()   # #1048 D2:最后起,不挡启动
    _ensure_hash_retention_seed()   # #1043 H2:首次播种(守护线程,不挡启动)
    try:
        yield
    finally:
        _mark_service_stopped()   # A6(#900):优雅停机写 last_stopped_at
        # 卡 4 / ADR 0032:关停时按登记倒序先停全部、再限时等。总 5 秒按条均分
        # (所有者 2026-12-26 Q18);docker 缺省宽限 10 秒,一半给停一半给进程退。
        unfinished = _background.stop_all_and_wait(_SHUTDOWN_WAIT_S)
        if unfinished:
            logging.getLogger(__name__).error(
                "后台线程没在 %g 秒内停下: %s", _SHUTDOWN_WAIT_S, unfinished)
        # 顺序 = 登记先后倒过来,和旧注释写的 调度器 → 探活 → 折索引 一致
        # (启动段 dns-index → dns-probe → dns-round 的调用顺序倒过来);
        # 长驻件各自在起线程处登记(U4)。
        # #1797 T4a-1:关停现读 get_pool()——运行期换过池后,启动时的
        # 局部变量指的已是旧池,不能再靠它关新池(测试 27)。测试往
        # get_pool 塞的假池没有 shutdown,只关真执行器。
        pool = _batch_pool.get_pool()
        if pool is not None and hasattr(pool, "shutdown"):
            pool.shutdown(wait=False)
        _batch_pool.set_pool(None)
        # #1197:键行池对称关停。
        key_pool = _batch_pool.get_key_pool()
        if key_pool is not None and hasattr(key_pool, "shutdown"):
            key_pool.shutdown(wait=False)
        _batch_pool.set_key_pool(None)
        # #909:退出前释放查询侧只读 LMDB 句柄(open_env_read 的进程内
        # 复用表按设计不显式 close;关口定义见 _sources._lmdb.close_read_envs)。
        _ipdb_src_lmdb.close_read_envs()
