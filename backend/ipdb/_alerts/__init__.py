# backend/ipdb/_alerts/__init__.py — 源活性告警:存储层 + 节奏计算 + 判定状态机 + 推送出口(Task 1-4)
"""告警包(单文件包,波 3 由 _alerts.py 原样搬入,工单 #2388)。

职责:告警推送与故障摘要(lark 事件去重、磁盘检查、周期调度入口)。
入口:包外只用 __all__ 里的名字;包内互调不在此列。
改它先读:backend/tests/alerts/ 与文档仓 design-revised.md §2.1。
不要放:推送渠道实现细节之外的解析逻辑。
"""
"""update_events 事件表、节奏推导与 evaluate 状态机(stdlib sqlite3 同步,每次操作新连接)。

事件历史恒开,与通知无关(约束 2):scheduler 每轮扫描按数据文件 mtime 对
水位(#455 source_watermark 表)经 observe_update 记账——「更新」的含义是
「数据文件被成功重写」(下载每次都重写文件,_download.py 的 os.replace;
上游内容没变也会留下记录),这张账量「刷新管道通不通」,量不出「上游冻结」
(后者只有运营健康轮的探测清单 ops/pipeline-core/feeds.txt 在看);
已知窄口(#455 评审 R-2;已关:#501 指纹、#509 调度器修改时间都改走
_data_files() 声明清单,存量库里的历史假事件仍按读数注意②识别):
目录型源把 .dl 暂存文件放在被观察的目录里,扫描恰好落在下载途中会按
暂存文件的 mtime 多记一条——窗口 = 下载时长 / 30 分钟,这类间隔远
小于下限、进不了中位数,对告警线无影响;
#467 起每行可选带 content_hash(文件字节指纹,只在落新事件时延迟算,
只记账不改行为,页面/告警逻辑不读):攒数回答「下载了、内容其实没变」
占多少,给「内容没变就不重建」的取舍留证据。用词对照:指纹 =
content_hash 列的值 = content_fingerprint() 的返回;「算指纹」指动作,
「哈希」只出现在 sha256 这类专有写法里。是磁盘上的字节不是解压后
内容:压缩件按压缩后的字节算(现只有 dbip_city.csv.gz、
rir_abuse/*.db.gz、rir_org/*.gz 存压缩件,分析时这些源的「变了」
读作「文件变了」)。读数的查询(SQLite ≥3.25 窗口函数,本机与生产容器
均 3.45+;每源相邻两次更新里指纹相同的占比,只统计两段都有指纹的
相邻对,窗口受 90 天 prune 约束):

  SELECT source, COUNT(*) AS pairs,
         SUM(content_hash = prev_hash) AS unchanged,
         ROUND(100.0 * SUM(content_hash = prev_hash) / COUNT(*), 1)
           AS unchanged_pct
  FROM (SELECT source, content_hash,
               LAG(content_hash) OVER (PARTITION BY source ORDER BY at, id)
                 AS prev_hash
        FROM update_events)
  WHERE content_hash IS NOT NULL AND prev_hash IS NOT NULL
  GROUP BY source ORDER BY unchanged_pct DESC, source;

读数注意:① dbip_city、rir_abuse、rir_org 是压缩字节口径;② 目录型源下载途中
被多记一条假更新的窗口已关(对有 _data_files() 覆写的源:#501 指纹、
#509 调度器 mtime 都改走声明清单,暂存件不再触发记账;钩子抛异常
退回旧口径时,窗口对那一个源重新打开,有 warning;历史库存量假事件
的识别办法不变:同一源的下一条事件在 1 小时内跟着来的,前一条按假
事件不计);③ 每源第一条带
指纹的事件是部署后的下一次真更新,第一对可比对要等第二次(存量库
首扫只写水位不补种)。
observed_interval_h 用近 90 天相邻间隔中位数回答"该源平时多久更一次"
(#455 起不计短于声明周期 1/4 的间隔——重建风暴密集重写留下的短间隔)。
evaluate 消费 scheduler 每轮快照,per (source, condition) 推进 alert_state
(转入/24h 重发/恢复/静默清理)并组装合并消息(约束 4/6,中文硬编码)。
IP_RADAR_ALERTS_DB 可覆盖 db 路径(测试逐用例隔离);缺省落在 _paths
数据目录(source_state.json 同目录),与 auth.db 同级。连接工厂按解析出的路径
字符串缓存(循 _auth._engine 惯例但同步版):生产单路径单工厂,env 切
tmp 即新键,互不串台。时间统一 epoch 秒落库(at REAL),对外 API 一律小时。

push 是唯一出站出口(约束 5):apprise 多 URL 推送,env IP_RADAR_ALERT_URLS
空 = 完全不通知;apprise 惰性 import(env 空不 import),任何异常 warning
吞掉永不 raise——跑在 scheduler 守护线程里,推送失败不得杀死调度。
"""
import hashlib
import json
import logging
import math
import os
import re
import shutil
import sqlite3
import time
from contextlib import closing
from pathlib import Path
from typing import Callable, Sequence

from .. import _paths

logger = logging.getLogger(__name__)

# 固定参数不设旋钮(约束 8)——90d 滚动窗口/清理、min events=5、K=4、
# fail≥2(#371 阈值 3→2:两连败即告,失败原因随文案,人看一眼能定位)、24h 重发
_WINDOW_S = 90 * 86400
_MIN_EVENTS = 5
_INTERVAL_FACTOR = 4
_FAIL_COUNT = 2
_RE_NOTIFY_S = 86400

# alert_state 的 condition 取值
_STALE = "stale"
_FAIL = "fail"
_READER = "reader"   # OL-4:ptr 在(库已建成)但 reader 未加载(load 抛/epoch 损坏)
_FROZEN = "frozen"   # #1677:上游冻结——同一份字节被连续拉到多次且超过内容停更线
_EVAL_ROUND = "eval_round"        # S6:月轮心跳过期/缺失(阈值 35d,Q10)
_EVAL_SOURCE = "monthly-eval"     # S6:月轮心跳在 alert_state 的伪源名
_EVAL_ROUND_THRESHOLD_H = 35 * 24  # 阈值 35.0d:月轮周期 30d + 5d 容差

_SCHEMA = """
CREATE TABLE IF NOT EXISTS update_events (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  source TEXT NOT NULL, at REAL NOT NULL, record_count INTEGER,
  content_hash TEXT,   -- #467:内容指纹(sha256 hex;可空,存量库经迁移补列)
  size_bytes INTEGER);  -- #1677:落盘字节合计(可空,存量库经迁移补列)
CREATE INDEX IF NOT EXISTS ix_update_events_source_at ON update_events(source, at);
CREATE TABLE IF NOT EXISTS alert_state (
  source TEXT NOT NULL, condition TEXT NOT NULL,   -- 'stale' | 'fail' | 'reader' | 'frozen'(#1677)
  active_since REAL NOT NULL, last_notified REAL NOT NULL,
  PRIMARY KEY (source, condition));
CREATE TABLE IF NOT EXISTS source_watermark (
  source TEXT PRIMARY KEY, mtime REAL NOT NULL);  -- #455:已记账的文件 mtime 水位
CREATE TABLE IF NOT EXISTS content_state (
  source TEXT PRIMARY KEY,
  content_hash TEXT,             -- 当前内容指纹;清空 = 删行(指纹读不到不算「相同」)
  first_seen REAL NOT NULL,      -- 这份内容首见时刻 = 换内容那条事件的 at(文件 mtime)
  same_fetches INTEGER NOT NULL, -- 这份内容已连续拉到的次数(含首见那次)
  last_seen REAL NOT NULL,       -- 最近一次拉到这份内容的时刻
  size_bytes INTEGER);           -- 最近一次的字节合计(取不到 NULL)
  -- #1677:每源一行的「当前内容」状态(方案甲,design-1677 §2)。与
  -- update_events 同库同事务更新(observe_update),epoch 重建不碰它
  -- (不在任何 epoch 目录,也不是 ptr)。不随 prune 修剪:内容一直不变
  -- 首见就一直留着,这正是要用它的原因(设计件 §2)。
CREATE TABLE IF NOT EXISTS ops_alert_state (
  scope TEXT NOT NULL, dedup_key TEXT NOT NULL,     -- scope = 产源(detector / itemize:<轮型>)
  active_since REAL NOT NULL, last_notified REAL,   -- last_notified NULL = 首见未推(第 2 见才推)
  message_id TEXT, meta_json TEXT,
  PRIMARY KEY (scope, dedup_key));  -- #741 运营通知状态机(与 alert_state 分表:节律/重发策略不同)
CREATE INDEX IF NOT EXISTS ix_ops_alert_state_key ON ops_alert_state(dedup_key);
CREATE TABLE IF NOT EXISTS lark_events (
  event_id TEXT PRIMARY KEY, handled_at REAL NOT NULL,
  response_json TEXT NOT NULL);  -- #741 卡片回调幂等(同 event_id 重放回同响应)
CREATE TABLE IF NOT EXISTS digest_state (
  digest_id TEXT PRIMARY KEY, sent_at REAL NOT NULL);  -- #741 每日摘要已发日(本地日期键)
CREATE TABLE IF NOT EXISTS ops_health_streak (
  source TEXT PRIMARY KEY, streak INTEGER NOT NULL, updated_at REAL NOT NULL);
  -- #1218:连续健康轮次计数(坏键源归零,无坏键 +1;自动关判据见 _ops_autoclose)
CREATE TABLE IF NOT EXISTS failure_events (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  source TEXT NOT NULL, stage TEXT NOT NULL,     -- 相位:download / rebuild(#1564)
  category TEXT NOT NULL, family TEXT,           -- 七类闭集 + HTTP 细分,见 _fail_classify
  feed TEXT, exc_type TEXT, error_tail TEXT,
  task_id TEXT, soft INTEGER NOT NULL DEFAULT 0, -- 1 = 软失败(done 但文件未重写)
  at REAL NOT NULL);
  -- #1564:源刷新失败持久账(每次失败一行,读时现汇总;迁移零步:
  -- CREATE TABLE IF NOT EXISTS 单句,老库首次连接自动长表,旧行不动)
CREATE INDEX IF NOT EXISTS ix_failure_events_source_at ON failure_events(source, at);
CREATE INDEX IF NOT EXISTS ix_failure_events_at ON failure_events(at);
CREATE TABLE IF NOT EXISTS ledger_meta (
  key TEXT PRIMARY KEY, value REAL NOT NULL);
  -- #1714 裁②:账起点(建表时刻一次写入)——7 天窗口满没满零失败也
  -- 能答,不靠「首条失败行时刻」(#1714 评审 P2-4:prune 会后移、无行
  -- 与真零同形);存量库首次打开补记一行,取值见 _ensure_ledger_since。
"""


def sources_in_fail_alert() -> set[str]:
    """读口(#1574):alert_state 里 condition='fail' 的源名集合。
    RefreshScheduler 启动时给内存退避播种用——「正在坏」的证据落在
    持久 alert_state,不随进程重启灭失(哲学 1)。"""
    with closing(_connect()) as conn:
        return {r[0] for r in conn.execute(
            "SELECT source FROM alert_state WHERE condition = 'fail'")}


def condition_since(source: str, condition: str, now: float) -> float | None:
    """读口(#2157):alert_state 里 (source, condition) 行的 active_since
    距今天数;无行 / 读失败 → None——未知 ≠ 清白,fail-soft 契约同
    content_status(/api/sources 与调度扫描都不得因账本读问题中断)。
    """
    try:
        with closing(_connect()) as conn:
            row = conn.execute(
                "SELECT active_since FROM alert_state"
                " WHERE source = ? AND condition = ?",
                (source, condition)).fetchone()
    except Exception:
        return None
    if row is None:
        return None
    return (now - row[0]) / 86400.0


def _db_path() -> Path:
    return _paths.env_path_or_state_sibling(
        "IP_RADAR_ALERTS_DB", "alerts.db")


def _heartbeat_path() -> Path | None:
    """S6 心跳路径(解析单源 = _paths.eval_heartbeat_path,#406 折并;
    scheduler 每轮调用时解析,测试 monkeypatch 本属性免 reload 缝不变)。"""
    return _paths.eval_heartbeat_path()


def eval_heartbeat_age_h(heartbeat_path: Path | None,
                          now: float) -> float | None:
    """心跳文件年龄(小时);路径 None 或文件缺/不可读 → None。

    时基独立(S6):只看本机 stat 的 mtime —— 生产侧告警不采信月轮管线
    的自报时间。None 的语义由调用方按入参区分:路径 None = 不检查
    (evaluate 位等价红线),路径在而文件缺 = 心跳缺失告警。
    """
    if heartbeat_path is None:
        return None
    try:
        mtime = heartbeat_path.stat().st_mtime
    except OSError:
        return None
    return (now - mtime) / 3600.0


# 按路径字符串缓存连接工厂(不是连接本身):约束 3 要求每次操作新建
# sqlite3 连接,避免跨线程复用;scheduler 线程与 API 线程互不共享句柄。
_factories: dict[str, Callable[[], sqlite3.Connection]] = {}
_backfilled_dbs: set[str] = set()   # #1677:已回填过的库路径(见 _make_factory 注)


def _write_op(op: Callable[[], object]) -> object:
    """#1564:写操作退避重试(busy/locked)。失败账把写方从「调度线程单
    写」扩成「任务线程并发上限 3 + 调度扫描」,SQLite 回滚日志模式下
    偶发 SQLITE_LOCKED 升级死锁(busy handler 不救的形状)是时序性的
    —— 整操作重试即清;重试不改变语义(单条 INSERT/DELETE 幂等性由
    BEGIN IMMEDIATE 串行化保证),重试耗尽才向外抛(调用方 fail-soft)。"""
    last: Exception | None = None
    for attempt in range(5):
        try:
            return op()
        except sqlite3.OperationalError as e:
            msg = str(e)
            if "database is locked" not in msg and "database is busy" not in msg:
                raise
            last = e
            time.sleep(0.05 * (attempt + 1))
    assert last is not None
    raise last


def _migrate_content_hash(conn: sqlite3.Connection) -> None:
    """#467 存量账本就地升级:update_events 缺 content_hash 列则 ALTER 补上。

    旧库(升级前的建表语句没有这一列)CREATE TABLE IF NOT EXISTS 不生效,
    靠这里补;新库建表已含列,pragma 查到即跳过。每次连接查一次 pragma
    (每操作本就新开连接,约束 3;每连接多一条 PRAGMA,每轮扫描约 145
    次连接,估每轮约 10 毫秒,与已有的每次连接跑一遍建表脚本同量级),
    幂等可重复。只加列不动数据——证据永不灭失(哲学 1):旧行原样保留,
    指纹空着(旧值为 NULL)。

    并发窗口(#472 评审 M-2):探到缺列与 ALTER 之间无事务,部署后两个
    线程同时首次打开账本(API 线程池与调度线程两类调用方)时,后到者的
    ALTER 报 duplicate column name——列已在、目的已达,吞掉(见函数体);
    不改用 BEGIN IMMEDIATE 包住探+改:那会把工厂函数变成带事务的,
    动「每操作新连接」的约束。
    """
    cols = {row[1] for row in conn.execute("PRAGMA table_info(update_events)")}
    if "content_hash" in cols:
        return
    try:
        conn.execute("ALTER TABLE update_events ADD COLUMN content_hash TEXT")
    except sqlite3.OperationalError as e:
        # 后到者撞「列刚被另一线程加上」:吞掉 duplicate column name,
        # 其余错误照抛(与探缺列同条件才吞,不吞别的)。
        if "duplicate column name" not in str(e):
            raise


def _migrate_size_bytes(conn: sqlite3.Connection) -> None:
    """#1677 存量账本就地升级:update_events 缺 size_bytes 列则 ALTER 补上。

    做法同 _migrate_content_hash(#467 判例):旧库 CREATE TABLE IF NOT
    EXISTS 不生效靠这里补;新库建表已含列,pragma 查到即跳过;幂等可
    重复;并发后到者撞 duplicate column name 吞掉。只加列不动数据——
    旧行字节数空着(NULL),不回填历史(当时没量,无证据即无话)。
    """
    cols = {row[1] for row in conn.execute("PRAGMA table_info(update_events)")}
    if "size_bytes" in cols:
        return
    try:
        conn.execute("ALTER TABLE update_events ADD COLUMN size_bytes INTEGER")
    except sqlite3.OperationalError as e:
        if "duplicate column name" not in str(e):
            raise


def _backfill_content_state(conn: sqlite3.Connection) -> None:
    """#1677 一次性回填(design-1677 §2):按现有 update_events 从新往旧
    数同哈希的尾巴,给没有 content_state 行的源补出首见与次数——上线
    当天 cdn_edges 这些「22 天没变」就直接看得见,不用再等三周。

    口径(verify-1677-replay 复核的两条):只认尾部**连续**同非空哈希
    的跑,中途隔一条 NULL 指纹就断(指纹读不到不算「相同」,与
    observe_update 的实时路径同口径);NULL 尾巴的源不补行(无证据,
    下次拿到指纹重新起算)。只给没有行的源补,有行的不动——重跑无
    副作用(observe_update 落过状态的源不被盖掉)。早期种子事件
    (record_count 空但带哈希,#467 前的存量)照常参与。旧事件无哈希
    列值的源(部署 #467 之前)自然没有尾巴可比,不补。
    """
    have = {r[0] for r in conn.execute("SELECT source FROM content_state")}
    rows = conn.execute(
        "SELECT source, at, content_hash FROM update_events"
        " ORDER BY source, at DESC, id DESC").fetchall()
    by_source: dict[str, list[tuple[float, str | None]]] = {}
    for src, at, h in rows:
        by_source.setdefault(src, []).append((at, h))
    for src, events in by_source.items():
        if src in have:
            continue
        newest_hash = events[0][1]
        if newest_hash is None:
            continue
        run = []
        for at, h in events:            # 已按 at DESC 排;数到哈希不同即断
            if h != newest_hash:
                break
            run.append(at)
        # OR IGNORE 兑并发窗(评审 P2):backend 与 cron 进程同时首连,
        # have 读完后另一进程可能已插入同一源——撞 UNIQUE 静默跳过,
        # 不从工厂抛 UNIQUE constraint(该路径不在 _write_op 重试内)。
        conn.execute(
            "INSERT OR IGNORE INTO content_state (source, content_hash, first_seen,"
            " same_fetches, last_seen, size_bytes) VALUES (?, ?, ?, ?, ?, NULL)",
            (src, newest_hash, run[-1], len(run), events[0][0]))


def _make_factory(path: Path) -> Callable[[], sqlite3.Connection]:
    def factory() -> sqlite3.Connection:
        # busy_timeout 显式化(#1712 评审 P2):cron 补喂进程与 backend 车道
        # 并发写 alerts.db,写锁冲突等锁重试而非立即抛错(抛错会被 after_round
        # 外层吞掉);值 = Python sqlite3 缺省 5.0s,写明免得读者当未设。
        conn = sqlite3.connect(str(path), timeout=5.0)
        try:
            # 惰性建表:首次使用即建,IF NOT EXISTS 幂等(空库/存量库同路径)
            conn.executescript(_SCHEMA)
            _migrate_content_hash(conn)   # #467:存量库就地补列,见函数注
            _migrate_size_bytes(conn)     # #1677:存量库就地补列,做法同上
            _ensure_ledger_since(conn)    # #1714 裁②:账起点缺则补,见函数注
            # #1677 一次性回填 content_state(每库每进程只跑一次;模块级集合
            # 挡住每连接重跑——update_events 万级行全表扫不能挂在 145 次/轮的
            # 连接工厂上。进程重启重跑一次无害:回填只给没有行的源补,有行的
            # 不动,幂等(design-1677 §2)。)
            if str(path) not in _backfilled_dbs:
                _backfill_content_state(conn)
                conn.commit()   # 回填自提交:调用方可能只读不提交,不能搭车
                _backfilled_dbs.add(str(path))
            return conn
        except BaseException:
            # #1748 评审 P2-1:工厂中途抛异常时显式关连接,不靠 traceback
            # 释放才关(每操作新开连接,连接对象没人接手就是泄漏)。
            conn.close()
            raise

    return factory


def _ensure_ledger_since(conn: sqlite3.Connection) -> None:
    """#1714 裁②:账起点(ledger_meta 'since' 行)缺则补,值 = 补记那一刻。

    新库:建表即补 = 账从建表开始记,精确。存量库(升级前建的):真实
    记账起点不可考,取首次打开时刻——宁取晚不谎称更早(窗口下界取晚,
    读面只会把窗口判得更不完整,不会把不完整判成满窗;宁少算勿多算)。
    先读后写:只有缺行才 INSERT(每连接都写会让读路径也抢写锁);
    INSERT OR IGNORE 兑两个线程同时首次打开的并发窗(同 _migrate_content_hash
    的做法),幂等可重复。INSERT 前 BEGIN IMMEDIATE(同 record_failure /
    prune / 写账的锁对策,#1748 评审 P2-1):alerts.db 无 WAL(回滚日志
    模式),deferred 单句 INSERT 持 SHARED 等 RESERVED、先到者 commit 等
    EXCLUSIVE,是 busy handler 不救的升级死锁形状——直接拿 RESERVED
    串行化,后到者等 busy_timeout 重试而非互相卡死。"""
    row = conn.execute(
        "SELECT value FROM ledger_meta WHERE key = 'since'").fetchone()
    if row is not None:
        return
    conn.execute("BEGIN IMMEDIATE")
    conn.execute(
        "INSERT OR IGNORE INTO ledger_meta (key, value) VALUES ('since', ?)",
        (time.time(),))
    conn.commit()


def _connect() -> sqlite3.Connection:
    path = _db_path()
    key = str(path)
    factory = _factories.get(key)
    if factory is None:
        path.parent.mkdir(parents=True, exist_ok=True)
        factory = _make_factory(path)
        _factories[key] = factory
    return factory()


def record_event(source: str, at: float, record_count: int | None = None,
                 content_hash: str | None = None) -> None:
    """记一次源内容更新;record_count 缺省 NULL(种子事件无计数)。

    「更新」= 数据文件被成功重写(见模块头注),不是「上游内容变了」;
    调度路径的记账统一走 observe_update(#455),本函数是存储原语
    (测试造历史用)。content_hash(#467)缺省 NULL:调用方已有现成
    指纹值才传;调度路径的延迟计算契约见 observe_update(存储原语
    自己不算指纹)。
    """
    with closing(_connect()) as conn, conn:
        conn.execute(
            "INSERT INTO update_events (source, at, record_count, content_hash)"
            " VALUES (?, ?, ?, ?)",
            (source, at, record_count, content_hash),
        )


def observe_update(source: str, mtime: float,
                   record_count: int | None = None,
                   content_hash_of: Callable[[], str | None] | None = None,
                   size_of: Callable[[], int | None] | None = None) -> bool:
    """内容更新事件记账唯一入口(#455):比水位新才记,同一文件版本至多一条。

    content_hash_of(#467):算指纹的零参函数,延迟到「确定要落一条
    新事件」的那一刻才调用一次,结果写进 update_events.content_hash。
    必须传函数而非先算好的值:记不记由本函数内部比水位决定,而平时每
    30 分钟的扫描绝大多数轮不落新事件,每次扫描白算 sha256 是纯浪费
    且只在落新事件时算,全池源的数据文件合计 ≈2.0GB(72 源时代实测
    (性能是预算出来的,哲学 9)。量级(主会话 2026-11-26 生产镜像实测,
    1.52GB;rir_org 六文件 ≈450MB 加入后未另测;+loldrivers ≈1MB 未另测),最大的源是
    rir_abuse 与 rir_org(rir_abuse RIPE+AFRINIC 两文件 388MB,
    rir_org 六文件 ≈450MB),其次
    ipinfo_lite(310MB)、ip2proxy(173MB);开发机上 377MB 的文件算一次 sha256 用 0.73 秒(517MB/s),
    生产小机按 100MB/s 估,最大的源约 4 秒,所有源同一轮都落新事件的
    极端情况约 15 秒。指纹本身算不出(文件读不了 → None)时事件照记、
    指纹列落 NULL。缺省 None = 旧调用形状,行为位等价(指纹列 NULL)。

    size_of(#1677):落盘字节合计的零参函数,延迟契约同 content_hash_of
    ——只在落新事件时取一次(纯 stat,零内容 IO),随事件写进
    update_events.size_bytes 并更新 content_state.size_bytes;取不到
    (文件缺/OSError)→ None,列落 NULL。缺省 None = 旧调用形状,位等价。

    content_state(#1677,design-1677 §2):落新事件的同一事务里更新
    每源一行的「当前内容」状态——哈希与上一行相同 → same_fetches 加一、
    last_seen 刷成本条事件时刻;不同/首次 → 换行(first_seen = 事件时刻,
    次数 1);指纹 None → 状态行清空(不算「相同」,下次拿到指纹重新
    起算)。没落新事件的扫描轮不碰这张表。

    调用方 = scheduler 每轮扫描,对每个启用源用 _read_mtime 比一次;谁触发
    的落盘都算(调度器任务、页面手动/批量、冷启动建库、脚本)——本函数不
    关心谁来写文件,只认「文件 mtime 比上次记过的新」这一事实。水位存
    source_watermark 表(alerts.db),进程重启不丢。种子逻辑并入:原
    「事件零行 → 按 mtime 种一条」改为「零水位 + 零事件 → 按 mtime 种」。

    - 无水位行:update_events 也是 0 行 → 按 mtime 记一条种子事件
      (record_count=NULL,原种子逻辑);然后写入水位。存量库(有事件
      历史、水位表刚建)首扫只写水位不补种——存量事件已代表当时落盘,
      下一次文件前进起恢复记账。
    - 有水位行且 mtime > 水位:记一条事件,`at` 用文件自己的修改时间
      (不是扫描时刻——文件什么时候被写,事件就落在什么时候);
      record_count 由调用方尽力取 source.health().record_count(取不到
      传 None);水位推进。返回 True(记了一条)。
    - mtime <= 水位(相等或往回退):什么都不做,水位不下调(时钟回拨/
      旧文件搬回不产生假事件)。返回 False。

    异常约定照调度侧兜错注释的原样:sqlite 故障向上抛,由调用方的
    try/except 只记日志——告警侧故障不碰调度逻辑。
    """

    def _hash_now() -> str | None:
        # #467:只在即将 INSERT 新事件的分支里调用(延迟契约见 docstring);
        # 此刻尚无任何 DML,sqlite3 事务要到首条写语句才开——算指纹
        # 不会把写事务吊在半空。
        return content_hash_of() if content_hash_of is not None else None

    def _size_now() -> int | None:
        # #1677:与指纹同延迟契约——只在落新事件时取一次字节合计;
        # stat 文件不读内容,零额外 IO。None = 调用方没传或取不到。
        return size_of() if size_of is not None else None

    def _observe():
        with closing(_connect()) as conn, conn:
            # #1564:BEGIN IMMEDIATE(同 record_failure/prune 的锁对策)——失败账
            # 落到任务线程后,本函数(调度线程)与多任务线程并发写同一库,
            # deferred 升级锁在多写方下可能死锁(SHARED 互僵,busy handler 不
            # 救);IMMEDIATE 一步拿 RESERVED 排队,单写方(生产常态)行为不变。
            conn.execute("BEGIN IMMEDIATE")
            row = conn.execute(
                "SELECT mtime FROM source_watermark WHERE source = ?",
                (source,)).fetchone()
            recorded = False
            new_hash = None
            new_size = None
            if row is None:
                (n,) = conn.execute(
                    "SELECT COUNT(*) FROM update_events WHERE source = ?",
                    (source,)).fetchone()
                if n == 0:  # 种子:首次观测到此内容(原调度器种子逻辑)
                    new_hash, new_size = _hash_now(), _size_now()
                    conn.execute(
                        "INSERT INTO update_events (source, at, record_count,"
                        " content_hash, size_bytes) VALUES (?, ?, NULL, ?, ?)",
                        (source, mtime, new_hash, new_size))
                    recorded = True
                conn.execute(
                    "INSERT INTO source_watermark (source, mtime) VALUES (?, ?)",
                    (source, mtime))
            elif mtime > row[0]:
                new_hash, new_size = _hash_now(), _size_now()
                conn.execute(
                    "INSERT INTO update_events (source, at, record_count,"
                    " content_hash, size_bytes) VALUES (?, ?, ?, ?, ?)",
                    (source, mtime, record_count, new_hash, new_size))
                conn.execute(
                    "UPDATE source_watermark SET mtime = ? WHERE source = ?",
                    (mtime, source))
                recorded = True
            # #1677:content_state 与事件同事务更新(design-1677 §2「两张账
            # 永远对得上」)。只在本轮落了新事件时动:事件时刻 = 文件 mtime,
            # 首见/最近一次都用它(不是扫描时刻——时钟回拨不产生假首见)。
            # 哈希与上一行相同 → 次数加一、刷新「最近一次」;不同(或首次)
            # → 换行(首见 = 本条事件时刻,次数 = 1);指纹算不出(None)
            # → 不算「相同」,状态行清空,下次拿到指纹重新起算。注意:清空
            # 后 content_unchanged_h 为 None,frozen 判否——若源此刻已有
            # frozen 告警,会出现一次假「已恢复」(指纹读不到 = 无证据,
            # 不把读不到当「已变」;宁少算,哲学 2)。没落新
            # 事件(扫描轮多数如此)content_state 原样不动。
            if recorded:
                if new_hash is None:
                    conn.execute(
                        "DELETE FROM content_state WHERE source = ?", (source,))
                else:
                    st = conn.execute(
                        "SELECT content_hash, same_fetches FROM content_state"
                        " WHERE source = ?", (source,)).fetchone()
                    if st is not None and st[0] == new_hash:
                        conn.execute(
                            "UPDATE content_state SET same_fetches = ?,"
                            " last_seen = ?, size_bytes = ? WHERE source = ?",
                            (st[1] + 1, mtime, new_size, source))
                    else:
                        conn.execute(
                            "INSERT OR REPLACE INTO content_state (source,"
                            " content_hash, first_seen, same_fetches, last_seen,"
                            " size_bytes) VALUES (?, ?, ?, 1, ?, ?)",
                            (source, new_hash, mtime, mtime, new_size))
            return recorded

    return _write_op(_observe)


def content_fingerprint(paths: Sequence[Path | str]) -> str | None:
    """#467:一组数据文件的文件字节指纹(sha256 hex;只记账,不改任何行为)。

    攒数回答「下载成功但内容其实没变」占多少(issue.md:记录数没变不
    等于内容没变),为「内容没变就不重建」值不值得做留证据。是磁盘上
    的字节不是解压后内容:压缩件按压缩后的字节算——现只有
    dbip_city.csv.gz 与 rir_abuse/*.db.gz、rir_org/*.gz 存压缩件(前者每月必
    换新文件、后两者每晚都有变更,按压缩字节算不会把「没变」误记成
    「变了」);分析读数时这些源的「变了」读作「文件变了」。

    输入 = 文件路径组:调度侧 _content_fingerprint_of 走源的 _data_files()
    钩子取声明清单(#501,与 health()、/api/sources 的 content_age_h 同一
    输入集,缺席
    文件 → None);无钩子的自定义源/测试桩退回旧口径(_path 是文件
    → 单文件;是目录 → 目录内全部文件,与 _read_mtime 对齐)。规则:
    - 单文件:文件字节流式 sha256 的 hexdigest(1MiB 分块读,不整载
      进内存——964MB 小机;镜像实测 72 源时代合计 1.52GB(72 源时代读数,
      未含 rir_org),最大单源 rir_abuse 两文件 388MB,开发机 377MB 算
      一次 0.73 秒)。
    - 多文件:每个文件先各算一遍 sha256,再新建一个 sha256 累加器,对
      排序后的每对「文件名 + \\x00 + 该文件的 sha256」依次喂入,取整体
      hexdigest——自分隔,文件名边界明确(文件名不可能含 NUL 字节)。
      文件名参与 → 两个文件互换内容指纹必变(换位不被吞掉)。排序在
      函数内做,调用方传任意顺序结果一致。
    - 任一文件读不了(OSError)或列表为空:返回 None(宁少算,哲学 2
      ——算不出可比指纹就不硬造;事件侧照记,指纹列落 NULL)。
    """
    try:
        pairs: list[tuple[str, str]] = []
        for p in paths:
            h = hashlib.sha256()
            with open(p, "rb") as f:
                for chunk in iter(lambda: f.read(1 << 20), b""):
                    h.update(chunk)
            pairs.append((Path(p).name, h.hexdigest()))
    except OSError:
        return None
    if not pairs:
        return None
    if len(pairs) == 1:
        return pairs[0][1]
    combined = hashlib.sha256()
    for name, digest in sorted(pairs):
        combined.update(name.encode("utf-8") + b"\x00" + digest.encode("ascii"))
    return combined.hexdigest()


def observed_interval_h(source: str, now: float,
                        min_interval_s: float | None = None) -> float | None:
    """近 90 天窗口内相邻事件间隔中位数(小时);事件 <5 → None。

    min_interval_s(#455):间隔下限(秒),小于它的间隔不参与中位数——
    重建风暴期密集重写留下的 1-2h 短间隔会把中位数拉低(生产实测
    iptoasn 20 条事件 12 条仅 1-2.5h);调用方传 stale_days×86400/4
    (声明周期的四分之一,NEEDS.md 三洞行),过滤后不足 4 个间隔
    (4 个间隔 = 5 个事件,与上面「事件 <5 → None」同一把尺)→
    None(回退声明线)。None = 不过滤,既有调用/测试位等价。告警
    (evaluate)与 /api/sources(registry source_info)同口径。

    窗口下界 at >= now-90d 与 prune 的 at < now-90d 互补:事件不会一边
    计入节奏一边被清掉。
    """
    with closing(_connect()) as conn:
        rows = conn.execute(
            "SELECT at FROM update_events WHERE source = ? AND at >= ?"
            " ORDER BY at",
            (source, now - _WINDOW_S),
        ).fetchall()
    ats = [r[0] for r in rows]
    if len(ats) < _MIN_EVENTS:
        return None
    gaps = sorted(b - a for a, b in zip(ats, ats[1:]))
    if min_interval_s is not None:
        gaps = [g for g in gaps if g >= min_interval_s]
        if len(gaps) < _MIN_EVENTS - 1:   # 4 个间隔 = 5 个事件,同一把尺
            return None
    n = len(gaps)
    mid = n // 2
    median_s = gaps[mid] if n % 2 else (gaps[mid - 1] + gaps[mid]) / 2
    return median_s / 3600.0


def stall_threshold_h(stale_days: int, observed_h: float | None,
                      period_h: float | None = None) -> float:
    """max(stale_days×24, min(observed×4, 3×period_h), 2×period_h);
    period_h=None → 不封顶;observed=None → 实测项取 0(约束 1)。

    #1169:声明刷新周期的源(period_h 有值)线抬到 2×声明周期——上游一天
    一发、本地一天一刷后,文件年龄常态就是 ~24h,24h 的 stale_days 线会让
    页面/告警在两轮之间闪一次 stale;漏掉一整轮才算断供。period_h=None
    (旧快照无该键)位等价。

    #1703(裁决 2026-12-21,选项②):声明了 refresh_period_h 的源,实测×4
    封在 3×声明周期,否则实测中位数一随声明周期拉长,线跟着放大(声明 24h、
    实测 10 天一变的源线会漂到 40 天)。读数见 facts-1703(docs 仓):现役
    94 源里三个「声明 24h 实际周更」的源从 ~26.6 天压回 7 天,另两个
    (rtbh / knock_knock)从 11.9 天压回 3 天,部署当天
    零源越线;min() 只在实测与声明同时有值时参与,无声明的源行为不变。
    不设 72h 硬顶——72h 是 #1677 frozen 线的下限,两条线各管各。
    """
    declared_side = 2.0 * period_h if period_h is not None else 0.0
    observed_side = observed_h * _INTERVAL_FACTOR if observed_h is not None else 0.0
    if period_h is not None and observed_h is not None:
        observed_side = min(observed_side, 3.0 * period_h)
    return float(max(stale_days * 24, observed_side, declared_side))


def content_stall_threshold_h(stale_days: int,
                              refresh_period_h: int | None,
                              declared_days: float | None) -> float:
    """#1677 内容停更(frozen)判定线,小时(design-1677 §3)。

    缺省 = max(3 × 刷新周期, 72h)——周期与排期、/api/sources 的
    refresh_period_h 同一个数(_scheduler._period_of,#1639 的声明、
    #1664 sgitf 的 12h 档自动跟过来);72h 下限吸收周末安静一阵的日更
    源(回放读数:48h 会多点 spamhaus,72h 历史告警 7→3 次)。声明了
    容忍窗口(content_stall_days,写在源文件里)直接用声明值×24——
    允许收紧也允许放宽(design-1677 §3「声明值小于缺省也照声明」);
    上面的 21 / 36500 只是示例值——逐源声明经所有者裁(2026-12-21 现状:
    iptoasn=21 曾随 #1744 合入,源已随 #1845 撤出;cdn_edges=60 /
    root_servers=180 由 #1677 声明,可撤可留)。

    函数内惰性 import _scheduler._period_of:顶层互导成环(同
    _registry.source_info 的 _alerts 惰性 import 缘由)。
    """
    if declared_days is not None:
        return float(declared_days * 24)
    from .._scheduler import _period_of
    period_h = _period_of(
        stale_days if stale_days is not None else 7,
        refresh_period_h) / 3600.0
    return float(max(3.0 * period_h, 72.0))


def content_status(source: str, now: float) -> tuple[float | None, int]:
    """#1677 状态面/快照读口:(内容未变时长 h, 连续拉到同一份字节的次数)。

    无状态行、行内指纹为空、读失败 → (None, 0)——未知 ≠ 清白,但读面
    fail-soft(/api/sources 与调度快照都不得因账本读问题 500 / 中断,
    test_health_fields.py 已钉的契约同款)。刚拿到指纹的源次数 = 1,
    frozen 前提 N ≥ 2 自然挡住误报(design-1677 §3)。
    """
    try:
        with closing(_connect()) as conn:
            row = conn.execute(
                "SELECT first_seen, same_fetches FROM content_state"
                " WHERE source = ?", (source,)).fetchone()
    except Exception:
        return None, 0
    if row is None:
        return None, 0
    return (now - row[0]) / 3600.0, int(row[1])


def prune(now: float) -> None:
    """90 天滚动清理(约束 2);删 at < now-90d,与窗口同界互补。
    BEGIN IMMEDIATE 同 record_failure(deferred 升级锁在多写方下可能死锁)。"""
    def _delete():
        conn = _connect()
        try:
            conn.execute("BEGIN IMMEDIATE")
            conn.execute("DELETE FROM update_events WHERE at < ?", (now - _WINDOW_S,))
            conn.execute("DELETE FROM failure_events WHERE at < ?", (now - _WINDOW_S,))
            conn.commit()
        finally:
            conn.close()

    _write_op(_delete)


# ── #1564 失败账( failure_events )──────────────────────────

# 派生文件脏标记:record_failure 置位,调度扫描尾看到就重写
# failure-summary.json 并清位(design-1564 §4.2;生产定时轮 cron 直跑
# 不经后端,文件只在扫描/物化时机刷新,账一变下一轮扫描就重写)。
# #1564 评审 P2-1:无新失败时窗口照常滑动,文件里的旧失败不会自然出窗
# ——扫描尾在文件超龄时也要重写,免得运营轮报告把已出窗的失败多算
# (宁少算)。超龄锚 = 本进程上次落盘时刻;还没写过则看盘上文件 mtime。
_failure_summary_dirty = False
_failure_summary_flushed_at: float | None = None
_FAILURE_SUMMARY_MAX_AGE_S = 6 * 3600   # 报告行按小时级粒度消费,6h 足够新鲜


def failure_summary_stale(now: float | None = None) -> bool:
    """failure-summary.json 要不要重写:账有新失败行(脏标记),或文件已
    超龄(_FAILURE_SUMMARY_MAX_AGE_S)。本进程没写过时以盘上文件 mtime
    为锚;文件也没有 = 没什么可老化,只按脏标记。"""
    if _failure_summary_dirty:
        return True
    anchor = _failure_summary_flushed_at
    if anchor is None:
        try:
            from .._ops_store import ops_root
            f = ops_root() / "failure-summary.json"
            anchor = f.stat().st_mtime if f.exists() else None
        except Exception:
            return False
    if anchor is None:
        return False
    return (time.time() if now is None else now) - anchor > _FAILURE_SUMMARY_MAX_AGE_S


def mark_failure_summary_flushed() -> None:
    global _failure_summary_dirty, _failure_summary_flushed_at
    _failure_summary_dirty = False
    _failure_summary_flushed_at = time.time()


def record_failure(source: str, stage: str, *, at: float,
                   error_code: str | None = None, exc_type: str | None = None,
                   error_text: str = "", feed: str | None = None,
                   task_id: str | None = None, soft: bool = False) -> None:
    """记一次源刷新失败(#1564):归类别 → 脱敏尾摘 → 插一行。

    存储原语(同 record_event);调用方(_settle / 调度器软失败分支)
    负责 try/except 吞异常——写账失败只打警告,不碰状态机(design §3.2)。
    error_tail 入库前过 redact_url_in_text(URL query 整体打码,历史上
    OTX 与 IP2PROXY token 各泄过一次)再把连续空白折成单空格、截 200 字。
    """
    from .._fail_classify import classify_failure
    from .._sources._download import redact_url_in_text
    category, family = classify_failure(stage, exc_type, error_code, error_text)
    tail = " ".join(redact_url_in_text(error_text or "").split())[:200]
    global _failure_summary_dirty
    # BEGIN IMMEDIATE(design §6 并发风险对策):写账新落到任务线程
    # (并发上限 3),与调度/API 线程撞锁时,deferred 升级锁路径可能死锁
    # (两连接同持 SHARED 争 EXCLUSIVE,busy handler 不救);IMMEDIATE
    # 一步拿 RESERVED 排队,单行 INSERT 毫秒级,忙等 5s 足够。软失败标记
    # 在插入成功后置位(插入败不置位,下一轮扫描不白写文件)。
    def _insert():
        conn = _connect()
        try:
            conn.execute("BEGIN IMMEDIATE")
            conn.execute(
                "INSERT INTO failure_events (source, stage, category, family, feed,"
                " exc_type, error_tail, task_id, soft, at)"
                " VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
                (source, stage, category, family, feed, exc_type, tail,
                 task_id, 1 if soft else 0, at))
            conn.commit()
        finally:
            conn.close()

    _write_op(_insert)
    _failure_summary_dirty = True


def failure_summary(now: float, window_s: int = 7 * 86400,
                    allowed: frozenset[str] | None = None,
                    include_soft: bool = False) -> dict:
    """近窗口失败汇总(#1564 读面,design §4.1):按 (source, stage,
    category) 聚合,每行 count_7d / first / last / last_error(末次
    error_tail);failure_source_count_7d = 有失败的源数,不截断——截
    20 条归路由(同 stale_sources 名单截前几条、总数单列的做法)。默认只数硬失败(soft=0);
    allowed 非 None 时私源收窄(公开端点 /api/db-status 同一道线)。
    表万级行,毫秒级;每次新开连接(约束 3)。"""
    lo = now - window_s
    soft_clause = "" if include_soft else " AND soft = 0"
    allowed_clause = ""
    allowed_params: list = []
    if allowed is not None:
        marks = ",".join("?" for _ in allowed)
        allowed_clause = f" AND source IN ({marks})"
        allowed_params = sorted(allowed)
    # 子查询出现在 SELECT 列里,占位符在外层 WHERE 之前:参数序 =
    # [lo]+allowed(子查询)+ [lo]+allowed(外层 WHERE)。软/硬子句均无参。
    row_params = [lo] + allowed_params + [lo] + allowed_params
    with closing(_connect()) as conn:
        rows = conn.execute(
            "SELECT source, stage, category, COUNT(*) AS n, MIN(at), MAX(at),"
            " (SELECT error_tail FROM failure_events f2 WHERE f2.source = f1.source"
            "   AND f2.stage = f1.stage AND f2.category = f1.category"
            f"   AND f2.at >= ?{soft_clause.replace(' AND ', ' AND f2.')}{allowed_clause.replace('source', 'f2.source')}"
            "   ORDER BY f2.at DESC, f2.id DESC LIMIT 1)"
            " FROM failure_events f1 WHERE f1.at >= ?"
            f"{soft_clause.replace(' AND ', ' AND f1.')}{allowed_clause.replace('source', 'f1.source')}"
            " GROUP BY f1.source, f1.stage, f1.category"
            " ORDER BY n DESC, f1.source",
            row_params).fetchall()
        nsrc = conn.execute(
            "SELECT COUNT(DISTINCT source) FROM failure_events"
            f" WHERE at >= ?{soft_clause}{allowed_clause}",
            [lo] + allowed_params).fetchone()[0]
        # #1564 评审 P2-4,#1714 裁②改口径:账的起点标记 = 建表时刻
        # (ledger_meta 'since' 行,_ensure_ledger_since 落)——部署后头几
        # 天 7 天窗口不完整,0 与「满窗零失败」同形;拿它和 now 一比就知
        # 道窗口满没满。不再取 MIN(at):prune 删最早行会把它后移,无行时
        # 的 None 与「真零」同形,都答不了原问题。
        row = conn.execute(
            "SELECT value FROM ledger_meta WHERE key = 'since'").fetchone()
        ledger_since = row[0] if row else None
    return {
        "generated_at": now,
        "window_s": window_s,
        "failure_ledger_since": ledger_since,
        "failure_source_count_7d": nsrc,
        "recent_failures": [
            {"source": r[0], "stage": r[1], "category": r[2],
             "count_7d": r[3], "first_failed_at": r[4], "last_failed_at": r[5],
             "last_error": r[6] or ""}
            for r in rows],
    }


def consecutive_failures(source: str, *, whole_download_only: bool = False) -> int:
    """上次成功以来失败的刷新任务数(#1564 §5.2,#1714 裁①改口径):
    探测器连败数与调度快照 fail_count 的持久口径——进程重启后从账里数,
    不再归零,部署后不再出假「已恢复」(§2.5)。「上次成功」= update_
    events 该源末行(无行 = 0,从头数)。

    #1714 裁①(2026-12-21):一轮算一次,不按行累加——同一个 task_id 的
    几行(多清单源 done-但-部分失败逐家一行)只算一次;无 task_id 的行
    (存量行 / 测试直写)各行各算。剩两处已知差异,代码有意不抹平:
    手动/批量/预热触发的失败账里有、调度器内存梯子里没有(重启后的高
    度仍可能比重启前高一点);播种项不带失败类别(首败前告警文案退旧通
    用口径)。给人看的报告数字(failure_summary.count_7d)照旧按行——
    那是证据面,逐清单次数正是要看的东西,不驱动自动动作。

    whole_download_only(#1714 裁①+⑤):只数「整源下载失败」行(stage=
    download 且 feed 为空)——下载失败探测器(_ops_detectors._next_streak)
    用;建库行与逐清单行不撑下载连败,第一次下载失败不再直接跳档
    (生产判例 smet_nrd 2026-12-20:两次建库停顿 + 首次下载失败被记成
    连败 3、severity=high)。"""
    with closing(_connect()) as conn:
        row = conn.execute(
            "SELECT MAX(at) FROM update_events WHERE source = ?",
            (source,)).fetchone()
        last_ok = row[0] if row and row[0] is not None else 0.0
        stage_clause = (" AND stage = 'download' AND feed IS NULL"
                        if whole_download_only else "")
        return conn.execute(
            "SELECT COUNT(DISTINCT COALESCE(task_id, 'row:' || id))"
            " FROM failure_events"
            " WHERE source = ? AND soft = 0 AND at > ?" + stage_clause,
            (source, last_ok)).fetchone()[0]


def _fmt_hours(hours: float) -> str:
    """时长两档(约束 6):<48h → 向上取整整数 + "h";≥48h → 一位小数 + "d"。"""
    if hours < 48:
        return f"{math.ceil(hours)}h"
    return f"{hours / 24:.1f}d"


# ── #383 lark 推送文案大白话化:消息行两件套=发生了什么+下一步怎么办 ──
# 「失败类型→建议动作」对照(每条带票号出处;只给方向,不写具体命令;「不用动/
# 等自动重试」明写)。判断状态机/阈值/推送机制一律不动(渲染层 only)。
_NEXT_AUTO_RETRY = (
    "下一步:不用动手,服务会自动重试;持续失败的话这条告警每 24h 重发一次"
)  # 更新失败族(#371 连败告警链;24h 重发=约束 4 状态机)
_NEXT_REBUILD = (
    "下一步:括号里标了「疑似上游格式变动」的,多半是上游改了数据格式,"
    "人工核对格式;其余按括号里的原因判断"
)  # #371 格式漂移分类标签(#369 判例:数据没坏,上游改了形);仅在有原因段时用
_NEXT_REBUILD_PLAIN = (
    "下一步:原因段没带出来——人工核对构建日志与上游数据形状,交代理分诊"
)  # rebuild 无 fail_error(原因段空)时用;不悬空指代不存在的括号(评审 P3-1)
_NEXT_STALE = (
    "下一步:服务不会自动修,先看上游是否还在发布,再由人决定这个源留还是撤"
)  # 停更/过期(源活性告警 Task 1-4)
_NEXT_READER = (
    "下一步:需要人工检查存储或重启服务;其余源不受影响"
)  # OL-4 epoch 损坏降级(库在 reader 未加载)
_NEXT_EVAL = (
    "下一步:人工查月轮定时任务是否还在跑——这不是数据问题,是评估管线没动静"
)  # S6 月轮心跳(Q10:时基只认生产侧文件 mtime)
_RECOVERED_PREFIX = "——已自动恢复(不用动): "  # 恢复段前缀(—— 两个 U+2014,约束 6);源名=回查键原样保留


# ── #371:连败行后追加失败原因(纯函数分类,文案层可独立测试)──
# 格式漂移嫌疑关键词:失败文本命中 → 前缀中文标签「疑似上游格式变动」。
# 集合取自真实判例与表头/列/行数/形状类校验词——#369 anycast_census
# 表头重排失败文本 "zero records parsed but previous count was 41867"
# 即命中 zero records;网络类失败(connection reset / HTTP 404 /
# certificate verify failed)不命中。标签是「疑似」不是定性:命中只
# 提示「数据没坏,上游改了形」方向,终判归人。
_FORMAT_DRIFT_RE = re.compile(
    r"zero records|no records|only \d+ rows|\d+ rows"
    r"|header|column|field|shape|mismatch|delimiter",
    re.IGNORECASE)
# 原因段展示预算(与 scheduler 侧 _Backoff.error 存储 200 字对齐;
# 直调 evaluate 的长文本在此兜底截断)
_REASON_MAX_CHARS = 200


def classify_format_drift(error: str) -> bool:
    """纯函数:失败原因是否命中格式漂移关键词(#371,可独立测试)。"""
    return bool(error) and _FORMAT_DRIFT_RE.search(error) is not None


def _fail_reason_suffix(error: str) -> str:
    """连败行后的原因段(#371):空/缺省 → ""(旧快照位等价);
    命中格式漂移关键词 → 「疑似上游格式变动」标签前缀 + 原文;
    未命中 → 原文。空白折叠成单空格(task.error 的 stderr 尾含换行,
    告警体按行 join 不得炸行),超 _REASON_MAX_CHARS 截断加 "…";
    分类看全文(截断可能截掉命中词),截断只影响展示。"""
    if not error:
        return ""
    full = " ".join(error.split())
    text = full if len(full) <= _REASON_MAX_CHARS \
        else full[:_REASON_MAX_CHARS] + "…"
    if classify_format_drift(full):
        return f"(疑似上游格式变动: {text})"
    return f"({text})"


def evaluate(snapshots: list[dict], now: float,
             eval_heartbeat: Path | None = None) -> dict | None:
    """消费 scheduler 每轮快照,推进 alert_state 并组装本轮合并消息。

    snapshot 每项:{"name", "stale_days", "content_age_h"(None=无文件→视为 ∞),
    "fail_count"(缺省 0), "fail_kind"(缺省 ""=旧「连续 N 次更新失败」通用
    文案;"download"/"rebuild" 分报下载/构建失败,2026-10-17 用户裁定),
    "fail_kind_count"(缺省 = fail_count:逐 kind 连败数只驱动 ×N 文案,
    ≥2 告警条件仍看 fail_count 总数——裁定修:kind 切换不下假「已恢复」),
    "fail_error"(缺省 ""=#371 当次失败原因,连败行后追加原文+格式漂移
    分类标签;缺键/空 = 旧文案位等价),
    "reader_error"(缺省 False:ptr 在而 reader 未加载,
    OL-4 epoch 损坏降级信号),
    #1677 frozen 三键:content_unchanged_h(None = 未知/无状态行)、
    content_same_fetches(缺省 0)、content_stall_days(缺省 None = 用
    缺省线 max(3×周期, 72h);声明了用声明值)。缺键 = 恒不触发,旧
    快照/旧测试位等价}。per (source, condition) 状态机(约束 4):
    转入坏 → INSERT active_since/last_notified=now 并计入;持续坏且
    now-last_notified ≥ 24h → 刷新 last_notified 并计入(重发);恢复 →
    DELETE,源名入恢复段;快照中消失的源(被禁用)→ 静默 DELETE。
    本轮无计入且无恢复 → None(不产生空消息);恢复-only 轮标题
    "ipradar: {k} 源已恢复"。状态只经 DB 传递,进程重启自然续跑。

    eval_heartbeat(S6/Q10):生产侧月轮心跳文件路径;None(缺省)=
    整段不检查,行为与历史逐位同(位等价红线,既有测试零改动)。
    给路径才查:>35d 或文件缺 → 伪源 "monthly-eval" 计入 _EVAL_ROUND
    行,重发抑制循同一 24h 机制;年龄只认文件 mtime,不信管线自报。
    """
    from .._sources import _freshness

    inserts: list[tuple[str, str]] = []
    refires: list[tuple[str, str]] = []
    deletes: list[tuple[str, str]] = []
    stale_lines: list[tuple[str, str]] = []  # (源名, 行)——组内按源名排序
    fail_lines: list[tuple[str, str]] = []
    reader_lines: list[tuple[str, str]] = []
    frozen_lines: list[tuple[str, str]] = []   # #1677:上游冻结行(同上排序)
    recovered: set[str] = set()
    eval_line: str | None = None  # S6:本轮计入消息的月轮心跳行(无计入=None)

    with closing(_connect()) as conn:
        existing = {
            (source, cond): last_notified
            for source, cond, last_notified in conn.execute(
                "SELECT source, condition, last_notified FROM alert_state")
        }
        seen: set[str] = set()
        for snap in snapshots:
            name = snap["name"]
            if name in seen:  # 同名快照只取首个,防重复 INSERT 撞主键
                continue
            seen.add(name)
            # 取数与判定都走 _sources/_freshness(#2054 卡7 U5):实测节奏走
            # 独立只读连接(#455 的间隔下限写在 observe_interval),#1677 的
            # 冻结三条件写在 judge。内容未变状态信快照(扫描那一侧已经查
            # 过,这里不重查);快照缺键 → unchanged None / 0 次 → 冻结恒
            # False(位等价,旧测试直调不受影响)
            obs = _freshness.observe_interval(
                _freshness.Observation.from_snapshot(snap, now))
            verdict = _freshness.judge(obs)
            stale_days = obs.stale_days
            age_h = obs.age_h
            fail_count = snap.get("fail_count", 0)
            observed = obs.observed_h
            thr = verdict.alert_line_h
            unchanged_h = obs.unchanged_h
            same_fetches = obs.same_fetches
            thr_frozen = verdict.frozen_line_h

            counted = set()  # 本源本轮计入消息的条件
            for cond, bad in (
                (_STALE, verdict.past_alert_line),  # 没有文件 = True(从未更新)
                (_FAIL, fail_count >= _FAIL_COUNT),
                (_READER, snap.get("reader_error", False)),
                (_FROZEN, verdict.frozen),
            ):
                key = (name, cond)
                if bad:
                    if key not in existing:
                        inserts.append(key)
                        counted.add(cond)
                    elif now - existing[key] >= _RE_NOTIFY_S:
                        refires.append(key)
                        counted.add(cond)
                elif key in existing:
                    deletes.append(key)
                    recovered.add(name)

            if _STALE in counted:
                age_str = "从未" if age_h is None else _fmt_hours(age_h)
                if observed is not None and \
                        observed * _INTERVAL_FACTOR > stale_days * 24:
                    line = (f"{name}: 疑似停更——{age_str} 没有新内容,"
                            f"而它平时实测 {_fmt_hours(observed)}/次。"
                            f"{_NEXT_STALE}。")
                else:
                    line = (f"{name}: 内容太久没更新——上次内容更新 {age_str},"
                            f"告警线 {_fmt_hours(thr)}。{_NEXT_STALE}。")
                stale_lines.append((name, line))
            if _FAIL in counted:
                # 2026-10-17 用户裁定:源监控告警须说清挂的是哪一环——下载
                # 失败就报下载失败,构建失败就报构建失败。×N 口径(裁定修,
                # 双计数):kind 在 → 逐 kind 连败数 fail_kind_count(切换重归
                # 1;≥2 条件仍看 fail_count 总数,kind 中途切换不下假「已恢复」);
                # kind 空/缺键 → 旧 fail_count 口径(位等价回退)。condition
                # 仍为 "fail"(DB 兼容:生产存量 (source,'fail') 行无迁移,首次
                # 24h 重发即按当前 kind 渲染);未知/缺省 kind 回退旧通用
                # 文案(既有调用方/测试位等价)。#383:两件套大白话,机制不动。
                kind = snap.get("fail_kind", "")
                n = snap.get("fail_kind_count", fail_count) if kind else fail_count
                reason = _fail_reason_suffix(snap.get("fail_error", ""))
                if kind == "download":
                    fail_lines.append(
                        (name, f"{name}: 连续 {n} 次下载失败(数据拉不下来)"
                               f"{reason}。{_NEXT_AUTO_RETRY}。"))
                elif kind == "rebuild":
                    fail_lines.append(
                        (name, f"{name}: 连续 {n} 次构建失败(数据拉下来了,"
                               f"装进本地库这一步挂了){reason}。"
                               f"{_NEXT_REBUILD if reason else _NEXT_REBUILD_PLAIN}。"))
                else:
                    fail_lines.append(
                        (name, f"{name}: 连续 {fail_count} 次更新失败"
                               f"{reason}。{_NEXT_AUTO_RETRY}。"))
            if _READER in counted:
                reader_lines.append(
                    (name, f"{name}: 数据库文件在,但查询端没能加载它"
                           f"(疑 epoch 损坏)——查询会静默缺这个源的数据,不报错。"
                           f"{_NEXT_READER}。"))
            if _FROZEN in counted:
                # #1677 文案(design-1677 §4 示例;次数是旁证,时长是主判据):
                frozen_lines.append(
                    (name, f"{name}: 上游冻结——连续 {same_fetches} 次拉取"
                           f"字节完全相同,内容已 {_fmt_hours(unchanged_h)}"
                           f"没变(线 {_fmt_hours(thr_frozen)})。{_NEXT_STALE}。"))

        # ── S6(Q10):月轮心跳条件 —— 伪源 "monthly-eval" 单条件状态机 ──
        # 时基独立:只认生产侧文件 mtime(eval_heartbeat_age_h),不信
        # 月轮自报;env 未设(路径 None)整段跳过 = 新部署零误报。
        if eval_heartbeat is not None:
            age_h = eval_heartbeat_age_h(eval_heartbeat, now)
            key = (_EVAL_SOURCE, _EVAL_ROUND)
            counted = False
            if age_h is None or age_h > _EVAL_ROUND_THRESHOLD_H:
                if key not in existing:
                    inserts.append(key)
                    counted = True
                elif now - existing[key] >= _RE_NOTIFY_S:
                    refires.append(key)
                    counted = True
                # else:24h 抑制期,状态保留但本轮不入消息
            elif key in existing:
                deletes.append(key)
                recovered.add(_EVAL_SOURCE)
            if counted:
                eval_line = (
                    f"月轮心跳缺失:评估月轮一直没打卡(超过 {_EVAL_ROUND_THRESHOLD_H // 24} 天没心跳就告警)。{_NEXT_EVAL}。" if age_h is None
                    else f"月轮心跳过期:评估月轮已经 {_fmt_hours(age_h)} 没打卡"
                         f"(超过 {_EVAL_ROUND_THRESHOLD_H // 24} 天没心跳就告警)。{_NEXT_EVAL}。")

        # 快照里消失的源(被禁用):静默清状态,不入恢复段。eval_heartbeat
        # =None 时顺带退役遗留 eval_round 行(env 撤下即清理);提供时该行
        # 归上面状态机管辖,不得被当"消失源"误删(否则抑制被逐轮重置)。
        if eval_heartbeat is None:
            deletes.extend(k for k in existing if k[0] not in seen)
        else:
            deletes.extend(k for k in existing
                           if k[0] not in seen and k != (_EVAL_SOURCE, _EVAL_ROUND))

        # 条件全部算完才落写:先读后写,一事务提交(约束 3:本操作单连接)
        with conn:
            for source, cond in inserts:
                conn.execute(
                    "INSERT INTO alert_state (source, condition, active_since,"
                    " last_notified) VALUES (?, ?, ?, ?)", (source, cond, now, now))
            for source, cond in refires:
                conn.execute(
                    "UPDATE alert_state SET last_notified = ?"
                    " WHERE source = ? AND condition = ?", (now, source, cond))
            for source, cond in deletes:
                conn.execute(
                    "DELETE FROM alert_state WHERE source = ? AND condition = ?",
                    (source, cond))

    bad_sources = ({name for name, _ in stale_lines} | {name for name, _ in fail_lines}
                   | {name for name, _ in reader_lines}
                   | {name for name, _ in frozen_lines})
    if not bad_sources and not recovered and eval_line is None:
        return None
    lines = [line for _, line in sorted(stale_lines)] \
        + [line for _, line in sorted(fail_lines)] \
        + [line for _, line in sorted(reader_lines)] \
        + [line for _, line in sorted(frozen_lines)]
    if eval_line is not None:
        lines.append(eval_line)
    if recovered:
        lines.append(_RECOVERED_PREFIX + ", ".join(sorted(recovered)))
    if bad_sources:
        title = f"ipradar: {len(bad_sources)} 源异常"  # N=异常源数,双条件同源算 1
    elif eval_line is not None:
        title = "ipradar: 月轮心跳异常"   # S6:纯月轮过期轮(无源异常)
    else:
        title = f"ipradar: {len(recovered)} 源已恢复"
    return {"title": title, "body": "\n".join(lines)}


def _redact_url(url: str) -> str:
    """URL 脱敏(终审 P2-1):只留 scheme + 尾 4 字符——lark://<token>
    等凭据不得落日志;无 "://" 或余段过短(≤8)只留 scheme://***。"""
    scheme, sep, rest = url.partition("://")
    if not sep:
        return "***"
    tail = f"…{rest[-4:]}" if len(rest) > 8 else "***"
    return f"{scheme}://{tail}"


def split_urls(raw: str) -> list[str]:
    """IP_RADAR_ALERT_URLS 切分(#816 评审 P2-1 抽出,唯一真源):逗号/空白
    分隔多个 URL。test_channel 的 env 分支同用本函数——那边若自行 split
    (如 `split(",")`),空白分隔的 env 会整串当一条 URL 交给 apprise,
    假报「发送失败」。空段丢弃。"""
    return [u for u in re.split(r",\s*|\s+", raw) if u]


def push(title: str, body: str, urls: list[str] | None = None) -> bool:
    """apprise 推送出口(约束 5):notify 结果 bool() 化透传,任何异常 False 不抛。

    实测 apprise 2.0 的 notify() 返回 AppriseResult 对象,不是 bool;
    bool() 取其 __bool__(status==SUCCESS),与签名 -> bool 一致。

    多 URL 部分成功的语义(1589 评审,已从安装的 apprise 2.3.0 源码核实,
    venv site-packages/apprise/dispatch.py 的 aggregate_status + result.py
    的 AppriseResult.__bool__):混合批次(部分 URL 成功部分失败)整体状态
    = PARTIAL,__bool__ 只对 SUCCESS 为 True——即部分成功 bool() 也是
    False,按发送失败退避重发(宁少算方向,design §3.5);副作用是单通道
    挂了会对健康通道重复推送,要不要按 URL 分账,另票裁。

    IP_RADAR_ALERT_URLS 逗号/空白分隔多个 URL;空/未设 → False 且不 import
    apprise(历史照记,只是不通知)。urls(#741 渠道测试面)非 None 时
    只发这几条,env 不参与(单渠道测试发送);既有调用不传 = 行为逐位同。单 URL add 失败仅 log.debug(经
    _redact_url 脱敏)跳过,notify 对其余 URL 照发。本函数会跑在 scheduler 守护线程里,故全路径
    吞异常(含 apprise 未安装的 ImportError),warning 后返回 False。
    """
    if urls is None:
        urls = split_urls(os.environ.get("IP_RADAR_ALERT_URLS", ""))
    if not urls:
        return False
    try:
        import apprise  # 惰性:仅 env 非空才 import(约束 5)
        ap = apprise.Apprise()
        for url in urls:
            if not ap.add(url):
                logger.debug("apprise add 失败,跳过该 URL: %s", _redact_url(url))
        return bool(ap.notify(title=title, body=body))
    except Exception:
        logger.warning("apprise 推送失败(title=%r)", title, exc_info=True)
        return False


# ── #741 运营通知状态面(ops_alert_state 表的读写原语;编排语义归 _ops_notify)──

def close_ops_state(scope: str, dedup_key: str) -> bool:
    """关单键(人裁 disable/watch;design §1.2「条目被人裁 → 关」):静默
    DELETE,不推恢复。scope="*" = 跨产源关同键(两产源同键空间,裁一次即
    两面都不再提醒)。返回是否真有行被关。"""
    with closing(_connect()) as conn, conn:
        if scope == "*":
            cur = conn.execute(
                "DELETE FROM ops_alert_state WHERE dedup_key = ?", (dedup_key,))
        else:
            cur = conn.execute(
                "DELETE FROM ops_alert_state WHERE scope = ? AND dedup_key = ?",
                (scope, dedup_key))
        return cur.rowcount > 0


def close_ops_state_for_source(source: str) -> int:
    """关该源名下全部键(停源连带,#741 分叉 F;停用后不推恢复,静默关)。"""
    with closing(_connect()) as conn, conn:
        cur = conn.execute(
            "DELETE FROM ops_alert_state WHERE dedup_key LIKE ?",
            (f"{source}|%",))
        return cur.rowcount


def list_ops_keys(scope: str, source_prefix: str | None = None) -> list[str]:
    """读口(S-2 修批):scope 下全部键;source_prefix 给定时只回该源前缀
    (LIKE "prefix|%",_ops_notify.source_recovered 消费)。公有名替代跨模块
    私用 _connect(),连接 closing() 同模块内律。"""
    with closing(_connect()) as conn:
        if source_prefix is None:
            rows = conn.execute(
                "SELECT dedup_key FROM ops_alert_state WHERE scope = ?",
                (scope,))
        else:
            rows = conn.execute(
                "SELECT dedup_key FROM ops_alert_state WHERE scope = ?"
                " AND dedup_key LIKE ?", (scope, f"{source_prefix}|%"))
        return [r[0] for r in rows]


def count_ops_state(scope: str | None = None) -> int:
    """读口(S-2 修批):ops_alert_state 行数(scope None = 全表);
    _ops_notify._render_digest 消费。"""
    with closing(_connect()) as conn:
        if scope is None:
            row = conn.execute("SELECT COUNT(*) FROM ops_alert_state").fetchone()
        else:
            row = conn.execute(
                "SELECT COUNT(*) FROM ops_alert_state WHERE scope = ?",
                (scope,)).fetchone()
        return int(row[0])


def list_ops_state(scope: str | None = None) -> list[dict]:
    """#1605 只读读口(design-1580 §4.1 变体):ops_alert_state 行清单,
    scope None = 全表;每行 {scope, dedup_key, active_since, last_notified,
    send_fail_count, send_fail_at}。send_fail_count = meta_json 失败账的已败
    次数(#1579 形;
    无账/坏形态 = 0)——#1658:#1589 后 last_notified IS NULL 同时表示「首见
    挂起」与「发送失败退避中」,不取 meta_json 两态不可分,摘要读口带出失败账
    供 _ops_notify._render_digest 区分文案;send_fail_at = 失败账时刻(#1658
    评审 P1-A:摘要按 _send_retry_at 判断退避窗是否已过,无账 = None)。只读,
    不改表结构。"""
    with closing(_connect()) as conn:
        if scope is None:
            rows = conn.execute(
                "SELECT scope, dedup_key, active_since, last_notified, meta_json"
                " FROM ops_alert_state ORDER BY scope, dedup_key")
        else:
            rows = conn.execute(
                "SELECT scope, dedup_key, active_since, last_notified, meta_json"
                " FROM ops_alert_state WHERE scope = ?"
                " ORDER BY dedup_key", (scope,))
        return [
            {"scope": r[0], "dedup_key": r[1],
             "active_since": r[2], "last_notified": r[3],
             "send_fail_count": _fail_count(r[4]),
             # #1658 评审 P1-A:带出失败时刻,摘要判退避窗用(_send_retry_at)
             "send_fail_at": (float(f["at"])
                              if (f := _send_fail_state(r[4])) else None)}
            for r in rows
        ]


def ops_state_notified_elsewhere(scope: str, dedup_key: str) -> bool:
    """另一产源(scope)是否已推过同键(design §2.2 跨产源抑制:同一病因
    不因为两个探测器都看见就推两张卡——宁少算勿多算)。"""
    with closing(_connect()) as conn:
        row = conn.execute(
            "SELECT 1 FROM ops_alert_state WHERE scope != ? AND dedup_key = ?"
            " AND last_notified IS NOT NULL LIMIT 1", (scope, dedup_key)).fetchone()
        return row is not None


def source_ops_key_count(source: str) -> int:
    """该源名下在飞坏键数(跨全部 scope,#1218:恢复证据的第二条腿——
    任一产源还挂着该源的坏键 = 未恢复,宁少算勿多算)。"""
    with closing(_connect()) as conn:
        row = conn.execute(
            "SELECT COUNT(*) FROM ops_alert_state WHERE dedup_key LIKE ?",
            (f"{source}|%",)).fetchone()
        return int(row[0])


def bump_ops_health_rounds(bad_sources: set[str], now: float,
                           also_track: set[str] | None = None) -> dict[str, int]:
    """连续健康轮次步进(#1218;ops_health_streak 表,状态件轮转挂点 =
    _ops_notify.after_round):bad_sources 里的源归零(首见入表 0);已在表
    的源本轮无坏键 → +1。跟踪范围 = 本轮坏键的源 + also_track 里的源
    (#1486,所有者 2026-12-19 裁:调用方把「状态不是终态的条目」的源传入,
    计数表建立之前就开着、之后源一直健康的条目也能照常计数并到期自动关;
    不传时行为与旧口径逐位相同——只跟踪曾出现过坏键的源)。一事务落写,
    返回步进后的全表 {source: streak}(消费面 _ops_autoclose.round_health_tick)。"""
    with closing(_connect()) as conn, conn:
        tracked = {r[0]: r[1] for r in conn.execute(
            "SELECT source, streak FROM ops_health_streak")}
        if also_track:
            for source in also_track:
                tracked.setdefault(source, 0)
        for source in bad_sources:
            tracked[source] = 0
        for source, streak in tracked.items():
            new = 0 if source in bad_sources else streak + 1
            conn.execute(
                "INSERT INTO ops_health_streak (source, streak, updated_at)"
                " VALUES (?,?,?) ON CONFLICT(source) DO UPDATE SET"
                " streak = excluded.streak, updated_at = excluded.updated_at",
                (source, new, now))
            tracked[source] = new
    return tracked


# ── #741 运营事件状态机(design #739 §1/§2;编排文案归 _ops_notify.render)──

# 「连续两轮」时间窗(design §2.3):健康轮一天 3 轮,两轮 ≈ 8h;首见后
# 36h 内再犯才算连续,隔了一整天按新事件重记 active_since(不推不重发)。
_OPS_REARM_S = 36 * 3600.0

# ── #1579 发送失败退避(出处:#1579 验收「下次评估重发(带退避)」)──
# 节律依据(1589 评审 P2 勘误):退避只是「重发门」,不是定时器——重发
# 实际发生在该键下次进 evaluate_ops 时(after_round 需下轮 manifest 再列
# 该键;item_created / round_failed 是单键入口,需同一事件再现)。缺 key
# 即时类 push_first 首推失败后,条目不重建就不会再评估。要不要给挂起带
# 失败账的键加扫描尾重试扫,另票裁(评审 P2)。base 取一轮扫描间隔,
# 指数翻倍封顶 8h。
_OPS_SEND_RETRY_BASE_S = 30 * 60.0
_OPS_SEND_RETRY_MAX_S = 8 * 3600.0


def _channel_missing() -> bool:
    """通知通道是否未配置(1589 评审 P2:未配置通道与真发送失败不分,
    日志里唯一痕迹是固定串)。只看 IP_RADAR_ALERT_URLS 切分结果。"""
    return not split_urls(os.environ.get("IP_RADAR_ALERT_URLS", ""))


def _send_fail_reason() -> str:
    ""#1579「发送失败 + 原因」的原因半句:通道未配置与推送返回失败分开措辞。"""
    if _channel_missing():
        return "通知通道未配置(IP_RADAR_ALERT_URLS 为空)"
    # 1589 评审 P3:push 只在抛异常时打 warning,ap.add 失败是 debug、
    # notify 返回 False 不打——「上一行」不总成立,改成泛指。
    return "推送返回 False,详见 push / apprise 日志"


def _send_fail_state(meta) -> dict | None:
    """meta_json 里的发送失败账(#1579):该列历史形态是 outcome 纯串,
    失败账 = JSON 对象 {"send_fail": {"at": 时刻, "count": 已败次数}};
    其余形态(纯串/坏 JSON/无账)一律 None。"""
    if not isinstance(meta, str) or not meta.startswith("{"):
        return None
    try:
        obj = json.loads(meta)
    except ValueError:
        return None
    fail = obj.get("send_fail") if isinstance(obj, dict) else None
    if isinstance(fail, dict) and fail.get("count"):
        return fail
    return None


def _send_retry_at(fail: dict) -> float:
    """下次允许重试的时刻:at + min(base × 2^(count-1), max)。"""
    delay = min(_OPS_SEND_RETRY_BASE_S * 2 ** (int(fail["count"]) - 1),
                _OPS_SEND_RETRY_MAX_S)
    return float(fail["at"]) + delay


def _fail_count(meta) -> int:
    """既有失败账的次数;无账 = 0(本次失败后写 1)。"""
    fail = _send_fail_state(meta)
    return int(fail["count"]) if fail else 0


def _log_send_fail(key: str, kind: str) -> None:
    """「发送失败 + 原因」一行(#1579 验收;1589 评审 P2:原因按通道
未配置 / 推送返回失败分开,不再是不变的固定串)。"""
    logger.warning("ops 告警发送失败(key=%s kind=%s):%s,保留挂起状态"
                   "退避重发(#1579)", key, kind, _send_fail_reason())
# 运营「要裁」事件不重发(design §9 分叉 C 裁:推一次,持续状态进每日摘要)
# ——由 evaluate_ops 的 last_notified 已置非空即跳过实现,无重发定时器。


def evaluate_ops(scope: str, bad_set: dict, now: float, render,
                 deliver=None, push_on: tuple = ("deduped", "reopened"),
                 push_first: bool = False,
                 recover_absent: bool = True) -> list[dict]:
    """运营事件状态机(evaluate 的姊妹函数;不复用 evaluate 的三条理由见
    design §1.1:键形/节律/重发策略不同,且 evaluate 有位等价红线)。

    bad_set = {dedup_key: outcome},outcome ∈ {"created","deduped","reopened"}
    (同一键被 ITEMIZE 与后端探测器各看见时以 scope 分行,跨产源已推抑制查
    ops_state_notified_elsewhere——宁少算勿多算)。状态机(design §2.2):
    新键 INSERT(active_since=now,last_notified=NULL,首见不推);挂起键
    再见 → 在窗内(≤36h)推送并置 last_notified,超窗 → 重记 active_since
    当新事件;已推键 → 永不重发(分叉 C);本轮缺席的键 → 推「已恢复」
    (已推过的)或静默删(从未推过的挂起键,无证据不发声)后 DELETE。
    reopened 在新键上直接推(裁过又坏,比连续两轮更强)。

    push_first(缺 key 族即时类,design §1.2「即时·缺 key」首见即推):
    新键 INSERT 即推送(跳过挂起一轮);要裁类缺省 False(连续第 2 见才推)。
    recover_absent(单键事件入口置 False):bad_set 是全集时(ITEMIZE manifest)
    缺席键 = 事件消失 → 推恢复并删;单键事件入口(item_created / round_failed)
    只见一钥,缺席不构成「恢复」证据(宁少算),置 False 跳过缺席分支。
    render(dedup_key, kind, outcome) -> {"title","body","card"?};
    deliver(dedup_key, kind, msg) -> message_id|None|False(缺省 = push 文本腿;
    _ops_notify 传入双腿版:文本 + 应用机器人卡片,返回卡片 message_id 供
    回写锚)。#1579 起返回 False = 发送失败:不刷 last_notified(保留挂起
    态),记一行「发送失败 + 原因」,退避后下次评估重发(常量与出处见
    _OPS_SEND_RETRY_BASE_S);None/str 视为成功(卡片腿失败退化 None,
    design §3.5 不算发送失败)。push_on = 哪些 outcome 在挂起键再见时触发推送(缺 key 类
    即时事件传 ("created","reopened"),要裁类缺省)。返回推送清单
    [{dedup_key, kind, title, message_id}](观测面/测试断言用)。
    """
    _deliver = deliver if deliver is not None else (
        lambda key, kind, msg: push(msg["title"], msg["body"]) and None)
    with closing(_connect()) as conn:
        existing = {
            row[0]: {"active_since": row[1], "last_notified": row[2],
                     "message_id": row[3], "meta_json": row[4]}
            for row in conn.execute(
                "SELECT dedup_key, active_since, last_notified, message_id,"
                " meta_json FROM ops_alert_state WHERE scope = ?", (scope,))
        }

    # 先纯读定案,再在事务外推送(网络面不持写事务),最后一事务落写
    # (evaluate 同律:先读后写,一事务提交;约束 3 本操作单连接)
    writes: list[tuple] = []   # (sql, params)
    pushed: list[dict] = []
    inserts: list[tuple] = []
    for key, outcome in bad_set.items():
        st = existing.get(key)
        if st is None:
            inserts.append((scope, key, now, outcome))
            continue
        if st["last_notified"] is None:
            fail = _send_fail_state(st["meta_json"])
            if fail is not None and now < _send_retry_at(fail):
                continue   # #1579 退避窗内:不发也不改状态
            if now - st["active_since"] > _OPS_REARM_S:
                # 隔了一整天的轮没见着(中间大概率好过一轮)= 新事件,
                # 重记首见时刻,不当连续(design §2.3)
                # 1589 评审 P3:重记新事件时一并清旧失败账,否则 _fail_count
                # 接旧数涨,退避一上来就是旧档。
                writes.append((
                    "UPDATE ops_alert_state SET active_since = ?,"
                    " meta_json = NULL"
                    " WHERE scope = ? AND dedup_key = ?", (now, scope, key)))
                continue
            if outcome not in push_on:
                continue   # 挂起键、本轮 outcome 不触发(如 created 重复快照)
        else:
            continue   # 已推过:永不重发(分叉 C);reopened 场景见新键分支
        if ops_state_notified_elsewhere(scope, key):
            continue   # 跨产源已推(design §2.2):只记不推
        msg = render(key, "event", outcome)
        res = _deliver(key, "event", msg)
        if res is False:
            # #1579 发送失败:保留挂起态(last_notified 不刷),记一行原因,
            # 失败账写 meta_json 供退避计算(成功时该列照旧回写 outcome 串)。
            _log_send_fail(key, "event")
            writes.append((
                "UPDATE ops_alert_state SET meta_json = ?"
                " WHERE scope = ? AND dedup_key = ?",
                (json.dumps({"send_fail": {"at": now, "count":
                                            _fail_count(st["meta_json"]) + 1}}),
                 scope, key)))
            continue
        mid = res
        writes.append((
            "UPDATE ops_alert_state SET last_notified = ?, message_id = ?,"
            " meta_json = ? WHERE scope = ? AND dedup_key = ?",
            (now, mid, outcome, scope, key)))
        pushed.append({"dedup_key": key, "kind": "event",
                       "title": msg["title"], "message_id": mid})
    for key, st in existing.items() if recover_absent else ():
        if key in bad_set:
            continue
        if st["last_notified"] is None:
            writes.append((
                "DELETE FROM ops_alert_state WHERE scope = ? AND dedup_key = ?",
                (scope, key)))
            continue   # 从未推过的挂起键:静默删(无证据不发声)
        msg = render(key, "recovered", None)
        if _deliver(key, "recovered", msg) is False:
            # #1579 恢复通知发送失败:保留行,下轮评估重发恢复。
            _log_send_fail(key, "recovered")
            continue
        writes.append((
            "DELETE FROM ops_alert_state WHERE scope = ? AND dedup_key = ?",
            (scope, key)))
        pushed.append({"dedup_key": key, "kind": "recovered",
                       "title": msg["title"], "message_id": None})
    reopen_pushes: list[tuple] = []
    for row in inserts:
        writes.append((
            "INSERT INTO ops_alert_state"
            " (scope, dedup_key, active_since, last_notified, meta_json)"
            " VALUES (?,?,?,NULL,?)", row))
        if row[3] == "reopened" or push_first:   # 裁过又坏 / 即时类:新键直接推
            if ops_state_notified_elsewhere(scope, row[1]):
                continue
            reopen_pushes.append(row)
    for row in reopen_pushes:
        msg = render(row[1], "event", "reopened")
        res = _deliver(row[1], "event", msg)
        if res is False:
            # #1579 新键首推失败:行已 INSERT(last_notified=NULL),保留挂起,
            # 记失败账退避重发。
            _log_send_fail(row[1], "event")
            writes.append((
                "UPDATE ops_alert_state SET meta_json = ?"
                " WHERE scope = ? AND dedup_key = ?",
                (json.dumps({"send_fail": {"at": now, "count": 1}}),
                 row[0], row[1])))
            continue
        mid = res
        writes.append((
            "UPDATE ops_alert_state SET last_notified = ?, message_id = ?"
            " WHERE scope = ? AND dedup_key = ?", (now, mid, row[0], row[1])))
        pushed.append({"dedup_key": row[1], "kind": "event",
                       "title": msg["title"], "message_id": mid})
    with closing(_connect()) as conn, conn:
        for sql, params in writes:
            conn.execute(sql, params)
    return pushed


def digest_due(now: float, tz_name: str = "Europe/Berlin",
               hour: int = 9) -> str | None:
    """每日摘要判到(design §1.2):已过当地 09:00 且今天(digest_id = 本地
    日期)未发 → digest_id;否则 None。时区用 ZoneInfo(容器 tzdata 缺失时
    ZoneInfoNotFoundError 上抛 = 配置错误显式失败,不静默改 UTC)。"""
    from datetime import datetime
    from zoneinfo import ZoneInfo
    local = datetime.fromtimestamp(now, tz=ZoneInfo(tz_name))
    digest_id = local.strftime("%Y-%m-%d")
    due_at = local.replace(hour=hour, minute=0, second=0,
                           microsecond=0).timestamp()
    if now < due_at:
        return None
    with closing(_connect()) as conn:
        row = conn.execute("SELECT 1 FROM digest_state WHERE digest_id = ?",
                           (digest_id,)).fetchone()
    return None if row else digest_id


def digest_mark(digest_id: str, now: float) -> None:
    with closing(_connect()) as conn, conn:
        conn.execute("INSERT OR REPLACE INTO digest_state VALUES (?,?)",
                     (digest_id, now))


# ── #900 A5 磁盘将满告警(状态复用 digest_state 表:与每日摘要同形的
# 「周期至多一次」语义,不新建存储机制;#900 任务书)────────────────────

DISK_FREE_ALERT_KEY = "disk_free_alert"   # digest_state 行键(与每日摘要日期键互斥的非日期键;2026-12-05 评审 S-11 勘误:非前缀关系)
_DISK_ALERT_MIN_INTERVAL_S = 24 * 3600.0   # 24h 至多一条(#900 任务书;状态只这一个键、不记阈值——24h 内改阈值不会重告,评审 S-3)
# 恢复滞回带(1589 评审 P1):恢复线 = 告警线 + 5 个百分点,用量在阈值
# 附近抖动时不至于每轮扫描出一对「将满 + 已恢复」把 24h 节律打穿;落在
# [thr, thr+margin) 一律不动(既不复告也不报恢复)。
_DISK_RECOVER_MARGIN_PP = 5.0
# #1579 发送失败账与退避:发送成功才 mark;失败行挡重试。
# 常量出处:调度扫描尾告警周期 30 分钟一轮(check_disk_free 挂点),base
# 取一轮扫描间隔,指数翻倍封顶 8h(1589 评审 P2:由固定 30 分钟线性改指数,
# 与 evaluate_ops 同律,不再「无通道部署每 30 分钟一条」)。
_DISK_FREE_FAIL_KEY = "disk_free_alert_send_fail"       # 同表另键(与告警行互斥),sent_at = 上次失败时刻
_DISK_FREE_FAIL_COUNT_KEY = "disk_free_alert_send_fail_count"   # sent_at 列复用存已败次数(digest_state 是通用键值对)
_DISK_SEND_RETRY_BASE_S = 30 * 60.0   # 与 _OPS_SEND_RETRY_BASE_S 同出处
_DISK_SEND_RETRY_MAX_S = 8 * 3600.0
_GB = 1024 ** 3   # 文案 GB 档(1024 进制,与运维语境的「磁盘大小」一致)


def disk_free_alert_due(now: float) -> bool:
    """24h 节律判到:无记录或上次已超 24h → True。"""
    with closing(_connect()) as conn:
        row = conn.execute("SELECT sent_at FROM digest_state WHERE digest_id = ?",
                           (DISK_FREE_ALERT_KEY,)).fetchone()
    return row is None or now - row[0] >= _DISK_ALERT_MIN_INTERVAL_S


def disk_free_alert_mark(now: float) -> None:
    with closing(_connect()) as conn, conn:
        conn.execute("INSERT OR REPLACE INTO digest_state VALUES (?,?)",
                     (DISK_FREE_ALERT_KEY, now))
    _disk_send_fail_clear()


def _disk_send_fail_count() -> int:
    """已败次数(无账 = 0);存法见 _DISK_FREE_FAIL_COUNT_KEY 注释。"""
    with closing(_connect()) as conn:
        row = conn.execute(
            "SELECT sent_at FROM digest_state WHERE digest_id = ?",
            (_DISK_FREE_FAIL_COUNT_KEY,)).fetchone()
    return int(row[0]) if row else 0


def _disk_send_retry_due(now: float) -> bool:
    """#1579 发送失败退避(1589 评审 P2 改指数):无失败账或已超
    min(base × 2^(count-1), max) → True。"""
    with closing(_connect()) as conn:
        row = conn.execute("SELECT sent_at FROM digest_state WHERE digest_id = ?",
                           (_DISK_FREE_FAIL_KEY,)).fetchone()
    if row is None:
        return True
    count = max(_disk_send_fail_count(), 1)
    delay = min(_DISK_SEND_RETRY_BASE_S * 2 ** (count - 1),
                _DISK_SEND_RETRY_MAX_S)
    return now - row[0] >= delay


def _disk_send_fail_mark(now: float) -> None:
    with closing(_connect()) as conn, conn:
        conn.execute("INSERT OR REPLACE INTO digest_state VALUES (?,?)",
                     (_DISK_FREE_FAIL_KEY, now))
        conn.execute("INSERT OR REPLACE INTO digest_state VALUES (?,?)",
                     (_DISK_FREE_FAIL_COUNT_KEY, _disk_send_fail_count() + 1))


def _disk_send_fail_clear() -> None:
    """发送成功后清失败账(1589 评审 P3:失败行成功后原永不删,留着无害
    但脏;顺手在 mark 成功路径删)。"""
    with closing(_connect()) as conn, conn:
        conn.execute("DELETE FROM digest_state WHERE digest_id IN (?,?)",
                     (_DISK_FREE_FAIL_KEY, _DISK_FREE_FAIL_COUNT_KEY))


def _disk_free_recovered_notice(now: float, d, total, thr: float, pct: float,
                                push_fn) -> bool:
    """#1579 磁盘已恢复通知:有过告警(digest_state 有告警行)且现回到
    告警线 + 滞回带以上(check_disk_free 判)→ 推一条「已恢复」(与
    round_ok 等恢复通知同款句式),发送成功后清告警行(下次再满重新按
    24h 节律告);发送失败保留行,下轮扫描重发。无告警史 = 无证据不发声。
    返回是否真推了。"""
    with closing(_connect()) as conn:
        row = conn.execute("SELECT sent_at FROM digest_state WHERE digest_id = ?",
                           (DISK_FREE_ALERT_KEY,)).fetchone()
    if row is None:
        # 1589 评审 P3:无告警史(可能只有失败账、告警从未送出)→ 不发声,
        # 但要清掉跨集残留的失败账,否则下一集首败从旧 count 续涨退避。
        _disk_send_fail_clear()
        return False
    msg = {
        "title": "ipradar: 磁盘空间已恢复",
        "body": (f"数据目录 {d} 所在盘可用空间回到 {pct:.1f}%,高于告警线 "
                 f"{thr:g}% 以上(共 {total / _GB:.1f} GB),磁盘将满告警解除。"),
    }
    if (push_fn or push)(msg["title"], msg["body"]) is False:
        logger.warning("ops 磁盘恢复通知发送失败:%s,下轮扫描重发(#1579)",
                       _send_fail_reason())
        return False
    with closing(_connect()) as conn, conn:
        conn.execute("DELETE FROM digest_state WHERE digest_id = ?",
                     (DISK_FREE_ALERT_KEY,))
    return True


def disk_free_threshold_pct(env: dict | None = None) -> float:
    """IP_RADAR_DISK_FREE_ALERT_PCT,缺省 10(#900 任务书);非数(含能过
    float() 的 nan/inf,评审 S-2:不拦的话 nan 恒不告、inf 恒告)回落缺省
    并 warning(_warm.interval_hours 同律:旋钮每次用到时现读,不 import 期
    读死)。≤0 与 >100 照收——运维显式给的死值不替他改语义(0 = 永不告,
    100 = 恒告)。"""
    raw = (os.environ if env is None else env).get("IP_RADAR_DISK_FREE_ALERT_PCT")
    if raw is None:
        return 10.0
    try:
        val = float(raw)
    except ValueError:
        logger.warning("IP_RADAR_DISK_FREE_ALERT_PCT=%r 非数,回落缺省 10", raw)
        return 10.0
    if not math.isfinite(val):
        logger.warning("IP_RADAR_DISK_FREE_ALERT_PCT=%r 非数,回落缺省 10", raw)
        return 10.0
    return val


def check_disk_free(now: float, *, data_dir: Path | None = None,
                    disk_usage_fn=None, push_fn: Callable | None = None,
                    env: dict | None = None) -> bool:
    """A5 磁盘将满告警(#900):数据目录所在盘可用占比低于阈值
    (IP_RADAR_DISK_FREE_ALERT_PCT,缺省 10)→ 推一条,24h 至多一条
    (状态只一个键不记阈值,评审 S-3);恢复线 = 告警线 + 滞回带
    (1589 评审 P1,`_DISK_RECOVER_MARGIN_PP`)。挂点 = scheduler 扫描尾告警周期
    (30 分钟一扫 ≤2h,已有 push 出口;告警周期整块独立于调度循环兑错,
    不是每告警一个 try——评审 S-11 勘误;#900 任务书在 _warm 心跳/
    _scheduler 扫描尾/_ops_detectors 三处候选里选此处)。返回是否真推了。

    节律口径(1589 评审 P2 措辞修):每集 24 小时至多一条——恢复通知成功
    即清行 = 新一集,24h 从恢复后重新起算;带内抖动不打穿。

    disk_usage_fn / push_fn:测试缝显式注入(免私有名 patch,#615 纪律;
    缺省 shutil.disk_usage / 本模块 push——push 自带装配门,
    IP_RADAR_ALERT_URLS 未配 = 纯 no-op,False)。阈值线以上不推也不记状态
    (无证据不发声),改为走恢复通知(#1579:有过告警且回到线上推一条
    「已恢复」)。#1579 起发送成功才 mark(push 返回 False = 失败:保留
    告警状态,记失败行挡重试(指数退避,评审 P2);push_fn 注入件返回 None
    视为成功,兼容只 append 的测试桩)。"""
    d = data_dir if data_dir is not None else _paths.data_dir()
    usage = (disk_usage_fn or shutil.disk_usage)(d)
    total = float(usage.total)
    free = float(usage.free)
    pct = free / total * 100.0 if total > 0 else 100.0
    thr = disk_free_threshold_pct(env)
    if pct >= thr + _DISK_RECOVER_MARGIN_PP:   # 滞回带出处见常量注释(评审 P1)
        return _disk_free_recovered_notice(now, d, total, thr, pct, push_fn)
    if pct >= thr:
        return False   # 滞回带 [thr, thr+margin):不动,防阈值附近抖动狂报
    if not disk_free_alert_due(now):
        return False
    if not _disk_send_retry_due(now):
        return False   # #1579:上次发送失败退避窗内,不重发
    msg = {
        "title": (f"ipradar: 磁盘将满(可用 {free / _GB:.1f} GB / 共 "
                  f"{total / _GB:.1f} GB,{pct:.1f}%)"),
        "body": (f"数据目录 {d} 所在盘可用空间只剩 {pct:.1f}%,低于告警线 "
                 f"{thr:g}%。下一步:清理旧镜像/数据或扩盘;本告警 "
                 "每集 24 小时至多一条,恢复后重新起算。"),
    }
    if (push_fn or push)(msg["title"], msg["body"]) is False:
        # #1579 发送失败:不 mark(保留告警状态,退避窗后重发),记一行原因
        # + 失败行挡同轮狂发。
        logger.warning("ops 磁盘告警发送失败:%s,指数退避后重试(#1579)",
                       _send_fail_reason())
        _disk_send_fail_mark(now)
        return False
    disk_free_alert_mark(now)
    return True


def recover_ops_keys(scope: str, keys: list[str], now: float, render,
                     deliver=None) -> list[dict]:
    """定点恢复(design §2.4 探测器面:源 done 终态关该源名下键;不删同
    scope 其他源/其他类型的键)。键不在表 = 零操作;推过的推「已恢复」,
    挂起未推的静默删(与 evaluate_ops 恢复分支同规)。"""
    _deliver = deliver if deliver is not None else (
        lambda key, kind, msg: push(msg["title"], msg["body"]) and None)
    pushed: list[dict] = []
    delete: list[str] = []
    with closing(_connect()) as conn:
        states = {r[0]: r[1] for r in conn.execute(
            "SELECT dedup_key, last_notified FROM ops_alert_state"
            " WHERE scope = ? AND dedup_key IN (%s)"
            % ",".join("?" * len(keys)), [scope, *keys])} if keys else {}
    for key in keys:
        if key not in states:
            continue
        if states[key] is None:
            delete.append(key)   # 从未推过的挂起键:静默删(无证据不发声)
            continue
        msg = render(key, "recovered", None)
        if _deliver(key, "recovered", msg) is False:
            # #1579 恢复通知发送失败:保留行,下次评估重发恢复。
            _log_send_fail(key, "recovered")
            continue
        delete.append(key)
        pushed.append({"dedup_key": key, "kind": "recovered",
                       "title": msg["title"], "message_id": None})
    if delete:
        with closing(_connect()) as conn, conn:
            conn.execute(
                "DELETE FROM ops_alert_state WHERE scope = ? AND dedup_key"
                " IN (%s)" % ",".join("?" * len(delete)), [scope, *delete])
    return pushed


def lark_event_seen(event_id: str) -> dict | None:
    """卡片回调幂等读面(design §3.4):同 event_id 重放回存过的响应副本。"""
    if not event_id:
        return None
    with closing(_connect()) as conn:
        row = conn.execute(
            "SELECT response_json FROM lark_events WHERE event_id = ?",
            (event_id,)).fetchone()
    return json.loads(row[0]) if row else None


def lark_event_record(event_id: str, response: dict) -> None:
    if not event_id:
        return
    import time as _time
    with closing(_connect()) as conn, conn:
        conn.execute("INSERT OR REPLACE INTO lark_events VALUES (?,?,?)",
                     (event_id, _time.time(),
                      json.dumps(response, ensure_ascii=False)))


# ── 包出口(#2388 波 3:单文件包,包外只用 __all__ 里的名字)──
__all__ = [
    "push",               # 告警推送出口(startup.py 推送装配门,#2388 波 3)
    "failure_summary",    # 故障摘要(main.py 组合根,#2388 波 3)
    "lark_event_record",  # lark 事件去重记账(routers/ops.py 回调写面,#2388 波 3)
    "lark_event_seen",    # lark 事件去重查询(routers/ops.py 回调读面,#2388 波 3)
    "_fmt_hours",         # 时长文案(startup.py 分档转写,#2388 波 3)
]
