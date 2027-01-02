"""哈希留档两版清单比对差异(票 #2357,S2a;设计稿
docs/reports/2026-12-29-hash-retention-scale/design-hashret-delta-2027-01-02.md
§4.1、§4.2 第 2 步):把喂入的哈希行按「连续同一条标准写法」分组、逐组算
内容指纹,和旧清单两游标归并成四类——只在喂入(pass)/ 只在旧清单(gone)/
指纹同(untouched)/ 指纹异(pass)——pass 与 untouched 同时把 (摘要, 指纹
‖ 前缀) 写进新清单。空基线 = 全部放行;喂入摘要倒退或重复时这一轮改成
全程放行、不发布清单(顺序守卫,错误只打日志;`build_list` 在这条
路上抛 `RetentionError`——没有清单可发布,静默返回条数会让调用方
拿正数去发布空轮)。

S2b(票 #2358)补三件:基线判定(`Plan.open`,meta 里该源的清单序号
目录打得开才给旧清单;N 打不开试 N−1)、两道守卫(`Plan.bind` 注入
索引探针,第一次拉行时抽 256 条核指纹、核 `meta["stats_count"]` 对
`.count`,任一不过打 ERROR 改空基线自愈)、消失键流式落盘
(`gone.bin`,S3 回写用 `iter_gone` 读)。接归档轮在 S3 / S5;本票
合入后生产零行为变化(没人调用它;直接 `__init__` 的构造面与 S2a
逐字节同,守卫与 bind 纪律只对经 `open()` 建的 plan 生效)。

依赖纪律:只依赖 `_list`、`_layout`、`_logodds.parse_ts`(叶子模块,
`_layout` 同款)、`_lmdb.heartbeat_stage` / `_lmdb.count_path`,**不
import `_store`**——S3 起 `_store` 要 import 本模块,反过来会成环
(行校验 therefore 自带一份 `_hash_value`,共用 `ipdb._keys.recognize`,
与 `_store._hash_value` 同 8 行;分组同款抄 `_store._Grouper` 的「连着
同一标准写法」)。停止旗标因此用参数注入(`filter` 的
`stop_requested`),不读模块级旗标。

指纹算法(#2357 任务书「现成实现」行;必须与 `_store._decide` 同字节串):
`ordered = sorted(组行, key=canonical_json(e))`;
`ev_bytes = canonical_json([e for e in ordered])`;
`fp = sha256(ev_bytes).digest()` 的前 16 字节。清单记录形状 = `_list` 模块
docstring 的 32 字节 sha256(标准写法)→ 16 字节指纹 ‖ `hash_prefix`。
"""
from __future__ import annotations

import hashlib
import logging
import random
import shutil
import struct
from pathlib import Path
from typing import Callable, Iterator

import lmdb

from ipdb import _keys
from ipdb._hashretention import _list
from ipdb._hashretention._layout import (
    RetentionError,
    canonical_json,
    decode_stats,
    encode_stats,
    hash_prefix,
    index_base,
    read_meta,
    read_sources,
    source_id_for,
    ts_number,
)
from ipdb._logodds import parse_ts
from ipdb._sources import _lmdb

_log = logging.getLogger(__name__)

# 过滤层心跳节奏(#1987:生产归档 >60 分钟零输出被静默线杀 ×3;#2357
# 任务书「一并要改」第 1 行:`_seed_heartbeat_sink` 前缀表因此加 "plan ")。
HEARTBEAT_EVERY = 10_000

BATCH_ROWS = _list.DEFAULT_BATCH          # 每 2000 组显式 commit 一次

# 守卫抽样上限(#2358 任务书):清单 ≤ 256 条全查;再大就无种子随机抽
# 256 条(random.Random().randbytes,3.9+)。256 条 × 2 次探针读是毫秒
# 级,不构成每轮负担。
GUARD_SAMPLE_N = 256

# 指纹长度:清单值前 FP_BYTES 字节是 sha256(证据行)的前 FP_BYTES 字节
# (#2358 任务书;S2a 打包同一口径)。
FP_BYTES = 16

# gone.bin 记录 = uint16 前缀长度 ‖ hash_prefix(17/21/33/65 字节)‖
# uint32 prev_round_ts;大端,随 `_layout._STATS_STRUCT` 的盘上惯例。
# prev_round_ts 写 0 = meta 里没有上一轮时间(纪元之前,S3 回写时当
# 「从未列过」处理)。
GONE_FILE = "gone.bin"
_GONE_HEAD = struct.Struct(">H")
_GONE_TS = struct.Struct(">I")


def _hash_value(k) -> str | None:
    """k 认不出是哈希 → None;是 → 标准写法(共用 _keys.recognize,与
    `_store._hash_value` 同款;不 import `_store` 防回环,见模块 docstring)。"""
    if not isinstance(k, str):
        return None
    rec = _keys.recognize(k)
    if rec is None or rec.type != "hash":
        return None
    return rec.value


def _valid_row(row) -> tuple[str, dict] | tuple[None, None]:
    """一行输入 → (标准写法, 证据行);k 不是哈希或 e 不是字典 → 跳过
    (同 `_store._valid_row` 的口径)。"""
    if not isinstance(row, dict):
        return None, None
    k = _hash_value(row.get("k"))
    e = row.get("e")
    if k is None or not isinstance(e, dict):
        return None, None
    return k, e


class _GroupFeed:
    """喂入行按「连着的同一标准写法」分组(抄 `_store._Grouper`;组与组
    之间标准写法不同,组内行保原序)。逐组产出 (原始行列表, 32 字节
    摘要, 16 字节指纹 ‖ hash_prefix)。坏行(不是字典 / 不是哈希 /
    e 不是字典)跳过——它们本来也进不了留档(`_store.apply_round` 自己
    也会跳),计数不在这里记(接口面四计数之外不添数)。"""

    def __init__(self, rows: Iterator[dict]):
        self._rows = rows

    def groups(self):
        cur_k = None
        cur: list = []
        for row in self._rows:
            k, e = _valid_row(row)
            if k is None:
                continue
            if cur and k == cur_k:
                cur.append(row)
                continue
            if cur:
                yield self._pack(cur, cur_k)
                cur = []
            cur_k = k
            cur = [row]
        if cur:
            yield self._pack(cur, cur_k)

    @staticmethod
    def _pack(rows: list, k: str) -> tuple[list, bytes, bytes]:
        # k 由 groups() 顺手传进(组头 _valid_row 已 recognize 过;每轮省
        # 450 万次重复 recognize)。指纹与 `_store._decide` 同字节串
        # (模块 docstring;T-D3 钉)。
        ordered = sorted(rows, key=lambda r: canonical_json(r["e"]))
        ev_bytes = canonical_json([r["e"] for r in ordered])
        fp = hashlib.sha256(ev_bytes).digest()[:16]
        return rows, hashlib.sha256(k.encode()).digest(), fp + hash_prefix(k)


class Plan:
    """一轮差量比对的计划与执行环境。轮末计数(`untouched` / `passed` /
    `gone` / `fell_back`)由 S3 抄进 RoundReport;`tmp_dir` 是新清单的
    临时目录,发布(rename 成正式序号目录)由 S3 / S6 做,没发布的由
    `close()` 删掉。

    基线判定在 `Plan.open`(meta 里有序号、目录打得开才给 `old_list`);
    直接 `__init__` 给 `old_list` 就是旧清单基线、给 `None` 就是空基线
    (既有构造面,行为与 S2a 同)。经 `open()` 建的 plan 才带两道守卫与
    bind 纪律(S3 的生产入口)。"""

    def __init__(self, root: Path, source: str, *, old_list: Path | None = None,
                 prev_round_ts: int | None = None,
                 map_size: int = _list.LIST_MAP_SIZE):
        self.root = Path(root)
        self.source = source
        self.old_list = Path(old_list) if old_list is not None else None
        self.baseline = "list" if self.old_list is not None else "empty"
        self.prev_round_ts = prev_round_ts
        # map_size 只是测试缝(同 `_list.open_list_write`:门在
        # prlimit --as=3 GB 下跑,4 GiB 虚拟预留开不了;生产走缺省)。
        self._map_size = map_size
        # 计数(轮末抄进 RoundReport,S3)。
        self.untouched = 0
        self.passed = 0
        self.gone = 0
        self.fell_back = False
        # 临时目录第一次拉行时才建——同纪元早退的轮(生成器没被拉起)
        # 什么都不落盘(设计稿 §4.2)。
        self.tmp_dir: Path | None = None
        self._env = None                      # 新清单写环境(seal/close 后置 None)
        self._txn = None
        self._since_commit = 0
        # S2b 守卫与消失键状态(直接 __init__ 的 plan 全空 → 行为与
        # S2a 逐字节同;守卫只对经 open() 建的 plan 生效)。
        self._managed = False                 # 经 Plan.open 建的 plan
        self._meta: dict | None = None        # open 时留的 meta(守卫②用)
        self._probes: tuple[Callable, Callable] | None = None  # bind 注入
        self._sid: int | None = None          # bind 时算一次的源编号
        self._gone_fh = None                  # gone.bin 追加写句柄

    @classmethod
    def open(cls, root: Path, source: str, *, meta: dict | None = None,
             map_size: int = _list.LIST_MAP_SIZE) -> "Plan":
        """S3 的轮入口用:meta 里该源记的清单序号 N、目录打得开 → 旧清单
        基线;N 打不开试 N−1;都不行 → 空基线(#2358 任务书接口面)。
        prev_round_ts = 上一轮 round_at 的秒数(消失键冻结用,rec 没有
        就 None);顺手清掉本源上次被杀留下的临时目录。map_size 是测试
        缝(同 `__init__`)。经这里建的 plan 才带两道守卫与 bind 纪律
        (第一次拉行、基线是 list 时必须先 `bind`,否则抛
        RetentionError)。"""
        root = Path(root)
        if meta is None:
            meta = read_meta(root)
        rec = meta.get("sources", {}).get(source)
        rec = rec if isinstance(rec, dict) else {}
        seq = rec.get("list")
        old_list = None
        if isinstance(seq, int) and not isinstance(seq, bool):
            old_list = cls._probe_list(root, source, seq) \
                or cls._probe_list(root, source, seq - 1)
        ts = parse_ts(rec.get("round_at"))
        prev_round_ts = ts_number(ts) if ts is not None else None
        _list.clear_orphan_tmp(root, source)
        plan = cls(root, source, old_list=old_list,
                   prev_round_ts=prev_round_ts, map_size=map_size)
        plan._managed = True
        plan._meta = meta
        return plan

    @staticmethod
    def _probe_list(root: Path, source: str, seq: int) -> Path | None:
        """序号 seq 的清单目录打得开(只读环境能开、有首条可读)→ 路径,
        否则 None(序号越界 / 目录缺 / 库坏)。读事务随手 abort,环境
        是 `_list.open_list_read` 的共享句柄不关。"""
        if seq < 1:
            return None
        d = _list.list_dir(root, source, seq)
        try:
            txn = _list.open_list_read(d).begin()
            txn.cursor().first()
            txn.abort()
        except lmdb.Error:
            return None
        return d

    def bind(self, *, read_stats: Callable[[bytes], bytes | None],
             read_evidence: Callable[[bytes], bytes | None]) -> None:
        """S3 在建好 `_Writer` 后调(#2358 任务书接口面):注入两道守卫
        用的探针(轮内已有共享索引读环境,守卫不能自己开索引句柄);
        源编号在这里算一次。sources 字典里没有该源时 `source_id_for`
        会当场分配新号,与 `apply_round` 稍后同款再分配结果一致。"""
        # 顺序纪律(评审件 PR #2390 P2-1):_sid 先算好写进,_probes
        # 最后一行才写——sources 读坏 / 号段用尽在这里抛出时,plan 必须
        # 仍处「未绑定」态(_probes is None),scan 的未绑定检查才接得
        # 住;反过来写会把半绑定态漏进守卫的宽兜底,被吞成「改判空基
        # 线」。
        sid, _allocated = source_id_for(read_sources(self.root), self.source)
        self._sid = sid
        self._probes = (read_stats, read_evidence)

    # ── 扫描核心 ────────────────────────────────────────────────

    def scan(self, feed: Callable[[], Iterator[dict]],
             ) -> Iterator[tuple[str, list, bytes, bytes]]:
        """核心生成器,只在这里写分组 / 指纹 / 归并。逐组 yield
        (action, rows, digest, value):action = "pass"(只在喂入,或指纹
        变了)| "untouched"(指纹同,零索引 IO)| "gone"(只在旧清单);
        rows = 该组原始行 dict 列表(gone 时为空);digest = 32 字节摘要;
        value = 16 字节指纹 ‖ hash_prefix。pass / untouched 同时把
        (digest, value) 写进新清单;gone 不写。扫完把写环境 seal 好等
        调用方发布。经 `open()` 建的 plan、基线是 list 时,第一次拉行
        先过两道守卫(没有 bind 过 → RetentionError,不许静默跳过
        守卫)。"""
        if self._managed and self.old_list is not None:
            if self._probes is None:
                raise RetentionError(
                    f"hash-retention delta {self.source}: plan not bound")
            self._run_guards()
        old = self._open_old()
        try:
            yield from self._merge(feed, old)
        finally:
            if old is not None:
                old[0].abort()                # 只读事务,不走 commit

    def filter(self, feed: Callable[[], Iterator[dict]], *,
               stop_requested: Callable[[], bool]) -> Iterator[dict]:
        """钩子用(设计稿 §4.2 第 1 步):yield 放行行;untouched 不
        yield;gone 流式追加写 `gone.bin`(S2b)。每 10,000 组
        `heartbeat_stage("plan", n)`(在 scan 里发);每组头
        stop_requested() 为真 → raise SystemExit(1)(与 apply_round
        主循环的安全点同一个异常,#2344 口径)。"""
        try:
            for action, rows, _digest, value in self.scan(feed):
                # 安全点在放行筛之前:untouched / gone 组也过(每组头)。
                if stop_requested():
                    raise SystemExit(1)
                if action == "gone":          # 消失键流式落盘(S2b;
                    self._write_gone(value)   # 计数已在 scan 里加过)
                    continue
                if action != "pass":          # 只放 pass;untouched 不 yield
                    continue
                yield from rows
            self._close_gone_file()           # 正常扫完:落盘等 S3 回写读
        except BaseException:
            # 停止旗标 / 上游异常时主动收摊,不等 GC 触发生成器 close
            # (SystemExit 的回溯持着本帧,释放时机不确定;幂等)。
            self.close()
            raise

    def build_list(self, feed: Callable[[], Iterator[dict]], *,
                   stop_requested: Callable[[], bool]) -> int:
        """S6 的 build-list 用:空基线扫一遍只产清单,返回条数;发布与
        写 meta 由调用方做(任务书接口面)。收敛到 `scan` 的空基线路径
        (自带写环境初始化、顺序守卫与异常收摊),不另写循环。喂入失序
        触发回退时抛 `RetentionError`:半截清单已删,没有东西可发布
        (OCR-2376-1r2、评审件 M1)。"""
        n = 0
        try:
            for _ in self.scan(feed):             # old_list=None → 全 pass、写清单
                if stop_requested():
                    raise SystemExit(1)
                n += 1
            if self.fell_back:
                raise RetentionError(
                    f"hash-retention delta {self.source}: build-list feed out "
                    "of order; list discarded, nothing to publish")
            return n
        except BaseException:
            self.close()
            raise

    def close(self) -> None:
        """关写环境;没发布的临时目录删掉(设计稿 §3.2:半截清单不是
        任何版本的候选)。已发布的目录已被 rename 走,这里自然找不着。

        try/finally 纪律(评审件 PR #2390 P3-1):任何一步收尾抛出
        (盘满时 gone.bin 的 close 抛 OSError),后面的 abort / 关写
        环境 / 删目录也必须跑完,原始异常不被收尾异常顶替。"""
        try:
            self._close_gone_file()
        finally:
            if self._txn is not None:
                self._txn.abort()
                self._txn = None
            if self._env is not None:
                self._env.close()
                self._env = None
            if self.tmp_dir is not None:
                shutil.rmtree(self.tmp_dir, ignore_errors=True)
                self.tmp_dir = None

    # ── 归并与守卫 ──────────────────────────────────────────────

    def _merge(self, feed, old) -> Iterator[tuple[str, list, bytes, bytes]]:
        """两游标归并(设计稿 §4.2 第 2 步的四行表)+ 顺序守卫。"""
        n = 0
        prev_d: bytes | None = None
        # 违规前以 pass 放出过的摘要集合(只记 pass;untouched 组经
        # filter 不 yield 行、gone 组 yield 的是空行,都不用记)。失序
        # 回退重扫时 `_full_pass` 跳过这些摘要,否则违规前已交给下游的
        # 组会被再放一遍——同一证据进库两遍,违反哲学 3「宁少算,勿多
        # 算」与设计稿 §8.1「全量轮与今天逐字节相同」,verify 抓不到
        # (评审件 PR #2376 P1 第三条)。内存代价按对象布局推算约
        # 0.4–0.65 GB(450 万条),tracemalloc 实测 100 万个
        # os.urandom(32) 建 set ≈ 94 MiB、折合每条约 99 B,×4.53 ≈
        # 0.42 GiB,在推算区间内(未对 450 万条实测;主会话 2027-01-02
        # 裁:接受)。实际暴露面只在失序回退这条罕见路径上,3 GB
        # prlimit 内。
        emitted: set[bytes] = set()
        try:
            self._start_list()
            for rows, d, value in _GroupFeed(feed()).groups():
                # 顺序守卫:摘要倒退或同摘要第二次出现 → 改全程放行、
                # 不发布清单(一旦开始丢组就不能回头,宁可这一轮全量)。
                if prev_d is not None and d <= prev_d:
                    _log.error("hash-retention delta %s: feed order violated "
                               "at group %d; falling back to full pass",
                               self.source, n + 1)
                    self._abort_list()
                    self.fell_back = True
                    # passed 不清零:违规前已放行的组下游确实收到过,
                    # 回退轮 `_full_pass` 恰好跳过它们,全程计数 = 组数
                    # (接口面「passed(组数)」,评审件 P2-A)。
                    self.untouched = self.gone = 0
                    yield from self._full_pass(feed, start=n, skip=emitted)
                    return
                n += 1
                if n % HEARTBEAT_EVERY == 0:
                    _lmdb.heartbeat_stage("plan", n)
                # 旧清单游标先走:摘要比喂入小的都是消失键(gone)。
                while old is not None and old[1][0] and old[1][1] < d:
                    yield "gone", [], old[1][1], old[1][2]
                    self.gone += 1
                    self._advance_old(old)
                if old is None or not old[1][0] or old[1][1] > d:
                    action = "pass"           # 只在喂入(或旧清单耗尽)
                elif value[:FP_BYTES] == old[1][2][:FP_BYTES]:
                    action = "untouched"      # 未变:零索引 IO,清单照写
                else:
                    action = "pass"           # 内容变了
                if old is not None and old[1][0] and old[1][1] == d:
                    self._advance_old(old)    # 配对消费,旧游标前移
                if action == "pass":
                    self.passed += 1
                    emitted.add(d)
                else:
                    self.untouched += 1
                self._write(d, value)
                prev_d = d
                yield action, rows, d, value
            # 喂入耗尽:旧清单剩下的全是消失键。
            while old is not None and old[1][0]:
                yield "gone", [], old[1][1], old[1][2]
                self.gone += 1
                self._advance_old(old)
            self._finish_list()
        except BaseException:
            self._abort_list()
            raise

    def _full_pass(self, feed, *, start: int, skip: set[bytes],
                   ) -> Iterator[tuple[str, list, bytes, bytes]]:
        """顺序守卫触发后的全程放行:重新整段扫一遍喂入(工厂喂入就是
        为这一步——一次性生成器丢了组不能回头),不再守序、不写清单、
        不发布(任务书 T-D7)。`skip` = 违规前已以 pass 放出过的摘要集
        合,跳过防下游同一行收两遍(见 `_merge` 里 emitted 的注释)。"""
        n = start
        for rows, d, value in _GroupFeed(feed()).groups():
            if d in skip:
                continue
            n += 1
            if n % HEARTBEAT_EVERY == 0:
                _lmdb.heartbeat_stage("plan", n)
            self.passed += 1
            yield "pass", rows, d, value

    # ── 基线守卫(S2b,#2358 任务书) ─────────────────────────────

    def _run_guards(self) -> None:
        """两道守卫(第一次拉行、基线是 list 才跑到这里):① 抽样核
        「统计行在、证据指纹对」;② 核 meta["stats_count"] 对 .count。
        任一不过各打一条 ERROR、基线改判空(本轮全量自愈;序号 N 留在
        meta 给落位算 N+1)。① 挂了 ② 不必跑(索引对不上时 ② 的读数
        没意义)。读坏 / 探针抛错都算守卫不过——守卫的本分就是疑罪从
        无(宁少算:改全量慢一天,不错删)。"""
        read_stats, read_evidence = self._probes
        ok, why = self._guard_sample(read_stats, read_evidence)
        if not ok:
            self._guard_failed("sample", why)
            return
        ok, why = self._guard_count()
        if not ok:
            self._guard_failed("count", why)

    def _guard_failed(self, name: str, why: str) -> None:
        """守卫不过的统一出口:打一条 ERROR、基线改判空(两道守卫同款
        日志格式,抽出来免双改;评审件 PR #2390 P3-5)。"""
        _log.error("hash-retention delta %s: guard %s failed (%s); "
                   "falling back to empty baseline", self.source, name, why)
        self._fallback_to_empty()

    def _fallback_to_empty(self) -> None:
        self.baseline = "empty"
        self.old_list = None

    def _guard_sample(self, read_stats, read_evidence) -> tuple[bool, str]:
        """守卫①:从旧清单抽 GUARD_SAMPLE_N 条(≤ 上限全查),逐条核
        「清单值里的指纹 == 留档索引 sha256(证据行)的前 16 字节」。统计行缺 /
        证据行缺 / 指纹对不上 / 探针或清单抛错 → (False, 原因)。"""
        rng = random.Random()                 # 无种子:每轮抽样不同
        try:
            env = _list.open_list_read(self.old_list)
            txn = env.begin()
            try:
                cur = txn.cursor()
                n = txn.stat()["entries"]
                entries: list[tuple[bytes, bytes]] = []
                if n <= GUARD_SAMPLE_N:
                    ok = cur.first()
                    while ok:                 # 小清单全查
                        entries.append((cur.key(), cur.value()))
                        ok = cur.next()
                else:
                    for _ in range(GUARD_SAMPLE_N):
                        if not cur.set_range(rng.randbytes(32)):
                            cur.first()       # 随机键越过末尾 → 回到头
                        entries.append((cur.key(), cur.value()))
            finally:
                txn.abort()
            for _key, value in entries:
                skey = value[FP_BYTES:] + self._sid.to_bytes(2, "big")
                stats = read_stats(skey)
                if stats is None:
                    return False, f"stats row missing for {value[FP_BYTES:].hex()}"
                ev = read_evidence(skey)
                if ev is None:
                    return False, f"evidence row missing for {value[FP_BYTES:].hex()}"
                if hashlib.sha256(ev).digest()[:FP_BYTES] != value[:FP_BYTES]:
                    return False, f"fingerprint mismatch for {value[FP_BYTES:].hex()}"
            return True, ""
        except Exception as exc:              # noqa: BLE001 — 守卫疑罪从无
            return False, f"{type(exc).__name__}: {exc}"

    def _guard_count(self) -> tuple[bool, str]:
        """守卫②:meta 记的 stats_count == 索引旁证 .count 的整数
        (#2358 任务书;索引被整体换过时对不上)。任一缺席 / 读不出 →
        不过(旁证缺席是另一类故障,verify / 重建兑底,这里不猜)。"""
        n_meta = (self._meta.get("stats_count")
                  if isinstance(self._meta, dict) else None)
        if not isinstance(n_meta, int) or isinstance(n_meta, bool):
            return False, f"meta stats_count missing ({n_meta!r})"
        try:
            n_disk = int(_lmdb.count_path(index_base(self.root)).read_text())
        except (OSError, ValueError) as exc:
            return False, f".count unreadable: {exc}"
        if n_meta != n_disk:
            return False, f"meta stats_count={n_meta} .count={n_disk}"
        return True, ""

    # ── 消失键落盘(S2b) ─────────────────────────────────────

    def _write_gone(self, value: bytes) -> None:
        """消失键追加进 tmp_dir/gone.bin(#2358 任务书:前缀 + 上一轮
        秒数,定长头变长体流式写、不占内存;S3 回写用 iter_gone 读)。
        fell_back 的轮 _abort_list → close 删 tmp_dir,gone.bin 自然没有。"""
        if self._gone_fh is None:
            self._gone_fh = open(self.tmp_dir / GONE_FILE, "ab")
        self._gone_fh.write(_GONE_HEAD.pack(len(value[FP_BYTES:]))
                            + value[FP_BYTES:]
                            + _GONE_TS.pack(self.prev_round_ts or 0))

    def _close_gone_file(self) -> None:
        # 先取走句柄再 close(评审件 PR #2390 P3-1):close 抛 OSError
        # (盘满 flush)时句柄也已置 None,重入(幂等)安全。
        fh, self._gone_fh = self._gone_fh, None
        if fh is not None:
            fh.close()

    def iter_gone(self) -> Iterator[tuple[bytes, int]]:
        """逐条读 gone.bin(S3 的消失键回写用,#2358 任务书):
        (hash_prefix, prev_round_ts)。没有 gone.bin(空基线轮 /
        fell_back 轮 / 没拉过 filter)→ 空序列;记录截断 →
        RetentionError(半截记录说明盘上文件坏了,不猜)。"""
        if self.tmp_dir is None:
            return
        p = self.tmp_dir / GONE_FILE
        if not p.exists():
            return
        with open(p, "rb") as fh:
            while True:
                head = fh.read(_GONE_HEAD.size)
                if not head:
                    return
                if len(head) < _GONE_HEAD.size:
                    raise RetentionError(
                        f"hash-retention delta {self.source}: {GONE_FILE} "
                        "truncated at length prefix")
                (n,) = _GONE_HEAD.unpack(head)
                prefix = fh.read(n)
                ts_buf = fh.read(_GONE_TS.size)
                if len(prefix) < n or len(ts_buf) < _GONE_TS.size:
                    raise RetentionError(
                        f"hash-retention delta {self.source}: {GONE_FILE} "
                        f"truncated record (prefix {len(prefix)}/{n})")
                (ts,) = _GONE_TS.unpack(ts_buf)
                yield prefix, ts

    # ── 轮末回写与发布(S3,#2359) ────────────────────────

    def rewrite_gone(self, *, read_stats: Callable[[bytes], bytes | None],
                     put_stats: Callable[[bytes, bytes], None]) -> tuple[int, int]:
        """轮末三步之一(设计稿 §4.2 第 4 步):逐条读 gone.bin,把统计
        表里对应键的 last_listed 冻回上一轮 round_at、rounds 不动(R1
        重开 2027-01-03:带 plan 的轮 untouched / gone 组不经
        `_apply_group`,这里是消失键唯一的时间来源),经调用方给的写
        回调落进同一轮写事务。统计行缺失只打 WARNING 不拦轮(#2358
        「无证据 ≠ 清白」:消失键有记录没统计行 = 上游数据缺口,宁少
        算勿多算);ts == 0(gone.bin 里没上一轮时间,meta 没记过
        round_at)跳过不写——写 0 会把键伪造成纪元前。
        返回 (gone, missing);missing 只进日志、不进报告。"""
        gone = missing = 0
        sid = self._sid
        if sid is None:
            sid = source_id_for(read_sources(self.root), self.source)
        for prefix, ts in self.iter_gone():
            gone += 1
            skey = prefix + sid.to_bytes(2, "big")
            raw = read_stats(skey)
            if raw is None:
                missing += 1
                continue
            if ts == 0:
                continue
            sv = decode_stats(raw)
            put_stats(skey, encode_stats(sv._replace(last_listed_ts=ts)))
        if missing:
            _log.warning("hash-retention delta %s: %d gone key(s) had no "
                         "stats row", self.source, missing)
        return gone, missing

    def publish(self) -> int | None:
        """轮末三步之二(设计稿 §4.2 第 4 步):把扫完的临时清单改名
        落位成 `<源名>.lmdb.<seq>`,返回 seq;没东西可发布 → None
        (空基线轮没拉过 filter / fell_back 回退轮清单已删——这两种轮
        不发布,meta 不记 list)。序号:有旧清单 = 旧序号 + 1;空基线
        = 现存最大序号 + 1(没目录 = 1;守卫②注释:#2376 序号 N 留
        在 meta 给落位算 N+1)。目标已存在:被引用且打得开的才留
        (S4 读侧可能正在读);否则先删整目录再 rename——meta 不引用
        的(②窗残留的收敛,#2359 T-D8)与引用着但打不开的(OCR-2396-1:
        N 坏退 N−1 后 seq 回到 N,target 就是那份坏目录,只认引用不认
        打开会留在原地,os.rename 对非空目录抛 ENOTEMPTY,meta 仍指 N,
        每轮都撞同一堵墙)都删。引用着且打得开的非空目标让 rename 自己
        抛 OSError(§3.2 崩溃表:序号只在 rename 之后才进 meta,这条
        经 Plan.open 到不了,只对绕开 open 的直接构造兜底)。"""
        if self.fell_back or self.tmp_dir is None:
            return None
        if self.old_list is not None:
            seq = _list.seq_of(self.old_list) + 1
        else:
            top = _list.max_seq(self.root, self.source)
            seq = 1 if top is None else top + 1
        target = _list.list_dir(self.root, self.source, seq)
        if target.exists():
            rec = (self._meta or {}).get("sources", {}).get(self.source)
            referenced = isinstance(rec, dict) and rec.get("list") == seq
            if not referenced or self._probe_list(
                    self.root, self.source, seq) is None:
                shutil.rmtree(target)
        _list.publish(self.tmp_dir, target)
        self.tmp_dir = None
        return seq

    # ── 旧清单只读游标 ──────────────────────────────────────────

    def _open_old(self):
        """旧清单的只读句柄(`open_list_read` 是进程级同路径共享 env,
        收尾只 abort 读事务、不 close,强引用随 Plan 交 refcount 回收;
        OCR-2376-1r3:显式 close 会抽掉同进程其他持有者脚下的句柄)
        → (读事务, 状态盒);状态盒
        = [是否还有, 当前摘要, 当前值, 游标]。打不开(lmdb.Error)→
        RetentionError 让轮失败(设计稿 §4.2:清单中途读坏抛
        RetentionError,摘 list 的事在 S3);此时什么都没落盘。"""
        if self.old_list is None:
            return None
        try:
            env = _list.open_list_read(self.old_list)
            txn = env.begin()
            cur = txn.cursor()
            ok = cur.first()
            box = [ok, cur.key() if ok else None,
                   cur.value() if ok else None, cur]
            return txn, box
        except lmdb.Error as exc:
            raise RetentionError(
                f"hash-retention delta {self.source}: old list unreadable "
                f"{self.old_list}: {exc}") from None

    def _advance_old(self, old) -> None:
        try:
            _txn, box = old
            box[0] = box[3].next()
            if box[0]:
                box[1] = box[3].key()
                box[2] = box[3].value()
        except lmdb.Error as exc:
            raise RetentionError(
                f"hash-retention delta {self.source}: old list read failed "
                f"{self.old_list}: {exc}") from None

    # ── 新清单写环境(临时目录) ────────────────────────────────

    def _start_list(self) -> None:
        self.tmp_dir = _list.tmp_dir(self.root, self.source)
        self._env = _list.open_list_write(self.tmp_dir,
                                          map_size=self._map_size)
        self._txn = self._env.begin(write=True)
        self._since_commit = 0

    def _write(self, digest: bytes, value: bytes) -> None:
        self._txn.put(digest, value)
        self._since_commit += 1
        if self._since_commit >= BATCH_ROWS:
            self._txn.commit()
            self._txn = self._env.begin(write=True)
            self._since_commit = 0

    def _finish_list(self) -> None:
        """喂入扫完的收尾:末事务提交 + `sync` 压盘 + 关环境(写盘时机
        由 seal 统一掌握,`_list.seal` docstring);tmp_dir 留给调用方
        publish。"""
        self._txn.commit()
        self._txn = None
        _list.seal(self._env)
        self._env = None

    def _abort_list(self) -> None:
        """半截清单收摊(顺序守卫 / 异常路径用名)= `close()`,留一份实
        现免双改(评审件 P2:两函数体曾逐行相同)。"""
        self.close()
