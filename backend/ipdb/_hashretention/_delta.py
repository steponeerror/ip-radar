"""哈希留档两版清单比对差异(票 #2357,S2a;设计稿
docs/reports/2026-12-29-hash-retention-scale/design-hashret-delta-2027-01-02.md
§4.1、§4.2 第 2 步):把喂入的哈希行按「连续同一条标准写法」分组、逐组算
内容指纹,和旧清单两游标归并成四类——只在喂入(pass)/ 只在旧清单(gone)/
指纹同(untouched)/ 指纹异(pass)——pass 与 untouched 同时把 (摘要, 指纹
‖ 前缀) 写进新清单。空基线 = 全部放行;喂入摘要倒退或重复时这一轮改成
全程放行、不发布清单(顺序守卫,错误只打日志;`build_list` 在这条
路上抛 `RetentionError`——没有清单可发布,静默返回条数会让调用方
拿正数去发布空轮)。

本票只做扫描核心(`Plan.scan`)与钩子过滤层(`Plan.filter`);守卫、
`gone.bin`、基线判定在 S2b,接归档轮在 S3 / S5。本票合入后生产零行为
变化(没人调用它)。

依赖纪律:只依赖 `_list`、`_layout`、`_lmdb.heartbeat_stage`,**不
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
import shutil
from pathlib import Path
from typing import Callable, Iterator

import lmdb

from ipdb import _keys
from ipdb._hashretention import _list
from ipdb._hashretention._layout import (
    RetentionError,
    canonical_json,
    hash_prefix,
)
from ipdb._sources import _lmdb

_log = logging.getLogger(__name__)

# 过滤层心跳节奏(#1987:生产归档 >60 分钟零输出被静默线杀 ×3;#2357
# 任务书「一并要改」第 1 行:`_seed_heartbeat_sink` 前缀表因此加 "plan ")。
HEARTBEAT_EVERY = 10_000

BATCH_ROWS = _list.DEFAULT_BATCH          # 每 2000 组显式 commit 一次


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

    基线判定(meta 里有序号、目录打得开才给 `old_list`)在 S2b;本票
    `old_list` 给 None 就是空基线,给路径就是旧清单基线。"""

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
        self._old_env = None                  # 旧清单读环境(scan 收尾关)
        self._since_commit = 0

    # ── 扫描核心 ────────────────────────────────────────────────

    def scan(self, feed: Callable[[], Iterator[dict]],
             ) -> Iterator[tuple[str, list, bytes, bytes]]:
        """核心生成器,只在这里写分组 / 指纹 / 归并。逐组 yield
        (action, rows, digest, value):action = "pass"(只在喂入,或指纹
        变了)| "untouched"(指纹同,零索引 IO)| "gone"(只在旧清单);
        rows = 该组原始行 dict 列表(gone 时为空);digest = 32 字节摘要;
        value = 16 字节指纹 ‖ hash_prefix。pass / untouched 同时把
        (digest, value) 写进新清单;gone 不写。扫完把写环境 seal 好等
        调用方发布。"""
        old = self._open_old()
        try:
            yield from self._merge(feed, old)
        finally:
            if old is not None:
                old[0].abort()                # 只读事务,不走 commit
                self._old_env.close()         # 本 Plan 自己的读环境,显式关
                self._old_env = None          # (不靠 GC 回收时机)

    def filter(self, feed: Callable[[], Iterator[dict]], *,
               stop_requested: Callable[[], bool]) -> Iterator[dict]:
        """钩子用(设计稿 §4.2 第 1 步):yield 放行行;untouched 不
        yield;gone 交给 S2b 写 gone.bin(本票只计数)。每 10,000 组
        `heartbeat_stage("plan", n)`(在 scan 里发);每组头
        stop_requested() 为真 → raise SystemExit(1)(与 apply_round
        主循环的安全点同一个异常,#2344 口径)。"""
        try:
            for action, rows, _digest, _value in self.scan(feed):
                # 安全点在放行筛之前:untouched / gone 组也过(每组头)。
                if stop_requested():
                    raise SystemExit(1)
                if action != "pass":          # 只放 pass;untouched 不 yield
                    continue
                yield from rows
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
        任何版本的候选)。已发布的目录已被 rename 走,这里自然找不着。"""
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
                elif value[:16] == old[1][2][:16]:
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

    # ── 旧清单只读游标 ──────────────────────────────────────────

    def _open_old(self):
        """旧清单的只读环境与读事务(每个 Plan 一个只读环境,`scan`
        收尾显式关)→ (读事务, 状态盒);状态盒
        = [是否还有, 当前摘要, 当前值, 游标]。打不开(lmdb.Error)→
        RetentionError 让轮失败(设计稿 §4.2:清单中途读坏抛
        RetentionError,摘 list 的事在 S3);此时什么都没落盘。"""
        if self.old_list is None:
            return None
        try:
            env = _list.open_list_read(self.old_list)
            self._old_env = env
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
