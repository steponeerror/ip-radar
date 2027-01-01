# backend/ipdb/_scan.py
"""按键序扫描(#444,规格 docs/research/2026-11-24-blocklist-scan-export-spec.md §4.2)。

黑名单导出的输入侧:不再逐地址调 lookup()(几十个源 × 全键空间,每个地址
在每个源里都是一次随机读),而是把每个(源,族)的 LMDB 库按键序(=地址
数值序)顺游标走
一遍,heapq.merge 多路归并,同一起点凑组;一个单元的证据选法与查询接口
_lmdb.lookup 同构——#575 步 3 起新格式库(键 5/17B)同起点多条共存,每源
收全「单地址记录 + 全部覆盖网段记录」(窄在前,与 lookup 的逐前缀收全命中
同构);旧格式库(键 4/16B,引擎镜像长期持有)保持原契约(先单地址、无则
覆盖网段,每源至多一条)。喂给 #444 拆出的
_registry.fuse_items()。读集=启用源里全部非地理类的源(资产类 + 威胁类);
一条记录算不算证人由记录自己带不带 classification_type 决定,与查询
接口 ingest 同一判据——类属性没声明分类的源,记录里也可能带(如
infra_services 的 dns/ntp 良性断言)。于是 threat、classifications 两个
判定字段与查询接口相同;国家、城市、ASN 这些地理字段(地理类的源按
规格不读)扫描结果里是空值,导出器事后只给进榜 IP 经 lookup() 补。同构
的前提是库内记录都是对齐的 CIDR(写侧
rebuild_lmdb 保证);一旦出现不对齐的记录,覆盖探测退回与查询接口相同
的逐前缀长探测。

内存纪律(规格 §4.2 规则 6):任何时刻不在内存里攒记录——网段记录原文落
临时 sqlite,内存只留起点/终点两个整数数组(游标序=起点升序,直接 append)。

纪元一致性(规格 §4.2 规则 10):开句柄时经 read_ptr() 记下纪元,整个扫描
期间只读这个纪元目录;rebuild 侧提交新纪元不影响进行中的扫描。
"""
from __future__ import annotations

import bisect
import heapq
import itertools
import logging
import math
import os
import sqlite3
import tempfile
import time
from array import array
from dataclasses import dataclass
from pathlib import Path

import ipaddress
import lmdb

from ipdb._registry import LookupResult, fuse_items
# 扫描接段表(#2193 a3):开关开时取证阶段按「表纪元 == 钉住纪元」跳过
# 非成员源;红线 = 每一条跳过都等价于「问了也空」。开关关不设键,
# .get() 落空,执行路径与旧逐字一致。
from ipdb import _segtable
from ipdb._sources._lmdb import (
    PAYLOADS_NAME,
    key_start,
    # 下三个私有名是扫描侧借用(#500 卡 14 选项 C):_end_int/_payloads_db
    # 只读;_PAYLOAD_DB_CACHE 会被本文件 pop 掉同路径缓存项(见
    # _open_envs/close 处注释)。动存储内核的私有名字时要一起看(改名单/
    # 语义先看 docs/reviews/2026-11-25-architecture-review-round4.md 卡 9
    # 与本文件的借用点)。
    _PAYLOAD_DB_CACHE,
    _end_int,
    _payloads_db,
    encode_key,
    encode_key6,
    env_dir,
    read_disjoint_flag,
    read_ptr,
    read_row,
)

logger = logging.getLogger(__name__)

# 扫描让路步调(#2221 T32,设计稿 §7 第 4 条):每个源读完停这么久,
# 缺省 0 = 完全不变;机械盘建议 2(登记在 exporter compose 注释行与
# deploy/blocklist/README.md)。裁决 2027-01-01 16:50 R4:按「放页缓存
# + 步调」落,不做时段错峰。
ENV_PACE = "IP_RADAR_SCAN_PACE_S"

# 步调上限(OCR-2315-1 二审):有限巨值(如 1e10)能过「负数/非有限」两道
# 校验,time.sleep(1e10) 抛 OverflowError 把整场扫描炸掉——同一失败路径,
# 同一处置:宁不停也不瞎停。取 1 小时只排除必属配置错的值,并远离
# time.sleep 的溢出阈(约 9.2e9 秒);它保证不了总预算——总睡眠 =
# 步调 × (源, 族) 数,随源数变(毫秒当秒填 2000 仍会过:67 源约
# 37 小时,会被 systemd TimeoutStartSec=8h 杀)——总时长由运维按
# TimeoutStartSec ÷ (源, 族) 数自己算(三审 P2 订正,理由注释不得
# 声称上限挡得住这类错)。
PACE_MAX_S = 3600.0


def scan_pace_s() -> float:
    """读让路步调(秒)。未设 → 0;非数字、负数、非有限值或超过上限
    PACE_MAX_S → 0 并打 WARNING(宁不停也不瞎停;步调是让路优化,
    坏值不能把扫描搞挂)。"""
    raw = os.environ.get(ENV_PACE)
    if not raw:
        return 0.0
    try:
        v = float(raw)
    except ValueError:
        logger.warning("%s=%r 不是数字,按 0(不停)处理", ENV_PACE, raw)
        return 0.0
    if v < 0 or not math.isfinite(v) or v > PACE_MAX_S:
        # inf/1e999/nan 也拦(OCR-2315-1):inf 经 time.sleep 抛
        # OverflowError 把整场扫描炸掉;nan 比较恒假,静默不停且无 WARNING。
        # 有限巨值(1e10)同一条失败路径,超 PACE_MAX_S 一并按 0。
        logger.warning("%s=%r 为负、非有限值或超过上限 %g,按 0(不停)处理",
                       ENV_PACE, raw, PACE_MAX_S)
        return 0.0
    return v

# 临时 sqlite 表:网段记录原文的落盘 scratch。主键 (source, family,
# start_hex, end_hex)——任务书 §2.2 写「索引 (source, start)」,实现必须加
# family:v4/v6 两族同表,起点整数数值空间重叠(v4 的小整数撞 v6 小整数),
# 缺 family 会串族(#444 偏差,交付件 §2 记明)。start_hex 定宽十六进制文
# 本,字典序=数值序。#575 步 3:主键追加 end_hex——新格式库同起点异 end 的
# 两条 CIDR 各占一键,只按 start_hex 建主键时 INSERT OR REPLACE 会把同起点
# 第二条静默覆盖掉(证据灭失);(start, end) 在 (source, family) 内唯一
# (同起点同 end ⇒ 同键,LMDB 后写覆盖恒一条)。选 end_hex 而非 plen:
# _fetch_spilled 的调用方(find_covering_all 的下标)手里已有 ends[idx],
# 不必再从键尾字节换算。旧 spill 文件兼容:spill 是每次扫描的新 scratch
# (spill_dir=None 时 tempfile.mkdtemp 自建、close 时删文件;scan_equiv_check /
# keyset_snapshot / 导出器仓 scan_units.py 全走缺省),不跨运行复用,无旧
# 文件迁移面。
_SPILL_DDL = """
CREATE TABLE cidr (
    source    TEXT    NOT NULL,
    family    INTEGER NOT NULL,
    start_hex TEXT    NOT NULL,
    end_hex   TEXT    NOT NULL,
    raw       BLOB    NOT NULL,
    key       BLOB    NOT NULL,
    PRIMARY KEY (source, family, start_hex, end_hex)
)
"""
# key 列(#1866 PR-3):二进制行的可推导字段还原要拿库键算规范网段串
# (_canonical_net),网段记录的键随行一起落溢写表;溢写文件是每次扫描
# 新建的临时件(见文件头注),不跨运行复用,没有旧文件要迁移。

# 攒批落盘阈值(每 5000 条 INSERT commit 一次,不攒内存)。提为模块常量
# 仅为测试可调小(#575 步 3 验收:逼 spill 路径),行为语义不变。
_SPILL_COMMIT_EVERY = 5000


@dataclass
class ScannedUnit:
    """一个扫描单元:单地址=地址文本;网段=CIDR 文本。result 在单元地址
    (网段=网络地址)上经 fuse_items 算出,与查询接口同形状。"""

    ip: str
    is_v6: bool
    is_cidr: bool
    first_seen: str | None
    last_seen: str | None
    result: LookupResult


class _HiLoInts:
    """128 位整数的列式紧凑序列(#1517):并行 array('Q') 存高 64 位与低
    64 位,替代 Python list(list 每条 ≈96B:纯 int 对象 + 槽位;诊断实测
    3×100 万条 = +96MB,而 array('Q') 2×100 万条 = +22MB)。v6 族起止点
    128 位装不进单个 'Q',拆 hi/lo 两半。实现完整序列协议(__len__ /
    __getitem__ 重组原整数),bisect 模块对任意序列可用,find_covering_all
    的二分调用零改动;每次二分步 __getitem__ 重组一次,每次探测 O(log n)
    次(扫描期只有二分与按命中下标取,总重组次数可忽略)。"""

    __slots__ = ("_hi", "_lo")

    def __init__(self):
        self._hi = array("Q")
        self._lo = array("Q")

    def append(self, value: int) -> None:
        self._hi.append(value >> 64)
        self._lo.append(value & 0xFFFFFFFFFFFFFFFF)

    def __len__(self) -> int:
        return len(self._hi)

    def __getitem__(self, i):
        if i < 0:
            i += len(self._hi)
        return (self._hi[i] << 64) | self._lo[i]


class _PlenArray:
    """每记录前缀长的紧凑序列(#1517):array('B') 存值 + bytearray 位图
    存「该下标是 None」标记,替代 list[int | None](list 每条 ≈96B)。
    None 的下标在位图置 1、值槽留 0;__getitem__ 按位图原样吐 None,
    find_covering_all 的「rec_plens[i] in (plen, None)」判断语义逐字不变
    (前缀长 ≤128,B 足够)。"""

    __slots__ = ("_vals", "_none")

    def __init__(self):
        self._vals = array("B")
        self._none = bytearray()

    def append(self, value: int | None) -> None:
        if value is None:
            self._vals.append(0)
            self._none.append(1)
        else:
            self._vals.append(value)
            self._none.append(0)

    def __len__(self) -> int:
        return len(self._vals)

    def __getitem__(self, i):
        return None if self._none[i] else self._vals[i]


class _FamilyState:
    """一个(源,族)的扫描期状态:只读 env、钉死的纪元、起点/终点数组。

    starts/ends 是规格 §4.2 规则 6 唯一允许常驻内存的东西(整数数组,
    游标序=起点升序,append 即有序);网段原文在 sqlite,不驻内存。
    #1517 起整数数组 = 紧凑数组:v4 族(32 位)直接 array('Q');v6 族
    128 位用 _HiLoInts(hi/lo 两个 array('Q'));每条从 ≈96B(诊断 §1.5
    实测,三 list ×100 万条 = +96MB)降到 v4 ≈18B(8+8+1+1)与 v6
    ≈34B(16+16+1+1);五源实测省 ≈69B/条(峰值 59.4→32.7MB ÷ 389,143
    条网段记录)。bisect 兼容诊断已实测(array('Q') 直接可用;
    _HiLoInts 实现序列协议,bisect 对任意序列可用)。
    坏数据行为:v4 旧格式库若终点 ≥ 2^32,推出的前缀长为负,以前存进
    list 静默跳过(探测面只探 0..bits),现在 array('B').append 抛
    OverflowError;写侧 rebuild_lmdb 不会产出这种值,只在手搭库出现。"""

    __slots__ = ("env", "epoch", "disjoint", "bits", "starts", "ends",
                 "max_end", "plens", "plens_sorted", "anomalous",
                 "new_format", "rec_plens")

    def __init__(self, env, epoch: int, disjoint: bool, bits: int):
        self.env = env
        self.epoch = epoch
        self.disjoint = disjoint
        self.bits = bits
        # #1517:v4 用 array('Q')(bisect 直接可用),v6 用 hi/lo 平行
        # 数组(128 位装不进单个 'Q');两者都是完整序列,下面所有二分与
        # 按下标取的调用零改动。append 即有序的游标序契约不变。
        if bits == 32:
            self.starts = array("Q")
            self.ends = array("Q")
        else:
            self.starts = _HiLoInts()
            self.ends = _HiLoInts()
        # 与 starts/ends 平行的每记录前缀长(新格式=键尾字节;旧格式=值
        # size 推导,不对齐记录为 None)。find_covering_all 的逐前缀探测
        # 用它把「同起点组内每层探针只匹配自己的那条」钉住——数组只按起
        # 点二分,同起点多条共存(#575)时 bisect 落组首,不按记录自己的
        # plen 过滤会把组首重复算到每层探针上、自己的层反而找不到。
        self.rec_plens = _PlenArray()
        self.max_end = -1
        # 嵌套库才需要:库内出现过的前缀长集合(长到短探测用)。每条对齐
        # CIDR 记录自身的前缀长必在此集合内 ⇒「限库内前缀长」与查询路径的
        # 逐全前缀探测命中同一记录(记录之外的前缀长探测必 miss,跳过只省
        # 探测次数)。plens_sorted 存前缀长的相反数、升序(=前缀长降序),
        # 集合变化时才维护,免得每次探测都排一遍。
        self.plens: set[int] = set()
        self.plens_sorted: list[int] = []
        # 库里出现过不对齐(非 CIDR)的范围记录:find_covering_all 改回
        # 逐全前缀长探测(#444 评审 P2-1;旧格式 epoch 的面,见 _iter_family)。
        self.anomalous = False
        # 新格式库(键 5/17 字节 = 起点+plen 尾字节,#575 步 2 落地):
        # 键长即格式标签,epoch 内恒一格式,首条新格式键置位。
        self.new_format = False

    def find_covering_all(self, addr: int) -> list[int]:
        """返回覆盖 addr 的全部网段记录下标(探测序=窄在前),无则空表。
        与 _lmdb.lookup 两分支同构:不相交库取「起点≤addr 的最后一条」且
        终点≥addr(不相交 ⇒ 至多一条);嵌套库按前缀长从长到短收全
        「对齐起点在数组中且终点≥addr」的记录——#575 步 3 起新格式同起
        点多条共存,只返回第一条会把窄条之外的证据全丢(与查询面收全
        命中的契约同构,设计稿 §4.3)。旧格式库不同起点的嵌套链(如
        10/8 套 10.1/16)也会返回多条;旧格式分支的调用方只取 idxs[0]
        (= 最窄),与改前单返回值一致。
        嵌套库只探库内出现过的前缀长(前提:记录都是对齐的 CIDR);库里
        一旦出现不对齐的记录,改回与查询接口相同的逐全前缀长探测。"""
        if not self.starts or addr < self.starts[0] or addr > self.max_end:
            return []                       # 规格规则 6 快速排除
        if self.disjoint:
            i = bisect.bisect_right(self.starts, addr) - 1
            return [i] if i >= 0 and self.ends[i] >= addr else []
        mask_full = (1 << self.bits) - 1
        plens = (range(self.bits, -1, -1) if self.anomalous
                 else (-neg for neg in self.plens_sorted))
        out: list[int] = []
        for plen in plens:
            mask = mask_full >> plen        # 低 (bits-plen) 位为 1
            aligned = (addr | mask) ^ mask  # = addr & ~mask(对齐起点)
            lo = bisect.bisect_left(self.starts, aligned)
            hi = bisect.bisect_right(self.starts, aligned, lo)
            for i in range(lo, hi):
                # rec_plen 匹配自己的层;None(旧格式不对齐记录,无自己的
                # 前缀长)退回旧语义「起点相等即命中」。新格式库 rec_plen
                # 恒为键尾字节(不为 None),同起点组内每层恰好一条。
                if self.rec_plens[i] in (plen, None) \
                        and self.ends[i] >= addr:
                    out.append(i)
        return out


# 源类别的闭集(元数据唯一真相=源 class attr category,见 _registry):扫描
# 只读非地理类的源(规格 Q4)。往 _sources 里添新类别的源,这里先红
# (test_geo_sources_are_not_read),当场定它读不读——不许默认溜进扫描,
# 也不许默认漏出等价面。
_ALL_CATEGORIES = frozenset({"asset", "threat", "geo_asn"})
_GEO_CATEGORIES = frozenset({"geo_asn"})


def _is_threat_source(s) -> bool:
    """判威胁类源:声明了分类、category=="threat"、非 internal。只有威胁
    类源产生单元。判据只住在本函数——导出器仓 ip-radar-blocklist(独立于
    本仓)自 #444 起经 scripts/scan_units.py 直接消费本扫描器的单元,不再
    自己判源;其 extract_fields(按 classification detected∧malicious 取
    数值列)与 scripts/emit_tiers.py(按 verdict=='malicious' 切档)是消费
    面,不是同款判据。(旧注释指向的 scripts/universe_walk.py 已随旧导出器
    删除,#500 修锚。)"""
    return (getattr(s, "classification_type", None) is not None
            and getattr(s, "category", None) == "threat"
            and not getattr(s, "internal", False))


def _seen_bounds(evidence) -> tuple[list[str], list[str]]:
    """证据里的 (first_seen 列表, last_seen 列表)。只认字符串、文本序
    比较(导出器仓 scan_units.py 的 _UPSERT 与 emit_tiers.py 的
    TIER_ORDER_BY 同样按文本序比 first_seen/last_seen:时间格式不一,
    数值化会错序)。"""
    firsts: list[str] = []
    lasts: list[str] = []
    entries = evidence if isinstance(evidence, list) else [evidence]
    for e in entries:
        if not isinstance(e, dict):
            continue
        v = e.get("first_seen")
        if isinstance(v, str):
            firsts.append(v)
        v = e.get("last_seen")
        if isinstance(v, str):
            lasts.append(v)
    return firsts, lasts


class UnitScanner:
    """按键序扫描器。用法:``with open_unit_scanner(...) as sc:`` 然后迭代。

    读集=非地理类的全部源(威胁类+资产类都读;记录带不带
    classification_type 决定它是不是证人,同查询接口 ingest;带类型但
    裁决为空的记录仍产出扫描单元,进查询时在 ingest 拒收,不进指控组
    ——#515/#632);只有威胁类源的记录产生单元。sources=None →
    enabled_sources() 减私源名单;
    测试传显式实例列表。地理类的源传进来也跳过,记进 stats
    ["skipped_geo_sources"]。asof=None 缺省在打开时把墙钟钉一次、整个
    扫描期共用(#1519),钉的值记进 stats["asof"];显式传 asof 则按
    传入值。
    """

    def __init__(self, *, sources=None, asof=None, spill_dir=None,
                 probe_counter=None):
        # probe_counter:#2193 a3 的测试缝(缺省 None = 生产行为不变)。
        # 传 callable(name, fam) 时,_gather_items 对每个「未被段表跳过、
        # 真正进入问证」的源调一次;生产路径从不传。
        self._probe_counter = probe_counter
        if sources is None:
            from ipdb import _registry
            sources = [s for s in _registry.enabled_sources()
                       if s.name not in _registry.private_source_names()]
        self._sources = [s for s in sources
                         if getattr(s, "category", None)
                         not in _GEO_CATEGORIES]
        self._skipped_geo = [s.name for s in sources
                             if getattr(s, "category", None)
                             in _GEO_CATEGORIES]
        # #1519:asof=None 缺省不再透传 None(那样每个单元的衰减会在
        # _age_days 里各自取墙钟,同一次扫描内钟在走、跨进程两跑钟差几
        # 分钟就把恰好压在 round(p*100) 边界上的 conf 推过 68↔67);
        # 打开扫描器时把墙钟钉一次,整个扫描期共用同一钟锚,并记进
        # stats["asof"](证据可回算:拿这个值调 lookup/重放能重算同一
        # 份 conf)。fuse 契约「扫描侧钉同一时刻与查询接口比对」
        # (_registry.fuse docstring)由缺省面补齐;显式传 asof 面不变。
        self._asof = time.time() if asof is None else asof
        self._pace_s = scan_pace_s()   # 步调开扫钉一次,同 asof 精神
        self._pace_in = {4: 0.0, 6: 0.0}   # 各族已睡秒数(__iter__ 扣相位用)
        self._read = list(self._sources)     # 读集(非地理类),传入顺序
        self._threat = {s.name for s in self._read if _is_threat_source(s)}
        self._fam: dict[tuple[str, int], _FamilyState] = {}
        self.epochs: dict[str, tuple[int | None, int | None]] = {}
        self.stats: dict = {
            "asof": self._asof,     # 钟锚(#1519):显式传入或打开时钉的墙钟
            "records": {},          # 各源单地址记录数
            "cidr_records": {},     # 各源网段记录数
            "skipped_anomalies": 0, # 不恰为一个 CIDR 的网段范围
            "anomalous_records": 0,  # 不对齐(非 CIDR)的范围记录,嵌套库
            "skipped_geo_sources": list(self._skipped_geo),   # 传了没读的
            "units": {"v4_single": 0, "v4_cidr": 0,
                      "v6_single": 0, "v6_cidr": 0},
            "timings": {},
            # 步调秒数单独记,不进 timings:bench_scan.py 的相位分账 =
            # sum(timings),混入会把「扫描本身花了多久」算错(#2221 T32)
            "pace_sleep_s": 0.0,
        }
        self._closed = False
        self._iterated = False    # 只能迭代一遍(#444 评审 P3-7)
        self._own_spill = spill_dir is None
        self._spill_path = Path(spill_dir or tempfile.mkdtemp(
            prefix="ipradar-scan-spill-")) / "cidr.sqlite3"
        self._spill_path.parent.mkdir(parents=True, exist_ok=True)
        self._db = sqlite3.connect(str(self._spill_path))
        self._db.execute(_SPILL_DDL)
        self._db.commit()
        self._pending = 0           # 攒批计数:到批就 commit,不攒内存
        self._probe_txns: dict[tuple[str, int], object] = {}
        self._probe_paydb: dict[tuple[str, int], object] = {}
        self._fam_sources: dict[int, list] = {4: [], 6: []}
        try:
            self._open_envs()
            # #2193 a3:开关开时,开扫取一次视图整场持有(裁决 1:视图内部
            # mmap 旧文件删除后仍可读,无需钩子/周期对账);逐源比对表侧纪元
            # 与本扫描器 read_ptr 钉住的纪元,相等才进可跳集合(宁少算)。
            # 开关关:两本字典留空,_gather_items 的 .get() 落空即旧行为。
            # 在清理守卫 try 体内(OCR-2194-1:取视图逃逸异常也要走同一套
            # close() 收尾,不靠垃圾回收)。
            self._seg_views: "dict[int, object | None]" = {}
            self._seg_skippable: "dict[int, frozenset[str]]" = {}
            if _segtable.segtable_enabled():
                for fam in (4, 6):
                    view = _segtable.scan_view(f"v{fam}")
                    self._seg_views[fam] = view
                    if view is None:
                        self._seg_skippable[fam] = frozenset()
                        continue
                    pinned = {s.name: fs.epoch
                              for s, fs in self._fam_sources[fam]}
                    self._seg_skippable[fam] = frozenset(
                        name for name in view.names
                        if (ep := _segtable.view_epoch_of(view, name))
                        is not None
                        and str(pinned.get(name)) == ep)
        except BaseException:
            # 开到一半失败(例如纪元目录刚被清掉):已开的 env 和临时
            # sqlite 先收干净再抛,不靠垃圾回收(#444 评审 P3-6)
            self.close()
            raise

    # ── 句柄 ──────────────────────────────────────────────────

    def _open_envs(self) -> None:
        """每个(源,族)自开只读句柄(规格 §4.2 规则 1/2/10):readahead=True
        (顺序扫描吃预读;查询侧 open_env_read 关预读是对随机读的取舍,不适用);
        纪元经 read_ptr 钉死,整个扫描期读同一纪元目录。"""
        for s in self._read:
            fams = ((s._lmdb_base, 4, 32), (s._lmdb6_base, 6, 128))
            e4 = e6 = None
            for base, fam, bits in fams:
                epoch = read_ptr(base)
                if fam == 4:
                    e4 = epoch
                else:
                    e6 = epoch
                if epoch is None:
                    continue        # 规格规则 1:没有纪元就跳过这一族
                disjoint = read_disjoint_flag(base, epoch)
                target = env_dir(base, epoch)
                env = lmdb.open(str(target), readonly=True, lock=False,
                                subdir=True, readahead=True, max_dbs=2)
                # _PAYLOAD_DB_CACHE 按路径缓存,查询侧可能已为同一路径缓存了
                # 它自己 env 的句柄;本类句柄是另一个 env 对象,串了句柄会把
                # 字典引用解到错误 dbi 上 → 先 pop 强制按本 env 重开(#444,
                # close 时同样 pop,防把已关 env 的句柄留给查询侧)。
                _PAYLOAD_DB_CACHE.pop(env.path(), None)
                self._fam[(s.name, fam)] = _FamilyState(env, epoch,
                                                        disjoint, bits)
                self._fam_sources[fam].append(
                    (s, self._fam[(s.name, fam)]))
            self.epochs[s.name] = (e4, e6)

    # ── 迭代 ──────────────────────────────────────────────────

    def __iter__(self):
        """v4 一套、v6 一套,各走两遍(规格 §4.2 规则 7):先单地址遍
        (归并全部声明分类的源,威胁单地址凑单元),后网段遍(威胁源网段
        记录按 (起点,终点) 凑组)。"""
        if self._iterated:
            raise RuntimeError(
                "UnitScanner 只能迭代一遍:第二遍会把网段记录重复追加进"
                "数组、stats 重复累加;请重新 open_unit_scanner")
        self._iterated = True
        for fam in (4, 6):
            t0 = time.perf_counter()
            try:
                yield from self._phase_single(fam)
            finally:
                # 调用方中途 break(--limit 抽样)也要把本相位已花的秒数记下;
                # 步调 sleep 落在本相位窗口内,按族扣掉(一审 P1:timings
                # 口径 = 扫描本身,bench_scan.py 分账 = sum(timings))
                self.stats["timings"][f"phase_single_v{fam}_s"] = round(
                    max(time.perf_counter() - t0 - self._pace_in[fam], 0.0),
                    3)
            self._db.commit()       # 网段遍要 SELECT,先落盘
            t0 = time.perf_counter()
            try:
                yield from self._phase_cidr(fam)
            finally:
                self.stats["timings"][f"phase_cidr_v{fam}_s"] = round(
                    time.perf_counter() - t0, 3)
                for key, txn in list(self._probe_txns.items()):
                    if key[1] == fam:
                        txn.abort()
                        del self._probe_txns[key]
                        self._probe_paydb.pop(key, None)   # 句柄绑在那个事务上
                # 这一族两个相位都结束了:关掉族内全部 env 并对 data.mdb
                # 做 DONTNEED,扫描不再占页缓存(#2221 T32)。顺序先于本调用:
                # 探测事务已中止(env 还挂着事务时页逐不掉)。
                self._release_family(fam)

    def _probe_txn(self, name: str, fam: int):
        """(源,族)的常驻读事务:覆盖网段探测与网段遍的单地址探针共用。
        归并生成器自己的事务随游标耗尽而关,不能拿来做探测(生成器耗尽后
        事务已关);探测器事务存活整个族相位。"""
        key = (name, fam)
        txn = self._probe_txns.get(key)
        if txn is None:
            st = self._fam[key]
            txn = st.env.begin()
            self._probe_txns[key] = txn
            # 字典句柄绑本事务(带 txn 打开的 dbi 只在本事务有效,不进
            # 全局缓存);探测事务活整个族相位,按(源,族)存一次,省掉
            # 逐条解引用各做一次 open_db
            self._probe_paydb[key] = _payloads_db(st.env, txn)
        return txn

    def _phase_single(self, fam: int):
        gens = []
        for s in self._read:
            st = self._fam.get((s.name, fam))
            if st is None:
                continue
            gens.append(self._iter_family(s, fam, st))
        if not gens:
            return
        merged = heapq.merge(*gens, key=lambda t: t[0])
        for start, grp in itertools.groupby(merged, key=lambda t: t[0]):
            items4 = list(grp)
            singles = [t for t in items4 if t[1] == t[0]]
            # 规格规则 5:一组里没有威胁类源的单地址记录就不产生单元
            if not any(t[2].name in self._threat for t in singles):
                continue
            ip_text = self._addr_text(start, fam)
            evidence_items, ev_by_raw = self._gather_items(
                start, fam, singles, None)
            firsts: list[str] = []
            lasts: list[str] = []
            for _, _, src, raw in singles:
                if src.name not in self._threat:
                    continue        # 规格规则 8:时间只从威胁类源取
                ev = ev_by_raw[(src.name, raw)]     # _gather_items 已解码过
                f, l = _seen_bounds(ev)
                firsts += f
                lasts += l
            result = fuse_items(ip_text, evidence_items, asof=self._asof)
            self.stats["units"][f"v{fam}_single"] += 1
            yield ScannedUnit(
                ip=ip_text, is_v6=(fam == 6), is_cidr=False,
                first_seen=min(firsts) if firsts else None,
                last_seen=max(lasts) if lasts else None,
                result=result)

    def _phase_cidr(self, fam: int):
        gens = []
        for s in self._read:
            if s.name not in self._threat:
                continue            # 网段单元只由威胁类源凑组(规格规则 7)
            st = self._fam.get((s.name, fam))
            if st is None or not st.starts:
                continue
            gens.append(self._iter_spilled(s, fam, st))
        if not gens:
            return
        merged = heapq.merge(*gens, key=lambda t: (t[0], t[1]))
        for (start, end), grp in itertools.groupby(
                merged, key=lambda t: (t[0], t[1])):
            items4 = list(grp)
            lo = ipaddress.IPv4Address(start) if fam == 4 \
                else ipaddress.IPv6Address(start)
            hi = ipaddress.IPv4Address(end) if fam == 4 \
                else ipaddress.IPv6Address(end)
            nets = list(ipaddress.summarize_address_range(lo, hi))
            if len(nets) != 1:
                # 规则只在本文件;导出器仓 scripts/scan_units.py 只把扫描器
                # 的 skipped_anomalies 抄进 stats/日志(证据不丢——库里
                # 记录还在,只是不产单元)
                self.stats["skipped_anomalies"] += 1
                continue
            cidr_text = str(nets[0])
            evidence_items, ev_by_raw = self._gather_items(
                start, fam, None, items4)
            firsts: list[str] = []
            lasts: list[str] = []
            for _, _, src, raw in items4:
                ev = ev_by_raw[(src.name, raw)]   # _gather_items 已解码过
                f, l = _seen_bounds(ev)
                firsts += f
                lasts += l
            # 判定在网络地址上算(规格规则 4:网段单元用网络地址去算),
            # 与 lookup(网络地址) 同形;单元 ip 字段仍是 CIDR 文本
            result = fuse_items(str(nets[0].network_address),
                                evidence_items, asof=self._asof)
            self.stats["units"][f"v{fam}_cidr"] += 1
            yield ScannedUnit(
                ip=cidr_text, is_v6=(fam == 6), is_cidr=True,
                first_seen=min(firsts) if firsts else None,
                last_seen=max(lasts) if lasts else None,
                result=result)

    # ── 取数件 ────────────────────────────────────────────────

    def _iter_family(self, src, fam: int, st: _FamilyState):
        """(源,族)库的键序惰性游标:单地址记录原样吐出;网段记录落
        sqlite + 记进数组(规格规则 5/6)。跳过 payloads 命名库描述符键
        (LMDB 把 sub-db 注册项落在主库键空间,非数据记录)。"""
        txn = st.env.begin()
        done = False
        try:
            cur = txn.cursor()
            n_single = 0
            n_cidr = 0
            ok = cur.first()
            while ok:
                if cur.key() == PAYLOADS_NAME:
                    ok = cur.next()
                    continue
                key = cur.key()
                start = int.from_bytes(key_start(key), "big")   # #575:新格式键去尾部 plen 字节,旧格式原样
                raw = cur.value()
                end = _end_int(raw)
                if len(key) in (5, 17):
                    # #575 步 3:新格式键尾字节即前缀长度,探测集合直接收
                    # (键长即格式标签,epoch 内恒一格式;写侧 rebuild_lmdb
                    # 归一成对齐 CIDR,anomalous 防御是旧格式 epoch 的面)。
                    st.new_format = True
                    rec_plen = key[-1]
                    if not st.disjoint and key[-1] not in st.plens:
                        st.plens.add(key[-1])
                        bisect.insort(st.plens_sorted, -key[-1])
                elif not st.disjoint:
                    # 旧格式(4/16B 键):对齐 CIDR 记录自身的前缀长从值的
                    # size 推(单地址 =/32,size=1 → (0).bit_length()=0 →
                    # plen=bits)。查询路径的 /32 记录是靠 plen=bits 探测
                    # 命中的,漏了它覆盖探测就假漏。记录不对齐(长度不是
                    # 2 的幂,或起点没按长度对齐;写侧 rebuild_lmdb 归一成
                    # 对齐 CIDR,只有旧纪元或手搭库才会有)→ 标 anomalous
                    # 并计数,这个库的 find_covering_all 改回与查询接口
                    # 相同的逐全前缀长探测(#444 评审 P2-1)。
                    size = end - start + 1
                    if size <= 0 or (size & (size - 1)) \
                            or (start & (size - 1)):
                        st.anomalous = True
                        self.stats["anomalous_records"] += 1
                        rec_plen = None
                    else:
                        rec_plen = st.bits - (size - 1).bit_length()
                        if rec_plen not in st.plens:
                            st.plens.add(rec_plen)
                            bisect.insort(st.plens_sorted, -rec_plen)
                else:
                    rec_plen = None
                if start == end:
                    n_single += 1
                    yield start, end, src, raw
                else:
                    n_cidr += 1
                    self._spill_cidr(src.name, fam, start, end, raw,
                                     key)
                    st.starts.append(start)
                    st.ends.append(end)
                    st.rec_plens.append(rec_plen)
                    if end > st.max_end:
                        st.max_end = end
                ok = cur.next()
            self.stats["records"][src.name] = \
                self.stats["records"].get(src.name, 0) + n_single
            self.stats["cidr_records"][src.name] = \
                self.stats["cidr_records"].get(src.name, 0) + n_cidr
            done = True
        finally:
            txn.abort()
            # 步调只在正常读完时停;消费者提前 break(GeneratorExit)不停
            # (#2221 T32 §4 口径 2)
            if done:
                self._pace(fam)

    def _pace(self, fam: int) -> None:
        """让路步调:正常读完一个(源,族)后停 self._pace_s 秒。秒数累进
        stats["pace_sleep_s"] 并按族记进 self._pace_in——本生成器跑在
        _phase_single 里,秒数会落进 phase_single_v{fam}_s 的计时窗口,
        __iter__ 的 finally 要把它从相位值里扣掉(一审 P1)。"""
        if self._pace_s > 0:
            time.sleep(self._pace_s)
            self.stats["pace_sleep_s"] += self._pace_s
            self._pace_in[fam] += self._pace_s

    def _release_family(self, fam: int | None = None) -> None:
        """放掉一个地址族(或 fam=None 时剩下全部)的 LMDB 环境并对
        data.mdb 做 posix_fadvise(DONTNEED)(#2221 T32,设计稿 §7 第 4
        条)。粒度按地址族而不是每源(裁决 2027-01-01 16:50 R1):解码在
        CIDR 相位还要对同族每源取记录,环境必须活到族相位结束。顺序固定:
        pop 载荷缓存 → 关 env → fadvise——有 MAP_SHARED 映射挂着时页逐不掉
        (scripts/proto_merged.py / proto_flatarray.py 两处同教训);py-lmdb
        同进程同路径禁双开,先关再 fadvise 同时满足 close 的重开契约。
        fadvise 丢的是整机页缓存里这份文件的干净页,API 进程正在用的也一起
        丢——设计稿接受的代价,读数归 T33。self.epochs 不动(只读记录)。"""
        keys = [k for k in self._fam if fam is None or k[1] == fam]
        for key in keys:
            st = self._fam.pop(key)
            _PAYLOAD_DB_CACHE.pop(st.env.path(), None)
            epoch_dir = Path(st.env.path())
            st.env.close()
            _segtable._fadvise_dontneed(epoch_dir)
        if fam is None:
            self._fam_sources[4].clear()
            self._fam_sources[6].clear()
        else:
            self._fam_sources[fam].clear()

    def _iter_spilled(self, src, fam: int, st: _FamilyState):
        """网段遍:从 sqlite 按起点序取回该(源,族)的网段记录。
        start_hex 定宽十六进制,ORDER BY 字典序=数值序。"""
        cur = self._db.execute(
            "SELECT start_hex, end_hex, raw FROM cidr "
            "WHERE source=? AND family=? ORDER BY start_hex, end_hex",
            (src.name, fam))
        for start_hex, end_hex, raw in cur:
            yield int(start_hex, 16), int(end_hex, 16), src, raw

    def _gather_items(self, start: int, fam: int, singles, cidr_group):
        """一个单元地址上的证据齐备(规格规则 4,与查询接口同构)。
        #575 步 3 起按键格式分:
        - 新格式库(键 5/17B):同起点多条共存,每源可出多条——单地址记录
          (组内命中;组外按精确键 起点+plen=bits 点查,/32|/128 单地址
          不进 starts/ends 数组)+ 全部覆盖网段记录(find_covering_all,
          窄在前),与查询面 lookup 的嵌套分支「逐前缀收全命中」同构;
          fuse_items 的同源多观测不复合规则兜住置信度(_merge.py:300-310)。
        - 旧格式库(键 4/16B,引擎镜像长期持有):原契约逐字保持——每个
          读进来的源至多一条:先该地址的单地址记录,再组内网段记录,
          再网络地址键点查(#444 评审 P1-1),最后覆盖网段记录。
        singles=单地址遍的组内记录(该地址自身);cidr_group=网段遍的组
        (该网段记录本身,即本源对此网络地址的覆盖记录;新格式下它也在
        find_covering_all 的结果里,不重复收)。items 顺序=sources 传入
        顺序(测试钉);无记录的源不出现在 items 里。"""
        items = []
        ev_by_raw: dict = {}
        by_src_single = {t[2].name: t for t in singles or []}
        by_src_cidr = {t[2].name: t for t in cidr_group or []}
        encode = encode_key6 if fam == 6 else encode_key
        bits = 128 if fam == 6 else 32
        # #2193 a3:段表成员裁「该不该问」(红线 = 问了也空):不在成员集
        # 且组内没有本源记录的源,点查与覆盖探测必为空,直接跳过。members()
        # 抛错按族降级:本族退回全问,换下次扫描器才可能恢复。
        seg_names = self._seg_skippable.get(fam)
        seg_members: "frozenset[str] | None" = None
        if seg_names:
            try:
                seg_members = frozenset(
                    self._seg_views[fam].members(start))
            except (ValueError, KeyError, TypeError, IndexError) as e:
                _segtable.scan_degrade(f"v{fam}", e)
                self._seg_views[fam] = None
                self._seg_skippable[fam] = frozenset()
                seg_names = None
        for s, st in self._fam_sources[fam]:
            if (seg_names is not None
                    and s.name in seg_names
                    and s.name not in by_src_single
                    and s.name not in by_src_cidr
                    and (seg_members is not None
                         and s.name not in seg_members)):
                continue
            if self._probe_counter is not None:
                self._probe_counter(s.name, fam)
            # rows = [(行值原文, 库键)](#1866 PR-3:键随行走,可推导字段
            # 还原要拿键算规范网段串;单地址记录的键按键宽现算)
            rows: "list[tuple[bytes, bytes]]" = []
            if st.new_format:
                hit = by_src_single.get(s.name)
                if hit is not None:
                    rows.append((hit[3], encode(start, bits)))
                else:
                    # 单地址记录点查(精确键 = 起点 + plen=bits 尾字节;
                    # 与 lookup 的 plen=bits 探测层同款,查不到交覆盖探测)
                    key = encode(start, bits)
                    raw = self._probe_txn(s.name, fam).get(key)
                    if raw is not None and start <= _end_int(raw):
                        rows.append((raw, key))
                for idx in st.find_covering_all(start):
                    row = self._fetch_spilled(s.name, fam,
                                              st.starts[idx], st.ends[idx])
                    if row is not None:
                        rows.append(row)
            else:
                # 旧格式原契约(每源至多一条);键 = 旧格式整键(4/16B)
                hit = by_src_single.get(s.name)
                if hit is not None:
                    rows.append((hit[3], encode(start)))
                elif cidr_group is not None and s.name in by_src_cidr:
                    # 网段遍:组内源的组记录就是网络地址键上的那条记录(同源
                    # 同键只有一条)= 查询接口「键相等」那一步取到的东西
                    rows.append((by_src_cidr[s.name][3], encode(start)))
                elif cidr_group is not None:
                    # 网段遍(#444 评审 P1-1):网络地址键上,组外的源(资产
                    # 类源一律不在组里;在这个网络地址上只有单地址记录的
                    # 威胁源也不在)也可能有自己的记录——查询接口靠
                    # 「键相等」取到,这里做同样的点查,查不到才探覆盖网段
                    key = encode(start)
                    raw = self._probe_txn(s.name, fam).get(key)
                    if raw is not None:
                        rows.append((raw, key))
                if not rows:
                    idxs = st.find_covering_all(start)
                    if idxs:
                        row = self._fetch_spilled(s.name, fam,
                                                  st.starts[idxs[0]],
                                                  st.ends[idxs[0]])
                        if row is not None:
                            rows.append(row)
            for raw, key in rows:
                ev = self._decode(s, fam, raw, key)
                items.append((s, ev))
                ev_by_raw[(s.name, raw)] = ev
        return items, ev_by_raw

    def _spill_cidr(self, name: str, fam: int, start: int, end: int,
                    raw: bytes, key: bytes) -> None:
        width = 32 if fam == 6 else 8
        self._db.execute(
            "INSERT OR REPLACE INTO cidr VALUES (?,?,?,?,?,?)",
            (name, fam, format(start, f"0{width}x"),
             format(end, f"0{width}x"), raw, key))
        self._pending += 1
        if self._pending >= _SPILL_COMMIT_EVERY:
            self._db.commit()
            self._pending = 0

    def _fetch_spilled(self, name: str, fam: int, start: int,
                       end: int) -> "tuple[bytes, bytes] | None":
        """按 (start, end) 等值取回网段记录原文与库键(#1866 PR-3:键是
        可推导字段还原算规范串的输入)。#575 步 3:主键含 end_hex,
        同起点异 end 的两条各取各的(旧主键只按 start_hex,会把同起点第
        二条静默吞掉)。"""
        width = 32 if fam == 6 else 8
        row = self._db.execute(
            "SELECT raw, key FROM cidr WHERE source=? AND family=? "
            "AND start_hex=? AND end_hex=?",
            (name, fam, format(start, f"0{width}x"),
             format(end, f"0{width}x"))).fetchone()
        return (row[0], row[1]) if row is not None else None

    def _decode(self, src, fam: int, raw: bytes, key: bytes):
        """值解码(#1866 PR-3 起经 read_row:二进制行解码 + 引用解引用 +
        可推导字段还原;JSON 行原样),事务用探测器事务(存活整个族相位,
        生成器事务已随游标关闭)。key = 库键(规范串还原的输入;单地址
        记录按键宽现算,网段记录随行落溢写表)。ev 是 int = payloads
        字典引用,read_row 内部先解引用(decode_value 契约:int 不得直接
        当证据)。"""
        st = self._fam[(src.name, fam)]
        txn = self._probe_txn(src.name, fam)
        _, ev = read_row(txn, key, raw,
                         derivable=getattr(src, "derivable_fields", ()),
                         pay_db=self._probe_paydb[(src.name, fam)])
        return ev

    @staticmethod
    def _addr_text(start: int, fam: int) -> str:
        if fam == 4:
            return str(ipaddress.IPv4Address(start))
        return str(ipaddress.IPv6Address(start))

    # ── 收尾 ──────────────────────────────────────────────────

    def close(self) -> None:
        """关全部句柄、删临时 sqlite(规格规则 9)。关完同进程 load_db()
        才能重开这些库(py-lmdb 同进程同路径禁双开);探测事务先于 env 关。"""
        if self._closed:
            return
        self._closed = True
        for txn in self._probe_txns.values():
            try:
                txn.abort()
            except Exception:       # 读事务 abort 失败不吞 close 的其余清理
                logger.warning("scan probe txn abort failed", exc_info=True)
        self._probe_txns.clear()
        self._probe_paydb.clear()
        # 提前中止的扫描也放页缓存:与正常扫完同一例程(#2221 T32 §4)
        self._release_family()
        try:
            self._db.commit()
            self._db.close()
        finally:
            try:
                self._spill_path.unlink()
            except FileNotFoundError:
                pass
            if self._own_spill:
                try:
                    self._spill_path.parent.rmdir()
                except OSError:
                    pass

    def __enter__(self) -> "UnitScanner":
        return self

    def __exit__(self, *exc) -> None:
        self.close()


def open_unit_scanner(*, sources=None, asof=None,
                      spill_dir=None,
                      probe_counter=None) -> UnitScanner:
    """打开按键序扫描器(#444,规格 §4.2)。参数见 UnitScanner.__init__
    (asof=None 缺省自钉墙钟一次,#1519;probe_counter 是 #2193 的测试缝)。"""
    return UnitScanner(sources=sources, asof=asof, spill_dir=spill_dir,
                       probe_counter=probe_counter)
