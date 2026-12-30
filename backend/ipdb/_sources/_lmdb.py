"""LMDB storage helpers: streaming rebuild + cursor lookup (epoch/ptr swap).

Layout (base e.g. ``ipinfo_lite.csv.lmdb`` — build names by STRING concat,
never Path.with_suffix: it would eat the ``.lmdb`` segment):

    <base>.<epoch>/            LMDB env dir (data.mdb + lock.mdb)
    <base>.<epoch>.new.<pid>/  build staging dir
    <base>.ptr                 one line: current epoch integer
    <base>.count / <base>.cov  sidecars (unchanged commit-order contract);
                               .count = env 实际键数(DQ-2,commit 时从主库
                               entries 回写,非流式行数——重复行/同起点 CIDR
                               碰撞下行数 > 键数,旧行为 UI record_count 虚高)
    <base>.disjoint        epoch-bound disjoint flag (<epoch> <0|1>)
    <base>.rev             harvest 版本戳 = HARVEST_REV(ADR 0009,C2;
                           rebuild 必写,needs_convert 代码代腿比较对象)
    <base>.plens           epoch-bound 一行:首 token 纪元 + 空格分隔升序
                           前缀长(尾换行;#575 步 3,#617 评审必改 2 加戳):
                           新格式嵌套库查询只探这些层(纯加速件,缺失/坏/
                           纪元失配 → 全范围探测,不承担正确性)

key = start_ip 4/16-byte big-endian + 1 trailing prefix-length byte
(#575 step 2: v4 total 5B, v6 total 17B) — same-start CIDRs of different
lengths each occupy their own key, no record is lost to a collision any
more. Old epochs carry start-only 4/16B keys; key length is the format
tag (epoch immutable), readers take both forms (#575 step 1, key_start).
Same-key duplicate rows (same start AND same length) still collapse
last-write-wins — behavior surface unchanged for non-colliding writes.
value = JSON [end_ip_int, ref_id] — evidence payloads are interned into a
"payloads" sub-db (write side drops its "pidx" reverse index before
commit); old epochs carry inline evidence, readers take both forms.
v6 sidecar env (rebuild_lmdb(ip_version=6)): start = 16-byte big-endian;
ends >2⁶⁴−1 are stored as JSON strings (orjson int ceiling), and
lookup() requires the explicit ip_version=6 argument.

Invariant (#575 step 2, supersedes the pre-#575 "zero same-start
collisions" red line / grill Q5 tripwire, both retired): same-start
different-length CIDRs coexist as sibling keys (plen tail byte orders
them wide→narrow within the group); queries return all hits as a list,
narrowest first (see lookup docstring for the representative-record
contract). scripts/audit_same_start.py is now an informational census,
not a gate.
"""
import functools
import hashlib
import ipaddress
import logging
import os
import shutil
import stat
import struct
import threading
import time
import weakref
from pathlib import Path
from typing import Any, Callable, Iterator, Protocol

import lmdb
import orjson

DEFAULT_MAP_SIZE = 512 * 1024 * 1024   # first-build default; grown on demand
BYTES_PER_RECORD_EST = 512             # initial estimate from .count sidecar
BATCH_SIZE = 100_000

# ── 低内存预警中止(宁停勿死)── flush 边界主动放弃:旧 epoch/ptr 原样、
# staging 清除、任务失败走既有退避(阀门只挡任务启动不挡在跑的;哲学 9)。
# 0.15 是 2026-10-11 宿主 OOM 十杀危机日按危机血压标定上线(6acf881f);
# 但那场危机真根因 stopforumspam 按记录评分堆膨胀 ~6.7GB-vm 当日已由
# b9d25bc8 修复,常规大源 rebuild 峰值仅数百 MB(964MB+3G swap 装得下)。
# 而 demo 机常驻基线(x-ui/dockerd/引擎)avail 长期 6-12% < 0.15 → 10-11 起
# ≥10万行源全被首个 flush 检查点拦停,纪元冻结(geolite 停 10-06 / rir 停
# 10-10,2026-10-14 生产取证)。
# 标定 0.08(≈77MB 绝对地板 + 3G swap 余量,2026-10-14 用户裁决):恢复
# "磨 swap 但能活"的合法路径,仍拦真 OOM 边缘;盯守一晚 dmesg/OOM,
# 若宿主 OOM 杀容器复发,立即回滚本值。
REBUILD_ABORT_RATIO = 0.08

# ── 时间换空间:检查点预算内等待(2026-10-17 用户裁定)──
# 「构建时间留足,按道理怎样都可以构建成功」:检查点内存低不再弃进度,
# 先等内存窗口;等穿预算才走既有干净中止。生产实证 2026-10-17:964MB
# demo 机 firehol avail 196-249MB 起跑仍在首个 10 万行检查点被拦停、纪元
# 冻结——中止救不了内存,只会反复丢进度;PR #117 子进程车道已把父进程
# RSS 与重建解耦,等待不再连坐全容器。
_STALL_POLL_S = 30.0               # 轮询间隔:每次复查仅一次 psutil,勿忙等
_STALL_BUDGET_DEFAULT_S = 3600.0   # 缺省预算 1h:swap 磨完大源 rebuild 的合理上界


def _stall_budget_s() -> float:
    """stall 预算秒数:env IP_RADAR_REBUILD_STALL_S,缺省 3600。

    "0" = 0 = 立即中止老行为(逐位不变,test_rebuild_abort 回归钉兼紧急
    逃生门);非法值(非数/负/NaN)按缺省并 warning。NaN 必须一并拦:
    `<=0` 与 `>budget` 对 NaN 恒假,漏拦会绕进永不中止的等待。
    """
    raw = os.environ.get("IP_RADAR_REBUILD_STALL_S")
    if raw is None:
        return _STALL_BUDGET_DEFAULT_S
    try:
        val = float(raw)
    except ValueError:
        logger.warning("IP_RADAR_REBUILD_STALL_S=%r not a number; "
                       "using default %.0fs", raw, _STALL_BUDGET_DEFAULT_S)
        return _STALL_BUDGET_DEFAULT_S
    if not val >= 0:   # 负/NaN 一并按非法(单式比较,NaN 两侧皆假)
        logger.warning("IP_RADAR_REBUILD_STALL_S=%r negative/NaN; "
                       "using default %.0fs", raw, _STALL_BUDGET_DEFAULT_S)
        return _STALL_BUDGET_DEFAULT_S
    return val


class RebuildAborted(RuntimeError):
    """rebuild 因可用内存低于 REBUILD_ABORT_RATIO 而干净中止(无损:旧库原样)。"""


def _avail_ratio() -> float:
    """宿主可用内存比(flush 边界预警用;psutil 惰性导入随本文件惯例)。"""
    import psutil
    v = psutil.virtual_memory()
    return v.available / v.total
# 嵌套源查询:CIDR 前缀探测(MMDB 最长前缀匹配同构)。写入侧所有区间
# 经 net_cls(cidr) 归一为对齐 CIDR ⇒ 任何覆盖 ip 的区间起点必为
# ip & mask(prefixlen),逐前缀精确 seek 即完备,上限 bits+1 次树降,
# 无兄弟网段回扫、无耗尽悬崖(旧 16 步线性回扫漏过深嵌套,实测
# geolite_city 的 8.8.8.8 城市网被 Google 段兄弟网淹死 → 漏命中)。

logger = logging.getLogger(__name__)


@functools.lru_cache(maxsize=4096)
def ip_to_int(ip: str) -> int:
    """Query-path shared parse: 同一 IP 的 ~28 次源查询只解析一次。纯函数,无失效语义。"""
    return int(ipaddress.IPv4Address(ip))


@functools.lru_cache(maxsize=4096)
def ip_to_int6(ip: str) -> int:
    """Query-path shared parse for IPv6 (mirror of ip_to_int)."""
    return int(ipaddress.IPv6Address(ip))


def encode_key(start_int: int, plen: int | None = None) -> bytes:
    """数据键编码(#575 步 2):起点 4 字节大端;plen 给出时追加前缀长度
    尾字节(新格式,共 5 字节),同起点异长 CIDR 各占一键。缺省
    plen=None 保持旧 4 字节形状——旧格式 epoch 的探测/点查仍用裸起点
    键(键长即格式标签,设计稿 §3),调用方(_scan._gather_items 点查、
    lookup 探测基键)不改。"""
    key = start_int.to_bytes(4, "big")
    return key if plen is None else key + bytes((plen,))


def encode_key6(start_int: int, plen: int | None = None) -> bytes:
    """v6 同 encode_key:起点 16 字节;plen 尾字节 → 17 字节新格式。"""
    key = start_int.to_bytes(16, "big")
    return key if plen is None else key + bytes((plen,))


# 数据键宽集合(#575 步 1:读侧双形态):旧格式 = 起点整键 4/16 字节;
# 新格式 = 起点 + 前缀长度尾字节 5/17 字节。命名库描述符键(b"payloads")
# 宽 8,与四种数据键宽都不等。
_DATA_KEY_WIDTHS = frozenset({4, 16, 5, 17})


def key_start(key: bytes) -> bytes:
    """数据键的起点段(#575 步 1)。旧格式键即起点整键,原样返回;新格式
    键去尾部的 plen 字节。键长即格式标签:epoch 建后不可变,一个 epoch
    恒一格式,而月轮镜像/导出器引擎镜像会长期持有旧 epoch —— 「读者认得
    两种键」从此是存储接口面的一部分(设计稿 §3)。所有「从键取起点」的
    读点(detect_disjoint/_scan._iter_family/fusion_replay_gate)统一走
    这里,一个概念一个拼写。"""
    if len(key) == 5:
        return key[:4]
    if len(key) == 17:
        return key[:16]
    return key


# ── .plens 旁表(#575 步 3):新格式嵌套库的查询加速件 ──────────
# 缘起(步 2 bench 实测):新格式嵌套探测跑满 33/129 层(旧格式命中早退),
# 61 ips × 200 rounds 0.479 → 0.632 ms(+28%)。库内实际出现过的前缀长远少
# 于全谱(v4 全库 26/33 种、61 个非空族只有 1 种;镜像读数 2026-11-29),
# rebuild 提交段把出现过的前缀长写进文本旁表,查询只探这些层。
# 不变量:旁表永远只是加速,不承担正确性 —— 缺失/不可读/内容坏(非整数、
# 越界、空集)一律退回全范围探测并 WARNING 一次(每族每进程一条);表里
# 多写了库里没有的长度只是多探一次空,无害。内容带纪元戳(#617 评审必改
# 2,照 .disjoint 的纪元绑定):「.plens 已 replace、ptr 还没 replace」窗口
# 被杀 → ptr=N、表是 N+1 内容,重启后 cleanup_stale 删 N+1 目录,无戳的
# 表会继续给纪元 N 服务、前缀长集合收缩时静默漏层(needs_convert 三腿都
# 可能不触发,不自愈);带戳后失配当缺表退全范围,保守语义与 .disjoint
# 一致。缓存按 env 路径(内嵌 epoch 号)键控:ptr 纪元前进 ⇒ 换 env ⇒
# 重读,无需失效钩子。
# 受信任前提(#617 回看建议 4,2026-11-29):表由同一纪元的 rebuild 原子写入
# (fsync + os.replace);外部手改或存储损坏造成的「可解析但不全」不在
# 防护范围,由部署后的离线审计兜底(扫库收 key[-1] 与旁表比对)。
_PLENS_CACHE: dict[str, frozenset[int] | None] = {}
_PLENS_WARNED: set[str] = set()


def _plens_file_for_env(env) -> Path | None:
    """env 所在族的 .plens 旁表路径。查询侧 env 路径 = <base>.<epoch>
    (env_dir),base 名自身可含点(如 ipinfo_lite.csv.lmdb),按尾段数字
    剥 epoch;无数字尾段(测试手搭库直接 lmdb.open 的路径)→ 同级同名
    + .plens。"""
    p = Path(env.path())
    head, _, tail = p.name.rpartition(".")
    if head and tail.isdigit():
        return p.parent / (head + ".plens")
    return Path(str(p) + ".plens")


def _plens_env_epoch(env) -> int | None:
    """env 路径尾段纪元(<base>.<epoch> 尾段;与 _plens_file_for_env 同一
    剥法,#617 评审必改 2)。非数字尾段(测试手搭库)→ None = 跳过纪元
    比对。"""
    tail = Path(env.path()).name.rpartition(".")[2]
    return int(tail) if tail.isdigit() else None


def _plens_probe_set(env, bits: int) -> "frozenset[int] | None":
    """读 .plens 旁表,返回库内出现过的前缀长集合;None = 缺失/不可读/
    内容坏/纪元戳失配 → 调用方退回全范围探测(加速件不承担正确性)。
    内容首 token 是纪元戳:env 路径尾段是数字时与之比对,失配当缺表
    (.disjoint 同款保守语义,评审 #617 必改 2);路径尾段非数字(测试
    手搭库)跳过比对。空集(文件只有纪元 token)按坏表处理——空库的
    旁表本就不会被读到(无数据键不进嵌套分支),非空库遇空集只能是
    截断/损坏,退全范围。每族每进程读一次(按 env 路径缓存,epoch 内
    不可变);失败只 WARNING 一条(按 env 路径去重,失配与缺失共用去重
    表、文字分口径)。"""
    key = env.path()
    if key in _PLENS_CACHE:
        return _PLENS_CACHE[key]
    plens: frozenset[int] | None = None
    stale = False
    try:
        toks = _plens_file_for_env(env).read_text().split()
        vals = [int(t) for t in toks]
        if len(vals) >= 2 and all(0 <= v <= bits for v in vals[1:]):
            env_epoch = _plens_env_epoch(env)
            if env_epoch is None or env_epoch == vals[0]:
                plens = frozenset(vals[1:])
            else:
                stale = True
    except (OSError, ValueError):
        plens = None
    if plens is None and key not in _PLENS_WARNED:
        _PLENS_WARNED.add(key)
        if stale:
            logger.warning(".plens 纪元戳和库不一致 for %s; probing all "
                           "prefix lengths (accelerator only, correctness "
                           "unaffected)", key)
        else:
            logger.warning(".plens sidecar missing/corrupt for %s; "
                           "probing all prefix lengths (accelerator only, "
                           "correctness unaffected)", key)
    _PLENS_CACHE[key] = plens
    return plens


def representative_record(raw: Any) -> Any:
    """lookup 返回值的代表记录(#575 步 2 裁决 A,主会话 2026-11-29
    05:05):新格式嵌套库返回的 list 窄在前(前缀探测序 = 前缀长降序),
    列表第一条 = 该源对这个地址的代表记录(最窄一条);描述地址的字段
    (ip_range / country_code / asn / as_name / city / abuse_contact /
    org_name 及旁路 stash)只从它收,其余条目是补充观测,融合层全收
    (同源多观测不复合,_merge.py:300-310)。单条 dict / None 原样返回。
    三个消费者(collect→ingest 的字段 donor、cn_isp._shape_result、
    ipinfo_lite._shape_result)统一走本帮手,不许各抄一份「取哪条」;
    「先到的赢」成立前提 = 列表窄在前(lookup docstring 契约,
    test_lmdb_dual_key_width.py 钉住)——上游若绕过 lookup 自造多记录
    列表,顺序自行负责。"""
    if isinstance(raw, list):
        return raw[0] if raw else None
    return raw


_JSON_INT_MAX = 2**64 - 1   # orjson 整数上限:v6 区间端点(128-bit)超限需字符串编码

# 值字典(payload interning)sub-db 名:PAYLOADS = ref_id(8B big-endian)
# → orjson 证据 payload;PIDX = 写侧反查索引(Task 2 用)。Task 2/3 依赖此名。
PIDX_NAME = b"pidx"
PAYLOADS_NAME = b"payloads"


def encode_value(end_int: int, evidence: Any) -> bytes:
    # orjson 拒绝 >64-bit 整数:v6 端点以字符串落盘,_end_int/decode_value
    # 对带引号形式透明兼容;v4 数值形式字节不变(位元一致)
    if end_int > _JSON_INT_MAX:
        end_int = str(end_int)
    return orjson.dumps([end_int, evidence])


def _encode_value_inline(end_int: int, payload: bytes) -> bytes:
    """内联值拼接(#658,不字典化形态):``[end, evidence]``。end 段与
    encode_value 同构(>64-bit 的 v6 端点加引号成字符串形式);evidence 段
    直接复用写库循环里已 orjson.dumps 的载荷字节,免二次序列化(3.3M 行
    的 ipinfo_lite 上每次重 dumps 是纯浪费)。读侧 orjson.loads 后与
    encode_value 产物逐位同构,_end_int 回扫快路径(``[end,`` 前缀)成立。
    约束:evidence 不能是裸整数 —— 读侧 isinstance(ev, int) 是形态判别
    (ref vs 结构化证据),内联纪元没有 payloads 库,裸整数会被当 ref
    去查 → ValueError("payload dictionary missing ref");与字典化分支
    「写侧无裸标量 evidence」的注释同源(ipinfo_lite 证据恒为 dict,
    今天安全;将来把别的源翻内联时这句值钱)。"""
    end_b = str(end_int).encode()
    if end_int > _JSON_INT_MAX:
        end_b = b'"' + end_b + b'"'
    return b"[" + end_b + b"," + payload + b"]"


def encode_value_ref(end_int: int, ref_id: int) -> bytes:
    """字典引用编码:``[end, ref_id]``,与 encode_value 同构(含 _JSON_INT_MAX
    超限字符串端点处理),ref_id 取代 inline 证据。读侧经 resolve_evidence
    解引用。"""
    if end_int > _JSON_INT_MAX:
        end_int = str(end_int)
    return orjson.dumps([end_int, ref_id])


def _bin_row_first(ip_version: int) -> int:
    """二进制行首字节(v6 = ROW_BIN_V6,v4 = ROW_BIN_V4)。布局见 ROW_*
    常量组注释(全仓唯一一份)。"""
    return ROW_BIN_V6 if ip_version == 6 else ROW_BIN_V4


def encode_row_ref(end_int: int, ref_id: int, *, ip_version: int,
                   tail: bytes = b"") -> bytes:
    """二进制字典化行(#1866 PR-3 I-P2):首字节 + end(定宽大端)
    + 载荷引用号(u32 大端,= payloads 子库 8 字节键的低 4 字节)
    + 可推导字段尾部。ref_id ≥ 2**32 抛 RuntimeError(引用号是 u32;
    现最大字典 dbip_city v4 418,860 条,到不了)。布局见 ROW_* 常量组
    注释。"""
    if ref_id >= 2 ** 32:
        raise RuntimeError(
            f"payload ref_id {ref_id} exceeds u32 row encoding")
    first = _bin_row_first(ip_version)
    width = 16 if ip_version == 6 else 4
    return (bytes([first]) + end_int.to_bytes(width, "big")
            + struct.pack(">I", ref_id) + tail)


def encode_row_inline(end_int: int, payload_bytes: bytes, *, ip_version: int,
                      tail: bytes = b"",
                      full_payload_bytes: "bytes | None" = None) -> bytes:
    """二进制内联行(#1866 PR-3 I-P2):首字节 + end(定宽大端)
    + 载荷长度(u16)+ 载荷(orjson 字节)+ 可推导字段尾部。载荷 +
    尾部超 u16(65535)时回落 JSON 行(_encode_value_inline 同构):
    回落行是 JSON,读侧不还原可推导字段,必须用**没剥过的**载荷
    full_payload_bytes(给了就用;没给用 payload_bytes)——否则回落行
    读回来丢了原串。布局见 ROW_* 常量组注释。"""
    if len(payload_bytes) + len(tail) > 0xFFFF:
        full = (full_payload_bytes if full_payload_bytes is not None
                else payload_bytes)
        return _encode_value_inline(end_int, full)
    first = _bin_row_first(ip_version)
    width = 16 if ip_version == 6 else 4
    return (bytes([first]) + end_int.to_bytes(width, "big")
            + struct.pack(">H", len(payload_bytes))
            + payload_bytes + tail)


# ── 行值布局(全仓唯一一份说明;#1866 PR-3 I-P1,ADR 0031 决策二)──
# 行值首字节 = 版本号兼族标识:
#   ``[`` (0x5B) = 现行 JSON 行 ``[end, 证据或引用号]``(end 为无符号整
#       数,>64-bit 的 v6 端点为带引号字符串);引用号是载荷子库 8 字节
#       大端键的整数值。
#   0x01 / 0x02 = 二进制 IPv4 / IPv6 族行。首字节之后:
#       end(4 / 16 字节大端整数)
#       + 载荷,二选一:
#           字典化行 = 载荷引用号(4 字节大端,= 载荷子库 8 字节键的
#               低 4 字节);
#           内联行 = 载荷长度(u16)+ 载荷(orjson 字节)。
#       + 可选「可推导字段尾部」(两类行都可以跟;见 _restore_derivable):
#           掩码(u16,第 i 位 = 第 i 个可推导字段带了原串)+ 按置位
#           顺序的 [长度 u8 + 原串 UTF-8]。
#   两种二进制载荷形态在字节上不自判别(end 后剩 4 字节时两种解读都
#   结构合法),判别靠纪元:一个纪元里行格式均匀(intern_payloads=True
#   的写侧一律写引用行、False 一律写内联行),读侧用「该纪元有无
#   payloads 子库」(_payloads_db)判定。不许「先试内联再回退引用」的
#   启发式:ref_id 顺序分配,162683 = 0x00027B7B 后两字节恰是 ``{}``、
#   154973 = 0x00025D5D 恰是 ``[]``,启发式会把这两行静默解成空证据
#   (test_lmdb_binary_codec.py::test_binary_ref_collision_ids_decode_as_refs
#   钉死;任务书 §5.2 缺口 + 主会话裁决 A,2026-12-24 03:50)。验收工具
#   scripts/epoch_diff.py 自带独立解码器,按源属性传 interned,规则与
#   此处一致(裁决 R-A2:验收工具不能拿被验收的代码当尺子)。
ROW_JSON_FIRST = 0x5B   # ord("[")
ROW_BIN_V4 = 0x01
ROW_BIN_V6 = 0x02


def decode_value(raw: bytes, *, interned: "bool | None" = None) -> tuple[int, Any]:
    """第二元素自 interning 起可能是 int(ref_id)而非 inline 证据 — int 不得
    直接当证据用,须先经 resolve_evidence(txn, ev, pay_db) 解引用。
    JSON 行(首字节 ``[``)行为不变;二进制行只在显式给 interned 时解
    (True = 字典化行返回引用号 int,False = 内联行返回 orjson.loads 的
    载荷),不给就抛 —— 判别靠纪元上下文,布局见 ROW_* 常量组注释。"""
    first = raw[0]
    if first == ROW_JSON_FIRST:
        end, evidence = orjson.loads(raw)
        return int(end), evidence
    if first not in (ROW_BIN_V4, ROW_BIN_V6):
        raise ValueError(f"unknown row-value format byte {first:#04x}")
    if interned is None:
        raise ValueError("binary row needs explicit interned flag "
                         "(epoch payloads-db presence); use read_row")
    width = 4 if first == ROW_BIN_V4 else 16
    end = int.from_bytes(raw[1:1 + width], "big")
    pos = 1 + width
    if interned:
        if pos + 4 > len(raw):
            raise ValueError("binary interned row truncated (payload ref)")
        return end, struct.unpack_from(">I", raw, pos)[0]
    if pos + 2 > len(raw):
        raise ValueError("binary inline row truncated (payload length)")
    n = struct.unpack_from(">H", raw, pos)[0]
    pos += 2
    payload = raw[pos:pos + n]
    if len(payload) != n:
        raise ValueError("binary inline row truncated (payload bytes)")
    return end, orjson.loads(payload)


def resolve_evidence(txn, ev: Any, pay_db) -> Any:
    """ref 解引用:ev 是 int → 从 payloads
    字典取 ``txn.get(ev.to_bytes(8, "big"), db=pay_db)`` 并 orjson.loads 返回;
    字典 miss(get 返回 None)→ raise ValueError(腐败防御,不得静默返 int);
    ev 非 int → 原样返回(inline 证据透传)。"""
    if not isinstance(ev, int):
        return ev
    raw = txn.get(ev.to_bytes(8, "big"), db=pay_db)
    if raw is None:
        raise ValueError(f"payload dictionary missing ref {ev}")
    return orjson.loads(raw)


def _canonical_net(key: bytes) -> str:
    """库键 → 规范网段串 str(ip_network((起点, 前缀长)),strict=False)。
    5 字节键 = IPv4Network(起点, 前缀长);17 字节键 = IPv6Network;
    4 / 16 字节旧格式键按 /32、/128。其余宽度 = 键不是数据键,抛。
    规则与 scripts/epoch_diff.py 的 _canonical_net 同一份(#1866 PR-3)。
    热路径提速(2026-12-24 裁决 A,F5 速度门 p50 ≤1.05):不再现构造
    *Network 对象——v4 直接手工拼点分十进制(逐字节等价,差分测试
    test_canonical_net_differential_vs_ipaddress 钉住);v6 从整数构造
    IPv6Address 取 .compressed(不解析字符串),主机位掩码自己做,
    strict=False 语义 = 未掩码起点也得出规范网段。"""
    n = len(key)
    if n == 5:
        b = key
        prefix = b[4]
        if prefix != 32:
            start = int.from_bytes(b[:4], "big")
            if prefix == 0:
                start = 0
            else:
                start &= (0xFFFFFFFF << (32 - prefix)) & 0xFFFFFFFF
            b = start.to_bytes(4, "big")
        return f"{b[0]}.{b[1]}.{b[2]}.{b[3]}/{prefix}"
    if n == 17:
        prefix = key[16]
        addr = int.from_bytes(key[:16], "big")
        if prefix != 128:
            addr &= ~((1 << (128 - prefix)) - 1)
        return f"{ipaddress.IPv6Address(addr).compressed}/{prefix}"
    if n == 4:
        b = key
        return f"{b[0]}.{b[1]}.{b[2]}.{b[3]}/32"
    if n == 16:
        return f"{ipaddress.IPv6Address(int.from_bytes(key, 'big')).compressed}/128"
    raise ValueError(f"unknown data key width {n}")


def _restore_derivable(ev, tail: bytes, key: bytes,
                       derivable: tuple):
    """把「可推导字段尾部」还原进证据(#1866 PR-3,规则与
    scripts/epoch_diff.py 的 _restore_derivable 同一份):置位字段填
    尾部原串;没置位而证据里是 None 的填按键算的规范串。只做 ev[名] = 值 的赋值,
    不删键、不重建 dict —— 键序必须和写侧剥字段前逐字节相同。尾部
    非空而 derivable 为空 = 字段名未知,抛 ValueError(静默按无尾部
    解会解错);掩码位超出字段个数、长度越界、尾部字节没读完,同样抛。
    ev 为「恰一个 dict 的 list」(A 家族存盘形状,与 _strip_derivable
    对偶)= 还原里面那个 dict,外层形状不变;其余非 dict 形 = 原样
    返回(没有 named 字段可填)。"""
    if isinstance(ev, list):
        if len(ev) == 1 and isinstance(ev[0], dict):
            ev[0] = _restore_derivable(ev[0], tail, key, derivable)
        elif tail and derivable:
            raise ValueError(
                "row has derivable tail but evidence is not a single "
                "object")
        return ev
    if not tail:
        if derivable:
            for name in derivable:
                if ev.get(name) is None:
                    ev[name] = _canonical_net(key)
        return ev
    if not derivable:
        raise ValueError("row has derivable tail but field names unknown")
    mask = struct.unpack_from(">H", tail, 0)[0]
    if mask >> len(derivable):
        raise ValueError(f"derivable tail mask {mask:#06x} has bits beyond "
                         f"{len(derivable)} known fields")
    cur = 2
    for i, name in enumerate(derivable):
        if mask & (1 << i):
            if cur >= len(tail):
                raise ValueError("derivable tail truncated (length byte)")
            n = tail[cur]
            chunk = tail[cur + 1:cur + 1 + n]
            if len(chunk) != n:
                raise ValueError("derivable tail truncated (string bytes)")
            ev[name] = chunk.decode("utf-8")
            cur += 1 + n
        elif ev.get(name) is None:
            ev[name] = _canonical_net(key)
    if cur != len(tail):
        raise ValueError(f"derivable tail has {len(tail) - cur} unread bytes")
    return ev


def _dumps_copied(obj: Any) -> bytes:
    """orjson.dumps 之后拷一份等长的 bytes(#1981)。

    orjson 3.11.9 返回的 bytes 背后挂着一块缓冲,对象活着它就占着:66 字节的
    载荷在堆里占 1,072 字节,输出越长挂得越多(量到的保留量约为 JSON 长度的
    8 倍)。写库循环每族攒 BATCH_SIZE = 10 万行才 flush,一批就是 107 MB——
    rir_org 全路径 K3′ 基线(改前)两个口径:508.7(事实包读数)、503.8
    (设计稿第二次基线),写库段涨的 220 MB 主要是它,所有经写库循环的源
    都在付。拷一份等长的:每行多 9 字节、多 0.13 微秒,库字节不变。原因没有
    查到底(orjson 是编译扩展,仓里没有源码);升级 orjson 之后这条要重新量,
    钉子 = tests/core/test_lmdb_write_bytes_copy.py。读数与量法见 docs 仓
    reports/2026-12-24-batch-1978/design-1981.md §1.1。适用范围:只给「结果
    会攒进批列表」的调用点用;flush 路径只是拼接/打包已有序节字节,不产生
    新的 orjson 输出,用不着它。"""
    return bytes(bytearray(orjson.dumps(obj)))


def _strip_derivable(ev: dict, net, derivable: tuple) -> tuple[bytes, bytes, bytes]:
    """写库侧剥可推导字段(#1866 PR-3 I-P3,R6;还原规则见
    _restore_derivable,编码见 ROW_* 常量组注释)。返回 (载荷字节, 尾部,
    未剥载荷字节):

    - 每个可推导字段的值都是字符串:载荷里该字段改 None 占位(键序
      不变);值 == 按网段算的规范串 → 掩码不置位;≠ → 掩码置位、
      原串追加进尾部。掩码为零则无尾部(b"")。
    - ev 是「恰一个 dict 的 list」(A 家族 rebuild 的存盘形状,
      records.append((net, [dict(insert_data)]))):剥里面那个 dict,
      外层 list 形状不变(还原同规则,见 _restore_derivable)。
    - 任一字段值不是字符串(显式 None / 整数等):不剥 —— 返回
      (未剥载荷, b"", 未剥载荷)。调用方约定「载荷 == 未剥载荷 且
      derivable 非空」即回落标记:该行写 JSON 行(读侧 JSON 行不还原,
      原值逐字节保住 —— 二进制行读侧会把 None 填成规范串,不能装)。

    derivable 为空时调用方根本不该进这里(rebuild 循环短路),进
    了按回落处理(恒等返回)。
    """
    full = _dumps_copied(ev)
    if not derivable:
        return full, b"", full
    # A 家族存盘形状 = [dict]:剥元素 dict,外层形状原样;非 dict 形
    # (如 list-of-N 或标量)= 没有 named 字段,直接回落。
    if (isinstance(ev, list) and len(ev) == 1 and isinstance(ev[0], dict)):
        ev = ev[0]
        wrapped = True
    else:
        wrapped = False
    # ev 可能是证据对象(Evidence)而非 dict:经 orjson 往返拿键序 dict;
    # 拷贝而非别名:剥动作不许改写调用方的证据本体(读回对拍要拿原值)。
    if isinstance(ev, dict):
        d = dict(ev)
    elif isinstance(orjson.loads(full), dict):
        d = orjson.loads(full)
    else:
        return full, b"", full
    canonical = str(ipaddress.ip_network(
        (int(net.network_address), net.prefixlen), strict=False))
    mask = 0
    chunks = b""
    for i, name in enumerate(derivable):
        v = d.get(name)
        if not isinstance(v, str):
            return full, b"", full      # 回落:原样写 JSON 行
        d[name] = None                  # 载荷占位,键序不变
        if v != canonical:
            mask |= 1 << i
            b = v.encode("utf-8")
            # 长度字段是单字节(u8):原串 > 255 字节时 bytes([len(b)]) 抛
            # ValueError。CIDR 串到不了——IPv4 点分十进制最长 15 字符、
            # IPv6 compressed 最长 45 字符(RFC 5952)。
            chunks += bytes([len(b)]) + b
    tail = (struct.pack(">H", mask) + chunks) if mask else b""
    stripped = _dumps_copied(d)
    if wrapped:
        stripped = _dumps_copied([d])
    return stripped, tail, full


def _read_hit(txn, env, key: bytes, raw: bytes, derivable: tuple) -> Any:
    """lookup 命中后的取证据件(#1866 PR-3):JSON 行保持旧的惰性——
    _payloads_db 仅在真要解引用时取(小 max_dbs 的测试 env 上无谓
    open_db 会撞 DbsFullError);二进制行必须先判纪元(pay_db 有无),
    交给 read_row。"""
    if raw[0] == ROW_JSON_FIRST:
        ev = decode_value(raw)[1]
        if isinstance(ev, int):     # 惰性:_payloads_db 仅在解引用时取
            ev = resolve_evidence(txn, ev, _payloads_db(env, txn))
        return ev
    _, ev = read_row(txn, key, raw, derivable=derivable,
                     pay_db=_payloads_db(env, txn))
    return ev


def _decode_bin_row(raw: bytes, interned: bool):
    """二进制行单趟解码(#1866 PR-3,F5 速度门热路径):一次算宽度和
    偏移,同时出 (end, ev, tail)。截断错误文案与 decode_value 一致
    (尾部解析的唯一实现在这里;速度回修后旧的独立切尾帮手已删)。"""
    first = raw[0]
    width = 4 if first == ROW_BIN_V4 else 16
    pos = 1 + width
    if interned:
        if pos + 4 > len(raw):
            raise ValueError("binary interned row truncated (payload ref)")
    else:
        if pos + 2 > len(raw):
            raise ValueError("binary inline row truncated (payload length)")
    end = int.from_bytes(raw[1:pos], "big")
    if interned:
        return end, struct.unpack_from(">I", raw, pos)[0], raw[pos + 4:]
    n = struct.unpack_from(">H", raw, pos)[0]
    pos += 2
    payload = raw[pos:pos + n]
    if len(payload) != n:
        raise ValueError("binary inline row truncated (payload bytes)")
    return end, orjson.loads(payload), raw[pos + n:]


def read_row(txn, key: bytes, raw: bytes, *, derivable: tuple = (),
             pay_db=None) -> tuple[int, Any]:
    """读证据的唯一入口(#1866 PR-3 I-P1)。JSON 行原样返回:解码 +
    引用解引用(字典化 JSON 纪元),不做可推导字段还原(旧纪元的
    证据里存的就是原始值,还原反而改写历史字节)。二进制行:解码 →
    引用号经 pay_db 解引用(pay_db 没给抛 TypeError)→ 还原可推导
    字段。interned(引用行 vs 内联行)按纪元判定 = pay_db 是否为
    None(布局与裁决出处见 ROW_* 常量组注释)。"""
    first = raw[0]
    if first == ROW_JSON_FIRST:
        end, ev = decode_value(raw)
        if isinstance(ev, int):
            if pay_db is None:
                raise TypeError("read_row needs pay_db to resolve "
                                "interned payload refs")
            ev = resolve_evidence(txn, ev, pay_db)
        return end, ev
    if first not in (ROW_BIN_V4, ROW_BIN_V6):
        raise ValueError(f"unknown row-value format byte {first:#04x}")
    interned = pay_db is not None
    end, ev, tail = _decode_bin_row(raw, interned)
    if isinstance(ev, int):
        if pay_db is None:
            raise TypeError("read_row needs pay_db to resolve "
                            "interned payload refs")
        ev = resolve_evidence(txn, ev, pay_db)
    if isinstance(ev, (dict, list)):
        ev = _restore_derivable(ev, tail, key, derivable)
    return end, ev


def _end_int(raw: bytes) -> int:
    """Backscan 快路径。行值首字节兼族/格式标识(布局见 ROW_* 常量组):
    JSON 行仍走「首个 ``,`` 前即 end」的免解码读(嵌套回退时逐步解码曾
    把 miss p50 从 ~3µs 拖到 ~40µs);二进制行 end 是定宽大端整数,直接
    切片。其余首字节抛 ValueError(旧镜像读新行就是这个错,回滚负例
    依它;见 ADR 0031「上线与回滚」)。"""
    first = raw[0]
    if first == ROW_JSON_FIRST:
        s = raw[1:raw.index(b",")]
        if s[:1] == b'"':
            s = s[1:-1]
        return int(s)
    if first == ROW_BIN_V4:
        return int.from_bytes(raw[1:5], "big")
    if first == ROW_BIN_V6:
        return int.from_bytes(raw[1:17], "big")
    raise ValueError(f"unknown row-value format byte {first:#04x}")


_PAYLOAD_DB_CACHE: dict[str, Any] = {}


def _pidx_key(payload: bytes) -> bytes:
    """写侧 pidx 反查键 = payload 的 blake2b-256。键上限 511B(LMDB 硬限),
    证据 payload 可超限(如 test_lmdb_progress 的 512B 填充)——哈希键恒 32B;
    pidx 值存 ``pid(8B) + payload 原文``,命中时校验尾部,理论碰撞退化为
    未命中重分配(不串证据)。pidx 提交前 drop,键格式无外部契约。"""
    return hashlib.blake2b(payload, digest_size=32).digest()


def _payloads_db(env, txn=None):
    """payloads sub-db 句柄(值字典解引用用),无此 sub-db(旧 epoch 形态)
    返回 None。按 env.path() 缓存:epoch 目录建后不可变,「有无字典」与句柄
    都稳定 — 免每次 lookup 的 open_db 开销。只捕 lmdb.NotFoundError;
    槽位耗尽的 DbsFullError 必须向外炸(静默吞 = int 泄漏成证据)。
    注意:NotFound 的 None 也缓存(open_db 每次都是真 LMDB 调用)。
    txn 形参:read txn 内首开时必须传入 — py-lmdb 无显式 txn 的 open_db
    走隐式独立事务,dbi 对当前 txn 不可见(mdb_get EINVAL);txn 内句柄
    仅本 txn 有效,不缓存逐 txn 重开(一次主库 B-tree 探测,µs 级);
    open_env_read 建立时 txn 外预热句柄,生产热路径恒走缓存。"""
    key = env.path()
    if key in _PAYLOAD_DB_CACHE:
        return _PAYLOAD_DB_CACHE[key]
    if txn is not None:
        try:
            return env.open_db(PAYLOADS_NAME, create=False, txn=txn)
        except lmdb.NotFoundError:
            _PAYLOAD_DB_CACHE[key] = None
            return None
    try:
        db = env.open_db(PAYLOADS_NAME, create=False)
    except lmdb.NotFoundError:
        db = None
    _PAYLOAD_DB_CACHE[key] = db
    return db


def _prev_record(cur) -> bool:
    """回退一步到真实数据记录:prev() 跳过非数据键。LMDB 把 sub-db 注册
    项落在主库键空间(键=库名 b"payloads" 8 字节,值=二进制描述符),它
    不是 [end, ref] 布局——回扫落上去 _end_int 直接炸。数据键宽恒 4/16
    (旧格式)或 5/17(新格式 #575),描述符键宽 8 与它们都不等宽,按键
    宽判在两种格式下都与原「键名 ≠ b"payloads"」判断等价(设计稿 §2:
    精确匹配跳过继续有效;§5:新格式 5/17B 键与 8B 描述符永不相等)。
    (pidx 在提交前已 drop,可读 env 中不可能出现,无需防御。)"""
    while cur.prev():
        if len(cur.key()) in _DATA_KEY_WIDTHS:
            return True
    return False


def lookup(env, ip_int: int, *, disjoint: bool = False,
          ip_version: int = 4, derivable_fields: tuple = ()) -> Any:
    """Per-query read txn (LMDB read txns are not thread-safe to share).

    disjoint=True (sidecar epoch 绑定背书): 首候选(greatest start ≤ ip)
    不覆盖即真 miss — 排序不相交区间,更早的区间 end < start_候选 ≤ ip,
    不可能覆盖(等价性见 tests/core/test_lmdb_fastpath.py)。

    disjoint=False(嵌套库): CIDR 前缀探测 — 写入侧所有区间是对齐 CIDR
    (net_cls(cidr) 归一),覆盖 ip 的区间起点必为 ip & mask(prefixlen);
    从最长前缀到 /0 逐前缀精确 seek,首个命中即最长前缀容器(MMDB LPM
    同构,完备且有界,替换旧 16 步线性回扫 — 深嵌套不再漏命中,实测
    geolite_city 的 8.8.8.8 城市网曾被 Google 段兄弟网淹死)。

    返回形状按键格式分(#575 步 1):旧格式(键 4/16B)单条 dict 原样;
    新格式(键 5/17B = 起点+plen 尾字节)同起点可多条,嵌套库(前缀探
    测)路径恒返回 list、窄在前(probe 序 = 前缀长降序);不相交库路径
    两种格式都返回单条 dict 或 None(回扫快路径)。

    代表记录契约(#575 步 2 裁决 A,主会话 2026-11-29 05:05):列表第一
    条 = 该源对这个地址的代表记录(最窄一条)——描述地址的字段
    (ip_range / country_code / asn / as_name / city / abuse_contact /
    org_name 及旁路 stash)只从它收,其余条目是补充观测,融合层全收
    (同源多观测不复合,_merge.py:300-310)。消费者(collect→ingest 的
    字段 donor、cn_isp._shape_result、ipinfo_lite._shape_result)统一走
    representative_record 帮手取代表记录,不许各抄一份「取哪条」;
    「先到的赢」成立前提 = 列表窄在前,由探测顺序保证
    (test_lmdb_dual_key_width.py 钉住)。

    族必须显式声明:小 v6 整数(::,::1,::2)数值上落在 v4 范围,按数值
    分派会错编 4 字节 key(16 字节 key 环境下排序错乱→假命中/假漏,F1)

    derivable_fields(#1866 PR-3):可推导字段名元组,交给 read_row 做
    尾部还原(二进制行);JSON 行原样返回、不还原。空元组(缺省)=
    行为与 #1866 前逐字节相同。
    """
    key_enc = (encode_key6 if ip_version == 6 else encode_key)
    bits = 128 if ip_version == 6 else 32
    key_w = bits // 8               # 旧格式整键宽 4/16 字节;新格式(#575)= +1
    with env.begin() as txn:
        cur = txn.cursor()
        if disjoint:
            key = key_enc(ip_int)
            found = cur.set_range(key)
            if found:
                k = cur.key()
                if k == key or (len(k) == key_w + 1 and k[:key_w] == key):
                    pass    # exact start:旧=整键相等;新=起点段相等(组内
                            # 落点是最小 plen 键,disjoint 库无嵌套即单条)
                else:
                    if not _prev_record(cur):
                        return None
            else:
                if not _prev_record(cur):
                    return None
            # cursor 现在位于 greatest start ≤ ip(或 exact start)
            if ip_int <= _end_int(cur.value()):
                # #1866 PR-3:两条命中路径都经 read_row(二进制行解码 +
                # 解引用 + 可推导字段还原;JSON 行原样)。不相交库的可
                # 推导字段源多数在这里命中,不还原 ip_range 会变空。
                return _read_hit(txn, env, cur.key(), cur.value(),
                                 derivable_fields)
            return None
        # 嵌套库前缀探测。#575 步 1 起按键长分支:旧格式(键宽 key_w)行为
        # 逐字节不变——该前缀层起点精确命中即返回;新格式(键宽 key_w+1,
        # 键 = 起点 + plen 尾字节,同起点组按键序 plen 升序相邻)该前缀层
        # 的记录按精确键 key+plen 取(set_range(起点段) 会落在同起点最小
        # plen 键上,按起点段相等收会重复收同一宽条),命中不再早退而是收
        # 进 hits 跑满循环——probe 序 = 前缀长降序 = 窄在前、顺序稳定,融合
        # 层同源多观测不复合规则兜住置信度(_merge.py:300-310,设计稿 §4.1)。
        # 步 2 起写侧落新格式键(键尾 plen 字节),新分支成为嵌套库主路径;
        # 旧格式 epoch 由月轮镜像/引擎镜像长期持有,双形态分支常驻(设计稿 §3)。
        # #575 步 3:新格式库的探测层集收窄到 .plens 旁表(库内出现过的
        # 前缀长,步 2 bench 实测全范围探测 +28%);旁表是纯加速件——缺失/
        # 坏 → None → 全范围,行为不变只变慢。格式判定:键长即格式标签,
        # epoch 内恒一格式,看首条数据键(跳过 payloads 描述符,pidx 提交
        # 前已 drop、可读 env 中不出现)。
        hits: list = []
        probe_plens: "list[int] | range" = range(bits, -1, -1)
        if cur.first():
            k0 = cur.key()
            if k0 == PAYLOADS_NAME and cur.next():
                k0 = cur.key()
            if k0 != PAYLOADS_NAME and len(k0) == key_w + 1:
                side = _plens_probe_set(env, bits)
                if side is not None:
                    probe_plens = sorted(side, reverse=True)
        for plen in probe_plens:
            mask = (1 << (bits - plen)) - 1
            key = key_enc((ip_int | mask) ^ mask)   # = ip & ~mask(对齐起点)
            if not cur.set_range(key):
                continue
            k = cur.key()
            if len(k) == key_w + 1:                 # 新格式
                exact = key + bytes((plen,))
                if cur.set_range(exact) and cur.key() == exact \
                        and ip_int <= _end_int(cur.value()):
                    hits.append(_read_hit(txn, env, cur.key(), cur.value(),
                                          derivable_fields))
            elif k == key and ip_int <= _end_int(cur.value()):  # 旧格式(原样)
                return _read_hit(txn, env, cur.key(), cur.value(),
                                 derivable_fields)
        return hits or None


def detect_disjoint(env) -> bool:
    """O(n) key 序扫描,O(1) 内存。排序区间两两不相交 ⇔ 所有相邻对 next_start > prev_end。"""
    with env.begin() as txn:
        cur = txn.cursor()
        prev_end = -1
        ok = cur.first()
        while ok:
            if cur.key() == PAYLOADS_NAME:   # 命名库描述符键:非数据记录,跳过
                ok = cur.next()
                continue
            if int.from_bytes(key_start(cur.key()), "big") <= prev_end:
                return False
            prev_end = _end_int(cur.value())
            ok = cur.next()
    return True


# ── ptr/epoch helpers ──────────────────────────────────────────


def ptr_path(base: Path) -> Path:
    return base.parent / (base.name + ".ptr")


def count_path(base: Path) -> Path:
    return base.parent / (base.name + ".count")


def cov_path(base: Path) -> Path:
    return base.parent / (base.name + ".cov")


def disjoint_path(base: Path) -> Path:
    return Path(f"{base}.disjoint")     # 与 count_path/cov_path 同构,STRING concat


def rev_path(base: Path) -> Path:
    return base.parent / (base.name + ".rev")   # 同上,STRING concat


def plens_path(base: Path) -> Path:
    return base.parent / (base.name + ".plens")   # 同上,STRING concat


# ── harvest 版本戳(ADR 0009 / issue #192,2026-10-25)──
# mtime 只代理「数据内容」,代理不了「代码版本」:harvest 代码演进(滤码/
# 良性断言等)不动 csv mtime → 旧谓词(ptr mtime ≥ raw 即整族跳写)恒
# False → 新纪元永不建 → 投影静默休眠(2026-10-10 csv 删改仪式 / 2026-
# 10-25 benign② 两起生产事故同形)。任何改变 harvest 语义的改动(parse/
# 过滤/提交面,backend/ipdb/_sources/** 与 _base/_source_base 的 rebuild
# 路径)必须 bump 此常量(单调 +1;例外:名单扩员这类改动,新地址在生产零指控
# 有读数、并经所有者点头时可不递增,逐条记在常量下方——#450、#514、
# #439 三例);存量族 .rev 缺失 = 不匹配 → 首跑
# 一次全量重建自愈(部署注记见 CHANGELOG)。详见 docs/adr/0009。
# 3(#575 步 2):提交面改动——数据键从起点 4/16B 改为起点+前缀长度尾
# 字节 5/17B,同起点异长 CIDR 两条都存。旧 .rev=2 数据按 needs_convert
# 版本戳腿判定不匹配 → 部署后全部族一次全量重建(ADR 0009 预期自愈,
# 无迁移脚本;原始数据文件全程未动,哲学 1)。
# 4(#1866 PR-3,ADR 0031 决策二):行值改二进制(IP 行 = 首字节族标识
# + end 定宽大端 + 载荷引用号 / 内联载荷,布局见 ROW_* 常量组注释)并
# 剥可推导字段进行尾。旧 .rev=3 数据按 needs_convert 版本戳腿判定不匹
# 配 → 部署后全部 IP 族一次全量重建(重建期间旧纪元照常答查询;部署
# 与回滚注记见 doc/CHANGELOG.md #1866 PR-3 条目)。同批兑付三笔「开了
# 载入期过滤但没升版本戳」的挂账:#450 otx、#514 nerd_medconf、#641
# ciarm——它们的赎回条件就是「下次升版本戳」(三处源注释已随本代划账)。
HARVEST_REV = 4
# gen-2 兑付(issue #240 判例执行,2026-11-15):#239 tweetfeed 接入
# infra_noise_filter 未 bump 的欠账,与 #347 reportedip 同款接入同批在
# gen-2 到位(单调 +1:1→2)。存量族 .rev=1/缺失 = 不匹配 → 首跑一次
# 全量迁移重建自愈(计数不变面由 #192 门②同形判例钉死;部署注记见
# CHANGELOG)。详见 docs/adr/0009。
# 不递增记录(#439,2026-11-28):名单扩员 Quad9 两档六地址
# (9.9.9.10/149.112.112.10/9.9.9.11/149.112.112.11/2620:fe::11/2620:fe::fe:11)
# 没有递增本常量:2026-11-28 中午在生产站查询接口逐个查过,六个新地址
# 和 9.9.9.4 都没有任何指控分类组(读数原文存文档仓
# reports/2026-11-26-arch-r4-landing/439-巡检干净地址补进名单/),存量数据
# 没有要清的;沿用 #450 的做法——过滤语义变了但递增代价是全族重建,
# 按需手动更新单个源。读数若不成立(某个存量族里其实有这些地址的指控),
# 那些记录会一直可查,直到该源下次重建;要立刻生效就在生产手动更新该源。
# 下次因为别的原因递增时,不需要为这件事再做任何事。
# 挂账(2026-11-25,#450):otx 开 infra_noise_filter 未 bump——不为一个源做
# 全族迁移重建;存量 otx 族靠每日刷新重建自愈(download 每次重写数据文件),
# 明账记在 otx.py 类注释与 CHANGELOG 部署注记,下次 bump 时顺带兑付。
# (已兑付(生产手动更新),2026-11-25:不走全族重建。)
# (已兑付(HARVEST_REV 3→4,#1866 PR-3):otx.py 类注释同步划账。)
# 挂账(2026-11-27,#514):nerd_medconf 开 infra_noise_filter 同样未 bump,
# 理由同 #450(存量族靠刷新重建自愈;明账记在 nerd_medconf.py 类注释与
# CHANGELOG 部署注记),下次 bump 时与 otx 那笔一并兑付。
# (已兑付(生产手动更新),2026-11-28:不走全族重建。)
# (已兑付(HARVEST_REV 3→4,#1866 PR-3):nerd_medconf.py 类注释同步划账。)
# 挂账(2026-11-29,#641):ciarm 开 infra_noise_filter 同样未 bump——当日
# 本地快照里名单 ∩ curated = 0,没有要清的存量;生产未实测,若有靠 12 小时
# 刷新重建自愈;下次因别的原因递增时无需另行兑付。


def env_dir(base: Path, epoch: int) -> Path:
    return base.parent / f"{base.name}.{epoch}"


# P2 原型(伞票 #2195):ptr 文件按 stat 签名缓存。热路径上每个查询要读
# 若干次 ptr(段表 / 键库 / retention),py-spy 占热态 IP 约 9%、键约 48%。
# 生产里 ptr 切换永远走 _write_staged 的 os.replace(新 inode,签名必变),
# 所以签名没变 = 内容没变。数据目录在 mtime 精度粗于 1 秒的文件系统(FAT、
# 部分网络盘)上不适用。「新鲜文件不缓存」(mtime 距现在不到 _PTR_FRESH_NS)
# 是给测试里的就地 write_text 重写留的:刚写的文件每次真读、不进缓存;
# 缓存条目只可能在文件放过 20 ms 之后建立,之后的任何改写都会刷 mtime、
# 签名必变。线程安全:dict 的 get / set 在 GIL 下原子,最坏多读一次文件。
_PTR_CACHE: "dict[str, tuple]" = {}      # str(path) -> (st_ino, st_mtime_ns, st_size, value)
_PTR_FRESH_NS = 20_000_000               # 20 ms
_PTR_CACHE_MAX = 4096
_PTR_IGNORED_ERRNOS = (2, 20, 9, 40)     # ENOENT / ENOTDIR / EBADF / ELOOP:照 pathlib._IGNORED_ERRNOS


def _read_ptr_from_disk(p: Path) -> int | None:
    try:
        return int(p.read_text().strip())
    except (ValueError, OSError):     # exists→read 竞态: FileNotFound/Permission 不炸整批
        return None


def read_ptr(base: Path, *, _reader=None) -> int | None:
    # _reader:只给测试用的参数缝(#557 私名 patch 基线不许升),缺省 None
    # = 生产行为不变,走 _read_ptr_from_disk。
    p = ptr_path(base)
    if _reader is None:
        _reader = _read_ptr_from_disk
    try:
        st = os.stat(p)
    except OSError as e:
        # 不存在的判据照抄 pathlib 的 _IGNORED_ERRNOS:这些回 None(同旧
        # Path.exists() 语义);其他 OSError(例如 EACCES)照旧往外抛。
        if getattr(e, "errno", None) in _PTR_IGNORED_ERRNOS:
            return None
        raise
    key = str(p)
    sig = (st.st_ino, st.st_mtime_ns, st.st_size)
    hit = _PTR_CACHE.get(key)
    if hit is not None and hit[:3] == sig:
        return hit[3]
    value = _reader(p)
    # OCR-2199-1:None 不入缓存——瞬时读失败(EMFILE/EIO 等)若按签名
    # 钉死 None,故障解除后同一签名下永远读到 None,源被当成「未建库」。
    # 生产里 ptr 一定是合法整数,文件缺失已在 stat 处短路回 None,None
    # 进缓存没有性能价值,只剩把瞬时故障钉死的风险。
    if value is not None and time.time_ns() - st.st_mtime_ns >= _PTR_FRESH_NS:
        if len(_PTR_CACHE) >= _PTR_CACHE_MAX:
            _PTR_CACHE.clear()
        _PTR_CACHE[key] = (*sig, value)
    return value


def active_v4_data_files(sources) -> list[tuple[Path, int]]:
    """逐源解 v4 活动库 data.mdb,返回 (路径, 字节大小) 列表(#631)。

    「注册表源 → _lmdb_base → read_ptr → 纪元目录 → data.mdb」原本在
    缓存盘保温(ipdb._warm.v4_data_files)与量盘命令(ipdb._disk_tier.
    _v4_db_files)各写一遍,收拢到此单点防两边漂移。跳过规则:没有
    _lmdb_base 的源(非 LMDB 源)、ptr 读不出的源(None 或异常,两种
    都打一行日志:None 是 debug,异常是 warning)、data.mdb 不在/
    stat 失败的源,都不抛。按源名排序保顺序稳定。只收 v4(v6 族在
    _lmdb6_base,不经此处)。sources 必填:启用过滤由调用方自行做,
    本模块不认识注册表。"""
    out: list[tuple[Path, int]] = []
    for s in sorted(sources, key=lambda s: s.name):
        base = getattr(s, "_lmdb_base", None)
        if not base:
            continue
        base = Path(base)
        try:
            epoch = read_ptr(base)
        except Exception:
            logger.warning("active_v4_data_files: %s read_ptr failed, skipping",
                           getattr(s, "name", base), exc_info=True)
            continue
        if epoch is None:              # 还没建过库(同 read_ptr 缺 ptr 语义)
            logger.debug("active_v4_data_files: %s no ptr, skipping",
                         getattr(s, "name", base))
            continue
        f = env_dir(base, epoch) / "data.mdb"
        try:
            size = f.stat().st_size
        except OSError:
            continue
        out.append((f, size))
    return out


def parse_disjoint_sidecar(base: Path, current_epoch: int) -> bool | None:
    """epoch 绑定解析:None = 缺失/损坏/epoch 失配(不可信);否则 True/False 为 flag 值。"""
    try:
        epoch_s, flag_s = disjoint_path(base).read_text().split()
        if int(epoch_s) != current_epoch:
            return None
        if flag_s not in ("0", "1"):
            return None                 # 非 0/1 token(如 "3 2"):不可信,非 False
        return flag_s == "1"
    except (OSError, ValueError):
        return None


def read_disjoint_flag(base: Path, current_epoch: int) -> bool:
    """epoch 绑定:sidecar 描述的 epoch ≠ 当前 ptr → 保守嵌套(正确性要求,见 spec §3.1)。"""
    return parse_disjoint_sidecar(base, current_epoch) is True


def needs_convert(raw_path: Path, base: Path) -> bool:
    """物化谓词(ADR 0009):True = 该族必须重物化。

    三触发腿:ptr 缺失 ∨ .rev harvest 版本戳 ≠ 当前代码代(HARVEST_REV;
    代码变)∨ ptr mtime < raw mtime(数据变)。前两腿治「代码演进不
    bump mtime 的静默休眠」;mtime 腿保数据增量语义。存量族无 .rev =
    不匹配 → 一次重建自愈(#192 部署注记:首跑全量重建属预期)。
    """
    ptr = ptr_path(base)
    if not ptr.exists():
        return True
    try:
        if rev_path(base).read_text().strip() != str(HARVEST_REV):
            return True
    except OSError:                     # 缺失/不可读 = 不匹配,重建自愈
        return True
    return ptr.stat().st_mtime < raw_path.stat().st_mtime


def next_epoch(base: Path) -> int:
    prefix = base.name + "."
    best = 0
    if base.parent.exists():
        for child in base.parent.iterdir():
            name = child.name
            if not (child.is_dir() and name.startswith(prefix)):
                continue
            tail = name[len(prefix):].split(".")[0]   # strip ".new.<pid>"
            if tail.isdigit():
                best = max(best, int(tail))
    return best + 1


# 同进程同路径的只读 env 复用表(弱值):py-lmdb 禁止同路径双 handle,
# 而旧 env 已改为 refcount 释放(不显式 close,见 Source.rebuild docstring),
# 二次 load()/query 重试重开同一路径时会撞 "already open"。弱值保证不钉住
# 旧 epoch — 末个引用消失即随 refcount 一起回收。
# fork 语义:子进程继承本表的拷贝,但 handle 不跨进程共享 — pool 子进程
# 各自调 open_env_read,在自己的地址空间里建 handle/表项。
_OPEN_ENVS: "weakref.WeakValueDictionary[str, Any]" = weakref.WeakValueDictionary()
_OPEN_ENVS_LOCK = threading.Lock()

# #2116:「already open in this process」重试的退避表(公开名,测试可换短表)。
# 7 个间隔 / 8 次尝试,总等待 5.15 秒:重建提交流程的提交→删旧目录窗口
# 是毫秒级,5 秒量级足够等旧 env 放手,又不至于把查询线程挂太久。
# 私名探测串只认这一种错误;缺 data.mdb 等其它错误不重试、立刻抛。
ALREADY_OPEN_RETRY_DELAYS_S = (0.05, 0.1, 0.2, 0.4, 0.8, 1.6, 2.0)
_ALREADY_OPEN_MARK = "already open in this process"


def open_env_read(path: Path):
    """Query-side env: readonly + lock=False — the env is never written
    in place (rebuilds write a fresh epoch dir), so readers need no
    lock-file registration; safe across processes. Idempotent per path,
    but never resurrects an explicitly closed env.

    #2116:同进程「already open in this process」撞锁时按公开退避表
    ALREADY_OPEN_RETRY_DELAYS_S 重试(共 8 试 / 约 5.15 秒)。根因:重建
    提交新纪元并删旧目录后,另一源留下的旧 env 名下 lock.mdb 的 inode
    被新纪元目录复用,py-lmdb 以路径字符串判重,误报「本进程已打开」;
    等旧 env 被引用放手(配合 _strkeys.release_stale_key_envs)后即可
    打开。重试只认这一种错误;sleep 在 _OPEN_ENVS_LOCK 之外(持锁睡眠
    会把无关源的 open_env_read 全堵住——test_unrelated_open_not_
    blocked_while_retrying 让主线程真在退避等 B,另一线程在 0.4 秒那
    档退避睡里开 A2,断言不被拖住)。重试耗尽:先经
    _live_envs_whose_dir_is_gone 出一条 WARNING(带 "gave up on" 和
    线索路径),再把最后一次的原始异常原样抛出(不换型、不包一层)。"""
    key = str(path)
    last_err: "lmdb.Error | None" = None
    for attempt in range(len(ALREADY_OPEN_RETRY_DELAYS_S) + 1):
        if attempt:
            time.sleep(ALREADY_OPEN_RETRY_DELAYS_S[attempt - 1])
        try:
            env = _open_env_read_once(key)
            _OPEN_ENVS[key] = env
            # 新 handle 必失效旧句柄缓存:同路径旧 env 实例(已显式 close 或被
            # GC)名下的 payloads 句柄绑旧实例,跨实例使用报 "belongs to another
            # environment" —— 评审遗留 #1 的完整形态(GC 路径同样中招)。
            _PAYLOAD_DB_CACHE.pop(key, None)
            _payloads_db(env)   # txn 外预热字典句柄(跨 txn 可复用;NotFound 缓存 None)
            return env
        except lmdb.Error as e:
            if _ALREADY_OPEN_MARK not in str(e):
                raise                       # 缺 data.mdb 等其它错:立刻抛,不重试
            last_err = e
    assert last_err is not None             # 循环走满必带最后一次错误
    with _OPEN_ENVS_LOCK:
        gone = _live_envs_whose_dir_is_gone()
        logger.warning(
            "open_env_read(%s) gave up on 'already open in this process' "
            "after %d tries / %.2fs; live envs whose dir is gone: %r",
            key, len(ALREADY_OPEN_RETRY_DELAYS_S) + 1,
            sum(ALREADY_OPEN_RETRY_DELAYS_S), gone)
    raise last_err


def _open_env_read_once(key: str):
    """open_env_read 的单次尝试体(#2116 拆出):持锁复用/重开一个
    只读 env;「already open」错误交给外层退避循环。"""
    with _OPEN_ENVS_LOCK:
        env = _OPEN_ENVS.get(key)
        if env is not None:
            try:
                env.info()                     # closed env 在此报错
                return env
            except lmdb.Error:
                pass                            # 已显式 close:重开新 handle
        # readahead=False(= MDB_NORDAHEAD,#361):查询侧是 4KB 单点随机读,
        # 内核 mmap 预读每缺页最多拉 128-512KB,冷查读放大 11-37×
        # (dev/readamp_probe.py 实测:每查询盘读嵌套库 36.1KB→3.2KB、
        # disjoint 库 196.5KB→5.3KB;生产 964MB 小机冷查 15-30ms/IP、
        # 盘读 1-2MB/IP 即此根因)。只关查询侧:rebuild_lmdb 写侧 staging
        # 的 lmdb.open(rebuild 期 detect_disjoint 自检扫描同 env)与提交前
        # rewrite 重开的 lmdb.open 是顺序读,预读有益,保留默认;连带面
        # backfill_disjoint 一次性 CLI 全键扫描,非生产热路径,可承受。
        env = lmdb.open(key, readonly=True, lock=False, subdir=True,
                        readahead=False,
                        max_dbs=2)   # pidx + payloads;键库这边 = revindex + templates(ADR 0031)
        return env


def _live_envs_whose_dir_is_gone() -> "list[str]":
    """#2116 诊断:#_OPEN_ENVS 里还活着、而其纪元目录已不存在的路径。
    调用前提:已持有 _OPEN_ENVS_LOCK(只在 open_env_read 的放弃分支调,
    先 list(_OPEN_ENVS) 快照再逐个探活,探活/存在性检查都不抛)。"""
    gone: "list[str]" = []
    for k, env in list(_OPEN_ENVS.items()):
        try:
            env.info()                      # 已 close 的项跳过
        except lmdb.Error:
            continue
        try:
            if (Path(k) / "data.mdb").exists():
                continue                    # 目录还在:不算线索
        except OSError:
            pass
        gone.append(k)
    return gone


def close_read_envs() -> int:
    """显式关闭本进程经 open_env_read 打开的全部读环境,返回关闭数(#909)。

    为什么要有这个口:open_env_read 的复用表按设计「不显式 close,靠
    refcount/GC 回收」(_OPEN_ENVS 表注),进程常驻时只读句柄一直挂着——
    生产没问题,测试进程却会撞 py-lmdb 的同进程禁双开:谁先用普通
    lmdb.open 打开同一路径(tests/sources/test_dedup_ratio_inline_gate
    的 _epoch_ratio 体检就是这么读真数据的),就报 "already open in
    this process"(#906 CI 实锤)。根因另一层(测试注册表路径冻在真
    backend/data)已由 conftest 顶部兜底修(tests/conftest.py 顶部);
    本口是句柄层兜底 + 生产卫生:lifespan shutdown 调它(backend/startup.py
    的 lifespan finally),退出前释放 mmap 句柄。
    调用前提:在途查询已排空——查询线程还握着 env 时显式 close 是
    _base.py:360-368 记载的文档化段错误/异常路径。uvicorn 缺省停机序
    (先排空连接与任务再进 lifespan shutdown)满足此前提;设了
    --timeout-graceful-shutdown 的部署不保证在途线程被等完。本口是仓内
    「旧 env 不显式 close」约定(_base.py:360-368)的唯一例外,仅限
    进程退出前的整表关闭,不供运行期逐条回收用。
    只关本表登记的读环境;rebuild 写侧 staging 的 lmdb.open 不经本表,
    不受影响。fork 子进程各自建表(handle 不跨进程共享,_OPEN_ENVS 表
    注),父进程关闭不影响子进程。循环体与 open_env_read 的复活路径同
    款探针:env.info() 判活后才 close,只计真正关掉的——表里仍被强
    引用的已关项(py-lmdb close 幂等,再 close 不抛)不会虚增计数。"""
    with _OPEN_ENVS_LOCK:
        n = 0
        for env in list(_OPEN_ENVS.values()):
            try:
                env.info()              # 探针:已 close 的 env 抛 lmdb.Error
                env.close()
                n += 1
            except lmdb.Error:
                pass                    # 已被别处 close:跳过,不计数
        _OPEN_ENVS.clear()
        # payloads 命名库句柄绑在已关 env 实例上,整体作废;下次
        # _payloads_db 对新 env 重开(open_env_read 重开路径也会逐键
        # pop,这里整表清一次防「同路径未重开就取旧句柄」的面)。
        _PAYLOAD_DB_CACHE.clear()
        return n


def cleanup_stale(base: Path) -> None:
    """Startup cleanup: drop crash-leftover ``.new.*`` dirs and epoch dirs
    not referenced by ptr. Also sweeps crash-leftover staged sidecar
    *files* ``<base-prefixed>*.new.<digits>`` (#1939). With no ptr (never
    built / first boot after wipe) leave epoch dirs alone — next rebuild
    continues from max+1."""
    import os
    import re
    import shutil
    if os.environ.get("IP_RADAR_POOL_CHILD"):
        # pool 子进程(_batch_pool._init_worker 设此旗标):staging 目录
        # 属主是主进程的在途 rebuild,懒孵化的 worker 首次批查询即会走到
        # 这里 — rmtree 等于杀掉在途重建。启动清理只由主进程负责。
        return
    parent = base.parent
    if not parent.exists():
        return
    live = read_ptr(base)
    prefix = base.name + "."
    children = [c for c in parent.iterdir()
                if c.is_dir() and c.name.startswith(prefix)]
    names = {c.name for c in children}
    # .cmp 的去留先在快照上判(评审 P2-6,#1866:收尾从几秒的压实拷贝
    # 换成几分钟的按键序重写,在途重写的 .cmp 被这里误删 = 整次重建白
    # 做)。判据 = 属主暂存(name 去 ".cmp" 后缀)在不在本轮快照里:
    # 在(活的在途重写)→ 不碰;不在(进程已死)→ 崩溃残留,删。先
    # 判后删,避免同一轮里先清掉属主暂存、又据已删状态把 .cmp 误判成
    # 残留的顺序依赖。崩溃残留跨一轮:本轮暂存照删、.cmp 留到该 base
    # 的下一次 cleanup_stale(load() / load_v6_side_state / 启动注册表 /
    # face_compare)才清,期间多占一份盘(评审 P2-4)。drop_staging
    # (车道失败终态、子进程确认结束后)不受此限,见那边的注释。
    cmp_keep = {n for n in names if n.endswith(".cmp")
                and n[:-len(".cmp")] in names}
    for child in children:
        name = child.name
        tail = name[len(prefix):]
        parts = tail.split(".")
        if parts[-1].isdigit() and len(parts) >= 2 and parts[-2] == "new":
            # #2001:删前先探活(os.kill(pid, 0) 只探活,不投递任何信号)。
            # 活 pid 的暂存目录是别的进程的在途重建,rmtree 等于杀掉它
            # —— pool 子进程豁免(_batch_pool._init_worker)早已承认这个
            # 危害,但防线此前只盖了 pool 一种子进程;dbip_city 12-24
            # 暂存消失案(facts-dbip-seal)里这个分支零日志,所有应用内
            # 路径的不在场证明只能靠「无痕」反推,与「应用外删除」在证据
            # 上不可区分。PermissionError 也归活:进程存在,只是属主不同
            # (宁少删)。死 pid = 崩溃残留,照删口径不变,但留一行删除
            # 日志留证据。pid 会复用(容器重启从 1 重排、线程 TID 同池):
            # 崩溃残留的小号暂存可能撞上活线程 → 残留暂留(有界:`_Lane`
            # 同 pid 自清、`drop_staging` 失败终态无条件删、启动早于计数
            # 走到的残留会被清),每 boot 一条 WARNING 即发现渠道。
            pid = int(parts[-1])
            dead = False
            try:
                os.kill(pid, 0)
            except ProcessLookupError:
                dead = True
            except PermissionError:
                pass                          # 进程存在,属主不同:归活
            if dead:
                shutil.rmtree(child, ignore_errors=True)
                logger.info("cleanup_stale %s: removed stale staging dir %s "
                            "(pid %d dead)", base.name, child, pid)
            else:
                logger.warning(
                    "cleanup_stale %s: staging dir %s owned by live pid %d, "
                    "skipping (#2001)", base.name, child, pid)
            continue
        if tail.endswith(".cmp"):
            if name in cmp_keep:
                continue
            shutil.rmtree(child, ignore_errors=True)
            continue
        if parts[0].isdigit():
            epoch = int(parts[0])
            if live is not None and epoch != live:
                shutil.rmtree(child, ignore_errors=True)
            continue
        if (len(parts) == 2 and parts[0] == "flat" and parts[1].isdigit()
                and live is not None and int(parts[1]) != live):
            # 扁平读派生件旧纪元(#2195 N2,评审 P0-1):与主库纪元分支同
            # 判,并进本已存在的 children 扫描,不给未勾选源加任何额外
            # 系统调用;扁平暂存 <base>.flat.<n>.new.<pid> 由上方
            # .new.<pid> 探活分支同律处理(名字同前缀族),不再单扫一遍。
            shutil.rmtree(child, ignore_errors=True)
    # #1939:_write_staged 在换名前进程被杀(SIGKILL/OOM,异常路径的
    # 自清管不到)会留下 `<sidecar>.new.<pid>` 文件。按同一形制补扫:
    # 只认普通文件、名字全匹配 `*.new.<纯数字>`(后缀必须整段纯数字,
    # `x.new.abc` / `x.new.12.bak` / `x.new.` 都不算)、且带本 base 前缀
    # ——别的 base 的暂存件归各自的 cleanup_stale,别的一律不碰。删前
    # 先把清单记日志,留运维可回算的删除证据。
    stale_files = sorted(
        c for c in parent.iterdir()
        if c.is_file() and c.name.startswith(prefix)
        and re.fullmatch(r".*\.new\.[0-9]+", c.name))  # pid 是 ASCII 数字
    if stale_files:
        logger.info("cleanup_stale %s: removing staged sidecar files: %s",
                    base.name, ", ".join(c.name for c in stale_files))
        for c in stale_files:
            # 删不掉只告警不抛:load() 在查询路径上,一个删不掉的暂存
            # 件不能让整个 load() 抛错(评审 P2-3;与上方 rmtree 的
            # ignore_errors 同口径)
            try:
                c.unlink(missing_ok=True)
            except OSError:
                logger.warning("cleanup_stale %s: failed to remove %s",
                               base.name, c.name)


def drop_staging(base: Path) -> int:
    """定点暂存清扫(#478 返工裁决,评审建议 6 延伸):只删 crash-leftover
    形态的 ``.new.<pid>`` 暂存与 ``.cmp`` 临时目录,永不动纪元目录与
    ptr/sidecar —— 只 ``.new.<pid>`` 一段与 cleanup_stale 同判定(字面
    同式,防止两处判定漂移;cleanup_stale 另有 #1939 加的文件段,用
    正则,这里不扫文件),唯 ``os.kill`` 探活一段有意分歧:这里不探活
    ——调用前提是子进程已确认结束(见下),再探只会把「确认死」改写成
    「探一遍」;``.cmp`` 与纪元分支的判定不同(见下),
    区别在不碰 ``parts[0].isdigit()`` 的纪元分支。.cmp 这里
    无条件删(评审 P2-6 与 cleanup_stale 的差异是有意的):调用方 =
    子进程重建车道在取消/停顿/读事故/管道异常四个失败终态、确认子进程
    结束后调用(SourceBase.drop_staging),确认结束 = 没有在途重写,
    它的 .cmp 必是残留。反复停顿会每次换 pid 留一个大
    暂存,原口径要等下次成功重建后的 load() 或重启才清,小机 40G 盘会
    被占满。IP_RADAR_POOL_CHILD 下不做(同 cleanup_stale 的理由:pool
    worker 懒孵化看到的暂存可能是主进程在途重建)。返回删除的目录数
    (供车道日志;ignore_errors 已吞 IO 错,故计数只含真删掉的)。
    """
    if os.environ.get("IP_RADAR_POOL_CHILD"):
        return 0
    import shutil
    parent = base.parent
    if not parent.exists():
        return 0
    prefix = base.name + "."
    n = 0
    for child in parent.iterdir():
        name = child.name
        if not (child.is_dir() and name.startswith(prefix)):
            continue
        tail = name[len(prefix):]
        parts = tail.split(".")
        if tail.endswith(".cmp") or (
                parts[-1].isdigit() and len(parts) >= 2 and parts[-2] == "new"):
            shutil.rmtree(child, ignore_errors=True)
            if not child.exists():
                n += 1
    return n


def load_v6_side_state(base: Path) -> tuple[object | None, bool, int, int]:
    """v6 族 sidecar 解析单源点(#243,2026-10-30):ptr 缺失 = 无 v6 数据,
    不是错误;旧数据目录(无 v6 sidecar)静默零态。返回 (reader6,
    disjoint6, count6, covered_v6_nets) — 三个消费方(IpListSource/ipinfo_lite/
    Source 经 #248 SourceBase 底座)的 _load_v6_side 均已收敛到本单源点。
    副作用调用序照旧拷贝:read_disjoint_flag 先于
    open_env_read。"""
    cleanup_stale(base)
    e6 = read_ptr(base)
    if e6 is None:
        return None, False, 0, 0
    disjoint6 = read_disjoint_flag(base, e6)
    reader6 = open_env_read(env_dir(base, e6))
    cp6, vp6 = count_path(base), cov_path(base)
    count6 = int(cp6.read_text().strip()) if cp6.exists() else 0
    covered_v6_nets = int(vp6.read_text().strip()) if vp6.exists() else 0
    return reader6, disjoint6, count6, covered_v6_nets


def cleanup_legacy_mmdb(base: Path) -> None:
    """迁移一次性清理:删 MMDB 时代旧命名孤儿文件。

    旧布局 <filename>.mmdb / <filename>.count / <filename>.cov(不带 .lmdb
    段)在 LMDB 迁移后无人再读写,永留 data 目录。精确名构造而非 glob
    通配,保证绝不误删 <filename>.lmdb.count 等新 sidecar(ptr/epoch 目录
    亦不在目标内)。base = <filename>.lmdb(两个 Source 基类的构造契约)。
    """
    if not base.name.endswith(".lmdb"):
        return
    stem = base.name[: -len(".lmdb")]
    for suffix in (".mmdb", ".count", ".cov"):
        (base.parent / (stem + suffix)).unlink(missing_ok=True)


def initial_map_size(base: Path) -> int:
    cp = count_path(base)
    if cp.exists():
        try:
            return max(DEFAULT_MAP_SIZE, int(cp.read_text().strip()) * BYTES_PER_RECORD_EST)
        except ValueError:
            pass
    return DEFAULT_MAP_SIZE


def _write_staged(path: Path, text: str, *, replace: bool = True) -> Path:
    """Atomically update ``path``: write staging file + fsync (so a replace
    never exposes torn bytes), then os.replace into place. #1939: on any
    failure the staging file is unlinked before the exception propagates —
    no ``*.new.<pid>`` residue; the success path issues the same syscalls
    in the same order as before, bytes unchanged. ``replace=False`` is only
    for the multi-sidecar commit lane (sidecars first, ptr LAST; the lane
    cleans its own staged list in a ``finally``) — it gets the old
    stage-only behavior and returns the staged path."""
    staged = path.parent / (path.name + f".new.{os.getpid()}")
    try:
        with open(staged, "w") as f:
            f.write(text)
            f.flush()
            os.fsync(f.fileno())
        if replace:
            os.replace(staged, path)
    except BaseException:
        # #1939:写出或换名任一步失败,清掉自己的暂存件再原样上抛;
        # unlink 自己的 OSError 吞掉,不能盖掉原异常(评审 P2-1)
        try:
            staged.unlink(missing_ok=True)
        except OSError:
            pass
        raise
    return path if replace else staged


Auto = object()  # covered=Auto 哨兵:写库循环内统计覆盖数(见 rebuild_lmdb docstring)


# ── 收尾统一:按键序重写(#1866,R9 / ADR 0031 决策三)──────────────
# 两种写法(legacy 乱序插入 / batched 追加)的收尾统一成同一个实现:
# 游标按键序读暂存环境 → putmulti(append=True) 写进新环境。游标给出
# 的顺序就是有序,追加写落到新环境里叶页是满的(87–93%,今天压实拷贝
# 搬过去的半满叶页 35–74%);新环境只装活数据,drop 掉的 pidx 空页不
# 存在;payloads 登记键最后才入库,不再挡住首字节比它小的键。于是
# legacy 不再需要压实拷贝,batched 不再把 pidx 空页留在文件里——
# 「字典化源不许用 batched」的前提消失,#704 时代的字典化白名单
# 退役(名字已随常量删除,不再出现在代码里;历史见 _base.py 淘汰注释)。批接口用 putmulti 而不是逐行 put 是为了速度(816 万行逐条调
# Python 接口慢一倍以上);代价是 lmdb 3.0.0 的 putmulti 遇乱序会静默
# 丢行、只让返回的两个数不相等,所以返回值断言 + 行数核对 + .count
# 对账(audit-lmdb-writes.md 门槛)三道都要在。
_REWRITE_BATCH_ROWS = 100_000
# 批上限同时按行数和字节数卡:行值有大到 3 万多字节的(offensive_
# agency 实测 36,954 字节,设计稿 §3.3),只按行数卡会把一批撑到几个 GB。
_REWRITE_BATCH_BYTES = 32 << 20
# 新环境映射一次给足:暂存环境实际占用页 × 页大小上浮 15%;低估靠
# _rewrite_grow_map 翻倍重试(本票不加上限,_lmdb.py 今天也没有映射
# 上限常量)。
_REWRITE_MAP_HEADROOM = 1.15


def _rewrite_grow_map(env) -> None:
    """重写收尾的「写满翻倍」:与 _strkeys._grow_map 同形但无上限——
    要装的数据刚核过行数,翻倍总会够。lmdb 2.x(cffi)方法名
    set_mapsize,新别名 set_map_size,两版都在时优先新名。"""
    setter = getattr(env, "set_map_size", None)
    if setter is None:
        setter = env.set_mapsize
    setter(env.info()["map_size"] * 2)


def _rewrite_put_batch(dst, batch, db, *, what: str, base_name: str,
                       batch_no: int) -> None:
    """一批追加写 + 两道纪律(audit-lmdb-writes.md 门槛):
    ① 返回值断言:putmulti 返回的 (consumed, added) 必须 = (批条数,
    批条数),不等 = 乱序静默丢行,抛(带源名、批号、三个数);
    ② MapFullError 在 with 块**外面**接:事务随 with 块中止,不能从被
    中止的事务里续写,_rewrite_grow_map 翻倍后同一批从头重写。"""
    while True:
        try:
            with dst.begin(write=True) as dtxn:
                dcur = dtxn.cursor(db=db)
                consumed, added = dcur.putmulti(batch, append=True)
            break
        except lmdb.MapFullError:
            _rewrite_grow_map(dst)
    if (consumed, added) != (len(batch), len(batch)):
        raise RuntimeError(
            f"sorted rewrite {base_name}: {what} batch #{batch_no} "
            f"putmulti consumed={consumed} added={added} "
            f"expected=({len(batch)}, {len(batch)})")


def _assert_entry_counts(src, dst, src_pay, dst_pay, base_name: str) -> None:
    """行数核对:新环境行数 = 暂存环境行数(两侧含描述符键的口径一致),
    字典化时载荷条数相等;不等 = 有行被静默丢,抛。"""
    if dst.stat()["entries"] != src.stat()["entries"]:
        raise RuntimeError(
            f"sorted rewrite {base_name}: entry count mismatch "
            f"dst={dst.stat()['entries']} src={src.stat()['entries']}")
    if src_pay is not None:
        with src.begin() as t:
            src_n = t.stat(db=src_pay)["entries"]
        with dst.begin() as t:
            dst_n = t.stat(db=dst_pay)["entries"]
        if dst_n != src_n:
            raise RuntimeError(
                f"sorted rewrite {base_name}: payloads count mismatch "
                f"dst={dst_n} src={src_n}")


def _seal_sorted_rewrite(staging: Path, target: Path, stage) -> None:
    """收尾统一实现(#1866):按键序把暂存环境重写进 .cmp 新环境,再
    改名。两个清扫器认 .cmp 后缀(prune 与 cleanup_stale),拼法与
    压实拷贝时代一致。行值原样拷、一个字节不改;正确性由批返回值
    断言 + 行数核对保证;失败退路(R-C1 路 A)在调用方 seal。
    .cmp 目录在成功、失败两条路径上都不残留:成功被 rename 走,失败
    在 except 里删。"""
    cmp_dir = staging.parent / (staging.name + ".cmp")
    base_name = target.name.rsplit(".", 1)[0]   # 剥纯数字纪元尾段回源名
    src = dst = None
    try:
        shutil.rmtree(cmp_dir, ignore_errors=True)
        cmp_dir.mkdir(parents=True)
        src = lmdb.open(str(staging), readonly=True, lock=False,
                        subdir=True, max_dbs=2)
        used = (src.info()["last_pgno"] + 1) * src.stat()["psize"]
        map_size = max(DEFAULT_MAP_SIZE, int(used * _REWRITE_MAP_HEADROOM))
        dst = lmdb.open(str(cmp_dir), map_size=map_size, subdir=True,
                        writemap=False, sync=False, metasync=False,
                        max_dbs=2)
        if stage is not None:
            stage("rewrite")
        # 主库行:一个只读事务、一个游标,按键序走。只拷数据行——键是
        # PAYLOADS_NAME / PIDX_NAME 的跳过(它们是子库登记键,不是数据;
        # 拷过去会把子库的登记项写成普通数据),其余键宽必须在
        # _DATA_KEY_WIDTHS 里,不认识的东西不能静默拷。
        batch: list = []
        batch_bytes = 0
        batch_no = 0
        with src.begin() as stxn:
            scur = stxn.cursor()
            for k, v in scur:
                if k in (PAYLOADS_NAME, PIDX_NAME):
                    continue
                if len(k) not in _DATA_KEY_WIDTHS:
                    raise RuntimeError(
                        f"sorted rewrite {base_name}: unexpected main-db "
                        f"key width {len(k)}")
                batch.append((k, v))
                batch_bytes += len(k) + len(v)
                if (len(batch) >= _REWRITE_BATCH_ROWS
                        or batch_bytes >= _REWRITE_BATCH_BYTES):
                    batch_no += 1
                    _rewrite_put_batch(dst, batch, None, what="main",
                                       base_name=base_name,
                                       batch_no=batch_no)
                    batch = []
                    batch_bytes = 0
        if batch:
            batch_no += 1
            _rewrite_put_batch(dst, batch, None, what="main",
                               base_name=base_name, batch_no=batch_no)
            batch = []
        # pidx 子库在 _commit_lane 第一步已 drop,收尾时不该有;还在 =
        # drop 没生效,抛而不是默默拷过去。
        try:
            src.open_db(PIDX_NAME, create=False)
        except lmdb.NotFoundError:
            pass
        else:
            raise RuntimeError(
                f"sorted rewrite {base_name}: staging still has a pidx "
                f"sub-db (drop in _commit_lane did not take effect)")
        # 载荷子库:主库行全写完之后再 open_db(create=True) 登记——
        # 登记键最后才入库,不再挡住首字节比它小的键。源无 payloads 库
        # (NotFoundError)= 内联族,跳过。
        try:
            src_pay = src.open_db(PAYLOADS_NAME, create=False)
        except lmdb.NotFoundError:
            src_pay = None
        if src_pay is not None:
            dst_pay = dst.open_db(PAYLOADS_NAME, create=True)
            pay_no = 0
            with src.begin(db=src_pay) as stxn:
                for k, v in stxn.cursor():
                    batch.append((k, v))
                    batch_bytes += len(k) + len(v)
                    if (len(batch) >= _REWRITE_BATCH_ROWS
                            or batch_bytes >= _REWRITE_BATCH_BYTES):
                        pay_no += 1
                        _rewrite_put_batch(dst, batch, dst_pay,
                                           what="payloads",
                                           base_name=base_name,
                                           batch_no=pay_no)
                        batch = []
                        batch_bytes = 0
            if batch:
                pay_no += 1
                _rewrite_put_batch(dst, batch, dst_pay, what="payloads",
                                   base_name=base_name, batch_no=pay_no)
        # 行数核对:不等 = 有行被静默丢,抛(见 _assert_entry_counts)。
        _assert_entry_counts(src, dst, src_pay,
                             dst_pay if src_pay is not None else None,
                             base_name)
        dst.sync(True)
        src.close()
        src = None
        dst.close()
        dst = None
        # 删暂存必须在改名成功之后(评审 P1-1,#658 F1 同形):先删
        # staging 再改名,改名一失败 except 把核过行数的 .cmp 一并删掉,
        # 调用方回退的 os.rename(staging, target) 必然 FileNotFoundError
        # ——两份都没了。改名成功后暂存才成垃圾,删掉安全。
        if stage is not None:
            stage("rename")
        os.rename(cmp_dir, target)
        shutil.rmtree(staging, ignore_errors=True)
    except Exception:
        # 任何异常:关环境、删半成品 .cmp,再往外抛(退路在调用方)。
        if src is not None:
            src.close()
        if dst is not None:
            dst.close()
        shutil.rmtree(cmp_dir, ignore_errors=True)
        raise


class WriteMode(Protocol):
    """写法接缝的显式接口(#658 PR3b):两个实现(LegacyWriteMode /
    BatchedWriteMode)= 真接缝,接口面必须显式(评审 PR3a 记一笔第 3 条)。
    六个方法签名 = LegacyWriteMode 原样;put_batch 的 keyword-only
    sorted_input 由 rebuild_lmdb 传(rebuild_lmdb 的 records_sorted 参数,
    #658 PR3b),声明输入有序的源(BatchedWriteMode)据此走追加写。
    """

    def open(self, staging: Path, map_size: int,
             intern_payloads: bool) -> tuple: ...

    def put_batch(self, txn, batch, pidx_db, pay_db, next_id: int, *,
                  sorted_input: bool = False) -> int: ...

    def sync(self, env) -> None: ...

    def count_keys(self, env, intern_payloads: bool) -> int: ...

    def seal(self, staging: Path, target: Path, stage) -> None: ...

    def abort(self, env, staging: Path) -> None: ...


class LegacyWriteMode:
    """「怎么写一个纪元」的六步收在一处(#658 PR3a 抽接缝)。

    open / put_batch / sync / count_keys / seal / abort 六个方法各自 =
    rebuild_lmdb 原来内联的同段代码原样搬入;唯一差别:put_batch 经返回
    值交回 next_id,扩映射重试后 ref_id 不再跳号(语义等价:失败事务的
    pidx / payloads / 主库写入全回滚,重试同批从头再分)。写法集中
    一处,#658 第三张要在这里换第二种写法(小批量提交型),本票行为
    不变——五个源的重建产物逐字节相同是验收门(出处:设计草案
    658-第三张定稿 §3)。
    """

    # 打开参数提成类属性(#1978):要「每批提交自动落盘」的源用子类
    # SyncedLegacyWriteMode 只覆写这三个开关,其余行为一字不变。
    _OPEN_FLAGS = dict(sync=False, metasync=False, map_async=True)

    def open(self, staging: Path, map_size: int,
             intern_payloads: bool) -> tuple:
        # 构建期免刷盘(mdb_load -Q quick mode 同构):staging env 是一次性的,
        # 崩溃/断电残留即垃圾(cleanup_stale 清 .new.*),ptr 从不指向它 — 每 batch
        # 同步 fsync 是纯浪费的持久化。耐久性由提交段 sync(True) 在 close+rename
        # 前一次保证,commit 不变量(sidecar→ptr 顺序)不变。勿"修复"回默认刷盘。
        # 要每批提交自动落盘的源用 SyncedLegacyWriteMode(#1978)。
        env = lmdb.open(str(staging), map_size=map_size, writemap=True,
                        subdir=True, max_dbs=3, **self._OPEN_FLAGS)
        # 不字典化时两个命名库一个都不能 open_db(#658):open_db 即在主库
        # 键空间留 8 字节描述符键,entries/对拍/逐键扫描都要为它多一处特判。
        pidx_db = pay_db = None
        if intern_payloads:
            pidx_db = env.open_db(PIDX_NAME)      # 写侧反查 payload→ref_id(提交前 drop)
            pay_db = env.open_db(PAYLOADS_NAME)   # 值字典 ref_id→payload(随主库提交)
        return env, pidx_db, pay_db

    def put_batch(self, txn, batch, pidx_db, pay_db, next_id: int, *,
                  sorted_input: bool = False, ip_version: int = 4) -> int:
        """写完一批,返回 ref_id 分配器新值(字典化分支会推进)。

        sorted_input(#658 PR3b):调用方声明输入按键有序。本写法是
        writemap 随机插入,对键序不敏感,忽略该声明——参数只为与
        WriteMode 协议(两个实现经同一接缝可换)签名对齐。
        ip_version(#1866 PR-3):行值首字节兼族标识,二进制行需要;
        JSON 时代行格式族无关,此参缺省 4。批记录 = 五元组
        (键, end_int, 载荷, 可推导尾部, 未剥载荷)——尾部/未剥载荷
        由写库循环给(I-P3 起 _strip_derivable 产物;空尾 = b""/None)。
        """
        # 分支条件 pidx_db 非 None ⇔ intern_payloads(由 open 两个命名库
        # 同开同 None 保证),与搬出前的闭包变量同判。
        if pidx_db is not None:
            for k, end_int, payload, tail, full in batch:
                if full is not None and full == payload:
                    # 回落行(I-P3):可推导字段值非字符串,没剥成——
                    # 写 JSON 行、载荷原样、不进字典(二进制行读侧会把
                    # None 填成规范串,回落行不能装;标记约定见
                    # _strip_derivable)。epoch 均匀性不受影响:判别是
                    # 「引用行 vs 内联行」,JSON 行由首字节直接分派。
                    txn.put(k, _encode_value_inline(end_int, full))
                    continue
                # 字典化:payload 首见入典(pidx 反查 + payloads 本体),
                # 已见则复用其 ref_id;写入值一律 encode_value_ref
                # 编码(写侧无裸标量 evidence,天然隔离读侧判定)
                hit = txn.get(_pidx_key(payload), db=pidx_db)
                if hit is not None and hit[8:] == payload:
                    pid = hit[:8]
                else:
                    pid = next_id.to_bytes(8, "big")
                    txn.put(_pidx_key(payload), pid + payload,
                            db=pidx_db)
                    txn.put(pid, payload, db=pay_db)
                    next_id += 1
                txn.put(k, encode_row_ref(
                    end_int, int.from_bytes(pid, "big"),
                    ip_version=ip_version, tail=tail))
        else:
            # 不字典化(#658):证据内联进主库值,pidx 随机序
            # 反查树零写入;键序插入使写盘 ≈ 产物(放大 ≈ 1)。
            for k, end_int, payload, tail, full in batch:
                if full is not None and full == payload:
                    # 回落行(I-P3):同字典化分支的约定——JSON 行、
                    # 载荷原样、不带尾部(二进制行读侧会把 None 占位
                    # 填成规范串,非串原值 / 缺键形状装不住;标记约定
                    # 见 _strip_derivable;review-1942-r2 N1)。
                    txn.put(k, _encode_value_inline(end_int, full))
                    continue
                txn.put(k, encode_row_inline(
                    end_int, payload, ip_version=ip_version,
                    tail=tail, full_payload_bytes=full))
        return next_id

    def sync(self, env) -> None:
        env.sync(True)

    def count_keys(self, env, intern_payloads: bool) -> int:
        # DQ-2:count sidecar 从提交 env 的主库键数回写。stat()["entries"] 数
        # 主库(含 payloads 命名库描述符键 —— pidx 已 drop,主库内恰余 1 个
        # 命名库键,与 detect_disjoint 跳过 PAYLOADS_NAME 同口径),减 1 即纯
        # 数据键数;本地实测与跳过描述符键的全键游标逐位一致。流式行数 n 在
        # 重复行/同起点碰撞下 > 键数(tor_exits 实测 3328 行 vs 1431 键,
        # 57% 虚高)。
        # 不字典化时主库没有 payloads 描述符键,entries 即纯数据键数,不减 1
        # (#658:减了会让 .count 恒少 1,test_count_sidecar_invariant 红)。
        return env.stat()["entries"] - (1 if intern_payloads else 0)

    def seal(self, staging: Path, target: Path, stage, *,
             rewrite=None) -> None:
        # 收尾 = 按键序重写(#1866,R9 / ADR 0031 决策三,与
        # BatchedWriteMode.seal 共用 _seal_sorted_rewrite):替代压实拷贝
        # ——压实按页原样搬,乱序插入留下的半满叶页搬过去还是半满;重写
        # 让新环境叶页是满的。失败退路(R-C1 路 A):重写只省盘、不是
        # 正确性门槛(正确性由行数核对与 .count 对账保证),删半成品
        # .cmp、WARNING 带源名和异常全文、退回直接改名(产物与旧 batched
        # 产物一样正确只是大,下次重建自然再走重写);改名再失败则
        # raise from 成链,两个 traceback 都可见(F1 #658 同纪律)。
        # rewrite 参数 = 测试缝(#1754 先例):缺省 None = 生产行为不变。
        base_name = target.name.rsplit(".", 1)[0]   # 剥纯数字纪元尾段回源名
        try:
            (rewrite or _seal_sorted_rewrite)(staging, target, stage)
        except Exception as rewrite_err:
            logger.warning("rebuild %s: sorted rewrite failed, fell back to "
                           "plain rename: %s", base_name, rewrite_err,
                           exc_info=rewrite_err)   # 带栈,只文本不知错在哪行
            try:
                if stage is not None:
                    stage("rename")
                os.rename(staging, target)   # 重写失败退回直改名(只少省盘,不伤正确性)
            except Exception as rename_err:
                raise rename_err from rewrite_err

    def abort(self, env, staging: Path) -> None:
        """弃提交善后:关 env、删 staging(旧 epoch/ptr 原样)。"""
        env.close()
        shutil.rmtree(staging, ignore_errors=True)


class SyncedLegacyWriteMode(LegacyWriteMode):
    """legacy 写法 + 暂存库每批提交自动落盘(#1978,裁 R3=(a))。

    只覆写 open 的三个开关(sync=True / metasync=True / map_async=False),
    其余五步原样继承——建出的库与 LegacyWriteMode 逐字节相同
    (test_batched_write_mode_guard.test_legacy_synced_matches_legacy_bytes
    钉平)。为什么:LegacyWriteMode.open 的注释写「每 batch 同步 fsync 是
    纯浪费的持久化」「勿修复回默认刷盘」,那是从耐久性看的——staging 是
    一次性产物,崩溃即弃。这里反向取舍:预算线(#1973 K3′)把暂存库的
    文件脏页也算进不可回收内存,而 writemap 脏页随内核写回时机在
    117–298 MB 间摆动(两轮真数据实测,#1978 设计稿 §2.2 (4)/(6));
    每批提交时同步落盘把它钉在单批以内(实测最高 89.8),rir_abuse 全
    路径 K3′ 846.5 → 332 MB。代价 = 写库每批多一次同步落盘,开发机固态
    盘上写库段多两成(出处:docs/reports/2026-12-24-batch-1978/
    design-1978.md §2.2 (7)(8))。声明用它的源:rir_abuse。"""

    _OPEN_FLAGS = dict(sync=True, metasync=True, map_async=False)


class BatchedWriteMode:
    """第二种写法(#658 PR3b):小批量提交、不预映射、有序输入走追加。
    经 WriteMode 接缝与 LegacyWriteMode 可互换;收尾(#1866 起)与
    legacy 共用按键序重写(_seal_sorted_rewrite),两种写法从此只差
    「暂存环境怎么写」。开法规则(#1866 起,#704 规则作废):内联源
    与字典化源都可翻 batched——字典化源膨胀的前提是旧收尾只 rename、
    pidx 空页留文件里(2.3–4.1×,出处见下),重写收尾把它清掉;
    守卫 backend/tests/source_infra/test_batched_write_mode_guard.py
    改钉「两种写法收尾后布局相同」。

    出发点(服务器原型读数 README-pr3b-proto.md,2026-11-30/12-01,
    新机 203.88.116.84):不用 writemap + 有序追加 + 不压实,ipinfo_lite
    两腿 319 秒建完、RSS 峰值 anon 170MB + file 13MB(现行写法本机峰值
    844MB,多为 writemap 文件页)、产物 299.9/634.6MB 不比压实后大
    (316.3/677.7MB——no-writemap 下 staging 文件本就 ≈ 数据量,压实
    拷贝按页对齐重写反而变大)、接口看护最慢 78ms。

    与 LegacyWriteMode 的四处差别:
    ① open:writemap=False,文件按实际写入增长(不预分配);map_async
       在非 writemap 下无效,不带。构建期仍免刷盘(sync=False,
       metasync=False):耐久性由提交段 sync(True) 一次保证,与现行
       相同的理由(见 LegacyWriteMode.open 注释,勿"修复"回默认刷盘)。
    ② put_batch:输入声明有序(records_sorted)时主库每行先试
       put(append=True);键 ≤ 末键时 py-lmdb 2.3.0 返回 False 且什么都不
       写(开发机实测 2026-12-01;/tmp/arch4/658x/append_fallback.py 与
       设计稿 §0 第 6 条同口径),退回普通 put——同一事务内安全,之后
       再追加更大的键照常成功。部分绑定/旧版抛 lmdb.KeyExistsError,
       一并接。**只接 KeyExistsError / False 返回**;MapFullError 必须
       照常抛给 rebuild_lmdb._flush 走「事务随 with 块中止 → 扩映射 →
       整批重试」——在事务内吞掉继续写会崩 MDB_BAD_TXN(服务器原型
       教训,README-pr3b-proto.md 末段)。字典化分支 pidx/payloads 保持
       普通 put(反查树天然乱序),主库按有序与否决定追加。
    ③ seal(#1866 改):与 legacy 共用按键序重写(_seal_sorted_rewrite
       → .cmp 新环境 → rename);append_fallback 日志移到重写成功后。
       「no writemap, no compact」日志行文案保留(staging 文件本就 ≈
       真实数据量的读数结论仍成立,重写只把叶页填满、清 pidx 空页)。
    ④ count_keys/sync/abort:与 LegacyWriteMode 同(继承语义,代码
       各自独立,便于两实现各自演进互不牵连)。
    """

    def __init__(self) -> None:
        # 有序声明输入下追加被拒(键 ≤ 末键)退回普通写的次数;每次
        # rebuild 新建实例(commit_dual_family),计数不跨纪元污染。
        self.append_fallbacks = 0

    def open(self, staging: Path, map_size: int,
             intern_payloads: bool) -> tuple:
        env = lmdb.open(str(staging), map_size=map_size, writemap=False,
                        subdir=True, sync=False, metasync=False,
                        max_dbs=3)
        # 与 LegacyWriteMode.open 同判:不字典化时两个命名库一个都不能
        # open_db(描述符键会污染 entries/对拍/逐键扫描)。
        pidx_db = pay_db = None
        if intern_payloads:
            pidx_db = env.open_db(PIDX_NAME)      # 写侧反查 payload→ref_id(提交前 drop)
            pay_db = env.open_db(PAYLOADS_NAME)   # 值字典 ref_id→payload(随主库提交)
        return env, pidx_db, pay_db

    def _put_main(self, txn, k: bytes, val: bytes,
                  sorted_input: bool) -> None:
        # 主库一行:有序声明走追加,被拒退普通写;无声明直接普通写。
        if not sorted_input:
            txn.put(k, val)
            return
        appended = False
        try:
            appended = txn.put(k, val, append=True)
        except lmdb.KeyExistsError:          # 旧版绑定对降序键抛错而非返回 False
            appended = False
        if not appended:                     # 键 ≤ 末键(False / KeyExistsError,见类 docstring ②)
            self.append_fallbacks += 1
            txn.put(k, val)

    def put_batch(self, txn, batch, pidx_db, pay_db, next_id: int, *,
                  sorted_input: bool = False, ip_version: int = 4) -> int:
        """写完一批,返回 ref_id 分配器新值(字典化分支会推进)。
        批记录与 ip_version 参的形状见 LegacyWriteMode.put_batch
        (#1866 PR-3 起两实现同形)。"""
        if pidx_db is not None:
            for k, end_int, payload, tail, full in batch:
                if full is not None and full == payload:
                    # 回落行(I-P3):同 LegacyWriteMode 字典化分支的
                    # 约定——JSON 行、载荷原样、不带尾部、不进字典。
                    self._put_main(txn, k,
                                   _encode_value_inline(end_int, full),
                                   sorted_input)
                    continue
                hit = txn.get(_pidx_key(payload), db=pidx_db)
                if hit is not None and hit[8:] == payload:
                    pid = hit[:8]
                else:
                    pid = next_id.to_bytes(8, "big")
                    txn.put(_pidx_key(payload), pid + payload,
                            db=pidx_db)          # 反查树乱序:普通 put
                    txn.put(pid, payload, db=pay_db)
                    next_id += 1
                self._put_main(txn, k, encode_row_ref(
                    end_int, int.from_bytes(pid, "big"),
                    ip_version=ip_version, tail=tail), sorted_input)
        else:
            # 不字典化(#658):证据内联进主库值;有序声明时走追加。
            for k, end_int, payload, tail, full in batch:
                if full is not None and full == payload:
                    # 回落行(I-P3):同 LegacyWriteMode 内联分支的
                    # 约定——JSON 行、载荷原样、不带尾部。
                    self._put_main(txn, k,
                                   _encode_value_inline(end_int, full),
                                   sorted_input)
                    continue
                self._put_main(txn, k,
                               encode_row_inline(
                                   end_int, payload, ip_version=ip_version,
                                   tail=tail, full_payload_bytes=full),
                               sorted_input)
        return next_id

    def sync(self, env) -> None:
        env.sync(True)

    def count_keys(self, env, intern_payloads: bool) -> int:
        # 与 LegacyWriteMode.count_keys 同口径(字典化减 1 = payloads
        # 描述符键,内联不减);口径论证见彼处。
        return env.stat()["entries"] - (1 if intern_payloads else 0)

    def seal(self, staging: Path, target: Path, stage, *,
             rewrite=None) -> None:
        # 收尾与 LegacyWriteMode.seal 同一实现(#1866):按键序重写回收
        # drop 掉的 pidx 空页,「batched 字典化膨胀 2.3–4.1×」的前提消失。
        # append_fallback 日志移到重写成功之后;失败退路同 Legacy
        # (R-C1 路 A)。rewrite 参数 = 测试缝,缺省 None = 生产行为不变。
        base_name = target.name.rsplit(".", 1)[0]   # 同 Legacy.seal:剥纯数字纪元尾段回源名
        try:
            (rewrite or _seal_sorted_rewrite)(staging, target, stage)
        except Exception as rewrite_err:
            logger.warning("rebuild %s: sorted rewrite failed, fell back to "
                           "plain rename: %s", base_name, rewrite_err,
                           exc_info=rewrite_err)
            try:
                if stage is not None:
                    stage("rename")
                os.rename(staging, target)
            except Exception as rename_err:
                raise rename_err from rewrite_err
            return
        logger.info("rebuild %s: batched write mode (no writemap, no compact) "
                    "append_fallback=%d", base_name, self.append_fallbacks)

    def abort(self, env, staging: Path) -> None:
        """弃提交善后:关 env、删 staging(旧 epoch/ptr 原样)。"""
        env.close()
        shutil.rmtree(staging, ignore_errors=True)


# 提交段阶段心跳的进程级注册口(#658 PR3a):子进程车道在调 src.rebuild
# 前经 set_stage_sink 注册,签名不带 stage 的源也发 STAGE 行——rebuild_lmdb
# 收到 stage=None 时回落到这里。
_STAGE_SINK: "Callable[[str], None] | None" = None


def set_stage_sink(cb: "Callable[[str], None] | None",
                   ) -> "Callable[[str], None] | None":
    """注册提交段阶段心跳出口,返回上一个值(#658 PR3a)。"""
    global _STAGE_SINK
    prev = _STAGE_SINK
    _STAGE_SINK = cb
    return prev


# #1987(2026-12-25):重建子进程里 stage_keys(分桶 / 排序 / 反查索引)
# 与 archive_source_keys(apply_round 分组循环)两段长循环全程零 stdout,
# 生产(2 核机械盘 + BE7/nice10 降档)实测整段超 60 分钟,被父进程静默
# 线(_rebuild_via_subprocess,IP_RADAR_REBUILD_QUIET_MAX_MIN 缺省 60
# 分钟)当卡死杀掉——facts-1987:smet_nrd ×6 + codelake_hashes ×3,九
# 次中止没有一次是真挂死。给两段循环共用的时间节流心跳:任何一行
# stdout 都会重置父进程静默计时,行文沿用 STAGE 契约(payload =
# 「<阶段名> <累计行数>」,子进程印出即 `STAGE keys-spill 123`;父进程
# STAGE 分支收三词形状,阶段名落 task.stage)。节流 30 秒防高频灌管道
# (同 _PROG_INTERVAL_S 防 PROG 淹管道的理由;#1987 任务书:缺省
# ≥30 秒一行)。sink 为 None(父进程车道 / pool worker)= 纯 no-op,
# 不污染 stdout。
_STAGE_HEARTBEAT_INTERVAL_S = 30.0
_LAST_STAGE_HEARTBEAT = 0.0


def set_stage_heartbeat_interval(seconds: float) -> float:
    """只给测试用:设 heartbeat_stage 缺省的节流间隔(秒),返回上一个值。

    缺省 30 秒(#1987)。生产路径没有调用方:接线测试的探针脚本在独立
    子进程里设 0,省掉「sink 里睡 31 秒把窗推过去」(#2232)。与
    set_stage_sink 同一类公共缝(#658 PR3a):测试不走 setattr 私名
    (私名补丁计数闸只许降不许升)。_hashretention/_store.py 的
    _progress_checkpoint 调用时读同一个常量,所以两处节流一起变。"""
    global _STAGE_HEARTBEAT_INTERVAL_S
    prev = _STAGE_HEARTBEAT_INTERVAL_S
    _STAGE_HEARTBEAT_INTERVAL_S = seconds
    return prev


def heartbeat_stage(name: str, rows: int, *,
                    interval_s: "float | None" = None) -> None:
    """#1987:重建静默长段的时间节流心跳——缺省 ≥30 秒至多一行,经
    set_stage_sink 注册的出口发 STAGE 行;无 sink = no-op。
    interval_s 是只给测试用的参数缝(缺省 None = 模块常量 30 秒;先例
    #1865 stage_keys 的 sort_key 缝:不走 setattr,私名补丁计数闸只许
    降不许升)。改缺省值用 set_stage_heartbeat_interval。"""
    if _STAGE_SINK is None:
        return
    global _LAST_STAGE_HEARTBEAT
    now = time.monotonic()
    if now - _LAST_STAGE_HEARTBEAT < (interval_s
                                      if interval_s is not None
                                      else _STAGE_HEARTBEAT_INTERVAL_S):
        return
    _LAST_STAGE_HEARTBEAT = now
    _STAGE_SINK(f"{name} {rows}")


# 逐腿耗时账(#901):_commit_lane 落 committed 行时把 (build_s, commit_s)
# 按 (base.name, ip_version) 记进线程本地,任务面(_tasks._run_task 进程内
# 车道)在 rebuild 返回后取走拼进 done 汇总行。线程本地而不是模块全局:
# 同进程多 worker 并发重建,各自只看得到自己线程的腿,不串源。假设(修批
# S-2 注):同源重建被源锁串行,且任务面 prep 时先 take 清残腿、done 后
# 立刻再 take 取走 —— 键里的 base.name 只作防串源诊断,不参与消费匹配
# (消费按族键取,见 _tasks done 行);子进程车道用不上(孩子在别的
# 进程),父进程改从 stderr 的 committed 行解析。
_LANE_TIMINGS = threading.local()


def take_lane_timings() -> "dict[tuple[str, int], tuple[float, float]]":
    """取走本线程最近一次 rebuild 的逐腿 {(base.name, ip_version):
    (build_s, commit_s)} 并清空(#901)。无腿(本线程自上次取走后没提交
    过)返回空 dict。口径与 committed 行同源同值:直接记 committed 行
    logging 的同一对局部 build_s/commit_s,不另取时钟(修批 P2-3,合
    并 #905 时裁:两对各读一次钟会让 done 行与 ndjson 末位对不上)。"""
    timings = getattr(_LANE_TIMINGS, "legs", None) or {}
    _LANE_TIMINGS.legs = {}
    return timings


# #913 物化段打点:rebuild 起点时钟。子进程框架(_rebuild_child._main)
# 在调 src.rebuild() 之前经 set_rebuild_origin 交给本模块(接缝先例
# set_stage_sink 同款、同一调用点接线);「物化结束、进提交机」这个边界
# 只有提交机入口看得见——commit_dual_family 是全部覆写 rebuild 的共同
# 尾巴(#656),rebuild_dual_family 入口盖绕过它的直调入口(修批 S-1
# 按实情改:今日生产无直调点,_source_base.rebuild 也走 commit 入口,
# 剩的直调只在测试/脚本)。emitted 旗标防 commit → rebuild 两级入口
# 重复打(前者调后者,先打者赢;setter 复位)。修批 P1-1(#930 评审):
# 起点与旗标收进线程本地 _REBUILD_T0_STATE——模块全局在并发 worker 下
# 会串:A 设 tA,B 设 tB 并复位旗标,A 的打点算出 now − tB(少算)、B
# 的打点被抑制(没读数);理由同 _LANE_TIMINGS。子进程不受影响:单线
# 程,且是调 rebuild() 的同一线程。进程内车道(默认车道,修批 P1-1 起
# 由 _tasks 进程内分支也设起点)写进线程本地槽 _LANE_MAT_S(腿账
# _LANE_TIMINGS 二元组结构不动);子进程车道孩子在别的进程,槽对父进程
# 不可见,父进程改从 stderr 的 materialized 行解析(_tasks.
# _parse_materialized_timing)。打点整段 fail-soft:任何失败不挡重建。
_REBUILD_T0_STATE = threading.local()
_LANE_MAT_S = threading.local()


def set_rebuild_origin(t0: float) -> None:
    """登记本轮 rebuild 的起点时钟(#913),同时复位「本轮已打过点」
    旗标——一次登记对应一次重建,至多一行 materialized。线程本地:
    并发 worker 各看各的(#913 修批 P1-1,理由同 _LANE_TIMINGS)。"""
    _REBUILD_T0_STATE.t0 = t0
    _REBUILD_T0_STATE.emitted = False


def _tap_materialized(name: "str | None") -> None:
    """物化边界打点(#913):起点已设且本轮未打过 → 记 mat_s 并落一行
    ``rebuild <名>: materialized: src=<名> mat_s=<%.3f>``(与 committed
    行同一条 logger 输出通路;修批 S-2 docstring 补冒号,与真实行格式
    一致)。mat_s = ``rebuild()`` 调用点前 → 进提交机入口(修批 S-3 改
    实话:子进程车道的起点在 _rebuild_child 调 rebuild() 之前,之前的
    解释器启动、_registry 导入、构源都留在差值里),即先物化后提交型
    源(IpListSource/CsvSource/非流式 SourceBase)的解析段——这段此前
    整个落在 done 行四段之外的差值里(#908 评审 P1-1);流式源
    (single_evidence、ipinfo_lite 生成器)入口即刻到达,mat_s≈0,
    语义诚实。"""
    state = _REBUILD_T0_STATE
    if getattr(state, "t0", None) is None or getattr(state, "emitted", False):
        return
    try:
        import time   # 本模块 time 只在各函数体内局部导入(既有惯例)
        mat_s = time.monotonic() - state.t0
        state.emitted = True
        _LANE_MAT_S.mat_s = mat_s
        logger.info("rebuild %s: materialized: src=%s mat_s=%.3f",
                    name, name, mat_s)
    except Exception:            # noqa: BLE001 — 打点失败不挡重建
        # 修批 P2-1(#930 评审):裸 pass 连 bug 一起吞(实现者自己的
        # NameError 就是被它吞掉的);DEBUG 留痕,缺省 INFO 零噪音,
        # 排查时开 DEBUG 可查。try 范围不收窄:取钟/减法出错同样不能炸
        # 重建(「任何失败不挡重建」契约优先)。
        logger.debug("rebuild %s: materialized tap failed", name,
                     exc_info=True)


def take_lane_mat_s() -> "float | None":
    """取走本线程最近一次物化打点(#913),取后清;无读数返回 None
    (不写 0 冒充)。线程本地同 _LANE_TIMINGS:并发 worker 各看各的腿。"""
    mat_s = getattr(_LANE_MAT_S, "mat_s", None)
    _LANE_MAT_S.mat_s = None
    return mat_s


DEFAULT_WRITE_MODE = LegacyWriteMode()


def _parse_any(cidr):
    """一条记录的 CIDR 解析公共段(#658 PR3c 评审返工:两份解析合一份)。

    字符串 → ip_network(strict=False);非字符串原样返回(族判由调用方
    做)。解析失败 → None = 跳过该条(与改前 net_cls(cidr) 抛
    AddressValueError 被吞同判)。records 契约是 str/网络对象:其余类型
    在调用方的族判处 AttributeError 上抛(评审二-9 记一笔,不改行为)。
    """
    if isinstance(cidr, str):
        try:
            return ipaddress.ip_network(cidr, strict=False)
        except (ipaddress.AddressValueError, ValueError):
            return None
    return cidr


def _parse_record(cidr, ip_version: int):
    """一条记录的 CIDR 解析(#658 PR3c:每条恰解析一次;_parse_any + 族判)。

    字符串与已是 IPv4/IPv6Network 的都收(rebuild_lmdb 两种都收:字符串
    路径留给直调它的测试与 harvest 型源,网络对象路径给本来就解析过的
    工厂 —— ipinfo_lite/firehol,#658)。族不符(v4 腿遇 v6 网络)与
    字符串路径解析失败同判:静默跳过
    (test_lmdb_codec.test_rebuild_lmdb_v4_rejects_v6_cidr_unchanged)。
    返回 None = 跳过该条。
    """
    net = _parse_any(cidr)
    if net is None:
        return None
    return net if net.version == ip_version else None


class _Lane:
    """一个族的写库状态(#658 PR3c 一遍分流)。

    rebuild_lmdb 单族 = 建一个 lane 跑一遍;rebuild_dual_family 双族 =
    建两个 lane(v6 恒建,空则空 env —— Q3 不变量)在同一遍里按族分流。
    每族批大小仍 BATCH_SIZE、写入顺序不变 —— 产物逐字节相同的前提
    (设计草案 658-第三张定稿 §5)。add() 只收已解析网络对象与已序列化
    载荷字节:解析与 orjson.dumps 每条记录恰一次,两族共用同一份字节
    (改前 CSV 被按族解析两遍,每行 16.5µs 里解析占 12µs——fact-pack-impl3 §1)。

    companions = 同一遍里的兄弟 lane:构建段任一 lane 中止(低内存/
    零记录守卫/raw 中取)时兄弟一起 abort —— 不留另一族的孤儿暂存 env。
    已提交 lane 的 lane 内弃提交走 _commit_lane(此时兄弟可能已提交,
    不能动)。
    """

    __slots__ = ("mode", "base", "staging", "target", "epoch", "env",
                 "pidx_db", "pay_db", "intern_payloads", "batch", "next_id",
                 "n", "cov", "track_cov", "ip_version", "key_enc",
                 "plens_seen", "disjoint_ok", "max_end", "companions",
                 "records_sorted", "derivable_fields")

    def __init__(self, mode, base: Path, *, ip_version: int,
                 intern_payloads: bool, map_size: "int | None" = None,
                 track_cov: bool = False, records_sorted: bool = False,
                 derivable_fields: tuple = ()):
        if ip_version not in (4, 6):
            raise ValueError(f"ip_version must be 4 or 6, got {ip_version!r}")
        self.mode = mode
        self.base = base
        self.ip_version = ip_version
        self.intern_payloads = intern_payloads
        self.track_cov = track_cov        # covered=Auto ⇒ 写库循环内统计覆盖数
        self.companions = []
        self.records_sorted = records_sorted   # #658 PR3b:透传 put_batch 的 sorted_input
        # 可推导字段名(#1866 PR-3;I-P2 先接线,I-P3 起写库循环经
        # _strip_derivable 消费 —— 空元组 = 今天行为,载荷不剥不置尾)。
        self.derivable_fields = derivable_fields
        self.epoch = next_epoch(base)
        self.target = env_dir(base, self.epoch)
        self.staging = base.parent / f"{self.target.name}.new.{os.getpid()}"
        if self.staging.exists():
            shutil.rmtree(self.staging)
        if self.target.exists():
            shutil.rmtree(self.target)    # orphan of an aborted prior run
        size = map_size or initial_map_size(base)
        self.env, self.pidx_db, self.pay_db = mode.open(
            self.staging, size, intern_payloads)
        self.batch = []
        self.next_id = 1                  # ref_id 分配器:单调递增,不复用
        self.n = 0
        self.cov = 0
        self.key_enc = encode_key6 if ip_version == 6 else encode_key
        # #575 步 3:.plens 旁表原料——库内出现过的前缀长(提交段写文本
        # 一行,查询侧只探这些层,收回新格式嵌套探测跑满 33/129 层的 +28%)
        self.plens_seen: set[int] = set()
        # 增量 disjoint 预判:真重叠无论插入顺序必触发(后插者 start ≤
        # 已见最大 end — 该最大 end 的持有区间覆盖它)。预判干净 ⇒ 数学上
        # 必不相交,O(n) 后扫只剩确认可疑嵌套一种用途;乱序插入的假阳性
        # 只多花一次后扫,不影响正确性(key 序才是判定真相)。
        self.disjoint_ok = True
        self.max_end = -1

    def add(self, net, payload: bytes, tail: bytes = b"",
            full_payload_bytes: "bytes | None" = None) -> None:
        """一条已解析记录入批(net = IPv4/IPv6Network,payload = 载荷字节;
        tail / full_payload_bytes = 可推导字段尾部与未剥载荷,#1866 PR-3
        I-P3 起由写库循环给,缺省 = 不剥不置尾)。"""
        if self.track_cov:
            if self.ip_version == 6:
                self.cov += 1             # count-as-1 (与 covered_ip_count(v6) 同构)
            else:
                self.cov += 1 << (net.max_prefixlen - net.prefixlen)
        s = int(net.network_address)
        e = int(net.broadcast_address)
        if self.disjoint_ok and s <= self.max_end:
            self.disjoint_ok = False
        if e > self.max_end:
            self.max_end = e
        # #575 步 2:键尾带前缀长度字节,同起点异长各占一键;同键重复行
        # (同起点同长)仍 LMDB put 后写覆盖,行为面不扩大。同起点异长
        # 的绊线已删(#575 步 2,grill Q5,2026-10-11):新键格式下不再
        # 丢失,WARNING 会刷屏,scripts/audit_same_start.py 降级为信息性
        # 盘点、退出码恒 0。
        self.batch.append((self.key_enc(s, net.prefixlen), e, payload,
                           tail, full_payload_bytes))
        self.plens_seen.add(net.prefixlen)
        self.n += 1

    def flush(self) -> None:
        # #2001:暂存目录被外部删掉后,子进程手里已打开的 LMDB fd 还能
        # 对着已 unlink 的 inode 继续写(ghost build;dbip_city 12-24 案
        # 拖了 29 分钟到 seal 按路径开库才炸,facts-dbip-seal §0)。每批
        # 边界探一次 isdir(一次 stat,可忽略),目录没了立刻带路径抛错
        # ——尽快失败,让任务车道当场进退避重试,不再白烧构建段。
        if not self.staging.is_dir():
            raise RuntimeError(
                f"staging dir vanished: {self.staging} — aborting rebuild "
                f"instead of ghost-building against an unlinked inode (#2001)")
        while self.batch:
            try:
                with self.env.begin(write=True) as txn:
                    self.next_id = self.mode.put_batch(
                        txn, self.batch, self.pidx_db, self.pay_db,
                        self.next_id, sorted_input=self.records_sorted,
                        ip_version=self.ip_version)
                self.batch = []
            except lmdb.MapFullError:
                self.env.set_mapsize(self.env.info()["map_size"] * 2)
                # retry same batch after growth(abort 已回滚本批全部写入)。
                # put_batch 抛异常时赋值不发生,next_id 回到批前值,ref_id
                # 从头再分(改前闭包变量已推进会跳号;#658 PR3a 起稠密,
                # 语义等价:失败事务的 pidx / payloads / 主库写入全回滚;
                # 钉子 = test_lmdb_helpers.test_ref_ids_dense_after_map_growth_retry)

    def maybe_abort(self) -> None:
        """批边界低内存检查(调用方保证只在批满边界调)。#658 PR3c:哪个
        lane 的批满了就在哪个 lane 的 flush 边界判;低内存分支先把两个
        lane 的 staging 脏页都写回再复查(中止范围是两个 lane,写回也该
        是两个,评审二-1 补);中止连兄弟 lane 一起 abort_all(旧
        epoch/ptr 原样)。"""
        import time
        ratio = _avail_ratio()
        if ratio < REBUILD_ABORT_RATIO:
            # 写回后再判死(2026-10-14 收敛批):构建期免刷盘的 staging
            # 脏页是自压 —— env.sync(True) 把已提交批次写回成干净
            # file-backed 页(内核可回收),不该计为「不可用」。健康
            # 主机 avail 永不触线,此路径零代价。
            logger.debug(
                "rebuild %s: avail %.1f%% < %.1f%% at %d rows; syncing "
                "staging dirty pages before abort decision",
                self.base.name, ratio * 100, REBUILD_ABORT_RATIO * 100, self.n)
            self.mode.sync(self.env)
            for other in self.companions:   # 中止范围是两个 lane,写回也该是两个
                other.mode.sync(other.env)   # (评审二-1:兄弟已 flush 未 sync 的脏页一并写回再判)
            ratio = _avail_ratio()
        if ratio < REBUILD_ABORT_RATIO:
            budget = _stall_budget_s()
            if budget <= 0:
                # env=0(2026-10-17 前唯一行为):sync→复查→中止,逐位
                # 不变 —— 老语义回归钉(test_rebuild_abort)兼紧急逃生门。
                # txn 均已闭合(只在 flush 内),关 env、弃 staging;下次
                # 重试同 epoch 同 staging 路径,开头 rmtree 自清。
                self.abort_all()
                raise RebuildAborted(
                    f"rebuild aborted at {self.n} rows: host avail ratio below "
                    f"{REBUILD_ABORT_RATIO:.0%} after staging sync — old "
                    f"epoch/ptr intact, task will back off and retry")
            # 时间换空间(2026-10-17 用户裁定):检查点不弃进度,等内存
            # 窗口。复查前不再 sync —— 脏页已在上方首次 sync 落净,循环
            # 内新脏页仅来自本 batch 尚未 flush 的部分,恒定;每次复查
            # 只是一次 psutil,极便宜。
            logger.warning(
                "rebuild %s: avail %.1f%% < %.1f%% at %d rows after "
                "staging sync — stalling for a memory window "
                "(poll %.0fs, budget %.0fs)",
                self.base.name, ratio * 100, REBUILD_ABORT_RATIO * 100, self.n,
                _STALL_POLL_S, budget)
            waited = 0.0
            polls = 0
            while True:
                time.sleep(_STALL_POLL_S)
                # 每 poll 至少记 1s:间隔被调成 0(测试/误配)时纯间隔
                # 累加永不触顶 → 忙转到天荒地老;正常 30s 下取间隔本身。
                waited += max(_STALL_POLL_S, 1.0)
                polls += 1
                ratio = _avail_ratio()
                if ratio >= REBUILD_ABORT_RATIO:
                    logger.info(
                        "rebuild %s: memory window opened (avail %.1f%%) "
                        "after stalling %.0fs; continuing at %d rows",
                        self.base.name, ratio * 100, waited, self.n)
                    break
                if polls % 10 == 0:       # ≈5min 一条,勿刷屏
                    logger.info(
                        "rebuild %s: still stalled at avail %.1f%% — "
                        "waited %.0fs / budget %.0fs",
                        self.base.name, ratio * 100, waited, budget)
                if waited > budget:
                    # 预算耗尽:与立即中止同一善后(关 env、弃 staging、
                    # 旧 epoch/ptr 原样、任务走退避),消息注明等过再弃。
                    self.abort_all()
                    raise RebuildAborted(
                        f"rebuild aborted at {self.n} rows: stall budget "
                        f"{budget:.0f}s exhausted after waiting "
                        f"{waited:.0f}s at host avail ratio below "
                        f"{REBUILD_ABORT_RATIO:.0%} (staging synced) — "
                        f"old epoch/ptr intact, task will back off and "
                        f"retry")

    def abort_all(self) -> None:
        """弃提交善后:本 lane + 同遍兄弟 lane 全部 mode.abort(关 env、删
        staging;旧 epoch/ptr 原样)。只在「两族都未提交」的构建段合法。"""
        self.mode.abort(self.env, self.staging)
        for other in self.companions:
            other.mode.abort(other.env, other.staging)


def _raw_sig_mismatch(raw_sig, raw, raw_files) -> tuple[bool, object]:
    """#669 中取/二取共用的比对(取法防两份代码漂移,评审建议改 2 的
    同款纪律;本体在模块级 raw_signature)。返回 (变了吗, 新签名);
    raw_sig 为 None = 入口未记签名(不设防)→ (False, None)。新签名
    取不到(raw 中途被删/变非普通文件)按「变了」处理 —— 那本身就该
    失败(#669 任务书口径)。"""
    if raw_sig is None:
        return False, None
    new_sig = raw_signature(raw, raw_files)
    return new_sig != raw_sig, new_sig


def _zero_records_guard(lane, allow_empty: bool) -> None:
    """零记录守卫(#658 PR3c 起 per lane;中止连兄弟 lane 一起 abort_all,
    一遍分流后两 lane 的 staging 同时在场)。历史语义不变:历史 count>0
    的空 rebuild 是 feed 异常(改格式/上游清空),不得提交 — 旧 epoch +
    ptr 原样保留,任务显式失败走退避;首建(sidecar 缺失)与 prev==0 放行。
    """
    if lane.n != 0 or allow_empty:
        return
    cp = count_path(lane.base)
    if cp.exists():
        try:
            prev = int(cp.read_text().strip())
        except ValueError:
            # 损坏=有历史,保守守死(grill Q1 批 P2-6,2026-10-11):
            # count 文件在即曾有数据,不可解析按最坏情况拒提交,
            # 旧 epoch/ptr 原样,任务走既有失败退避。
            lane.abort_all()
            raise RuntimeError(
                f"count sidecar corrupted (non-integer): {cp}; "
                "keeping old epoch")
        if prev > 0:
            lane.abort_all()
            raise RuntimeError(
                f"zero records parsed but previous count was {prev}; "
                "keeping old epoch")


def _commit_lane(lane, *, stage, covered, covered_setter, on_commit,
                 raw_sig, raw, raw_files, t_build0,
                 build_end: "float | None" = None,
                 source_name: "str | None" = None) -> int:
    """一个 lane 的提交尾(#658 PR3c 从 rebuild_lmdb 提出,单族/双族共用;
    顺序不变量照旧(#1866 起 compact 段 = 按键序重写 rewrite):drop-pidx
    → sync → rewrite/rename → raw 二取 → sidecars → ptr LAST →
    on_commit → covered_setter → prune)。

    build_end = 构建循环结束点(评审二-2):一遍路径传,#670 行的
    build_s 量到它为止,不再把兄弟 lane 的提交尾灌进去;单族路径不传,
    build_s 回落到 t_commit0(= 改前行为)。

    二取失败只弃本 lane(抛前自删 target:ptr 从未指向它、on_commit 未调、
    同 base 重建被源锁串行,删它安全)——此时兄弟 lane 可能已提交
    (v4 新 + v6 旧,两族各自内部一致),见
    test_rebuild_raw_change_guard.test_dual_family_v6_leg_abort_keeps_v4_commit。
    """
    import time
    t_commit0 = time.monotonic()
    # 反查索引使命终结(字典闭合,主库 ref 已落定):提交前整体 drop,读侧
    # 只见主库 + payloads。不字典化没有 pidx,连 drop 事务都省(#658)。
    if stage is not None and lane.intern_payloads:
        stage("drop-pidx")
    if lane.intern_payloads:
        with lane.env.begin(write=True) as txn:
            txn.drop(lane.pidx_db, delete=True)
    if stage is not None:
        stage("sync")
    lane.mode.sync(lane.env)
    # DQ-2:count sidecar 从提交 env 的主库键数回写(统计式详见
    # LegacyWriteMode.count_keys);键数也即本函数返回值。
    n_keys = lane.mode.count_keys(lane.env, lane.intern_payloads)
    # 预判干净(必真不相交)直接采信;预判报可疑才跑 O(n) key 序扫描定谁。
    disjoint = True if lane.disjoint_ok else detect_disjoint(lane.env)
    lane.env.close()                  # closed BEFORE rename — Windows-safe
    lane.mode.seal(lane.staging, lane.target, stage)
    # #669 签名二取(兜底):任务书定的抛点窗口 = rewrite/rename 之后、
    # 写 sidecar 和换 .ptr 之前,取窗口内最早点(距 .ptr 换名只剩毫秒级
    # 的 sidecar 写入 + 换名,残留 TOCTOU 窗口最小)。中取是经济主查
    # (调用方循环结束后),此处保留当兜底。不同即弃提交:抛前先 rmtree
    # 本次 target(ptr 从未指向它、on_commit 未调、同 base 重建被源锁
    # 串行,删它安全)——弃提交不留纪元目录;不能指望下轮清:next_epoch
    # 取现存最大纪元 + 1,下轮开头的 exists() rmtree 碰不到本轮编号
    # (评审必改 1,改前注释搬家时丢过,返工补回)。
    changed, new_sig = _raw_sig_mismatch(raw_sig, raw, raw_files)
    if changed:
        shutil.rmtree(lane.target, ignore_errors=True)
        logger.warning(
            "rebuild %s: raw file changed during rebuild — aborting "
            "commit, removing this run's epoch dir (ptr/sidecars "
            "untouched): %s %s -> %s",
            lane.base.name, raw, raw_sig, new_sig)
        raise RuntimeError(
            f"raw file changed during rebuild: {raw} "
            f"{raw_sig} -> {new_sig}")
    staged = []
    try:
        staged.append((_write_staged(count_path(lane.base), str(n_keys),
                                     replace=False),
                       count_path(lane.base)))
        if covered is not None:
            staged.append((_write_staged(cov_path(lane.base), str(covered),
                                         replace=False),
                           cov_path(lane.base)))
        staged.append((_write_staged(
            disjoint_path(lane.base), f"{lane.epoch} {1 if disjoint else 0}",
            replace=False),
            disjoint_path(lane.base)))
        staged.append((_write_staged(rev_path(lane.base), str(HARVEST_REV),
                                     replace=False),
                       rev_path(lane.base)))         # ADR 0009:rebuild 必盖章
        # .plens 旁表(#575 步 3):首 token 纪元戳 + 空格分隔升序一行、
        # 尾换行(#617 评审必改 2 加戳,理由见 _plens_probe_set 旁注释);
        # 与其他旁表同段 staged+fsync,先于 ptr os.replace。空库
        # (allow_empty)也写(只有纪元 token;读侧对空集按坏表处理退回
        # 全范围——空库无键可探,旁表本不会被读到,无损)。
        staged.append((_write_staged(
            plens_path(lane.base),
            " ".join([str(lane.epoch)] + [str(p) for p in sorted(lane.plens_seen)])
            + "\n", replace=False),
            plens_path(lane.base)))
        for s, final in staged:                       # sidecars commit first
            os.replace(s, final)
        p_staged = _write_staged(ptr_path(lane.base), str(lane.epoch),
                                 replace=False)
        os.replace(p_staged, ptr_path(lane.base))     # ptr LAST
        staged.clear()
    finally:
        for s, _ in staged:
            Path(s).unlink(missing_ok=True)
    # #670:每条腿提交完成落一行 info(ptr 已换 = 提交点)。源名只有
    # lane.base.name(本函数不知源名),子进程车道里父进程转发时再加
    # `rebuild child <源>` 前缀(见 _tasks._rebuild_via_subprocess),
    # 进程内车道本行直达容器日志。纪元/键数/行数/两段秒数此后不再需要
    # 翻 .ptr/.count 与 stage 行时间戳反推。行数字段 = 流式读到的行数 n,
    # 键数 = 主库实际键数(重复行归并,与 .count sidecar 同源)——两者
    # 可不等(tor_exits 实测 3328 行 vs 1431 键)。
    # 计时口径(#670 返工,评审建议;评审二-2 补):build_s 到 build_end
    # (一遍路径 = 构建循环结束点,两腿量同一段交错窗口、不可相加;
    # 缺省 = t_commit0,单族路径 = 改前行为)为止,含开头清孤儿暂存/
    # 目标目录、initial_map_size 读 .count、零记录守卫与等内存窗口的
    # 停顿;commit_s 含 drop-pidx/sync/detect_disjoint/compact/rename/
    # 写 sidecar(staged+fsync+换入)与换 ptr——不是「压实用时」,
    # 别拿它当单段秒数。
    build_s = (build_end if build_end is not None else t_commit0) - t_build0
    commit_s = time.monotonic() - t_commit0
    # #901:耗时账进线程本地,任务面经 take_lane_timings() 取走拼 done
    # 行(取走即清)。直接记上方同一对局部 build_s/commit_s,不另取时
    # 钟 —— 两对各读一次钟会让 done 行与 committed 行/ndjson 末位对
    # 不上(#908 评审 P2-3,合并 #905 时裁)。键 (base.name, ip_version)
    # 的假设见模块头 _LANE_TIMINGS 注(修批 S-2)。
    _LANE_TIMINGS.legs = getattr(_LANE_TIMINGS, "legs", None) or {}
    _LANE_TIMINGS.legs[(lane.base.name, lane.ip_version)] = (build_s, commit_s)
    logger.info("rebuild %s v%d committed: epoch=%d keys=%d rows=%d "
                "build_s=%.1f commit_s=%.1f",
                lane.base.name, lane.ip_version, lane.epoch, n_keys, lane.n,
                build_s, commit_s)
    # #898(A12):committed 行此前只进容器日志(现由 compose logging
    # max-size 轮转,仍非持久证据面)。每条提交事件追加一行 NDJSON 到
    # <data_dir>/rebuild-log.ndjson(数据卷内随卷持久;主镜像面 rsync
    # 卷根天然覆盖,无另加备份清单)。commit 取 _version.VERSION(/api/
    # version current 同源);字段语义见 _rebuild_log 模块头。
    # 修批 P2-2:import 与 VERSION 读取也包进 fail-soft 边界——此处已在
    # ptr 换名后、on_commit/cleanup/prune 前,任何异常穿出都会让调用方
    # 误判提交失败(读句柄不换、旧纪元不 prune)。_version._resolve_version
    # 只接 OSError,BUILD_VERSION 非 UTF-8 会抛 UnicodeDecodeError;
    # import 本身也可能炸。契约同 #657 ionice:任何失败不挡重建。
    try:
        from .. import _rebuild_log, _version
        _rebuild_log.append_committed({
            "ts": time.time(),
            "source": source_name if source_name is not None
            else lane.base.name,   # 注册源名(修批 P2-1);直调无源名回落库名
            "store": lane.base.name,
            "run": round(t_build0, 3),   # 修批 S-4:同一次重建两族行同值可配对
            "family": lane.ip_version,
            "epoch": lane.epoch,
            "records": lane.n,
            "keys": n_keys,
            "elapsed_s": round(time.monotonic() - t_build0, 3),
            "build_s": round(build_s, 3),
            "commit_s": round(commit_s, 3),
            "commit": _version.VERSION,
        })
    except Exception as e:            # noqa: BLE001 — 契约:任何失败不挡重建
        logger.warning("rebuild-log append failed: %s", e)
    cleanup_legacy_mmdb(lane.base)          # 提交成功后:清 MMDB 时代孤儿
    new_env = open_env_read(lane.target)
    # 一对值一次交出(#646):ptr+sidecar 已提交 → race-free,不存在「新
    # 句柄配 False」的中间态,故无需旧三步舞先压 False(2026-10-11 加固
    # 针对的是两回调分步写;出处 #646、#630)。
    on_commit(new_env, disjoint)
    if covered_setter is not None:          # 同上不变量;covered 已归一为 int
        covered_setter(covered)
    # best-effort prune older epochs
    if lane.base.parent.exists():
        for child in lane.base.parent.iterdir():
            name = child.name
            if child.is_dir() and name.startswith(lane.base.name + "."):
                head = name[len(lane.base.name) + 1:].split(".")[0]
                if head.isdigit() and int(head) < lane.epoch:
                    shutil.rmtree(child, ignore_errors=True)
    return n_keys



def raw_signature(raw: Path | None,
                  raw_files: "Callable[[], list[Path]] | None" = None
                  ) -> tuple | None:
    """#669/#675 raw 签名,模块级(返工必改 1,2026-11-30 评审:先前是
    rebuild_lmdb 的局部函数,先读后提交的四源没法在读循环之前取同一把
    尺;提成模块级后 rebuild_lmdb 三处比对与源侧预取共用,防两份代码
    漂移)。

    单文件 raw → (st_ino, st_mtime_ns, st_size);目录 raw 且给了
    raw_files 清单钩子(生产调用方传 source._data_files,#465 卡16)→
    ("dir", (每文件签名, …)),首元标类型,两种形态永不碰撞。清单
    按路径排序(声明顺序不同、文件相同 → 同签名,返工必改 5);清单内
    缺文件/非普通文件记 (路径, None) 占位、补上即变;清单项本身是
    目录 → None 不设防并 warning 一声——基类缺省 _data_files 返回
    [_path],目录源漏覆写时签名恒 ("dir", ((目录, None),)) 不响也不出
    声,与其无声上膛不如不设防(返工必改 4,与调度器
    _data_files_or_legacy 记 warning 同口径)。取不到返回 None =
    不设防:raw 不存在/OSError;清单钩子抛异常(except Exception,
    调度器同款放宽)。但中取/二取取不到即 None != 已记签名,按
    「签名不同」弃提交——文件重建中途被删本身就该失败。st_ino 进
    签名理由见 rebuild_lmdb docstring raw 段(rename(2) 不改 mtime,
    换文件必是新 inode)。
    """
    if raw is None:
        return None
    try:
        st = raw.stat()
    except OSError:
        return None
    if stat.S_ISREG(st.st_mode):
        return (st.st_ino, st.st_mtime_ns, st.st_size)
    if not (stat.S_ISDIR(st.st_mode) and raw_files is not None):
        return None
    try:
        files = list(raw_files())
    except Exception as e:        # Exception 同调度器口径(返工必改 4)
        logger.warning("raw_signature: data-file list hook failed for %s "
                       "(%s: %s) — raw change guard disabled", raw,
                       type(e).__name__, e)
        return None
    entries = []
    for p in files:
        try:
            fst = p.stat()
        except OSError:
            entries.append((str(p), None))     # 缺文件占位,补上即变
            continue
        if stat.S_ISDIR(fst.st_mode):
            logger.warning(
                "raw_signature: %s data-file list contains directory %s "
                "— raw change guard disabled", raw, p)
            return None
        entries.append((str(p), fst.st_ino, fst.st_mtime_ns, fst.st_size)
                       if stat.S_ISREG(fst.st_mode) else (str(p), None))
    entries.sort(key=lambda e: e[0])   # 声明顺序无关(返工必改 5)
    return ("dir", tuple(entries))


def rebuild_lmdb(records, base: Path, on_commit: Callable[[object, bool], None], *,
                 covered: "int | Auto | None" = None,
                 map_size: int | None = None,
                 progress: Callable[[int, int], None] | None = None,
                 ip_version: int = 4,
                 covered_setter: Callable[[int], None] | None = None,
                 total_est: int = 0,
                 allow_empty: bool = False,
                 intern_payloads: bool = True,
                 stage: "Callable[[str], None] | None" = None,
                 raw: Path | None = None,
                 write_mode: "WriteMode | None" = None,
                 records_sorted: bool = False,
                 raw_files: "Callable[[], list[Path]] | None" = None,
                 raw_sig0: tuple | None = None,
                 source_name: "str | None" = None,
                 derivable_fields: tuple = ()) -> int:
    """Stream-build a fresh epoch env, then atomically swap via ptr.

    Commit order (crash invariant): rename closed env dir → sidecars (staged
    + fsynced, os.replace) → ptr LAST → in-memory on_commit. The ptr only
    ever names a fully-built, synced env; a crash mid-commit at worst leaves
    newer sidecars with an older (still-complete) env, never a torn one.
    Old-env close is the caller's job (finally in the owning load()).

    on_commit:成功提交后一次交出 (新 env, 本 epoch 判定的 disjoint) 一对
    值(rebuild 后无 load 重读,全靠它同步调用方内存;ptr+sidecar 已提交
    → race-free)。#646 前是必填的换句柄回调 + 可选的标记回调分三步,
    漏传标记回调不报错、内存里一直留到下次下载或进程重启的都是
    「新库配旧标记」。

    progress:可选 (done, total) 回调。total 经 __len__ 检测(list/dict 视图
    可知,生成器为 0);已知 total 时循环前首发 (0, total) 保证前端 0.5 无缝
    衔接,此后每 BATCH_SIZE flush 后一次、循环结束终值一次。回调异常不加
    保护(与下载路径同剖面)。

    ip_version=6 时 CIDR 按 IPv6Network 解析、key 用 16 字节大端编码（v6 sidecar 专用）。

    records 每项 = (cidr, evidence),cidr 可以是字符串或已解析的
    IPv4Network/IPv6Network(#658 PR3c:解析过的工厂别解析完又转回字符串;
    字符串路径留给直调本函数的测试与 harvest 型源,网络对象在 lane 里
    零再解析)。族不符的条目与解析失败同判:静默跳过。

    covered 三态:None=不写 .cov sidecar;int=照写调用方预计算值;Auto=写库
    循环内统计实际入库记录的覆盖数(v4 Σ2^host_bits,v6 每网段计 1)。covered_setter
    可选,与 on_commit 同点(ptr+sidecar 提交后 race-free)回调统计值。

    .count 语义(DQ-2 修)= 提交 env 的主库实际键数(env.stat()["entries"],
    pidx drop 后统计):同起点同长度重复行归一为同键覆盖;同起点不同长度
    CIDR 各占一键、键数含全部共存记录(#575 步 2),键数才是「库里有什么」
    的真值;返回值同此键数(流式行数 n 只用于 progress/零记录守卫)。
    CsvSource 时代的「count=证据数」覆写通道已删——多证据并单键的源不再
    虚增计数。

    allow_empty:跳过零记录守卫,空 rebuild 允许提交(count 写 0)。唯一
    合法调用方 = rebuild_dual_family 的 v6 腿且仅当 n4>0(主族健康):
    v4-only feed 的空 v6 重建若按历史 count 拒绝,v6 幻影纪元(如
    2026-10-11 build 留下的 stopforumspam v6 count=1)永困旧 epoch;
    v4 主族永不传,守卫保持严格(feed 改格式仍拒绝空重建)。

    intern_payloads:字典化开关(缺省 True = 现状)。True:载荷首见入
    payloads 值字典(pidx 反查 + payloads 本体),主库值为字典化行(引
    用号;#1866 PR-3 起写二进制行,布局见 ROW_* 常量组注释),
    提交前 drop pidx,读侧经 resolve_evidence 解引用。False(#658):
    pidx/payloads 两个命名库**一个都不打开**(打开即留命名库描述符键,
    .count 与逐键对拍都会差 1),主库值直接写内联行(#1866 PR-3 起
    二进制;旧格式对照 = _encode_value_inline 的 JSON 行;布局见
    ROW_* 常量组注释)内联;读侧 encode_value/resolve_evidence/lookup 双形态兼容,零改动。
    哪些源关:由底座属性 SourceBase.intern_payloads(_base.py,含门槛
    与代价口径)与名册规则(离线体检
    backend/tests/sources/test_dedup_ratio_inline_gate.py)决定——
    名册外源(去重率低,字典化仍在挣钱)缺省不变,只有属性显式关才
    内联;数字出处见属性注释(#658/#667)。

    stage:可选 (name) 回调,提交段每一步开始前调一次:"drop-pidx"(仅
    字典化时)、"sync"、"rewrite"(#1866 起收尾统一成按键序重写;阶段
    名只是心跳,没有消费方按名字分派)、"rename";`None` 时回落到模块级
    `_STAGE_SINK`(子进程车道经 `_lmdb.set_stage_sink` 注册,#658 PR3a)。
    子进程车道经
    _rebuild_child 以 `STAGE <name>` 行上报,父进程的停顿计时见任何
    输出行即重置、阶段名落任务记录与日志(#658:提交段天然无 PROG,
    2026-11-29 线上 v6 腿静默 60 分钟被停顿线杀,死在 sync 还是
    rewrite 只能靠 .cmp 目录在不在反推)。

    raw:原始数据路径(#669 混代守卫,2026-11-30)。重建是一条流:读
    原始文件 → 建暂存库 → 换 .ptr,读文件与换指针之间隔了整个建库时间
    (小源几秒,ipinfo_lite 双腿 4 分 51 秒 + 10 分 19 秒,2026-11-30
    服务器验收读数,measure-20261129.md「二之四」);期间原始文件若被
    换成新一代(下载写 .tmp 再 os.replace),暂存库就成了「前半旧行 +
    后半新行」的混代,而 .ptr 提交后恒比新 raw mtime 新 → needs_convert
    判已收敛,混代纪元一直用到下次重建。给出 raw(普通文件)时比对两
    次:进函数先记签名;读循环结束后中取一次(变了当场弃——省掉提交段
    sync + compact 且根本不产生纪元目录,评审建议改 2);compact/rename
    之后二取一次兜底(任务书定的抛点窗口:距 .ptr 换名只剩毫秒级的
    sidecar 写入 + 换名,残留 TOCTOU 窗口最小)。签名 = (st_ino,
    st_mtime_ns, st_size):加 st_ino 是因为 rename(2) 不改 mtime,换文件
    必是新 inode,「同字节数 + mtime 落在同一时钟粒度」的漏判由此关死
    (评审建议改 1)。任一次比对不同即抛 RuntimeError 弃这次提交:
    .ptr 与 sidecar 全未动,且弃提交不留纪元目录——中取路径关 env 弃
    staging(与零记录守卫同款收尾),二取路径抛前自删本次 target(ptr
    从未指向它、on_commit 未调、同 base 重建被源锁串行,删它安全)。
    目录型 raw(#675,#669 守卫扩目录,2026-11-30;窗口说法返工必改 1
    修真,同日评审):raw 是目录(firehol/blocklist_de/echelon/cn_isp/
    rir_abuse/rir_delegated/cloud_ranges/rir_org 八源 _path=目录)时单文件
    签名没法用,签名取 raw_files 清单钩子(source._data_files,#465
    卡16)清单。**守卫窗口 = 从签名一取到换 .ptr**;一取有两个来处:
    流式源(firehol、rir_abuse、rir_delegated 的 records 生成器)读
    文件发生在进本函数之后,入口一取就盖住读窗口;先读后提交的四源
    (blocklist_de/echelon/cn_isp/cloud_ranges)由各自 rebuild() 在
    读循环之前调模块级 raw_signature 预取、经 raw_sig0 传进来当一取,
    窗口从读之前起算——读途中被换同样弃提交。不传 raw_sig0 则照旧
    在入口取;目录型 raw 不给 raw_files(直调脚本/测试)维持 #669
    行为不设防。目录签名 =「清单本身 + 清单内每个文件的 (st_ino,
    st_mtime_ns, st_size)」,与单文件签名同过三处比对(一取/读循环
    后中取/compact-rename 后二取):清单内文件被换(新 inode)、补上
    或消失(缺文件记 (路径, None) 占位)、清单本身变短变长,任一都
    算变;清单项是目录或清单钩子抛异常 → 不设防 + warning(见
    raw_signature)。不存在的路径不记签名、不设防;取不到签名(raw
    重建中途被删,或路径中途变成非普通文件)按「签名不同」处理——
    那本身就该失败。

    write_mode:写法适配器(#658 PR3a 抽接缝)。None = DEFAULT_WRITE_MODE(Legacy);非 None
    时六步(open/put_batch/sync/count_keys/seal/abort)全改走它,只换「怎么写一个纪元」,键、
    值、旁表、提交顺序不动;两实现 = Legacy / Batched(#658 PR3b),records_sorted 透传其
    put_batch 的 sorted_input(有序声明:Batched 追加、被拒退普通写,Legacy 忽略;声明经
    SourceBase.records_sorted 属性下传,缺省 False)。
    """
    import time
    if stage is None:
        stage = _STAGE_SINK   # 子进程车道经 set_stage_sink 注册(#658 PR3a)
    mode = write_mode if write_mode is not None else DEFAULT_WRITE_MODE
    t_build0 = time.monotonic()   # #670:build_s 起点(进函数即起表,含
    # staging 建库与全部写库循环;提交段另有起点,见下方 t_commit0)。
    if ip_version not in (4, 6):
        raise ValueError(f"ip_version must be 4 or 6, got {ip_version!r}")

    # #669 签名一取:开始读之前(理由与弃提交语义见 docstring raw 段)。
    # 返工必改 1:传了 raw_sig0(先读后提交的源在读之前预取)就用它当
    # 一取,窗口前移到读循环之前;没传照旧入口取。
    raw_sig = raw_sig0 if raw_sig0 is not None else raw_signature(raw, raw_files)
    lane = _Lane(mode, base, ip_version=ip_version,
                 intern_payloads=intern_payloads, map_size=map_size,
                 track_cov=covered is Auto,   # 单族一遍 = 一个 lane(#658 PR3c)
                 records_sorted=records_sorted,   # #658 PR3b:有序声明入 lane
                 derivable_fields=derivable_fields)   # #1866 PR-3:I-P3 剥字段用
    # 无 __len__ 的流式 records(mmdb 迭代等):total 未知时用调用方的
    # 上一轮计数估计(total_est,刷新场景下极准);仍无则 0(UI --%)。
    total = len(records) if hasattr(records, "__len__") else total_est
    if progress is not None and total > 0:
        progress(0, total)


    for cidr, evidence in records:
        net = _parse_record(cidr, ip_version)
        if net is None:
            continue
        tail = b""
        full = None
        if derivable_fields:
            # 剥字段路径由 _strip_derivable 统一 dumps(返回三元组里的
            # full 就是未剥载荷字节)——这里不再先 dumps 一次,每条记录
            # orjson.dumps 恒恰一次(#1866 回修 P3-4:可推导源原先被
            # dumps 两份等字节,白烧一遍序列化)。
            payload, tail, full = _strip_derivable(evidence, net,
                                                   derivable_fields)
        else:
            payload = _dumps_copied(evidence)
        lane.add(net, payload, tail, full)
        if len(lane.batch) >= BATCH_SIZE:
            lane.maybe_abort()
            lane.flush()
            if progress is not None:
                # total 已知时 feed 增长跟随 received(防 >100%);未知(0)时
                # 诚实报 0 — UI --% 不定态,而非假 n/n=100%(首次构建修复)。
                progress(lane.n, max(total, lane.n) if total > 0 else 0)
    lane.flush()
    _zero_records_guard(lane, allow_empty)
    if progress is not None:
        progress(lane.n, max(total, lane.n) if total > 0 else 0)
    # #669 中取(评审建议改 2):读循环一结束就再比一次,变了当场弃提交
    # —— 省掉整个提交段的 sync + compact(ipinfo_lite v6 compact 约 7
    # 分半,2026-11-30 服务器验收读数)且根本不产生纪元目录;收尾纪律:
    # 关 env、弃 staging,旧 epoch/ptr 原样。提交段二取(_commit_lane)
    # 保留当 TOCTOU 兜底。
    changed, new_sig = _raw_sig_mismatch(raw_sig, raw, raw_files)
    if changed:
        lane.abort_all()
        logger.warning(
            "rebuild %s: raw file changed during rebuild — aborting "
            "commit (ptr/sidecars untouched): %s %s -> %s",
            base.name, raw, raw_sig, new_sig)
        raise RuntimeError(
            f"raw file changed during rebuild: {raw} "
            f"{raw_sig} -> {new_sig}")
    if covered is Auto:
        covered = lane.cov              # 归一:此后 covered 恒为 int
    return _commit_lane(lane, stage=stage, covered=covered,
                        covered_setter=covered_setter, on_commit=on_commit,
                        raw_sig=raw_sig, raw=raw, raw_files=raw_files,
                        t_build0=t_build0, source_name=source_name)


def _converged_count(base: Path, raw: Path | None) -> int | None:
    """族级增量的跳过判定 + 跳过族返回计数(2026-10-14 收敛批)。

    None(不跳过,照建)= raw 未给出 / 族 ptr 落后于 raw / .rev 版本戳
    不匹配(ADR 0009,代码代腿) / count sidecar 缺失或不可解析。sidecar
    缺失不跳:rebuild 即自愈(既有契约,
    test_base_*_reconverts_when_count_sidecar_missing)—— ptr 在而计数
    丢失时跳过会把 owner._count 静默归 0。ptr 存在 ⇒ sidecar 先于 ptr
    提交(见 rebuild_lmdb 提交序),理论恒在。"""
    if raw is None or needs_convert(raw, base):
        return None
    try:
        return int(count_path(base).read_text().strip())
    except (OSError, ValueError):
        return None


def rebuild_dual_family(records, v4_base: Path, v6_base: Path, *,
                        on_commit4: Callable[[object, bool], None],
                        on_commit6: Callable[[object, bool], None],
                        covered4: "int | Auto | None" = None,
                        covered6: "int | Auto | None" = None,
                        progress: Callable[[int, int], None] | None = None,
                        covered_setter4: Callable[[int], None] | None = None,
                        covered_setter6: Callable[[int], None] | None = None,
                        total_est: int = 0,
                        raw: Path | None = None,
                        raw_files: "Callable[[], list[Path]] | None" = None,
                        raw_sig0: tuple | None = None,
                        intern_payloads: bool = True,
                        stage: "Callable[[str], None] | None" = None,
                        write_mode: "WriteMode | None" = None,
                        records_sorted: bool = False,
                        source_name: "str | None" = None,
                        derivable_fields: tuple = (),
                        ) -> tuple[int, int]:
    """One records source → both family envs (spec §3).

    records: list[(cidr, evidence)] 或零参 callable 返回 iterable(流式源用;
    cidr 可以是字符串或已解析的网络对象,#658 PR3c)。两族都未收敛时走
    一遍分流(_dual_rebuild_one_pass):**记录工厂只调一次**,每条记录
    CIDR 解析恰一次、载荷 orjson.dumps 恰一次,按族分流——改前工厂被调
    两次、CSV 被按族解析两遍(每行 16.5µs 里解析占 12µs,fact-pack-impl3 §1)。
    仅一族未收敛时仍走单腿 rebuild_lmdb(族级增量,2026-10-14 收敛批),
    工厂也只调一次(只建未收敛族)。
    v6 env 总是被建(空则空 env): Q3 不变量——v6 ptr 存在 ⇒ v6-aware 代码
    已重建过此源。progress 挂法:一遍路径 done4 + done6 单调递增地报
    (received 全程不回零,UI 行数不回跳);单腿路径 v4 原样、v6 经偏移
    包装上报(n4 + done),与旧双 pass 报法等价。
    covered4/covered6: 三态同 rebuild_lmdb——None=不写 .cov;int=照写
    调用方预计算值;Auto=写库循环内统计(流式位点用,免预扫描)。
    返回 (n4, n6) = 各族提交后的主库键数(DQ-2:键数即 .count 真值,供
    owner._count 直采;CsvSource 旧 count4/count6 证据数覆写通道已删)。
    raw: 原始数据路径(族级增量,2026-10-14 收敛批)。给出时每族先判
    needs_convert(raw, 族 base):ptr ≥ raw mtime 且 .rev 版本戳匹配
    (ADR 0009;该族已收敛)→ 跳过 —— 不建新纪元不动 reader,返回计数取
    现有 count sidecar。重试场景:单腿路径(一族已收敛)重试只做未收敛
    族,v4 不再每次全量重做;两族同建的一遍路径构建段中止则两族都弃、
    重试两族都重建(评审二-3 披露);与 registry
    _needs_rebuild_of 同谓词,触发车道与跳过判定恒一致。v6 ptr 缺失
    照建(needs_convert 对缺 ptr 恒 True,Q3 不变量不破)。
    intern_payloads/stage:原样透传(#658;字典化开关经此处下传,提交段
    心跳改走 `_lmdb.set_stage_sink` 注册口,`stage` 参数留给直接调用方
    和测试)。write_mode/records_sorted 同透传两腿与一遍分流(#658 PR3b:
    写法选择与有序声明,由 commit_dual_family 从 owner 属性构造/读取;
    单腿路径和 _dual_rebuild_one_pass 都吃同一份解析,不另写第二份)。
    raw 也原样透传(#669 混代守卫:每条腿各自记 raw 签名,建库
    期间 raw 被换 → 该腿弃提交;守卫在单腿 rebuild_lmdb 与一遍分流驱动
    里,子进程车道与进程内车道同盖,此处只传参不另设防)。raw_files 同
    透传(#675:目录型 raw 的清单钩子——firehol 直调本函数自传
    self._data_files,其余目录型源经 commit_dual_family 拿
    owner._data_files,清单内文件被换/清单本身变即弃该腿提交)。
    raw_sig0 同透传(返工必改 1:先读后提交的源在自己 rebuild 里读循环
    之前预取的签名,每腿拿它当一取——不传则各腿入口照旧自取,窗口从进
    驱动起算)。source_name:注册源名(#898 修批 P2-1),透传到提交尾的
    rebuild-log.ndjson `source` 字段;直调本函数的脚本/测试可缺省(None
    → ndjson 回落库名),生产链路由 commit_dual_family 从 owner.name 取。
    """
    # #913:绕过 commit_dual_family 的直调入口也要有物化打点(修批 S-1
    # 按实情改:今日生产无直调点,_source_base 走 commit 入口,剩的直调
    # 只在测试/脚本);生产链路 commit_dual_family 入口已先打,这里被
    # 「本轮已打」旗标抑制,不会双发。source_name 直调可缺省(None)。
    _tap_materialized(source_name)
    n4 = _converged_count(v4_base, raw)
    n6 = _converged_count(v6_base, raw)
    if n4 is None and n6 is None:
        # 两族都要建:一遍分流(#658 PR3c)——工厂一次、解析一次、
        # 序列化一次,两族批大小与写入顺序不变(产物逐字节相同的前提)。
        return _dual_rebuild_one_pass(
            records, v4_base, v6_base,
            on_commit4=on_commit4, on_commit6=on_commit6,
            covered4=covered4, covered6=covered6,
            progress=progress, covered_setter4=covered_setter4,
            covered_setter6=covered_setter6, total_est=total_est,
            intern_payloads=intern_payloads, stage=stage,
            write_mode=write_mode,             # #658 PR3b 透传一遍分流
            records_sorted=records_sorted,     # #658 PR3b 透传一遍分流
            derivable_fields=derivable_fields, # #1866 PR-3 透传一遍分流
            source_name=source_name,           # #898 修批 P2-1:源名透传 ndjson
            raw=raw, raw_files=raw_files, raw_sig0=raw_sig0)
    if callable(records):
        # 注意 PEP 289:genexp 最外层 iterable 在创建时即求值 —— 分区必须
        # 延迟到该族真正要建时才做,否则跳过的族仍白跑一整遍 harvest
        # (流式源 records() 的 full pass)。单腿路径才会走到这里;一遍
        # 分流路径工厂本来只调一次、不需分区。
        def _recs(v6: bool):
            return ((c, e) for c, e in records()
                    if (":" in c if isinstance(c, str) else c.version == 6) == v6)
    else:
        def _recs(v6: bool):
            return [(c, e) for c, e in records
                    if (":" in c if isinstance(c, str) else c.version == 6) == v6]
    if n4 is None:
        n4 = rebuild_lmdb(_recs(False), v4_base, on_commit=on_commit4,
                          covered=covered4,
                          progress=progress, covered_setter=covered_setter4,
                          total_est=total_est,
                          intern_payloads=intern_payloads, stage=stage,
                          write_mode=write_mode,             # #658 PR3b 透传两腿
                          records_sorted=records_sorted,     # #658 PR3b 透传两腿
                          derivable_fields=derivable_fields, # #1866 PR-3 透传两腿
                          source_name=source_name,           # #898 修批 P2-1
                          raw=raw,                       # #669 混代守卫透传
                          raw_files=raw_files,           # #675 目录清单透传
                          raw_sig0=raw_sig0)             # 返工必改 1:预取签名透传
    progress6 = None
    if progress is not None:
        def progress6(done, total):           # 闭包捕 n4(v4 腿已定)
            if done == 0 and total == 0:
                return                          # 空 pass:v4 已报终值,不复发
            progress(n4 + done, (n4 + total) if total > 0 else 0)
    if n6 is None:
        # v6 空重建:仅当 n4>0(主族健康)允许提交 —— v4-only feed 的
        # v6 幻影 count(如 sfs 10-11 build 的 1)随下次重建归零。
        n6 = rebuild_lmdb(_recs(True), v6_base, on_commit=on_commit6,
                          covered=covered6,
                          progress=progress6, ip_version=6,
                          covered_setter=covered_setter6,
                          total_est=max(0, total_est - n4),
                          allow_empty=n4 > 0,
                          intern_payloads=intern_payloads, stage=stage,
                          write_mode=write_mode,             # #658 PR3b 透传两腿
                          records_sorted=records_sorted,     # #658 PR3b 透传两腿
                          derivable_fields=derivable_fields, # #1866 PR-3 透传两腿
                          source_name=source_name,           # #898 修批 P2-1
                          raw=raw,                       # #669 混代守卫透传
                          raw_files=raw_files,           # #675 目录清单透传
                          raw_sig0=raw_sig0)             # 返工必改 1:预取签名透传
    return n4, n6


def _dual_rebuild_one_pass(records, v4_base: Path, v6_base: Path, *,
                           on_commit4, on_commit6, covered4, covered6,
                           progress, covered_setter4, covered_setter6,
                           total_est, intern_payloads, stage,
                           write_mode: "WriteMode | None" = None,
                           records_sorted: bool = False,
                           source_name: "str | None" = None,
                           derivable_fields: tuple = (),
                           raw, raw_files, raw_sig0) -> tuple[int, int]:
    """两族一遍分流(#658 PR3c,设计草案 658-第三张定稿 §5)。

    记录工厂只调一次;每条记录 CIDR 解析恰一次、orjson.dumps 恰一次
    (两族共用同一份载荷字节),按 net.version 分流进两个 lane(含 ':'
    的字符串只可能是 v6;已解析对象按 version)。每族批大小仍 BATCH_SIZE、
    写入顺序不变 —— 产物逐字节相同的前提。

    进度:done4 + done6 单调递增地报(received 不回跳),total 用
    len(records)/total_est(v4 原样 + v6 偏移包装两段报法的等价合一;
    test_rebuild_dual_family_progress_covers_v6 /
    test_dual_family_streaming_v6_progress_uses_total_est 钉住)。

    提交尾逐族照旧:零记录守卫(v6 空重建仅当 v4 主族健康)→ raw 中取
    (变了两 lane 一起 abort_all,谁都未提交)→ v4 提交(ptr + on_commit4)
    → v6 提交。v6 提交段的 raw 二取失败只弃 v6 —— v4 已提交,见
    test_rebuild_raw_change_guard.test_dual_family_v6_leg_abort_keeps_v4_commit。
    行为面与旧双 pass 的一处有意分歧(都是失败路径,盘面更保守):v4 空
    feed 可提交(首建/prev==0)而 v6 零记录守卫拒(幻影 count>0)时,旧
    双 pass 先提交空 v4 再抛,本路径两族都不提交直接抛——ptr 从未指向
    半套产物,状态更干净。
    """
    import time
    if stage is None:
        stage = _STAGE_SINK   # 子进程车道经 set_stage_sink 注册(#658 PR3a)
    mode = write_mode if write_mode is not None else DEFAULT_WRITE_MODE   # #658 PR3b 解析(与单族路径同一个表达式,不另写第二份)
    t_build0 = time.monotonic()   # #670:build_s 起点(含两族建库与写库循环)
    # #669 签名一取在先(窗口盖住流式工厂的读文件);随后工厂只调一次
    # (改前按族调两次、CSV 被解析两遍,#658 PR3c);严禁传裸生成器对象
    # (callable 契约见各源 rebuild)。
    raw_sig = raw_sig0 if raw_sig0 is not None else raw_signature(raw, raw_files)
    if callable(records):
        records = records()
    lane4 = _Lane(mode, v4_base, ip_version=4,
                  intern_payloads=intern_payloads, track_cov=covered4 is Auto,
                  records_sorted=records_sorted,   # #658 PR3b
                  derivable_fields=derivable_fields)   # #1866 PR-3:I-P3 剥字段用
    lane6 = _Lane(mode, v6_base, ip_version=6,
                  intern_payloads=intern_payloads, track_cov=covered6 is Auto,
                  records_sorted=records_sorted,   # #658 PR3b
                  derivable_fields=derivable_fields)   # #1866 PR-3:I-P3 剥字段用
    lane4.companions.append(lane6)   # 构建段任一 lane 中止,兄弟一起善后
    lane6.companions.append(lane4)
    total = len(records) if hasattr(records, "__len__") else total_est
    if progress is not None and total > 0:
        progress(0, total)

    def _prog():
        if progress is not None:
            done = lane4.n + lane6.n
            # 单调:done4+done6 只增;total 已知时 feed 增长跟随 received
            # (防 >100%),未知(0)时诚实报 0(UI --% 不定态)。
            progress(done, max(total, done) if total > 0 else 0)

    for cidr, evidence in records:
        net = _parse_any(cidr)   # 解析每条恰一次(评审二-9:两份解析合一份)
        if net is None:
            continue
        lane = lane6 if net.version == 6 else lane4
        tail = b""
        full = None
        if lane.derivable_fields:
            # 剥字段路径由 _strip_derivable 统一 dumps(未剥载荷即它返回
            # 的 full)——每条记录 orjson.dumps 恒恰一次,同单族循环。
            payload, tail, full = _strip_derivable(evidence, net,
                                                   lane.derivable_fields)
        else:
            payload = _dumps_copied(evidence)
        lane.add(net, payload, tail, full)
        # 哪个 lane 的批满了就在哪个 lane 的 flush 边界判停顿/提交。
        if len(lane.batch) >= BATCH_SIZE:
            lane.maybe_abort()
            lane.flush()
            _prog()
    lane4.flush()
    lane6.flush()
    t_built = time.monotonic()   # 构建循环结束点(评审二-2:两腿 build_s 用它,
    # 不再把 v4 提交尾灌进 v6 的 build_s;单腿路径不传,行为不变)
    _zero_records_guard(lane4, allow_empty=False)      # v4 主族守卫恒严格
    # v6 空重建仅当 v4 主族健康(n4>0)允许提交 —— v4-only feed 的 v6
    # 幻影 count 随下次重建归零(Q3/T4,语义不变)。
    _zero_records_guard(lane6, allow_empty=lane4.n > 0)
    _prog()
    # #669 中取:读循环一结束就再比一次,变了当场弃提交(省掉两族的提交
    # 段 sync + compact 且不产生纪元目录);提交段二取在 _commit_lane。
    changed, new_sig = _raw_sig_mismatch(raw_sig, raw, raw_files)
    if changed:
        lane4.abort_all()
        logger.warning(
            "rebuild %s: raw file changed during rebuild — aborting "
            "commit (ptr/sidecars untouched): %s %s -> %s",
            v4_base.name, raw, raw_sig, new_sig)
        raise RuntimeError(
            f"raw file changed during rebuild: {raw} "
            f"{raw_sig} -> {new_sig}")
    cov4 = lane4.cov if covered4 is Auto else covered4
    cov6 = lane6.cov if covered6 is Auto else covered6
    # v4 提交尾抛错(二取失败/seal 双失败/写旁表 ENOSPC 等)时 lane6 的
    # env 还开着、.new.<pid> 暂存还在盘上——v4 未提交或已提交,v6 都不
    # 提交,善后兄弟 lane(评审二-4;不动 lane4:它可能已 ptr 换名,
    # 不碰 target)。
    try:
        n4 = _commit_lane(lane4, stage=stage, covered=cov4,
                          covered_setter=covered_setter4, on_commit=on_commit4,
                          raw_sig=raw_sig, raw=raw, raw_files=raw_files,
                          t_build0=t_build0, build_end=t_built,
                          source_name=source_name)   # #898 修批 P2-1:源名进 ndjson
    except BaseException:
        lane6.mode.abort(lane6.env, lane6.staging)
        raise
    n6 = _commit_lane(lane6, stage=stage, covered=cov6,
                      covered_setter=covered_setter6, on_commit=on_commit6,
                      raw_sig=raw_sig, raw=raw, raw_files=raw_files,
                      t_build0=t_build0, build_end=t_built,
                      source_name=source_name)   # #898 修批 P2-1:源名进 ndjson
    return n4, n6


def commit_dual_family(owner, records, *,
                       cov4: "int | Auto | None",
                       cov6: "int | Auto | None",
                       progress=None,
                       raw_sig0: tuple | None = None,
                       total_est: int = 0) -> int:
    """rebuild_dual_family 提交 + owner 六态回写(全部覆写 rebuild 的共同尾巴;
    #656 起收编原三处直调 rebuild_dual_family 的站点尾巴)。

    owner: 任一 Source/IpListSource 实例(_lmdb_base/_lmdb6_base + 六个
    状态槽 + `_set_reader4`/`_set_reader6` 两个写入口,本函数把这对值经
    它们一次交出)。返回 n4 = rebuild 的返回值 = v4 主库键数(DQ-2:与 .count
    sidecar 同源;owner._count/_count6 直采,无行数/证据数覆写通道)。
    intern_payloads:读 owner 的同名属性,没有按 True(#658 PR3a:忘传
    从注释纪律变成结构上不可能)。rebuild_write_mode/records_sorted 同读
    owner 属性(#658 PR3b:写法选择 "legacy"(缺省)/"batched"、有序
    声明缺省 False;非法写法名 fail-loud)。
    cov4/cov6:三态,语义与 rebuild_dual_family 的 covered4/6 一致:
    int(显式覆盖数,提交后回写 owner._covered_*;基类物化车道
    covered_counts 的产物)= Auto 哨兵(写库循环内统计,#656 起接线:
    setter 回调落 owner._covered_*,提交时序与直调站点逐位相同,提交后
    不再覆写)= None(不写 .cov 旁表,提交尾把 None 回写 _covered_*;
    现役调用方不触发,与被调方同语义留通道)。
    total_est:原样透传 rebuild_dual_family(流式源无 __len__,进度条用
    上一轮计数估计;调用方须在重建前读好 owner._count+_count6——本函数
    提交尾会覆写这两个槽)。
    raw_files = owner._data_files(#675:SourceBase 底座
    钩子 #465 卡16,单文件源返回 [_path] 被普通文件分支忽略,目录型
    源返回声明清单供 #675 目录签名;每次取签名都重调,清单本身变了
    也算变)。raw_sig0 原样透传(返工必改 1:先读后提交的源——
    blocklist_de/echelon/cn_isp 经本函数传,cloud_ranges/rir_* 经
    Source.rebuild 直调 rebuild_dual_family 传——在自己 rebuild 里读
    之前预取签名传入,读窗口纳入守卫;不传则各腿入口自取)。
    """
    import time
    # #913:物化边界打点(fail-soft,见 _tap_materialized 注);源名取
    # owner.name,与提交链 ndjson source 字段同源(#898 修批 P2-1)。
    _tap_materialized(getattr(owner, "name", None))
    # #658 PR3a:字典化开关从 owner 身上读,调用方不再转传(忘传从注释
    # 纪律变成结构上不可能)。
    intern_payloads = bool(getattr(owner, "intern_payloads", True))
    # #658 PR3b:写法选择与有序声明同从 owner 属性读。非法写法名
    # fail-loud 不静默回落(与设计稿对开关非法值的同一裁决)。
    wm_name = getattr(owner, "rebuild_write_mode", "legacy")
    if wm_name == "legacy":
        write_mode = None                       # DEFAULT_WRITE_MODE(今日行为)
    elif wm_name == "batched":
        write_mode = BatchedWriteMode()         # 每次重建新实例:回退计数不跨纪元污染
    elif wm_name == "legacy_synced":
        # 每批提交自动落盘(#1978):同样每次重建新实例,与上面同纪律
        write_mode = SyncedLegacyWriteMode()
    else:
        raise ValueError(
            f"owner {type(owner).__name__}.rebuild_write_mode must be "
            f"'legacy', 'batched' or 'legacy_synced', got {wm_name!r}")
    records_sorted = bool(getattr(owner, "records_sorted", False))
    # #1866 PR-3:可推导字段名同从 owner 属性读(与 intern_payloads /
    # rebuild_write_mode / records_sorted 同一读法;I-P2 只接线,I-P3 起
    # 写库循环消费)。
    derivable_fields = tuple(getattr(owner, "derivable_fields", ()) or ())
    # 评审 P0-3(r2,#2195 N2):勾选源把清扁平槽并进 v4 提交回调,与换槽
    # 同栈——LMDB 槽切到新纪元那一刻 _flat4 就得是 None,不许等
    # rebuild_dual_family 返回才清(中间窗口 = v4 提交尾余段 + 整条 v6
    # 腿提交,旧纪元扁平件照常答查询);v6 腿弃提交时异常穿出,回调已
    # 清槽不留旧读槽。未勾选源照旧直传。
    if "v4" in getattr(owner, "flat_array", ()):
        def on_commit4(env, disjoint):
            owner._flat4 = None
            owner._set_reader4(env, disjoint)
    else:
        on_commit4 = owner._set_reader4
    auto4, auto6 = cov4 is Auto, cov6 is Auto
    n4, n6 = rebuild_dual_family(
        records, owner._lmdb_base, owner._lmdb6_base,
        on_commit4=on_commit4, on_commit6=owner._set_reader6,
        covered4=cov4, covered6=cov6,
        covered_setter4=(lambda v: setattr(owner, "_covered_ips", v))
        if auto4 else None,
        covered_setter6=(lambda v: setattr(owner, "_covered_v6_nets", v))
        if auto6 else None,
        progress=progress,
        total_est=total_est,
        source_name=getattr(owner, "name", None),   # #898 修批 P2-1:注册源名进 ndjson
        intern_payloads=intern_payloads,
        write_mode=write_mode,          # #658 PR3b:写法从 owner 属性选
        records_sorted=records_sorted,  # #658 PR3b:有序声明从 owner 属性读
        derivable_fields=derivable_fields,  # #1866 PR-3:同从 owner 属性读
        raw=owner._path,      # 族级增量:raw 已收敛的族跳过(两基类契约 _path=原始数据)
        raw_files=owner._data_files,   # #675:目录型源清单钩子,目录签名之尺
        raw_sig0=raw_sig0)             # 返工必改 1:源侧读前预取签名透传
    # 扁平件派生(#2195 N2,设计稿 §4.2 画法一):勾选 flat_array 的源在
    # LMDB 纪元换 ptr 之后流式派生一份只读扁平目录(读侧纯优化件)。
    # 失败只告警不抛:commit 的返回值与 LMDB 状态不受影响,扁平件缺失
    # = 读侧退 LMDB(ptr_matches 同纪元才接)。v6/嵌套库 build 内拒建。
    if "v4" in getattr(owner, "flat_array", ()):
        from . import _flatarray
        # 评审 P0-2(#2195 N2):先清旧扁平槽再 build——build 期间与失败
        # 后读槽都是 None(一律退 LMDB),不许旧纪元扁平件答新纪元查询;
        # open_reader 只在同纪元四件齐时才返 reader,不会把旧件接上。
        owner._flat4 = None
        try:
            _flatarray.build(owner._lmdb_base,
                             source_name=getattr(owner, "name", None),
                             derivable_fields=derivable_fields)
            # 同纪元新件就位,读槽热接上(rebuild 不走 _load_body,
            # 不重接要等下一次 load 才用扁平读)。
            owner._flat4 = _flatarray.open_reader(
                owner._lmdb_base, source_name=getattr(owner, "name", None))
            if owner._flat4 is not None:
                logger.info(
                    "flat reader active source=%s family=v4 epoch=%s",
                    getattr(owner, "name", None),
                    _flatarray.read_flat_ptr(owner._lmdb_base))
        except Exception:
            logger.warning("commit_dual_family %s: flat array build failed "
                           "(LMDB commit unaffected)",
                           getattr(owner, "name", None), exc_info=True)
    owner._count = n4
    owner._count6 = n6
    if not auto4:
        owner._covered_ips = cov4      # Auto 已由 covered_setter 提交时落槽
    if not auto6:
        owner._covered_v6_nets = cov6
    owner._loaded_at = time.time()
    return n4



def covered_ip_count(cidr_strs, *, ip_version: int = 4) -> int:
    """Σ 2^(host_bits) over the given CIDR strings.

    IPv4 by default: /32→1, /24→256, /16→65536. Bare IPs count as /32.
    O(1) memory — a running integer sum, no IPSet, no list — so it is safe
    to run over a million-row source. Invalid entries are skipped. A v6 CIDR
    (ip_version=6) is count-as-1 (v6 dual-family sources exist; streaming
    sources count in-loop via covered=Auto instead).
    """
    bits = 32 if ip_version == 4 else 128
    total = 0
    for cidr in cidr_strs:
        try:
            net = ipaddress.ip_network(cidr, strict=False)
        except (ValueError, TypeError):
            continue
        if ip_version == 6:
            total += 1                     # v6 space is astronomically large
            continue
        host_bits = bits - net.prefixlen
        if host_bits < 0:
            host_bits = 0
        total += 1 << host_bits
    return total


def backfill_disjoint(data_dir: Path) -> None:
    """旧库一次性补齐 .disjoint 标记。写前重读 ptr:epoch 已变则跳过(竞态保护)。
    #1192(#990 第二条终审):键库目录(`*.strkeys.lmdb.*`)也被上面的
    glob 吃进来——键是摘要、值是 JSON,detect_disjoint 的 _end_int 会
    ValueError 崩掉整个 backfill(2026-12-16 实测),base 名带 .strkeys.
    的跳过(与 scripts/materialize_source.sh 同票修的族清单同口径)。
    评审 P2(r2,#2195 N2):`x.lmdb.flat.<n>` 同样被 glob 吃成 base
    `x.lmdb.flat`,`.flat.ptr` 在时拿着纪元号去 open_env_read 一个没
    有 data.mdb 的目录,整个 backfill 抛错(与 .strkeys. 同形)——base
    名带 .flat. 的也跳过。"""
    bases = sorted({Path(str(p).rsplit(".", 1)[0])
                    for p in data_dir.glob("*.lmdb.*") if p.is_dir()
                    if not p.name.endswith(".new") and ".new." not in p.name})
    for base in bases:
        if ".strkeys." in base.name:
            print(f"{base.name}: skipped-strkeys")
            continue
        if ".flat." in base.name or base.name.endswith(".flat"):
            print(f"{base.name}: skipped-flat")
            continue
        epoch = read_ptr(base)
        if epoch is None:
            print(f"{base.name}: no-env")
            continue
        if parse_disjoint_sidecar(base, epoch) is not None:
            print(f"{base.name}: skipped-valid")
            continue
        env = open_env_read(base.parent / f"{base.name}.{epoch}")
        flag = detect_disjoint(env)
        env.close()
        if read_ptr(base) != epoch:                   # 扫描期间 rebuild 过 → 丢弃
            print(f"{base.name}: skipped-race")
            continue
        disjoint_path(base).write_text(f"{epoch} {1 if flag else 0}\n")
        print(f"{base.name}: {1 if flag else 0} (written)")


def _cli(argv: list[str]) -> None:
    if argv and argv[0] == "backfill-disjoint":
        d = Path(argv[1]) if len(argv) > 1 else Path("data")
        backfill_disjoint(d)
        return


if __name__ == "__main__":
    import sys
    _cli(sys.argv[1:])
