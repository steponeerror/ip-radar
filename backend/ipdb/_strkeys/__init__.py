"""证据索引(标准键库)包 —— 原 ipdb/_strkeys.py 整体搬入(#2388 波5)。

职责:每源一个小库的串行键库格式与读写层,`KEYS_FORMAT_REV` 的家。
入口:组合根(生产代码)只用 `__all__` 里的名字;tests 与 scripts 照旧
直连;CLI 走 `python -m ipdb._strkeys`(经 `__main__.py` 壳)。负索引边车
细节归卫星 `_strkeys_negidx`(包外 `from ipdb._strkeys import
_strkeys_negidx`);反查 `read_keys_rev` 在本模块,纪元指针存取归顶层
`_revindex` 模块。
改前先读:docs 仓 design-revised.md §2.1、`backend/tests/core/test_strkeys.py`。
不要放:键表查询编排(归 `_keytable`)、LMDB 通用环境(归 `_sources/_lmdb`)。

--- 以下为原模块 docstring ---

每源非 IP 键小 LMDB(伞票 #678 切法一,B2,工单 #981)。

三个威胁源(threatfox / urlhaus / tweetfeed)现在把域名 / URL / 哈希行
直接丢掉;本模块搭「每个源多一个小库存这些行的证据」的存储、重建接线
(rebuild_with_keys)与查询函数(read_rows)。真正把三个源接上是下一票
(B2b),本模块只用测试假源验证。

库名与 IP 库同一套布局(方便现有清理 / 演练脚本认得):
base = `<数据文件名>.strkeys.lmdb`,纪元目录 `<base>.<epoch>`、`<base>.ptr`、
`<base>.count`、暂存 `<base>.<epoch>.new.<pid>`;路径 / 纪元函数全部复用
_sources._lmdb(只 import,一个字不改它)。

键的编码(为什么不是直接放规范键):URL 规范键最长 2048 字符,超过 LMDB
单键上限 511 字节;dupsort 库的值也限 511 字节。所以用「摘要 + 序号」当
库键,证据原样放值里:

    库键 = sha256(规范键 UTF-8).digest() (32B) + b"\x00" + ">I" 序号  # 37B
    库值 = JSON {"k": 规范键, "e": 证据 dict}(sort_keys,紧凑,UTF-8)

序号 = 同一规范键内按写入顺序 0、1、2…。读时按前缀(摘要 + NUL)扫描,
取出 JSON 后必须核对 row["k"] == 规范键 才算数(防摘要碰撞,宁少算)。

.count = env 主库 entries = 证据行数(每行一条证据;同一键多条证据算多行),
scripts/backup_rehearsal.py 的「entries 对 .count」对账天然成立。

行值格式见 decode_row(格式 1 = JSON;格式 2 = 模板号 + 规范键,证据驻
templates 子库,用不用由 _decide_value_format 按预测公式自动判,ADR 0031);
代戳 KEYS_FORMAT_REV 在 StagedKeys.commit 里盖(.count 之后、.ptr 之前)。
键库提交不写 rebuild-log.ndjson(它的行以 IP 族 4/6 为字段前提),只进
容器日志。
"""
import hashlib
import itertools
import json
import math
import logging
import os
import shutil
import stat
import struct
import threading
import time
from datetime import datetime, timezone
from pathlib import Path
from typing import NamedTuple

import lmdb
import orjson

from .. import _psl, _revindex
from .._sources import _lmdb

logger = logging.getLogger(__name__)

# 写侧 env 初始 map 与上限(任务书 §1:初始 64 MiB,MapFull 翻倍、上限 2 GiB)。
MAP_SIZE_START = 64 * 1024 * 1024
MAP_SIZE_MAX = 2 * 1024 * 1024 * 1024
# 每个事务最多 2 万行(任务书 §1)。
BATCH_ROWS = 20_000
# 规范键长度上限(URL 规范键的档;超限 = 编程错误,stage_keys 抛)。
MAX_KEY_CHARS = 2048
# 证据索引记录件(#1002):每纪元一份,写进纪元目录(与 revindex.json 同
# 目录),随 .ptr 一起原子切换;三型条数在写入时数好落盘,请求期只读它。
KEYS_META_NAME = "keys_meta.json"

# 行值格式(ADR 0031 的 T1866-b 张)。格式 1 = JSON {"e":证据,"k":规范键}
# (现行);格式 2 = 0x01 + 模板号 >I + 规范键 UTF-8,证据驻 templates 子库(键 = 模板号
# >I,值 = 证据的紧凑 JSON)。解码两处出处:要 (规范键, 证据) 对的 decode_row、
# 只要规范键的 decode_row_key(#1889);写侧用不用格式 2
# 由 _decide_value_format 按规则自动判(不设名单,数据自己说话)。
TEMPLATES_DB_NAME = b"templates"
_FMT1_FIRST = b"{"        # 0x7B:格式 1 行值首字节
_FMT2_FIRST = b"\x01"     # 格式 2 行值首字节

# 键库自己的代码代戳(ADR 0031;同构 IP 族 HARVEST_REV,ADR 0009):commit
# 在 .count 之后、.ptr 之前盖 <base>.rev。1 留给「没有戳的旧纪元」——存量
# 缺戳 = 不匹配 → 首跑自愈重建(keys_rebuild_reason 第三腿 stale_rev);
# 改行值格式或写法时升它;_keys.recognize 的分型 / 规范化规则变了也升
# 它(#2195 裁决第 9 条,详见 _keys.recognize docstring)。
KEYS_FORMAT_REV = 2
# 字典模板表上限(不同证据数):超过 = 白养一张驻留内存的表,判回 JSON。
MAX_TEMPLATES = 1 << 20
# 预测判比线:pred_dict <= DICT_WIN_RATIO × pred_json 才用字典(宁少算:
# 贴平线不用)。
DICT_WIN_RATIO = 0.9
# 预测公式的每行/每模板开销常数(设计稿附录 B:LMDB 页开销实测拟合)。
_ROW_OVERHEAD_JSON = 14.5   # 格式 1:JSON 行值 + 页开销的每行常数
_ROW_OVERHEAD_DICT = 12     # 格式 2:0x01 + 4B 模板号 + 页开销的每行常数
_TEMPLATE_OVERHEAD = 26     # templates 子库每模板的键 + 页开销常数


def keys_base(source) -> Path:
    """源的非 IP 键库 base:`<数据文件名>.strkeys.lmdb`(与 IP 库
    `<数据文件名>.lmdb` 同目录同名族,演练 / 清理脚本按同一套布局认)。"""
    return Path(source._data_dir) / f"{source.filename}.strkeys.lmdb"


def _digest(canonical: str) -> bytes:
    return hashlib.sha256(canonical.encode("utf-8")).digest()


def rev_path(base: Path) -> Path:
    """键库自己的代码代戳文件(`<base>.rev`;同 IP 族 _lmdb.rev_path 形状)。"""
    return base.parent / (base.name + ".rev")


def read_keys_rev(base: Path) -> int | None:
    """读键库代戳:缺文件或不是整数 → None(同 _lmdb.read_ptr 口径:
    存量缺戳 = 不匹配 → 首跑自愈重建)。"""
    p = rev_path(base)
    if not p.exists():
        return None
    try:
        return int(p.read_text().strip())
    except (ValueError, OSError):
        return None


# 桶记录头(#1865 第②步,任务书 §3.2,4 字节小端值长 + 4 字节小端
# 收割序号(第一遍里这是第几条记录,从 0 起;只用于出错时定位原始证据)
# + 32 字节摘要;后面跟值
# 字节。桶里不存规范键:库键只需要摘要,值里本来就带 "k":规范键(裁决
# R3:少存一个字段;两个规范键撞出同一摘要时 D 写成两行、比普通 put 的
# 静默覆盖多保住一行证据,读侧 read_rows 本来就按 row["k"]==key 核对)。
_BUCKET_HEAD = struct.Struct("<II32s")

# _estimate_map_size 的两个常数(#1865 第②步,任务书 §3.4):主库「已用
# 页 / 原始字节」排序追加下实测 1.07–1.11(设计者探针,附录 A.6),留
# 4–7 个点;反查子库「已用字节 / 行数」镜像库实测 84–129,取 192 ≈ 上限
# × 1.5。〔实测:小样本 + 镜像库〕低估不出错:_grow_map 翻倍兜底,只多
# 一次翻倍。
MAP_HEADROOM = 1.15
IDX_BYTES_PER_ROW = 192


def _db_key_from_digest(digest: bytes, seq: int) -> bytes:
    """库键布局的唯一出处:摘要(32B)+ NUL + >I 序号 = 37 字节。
    _db_key 是它的规范键包装。"""
    return digest + b"\x00" + struct.pack(">I", seq)


def _db_key(canonical: str, seq: int) -> bytes:
    return _db_key_from_digest(_digest(canonical), seq)


def _db_value(canonical: str, evidence: dict) -> bytes:
    return json.dumps(
        {"k": canonical, "e": evidence},
        sort_keys=True, ensure_ascii=False, separators=(",", ":"),
    ).encode("utf-8")


def _e_segment(evidence) -> bytes:
    """证据段的唯一出处:_db_value 里 "e" 那一段的逐字节形状(同一对
    参数,sort_keys + 紧凑 + ensure_ascii=False)。格式 2 的模板字节、
    第一遍收割的模板统计、第二遍写行的模板号查表都用它;测试钉住
    b'{"e":' + _e_segment(e) + ... == _db_value(k, e)(T10)。"""
    return json.dumps(
        evidence,
        sort_keys=True, ensure_ascii=False, separators=(",", ":"),
    ).encode("utf-8")


def _bad_value_desc(node, path="evidence", *, big_ints=False):
    """#1890:逐值扫证据,返回第一个坏值的「种类 + 字段路径」一句描述,
    干净返回 None。非有限浮点(NaN / Infinity / -Infinity)恒报——
    json.dumps 写得出、orjson 拒收,两遍口径必分歧;64 位外整数仅
    big_ints=True 时报(orjson 照收它们,不拒,丙档只拒非有限浮点;
    该旗标给格式 2 模板查号失败的定位描述用)。"""
    if isinstance(node, bool):
        return None
    if isinstance(node, float):
        if math.isnan(node):
            return f"NaN at {path}"
        if math.isinf(node):
            kind = "Infinity" if node > 0 else "-Infinity"
            return f"{kind} at {path}"
        # 本机 orjson 实测(#1890):超过 64 位的整数它照收但转成 float,
        # 重序列化后与第一遍模板对不上——模板查号失败的定位描述用。
        if big_ints and node.is_integer() and abs(node) >= 2 ** 63:
            return (f"integer beyond 64-bit range (orjson re-parses it "
                    f"as float {node!r}) at {path}")
    elif isinstance(node, int):
        if big_ints and not (-2 ** 63 <= node < 2 ** 64):
            return f"integer out of 64-bit range at {path}"
    elif isinstance(node, dict):
        for k, v in node.items():
            d = _bad_value_desc(v, f"{path}.{k}", big_ints=big_ints)
            if d is not None:
                return d
    elif isinstance(node, list):
        for i, v in enumerate(node):
            d = _bad_value_desc(v, f"{path}[{i}]", big_ints=big_ints)
            if d is not None:
                return d
    return None


def _nonfinite_error_text(ordinal, desc, bucket_no, template_note=None):
    """#1890 统一报错句(丙档,所有者 2026-12-23 代裁;裁决件
    docs/reports/2026-12-20-batch-1200/rulings-20261223-delegated.md):
    非有限浮点整源重建失败、不丢行,文案同一句,带收割序号(第几行)、
    坏值种类与字段路径、桶号;格式 2 的第二遍解析失败再补模板注脚。
    取代旧「could not parse evidence JSON (json/orjson divergence…)」
    与误导性的「template id missing…bug」(那是脏值,不是代码 bug)。"""
    text = (
        "non-finite float in evidence JSON (json.dumps writes it, orjson "
        "rejects it — rebuild fails for this source, no row dropped): "
        f"record #{ordinal} (bucket {bucket_no:02x}): {desc}")
    if template_note:
        text += f" ({template_note})"
    return text


class TemplateMissingError(ValueError):
    """格式 2 行值解引用的模板缺号(ADR 0031):证据字典缺失是库损坏,
    必炸不降级(词汇表 interning 词条;无证据≠清白——静默空返回会把
    「查不到」伪装成「没有证据」)。decode_row 抛它;read_rows 不当坏
    行吞,一直向上抛到 Registry.lookup_key 为止,由它记 WARNING 后跳过
    该源(不炸查询链;实际表现 = 每次查询一行告警、该源本次缺席)。
    是 ValueError 子类:批量扫描口
    (iter_rows / _iter_staged / scan_keyset)现行的坏行计数口径不变,按坏
    行跳过;scan_canonical_keys 只解规范键、不查模板,遇不到它(#1889)。"""


def _templates_db(env, txn):
    """templates 子库句柄(格式 2 行值的证据解引用用),无此子库(格式 1
    纪元)返回 None。只捕 lmdb.NotFoundError。
    #1883 评审 P2-3:先前这里有一份按 env.path() 缓存的 (weakref, db)
    句柄缓存(照 _sources._lmdb._payloads_db 的做法)加一把锁,但四个
    调用方(read_rows / iter_rows / _iter_staged / keyed_evidence,#1889
    起全扫口只解规范键不再调它)全部在事务内传 txn,生产永远走不到「无 txn 才缓存」那条
    分支——缓存 / weakref / 锁是不可达路径(Speculative Generality),
    删。代价原本是三个全扫口每行一次 env.open_db,现在由调用方每个
    事务解析一次句柄、经 decode_row 的 tpl_db 形参往下传,open_db 每
    事务一次。txn 内开子库必须把 txn 传给 open_db(py-lmdb 不传事务
    走隐式独立事务,句柄对当前事务不可见;_payloads_db 的注释写了
    这条),所以 txn 是必填形参。"""
    try:
        return env.open_db(TEMPLATES_DB_NAME, create=False, txn=txn)
    except lmdb.NotFoundError:
        return None


def decode_row(env, txn, key: bytes, value: bytes, tpl_db) -> tuple:
    """要 (规范键, 证据) 对的行值唯一解码出处(ADR 0031,T1866-b K1):认格式 1(首字节
    0x7B,JSON {"e":证据,"k":规范键})和格式 2(首字节 0x01,模板号
    >I + 规范键 UTF-8,证据在 templates 子库),返回 (规范键, 证据)。
    四处读(read_rows / iter_rows / _iter_staged /
    keyed_evidence.scan_keyset)经它;只要规范键的 scan_canonical_keys 走
    decode_row_key。两个函数共用 _fmt1_parts / _fmt2_parts,格式 3 出现时
    改这一小节(两个函数各加一个分支),test_strkeys_format2_read.py 钉住
    两者同答案。
    解析不了(未知首字节 / 缺 k / 模板缺号 / 截断 / 非 UTF-8)抛
    ValueError:调用方按各自现行的坏行口径处理(计数跳过或核键跳过),
    解引用缺失必炸不降级(词汇表 interning 词条)。
    key 形参 = 查询键,解码本身不用;防摘要碰撞的 canonical == key 核对
    留在调用方(read_rows,宁少算),签名统一收在这里只是让四处调用形状
    一致。tpl_db 形参 = 调用方在本事务内用 _templates_db(env, txn)
    预解析好的 templates 子库句柄(#1883 评审 P2-3:每事务一次 open_db,
    不在逐行路径里;格式 1 行用不到,传 None 也行)。"""
    first = value[:1]
    if first == _FMT1_FIRST:
        canonical, row = _fmt1_parts(value)
        return canonical, row.get("e")
    if first == _FMT2_FIRST:
        tpl_id, canonical = _fmt2_parts(value)
        if tpl_db is None:
            raise TemplateMissingError(
                f"format-2 strkeys row but no templates sub-db (env {env.path()})")
        raw_tpl = txn.get(struct.pack(">I", tpl_id), db=tpl_db)
        if raw_tpl is None:
            raise TemplateMissingError(
                f"strkeys template {tpl_id} missing (env {env.path()})")
        return canonical, json.loads(raw_tpl.decode("utf-8"))
    raise ValueError("unknown strkeys row format")


def _fmt1_parts(value: bytes) -> tuple:
    """格式 1 行值自带的部分:整行 JSON → (规范键, 整行 dict);证据 = row["e"]。
    decode_row 与 decode_row_key 共用(#1889):格式 1 的三条检查只写这一份。"""
    row = json.loads(value.decode("utf-8"))
    if not isinstance(row, dict):
        raise ValueError("strkeys row JSON is not an object")
    canonical = row.get("k")
    if canonical is None:
        raise ValueError("strkeys row JSON missing 'k'")
    return canonical, row


def _fmt2_parts(value: bytes) -> tuple:
    """格式 2 行值自带的部分:(模板号, 规范键)。证据不在行里,在 templates 子库。"""
    if len(value) < 5:
        raise ValueError("truncated format-2 strkeys row")
    return struct.unpack_from(">I", value, 1)[0], value[5:].decode("utf-8")


def decode_row_key(value: bytes) -> str:
    """只解规范键(#1889):行值里自带什么就解什么,不碰 templates 子库、不解析
    证据——收集名字(scan_canonical_keys)用不到证据。和 decode_row 相邻、共用
    _fmt1_parts / _fmt2_parts:出格式 3 时两个函数各加一个分支,
    test_strkeys_format2_read.py 钉住两者同答案。行值自己坏了(截断 / 非 UTF-8 /
    缺 k / 未知首字节)照 decode_row 抛 ValueError;模板缺号在这里遇不到。
    注意格式 1 行 k 非字符串时返回值不是 str(#1908 评审 P2-5):全扫口靠
    isinstance(key, str) 兜住;返回标注按任务书 §3.3 保留 -> str,泛化留给
    所有者裁。"""
    first = value[:1]
    if first == _FMT1_FIRST:
        return _fmt1_parts(value)[0]
    if first == _FMT2_FIRST:
        return _fmt2_parts(value)[1]
    raise ValueError("unknown strkeys row format")


class StagedKeys:
    """暂存好的键库(未提交)。commit / abort 二选一,均恰好一次。

    n_keys 与 n_rows 恒等:一行证据 = 一个库键(dupsort 不用,同一规范
    键的多条证据按序号各占一个库键),所以提交日志只打 keys=(#981 评审
    G:n_rows 字段保留——调用方在用,但日志两数恒等易误读成键 ≠ 行)。
    K1(#1031)起 n_keys 取自开子库之前:反查索引的 revindex 子库会让
    主库多一条登记记录,恒等只在「开子库之前取」这个前提下成立。
    """

    def __init__(self, base: Path, epoch: int, target: Path, staging: Path,
                 n_keys: int, n_rows: int, raw_sig,
                 reverse_index: "_revindex.IndexStats | None" = None,
                 type_counts: "dict[str, int] | None" = None,
                 raw_files_sig: "list[dict] | None" = None,
                 value_format: int = 1, n_templates: int = 0):
        self.base = base
        self.epoch = epoch
        self.target = target
        self.staging = staging
        self.n_keys = n_keys      # env 主库 entries = 证据行数(恒等,见类注)
        self.n_rows = n_rows
        self.raw_sig = raw_sig    # stage_keys 入口记的原始文件签名(rebuild_with_keys 第 4 步二取比对用)
        # 反查索引:建成 = IndexStats 计数;开关关着或建失败 = None(#1031)。
        self.reverse_index = reverse_index
        # keys_meta.json 输入(#1002):三型计数(stage_keys 收行时按
        # _revindex.key_type_of 数好)+ 原始文件签名(raw_files_signature,
        # 读侧判「落后一轮」用)。None = 直接构造的旧调用方,commit 不写
        # 记录件(向后兼容,读侧按 unknown 如实报)。
        self.type_counts = type_counts
        self.raw_files_sig = raw_files_sig
        # 行值格式与模板条数(ADR 0031):keys_meta.json 记账用;格式 1
        # 时 n_templates 恒 0。
        self.value_format = value_format
        self.n_templates = n_templates

    def commit(self) -> None:
        """提交:rename 暂存 → .count → .ptr LAST → prune 旧纪元。

        提交顺序与 _lmdb._commit_lane 同律:先 .count(_write_staged 自换名),
        .ptr 最后;然后删 < epoch 的旧纪元目录(照 _commit_lane 提交后
        的旧纪元 prune 循环)。两次 rename 级操作,窗口毫秒级。
        """
        # keys_meta.json 先刷进暂存目录(#1002),再改名提交:一旦 .ptr
        # 切到新纪元,读侧一定能读到完整记录件。写失败只 WARNING 照常
        # 提交(照 revindex.json 先例:约 200 字节的记账文件不挡数据
        # 切换;读侧随后报 unknown,页面写「等它下一次刷新」,如实状态)。
        # 只有 OSError 被吞,其他异常照常抛出。
        if self.type_counts is not None:
            meta = {
                "format": 1,
                "counts": dict(self.type_counts),
                "total": self.n_keys,
                "built_at": datetime.now(timezone.utc).strftime(
                    "%Y-%m-%dT%H:%M:%SZ"),
                "raw_sig": self.raw_files_sig,
                # 行值格式与模板条数(ADR 0031);format 仍是 1(记录件
                # 顶层版本,校验 _validate_keys_meta 不动,多键不拒)。
                "value_format": self.value_format,
                "templates": self.n_templates,
            }
            try:
                write_keys_meta(self.staging, meta)
            except OSError as exc:
                logger.warning(
                    "keys %s: keys_meta.json write failed (%s: %s) — "
                    "committing without record", self.staging,
                    type(exc).__name__, str(exc)[-200:])
        # 不用 _lmdb 的 compact:非 writemap 的 env 文件就是真实数据量,
        # os.rename 暂存目录即提交。
        os.rename(self.staging, self.target)
        count = _lmdb.count_path(self.base)
        _lmdb._write_staged(count, str(self.n_keys))
        # 键库自己的代码代戳(ADR 0031,KEYS_FORMAT_REV):.count 之后、
        # .ptr 之前——.ptr 仍是最后一个落盘的文件;戳缺失或不等 =
        # keys_rebuild_reason 第三腿 stale_rev,启动自愈重建。
        rev = rev_path(self.base)
        _lmdb._write_staged(rev, str(KEYS_FORMAT_REV))
        ptr = _lmdb.ptr_path(self.base)
        _lmdb._write_staged(ptr, str(self.epoch))   # ptr LAST
        if self.base.parent.exists():                                # best-effort prune older epochs
            for child in self.base.parent.iterdir():
                name = child.name
                if child.is_dir() and name.startswith(self.base.name + "."):
                    head = name[len(self.base.name) + 1:].split(".")[0]
                    if head.isdigit() and int(head) < self.epoch:
                        shutil.rmtree(child, ignore_errors=True)
        # 只打 keys=:n_rows 恒等(一行证据 = 一个库键,类注释),两数并
        # 打易被读成「键 ≠ 行」的 IP 库语义(#981 评审 G)。
        logger.info("rebuild %s keys committed: epoch=%d keys=%d "
                    "reverse_index=%s",
                    self.base.name, self.epoch, self.n_keys,
                    (f"built(items={self.reverse_index.items})"
                     if self.reverse_index is not None else "not_built"))

    def abort(self) -> None:
        """弃提交:删暂存;旧 ptr / 旧纪元 / .count 原样。"""
        shutil.rmtree(self.staging, ignore_errors=True)


def _iter_rows(source, type_counts, rev_flags=None):
    """逐行产出 (规范键, 证据 dict),手里不留整张表(#992)。校验、to_dict、
    三型计数和原先的收行循环逐句相同,只是把 append 换成 yield。生成器
    要被 next() 推进才跑代码,所以调用方在开库之前先取第一行:第一行
    非法时照旧在开库之前抛 ValueError。
    rev_flags 非 None 时顺手记反查条目的三个来路有没有出现过(A1′,
    #1865 设计稿 §2.2):证据里的 malware_name、域名/网址键、网址键
    (_revindex._classify_one 的三个入口)。全否 ⇒ build_entries 条目
    必为 0,stage_keys 就不跑归类与建索引;布尔取保守超集(键型认出
    就记,不预判 registrable 结果)——宁少跳勿错跳。"""
    # #1371(decisions.md D2):建库收到的类型超出源类 key_types 声明 →
    # 每 (源, 类型) 只记一行 WARNING,键照常入库(证据不灭失;测试面
    # 由各源「收割类型 ⊆ 声明」用例钉住)。未声明(如鸭子型桩源,
    # keys_status 面的最小 fake,无声明语义)= 每个类型各记一行。
    # getattr 仅服务桩源;声明值不会是 None(#1371 评审 P3,去无依据 or ())。
    declared = getattr(source, "key_types", ())
    warned_types: set[str] = set()
    for canonical, ev in source.harvest_keys():
        if not canonical or "\x00" in canonical or len(canonical) > MAX_KEY_CHARS:
            raise ValueError(
                f"{getattr(source, 'name', source)}: invalid canonical key "
                f"{canonical!r} (empty / NUL / > {MAX_KEY_CHARS} chars)")
        # 证据与该源 IP 行用的 Evidence 同构:to_dict() 落库;裸 dict 也收
        # (测试假源形状),证据不丢。
        d = ev.to_dict() if hasattr(ev, "to_dict") else dict(ev)
        yield canonical, d
        # 三型计数(#1002):单一权威判法 _revindex.key_type_of(它调
        # _keys.recognize 并核对往返),不在本模块另抄一套前缀正则——
        # 今后 _keys 收紧规则时自动同步。认不出(None)不强行塞型、不
        # 抛(测试假源喂非标准串不炸重建),total 仍等于 n_keys;正常
        # 源恒 domain+url+hash == total。纯函数,不受反查索引开关影响。
        kt = _revindex.key_type_of(canonical)
        if kt is not None:
            type_counts[kt] += 1
            if kt not in declared and kt not in warned_types:
                warned_types.add(kt)
                logger.warning(
                    "rebuild %s: harvested %s keys not declared in "
                    "key_types %s (#1371, decisions.md D2) — keys kept",
                    getattr(source, "name", source), kt, list(declared))
        if rev_flags is not None:
            if d.get("malware_name"):
                rev_flags["malware_name"] = True
            if kt in ("domain", "url"):
                rev_flags["host_key"] = True
            if kt == "url":
                rev_flags["url_key"] = True


def _iter_staged(env):
    """主库写完后按键序重扫暂存 env,逐行产出 (规范键, 证据 dict),给反查
    索引当行来源(#992;键过滤同 iter_rows,只认 37 字节的证据行键)。
    库键 = sha256(规范键) + NUL + 序号,序号就是收割顺序,所以同一规范
    键的多行在这里相邻、先后不变。本生成器不再喂 classify_rows /
    build_entries(它们留给测试当参照模型),而是直接被
    _build_reverse_index 的第一遍 _rev_pass1 消费:名次在第一遍用
    _revindex.rank_of 算好落进桶记录,第二遍 _entry_items 按
    「名次高者胜、名次相同取靠后一行」选胜者——与旧 build_entries
    吃收割顺序列表时的名次规则逐条等价(urlhaus / phishdestroy /
    phishing_database 真数据对拍 SAME,见 #1865 第③步实现报告 F2)。
    这里的读事务在第一遍写桶文件期间就结束,不在第二遍 _write_index
    开子库写的时候持有;n_keys 在此之前已取,不受影响。"""
    with env.begin() as txn:
        # 模板句柄每事务解析一次往下传(#1883 评审 P2-3);暂存环境格式 2
        # 时子库必在(_write_templates 在回扫之前跑),None = 格式 1。
        tpl_db = _templates_db(env, txn)
        for k, v in txn.cursor():
            if len(k) != 37 or k[32:33] != b"\x00":
                continue
            yield decode_row(env, txn, k, v, tpl_db)


def _grow_map(env) -> None:
    """「写满翻倍」(#1031 抽出,行为不变):map
    翻倍、上限 MAP_SIZE_MAX、到顶抛;lmdb 2.x(cffi)方法名 set_mapsize,
    新别名 set_map_size——两版都在时优先新名,仅老名时退老名。索引写
    入(_write_index / drop_reverse_index)遇 MapFullError 也走这里。"""
    size = env.info()["map_size"]
    new_size = min(size * 2, MAP_SIZE_MAX)
    if new_size <= size:
        raise RuntimeError(
            f"strkeys staging map exhausted at cap {MAP_SIZE_MAX}")
    setter = getattr(env, "set_map_size", None)
    if setter is None:
        setter = env.set_mapsize
    setter(new_size)


def _estimate_map_size(n_rows: int, sum_val_bytes: int, build_index: bool,
                       value_format: int = 1, sum_key_bytes: int = 0,
                       tpl_bytes_total: int = 0, tpl_count: int = 0) -> int:
    """按收割到的原始字节一次给足映射(裁决 Q2 原话「库大小按预估一次
    给足映射」;#1865 第②步任务书 §3.4)。writemap=False 下 data.mdb
    文件长度随写入增长,映射只是地址空间预留,给足不多占盘。低估不出
    错:_grow_map 翻倍兜底。MAP_SIZE_START 同时是下限与取整单位;
    MAP_SIZE_MAX 是上限——估得比上限大也不在这里抛(夹到上限,真写不
    下时 _grow_map 到顶抛现行的 exhausted 错)。函数体直接读模块级常量
    (不写默认参数):测试要压低常数来强制低估(T3/T6/T8)。
    value_format=2(ADR 0031):行值缩成 5 + 规范键字节,模板表另计
    T × (4 + 模板均值);判格式在开库之前,四个数这里都已在手里。
    templates 子库登记记录那几十字节由余量覆盖。"""
    if value_format == 2:
        raw = (n_rows * (37 + 5) + sum_key_bytes
               + tpl_count * 4 + tpl_bytes_total)
    else:
        raw = n_rows * 37 + sum_val_bytes
    est = raw * MAP_HEADROOM + (n_rows * IDX_BYTES_PER_ROW if build_index else 0)
    size = max(MAP_SIZE_START, math.ceil(est / MAP_SIZE_START) * MAP_SIZE_START)
    return min(size, MAP_SIZE_MAX)


class _TemplateStats:
    """第一遍收割顺手统计的模板表(_spill_buckets 填,判格式与第二遍
    写行共用)。len(templates) 一超过 MAX_TEMPLATES 置 capped 并清空两个
    容器(保内存:表不再驻留),之后只数行数和键字节。"""

    def __init__(self):
        self.templates: dict[bytes, int] = {}   # sha256(模板字节) → 编号
        self.tpl_bytes: list[bytes] = []        # 编号 → 模板字节(首见序)
        self.sum_key_bytes = 0                  # 规范键 UTF-8 字节总数
        self.sum_tpl_bytes = 0                  # 模板字节总数(未封顶时)
        self.n_rows = 0
        self.capped = False

    def note(self, canonical: str, ev) -> None:
        self.n_rows += 1
        self.sum_key_bytes += len(canonical.encode("utf-8"))
        if self.capped:
            return
        seg = _e_segment(ev)
        h = hashlib.sha256(seg).digest()
        tid = self.templates.get(h)
        if tid is not None:
            return
        if len(self.templates) >= MAX_TEMPLATES:
            self.capped = True
            self.templates = {}
            self.tpl_bytes = []
            return
        self.templates[h] = len(self.templates)
        self.tpl_bytes.append(seg)
        self.sum_tpl_bytes += len(seg)


def _decide_value_format(n_rows: int, sum_val_bytes: int,
                         stats: _TemplateStats) -> tuple[int, dict | None]:
    """用不用字典不设名单,数据自己说话(ADR 0031 决策五):预测公式
    (设计稿附录 B)两侧算完比一下——pred_dict ≤ 0.9 × pred_json 且
    不同证据数 ≤ 2^20 且没收顶才用格式 2,否则判回 JSON(threatfox
    行行不同的源省的是内存,不是盘)。返回 (value_format, template_ids);
    template_ids 只有格式 2 才非 None(sha256(模板字节) → 编号)。
    n_rows == 0 不会到这里(零行守卫在前)。预测数字单出一把尺
    _predict_bytes(stage_keys 的日志与这里共用,防两处漂移)。"""
    pred_json, pred_dict = _predict_bytes(n_rows, sum_val_bytes, stats)
    if (not stats.capped and len(stats.templates) <= MAX_TEMPLATES
            and pred_dict <= DICT_WIN_RATIO * pred_json):
        return 2, dict(stats.templates)
    return 1, None


def _predict_bytes(n_rows: int, sum_val_bytes: int,
                   stats: _TemplateStats) -> tuple[float, float]:
    """预测公式(设计稿附录 B):格式 1 = n × (37 + 值字节均值 + 14.5);
    格式 2 = n × (37 + 5 + 规范键均值 + 12) + T × (4 + 模板均值 + 26)。
    返回 (pred_json, pred_dict)。"""
    t = len(stats.templates)
    pred_json = n_rows * (37 + sum_val_bytes / n_rows + _ROW_OVERHEAD_JSON)
    # t == 0(封顶清空或全部行同证据之外的情况)模板项为 0,不除零
    tpl_term = (t * (4 + stats.sum_tpl_bytes / t + _TEMPLATE_OVERHEAD)
                if t else 0.0)
    pred_dict = (n_rows * (37 + 5 + stats.sum_key_bytes / n_rows
                           + _ROW_OVERHEAD_DICT) + tpl_term)
    return pred_json, pred_dict


def _spill_buckets(rows, buckets_dir) -> tuple[int, int, _TemplateStats]:
    """第一遍(#1865 第②步):收割只跑一遍(infra 噪声闸的排除留痕不能
    记两次),每行按「摘要首字节」写进 256 个桶文件之一。手里不留行,
    桶文件在暂存目录 <staging>/buckets/ 里(R1 路 A:暂存目录本来就在
    cleanup_stale / drop_staging 的名单里,崩溃残留随既有清扫走)。返回
    (行数, 值字节总数, 模板统计,给 _estimate_map_size /
    _decide_value_format)。
    收割序号 = 第一遍里这是第几条记录(只用于出错时定位:拿着序号
    itertools.islice(_iter_rows(...), ordinal, None) 就能取回原始证据)。"""
    buckets_dir.mkdir(parents=True, exist_ok=True)
    # 256 个文件以追加方式全开(缺省 8 KiB 缓冲,合计约 2 MB);
    # digest[0] 就是文件名(两位小写十六进制 = 库键的前 8 位,所以桶号
    # 升序 = 库键升序,第二遍按桶号走即可)。
    handles = [(buckets_dir / f"{i:02x}").open("ab") for i in range(256)]
    n_rows = 0
    sum_val_bytes = 0
    stats = _TemplateStats()
    try:
        for canonical, ev in rows:
            digest = _digest(canonical)
            # #1890(丙档):第一遍就地拒非有限浮点——格式 1 的库值就是
            # 这里写下的 JSON 原文(第二遍格式 1 原样落库),格式 2 同值
            # 原先要到第二遍 orjson 才炸;两路现在同一句报错、同一时点
            # 整源失败(#1883 评审 P2-5:不丢行,不清洗——清洗甲档挂账)。
            desc = _bad_value_desc(ev)
            if desc is not None:
                raise RuntimeError(
                    _nonfinite_error_text(n_rows, desc, digest[0]))
            value = _db_value(canonical, ev)
            handles[digest[0]].write(
                _BUCKET_HEAD.pack(len(value), n_rows, digest) + value)
            n_rows += 1
            sum_val_bytes += len(value)
            stats.note(canonical, ev)
            # #1987:分桶段心跳(生产实测整段 >60min 零输出被静默线杀);
            # 节流在 heartbeat_stage 内部,非子进程车道 no-op。
            _lmdb.heartbeat_stage("keys-spill", n_rows)
    finally:
        for h in handles:
            h.close()
    return n_rows, sum_val_bytes, stats


def _read_bucket(path) -> list[tuple[bytes, int, bytes]]:
    """整桶读回(值连同摘要一起拿)。摘要均匀时单桶原始字节约 10 MB,
    但 urlhaus 这类少数主机占多数行的源实测一桶可以到 148,707 条
    (全源 36%),所以生产路径(#1865 第③步起)改用
    _read_bucket_table + os.pread 不整读;本函数保留给截断记录测试与
    小桶。记录不完整 = 写到一半崩溃或代码 bug,不静默跳过。"""
    data = path.read_bytes()
    out: list[tuple[bytes, int, bytes]] = []
    off = 0
    while off < len(data):
        if len(data) - off < _BUCKET_HEAD.size:
            raise RuntimeError(
                f"truncated bucket record in {path.name} at offset {off}")
        vlen, ordinal, digest = _BUCKET_HEAD.unpack_from(data, off)
        off += _BUCKET_HEAD.size
        if len(data) - off < vlen:
            raise RuntimeError(
                f"truncated bucket record in {path.name} at offset {off}")
        out.append((digest, ordinal, data[off:off + vlen]))
        off += vlen
    return out


def _read_bucket_table(path) -> list[tuple[bytes, int, int, int]]:
    """桶只读头和摘要,不读值(R3 路 A,#1865 第③步第二个提交):
    返回 [(摘要, 收割序号, 值偏移, 值长)]。不 read_bytes() 整桶:
    urlhaus 实测 20 号桶 148,707 条,整读时匿名页 22 → 173 MB;按偏移
    pread 后手里只剩这张表。与反查侧 _read_rev_bucket_table 的表形状
    不同:主库的库键只有摘要(排序不需要值),也没有名次。记录不完整
    = 写到一半崩溃或代码 bug,不静默跳过。"""
    table: list[tuple[bytes, int, int, int]] = []
    size = path.stat().st_size
    off = 0
    with open(path, "rb", buffering=0) as fd:
        fdno = fd.fileno()
        while off < size:
            if size - off < _BUCKET_HEAD.size:
                raise RuntimeError(
                    f"truncated bucket record in {path.name} at offset {off}")
            vlen, ordinal, digest = _BUCKET_HEAD.unpack(
                os.pread(fdno, _BUCKET_HEAD.size, off))
            off += _BUCKET_HEAD.size
            if size - off < vlen:
                raise RuntimeError(
                    f"truncated bucket record in {path.name} at offset {off}")
            table.append((digest, ordinal, off, vlen))
            off += vlen
    return table


def _bucket_sort_key(record):
    """桶内排序键 = 摘要;单独成函数是给 T4 的接缝(测试把它换成恒空
    来证乱序守卫)。入参形状(#1865 第③步起)= (摘要, 收割序号) 二元
    (值不再随行传入,排序不需要它)。list.sort 稳定:同摘要保持收割
    先后,序号下标即写入顺序。"""
    return record[0]


def _write_templates(env, tpl_bytes: list[bytes]) -> None:
    """templates 子库整表写进暂存 env(ADR 0031;格式 2 才有,调用方在
    n_keys 守卫之后、反查索引之前调)。键 = 模板号 >I 大端,按编号升序
    一批 cursor.putmulti;putmulti 返回的 (consumed, added) 必须断言等于
    (条数, 条数)——lmdb 3.0.0 的 putmulti 遇乱序静默丢行
    (audit-lmdb-writes.md、ADR 0031 附录探针),不断言 = 丢行变缺号,
    读侧解引用必炸。MapFullError 在 with 块之外接(与 _write_sorted_buckets
    同律:with 里吃掉会提交半截必须中止的事务)→ _grow_map → 整批重写。
    模板号编号即首见序,升序写不撞 append 语义(putmulti 缺省 overwrite,
    不用 append,断言兜底)。sync 由调用方在返回后统一做(stage_keys 里
    env.sync(True);#1883 评审 P2-1,任务书 §3.2 第 5 步:这里不自己
    sync 的话,反查索引未建的库提交前没有任何显式 sync)。"""
    tpl_db = env.open_db(TEMPLATES_DB_NAME, create=True)
    n = len(tpl_bytes)
    while True:
        try:
            with env.begin(write=True, db=tpl_db) as txn:
                cur = txn.cursor()
                consumed, added = cur.putmulti(
                    [(struct.pack(">I", i), b) for i, b in enumerate(tpl_bytes)])
                if (consumed, added) != (n, n):
                    raise RuntimeError(
                        f"templates putmulti consumed={consumed} added={added}, "
                        f"expected ({n}, {n}) — lmdb silently dropped rows")
        except lmdb.MapFullError:
            _grow_map(env)
            continue                     # 整批重写
        break


def _write_sorted_buckets(env, buckets_dir, *, sort_key=None,
                          value_format: int = 1,
                          template_ids: "dict[bytes, int] | None" = None) -> int:
    """第二遍(#1865 第②步):桶号 00 → ff 逐个读回、稳定排序、序号边
    走边数(= 等摘要连续段的下标,不用字典),用 put(..., append=True)
    按升序写进主库——整个 seqs 序号表不再驻留(原型实测它一项占约
    535 MB 匿名页,codelake 3.3M 行;乱序插入的写放大也一起消失)。
    形状照 _write_index:上一条已提交库键跨事务保留(prev_committed),
    MapFull → _grow_map → 整桶从 prev_committed 重写(不从被中止事务
    的半截续写;proto-mem-variants 的批内 local 字典重放污染序号 bug
    靠这条规避,T3 钉住)。MapFullError 必须在 with 之外接:在 with
    里面吃掉,退出时会去提交一个必须中止的事务,报
    lmdb.BadTxnError: MDB_BAD_TXN(设计者探针第一版踩过)。
    append=True 被拒只有一种形态:返回 False(facts-lmdb3-gate.md 在
    lmdb 3.0.0 上实测:乱序 / 重复键都不抛异常、不写入,同一事务可继续
    用)——只检查返回值,不写 try/except 区分 KeyExistsError /
    BadValsError。被拒 = 排序或序号规则有 bug:抛带收割序号的
    RuntimeError,沿 stage_keys 现行的弃提交路径删暂存、中止本源这次
    重建;刻意不退回普通 put(那会把重复键静默盖成覆盖,把 bug 藏
    起来;仓内 _lmdb.py BatchedWriteMode 的退回先例不适用于这里)。
    value_format=2(ADR 0031)时,每个桶记录的 JSON 值先解出证据段,
    用 template_ids 查模板号,行值改写 b"\x01" + 模板号 >I + 规范键
    UTF-8;查不到模板号(第二遍算出的模板字节和第一遍不一样)不再叫
    bug——多半是脏值(#1890:64 位外整数 json.dumps 写得出、orjson
    照收但重序列化后与第一遍模板对不上),报文带收割序号、桶号与坏值
    描述,不静默写成格式 1、不跳行。第二遍解析被 orjson 拒的值
    (json.dumps 能写出的 NaN / Infinity):生产已在第一遍被
    _spill_buckets 拦下(#1890),此分支是防御兜底,报文同句、附
    模板注脚;整源重建失败、不丢行(#1883 评审 P2-5 的测试钉)。
    桶记录格式不变(头 + JSON 值),转换只在写的那一刻做。
    返回写入行数。"""
    # sort_key 是只给测试用的参数缝(缺省 None = 生产行为 _bucket_sort_key;
    # 先例 #1754):T4 用它把排序换成恒空来证乱序守卫,不走 setattr——
    # 私名补丁计数闸(scripts/patch_baseline.json)只许降不许升。
    sort_key = sort_key or _bucket_sort_key
    prev_committed: bytes | None = None      # 上一个已提交事务最后一行的库键
    n_written = 0
    for bucket_no in range(256):
        fname = f"{bucket_no:02x}"
        table = _read_bucket_table(buckets_dir / fname)
        table.sort(key=lambda t: sort_key((t[0], t[1])))   # 稳定:按摘要,同摘要保持收割先后
        with open(buckets_dir / fname, "rb", buffering=0) as fd:
            fdno = fd.fileno()
            while True:
                prev = prev_committed        # 重试从这里重起整桶
                try:
                    with env.begin(write=True) as txn:
                        run_digest: bytes | None = None
                        run_seq = 0
                        for digest, ordinal, v_off, v_len in table:
                            # 值按偏移逐条 pread,不整读(任务书 §3.4;
                            # 合并票:#1888 与 #1883 同循环,手工并 =
                            # 先 pread 取值,再做格式 2 转换,再 put);
                            # 短读 = 截断的行值,不静默写进库(P2-5)。
                            value = os.pread(fdno, v_len, v_off)
                            if len(value) != v_len:
                                raise RuntimeError(
                                    f"short read in {bucket_no:02x} at "
                                    f"offset {v_off}: want {v_len}, "
                                    f"got {len(value)}")
                            if value_format == 2:
                                try:
                                    row = orjson.loads(value)
                                except ValueError as exc:   # orjson.JSONDecodeError
                                    # json.dumps 能写出、orjson 拒收的证据
                                    # (NaN / Infinity)在此处整源重建失败
                                    # (#1883 评审 P2-5):不静默写格式 1、
                                    # 不跳行。生产在第一遍已拦(#1890),
                                    # 这里用标准库解析回读定位坏值,报文
                                    # 同句 + 模板注脚。
                                    try:
                                        desc = _bad_value_desc(
                                            json.loads(value)["e"]) \
                                            or "unparsable evidence JSON"
                                    except (ValueError, KeyError, TypeError):
                                        desc = "unparsable evidence JSON"
                                    raise RuntimeError(
                                        _nonfinite_error_text(
                                            ordinal, desc, bucket_no,
                                            template_note=
                                            "template id unassigned")) from exc
                                tpl_id = template_ids.get(
                                    hashlib.sha256(
                                        _e_segment(row["e"])).digest())
                                if tpl_id is None:
                                    desc = _bad_value_desc(
                                        row["e"], big_ints=True) \
                                        or "evidence re-serialization " \
                                        "mismatch (no anomalous value found)"
                                    raise RuntimeError(
                                        "format-2 second pass template lookup "
                                        "failed (first-pass template table has "
                                        "no id for this row's evidence; usually "
                                        "a value json.dumps writes but orjson "
                                        "round-trips differently — rebuild "
                                        f"fails for this source): record "
                                        f"#{ordinal} (bucket {bucket_no:02x}): "
                                        f"{desc}")
                                value = (b"\x01" + struct.pack(">I", tpl_id)
                                         + row["k"].encode("utf-8"))
                            run_seq = run_seq + 1 if digest == run_digest else 0
                            run_digest = digest
                            key = _db_key_from_digest(digest, run_seq)
                            where = (f"record #{ordinal} (bucket {bucket_no:02x}, "
                                     f"digest {digest.hex()}, seq {run_seq})")
                            if prev is not None and key <= prev:
                                raise RuntimeError(
                                    "sorted key store writes must be strictly "
                                    "increasing: " + where)
                            if not txn.put(key, value, append=True):
                                # 契约见 facts-lmdb3-gate.md:乱序/重复键的
                                # append 返回 False、不写入。
                                raise RuntimeError(
                                    "lmdb rejected append (sort or sequence "
                                    "rule is broken): " + where)
                            prev = key
                except lmdb.MapFullError:
                    _grow_map(env)
                    continue                 # 整桶从第一行重写(fd 与表都还在)
                prev_committed = prev
                break
        n_written += len(table)
        # #1987:排序回写段心跳(同 keys-spill,见 _sources._lmdb 模块注)。
        _lmdb.heartbeat_stage("keys-sort", n_written)
    return n_written


def _write_index(env, entries) -> int:
    """把 (入口摘要, 条目) 序列按顺序写进 revindex 子库,返回条数。

    流式版(#1865 第③步)传入的是 _iter_entry_buckets 产出的生成器;
    参照路径(测试)仍传 build_entries 给的列表。传入顺序就是库键的字节序(入口摘要升序、入口内规范键升序),不在
    事务里跳着写;写入时自检库键严格递增(P1-2 修批:乱序是编程错误,
    盘上体积会膨胀 3 倍,设计稿 §2.3)——上一条库键跨事务保留,重试
    同一批时从事务外的 prev_committed 重起,不污染。每事务最多
    BATCH_ROWS 条;一个入口可以跨两个事务(序号是「这个入口内的
    下标」,和事务无关)。值在写的那一刻才编码(不把全部值先编好存在
    列表里,内存预算见设计稿 §2.8)。
    开子库和写入同在「写满 → _grow_map → 重试同一批」里(P2-1 修批:
    open_db(create=True) 自己开写事务并提交,证据行离 map 上限只剩几
    页时这一步自己会写满,评审有复现);其余异常原样向外抛,交给
    _build_reverse_index。"""
    flat = ((_revindex.encode_db_key(digest, seq), item)
            for digest, items in entries
            for seq, item in enumerate(items))
    written = 0
    prev_committed: bytes | None = None
    while True:
        chunk = list(itertools.islice(flat, BATCH_ROWS))
        if not chunk:
            break
        while True:
            try:
                db = env.open_db(_revindex.REVINDEX_DB_NAME, create=True)
                with env.begin(write=True, db=db) as txn:
                    prev = prev_committed
                    for db_key, item in chunk:
                        if prev is not None and db_key <= prev:
                            raise RuntimeError(
                                "reverse index writes must be strictly "
                                f"increasing: {prev.hex()} -> {db_key.hex()}")
                        prev = db_key
                        txn.put(db_key, _revindex.encode_value(item), db=db)
            except lmdb.MapFullError:
                _grow_map(env)
                continue
            prev_committed = prev
            written += len(chunk)
            break
    return written


def drop_reverse_index(env) -> None:
    """把 revindex 子库整张删掉(名字不带下划线是刻意的:失败注入测试
    要替换它,而补丁计数闸只数带下划线的名字;patch lmdb.Transaction
    .drop 不行——Transaction 是不可变类型,类上改不了属性,实测)。
    只被 _build_reverse_index 调用。

    取句柄必须 create=False:写环境里 open_db 的 create 缺省是 True,
    不显式关掉会把要删的子库又建出来(实测踩到)。子库不在(建索引在
    开子库之前就出错)→ lmdb.NotFoundError → 直接返回;删完主库那条
    登记记录一起消失(实测删完 entries 回到行数)。删的时候遇
    MapFullError → _grow_map 再试,最多 3 次;其余 lmdb.Error / OSError
    原样向外抛。"""
    for _attempt in range(3):
        try:
            db = env.open_db(_revindex.REVINDEX_DB_NAME, create=False)
        except lmdb.NotFoundError:
            return
        try:
            with env.begin(write=True) as txn:
                txn.drop(db, delete=True)
            return
        except lmdb.MapFullError:
            _grow_map(env)
            continue
    raise RuntimeError(
        f"reverse index drop: map exhausted at cap {MAP_SIZE_MAX}")


# ── 反查索引建索引的两遍流式版(#1865 第③步)──────────────────
#
# 改前:build_entries 把全库行列表、best 字典、groups、entries 三份
# 同时握在手里(实测 phishdestroy 峰 1,179 MB 匿名页)。改后:第一遍
# 逐行归类、每条 (入口, 规范键) 记录按入口摘要首字节追加进暂存目录里
# 的 256 个桶文件;第二遍桶号 00 → ff 逐个读回(只读头和排序键,值按
# 偏移 pread)、稳定排序、同键连续段按名次选胜者,按序交给没改的
# _write_index。手里不再有全库行;桶记录带名次(R1a 路 A),第二遍不
# 再调 parse_ts。产物(子库键值、revindex.json、IndexStats 各计数)与
# 现行逐字节 / 逐字段相同(F1 / F2 对拍;classify_rows + build_entries
# 保留作参照模型)。

# 桶记录头:值长 u32 + 排序键长 u16 + 名次 i8,共 14 字节。值长 u32:
# encode_value 的值 = 6 字节定长 + 入口名(上限 65,535 字节)+ 规范键
# (上限 2048 字符,UTF-8 最多 6144 字节)+ 末见串,总长可超 65,535;
# 排序键 = 32 字节摘要 + 规范键 UTF-8,u16 够。名次编码见
# _revindex.rank_of。
_REV_HEAD = struct.Struct("<IHq")
_REV_BUCKETS = 256
_REV_WORK = "revindex.buckets"      # 暂存目录里的工作目录名,用完即删


def _rev_pass1(rows, work, counters) -> None:
    """第一遍:逐行归类、写桶文件。counters 是行级 + 入口级计数器
    (键见 _build_reverse_index);行级判据与 _revindex.build_entries 里
    的那些 sum(...) 条件逐字相同。sortkey = 入口摘要 + 规范键 UTF-8:
    UTF-8 保持码点序,按 sortkey 字节排 == 先入口摘要、再规范键码点,
    恰是 _write_index 要求的库键序。名次在第一遍算好落盘(R1a 路 A),
    第二遍不再调 parse_ts / decode 比名次。"""
    work.mkdir(parents=True, exist_ok=True)
    handles = [(work / f"{i:02x}").open("ab") for i in range(_REV_BUCKETS)]
    cache = _revindex.ClassifyCache(_revindex.CLASSIFY_CACHE_MAX)
    try:
        for canonical, evidence in rows:
            r = _revindex._classify_one(canonical, evidence, cache)
            counters["rows"] += 1
            # #1987:反查索引第一遍心跳(域名键源的静默长段,同上)。
            _lmdb.heartbeat_stage("rev-harvest", counters["rows"])
            # 行级判据照抄 build_entries 的 sum 条件(独立 if,不 elif)。
            if r.family_reason == "ok":
                counters["family_rows"] += 1
            if r.family_reason == "no_name":
                counters["no_name"] += 1
            if r.family_reason == "excluded":
                counters["excluded"] += 1
            if r.family_reason == "bad_name":
                counters["bad_name"] += 1
            if r.family_reason == "bad_key":
                counters["bad_key"] += 1
            if r.domain_reason == "ok":
                counters["domain_rows"] += 1
            if r.domain_reason == "hash":
                counters["hash_rows"] += 1
            if r.domain_reason == "ip_host":
                counters["ip_host"] += 1
            if r.domain_reason == "numeric_host":
                counters["numeric_host"] += 1
            if r.domain_reason == "no_domain":
                counters["no_domain"] += 1
            if r.ip_host is not None:
                counters["ip_host_rows"] += 1
            if r.ip_host_reason == "scoped":
                counters["ip_host_scoped"] += 1
            rank = _revindex.rank_of(r.last_seen)
            for kind, name in (("family", r.family), ("domain", r.domain),
                               ("ip_host", r.ip_host)):
                if name is None:
                    continue
                digest = _revindex.entry_digest(kind, name)
                sortkey = digest + canonical.encode("utf-8")
                value = _revindex.encode_value(_revindex.IndexItem(
                    kind=kind, name=name, key_type=r.key_type,
                    key=canonical, last_seen=r.last_seen))
                handles[digest[0]].write(
                    _REV_HEAD.pack(len(value), len(sortkey), rank)
                    + sortkey + value)
    finally:
        for h in handles:
            h.close()


def _read_rev_bucket_table(path) -> list[tuple[bytes, int, int, int]]:
    """反查桶只读头和排序键,不读值(R3 路 A):返回 [(排序键, 值偏移,
    值长, 名次)]。不 read_bytes() 整桶:urlhaus 这类少数入口占多数行的
    源,一桶实测 295,755 条 / 64.9 MB,整读会把流式收益吃掉大半。
    记录不完整 = 写到一半崩溃或代码 bug,不静默跳过。"""
    table: list[tuple[bytes, int, int, int]] = []
    size = path.stat().st_size
    off = 0
    with open(path, "rb", buffering=0) as fd:
        fdno = fd.fileno()
        while off < size:
            if size - off < _REV_HEAD.size:
                raise RuntimeError(
                    f"truncated revindex bucket record in {path.name} "
                    f"at offset {off}")
            vlen, klen, rank = _REV_HEAD.unpack(
                os.pread(fdno, _REV_HEAD.size, off))
            # 排序键 = 32 字节入口摘要 + 规范键 UTF-8,最短 32;
            # vlen == 0 同样只可能来自写一半的残页。
            if vlen == 0 or klen < 32:
                raise RuntimeError(
                    f"truncated revindex bucket record in {path.name} "
                    f"at offset {off}")
            if size - off < _REV_HEAD.size + klen + vlen:
                raise RuntimeError(
                    f"truncated revindex bucket record in {path.name} "
                    f"at offset {off}")
            sortkey = os.pread(fdno, klen, off + _REV_HEAD.size)
            table.append((sortkey, off + _REV_HEAD.size + klen, vlen, rank))
            off += _REV_HEAD.size + klen + vlen
    return table


def _entry_items(fd, table, i, j, counters):
    """同入口内,排序键相同的连续段选一条:名次高者胜,名次相同取靠后
    (文件偏移大)的那条——与 build_entries 的 rank >= prev 语义相同。
    值按偏移 pread,在选出胜者那一刻才解码(与现行 _write_index「值在
    写的那一刻才编码」对称)。入口类别按首条的 kind 算(同一入口摘要
    = 同一 (kind, name),首条判与任意一条判等价);+1 只在本入口第一
    轮做,跨事务 / 跨批不重复。"""
    a = i
    first = True
    while a < j:
        b = a
        while b < j and table[b][0] == table[a][0]:
            b += 1
        rank, idx = table[a][3], a
        for t in range(a, b):
            if table[t][3] >= rank:          # >= = 名次相同取靠后
                rank, idx = table[t][3], t
        # 短读 = 截断的桶值(P2-5):不静默截短 last_seen,抛。
        value = os.pread(fd.fileno(), table[idx][2], table[idx][1])
        if len(value) != table[idx][2]:
            raise RuntimeError(
                f"short read in revindex bucket at offset {table[idx][1]}: "
                f"want {table[idx][2]}, got {len(value)}")
        item = _revindex.decode_value(value)
        counters["items"] += 1
        counters[item.kind + "_items"] += 1
        if first:                            # 本入口第一条:类别按首条算
            counters[item.kind + "_entries"] += 1
            first = False
        yield item
        a = b


def _iter_entry_buckets(work, counters):
    """第二遍:桶号 00 → ff(正好是库键 = 入口摘要 + NUL + 序号的升序),
    逐桶读排序键表、稳定排序(同排序键保持文件先后 = 行序 = 收割顺序,
    「名次相同取靠后」因此成立)、同摘要连续段交给 _entry_items。一个
    入口的记录摘要相同 ⇒ 同桶且在表内连续;入口可以跨两个事务
    (_write_index 的 islice 按条取,和入口边界无关)。"""
    for bucket_no in range(_REV_BUCKETS):
        path = work / f"{bucket_no:02x}"
        table = _read_rev_bucket_table(path)
        table.sort(key=lambda t: t[0])       # 稳定排序
        with open(path, "rb", buffering=0) as fd:
            i, m = 0, len(table)
            while i < m:
                digest = table[i][0][:32]
                j = i
                while j < m and table[j][0][:32] == digest:
                    j += 1                   # [i, j) = 同一入口的全部记录
                counters["entries"] += 1
                # #1993:反查索引第二遍心跳(逐入口;第一遍 rev-harvest 同票
                # #1987 已接)。节流在 heartbeat_stage 内部,无 sink = no-op。
                _lmdb.heartbeat_stage("rev-index", counters["entries"])
                yield digest, _entry_items(fd, table, i, j, counters)
                i = j
        del table


def _stats_from_counters(counters) -> "_revindex.IndexStats":
    """计数器字典 → IndexStats(键见 _build_reverse_index)。第一遍结束
    时入口 / 条目各项为 0、第二遍后为实数,前后用同一个构造(P2-1:
    两段手写 23 字段是逐字段相同的重复)。"""
    return _revindex.IndexStats(
        rows=counters["rows"], entries=counters["entries"],
        items=counters["items"],
        family_entries=counters["family_entries"],
        family_items=counters["family_items"],
        family_rows=counters["family_rows"],
        domain_entries=counters["domain_entries"],
        domain_items=counters["domain_items"],
        domain_rows=counters["domain_rows"],
        ip_host_entries=counters["ip_host_entries"],
        ip_host_items=counters["ip_host_items"],
        ip_host_rows=counters["ip_host_rows"],
        ip_host_scoped=counters["ip_host_scoped"],
        no_name=counters["no_name"], excluded=counters["excluded"],
        bad_name=counters["bad_name"], bad_key=counters["bad_key"],
        hash_rows=counters["hash_rows"], ip_host=counters["ip_host"],
        numeric_host=counters["numeric_host"],
        no_domain=counters["no_domain"])


def _build_reverse_index(env, rows, source_name) -> "_revindex.IndexStats | None":
    """建反查索引,两遍流式(#1865 第③步):第一遍逐行归类、写桶文件
    (_rev_pass1);第二遍逐桶读回、按现行规则去重选胜者、按序交给没改
    的 _write_index(_iter_entry_buckets)。手里不再有全库行。建失败打一
    行警告 + 删掉半截子库 + 返回 None(证据行照常提交,这个源的反查索
    引算未建、不重试——不去碰 _tasks.py 的失败记账)。删也删不掉是唯一
    让整轮重建失败的情况(设计稿 §2.3、§6.2 第一条)。只接 Exception:
    取消、子进程被杀走现有的弃提交路径,不能在这里吞掉。"""
    t0 = time.perf_counter()
    work = Path(env.path()) / _REV_WORK
    counters = {
        "rows": 0, "family_rows": 0, "no_name": 0, "excluded": 0,
        "bad_name": 0, "bad_key": 0, "domain_rows": 0, "hash_rows": 0,
        "ip_host": 0, "numeric_host": 0, "no_domain": 0,
        "ip_host_rows": 0, "ip_host_scoped": 0,
        "entries": 0, "family_entries": 0, "domain_entries": 0,
        "ip_host_entries": 0, "items": 0, "family_items": 0,
        "domain_items": 0, "ip_host_items": 0,
    }
    try:
        _rev_pass1(rows, work, counters)
        t1 = time.perf_counter()
        # 行级恒等式第一遍结束先对一遍,错了早报;partial 与最终 stats
        # 用同一个构造(P2-1),此时入口 / 条目计数全 0,对账的第 3、4
        # 条平凡成立,第 1、2、5 条是真检查。
        partial = _stats_from_counters(counters)
        problems = _revindex.reconcile(partial)
        if problems:
            raise RuntimeError("reverse index reconcile failed: "
                               + "; ".join(problems))
        n = _write_index(env, _iter_entry_buckets(work, counters))
        if n != counters["items"]:
            raise RuntimeError(
                f"reverse index wrote {n} items, expected {counters['items']}")
        t2 = time.perf_counter()
        stats = _stats_from_counters(counters)
        problems = _revindex.reconcile(stats)
        if problems:
            raise RuntimeError("reverse index reconcile failed: "
                               + "; ".join(problems))
        # 建索引成功后写一份记录(§3.4/#1032:规则八要带上索引建的时候用的
        # 列表版本;版本必须记下来,不比文件时间)。键序固定;写抛 OSError
        # 落进下面已有的 except:删刚建的子库、按建失败走,证据行照常提交
        # ——记录和索引要一起有或一起没有。
        write_index_meta(Path(env.path()), {
            "format": 1,
            "source": source_name,
            "psl_version": _psl.PSL_VERSION,
            "built_at": datetime.now(timezone.utc).strftime(
                "%Y-%m-%dT%H:%M:%SZ"),
            "entries": n,
        })
    except Exception as exc:
        logger.warning(
            "rebuild %s: reverse index build failed — key rows still "
            "committed, reverse index marked not_built (no retry): %s: %s",
            source_name, type(exc).__name__, str(exc)[-300:])
        try:
            drop_reverse_index(env)
        except Exception as drop_exc:
            logger.error(
                "rebuild %s: reverse index drop also failed — half-built "
                "index could not be dropped (%s: %s), failing this rebuild",
                source_name, type(drop_exc).__name__, str(drop_exc)[-300:])
            raise RuntimeError(
                "reverse index half-built and could not be dropped — "
                "failing this rebuild") from drop_exc
        return None
    finally:
        shutil.rmtree(work, ignore_errors=True)
    logger.info(
        "rebuild %s reverse index built: entries=%d items=%d "
        "family_entries=%d family_items=%d domain_entries=%d "
        "domain_items=%d ip_host_entries=%d ip_host_items=%d "
        "ip_host_rows=%d ip_host_scoped=%d rows=%d family_rows=%d "
        "domain_rows=%d "
        "excluded=%d no_name=%d bad_name=%d bad_key=%d hash=%d "
        "ip_host=%d numeric_host=%d no_domain=%d pass1_ms=%d "
        "pass2_ms=%d write_ms=%d",
        source_name, stats.entries, stats.items, stats.family_entries,
        stats.family_items, stats.domain_entries, stats.domain_items,
        stats.ip_host_entries, stats.ip_host_items, stats.ip_host_rows,
        stats.ip_host_scoped,
        stats.rows, stats.family_rows, stats.domain_rows, stats.excluded,
        stats.no_name, stats.bad_name, stats.bad_key, stats.hash_rows,
        stats.ip_host, stats.numeric_host, stats.no_domain,
        int((t1 - t0) * 1000), int((t2 - t1) * 1000),
        int((time.perf_counter() - t2) * 1000))
    return stats


def stage_keys(source, *, skip_zero_entry_revindex=True,
               sort_key=None) -> "StagedKeys | None":
    """skip_zero_entry_revindex 是只给测试用的参数缝(缺省 True = 生产
    行为;先例 #1754 _paths.legacy_eval_dir_hint):A1′ 关掉后回到
    「零条目也跑一遍归类与建索引」的旧路径,供旧新 data.mdb 对拍。
    sort_key 同为只给测试用的参数缝(缺省 None = _bucket_sort_key),
    T4 证乱序守卫用,不走 setattr(私名补丁计数闸)。"""
    """读 source.harvest_keys(),写键库暂存;不提交。0 行返回 None。

    ⓪原始数据文件不存在 → 不建暂存、打一行 WARNING、返回 None(与
    「零行」同一出口;#982 评审 P2-2:Source.rebuild 对缺文件返回 0,
    本函数原先会在 harvest 开文件时抛 FileNotFoundError,两车道对
    「缺文件 = 空源」的口径不一致);①入口先记原始文件签名,暂存写完
    后再取一次,不同 → 删暂存 +
    raise RuntimeError(文案照 _lmdb._commit_lane,防「解析期与 IP 库
    读到的是不同版数据」);②规范键为空串 / 含 NUL / 超 2048 字符直接
    抛 ValueError(编程错误,不吞);③零行:历史上 .count 存在且 > 0、
    这次 0 行 → 不提交、删暂存、打一行 WARNING(保留旧键库)、返回 None;
    此前没有证据索引(首建,或上一版就是 0 行)而这次 0 行 → 同样
    打一行 WARNING,提示检查 harvest_keys() 与上游类型取值(#1058
    T5,此前这里静默),返回 None。
    不抛异常:此时 IP 库多半已经或即将提交成功,键库为空不该把整个源的
    刷新判失败(无证据≠清白,但这是「上游这版真没有键行」的情形)。
    #992 的「边收边写」在 #1865 第②步改成两遍:第一遍收割只跑一遍
    (infra 噪声闸的排除留痕不能记两次),逐行按「摘要首字节」落进
    暂存目录里的 buckets/(_spill_buckets,手里不留行);第二遍逐桶
    读回、稳定排序、用 append=True 按升序追加(_write_sorted_buckets)
    ——整个 seqs 序号表不再存在(#1806 实测 3,295,812 键占峰值内存
    ≈376 MB;原型实测 RssAnon 535 MB),乱序插入的写放大一起消失。
    零行靠「先取第一行」判断,时点和日志不变。反查索引的行不来自收
    割,而是主库写完后按键序重扫暂存(_iter_staged):同一规范键的多
    行相邻、序号即收割顺序,索引结果不变(实测 urlhaus 429,118 行,
    主库与反查索引逐字节相同);两遍比旧单遍多几十秒,签名二取的窗口
    略长,如实记在这里。
    """
    base = keys_base(source)
    # keys_meta 输入在入口取(#1002):三型签名单独一把尺
    # (raw_files_signature,与 _lmdb.raw_signature 的防两取漂移尺形状
    # 不同:相对名 + mtime_ns,跨挂载路径 / 备份还原不误报)。
    raw_files_sig = raw_files_signature(source)
    type_counts = {"domain": 0, "url": 0, "hash": 0}
    if not source._path.exists():        # ⓪缺文件 = 空源,同 Source.rebuild 口径(#982 评审 P2-2)
        logger.warning(
            "rebuild %s: raw data file missing (%s) — skipping key store "
            "staging", base.name, source._path)
        return None
    # 入口先扫一遍残渣(#981 修批 P2-5):键库暂存此前没人清——上一次
    # 崩溃留下的 <base>.<epoch>.new.<pid> 会永远躺着。同源重建被源锁
    # 串行化(评审 E),不会误删在途暂存;pool 子进程自动跳过
    # (_lmdb.cleanup_stale 的 IP_RADAR_POOL_CHILD 豁免,同 IP 库)。
    _lmdb.cleanup_stale(base)
    raw_sig = _lmdb.raw_signature(source._path, source._data_files)
    # #992:手里不留行。先取第一行只为判零行:零行照旧在开库之前返回。
    rev_flags = {"malware_name": False, "host_key": False, "url_key": False}
    rows = _iter_rows(source, type_counts, rev_flags)
    first = next(rows, None)
    if first is None:
        cp = _lmdb.count_path(base)
        try:
            prev = int(cp.read_text().strip()) if cp.exists() else 0
        except (OSError, ValueError):
            # .count 在而读不出整数 = 按「有历史」处理(#1071 P2-5,
            # _lmdb._zero_records_guard grill Q1 同律);本处不判失败,
            # 只影响打哪条 WARNING(按有历史:保留旧库那条;首建:
            # 检查提示那条)—— 守死在 rebuild_with_keys 键车道守卫。
            logger.warning(
                "rebuild %s: keys harvest produced 0 rows and .count "
                "unreadable — treating as having history, keeping old "
                "key store", base.name)
            return None
        if prev > 0:
            logger.warning(
                "rebuild %s: keys harvest produced 0 rows (previous store "
                "has %d rows) — keeping old key store", base.name, prev)
        else:
            # #1058(加源流程 T5,设计稿 §6 第 3 条):首次建库零行不再静默,
            # 免得新接带证据索引的源或上游改列名时静默空转。
            logger.warning(
                "rebuild %s: keys harvest produced 0 rows (no prior key "
                "store) — check harvest_keys() and feed type values",
                base.name)
        return None
    epoch = _lmdb.next_epoch(base)
    target = _lmdb.env_dir(base, epoch)
    staging = base.parent / f"{target.name}.new.{os.getpid()}"
    if staging.exists():
        shutil.rmtree(staging)
    if target.exists():
        shutil.rmtree(target)      # orphan of an aborted prior run
    # 第一遍(分桶落盘)在开库之前:此时还没有 lmdb.open。桶目录放暂存
    # 目录里面(R1 路 A):暂存目录本来就在 cleanup_stale / drop_staging
    # 的名单里,崩溃残留整目录随既有清扫走,两个清扫器零改动。
    staging.mkdir(parents=True)
    buckets_dir = staging / "buckets"
    try:
        n_rows, sum_val_bytes, tpl_stats = _spill_buckets(
            itertools.chain([first], rows), buckets_dir)
    except BaseException:
        # 非法键在收割过程中才抛(改前在收行循环里、开库之前)。弃暂存,
        # 同下面写库段的现行口径。
        shutil.rmtree(staging, ignore_errors=True)
        raise
    # build_index 布尔只算一次(#1865 第②步 §3.4):映射估算和下面建索
    # 引共用;skip_zero_entry_revindex 测试缝照旧参与这个布尔。三个来路
    # 布尔在收割时填满,所以要在第一遍之后算。
    rev_switch_on = _revindex.reverse_index_enabled() and \
        getattr(source, "key_accusations", True)   # 关着连 classify_rows 都不跑
    rev_flags_present = bool(
        rev_flags["malware_name"] or rev_flags["host_key"]
        or rev_flags["url_key"])
    build_index = rev_switch_on and (
        rev_flags_present or not skip_zero_entry_revindex)
    # 用不用字典(格式 2)在这里判(ADR 0031 决策五):第一遍收割顺手
    # 统计的模板数与字节都在手里,判完再开库,映射大小按新格式估准。
    value_format, template_ids = _decide_value_format(
        n_rows, sum_val_bytes, tpl_stats)
    pred_json, pred_dict = _predict_bytes(n_rows, sum_val_bytes, tpl_stats)
    logger.info(
        "strkeys format decision: source=%s rows=%d templates=%s fmt=%d "
        "pred_json=%.1fMB pred_dict=%.1fMB",
        getattr(source, "name", source), n_rows,
        ("capped" if tpl_stats.capped else len(tpl_stats.templates)),
        value_format,
        pred_json / 1e6, pred_dict / 1e6)
    env = lmdb.open(str(staging),
                    map_size=_estimate_map_size(
                        n_rows, sum_val_bytes, build_index,
                        value_format=value_format,
                        sum_key_bytes=tpl_stats.sum_key_bytes,
                        tpl_bytes_total=tpl_stats.sum_tpl_bytes,
                        tpl_count=len(tpl_stats.templates)),
                    subdir=True, writemap=False, sync=False, metasync=False,
                    max_dbs=2)
    try:
        try:
            # 第二遍:逐桶稳定排序、append=True 按升序追加(桶号升序 =
            # 库键升序)。序号边走边数,seqs 表不存在了;append 被拒
            # (返回 False)= 排序或序号规则有 bug,在
            # _write_sorted_buckets 里就抛带收割序号的错。
            _write_sorted_buckets(env, buckets_dir, sort_key=sort_key,
                                  value_format=value_format,
                                  template_ids=template_ids)
        except BaseException:
            # 写库这一步出了任何错都删暂存再原样抛,同下面建索引失败那段;
            # 不删的话半截暂存要等下次重建入口的 cleanup_stale 才清。
            shutil.rmtree(staging, ignore_errors=True)
            raise
        finally:
            shutil.rmtree(buckets_dir, ignore_errors=True)
        env.sync(True)
        # 行数必须在开子库之前取:开子库会让主库多一条键 = 子库名的登记
        # 记录,.count 取的就是这个数,所以 n_keys 要先取(实测 1,000 行
        # 变 1,001;设计稿 §2.3「必须改 1」)。
        n_keys = env.stat()["entries"]
        if n_keys != n_rows:
            raise RuntimeError(
                f"strkeys staging wrote {n_keys} entries, expected "
                f"{n_rows} rows")
        # 模板子库在行数守卫之后、反查索引之前写(ADR 0031):open_db 的
        # 登记记录落在主库,行数守卫必须先取(n_keys 上面已经取过,这里
        # 再开子库不破坏恒等);_iter_staged 回扫经 decode_row,格式 2 的
        # 纪元也能建反查索引。
        if value_format == 2:
            _write_templates(env, tpl_stats.tpl_bytes)
            env.sync(True)   # 模板子库写完必须落盘再继续(#1883 评审 P2-1,
                             # 任务书 §3.2 第 5 步):反查索引未建的库
                             # (key_accusations=False,如 smet_nrd)这是
                             # 提交前最后一次 sync,不能只靠 rev 分支。
        rev = None
        # 只出属性的源不建反查索引(#1460 评审 P1-1):key_accusations=
        # False 的键行没有指控,索引只会把它们挂到「被检举」面下。
        if rev_switch_on:
            # A1′(#1865 设计稿 §2.2):三个来路布尔全否 ⇒ 反查条目必为 0
            # (性质测试 test_property_flags_never_lose_entries 钉住),
            # 整段归类 + 建索引是白做的功,跳过。今天 0 条目时子库本来
            # 就不建;差异只有 revindex.json 不写、日志从 built(items=0)
            # 变下面这条 not-built 行。
            if not rev_flags_present and skip_zero_entry_revindex:
                logger.info(
                    "rebuild %s reverse index not built: no entry "
                    "provenance in harvested rows (no malware_name, "
                    "no domain/url key, no url key)",
                    getattr(source, "name", source))
            else:
                try:
                    rev = _build_reverse_index(
                        env, _iter_staged(env),
                        getattr(source, "name", source))
                except BaseException:
                    # 建失败且连删都删不掉 → 整轮失败（异常向上）。暂存目录
                    # 跟着删（与「原始文件中途被换」的弃提交同律）；取消 /
                    # 被杀同样弃，不吞、原样再抛。
                    shutil.rmtree(staging, ignore_errors=True)
                    raise
            if rev is not None:
                env.sync(True)             # 索引是在上一次 sync 之后写的
    finally:
        env.close()
    # 暂存写完后原始文件签名二取:中途被换 = 解析期证据与落盘不配套,
    # 弃暂存(旧 ptr 原样),让本轮整体失败退避重试。
    changed, new_sig = _lmdb._raw_sig_mismatch(raw_sig, source._path,
                                               source._data_files)
    if changed:
        shutil.rmtree(staging, ignore_errors=True)
        logger.warning(
            "rebuild %s: raw file changed during rebuild — dropping keys "
            "staging (ptr untouched): %s %s -> %s",
            base.name, source._path, raw_sig, new_sig)
        raise RuntimeError(
            f"raw file changed during rebuild: {source._path} "
            f"{raw_sig} -> {new_sig}")
    return StagedKeys(base=base, epoch=epoch, target=target, staging=staging,
                      n_keys=n_keys, n_rows=n_rows, raw_sig=raw_sig,
                      reverse_index=rev,
                      type_counts=type_counts,
                      raw_files_sig=raw_files_sig,
                      value_format=value_format,
                      n_templates=(len(tpl_stats.tpl_bytes)
                                   if value_format == 2 else 0))


def read_rows(base: Path, key: str) -> list[dict]:
    """查询侧:按规范键取证据 dict 列表(写入顺序;同源 query(ip) 的返回
    形状)。每次先 read_ptr(一个小文件读,换纪元自动跟上,不依赖 load());
    ptr 缺失 → []。取出的 JSON 必须核对 row["k"] == key 才算数(防摘要
    碰撞,宁少算)。

    env 走 _key_env 的进程内强引用表(见下);换纪元重试照
    Source._reopen_after_fault(_sources/_base.py)的写法:读 ptr → 取
    env → 开事务前再读一次 ptr,变了 / env 开不了就按新 ptr 重来,上限
    2 次;仍追不上返回 [] 并打 WARNING(该源本次缺席,与「无键库」同
    形状,不炸查询链)。
    """
    from . import _strkeys_negidx                     # 惰性,避免模块顶层循环导入
    if _strkeys_negidx.enabled() and _strkeys_negidx.contains(base, key) is False:
        # 开关判据只在 _strkeys_negidx.enabled() 一处(不再写本文件字面量,
        # 两处漂移即失效);关时多一次 sys.modules 查找,无其他开销。
        return []
    epoch = _lmdb.read_ptr(base)
    for _ in range(2):
        if epoch is None:
            return []
        try:
            env = _key_env(_lmdb.env_dir(base, epoch))
        except (lmdb.Error, OSError):
            # 目录被 prune / 打不开(与 _reopen_after_fault 的「open 落空」
            # 同一缝):重读 ptr 换纪元再试。
            epoch = _lmdb.read_ptr(base)
            continue
        if _lmdb.read_ptr(base) != epoch:
            # 开到死纪元(ptr 在取 env 之后被换):丢引用即释放,不显式
            # close(仓内约定,强引用表探活复用);按新 ptr 重来。
            epoch = _lmdb.read_ptr(base)
            continue
        prefix = _digest(key) + b"\x00"
        out: list[dict] = []
        with env.begin() as txn:
            tpl_db = _templates_db(env, txn)   # 每事务解析一次(#1883 P2-3)
            cur = txn.cursor()
            if not cur.set_range(prefix):
                return out
            for k, v in cur:
                if not k.startswith(prefix):
                    break
                try:
                    canonical, ev = decode_row(env, txn, key, v, tpl_db)
                except TemplateMissingError:
                    raise                # 模板缺号必炸不降级(类注:到
                                         # Registry.lookup_key 为止,由它
                                         # 记警告跳过该源)
                except (ValueError, UnicodeDecodeError):
                    continue
                if canonical != key:
                    continue
                if not isinstance(ev, dict):
                    continue             # 证据不是字典 = 库损坏或历史脏
                                         # 行,宁少算(#1883 评审 P2-4)
                out.append(ev)
        return out
    logger.warning(
        "read_rows %s: ptr kept changing (last=%s) — key store skipped "
        "for this lookup", base.name, epoch)
    return []


def scan_canonical_keys(base: Path) -> set[str]:
    """只读全库游标扫现役纪元主库,返回去重后的全部规范键字符串集合
    (#1049 切法二 D3:解析轮的名字收集口;只读,不碰 .ptr/.count,
    不碰任何写路径)。

    键过滤(踩坑 6):证据行键固定 37 字节(sha256 32B + b"\\x00" + 4B
    序号,模块头「键的编码」节);建了反查索引的源主库里另有一条子库名
    登记项(REVINDEX_DB_NAME,长度不是 37),它的值不是行 JSON——不过滤
    会让 JSON 解析打崩,所以 len(k) != 37 或 k[32:33] != b"\\x00" 的键
    一律跳过。

    换纪元重试照 read_rows 同款:读 ptr → 取 env → 开事务前再读一次
    ptr,变了 / env 开不了就按新 ptr 重来,上限 2 次;ptr 缺失或连续
    2 次追不上纪元换代返回空集(打 WARNING;证据索引落后于原始文件的
    源本次不贡献名字,#989 管指针何时跟上,这里只读指针)。行值只解规
    范键,走 decode_row_key(#1889):格式 2 行不查模板、不解析证据,
    收集名字用不到证据。行值自己坏了(截断 / 非 UTF-8 / 缺 k / 未知首
    字节)计坏行,扫完打一条汇总 WARNING 跳过(宁少算,勿多算);模板
    缺号不算坏行,证据缺失由点查那条路报(TemplateMissingError 类注)。

    #1996 R2(2026-12-27 所有者裁「ok按推荐来」,设计件 §7):循环体抽进
    iter_canonical_keys 后这里只收集合,两份循环合成一份——键过滤、坏行
    计数、三条 WARNING 的文案都在生成器里,行为不变(警告仍署名
    scan_canonical_keys;换纪元重试只发生在首个键产出之前,集合语义
    相同)。调用方与测试不改:名字、签名、返回类型都没动。
    """
    return set(iter_canonical_keys(base))


def iter_canonical_keys(base: Path):
    """逐个产出键库里的规范键(#1996)。scan_canonical_keys 收这个生成器的集合;
循环体只在这里一份——键集合不再整份进内存(key_replay 全量 974 万键时,旧函数
    单是 codelake_hashes 一个源就占 950 MB;RSS 增量,含 mmap 触页;事实包 facts-1996.md)。
    去重和排序是调用方的事。
    句柄走强引用表 _key_env(同 read_rows):扫描之后同一进程还要回放这批库,read_rows
    把句柄放进强表,扫描用弱值表(_lmdb.open_env_read)会在回放时撞 py-lmdb 的「同路径重开」竞态。强表只是让
    可回收的文件页多留一会儿,不计入匿名内存(K3′)。
    纪元重试只发生在首个键产出之前;追不上纪元 = 不产出任何键。坏行计 bad,扫完打一行
    WARNING(文案同 scan_canonical_keys)。"""
    epoch = _lmdb.read_ptr(base)
    for _ in range(2):
        if epoch is None:
            logger.warning(
                "scan_canonical_keys %s: no active epoch ptr (evidence "
                "index behind raw file?) — source skipped", base.name)
            return
        try:
            env = _key_env(_lmdb.env_dir(base, epoch))
        except (lmdb.Error, OSError):
            epoch = _lmdb.read_ptr(base)
            continue
        if _lmdb.read_ptr(base) != epoch:
            epoch = _lmdb.read_ptr(base)
            continue
        bad = 0
        with env.begin() as txn:
            for k, v in txn.cursor():
                if len(k) != 37 or k[32:33] != b"\x00":
                    continue  # 反查子库登记项等非证据行键
                try:
                    key = decode_row_key(v)
                except ValueError:
                    bad += 1
                    continue
                if isinstance(key, str):
                    yield key
                else:
                    bad += 1
        if bad:
            logger.warning(
                "scan_canonical_keys %s: %d bad row(s) skipped", base.name, bad)
        return
    logger.warning(
        "scan_canonical_keys %s: ptr kept changing (last=%s) — key store "
        "skipped for this resolve round", base.name, epoch)


def iter_rows(base: Path):
    """只读流式遍历现役纪元主库,逐行产出 (规范键, 证据 dict)(#1043 H2;
    read_rows 是单键点查、scan_canonical_keys 全扫但丢证据行,归档要
    两者合体且不先收进列表——内存增量红线 64 MB,设计稿 §7)。

    开库与换纪元重试照 scan_canonical_keys 同款:读 ptr → 取 env → 开
    事务前再核 ptr,上限 2 次。差异:ptr 缺失只在首次入口静默空迭代
    (调用方 archive_source_keys 在入口已判过 epoch is None 不动留档,
    这里再遇到只说明恰好被 prune,不是错误;修批 P2-6 把判空收窄到
    入口,重试中 ptr 变 None 不再静默出 0 行);「有 ptr 而连续 2 次
    开不出稳定纪元」打 WARNING 后抛 RuntimeError——读不到证据索引
    绝不能伪装成「0 行哈希」静默吞掉(H2 接住记 _lag.json,无证据≠清白)。

    有意不走查询侧 _key_env 强引用表(#1043):那表为查询热路径复用而
    生,强引用常驻进程;归档是一次性全扫,不开强引用。这里经
    _lmdb.open_env_read 借进程级弱值复用表 _OPEN_ENVS 取句柄——同
    进程已有查询持同一纪元时共享同一把只读 env(LMDB 只读环境天然
    支持多读事务并发,绝不互相打崩);没人持柄时局部引用一释放,句柄
    随引用计数立即关闭,不挡同路径后续的直接 lmdb.open(运维探针 /
    测试 probe 都走直开)。因此全程绝不显式 env.close()——那会关掉
    并发读者正在用的共享句柄(修批 P1-1,#1043 实测:在活跃读事务内
    close 复现 lmdb.Error: Attempt to operate on closed/deleted/dropped
    object);换纪元 / 用完一律 env = None 释放局部引用。

    键过滤同 scan_canonical_keys(非 37 字节键跳过);坏行口径与它不同
    (#1908 评审 P2-2):这里 JSON 解崩 / k 非字符串 / e 非字典 / 模板缺号 /
    模板坏 JSON 都计 bad 打汇总 WARNING,而 scan_canonical_keys 对格式 2
    行只解自带部分(decode_row_key),模板问题不拦、照收规范键。库键以
    sha256(canonical) + b"\\x00" + 序号排序,同一规范键的多条证据天
    然相邻——直接满足 RetentionStore.apply_round 的连续分组前提。"""
    epoch = _lmdb.read_ptr(base)
    if epoch is None:
        return                       # 首次就无指针:空迭代(修批 P2-6 判空
                                     # 收窄到入口;重试中变 None 走到底抛)
    for _ in range(2):
        try:
            env = _lmdb.open_env_read(_lmdb.env_dir(base, epoch))
        except (lmdb.Error, OSError):
            epoch = _lmdb.read_ptr(base)
            if epoch is None:
                break                # 重试中指针被 prune 拿掉:不静默出 0 行
            continue
        if _lmdb.read_ptr(base) != epoch:
            env = None               # 共享句柄不能 close(修批 P1-1);弃局部引用
            epoch = _lmdb.read_ptr(base)
            if epoch is None:
                break
            continue
        bad = 0
        try:
            with env.begin() as txn:
                tpl_db = _templates_db(env, txn)  # 每事务一次(#1883 P2-3)
                for k, v in txn.cursor():
                    if len(k) != 37 or k[32:33] != b"\x00":
                        continue  # 反查子库登记项等非证据行键
                    try:
                        key, ev = decode_row(env, txn, k, v, tpl_db)
                    except ValueError:
                        bad += 1
                        continue
                    if not isinstance(key, str) or not isinstance(ev, dict):
                        bad += 1
                        continue
                    yield key, ev
            if bad:
                logger.warning(
                    "iter_rows %s: %d bad row(s) skipped", base.name, bad)
        finally:
            env = None               # 借 _OPEN_ENVS 弱值表的共享句柄,绝不
                                     # 显式 close(修批 P1-1);释放局部引用,
                                     # 没人持柄时随引用计数立即关闭(含中途弃扫)
        return
    logger.warning(
        "iter_rows %s: failed to open stable epoch (last=%s) — "
        "hash rows skipped for this archive round", base.name, epoch)
    raise RuntimeError(
        f"iter_rows {base.name}: failed to open stable epoch (last={epoch})")


# 查询侧 env 强引用表(#981 修批 P2-2):_lmdb.open_env_read 的进程内复用
# 表是弱值表(_OPEN_ENVS),没人持强引用时 env 随时被回收关闭,下一次同
# 路径重开会撞 py-lmdb「already open in this process」的注册表竞态
# (tests/source_infra/test_reader_pair.py 的 test_load_swap_never_tears_query 载)。表键是纪元目录
# 路径(<base>.<epoch>):每个带键库的源只留现役纪元一把;旧纪元被
# 逐出后随引用计数关闭,磁盘才能回收——否则 StagedKeys.commit() 删了
# 旧纪元目录,句柄仍指着已删的 data.mdb,每个被查过的纪元留 24–102 MB
# (终审 P1-1,#678 切法一,2026-12-08)。不显式 close(仓内约定,
# _base.py _reopen_after_fault 注),pop 后在途读者持局部强引用,返回
# 后随引用计数回收。表锁只护表读写,事务不持锁(env 本身线程安全)。
_KEY_ENVS: dict = {}
_KEY_ENVS_LOCK = threading.Lock()


def _key_env(path: Path):
    """按路径取(或开)键库只读 env:命中强引用表且 env.info() 探活
    就复用;否则经 _lmdb.open_env_read 开(它负责只读 / lock=False /
    readahead=False 与 payloads 句柄预热)并存入强引用表。打不开的
    异常向外抛,由 read_rows 的换纪元重试接。"""
    key = str(path)
    with _KEY_ENVS_LOCK:
        env = _KEY_ENVS.get(key)
        if env is not None:
            try:
                env.info()                     # 已 close 的 env 在此报错
                return env
            except lmdb.Error:
                pass                            # 复活路径:重开新 handle
        env = _lmdb.open_env_read(path)
        _KEY_ENVS[key] = env
        # 终审 P1-1(#678 切法一):换纪元后逐出同 base 的旧纪元句柄,
        # 只 pop 不 close——在途读者持局部强引用,返回后随引用计数回收。
        stem = key.rsplit(".", 1)[0]
        for old in [k for k in _KEY_ENVS if k != key and k.rsplit(".", 1)[0] == stem]:
            _KEY_ENVS.pop(old)
        return env


def release_stale_key_envs(base: Path) -> int:
    """#2116:把 base 名下非现役纪元的键库句柄从 _KEY_ENVS 里放掉(只
    pop 不 close,同 _key_env 的逐出约定——在途读者持局部强引用,返回
    后随引用计数回收),返回放掉的条数。现役纪元以 _lmdb.read_ptr(base)
    为准;ptr 读不到则整个 stem 全放(下一读会按新指针重开)。旧 env
    挂在强引用表里时,它名下 lock.mdb 的 inode 会被重建新纪元目录复用,
    查询侧 open_env_read 撞 py-lmdb 的同进程禁双开(#2116 根因),本函
    数就是给那个旧 env 放手用的。锁序:_KEY_ENVS_LOCK → _OPEN_ENVS_LOCK
    (内部 read_ptr 不碰 _lmdb 的锁;本函数自身不摸 _OPEN_ENVS_LOCK)。"""
    base = Path(base)
    stem = str(base)
    with _KEY_ENVS_LOCK:
        current = _lmdb.read_ptr(base)
        keep = f"{stem}.{current}" if current is not None else None
        stale = [k for k in _KEY_ENVS
                 if k.rsplit(".", 1)[0] == stem and k != keep]
        for k in stale:
            _KEY_ENVS.pop(k)
        return len(stale)


# ── 反查索引的读侧(#1032;写侧见上面的 _write_index / _build_reverse_index)──
# 读函数放这里(不放 _revindex):开环境入口 _key_env / 强引用表 _KEY_ENVS
# 是本模块私有名字,read_rows 也在;_revindex 定了不 import lmdb 的约束。
# 换纪元重试照 read_rows 的写法再写一遍(有意两份,不重构 read_rows——
# 它在 #1032 G7 里要证明逐字节没变)。


def write_index_meta(env_dir: Path, meta: dict) -> None:
    """建索引成功后把记录写进纪元目录(REVINDEX_META_NAME)。名字不带
    下划线是刻意的:失败注入测试要替换它,补丁计数闸只数带下划线的名字
    (同 drop_reverse_index 的先例)。"""
    (Path(env_dir) / _revindex.REVINDEX_META_NAME).write_text(
        json.dumps(meta, ensure_ascii=False), encoding="utf-8")


class Page(NamedTuple):
    """read_entry_page 的返回:一页条目 + 复核/结构核对丢的条数 + 异停原因。
    stop_reason 非 None(索引跳号 / 值解不开)= 索引本身坏了的信号,
    和规则八的「列表换版复核丢条」不是一回事,调用方记 dropped 时按
    「至少丢了一条」算。"""

    items: list
    dropped: int
    stop_reason: str | None


def _open_current(base: Path):
    """现役纪元的只读 env;追不上纪元或没有键库(ptr 缺失)→ None。
    循环体照 read_rows 开头那段(有意两份,见本段头注)。"""
    epoch = _lmdb.read_ptr(base)
    for _ in range(2):
        if epoch is None:
            return None
        try:
            env = _key_env(_lmdb.env_dir(base, epoch))
        except (lmdb.Error, OSError):
            epoch = _lmdb.read_ptr(base)
            continue
        if _lmdb.read_ptr(base) != epoch:
            epoch = _lmdb.read_ptr(base)
            continue
        return env
    logger.warning(
        "revindex %s: ptr kept changing (last=%s) — reverse index skipped",
        base.name, epoch)
    return None


def _index_handle(env):
    """revindex 子库句柄;这个纪元里没有子库 → None。其他异常(lmdb.Error、
    OSError)原样向外抛,由调用方按「未建」处理并打警告。不缓存句柄:
    环境被 _key_env 重开后旧句柄会报 belongs to another environment,
    为一次微秒级的 open_db 不值(#1032 任务书 §3.2;耗时读数 §14)。"""
    try:
        return env.open_db(_revindex.REVINDEX_DB_NAME, create=False)
    except lmdb.NotFoundError:
        return None


def _check_digest(digest: bytes) -> None:
    if not isinstance(digest, bytes) or len(digest) != 32:
        raise ValueError("digest must be a 32-byte entry digest")


def count_entry(base: Path, digest: bytes) -> int | None:
    """这个入口名下有多少条。未建(没键库 / 追不上纪元 / 没子库)→ None。
    读法照 K1 帮手 revindex_probe.count_via_tail(产品代码里重写,不从
    测试文件 import):set_range 到入口末尾之后、退一格、末 4 字节解出
    序号 + 1。这个数成立靠 K1 G9 钉住的两条:序号从 0 连续、入口内按键
    序写。不看条目的值、不数条数(取总数不靠扫描,#1032 任务书 §3.2)。"""
    _check_digest(digest)
    env = _open_current(base)
    if env is None:
        return None
    db = _index_handle(env)
    if db is None:
        return None
    with env.begin(db=db) as txn:
        cur = txn.cursor()
        ok = cur.set_range(digest + _revindex.KEY_SEP + b"\xff" * 4)
        if not ok or cur.key()[:32] != digest:
            if not cur.prev():
                return 0
        k = cur.key()
        if k[:32] != digest or k[32:33] != _revindex.KEY_SEP:
            return 0
        return int.from_bytes(k[-4:], "big") + 1


def read_entry_page(base: Path, digest: bytes, offset: int,
                    limit: int) -> Page | None:
    """从第 offset 条起顺读,最多 limit 个位置。未建 → None。逐条:
    ①库键前 32 字节不是本入口 / 第 33 字节不是分隔符 → 到头,停;
    ②序号必须等于 offset + 已走过的库键个数(consumed,丢掉的也算一个),
    跳号 → 停,stop_reason="seq_gap";
    ③decode_value 抛 ValueError → 停,stop_reason="bad_value";
    ④结构核对(规则十第二条措施):值里的入口名重新摘要必须等于库键
    摘要,不等 → 丢这一条接着读(dropped += 1,consumed 也加一)。
    停止按位置不按收下条数:调用方按位置切窗口,下一页从
    offset + limit 接上,丢掉的条目占一个位置,翻页才不重不漏。
    stop_reason 非 None 打一行 WARNING(带库路径和原因)。"""
    _check_digest(digest)
    if offset < 0:
        raise ValueError("offset must be >= 0")
    if limit < 1:
        raise ValueError("limit must be >= 1")
    env = _open_current(base)
    if env is None:
        return None
    db = _index_handle(env)
    if db is None:
        return None
    items: list = []
    dropped = 0
    consumed = 0          # 走过的库键个数(丢掉的也算一个),停止与序号都按它
    stop_reason: str | None = None
    with env.begin(db=db) as txn:
        cur = txn.cursor()
        if not cur.set_range(digest + _revindex.KEY_SEP
                             + struct.pack(">I", offset)):
            return Page(items=[], dropped=0, stop_reason=None)
        for k, v in cur:
            if k[:32] != digest or k[32:33] != _revindex.KEY_SEP:
                break                                  # ① 到头
            if int.from_bytes(k[-4:], "big") != offset + consumed:
                stop_reason = "seq_gap"                # ② 跳号
                break
            try:
                item = _revindex.decode_value(v)
            except ValueError:
                stop_reason = "bad_value"              # ③ 值解不开
                break
            consumed += 1
            if _revindex.entry_digest(item.kind, item.name) != digest:
                dropped += 1                           # ④ 结构核对不过,丢
                if consumed >= limit:
                    break
                continue
            items.append(item)
            if consumed >= limit:
                break
    if stop_reason is not None:
        logger.warning(
            "revindex %s: entry page stopped early (%s) at offset=%d "
            "got=%d — index may be corrupt",
            base.name, stop_reason, offset, len(items))
    return Page(items=items, dropped=dropped, stop_reason=stop_reason)


def index_meta(base: Path) -> dict | None:
    """建索引时写下的那份记录(第 3.4 节)。没有键库、这个纪元没有记录
    (老纪元或本票之前建的)、记录读不出来 → None。文件不在是正常状态,
    不打警告;在但解析不了打 WARNING(带路径)。"""
    epoch = _lmdb.read_ptr(base)
    if epoch is None:
        return None
    p = _lmdb.env_dir(base, epoch) / _revindex.REVINDEX_META_NAME
    if not p.exists():
        return None
    try:
        meta = json.loads(p.read_text(encoding="utf-8"))
        if not isinstance(meta, dict) or "psl_version" not in meta:
            raise ValueError("missing psl_version")
        return meta
    except (ValueError, OSError, UnicodeDecodeError) as exc:
        logger.warning(
            "revindex %s: meta file unreadable (%s: %s) — treating as "
            "no record", p, type(exc).__name__, str(exc)[-200:])
        return None


def reverse_index_state(base: Path) -> str:
    """源状态那一格(#1032 §8):"built"(现役纪元有子库)/ "not_built"
    (没子库、没键库、读的时候出错)。读不了按缺席,不让 /api/sources
    500(read_rows 的先例)。"""
    try:
        env = _open_current(base)
        if env is None:
            return "not_built"
        if _index_handle(env) is None:
            return "not_built"
    except (lmdb.Error, OSError) as exc:
        logger.warning(
            "revindex %s: state probe failed (%s: %s) — reporting "
            "not_built", base.name, type(exc).__name__, str(exc)[-200:])
        return "not_built"
    return "built"


def rebuild_with_keys(source, **kwargs) -> int:
    """重建接线:键库与 IP 库一起换新。协议顺序是本票的核心(#981 任务书
    §3,顺序注释写清为什么):

    ① has_keys 为 False → 直接 source.rebuild(**kwargs):所有 IP 源走
       这条,行为与改前完全一样;
    ② stage_keys 先写键库暂存(不提交);
    ③ source.rebuild(**kwargs)(三个 rebuild 函数体一字不改);任何异常
       → staged.abort() 后原样抛出(含 RebuildAborted、CancelledError):
       IP 库未提交,键库也不许提交;
    ④ IP 库提交完之后再核一次原始文件签名:变了 → staged.abort() + 抛。
       此时 IP 库已是新文件的数据、键库还是旧版——键库就此落后于原始
       文件:失败任务进既有退避梯(1h 起步封顶 12h),期满后调度器凭
       键库指针落后(ptr 缺失或旧于 raw,#989)自动排 rebuild-only
       重试追平;
    ⑤ staged.commit()(两次 rename 级操作,窗口毫秒级)。

    任何一步失败键库都不提交(旧 ptr 原样)。staged is None(零行)时
    跳过 ②④⑤,IP 重建照走。

    只键源(#1069 前置,#1071,ip_rows=False)在 ② 之后多一道对称严格守卫:
    stage_keys 零行返回 None(暂存未建,无需 abort)而旧键库 .count > 0
    → 抛 RuntimeError,IP 腿还未提交,两族都停旧纪元 —— 这类源的下载
    损坏到一行键都产不出时,闸就在这里(IP 腿不用开关:首建和上一轮
    0 行本来就放行,见 _lmdb._zero_records_guard;复证读数见 #1071
    修批任务书第 0 节)。首建(无旧键库)0 键行 → 放行(告警由
    stage_keys 统一发出,#1058 T5 前这里也打一条,与 stage_keys 首建
    零行告警说同一件事,删掉留一条,免得同一件事数两次;
    ip_rows=True 混源不走这段,保持 stage_keys「零行 → WARNING +
    保留旧键库」的口径,一字不变)。
    """
    if not getattr(source, "has_keys", False):
        return source.rebuild(**kwargs)
    staged = stage_keys(source)
    if staged is None:
        if getattr(source, "ip_rows", True) is False:
            # 只键源键车道守卫(#1069 前置,#1071)。缺原始文件那条出口
            # (stage_keys 已打 WARNING)不在此判:Source.rebuild 对缺文
            # 件返回 0,什么都不动,无丢失面;这里只拦「文件在而一行键
            # 都没产出」。
            if source._path.exists():
                cp = _lmdb.count_path(keys_base(source))
                prev = 0
                if cp.exists():
                    try:
                        prev = int(cp.read_text().strip())
                    except (OSError, ValueError):
                        # .count 在而读不出整数 = 按有历史守死(grill Q1
                        # 同律,#1071 P2-5;与 _lmdb._zero_records_guard
                        # 同口径)
                        raise RuntimeError(
                            f"{source.name}: key store .count unreadable "
                            f"({cp}); keeping old epochs")
                if prev > 0:
                    raise RuntimeError(
                        f"{source.name}: keys harvest produced 0 rows but "
                        f"previous key store has {prev}; keeping old epochs")
                # 首建零行放行,不另打告警:stage_keys 已对一切带证据索引的源统一
                # 发(#1058 T5),这里再打就是同一件事数两次。
        return source.rebuild(**kwargs)
    try:
        n = source.rebuild(**kwargs)
    except BaseException:
        staged.abort()
        raise
    changed, new_sig = _lmdb._raw_sig_mismatch(staged.raw_sig, source._path,
                                               source._data_files)
    if changed:
        staged.abort()
        logger.warning(
            "rebuild %s: raw file changed during rebuild — IP epoch already "
            "committed, keys commit aborted (old key store kept; keys lag "
            "until the source rebuilds again for any reason — scheduler "
            "will enqueue a rebuild-only retry after backoff): %s %s -> %s",
            staged.base.name, source._path, staged.raw_sig, new_sig)
        raise RuntimeError(
            f"raw file changed during rebuild: {source._path} "
            f"{staged.raw_sig} -> {new_sig}")
    staged.commit()
    # #1043 H2 → #2327 换道(裁决 rulings-2027-01-02-0126 Q1 / facts-
    # archive-codelake §3 候选 1):就地归档占着唯一重建名额(codelake
    # 一轮 ≈ 1.9 小时,每天 8% 名额),改成只在播种车道不可用时兜底:
    # catchup 开(缺省)时由 _rearm_retention_catchup 拉起的播种车道按
    # 纪元等式补归档,重建名额提前释放;catchup 关(IP_RADAR_RETENTION_
    # CATCHUP=0,MANUAL 口径「只报不补」)时纪元推进无人补,保留就地
    # 归档,旧语义逐字不变。失败不挡源重建的契约照旧(archive_source_keys
    # 内部接住,三痕迹)。盘忙让路(重建在写时归档等)在播种车道
    # _hook.wait_disk_quiet,不在这里。
    from .. import _hashretention
    if not _hashretention.catchup_enabled():
        _hashretention.archive_source_keys(source)
    return n


# ── 证据索引记录件与状态(#1002)──────────────────────────────


def raw_files_signature(source) -> "list[dict] | None":
    """原始数据文件签名,keys_meta.json 的 raw_sig 段与读侧「落后一轮」
    判定共用同一把尺(#1002,写侧 stage_keys 入口 / 读侧 keys_status 双
    调,防两处漂移)。清单口径与 source_info(_registry 的 data_files)
    一致:优先 source._data_files(),无此属性退回 [source._path]。

    逐文件记 {"name", "size", "mtime_ns"}:相对名(在 _data_dir 下取
    relative_to,否则文件名)——不存绝对路径也不存 st_ino,数据目录换
    挂载路径或跨盘备份还原后不会把全部源误报成落后;mtime_ns 用整数
    纳秒,JSON 往返精确相等,无浮点舍入。缺文件 / 非普通文件记
    None 占位(目录源缺单文件,补上即变)。清单为空或全部文件都不在
    (含单文件源缺文件)→ None;清单钩子抛异常或 stat 抛非 OSError
    → None(不设防,同 _lmdb.raw_signature 口径)。按 name 升序。"""
    try:
        if hasattr(source, "_data_files"):
            files = list(source._data_files())
        else:
            path = getattr(source, "_path", None)
            files = [path] if path is not None else []
    except Exception:
        return None
    data_dir = getattr(source, "_data_dir", None)
    out: list[dict] = []
    for p in files:
        if data_dir is not None:
            try:
                rel = Path(p).relative_to(data_dir).as_posix()
            except ValueError:
                rel = Path(p).name
        else:
            rel = Path(p).name
        try:
            st = Path(p).stat()
            # S_ISREG 直接用 stat 结果判普通文件(修批 P2-5):原先
            # os.path.isfile 对同一路径再 stat 一次,目录源每文件多一趟系统调用
            if stat.S_ISREG(st.st_mode):
                out.append({"name": rel, "size": st.st_size,
                            "mtime_ns": st.st_mtime_ns})
            else:
                out.append({"name": rel, "size": None, "mtime_ns": None})
        except OSError:
            out.append({"name": rel, "size": None, "mtime_ns": None})
    if not out or all(e["size"] is None for e in out):
        return None
    out.sort(key=lambda e: e["name"])
    return out


def write_keys_meta(env_dir: Path, meta: dict) -> None:
    """提交前把 keys_meta.json 刷进纪元目录(#1002)。名字不带下划线是
    刻意的:失败注入测试要替换它,补丁计数闸只数带下划线的名字(同
    write_index_meta 的先例)。经 _lmdb._write_staged(自换名)刷盘;#
    1939 起写出/换名失败由 _write_staged 自己清暂存件再上抛,这里不再
    重复兜底(暂存目录不 rename,.ptr 不切)。"""
    p = Path(env_dir) / KEYS_META_NAME
    _lmdb._write_staged(p, json.dumps(meta, ensure_ascii=False))


def _validate_keys_meta(meta) -> bool:
    """keys_meta.json 结构校验(#1002 §3.3;修批 P1-1 补四条,复审
    P2-1 再收三处):dict、format 精确整数 ==1(type 判,Python 里
    True==1 且 1.0==1,不收 bool / 浮点)、整数 total >= 0、非空串
    built_at、counts 含 domain/url/hash 三个非负整数、raw_sig 键在且为
    非空 list(逐项 dict:键集精确等于 {name, size, mtime_ns}——缺键
    会让签名比较恒不等、多余键是没见过的记录件形状;非空串 name;
    size 为 None 或非负整数、mtime_ns 为 None 或整数,均不收 bool,
    且两个 None 必须成对——写侧 raw_files_signature 对缺文件 / 非普通
    文件记成对 None 占位,半空半满是坏记录)或 None;空 list 拒绝
    (写侧永远不会产出空清单)。漏网的实害同前:元素不合法让签名比较
    恒不等,损坏文件被静默报成「落后一轮」(#989 自动补建接入后会反复
    无意义重建);三型之和 > total 数学上不可能,页面会显示自相矛盾的
    数字;format!=1 = 别的版本写的,不硬读。不合法 = 当没记录
    (read_keys_meta 报 unknown)。"""
    if not isinstance(meta, dict):
        return False
    fmt = meta.get("format")
    if type(fmt) is not int or fmt != 1:
        return False
    total = meta.get("total")
    if not isinstance(total, int) or isinstance(total, bool) or total < 0:
        return False
    if not isinstance(meta.get("built_at"), str) or not meta["built_at"]:
        return False
    counts = meta.get("counts")
    if not isinstance(counts, dict):
        return False
    csum = 0
    for k in ("domain", "url", "hash"):
        v = counts.get(k)
        if not isinstance(v, int) or isinstance(v, bool) or v < 0:
            return False
        csum += v
    if csum > total:
        return False
    if "raw_sig" not in meta:
        return False
    raw_sig = meta["raw_sig"]
    if raw_sig is None:
        return True
    if not isinstance(raw_sig, list):
        return False
    if not raw_sig:
        return False
    for e in raw_sig:
        if not isinstance(e, dict):
            return False
        if set(e.keys()) != {"name", "size", "mtime_ns"}:
            return False
        if not isinstance(e.get("name"), str) or not e["name"]:
            return False
        size = e.get("size")
        if size is not None and (not isinstance(size, int)
                                 or isinstance(size, bool) or size < 0):
            return False
        mtime = e.get("mtime_ns")
        if mtime is not None and (not isinstance(mtime, int)
                                  or isinstance(mtime, bool)):
            return False
        if (size is None) != (mtime is None):
            return False
    return True


def read_keys_meta(base: Path) -> "tuple[int | None, dict | None]":
    """读现役纪元的 keys_meta.json(#1002)。返回 (epoch, meta);epoch
    取 .ptr。纪元目录切换瞬间防误报:FileNotFoundError 且 ptr 已换,跟
    新纪元重试一次(最多 2 轮,同 _open_current 协议)。文件不在是老纪
    元的正常状态(本功能上线前建的),不打警告回 (epoch, None);文件在
    而读不出 / 结构不合法打一条 WARNING(带路径)回 (epoch, None),
    绝不抛异常。"""
    epoch = _lmdb.read_ptr(base)
    if epoch is None:
        return None, None
    p = _lmdb.env_dir(base, epoch) / KEYS_META_NAME
    for _ in range(2):
        try:
            meta = json.loads(p.read_text(encoding="utf-8"))
        except FileNotFoundError:
            cur = _lmdb.read_ptr(base)
            if cur is None:
                return None, None
            if cur != epoch:
                epoch = cur
                p = _lmdb.env_dir(base, epoch) / KEYS_META_NAME
                continue
            return epoch, None      # 老纪元无记录件:正常,不警告
        except (ValueError, OSError, UnicodeDecodeError) as exc:
            logger.warning(
                "keys %s: meta file unreadable (%s: %s) — treating as "
                "no record", p, type(exc).__name__, str(exc)[-200:])
            return epoch, None
        if not _validate_keys_meta(meta):
            logger.warning(
                "keys %s: meta file failed structure check — treating as "
                "no record", p)
            return epoch, None
        return epoch, meta
    logger.warning(
        "keys %s: ptr kept changing (last=%s) — treating as no record",
        base.name, epoch)
    return epoch, None


def keys_status(source) -> dict:
    """证据索引状态唯一判法(#1002):Registry.source_info 与将来的健康
    检查(#989)共用。固定五键 {"status", "epoch", "built_at", "total",
    "counts"};任何读取异常捕获 + WARNING,绝不让 /api/sources 500。

    status 真值表:ptr 缺失 → not_built(其余四格 None);ptr 在而记录
    件缺 / 损坏 → unknown(老纪元,页面写「等它下一次刷新」,不猜数字);
    记录件合法且签名相等 → ok;签名不等 → lagging(原始数据在建库后
    又更新过);当前签名或记录里的签名任一取不到(如盘上原始文件被删)
    → unknown 但保留真实 counts / built_at / total;探状态时出了没预料到
    的异常也回 unknown(查不清不冒充没建:没建是一句关于事实的话)。"""
    empty = {"status": "not_built", "epoch": None, "built_at": None,
             "total": None, "counts": None}
    try:
        # keys_base 在 try 里(修批 P2-1):缺 _data_dir 的异常源也走统一
        # 的 unknown 兜底,不在兜底外面就炸
        base = keys_base(source)
        epoch, meta = read_keys_meta(base)
        if epoch is None:
            return empty
        out = {"status": "unknown", "epoch": epoch, "built_at": None,
               "total": None, "counts": None}
        if meta is None:
            return out
        out["built_at"] = meta["built_at"]
        out["total"] = meta["total"]
        out["counts"] = {k: meta["counts"][k] for k in ("domain", "url", "hash")}
        cur = raw_files_signature(source)
        if cur is None or meta["raw_sig"] is None:
            return out          # 签名任一侧取不到:unknown 但保留真实读数
        out["status"] = "ok" if cur == meta["raw_sig"] else "lagging"
        return out
    except Exception as exc:
        logger.warning(
            "keys %s: status probe failed (%s: %s) — reporting unknown",
            getattr(source, "name", source), type(exc).__name__,
            str(exc)[-200:])
        return {"status": "unknown", "epoch": None, "built_at": None,
                "total": None, "counts": None}


# 卫星 _strkeys_negidx 搬进本包后(#2388 波5)在包 import 期挂到本名下:
# 包外一律 `from ipdb._strkeys import _strkeys_negidx`(裸名
# ipdb._strkeys_negidx 已不存在)。惰性点 read_rows 里的同款 import
# 不再需要改,同包解析。
from . import _strkeys_negidx

__all__ = ["read_keys_rev", "keys_base", "KEYS_FORMAT_REV", "_strkeys_negidx"]
