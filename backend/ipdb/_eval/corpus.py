# backend/ipdb/_eval/corpus.py
"""Stratified eval corpus: frozen benchmark (per-type malicious + benign +
reserved) + a frozen neutral stratum (W0 layer 2) + a dynamic candidate
stratum. The frozen part is a curated asset tracked in git for
reproducibility; the candidate stratum is sampled fresh per evaluation.
"""
import csv
import gzip
import hashlib
import ipaddress
import json
import logging
import os
import random
import re
import zlib
from dataclasses import dataclass, field, asdict
from ipaddress import IPv4Address
from pathlib import Path

# SR-T2 D2(#213 / ADR 0011): benchmark 装配侧剔除自报段 —— 取表走
# layer_builders.scanner_ranges_prefixes(原始 CSV 直读), 段匹配复用
# truth_layer.apply_scanner_filter; import 方向 corpus → truth_layer/
# layer_builders 单向无环(两模块均只 import .assets)。
from .layer_builders import scanner_ranges_prefixes
from .truth_layer import apply_scanner_filter

_IP_RE = re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}(?:/\d+)?\b")

logger = logging.getLogger(__name__)

# #1500:CSV 采样面按列名收口 —— CSV 文件只认源级声明的指示符列名,
# 其余列(含派生网段列如
# slash24 / announced_prefix)一律不采。背景:发布者会从指示符地址
# 派生网段列(如 indicator 1.12.231.91 → slash24 1.12.231.0/24),源
# harvest 不收这些列(artex_ioc_feed 判例:刻意不收网段),采了就是把
# 非成员地址喂给 IP 哨兵(#1492 实测 12/20 假红);评审 #1509 F1 订正:
# 早期实现里另有列名黑名单,实为死代码(与白名单不相交、恒真),已删。
# #1516:#1500 的模块级硬编码白名单退役成源级声明字段
# SourceBase.indicator_columns(缺省 = 旧白名单两列名 ip / indicator,
# 存量零漂移);本常量退为该字段的缺省值(声明字段注释在 _base.py;
# 消费面 sample_source_ips 传 getattr,采样比对工具 _new_face 无源对象
# 走本缺省)。源级行形状声明字段 = SourceBase.cidr_rows(#1515,#1506)。
# 非 CSV 面逐字维持旧行为(2026-12-20 所有者裁决,证据:.eval-gate-
# mirror 逐源比对 spamhaus_drop 1751 / emerging-block-ips 1774 等
# 网段清单源的成员本来就是网段、入库面收整段,排除 .0 会把采样面
# 与入库面重新弄错,方向反了)。
_INDICATOR_COLUMNS = ("ip", "indicator")
# 列选择(本常量 → SourceBase.indicator_columns 缺省,#1516)与行形状
# (SourceBase.cidr_rows,#1506)正交;指示符列里的网段 token 按声明
# 分流(而非一律保留网络地址)。

# #747:二进制原始文件守卫 —— rir_abuse 的 ripe.db.gz 被 read_text(
# errors="ignore") 当文本采样,偏移 ~4242186 处 0xFC 丢失拼出 460.0.3.4,
# 12 月月轮 all 腿 AddressValueError 崩(11 月没崩是字节运气)。压缩类
# 扩展名直接判;无扩展名的二进制(首 8 KiB 含 NUL 或 gzip magic)兜底。
# #754:.gz 移出直跳集合 —— gzip 可流式解压(rir_abuse / dbip_city 原始
# 件是 gzip;geolite_city 实为 .mmdb 仍在直跳集合,修批 F 纠偏),改走
# _read_gz_text 可解压分支;其余压缩后缀(.zip/.bz2/.xz/…)本期仍整文件
# 跳过(留扩展位:需要时按各自库同型加分支,不动守卫语义)。
_BINARY_SUFFIXES = frozenset(
    {".mmdb", ".zip", ".bz2", ".xz", ".zst", ".7z", ".tar"})
_GZIP_MAGIC = b"\x1f\x8b"

# #754:.gz 可流式解压采样后缀(扩展名精确匹配;无扩展名的 gzip 件仍由
# _is_binary_file 的 magic 兜底判二进制跳过,不在此列)。
_DECOMPRESS_SUFFIXES = frozenset({".gz"})

# #754:.gz 解压后单文件读入上限(哲学 9「性能是预算出来的」:流式有上限,
# 不许整文件解到内存/盘;只读解压体前 64 MiB —— 头部窗口,修批 G:人读
# 行同款注明)。峰值实测(本地镜像 /usr/bin/time -v,修批 F 换掉未实测
# 的「≈128 MB」):rir_abuse 629 MB / dbip_city 562 MB / 不走解压的
# geolite_city 153 MB —— 大头是正则命中 token 的列表/字典与逐 token
# ip_address 校验,不是解压缓冲(解压侧常驻 ~170 KiB 量级)。边界:文件
# 恰 ≤ 帽 + 一行且在 EOF 结束时,会把读完的文件记成「截断」,差一个
# 文件量级,可忽略(修批 L 注一笔)。
GZ_SAMPLE_BYTES = 64 * 1024 * 1024


def _read_gz_text(path: Path, stats: dict[str, int] | None) -> str:
    """流式解压 .gz 原始件(#754):按行解、逐行解码,解压后字节累计到
    GZ_SAMPLE_BYTES 即停并计 gz_truncated_files(哲学 9:不许整文件解到
    内存/盘);单行长度帽 readline(1 MiB),无换行的 gz 也不会把整文件
    当一行读进内存(修批 H)。只读解压体前 64 MiB —— 头部窗口(修批 G)。
    成功读入(含截断)计 gz_files_read。三类失败各归各键:
    ① 解压失败(伪 gz / 坏块:BadGzipFile / EOFError / zlib.error;修批 C
      把 OSError 收窄到这三者 —— I/O 错往外抛,与 _is_binary_file 的
      fail-loud 一致,PermissionError/EIO 不再吞成「二进制」)计
      gz_failed_decompress_files 且整文件不采返回空串(修批 D:部分文本
      不回退,「跳过」和「采了」不混);首版把失败混在 skipped_binary_
      files 里且部分文本仍返回,修批纠正。
    ② 解压体前 8 KiB 含 NUL = 二进制内容(.tar.gz 走解压集、gz 过的
      mmdb/sqlite 会撞到)计 skipped_binary_files 返回空串(修批 B:任务
      书点名的 NUL 守卫,#747「二进制垃圾拼合法形状 IP」从解压路径回来
      的堵法;首版漏做,修批补)。
    ③ I/O 错不捕获,直接上抛 —— 无证据≠清白(哲学 2)。"""
    chunks: list[str] = []
    total = 0
    try:
        with gzip.open(path, "rb") as f:
            for raw in iter(lambda: f.readline(1 << 20), b""):
                chunks.append(raw.decode("utf-8", errors="ignore"))
                total += len(raw)
                if total >= GZ_SAMPLE_BYTES:
                    _count_skip(stats, "gz_truncated_files")
                    break
    except (gzip.BadGzipFile, EOFError, zlib.error):
        _count_skip(stats, "gz_failed_decompress_files")
        return ""          # 修批 D:解压中途坏 → 整文件不采
    text = "".join(chunks)
    if "\x00" in text[:8192]:      # 修批 B:解压后 NUL 守卫(前 8 KiB 窗口)
        _count_skip(stats, "skipped_binary_files")
        return ""
    _count_skip(stats, "gz_files_read")
    return text


def _is_binary_file(path: Path) -> bool:
    """原始文件是否二进制(#747 采样守卫;判据见 _BINARY_SUFFIXES 注)。
    #754:.gz 不在此判(走 _read_gz_text 可解压分支);无扩展名的 gzip 件
    仍被下面 gzip magic 兜底判出。"""
    if path.suffix.lower() in _BINARY_SUFFIXES:
        return True
    with path.open("rb") as f:
        head = f.read(8192)
    return b"\x00" in head or head.startswith(_GZIP_MAGIC)


def _read_source_file(path: Path,
                      stats: dict[str, int] | None) -> str:
    """单原始文件读入统一口(#754 抽出):.gz 走流式解压分支,其余过
    #747 二进制守卫,再当文本读。目录源与单文件源共用,守卫语义一致。"""
    if path.suffix.lower() in _DECOMPRESS_SUFFIXES:
        return _read_gz_text(path, stats)
    if _is_binary_file(path):
        _count_skip(stats, "skipped_binary_files")
        return ""   # 在场但整文件不可读:空文本,非「缺路径」
    return path.read_text(errors="ignore")


def _count_skip(stats: dict[str, int] | None, key: str) -> None:
    """跳过必须计数不静默(#747;哲学 3「宁少算」+ 6「一切声明可证伪」)。"""
    if stats is not None:
        stats[key] = stats.get(key, 0) + 1


@dataclass
class Corpus:
    benchmark: dict[str, list[str]] = field(default_factory=dict)  # type -> ips
    benign: list[str] = field(default_factory=list)
    reserved: list[str] = field(default_factory=list)
    neutral: list[str] = field(default_factory=list)  # W0 中性公网层(静态资产 neutral_ips.json)
    candidate_ips: list[str] = field(default_factory=list)

    def all_ips(self) -> list[str]:
        out = list(self.candidate_ips) + list(self.benign) + list(self.reserved)
        out.extend(self.neutral)           # 中性层在 benchmark 之前
        for ips in self.benchmark.values():
            out.extend(ips)
        # de-dup preserving order
        seen, dedup = set(), []
        for ip in out:
            if ip not in seen:
                seen.add(ip); dedup.append(ip)
        return dedup

    def save(self, path) -> None:
        path.write_text(json.dumps(asdict(self), indent=2))

    @classmethod
    def load(cls, path) -> "Corpus":
        # 只收 dataclass 已知键:旧 corpus.json 缺 neutral 键走默认值,
        # 未来多余键也不炸
        d = json.loads(path.read_text())
        return cls(**{k: v for k, v in d.items() if k in cls.__dataclass_fields__})


def stable_seed(name: str) -> int:
    """Process-independent int seed from a name (hash() is PYTHONHASHSEED-salted)."""
    return int.from_bytes(hashlib.sha256(name.encode()).digest()[:8], "big")


def generate_neutral(n: int = 600, seed: int = 20260928) -> list[str]:
    """均匀拒绝采样 n 个公网单播 IPv4(纯函数;固定 seed 跨进程可复现,
    seed = 计划批准日 20260928)。产出一次性固化为 neutral_ips.json 静态资产,
    运行期不再重新采样(W0 中性层必须逐轮恒定)。"""
    rng = random.Random(seed)
    out: list[str] = []
    seen: set[str] = set()
    while len(out) < n:
        addr = IPv4Address(rng.getrandbits(32))
        # is_global 已排除私网/回环/链路本地/文档段;组播与保留段双保险
        if not addr.is_global or addr.is_multicast or addr.is_reserved:
            continue
        ip = str(addr)
        if ip not in seen:
            seen.add(ip); out.append(ip)
    return out


def _source_raw_text(source,
                     stats: dict[str, int] | None = None) -> str | None:
    """源原始文本统一提取件(2026-11-22 评审 P1 下沉):目录源
    (archetypes §3c:firehol/blocklist_de/echelon)拼接目录内全部常规
    文件;文件源读单文件;缺路径/异径返 None。哨兵语料采样、月轮键集
    快照、other 分布探针三处共用以消除各自 is_file() 守卫对目录源的
    静默空转(gate 候选键集排除 0/0 判例)。
    #747:二进制文件整文件跳过(rir_abuse 的 ripe.db.gz 判例),传入
    stats 时把跳过数记进 stats["skipped_binary_files"] —— 无 stats 的
    调用方(keysets/metrics 快照面)同样受守卫保护,只是不计数。
    #754:.gz 原始件不再跳过,改走 _read_gz_text 流式解压(上限
    GZ_SAMPLE_BYTES,截断/计数见其注);解压后的文本仍受二进制守卫
    约束(解压体含 NUL = skipped_binary_files,修批 B;解压失败单列
    gz_failed_decompress_files,修批 D)。"""
    chunks = [text for _p, text in _iter_source_texts(source, stats)]
    if not chunks:
        return None
    return "\n".join(chunks)


def _iter_source_texts(source, stats: dict[str, int] | None = None):
    """逐文件原始文本(#1500 抽出):目录源逐常规文件 yield、文件源
    yield 单文件;缺路径/异径不 yield。CSV 采样面判定必须按文件做
    (表头属于单文件,拼接后判不了),_source_raw_text 保留拼接语义
    供键集快照等旧调用方。"""
    path = getattr(source, "_path", None)
    if not path:
        return
    if path.is_dir():
        for p in sorted(path.iterdir()):
            if p.is_file():
                yield p, _read_source_file(p, stats)
    elif path.is_file():
        yield path, _read_source_file(path, stats)


def _csv_indicator_cells(text: str,
                         indicator_columns=_INDICATOR_COLUMNS,
                         exclude_rows: dict[str, frozenset[str]] | None = None,
                         stats: dict[str, int] | None = None
                         ) -> list[str] | None:
    """CSV 采样面(#1500):文本认得出「CSV 且有指示符列」时,只取
    指示符列的单元格值;列名由调用方传源级声明
    SourceBase.indicator_columns(#1516,缺省 = 旧白名单两列名);认不出
    返 None,调用方回退全文抽取。首非空行以 # 开头或无逗号 = 非表头
    惯例,不当 CSV。有表头有指示符列但零数据行 = 空列表(入库面就是
    空,不回退 —— 空面不该被全文抽取救活)。#1509 评审 F7:csv.Error
    (如单行超 csv.field_size_limit)同样按「认不出」返 None 回退全文,
    不让一行坏数据崩掉整条 eval 腿。#1536:exclude_rows 声明(列→值集,
    与 harvest 判定同口径)过滤可枚举的丢弃档,整行不进采样面;声明列
    不在表头时计 exclude_rows_column_missing(过滤器永不命中,不静默,
    评审 P2-3)。"""
    try:
        lines = text.splitlines()
        header = next((ln for ln in lines if ln.strip()), "")
        if header.lstrip().startswith("#") or "," not in header:
            return None
        reader = csv.DictReader(lines)
        if reader.fieldnames is None:
            return None
        take = [fn for fn in reader.fieldnames
                if (fn or "").strip() in indicator_columns]
        if not take:
            return None
        # #1536 评审 P2-3:声明列不在表头(如上游改列名)时过滤器永不
        # 命中,静默等于没过滤 —— 计数不静默(#747);每份文本计一次。
        if exclude_rows and any(
                (col or "").strip() not in (reader.fieldnames or [])
                for col in exclude_rows):
            _count_skip(stats, "exclude_rows_column_missing")
        cells: list[str] = []
        for row in reader:
            # #1536:入库面刻意不收的行(exclude_rows 声明,列→值集,
            # 与 harvest 判定同口径)整行不进采样面;跳过必须计数
            # 不静默(#747)。声明只盖得住可枚举的丢弃档,开集原因
            # (如 unmapped category)不在声明里,见各源声明注。
            if exclude_rows and any(
                    (row.get(col) or "").strip() in vals
                    for col, vals in exclude_rows.items()):
                _count_skip(stats, "excluded_rows")
                continue
            for fn in take:
                v = (row.get(fn) or "").strip()
                if v:
                    cells.append(v)
        return cells
    except csv.Error:
        return None


def _ips_from_tokens(tokens, stats,
                     cidr_rows: bool = True) -> list[str]:
    """token → 合法 v4 地址(原 sample_source_ips 尾半段,#1500 抽出):
    剥掩码、只留四段点分、过 ip_address 校验(非法记 invalid_ip_tokens)。
    非 CSV 面缺省(True)时对网段 token 逐字维持旧行为(裁决见
    _INDICATOR_COLUMNS 注),不排除 x.x.x.0/24 形地址。
    #1506:cidr_rows 是源级网段行声明(缺省 True = 逐字现状):False
    = 网段形 token 视为噪声,丢弃并计 non_ipv4_tokens(不进采样面;
    入库面照旧全收,证据永不灭失)。#1509 评审 F8:此前 count(".")==3
    在 ip_address 校验之前静默丢非 IPv4 单元格(v6/域名/哈希/区间形),
    现一律计 non_ipv4_tokens —— 跳过必须计数不静默(#747)。"""
    valid: list[str] = []
    for t in tokens:
        if "/" in t:                                  # CIDR-form token
            if not cidr_rows:                         # #1506:声明 False = 噪声
                _count_skip(stats, "non_ipv4_tokens")
                continue
            t = t.split("/")[0]                       # strip CIDR mask
        if t.count(".") != 3:
            # #1509 评审 F8:非 IPv4 形(v6/域名/哈希/区间形)不再静默丢
            _count_skip(stats, "non_ipv4_tokens")
            continue
        try:
            ipaddress.ip_address(t)
        except ValueError:
            _count_skip(stats, "invalid_ip_tokens")
            continue
        valid.append(t)
    return valid


# #1673(design-1506 §5.2 T5):采样面切换开关;#1674 T6(design-1674
# §3 步骤 1;所有者 2026-12-21 裁「T6 做,翻缺省放最后」)缺省翻到解析
# 器面。显式参数 > 环境变量 > 缺省;环境变量值 "0"/"false"(大小写、
# 首尾空白不敏感)= 旧面,"1"/"true" = 解析器面;其他值(比如写错的
# "off")走缺省 —— 这是翻缺省前行为的镜像(今天写错的值也走缺省),
# 不另加严格校验;月报「采样面口径」节如实写出本轮用的面,写错值能
# 从月报看出来。
PARSER_FACE_ENV = "IP_RADAR_EVAL_PARSER_FACE"

# 解析器面消费方(corpus.sample_source_ips / keysets._source_ips /
# face_compare.compare_source / sampling_compare)对「member_networks
# 读不出」的统一捕获集(#1974 review P2-3:一处定义,四处引用同一
# 对象,不再各抄一份字面量漂移)。裸桩(无 member_networks 方法)
# 由各消费方先 callable(getattr(...)) 前置拦截,不靠 except 接
# AttributeError —— 真 member_networks 内部的 AttributeError 是 bug,
# 透传(review-1758 P2-3)。
FACE_UNAVAILABLE_EXC = (OSError, NotImplementedError)


def parser_face_enabled(explicit: bool | None = None) -> bool:
    """解析器面是否开启(#1674 T6 翻缺省):显式参数 > 环境变量
    PARSER_FACE_ENV > 缺省开(解析器面);"0"/"false" = 旧面。"""
    if explicit is not None:
        return explicit
    return os.environ.get(PARSER_FACE_ENV, "").strip().lower() not in ("0", "false")


def member_probe_ips(source, family: str = "4") -> list[str]:
    """解析器面探测地址列表(#1673,design-1506 §5.2):逐个消费
    source.member_networks(),每网段取一个探测地址 —— /32(及 /128)
    网络地址即自身,其余取网络地址(确定性,不做随机主机地址,采样
    可复算)。去重保序(member_networks 契约产出可含重复,review-1708
    P2-8)。member_networks 缺省空生成器(T3 #1671 / T4 #1672 合入前
    的历史口径;两票已合,未接线源仍得空面,#1921 起比对工具按 SKIP
    具名留痕)。原始件缺失按
    member_networks 契约抛 OSError,调用方自行处置(sample_source_ips
    新面分支接住转空,其余调用方自行 fail-closed)。
    family(review-1715 P2-c):缺省 "4" 只取 v4 探测地址 —— 与旧面
    同口径(旧面正则只匹配点分 v4),保证 T6 翻缺省前后的对照是同
    口径比较;"6" 只取 v6;"any" 两族都取。T6 前若要 v6 进采样面,
    先过所有者裁决(PR 正文待人裁项)。
    """
    out: list[str] = []
    for cidr in source.member_networks():
        addr = ipaddress.ip_network(cidr).network_address
        if family == "4" and addr.version != 4:
            continue
        if family == "6" and addr.version != 6:
            continue
        out.append(str(addr))
    return list(dict.fromkeys(out))


def _fulltext_source_ips(source) -> list[str]:
    """全文正则面键集(#1673:原 keysets._source_ips 旧读法逐字上收,
    删掉 keysets 侧的第二份读法):_source_raw_text 拼接全文 → _IP_RE 抽
    token → 剥掩码 → 四段点分 → ip_address 校验(非法丢弃,#949 票 4
    同律)→ 去重排序。#1674 T6 起本面为显式旧面分支:`IP_RADAR_EVAL_PARSER_FACE=0`
    或 parser_face=False 才走;T7 删旧面时随 _IP_RE 一并退役。
    """
    import ipaddress
    text = _source_raw_text(source)
    if text is None:
        return []
    tokens = _IP_RE.findall(text)
    ips = {t.split("/")[0] for t in tokens}          # strip CIDR mask
    ips = {ip for ip in ips if ip.count(".") == 3}
    valid = []
    for ip in sorted(ips):
        try:
            ipaddress.ip_address(ip)
        except ValueError:
            continue
        valid.append(ip)
    return valid


def sample_source_ips(source, n: int, rng: random.Random | None = None,
                      run_seed: int | None = None,
                      stats: dict[str, int] | None = None,
                      parser_face: bool | None = None) -> list[str]:
    r"""Archetype-agnostic: regex-extract IP/CIDR tokens from the source's raw
    file and sample n (without replacement, capped at available).
    run_seed(S36)非 None 时覆盖 rng:run 级采样不随源名/文件内容可预测。
    目录源(archetypes §3c:firehol/blocklist_de/echelon)经
    _source_raw_text 拼接目录内全部常规文件(哨兵/语料采样对目录源同样
    生效,2026-11-22 echelon 首个目录源过哨兵时补;此前目录源在此返
    NO-MEMBERS)。
    #747:抽出的每个 token 过 ipaddress.ip_address 校验(正则 \d{1,3}
    放行 460 这类超 255 八位组),非法丢弃;传 stats 时记进
    stats["invalid_ip_tokens"],不静默。
    #1500:采样面改成「源实际会入库的行形态」——CSV 文件(首非空行
    无 # 前缀且含逗号)按列名只取指示符列单元格(列名 = 源级声明
    SourceBase.indicator_columns(#1516,缺省 = ip / indicator,其余列
    含派生网段列一律不采;源级行形状声明字段 =
    SourceBase.cidr_rows(#1515,#1506));CSV 认不出时维持全文抽取,行为逐字
    不变(网段清单源的网段地址就在入库面里,所有者裁决 2026-12-20)。
    目录源逐文件判定 CSV 面,文本面语义与拼接版一致。
    #1506:网段形 token 按源级声明 cidr_rows 分流(True 保留剥掩码后
    网络地址,False 丢弃并计 non_ipv4_tokens)。
    #1536:入库面刻意不收的行按源级声明 exclude_rows(列→值集,与
    harvest 判定同口径)整行不采,计 excluded_rows —— 考题只取会入库
    的档(可枚举档;开集丢弃原因不在声明里,见各源声明注);缺省空 =
    存量逐字零漂移。文本认不出 CSV 面回退全文抽取时,已声明
    exclude_rows 的源计 exclude_rows_bypassed_fallback(过滤被绕过,
    不静默,评审 P2-3)。
    #1673:parser_face 开(参数或 PARSER_FACE_ENV,见 parser_face_enabled)
    时整段正则/CSV 列面逻辑旁路,改走解析器面 member_probe_ips:
    member_networks() 每网段一个探测地址 → 去重 → 洗牌 → 取 n。噪声闸
    在 member_networks 内部已过(design §8 问题 2 推荐:噪声闸之后才算
    成员,已获所有者认),此处不再闸。#1974:NotImplementedError 与
    OSError 同收具名空面(ASN join 三源无 IP 成员面,见 except 分支
    注);裸桩无 member_networks 方法由前置 callable 判拦下。"""
    if run_seed is not None:
        rng = random.Random(run_seed)   # run 级 seed 优先于外部 rng(S36 反定向策展)
    rng = rng or random.Random()
    if parser_face_enabled(parser_face):
        # 裸桩前置拦截(review-1758 P2-3 同律,#1974 review P2-1):
        # 无 member_networks 方法在这里计 face_error 返空,真
        # member_networks 内部的 AttributeError 是 bug,透传不吞。
        if not callable(getattr(source, "member_networks", None)):
            logger.warning(
                "parser face unavailable for %s (no member_networks() "
                "(bare stub)) — named empty face (#1974)",
                getattr(source, "name", "?"))
            if stats is not None:
                stats["face_error"] = stats.get("face_error", 0) + 1
            return []
        try:
            ips = member_probe_ips(source)
        except FACE_UNAVAILABLE_EXC as e:
            # 新面缺原始件 / 目录源(review-1715 P2-b):与旧面缺件同
            # 口径 fail-closed —— 返回空,调用方(satinel/哨兵月轮)按
            # 现行 NO-MEMBERS 具名路径处理,不让 --sentinel 直接崩;
            # stats 计 face_error 留痕,不静默。
            # #1974 补修:缺省自 #1674 T6 最后一步(2026-12-21 已合入)
            # 起已是解析器面,两个消费方对 ASN join 三源(caida_asorg /
            # insightflare_asn_blocklist / vps_providers,#1672 审计
            # 「未对齐」,判「具名空面」——无 IP 成员面,基类
            # member_networks → 未覆写 harvest 抛 NotImplementedError,
            # 异常消息经日志留痕可分辨「未覆写的 harvest」与别的
            # NotImplementedError)今天就会崩;本条是补修。捕获集与
            # face-compare 探针同一对象(FACE_UNAVAILABLE_EXC)。
            # 打一行带源名日志,不静默。
            logger.warning(
                "parser face unavailable for %s (%s: %s) — named empty "
                "face (#1974)",
                getattr(source, "name", "?"), type(e).__name__, e)
            if stats is not None:
                # review-1715 r2 P2:自备 stats(dict 可能只有部分键)不
                # KeyError,与 _count_skip 同口径。
                stats["face_error"] = stats.get("face_error", 0) + 1
            return []
        if stats is not None:
            # 能给的计数(review-1715 P2-d):过闸后的成员探测地址数。
            # 跳过六键在解析器面下结构性恒 0 —— 计数点都在旧面的正则
            # /CSV token 循环里,新面旁路整段读法,不是丢了计数。
            stats["members_after_gate"] = len(ips)
        rng.shuffle(ips)
        return ips[:n]
    tokens: list[str] = []
    for _p, text in _iter_source_texts(source, stats):
        cells = _csv_indicator_cells(
            text,
            indicator_columns=getattr(source, "indicator_columns",
                                      _INDICATOR_COLUMNS),
            exclude_rows=getattr(source, "exclude_rows", None) or None,
            stats=stats)
        if cells is not None:
            tokens.extend(cells)         # CSV 面 = 指示符列(#1500/#1516)
        else:
            # #1536 评审 P2-3:声明了行排除却走全文正则回退 = 过滤被绕过,
            # 计数不静默(#747)
            if getattr(source, "exclude_rows", None):
                _count_skip(stats, "exclude_rows_bypassed_fallback")
            tokens.extend(_IP_RE.findall(text))
    valid = _ips_from_tokens(tokens, stats,
                             cidr_rows=getattr(source, "cidr_rows", True))
    uniq = list(dict.fromkeys(valid))
    rng.shuffle(uniq)
    return uniq[:n]


def sample_source_ips_with_stats(source, n: int,
                                 rng: random.Random | None = None,
                                 run_seed: int | None = None,
                                 parser_face: bool | None = None,
                                 ) -> tuple[list[str], dict[str, object]]:
    """sample_source_ips + 采样跳过统计(#747:二进制文件/非法 token 的
    跳过写进该源样本工件,宁少算 + 一切声明可证伪;#754 增 .gz 流式解压
    计数 gz_files_read / gz_truncated_files;解压失败单列
    gz_failed_decompress_files,#754 修批 D;#1506 增 non_ipv4_tokens ——
    #1509 评审 F8,非 IPv4 形单元格/声明外的网段 token 计数不再静默)。
    stats 六键恒在,无跳过时值 0(工件 schema 稳定);excluded_rows /
    exclude_rows_column_missing / exclude_rows_bypassed_fallback 三键
    (#1536)只在声明了 exclude_rows 且相应情形发生时出现(评审 P2-4)。
    #1673 回修(review-1715 P2-d):增 face(regex|parser,面标记)、
    face_error(解析器面缺原始件/目录源 OSError 计数)、
    members_after_gate(解析器面过闸成员探测地址数);解析器面下旧
    六键结构性恒 0(计数点在旧面 token 循环,新面旁路整段读法)。"""
    # face(review-1715 P2-d):工件面标记 —— 读工件的人分得出样本来自
    # 哪个面;解析器面下跳过计数结构性恒 0(计数点在旧面 token 循环),
    # 能给的成员计数走 members_after_gate,缺件走 face_error。
    face = "parser" if parser_face_enabled(parser_face) else "regex"
    stats = {"skipped_binary_files": 0, "invalid_ip_tokens": 0,
             "gz_files_read": 0, "gz_truncated_files": 0,
             "gz_failed_decompress_files": 0, "non_ipv4_tokens": 0,
             "face_error": 0, "members_after_gate": 0, "face": face}
    ips = sample_source_ips(source, n, rng, run_seed, stats,
                            parser_face=parser_face)
    return ips, stats


def build_benchmark(sources, per_type_n: int,
                    rng: random.Random | None = None) -> Corpus:
    """Seed the frozen benchmark by sampling per-type IPs from threat sources.

    `sources` are baseline sources (candidate excluded). Each threat source
    contributes IPs bucketed by its classification_type. benign/reserved
    strata are the small known lists below (fixed; grow the lists, not knobs).

    ADR 0011 装配侧剔除(#213): scanner_ranges 源不入采样宇宙(成员=
    厂商自报的段本身, 非指控观测, 入语料=自证污染); 其 CSV 在场时,
    采样/封顶后对 benchmark 每个分层过一遍自报段前缀 —— 其他 scanner
    源采出的段内 IP 同剔(census 2026-10-26 实测 80.2% 扫描器 IP 已在
    自报段)。宁少算不回补; v6 前缀值域与 v4 永不重叠, 混排安全
    (truth_layer.apply_scanner_filter)。无 scanner_ranges 源或其 CSV
    缺失 → 行为与现状逐位一致(排除器不启动)。benign/reserved 是固定
    小名单非采样面, 不动。
    """
    rng = rng or random.Random()
    bench: dict[str, list[str]] = {}
    selfdecl: list[str] = []
    for s in sources:
        if getattr(s, "eval_excluded", False):
            # 恒禁用源不入采样宇宙(spec 2026-11-02 §3:honyport 观测同
            # 时是真值语料组件,入语料=同源双用自证;与下方 scanner_ranges
            # 剔除同哲学的装配侧闸,保护库式调用方)
            continue
        if getattr(s, "self_declared_ranges", False):
            # 自报段源按声明识别(#409:scanner_ranges 声明 self_declared_ranges,
            # 此前按源名字符串匹配;同型新源声明即入,本文件不改):
            # 排除前缀只从在场 CSV 载入(缺文件=无排除=现状; D1 loader 的
            # raise 语义属 truth 装配侧, 这里 is_file 前置走 noop 分支)。
            # 累加不重绑(评审 P2-2):N≥2 声明源时重绑会让后来者静默顶掉
            # 先者前缀→排除缺失→自回声污染回流入语料(ADR 0011)。
            # 前缀形状 = 无叠 CIDR/单列(与 scanner_ranges 载入器同契)
            path = getattr(s, "_path", None)
            if path is not None and path.is_file():
                selfdecl.extend(scanner_ranges_prefixes(path))
            continue
        ctype = getattr(s, "classification_type", None)
        if not ctype:
            continue
        ips = sample_source_ips(s, per_type_n, rng)
        bench.setdefault(ctype, []).extend(ips)
    # cap each stratum
    for k in list(bench.keys()):
        rng.shuffle(bench[k])
        bench[k] = bench[k][:per_type_n]
    if selfdecl:
        for k in list(bench.keys()):
            bench[k], _dropped = apply_scanner_filter(bench[k], selfdecl)
    return Corpus(
        benchmark=bench,
        benign=["8.8.8.8", "1.1.1.1", "9.9.9.9", "208.67.222.222"],
        reserved=["10.0.0.1", "127.0.0.1", "192.168.1.1", "172.16.0.1"],
    )
