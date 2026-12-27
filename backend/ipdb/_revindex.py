"""反查索引(设计稿 v2.1 §1.5,工单 #1031 / K1 写侧)的纯函数层。

回答一个问题:「一行证据该归到哪个入口名」。家族入口 = 证据的
`malware_name` 原串;主域名入口 = 键的主机名算出的注册域
(`_keys.normalize_domain` + `_psl.registrable_domain`);IP 主机入口
(#1052 R1a)= 主机是 IP 字面量的网址键,入口名 = 地址的标准写法。
归类结果由
`_strkeys._build_reverse_index` 写进证据索引库环境里的 `revindex`
子库;读侧(#1032)再从入口名反查键。

规则出处:设计稿 §1.5 规则一到十。其中规则六(主域名入口条数上限
DOMAIN_ENTRY_CAP=5000)和规则八(读的时候复核)是读侧的事——本模块
只放常量,并保证值里带入口名和类别字节(规则十第二条措施;值的字节
格式见 encode_value),供读侧核对。

本模块只依赖标准库与 `_keys` / `_psl` / `_logodds`(只用 parse_ts)。
**不 import lmdb、不 import _strkeys**(反向:_strkeys import 本模块)。

库键形状(`encode_db_key`)顺带的好处:入口名摘要定长 32 字节,入口
名里有没有分隔符字节都不会串到别的入口。规则十的「含 NUL 的入口名
不进索引」是所有者裁的措施(2026-12-10 裁决第 5 条),它的另一半
(值里带入口名、读时核对)由 `encode_value` 负责。
"""
import hashlib
import ipaddress
import os
import struct
from collections import OrderedDict
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from typing import Iterable, Mapping
from urllib.parse import urlsplit

from . import _keys, _logodds, _psl

# 子库名。开子库时主库会多一条键等于这个名字的记录(8 字节),行数
# (.count / n_keys)必须在开子库之前取——_strkeys.stage_keys 的注释。
REVINDEX_DB_NAME: bytes = b"revindex"
# 库键里「入口名摘要」和「序号」之间的分隔符。
KEY_SEP: bytes = b"\x00"
# 规则三(所有者 2026-12-10 裁决第 2 条):按原串精确比较的两个名字,
# 只管「能不能当入口」。它与 _merge.py:287 的 _MALWARE_PLACEHOLDERS
# 不是一回事——那边去首尾空白、不分大小写、只有 unknown 一个词,管
# 打分时算不算家族。两处不合并。
FAMILY_EXCLUDED: frozenset[str] = frozenset({"unknown", "unknown_loader"})
# 规则六(所有者已裁):主域名入口条数上限,读侧用;K1 的写入不设上限。
DOMAIN_ENTRY_CAP: int = 5000
# R1a(#1052):「主机是 IP 的 URL」入口沿用同一上限(关系层设计稿
# §2.1、§9 第 5 条:超出只报总数、不读页;写入不设上限)。
IP_HOST_ENTRY_CAP: int = DOMAIN_ENTRY_CAP
# 开关:没设 → 开;去首尾空白后恰好 "0" → 关;其余任何值 → 开
# (缺省开是所有者已裁,设计稿 §6.2;给回滚和对照用)。
SWITCH_ENV: str = "IP_RADAR_KEY_REVERSE_INDEX"
# 建索引时写进纪元目录的记录件名(#1032 读侧:规则八要「带上索引建的
# 时候用的列表版本」,版本必须记下来——文件时间说明不了「索引是不是在
# 换列表之后建的」,主会话 2026-12-10 裁)。写侧 = _strkeys.write_index_meta,
# 跟着暂存目录 rename 变成现役纪元;读侧 = _strkeys.index_meta。
REVINDEX_META_NAME: str = "revindex.json"
# 值里入口名长度用 2 字节存(规则十措施一:超长的入口名不进索引)。
_MAX_NAME_BYTES: int = 65535
_TYPE_CODE: dict[str, bytes] = {"domain": b"d", "url": b"u", "hash": b"h"}
_KIND_TAG: dict[str, bytes] = {"family": b"F", "domain": b"D",
                               "ip_host": b"I"}


@dataclass(frozen=True)
class IndexItem:
    """索引里一条的值,解码后的样子。"""

    kind: str               # "family" | "domain" | "ip_host"
    name: str               # 入口名原串
    key_type: str           # "domain" | "url" | "hash"
    key: str                # 规范键
    last_seen: str          # 证据行 last_seen 的原串;没有就是 ""


@dataclass(frozen=True)
class RowEntries:
    """一行证据的归类结果(不改入参、不抛异常;怪输入落成「不进」并记原因)。"""

    key_type: str | None    # recognize() 认出的键型;认不出 → None
    canonical: str
    last_seen: str
    family: str | None      # 家族入口名;不进家族索引 → None
    family_reason: str      # "ok" | "no_name" | "excluded" | "bad_name" | "bad_key"
    domain: str | None      # 主域名入口名;不进主域名索引 → None
    domain_reason: str      # "ok" | "hash" | "bad_key" | "ip_host" | "numeric_host" | "no_domain"
    ip_host: str | None = None  # R1a(#1052):IP 主机入口名(地址的标准
    # 写法);只收 domain_reason == "ip_host" 且无链路作用域的网址键
    ip_host_reason: str = "not_ip_host"  # "ok" | "scoped" | "not_ip_host"


@dataclass(frozen=True)
class IndexStats:
    """建索引的计数,日志和对账都用它。"""

    rows: int
    entries: int            # 入口数(家族入口数 + 主域名入口数 + IP 主机入口数)
    items: int              # 写进索引的条数 = family_items + domain_items + ip_host_items
    family_entries: int
    family_items: int       # 去重后的条数
    family_rows: int        # 去重前归到家族入口的行数
    domain_entries: int
    domain_items: int
    domain_rows: int        # 去重前归到主域名入口的行数
    ip_host_entries: int    # R1a(#1052):「主机是 IP 的 URL」入口
    ip_host_items: int
    ip_host_rows: int       # 去重前归到 IP 主机入口的行数
    ip_host_scoped: int     # 带链路作用域的 IPv6 URL 行数(跳过不进索引,不炸对账)
    no_name: int
    excluded: int
    bad_name: int
    bad_key: int
    hash_rows: int
    ip_host: int
    numeric_host: int
    no_domain: int


def reverse_index_enabled() -> bool:
    raw = os.environ.get(SWITCH_ENV)
    if raw is None:
        return True
    return raw.strip() != "0"


def key_type_of(canonical: str) -> str | None:
    """规范键过一遍 recognize 应当原样回来,回不来就不是规范键。"""
    k = _keys.recognize(canonical)
    if k is None or k.value != canonical:
        return None
    return k.type


def host_of(key_type: str, canonical: str) -> tuple[str | None, str]:
    """host_registrable 的前半:取主机名 + 前面的排除。判断顺序必须和
    routers/query.py `_key_related` 一致(test_parity_with_key_related 钉住):

    1. 哈希键没有主机名;2. 取主机名(域名键取键本身,网址键取
    urlsplit 的 hostname);3. 主机是 IP 字面量不算域名(规则四);
    4. 各段全是数字又不是 IP(规则五)。主机名能拿到、排除全过 →
    返回 (主机名, ""),可以继续算主域名;到不了 → (None, 原因)。"""
    if key_type == "hash":
        return None, "hash"
    if key_type == "domain":
        host = canonical
    elif key_type == "url":
        host = urlsplit(canonical).hostname
    else:
        return None, "no_domain"
    if not host:
        return None, "no_domain"
    try:
        ipaddress.ip_address(host)
        return None, "ip_host"        # 规则四
    except ValueError:
        pass
    if all(seg.isdigit() for seg in host.split(".")):
        return None, "numeric_host"   # 规则五
    return host, ""


def ip_host_of(key_type: str, canonical: str) -> str | None:
    """R1a(#1052):「主机是 IP 的 URL」的 IP 主机入口名。只收网址键
    (设计稿 §10 第 9 条);主机能被 ipaddress 解析且不带链路作用域
    (scope_id,本地接口名不作入口名)才收,入口名 = 地址的标准写法
    (compressed:IPv4 规范串 / IPv6 压缩小写);其余一律 None。
    主域名判定(host_of)一个字不动(规则四)。"""
    if key_type != "url":
        return None
    host = urlsplit(canonical).hostname
    if not host:
        return None
    try:
        addr = ipaddress.ip_address(host)
    except ValueError:
        return None
    if getattr(addr, "scope_id", None) is not None:
        return None
    return addr.compressed


def registrable_of(host: str) -> tuple[str | None, str]:
    """host_registrable 的后半:归一化 + 查公共后缀表。算不出注册域
    就不归、不猜(规则九);拆成独立函数是为了让 classify_rows 能按
    主机名记忆化这一半(修批 J,#1031 评审 §9)。"""
    canon = _keys.normalize_domain(host)
    if canon is None:
        return None, "no_domain"
    r = _psl.registrable_domain(canon)
    if r is None:
        return None, "no_domain"      # 规则九
    return r.domain, "ok"


def host_registrable(key_type: str, canonical: str) -> tuple[str | None, str]:
    """键的入口主域名 = host_of + registrable_of 相接,行为与拆分前
    逐字相同(规则用例表、test_parity_with_key_related 照旧钉着)。"""
    host, early = host_of(key_type, canonical)
    if host is None:
        return None, early
    return registrable_of(host)


def _family_entry(evidence: Mapping) -> tuple[str | None, str]:
    """家族入口判定(规则一、二、三、十措施一),classify_row 与
    classify_rows 共用:malware_name 原样存、没有归一(规则一、二:
    不去空白、不转小写、不拆平台前缀)。"""
    name = evidence.get("malware_name")
    if not name:
        return None, "no_name"
    elif isinstance(name, str) and name in FAMILY_EXCLUDED:
        return None, "excluded"                       # 规则三
    elif (not isinstance(name, str) or "\x00" in name
            or len(name.encode("utf-8")) > _MAX_NAME_BYTES):
        return None, "bad_name"                       # 规则十措施一
    return name, "ok"


def _ip_host_entry(key_type: str, canonical: str,
                   domain_reason: str) -> tuple[str | None, str]:
    """区分「正常 IP 主机 URL」「带链路作用域的 IPv6 URL(scoped)」与
    其他键。显式检查 scope_id 才归 scoped,避免把 ip_host_of 的真实
    漏收误盖过去;也不让单条外部脏数据(如 tweetfeed 里的
    http://[fe80::1%eth0]/x)把整源反查索引炸成 not_built。"""
    if key_type != "url" or domain_reason != "ip_host":
        return None, "not_ip_host"
    val = ip_host_of(key_type, canonical)
    if val is not None:
        return val, "ok"
    host = urlsplit(canonical).hostname
    if host:
        try:
            addr = ipaddress.ip_address(host)
        except ValueError:
            addr = None
        if addr is not None and getattr(addr, "scope_id", None) is not None:
            return None, "scoped"
    return None, "not_ip_host"


def _classify_one(canonical: str, evidence: Mapping,
                  cache: dict | None) -> RowEntries:
    """classify_row / classify_rows 共用的单行归类体;cache 非 None 时
    主域名按 (键型, 主机名) 记忆化。"""
    key_type = key_type_of(canonical)
    if key_type is None:
        # 索引回的键要能直接喂给 /api/lookup?q=,认不出的键不该出现在
        # 索引里(设计稿 §3.2 的门)。
        return RowEntries(key_type=None, canonical=canonical, last_seen="",
                          family=None, family_reason="bad_key",
                          domain=None, domain_reason="bad_key")
    last_seen = evidence.get("last_seen")
    if not isinstance(last_seen, str):
        last_seen = ""
    family, family_reason = _family_entry(evidence)
    if cache is None:
        domain, domain_reason = host_registrable(key_type, canonical)
    else:
        # 主域名记忆化(修批 J):urlhaus 一类源同一主机名反复出现
        # (实测 400,462 行只有 2,190 个不同主机名,#1031 评审 §9)。
        # host_of 每行仍要算(urlsplit 便宜),贵的 registrable_of
        # 同 (键型, 主机名) 只算一次;键型进键是防同一主机串在域名键
        # 与网址键下被并成一路(目前 registrable_of 只看主机名,结果
        # 相同,留键型是保守写法)。
        host, early = host_of(key_type, canonical)
        if host is None:
            domain, domain_reason = None, early
        else:
            ck = (key_type, host)
            hit = cache.get(ck)
            if hit is None:
                hit = registrable_of(host)
                cache[ck] = hit
            domain, domain_reason = hit
    ip_host_val, ip_host_reason = _ip_host_entry(
        key_type, canonical, domain_reason)
    return RowEntries(key_type=key_type, canonical=canonical,
                      last_seen=last_seen, family=family,
                      family_reason=family_reason, domain=domain,
                      domain_reason=domain_reason,
                      ip_host=ip_host_val,
                      ip_host_reason=ip_host_reason)


def classify_row(canonical: str, evidence: Mapping) -> RowEntries:
    """一行证据的归类,规则一到五、七的前半、九、十都在这里。
    不改入参,不抛异常(怪输入落成「不进」并记原因)。单行入口不缓存
    (记忆化只在批量入口 classify_rows 的函数内,不跨调用留状态)。"""
    return _classify_one(canonical, evidence, None)


def classify_rows(rows: Iterable[tuple[str, dict]]) -> list[RowEntries]:
    """逐行归类。单独成函数是为了能单独量「算主域名」的耗时;主域名
    按 (键型, 主机名) 做函数内记忆化(修批 J),缓存有上限
    (ClassifyCache,#1865 第③步 R2)。生产路径已改流式
    (_strkeys._build_reverse_index),这个函数与 build_entries 留给测试
    当参照模型。"""
    cache = ClassifyCache(CLASSIFY_CACHE_MAX)
    return [_classify_one(canonical, evidence, cache)
            for canonical, evidence in rows]


# ── #1865 第③步(R2 / R1a):有上限的记忆化缓存 + 名次编码 ──────

# 主域名记忆化缓存的条数上限(R2,按推荐路)取 65,536 条 × 约 150 字节
# ≈ 10 MB 匿名页,封顶;帽满后同主机的 registrable_of 可能重算,只是
# 耗时,结果确定,不影响产物。帽的大小是〔推算〕,实测读数见第③步
# 实现报告 F3。
CLASSIFY_CACHE_MAX = 1 << 16


class ClassifyCache:
    """有上限的 LRU 记忆化缓存(R2):_classify_one 的 cache 入参只用
    .get 和 [k] = v 两处,functools.lru_cache 包不了显式入参的缓存,
    所以单写一个小类。get 命中续命(move_to_end),满员挤最久没用的
    一条。get 缺失返回 None(与 dict.get 同形,_classify_one 不用改)。"""

    def __init__(self, max_items: int) -> None:
        self._max = max_items
        self._d: OrderedDict = OrderedDict()

    def get(self, key):
        hit = self._d.get(key)
        if hit is not None:
            self._d.move_to_end(key)
        return hit

    def __setitem__(self, key, value) -> None:
        self._d[key] = value
        if len(self._d) > self._max:
            self._d.popitem(last=False)

    def __len__(self) -> int:
        return len(self._d)


# 名次编码(R1a 路 A,唯一主人 rank_of)。可解析 = 距 1970 的整数微秒
# 数(必须整数除法:int(dt.timestamp() * 1e6) 在 2^53 以上丢微秒——
# 9999-12-31T23:59:59.999999 实测差 1 微秒,见任务书附录 A.3);解析
# 不了 = i8 最小值。任何可解析微秒数(约 −6.2e16 到 +2.5e17)都严格
# 大于它,不需要 +1(1970 前一微秒 = −1,+1 会撞上 0)。整数序与现行
# build_entries 的 (1, ts) / (0, None) 元组序相同(test_revindex_stream
# ::test_rank_of_matches_tuple_order 钉住)。
_RANK_EPOCH = datetime(1970, 1, 1, tzinfo=timezone.utc)
_RANK_MICROS = timedelta(microseconds=1)
RANK_UNPARSED = -(2 ** 63)


def rank_of(last_seen: str) -> int:
    """last_seen 的胜负名次(R1a 路 A,#1865 第③步):可解析 = 距 1970
    的整数微秒数,解析不了 = RANK_UNPARSED。parse_ts 把 naive 当 UTC,
    差值无歧义。整数序与 build_entries 现行的 (1, ts)/(0, None) 元组序
    相同(同一微秒名次相等,>= 取靠后那条,语义不变)。"""
    dt = _logodds.parse_ts(last_seen)
    if dt is None:
        return RANK_UNPARSED
    return (dt - _RANK_EPOCH) // _RANK_MICROS


def build_entries(classified: Iterable[RowEntries]
                  ) -> tuple[list[tuple[bytes, list[IndexItem]]], IndexStats]:
    """分组、去重、排序,返回 (排好序的条目列表, IndexStats)。

    条目列表的每一项是 (入口摘要, 这个入口的条目列表);入口之间按
    entry_digest 字节序升序,入口内按规范键码点序升序——这个顺序就是
    之后写库的顺序(乱序写盘上体积是 3 倍,设计稿 §2.3)。同一入口下
    每个规范键只出一条(规则七),多行归到同一条时末见取最晚:解析
    不了的排最前,名次相同取输入里靠后的那一行。不改入参。
    生产路径已改流式(_strkeys._build_reverse_index),这个函数与
    classify_rows 留给测试当参照模型(#1865 第③步)。"""
    rows_list = list(classified)
    # (kind, name, canonical) → (名次, IndexItem);名次 = parse_ts 时刻,
    # None 排最前;>= 才替换 = 名次相同取靠后的行。
    best: dict[tuple[str, str, str], tuple[tuple, IndexItem]] = {}
    for r in rows_list:
        ts = _logodds.parse_ts(r.last_seen)
        rank = (1, ts) if ts is not None else (0, None)
        for kind, name in (("family", r.family), ("domain", r.domain),
                           ("ip_host", r.ip_host)):
            if name is None:
                continue
            item = IndexItem(kind=kind, name=name, key_type=r.key_type,
                             key=r.canonical, last_seen=r.last_seen)
            gk = (kind, name, r.canonical)
            prev = best.get(gk)
            if prev is None or rank >= prev[0]:
                best[gk] = (rank, item)
    groups: dict[bytes, list[IndexItem]] = {}
    for (_kind, _name, _canon), (_rank, item) in best.items():
        groups.setdefault(entry_digest(item.kind, item.name), []).append(item)
    entries: list[tuple[bytes, list[IndexItem]]] = []
    for digest in sorted(groups):
        items = sorted(groups[digest], key=lambda it: it.key)
        entries.append((digest, items))
    family_entries = sum(1 for _d, items in entries
                         if items[0].kind == "family")
    # 三类各按首条的种类分别计数(不能拿总数减家族数,否则第三类会
    # 被算进主域名——R1a #1052 对账恒等式会报不平)
    domain_entries = sum(1 for _d, items in entries
                         if items[0].kind == "domain")
    ip_host_entries = sum(1 for _d, items in entries
                          if items[0].kind == "ip_host")
    stats = IndexStats(
        rows=len(rows_list),
        entries=len(entries),
        items=sum(len(items) for _d, items in entries),
        family_entries=family_entries,
        family_items=sum(1 for _d, items in entries
                         for it in items if it.kind == "family"),
        family_rows=sum(1 for r in rows_list if r.family_reason == "ok"),
        domain_entries=domain_entries,
        domain_items=sum(1 for _d, items in entries
                         for it in items if it.kind == "domain"),
        domain_rows=sum(1 for r in rows_list if r.domain_reason == "ok"),
        ip_host_entries=ip_host_entries,
        ip_host_items=sum(1 for _d, items in entries
                          for it in items if it.kind == "ip_host"),
        ip_host_rows=sum(1 for r in rows_list if r.ip_host is not None),
        ip_host_scoped=sum(1 for r in rows_list
                           if r.ip_host_reason == "scoped"),
        no_name=sum(1 for r in rows_list if r.family_reason == "no_name"),
        excluded=sum(1 for r in rows_list if r.family_reason == "excluded"),
        bad_name=sum(1 for r in rows_list if r.family_reason == "bad_name"),
        bad_key=sum(1 for r in rows_list if r.family_reason == "bad_key"),
        hash_rows=sum(1 for r in rows_list if r.domain_reason == "hash"),
        ip_host=sum(1 for r in rows_list if r.domain_reason == "ip_host"),
        numeric_host=sum(1 for r in rows_list
                         if r.domain_reason == "numeric_host"),
        no_domain=sum(1 for r in rows_list if r.domain_reason == "no_domain"),
    )
    problems = reconcile(stats)
    if problems:
        raise RuntimeError("reverse index reconcile failed: "
                           + "; ".join(problems))
    return entries, stats


def reconcile(stats: IndexStats) -> list[str]:
    """对账恒等式(设计稿 G3,每源两条 + 条数恒等;R1a #1052 扩到
    三类入口 + IP 主机行恒等式)。空列表 = 通过。"""
    problems = []
    if stats.rows != (stats.family_rows + stats.no_name + stats.excluded
                      + stats.bad_name + stats.bad_key):
        problems.append(
            f"rows={stats.rows} != family_rows={stats.family_rows} + "
            f"no_name={stats.no_name} + excluded={stats.excluded} + "
            f"bad_name={stats.bad_name} + bad_key={stats.bad_key}")
    if stats.rows != (stats.domain_rows + stats.hash_rows + stats.bad_key
                      + stats.ip_host + stats.numeric_host
                      + stats.no_domain):
        problems.append(
            f"rows={stats.rows} != domain_rows={stats.domain_rows} + "
            f"hash_rows={stats.hash_rows} + bad_key={stats.bad_key} + "
            f"ip_host={stats.ip_host} + numeric_host={stats.numeric_host} + "
            f"no_domain={stats.no_domain}")
    if stats.items != (stats.family_items + stats.domain_items
                       + stats.ip_host_items):
        problems.append(
            f"items={stats.items} != family_items={stats.family_items} + "
            f"domain_items={stats.domain_items} + "
            f"ip_host_items={stats.ip_host_items}")
    if stats.entries != (stats.family_entries + stats.domain_entries
                         + stats.ip_host_entries):
        problems.append(
            f"entries={stats.entries} != family_entries="
            f"{stats.family_entries} + domain_entries="
            f"{stats.domain_entries} + ip_host_entries="
            f"{stats.ip_host_entries}")
    # R1a(#1052,设计稿 §2.1、§7.3):classify_rows 产出的合法行里,
    # 任何 domain_reason == "ip_host" 的行要么产出一条 ip_host 归类,
    # 要么是显式跳过不入索引的带链路作用域 IPv6(ip_host_scoped);
    # ip_host_of 漏收普通 IP 或把非网址键算进来,此式立刻报不平。
    if stats.ip_host != stats.ip_host_rows + stats.ip_host_scoped:
        problems.append(
            f"ip_host={stats.ip_host} != ip_host_rows={stats.ip_host_rows} + "
            f"ip_host_scoped={stats.ip_host_scoped}")
    return problems


def entry_digest(kind: str, name: str) -> bytes:
    """入口摘要 = sha256(标签 + NUL + 入口名 UTF-8),32 字节。家族标签
    F、主域名标签 D、IP 主机标签 I(R1a #1052):家族 a、主域名 a 和
    IP 主机 a 是三个入口,摘要不会一样。"""
    try:
        tag = _KIND_TAG[kind]
    except KeyError:
        raise ValueError(f"unknown entry kind: {kind!r}") from None
    return hashlib.sha256(tag + b"\x00" + name.encode("utf-8")).digest()


def encode_db_key(digest: bytes, seq: int) -> bytes:
    """digest + NUL + 序号 4 字节大端,定长 37 字节。序号定长才能
    「定位到入口末尾、退一格、读末尾 4 字节就是最后一条的序号」
    (#1032 取总数靠它)。seq 越界由 struct 抛 error。"""
    return digest + KEY_SEP + struct.pack(">I", seq)


def encode_value(item: IndexItem) -> bytes:
    """定型二进制值,没有版本字节、没有 JSON(实测 JSON 值盘上大 18%)。

    型(1) + 类别(1:F 家族 / D 主域名 / I IP 主机) + 入口名长(2 大端) + 入口名
    (UTF-8) + 键长(2 大端) + 规范键(UTF-8) + 末见(UTF-8,剩下的
    全部,可以空)。值里带入口名是规则十的第二条措施(#1032 读的时候
    核对);类别字节让 decode_value(encode_value(item)) == item 对
    家族、主域名、IP 主机三类条目都成立(P1-1 修批,#1031 评审;没有
    类别字节的老格式只在 K1 评审前的提交里存在过、从未部署,读侧不做
    兼容)。"""
    name_b = item.name.encode("utf-8")
    key_b = item.key.encode("utf-8")
    return (_TYPE_CODE[item.key_type] + _KIND_TAG[item.kind]
            + struct.pack(">H", len(name_b)) + name_b
            + struct.pack(">H", len(key_b)) + key_b
            + item.last_seen.encode("utf-8"))


def decode_value(value: bytes) -> IndexItem:
    """encode_value 的逆;长度不够、型 / 类别字节不认识、UTF-8 解不开
    → ValueError(不返回半截结果)。decode_value(encode_value(item))
    == item 对家族、主域名、IP 主机三类条目都成立(类别在值里,P1-1
    修批)。"""
    if len(value) < 6:
        raise ValueError(f"value too short: {len(value)} bytes")
    type_code = value[0:1]
    ktype = None
    for candidate, code in _TYPE_CODE.items():
        if code == type_code:
            ktype = candidate
            break
    if ktype is None:
        raise ValueError(f"unknown type code: {type_code!r}")
    kind_code = value[1:2]
    kind = None
    for candidate, code in _KIND_TAG.items():
        if code == kind_code:
            kind = candidate
            break
    if kind is None:
        raise ValueError(f"unknown kind code: {kind_code!r}")
    name_len = struct.unpack(">H", value[2:4])[0]
    pos = 4
    if len(value) < pos + name_len + 2:
        raise ValueError("truncated value (name field)")
    try:
        name = value[pos:pos + name_len].decode("utf-8")
    except UnicodeDecodeError as exc:
        raise ValueError(f"entry name is not UTF-8: {exc}") from None
    pos += name_len
    key_len = struct.unpack(">H", value[pos:pos + 2])[0]
    pos += 2
    if len(value) < pos + key_len:
        raise ValueError("truncated value (key field)")
    try:
        key = value[pos:pos + key_len].decode("utf-8")
    except UnicodeDecodeError as exc:
        raise ValueError(f"canonical key is not UTF-8: {exc}") from None
    pos += key_len
    try:
        last_seen = value[pos:].decode("utf-8")
    except UnicodeDecodeError as exc:
        raise ValueError(f"last_seen is not UTF-8: {exc}") from None
    return IndexItem(kind=kind, name=name, key_type=ktype, key=key,
                     last_seen=last_seen)
