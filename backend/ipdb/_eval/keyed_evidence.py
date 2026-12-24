"""域名 / 网址 / 文件哈希的证据读数(#1012,E0 --keyed-overlap / E1 --keyed-scorecard)。

读数口径(设计稿 v1.1 §3 定死的三条规矩,2026-12-12 任务书原样照做):
- 键集类读数(条目数/重合/独占/良性清单命中)只读每源证据索引
  (`<数据文件名>.strkeys.lmdb.<纪元>`,#678 B2),不跑融合、不调
  Registry.lookup_key —— 不用装载全池、对数据目录纯只读、评估读数
  不与生产打分(_merge/_logodds/_hash_conclusion)绑在一起;
- 只在原始文件里才有的东西(行数对账)读原始文件,每轮先对账;
- 对账不平仍照常输出该源记分卡读数(rows 与重合矩阵都进,评审
  P1-5/P2-5 改准实况),只在 sources 与人读尾注显式标注差额并标
  incomplete——不进任何「跨源省略之外」的隐藏。

三条脚注(设计稿 §6 第一组,§3.7):没有真值;榜单版本;同运营方
归并规则。缺任何一条输出都是不完整读数(T22 钉)。

只报数、不设线:没有任何读数会改变退出码;写文件一律不做,要存
就让 shell 重定向(字节原样落盘,同 asof 同数据重跑逐字节相同,T17)。
"""
import importlib.metadata
import ipaddress
import json
import math
import re
import time
from datetime import datetime, timezone
from pathlib import Path

from .. import _keys, _revindex
from .. import _logodds as _lo
from .._paths import data_dir as _data_dir
from .._sources import _lmdb
from .accusation import is_accusation
from .exclusive import (CONTROL_MIN_HITS, DEFAULT_SEED, METHOD_FULL,
                        METHOD_SAMPLED, SAMPLE_N, ControlAbort,
                        margin_for, pick_sample)

KIND_ORDER = ("domain", "url", "md5", "sha1", "sha256", "sha512")

# 同运营方归并(#1012 任务书 §3.3,设计稿 §2.2 D 项):threatfox 与
# urlhaus 都是 abuse.ch 运营(threatfox 的 reference 列有 106 行直接
# 指向 urlhaus)。
# netapi / netapi_domains 同归一对:工单 #1069 立项裁决(所有者
# 2026-12-11 确认)「netapi_domains 是 netapi 的 IP 面同一发布者的扩展,
# 评估口径记为同一发布者,不与 IP 面重复计分」。两组裁决状态不同,
# 见 SAME_OPERATOR_META(P1-2:输出不得把待裁口径当成正式口径)。
# 绝不许加进 config.LINEAGE_CLUSTERS——那张表是「派生源家族」表,IP 一侧
# 五处读数吃它,加了会改掉 IP 读数(test_eval_config.py 钉不住这一点,
# 靠 git diff origin/master -- config.py exclusive.py 为空自证)。
# #1059 起常量换函数 same_operator_groups():组清单改读源类 publisher
# 声明灌好的 _logodds.SOURCE_PUBLISHERS(单一出处,不再两处手抄);
# 五个读取点(:564/:571/:675/:722/:890 一带)全部改调函数。
def same_operator_groups() -> tuple[tuple[str, ...], ...]:
    """同运营方组(#1059 起读源类 publisher 声明灌好的表,单一出处):
    每组 = 同一发布者下的已登记源名(排序),只收两个成员以上的组,
    组间按元组排序。内容与之前的常量相同——netapi 那一对靠
    netapi_domains.py 声明 publisher = "netapi" 保住(#1069)。"""
    return tuple(sorted(
        tuple(m) for m in _lo.publisher_groups(_lo.SOURCE_PUBLISHERS).values()
        if len(m) > 1))

# 每一组的裁决状态(P1-2;键 = SAME_OPERATOR_GROUPS 的组元组,一字不差):
# threatfox+urlhaus:#1059 裁键侧(源类声明 abuse.ch),#1030 Q3
# (2026-12-18)裁 IP 一侧与印证增益——读生产 corroborated 旗、按
# publisher 归并(E1 四条小尾巴 #1402 第 1 条);netapi+netapi_domains
# 是 #1069 立项时所有者已裁的。
SAME_OPERATOR_META = {
    ("malwarebazaar", "threatfox", "urlhaus"):
        "域名 / 网址 / 文件哈希这一侧已裁(#1059,源类声明 abuse.ch,打分算一个证人);"
        "IP 一侧和印证增益已裁(#1030 Q3,2026-12-18):读生产 "
        "corroborated 旗,按 publisher 归并。#1461 加 malwarebazaar"
        "(同 publisher abuse.ch,样本哈希库):键侧算一个证人对新成员"
        "是否照旧,待所有者裁(#1461 PR 四值节);裁前缺省并入组算一家",
    ("netapi", "netapi_domains"):
        "已裁(#1069 立项裁决,同属 NetAPI)",
    ("offensive_agency", "sgitf_ai_agents"):
        "已裁(所有者 2026-12-20 裁,#1457 ②):同 ONYPHE 数据,评估算一个证人"
        "(机制性备注,review-1664 P2-C:当前数值零变化——sgitf 系数 0、"
        "offensive_agency 无键面不进键池)",
    ("phishunt", "tweetfeed"):
        "待所有者裁,缺省按同一家算(2026-12-19 #1449 评审):"
        "两源同为 GitHub 账号 0xDanielLopez 发布,裁前合并计证人",
    ("codelake", "codelake_hashes"):
        "待所有者裁(2026-12-22 #1806):同站第二面(域名面 + 哈希面),"
        "但两面键型不相交(域名 vs 哈希),记分卡只在同组 ≥2 成员对同"
        "一键型都有指控时才归并,这组实际不会触发归并;裁决状态待"
        "所有者裁",
    ("sapics_origin_asn", "sapics_user_country"):
        "已裁(所有者 2026-12-23 签核 Q9,rulings-add-sources-20261223):"
        "两源 publisher = \"sapics\" 显式成组(#1059 口径);ASN 面与"
        "国家面键型不相交,归并不实际触发;两源与 iptoasn 各记一笔"
        "疑似回声、不声明转载(Q7)",
}
# 走后缀比法的良性清单(P1-7 裁决:hits_via_parent 只记这几份;
# university / public_dns_hostname 与四份哈希清单不走后缀比法,不放)。
_SUFFIX_MATCH_LISTS = ("bank", "security_vendor_blog", "tranco")

# 加源门怎么用这个数,一句话固定文案(§3.12;技能文档 discover-intel-sources
# 的更新归主会话,本票让命令输出自己把这件事说清)。
GATE_NOTE = (
    "条目重合只报数、不按重合淘汰。带证据索引的源池子很小,任何候选的独占率都会接近 "
    "100%;加源门里「独占 ≥50% 才算有价值」那条线是照 IP 池定的,对这些条目没有"
    "依据。带域名 / 网址 / 文件哈希的候选照旧记 FLAG,由人判。")

_NO_TRUTH_NOTE = (
    "没有真值,这些读数不说明对不对;域名 / 网址 / 文件哈希的证据用的可靠度是给 IP 证据定的,"
    "照搬、未校准(设计稿 §4.4)。")

# 良性清单九份(设计稿第 8 节点名;短名 → 包内清单名,一字不差;
# 版本运行时读 wl.version,不写死)。动态域名/短链清单不算良性,不出数。
BENIGN_LIST_PACKAGE_NAMES = {
    "tranco": "Top 1,000,000 most-used sites from Tranco",
    "bank": "List of known bank domains",
    "university": "University domains",
    "security_vendor_blog":
        "List of known security providers/vendors blog domain",
    "public_dns_hostname":
        "List of known public DNS resolvers expressed as hostname",
    "benign_files": "List of known hashes for benign files",
    "often_false_positive":
        "Hashes that are often included in IOC lists but are false positives.",
    "florian_roth":
        "List of known hashes with common false-positives (based on "
        "Florian Roth input list)",
    "eicar": "List of hashes for EICAR test virus",
}
_DOMAIN_LIST_SHORTS = ("tranco", "bank", "university", "security_vendor_blog",
                       "public_dns_hostname")
_HASH_LIST_SHORTS = ("benign_files", "often_false_positive", "florian_roth",
                     "eicar")

CONTROL_PATH = Path(__file__).with_name("keyed_control.json")


class NoKeyStore(RuntimeError):
    """数据目录里没有任何能读的证据索引 —— 记分卡不出空表冒充读数。"""


def kind_of(canonical: str) -> str:
    """规范键 → 类型:含 :// 是网址;md5:/sha1:/sha256:/sha512: 前缀是
    对应算法;其余按域名。所有读数按类型分开,不跨型合并。"""
    if "://" in canonical:
        return "url"
    for algo in ("md5", "sha1", "sha256", "sha512"):
        if canonical.startswith(algo + ":"):
            return algo
    return "domain"


# ── 证据索引读取(§3.1)──────────────────────────────────────────


def parse_first_seen_ts(value):
    """宽容解析 first_seen(threatfox '2026-10-12 22:28:19' 空格式;
    tweetfeed/urlhaus '2026-12-07T13:53:37' ISO)。去空白、第一个空格换 T、
    尾 Z 换 +00:00 → fromisoformat;无时区当 UTC。失败返回 None(计
    unparsed,不抛)。"""
    if not isinstance(value, str):
        return None
    t = value.strip()
    if not t:
        return None
    t = t.replace(" ", "T", 1)
    if t.endswith("Z"):
        t = t[:-1] + "+00:00"
    try:
        dt = datetime.fromisoformat(t)
    except ValueError:
        return None
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=timezone.utc)
    return dt.timestamp()


def scan_keyset(base: Path, epoch: int):
    """顺读一个纪元主库,按规范键聚合。返回 (agg, index_rows, bad_rows);
    库打不开 / 纪元一直换 → None(unreadable)。

    agg[canonical] = {accused: bool, ts: float|None(最早首见), rows: int}。
    流式处理,不留证据行;库键 37 字节 = 32B 摘要 + NUL + 4B 序号
    (_strkeys.py 头注释),建了反查子库的纪元主库多一条 b"revindex"
    登记记录 —— 先滤非行记录再数行,绝不用 env.stat()["entries"] 当行数。
    env 走 _lmdb.open_env_read(仓里唯一只读打开入口;按路径复用,不许
    close,不许自己 lmdb.open,坑 8)。行值解码走 _strkeys.decode_row
    (K1 唯一出处;惰性导入防环)。"""
    from .. import _strkeys
    for _attempt in range(3):
        cur_ptr = _lmdb.read_ptr(base)
        if cur_ptr is None:
            return None
        if cur_ptr != epoch:
            epoch = cur_ptr      # 换纪元就地追,不 continue(评审 P1-4:
                                 # 白耗一次重试;开库也必须在 try 内——
                                 # 新纪元目录打不开 = unreadable,不抛)
        try:
            env = _lmdb.open_env_read(_lmdb.env_dir(base, epoch))
        except Exception:
            return None
        try:
            agg: dict = {}
            index_rows = bad = 0
            with env.begin() as txn:
                tpl_db = _strkeys._templates_db(env, txn)  # 每事务一次(#1883 P2-3)
                for k, v in txn.cursor():
                    if len(k) != 37 or k[32:33] != b"\x00":
                        continue     # revindex 登记记录等非行记录
                    try:
                        canonical, ev = _strkeys.decode_row(env, txn, k, v, tpl_db)
                    except Exception:
                        bad += 1
                        continue
                    if not isinstance(canonical, str):
                        bad += 1
                        continue
                    index_rows += 1
                    if not isinstance(ev, dict):
                        ev = {}
                    a = agg.get(canonical)
                    if a is None:
                        a = agg[canonical] = {"accused": False, "ts": None,
                                              "rows": 0}
                    a["rows"] += 1
                    if is_accusation(ev):
                        a["accused"] = True
                    ts = parse_first_seen_ts(ev.get("first_seen"))
                    if ts is not None and (a["ts"] is None or ts < a["ts"]):
                        a["ts"] = ts
        except Exception:
            return None
        if _lmdb.read_ptr(base) == epoch:
            return agg, index_rows, bad
    return None


def recount_raw_rows(src):
    """原始文件重算:(行数, 规范键集合);源有 _data_files 且不止一个
    文件 → None(不重算,备注写明)。调用前先判 source._path.exists()。"""
    files = getattr(src, "_data_files", None)
    if callable(files):
        files = files()
    if files is not None and len(files) > 1:
        return None
    n = 0
    keys: set = set()
    for canonical, _ev in src.harvest_keys():
        n += 1
        keys.add(canonical)
    return n, keys


def _ip_keys_of(src) -> int | None:
    """IP 库不同 IP 的条目数(同一 IP 多行合一;E1 #1402 第 4 条,E3
    「IP 占比」分母按条目数,Q19):读 IP 库 <数据文件名>.lmdb 的 .count
    文件(v4 族,`_lmdb.count_path` 与证据索引 .count 同一套帮手,不
    自己拼)加上 `.v6.lmdb` 的 .count(v6 属性缺省按 0 计)。
    源类声明 `ip_rows = False`(#1071,netapi_domains)记 0——那是
    声明,不是读数;没有 `_lmdb_base`、或 v4/v6 count 文件缺/读不得
    记 None——没量,不冒充 0(评审 P1-1:与 key_index_rows 同一套
    规矩,「读不到记 0」会把没建的库冒充成空库)。"""
    if getattr(src, "ip_rows", True) is False:
        return 0
    base = getattr(src, "_lmdb_base", None)
    if base is None:
        return None
    total = 0
    try:
        total += int(_lmdb.count_path(base).read_text().strip())
    except (OSError, ValueError):
        return None
    base6 = getattr(src, "_lmdb6_base", None)
    cp6 = _lmdb.count_path(base6) if base6 is not None else None
    if cp6 is not None and cp6.exists():
        try:
            total += int(cp6.read_text().strip())
        except (OSError, ValueError):
            return None
    return total


def collect_pool(sources, *, recount_raw=True) -> list[dict]:
    """逐个带证据索引的源读证据索引 + 对账,返回 state 列表(按源名排序)。

    reconcile 五状态(§3.1 表,别造新词):complete / incomplete /
    raw_missing / no_index / unreadable。no_index / unreadable 的读数
    全 null(不输出 0 冒充读数)。recount_raw=False 跳过原始文件重算
    (E0 探针用:重合读数只吃证据索引,111 MB 原始 CSV 白扫一遍
    是浪费,评审 P1-3;E1 记分卡缺省 True 照旧三方对账)。"""
    states: list[dict] = []
    for src in sorted(sources, key=lambda s: getattr(s, "name", str(s))):
        name = getattr(src, "name", str(src))
        base = src.keys_base
        epoch = _lmdb.read_ptr(base)
        if epoch is None:
            states.append({
                "source": name, "epoch": None, "kinds": {},
                "index_rows": None, "count_file": None,
                "key_index_rows": None, "ip_keys": _ip_keys_of(src),
                "recount_rows": None,
                "only_in_raw": None, "only_in_index": None,
                "only_in_raw_sample": [],
                "reconcile": "no_index",
                "reconcile_note": "no strkeys ptr — no evidence index"})
            continue
        scan = scan_keyset(base, epoch)
        if scan is None:
            states.append({
                "source": name, "epoch": None, "kinds": {},
                "index_rows": None, "count_file": None,
                "key_index_rows": None, "ip_keys": _ip_keys_of(src),
                "recount_rows": None,
                "only_in_raw": None, "only_in_index": None,
                "only_in_raw_sample": [],
                "reconcile": "unreadable",
                "reconcile_note": "epoch churn or env open failed"})
            continue
        agg, index_rows, bad = scan
        cp = _lmdb.count_path(base)
        try:
            count_file = int(cp.read_text().strip())
        except (OSError, ValueError):
            count_file = None
        raw_exists = bool(getattr(src, "_path", None)) and src._path.exists()
        recount = recount_raw_rows(src) if (recount_raw and raw_exists) \
            else None
        recount_rows = recount[0] if recount is not None else None
        note_parts: list[str] = []
        if bad:
            note_parts.append(f"index unparsable rows {bad}")
        if recount is not None:
            rr, raw_keys = recount
            index_keys = set(agg)
            only_raw = sorted(raw_keys - index_keys)
            only_idx = sorted(index_keys - raw_keys)
        else:
            rr, only_raw, only_idx = None, [], []
        if recount is None and raw_exists and recount_raw:
            note_parts.append("multi-file raw recount skipped")
        if not raw_exists:
            note_parts.append("raw file missing")
        if rr is not None:
            status = "complete" if (index_rows == count_file == rr) \
                else "incomplete"
        elif not raw_exists:
            status = "raw_missing" if index_rows == count_file \
                else "incomplete"
        else:
            status = "complete" if index_rows == count_file else "incomplete"
        if rr is not None and status == "incomplete":
            note_parts.append(
                f"index {index_rows} rows, count file {count_file}, "
                f"raw recount {rr} (raw {rr - index_rows:+d}); "
                f"keys only in raw {len(only_raw)}, "
                f"only in index {len(only_idx)}")
        elif status == "incomplete":
            why = ("skipped by request" if raw_exists and not recount_raw
                   else "unavailable" if raw_exists else "missing")
            note_parts.append(
                f"index {index_rows} rows, count file {count_file} "
                f"(raw recount {why})")
        states.append({
            "source": name, "epoch": epoch, "kinds": _kinds_of(agg),
            "index_rows": index_rows, "count_file": count_file,
            # key_index_rows = count_file 的别名(E1 #1402 第 4 条,
            # 证据索引 .count,名字自明);ip_keys = IP 库 .count(v4+v6)。
            "key_index_rows": count_file, "ip_keys": _ip_keys_of(src),
            "recount_rows": recount_rows,
            "only_in_raw": len(only_raw) if recount is not None else None,
            "only_in_index": len(only_idx) if recount is not None else None,
            "only_in_raw_sample": only_raw[:5],
            "reconcile": status, "reconcile_note": "; ".join(note_parts),
        })
    return states


def _kinds_of(agg: dict) -> dict:
    """规范键聚合 → {类型: {键: 聚合}}。"""
    kinds: dict = {}
    for canonical, a in agg.items():
        kinds.setdefault(kind_of(canonical), {})[canonical] = a
    return kinds


def pool_sources(registry) -> list:
    """池 = 注册表里 has_keys 为真的源(调用点已在 force_eval_excluded
    之后,禁用/评估禁用源不在此列);照 Registry.lookup_key 的循环口径。
    CLI 传入的是 ipdb._registry 模块(enabled_sources 吃禁用态);测试
    桩只给 enabled_sources 或 sources 列表,两形状都收。"""
    if hasattr(registry, "enabled_sources"):
        srcs = registry.enabled_sources()
    else:
        srcs = getattr(registry, "sources", ())
    return [s for s in srcs if getattr(s, "has_keys", False)]


def any_readable_index(states) -> bool:
    return any(s["reconcile"] in ("complete", "incomplete", "raw_missing")
               for s in states)


# ── 良性清单(§3.5)───────────────────────────────────────────────


def default_benign_loader():
    """缺省加载器:WarningLists(),返回 {清单名: WarningList}。"""
    from pymispwarninglists import WarningLists
    return WarningLists().warninglists


def benign_package_version() -> str | None:
    """pymispwarninglists 包版本号(E1 #1402 第 3 条):运行时经
    importlib.metadata 读,不写死;包装不上返回 None(宁少算,不冒充)。"""
    try:
        return importlib.metadata.version("pymispwarninglists")
    except importlib.metadata.PackageNotFoundError:
        return None


def load_benign_lists(loader=None, *, versions_only=False) -> dict:
    """加载九份良性清单并预处理:去前导点、转小写收 frozenset。
    千万不调 slow_search=True 线性扫全表(实测 1M 条 Tranco 查 10 个
    未命中要 1.108 s;预处理后标签切片查后缀 33,906 个域名 0.042 s)。
    取不到的清单值 None、短名进 missing;整个包挂了 error 写原因。
    versions_only=True 只读九个整数版本号,不构造任何 frozenset
    (E0 探针只要版本脚注,构造 100 万条 Tranco 的集合读完就丢是
    浪费,评审 P1-3;test_t24 因此从 9.46 s 降到 2 s 内)。"""
    try:
        raw = default_benign_loader() if loader is None else loader()
    except Exception as e:
        return {"entries": {}, "versions": {},
                "missing": sorted(BENIGN_LIST_PACKAGE_NAMES),
                "error": f"良性清单没量:warninglists 加载失败({e})"}
    entries: dict = {}
    versions: dict = {}
    missing: list = []
    for short, pkg in BENIGN_LIST_PACKAGE_NAMES.items():
        wl = raw.get(pkg) if hasattr(raw, "get") else None
        if wl is None:
            missing.append(short)
            entries[short] = None
            versions[short] = None
            continue
        if versions_only:
            entries[short] = None      # 不构造集合,只要版本号
        else:
            entries[short] = frozenset(
                str(x).strip().lstrip(".").lower()
                for x in wl.list if str(x).strip())
        versions[short] = getattr(wl, "version", None)
    # E1 #1402 第 3 条:良性清单包本身的版本也进 versions,随之落到
    # caveats.list_versions(脚注②按字母序一并印出)。
    versions["pymispwarninglists"] = benign_package_version()
    return {"entries": entries, "versions": versions,
            "missing": sorted(missing), "error": None}


def _suffix_hit(host: str, entries: frozenset):
    """后缀比(= api.py:96 去前导点子域规则的等价快版):按点切标签,
    从全串到只剩两个标签,取命中最长的候选。返回 (cand|None)。"""
    labels = host.split(".")
    for i in range(0, len(labels) - 1):     # 至少留两个标签,不拿单个 TLD 比
        cand = ".".join(labels[i:])
        if cand in entries:
            return cand
    return None


def _host_lists_verdict(host: str, entries: dict):
    """一台主机对域名类良性清单的判定(P2-2 主机名记忆化的单元):
    返回 ("no_reg", ∅, ∅) 或 ("ok", direct, via_parent)。主域名
    registrable_of 与三次后缀查表每台主机只算一次(20 万条 URL 实际
    只有约 2,190 台主机,_revindex.py:204 先例)。"""
    reg, _ = _revindex.registrable_of(host)
    if reg is None:
        return "no_reg", frozenset(), frozenset()
    direct: set = set()
    via_parent: set = set()
    for short in _SUFFIX_MATCH_LISTS:
        if entries[short] is None:
            continue      # 包里找不到的清单,没量,不比、不冒充 0
        cand = _suffix_hit(host, entries[short])
        if cand is not None:
            if len(cand) < len(reg):
                via_parent.add(short)   # 主域名挂在公共后缀的父级下
            else:
                direct.add(short)
    if entries["university"] is not None and reg in entries["university"]:
        direct.add("university")
    if (entries["public_dns_hostname"] is not None
            and host in entries["public_dns_hostname"]):
        direct.add("public_dns_hostname")
    return "ok", frozenset(direct), frozenset(via_parent)


def benign_for_keys(kind: str, keys, lists) -> dict | None:
    """一个「源 × 类型」的良性清单读数。lists = load_benign_lists 结果
    (error 时整块 null,不冒充 0)。文件哈希条目永远是精确相等,via_parent
    恒 0。hits_via_parent(P1-7 主会话裁决 2026-12-12):只记走后缀
    比法的清单(_SUFFIX_MATCH_LISTS,键按字母序),逐份写「多少个查询
    对象是经父级后缀命中这份清单的」,缺清单记 None——跨清单
    any_via_parent 的原定义不动(命中至少一份清单且没有任何一份
    直接命中):urlhaus/url 上 tranco 经父级十几万而 any_via_parent
    只有 98,是因为 security_vendor_blog v5 直接收录 github.com 与
    raw.githubusercontent.com,not direct 条件把两清单同时命中的
    全部压出跨清单口径。"""
    if lists is None or lists["error"]:
        return None
    entries = lists["entries"]
    shorts = _DOMAIN_LIST_SHORTS if kind in ("domain", "url") \
        else _HASH_LIST_SHORTS
    per_list = {short: (0 if entries[short] is not None else None)
                for short in shorts}   # 取不到的清单记 null,不冒充 0
    via_counts = {short: (0 if entries[short] is not None else None)
                  for short in sorted(_SUFFIX_MATCH_LISTS)}
    any_hits = 0
    any_via_parent = 0
    registrable_unknown = host_is_ip = host_no_domain = 0
    host_verdicts: dict = {}
    for key in keys:
        if kind == "domain":
            host = key
        elif kind == "url":
            host, early = _revindex.host_of("url", key)
            if early == "ip_host":
                host_is_ip += 1
                continue
            if host is None:
                host_no_domain += 1
                continue
        else:
            bare = key.split(":", 1)[1].lower()
            direct = {s for s in shorts
                      if entries[s] is not None and bare in entries[s]}
            if direct:
                any_hits += 1
            for s in direct:
                per_list[s] += 1
            continue
        verdict = host_verdicts.get(host)
        if verdict is None:
            verdict = host_verdicts[host] = _host_lists_verdict(host, entries)
        state, direct, via_parent = verdict
        if state == "no_reg":
            if kind == "domain":
                registrable_unknown += 1
            else:
                host_no_domain += 1
            continue
        if direct or via_parent:
            any_hits += 1
        if via_parent and not direct:
            any_via_parent += 1
        for s in via_parent:
            if via_counts[s] is not None:
                via_counts[s] += 1
        for s in direct | via_parent:
            per_list[s] += 1
    checked = len(keys) - registrable_unknown - host_is_ip - host_no_domain
    block: dict = {"checked": checked}
    if kind == "domain":
        block["registrable_unknown"] = registrable_unknown
    if kind == "url":
        block["host_is_ip"] = host_is_ip
        block["host_no_domain"] = host_no_domain
    block["hits"] = {short: per_list[short] for short in shorts}
    block["hits_via_parent"] = dict(via_counts)
    block["any"] = any_hits
    block["any_via_parent"] = any_via_parent
    return block


# ── 时效(§3.6)──────────────────────────────────────────────────


def _pctiles(values, n):
    """分位数取法照 probes/tf_flags.py:升序后取下标 n//10、n//2、9n//10。"""
    if n == 0:
        return {"p10": None, "median": None, "p90": None}
    s = sorted(values)
    return {"p10": s[n // 10], "median": s[n // 2], "p90": s[9 * n // 10]}


def first_seen_days(agg: dict, now: float) -> dict:
    """每键取最早首见,age_days = (now - ts) / 86400(过去为正;将来为负
    照留)。n = 算进来的条目数;unparsed = 首见解析不了的条目数(不抛)。"""
    ages = []
    unparsed = 0
    for a in agg.values():
        if a["ts"] is None:
            unparsed += 1
        else:
            ages.append((now - a["ts"]) / 86400.0)
    out = {"n": len(ages), "unparsed": unparsed}
    out.update(_pctiles(ages, len(ages)))
    return out


def first_listed(states, kinds_accused, now: float) -> list:
    """谁先列出(§3.6 第二件):每类型每对有共有指控键的源,比各自名下
    最早首见;delta = (A 首 - B 首)/86400 天,负数 = A 更早。"""
    by_src = {s["source"]: s for s in states}   # P2-7:字典查找,不在
    out = []                                    # 内层循环线性扫 states
    for kind in KIND_ORDER:
        acc = {s["source"]: kinds_accused[s["source"]].get(kind, set())
               for s in states}
        names = sorted(n for n, keys in acc.items() if keys)
        for i, a in enumerate(names):
            for b in names[i + 1:]:
                shared = sorted(acc[a] & acc[b])
                a_earlier = b_earlier = unparsed = 0
                deltas = []
                for k in shared:
                    ta = _ts_of(by_src, a, kind, k)
                    tb = _ts_of(by_src, b, kind, k)
                    if ta is None or tb is None:
                        unparsed += 1
                        continue
                    d = (ta - tb) / 86400.0
                    deltas.append(d)
                    if d <= 0:
                        a_earlier += 1
                    else:
                        b_earlier += 1
                p = _pctiles(deltas, len(deltas))
                out.append({
                    "kind": kind, "a": a, "b": b, "shared": len(shared),
                    "a_earlier_or_same": a_earlier, "b_earlier": b_earlier,
                    "unparsed": unparsed,
                    "delta_p10": p["p10"], "delta_median": p["median"],
                    "delta_p90": p["p90"]})
    return out


def _ts_of(by_src, source_name: str, kind: str, key: str):
    s = by_src.get(source_name)
    if s is None:
        return None
    a = s["kinds"].get(kind, {}).get(key)
    return a["ts"] if a else None


# ── 重合 / 独占(§3.3、§3.4)──────────────────────────────────────


def _operators_for_kind(names, kinds_accused, kind: str) -> list:
    """本类型的运营方出表名单(P1-2 主会话裁决 2026-12-12):同一组
    只有 ≥2 个成员在当前池且在该类型下有指控数据时,才用 a+b 合并名
    出表;只有单个成员有数据时(例如 netapi 是纯 IP 源、没有证据索引,
    将来 netapi_domains 单独在池),按该源自己的名字出表,不冠合并名、
    行内也不写同运营方备注。脚注③仍列全表规则与各自裁决状态。"""
    ops: list = []
    for group in same_operator_groups():
        members = [m for m in group if m in names]
        active = [m for m in members if kinds_accused.get(m, {}).get(kind)]
        if len(active) >= 2:
            ops.append(("+".join(sorted(group)), list(group)))
        else:
            ops.extend((m, [m]) for m in members)
    seen = {m for g in same_operator_groups() for m in g}
    ops.extend((n, [n]) for n in names if n not in seen)
    return ops


def _pair_stats(shared: int, n_a: int, n_b: int) -> dict:
    return {
        "shared": shared,
        "of_a": shared / n_a if n_a else None,
        "of_b": shared / n_b if n_b else None,
        "coefficient": shared / min(n_a, n_b) if min(n_a, n_b) else None,
    }


def _top_hosts(keys) -> list:
    """网址条目主机前三名([主机, 条目数],条目数降序、同数按主机名)。"""
    counts: dict = {}
    for k in keys:
        host, _early = _revindex.host_of("url", k)
        if host is None:
            continue
        counts[host] = counts.get(host, 0) + 1
    ranked = sorted(counts.items(), key=lambda kv: (-kv[1], kv[0]))
    return [[h, c] for h, c in ranked[:3]]


def build_scorecard(states, *, now, benign=None,
                    include_first_listed=True) -> dict:
    """E1 记分卡 dict(§3.8 的键序)。除 asof 外无任何随时间变的字段:
    所有列表显式排序,同数据同 asof 重跑逐字节相同(T17)。"""
    pool = sorted(s["source"] for s in states)
    names = [s["source"] for s in states]
    kinds_accused: dict = {n: {} for n in names}
    kinds_keys: dict = {n: {} for n in names}
    for s in states:
        for kind, agg in s["kinds"].items():
            kinds_accused[s["source"]][kind] = {
                k for k, a in agg.items() if a["accused"]}
            kinds_keys[s["source"]][kind] = set(agg)
    operators_by_kind = {kind: _operators_for_kind(names, kinds_accused, kind)
                         for kind in KIND_ORDER}

    rows = []
    for s in states:
        for kind in KIND_ORDER:
            keys = kinds_keys[s["source"]].get(kind)
            if not keys:
                continue      # 该类型一个键都没有就不出这一行
            accused = kinds_accused[s["source"]][kind]
            # 重合对只列「两边都有这个类型的键」的源(§3.3);相交为 0
            # 的也对也列(显式 0 ≠ 没算)。
            others = [(o, kinds_accused[o].get(kind, set()))
                      for o in names
                      if o != s["source"] and kinds_keys[o].get(kind)]
            overlap = []
            for o, oacc in sorted(others, key=lambda x: x[0]):   # P2-5:
                shared = len(accused & oacc)                     # 显式按源名排
                # 相交为 0 的对也列(显式 0 ≠ 没算);分母 = 双方指控条目数
                # (P2-1:与 overlap_by_operator 同口径,指控 0 时比率
                # 为 None,未来接入含非指控行的源两张表不分叉)。
                st = _pair_stats(shared, len(accused), len(oacc))
                overlap.append({
                    "other": o, "shared": st["shared"],
                    "of_this": st["of_a"], "of_other": st["of_b"],
                    "coefficient": st["coefficient"]})
            named_by_others = set().union(*[oacc for _o, oacc in others]) \
                if others else set()
            # 独占(§3.4):没有别的带域名 / 网址 / 哈希的源指控的键;分母 = 该源该类型的
            # 不同规范条目数,不是行数也不是指控数。
            exclusive_keys = len(keys - named_by_others)
            # 归并后(P1-2:归并名单按本类型算,单员在池不冠合并名):
            # 键没被「别的运营方」指控;池里只有本运营方一家 → 没有别的
            # 家,全量独占(1.0),不是 null(§3.4)。
            ops = operators_by_kind[kind]
            own_op = next(name for name, members in ops
                          if s["source"] in members)
            other_ops_acc: set = set()
            for opname, members in ops:
                if opname == own_op:
                    continue
                for m in members:
                    other_ops_acc |= kinds_accused.get(m, {}).get(kind, set())
            exclusive_merged = len(keys - other_ops_acc)
            row = {
                "source": s["source"], "kind": kind,
                "keys": len(keys), "rows": sum(a["rows"] for a in
                                               s["kinds"][kind].values()),
                "accused_keys": len(accused),
                "overlap": overlap,
                "exclusive_keys": exclusive_keys,
                "exclusive_rate": exclusive_keys / len(keys),
                "exclusive_keys_merged": exclusive_merged,
                "exclusive_rate_merged": exclusive_merged / len(keys),
                "first_seen_days": first_seen_days(s["kinds"][kind], now),
                "benign": benign_for_keys(kind, sorted(keys), benign),
            }
            if kind == "url":
                row["top_hosts"] = _top_hosts(sorted(keys))
            else:
                row["top_hosts"] = None
            # 行内备注(P1-2):只有本源被冠了合并名(同组 ≥2 员在本类型
            # 有指控数据)才写「同运营方:…」;单员出表不写。
            note = ""
            if own_op != s["source"]:
                group = next(g for g in same_operator_groups()
                             if s["source"] in g)
                note = (
                    "同运营方:" + ", ".join(m for m in sorted(group)
                                            if m != s["source"]))
            row["note"] = note
            rows.append(row)
    rows.sort(key=lambda r: (KIND_ORDER.index(r["kind"]), r["source"]))

    overlap_by_operator = []
    for kind in KIND_ORDER:
        op_acc = {}
        for opname, members in operators_by_kind[kind]:
            keys = set()
            for m in members:
                keys |= kinds_accused.get(m, {}).get(kind, set())
            if keys:
                op_acc[opname] = keys
        opnames = sorted(op_acc)
        for i, a in enumerate(opnames):
            for b in opnames[i + 1:]:
                shared = len(op_acc[a] & op_acc[b])
                st = _pair_stats(shared, len(op_acc[a]), len(op_acc[b]))
                overlap_by_operator.append({
                    "kind": kind, "a": a, "b": b,
                    "shared": st["shared"], "of_a": st["of_a"],
                    "of_b": st["of_b"], "coefficient": st["coefficient"]})

    sources_out = [{
        "source": s["source"], "reconcile": s["reconcile"],
        "reconcile_note": s["reconcile_note"],
        "index_rows": s["index_rows"], "count_file": s["count_file"],
        "key_index_rows": s["key_index_rows"], "ip_keys": s["ip_keys"],
        "recount_rows": s["recount_rows"], "only_in_raw": s["only_in_raw"],
        "only_in_index": s["only_in_index"],
        "only_in_raw_sample": s["only_in_raw_sample"],
    } for s in states]

    versions = dict(benign["versions"]) if benign else {}
    missing = list(benign["missing"]) if benign else []
    benign_note = "ok" if (benign and not benign["error"]) \
        else (benign["error"] if benign else "良性清单没量:未加载")
    caveats = {
        "no_truth": _NO_TRUTH_NOTE,
        "list_versions": versions,
        "same_operator": [
            {"group": list(g),
             "status": SAME_OPERATOR_META.get(g, "状态未标注")}
            for g in same_operator_groups()],
        "missing_lists": missing,
        "benign_lists": benign_note,
        "gate_note": GATE_NOTE,
    }
    return {
        "schema": "keyed-scorecard/1",
        "asof": int(now),
        "data_dir": str(_data_dir()),
        "pool": pool,
        "rows": rows,
        "sources": sources_out,
        "overlap_by_operator": overlap_by_operator,
        "first_listed": (first_listed(states, kinds_accused, now)
                         if include_first_listed else None),
        "caveats": caveats,
    }


def run_scorecard(registry, *, asof=None, benign_loader=None) -> dict:
    """CLI 入口:读池 → 装载良性清单 → 记分卡 dict。整个数据目录没有
    能读的证据索引时抛 NoKeyStore(不拿空表冒充读数)。"""
    states = collect_pool(pool_sources(registry))
    if not any_readable_index(states):
        raise NoKeyStore(
            "数据目录里没有找到任何带证据索引的源(*.strkeys.lmdb.ptr)")
    benign = load_benign_lists(benign_loader)
    now = int(time.time()) if asof is None else asof
    return build_scorecard(states, now=now, benign=benign)


# ── E0:候选文件条目重合探针(§3.9)─────────────────────────────────

_WORD_SPLIT_RE = re.compile(r'[\s,;"\'|<>\[\]()]+')
_CONTROL_MIN = CONTROL_MIN_HITS          # 18(20 个对照时的门槛)
_CONTROL_FALLBACK_RATIO = 0.9            # 对照键不足 20 个时门槛 = 九成向上取整


def extract_keyed_feed(text: str) -> tuple[dict, int]:
    """认键(§3.9 第 2 条):跳 # 注释行;空白和 , " ' ; | < > [ ] ( ) 切词;
    每词喂 _keys.recognize(不许自己写正则认域名)。域名/网址/哈希按
    kind_of 归型,型内去重保序;IP 词不收,只数 ip_tokens。"""
    kinds: dict = {}
    ip_tokens = 0
    for line in text.splitlines():
        s = line.strip()
        if not s or s.startswith("#"):
            continue
        for word in _WORD_SPLIT_RE.split(s):
            if not word:
                continue
            k = _keys.recognize(word)
            if k is not None:
                bucket = kinds.setdefault(kind_of(k.value), {})
                bucket[k.value] = None      # dict 保序去重
                continue
            try:
                ipaddress.ip_address(word)
                ip_tokens += 1
                continue
            except ValueError:
                pass
            try:
                ipaddress.ip_network(word)
                ip_tokens += 1
            except ValueError:
                pass
    return {kind: list(bucket) for kind, bucket in kinds.items()}, ip_tokens


def load_keyed_control() -> dict:
    """入仓对照清单(§3.11);测试自己给清单时不走这里。"""
    return json.loads(CONTROL_PATH.read_text(encoding="utf-8"))


def _self_stem(feed_path) -> str:
    """#1539 评审回修:候选文件的「词干」用于提示行;.tar.gz 只剥一层
    会剩 feed.tar,剥两层到 feed(评审 P1-1:Path.stem 只去最后一个
    后缀)。"""
    stem = Path(feed_path).stem
    if stem.endswith(".tar"):
        stem = Path(stem).stem
    return stem


def _self_source_names(feed_path) -> set[str]:
    """#1539:候选文件可能已物化进池(镜像里带同名源),不排除就会把
    自身算成覆盖方、独占率读成 0(#1449 phishunt 判例)。按源名 / 文件名认:
    feed 文件名与扩展名剥掉后的词干都算(#1539);.tar.gz 给
    feed.tar.gz / feed.tar / feed 三个候选名(评审 P1-1)。

    命名约定(评审 P1-1):候选文件词干须等于源名,排除才生效;
    词干≠源名的派生面文件(feed-domains.txt ↔ 源 feed)用
    --self-source 显式点名,漏认时输出有提示行、不静默。"""
    p = Path(feed_path)
    names = {p.name, p.stem}
    if p.stem.endswith(".tar"):
        names.add(Path(p.stem).stem)
    return names


def run_overlap_probe(registry, feed_path, *, seed=DEFAULT_SEED,
                      control=None, benign_loader=None,
                      exclude_self=True, self_sources=None) -> dict:
    """E0 dict(§3.9 键序)。对照闸在前,不够 → ControlAbort(rc 2,
    不打印任何读数);一个键都认不出 → ValueError(bad_feed)。
    单键查不出是编程错误,直接抛(不许 except-continue,2026-10-10
    假零判例)。读数再低 rc 也是 0(不设线)。

    顺序(P1-3):先读并解析候选文件,零候选或坏文件立即 bad_feed,
    不再白白扫整个证据索引池;池侧 collect_pool(recount_raw=False)
    跳过 111 MB 原始 CSV 重算(重合读数只吃证据索引),良性清单
    versions_only=True 只取九个版本号(不构造 100 万条 Tranco 的
    frozenset),benign_loader 可注入(测试提速用)。顶层新增
    pool_status(P1-3):逐源索引状态,人读输出对非 readable 源打印
    醒目提醒,不再让缺索引的池静默虚高独占率。默认排除候选自身
    (#1539,--include-self 保留旧行为);取数口径其它不变。"""
    text = Path(feed_path).read_text(encoding="utf-8", errors="ignore")
    kinds_keys, ip_tokens = extract_keyed_feed(text)
    total = sum(len(v) for v in kinds_keys.values())
    if total == 0:
        raise ValueError(f"feed 提取零个候选键:{feed_path}")
    states = collect_pool(pool_sources(registry), recount_raw=False)
    # #1539:认出候选自身,但排除只作用于重合 / 独占读数,不动对照闸
    # ——对照闸校验的是数据面读得对不对,口径必须与对照清单生成时的
    # 全池一致;若随候选排除而缩池,恰好只有候选自己覆盖的对照键会把
    # 闸误杀(phishunt 实测:url 对照 20 → 17/20,低于 18 门槛退 2)。
    excluded_self: list = []
    dropped: set = set()
    # 评审 P1-1:词干≠源名的派生面文件(feed-domains.txt ↔ 源 feed)
    # 按文件名认不出,--self-source NAME 显式点名(可重复)。
    self_names = _self_source_names(feed_path) | set(self_sources or ())
    self_stem = _self_stem(feed_path)
    if exclude_self:
        excluded_self = sorted(
            s["source"] for s in states
            if s["source"] in self_names
            or Path(s["source"]).stem in self_names)
        dropped = set(excluded_self)
    gate_states = states                      # 对照闸吃全池(见上注)
    states = [s for s in states if s["source"] not in dropped]
    if control is None:
        control = load_keyed_control()
    # 评审 P2-b(#1551 r2):显式点名没命中要对账出声,不静默 ——
    # 拼错名时旧行为只打「池内无同名源」提示,读起来像点名生效了。
    pool_names = {s["source"] for s in gate_states}
    pool_stems = {Path(n).stem for n in pool_names}
    self_sources_missed = sorted(
        n for n in set(self_sources or ())
        if n not in pool_names and n not in pool_stems)
    gate_kinds_accused = {s["source"]: {} for s in gate_states}
    for s in gate_states:
        for kind, agg in s["kinds"].items():
            gate_kinds_accused[s["source"]][kind] = {
                k for k, a in agg.items() if a["accused"]}
    # 读数侧吃排除后的池;闸侧吃全池(同形状,只少被排除的源)
    kinds_accused = {n: acc for n, acc in gate_kinds_accused.items()
                     if n not in dropped}
    pool_accused: dict = {}
    for s in gate_states:
        for kind, acc in gate_kinds_accused[s["source"]].items():
            pool_accused.setdefault(kind, set()).update(acc)

    # 对照闸(在前;候选文件里没出现的类型不查对照)
    no_control: list = []
    control_info: dict = {}
    for kind in KIND_ORDER:
        if not kinds_keys.get(kind):
            continue
        ctl = list(control.get(kind) or [])
        if not ctl:
            no_control.append(kind)     # 没有对照清单 → 没量,不出读数
            continue
        hits = sum(1 for k in ctl if k in pool_accused.get(kind, set()))
        required = (_CONTROL_MIN if len(ctl) >= 20
                    else math.ceil(len(ctl) * _CONTROL_FALLBACK_RATIO))
        control_info[kind] = {"n": len(ctl), "hits": hits,
                              "required": required}
        if hits < required:
            raise ControlAbort(
                "ABORT: control failed —— 对照样本命中不足,数据面没读对,"
                "不出任何数字")
    kinds_out: dict = {}
    for kind in KIND_ORDER:
        if kind in no_control or not kinds_keys.get(kind):
            continue
        feed_keys = list(kinds_keys[kind])
        # 各键型(domain/url/哈希…)采样腿同走 §1.7 全量优先
        # (exclusive.pick_sample 单一口径,#1886);IP 词在本探针里只计数、
        # 归 --exclusive,不进本腿(#1905 评审 P2-2:旧注释误写「IP 腿」)
        sampled, method = pick_sample(sorted(feed_keys), seed, SAMPLE_N)
        exclusive_sampled = []
        coverage: dict = {}
        for k in sampled:
            naming = sorted(n for n, acc in kinds_accused.items()
                            if k in acc.get(kind, set()))
            if naming:
                for n in naming:
                    coverage[n] = coverage.get(n, 0) + 1
            else:
                exclusive_sampled.append(k)
        exclusive_full = sum(
            1 for k in feed_keys
            if not any(k in acc.get(kind, set())
                       for acc in kinds_accused.values()))
        cov_sorted = dict(sorted(coverage.items(),
                                 key=lambda kv: (-kv[1], kv[0])))
        kinds_out[kind] = {
            "feed_keys": len(feed_keys),
            "method": method,
            "sampled": len(sampled),
            "exclusive": len(exclusive_sampled),
            "covered": len(sampled) - len(exclusive_sampled),
            "exclusive_rate": (len(exclusive_sampled) / len(sampled)
                               if sampled else None),
            "exclusive_rate_margin": margin_for(
                method,
                len(exclusive_sampled) / len(sampled) if sampled else 0.0,
                len(sampled)),
            "exclusive_rate_full": (exclusive_full / len(feed_keys)
                                    if feed_keys else None),
            "coverage_sources": cov_sorted,
            "exclusive_sample": exclusive_sampled[:8],
            "control": control_info[kind],
        }
    benign = load_benign_lists(benign_loader, versions_only=True)
    caveats = {
        "no_truth": _NO_TRUTH_NOTE,
        "list_versions": dict(benign["versions"]),
        "same_operator": [
            {"group": list(g),
             "status": SAME_OPERATOR_META.get(g, "状态未标注")}
            for g in same_operator_groups()],
        "missing_lists": list(benign["missing"]),
        "benign_lists": "ok" if not benign["error"] else benign["error"],
        "gate_note": GATE_NOTE,
    }
    pool_status = sorted(
        ({"source": s["source"],
          "status": ("readable" if s["reconcile"] in
                     ("complete", "incomplete", "raw_missing")
                     else s["reconcile"]),
          "index_rows": s["index_rows"]}
         for s in states),
        key=lambda st: st["source"])
    return {
        "schema": "keyed-overlap/1",
        "feed": str(feed_path),
        "seed": seed,
        "excluded_self": excluded_self,
        # 评审 P1-1:exclude_self 开着而 excluded_self 为空 = 漏认自身,
        # 人读输出出提示行(词干供人核对),不让读数虚高静默。
        "self_stem": self_stem if exclude_self else None,
        "self_sources": sorted(self_sources or ()),
        # 评审 P2-b:点名里不在池内的名字,人读输出逐个列出
        "self_sources_missed": self_sources_missed if exclude_self else [],
        "pool": sorted(s["source"] for s in states),
        "pool_status": pool_status,
        "ip_tokens": ip_tokens,
        "kinds": kinds_out,
        "no_control": no_control,
        "caveats": caveats,
    }


# ── 人读文本(§3.8 / §3.9)───────────────────────────────────────


def _footnote_lines(caveats: dict) -> list:
    groups = caveats["same_operator"]
    # P1-5:脚注②把实际版本串拼进人读输出(按清单名字母序),不再指
    # 「见 caveats.list_versions」——文本模式下读者根本看不到 JSON。
    versions = caveats.get("list_versions") or {}
    missing = caveats.get("missing_lists") or []
    if versions:
        body = ", ".join(
            f"{k}={'没量' if v is None else v}"
            for k, v in sorted(versions.items()))
        f2 = f"脚注②:良性清单版本 {body}"
        if missing:
            f2 += f"(包里缺:{','.join(missing)})"
        f2 += "。"
        # #1439:版本串后补两句限定语(#678 详细设计 §4.4 验收样例),
        # 否则「urlhaus × 网址 良性清单命中 99.6%」会被读成误报率;
        # 与月报 render_keyed_footnotes 同函数出,两边逐字相同。
        f2 += ("网址条目命中良性清单,多数只是因为挂在公共托管平台"
               "(如 github.com、raw.githubusercontent.com)的主域名下;"
               "托管方是谁,不代表那个网址安全。")
        f2 += ("Tranco 榜单是 2025-01-15 的版本;榜单旧了会漏掉新的"
               "正当域名,命中率只能当旁证。")
    else:
        f2 = "脚注②:良性清单未加载。"
    # P1-2:脚注③列出全表规则与各组各自的裁决状态,不再混为一谈。
    parts = "; ".join(
        f"{'+'.join(g['group'])}({g['status']})" for g in groups)
    return [
        f"脚注①:{caveats['no_truth']}",
        f2,
        f"脚注③:同运营方归并:{parts} 算一家。",
    ]


def _benign_hit_str(count, via) -> str:
    """良性明细一格:P1-5 缺清单印「没量」绝不印 None;经父级命中数
    >0 的清单顺带印 (经父级 M)。"""
    s = "没量" if count is None else str(count)
    if via is not None and via > 0:
        s += f"(经父级 {via})"
    return s


def scorecard_text(res: dict) -> str:
    lines = [f"[keyed-scorecard] pool: {', '.join(res['pool'])} | "
             f"asof={res['asof']} | {res['data_dir']}"]
    lines.append("源 | 条目类型 | 不同条目数 | 行数 | 独占率 | 独占率(同运营方算一家)"
                 " | 良性清单命中 | 首见中位天数 | 对账")
    reconcile = {s["source"]: s["reconcile"] for s in res["sources"]}
    for r in res["rows"]:
        ben = r["benign"]
        if ben is None:
            ben_str = "没量"
        elif ben["checked"]:
            pct = ben["any"] / ben["checked"]
            # P1-5:域名 / URL 顺带印跨清单经父级命中数,不然
            # tweetfeed 25.3% / urlhaus 99.6% 极易被误读成误报飙升。
            via = (f"; 仅经父级 {ben['any_via_parent']}"
                   if r["kind"] in ("domain", "url") else "")
            ben_str = f"{ben['any']}/{ben['checked']} ({pct:.1%}{via})"
        else:
            ben_str = "没量(可比 0)"
        exc = r["exclusive_rate"]
        exc_m = r["exclusive_rate_merged"]
        fs = r["first_seen_days"]
        exc_s = "没量" if exc is None else f"{exc:.1%}"
        excm_s = "没量" if exc_m is None else f"{exc_m:.1%}"
        fs_med = fs["median"]
        fs_s = "没量" if fs_med is None else f"{fs_med:.1f}"
        lines.append(
            f"{r['source']} | {r['kind']} | {r['keys']} | {r['rows']} | "
            f"{exc_s} | {excm_s} | {ben_str} | {fs_s} | "
            f"{reconcile.get(r['source'], '?')}")
        if ben is not None and ben.get("hits"):
            via_map = ben.get("hits_via_parent") or {}
            det = ", ".join(
                f"{s} {_benign_hit_str(c, via_map.get(s))}"
                for s, c in ben["hits"].items())
            lines.append(f"    良性明细 {r['source']}/{r['kind']}: {det}")
    for s in res["sources"]:
        if s["reconcile"] not in ("complete",):
            lines.append(f"    对账 {s['source']}: {s['reconcile']}"
                         f" — {s['reconcile_note']}")
    lines.append(f"gate:{res['caveats']['gate_note']}")
    lines.extend(_footnote_lines(res["caveats"]))
    return "\n".join(lines)


def overlap_text(res: dict) -> str:
    lines = []
    # P1-5:候选含多个类型时逐类型各打一行对照,不再只取第一个。
    for kind, r in res["kinds"].items():
        c = r["control"]
        lines.append(f"[control] {kind} 对照 {c['hits']}/{c['n']} 池命中")
    # #1539:候选自身被排除时明说,不让读数静默换口径;括号补一句闸
    # 口径(评审 P3-3:与 [control] 行并排时读者会以为闸也缩了池)。
    for name in res.get("excluded_self", []):
        lines.append(f"[self] 已排除自身: {name}(对照闸仍按全池)")
    # 评审 P1-1:漏认自身时出声 —— 排除开着却一个都没认出,提示词干
    # 与约定,不让读数虚高被自身盖住这件事没有信号。点名过就不打这句:
    # 原因要说对(评审 P2-b),没命中由下面的点名未命中行负责。
    if (res.get("self_stem") and not res.get("excluded_self")
            and not res.get("self_sources")):
        lines.append(
            f"[self] 池内无与候选文件同名的源({res['self_stem']});"
            "候选若已物化且文件名≠源名,本读数仍含自身"
            "(派生面文件可用 --self-source 点名)")
    # 评审 P2-b:显式点名里不在池内的名字逐个列出,不静默。
    missed = res.get("self_sources_missed") or []
    if missed:
        lines.append("[self] --self-source 点名的 " + ", ".join(missed)
                     + " 在池内不存在(未排除)")
    # P1-3:池里有索引缺失 / 不可读的源时醒目提醒,不让独占率静默虚高。
    for st in res.get("pool_status", []):
        if st["status"] != "readable":
            lines.append(f"[pool] 注意: {st['source']}({st['status']})"
                         f"未参与本次池子比对")
    lines.append(f"[sample] seed={res['seed']} IP 词(归 --exclusive):"
                 f" {res['ip_tokens']}")
    for kind, r in res["kinds"].items():
        rate = r["exclusive_rate"]
        # 口径标注(§1.7,#1886):全量无抽样误差;抽样带 95% 半宽
        if r["method"] == METHOD_FULL:
            note = "口径: 全量"
        else:
            note = (f"口径: 抽样 n={r['sampled']},"
                    f"95% ±{r['exclusive_rate_margin']:.1%}")
        lines.append(
            f"[result] {kind}: 独占 {r['exclusive']}/{r['sampled']} = "
            f"{rate:.1%}   池已覆盖 {r['covered']}/{r['sampled']}   "
            f"{note}   (全量独占率 {r['exclusive_rate_full']:.1%})")
        if r["coverage_sources"]:
            lines.append("[coverers] 覆盖源归因:")
            for s, k in r["coverage_sources"].items():
                lines.append(f"    {s:<24} {k}")
    if res["no_control"]:
        lines.append("没量:" + ", ".join(
            f"类型 {k} 没有对照清单" for k in res["no_control"]))
    lines.append(f"gate:{res['caveats']['gate_note']}")
    lines.extend(_footnote_lines(res["caveats"]))
    return "\n".join(lines)
