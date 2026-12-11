"""K1(#1031)测试帮手:只读打开库、倒出主库、读子库、「退一格读
序号」、独立写的参考答案。文件名不带 test_,pytest 不收它。

参考答案 `reference_index` **不许 import `_revindex`**(它复算的就是
那个函数,用它等于自己给自己判卷);其余帮手可以用。
"""
import collections
import ipaddress
import urllib.parse
from pathlib import Path

import lmdb

from ipdb import _keys, _logodds, _psl
from ipdb._revindex import (KEY_SEP, REVINDEX_DB_NAME, decode_value)
from ipdb._revindex import entry_digest   # noqa: F401  (重导出给测试用)


def open_readonly(env_dir: Path, max_dbs: int = 1) -> lmdb.Environment:
    return lmdb.open(str(env_dir), readonly=True, lock=False,
                     readahead=False, subdir=True, max_dbs=max_dbs)


def dump_main(env) -> dict[bytes, bytes]:
    """主库全量倒出(含子库名那条登记记录)。"""
    out = {}
    with env.begin() as txn:
        for k, v in txn.cursor():
            out[k] = v
    return out


def count_evidence_keys(env) -> int:
    """主库里 37 字节键(证据行)的条数。"""
    n = 0
    with env.begin() as txn:
        for k, _v in txn.cursor():
            if len(k) == 37:
                n += 1
    return n


def _subdb(env):
    return env.open_db(REVINDEX_DB_NAME, create=False)


def has_index(env) -> bool:
    """open_db(create=False) 成功 = 子库在(写环境必须 create=False,
    否则一查就把它建出来)。"""
    try:
        _subdb(env)
        return True
    except lmdb.NotFoundError:
        return False


def read_entry(env, digest: bytes) -> list:
    """一个入口的全部条目:set_range(digest + SEP + 4 零字节)起顺读,
    到前缀变了为止。"""
    out = []
    db = _subdb(env)
    with env.begin(db=db) as txn:
        cur = txn.cursor()
        if not cur.set_range(digest + KEY_SEP + b"\x00" * 4):
            return out
        for k, v in cur:
            if k[:32] != digest or k[32:33] != KEY_SEP:
                break
            out.append(decode_value(v))
    return out


def count_via_tail(env, digest: bytes) -> int:
    """「定位到入口末尾、退一格、读末尾 4 字节」的取总数读法(#1032 用):
    set_range(digest + SEP + b"\\xff"*4);落点不是本入口就 cursor.prev();
    仍是本入口 → 末 4 字节按大端解出序号再加 1;不是 → 0。"""
    db = _subdb(env)
    with env.begin(db=db) as txn:
        cur = txn.cursor()
        ok = cur.set_range(digest + KEY_SEP + b"\xff" * 4)
        if not ok or cur.key()[:32] != digest:
            if not cur.prev():
                return 0
        if cur.key()[:32] != digest or cur.key()[32:33] != KEY_SEP:
            return 0
        last = int.from_bytes(cur.key()[-4:], "big")
        return last + 1


def walk_index(env) -> list[tuple[bytes, object]]:
    """子库全量按键序顺读,返回 (库键, IndexItem)。类别在值里
    (P1-1 修批),decode_value 直接还原。"""
    db = _subdb(env)
    out = []
    with env.begin(db=db) as txn:
        for k, v in txn.cursor():
            out.append((k, decode_value(v)))
    return out


def _key_type_of(canonical: str):
    k = _keys.recognize(canonical)
    if k is None or k.value != canonical:
        return None
    return k.type


def _host_registrable(key_type: str, canonical: str):
    """host_registrable 的手写副本(reference_index 的参考读法,照
    dev/lmdb-keys-explore/scan_stores.py 的读法;不许 import _revindex)。"""
    if key_type == "hash":
        return None
    if key_type == "domain":
        host = canonical
    else:
        host = urllib.parse.urlsplit(canonical).hostname
    if not host:
        return None
    try:
        ipaddress.ip_address(host)
        return None                     # 主机是 IP:不归
    except ValueError:
        pass
    if all(seg.isdigit() for seg in host.split(".")):
        return None                     # 各段全数字:不归
    canon = _keys.normalize_domain(host)
    if canon is None:
        return None
    r = _psl.registrable_domain(canon)
    if r is None:
        return None                     # 算不出主域名:不归,不猜
    return r.domain


def reference_index(rows) -> dict[tuple[str, str], list[tuple[str, str, str]]]:
    """独立参考答案:(入口类别, 入口名) → [(键型, 规范键, 末见), …]。

    手写读法:键型用 recognize;主机是 IP、各段全数字、算不出主域名
    的行不进主域名入口(#1052 R1a:这类行里网址键另发 ip_host 入口,
    入口名 = 地址的标准写法,带链路作用域的不收);unknown /
    unknown_loader 不进;同入口同键一行,末见取最晚(parse_ts;解析
    不了的排最前,名次相同取靠后的行);每个入口的清单按规范键排序。"""
    best: dict[tuple, tuple] = {}
    for canonical, ev in rows:
        k = _keys.recognize(canonical)
        if k is None or k.value != canonical:
            continue
        fm = ev.get("malware_name")
        if (not isinstance(fm, str) or not fm
                or fm in ("unknown", "unknown_loader")
                or "\x00" in fm or len(fm.encode("utf-8")) > 65535):
            fm = None
        ts = ev.get("last_seen")
        if not isinstance(ts, str):
            ts = ""
        rank = _logodds.parse_ts(ts)
        rank = (1, rank) if rank is not None else (0, None)
        if fm is not None:
            gk = ("family", fm, canonical)
            prev = best.get(gk)
            if prev is None or rank >= prev[0]:
                best[gk] = (rank, (k.type, canonical, ts))
        dom = _host_registrable(k.type, canonical)
        if dom is not None:
            gk = ("domain", dom, canonical)
            prev = best.get(gk)
            if prev is None or rank >= prev[0]:
                best[gk] = (rank, (k.type, canonical, ts))
        # R1a(#1052):主机是 IP 的网址键另发 ip_host 入口(去重取最晚
        # 与家族 / 主域名同一段规则七)。
        if k.type == "url":
            host = urllib.parse.urlsplit(canonical).hostname
            addr = None
            if host:
                try:
                    addr = ipaddress.ip_address(host)
                except ValueError:
                    addr = None
            if (addr is not None
                    and getattr(addr, "scope_id", None) is None):
                gk = ("ip_host", addr.compressed, canonical)
                prev = best.get(gk)
                if prev is None or rank >= prev[0]:
                    best[gk] = (rank, (k.type, canonical, ts))
    out: dict[tuple[str, str], list[tuple[str, str, str]]] = collections.defaultdict(list)
    for (_kind, _name, _canon), (_rank, item) in best.items():
        out[(_kind, _name)].append(item)
    for v in out.values():
        v.sort(key=lambda t: t[1])
    return dict(out)


def make_random_rows(rng, n: int) -> list[tuple[str, dict]]:
    """8.2 的随机行:池子小,同一个键会被抽到多次,去重和「末见取最晚」
    因此有东西可测。不放各段全数字主机名和不是规范键的串——这两种过
    不了 stage_keys 的键检查或 recognize(只在 test_rule_table 里直接测)。"""
    import hashlib as _hashlib

    family_pool = [None, "win.vidar", "Mozi", "mozi", "unknown",
                   "unknown_loader", "elf.mirai", ""]
    ts_pool = [None, "2026-01-01T00:00:00+00:00", "2026-02-01T00:00:00Z",
               "2025-12-31T23:59:59+00:00"]

    def hexkey(nbytes: int) -> str:
        h = _hashlib.sha256(str(rng.random()).encode()).hexdigest()[:nbytes * 2]
        return h

    def pick_key() -> str:
        c = rng.randrange(10)
        if c == 0:
            return f"{'abcde'[rng.randrange(5)]}.example.com"
        if c == 1:
            return f"x{rng.randrange(1, 41)}.kro.kr"
        if c == 2:
            # 任务书 8.2 池子原文无 scheme;带 / 无 :// 的串 recognize
            # 认不出(bad_key),而本池要求全是能过 stage_keys 的行——
            # 故按 #15 规则例的形状带 scheme(工作日志「偏离」第 1 条)。
            return f"http://raw.githubusercontent.com/u{rng.randrange(1, 31)}/repo/file"
        if c == 3:
            return "https://svc.example.co.uk:8443/path?x=1"
        if c == 4:
            return f"http://{rng.randrange(1, 41)}.2.3.4/x.bin"
        if c == 5:
            return f"http://[2001:db8::{rng.randrange(1, 6)}]/x"
        if c == 6:
            return f"sha256:{hexkey(32)}"
        if c == 7:
            return f"md5:{hexkey(16)}"
        if c == 8:
            return "co.kr"
        return "example.com"

    out = []
    for _ in range(n):
        fm = family_pool[rng.randrange(len(family_pool))]
        ts = ts_pool[rng.randrange(len(ts_pool))]
        out.append((pick_key(), {"malware_name": fm, "last_seen": ts}))
    return out
