"""#1032 K2 S2:Registry.reverse_lookup 规则用例表(#1032 任务书 §5 全表)
+ 相等门(§12.3 Registry 层)+ 源范围 + source_info 的 reverse_index 一格。

造库:K1 假源桩(tests.core.test_strkeys._FakeSrc)配 _strkeys.stage_keys
再 commit();假源进注册表必须在 stage_keys + commit **之后**
(install_sources 换的是源表,和建库无关)。registry_snapshot_restore
夹具(conftest.py)在用例结束后还原注册表。
"""
import json
import os
import random
import sys
from pathlib import Path

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.dirname(
    os.path.abspath(__file__)))))

import pytest

import ipdb._revindex as _revindex
from ipdb import _psl, _registry, _strkeys
from ipdb._sources._base import CsvSource
from tests.core.revindex_probe import make_random_rows, reference_index
from tests.core.test_strkeys import _Ev, _FakeSrc


# ── 造库帮手 ───────────────────────────────────────────────────────

class _KeyStoreSrc(CsvSource):
    """真写库的带键假源(#1032 §6.6;照 test_lookup_key_endpoint._KeySrc,
    区别在真的把证据写进库):harvest_keys 给行,stage_keys + commit 建
    库;query_key 用基类现成的(读 read_rows)。"""

    fields = ("marker",)
    stale_days = 1
    reliability = 0.8
    has_keys = True
    key_types = ("domain", "url", "hash")  # #1371 守卫:has_keys=True 必须声明

    def __init__(self, data_dir, rows=()):
        super().__init__(data_dir)
        self._path.write_text("1.2.3.4\n")   # 原始文件(stage_keys 要签名)
        self.rows = list(rows)

    def parse_row(self, row):
        return {"_ip": row[0]}

    def harvest_keys(self):
        yield from self.rows


class _PlainSrc(CsvSource):
    """不带键的假源(has_keys 缺省 False)。"""

    name = "plainsrc"
    filename = "plain.csv"
    fields = ("marker",)
    stale_days = 1

    def __init__(self, data_dir):
        super().__init__(data_dir)
        self._path.write_text("1.2.3.4\n")

    def parse_row(self, row):
        return {"_ip": row[0]}


def _make_source(tmp_path, rows, name="fakekeys", filename="fake.csv",
                 monkeypatch=None, switch=None):
    """建带键假源:写库(stage + commit)并返回源实例(未装进注册表)。"""
    cls = type(f"KeySrc_{name}", (_KeyStoreSrc,),
               {"name": name, "filename": filename})
    src = cls(tmp_path, rows)
    if switch is not None:
        monkeypatch.setenv(_revindex.SWITCH_ENV, switch)
    staged = _strkeys.stage_keys(src)
    if staged is not None:
        staged.commit()
    return src


def _install(tmp_path, rows, name="fakekeys", filename="fake.csv",
             monkeypatch=None, switch=None):
    """建源并**整表替换**成它一个(缺省注册表里的 ~73 个源里还有别的
    带键源,留着会把别的用例的 status 冲成 partial)。"""
    src = _make_source(tmp_path, rows, name=name, filename=filename,
                       monkeypatch=monkeypatch, switch=switch)
    _registry.install_sources([src])
    return src


def _rev(mode, entry, **kw):
    return _registry.reverse_lookup(mode, entry, **kw)


def _hash_rows(n, family="Mozi", stem="d41d8cd98f00b204e9800998ecf8427e"):
    """n 个不同的 sha256 哈希键,全带同一家族名(造大入口用,建库不到一秒)。"""
    import hashlib
    out = []
    for i in range(n):
        h = hashlib.sha256(str(i).encode()).hexdigest()
        out.append((f"sha256:{h}",
                    {"malware_name": family, "last_seen": None}))
    return out


def _items(page_out):
    return [(i["key_type"], i["key"], i["source"], i["last_seen"])
            for i in page_out["items"]]


def _flat_entries(ref_list, source):
    return [(kt, k, source, ls) for kt, k, ls in ref_list]


# ── 规则六:主域名入口上限 ─────────────────────────────────────────

def _domain_rows(n):
    return [(f"a{i}.example.com", {"malware_name": None, "last_seen": None})
            for i in range(n)]


def test_cap_5000_exact_ok(tmp_path):
    _install(tmp_path, _domain_rows(5000))
    out = _rev("domain", "example.com", limit=200)
    assert (out["status"], out["total"], out["returned"]) == ("ok", 5000, 200)
    seen = 0
    offset = 0
    while True:
        page = _rev("domain", "example.com", offset=offset, limit=200)
        if not page["items"]:
            break
        seen += page["returned"]
        offset += page["returned"]
    assert seen == 5000


def test_cap_5001_blocked(tmp_path):
    _install(tmp_path, _domain_rows(5001))
    out = _rev("domain", "example.com")
    assert (out["status"], out["total"], out["returned"]) == \
        ("blocked", 5001, 0)
    assert out["items"] == []
    src_item = out["sources"][0]
    assert src_item["indexed"] is True and src_item["count"] == 5001


def test_cap_blocked_reads_no_page(tmp_path, monkeypatch):
    _install(tmp_path, _domain_rows(5001))

    def _boom(*a, **k):
        raise AssertionError("read_entry_page must not be called when blocked")

    monkeypatch.setattr(_strkeys, "read_entry_page", _boom)
    out = _rev("domain", "example.com")     # 不抛即过
    assert out["status"] == "blocked"


def test_cap_cross_source_sum_blocked(tmp_path):
    a = _make_source(tmp_path, _domain_rows(3000), name="srcA", filename="a.csv")
    b = _make_source(tmp_path, _domain_rows(3000), name="srcB", filename="b.csv")
    _registry.install_sources([a, b])
    out = _rev("domain", "example.com")
    assert (out["status"], out["total"]) == ("blocked", 6000)


def test_family_no_cap(tmp_path):
    _install(tmp_path, _hash_rows(5001))
    out = _rev("family", "Mozi")
    assert (out["status"], out["total"], out["returned"]) == \
        ("ok", 5001, 200)


# ── 规则八:读的时候复核(只主域名)────────────────────────────────

def _psl_shift_monkeypatch(monkeypatch):
    """主机名规范形是 example.com 本身时原样返回,其余一律换主域名。"""
    real = _psl.registrable_domain

    def shifted(name):
        if name == "example.com":
            return real(name)
        return _psl.Registrable(domain="shifted.invalid", section=None,
                                rule="*")

    monkeypatch.setattr(_psl, "registrable_domain", shifted)


def test_recheck_drops_mismatched_entry(tmp_path, monkeypatch):
    rows = [("sub.example.com", {"malware_name": None, "last_seen": None}),
            ("example.com", {"malware_name": None, "last_seen": None})]
    _install(tmp_path, rows)
    _psl_shift_monkeypatch(monkeypatch)     # 请求前换表:建索引用的真表
    out = _rev("domain", "example.com")
    assert out["status"] == "partial"
    assert out["total"] == 2                # total 不变(索引里的条数)
    assert _items(out) == [("domain", "example.com", "fakekeys", "")]
    assert out["dropped"] == 1


def test_recheck_not_in_family_mode(tmp_path, monkeypatch):
    rows = [("sub.example.com", {"malware_name": "Mozi", "last_seen": None}),
            ("example.com", {"malware_name": "Mozi", "last_seen": None})]
    _install(tmp_path, rows)
    _psl_shift_monkeypatch(monkeypatch)
    out = _rev("family", "Mozi")
    assert out["status"] == "ok"
    assert out["total"] == 2 and out["returned"] == 2


# ── 索引损坏:值入口名对不上 / 序号跳号 ──────────────────────────

def _inject(base, mutate):
    import lmdb
    from ipdb._sources import _lmdb as _db
    env_dir = _db.env_dir(base, _db.read_ptr(base))
    env = lmdb.open(str(env_dir), max_dbs=1, subdir=True)
    try:
        db = env.open_db(_revindex.REVINDEX_DB_NAME, create=False)
        with env.begin(write=True, db=db) as txn:
            mutate(txn)
    finally:
        env.close()


def _victim_key(src, mode, entry, nth=0):
    from ipdb._sources import _lmdb as _db
    from tests.core.revindex_probe import open_readonly, walk_index
    digest = _revindex.entry_digest(mode, entry)
    env_dir = _db.env_dir(_strkeys.keys_base(src), _db.read_ptr(
        _strkeys.keys_base(src)))
    env = open_readonly(env_dir, max_dbs=2)
    try:
        cands = [k for k, _v in walk_index(env)
                 if k[:32] == digest and k[32:33] == _revindex.KEY_SEP]
    finally:
        env.close()
    assert len(cands) > nth
    return cands[nth]


def test_forged_entry_name_dropped(tmp_path, caplog):
    import logging
    rows = _hash_rows(4)
    src = _install(tmp_path, rows)
    base = _strkeys.keys_base(src)
    victim = _victim_key(src, "family", "Mozi", nth=1)
    orig = next(item for k, item in _walk_pairs(base) if k == victim)
    forged = _revindex.IndexItem(kind=orig.kind, name="forged.family",
                                 key_type=orig.key_type, key=orig.key,
                                 last_seen=orig.last_seen)
    _inject(base, lambda txn: txn.put(victim, _revindex.encode_value(forged)))
    with caplog.at_level(logging.WARNING, logger="ipdb._strkeys"):
        out = _rev("family", "Mozi")
    # 伪造那条丢(dropped=1)但页不在这停:同一页后面三条照样回,
    # 不再有跳号异停
    assert out["status"] == "partial"
    assert out["dropped"] == 1
    assert out["returned"] == 3
    assert all(i["key"] != orig.key for i in out["items"])
    assert len(out["items"]) == 3
    assert not any("seq_gap" in r.message for r in caplog.records)


def _walk_pairs(base):
    from ipdb._sources import _lmdb as _db
    from tests.core.revindex_probe import open_readonly, walk_index
    env_dir = _db.env_dir(base, _db.read_ptr(base))
    env = open_readonly(env_dir, max_dbs=2)
    try:
        return walk_index(env)
    finally:
        env.close()


def test_seq_gap_partial_with_warning(tmp_path, caplog):
    import logging
    rows = _hash_rows(5)
    src = _install(tmp_path, rows)
    base = _strkeys.keys_base(src)
    victim = _victim_key(src, "family", "Mozi", nth=2)
    _inject(base, lambda txn: txn.delete(victim))
    with caplog.at_level(logging.WARNING, logger="ipdb._strkeys"):
        out = _rev("family", "Mozi")
    assert out["status"] == "partial"
    assert out["dropped"] >= 1
    assert any("seq_gap" in r.message for r in caplog.records)


# ── 取总数不靠数条数 ───────────────────────────────────────────────

def test_count_entry_does_not_scan(tmp_path, monkeypatch):
    src = _install(tmp_path, _hash_rows(300))
    base = _strkeys.keys_base(src)
    digest = _revindex.entry_digest("family", "Mozi")
    assert _strkeys.count_entry(base, digest) == 300

    def _boom(*a, **k):
        raise AssertionError("read path must not run for count")

    monkeypatch.setattr(_strkeys, "read_entry_page", _boom)
    assert _strkeys.count_entry(base, digest) == 300


# ── 未建 / 部分未建 / 范围内没有带键源 ────────────────────────────

def test_switch_off_not_built(tmp_path, monkeypatch):
    _install(tmp_path, _hash_rows(10), monkeypatch=monkeypatch, switch="0")
    out = _rev("family", "Mozi")
    assert (out["status"], out["total"], out["returned"]) == \
        ("not_built", 0, 0)
    assert out["sources"] == [
        {"source": "fakekeys", "indexed": False, "reason": "not_built"}]


def test_partial_one_source_not_built(tmp_path, monkeypatch):
    rows = _hash_rows(4)
    a = _make_source(tmp_path, rows, name="srcA", filename="a.csv")
    b = _make_source(tmp_path, rows, name="srcB", filename="b.csv",
                     monkeypatch=monkeypatch, switch="0")
    _registry.install_sources([a, b])
    out = _rev("family", "Mozi")
    assert out["status"] == "partial"
    assert out["total"] == 4
    by = {s["source"]: s for s in out["sources"]}
    assert by["srcA"]["indexed"] is True and by["srcA"]["count"] == 4
    assert by["srcB"] == {"source": "srcB", "indexed": False,
                          "reason": "not_built"}


def test_no_keyed_source_in_scope(tmp_path):
    """范围内只有不带键的源 → not_built、sources 空列表。"""
    src = _PlainSrc(tmp_path)
    _registry.install_sources([src])       # 整表换成不带键源
    out = _rev("family", "Mozi")
    assert (out["status"], out["total"], out["returned"]) == \
        ("not_built", 0, 0)
    assert out["sources"] == []


# ── 规则三:排除名单 ───────────────────────────────────────────────

@pytest.mark.parametrize("entry", ["unknown", "unknown_loader"])
def test_family_excluded_names(tmp_path, monkeypatch, entry):
    _install(tmp_path, _hash_rows(4))

    def _boom(*a, **k):
        raise AssertionError("excluded entries must not touch the library")

    monkeypatch.setattr(_strkeys, "count_entry", _boom)
    out = _rev("family", entry)
    assert (out["status"], out["total"], out["returned"]) == \
        ("excluded", 0, 0)
    assert out["sources"] == []


def test_family_similar_name_not_excluded(tmp_path):
    _install(tmp_path, _hash_rows(4))
    out = _rev("family", "Unknown")
    assert out["status"] == "ok"            # 不在名单 → 正常查,入口没有 → ok;0
    assert (out["total"], out["returned"]) == (0, 0)


# ── 翻页不重不漏 ───────────────────────────────────────────────────

def test_paging_exact_no_overlap(tmp_path):
    rows = _hash_rows(450)
    _install(tmp_path, rows)
    ref = reference_index(rows)[("family", "Mozi")]
    got = []
    offset = 0
    sizes = []
    while True:
        page = _rev("family", "Mozi", offset=offset, limit=200)
        if not page["items"]:
            break
        sizes.append(page["returned"])
        got.extend(_items(page))
        offset += page["returned"]
    assert sizes == [200, 200, 50]
    assert got == _flat_entries(ref, "fakekeys")
    assert len(set(k for _t, k, _s, _l in got)) == len(got)
    assert _rev("family", "Mozi", offset=450)["items"] == []


def test_multi_source_order(tmp_path):
    rows = [("a.example.com", {"malware_name": None, "last_seen": None}),
            ("c.example.com", {"malware_name": None, "last_seen": None}),
            ("z.example.com", {"malware_name": None, "last_seen": None})]
    src_a = _make_source(tmp_path, rows, name="srcA", filename="a.csv")
    src_b = _make_source(tmp_path, rows, name="srcB", filename="b.csv")
    _registry.install_sources([src_a, src_b])
    out = _rev("domain", "example.com", limit=200)
    ref = reference_index(rows)[("domain", "example.com")]
    want = (_flat_entries(ref, "srcA") + _flat_entries(ref, "srcB"))
    assert _items(out) == want


# ── 排除自己 ───────────────────────────────────────────────────────

def test_exclude_removes_self_keeps_total(tmp_path):
    rows = _hash_rows(5)
    _install(tmp_path, rows)
    ref = reference_index(rows)[("family", "Mozi")]
    third = ref[2][1]
    out = _rev("family", "Mozi", exclude=third)
    assert out["total"] == 5
    assert out["returned"] == 4
    assert all(i["key"] != third for i in out["items"])


def test_exclude_absent_key_noop(tmp_path):
    rows = _hash_rows(5)
    _install(tmp_path, rows)
    ref = reference_index(rows)[("family", "Mozi")]
    plain = _rev("family", "Mozi")
    with_ex = _rev("family", "Mozi", exclude="sha256:" + "ab" * 32)
    assert with_ex == plain
    assert _items(with_ex) == _flat_entries(ref, "fakekeys")


def test_key_equal_to_registrable_itself(tmp_path):
    rows = [("example.com", {"malware_name": None, "last_seen": None}),
            ("sub.example.com", {"malware_name": None, "last_seen": None})]
    _install(tmp_path, rows)
    out = _rev("domain", "example.com")
    assert out["status"] == "ok"
    assert any(i["key"] == "example.com" for i in out["items"])


def test_returned_keys_are_canonical(tmp_path):
    rows = make_random_rows(random.Random(20261210), 300)
    _install(tmp_path, rows)
    from ipdb._keys import recognize
    for mode, entry in (("family", "Mozi"), ("domain", "example.com")):
        out = _rev(mode, entry, limit=200)
        assert out["status"] in ("ok", "partial")
        for i in out["items"]:
            k = recognize(i["key"])
            assert k is not None and k.value == i["key"]


# ── 源范围 / 私源 ─────────────────────────────────────────────────

def test_allowed_sources_scope(tmp_path):
    rows = _hash_rows(4)
    a = _make_source(tmp_path, rows, name="srcA", filename="a.csv")
    b = _make_source(tmp_path, rows, name="srcB", filename="b.csv")
    _registry.install_sources([a, b])
    out = _rev("family", "Mozi", allowed_sources=frozenset({"srcA"}))
    assert out["total"] == 4
    assert [s["source"] for s in out["sources"]] == ["srcA"]
    assert {i["source"] for i in out["items"]} == {"srcA"}


def test_private_source_excluded_when_scope_none(tmp_path):
    rows = _hash_rows(4)
    a = _make_source(tmp_path, rows, name="srcA", filename="a.csv")
    b = _make_source(tmp_path, rows, name="srcB", filename="b.csv")
    _registry.install_sources([a, b])
    _registry.set_private_names(frozenset(_registry.private_source_names()
                                          | {"srcB"}))
    out = _rev("family", "Mozi")
    assert out["total"] == 4
    assert [s["source"] for s in out["sources"]] == ["srcA"]
    assert {i["source"] for i in out["items"]} == {"srcA"}


# ── 翻页途中换纪元 ────────────────────────────────────────────────

def test_epoch_switch_mid_paging(tmp_path):
    src = _install(tmp_path, _hash_rows(300))
    first = _rev("family", "Mozi", offset=0, limit=200)
    assert first["total"] == 300
    # 源重建(另一批行):src.rows 换掉后走完整 stage + commit
    src.rows = _hash_rows(420)
    staged = _strkeys.stage_keys(src)
    staged.commit()
    second = _rev("family", "Mozi", offset=200, limit=200)
    assert second["total"] == 420
    assert second["returned"] == 200        # 每页硬上限 200(任务书 §4.1)


# ── 入参检查 ───────────────────────────────────────────────────────

@pytest.mark.parametrize("kwargs", [
    {"mode": "x", "entry": "a"},
    {"mode": "family", "entry": "a", "offset": -1},
    {"mode": "family", "entry": "a", "limit": 0},
    {"mode": "family", "entry": "a", "limit": 201},
])
def test_input_validation_valueerror(tmp_path, kwargs):
    _install(tmp_path, _hash_rows(2))
    with pytest.raises(ValueError):
        _rev(**kwargs)


def test_limit_hard_cap_legal(tmp_path):
    _install(tmp_path, _hash_rows(2))
    out = _rev("family", "Mozi", limit=200)
    assert out["limit"] == 200


# ── 列表版本(§4.4)───────────────────────────────────────────────

def test_psl_version_match(tmp_path):
    _install(tmp_path, [("sub.example.com", {"malware_name": None,
                                             "last_seen": None})])
    out = _rev("domain", "example.com")
    assert out["psl_version"] == {"current": _psl.PSL_VERSION,
                                  "index_matches_current": True}
    assert out["sources"][0]["psl_version"] == _psl.PSL_VERSION
    assert out["status"] == "ok"


def test_psl_version_mismatch_partial(tmp_path):
    old = _psl.PSL_VERSION
    _psl.PSL_VERSION = "2020-01-01_00-00-00_UTC"
    try:
        _install(tmp_path, [("sub.example.com", {"malware_name": None,
                                                 "last_seen": None})])
    finally:
        _psl.PSL_VERSION = old
    out = _rev("domain", "example.com")
    assert out["psl_version"]["index_matches_current"] is False
    assert out["status"] == "partial"
    assert out["sources"][0]["psl_version"] == "2020-01-01_00-00-00_UTC"
    assert out["returned"] == 1             # 复核没丢


def test_psl_version_missing_record(tmp_path, caplog):
    import logging
    from ipdb._sources import _lmdb as _db
    src = _install(tmp_path, [("sub.example.com", {"malware_name": None,
                                                   "last_seen": None})])
    base = _strkeys.keys_base(src)
    (_db.env_dir(base, _db.read_ptr(base))
     / _revindex.REVINDEX_META_NAME).unlink()
    with caplog.at_level(logging.WARNING, logger="ipdb._strkeys"):
        out = _rev("domain", "example.com")
    assert out["psl_version"]["index_matches_current"] is False
    assert out["status"] == "partial"
    assert "psl_version" not in out["sources"][0]
    assert not caplog.records               # 文件不在是正常状态,不警告


def test_family_mode_has_no_psl_version(tmp_path, monkeypatch):
    old = _psl.PSL_VERSION
    _psl.PSL_VERSION = "2020-01-01_00-00-00_UTC"
    try:
        _install(tmp_path, _hash_rows(3))
    finally:
        _psl.PSL_VERSION = old
    out = _rev("family", "Mozi")
    assert "psl_version" not in out
    assert out["status"] == "ok"


# ── 相等门(§12.3 Registry 层)────────────────────────────────────

ROWS_GATE = make_random_rows(random.Random(20261210), 600)


def _page_all(mode, entry, limit=200):
    got = []
    offset = 0
    while True:
        page = _rev(mode, entry, offset=offset, limit=limit)
        if not page["items"]:
            break
        got.extend(_items(page))
        offset += page["returned"]
    return got


def test_equality_gate_single_source(tmp_path):
    src = _install(tmp_path, ROWS_GATE)
    base = _strkeys.keys_base(src)
    for (kind, name), entries in reference_index(ROWS_GATE).items():
        mode = kind      # R1a(#1052)起 kind 即 mode(family/domain/ip_host)
        out = _rev(mode, name)
        if kind in ("domain", "ip_host") and len(entries) > 5000:
            continue
        assert out["total"] == len(entries), (kind, name)
        got = _page_all(mode, name)
        want = _flat_entries(entries, "fakekeys")
        assert got == want, (kind, name)


def test_equality_gate_two_sources(tmp_path):
    src_a = _make_source(tmp_path, ROWS_GATE, name="srcA", filename="a.csv")
    src_b = _make_source(tmp_path, ROWS_GATE, name="srcB", filename="b.csv")
    _registry.install_sources([src_a, src_b])
    for (kind, name), entries in reference_index(ROWS_GATE).items():
        mode = kind      # R1a(#1052)起 kind 即 mode(family/domain/ip_host)
        if kind in ("domain", "ip_host") and len(entries) > 5000:
            continue
        got = _page_all(mode, name)
        want = (_flat_entries(entries, "srcA")
                + _flat_entries(entries, "srcB"))
        assert got == want, (kind, name)


# ── source_info 的 reverse_index 一格(§8)────────────────────────

def test_source_info_reverse_index_built(tmp_path):
    src = _install(tmp_path, _hash_rows(3))
    info = _registry.source_info(src)
    assert info["reverse_index"] == "built"


def test_source_info_reverse_index_not_built(tmp_path, monkeypatch):
    # 有键库、这个纪元没有子库(开关关着建,#1032 P2-5)→ not_built
    src = _install(tmp_path, _hash_rows(3), monkeypatch=monkeypatch,
                   switch="0")
    info = _registry.source_info(src)
    assert info["reverse_index"] == "not_built"


def test_source_info_non_keyed_no_key(tmp_path):
    src = _PlainSrc(tmp_path)
    info = _registry.source_info(src)
    assert "reverse_index" not in info
    assert "reverse_index" not in json.dumps(info)


# ── R1a(#1052):mode="ip_host"(主机是 IP 的 URL → 那个地址)──

def _ip_host_rows(n, ip="200.14.250.72"):
    return [(f"http://{ip}/p{i}.bin", {"malware_name": None,
                                       "last_seen": None})
            for i in range(n)]


def test_ip_host_multi_source_merge_order_and_paging(tmp_path):
    """IPv4 正常查询:多源合并顺序(源序、源内规范键序)、翻页不重
    不漏、逐项等于 reference_index 的 ("ip_host", ip)。"""
    rows = [
        ("http://200.14.250.72/b.bin", {"malware_name": None,
                                        "last_seen": None}),
        ("http://200.14.250.72/a.bin",
         {"malware_name": "Mozi", "last_seen": "2026-01-01T00:00:00+00:00"}),
        ("http://200.14.250.72/c.bin",
         {"malware_name": "win.vidar", "last_seen": None}),
        ("http://[2001:db8::5]/x", {"malware_name": None, "last_seen": None}),
        ("a.example.com", {"malware_name": None, "last_seen": None}),
    ]
    src_a = _make_source(tmp_path, rows, name="srcA", filename="a.csv")
    src_b = _make_source(tmp_path, rows, name="srcB", filename="b.csv")
    _registry.install_sources([src_a, src_b])
    out = _rev("ip_host", "200.14.250.72", limit=2)
    assert out["status"] == "ok"
    assert out["total"] == 6          # 每源 3 条网址键 × 2 源
    ref = reference_index(rows)[("ip_host", "200.14.250.72")]
    want = (_flat_entries(ref, "srcA") + _flat_entries(ref, "srcB"))
    got = []
    offset = 0
    sizes = []
    while True:
        page = _rev("ip_host", "200.14.250.72", offset=offset, limit=2)
        if not page["items"]:
            break
        sizes.append(page["returned"])
        got.extend(_items(page))
        offset += page["returned"]
    assert sizes == [2, 2, 2]
    assert got == want
    # 跨源同键是预期(同一证据在两个源都见过),唯一性只在单源内成立
    assert len(set(k for _t, k, s, _l in got if s == "srcA")) == 3
    assert _rev("ip_host", "200.14.250.72", offset=6)["items"] == []


def test_ip_host_ipv6_uncompressed_uppercase_hits_same_entry(tmp_path):
    """读侧入口规范化:未压缩 / 大写 IPv6 查询命中同一压缩小写入口。"""
    rows = [("http://[2001:db8::1]/x", {"malware_name": None,
                                        "last_seen": None})]
    _install(tmp_path, rows)
    plain = _rev("ip_host", "2001:db8::1")
    for entry in ("2001:0DB8:0000:0000:0000:0000:0000:0001",
                  "2001:DB8::1"):
        out = _rev("ip_host", entry)
        assert (out["status"], out["total"], out["returned"]) == \
            ("ok", 1, 1), entry
        assert _items(out) == _items(plain) == \
            [("url", "http://[2001:db8::1]/x", "fakekeys", "")]


def test_ip_host_cap_5000_exact_ok(tmp_path):
    _install(tmp_path, _ip_host_rows(5000))
    out = _rev("ip_host", "200.14.250.72")
    assert (out["status"], out["total"], out["returned"]) == \
        ("ok", 5000, 200)
    seen = 0
    offset = 0
    while True:
        page = _rev("ip_host", "200.14.250.72", offset=offset, limit=200)
        if not page["items"]:
            break
        seen += page["returned"]
        offset += page["returned"]
    assert seen == 5000


def test_ip_host_cap_5001_blocked(tmp_path):
    _install(tmp_path, _ip_host_rows(5001))
    out = _rev("ip_host", "200.14.250.72")
    assert (out["status"], out["total"], out["returned"]) == \
        ("blocked", 5001, 0)
    assert out["items"] == []
    src_item = out["sources"][0]
    assert src_item["indexed"] is True and src_item["count"] == 5001


def test_ip_host_cap_blocked_reads_no_page(tmp_path, monkeypatch):
    _install(tmp_path, _ip_host_rows(5001))

    def _boom(*a, **k):
        raise AssertionError("read_entry_page must not be called when blocked")

    monkeypatch.setattr(_strkeys, "read_entry_page", _boom)
    out = _rev("ip_host", "200.14.250.72")     # 不抛即过
    assert out["status"] == "blocked"


def test_ip_host_cap_cross_source_sum_blocked(tmp_path):
    a = _make_source(tmp_path, _ip_host_rows(3000), name="srcA",
                     filename="a.csv")
    b = _make_source(tmp_path, _ip_host_rows(3000), name="srcB",
                     filename="b.csv")
    _registry.install_sources([a, b])
    out = _rev("ip_host", "200.14.250.72")
    assert (out["status"], out["total"]) == ("blocked", 6000)


def test_ip_host_exclude_removes_one_keeps_total(tmp_path):
    rows = _ip_host_rows(5)
    _install(tmp_path, rows)
    ref = reference_index(rows)[("ip_host", "200.14.250.72")]
    second = ref[1][1]
    out = _rev("ip_host", "200.14.250.72", exclude=second)
    assert out["total"] == 5
    assert out["returned"] == 4
    assert all(i["key"] != second for i in out["items"])


def test_ip_host_allowed_sources_scope(tmp_path):
    rows = _ip_host_rows(4)
    a = _make_source(tmp_path, rows, name="srcA", filename="a.csv")
    b = _make_source(tmp_path, _ip_host_rows(2), name="srcB",
                     filename="b.csv")
    _registry.install_sources([a, b])
    out = _rev("ip_host", "200.14.250.72",
               allowed_sources=frozenset({"srcA"}))
    assert out["total"] == 4
    assert [s["source"] for s in out["sources"]] == ["srcA"]
    assert {i["source"] for i in out["items"]} == {"srcA"}


def test_ip_host_not_built_and_partial(tmp_path, monkeypatch):
    # 开关关着建 → 未建(整表换成它一个,与 _install 同口径)
    a = _make_source(tmp_path, _ip_host_rows(2), name="srcA",
                     filename="a.csv", monkeypatch=monkeypatch, switch="0")
    _registry.install_sources([a])
    out = _rev("ip_host", "200.14.250.72")
    assert (out["status"], out["total"], out["returned"]) == \
        ("not_built", 0, 0)
    assert out["sources"] == [
        {"source": "srcA", "indexed": False, "reason": "not_built"}]
    # 一源建一源未建 → partial,已建那段照回(a 是开关关着建的;
    # 先把开关环境变量刪掉,b 才按缺省开关建)
    monkeypatch.delenv(_revindex.SWITCH_ENV, raising=False)
    b = _make_source(tmp_path, _ip_host_rows(2), name="srcB",
                     filename="b.csv")
    _registry.install_sources([a, b])
    out = _rev("ip_host", "200.14.250.72")
    assert out["status"] == "partial"
    assert out["total"] == 2
    by = {s["source"]: s for s in out["sources"]}
    assert by["srcB"]["indexed"] is True and by["srcB"]["count"] == 2
    assert by["srcA"] == {"source": "srcA", "indexed": False,
                          "reason": "not_built"}


def test_ip_host_no_psl_version_and_no_recheck(tmp_path, monkeypatch):
    """mode="ip_host" 不查 index_meta、不带 psl_version、不走 PSL 复核
    (这三件都只属于主域名模式)。"""
    rows = _ip_host_rows(3)
    _install(tmp_path, rows)

    def _boom(*a, **k):
        raise AssertionError("ip_host mode must not consult the PSL")

    monkeypatch.setattr(_psl, "registrable_domain", _boom)
    out = _rev("ip_host", "200.14.250.72")
    assert out["status"] == "ok"
    assert "psl_version" not in out
    assert "psl_version" not in out["sources"][0]
    assert out["returned"] == 3


@pytest.mark.parametrize("entry", ["not-an-ip", "", "example.com",
                                   "fe80::1%eth0"])
def test_ip_host_invalid_entry_valueerror(tmp_path, entry):
    _install(tmp_path, _ip_host_rows(2))
    with pytest.raises(ValueError):
        _rev("ip_host", entry)
