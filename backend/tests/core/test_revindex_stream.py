"""#1865 第③步(反查索引建索引改流式:两遍桶文件 + 单桶不整读)的
性质与守卫测试。

钉什么(一个用例只钉一件事):
- T1 性质:流式建索引(stage_keys 整体 / _build_reverse_index 直调)
  与参照模型(revindex_probe.reference_index 的独立读法 + 现行
  classify_rows + build_entries)逐键逐值相同、IndexStats 逐字段相等;
  同键多行名次各态(可解析高低、同名次取靠后、解析不了排最前)、
  ip_host 入口、bad_key 行(不经 stage_keys,直喂 _revindex 层)都有
  覆盖;
- 排序键等价:入口内按规范键码点序 == 按排序键 UTF-8 字节序。域名侧
  非 ASCII 串过 key_type_of 的门会被 punycode 化 / 落 bad_key,进不了
  条目,所以在排序键层钉等价;网址侧 normalize_url 对路径和查询串
  原样保留,http://x.example/路径 这样的非 ASCII 网址键会进条目,由
  直调对拍行集整行覆盖(T1,#1888 评审 P2-3 改准);
- T2 名次编码:_revindex.rank_of 的整数序 == build_entries 现行的
  (1, ts)/(0, None) 元组序;
- T3 缓存帽:ClassifyCache 满员挤最久没用、get 命中续命;
  classify_rows 在帽下输出与不缓存逐行相同;
- T4 工作目录与守卫:成功后暂存目录无 revindex.buckets/;截断的桶
  记录 → RuntimeError;MapFull 重试后索引仍等于参照模型。

参照模型不许 import 禁令只对 revindex_probe.reference_index 生效;本
文件的参照走 classify_rows + build_entries(#1865 第③步起它们就是
「留给测试的参照模型」,docstring 写明)。
"""
import json
import random
import sys
import os

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.dirname(
    os.path.abspath(__file__)))))

import lmdb
import pytest

import ipdb._revindex as _revindex
from ipdb import _strkeys
from tests.core.revindex_probe import (make_random_rows, open_readonly,
                                       reference_index, walk_index)
from tests.core.test_strkeys import _FakeSrc
from tests.core.test_strkeys_revindex import _active_env_dir


# ── 行集(在 make_random_rows 之外补任务书 T1 的名次各态)──────

def _ts_rows_for(seed, n=3000):
    """make_random_rows 之外加:同键 3–5 行 last_seen 各异;同键两行
    last_seen 相同(名次相同取靠后);同键一行不可解析 + 一行可解析;
    入口摘要首字节 < 8 的集中组(桶边界与跨事务)。"""
    rng = random.Random(seed)
    rows = list(make_random_rows(rng, n))
    rows += [("tie.example", {"malware_name": "fam.tie",
                              "last_seen": "2026-03-01T00:00:00+00:00"}),
             ("tie.example", {"malware_name": "fam.tie",
                              # 同一时刻的 naive 写法:名次相同 → 胜者 = 靠后一行,
                              # 两种写法的 last_seen 串不同,胜负可观测。
                              "last_seen": "2026-03-01T00:00:00"})]
    for i in range(4):
        rows.append((f"rank{seed}.example",
                     {"malware_name": "fam.rank",
                      "last_seen": f"2026-01-{i + 1:02d}T00:00:00+00:00"}))
    rows += [("unp.example", {"malware_name": "fam.unp",
                              "last_seen": "not-a-date"}),
             ("unp.example", {"malware_name": "fam.unp",
                              "last_seen": "2026-05-01T00:00:00Z"})]
    # 家族入口摘要首字节 < 8 的集中组:桶边界 + 同桶多入口。
    concentrated = []
    i = 0
    while len(concentrated) < 300:
        name = f"fam.c{i}"
        if _revindex.entry_digest("family", name)[0] < 8:
            concentrated.append((f"c{i}.example",
                                 {"malware_name": name,
                                  "last_seen": "2026-06-01T00:00:00Z"}))
        i += 1
    rows += concentrated
    return rows


def _direct_rows():
    """直喂 _revindex 层的行(不经 stage_keys):含认不出的键(bad_key)
    与非 ASCII 规范键(它们也落 bad_key,与参照一致)。"""
    rows = _ts_rows_for(7, 400)
    rows += [("not a key at all !!", {"malware_name": "fam.bad",
                                      "last_seen": ""}),
             ("a\x00b.example", {"malware_name": "fam.bad2"}),
             ("é.example", {"malware_name": "fam.bad3",
                            "last_seen": "2026-07-01T00:00:00Z"}),
             # 非 ASCII 网址键(normalize_url 对路径 / 查询串原样保留,
             # 不做百分号编码):能过键检查、进条目。同一家族两条、
             # last_seen 各异,入口内规范键序(UTF-8 字节序 == 码点序)
             # 在对拍里可观测(#1888 评审 P2-3)。
             ("http://x.example/路径?名=値", {"malware_name": "fam.url",
                                             "last_seen":
                                             "2026-08-01T00:00:00Z"}),
             ("http://x.example/路径", {"malware_name": "fam.url",
                                        "last_seen":
                                        "2026-08-02T00:00:00Z"})]
    return rows


# ── 参照比对帮手 ─────────────────────────────────────────

def _reference_entries(rows):
    """现行 classify_rows + build_entries 的输出(F1 的参照模型 b)。"""
    return _revindex.build_entries(_revindex.classify_rows(rows))


def _assert_index_matches(env, rows):
    """子库键值 == 参照模型 b(编码后逐字节)== 参照模型 a 的顺序化。"""
    entries, _stats = _reference_entries(rows)
    want = [(digest, _revindex.encode_value(item))
            for digest, items in entries for item in items]
    got = []
    for k, item in walk_index(env):
        got.append((k[:32], _revindex.encode_value(item)))
    assert got == want
    # 参照模型 a:独立手写读法,逐入口比(入口按摘要序、入口内按规范
    # 键序,与 walk_index 的键序一致)。
    ref = reference_index(rows)
    for digest, items in entries:
        first = items[0]
        assert [(it.key_type, it.key, it.last_seen) for it in items] \
            == ref.get((first.kind, first.name), []), \
            (first.kind, first.name)
    assert len(entries) == len(ref)


# ── T1:产物不变(stage_keys 整体;起点提交上就绿的基线)──────

@pytest.mark.parametrize("seed", range(5))
def test_stage_output_matches_reference_model(tmp_path, monkeypatch, seed):
    rows = _ts_rows_for(seed)
    src = _FakeSrc(tmp_path, rows)
    # 缩小事务,让入口跨事务(任务书 T1:证明桶边界和跨事务)。
    monkeypatch.setattr(_strkeys, "BATCH_ROWS", 50)
    staged = _strkeys.stage_keys(src)
    assert staged is not None and staged.reverse_index is not None
    staged.commit()
    _entries, stats = _reference_entries(rows)
    assert staged.reverse_index == stats
    env = open_readonly(_active_env_dir(_strkeys.keys_base(src)))
    try:
        _assert_index_matches(env, rows)
    finally:
        env.close()
    meta = json.loads(
        (staged.target / "revindex.json").read_text())
    assert meta["entries"] == stats.items
    # 成功路径:暂存目录里没有桶工作目录(T4 第一条)。
    assert not (staged.staging / _strkeys._REV_WORK).exists()


def test_format2_streaming_reverse_index_matches_reference(tmp_path):
    """格式 2 × 流式反查(#1888 评审 P2-2):同证据 200 行,写库规则
    判 value_format=2;stage_keys 流式建出的反查索引与现行逐条参照
    (classify_rows + build_entries)逐键逐值相同,IndexStats 相等。
    真数据 F2 的 epoch_diff 覆盖了这一层,这里把单测钉上。"""
    marker = "same-marker" * 24
    rows = [(f"k{i}.example",
             {"classification_type": "bot", "verdict": "malicious",
              "marker": marker}) for i in range(200)]
    src = _FakeSrc(tmp_path, rows)
    staged = _strkeys.stage_keys(src)
    assert staged is not None and staged.value_format == 2
    assert staged.reverse_index is not None
    staged.commit()
    _entries, stats = _reference_entries(rows)
    assert staged.reverse_index == stats
    env = open_readonly(_active_env_dir(_strkeys.keys_base(src)))
    try:
        _assert_index_matches(env, rows)
    finally:
        env.close()


def test_stream_direct_env_matches_reference_incl_bad_keys(tmp_path):
    """bad_key / 非 ASCII 规范键不经 stage_keys(stage_keys 会拒),直调
    _build_reverse_index 与参照模型比;行集里另有非 ASCII 路径的网址键
    (normalize_url 原样保留路径,会进条目)。"""
    rows = _direct_rows()
    env = lmdb.open(str(tmp_path / "env"), map_size=1 << 26, subdir=True,
                    writemap=False, sync=False, metasync=False, max_dbs=1)
    try:
        stats = _strkeys._build_reverse_index(env, iter(rows), "streamtest")
        _entries, ref_stats = _reference_entries(rows)
        assert stats == ref_stats
        _assert_index_matches(env, rows)
    finally:
        env.close()


def test_utf8_sortkey_order_matches_codepoint_order():
    """排序键 = 摘要 + 规范键 UTF-8:同一入口内按排序键字节排 == 按规范
    键码点排(UTF-8 保持码点序)。域名键过 key_type_of 的门会被
    punycode 化,非 ASCII 串进不了条目,等价在排序键层钉;网址键的
    路径 / 查询串 normalize_url 原样保留,非 ASCII 网址键会进条目,
    整行等价由 test_stream_direct_env_matches_reference_incl_bad_keys
    的行集覆盖(两处钉法合起来 = T1 的「真实行里放非 ASCII 规范键」)。"""
    names = ["a.example", "ab.example", "z.example",
             "é.example", "ü.example", "中.example"]
    urls = ["http://x.example/路径?名=値", "http://x.example/路径",
            "http://x.example/a", "http://x.example/中"]
    digest = b"\x01" * 32
    pairs = ([(digest + n.encode("utf-8"), n) for n in names]
             + [(digest + u.encode("utf-8"), u) for u in urls])
    by_bytes = [n for _k, n in sorted(pairs, key=lambda t: t[0])]
    assert by_bytes == sorted(names + urls)
    # 顺带:非 ASCII 域名键在归类层落 bad_key(进不了条目,所以域名侧
    # 等价性只需在排序键层成立);非 ASCII 网址键过键检查、判成 url。
    assert _revindex.key_type_of("é.example") is None
    assert _revindex.key_type_of("http://x.example/路径") == "url"


# ── T2:名次编码等价(R1a)────────────────────────────────

_LAST_SEEN_SAMPLES = [
    "2026-01-01T00:00:00+00:00",          # 可解析带时区
    "2026-01-01T00:00:00",                # 可解析 naive(当 UTC)
    "2026-02-01T00:00:00Z",               # Z 后缀
    "not-a-date",                         # 不可解析
    "",                                   # 空串
    None,                                 # 非串
    "9999-12-31T23:59:59.999999+00:00",   # 微秒数超 2^53 区
    "9999-12-31T23:59:59.999998+00:00",   # 与上一条差 1 微秒
    "1969-12-31T23:59:59.999999+00:00",   # 1970 前一微秒
    "1970-01-01T00:00:00Z",               # 1970 起点
]


def _tuple_rank(last_seen):
    ts = _revindex._logodds.parse_ts(last_seen)
    return (1, ts) if ts is not None else (0, None)


def test_rank_of_matches_tuple_order():
    for a in _LAST_SEEN_SAMPLES:
        for b in _LAST_SEEN_SAMPLES:
            ra, rb = _revindex.rank_of(a), _revindex.rank_of(b)
            ta, tb = _tuple_rank(a), _tuple_rank(b)
            assert (ra < rb) == (ta < tb), (a, b)
            assert (ra == rb) == (ta == tb), (a, b)
    # 名次相等必须成立:同一时刻的带时区串与 naive 串。
    assert _revindex.rank_of("2026-01-01T00:00:00+00:00") == \
        _revindex.rank_of("2026-01-01T00:00:00")
    assert _revindex.rank_of("not-a-date") == _revindex.RANK_UNPARSED


# ── T3:缓存帽(R2)───────────────────────────────────────

def test_classify_cache_is_bounded():
    cache = _revindex.ClassifyCache(3)
    for k in ("a", "b", "c", "d", "e"):
        cache[k] = ("v", k)
    assert len(cache) == 3
    assert cache.get("a") is None and cache.get("b") is None   # 最早的被挤
    assert cache.get("c") == ("v", "c")
    # get 命中续命:塞 a b c → get("a") → 塞 d → 被挤的是 b。
    cache2 = _revindex.ClassifyCache(3)
    for k in ("a", "b", "c"):
        cache2[k] = k
    cache2.get("a")
    cache2["d"] = "d"
    assert cache2.get("b") is None
    assert cache2.get("a") == "a" and cache2.get("c") == "c" \
        and cache2.get("d") == "d"


def test_classify_rows_output_bounded_and_equal(monkeypatch):
    monkeypatch.setattr(_revindex, "CLASSIFY_CACHE_MAX", 50)
    rng = random.Random(4242)
    rows = make_random_rows(rng, 1000)
    # 类是公开名,可替换:记下 classify_rows 内部建的缓存实例。
    instances = []
    real_cls = _revindex.ClassifyCache

    class _Spy(real_cls):
        def __init__(self, *a, **kw):
            super().__init__(*a, **kw)
            instances.append(self)

    monkeypatch.setattr(_revindex, "ClassifyCache", _Spy)
    got = _revindex.classify_rows(rows)
    assert instances and len(instances[0]) <= 50
    assert got == [_revindex.classify_row(c, e) for c, e in rows]


# ── T4:工作目录、截断记录、MapFull 重试 ─────────────────

_COUNTER_KEYS = (
    "rows", "family_rows", "no_name", "excluded", "bad_name",
    "bad_key", "domain_rows", "hash_rows", "ip_host", "numeric_host",
    "no_domain", "ip_host_rows", "ip_host_scoped", "entries",
    "family_entries", "domain_entries", "ip_host_entries", "items",
    "family_items", "domain_items", "ip_host_items")


def _zero_counters():
    return {k: 0 for k in _COUNTER_KEYS}


def test_truncated_revindex_bucket_record(tmp_path):
    rng = random.Random(99)
    rows = make_random_rows(rng, 40)
    work = tmp_path / _strkeys._REV_WORK
    _strkeys._rev_pass1(iter(rows), work, _zero_counters())
    victim = max(work.iterdir(), key=lambda p: p.stat().st_size)
    raw = victim.read_bytes()
    victim.write_bytes(raw[:-5])
    with pytest.raises(RuntimeError, match="truncated revindex bucket"):
        _strkeys._read_rev_bucket_table(victim)


def test_map_full_during_stream_index_grows_and_matches_reference(
        tmp_path, monkeypatch):
    """MapFull 重试后(整批重试 = 生成器重进新桶)胜者与值仍对。照
    test_g5_map_full_during_index_grows_and_retries 的办法压低估算常数。"""
    monkeypatch.setattr(_strkeys, "MAP_SIZE_START", 90112)
    monkeypatch.setattr(_strkeys, "MAP_HEADROOM", 0.001)
    monkeypatch.setattr(_strkeys, "IDX_BYTES_PER_ROW", 0)
    grown: list[int] = []
    real_open = lmdb.open

    class _RecordingEnv:
        def __init__(self, env):
            self._env = env

        def set_mapsize(self, size):
            grown.append(size)
            return self._env.set_mapsize(size)

        def __getattr__(self, name):
            return getattr(self._env, name)

    def _spy_open(path, **kw):
        return _RecordingEnv(real_open(path, **kw))

    monkeypatch.setattr(lmdb, "open", _spy_open)
    rows = _ts_rows_for(3)
    src = _FakeSrc(tmp_path, rows)
    staged = _strkeys.stage_keys(src)
    assert staged is not None
    assert staged.reverse_index is not None
    assert grown, "估算被压到下限仍没写满(_grow_map 从未发生?)"
    staged.commit()
    env = open_readonly(_active_env_dir(_strkeys.keys_base(src)))
    try:
        _assert_index_matches(env, rows)
    finally:
        env.close()
