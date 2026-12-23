# backend/tests/eval/test_keyed_evidence.py
"""域名 / 网址 / 文件哈希的证据读数算法测试(#1012 E0/E1;任务书 §4 手算样本逐字钉)。

三个源(类型 domain)手算样本:A={k1,k2,k3} B={k2,k3,k4,k5} C={k3,k6},
A、B 同运营方(k1…k6 = k1.example…k6.example)。全部假源 + 真实
stage_keys 落库,零真数据目录。"""

import json
from datetime import datetime, timezone
from pathlib import Path
from types import SimpleNamespace

import pytest

from ipdb._eval import keyed_evidence as ke
from ipdb._eval.exclusive import ControlAbort
from ipdb._strkeys import stage_keys
from tests.core.test_strkeys import _FakeSrc

NOW = 1767225600          # 2026-01-01 00:00:00 UTC,epoch 秒(P2-5)

_AB_GROUPS = (("A", "B"),)


class _Reg:
    """pool_sources 吃的注册表桩(只提供 enabled_sources)。"""

    def __init__(self, sources):
        self._s = sources

    def enabled_sources(self):
        return self._s


@pytest.fixture()
def _ab_groups(monkeypatch):
    """手工样本用 A/B 当同运营方(真表是 threatfox/urlhaus,不碰真源名)。
    显式夹具而非 autouse:T3/T4/守卫用例走真表,M1(清空真表)要红在
    那几条上,不能被这里的 monkeypatch 盖住。"""
    # #1059 起常量换函数:夹具改探函数(消费侧全走 same_operator_groups())
    monkeypatch.setattr(ke, "same_operator_groups", lambda: _AB_GROUPS,
                        raising=False)


def _ev(verdict="malicious", first_seen=None, ctype="c2-server"):
    d = {"classification_type": ctype, "verdict": verdict,
         "reliability": 0.5}
    if first_seen is not None:
        d["first_seen"] = first_seen
    return d


def _make_src(dir_path, name, rows):
    """建一个带证据索引的假源(stage_keys + commit 走真提交路径)。"""
    dir_path = Path(dir_path)
    dir_path.mkdir(parents=True, exist_ok=True)
    src = _FakeSrc(dir_path, rows=rows)
    src.name = name
    src.filename = f"{name}.csv"
    from ipdb import _strkeys
    src.keys_base = _strkeys.keys_base(src)   # _FakeSrc 不是 SourceBase,补属性
    staged = stage_keys(src)
    assert staged is not None
    staged.commit()
    return src


def _sample_sources(tmp_path, names=("A", "B", "C")):
    """手算样本:names[0]={k1,k2,k3} names[1]={k2,k3,k4,k5}
    names[2]={k3,k6}(全指控行)。每键带真实首见时间戳(P1-6:
    T17 固定 --asof 下才能真测到时钟隔离,MF-5 要同时红在 T12 与
    T17;没首见的样本 ages 全空、变异不可见)。"""
    na, nb, nc = names
    k = lambda i: f"k{i}.example"
    a = _make_src(tmp_path / "a", na,
                  [(k(i), _ev(first_seen=_iso(NOW - i * 86400)))
                   for i in (1, 2, 3)])
    b = _make_src(tmp_path / "b", nb,
                  [(k(i), _ev(first_seen=_iso(NOW - i * 86400)))
                   for i in (2, 3, 4, 5)])
    c = _make_src(tmp_path / "c", nc,
                  [(k(i), _ev(first_seen=_iso(NOW - i * 86400)))
                   for i in (3, 6)])
    return [a, b, c]


def _row(res, source, kind="domain"):
    return next(r for r in res["rows"]
                if r["source"] == source and r["kind"] == kind)


def _ov(row, other):
    return next(o for o in row["overlap"] if o["other"] == other)


def approx(x, y):
    assert x == pytest.approx(y)


# ── 重合(§3.3)───────────────────────────────────────────────

def test_t1_overlap_matrix(tmp_path, _ab_groups):
    a, b, c = _sample_sources(tmp_path)
    d = _make_src(tmp_path / "d", "D", [("d7.example", _ev())])
    res = ke.build_scorecard(ke.collect_pool([a, b, c, d]), now=NOW)
    ra = _row(res, "A")
    ab, ac, ad = _ov(ra, "B"), _ov(ra, "C"), _ov(ra, "D")
    assert (ab["shared"], ad["shared"]) == (2, 0)      # 相交为 0 也列
    approx(ab["of_this"], 2 / 3)
    approx(ab["of_other"], 2 / 4)
    approx(ab["coefficient"], 2 / 3)
    assert ac["shared"] == 1
    approx(ac["of_this"], 1 / 3)
    approx(ac["of_other"], 1 / 2)
    approx(ac["coefficient"], 1 / 2)
    rb, rc = _row(res, "B"), _row(res, "C")
    assert _ov(rb, "C")["shared"] == 1
    approx(_ov(rb, "C")["of_this"], 1 / 4)
    approx(_ov(rb, "C")["of_other"], 1 / 2)
    approx(_ov(rb, "C")["coefficient"], 1 / 2)
    assert _ov(rc, "A")["shared"] == 1                 # C 行同样的数


def test_t2_exclusive_and_dedup_denominator(tmp_path, _ab_groups):
    a, b, c = _sample_sources(tmp_path)
    res = ke.build_scorecard(ke.collect_pool([a, b, c]), now=NOW)
    assert (_row(res, "A")["exclusive_keys"], _row(res, "A")["keys"]) == (1, 3)
    approx(_row(res, "A")["exclusive_rate"], 1 / 3)
    approx(_row(res, "B")["exclusive_rate"], 2 / 4)
    approx(_row(res, "C")["exclusive_rate"], 1 / 2)
    # B 的 k2 再加 9 行重复指控证据:分母是不同键,不是行,读数不变
    b2 = _make_src(tmp_path / "b2", "B2",
                   [(f"k{i}.example", _ev()) for i in (2, 3, 4, 5)]
                   + [("k2.example", _ev())] * 9)
    res2 = ke.build_scorecard(ke.collect_pool([a, b2, c]), now=NOW)
    r = _row(res2, "B2")
    assert r["keys"] == 4 and r["rows"] == 13
    approx(r["exclusive_rate"], 2 / 4)


def test_t3_exclusive_merged(tmp_path):
    # 真表(threatfox+urlhaus 一家)上跑:M1(清空 SAME_OPERATOR_GROUPS)
    # 要红在这条——归并率退回逐源率
    a, b, c = _sample_sources(tmp_path, names=("threatfox", "urlhaus", "C"))
    res = ke.build_scorecard(ke.collect_pool([a, b, c]), now=NOW)
    approx(_row(res, "threatfox")["exclusive_rate_merged"], 2 / 3)
    approx(_row(res, "urlhaus")["exclusive_rate_merged"], 3 / 4)
    approx(_row(res, "C")["exclusive_rate_merged"], 1 / 2)


def test_t4_overlap_by_operator(tmp_path):
    a, b, c = _sample_sources(tmp_path, names=("threatfox", "urlhaus", "C"))
    res = ke.build_scorecard(ke.collect_pool([a, b, c]), now=NOW)
    pairs = {(p["a"], p["b"]): p for p in res["overlap_by_operator"]}
    assert ("C", "malwarebazaar+threatfox+urlhaus") in pairs  # #1461 malwarebazaar 并入 abuse.ch 组
    p = pairs[("C", "malwarebazaar+threatfox+urlhaus")]
    assert p["shared"] == 1
    approx(p["of_a"], 1 / 2)   # a=C:{k3,k6} 里 shared 1 个
    approx(p["of_b"], 1 / 5)   # b=threatfox+urlhaus:{k1..k5} 里 shared 1 个
    approx(p["coefficient"], 1 / 2)


def test_t5_drop_one_source(tmp_path, _ab_groups):
    a, b, _c = _sample_sources(tmp_path)
    res = ke.build_scorecard(ke.collect_pool([a, b]), now=NOW)
    ra, rb = _row(res, "A"), _row(res, "B")
    approx(ra["exclusive_rate"], 1 / 3)
    approx(ra["exclusive_rate_merged"], 1.0)       # 只剩一家运营方
    approx(rb["exclusive_rate"], 2 / 4)
    approx(rb["exclusive_rate_merged"], 1.0)
    assert ra["keys"] == 3 and rb["keys"] == 4
    assert [o["other"] for o in ra["overlap"]] == ["B"]   # C 有关行消失


def test_t6_single_operator_merged_rate_is_one(tmp_path, monkeypatch):
    a, b, c = _sample_sources(tmp_path)
    monkeypatch.setattr(ke, "same_operator_groups",
                        lambda: (("A", "B", "C"),), raising=False)
    res = ke.build_scorecard(ke.collect_pool([a, b, c]), now=NOW)
    for r in res["rows"]:
        assert r["exclusive_rate_merged"] == 1.0    # 1.0,不是 null


def test_t7_kinds_separated(tmp_path):
    src = _make_src(tmp_path, "MIX", [
        ("mix.example", _ev()),
        ("http://mix.example/p", _ev()),
        ("sha256:" + "a" * 64, _ev()),
    ])
    res = ke.build_scorecard(ke.collect_pool([src]), now=NOW)
    kinds = sorted(r["kind"] for r in res["rows"])
    assert kinds == ["domain", "sha256", "url"]
    dom = _row(res, "MIX", "domain")
    assert dom["keys"] == 1 and dom["overlap"] == []   # 网址条目不进域名行


# ── 良性清单(§3.5)───────────────────────────────────────────

def _fake_lists(**overrides):
    """假清单,按包内清单名取(与 default_benign_loader 同形状);
    overrides 用短名,值 = 条目列表。"""
    vals = {
        "tranco": ["githubusercontent.com", "github.com"],
        "bank": [".Bank.Example"],
        "university": ["mit.edu"],
        "security_vendor_blog": [],
        "public_dns_hostname": ["DNS.Google"],
        "benign_files": [], "often_false_positive": [],
        "florian_roth": [], "eicar": [],
    }
    vals.update(overrides)
    return {ke.BENIGN_LIST_PACKAGE_NAMES[short]:
            SimpleNamespace(list=list(v), version=1)
            for short, v in vals.items()}


def test_t8_url_benign_denominators(tmp_path):
    keys = [
        "http://203.0.113.5/x", "http://203.0.113.6/y",   # 主机是 IP
        "http://x.ck/z",          # 算不出主域名(公共后缀 *.ck)
        "http://bank.example/a", "http://notbank.example/b",
    ]
    lists = ke.load_benign_lists(loader=lambda: _fake_lists())
    block = ke.benign_for_keys("url", keys, lists)
    assert block["checked"] == 2
    assert block["host_is_ip"] == 2
    assert block["host_no_domain"] == 1
    assert block["any"] == 1


def test_t9_benign_match_semantics():
    keys = ["x.bank.example", "bank.example", "notbank.example",
            "raw.githubusercontent.com", "dns.google", "evil.dns.google",
            "sub.mit.edu"]
    lists = ke.load_benign_lists(loader=lambda: _fake_lists())
    b = ke.benign_for_keys("domain", keys, lists)
    assert b["hits"]["bank"] == 2        # 相等或子域都命中
    assert b["hits"]["tranco"] == 1
    assert b["hits"]["public_dns_hostname"] == 1
    assert b["hits"]["university"] == 1
    assert b["any"] == 5
    assert b["any_via_parent"] == 1      # raw.githubusercontent.com 经父级
    # P1-7 裁决:经父级命中逐清单可读(tranco 1,其余后缀比法清单 0)
    assert b["hits_via_parent"] == {"bank": 0, "security_vendor_blog": 0,
                                    "tranco": 1}
    assert b["registrable_unknown"] == 0 and b["checked"] == 7


def test_t10_benign_list_missing_or_broken():
    full = _fake_lists()
    del full[ke.BENIGN_LIST_PACKAGE_NAMES["bank"]]     # 少一份清单
    lists = ke.load_benign_lists(loader=lambda: full)
    assert lists["missing"] == ["bank"]
    b = ke.benign_for_keys(
        "domain", ["bank.example", "raw.githubusercontent.com"], lists)
    assert b["hits"]["bank"] is None                   # 没量 = null,不是 0
    assert b["any"] == 1                               # 其余清单照常算

    def boom():
        raise RuntimeError("no package")
    broken = ke.load_benign_lists(loader=boom)
    assert broken["error"] and "加载失败" in broken["error"]
    assert ke.benign_for_keys("domain", ["bank.example"], broken) is None


def test_t11_real_warninglists_load():
    lists = ke.load_benign_lists()
    if lists["error"]:
        pytest.skip(f"真包 pymispwarninglists 加载不到:{lists['error']}")
    assert not lists["error"]
    for short in ke.BENIGN_LIST_PACKAGE_NAMES:
        assert short in lists["versions"]
        assert lists["versions"][short] is not None
    # 脚注②写死了「Tranco 榜单是 2025-01-15 的版本」(#1439);包升级
    # 版本变了就红了——红了就改脚注②里 Tranco 的日期。
    assert lists["versions"]["tranco"] == 20250115


# ── 时效(§3.6)───────────────────────────────────────────────

def _iso(ts):
    return datetime.fromtimestamp(ts, tz=timezone.utc).strftime(
        "%Y-%m-%dT%H:%M:%S")


def test_t12_first_seen_distribution(tmp_path):
    rows = [(f"f{i}.example", _ev(first_seen=_iso(NOW - i * 86400)))
            for i in (10, 20, 30, 40)]
    rows.append(("bad.example", _ev(first_seen="not-a-date")))
    src = _make_src(tmp_path, "FS", rows)
    res = ke.build_scorecard(ke.collect_pool([src]), now=NOW)
    fs = _row(res, "FS")["first_seen_days"]
    assert fs["n"] == 4 and fs["unparsed"] == 1
    assert fs["p10"] == 10.0 and fs["median"] == 30.0 and fs["p90"] == 40.0

    src0 = _make_src(tmp_path / "fs0", "FS0",
                     [("z.example", _ev(first_seen="garbage"))])
    res0 = ke.build_scorecard(ke.collect_pool([src0]), now=NOW)
    fs0 = _row(res0, "FS0")["first_seen_days"]
    assert fs0["n"] == 0 and fs0["median"] is None


def test_t13_first_listed(tmp_path):
    rows_b = [("s1.example", _ev(first_seen=_iso(NOW))),
              ("s1.example", _ev(first_seen=_iso(NOW - 2 * 86400))),  # 同键多行
              ("s2.example", _ev(first_seen=_iso(NOW - 5 * 86400)))]
    rows_a = [("s1.example", _ev(first_seen=_iso(NOW - 7 * 86400))),   # 早 5 天
              ("s2.example", _ev(first_seen=_iso(NOW)))]               # 晚 5 天
    a = _make_src(tmp_path / "fla", "FA", rows_a)
    b = _make_src(tmp_path / "flb", "FB", rows_b)
    res = ke.build_scorecard(ke.collect_pool([a, b]), now=NOW)
    fl = next(x for x in res["first_listed"]
              if (x["a"], x["b"]) == ("FA", "FB"))
    assert fl["shared"] == 2
    assert fl["a_earlier_or_same"] == 1 and fl["b_earlier"] == 1
    assert fl["delta_median"] == 5.0        # 升序 [-5, 5],下标 2//2 = 1
    assert fl["unparsed"] == 0


# ── 对账(§3.1)───────────────────────────────────────────────

def test_t14_reconcile_incomplete(tmp_path, monkeypatch):
    src = _make_src(tmp_path, "RC",
                    [(f"r{i}.example", _ev()) for i in range(3)])
    extra = "r9.example"

    def four_rows():
        yield from ([(f"r{i}.example", _ev()) for i in range(3)]
                    + [(extra, _ev())])
    monkeypatch.setattr(src, "harvest_keys", four_rows)
    states = ke.collect_pool([src])
    st = states[0]
    assert st["reconcile"] == "incomplete"
    assert "raw +1" in st["reconcile_note"]
    assert st["only_in_raw"] == 1
    assert st["only_in_raw_sample"] == [extra]
    res = ke.build_scorecard(states, now=NOW)      # 读数照常出,不抛
    assert _row(res, "RC")["keys"] == 3


def test_t15_reconcile_states(tmp_path):
    rows = [(f"q{i}.example", _ev()) for i in range(5)]
    src = _make_src(tmp_path, "QS", rows)
    from ipdb._sources import _lmdb
    base = src.keys_base
    count = int(_lmdb.count_path(base).read_text().strip())
    # ①反查子库开着建库:主库 entries == count + 1(b"revindex" 登记记录),
    # 扫出的 index_rows == .count,状态 complete,不抛
    # (P1-6:只经 _lmdb.open_env_read 开,不自己 lmdb.open、不 close,
    # 坑 8)
    epoch = _lmdb.read_ptr(base)
    env = _lmdb.open_env_read(_lmdb.env_dir(base, epoch))
    # T1866-b:格式 2 纪元多一个 templates 子库登记键(#1883 评审 P2-7:
    # 按格式钉死总数——恰多两条(fmt 2,revindex + templates 登记键)或
    # 恰多一条(fmt 1,只有 revindex),不再拿主库现数自证恒等)
    fmt2 = json.loads(
        (_lmdb.env_dir(base, epoch) / "keys_meta.json").read_text()
    ).get("value_format") == 2
    assert env.stat()["entries"] == count + (2 if fmt2 else 1)
    st = ke.collect_pool([src])[0]
    assert st["index_rows"] == count and st["recount_rows"] == count
    assert st["reconcile"] == "complete"
    # #1402 第 4 条:key_index_rows = 证据索引 .count(与 count_file 同);
    # _FakeSrc 没有 _lmdb_base 属性 → ip_keys 记 None(没量,不冒充 0;
    # 回修 P1-1:原钉 0 是把「没建库」和「空库」混在一起)。
    assert st["key_index_rows"] == st["count_file"] == count
    assert st["ip_keys"] is None
    # ②删原始文件 → raw_missing
    src._path.unlink()
    assert ke.collect_pool([src])[0]["reconcile"] == "raw_missing"
    # ③删 .ptr → no_index
    _lmdb.ptr_path(base).unlink()
    st3 = ke.collect_pool([src])[0]
    assert st3["reconcile"] == "no_index"
    assert st3["index_rows"] is None and st3["kinds"] == {}
    # ④.ptr 指向不存在的纪元目录 → unreadable
    _lmdb.ptr_path(base).write_text("999\n")
    assert ke.collect_pool([src])[0]["reconcile"] == "unreadable"


def test_collect_pool_ip_keys_reads_ip_count(tmp_path):
    """#1402 第 4 条 + 回修 P1-1/P2-2:ip_keys 读 IP 库
    <数据文件名>.lmdb 的 .count(路径走 _lmdb.count_path,不自己拼)
    加上 .v6.lmdb 的 .count;count 文件缺 → None(没量,不冒充 0);
    源类声明 ip_rows = False(#1071)→ 0(声明,不是读数);
    key_index_rows 恒 = 证据索引 .count(即 count_file)。"""
    from ipdb._sources import _lmdb
    src = _make_src(tmp_path / "ipk", "IPK",
                    [(f"k{i}.example", _ev()) for i in range(3)])
    ip_base = tmp_path / "ipk" / "IPK.csv.lmdb"
    src._lmdb_base = ip_base
    # count 文件缺 → None
    assert ke.collect_pool([src])[0]["ip_keys"] is None
    _lmdb.count_path(ip_base).write_text("1234\n")
    st = ke.collect_pool([src])[0]
    assert st["ip_keys"] == 1234
    assert st["key_index_rows"] == st["count_file"]
    # P2-2:v6 族 .count 存在则相加(v4 1234 + v6 10 = 1244)
    ip6_base = tmp_path / "ipk" / "IPK.csv.v6.lmdb"
    src._lmdb6_base = ip6_base
    _lmdb.count_path(ip6_base).write_text("10\n")
    assert ke.collect_pool([src])[0]["ip_keys"] == 1244
    # v6 count 文件存在但不可读 → None(没量,不冒充部分和)
    _lmdb.count_path(ip6_base).write_text("not-a-number\n")
    assert ke.collect_pool([src])[0]["ip_keys"] is None
    _lmdb.count_path(ip6_base).write_text("10\n")
    # P1-1:源类声明 ip_rows = False → 0(声明;netapi_domains 即此类)
    src.ip_rows = False
    assert ke.collect_pool([src])[0]["ip_keys"] == 0
    del src.ip_rows
    # 记分卡 sources 段透传两个计数(E3「IP 占比」吃这份 JSON)
    res = ke.build_scorecard([st], now=NOW)
    s0 = res["sources"][0]
    assert s0["ip_keys"] == 1234 and s0["key_index_rows"] == s0["count_file"]


def test_t16_no_keystore_empty_rows():
    ghost = SimpleNamespace(
        name="ghost", has_keys=True,
        keys_base=Path("/nonexistent-e0e1/ghost.csv.strkeys.lmdb"))
    states = ke.collect_pool([ghost])
    assert states[0]["reconcile"] == "no_index"
    res = ke.build_scorecard(states, now=NOW)
    assert res["rows"] == []


def test_t17_rerun_byte_identical(tmp_path, monkeypatch):
    a, b, c = _sample_sources(tmp_path)
    states = ke.collect_pool([a, b, c])
    dumps = lambda r: json.dumps(r, ensure_ascii=False)
    assert dumps(ke.build_scorecard(states, now=NOW)) == \
        dumps(ke.build_scorecard(states, now=NOW))
    # time.time 换成两次返回不同值的函数:显式 asof 下输出逐字节相同
    # (缺省时钟只进 asof 一个字段,不再渗进任何读数)
    seq = iter([100.0, 200.0, 300.0, 400.0])
    monkeypatch.setattr(ke.time, "time", lambda: next(seq))
    loader = lambda: _fake_lists()
    r3 = ke.run_scorecard(_Reg([a, b, c]), asof=NOW, benign_loader=loader)
    r4 = ke.run_scorecard(_Reg([a, b, c]), asof=NOW, benign_loader=loader)
    assert dumps(r3) == dumps(r4)


# ── E0 探针(§3.9)────────────────────────────────────────────

def test_t18_extract_keyed_feed():
    text = ("# 注释里有个 example.org\n"
            "EXAMPLE.COM.\n"
            "http://example.com:80/p?x#f\n"
            + "b" * 64 + "\n"
            + "md5:" + "c" * 32 + "\n"
            "203.0.113.9 203.0.113.0/24\n"
            "example.com/path\n")
    kinds, ip_tokens = ke.extract_keyed_feed(text)
    assert kinds["domain"] == ["example.com"]        # 大写、尾点 → 规范形
    assert kinds["url"] == ["http://example.com/p?x#f"]   # 缺省端口去掉
    assert kinds["sha256"] == ["sha256:" + "b" * 64]
    assert kinds["md5"] == ["md5:" + "c" * 32]
    assert ip_tokens == 2                            # IPv4 + CIDR
    assert "example.com/path" not in kinds.get("domain", []) and \
        "example.com/path" not in kinds.get("url", [])


def _probe_reg(dir_path):
    """B 点名 50 个候选键 + 20 个对照键。返回 (reg桩, 候选键, 对照键)。"""
    feed_keys = [f"feed{i}.example" for i in range(50)]
    pool_keys = [f"pool{i}.example" for i in range(20)]
    rows = [(k, _ev()) for k in feed_keys] + [(k, _ev()) for k in pool_keys]
    src = _make_src(dir_path, "PB", rows)
    return _Reg([src]), feed_keys, pool_keys


def _feed_file(dir_path, keys):
    dir_path = Path(dir_path)
    dir_path.mkdir(parents=True, exist_ok=True)
    p = dir_path / "feed.txt"
    p.write_text("\n".join(keys) + "\n", encoding="utf-8")
    return p


def test_t19_probe_full_and_readings(tmp_path):
    """§1.7(#1886):100 键 ≤ 2401 全量口径——seed 不参与键选取,
    换 seed 读数逐字段相同;margin = 0(无抽样误差)。"""
    reg, feed_keys, pool_keys = _probe_reg(tmp_path / "pr1")
    control = {"domain": pool_keys}
    feed = _feed_file(tmp_path / "pr1f",
                      feed_keys + [f"made{i}.example" for i in range(50)])
    r1 = ke.run_overlap_probe(reg, feed, seed=7, control=control)
    d = r1["kinds"]["domain"]
    assert (d["feed_keys"], d["sampled"]) == (100, 100)
    assert d["method"] == "full"
    assert d["exclusive"] == 50
    assert d["exclusive_rate"] == pytest.approx(0.5)
    assert d["exclusive_rate_margin"] == 0.0
    assert d["coverage_sources"] == {"PB": 50}
    assert d["control"]["hits"] == 20 and d["control"]["required"] == 18
    r2 = ke.run_overlap_probe(reg, feed, seed=7, control=control)
    assert r1["kinds"]["domain"] == r2["kinds"]["domain"]   # 同 seed 同序
    r3 = ke.run_overlap_probe(reg, feed, seed=8, control=control)
    assert r1["kinds"]["domain"] == r3["kinds"]["domain"]   # 全量口径,seed 无关


def test_probe_excludes_self_materialized_candidate(tmp_path):
    """#1539:候选已物化进池时,缺省排除自身 → 独占率与不在池内时
    相同;exclude_self=False(= --include-self)保留旧行为,候选键全
    被自身盖住、独占读成 0(#1449 phishunt 判例)。变异证红:去掉
    排除 → 本测红。"""
    pool_keys = [f"pool{i}.example" for i in range(20)]
    feed_keys = [f"feed{i}.example" for i in range(50)]
    pb = _make_src(tmp_path / "ps_pb", "PB",
                   [(k, _ev()) for k in pool_keys])   # 只收对照键
    reg = _Reg([pb])
    # 候选自身物化件:源名 = feed 文件名(feed.txt),收全部候选键
    self_src = _make_src(tmp_path / "ps_self", "feed.txt",
                         [(k, _ev()) for k in feed_keys])
    reg_self = _Reg([pb, self_src])
    feed = _feed_file(tmp_path / "psf", feed_keys)
    control = {"domain": pool_keys}
    clean = ke.run_overlap_probe(reg, feed, seed=7, control=control)
    r = ke.run_overlap_probe(reg_self, feed, seed=7, control=control)
    assert r["excluded_self"] == ["feed.txt"]
    # 候选在池内(缺省排除)与不在池内:重合 / 独占读数逐字段相同
    # (评审 P3-5:pool / pool_status 按设计不同,不在此断言内)
    assert r["kinds"] == clean["kinds"]
    assert "feed.txt" not in r["pool"]
    assert "已排除自身: feed.txt" in ke.overlap_text(r)
    # 旧行为(不排除):候选键全被自身盖住,独占读成 0(#1449 判例形态)
    old = ke.run_overlap_probe(reg_self, feed, seed=7, control=control,
                               exclude_self=False)
    assert old["excluded_self"] == []
    assert old["kinds"]["domain"]["exclusive"] == 0
    assert old["kinds"]["domain"]["coverage_sources"] == {"feed.txt": 50}
    # 对照闸吃全池:恰好只有候选自己覆盖的对照键不把闸误杀(8 键门槛
    # 8;缩池口径命中 7 会退 2,全池口径命中 8 放行;selfonly.example
    # 只在候选自身的物化件里)
    self_src2 = _make_src(tmp_path / "ps_self2", "feed.txt",
                          [(k, _ev()) for k in feed_keys]
                          + [("selfonly.example", _ev())])
    reg_self2 = _Reg([pb, self_src2])
    gate_ctl = {"domain": pool_keys[:7] + ["selfonly.example"]}
    feed3 = _feed_file(tmp_path / "psf3", feed_keys)
    r2 = ke.run_overlap_probe(reg_self2, feed3, seed=7, control=gate_ctl)
    assert r2["kinds"]["domain"]["control"]["hits"] == 8
    assert r2["excluded_self"] == ["feed.txt"]
    assert r2["kinds"]["domain"]["exclusive"] == 50


def test_probe_self_unrecognized_notice_and_self_source(tmp_path):
    """评审 P1-1(#1539 回修):词干≠源名时漏认自身 → excluded_self == []
    且人读输出出提示行(不静默);--self-source 点名后排除生效;
    .tar.gz 词干剥两层。"""
    pool_keys = [f"pool{i}.example" for i in range(20)]
    feed_keys = [f"feed{i}.example" for i in range(50)]
    pb = _make_src(tmp_path / "ps_pb", "PB",
                   [(k, _ev()) for k in pool_keys])
    feed_src = _make_src(tmp_path / "ps_feed", "feed",
                         [(k, _ev()) for k in feed_keys])   # 源名 feed
    reg = _Reg([pb, feed_src])
    # feed-domains.txt 词干 feed-domains ≠ 源名 feed → 漏认
    feed = tmp_path / "psf"
    feed.mkdir()
    (feed / "feed-domains.txt").write_text(
        "\n".join(feed_keys) + "\n", encoding="utf-8")
    control = {"domain": pool_keys}
    r = ke.run_overlap_probe(reg, feed / "feed-domains.txt",
                             seed=7, control=control)
    assert r["excluded_self"] == []
    assert "池内无与候选文件同名的源(feed-domains)" in ke.overlap_text(r)
    # 旧行为形态:漏认时自身把自己全盖住,独占读成 0
    assert r["kinds"]["domain"]["exclusive"] == 0
    # --self-source feed 显式点名 → 排除生效
    r2 = ke.run_overlap_probe(reg, feed / "feed-domains.txt",
                              seed=7, control=control, self_sources=["feed"])
    assert r2["excluded_self"] == ["feed"]
    assert r2["kinds"]["domain"]["exclusive"] == 50
    # .tar.gz:词干剥两层(评审 P1-1)
    assert ke._self_source_names("feed.tar.gz") == \
        {"feed.tar.gz", "feed.tar", "feed"}
    assert ke._self_stem("feed.tar.gz") == "feed"
    # 评审 P2-b(#1551 r2):多点名部分没命中也列出没命中名字,不静默
    r3 = ke.run_overlap_probe(reg, feed / "feed-domains.txt",
                              seed=7, control=control,
                              self_sources=["feed", "nope"])
    assert r3["self_sources_missed"] == ["nope"]
    assert "--self-source 点名的 nope 在池内不存在" in ke.overlap_text(r3)
    # 拼错名时原因要说对:不再打「可用 --self-source 点名」的误导提示
    r4 = ke.run_overlap_probe(reg, feed / "feed-domains.txt",
                              seed=7, control=control,
                              self_sources=["phushunt"])
    assert r4["self_sources_missed"] == ["phushunt"]
    t4 = ke.overlap_text(r4)
    assert "可用 --self-source 点名" not in t4
    assert "--self-source 点名的 phushunt 在池内不存在" in t4


def test_t20_probe_control_gate(tmp_path):
    reg, feed_keys, pool_keys = _probe_reg(tmp_path / "pg")
    feed = _feed_file(tmp_path / "pgf", feed_keys)
    # 对照 20 个只命中 17 个(17 池内 + 3 池外凑满 20)→ 抛
    short = {"domain": pool_keys[:17] + ["absent0.example",
                                         "absent1.example",
                                         "absent2.example"]}
    with pytest.raises(ControlAbort):
        ke.run_overlap_probe(reg, feed, seed=7, control=short)
    ok = {"domain": pool_keys[:18] + ["absent0.example", "absent1.example"]}
    r = ke.run_overlap_probe(reg, feed, seed=7, control=ok)   # 命中 18 通过
    assert r["kinds"]["domain"]["control"]["required"] == 18
    tiny = {"domain": pool_keys[:10]}                  # 10 个对照门槛 9
    r2 = ke.run_overlap_probe(reg, feed, seed=7, control=tiny)
    assert r2["kinds"]["domain"]["control"]["required"] == 9
    tiny8 = {"domain": pool_keys[:7] + ["zz.example"]}   # 8 个对照命中 7
    with pytest.raises(ControlAbort):
        ke.run_overlap_probe(reg, feed, seed=7, control=tiny8)


def test_t21_probe_zero_keys(tmp_path):
    reg, _fk, _pk = _probe_reg(tmp_path / "pz")
    feed = _feed_file(tmp_path / "pzf", ["# only comments", "203.0.113.5"])
    with pytest.raises(ValueError) as ei:
        ke.run_overlap_probe(reg, feed, seed=7, control={"domain": []})
    assert "零个候选键" in str(ei.value)


def test_t22_caveats_three_footnotes(tmp_path, _ab_groups):
    a, b, c = _sample_sources(tmp_path / "cv")
    benign = ke.load_benign_lists(loader=lambda: _fake_lists())
    res = ke.build_scorecard(ke.collect_pool([a, b, c]), now=NOW,
                             benign=benign)
    cav = res["caveats"]
    assert "没有真值" in cav["no_truth"]
    assert isinstance(cav["list_versions"], dict)
    # #1402 第 3 条:良性清单包本身的版本也进 list_versions
    assert "pymispwarninglists" in cav["list_versions"]
    # P1-2:同运营方条目带逐组裁决状态
    assert [g["group"] for g in cav["same_operator"]] == [["A", "B"]]
    assert all(g["status"] for g in cav["same_operator"])
    assert cav["gate_note"]
    text = ke.scorecard_text(res)
    assert "没有真值" in text and "版本" in text and "同运营方" in text
    reg, feed_keys, pool_keys = _probe_reg(tmp_path / "cv2")
    o = ke.run_overlap_probe(reg, _feed_file(tmp_path / "cv2f", feed_keys),
                             seed=7, control={"domain": pool_keys})
    ocav = o["caveats"]
    assert "没有真值" in ocav["no_truth"] and ocav["same_operator"]
    otext = ke.overlap_text(o)
    assert "没有真值" in otext and "版本" in otext and "同运营方" in otext


def test_same_operator_groups_documented_pairs():
    """钉真表:M1(清空同运营方组)红在这条。表内容 =
    threatfox+urlhaus+malwarebazaar(abuse.ch,设计稿 §2.2 D 项;
    #1461 加 malwarebazaar 成三元组)+ netapi 对
    (#1069 立项裁决,主会话 2026-12-12 补充)。#1059 起读源类
    publisher 声明灌好的表(单一出处),函数出组。"""
    assert ("malwarebazaar", "threatfox", "urlhaus") in ke.same_operator_groups()  # #1461 malwarebazaar 同 publisher abuse.ch 入组(成员裁前缺省并入)
    assert ("netapi", "netapi_domains") in ke.same_operator_groups()
    # #1457 ②(所有者 2026-12-20 裁):offensive_agency 与 sgitf_ai_agents
    # 都声明 publisher = "ONYPHE",同 ONYPHE 数据归一家、评估算一个证人。
    assert ("offensive_agency", "sgitf_ai_agents") in ke.same_operator_groups()
    # #1806(2026-12-22):codelake 同站第二面(域名面 + 哈希面)成组,
    # 裁决状态待所有者裁(缺省算一家),SAME_OPERATOR_META 已登记。
    assert ("codelake", "codelake_hashes") in ke.same_operator_groups()
    assert "待所有者裁" in ke.SAME_OPERATOR_META[("codelake", "codelake_hashes")]


def test_onyphe_pair_real_table_dedup_one_witness():
    """review-1664 P2-B:用真表钉「同 ONYPHE 归一家 → 键侧去重只留一个
    证人」,不只钉组成员资格。机制性备注(review-1664 P2-C):当前数值
    零变化——sgitf 系数 0(dedup_publisher 只对系数 > 0 的成员去重),
    offensive_agency 无键面不进键池,真打分里这个去重今天不会触发。"""
    from ipdb._logodds import SOURCE_PUBLISHERS, dedup_publisher, publisher_of
    assert publisher_of("sgitf_ai_agents", SOURCE_PUBLISHERS) == "ONYPHE"
    assert publisher_of("offensive_agency", SOURCE_PUBLISHERS) == "ONYPHE"
    assert dedup_publisher(
        [("sgitf_ai_agents", 1.2), ("offensive_agency", 0.9)],
        SOURCE_PUBLISHERS) == [("sgitf_ai_agents", 1.2)]


def test_kind_of_mapping():
    assert ke.kind_of("http://a.example/x") == "url"
    assert ke.kind_of("md5:" + "a" * 32) == "md5"
    assert ke.kind_of("sha512:" + "a" * 128) == "sha512"
    assert ke.kind_of("a.example") == "domain"


# ── 修批补强(P1-4 / P1-2 / P2-1 / P2-6)─────────────────────


def test_same_operator_meta_statuses():
    """P1-2:真表每一组都有裁决状态,待裁与已裁分开。MF-3 外的另一
    道守卫:状态表丢了直接红。#1059 起 abuse.ch 对已裁(源类声明);
    #1402 第 1 条:#1030 Q3(2026-12-18)裁了 IP 一侧与印证增益
    (读生产 corroborated 旗、按 publisher 归并),不再有「待 #1030
    第 3 件」的尾巴。"""
    groups = ke.same_operator_groups()
    for g in groups:
        assert g in ke.SAME_OPERATOR_META and ke.SAME_OPERATOR_META[g]
    abusech = ke.SAME_OPERATOR_META[("malwarebazaar", "threatfox", "urlhaus")]
    assert "已裁" in abusech and "#1059" in abusech
    assert "#1030 Q3" in abusech and "corroborated" in abusech
    assert "待 #1030" not in abusech
    # #1461 新成员待裁段与 threatfox/urlhaus 旧成员已裁段并存——两段各自点名,不得用 or 把断言放空
    assert "已裁" in abusech and "#1461" in abusech and "待所有者裁" in abusech
    assert "已裁" in ke.SAME_OPERATOR_META[("netapi", "netapi_domains")]


def test_same_operator_groups_read_publisher_table(monkeypatch):
    """#1059:同运营方组从 _logodds.SOURCE_PUBLISHERS 现读(单一出处);
    只收两个成员以上的组,组内、组间都排序。表临改,用完恢复。"""
    import ipdb._logodds as _lo
    monkeypatch.setattr(_lo, "SOURCE_PUBLISHERS",
                        {"a": "X", "b": "X", "c": "Y"})
    assert ke.same_operator_groups() == (("a", "b"),)


def test_single_member_operator_not_merged(tmp_path):
    """P1-2:池里只有 netapi_domains、没有 netapi(纯 IP 源,无证据
    索引)→ 按源自己的名字出表,行内无同运营方备注(真表,不
    monkeypatch);同组两员都在池且有数据时照常出合并名与备注。"""
    nd = _make_src(tmp_path / "nd", "netapi_domains",
                   [("d1.example", _ev()), ("d2.example", _ev())])
    res = ke.build_scorecard(ke.collect_pool([nd]), now=NOW)
    r = _row(res, "netapi_domains")
    assert r["note"] == ""
    assert r["exclusive_rate_merged"] == 1.0
    assert all("+" not in p["a"] and "+" not in p["b"]
               for p in res["overlap_by_operator"])
    a = _make_src(tmp_path / "tf", "threatfox", [("d1.example", _ev())])
    b = _make_src(tmp_path / "uh", "urlhaus", [("d2.example", _ev())])
    res2 = ke.build_scorecard(ke.collect_pool([a, b]), now=NOW)
    assert _row(res2, "threatfox")["note"] == "同运营方:malwarebazaar, urlhaus"  # #1461 malwarebazaar 同 publisher 入组


def test_overlap_denominator_is_accused_not_rows(tmp_path, _ab_groups):
    """P2-1:含非指控行的源,rows[*].overlap 与 overlap_by_operator
    同以指控数为分母(指控 0 时比率为 None)。"""
    a, b, c = _sample_sources(tmp_path)
    d = _make_src(tmp_path / "d", "D", [
        ("k2.example", _ev()),                      # 指控,与 A/B 共有
        ("d9.example", {"classification_type": "c2-server",
                        "verdict": "benign", "reliability": 0.5}),
    ])
    res = ke.build_scorecard(ke.collect_pool([a, b, c, d]), now=NOW)
    rd = _row(res, "D")
    assert rd["keys"] == 2 and rd["accused_keys"] == 1
    ov = _ov(rd, "A")
    assert ov["shared"] == 1
    approx(ov["of_this"], 1 / 1)     # 分母 = 指控数 1,不是条目数 2
    # 全非指控的源:比率为 None,不冒充 0(与 A/B/C 同池对表)
    e = _make_src(tmp_path / "e", "E", [
        ("e1.example", {"classification_type": "c2-server",
                        "verdict": "benign", "reliability": 0.5})])
    res2 = ke.build_scorecard(ke.collect_pool([a, b, c, e]), now=NOW)
    re_ = _row(res2, "E")
    assert re_["accused_keys"] == 0
    ov2 = _ov(re_, "A")
    assert ov2["shared"] == 0 and ov2["of_this"] is None


def test_scan_keyset_epoch_switch_open_failure(tmp_path, monkeypatch):
    """P1-4:换纪元后新纪元目录打不开 → scan_keyset 返回 None,
    不把异常抛出去(unreadable 契约)。MF-1(开库挪回 try 外)必须红。"""
    from ipdb._sources import _lmdb
    src = _make_src(tmp_path / "ek", "EK", [("e1.example", _ev())])
    base = src.keys_base
    epoch = _lmdb.read_ptr(base)
    real_open = _lmdb.open_env_read
    ptr_seq = iter([epoch, 424242, 424242])
    monkeypatch.setattr(_lmdb, "read_ptr", lambda b: next(ptr_seq))

    def flaky_open(path):
        if not hasattr(flaky_open, "opened"):
            flaky_open.opened = True
            return real_open(path)       # 第一次(旧纪元)真开
        raise OSError("new epoch env dir vanished")   # 新纪元打不开
    monkeypatch.setattr(_lmdb, "open_env_read", flaky_open)
    assert ke.scan_keyset(base, epoch) is None


def test_probe_skips_raw_recount(tmp_path, monkeypatch):
    """P1-3 / MF-2:探针不重算原始文件(harvest_keys 设成即爆,探针
    跑通 = 没调它);E1 记分卡缺省仍三方对账。"""
    reg, feed_keys, pool_keys = _probe_reg(tmp_path / "nr")
    src = reg.enabled_sources()[0]

    def boom():
        raise AssertionError("探针不该重扫原始文件(recount_raw=False)")
    monkeypatch.setattr(src, "harvest_keys", boom)
    feed = _feed_file(tmp_path / "nrf", feed_keys[:10])
    r = ke.run_overlap_probe(reg, feed, seed=7,
                             control={"domain": pool_keys})
    assert r["kinds"]["domain"]["feed_keys"] == 10


def test_probe_under_cap_full_rate_exact(tmp_path):
    """§1.7(#1886):350 键 ≤ 2401 → 全量逐点查池,sampled = feed_keys
    全量,exclusive_rate 与 exclusive_rate_full 同为精确值(300/350)。"""
    feed_keys = [f"feed{i}.example" for i in range(350)]
    src = _make_src(tmp_path / "big", "BIG",
                    [(k, _ev()) for k in feed_keys[:50]])
    reg = _Reg([src])
    feed = _feed_file(tmp_path / "bigf", feed_keys)
    r = ke.run_overlap_probe(reg, feed, seed=7,
                             control={"domain": feed_keys[:20]})
    d = r["kinds"]["domain"]
    assert (d["feed_keys"], d["sampled"]) == (350, 350)
    assert d["method"] == "full"
    assert d["exclusive_rate_full"] == pytest.approx(300 / 350)
    assert d["exclusive_rate"] == d["exclusive_rate_full"]
    assert d["exclusive_rate_margin"] == 0.0
    assert d["coverage_sources"] == {"BIG": 350 - d["exclusive"]}


def test_probe_sampled_branch_above_cap(tmp_path):
    """#1905 评审 P1-3:2500 键 > 2401 → 抽样分支(此前零测试):
    method = sampled、sampled = 2401、0 < margin < 0.05,人读
    overlap_text 带口「口径: 抽样 n=2401」与 95% ± 半宽。"""
    feed_keys = [f"feed{i}.example" for i in range(2500)]
    src = _make_src(tmp_path / "big", "BIG",
                    [(k, _ev()) for k in feed_keys[:50]])
    reg = _Reg([src])
    feed = _feed_file(tmp_path / "bigf", feed_keys)
    r = ke.run_overlap_probe(reg, feed, seed=7,
                             control={"domain": feed_keys[:20]})
    d = r["kinds"]["domain"]
    assert (d["feed_keys"], d["sampled"]) == (2500, 2401)
    assert d["method"] == "sampled"
    assert 0.0 < d["exclusive_rate_margin"] < 0.05
    assert d["exclusive_rate_full"] == pytest.approx(2450 / 2500)  # 全量腿照算
    text = ke.overlap_text(r)
    assert "口径: 抽样 n=2401" in text
    assert "95% ±" in text


def test_probe_sha512_no_control(tmp_path):
    """P2-6:候选含 sha512,对照清单该型为空 → 进 no_control 不出读数。"""
    reg, feed_keys, pool_keys = _probe_reg(tmp_path / "nc")
    feed = _feed_file(tmp_path / "ncf",
                      feed_keys[:5] + ["sha512:" + "a" * 128])
    r = ke.run_overlap_probe(reg, feed, seed=7,
                             control={"domain": pool_keys})
    assert r["no_control"] == ["sha512"]
    assert "sha512" not in r["kinds"]
    assert r["pool_status"] == [{"source": "PB", "status": "readable",
                                 "index_rows": 70}]


def test_hash_benign_and_hits_via_parent():
    """P2-6 盲区:哈希型走精确相等,hits_via_parent 字段在(哈希恒 0;
    缺清单记 None)。"""
    lists = ke.load_benign_lists(
        loader=lambda: _fake_lists(
            benign_files=["d41d8cd98f00b204e9800998ecf8427e"]))
    keys = ["md5:d41d8cd98f00b204e9800998ecf8427e", "md5:" + "0" * 32]
    b = ke.benign_for_keys("md5", keys, lists)
    assert b["hits"]["benign_files"] == 1 and b["any"] == 1
    assert b["any_via_parent"] == 0
    assert b["hits_via_parent"] == {"bank": 0, "security_vendor_blog": 0,
                                    "tranco": 0}
    full = _fake_lists()
    del full[ke.BENIGN_LIST_PACKAGE_NAMES["tranco"]]
    lists2 = ke.load_benign_lists(loader=lambda: full)
    b2 = ke.benign_for_keys("sha256", ["sha256:" + "a" * 64], lists2)
    assert b2["hits_via_parent"]["tranco"] is None


def test_hits_via_parent_per_list_domain():
    """P1-7 裁决:经父级命中逐清单可读(两台 githubusercontent 主机
    都经父级命中 tranco)。"""
    lists = ke.load_benign_lists(loader=lambda: _fake_lists())
    b = ke.benign_for_keys(
        "domain",
        ["raw.githubusercontent.com", "gist.githubusercontent.com"],
        lists)
    assert b["hits_via_parent"]["tranco"] == 2
    assert b["hits_via_parent"]["bank"] == 0
    assert b["any_via_parent"] == 2


def test_real_keyed_control_json():
    """P1-6:读入仓真实对照清单(不 monkeypatch load_keyed_control):
    五个类型全在且非空、每型 ≤20 条、每条过生产认键 recognize 后
    value == 原串且类型归属匹配 kind_of。MF-6(改坏清单)必须红。"""
    from ipdb import _keys
    control = json.loads(ke.CONTROL_PATH.read_text(encoding="utf-8"))
    for kind in ("domain", "url", "md5", "sha1", "sha256"):
        items = control[kind]
        assert 0 < len(items) <= 20, kind
        for item in items:
            k = _keys.recognize(item)
            assert k is not None, item
            assert k.value == item, item
            assert ke.kind_of(item) == kind, item
