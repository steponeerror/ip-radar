"""E4b 待核清单测试(#1404,2026-12-19;设计稿 §1.5 验收门)。

覆盖:同月两遍逐字节相同、每格条数 = min(30, 格内条目数)、incomplete
格带标记、has_reference 与出处列一致(夹具)、域名键出处 ≤3、文件名
不含 `|`、格的月度轮转,以及验收门 6 —— socket 换成会炸的假件照常绿
(评估代码零网络调用)。
"""
import json
import socket
from pathlib import Path

import pytest

from ipdb._eval import key_verdict_worklist as kvw


# ── socket 假件(验收门 6):本测试模块内任何网络调用直接炸 ──────────

@pytest.fixture(autouse=True)
def _no_network(monkeypatch):
    def _boom(*a, **kw):
        raise AssertionError("网络调用出现:评估代码不许抓任何链接")
    monkeypatch.setattr(socket, "socket", _boom)
    monkeypatch.setattr(socket, "create_connection", _boom)


def _fake_rows(key: str) -> list[dict]:
    return [{"source": "tweetfeed", "verdict": "malicious", "key": key}]


def _build(sample, frame, refs=None, kind="domain", **kw):
    refs = {} if refs is None else refs
    return kvw.build_worklist(
        batch="2026-12", source="tweetfeed", kind=kind,
        frame_keys=frame, sample=sample, refs_map=refs,
        rows_lookup=_fake_rows, **kw)


def test_same_batch_rebuilds_byte_identical():
    frame = [f"k{i:02d}.example" for i in range(40)]
    seed = kvw.stable_seed("key-verdict|2026-12|tweetfeed|domain")
    a = _build(kvw.sample_keys(frame, seed, 30), frame, seed=seed)
    b = _build(kvw.sample_keys(frame, seed, 30), frame, seed=seed)
    assert json.dumps(a, ensure_ascii=False, indent=1) == \
        json.dumps(b, ensure_ascii=False, indent=1)


def test_sample_size_is_min_30_frame():
    small = [f"s{i}.example" for i in range(5)]
    wl = _build(kvw.sample_keys(small, 1, 30), small)
    assert wl["sampled"] == 5 and wl["n_lt_30"] is True
    assert wl["frame_size"] == 5
    big = [f"b{i:02d}.example" for i in range(40)]
    wl2 = _build(kvw.sample_keys(big, 2, 30), big)
    assert wl2["sampled"] == 30 and wl2["n_lt_30"] is False


def test_has_reference_matches_reference_column_fixture():
    frame = ["a.example", "b.example", "c.example"]
    refs = {
        "a.example": ["https://x.test/t/1"],        # http(s) 链接 → True
        "b.example": ["none"],                       # 纯文字/none → False
        "c.example": [],                             # 没出处 → False
    }
    wl = _build(frame, frame, refs=refs)
    by_key = {it["key"]: it for it in wl["items"]}
    assert by_key["a.example"]["has_reference"] is True
    assert by_key["b.example"]["has_reference"] is False
    assert by_key["c.example"]["has_reference"] is False
    assert wl["has_reference_n"] == 1
    # 每条 frame/batch/pilot 与空字段齐(核对人填的格子先留空)
    for it in wl["items"]:
        assert it["frame"] == "index-accused" and it["pilot"] is False
        assert it["verdict"] is None and it["ctype_ok"] is None
        assert it["human_ctype"] == "" and it["basis"] == []
        assert it["undetermined_reason"] is None
        assert it["reference_opened"] is None
    # 证据索引字段原样带出
    assert by_key["a.example"]["index_rows"] == _fake_rows("a.example")


def test_domain_reference_cap_three():
    frame = ["d.example"]
    refs = {"d.example": [f"https://x.test/t/{i}" for i in range(5)]}
    wl = _build(frame, frame, refs=refs, kind="domain")
    assert len(wl["items"][0]["references"]) == kvw.DOMAIN_REF_CAP
    # 非域名类型不截
    wl2 = _build(frame, frame, refs=refs, kind="url")
    assert len(wl2["items"][0]["references"]) == 5


def test_incomplete_cell_marked():
    wl = _build(["x.example"], ["x.example"],
                reconcile="incomplete", reconcile_note="index 1 rows")
    assert wl["reconcile"] == "incomplete"
    assert wl["reconcile_note"] == "index 1 rows"


def test_filename_has_no_pipe():
    name = kvw.worklist_filename("2026-01", "threatfox", "sha256")
    assert "|" not in name
    assert name == "keyed-verdict-worklist-2026-01--threatfox--sha256.json"


def test_cell_for_batch_rotation_and_validation():
    order = kvw.DEFAULT_CELL_ORDER
    # 起点锚 2026-12(#1476):第一格 urlhaus×url 当月就轮到
    assert kvw.cell_for_batch("2026-12") == order[0]
    assert kvw.cell_for_batch("2027-01") == order[1]
    assert kvw.cell_for_batch("2027-06") == order[6]
    # 一轮 17 个月:2028-05 恰好绕回第 0 格
    assert kvw.cell_for_batch("2028-05") == order[17 % len(order)]
    # 早于锚的月份仍确定性(python 取模为正)
    assert kvw.cell_for_batch("2026-11") == order[-1]
    with pytest.raises(ValueError):
        kvw.cell_for_batch("2026-13")
    with pytest.raises(ValueError):
        kvw.cell_for_batch("not-a-month")
    with pytest.raises(ValueError):
        kvw.cell_for_batch("")


def test_parse_order_and_custom_order():
    assert kvw.parse_order(None) is None
    assert kvw.parse_order("urlhaus:url, threatfox:md5") == \
        (("urlhaus", "url"), ("threatfox", "md5"))
    with pytest.raises(ValueError):
        kvw.parse_order("urlhaus")
    with pytest.raises(ValueError):
        kvw.parse_order(" , ")
    custom = kvw.cell_for_batch("2026-01", kvw.parse_order("threatfox:md5"))
    assert custom == ("threatfox", "md5")


def test_run_requires_batch_and_existing_pool(tmp_path, monkeypatch):
    class _EmptyPool:
        def enabled_sources(self):
            return []
    with pytest.raises(ValueError):
        kvw.run("", registry=_EmptyPool(), out_dir=str(tmp_path))
    with pytest.raises(ValueError):
        kvw.run("2026-12", registry=_EmptyPool(), out_dir=str(tmp_path))


def test_run_success_writes_worklist(tmp_path, monkeypatch):
    """评审 P2-6:run() 成功路径(假状态免 LMDB),头部/文件名/batch 字段
    与 index_epoch 齐;batch 字段 = <YYYY-MM>--<源>--<类型>(P2-4)。"""
    _raw = tmp_path / "urlhaus.csv"
    _raw.write_text("x", encoding="utf-8")   # 存在性守卫要 _path 在盘上

    class _FakeUrlhaus:
        name = "urlhaus"
        has_keys = True
        _path = _raw
        def query_key(self, key):
            return [{"source": "urlhaus", "verdict": "malicious", "key": key}]
        def harvest_keys(self):
            return iter(())

    class _EmptyReg:
        def enabled_sources(self):
            return [_FakeUrlhaus()]

    state = {"source": "urlhaus", "epoch": 7,
             "kinds": {"url": {f"https://e{i}.example/p": {"accused": True}
                               for i in range(3)}},
             "reconcile": "complete", "reconcile_note": ""}
    monkeypatch.setattr(kvw, "collect_pool", lambda sources: [state])
    res = kvw.run("2026-12", registry=_EmptyReg(), out_dir=str(tmp_path))
    assert res["source"] == "urlhaus" and res["kind"] == "url"
    assert res["has_reference_n"] == 0 and res["n_lt_30"] is True
    wl = json.loads(Path(res["file"]).read_text(encoding="utf-8"))
    assert wl["batch"] == "2026-12--urlhaus--url"        # P2-4:与文件名同串
    assert wl["items"][0]["batch"] == "2026-12--urlhaus--url"
    assert wl["index_epoch"] == 7                        # P2-5:同月同批=同纪元同批
    # 种子仍派生自 YYYY-MM(评审 P2-4:两个变量分开)
    assert wl["seed"] == kvw.stable_seed("key-verdict|2026-12|urlhaus|url")
    assert res["batch"] == "2026-12"                      # CLI 回显仍是批次参数


def test_run_raw_file_missing_raises_valueerror(tmp_path, monkeypatch):
    """评审 P1:证据索引在、原始文件删掉 → ValueError(不再裸栈
    OSError,也不出 0 出处清单冒充读数)。"""
    class _FakeUrlhaus:
        name = "urlhaus"
        has_keys = True
        _path = tmp_path / "missing-urlhaus.csv"   # 不存在
        def query_key(self, key):
            return []
        def harvest_keys(self):
            raise FileNotFoundError(str(self._path))

    class _Reg:
        def enabled_sources(self):
            return [_FakeUrlhaus()]

    state = {"source": "urlhaus", "epoch": 7,
             "kinds": {"url": {"https://e.example/p": {"accused": True}}},
             "reconcile": "complete", "reconcile_note": ""}
    monkeypatch.setattr(kvw, "collect_pool", lambda sources: [state])
    with pytest.raises(ValueError, match="原始文件读不了"):
        kvw.run("2026-12", registry=_Reg(), out_dir=str(tmp_path))


def test_run_raw_file_missing_silent_harvest_guard(tmp_path, monkeypatch):
    """评审 P1(r2):ransomware_live 型——文件缺失时 harvest_keys 静默零
    产出(不抛 OSError),存在性守卫先拦,不出「有出处 0/30」清单冒充
    读数。state = incomplete 同样拦。"""
    class _FakeRansomwareLive:
        name = "ransomware_live"
        has_keys = True
        _path = tmp_path / "missing-ransomware.json"   # 不存在
        def query_key(self, key):
            return []
        def harvest_keys(self):
            return iter(())   # 静默零产出,这是被守卫拦的那个场景

    class _Reg:
        def enabled_sources(self):
            return [_FakeRansomwareLive()]

    state = {"source": "ransomware_live", "epoch": 3,
             "kinds": {"md5": {"d41d8cd9": {"accused": True}}},
             "reconcile": "incomplete", "reconcile_note": ""}
    monkeypatch.setattr(kvw, "collect_pool", lambda sources: [state])
    with pytest.raises(ValueError, match="原始文件读不了"):
        kvw.run("2026-12", registry=_Reg(), out_dir=str(tmp_path),
                order="ransomware_live:md5")


def test_run_raw_missing_reconcile_refused(tmp_path, monkeypatch):
    """评审 P1:对账状态 raw_missing 直接 ValueError(不再放行)。"""
    class _FakeSrc:
        name = "urlhaus"
        has_keys = True
    class _Reg:
        def enabled_sources(self):
            return [_FakeSrc()]
    state = {"source": "urlhaus", "epoch": 7, "kinds": {},
             "reconcile": "raw_missing", "reconcile_note": "raw gone"}
    monkeypatch.setattr(kvw, "collect_pool", lambda sources: [state])
    with pytest.raises(ValueError, match="raw_missing"):
        kvw.run("2026-12", registry=_Reg(), out_dir=str(tmp_path))


def test_harvest_refs_only_http_links():
    """评审 P2-1:_harvest_refs 只收 http(s) 链接,纯文字不进 references。"""
    class _Ev:
        def __init__(self, extra):
            self.extra = extra
    class _FakeSrc:
        def harvest_keys(self):
            return iter([
                ("a.example", _Ev({"evidence": "https://x.test/1"})),
                ("b.example", _Ev({"evidence": "ns sc-a.sinkhole.example"})),
                ("c.example", _Ev({"evidence": ""})),
                ("d.example", _Ev({})),
            ])
    refs = kvw._harvest_refs(_FakeSrc(), "evidence")
    assert refs == {"a.example": ["https://x.test/1"]}


def test_threatfox_hash_algo_mismatch_skipped(tmp_path):
    """评审 P2-2:声明 sha256_hash 但值是 32 位 md5 → 跳过(同生产
    harvest_keys 的「声明算法与值长度不符就跳过」)。"""
    raw = tmp_path / "threatfox.csv"
    md5_value = "a" * 32
    raw.write_text(
        "# header\n" * 8 +
        '# "fs","ioc_id","ioc_value","ioc_type","tt","fk","alias",'
        '"printable","ls","conf","comp","reference","tags","anon","rep"\n'
        f'"2026-08-31", "1", "{md5_value}", "sha256_hash", "botnet_cc", '
        '"win.x", "None", "win.x", "", "50", "True", '
        '"https://t.example/1", "tag1", "0", "r"\n'
        '"2026-08-31", "2", "evil.example", "domain", "botnet_cc", '
        '"win.x", "None", "win.x", "", "50", "True", '
        '"https://t.example/2", "tag1", "0", "r"\n',
        encoding="utf-8")
    from ipdb._keys import normalize_domain

    class _FakeTf:
        name = "threatfox"
        skip_lines = 9
        _DOMAIN_NORMS = {"domain": normalize_domain}
        _HASH_ALGOS = {"sha256_hash": "sha256"}
        _path = raw

    refs = kvw._threatfox_raw_refs(_FakeTf())
    assert refs == {"evil.example": ["https://t.example/2"]}


def test_default_cell_order_pinned():
    """评审 P2-6:默认表 17 格逐格钉死(轮转测试只验下标映射,表里
    任一格写错不会红——这里写错即红)。"""
    assert kvw.DEFAULT_CELL_ORDER == (
        ("urlhaus", "url"),
        ("tweetfeed", "domain"),
        ("tweetfeed", "url"),
        ("urlhaus", "domain"),
        ("threatfox", "sha256"),
        ("threatfox", "url"),
        ("netapi_domains", "domain"),
        ("threatfox", "domain"),
        ("ransomware_live", "md5"),
        ("ransomware_live", "sha256"),
        ("ransomware_live", "url"),
        ("tweetfeed", "sha256"),
        ("tweetfeed", "md5"),
        ("threatfox", "md5"),
        ("threatfox", "sha1"),
        ("ransomware_live", "sha1"),
        ("ransomware_live", "domain"),
    )


def test_notice_says_jitiao_basis():
    """评审 P2-7:须知措辞「逐条记 basis」(check_copy_sync 名单镜像点)。"""
    assert any("逐条记 basis" in n for n in kvw.NOTICES)
    assert not any("逐字记 basis" in n for n in kvw.NOTICES)


def test_worklist_text_verifiable_rate_wording():
    """评审 P2-7:「(可核率下同口径)」改成人话。"""
    wl = _build(["x.example"], ["x.example"],
                refs={"x.example": ["https://x.test/1"]})
    wl["file"] = "worklist.json"
    text = kvw.worklist_text(wl)
    assert "带 http(s) 出处链接的样本条数占比" in text
    assert "可核率下同口径" not in text


def test_threatfox_raw_refs_reads_reference_column(tmp_path):
    """threatfox 出处列(下标 11)从原始文件读出;空/None 不收。"""
    src_dir = tmp_path
    raw = src_dir / "threatfox.csv"
    raw.write_text(
        "# header line 1\n" * 8 +
        '# "first_seen_utc","ioc_id","ioc_value","ioc_type","threat_type",'
        '"fk_malware","malware_alias","malware_printable","last_seen_utc",'
        '"confidence_level","is_compromised","reference","tags",'
        '"anonymous","reporter"\n'
        '"2026-08-31 05:41:16", "1", "evil.example", "domain", "botnet_cc", '
        '"win.x", "None", "win.x", "", "50", "True", '
        '"https://t.example/1", "tag1", "0", "r"\n'
        '"2026-08-31 05:41:16", "2", "noref.example", "domain", "botnet_cc", '
        '"win.x", "None", "win.x", "", "50", "True", "None", "tag1", '
        '"0", "r"\n',
        encoding="utf-8")

    from ipdb._keys import normalize_domain

    class _FakeTf:
        name = "threatfox"
        skip_lines = 9
        _DOMAIN_NORMS = {"domain": normalize_domain}
        _HASH_ALGOS = {}
        _path = raw

    refs = kvw._threatfox_raw_refs(_FakeTf())
    # none/纯文字不算出处 → 不进清单(设计稿出处表口径)
    assert refs == {"evil.example": ["https://t.example/1"]}
    # is_http_link 判:reference 列的 none / 纯文字不算链接
    assert kvw.is_http_link("None") is False
    assert kvw.is_http_link("malware family X") is False
    assert kvw.is_http_link(" https://t.example/1 ") is True
