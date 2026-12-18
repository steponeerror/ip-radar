"""E4b 待核清单测试(#1404,2026-12-19;设计稿 §1.5 验收门)。

覆盖:同月两遍逐字节相同、每格条数 = min(30, 格内键数)、incomplete
格带标记、has_reference 与出处列一致(夹具)、域名键出处 ≤3、文件名
不含 `|`、格的月度轮转,以及验收门 6 —— socket 换成会炸的假件照常绿
(评估代码零网络调用)。
"""
import json
import socket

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
        batch="2026-01", source="tweetfeed", kind=kind,
        frame_keys=frame, sample=sample, refs_map=refs,
        rows_lookup=_fake_rows, **kw)


def test_same_batch_rebuilds_byte_identical():
    frame = [f"k{i:02d}.example" for i in range(40)]
    seed = kvw.stable_seed("key-verdict|2026-01|tweetfeed|domain")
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
    # 非域名键型不截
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
    assert kvw.cell_for_batch("2026-01") == order[0]
    assert kvw.cell_for_batch("2026-02") == order[1]
    assert kvw.cell_for_batch("2026-07") == order[6]
    # 一轮 17 个月:2027-06 恰好绕回第 0 格
    assert kvw.cell_for_batch("2027-06") == order[17 % len(order)]
    # 早于锚的月份仍确定性(python 取模为正)
    assert kvw.cell_for_batch("2025-12") == order[-1]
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
        kvw.run("2026-01", registry=_EmptyPool(), out_dir=str(tmp_path))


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
