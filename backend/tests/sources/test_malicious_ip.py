"""malicious_ip (romainmarcoux/malicious-ip 5-shard union) — guard + shape.

Covers: rebuild/query round-trip on verbatim sample lines (2026-10-18 fetch,
bare-IP lines), Evidence-contract equality, junk-row drop, download guards —
per-shard 404/empty/comment-only tolerated (shard rotation; some shards
are legitimately 0B / blank; comment-only guard #1972),
union below the 500k floor refuses to write (catastrophic-wipe guard),
all-shards-fail raises. Downloads stubbed at Source._http_get — no network
(cloud_ranges idiom); union floor monkeypatched to a small value so the guard
logic is tested without generating 500k rows.
"""
from pathlib import Path

import pytest

import ipdb._sources.malicious_ip as mod
from ipdb._sources.malicious_ip import MaliciousIPSource

# Verbatim-shaped sample of the feed (2026-10-18 fetch, full-40k.txt head).
SAMPLE = (
    "86.54.31.40\n"
    "86.54.31.38\n"
    "86.54.31.34\n"
    "not-an-ip\n"     # junk row → dropped
    "\n"              # blank → dropped
)


def test_malicious_ip_rebuilds_and_queries(tmp_path: Path):
    (tmp_path / "malicious_ip.txt").write_text(SAMPLE)
    s = MaliciousIPSource(data_dir=tmp_path)
    assert s.rebuild() == 3      # 3 valid IPs; junk + blank dropped
    rec = s.query("86.54.31.40")[0]
    assert rec["classification_type"] == "blacklist"
    assert rec["verdict"] == "malicious"
    assert rec["reliability"] == 0.50
    assert "native_type" not in (rec.get("extra") or {})


def test_malicious_ip_record_is_evidence_contract(tmp_path: Path):
    from ipdb._evidence import Evidence
    (tmp_path / "malicious_ip.txt").write_text("9.9.9.9\n")
    s = MaliciousIPSource(data_dir=tmp_path)
    s.rebuild()
    rec = s.query("9.9.9.9")[0]
    assert rec == Evidence(
        classification_type="blacklist", verdict="malicious", reliability=0.50,
    ).to_dict()


def test_malicious_ip_non_present_ip_resolves_empty(tmp_path: Path):
    (tmp_path / "malicious_ip.txt").write_text("1.2.3.4\n")
    s = MaliciousIPSource(data_dir=tmp_path)
    s.load()
    assert not s.query("203.0.113.42")


def _urls() -> list[str]:
    return [f"{mod._BASE_URL}/{shard}.txt" for shard in mod._SHARDS]


def _patch_http(monkeypatch, responses: dict[str, object]) -> None:
    def fake_get(url, *, headers=None, timeout=120, retries=3, token=None):
        r = responses[url]
        if isinstance(r, Exception):
            raise r
        return r

    monkeypatch.setattr(MaliciousIPSource, "_http_get", staticmethod(fake_get))


def test_download_tolerates_missing_and_empty_shards(tmp_path, monkeypatch):
    """单片 404 + 单片空容忍(碎片轮换):并集照写,last_partial_failure 记名。"""
    monkeypatch.setattr(mod, "MIN_UNION_KEYS", 5)
    urls = _urls()
    ips = [f"10.0.0.{i}" for i in range(1, 7)]
    responses = {
        urls[0]: ("\n".join(ips[0:2]) + "\n").encode(),
        urls[1]: RuntimeError("HTTP 404"),          # 单片 404
        urls[2]: b"",                               # 单片空(ae 现状)
        urls[3]: ("\n".join(ips[2:5]) + "\n").encode(),
        urls[4]: ("\n".join(ips[4:6] + [ips[0]]) + "\n").encode(),  # 跨片重复
    }
    _patch_http(monkeypatch, responses)
    s = MaliciousIPSource(data_dir=tmp_path)
    s.download()
    assert sorted(set(ips)) == s._path.read_text().split()   # 排序去重落地
    assert s.last_partial_failure == [mod._SHARDS[1], mod._SHARDS[2]]
    # #880 修批 P2-4c:尾摘记录真断言(异常家 = error_tail;空响应家 = 定串)
    assert s.last_partial_errors == {
        mod._SHARDS[1]: "HTTP 404",
        mod._SHARDS[2]: "empty response",
    }
    # 坏一轮 → 好一轮(同一对象覆写,#880 修批 P2-4b:全绿覆写行真钉住;
    # 每片不同 IP 守 MIN_UNION_KEYS=5 并集地板)
    _patch_http(monkeypatch, {u: f"10.9.{i}.1\n".encode()
                              for i, u in enumerate(urls)})
    s.download()
    assert s.last_partial_errors == {}


def test_download_refuses_write_below_union_floor(tmp_path, monkeypatch):
    """并集 < 地板 = 拒写不落盘(防灾难性全空清库),scratch 不留。"""
    monkeypatch.setattr(mod, "MIN_UNION_KEYS", 10)
    responses = {u: b"10.0.0.1\n10.0.0.2\n" for u in _urls()}
    _patch_http(monkeypatch, responses)
    s = MaliciousIPSource(data_dir=tmp_path)
    with pytest.raises(RuntimeError, match="refus"):
        s.download()
    assert [p.name for p in tmp_path.iterdir()] == ["data"]   # 数据文件与 scratch 均未落地("data"=每测数据目录夹具所建,card4 U1)


def test_download_all_shards_fail_raises(tmp_path, monkeypatch):
    responses = {u: RuntimeError("network down") for u in _urls()}
    _patch_http(monkeypatch, responses)
    s = MaliciousIPSource(data_dir=tmp_path)
    with pytest.raises(RuntimeError, match="all malicious_ip shards failed"):
        s.download()
    assert not (tmp_path / "malicious_ip.txt").exists()


def test_download_comment_only_shard_counts_failed(tmp_path, monkeypatch):
    """#1972(facts-guard-r2 第 1 节):纯注释/空白片(非空但 0 可解析
    行)此前静默 0 键不计失败 —— 现与空体同路径:该片入
    last_partial_failure,文案带 no entries parsed(归 parse);其余片
    照常落盘。"""
    monkeypatch.setattr(mod, "MIN_UNION_KEYS", 5)
    urls = _urls()
    responses = {
        urls[0]: b"# incident feed\n# generated by infra\n\n",
        urls[1]: b"10.0.0.1\n10.0.0.2\n",
        urls[2]: b"10.0.0.3\n",
        urls[3]: b"10.0.0.4\n",
        urls[4]: b"10.0.0.5\n",
    }
    _patch_http(monkeypatch, responses)
    s = MaliciousIPSource(data_dir=tmp_path)
    s.download()
    assert s.last_partial_failure == [mod._SHARDS[0]]
    assert s.last_partial_errors[mod._SHARDS[0]] == (
        "no entries parsed; likely an error page")
    assert s._path.read_text().split() == [
        "10.0.0.1", "10.0.0.2", "10.0.0.3", "10.0.0.4", "10.0.0.5"]


def test_download_all_shards_comment_only_raises(tmp_path, monkeypatch):
    """#1977 回修 review-1977 P2-1:五片全纯注释 = 上游整体改版,须走
    no entries parsed 文案 raise(归 _fail_classify 的 parse 分支),
    不再落 other(照 cn_isp / cdn_edges / dataplane 在 #1964 的先例);
    什么都不写盘。"""
    monkeypatch.setattr(mod, "MIN_UNION_KEYS", 5)
    responses = {u: b"# only comments\n# nothing here\n" for u in _urls()}
    _patch_http(monkeypatch, responses)
    s = MaliciousIPSource(data_dir=tmp_path)
    with pytest.raises(RuntimeError,
                       match="no entries parsed; likely an error page"):
        s.download()
    assert not (tmp_path / "malicious_ip.txt").exists()


def test_download_mixed_comment_data_shard_normal(tmp_path, monkeypatch):
    """#1972 对照:混合片(数据行 + 注释行)照常入库,零记账。"""
    monkeypatch.setattr(mod, "MIN_UNION_KEYS", 5)
    responses = {u: b"# header\n10.0.0.%d\n# trailer\n" % i
                 for i, u in enumerate(_urls(), start=1)}
    _patch_http(monkeypatch, responses)
    s = MaliciousIPSource(data_dir=tmp_path)
    s.download()
    assert s.last_partial_failure == []
    assert s.last_partial_errors == {}
    assert s._path.read_text().split() == [
        f"10.0.0.{i}" for i in range(1, 6)]
