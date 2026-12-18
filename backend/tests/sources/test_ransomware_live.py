"""Ransomware.live TAXII 源(#1017 B1)— 下载、pattern 解析、TLP 过滤、
证据拼装、关系索引。全部假网络响应,不联网、不读真密钥。

任务书:docs/reports/2026-12-09-678-map/add-ransomwarelive/B1-source.md。
任务书测试 14 的期望值写的是裸十六进制,与 §4.3「必须带算法前缀调
normalize_hash」矛盾(normalize_hash 返回「算法:十六进制小写」,键库
查询键也带前缀,threatfox 先例 query_key("sha256:…"));按 §4.3 带前缀
断言,出入记工作日志。
"""
import json
import urllib.error
from urllib.parse import quote

import pytest

from ipdb._sources._download import CancelToken
from ipdb._sources.ransomware_live import (
    RansomwareLiveSource,
    parse_pattern,
)

SRC_MOD = "ipdb._sources.ransomware_live"
KEY = "TESTKEY"

# ── STIX 小助手(白名单外的对象构造只发生在本文件)─────────────────

MARK_IDS = {
    "white": "marking-definition--a0000000-0000-4000-8000-000000000001",
    "green": "marking-definition--a0000000-0000-4000-8000-000000000002",
    "amber": "marking-definition--a0000000-0000-4000-8000-000000000003",
    "unknown": "marking-definition--a0000000-0000-4000-8000-000000000004",
}
IDENTITY_ID = "identity--a0000000-0000-4000-8000-0000000000aa"


def _marking(mid: str, tlp: str) -> dict:
    return {"type": "marking-definition", "spec_version": "2.1", "id": mid,
            "created": "2020-01-01T00:00:00.000Z", "definition_type": "tlp",
            "name": f"TLP:{tlp.upper()}", "definition": {"tlp": tlp}}


MARKINGS = [_marking(mid, tlp) for tlp, mid in MARK_IDS.items()]


def _mark_refs(tlp) -> list:
    return [MARK_IDS[tlp]] if tlp else []


def identity() -> dict:
    # 发布者 identity 刻意不挂标记:放行对象经 created_by_ref 用到的
    # identity 也要进索引(docstring 契约),这条路径由 test 33 钉住。
    return {"type": "identity", "spec_version": "2.1", "id": IDENTITY_ID,
            "name": "Ransomware.live", "identity_class": "organization",
            "created": "2026-05-03T00:00:00.000Z"}


def _base(stype: str, oid: str, **extra) -> dict:
    obj = {"type": stype, "spec_version": "2.1", "id": oid,
           "created": "2026-05-03T00:00:00.000Z",
           "modified": "2026-05-03T00:00:00.000Z",
           "created_by_ref": IDENTITY_ID}
    obj.update(extra)
    return obj


def group(gid: str, name="akira", tlp="white", **extra) -> dict:
    obj = _base("intrusion-set", gid, name=name,
                object_marking_refs=_mark_refs(tlp))
    obj.update(extra)
    return obj


def indicator(iid: str, pattern, tlp="white", **extra) -> dict:
    obj = _base("indicator", iid, pattern=pattern, pattern_type="stix",
                valid_from="2026-05-03T11:17:27.419Z",
                indicator_types=["malicious-activity"],
                object_marking_refs=_mark_refs(tlp))
    obj.update(extra)
    return obj


def attack_pattern(tid: str, name="Phishing", tlp="white", **extra) -> dict:
    obj = _base("attack-pattern", tid, name=name,
                object_marking_refs=_mark_refs(tlp))
    obj.update(extra)
    return obj


def tool(tid: str, name="Cobalt Strike", tlp="white", **extra) -> dict:
    obj = _base("tool", tid, name=name, tool_types=["malware"],
                object_marking_refs=_mark_refs(tlp))
    obj.update(extra)
    return obj


def relationship(rid: str, rtype: str, source: str, target: str,
                 tlp="white") -> dict:
    return _base("relationship", rid, relationship_type=rtype,
                 source_ref=source, target_ref=target,
                 object_marking_refs=_mark_refs(tlp))


def _write_jsonl(path, objects):
    path.write_text(
        "".join(json.dumps(o, ensure_ascii=False) + "\n" for o in objects),
        encoding="utf-8")


# ── 假网络与假等待 ────────────────────────────────────────────────

class _Resp:
    def __init__(self, b: bytes):
        self._b = b
        self._pos = 0

    def read(self, n=-1):
        if n is None or n < 0:
            data, self._pos = self._b[self._pos:], len(self._b)
            return data
        data = self._b[self._pos:self._pos + n]
        self._pos += len(data)
        return data

    def __enter__(self):
        return self

    def __exit__(self, *a):
        return False


def _page(objects, more=False, next_=None) -> bytes:
    body = {"objects": objects, "more": more}
    if next_ is not None:
        body["next"] = next_
    return json.dumps(body).encode("utf-8")


def _fake_urlopen(monkeypatch, responder):
    """按请求序号调 responder(i) 拿 bytes 或 Exception,并记录每次请求的
    完整网址与请求头(键统一小写,urllib 会把头名 capitalize)。"""
    calls = []

    def fake_urlopen(req, timeout=90):
        calls.append({"url": req.full_url,
                      "headers": {k.lower(): v
                                  for k, v in req.header_items()}})
        item = responder(len(calls))
        if isinstance(item, Exception):
            raise item
        return _Resp(item)

    monkeypatch.setattr("urllib.request.urlopen", fake_urlopen)
    return calls


def _no_sleep(monkeypatch):
    """页间等待与 _http_get 内部退避都换记录器(不真睡)。"""
    pauses = []
    monkeypatch.setattr(f"{SRC_MOD}.sleep_backoff",
                        lambda s, token=None: pauses.append(s))
    monkeypatch.setattr("ipdb._sources._retry.sleep_backoff",
                        lambda s, token=None: pauses.append(s))
    return pauses


@pytest.fixture
def key_env(monkeypatch):
    monkeypatch.setenv("RANSOMWARE_LIVE_API_KEY", KEY)
    for var in ("RANSOMWARE_LIVE_TAXII_ROOT",
                "RANSOMWARE_LIVE_TAXII_COLLECTION",
                "RANSOMWARE_LIVE_BUDGET_SECONDS"):
        monkeypatch.delenv(var, raising=False)
    _no_sleep(monkeypatch)


def _src(tmp_path) -> RansomwareLiveSource:
    return RansomwareLiveSource(data_dir=tmp_path)


def _data_file(tmp_path):
    return tmp_path / "ransomware_live.jsonl"


# ── 下载 ─────────────────────────────────────────────────────────

def test_download_requires_key(tmp_path, monkeypatch):
    monkeypatch.delenv("RANSOMWARE_LIVE_API_KEY", raising=False)
    calls = _fake_urlopen(monkeypatch, lambda i: _page([]))
    src = _src(tmp_path)
    with pytest.raises(RuntimeError, match="RANSOMWARE_LIVE_API_KEY"):
        src.download()
    assert calls == []                       # 一次请求都没发
    assert not _data_file(tmp_path).exists()


def test_download_two_pages(tmp_path, key_env, monkeypatch):
    ind1 = indicator("indicator--b0000000-0000-4000-8000-000000000001",
                     "[ipv4-addr:value = '1.2.3.4']")
    g1 = group("intrusion-set--c0000000-0000-4000-8000-000000000001")
    rel = relationship("relationship--d0000000-0000-4000-8000-000000000001",
                       "indicates", ind1["id"], g1["id"])
    ind2 = indicator("indicator--b0000000-0000-4000-8000-000000000002",
                     "[domain-name:value = 'evil.example.com']")
    ap = attack_pattern("attack-pattern--e0000000-0000-4000-8000-000000000001")
    p1, p2 = [ind1, g1, rel], [ind2, ap]
    calls = _fake_urlopen(monkeypatch, lambda i: (
        _page(p1, more=True, next_="abc def") if i == 1 else _page(p2)))
    src = _src(tmp_path)
    src.download()
    lines = _data_file(tmp_path).read_text(encoding="utf-8").splitlines()
    assert len(lines) == 5                   # 恰好 5 行
    assert [json.loads(x) for x in lines] == p1 + p2   # 顺序 = 服务端顺序
    assert len(calls) == 2
    assert calls[0]["url"].endswith("/objects/?limit=5000")
    assert "next=abc%20def" in calls[1]["url"]
    assert quote("abc def") == "abc%20def"   # 网址编码先例自检
    for call in calls:
        assert call["headers"]["x-api-key"] == KEY
        assert call["headers"]["accept"] == "application/taxii+json;version=2.1"
        assert KEY not in call["url"]        # 密钥只在请求头,不进网址


def test_download_html_first_page_keeps_old_file(tmp_path, key_env,
                                                 monkeypatch):
    old = b'{"objects": [], "more": false}\n'
    _data_file(tmp_path).write_bytes(old)
    calls = _fake_urlopen(monkeypatch, lambda i: b"<html>403 Forbidden</html>")
    with pytest.raises(RuntimeError):
        _src(tmp_path).download()
    assert _data_file(tmp_path).read_bytes() == old   # 旧文件字节不变
    assert len(calls) == 1                   # 第一页失败不重试(fix-B1 5b)


def test_download_custom_taxii_root_and_collection(tmp_path, key_env,
                                                   monkeypatch):
    # 两个入口环境变量都设上,首请求网址用自定义入口 + collection(fix-B1 5a)
    monkeypatch.setenv("RANSOMWARE_LIVE_TAXII_ROOT",
                       "https://mirror.example/taxii2/")
    monkeypatch.setenv("RANSOMWARE_LIVE_TAXII_COLLECTION", "coll-42")
    calls = _fake_urlopen(monkeypatch, lambda i: _page([]))
    with pytest.raises(RuntimeError):
        _src(tmp_path).download()
    assert calls[0]["url"].startswith("https://mirror.example/taxii2/")
    assert "/collections/coll-42/objects/" in calls[0]["url"]


def test_download_empty_first_page_with_more_raises(tmp_path, key_env,
                                                    monkeypatch):
    # 首页 objects 空、more=true:首页守卫直接拦,不继续翻页(fix-B1 ②)
    calls = _fake_urlopen(monkeypatch, lambda i: _page([], more=True,
                                                        next_="x"))
    with pytest.raises(RuntimeError, match="first page has no objects"):
        _src(tmp_path).download()
    assert len(calls) == 1
    assert not _data_file(tmp_path).exists()


def test_download_more_true_without_next_raises(tmp_path, key_env,
                                                monkeypatch):
    gid = "intrusion-set--c0000000-0000-4000-8000-000000000001"
    iid = "indicator--b0000000-0000-4000-8000-000000000001"
    objs = [indicator(iid, "[ipv4-addr:value = '1.2.3.4']"), group(gid),
            relationship("relationship--d0000000-0000-4000-8000-000000000001",
                         "indicates", iid, gid)]
    calls = _fake_urlopen(monkeypatch, lambda i: _page(objs, more=True))
    with pytest.raises(RuntimeError, match="no next cursor"):
        _src(tmp_path).download()
    assert len(calls) == 1
    assert not _data_file(tmp_path).exists()


def test_download_empty_first_page_raises(tmp_path, key_env, monkeypatch):
    _fake_urlopen(monkeypatch, lambda i: _page([]))
    with pytest.raises(RuntimeError):
        _src(tmp_path).download()
    assert not _data_file(tmp_path).exists()


def test_download_object_missing_id_raises(tmp_path, key_env, monkeypatch):
    bad = indicator("indicator--b0000000-0000-4000-8000-000000000001",
                    "[ipv4-addr:value = '1.2.3.4']")
    del bad["id"]
    _fake_urlopen(monkeypatch, lambda i: _page([bad]))
    with pytest.raises(RuntimeError):
        _src(tmp_path).download()
    assert not _data_file(tmp_path).exists()


def test_download_no_indicates_relationship_raises(tmp_path, key_env,
                                                   monkeypatch):
    # 三类闸:intrusion-set、indicator 有,indicates 关系没有 → 拒
    objs = [indicator("indicator--b0000000-0000-4000-8000-000000000001",
                      "[ipv4-addr:value = '1.2.3.4']"),
            group("intrusion-set--c0000000-0000-4000-8000-000000000001")]
    _fake_urlopen(monkeypatch, lambda i: _page(objs))
    with pytest.raises(RuntimeError):
        _src(tmp_path).download()
    assert not _data_file(tmp_path).exists()


def test_download_page_cap(tmp_path, key_env, monkeypatch):
    obj = indicator("indicator--b0000000-0000-4000-8000-000000000001",
                    "[ipv4-addr:value = '1.2.3.4']")
    old = b'{"objects": [], "more": false}\n'
    _data_file(tmp_path).write_bytes(old)

    def responder(i):
        if i > 20:
            # 页数帽不生效时第 21 页打到这里(fix-B1 5f:变异几毫秒就红)
            raise AssertionError("页数帽没生效")
        return _page([obj], more=True, next_="n")

    calls = _fake_urlopen(monkeypatch, responder)
    with pytest.raises(RuntimeError, match="page cap"):
        _src(tmp_path).download()
    assert len(calls) == 20                  # 取满 20 页后抛
    assert _data_file(tmp_path).read_bytes() == old   # 新文件没写;帽触发旧文件字节不变(fix-B1 ⑧)


def test_download_budget_exceeded_at_page2(tmp_path, key_env, monkeypatch):
    monkeypatch.setenv("RANSOMWARE_LIVE_BUDGET_SECONDS", "0")
    obj = indicator("indicator--b0000000-0000-4000-8000-000000000001",
                    "[ipv4-addr:value = '1.2.3.4']")
    calls = _fake_urlopen(monkeypatch,
                          lambda i: _page([obj], more=True, next_="n"))
    with pytest.raises(RuntimeError):
        _src(tmp_path).download()
    assert len(calls) == 1                   # 第 2 页开头抛
    assert not _data_file(tmp_path).exists()


def _shrink_old_file(tmp_path, n: int):
    objs = [{"type": "indicator", "spec_version": "2.1",
             "id": f"indicator--f0000000-0000-4000-8000-{i:012d}",
             "pattern": f"[ipv4-addr:value = '10.0.0.{i}']"}
            for i in range(n)]
    _write_jsonl(_data_file(tmp_path), objs)


def test_download_shrink_guard_blocks_half_loss(tmp_path, key_env,
                                                monkeypatch):
    _shrink_old_file(tmp_path, 10)
    old_bytes = _data_file(tmp_path).read_bytes()
    objs = [indicator(f"indicator--b0000000-0000-4000-8000-{i:012d}",
                      f"[ipv4-addr:value = '10.1.0.{i}']")
            for i in range(4)]
    objs += [group("intrusion-set--c0000000-0000-4000-8000-000000000001"),
             relationship("relationship--d0000000-0000-4000-8000-000000000001",
                          "indicates", objs[0]["id"],
                          "intrusion-set--c0000000-0000-4000-8000-000000000001")]
    _fake_urlopen(monkeypatch, lambda i: _page(objs))
    with pytest.raises(RuntimeError, match=r"10.*4"):
        _src(tmp_path).download()
    assert _data_file(tmp_path).read_bytes() == old_bytes


def test_download_shrink_guard_allows_small_drop(tmp_path, key_env,
                                                 monkeypatch):
    _shrink_old_file(tmp_path, 10)
    objs = [indicator(f"indicator--b0000000-0000-4000-8000-{i:012d}",
                      f"[ipv4-addr:value = '10.1.0.{i}']")
            for i in range(6)]
    objs += [group("intrusion-set--c0000000-0000-4000-8000-000000000001"),
             relationship("relationship--d0000000-0000-4000-8000-000000000001",
                          "indicates", objs[0]["id"],
                          "intrusion-set--c0000000-0000-4000-8000-000000000001")]
    _fake_urlopen(monkeypatch, lambda i: _page(objs))
    _src(tmp_path).download()                # 6 ≥ 10÷2 → 正常写盘
    assert len(_data_file(tmp_path).read_text().splitlines()) == 8


def test_download_shrink_guard_allows_exactly_half(tmp_path, key_env,
                                                   monkeypatch):
    # 恰好一半(新 5、旧 10)→ 放行(fix-B1 ⑧:守卫是新 < 旧÷2)
    _shrink_old_file(tmp_path, 10)
    objs = [indicator(f"indicator--b0000000-0000-4000-8000-{i:012d}",
                      f"[ipv4-addr:value = '10.1.0.{i}']")
            for i in range(5)]
    objs += [group("intrusion-set--c0000000-0000-4000-8000-000000000001"),
             relationship("relationship--d0000000-0000-4000-8000-000000000001",
                          "indicates", objs[0]["id"],
                          "intrusion-set--c0000000-0000-4000-8000-000000000001")]
    _fake_urlopen(monkeypatch, lambda i: _page(objs))
    _src(tmp_path).download()
    assert len(_data_file(tmp_path).read_text().splitlines()) == 7


def test_count_old_indicators_ignores_non_object_line(tmp_path, key_env,
                                                      monkeypatch):
    # 旧文件里一行合法 JSON 但不是对象:数旧指标不抛也不计(fix-B1 ⑦)
    _shrink_old_file(tmp_path, 10)
    with open(_data_file(tmp_path), "a", encoding="utf-8") as f:
        f.write("123\n")
    objs = [indicator(f"indicator--b0000000-0000-4000-8000-{i:012d}",
                      f"[ipv4-addr:value = '10.1.0.{i}']")
            for i in range(4)]
    objs += [group("intrusion-set--c0000000-0000-4000-8000-000000000001"),
             relationship("relationship--d0000000-0000-4000-8000-000000000001",
                          "indicates", objs[0]["id"],
                          "intrusion-set--c0000000-0000-4000-8000-000000000001")]
    _fake_urlopen(monkeypatch, lambda i: _page(objs))
    with pytest.raises(RuntimeError, match=r"10.*4"):
        _src(tmp_path).download()            # 4 < 10÷2 → 守卫拦,读数没被坏行抬高


def test_download_page2_retried_once(tmp_path, key_env, monkeypatch):
    ind1 = indicator("indicator--b0000000-0000-4000-8000-000000000001",
                     "[ipv4-addr:value = '1.2.3.4']")
    g1 = group("intrusion-set--c0000000-0000-4000-8000-000000000001")
    rel = relationship("relationship--d0000000-0000-4000-8000-000000000001",
                       "indicates", ind1["id"], g1["id"])
    ind2 = indicator("indicator--b0000000-0000-4000-8000-000000000002",
                     "[domain-name:value = 'evil.example.com']")
    pauses = _no_sleep(monkeypatch)          # 记录页间/重试等待
    calls = _fake_urlopen(monkeypatch, lambda i: (
        _page([ind1, g1, rel], more=True, next_="x") if i == 1 else
        OSError("network down") if i == 2 else
        _page([ind2])))
    _src(tmp_path).download()                # 第 2 页第一次失败、重试成功
    lines = _data_file(tmp_path).read_text().splitlines()
    assert [json.loads(x) for x in lines] == [ind1, g1, rel, ind2]
    assert len(calls) == 3
    assert pauses                            # 等待函数被调用过


def test_download_page2_two_failures(tmp_path, key_env, monkeypatch):
    ind1 = indicator("indicator--b0000000-0000-4000-8000-000000000001",
                     "[ipv4-addr:value = '1.2.3.4']")
    g1 = group("intrusion-set--c0000000-0000-4000-8000-000000000001")
    rel = relationship("relationship--d0000000-0000-4000-8000-000000000001",
                       "indicates", ind1["id"], g1["id"])
    _fake_urlopen(monkeypatch, lambda i: (
        _page([ind1, g1, rel], more=True, next_="x") if i == 1 else
        OSError("network down")))
    with pytest.raises(RuntimeError):
        _src(tmp_path).download()
    assert not _data_file(tmp_path).exists()


def test_download_401_no_key_in_message(tmp_path, key_env, monkeypatch):
    def responder(i):
        return urllib.error.HTTPError(
            "https://api-pro.ransomware.live/x", 401, "Unauthorized",
            None, None)
    _fake_urlopen(monkeypatch, responder)
    with pytest.raises(RuntimeError) as ei:
        _src(tmp_path).download()
    assert KEY not in str(ei.value)


def test_download_cancelled_between_pages(tmp_path, key_env, monkeypatch):
    ind1 = indicator("indicator--b0000000-0000-4000-8000-000000000001",
                     "[ipv4-addr:value = '1.2.3.4']")
    g1 = group("intrusion-set--c0000000-0000-4000-8000-000000000001")
    rel = relationship("relationship--d0000000-0000-4000-8000-000000000001",
                       "indicates", ind1["id"], g1["id"])
    token = CancelToken()

    def responder(i):
        if i == 1:
            token.cancel()                   # 第 1 页返回后、第 2 页之前取消
            return _page([ind1, g1, rel], more=True, next_="x")
        return _page([])

    _fake_urlopen(monkeypatch, responder)
    with pytest.raises(Exception) as ei:
        _src(tmp_path).download(token=token)
    assert type(ei.value).__name__ == "CancelledError"
    assert not _data_file(tmp_path).exists()


# ── pattern 解析(纯函数)─────────────────────────────────────────

MD5 = "0b1d2e7bd7f535e427aa80adbb6a95d6"
SHA256 = "a" * 64


def test_parse_hash_patterns():
    p = parse_pattern(f"[file:hashes.'MD5' = '{MD5}']")
    assert p is not None
    assert p.root_type == "file"
    assert p.key_type == "hash"
    assert p.key == f"md5:{MD5}"
    p = parse_pattern(f"[file:hashes.'SHA-256' = '{SHA256.upper()}']")
    assert p is not None and p.key == f"sha256:{SHA256}"   # 小写归一


def test_parse_hash_declared_algo_length_mismatch_is_none():
    # 声明 MD5、值 64 位:不带前缀会被当成合法 sha256,必须带前缀互证
    assert parse_pattern(f"[file:hashes.'MD5' = '{SHA256}']") is None


def test_parse_network_traffic():
    p = parse_pattern(
        "[network-traffic:dst_ref.type = 'ipv4-addr' AND "
        "network-traffic:dst_ref.value = '1.2.3.4' AND "
        "network-traffic:dst_port = 443]")
    assert p is not None
    assert p.root_type == "network-traffic"
    assert p.ip == "1.2.3.4"
    assert p.port == 443 and isinstance(p.port, int)


def test_parse_ipv4_shapes():
    p = parse_pattern("[ipv4-addr:value = '5.252.191.0/24']")
    assert p is not None and p.root_type == "ipv4-addr"
    assert p.ip == "5.252.191.0/24"          # /24 网段按网段收(裁定 4)
    assert parse_pattern("[ipv4-addr:value = '5.252.191.5/24']") is None
    assert parse_pattern("[ipv4-addr:value = 'abc']") is None
    p = parse_pattern("[ipv4-addr:value = '1.2.3.4']")
    assert p is not None and p.ip == "1.2.3.4"


def test_parse_url_pattern():
    p = parse_pattern("[url:value = 'https://23.224.4.114']")
    assert p is not None and p.key_type == "url"
    assert p.key == "https://23.224.4.114/"  # normalize_url 补末尾斜杠
    assert parse_pattern("[url:value = 'ftp://1.2.3.4/']") is None


def test_parse_domain_pattern():
    p = parse_pattern("[domain-name:value = 'Example.COM']")
    assert p is not None and p.key_type == "domain"
    assert p.key == "example.com"


def test_parse_unknown_shapes_are_none():
    for bad in ("[user-account:account_type = 'tox']",
                "[ipv4-addr:value = '1.2.3.4' OR "
                "ipv4-addr:value = '5.6.7.8']",
                "[IPv4-Addr:Value = '1.2.3.4']",     # 大小写差一点都不认
                ""):
        assert parse_pattern(bad) is None, bad


# ── TLP 与 revoked(#1017 裁定 2:GREEN 也不收)────────────────────

def _tlp_fixture():
    """六个指标甲~己(white/green/amber/unknown/无标记/white+revoked),
    各自 indicates 对应团伙;甲的团伙另 derived-from 乙的团伙(乙被丢,
    该关系也丢)。"""
    objs = list(MARKINGS) + [identity()]
    tlp_of = {"甲": "white", "乙": "green", "丙": "amber",
              "丁": "unknown", "戊": None, "己": "white"}
    names = {"甲": "g-甲", "乙": "g-乙", "丙": "g-丙",
             "丁": "g-丁", "戊": "g-戊", "己": "g-己"}
    gids, iids, rids = {}, {}, {}
    for i, zh in enumerate(["甲", "乙", "丙", "丁", "戊", "己"], start=1):
        gids[zh] = f"intrusion-set--c0000000-0000-4000-8000-{i:012d}"
        iids[zh] = f"indicator--b0000000-0000-4000-8000-{i:012d}"
        rids[zh] = f"relationship--d0000000-0000-4000-8000-{i:012d}"
    for zh in tlp_of:
        tlp = tlp_of[zh]
        extra = {"revoked": True} if zh == "己" else {}
        objs.append(group(gids[zh], name=names[zh], tlp=tlp, **extra))
        # 指标己挂 WHITE 但 revoked: true → 丢;团伙同规则丢
        objs.append(indicator(
            iids[zh], f"[ipv4-addr:value = '10.0.{list(tlp_of).index(zh)}.9']",
            tlp=tlp, **extra))
        objs.append(relationship(rids[zh], "indicates", iids[zh],
                                 gids[zh], tlp=tlp))
    rd = "relationship--d0000000-0000-4000-8000-f00000000001"
    objs.append(relationship(rd, "derived-from", gids["甲"], gids["乙"]))
    return objs, gids, iids, rids, rd


def test_tlp_and_revoked_filtering(tmp_path):
    objs, gids, iids, rids, rd = _tlp_fixture()
    _write_jsonl(_data_file(tmp_path), objs)
    src = _src(tmp_path)
    # 只有甲(white)进 IP 库
    rows = list(src.harvest())
    assert [ip for ip, _ in rows] == ["10.0.0.9"]
    ev = dict(rows[0][1].to_dict())
    assert ev["extra"]["group_name"] == "g-甲"
    # 团伙:只有甲的团伙在索引里(乙 GREEN 也丢)
    assert set(src.stix_objects(list(gids.values()))) == {gids["甲"]}
    # 乙~己的 indicates 关系、甲→乙的 derived-from 全部不在
    gone = [rids[zh] for zh in ("乙", "丙", "丁", "戊", "己")] + [rd]
    assert src.stix_objects(gone) == {}


# ── 证据字段 ─────────────────────────────────────────────────────

def _hash_fixture(tmp_path, **group_extra):
    """哈希指标 + 带网址/first_seen/aliases 的团伙 → harvest_keys 一行。"""
    gid = "intrusion-set--c0000000-0000-4000-8000-000000000001"
    iid = "indicator--b0000000-0000-4000-8000-000000000001"
    refs = [{"source_name": "source", "url": "https://kroll.example/a"}]
    ind = indicator(iid, f"[file:hashes.'MD5' = '{MD5}']",
                    valid_from="2026-05-03T11:17:27.419Z",
                    indicator_types=["malicious-activity"],
                    labels=["hash md5"], description="d",
                    external_references=refs)
    g = group(gid, name="akira",
              external_references=[{"source_name": "ransomware.live",
                                    "url": "https://www.ransomware.live/"
                                          "group/akira"}],
              first_seen="2025-03-01T00:00:00.000Z", aliases=["AKIRA"],
              **group_extra)
    rel = relationship("relationship--d0000000-0000-4000-8000-000000000001",
                       "indicates", iid, gid)
    _write_jsonl(_data_file(tmp_path),
                 list(MARKINGS) + [identity(), g, ind, rel])
    return _src(tmp_path)


def test_evidence_fields_hash_indicator(tmp_path):
    src = _hash_fixture(tmp_path)
    key, ev = next(src.harvest_keys())
    assert key == f"md5:{MD5}"
    assert ev.classification_type == "malware"
    assert ev.verdict == "malicious"
    assert ev.malware_name is None           # 团伙名不放家族槽
    assert ev.confidence is None
    assert ev.first_seen == "2026-05-03T11:17:27.419Z"   # = valid_from 原文
    assert ev.native_categories == ["malicious-activity"]
    assert ev.tags == ["hash md5"]
    assert ev.comment == "d"
    assert ev.last_seen is None              # modified 不是「最后见到」
    assert list(ev.extra.keys()) == [        # extra 键插入序钉死(键序入库)
        "indicator_stix_id", "source_url", "group_name", "group_stix_id",
        "group_url", "group_first_seen", "group_aliases"]
    assert ev.extra == {
        "indicator_stix_id": "indicator--b0000000-0000-4000-8000-000000000001",
        "source_url": "https://kroll.example/a",
        "group_name": "akira",
        "group_stix_id": "intrusion-set--c0000000-0000-4000-8000-000000000001",
        "group_url": "https://www.ransomware.live/group/akira",
        "group_first_seen": "2025-03-01T00:00:00.000Z",
        "group_aliases": ["AKIRA"],
    }


def test_evidence_port_indicator(tmp_path):
    gid = "intrusion-set--c0000000-0000-4000-8000-000000000001"
    iid = "indicator--b0000000-0000-4000-8000-000000000001"
    ind = indicator(iid, "[network-traffic:dst_ref.type = 'ipv4-addr' AND "
                         "network-traffic:dst_ref.value = '5.6.7.8' AND "
                         "network-traffic:dst_port = 443]")
    g = group(gid)
    rel = relationship("relationship--d0000000-0000-4000-8000-000000000001",
                       "indicates", iid, gid)
    _write_jsonl(_data_file(tmp_path),
                 list(MARKINGS) + [identity(), g, ind, rel])
    src = _src(tmp_path)
    ip, ev = next(src.harvest())
    assert ip == "5.6.7.8"
    assert ev.classification_type == "blacklist"
    assert ev.extra["port"] == 443 and isinstance(ev.extra["port"], int)
    assert list(ev.extra.keys())[0] == "port"   # 端口在最前(和 threatfox 一致)


def test_evidence_indicator_without_group(tmp_path):
    ind = indicator("indicator--b0000000-0000-4000-8000-000000000001",
                    f"[file:hashes.'MD5' = '{MD5}']")
    _write_jsonl(_data_file(tmp_path), list(MARKINGS) + [identity(), ind])
    _key, ev = next(_src(tmp_path).harvest_keys())
    assert not [k for k in ev.extra if k.startswith("group_")]


def test_evidence_group_without_url(tmp_path):
    gid = "intrusion-set--c0000000-0000-4000-8000-000000000001"
    iid = "indicator--b0000000-0000-4000-8000-000000000001"
    ind = indicator(iid, f"[file:hashes.'MD5' = '{MD5}']")
    g = group(gid)                            # 无 external_references
    rel = relationship("relationship--d0000000-0000-4000-8000-000000000001",
                       "indicates", iid, gid)
    _write_jsonl(_data_file(tmp_path),
                 list(MARKINGS) + [identity(), g, ind, rel])
    _key, ev = next(_src(tmp_path).harvest_keys())
    assert ev.extra["group_name"] == "akira"
    assert "group_url" not in ev.extra        # 不自己拼网址


# ── 入库端到端 ───────────────────────────────────────────────────

def _e2e_file(tmp_path):
    gid = "intrusion-set--c0000000-0000-4000-8000-000000000001"
    mk = lambda n, pat: indicator(
        f"indicator--b0000000-0000-4000-8000-{n:012d}", pat)
    ind_ip = mk(1, "[ipv4-addr:value = '1.2.3.4']")
    ind_port = mk(2, "[network-traffic:dst_ref.type = 'ipv4-addr' AND "
                     "network-traffic:dst_ref.value = '5.6.7.8' AND "
                     "network-traffic:dst_port = 443]")
    ind_hash = mk(3, f"[file:hashes.'SHA-256' = '{SHA256}']")
    ind_dom = mk(4, "[domain-name:value = 'evil.example.com']")
    ind_unknown = mk(5, "[user-account:account_type = 'tox']")
    ind_slash24 = mk(6, "[ipv4-addr:value = '5.252.191.0/24']")
    rels = [relationship(
        f"relationship--d0000000-0000-4000-8000-{n:012d}", "indicates",
        o["id"], gid) for n, o in enumerate(
        [ind_ip, ind_port, ind_hash, ind_dom, ind_unknown, ind_slash24],
        start=1)]
    _write_jsonl(_data_file(tmp_path),
                 list(MARKINGS) + [identity(), group(gid),
                                   ind_ip, ind_port, ind_hash, ind_dom,
                                   ind_unknown, ind_slash24] + rels)


def test_rebuild_end_to_end(tmp_path):
    _e2e_file(tmp_path)
    from ipdb._strkeys import rebuild_with_keys
    src = _src(tmp_path)
    ip_rows = rebuild_with_keys(src)
    assert ip_rows == 3                      # 纯地址形 + 带端口形 + /24 网段
    assert len(src.query("1.2.3.4")) == 1
    rows = src.query("5.6.7.8")
    assert len(rows) == 1 and rows[0]["extra"]["port"] == 443
    assert len(src.query("5.252.191.7")) == 1   # /24 从 harvest 一路进 IP 库(fix-B1 5e)
    assert len(src.query_key(f"sha256:{SHA256}")) == 1
    assert len(src.query_key("evil.example.com")) == 1
    assert src.query_key("not-a-key.example") == []
    # 认不出的形状两边都没有
    assert len(src.query("203.0.113.99")) == 0
    assert src.query_key("tox") == []


def test_harvest_keys_bad_line_counted_not_raised(tmp_path, caplog):
    import logging
    ind = {"type": "indicator", "spec_version": "2.1",
           "id": "indicator--b0000000-0000-4000-8000-000000000001",
           "pattern": 123,                   # pattern 不是字符串
           "valid_from": "2026-05-03T11:17:27.419Z",
           "object_marking_refs": [MARK_IDS["white"]]}
    _write_jsonl(_data_file(tmp_path), list(MARKINGS) + [ind])
    src = _src(tmp_path)
    with caplog.at_level(logging.INFO, logger=SRC_MOD):
        assert list(src.harvest_keys()) == []
    log = " ".join(r.getMessage() for r in caplog.records)
    assert "skipped=1" in log


def test_harvest_bad_json_lines_counted_in_log(tmp_path, caplog):
    # 坏行计数(fix-B1 ④/⑦):一行解析失败 + 一行非对象,合计 2,
    # 汇总日志 bad_json_lines=2 可见,其余行照常返回
    import logging
    gid = "intrusion-set--c0000000-0000-4000-8000-000000000001"
    iid = "indicator--b0000000-0000-4000-8000-000000000001"
    ind = indicator(iid, f"[file:hashes.'MD5' = '{MD5}']")
    rel = relationship("relationship--d0000000-0000-4000-8000-000000000001",
                       "indicates", iid, gid)
    path = _data_file(tmp_path)
    _write_jsonl(path, list(MARKINGS) + [group(gid), ind, rel])
    with open(path, "a", encoding="utf-8") as f:
        f.write("这不是 JSON\n123\n")
    src = _src(tmp_path)
    with caplog.at_level(logging.INFO, logger=SRC_MOD):
        rows = list(src.harvest_keys())
    assert [k for k, _ in rows] == [f"md5:{MD5}"]   # 其余行照常
    log = " ".join(r.getMessage() for r in caplog.records)
    assert "bad_json_lines=2" in log


def test_marking_definition_non_object_definition_dropped(tmp_path):
    # definition 不是对象的 marking-definition:按「没有 tlp」处理,
    # 这个标记不放行,建索引不抛(fix-B1 ⑦,宁少算)
    bad_mark = {"type": "marking-definition", "spec_version": "2.1",
                "id": MARK_IDS["unknown"],
                "created": "2020-01-01T00:00:00.000Z",
                "definition_type": "tlp", "definition": "TLP:AMBER"}
    ind = indicator("indicator--b0000000-0000-4000-8000-000000000001",
                    "[ipv4-addr:value = '1.2.3.4']",
                    object_marking_refs=[MARK_IDS["unknown"]])
    _write_jsonl(_data_file(tmp_path), [bad_mark, ind])
    assert list(_src(tmp_path).harvest()) == []


# ── 关系查询(B2 契约)────────────────────────────────────────────

def _relations_fixture(tmp_path):
    aid = "intrusion-set--c0000000-0000-4000-8000-000000000001"
    bid = "intrusion-set--c0000000-0000-4000-8000-000000000002"
    cid = "intrusion-set--c0000000-0000-4000-8000-000000000003"
    t1 = "attack-pattern--e0000000-0000-4000-8000-000000000001"
    w1 = "tool--e0000000-0000-4000-8000-000000000002"
    iid = "indicator--b0000000-0000-4000-8000-000000000001"
    r_ind = "relationship--d0000000-0000-4000-8000-000000000001"
    r_u1 = "relationship--d0000000-0000-4000-8000-000000000002"
    r_u2 = "relationship--d0000000-0000-4000-8000-000000000003"
    r_d1 = "relationship--d0000000-0000-4000-8000-000000000004"
    r_d2 = "relationship--d0000000-0000-4000-8000-000000000005"
    a = group(aid, name="akira", description="double extortion")
    b = group(bid, name="older-gang")
    c = group(cid, name="successor")
    t = attack_pattern(t1, external_references=[
        {"source_name": "mitre-attack", "url":
         "https://attack.mitre.org/techniques/T1566/",
         "external_id": "T1566"}])
    w = tool(w1)
    ind = indicator(iid, "[ipv4-addr:value = '1.2.3.4']")
    _write_jsonl(_data_file(tmp_path), list(MARKINGS) + [identity(), a, b, c,
                  t, w, ind,
                  relationship(r_ind, "indicates", iid, aid),
                  relationship(r_u1, "uses", aid, t1),
                  relationship(r_u2, "uses", aid, w1),
                  relationship(r_d1, "derived-from", aid, bid),
                  relationship(r_d2, "derived-from", cid, aid)])
    return _src(tmp_path), aid, bid, cid, t1, w1, r_ind, r_u1, r_u2, r_d1, r_d2


def _row_of(src):
    _ip, ev = next(src.harvest())
    return {"source": src.name, **ev.to_dict()}   # B2 传入形状:带 source


EIGHT_KEYS = ("stix_type", "stix_id", "name", "description", "first_seen",
              "aliases", "tool_types", "external_references")


def test_related_objects_full(tmp_path):
    (src, aid, bid, cid, t1, w1,
     r_ind, r_u1, r_u2, r_d1, r_d2) = _relations_fixture(tmp_path)
    out = src.related_objects([_row_of(src)])
    assert len(out) == 5                     # indicates + 2×uses + 2×derived
    kinds = [(o["relationship_type"], o["direction"]) for o in out]
    assert kinds == [("indicates", "out"), ("uses", "out"), ("uses", "out"),
                     ("derived-from", "out"), ("derived-from", "in")]
    assert all(o["source"] == "ransomware_live" for o in out)
    assert [o["object"]["stix_id"] for o in out] == [aid, t1, w1, bid, cid]
    assert [o["relationship_id"] for o in out] == [r_ind, r_u1, r_u2, r_d1,
                                                   r_d2]
    for o in out:
        for k in EIGHT_KEYS:
            assert k in o["object"], k
    assert out[0]["object"]["name"] == "akira"
    assert out[0]["object"]["stix_type"] == "intrusion-set"
    assert out[1]["object"]["stix_type"] == "attack-pattern"
    refs = out[1]["object"]["external_references"][0]
    assert refs["source_name"] == "mitre-attack" and refs["external_id"] == \
        "T1566"
    assert out[2]["object"]["stix_type"] == "tool"
    assert out[2]["object"]["tool_types"] == ["malware"]
    assert out[0]["object"]["tool_types"] == []


def test_related_objects_dedup_same_group(tmp_path):
    (src, aid, *_rest) = _relations_fixture(tmp_path)
    # 两个指标都 indicates 同一团伙 A → indicates 一项、uses 不重复
    gid = aid
    iid2 = "indicator--b0000000-0000-4000-8000-000000000002"
    extra = [indicator(iid2, "[ipv4-addr:value = '9.9.9.9']"),
             relationship("relationship--d0000000-0000-4000-8000-f0000000001",
                          "indicates", iid2, gid)]
    with open(_data_file(tmp_path), "a", encoding="utf-8") as f:
        for o in extra:
            f.write(json.dumps(o) + "\n")    # 追加改内容,签名随大小变
    rows = []
    for _ip, ev in src.harvest():
        rows.append({"source": src.name, **ev.to_dict()})
    out = src.related_objects(rows)
    indicates = [o for o in out if o["relationship_type"] == "indicates"]
    uses = [o for o in out if o["relationship_type"] == "uses"]
    assert len(indicates) == 1
    assert len(uses) == 2                     # 夹具本有 T1+W1 两条,不因第二行重复
    assert uses[0]["object"]["stix_id"] != uses[1]["object"]["stix_id"]


def test_related_objects_edge_cases(tmp_path):
    (src, *_rest) = _relations_fixture(tmp_path)
    assert src.related_objects([]) == []
    # 证据行没有 group_stix_id → []
    _ip, ev = next(src.harvest())
    row = ev.to_dict()
    stripped = {**row, "extra": {k: v for k, v in row["extra"].items()
                                 if k != "group_stix_id"}}
    assert src.related_objects([stripped]) == []
    # 团伙不在索引里(文件换了、团伙被 TLP 丢了)→ []
    ghost = {**row, "extra": {**row["extra"],
                              "group_stix_id": "intrusion-set--f0000000-0000"
                                               "-4000-8000-000000000009"}}
    assert src.related_objects([ghost]) == []


def test_related_objects_group_without_indicates_skipped(tmp_path):
    # 团伙在索引里、也有 uses,但没有任何 indicates 关系指它(fix-B1 ①
    # P2-1:文件换版窗口):relationship_id 拿不到 → 整组跳过,输出空列表
    gid = "intrusion-set--c0000000-0000-4000-8000-000000000001"
    t1 = "attack-pattern--e0000000-0000-4000-8000-000000000001"
    _write_jsonl(_data_file(tmp_path), list(MARKINGS) + [
        group(gid), attack_pattern(t1),
        relationship("relationship--d0000000-0000-4000-8000-000000000001",
                     "uses", gid, t1)])
    src = _src(tmp_path)
    row = {"source": "ransomware_live",
           "extra": {"group_stix_id": gid,
                     "indicator_stix_id":
                         "indicator--b0000000-0000-4000-8000-0000000000ff"}}
    assert src.related_objects([row]) == []


def test_related_objects_multi_group_order(tmp_path):
    # 两个团伙:顺序照 _base.py 契约钉 —— 先各团伙 indicates,再逐团伙
    # uses,最后逐团伙 derived-from(fix-B1 5d)
    aid = "intrusion-set--c0000000-0000-4000-8000-000000000001"
    bid = "intrusion-set--c0000000-0000-4000-8000-000000000002"
    ia = "indicator--b0000000-0000-4000-8000-000000000001"
    ib = "indicator--b0000000-0000-4000-8000-000000000002"
    ta = "attack-pattern--e0000000-0000-4000-8000-000000000001"
    tb = "attack-pattern--e0000000-0000-4000-8000-000000000002"
    r_ia = "relationship--d0000000-0000-4000-8000-000000000001"
    r_ib = "relationship--d0000000-0000-4000-8000-000000000002"
    r_ua = "relationship--d0000000-0000-4000-8000-000000000003"
    r_ub = "relationship--d0000000-0000-4000-8000-000000000004"
    r_d = "relationship--d0000000-0000-4000-8000-000000000005"
    _write_jsonl(_data_file(tmp_path), list(MARKINGS) + [
        identity(), group(aid), group(bid),
        indicator(ia, "[ipv4-addr:value = '1.2.3.4']"),
        indicator(ib, "[ipv4-addr:value = '9.9.9.9']"),
        attack_pattern(ta), attack_pattern(tb),
        relationship(r_ia, "indicates", ia, aid),
        relationship(r_ib, "indicates", ib, bid),
        relationship(r_ua, "uses", aid, ta),
        relationship(r_ub, "uses", bid, tb),
        relationship(r_d, "derived-from", aid, bid)])
    src = _src(tmp_path)
    rows = [{"source": src.name, **ev.to_dict()}
            for _ip, ev in src.harvest()]
    out = src.related_objects(rows)
    got = [(o["relationship_type"], o["direction"], o["relationship_id"],
            o["object"]["stix_id"]) for o in out]
    assert got == [
        ("indicates", "out", r_ia, aid),
        ("indicates", "out", r_ib, bid),
        ("uses", "out", r_ua, ta),
        ("uses", "out", r_ub, tb),
        ("derived-from", "out", r_d, bid),      # A 的 out:承继自 B
        ("derived-from", "in", r_d, aid),       # B 的 in:A 承继自 B
    ]


def test_related_objects_row_without_indicator_id_falls_back(tmp_path):
    # 证据行没带 indicator_stix_id:退该团伙第一条 indicates(fix-B1 5d)
    (src, aid, _bid, _cid, _t1, _w1, r_ind, *_rest) = _relations_fixture(
        tmp_path)
    _ip, ev = next(src.harvest())
    row = ev.to_dict()
    stripped = {**row, "extra": {k: v for k, v in row["extra"].items()
                                 if k != "indicator_stix_id"}}
    out = src.related_objects([stripped])
    assert out and out[0]["relationship_type"] == "indicates"
    assert out[0]["relationship_id"] == r_ind


def test_object_view_name_falls_back_to_stix_id(tmp_path):
    # 放行对象没有 name:name 回退成 STIX id,恒为字符串(fix-B1 ⑩:
    # 查询接口响应模型 name 必填,真数据缺 name 不能回 null)
    gid = "intrusion-set--c0000000-0000-4000-8000-000000000001"
    iid = "indicator--b0000000-0000-4000-8000-000000000001"
    g = group(gid)
    del g["name"]
    rel = relationship("relationship--d0000000-0000-4000-8000-000000000001",
                       "indicates", iid, gid)
    _write_jsonl(_data_file(tmp_path),
                 list(MARKINGS) + [identity(), g,
                                   indicator(iid,
                                             "[ipv4-addr:value = '1.2.3.4']"),
                                   rel])
    src = _src(tmp_path)
    out = src.related_objects([{"source": src.name,
                                "extra": {"group_stix_id": gid}}])
    assert len(out) == 1
    assert isinstance(out[0]["object"]["name"], str)
    assert out[0]["object"]["name"] == gid


def test_object_view_shape_hardening():
    """#1017 终审 P2-5(a):_object_view 只放行响应模型能序列化的形状。
    响应模型 StixObjectOut(_api_models.py)对 description / first_seen 是
    Optional[str]、对 aliases / tool_types / external_references 三个列表
    只校验是 list;发布者哪天给出别的形状,原样透传会让 /api/lookup?q=
    在响应序列化时回 500、连带主查询失败(_registry.py 的 try/except 只
    管取数,管不到这一层的形状)。标量非字符串 → None;列表只留字符串 /
    字典元素,顺序不变。"""
    obj = {
        "type": "intrusion-set",
        "id": "intrusion-set--c0000000-0000-4000-8000-000000000009",
        "name": "g",
        "description": 42,
        "first_seen": ["2022-03"],
        "aliases": ["a", 7, None, "b"],
        "tool_types": ["t1", 2, None],
        "external_references": [None, "not-a-dict",
                                {"source_name": "mitre-attack", "external_id": "G1"}],
    }
    v = RansomwareLiveSource._object_view(obj)
    assert v["description"] is None
    assert v["first_seen"] is None
    assert v["aliases"] == ["a", "b"]
    assert v["tool_types"] == ["t1"]
    assert v["external_references"] == [{"source_name": "mitre-attack", "external_id": "G1"}]


def test_index_cache_refreshed_on_file_change(tmp_path):
    iid1 = "indicator--b0000000-0000-4000-8000-000000000001"
    iid2 = "indicator--b0000000-0000-4000-8000-000000000002"
    ind1 = indicator(iid1, f"[file:hashes.'MD5' = '{MD5}']")
    _write_jsonl(_data_file(tmp_path), list(MARKINGS) + [identity(), ind1])
    src = _src(tmp_path)
    assert len(list(src.harvest_keys())) == 1
    ind2 = indicator(iid2, f"[file:hashes.'SHA-256' = '{SHA256}']")
    _write_jsonl(_data_file(tmp_path),
                 list(MARKINGS) + [identity(), ind1, ind2])  # 新文件新内容
    assert len(list(src.harvest_keys())) == 2


# ── 源属性与 stix_objects ────────────────────────────────────────

def test_source_attributes():
    cls = RansomwareLiveSource
    assert cls.name == "ransomware_live"
    assert cls.category == "threat"
    assert cls.fields == ("is_malicious",)
    assert cls.verdict == "malicious"
    assert cls.url == ("https://api-pro.ransomware.live/taxii2/intel/"
                       "collections/6d1c4c3e-6a4f-5d6b-9a63-1f0f5c1e7a01/"
                       "objects/")
    assert cls.filename == "ransomware_live.jsonl"
    assert cls.stale_days == 1
    assert cls.reliability == 0.70
    assert cls.infra_noise_filter is True
    assert cls.has_keys is True
    assert cls.provenance_tier == "A"
    assert cls.authoritative_for == ()
    assert not hasattr(cls, "derived")
    assert cls.has_related_objects is True


def test_stix_objects_and_relationship_ids(tmp_path):
    (src, aid, _bid, _cid, t1, _w1,
     r_ind, r_u1, _r_u2, _r_d1, _r_d2) = _relations_fixture(tmp_path)
    got = src.stix_objects([aid, t1, IDENTITY_ID, MARK_IDS["white"],
                            "intrusion-set--f0000000-0000-4000-8000-"
                            "000000000009"])
    assert set(got) == {aid, t1, IDENTITY_ID, MARK_IDS["white"]}
    assert got[aid] == group(aid, description="double extortion")
    assert got[IDENTITY_ID] == identity()    # 无标记 identity 经 created_by_ref 入索引
    assert got[MARK_IDS["white"]] == _marking(MARK_IDS["white"], "white")
    out = src.related_objects([_row_of(src)])
    assert [(o["relationship_type"], o["relationship_id"]) for o in out] == \
        [("indicates", r_ind), ("uses", r_u1),
         ("uses", _r_u2), ("derived-from", _r_d1),
         ("derived-from", _r_d2)]


# ── #1371:收割键类型 ⊆ key_types 声明 ──────────────────────────────

def test_harvest_key_types_within_declaration(tmp_path):
    """#1371 验收 2(decisions.md D2):parse_pattern 五分支三类键都能产,
    声明三类;本例三类各喂一个 indicator,收割类型必须落在声明里。"""
    from ipdb import _revindex
    ind = lambda iid, pat: indicator(
        iid, pat, valid_from="2026-05-03T11:17:27.419Z",
        indicator_types=["malicious-activity"], labels=["l"], description="d")
    objs = [identity(),
            ind("indicator--b0000000-0000-4000-8000-000000000001",
                f"[file:hashes.'MD5' = '{MD5}']"),
            ind("indicator--b0000000-0000-4000-8000-000000000002",
                "[url:value = 'https://23.224.4.114']"),
            ind("indicator--b0000000-0000-4000-8000-000000000003",
                "[domain-name:value = 'akira.example']")]
    _write_jsonl(_data_file(tmp_path), list(MARKINGS) + objs)
    src = _src(tmp_path)
    seen = {_revindex.key_type_of(k) for k, _ in src.harvest_keys()}
    seen.discard(None)
    assert seen == {"domain", "url", "hash"}
    assert seen <= set(RansomwareLiveSource.key_types)
