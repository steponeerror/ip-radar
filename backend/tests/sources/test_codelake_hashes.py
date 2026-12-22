"""codelake_hashes(#1806)— 纯哈希键源(单列 sha256 明细 txt,零 IP 行)。

夹具 ≤10 行,覆盖 checklist §5 五条断言:计数、query_key 逐字段、
IP 行钉死(纯键源 = 不产 IP 行)、该丢的丢(非十六进制 / 长度不符)、
无 extra.native_type。一行一键一证据;重复行不预合并(certsi_hashes /
netapi_domains 同规)。坏源三层检查:零条目(形状探针 + _strkeys 零行
守卫)、条目数掉一半(头注 indicator 计数对旧文件头注计数减半守卫)、
200 但全 HTML(基类 HTML 拒收 + 头注探针)。
"""
import logging
from pathlib import Path

from ipdb._registry import Registry
from ipdb._sources._base import DEFAULT_USER_AGENT
from ipdb._sources._lmdb import count_path
from ipdb._sources.codelake_hashes import CodelakeHashesSource
from ipdb._strkeys import rebuild_with_keys

_A = "a" * 64          # 行 1:合法 sha256
_B = "b" * 64          # 行 2:合法 sha256
_C = "c" * 63          # 63 位(长度不符 → 丢)
_D = "z" * 64          # 非 hex(归一函数拒收 → 丢)
_E = "d" * 32          # 32 位 md5 长度(声明 sha256 不符 → 丢)
_F = "e" * 64          # 行 6:合法(重复行用)
_G = "1" * 64          # 行 8:合法(重复行用;凑够探针下限 5 行以上)

_HEADER = "# codelake research — malicious-hashes (sha256)"
_GENERATED = "# generated 2026-12-22T02:08:47Z · 6 indicators"
_BLANK = "#"

# 行 1-2:合法;行 3:63 位;行 4:非 hex;行 5:_E(md5 长度);
# 行 6-7:_F 重复;行 8-9:_G 重复;行 10 空行不计数。
# (真实上游头注声明数 = 正文数据行数;夹具声明 6 = 可解析 6 行,
# 对账守卫放行。)
_FIXTURE = "\n".join([
    _HEADER,
    "# Attributed supply-chain IOCs. Free tier. https://research.codelake.dev",
    _GENERATED,
    _BLANK,
    _A,
    _B,
    _C,
    _D,
    _E,
    _F,
    _F,
    _G,
    _G,
    "",
]) + "\n"

_ACCEPTED_ROWS = 6      # 行 5,6,10,11,12,13(行 14 空行不计;7,8,9 拒)


class _Resp:
    """urlopen mock:真走 download_file 的 chunk 循环(#1281 桩点)。"""

    def __init__(self, b):
        self._b, self._done = b, False
        self.headers = {"Content-Length": str(len(b))}

    def read(self, n=-1):
        if self._done:
            return b""
        self._done = True
        return self._b

    def geturl(self):
        return "stub"

    def __enter__(self):
        return self

    def __exit__(self, *a):
        return False


def _patch_download(monkeypatch, body: bytes):
    monkeypatch.setattr(
        "ipdb._sources._download.urllib.request.urlopen",
        lambda req, timeout=120: _Resp(body))


def _build(tmp_path: Path, body: str = _FIXTURE):
    (tmp_path / "codelake_hashes.txt").write_text(body)
    src = CodelakeHashesSource(data_dir=tmp_path)
    ip_rows = rebuild_with_keys(src)
    key_rows = int(count_path(src.keys_base).read_text())
    return src, ip_rows, key_rows


# ── 下载守卫(#1164 形状探针;坏源三层检查)──────────────────────

def test_download_rejects_error_page_keeps_old_file(tmp_path, monkeypatch):
    """200 但全 HTML:头注探针不命中,拒收,旧文件字节不动。"""
    old = _FIXTURE.encode()
    (tmp_path / "codelake_hashes.txt").write_bytes(old)
    _patch_download(
        monkeypatch,
        b"<html><body>error code 1020: Access denied - Cloudflare</body></html>\n")
    import pytest
    with pytest.raises(RuntimeError, match="no codelake research header"):
        CodelakeHashesSource(data_dir=tmp_path).download()
    assert (tmp_path / "codelake_hashes.txt").read_bytes() == old
    assert not (tmp_path / "codelake_hashes.txt.tmp").exists()


def test_download_rejects_zero_entry_feed_keeps_old_file(tmp_path, monkeypatch):
    """零条目:头注在但数据行不足下限(写了一半的再生文件),拒收。"""
    old = _FIXTURE.encode()
    (tmp_path / "codelake_hashes.txt").write_bytes(old)
    body = "\n".join([_HEADER, _GENERATED, _A]) + "\n"
    _patch_download(monkeypatch, body.encode())
    import pytest
    with pytest.raises(RuntimeError, match="at least"):
        CodelakeHashesSource(data_dir=tmp_path).download()
    assert (tmp_path / "codelake_hashes.txt").read_bytes() == old


def test_download_rejects_half_count_drop_keeps_old_file(tmp_path, monkeypatch):
    """缩水守卫:新正文可解析行数(6,头注如实声明)< 旧文件头注声明数
    (100)的一半(= 上游自己把声明数改小 / 数据面缩水),拒收。"""
    old = _FIXTURE.replace(_GENERATED,
                           "# generated 2026-12-22T01:08:47Z · 100 indicators")
    (tmp_path / "codelake_hashes.txt").write_text(old)
    body = _FIXTURE   # 头注声明 6,正文可解析 6;6*2 < 100
    _patch_download(monkeypatch, body.encode())
    import pytest
    with pytest.raises(RuntimeError, match="dropped from"):
        CodelakeHashesSource(data_dir=tmp_path).download()
    assert (tmp_path / "codelake_hashes.txt").read_text() == old


def test_download_rejects_truncated_transfer_keeps_old_file(tmp_path, monkeypatch):
    """截断传输(#1821 r2 P1-2 证红):头注完好、声明数不变(100),
    正文只剩 5 行合法行 —— 头注对账守卫必拒。"""
    old = _FIXTURE.replace(_GENERATED,
                           "# generated 2026-12-22T01:08:47Z · 100 indicators")
    (tmp_path / "codelake_hashes.txt").write_text(old)
    body = "\n".join([
        _HEADER,
        "# Attributed supply-chain IOCs. Free tier. https://research.codelake.dev",
        "# generated 2026-12-22T02:08:47Z · 100 indicators",
        _A,
        _B,
        _A,
        _G,
        _G,
        "",
    ]) + "\n"
    _patch_download(monkeypatch, body.encode())
    import pytest
    with pytest.raises(RuntimeError, match="header declares 100 indicators"):
        CodelakeHashesSource(data_dir=tmp_path).download()
    assert (tmp_path / "codelake_hashes.txt").read_text() == old


def test_download_warns_and_degrades_on_offformat_count_line(tmp_path, monkeypatch, caplog):
    """头注计数行格式漂移(#1821 r2 P2-9):正则不匹配 → 两道半量层
    降级为只剩旧文件缩水守卫,不静默,打 WARN 后照常收。"""
    (tmp_path / "codelake_hashes.txt").write_text(_FIXTURE)
    body = _FIXTURE.replace(
        _GENERATED,
        "# generated 2026-12-22T02:08:47Z ~ 6 indicators")   # 分隔符漂移
    _patch_download(monkeypatch, body.encode())
    caplog.set_level(logging.WARNING, logger="ipdb._sources.codelake_hashes")
    CodelakeHashesSource(data_dir=tmp_path).download()
    assert any("off-format" in r.getMessage() for r in caplog.records)
    assert (tmp_path / "codelake_hashes.txt").read_text() == body


def test_download_accepts_growing_feed(tmp_path, monkeypatch):
    """计数上行(常态:上游只增)照常落地,字节一致。"""
    old = _FIXTURE.replace(_GENERATED,
                           "# generated 2026-12-22T01:08:47Z · 4 indicators")
    (tmp_path / "codelake_hashes.txt").write_text(old)
    stub = _FIXTURE.encode()
    _patch_download(monkeypatch, stub)
    CodelakeHashesSource(data_dir=tmp_path).download()
    assert (tmp_path / "codelake_hashes.txt").read_bytes() == stub


def test_download_rejects_wrong_shape_list_keeps_old_file(tmp_path, monkeypatch):
    """没有本源头注的 64 位 hex 清单(别家数据面)不收。"""
    old = _FIXTURE.encode()
    (tmp_path / "codelake_hashes.txt").write_bytes(old)
    _patch_download(monkeypatch, (_A + "\n").encode())
    import pytest
    with pytest.raises(RuntimeError, match="no codelake research header"):
        CodelakeHashesSource(data_dir=tmp_path).download()
    assert (tmp_path / "codelake_hashes.txt").read_bytes() == old


def test_download_sends_default_user_agent(tmp_path, monkeypatch):
    seen: dict = {}

    def fake(req, timeout=120):
        seen["headers"] = {"User-Agent": req.headers["User-agent"]}
        return _Resp(_FIXTURE.encode())
    monkeypatch.setattr(
        "ipdb._sources._download.urllib.request.urlopen", fake)
    CodelakeHashesSource(data_dir=tmp_path).download()
    assert seen["headers"] == {"User-Agent": DEFAULT_USER_AGENT}


# ── harvest_keys:计数 / 逐字段 / 该丢的丢 / 重复行不预合并 ──────

def test_harvest_keys_counts_and_summary(tmp_path, caplog):
    """IP 库 0 行;键库 = 6(合法 6 行,含重复行证据);INFO 摘要
    rows=9 accepted=6 dropped=3 分账对得上(hash-length=1:32 位 md5
    长度冒充 sha256 声明;hash-rejected=2:63 位长度不足 + 非 hex)。"""
    caplog.set_level(logging.INFO, logger="ipdb._sources.codelake_hashes")
    src, ip_rows, key_rows = _build(tmp_path)
    assert ip_rows == 0
    assert key_rows == _ACCEPTED_ROWS
    record = next(r for r in caplog.records if "keys harvest" in r.getMessage())
    assert "rows=9" in record.getMessage()
    assert f"accepted={_ACCEPTED_ROWS}" in record.getMessage()
    assert "dropped=3" in record.getMessage()   # 字段名 dropped 同 threatfox #1198 口径
    assert "hash-length=1" in record.getMessage()
    assert "hash-rejected=2" in record.getMessage()


def test_header_freshness_logged(tmp_path, caplog):
    """头注 generated 时间戳打一行 INFO 留新鲜度痕(codelake 域名面同规)。"""
    caplog.set_level(logging.INFO, logger="ipdb._sources.codelake_hashes")
    src, _, _ = _build(tmp_path)
    assert any("generated" in r.getMessage() for r in caplog.records)


def test_query_key_fields_pinned(tmp_path):
    """query_key 逐字段:blacklist / malicious(哈希 × blacklist 零源格
    第一个源,#1806);feed 自己的标签进 native_categories;无时间槽、
    无 extra。"""
    src, _, _ = _build(tmp_path)
    got = src.query_key(f"sha256:{_A}")
    assert len(got) == 1
    row = got[0]
    assert row["classification_type"] == "blacklist"
    assert row["verdict"] == "malicious"
    assert row.get("native_categories") == ["malicious-hashes"]
    assert row.get("first_seen") is None
    assert row.get("last_seen") is None
    assert row.get("extra", {}) == {}
    assert src.query_key(f"sha256:{_B}")[0]["classification_type"] == "blacklist"
    assert src.query_key("nobody") == []


def test_duplicate_lines_are_separate_evidence(tmp_path):
    src, _, key_rows = _build(tmp_path)
    assert len(src.query_key(f"sha256:{_F}")) == 2
    assert key_rows == _ACCEPTED_ROWS


def test_bad_rows_dropped(tmp_path):
    """该丢的丢:63 位(长度不足)、非 hex(归一拒收)、32 位(md5 长度
    冒充 sha256 声明)都不产键。"""
    src, _, key_rows = _build(tmp_path)
    assert src.query_key(f"sha256:{_C}") == []
    assert src.query_key(f"sha256:{_D}") == []
    assert src.query_key(f"sha256:{_E}") == []
    assert key_rows == _ACCEPTED_ROWS


def test_no_extra_native_type(tmp_path):
    src, _, _ = _build(tmp_path)
    for key in (f"sha256:{_A}", f"sha256:{_B}", f"sha256:{_F}"):
        for row in src.query_key(key):
            assert "native_type" not in row.get("extra", {})


def test_harvest_yields_no_ip_rows(tmp_path):
    src, _, _ = _build(tmp_path)
    assert list(src.harvest()) == []


# ── 端到端 + 注册表 ─────────────────────────────────────────────

def test_end_to_end_registry_lookup(tmp_path):
    src, _, _ = _build(tmp_path)
    reg = Registry(sources=[CodelakeHashesSource(data_dir=tmp_path)])
    res = reg.lookup_key(f"sha256:{_A}")
    assert res["error"] is None
    voters = {d["source"] for cls in res["classifications"].values()
              for d in cls["sources"]}
    assert "codelake_hashes" in voters


# ── #1371:收割键类型 ⊆ key_types 声明 ──────────────────────────────

def test_harvest_key_types_within_declaration(tmp_path):
    from ipdb import _revindex
    src = CodelakeHashesSource(data_dir=tmp_path)
    (tmp_path / "codelake_hashes.txt").write_text(_FIXTURE)
    seen = {_revindex.key_type_of(k) for k, _ in src.harvest_keys()}
    seen.discard(None)
    assert seen
    assert seen <= set(CodelakeHashesSource.key_types)


# ── 类属性钉面 ────────────────────────────────────────────────

def test_class_attributes_pinned():
    s = CodelakeHashesSource
    assert s.name == "codelake_hashes"
    assert s.filename == "codelake_hashes.txt"
    assert s.stale_days == 1          # 上游自述 hourly(beta 不保 SLA,档案)
    assert s.ip_rows is False
    assert s.has_keys is True
    assert s.key_types == ("hash",)
    assert s.reliability == 0.5       # 地板:系数 0,列了但不背书(同 codelake 域名面)
    assert s.category == "threat"
    assert s.classification_type == "blacklist"   # hash × blacklist 零源格(#1806)
    assert s.verdict == "malicious"
    assert s.infra_noise_filter is True    # #531 契约:显式声明(codelake 域名面同款)
    assert s.honeypot_methodology is False
    assert s.authoritative_for == ()
    assert s.derived is False
    assert s.fields == ("is_malicious",)
    assert s.url == "https://feeds.codelake.dev/malicious-hashes.txt"
    assert s.publisher == "codelake"       # 同站第二面,与 codelake 成同运营方组
    assert s.data_license == "LicenseRef-Codelake-FreeUse"
