"""certsi_hashes(#1498)— 纯哈希键源(单列 sha256 明细 txt,零 IP 行)。

夹具 ≤10 行,覆盖 checklist §5 五条断言:计数、query_key 逐字段、
IP 行钉死(纯键源 = 不产 IP 行)、该丢的丢(非十六进制 / 长度不是
64 位 / 带 sha1 冒充前缀)、无 extra.native_type。一行一键一证据;
滚动导出的重复行 = 同键多条证据(netapi_domains 不预合并同规)。
"""
import logging
from pathlib import Path

from ipdb._registry import Registry
from ipdb._sources._base import DEFAULT_USER_AGENT
from ipdb._sources._lmdb import count_path
from ipdb._sources.certsi_hashes import CertsiHashesSource
from ipdb._strkeys import rebuild_with_keys

_A = "a" * 64          # 行 1:合法 sha256
_B = "b" * 64          # 行 2:合法 sha256
_C = "c" * 63          # 63 位(长度不符 → 丢)
_D = "z" * 64          # 非 hex(归一函数拒收 → 丢)
_E = "d" * 32          # 32 位 md5 长度(声明 sha256 不符 → 丢)
_F = "e" * 64          # 行 5:合法(与行 1 重复行用)

# 行 1-2:合法;行 3:63 位;行 4:非 hex;行 5:_E(md5 长度);
# 行 6:_F;行 7:与行 1 重复(滚动导出实测有重复:26 个值多行,
# 2026-12-20 样本);行 8:_F 重复;行 9-10 空行不计数。
_FIXTURE = "\n".join([
    _A,
    _B,
    _C,
    _D,
    _E,
    _F,
    _A,
    _F,
    "",
    "",
]) + "\n"

_ACCEPTED_ROWS = 5      # 行 1,2,6,7,8(9,10 空行不计;3,4,5 拒)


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
    (tmp_path / "certsi_hashes.txt").write_text(body)
    src = CertsiHashesSource(data_dir=tmp_path)
    ip_rows = rebuild_with_keys(src)
    key_rows = int(count_path(src.keys_base).read_text())
    return src, ip_rows, key_rows


# ── 下载守卫(#1164 形状探针:首条非空行必须 64 位 hex)──────────

def test_download_rejects_error_page_keeps_old_file(tmp_path, monkeypatch):
    old = _FIXTURE.encode()
    (tmp_path / "certsi_hashes.txt").write_bytes(old)
    _patch_download(
        monkeypatch,
        b"<html><body>error code 1020: Access denied - Cloudflare</body></html>\n")
    import pytest
    with pytest.raises(RuntimeError, match="no sha256-shaped row"):
        CertsiHashesSource(data_dir=tmp_path).download()
    assert (tmp_path / "certsi_hashes.txt").read_bytes() == old
    assert not (tmp_path / "certsi_hashes.txt.tmp").exists()


def test_download_rejects_wrong_shape_list_keeps_old_file(tmp_path,
                                                          monkeypatch):
    """全是 63 位行:形状探针不过(本源数据面是 64 位 sha256)。"""
    old = _FIXTURE.encode()
    (tmp_path / "certsi_hashes.txt").write_bytes(old)
    _patch_download(monkeypatch, ("c" * 63 + "\n").encode())
    import pytest
    with pytest.raises(RuntimeError, match="no sha256-shaped row"):
        CertsiHashesSource(data_dir=tmp_path).download()
    assert (tmp_path / "certsi_hashes.txt").read_bytes() == old


def test_download_lands_valid_feed_byte_identical(tmp_path, monkeypatch):
    stub = _FIXTURE.encode()
    _patch_download(monkeypatch, stub)
    CertsiHashesSource(data_dir=tmp_path).download()
    assert (tmp_path / "certsi_hashes.txt").read_bytes() == stub


def test_download_sends_default_user_agent(tmp_path, monkeypatch):
    seen: dict = {}

    def fake(req, timeout=120):
        seen["headers"] = {"User-Agent": req.headers["User-agent"]}
        return _Resp(_FIXTURE.encode())
    monkeypatch.setattr(
        "ipdb._sources._download.urllib.request.urlopen", fake)
    CertsiHashesSource(data_dir=tmp_path).download()
    assert seen["headers"] == {"User-Agent": DEFAULT_USER_AGENT}


# ── harvest_keys:计数 / 逐字段 / 该丢的丢 / 重复行不预合并 ──────

def test_harvest_keys_counts_and_summary(tmp_path, caplog):
    """IP 库 0 行;键库 = 5(合法 5 行,含 2 条重复行证据);INFO 摘要
    rows=8 accepted=5 rejected=3 分账对得上(hash-rejected=2:
    63 位长度不足归一即拒 + 非 hex;hash-length=1:32 位 md5
    长度冒充 sha256 声明,normalize_hash 按长度定出 md5 前缀不符)。"""
    caplog.set_level(logging.INFO, logger="ipdb._sources.certsi_hashes")
    src, ip_rows, key_rows = _build(tmp_path)
    assert ip_rows == 0
    assert key_rows == _ACCEPTED_ROWS
    record = next(r for r in caplog.records if "keys harvest" in r.getMessage())
    assert "rows=8" in record.getMessage()
    assert f"accepted={_ACCEPTED_ROWS}" in record.getMessage()
    assert "dropped=3" in record.getMessage()   # 字段名 dropped 同 threatfox #1198 口径
    assert "hash-length=1" in record.getMessage()
    assert "hash-rejected=2" in record.getMessage()


def test_query_key_fields_pinned(tmp_path):
    """query_key 逐字段:malware / malicious;无时间槽、无 extra、
    无 native_categories(上游单列哈希,没有类别与时间字段)。"""
    src, _, _ = _build(tmp_path)
    got = src.query_key(f"sha256:{_A}")
    assert len(got) == 2          # 行 1 + 行 7 重复:两条证据
    row = got[0]
    assert row["classification_type"] == "malware"
    assert row["verdict"] == "malicious"
    assert row.get("first_seen") is None
    assert row.get("last_seen") is None
    assert row.get("extra", {}) == {}
    assert row.get("native_categories", []) == []
    assert src.query_key(f"sha256:{_B}")[0]["classification_type"] == "malware"
    assert src.query_key("nobody") == []


def test_duplicate_lines_are_separate_evidence(tmp_path):
    """滚动导出有重复(2026-12-20 实测 26 个值多行):不预合并,同键
    多条证据各占一条库记录(netapi_domains 同规)。"""
    src, _, key_rows = _build(tmp_path)
    assert len(src.query_key(f"sha256:{_A}")) == 2
    assert len(src.query_key(f"sha256:{_F}")) == 2
    assert key_rows == _ACCEPTED_ROWS


def test_bad_rows_dropped(tmp_path):
    """该丢的丢:63 位(长度不足,归一即拒)、非 hex(归一拒收)、
    32 位(md5 长度冒充 sha256 声明,前缀不符)都不产键。"""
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
    reg = Registry(sources=[CertsiHashesSource(data_dir=tmp_path)])
    res = reg.lookup_key(f"sha256:{_A}")
    assert res["error"] is None
    voters = {d["source"] for cls in res["classifications"].values()
              for d in cls["sources"]}
    assert "certsi_hashes" in voters


# ── #1371:收割键类型 ⊆ key_types 声明 ──────────────────────────────

def test_harvest_key_types_within_declaration(tmp_path):
    from ipdb import _revindex
    src = CertsiHashesSource(data_dir=tmp_path)
    (tmp_path / "certsi_hashes.txt").write_text(_FIXTURE)
    seen = {_revindex.key_type_of(k) for k, _ in src.harvest_keys()}
    seen.discard(None)
    assert seen
    assert seen <= set(CertsiHashesSource.key_types)


# ── 类属性钉面 ────────────────────────────────────────────────

def test_class_attributes_pinned():
    s = CertsiHashesSource
    assert s.name == "certsi_hashes"
    assert s.filename == "certsi_hashes.txt"
    assert s.stale_days == 3          # MISP 滚动导出(#1498 决定)
    assert s.ip_rows is False
    assert s.has_keys is True
    assert s.key_types == ("hash",)
    assert s.reliability == 0.9       # 国家 CERT 出品(档案;待人裁)
    assert s.category == "threat"
    assert s.classification_type == "malware"
    assert s.verdict == "malicious"
    assert s.infra_noise_filter is False   # 无 IP 行,无物可滤
    assert s.honeypot_methodology is False
    assert s.authoritative_for == ()
    assert s.derived is False
    assert s.fields == ("is_malicious",)
    assert s.url == "https://www.cert.si/misp/sha256/list.txt"
