"""LOLDrivers feed — Source subclass tests (#1451; the hash-only keyed
source: KnownVulnerableSamples_{MD5,SHA1,SHA256} → key store, no IP rows).

Covers: the 200-OK error-page download guard (valid header probe =
``Category`` and ``KnownVulnerableSamples_SHA256`` present in the header
line; zero probe hits → RuntimeError, old file byte-untouched, no .tmp
residue), per-row Category → (classification_type, verdict) mapping
(``malicious`` → malware/malicious, ``vulnerable driver`` →
vulnerable-system/suspicious), multi-hash comma cells (one evidence per
row, several keys share it), declared-algo/length mismatch dropped,
short rows and unseen categories counted never raised, verbatim
``Created`` date as first_seen, signer columns (empty upstream today)
only enter extra when non-empty, pinned class attributes, and the
rebuild_with_keys end-to-end query path (IP rows pinned at 0).

Fixture rows are synthetic in the live wire shape (sample 2026-12-19:
md5 d31d79a5a48aeb45440633b5593ae741, 720 data rows, Category values
{malicious: 125, vulnerable driver: 595}; multi-hash separator = comma).
"""
import logging
from pathlib import Path

import pytest

from ipdb._registry import Registry
from ipdb._sources._base import DEFAULT_USER_AGENT
from ipdb._sources._download import CancelledError
from ipdb._sources._lmdb import count_path
from ipdb._sources.loldrivers import LOLDRIVERS_MAP, LOLDriversSource
from ipdb._strkeys import rebuild_with_keys

_MD5 = "a" * 32
_SHA1 = "b" * 40
_SHA256 = "c" * 64
_SHA256_2 = "d" * 64
_SHA256_V = "e" * 64          # vulnerable-driver row
_SHA256_3 = "9" * 64          # multi-hash cell second value
_SHA256_DUP = "7" * 64        # written twice within one cell (review P1-2)
_BAD_SHA256 = "f" * 32        # declared sha256 column, md5 length → dropped

_HEADER = ",".join([
    "Id", "Author", "Created", "Command", "Description", "Usecase",
    "Category", "Privileges", "MitreID", "OperatingSystem", "Resources",
    "Driver Description", "Person", "Handle", "Detection",
    "KnownVulnerableSamples_MD5", "KnownVulnerableSamples_SHA1",
    "KnownVulnerableSamples_SHA256", "KnownVulnerableSamples_Publisher",
    "KnownVulnerableSamples_Date", "KnownVulnerableSamples_Company",
    "KnownVulnerableSamples_Description",
    "KnownVulnerableSamples_Authentihash_MD5",
    "KnownVulnerableSamples_Authentihash_SHA1",
    "KnownVulnerableSamples_Authentihash_SHA256",
    "Verified", "Tags", "IndicatorSemantics", "ResearchEvidence",
])


def _row(**kw) -> str:
    """夹具行:按表头顺序摆列,缺省列 = 空串;csv.writer 正确引注
    含逗号的格(多哈希格)。"""
    import csv as _csv
    import io as _io
    base = {
        "Id": "id-1", "Author": "Michael Haag", "Created": "2024-09-10",
        "Category": "malicious", "MitreID": "T1068", "Verified": "TRUE",
        "Tags": "driver_x.sys",
        "KnownVulnerableSamples_MD5": _MD5,
        "KnownVulnerableSamples_SHA1": _SHA1,
        "KnownVulnerableSamples_SHA256": _SHA256,
    }
    base.update(kw)
    buf = _io.StringIO()
    _csv.writer(buf, lineterminator="").writerow(
        [base.get(col, "") for col in _HEADER.split(",")])
    return buf.getvalue()


SAMPLE = "\n".join([
    _HEADER,
    # 行 1:malicious,三算法各一哈希 → 3 个键,同一份证据
    _row(),
    # 行 2:vulnerable driver,只有 sha256 → suspicious / vulnerable-system
    _row(Id="id-2", Category="vulnerable driver", MitreID="",
         KnownVulnerableSamples_MD5="", KnownVulnerableSamples_SHA1="",
         KnownVulnerableSamples_SHA256=_SHA256_V, Created="2026-01-05"),
    # 行 3:sha256 格多个哈希(逗号分隔)→ 2 个键,同一份证据
    _row(Id="id-3",
         KnownVulnerableSamples_MD5="",
         KnownVulnerableSamples_SHA1="",
         KnownVulnerableSamples_SHA256=f"{_SHA256_2},{_SHA256_3}"),
    # 行 4:该拒——不认识的 Category
    _row(Id="id-4", Category="uup-driver"),
    # 行 5:该拒——声明 sha256、值 32 位(宁少算)
    _row(Id="id-5",
         KnownVulnerableSamples_MD5="",
         KnownVulnerableSamples_SHA1="",
         KnownVulnerableSamples_SHA256=_BAD_SHA256),
    # 行 6:该拒——三哈希列全空(上游空哈希条目)
    _row(Id="id-6", KnownVulnerableSamples_MD5="",
         KnownVulnerableSamples_SHA1="", KnownVulnerableSamples_SHA256=""),
    # 行 7–8:短行(列数不足);行 9:又一个无哈希行
    "id-7,Michael Haag,2024-09-10",
    "id-8,Michael Haag",
    _row(Id="id-9", KnownVulnerableSamples_MD5="",
         KnownVulnerableSamples_SHA1="", KnownVulnerableSamples_SHA256=""),
    # 行 10:格内同一哈希写两遍 → 只产 1 个键(#1451 评审 P1-2)
    _row(Id="id-10", KnownVulnerableSamples_MD5="",
         KnownVulnerableSamples_SHA1="",
         KnownVulnerableSamples_SHA256=f"{_SHA256_DUP},{_SHA256_DUP}"),
]) + "\n"

KEY_COUNT = 7   # 行1×3 + 行2×1 + 行3×2 + 行10×1(格内重复去重后)


def _write(tmp_path: Path, body: str = SAMPLE) -> LOLDriversSource:
    (tmp_path / "loldrivers.csv").write_text(body)
    return LOLDriversSource(data_dir=tmp_path)


class _Resp:
    """urlopen mock:真走 download_file 的 chunk 循环(同 test_netapi_domains)。"""

    def __init__(self, b, read_exc=None):
        self._b, self._done, self._exc = b, False, read_exc
        self.headers = {"Content-Length": str(len(b))}

    def read(self, n=-1):
        if self._exc is not None:
            raise self._exc()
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


# ── 下载守卫(200-OK 错页拒交;netapi #1281 同形)──────────────────

def test_download_rejects_empty_body_keeps_old_file(tmp_path, monkeypatch):
    old = SAMPLE.encode()
    (tmp_path / "loldrivers.csv").write_bytes(old)
    _patch_download(monkeypatch, b"")
    with pytest.raises(RuntimeError, match="no drivers.csv header"):
        LOLDriversSource(data_dir=tmp_path).download()
    assert (tmp_path / "loldrivers.csv").read_bytes() == old
    assert sorted(q.name for q in tmp_path.iterdir() if q.name != "data") == ["loldrivers.csv"]  # "data"=每测数据目录夹具所建(card4 U1)


def test_download_rejects_html_error_page_keeps_old_file(tmp_path,
                                                         monkeypatch):
    old = SAMPLE.encode()
    (tmp_path / "loldrivers.csv").write_bytes(old)
    _patch_download(
        monkeypatch,
        b"<html><body>error code 1020: Access denied - Cloudflare</body></html>\n")
    with pytest.raises(RuntimeError, match="no drivers.csv header"):
        LOLDriversSource(data_dir=tmp_path).download()
    assert (tmp_path / "loldrivers.csv").read_bytes() == old
    assert not (tmp_path / "loldrivers.csv.tmp").exists()


def test_download_wrong_header_rejected(tmp_path, monkeypatch):
    """表头探针:是 CSV 但缺 Category / 哈希列 → 拒收(不是本源数据面)。"""
    old = SAMPLE.encode()
    (tmp_path / "loldrivers.csv").write_bytes(old)
    _patch_download(monkeypatch, b"a,b,c\n1,2,3\n")
    with pytest.raises(RuntimeError, match="no drivers.csv header"):
        LOLDriversSource(data_dir=tmp_path).download()
    assert (tmp_path / "loldrivers.csv").read_bytes() == old


def test_download_lands_valid_feed_byte_identical_and_sends_ua(
        tmp_path, monkeypatch):
    stub = SAMPLE.encode()
    seen: dict = {}

    def fake(req, timeout=120):
        seen["headers"] = {"User-Agent": req.headers["User-agent"]}
        return _Resp(stub)
    monkeypatch.setattr(
        "ipdb._sources._download.urllib.request.urlopen", fake)
    LOLDriversSource(data_dir=tmp_path).download()
    assert (tmp_path / "loldrivers.csv").read_bytes() == stub
    assert seen["headers"] == {"User-Agent": DEFAULT_USER_AGENT}


def test_download_cancelled_cleans_scratch_keeps_old_file(tmp_path,
                                                          monkeypatch):
    old = SAMPLE.encode()
    (tmp_path / "loldrivers.csv").write_bytes(old)
    monkeypatch.setattr(
        "ipdb._sources._download.urllib.request.urlopen",
        lambda req, timeout=120: _Resp(b"", read_exc=CancelledError))
    with pytest.raises(CancelledError):
        LOLDriversSource(data_dir=tmp_path).download()
    assert (tmp_path / "loldrivers.csv").read_bytes() == old
    assert not (tmp_path / "loldrivers.csv.tmp").exists()


# ── harvest():纯键源不产 IP 行 ──────────────────────────────────

def test_harvest_yields_nothing(tmp_path):
    assert list(_write(tmp_path).harvest()) == []


# ── harvest_keys:映射、多哈希格、坏行计数 ────────────────────────

def _collect(src) -> dict[str, dict]:
    return {k: ev.to_dict() for k, ev in src.harvest_keys()}


def test_category_mapping_and_verdicts(tmp_path):
    """malicious → malware/malicious;vulnerable driver →
    vulnerable-system/suspicious(工单 Q8 映射,待所有者点头)。"""
    assert LOLDRIVERS_MAP == {"malicious": "malware",
                              "vulnerable driver": "vulnerable-system"}
    rows = _collect(_write(tmp_path))
    mal = rows[f"md5:{_MD5}"]
    assert mal["classification_type"] == "malware"
    assert mal["verdict"] == "malicious"
    assert mal["native_categories"] == ["malicious"]
    vul = rows[f"sha256:{_SHA256_V}"]
    assert vul["classification_type"] == "vulnerable-system"
    assert vul["verdict"] == "suspicious"
    assert vul["native_categories"] == ["vulnerable driver"]


def test_counts_rejections_never_raise(tmp_path, caplog):
    """坏行计数不抛:短行 2、未知 Category 1、声明长度不符 1、无哈希 2;
    好行 4 行产 7 个键(格内重复哈希去重后);INFO 汇总行对得上。"""
    caplog.set_level(logging.INFO, logger="ipdb._sources.loldrivers")
    rows = _collect(_write(tmp_path))
    assert len(rows) == KEY_COUNT
    record = next(r for r in caplog.records
                  if "keys harvest" in r.getMessage())
    msg = record.getMessage()
    assert "rows=10" in msg
    assert "accepted=4" in msg
    assert "rejected=6" in msg
    assert "short-row=2" in msg
    assert "no-hash=2" in msg
    # 其余桶 top3 装不下:category=1、整行全错 = hash-algo-mismatch-row=1
    # (专项用例钉,见 test_hash_algo_mismatch_row_level_bucket)


def test_hash_algo_mismatch_row_level_bucket(tmp_path, caplog):
    """声明与长度不符按行记(#1451 评审 P3):整行全错的拒行记
    hash-algo-mismatch-row,部分不符仍被收的行记 hash-algo-mismatch。
    各行占一桶、不与 no-hash 混;INFO 汇总行对得上。"""
    caplog.set_level(logging.INFO, logger="ipdb._sources.loldrivers")
    # 行 B 用长度错位(不是 _BAD_SHA256:32 位 hex 在 MD5 列是合法 md5)
    _collect(_write(tmp_path, "\n".join([
        _HEADER,
        # 行 A:声明 sha256、值 32 位,整行全错 → 拒行级桶
        _row(Id="id-A", KnownVulnerableSamples_MD5="",
             KnownVulnerableSamples_SHA1="", KnownVulnerableSamples_SHA256=_BAD_SHA256),
        # 行 B:SHA1 列 32 位、SHA256 列 40 位,两格声明与长度全对不上
        # → 同一拒行级桶(按行记,不按哈希记)
        _row(Id="id-B", KnownVulnerableSamples_MD5="",
             KnownVulnerableSamples_SHA1=_MD5, KnownVulnerableSamples_SHA256=_SHA1),
        # 行 C:md5 好 + sha256 不符 → 部分不符,仍被收
        _row(Id="id-C", KnownVulnerableSamples_SHA256=_BAD_SHA256),
    ]) + "\n"))
    record = next(r for r in caplog.records
                  if "keys harvest" in r.getMessage())
    msg = record.getMessage()
    assert "rows=3" in msg
    assert "accepted=1" in msg
    assert "rejected=2" in msg
    assert "hash-algo-mismatch-row=2" in msg
    assert "hash-algo-mismatch=1" in msg


def test_multi_hash_cell_same_evidence(tmp_path):
    """行 3 的 sha256 格两个哈希:各占一个库键,证据逐字段相同(一行只建
    一次证据)。"""
    rows = _collect(_write(tmp_path))
    ev1 = rows[f"sha256:{_SHA256_2}"]
    ev2 = rows[f"sha256:{_SHA256_3}"]
    assert ev1 == ev2


def test_intra_cell_duplicate_hash_single_key_single_evidence(tmp_path):
    """行 10 的格内同一哈希写两遍:KEY_COUNT 只加 1(由其它用例的
    KEY_COUNT 断言合计钉住),query_key 只回 1 条(#1451 评审 P1-2)。"""
    src = _write(tmp_path)
    rebuild_with_keys(src)
    got = src.query_key(f"sha256:{_SHA256_DUP}")
    assert len(got) == 1
    assert got[0]["extra"]["driver_id"] == "id-10"


def test_query_key_field_by_field(tmp_path):
    """query_key 逐字段钉死(行 1 md5 键):分类 / 判定 / 原生类别 / tags /
    日期 / extra 全部键;不存在的键回 []。"""
    src = _write(tmp_path)
    rebuild_with_keys(src)
    got = src.query_key(f"md5:{_MD5}")
    assert len(got) == 1
    row = got[0]
    assert row["classification_type"] == "malware"
    assert row["verdict"] == "malicious"
    assert row["native_categories"] == ["malicious"]
    assert row["tags"] == ["driver_x.sys"]
    assert row["first_seen"] == "2024-09-10"
    assert row["extra"]["driver_id"] == "id-1"
    assert row["extra"]["mitre_id"] == "T1068"
    assert "signer_publisher" not in row["extra"]  # 上游签名者列今天全空
    assert "company" not in row["extra"]
    assert src.query_key("md5:" + "0" * 32) == []


def test_signer_columns_enter_extra_when_present(tmp_path):
    """签名者通道(_Publisher/_Company)非空才写 extra(上游 2026-12-19
    样本全空;档案要求通道保留)。"""
    body = "\n".join([
        _HEADER,
        _row(KnownVulnerableSamples_Publisher="Evil Corp",
             KnownVulnerableSamples_Company="ACME Sign"),
    ]) + "\n"
    rows = _collect(_write(tmp_path, body))
    assert rows[f"md5:{_MD5}"]["extra"]["signer_publisher"] == "Evil Corp"
    assert rows[f"md5:{_MD5}"]["extra"]["company"] == "ACME Sign"


def test_research_list_parsed_and_verified_bool(tmp_path):
    """Resources 列是列表字面量的字符串 → 解成列表、去空串(#1451 评审
    P2-3);解不开退回原字符串。Verified 列 → extra.verified 布尔
    (TRUE/FALSE/True 三种实测取值都要对)。"""
    body = "\n".join([
        _HEADER,
        _row(Resources="['https://a.example/x', '', 'Internal Research']",
             Verified="FALSE"),
        _row(Id="id-2", KnownVulnerableSamples_MD5="",
             KnownVulnerableSamples_SHA1="",
             KnownVulnerableSamples_SHA256=_SHA256_V,
             Resources="https://plain.example/page", Verified="True"),
        _row(Id="id-3", KnownVulnerableSamples_MD5="",
             KnownVulnerableSamples_SHA1="",
             KnownVulnerableSamples_SHA256=_SHA256_2,
             Resources="", Verified=""),
    ]) + "\n"
    rows = _collect(_write(tmp_path, body))
    ev = rows[f"md5:{_MD5}"]["extra"]
    assert ev["research"] == ["https://a.example/x", "Internal Research"]
    assert ev["verified"] is False
    ev2 = rows[f"sha256:{_SHA256_V}"]["extra"]
    assert ev2["research"] == "https://plain.example/page"   # 解不开退原串
    assert ev2["verified"] is True
    ev3 = rows[f"sha256:{_SHA256_2}"]["extra"]
    assert "research" not in ev3
    assert "verified" not in ev3


def test_no_native_type_in_any_extra(tmp_path):
    rows = _collect(_write(tmp_path))
    assert rows and all("native_type" not in ev["extra"]
                        for ev in rows.values())


def test_end_to_end_rebuild_query_and_registry_lookup(tmp_path):
    """rebuild_with_keys 端到端:IP 库恒 0 行、键库 = 6、Registry.lookup_key
    有本源一票。"""
    src = _write(tmp_path)
    ip_rows = rebuild_with_keys(src)
    assert ip_rows == 0
    assert int(count_path(tmp_path / "loldrivers.csv.lmdb").read_text()) == 0
    keys_base = tmp_path / "loldrivers.csv.strkeys.lmdb"
    assert int(count_path(keys_base).read_text()) == KEY_COUNT
    src2 = LOLDriversSource(data_dir=tmp_path)
    reg = Registry(sources=[src2])
    res = reg.lookup_key(f"sha256:{_SHA256_V}")
    assert res["error"] is None
    # #1667(所有者 2026-12-21 按方案件 design-1667.md §5 方案 a + 读法乙裁):
    # 漏洞驱动行 verdict=suspicious 属指控章但只有可疑档,顶层结论保留档位
    # 显示 suspicious,不再说过头话显示 malicious;计票、打分不动(举报源数
    # 照数指控章发布方,suspicious 源在内)。
    assert res["conclusion"] == "suspicious"
    voters = {d["source"] for cls in res["classifications"].values()
              for d in cls["sources"]}
    assert "loldrivers" in voters


def test_source_info_ip_rows_and_key_rows_slots(tmp_path):
    src = _write(tmp_path)
    reg = Registry(sources=[src])
    info = reg.source_info(src)
    assert info["health"]["ip_rows"] is False
    assert info["health"]["key_rows"] is None
    rebuild_with_keys(src)
    info = reg.source_info(src)
    assert info["health"]["key_rows"] == KEY_COUNT


# ── #1371:收割键类型 ⊆ key_types 声明 ──────────────────────────────

def test_harvest_key_types_within_declaration(tmp_path):
    from ipdb import _revindex
    src = _write(tmp_path)
    seen = {_revindex.key_type_of(k) for k, _ in src.harvest_keys()}
    seen.discard(None)
    assert seen
    assert seen <= set(LOLDriversSource.key_types)


# ── 类属性钉面 ────────────────────────────────────────────────

def test_class_attributes_pinned():
    s = LOLDriversSource
    assert s.name == "loldrivers"
    assert s.filename == "loldrivers.csv"
    assert s.url == "https://www.loldrivers.io/api/drivers.csv"
    assert s.stale_days == 7
    assert s.category == "threat"
    assert s.fields == ("is_malicious",)
    assert s.reliability == 0.85
    assert s.has_keys is True
    assert s.key_types == ("hash",)
    assert s.ip_rows is False
    # publisher 不声明(单成员发布方组 registry fail-loud;magicsword-io
    # 池内无第二面,SAME_OPERATOR_META 无条目)。
    assert not getattr(s, "publisher", "")
    assert s.provenance_tier == "A"
    assert s.honeypot_methodology is False
    assert s.authoritative_for == ()
    assert s.infra_noise_filter is True
