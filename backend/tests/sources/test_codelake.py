"""codelake Research malicious-domains feed — Source subclass tests (#1455;
part of #1431 wave 2: TSV, domain rows only, no IP rows).

Covers: the 200-OK error-page download guard (header + first parsable
4-column data row whose indicator survives ``normalize_domain``; zero proof
→ RuntimeError, old file byte-untouched, no .tmp residue), bad-row counting
in harvest_keys (shared-infrastructure / shared-service / short / wide /
bad-date / domain-rejected rows counted, never raised — key harvest runs
BEFORE the IP rebuild), the blacklist / malicious / malicious-domains
mapping with per-row ``extra`` package / version, verbatim YYYY-MM-DD
dates, pinned class attributes, source_info's ip_rows/key_rows slots and
the rebuild_with_keys end-to-end query path (including the Registry
lookup_key vote).

Fixture rows are synthetic in the live wire shape (sample 2026-12-19:
``indicator \\t package \\t version \\t first_seen`` under a 2-line ``#``
header, second line carries the ``regenerated`` timestamp).
"""
import logging
from pathlib import Path

import pytest

from ipdb._registry import Registry
from ipdb._sources._download import CancelledError
from ipdb._sources._base import DEFAULT_USER_AGENT
from ipdb._sources._lmdb import count_path
from ipdb._sources.codelake import CodelakeSource
from ipdb._strkeys import rebuild_with_keys

SAMPLE = "\n".join([
    # 2-line `#` header; the second line carries the regenerated timestamp
    "# codelake Research — malicious-domains.txt",
    "# regenerated 2026-12-19T14:07Z · indicator, package, version, first_seen",
    # good row: package + version ride in extra
    "247420.xyz\tagentgui\t1.0.1127\t2026-08-15",
    # good row with empty package/version columns: extra stays empty
    "evil.example.io\t\t\t2026-12-01",
    # registered but notorious-looking domain: KEPT as evidence pending
    # owner ruling (review-1501 P1-1 — evil.com / malicious.com 待人裁)
    "evil.com\tevilpkg\t1.0\t2026-10-01",
    # shared infrastructure: Burp Collaborator oast family
    "db1b65hgnouukn3qov9gta83zgkdao9dy.oast.me\tchess-sec-ssrf1\t1.0\t2026-07-26",
    # shared infrastructure: ngrok tunnel domain
    "2555-142-114-222-24.ngrok-free.app\tcmnfodeeicgdnphegjdmbmkmbfaacaih\t1.7.0.0\t2026-11-25",
    # shared cloud-vendor service endpoint (exact-host table)
    "checkip.amazonaws.com\tprobe-pkg\t2.0\t2026-10-01",
    # bad first_seen format: row accepted, timestamp left empty, counted
    "late.example.io\tpkgx\t0.1\t2026/12/01",
    # shared-service exact host (vendor-owned endpoint, review-1501 P1-1):
    # whole-string hit on the big vendor table — placed after the oast/ngrok
    # rows so the oast/ngrok buckets stay in the top-3 tie (Counter 插入序)
    "discord.com\twebhook-pkg\t1.0\t2026-11-01",
    # doc-style truncated hostname (.amazon is a real gTLD, but "www.amazon"
    # is excluded as a documentation example via the exact-host table)
    "www.amazon\tdoc-pkg\t1.0\t2026-11-02",
    # normalize_domain-rejected indicator (IP string)
    "1.2.3.4\tippkg\t1.0\t2026-08-01",
    # short row (2 columns)
    "twoonly.example\tkg",
    # wide row (5 columns)
    "wide.example.io\tkg\t1.0\t2026-08-01\textra",
]) + "\n"

GOOD_ROWS = 4   # 247420.xyz + evil.example.io + evil.com + the bad-date row


def _write(tmp_path: Path, body: str = SAMPLE) -> CodelakeSource:
    (tmp_path / "codelake.txt").write_text(body)
    return CodelakeSource(data_dir=tmp_path)


class _Resp:
    """urlopen mock:真走 download_file 的 chunk 循环(#1281 起桩点换到
    共享下载器的 urlopen,带 Content-Length / read(n) / geturl / with)。"""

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


def _patch_download_raising(monkeypatch, exc):
    monkeypatch.setattr(
        "ipdb._sources._download.urllib.request.urlopen",
        lambda req, timeout=120: _Resp(b"", read_exc=exc))


# ── 下载守卫(scratch 落盘 + 200-OK 错页拒交;netapi_domains #1060 同形)──

def test_download_rejects_empty_body_keeps_old_file(tmp_path, monkeypatch):
    old = SAMPLE.encode()
    (tmp_path / "codelake.txt").write_bytes(old)
    _patch_download(monkeypatch, b"")
    with pytest.raises(RuntimeError, match="codelake"):
        CodelakeSource(data_dir=tmp_path).download()
    assert (tmp_path / "codelake.txt").read_bytes() == old  # 字节不动
    assert sorted(q.name for q in tmp_path.iterdir()) == ["codelake.txt"]


def test_download_rejects_html_error_page_keeps_old_file(tmp_path, monkeypatch):
    old = SAMPLE.encode()
    (tmp_path / "codelake.txt").write_bytes(old)
    _patch_download(
        monkeypatch,
        b"<html><body>error code 1020: Access denied - Cloudflare</body></html>\n")
    with pytest.raises(RuntimeError, match="codelake"):
        CodelakeSource(data_dir=tmp_path).download()
    assert (tmp_path / "codelake.txt").read_bytes() == old
    assert not (tmp_path / "codelake.txt.tmp").exists()


def test_download_rejects_body_without_feed_header(tmp_path, monkeypatch):
    """数据行形状对了但头注不在(上游换格式 / 别家清单):拒——守卫证明
    的是「这是本源的数据面」。"""
    old = SAMPLE.encode()
    (tmp_path / "codelake.txt").write_bytes(old)
    _patch_download(
        monkeypatch,
        "247420.xyz\tagentgui\t1.0.1127\t2026-08-15\n".encode())
    with pytest.raises(RuntimeError, match="codelake"):
        CodelakeSource(data_dir=tmp_path).download()
    assert (tmp_path / "codelake.txt").read_bytes() == old


def test_download_rejects_header_without_parsable_row(tmp_path, monkeypatch):
    """头注在但没有任何可归一的数据行(域名全被归一函数拒):仍拒。"""
    old = SAMPLE.encode()
    (tmp_path / "codelake.txt").write_bytes(old)
    _patch_download(monkeypatch, "\n".join([
        "# codelake Research — malicious-domains.txt",
        "# regenerated 2026-12-19T14:07Z · indicator, package, version, first_seen",
        "1.2.3.4\tippkg\t1.0\t2026-08-01",
    ]).encode())
    with pytest.raises(RuntimeError, match="codelake"):
        CodelakeSource(data_dir=tmp_path).download()
    assert (tmp_path / "codelake.txt").read_bytes() == old


def test_download_lands_valid_feed_byte_identical(tmp_path, monkeypatch):
    stub = SAMPLE.encode()
    _patch_download(monkeypatch, stub)
    CodelakeSource(data_dir=tmp_path).download()
    assert (tmp_path / "codelake.txt").read_bytes() == stub  # 逐字节
    assert not (tmp_path / "codelake.txt.tmp").exists()


def test_download_cancelled_cleans_scratch_keeps_old_file(tmp_path,
                                                          monkeypatch):
    """取消原样上抛、清 scratch、旧文件一字不动(#1023 threatbook_aiagent
    判例;netapi_domains / codelake 各自带这条用例)。"""
    old = SAMPLE.encode()
    (tmp_path / "codelake.txt").write_bytes(old)
    _patch_download_raising(monkeypatch, CancelledError)
    with pytest.raises(CancelledError):
        CodelakeSource(data_dir=tmp_path).download()
    assert (tmp_path / "codelake.txt").read_bytes() == old
    assert not (tmp_path / "codelake.txt.tmp").exists()


def test_download_sends_default_user_agent(tmp_path, monkeypatch):
    """对外身份单源点(#679):headers 恰为 {"User-Agent":
    DEFAULT_USER_AGENT}(从 ._base 导入,不抄字符串)。"""
    seen: dict = {}

    def fake(req, timeout=120):
        seen["headers"] = {"User-Agent": req.headers["User-agent"]}
        return _Resp(SAMPLE.encode())
    monkeypatch.setattr(
        "ipdb._sources._download.urllib.request.urlopen", fake)
    CodelakeSource(data_dir=tmp_path).download()
    assert seen["headers"] == {"User-Agent": DEFAULT_USER_AGENT}


# ── harvest_keys:坏行计数、共享基础设施 / 共享服务端点、行 → 证据 ──

def _collect(src) -> dict[str, dict]:
    return {k: ev.to_dict() for k, ev in src.harvest_keys()}


def test_harvest_keys_counts_bad_rows_never_raises(tmp_path, caplog):
    """共享基础设施(oast 家族 / ngrok 隧道)与共享服务端点行:跳过 + 逐
    原因计数(不悄悄过滤——证据不灭失,计的是账不是证据);短行 / 多列 /
    坏日期 / 归一拒收各进自己的桶,不抛(键收集先于 IP 重建,一抛整轮
    刷新跟着失败);好行照常产出;INFO 聚合行数 / 接受 / 拒绝 / 前三名
    原因对得上。"""
    caplog.set_level(logging.INFO, logger="ipdb._sources.codelake")
    src = _write(tmp_path)
    rows = _collect(src)
    assert set(rows) == {"247420.xyz", "evil.example.io", "evil.com",
                         "late.example.io"}
    record = next(r for r in caplog.records
                  if "keys harvest" in r.getMessage())
    assert "rows=12" in record.getMessage()
    assert f"accepted={GOOD_ROWS}" in record.getMessage()
    assert "rejected=8" in record.getMessage()
    assert "shared-infrastructure:oast.me=1" in record.getMessage()
    assert "shared-infrastructure:ngrok-free.app=1" in record.getMessage()
    assert "shared-service:checkip.amazonaws.com=1" in record.getMessage()
    # 汇总行只带 top=3(仓内同款);其余桶在下面的专属夹具里钉。top=3 的
    # 取谁在平局时依赖 Counter 插入序——这是有意的小夹具设计,桶断言都
    # 放在专属夹具里钉死,不依赖汇总行的平局取舍(review-1501 P3-6)。


def test_harvest_keys_remaining_reason_buckets(tmp_path, caplog):
    """短行 / 多列 / 坏日期 / 归一拒收各进自己的桶(小夹具让它们成为
    top 原因,逐桶可对账)。"""
    caplog.set_level(logging.INFO, logger="ipdb._sources.codelake")
    body = "\n".join([
        "# codelake Research — malicious-domains.txt",
        "twoonly.example\tkg",                              # short-row
        "wide.example.io\tkg\t1.0\t2026-08-01\textra",     # column-count
        "1.2.3.4\tippkg\t1.0\t2026-08-01",                    # domain-rejected
    ]) + "\n"
    rows = _collect(_write(tmp_path, body))
    assert rows == {}                          # 三桶全拒;坏日期行照收(上一用例)
    info = next(r.getMessage() for r in caplog.records
                if "keys harvest" in r.getMessage())
    assert "rows=3" in info
    assert "accepted=0" in info
    assert "rejected=3" in info
    assert "short-row=1" in info and "column-count=1" in info \
        and "domain-rejected=1" in info


def test_reserved_and_no_tld_rows_rejected_and_counted(tmp_path, caplog):
    """RFC 2606 / 6761 保留域(example.* 整串与子域、.test / .invalid /
    .localhost / .example 后缀)按类拒收计数;无有效顶级域的名字(PSL
    落不出注册域)拒收计数;注册域 evil.com 照收为证据(待人裁钉面,
    review-1501 P1-1)。"""
    caplog.set_level(logging.INFO, logger="ipdb._sources.codelake")
    body = "\n".join([
        "# codelake Research — malicious-domains.txt",
        "# regenerated 2026-12-19T14:07Z",
        "api.pkg.test\tk\t1.0\t2026-08-01",        # reserved-domain:.test
        "x.invalid\tk\t1.0\t2026-08-01",           # reserved-domain:.invalid
        "host.localhost\tk\t1.0\t2026-08-01",      # reserved-domain:.localhost
        "docs.example.org\tk\t1.0\t2026-08-01",    # reserved-domain:example.org
        "shop.nosuchtld\tk\t1.0\t2026-08-01",      # no-tld(PSL 默认规则)
        "evil.com\tevilk\t1.0\t2026-08-01",        # 照收(待人裁钉面)
    ]) + "\n"
    rows = _collect(_write(tmp_path, body))
    assert set(rows) == {"evil.com"}
    info = next(r.getMessage() for r in caplog.records
                if "keys harvest" in r.getMessage())
    assert "accepted=1" in info
    assert "rejected=5" in info
    # top=3 只带前三桶(example.org / no-tld 两桶由 set(rows) == {"evil.com"}
    # 钉:五个坏主机一个键都不出)
    assert "reserved-domain:.test=1" in info
    assert "reserved-domain:.invalid=1" in info
    assert "reserved-domain:.localhost=1" in info


def test_validate_content_requires_minimum_data_rows(tmp_path, monkeypatch):
    """review-1501 P3-2「带数据行的下限」:头注在、可归一数据行不足
    MIN_DATA_ROWS(上游写了一半的再生文件)→ 拒收,旧文件一字不动。"""
    from ipdb._sources.codelake import MIN_DATA_ROWS
    old = SAMPLE.encode()
    (tmp_path / "codelake.txt").write_bytes(old)
    half = "\n".join([
        "# codelake Research — malicious-domains.txt",
        "# regenerated 2026-12-19T15:07Z",
        "247420.xyz\tagentgui\t1.0.1127\t2026-08-15",
        "evil.com\tevilpkg\t1.0\t2026-08-01",
    ]).encode()
    assert len(half.splitlines()) - 2 < MIN_DATA_ROWS
    _patch_download(monkeypatch, half)
    with pytest.raises(RuntimeError, match="codelake"):
        CodelakeSource(data_dir=tmp_path).download()
    assert (tmp_path / "codelake.txt").read_bytes() == old


def test_feed_header_regenerated_timestamp_logged_once(tmp_path, caplog):
    """`#` 头注跳过不产键;带 regenerated 时间戳的头注打一行 INFO(新鲜
    度留痕),同一次收割只打一次。"""
    caplog.set_level(logging.INFO, logger="ipdb._sources.codelake")
    body = "\n".join([
        "# codelake Research — malicious-domains.txt",
        "# regenerated 2026-12-19T14:07Z · indicator, package, version, first_seen",
        "# regenerated 2026-12-19T15:07Z · indicator, package, version, first_seen",
        "a.example\tk\t1.0\t2026-08-01",
    ]) + "\n"
    _collect(_write(tmp_path, body))
    stamps = [r.getMessage() for r in caplog.records
              if "regenerated" in r.getMessage()]
    assert len(stamps) == 1
    assert "2026-12-19T14:07Z" in stamps[0]


def test_good_row_evidence_fields(tmp_path):
    """行 → 证据逐字段:blacklist / malicious / native_categories 原值;
    package / version 空列不写 extra;first_seen 原样 YYYY-MM-DD;没有
    last_seen、没有 tags(上游没给)。"""
    rows = _collect(_write(tmp_path))
    got = rows["247420.xyz"]
    assert got["classification_type"] == "blacklist"
    assert got["verdict"] == "malicious"
    assert got["native_categories"] == ["malicious-domains"]
    assert got["first_seen"] == "2026-08-15"
    assert got["extra"] == {"package": "agentgui", "version": "1.0.1127"}
    assert "last_seen" not in got
    assert got.get("tags", []) == []
    # 空列行:extra 整个缺席(to_dict 丢空 dict),时间仍在
    empty = rows["evil.example.io"]
    assert "extra" not in empty
    assert empty["first_seen"] == "2026-12-01"


def test_bad_date_row_accepted_timestamp_empty(tmp_path):
    """first_seen 不是 YYYY-MM-DD:行照收(工单口径),时间留空(to_dict
    丢 None),bad-date 计数。"""
    rows = _collect(_write(tmp_path))
    assert "late.example.io" in rows
    assert rows["late.example.io"].get("first_seen") is None
    src = _write(tmp_path)
    assert sum(1 for k, _ in src.harvest_keys()
               if k == "late.example.io") == 1


def test_no_native_type_anywhere(tmp_path):
    """证据索引里一条 extra.native_type 都没有(死约定)。"""
    rows = _collect(_write(tmp_path))
    for k, ev in rows.items():
        assert "native_type" not in ev.get("extra", {}), k
        assert "_native_types" not in ev, k


# ── 类属性钉面 ────────────────────────────────────────────────

def test_class_attributes_pinned():
    s = CodelakeSource
    assert s.name == "codelake"
    assert s.filename == "codelake.txt"            # filename 以源名开头
    assert s.stale_days == 1                       # 当日多次再生(实测 2026-12-19)
    assert s.ip_rows is False
    assert s.has_keys is True
    assert s.key_types == ("domain",)              # 实测:indicator 列无网址(#1455 订正)
    assert s.reliability == 0.5                    # 地板:系数 0,列了但不背书(待人裁 5)
    assert s.category == "threat"
    assert s.provenance_tier == "B"
    assert s.infra_noise_filter is True            # 显式声明(有 IP 过滤面共享开关)
    assert s.honeypot_methodology is False
    assert s.authoritative_for == ()
    assert s.classification_type == "blacklist"    # 词表注释:generic curated blocklist(待人裁 1)
    assert s.verdict == "malicious"
    assert s.publisher == "codelake"
    assert s.url == "https://feeds.codelake.dev/malicious-domains.txt"


def test_harvest_key_types_within_declaration(tmp_path):
    """#1371 验收 2:harvest_keys 产出的键类型集合必须落在类声明
    key_types 里(类型判定权威 = _revindex.key_type_of)。"""
    from ipdb import _revindex
    src = _write(tmp_path)
    seen = {_revindex.key_type_of(k) for k, _ in src.harvest_keys()}
    seen.discard(None)
    assert seen, "harvest_keys returned no canonical keys; empty set would pass any subset check (#1371 评审 P2-2)"
    assert seen <= set(CodelakeSource.key_types)


# ── 状态面两格 + 端到端 ────────────────────────────────────────

def test_source_info_ip_rows_and_key_rows_slots(tmp_path):
    """source_info 两格(#1071):health.ip_rows 恒 False;没有证据索引时
    key_rows 是 None,建过之后等于证据行数。"""
    src = _write(tmp_path)
    reg = Registry(sources=[src])
    info = reg.source_info(src)
    assert info["health"]["ip_rows"] is False
    assert info["health"]["key_rows"] is None
    rebuild_with_keys(src)
    info = reg.source_info(src)
    assert info["health"]["key_rows"] == GOOD_ROWS


def test_end_to_end_rebuild_query_and_registry_lookup(tmp_path):
    """rebuild_with_keys 之后:证据索引 .count == 好行数、query_key 逐字段
    对上、IP 库恒 0 行(「不产 IP 行」钉面)、Registry.lookup_key 的分类
    里有本源一票;被共享基础设施表挡下的主机不在索引里。"""
    src = _write(tmp_path)
    ip_rows = rebuild_with_keys(src)
    assert ip_rows == 0                              # harvest() 恒空
    assert int(count_path(tmp_path / "codelake.txt.lmdb")
               .read_text()) == 0                    # IP 库空
    keys_base = tmp_path / "codelake.txt.strkeys.lmdb"
    assert int(count_path(keys_base).read_text()) == GOOD_ROWS
    # query_key 逐字段
    got = src.query_key("247420.xyz")
    assert len(got) == 1
    row = got[0]
    assert row["classification_type"] == "blacklist"
    assert row["verdict"] == "malicious"
    assert row["native_categories"] == ["malicious-domains"]
    assert row["first_seen"] == "2026-08-15"
    assert row["extra"]["package"] == "agentgui"
    assert row["extra"]["version"] == "1.0.1127"
    assert src.query_key("nobody.example") == []
    # 共享基础设施 / 服务端点主机:不在证据索引里(整串命中的厂商端点
    # discord.com 与示例域 www.amazon 也不在——review-1501 P1-1 ④)
    assert src.query_key("db1b65hgnouukn3qov9gta83zgkdao9dy.oast.me") == []
    assert src.query_key("2555-142-114-222-24.ngrok-free.app") == []
    assert src.query_key("checkip.amazonaws.com") == []
    assert src.query_key("discord.com") == []
    assert src.query_key("www.amazon") == []
    # 注册域 evil.com 照收(待人裁:review-1501 P1-1)
    assert len(src.query_key("evil.com")) == 1
    # 同一源重新收一遍供注册表查询(harvest_keys 是生成器,消费一次即尽)
    src2 = CodelakeSource(data_dir=tmp_path)
    reg = Registry(sources=[src2])
    res = reg.lookup_key("247420.xyz")
    assert res["error"] is None
    voters = {d["source"] for cls in res["classifications"].values()
              for d in cls["sources"]}
    assert "codelake" in voters
    assert res["threat"] and res["threat"]["verdict"] == "malicious"
