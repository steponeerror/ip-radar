"""SGITF AI-agents domain feed — Source subclass tests (#1457, Part of
#1431 wave 2; second zero-IP-row source after netapi_domains).

Covers: the #1281 download guard (empty body / HTML error page / probe
row that fails normalize_domain / row-count bounds 300-5,000 all reject
with the old file byte-untouched), bad-row counting in harvest_keys
(blank / comment / domain-rejected rows counted, never raised), the
row → evidence shape (classification offensive-ai-agent, verdict
suspicious, tag exposed-instance, extra.data_by / extra.source_url, no
timestamps), sslip.io rows accepted as domain keys with NO IP rows
synthesized, pinned class attributes, and the rebuild_with_keys
end-to-end query path.

Fixture rows are synthetic in the live wire shape (sample 2026-12-19:
plain domain per line, 942 rows, 35% under sslip.io, no header, no
timestamps).
"""
from pathlib import Path

import pytest

from ipdb._registry import Registry
from ipdb._sources._download import CancelledError
from ipdb._sources._base import DEFAULT_USER_AGENT
from ipdb._sources._lmdb import count_path
from ipdb._scheduler import _period_of
from ipdb._sources.sgitf_ai_agents import SgitfAiAgentsSource
from ipdb._strkeys import rebuild_with_keys

SAMPLE = "\n".join([
    # plain domain
    "agent-host.example.net",
    # sslip.io row (IP embedded with hyphens) — accepted as a domain key,
    # never split into an IP row (#1457 Q19)
    "130-94-20-138.sslip.io",
    # uppercase row — normalized to lowercase
    "ART-DASH.Example.COM",
    # prefixed sslip.io row (dots in the IP part) — still a domain
    "artex.39.107.71.238.sslip.io",
    # EDGE rows: blank line, comment line, normalize-rejected rows
    "",
    "# upstream header comment (future-proofing)",
    "not a domain!!",
    "198.51.100.7",
]) + "\n"

GOOD_ROWS = 4   # rows 1-4 above


def _write(tmp_path: Path, body: str = SAMPLE) -> SgitfAiAgentsSource:
    (tmp_path / "sgitf_ai_agents.txt").write_text(body)
    return SgitfAiAgentsSource(data_dir=tmp_path)


class _Resp:
    """urlopen mock:真走 download_file 的 chunk 循环(netapi_domains 同形)。"""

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


# ── 下载守卫(scratch 落盘 + 200-OK 错页 / 行数界拒交)──────────────

def test_download_rejects_empty_body_keeps_old_file(tmp_path, monkeypatch):
    old = SAMPLE.encode()
    (tmp_path / "sgitf_ai_agents.txt").write_bytes(old)
    _patch_download(monkeypatch, b"")
    with pytest.raises(RuntimeError, match="no valid domain rows"):
        SgitfAiAgentsSource(data_dir=tmp_path).download()
    assert (tmp_path / "sgitf_ai_agents.txt").read_bytes() == old  # 字节不动
    assert sorted(q.name for q in tmp_path.iterdir() if q.name != "data") == ["sgitf_ai_agents.txt"]  # "data"=每测数据目录夹具所建(card4 U1)


def test_download_rejects_html_error_page_keeps_old_file(tmp_path, monkeypatch):
    old = SAMPLE.encode()
    (tmp_path / "sgitf_ai_agents.txt").write_bytes(old)
    _patch_download(
        monkeypatch,
        b"<html><body>error code 1020: Access denied - Cloudflare</body></html>\n")
    with pytest.raises(RuntimeError, match="no valid domain rows"):
        SgitfAiAgentsSource(data_dir=tmp_path).download()
    assert (tmp_path / "sgitf_ai_agents.txt").read_bytes() == old
    assert not (tmp_path / "sgitf_ai_agents.txt.tmp").exists()


def test_download_rejects_feed_below_row_floor(tmp_path, monkeypatch):
    """行数下限守卫:守卫探针能过但行数 < 300 → 拒收,旧文件不动。"""
    old = SAMPLE.encode()
    (tmp_path / "sgitf_ai_agents.txt").write_bytes(old)
    small = ("\n".join(f"host{i}.example.com" for i in range(299))) + "\n"
    _patch_download(monkeypatch, small.encode())
    with pytest.raises(RuntimeError, match="299 data rows"):
        SgitfAiAgentsSource(data_dir=tmp_path).download()
    assert (tmp_path / "sgitf_ai_agents.txt").read_bytes() == old


def test_download_rejects_feed_above_row_ceiling(tmp_path, monkeypatch):
    """行数上限守卫:页面自报全球面 8,508——上游若改成出全量会超上限,
    拒收打日志,人工看一眼再放宽(offensive_agency 同款,任务书 #1457)。"""
    old = SAMPLE.encode()
    (tmp_path / "sgitf_ai_agents.txt").write_bytes(old)
    big = ("\n".join(f"host{i}.example.com" for i in range(5001))) + "\n"
    _patch_download(monkeypatch, big.encode())
    with pytest.raises(RuntimeError, match="5001 data rows"):
        SgitfAiAgentsSource(data_dir=tmp_path).download()
    assert (tmp_path / "sgitf_ai_agents.txt").read_bytes() == old


def test_download_valid_row_requires_acceptable_domain(tmp_path, monkeypatch):
    """合法行判法:非空行全部过不了 normalize_domain → 拒收(守卫证明的
    是「这是本源的数据面」)。"""
    old = SAMPLE.encode()
    (tmp_path / "sgitf_ai_agents.txt").write_bytes(old)
    _patch_download(monkeypatch, "\n".join([
        "localhost",
        "198.51.100.7",
    ]).encode())
    with pytest.raises(RuntimeError, match="no valid domain rows"):
        SgitfAiAgentsSource(data_dir=tmp_path).download()
    assert (tmp_path / "sgitf_ai_agents.txt").read_bytes() == old


def test_download_lands_valid_feed_byte_identical(tmp_path, monkeypatch):
    import ipdb._sources.sgitf_ai_agents as mod
    # 夹具只有 8 行,行数守卫暂定界按测试收窄(守卫本体由上/下限两条用例钉)
    monkeypatch.setattr(mod, "ROW_FLOOR", 1)
    monkeypatch.setattr(mod, "ROW_CEILING", 100)
    stub = SAMPLE.encode()
    _patch_download(monkeypatch, stub)
    SgitfAiAgentsSource(data_dir=tmp_path).download()
    assert (tmp_path / "sgitf_ai_agents.txt").read_bytes() == stub  # 逐字节
    assert not (tmp_path / "sgitf_ai_agents.txt.tmp").exists()


def test_download_cancelled_cleans_scratch_keeps_old_file(tmp_path,
                                                          monkeypatch):
    """取消原样上抛、清 scratch、旧文件一字不动(#1023 threatbook_aiagent
    判例;netapi_domains / ut1_ddos 同款用例)。"""
    old = SAMPLE.encode()
    (tmp_path / "sgitf_ai_agents.txt").write_bytes(old)
    _patch_download_raising(monkeypatch, CancelledError)
    with pytest.raises(CancelledError):
        SgitfAiAgentsSource(data_dir=tmp_path).download()
    assert (tmp_path / "sgitf_ai_agents.txt").read_bytes() == old
    assert not (tmp_path / "sgitf_ai_agents.txt.tmp").exists()


def test_download_sends_default_user_agent(tmp_path, monkeypatch):
    """对外身份单源点(#679):headers 恰为 {"User-Agent":
    DEFAULT_USER_AGENT}(从 ._base 导入,不抄字符串)。"""
    seen: dict = {}

    import ipdb._sources.sgitf_ai_agents as mod
    # 行数守卫暂定界按夹具收窄(理由同 byte_identical 用例)
    monkeypatch.setattr(mod, "ROW_FLOOR", 1)
    monkeypatch.setattr(mod, "ROW_CEILING", 100)

    def fake(req, timeout=120):
        seen["headers"] = {"User-Agent": req.headers["User-agent"]}
        return _Resp(SAMPLE.encode())
    monkeypatch.setattr(
        "ipdb._sources._download.urllib.request.urlopen", fake)
    SgitfAiAgentsSource(data_dir=tmp_path).download()
    assert seen["headers"] == {"User-Agent": DEFAULT_USER_AGENT}


# ── harvest_keys:坏行计数、行 → 证据 ──────────────────────────────

def _collect(src) -> dict[str, dict]:
    return {k: ev.to_dict() for k, ev in src.harvest_keys()}


def test_harvest_keys_counts_bad_rows_never_raises(tmp_path, caplog):
    """空行 / 注释行 / 域名被拒的行:计数跳过不抛(键收集先于 IP 重建,
    一抛整轮刷新跟着失败);好行照常产出;INFO 聚合行数 / 接受 / 拒绝 /
    原因分账对得上(空行与注释行计数但不进 rows 口径)。"""
    import logging
    caplog.set_level(logging.INFO, logger="ipdb._sources.sgitf_ai_agents")
    src = _write(tmp_path)
    rows = _collect(src)
    assert len(rows) == GOOD_ROWS
    record = next(r for r in caplog.records
                  if "keys harvest" in r.getMessage())
    assert "rows=6" in record.getMessage()          # 4 好 + 2 拒
    assert f"accepted={GOOD_ROWS}" in record.getMessage()
    assert "rejected=2" in record.getMessage()
    assert "domain-rejected=2" in record.getMessage()
    assert "blank=1" in record.getMessage()
    assert "comment=1" in record.getMessage()


def test_row_evidence_shape_and_sslip_no_ip_rows(tmp_path):
    """逐字段:offensive-ai-agent / suspicious / exposed-instance 标签 /
    extra.data_by 与 extra.source_url / 时间为空(无时间戳列 → 不衰减,
    不拿文件 mtime 冒充 first_seen);sslip.io 行照收为域名键,不产 IP 行;
    大写行归一为小写。"""
    src = _write(tmp_path)
    rows = _collect(src)
    assert set(rows) == {
        "agent-host.example.net",
        "130-94-20-138.sslip.io",
        "art-dash.example.com",
        "artex.39.107.71.238.sslip.io",
    }
    for domain, ev in rows.items():
        assert ev["classification_type"] == "offensive-ai-agent", domain
        assert ev["verdict"] == "suspicious", domain
        assert ev.get("tags") == ["exposed-instance"], domain
        assert ev["extra"]["data_by"] == "ONYPHE", domain
        assert ev["extra"]["source_url"] == "https://sgitf.org/agents/feeds/", domain
        assert "first_seen" not in ev, domain      # to_dict 丢 None 值
        assert "last_seen" not in ev, domain
        assert "native_type" not in ev["extra"], domain   # 无 extra.native_type
    # 不产 IP 行:harvest() 恒空
    assert list(src.harvest()) == []


def test_class_attributes_pinned():
    s = SgitfAiAgentsSource
    assert s.name == "sgitf_ai_agents"
    assert s.filename == "sgitf_ai_agents.txt"     # filename 以源名开头
    assert s.stale_days == 1                     # 2026-12-20 所有者裁(#1457 ④)
    assert s.ip_rows is False
    assert s.has_keys is True
    assert s.reliability == 0.5                    # 证据系数 0:列了但不背书
    assert s.category == "threat"
    assert s.classification_type == "offensive-ai-agent"
    assert s.verdict == "suspicious"               # 出版方三句「不是结论」
    assert s.provenance_tier == "A"                # 所有者 2026-12-20 裁(#1457 ①)取 A
    assert s.honeypot_methodology is False
    assert s.infra_noise_filter is True            # 显式声明(任务书 #1457)
    assert s.authoritative_for == ()
    assert s.key_types == ("domain",)
    assert s.fields == ("is_malicious",)
    assert s.url == "https://sgitf.org/agents/feeds/domains.txt"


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
    对上、IP 库恒 0 行(sslip.io 行不产 IP 行)、Registry.lookup_key 的
    分类里有本源一票。"""
    src = _write(tmp_path)
    ip_rows = rebuild_with_keys(src)
    assert ip_rows == 0                              # harvest() 恒空
    assert int(count_path(tmp_path / "sgitf_ai_agents.txt.lmdb")
               .read_text()) == 0                    # IP 库空
    keys_base = tmp_path / "sgitf_ai_agents.txt.strkeys.lmdb"
    assert int(count_path(keys_base).read_text()) == GOOD_ROWS
    # query_key 逐字段(sslip.io 行)
    got = src.query_key("130-94-20-138.sslip.io")
    assert len(got) == 1
    row = got[0]
    assert row["classification_type"] == "offensive-ai-agent"
    assert row["verdict"] == "suspicious"
    assert row["tags"] == ["exposed-instance"]
    assert row["extra"]["data_by"] == "ONYPHE"
    assert src.query_key("nobody.example") == []
    # 同一源重新收一遍供注册表查询(harvest_keys 是生成器,消费一次即尽)
    src2 = SgitfAiAgentsSource(data_dir=tmp_path)
    reg = Registry(sources=[src2])
    res = reg.lookup_key("130-94-20-138.sslip.io")
    assert res["error"] is None
    voters = {d["source"] for cls in res["classifications"].values()
              for d in cls["sources"]}
    assert "sgitf_ai_agents" in voters


# ── #1371:收割键类型 ⊆ key_types 声明 ──────────────────────────────

def test_harvest_key_types_within_declaration(tmp_path):
    """#1371 验收 2(decisions.md D2):harvest_keys 产出的键类型集合必须
    落在类声明 key_types 里(类型判定权威 = _revindex.key_type_of)。"""
    from ipdb import _revindex
    src = _write(tmp_path)
    seen = {_revindex.key_type_of(k) for k, _ in src.harvest_keys()}
    seen.discard(None)
    assert seen, "harvest_keys returned no canonical keys; empty set would pass any subset check (#1371 评审 P2-2)"
    assert seen <= set(SgitfAiAgentsSource.key_types)

# ── #1457 ④(2026-12-20 所有者裁):stale_days 降到 1,回到 12h 槽位档 ──────

def test_refresh_period_stale_days_1_slot_grid():
    """#1457 ④(2026-12-20 所有者裁):stale_days 3→1;#1612 声明的
    refresh_period_h = 24 撤下(声明分支下限 24h,要 12h 只能不声明),
    _period_of 走 stale_days<=1 分支返回 SLOT_GRID = 43200,一天两刷。
    stale_days=1 的实情(review-1664 P1-A):本地 24h 没成功重写即页面标
    stale;Lark 断供线 max(24h, 实测×4),稳态约 48h —— 只在「上游报错 /
    返回空或缩水体」形态下比 stale_days=3 更快露馅;上游 200 回同一份
    字节时本地 mtime 照常前进,两面都不触发。"""
    assert SgitfAiAgentsSource.stale_days == 1
    assert not hasattr(SgitfAiAgentsSource, "refresh_period_h") or \
        SgitfAiAgentsSource.refresh_period_h is None
    assert _period_of(SgitfAiAgentsSource.stale_days, None) == 43200
