"""#1511 T4:查询期打标(公共服务主机)——lookup_key 融合出口。

钉什么(设计稿 §2.4 / §5.1 / §7 T4):
- 对拍:同一输入,开关 1 与 0 两跑,除新增 popular_host 陈述字段外
  逐字相同(评分/位序/置信度不动);
- 按主域名比:nike.com 命中(甲),nike.com.evil.cn 不打标(不是子串);
- URL 键取主机打标;IP 查询路径永不调判定;
- 开关 IP_RADAR_POPULAR_HOST_POLICY=0 → 打标消失;
- 判定抛错 fail-open:不打标、查询照常。
"""
import os
import sys

import pytest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__)))))

from ipdb._registry import Registry
from ipdb._sources._base import CsvSource

ENV = "IP_RADAR_POPULAR_HOST_POLICY"


class _KeySrc(CsvSource):
    """假键源(照 test_lookup_key.py):query_key 回内存行。"""

    name = "keysrc"
    filename = "keysrc.csv"
    fields = ("marker",)
    stale_days = 1
    reliability = 0.8
    has_keys = True
    key_types = ("domain", "url", "hash")

    def __init__(self, data_dir, rows_by_key=None):
        super().__init__(data_dir)
        self.rows_by_key = rows_by_key or {}

    def parse_row(self, row):
        return {"_ip": row[0]}

    def query_key(self, key: str) -> list[dict]:
        return list(self.rows_by_key.get(key, []))


EVIDENCE = {"classification_type": "c2-server", "verdict": "malicious",
            "reliability": 0.8, "confidence": 90}


@pytest.fixture()
def reg(tmp_path, monkeypatch):
    # 评审 1540 P3-5:热门集注入小替身(不绑真 Tranco 快照的包版本);
    # popular_host_reason 的 snapshot 缺省读 tranco_snapshot(),patch 它
    # 等于替身集注入,免装包数据依赖。
    import ipdb._sources._popular_hosts as _ph
    monkeypatch.setattr(_ph, "tranco_snapshot",
                        lambda: (frozenset({"nike.com"}), "test-fixture"))
    src = _KeySrc(tmp_path, {"nike.com": [dict(EVIDENCE)],
                             "www.nike.com": [dict(EVIDENCE)],
                             "nike.com.evil.cn": [dict(EVIDENCE)],
                             "https://www.nike.com/x": [dict(EVIDENCE)]})
    return Registry(sources=[src])


@pytest.fixture()
def _policy_on(monkeypatch):
    monkeypatch.setenv("IP_RADAR_POPULAR_HOST_POLICY", "1")


def _attr(res):
    return (res.get("attributes") or {}).get("popular_host")


def test_tag_on_and_scores_byte_identical(reg, monkeypatch):
    """对拍:开关 1 vs 0,除 popular_host 陈述外逐字相同(硬约束 ①)。"""
    monkeypatch.setenv(ENV, "0")
    off = reg.lookup_key("nike.com")
    monkeypatch.setenv(ENV, "1")
    on = reg.lookup_key("nike.com")
    on["attributes"].pop("popular_host")
    assert on == off
    assert "popular_host" not in off["attributes"]


def test_tag_content(reg, _policy_on):
    res = reg.lookup_key("nike.com")
    stmts = _attr(res)
    assert stmts and stmts[0]["value"] == "popular-host:nike.com"
    assert stmts[0]["source"] == "popular-host"
    # 评审 1540 P3-2:native_type = 原因串前缀(甲/丙悬停可分辨)
    assert stmts[0]["native_type"] == "popular-host"
    # 评分面不动:threat 与 classifications 与开关 0 时相同(对拍测试已证,
    # 这里钉陈述不泄漏进 threat.types / verdict)
    assert res["threat"]["verdict"] == "malicious"


def test_registrable_level_hit_and_non_substring(reg, _policy_on):
    """www.nike.com 命中(主域名层面);nike.com.evil.cn 不打标(非子串)。"""
    assert _attr(reg.lookup_key("www.nike.com"))
    assert _attr(reg.lookup_key("nike.com.evil.cn")) is None


def test_url_key_tagged_via_host(reg, _policy_on):
    res = reg.lookup_key("https://www.nike.com/x")
    assert _attr(res) and _attr(res)[0]["value"] == "popular-host:www.nike.com"


def test_switch_off_disappears(reg, monkeypatch):
    monkeypatch.setenv("IP_RADAR_POPULAR_HOST_POLICY", "0")
    assert _attr(reg.lookup_key("nike.com")) is None


def test_ip_lookup_never_tagged(tmp_path, _policy_on, monkeypatch):
    """硬约束 ② 真走入口(评审 1540 P2-1):IP 查、哈希键、IP 键 lookup
    都不调判定;域名键恰调一次、参数就是键本身。旧版直接调 reg.fuse
    是空转——注入点在 lookup_key_with_input 的 fuse 之后,fuse 断言恒真。"""
    from ipdb._sources import _popular_hosts
    calls = []
    monkeypatch.setattr(_popular_hosts, "popular_host_reason",
                        lambda host, **kw: calls.append(host) or None)
    reg = Registry(sources=[_KeySrc(tmp_path, {"nike.com": [dict(EVIDENCE)]})])
    # IP 查入口有 db_loaded 门(test_lookup_error._db_loaded_gate 同写法):
    # 本测不需要真库,只需证实「不调判定」。
    monkeypatch.setattr(reg, "db_loaded", lambda: True)
    reg.lookup("8.8.8.8")          # IP 查入口
    reg.lookup_key("8.8.8.8")      # 伪装成键的 IP 串
    reg.lookup_key("a" * 64)   # sha256 键:哈希分叉在打标之前
    assert calls == []
    reg.lookup_key("nike.com")
    assert calls == ["nike.com"]


def test_no_evidence_no_tag(tmp_path, _policy_on):
    """零证据不打标(评审 1540 P1-1,哲学 2「无证据即无话」):热门域名
    但零行源 → fuse 出空结果,popular_host 必须缺席;否则面板上说明句
    紧挨着「无证据」空态自相矛盾,CSV 也出现 threat_tags 非空 + 空 verdict。"""
    reg = Registry(sources=[_KeySrc(tmp_path)])   # 没给 nike.com 任何行
    assert _attr(reg.lookup_key("nike.com")) is None


def test_fail_open(reg, _policy_on, monkeypatch):
    """判定抛错 → 不打标、查询照常(硬约束 ③)。"""
    from ipdb._sources import _popular_hosts
    def _boom(host, **kw):
        raise RuntimeError("boom")
    monkeypatch.setattr(_popular_hosts, "popular_host_reason", _boom)
    res = reg.lookup_key("nike.com")
    assert _attr(res) is None
    assert res["threat"]["verdict"] == "malicious"
