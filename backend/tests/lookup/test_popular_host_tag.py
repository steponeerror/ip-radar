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
def reg(tmp_path):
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


def test_ip_lookup_never_tagged(tmp_path, _policy_on):
    """IP 查询路径不调判定(硬约束 ②):fuse 结果 attributes 无 popular_host。"""
    import ipaddress

    from ipdb._registry import new_input
    reg = Registry(sources=[_KeySrc(tmp_path)])
    inp = new_input("8.8.8.8", ipaddress.ip_address("8.8.8.8"))
    res = reg.fuse(inp)
    assert "popular_host" not in res.attributes


def test_fail_open(reg, _policy_on, monkeypatch):
    """判定抛错 → 不打标、查询照常(硬约束 ③)。"""
    from ipdb._sources import _popular_hosts
    def _boom(host, **kw):
        raise RuntimeError("boom")
    monkeypatch.setattr(_popular_hosts, "popular_host_reason", _boom)
    res = reg.lookup_key("nike.com")
    assert _attr(res) is None
    assert res["threat"]["verdict"] == "malicious"
