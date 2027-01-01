"""T27(#2221)键查询接键表接线测试:全部假源 + 桩,不碰真库。

钉三件事(design-scale-1000 §4.2 / §9,任务书 §4.4):
- 开关关(缺省)与接线前逐字相同:skip_sources 桩不被调,每个 has_keys
  源 query_key 恰一次;
- 跳过必须等价于「问了也空」:被跳源的结果与关臂逐字节相同,命中源
  照旧各走一次 query_key(R11 甲:sources() 不替代 read_rows);
- 哈希键全部源被跳时留档补调让 retention 块存活;部分跳(一跳一问)
  两臂也逐字节相同(拼行统一推迟到循环后按源序;D3 免调保留:covered
  且布隆说「不在」= 留档也没有,免调正向路径钉在
  test_hash_retention_block_survives_full_skip 第二半;宽松口径见
  docs/reports/2026-12-29-scale-1000/rulings-2026-12-31-1502.md
  第 3 条,归档窗口归 H5)。

夹具照 tests/core/test_lookup_key.py 的 _KeySrc 写法;skip_sources 是
_keytable 模块级公开名,monkeypatch 桩即可,不进私名基线。
"""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from types import SimpleNamespace

from ipdb import _hashretention, _keytable as kt
from ipdb._registry import Registry
from ipdb._sources._base import CsvSource

ENV_VAR = kt.ENV_VAR
HASH_KEY = "a" * 64          # 纯十六进制 64 位 = sha256 形,recognize 认哈希
DOMAIN_KEY = "evil.example"

EVIDENCE = {"classification_type": "c2-server", "verdict": "malicious",
            "reliability": 0.8, "confidence": 90}


class _KeySrc(CsvSource):
    """带键库证据面的假源:query_key 计数并回内存行(不落盘)。"""

    fields = ("marker",)
    stale_days = 1
    reliability = 0.8
    has_keys = True
    key_types = ("domain", "hash")   # #1371:has_keys=True 必须类级声明

    def __init__(self, data_dir, name, filename, key_types=("domain",),
                 rows=None):
        super().__init__(data_dir)
        self.name = name
        self.filename = filename
        self.key_types = key_types
        self.rows = rows or {}
        self.queries = 0

    def parse_row(self, row):
        return {"_ip": row[0]}

    def query_key(self, key: str) -> list[dict]:
        self.queries += 1
        return list(self.rows.get(key, []))


class _PlainSrc(CsvSource):
    """无键库的对照源:has_keys=False,不参与键查询(也不计数)。"""

    name = "p1"
    filename = "p1.csv"
    fields = ("marker",)
    stale_days = 1
    reliability = 0.5

    def __init__(self, data_dir):
        super().__init__(data_dir)
        self.queries = 0

    def parse_row(self, row):
        return {"_ip": row[0]}

    def query_key(self, key: str) -> list[dict]:
        self.queries += 1
        return []


def _domain_registry(tmp_path, s1_rows=None):
    s1 = _KeySrc(tmp_path, "s1", "s1.csv", ("domain",), s1_rows)
    s2 = _KeySrc(tmp_path, "s2", "s2.csv", ("domain",),
                 {DOMAIN_KEY: [dict(EVIDENCE)]})
    return Registry(sources=[s1, s2]), s1, s2


def _result(reg, key, **kw):
    payload, _, _ = reg.lookup_key_with_input(key, **kw)
    return json.dumps(payload, sort_keys=True)


def test_switch_off_path_identical(tmp_path, monkeypatch):
    """开关缺省关:skip_sources 桩零调用,每个 has_keys 源恰问一次。"""
    monkeypatch.delenv(ENV_VAR, raising=False)
    calls = []
    monkeypatch.setattr(kt, "skip_sources", lambda ki: calls.append(ki))
    reg, s1, s2 = _domain_registry(tmp_path)
    res = reg.lookup_key(DOMAIN_KEY)
    assert calls == []                      # 接线未触发(变异 ③ 钉死)
    assert s1.queries == 1 and s2.queries == 1
    assert "c2-server" in res["classifications"]


def test_skip_sources_short_circuits_query_key(tmp_path, monkeypatch):
    """跳过 = 问了也空:s1 被跳(尽管它有证据行),结果与「s1 被问但
    回空」的关臂逐字节相同。"""
    monkeypatch.setenv(ENV_VAR, "1")
    monkeypatch.setattr(kt, "skip_sources",
                        lambda ki: {"s1.csv", "p1.csv"})   # 桩回数据文件名(T25 契约);p1 同在跳过集
    plain = _PlainSrc(tmp_path)
    s1 = _KeySrc(tmp_path, "s1", "s1.csv", ("domain",),
                 {DOMAIN_KEY: [dict(EVIDENCE)]})   # 有行也被跳
    s2 = _KeySrc(tmp_path, "s2", "s2.csv", ("domain",),
                 {DOMAIN_KEY: [dict(EVIDENCE)]})
    on_reg = Registry(sources=[s1, s2, plain])
    on = _result(on_reg, DOMAIN_KEY)
    assert s1.queries == 0 and s2.queries == 1
    assert plain.queries == 0        # has_keys 门在前:无键库源不进 skip 语义
    # 关臂:开关关,s1 被问、回空(等价目标;跳过 = 问了也空)
    monkeypatch.delenv(ENV_VAR)
    off_reg, off_s1, off_s2 = _domain_registry(tmp_path, {})
    off = _result(off_reg, DOMAIN_KEY)
    assert off_s1.queries == 1
    assert on == off


def test_hit_sources_still_read_rows(tmp_path, monkeypatch):
    """布隆说「在」(跳过集空):每个源照旧各走一次 query_key(甲)。"""
    monkeypatch.setenv(ENV_VAR, "1")
    monkeypatch.setattr(kt, "skip_sources", lambda ki: set())
    reg, s1, s2 = _domain_registry(tmp_path)
    reg.lookup_key(DOMAIN_KEY)
    assert s1.queries == 1 and s2.queries == 1


def test_skip_respects_allowed_sources(tmp_path, monkeypatch):
    """allowed_sources 与跳过集正交:s1 既被跳又在其名单内 → 结果与关臂
    相同(跳过 = 问了也空,与 allowed 无关);名单外的 s2 不问。"""
    monkeypatch.setenv(ENV_VAR, "1")
    monkeypatch.setattr(kt, "skip_sources", lambda ki: {"s1.csv"})   # 桩回数据文件名(T25 契约,name ≠ filename)
    on_reg, s1, s2 = _domain_registry(tmp_path, {DOMAIN_KEY: [dict(EVIDENCE)]})
    on = _result(on_reg, DOMAIN_KEY, allowed_sources=frozenset({"s1"}))
    assert s1.queries == 0 and s2.queries == 0
    monkeypatch.delenv(ENV_VAR)
    off_reg, _, _ = _domain_registry(tmp_path, {})
    off = _result(off_reg, DOMAIN_KEY, allowed_sources=frozenset({"s1"}))
    assert on == off


# ── 哈希键留档补调(任务书 §4.4 测试 5;D3 免调保留,宽松口径)──────────


@pytest.fixture()
def hash_env(monkeypatch):
    """哈希键两源 + _hashretention 四个接点全桩;回 (记录器, …)。"""
    monkeypatch.setattr(_hashretention, "default_root",
                        lambda: Path("/tmp/nonexistent-retention"))
    calls = {"lookup_all": 0}

    def _lookup_all(root, key):
        calls["lookup_all"] += 1
        return _lookup_all.hits

    _lookup_all.hits = [("h1", "SV", [dict(EVIDENCE)]),
                        ("h2", "SV", [dict(EVIDENCE)])]
    monkeypatch.setattr(_hashretention, "lookup_all", _lookup_all)
    monkeypatch.setattr(_hashretention, "apply_retention",
                        lambda ev, sv, now_ts: [dict(EVIDENCE)])
    monkeypatch.setattr(_hashretention, "retention_block",
                        lambda pairs, ts: {"sources": sorted(
                            n for n, _, _ in pairs)})
    return calls


def _hash_registry(tmp_path, rows=None):
    rows = {HASH_KEY: [dict(EVIDENCE)]} if rows is None else rows
    h1 = _KeySrc(tmp_path, "h1", "h1.csv", ("hash",), dict(rows))
    h2 = _KeySrc(tmp_path, "h2", "h2.csv", ("hash",), dict(rows))
    return Registry(sources=[h1, h2]), h1, h2


def test_hash_retention_block_survives_full_skip(
        tmp_path, monkeypatch, hash_env):
    """全部哈希源被跳:lookup_all 恰一次,retention 块在且与关臂逐字节
    相同(键表视图不在 → 免调不成立 → 补调)。"""
    monkeypatch.setenv(ENV_VAR, "1")
    monkeypatch.setattr(kt, "skip_sources", lambda ki: {"h1.csv", "h2.csv"})   # 桩回数据文件名(T25 契约)
    on_reg, h1, h2 = _hash_registry(tmp_path)
    on = _result(on_reg, HASH_KEY)
    assert h1.queries == 0 and h2.queries == 0
    assert hash_env["lookup_all"] == 1
    assert json.loads(on).get("retention") == {"sources": ["h1", "h2"]}
    # 关臂:开关关、源被问但回空(等价目标),循环内挂点自己查留档
    # (同款桩、同款命中)→ 同结果
    monkeypatch.delenv(ENV_VAR)
    off_reg, off_h1, off_h2 = _hash_registry(tmp_path, {})
    off = _result(off_reg, HASH_KEY)
    assert off_h1.queries == 1 and off_h2.queries == 1
    assert json.loads(off).get("retention") == {"sources": ["h1", "h2"]}
    assert on == off

    # 第二半(任务书 §4.4 测试 5 原句,review-T27-r2 P1-1 恢复):视图
    # 在、covered 且布隆说「不在」→ 免调成立,lookup_all 不再补调,
    # 结果无 retention 键,与关臂(留档查无此键)逐字节相同。真身的
    # get_view / bloom_miss 覆盖在 test_keytable_read.py,这里打桩。
    monkeypatch.setenv(ENV_VAR, "1")
    monkeypatch.setattr(kt, "get_view",
                        lambda: SimpleNamespace(retention_covered=True))
    monkeypatch.setattr(kt, "bloom_miss", lambda ki: True)
    on_reg, h1, h2 = _hash_registry(tmp_path)
    on = _result(on_reg, HASH_KEY)
    assert h1.queries == 0 and h2.queries == 0
    assert hash_env["lookup_all"] == 2   # 仍为前两查的数:免调,这一查没再补
    assert "retention" not in json.loads(on)
    monkeypatch.delenv(ENV_VAR)
    monkeypatch.setattr(_hashretention, "lookup_all", lambda root, key: [])
    off_reg, off_h1, off_h2 = _hash_registry(tmp_path, {})
    off = _result(off_reg, HASH_KEY)
    assert off_h1.queries == 1 and off_h2.queries == 1
    assert "retention" not in json.loads(off)
    assert on == off


def _mixed_hash_registry(tmp_path):
    """h1 问空(吃留档)、h2 有现役行的部分跳场景;两臂各建一份。"""
    h1 = _KeySrc(tmp_path, "h1", "h1.csv", ("hash",), {})
    h2 = _KeySrc(tmp_path, "h2", "h2.csv", ("hash",),
                 {HASH_KEY: [dict(EVIDENCE)]})
    return Registry(sources=[h1, h2]), h1, h2


def test_hash_retention_partial_skip_skipped_first(
        tmp_path, monkeypatch, hash_env):
    """部分跳(h1 跳 + 留档命中,h2 未跳有现役行):两臂逐字节相同,
    h1 的留档行仍排第一(P2-1:被跳源不排到最后)。"""
    monkeypatch.setenv(ENV_VAR, "1")
    monkeypatch.setattr(kt, "skip_sources", lambda ki: {"h1.csv"})
    on_reg, h1, h2 = _mixed_hash_registry(tmp_path)
    on = _result(on_reg, HASH_KEY)
    assert h1.queries == 0 and h2.queries == 1
    assert hash_env["lookup_all"] == 1
    assert json.loads(on).get("retention") == {"sources": ["h1"]}
    monkeypatch.delenv(ENV_VAR)
    off_reg, off_h1, off_h2 = _mixed_hash_registry(tmp_path)
    off = _result(off_reg, HASH_KEY)
    assert off_h1.queries == 1 and off_h2.queries == 1
    assert on == off


def test_hash_retention_partial_skip_both_empty(
        tmp_path, monkeypatch, hash_env):
    """部分跳且未跳源也问空(h1 跳、h2 问空):两源留档行都按源序拼
    (h1 在前,与关臂循环内交错顺序一致;P2-1 变异 ④ 钉死)。"""
    monkeypatch.setenv(ENV_VAR, "1")
    monkeypatch.setattr(kt, "skip_sources", lambda ki: {"h1.csv"})
    on_reg, h1, h2 = _hash_registry(tmp_path, {})   # h1 被跳;h2 问空
    on = _result(on_reg, HASH_KEY)
    assert h1.queries == 0 and h2.queries == 1
    assert hash_env["lookup_all"] == 1
    assert json.loads(on).get("retention") == {"sources": ["h1", "h2"]}
    monkeypatch.delenv(ENV_VAR)
    off_reg, off_h1, off_h2 = _hash_registry(tmp_path, {})
    off = _result(off_reg, HASH_KEY)
    assert json.loads(off).get("retention") == {"sources": ["h1", "h2"]}
    assert on == off


def test_unknown_key_type_no_skip(tmp_path, monkeypatch):
    """认不出的串(key_info=None):skip_sources 收到 None、回 None,
    全部源直问(关臂逐字路径)。"""
    monkeypatch.setenv(ENV_VAR, "1")
    seen = []

    def _stub(ki):
        seen.append(ki)
        return None if ki is None else {"s1.csv"}

    monkeypatch.setattr(kt, "skip_sources", _stub)
    reg, s1, s2 = _domain_registry(tmp_path)
    reg.lookup_key("not a key!!")
    assert len(seen) == 1 and seen[0] is None
    assert s1.queries == 1 and s2.queries == 1
