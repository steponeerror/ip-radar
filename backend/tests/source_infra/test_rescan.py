"""#1797 T4a-3:运行期重新扫描——注册表重算与切换(tests 11–19、21)。

要证红:每条用例先于实现写好、先跑红再实现。数据目录用 tmp_path,
manager / default 用 monkeypatch 桩,不真下载;共享派生表每条用例
快照恢复,不污染同进程其余测试。
"""
from __future__ import annotations

import json
import sys
from pathlib import Path

import pytest

from ipdb import _declarations as decl
from ipdb import _logodds as _lo
from ipdb import _merge
from ipdb import _registry as reg


# ── 夹具与模板 ──────────────────────────────────────────────────────

VALID_YAML = """\
name: sample_a
url: https://example.com/a.txt
filename: sample_a.txt
stale_days: 1
category: threat
reliability: 0.55
provenance_tier: C
publisher: sample_a
attribution:
  name: Example Lists
  url: https://example.com/about
data_license: CC-BY-4.0
fields: ["is_malicious"]
classification_type: blacklist
verdict: malicious
parser: ip_list
ip_list:
  strip_inline_comment: ["#"]
sample:
  input: |
    203.0.113.7
  expect: ["203.0.113.7"]
"""


def _yaml(name: str, filename: str, **overrides: str) -> str:
    text = (VALID_YAML.replace("name: sample_a\n", f"name: {name}\n")
            .replace("sample_a.txt", filename))
    for old, new in overrides.items():
        text = text.replace(old, new)
    return text


class StubManager:
    """manager 桩:记录 cancel / enqueue 调用;不真下载。"""

    def __init__(self):
        self._by_source: dict[str, str] = {}
        self.cancelled: list[str] = []
        self.enqueued: list[tuple[str, bool]] = []
        self.states: dict[str, str] = {}

    def snapshot(self):
        return {"tasks": []}

    def cancel(self, task_id):
        self.cancelled.append(task_id)

    def task_state(self, task_id):
        return self.states.get(task_id)

    def enqueue_one_detached(self, name, rebuild_only=False):
        self.enqueued.append((name, rebuild_only))

    def enqueue_one(self, name):
        self.enqueued.append((name, False))


@pytest.fixture()
def tables_snapshot():
    """快照并恢复六张模块级派生表(对象身份不变,只还原内容)。"""
    snap = {
        "cat": dict(reg.SOURCE_CATEGORIES),
        "rel": dict(_merge.SOURCE_RELIABILITY),
        "der": set(_lo.DERIVED_SOURCES),
        "lin": dict(_lo.LINEAGE_ANCHORS),
        "pub": dict(_lo.SOURCE_PUBLISHERS),
        "auth": dict(_merge.AUTHORITATIVE_SOURCES),
    }
    yield
    reg.SOURCE_CATEGORIES.clear()
    reg.SOURCE_CATEGORIES.update(snap["cat"])
    _merge.SOURCE_RELIABILITY.clear()
    _merge.SOURCE_RELIABILITY.update(snap["rel"])
    _lo.DERIVED_SOURCES.clear()
    _lo.DERIVED_SOURCES.update(snap["der"])
    _lo.LINEAGE_ANCHORS.clear()
    _lo.LINEAGE_ANCHORS.update(snap["lin"])
    _lo.SOURCE_PUBLISHERS.clear()
    _lo.SOURCE_PUBLISHERS.update(snap["pub"])
    _merge.AUTHORITATIVE_SOURCES.clear()
    _merge.AUTHORITATIVE_SOURCES.update(snap["auth"])


@pytest.fixture()
def env(tmp_path, monkeypatch, tables_snapshot):
    data_root = tmp_path / "data"
    (data_root / "sources.d").mkdir(parents=True)
    monkeypatch.setattr(reg._paths, "data_dir", lambda: data_root)
    monkeypatch.delenv("IP_RADAR_PRIVATE_SOURCES", raising=False)
    inst = reg.Registry(sources=(),
                        state_path=data_root / "source_state.json")
    monkeypatch.setattr(reg, "default", inst)
    stub = StubManager()
    monkeypatch.setattr(reg, "manager", stub)
    return data_root, inst, stub


def _data_source(default, name):
    return next((s for s in default.sources()
                 if s.name == name and getattr(s, "declared_in", None) == "data"),
                None)


def _file_entry(result, name):
    return next(f for f in result["files"] if f["name"] == name)


# ── P2-7(review-1797-t4a-2):move_data_source_aside 同一秒同名不覆盖

def test_move_aside_same_second_no_overwrite(tmp_path):
    f1 = tmp_path / "x.yaml"
    f1.write_text("content-one", encoding="utf-8")
    t1 = decl.move_data_source_aside(f1, tmp_path)
    f2 = tmp_path / "x.yaml"
    f2.write_text("content-two", encoding="utf-8")
    t2 = decl.move_data_source_aside(f2, tmp_path)
    assert t1 != t2
    assert t1.exists() and t2.exists()
    assert t1.read_text(encoding="utf-8") == "content-one"
    assert t2.read_text(encoding="utf-8") == "content-two"


# ── P2-8(review-1797-t4a-2):重扫回收已删 .py 文件的模块 ───────────

PY_SOURCE_MODULE = '''\
from ._base import IpListSource


class PyRescanSample(IpListSource):
    name = "py_rescan_sample"
    url = "https://example.com/py-rescan.txt"
    filename = "py_rescan_sample.txt"
    stale_days = 3
    category = "threat"
    reliability = 0.55
    fields = ("is_malicious",)
'''


def test_removed_py_module_unloaded(env):
    data_root, default, stub = env
    p = data_root / "sources.d" / "rescan_go.py"
    p.write_text(PY_SOURCE_MODULE, encoding="utf-8")
    result = reg.rescan_data_sources()
    assert result["applied"] is True
    modname = "ipdb._sources._data_rescan_go"
    assert modname in sys.modules
    assert modname in decl._OUR_DATA_MODULES
    p.unlink()
    result = reg.rescan_data_sources()
    assert result["applied"] is True
    assert modname not in sys.modules
    assert modname not in decl._OUR_DATA_MODULES


# ── 11. 加 ──────────────────────────────────────────────────────────

def test_add_source_rescan(env):
    data_root, default, stub = env
    (data_root / "sources.d" / "a.yaml").write_text(VALID_YAML,
                                                    encoding="utf-8")
    result = reg.rescan_data_sources()
    assert result["applied"] is True
    assert result["changed"] == ["sample_a"]
    entry = _file_entry(result, "sample_a")
    assert entry["status"] == "added"
    assert entry["file"] == "sources.d/a.yaml"
    inst = _data_source(default, "sample_a")
    assert inst is not None
    assert "sample_a" in default.private_source_names()
    assert "sample_a" not in default.resolve_allowed(None)
    assert stub.enqueued == [("sample_a", False)]


# ── 12. 坏文件不生效,旧的照跑(对象身份不变)────────────────────────

def test_bad_file_no_effect_old_object_identity(env):
    data_root, default, stub = env
    (data_root / "sources.d" / "a.yaml").write_text(VALID_YAML,
                                                    encoding="utf-8")
    assert reg.rescan_data_sources()["applied"] is True
    before = _data_source(default, "sample_a")
    (data_root / "sources.d" / "a.yaml").write_text(
        VALID_YAML.replace("name: sample_a\n", ""), encoding="utf-8")
    result = reg.rescan_data_sources()
    assert result["applied"] is False
    after = _data_source(default, "sample_a")
    assert after is before
    entry = _file_entry(result, "sample_a")
    assert entry["status"] == "error"
    assert entry["line"] and entry["reason"]
    assert stub.enqueued == [("sample_a", False)]   # 只有首次 add 的那次


# ── 13. 改:description → rebuild_only;url → 全量 ──────────────────

def test_update_description_then_url(env):
    data_root, default, stub = env
    p = data_root / "sources.d" / "a.yaml"
    p.write_text(VALID_YAML, encoding="utf-8")
    reg.rescan_data_sources()
    old = _data_source(default, "sample_a")
    p.write_text(_yaml("sample_a", "sample_a.txt",
                       **{"reliability: 0.55": "reliability: 0.60"}),
                encoding="utf-8")
    result = reg.rescan_data_sources()
    entry = _file_entry(result, "sample_a")
    assert entry["status"] == "updated"
    new = _data_source(default, "sample_a")
    assert new is not old
    assert new.reliability == 0.60
    assert stub.enqueued[-1] == ("sample_a", True)   # url 没变 → 只重建
    p.write_text(_yaml("sample_a", "sample_a.txt",
                       **{"url: https://example.com/a.txt":
                          "url: https://example.com/b.txt"}),
                encoding="utf-8")
    result2 = reg.rescan_data_sources()
    assert _file_entry(result2, "sample_a")["status"] == "updated"
    assert stub.enqueued[-1] == ("sample_a", False)  # url 变了 → 全量


# ── 14. 未变:什么都不做 ────────────────────────────────────────────

def test_unchanged_noop(env, monkeypatch):
    data_root, default, stub = env
    (data_root / "sources.d" / "a.yaml").write_text(VALID_YAML,
                                                    encoding="utf-8")
    reg.rescan_data_sources()
    before = _data_source(default, "sample_a")
    recycle_calls = []
    import ipdb._batch_pool as bp
    monkeypatch.setattr(bp, "recycle_pools",
                        lambda: recycle_calls.append(1))
    result = reg.rescan_data_sources()
    assert result["applied"] is False
    entry = _file_entry(result, "sample_a")
    assert entry["status"] == "unchanged"
    assert _data_source(default, "sample_a") is before
    assert recycle_calls == []


# ── 15. 没了:removed,禁用残留清掉 ─────────────────────────────────

def test_removed_clears_disabled_persist(env):
    data_root, default, stub = env
    (data_root / "sources.d" / "a.yaml").write_text(VALID_YAML,
                                                    encoding="utf-8")
    reg.rescan_data_sources()
    default.set_source_enabled("sample_a", False)
    (data_root / "sources.d" / "a.yaml").unlink()
    result = reg.rescan_data_sources()
    assert result["applied"] is True
    assert _file_entry(result, "sample_a")["status"] == "removed"
    assert _data_source(default, "sample_a") is None
    assert "sample_a" not in default.private_source_names()
    state = json.loads((data_root / "source_state.json").read_text())
    assert "sample_a" not in state.get("disabled", {})


# ── 16. 在飞任务先取消 ──────────────────────────────────────────────

def test_cancel_before_removal(env):
    data_root, default, stub = env
    (data_root / "sources.d" / "a.yaml").write_text(VALID_YAML,
                                                    encoding="utf-8")
    reg.rescan_data_sources()
    stub._by_source["sample_a"] = "t1"
    order = []
    orig_cancel = stub.cancel

    def tracking_cancel(task_id):
        orig_cancel(task_id)
        order.append(("cancel",
                      _data_source(default, "sample_a") is not None))

    stub.cancel = tracking_cancel
    (data_root / "sources.d" / "a.yaml").unlink()
    reg.rescan_data_sources()
    assert stub.cancelled == ["t1"]
    assert order == [("cancel", True)]   # 取消时源还在注册表里


# ── 17. 跨文件约束不过:整体不生效 ──────────────────────────────────

def test_cross_file_constraint_aborts_batch(env):
    data_root, default, stub = env
    a = data_root / "sources.d" / "a.yaml"
    a.write_text(VALID_YAML, encoding="utf-8")
    b = data_root / "sources.d" / "b.yaml"
    b.write_text(_yaml("sample_b", "sample_b.txt",
                       **{"parser: ip_list": "parser: ip_list\nrepublishes: [sample_a]"}),
                encoding="utf-8")
    reg.rescan_data_sources()
    anchors_before = dict(_lo.LINEAGE_ANCHORS)
    a.unlink()
    result = reg.rescan_data_sources()
    assert result["applied"] is False
    assert "sample_a" in result["not_applied_reason"]
    assert "sample_b" in result["not_applied_reason"]
    assert "重启前" in result["not_applied_reason"]
    assert _data_source(default, "sample_a") is not None
    assert dict(_lo.LINEAGE_ANCHORS) == anchors_before


# ── 18. 同名顶替 ────────────────────────────────────────────────────

def test_same_name_supersede(env):
    data_root, default, stub = env
    a = data_root / "sources.d" / "a.yaml"
    a.write_text(VALID_YAML, encoding="utf-8")
    reg.rescan_data_sources()
    c = data_root / "sources.d" / "c.yaml"
    c.write_text(_yaml("sample_a", "sample_c.txt"), encoding="utf-8")
    a.write_text(VALID_YAML.replace("name: sample_a\n", ""),
                 encoding="utf-8")
    result = reg.rescan_data_sources()
    insts = [s for s in default.sources()
             if s.name == "sample_a"]
    assert len(insts) == 1
    assert insts[0].declaration_path == str(c)
    sup = next(f for f in result["files"] if f["file"].endswith("a.yaml"))
    assert sup["status"] == "superseded"
    assert "c.yaml" in sup["reason"]
    added = next(f for f in result["files"] if f["file"].endswith("c.yaml"))
    assert added["status"] == "added"
    assert result["applied"] is True


# ── 19. 派生表与启动路径等价 ────────────────────────────────────────

def test_tables_equivalent_to_startup_sequence(env):
    data_root, default, stub = env
    (data_root / "sources.d" / "a.yaml").write_text(VALID_YAML,
                                                    encoding="utf-8")
    reg.rescan_data_sources()
    snap = {
        "cat": dict(reg.SOURCE_CATEGORIES),
        "rel": dict(_merge.SOURCE_RELIABILITY),
        "der": set(_lo.DERIVED_SOURCES),
        "lin": dict(_lo.LINEAGE_ANCHORS),
        "pub": dict(_lo.SOURCE_PUBLISHERS),
        "auth": dict(_merge.AUTHORITATIVE_SOURCES),
    }
    # 独立重放 build_default_registry 的启动灌装序列(同一份源名单)。
    sources = list(default.sources())
    reg.SOURCE_CATEGORIES.clear()
    reg.SOURCE_CATEGORIES.update({s.name: s.category for s in sources})
    _merge.SOURCE_RELIABILITY.clear()
    _merge.SOURCE_RELIABILITY.update({s.name: s.reliability for s in sources})
    reg._apply_calibrated()
    reg._apply_derived_sources(sources)
    reg._apply_lineage_anchors(sources)
    reg._apply_publishers(sources)
    inv: dict[str, list[str]] = {}
    for s in sources:
        for f in (s.authoritative_for or ()):
            inv.setdefault(f, []).append(s.name)
    _merge.AUTHORITATIVE_SOURCES.clear()
    _merge.AUTHORITATIVE_SOURCES.update(inv)
    assert dict(reg.SOURCE_CATEGORIES) == snap["cat"]
    assert dict(_merge.SOURCE_RELIABILITY) == snap["rel"]
    assert set(_lo.DERIVED_SOURCES) == snap["der"]
    assert dict(_lo.LINEAGE_ANCHORS) == snap["lin"]
    assert dict(_lo.SOURCE_PUBLISHERS) == snap["pub"]
    assert dict(_merge.AUTHORITATIVE_SOURCES) == snap["auth"]


# ── 21. 改了定义的源正好有任务在跑:取消但不入队 ────────────────────

def test_updated_running_task_cancel_no_enqueue(env):
    data_root, default, stub = env
    p = data_root / "sources.d" / "a.yaml"
    p.write_text(VALID_YAML, encoding="utf-8")
    reg.rescan_data_sources()
    stub._by_source["sample_a"] = "t2"
    stub.states["t2"] = "downloading"
    p.write_text(_yaml("sample_a", "sample_a.txt",
                       **{"reliability: 0.55": "reliability: 0.60"}),
                encoding="utf-8")
    result = reg.rescan_data_sources()
    assert stub.cancelled == ["t2"]
    assert stub.enqueued == [("sample_a", False)]   # 只有首次 add 的一次
    entry = _file_entry(result, "sample_a")
    assert "已请求取消在跑的任务" in entry["reason"]
