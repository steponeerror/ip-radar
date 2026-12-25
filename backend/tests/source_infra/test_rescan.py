"""#1797 T4a-3:运行期重新扫描——注册表重算与切换(tests 11–19、21)。

要证红:每条用例先于实现写好、先跑红再实现。数据目录用 tmp_path,
manager / default 用 monkeypatch 桩,不真下载;共享派生表每条用例
快照恢复,不污染同进程其余测试。
"""
from __future__ import annotations

import asyncio
import json
import sys
import threading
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
    # publisher 跟着 name 换(#1834/Q22:数据目录单人 publisher 会按
    # 文件记 ERR 跳过,夹具不带这条与本测试无关的错;overrides 仍可
    # 显式改 publisher,先做名字替换再应用 overrides)。
    text = (VALID_YAML.replace("name: sample_a\n", f"name: {name}\n")
            .replace("publisher: sample_a", f"publisher: {name}")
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
        # #2014 后 _registry 源换出链走公开查询/注册口,桩必须答得上
        # (active_task_id 照 _tasks.py 语义:无在途任务回 None;钩子按
        # 函数对象去重存列表;cancel_active_batch 桩内无批,回 0)。
        self._terminal_hooks: list = []
        self._batch_hooks: list = []

    def active_task_id(self, name):
        return self._by_source.get(name)

    def register_terminal_hook(self, hook):
        if any(h is hook for h in self._terminal_hooks):
            return
        self._terminal_hooks.append(hook)

    def register_batch_done_hook(self, hook):
        if any(h is hook for h in self._batch_hooks):
            return
        self._batch_hooks.append(hook)

    def cancel_active_batch(self):
        return 0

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


# ── 13. 改:reliability → rebuild_only;url → 全量 ─────────────────

def test_update_reliability_then_url(env):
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
    default.set_source_enabled("sample_a", True)   # 造出状态文件
    anchors_before = dict(_lo.LINEAGE_ANCHORS)
    snap = {
        "cat": dict(reg.SOURCE_CATEGORIES),
        "rel": dict(_merge.SOURCE_RELIABILITY),
        "der": set(_lo.DERIVED_SOURCES),
        "lin": dict(_lo.LINEAGE_ANCHORS),
        "pub": dict(_lo.SOURCE_PUBLISHERS),
        "auth": dict(_merge.AUTHORITATIVE_SOURCES),
    }
    state_bytes = (data_root / "source_state.json").read_bytes()
    a.unlink()
    result = reg.rescan_data_sources()
    assert result["applied"] is False
    assert stub.cancelled == []   # P2-1:整批不生效时先不取消在飞任务
    assert dict(reg.SOURCE_CATEGORIES) == snap["cat"]
    assert dict(_merge.SOURCE_RELIABILITY) == snap["rel"]
    assert set(_lo.DERIVED_SOURCES) == snap["der"]
    assert dict(_lo.SOURCE_PUBLISHERS) == snap["pub"]
    assert dict(_merge.AUTHORITATIVE_SOURCES) == snap["auth"]
    assert (data_root / "source_state.json").read_bytes() == state_bytes
    assert "sample_a" in result["not_applied_reason"]
    assert "sample_b" in result["not_applied_reason"]
    assert "重启前" in result["not_applied_reason"]
    assert _data_source(default, "sample_a") is not None
    assert dict(_lo.LINEAGE_ANCHORS) == anchors_before


def test_cross_file_abort_keeps_py_module_loaded(env):
    """P2-2(review-1797-t4a-4):整批不生效时 .py 源的模块也留在
    sys.modules 与 _OUR_DATA_MODULES——模块回收只发生在派生表提交点
    之后(T4a-3 二审的挪位,本用例钉住新位置)。"""
    data_root, default, stub = env
    a = data_root / "sources.d" / "a.yaml"
    a.write_text(VALID_YAML, encoding="utf-8")
    py = data_root / "sources.d" / "rescan_go.py"
    py.write_text(PY_SOURCE_MODULE, encoding="utf-8")
    b = data_root / "sources.d" / "b.yaml"
    b.write_text(_yaml("sample_b", "sample_b.txt",
                       **{"parser: ip_list":
                          "parser: ip_list\nrepublishes: [sample_a]"}),
                 encoding="utf-8")
    reg.rescan_data_sources()
    modname = "ipdb._sources._data_rescan_go"
    assert modname in sys.modules and modname in decl._OUR_DATA_MODULES
    a.unlink()
    py.unlink()
    result = reg.rescan_data_sources()
    assert result["applied"] is False
    assert modname in sys.modules
    assert modname in decl._OUR_DATA_MODULES
    # P2-1(review-1797-t4a-4-r3):旧实例续用,所以回收块即使被搬回
    # 提交之前的旧位置(整批不生效也回收),这条用例也会红——旧位置
    # 会因文件不在而 pop 模块。
    assert _data_source(default, "py_rescan_sample") is not None


# ── 18. 同名顶替 ────────────────────────────────────────────────────

# ── #1846:republishes 引用未登记源名按文件记 ERR 跳过,其余源照常

def test_republishes_unknown_name_skipped_at_rescan(env):
    """#1846:数据目录声明 republishes 引用未登记源名在扫描期按文件
    记 ERR 跳过(同批其余源照常应用),不留到 _lineage_anchor_table
    炸整批。"""
    data_root, default, stub = env
    (data_root / "sources.d" / "a.yaml").write_text(VALID_YAML,
                                                    encoding="utf-8")
    (data_root / "sources.d" / "b.yaml").write_text(
        _yaml("sample_b", "sample_b.txt",
              **{"parser: ip_list":
                 "parser: ip_list\nrepublishes: [ghost_src]"}),
        encoding="utf-8")
    result = reg.rescan_data_sources()
    assert result["applied"] is True
    assert _data_source(default, "sample_a") is not None
    assert _data_source(default, "sample_b") is None
    entry = next(f for f in result["files"]
                 if f["file"] == "sources.d/b.yaml")
    assert entry["status"] == "error"
    assert "ghost_src" in entry["reason"]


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
    assert "校验错误" in sup["reason"]   # 顶替前 A 自己的校验错误也照列
    added = next(f for f in result["files"] if f["file"].endswith("c.yaml"))
    assert added["status"] == "added"
    assert result["applied"] is True


# ── 19. 派生表与启动路径等价 ────────────────────────────────────────

def test_tables_equivalent_to_startup_sequence(env):
    data_root, default, stub = env
    (data_root / "sources.d" / "a.yaml").write_text(VALID_YAML,
                                                    encoding="utf-8")
    # P2-8:夹具带一份校准文件(含源名与非源名条目),校准叠加的等价
    # 才真正被走到。
    (data_root / "_calibrated.json").write_text(
        json.dumps({"sample_a": {"default": 0.9},
                    "not_a_source": {"default": 0.5}}),
        encoding="utf-8")
    reg.rescan_data_sources()
    assert _merge.SOURCE_RELIABILITY["sample_a"] == 0.9
    assert _merge.SOURCE_RELIABILITY["not_a_source"] == 0.5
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


# ── 20. 接口(#1797 T4a-4;TestClient,管理鉴权照 test_admin_keys_routes)──

@pytest.fixture()
def api_env(tmp_path, monkeypatch, tables_snapshot, client_as_admin):
    """接口级夹具:数据目录钉 tmp,registry 换成「真实源名单的副本」
    (GET /api/sources 里要有仓内源可逐键比对),manager 换桩不真下载;
    recycle_pools 换桩记调用(不真建进程池)。"""
    data_root = tmp_path / "data"
    (data_root / "sources.d").mkdir(parents=True)
    monkeypatch.setenv("IP_RADAR_DATA_DIR", str(data_root))
    inst = reg.Registry(sources=list(reg.default.sources()),
                        state_path=data_root / "source_state.json")
    monkeypatch.setattr(reg, "default", inst)
    stub = StubManager()
    monkeypatch.setattr(reg, "manager", stub)
    import ipdb._batch_pool as bp
    recycle_calls: list = []

    def _fake_recycle():
        recycle_calls.append(1)
        return {"attempted": True, "rebuilt": True, "mode": "none",
                "reason": "stub", "n": 1, "m": 1, "layout_source": "stub"}

    monkeypatch.setattr(bp, "recycle_pools", _fake_recycle)
    # P2-6(review-1797-t4a-4-r3):换池桩会改 main._ACTIVE_LAYOUT,
    # teardown 恢复,不污染同会话后面读布局的用例。
    import main as _main_mod  # noqa: PLC0415(惰性,同 conftest 口径)
    layout_snap = dict(_main_mod._ACTIVE_LAYOUT)
    yield data_root, inst, stub, recycle_calls
    _main_mod._ACTIVE_LAYOUT.clear()
    _main_mod._ACTIVE_LAYOUT.update(layout_snap)


def test_api_rescan_roundtrip(api_env, client_as_admin):
    """20a:POST /api/sources/rescan 形状 + GET /api/sources 两键只在
    数据目录源出现(仓内源逐键比对缺席);applied 再扫不动 + 池不换。"""
    data_root, default, stub, recycle_calls = api_env
    (data_root / "sources.d" / "a.yaml").write_text(VALID_YAML,
                                                    encoding="utf-8")
    r = client_as_admin.post("/api/sources/rescan")
    assert r.status_code == 200
    body = r.json()
    assert set(body) == {"applied", "changed", "not_applied_reason",
                         "files", "pool"}
    assert body["applied"] is True and body["changed"] == ["sample_a"]
    entry = next(f for f in body["files"] if f["name"] == "sample_a")
    assert set(entry) == {"file", "kind", "name", "status", "line",
                          "reason"}
    assert entry["file"] == "sources.d/a.yaml" and entry["kind"] == "yaml"
    assert entry["status"] == "added"
    # 契约四键(n/m/layout_source 是 _batch_pool 内部读数,不进接口契约)
    assert set(body["pool"]) == {"attempted", "rebuilt", "mode", "reason"}
    assert body["pool"] == {"attempted": True, "rebuilt": True,
                            "mode": "none", "reason": "stub"}
    assert recycle_calls == [1]

    lst = client_as_admin.get("/api/sources").json()
    mine = next(s for s in lst if s["name"] == "sample_a")
    assert mine["declared_in"] == "data"
    assert mine["declaration_path"] == str(data_root / "sources.d" / "a.yaml")
    repo = next(s for s in lst if s["name"] != "sample_a")
    assert "declared_in" not in repo
    assert "declaration_path" not in repo

    r2 = client_as_admin.post("/api/sources/rescan")
    assert r2.status_code == 200
    body2 = r2.json()
    assert body2["applied"] is False and body2["changed"] == []
    assert body2["pool"]["attempted"] is False
    assert recycle_calls == [1]   # 没再换


def test_api_delete_data_source(api_env, client_as_admin):
    """20b:DELETE 仓内源 409;不存在的名字 404;数据目录源 200 且文件
    搬进 sources.d.removed/(名字带时间戳前缀)。"""
    data_root, default, stub, recycle_calls = api_env
    assert client_as_admin.delete(
        "/api/sources/no_such_source").status_code == 404
    assert client_as_admin.delete(
        "/api/sources/no_such_source").json()["error"]["code"] == \
        "source_not_found"
    # 仓内源(任一非数据目录源)→ 409 source_not_removable
    repo_name = next(s.name for s in reg.default.sources()
                     if getattr(s, "declared_in", None) != "data")
    r = client_as_admin.delete(f"/api/sources/{repo_name}")
    assert r.status_code == 409
    assert r.json()["error"]["code"] == "source_not_removable"

    p = data_root / "sources.d" / "a.yaml"
    p.write_text(VALID_YAML, encoding="utf-8")
    client_as_admin.post("/api/sources/rescan")
    r2 = client_as_admin.delete("/api/sources/sample_a")
    assert r2.status_code == 200
    body = r2.json()
    assert body["applied"] is True and "sample_a" in body["changed"]
    assert not p.exists()
    removed = list((data_root / "sources.d.removed").iterdir())
    assert len(removed) == 1
    assert removed[0].name.endswith("-a.yaml")
    removed[0].unlink()


def test_api_delete_cross_file_constraint_restores(api_env,
                                                   client_as_admin):
    """20c:跨文件约束不过 → DELETE 回 409,文件回到原处。"""
    data_root, default, stub, recycle_calls = api_env
    a = data_root / "sources.d" / "a.yaml"
    a.write_text(VALID_YAML, encoding="utf-8")
    b = data_root / "sources.d" / "b.yaml"
    b.write_text(_yaml("sample_b", "sample_b.txt",
                       **{"parser: ip_list":
                          "parser: ip_list\nrepublishes: [sample_a]"}),
                 encoding="utf-8")
    client_as_admin.post("/api/sources/rescan")
    r = client_as_admin.delete("/api/sources/sample_a")
    assert r.status_code == 409
    assert r.json()["error"]["code"] == "source_not_removable"
    assert a.exists()   # 文件放回了
    detail = r.json()["error"]["detail"]
    assert detail and "sample_b" in detail   # P2-3:原因非空且点名冲突源


def test_api_recycle_error_returns_200_not_rebuilt(api_env, client_as_admin,
                                                   monkeypatch):
    """P2-3(review-1797-t4a-4):recycle_pools 抛错仍回 200,旧池不动,
    pool.rebuilt 为假、reason 带原因、mode 取当前池形态。"""
    import ipdb._batch_pool as bp
    data_root, default, stub, recycle_calls = api_env

    def _boom():
        raise RuntimeError("pool boom")

    monkeypatch.setattr(bp, "recycle_pools", _boom)
    (data_root / "sources.d" / "a.yaml").write_text(VALID_YAML,
                                                    encoding="utf-8")
    r = client_as_admin.post("/api/sources/rescan")
    assert r.status_code == 200
    pool = r.json()["pool"]
    assert pool == {"attempted": True, "rebuilt": False, "mode": "none",
                    "reason": "pool boom"}


def test_api_delete_missing_file_rescans_removed(api_env, client_as_admin):
    """P2-1(review-1797-t4a-4):源文件已被手工删掉时 DELETE 不再 500,
    跳过搬文件直接重扫,注册表项标 removed。"""
    data_root, default, stub, recycle_calls = api_env
    p = data_root / "sources.d" / "a.yaml"
    p.write_text(VALID_YAML, encoding="utf-8")
    client_as_admin.post("/api/sources/rescan")
    p.unlink()
    r = client_as_admin.delete("/api/sources/sample_a")
    assert r.status_code == 200
    body = r.json()
    assert body["applied"] is True
    entry = next(f for f in body["files"] if f["name"] == "sample_a")
    assert entry["status"] == "removed"
    lst = client_as_admin.get("/api/sources").json()
    assert not any(s["name"] == "sample_a" for s in lst)


def test_api_delete_lock_not_on_event_loop_thread(api_env):
    """P0-1(review-1797-t4a-4)回归:DELETE 的锁段必须在 to_thread 线程里
    拿锁,不许在事件循环线程上 acquire——两个 DELETE 重叠时循环线程堵在
    acquire,先到者的续体排不回循环,整服务死锁。锁替身走路由的
    _rescan_lock 参数缝(#557:不 patch 私名),记录拿锁线程,断言它不是
    调用线程(即循环线程)。"""
    import main
    data_root, default, stub, recycle_calls = api_env
    (data_root / "sources.d" / "a.yaml").write_text(VALID_YAML,
                                                    encoding="utf-8")
    reg.rescan_data_sources()
    holders: list[int] = []

    class _RecordingLock:
        def __enter__(self):
            holders.append(threading.get_ident())
            return self

        def __exit__(self, *exc):
            return False

    loop_tid = threading.get_ident()
    asyncio.run(main.remove_data_source_route("sample_a",
                                              _rescan_lock=_RecordingLock()))
    assert holders, "lock was never acquired"
    assert holders[0] != loop_tid


def test_api_demo_hidden_404(monkeypatch, tmp_path, no_background_startup):
    """20d:IP_RADAR_PUBLIC_DEMO=1 时新路由对白名单外地址回 404
    (隐藏机制按 _ADMIN_DEPS 自动推导,照 test_public_demo 写法;
    _startup 打桩走 no_background_startup 夹具,#557 计数闸不涨)。"""
    import os
    from fastapi.testclient import TestClient
    monkeypatch.setenv("IP_RADAR_DATA_DIR", str(tmp_path / "data"))
    monkeypatch.setenv("IP_RADAR_AUTH_DB", str(tmp_path / "auth.db"))
    monkeypatch.setenv("IP_RADAR_PUBLIC_DEMO", "1")
    import main
    with TestClient(main.app) as c:
        for method, path in (("post", "/api/sources/rescan"),
                             ("delete", "/api/sources/sample_a")):
            r = c.request(method.upper(), path)
            assert r.status_code == 404, f"{method} {path} -> {r.status_code}"
            assert r.json()["error"]["code"] == "not_found"
    os.environ.pop("IP_RADAR_PUBLIC_DEMO", None)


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


# ── 评审回修(review-1797-t4a-3)────────────────────────────────────

def test_mixed_batch_bad_file_keeps_old_object(env):
    """P1-1 + P2-5:A 改坏 + B 新加的混合批次里,A 续用上一版好的对象
    照常进注册表与派生表(裁决 Q5);同一坏文件只一行 error。"""
    data_root, default, stub = env
    (data_root / "sources.d" / "a.yaml").write_text(VALID_YAML,
                                                    encoding="utf-8")
    assert reg.rescan_data_sources()["applied"] is True
    before = _data_source(default, "sample_a")
    (data_root / "sources.d" / "b.yaml").write_text(
        _yaml("sample_b", "sample_b.txt"), encoding="utf-8")
    (data_root / "sources.d" / "a.yaml").write_text(
        VALID_YAML.replace("name: sample_a\n", ""), encoding="utf-8")
    result = reg.rescan_data_sources()
    assert result["applied"] is True
    assert "sample_b" in result["changed"]
    assert _data_source(default, "sample_a") is before
    assert reg.SOURCE_CATEGORIES.get("sample_a") == "threat"
    rows = [f for f in result["files"]
            if f["file"] == "sources.d/a.yaml"]
    assert len(rows) == 1
    assert rows[0]["status"] == "error"
    assert rows[0]["name"] == "sample_a"
    assert "沿用上一版" in rows[0]["reason"]


def test_same_file_rename_gives_removed(env):
    """P1-2:同文件内改名,旧源要有 removed 行(进 dropped,取消在飞)。"""
    data_root, default, stub = env
    p = data_root / "sources.d" / "a.yaml"
    p.write_text(VALID_YAML, encoding="utf-8")
    reg.rescan_data_sources()
    stub._by_source["sample_a"] = "t9"
    stub.states["t9"] = "queued"
    p.write_text(_yaml("sample_x", "sample_a.txt",
                       **{"publisher: sample_a": "publisher: sample_x"}),
                encoding="utf-8")
    result = reg.rescan_data_sources()
    assert result["applied"] is True
    entry = _file_entry(result, "sample_a")
    assert entry["status"] == "removed"
    assert entry["reason"] == "文件里已无此源的定义"
    assert "sample_a" in result["changed"]
    assert _data_source(default, "sample_a") is None
    assert stub.cancelled == ["t9"]
    added = _file_entry(result, "sample_x")
    assert added["status"] == "added"
    assert _data_source(default, "sample_x") is not None


PY_SOURCE_MODULE_TWO = PY_SOURCE_MODULE + '''

class PyRescanSample2(IpListSource):
    name = "py_rescan_sample2"
    url = "https://example.com/py-rescan2.txt"
    filename = "py_rescan_sample2.txt"
    stale_days = 3
    category = "threat"
    reliability = 0.55
    fields = ("is_malicious",)
'''


def test_multiclass_py_delete_gives_removed(env):
    """P1-2:多类 .py 删掉一个类,被删的源要有 removed 行。"""
    data_root, default, stub = env
    p = data_root / "sources.d" / "rescan_two.py"
    p.write_text(PY_SOURCE_MODULE_TWO, encoding="utf-8")
    assert reg.rescan_data_sources()["applied"] is True
    assert _data_source(default, "py_rescan_sample2") is not None
    p.write_text(PY_SOURCE_MODULE, encoding="utf-8")
    result = reg.rescan_data_sources()
    assert result["applied"] is True
    entry = _file_entry(result, "py_rescan_sample2")
    assert entry["status"] == "removed"
    assert _data_source(default, "py_rescan_sample2") is None


def test_repo_declared_source_not_treated_as_added(env, monkeypatch, tmp_path):
    """P1-3:仓内声明的源(declared_in == "repo")不进数据目录重算。"""
    data_root, default, stub = env
    repo_dir = tmp_path / "repo-sources.d"
    repo_dir.mkdir()
    (repo_dir / "r.yaml").write_text(VALID_YAML, encoding="utf-8")
    monkeypatch.setattr(decl, "repo_decl_dir", lambda: repo_dir)
    result = reg.rescan_data_sources()
    assert result["applied"] is False
    assert result["changed"] == []
    assert _data_source(default, "sample_a") is None
    assert stub.enqueued == []


def test_dispatched_queued_task_cancel_no_enqueue(env):
    """P1-4:已派发未翻态的任务取消后仍 queued(取消只打了标记),
    算在飞:不入队(入队会被同源去重吞掉),该行写原因。"""
    data_root, default, stub = env
    p = data_root / "sources.d" / "a.yaml"
    p.write_text(VALID_YAML, encoding="utf-8")
    reg.rescan_data_sources()
    stub._by_source["sample_a"] = "t3"
    stub.states["t3"] = "queued"
    p.write_text(_yaml("sample_a", "sample_a.txt",
                       **{"reliability: 0.55": "reliability: 0.60"}),
                encoding="utf-8")
    result = reg.rescan_data_sources()
    assert stub.cancelled == ["t3"]
    assert stub.enqueued == [("sample_a", False)]   # 只有首次 add 的一次
    entry = _file_entry(result, "sample_a")
    assert "已请求取消在跑的任务" in entry["reason"]


def test_failed_py_module_not_in_our_set(env):
    """P2-2:执行失败的 .py 模块名不留在 _OUR_DATA_MODULES。"""
    data_root, default, stub = env
    p = data_root / "sources.d" / "rescan_bad.py"
    p.write_text("raise ValueError('boom')\n", encoding="utf-8")
    result = reg.rescan_data_sources()
    modname = "ipdb._sources._data_rescan_bad"
    assert modname not in decl._OUR_DATA_MODULES
    assert modname not in sys.modules
    rows = [f for f in result["files"]
            if f["file"].endswith("rescan_bad.py")]
    assert rows and rows[0]["status"] == "error"


def test_calibrated_read_failure_aborts_before_tables(env):
    """P2-3:校准文件读取炸时,派生表一个都不写(先算后写)。读取失败
    用公开路径制造:data_dir 下放同名目录 _calibrated.json,
    read_text() 抛 IsADirectoryError(OSError 子类),不 patch 私名
    (#557 私名 patch 基线门)。"""
    data_root, default, stub = env
    p = data_root / "sources.d" / "a.yaml"
    p.write_text(VALID_YAML, encoding="utf-8")
    reg.rescan_data_sources()
    snap = dict(reg.SOURCE_CATEGORIES)

    (data_root / "_calibrated.json").mkdir()
    p.write_text(_yaml("sample_a", "sample_a.txt",
                       **{"reliability: 0.55": "reliability: 0.60"}),
                 encoding="utf-8")
    with pytest.raises(OSError):
        reg.rescan_data_sources()
    assert dict(reg.SOURCE_CATEGORIES) == snap


def test_private_names_set_before_sources_swap(env, monkeypatch):
    """P2-4:私源名单先换、源表后换(窗口内 resolve_allowed 不含新私源)。"""
    data_root, default, stub = env
    (data_root / "sources.d" / "a.yaml").write_text(VALID_YAML,
                                                    encoding="utf-8")
    reg.rescan_data_sources()
    (data_root / "sources.d" / "b.yaml").write_text(
        _yaml("sample_b", "sample_b.txt"), encoding="utf-8")
    seen = []
    orig = default.set_private_names

    def spy(names):
        seen.append(any(s.name == "sample_b" for s in default.sources()))
        orig(names)

    monkeypatch.setattr(default, "set_private_names", spy)
    reg.rescan_data_sources()
    assert seen == [False]


def test_save_state_failure_restores_tables(env, monkeypatch):
    """P2-4:落盘禁用态失败时,用旧名单回灌派生表再抛(表与注册表
    保持一致)。"""
    data_root, default, stub = env
    p = data_root / "sources.d" / "a.yaml"
    p.write_text(VALID_YAML, encoding="utf-8")
    reg.rescan_data_sources()
    default.set_source_enabled("sample_a", False)
    p.unlink()

    def boom(*a, **k):
        raise OSError("disk full")

    monkeypatch.setattr(reg, "save_state", boom)
    with pytest.raises(OSError):
        reg.rescan_data_sources()
    assert _data_source(default, "sample_a") is not None
    assert "sample_a" in reg.SOURCE_CATEGORIES


def test_move_aside_same_second_same_content_seq(tmp_path):
    """P2-8:同秒同内容搬两次,序号兜底不覆盖(时钟走 now 参数缝,
    不 patch 模块私名,#557 私名 patch 基线门)。"""
    frozen = lambda: decl._dt(2026, 1, 1, tzinfo=decl._tz.utc)
    f1 = tmp_path / "x.yaml"
    f1.write_text("same", encoding="utf-8")
    t1 = decl.move_data_source_aside(f1, tmp_path, now=frozen)
    f2 = tmp_path / "x.yaml"
    f2.write_text("same", encoding="utf-8")
    t2 = decl.move_data_source_aside(f2, tmp_path, now=frozen)
    assert t1 != t2
    assert t1.exists() and t2.exists()


def test_updated_preserves_disabled(env):
    """P2-8:updated 保留启用/禁用状态(含状态文件落盘)。"""
    data_root, default, stub = env
    p = data_root / "sources.d" / "a.yaml"
    p.write_text(VALID_YAML, encoding="utf-8")
    reg.rescan_data_sources()
    default.set_source_enabled("sample_a", False)
    p.write_text(_yaml("sample_a", "sample_a.txt",
                       **{"reliability: 0.55": "reliability: 0.60"}),
                encoding="utf-8")
    result = reg.rescan_data_sources()
    assert _file_entry(result, "sample_a")["status"] == "updated"
    assert default.is_enabled("sample_a") is False
    state = json.loads((data_root / "source_state.json").read_text())
    assert "sample_a" in state.get("disabled", {})


# ── 二审残留收口(review-1797-t4a-3-r2 第 5 节 / P2-6 残留)──────────

def test_removed_then_readded_cancels_in_flight(env):
    """P2-6 残留(review-1797-t4a-3-r2):跨两次扫描「删了又加」,
    added 分支的名字也要进取消/在飞判定——否则旧任务不被取消,
    入队会被同源去重吞掉且无原因。"""
    data_root, default, stub = env
    p = data_root / "sources.d" / "a.yaml"
    p.write_text(VALID_YAML, encoding="utf-8")
    assert reg.rescan_data_sources()["applied"] is True
    stub._by_source["sample_a"] = "t9"
    stub.states["t9"] = "running"
    p.unlink()
    assert reg.rescan_data_sources()["applied"] is True
    p.write_text(VALID_YAML, encoding="utf-8")
    stub.cancelled.clear()
    result = reg.rescan_data_sources()
    assert result["applied"] is True
    assert "t9" in stub.cancelled


def test_derived_sources_refill_never_clears(env):
    """P2-9 残留:DERIVED_SOURCES 换名单不整表 clear(并发读者任何
    时刻都不该看到空集),走删多余键再 update 的灌装写法。"""
    data_root, default, stub = env
    p = data_root / "sources.d" / "a.yaml"
    p.write_text(_yaml("sample_a", "sample_a.txt",
                       **{"parser: ip_list":
                          "parser: ip_list\nderived: true"}),
                 encoding="utf-8")
    assert reg.rescan_data_sources()["applied"] is True
    assert _data_source(default, "sample_a") is not None
    assert {s.name for s in default.sources()
            if getattr(s, "derived", False)} == {"sample_a"}
    assert set(_lo.DERIVED_SOURCES) == {"sample_a"}

    class _NoClearSet(set):
        def clear(self):
            raise AssertionError("DERIVED_SOURCES.clear() during refill")

    spy = _NoClearSet(_lo.DERIVED_SOURCES)
    orig = _lo.DERIVED_SOURCES
    _lo.DERIVED_SOURCES = spy
    try:
        p.unlink()
        result = reg.rescan_data_sources()
        assert result["applied"] is True
        assert spy == set()
    finally:
        _lo.DERIVED_SOURCES = orig


def test_apply_disabled_rollback_on_save_failure(env, monkeypatch):
    """P2-4 残留二:apply_data_sources 落盘禁用态抛错时,内存里的
    _disabled 回滚(源在内存里仍是禁用,不能盘上禁用、内存启用)。"""
    data_root, default, stub = env
    p = data_root / "sources.d" / "a.yaml"
    p.write_text(VALID_YAML, encoding="utf-8")
    reg.rescan_data_sources()
    default.set_source_enabled("sample_a", False)
    p.unlink()

    def boom(*a, **k):
        raise OSError("disk full")

    monkeypatch.setattr(reg, "save_state", boom)
    with pytest.raises(OSError):
        reg.rescan_data_sources()
    assert default.is_enabled("sample_a") is False


def test_multiclass_py_all_bad_error_row_keeps_first_name(env):
    """第 5 节:多类 .py 整文件变坏,两个续用旧源共用同一行 error,
    name 只填一次(第一个续用名),不互相覆盖;「沿用上一版」后缀
    不重复追加。"""
    data_root, default, stub = env
    p = data_root / "sources.d" / "rescan_two.py"
    p.write_text(PY_SOURCE_MODULE_TWO, encoding="utf-8")
    assert reg.rescan_data_sources()["applied"] is True
    p.write_text("this is not python(", encoding="utf-8")
    result = reg.rescan_data_sources()
    # 名单没变(旧定义续用)→ applied False,注册表不动,旧实例还在
    assert result["applied"] is False
    err_rows = [f for f in result["files"] if f["status"] == "error"]
    assert len(err_rows) == 1
    # name 填第一个续用名(按注册表内数据源顺序),不互相覆盖
    expected = next(s.name for s in default.sources()
                    if getattr(s, "declared_in", None) == "data")
    assert err_rows[0]["name"] == expected
    assert err_rows[0]["reason"].count("沿用上一版") == 1
    assert _data_source(default, "py_rescan_sample") is not None
    assert _data_source(default, "py_rescan_sample2") is not None
