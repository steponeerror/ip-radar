"""已移除源清盘的进程内入口与接口(#1799 单元 1)。

清盘核心(目标集合、删后复查)复用 _purge_removed_source 现有的
purge_removed_source,本文件只钉新加的一层:残留逆推(residue_names /
residue_items)、四道闸(purge_residue)、保护集合(guard_filenames)、
两条管理路由与三态开关。设计见 docs/reports/2026-12-22-config-sources/
design-T5.md A/B/C/E 节。
"""
import threading

import pytest
import routers.sources as sources_router
from fastapi.testclient import TestClient

import ipdb._purge_removed_source as purge_mod
from ipdb._purge_removed_source import (
    LiveSetEmpty,
    LiveSource,
    NotResidue,
    PurgeLeftoverError,
    guard_filenames,
    purge_residue,
    registered_filenames,
    residue_items,
    residue_names,
)


def _family(root, name):
    """搭一个完整库族夹具(IP/v6/键库三族 + sidecar + 纪元目录)。"""
    (root / f"{name}.lmdb.ptr").write_text("123")
    d = root / f"{name}.lmdb.3"
    d.mkdir()
    (d / "data.mdb").write_bytes(b"x" * 10)
    (root / f"{name}.v6.lmdb.count").write_text("4")
    sd = root / f"{name}.strkeys.lmdb.5"
    sd.mkdir()
    (sd / "data.mdb").write_bytes(b"y" * 8)


def _snapshot(root):
    """整目录快照(相对路径 → 字节数),用于逐字节不变的断言。"""
    out = {}
    for p in sorted(root.rglob("*")):
        out[str(p.relative_to(root))] = (
            p.lstat().st_size if p.is_file() or p.is_symlink() else "<dir>")
    return out


@pytest.fixture()
def data_root(tmp_path, monkeypatch):
    root = tmp_path / "data"
    # 每测数据目录夹具(card4 U1)已建好这个目录:exist_ok 共存,不指回会话目录
    root.mkdir(exist_ok=True)
    monkeypatch.setenv("IP_RADAR_DATA_DIR", str(root))
    return root


# ── 1. residue_names 逆推 ──

def test_residue_names_reverse_lookup(data_root):
    _family(data_root, "res_a.txt")
    (data_root / "res_a.txt.lmdb.lmdb.3").mkdir()          # 名字里带 .lmdb 的源
    (data_root / "alerts.db").write_text("x")
    (data_root / "auth.db").write_text("x")
    hr = data_root / "hash-retention" / "raw" / "res_a.txt"
    hr.mkdir(parents=True)
    (hr / "h").write_text("x")
    (data_root / "ops").mkdir()
    (data_root / "plain.txt").write_text("x")              # 裸文件
    assert residue_names(data_root) == {"res_a.txt", "res_a.txt.lmdb"}


# ── 2. residue_items ──

def test_residue_items_filters_live_and_counts_files(data_root):
    _family(data_root, "res_a.txt")
    _family(data_root, "res_b.txt")
    items = residue_items(data_root, {"res_a.txt"})
    assert [it["name"] for it in items] == ["res_b.txt"]
    it = items[0]
    assert it["entries"], "entries must be non-empty"
    for e in it["entries"]:
        assert not e["path"].startswith("/")
        assert e["kind"] in ("file", "dir", "link")
        assert isinstance(e["bytes"], int)
    # 目录的 bytes 口径是目录内文件之和(_entry_kind_and_bytes),合计 = 全部条目 bytes 之和,不含目录项本身
    assert it["total_bytes"] == sum(e["bytes"] for e in it["entries"])
    # 目标为空(纯裸文件)不列
    (data_root / "lonely.db").write_text("x")
    assert all(i["name"] != "lonely.db"
               for i in residue_items(data_root, set()))


# ── 3. purge_residue 缺省只列不删 ──

def test_purge_residue_defaults_to_dry_run(data_root):
    _family(data_root, "res_a.txt")
    before = _snapshot(data_root)
    out = purge_residue("res_a.txt", data_root)
    assert out["applied"] is False
    assert out["entries"]
    assert out["name"] == "res_a.txt"
    assert out["total_bytes"] > 0
    assert _snapshot(data_root) == before


# ── 4. apply=True 删净、证据还在、幂等 ──

def test_purge_residue_apply_deletes_family_keeps_evidence(data_root):
    _family(data_root, "res_a.txt")
    _family(data_root, "neighbor.txt")
    (data_root / "alerts.db").write_bytes(b"alerts")
    hr = data_root / "hash-retention" / "raw" / "res_a.txt"
    hr.mkdir(parents=True)
    (hr / "h").write_bytes(b"retention")
    alerts_before = (data_root / "alerts.db").read_bytes()
    hr_before = (hr / "h").read_bytes()
    out = purge_residue("res_a.txt", data_root, apply=True)
    assert out["applied"] is True
    assert not any(p.name.startswith("res_a.txt.")
                   for p in data_root.iterdir())
    assert (data_root / "alerts.db").read_bytes() == alerts_before
    assert (hr / "h").read_bytes() == hr_before
    # 邻居库族逐字节不变
    assert (data_root / "neighbor.txt.lmdb.ptr").read_text() == "123"
    # 幂等:第二次返回空清单
    again = purge_residue("res_a.txt", data_root, apply=True)
    assert again["entries"] == []


# ── 4b. apply 回应的条目清单与删前只列一致(review-1799-u1 P1:#2)──

def test_purge_residue_apply_entries_match_dry_run(data_root):
    _family(data_root, "res_a.txt")
    dry = purge_residue("res_a.txt", data_root)
    assert dry["applied"] is False and dry["entries"]
    out = purge_residue("res_a.txt", data_root, apply=True)
    assert out["applied"] is True
    # 删前现列的清单原样进回应;删后重列只会得到 0 字节(冒烟抓过的 bug)
    assert out["entries"] == dry["entries"]
    assert out["total_bytes"] == dry["total_bytes"]
    assert out["total_bytes"] > 0


# ── 5-7. 四道闸 ──

def test_purge_residue_rejects_live_source(data_root, monkeypatch):
    _family(data_root, "res_a.txt")
    before = _snapshot(data_root)
    monkeypatch.setattr(purge_mod, "guard_filenames",
                        lambda: frozenset({"res_a.txt"}))
    with pytest.raises(LiveSource):
        purge_residue("res_a.txt", data_root)
    assert _snapshot(data_root) == before


def test_purge_residue_rejects_empty_guard(data_root, monkeypatch):
    _family(data_root, "res_a.txt")
    before = _snapshot(data_root)
    monkeypatch.setattr(purge_mod, "guard_filenames", lambda: frozenset())
    with pytest.raises(LiveSetEmpty):
        purge_residue("res_a.txt", data_root)
    assert _snapshot(data_root) == before


def test_purge_residue_rejects_bare_file(data_root):
    (data_root / "alerts.db").write_bytes(b"x")
    before = _snapshot(data_root)
    monkey_guard = {"live.txt"}
    import ipdb._purge_removed_source as pm
    orig = pm.guard_filenames
    pm.guard_filenames = lambda: frozenset(monkey_guard)  # noqa: B001 测试内手工换
    try:
        with pytest.raises(NotResidue):
            purge_residue("alerts.db", data_root)
    finally:
        pm.guard_filenames = orig
    assert _snapshot(data_root) == before


# ── 8. 坏名字 ──

@pytest.mark.parametrize("bad", ["../x", "a.lmdb", "x.ptr", ".hidden"])
def test_purge_residue_rejects_bad_names(data_root, bad):
    # 拒因就是 validate_source_name 的原话(判据 5),不是别的语义异常
    with pytest.raises(ValueError) as v:
        from ipdb._purge_removed_source import validate_source_name
        validate_source_name(bad)
    with pytest.raises(ValueError) as ei:
        purge_residue(bad, data_root)
    assert str(ei.value) == str(v.value)


# ── 9. 删后复查 ──

def test_purge_residue_leftover_raises(data_root, monkeypatch):
    _family(data_root, "res_a.txt")
    monkeypatch.setattr(purge_mod, "guard_filenames",
                        lambda: frozenset({"live.txt"}))
    monkeypatch.setattr(purge_mod, "rmtree", lambda *a, **k: None)
    with pytest.raises(PurgeLeftoverError):
        purge_residue("res_a.txt", data_root, apply=True)
    assert (data_root / "res_a.txt.lmdb.3").is_dir()


# ── 9b. 数据目录不存在不是「无残留」(review-1799-u1 P2)──

def test_purge_residue_missing_root_raises(tmp_path):
    with pytest.raises(ValueError):
        purge_residue("res_a.txt", tmp_path / "no-such-dir")


# ── 9c. 活源名优先:能整段归到活源的条目不算残留(review P2)──

def test_residue_live_family_attribution(data_root, monkeypatch):
    _family(data_root, "foo.v6")          # 活源 foo.v6,旁无 foo 源
    before = _snapshot(data_root)
    monkeypatch.setattr(purge_mod, "guard_filenames",
                        lambda: frozenset({"foo.v6"}))
    # 逆推把 foo.v6.lmdb.ptr 还原成 foo,但它整段归得到活源 foo.v6:
    # 清单不列 foo,清盘拒 LiveSource,族件一字节不动
    assert [it["name"] for it in residue_items(data_root, {"foo.v6"})] == []
    with pytest.raises(LiveSource):
        purge_residue("foo", data_root, apply=True)
    assert _snapshot(data_root) == before


# ── 9d. 数据目录声明有错 → 宁拒勿删(review-1799-u1 P1)──

def test_purge_residue_refuses_on_declaration_errors(data_root, monkeypatch):
    _family(data_root, "res_a.txt")
    before = _snapshot(data_root)
    monkeypatch.setattr(purge_mod, "guard_filenames",
                        lambda: frozenset({"live.txt"}))
    monkeypatch.setattr(_decl_errors_mod(), "declaration_errors",
                        lambda: [{"file": str(data_root / "sources.d" / "bad.yaml"),
                                  "line": 3, "reason": "bad yaml"}])
    with pytest.raises(LiveSetEmpty):
        purge_residue("res_a.txt", data_root)
    assert _snapshot(data_root) == before
    # 别的数据目录的错误不殃及本目录
    monkeypatch.setattr(_decl_errors_mod(), "declaration_errors",
                        lambda: [{"file": "/elsewhere/sources.d/bad.yaml",
                                  "line": 1, "reason": "x"}])
    out = purge_residue("res_a.txt", data_root)
    assert out["entries"]


def _decl_errors_mod():
    import ipdb._declarations
    return ipdb._declarations


# ── 9e. 保护集合并上数据目录 sources.d/*.py 的静态解析(review P1)──

def test_guard_includes_data_dir_py_sources_when_switch_off(
        data_root, monkeypatch):
    decl = data_root / "sources.d"
    decl.mkdir()
    (decl / "swap.py").write_text(
        "class Swap:\n"
        "    name = 'swap'\n"
        "    fields = ('kind',)\n"
        "    filename = 'res_swp.txt'\n",
        encoding="utf-8")   # 带 fields:与加载器的源类形状一致(name+fields)
    monkeypatch.setenv("IP_RADAR_DATA_PY_SOURCES", "0")  # .py 源不加载
    _family(data_root, "res_swp.txt")
    guard = purge_mod.guard_filenames()
    assert "res_swp.txt" in guard
    # 开关关掉的 .py 源库族不进残留清单
    assert [it["name"] for it in residue_items(data_root, guard)] == []


def test_guard_refuses_unparseable_data_py(data_root, monkeypatch):
    decl = data_root / "sources.d"
    decl.mkdir()
    (decl / "broken.py").write_text("class :(\n", encoding="utf-8")
    with pytest.raises(LiveSetEmpty):
        purge_mod.guard_filenames()


def test_guard_includes_underscore_prefixed_data_py(data_root):
    """review-1799-u1-r2 P1:_under.py 不许静默不在——数据目录加载器
    只查标识符,下划线开头的 .py 照常成源,静态解析必须同等口径
    (仓内 _sources/ 跳 _ 前缀的规矩只属于仓内)。"""
    decl = data_root / "sources.d"
    decl.mkdir()
    (decl / "_under.py").write_text(
        "class Under:\n"
        "    name = 'under'\n"
        "    fields = ('kind',)\n"
        "    filename = 'under.txt'\n",
        encoding="utf-8")
    assert "under.txt" in purge_mod.guard_filenames()


def test_guard_refuses_non_literal_filename_data_py(data_root):
    """review-1799-u1-r2 P1:filename 不是字面量(拼接/环境变量)时
    拿不准就拒,不许静默不在。"""
    decl = data_root / "sources.d"
    decl.mkdir()
    (decl / "dyn.py").write_text(
        "import os\n"
        "class Dyn:\n"
        "    name = 'dyn'\n"
        "    fields = ('kind',)\n"
        "    filename = 'dyn_' + os.environ['SUFFIX']\n",
        encoding="utf-8")
    with pytest.raises(LiveSetEmpty):
        purge_mod.guard_filenames()


def test_guard_refuses_non_regular_data_py(data_root):
    """review-1799-u1-r2 P2:FIFO/指向非常规文件的符号链会把
    read_text 卡死或读爆,进解析前先拒。"""
    decl = data_root / "sources.d"
    decl.mkdir()
    target = data_root / "not-a-source.txt"
    target.write_text("x", encoding="utf-8")
    (decl / "link.py").symlink_to(target)
    with pytest.raises(LiveSetEmpty):
        purge_mod.guard_filenames()


# ── 10. guard_filenames 是并集 ──

def test_guard_filenames_is_union(monkeypatch):
    monkeypatch.setattr(purge_mod, "registered_filenames",
                        lambda: frozenset({"a.txt"}))
    monkeypatch.setattr(purge_mod, "live_source_filenames",
                        lambda d: {"b.txt"})
    assert guard_filenames() == frozenset({"a.txt", "b.txt"})


def test_registered_filenames_nonempty_on_real_registry():
    assert len(registered_filenames()) > 0


# ── 11-14. 接口 ──

@pytest.fixture()
def api(data_root, monkeypatch, client_as_admin):
    """接口级夹具:保护集合钉成 {live.txt},不碰真注册表。"""
    monkeypatch.setattr(purge_mod, "guard_filenames",
                        lambda: frozenset({"live.txt"}))
    return client_as_admin


def test_api_residue_list(data_root, api):
    r = api.get("/api/sources/residue")
    assert r.status_code == 200
    body = r.json()
    assert body["enabled"] is True
    assert body["residue"] == []
    _family(data_root, "res_a.txt")
    body = api.get("/api/sources/residue").json()
    assert [it["name"] for it in body["residue"]] == ["res_a.txt"]


def test_api_residue_list_refuses_on_declaration_errors(
        data_root, api, monkeypatch):
    """review-1799-u1-r2 P2:GET 与 POST 过同一道声明错误闸,坏声明
    下清单不照列(不然页面出现一个点不动的清盘条目)。"""
    _family(data_root, "res_a.txt")
    monkeypatch.setattr(_decl_errors_mod(), "declaration_errors",
                        lambda: [{"file": str(data_root / "sources.d" / "bad.yaml"),
                                  "line": 3, "reason": "bad yaml"}])
    r = api.get("/api/sources/residue")
    assert r.status_code == 500
    body = r.json()
    assert body["error"]["code"] == "internal"
    # file == "?" 的错误一律算本目录(review-r2:旁路不许有)
    monkeypatch.setattr(_decl_errors_mod(), "declaration_errors",
                        lambda: [{"file": "?", "line": 1, "reason": "x"}])
    assert api.get("/api/sources/residue").status_code == 500


def test_api_purge_route(data_root, api):
    _family(data_root, "res_a.txt")
    before = _snapshot(data_root)
    r = api.post("/api/sources/residue/res_a.txt/purge")
    assert r.status_code == 200
    body = r.json()
    assert body["applied"] is False and body["entries"]
    assert _snapshot(data_root) == before
    r_before = body
    r = api.post("/api/sources/residue/res_a.txt/purge",
                 json={"apply": False})
    assert r.json()["applied"] is False
    assert _snapshot(data_root) == before
    r = api.post("/api/sources/residue/res_a.txt/purge",
                 json={"apply": True})
    assert r.status_code == 200
    body = r.json()
    assert body["applied"] is True
    assert body["name"] == "res_a.txt"
    # apply 回应的清单 = 删前只列那份,字节合计 > 0(冒烟抓过的 bug 回归钉)
    assert body["entries"] == r_before["entries"]
    assert body["total_bytes"] == r_before["total_bytes"] > 0
    assert not any(p.name.startswith("res_a.txt.")
                   for p in data_root.iterdir())


def test_api_purge_error_codes(data_root, api, monkeypatch):
    _family(data_root, "res_a.txt")
    (data_root / "alerts.db").write_bytes(b"alerts")
    # 活源 → 409 source_still_registered
    monkeypatch.setattr(purge_mod, "guard_filenames",
                        lambda: frozenset({"res_a.txt", "live.txt"}))
    r = api.post("/api/sources/residue/res_a.txt/purge",
                 json={"apply": True})
    assert r.status_code == 409
    assert r.json()["error"]["code"] == "source_still_registered"
    # 裸文件 → 404 not_found
    monkeypatch.setattr(purge_mod, "guard_filenames",
                        lambda: frozenset({"live.txt"}))
    r = api.post("/api/sources/residue/alerts.db/purge")
    assert r.status_code == 404
    assert r.json()["error"]["code"] == "not_found"
    # 坏名字 → 400(httpx 会归一化路径里的 ..,这里用带族后缀的形状钉),
    # 信封 code == bad_request、消息是 validate_source_name 的原话
    r = api.post("/api/sources/residue/a.lmdb/purge")
    assert r.status_code == 400
    assert r.json()["error"]["code"] == "bad_request"
    from ipdb._purge_removed_source import validate_source_name
    try:
        validate_source_name("a.lmdb")
    except ValueError as e:
        assert r.json()["error"]["message"] == str(e)
    # 保护集合空 → GET 也拒(500 internal),不把活源列成残留
    monkeypatch.setattr(purge_mod, "guard_filenames", lambda: frozenset())
    r = api.get("/api/sources/residue")
    assert r.status_code == 500
    assert r.json()["error"]["code"] == "internal"
    # 删后复查失败 → 500,detail.remaining 列剩余条目(409 分支没删过,
    # res_a.txt 族还在;先把保护集合从上一段的空集换回来)
    monkeypatch.setattr(purge_mod, "guard_filenames",
                        lambda: frozenset({"live.txt"}))
    monkeypatch.setattr(purge_mod, "rmtree", lambda *a, **k: None)
    r = api.post("/api/sources/residue/res_a.txt/purge",
                 json={"apply": True})
    assert r.status_code == 500
    rem = r.json()["error"]["detail"]["remaining"]
    assert rem and all("res_a.txt" in n for n in rem)


def test_api_purge_switch_tri_state(data_root, api, monkeypatch):
    _family(data_root, "res_a.txt")
    monkeypatch.setenv("IP_RADAR_PUBLIC_DEMO", "1")
    monkeypatch.delenv("IP_RADAR_SOURCE_PURGE_ENABLED", raising=False)
    r = api.get("/api/sources/residue")
    body = r.json()
    assert body == {"enabled": False, "residue": []}
    before = _snapshot(data_root)   # 请求前快照(review-r2:原来写在 403 之后 = 恒真)
    r = api.post("/api/sources/residue/res_a.txt/purge",
                 json={"apply": True})
    assert r.status_code == 403
    assert r.json()["error"]["code"] == "forbidden"
    assert "IP_RADAR_SOURCE_PURGE_ENABLED" in r.json()["error"]["message"]
    assert _snapshot(data_root) == before  # 目录未动(逐字节比对请求前快照)
    # 开关 =1 → 全开
    monkeypatch.setenv("IP_RADAR_SOURCE_PURGE_ENABLED", "1")
    assert api.get("/api/sources/residue").json()["enabled"] is True
    # 普通部署未设开关 → 开
    monkeypatch.delenv("IP_RADAR_PUBLIC_DEMO")
    monkeypatch.delenv("IP_RADAR_SOURCE_PURGE_ENABLED")
    assert api.get("/api/sources/residue").json()["enabled"] is True
    # 开关 =0 → 关
    monkeypatch.setenv("IP_RADAR_SOURCE_PURGE_ENABLED", "0")
    assert api.get("/api/sources/residue").json()["enabled"] is False


# ── 15. 冻结表 ──

def test_frozen_tables_cover_new_routes():
    from tests.auth.test_security_matrix import FROZEN, _ADMIN_PROBES
    from tests.core import test_openapi_contract as oac
    assert oac.BUSINESS_ROUTES == 66  # #1799 +2;#2143 +4(管理后台导出路由)
    assert FROZEN[("GET", "/api/sources/residue")] == "admin"
    assert FROZEN[("POST", "/api/sources/residue/{name}/purge")] == "admin"
    assert ("GET", "/api/sources/residue", None) in _ADMIN_PROBES
    assert ("POST", "/api/sources/residue/x/purge", {"apply": True}) \
        in _ADMIN_PROBES


# ── 补充(review-1797-t4a-4):POST rescan 的锁参数缝 ──

def test_api_rescan_lock_not_on_event_loop_thread(data_root, monkeypatch,
                                                  client_as_admin):
    """同 test_api_delete_lock_not_on_event_loop_thread:POST rescan 的
    锁段也必须在 to_thread 线程里拿锁(替身走 _rescan_lock 参数缝,
    #557:不 patch 私名)。"""
    import asyncio

    import main
    from ipdb import _registry as reg
    inst = reg.Registry(sources=list(reg.default.sources()),
                        state_path=data_root / "source_state.json")
    monkeypatch.setattr(reg, "default", inst)

    class _RecordingLock:
        def __init__(self):
            self.holders = []

        def __enter__(self):
            self.holders.append(threading.get_ident())
            return self

        def __exit__(self, *exc):
            return False

    lock = _RecordingLock()
    loop_tid = threading.get_ident()
    asyncio.run(sources_router.rescan_sources_route(_rescan_lock=lock))
    assert lock.holders, "lock was never acquired"
    assert lock.holders[0] != loop_tid
