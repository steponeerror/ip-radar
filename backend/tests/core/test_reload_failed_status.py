"""#2116:已加载过的源重新加载失败时记状态、db-status 照实报一行告警。

让 load() 确定性失败又不 patch 的办法:把指针文件改成指向一个不存在的
纪元号(比如 9),open_env_read 打开 <base>.9 时抛 lmdb.Error
(No such file or directory)。
"""
import logging
import time

import lmdb
import pytest

import ipdb._registry as reg
import ipdb._hashretention as _hashretention
from ipdb._sources._base import IpListSource
from ipdb._sources._lmdb import rebuild_lmdb
from ipdb._sources import _lmdb as L


@pytest.fixture(autouse=True)
def _clean_env_tables():
    import ipdb._strkeys
    ipdb._strkeys._KEY_ENVS.clear()
    L.close_read_envs()
    yield
    ipdb._strkeys._KEY_ENVS.clear()
    L.close_read_envs()


@pytest.fixture(autouse=True)
def _restore_registry_sources():
    saved = list(reg.enabled_sources())
    yield
    reg.install_sources(saved)


def _make_src(tmp_path, records=(("8.8.8.0/24", {"gen": 1}),)):
    class _S(IpListSource):
        name, filename, url, fields = "rlf", "rlf.csv", "http://x", ("a",)

    base = tmp_path / "rlf.csv.lmdb"
    rebuild_lmdb(iter(records), base, on_commit=lambda e, d: None)
    src = _S(tmp_path)
    ptr = L.ptr_path(base)
    return src, ptr


def test_load_failure_after_loaded_sets_state_and_raises(tmp_path):
    src, ptr = _make_src(tmp_path)
    assert src.load() > 0
    assert src.reload_error is None
    ptr.write_text("9")                      # 指向不存在的纪元 → 打开必炸
    with pytest.raises((lmdb.Error, OSError)):
        src.load()
    assert src.reload_error.startswith("Error: ")
    assert "rlf.csv.lmdb.9" in src.reload_error
    assert src.reload_failed_at is not None
    assert time.time() - src.reload_failed_at < 5
    # 槽里仍是纪元 1:查询照旧答上一纪元(裁决口径「仍在用上一纪元」)
    assert src.query("8.8.8.1")


def test_first_failure_time_is_kept(tmp_path):
    src, ptr = _make_src(tmp_path)
    src.load()
    assert src.reload_error is None           # 先红行:修前类属性不存在
    src.reload_failed_at = 123.0             # 先置一次旧时刻再失败
    ptr.write_text("9")
    with pytest.raises((lmdb.Error, OSError)):
        src.load()
    assert src.reload_failed_at == 123.0


def test_successful_load_clears_state(tmp_path):
    src, ptr = _make_src(tmp_path)
    src.load()
    ptr.write_text("9")
    with pytest.raises((lmdb.Error, OSError)):
        src.load()
    assert src.reload_error is not None
    ptr.write_text("1")                      # 指回纪元 1 → 成功清状态
    src.load()
    assert src.reload_error is None
    assert src.reload_failed_at is None


def test_startup_failure_sets_no_reload_state(tmp_path):
    src, ptr = _make_src(tmp_path)
    ptr.write_text("9")                      # 从没加载过的新源
    with pytest.raises((lmdb.Error, OSError)):
        src.load()
    assert src.reload_error is None
    assert src.reload_failed_at is None


class _StatusSource:
    """进注册表只为了 /api/db-status 的 enabled 名单带出源名与失败状态
    (照 test_hashretention_hook._StatusOnlySource 同形)。"""

    def __init__(self, name, reload_error=None, reload_failed_at=None):
        self.name = name
        self.fields = ("marker",)
        self.reload_error = reload_error
        self.reload_failed_at = reload_failed_at

    def health(self):
        from ipdb._types import SourceHealth
        return SourceHealth(name=self.name, loaded=True, record_count=1,
                            last_updated="2026-06-12T00:00:00Z",
                            is_stale=False)

    def query(self, ip):
        return {"country_code": "AA"}


def _db_status_warnings(monkeypatch, tmp_path):
    from fastapi.testclient import TestClient
    import main
    monkeypatch.setenv("IP_RADAR_DATA_DIR", str(tmp_path))
    client = TestClient(main.app)
    r = client.get("/api/db-status", headers={"x-ipradar-client": "web"})
    assert r.status_code == 200
    return r.json()["warnings"]


def test_db_status_lists_reload_failed_sources(monkeypatch, tmp_path):
    reg.install_sources([_StatusSource("rlfsrc", reload_error="Error: x",
                                       reload_failed_at=time.time() - 3 * 3600)])
    # 留档句关掉:假源没有留档补课,不关会多一句「哈希留档上次归档失败:<名>」
    monkeypatch.setattr(_hashretention, "lag_warning_line",
                        lambda sources, **kw: None)
    warnings = _db_status_warnings(monkeypatch, tmp_path)
    assert len(warnings) == 1
    assert warnings[0].startswith("新库加载失败,仍在用上一纪元")
    assert "rlfsrc" in warnings[0]
    assert "3.0" in warnings[0]


def test_db_status_orders_oldest_first_and_keeps_retention_line_first(
        monkeypatch, tmp_path):
    now = time.time()
    reg.install_sources([
        _StatusSource("newer_src", reload_error="Error: a",
                      reload_failed_at=now - 60),
        _StatusSource("older_src", reload_error="Error: b",
                      reload_failed_at=now - 3600),
    ])
    monkeypatch.setattr(_hashretention, "lag_warning_line",
                        lambda sources: "哈希留档上次归档失败:x")
    warnings = _db_status_warnings(monkeypatch, tmp_path)
    assert len(warnings) == 2
    assert warnings[0] == "哈希留档上次归档失败:x"     # 留档句仍排最前
    assert warnings[1].index("older_src") < warnings[1].index("newer_src")


def test_db_status_hides_private_source_names_without_key(monkeypatch,
                                                          tmp_path):
    reg.install_sources([
        _StatusSource("pub_a", reload_error="Error: a",
                      reload_failed_at=time.time() - 60),
        _StatusSource("priv_x", reload_error="Error: b",
                      reload_failed_at=time.time() - 60),
    ])
    monkeypatch.setattr(_hashretention, "lag_warning_line",
                        lambda sources, **kw: None)
    warnings = reg.get_status(allowed=frozenset({"pub_a"}))["warnings"]
    assert len(warnings) == 1
    assert "pub_a" in warnings[0]
    assert "priv_x" not in warnings[0]


def test_reload_failed_warning_line_never_raises(monkeypatch, caplog):
    class _Boom:
        name = "boom"

        @property
        def reload_error(self):
            raise RuntimeError("no peeking")

    with caplog.at_level(logging.ERROR, logger="ipdb._registry"):
        assert reg.reload_failed_warning_line([_Boom()]) is None
    assert any(r.exc_info for r in caplog.records)
