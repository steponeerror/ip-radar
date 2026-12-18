"""_registry: set_source_enabled 入队 + sources_needing_rebuild."""
from pathlib import Path


def test_sources_needing_rebuild_uses_needs_convert(tmp_path, monkeypatch):
    """needs_convert=True 的源进 rebuild 队列,与 is_stale 无关。"""
    import ipdb._registry as reg
    # 构造一个 needs_convert=True 的源
    (tmp_path / "raw.txt").write_text("1.2.3.0/24\n")
    import ipdb._sources._lmdb as lmdb_storage
    monkeypatch.setattr(lmdb_storage, "needs_convert", lambda r, b: True)
    # monkeypatch enabled_sources 返回一个假源(_lmdb_base 族契约,C2/ADR 0009)。
    # #556 9b:状态在实例上,patch 打到缺省实例的绑定方法(模块层 patch
    # 够不着 self.enabled_sources())。
    class _S:
        name = "t"; _path = tmp_path / "raw.txt"
        _lmdb_base = tmp_path / "raw.txt.lmdb"
    monkeypatch.setattr(reg.default, "enabled_sources", lambda: [_S()])
    assert "t" in reg.sources_needing_rebuild()


def test_set_source_enabled_enqueues(tmp_path):
    """set_source_enabled(enabled=True) 走 enqueue_one,不同步 load。

    #556 9b:落盘/入队副作用经构造参数注入(任务书 A 类口径)——
    state_path 指 tmp、enqueue 收进本地 list;断言与旧写法逐字相同。"""
    from ipdb._registry import Registry

    class _S:
        name = "t"

        def health(self):
            # set_source_enabled 尾部调 self.source_info(source),按
            # SourceHealth 真构造(test_source_mgmt 同款),不桩 info。
            from ipdb._types import SourceHealth
            return SourceHealth(name=self.name, loaded=True, record_count=0,
                                last_updated=None, is_stale=False)

    enqueued = []
    inst = Registry(sources=[_S()], state_path=tmp_path / "state.json",
                    enqueue=enqueued.append)
    inst.set_disabled({"t"})
    inst.set_source_enabled("t", True)
    assert enqueued == ["t"]


def test_set_source_enabled_bumps_version(tmp_path):
    """#556 返工:set_source_enabled 重绑 _disabled 后也走写门,
    version() 加一——_batch_pool._fp_cache 指纹键 = 实例身份 + _version,
    源开关切换后 5s TTL 窗内指纹必须重算(变异:去掉 set_source_enabled
    尾部那行 _invalidate_caches,本条与 test_epoch_fingerprint_ttl_cache
    末步都红)。"""
    from ipdb._registry import Registry

    class _S:
        name = "t"

        def health(self):
            from ipdb._types import SourceHealth
            return SourceHealth(name=self.name, loaded=True, record_count=0,
                                last_updated=None, is_stale=False)

    inst = Registry(sources=[_S()], state_path=tmp_path / "state.json",
                    enqueue=lambda n: None)
    v0 = inst.version()
    inst.set_source_enabled("t", False)   # disable 侧:不触发入队分支
    assert inst.version() == v0 + 1
    inst.set_source_enabled("t", True)
    assert inst.version() == v0 + 2


# ── #1371:按类型总开关(set_key_type_enabled / key_types_state)──────

def _mk_reg(tmp_path, **kw):
    from ipdb._registry import Registry

    class _S:
        name = "t"

        def health(self):
            from ipdb._types import SourceHealth
            return SourceHealth(name=self.name, loaded=True, record_count=0,
                                last_updated=None, is_stale=False)

    return Registry(sources=[_S()], state_path=tmp_path / "state.json",
                    enqueue=kw.pop("enqueue", lambda n: None), **kw)


def test_key_types_default_all_enabled(tmp_path):
    inst = _mk_reg(tmp_path)
    assert inst.key_types_state() == {"domain": True, "url": True,
                                      "hash": True}
    assert inst.is_key_type_enabled("url") is True


def test_set_key_type_enabled_persists_and_round_trips(tmp_path):
    """#1371 任务书 2.3:改内存态 + 整文件落盘;新实例从同一文件读回
    同一状态(disabled 块共存不互抹)。"""
    inst = _mk_reg(tmp_path)
    inst.set_disabled({"t"})
    out = inst.set_key_type_enabled("url", False)
    assert out == {"domain": True, "url": False, "hash": True}
    assert inst.is_key_type_enabled("url") is False
    from ipdb._source_state import load_state
    st = load_state(tmp_path / "state.json")
    assert st["disabled"] == {"t"}                    # 另一块不丢
    assert st["key_types"]["url"] is False
    inst2 = _mk_reg(tmp_path, key_types_enabled=st["key_types"])
    assert inst2.is_key_type_enabled("url") is False


def test_set_source_enabled_keeps_key_types_from_memory(tmp_path):
    """#1371 评审回修 P2-4:拨源开关时 key_types 块以内存为真源——盘上
    被改成全开也不回读(旧 save_disabled 路径会把 url 写回 True)。"""
    from ipdb._source_state import load_state, save_state
    inst = _mk_reg(tmp_path)
    inst.set_key_type_enabled("url", False)
    save_state(tmp_path / "state.json", disabled=set(), key_types={})
    inst.set_source_enabled("t", False)
    st = load_state(tmp_path / "state.json")
    assert st["disabled"] == {"t"}
    assert st["key_types"]["url"] is False


def test_set_key_type_enabled_bumps_version_and_skips_rebuild(tmp_path):
    """照 test_set_source_enabled_bumps_version / _enqueues 各一条:
    写门失效(version 加一),不排重建(decisions.md D4:开关只拦查询)。"""
    enqueued = []
    inst = _mk_reg(tmp_path, enqueue=enqueued.append)
    v0 = inst.version()
    inst.set_key_type_enabled("hash", False)
    assert inst.version() == v0 + 1
    inst.set_key_type_enabled("hash", True)
    assert inst.version() == v0 + 2
    assert enqueued == []                             # 不触发重建


def test_set_key_type_enabled_unknown_type_raises(tmp_path):
    import pytest
    inst = _mk_reg(tmp_path)
    with pytest.raises(ValueError, match="unknown key type"):
        inst.set_key_type_enabled("ipv4", False)


def test_lookup_key_with_input_blocked_by_switch(tmp_path):
    """#1371 验收 4 前置:类型关着 → KeyTypeDisabled(带 key_type 属性);
    enforce_key_types=False 跳过(池 worker 口径)。"""
    import pytest
    from ipdb._registry import KeyTypeDisabled
    inst = _mk_reg(tmp_path)
    inst.set_key_type_enabled("url", False)
    with pytest.raises(KeyTypeDisabled) as ei:
        inst.lookup_key_with_input("http://evil.example/p")
    assert ei.value.key_type == "url"
    # enforce=False:worker 不重复判
    inst.lookup_key_with_input("http://evil.example/p",
                               enforce_key_types=False)
    # 域名照常(只拦关掉的类型)
    inst.lookup_key_with_input("evil.example")
    inst.set_key_type_enabled("url", True)
    inst.lookup_key_with_input("http://evil.example/p")
