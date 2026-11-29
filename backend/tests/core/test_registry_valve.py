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
