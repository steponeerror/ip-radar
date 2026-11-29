"""Regression: a pre-ready False probe must not freeze db_loaded() into False
once sources hot-swap readers (cold-start gate brick); and the True fast-path
cache must not be fooled by object address reuse (PR-2 #111 终审 P2-3)."""
from types import SimpleNamespace
from ipdb import _registry as r


def test_db_loaded_recomputes_true_after_false_probe_is_not_frozen(monkeypatch):
    class FakeSource:
        name = "fake_probe"          # is_enabled 按名比对,需有 name

        def __init__(self):
            self.loaded = False
        def health(self):
            return SimpleNamespace(loaded=self.loaded)

    src = FakeSource()
    monkeypatch.setattr(r.default, "enabled_sources", lambda: [src])
    assert r.db_loaded() is False          # pre-ready probe caches nothing
    src.loaded = True                        # rebuild hot-swaps reader in place
    assert r.db_loaded() is True            # must NOT return frozen False


def test_db_loaded_not_fooled_by_address_reuse(monkeypatch):
    """PR-2 #111 终审 P2-3 挂账:id() 键控下,旧 _sources 被替换回收后新
    list 可同址分配(消融 toggle / set_source_enabled 热替换即此现场),纯
    id 相等误中 stale True → warming_up 误报/放行未载源。修法=缓存持强引用
    以 is 比对:被缓存引用的对象不可能被回收,地址复用无从发生,对象一经
    替换即重算。构造:True 落缓存 → 释放旧 list → 同址再分配未载源 list
    → 必须重算出 False(强引用实现下同址不可能,退化为普通失效断言)。
    不用 monkeypatch 换表:其 teardown 快照会持活待释放对象;正门
    install_sources 走门(#555),卸载恢复由顶层 autouse 快照夹具接住。"""
    class FakeSource:
        name = "fake_addr_reuse"

        def __init__(self, loaded):
            self._loaded = loaded

        def health(self):
            return SimpleNamespace(loaded=self._loaded)

    monkeypatch.setattr(r.default, "enabled_sources", lambda: r.sources())
    orig = r.sources()
    try:
        warm = [FakeSource(True)]
        r.install_sources(warm)
        assert r.db_loaded() is True        # True 已按当前对象落进缓存

        id_warm = id(warm)
        r.install_sources(orig)              # 摘除引用,旧 list 方可回收(无环,
        del warm                             # 引用计数同步释放;gc.collect 反
        reused = None                       # 而扰动 freelist 令首轮失配)
        for _ in range(256):                # CPython freelist:旧实现下即中
            cand = [FakeSource(False)]
            if id(cand) == id_warm:
                reused = cand
                break
        r.install_sources(reused if reused is not None else [FakeSource(False)])
        assert r.db_loaded() is False       # 未载源:不得沿用 stale True
    finally:
        r.install_sources(orig)


def test_install_sources_reinstall_same_object_invalidates_caches(monkeypatch):
    """#555 评审 S2:install_sources 尾部的 _invalidate_caches() 必须
    非存在不可。四只缓存按对象身份键控,换表天然失效,但「同一张表对象
    装回」这条路身份比对命不中失效,只有显式清空才重算——另一面它不让
    缓存抓着旧对象引用(否则 del 后同址复用永不可能)。变异判据:摘掉
    install_sources 里的 _invalidate_caches() 调用,本条必红。"""
    class FakeSource:
        name = "fake_reinstall"

        def __init__(self, loaded):
            self._loaded = loaded

        def health(self):
            return SimpleNamespace(loaded=self._loaded)

    monkeypatch.setattr(r.default, "enabled_sources", lambda: r.sources())
    orig = r.sources()
    try:
        src = FakeSource(True)
        warm = [src]
        r.install_sources(warm)
        assert r.db_loaded() is True        # True 已按 warm 落进 _loaded_cache
        src._loaded = False                  # 内容变了,对象还是同一个
        r.install_sources(warm)              # 同一对象装回
        assert r.default._loaded_cache["entry"] is None   # 显式清空,非身份失配
        assert r.db_loaded() is False        # 必须重算,不得沿用 stale True
    finally:
        r.install_sources(orig)


def test_sources_read_door_returns_copy():
    """#556 提交 2(堵 9a 评审 S1):sources() 返回副本,对返回容器做的
    任何操作不得漏进注册表内部表。变异判据:sources() 改回返回内部表本体
    (9a 前口径)时,`door += [...]` 走 list.__iadd__ 原位扩进内部表,
    find_source 看见 rogue 源,即红。"""
    n_orig = len(r.sources())
    door = r.sources()
    try:
        door += [type("RogueSource", (), {"name": "rogue"})()]
        # 副本(tuple): += 拋 TypeError → 无副作用;本体(list):
        # __iadd__ 原位扩进内部表,下方断言即红(变异 6 判据)。
    except TypeError:
        pass
    assert len(r.sources()) == n_orig        # 追加不进注册表
    assert r.find_source("rogue") is None    # find_source 也不得看见私改


def test_version_bumps_on_door_write():
    """#556 提交 2:写门失效一次 _version 加一(_batch_pool._fp_cache 的
    指纹键配料)。变异判据:_invalidate_caches 摘掉 _version 加一,本条红。"""
    v0 = r.version()
    r.set_disabled(set(r.disabled_names()))   # 无内容变化的写门也必加一
    assert r.version() == v0 + 1
