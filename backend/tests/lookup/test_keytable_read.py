"""键表读侧测试(#2221 T25,父票 #2195):全部合成数据,不碰真库。
表用 T23 测试的合成摘要小文件 → ``merge_sidecars`` 建小表(测试内 tmp
目录);真 LMDB 源对象的纪元对账不在这里(假源对象,真库路径归 T27
两臂冒烟)。先红后绿;变异红原文记工作日志
docs/reports/2026-12-29-scale-1000/work-log-2221-T25.md。"""

from __future__ import annotations

import json
import struct
from pathlib import Path
from types import SimpleNamespace

import pytest

from ipdb import _keytable as kt
from ipdb import _keys, _strkeys
from ipdb._sources import _lmdb


# ── 模块级状态复位(§4.4):视图缓存 / 过期集 / 降级记账是进程级全局──

@pytest.fixture(autouse=True)
def _reset_state():
    kt._views.clear()
    kt._stale.clear()
    kt._degraded = False
    kt._degrade_count = 0
    yield
    for _, view in kt._views.values():
        view.close()                     # P3-8:不 close 留 ResourceWarning
    kt._views.clear()
    kt._stale.clear()
    kt._degraded = False
    kt._degrade_count = 0


def _digest_of(canonical: str) -> int:
    return int.from_bytes(_strkeys._digest(canonical)[:8], "big")


def _write_sidecar(path: Path, digests: list[int]) -> None:
    """16 字节头 + 升序小端 u64(同 _strkeys_negidx.build 落盘形态)。"""
    path.parent.mkdir(parents=True, exist_ok=True)
    with open(path, "wb") as f:
        f.write(struct.pack("<qq", 1, 100))
        f.write(b"".join(struct.pack("<Q", d) for d in sorted(digests)))


def _build_table(root: Path, names: list[str], epochs: list[int],
                 keys_by_source: dict[str, list[str]],
                 *, epochs_override: list[int] | None = None,
                 rev: int | None = None) -> Path:
    """合成边车 → merge_sidecars 小表 + 手写 meta(names / epochs / 计数 /
    版本戳),落到 ``root/keytable.keys.<epoch>`` 并写 .ptr;回表根。"""
    sc = root / "sc"
    sidecars = []
    for name in names:
        p = sc / f"{name}.u64"
        _write_sidecar(p, [_digest_of(k) for k in keys_by_source[name]])
        sidecars.append(p)
    tbl = root / "tbl"
    stats = kt.merge_sidecars(sidecars, names, tbl)
    meta = {"names": list(names), "epochs": list(epochs),
            "n_keys": stats["n_keys"], "n_extra": stats["n_extra"],
            "key_types": {},
            "format": kt.KEYS_FORMAT,
            "KEYS_FORMAT_REV": (rev if rev is not None
                                else _strkeys.KEYS_FORMAT_REV)}
    if epochs_override is not None:
        meta["epochs"] = list(epochs_override)
    (tbl / "meta.json").write_text(json.dumps(meta) + "\n")
    epoch = max(epochs)
    tbl.rename(root / f"keytable.keys.{epoch}")
    (root / "keytable.keys.ptr").write_text(str(epoch))
    return root


# ── KeyTable 移植面(§4.4 测试 1)────────────────────────────────────

def test_sources_hit_and_miss(tmp_path):
    """sources 命中回升序源号元组;未收录回 ()。"""
    root = _build_table(tmp_path, ["a.csv", "b.csv"], [7, 7],
                        {"a.csv": ["alpha.test", "shared.test"],
                         "b.csv": ["shared.test"]})
    t = kt.KeyTable(root / "keytable.keys.7")
    try:
        assert t.sources(_digest_of("alpha.test")) == (0,)
        assert t.sources(_digest_of("shared.test")) == (0, 1)   # 升序
        assert t.sources(_digest_of("nobody.test")) == ()
        assert t.names == ["a.csv", "b.csv"]
        assert t.key_types == {}
    finally:
        t.close()


# ── skip_sources 两条路径(§4.4 测试 2 / 3 / 4 / 5)─────────────────

def _k(raw: str):
    ki = _keys.recognize(raw)
    assert ki is not None
    return ki


# ── skip_sources 前置:对账要能追平,测试先装同名假源对象(公开面
# install_sources,同 test_lookup_schema_routing 先例)───────

@pytest.fixture()
def restore_registry_sources():
    from ipdb import _registry
    saved = list(_registry.default.sources())
    yield
    _registry.install_sources(saved)


def _install_key_sources(root: Path, names: list[str], epoch: int) -> None:
    """装 filename 对上表的假源,并写键库 .ptr = epoch(对账追平用)。"""
    from ipdb import _registry
    for name in names:
        (root / f"{name}.strkeys.lmdb.ptr").write_text(str(epoch))
    _registry.install_sources([_FakeKeySource(n, root) for n in names])


def test_skip_sources_miss_skips_all_non_stale(tmp_path, monkeypatch,
                                               restore_registry_sources):
    """布隆说不在 → 返回 = 全部 names;mark_source_stale 一个 → 少它。"""
    monkeypatch.setenv(kt.ENV_VAR, "1")
    monkeypatch.setenv(kt.DIR_VAR, str(tmp_path))
    _build_table(tmp_path, ["a.csv", "b.csv"], [7, 7],
                 {"a.csv": ["alpha.test"], "b.csv": ["beta.test"]})
    _install_key_sources(tmp_path, ["a.csv", "b.csv"], 7)
    assert kt.skip_sources(_k("miss.example")) == frozenset({"a.csv", "b.csv"})
    kt.mark_source_stale("a.csv")
    assert kt.skip_sources(_k("miss.example")) == frozenset({"b.csv"})


def test_skip_sources_hit_skips_only_non_hits(tmp_path, monkeypatch,
                                              restore_registry_sources):
    """命中路径 → 返回 = names − 命中源 − 过期源;命中源照旧直问。"""
    monkeypatch.setenv(kt.ENV_VAR, "1")
    monkeypatch.setenv(kt.DIR_VAR, str(tmp_path))
    _build_table(tmp_path, ["a.csv", "b.csv"], [7, 7],
                 {"a.csv": ["alpha.test", "shared.test"],
                  "b.csv": ["shared.test"]})
    _install_key_sources(tmp_path, ["a.csv", "b.csv"], 7)
    # alpha.test 只在 a → b 可跳
    assert kt.skip_sources(_k("alpha.test")) == frozenset({"b.csv"})
    # 命中路径上再标 a 过期:a 本就命中不在返回里,b 因过期也回不来
    kt.mark_source_stale("b.csv")
    assert kt.skip_sources(_k("alpha.test")) == frozenset()
    # 多源命中:shared 两个源都命中 → 无可跳
    assert kt.skip_sources(_k("shared.test")) == frozenset()


def test_skip_sources_disabled_or_no_table(tmp_path, monkeypatch):
    """开关删掉 / ptr 缺 / key_info=None → None。"""
    monkeypatch.delenv(kt.ENV_VAR, raising=False)
    monkeypatch.setenv(kt.DIR_VAR, str(tmp_path))
    _build_table(tmp_path, ["a.csv"], [7], {"a.csv": ["alpha.test"]})
    assert kt.skip_sources(_k("alpha.test")) is None        # 开关关
    monkeypatch.setenv(kt.ENV_VAR, "1")
    assert kt.skip_sources(None) is None                    # key_info=None
    (tmp_path / "keytable.keys.ptr").unlink()
    assert kt.skip_sources(_k("alpha.test")) is None        # ptr 缺


def test_skip_sources_degrades_on_broken_table(tmp_path, monkeypatch, caplog,
                                               restore_registry_sources):
    """keys.bin 截断 → skip_sources 回 None;warning 一次,第二次不再打。"""
    import logging
    monkeypatch.setenv(kt.ENV_VAR, "1")
    monkeypatch.setenv(kt.DIR_VAR, str(tmp_path))
    root = _build_table(tmp_path, ["a.csv"], [7], {"a.csv": ["alpha.test"]})
    _install_key_sources(root, ["a.csv"], 7)
    tbl = root / "keytable.keys.7"
    raw = (tbl / "keys.bin").read_bytes()
    (tbl / "keys.bin").write_bytes(raw[: len(raw) - 1])     # 截断 1 字节
    with caplog.at_level(logging.WARNING, logger="ipdb._keytable"):
        assert kt.skip_sources(_k("alpha.test")) is None
        assert kt.skip_sources(_k("alpha.test")) is None
    warns = [r for r in caplog.records if r.levelno == logging.WARNING]
    assert len(warns) == 1
    assert kt._degrade_count == 2                            # 计数照记


def test_skip_sources_rejects_future_format_rev(tmp_path, monkeypatch, caplog,
                                                restore_registry_sources):
    """meta 写 KEYS_FORMAT_REV+1 → 拒装:skip_sources 回 None、恰一条
    warning(带栈)、_views 空;直接构造 KeyTable 同样抛 ValueError
    (P1-1,review-T25-r1:升版后旧表不拒装会静默丢证据)。"""
    import logging
    monkeypatch.setenv(kt.ENV_VAR, "1")
    monkeypatch.setenv(kt.DIR_VAR, str(tmp_path))
    root = _build_table(tmp_path, ["a.csv"], [7], {"a.csv": ["alpha.test"]},
                        rev=_strkeys.KEYS_FORMAT_REV + 1)
    _install_key_sources(root, ["a.csv"], 7)
    with caplog.at_level(logging.WARNING, logger="ipdb._keytable"):
        assert kt.skip_sources(_k("alpha.test")) is None
    warns = [r for r in caplog.records if r.levelno == logging.WARNING]
    assert len(warns) == 1
    assert warns[0].exc_info is not None          # P2-1:首条 warning 带栈
    assert not kt._views
    with pytest.raises(ValueError):
        kt.KeyTable(root / "keytable.keys.7")


# ── 视图缓存与对账(§4.4 测试 6 / 7 / 8)────────────────────────────

def test_get_view_reconcile_before_publish(tmp_path, monkeypatch):
    """meta epochs 与 names 不齐 → 对账抛错,视图不入缓存;
    get_view 再调仍走 load(不会停在坏视图上)。"""
    monkeypatch.setenv(kt.ENV_VAR, "1")
    monkeypatch.setenv(kt.DIR_VAR, str(tmp_path))
    _build_table(tmp_path, ["a.csv", "b.csv"], [7, 7],
                 {"a.csv": ["alpha.test"], "b.csv": ["beta.test"]},
                 epochs_override=[7])                       # 少一条 = 坏 meta
    for _ in range(2):
        with pytest.raises(ValueError):
            kt.get_view()
    assert not kt._views                                    # 不入缓存


class _FakeKeySource:
    """最小源对象:reconcile 只经 _strkeys.keys_base 读 ._data_dir/.filename。"""

    def __init__(self, filename: str, data_dir: Path):
        self.filename = filename
        self._data_dir = str(data_dir)
        self.name = filename.removesuffix(".csv")


def test_reconcile_stale_and_fresh(tmp_path, monkeypatch,
                                   restore_registry_sources):
    """纪元相等 → 出集;落后 → 入集;源找不到 / 键库读不出 → 入集
    (假源对象;读不出腿 = _data_dir 给 int,keys_base 抛 TypeError,
    覆盖 reconcile 逐源兜异常分支,P3-1)。"""
    from ipdb import _registry
    monkeypatch.setenv(kt.ENV_VAR, "1")
    monkeypatch.setenv(kt.DIR_VAR, str(tmp_path))
    names = ["a.csv", "b.csv", "c.csv", "d.csv"]
    _build_table(tmp_path, names, [7, 7, 7, 7],
                 {"a.csv": ["alpha.test"], "b.csv": ["beta.test"],
                  "c.csv": ["gamma.test"], "d.csv": ["delta.test"]})
    # a:键库 ptr=7 追平;b:ptr=8 落后;c:注册表里没有
    (tmp_path / "a.csv.strkeys.lmdb.ptr").write_text("7")
    (tmp_path / "b.csv.strkeys.lmdb.ptr").write_text("8")
    _registry.install_sources([
        _FakeKeySource("a.csv", tmp_path), _FakeKeySource("b.csv", tmp_path),
        SimpleNamespace(filename="d.csv", _data_dir=3, name="d")])
    view = kt.get_view()
    assert view is not None
    kt._stale.clear()                    # get_view 已对账过一次,重摆基准
    kt.reconcile_view(view)
    assert kt._stale == {"b.csv", "c.csv", "d.csv"}


def test_ptr_rotation_swaps_view(tmp_path, monkeypatch):
    """换 ptr 纪元 → get_view 回新视图(不同对象),旧视图仍可 sources()。"""
    monkeypatch.setenv(kt.ENV_VAR, "1")
    monkeypatch.setenv(kt.DIR_VAR, str(tmp_path))
    _build_table(tmp_path, ["a.csv"], [7],
                 {"a.csv": ["alpha.test"]})
    v1 = kt.get_view()
    assert v1 is not None
    assert kt.get_view() is v1                     # 同纪元缓存命中
    _build_table(tmp_path, ["a.csv", "b.csv"], [8, 8],
                 {"a.csv": ["alpha.test", "shared.test"],
                  "b.csv": ["shared.test"]})
    v2 = kt.get_view()
    assert v2 is not None and v2 is not v1
    assert v2.names == ["a.csv", "b.csv"]
    assert v1.sources(_digest_of("alpha.test")) == (0,)   # 旧视图仍可用


# ── 无假阴性(§4.4 测试 9;T15 verify 的 miss=0 口径缩到测试里)──────

def test_sources_equivalent_to_sidecars(tmp_path):
    """对合成边车逐摘要 sources() 非空。"""
    root = _build_table(tmp_path, ["a.csv", "b.csv"], [7, 7],
                        {"a.csv": [f"s{i}.test" for i in range(50)],
                         "b.csv": [f"s{i}.test" for i in range(25, 75)]})
    t = kt.KeyTable(root / "keytable.keys.7")
    try:
        for i in range(75):
            assert t.sources(_digest_of(f"s{i}.test")), f"s{i}.test 漏报"
    finally:
        t.close()


# ── bloom_miss 真表两答(review-T27-r1 P2-2:真表上不在的键回 True、
#    在的键回 False;T27 留档免调 D3 消费)──────────────────────────

def test_bloom_miss_real_table_answers(tmp_path, monkeypatch,
                                       restore_registry_sources):
    """真小表:在键 → False,不在键 → True(布隆无假阴性,但可多报——
    多报走补调,不丢证据)。"""
    monkeypatch.setenv(kt.ENV_VAR, "1")
    monkeypatch.setenv(kt.DIR_VAR, str(tmp_path))
    _build_table(tmp_path, ["a.csv"], [7], {"a.csv": ["alpha.test"]})
    _install_key_sources(tmp_path, ["a.csv"], 7)
    assert kt.bloom_miss(_k("alpha.test")) is False   # 在键
    assert kt.bloom_miss(_k("nobody.test")) is True   # 不在键


def test_bloom_miss_disabled_or_none(tmp_path, monkeypatch):
    """开关关 → None;key_info=None → None(调用方不可断言,宁少算)。"""
    monkeypatch.delenv(kt.ENV_VAR, raising=False)
    assert kt.bloom_miss(_k("alpha.test")) is None
    monkeypatch.setenv(kt.ENV_VAR, "1")
    assert kt.bloom_miss(None) is None
