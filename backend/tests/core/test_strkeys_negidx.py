# P3 原型「键库负查找边车文件」(伞票 #2195):build / load / contains /
# read_rows 开关。合成键库照 test_strkeys_format2_read.py 的 _make_store
# 办法手工拼(不走写侧)。
from pathlib import Path

import lmdb
import pytest

from ipdb import _strkeys, _strkeys_negidx

# 三个域名键(一个两行)+ 200 个不存在的键候选种子源
_KEYS = ["dup.example", "third.example", "ünïcode.example"]
_ROWS = [
    ("dup.example", {"src": "x"}),
    ("dup.example", {"src": "y"}),
    ("third.example", {"src": "z"}),
    ("ünïcode.example", {"src": "w"}),
]


def _make_store(base: Path) -> None:
    epoch_dir = base.parent / f"{base.name}.1"
    env = lmdb.open(str(epoch_dir), map_size=1 << 22, subdir=True, max_dbs=2)
    seqs: dict = {}
    entries = []
    for canonical, ev in _ROWS:
        seq = seqs.get(canonical, 0)
        seqs[canonical] = seq + 1
        entries.append((_strkeys._db_key(canonical, seq),
                        _strkeys._db_value(canonical, ev)))
    entries.sort(key=lambda e: e[0])
    with env.begin(write=True) as txn:
        for k, v in entries:
            assert txn.put(k, v, append=True)
    env.sync(True)
    env.close()
    (base.parent / f"{base.name}.ptr").write_text("1\n")
    (base.parent / f"{base.name}.count").write_text(f"{len(_ROWS)}\n")


@pytest.fixture()
def store(tmp_path):
    base = tmp_path / "a.csv.strkeys.lmdb"
    _make_store(base)
    return base


def _absent_keys(n=200):
    return [f"absent-{i:04d}.example" for i in range(n)]


def test_contains_matches_scan_and_absent(store):
    _strkeys_negidx.build(store)
    _strkeys_negidx._CACHE.clear()
    scanned = _strkeys.scan_canonical_keys(store)
    for key in scanned:
        assert _strkeys_negidx.contains(store, key) is True
    for key in _absent_keys():
        assert _strkeys_negidx.contains(store, key) is False


def test_missing_or_bad_length_sidecar_is_unknown(store, monkeypatch):
    monkeypatch.setenv(_strkeys_negidx.ENV_VAR, "1")
    # 文件缺 → None,read_rows 照常返回
    assert _strkeys_negidx.contains(store, "dup.example") is None
    assert _strkeys.read_rows(store, "dup.example") is not None
    assert len(_strkeys.read_rows(store, "dup.example")) == 2
    # 长度不是 8 的倍数 → None
    _strkeys_negidx.build(store)
    p = _strkeys_negidx.side_path(store, 1)
    p.write_bytes(p.read_bytes() + b"\x01\x02\x03")
    _strkeys_negidx._CACHE.clear()
    assert _strkeys_negidx.contains(store, "dup.example") is None


def test_wrong_epoch_is_unknown_then_rebuild(store):
    _strkeys_negidx.build(store)
    good = _strkeys_negidx.side_path(store, 1)
    fake = good.parent / f"{good.name.replace('.negidx.1.', '.negidx.9.')}"
    good.rename(fake)
    _strkeys_negidx._CACHE.clear()
    assert _strkeys_negidx.contains(store, "dup.example") is None
    _strkeys_negidx.build(store)
    _strkeys_negidx._CACHE.clear()
    assert _strkeys_negidx.contains(store, "dup.example") is True


def test_read_rows_switch_on_off_identical(store, monkeypatch):
    all_keys = sorted(_strkeys.scan_canonical_keys(store)) + _absent_keys()
    monkeypatch.delenv(_strkeys_negidx.ENV_VAR, raising=False)
    off = [_strkeys.read_rows(store, k) for k in all_keys]
    monkeypatch.setenv(_strkeys_negidx.ENV_VAR, "1")
    monkeypatch.setenv(_strkeys_negidx.DIR_VAR, str(store.parent))
    _strkeys_negidx.build(store)
    _strkeys_negidx._CACHE.clear()
    on = [_strkeys.read_rows(store, k) for k in all_keys]
    assert on == off
    assert all(r == [] for k, r in zip(all_keys, on)
               if k in _absent_keys())


def test_build_removes_old_epoch_sidecar_only(store):
    p = _strkeys_negidx.side_path(store, 1)
    bystander = p.parent / "unrelated.txt"
    bystander.write_text("keep me")
    _strkeys_negidx.build(store)
    # 伪造一个旧纪元边车再重建,应被删;无关文件还在
    old = _strkeys_negidx.side_path(store, 0)
    old.write_bytes(b"\x00" * 8)
    _strkeys_negidx.build(store)
    assert not old.exists()
    assert p.exists()
    assert bystander.exists()


# ── OCR-2200-1:边车 I/O 不兜错违背「不知道就照旧问 LMDB」契约 ────────


def test_load_returns_none_when_sidecar_missing(store):
    _strkeys_negidx._CACHE.clear()
    assert _strkeys_negidx.load(store) is None
    assert _strkeys_negidx.contains(store, "dup.example") is None  # 不知道 → 回落


def test_load_returns_none_when_sidecar_unreadable(store, monkeypatch):
    _strkeys_negidx.build(store)
    _strkeys_negidx._CACHE.clear()
    p = _strkeys_negidx.side_path(store, 1)
    p.chmod(0o000)
    try:
        assert _strkeys_negidx.load(store) is None
    finally:
        p.chmod(0o644)
    # 回落面:LMDB 侧扫描照常给出键,contains 只回「不知道」不炸
    assert "dup.example" in _strkeys.scan_canonical_keys(store)


def test_load_returns_none_on_replace_race(store, monkeypatch):
    """exists→stat 的 os.replace 竞态窗口:exists 说在、stat 抛 FileNotFoundError。"""
    _strkeys_negidx.build(store)
    _strkeys_negidx._CACHE.clear()
    p = _strkeys_negidx.side_path(store, 1)
    orig_exists, orig_stat = Path.exists, Path.stat

    def racy_exists(self):
        return True if self == p else orig_exists(self)

    def racy_stat(self, **kw):
        if self == p:
            raise FileNotFoundError(2, "simulated os.replace race")
        return orig_stat(self, **kw)

    monkeypatch.setattr(Path, "exists", racy_exists)
    monkeypatch.setattr(Path, "stat", racy_stat)
    assert _strkeys_negidx.load(store) is None
    assert _strkeys_negidx.contains(store, "dup.example") is None
