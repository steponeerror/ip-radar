"""T24:`_keytable.status` / `status_line` 只读读数(空目录 / 读 meta /
坏 meta 不炸);compose 两行不写测试(门是 grep)。"""

import json

from ipdb import _keytable
from ipdb._sources import _lmdb


def _stage(base, epoch: int, meta_text: str) -> None:
    """手写一个纪元目录 + ptr(仿 T23 两段提交的终态形状)。"""
    d = _lmdb.env_dir(base, epoch)
    d.mkdir(parents=True)
    (d / "meta.json").write_text(meta_text, encoding="utf-8")
    _lmdb._write_staged(_lmdb.ptr_path(base), str(epoch))


def test_status_empty_dir(tmp_path, monkeypatch):
    """无 ptr:epoch / n_keys 为 None;enabled 随开关走。"""
    monkeypatch.setenv(_keytable.ENV_VAR, "1")
    s = _keytable.status(tmp_path)
    assert s["enabled"] is True
    assert s["epoch"] is None
    assert s["n_keys"] is None
    assert s["degrade_count"] == 0
    monkeypatch.delenv(_keytable.ENV_VAR)
    assert _keytable.status(tmp_path)["enabled"] is False


def test_status_reads_meta(tmp_path, monkeypatch):
    """有 ptr + meta:纪元与各计数原样读出。"""
    monkeypatch.setenv(_keytable.ENV_VAR, "1")
    meta = {"n_keys": 12, "n_extra": 3, "build_seconds": 1.5,
            "content_digest": "abc", "KEYS_FORMAT_REV": 1,
            "retention": {"covered": True}}
    _stage(_keytable.table_base(tmp_path), 7, json.dumps(meta))
    s = _keytable.status(tmp_path)
    assert s["epoch"] == 7
    assert s["n_keys"] == 12
    assert s["n_extra"] == 3
    assert s["content_digest"] == "abc"
    assert s["retention_covered"] is True
    assert s["format_rev"] == 1


def test_status_bad_meta_does_not_raise(tmp_path, monkeypatch):
    """meta 坏 JSON:对应键 None,status_line 仍回一行(键表段 + 段表段)。"""
    monkeypatch.setenv(_keytable.ENV_VAR, "1")
    _stage(_keytable.table_base(tmp_path), 7, "{not json")
    s = _keytable.status(tmp_path)
    assert s["epoch"] == 7
    assert s["n_keys"] is None
    line = _keytable.status_line(tmp_path)
    assert line.startswith("keytable: status ")
    assert " segtable: " in line
