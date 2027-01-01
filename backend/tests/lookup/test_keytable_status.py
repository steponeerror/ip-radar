"""T24:`_keytable.status` / `status_line` 只读读数(空目录 / 读 meta /
坏 meta 不炸);compose 两行不写测试(门是 grep)。"""

import json

import pytest

from ipdb import _keytable
from ipdb._sources import _lmdb


# 模块级全局复位(降级记账 / 过期集是进程级;同 test_keytable_read.py 的
# autouse fixture 精神,免得别处触发的降级按文件顺序串进这里,P3-5)。

@pytest.fixture(autouse=True)
def _reset_degrade_state():
    _keytable._stale.clear()
    _keytable._degraded = False
    _keytable._degrade_count = 0
    yield
    _keytable._stale.clear()
    _keytable._degraded = False
    _keytable._degrade_count = 0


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


@pytest.mark.parametrize("meta_text", ["{not json", "[]", "1"])
def test_status_bad_meta_does_not_raise(tmp_path, monkeypatch, meta_text):
    """meta 坏 JSON / 合法 JSON 但非对象:对应键 None,status_line 仍回
    一行(键表段 + 段表段;P3-1 = 合法 JSON 非对象也不炸)。"""
    monkeypatch.setenv(_keytable.ENV_VAR, "1")
    _stage(_keytable.table_base(tmp_path), 7, meta_text)
    s = _keytable.status(tmp_path)
    assert s["epoch"] == 7
    assert s["n_keys"] is None
    line = _keytable.status_line(tmp_path)
    assert line.startswith("keytable: status ")
    assert " segtable: " in line


def test_status_root_none_respects_dir_var(tmp_path, monkeypatch):
    """root=None + DIR_VAR 设着:读 DIR 指的表,不绕开 IP_RADAR_KEYTABLE_DIR
    (P2-2;与 load / get_view / needs_startup_build 同根)。"""
    monkeypatch.setenv(_keytable.ENV_VAR, "1")
    monkeypatch.setenv(_keytable.DIR_VAR, str(tmp_path))
    _stage(_keytable.table_base(tmp_path), 7, '{"n_keys": 1}')
    s = _keytable.status()
    assert s["epoch"] == 7
    assert s["n_keys"] == 1


def test_status_line_seg_root(tmp_path, monkeypatch):
    """段表段走 seg_root(缺省数据目录),不把键表根转手给段表(P2-1):
    seg_root 下放一个 segtable.v4.ptr 后 v4= 读到纪元。"""
    from ipdb import _segtable

    monkeypatch.setenv(_segtable.ENV_VAR, "1")
    _stage(_segtable.table_base("v4", tmp_path), 9, "{}")
    line = _keytable.status_line(tmp_path, seg_root=tmp_path)
    assert "v4=9" in line
    assert "v6=none" in line


def test_status_line_no_seg_root_reads_data_dir(tmp_path, monkeypatch):
    """键表根不转手给段表(review-T24-r2 P3-1):不传 seg_root 时段表段读
    IP_RADAR_DATA_DIR,不读键表根——修复前实现把键表根转给段表,此测试
    行为红。"""
    from ipdb import _segtable

    other = tmp_path / "data"
    monkeypatch.setenv(_segtable.ENV_VAR, "1")
    monkeypatch.setenv("IP_RADAR_DATA_DIR", str(other))
    _stage(_segtable.table_base("v4", other), 3, "{}")
    _stage(_keytable.table_base(tmp_path), 9, '{"n_keys": 1}')
    line = _keytable.status_line(tmp_path)
    assert "v4=3" in line
    assert "v4=9" not in line
