"""证据索引三型条数与状态(#1002):keys_meta.json 记录件与 keys_status。

钉什么(一个用例只钉一件事):
- 写入与往返:commit 在 rename 前把 keys_meta.json 刷进暂存纪元目录
  (变异 M1:注释掉 write_keys_meta 调用 → 往返与 ok 态用例红),三型
  计数 = stage_keys 收行时按 _revindex.key_type_of 数(单一权威判法,
  变异 M2:数错 → 三型用例红);反查索引开关关着照样写;下一纪元提交
  后旧纪元连记录件一起被 prune;abort 不动旧 ptr / 旧记录件;
- 状态判定(keys_status,变异 M3:签名比较反转 → ok/lagging 用例红):
  not_built(无 ptr)/ ok / lagging(内容变、仅 mtime 变都算)/ 旧纪元
  无记录件 unknown 不打 WARNING / 记录件损坏 unknown 打 WARNING /
  原始文件被删 unknown 但保留真实三格 / 目录源任一文件变即 lagging /
  key_type_of 认不出的键不炸不塞型;
- 写记录件失败(OSError)不挡数据切换:commit 照常、WARNING 一条、
  keys_status 如实 unknown;
- API 形状与零影响:带键源顶层多 keys 五格且 reverse_index / 
  health.key_rows 原样;非带键源序列化后 dict 与 JSON 字符串都不含
  "keys" / "reverse_index" 键(响应字节不变红线)。

全部 fake/stub,零网络。
"""
import json
import logging
import os
import re
from pathlib import Path

import pytest

from ipdb import _strkeys
from ipdb._api_models import SourceInfoOut
from ipdb._registry import Registry
from ipdb._source_base import Source
from ipdb._sources import _lmdb

MD5 = "md5:d41d8cd98f00b204e9800998ecf8427e"
SHA1 = "sha1:da39a3ee5e6b4b0d3255bfef95601890afd80709"
SHA256 = "sha256:" + "e3b0" * 16
SHA512 = "sha512:" + "cf83" * 32
DOMAIN = "evil.example"
URL = "http://evil.example/p"

# 三型齐:domain 2(同键两行)+ url 1 + hash 4(四种算法)= 7 行。
ROWS = [(DOMAIN, {"marker": "d1"}), (DOMAIN, {"marker": "d2"}),
        (URL, {"marker": "u"}), (MD5, {"marker": "m"}),
        (SHA1, {"marker": "s1"}), (SHA256, {"marker": "s256"}),
        (SHA512, {"marker": "s512"})]
COUNTS = {"domain": 2, "url": 1, "hash": 4}


class _Ev:
    """Evidence 同构最小桩(to_dict 形状,照 test_strkeys.py)。"""

    def __init__(self, d):
        self._d = d

    def to_dict(self):
        return dict(self._d)


class _FakeSrc:
    """最小源桩:stage_keys / keys_status 用到的面齐了。"""

    name = "fakekeys"
    filename = "fake.csv"
    has_keys = True

    def __init__(self, data_dir, rows=ROWS):
        self._data_dir = Path(data_dir)
        self._path = self._data_dir / self.filename
        self._path.write_text("1.2.3.4\n")      # 原始文件(签名对象)
        self.rows = [(k, _Ev(d)) for k, d in rows]

    def _data_files(self):
        return [self._path]

    def harvest_keys(self):
        yield from self.rows


class _DirSrc(_FakeSrc):
    """目录型源桩:_data_files 返回两个文件,任一更新都该判 lagging。"""

    name = "fakedirsrc"
    filename = "part1.csv"

    def __init__(self, data_dir, rows=ROWS):
        self._data_dir = Path(data_dir)
        self._path = self._data_dir / self.filename
        self._path.write_text("1.2.3.4\n")
        self._part2 = self._data_dir / "part2.csv"
        self._part2.write_text("5.6.7.8\n")
        self.rows = [(k, _Ev(d)) for k, d in rows]

    def _data_files(self):
        return [self._path, self._part2]


def _meta_path(src) -> Path:
    base = _strkeys.keys_base(src)
    epoch = _lmdb.read_ptr(base)
    assert epoch is not None
    return _lmdb.env_dir(base, epoch) / _strkeys.KEYS_META_NAME


def _build(src):
    staged = _strkeys.stage_keys(src)
    assert staged is not None
    staged.commit()
    return staged


# ── 写入与往返 ──────────────────────────────────────────

def test_meta_written_on_commit_roundtrip(tmp_path):
    src = _FakeSrc(tmp_path)
    staged = _build(src)
    meta = json.loads(_meta_path(src).read_text(encoding="utf-8"))
    assert meta["format"] == 1
    assert meta["counts"] == COUNTS
    assert meta["total"] == staged.n_keys == 7
    cp = _lmdb.count_path(_strkeys.keys_base(src))
    assert int(cp.read_text().strip()) == 7
    assert re.fullmatch(r"\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}Z", meta["built_at"])
    assert meta["raw_sig"] == [{"name": "fake.csv",
                                "size": len("1.2.3.4\n"),
                                "mtime_ns": src._path.stat().st_mtime_ns}]


def test_second_epoch_prunes_old_meta(tmp_path):
    src = _FakeSrc(tmp_path)
    _build(src)
    base = _strkeys.keys_base(src)
    old_epoch = _lmdb.read_ptr(base)
    src._path.write_text("9.9.9.9\n")
    _build(src)
    new_epoch = _lmdb.read_ptr(base)
    assert new_epoch == old_epoch + 1
    # 旧纪元目录连同旧 keys_meta.json 一起被清理
    assert not _lmdb.env_dir(base, old_epoch).exists()
    assert _meta_path(src).exists()


def test_reverse_index_disabled_still_counts(tmp_path, monkeypatch):
    monkeypatch.setenv("IP_RADAR_KEY_REVERSE_INDEX", "0")
    src = _FakeSrc(tmp_path)
    _build(src)
    meta = json.loads(_meta_path(src).read_text(encoding="utf-8"))
    assert meta["counts"] == COUNTS
    assert meta["total"] == 7


def test_abort_keeps_old_ptr_and_meta(tmp_path):
    src = _FakeSrc(tmp_path)
    _build(src)
    base = _strkeys.keys_base(src)
    ptr_before = _lmdb.read_ptr(base)
    meta_before = _meta_path(src).read_text(encoding="utf-8")
    staged = _strkeys.stage_keys(src)
    staged.abort()
    assert _lmdb.read_ptr(base) == ptr_before
    assert _meta_path(src).read_text(encoding="utf-8") == meta_before


# ── 状态判定 ────────────────────────────────────────────

def test_status_not_built(tmp_path):
    src = _FakeSrc(tmp_path)          # 没提交过,无 ptr
    st = _strkeys.keys_status(src)
    assert st == {"status": "not_built", "epoch": None, "built_at": None,
                  "total": None, "counts": None}


def test_status_ok_after_build(tmp_path):
    src = _FakeSrc(tmp_path)
    _build(src)
    st = _strkeys.keys_status(src)
    assert st["status"] == "ok"
    assert st["epoch"] == _lmdb.read_ptr(_strkeys.keys_base(src))
    assert st["built_at"] is not None
    assert st["total"] == 7
    assert st["counts"] == COUNTS


def test_content_change_lagging_then_ok(tmp_path):
    src = _FakeSrc(tmp_path)
    _build(src)
    src._path.write_text("1.2.3.4\n1.2.3.5\n")     # size 变
    assert _strkeys.keys_status(src)["status"] == "lagging"
    _build(src)                                     # 再次重建 → 追上
    assert _strkeys.keys_status(src)["status"] == "ok"


def test_mtime_only_change_lagging(tmp_path):
    src = _FakeSrc(tmp_path)
    _build(src)
    os.utime(src._path, (1000000, 1000000))        # 内容不变,只改 mtime
    assert _strkeys.keys_status(src)["status"] == "lagging"


def test_old_epoch_unknown_no_warning(tmp_path, caplog):
    src = _FakeSrc(tmp_path)
    _build(src)
    _meta_path(src).unlink()                        # 本功能上线前的老纪元
    with caplog.at_level(logging.WARNING, logger="ipdb._strkeys"):
        st = _strkeys.keys_status(src)
    assert st["status"] == "unknown"
    assert st["epoch"] == _lmdb.read_ptr(_strkeys.keys_base(src))
    assert st["counts"] is None and st["built_at"] is None and st["total"] is None
    assert not any(r.levelno == logging.WARNING for r in caplog.records)


@pytest.mark.parametrize("bad", ["not json{", '{"format": 1}'])
def test_corrupt_meta_warns(tmp_path, caplog, bad):
    src = _FakeSrc(tmp_path)
    _build(src)
    _meta_path(src).write_text(bad, encoding="utf-8")
    with caplog.at_level(logging.WARNING, logger="ipdb._strkeys"):
        st = _strkeys.keys_status(src)
    assert st["status"] == "unknown"
    assert st["counts"] is None
    assert any(r.levelno == logging.WARNING for r in caplog.records)


def test_raw_file_deleted_unknown_keeps_counts(tmp_path):
    src = _FakeSrc(tmp_path)
    _build(src)
    src._path.unlink()
    st = _strkeys.keys_status(src)
    # 不误报 lagging:原始文件没了 = 无法比对,如实 unknown
    assert st["status"] == "unknown"
    assert st["counts"] == COUNTS
    assert st["built_at"] is not None
    assert st["total"] == 7


def test_status_probe_exception_reports_unknown(tmp_path, monkeypatch, caplog):
    """主会话补钉:探状态时出了没预料到的异常,要如实报「查不清」
    (unknown),不能冒充「没建」(not_built)——没建是一句关于事实的话,
    查不清不是。"""
    src = _FakeSrc(tmp_path)
    _build(src)

    def _boom(base):
        raise RuntimeError("disk went away")

    monkeypatch.setattr(_strkeys, "read_keys_meta", _boom)
    with caplog.at_level(logging.WARNING, logger="ipdb._strkeys"):
        st = _strkeys.keys_status(src)
    assert st == {"status": "unknown", "epoch": None, "built_at": None,
                  "total": None, "counts": None}
    assert any(r.levelno == logging.WARNING and "status probe failed" in r.getMessage()
               for r in caplog.records)


def test_dir_source_any_file_change_lagging(tmp_path):
    src = _DirSrc(tmp_path)
    _build(src)
    os.utime(src._part2, (1000000, 1000000))       # 任一文件更新即落后
    assert _strkeys.keys_status(src)["status"] == "lagging"
    _build(src)
    assert _strkeys.keys_status(src)["status"] == "ok"


def test_unrecognizable_keys_not_counted_but_total_honest(tmp_path):
    rows = [(DOMAIN, {"marker": "d"}), ("!! bad", {"marker": "x"})]
    src = _FakeSrc(tmp_path, rows)
    staged = _strkeys.stage_keys(src)               # 不抛
    assert staged is not None
    staged.commit()
    meta = json.loads(_meta_path(src).read_text(encoding="utf-8"))
    assert meta["total"] == staged.n_keys == 2
    assert meta["counts"] == {"domain": 1, "url": 0, "hash": 0}
    assert sum(meta["counts"].values()) == 1        # 非标准串不塞进三型


# ── 写记录件失败不挡数据切换 ─────────────────────────────

def test_write_keys_meta_oserror_does_not_block_commit(tmp_path, caplog,
                                                       monkeypatch):
    src = _FakeSrc(tmp_path)
    _build(src)
    base = _strkeys.keys_base(src)
    old_epoch = _lmdb.read_ptr(base)
    calls = {"n": 0}

    def _boom(env_dir, meta):
        calls["n"] += 1
        raise OSError("disk on fire")

    monkeypatch.setattr(_strkeys, "write_keys_meta", _boom)
    src._path.write_text("1.2.3.4\n1.2.3.5\n")
    with caplog.at_level(logging.WARNING, logger="ipdb._strkeys"):
        _build(src)                                 # 提交照常完成
    assert _lmdb.read_ptr(base) == old_epoch + 1
    assert _strkeys.read_rows(base, DOMAIN) != []
    assert calls["n"] == 1
    assert any(r.levelno == logging.WARNING for r in caplog.records)
    st = _strkeys.keys_status(src)
    assert st["status"] == "unknown"                # 如实报,不猜数字


# ── API 形状与非带键源零影响 ────────────────────────────

class _KeyedSource(Source):
    name = "keyedsrc"
    filename = "keyedsrc.csv"
    url = ""
    category = "threat"
    fields = ("marker",)
    has_keys = True

    def __init__(self, data_dir, keys=ROWS):
        super().__init__(Path(data_dir))
        self._path.write_text("1.2.3.4\n")
        self.keys = [(k, _Ev(d)) for k, d in keys]

    def harvest(self):
        return iter(())

    def harvest_keys(self):
        yield from self.keys


class _PlainSource(Source):
    name = "plainsrc"
    filename = "plainsrc.csv"
    url = ""
    category = "threat"
    fields = ("marker",)          # has_keys 缺省 False

    def __init__(self, data_dir):
        super().__init__(Path(data_dir))
        self._path.write_text("1.2.3.4\n")


def test_source_info_keys_shape_and_non_keyed_untouched(tmp_path):
    (tmp_path / "k").mkdir()
    (tmp_path / "p").mkdir()
    keyed_src = _KeyedSource(tmp_path / "k")
    plain_src = _PlainSource(tmp_path / "p")
    _build(keyed_src)                    # 先建键库,keys_status 才有 ok 可言
    reg = Registry(sources=[keyed_src, plain_src])

    info = reg.source_info(keyed_src)
    assert info["keys"]["status"] == "ok"
    assert set(info["keys"].keys()) == {"status", "epoch", "built_at",
                                        "total", "counts"}
    assert info["keys"]["counts"] == COUNTS
    assert info["reverse_index"] in ("built", "not_built")
    assert info["health"]["key_rows"] == 7          # 既有口径原样

    out = SourceInfoOut.model_validate(info).model_dump()
    assert out["keys"]["total"] == 7
    assert out["keys"]["counts"]["hash"] == 4

    # 非带键源:dict 与 JSON 字符串都不含 keys / reverse_index 键
    plain_info = reg.source_info(plain_src)
    plain_out = SourceInfoOut.model_validate(plain_info).model_dump()
    assert "keys" not in plain_out
    assert "reverse_index" not in plain_out
    assert '"keys"' not in SourceInfoOut.model_validate(plain_info).model_dump_json()
