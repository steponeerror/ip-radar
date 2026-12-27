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
import routers.sources as sources_router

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
    key_types = ("domain", "url", "hash")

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


_GOOD_META = {"format": 1, "total": 7, "built_at": "2026-12-01T06:00:00Z",
              "counts": dict(COUNTS),
              "raw_sig": [{"name": "fake.csv", "size": 8, "mtime_ns": 1}]}


@pytest.mark.parametrize("bad", [
    "not json{",
    '{"format": 1}',
    # 修批 P1-1 三组漏网:缺 raw_sig 键(原先 keys_status 里 KeyError,
    # 丢纪元号还打误导性的 status probe failed)/ raw_sig 元素不合法
    # (签名比较恒不等 → 损坏被静默报成落后一轮)/ 三类之和 > total
    # (数学上不可能,页面显示自相矛盾数字)。
    json.dumps({k: v for k, v in _GOOD_META.items() if k != "raw_sig"}),
    json.dumps({**_GOOD_META, "raw_sig": [123]}),
    json.dumps({**_GOOD_META, "total": 1}),
    # 复审 P2-1 补的漏网:format 不收 bool / 浮点(True==1、1.0==1);
    # raw_sig 空清单(写侧不会产出)与元素缺键({"name"} / 缺 mtime_ns)
    # 原先滑过校验,签名比较恒不等,坏记录被静默报成「落后一轮」。
    json.dumps({**_GOOD_META, "format": True}),
    json.dumps({**_GOOD_META, "format": 1.0}),
    json.dumps({**_GOOD_META, "raw_sig": []}),
    json.dumps({**_GOOD_META, "raw_sig": [{"name": "fake.csv"}]}),
    json.dumps({**_GOOD_META, "raw_sig": [{"name": "fake.csv", "size": 8}]}),
    json.dumps({**_GOOD_META,
                "raw_sig": [{"name": "fake.csv", "size": True,
                             "mtime_ns": 1}]}),
    json.dumps({**_GOOD_META,
                "raw_sig": [{"name": "fake.csv", "size": -1,
                             "mtime_ns": 1}]}),
    json.dumps({**_GOOD_META,
                "raw_sig": [{"name": "fake.csv", "size": None,
                             "mtime_ns": 1}]}),
])
def test_corrupt_meta_warns(tmp_path, caplog, bad):
    src = _FakeSrc(tmp_path)
    _build(src)
    _meta_path(src).write_text(bad, encoding="utf-8")
    with caplog.at_level(logging.WARNING, logger="ipdb._strkeys"):
        st = _strkeys.keys_status(src)
    assert st["status"] == "unknown"
    assert st["epoch"] == _lmdb.read_ptr(_strkeys.keys_base(src))  # 纪元号不丢
    assert st["counts"] is None
    # JSON 能解析的坏记录走「结构校验警告」,不是误导性的「探状态失败」
    # (P1-1:原先缺 raw_sig 键走 KeyError 兑底,打的是 status probe failed);
    # 纯坏 JSON 走 unreadable 路径(复审 P2-2:else 分支补上,原先第一参
    # 跳过断言,把 read_keys_meta 的警告删光这条也照绿)。
    if bad.startswith("{"):
        assert any(r.levelno == logging.WARNING
                   and "failed structure check" in r.getMessage()
                   for r in caplog.records)
    else:
        assert any(r.levelno == logging.WARNING
                   and "meta file unreadable" in r.getMessage()
                   for r in caplog.records)
    assert not any("status probe failed" in r.getMessage()
                   for r in caplog.records)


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
    key_types = ("domain", "url", "hash")  # #1371 守卫:has_keys=True 必须声明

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

    # #1371:键类型声明在顶层(不在 keys 块内),= 声明原序
    assert info["key_types"] == list(keyed_src.key_types)
    assert out["key_types"] == list(_KeyedSource.key_types)

    # 非带键源:dict 与 JSON 字符串都不含 keys / reverse_index / key_types 键
    plain_info = reg.source_info(plain_src)
    plain_out = SourceInfoOut.model_validate(plain_info).model_dump()
    assert "keys" not in plain_out
    assert "reverse_index" not in plain_out
    assert "key_types" not in plain_out
    assert '"keys"' not in SourceInfoOut.model_validate(plain_info).model_dump_json()
    assert '"key_types"' not in SourceInfoOut.model_validate(plain_info).model_dump_json()


# ── 修批(#1002 评审 P1-1/P2-1/P2-2 + 备忘两条)─────────

def test_keys_status_broken_source_reports_unknown_not_raise():
    """P2-1:keys_base 在 try 里——源对象缺 _data_dir 的读取面也会炸,
    统一走 unknown 兑底(keys_status「绝不让 /api/sources 500」契约)。
    变异②(keys_base 挪回 try 外)本用例红:AttributeError 直接抛出。"""
    class _Broken:
        name = "brokensrc"
        has_keys = True
        key_types = ("domain", "url", "hash")
        # 故意不建 _data_dir / filename

    st = _strkeys.keys_status(_Broken())
    assert st == {"status": "unknown", "epoch": None, "built_at": None,
                  "total": None, "counts": None}


def test_write_keys_meta_oserror_removes_half_written_tmp(tmp_path, caplog):
    """P2-2:写记录件失败要删半截临时件——不然它随暂存目录 rename 一起
    变成现役纪元目录里的垃圾文件。变异③(去掉 unlink)本用例红。
    注入方式:把暂存纪元目录里的 keys_meta.json 占成目录,os.replace
    对目录必抛 OSError(IsADirectoryError),而 _write_staged 已真写出
    半截临时件——不添新私有名 patch(补丁计数闸基线只能降,#557)。"""
    src = _FakeSrc(tmp_path)
    _build(src)
    base = _strkeys.keys_base(src)
    old_epoch = _lmdb.read_ptr(base)
    staged = _strkeys.stage_keys(src)
    (staged.staging / _strkeys.KEYS_META_NAME).mkdir()   # 让 replace 必炸
    src._path.write_text("1.2.3.4\n1.2.3.5\n")
    with caplog.at_level(logging.WARNING, logger="ipdb._strkeys"):
        staged.commit()                    # 提交照常完成(OSError 被吞)
    assert _lmdb.read_ptr(base) == old_epoch + 1
    epoch_dir = _lmdb.env_dir(base, _lmdb.read_ptr(base))
    assert list(epoch_dir.glob("keys_meta.json.new.*")) == []
    assert any(r.levelno == logging.WARNING for r in caplog.records)


def test_read_keys_meta_follows_ptr_switch_mid_read(tmp_path, monkeypatch):
    """备忘①:首轮读到 FileNotFoundError 且 .ptr 已换到新纪元 → 跟新
    纪元重读一轮成功(纪元切换瞬间的防误报协议,read_keys_meta 内注释
    所钉;这里补一条直接钉住第二读成功的用例)。"""
    src = _FakeSrc(tmp_path)
    _build(src)
    base = _strkeys.keys_base(src)
    e1 = _lmdb.read_ptr(base)
    src._path.write_text("1.2.3.4\n1.2.3.5\n")
    _build(src)
    e2 = _lmdb.read_ptr(base)
    assert e2 == e1 + 1
    # 第一次查 ptr 还回旧纪元(此刻旧纪元目录已被 prune,记录件必缺);
    # 重查 ptr 见新纪元 → 第二轮读新记录件成功。
    ptrs = iter([e1, e2])
    monkeypatch.setattr(_lmdb, "read_ptr", lambda _b: next(ptrs))
    epoch, meta = _strkeys.read_keys_meta(base)
    assert epoch == e2
    assert meta is not None and meta["total"] == 7


def test_write_keys_meta_non_oserror_propagates_and_ptr_stays(tmp_path,
                                                              monkeypatch):
    """备忘②:写记录件抛非 OSError(如 TypeError)不被吞——commit 只兜
    OSError,其他异常照常上抛且 .ptr 不切(暂存目录没 rename,数据没
    变,不留下半提交状态)。"""
    src = _FakeSrc(tmp_path)
    _build(src)
    base = _strkeys.keys_base(src)
    ptr_before = _lmdb.read_ptr(base)

    def _boom(env_dir, meta):
        raise TypeError("not my day")

    monkeypatch.setattr(_strkeys, "write_keys_meta", _boom)
    src._path.write_text("1.2.3.4\n1.2.3.5\n")
    with pytest.raises(TypeError):
        _strkeys.stage_keys(src).commit()
    assert _lmdb.read_ptr(base) == ptr_before


def _stub_keyed_source():
    """带键源桩(P2-3):与 _registry.source_info / SourceInfoOut 同构,
    keys 五格 + counts 键序按接口约定钉死。"""
    return {
        "name": "keyedsrc", "enabled": True, "category": "threat",
        "archetype": "offline", "fields": ["domain"], "reliability": 0.5,
        "authoritative_for": [], "classification_type": None, "url": None,
        "private": False, "stale_days": 7,
        "health": {"name": "keyedsrc", "loaded": True, "record_count": 0,
                   "last_updated": None, "is_stale": False, "covered_ips": 0,
                   "covered_v6_nets": 0, "error": None},
        "reverse_index": "built",
        "keys": {"status": "ok", "epoch": 3,
                 "built_at": "2026-12-01T06:00:00Z", "total": 10,
                 "counts": {"domain": 6, "url": 3, "hash": 1}},
    }


def _stub_plain_source():
    """普通 IP 源桩:无 keys / reverse_index 块。"""
    return {
        "name": "plainsrc", "enabled": True, "category": "geo_asn",
        "archetype": "offline", "fields": ["country"], "reliability": 0.5,
        "authoritative_for": [], "classification_type": None, "url": None,
        "private": False, "stale_days": 7,
        "health": {"name": "plainsrc", "loaded": True, "record_count": 1,
                   "last_updated": None, "is_stale": False, "covered_ips": 0,
                   "covered_v6_nets": 0, "error": None},
    }


def test_sources_routes_keys_block_shape(monkeypatch, client_as_admin):
    """P2-3:接口层钉 keys 块形状——GET 与 PATCH 同构(前端按同一形状
    读两处),键序固定五格 + counts 固定 domain/url/hash;普通源原始
    JSON 文本不含 "keys"(响应字节不变红线)。只钉接口形状,不改生产
    代码。"""
    import main

    monkeypatch.setattr(sources_router, "list_sources", lambda: [_stub_keyed_source()])
    monkeypatch.setattr(sources_router, "read_overview", lambda: [])
    resp = client_as_admin.get("/api/sources")
    assert resp.status_code == 200
    item = resp.json()[0]
    assert list(item["keys"].keys()) == ["status", "epoch", "built_at",
                                         "total", "counts"]
    assert list(item["keys"]["counts"].keys()) == ["domain", "url", "hash"]

    monkeypatch.setattr(sources_router, "list_sources", lambda: [_stub_plain_source()])
    resp_plain = client_as_admin.get("/api/sources")
    assert resp_plain.status_code == 200
    assert '"keys"' not in resp_plain.text

    keyed = _stub_keyed_source()
    monkeypatch.setattr(sources_router, "set_source_enabled",
                        lambda name, enabled: keyed)
    resp_patch = client_as_admin.patch("/api/sources/keyedsrc",
                                       json={"enabled": False})
    assert resp_patch.status_code == 200
    assert resp_patch.json()["keys"] == item["keys"]
