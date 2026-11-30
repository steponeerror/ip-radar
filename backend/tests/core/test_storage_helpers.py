"""Storage-helper and base-source semantics tests (LMDB era).

needs_convert now lives in _lmdb (compares raw vs ptr mtime); the write_mmdb/
open_reader/rebuild_mmdb helpers were deleted with _mmdb.py — their contracts
live on in test_lmdb_helpers.py (rebuild_lmdb) and test_sidecar_atomicity.py.
"""
import os
from pathlib import Path

from conftest import build_lmdb
from ipdb._sources._lmdb import needs_convert


def test_needs_convert_respects_mtime(tmp_path):
    raw = tmp_path / "raw.csv"
    raw.write_text("8.8.8.0/24\n")
    base = tmp_path / "raw.csv.lmdb"
    ptr = tmp_path / "raw.csv.lmdb.ptr"
    assert needs_convert(raw, base) is True             # no ptr yet
    build_lmdb([("8.8.8.0/24", {"v": 1})], base)
    os.utime(ptr, (raw.stat().st_mtime + 100,) * 2)   # ptr strictly newer (deterministic)
    assert needs_convert(raw, base) is False
    os.utime(raw, (ptr.stat().st_mtime + 100,) * 2)   # raw strictly newer
    assert needs_convert(raw, base) is True


def test_needs_convert_respects_harvest_rev(tmp_path):
    """C2 物化谓词代码代腿(ADR 0009,issue #192)。

    判例两起同形:harvest 代码演进(滤码/良性断言)不动 csv mtime,
    旧谓词(ptr mtime≥raw 即跳)恒 False → 投影静默休眠
    (2026-10-10 csv 删改仪式 / 2026-10-25 benign②)。
    """
    from ipdb._sources._lmdb import HARVEST_REV, rev_path

    raw = tmp_path / "raw.csv"
    raw.write_text("8.8.8.0/24\n")
    base = tmp_path / "raw.csv.lmdb"
    ptr = tmp_path / "raw.csv.lmdb.ptr"
    build_lmdb([("8.8.8.0/24", {"v": 1})], base)
    os.utime(ptr, (raw.stat().st_mtime + 100,) * 2)        # mtime 全程收敛
    assert rev_path(base).read_text().strip() == str(HARVEST_REV)  # rebuild 必盖章
    assert needs_convert(raw, base) is False                # 戳匹配 + 收敛

    rev_path(base).unlink()                                 # 存量族形态:无 .rev
    assert needs_convert(raw, base) is True                 # → 不匹配,重建自愈

    rev_path(base).write_text(str(HARVEST_REV - 1))         # 代码代落后于常量
    assert needs_convert(raw, base) is True

    rev_path(base).write_text("2")                          # 手写旧戳(步 2 返工 4):
    # 不拿常量比常量——若有人把 HARVEST_REV 常量忘在 2,上一条断言恒真
    # 而这条照样红(M6 变异靶)。
    assert needs_convert(raw, base) is True

    rev_path(base).write_text(str(HARVEST_REV))             # 恢复匹配 → 不触发
    assert needs_convert(raw, base) is False


def test_registry_rebuild_ignition_on_rev_drift(tmp_path):
    """_needs_rebuild_of 触发车道必须与跳过判定同谓词:版本戳漂移单独
    即可点火(mtime 零变化),恢复匹配即熄火。"""
    from ipdb._registry import _needs_rebuild_of
    from ipdb._sources._lmdb import HARVEST_REV, rev_path

    raw = tmp_path / "raw.csv"
    raw.write_text("8.8.8.0/24\n")
    base = tmp_path / "raw.csv.lmdb"
    ptr = tmp_path / "raw.csv.lmdb.ptr"
    build_lmdb([("8.8.8.0/24", {"v": 1})], base)
    os.utime(ptr, (raw.stat().st_mtime + 100,) * 2)

    class _Src:  # 最小桩:_needs_rebuild_of 契约属性
        _path = raw
        _lmdb_base = base
        lmdb_backed = True

    assert _needs_rebuild_of(_Src()) is False             # 戳匹配 + 收敛
    rev_path(base).write_text(str(HARVEST_REV - 1))       # 仅代码代漂移
    assert _needs_rebuild_of(_Src()) is True              # 点火:零 mtime 变化
    rev_path(base).unlink()                               # 存量族无 .rev
    assert _needs_rebuild_of(_Src()) is True
    rev_path(base).write_text(str(HARVEST_REV))
    assert _needs_rebuild_of(_Src()) is False             # 熄火


def test_reload_leaves_prior_reader_to_refcount(tmp_path, monkeypatch):
    """rebuild() 不得显式 close 旧 reader(平行副本同此约定,见
    _source_base.Source.rebuild docstring):查询线程可能正握着旧 env 的
    在途 txn,close 是文档化段错误路径;rebuild 失败时 finally 里 close 的
    其实是现役 reader。旧 env 由 CPython 引用计数在末个 txn 结束后释放,
    旧 epoch 目录由 rebuild_lmdb 的 prune rmtree 清理(Linux fd 无碍)。
    """
    from ipdb._sources.ipinfo_lite import IPinfoLiteSource

    csv = tmp_path / "ipinfo_lite.csv"
    csv.write_text(
        "start_ip,end_ip,country,region,city,asn,as_name,as_domain\n"
        "8.8.8.0,8.8.8.255,US,CA,LA,AS15169,Google LLC,google.com\n")
    src = IPinfoLiteSource(data_dir=tmp_path)
    src.rebuild()
    assert src._reader is not None
    from types import SimpleNamespace
    closed = []
    prior = SimpleNamespace(close=lambda: closed.append(1))
    src._set_reader4(prior, src._pair4[1])

    # 族级增量(2026-10-14 收敛批):same-raw 的重复 rebuild 是已收敛
    # no-op(不动 reader);推进 raw mtime 模拟新下载,才会真正换纪元。
    os.utime(csv, (csv.stat().st_mtime + 100,) * 2)
    src.rebuild()                                          # double-buffer swap

    assert closed == [], "rebuild must not close the prior reader"
    assert src._reader is not prior, "new epoch reader must be swapped in"


def test_ip_range_uses_stored_cidr_not_tree_depth(tmp_path):
    """For nested CIDRs, ip_range must be the stored network key, not the
    search-tree node depth (which MMDB tightens when a child carves a parent).

    pytricia's get_key() returned the exact stored CIDR; get_with_prefix_len
    returns the tree-node depth, which diverges for nested ranges. Source
    query() must therefore read the stored CIDR from the value, not rebuild
    from prefix_len.
    """
    from ipdb._sources.ipinfo_lite import IPinfoLiteSource

    csv = tmp_path / "ipinfo_lite.csv"
    csv.write_text(
        "n,a,c,d,e,f,g,h\n"                              # 8-col header
        "1.2.0.0/16,x,US,x,x,AS1,Parent,parent.com\n"
        "1.2.3.0/24,x,US,x,x,AS2,Child,child.com\n")
    src = IPinfoLiteSource(data_dir=tmp_path)
    src.rebuild()
    r = src.query("1.2.4.5")                             # in /16, outside /24
    assert r["ip_range"] == "1.2.0.0/16", (
        f"expected stored /16, got {r.get('ip_range')!r} (tree-depth tightening bug)")


def test_base_iplist_reconverts_when_count_sidecar_missing(tmp_path):
    """_base IpListSource.rebuild() repopulates a missing .count sidecar."""
    from ipdb._sources._base import IpListSource
    from ipdb._sources._lmdb import count_path

    class _S(IpListSource):
        name, filename, fields = "t", "t.txt", ("is_malicious",)

    raw = tmp_path / "t.txt"
    raw.write_text("8.8.8.0/24\n1.2.3.0/24\n")
    src = _S(data_dir=tmp_path)
    assert src.rebuild() == 2
    count_path(tmp_path / "t.txt.lmdb").unlink()     # sidecar gone, mmdb fresh
    os.utime(raw, (src._mmdb_path.stat().st_mtime - 100,) * 2)
    assert src.rebuild() == 2, "_base should rebuild when .count missing"


def test_base_csv_reconverts_when_count_sidecar_missing(tmp_path):
    """Same self-heal via rebuild() for _base CsvSource."""
    from ipdb._sources._base import CsvSource
    from ipdb._sources._lmdb import count_path

    class _S(CsvSource):
        name, filename, fields = "c", "c.csv", ("is_malicious",)
        def parse_row(self, row):
            return {"_ip": row[0], "classification_type": "x", "verdict": "m"}

    raw = tmp_path / "c.csv"
    raw.write_text("1.2.3.4\n5.6.7.8\n")
    src = _S(data_dir=tmp_path)
    assert src.rebuild() == 2
    count_path(tmp_path / "c.csv.lmdb").unlink()
    os.utime(raw, (src._mmdb_path.stat().st_mtime - 100,) * 2)
    assert src.rebuild() == 2, "_base CsvSource should rebuild when .count missing"

def test_cn_isp_download_keeps_file_on_per_file_failure(tmp_path, monkeypatch):
    """SA-F1(A1/Task 3):单 feed 下载失败 → 旧文件字节级保留(旧实现
    unlink 会删旧好证据)、其余 feed 正常更新、失败名记 last_partial_failure
    (scheduler done-但-部分失败信号)。"""
    from ipdb._sources import cn_isp as mod
    from ipdb._sources.cn_isp import ChineseISPSource

    src = ChineseISPSource(data_dir=tmp_path)
    src._isp_dir.mkdir(parents=True, exist_ok=True)
    for name in mod._ISP_FILES:                       # pre-populate stale content
        (src._isp_dir / f"{name}.txt").write_text("1.2.3.0/24\n")
    fail_name = next(iter(mod._ISP_FILES))
    ok_name = next(n for n in mod._ISP_FILES if n != fail_name)

    class _StreamResp:
        # #497 第二张:传输改走 download_file(按 chunk_size 分块读到空),
        # 一次性全文 _Resp 会让分块循环死循环——流式桩(test_cn_isp 同款)。
        def __init__(self, b):
            self._b = b
            self._pos = 0
            self.headers = {}
        def read(self, n=-1):
            chunk = self._b[self._pos:] if n < 0 else self._b[self._pos:self._pos + n]
            self._pos += len(chunk)
            return chunk
        def geturl(self): return "https://ispip.clang.cn/x.txt"
        def __enter__(self): return self
        def __exit__(self, *a): return False

    def fake_urlopen(req, timeout=30):
        if fail_name in req.full_url:
            raise OSError("network blip")
        return _StreamResp(b"5.6.7.0/24\n")
    monkeypatch.setattr("urllib.request.urlopen", fake_urlopen)

    src.download()                                     # 部分失败不 raise
    assert (src._isp_dir / f"{fail_name}.txt").read_text() == "1.2.3.0/24\n", (
        "failed feed must keep the old file (evidence preservation, SA-F1)")
    assert (src._isp_dir / f"{ok_name}.txt").read_text() == "5.6.7.0/24\n"
    assert src.last_partial_failure == [fail_name]
