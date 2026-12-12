"""#1043 H2:哈希留档接入点、失败语义、启动播种。

钉什么(设计稿 §9.2 用例 10/14/15 + 变异 M5/M6):
- iter_rows 流式遍历证据索引:迭代器、跳过反查子库登记项与坏行、
  同键多行连续产出;
- 哈希过滤与 _revindex.key_type_of 同口径(四种标准写法进,其余不进);
- rebuild_with_keys 在 staged.commit() 之后归档(用例 10):首轮建档、
  同纪元幂等、跨纪元 rounds 推进;
- 失败语义(用例 14):留档失败不挡源重建,三痕迹(日志 ERROR /
  _lag.json / /api/db-status warnings),恢复补课 + 跨纪元 WARNING;
- /api/db-status warnings 按 allowed 收窄,私源名不出海;
- 锁被占(RetentionBusy)不挡重建、_lag.json 走独立短锁立即落盘;
- 启动播种(用例 15):无归档记录且有证据索引纪元的带键源各归档一次,
  重启幂等;空目录零写盘;
- lifespan 起停播种线程、无线程异常泄漏;
- 流式归档内存增量 < 32 MB(红线 64 MB 的 2 倍余量,假源读数);
- ransomware_live 形状的 STIX 源哈希行归档(复用其夹具)。

全部 fake/stub、零网络、零私名 patch(桩经公开参数 store=/root=/
round_at=/sources= 注入);测试目录全用 tmp_path 或测试态 data_dir,
不碰真实数据与 .eval-gate-mirror。
"""
import inspect
import json
import logging
import os
from datetime import datetime, timezone
from pathlib import Path

import lmdb
import pytest

import ipdb._revindex as _revindex
from ipdb import _strkeys
from ipdb._hashretention import (
    RetentionStore,
    archive_source_keys,
    clear_lag,
    default_root,
    lag_warning_line,
    read_lag,
    record_lag,
)
from ipdb._hashretention._index import exclusive
from ipdb._hashretention._layout import (
    lag_path,
    meta_path,
)
from ipdb._hashretention._store import status
from ipdb._sources import _lmdb as _db
from tests.core.test_strkeys import _Ev, _FakeSrc, _RebuildingSrc


FIXED_NOW = datetime(2026, 12, 12, 12, 0, 0, tzinfo=timezone.utc)


ROWS = [
    # 2 条 md5 哈希 + 1 条域名
    ("md5:" + "a" * 32, _Ev({"classification_type": "c2-server",
                             "verdict": "malicious", "marker": "h1"})),
    ("md5:" + "b" * 32, _Ev({"classification_type": "c2-server",
                             "verdict": "malicious", "marker": "h2"})),
    ("evil.example", _Ev({"classification_type": "c2-server",
                          "verdict": "malicious", "marker": "d1"})),
]


def _commit_store(src):
    """stage_keys + commit:不经 rebuild_with_keys 建一个已提交键库
    (模拟上线前已有证据索引的源,用例 15 用)。"""
    staged = _strkeys.stage_keys(src)
    assert staged is not None
    staged.commit()
    return staged


# ── iter_rows(#1043 H2 接入面)──────────────────────────────

def test_iter_rows_streams_and_skips_revindex_and_bad_rows(tmp_path,
                                                            monkeypatch,
                                                            caplog):
    """迭代器产出 (键, 证据行):反查子库登记项(非 37 字节)与坏 JSON 行
    跳过并打汇总 WARNING,同一键多行连续产出。"""
    src = _FakeSrc(tmp_path, ROWS + [("evil.example", _Ev({"marker": "E2"}))])
    monkeypatch.setenv(_revindex.SWITCH_ENV, "1")   # 建反查索引 → 主库多一条登记项
    _commit_store(src)
    monkeypatch.delenv(_revindex.SWITCH_ENV)

    # 手工塞一条坏 JSON 行(37 字节合法键形,值解不了)
    epoch = _db.read_ptr(_strkeys.keys_base(src))
    env_dir = _db.env_dir(_strkeys.keys_base(src), epoch)
    env = lmdb.open(str(env_dir), subdir=True, writemap=False, max_dbs=1)
    try:
        with env.begin(write=True) as txn:
            txn.put(b"\x11" * 32 + b"\x00" + b"\x00\x00\x00\x63",
                    b"{not json")
    finally:
        env.close()

    it = _strkeys.iter_rows(_strkeys.keys_base(src))
    assert inspect.isgenerator(it)
    with caplog.at_level(logging.WARNING, logger="ipdb._strkeys"):
        out = list(it)
    keys = [k for k, _e in out]
    assert set(keys) == {"md5:" + "a" * 32, "md5:" + "b" * 32, "evil.example"}
    # 同键多行连续产出(evil.example 两条相邻:首末次出现位置差 1)
    assert keys.count("evil.example") == 2
    first = keys.index("evil.example")
    last = len(keys) - 1 - keys[::-1].index("evil.example")
    assert last - first == 1
    ev0 = dict(out[0][1])
    assert ev0["classification_type"] == "c2-server"
    assert any("bad row(s) skipped" in r.message for r in caplog.records)


def test_hash_filter_matches_key_type_of(tmp_path):
    """哈希判定与 key_type_of 同口径:四种标准写法进留档,大写非规范、
    域名、URL 不进(§0.2(b) 已核实的等价性)。"""
    rows = [
        ("md5:" + "a" * 32, _Ev({"v": 1})),
        ("sha1:" + "b" * 40, _Ev({"v": 1})),
        ("sha256:" + "c" * 64, _Ev({"v": 1})),
        ("sha512:" + "d" * 128, _Ev({"v": 1})),
        # 非标准写法:key_type_of 返回 None,不进留档
        ("MD5:" + "e" * 32, _Ev({"v": 1})),
        ("md5:" + "F" * 32, _Ev({"v": 1})),
        ("plainhashnoprefix" + "0" * 48, _Ev({"v": 1})),
        ("evil.example", _Ev({"v": 1})),
        ("https://evil.example/payload.exe", _Ev({"v": 1})),
    ]
    src = _FakeSrc(tmp_path, rows)
    _commit_store(src)               # 先建已提交证据索引(归档入口的入口条件)
    root = tmp_path / "hash-retention"
    rep = archive_source_keys(src, root=root,
                              round_at=FIXED_NOW)
    assert rep is not None
    assert rep.rows == 4
    # 证据索引里四型都在(域名/URL 行也在库里),只有哈希行进原始文件
    raw_files = list((root / "raw").rglob("*.jsonl.gz"))
    assert raw_files, "raw file missing"
    import gzip
    lines = gzip.decompress(raw_files[0].read_bytes()).decode("utf-8").splitlines()
    ks = sorted(json.loads(l)["k"] for l in lines)
    assert ks == ["md5:" + "a" * 32, "sha1:" + "b" * 40,
                  "sha256:" + "c" * 64, "sha512:" + "d" * 128]
