"""#1970:启动时对没有源认领的库目录打一行 WARNING(只报不删)。

判法口径见 ipdb._registry.orphan_store_dirs 的 docstring:数据目录一层
直下形如 `<filename><族 base 后缀>(<纪元>/sidecar 尾巴)` 的条目,用
`_purge_removed_source._reverse_residue_entry` 逆推回源 filename
(review-1976 P0-1:自写正则把 `known.txt.lmdb.ptr` 判成 base
`known.txt.lmdb`,现役源每个指针都成假孤儿——故改抄 #1799 的逆推判法)。
base 名不在认领集合(`guard_filenames()`,接 `LiveSetEmpty` 回落
`registered_filenames()`;许可停用源 `_LICENSE_DISABLED` 不算认领,
review-1976 P2-1 口径)→ 孤儿。#1968 盘点的撤源残留(#1845 撤出
iptoasn)旧库是典型。
"""
import logging

from ipdb import _registry as reg


class _StubSource:
    """只带 filename/name 的桩源:认领集合的输入面就这两个属性。"""

    def __init__(self, filename):
        self.filename = filename
        self.name = filename


def _mk_db(root, name):
    d = root / name
    d.mkdir(parents=True)
    (d / "data.mdb").write_bytes(b"x" * 16)
    return d


def test_orphan_dir_reported_claimed_not(tmp_path, caplog):
    _mk_db(tmp_path, "foo.txt.lmdb.7")          # 无源认领 → 孤儿
    _mk_db(tmp_path, "known.txt.lmdb.3")        # 有源认领 → 不报
    _mk_db(tmp_path, "known.txt.v6.lmdb.1")     # v6 族认领 → 不报
    _mk_db(tmp_path, "known.txt.strkeys.lmdb.2")  # 键库认领 → 不报
    # 指针挂在族 base 上,真实形状是 <filename>.lmdb.ptr(review-1976
    # P1-1:旧用例的 foo.txt.ptr 是生产上不存在的形状,P0 从这条缝漏掉)
    (tmp_path / "foo.txt.lmdb.ptr").write_text("7")
    (tmp_path / "unrelated.json").write_text("{}")  # 非库形态 → 不看
    sources = [_StubSource("known.txt")]
    orphans = reg.orphan_store_dirs(tmp_path, sources)
    assert [n for n, _ in orphans] == ["foo.txt"]
    with caplog.at_level(logging.WARNING, logger="ipdb._registry"):
        reg.warn_orphan_stores(tmp_path, sources)
    warn = [r for r in caplog.records
            if r.levelno == logging.WARNING and "orphan stores" in r.message]
    assert len(warn) == 1
    msg = warn[0].getMessage()
    assert "foo.txt" in msg
    assert "known.txt" not in msg
    assert "will not be rebuilt or cleaned" in msg


def test_active_source_real_sidecars_not_orphans(tmp_path, caplog):
    # review-1976 P1-1 ①:现役源的真实散件形状——指针/代戳挂在族 base
    # 上(`.ptr` / `.rev` / `.count`),改前每个 `.ptr` 都被判孤儿(红)。
    for name in ("known.txt.lmdb.ptr", "known.txt.lmdb.rev",
                 "known.txt.v6.lmdb.ptr", "known.txt.strkeys.lmdb.ptr",
                 "known.txt.lmdb.count"):
        (tmp_path / name).write_text("1")
    sources = [_StubSource("known.txt")]
    assert reg.orphan_store_dirs(tmp_path, sources) == []
    with caplog.at_level(logging.WARNING, logger="ipdb._registry"):
        reg.warn_orphan_stores(tmp_path, sources)
    assert not [r for r in caplog.records if r.levelno >= logging.WARNING]


def test_roster_all_sources_claim_their_families(tmp_path):
    # review-1976 P1-1 ②:名册级——default.sources() 全表逐源造齐四件
    # (v4 纪元 / v6 纪元 / strkeys 纪元 / 主指针),一个孤儿都不许出。
    # 许可停用源(greensnow / ip2proxy,_LICENSE_DISABLED)按 P2-1 口径
    # 不算认领、故意排除在本名册外——它们报孤儿是 test_e1 的职责。
    roster = [s for s in reg.default.sources()
              if getattr(s, "name", None) not in reg._LICENSE_DISABLED]
    assert roster, "registry must not be empty"
    for s in roster:
        fn = getattr(s, "filename", None)
        assert isinstance(fn, str) and fn, f"bad filename on {s!r}"
        _mk_db(tmp_path, f"{fn}.lmdb.1")
        _mk_db(tmp_path, f"{fn}.v6.lmdb.1")
        _mk_db(tmp_path, f"{fn}.strkeys.lmdb.1")
        (tmp_path / f"{fn}.lmdb.ptr").write_text("1")
    assert reg.orphan_store_dirs(tmp_path, list(roster)) == []


def test_e1_four_families(tmp_path):
    # review-1976 P1-1 ③:E-1 盘点(dev/mem-budget/1866e/run-20261224/
    # orphan-lists.txt)的四族推演——8 个 base 目录 + 主指针,期望输出
    # 恰好 4 族:撤源残留(ip-to-asn.tsv、protonvpn.csv)+ 许可停用源
    # (greensnow.txt、ip2proxy_px2.csv;P2-1 口径:停用源不会被重建,
    # "will not be rebuilt or cleaned" 对它们成立,不算认领)。
    bases = ["greensnow.txt", "ip-to-asn.tsv", "ip2proxy_px2.csv",
             "protonvpn.csv"]
    for b in bases:
        _mk_db(tmp_path, f"{b}.lmdb.231")
        _mk_db(tmp_path, f"{b}.v6.lmdb.224")
        (tmp_path / f"{b}.lmdb.ptr").write_text("3")
    orphans = reg.orphan_store_dirs(tmp_path)
    assert [n for n, _ in orphans] == sorted(bases)


def test_purged_source_old_store_is_orphan(tmp_path):
    # #1968 典型:撤源残留(#1845 撤出 iptoasn)后旧库无人认领
    _mk_db(tmp_path, "ip-to-asn.tsv.lmdb.3")
    (tmp_path / "ip-to-asn.tsv.lmdb.ptr").write_text("3")
    orphans = reg.orphan_store_dirs(tmp_path, [_StubSource("sapics.csv")])
    assert [n for n, _ in orphans] == ["ip-to-asn.tsv"]


def test_more_than_ten_truncated_to_ten(tmp_path, caplog):
    for i in range(12):
        _mk_db(tmp_path, f"orphan{i}.txt.lmdb.1")
    sources = []
    with caplog.at_level(logging.WARNING, logger="ipdb._registry"):
        reg.warn_orphan_stores(tmp_path, sources)
    expected = ", ".join(sorted(f"orphan{i}.txt" for i in range(12))[:10])
    msg = caplog.records[-1].getMessage()
    # review-1976-r2 P2-1:文案按「会不会被重建」说——greensnow /
    # ip2proxy 仍在注册表里,"no source in the registry" 对它们不成立。
    assert msg == (f"orphan stores: 12 stores (~0 MiB) have no source that "
                   f"will rebuild them (removed source or license-disabled) "
                   f"and will not be rebuilt or cleaned: "
                   f"{expected}, +2 more")


def test_exception_does_not_block_startup(tmp_path, caplog):
    # review-1976-r2 P3-3 ①:orphan_store_dirs 本身抛异常时,外层兜底
    # 记一行 skipped,不往外抛(启动路径不能挡)。
    import unittest.mock
    with unittest.mock.patch.object(
            reg, "orphan_store_dirs", side_effect=RuntimeError("boom")):
        reg.warn_orphan_stores(tmp_path, [])
    msgs = [r.getMessage() for r in caplog.records
            if r.levelno >= logging.WARNING]
    assert len(msgs) == 1 and "orphan store check skipped" in msgs[0]


def test_live_set_empty_falls_back_without_raising(tmp_path, caplog):
    # review-1976-r2 P3-3 ②:guard_filenames 抛 LiveSetEmpty 时,缺省
    # 路径回落(仓内源静态解析 ∪ 注册表,review-1976-r2 P3-1)不抛;
    # 注册表源仍算认领,不报孤儿。
    import unittest.mock
    from ipdb import _purge_removed_source as purge
    fn = reg.default.sources()[0].filename
    _mk_db(tmp_path, f"{fn}.lmdb.1")
    with unittest.mock.patch.object(
            purge, "guard_filenames", side_effect=purge.LiveSetEmpty("x")):
        with caplog.at_level(logging.WARNING, logger="ipdb._registry"):
            found = reg.orphan_store_dirs(tmp_path)
    assert found == []
    assert not [r for r in caplog.records if r.levelno >= logging.WARNING]


def test_empty_claim_set_refuses_to_report(tmp_path, caplog):
    # review-1976-r2 P3-2:缺省路径认领集合为空 = 源发现整批出问题,
    # 宁拒勿报——WARNING 记 skipped,不把全部库报成孤儿。
    import unittest.mock
    from ipdb import _purge_removed_source as purge
    _mk_db(tmp_path, "sapics.csv.lmdb.1")
    with unittest.mock.patch.object(
            purge, "guard_filenames", return_value=frozenset()):
        with caplog.at_level(logging.WARNING, logger="ipdb._registry"):
            reg.warn_orphan_stores(tmp_path)
    msgs = [r.getMessage() for r in caplog.records
            if r.levelno >= logging.WARNING]
    assert len(msgs) == 1
    assert "orphan store check skipped" in msgs[0]
    assert "sapics.csv" not in msgs[0]


def test_empty_dir_silent(tmp_path, caplog):
    with caplog.at_level(logging.WARNING, logger="ipdb._registry"):
        reg.warn_orphan_stores(tmp_path, [])
    assert not [r for r in caplog.records if r.levelno >= logging.WARNING]
