"""#1970:启动时对没有源认领的库目录打一行 WARNING(只报不删)。

判法口径见 ipdb._registry.orphan_store_dirs 的 docstring:数据目录一层
直下形如 `<base>.lmdb.<epoch>` / `<base>.strkeys.lmdb.<epoch>` /
`<base>.ptr` / `<base>.rev` 的条目,去后缀得的 base 名不在注册表任何
源的认领集合 → 孤儿。#1968 盘点的改名源(iptoasn → sapics_origin_asn)
旧库是典型。
"""
import logging

from ipdb import _registry as reg


class _StubSource:
    """只带 filename 的桩源:认领集合的输入面就这一个属性。"""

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
    (tmp_path / "foo.txt.ptr").write_text("7")  # 指针也是孤儿证据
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


def test_renamed_source_old_store_is_orphan(tmp_path):
    # #1968 典型:源改名(iptoasn → sapics_origin_asn)后旧库无人认领
    _mk_db(tmp_path, "iptoasn.csv.lmdb.3")
    orphans = reg.orphan_store_dirs(tmp_path, [_StubSource("sapics.csv")])
    assert [n for n, _ in orphans] == ["iptoasn.csv"]


def test_more_than_ten_truncated_to_ten(tmp_path, caplog):
    for i in range(12):
        _mk_db(tmp_path, f"orphan{i}.txt.lmdb.1")
    sources = []
    with caplog.at_level(logging.WARNING, logger="ipdb._registry"):
        reg.warn_orphan_stores(tmp_path, sources)
    expected = ", ".join(sorted(f"orphan{i}.txt" for i in range(12))[:10])
    msg = caplog.records[-1].getMessage()
    assert msg == (f"orphan stores: 12 dirs (~0 MiB) have no source in the "
                   f"registry and will not be rebuilt or cleaned: "
                   f"{expected}, +2 more")


def test_empty_dir_silent(tmp_path, caplog):
    with caplog.at_level(logging.WARNING, logger="ipdb._registry"):
        reg.warn_orphan_stores(tmp_path, [])
    assert not [r for r in caplog.records if r.levelno >= logging.WARNING]
