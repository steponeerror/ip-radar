"""T34 盘账本(只量)的测试:全部用 tmp_path 造目录,不碰真数据。

接缝(任务书 task-T34 §3.2 定死,T35 / T36 要 import):CATEGORIES 十个名字、
classify 判定顺序、measure_dir / ledger 的键名。人读输出只钉两个子串
(headroom= 与 residue: none),别的不写。
"""

import json
import os
import stat as statmod

from ipdb import _disk_ledger
from ipdb._disk_ledger import (
    CATEGORIES,
    classify,
    is_residue,
    ledger,
    main,
    measure_dir,
)


def _expected_totals(root):
    """独立用 os.scandir + os.lstat 算期望值,不抄实现的数字。

    口径同实现:字节 = st_blocks × 512 按 (st_dev, st_ino) 去重,目录 inode
    也计入,符号链接只计一项。返回 (bytes, entries, hardlinked_inodes)。
    """
    seen = set()
    multi = {}
    total = 0
    entries = 0
    stack = [root]
    while stack:
        d = stack.pop()
        for e in os.scandir(d):
            st = e.stat(follow_symlinks=False)
            entries += 1
            key = (st.st_dev, st.st_ino)
            if key not in seen:
                seen.add(key)
                total += st.st_blocks * 512
            if statmod.S_ISDIR(st.st_mode):
                stack.append(e.path)
            elif st.st_nlink > 1:
                multi[key] = multi.get(key, 0) + 1
    return total, entries, sum(1 for n in multi.values() if n > 1)


def test_classify_table():
    cases = [
        # (名字, 期望类别);正例取自数据目录顶层普查的真名
        ("threatfox.csv.lmdb.3", "source_v4"),
        ("threatfox.csv.lmdb.ptr", "source_v4"),
        ("reportedip.csv.v6.lmdb.2", "source_v6"),
        ("dbip_city.csv.gz.lmdb.flat.3", "flat"),
        ("dbip_city.csv.gz.lmdb.flat.ptr", "flat"),
        ("netapi_domains.jsonl.strkeys.lmdb.1", "strkeys"),
        ("netapi_domains.jsonl.strkeys.lmdb.ptr", "strkeys"),
        ("segtable.v4.1", "segtable"),
        ("segtable.v4.ptr", "segtable"),
        ("segtable.v4.buckets-tmp", "segtable"),
        ("keytable.keys.1", "keytable"),
        ("hash-retention", "hash_retention"),
        ("eval", "eval"),
        ("ops", "ops"),
        ("geolite_city.mmdb", "raw"),
        ("gate", "raw"),
        ("auth.db", "raw"),
        ("source_state.json", "raw"),
        # 负例:前缀不能糊 match;flat 先于 v6
        ("segtablex.v4.1", "raw"),
        ("foo.v6.lmdb.flat.1", "flat"),
    ]
    for name, want in cases:
        assert classify(name) == want, name


def test_is_residue():
    assert is_residue("threatfox.csv.lmdb.4.new.123/data.mdb")
    assert is_residue("x.lmdb.cmp")
    assert is_residue("as-org2info.txt.gz.tmp")
    assert is_residue("segtable.v4.buckets-tmp/buckets/b0000.u32")
    assert is_residue("keytable.keys.ptr.new.77")
    assert not is_residue("threatfox.csv.lmdb.4/data.mdb")
    assert not is_residue("x.tmpdir")
    assert not is_residue("a.newest")


def test_measure_bytes_are_allocated_and_deduped(tmp_path):
    for i in range(3):
        (tmp_path / f"f{i}.bin").write_bytes(b"x" * 100)
    os.link(tmp_path / "f0.bin", tmp_path / "hard.bin")
    m = measure_dir(tmp_path)
    want_bytes, want_entries, want_multi = _expected_totals(tmp_path)
    assert m["bytes"] == want_bytes
    assert m["hardlinked_inodes"] == want_multi == 1
    assert m["entries"] == want_entries


def test_categories_sum_to_total(tmp_path):
    (tmp_path / "a.lmdb.1").mkdir()
    (tmp_path / "a.lmdb.1" / "data.mdb").write_bytes(b"v4")
    (tmp_path / "b.v6.lmdb.2").mkdir()
    (tmp_path / "b.v6.lmdb.2" / "data.mdb").write_bytes(b"v6")
    (tmp_path / "c.lmdb.flat.1").mkdir()
    (tmp_path / "c.lmdb.flat.1" / "data.mdb").write_bytes(b"flat")
    (tmp_path / "d.strkeys.lmdb.1").mkdir()
    (tmp_path / "d.strkeys.lmdb.1" / "data.mdb").write_bytes(b"sk")
    (tmp_path / "segtable.v4.1").write_bytes(b"seg")
    (tmp_path / "keytable.keys.1").write_bytes(b"kt")
    (tmp_path / "hash-retention").mkdir()
    (tmp_path / "hash-retention" / "x.data").write_bytes(b"hr")
    (tmp_path / "eval").mkdir()
    (tmp_path / "eval" / "y.json").write_bytes(b"ev")
    (tmp_path / "ops").mkdir()
    (tmp_path / "ops" / "z.txt").write_bytes(b"op")
    (tmp_path / "auth.db").write_bytes(b"raw")
    m = measure_dir(tmp_path)
    assert set(m["categories"]) == set(CATEGORIES)
    for cat, row in m["categories"].items():
        assert row["bytes"] > 0, cat
    assert sum(r["bytes"] for r in m["categories"].values()) == m["bytes"]
    assert sum(r["entries"] for r in m["categories"].values()) == m["entries"]


def test_top_level_name_decides_category(tmp_path):
    (tmp_path / "eval" / "monthly").mkdir(parents=True)
    (tmp_path / "eval" / "monthly" / "mirror-manifest.json").write_bytes(b"m")
    (tmp_path / "hash-retention" / "ab").mkdir(parents=True)
    (tmp_path / "hash-retention" / "ab" / "cd.data").write_bytes(b"c")
    m = measure_dir(tmp_path)
    assert m["categories"]["eval"]["entries"] == 3
    assert m["categories"]["hash_retention"]["entries"] == 3


def test_residue_listed_with_top(tmp_path):
    (tmp_path / "x.lmdb.4.new.123").mkdir()
    (tmp_path / "x.lmdb.4.new.123" / "data.mdb").write_bytes(b"r" * 100)
    (tmp_path / "segtable.v4.buckets-tmp").mkdir()
    (tmp_path / "segtable.v4.buckets-tmp" / "buckets").mkdir()
    (tmp_path / "segtable.v4.buckets-tmp" / "buckets" / "b0000.u32").write_bytes(b"b" * 200)
    (tmp_path / "y.lmdb.cmp").mkdir()
    (tmp_path / "y.lmdb.cmp" / "data.mdb").write_bytes(b"y" * 300)
    (tmp_path / "z.csv.tmp").write_bytes(b"z" * 400)
    m = measure_dir(tmp_path)
    assert m["residue"]["entries"] == 4
    assert m["residue"]["bytes"] > 0
    top = m["residue"]["top"]
    sizes = [t["bytes"] for t in top]
    assert sizes == sorted(sizes, reverse=True)
    paths = {t["path"] for t in top}
    assert "z.csv.tmp" in paths
    for t in top:
        assert not t["path"].startswith("/")
    # 残留不是第十一类:同时算进它顶层名对应的类别
    assert m["categories"]["source_v4"]["bytes"] > 0
    assert m["categories"]["segtable"]["bytes"] > 0
    assert m["categories"]["raw"]["bytes"] > 0


def test_symlink_not_followed(tmp_path, tmp_path_factory):
    big = tmp_path_factory.mktemp("outside") / "big.bin"
    big.write_bytes(b"B" * 65536)
    os.symlink(big, tmp_path / "link.bin")
    m = measure_dir(tmp_path)
    # conftest 的 autouse 夹具在 tmp_path 里建 data/ 目录,期望值照独立口径算;
    # 期望字节 < 65536 证明链接指向的大文件没被跟进去
    want_bytes, want_entries, _ = _expected_totals(tmp_path)
    assert m["bytes"] == want_bytes < 65536
    assert m["entries"] == want_entries >= 1  # 链接本身算一项


def test_ledger_headroom_and_fs(tmp_path):
    (tmp_path / "a.bin").write_bytes(b"a" * 10)
    r = ledger(tmp_path, limit_bytes=4096)
    assert r["bytes"] > 0
    assert r["ratio"] == r["bytes"] / 4096
    assert r["headroom_bytes"] == 4096 - r["bytes"]
    assert r["headroom_bytes"] < 0
    assert r["fs_total_bytes"] >= r["fs_used_bytes"] > 0
    for key in ("limit_bytes", "root", "generated_at"):
        assert key in r


def test_main_json_and_missing_dir(tmp_path, capsys):
    (tmp_path / "a.lmdb.1").mkdir()
    (tmp_path / "a.lmdb.1" / "data.mdb").write_bytes(b"a")
    assert main(["--json", "--data-dir", str(tmp_path)]) == 0
    out = json.loads(capsys.readouterr().out)
    assert set(out["categories"]) == set(CATEGORIES)
    assert main(["--data-dir", str(tmp_path / "nope")]) == 2
    capsys.readouterr()
    assert main(["--data-dir", str(tmp_path)]) == 0
    human = capsys.readouterr().out
    assert "headroom=" in human
    assert "residue: none" in human


def test_read_only(tmp_path):
    (tmp_path / "sub").mkdir()
    (tmp_path / "sub" / "a.bin").write_bytes(b"a")
    before = set(tmp_path.rglob("*"))
    ledger(tmp_path)
    assert set(tmp_path.rglob("*")) == before
