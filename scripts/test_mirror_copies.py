"""mirror_copies.py 的测试(夹具 = tmp_path 里手工造的迷你数据目录 + sources.json,不 import 注册表)。"""

import json
import os

import mirror_copies


def make_data(d):
    """造迷你数据目录:foo.csv(声明源)、bar.csv / bar.csv.gz(测最长归主)、qux.txt(无声明)。"""
    (d / "foo.csv").write_bytes(b"x" * 100)
    (d / "foo.csv.lmdb.2").mkdir()
    (d / "foo.csv.lmdb.2" / "data.mdb").write_bytes(b"a" * 200)
    (d / "foo.csv.lmdb.ptr").write_text("2")
    (d / "foo.csv.lmdb.1").mkdir()
    (d / "foo.csv.lmdb.1" / "data.mdb").write_bytes(b"b" * 300)
    (d / "foo.csv.lmdb.count").write_text("7")
    (d / "foo.csv.v6.lmdb.2").mkdir()
    (d / "foo.csv.v6.lmdb.2" / "data.mdb").write_bytes(b"c" * 400)
    (d / "foo.csv.v6.lmdb.ptr").write_text("2")
    (d / "foo.csv.lmdb.flat.1").mkdir()
    (d / "foo.csv.lmdb.flat.1" / "data.mdb").write_bytes(b"d" * 500)
    (d / "foo.csv.strkeys.lmdb.1").mkdir()
    (d / "foo.csv.strkeys.lmdb.1" / "data.mdb").write_bytes(b"e" * 600)
    (d / "foo.csv.lmdb.3.new.123").mkdir()
    (d / "foo.csv.lmdb.3.new.123" / "data.mdb").write_bytes(b"f" * 700)
    (d / "bar.csv").write_bytes(b"g" * 10)
    (d / "bar.csv.gz.lmdb.1").mkdir()
    (d / "bar.csv.gz.lmdb.1" / "data.mdb").write_bytes(b"h" * 20)
    (d / "qux.txt").write_bytes(b"i" * 30)


def make_sources_json(tmp, d):
    sources = [
        {"name": "foo", "filename": "foo.csv", "republishes": ["tor_exits"],
         "derived": False, "disabled": False},
        {"name": "bargz", "filename": "bar.csv.gz", "republishes": [],
         "derived": True, "disabled": False},
        {"name": "qux", "filename": "qux.txt", "republishes": [],
         "derived": False, "disabled": False},
    ]
    sj = tmp / "sources.json"
    sj.write_text(json.dumps(sources))
    return sj


def test_owner_of_prefers_longest_filename():
    names = ["bar.csv", "bar.csv.gz", "foo.csv"]
    assert mirror_copies.owner_of("bar.csv.gz.lmdb.1", names) == "bar.csv.gz"
    assert mirror_copies.owner_of("bar.csv.lmdb.1", names) == "bar.csv"
    assert mirror_copies.owner_of("other.lmdb.1", names) is None


def test_classify_kinds(tmp_path):
    d = tmp_path / "data"
    d.mkdir()
    make_data(d)
    assert mirror_copies.classify("foo.csv", "foo.csv", "2") == "raw"
    assert mirror_copies.classify("foo.csv.lmdb.2", "foo.csv", "2") == "epoch_current"
    assert mirror_copies.classify("foo.csv.lmdb.1", "foo.csv", "2") == "epoch_old"
    assert mirror_copies.classify("foo.csv.v6.lmdb.2", "foo.csv", "2") == "epoch_current"
    assert mirror_copies.classify("foo.csv.lmdb.count", "foo.csv", "2") == "sidecar"
    assert mirror_copies.classify("foo.csv.lmdb.flat.1", "foo.csv", "2") == "flat"
    assert mirror_copies.classify("foo.csv.strkeys.lmdb.1", "foo.csv", "2") == "strkeys"
    assert mirror_copies.classify("foo.csv.lmdb.3.new.123", "foo.csv", "2") == "residue"
    # ptr 缺 → 所有纪元目录记 epoch_old
    assert mirror_copies.classify("foo.csv.lmdb.2", "foo.csv", None) == "epoch_old"
    # 扁平暂存 <base>.flat.<n>.new.<pid> 归 residue,不被 flat 分支吃掉(P3-3)
    assert mirror_copies.classify("foo.csv.lmdb.flat.1.new.42", "foo.csv", "2") == "residue"
    assert mirror_copies.classify("foo.csv.lmdb.4.new.7", "foo.csv", "2") == "residue"
    # v6 暂存 .v6.lmdb.<纪元>.new.<pid> 也归 residue(P3-新1/#2318;r2)
    assert mirror_copies.classify("foo.csv.v6.lmdb.2.new.42", "foo.csv", "2") == "residue"


def test_read_ptr(tmp_path):
    d = tmp_path / "data"
    d.mkdir()
    (d / "foo.csv.lmdb.ptr").write_text("2\n")
    assert mirror_copies.read_ptr(d, "foo.csv") == "2"
    assert mirror_copies.read_ptr(d, "nope.csv") is None


def test_volume_rows_only_declared_or_derived(tmp_path):
    d = tmp_path / "data"
    d.mkdir()
    make_data(d)
    sj = make_sources_json(tmp_path, d)
    sources = json.loads(sj.read_text())
    entries = sorted(p.name for p in d.iterdir())
    rows = mirror_copies.volume_rows(sources, entries, d)
    names = [r["name"] for r in rows]
    assert "qux" not in names
    assert set(names) == {"foo", "bargz"}
    assert rows == sorted(rows, key=lambda r: -r["total_bytes"])
    foo = next(r for r in rows if r["name"] == "foo")
    assert foo["republishes"] == ["tor_exits"]
    blk = lambda rel: mirror_copies._entry_bytes(d / rel)[0]
    assert foo["kinds"]["epoch_old"] == blk("foo.csv.lmdb.1")
    assert foo["kinds"]["epoch_current"] == blk("foo.csv.lmdb.2") + blk("foo.csv.v6.lmdb.2")
    assert foo["kinds"]["residue"] == blk("foo.csv.lmdb.3.new.123")
    assert foo["ptr_epoch"] == "2"
    assert foo["total_bytes"] == sum(foo["kinds"].values())


def test_volume_rows_disabled_flag(tmp_path):
    d = tmp_path / "data"
    d.mkdir()
    (d / "dis.csv").write_bytes(b"x" * 50)
    sources = [{"name": "dis", "filename": "dis.csv", "republishes": ["a"],
                "derived": False, "disabled": True}]
    rows = mirror_copies.volume_rows(sources, ["dis.csv"], d)
    assert len(rows) == 1 and rows[0]["disabled"] is True


def test_entry_bytes_counts_allocated_and_dedups_inodes(tmp_path):
    a = tmp_path / "a.bin"
    b = tmp_path / "b.bin"
    a.write_bytes(b"z" * 4096)
    os.link(a, b)
    sub = tmp_path / "sub"
    sub.mkdir()
    (sub / "c.bin").write_bytes(b"z" * 4096)
    total, files = mirror_copies._entry_bytes(tmp_path)
    assert files == 3  # 硬链接算两个文件项
    blocks_a = a.stat().st_blocks * 512
    blocks_c = (sub / "c.bin").stat().st_blocks * 512
    assert total == blocks_a + blocks_c  # a/b 同 inode 只算一次
    # 共享 seen:跨两次调用同 inode 只计一次(P2-2)
    seen: set = set()
    t1, _ = mirror_copies._entry_bytes(a, seen)
    t2, _ = mirror_copies._entry_bytes(b, seen)
    assert t1 == blocks_a and t2 == 0


def test_offvolume_mirrors_dedups_across_targets(tmp_path):
    """两个镜像目录共享硬链接文件 → 合计只计一次(P2-2)。"""
    repo = tmp_path / "repo"
    dev = tmp_path / "dev"
    m1 = dev / "a-mirror"
    m2 = dev / "b-mirror"
    m1.mkdir(parents=True)
    m2.mkdir(parents=True)
    f = m1 / "shared.bin"
    f.write_bytes(b"q" * 4096)
    os.link(f, m2 / "shared.bin")
    rows = mirror_copies.offvolume_mirrors(dev, repo)
    assert sum(r["bytes"] for r in rows) == f.stat().st_blocks * 512


def test_offvolume_monthly_manifest(tmp_path):
    """月轮 manifest:读 files/bytes/epoch、坏 JSON 静默跳过、按 mtime 从旧到新排(P2-7)。

    优先找 <data-dir>/eval/monthly/(P2-5),仓路径回退。apparent 行不计入合计(P2-1)。
    """
    repo = tmp_path / "repo"
    dev = tmp_path / "dev"
    dev.mkdir()
    d = tmp_path / "data"
    d.mkdir()
    monthly = d / "eval" / "monthly"
    monthly.mkdir(parents=True)
    (monthly / "mirror-manifest.json").write_text('{"files": 5, "bytes": 12345, "epoch": "7"}')
    oldmirror = dev / "old-mirror"
    oldmirror.mkdir()
    (oldmirror / "f.bin").write_bytes(b"x" * 100)
    os.utime(oldmirror, (1_000_000_000, 1_000_000_000))  # 目录与子文件 mtime 都拨老
    os.utime(oldmirror / "f.bin", (1_000_000_000, 1_000_000_000))  # _dir_mtime 取顶层最新含子文件
    rows = mirror_copies.offvolume_mirrors(dev, repo, d)
    assert len(rows) == 2
    assert rows[0]["path"] == str(oldmirror)  # 旧 mtime 在前
    man = rows[1]
    assert man["entries"] == 5 and man["bytes"] == 12345
    assert man["apparent"] is True  # 清单记录值,不计入卷外合计(P2-1)
    assert "epoch=7" in man["note"]
    rep = mirror_copies.report([], rows, data_dir=d)
    assert rep["offvolume_total_bytes"] == (oldmirror / "f.bin").stat().st_blocks * 512  # 只加目录行
    assert rep["offvolume_manifest_bytes"] == 12345
    # 仓路径回退:data-dir 下没有,找 <repo>/backend/data/...
    fallback = repo / "backend" / "data" / "eval" / "monthly"
    fallback.mkdir(parents=True)
    (fallback / "mirror-manifest.json").write_text('{"files": 1, "bytes": 2, "epoch": "1"}')
    (monthly / "mirror-manifest.json").unlink()
    rows2 = mirror_copies.offvolume_mirrors(dev, repo, d)
    assert any(r["path"] == str(fallback / "mirror-manifest.json") for r in rows2)
    # 坏 JSON 静默跳过
    (fallback / "mirror-manifest.json").write_text("not json")
    rows3 = mirror_copies.offvolume_mirrors(dev, repo, d)
    assert not any("mirror-manifest.json" in r["path"] for r in rows3)


def test_offvolume_mirrors_finds_keep_and_manifest(tmp_path):
    repo = tmp_path / "repo"
    dev = tmp_path / "dev"
    (repo / ".eval-prod-data" / "x").mkdir(parents=True)
    (repo / ".eval-prod-data" / "x" / "f.bin").write_bytes(b"k" * 100)
    (repo / ".eval-prod-data" / "a.lmdb.ptr").write_text("1")
    (dev / "9-mirror").mkdir(parents=True)
    (dev / "9-mirror" / "KEEP").write_text("")
    (dev / "9-mirror" / "f.bin").write_bytes(b"m" * 200)
    (dev / "x-mirror-20261224.manifest.txt").write_bytes(b"n" * 300)
    (dev / "2278-ticket" / "mirror").mkdir(parents=True)
    (dev / "2278-ticket" / "mirror" / "f.bin").write_bytes(b"o" * 64)
    rows = mirror_copies.offvolume_mirrors(dev, repo)
    by_path = {r["path"]: r for r in rows}
    assert len(rows) == 4
    assert by_path[str(dev / "2278-ticket" / "mirror")]["bytes"] > 0
    assert by_path[str(repo / ".eval-prod-data")]["keep"] is False
    assert by_path[str(repo / ".eval-prod-data")]["ptr_count"] == 1
    assert by_path[str(dev / "9-mirror")]["keep"] is True
    assert by_path[str(dev / "x-mirror-20261224.manifest.txt")]["bytes"] == 300


def test_cli_json_and_markdown(tmp_path, capsys):
    d = tmp_path / "data"
    d.mkdir()
    make_data(d)
    dev = tmp_path / "dev"
    dev.mkdir()
    repo = tmp_path / "repo"  # 不指主检出:开发机上不扫真实 .eval-prod-data(P2-6)
    repo.mkdir()
    sj = make_sources_json(tmp_path, d)
    rc = mirror_copies.main(["--data-dir", str(d), "--dev-root", str(dev),
                             "--sources-json", str(sj), "--json"], repo=str(repo))
    assert rc == 0
    rep = json.loads(capsys.readouterr().out)
    for key in ("generated_at", "data_dir", "volume_rows", "volume_total_bytes",
                "offvolume_mirrors", "offvolume_total_bytes", "offvolume_manifest_bytes",
                "sources_scanned", "entries_scanned"):
        assert key in rep
    out = tmp_path / "x.md"
    rc = mirror_copies.main(["--data-dir", str(d), "--dev-root", str(dev),
                             "--sources-json", str(sj), "--out", str(out)], repo=str(repo))
    assert rc == 0
    text = out.read_text()
    assert "卷内转载副本" in text and "卷外整卷镜像" in text
    # 列数对齐:表 1 每个数据行的 | 数 == 表头的 | 数(P1-1)
    sec = text.split("## 卷内转载副本", 1)[1].split("## 卷外整卷镜像", 1)[0]
    table = [ln for ln in sec.splitlines() if ln.startswith("|")]
    assert len(table) >= 3
    assert all(ln.count("|") == table[0].count("|") for ln in table), table
    rc = mirror_copies.main(["--data-dir", str(tmp_path / "nope"), "--dev-root", str(dev),
                             "--sources-json", str(sj)], repo=str(repo))
    assert rc == 2
