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
    也计入;符号链接与特殊文件只计一项、不计字节(链接自身的块数随文件
    系统变,期望值不假设它)。硬链接按路径出现次数计(与实现同款),不用
    st_nlink(那会把目录的天然 nlink 和账外链接也算进来)。返回
    (bytes, entries, hardlinked_inodes)。
    """
    seen = set()
    path_counts = {}
    total = 0
    entries = 0
    stack = [root]
    while stack:
        d = stack.pop()
        for e in os.scandir(d):
            st = e.stat(follow_symlinks=False)
            entries += 1
            regular_or_dir = statmod.S_ISREG(st.st_mode) or statmod.S_ISDIR(st.st_mode)
            if statmod.S_ISLNK(st.st_mode) or not regular_or_dir:
                continue
            key = (st.st_dev, st.st_ino)
            path_counts[key] = path_counts.get(key, 0) + 1
            if key not in seen:
                seen.add(key)
                total += st.st_blocks * 512
            if statmod.S_ISDIR(st.st_mode):
                stack.append(e.path)
    return total, entries, sum(1 for n in path_counts.values() if n > 1)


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


def test_symlink_bytes_not_counted(tmp_path):
    # 钉子:加一个符号链接,字节不变、项数加一——不假设链接自身占几块
    # (ext4 长目标链接占一块,tmpfs 占 0,期望值都不能写死)
    (tmp_path / "f.bin").write_bytes(b"F" * 100)
    before = measure_dir(tmp_path)
    os.symlink(tmp_path / "f.bin", tmp_path / "link.bin")
    after = measure_dir(tmp_path)
    assert after["bytes"] == before["bytes"]
    assert after["entries"] == before["entries"] + 1


def test_unmeasured_reported_and_exit_nonzero(tmp_path, capsys, monkeypatch):
    # 量不到的路径不许静默吞:unmeasured 带路径与错误原文,main 退 2
    # (退码对齐 _disk_tier 的 2 = 量失败约定)
    sub = tmp_path / "sub.lmdb.1"
    sub.mkdir()
    (sub / "data.mdb").write_bytes(b"d")
    (tmp_path / "ok.bin").write_bytes(b"o")
    real_scandir = os.scandir

    def fake_scandir(path):
        if str(path) == str(sub):
            raise PermissionError(13, "Permission denied", str(path))
        return real_scandir(path)

    monkeypatch.setattr(os, "scandir", fake_scandir)
    m = measure_dir(tmp_path)
    assert len(m["unmeasured"]) == 1
    assert m["unmeasured"][0]["path"] == "sub.lmdb.1"
    assert "Permission denied" in m["unmeasured"][0]["error"]
    assert main(["--json", "--data-dir", str(tmp_path)]) == 2
    out = json.loads(capsys.readouterr().out)
    assert out["complete"] is False  # complete 在 ledger / main 的 JSON 上
    assert out["unmeasured"][0]["path"] == "sub.lmdb.1"
    monkeypatch.setattr(os, "scandir", real_scandir)
    assert main(["--data-dir", str(tmp_path)]) == 0
    human = capsys.readouterr().out
    assert "unmeasured" not in human


def test_unmeasured_listed_in_human_output(tmp_path, capsys, monkeypatch):
    # 人读输出末尾要列出量不到的路径(有缺口时退 2 已由上一条钉死)
    sub = tmp_path / "sub.lmdb.1"
    sub.mkdir()
    real_scandir = os.scandir

    def fake_scandir(path):
        if str(path) == str(sub):
            raise PermissionError(13, "Permission denied", str(path))
        return real_scandir(path)

    monkeypatch.setattr(os, "scandir", fake_scandir)
    assert main(["--data-dir", str(tmp_path)]) == 2
    human = capsys.readouterr().out
    assert "sub.lmdb.1" in human
    assert "Permission denied" in human


def test_limit_gib_must_be_positive(tmp_path):
    # --limit-gib 0 / 负数在 argparse 校验拦下,退 2 不带 traceback(#623 同款)
    assert main(["--data-dir", str(tmp_path), "--limit-gib", "0"]) == 2
    assert main(["--data-dir", str(tmp_path), "--limit-gib", "-1"]) == 2


def test_ledger_headroom_and_fs(tmp_path):
    (tmp_path / "a.bin").write_bytes(b"a" * 10)
    (tmp_path / "b.bin").write_bytes(b"b" * 10)  # 不依赖 conftest 夹具目录凑块数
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

    def snapshot():
        return {(str(p), p.stat().st_size, p.stat().st_mtime_ns)
                for p in tmp_path.rglob("*")}

    before = snapshot()
    ledger(tmp_path)
    assert snapshot() == before
