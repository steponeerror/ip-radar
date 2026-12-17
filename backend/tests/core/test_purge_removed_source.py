"""撤源清盘脚本用例(工单 #1326):apply 全清 / dry-run 不删 / 不存在源名
静默 / 非法源名拒绝 / 隔壁源字节级原样(清单+大小+mtime)/ 符号链接只断
链接 / CLI 用法。删除范围 = 精确名加固定后缀,邻居必须带「前缀通配就会
被误删」的名字来钉住。"""
import os

import pytest

from ipdb._purge_removed_source import (
    main,
    purge_removed_source,
    purge_targets,
)


def make_family(root, name):
    """按生产布局造一个源的残留:raw + IP/v6/strkeys 三族纪元目录 + 全套
    sidecar(布局 = SourceBase.__init__ 与 _strkeys.keys_base 的契约)。"""
    (root / name).write_bytes(b"raw-bytes")
    for suffix in (".lmdb", ".v6.lmdb", ".strkeys.lmdb"):
        base = name + suffix
        (root / f"{base}.11").mkdir()
        (root / f"{base}.11" / "data.mdb").write_bytes(b"x" * 64)
        (root / f"{base}.ptr").write_text("11")
        (root / f"{base}.count").write_text("1171")
        (root / f"{base}.cov").write_text("1171")
        (root / f"{base}.disjoint").write_text("11 1")
        (root / f"{base}.rev").write_text("2")
        (root / f"{base}.plens").write_text("11 32")


def snapshot(root):
    """邻居源的字节级指纹:相对路径 → (存在, 大小, mtime 纳秒) 三元组。"""
    out = {}
    for dirpath, _dirs, files in os.walk(root):
        for fn in files:
            p = os.path.join(dirpath, fn)
            st = os.stat(p)
            out[os.path.relpath(p, root)] = (
                True, st.st_size, st.st_mtime_ns)
    return out


# 22 = 1 raw + 三族各 7(1 纪元目录 + 6 sidecar)。
EXPECTED_ENTRIES = 22


def test_apply_purges_whole_family(tmp_path):
    make_family(tmp_path, "sblam")
    targets = purge_removed_source("sblam", tmp_path, apply=True)
    # 22 个条目 = 1 raw + 三族(IP/v6/strkeys)各 7(1 纪元目录 + 6 sidecar);
    # 生产 sblam 残留 13 个是旧布局(无 strkeys 族与 .plens)的形状。
    assert len(targets) == EXPECTED_ENTRIES
    assert purge_targets("sblam", tmp_path) == []
    assert not any(tmp_path.glob("sblam*"))


def test_dry_run_deletes_nothing(tmp_path):
    make_family(tmp_path, "sblam")
    before = snapshot(tmp_path)
    targets = purge_removed_source("sblam", tmp_path, apply=False)
    assert len(targets) == EXPECTED_ENTRIES
    assert snapshot(tmp_path) == before


def test_missing_source_is_silent(tmp_path):
    assert purge_removed_source("never_existed", tmp_path, apply=True) == []
    assert purge_targets("never_existed", tmp_path) == []


@pytest.mark.parametrize("bad", [
    "../escape", "a/b", "a b", "..", "",              # 原有形态
    " sblam.csv", "sblam.csv ",                        # 前后空白
    "tweetfeed.csv..", "..hidden.csv",                 # '..' 开头段
    ".", "...",                                        # 纯点段
    "tweetfeed.csv.lmdb", "raw.lmdb.ptr",              # 以族/sidecar 后缀结尾
])
def test_invalid_name_rejected(tmp_path, bad):
    make_family(tmp_path, "sblam")
    with pytest.raises(ValueError):
        purge_removed_source(bad, tmp_path, apply=True)
    assert snapshot(tmp_path)  # 什么都没动(邻居还在)


@pytest.mark.parametrize("good", ["tweetfeed.csv", "tor-exit-addresses.txt",
                                  "ip-to-asn.tsv", "myip_ms", "firehol"])
def test_dotted_and_dashed_names_accepted(good, tmp_path):
    assert purge_removed_source(good, tmp_path, apply=True) == []


def test_neighbor_sources_untouched_byte_level(tmp_path):
    make_family(tmp_path, "sblam")
    # 邻居故意取「前缀通配就会命中」的两个名字 + 一个普通邻居,钉住
    # 「精确名加固定后缀、绝不通配」这一性质。
    make_family(tmp_path, "sblamx")
    make_family(tmp_path, "sblam_v6")
    make_family(tmp_path, "neighbor_src")
    before = snapshot(tmp_path)
    purge_removed_source("sblam", tmp_path, apply=True)
    after = snapshot(tmp_path)
    for neighbor in ("sblamx", "sblam_v6", "neighbor_src"):
        kept = {k for k in before if k.startswith(neighbor)}
        assert kept and kept <= set(after)
        for k in kept:
            assert after[k] == before[k]  # 清单 + 大小 + mtime 三元组逐项相等


def test_top_level_symlink_unlinked_not_followed(tmp_path):
    make_family(tmp_path, "sblam")
    outside = tmp_path / "outside-tree"
    outside.mkdir()
    (outside / "keep.txt").write_bytes(b"keep")
    (tmp_path / "sblam.lmdb.99").symlink_to(outside)
    targets = purge_removed_source("sblam", tmp_path, apply=True)
    assert len(targets) == EXPECTED_ENTRIES + 1  # 链接按一个条目收
    assert not (tmp_path / "sblam.lmdb.99").is_symlink()  # 链接已断
    assert (outside / "keep.txt").exists()                # 目标目录原样
    assert purge_targets("sblam", tmp_path) == []


def test_crash_leftover_staging_file_collected(tmp_path):
    make_family(tmp_path, "sblam")
    staged = tmp_path / "sblam.lmdb.ptr.new.4242"
    staged.write_text("11")
    assert staged in purge_targets("sblam", tmp_path)
    purge_removed_source("sblam", tmp_path, apply=True)
    assert not staged.exists()


def test_directory_raw_purged(tmp_path):
    # 目录型源(echelon、firehol 等 11 个)的 raw 是目录。
    rawdir = tmp_path / "firehol"
    rawdir.mkdir()
    (rawdir / "ips.txt").write_bytes(b"1.2.3.4\n")
    targets = purge_removed_source("firehol", tmp_path, apply=True)
    assert targets == [rawdir]
    assert not rawdir.exists()


def test_leftover_failure_is_nonzero(tmp_path, capsys, monkeypatch):
    import ipdb._purge_removed_source as mod
    make_family(tmp_path, "sblam")
    # 复查有残留(rmtree 被桩成不删)→ PurgeLeftoverError → CLI 非零退出。
    monkeypatch.setattr(mod, "rmtree", lambda p: None)
    assert mod.main(["sblam", "--root", str(tmp_path), "--apply"]) == 1
    assert "FAILED" in capsys.readouterr().err


def test_cli_dry_run_default_apply(tmp_path, capsys):
    make_family(tmp_path, "sblam")
    assert main(["tweetfeed.csv", "--root", str(tmp_path)]) == 0  # 点名合法
    assert "no residue found" in capsys.readouterr().out
    assert main(["sblam", "--root", str(tmp_path)]) == 0
    assert "DRY-RUN" in capsys.readouterr().out
    assert snapshot(tmp_path)  # 未删
    assert main(["sblam", "--root", str(tmp_path), "--apply"]) == 0
    capsys.readouterr()
    assert not any(tmp_path.glob("sblam*"))
    assert main(["../escape", "--root", str(tmp_path), "--apply"]) == 2
    assert main([" sblam", "--root", str(tmp_path), "--apply"]) == 2
