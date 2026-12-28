"""撤源清盘脚本用例(工单 #1326):apply 全清 / dry-run 不删 / 不存在源名
静默 / 非法源名拒绝 / 隔壁源字节级原样(清单+大小+mtime)/ 符号链接只断
链接 / CLI 用法。删除范围 = 精确名加固定后缀,邻居必须带「前缀通配就会
被误删」的名字来钉住。"""
import os
from pathlib import Path

import pytest

import ipdb._purge_removed_source as mod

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
    "tweetfeed.csv..", "..hidden.csv",                 # 名字任何位置含 '..'
    ".", "...",                                        # 纯点段
    ".eval-prod-data",                                 # 点开头(二审 P1-1)
    "tweetfeed.csv.lmdb", "raw.lmdb.ptr",              # 以族/sidecar 后缀结尾
])
def test_invalid_name_rejected(tmp_path, bad):
    make_family(tmp_path, "sblam")
    with pytest.raises(ValueError):
        purge_removed_source(bad, tmp_path, apply=True)
    assert snapshot(tmp_path)  # 什么都没动(邻居还在)


@pytest.mark.parametrize("good", ["tweetfeed.csv", "tor-exit-addresses.txt",
                                  "ip-to-asn.tsv", "maltrail_mass_scanner", "firehol"])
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
    # 目录型源(echelon、firehol 等 11 个)的 raw 是目录;目录旁有本源族
    # 件(这里一个 .ptr sidecar)才算撤源残留(二审 P1-1)。
    rawdir = tmp_path / "firehol"
    rawdir.mkdir()
    (rawdir / "ips.txt").write_bytes(b"1.2.3.4\n")
    (tmp_path / "firehol.lmdb.ptr").write_text("11")
    targets = purge_removed_source("firehol", tmp_path, apply=True)
    assert targets == [rawdir, tmp_path / "firehol.lmdb.ptr"]
    assert not rawdir.exists()
    assert not (tmp_path / "firehol.lmdb.ptr").exists()


def test_bare_directory_not_residue(tmp_path):
    # 二审 P1-1:数据根下的非源目录(如 ops/)不是「撤源残留」的证据,
    # 点名也不删——裸目录抛 ValueError,目录原样。
    ops = tmp_path / "ops"
    ops.mkdir()
    (ops / "web-search.json").write_text("{}")
    with pytest.raises(ValueError, match="源族文件"):
        purge_removed_source("ops", tmp_path, apply=True)
    assert ops.is_dir()
    assert (ops / "web-search.json").exists()
    # dry-run 同样不把它当目标列出。
    assert purge_targets("ops", tmp_path) == []


def test_dot_prefixed_name_rejected(tmp_path):
    # 二审 P1-1:点开头名字(.eval-prod-data 等)不是任何源文件的形状。
    with pytest.raises(ValueError):
        purge_removed_source(".eval-prod-data", tmp_path, apply=True)


def test_missing_data_root_is_refusal(tmp_path, capsys):
    # 二审 P2-3:数据根不存在不是「无残留」(假清白),要拒并退出 2。
    gone = tmp_path / "no-such-root"
    with pytest.raises(ValueError):
        purge_removed_source("sblam", gone, apply=True)
    assert mod.main(["sblam", "--root", str(gone)]) == 2
    assert "refusing" in capsys.readouterr().err


def test_live_source_name_refused_by_cli(tmp_path, capsys, monkeypatch):
    # 二审 P2-1:现役源的 filename 点名清盘会被 main 拦下退出 2。
    make_family(tmp_path, "sblam")
    monkeypatch.setattr(mod, "live_source_filenames", lambda d: {"sblam"})
    assert mod.main(["sblam", "--root", str(tmp_path)]) == 2
    assert "live registered source" in capsys.readouterr().err
    assert snapshot(tmp_path)  # 一个字节都没动


def test_registered_filenames_static_parse(tmp_path):
    # 二审 P2-1:静态解析与 check_source_counts.derive_counts 同路——
    # 跳过 _ 前缀模块,取类体 filename 字面量赋值,非字面量按未知丢弃。
    src = tmp_path / "_sources"
    src.mkdir()
    (src / "_base.py").write_text(
        "class Base:\n    filename = 'should-not-count'\n")
    (src / "alpha.py").write_text(
        "class Alpha:\n    filename = 'alpha.csv'\n"
        "class Beta:\n    filename = 'beta.tsv'\n"
        "class Gamma:\n    filename: str = SOMETHING_ELSE\n")
    assert mod._registered_filenames(src) == {"alpha.csv", "beta.tsv"}


def test_registered_filenames_against_real_repo():
    # 三审 P2-1:对真仓目录钉住活源集合——登记表解析形态退化(目录改名、
    # filename 改成非字面量等)时集合会变空或缺项,这道钉子让测试先红。
    real = Path(mod.__file__).resolve().parent / "_sources"
    live = mod._registered_filenames(real)
    assert "tweetfeed.csv" in live
    assert "sblam" not in live  # 已撤源(#402)不得回流登记表


def test_cli_refuses_when_live_set_empty(tmp_path, capsys, monkeypatch):
    # 三审 P2-1:活源集合为空 = 登记表解析退化,「不在集合里」不再证明
    # 「已撤源」——宁拒勿删,退出 2。
    make_family(tmp_path, "sblam")
    monkeypatch.setattr(mod, "live_source_filenames", lambda d: set())
    assert mod.main(["sblam", "--root", str(tmp_path), "--apply"]) == 2
    assert "live source set is empty" in capsys.readouterr().err
    assert snapshot(tmp_path)  # 一个字节都没动


def test_bare_file_dry_run_prints_confirmation_note(tmp_path, capsys):
    # 三审 P2-2:旁无任何族件的裸文件不算证据不足(无 LMDB 的源撤源后
    # 只剩 raw),但唯一目标就是它时 dry-run 多打一行 note 提人确认。
    (tmp_path / "bare.csv").write_bytes(b"raw-bytes")
    assert mod.main(["bare.csv", "--root", str(tmp_path)]) == 0
    out = capsys.readouterr().out
    assert "note: no source-family entries beside this file" in out
    # 旁有族件(或目标不止 raw 一个)时不打 note。
    capsys.readouterr()
    make_family(tmp_path, "withfam")
    assert mod.main(["withfam", "--root", str(tmp_path)]) == 0
    assert "note: no source-family" not in capsys.readouterr().out


def test_leftover_failure_is_nonzero(tmp_path, capsys, monkeypatch):
    make_family(tmp_path, "sblam")
    # 复查有残留(rmtree 被桩成不删)→ PurgeLeftoverError → CLI 非零退出。
    monkeypatch.setattr(mod, "rmtree", lambda p: None)
    assert mod.main(["sblam", "--root", str(tmp_path), "--apply"]) == 1
    assert "FAILED" in capsys.readouterr().err
    # 删除中途 OSError(二审 P2-2):仍非零退出,清单点名剩余纪元目录。
    def boom(p):
        raise PermissionError(13, "permission denied")
    monkeypatch.setattr(mod, "rmtree", boom)
    assert mod.main(["sblam", "--root", str(tmp_path), "--apply"]) == 1
    err = capsys.readouterr().err
    assert "FAILED" in err
    assert "sblam.lmdb.11" in err


def test_cli_dry_run_default_apply(tmp_path, capsys):
    make_family(tmp_path, "sblam")
    # 用一个不在现役登记表里的名字测「无残留」路径(tweetfeed.csv 是真
    # 现役源名,会被二审 P2-1 活源名拦下,正好是另一条行为)。
    assert main(["never_existed", "--root", str(tmp_path)]) == 0  # 点名合法
    assert "no residue found" in capsys.readouterr().out
    assert main(["sblam", "--root", str(tmp_path)]) == 0
    out = capsys.readouterr().out
    assert "DRY-RUN" in out
    # 二审 P1-1:dry-run 每行带类型与字节数。
    assert "(file," in out and "bytes)" in out
    # 二审 P2-3:「无残留」句带改过名的提示。
    assert main(["tweetfeed", "--root", str(tmp_path)]) == 0
    assert "original filename" in capsys.readouterr().out
    assert snapshot(tmp_path)  # 未删
    assert main(["sblam", "--root", str(tmp_path), "--apply"]) == 0
    capsys.readouterr()
    assert not any(tmp_path.glob("sblam*"))
    assert main(["../escape", "--root", str(tmp_path), "--apply"]) == 2
    assert main([" sblam", "--root", str(tmp_path), "--apply"]) == 2


def test_directory_source_download_siblings_purged(tmp_path):
    """#1823 评审 P2-9:目录型源自管 download 的三族回滚/暂存件
    (<name>.old / <name>.staging / <name>.tar.gz.dl)进清盘目标面。"""
    root = tmp_path / "data"
    root.mkdir(exist_ok=True)   # 每测数据目录夹具已建(card4 U1)
    name = "unit42_timely_iocs"
    (root / name).mkdir()
    (root / f"{name}.old").mkdir()
    (root / f"{name}.staging").mkdir()
    (root / f"{name}.tar.gz.dl").write_text("x")
    (root / f"{name}.lmdb").write_text("x")
    (root / "neighbor.lmdb").write_text("x")     # 邻居不匹配任何目标
    targets = purge_targets(name, root)
    got = {t.relative_to(root).as_posix() for t in targets}
    assert {f"{name}.old", f"{name}.staging", f"{name}.tar.gz.dl"} <= got
    assert "neighbor.lmdb" not in got
