"""撤源清盘脚本用例(工单 #1326):五条——apply 全清 / dry-run 不删 /
不存在源名静默 / 非法源名拒绝 / 隔壁源字节级原样(清单+大小+mtime)。"""
import os

import pytest

from ipdb._purge_removed_source import (
    main,
    purge_removed_source,
    purge_targets,
)


def make_family(root, name):
    """按生产布局造一个源的残留:raw + v4/v6 纪元目录 + 全套 sidecar。"""
    (root / name).write_bytes(b"raw-bytes")
    for suffix in (".lmdb", ".v6.lmdb"):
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
    """隔壁源的字节级指纹:相对路径 → (清单存在性, 大小, mtime 三元组)。"""
    out = {}
    for dirpath, _dirs, files in os.walk(root):
        for fn in files:
            p = os.path.join(dirpath, fn)
            st = os.stat(p)
            out[os.path.relpath(p, root)] = (
                True, st.st_size, st.st_mtime_ns)
    return out


def test_apply_purges_whole_family(tmp_path):
    make_family(tmp_path, "sblam")
    targets = purge_removed_source("sblam", tmp_path, apply=True)
    # 15 个条目(1 raw + 2 纪元目录 + 12 sidecar = 两族各 6 个;生产
    # sblam 残留 13 个是旧布局无 .plens 的形状)
    assert len(targets) == 15
    assert purge_targets("sblam", tmp_path) == []
    assert not any(tmp_path.glob("sblam*"))


def test_dry_run_deletes_nothing(tmp_path):
    make_family(tmp_path, "sblam")
    before = snapshot(tmp_path)
    targets = purge_removed_source("sblam", tmp_path, apply=False)
    assert len(targets) == 15
    assert snapshot(tmp_path) == before


def test_missing_source_is_silent(tmp_path):
    assert purge_removed_source("never_existed", tmp_path, apply=True) == []
    assert purge_targets("never_existed", tmp_path) == []


@pytest.mark.parametrize("bad", ["../escape", "a/b", "a-b", "a b", "..", ""])
def test_invalid_name_rejected(tmp_path, bad):
    make_family(tmp_path, "sblam")
    with pytest.raises(ValueError):
        purge_removed_source(bad, tmp_path, apply=True)
    assert snapshot(tmp_path)  # 什么都没动(邻居还在)


def test_neighbor_source_untouched_byte_level(tmp_path):
    make_family(tmp_path, "sblam")
    make_family(tmp_path, "neighbor_src")
    before = snapshot(tmp_path)
    purge_removed_source("sblam", tmp_path, apply=True)
    after = snapshot(tmp_path)
    assert set(after) == {k for k in before if k.startswith("neighbor_src")}
    for k, v in before.items():
        if k.startswith("neighbor_src"):
            assert after[k] == v  # 清单 + 大小 + mtime 三元组逐项相等


def test_cli_dry_run_default_and_apply(tmp_path, capsys):
    make_family(tmp_path, "sblam")
    assert main(["sblam", "--root", str(tmp_path)]) == 0
    assert "DRY-RUN" in capsys.readouterr().out
    assert snapshot(tmp_path)  # 未删
    assert main(["sblam", "--root", str(tmp_path), "--apply"]) == 0
    capsys.readouterr()
    assert not any(tmp_path.glob("sblam*"))
    assert main(["../escape", "--root", str(tmp_path), "--apply"]) == 2
