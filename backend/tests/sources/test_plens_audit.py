"""#629:`.plens` 旁表离线审计脚本(backend/scripts/plens_audit.py)测试。

任务书纪律:全走 rebuild_lmdb 公开面真建新格式嵌套库(两个前缀长
/16+/24),经 subprocess 跑 CLI 钉退出码与人类可读输出契约;--json 腿
钉机器可读面。变异靶:「扫库收集」改成只看第一条键 → 缺 /16 用例红
(同起点嵌套库里 /16 键排序在前,只看首键时库里收不到 24,「库里前缀
长=[16, 24]」读数断言塌成 [16] → 红,缺层检出失效被暴露)。
"""
import json
import os
import subprocess
import sys
from pathlib import Path

import lmdb

from ipdb._sources._lmdb import (
    disjoint_path, plens_path, ptr_path, read_ptr, rebuild_lmdb)

BACKEND = Path(__file__).resolve().parents[2]
SCRIPT = BACKEND / "scripts" / "plens_audit.py"

EV = [{"v": "ev"}]


def _build_nested_lib(tmp_path: Path) -> tuple[Path, int]:
    """真建一个新格式嵌套库:/16+/24 同起点(真嵌套,detect_disjoint
    False → .disjoint=0,审计不会按不相交族跳过)。"""
    base = tmp_path / "rtbh.txt.lmdb"
    rebuild_lmdb([("10.0.0.0/16", EV), ("10.0.0.0/24", EV)],
                 base, reader_setter=lambda e: None)
    return base, read_ptr(base)


def _run(tmp_path: Path, *extra: str) -> subprocess.CompletedProcess:
    return subprocess.run(
        [sys.executable, str(SCRIPT), "--data-dir", str(tmp_path), *extra],
        capture_output=True, text=True, cwd=str(BACKEND),
        env={**os.environ, "PYTHONPATH": str(BACKEND)})


def test_full_table_exits_0_and_reports_consistent(tmp_path):
    base, epoch = _build_nested_lib(tmp_path)
    plens_path(base).write_text(f"{epoch} 16 24\n")
    r = _run(tmp_path)
    assert r.returncode == 0, r.stdout + r.stderr
    assert "rtbh.txt.lmdb" in r.stdout
    assert "一致" in r.stdout
    assert "缺=-" in r.stdout


def test_json_output_reports_ok_family(tmp_path):
    base, epoch = _build_nested_lib(tmp_path)
    plens_path(base).write_text(f"{epoch} 16 24\n")
    r = _run(tmp_path, "--json")
    assert r.returncode == 0, r.stdout + r.stderr
    payload = json.loads(r.stdout)
    fam = next(f for f in payload["families"]
               if f["base"] == "rtbh.txt.lmdb")
    assert fam["status"] == "ok"
    assert fam["db_plens"] == [16, 24]
    assert fam["missing"] == []
    assert fam["extra"] == []
    assert fam["stamp_matches_dir_epoch"] is True
    assert fam["fail"] is False


def test_missing_layer_16_exits_1_and_names_16(tmp_path):
    """表缺 /16 = 静默漏查层:退出码 1 且点名 16(任务书核心失败态)。"""
    base, epoch = _build_nested_lib(tmp_path)
    plens_path(base).write_text(f"{epoch} 24\n")
    r = _run(tmp_path)
    assert r.returncode == 1, r.stdout + r.stderr
    assert "失败" in r.stdout
    assert "缺=[16]" in r.stdout
    # 钉「缺」的依据是扫全库:库里两层都被看到。变异(扫库改只看第一条
    # 键,同起点 /16 排前 → 库里只剩 [16])在这行断言红,缺层检出失效
    # 被当场暴露。
    assert "库里前缀长=[16, 24]" in r.stdout


def test_wrong_epoch_stamp_exits_1(tmp_path):
    """纪元戳 ≠ 目录纪元:读侧当缺表退全范围(安全),但旁表已失职,
    任务书定失败态 → 退出码 1。"""
    base, _ = _build_nested_lib(tmp_path)
    plens_path(base).write_text("99 16 24\n")
    r = _run(tmp_path)
    assert r.returncode == 1, r.stdout + r.stderr
    assert "戳=异" in r.stdout


def test_extra_layer_exits_0_with_hint(tmp_path):
    """表里多一层(范围内)= 只是多探空,提示不计失败:退出码 0 且
    「多」里点名。越界 token 不属此态(读侧整表作废),归表不可解析。"""
    base, epoch = _build_nested_lib(tmp_path)
    plens_path(base).write_text(f"{epoch} 8 16 24\n")
    r = _run(tmp_path)
    assert r.returncode == 0, r.stdout + r.stderr
    assert "多=[8]" in r.stdout
    assert "一致" in r.stdout


# ── 返工批次(#629 评审「修后可合」必改 1 + 建议改 3/6/7)──────────


def test_empty_data_dir_exits_2(tmp_path):
    """必改 1:一族都没审到(空目录,所有族 no-env)= 退出码 2,不给
    看起来成功的空审计;stderr 一行指路,stdout 末行摘要照常出。"""
    r = _run(tmp_path)
    assert r.returncode == 2, r.stdout + r.stderr
    assert "没有可审计的族" in r.stderr
    assert "no-env" in r.stdout          # 跳过计数进末行


def test_corrupt_env_reports_error_and_exits_1(tmp_path):
    """建议改 3:库打不开(data.mdb 头部写坏)= status=error + 原因,
    算失败退出码 1;后续族照常审(JSON 摘要照常出),不 traceback 中断。"""
    base, epoch = _build_nested_lib(tmp_path)
    plens_path(base).write_text(f"{epoch} 16 24\n")
    data_mdb = tmp_path / f"{base.name}.{epoch}" / "data.mdb"
    with open(data_mdb, "r+b") as fh:    # 打掉 meta 页 → lmdb.open 即抛
        fh.write(b"\x00" * 256)
    r = _run(tmp_path, "--json")
    assert r.returncode == 1, r.stdout + r.stderr
    payload = json.loads(r.stdout)
    fam = next(f for f in payload["families"]
               if f["base"] == "rtbh.txt.lmdb")
    assert fam["status"] == "error"
    assert fam["fail"] is True
    assert "Error" in fam["error"] or "error" in fam["error"]
    assert payload["summary"]["failed"] >= 1


def test_disjoint_family_skipped_even_with_bad_table(tmp_path):
    """建议改 7:不相交族跳过优先于旁表比对——两条互不重叠的 CIDR
    (disjoint 库)配一张故意缺层的 .plens,仍 status=disjoint、退出 0
    (查询走快路径永不消费旁表,缺层无害)。"""
    base, epoch = _build_nested_lib(tmp_path)
    # 重建成真不相交库:/24 与 /28 互不重叠 → detect_disjoint True
    rebuild_lmdb([("10.0.0.0/24", EV), ("192.168.1.0/28", EV)],
                 base, reader_setter=lambda e: None)
    plens_path(base).write_text(f"{read_ptr(base)} 28\n")   # 故意缺 24
    r = _run(tmp_path, "--json")
    assert r.returncode == 0, r.stdout + r.stderr
    payload = json.loads(r.stdout)
    fam = next(f for f in payload["families"]
               if f["base"] == "rtbh.txt.lmdb")
    assert fam["status"] == "disjoint"


def test_old_format_family_skipped(tmp_path):
    """建议改 7:旧格式(4 字节键)族标 old-format 跳过、退出 0——
    生产长期持有旧格式纪元(月轮镜像/引擎镜像,_lmdb.py 双形态分支
    常驻),手搭 4 字节键 env + .ptr + .disjoint 钉住这条分支。"""
    d = tmp_path / "rtbh.txt.lmdb.3"        # 用真注册源名,registry 才走到
    env = lmdb.open(str(d), map_size=1 << 20)
    with env.begin(write=True) as txn:   # 4 字节起点键,值不参与判定
        txn.put(b"\x0a\x00\x00\x00", b"junk")
        txn.put(b"\x14\x00\x00\x00", b"junk")
    env.close()
    base = tmp_path / "rtbh.txt.lmdb"
    ptr_path(base).write_text("3\n")
    disjoint_path(base).write_text("3 0\n")
    r = _run(tmp_path, "--json")
    assert r.returncode == 0, r.stdout + r.stderr
    payload = json.loads(r.stdout)
    fam = next(f for f in payload["families"]
               if f["base"] == "rtbh.txt.lmdb")
    assert fam["status"] == "old-format"
    assert payload["summary"]["skipped"].get("old-format") == 1


def test_missing_sidecar_is_unparseable_not_failure(tmp_path):
    """建议改 6/7:旁表缺失(读侧退全范围,安全)= 退出 0 + 末行
    「表不可解析」单列,不算失败也不混进一致计数。"""
    base, epoch = _build_nested_lib(tmp_path)
    plens_path(base).unlink()             # rebuild 会写旁表,删掉造缺失
    r = _run(tmp_path)
    assert r.returncode == 0, r.stdout + r.stderr
    assert "表不可解析" in r.stdout
    assert "失败 0" in r.stdout
    assert ",表不可解析 1" in r.stdout    # 末行单列计数

