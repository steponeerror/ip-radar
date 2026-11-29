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

from ipdb._sources._lmdb import plens_path, read_ptr, rebuild_lmdb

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
    """表里多一层 = 只是多探空,提示不计失败:退出码 0 且「多」里点名。"""
    base, epoch = _build_nested_lib(tmp_path)
    plens_path(base).write_text(f"{epoch} 8 16 24\n")
    r = _run(tmp_path)
    assert r.returncode == 0, r.stdout + r.stderr
    assert "多=[8]" in r.stdout
    assert "一致" in r.stdout
