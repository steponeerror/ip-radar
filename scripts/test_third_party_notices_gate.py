"""THIRD-PARTY-NOTICES 生成/闸单测(工单 #1625)。

覆盖:锁文件解析(license 缺失即拒)、排序确定性、闸的逐字节比对
(改一字即红)。不真跑 backend 面(依赖环境装齐与否不确定),backend
license 归一化逻辑单独直测。
"""
from __future__ import annotations

import json
import subprocess
import sys
from pathlib import Path

import pytest

SCRIPTS = Path(__file__).resolve().parent
GEN = SCRIPTS / "generate_third_party_notices.py"
CHECK = SCRIPTS / "check_third_party_notices.py"
OUTPUT = SCRIPTS.parent / "doc" / "THIRD-PARTY-NOTICES.md"

sys.path.insert(0, str(SCRIPTS))
import generate_third_party_notices as gen  # noqa: E402


def _write_lock(tmp_path: Path, packages: dict) -> Path:
    lock = tmp_path / "package-lock.json"
    lock.write_text(json.dumps({"lockfileVersion": 3, "packages": packages}), encoding="utf-8")
    return lock


def test_lock_packages_parses_and_sorts(tmp_path):
    lock = _write_lock(tmp_path, {
        "": {"name": "root"},
        "node_modules/zlib": {"name": "zlib", "version": "1.0.0", "license": "MIT"},
        "node_modules/alpha": {"version": "2.0.0", "license": "Apache-2.0"},
    })
    rows = gen._lock_packages(lock)
    assert rows == [("alpha", "2.0.0", "Apache-2.0"), ("zlib", "1.0.0", "MIT")]


def test_lock_packages_rejects_missing_license(tmp_path):
    lock = _write_lock(tmp_path, {
        "node_modules/bad": {"name": "bad", "version": "1.0.0"},
    })
    with pytest.raises(SystemExit, match="无 license 字段"):
        gen._lock_packages(lock)


def test_python_license_prefers_expression_over_classifier():
    class FakeMD(dict):
        def get_all(self, key, default=None):
            return ["License :: OSI Approved :: MIT License"] if key == "Classifier" else (default or [])

    class FakeDist:
        metadata = FakeMD({"Name": "x", "License-Expression": "MIT", "License": ""})

        def __init__(self):
            pass

    assert gen._python_license(FakeDist()) == "MIT"


def test_gate_reds_on_committed_file_drift():
    """入库件被手改一字,闸必须红;跑完恢复原件。"""
    original = OUTPUT.read_bytes()
    try:
        drifted = original + b"\n"
        OUTPUT.write_bytes(drifted)
        r = subprocess.run(
            [sys.executable, str(CHECK)], capture_output=True, text=True, timeout=120
        )
        assert r.returncode == 1, r.stdout + r.stderr
        assert "不一致" in (r.stdout + r.stderr)
    finally:
        OUTPUT.write_bytes(original)
    r = subprocess.run(
        [sys.executable, str(CHECK)], capture_output=True, text=True, timeout=120
    )
    assert r.returncode == 0, r.stdout + r.stderr
