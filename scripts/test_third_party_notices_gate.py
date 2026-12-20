"""THIRD-PARTY-NOTICES 生成/闸单测(工单 #1625)。

覆盖:锁文件解析(license 缺失即拒)、排序确定性、闸的逐字节比对
(改一字即红);四条用例经 check_committed 跑 backend 面(校验口径),
backend license 归一化逻辑单独直测。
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


def _committed() -> str:
    return OUTPUT.read_text(encoding="utf-8")


def test_classifier_strips_osi_prefix():
    """review-1640 P2-3:只有 classifier 的发行版,剥掉「OSI Approved :: 」前缀。"""
    class FakeMD(dict):
        def get_all(self, key, default=None):
            return ["License :: OSI Approved :: BSD-3-Clause"] if key == "Classifier" else (default or [])

    class FakeDist:
        metadata = FakeMD({"Name": "x"})

    assert gen._python_license(FakeDist()) == "BSD-3-Clause"


def test_gate_reds_on_header_count_drift():
    """review-1640 P2-2:头部三面合计数漂移,闸红(纯函数,不碰真文件)。"""
    text = _committed().replace("个第三方包", "个第三方包x", 1)
    with pytest.raises(SystemExit, match="头部"):
        gen.check_committed(text)


def test_gate_reds_on_frontend_section_drift():
    """review-1640 P2-2:frontend 小节许可串漂移,闸红。"""
    lines = _committed().splitlines(keepends=True)
    start = next(i for i, ln in enumerate(lines) if ln.startswith("## frontend"))
    for i in range(start, len(lines)):
        if lines[i].startswith("| ") and not lines[i].startswith(("| 包", "|---")):
            lines[i] = lines[i].replace("MIT", "MIT-or-later", 1)
            break
    else:
        pytest.fail("frontend 表无行可改")
    with pytest.raises(SystemExit, match="package-lock.json 面与重新生成不一致"):
        gen.check_committed("".join(lines))


def test_gate_reds_on_backend_row_mismatch():
    """review-1640 P2-2:backend 钉版行名/版本不符,闸红。"""
    lines = _committed().splitlines(keepends=True)
    start = next(i for i, ln in enumerate(lines) if ln.startswith("## backend"))
    for i in range(start, len(lines)):
        if lines[i].startswith("| ") and not lines[i].startswith(("| 包", "|---")):
            cells = lines[i].split("|")
            cells[1] = f" {cells[1].strip()}-wrong "
            lines[i] = "|".join(cells)
            break
    else:
        pytest.fail("backend 表无行可改")
    with pytest.raises(SystemExit, match="钉版"):
        gen.check_committed("".join(lines))


def test_gate_reds_on_backend_license_mismatch():
    """review-1640 P2-2:backend 许可串与当前环境不符,闸红(取环境里装了的钉版行)。"""
    lines = _committed().splitlines(keepends=True)
    start = next(i for i, ln in enumerate(lines) if ln.startswith("## backend"))
    changed = False
    for i in range(start, len(lines)):
        if lines[i].startswith("| ") and not lines[i].startswith(("| 包", "|---")):
            cells = [c.strip() for c in lines[i].strip().strip("|").split("|")]
            if cells[2] != "(本环境未装,许可以生成环境为准)":
                cells[2] = "NOT-A-LICENSE"
                lines[i] = "| " + " | ".join(cells) + " |\n"
                changed = True
                break
    assert changed, "backend 表全是缺钉版行,此用例不适用"
    with pytest.raises(SystemExit, match="许可串与当前环境不一致"):
        gen.check_committed("".join(lines))


def test_lock_packages_rejects_missing_packages_key(tmp_path):
    """review-1640 P2-4:lock 无 packages 键(降版/格式变更)拒绝,不放空表。"""
    lock = tmp_path / "package-lock.json"
    lock.write_text(json.dumps({"lockfileVersion": 1, "dependencies": {}}), encoding="utf-8")
    with pytest.raises(SystemExit, match="packages 键缺失或为空"):
        gen._lock_packages(lock)


def test_lock_packages_dedupes_installed_copies(tmp_path):
    """review-1640 P2-1:同一 name@version 的嵌套安装副本只计一次。"""
    lock = _write_lock(tmp_path, {
        "node_modules/ajv": {"name": "ajv", "version": "8.20.0", "license": "MIT"},
        "node_modules/a/node_modules/ajv": {"name": "ajv", "version": "8.20.0", "license": "MIT"},
        "node_modules/b/node_modules/ajv": {"version": "8.20.0", "license": "MIT"},
    })
    assert gen._lock_packages(lock) == [("ajv", "8.20.0", "MIT")]


def test_gate_reds_on_missing_committed_file(tmp_path, monkeypatch):
    """review-1640-r2 N-4:入库件缺失时闸必须红,消息含「不存在」。

    gen.OUTPUT 临时指到 tmp_path 下不存在的路径;REPO_ROOT 同步指 tmp_path,
    否则 main() 里 OUTPUT.relative_to(REPO_ROOT) 会先抛 ValueError。
    """
    monkeypatch.setattr(gen, "REPO_ROOT", tmp_path)
    monkeypatch.setattr(gen, "OUTPUT", tmp_path / "THIRD-PARTY-NOTICES.md")
    monkeypatch.setattr(sys, "argv", ["generate_third_party_notices.py", "--check"])
    with pytest.raises(SystemExit, match="不存在"):
        gen.main()


class _FakePinnedDist:
    """模拟 runner 系统 Python 预装的同名包(版本与 constraints 钉版不符)。"""

    class _MD(dict):
        def get_all(self, key, default=None):
            return default or []

    def __init__(self, name: str, version: str):
        self.metadata = self._MD({"Name": name, "License-Expression": "MIT"})
        self.version = version


def test_backend_check_tolerates_prewinstalled_version_mismatch(monkeypatch):
    """#1659:闸校验(require_full_env=False)下,环境同名包版本与钉版不符
    (GitHub runner 系统 Python 预装 packaging/urllib3 等)不再拒生成,
    按缺钉版同口径放宽:版本取钉版、许可串以入库件为准(None)。"""
    import importlib.metadata as importlib_metadata

    pins = dict(gen._backend_constraints())
    pinned = pins["packaging"]
    # 环境装齐全部钉版名,只有 packaging 版本漂移(模拟 runner 预装包)。
    monkeypatch.setattr(
        gen.importlib_metadata, "distributions",
        lambda: [_FakePinnedDist(n, "1.2.3-preinstalled" if n == "packaging" else v)
                 for n, v in pins.items()],
    )
    rows = gen._backend_packages(require_full_env=False)
    row = next(r for r in rows if r[0] == "packaging")
    assert row == ("packaging", pinned, None)
    # 生成写文件口径(require_full_env=True)仍拒绝:版本漂移不许进生成面。
    with pytest.raises(SystemExit, match="与环境实际版本"):
        gen._backend_packages(require_full_env=True)
