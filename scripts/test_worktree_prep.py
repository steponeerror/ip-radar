"""worktree-prep.sh 的单测(#1780 陈旧自检,2026-12-21)。

跑法(仓根): python3 -m pytest scripts/test_worktree_prep.py -q
(CI 随 backend 档 `python -m pytest ../scripts -q` 整目录入闸)

覆盖:合成临时小树(IP_RADAR_PREP_MAIN_ROOT 参数缝指向假主检出,
不碰真 node_modules)——
- 全新拷贝:dst 缺 → COPIED,指纹落盘;
- 幂等:内容一致再跑 → OK(已在),不重拷;
- 陈旧(本票主修,#1751 假红根因):主检出 lockfile 变了(依赖升级)再跑 →
  REFRESHED 且副本内容跟上;
- 升级前老副本无指纹(#1780 当时的存量形态)→ REFRESHED;
- --overwrite 无条件强制;
- 主检出没有该源 → SKIP。

backend/.venv 不在本脚本拷贝家族里(worktree_init.sh 从零接线,#511 反向指引),
无需指纹。
"""
import shutil
import subprocess
import sys
from pathlib import Path

import pytest

SCRIPT = Path(__file__).resolve().parent / "worktree-prep.sh"


def _run(script: Path, main_root: Path, wt: Path, *args: str) -> str:
    env = {**__import__("os").environ, "IP_RADAR_PREP_MAIN_ROOT": str(main_root)}
    r = subprocess.run(
        ["bash", str(script), *args, str(wt)],
        capture_output=True, text=True, env=env, timeout=120,
    )
    assert r.returncode == 0, r.stderr
    return r.stdout


def _make_fixture(tmp_path: Path, main: Path | None = None) -> tuple[Path, Path]:
    # main 缺省用 tmp_path/main;旧版脚本测试传 tmp_path 本身(旧脚本自定位到脚本所在目录)
    main = main if main is not None else tmp_path / "main"
    wt = tmp_path / "wt"
    for base in (main, wt):
        (base / "ops").mkdir(parents=True)
        (base / "frontend").mkdir(parents=True)
    (main / "ops" / "package-lock.json").write_text('{"lock": "v1"}\n', encoding="utf-8")
    (main / "ops" / "node_modules").mkdir()
    (main / "ops" / "node_modules" / "pi-ai" / "cli.js").parent.mkdir()
    (main / "ops" / "node_modules" / "pi-ai" / "cli.js").write_text("// v1", encoding="utf-8")
    (main / "frontend" / "package-lock.json").write_text('{"lock": "fv1"}\n', encoding="utf-8")
    (main / "frontend" / "node_modules").mkdir()
    (main / "frontend" / "node_modules" / "react.js").write_text("// fv1", encoding="utf-8")
    return main, wt


def test_fresh_copy_then_idempotent(tmp_path: Path) -> None:
    main, wt = _make_fixture(tmp_path)
    out = _run(SCRIPT, main, wt)
    assert "COPIED: ops/node_modules" in out
    assert (wt / "ops" / "node_modules" / "pi-ai" / "cli.js").read_text() == "// v1"
    assert (wt / ".worktree-prep" / "ops_node_modules").is_file()
    # 内容一致再跑:OK(已在),不重拷新
    marker = wt / "ops" / "node_modules" / "pi-ai" / "cli.js"
    marker.write_text("// touched-by-test", encoding="utf-8")  # 重拷会抹掉这行
    out = _run(SCRIPT, main, wt)
    assert "OK(已在): ops/node_modules" in out
    assert marker.read_text() == "// touched-by-test"


def test_stale_lockfile_autorefresh(tmp_path: Path) -> None:
    main, wt = _make_fixture(tmp_path)
    _run(SCRIPT, main, wt)
    # 模拟依赖升级合入:主检出 lockfile 与 node_modules 内容都换新
    (main / "ops" / "package-lock.json").write_text('{"lock": "v2"}\n', encoding="utf-8")
    cli = main / "ops" / "node_modules" / "pi-ai" / "cli.js"
    cli.write_text("// v2", encoding="utf-8")
    out = _run(SCRIPT, main, wt)
    assert "REFRESHED" in out
    assert (wt / "ops" / "node_modules" / "pi-ai" / "cli.js").read_text() == "// v2"
    assert "v1" not in (wt / ".worktree-prep" / "ops_node_modules").read_text()
    # frontend 没变 → 仍 OK
    assert "OK(已在): frontend/node_modules" in out


def test_legacy_copy_without_fingerprint_refreshes(tmp_path: Path) -> None:
    # #1780 存量形态:升级前的老脚本拷的副本没有指纹文件,按陈旧处理刷新一次
    main, wt = _make_fixture(tmp_path)
    (wt / "ops" / "node_modules").mkdir(parents=True)
    (wt / "ops" / "node_modules" / "pi-ai" / "cli.js").parent.mkdir()
    (wt / "ops" / "node_modules" / "pi-ai" / "cli.js").write_text("// stale-old", encoding="utf-8")
    out = _run(SCRIPT, main, wt)
    assert "REFRESHED(无指纹" in out
    assert (wt / "ops" / "node_modules" / "pi-ai" / "cli.js").read_text() == "// v1"


def test_overwrite_forces_refresh(tmp_path: Path) -> None:
    main, wt = _make_fixture(tmp_path)
    _run(SCRIPT, main, wt)
    (wt / "ops" / "node_modules" / "pi-ai" / "cli.js").write_text("// poisoned", encoding="utf-8")
    out = _run(SCRIPT, main, wt, "--overwrite")
    assert "OVERWRITTEN: ops/node_modules" in out
    assert (wt / "ops" / "node_modules" / "pi-ai" / "cli.js").read_text() == "// v1"


def test_missing_source_skips(tmp_path: Path) -> None:
    main, wt = _make_fixture(tmp_path)
    shutil.rmtree(main / "frontend" / "node_modules")
    out = _run(SCRIPT, main, wt)
    assert "SKIP(主检出也没有): frontend/node_modules" in out


def test_证红_旧脚本对陈旧副本只报已在(tmp_path: Path) -> None:
    # 用 git 里的旧版脚本(origin/master 头)证红:#1751 假红根因——
    # lockfile 变了之后旧脚本对已存在副本仍只报「OK(已在)」不刷新
    repo_root = SCRIPT.resolve().parents[1]
    # CI 的 PR 检出可能没有 origin/master 引用;旧脚本在合并父提交(HEAD~1)与
    # origin/master 都在,逐个候选试到能取到为止,取不到就跳过(证红腿本地仍可跑)
    old = None
    for ref in ("origin/master", "master", "HEAD~1"):
        old = subprocess.run(
            ["git", "-C", str(repo_root), "show", f"{ref}:scripts/worktree-prep.sh"],
            capture_output=True, text=True, timeout=60,
        )
        if old.returncode == 0:
            break
    if old is None or old.returncode != 0:
        pytest.skip("取不到旧版脚本(无 origin/master / HEAD~1 引用)")
    old_script = tmp_path / "worktree-prep-old.sh"
    old_script.write_text(old.stdout, encoding="utf-8")
    old_script.chmod(0o755)
    # 旧脚本靠 git rev-parse 自定位主检出;临时目录不在仓内会解析到 /tmp,
    # 这里 git init 一个一次性仓让它定位回 tmp_path 本身
    subprocess.run(["git", "init", "-q", str(tmp_path)], check=True, timeout=60)
    main, wt = _make_fixture(tmp_path, main=tmp_path)  # 旧脚本把仓根当主检出
    _run(old_script, main, wt)
    (main / "ops" / "package-lock.json").write_text('{"lock": "v2"}\n', encoding="utf-8")
    cli = main / "ops" / "node_modules" / "pi-ai" / "cli.js"
    cli.write_text("// v2", encoding="utf-8")
    env = {**__import__("os").environ, "IP_RADAR_PREP_MAIN_ROOT": str(main)}
    r = subprocess.run(
        ["bash", str(old_script), str(wt)],  # 不带 --overwrite(#1751 当时的实际用法)
        capture_output=True, text=True, env=env, timeout=120,
    )
    assert r.returncode == 0
    assert "OK(已在): ops/node_modules" in r.stdout  # 证红:旧脚本不判陈旧
