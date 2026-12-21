"""worktree-prep.sh 的单测(#1780 陈旧自检,2026-12-21;#1781 评审回修)。

跑法(仓根): python3 -m pytest scripts/test_worktree_prep.py -q
(CI 随 backend 档 `python -m pytest ../scripts -q` 整目录入闸)

覆盖:合成临时小树(IP_RADAR_PREP_MAIN_ROOT 参数缝指向假主检出,
不碰真 node_modules)六条行为测试加一条证红——
- 全新拷贝:dst 缺 → COPIED,指纹落盘;
- 幂等:内容一致再跑 → OK(已在),不重拷;
- 陈旧(本票主修,#1751 假红根因):主检出的 lockfile 与实装清单都换了再跑 →
  REFRESHED 且副本内容跟上;
- 主检出实装滞后(review #1781 P1-3):lockfile 拉新了但 npm ci 还没跑
  (实装清单 .package-lock.json 未变)→ 不动副本、报「主检出 node_modules 陈旧,
  先 npm ci」,不把陈旧盖成新鲜;实装清单随后更新 → REFRESHED;
- wt == 主检出(review #1781 P1-1)→ 拒绝退非零,主检出 node_modules 完好;
- 状态目录(review #1781 P1-2)落 git 管理目录,对 git status 不可见;
- --overwrite 无条件强制;
- 主检出没有该源 → SKIP。

证红腿(#1781 P0-1 回修):旧脚本钉到固定提交 a4f1aa6d0(本 PR 基点,确定是
旧版)。不再用 origin/master / master / HEAD~1 候选序——合入后那些引用拿到的
都是新脚本,证红测试会反过来拖红其后所有 PR 的 repo_gates。对象取不到(浅克隆
等)就 skip 并写明原因。

backend/.venv 不在本脚本拷贝家族里(worktree_init.sh 从零接线,#511 反向指引),
无需指纹。
"""
import shutil
import subprocess
from pathlib import Path

import pytest

SCRIPT = Path(__file__).resolve().parent / "worktree-prep.sh"
# 旧版脚本钉死在本 PR 的基点(#1781 P0-1):确定是陈旧自检合入前的版本
OLD_SCRIPT_COMMIT = "a4f1aa6d0"


def _run(script: Path, main_root: Path, wt: Path, *args: str) -> str:
    env = {**__import__("os").environ, "IP_RADAR_PREP_MAIN_ROOT": str(main_root)}
    r = subprocess.run(
        ["bash", str(script), *args, str(wt)],
        capture_output=True, text=True, env=env, timeout=120,
    )
    assert r.returncode == 0, r.stderr
    return r.stdout


def _state_dir(wt: Path) -> Path:
    """与脚本同口径:git 管理目录下的 worktree-prep/,非 git 仓退回工作树根。"""
    r = subprocess.run(
        ["git", "-C", str(wt), "rev-parse", "--absolute-git-dir"],
        capture_output=True, text=True, timeout=60,
    )
    base = Path(r.stdout.strip()) if r.returncode == 0 else wt / ".worktree-prep"
    return base / "worktree-prep"


def _make_fixture(tmp_path: Path, main: Path | None = None) -> tuple[Path, Path]:
    # main 缺省用 tmp_path/main;旧脚本测试传 tmp_path 本身(旧脚本自定位到脚本所在目录)
    main = main if main is not None else tmp_path / "main"
    wt = tmp_path / "wt"
    for base in (main, wt):
        (base / "ops").mkdir(parents=True)
        (base / "frontend").mkdir(parents=True)
    (main / "ops" / "package.json").write_text('{"name": "ip-radar-ops"}\n', encoding="utf-8")
    (main / "ops" / "package-lock.json").write_text('{"lock": "v1"}\n', encoding="utf-8")
    nm = main / "ops" / "node_modules"
    nm.mkdir()
    (nm / "pi-ai" / "cli.js").parent.mkdir()
    (nm / "pi-ai" / "cli.js").write_text("// v1", encoding="utf-8")
    # npm 自己写的实装清单(#1781 P1-3 第二因子的锚点)
    (nm / ".package-lock.json").write_text('{"name": "ip-radar-ops", "lock": "v1"}\n', encoding="utf-8")
    (main / "frontend" / "package-lock.json").write_text('{"lock": "fv1"}\n', encoding="utf-8")
    (main / "frontend" / "node_modules").mkdir()
    (main / "frontend" / "node_modules" / "react.js").write_text("// fv1", encoding="utf-8")
    return main, wt


def test_fresh_copy_then_idempotent(tmp_path: Path) -> None:
    main, wt = _make_fixture(tmp_path)
    out = _run(SCRIPT, main, wt)
    assert "COPIED: ops/node_modules" in out
    assert (wt / "ops" / "node_modules" / "pi-ai" / "cli.js").read_text() == "// v1"
    assert (_state_dir(wt) / "ops_node_modules").is_file()
    # 内容一致再跑:OK(已在),不重拷新
    marker = wt / "ops" / "node_modules" / "pi-ai" / "cli.js"
    marker.write_text("// touched-by-test", encoding="utf-8")  # 重拷会抹掉这行
    out = _run(SCRIPT, main, wt)
    assert "OK(已在): ops/node_modules" in out
    assert marker.read_text() == "// touched-by-test"


def test_stale_lockfile_autorefresh(tmp_path: Path) -> None:
    main, wt = _make_fixture(tmp_path)
    _run(SCRIPT, main, wt)
    fingerprint_before = (_state_dir(wt) / "ops_node_modules").read_text()
    # 模拟依赖升级合入(主检出已 npm ci):lockfile、实装清单、node_modules 内容都换新
    (main / "ops" / "package-lock.json").write_text('{"lock": "v2"}\n', encoding="utf-8")
    (main / "ops" / "node_modules" / ".package-lock.json").write_text(
        '{"name": "ip-radar-ops", "lock": "v2"}\n', encoding="utf-8")
    cli = main / "ops" / "node_modules" / "pi-ai" / "cli.js"
    cli.write_text("// v2", encoding="utf-8")
    out = _run(SCRIPT, main, wt)
    assert "REFRESHED" in out
    assert (wt / "ops" / "node_modules" / "pi-ai" / "cli.js").read_text() == "// v2"
    # 指纹确实更新(P2-1:不是空断言,对首跑读到的值比)
    assert (_state_dir(wt) / "ops_node_modules").read_text() != fingerprint_before
    # frontend 没变 → 仍 OK
    assert "OK(已在): frontend/node_modules" in out


def test_main_node_modules_stale_not_masked(tmp_path: Path) -> None:
    # review #1781 P1-3:主检出拉了新 lockfile 但还没 npm ci(实装清单未变)——
    # 不能把旧实装拷进副本再盖上「新鲜」章(#1751 同形假红的窗口期)
    main, wt = _make_fixture(tmp_path)
    _run(SCRIPT, main, wt)
    fingerprint_before = (_state_dir(wt) / "ops_node_modules").read_text()
    (main / "ops" / "package-lock.json").write_text('{"lock": "v2"}\n', encoding="utf-8")
    out = _run(SCRIPT, main, wt)
    # 不刷新:实装清单未变,副本内容与主检出实装一致;且不能把陈旧盖成新鲜
    assert "主检出 node_modules 陈旧" in out
    assert "OK(已在): ops/node_modules" not in out  # 也不再报 OK——状态是「主检出自己陈旧」
    assert (wt / "ops" / "node_modules" / "pi-ai" / "cli.js").read_text() == "// v1"
    assert (_state_dir(wt) / "ops_node_modules").read_text() == fingerprint_before
    # 主检出补跑 npm ci(实装清单换新)→ 这时才 REFRESHED
    (main / "ops" / "node_modules" / ".package-lock.json").write_text(
        '{"name": "ip-radar-ops", "lock": "v2"}\n', encoding="utf-8")
    (main / "ops" / "node_modules" / "pi-ai" / "cli.js").write_text("// v2", encoding="utf-8")
    out = _run(SCRIPT, main, wt)
    assert "REFRESHED" in out
    assert (wt / "ops" / "node_modules" / "pi-ai" / "cli.js").read_text() == "// v2"


def test_wt_equals_main_rejected(tmp_path: Path) -> None:
    # review #1781 P1-1:目标就是主检出时必须拒绝(worktree_init.sh 同款守卫,
    # 2026-11-03 判例),否则陈旧分支的 rm -rf 会删光主检出 node_modules
    main, _wt = _make_fixture(tmp_path)
    env = {**__import__("os").environ, "IP_RADAR_PREP_MAIN_ROOT": str(main)}
    r = subprocess.run(
        ["bash", str(SCRIPT), str(main)],
        capture_output=True, text=True, env=env, timeout=120,
    )
    assert r.returncode != 0
    assert "主检出" in r.stderr
    # 主检出的 node_modules 必须完好(守卫在删之前拦住)
    assert (main / "ops" / "node_modules" / "pi-ai" / "cli.js").read_text() == "// v1"


def test_state_dir_outside_worktree_invisible_to_git(tmp_path: Path) -> None:
    # review #1781 P1-2:指纹落 git 管理目录,git status 看不见——
    # 候选树(run-round.mjs 的 git worktree add)不含 ignore 行时不污染提交、
    # 不挡 git worktree remove
    main, wt = _make_fixture(tmp_path)
    subprocess.run(["git", "init", "-q", str(wt)], check=True, timeout=60)
    out = _run(SCRIPT, main, wt)
    assert "COPIED: ops/node_modules" in out
    assert not (wt / ".worktree-prep").exists()
    assert (_state_dir(wt) / "ops_node_modules").is_file()
    status = subprocess.run(
        ["git", "-C", str(wt), "status", "--porcelain"],
        capture_output=True, text=True, timeout=60,
    )
    assert status.returncode == 0
    # fixture 的 ops//frontend/ 本身是 untracked(真实工作树里有 .gitignore 兜);
    # 要害是状态目录对 git 不可见
    assert ".worktree-prep" not in status.stdout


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


def test_main_root_seam_validated(tmp_path: Path) -> None:
    # review #1781 P2-5:IP_RADAR_PREP_MAIN_ROOT 不像主检出时退 2,不静默指向错根
    fake = tmp_path / "not-a-main"
    fake.mkdir()
    env = {**__import__("os").environ, "IP_RADAR_PREP_MAIN_ROOT": str(fake)}
    _main, wt = _make_fixture(tmp_path)
    r = subprocess.run(
        ["bash", str(SCRIPT), str(wt)],
        capture_output=True, text=True, env=env, timeout=120,
    )
    assert r.returncode == 2
    assert "IP_RADAR_PREP_MAIN_ROOT" in r.stderr


def test_证红_旧脚本对陈旧副本只报已在(tmp_path: Path) -> None:
    # 用固定提交里的旧脚本证红(#1781 P0-1 回修:#1751 假红根因——
    # lockfile 变了之后旧脚本对已存在副本仍只报「OK(已在)」不刷新)
    repo_root = SCRIPT.resolve().parents[1]
    old = subprocess.run(
        ["git", "-C", str(repo_root), "show", f"{OLD_SCRIPT_COMMIT}:scripts/worktree-prep.sh"],
        capture_output=True, text=True, timeout=60,
    )
    if old.returncode != 0:
        pytest.skip(f"取不到固定提交 {OLD_SCRIPT_COMMIT} 的旧版脚本(浅克隆/对象被清)")
    old_script = tmp_path / "worktree-prep-old.sh"
    old_script.write_text(old.stdout, encoding="utf-8")
    old_script.chmod(0o755)
    # 旧脚本靠 git rev-parse 自定位主检出;临时目录不在仓内会解析到 /tmp,
    # 这里 git init 一个一次性仓让它定位回 tmp_path 本身
    subprocess.run(["git", "init", "-q", str(tmp_path)], check=True, timeout=60)
    main, wt = _make_fixture(tmp_path, main=tmp_path)  # 旧脚本把仓根当主检出
    _run(old_script, main, wt)
    (main / "ops" / "package-lock.json").write_text('{"lock": "v2"}\n', encoding="utf-8")
    (main / "ops" / "node_modules" / ".package-lock.json").write_text(
        '{"name": "ip-radar-ops", "lock": "v2"}\n', encoding="utf-8")
    cli = main / "ops" / "node_modules" / "pi-ai" / "cli.js"
    cli.write_text("// v2", encoding="utf-8")
    env = {**__import__("os").environ, "IP_RADAR_PREP_MAIN_ROOT": str(main)}
    r = subprocess.run(
        ["bash", str(old_script), str(wt)],  # 不带 --overwrite(#1751 当时的实际用法)
        capture_output=True, text=True, env=env, timeout=120,
    )
    assert r.returncode == 0
    assert "OK(已在): ops/node_modules" in r.stdout  # 证红:旧脚本不判陈旧
