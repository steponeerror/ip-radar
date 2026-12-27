"""#2109 派发空位检查门的测试。

夹具全部用临时目录与假 pid,不依赖真实在途车道与真实台账。
"""

import json
import os
import subprocess
import sys
from pathlib import Path

import pytest

SCRIPT = Path(__file__).resolve().parent / "check_lane_fill.py"
VENV_PY = sys.executable


def run_check(args, cwd=None):
    return subprocess.run(
        [VENV_PY, str(SCRIPT)] + args,
        capture_output=True,
        text=True,
        cwd=cwd,
        timeout=60,
    )


def make_run(runs_dir: Path, run_id: str, agent: str | None, pid: int | None,
             project_root: str = "/tmp/fake-project") -> str:
    """造一个 events.jsonl;pid=None 表示第一行没有 pid 字段。"""
    d = runs_dir / run_id
    d.mkdir(parents=True)
    first = {"type": "subagent.run.started", "ts": 1, "runId": run_id,
             "mode": "single", "cwd": project_root}
    if pid is not None:
        first["pid"] = pid
    lines = [json.dumps(first)]
    if agent is not None:
        lines.append(json.dumps({"type": "subagent.step.started", "ts": 2,
                                 "runId": run_id, "stepIndex": 0, "agent": agent}))
    (d / "events.jsonl").write_text("\n".join(lines) + "\n")
    return run_id


def find_dead_pid() -> int:
    for pid in range(2 ** 21, 2 ** 22):
        try:
            os.kill(pid, 0)
        except ProcessLookupError:
            return pid
        except PermissionError:
            continue
    pytest.fail("找不到不存在的 pid")


def write_pad(path: Path, lines: list[str]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text("\n".join(lines) + "\n")


def issues_file(tmp_path: Path, numbers_titles: list[tuple[int, str]]) -> str:
    p = tmp_path / "issues.json"
    p.write_text(json.dumps(
        [{"number": n, "title": t, "body": ""} for n, t in numbers_titles]))
    return str(p)


def base_args(tmp_path, runs_dir, pad, issues, project_root="/tmp/fake-project"):
    return ["--runs-dir", str(runs_dir), "--scratchpad", str(pad),
            "--issues-file", issues, "--project-root", project_root,
            "--ocr-procs", "0"]


ISSUES_12 = [(2000 + i, f"票 {i}") for i in range(12)]


# T1 复现 17:33:两条 flash 在途、台账没有带标签行、12 张票 → V3 命中退 1,列出 12 个票号
def test_t1_v3_twelve_issues_not_queued(tmp_path):
    runs = tmp_path / "runs"
    make_run(runs, "aaaaaaaa-1111", "impl", os.getpid())
    make_run(runs, "bbbbbbbb-2222", "impl", os.getpid())
    pad = tmp_path / "SCRATCHPAD.md"
    write_pad(pad, ["- [ ] 与派发无关的旧行,没有标签"])
    issues = issues_file(tmp_path, ISSUES_12)
    r = run_check(base_args(tmp_path, runs, pad, issues))
    assert r.returncode == 1
    assert "[V3]" in r.stdout
    for n, _t in ISSUES_12:
        assert str(n) in r.stdout


# T2 复现 17:39 后的正确状态:两条在途 + 两条 running + 10 条 blocked → 退 0
def test_t2_all_correct_exit_zero(tmp_path):
    runs = tmp_path / "runs"
    id1 = make_run(runs, "11111111-1111-1111-1111-111111111111", "impl", os.getpid())
    id2 = make_run(runs, "22222222-2222-2222-2222-222222222222", "impl", os.getpid())
    pad = tmp_path / "SCRATCHPAD.md"
    lines = [f"- [ ] [running:{i[:8]} flash] 活 {i[:8]} · 依据 · 无任务书"
             for i in (id1, id2)]
    lines += [f"- [ ] [blocked:等所有者] 票 {2000 + i} · 票号 #{2000 + i} · 无任务书"
              for i in range(12)]
    write_pad(pad, lines)
    issues = issues_file(tmp_path, ISSUES_12)
    r = run_check(base_args(tmp_path, runs, pad, issues))
    assert r.returncode == 0, r.stdout + r.stderr
    assert "在途 2 路" in r.stdout
    assert "ready 0 / running 2 / blocked 12" in r.stdout


# T3 空位没派:两条 flash 在途 + 三行 [ready] → V1 命中退 1,三个活名都在输出
def test_t3_v1_ready_with_free_flash(tmp_path):
    runs = tmp_path / "runs"
    make_run(runs, "cccccccc-1111", "impl", os.getpid())
    make_run(runs, "cccccccc-2222", "impl", os.getpid())
    pad = tmp_path / "SCRATCHPAD.md"
    names = ["事实包甲", "事实包乙", "任务书草稿丙"]
    lines = [f"- [ ] [ready] {n} · 所有者 17:33 · docs/task-{n}.md" for n in names]
    write_pad(pad, lines)
    issues = issues_file(tmp_path, [])
    r = run_check(base_args(tmp_path, runs, pad, issues))
    assert r.returncode == 1
    assert "[V1] 空位没派" in r.stdout
    for n in names:
        assert n in r.stdout
        assert f"docs/task-{n}.md" in r.stdout


# T4 glm54 满时 [ready:glm54] 不命中;[ready] 仍命中
def test_t4_glm54_full_but_flash_ready_hits(tmp_path):
    runs = tmp_path / "runs"
    make_run(runs, "dddddddd-1111", "reviewer", os.getpid())
    make_run(runs, "dddddddd-2222", "arch-designer", os.getpid())
    pad = tmp_path / "SCRATCHPAD.md"
    write_pad(pad, ["- [ ] [ready:glm54] 评审甲 · 票 #1 · docs/r.md"])
    issues = issues_file(tmp_path, [])
    r = run_check(base_args(tmp_path, runs, pad, issues))
    assert r.returncode == 0, r.stdout
    assert "glm54 0" in r.stdout  # 空位 glm54 0
    write_pad(pad, ["- [ ] [ready:glm54] 评审甲 · 票 #1 · docs/r.md",
                    "- [ ] [ready] 事实包乙 · 所有者 · docs/f.md"])
    r = run_check(base_args(tmp_path, runs, pad, issues))
    assert r.returncode == 1
    assert "事实包乙" in r.stdout


# T5 总数帽:12 条 flash 在途 + [ready] → 不命中,尾行「车道已满」
def test_t5_total_cap_full(tmp_path):
    runs = tmp_path / "runs"
    for i in range(12):
        make_run(runs, f"eeeeeeee-{i:04d}", "impl", os.getpid())
    pad = tmp_path / "SCRATCHPAD.md"
    write_pad(pad, ["- [ ] [ready] 事实包 · 所有者 · docs/f.md"])
    issues = issues_file(tmp_path, [])
    r = run_check(base_args(tmp_path, runs, pad, issues))
    assert r.returncode == 0, r.stdout
    assert "车道已满" in r.stdout
    assert "[V1]" not in r.stdout


# T6 死 pid 不算在途 → running 台账在清单里找不到 → V2 命中
def test_t6_dead_pid_v2(tmp_path):
    dead = find_dead_pid()
    runs = tmp_path / "runs"
    run_id = make_run(runs, "ffffff01-1111-1111-1111-111111111111",
                      "impl", dead)
    pad = tmp_path / "SCRATCHPAD.md"
    write_pad(pad, [f"- [ ] [running:{run_id[:8]} flash] 死车道活 · 票 #9 · 无任务书"])
    issues = issues_file(tmp_path, [])
    r = run_check(base_args(tmp_path, runs, pad, issues))
    assert r.returncode == 1
    assert "[V2]" in r.stdout
    assert run_id[:8] in r.stdout
    assert "在途 0 路" in r.stdout


# T7 第一行没有 pid 的运行(工作流)不计入在途
def test_t7_no_pid_not_counted(tmp_path):
    runs = tmp_path / "runs"
    make_run(runs, "aaaaaaa7-1111", None, None)
    pad = tmp_path / "SCRATCHPAD.md"
    write_pad(pad, [])
    issues = issues_file(tmp_path, [])
    r = run_check(base_args(tmp_path, runs, pad, issues))
    assert r.returncode == 0
    assert "在途 0 路" in r.stdout


# T8 没标签的旧行与已勾行都被忽略 → 退 0
def test_t8_old_and_checked_lines_ignored(tmp_path):
    runs = tmp_path / "runs"
    make_run(runs, "aaaaaaa8-1111", "impl", os.getpid())
    pad = tmp_path / "SCRATCHPAD.md"
    write_pad(pad, [
        "- [ ] 旧的没标签行:加源前事实包",
        "- [x] [ready] 已勾的行不算",
        "普通文字行",
        "",
    ])
    issues = issues_file(tmp_path, [])
    r = run_check(base_args(tmp_path, runs, pad, issues))
    assert r.returncode == 0, r.stdout
    assert "ready 0 / running 0 / blocked 0" in r.stdout


# T9 机器评审进程占 glm54:--ocr-procs 2 → glm54 空位 0,[ready:glm54] 不命中
def test_t9_ocr_procs_fill_glm54(tmp_path):
    runs = tmp_path / "runs"
    make_run(runs, "aaaaaaa9-1111", "impl", os.getpid())
    pad = tmp_path / "SCRATCHPAD.md"
    write_pad(pad, ["- [ ] [ready:glm54] 评审甲 · 票 #1 · docs/r.md"])
    issues = issues_file(tmp_path, [])
    args = base_args(tmp_path, runs, pad, issues)
    args[args.index("--ocr-procs") + 1] = "2"
    r = run_check(args)
    assert r.returncode == 0, r.stdout
    assert "glm54 0" in r.stdout


# T10 issues 文件缺失或 JSON 坏 → 退 2,stdout 空
def test_t10_bad_issues_file(tmp_path):
    runs = tmp_path / "runs"
    pad = tmp_path / "SCRATCHPAD.md"
    write_pad(pad, [])
    missing = base_args(tmp_path, runs, pad, str(tmp_path / "nope.json"))
    r = run_check(missing)
    assert r.returncode == 2
    assert r.stdout == ""
    bad = tmp_path / "bad.json"
    bad.write_text("{not json")
    r = run_check(base_args(tmp_path, runs, pad, str(bad)))
    assert r.returncode == 2
    assert r.stdout == ""


# T11 --json:结构与计数对得上,人读的行不进 stdout
def test_t11_json_mode(tmp_path):
    runs = tmp_path / "runs"
    id1 = make_run(runs, "aaaaaa11-1111-1111-1111-111111111111", "impl", os.getpid())
    make_run(runs, "aaaaaa11-2222", "reviewer", os.getpid())
    make_run(runs, "aaaaaa11-3333", "worker", os.getpid())
    pad = tmp_path / "SCRATCHPAD.md"
    write_pad(pad, [
        f"- [ ] [running:{id1[:8]} flash] 在跑的活 · 票 #1 · 无任务书",
        "- [ ] [ready] 待派的活 · 所有者 · docs/f.md",
        "- [ ] [blocked:等日期] 等的活 · #2000 · 无任务书",
    ])
    issues = issues_file(tmp_path, [(2000, "日期票"), (2100, "没入队的票")])
    args = base_args(tmp_path, runs, pad, issues) + ["--json"]
    r = run_check(args)
    assert r.returncode == 1
    data = json.loads(r.stdout)
    assert set(data.keys()) >= {"v1", "v2", "v3", "counts"}
    assert data["v3"] == [{"number": 2100, "title": "没入队的票"}]
    assert data["v1"][0]["items"] == ["待派的活"]
    c = data["counts"]
    assert c["inflight"] == 3 and c["flash"] == 1 and c["glm54"] == 1 and c["other"] == 1
    assert c["flashFree"] == 12 - 3 and c["glm54Free"] == 2 - 1
    assert c["ready"] == 1 and c["running"] == 1 and c["blocked"] == 1


# 其他名字(含 -local、worker)归 other,不计两类
def test_other_lane_names(tmp_path):
    runs = tmp_path / "runs"
    make_run(runs, "bbbbbb0a-1111", "impl-local", os.getpid())
    pad = tmp_path / "SCRATCHPAD.md"
    write_pad(pad, [])
    r = run_check(base_args(tmp_path, runs, pad, issues_file(tmp_path, [])))
    assert r.returncode == 0
    assert "other 1" in r.stdout


def test_t12_default_root_is_main_checkout_even_from_worktree():
    """评审前主会话补(#2109):缺省仓根必须是主检出。从工作树里跑时脚本
    所在仓根是工作树,而在途运行的 cwd 记的是主检出;按工作树过滤会把
    在途数成 0、running 行全被误报。"""
    import check_lane_fill as m
    script_root = Path(m.__file__).resolve().parent.parent
    root = Path(m.default_project_root(script_root))
    common = Path(subprocess.run(
        ["git", "-C", str(script_root), "rev-parse", "--git-common-dir"],
        capture_output=True, text=True, check=True).stdout.strip())
    if not common.is_absolute():
        common = script_root / common
    assert root == common.resolve().parent
    assert (root / ".git").exists()


def test_t13_ocr_count_ignores_own_ancestor_shell(tmp_path):
    """祖先进程的命令行里恰好带着「ocr_review_pr.py --pr」这几个字时不算机器
    评审在跑(主会话包着本脚本的那层 bash 撞过,读数多 1)。外层 bash 不用
    exec:用了它 bash 就被 python 顶替,命令行里那几个字随之消失,用例会是
    恒真的(第一版就这么写错过,变异核对不红)。"""
    runs_dir, pad = tmp_path / "runs", tmp_path / "pad" / "SCRATCHPAD.md"
    issues = issues_file(tmp_path, [])
    write_pad(pad, [])
    cmd = ("# ocr_review_pr.py --pr\n"
           f"{VENV_PY} {SCRIPT} --json --runs-dir {runs_dir} "
           f"--scratchpad {pad} --issues-file {issues} "
           "--project-root /tmp/fake-project")
    cp = subprocess.run(["bash", "-c", cmd], capture_output=True, text=True, timeout=60)
    assert cp.returncode in (0, 1), cp.stderr
    payload = json.loads(cp.stdout.strip().splitlines()[-1])
    assert payload["counts"]["ocrProcs"] == 0


def _load_module():
    import importlib.util
    spec = importlib.util.spec_from_file_location("check_lane_fill_under_test", SCRIPT)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def test_t14_gh_timeout_is_input_error_not_traceback(tmp_path, monkeypatch):
    """gh 超时抛的是 subprocess.TimeoutExpired(不是 OSError):要变成 InputError
    (退 2),不许 traceback(OCR-2110-1)。用一个只会睡的假 gh 把超时调小来证。"""
    mod = _load_module()
    fake_bin = tmp_path / "bin"
    fake_bin.mkdir()
    gh = fake_bin / "gh"
    gh.write_text("#!/bin/sh\n/bin/sleep 30\n")
    gh.chmod(0o755)
    monkeypatch.setenv("PATH", str(fake_bin))
    monkeypatch.setattr(mod, "GH_TIMEOUT_S", 0.3)
    with pytest.raises(mod.InputError, match="秒没回"):
        mod.load_issues(None)


def test_t14b_gh_bad_json_is_input_error(tmp_path, monkeypatch):
    mod = _load_module()
    fake_bin = tmp_path / "bin"
    fake_bin.mkdir()
    gh = fake_bin / "gh"
    gh.write_text("#!/bin/sh\necho 'not json'\n")
    gh.chmod(0o755)
    monkeypatch.setenv("PATH", str(fake_bin))
    with pytest.raises(mod.InputError, match="不是 JSON"):
        mod.load_issues(None)


def test_t15_running_id_uppercase_or_short_still_matches(tmp_path):
    """台账里记大写 runId 前缀、或只记前 4 位,都算对上在途车道,不报 V2。"""
    runs = tmp_path / "runs"
    make_run(runs, "d092fb1a-1111-4111-8111-111111111111", "impl", os.getpid())
    pad = tmp_path / "SCRATCHPAD.md"
    write_pad(pad, ["- [ ] [running:D092FB1A 卡四] 活甲 · 依据 · 无任务书",
                    "- [ ] [running:d092 卡四] 活乙 · 依据 · 无任务书"])
    issues = issues_file(tmp_path, [])
    r = run_check(base_args(tmp_path, runs, pad, issues) + ["--json"])
    payload = json.loads(r.stdout.strip().splitlines()[-1])
    assert payload["v2"] == []
    assert payload["counts"]["running"] == 2

