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


# T2 复现 17:39 后的正确状态:两条在途 + 两条 running + 12 条 blocked → 退 0
# (任务书写的 10 条 blocked;实现时 12 张票全部写成 blocked,V3 不命中,
#  这是与任务书的有意偏离,断言以 12 为准)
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
    runs.mkdir()   # 两个输入都在,退 2 只能来自 --issues-file(复审 2110-r2 必改 B)
    pad = tmp_path / "SCRATCHPAD.md"
    write_pad(pad, [])
    missing = base_args(tmp_path, runs, pad, str(tmp_path / "nope.json"))
    r = run_check(missing)
    assert r.returncode == 2
    assert r.stdout == ""
    assert "issues-file" in r.stderr
    bad = tmp_path / "bad.json"
    bad.write_text("{not json")
    r = run_check(base_args(tmp_path, runs, pad, str(bad)))
    assert r.returncode == 2
    assert r.stdout == ""
    assert "issues-file" in r.stderr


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


def test_t12_default_root_is_main_checkout_even_from_worktree(tmp_path):
    """评审必改 2:缺省仓根必须是主检出,用真 git 仓 + 工作树钉住(CI 里也
    有判别力;把实现改回 return str(script_root) 时第一条断言红)。从工作树
    里跑时脚本所在仓根是工作树,而在途运行的 cwd 记的是主检出;按工作树过滤
    会把在途数成 0、running 行全被误报。"""
    import check_lane_fill as m
    main = tmp_path / "mainrepo"
    main.mkdir()
    (main / "f.txt").write_text("x\n")
    for cmd in (
        ["git", "init", "-q", str(main)],
        ["git", "-C", str(main), "add", "f.txt"],
        ["git", "-C", str(main), "-c", "user.name=t", "-c", "user.email=t@t",
         "commit", "-qm", "init"],
        ["git", "-C", str(main), "worktree", "add", "-q", str(tmp_path / "wt"), "-b", "wt"],
    ):
        subprocess.run(cmd, check=True, capture_output=True)
    assert Path(m.default_project_root(tmp_path / "wt")) == main.resolve()
    # 不在 git 仓里的目录原样返回
    bare = tmp_path / "notrepo"
    bare.mkdir()
    assert m.default_project_root(bare) == str(bare)


def test_t13_ocr_count_ignores_ancestors_and_junk():
    """评审必改 3:count_ocr_procs 的真实计数分支用可注入的 prober 喂假输出,
    两头都确定、不看机器现状:祖先进程(这里用真实的 os.getppid())剔除、
    非祖先的 pid 计数、非 pid 行(grep 干扰行)忽略。去掉祖先剔除时这条红。"""
    mod = _load_module()
    child = subprocess.Popen(["/bin/sleep", "30"])
    try:
        fake = f"{os.getppid()}\n{child.pid}\n{VENV_PY} bin/grep ocr_review_pr.py --pr\n"
        n = mod.count_ocr_procs(None, prober=lambda: fake)
    finally:
        child.kill()
        child.wait()
    assert n == 1


def test_t13b_cli_ocr_procs_override(tmp_path):
    """评审必改 3(CLI 层):覆盖值走 --ocr-procs,counts 如实反映。"""
    runs = tmp_path / "runs"
    runs.mkdir()
    make_run(runs, "aaaaaa0b-1111", "impl", os.getpid())
    pad = tmp_path / "SCRATCHPAD.md"
    write_pad(pad, [])
    args = base_args(tmp_path, runs, pad, issues_file(tmp_path, []))
    args[args.index("--ocr-procs") + 1] = "1"
    r = run_check(args + ["--json"])
    payload = json.loads(r.stdout.strip().splitlines()[-1])
    assert payload["counts"]["ocrProcs"] == 1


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


# 评审 Spec P3(主会话裁定改口径):cwd 在仓根之下(如 <仓根>/docs)的车道
# 也算在途;仓根之外的目录不算。
def test_cwd_under_project_root_counts_inflight(tmp_path):
    runs = tmp_path / "runs"
    make_run(runs, "abcddocs-1111", "impl", os.getpid(),
             project_root="/tmp/fake-project/docs")
    make_run(runs, "abcdelse-2222", "impl", os.getpid(),
             project_root="/elsewhere/other")
    pad = tmp_path / "SCRATCHPAD.md"
    write_pad(pad, [])
    r = run_check(base_args(tmp_path, runs, pad, issues_file(tmp_path, [])))
    assert r.returncode == 0
    assert "在途 1 路" in r.stdout


# T16 评审必改 1:runs 目录、台账文件缺失都退 2,stdout 空,stderr 点名输入
def test_t16_missing_inputs_exit_two(tmp_path):
    runs = tmp_path / "runs"
    runs.mkdir()
    pad = tmp_path / "SCRATCHPAD.md"
    write_pad(pad, [])
    issues = issues_file(tmp_path, [])
    # 台账缺失
    r = run_check(base_args(tmp_path, runs, tmp_path / "nope.md", issues))
    assert r.returncode == 2
    assert r.stdout == ""
    assert "台账" in r.stderr
    # runs 目录缺失
    r2 = run_check(base_args(tmp_path, runs / "nope", pad, issues))
    assert r2.returncode == 2
    assert r2.stdout == ""
    assert "runs" in r2.stderr


def test_t10c_bad_issue_element_is_input_error(tmp_path):
    """票清单里有元素不是带整数 number 的对象:退 2,不 traceback。"""
    runs = tmp_path / "runs"
    runs.mkdir()
    pad = tmp_path / "SCRATCHPAD.md"
    write_pad(pad, [])
    for bad in ('[{"title": "x"}]', '[{"number": "12"}]', '[12]', '[true]'):
        f = tmp_path / "bad.json"
        f.write_text(bad)
        r = run_check(base_args(tmp_path, runs, pad, str(f)))
        assert r.returncode == 2, (bad, r.stdout + r.stderr)
        assert r.stdout == ""
        assert "不是带整数 number 的对象" in r.stderr


def test_t10d_gh_bad_element_is_input_error(tmp_path, monkeypatch):
    mod = _load_module()
    fake_bin = tmp_path / "bin"
    fake_bin.mkdir()
    gh = fake_bin / "gh"
    gh.write_text("#!/bin/sh\necho '[{\"number\": \"12\"}]'\n")
    gh.chmod(0o755)
    monkeypatch.setenv("PATH", str(fake_bin))
    with pytest.raises(mod.InputError, match="不是带整数 number 的对象"):
        mod.load_issues(None)


def test_t17_half_written_multibyte_line_does_not_crash(tmp_path):
    """events.jsonl 是边跑边写的:行尾截断的多字节 UTF-8 序列抛的是
    UnicodeDecodeError(ValueError 的子类),不许 traceback(OCR-2110-1)。"""
    runs = tmp_path / "runs"
    # agent=None:文件里没有 step.started 行,循环会一直读到文件尾的半截字节
    # (有 step.started 时循环在那行就 break,读不到尾)。
    id1 = make_run(runs, "11111111-1111-4111-8111-111111111111", None, os.getpid())
    d = runs / id1
    body = (d / "events.jsonl").read_text(encoding="utf-8")
    (d / "events.jsonl").write_bytes(body.encode("utf-8") + b'{"type":"x","text":"\xe4\xb8')
    pad = tmp_path / "SCRATCHPAD.md"
    write_pad(pad, [])
    issues = issues_file(tmp_path, [])
    r = run_check(base_args(tmp_path, runs, pad, issues) + ["--json"])
    assert r.returncode in (0, 1), r.stdout + r.stderr
    assert "Traceback" not in r.stderr
    payload = json.loads(r.stdout.strip().splitlines()[-1])
    assert payload["counts"]["inflight"] == 1

