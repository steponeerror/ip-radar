"""scripts/check_stale_branches.py 测试(#2094):假的 git / gh 输出,
不联网。钉行为不钉内部名:

- 「PR 已合并的分支被报出」红在 test_merged_branch_reported:collect 改成
  跳过 MERGED(只报无 PR 老分支)时必红;
- 「PR 关闭未合并的分支被报出」红在 test_closed_branch_reported;
- 「还有开着的 PR 的分支不报」红在 test_open_pr_branch_skipped:把
  OPEN 当命中时必红;
- 「没有 PR 且最后提交超过 max-age-days 的分支被报出」红在
  test_old_no_pr_branch_reported;
- 「没有 PR 但足够新的分支不报」红在 test_fresh_no_pr_branch_skipped;
- 「master 永不报」红在 test_master_skipped;
- 「有命中退 1、无命中退 0」红在 test_exit_codes;
- 「--json 输出机器可读」红在 test_json_output;
- 「分支数异常退 2」红在 test_too_many_branches:去掉 MAX_BRANCHES 闸必红
  (review-2096 P1:读失败与异常都不许被当成「命中」开票,退出码三分:0 干净 / 1 命中 / 2 不可信);
- 「远端 / gh 读取失败退 2 且 stdout 保持纯 JSON」红在 test_read_failure
  (review-2096 P1:报错改走 stderr,--json 模式的 stdout 必须能被 json.load);
- 「PR 名单可能被截断时退 2」红在 test_pr_list_truncated:
  去掉 _pr_index 的 len>=limit 闸必红(review-2096 P2:--limit 1000 两周后静默触顶);
- 「同分支多 PR 只计一条 hit、reason 列全部 PR 号」红在 test_multi_pr_branch_single_hit
  (review-2096 P3:旧代码按 PR 数重复计 hit);
- 「gh 输出不是合法 JSON 时退 2 且报错在 stderr」红在 test_bad_json_exit_2
  (review-2096 r2 P3:未捕获异常退 1 与「命中」同码,workflow 会误记 result=stale)。
"""
from __future__ import annotations

import io
import json
import pathlib
import subprocess
import sys
from contextlib import redirect_stdout
from datetime import datetime, timezone

import pytest

_REPO = pathlib.Path(__file__).resolve().parent.parent
sys.path.insert(0, str(_REPO / "scripts"))
import check_stale_branches  # noqa: E402

NOW = datetime(2026, 12, 27, 12, 0, 0, tzinfo=timezone.utc)


def _days_ago(n: int) -> str:
    from datetime import timedelta
    return (NOW - timedelta(days=n)).strftime("%Y-%m-%dT%H:%M:%SZ")


def _fake(monkeypatch: pytest.MonkeyPatch, *, branches: list[str],
          prs: list[dict], commit_dates: dict[str, str] | None = None,
          fail: str | None = None) -> None:
    """把模块的三个读数函数全部换成假数据源(fail = 模拟哪一步读失败)。"""
    dates = commit_dates or {}
    slug = "steponeerror/ip-radar"

    def fake_run(cmd: list[str]) -> subprocess.CompletedProcess:
        if fail == "ls-remote" and cmd[:2] == ["git", "ls-remote"]:
            return subprocess.CompletedProcess(cmd, 128, "", "fatal: network down")
        if fail == "gh" and cmd[:2] == ["gh", "pr"]:
            return subprocess.CompletedProcess(cmd, 1, "", "gh: error")
        if cmd[:2] == ["git", "ls-remote"]:
            out = "".join(f"deadbe{i}\trefs/heads/{b}\n" for i, b in enumerate(branches))
            return subprocess.CompletedProcess(cmd, 0, out, "")
        if cmd[:2] == ["gh", "repo"]:
            return subprocess.CompletedProcess(cmd, 0, slug + "\n", "")
        if cmd[:3] == ["gh", "pr", "list"]:
            return subprocess.CompletedProcess(cmd, 0, json.dumps(prs), "")
        if cmd[:2] == ["gh", "api"]:
            # 分支名可含斜杠(unit/d),按 /commits/ 前缀剥,不用 rsplit('/')
            b = cmd[2].split("/commits/", 1)[1]
            if b in dates:
                return subprocess.CompletedProcess(cmd, 0, dates[b] + "\n", "")
            return subprocess.CompletedProcess(cmd, 1, "", "No commit found")
        raise AssertionError(f"假 _run 没有匹配的命令:{cmd}")

    monkeypatch.setattr(check_stale_branches, "_run", fake_run)


def _main(monkeypatch: pytest.MonkeyPatch, argv: list[str]) -> tuple[int, str]:
    monkeypatch.setattr(sys, "argv", ["check_stale_branches.py", *argv])
    buf = io.StringIO()
    with redirect_stdout(buf):
        rc = check_stale_branches.main()
    return rc, buf.getvalue()


def _collect(monkeypatch: pytest.MonkeyPatch, **kw) -> list[dict]:
    _fake(monkeypatch, **kw)
    hits, _ = check_stale_branches.collect(max_age_days=3, now=NOW)
    return hits


def test_merged_branch_reported(monkeypatch: pytest.MonkeyPatch) -> None:
    hits = _collect(monkeypatch, branches=["fix/a"], prs=[
        {"number": 7, "state": "MERGED", "headRefName": "fix/a"}])
    assert [(h["branch"], h["pr"]) for h in hits] == [("fix/a", [7])], hits


def test_closed_branch_reported(monkeypatch: pytest.MonkeyPatch) -> None:
    hits = _collect(monkeypatch, branches=["fix/b"], prs=[
        {"number": 8, "state": "CLOSED", "headRefName": "fix/b"}])
    assert hits and "关闭未合并" in hits[0]["reason"], hits


def test_open_pr_branch_skipped(monkeypatch: pytest.MonkeyPatch) -> None:
    hits = _collect(monkeypatch, branches=["fix/c"], prs=[
        {"number": 9, "state": "OPEN", "headRefName": "fix/c"}])
    assert hits == [], hits


def test_old_no_pr_branch_reported(monkeypatch: pytest.MonkeyPatch) -> None:
    hits = _collect(monkeypatch, branches=["unit/d"], prs=[],
                    commit_dates={"unit/d": _days_ago(10)})
    assert hits and hits[0]["age_days"] == 10, hits


def test_fresh_no_pr_branch_skipped(monkeypatch: pytest.MonkeyPatch) -> None:
    hits = _collect(monkeypatch, branches=["unit/e"], prs=[],
                    commit_dates={"unit/e": _days_ago(1)})
    assert hits == [], hits


def test_master_skipped(monkeypatch: pytest.MonkeyPatch) -> None:
    # review-2096 P2:必须给 master 一个足够老的提交时间,否则把 master 豁免
    # 删掉后 age is None 也会跳过,测试空转绿。commit_lookup 失败的跳过由
    # test_no_pr_commit_lookup_failure_skipped 单独钉。
    hits = _collect(monkeypatch, branches=["master"], prs=[],
                    commit_dates={"master": _days_ago(10)})
    assert hits == [], hits


def test_no_pr_commit_lookup_failure_skipped(monkeypatch: pytest.MonkeyPatch) -> None:
    """无 PR 分支查提交时间失败(age is None)→ 跳过不判(无证据即无话)。
    CHANGELOG #2094 条目声明的用例;删掉 collect 的 `if age is None: continue`
    后本用例必红。"""
    hits = _collect(monkeypatch, branches=["unit/f"], prs=[], commit_dates={})
    assert hits == [], hits


def test_multi_pr_branch_single_hit(monkeypatch: pytest.MonkeyPatch) -> None:
    """同一分支挂多个 PR(先关再重开是常见动作)只计一条 hit,
    reason 列全部 PR 号,不按 PR 数重复计(review-2096 P3)。"""
    hits = _collect(monkeypatch, branches=["fix/g"], prs=[
        {"number": 11, "state": "MERGED", "headRefName": "fix/g"},
        {"number": 12, "state": "CLOSED", "headRefName": "fix/g"}])
    assert len(hits) == 1, hits
    assert hits[0]["pr"] == [11, 12], hits
    assert "#11" in hits[0]["reason"] and "#12" in hits[0]["reason"], hits


def test_pr_list_truncated(monkeypatch: pytest.MonkeyPatch) -> None:
    """gh pr list 取回条数达到 --limit = 名单可能被截断、结果不可信 → 退 2
    (review-2096 P2:静默截断会把仍开着的旧 PR 分支误报成「无 PR 且陈旧」)。"""
    prs = [{"number": i, "state": "OPEN", "headRefName": "p%d" % i}
           for i in range(1, check_stale_branches.PR_LIST_LIMIT + 1)]
    monkeypatch.setattr(sys, "argv", ["check_stale_branches.py", "--json"])
    _fake(monkeypatch, branches=["fix/a"], prs=prs)
    with pytest.raises(SystemExit) as ei:
        check_stale_branches.main()
    assert ei.value.code == 2, ei.value.code


def test_bad_json_exit_2(monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture) -> None:
    """gh pr list 输出不是合法 JSON → 未捕获异常不许以退码 1(命中)漏出,
    统一收成退 2 + stderr 报错,与「读失败退 2」同一口径(review-2096 r2 P3)。"""
    monkeypatch.setattr(sys, "argv", ["check_stale_branches.py"])

    def fake_run(cmd: list[str]) -> subprocess.CompletedProcess:
        if cmd[:3] == ["gh", "pr", "list"]:
            return subprocess.CompletedProcess(cmd, 0, "<html>gateway error</html>", "")
        if cmd[:2] == ["git", "ls-remote"]:
            return subprocess.CompletedProcess(cmd, 0, "deadbeef\trefs/heads/fix/a\n", "")
        if cmd[:2] == ["gh", "repo"]:
            return subprocess.CompletedProcess(cmd, 0, "steponeerror/ip-radar\n", "")
        raise AssertionError(f"假 _run 没有匹配的命令:{cmd}")

    monkeypatch.setattr(check_stale_branches, "_run", fake_run)
    rc = check_stale_branches.main()
    assert rc == 2, rc
    captured = capsys.readouterr()
    assert captured.out == "", "stdout 混入了报错文本"
    assert captured.err.strip() != "", "stderr 没有报错"


def test_exit_codes(monkeypatch: pytest.MonkeyPatch) -> None:
    _fake(monkeypatch, branches=["fix/a"], prs=[
        {"number": 7, "state": "MERGED", "headRefName": "fix/a"}])
    rc, out = _main(monkeypatch, [])
    assert rc == 1 and "fix/a" in out, (rc, out)
    _fake(monkeypatch, branches=["master"], prs=[])
    rc, out = _main(monkeypatch, [])
    assert rc == 0 and "无命中" in out, (rc, out)


def test_json_output(monkeypatch: pytest.MonkeyPatch) -> None:
    _fake(monkeypatch, branches=["fix/a"], prs=[
        {"number": 7, "state": "MERGED", "headRefName": "fix/a"}])
    rc, out = _main(monkeypatch, ["--json"])
    assert rc == 1
    data = json.loads(out)
    assert data["count"] == 1 and data["hits"][0]["branch"] == "fix/a", data


def test_too_many_branches(monkeypatch: pytest.MonkeyPatch) -> None:
    branches = [f"b{i}" for i in range(61)]
    dates = {b: _days_ago(10) for b in branches}
    _fake(monkeypatch, branches=branches, prs=[], commit_dates=dates)
    hits, lines = check_stale_branches.collect(max_age_days=3, now=NOW)
    assert hits == [] and any("分支数异常" in ln for ln in lines), lines
    # review-2096 P1:异常不是命中,退 2(workflow 据此不动工单),人读 / JSON 两模式一致
    rc, out = _main(monkeypatch, [])
    assert rc == 2 and "分支数异常" in out, (rc, out)
    rc, out = _main(monkeypatch, ["--json"])
    assert rc == 2 and json.loads(out)["hits"] == [], (rc, out)


def test_read_failure(monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture) -> None:
    """读失败(review-2096 P1):走 main() 钉行为——退 2、报错在 stderr、
    stdout 不落任何非 JSON 文本(--json 模式的 stdout 会被 workflow 原样
    贴进工单,混入报错文本就会开出假票)。"""
    monkeypatch.setattr(sys, "argv", ["check_stale_branches.py", "--json"])
    _fake(monkeypatch, branches=[], prs=[], fail="ls-remote")
    with pytest.raises(SystemExit) as ei:
        check_stale_branches.main()
    assert ei.value.code == 2, ei.value.code
    captured = capsys.readouterr()  # readouterr 会清空捕获,一次性取出
    assert captured.out == "", "stdout 混入了报错文本"
    assert "git ls-remote" in captured.err
    _fake(monkeypatch, branches=[], prs=[], fail="gh")
    with pytest.raises(SystemExit) as ei:
        check_stale_branches.main()
    assert ei.value.code == 2, ei.value.code
    captured = capsys.readouterr()
    assert captured.out == "", "stdout 混入了报错文本"
    assert "gh pr list" in captured.err
