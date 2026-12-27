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
- 「分支数异常退 1」红在 test_too_many_branches:去掉 MAX_BRANCHES 闸必红;
- 「远端 / gh 读取失败退 1」红在 test_read_failure。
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
    assert [(h["branch"], h["pr"]) for h in hits] == [("fix/a", 7)], hits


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
    hits = _collect(monkeypatch, branches=["master"], prs=[])
    assert hits == [], hits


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
    rc, out = _main(monkeypatch, [])
    assert rc == 1 and "分支数异常" in out, (rc, out)


def test_read_failure(monkeypatch: pytest.MonkeyPatch) -> None:
    _fake(monkeypatch, branches=[], prs=[], fail="ls-remote")
    with pytest.raises(SystemExit) as ei:
        check_stale_branches._remote_branches()
    assert ei.value.code == 1
    _fake(monkeypatch, branches=[], prs=[], fail="gh")
    with pytest.raises(SystemExit) as ei:
        check_stale_branches._pr_index()
    assert ei.value.code == 1
