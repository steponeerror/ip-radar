"""scripts/sync_github_about.py 测试(#1378:GitHub About 源数字同步)。

跑法(仓根):<venv-python> -m pytest scripts/test_sync_github_about.py -q

钉什么:
- rewrite 纯函数:两句都替换(整串等于 DESC 换数后的结果,其他文字不动)、
  已一致时返回原文案加空改动说明(由调用方判「已一致」)、只命中一句也能改、
  一句都不命中返回 (None, [])、读数缺键抛 KeyError(无证据即无话);
- CLI 缺省只打印不写(不调 gh repo edit);数字已一致打「已一致」退 0;
  --apply 调 gh repo edit 且参数就是新文案;句式没命中退 3;gh 失败退 1;
  读数脚本失败退 1。
所有子进程经模块级 _run,测试直接替换该名字。
"""
from __future__ import annotations

import pathlib
import subprocess
import sys

import pytest

_REPO = pathlib.Path(__file__).resolve().parent.parent
sys.path.insert(0, str(_REPO / "scripts"))
import sync_github_about  # noqa: E402

DESC = ("One verdict per IP, in plain words — evidence, confidence, "
        "geo & ASN fused from 79 public intel sources. "
        "71/79 need no API key. One command, fully self-hosted.")

COUNTS = {"public_total": 80, "keyless_public": 72}


# ---------- rewrite 纯函数 ----------

def test_rewrite_replaces_both_numbers() -> None:
    new, changes = sync_github_about.rewrite(DESC, COUNTS)
    assert new is not None
    # 一审 P2-3:整串相等——只换数字,其他文字一字不动
    assert new == DESC.replace("79 public", "80 public").replace("71/79", "72/80")
    assert len(changes) == 2


def test_rewrite_missing_key_raises() -> None:
    # 一审 P3-2:读数缺键不得静默算「已一致」(无证据即无话)
    with pytest.raises(KeyError):
        sync_github_about.rewrite(DESC, {"public_total": 80})


def test_rewrite_already_consistent_unchanged() -> None:
    same = {"public_total": 79, "keyless_public": 71}
    new, changes = sync_github_about.rewrite(DESC, same)
    assert new == DESC
    assert changes == []


def test_rewrite_partial_match_still_rewrites() -> None:
    # 简介里只有第一句:仍要能把 79 改成 80
    only_first = "fused from 79 public intel sources. tail"
    new, changes = sync_github_about.rewrite(only_first, COUNTS)
    assert new == "fused from 80 public intel sources. tail"
    assert len(changes) == 1


def test_rewrite_no_match_returns_none() -> None:
    new, changes = sync_github_about.rewrite("nothing matches here", COUNTS)
    assert new is None
    assert changes == []


# ---------- CLI ----------

def _fake_counts_runner(counts: dict | None, rc: int = 0) -> "object":
    """假 _run:check_source_counts.py --json 返回给定读数;gh 调用记录并返回 0。"""
    import json

    gh_calls: list[list[str]] = []

    def fake_run(cmd, cwd=None):  # noqa: ANN001, ANN202
        if cmd[0] == "python3" and cmd[1].endswith("check_source_counts.py"):
            if rc != 0:
                return subprocess.CompletedProcess([], rc, "", "counts boom")
            return subprocess.CompletedProcess([], 0, json.dumps(counts), "")
        if cmd[:3] == ["gh", "repo", "view"]:
            return subprocess.CompletedProcess(
                [], 0, json.dumps({"description": DESC}), "")
        if cmd[:3] == ["gh", "repo", "edit"]:
            gh_calls.append(cmd)
            return subprocess.CompletedProcess([], 0, "", "")
        raise AssertionError(f"假 _run 没有匹配的规则:{cmd}")

    fake_run.gh_calls = gh_calls  # type: ignore[attr-defined]
    return fake_run


def test_cli_default_prints_only_no_edit(monkeypatch: pytest.MonkeyPatch,
                                         capsys: pytest.CaptureFixture) -> None:
    fake = _fake_counts_runner(COUNTS)
    monkeypatch.setattr(sync_github_about, "_run", fake)
    monkeypatch.setattr(sys, "argv", ["sync_github_about.py", "--repo", "steponeerror/ip-radar"])
    rc = sync_github_about.main()
    assert rc == 0
    assert fake.gh_calls == [], "缺省模式不得调 gh repo edit"
    out = capsys.readouterr().out
    # 一审 P2-3:上面那句是空断言(现读数行就有 80、当前简介行就有 DESC),
    # 改成钉住「将改成」段与新数字句
    assert "将改成" in out
    assert "80 public intel sources" in out


def test_cli_apply_edits_description(monkeypatch: pytest.MonkeyPatch,
                                     capsys: pytest.CaptureFixture) -> None:
    fake = _fake_counts_runner(COUNTS)
    monkeypatch.setattr(sync_github_about, "_run", fake)
    monkeypatch.setattr(sys, "argv", ["sync_github_about.py", "--apply", "--repo", "steponeerror/ip-radar"])
    rc = sync_github_about.main()
    assert rc == 0
    assert len(fake.gh_calls) == 1
    cmd = fake.gh_calls[0]
    assert cmd[:3] == ["gh", "repo", "edit"]
    # 新文案就是 --description 的参数
    i = cmd.index("--description")
    new_desc = cmd[i + 1]
    assert "80 public intel sources" in new_desc
    assert "72/80 need no API key" in new_desc


def test_cli_already_consistent_exit0(monkeypatch: pytest.MonkeyPatch,
                                      capsys: pytest.CaptureFixture) -> None:
    fake = _fake_counts_runner({"public_total": 79, "keyless_public": 71})
    monkeypatch.setattr(sync_github_about, "_run", fake)
    monkeypatch.setattr(sys, "argv", ["sync_github_about.py", "--apply", "--repo", "steponeerror/ip-radar"])
    rc = sync_github_about.main()
    assert rc == 0
    assert "已一致" in capsys.readouterr().out
    assert fake.gh_calls == [], "已一致不得再调 gh repo edit"


def test_cli_no_pattern_match_exit3(monkeypatch: pytest.MonkeyPatch,
                                    capsys: pytest.CaptureFixture) -> None:
    desc = "some unrelated description"
    fake = _fake_counts_runner(COUNTS)
    orig_view = fake

    def fake_run(cmd, cwd=None):  # noqa: ANN001, ANN202
        if cmd[:3] == ["gh", "repo", "view"]:
            import json
            return subprocess.CompletedProcess(
                [], 0, json.dumps({"description": desc}), "")
        return orig_view(cmd, cwd=cwd)

    monkeypatch.setattr(sync_github_about, "_run", fake_run)
    monkeypatch.setattr(sys, "argv", ["sync_github_about.py", "--apply", "--repo", "steponeerror/ip-radar"])
    rc = sync_github_about.main()
    assert rc == 3
    out = capsys.readouterr().out
    assert desc in out and "手工" in out


@pytest.mark.parametrize("url,expect", [
    ("git@github.com:steponeerror/ip-radar.git", "steponeerror/ip-radar"),
    ("https://github.com/steponeerror/ip-radar", "steponeerror/ip-radar"),
])
def test_repo_slug_parses_common_remote_forms(
        monkeypatch: pytest.MonkeyPatch, url: str, expect: str) -> None:
    # 一审 P2-3:repo_slug() 此前无用例;两种远端形态都要认
    monkeypatch.setattr(
        sync_github_about, "_run",
        lambda cmd, cwd=None: subprocess.CompletedProcess([], 0, url + "\n", ""))
    assert sync_github_about.repo_slug() == expect


def test_repo_slug_unparseable_returns_empty(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(
        sync_github_about, "_run",
        lambda cmd, cwd=None: subprocess.CompletedProcess([], 0, "justtext\n", ""))
    assert sync_github_about.repo_slug() == ""


def test_cli_gh_edit_failure_exit1(monkeypatch: pytest.MonkeyPatch) -> None:
    fake = _fake_counts_runner(COUNTS)

    def fake_run(cmd, cwd=None):  # noqa: ANN001, ANN202
        if cmd[:3] == ["gh", "repo", "edit"]:
            return subprocess.CompletedProcess([], 1, "", "gh boom")
        return fake(cmd, cwd=cwd)

    monkeypatch.setattr(sync_github_about, "_run", fake_run)
    monkeypatch.setattr(sys, "argv", ["sync_github_about.py", "--apply", "--repo", "steponeerror/ip-radar"])
    assert sync_github_about.main() == 1


def test_cli_gh_view_failure_exit1(monkeypatch: pytest.MonkeyPatch) -> None:
    # 一审 P3-3:gh repo view 失败退 1 的路径此前无用例
    fake = _fake_counts_runner(COUNTS)

    def fake_run(cmd, cwd=None):  # noqa: ANN001, ANN202
        if cmd[:3] == ["gh", "repo", "view"]:
            return subprocess.CompletedProcess([], 1, "", "view boom")
        return fake(cmd, cwd=cwd)

    monkeypatch.setattr(sync_github_about, "_run", fake_run)
    monkeypatch.setattr(sys, "argv", ["sync_github_about.py", "--repo", "steponeerror/ip-radar"])
    assert sync_github_about.main() == 1


def test_cli_counts_failure_exit1(monkeypatch: pytest.MonkeyPatch) -> None:
    fake = _fake_counts_runner(None, rc=1)
    monkeypatch.setattr(sync_github_about, "_run", fake)
    monkeypatch.setattr(sys, "argv", ["sync_github_about.py", "--repo", "steponeerror/ip-radar"])
    assert sync_github_about.main() == 1
