"""scripts/merge_pr.py 测试(#1337;2026-12-18 评审 P1×5 + P2×8 后重写,
二审 P2×9 补钉)。

跑法(仓根):<venv-python> -m pytest scripts/test_merge_pr.py -q

钉什么(每条写明在什么变异下会红;括号里是评审条目号):
- 「SKIPPED 算过」(P1-2)红在 test_decide_open_skipped_fixture:真实抓取
  (#1324,11 SUCCESS + 1 SKIPPED)只把 state 改成 OPEN,判定把 SKIPPED
  当败时必红;
- 「失败即拒绝」(P1-2)红在 test_decide_* 系列:UNKNOWN(state 还在算)、
  IN_PROGRESS(status 非 COMPLETED)、rollup 为空、STARTUP_FAILURE /
  ACTION_REQUIRED(白名单外)、state=CLOSED 全部拒绝;
- 「StatusContext 不被拒成 ?」(二审 P2-3)红在 test_decide_status_context:
  只有 context / state 字段的条目,SUCCESS 算过、PENDING / EXPECTED 算未
  完成、FAILURE 算未过且原因点名 context 名;
- 「已合并 PR 走已合并类别」(P1-2)红在 test_decide_merged_fixture:
  #1324 真实抓取补 state=MERGED,decide 必须归「已合并」而不是判可合;
- 「BEHIND 归需并 master」(P2-5)红在 test_decide_behind_conflict 类;
- 「带斜杠分支找得到工作树」(P1-1)红在 test_worktree_for_slashed_branch:
  porcelain 行按整段 refs/heads/ 前缀剥,截短实现必红;
- 「git worktree list 失败不是没找到」(二审 P2-6)红在
  test_worktree_for_git_failure_exits1:失败打印 stderr 尾行并退 1;
- 「冲突腿复用已有 resolver、退 5、显式推 HEAD 到 origin 同名分支」
  (P1-4/P1-5/二审 P2-9)红在 test_conflict_flow_changelog_only_leg;
- 「非 CHANGELOG 冲突退 4」(P1-1)红在 test_conflict_flow_non_changelog_leg;
- 「干净并上 master 那支的措辞与推送形态」(二审 P2-9)红在
  test_conflict_flow_clean_merge_message:必须打「已并入 origin/master」,
  push 必须 origin HEAD:refs/heads/<branch>;
- 「不可逆操作后置、脏工作树拒删、退 1 但已 MERGED 算成功、退 1 且 OPEN
  不动工作树和分支、主检出不在 master 先拒」(P1-3/二审 P2-1/二审 P2-4)
  红在 test_merge_flow_* 系列;
- 「dry-run 可合退 0、遇已合并打印拉取 + 结构闸计划」(二审 P2-2)红在
  test_dry_run_mergeable_returns_zero / test_dry_run_merged_prints_plan;
- 「dry-run 不真打 gh、不动任何东西」(P2-3)红在
  test_dry_run_unknown_pr_no_side_effects:spy 对 gh 直接返回退码 1,
  不发网络请求;断言没有任何会改状态的命令;
- 「dry-run 打印冲突计划」(P1-5)红在 test_dry_run_conflict_prints_plan;
- 「CHANGELOG 冲突自动解」红在 test_changelog_conflict_resolved:临时仓两
  分支各在「新增」顶部加一行制造真冲突,resolve_changelog_conflict.py +
  结构闸都要绿且两侧条目都在——解法改成只留一侧或丢条目时必红。

monkeypatch 纪律(#557 补丁基线门):本文件 patch 的是 merge_pr._run(模块
私名)与 sys.argv。#557 闸(check_patch_baseline.py)的 TESTS_DIR 只扫
backend/tests,scripts 测试不在其口径内——这里是自述实情,不是钻空子声明。
"""
from __future__ import annotations

import json
import pathlib
import subprocess
import sys

import pytest

_REPO = pathlib.Path(__file__).resolve().parent.parent
sys.path.insert(0, str(_REPO / "scripts"))
import merge_pr  # noqa: E402

FIXTURE_MERGED = _REPO / "scripts" / "fixtures" / "merge_pr_1324_skipped_ok.json"
FIXTURE_OPEN = _REPO / "scripts" / "fixtures" / "merge_pr_open_skipped_ok.json"
FIXTURE_FAIL = _REPO / "scripts" / "fixtures" / "merge_pr_failure.json"


def _git(repo: pathlib.Path, *args: str) -> subprocess.CompletedProcess:
    # 与 test_post_merge_hook.py 同律:core.hooksPath= 空掉,不吃开发机全局钩子
    return subprocess.run(
        ["git", "-c", "core.hooksPath=", "-C", str(repo), *args], capture_output=True, text=True)


def _open_pr() -> dict:
    return json.loads(FIXTURE_OPEN.read_text(encoding="utf-8"))


# ---------- decide(P1-2 / P2-5 / 二审 P2-3) ----------

def test_decide_merged_fixture() -> None:
    """#1324 真实抓取(已合并 PR):归「已合并」类别,不判可合。"""
    pr = json.loads(FIXTURE_MERGED.read_text(encoding="utf-8"))
    cat, reason = merge_pr.decide(pr)
    assert cat == "merged", reason


def test_decide_open_skipped_fixture() -> None:
    """同一份真实检查组合(11 SUCCESS + 1 SKIPPED)在 OPEN 态:UNKNOWN 先拒,
    但拒因只点名可合性、不点名 SKIPPED(P1-2:SKIPPED 不再是拒因);
    UNKNOWN 换成 CLEAN/MERGEABLE 后必须判可合(钉「SKIPPED 算过」)。"""
    pr = _open_pr()
    cat, reason = merge_pr.decide(pr)
    assert cat == "fail" and "还在算" in reason and "SKIPPED" not in reason, reason
    pr["mergeStateStatus"] = "CLEAN"
    pr["mergeable"] = "MERGEABLE"
    cat, reason = merge_pr.decide(pr)
    assert cat == "ok", reason


def _ready_open_pr() -> dict:
    """OPEN 且可合性已算完(CLEAN/MERGEABLE)的基线,给 rollup 类用例用。"""
    pr = _open_pr()
    pr["mergeStateStatus"] = "CLEAN"
    pr["mergeable"] = "MERGEABLE"
    return pr


def test_decide_failure_fixture() -> None:
    """FAILURE 夹具必须判不可合,且原因点名那一项检查。"""
    pr = json.loads(FIXTURE_FAIL.read_text(encoding="utf-8"))
    pr["mergeStateStatus"] = "CLEAN"
    pr["mergeable"] = "MERGEABLE"  # 真实抓取里是 UNKNOWN,先排除 UNKNOWN 口,专钉结论检查
    cat, reason = merge_pr.decide(pr)
    assert cat == "fail"
    failed_name = next(c["name"] for c in pr["statusCheckRollup"] if c["conclusion"] == "FAILURE")
    assert failed_name in reason


@pytest.mark.parametrize("conclusion", ["ERROR", "TIMED_OUT",
                                        "STARTUP_FAILURE", "ACTION_REQUIRED"])
def test_decide_conclusion_whitelist(conclusion: str) -> None:
    """结论走白名单:白名单外(SUCCESS/SKIPPED/NEUTRAL 之外)一律败。
    CANCELLED 不在本列——#1367 起整组只有 CANCELLED 记「未完成」
    (提示等新结果或手动重跑),不记「未过」,见
    test_decide_all_cancelled_incomplete。"""
    pr = _ready_open_pr()
    pr["statusCheckRollup"][0]["conclusion"] = conclusion
    cat, reason = merge_pr.decide(pr)
    assert cat == "fail", reason
    assert "检查未过" in reason


def test_decide_in_progress_not_completed() -> None:
    """status != COMPLETED(IN_PROGRESS / QUEUED)算未完成,不放行。"""
    pr = _ready_open_pr()
    pr["statusCheckRollup"][0]["status"] = "IN_PROGRESS"
    pr["statusCheckRollup"][0]["conclusion"] = None
    cat, reason = merge_pr.decide(pr)
    assert cat == "fail", reason
    assert "未完成" in reason


def test_decide_status_context() -> None:
    """StatusContext 形态(只有 context / state,没有 name / status /
    conclusion)要被归一化(二审 P2-3):SUCCESS 算过,PENDING / EXPECTED
    算未完成,ERROR / FAILURE 算未过,原因点名 context 名而不是「?」。"""
    pr = _ready_open_pr()
    ok = {"__typename": "StatusContext", "context": "ci/jenkins", "state": "SUCCESS",
          "targetUrl": "https://ci.example.com/1"}
    pr["statusCheckRollup"] = [dict(ok)]
    cat, reason = merge_pr.decide(pr)
    assert cat == "ok", f"通过的提交状态检查不该挡合并:{reason}"
    for st, expect_failed in (("PENDING", "未完成"), ("EXPECTED", "未完成"),
                              ("ERROR", "未过"), ("FAILURE", "未过")):
        pr["statusCheckRollup"] = [dict(ok, state=st)]
        cat, reason = merge_pr.decide(pr)
        assert cat == "fail", f"state={st} 不该放行:{reason}"
        assert expect_failed in reason, f"state={st} 拒因措辞不对:{reason}"
        assert "ci/jenkins" in reason, f"state={st} 拒因没点名 context:{reason}"


# ---------- decide 按 name 分组取最新非 CANCELLED(#1367)----------
# 场景:PR 改 base 后同一 head 重跑一轮,旧 run 被并发策略取消,
# 但 CANCELLED 条目仍留在 statusCheckRollup 里;逐条判定会把旧条目
# 判「未过」,而 GitHub 显示全绿。以下 CheckRun 条目为合成字典,
# 字段形状照 gh pr view --json statusCheckRollup 的真实输出。


def _check_run(name: str, status: str = "COMPLETED", conclusion: str | None = "SUCCESS",
               started_at: str | None = None, workflow_name: str = "CI") -> dict:
    run = {"__typename": "CheckRun", "name": name, "status": status,
           "conclusion": conclusion, "workflowName": workflow_name,
           "detailsUrl": ""}
    if started_at is not None:
        run["startedAt"] = started_at
    return run


def _cancel_dedup_pr(runs: list[dict]) -> dict:
    pr = _ready_open_pr()
    pr["statusCheckRollup"] = runs
    return pr


def test_decide_stale_cancelled_with_fresh_success_ok() -> None:
    """(#1367)同名一绿一取消:取最新非 CANCELLED(绿)→ 可合。
    逐条判定实现会把 CANCELLED 判「未过」,必红。"""
    pr = _cancel_dedup_pr([
        _check_run("CI / gate", started_at="2026-12-18T01:00:00Z", conclusion="CANCELLED"),
        _check_run("CI / gate", started_at="2026-12-18T02:00:00Z", conclusion="SUCCESS"),
    ])
    cat, reason = merge_pr.decide(pr)
    assert cat == "ok", reason


def test_decide_all_cancelled_incomplete() -> None:
    """(#1367)同名组只有 CANCELLED:记「未完成」并点名检查、提示只有被
    取消的旧运行,不记「未过」。逐条判定实现会记「未过」,必红。"""
    pr = _cancel_dedup_pr([
        _check_run("CI / gate", conclusion="CANCELLED"),
    ])
    cat, reason = merge_pr.decide(pr)
    assert cat == "fail", reason
    assert "未完成" in reason, reason
    assert "CI / gate" in reason, reason
    assert "取消" in reason, reason
    assert "未过" not in reason, reason


# ---------- #2263:不持门工作流(CodeQL)豁免(所有者裁决 2027-01-01 B)----------


def test_decide_codeql_failure_not_gating(capsys: pytest.CaptureFixture[str]) -> None:
    """(#2263)CodeQL 工作流的红不计入 bad,仍判可合,且输出明写「忽略」。
    删掉豁免的实现必红。走真路径 decide → _check_classifications,不替身。"""
    pr = _cancel_dedup_pr([
        _check_run("codeql (python)", conclusion="FAILURE",
                   workflow_name="CodeQL (weekly, non-gating)"),
        _check_run("frontend", conclusion="SUCCESS", workflow_name="CI"),
    ])
    cat, reason = merge_pr.decide(pr)
    assert cat == "ok", reason
    assert "忽略" in capsys.readouterr().out


def test_decide_codeql_in_progress_not_gating(capsys: pytest.CaptureFixture[str]) -> None:
    """(#2263 r4 P2-1)CodeQL 条目未完成(IN_PROGRESS)同样豁免,仍判可合;
    豁免盖整条状态,不只盖红(裁决 B「真不持门」)。"""
    pr = _cancel_dedup_pr([
        _check_run("codeql (python)", status="IN_PROGRESS", conclusion=None,
                   workflow_name="CodeQL (weekly, non-gating)"),
        _check_run("frontend", conclusion="SUCCESS", workflow_name="CI"),
    ])
    cat, reason = merge_pr.decide(pr)
    assert cat == "ok", reason
    out = capsys.readouterr().out
    assert "忽略" in out and "IN_PROGRESS" in out, out


def test_decide_codeql_all_cancelled_not_gating(capsys: pytest.CaptureFixture[str]) -> None:
    """(#2263 r4 P2-1)CodeQL 整组被取消(手动取消 / 超时)不拦合并,
    只明写放行——OCR-2264 r3 的 -1 条 CANCELLED 形态(r4 起 -1 已改指
    fork 条,轮次不写明会指错,评审 r4 P3-2)。"""
    pr = _cancel_dedup_pr([
        _check_run("codeql (python)", conclusion="CANCELLED",
                   workflow_name="CodeQL (weekly, non-gating)"),
        _check_run("frontend", conclusion="SUCCESS", workflow_name="CI"),
    ])
    cat, reason = merge_pr.decide(pr)
    assert cat == "ok", reason
    out = capsys.readouterr().out
    assert "忽略" in out and "CANCELLED" in out, out


def test_decide_ci_workflow_job_named_codeql_still_fails() -> None:
    """(#2263 r4 P3-1)豁免按工作流身份(workflowName),不按 job 名子串:
    CI 工作流里叫 codeql 的 job 红了照旧拒合。"""
    pr = _cancel_dedup_pr([
        _check_run("codeql (python)", conclusion="FAILURE", workflow_name="CI"),
    ])
    cat, reason = merge_pr.decide(pr)
    assert cat == "fail", reason
    assert "检查未过" in reason and "codeql (python)" in reason, reason


def test_decide_other_workflow_failure_still_fails() -> None:
    """(#2263)其他工作流的红照旧拒合——豁免名单只有 CodeQL 一条。
    豁免误伤别的工作流(比如按「红=跳过」放宽)的实现必红。"""
    pr = _cancel_dedup_pr([
        _check_run("backend", conclusion="FAILURE", workflow_name="CI"),
    ])
    cat, reason = merge_pr.decide(pr)
    assert cat == "fail", reason
    assert "检查未过" in reason and "backend" in reason, reason


def test_decide_codeql_success_ok() -> None:
    """(#2263)CodeQL 绿灯可合;持门 CI 条目在场(豁免盖整条状态,
    不只对红生效——评审 r4 P3-2 订正;单独一条 CodeQL 条目的 rollup
    属「只剩不持门条目」,见下一条用例)。"""
    pr = _cancel_dedup_pr([
        _check_run("codeql (python)", conclusion="SUCCESS",
                   workflow_name="CodeQL (weekly, non-gating)"),
        _check_run("frontend", conclusion="SUCCESS", workflow_name="CI"),
    ])
    cat, reason = merge_pr.decide(pr)
    assert cat == "ok", reason


def test_decide_codeql_self_built_check_run_not_gating(
        capsys: pytest.CaptureFixture[str]) -> None:
    """(#2263 r5 P2-1)Code scanning 自建的检查 workflowName 为空,
    按检查名豁免:FAILURE 仍判可合且输出含「忽略」。
    (主会话读数:PR 头 rollup {"name":"CodeQL","workflowName":""}。)"""
    pr = _cancel_dedup_pr([
        _check_run("CodeQL", conclusion="FAILURE", workflow_name=None),
        _check_run("frontend", conclusion="SUCCESS", workflow_name="CI"),
    ])
    cat, reason = merge_pr.decide(pr)
    assert cat == "ok", reason
    out = capsys.readouterr().out
    assert "忽略" in out and "CodeQL" in out, out


def test_decide_only_non_gating_entries_not_ready() -> None:
    """(#2263 r5 P3-3)rollup 非空但全是豁免条目(CodeQL check run 先于
    CI 登记的窗口)→ fail「只剩不持门条目,持门检查未就绪」,不拿
    「没有红」当可合。"""
    pr = _cancel_dedup_pr([
        _check_run("CodeQL", conclusion="SUCCESS", workflow_name=None),
    ])
    cat, reason = merge_pr.decide(pr)
    assert cat == "fail", reason
    assert "只剩不持门条目" in reason and "持门检查未就绪" in reason, reason


def test_decide_group_latest_failure_wins() -> None:
    """(#1367)同名最新一轮 FAILURE、旧的 SUCCESS:按最新判「未过」。
    取旧绿灯的实现会判可合,必红。"""
    pr = _cancel_dedup_pr([
        _check_run("CI / gate", started_at="2026-12-18T01:00:00Z", conclusion="SUCCESS"),
        _check_run("CI / gate", started_at="2026-12-18T02:00:00Z", conclusion="FAILURE"),
    ])
    cat, reason = merge_pr.decide(pr)
    assert cat == "fail", reason
    assert "检查未过" in reason and "CI / gate" in reason, reason


def test_decide_group_latest_in_progress_wins() -> None:
    """(#1367)同名最新一轮 IN_PROGRESS、旧的 SUCCESS:记「未完成」,
    不能拿旧绿灯放行。取旧绿灯的实现会判可合,必红。"""
    pr = _cancel_dedup_pr([
        _check_run("CI / gate", started_at="2026-12-18T01:00:00Z", conclusion="SUCCESS"),
        _check_run("CI / gate", status="IN_PROGRESS", conclusion=None,
                   started_at="2026-12-18T02:00:00Z"),
    ])
    cat, reason = merge_pr.decide(pr)
    assert cat == "fail", reason
    assert "未完成" in reason, reason


def test_decide_in_progress_without_startedat_wins() -> None:
    """(二审 P2-1)在跑/排队的条目可能没有 startedAt:组里有任一条
    status != COMPLETED 就拿它当代表,不看 startedAt。旧实现按
    startedAt 排序、缺的当最旧,会拿旧绿灯放行,必红。"""
    pr = _cancel_dedup_pr([
        _check_run("CI / gate", started_at="2026-12-18T01:00:00Z"),
        _check_run("CI / gate", status="IN_PROGRESS", conclusion=None),
    ])
    cat, reason = merge_pr.decide(pr)
    assert cat == "fail", reason
    assert "未完成" in reason, reason


def test_decide_same_name_different_workflow_not_merged() -> None:
    """(二审 P2-2)分组键 = (workflowName, name):不同工作流的同名检查
    是两组,一红一绿 → 未过。旧实现只按 name 分组、把两条混成一组取
    最新(绿),会判可合,必红。"""
    pr = _cancel_dedup_pr([
        _check_run("gate", started_at="2026-12-18T01:00:00Z",
                   conclusion="FAILURE", workflow_name="Lint"),
        _check_run("gate", started_at="2026-12-18T02:00:00Z",
                   workflow_name="CI"),
    ])
    cat, reason = merge_pr.decide(pr)
    assert cat == "fail", reason
    assert "检查未过" in reason and "gate" in reason, reason


def test_latest_runs_failure_without_startedat_representative() -> None:
    """(二审 P2-3)直接测 _latest_runs:[FAILURE 带 startedAt, SUCCESS 不带]
    代表是 FAILURE——startedAt 缺失当最旧,但结论仍以带时间的 FAILURE 为准。"""
    runs = merge_pr._latest_runs([
        _check_run("CI / gate", conclusion="FAILURE",
                   started_at="2026-12-18T02:00:00Z"),
        _check_run("CI / gate"),
    ])
    assert len(runs) == 1, runs
    assert runs[0]["conclusion"] == "FAILURE", runs


def test_latest_runs_equal_startedat_later_wins() -> None:
    """(二审 P2-3)两条 startedAt 相同:稳定排序保持原顺序,代表是后一条。"""
    runs = merge_pr._latest_runs([
        _check_run("CI / gate", conclusion="SUCCESS",
                   started_at="2026-12-18T01:00:00Z"),
        _check_run("CI / gate", conclusion="FAILURE",
                   started_at="2026-12-18T01:00:00Z"),
    ])
    assert len(runs) == 1, runs
    assert runs[0]["conclusion"] == "FAILURE", runs


def test_latest_runs_status_context_passthrough_with_same_name_checkrun() -> None:
    """(二审 P2-3)StatusContext 与重名 CheckRun 混在一个 rollup:
    StatusContext 不参与分组、原样透传,CheckRun 组压成一个代表。"""
    ctx = {"__typename": "StatusContext", "context": "deploy",
           "state": "SUCCESS", "targetUrl": ""}
    runs = merge_pr._latest_runs([
        ctx,
        _check_run("CI / gate", conclusion="CANCELLED",
                   started_at="2026-12-18T01:00:00Z"),
        _check_run("CI / gate", started_at="2026-12-18T02:00:00Z"),
    ])
    assert ctx in runs, runs
    check_runs = [r for r in runs if r is not ctx]
    assert len(check_runs) == 1 and check_runs[0]["name"] == "CI / gate", runs
    assert check_runs[0]["conclusion"] == "SUCCESS", runs


def test_decide_latest_cancelled_older_success_ok() -> None:
    """(二审 P3-3)规格钉子:最新一条 CANCELLED、旧的一条 SUCCESS → 可合。
    这是有意行为:改 base 重跑后旧 run 可能还在跑,可合性闸(mergeable /
    mergeStateStatus)先拒掉未就绪的分支,这里不再重复挡。"""
    pr = _cancel_dedup_pr([
        _check_run("CI / gate", started_at="2026-12-18T01:00:00Z"),
        _check_run("CI / gate", started_at="2026-12-18T02:00:00Z",
                   conclusion="CANCELLED"),
    ])
    cat, reason = merge_pr.decide(pr)
    assert cat == "ok", reason


def test_decide_duplicate_success_still_ok() -> None:
    """(#1367)同名两条都绿:分组不把重复条目当问题,仍可合。"""
    pr = _cancel_dedup_pr([
        _check_run("CI / gate", started_at="2026-12-18T01:00:00Z"),
        _check_run("CI / gate", started_at="2026-12-18T02:00:00Z"),
    ])
    cat, reason = merge_pr.decide(pr)
    assert cat == "ok", reason


def test_decide_empty_rollup_not_ready() -> None:
    """rollup 为空 = 检查未就绪,不放行。"""
    pr = _ready_open_pr()
    pr["statusCheckRollup"] = []
    cat, reason = merge_pr.decide(pr)
    assert cat == "fail", reason
    assert "就绪" in reason or "空" in reason


def test_decide_open_unknown_rejected() -> None:
    """OPEN + UNKNOWN:GitHub 还在算可合性,必须拒绝而不是放行。"""
    pr = _open_pr()
    pr["mergeStateStatus"] = "UNKNOWN"
    cat, reason = merge_pr.decide(pr)
    assert cat == "fail"
    assert "还在算" in reason


def test_decide_closed_state_rejected() -> None:
    pr = _open_pr()
    pr["state"] = "CLOSED"
    cat, reason = merge_pr.decide(pr)
    assert cat == "fail"
    assert "CLOSED" in reason


def test_decide_conflicting() -> None:
    pr = _open_pr()
    pr["mergeStateStatus"] = "CONFLICTING"
    pr["mergeable"] = "MERGEABLE"  # 真实抓取里是 UNKNOWN,先排除 UNKNOWN 口
    cat, reason = merge_pr.decide(pr)
    assert cat == "conflict" and "需解冲突" in reason


def test_decide_behind_conflict_class() -> None:
    """BEHIND 归入「需要并 master」(P2-5),建议里点名把 origin/master 并进分支。"""
    pr = _open_pr()
    pr["mergeStateStatus"] = "BEHIND"
    pr["mergeable"] = "MERGEABLE"  # 真实抓取里是 UNKNOWN,先排除 UNKNOWN 口
    cat, reason = merge_pr.decide(pr)
    assert cat == "conflict", reason
    assert "master" in reason


# ---------- decide 的 BLOCKED 口(#1383)----------
# 真实形态(2026-12-18 #1379/#1382 两次):分支落后 master 1–2 笔 + 分支头
# CI 红在一个 master 已修好的用例上,GitHub 报 BLOCKED 而不是 BEHIND。


def _blocked_pr() -> dict:
    """OPEN + BLOCKED + 一条 FAILURE 的基线(红在旧代码上的形态)。"""
    pr = _open_pr()
    pr["mergeStateStatus"] = "BLOCKED"
    pr["mergeable"] = "MERGEABLE"
    pr["statusCheckRollup"] = [
        _check_run("CI / backend gates", conclusion="FAILURE"),
        _check_run("CI / frontend gates"),
    ]
    return pr


def test_decide_blocked_behind_true_conflict() -> None:
    """(#1383)BLOCKED + behind=True:归 conflict 类(走并 master 腿),
    原因点「落后于 master」并点名没过的检查名。旧行为退 2「不在可合集合」,必红。"""
    pr = _blocked_pr()
    cat, reason = merge_pr.decide(pr, behind=True)
    assert cat == "conflict", reason
    assert "落后于 master" in reason, reason
    assert "CI / backend gates" in reason, reason
    assert "CI / frontend gates" not in reason, reason


def test_decide_blocked_behind_false_fail_names_checks() -> None:
    """(#1383)BLOCKED + behind=False:维持拒绝,但原因点名没过的检查,
    不再只说「不在可合集合」。"""
    pr = _blocked_pr()
    cat, reason = merge_pr.decide(pr, behind=False)
    assert cat == "fail", reason
    assert "CI / backend gates" in reason, reason


def test_decide_blocked_behind_true_all_green_fails() -> None:
    """(评审回修 P2-1)BLOCKED + behind=True 但 rollup 全绿(多半是缺必需
    评审):没有真没过的检查就不白并 master——退 fail,原因说明没有没过的
    检查并提示等 CI 或看分支保护/必需评审。旧行为归 conflict 必红。"""
    pr = _ready_open_pr()
    pr["mergeStateStatus"] = "BLOCKED"
    cat, reason = merge_pr.decide(pr, behind=True)
    assert cat == "fail", reason
    assert "没有没过的检查" in reason, reason


def test_decide_blocked_behind_none_old_output() -> None:
    """(#1383)BLOCKED + behind=None(没传):与旧输出一致——退 fail,
    原因仍是「mergeStateStatus=BLOCKED 不在可合集合」。"""
    pr = _blocked_pr()
    cat, reason = merge_pr.decide(pr)
    assert cat == "fail", reason
    assert "mergeStateStatus=BLOCKED" in reason, reason


def test_main_blocked_behind_true_walks_conflict_flow(
        monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture) -> None:
    """(#1383)main() 里 BLOCKED + 分支落后:fetch → merge-base 判落后 →
    走 _conflict_flow(并 master / push / 退 5)。顺序钉死(评审回修 P2-4):
    fetch < merge-base < merge < push;fetch 与 merge-base 在主检出(/main),
    merge 与 push 在分支工作树。"""
    pr = _blocked_pr()
    pr["headRefName"] = BRANCH
    pr["headRefOid"] = "abc123"
    runner = _ScriptedRun([
        (lambda c: c[:3] == ["git", "rev-parse", "--git-common-dir"], subprocess.CompletedProcess([], 0, "/main/.git\n", "")),
        (lambda c: c[:3] == ["gh", "pr", "view"], subprocess.CompletedProcess([], 0, json.dumps(pr), "")),
        (lambda c: c[:4] == ["git", "fetch", "origin", "master"], subprocess.CompletedProcess([], 0, "", "")),
        (lambda c: c[:2] == ["git", "merge-base"], subprocess.CompletedProcess([], 1, "", "")),
        (lambda c: c[:3] == ["git", "worktree", "list"], subprocess.CompletedProcess([], 0, _porcelain(), "")),
        (lambda c: c[:2] == ["git", "merge"], subprocess.CompletedProcess([], 0, "", "")),
        (lambda c: c[:2] == ["git", "push"], subprocess.CompletedProcess([], 0, "", "")),
    ])
    monkeypatch.setattr(merge_pr, "_run", runner)
    monkeypatch.setattr(sys, "argv", ["merge_pr.py", "1"])
    rc = merge_pr.main()
    assert rc == 5, f"BLOCKED+落后应走冲突腿退 5,实际 {rc}"
    out = capsys.readouterr().out
    assert "落后于 master" in out, out
    order = [" ".join(c) for c, _ in runner.calls]
    idx = {name: next(i for i, c in enumerate(order) if c == name)
           for name in ("git fetch origin master", "git merge-base --is-ancestor origin/master abc123",
                        "git merge origin/master", "git push origin HEAD:refs/heads/" + BRANCH)}
    assert idx["git fetch origin master"] < idx["git merge-base --is-ancestor origin/master abc123"] \
        < idx["git merge origin/master"] < idx["git push origin HEAD:refs/heads/" + BRANCH], \
        f"顺序不对(fetch < merge-base < merge < push):{order}"
    cwd_of = {name: next(cwd for c, cwd in runner.calls if " ".join(c) == name) for name in idx}
    assert str(cwd_of["git fetch origin master"]) == "/main", f"fetch 应在主检出,实际 {cwd_of['git fetch origin master']}"
    assert str(cwd_of["git merge-base --is-ancestor origin/master abc123"]) == "/main", \
        f"merge-base 应在主检出,实际 {cwd_of['git merge-base --is-ancestor origin/master abc123']}"
    assert str(cwd_of["git merge origin/master"]) == WT, f"merge 应落在分支工作树,实际 {cwd_of['git merge origin/master']}"
    assert str(cwd_of["git push origin HEAD:refs/heads/" + BRANCH]) == WT, \
        f"push 应落在分支工作树,实际 {cwd_of['git push origin HEAD:refs/heads/' + BRANCH]}"


def test_main_mergebase_unknown_refetches_head_and_reports(
        monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture) -> None:
    """(评审回修 P2-2)merge-base 遇其他退出码(分支头对象本地没有,退 128):
    先 git fetch origin <headRefName>(绝不带 --depth)再算一次;仍算不出 →
    打「落后判断算不出:<git 尾行>」,BLOCKED 回旧口径退 2。旧行为静默必红。"""
    pr = _blocked_pr()
    pr["headRefName"] = BRANCH
    pr["headRefOid"] = "abc123"
    runner = _ScriptedRun([
        (lambda c: c[:3] == ["git", "rev-parse", "--git-common-dir"], subprocess.CompletedProcess([], 0, "/main/.git\n", "")),
        (lambda c: c[:3] == ["gh", "pr", "view"], subprocess.CompletedProcess([], 0, json.dumps(pr), "")),
        (lambda c: c[:4] == ["git", "fetch", "origin", "master"], subprocess.CompletedProcess([], 0, "", "")),
        (lambda c: c[:2] == ["git", "merge-base"], subprocess.CompletedProcess([], 128, "", "fatal: Not a valid object name abc123")),
        (lambda c: len(c) == 4 and c[:3] == ["git", "fetch", "origin"] and c[3] == BRANCH,
         subprocess.CompletedProcess([], 0, "", "")),
    ])
    monkeypatch.setattr(merge_pr, "_run", runner)
    monkeypatch.setattr(sys, "argv", ["merge_pr.py", "1"])
    rc = merge_pr.main()
    assert rc == 2, f"仍算不出应退 2(判定拒绝),实际 {rc}"
    out = capsys.readouterr().out
    assert "落后判断算不出" in out, f"算不出时要有输出:{out}"
    assert "Not a valid object name" in out, f"要带上 git 尾行:{out}"
    assert any(len(c) == 4 and c[:3] == ["git", "fetch", "origin"] and c[3] == BRANCH
               for c, _ in runner.calls), "merge-base 算不出时要先补 fetch 分支头再算一次"
    assert not any(c[:2] == ["git", "merge"] for c, _ in runner.calls), "算不出时不该走冲突腿"


def test_dry_run_blocked_no_fetch_no_mergebase(
        monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture) -> None:
    """(评审回修 P2-5)dry-run + BLOCKED:不 fetch、不算落后,回旧口径
    「不在可合集合」退非零——头注「dry-run 不执行任何操作」保持为真。
    旧行为 dry-run 也 fetch 必红。"""
    pr = _blocked_pr()
    pr["headRefName"] = BRANCH
    pr["headRefOid"] = "abc123"
    runner = _ScriptedRun([
        (lambda c: c[:3] == ["git", "rev-parse", "--git-common-dir"], subprocess.CompletedProcess([], 0, "/main/.git\n", "")),
        (lambda c: c[:3] == ["gh", "pr", "view"], subprocess.CompletedProcess([], 0, json.dumps(pr), "")),
    ])
    monkeypatch.setattr(merge_pr, "_run", runner)
    monkeypatch.setattr(sys, "argv", ["merge_pr.py", "1", "--dry-run"])
    rc = merge_pr.main()
    assert rc == 2, f"dry-run 遇 BLOCKED 应回旧口径退 2,实际 {rc}"
    out = capsys.readouterr().out
    assert "不在可合集合" in out, out
    assert not any(c[:2] == ["git", "fetch"] for c, _ in runner.calls), "dry-run 不该 fetch"
    assert not any(c[:2] == ["git", "merge-base"] for c, _ in runner.calls), "dry-run 不该算落后"


def test_main_fetch_failure_keeps_behind_none(
        monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture) -> None:
    """(#1383)main() 里 fetch origin master 失败:打印提示、behind=None、
    判定照跑(退 2),不中断。"""
    pr = _blocked_pr()
    pr["headRefName"] = BRANCH
    pr["headRefOid"] = "abc123"
    runner = _ScriptedRun([
        (lambda c: c[:3] == ["git", "rev-parse", "--git-common-dir"], subprocess.CompletedProcess([], 0, "/main/.git\n", "")),
        (lambda c: c[:3] == ["gh", "pr", "view"], subprocess.CompletedProcess([], 0, json.dumps(pr), "")),
        (lambda c: c[:4] == ["git", "fetch", "origin", "master"], subprocess.CompletedProcess([], 128, "", "fatal: network down")),
        (lambda c: c[:3] == ["git", "worktree", "list"], subprocess.CompletedProcess([], 0, _porcelain(), "")),
    ])
    monkeypatch.setattr(merge_pr, "_run", runner)
    monkeypatch.setattr(sys, "argv", ["merge_pr.py", "1"])
    rc = merge_pr.main()
    assert rc == 2, f"fetch 失败应退 2(判定拒绝),实际 {rc}"
    out = capsys.readouterr().out
    assert "不在可合集合" in out, f"fetch 失败时应回到旧 BLOCKED 拒因:{out}"
    assert "network down" in out, "fetch 失败要打印提示"
    assert not any(c[:2] == ["git", "merge-base"] for c, _ in runner.calls), \
        "fetch 失败后不该再算落后"
    assert not any(c[:2] == ["git", "merge"] for c, _ in runner.calls), \
        "fetch 失败时不该走冲突腿"


# ---------- _worktree_for(P1-1 / 二审 P2-6) ----------

def test_worktree_for_slashed_branch(tmp_path: pathlib.Path) -> None:
    """带斜杠分支名(fix/x-y)必须找得到工作树——截短实现把 refs/heads/
    fix/x-y 截成 x-y,恒不相等,本仓分支几乎都带斜杠。cwd 由调用方传
    (二审 P2-6)。"""
    repo = tmp_path / "repo"
    repo.mkdir()
    _git(repo, "init", "-q", "-b", "master")
    _git(repo, "config", "user.name", "steponeerror")
    _git(repo, "config", "user.email", "huxiao0207@qq.com")
    (repo / "f.txt").write_text("x", encoding="utf-8")
    _git(repo, "add", "-A")
    _git(repo, "commit", "-qm", "base")
    r = _git(repo, "worktree", "add", ".worktrees/x", "-b", "fix/x-y")
    assert r.returncode == 0, r.stderr
    wt = merge_pr._worktree_for("fix/x-y", repo)
    assert wt is not None and wt.name == "x", f"带斜杠分支找不到工作树:{wt}"
    assert merge_pr._worktree_for("fix/not-there", repo) is None


def test_worktree_for_git_failure_exits1(
        monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture) -> None:
    """git worktree list 失败 ≠ 没找到(二审 P2-6):打印 stderr 尾行并退 1,
    否则冲突腿把 git 失败误报成「需先建工作树」退 3,合并腿静默跳过清理。"""
    runner = _ScriptedRun([
        (lambda c: c[:3] == ["git", "worktree", "list"],
         subprocess.CompletedProcess([], 1, "", "fatal: not a git repository")),
    ])
    monkeypatch.setattr(merge_pr, "_run", runner)
    with pytest.raises(SystemExit) as ei:
        merge_pr._worktree_for("x", pathlib.Path("/main"))
    assert ei.value.code == 1
    assert "not a git repository" in capsys.readouterr().out


class _ScriptedRun:
    """假 _run:按谓词返回脚本化结果,记录全部调用(测流程顺序)。"""

    def __init__(self, rules: list[tuple[object, subprocess.CompletedProcess]]) -> None:
        # rules: [(谓词 cmd->bool 或 None 通配, 结果), ...];命中即返回,不命中报错
        self.rules = rules
        self.calls: list[tuple[list[str], pathlib.Path | None]] = []

    def __call__(self, cmd: list[str], cwd: pathlib.Path | None = None) -> subprocess.CompletedProcess:
        self.calls.append(([str(c) for c in cmd], cwd))
        for pred, res in self.rules:
            if pred is None or pred([str(c) for c in cmd]):
                return res
        raise AssertionError(f"假 _run 没有匹配的规则:{cmd}")


WT = "/tmp/fake-wt"
BRANCH = "fix/1337-merge-pr"


def _porcelain(main_branch: str = "master") -> str:
    return (f"worktree /main\nbranch refs/heads/{main_branch}\n\n"
            f"worktree {WT}\nbranch refs/heads/{BRANCH}\n")


# ---------- _conflict_flow(P1-1 / P1-4 / P1-5 / P2-2 / 二审 P2-9) ----------

def test_conflict_flow_changelog_only_leg(monkeypatch: pytest.MonkeyPatch) -> None:
    """CHANGELOG-only 冲突:复用已有 resolver(P1-4)、退 5(P1-5)、
    冲突清单用 diff --diff-filter=U(P2-2)、显式推 HEAD 到 origin 同名
    分支(二审 P2-9:建议命令建的工作树本地分支可能没上游)。"""
    runner = _ScriptedRun([
        (lambda c: c[:3] == ["git", "worktree", "list"], subprocess.CompletedProcess([], 0, _porcelain(), "")),
        (lambda c: c[:2] == ["git", "fetch"], subprocess.CompletedProcess([], 0, "", "")),
        (lambda c: c[:2] == ["git", "merge"] and "diff-filter" not in " ".join(c),
         subprocess.CompletedProcess([], 1, "CONFLICT (content): Merge conflict in doc/CHANGELOG.md\n", "")),
        (lambda c: c[:3] == ["git", "diff", "--name-only"],
         subprocess.CompletedProcess([], 0, "doc/CHANGELOG.md\n", "")),
        (lambda c: c[0] == "python3" and c[1].endswith("resolve_changelog_conflict.py"),
         subprocess.CompletedProcess([], 0, "resolved 1 hunk(s)\n", "")),
        (lambda c: c[:2] == ["git", "add"], subprocess.CompletedProcess([], 0, "", "")),
        (lambda c: c[:2] == ["git", "commit"], subprocess.CompletedProcess([], 0, "", "")),
        (lambda c: c[:2] == ["git", "push"], subprocess.CompletedProcess([], 0, "", "")),
    ])
    monkeypatch.setattr(merge_pr, "_run", runner)
    rc = merge_pr._conflict_flow({"headRefName": BRANCH}, BRANCH, pathlib.Path("/main"))
    assert rc == 5, f"冲突腿应退 5(等 CI 后重跑),实际 {rc}"
    cmds = [" ".join(c) for c, _ in runner.calls]
    assert any("resolve_changelog_conflict.py" in c for c in cmds), f"未复用已有 resolver:{cmds}"
    assert not any("resolve_changelog_keep_both" in c for c in cmds)
    assert any("--diff-filter=U" in c for c in cmds), f"冲突清单未用 diff-filter=U:{cmds}"
    assert not any("--force" in c for c in cmds)
    push = next(c for c, _ in runner.calls if c[:2] == ["git", "push"])
    assert push == ["git", "push", "origin", f"HEAD:refs/heads/{BRANCH}"], \
        f"push 应显式推 HEAD 到 origin 同名分支:{push}"


def test_conflict_flow_non_changelog_leg(monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture) -> None:
    """非 CHANGELOG 冲突:abort 后退 4 并列出文件(P1-1 冲突腿可用性)。"""
    runner = _ScriptedRun([
        (lambda c: c[:3] == ["git", "worktree", "list"], subprocess.CompletedProcess([], 0, _porcelain(), "")),
        (lambda c: c[:2] == ["git", "fetch"], subprocess.CompletedProcess([], 0, "", "")),
        (lambda c: c[:2] == ["git", "merge"] and "diff-filter" not in " ".join(c),
         subprocess.CompletedProcess([], 1, "CONFLICT (modify/delete): backend/x.py\n", "")),
        (lambda c: c[:3] == ["git", "diff", "--name-only"],
         subprocess.CompletedProcess([], 0, "backend/x.py\ndoc/CHANGELOG.md\n", "")),
        (lambda c: c[:3] == ["git", "merge", "--abort"], subprocess.CompletedProcess([], 0, "", "")),
    ])
    monkeypatch.setattr(merge_pr, "_run", runner)
    rc = merge_pr._conflict_flow({"headRefName": BRANCH}, BRANCH, pathlib.Path("/main"))
    assert rc == 4
    out = capsys.readouterr().out
    assert "backend/x.py" in out, "冲突文件清单应来自 diff --diff-filter=U 并列出"


def test_conflict_flow_clean_merge_message(monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture) -> None:
    """干净并上 master 那支(P1-5 退 5)的措辞与冲突支分开(二审 P2-9):
    打「已并入 origin/master 并推送」,push 显式推 HEAD 到 origin 同名分支。"""
    runner = _ScriptedRun([
        (lambda c: c[:3] == ["git", "worktree", "list"], subprocess.CompletedProcess([], 0, _porcelain(), "")),
        (lambda c: c[:2] == ["git", "fetch"], subprocess.CompletedProcess([], 0, "", "")),
        (lambda c: c[:2] == ["git", "merge"], subprocess.CompletedProcess([], 0, "Already up to date.\n", "")),
        (lambda c: c[:2] == ["git", "push"], subprocess.CompletedProcess([], 0, "", "")),
    ])
    monkeypatch.setattr(merge_pr, "_run", runner)
    assert merge_pr._conflict_flow({"headRefName": BRANCH}, BRANCH, pathlib.Path("/main")) == 5
    out = capsys.readouterr().out
    assert "已并入 origin/master 并推送" in out, f"干净合并措辞未按分支分开:{out}"
    push = next(c for c, _ in runner.calls if c[:2] == ["git", "push"])
    assert push == ["git", "push", "origin", f"HEAD:refs/heads/{BRANCH}"], f"push 形态不对:{push}"


def test_conflict_flow_missing_worktree_suggests_correct_commands(
        monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture) -> None:
    """无工作树时的建议命令要分「本地有分支 / 没有」两种(P2-1),且退 3。"""
    empty = "worktree /main\nbranch refs/heads/master\n\n"
    # 本地有分支:建议 worktree add <branch>(不带 -b origin/master)
    runner = _ScriptedRun([
        (lambda c: c[:3] == ["git", "worktree", "list"], subprocess.CompletedProcess([], 0, empty, "")),
        (lambda c: c[:2] == ["git", "rev-parse"], subprocess.CompletedProcess([], 0, "", "")),
    ])
    monkeypatch.setattr(merge_pr, "_run", runner)
    rc = merge_pr._conflict_flow({"headRefName": BRANCH}, BRANCH, pathlib.Path("/main"))
    assert rc == 3
    out = capsys.readouterr().out
    assert f"git worktree add .worktrees/{BRANCH.split('/')[-1]} {BRANCH}" in out
    assert "-b" not in out
    # 本地没有:建议 fetch + worktree add -b origin/<branch>
    runner = _ScriptedRun([
        (lambda c: c[:3] == ["git", "worktree", "list"], subprocess.CompletedProcess([], 0, empty, "")),
        (lambda c: c[:2] == ["git", "rev-parse"], subprocess.CompletedProcess([], 1, "", "fatal: not found")),
    ])
    monkeypatch.setattr(merge_pr, "_run", runner)
    rc = merge_pr._conflict_flow({"headRefName": BRANCH}, BRANCH, pathlib.Path("/main"))
    assert rc == 3
    out = capsys.readouterr().out
    assert f"git fetch origin {BRANCH}" in out
    assert f"git worktree add .worktrees/{BRANCH.split('/')[-1]} -b {BRANCH} origin/{BRANCH}" in out
    assert f"-b {BRANCH} origin/master" not in out


# ---------- _merge_flow(P1-3 / P2-6 / 二审 P2-1 / 二审 P2-4 / 二审 P2-5) ----------

def _merge_runner(*, dirty: bool = False, wt_present: bool = True,
                  merge_rc: int = 0, state: str = "OPEN",
                  head_branch: str = "master",
                  remote_present: bool = True) -> _ScriptedRun:
    """合并腿脚本:merge_rc / state 钉「退码 1 但已 MERGED 算成功 vs OPEN 退 1
    不动工作树」(二审 P2-1),head_branch 是主检出的当前分支名(非 master
    时 _ensure_main_on_master 先拒,二审 P2-4)。remote_present = 远端分支
    是否还在(#2094:False 时 ls-remote 退 2)。"""
    porcelain = _porcelain(head_branch) if wt_present else f"worktree /main\nbranch refs/heads/{head_branch}\n\n"
    status_out = " M progress.md\n" if dirty else ""
    return _ScriptedRun([
        (lambda c: c[:3] == ["git", "worktree", "list"], subprocess.CompletedProcess([], 0, porcelain, "")),
        (lambda c: c[:3] == ["git", "rev-parse", "--git-common-dir"], subprocess.CompletedProcess([], 0, "/main/.git\n", "")),
        (lambda c: c[:2] == ["git", "rev-parse"], subprocess.CompletedProcess([], 0, head_branch + "\n", "")),
        (lambda c: c[:3] == ["gh", "pr", "merge"], subprocess.CompletedProcess([], merge_rc, "", "err" if merge_rc else "")),
        (lambda c: c[:2] == ["gh", "pr"], subprocess.CompletedProcess([], 0, json.dumps({"state": state}), "")),
        (lambda c: c[:2] == ["git", "status"], subprocess.CompletedProcess([], 0, status_out, "")),
        (lambda c: c[:3] == ["git", "worktree", "remove"], subprocess.CompletedProcess([], 0, "", "")),
        (lambda c: c[:2] == ["git", "branch"], subprocess.CompletedProcess([], 0, "", "")),
        # #2094:合并收尾显式删远端分支(查 + 删);remote_present=False 模拟远端已不在
        (lambda c: c[:2] == ["git", "ls-remote"],
         subprocess.CompletedProcess([], 0 if remote_present else 2,
                                     "deadbeef\trefs/heads/x\n" if remote_present else "", "")),
        (lambda c: c[:2] == ["git", "push"], subprocess.CompletedProcess([], 0, "", "")),
        (lambda c: c[:2] == ["git", "pull"], subprocess.CompletedProcess([], 0, "", "")),
        (lambda c: c[0] == "python3" and c[1].endswith("check_changelog_structure.py"), subprocess.CompletedProcess([], 0, "", "")),
        # #1494:合并收尾在结构闸之后补查全仓冲突标记,默认绿
        (lambda c: c[0] == "python3" and c[1].endswith("check_conflict_markers.py"), subprocess.CompletedProcess([], 0, "冲突标记闸绿", "")),
        # #1378:合并收尾会调 About 同步,默认返回 0(stdout 模拟一行真实输出)
        (lambda c: c[0] == "python3" and c[1].endswith("sync_github_about.py"), subprocess.CompletedProcess([], 0, "已一致(About 数字与现读数相同)。", "")),
    ])


def test_merge_flow_remote_branch_deleted_once(monkeypatch: pytest.MonkeyPatch) -> None:
    """#2094:合并成功 → 远端删除命令恰好发出一次,且 gh pr merge 不再带
    --delete-branch(改为脚本显式 git push origin --delete)。"""
    runner = _merge_runner()
    monkeypatch.setattr(merge_pr, "_run", runner)
    rc = merge_pr._merge_flow(1, BRANCH, pathlib.Path("/main"))
    assert rc == 0, f"合并腿应退 0,实际 {rc}"
    pushes = [c for c, _ in runner.calls if c[:2] == ["git", "push"]]
    assert pushes == [["git", "push", "origin", "--delete", BRANCH]], \
        f"远端删除应恰好一次且形态固定:{pushes}"
    merges = [c for c, _ in runner.calls if c[:3] == ["gh", "pr", "merge"]]
    assert merges and "--delete-branch" not in merges[0], f"gh pr merge 不应再带 --delete-branch:{merges}"
    order = [" ".join(c) for c, _ in runner.calls]
    assert next(i for i, o in enumerate(order) if o.startswith("git push")) > \
        next(i for i, o in enumerate(order) if o.startswith("git branch")), "远端删除应在删本地分支之后"


def test_merge_flow_remote_already_gone_no_push(monkeypatch: pytest.MonkeyPatch) -> None:
    """#2094:远端已不在(ls-remote 退 2)→ 不发 push 删除,退码仍 0。"""
    runner = _merge_runner(remote_present=False)
    monkeypatch.setattr(merge_pr, "_run", runner)
    rc = merge_pr._merge_flow(1, BRANCH, pathlib.Path("/main"))
    assert rc == 0, f"远端已不在时应退 0,实际 {rc}"
    assert not any(c[:2] == ["git", "push"] for c, _ in runner.calls), \
        "远端已不在却发了 push 删除"


def test_main_merged_rerun_also_cleans_remote(monkeypatch: pytest.MonkeyPatch) -> None:
    """#2094:CAT_MERGED 重跑出口(首跑 UNKNOWN、重跑时已 MERGED 那条路)
    也走同一套收尾——远端删除命令要发出。旧出口什么都不删,本用例必红。"""
    pr = json.loads(FIXTURE_MERGED.read_text(encoding="utf-8"))
    runner = _ScriptedRun([
        (lambda c: c[:3] == ["git", "rev-parse", "--git-common-dir"], subprocess.CompletedProcess([], 0, "/main/.git\n", "")),
        (lambda c: c[:3] == ["gh", "pr", "view"], subprocess.CompletedProcess([], 0, json.dumps(pr), "")),
        (lambda c: c[:3] == ["git", "worktree", "list"], subprocess.CompletedProcess([], 0, _porcelain(), "")),
        (lambda c: c[:2] == ["git", "rev-parse"], subprocess.CompletedProcess([], 0, "master\n", "")),
        (lambda c: c[:3] == ["git", "status"], subprocess.CompletedProcess([], 0, "", "")),
        (lambda c: c[:3] == ["git", "worktree", "remove"], subprocess.CompletedProcess([], 0, "", "")),
        (lambda c: c[:2] == ["git", "branch"], subprocess.CompletedProcess([], 0, "", "")),
        (lambda c: c[:2] == ["git", "ls-remote"], subprocess.CompletedProcess([], 0, "deadbeef\trefs/heads/x\n", "")),
        (lambda c: c[:2] == ["git", "push"], subprocess.CompletedProcess([], 0, "", "")),
        (lambda c: c[:2] == ["git", "pull"], subprocess.CompletedProcess([], 0, "", "")),
        (lambda c: c[0] == "python3" and c[1].endswith("check_changelog_structure.py"), subprocess.CompletedProcess([], 0, "", "")),
        (lambda c: c[0] == "python3" and c[1].endswith("check_conflict_markers.py"), subprocess.CompletedProcess([], 0, "", "")),
        (lambda c: c[0] == "python3" and c[1].endswith("sync_github_about.py"), subprocess.CompletedProcess([], 0, "", "")),
    ])
    monkeypatch.setattr(merge_pr, "_run", runner)
    monkeypatch.setattr(sys, "argv", ["merge_pr.py", "1324"])
    rc = merge_pr.main()
    assert rc == 0, f"已合并重跑应退 0,实际 {rc}"
    assert any(c == ["git", "push", "origin", "--delete", pr["headRefName"]]
               for c, _ in runner.calls), "CAT_MERGED 重跑没删远端分支"


def test_main_merged_rerun_main_not_on_master_rejected(
        monkeypatch: pytest.MonkeyPatch) -> None:
    """review-2096 P2:CAT_MERGED 出口清理前必须先校验主检出在 master——
    主检出若正检出着该 PR 分支,_worktree_for 会把主检出本身当工作树返回,
    worktree remove 直接指向主检出。断言退 1 且没发任何清理 / 拉取命令。"""
    pr = json.loads(FIXTURE_MERGED.read_text(encoding="utf-8"))
    runner = _ScriptedRun([
        (lambda c: c[:3] == ["git", "rev-parse", "--git-common-dir"], subprocess.CompletedProcess([], 0, "/main/.git\n", "")),
        (lambda c: c[:3] == ["gh", "pr", "view"], subprocess.CompletedProcess([], 0, json.dumps(pr), "")),
        (lambda c: c[:3] == ["git", "worktree", "list"], subprocess.CompletedProcess([], 0, _porcelain(), "")),
        (lambda c: c[:2] == ["git", "rev-parse"], subprocess.CompletedProcess([], 0, pr["headRefName"] + "\n", "")),
    ])
    monkeypatch.setattr(merge_pr, "_run", runner)
    monkeypatch.setattr(sys, "argv", ["merge_pr.py", "1324"])
    rc = merge_pr.main()
    assert rc == 1, f"主检出在该 PR 分支上应退 1,实际 {rc}"
    cmds = [" ".join(c) for c, _ in runner.calls]
    for forbidden in ("git worktree remove", "git push", "git pull", "git branch"):
        assert not any(c.startswith(forbidden) for c in cmds), \
            f"清理前未校验主检出,却执行了 {forbidden}:{cmds}"


def test_merge_flow_push_race_remote_auto_deleted(
        monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture) -> None:
    """review-2096 P2:push --delete 失败但复查 ls-remote 退 2 = 分支已被
    GitHub delete_branch_on_merge 在窗口内删掉,不算失败、退 0、不再要求
    人工补删(旧代码此路退 1,merge_chain.sh 不重试 rc=1,整单失败)。"""
    ls_calls = {"n": 0}

    def runner(cmd, cwd=None):  # noqa: ANN001, ANN202
        cmds = [str(c) for c in cmd]
        if cmds[:3] == ["git", "worktree", "list"]:
            return subprocess.CompletedProcess(cmd, 0, _porcelain(), "")
        if cmds[:3] == ["git", "rev-parse", "--git-common-dir"]:
            return subprocess.CompletedProcess(cmd, 0, "/main/.git\n", "")
        if cmds[:2] == ["git", "rev-parse"]:
            return subprocess.CompletedProcess(cmd, 0, "master\n", "")
        if cmds[:3] == ["gh", "pr", "merge"]:
            return subprocess.CompletedProcess(cmd, 0, "", "")
        if cmds[:2] == ["git", "status"]:
            return subprocess.CompletedProcess(cmd, 0, "", "")
        if cmds[:3] == ["git", "worktree", "remove"]:
            return subprocess.CompletedProcess(cmd, 0, "", "")
        if cmds[:2] == ["git", "branch"]:
            return subprocess.CompletedProcess(cmd, 0, "", "")
        if cmds[:2] == ["git", "ls-remote"]:
            ls_calls["n"] += 1
            # 第一次(查):还在;第二次(push 失败后复查):已被 GitHub 删
            return subprocess.CompletedProcess(cmd, 0 if ls_calls["n"] == 1 else 2,
                                               "deadbeef\trefs/heads/x\n" if ls_calls["n"] == 1 else "", "")
        if cmds[:3] == ["git", "push", "origin"]:
            return subprocess.CompletedProcess(cmd, 1, "", "error: remote ref does not exist")
        # 清理成功后走 _merged_pull:拉取 + 结构闸 + 冲突标记 + About 同步
        if cmds[:2] == ["git", "pull"]:
            return subprocess.CompletedProcess(cmd, 0, "", "")
        if cmds[0] == "python3" and (cmds[1].endswith("check_changelog_structure.py")
                                     or cmds[1].endswith("check_conflict_markers.py")
                                     or cmds[1].endswith("sync_github_about.py")):
            return subprocess.CompletedProcess(cmd, 0, "", "")
        raise AssertionError(f"假 _run 没有匹配的命令:{cmds}")

    monkeypatch.setattr(merge_pr, "_run", runner)
    rc = merge_pr._merge_flow(1, BRANCH, pathlib.Path("/main"))
    assert rc == 0, f"竞态下已被自动删应退 0,实际 {rc}"
    assert ls_calls["n"] == 2, ls_calls
    assert "已被删" in capsys.readouterr().out, "应打一行「已被自动删」而非要求人工补删"


def test_merge_flow_cleanup_failure_hints_main_not_pulled(
        monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture) -> None:
    """review-2096 P2:清理失败挡住主检出拉取时,输出必须有一行「主检出
    尚未拉取」(旧代码只有头注的退出码表可反推,调用方以为主检出已更新)。"""
    runner = _ScriptedRun([
        (lambda c: c[:3] == ["git", "worktree", "list"], subprocess.CompletedProcess([], 0, _porcelain(), "")),
        (lambda c: c[:3] == ["git", "rev-parse", "--git-common-dir"], subprocess.CompletedProcess([], 0, "/main/.git\n", "")),
        (lambda c: c[:2] == ["git", "rev-parse"], subprocess.CompletedProcess([], 0, "master\n", "")),
        (lambda c: c[:3] == ["gh", "pr", "merge"], subprocess.CompletedProcess([], 0, "", "")),
        (lambda c: c[:2] == ["git", "status"], subprocess.CompletedProcess([], 0, "", "")),
        (lambda c: c[:3] == ["git", "worktree", "remove"], subprocess.CompletedProcess([], 0, "", "")),
        (lambda c: c[:2] == ["git", "branch"], subprocess.CompletedProcess([], 0, "", "")),
        (lambda c: c[:2] == ["git", "ls-remote"], subprocess.CompletedProcess([], 128, "", "fatal: network down")),
    ])
    monkeypatch.setattr(merge_pr, "_run", runner)
    rc = merge_pr._merge_flow(1, BRANCH, pathlib.Path("/main"))
    assert rc == 1, f"ls-remote 网络失败应退 1,实际 {rc}"
    out = capsys.readouterr().out
    assert "主检出尚未拉取" in out, f"缺「主检出未拉取」提示:{out}"
    assert not any(c[:2] == ["git", "pull"] for c, _ in runner.calls), "清理失败却拉了主检出"


def test_merge_flow_merge_before_cleanup(monkeypatch: pytest.MonkeyPatch) -> None:
    """不可逆操作后置(P1-3):gh pr merge 必须发生在 worktree remove /
    branch -D 之前;主检出校验在 master(P2-6)。"""
    runner = _merge_runner(dirty=False, wt_present=True)
    monkeypatch.setattr(merge_pr, "_run", runner)
    rc = merge_pr._merge_flow(1, BRANCH, pathlib.Path("/main"))
    assert rc == 0
    order = [" ".join(c) for c, _ in runner.calls]
    idx = {name: next(i for i, c in enumerate(order) if c.startswith(name))
           for name in ("gh pr merge", "git worktree remove", "git branch")}
    assert idx["gh pr merge"] < idx["git worktree remove"], "删除动作被排到了合并之前"
    assert idx["gh pr merge"] < idx["git branch"], "删分支被排到了合并之前"
    pull_cwd = next(cwd for c, cwd in runner.calls if c[:2] == ["git", "pull"])
    assert pull_cwd is not None and str(pull_cwd) == "/main", f"pull 应落在主检出,实际 {pull_cwd}"


def test_merge_flow_merge_rc1_but_merged_is_success(monkeypatch: pytest.MonkeyPatch) -> None:
    """退码 1 但 state=MERGED 视为成功(#1304/#1306/#1324 教训,二审 P2-1):
    退 0,且 gh pr merge 仍先于 worktree remove(清理照走)。"""
    runner = _merge_runner(merge_rc=1, state="MERGED")
    monkeypatch.setattr(merge_pr, "_run", runner)
    rc = merge_pr._merge_flow(1, BRANCH, pathlib.Path("/main"))
    assert rc == 0, f"退码 1 但已 MERGED 应视为成功退 0,实际 {rc}"
    order = [" ".join(c) for c, _ in runner.calls]
    idx_gh = next(i for i, c in enumerate(order) if c.startswith("gh pr merge"))
    idx_rm = next(i for i, c in enumerate(order) if c.startswith("git worktree remove"))
    assert idx_gh < idx_rm


def test_merge_flow_merge_rc1_and_open_no_cleanup(monkeypatch: pytest.MonkeyPatch) -> None:
    """退码 1 且 state=OPEN(没合上,二审 P2-1):退 1,不动工作树、不删分支、
    不 pull。"""
    runner = _merge_runner(merge_rc=1, state="OPEN")
    monkeypatch.setattr(merge_pr, "_run", runner)
    rc = merge_pr._merge_flow(1, BRANCH, pathlib.Path("/main"))
    assert rc == 1, f"未合上应退 1,实际 {rc}"
    cmds = [" ".join(c) for c, _ in runner.calls]
    for forbidden in ("git worktree remove", "git branch", "git pull"):
        assert not any(c.startswith(forbidden) for c in cmds), \
            f"没合上却执行了 {forbidden}:{cmds}"


def test_merge_flow_non_master_main_checkout_rejected(monkeypatch: pytest.MonkeyPatch) -> None:
    """主检出不在 master(二审 P2-4,经 _ensure_main_on_master):退 1,
    gh pr merge 之前就拒。"""
    runner = _merge_runner(head_branch="dev")
    monkeypatch.setattr(merge_pr, "_run", runner)
    rc = merge_pr._merge_flow(1, BRANCH, pathlib.Path("/main"))
    assert rc == 1, f"主检出不在 master 应退 1,实际 {rc}"
    assert not any(c[:3] == ["gh", "pr", "merge"] for c, _ in runner.calls), \
        "主检出不在 master 却执行了 gh pr merge"


def test_merged_pull_non_master_main_checkout_rejected(monkeypatch: pytest.MonkeyPatch) -> None:
    """已合并出口也要校验主检出在 master(二审 P2-4):否则 ff 拉取会把别的
    分支快进到 master 还报「已更新」。"""
    runner = _merge_runner(head_branch="dev")
    monkeypatch.setattr(merge_pr, "_run", runner)
    rc = merge_pr._merged_pull(pathlib.Path("/main"))
    assert rc == 1, f"已合并出口主检出不在 master 应退 1,实际 {rc}"
    assert not any(c[:2] == ["git", "pull"] for c, _ in runner.calls), \
        "主检出不在 master 却执行了 git pull"


def test_merge_flow_dirty_worktree_exit6(
        monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture) -> None:
    """工作树有未提交改动:拒删(退 6)、列出文件、不用 --force(P1-3);
    退 6 提示与重跑行为对齐(二审 P2-5:重跑走已合并出口,不删工作树)。"""
    runner = _merge_runner(dirty=True, wt_present=True)
    monkeypatch.setattr(merge_pr, "_run", runner)
    rc = merge_pr._merge_flow(1, BRANCH, pathlib.Path("/main"))
    assert rc == 6, f"脏工作树应拒删退 6,实际 {rc}"
    all_cmds = " ".join(" ".join(c) for c, _ in runner.calls)
    assert "--force" not in all_cmds, "缺省不得用 --force"
    assert not any(" ".join(c).startswith("git worktree remove") for c, _ in runner.calls), \
        "脏工作树却执行了 worktree remove(断言按整条命令匹配,不是 argv[0])"
    assert "gh pr merge" in all_cmds  # 合并本身已成功,清理失败不回滚合并
    out = capsys.readouterr().out
    assert "git worktree remove" in out and "已合并出口" in out, \
        f"退 6 提示应写明手动清理命令与重跑的实际行为:{out}"


# ---------- main / dry-run(P1-5 / P2-3 / P2-4 / 二审 P2-2) ----------

def test_dry_run_unknown_pr_no_side_effects(monkeypatch: pytest.MonkeyPatch) -> None:
    """不存在的 PR 号:dry-run 退出非零、不真打 gh(P2-3)、不发任何会改
    状态的命令。"""
    calls: list[list[str]] = []

    def spy(cmd, cwd=None, **kw):  # noqa: ANN001, ANN003
        cmds = [str(c) for c in cmd]
        calls.append(cmds)
        if cmds[:1] == ["gh"]:
            return subprocess.CompletedProcess(cmd, 1, "", "gh: no pull requests found")
        return subprocess.CompletedProcess(cmd, 0, "", "")

    monkeypatch.setattr(merge_pr, "_run", spy)
    monkeypatch.setattr(sys, "argv", ["merge_pr.py", "999999999", "--dry-run"])
    rc = merge_pr.main()
    assert rc != 0
    mutating = {"worktree", "branch", "merge", "pull", "push", "commit"}
    for cmd in calls:
        if cmd[:1] == ["gh"] and cmd[1:2] == ["pr"]:
            assert cmd[2:3] in (["view"],), f"状态改动命令泄漏:{cmd}"
        else:
            assert not (set(cmd) & mutating), f"状态改动命令泄漏:{cmd}"


def test_dry_run_mergeable_returns_zero(monkeypatch: pytest.MonkeyPatch) -> None:
    """dry-run 判定可合:退 0(二审 P2-2:退出码入表,0 = 判定可合、未执行
    任何操作),不执行任何会改状态的命令。"""
    pr = _ready_open_pr()
    pr["headRefName"] = BRANCH
    runner = _ScriptedRun([
        (lambda c: c[:3] == ["git", "rev-parse", "--git-common-dir"], subprocess.CompletedProcess([], 0, "/main/.git\n", "")),
        (lambda c: c[:3] == ["gh", "pr", "view"], subprocess.CompletedProcess([], 0, json.dumps(pr), "")),
    ])
    monkeypatch.setattr(merge_pr, "_run", runner)
    monkeypatch.setattr(sys, "argv", ["merge_pr.py", "1", "--dry-run"])
    assert merge_pr.main() == 0
    mutating = {"worktree", "branch", "merge", "pull", "push", "commit"}
    for c, _ in runner.calls:
        assert not (set(c) & mutating), f"dry-run 泄漏状态改动命令:{c}"


def test_dry_run_merged_prints_plan(monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture) -> None:
    """dry-run 遇已合并 PR(二审 P2-2):打印将走的拉取 + 结构闸计划,退 0
    (不再落到表外的 return 2)。"""
    pr = json.loads(FIXTURE_MERGED.read_text(encoding="utf-8"))
    runner = _ScriptedRun([
        (lambda c: c[:3] == ["git", "rev-parse", "--git-common-dir"], subprocess.CompletedProcess([], 0, "/main/.git\n", "")),
        (lambda c: c[:3] == ["gh", "pr", "view"], subprocess.CompletedProcess([], 0, json.dumps(pr), "")),
    ])
    monkeypatch.setattr(merge_pr, "_run", runner)
    monkeypatch.setattr(sys, "argv", ["merge_pr.py", "1324", "--dry-run"])
    assert merge_pr.main() == 0
    out = capsys.readouterr().out
    assert "pull --ff-only" in out and "结构闸" in out, f"dry-run 未打印已合并计划:{out}"
    assert not any(c[:2] == ["git", "pull"] for c, _ in runner.calls), "dry-run 真执行了 pull"


def test_dry_run_conflict_prints_plan(monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture) -> None:
    """dry-run 遇冲突 PR 要打印将要走的冲突计划(P1-5),退码非零。"""
    pr = _open_pr()
    pr["mergeStateStatus"] = "CONFLICTING"
    pr["mergeable"] = "MERGEABLE"  # 真实抓取里是 UNKNOWN,先排除 UNKNOWN 口
    pr["headRefName"] = BRANCH
    runner = _ScriptedRun([
        (lambda c: c[:3] == ["git", "rev-parse", "--git-common-dir"], subprocess.CompletedProcess([], 0, "/main/.git\n", "")),
        (lambda c: c[:3] == ["gh", "pr", "view"], subprocess.CompletedProcess([], 0, json.dumps(pr), "")),
        (lambda c: c[:3] == ["git", "worktree", "list"], subprocess.CompletedProcess([], 0, _porcelain(), "")),
    ])
    monkeypatch.setattr(merge_pr, "_run", runner)
    monkeypatch.setattr(sys, "argv", ["merge_pr.py", "1", "--dry-run"])
    rc = merge_pr.main()
    assert rc != 0
    out = capsys.readouterr().out
    assert "冲突" in out and "resolve_changelog_conflict" in out, f"dry-run 未打印冲突计划:{out}"


def test_main_dispatches_on_category_not_reason(monkeypatch: pytest.MonkeyPatch) -> None:
    """main 按类别分发,不按中文原因字符串 startswith(P2-4):
    把原因里的措辞改掉,腿照样走对。"""
    pr = _open_pr()
    pr["mergeStateStatus"] = "CONFLICTING"
    pr["mergeable"] = "MERGEABLE"  # 真实抓取里是 UNKNOWN,先排除 UNKNOWN 口
    pr["headRefName"] = BRANCH  # 对齐假 porcelain 里的分支名
    runner = _ScriptedRun([
        (lambda c: c[:3] == ["git", "rev-parse", "--git-common-dir"], subprocess.CompletedProcess([], 0, "/main/.git\n", "")),
        (lambda c: c[:3] == ["gh", "pr", "view"], subprocess.CompletedProcess([], 0, json.dumps(pr), "")),
        (lambda c: c[:3] == ["git", "worktree", "list"], subprocess.CompletedProcess([], 0, _porcelain(), "")),
        (lambda c: c[:2] == ["git", "fetch"], subprocess.CompletedProcess([], 0, "", "")),
        (lambda c: c[:2] == ["git", "merge"], subprocess.CompletedProcess([], 0, "", "")),
        (lambda c: c[:2] == ["git", "push"], subprocess.CompletedProcess([], 0, "", "")),
    ])
    monkeypatch.setattr(merge_pr, "_run", runner)
    monkeypatch.setattr(sys, "argv", ["merge_pr.py", "1", "--dry-run"])
    assert merge_pr.main() != 0  # dry-run 先走一遍确认判定正常
    runner.calls.clear()
    monkeypatch.setattr(sys, "argv", ["merge_pr.py", "1"])
    rc = merge_pr.main()
    assert rc == 5 and any(c[:2] == ["git", "push"] for c, _ in runner.calls)


# ---------- 临时仓真实冲突(P1-4 复用已有 resolver) ----------

def test_changelog_conflict_resolved(tmp_path: pathlib.Path) -> None:
    """临时仓造一次真实 CHANGELOG 冲突(两分支各在「新增」顶部加一行),
    已入库的 resolve_changelog_conflict.py + 结构闸都要过,且两侧条目都保留。"""
    repo = tmp_path / "repo"
    repo.mkdir()
    (repo / "doc").mkdir()
    cl = repo / "doc" / "CHANGELOG.md"
    cl.write_text(
        "# Changelog\n\n## Unreleased\n\n### 新增 Added\n\n"
        "  - **基础条目(#0,2026-12-18)**:中文。\n"
        "  - **Base entry (#0, 2026-12-18)**: en.\n\n### 修复 Fixed\n\n"
        "  - **基础修复(#1,2026-12-18)**:中文。\n"
        "  - **Base fix (#1, 2026-12-18)**: en.\n",
        encoding="utf-8")
    _git(repo, "init", "-q", "-b", "master")
    _git(repo, "config", "user.name", "steponeerror")
    _git(repo, "config", "user.email", "huxiao0207@qq.com")
    _git(repo, "add", "-A")
    _git(repo, "commit", "-qm", "base")
    _git(repo, "checkout", "-qb", "feature")
    cl.write_text(cl.read_text(encoding="utf-8").replace(
        "### 新增 Added\n",
        "### 新增 Added\n\n  - **分支条目(#9,2026-12-18)**:来自 feature。\n"
        "  - **Branch entry (#9, 2026-12-18)**: from feature.\n", 1), encoding="utf-8")
    _git(repo, "commit", "-qam", "feature entry")
    _git(repo, "checkout", "-q", "master")
    cl.write_text(cl.read_text(encoding="utf-8").replace(
        "### 新增 Added\n",
        "### 新增 Added\n\n  - **主干条目(#8,2026-12-18)**:来自 master。\n"
        "  - **Master entry (#8, 2026-12-18)**: from master.\n", 1), encoding="utf-8")
    _git(repo, "commit", "-qam", "master entry")
    m = _git(repo, "merge", "feature")
    assert m.returncode != 0, "夹具没造出冲突"
    assert "<<<<<<<" in cl.read_text(encoding="utf-8")

    resolver = _REPO / "scripts" / "resolve_changelog_conflict.py"
    checker = _REPO / "scripts" / "check_changelog_structure.py"
    r = subprocess.run([sys.executable, str(resolver), "doc/CHANGELOG.md"],
                       cwd=repo, capture_output=True, text=True)
    assert r.returncode == 0, r.stdout + r.stderr
    c = subprocess.run([sys.executable, str(checker), "doc/CHANGELOG.md"],
                       cwd=repo, capture_output=True, text=True)
    assert c.returncode == 0, c.stdout + c.stderr
    text = cl.read_text(encoding="utf-8")
    assert "<<<<<<<" not in text
    assert "分支条目" in text and "主干条目" in text, "keep-both 丢了一侧条目"


# ---------- GitHub About 源数字同步(#1378) ----------

def _merge_runner_with_sync_failed() -> "_ScriptedRun":
    runner = _merge_runner()
    # 一审 P2-2:同步脚本报错打在 stdout;失败支 stderr 为空时要用 stdout
    runner.rules.insert(0, (
        lambda c: c[0] == "python3" and c[1].endswith("sync_github_about.py"),
        subprocess.CompletedProcess([], 1, "读简介失败(gh repo view):boom", "")))
    return runner


def test_merge_flow_calls_about_sync_after_pull_and_gate(
        monkeypatch: pytest.MonkeyPatch) -> None:
    """#1378:合并流里 About 同步排在 git pull 和结构闸之后。"""
    runner = _merge_runner()
    monkeypatch.setattr(merge_pr, "_run", runner)
    rc = merge_pr._merge_flow(1, BRANCH, pathlib.Path("/main"))
    assert rc == 0
    order = [" ".join(c) for c, _ in runner.calls]
    idx_sync = next(i for i, c in enumerate(order) if "sync_github_about.py" in c and "--apply" in c)
    idx_pull = next(i for i, c in enumerate(order) if c.startswith("git pull"))
    idx_gate = next(i for i, c in enumerate(order) if "check_changelog_structure.py" in c)
    # 一审 P2-3:删掉恒假的或半句,只留真条件
    assert idx_sync > idx_pull and idx_sync > idx_gate, \
        "About 同步必须晚于 git pull 与结构闸"


def test_merge_flow_about_sync_failure_does_not_fail_merge(
        monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture) -> None:
    """#1378:同步退 1 时 _merge_flow 仍退 0,输出含「不影响退出码」。"""
    runner = _merge_runner_with_sync_failed()
    monkeypatch.setattr(merge_pr, "_run", runner)
    rc = merge_pr._merge_flow(1, BRANCH, pathlib.Path("/main"))
    assert rc == 0, f"同步失败不得影响合并退出码,实际 {rc}"
    out = capsys.readouterr().out
    assert "不影响退出码" in out
    assert "读简介失败(gh repo view):boom" in out, "失败支 stderr 为空时要取 stdout 的报错"


def test_merged_pull_conflict_scan_red_fails_merge(
        monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture) -> None:
    """#1494 一审 P2-E:检查器退 1 时 _merged_pull 退 1,不调 About 同步,
    且检查器的完整点名输出要原样带出来(P2-D)。"""
    runner = _merge_runner()
    runner.rules.insert(0, (
        lambda c: c[0] == "python3" and c[1].endswith("check_conflict_markers.py"),
        subprocess.CompletedProcess([], 1,
            "冲突标记闸红:共 1 处(file:line: 标记)\n  doc/MANUAL.md: 12: <<<<<<< ",
            "")))
    monkeypatch.setattr(merge_pr, "_run", runner)
    rc = merge_pr._merged_pull(pathlib.Path("/main"))
    assert rc == 1, f"扫描红应让 _merged_pull 退 1,实际 {rc}"
    assert not [c for c, _ in runner.calls
                if c[0] == "python3" and c[1].endswith("sync_github_about.py")], \
        "扫描红后不许再调 About 同步"
    out = capsys.readouterr().out
    assert "冲突标记闸红:共 1 处" in out, "检查器完整输出要原样打出(一审 P2-D)"
    assert "doc/MANUAL.md: 12: <<<<<<<" in out, "逐条 file:line 点名不许被截掉"


def test_merged_pull_also_calls_about_sync(
        monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture) -> None:
    """#1378:单独调 _merged_pull(已合并出口)也会调同步。"""
    runner = _merge_runner()
    monkeypatch.setattr(merge_pr, "_run", runner)
    rc = merge_pr._merged_pull(pathlib.Path("/main"))
    assert rc == 0
    sync_calls = [c for c, _ in runner.calls
                  if c[0] == "python3" and c[1].endswith("sync_github_about.py")]
    assert sync_calls, "已合并出口没调 About 同步"
    # 一审 P2-1:同步脚本路径必须取自主检出(从工作树跑 merge_pr.py 时
    # REPO 是工作树,同步脚本读数跟脚本路径走,取错树会把旧数字写进 About)
    assert sync_calls[0][1].startswith("/main/scripts/"), \
        f"同步脚本路径应取自主检出,实际 {sync_calls[0][1]}"
    # 一审 P2-2:同步成功时 stdout 要带出来进合并日志
    assert "已一致(About 数字与现读数相同)。" in capsys.readouterr().out
    # #1494:合并收尾在结构闸之后补查全仓冲突标记(顺序钉死)
    cmds = [" ".join(c) for c, _ in runner.calls]
    icl = next(i for i, c in enumerate(cmds) if "check_changelog_structure" in c)
    icm = next(i for i, c in enumerate(cmds) if "check_conflict_markers" in c)
    assert icl < icm < next(i for i, c in enumerate(cmds) if "sync_github_about" in c)
    # 一审 P1-A:检查器脚本路径与仓库根参数都取主检出(检查器缺省用 __file__
    # 推 REPO,cwd 不起作用,从工作树跑会把工作树分支当成刚拉下来的 master)
    cm_call = next(c for c, _ in runner.calls if c[0] == "python3"
                   and c[1].endswith("check_conflict_markers.py"))
    assert cm_call[1].startswith("/main/scripts/"), \
        f"检查器脚本路径应取自主检出,实际 {cm_call[1]}"
    assert cm_call[2] == "/main", f"仓库根参数应等于主检出路径,实际 {cm_call[2]}"



def test_merged_pull_structure_gate_resolved_from_main_checkout(
        monkeypatch: pytest.MonkeyPatch, tmp_path: pathlib.Path,
        capsys: pytest.CaptureFixture) -> None:
    """(#1817)合并收尾的结构闸脚本路径必须从主检出解析:从工作树跑本脚本
    时 REPO 是工作树,合并成功后工作树已被脚本自己删掉——旧实现用 REPO 拼
    scripts/check_changelog_structure.py 得 No such file,误报退 1(实际已合
    且主检出已更新)。

    模拟:merge_pr.REPO 指向一个「已被删掉」的工作树目录;main_checkout 是
    tmp 里带 scripts 桩的主检出。git 命令 mock 成功并记录;python3 命令真跑
    ——结构闸桩写标记文件证明被调用。旧实现(从 REPO 取路径)找不到桩必红。"""
    deleted_wt = tmp_path / "deleted-worktree"
    deleted_wt.mkdir()  # 模拟「工作树已被删掉」:REPO 仍指这里
    main = tmp_path / "main-checkout"
    (main / "scripts").mkdir(parents=True)
    marker = tmp_path / "structure-gate-called.marker"
    (main / "scripts" / "check_changelog_structure.py").write_text(
        "import pathlib\n"
        f"pathlib.Path({str(marker)!r}).write_text('called')\n",
        encoding="utf-8")
    (main / "scripts" / "check_conflict_markers.py").write_text(
        "print('冲突标记闸绿')\n", encoding="utf-8")
    (main / "scripts" / "sync_github_about.py").write_text(
        "print('已一致(About 数字与现读数相同)。')\n", encoding="utf-8")

    py_calls: list[tuple[list[str], pathlib.Path | None]] = []
    real_run = merge_pr._run

    def fake_run(cmd, cwd=None):  # noqa: ANN001, ANN202
        cmds = [str(c) for c in cmd]
        if cmds[0] == "git":
            # 主检出的 git 校验与 pull 全部 mock 成功(_ensure_main_on_master
            # 读 --abbrev-ref HEAD,回 master)
            return subprocess.CompletedProcess(cmd, 0, "master\n", "")
        py_calls.append((cmds, cwd))
        # python3 的桩真跑,证据落盘
        return real_run(cmd, cwd=cwd)

    monkeypatch.setattr(merge_pr, "_run", fake_run)
    monkeypatch.setattr(merge_pr, "REPO", deleted_wt)
    rc = merge_pr._merged_pull(main)
    out = capsys.readouterr().out
    assert rc == 0, f"合并收尾应退 0,实际 {rc}(输出:{out})"
    assert marker.exists(), "结构闸桩没被调用——脚本路径没落到主检出"
    gate_cmd, gate_cwd = next(
        (c, w) for c, w in py_calls
        if c[1].endswith("check_changelog_structure.py"))
    assert gate_cmd[1] == str(main / "scripts" / "check_changelog_structure.py"), \
        f"结构闸脚本路径应从主检出解析,实际 {gate_cmd[1]}"
    assert str(gate_cwd) == str(main), f"结构闸应 cwd 到主检出,实际 {gate_cwd}"


# ---------- #1854:cwd 在待删工作树内,合并前拒绝(退 7) ----------

def test_main_cwd_inside_worktree_refused_exit7(
        monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture,
        tmp_path: pathlib.Path) -> None:
    """(#1854)调用方 cwd 在该 PR 的工作树里:合并收尾会把工作树删掉,
    调用方的 bash 被钉死在已删目录。main() 在动任何东西之前拒绝退 7,
    gh pr merge 不执行,工作树(此处为桩上的记录)不被删。"""
    wt_dir = tmp_path / "wt"
    wt_dir.mkdir()
    pr = _ready_open_pr()
    pr["headRefName"] = BRANCH
    pr["headRefOid"] = "abc123"
    porcelain = (f"worktree /main\nbranch refs/heads/master\n\n"
                 f"worktree {wt_dir}\nbranch refs/heads/{BRANCH}\n")
    runner = _ScriptedRun([
        (lambda c: c[:3] == ["git", "rev-parse", "--git-common-dir"], subprocess.CompletedProcess([], 0, "/main/.git\n", "")),
        (lambda c: c[:3] == ["gh", "pr", "view"], subprocess.CompletedProcess([], 0, json.dumps(pr), "")),
        (lambda c: c[:3] == ["git", "worktree", "list"], subprocess.CompletedProcess([], 0, porcelain, "")),
    ])
    monkeypatch.setattr(merge_pr, "_run", runner)
    monkeypatch.chdir(wt_dir)
    monkeypatch.setattr(sys, "argv", ["merge_pr.py", "1"])
    rc = merge_pr.main()
    assert rc == 7, f"cwd 在工作树内应拒绝退 7,实际 {rc}"
    out = capsys.readouterr().out
    assert "待删工作树" in out and "先 cd 到主检出" in out, out
    assert not any(c[:2] == ["gh", "pr", "merge"] for c, _ in runner.calls), \
        "拒绝时不应走到 gh pr merge"
    assert wt_dir.exists(), "拒绝时工作树必须还在"


def test_main_cwd_outside_worktree_not_refused(
        monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture,
        tmp_path: pathlib.Path) -> None:
    """(#1854)正常路径:cwd 在主检出(不是该 PR 的工作树)不拦,流程照走。
    用 BLOCKED+落后冲突腿(退 5)证明闸放行后行为不变;cwd 取 tmp_path,
    与桩上的工作树路径无父子关系。"""
    wt_dir = tmp_path / "wt"
    porcelain = (f"worktree /main\nbranch refs/heads/master\n\n"
                 f"worktree {wt_dir}\nbranch refs/heads/{BRANCH}\n")
    pr = _blocked_pr()
    pr["headRefName"] = BRANCH
    pr["headRefOid"] = "abc123"
    runner = _ScriptedRun([
        (lambda c: c[:3] == ["git", "rev-parse", "--git-common-dir"], subprocess.CompletedProcess([], 0, "/main/.git\n", "")),
        (lambda c: c[:3] == ["gh", "pr", "view"], subprocess.CompletedProcess([], 0, json.dumps(pr), "")),
        (lambda c: c[:4] == ["git", "fetch", "origin", "master"], subprocess.CompletedProcess([], 0, "", "")),
        (lambda c: c[:2] == ["git", "merge-base"], subprocess.CompletedProcess([], 1, "", "")),
        (lambda c: c[:3] == ["git", "worktree", "list"], subprocess.CompletedProcess([], 0, porcelain, "")),
        (lambda c: c[:2] == ["git", "merge"], subprocess.CompletedProcess([], 0, "", "")),
        (lambda c: c[:2] == ["git", "push"], subprocess.CompletedProcess([], 0, "", "")),
    ])
    monkeypatch.setattr(merge_pr, "_run", runner)
    monkeypatch.chdir(tmp_path)
    monkeypatch.setattr(sys, "argv", ["merge_pr.py", "1"])
    rc = merge_pr.main()
    assert rc == 5, f"cwd 在主检出应照走流程退 5,实际 {rc}"
    out = capsys.readouterr().out
    assert "待删工作树" not in out, f"不该出现拒闸输出:{out}"


def test_cwd_inside_unit(tmp_path: pathlib.Path) -> None:
    """_cwd_inside:相等、子目录、兄弟目录、cwd 取不到四种形态。"""
    monkey = pytest.MonkeyPatch()
    base = tmp_path / "wt"
    base.mkdir()
    (base / "sub").mkdir()
    monkey.setattr(pathlib.Path, "cwd", classmethod(lambda cls: base / "sub"))
    assert merge_pr._cwd_inside(base) is True
    monkey.setattr(pathlib.Path, "cwd", classmethod(lambda cls: tmp_path))
    assert merge_pr._cwd_inside(base) is False
    monkey.setattr(pathlib.Path, "cwd", classmethod(lambda cls: base))
    assert merge_pr._cwd_inside(base) is True
    monkey.undo()
