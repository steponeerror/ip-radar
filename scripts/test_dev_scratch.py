"""scripts/dev_scratch.py `plan` / `apply` / `check` 的行为测试(#2040 u1a、u1b)。

每条用例造一个假仓库(tmp_path 里 git init + dev/),票态走 dev/.scratch-tickets.json
缓存(不真调 gh);PATH 前面垫一个只会失败的假 gh,脚本一旦偷偷调真 gh 就红。
先例:scripts/test_pr_body_set.py 的 PATH 垫片。
"""
from __future__ import annotations

import importlib.util
import json
import os
import subprocess
import sys
import time
from datetime import datetime, timedelta, timezone
from pathlib import Path

import pytest

SCRIPT = Path(__file__).resolve().parent / "dev_scratch.py"
ALIAS_FILE_NAME = ".scratch-alias.json"

GH_SHIM = """#!/bin/sh
echo "fake gh called" >&2
exit 9
"""


def _make_repo(tmp_path: Path) -> Path:
    subprocess.run(["git", "init", "-q", str(tmp_path)], check=True)
    subprocess.run(
        ["git", "-C", str(tmp_path), "remote", "add", "origin", "https://github.com/example/repo.git"],
        check=True,
    )
    (tmp_path / "dev").mkdir()
    return tmp_path


def _gh_env(tmp_path: Path) -> dict[str, str]:
    bindir = tmp_path / ".gh-shim"
    bindir.mkdir(exist_ok=True)
    f = bindir / "gh"
    f.write_text(GH_SHIM)
    f.chmod(0o755)
    env = dict(os.environ)
    env["PATH"] = f"{bindir}{os.pathsep}{env.get('PATH', '')}"
    return env


def _closed_at(days: float) -> str:
    ts = datetime.now(timezone.utc) - timedelta(days=days)
    return ts.isoformat().replace("+00:00", "Z")


def _ticket(state: str = "closed", days: float = 10.0, is_pr: bool = False) -> dict:
    closed_at = _closed_at(days) if state == "closed" else ""
    return {"state": state, "closed_at": closed_at, "is_pr": is_pr, "title": "t"}


def _write_tickets(repo: Path, tickets: dict, age_s: float = 0.0) -> None:
    cache = repo / "dev" / ".scratch-tickets.json"
    cache.write_text(json.dumps({"fetched_at": time.time() - age_s, "tickets": tickets}))


def _plan(repo: Path, tmp_path: Path, *args: str) -> subprocess.CompletedProcess:
    return subprocess.run(
        [sys.executable, str(SCRIPT), "--repo", str(repo), "plan", "--json", *args],
        capture_output=True, text=True, timeout=120, env=_gh_env(tmp_path), check=False,
    )


def _fs_bytes(p: Path) -> int:
    return os.lstat(p).st_blocks * 512


def _write_file(p: Path, mib: int) -> int:
    p.parent.mkdir(parents=True, exist_ok=True)
    p.write_bytes(b"\0" * (mib * 1024 * 1024))
    return _fs_bytes(p)


def _entry(out: dict, rel: str) -> dict:
    return next(e for e in out["entries"] if e["rel"] == rel)


def test_t1_closed_ticket_is_reclaim(tmp_path) -> None:
    repo = _make_repo(tmp_path)
    _write_tickets(repo, {"100": _ticket()})
    fbytes = _write_file(repo / "dev" / "100-a" / "f", 1)
    dbytes = _fs_bytes(repo / "dev" / "100-a")
    proc = _plan(repo, tmp_path)
    assert proc.returncode == 0, proc.stderr
    out = json.loads(proc.stdout)
    e = _entry(out, "100-a")
    assert e["verdict"] == "reclaim"
    assert out["reclaim_alone_free"] == fbytes + dbytes


def test_t2_within_grace_period_is_keep(tmp_path) -> None:
    repo = _make_repo(tmp_path)
    _write_tickets(repo, {"100": _ticket(days=0.5)})
    _write_file(repo / "dev" / "100-a" / "f", 1)
    proc = _plan(repo, tmp_path)
    assert proc.returncode == 0, proc.stderr
    out = json.loads(proc.stdout)
    e = _entry(out, "100-a")
    assert e["verdict"] == "keep"
    assert "未满" in e["why"]
    assert out["reclaim_alone_free"] == 0


def test_t3_keep_file_protects(tmp_path) -> None:
    repo = _make_repo(tmp_path)
    _write_tickets(repo, {"100": _ticket()})
    d = repo / "dev" / "100-a"
    _write_file(d / "f", 1)
    (d / "KEEP").write_text("还在用\n")
    proc = _plan(repo, tmp_path)
    assert proc.returncode == 0, proc.stderr
    e = _entry(json.loads(proc.stdout), "100-a")
    assert e["verdict"] == "keep"
    assert "KEEP" in e["why"]


def test_t4_open_ticket_is_keep(tmp_path) -> None:
    repo = _make_repo(tmp_path)
    _write_tickets(repo, {"100": _ticket(state="open")})
    _write_file(repo / "dev" / "100-a" / "f", 1)
    proc = _plan(repo, tmp_path)
    assert proc.returncode == 0, proc.stderr
    e = _entry(json.loads(proc.stdout), "100-a")
    assert e["verdict"] == "keep"
    assert "开着" in e["why"]


def test_t5_unknown_ticket_is_pending(tmp_path) -> None:
    repo = _make_repo(tmp_path)
    _write_tickets(repo, {})
    _write_file(repo / "dev" / "100-a" / "f", 1)
    proc = _plan(repo, tmp_path)
    assert proc.returncode == 0, proc.stderr
    out = json.loads(proc.stdout)
    e = _entry(out, "100-a")
    assert e["verdict"] == "pending"
    assert "查不到" in e["why"]
    reclaim = [x for x in out["entries"] if x["verdict"] == "reclaim"]
    assert reclaim == []


def test_t6_expired_cache_and_broken_gh_exits_nonzero(tmp_path) -> None:
    repo = _make_repo(tmp_path)
    _write_tickets(repo, {"100": _ticket()}, age_s=7200)
    _write_file(repo / "dev" / "100-a" / "f", 1)
    proc = _plan(repo, tmp_path)
    assert proc.returncode != 0
    assert "gh api 失败" in proc.stderr
    assert "verdict" not in proc.stdout


def test_t7_pr_number_is_not_ownership(tmp_path) -> None:
    repo = _make_repo(tmp_path)
    _write_tickets(repo, {"100": _ticket(is_pr=True)})
    _write_file(repo / "dev" / "100-a" / "f", 1)
    proc = _plan(repo, tmp_path)
    assert proc.returncode == 0, proc.stderr
    out = json.loads(proc.stdout)
    e = _entry(out, "100-a")
    assert e["verdict"] == "keep"
    assert "PR" in e["why"]
    assert all(x["verdict"] != "reclaim" for x in out["entries"])


def test_t8_hardlink_accounting(tmp_path) -> None:
    repo = _make_repo(tmp_path)
    _write_tickets(repo, {
        "100": _ticket(), "101": _ticket(), "300": _ticket(),
        "200": _ticket(state="open"),
    })
    f1 = _write_file(repo / "dev" / "100-a" / "f1", 1)
    f2 = _write_file(repo / "dev" / "100-a" / "f2", 2)
    (repo / "dev" / "100-b").mkdir(parents=True)
    os.link(repo / "dev" / "100-a" / "f2", repo / "dev" / "100-b" / "f2")
    f3 = _write_file(repo / "dev" / "100-a" / "f3", 3)
    (repo / "dev" / "200-keep").mkdir(parents=True)
    os.link(repo / "dev" / "100-a" / "f3", repo / "dev" / "200-keep" / "f3")
    f4 = _write_file(repo / "dev" / "100-a" / "f4", 4)
    outside = tmp_path / "outside"
    outside.mkdir()
    os.link(repo / "dev" / "100-a" / "f4", outside / "f4")
    _write_file(repo / "dev" / "300-plain" / "g1", 1)
    _write_file(repo / "dev" / "300-plain" / "g2", 1)
    da = _fs_bytes(repo / "dev" / "100-a")
    db = _fs_bytes(repo / "dev" / "100-b")

    proc = _plan(repo, tmp_path)
    assert proc.returncode == 0, proc.stderr
    out = json.loads(proc.stdout)
    a = _entry(out, "100-a")
    b = _entry(out, "100-b")
    k = _entry(out, "200-keep")
    p = _entry(out, "300-plain")

    assert a["size"] == f1 + f2 + f3 + f4 + da
    assert a["alone"] == f1 + da
    assert a["shared_with"] == {"100-b": f2, "200-keep": f3}
    assert a["held_outside"] == f4
    assert b["alone"] == db
    assert b["held_outside"] == 0
    assert b["shared_with"] == {"100-a": f2}
    assert k["size"] >= f3

    du = subprocess.run(
        ["du", "-s", "--block-size=1", str(repo / "dev" / "300-plain")],
        capture_output=True, text=True, check=True,
    ).stdout
    du_bytes = int(du.split("\t")[0])
    assert p["size"] == du_bytes

    assert out["reclaim_batch_free"] - out["reclaim_alone_free"] == f2


def test_t13_container_lists_all_children(tmp_path) -> None:
    repo = _make_repo(tmp_path)
    _write_tickets(repo, {"500": _ticket(state="open")})
    _write_file(repo / "dev" / "box" / "box-a" / "f", 1)
    _write_file(repo / "dev" / "box" / "500-b" / "f", 1)
    proc = _plan(repo, tmp_path)
    assert proc.returncode == 0, proc.stderr
    out = json.loads(proc.stdout)
    box = _entry(out, "box")
    assert box["verdict"] == "container"
    assert box["size"] == 0  # P3 回修:容器条目不量(review-2040-u1a P3)
    a = _entry(out, "box/box-a")
    assert a["tickets"] == []
    assert a["verdict"] == "keep"
    b = _entry(out, "box/500-b")
    assert b["tickets"] == [500]


def test_t14_fresh_cache_never_calls_gh(tmp_path) -> None:
    repo = _make_repo(tmp_path)
    _write_tickets(repo, {"100": _ticket()})
    _write_file(repo / "dev" / "100-a" / "f", 1)
    proc = _plan(repo, tmp_path)
    assert proc.returncode == 0, proc.stderr
    assert "fake gh called" not in proc.stderr


def test_t15_unowned_child_number_is_not_ticket(tmp_path) -> None:
    # P1 回修:容器里无归属子目录名字里的数字不是票(review-2040-u1a P1)
    repo = _make_repo(tmp_path)
    _write_tickets(repo, {"404": _ticket(), "500": _ticket(state="open")})
    _write_file(repo / "dev" / "box" / "500-b" / "f", 1)  # 有归属子目录 → 容器展开
    _write_file(repo / "dev" / "box" / "run-404" / "f", 1)
    proc = _plan(repo, tmp_path)
    assert proc.returncode == 0, proc.stderr
    out = json.loads(proc.stdout)
    e = _entry(out, "box/run-404")
    assert e["tickets"] == []
    assert e["verdict"] == "keep"
    assert all(x["verdict"] != "reclaim" for x in out["entries"])


def test_t16_hardlink_shared_within_set_and_held_outside(tmp_path) -> None:
    # P2 回修:同 inode 链到两个可回收条目和清单外时,一批删也不腾出(review-2040-u1a P2)
    repo = _make_repo(tmp_path)
    _write_tickets(repo, {"100": _ticket(), "101": _ticket()})
    f2 = _write_file(repo / "dev" / "100-a" / "f2", 2)
    (repo / "dev" / "100-b").mkdir(parents=True)
    os.link(repo / "dev" / "100-a" / "f2", repo / "dev" / "100-b" / "f2")
    f5 = _write_file(repo / "dev" / "100-a" / "f5", 1)
    os.link(repo / "dev" / "100-a" / "f5", repo / "dev" / "100-b" / "f5")
    outside = tmp_path / "outside"
    outside.mkdir()
    os.link(repo / "dev" / "100-a" / "f5", outside / "f5")
    proc = _plan(repo, tmp_path)
    assert proc.returncode == 0, proc.stderr
    out = json.loads(proc.stdout)
    a = _entry(out, "100-a")
    assert a["held_outside"] == f5
    assert a["shared_with"] == {"100-b": f2 + f5}
    assert out["reclaim_batch_free"] - out["reclaim_alone_free"] == f2


def test_t17_year_like_top_dir_has_no_owner(tmp_path) -> None:
    # P2 回修:年份开头的顶层目录不归到年份票(review-2040-u1a P2)
    repo = _make_repo(tmp_path)
    _write_tickets(repo, {"2027": _ticket()})
    _write_file(repo / "dev" / "2027-plan" / "f", 1)
    proc = _plan(repo, tmp_path)
    assert proc.returncode == 0, proc.stderr
    out = json.loads(proc.stdout)
    e = _entry(out, "2027-plan")
    assert e["tickets"] == []
    assert e["verdict"] == "keep"


def test_t24_current_year_window_keeps_ticket_dirs(tmp_path) -> None:
    # P2 二轮回修:年份窗口收窄到「当前年份 ±1」,工单号 #2000–#2099 不再被当年份(review-2040-u1a-r2 P2)
    repo = _make_repo(tmp_path)
    _write_tickets(repo, {"2040": _ticket(state="open")})
    _write_file(repo / "dev" / "2040-x" / "f", 1)
    proc = _plan(repo, tmp_path)
    assert proc.returncode == 0, proc.stderr
    out = json.loads(proc.stdout)
    e = _entry(out, "2040-x")
    assert e["tickets"] == [2040]
    assert "开着" in e["why"]


def test_t18_multi_ticket_is_pending(tmp_path) -> None:
    repo = _make_repo(tmp_path)
    _write_tickets(repo, {"678": _ticket(), "989": _ticket()})
    _write_file(repo / "dev" / "678-989" / "f", 1)
    proc = _plan(repo, tmp_path)
    assert proc.returncode == 0, proc.stderr
    e = _entry(json.loads(proc.stdout), "678-989")
    assert e["verdict"] == "pending"
    assert "多个票号" in e["why"]


def test_t19_unowned_top_stays_single_entry(tmp_path) -> None:
    # 无归属顶层目录(子目录全无归属)保持单条目,不展开(review-2040-u1a P2)
    repo = _make_repo(tmp_path)
    _write_tickets(repo, {})
    _write_file(repo / "dev" / "box" / "box-a" / "f", 1)
    proc = _plan(repo, tmp_path)
    assert proc.returncode == 0, proc.stderr
    out = json.loads(proc.stdout)
    assert [x["rel"] for x in out["entries"]] == ["box"]
    assert out["entries"][0]["tickets"] == []
    assert out["entries"][0]["verdict"] == "keep"


def test_t20_alias_file_and_ticket_flag_assign_ownership(tmp_path) -> None:
    repo = _make_repo(tmp_path)
    _write_tickets(repo, {"100": _ticket(), "101": _ticket()})
    _write_file(repo / "dev" / "misc" / "f", 1)
    _write_file(repo / "dev" / "bundle" / "inner" / "f", 1)
    (repo / "dev" / ALIAS_FILE_NAME).write_text(json.dumps({"misc": 100}))
    proc = _plan(repo, tmp_path, "--ticket", "bundle/=101")
    assert proc.returncode == 0, proc.stderr
    out = json.loads(proc.stdout)
    assert _entry(out, "misc")["tickets"] == [100]
    assert _entry(out, "misc")["verdict"] == "reclaim"
    assert _entry(out, "bundle/inner")["tickets"] == [101]
    assert _entry(out, "bundle/inner")["verdict"] == "reclaim"


def test_t21_json_top_level_keys(tmp_path) -> None:
    repo = _make_repo(tmp_path)
    _write_tickets(repo, {"100": _ticket()})
    _write_file(repo / "dev" / "100-a" / "f", 1)
    proc = _plan(repo, tmp_path)
    assert proc.returncode == 0, proc.stderr
    out = json.loads(proc.stdout)
    assert set(out) == {
        "grace_days", "reclaim_alone_free", "reclaim_batch_free", "errors", "entries",
    }


def test_t22_empty_closed_at_is_pending_even_with_zero_grace(tmp_path) -> None:
    # P3 回修:关单时间为空判 pending,不靠宽限期兜(review-2040-u1a P3)
    repo = _make_repo(tmp_path)
    _write_tickets(repo, {"100": {"state": "closed", "closed_at": "", "is_pr": False, "title": "t"}})
    _write_file(repo / "dev" / "100-a" / "f", 1)
    proc = _plan(repo, tmp_path, "--grace-days", "0")
    assert proc.returncode == 0, proc.stderr
    e = _entry(json.loads(proc.stdout), "100-a")
    assert e["verdict"] == "pending"


# ---------------------------------------------------------------- u1b:apply 与 check(T9–T12)


def _load_mod():
    # dataclass 装饰器要求模块先进 sys.modules,否则 AttributeError: 'NoneType' object has no attribute '__dict__'
    spec = importlib.util.spec_from_file_location("dev_scratch", SCRIPT)
    mod = importlib.util.module_from_spec(spec)
    sys.modules["dev_scratch"] = mod
    spec.loader.exec_module(mod)
    return mod


def _run(repo: Path, tmp_path: Path, *args: str) -> subprocess.CompletedProcess:
    return subprocess.run(
        [sys.executable, str(SCRIPT), "--repo", str(repo), *args],
        capture_output=True, text=True, timeout=120, env=_gh_env(tmp_path), check=False,
    )


def test_t9a_apply_rejects_symlinked_entry(tmp_path) -> None:
    mod = _load_mod()
    dev_dir = tmp_path / "dev"
    dev_dir.mkdir()
    outside = tmp_path / "outside"
    outside.mkdir()
    keep = outside / "precious.txt"
    keep.write_text("证据\n")
    (dev_dir / "100-a").symlink_to(outside)
    with pytest.raises(SystemExit) as ei:
        mod.apply(dev_dir, [mod.Entry("100-a", [100])], assume_yes=True)
    assert "停" in str(ei.value)
    assert keep.read_text() == "证据\n"


def test_t9b_apply_rejects_symlinked_middle_component(tmp_path) -> None:
    # 夹具是真形状:链接指向 outside/,被删路径 outside/x 里有 precious.txt
    # (review-2080 P2-1:旧夹具没建 x、证红红在 FileNotFoundError,不是文件被删)
    mod = _load_mod()
    dev_dir = tmp_path / "dev"
    dev_dir.mkdir()
    outside = tmp_path / "outside"
    (outside / "x").mkdir(parents=True)
    keep = outside / "x" / "precious.txt"
    keep.write_text("证据\n")
    (dev_dir / "top").symlink_to(outside)
    with pytest.raises(SystemExit) as ei:
        mod.apply(dev_dir, [mod.Entry("top/x", [100])], assume_yes=True)
    assert "停" in str(ei.value)
    assert keep.read_text() == "证据\n"
    assert (outside / "x").is_dir()


def test_t9c_apply_rejects_dotdot_escape(tmp_path) -> None:
    mod = _load_mod()
    dev_dir = tmp_path / "dev"
    dev_dir.mkdir()
    outside = tmp_path / "outside"
    outside.mkdir()
    keep = outside / "precious.txt"
    keep.write_text("证据\n")
    with pytest.raises(SystemExit) as ei:
        mod.apply(dev_dir, [mod.Entry("../outside", [100])], assume_yes=True)
    assert "停" in str(ei.value)
    assert keep.read_text() == "证据\n"


def test_t9d_apply_validates_all_targets_before_deleting(tmp_path) -> None:
    mod = _load_mod()
    dev_dir = tmp_path / "dev"
    dev_dir.mkdir()
    good = dev_dir / "100-a"
    good.mkdir()
    (good / "f").write_text("x")
    outside = tmp_path / "outside"
    outside.mkdir()
    (dev_dir / "100-bad").symlink_to(outside)
    with pytest.raises(SystemExit) as ei:
        mod.apply(dev_dir, [mod.Entry("100-a", [100]), mod.Entry("100-bad", [100])], assume_yes=True)
    assert "停" in str(ei.value)
    assert (good / "f").exists()
    assert (dev_dir / "100-bad").is_symlink()
    assert not (dev_dir / mod.DELETED_LOG).exists()  # 中止在 log.open 之前,一个都不写(R2-3)


def test_t9e_apply_deletes_readonly_dir_and_logs(tmp_path) -> None:
    # P2-3:只读副本删不动 → 放权限重试要真删干净并记一行日志
    repo = _make_repo(tmp_path)
    _write_tickets(repo, {"100": _ticket()})
    d = repo / "dev" / "100-a"
    sub = d / "sub"
    _write_file(sub / "ro.txt", 1)
    (sub / "ro.txt").chmod(0o400)
    sub.chmod(0o500)
    proc = _run(repo, tmp_path, "apply", "--yes")
    assert proc.returncode == 0, proc.stderr
    assert not d.exists()
    log = repo / "dev" / ".scratch-deleted.log"
    lines = log.read_text().strip().splitlines()
    assert len(lines) == 1
    assert lines[0].split("\t")[3] == "dev/100-a"


def test_t9f_apply_aborts_when_measure_errors_under_target(tmp_path) -> None:
    # P2-4:读错落在目标之下 → 删前列出退 1,一个不删
    mod = _load_mod()
    repo = _make_repo(tmp_path)
    _write_tickets(repo, {"100": _ticket()})
    d = repo / "dev" / "100-a"
    _write_file(d / "f", 1)
    locked = d / "locked"
    locked.mkdir()
    (locked / "g").write_text("x")
    locked.chmod(0o000)
    try:
        proc = _run(repo, tmp_path, "apply", "--yes")
        assert proc.returncode == 1
        assert "先修权限" in proc.stdout
        assert "dev/100-a/locked" in proc.stdout
        assert d.is_dir()
        assert not (repo / "dev" / mod.DELETED_LOG).exists()  # 读错中止不写日志(R2-3)
    finally:
        locked.chmod(0o700)


def test_t9g_apply_hard_fails_when_top_level_open_cannot_retry(tmp_path) -> None:
    # R2-1(review-2080-r2):直调 apply,顶层 os.open 失败——回调重开句柄后 rmtree 不再
    # 重试(/usr/lib/python3.12/shutil.py 的 rmtree 在 onexc 后直接 return),目录还在,
    # 必须落到 lexists 硬失败:不写日志,消息指回重跑 apply。修复前(无 os.open 分支、
    # 无 lexists 检查)这里抛的是 TypeError,本条红。
    mod = _load_mod()
    dev_dir = tmp_path / "dev"
    dev_dir.mkdir()
    d = dev_dir / "100-a"
    d.mkdir()
    (d / "f").write_text("x")
    d.chmod(0o300)  # wx 无 r:顶层 os.open(O_RDONLY) 失败,os.unlink 分支救不回
    log = dev_dir / mod.DELETED_LOG
    try:
        with pytest.raises(SystemExit) as ei:
            mod.apply(dev_dir, [mod.Entry("100-a", [100])], assume_yes=True)
        assert "删完仍存在" in str(ei.value)
        assert (d / "f").exists()
        assert not log.exists()
    finally:
        d.chmod(0o700)


def test_t10_apply_without_yes_and_tty_deletes_nothing(tmp_path) -> None:
    repo = _make_repo(tmp_path)
    _write_tickets(repo, {"100": _ticket()})
    d = repo / "dev" / "100-a"
    _write_file(d / "f", 1)
    proc = _run(repo, tmp_path, "apply")
    assert proc.returncode == 2
    assert "--yes" in proc.stdout
    assert d.is_dir()


def test_t11_apply_only_outside_reclaim_deletes_nothing(tmp_path) -> None:
    mod = _load_mod()
    repo = _make_repo(tmp_path)
    _write_tickets(repo, {"100": _ticket(), "200": _ticket(state="open")})
    a = repo / "dev" / "100-a"
    k = repo / "dev" / "200-keep"
    _write_file(a / "f", 1)
    _write_file(k / "g", 1)
    proc = _run(repo, tmp_path, "apply", "--only", "200-keep")
    assert proc.returncode != 0
    assert "不在「可回收」清单上" in proc.stderr
    assert a.is_dir() and k.is_dir()
    assert not (repo / "dev" / mod.DELETED_LOG).exists()  # 守卫中止不写日志(R2-3)


def test_t11b_apply_deletes_reclaimable_and_writes_log_alone(tmp_path) -> None:
    repo = _make_repo(tmp_path)
    _write_tickets(repo, {"100": _ticket(), "200": _ticket(state="open")})
    a = repo / "dev" / "100-a"
    k = repo / "dev" / "200-keep"
    _write_file(a / "f", 1)
    _write_file(k / "g", 1)
    plan = _plan(repo, tmp_path)
    assert plan.returncode == 0, plan.stderr
    alone = _entry(json.loads(plan.stdout), "100-a")["alone"]
    proc = _run(repo, tmp_path, "apply", "--yes")
    assert proc.returncode == 0, proc.stderr
    assert not a.exists()
    assert k.is_dir()
    log = repo / "dev" / ".scratch-deleted.log"
    lines = log.read_text().strip().splitlines()
    assert len(lines) == 1
    cols = lines[0].split("\t")
    assert len(cols) == 4
    assert cols[3] == "dev/100-a"
    assert cols[2] == "100"
    assert int(cols[1]) == alone
    # 幂等(R2-3):第二次 targets 为空,退 0,日志不追加
    proc2 = _run(repo, tmp_path, "apply", "--yes")
    assert proc2.returncode == 0, proc2.stderr
    assert "没有可回收的目录" in proc2.stdout
    assert len(log.read_text().strip().splitlines()) == 1


def test_t12a_check_without_baseline_reports_new(tmp_path) -> None:
    repo = _make_repo(tmp_path)
    _write_file(repo / "dev" / "zzz" / "f", 1)
    proc = _run(repo, tmp_path, "check")
    assert proc.returncode == 1
    assert "dev/zzz" in proc.stdout


def test_t12c_check_ignores_keep_file(tmp_path) -> None:
    # P2-2:check 在 judge 之前 return,KEEP 只在 judge 里看——提示文案不许再教人放 KEEP
    repo = _make_repo(tmp_path)
    d = repo / "dev" / "zzz"
    _write_file(d / "f", 1)
    (d / "KEEP").write_text("留\n")
    proc = _run(repo, tmp_path, "check")
    assert proc.returncode == 1
    assert "dev/zzz" in proc.stdout
    assert "KEEP 文件)" not in proc.stdout


def test_t12d_write_baseline_reports_names_added_since_old(tmp_path) -> None:
    # P3-2:--write-baseline 覆盖前打「比旧名单多 N 个」并列出
    repo = _make_repo(tmp_path)
    _write_file(repo / "dev" / "zzz" / "f", 1)
    assert _run(repo, tmp_path, "check", "--write-baseline").returncode == 0
    _write_file(repo / "dev" / "yyy" / "f", 1)
    proc = _run(repo, tmp_path, "check", "--write-baseline")
    assert proc.returncode == 0, proc.stderr
    assert "比旧名单多 1 个" in proc.stdout
    assert "dev/yyy" in proc.stdout


def test_t12b_check_baseline_then_new_dir_fails(tmp_path) -> None:
    repo = _make_repo(tmp_path)
    _write_file(repo / "dev" / "zzz" / "f", 1)
    proc = _run(repo, tmp_path, "check", "--write-baseline")
    assert proc.returncode == 0, proc.stderr
    assert _run(repo, tmp_path, "check").returncode == 0
    _write_file(repo / "dev" / "yyy" / "f", 1)
    proc = _run(repo, tmp_path, "check")
    assert proc.returncode == 1
    assert "dev/yyy" in proc.stdout
    _write_tickets(repo, {})  # plan 的尾行断言走新鲜缓存,不调 gh
    proc = _run(repo, tmp_path, "plan")
    assert proc.returncode == 0, proc.stderr
    assert "新出现的无票号目录 1 个" in proc.stdout


def test_t23_future_cache_timestamp_is_stale(tmp_path) -> None:
    # P3 回修:fetched_at 在未来不算新鲜(review-2040-u1a P3)
    repo = _make_repo(tmp_path)
    _write_tickets(repo, {"100": _ticket()}, age_s=-7200)
    _write_file(repo / "dev" / "100-a" / "f", 1)
    proc = _plan(repo, tmp_path)
    assert proc.returncode != 0
    assert "gh api 失败" in proc.stderr
