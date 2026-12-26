"""scripts/dev_scratch.py `plan` 的行为测试(#2040 u1a)。

每条用例造一个假仓库(tmp_path 里 git init + dev/),票态走 dev/.scratch-tickets.json
缓存(不真调 gh);PATH 前面垫一个只会失败的假 gh,脚本一旦偷偷调真 gh 就红。
先例:scripts/test_pr_body_set.py 的 PATH 垫片。
"""
from __future__ import annotations

import json
import os
import subprocess
import sys
import time
from datetime import datetime, timedelta, timezone
from pathlib import Path

SCRIPT = Path(__file__).resolve().parent / "dev_scratch.py"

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
