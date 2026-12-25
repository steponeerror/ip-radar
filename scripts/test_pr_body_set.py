"""pr_body_set.py 的门(2026-12-25 correct 技能):gh 面用 PATH 上的假 gh 顶掉,不触网。

- 正常路:发的是 `gh api -X PATCH repos/<owner/repo>/pulls/N --input <json>`,json 里 body 与文件逐字相同,
  写完回读核对通过,退 0;
- gh 失败 → 退 1 并带 stderr;回读正文与文件不一致 → 退 1;响应不是 JSON → 退 1;
- 空正文文件 → 退 2(不发请求);--dry-run → 不调 api。
"""

import json
import os
import subprocess
import sys
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent
SCRIPT = REPO_ROOT / "scripts" / "pr_body_set.py"

FAKE_GH = r"""#!/usr/bin/env bash
echo "$@" >> "$FAKE_GH_LOG"
case "$1" in
  repo) echo "steponeerror/ip-radar"; exit 0;;
  api)
    case "$FAKE_GH_MODE" in
      fail) echo "gh: boom" >&2; exit 1;;
      mismatch) echo '{"body":"something else"}'; exit 0;;
      garbage) echo "not json"; exit 0;;
      ok)
        # 取 --input 后面的路径,原样回显 body
        prev=""; for x in "$@"; do [ "$prev" = "--input" ] && f="$x"; prev="$x"; done
        python3 -c 'import json,sys; print(json.dumps({"body": json.load(open(sys.argv[1]))["body"]}))' "$f"
        exit 0;;
    esac;;
esac
exit 99
"""


def _run(tmp_path: Path, body: str, mode: str = "ok", *extra):
    bin_dir = tmp_path / "bin"
    bin_dir.mkdir(exist_ok=True)
    gh = bin_dir / "gh"
    gh.write_text(FAKE_GH)
    gh.chmod(0o755)
    body_file = tmp_path / "body.md"
    body_file.write_text(body, encoding="utf-8")
    log = tmp_path / "gh.log"
    env = dict(os.environ)
    env["PATH"] = f"{bin_dir}{os.pathsep}{env['PATH']}"
    env["FAKE_GH_LOG"] = str(log)
    env["FAKE_GH_MODE"] = mode
    r = subprocess.run(
        [sys.executable, str(SCRIPT), "123", str(body_file), "--repo", str(tmp_path), *extra],
        capture_output=True, text=True, env=env)
    calls = [ln for ln in log.read_text().splitlines()] if log.exists() else []
    return r, calls


def test_patch_uses_rest_input_and_verifies_roundtrip(tmp_path):
    body = "## 问题\n\n第一行 `code`\n\n- a\n- b\n"
    r, calls = _run(tmp_path, body)
    assert r.returncode == 0, r.stderr
    patch = [c for c in calls if c.startswith("api ")]
    assert len(patch) == 1
    assert patch[0].startswith("api -X PATCH repos/steponeerror/ip-radar/pulls/123 --input ")
    payload = Path(patch[0].rsplit(" ", 1)[1])
    assert not payload.exists(), "临时 json 用完要删"
    assert "ok: PR #123" in r.stdout


def test_gh_failure_exits_1_with_stderr(tmp_path):
    r, _ = _run(tmp_path, "x", "fail")
    assert r.returncode == 1
    assert "boom" in r.stderr


def test_readback_mismatch_exits_1(tmp_path):
    r, _ = _run(tmp_path, "正文", "mismatch")
    assert r.returncode == 1
    assert "回读正文与文件不一致" in r.stderr


def test_non_json_response_exits_1(tmp_path):
    r, _ = _run(tmp_path, "正文", "garbage")
    assert r.returncode == 1
    assert "不是 JSON" in r.stderr


def test_empty_body_exits_2_without_calling_api(tmp_path):
    r, calls = _run(tmp_path, "   \n")
    assert r.returncode == 2
    assert not [c for c in calls if c.startswith("api ")]


def test_dry_run_does_not_call_api(tmp_path):
    r, calls = _run(tmp_path, "正文", "ok", "--dry-run")
    assert r.returncode == 0, r.stderr
    assert not [c for c in calls if c.startswith("api ")]
    assert "未发送" in r.stdout


def test_crlf_body_roundtrips_as_equal(tmp_path):
    r, _ = _run(tmp_path, "a\r\nb\r\n")
    assert r.returncode == 0, r.stderr
