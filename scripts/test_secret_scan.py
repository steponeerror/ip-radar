"""#1185 密钥扫描脚本的单测。

写法约束(任务书 §4):
- 假值一律在运行时拼(前缀 + 重复字符),文件里不出现完整真形状字符串;
- 临时仓库只 git init + git add,不提交(CI 机器没配提交人)。
"""

import os
import subprocess
import sys
from pathlib import Path

import pytest

_SCRIPTS_DIR = Path(__file__).resolve().parent


@pytest.fixture(scope="module")
def secret_scan():
    if str(_SCRIPTS_DIR) not in sys.path:
        sys.path.insert(0, str(_SCRIPTS_DIR))
    return __import__("secret_scan")


def _run_scan(*args, cwd=None):
    return subprocess.run(
        [sys.executable, str(_SCRIPTS_DIR / "secret_scan.py"), *args],
        capture_output=True,
        text=True,
        cwd=cwd,
    )


def _fake_github_token(char="A"):
    return "ghp_" + char * 36


# --- 规则逐条:12 条规则各认得出按真实格式拼出来的假值 ---


def _rule_cases():
    return {
        "aws_access_key_id": "AKIA" + "2" * 16,
        "github_token": _fake_github_token(),
        "github_fine_grained_pat": "github_pat_" + "aB3_" * 6,
        "slack_token": "xoxb-" + "9" * 12,
        # 假值运行时拼,文件里不出现完整真形状(本文件也在扫描范围内)
        "private_key_block": "-----" + "BEGIN RSA PRIVATE KEY" + "-----",
        "sk_prefix_key": "sk-" + "x" * 24,
        "google_api_key": "AIza" + "q" * 35,
        "jwt": ".".join(["eyJ" + "e" * 12, "f" * 14, "g" * 8]),
        "webhook_url": "https://" + "hooks.slack.com/services/T" + "01B/" + "Z" * 20,
        "telegram_bot_token": "123456789:" + "t" * 35,
        "zhipu_style_key": "a" * 32 + "." + "K" * 16,
        "env_secret_assignment": None,  # 单独处理:依赖 .env 文件名
    }


def test_each_rule_matches_its_fake_value(tmp_path, secret_scan):
    _init_repo(tmp_path)
    for name, value in _rule_cases().items():
        if name == "env_secret_assignment":
            fname = ".env"
            line = "MY_API_KEY=supersecretvalue"
        elif name == "webhook_url":
            fname = "a.txt"
            line = f"url = {value}"
        else:
            fname = "a.txt"
            line = f'token = "{value}"'
        f = tmp_path / fname
        f.write_text(line + "\n", encoding="utf-8")
        subprocess.run(["git", "add", "-A", "."], cwd=tmp_path, check=True)
        r = _run_scan("--tracked", cwd=tmp_path)
        assert r.returncode == 1, f"{name}: expected hit, stdout={r.stdout!r}"
        assert name in r.stdout, f"{name}: rule name missing in {r.stdout!r}"
        assert fname in r.stdout


def test_github_short_or_hyphenated_not_matched(tmp_path, secret_scan):
    _init_repo(tmp_path)
    lines = [
        "a = ghp_" + "A" * 20,           # 不足 36 位
        'b = "ghp_live-KEY9988"',         # 带连字符的夹具形状
        "c = akia" + "2" * 16,            # 小写 akia
    ]
    (tmp_path / "a.txt").write_text("\n".join(lines) + "\n", encoding="utf-8")
    subprocess.run(["git", "add", "a.txt"], cwd=tmp_path, check=True)
    r = _run_scan("--tracked", cwd=tmp_path)
    assert r.returncode == 0, r.stdout


def test_inline_exemption_is_per_line(tmp_path, secret_scan):
    _init_repo(tmp_path)
    tok = _fake_github_token()
    good = f'token = "{tok}"  # 密钥扫描豁免: fixture'
    bad = f'token = "{tok}"'
    (tmp_path / "a.txt").write_text(good + "\n" + bad + "\n", encoding="utf-8")
    subprocess.run(["git", "add", "a.txt"], cwd=tmp_path, check=True)
    r = _run_scan("--tracked", cwd=tmp_path)
    assert r.returncode == 1
    assert "a.txt:2" in r.stdout
    assert "a.txt:1" not in r.stdout


def test_output_never_contains_the_value(tmp_path, secret_scan):
    _init_repo(tmp_path)
    tok = _fake_github_token()
    (tmp_path / "a.txt").write_text(f'token = "{tok}"\n', encoding="utf-8")
    subprocess.run(["git", "add", "a.txt"], cwd=tmp_path, check=True)
    r = _run_scan("--tracked", cwd=tmp_path)
    assert r.returncode == 1
    assert tok not in r.stdout
    assert "a.txt:1" in r.stdout
    assert "github_token" in r.stdout


def _init_repo(tmp_path):
    subprocess.run(["git", "init", "-q"], cwd=tmp_path, check=True)
    env = dict(os.environ)
    return env


def test_staged_mode_reports_added_line_with_lineno(tmp_path, secret_scan):
    _init_repo(tmp_path)
    tok = _fake_github_token()
    (tmp_path / "a.txt").write_text(f'token = "{tok}"\n', encoding="utf-8")
    subprocess.run(["git", "add", "a.txt"], cwd=tmp_path, check=True)
    subprocess.run(["git", "add", "a.txt"], cwd=tmp_path, check=True)
    r = _run_scan("--staged", cwd=tmp_path)
    assert r.returncode == 1
    assert "a.txt:1" in r.stdout
    assert tok not in r.stdout


def test_staged_mode_clean_when_only_deletions(tmp_path, secret_scan):
    _init_repo(tmp_path)
    f = tmp_path / "a.txt"
    f.write_text("hello\nworld\n", encoding="utf-8")
    subprocess.run(["git", "add", "a.txt"], cwd=tmp_path, check=True)
    f.write_text("hello\n", encoding="utf-8")
    r = _run_scan("--staged", cwd=tmp_path)
    assert r.returncode == 0, r.stdout


def test_tracked_mode_ignores_untracked_files(tmp_path, secret_scan):
    _init_repo(tmp_path)
    tok = _fake_github_token()
    (tmp_path / "tracked.txt").write_text(f'token = "{tok}"\n', encoding="utf-8")
    subprocess.run(["git", "add", "tracked.txt"], cwd=tmp_path, check=True)
    (tmp_path / "untracked.txt").write_text(f'token = "{tok}"\n', encoding="utf-8")
    r = _run_scan("--tracked", cwd=tmp_path)
    assert r.returncode == 1
    assert "tracked.txt:1" in r.stdout
    assert "untracked.txt" not in r.stdout


def test_binary_files_are_skipped_and_counted(tmp_path, secret_scan):
    _init_repo(tmp_path)
    tok = _fake_github_token()
    data = b"\x00" + f'token = "{tok}"\n'.encode()
    (tmp_path / "blob.bin").write_bytes(data)
    subprocess.run(["git", "add", "blob.bin"], cwd=tmp_path, check=True)
    r = _run_scan("--tracked", cwd=tmp_path)
    assert r.returncode == 0, r.stdout
    assert "1" in r.stdout and "跳过" in r.stdout


def test_current_repo_has_zero_hits():
    # 与 CI「Secret scan — tracked files」同一条检查(任务书 §4 单测第 8 条)。
    repo_root = _SCRIPTS_DIR.parent
    r = _run_scan("--tracked", cwd=repo_root)
    assert r.returncode == 0, r.stdout
