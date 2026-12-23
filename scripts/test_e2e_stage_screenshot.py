# e2e_stage_screenshot.resolve_admin_pw 的密码文件/环境变量解析单测。
# 出处:2026-12-22 stage 2j e2e——无人值守跑批缺 ADMIN_PW 时登录态三步
# 被记 FAIL 整脚本退 1;加密码文件通道(dev/.admin-pw 缺省路径)后,
# 「没配密码」改为按跳过汇总退 0。这里只测密码解析,不测浏览器面。
import os

import pytest

from e2e_stage_screenshot import resolve_admin_pw


@pytest.fixture(autouse=True)
def _clean_pw_env(monkeypatch):
    monkeypatch.delenv("ADMIN_PW", raising=False)
    monkeypatch.delenv("ADMIN_PW_FILE", raising=False)


def test_env_fallback_when_no_file(tmp_path, monkeypatch):
    monkeypatch.setenv("ADMIN_PW", "envpw")
    assert resolve_admin_pw(tmp_path) == "envpw"


def test_file_wins_over_env(tmp_path, capsys):
    pw_file = tmp_path / "pw"
    pw_file.write_text("filepw\n")   # 换行污染要被 strip
    pw_file.chmod(0o600)
    os.environ["ADMIN_PW_FILE"] = str(pw_file)
    os.environ["ADMIN_PW"] = "envpw"
    assert resolve_admin_pw(tmp_path) == "filepw"
    assert "0600" not in capsys.readouterr().err


def test_default_path_dev_admin_pw(tmp_path):
    (tmp_path / "dev").mkdir()
    pw_file = tmp_path / "dev" / ".admin-pw"
    pw_file.write_text("defaultpw")
    pw_file.chmod(0o600)
    assert resolve_admin_pw(tmp_path) == "defaultpw"


def test_missing_file_falls_to_env(tmp_path):
    os.environ["ADMIN_PW"] = "envpw"
    assert resolve_admin_pw(tmp_path) == "envpw"


def test_none_when_neither(tmp_path):
    assert resolve_admin_pw(tmp_path) is None


def test_bad_permissions_warn_but_work(tmp_path, capsys):
    pw_file = tmp_path / "pw"
    pw_file.write_text("loosepw")
    pw_file.chmod(0o644)
    os.environ["ADMIN_PW_FILE"] = str(pw_file)
    assert resolve_admin_pw(tmp_path) == "loosepw"
    assert "非 0600" in capsys.readouterr().err


def test_missing_env_file_warns_and_falls_to_env(tmp_path, capsys):
    os.environ["ADMIN_PW_FILE"] = str(tmp_path / "nope")
    os.environ["ADMIN_PW"] = "envpw"
    assert resolve_admin_pw(tmp_path) == "envpw"
    assert "不存在" in capsys.readouterr().err
