"""upload_social_preview.py 的轻量单测(不联网、不启浏览器)。

跑法(仓根): python3 -m pytest scripts/test_upload_social_preview.py -q
(CI 随 repo_gates 档 `python -m pytest ../scripts -q` 整目录入闸)

覆盖任务书要求的轻量面:PNG 不存在退 2、参数解析(--help / 多余位置参数);
浏览器链路(登录 / 上传 / og:image 比对)由未登录超时路径实测 + 所有者实跑覆盖,
单测不碰 playwright。
"""
from __future__ import annotations

import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import upload_social_preview as usp  # noqa: E402


def test_missing_png_exits_2(tmp_path: Path) -> None:
    assert usp.main([str(tmp_path / "nope.png")]) == 2


def test_missing_png_checked_before_venv(tmp_path: Path) -> None:
    # PNG 检查在 venv 检查之前:CI/无固定环境的机器上也应先报 PNG 错。
    assert usp.main([str(tmp_path / "nope.png"), "--headed"]) == 2


def test_help_exits_0(capsys) -> None:
    assert usp.main(["--help"]) == 0
    out = capsys.readouterr().out
    assert "退出码" in out and "og:image" in out


def test_two_positional_args_rejected(tmp_path: Path) -> None:
    a = tmp_path / "a.png"
    b = tmp_path / "b.png"
    a.write_bytes(b"x")
    b.write_bytes(b"y")
    assert usp.main([str(a), str(b)]) == 2


def test_constants() -> None:
    # 设置页与档目录钉在这里,防止路径漂移后静默改行为(表单 POST 才是
    # /settings/upload_social_preview,那个地址不是页面)。
    assert usp.SETTINGS_URL == "https://github.com/steponeerror/ip-radar/settings"
    assert usp.UPLOAD_POST_MARKER == "/steponeerror/ip-radar/settings/upload_social_preview"
    assert usp.PROFILE_DIR.name == "playwright-github-profile"
    assert usp.LOGIN_TIMEOUT_SECONDS == 300
    assert usp.LOGIN_POLL_SECONDS == 2
