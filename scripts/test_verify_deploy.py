#!/usr/bin/env python3
"""verify_deploy.sh 的桩测(工单 #1892)。

用假 docker / 假 curl(可执行 shell 桩,顶替 PATH 前目录)驱动真脚本,钉
三条主路径:全过 / JWT 缺(计数 0)/ 匿名 /api/keys 回 503,外加 override
没加载(单配置文件)与 sha 不符。脚本本体在服务器上跑,本测试只过桩面。
"""
import os
import stat
import subprocess
import textwrap
import pathlib
import pytest

SCRIPT = pathlib.Path(__file__).resolve().parent.parent / "scripts" / "verify_deploy.sh"
DOMAIN = "ipradar.example.org"
SHA = "abc1234"

DOCKER_STUB = """\
#!/usr/bin/env bash
args="$*"
case "$args" in
  *"config_files"*) echo "$STUB_CONFIG_FILES" ;;
  *"Health.Status"*) echo "$STUB_HEALTH" ;;
  "exec "*) echo "$STUB_JWT_COUNT" ;;
  "logs"*) for i in $(seq 1 "$STUB_TRACEBACKS"); do echo "Traceback (most recent call last)"; done ;;
  *) echo "unknown docker call: $args" ; exit 1 ;;
esac
"""

CURL_STUB = """\
#!/usr/bin/env bash
case "$*" in
  *"/api/version"*) echo '{"current":"'"$STUB_VERSION"'"}' ;;
  *"/api/keys"*) printf '%s' "$STUB_KEYS_CODE" ;;
  *) echo "unknown curl call: $*" ; exit 1 ;;
esac
"""


def _make_stub(bin_dir: pathlib.Path, name: str, body: str) -> None:
    p = bin_dir / name
    p.write_text(textwrap.dedent(body))
    p.chmod(p.stat().st_mode | stat.S_IXUSR | stat.S_IXGRP | stat.S_IXOTH)


@pytest.fixture
def make_env(tmp_path, monkeypatch):
    """建桩目录 + 返回 (stub 配置函数, run 脚本函数)。"""
    bin_dir = tmp_path / "bin"
    bin_dir.mkdir()
    monkeypatch.setenv("PATH", f"{bin_dir}:/usr/bin:/bin")  # 桩目录在前顶替 docker/curl;grep/tr 等系统工具照常
    _make_stub(bin_dir, "docker", DOCKER_STUB)
    _make_stub(bin_dir, "curl", CURL_STUB)
    settings = {
        "jwt": "1",
        "files": "/opt/ip-lookup-tool/docker-compose.yml:/opt/ip-lookup-tool/docker-compose.override.yml",
        "version": f"v2.1.0-999-g{SHA}",
        "keys": "404",
        "tb": "0",
        "health": "healthy",
    }

    def run() -> subprocess.CompletedProcess:
        e = dict(os.environ)
        e.update(STUB_JWT_COUNT=settings["jwt"], STUB_CONFIG_FILES=settings["files"],
                 STUB_VERSION=settings["version"], STUB_KEYS_CODE=settings["keys"],
                 STUB_TRACEBACKS=settings["tb"], STUB_HEALTH=settings["health"])
        return subprocess.run(["/bin/bash", str(SCRIPT), DOMAIN, SHA],
                              capture_output=True, text=True, timeout=60, env=e)

    def configure(**kw) -> None:
        settings.update(kw)

    return run, configure


def test_all_pass(make_env):
    run, _ = make_env
    r = run()
    assert r.returncode == 0, r.stdout + r.stderr
    assert r.stdout.count("PASS ") == 6
    assert "FAIL " not in r.stdout
    assert "全部 PASS" in r.stdout


def test_jwt_missing_fails(make_env):
    run, cfg = make_env
    cfg(jwt="0")
    r = run()
    assert r.returncode == 1
    assert "FAIL jwt-secret-present" in r.stdout
    assert "PASS compose-config-files" in r.stdout  # 其余项照常逐项报


def test_api_keys_503_fails(make_env):
    run, cfg = make_env
    cfg(keys="503")
    r = run()
    assert r.returncode == 1
    assert "FAIL api-keys-anon-404" in r.stdout
    assert "503" in r.stdout


def test_single_config_file_fails(make_env):
    """override 没加载 = compose 标签只有一个文件 = 红(#1892 事故根因面)。"""
    run, cfg = make_env
    cfg(files="/opt/ip-lookup-tool/docker-compose.yml")
    r = run()
    assert r.returncode == 1
    assert "FAIL compose-config-files" in r.stdout


def test_version_sha_mismatch_fails(make_env):
    run, cfg = make_env
    cfg(version="v2.1.0-999-gdeadbee")
    r = run()
    assert r.returncode == 1
    assert "FAIL version-sha" in r.stdout


def test_traceback_nonzero_fails(make_env):
    run, cfg = make_env
    cfg(tb="3")
    r = run()
    assert r.returncode == 1
    assert "FAIL log-tracebacks" in r.stdout


def test_unhealthy_container_fails(make_env):
    run, cfg = make_env
    cfg(health="starting")
    r = run()
    assert r.returncode == 1
    assert "FAIL container-health" in r.stdout


def test_usage_error_exit_2():
    r = subprocess.run(["/bin/bash", str(SCRIPT), DOMAIN],
                       capture_output=True, text=True, timeout=60)
    assert r.returncode == 2
    assert "用法" in r.stderr
