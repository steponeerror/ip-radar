#!/usr/bin/env python3
"""verify_deploy.sh 的桩测(工单 #1892,#1897 回修)。

用假 docker / 假 curl(可执行 shell 桩,顶替 PATH 前目录)驱动真脚本,钉
主路径:全过 / JWT 缺(计数 0)/ 鉴权探针 401 绿、503 红、其它码红(#1897
P0-1:/api/keys 根本不是路由,探针改打 /api/lookup/1.1.1.1 + junk Bearer key),
外加 override 没加载(单配置文件)、sha 不符、grep 退 1 的单 0(#1897 P2-1)、
启动等待就绪/超时(#1897 P1-2)。脚本本体在服务器上跑,本测试只过桩面。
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
  *"Health.Status"*)
    # #1897 P1-2 启动等待:STUB_HEALTH_SEQ 非空时按逗号序列逐次吐状态(等它转 healthy)
    if [ -n "${STUB_HEALTH_SEQ:-}" ]; then
      n=$(cat "$STUB_SEQ_FILE" 2>/dev/null || echo 0)
      status=$(printf '%s' "$STUB_HEALTH_SEQ" | cut -d, -f $((n + 1)))
      echo "${status:-$STUB_HEALTH}"
      echo $((n + 1)) > "$STUB_SEQ_FILE"
    else
      echo "$STUB_HEALTH"
    fi ;;
  "exec "*)
    echo "$STUB_JWT_COUNT"
    # #1897 P2-1:grep -c 数 0 时真实退出码是 1(grep 语义),桩按 STUB_JWT_RC 重放
    exit "${STUB_JWT_RC:-0}" ;;
  "logs"*) for i in $(seq 1 "$STUB_TRACEBACKS"); do echo "Traceback (most recent call last)"; done ;;
  *) echo "unknown docker call: $args" ; exit 1 ;;
esac
"""

CURL_STUB = """\
#!/usr/bin/env bash
case "$*" in
  *"/api/version"*) echo '{"current":"'"$STUB_VERSION"'"}' ;;
  *"/api/lookup/1.1.1.1"*)
    # #1897 P2-2:STUB_REQUIRE_RESOLVE=1 时要求 --resolve 形(不带则桩失败)
    if [ -n "${STUB_REQUIRE_RESOLVE:-}" ] && case "$*" in *"--resolve "*) false ;; *) true ;; esac; then
      echo "expected --resolve in: $*" >&2 ; exit 1
    fi
    printf '%s' "$STUB_LOOKUP_CODE" ;;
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
    # #1897 P1-1 真值:2026-12-23 生产实读 com.docker.compose.project.config_files
    # = 逗号拼接的两个文件(compose v2 标签口径;冒号兼容仅作兜底)
    settings = {
        "jwt": "1",
        "jwt_rc": "0",
        "files": "/opt/ip-lookup-tool/docker-compose.yml,/opt/ip-lookup-tool/docker-compose.override.yml",
        "version": f"v2.1.0-999-g{SHA}",
        "lookup": "401",
        "tb": "0",
        "health": "healthy",
        "health_seq": "",
        "wait_sec": "240",
        "wait_step": "10",
    }

    def run(*extra: str, sha: str = SHA) -> subprocess.CompletedProcess:
        seq_file = tmp_path / "health-seq"
        seq_file.write_text("0")
        e = dict(os.environ)
        e.update(STUB_JWT_COUNT=settings["jwt"], STUB_JWT_RC=settings["jwt_rc"],
                 STUB_CONFIG_FILES=settings["files"],
                 STUB_VERSION=settings["version"], STUB_LOOKUP_CODE=settings["lookup"],
                 STUB_TRACEBACKS=settings["tb"], STUB_HEALTH=settings["health"],
                 STUB_HEALTH_SEQ=settings["health_seq"], STUB_SEQ_FILE=str(seq_file),
                 IPRADAR_VERIFY_WAIT_SEC=settings["wait_sec"],
                 IPRADAR_VERIFY_WAIT_STEP=settings["wait_step"])
        return subprocess.run(["/bin/bash", str(SCRIPT), *extra, DOMAIN, sha],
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
    assert "startup-wait: 就绪" in r.stdout  # #1897 P1-2:桩态即就绪,不等


def test_jwt_missing_fails(make_env):
    run, cfg = make_env
    cfg(jwt="0")
    r = run()
    assert r.returncode == 1
    assert "FAIL jwt-secret-present" in r.stdout
    assert "PASS compose-config-files" in r.stdout  # 其余项照常逐项报


def test_jwt_grep_exit1_single_zero(make_env):
    """#1897 P2-1:grep -c 数 0 时退 1 且已输出「0」,脚本不许再补一个 0。"""
    run, cfg = make_env
    cfg(jwt="0", jwt_rc="1")
    r = run()
    assert r.returncode == 1
    assert r.stdout.count("计数=0") == 1
    assert "FAIL jwt-secret-present" in r.stdout


def test_auth_probe_401_passes(make_env):
    """#1897 P0-1:密钥在时 junk key 解不开 = 401 = 绿(生产实读形态)。"""
    run, cfg = make_env
    cfg(lookup="401")
    r = run()
    assert r.returncode == 0
    assert "PASS api-key-auth-401" in r.stdout


def test_auth_probe_503_fails(make_env):
    """#1897 P0-1:密钥丢时 api_key_dep 回 503 admin_disabled = API key 功能被关 = 红。"""
    run, cfg = make_env
    cfg(lookup="503")
    r = run()
    assert r.returncode == 1
    assert "FAIL api-key-auth-401" in r.stdout
    assert "503" in r.stdout
    assert "API key 功能被关" in r.stdout


def test_auth_probe_other_code_fails(make_env):
    """#1897 P0-1:非 401 非 503(如 403 网段拦)也判红,不静默放过。"""
    run, cfg = make_env
    cfg(lookup="403")
    r = run()
    assert r.returncode == 1
    assert "FAIL api-key-auth-401" in r.stdout


def test_resolve_flag_passes_domain_to_curl(make_env):
    """#1897 P2-2:--resolve 形把 --resolve 域名:443:127.0.0.1 -k 传给 curl。"""
    run, _ = make_env
    os.environ["STUB_REQUIRE_RESOLVE"] = "1"
    try:
        r = run("--resolve")
    finally:
        os.environ.pop("STUB_REQUIRE_RESOLVE", None)
    assert r.returncode == 0, r.stdout + r.stderr
    assert "全部 PASS" in r.stdout


def test_single_config_file_fails(make_env):
    """override 没加载 = compose 标签只有一个文件 = 红(#1892 事故根因面)。"""
    run, cfg = make_env
    cfg(files="/opt/ip-lookup-tool/docker-compose.yml")
    r = run()
    assert r.returncode == 1
    assert "FAIL compose-config-files" in r.stdout


def test_colon_joined_config_files_still_passes(make_env):
    """#1897 P1-1 兜底:冒号拼接的清单也算两个文件(兼容旧口径)。"""
    run, cfg = make_env
    cfg(files="/opt/ip-lookup-tool/docker-compose.yml:/opt/ip-lookup-tool/docker-compose.override.yml")
    r = run()
    assert r.returncode == 0
    assert "PASS compose-config-files" in r.stdout


def test_version_sha_mismatch_fails(make_env):
    run, cfg = make_env
    cfg(version="v2.1.0-999-gdeadbee")
    r = run()
    assert r.returncode == 1
    assert "FAIL version-sha" in r.stdout


# #1947:version-sha 比对改双向前缀——期望 sha 给 8 位、9 位、40 位都行,取较短长度比前缀
def test_version_sha_8digit_expected_passes(make_env):
    run, cfg = make_env
    cfg(version=f"v2.1.0-999-g{SHA}")
    r = run(sha="abc12345")  # 8 位期望,真值是 7 位,current 尾段为其前缀
    assert r.returncode == 0
    assert "PASS version-sha" in r.stdout


def test_version_sha_9digit_expected_passes(make_env):
    run, cfg = make_env
    cfg(version=f"v2.1.0-999-g{SHA}")
    r = run(sha="abc123456")  # 9 位期望(2026-12-24 部署实测踩过:误报 FAIL)
    assert r.returncode == 0
    assert "PASS version-sha" in r.stdout


def test_version_sha_9digit_mismatch_fails(make_env):
    run, cfg = make_env
    cfg(version="v2.1.0-999-gdeadbeef")
    r = run(sha="abc123456")  # 9 位期望,前缀对不上要红
    assert r.returncode == 1
    assert "FAIL version-sha" in r.stdout


# #1949 回修 P2-1:期望 sha 有长度下限——空串 / 1–6 位一律 usage 退 2(旧代码放行,空串等于假绿)
def test_version_sha_empty_expected_usage_exit_2(make_env):
    run, _ = make_env
    r = run(sha="")
    assert r.returncode == 2
    assert "用法" in r.stderr


def test_version_sha_6digit_expected_usage_exit_2(make_env):
    run, _ = make_env
    r = run(sha="abc123")
    assert r.returncode == 2
    assert "用法" in r.stderr


def test_version_sha_40digit_expected_passes(make_env):
    """#1949 回修 P3-2:40 位期望过(头注释 / usage / CHANGELOG 都宣称 40 位可用,要有钉子)。"""
    run, cfg = make_env
    full = SHA + "0" * 33  # 补到 40 位十六进制
    assert len(full) == 40
    cfg(version=f"v2.1.0-999-g{SHA}")
    r = run(sha=full)
    assert r.returncode == 0
    assert "PASS version-sha" in r.stdout


def test_version_sha_expected_shorter_than_actual_passes(make_env):
    """#1949 回修 P3-2:「期望比实况短」旧方向也要过的钉子。"""
    run, cfg = make_env
    cfg(version=f"v2.1.0-999-g{SHA}def")  # 实况 10 位,期望 7 位,取较短 7 位比前缀
    r = run()
    assert r.returncode == 0
    assert "PASS version-sha" in r.stdout


def test_traceback_nonzero_fails(make_env):
    run, cfg = make_env
    cfg(tb="3")
    r = run()
    assert r.returncode == 1
    assert "FAIL log-tracebacks" in r.stdout


def test_unhealthy_container_fails(make_env):
    run, cfg = make_env
    cfg(health="starting", wait_sec="0")  # wait_sec=0:不健康态不等满缺省窗口,超时后照跑判定
    r = run()
    assert r.returncode == 1
    assert "FAIL container-health" in r.stdout


def test_startup_wait_waits_until_ready(make_env):
    """#1897 P1-2:health 先 starting 后 healthy,等待轮转完才判(且判定绿)。"""
    run, cfg = make_env
    cfg(health_seq="starting,starting,healthy", wait_step="0")
    r = run()
    assert r.returncode == 0, r.stdout + r.stderr
    assert "startup-wait: 就绪" in r.stdout
    assert "PASS container-health" in r.stdout


def test_startup_wait_timeout_still_runs_checks(make_env):
    """#1897 P1-2:一直不就绪,等到上限后照跑六项(该红的红,不挂死)。"""
    run, cfg = make_env
    cfg(health_seq="starting", health="starting", wait_sec="0", wait_step="0")
    r = run()
    assert r.returncode == 1  # health=starting 判红
    assert "照跑六项判定" in r.stderr
    assert "FAIL container-health" in r.stdout


def test_usage_error_exit_2():
    r = subprocess.run(["/bin/bash", str(SCRIPT), DOMAIN],
                       capture_output=True, text=True, timeout=60)
    assert r.returncode == 2
    assert "用法" in r.stderr
