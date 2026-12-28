"""#2135 U1b 测试 15 —— compose 文件本身合法:
docker compose -f deploy/blocklist/docker-compose.exporter.yml
--profile export config -q 退出 0。本机 / CI 没有 docker 就跳过
(CI 的门不靠这一条,部署前还有人工 `docker compose config -q`)。"""
import shutil
import subprocess
from pathlib import Path

import pytest

from conftest import BLOCKLIST_DIR     # noqa: E402

COMPOSE = BLOCKLIST_DIR / "docker-compose.exporter.yml"


@pytest.mark.skipif(shutil.which("docker") is None,
                    reason="docker 不在本机 PATH")
def test_compose_config_parses():
    proc = subprocess.run(
        ["docker", "compose", "-f", str(COMPOSE),
         "--profile", "export", "config", "-q"],
        capture_output=True, text=True, timeout=60)
    assert proc.returncode == 0, proc.stderr
