"""#898(A12):容器日志轮转走 compose —— ipradar 服务 json-file 50m × 3。

不改 /etc/docker/daemon.json(改它要重启 dockerd,连带重启容器);
容器重建时生效,部署后以 docker inspect HostConfig.LogConfig 验证。
本测试只钉 compose 定义(解析 YAML 断言三键;PyYAML 在 backend 依赖,
requirements.txt:8)。"""
from pathlib import Path

import yaml

# backend/tests/core/ → 仓根在 parents[3]。
_COMPOSE = Path(__file__).resolve().parents[3] / "docker-compose.yml"


def _ipradar_logging() -> dict:
    spec = yaml.safe_load(_COMPOSE.read_text(encoding="utf-8"))
    return spec["services"]["ipradar"]["logging"]


def test_ipradar_logging_json_file_rotation():
    log = _ipradar_logging()
    assert log["driver"] == "json-file"
    opts = log["options"]
    assert opts["max-size"] == "50m"
    assert opts["max-file"] == "3"


def test_ipradar_logging_timestamps_enabled():
    # #1626:json-file 落盘带时间戳,容器日志导出/进告警正文后仍可对时
    assert _ipradar_logging()["options"]["timestamps"] == "true"
