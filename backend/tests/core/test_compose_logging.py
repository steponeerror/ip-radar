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


# json-file 驱动唯一合法的 log-opt 集合(docker 文档口径)。
_JSONFILE_VALID_OPTS = {"max-size", "max-file", "compress", "labels", "env", "env-regex", "tag"}


def test_ipradar_logging_no_timestamps_opt():
    # 热修 #1626:merge 825c18696 曾写 `timestamps: "true"`,但 json-file
    # 驱动没有这个 log-opt——2026-12-20 生产机(docker 29.10.1)报
    # `Error response from daemon: unknown log opt 'timestamps' for
    # json-file log driver`,容器建不起来;标准部署流程先停后起 = 直接停机
    # (review-1636 与预检都没拦住)。钉死它不许再出现。
    assert "timestamps" not in _ipradar_logging()["options"]


def test_ipradar_logging_options_are_valid_jsonfile_opts():
    # compose 里任何 logging.options 键都必须是 json-file 合法集合的子集:
    # 非法项让容器建不起来(同上,直接停机)。以后改 compose 日志配置前,
    # 先在目标机 `docker run --rm --log-driver json-file --log-opt <键>=<值>
    # alpine echo ok` 验一次(deploy/README.md 预检段)。
    assert set(_ipradar_logging()["options"]) <= _JSONFILE_VALID_OPTS
