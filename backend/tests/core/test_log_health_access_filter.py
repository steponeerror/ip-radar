"""#1626(/api/db-status 健康轮 access log 降噪)过滤函数单测。

#744 探索 44 实测:容器日志 58% 行(2,724/4,712)是 compose healthcheck
每 30s 一发的 GET /api/db-status access 行。健康轮固定来自容器内
127.0.0.1(compose healthcheck 用 urlopen 打 127.0.0.1:8000);人查
db-status 经 Caddy 反代,uvicorn 看到的 client_addr 是网关地址,不命中
过滤。uvicorn.access 记录的 record.args 形状 = (client_addr, method,
full_path, http_version, status_code)(uvicorn AccessFormatter 同源)。
"""
import logging

import main


def _access_record(client_addr, method, full_path, http_version="1.1", status=200):
    return logging.LogRecord(
        "uvicorn.access", logging.INFO, __file__, 1,
        '%s - "%s %s HTTP/%s" %d',
        (client_addr, method, full_path, http_version, status), None)


class TestIsHealthcheckAccess:
    def test_healthcheck_self_hit_detected(self):
        assert main.is_healthcheck_access("127.0.0.1:0", "GET", "/api/db-status")

    def test_query_string_still_detected(self):
        assert main.is_healthcheck_access(
            "127.0.0.1:0", "GET", "/api/db-status?probe=1")

    def test_external_client_not_matched(self):
        # 人/前端经 Caddy 反代:uvicorn 看到的是网关地址,不是 127.0.0.1
        assert not main.is_healthcheck_access(
            "172.18.0.9:43122", "GET", "/api/db-status")

    def test_other_path_not_matched(self):
        assert not main.is_healthcheck_access("127.0.0.1:0", "GET", "/api/version")

    def test_non_get_not_matched(self):
        assert not main.is_healthcheck_access("127.0.0.1:0", "POST", "/api/db-status")


class TestHealthcheckAccessFilter:
    _filter = main._HealthcheckAccessFilter()

    def test_drops_healthcheck_200(self):
        rec = _access_record("127.0.0.1:0", "GET", "/api/db-status", status=200)
        assert self._filter.filter(rec) is False

    def test_keeps_healthcheck_401(self):
        # #1636 P2-1:只吞 <400;健康轮拿 401/403/404(守卫/鉴权变动)
        # 是事故信号,必须留在 access 日志,否则容器 unhealthy 零痕迹
        rec = _access_record("127.0.0.1:0", "GET", "/api/db-status", status=401)
        assert self._filter.filter(rec) is True

    def test_keeps_healthcheck_5xx(self):
        # 5xx 是事故信号,不吞( warming 期 db-status 返 200,无信号损失)
        rec = _access_record("127.0.0.1:0", "GET", "/api/db-status", status=503)
        assert self._filter.filter(rec) is True

    def test_keeps_external_access(self):
        rec = _access_record("172.18.0.9:43122", "GET", "/api/db-status", status=200)
        assert self._filter.filter(rec) is True

    def test_keeps_normal_access(self):
        rec = _access_record("1.2.3.4:5555", "GET", "/api/version", status=200)
        assert self._filter.filter(rec) is True

    def test_keeps_non_access_record(self):
        # 应用日志记录没有 args 五元组,必须原样放行
        rec = logging.LogRecord("ipdb._warm", logging.INFO, __file__, 1,
                                "warm done", None, None)
        assert self._filter.filter(rec) is True


class TestTimestampedLogFormat:
    def test_basic_config_format_has_asctime(self):
        # 容器日志逐行可见应用级时间戳(#1626 验收第 1 条)
        assert "%(asctime)s" in main._IPRADAR_LOG_FORMAT

    def test_uvicorn_handlers_get_timestamped_formatter(self):
        # uvicorn access/error 自带 handler,不走 basicConfig 的 format;
        # 直接在真 uvicorn.access logger 上验证并复原。
        lg = logging.getLogger("uvicorn.access")
        saved = lg.handlers[:]
        probe = logging.StreamHandler()
        lg.handlers = [probe]
        try:
            main._apply_timestamped_logging()
            assert probe.formatter is not None
            assert "%(asctime)s" in probe.formatter._fmt
            assert any(isinstance(f, main._HealthcheckAccessFilter)
                       for f in lg.filters)
        finally:
            lg.handlers = saved
            lg.filters = [f for f in lg.filters
                          if not isinstance(f, main._HealthcheckAccessFilter)]
