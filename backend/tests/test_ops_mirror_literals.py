"""跨语言常量镜像的 Python 半(#559 待定项④;JS 半 = ops/agent-v2/tests/steps-units.test.mjs)。

两张金字面量与 JS 测试同源(双向注释律:两侧改字面须两仓同批改):
①FOLD_GOLDEN 折叠族金表 —— JS foldErrorFamily(ops/pipeline-core/pipeline/
  ops-items.mjs,折 lib.sh _ff_probe 第 4 列码族)与 Python _ops_detectors
  ._error_family(折 urllib 错误文本)两侧同因同签(在飞不双开的去重键);
②镜像 digest 金常量 —— ops-items.mjs mirrorDigestForTest 与 _ops_items
  .create_item 文件名摘要同拼法(sha1 前 10 位;金常量原以 backend/.venv
  Python 预计算,JS 侧对拍同值)。

函数名开工核(2026-12-02):JS 侧 digest 有独立导出 mirrorDigestForTest,
Python 侧无同名函数——摘要拼法内联在 _ops_items.create_item 里,故 Python
半经 create_item 真落一条(隔离 ops 树)取文件名断言,钉的是真代码路径。
"""

import re
from datetime import date
from pathlib import Path

import pytest

# ── ① FOLD_GOLDEN(与 steps-units.test.mjs 同字面逐行)────────────────────
# 行 = (输入码族, 期望折叠族):401/403 单列(匿名撞鉴权墙);4xx/5xx 折叠;
# net 分腿(net_fail→network / net_timeout→timeout);兜底 download。
FOLD_GOLDEN = [
    ("http_401", "http_401"), ("http_403", "http_403"),  # 匿名撞鉴权墙单列
    ("http_404", "http_4xx"), ("http_429", "http_4xx"), ("http_400", "http_4xx"),
    ("http_500", "http_5xx"), ("http_503", "http_5xx"),
    ("net_fail", "network"), ("net_timeout", "timeout"),
    ("", "download"), ("weird_code", "download"), (None, "download"),
]

# JS 输入域 = lib.sh 第 4 列码族;Python _error_family 输入域 = (error_code, 错误文本)
# (urllib 形状)。每行取一个同因代表文本;weird_code/None 两行是 JS 侧兜底行,
# Python 无同域输入——Python 兜底口径见 test_error_family_fallback_rows。
FAMILY_TO_TEXT = {
    "http_401": "HTTP Error 401: Unauthorized",
    "http_403": "HTTP Error 403: Forbidden",
    "http_404": "HTTP Error 404: Not Found",
    "http_429": "HTTP Error 429: Too Many Requests",
    "http_400": "HTTP Error 400: Bad Request",
    "http_500": "HTTP Error 500: Internal Server Error",
    "http_503": "HTTP Error 503: Service Unavailable",
    "net_fail": "urlopen error [Errno -2] Name or service not known",
    "net_timeout": "timed out",
}


def test_error_family_fold_golden_rows():
    from ipdb import _ops_detectors

    # 计数哨:字典被清空/折行会使下面循环零断言也绿,先钉字面量行数(#559 票 B 评审 S-5)
    assert len(FAMILY_TO_TEXT) == 9

    for fam, want in FOLD_GOLDEN:
        if fam in FAMILY_TO_TEXT:
            got = _ops_detectors._error_family("download", FAMILY_TO_TEXT[fam])
            assert got == want, f"fold({fam!r}) 期望 {want},实得 {got}(金表漂移?)"


def test_error_family_fallback_rows():
    """兜底行(金表末三行)的 Python 侧口径:认不出的文本且 error_code 空 →
    _FALLBACK_FAMILY「download」(与 JS fold 兜底同值);error_code 非空时
    Python 透传 error_code(调用方闭集保证),这是两侧输入域差异,不是漂移。"""
    from ipdb import _ops_detectors

    assert _ops_detectors._error_family("", "totally unrecognized text") == "download"
    assert _ops_detectors._error_family("", "") == "download"
    assert _ops_detectors._error_family("weird_code", "") == "weird_code"  # 透传,非兜底


# ── ② 镜像 digest 金常量(与 steps-units.test.mjs 同字面)──────────────────
# create_item 真落一条取文件名摘要段断言(钉真代码路径;latest 缺省空 = 首条,
# 与 JS mirrorDigestForTest 的 latest: "" 同形)。
DIGEST_GOLD = [
    # (spec 字面同 JS 用例, 期望摘要)金值原以 backend/.venv Python 预计算
    ({"source": "ciarm", "probe_class": "staleness",
      "error_signature": "age_gt_2x_refresh", "action": "human_ruling",
      "args": {"source": "ciarm"}}, "a052743a5d"),
    ({"source": "dshield", "probe_class": "unreachable",
      "error_signature": "net_fail", "action": "human_ruling",
      "args": {}}, "1772523325"),
]


@pytest.fixture
def ops_env(tmp_path, monkeypatch):
    """ops 树落 tmp(test_ops_items 同款):IP_RADAR_DATA_DIR 指隔离目录。"""
    monkeypatch.setenv("IP_RADAR_DATA_DIR", str(tmp_path))
    return tmp_path


@pytest.mark.parametrize("spec,want", DIGEST_GOLD, ids=[w for _, w in DIGEST_GOLD])
def test_item_filename_digest_gold(ops_env, spec, want):
    from ipdb import _ops_items

    result = _ops_items.create_item(
        source=spec["source"], probe_class=spec["probe_class"],
        error_signature=spec["error_signature"], action=spec["action"],
        args=spec["args"],
        evidence={"mirror": "cross-language gold constant pin"},
        impact="镜像 digest 金常量对拍(测试夹具条)",
        rollback="删除该测试条目文件即可",
        severity="low", cause_group="staleness",
        summary="# 跨语言镜像 digest 金常量对拍用条(勿审)",
        today=date(2026, 10, 23))
    m = re.search(r"-item-([0-9a-f]{10})$", result["item"])
    assert m, f"条目名非内容寻址形: {result['item']}"
    assert m.group(1) == want, f"digest 金常量漂移:期望 {want},实得 {m.group(1)}"
