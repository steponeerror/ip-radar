"""源码扫描门(#856,#855 评审 S-9):源的下载调用点必须传取消令牌。

#835/#850 两批的源 ``download(token=…)`` 收了令牌却漏传给
``_http_get`` / ``download_file``,全是人肉逐个修的;既有门
(tests/source_infra/test_source_base.py::test_base_download_accepts_token)
只钉「签名收 token」,不钉「调用点传 token」。本门照
frontend/src/__tests__/font_floor.test.ts 的形状(相对路径、阳性对照、
空集即红)扫 ``ipdb/_sources/*.py`` 的 AST:凡 ``_http_get(`` /
``download_file(`` / ``with_retries(`` 三种调用(brief #856 第 3 条——
otx 走 ``with_retries(token=token)`` 也算合规)必须带 ``token=`` 关键字,
且不得是字面 ``None``(字面 None = 永远取消不了,视同没传)。

AST 扫描天然排除注释行 / docstring / 函数定义行(它们不是 Call 节点,
``def _http_get(url: str, …)`` 不算调用点);#557 私名补丁基线不受影响
——本测试零打桩、零 setattr。
"""
import ast
from pathlib import Path

# 测试从 backend/ 跑(cwd 无关,锚 __file__);扫描面 = 源目录平铺文件。
SOURCES_DIR = Path(__file__).resolve().parents[2] / "ipdb" / "_sources"

# 三种调用形态都必须带 token=(brief #856 第 3 条口径)。
CALLEE_NAMES = frozenset({"_http_get", "download_file", "with_retries"})

# 白名单:纯无网函数特例,逐条注明原因。当前为空——ast 口径下注释/
# docstring/def 行天然不进扫描,现仓 0 命中(#856 验收线)。新增条目
# 格式:{"文件名:行号": "原因"};行号随 diff 漂移时同批改。
WHITELIST: dict[str, str] = {}


def _scan_call_sites() -> list[tuple[str, int, ast.Call]]:
    """返回 [(文件名, 行号, Call 节点)]——_sources 平铺 *.py 全量。"""
    sites: list[tuple[str, int, ast.Call]] = []
    for path in sorted(SOURCES_DIR.glob("*.py")):
        tree = ast.parse(path.read_text(encoding="utf-8"))
        for node in ast.walk(tree):
            if not isinstance(node, ast.Call):
                continue
            func = node.func
            if isinstance(func, ast.Attribute):
                name = func.attr
            elif isinstance(func, ast.Name):
                name = func.id
            else:
                continue
            if name in CALLEE_NAMES:
                sites.append((path.name, node.lineno, node))
    return sites


def test_all_download_call_sites_pass_token():
    """每处 _http_get/download_file/with_retries 调用必须带 token=。"""
    offenders: list[str] = []
    for fname, lineno, call in _scan_call_sites():
        key = f"{fname}:{lineno}"
        if key in WHITELIST:
            continue
        token_kw = next(
            (kw for kw in call.keywords if kw.arg == "token"), None)
        if token_kw is None:
            offenders.append(f"{key} 缺 token=")
        elif isinstance(token_kw.value, ast.Constant) \
                and token_kw.value.value is None:
            offenders.append(f"{key} token=None 字面量(视同没传)")
    assert not offenders, (
        "下载调用点漏传取消令牌(#856):\n" + "\n".join(offenders))


def test_scan_positive_floor_and_canaries():
    """阳性对照:空集即红;调用点数有下限;必含两处金丝雀文件。

    下限 20:实测当前 ~51 处(brief #856 第 2 条「以实测为准留余量」),
    20 只拦「扫描面整批失效」(目录挪位/glob 改错),不拦正常增删。
    """
    sites = _scan_call_sites()
    assert sites, "扫描空集:门失效(阳性对照失守)"
    assert len(sites) >= 20, (
        f"调用点数 {len(sites)} < 20,阳性对照失守(扫描面不全?)")
    files = {fname for fname, _, _ in sites}
    assert "cloud_ranges.py" in files
    assert "vps_geofeeds.py" in files
