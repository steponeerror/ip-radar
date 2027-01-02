"""卡 7 守卫:新鲜度的取数和判定只许走 ipdb/_sources/_freshness。

#1747:自动关闭那处自己拼告警线时把「声明周期」传成了「换算后的有效周期」,
一批源的自动关闭线被放宽一倍。U1–U6 之后五处调用方都改走判定模块
(observe / observe_interval / observe_content_state / observe_history / judge),
公式函数只剩判定模块直接调。本文件把「不许再直接调」钉成 CI 门。
做法照 test_registry_front_door.py(#555):纯 ast,不 import 项目模块,tests/ 不扫。
边界:只查 ast.Call(含 getattr 常量串),partial / attrgetter / 回调式引用等非调用形态不查。
"""
import ast
from pathlib import Path

import pytest

REPO = Path(__file__).resolve().parents[3]
ALWAYS = frozenset({"stall_threshold_h", "content_stall_threshold_h",
                    "_period_of", "_read_mtime"})
KW_NAME, KW_ARG = "observed_interval_h", "min_interval_s"
ALL = ALWAYS | {KW_NAME}
# 允许名单 = 文件 → 放行的名字;理由见各行注释
ALLOWED = {
    # 判定模块本体;公式函数只剩它直接调
    "backend/ipdb/_sources/_freshness.py": ALL,
    # 两个函数都定义在这个文件里:类内取内容修改时间(排期和退避),_due_at 排期用 _period_of
    "backend/ipdb/_scheduler.py": {"_read_mtime", "_period_of"},
    # content_stall_threshold_h 公式体内那一次;另有 test_alerts_formula_calls_period_of_exactly_once 钉
    "backend/ipdb/_alerts/__init__.py": {"_period_of"},
    # 录放量具:要在 U1 之前就能在 master 头上跑,算网格和元信息时直接用公式函数
    "backend/scripts/freshness_replay.py": ALL,
}


def _called_name(func) -> str | None:
    if isinstance(func, ast.Name):
        return func.id
    if isinstance(func, ast.Attribute):
        return func.attr
    return None


def offenders(source: str, rel: str) -> list[tuple[int, str]]:
    """返回 [(行号, 被查名字), …],按行号排序。rel = 相对仓根的路径(正斜杠)。"""
    allowed = ALLOWED.get(rel, frozenset())
    out = []
    for node in ast.walk(ast.parse(source)):
        if isinstance(node, ast.Call):
            name = _called_name(node.func)
            if name in ALWAYS and name not in allowed:
                out.append((node.lineno, name))
            elif (name == KW_NAME and name not in allowed
                  and (any(k.arg == KW_ARG for k in node.keywords)
                       or len(node.args) >= 3)):
                out.append((node.lineno, f"{KW_NAME}({KW_ARG}=)"))
            elif (name == "getattr" and len(node.args) >= 2
                  and isinstance(node.args[1], ast.Constant)
                  and isinstance(node.args[1].value, str)
                  and node.args[1].value in ALL
                  and node.args[1].value not in allowed):
                out.append((node.lineno, f"getattr({node.args[1].value})"))
        elif isinstance(node, ast.ImportFrom):
            for a in node.names:
                if a.name in ALL and a.asname and a.name not in allowed:
                    out.append((a.lineno, f"{a.name} as {a.asname}"))
    return sorted(out)


def scan_files() -> list[tuple[str, Path]]:
    """四个扫描面的全部 .py,返回 [(相对路径, 绝对路径), …],按路径排序。"""
    files = []
    for root in ("backend/ipdb", "backend/scripts", "scripts"):
        files += [p for p in (REPO / root).rglob("*.py")]
    files.append(REPO / "backend/main.py")
    files.append(REPO / "backend/startup.py")
    return sorted((p.relative_to(REPO).as_posix(), p) for p in files)


def test_freshness_formulas_only_called_from_freshness_module():
    bad = [(rel, ln, what) for rel, p in scan_files()
           for ln, what in offenders(p.read_text(encoding="utf-8"), rel)]
    assert bad == [], "\n".join(
        f"{rel}:{ln}  直接调 {what}。取数和判定走 ipdb/_sources/_freshness"
        "(observe / observe_interval / observe_content_state / observe_history / judge);"
        "确实要加新的调用方,先进判定模块,或在本测试的允许名单里连理由一起写。"
        for rel, ln, what in bad)


@pytest.mark.parametrize("rel, code, expected", [
    # ① 允许名单外直接调
    ("backend/ipdb/bad.py",
     "_alerts.stall_threshold_h(7, None, None)\n",
     [(1, "stall_threshold_h")]),
    # ② _scheduler.py 里定义在本文件的两个名字放行
    ("backend/ipdb/_scheduler.py",
     "self._read_mtime(source)\n_period_of(7, None)\n",
     []),
    # ③ 改名换姓的导入也报
    ("backend/ipdb/bad.py",
     "from ._alerts import stall_threshold_h as f\n",
     [(1, "stall_threshold_h as f")]),
    # ④ observed_interval_h 带 min_interval_s= 才查
    ("backend/ipdb/bad.py",
     "_alerts.observed_interval_h(n, now, min_interval_s=x)\n",
     [(1, "observed_interval_h(min_interval_s=)")]),
    # ⑤ 三位置参(第三个实参就是 min_interval_s)报、两参不报;
    #    partial / attrgetter / 回调式引用不在 ast.Call 里,本守卫不查
    ("backend/ipdb/bad.py",
     "_alerts.observed_interval_h(n, now, sd * 86400 / 4)\n",
     [(1, "observed_interval_h(min_interval_s=)")]),
    ("backend/ipdb/bad.py",
     "_alerts.observed_interval_h(n, now)\n",
     []),
    # ⑥ getattr 按直接调用算
    ("backend/ipdb/bad.py",
     'getattr(_alerts, "stall_threshold_h")\n',
     [(1, "getattr(stall_threshold_h)")]),
    # ⑦ 判定模块本体五个名字全调,不报
    ("backend/ipdb/_sources/_freshness.py",
     "a = _alerts.stall_threshold_h(7, None, None)\n"
     "b = _alerts.content_stall_threshold_h(7, None, None)\n"
     "c = _period_of(7, None)\n"
     "d = RefreshScheduler._read_mtime(s)\n"
     "e = _alerts.observed_interval_h(n, now, min_interval_s=x)\n",
     []),
])
def test_checker_on_snippets(rel, code, expected):
    assert offenders(code, rel) == expected


def test_alerts_formula_calls_period_of_exactly_once():
    """_alerts 包里 _period_of 只许在 content_stall_threshold_h 公式体内出现一次。"""
    path = REPO / "backend/ipdb/_alerts/__init__.py"
    tree = ast.parse(path.read_text(encoding="utf-8"))
    calls = []
    for fn in ast.walk(tree):
        if isinstance(fn, ast.FunctionDef):
            for node in ast.walk(fn):
                if isinstance(node, ast.Call) and _called_name(node.func) == "_period_of":
                    calls.append(fn.name)
    assert calls == ["content_stall_threshold_h"]
