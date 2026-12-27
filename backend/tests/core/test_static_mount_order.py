"""SPA 静态挂载必须在全部路由声明之后(票 #748;#741/#745 的回归钉)。

背景:#745 之前 main.py 把 ``app.mount("/", SpaStaticFiles(...))`` 放在
Lark 回调等路由**声明之前**——starlette 按声明序匹配,``Mount("/")`` 吃掉
一切,StaticFiles 对非 GET/HEAD 回 405。该 bug 只在「有 dist」的环境红:
本地工作树无 frontend/dist 时不挂载 → 假绿;CI 只有 frontend / contrast job
供 dist artifact(#1225 起后端 job 不再供);任何有 dist 的部署(docker 镜像)
同样 405,真生产 bug。

挂载发生在**导入期**(main.py 尾部静态块),同进程改不了环境——所以钉
回归必须子进程:tmp_path 造假 dist(index.html)+ IP_RADAR_STATIC_DIR
指过去,子进程 ``import main`` 后断言 Mount 下标大于所有 APIRoute 的
最大下标(坏了即 #745 前的布局,当场转红)。

同进程对照断言:按当前环境(IP_RADAR_STATIC_DIR / 缺省 frontend/dist)
推算「应不该有 SPA mount」,与实际 app.routes 对账——两种门形态
(带 dist / 无 dist,gate_backend.sh 两态)都必须自洽,不依赖 CI artifact。

不改 gate 全局环境(#748 验收约束):IP_RADAR_STATIC_DIR 只在本测试的
子进程 env 里设,不进 gate_backend.sh 的全局环境(那会改变全部 ~3900
条测试的环境:日志分支、任何断言「API only」的测试)。
"""
import json
import os
import subprocess
import sys
from pathlib import Path

BACKEND_DIR = Path(__file__).resolve().parents[2]  # tests/core -> tests -> backend
REPO_DIR = BACKEND_DIR.parent

# 子进程里执行的探针:import main(导入期即完成 SPA 挂载判定),吐 JSON。
# -c 启动时 cwd(= backend/)在 sys.path,`import main` 直接命中 main.py。
_PROBE = (
    "import json, main\n"
    "from fastapi.routing import APIRoute\n"
    "from starlette.routing import Mount\n"
    "routes = main.app.routes\n"
    "print('ROUTES_JSON:' + json.dumps({\n"
    "    'entries': [(type(r).__name__, getattr(r, 'path', None))\n"
    "                for r in routes],\n"
    "    'mount_idx': [i for i, r in enumerate(routes)\n"
    "                  if isinstance(r, Mount)\n"
    "                  and r.path in ('/', '')],  # starlette 存 mount('/') 为 ''\n"
    "    'api_idx': [i for i, r in enumerate(routes)\n"
    "                if isinstance(r, APIRoute)\n"
    "                or getattr(r, 'original_router', None) is not None],\n"
    "}))\n"
)


def _probe_routes(env: dict) -> dict:
    """子进程跑 _PROBE,解析 ROUTES_JSON 行。任何 import 期崩溃直接裸抛。"""
    proc = subprocess.run(
        [sys.executable, "-c", _PROBE],
        cwd=str(BACKEND_DIR), env=env, timeout=120,
        capture_output=True, text=True,
    )
    if proc.returncode != 0:
        raise AssertionError(
            f"subprocess import main failed rc={proc.returncode}\n"
            f"stderr tail:\n{proc.stderr[-2000:]}")
    lines = [ln for ln in proc.stdout.splitlines() if ln.startswith("ROUTES_JSON:")]
    assert len(lines) == 1, f"expected one ROUTES_JSON line, got {proc.stdout[-500:]}"
    return json.loads(lines[0][len("ROUTES_JSON:"):])


def _child_env(static_dir: Path | None, data_dir: Path, auth_db: Path) -> dict:
    """子进程 env:#606 兜底同款(DATA_DIR/AUTH_DB 指 tmp,不回落真
    backend/data)+ IP_RADAR_STATIC_DIR 只在此进程生效。"""
    env = os.environ.copy()
    env["IP_RADAR_DATA_DIR"] = str(data_dir)
    env["IP_RADAR_AUTH_DB"] = str(auth_db)
    if static_dir is None:
        env.pop("IP_RADAR_STATIC_DIR", None)
    else:
        env["IP_RADAR_STATIC_DIR"] = str(static_dir)
    return env


def test_spa_mount_comes_after_all_api_routes(tmp_path):
    """子进程假 dist:Mount('/') 必须排在最后一个 APIRoute 之后。

    布局回归(挂载块挪回任何 @app 路由之前)→ 挂载下标变小,本断言
    当场转红:#745 前 CI 九条 405 的那类回归在本地门就挡住。"""
    fake_dist = tmp_path / "dist"
    fake_dist.mkdir()
    (fake_dist / "index.html").write_text("<html>fake dist</html>", encoding="utf-8")
    info = _probe_routes(_child_env(fake_dist, tmp_path / "data",
                                    tmp_path / "auth.db"))
    assert info["mount_idx"], "fake dist set but no SPA mount('/') in app.routes"
    assert info["api_idx"], "no APIRoute in app.routes — probe broken"
    bad = [i for i in info["mount_idx"] if i <= max(info["api_idx"])]
    assert not bad, (
        "SPA mount('/') declared before some APIRoute — starlette matches in "
        "declaration order, so the mount swallows non-GET/HEAD API requests "
        "(405; #741/#745 regression). mount idx(es) "
        f"{bad} <= max api idx {max(info['api_idx'])}; tail routes: "
        f"{info['entries'][-6:]}")


def test_no_dist_means_no_spa_mount(tmp_path, monkeypatch):
    """同进程对照:无 dist 形态下不得有 SPA mount('/')(对账两条)。"""
    import main
    env_set = os.environ.get("IP_RADAR_STATIC_DIR", "")
    default_dist = REPO_DIR / "frontend" / "dist"
    expected = bool((env_set and Path(env_set).exists())
                    or default_dist.exists())
    mounts = [r for r in main.app.routes
              if type(r).__name__ in ("Mount", "SpaStaticFiles")
              and getattr(r, "path", None) in ("/", "")]  # mount('/') 存成 ''
    if expected:
        assert mounts, (f"static dir resolvable (env={env_set!r} "
                        f"default={default_dist}) but no SPA mount in this "
                        "process — import-time resolution drifted")
    else:
        assert not mounts, (
            "no dist in this environment but SPA mount('/') present — "
            "'API only' contract broken (gate GATE_NO_STATIC form)")
