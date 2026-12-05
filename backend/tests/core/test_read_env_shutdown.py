"""#909 钉子:查询侧只读 LMDB 句柄的关闭口 + lifespan shutdown 接线。

根因回顾(#909 工单 2026-12-06 根因评论):同进程里测试先经注册表
load_db() 用 open_env_read 打开真数据的读环境(不关),后面体检门用普通
lmdb.open 再开同一路径 → py-lmdb "already open in this process"。修法
两层:①路径冻结(conftest 顶部在 ipdb 导入前兜底 IP_RADAR_DATA_DIR,
钉在 test_registry_sources_not_frozen_to_repo_data);②close_read_envs()
关闭口 + lifespan finally 接线(本文件钉)。
"""
import inspect
from pathlib import Path

import pytest

lmdb = pytest.importorskip("lmdb")

import main
from conftest import build_lmdb
from ipdb._sources import _lmdb as src_lmdb


@pytest.fixture(autouse=True)
def _pin_data_dirs(tmp_path, monkeypatch):
    """跑真 lifespan 的用例显式钉 tmp(同 test_lifespan_pool.py 的
    _pin_data_dir,#606 十写者显式化);本文件自己开的读环境在用例尾
    统一关,不漏给后面的用例。"""
    monkeypatch.setenv("IP_RADAR_DATA_DIR", str(tmp_path / "data"))
    monkeypatch.setenv("IP_RADAR_AUTH_DB", str(tmp_path / "auth.db"))
    yield
    src_lmdb.close_read_envs()
    _HELD_ENVS.clear()


_HELD_ENVS: list = []   # 持强引用:open_env_read 的复用表是弱值表,生产
                        # 里强引用挂在 source reader 上,这里同形持有


def _make_env(tmp_path, stem):
    """造一个最小库 + open_env_read 打开它,返回 (base, epoch)。"""
    base = tmp_path / f"{stem}.csv.lmdb"
    build_lmdb([("8.8.8.0/24", {"v": 1})], base)
    epoch = src_lmdb.read_ptr(base)
    assert epoch is not None
    _HELD_ENVS.append(src_lmdb.open_env_read(src_lmdb.env_dir(base, epoch)))
    return base, epoch


def test_close_read_envs_closes_and_allows_reopen(tmp_path):
    """关闭口钉:close_read_envs 关闭并清空复用表,同一环境随后可经
    open_env_read 重开(关后复活路径不被本口堵死)。"""
    _, epoch = _make_env(tmp_path, "close_a")
    key = str(src_lmdb.env_dir(
        tmp_path / "close_a.csv.lmdb", epoch))
    assert key in src_lmdb._OPEN_ENVS
    n = src_lmdb.close_read_envs()
    assert n >= 1
    assert not src_lmdb._OPEN_ENVS
    env = src_lmdb.open_env_read(src_lmdb.env_dir(
        tmp_path / "close_a.csv.lmdb", epoch))
    _HELD_ENVS.append(env)               # 同形持有,别让弱值表条目蒸发
    assert env is not None               # 重开成功,不报 already open
    with env.begin() as txn:             # 句柄真活着(能开事务、读到键)
        assert txn.stat()["entries"] >= 1


def test_lifespan_shutdown_wiring_pin():
    """接线钉(字面同步式):backend/main.py 的 lifespan finally 段必须调
    close_read_envs(#909)。为什么不拿真 lifespan 跑行为钉:真 _startup
    冷分支会向进程级单例 UpdateManager 排真下载任务(test_main_routes
    的排水夹具就是为这个存在),而 #557 patch 棘轮又禁新增 setattr 打桩
    (scripts/check_patch_baseline.py 基线 191 只降不升);关闭口自身的
    行为由 test_close_read_envs_closes_and_allows_reopen 钉,这里钉接线
    点:删 finally 里的 close_read_envs() 调用 → 本用例红。"""
    src = inspect.getsource(main.lifespan)
    assert "_ipdb_src_lmdb.close_read_envs()" in src, (
        "main.lifespan 丢了 close_read_envs 调用(#909 接线回归:"
        "退出前不再释放查询侧只读 LMDB 句柄;钉调用语句全文,"
        "防 604 行表注里的函数名字样顶替)")


def test_registry_sources_not_frozen_to_repo_data():
    """路径冻结钉(#909 根因①):注册表在 ipdb 导入期冻结的源库路径
    不得指向真 <backend>/data——删 conftest 顶部的导入前兜底块,此用例
    红(测试进程重新写真目录,.ptr 残留 + dedup 体检门假红回归)。"""
    import ipdb
    from ipdb._registry import sources

    repo_data = (Path(ipdb.__file__).resolve().parent.parent / "data")
    assert sources(), "注册表为空:导入期源发现没跑,钉子失效"
    for s in sources():
        frozen = str(Path(str(s._path)).resolve())
        assert not frozen.startswith(str(repo_data)), (
            f"源 {s.name} 的路径 {s._path} 冻结在真 backend/data——"
            "conftest 顶部导入前兜底被删/失效(#909 路径冻结回归)")
