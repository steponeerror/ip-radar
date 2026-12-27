"""#909 钉子:查询侧只读 LMDB 句柄的关闭口 + lifespan shutdown 接线。

根因回顾(#909 工单 2026-12-06 根因评论):同进程里测试先经注册表
load_db() 用 open_env_read 打开真数据的读环境(不关),后面体检门用普通
lmdb.open 再开同一路径 → py-lmdb "already open in this process"。修法
两层:①路径冻结(conftest 顶部在 ipdb 导入前兜底 IP_RADAR_DATA_DIR,
钉在 test_registry_sources_not_frozen_to_repo_data);②close_read_envs()
关闭口 + lifespan finally 接线(本文件钉)。
"""
from pathlib import Path

import pytest

lmdb = pytest.importorskip("lmdb")

import startup
from conftest import build_lmdb
from ipdb._sources import _lmdb as src_lmdb


@pytest.fixture(autouse=True)
def _close_read_envs_after():
    """本文件用例自己经 open_env_read 开的读环境(复用表弱值表,生产里
    强引用挂在 source reader 上,这里由 _HELD_ENVS 同形持有)在用例尾
    统一关,不漏给后面的用例(修批 S-3 改名:本文件没有跑真 lifespan
    的用例,原名 _pin_data_dirs 的「钉目录」说法不成立;目录冻结钉是
    test_registry_sources_not_frozen_to_repo_data)。"""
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
    # 修批 P2-3:payloads 命名库句柄缓存一并清空;二次调用幂等返回 0
    # (删 _PAYLOAD_DB_CACHE.clear() 或探针判活,这两条钉红)。
    assert not src_lmdb._PAYLOAD_DB_CACHE
    assert src_lmdb.close_read_envs() == 0
    env = src_lmdb.open_env_read(src_lmdb.env_dir(
        tmp_path / "close_a.csv.lmdb", epoch))
    _HELD_ENVS.append(env)               # 同形持有,别让弱值表条目蒸发
    assert env is not None               # 重开成功,不报 already open
    with env.begin() as txn:             # 句柄真活着(能开事务、读到键)
        assert txn.stat()["entries"] >= 1


def test_lifespan_body_exception_still_closes_read_envs(
        monkeypatch, tmp_path, no_background_startup):
    """行为钉(卡 6 R3 起取代原 AST 接线钉;所有者 2026-12-27 裁决 Q10:读
    main.py 源码文本的测试换成钉行为):请求处理段抛异常退出 lifespan 时,
    收尾仍关查询侧只读 LMDB 读环境(#909)。正常退出的那条由
    test_lifespan_shutdown_waits.py::test_shutdown_stops_registered_in_reverse_and_waits
    钉,这里钉异常路径。_startup 由 no_background_startup 夹具挡住(不排
    真下载),目录钉到 tmp_path。变异:把 close_read_envs() 挪出 finally
    → 本用例红。"""
    import asyncio

    from fastapi import FastAPI

    monkeypatch.setenv("IP_RADAR_DATA_DIR", str(tmp_path / "data"))
    monkeypatch.setenv("IP_RADAR_AUTH_DB", str(tmp_path / "auth.db"))
    monkeypatch.setenv("IPRADAR_AUTO_REFRESH", "0")   # 调度器不装配,少一个活动件
    calls = []
    monkeypatch.setattr(src_lmdb, "close_read_envs", lambda: calls.append("closed"))
    app = FastAPI(lifespan=startup.lifespan)

    async def run():
        with pytest.raises(RuntimeError, match="boom"):
            async with startup.lifespan(app):
                raise RuntimeError("boom")

    asyncio.run(run())
    assert calls == ["closed"]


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
            "conftest 顶部导入前兜底被删/失效(#909 路径冻结回归),"
            "或 shell 里 export 了真目录(#1151 起顶部一律覆盖为临时目录,"
            "除非显式设 IP_RADAR_ACCEPT_REAL_DATA=1,冻结钉同样红)")
