"""lifespan wires the batch process pool (M workers) per uvicorn worker."""
import pytest

import main
import startup
import ipdb._batch_pool as bp


@pytest.fixture(autouse=True)
def _pin_data_dir(tmp_path, monkeypatch):
    """#606 十写者显式化(取证 data_writes.md):本文件跑真 lifespan,
    lifespan 尾部 init_auth_db 的 auth.db 缺省落 source_state.json 同目录
    (= IP_RADAR_DATA_DIR)—— 显式钉 tmp,不碰真 backend/data。"""
    monkeypatch.setenv("IP_RADAR_DATA_DIR", str(tmp_path / "data"))


def test_lifespan_creates_and_clears_pool(monkeypatch):
    """After lifespan startup, a pool is set; after shutdown, it's cleared."""
    monkeypatch.setattr(bp, "detect_host", lambda: (16, 3900))  # -> (N=2, M=6)
    monkeypatch.setattr(startup, "_startup", lambda: None)  # avoid real load_db
    import asyncio
    from fastapi import FastAPI

    app = FastAPI(lifespan=startup.lifespan)

    async def run():
        async with startup.lifespan(app):
            assert bp.get_pool() is not None
        # after exit, pool cleared
        assert bp.get_pool() is None

    asyncio.run(run())


def test_lifespan_sets_m_from_layout(monkeypatch):
    monkeypatch.setattr(bp, "detect_host", lambda: (4, 4096))  # -> (N=1, M=3)
    monkeypatch.setattr(startup, "_startup", lambda: None)
    import asyncio
    async def run():
        async with startup.lifespan(main.app):
            assert bp.get_active_layout()["m_pool"] == 3
    asyncio.run(run())
