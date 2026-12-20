# backend/tests/auth/test_auth_db.py — Task 1: auth data layer (models/engine/bootstrap)
# anyio 标记沿用仓库现有 async 测试模式(test_version.py),不引 pytest-asyncio。
import logging

import pytest


@pytest.mark.anyio
async def test_bootstrap_creates_superuser_once(tmp_path, monkeypatch):
    db = tmp_path / "auth.db"
    monkeypatch.setenv("IP_RADAR_AUTH_DB", str(db))
    monkeypatch.setenv("IP_RADAR_ADMIN_PASSWORD", "s3cret-pass-123")
    from ipdb import _auth
    await _auth.init_auth_db()
    await _auth.bootstrap_admin()
    u1 = await _auth.get_superuser_count()
    await _auth.bootstrap_admin()          # 幂等:不重复建
    u2 = await _auth.get_superuser_count()
    assert u1 == 1 == u2
    assert db.exists()


@pytest.mark.anyio
async def test_no_env_no_superuser(tmp_path, monkeypatch):
    monkeypatch.setenv("IP_RADAR_AUTH_DB", str(tmp_path / "auth.db"))
    monkeypatch.delenv("IP_RADAR_ADMIN_PASSWORD", raising=False)
    from ipdb import _auth
    await _auth.init_auth_db()
    await _auth.bootstrap_admin()
    assert await _auth.get_superuser_count() == 0
    assert not _auth.admin_configured()


@pytest.mark.anyio
async def test_bootstrap_mismatch_env_password_warns(tmp_path, monkeypatch, caplog):
    # #1613:已有 superuser + env 密码不一致 → WARNING 且行为不变(仍以库内为准)
    monkeypatch.setenv("IP_RADAR_AUTH_DB", str(tmp_path / "auth.db"))
    monkeypatch.setenv("IP_RADAR_ADMIN_PASSWORD", "s3cret-pass-123")
    from ipdb import _auth
    await _auth.init_auth_db()
    await _auth.bootstrap_admin()
    monkeypatch.setenv("IP_RADAR_ADMIN_PASSWORD", "rotated-other")
    with caplog.at_level("WARNING", logger="ipdb._auth"):
        await _auth.bootstrap_admin()
    assert await _auth.get_superuser_count() == 1
    assert any("IP_RADAR_ADMIN_PASSWORD" in r.message and r.levelno == logging.WARNING
               for r in caplog.records)


@pytest.mark.anyio
async def test_bootstrap_bad_stored_hash_does_not_crash(tmp_path, monkeypatch, caplog):
    # review-1637 P2:库内哈希被改坏 → 启动不抛,打「无法校验」WARNING,行为不变
    monkeypatch.setenv("IP_RADAR_AUTH_DB", str(tmp_path / "auth.db"))
    monkeypatch.setenv("IP_RADAR_ADMIN_PASSWORD", "s3cret-pass-123")
    from ipdb import _auth
    from sqlalchemy import update
    await _auth.init_auth_db()
    await _auth.bootstrap_admin()
    async with _auth._session_maker()() as s:
        await s.execute(update(_auth.User).where(_auth.User.is_superuser)
                        .values(hashed_password="not-a-real-hash"))
        await s.commit()
    with caplog.at_level("WARNING", logger="ipdb._auth"):
        await _auth.bootstrap_admin()      # 不抛
    assert await _auth.get_superuser_count() == 1
    assert any("无法校验" in r.message and r.levelno == logging.WARNING
               for r in caplog.records)


@pytest.mark.anyio
async def test_bootstrap_matching_env_password_no_warning(tmp_path, monkeypatch, caplog):
    # #1613:已有 superuser + env 密码一致 → 无新告警
    monkeypatch.setenv("IP_RADAR_AUTH_DB", str(tmp_path / "auth.db"))
    monkeypatch.setenv("IP_RADAR_ADMIN_PASSWORD", "s3cret-pass-123")
    from ipdb import _auth
    await _auth.init_auth_db()
    await _auth.bootstrap_admin()
    with caplog.at_level("WARNING", logger="ipdb._auth"):
        await _auth.bootstrap_admin()
    assert not [r for r in caplog.records
                if r.levelno >= logging.WARNING and "IP_RADAR_ADMIN_PASSWORD" in r.message]


def test_auth_db_path_env_override(tmp_path, monkeypatch):
    # #258 折并钉子:env 覆写直读(纯路径解析,不建库)
    from ipdb import _auth
    monkeypatch.setenv("IP_RADAR_AUTH_DB", str(tmp_path / "overridden.db"))
    assert _auth._auth_db_path() == tmp_path / "overridden.db"


def test_auth_db_path_default_and_empty_env_fall_back(tmp_path, monkeypatch):
    # #258 折并钉子(#406 起解析单源在 _paths):缺省回退 source_state
    # 同目录;空串 env 视同未设(负例:钉 `if env:` 真值语义而非
    # is not None,折并前后零变化)
    from ipdb import _auth
    monkeypatch.setenv("SOURCE_STATE_PATH", str(tmp_path / "source_state.json"))
    monkeypatch.delenv("IP_RADAR_AUTH_DB", raising=False)
    assert _auth._auth_db_path() == tmp_path / "auth.db"
    monkeypatch.setenv("IP_RADAR_AUTH_DB", "")
    assert _auth._auth_db_path() == tmp_path / "auth.db"
