"""Tests for production hardening: API/dashboard auth, Alembic migrations, and scheduled cron jobs."""

from __future__ import annotations

import sqlite3
from pathlib import Path
from unittest.mock import AsyncMock

import pytest
from alembic.config import Config
from httpx import ASGITransport, AsyncClient

from alembic import command
from copymaster.core.auth import create_session_token, verify_session_token
from copymaster.core.config import Settings
from copymaster.core.database import close_db, init_db, session_scope
from copymaster.core.models import Brand
from copymaster.main import create_app
from copymaster.pipeline import ScanSummary
from copymaster.workers.tasks import cron_refresh_stale_baselines, cron_rescan_all_brands


def test_alembic_upgrade_downgrade_roundtrip(tmp_path: Path):
    db_file = tmp_path / "alembic_test.db"
    db_url = f"sqlite+aiosqlite:///{db_file.as_posix()}"
    ini_path = Path(__file__).resolve().parents[1] / "alembic.ini"

    cfg = Config(str(ini_path))
    cfg.set_main_option("sqlalchemy.url", db_url)
    cfg.set_main_option("script_location", str(ini_path.parent / "alembic"))

    command.upgrade(cfg, "head")
    with sqlite3.connect(db_file) as conn:
        tables = {
            row[0] for row in conn.execute("SELECT name FROM sqlite_master WHERE type='table'").fetchall()
        }
    assert {"brands", "candidate_domains", "domain_snapshots", "inspections", "alerts", "alembic_version"}.issubset(
        tables
    )

    command.downgrade(cfg, "base")
    with sqlite3.connect(db_file) as conn:
        tables_after_down = {
            row[0] for row in conn.execute("SELECT name FROM sqlite_master WHERE type='table'").fetchall()
        }
    assert "brands" not in tables_after_down

    command.upgrade(cfg, "head")


def test_session_token_signing_and_tamper_rejection():
    settings = Settings(env="test", auth_enabled=True, secret_key="unit-test-secret", session_ttl_seconds=60)
    token = create_session_token("analyst", settings)
    assert verify_session_token(token, settings) == "analyst"

    # Tampered signature must fail
    body, sig = token.split(".", maxsplit=1)
    tampered = f"{body}.{'A' * len(sig)}"
    assert verify_session_token(tampered, settings) is None

    # Wrong secret must fail
    other_settings = Settings(env="test", auth_enabled=True, secret_key="different-secret")
    assert verify_session_token(token, other_settings) is None


@pytest.mark.asyncio
async def test_api_and_dashboard_authentication_flow(tmp_path: Path, monkeypatch):
    db_file = tmp_path / "auth_test.db"
    db_url = f"sqlite+aiosqlite:///{db_file.as_posix()}"
    settings = Settings(
        env="test",
        database_url=db_url,
        auth_enabled=True,
        api_key="super-secret-api-key",
        admin_username="socadmin",
        admin_password="socpassword123",
        secret_key="signed-cookie-secret",
    )

    monkeypatch.setattr("copymaster.core.auth.get_settings", lambda: settings)
    monkeypatch.setattr("copymaster.api.routes_ui.get_settings", lambda: settings)
    monkeypatch.setattr("copymaster.core.config.get_settings", lambda: settings)

    await init_db(db_url)
    try:
        app = create_app()
        async with AsyncClient(transport=ASGITransport(app=app), base_url="http://test") as client:
            # 1. Health endpoint remains accessible without auth
            health = await client.get("/healthz")
            assert health.status_code == 200

            # 2. Protected API rejects unauthenticated requests
            unauth_api = await client.get("/api/brands")
            assert unauth_api.status_code == 401

            # 3. Protected API accepts X-API-Key and Bearer token
            ok_header = await client.get("/api/brands", headers={"X-API-Key": "super-secret-api-key"})
            assert ok_header.status_code == 200
            ok_bearer = await client.get(
                "/api/brands", headers={"Authorization": "Bearer super-secret-api-key"}
            )
            assert ok_bearer.status_code == 200

            # 4. Protected UI redirects unauthenticated browsers to /login
            unauth_ui = await client.get("/", follow_redirects=False)
            assert unauth_ui.status_code == 303
            assert unauth_ui.headers["location"].startswith("/login")

            # 5. Wrong password returns 401 on /login
            bad_login = await client.post(
                "/login", data={"username": "socadmin", "password": "wrong", "next_url": "/"}
            )
            assert bad_login.status_code == 401

            # 6. Correct credentials issue HttpOnly signed cookie and grant access to / and /api/brands
            good_login = await client.post(
                "/login",
                data={"username": "socadmin", "password": "socpassword123", "next_url": "/"},
                follow_redirects=False,
            )
            assert good_login.status_code == 303
            assert good_login.headers["location"] == "/"

            authed_ui = await client.get("/")
            assert authed_ui.status_code == 200
            authed_api = await client.get("/api/brands")
            assert authed_api.status_code == 200

            # 7. Logout clears session cookie
            logout = await client.post("/logout", follow_redirects=False)
            assert logout.status_code == 303
            after_logout = await client.get("/api/brands")
            assert after_logout.status_code == 401
    finally:
        await close_db()


@pytest.mark.asyncio
async def test_scheduled_cron_rescan_and_baseline_refresh(tmp_path: Path, monkeypatch):
    db_file = tmp_path / "cron_test.db"
    db_url = f"sqlite+aiosqlite:///{db_file.as_posix()}"
    settings = Settings(env="test", database_url=db_url, scan_max_candidates_scheduled=25)
    monkeypatch.setattr("copymaster.workers.tasks.get_settings", lambda: settings)

    await init_db(db_url)
    try:
        async with session_scope() as session:
            session.add(
                Brand(
                    name="CronBrand",
                    primary_domain="cronbrand.example",
                    keywords=["cronbrand"],
                    allowlist_domains=["cronbrand.example"],
                    tlds=["com"],
                )
            )

        fake_pipeline = AsyncMock()
        fake_pipeline.scan_brand.return_value = ScanSummary(
            brand_name="CronBrand",
            generated_count=25,
            registered_count=3,
            inspected_count=1,
            alerts_created=1,
        )
        rescan_outcome = await cron_rescan_all_brands({"pipeline": fake_pipeline})
        assert rescan_outcome["brands_scanned"] == 1
        assert rescan_outcome["results"][0]["alerts"] == 1
        fake_pipeline.scan_brand.assert_awaited_once()

        fake_baseline = AsyncMock()
        monkeypatch.setattr("copymaster.workers.tasks.capture_brand_baseline", fake_baseline)
        baseline_outcome = await cron_refresh_stale_baselines({})
        assert baseline_outcome["refreshed_count"] == 1
        assert baseline_outcome["domains"] == ["cronbrand.example"]
        fake_baseline.assert_awaited_once()
    finally:
        await close_db()
