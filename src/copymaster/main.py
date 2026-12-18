"""FastAPI application factory and lifecycle hooks."""

from __future__ import annotations

from collections.abc import AsyncIterator
from contextlib import asynccontextmanager
from urllib.parse import quote

from fastapi import FastAPI, Request
from fastapi.responses import RedirectResponse

from copymaster import __version__
from copymaster.api import routes_alerts, routes_brands, routes_domains, routes_ui
from copymaster.core.auth import UILoginRequired
from copymaster.core.database import close_db, init_db


@asynccontextmanager
async def lifespan(app: FastAPI) -> AsyncIterator[None]:
    await init_db()
    yield
    await close_db()


def create_app() -> FastAPI:
    app = FastAPI(
        title="CopyMaster",
        description="Visual & LLM-Assisted Look-Alike Domain Threat-Hunting Platform",
        version=__version__,
        lifespan=lifespan,
    )

    @app.exception_handler(UILoginRequired)
    async def _redirect_to_login(_request: Request, exc: UILoginRequired) -> RedirectResponse:
        target = quote(exc.next_url, safe="/?=&")
        return RedirectResponse(url=f"/login?next={target}", status_code=303)

    app.include_router(routes_brands.router)
    app.include_router(routes_domains.router)
    app.include_router(routes_alerts.router)
    app.include_router(routes_ui.auth_router)
    app.include_router(routes_ui.router)

    @app.get("/healthz", tags=["system"])
    async def healthcheck() -> dict[str, str]:
        return {"status": "ok", "version": __version__}

    return app


app = create_app()
