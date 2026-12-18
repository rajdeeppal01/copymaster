"""API key and HMAC-signed session cookie authentication for CopyMaster API and dashboard."""

from __future__ import annotations

import base64
import hashlib
import hmac
import json
import time
from typing import Any

from fastapi import HTTPException, Request, WebSocket

from copymaster.core.config import Settings, get_settings

SESSION_COOKIE_NAME = "copymaster_session"


class UILoginRequired(Exception):
    """Raised on protected HTML dashboard routes so FastAPI redirects to /login."""

    def __init__(self, next_url: str = "/") -> None:
        self.next_url = next_url


def _b64_encode(raw: bytes) -> str:
    return base64.urlsafe_b64encode(raw).rstrip(b"=").decode("ascii")


def _b64_decode(token: str) -> bytes:
    padding = "=" * (-len(token) % 4)
    return base64.urlsafe_b64decode(token + padding)


def create_session_token(username: str, settings: Settings | None = None) -> str:
    """Create an HMAC-SHA256 signed session cookie token with expiry."""
    cfg = settings or get_settings()
    payload = {"sub": username, "exp": int(time.time()) + cfg.session_ttl_seconds}
    body = _b64_encode(json.dumps(payload, separators=(",", ":")).encode("utf-8"))
    sig = hmac.new(cfg.secret_key.encode("utf-8"), body.encode("ascii"), hashlib.sha256).digest()
    return f"{body}.{_b64_encode(sig)}"


def verify_session_token(token: str | None, settings: Settings | None = None) -> str | None:
    """Return username if signed session token is valid and unexpired, else None."""
    if not token or "." not in token:
        return None
    cfg = settings or get_settings()
    try:
        body, sig_b64 = token.split(".", maxsplit=1)
        expected = hmac.new(cfg.secret_key.encode("utf-8"), body.encode("ascii"), hashlib.sha256).digest()
        provided = _b64_decode(sig_b64)
        if not hmac.compare_digest(expected, provided):
            return None
        payload: dict[str, Any] = json.loads(_b64_decode(body).decode("utf-8"))
        if int(payload.get("exp", 0)) < int(time.time()):
            return None
        sub = payload.get("sub")
        return str(sub) if sub else None
    except Exception:
        return None


def verify_admin_credentials(username: str, password: str, settings: Settings | None = None) -> bool:
    """Constant-time check for admin dashboard login credentials."""
    cfg = settings or get_settings()
    user_ok = hmac.compare_digest(username.strip(), cfg.admin_username)
    pass_ok = hmac.compare_digest(password, cfg.admin_password)
    return user_ok and pass_ok


def verify_api_key_value(candidate_key: str | None, settings: Settings | None = None) -> bool:
    """Constant-time check for X-API-Key or Bearer token."""
    if not candidate_key:
        return False
    cfg = settings or get_settings()
    return hmac.compare_digest(candidate_key.strip(), cfg.api_key)


def _extract_api_key(headers: Any) -> str | None:
    key = headers.get("x-api-key")
    if key:
        return str(key)
    auth = headers.get("authorization")
    if auth and str(auth).lower().startswith("bearer "):
        return str(auth)[7:].strip()
    return None


def is_request_authenticated(request: Request, settings: Settings | None = None) -> bool:
    """Return True if auth is disabled, or request carries a valid API key or session cookie."""
    cfg = settings or get_settings()
    if not cfg.auth_enabled:
        return True
    if verify_api_key_value(_extract_api_key(request.headers), cfg):
        return True
    if verify_session_token(request.cookies.get(SESSION_COOKIE_NAME), cfg):
        return True
    return False


async def require_api_auth(request: Request) -> None:
    """FastAPI dependency protecting JSON/binary REST API routes."""
    if not is_request_authenticated(request):
        raise HTTPException(
            status_code=401,
            detail="Authentication required. Provide X-API-Key header, Bearer token, or log in via /login.",
        )


async def require_ui_auth(request: Request) -> None:
    """FastAPI dependency protecting HTMX dashboard pages (redirects to /login)."""
    if not is_request_authenticated(request):
        next_url = request.url.path
        if request.url.query:
            next_url = f"{next_url}?{request.url.query}"
        raise UILoginRequired(next_url=next_url)


def is_websocket_authenticated(websocket: WebSocket, settings: Settings | None = None) -> bool:
    """Check WebSocket auth via session cookie, header, or `api_key` query param."""
    cfg = settings or get_settings()
    if not cfg.auth_enabled:
        return True
    if verify_api_key_value(_extract_api_key(websocket.headers), cfg):
        return True
    if verify_api_key_value(websocket.query_params.get("api_key"), cfg):
        return True
    if verify_session_token(websocket.cookies.get(SESSION_COOKIE_NAME), cfg):
        return True
    return False
