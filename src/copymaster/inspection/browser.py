"""Sandboxed Playwright headless Chromium inspector with SSRF enforcement and TLS extraction."""

from __future__ import annotations

import asyncio
import logging
import socket
import ssl
from dataclasses import dataclass, field
from urllib.parse import urlparse

import httpx

from copymaster.core.config import Settings, get_settings
from copymaster.inspection.similarity import (
    DOMAnalysis,
    analyze_dom,
    compute_favicon_hash,
    compute_image_hashes,
)
from copymaster.inspection.ssrf import SSRFBlockedError, validate_url_safe

logger = logging.getLogger(__name__)


@dataclass
class InspectionCapture:
    target_url: str
    final_url: str | None = None
    redirect_chain: list[str] = field(default_factory=list)
    http_status: int | None = None
    response_headers: dict[str, str] = field(default_factory=dict)
    tls_subject: str | None = None
    tls_issuer: str | None = None
    screenshot_bytes: bytes | None = None
    html: str = ""
    dom: DOMAnalysis = field(default_factory=DOMAnalysis)
    phash: str | None = None
    dhash: str | None = None
    favicon_hash: str | None = None
    error: str | None = None


def _fetch_tls_info_sync(hostname: str, port: int = 443, timeout: float = 4.0) -> tuple[str | None, str | None]:
    """Fetch leaf TLS certificate subject CN and issuer O/CN without crashing on invalid certs."""
    try:
        ctx = ssl.create_default_context()
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_NONE
        with socket.create_connection((hostname, port), timeout=timeout) as sock:
            with ctx.wrap_socket(sock, server_hostname=hostname) as ssock:
                cert = ssock.getpeercert(binary_form=False)
                if not cert:
                    return None, None
                subj = dict(x[0] for x in cert.get("subject", ()))
                iss = dict(x[0] for x in cert.get("issuer", ()))
                subject_cn = subj.get("commonName")
                issuer_str = iss.get("organizationName") or iss.get("commonName")
                return subject_cn, issuer_str
    except Exception:
        return None, None


class BrowserInspector:
    """Renders candidate URLs in an ephemeral, SSRF-guarded Playwright Chromium context."""

    def __init__(self, settings: Settings | None = None, allow_private: bool | None = None) -> None:
        self.settings = settings or get_settings()
        self.allow_private = (
            self.settings.allow_private_inspect_urls if allow_private is None else allow_private
        )

    async def _fetch_favicon(self, favicon_url: str | None) -> bytes | None:
        if not favicon_url:
            return None
        try:
            validate_url_safe(favicon_url, allow_private=self.allow_private)
            async with httpx.AsyncClient(timeout=5.0, follow_redirects=False, verify=False) as client:
                resp = await client.get(favicon_url)
                if resp.status_code == 200 and len(resp.content) <= 512_000:
                    return resp.content
        except Exception:
            return None
        return None

    async def inspect_url(self, url: str) -> InspectionCapture:
        """Render URL safely via Playwright (with httpx fallback if Chromium is unavailable)."""
        capture = InspectionCapture(target_url=url)
        try:
            validate_url_safe(url, allow_private=self.allow_private)
        except SSRFBlockedError as exc:
            capture.error = str(exc)
            return capture

        parsed = urlparse(url)
        if parsed.scheme == "https" and parsed.hostname:
            capture.tls_subject, capture.tls_issuer = await asyncio.to_thread(
                _fetch_tls_info_sync, parsed.hostname, parsed.port or 443
            )

        try:
            await self._inspect_with_playwright(url, capture)
        except SSRFBlockedError as exc:
            capture.error = str(exc)
            return capture
        except Exception as pw_exc:
            logger.warning("Playwright capture failed for %s (%s); trying HTTP fallback", url, pw_exc)
            await self._inspect_with_httpx(url, capture, prior_error=str(pw_exc))

        if capture.screenshot_bytes:
            capture.phash, capture.dhash = compute_image_hashes(capture.screenshot_bytes)

        if capture.html:
            capture.dom = analyze_dom(capture.html, capture.final_url or url)
            fav_bytes = await self._fetch_favicon(capture.dom.favicon_url)
            capture.favicon_hash = compute_favicon_hash(fav_bytes)

        return capture

    async def _inspect_with_playwright(self, url: str, capture: InspectionCapture) -> None:
        from playwright.async_api import async_playwright

        redirects: list[str] = []

        async with async_playwright() as p:
            launch_args = [
                "--no-sandbox",
                "--disable-dev-shm-usage",
                "--disable-gpu",
                "--disable-background-networking",
            ]
            if self.allow_private:
                launch_args.append("--no-proxy-server")
            browser = await p.chromium.launch(
                headless=True,
                args=launch_args,
            )
            try:
                context = await browser.new_context(
                    viewport={"width": 1280, "height": 800},
                    ignore_https_errors=True,
                    accept_downloads=False,
                    user_agent=(
                        "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 "
                        "(KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36"
                    ),
                )
                page = await context.new_page()

                async def _ssrf_route_guard(route):
                    req_url = route.request.url
                    if req_url.startswith(("http://", "https://")):
                        try:
                            validate_url_safe(req_url, allow_private=self.allow_private)
                        except SSRFBlockedError:
                            await route.abort("blockedbyclient")
                            return
                    await route.continue_()

                await page.route("**/*", _ssrf_route_guard)

                page.on(
                    "response",
                    lambda resp: redirects.append(resp.url)
                    if resp.request.is_navigation_request() and resp.url not in redirects
                    else None,
                )

                response = await page.goto(
                    url,
                    wait_until="domcontentloaded",
                    timeout=self.settings.inspect_timeout_ms,
                )
                # Brief settle time for client-side login forms / JS redirects
                await page.wait_for_timeout(800)

                capture.final_url = page.url
                capture.redirect_chain = redirects or [url]
                if response is not None:
                    capture.http_status = response.status
                    capture.response_headers = {
                        k.lower(): v for k, v in list((await response.all_headers()).items())[:30]
                    }

                capture.html = await page.content()
                capture.screenshot_bytes = await page.screenshot(type="png", full_page=False)
                await context.close()
            finally:
                await browser.close()

    async def _inspect_with_httpx(
        self, url: str, capture: InspectionCapture, prior_error: str | None = None
    ) -> None:
        try:
            async with httpx.AsyncClient(
                timeout=self.settings.inspect_timeout_ms / 1000.0,
                follow_redirects=True,
                verify=False,
                trust_env=not self.allow_private,
            ) as client:
                resp = await client.get(url)
                validate_url_safe(str(resp.url), allow_private=self.allow_private)
                capture.final_url = str(resp.url)
                capture.redirect_chain = [str(r.url) for r in resp.history] + [str(resp.url)]
                capture.http_status = resp.status_code
                capture.response_headers = {k.lower(): v for k, v in list(resp.headers.items())[:30]}
                capture.html = resp.text[:300_000]
                if prior_error:
                    capture.error = f"Playwright unavailable; HTTP-only fallback used ({prior_error[:160]})"
        except Exception as exc:
            capture.error = f"Inspection failed: {exc}"
