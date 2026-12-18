"""Async RDAP client for domain creation date and registrar attribution."""

from __future__ import annotations

import asyncio
from datetime import UTC, datetime

import httpx

from copymaster.core.schemas import RDAPInfo
from copymaster.discovery.normalize import extract_registered_domain


def _parse_iso_datetime(value: str | None) -> datetime | None:
    if not value:
        return None
    try:
        normalized = value.replace("Z", "+00:00")
        dt = datetime.fromisoformat(normalized)
        if dt.tzinfo is None:
            dt = dt.replace(tzinfo=UTC)
        return dt.astimezone(UTC)
    except ValueError:
        return None


def _extract_registrar(payload: dict) -> str | None:
    for entity in payload.get("entities", []):
        roles = [str(r).lower() for r in entity.get("roles", [])]
        if "registrar" not in roles:
            continue
        vcard = entity.get("vcardArray")
        if isinstance(vcard, list) and len(vcard) >= 2 and isinstance(vcard[1], list):
            for prop in vcard[1]:
                if isinstance(prop, list) and len(prop) >= 4 and prop[0] == "fn":
                    return str(prop[3]).strip()
        handle = entity.get("handle")
        if handle:
            return str(handle).strip()
    return None


class AsyncRDAPClient:
    """Rate-limited async RDAP lookup client via rdap.org universal bootstrap."""

    def __init__(self, concurrency: int = 8, timeout_seconds: float = 8.0) -> None:
        self._semaphore = asyncio.Semaphore(concurrency)
        self._timeout = timeout_seconds

    async def lookup(self, domain: str) -> RDAPInfo:
        reg_domain = extract_registered_domain(domain)
        url = f"https://rdap.org/domain/{reg_domain}"
        async with self._semaphore:
            try:
                async with httpx.AsyncClient(
                    timeout=self._timeout,
                    follow_redirects=True,
                    headers={"Accept": "application/rdap+json, application/json"},
                ) as client:
                    resp = await client.get(url)
                    if resp.status_code != 200:
                        return RDAPInfo()
                    payload = resp.json()
            except Exception:
                return RDAPInfo()

        created_at: datetime | None = None
        for event in payload.get("events", []):
            if str(event.get("eventAction", "")).lower() in {"registration", "created"}:
                created_at = _parse_iso_datetime(event.get("eventDate"))
                if created_at:
                    break

        age_days: int | None = None
        if created_at is not None:
            delta = datetime.now(UTC) - created_at
            age_days = max(0, delta.days)

        registrar = _extract_registrar(payload)
        return RDAPInfo(registrar=registrar, created_at=created_at, age_days=age_days, source="rdap")
